import hashlib
from io import BytesIO
import json
import stat
import tarfile

import pytest

from emule_test_harness import armv7_userspace_boot as boot
from emule_test_harness.portable_initramfs_media import TRAILER, _entry, _pad


def _package(monkeypatch, tmp_path, rows):
    binary = BytesIO()
    with tarfile.open(fileobj=binary, mode="w") as package:
        for name, kind, data in rows:
            item = tarfile.TarInfo(name)
            item.type = kind
            item.mode = 0o755
            if item.isfile():
                item.size = len(data)
                package.addfile(item, BytesIO(data))
            else:
                item.linkname = data
                package.addfile(item)
    raw = binary.getvalue()
    deb = tmp_path / "signed.deb"
    deb.write_bytes(raw)
    monkeypatch.setattr(boot, "_package_tar", lambda path: path.read_bytes())
    return deb, hashlib.sha256(raw).hexdigest(), len(raw)


def _entries(path):
    with path.open("rb") as stream:
        while True:
            name, fields, _ = _entry(stream)
            if name == TRAILER:
                break
            payload = stream.read(fields[6])
            assert stream.read(_pad(fields[6])) == b"\0" * _pad(fields[6])
            yield name, (fields, payload)


def test_builds_deterministic_boot_media_with_local_hardlinks_and_guest_devices(monkeypatch, tmp_path):
    package = _package(monkeypatch, tmp_path, [
        ("bin", tarfile.SYMTYPE, "usr/bin"),
        ("./usr/bin/tool", tarfile.REGTYPE, b"armhf executable"),
        ("./usr/bin/alias", tarfile.LNKTYPE, "./usr/bin/tool"),
    ])
    first, second = tmp_path / "first.cpio", tmp_path / "second.cpio"
    footprint = boot._assemble(first, [package], b"guest bootstrap")
    assert boot._assemble(second, [package], b"guest bootstrap") == footprint
    assert first.read_bytes() == second.read_bytes()
    entries = dict(_entries(first))
    assert footprint.archive_bytes == first.stat().st_size
    assert footprint.members == len(entries)
    assert footprint.payload_pages == 4  # Symlink, regular file, copied hardlink and guest init.
    assert entries["bin"][1] == b"usr/bin"
    assert entries["usr/bin/alias"][1] == entries["usr/bin/tool"][1] == b"armhf executable"
    assert entries["dev/console"][0][1] == stat.S_IFCHR | 0o600
    assert entries["dev/console"][0][9:11] == [5, 1]
    assert entries["dev/null"][0][9:11] == [1, 3]
    assert entries["guest-proof"][0][1] == stat.S_IFREG | 0o755


def test_counts_pages_per_member_including_inputs_and_modules(tmp_path):
    image = tmp_path / "guest.cpio"
    footprint = boot._assemble(image, [], b"", {"disk": b"x" * 4096},
                               qualification_files={"a": b"", "b": b"y", "c": b"z" * 4097})
    assert footprint.archive_bytes == image.stat().st_size
    assert footprint.members == len(dict(_entries(image)))
    assert footprint.payload_pages == 4


@pytest.mark.parametrize(("rows", "expected"), [
    ([("../outside", tarfile.REGTYPE, b"bad")], "Unsafe Debian package member"),
    ([("dir", tarfile.SYMTYPE, "usr"), ("dir/file", tarfile.REGTYPE, b"bad")], "non-directory parent"),
    ([("unsafe", tarfile.SYMTYPE, "../outside")], "Unsafe Debian package symlink"),
    ([("host-device", tarfile.CHRTYPE, "")], "Unsupported Debian package member type"),
    ([("alias", tarfile.LNKTYPE, "../outside")], "Unsafe Debian package member"),
])
def test_fails_closed_on_unexpected_package_members(monkeypatch, tmp_path, rows, expected):
    package = _package(monkeypatch, tmp_path, rows)
    with pytest.raises(ValueError, match=expected):
        boot._assemble(tmp_path / "guest.cpio", [package], b"")


def test_refuses_staged_deb_with_changed_bytes(monkeypatch, tmp_path):
    path, digest, size = _package(monkeypatch, tmp_path, [])
    path.write_bytes(b"!" * size)
    with pytest.raises(ValueError, match="differs from the signed pin"):
        boot._assemble(tmp_path / "guest.cpio", [(path, digest, size)], b"")


def test_storage_modules_are_numbered_in_load_order(tmp_path):
    path = tmp_path / "profile.cpio"
    boot._assemble(path, [], b"", {"virtio": b"driver", "ext4": b"filesystem"}, smoke_dependencies=True)
    entries = dict(_entries(path))
    assert entries["emulebb-storage/00-virtio.ko"][1] == b"driver"
    assert entries["emulebb-storage/01-ext4.ko"][1] == b"filesystem"
    assert entries["emulebb-storage/smoke-dependencies"][0][1] == stat.S_IFREG | 0o400


def test_diskless_command_and_clean_boot_require_native_offline_runtime(tmp_path):
    pins = {key: boot.Input(tmp_path / key, "a" * 64) for key in ("qemu", "kernel", "initrd")}
    command = boot._qemu_command("armv7", pins, None, tmp_path / "serial")
    assert "-drive" not in command and command[command.index("-nic") + 1] == "none"
    assert "rdinit=/guest-proof" in command[-1]
    observation = {"machine": "armv7l", "kernel": "6.12.117+deb13-armmp", "pointerBits": 32, "byteOrder": "little",
                   "libc": "glibc 2.41", "python": "3.13.9", "interfaces": ["lo"],
                   "git": "git version 2.47.3", "readelf": "GNU readelf (GNU Binutils for Debian) 2.44",
                   "zstd": "*** Zstandard CLI (32-bit) v1.5.7, by Yann Collet ***"}
    record = b"EMULEBB_ARMV7_USERSPACE " + json.dumps(observation).encode() + b"\nEMULEBB_GUEST_TEST_EXIT=0\n"
    poweroff = b"[ 10.0] reboot: Power down\n"
    assert boot._boot_evidence(record + poweroff)["userspace"] == observation
    with pytest.raises(RuntimeError, match="clean shutdown"):
        boot._boot_evidence(record)
    with pytest.raises(RuntimeError, match="expected native Debian userspace"):
        boot._boot_evidence(record.replace(b'["lo"]', b'["eth0", "lo"]') + poweroff)
    with pytest.raises(RuntimeError, match="requested storage mode"):
        boot._boot_evidence(record + poweroff, storage=True)
    observation["storage"] = {"modules": [name for name, _ in boot._STORAGE_MODULES],
                              "filesystem": "ext4", "persistedAcrossRemount": True}
    storage_record = (b"EMULEBB_ARMV7_USERSPACE " + json.dumps(observation).encode()
                      + b"\nEMULEBB_GUEST_TEST_EXIT=0\n" + poweroff)
    assert boot._boot_evidence(storage_record, storage=True)["userspace"] == observation
    with pytest.raises(RuntimeError, match="requested storage mode"):
        boot._boot_evidence(storage_record)
    with pytest.raises(RuntimeError, match="requested smoke prerequisites"):
        boot._boot_evidence(storage_record, storage=True, smoke_dependencies=True)
    observation["smokeDependencies"] = {
        "uid": 1234, "gid": 1235, "sourceIpv4": "192.0.2.2", "loopbackBinding": True,
        "jsonSchema": True, "nativeProcessStats": True, "sqlite": True,
    }
    prerequisite_record = (b"EMULEBB_ARMV7_USERSPACE " + json.dumps(observation).encode()
                           + b"\nEMULEBB_GUEST_TEST_EXIT=0\n" + poweroff)
    assert boot._boot_evidence(prerequisite_record, storage=True, smoke_dependencies=True)["userspace"] == observation
    with pytest.raises(RuntimeError, match="requested smoke prerequisites"):
        boot._boot_evidence(prerequisite_record, storage=True)
