import hashlib
import json
import stat
from io import BytesIO
from zipfile import ZipFile

import pytest

from emule_test_harness import portable_initramfs_media as media
from emule_test_harness.mechanical_guest_volume import LEASE_NAME
from emule_test_harness.portable_guest_replay import _readonly_image


SOURCE = "2" * 40
HARNESS = "3" * 40


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def pin(path, raw):
    path.write_bytes(raw)
    return media.Input(path, digest(raw))


def newc(path, members):
    with path.open("xb") as stream:
        for inode, (name, mode, raw) in enumerate(members + [(media.TRAILER, 0, b"")], 1):
            escaped = name.encode() + b"\0"
            fields = [inode, mode, 0, 0, 2 if stat.S_ISDIR(mode) else 1, 0, len(raw),
                      0, 0, 0, 0, len(escaped), 0]
            header = b"070701" + "".join("%08x" % field for field in fields).encode() + escaped
            stream.write(header + b"\0" * (-len(header) % 4) + raw + b"\0" * (-len(raw) % 4))
    return media.Input(path, digest(path.read_bytes()))


def read_newc(path):
    entries = {}
    with path.open("rb") as stream:
        while True:
            name, fields, _ = media._entry(stream)
            if name == media.TRAILER:
                break
            mode, size = fields[1], fields[6]
            entries[name] = mode, stream.read(size)
            assert stream.read(-size % 4) == b"\0" * (-size % 4)
        assert stream.read() == b""
    return entries


@pytest.fixture(params=("armv7", "riscv64"))
def prepared(request, tmp_path):
    target = request.param
    old_version, new_version = "0.1.0", "0.1.1-beta.2"
    old = f"release/emulebb-rust-v{old_version}-linux-{target}-gnu"
    members = {name: name.encode() for name in (
        f"run-{target}-portable-guest.py", "rust-git.tar.gz", "harness-git.tar.gz", "contract.yaml",
        old + ".tar.zst", old + ".tar.zst.manifest.json", old + ".sbom.spdx.json",
    )}
    members[f"run-{target}-portable-guest.py"] = b'command = [python, "--retained-package-sha256", package_digest]\n'
    original = {
        "sourceSha": "a" * 40, "harnessSha": "b" * 40, "toolingSha": "c" * 40, "builderSha": "d" * 40,
        "version": old_version, "packageSha256": digest(members[old + ".tar.zst"]),
        "manifestSha256": digest(members[old + ".tar.zst.manifest.json"]),
        "files": {name: digest(raw) for name, raw in members.items()}, "vcpus": 2,
    }
    inputs = {"schema": f"emulebb.{target}-native-fixture-inputs/1", **original}
    files = [
        ("init", stat.S_IFLNK | 0o777, b"/bin/busybox"),
        ("guest-proof", stat.S_IFREG | 0o755, b"native guest bootstrap"),
        (media.PREFIX.rstrip("/"), stat.S_IFDIR | 0o755, b""),
        (media.PREFIX + "release", stat.S_IFDIR | 0o755, b""),
        (media.GUEST_INPUTS, stat.S_IFREG | 0o644, json.dumps(inputs).encode()),
        *((media.PREFIX + name, stat.S_IFREG | 0o644, raw) for name, raw in members.items()),
    ]
    template = newc(tmp_path / "template.cpio", files)
    fixture = {
        "schema": f"emulebb.{target}-native-fixture/1", "status": "staged", "publicationEligible": False,
        "initramfsSha256": template.digest, "initramfsBytes": template.path.stat().st_size,
        "bootImageSha256": "a" * 64, **original,
    }
    fixture_pin = pin(tmp_path / "fixture.json", json.dumps(fixture).encode())

    stem = f"emulebb-rust-v{new_version}-linux-{target}-gnu"
    package = pin(tmp_path / f"{stem}.tar.zst", b"current package")
    sbom = pin(tmp_path / f"{stem}.sbom.spdx.json", b"current SBOM")
    manifest = {
        "schema": "emulebb.rust.package/2", "channel": "development", "origin": "local-development",
        "sourceDirty": False, "version": new_version, "platform": f"linux-{target}-gnu",
        "target": {"armv7": "armv7-unknown-linux-gnueabihf", "riscv64": "riscv64gc-unknown-linux-gnu"}[target],
        "source": {"emulebbRust": {"commit": SOURCE}, "emulebbTooling": {"commit": "4" * 40},
                   "emulebbBuild": {"commit": "5" * 40}},
        "asset": package.path.name, "sha256": package.digest, "sbom": sbom.path.name, "sbomSha256": sbom.digest,
    }
    manifest_pin = pin(tmp_path / f"{stem}.tar.zst.manifest.json", json.dumps(manifest).encode())
    rust = pin(tmp_path / "rust-git.tar.gz", b"current Rust repo")
    harness = pin(tmp_path / "harness-git.tar.gz", b"current Harness repo")
    return target, template, fixture_pin, package, manifest_pin.digest, rust, harness


def test_rebinds_archive_keeps_native_files_and_refuses_to_overwrite(prepared, tmp_path):
    target, template, _, package, manifest, rust, harness = prepared
    output = tmp_path / "new.cpio"
    receipt = media.seal_initramfs(*prepared, source_sha=SOURCE, harness_sha=HARNESS, output=output)
    assert receipt["publicationEligible"] is receipt["runtimeExecuted"] is False
    assert receipt["initramfsSha256"] == digest(output.read_bytes())
    assert receipt["packageSha256"] == package.digest and receipt["manifestSha256"] == manifest
    emitted, original = read_newc(output), read_newc(template.path)
    for unchanged in ("init", "guest-proof", media.PREFIX + "contract.yaml",
                      media.PREFIX + f"run-{target}-portable-guest.py"):
        assert emitted[unchanged] == original[unchanged]
    assert not any("v0.1.0-linux" in name for name in emitted)
    assert emitted[media.PREFIX + "rust-git.tar.gz"][1] == rust.path.read_bytes()
    assert emitted[media.PREFIX + "harness-git.tar.gz"][1] == harness.path.read_bytes()
    pins = json.loads(emitted[media.GUEST_INPUTS][1])
    assert pins["sourceSha"] == SOURCE and pins["harnessSha"] == HARNESS and pins["vcpus"] == 2
    assert pins["files"] == receipt["members"]
    assert all(digest(emitted[media.PREFIX + name][1]) == sha for name, sha in pins["files"].items())
    with pytest.raises(FileExistsError):
        media.seal_initramfs(*prepared, source_sha=SOURCE, harness_sha=HARNESS, output=output)


def test_refuses_changed_template_with_valid_newc_structure(prepared, tmp_path):
    template = prepared[1]
    template.path.write_bytes(template.path.read_bytes().replace(b"/bin/busybox", b"/bin/bogusbb"))
    output = tmp_path / "new.cpio"
    with pytest.raises(ValueError, match="Template initramfs SHA-256 differs"):
        media.seal_initramfs(*prepared, source_sha=SOURCE, harness_sha=HARNESS, output=output)
    assert not output.exists()


def test_local_diagnostic_rebinds_the_verified_runner_and_contract(prepared, tmp_path):
    target, template, *_ = prepared
    output = tmp_path / "local.cpio"
    contract = pin(tmp_path / "current.yaml", b"candidate contract")
    receipt = media.seal_initramfs(*prepared, source_sha=SOURCE, harness_sha=HARNESS, output=output,
                                    local_contract=contract)
    assert receipt["smokeScope"] == "single-transfer"
    assert receipt["openApiSha256"] == contract.digest and receipt["publicationEligible"] is False
    emitted, original = read_newc(output), read_newc(template.path)
    runner = f"run-{target}-portable-guest.py"
    assert b'"--local-portable-single-transfer"' in emitted[media.PREFIX + runner][1]
    assert b'"--local-portable-single-transfer"' not in original[media.PREFIX + runner][1]
    assert emitted[media.PREFIX + "contract.yaml"][1] == contract.path.read_bytes()
    assert receipt["members"][runner] == digest(emitted[media.PREFIX + runner][1])


def test_resource_admission_seals_executable_without_changing_the_package_smoke(prepared, tmp_path, monkeypatch):
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)
    target, template, *_ = prepared
    output = tmp_path / "admission.cpio"
    options = {"source_sha": SOURCE, "harness_sha": HARNESS, "output": output, "armv7_admission": True}
    if target != "armv7":
        with pytest.raises(ValueError, match="requires a local ARMv7 boot"):
            media.seal_initramfs(*prepared, **options)
        return
    for hosted in (True, False):
        monkeypatch.setenv("GITHUB_ACTIONS", "true" if hosted else "false")
        if hosted:
            with pytest.raises(ValueError, match="requires a local ARMv7 boot"):
                media.seal_initramfs(*prepared, **options)
        else:
            receipt = media.seal_initramfs(*prepared, **options)
    emitted, original = read_newc(output), read_newc(template.path)
    runner = media.PREFIX + f"run-{target}-portable-guest.py"
    name = media.armv7_resource_admission.GUEST_ENTRYPOINT
    mode, raw = emitted[media.PREFIX + name]
    assert emitted[runner] == original[runner]
    assert receipt["smokeScope"] == media.armv7_resource_admission.MEDIA_SCOPE
    assert receipt["publicationEligible"] is receipt["runtimeExecuted"] is False
    assert receipt["members"][name] == digest(raw) and mode == stat.S_IFREG | 0o755
    assert raw.startswith(b"#!/usr/bin/python3.13\n")
    with ZipFile(BytesIO(raw)) as app:
        assert set(app.namelist()) == {
            "__main__.py", "emule_test_harness/__init__.py",
            "emule_test_harness/armv7_resource_admission.py", "emule_test_harness/rust_cgroup_budget.py",
        }
        assert app.testzip() is None


@pytest.mark.parametrize("fault", ("", "missing-profile-pin", "wrong-kernel", "used-disk"))
def test_local_stage_pairs_signed_kernel_with_pristine_profile(prepared, monkeypatch, tmp_path, fault):
    target, template, fixture, package, manifest, rust, harness = prepared
    pristine = b"pristine profile"
    document = json.loads(fixture.path.read_bytes())
    if fault != "missing-profile-pin":
        document.update(profileDiskSha256=digest(pristine), profileDiskBytes=len(pristine))
    fixture = pin(fixture.path, json.dumps(document).encode())
    boot = {
        "schema": f"emulebb.{target}.media-preflight/1", "status": "passed", "origin": "github-actions",
        "runtimeExecuted": False, "publicationEligible": False, "firmwareSha256": "f" * 64,
        "kernelSha256": ("b" if fault == "wrong-kernel" else "a") * 64,
    }
    boot = pin(tmp_path / "signed-media.json", json.dumps(boot).encode())
    image = pin(tmp_path / "qemu-img.exe", b"pinned qemu-img")
    contract = pin(tmp_path / "current.yaml", b"candidate contract")
    volume = tmp_path / "volume"
    volume.mkdir()
    output, profile = volume / "local.cpio", volume / "profile.qcow2"
    monkeypatch.setenv("EMULEBB_MECHANICAL_VOLUME_ROOT", str(volume))
    started = []

    def create(command, **_options):
        assert (volume / LEASE_NAME).is_dir()
        assert command[1:5] == ["create", "-q", "-f", "qcow2"] and command[-1] == "8G"
        staged = profile.parent / command[-2]
        staged.write_bytes(b"running disk use" if fault == "used-disk" else pristine)
        started.append(staged)

    monkeypatch.setattr(media.subprocess, "run", create)
    monkeypatch.setattr(media, "_cold_check", lambda _image, path: {
        "commandExit": 0, "check-errors": int(path not in started),
    })
    args = (target, [template, fixture, package, rust, harness], manifest, SOURCE, HARNESS,
            output, profile, contract, image, boot, tmp_path / "sources", tmp_path)
    if fault:
        with pytest.raises(ValueError, match={
            "missing-profile-pin": "independently pin", "wrong-kernel": "confirm the exact fixture kernel",
            "used-disk": "differs from the independently pinned pristine disk",
        }[fault]):
            media._seal_local_media(*args)
        assert bool(started) is (fault == "used-disk")
        assert not output.exists() and not profile.exists()
    else:
        receipt = media._seal_local_media(*args)
        assert receipt["profileDiskSha256"] == digest(pristine)
        assert receipt["profileDiskBytes"] == len(pristine)
        assert receipt["signedBootReceiptSha256"] == boot.digest
        assert receipt.get("firmwareSha256") == ("f" * 64 if target == "riscv64" else None)
        assert profile.read_bytes() == pristine and _readonly_image(profile) and output.is_file()
        assert not (volume / LEASE_NAME).exists()


def test_rejects_parent_traversal_and_truncated_newc_entry(tmp_path):
    weird = newc(tmp_path / "invalid.cpio", [("../escape", stat.S_IFREG | 0o644, b"x")])
    with weird.path.open("rb") as stream, pytest.raises(ValueError, match="Invalid newc member name"):
        media._entry(stream)
    weird.path.write_bytes(weird.path.read_bytes()[:100])
    with weird.path.open("rb") as stream, pytest.raises(ValueError, match="Truncated"):
        media._entry(stream)
