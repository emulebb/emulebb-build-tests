import hashlib
import io
import json
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import sys
import tarfile

import pytest

from emule_test_harness import freebsd_arm64_replay_media as media

PACKAGE = "packages/aarch64-library-1,2.pkg"


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


@pytest.fixture
def staged(tmp_path):
    source = "1" * 40
    data = {name: name.encode("ascii") for name in media.CORE_MEMBERS | {PACKAGE}}
    data["closure.json"] = json.dumps({
        "schema": "emulebb.freebsd-arm64-pkg-closure/1", "status": "passed", "abi": "FreeBSD:15:aarch64",
        "installationOrder": [{"file": PACKAGE.split("/")[1], "sha256": digest(data[PACKAGE]),
                               "sizeBytes": len(data[PACKAGE])}],
    }).encode()
    data["install-order.txt"] = PACKAGE.split("/")[1].encode() + b"\n"
    data["portable-manifest.json"] = json.dumps({
        "schema": "emulebb.rust.package/2", "channel": "development", "sourceDirty": False,
        "platform": "freebsd-arm64", "target": "aarch64-unknown-freebsd",
        "source": {"emulebbRust": {"commit": source}}, "sha256": digest(data["portable.tar.zst"]),
        "sbomSha256": digest(data["portable-sbom.json"]), "nativeDaemonSha256": "2" * 64,
        "files": {"emulebb-rust/emulebb-rust": "2" * 64},
    }).encode()
    data["inputs.json"] = json.dumps({
        "schema": "emulebb.freebsd-arm64-runtime-inputs/1",
        "sourceSha": source, "harnessSha": "3" * 40, "toolingSha": "4" * 40, "bootImageSha256": "5" * 64,
        **{field: digest(data[name]) for name, field in media.INPUT_DIGESTS.items()},
        "archiveFileCount": 1, "daemonSha256": "2" * 64,
    }).encode()
    directory = tmp_path / "staged"
    for name, raw in data.items():
        member = directory / name
        member.parent.mkdir(parents=True, exist_ok=True)
        member.write_bytes(raw)
    authority = tmp_path / "checksums"
    return directory, data, authority


def checksums(authority, data):
    payload = "".join(f"{digest(raw)} {name}\n" for name, raw in data.items()).encode()
    authority.write_bytes(payload)
    return media.Input(authority, digest(payload))


def test_freebsd_media_round_trips_the_archive_and_guest_checksum_list(staged, tmp_path):
    cdlib = pytest.importorskip("pycdlib")
    directory, data, authority = staged
    iso_path = tmp_path / "cidata.iso"
    result = media.seal_replay_media(directory, checksums(authority, data), digest(data["inputs.json"]), iso_path)
    assert result["runtimeExecuted"] is result["publicationEligible"] is False
    assert result["packageSha256"] == digest(data["portable.tar.zst"])
    assert result["isoSha256"] == digest(iso_path.read_bytes())
    assert result["members"].keys() == data.keys() | {"sha256.txt"}
    iso = cdlib.PyCdlib()
    iso.open(str(iso_path))
    try:
        assert iso.pvd.volume_identifier.rstrip() == b"CIDATA"
        guest_checksums = io.BytesIO()
        iso.get_file_from_iso_fp(guest_checksums, rr_path="/sha256.txt")
        assert guest_checksums.getvalue().splitlines() == [
            f"{digest(raw)}  {name}".encode() for name, raw in sorted(data.items())
        ]
        library = io.BytesIO()
        iso.get_file_from_iso_fp(library, joliet_path="/" + PACKAGE)
        assert library.getvalue() == data[PACKAGE]
    finally:
        iso.close()


def test_freebsd_media_rejects_changed_closure_member(staged, tmp_path):
    directory, data, authority = staged
    pin = checksums(authority, data)
    (directory / PACKAGE).write_bytes(b"changed package")
    with pytest.raises(ValueError, match="expected SHA-256"):
        media.seal_replay_media(directory, pin, digest(data["inputs.json"]), tmp_path / "cidata.iso")


def test_freebsd_media_rejects_unbound_install_order(staged, tmp_path):
    directory, data, authority = staged
    data["install-order.txt"] = b"unrelated-library.pkg\n"
    (directory / "install-order.txt").write_bytes(data["install-order.txt"])
    with pytest.raises(ValueError, match="inventory or install order"):
        media.seal_replay_media(directory, checksums(authority, data), digest(data["inputs.json"]),
                                tmp_path / "cidata.iso")


@pytest.mark.parametrize("name", ["packages/../artifact.pkg", "sha256.txt", "packages/AARCH64-LIBRARY-1,2.pkg"])
def test_freebsd_media_rejects_unknown_or_conflicting_member_paths(name, staged, tmp_path):
    directory, data, authority = staged
    data[name] = b"unrelated"
    with pytest.raises(ValueError, match="Unexpected|Duplicate"):
        media.seal_replay_media(directory, checksums(authority, data), digest(data["inputs.json"]),
                                tmp_path / "cidata.iso")


def _tar(files, *, mode="w"):
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode=mode) as archive:
        for name, raw in files.items():
            entry = tarfile.TarInfo(name)
            entry.size = len(raw)
            archive.addfile(entry, io.BytesIO(raw))
    return buffer.getvalue()


@pytest.fixture
def staged_native(tmp_path):
    daemon_path = "/usr/local/libexec/emulebb-rust/emulebb-rust"
    data = {name: name.encode("ascii") for name in media.NATIVE_MEMBERS}
    inventory = {"+MANIFEST": b"approved package manifest", f"stage{daemon_path}": b"approved native daemon"}
    data["native-stage.tar"] = _tar(inventory)
    selected = {"sourceSha": "1" * 40, "harnessSha": "2" * 40, "toolingSha": "3" * 40, "builderSha": "4" * 40,
                "bootImageSha256": "5" * 64, "nativeFilename": "emulebb-rust-0.1.0.pkg",
                "daemonSha256": digest(inventory[f"stage{daemon_path}"]), "version": "0.1.0", "channel": "stable"}
    data["stage.json"] = json.dumps({
        "schema": "emulebb.rust.freebsd-native-stage/1", "sourceDirty": False, "cpu": "aarch64",
        "platform": "freebsd-arm64", "target": "aarch64-unknown-freebsd",
        "source": {repo: {"commit": selected[key]} for repo, key in (
            ("emulebbRust", "sourceSha"), ("emulebbBuild", "builderSha"), ("emulebbTooling", "toolingSha"),
        )},
        **{key: selected[key] for key in ("daemonSha256", "channel", "version", "nativeFilename")},
        "pkgManifestSha256": digest(inventory["+MANIFEST"]),
        "files": {daemon_path: {"sha256": selected["daemonSha256"]}},
    }).encode()
    order = []
    for name in ("pkg", *sorted(media.NATIVE_ROOTS - {"pkg"})):
        leaf = f"{name}-1.0.pkg"
        raw = _tar({"/usr/local/sbin/pkg-static": data["pkg-static"]}, mode="w:xz") if name == "pkg" else b"package"
        data["packages/" + leaf] = raw
        order.append({"name": name, "file": leaf, "sizeBytes": len(raw), "sha256": digest(raw)})
    data["closure.json"] = json.dumps({
        "schema": "emulebb.freebsd-arm64-pkg-closure/1", "status": "passed", "abi": "FreeBSD:15:aarch64",
        "source": "https://pkg.FreeBSD.org/FreeBSD:15:aarch64/quarterly/", "trustedSignerFingerprint": media.TRUSTED_SIGNER,
        "rootPackages": sorted(media.NATIVE_ROOTS), "catalogArchiveSha256": "6" * 64, "catalogPayloadSha256": "7" * 64,
        "installationOrder": order,
    }).encode()
    data["install-order.txt"] = "".join(f"{item['file']}\n" for item in order).encode()
    directory = tmp_path / "input"
    return directory, data, selected, tmp_path / "checksums"


def _native_inputs(staged, architecture="arm64"):
    directory, data, selected, authority = staged
    data["inputs.json"] = json.dumps({
        "schema": f"emulebb.freebsd-{architecture}-native-runtime-inputs/1", **selected,
        **{field: digest(data[name]) for name, field in media.NATIVE_DIGESTS.items()},
    }).encode()
    for name, raw in data.items():
        member = directory / name
        member.parent.mkdir(parents=True, exist_ok=True)
        member.write_bytes(raw)
    return directory, checksums(authority, data), digest(data["inputs.json"])


def test_native_media_binds_the_builder_tree_and_exact_pkg_static(staged_native):
    _, _, inputs = media._validate_native_inputs(*_native_inputs(staged_native))
    assert inputs["daemonSha256"] == staged_native[2]["daemonSha256"]
    assert inputs["pkgToolSha256"] == digest(staged_native[1]["pkg-static"])


@pytest.mark.parametrize(("field", "raw", "message"), [
    ("pkg-static", b"different tool", "pkg-static differs"),
    ("native-stage.tar", _tar({"+MANIFEST": b"modified manifest"}), "differs from the approved Builder stage"),
], ids=("swapped-tool", "swapped-stage"))
def test_native_media_rejects_changed_tool_and_stage_even_with_resealed_inventory(staged_native, field, raw, message):
    staged_native[1][field] = raw
    with pytest.raises(ValueError, match=message):
        media._validate_native_inputs(*_native_inputs(staged_native))


@pytest.mark.parametrize("architecture", ["arm64", "x64"])
def test_native_media_disc_contains_generated_guest_entrypoints(staged_native, tmp_path, architecture):
    cdlib = pytest.importorskip("pycdlib")
    if architecture == "x64":
        _, data, _, _ = staged_native
        stage = json.loads(data["stage.json"])
        stage.update(cpu="amd64", platform="freebsd-x64", target="x86_64-unknown-freebsd")
        data["stage.json"] = json.dumps(stage).encode()
        closure = json.loads(data["closure.json"])
        closure.update(schema="emulebb.freebsd-x64-pkg-closure/1", abi="FreeBSD:15:amd64",
                       source="https://pkg.FreeBSD.org/FreeBSD:15:amd64/quarterly/")
        data["closure.json"] = json.dumps(closure).encode()
    iso_path = tmp_path / "native.iso"
    receipt = media.seal_replay_media(*_native_inputs(staged_native, architecture), iso_path,
                                     native=True, architecture=architecture)
    assert receipt["target"] == f"freebsd-{architecture}-native" and receipt["isoSha256"] == media.file_sha256(iso_path)
    disc = cdlib.PyCdlib()
    disc.open(str(iso_path))
    try:
        bootstrap = io.BytesIO()
        disc.get_file_from_iso_fp(bootstrap, rr_path="/bootstrap.sh")
        assert b'check_disk "$return_disk" emulebb-pkg-return 134217728\ndd ' in bootstrap.getvalue()
        assert b'enter_stage transfer\n' in bootstrap.getvalue()
        assert b'sync\nenter_stage receipt\nprintf \'%s_RECEIPT ' in bootstrap.getvalue()
        assert b'"$(cat "$work/smoke.json")"\ndrain_receipt\nenter_stage complete' in bootstrap.getvalue()
        user_data = io.BytesIO()
        disc.get_file_from_iso_fp(user_data, rr_path="/user-data")
        assert f"EMULEBB_FREEBSD_{architecture.upper()}_RUNTIME_PROGRESS cidata".encode() in user_data.getvalue()
        device = b"/dev/ttyu0" if architecture == "x64" else b"/dev/console"
        assert b"exec >" + device + b" 2>&1" in user_data.getvalue()
        arguments = io.BytesIO()
        disc.get_file_from_iso_fp(arguments, rr_path="/native-args.txt")
        assert arguments.getvalue().splitlines()[-1] == architecture.encode()
    finally:
        disc.close()


@pytest.mark.skipif(not hasattr(os, "openpty"), reason="requires a POSIX terminal")
def test_native_x64_drain_requires_a_real_tty_and_arm_console_is_unchanged():
    script = (media._GUEST_SCRIPTS / "freebsd-arm64-native-guest.sh").read_text()
    functions = script[script.index("enter_stage() {"):script.index("\nfinish() {")]
    functions = functions.replace("/usr/local/bin/python3.12", shlex.quote(sys.executable))
    command = 'set -eu\narchitecture=$1\nmarker=TEST\n' + functions + '\ndrain_receipt\nenter_stage complete'

    def run(architecture, stdout):
        return subprocess.run(["/bin/sh", "-c", command, "guest", architecture],
                              stdout=stdout, stderr=subprocess.PIPE, check=False)

    master, slave = os.openpty()
    try:
        result = run("x64", slave)
        assert result.returncode == 0, result.stderr
    finally:
        os.close(slave)
        os.close(master)
    failed = run("x64", subprocess.PIPE)
    assert failed.returncode != 0 and failed.stdout == b"TEST_PROGRESS drain\n"
    arm = run("arm64", subprocess.PIPE)
    assert arm.returncode == 0 and arm.stdout == b"TEST_PROGRESS complete\n"


@pytest.mark.parametrize(("serial", "sector", "size", "approved"), [
    ("emulebb-pkg-return", 512, 134217728, True), ("emulebb-profile", 512, 134217728, False),
    ("emulebb-pkg-return", 4096, 134217728, False), ("emulebb-pkg-return", 512, 12884901888, False),
])
def test_native_guest_checks_serial_sector_and_capacity_before_allowing_write(serial, sector, size, approved):
    shell = shutil.which("sh")
    git = shutil.which("git")
    if not shell and git:
        bundled = Path(git).parent.parent / "usr/bin/sh.exe"
        shell = str(bundled) if bundled.is_file() else None
    if not shell:
        pytest.skip("POSIX shell is unavailable")
    script = (media._GUEST_SCRIPTS / "freebsd-arm64-native-guest.sh").read_text()
    function = script[script.index("check_disk() {"):script.index("\ntrap finish EXIT")]
    function = function.replace("/usr/sbin/diskinfo", "mock_diskinfo")
    mock = (
        "set -eu\nmock_diskinfo() {\n"
        f'    if test "$1" = -s; then printf "%s\\n" {serial};\n'
        f'    else printf "/dev/null\\t%s\\t%s\\n" {sector} {size}; fi\n'
        "}\n"
    )
    result = subprocess.run([shell, "-c", mock + function + "\ncheck_disk /dev/null emulebb-pkg-return 134217728"],
                            capture_output=True, timeout=20, check=False)
    assert (result.returncode == 0) is approved
