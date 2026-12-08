import hashlib
import io
import json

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
