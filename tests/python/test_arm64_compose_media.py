import hashlib
import io
import json
import tarfile
from zipfile import ZipFile

import pytest

from emule_test_harness import arm64_compose_media as media
from emule_test_harness import preloaded_compose_helpers as helpers


def pin(path):
    return media.Input(path, hashlib.sha256(path.read_bytes()).hexdigest())


def json_pin(path, value):
    path.write_text(json.dumps(value), encoding="utf-8")
    return pin(path)


def pack(path, files, *, comment=None):
    with tarfile.open(path, "x", format=tarfile.PAX_FORMAT,
                      pax_headers={"comment": comment} if comment else None) as archive:
        for name, data in files.items():
            entry = tarfile.TarInfo(name)
            entry.size = len(data)
            archive.addfile(entry, io.BytesIO(data))
    return pin(path)


@pytest.fixture
def kit(tmp_path):
    version = "0.0.1"
    materials = {name: name.encode() for name in (
        f"artifacts/emulebb-rust-v{version}-debian-multiarch.oci.tar",
        f"{media.GUEST_MEDIA}/compose.tar", f"{media.GUEST_MEDIA}/harness.tar",
    )}
    runtime = pack(tmp_path / "runtime-source.tar", materials)
    hashes = {name: hashlib.sha256(data).hexdigest() for name, data in materials.items()}
    authority = {
        "origin": "local-development", "publicationEligible": False, "platform": media.PLATFORM,
        "sourceSha": "a" * 40, "harnessSha": "b" * 40, "version": version,
        "archiveSha256": hashes[next(iter(materials))], "ociManifestDigest": "sha256:" + "d" * 64,
        "imageManifestDigest": "sha256:" + "e" * 64, "imageConfigDigest": "sha256:" + "f" * 64,
        "templateSha256": {name: "1" * 64 for name in ("compose.example.yaml", "compose.gluetun.example.yaml")},
    }
    inputs = json_pin(tmp_path / "source.json", {
        "status": "verified-read-only-media", "isoMembers": {"runtime.tar": runtime.digest},
        "fixture": {**{key: authority[key] for key in ("sourceSha", "harnessSha", "version", "platform")},
                    **{f"{name}TarSha256": hashes[f"{media.GUEST_MEDIA}/{name}.tar"] for name in ("compose", "harness")}},
        "artifactInputs": hashes,
    })
    lock = b"exact uv.lock"
    builder = pack(tmp_path / "source-builder.tar", {
        "builder/uv.lock": lock, "builder/emule_workspace/arm64_compose_replay.py": b"print('replay')",
    }, comment="c" * 40)
    wheels = {}
    for package in ("click", "pydantic", "pyyaml"):
        path = tmp_path / f"{package}-1.2.3-py3-none-any.whl"
        with ZipFile(path, "x") as wheel:
            wheel.writestr(f"{package}/__init__.py", b"")
        wheels[package] = {"file": path.name, "sha256": pin(path).digest}
    dependencies = json_pin(tmp_path / "wheels.json", {
        "platform": media.PLATFORM, "abi": "cp313", "lockSha256": hashlib.sha256(lock).hexdigest(), "wheels": wheels,
    })
    return runtime, inputs, json_pin(tmp_path / "auth.json", authority), builder, dependencies


@pytest.mark.parametrize("preloaded", [False, True])
def test_two_pinned_read_only_discs_round_trip(kit, tmp_path, preloaded):
    cdlib = pytest.importorskip("pycdlib")
    runtime, inputs, authority, builder, _ = kit
    disc_dir = tmp_path / "discs"
    helper_pin = None
    if preloaded:
        helper_pin = json_pin(tmp_path / "helper-source.json", {
            "schema": helpers.SCHEMA, "platform": helpers.PLATFORM,
            "images": {name: {"reference": reference, "configDigest": "sha256:" + "a" * 64} for name, reference in (
                ("registry", helpers.REGISTRY), ("gluetun", helpers.GLUETUN),
                ("capture", "nicolaka/netshoot:v0.13@sha256:" + "d" * 64),
            )},
        })
    result = media.seal_arm64_compose_media(*kit, disc_dir, preloaded_helpers=helper_pin)
    assert result["builderReplaySha"] == "c" * 40
    assert result["publicationEligible"] is result["runtimeExecuted"] is False
    expected = {
        "runtime.tar": runtime.digest, "builder.tar": builder.digest, "runtime-inputs.json": inputs.digest,
        "arm64-compose-authority.json": authority.digest,
    }
    args = [runtime.digest, builder.digest, inputs.digest, authority.digest]
    if helper_pin:
        expected["preloaded-helpers.json"] = helper_pin.digest
        args.append(helper_pin.digest)
    assert result["discs"]["runtime.iso"]["members"] == expected
    for name, label in (("runtime.iso", b"EMULEBB_ARM64_RUNTIME"), ("cidata.iso", b"CIDATA")):
        disc = cdlib.PyCdlib()
        disc.open(str(disc_dir / name))
        try:
            assert disc.pvd.volume_identifier.rstrip() == label
            if name == "cidata.iso":
                user = io.BytesIO()
                disc.get_file_from_iso_fp(user, rr_path="/user-data")
                proof = json.loads(user.getvalue().removeprefix(b"#cloud-config\n"))
                assert proof["runcmd"][0][1:] == args
                assert "emule_workspace.arm64_compose_replay" in proof["write_files"][0]["content"]
        finally:
            disc.close()


def test_rejects_different_verified_authority(kit, tmp_path):
    runtime, inputs, authority, builder, dependencies = kit
    wrong = json.loads(authority.path.read_bytes())
    wrong["archiveSha256"] = "0" * 64
    folder = tmp_path / "discs"
    with pytest.raises(ValueError, match="Artifact inventory"):
        media.seal_arm64_compose_media(runtime, inputs, json_pin(tmp_path / "wrong.json", wrong),
                                       builder, dependencies, folder)
    assert not folder.exists()


def test_rejects_archive_traversal_before_extracting(tmp_path):
    hostile = pack(tmp_path / "traversal.tar", {"builder/emule_workspace/../../file": b"x"}, comment="c" * 40)
    with pytest.raises(ValueError, match="Unsafe"):
        media._builder_revision(hostile, {})
