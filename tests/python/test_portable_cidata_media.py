import hashlib
import json

import pytest

from emule_test_harness import portable_cidata_media as media


def _pin(path, data):
    path.write_bytes(data)
    return media.Input(path, hashlib.sha256(data).hexdigest())


@pytest.mark.parametrize("bad", ["../outside", "debs/..", "debs/file:stream", "inputs.json", "user-data"])
def test_template_cannot_escape_or_override_cidata_members(bad):
    files = dict.fromkeys(("contract.yaml", "run-package.py", "rust-git.tar.gz", "harness-git.tar.gz", bad), "1" * 64)
    with pytest.raises(ValueError, match="Unsupported member"):
        media._members("ppc64le", {"runtimePlatform": "ppc64le", "files": files})


def test_archive_verification_proves_the_exact_clean_development_package(tmp_path):
    version, source = "0.1.0-beta.2", "a" * 40
    stem = f"emulebb-rust-v{version}-linux-s390x-gnu"
    package = _pin(tmp_path / f"{stem}.tar.zst", b"exact package")
    sbom = _pin(tmp_path / f"{stem}.sbom.spdx.json", b"exact SBOM")
    record = {"schema": "emulebb.rust.package/2", "version": version, "channel": "development",
              "origin": "local-development", "sourceDirty": False, "platform": "linux-s390x-gnu",
              "target": "s390x-unknown-linux-gnu", "source": {"emulebbRust": {"commit": source}},
              "asset": package.path.name, "sha256": package.digest, "sbom": sbom.path.name,
              "sbomSha256": sbom.digest}
    manifest = _pin(package.path.with_name(package.path.name + ".manifest.json"), json.dumps(record).encode())
    assert media._archive("s390x", package, manifest.digest, source) == (record, manifest, sbom)
    with pytest.raises(ValueError, match="exact clean local archive"):
        media._archive("s390x", package, manifest.digest, "b" * 40)
    with pytest.raises(ValueError, match="expected SHA-256"):
        media._archive("s390x", package, "0" * 64, source)


@pytest.mark.parametrize("target", ["ppc64le", "i686"])
def test_media_round_trip_preserves_guest_contract_and_updates_exact_package(target, tmp_path):
    pytest.importorskip("pycdlib")
    common = {"sourceSha": "1" * 40, "harnessSha": "2" * 40, "version": "0.0.0"}
    if target == "i686":
        payload = {name: name.encode() for name in media.I686_IDS if name != "inputs.json"}
        inventory = "mediaFiles"
        common["publicationEligible"] = False
    else:
        payload = {name: name.encode() for name in (
            "contract.yaml", "run-package.py", "rust-git.tar.gz", "harness-git.tar.gz", "debs/library.deb",
            "release/old.tar.zst", "user-data", "network-config",
        )}
        payload["meta-data"] = b"instance-id: historical\nlocal-hostname: isolated-port-proof\n"
        inventory = "files"
        common["runtimePlatform"] = target

    base = tmp_path / "base"
    base.mkdir()
    files = {}
    hashes = {}
    for name, data in payload.items():
        path = base / name
        path.parent.mkdir(exist_ok=True)
        pin = _pin(path, data)
        files[name], hashes[name] = path, pin.digest
    pins = {**common, inventory: {name: sha for name, sha in hashes.items() if name not in media.CLOUD_MEMBERS}}
    inputs = json.dumps(pins).encode()
    pin = _pin(base / "inputs.json", inputs)
    files["inputs.json"], hashes["inputs.json"] = pin.path, pin.digest
    old, new = tmp_path / "old.iso", tmp_path / "new.iso"
    media._assemble(old, target, files, hashes)

    scratch = tmp_path / "scratch"
    scratch.mkdir()
    extracted = media._extract_template(old, target, pins, inputs, scratch)
    package, manifest, sbom, rust, harness = [
        _pin(tmp_path / name, name.encode()) for name in ("new.tar.zst", "new.manifest.json", "new.sbom.json",
                                                         "rust.tar.gz", "harness.tar.gz")
    ]
    source, witness = "3" * 40, "4" * 40
    archive = {"version": "0.1.0", "source": {"emulebbTooling": {"commit": "5" * 40}}}
    new_hashes = media._rebind(target, extracted, pins, package, manifest, sbom, rust, harness,
                               source=source, harness=witness, archive=archive, directory=scratch)
    media._assemble(new, target, extracted, new_hashes)
    refreshed = json.loads(extracted["inputs.json"].read_bytes())
    assert refreshed["sourceSha"] == source and refreshed["harnessSha"] == witness
    assert refreshed["packageSha256"] == package.digest
    assert refreshed[inventory]["contract.yaml"] == hashes["contract.yaml"]
    if target == "i686":
        assert refreshed[inventory]["package.zst"] == package.digest
        assert refreshed["publicationEligible"] is False
    else:
        assert refreshed[inventory]["release/new.tar.zst"] == package.digest
        assert "release/old.tar.zst" not in refreshed[inventory]
        assert b"instance-id: emulebb-ppc64le-333333333333-" in extracted["meta-data"].read_bytes()

    check = tmp_path / "check"
    check.mkdir()
    with pytest.raises(ValueError, match="Template disc and retained inputs receipt differ"):
        media._extract_template(old, target, pins, b"changed receipt", check)
