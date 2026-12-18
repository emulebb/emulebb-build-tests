import hashlib
import json

import pytest

from emule_test_harness import portable_cidata_media, riscv64_package_media
from emule_test_harness.portable_guest_replay import Input


def _pin(path, content):
    raw = json.dumps(content).encode() if isinstance(content, dict) else content
    path.write_bytes(raw)
    return Input(path, hashlib.sha256(raw).hexdigest())


def test_local_replay_preserves_exact_builder_archive_scope(tmp_path, monkeypatch):
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)
    source = "a" * 40
    workflow = {"repository": "emulebb/emulebb-build", "runId": "39", "runAttempt": "2", "workflowSha": "b" * 40}
    version = "0.1.1-nightly.20261218.gaaaaaaaa"
    stem = f"emulebb-rust-v{version}-linux-riscv64-gnu"
    package = _pin(tmp_path / f"{stem}.tar.zst", b"unchanged package")
    sbom = _pin(tmp_path / f"{stem}.sbom.spdx.json", b"unchanged SBOM")
    metadata = {
        "schema": "emulebb.rust.package/2", "version": version, "target": "riscv64gc-unknown-linux-gnu",
        "platform": "linux-riscv64-gnu", "source": {"emulebbRust": {"commit": source}}, "sourceDirty": False,
        "origin": "github-actions", "channel": "nightly", "workflow": workflow,
        "asset": package.path.name, "sha256": package.digest, "sbom": sbom.path.name, "sbomSha256": sbom.digest,
    }
    manifest = _pin(tmp_path / (package.path.name + ".manifest.json"), metadata)
    authority = {
        "scope": "archive and hosted producer provenance", "target": "riscv64gc-unknown-linux-gnu", "status": "passed",
        "archiveSha256": package.digest, "manifestSha256": manifest.digest, "rustSha": source,
        "sameRunGuestExecuted": False, "publicationEligible": False, "artifactId": 5, "artifactDigest": "sha256:" + "c" * 64,
        "sbomSha256": sbom.digest, "workflow": workflow,
    }
    receipt = _pin(tmp_path / "receipt.json", authority)
    assert riscv64_package_media._verified_archive(receipt, package, manifest.digest, source) == authority
    assert portable_cidata_media._archive(
        "riscv64", package, manifest.digest, source, workflow, local_riscv64_archive=True,
    ) == (metadata, manifest, sbom)
    with pytest.raises(ValueError, match="exact release archive"):
        portable_cidata_media._archive("riscv64", package, manifest.digest, source, workflow)
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    with pytest.raises(ValueError, match="exact release archive"):
        portable_cidata_media._archive("riscv64", package, manifest.digest, source, workflow, local_riscv64_archive=True)
    with pytest.raises(ValueError, match="archive-only receipt"):
        invalid = _pin(tmp_path / "invalid.json", {**authority, "sameRunGuestExecuted": True})
        riscv64_package_media._verified_archive(invalid, package, manifest.digest, source)
