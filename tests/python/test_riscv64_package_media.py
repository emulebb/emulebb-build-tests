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
        "riscv64", package, manifest.digest, source, workflow, riscv64_builder_diagnostic=True,
    ) == (metadata, manifest, sbom)
    with pytest.raises(ValueError, match="exact release archive"):
        portable_cidata_media._archive("riscv64", package, manifest.digest, source, workflow)
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    monkeypatch.setattr(portable_cidata_media, "_hosted_workflow", lambda: {**workflow, "runAttempt": "3"})
    with pytest.raises(ValueError, match="exact release archive"):
        portable_cidata_media._archive("riscv64", package, manifest.digest, source, workflow, riscv64_builder_diagnostic=True)
    monkeypatch.setattr(portable_cidata_media, "_hosted_workflow", lambda: workflow)
    assert portable_cidata_media._archive(
        "riscv64", package, manifest.digest, source, workflow, riscv64_builder_diagnostic=True,
    ) == (metadata, manifest, sbom)
    with pytest.raises(ValueError, match="archive-only receipt"):
        invalid = _pin(tmp_path / "invalid.json", {**authority, "sameRunGuestExecuted": True})
        riscv64_package_media._verified_archive(invalid, package, manifest.digest, source)


def test_hosted_storage_requires_the_scoped_builder_dispatch(tmp_path, monkeypatch):
    workflow = {"repository": "emulebb/emulebb-build", "runId": "39", "runAttempt": "2", "workflowSha": "b" * 40}
    dispatch = tmp_path / "event.json"
    selected = {"repository": {"default_branch": "trunk"}, "inputs": {"gnu_port_preflight": "riscv64-runtime"}}
    dispatch.write_text(json.dumps(selected), encoding="utf-8")
    monkeypatch.setattr(riscv64_package_media, "_hosted_workflow", lambda: workflow)
    for key, value in {
        "GITHUB_EVENT_PATH": str(dispatch), "GITHUB_EVENT_NAME": "workflow_dispatch",
        "GITHUB_REF_TYPE": "branch", "GITHUB_REF_NAME": "feature/next-cycle", "GITHUB_SHA": workflow["workflowSha"],
        "GITHUB_WORKFLOW_REF": "emulebb/emulebb-build/.github/workflows/rust-distribution-candidates.yml@refs/heads/feature/next-cycle",
    }.items():
        monkeypatch.setenv(key, value)
    assert riscv64_package_media._diagnostic_workflow() == workflow
    dispatch.write_text(json.dumps({**selected, "inputs": {"gnu_port_preflight": "riscv64-package"}}), encoding="utf-8")
    with pytest.raises(ValueError, match="exact noncanonical Builder diagnostic"):
        riscv64_package_media._diagnostic_workflow()
