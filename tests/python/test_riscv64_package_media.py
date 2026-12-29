import hashlib
import json
from types import SimpleNamespace

import pytest

from emule_test_harness import portable_cidata_media, portable_guest_replay, riscv64_package_media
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
        "riscv64", package, manifest.digest, source, workflow, signed_gnu_guest=True,
    ) == (metadata, manifest, sbom)
    with pytest.raises(ValueError, match="exact release archive"):
        portable_cidata_media._archive("riscv64", package, manifest.digest, source, workflow)
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    monkeypatch.setattr(portable_cidata_media, "_hosted_workflow", lambda: {**workflow, "runAttempt": "3"})
    with pytest.raises(ValueError, match="exact release archive"):
        portable_cidata_media._archive("riscv64", package, manifest.digest, source, workflow, signed_gnu_guest=True)
    monkeypatch.setattr(portable_cidata_media, "_hosted_workflow", lambda: workflow)
    assert portable_cidata_media._archive(
        "riscv64", package, manifest.digest, source, workflow, signed_gnu_guest=True,
    ) == (metadata, manifest, sbom)
    with pytest.raises(ValueError, match="archive-only receipt"):
        invalid = _pin(tmp_path / "invalid.json", {**authority, "sameRunGuestExecuted": True})
        riscv64_package_media._verified_archive(invalid, package, manifest.digest, source)


@pytest.mark.parametrize("target", ["riscv64", "ppc64le", "i686"])
def test_signed_guest_checks_stable_archive_before_storage(tmp_path, monkeypatch, target):
    from emule_test_harness import signed_gnu_package_media

    workflow = {"repository": "emulebb/emulebb-rust", "runId": "39", "runAttempt": "2", "workflowSha": "b" * 40}
    source = workflow["workflowSha"]
    triple = portable_cidata_media.GNU_TARGETS[target]
    package = _pin(tmp_path / "archive", b"fresh archive")
    authority = {
        "scope": "archive and hosted producer provenance", "target": triple, "status": "passed",
        "archiveSha256": package.digest, "manifestSha256": "a" * 64, "rustSha": source,
        "sameRunGuestExecuted": False, "publicationEligible": False, "artifactId": 5, "artifactDigest": "sha256:" + "c" * 64,
        "sbomSha256": "d" * 64, "workflow": workflow,
    }
    receipt = _pin(tmp_path / "receipt.json", authority)
    assert riscv64_package_media._verified_archive(receipt, package, "a" * 64, source, target=triple, current=workflow) == authority
    with pytest.raises(ValueError, match="archive-only receipt"):
        riscv64_package_media._verified_archive(receipt, package, "a" * 64, source, target=triple)
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    provider = riscv64_package_media if target == "riscv64" else signed_gnu_package_media
    monkeypatch.setattr(provider, "_gnu_guest_workflow", lambda *_: ({**workflow, "runAttempt": "3"}, "stable"))
    args = () if target == "riscv64" else (target,)
    with pytest.raises(ValueError, match="archive-only receipt"):
        provider.seal_capsule(*args, {"package": package, "authority": receipt}, tmp_path / "out", source,
                              "c" * 40, "a" * 64, hosted_evidence=tmp_path)


def test_hosted_storage_requires_the_scoped_builder_dispatch(tmp_path, monkeypatch):
    workflow = {"repository": "emulebb/emulebb-build", "runId": "39", "runAttempt": "2", "workflowSha": "b" * 40}
    dispatch = tmp_path / "event.json"
    selected = {"repository": {"default_branch": "trunk"}, "inputs": {"gnu_port_preflight": "riscv64-runtime"}}
    dispatch.write_text(json.dumps(selected), encoding="utf-8")
    monkeypatch.setattr(portable_cidata_media, "_hosted_workflow", lambda: workflow)
    for key, value in {
        "GITHUB_EVENT_PATH": str(dispatch), "GITHUB_EVENT_NAME": "workflow_dispatch",
        "GITHUB_REF": "refs/heads/feature/next-cycle",
        "GITHUB_REF_TYPE": "branch", "GITHUB_REF_NAME": "feature/next-cycle", "GITHUB_SHA": workflow["workflowSha"],
        "GITHUB_WORKFLOW_REF": "emulebb/emulebb-build/.github/workflows/rust-distribution-candidates.yml@refs/heads/feature/next-cycle",
    }.items():
        monkeypatch.setenv(key, value)
    assert portable_cidata_media._gnu_guest_workflow("riscv64", "a" * 40) == (workflow, "nightly")
    dispatch.write_text(json.dumps({**selected, "inputs": {"gnu_port_preflight": "riscv64-package"}}), encoding="utf-8")
    with pytest.raises(ValueError, match="exact noncanonical Builder diagnostic"):
        portable_cidata_media._gnu_guest_workflow("riscv64", "a" * 40)


@pytest.mark.parametrize(("target", "console"), [("i686", "ttyS0"), ("ppc64le", "hvc0")])
@pytest.mark.parametrize("channel", ["nightly", "stable"])
def test_hosted_gnu_replay_binds_attempt_firmware_and_direct_boot(tmp_path, monkeypatch, target, console, channel):
    stable = channel == "stable"
    workflow = {
        "repository": "emulebb/emulebb-rust" if stable else "emulebb/emulebb-build",
        "runId": "39", "runAttempt": "2", "workflowSha": "c" * 40 if stable else "b" * 40,
    }
    monkeypatch.setenv("RELEASE_VERSION", "0.1.2")
    monkeypatch.setattr(portable_cidata_media, "_gnu_guest_workflow", lambda *_: (workflow, channel))
    monkeypatch.setattr(portable_guest_replay, "_readonly_image", lambda _: True)
    parts = {name: _pin(tmp_path / name, name.encode()) for name in ("base", "initrd", "kernel", "firmware", "qemu")}
    args = SimpleNamespace(
        target=target, work_dir=tmp_path / "guest", backing_file=[], source="c" * 40, harness="d" * 40,
        package="e" * 64, manifest="f" * 64,
        **{key: (str(pin.path), pin.digest) for key, pin in parts.items()},
    )
    media = {
        "schema": "emulebb.rust.portable-replay-media/1", "target": target, "status": "verified",
        "mode": "full-smoke", "runtimeExecuted": False, "publicationEligible": False, "packageSmokeExecuted": False,
        "sourceSha": args.source, "harnessSha": args.harness, "packageSha256": args.package, "manifestSha256": args.manifest,
        "packageOrigin": "github-actions", "version": "0.1.2", "channel": channel, "packageWorkflow": workflow,
        "initramfsSha256": parts["initrd"].digest, "kernelSha256": parts["kernel"].digest,
        "firmwareSha256": parts["firmware"].digest, "profileDiskSha256": parts["base"].digest,
        "profileDiskBytes": 4, "storageProofSha256": "1" * 64, "firmwareReceiptSha256": "2" * 64,
        "packageAuthoritySha256": "3" * 64, "sbomSha256": "4" * 64,
    }
    good = _pin(tmp_path / "media.json", media)
    args.hosted_signed_gnu_receipt = (str(good.path), good.digest)
    portable_guest_replay._admit_hosted_direct_media(args, tmp_path)
    command = portable_guest_replay._qemu_command(target, parts, tmp_path / "overlay.qcow2", tmp_path / "console")
    assert command[command.index("-append") + 1] == f"console={console} rdinit=/guest-proof panic=-1"
    assert command[command.index("-bios") + 1] == str(parts["firmware"].path)
    assert command[command.index("-nic") + 1] == "none"
    assert command[command.index("-vga") + 1] == "none"
    for change in ({"packageWorkflow": {**workflow, "runAttempt": "1"}}, {"firmwareSha256": "5" * 64},
                   {"channel": "nightly" if stable else "stable"}):
        bad = _pin(tmp_path / "bad.json", {**media, **change})
        args.hosted_signed_gnu_receipt = (str(bad.path), bad.digest)
        with pytest.raises(ValueError, match="exact workflow attempt"):
            portable_guest_replay._admit_hosted_direct_media(args, tmp_path)
