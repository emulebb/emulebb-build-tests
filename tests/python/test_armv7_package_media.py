import hashlib
import json
from pathlib import Path
import runpy
from types import SimpleNamespace

import pytest

from emule_test_harness import armv7_package_media as media
from emule_test_harness.portable_guest_receipt import read_serial_evidence


SOURCE, HARNESS = "2" * 40, "3" * 40
VERSION = "0.1.1-nightly.20261218.g22222222"
WORKFLOW = {"repository": "emulebb/emulebb-build", "runId": "42", "runAttempt": "2", "workflowSha": "4" * 40}


def _pin(path, raw):
    path.write_bytes(raw)
    return media.Input(path, hashlib.sha256(raw).hexdigest())


@pytest.fixture
def selections(tmp_path):
    package = _pin(tmp_path / f"emulebb-rust-v{VERSION}-linux-armv7-gnu.tar.zst", b"test package")
    sbom = _pin(package.path.with_name(package.path.name.removesuffix(".tar.zst") + ".sbom.spdx.json"), b"test sbom")
    manifest = _pin(package.path.with_name(package.path.name + ".manifest.json"), json.dumps({
        "schema": "emulebb.rust.package/2", "version": VERSION, "target": "armv7-unknown-linux-gnueabihf",
        "platform": "linux-armv7-gnu", "source": {"emulebbRust": {"commit": SOURCE}},
        "sourceDirty": False, "origin": "github-actions", "channel": "nightly", "workflow": WORKFLOW,
        "asset": package.path.name, "sha256": package.digest, "sbom": sbom.path.name, "sbomSha256": sbom.digest,
    }).encode())
    authority = {
        "schema": media._AUTHORITY_SCHEMA, "origin": "github-actions", "sourceSha": SOURCE,
        "workflow": WORKFLOW, "channel": "nightly", "version": VERSION, "packageSha256": package.digest,
        "manifestSha256": manifest.digest, "sbomSha256": sbom.digest, "artifactId": 7, "artifactSha256": "8" * 64,
        "publicationEligible": False,
    }
    return package, manifest, sbom, authority


@pytest.mark.parametrize("mode", ["profile-preflight", "full-smoke"])
@pytest.mark.parametrize("hosted", [False, True])
def test_capsule_seals_exact_original_hosted_bytes_in_local_or_same_run_modes(monkeypatch, tmp_path, selections, mode, hosted):
    package, manifest, sbom, authority = selections
    authority = _pin(tmp_path / "authority.json", json.dumps(authority).encode())
    authenticated = []
    base = [(tmp_path / "base.deb", "a" * 64, 1)]
    dependencies = [(tmp_path / "dependency.deb", "b" * 64, 1)]
    monkeypatch.setattr(media, "_hosted_workflow", lambda: authenticated.append(True) or WORKFLOW)
    monkeypatch.setattr(media, "_package_pins", lambda *_: base)
    monkeypatch.setattr(media, "_smoke_dependency_pins", lambda *_: dependencies)
    monkeypatch.setattr(media, "_storage_modules", lambda *_: {"ext4": b"module"})

    def assemble(output, packages, init, modules, *, qualification_files):
        assert packages == [*base, *dependencies] and modules == {"ext4": b"module"}
        assert init.startswith(b"#!/usr/bin/python3.13\n")
        pins = json.loads(qualification_files["inputs.json"])
        assert pins["mode"] == mode and pins["sourceSha"] == SOURCE and pins["harnessSha"] == HARNESS
        assert pins["files"].keys() == qualification_files.keys() - {"inputs.json"}
        assert all(hashlib.sha256(qualification_files[name]).hexdigest() == digest
                   for name, digest in pins["files"].items())
        assert qualification_files[f"release/{package.path.name}"] == b"test package"
        assert qualification_files[f"release/{sbom.path.name}"] == b"test sbom"
        output.write_bytes(b"sealed")

    monkeypatch.setattr(media, "_assemble", assemble)
    source = _pin(tmp_path / "rust-git.tar.gz", b"rust")
    harness = _pin(tmp_path / "harness-git.tar.gz", b"harness")
    contract = _pin(tmp_path / "contract.yaml", b"contract")
    output = tmp_path / "sealed.cpio"
    receipt = media.seal_capsule(
        mode=mode, output=output, staged_packages=authority, lock=authority, signed_boot=authority, kernel=authority,
        storage_kernel=authority, smoke_dependencies=authority, smoke_dependency_lock=authority, package=package,
        manifest_sha=manifest.digest, source=SOURCE, harness=HARNESS, rust_git=source, harness_git=harness,
        contract=contract, authority=authority, hosted=hosted,
    )
    assert bool(authenticated) is hosted
    assert receipt["initramfsSha256"] == hashlib.sha256(b"sealed").hexdigest()
    assert receipt["packageWorkflow"] == WORKFLOW and receipt["packageOrigin"] == "github-actions"
    assert receipt["runtimeExecuted"] is receipt["packageSmokeExecuted"] is receipt["publicationEligible"] is False


@pytest.mark.parametrize(("change", "error"), [
    ({"runAttempt": "3"}, "exact hosted workflow attempt"),
    ({"repository": "emulebb/emulebb-rust"}, "exact Builder diagnostic artifact"),
    ({"workflowSha": "arbitrary"}, "exact Builder diagnostic artifact"),
])
def test_rejects_fabricated_or_cross_attempt_hosted_authority(monkeypatch, tmp_path, selections, change, error):
    package, manifest, _, authority = selections
    authority["workflow"] = {**WORKFLOW, **change}
    authority = _pin(tmp_path / "authority.json", json.dumps(authority).encode())
    monkeypatch.setattr(media, "_hosted_workflow", lambda: WORKFLOW)
    with pytest.raises(ValueError, match=error):
        media._authority(authority, SOURCE, package, manifest.digest, hosted=True)


def test_full_guest_calls_shared_native_route_with_no_single_transfer_override(monkeypatch, tmp_path):
    guest = runpy.run_path(str(media._PACKAGE_INIT))["_worker"]
    args = guest.__globals__
    work = tmp_path / "profile-disk"
    work.mkdir()
    report = work / "smoke.json"
    monkeypatch.setitem(args, "WORK", work)
    monkeypatch.setitem(args, "_REPORT", report)
    monkeypatch.setitem(args, "os", SimpleNamespace(getuid=lambda: 1234, getgid=lambda: 1235, getgroups=list))
    monkeypatch.setitem(args, "_checkout", lambda label, revision: Path(work / label))
    monkeypatch.setitem(args, "_inputs", lambda: {"sourceSha": SOURCE, "harnessSha": HARNESS, "mode": "full-smoke",
                                                  "version": VERSION, "channel": "nightly", "packageSha256": "a" * 64})

    def run(command, *, check):
        assert check is True and command[2].endswith("smoke-rust-release-package.py")
        for flag, value in (("--platform", "armv7"), ("--expected-channel", "nightly"),
                            ("--expected-source-sha", SOURCE), ("--expected-harness-sha", HARNESS),
                            ("--retained-package-sha256", "a" * 64), ("--portable-http-timeout-seconds", "20")):
            assert command[command.index(flag) + 1] == value
        assert "--local-portable-single-transfer" not in command

    monkeypatch.setitem(args, "subprocess", SimpleNamespace(run=run))
    guest()


def test_guest_frames_the_raw_shared_report_without_rewriting_it(tmp_path, capsys):
    emit = runpy.run_path(str(media._PACKAGE_INIT))["_emit"]
    report = {"schema": "emulebb.rust.package-smoke/3", "sourceSha": SOURCE, "harnessSha": HARNESS}
    path = tmp_path / "smoke.json"
    path.write_bytes(json.dumps(report, indent=3).encode())
    emit(path)
    raw = capsys.readouterr().out.encode("ascii") + b"EMULEBB_GUEST_TEST_EXIT=0\nreboot: Power down\n"
    assert read_serial_evidence("armv7", raw)["guestReport"] == report
