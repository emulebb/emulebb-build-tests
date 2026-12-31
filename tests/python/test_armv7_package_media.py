import hashlib
import json
from pathlib import Path
import runpy
import sys
from types import SimpleNamespace

import pytest

from emule_test_harness import armv7_package_media as media
from emule_test_harness.portable_guest_receipt import read_serial_evidence


SOURCE, HARNESS = "2" * 40, "3" * 40
VERSION = "0.1.1-nightly.20261218.g22222222"
WORKFLOW = {"repository": "emulebb/emulebb-build", "runId": "42", "runAttempt": "2", "workflowSha": "4" * 40}


def test_ppc64le_full_image_checks_extraction_budget_before_sealing(monkeypatch, tmp_path, capsys):
    # The old 1 GiB guest booted storage, then failed to unpack the full 317600 KiB initial filesystem.
    image = media.InitramfsFootprint(archive_bytes=325_223_992, payload_pages=82_000, members=7_500)
    monkeypatch.setattr(media, "_assemble", lambda *args, **kwargs: image)
    output = tmp_path / "package.cpio"
    pins = {"mode": "full-smoke", "target": "ppc64le"}
    assert "armv7_boot_init.py" in media._assemble_package_capsule(output, [], {}, pins, {})
    log = capsys.readouterr().out
    assert "guestMiB=2048" in log and "archiveBytes=325223992" in log and "payloadPages=82000" in log
    monkeypatch.setattr(media, "PPC64LE_KERNEL_MEMORY_MIB", 1024)
    with pytest.raises(ValueError, match="PPC64LE initramfs.*guestMiB=1024"):
        media._assemble_package_capsule(output, [], {}, pins, {})
    assert media._assemble_package_capsule(output, [], {}, {**pins, "target": "i686"}, {})


def test_ppc64le_extraction_accounts_for_archive_rounding_and_root_inode():
    # 256 MiB minus 128 MiB kernel allowance and 32 MiB archive. Half remains for tmpfs,
    # including 32 MiB of spare space. The root itself consumes an inode.
    full = media.InitramfsFootprint(archive_bytes=32 << 20, payload_pages=4096, members=12_287)
    media._check_ppc64le_capacity(full, 256)
    for size, pages, members in ((32 << 20, 4097, 1), ((32 << 20) + 1, 4096, 1), (32 << 20, 1, 12_288)):
        with pytest.raises(ValueError, match="PPC64LE initramfs"):
            media._check_ppc64le_capacity(media.InitramfsFootprint(size, pages, members), 256)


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


@pytest.mark.parametrize(("mode", "hosted"), [
    ("profile-preflight", False), ("profile-preflight", True), ("full-smoke", False),
    ("full-smoke", True), ("regression-256", False), ("regression-256-overlap", False),
])
def test_capsule_seals_exact_original_hosted_bytes_in_local_or_same_run_modes(monkeypatch, tmp_path, selections, mode, hosted):
    package, manifest, sbom, authority = selections
    authority = _pin(tmp_path / "authority.json", json.dumps(authority).encode())
    authenticated = []
    base = [(tmp_path / "base.deb", "a" * 64, 1)]
    dependencies = [(tmp_path / "dependency.deb", "b" * 64, 1)]
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)
    monkeypatch.setattr(media, "_gnu_guest_workflow", lambda *args: authenticated.append(args) or (WORKFLOW, "nightly"))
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
    base_image = None
    if mode in media.armv7_resource_admission.REGRESSION_MODES:
        base_image = _pin(tmp_path / "profile.qcow2", b"base")
        base_image.path.chmod(0o444)
    output = tmp_path / "sealed.cpio"
    receipt = media.seal_capsule(
        mode=mode, output=output, staged_packages=authority, lock=authority, signed_boot=authority, kernel=authority,
        storage_kernel=authority, smoke_dependencies=authority, smoke_dependency_lock=authority, package=package,
        manifest_sha=manifest.digest, source=SOURCE, harness=HARNESS, rust_git=source, harness_git=harness,
        contract=contract, authority=authority, hosted=hosted, local_profile_base=base_image,
    )
    assert authenticated == ([("armv7", SOURCE)] if hosted else [])
    assert receipt["initramfsSha256"] == hashlib.sha256(b"sealed").hexdigest()
    assert receipt["packageWorkflow"] == WORKFLOW and receipt["packageOrigin"] == "github-actions"
    assert receipt["runtimeExecuted"] is receipt["packageSmokeExecuted"] is receipt["publicationEligible"] is False
    if mode in media.armv7_resource_admission.REGRESSION_MODES:
        assert receipt["mixedWorkloadExecuted"] is False
        assert receipt["resourceBudget"]["observationSeconds"] == 1800
        assert "budget/emule_test_harness/armv7_resource_admission.py" in receipt["members"]
        assert "budget/emule_test_harness/rust_cgroup_budget.py" in receipt["members"]


@pytest.mark.parametrize("fault", ["smoke", "hosted", "artifact"])
def test_separate_workstream_contract_cannot_substitute_in_distribution_media(tmp_path, selections, fault):
    package, manifest, _, authority = selections
    pin = _pin(tmp_path / "authority.json", json.dumps(authority).encode())
    with pytest.raises(ValueError, match="local development overlap regression"):
        media.seal_capsule(
            mode="full-smoke" if fault != "artifact" else "regression-256-overlap",
            output=tmp_path / "sealed.cpio", staged_packages=pin, lock=pin, signed_boot=pin, kernel=pin,
            storage_kernel=pin, smoke_dependencies=pin, smoke_dependency_lock=pin, package=package,
            manifest_sha=manifest.digest, source=SOURCE, harness=HARNESS, rust_git=pin, harness_git=pin,
            contract=pin, authority=pin if fault != "smoke" else None, hosted=fault == "hosted",
            local_profile_base=pin, workstream_contract=pin,
        )


def test_armv7_stable_rejects_diagnostic_or_retained_authority(monkeypatch, tmp_path, selections):
    package, manifest, _, diagnostic = selections
    workflow = {**WORKFLOW, "repository": "emulebb/emulebb-rust", "workflowSha": SOURCE}
    monkeypatch.setattr(media, "_gnu_guest_workflow", lambda *_: (workflow, "stable"))

    def authority(document, hosted=True):
        pin = _pin(tmp_path / "authority.json", json.dumps(document).encode())
        return media._authority(pin, SOURCE, package, manifest.digest, hosted=hosted)

    stable = {**diagnostic, "channel": "stable", "workflow": workflow, "version": "0.1.2"}
    assert authority(stable) == stable
    for changed in (diagnostic, {**stable, "channel": "nightly"}, {**stable, "workflow": {**workflow, "runAttempt": "1"}}):
        with pytest.raises(ValueError, match="exact hosted"):
            authority(changed)
    with pytest.raises(ValueError, match="exact hosted"):
        authority(stable, hosted=False)


@pytest.mark.parametrize(("change", "error"), [
    ({"runAttempt": "3"}, "exact hosted workflow attempt"),
    ({"repository": "emulebb/emulebb-rust"}, "exact hosted artifact"),
    ({"workflowSha": "arbitrary"}, "exact hosted artifact"),
])
def test_rejects_fabricated_or_cross_attempt_hosted_authority(monkeypatch, tmp_path, selections, change, error):
    package, manifest, _, authority = selections
    authority["workflow"] = {**WORKFLOW, **change}
    authority = _pin(tmp_path / "authority.json", json.dumps(authority).encode())
    monkeypatch.setattr(media, "_gnu_guest_workflow", lambda *_: (WORKFLOW, "nightly"))
    with pytest.raises(ValueError, match=error):
        media._authority(authority, SOURCE, package, manifest.digest, hosted=True)


@pytest.mark.parametrize("target", ["armv7", "riscv64", "i686", "ppc64le"])
def test_full_guest_calls_shared_native_route_with_no_single_transfer_override(monkeypatch, tmp_path, target):
    from emule_test_harness.paths import get_required_emule_workspace_root, get_workspace_output_root

    guest = runpy.run_path(str(media._PACKAGE_INIT))["_worker"]
    args = guest.__globals__
    work = tmp_path / "profile-disk"
    work.mkdir()
    workspace, output = work / "workspace", work / "output"
    scratch = output / "scratch"
    for key, path in {"_WORKSPACE": workspace, "_OUTPUT": output, "_SCRATCH": scratch,
                      "_REPORT": output / "smoke.json", "_FAILURE_REPORT": output / "smoke-failure.json"}.items():
        monkeypatch.setitem(args, key, path)
    ownership = []
    monkeypatch.setitem(args, "os", SimpleNamespace(getuid=lambda: 1234, getgid=lambda: 1235, getgroups=list,
                                                   chown=lambda *values: ownership.append(values)))
    source_packs = []

    def checkout(label, revision, *, use_pack):
        source_packs.append((label, revision, use_pack))
        return workspace / "repos" / label

    monkeypatch.setitem(args, "_checkout", checkout)
    monkeypatch.setitem(args, "_inputs", lambda: {"sourceSha": SOURCE, "harnessSha": HARNESS, "mode": "full-smoke", "target": target,
                                                  "version": VERSION, "channel": "nightly", "packageSha256": "a" * 64})
    env = args["_provision_worker_environment"]()
    for key in ("EMULEBB_WORKSPACE_ROOT", "EMULEBB_WORKSPACE_OUTPUT_ROOT"):
        monkeypatch.setenv(key, env[key])
    assert ownership == [(path, 1234, 1235) for path in (workspace, output, scratch)]
    assert all(path.is_dir() for path in (workspace, output, scratch))
    assert get_required_emule_workspace_root() == workspace.resolve()
    assert get_workspace_output_root() == output.resolve()
    assert workspace.parent == output.parent
    assert Path(env["TMPDIR"]) == scratch

    def run(command, *, check):
        assert check is True and command[2].endswith("smoke-rust-release-package.py")
        for flag, value in (("--platform", target), ("--expected-channel", "nightly"),
                            ("--expected-source-sha", SOURCE), ("--expected-harness-sha", HARNESS),
                            ("--retained-package-sha256", "a" * 64), ("--portable-http-timeout-seconds", "20")):
            assert command[command.index(flag) + 1] == value
        assert "--local-portable-single-transfer" not in command
        assert ("--armv7-delivery-diagnostics" in command) == (target == "armv7")
        reports = {Path(command[command.index(flag) + 1]).resolve() for flag in ("--report-path", "--failure-report-path")}
        assert reports == {output.resolve() / "smoke.json", output.resolve() / "smoke-failure.json"}
        assert all(path.is_relative_to(get_workspace_output_root()) and not path.exists() for path in reports)
        assert Path(command[2]).is_relative_to(get_required_emule_workspace_root())
        assert Path(command[command.index("--rust-repo") + 1]).is_relative_to(get_required_emule_workspace_root())

    monkeypatch.setitem(args, "subprocess", SimpleNamespace(run=run))
    guest()
    uses_pack = target in {"i686", "ppc64le"}
    assert source_packs == [("rust", SOURCE, uses_pack), ("harness", HARNESS, uses_pack)]


@pytest.mark.parametrize("failed", [False, True])
@pytest.mark.parametrize(("target", "exit_marker"), [
    ("armv7", "EMULEBB_GUEST_TEST_EXIT"),
    ("i686", "EMULEBB_I686_ARTIFACT_PROBE_EXIT"),
    ("ppc64le", "EMULEBB_PPC64LE_TEST_EXIT"),
])
def test_guest_frames_the_raw_shared_report_without_rewriting_it(tmp_path, capsys, failed, target, exit_marker):
    emit = runpy.run_path(str(media._PACKAGE_INIT))["_emit"]
    schema = "emulebb.rust.package-smoke-failure/1" if failed else "emulebb.rust.package-smoke/3"
    report = {"schema": schema, "sourceSha": SOURCE, "harnessSha": HARNESS}
    path = tmp_path / "smoke.json"
    path.write_bytes(json.dumps(report, indent=3).encode())
    emit(path, target)
    raw = capsys.readouterr().out.encode("ascii") + f"{exit_marker}={int(failed)}\nreboot: Power down\n".encode()
    evidence = read_serial_evidence(target, raw)
    assert evidence["guestReport"] == report and evidence["guestExit"] == int(failed)


@pytest.mark.parametrize("failure", [None, "bad-path", "partial-capsule"])
def test_local_cli_publishes_complete_media_and_releases_rejected_lease(monkeypatch, tmp_path, failure):
    workspace, managed, volume = (tmp_path / name for name in ("workspace", "managed", "volume"))
    for directory in (workspace, managed, volume):
        directory.mkdir()
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)
    monkeypatch.setattr(media, "configured_volume", lambda **_: volume)
    monkeypatch.setattr(media, "get_required_emule_workspace_root", lambda: workspace)
    monkeypatch.setattr(media, "get_workspace_output_root", lambda: managed)
    normal = _pin(managed / "input", b"verified")
    disk = _pin(volume / "disk-input", b"verified disk input")
    outside = _pin(workspace / "outside", b"unmanaged")
    output, receipt = volume / "output.cpio", managed / "receipt.json"
    args = ["armv7_package_media", "--mode", "full-smoke", "--source-sha", SOURCE, "--harness-sha", HARNESS,
            "--manifest-sha256", "9" * 64, "--output", str(output), "--receipt", str(receipt)]
    for flag in ("staged-packages", "lock", "signed-boot", "kernel", "storage-kernel", "smoke-dependencies",
                 "smoke-dependency-lock", "package", "rust-git", "harness-git", "contract", "local-profile-base"):
        pin = disk if flag in {"kernel", "local-profile-base"} else normal
        if failure == "bad-path" and flag == "lock":
            pin = outside
        args.extend((f"--{flag}", str(pin.path), pin.digest))
    monkeypatch.setattr(sys, "argv", args)
    lease = volume / ".emulebb-guest-volume.lease"

    def seal(**inputs):
        assert failure != "bad-path"
        staged = inputs["output"]
        assert staged.is_relative_to(lease) and not output.exists()
        staged.write_bytes(b"capsule")
        if failure == "partial-capsule":
            raise ValueError("broken fixture after capsule creation")
        return {"status": "verified"}

    monkeypatch.setattr(media, "seal_capsule", seal)
    if failure:
        with pytest.raises(ValueError, match="capsule inputs" if failure == "bad-path" else "broken fixture"):
            media.main()
        assert not output.exists() and not receipt.exists()
    else:
        media.main()
        assert output.read_bytes() == b"capsule"
        assert json.loads(receipt.read_bytes()) == {"status": "verified"}
    assert not lease.exists()
