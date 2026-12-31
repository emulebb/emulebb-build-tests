import argparse
import base64
from contextlib import nullcontext
import gzip
import hashlib
from io import BytesIO
import json
from pathlib import Path
import stat
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from emule_test_harness import portable_guest_replay as replay
from emule_test_harness.mechanical_guest_volume import LEASE_NAME, QEMU_CUSTODY_NAME
from emule_test_harness.script_modules import load_script_module


@pytest.mark.parametrize(
    ("target", "arguments", "expected_devices"),
    [
        ("armv7", {"kernel", "initrd"}, {"virtio-blk-device,drive=guest", "none"}),
        ("riscv64", {"kernel", "initrd", "firmware"}, {"virtio-blk-device,drive=guest", "none"}),
        ("ppc64le", {"iso"}, {"virtio-blk-pci,drive=guest,bootindex=1", "virtio-scsi-pci,id=fixture-scsi"}),
        ("s390x", {"iso"}, {"virtio-blk-ccw,drive=guest,bootindex=1", "virtio-scsi-ccw,id=fixture-scsi"}),
        ("i686", {"iso"}, {"virtio-blk-pci,drive=guest,bootindex=1", "none"}),
        ("freebsd-arm64", {"iso", "firmware"}, {"user,restrict=on,model=virtio-net-pci",
                                               "virtio-blk-pci,drive=profile"}),
    ],
)
def test_replay_uses_machine_specific_devices_and_offline_network(target, arguments, expected_devices, tmp_path):
    pins = {key: replay.Input(tmp_path / key, "0" * 64) for key in arguments | {"qemu"}}
    command = replay._qemu_command(target, pins, tmp_path / "fresh,overlay", tmp_path / "log", tmp_path / "profile")
    assert expected_devices <= set(command)
    assert any("fresh,,overlay" in argument for argument in command)
    assert "-no-reboot" in command
    assert command[command.index("-display") + 1] == "none"
    assert command[command.index("-vga") + 1] == "none"


@pytest.mark.parametrize(("target", "kernel_boot", "memory"), [
    ("ppc64le", True, 2048),
    ("ppc64le", False, 1024),
    ("i686", True, 1536),
    ("armv7", True, 1024),
])
def test_replay_memory_depends_on_target_and_boot_media(tmp_path, target, kernel_boot, memory):
    media = {"kernel", "initrd", "firmware"} if kernel_boot else {"iso"}
    pins = {key: replay.Input(tmp_path / key, "0" * 64) for key in media | {"qemu"}}
    command = replay._qemu_command(target, pins, tmp_path / "overlay", tmp_path / "log")
    assert command.count("-m") == 1
    assert command[command.index("-m") + 1] == str(memory)
    assert ("-initrd" in command) == kernel_boot


def test_compose_attaches_two_read_only_discs_with_restricted_uefi_boot(tmp_path):
    pins = {key: replay.Input(tmp_path / f"{key},image", "0" * 64)
            for key in ("qemu", "iso", "runtime_iso", "firmware")}
    command = replay._qemu_command("arm64-compose", pins, tmp_path / "overlay", tmp_path / "log")
    assert "virtio-blk-pci,drive=guest,bootindex=1" in command
    assert "scsi-cd,drive=fixture,bus=fixture-scsi.0" in command
    assert "scsi-cd,drive=runtime,bus=fixture-scsi.0,scsi-id=1" in command
    drives = [argument for argument in command if "media=cdrom" in argument]
    assert len(drives) == 2 and all("readonly=on" in drive and ",,image" in drive for drive in drives)
    assert command[command.index("-display") + 1] == "none"
    assert command[command.index("-vga") + 1] == "none"
    assert command[command.index("-nic") + 1] == f"user,restrict=on,model=virtio-net-pci,mac={replay.MAC},ipv6=off"
    assert not any("hostfwd" in option or "drive=profile" in option for option in command)


@pytest.mark.parametrize(("target", "accelerator", "expected_accelerator", "cpu", "machine"), [
    (replay.FREEBSD_NATIVE_TARGET, "kvm", "kvm", "host", "virt,gic-version=host"),
    (replay.FREEBSD_NATIVE_TARGET, "tcg", "tcg,thread=single", "cortex-a72", "virt,gic-version=3"),
    ("freebsd-x64-native", "tcg", "tcg,thread=multi", "max", "q35"),
])
def test_freebsd_native_selects_accelerator_and_identifies_both_writable_guest_disks(tmp_path, target, accelerator,
                                                                                     expected_accelerator, cpu, machine):
    pins = {key: replay.Input(tmp_path / key, "0" * 64) for key in ("iso", "qemu", "firmware")}
    command = replay._qemu_command(target, pins, tmp_path / "overlay", tmp_path / "log",
                                   tmp_path / "profile", tmp_path / "package,return.raw", freebsd_accelerator=accelerator)
    assert command[command.index("-accel") + 1] == expected_accelerator
    assert command[command.index("-cpu") + 1] == cpu
    assert command[command.index("-machine") + 1] == machine
    assert command[command.index("-display") + 1] == "none"
    assert command[command.index("-vga") + 1] == "none"
    assert "virtio-blk-pci,drive=profile,serial=emulebb-profile" in command
    assert "virtio-blk-pci,drive=package-return,serial=emulebb-pkg-return" in command
    assert "user,id=guest-net,restrict=on" in command
    assert "virtio-net-pci,netdev=guest-net,romfile=" in command
    assert any("id=package-return,format=raw," in arg and "package,,return.raw" in arg for arg in command)


def _pin(path, raw):
    path.write_bytes(raw)
    return replay.Input(path, hashlib.sha256(raw).hexdigest())


@pytest.mark.parametrize("fault", [None, "hosted", "writable", "other-volume", "wrong-package", "preflight-check"])
def test_local_single_transfer_requires_exact_readonly_media_and_holds_the_disk(monkeypatch, tmp_path, fault):
    workspace, output, volume = (tmp_path / name for name in ("source", "output", "disk"))
    for directory in (workspace, output, volume):
        directory.mkdir()
    base = _pin(volume / "base.qcow2", b"base")
    if fault != "writable":
        base.path.chmod(stat.S_IREAD)
    iso = _pin((tmp_path if fault == "other-volume" else volume) / "fixture.iso", b"iso")
    qemu = _pin(output / "qemu-system-ppc64", b"qemu")
    image = _pin(output / "qemu-img", b"qemu img")
    source, harness = "a" * 40, "b" * 40
    package, manifest = "c" * 64, "d" * 64
    receipt = _pin(output / "receipt.json", json.dumps({
        "schema": "emulebb.rust.portable-replay-media/1", "status": "verified", "target": "ppc64le",
        "sourceSha": source, "harnessSha": harness, "packageSha256": "e" * 64 if fault == "wrong-package" else package,
        "manifestSha256": manifest, "isoSha256": iso.digest, "smokeScope": "single-transfer",
        "runtimeExecuted": False, "publicationEligible": False,
    }).encode())
    monkeypatch.setenv("EMULEBB_MECHANICAL_VOLUME_ROOT", str(volume))
    monkeypatch.setenv("GITHUB_ACTIONS", "true" if fault == "hosted" else "false")
    monkeypatch.setattr(replay, "get_required_emule_workspace_root", lambda: workspace)
    monkeypatch.setattr(replay, "get_workspace_output_root", lambda: output)
    args = ["replay", "ppc64le", "--source", source, "--harness", harness, "--package", package, "--manifest", manifest,
            "--work-dir", str(volume / "work"), "--output-dir", str(output / "run"), "--preflight"]
    for flag, pin in (("base", base), ("iso", iso), ("qemu", qemu), ("qemu-img", image),
                      ("local-single-transfer-receipt", receipt)):
        args.extend((f"--{flag}", str(pin.path), pin.digest))
    monkeypatch.setattr(replay.sys, "argv", args)
    calls = []
    verify = replay.Input.verify

    def verify_under_lease(pin):
        assert (volume / LEASE_NAME).is_dir()
        return verify(pin)

    def report_preflight(args, *_args, **_options):
        assert args.preflight and (volume / LEASE_NAME).is_dir()
        if fault == "preflight-check":
            raise ValueError("Unreadable cold base")
        calls.append(args.target)

    monkeypatch.setattr(replay.Input, "verify", verify_under_lease)
    monkeypatch.setattr(replay, "_run", report_preflight)
    try:
        if fault is None:
            replay.main()
            assert calls == ["ppc64le"]
        elif fault == "preflight-check":
            with pytest.raises(ValueError, match="Unreadable cold base"):
                replay.main()
            assert calls == []
        else:
            with pytest.raises(SystemExit):
                replay.main()
            assert calls == []
        assert not (volume / LEASE_NAME).exists()
    finally:
        base.path.chmod(stat.S_IREAD | stat.S_IWRITE)


@pytest.mark.parametrize("failure", ["tools", "chain", "active-guest", "create", "clean", "custody-unavailable", "no-shutdown",
                                     "no-exit", "bad-serial", "qemu", "cold", "base", "cancel"])
def test_local_failed_replay_releases_lease_only_when_shutdown_and_integrity_proved(monkeypatch, tmp_path, failure):
    if failure == "active-guest" and replay.os.name != "nt":
        pytest.skip("The host-wide QEMU process guard only runs on Windows")
    workspace, output, volume = (tmp_path / name for name in ("workspace", "output", "disk"))
    for directory in (workspace, output, volume):
        directory.mkdir()
    base = _pin(volume / "base.qcow2", b"base")
    base.path.chmod(stat.S_IREAD)
    iso = _pin(volume / "fixture.iso", b"iso")
    qemu = _pin(output / "qemu-system-i386", b"qemu")
    image = _pin(output / "qemu-img", b"qemu img")
    source, harness, package, manifest = "a" * 40, "b" * 40, "c" * 64, "d" * 64
    receipt = _pin(output / "receipt.json", json.dumps({
        "schema": "emulebb.rust.portable-replay-media/1", "status": "verified", "target": "i686",
        "sourceSha": source, "harnessSha": harness, "packageSha256": package, "manifestSha256": manifest,
        "isoSha256": iso.digest, "smokeScope": "single-transfer", "runtimeExecuted": False, "publicationEligible": False,
    }).encode())
    report = output / "runtime"
    args = ["replay", "i686", "--source", source, "--harness", harness, "--package", package, "--manifest", manifest,
            "--work-dir", str(volume / "work"), "--output-dir", str(report)]
    for flag, pin in (("base", base), ("iso", iso), ("qemu", qemu), ("qemu-img", image),
                      ("local-single-transfer-receipt", receipt)):
        args.extend((f"--{flag}", str(pin.path), pin.digest))
    lease = volume / LEASE_NAME
    monkeypatch.setenv("EMULEBB_MECHANICAL_VOLUME_ROOT", str(volume))
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)
    monkeypatch.setattr(replay.sys, "argv", args)
    monkeypatch.setattr(replay, "get_required_emule_workspace_root", lambda: workspace)
    monkeypatch.setattr(replay, "get_workspace_output_root", lambda: output)
    def check_chain(*_args):
        assert lease.is_dir()
        if failure == "chain":
            raise ValueError("Cold base rejected")
        return {}

    def check_tools(*_args):
        assert lease.is_dir()
        if failure == "tools":
            raise ValueError("QEMU tool rejected")

    def check_output(*_args, **_kwargs):
        return '"qemu-system-i386.exe","4321"' if failure == "active-guest" else ""

    def create_overlay(*_args, **_kwargs):
        assert lease.is_dir()
        if failure == "create":
            raise RuntimeError("Overlay creation failed after mutation began")

    monkeypatch.setattr(replay, "_checked_chain", check_chain)
    monkeypatch.setattr(replay, "_confirmed_tools", check_tools)
    monkeypatch.setattr(replay, "_cold_check", lambda *_args: {"commandExit": 0, "check-errors": int(failure == "cold")})
    monkeypatch.setattr(replay.subprocess, "check_output", check_output)
    monkeypatch.setattr(replay.subprocess, "run", create_overlay)

    def record_custody(owned_lease, pid, command, media):
        assert owned_lease == lease and pid == 1234
        assert media == [base.path, iso.path, volume / "work" / "guest.qcow2"]
        assert "-drive" in command
        if failure == "custody-unavailable":
            raise RuntimeError("Cannot inspect QEMU process ownership")
        path = lease / QEMU_CUSTODY_NAME
        path.write_text("exact active custody", encoding="ascii")
        return path

    monkeypatch.setattr(replay, "record_windows_qemu_custody", record_custody)

    class FakeProcess:
        pid = 1234
        returncode = int(failure == "qemu")

        def __enter__(self):
            assert lease.is_dir()
            terminal = b"[   24.190231] emulebb-guest-probe[385]: EMULEBB_I686_ARTIFACT_PROBE_EXIT=1\n"
            poweroff = b"[   26.804801] reboot: Power down\n"
            (report / "guest-console.log").write_bytes(
                (b"" if failure == "no-exit" else terminal)
                + (terminal if failure == "bad-serial" else b"")
                + (b"" if failure == "no-shutdown" else poweroff),
            )
            if failure == "base":
                base.path.chmod(stat.S_IREAD | stat.S_IWRITE)
                base.path.write_bytes(b"mutable base violation")
            return self

        def __exit__(self, *_args):
            pass

        def poll(self):
            return None if failure == "cancel" else self.returncode

        kill = Mock()
        wait = Mock()

    process = FakeProcess()
    monkeypatch.setattr(replay.subprocess, "Popen", lambda *_args, **_kwargs: process)
    monkeypatch.setattr(replay, "sleep", Mock(side_effect=KeyboardInterrupt))
    try:
        if failure in {"tools", "chain", "active-guest", "create"}:
            error, message = {
                "tools": (ValueError, "QEMU tool rejected"),
                "chain": (ValueError, "Cold base rejected"),
                "active-guest": (RuntimeError, "Wait for the running QEMU guest"),
                "create": (RuntimeError, "Overlay creation failed"),
            }[failure]
            with pytest.raises(error, match=message):
                replay.main()
            assert lease.exists() is (failure == "create")
            assert (volume / "work").exists() is (failure == "create")
            assert not (report / "runtime-exit.json").exists()
            return
        clean = failure in {"clean", "custody-unavailable"}
        recorded = replay.os.name == "nt" and failure != "custody-unavailable"
        if failure == "cancel":
            with pytest.raises(KeyboardInterrupt):
                replay.main()
            process.kill.assert_called_once_with()
            process.wait.assert_called_once_with(timeout=20)
            assert lease.is_dir()
            assert (lease / QEMU_CUSTODY_NAME).exists() is recorded
            assert not (report / "runtime-exit.json").exists()
            return
        message = "guest failed with exit 1 and shut down cleanly" if clean else "did not complete"
        with pytest.raises(RuntimeError, match=message):
            replay.main()
        outcome = json.loads((report / "runtime-exit.json").read_bytes())
        assert outcome["timeout"] is False
        assert outcome.get("cleanGuestFailure", False) is clean
        assert lease.exists() is not clean
        assert (lease / QEMU_CUSTODY_NAME).exists() is (not clean and recorded)
        assert outcome.get("exactQemuCustodyRecorded", False) is recorded
        assert not (report / "package-smoke.json").exists()
    finally:
        base.path.chmod(stat.S_IREAD | stat.S_IWRITE)


@pytest.mark.parametrize(("target", "fault"), [
    ("armv7", None), ("armv7", "profile"), ("armv7", "size"), ("armv7", "backing"),
    ("riscv64", None), ("riscv64", "firmware"), ("riscv64", "signed-boot"),
    ("armv7", "admission"), ("armv7", "admission-entrypoint"), ("armv7", "admission-scope"),
    ("riscv64", "admission-target"),
    ("armv7", "diagnostic"), ("armv7", "diagnostic-profile"), ("armv7", "diagnostic-scope"),
    ("armv7", "diagnostic-storage"), ("armv7", "diagnostic-origin"), ("riscv64", "diagnostic-target"),
    ("armv7", "overlap"), ("armv7", "overlap-scope"),
])
def test_local_initramfs_replay_requires_staged_profile_and_signed_boot(monkeypatch, tmp_path, target, fault):
    workspace, output, volume = (tmp_path / name for name in ("source", "output", "disk"))
    for directory in (workspace, output, volume):
        directory.mkdir()
    base = _pin(volume / "base.qcow2", b"base")
    base.path.chmod(stat.S_IREAD)
    kernel = _pin(volume / "kernel", b"kernel")
    firmware = _pin(volume / "firmware", b"firmware") if target == "riscv64" else None
    initrd = _pin(volume / "initrd", b"initrd")
    source, harness, package, manifest = "a" * 40, "b" * 40, "c" * 64, "d" * 64
    document = {
        "schema": "emulebb.rust.portable-replay-media/1", "status": "verified", "target": target,
        "sourceSha": source, "harnessSha": harness, "packageSha256": package, "manifestSha256": manifest,
        "initramfsSha256": initrd.digest, "smokeScope": "single-transfer", "bootImageSha256": kernel.digest,
        "profileDiskSha256": "e" * 64 if fault == "profile" else base.digest,
        "profileDiskBytes": 5 if fault == "size" else 4, "signedBootReceiptSha256": "f" * 64,
        "runtimeExecuted": False, "publicationEligible": False,
    }
    if fault == "signed-boot":
        del document["signedBootReceiptSha256"]
    admission = bool(fault and fault.startswith("admission"))
    diagnostic = bool(fault and fault.startswith("diagnostic"))
    overlap = bool(fault and fault.startswith("overlap"))
    if admission and fault != "admission-scope":
        document["smokeScope"] = replay.armv7_resource_admission.MEDIA_SCOPE
        if fault != "admission-entrypoint":
            document["members"] = {replay.armv7_resource_admission.GUEST_ENTRYPOINT: "a" * 64}
    if diagnostic or overlap:
        document.update(
            mode="profile-preflight" if fault == "diagnostic-scope" else "full-smoke",
            packageSmokeExecuted=False, kernelSha256=kernel.digest, smokeDependenciesReceiptSha256="f" * 64,
            sbomSha256="a" * 64, packageOrigin="github-actions",
            channel="stable" if fault == "diagnostic-origin" else "nightly",
            storageKernelReceiptSha256="invalid" if fault == "diagnostic-storage" else "d" * 64,
            profileDiskSha256="a" * 64 if fault == "diagnostic-profile" else base.digest,
        )
    if overlap:
        admission_module = replay.armv7_resource_admission
        document.update(mode=admission_module.OVERLAP_REGRESSION_MODE if fault == "overlap" else admission_module.REGRESSION_MODE,
                        resourceBudget=admission_module.REGRESSION_BUDGET, mixedWorkloadExecuted=False)
    if firmware:
        document["firmwareSha256"] = "e" * 64 if fault == "firmware" else firmware.digest
    receipt = _pin(output / "media.json", json.dumps(document).encode())
    args = argparse.Namespace(
        target=target, base=(base.path, base.digest), kernel=(kernel.path, kernel.digest),
        firmware=(firmware.path, firmware.digest) if firmware else None, initrd=(initrd.path, initrd.digest),
        work_dir=volume / "work", source=source, harness=harness, package=package, manifest=manifest,
        local_single_transfer_receipt=None if (admission or diagnostic or overlap) else (receipt.path, receipt.digest), iso=None,
        local_armv7_resource_admission_receipt=(receipt.path, receipt.digest) if admission else None,
        local_armv7_diagnostic_receipt=(receipt.path, receipt.digest) if diagnostic else None,
        local_armv7_overlap_regression_receipt=(receipt.path, receipt.digest) if overlap else None,
        backing_file=[(base.path, base.digest)] if fault == "backing" else [],
    )
    monkeypatch.setenv("EMULEBB_MECHANICAL_VOLUME_ROOT", str(volume))
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)
    try:
        if fault and fault not in {"admission", "diagnostic", "overlap"}:
            with pytest.raises(ValueError, match="profile disk|OpenSBI|entrypoint|scope|local ARMv7|prepared storage"):
                replay._local_replay_volume(args, workspace, output)
        else:
            assert replay._local_replay_volume(args, workspace, output) == volume
            if admission:
                pins = {"qemu": initrd, "initrd": initrd, "kernel": kernel}
                normal = replay._qemu_command(target, pins, volume / "overlay", output / "serial")
                capability = replay._qemu_command(target, pins, volume / "overlay", output / "serial",
                                                  armv7_admission=True)
                assert "rdinit=/guest-proof" in normal[-1]
                assert "rdinit=/qualification-inputs/armv7-resource-admission.pyz" in capability[-1]
    finally:
        base.path.chmod(stat.S_IREAD | stat.S_IWRITE)


def test_local_replay_admits_only_its_exact_single_transfer_scope():
    source, harness, package, manifest = "a" * 40, "b" * 40, "c" * 64, "d" * 64
    partial = {"state": "stopped", "verifiedBytes": 9 * 1024**2}
    asset = {"assetSha256": package, "packageManifestSha256": manifest, "appSourceRevision": source,
             "restStatus": True, "unauthenticatedStatus": 401, "webuiAssets": 2, "gracefulShutdown": True,
             "appChannel": "development", "localDownload": {
                 "payload": {"sha256": "f" * 64, "sizeBytes": 12 * 1024**2},
                 "delivery": {"state": "completed", "deliveredSha256": "f" * 64, "completedBytes": 12 * 1024**2},
                 "retainedCompletedJob": True, "gracefulShutdowns": 3,
                 "partialRestart": {"before": partial, "after": partial, "sameProfile": True, "sameBinary": True},
             }}
    report = {"sourceSha": source, "harnessSha": harness, "status": "passed", "runtimeExecution": "native",
              "schema": "emulebb.rust.portable-single-transfer/1", "publicationEligible": False,
              "origin": "local-development", "workflow": None, "platform": "linux-ppc64le-gnu", "results": [asset]}
    replay._require_package_identity("ppc64le", {"harnessReport": report}, source, harness, package, manifest,
                                     local_single_transfer=True)
    with pytest.raises(ValueError, match="required lifecycle"):
        replay._require_package_identity("ppc64le", report, source, harness, package, manifest)
    asset["localDownload"]["delivery"]["deliveredSha256"] = "e" * 64
    with pytest.raises(ValueError, match="single-transfer and restart"):
        replay._require_package_identity("ppc64le", report, source, harness, package, manifest,
                                         local_single_transfer=True)


@pytest.mark.parametrize("fault", [None, "hosted-execution", "sbom", "sparse", "direct-unowned", "parallel-unowned"])
def test_armv7_local_diagnostic_keeps_hosted_package_and_local_runtime_separate(fault):
    media = {"packageOrigin": "github-actions", "channel": "nightly", "sbomSha256": "a" * 64}
    asset = {
        "appChannel": "nightly",
        "sbomSha256": "b" * 64 if fault == "sbom" else media["sbomSha256"],
        "portableAbi": {"sparseLargeFile": {"offsetBytes": 4096 if fault == "sparse" else 2**32 + 4096}},
        "localDownload": {"delivery": {"deliveryOwnership": "unowned" if fault == "direct-unowned" else "owned"}},
        "parallelDownloads": {"deliveries": [
            {"deliveryOwnership": "unowned" if fault == "parallel-unowned" and index == 1 else "owned"}
            for index in range(16)
        ]},
    }
    report = {
        "schema": "emulebb.rust.package-smoke/3",
        "origin": "github-actions" if fault == "hosted-execution" else "local-development",
        "workflow": None,
        "results": [asset],
    }
    if fault is None:
        replay._require_local_armv7_report(report, media)
    else:
        with pytest.raises(ValueError, match="ARMv7 local diagnostic"):
            replay._require_local_armv7_report(report, media)


@pytest.mark.parametrize("fault", [None, "wrong-digest", "wrong-readback", "oversize", "insecure", "existing", "hosted"])
def test_ppc64le_base_intake_is_exact_readonly_and_does_not_overwrite(monkeypatch, tmp_path, fault):
    workspace, output, volume = (tmp_path / name for name in ("workspace", "output", "volume"))
    for directory in (workspace, output, volume):
        directory.mkdir()
    work_dir, reports = volume / "ppc64le", output / "report"
    contents = b"pinned PPC64LE base image"
    expected_sha = hashlib.sha512(contents).hexdigest()
    monkeypatch.setattr(replay, "PPC64LE_BASE_SIZE", len(contents))
    monkeypatch.setattr(replay, "PPC64LE_BASE_SHA512", expected_sha)
    monkeypatch.setenv("GITHUB_ACTIONS", "true" if fault == "hosted" else "false")
    monkeypatch.setenv("EMULEBB_MECHANICAL_VOLUME_ROOT", str(volume))
    if fault == "existing":
        work_dir.mkdir()
        (work_dir / replay.PPC64LE_BASE_NAME).write_bytes(b"preserved")
    calls = []

    class Response(BytesIO):
        def geturl(self):
            return "http://fixture.invalid/image" if fault == "insecure" else "https://fixture.invalid/image"

    def open_response(url, *, timeout):
        assert url == replay.PPC64LE_BASE_URL and timeout == 90
        assert (volume / LEASE_NAME).is_dir()
        calls.append(url)
        if fault == "wrong-digest":
            return Response(b"x" * len(contents))
        return Response(contents + (b"x" if fault == "oversize" else b""))

    monkeypatch.setattr(replay, "urlopen", open_response)
    if fault == "wrong-readback":
        monkeypatch.setattr(replay, "file_sha256", lambda _file: "0" * 64)
    if fault is not None:
        with pytest.raises(ValueError):
            replay._intake_ppc64le_base(work_dir, reports, workspace)
        assert not reports.exists()
        if fault in {"existing", "hosted"}:
            assert calls == []
        if fault == "existing":
            assert (work_dir / replay.PPC64LE_BASE_NAME).read_bytes() == b"preserved"
        else:
            assert not work_dir.exists()
    else:
        receipt = replay._intake_ppc64le_base(work_dir, reports, workspace)
        data = json.loads(receipt.read_text(encoding="utf-8"))
        archive = work_dir / data["file"]
        try:
            assert data["sha512"] == expected_sha and data["sha256"] == hashlib.sha256(contents).hexdigest()
            assert data["status"] == "verified" and data["readOnly"] is True
            assert archive.read_bytes() == contents and replay._readonly_image(archive)
        finally:
            archive.chmod(stat.S_IREAD | stat.S_IWRITE)
    assert not (volume / LEASE_NAME).exists()


def _native_identity():
    return {
        "sourceSha": "a" * 40, "harnessSha": "b" * 40, "builderSha": "c" * 40, "toolingSha": "d" * 40,
        "stageSha256": "1" * 64, "pkgManifestSha256": "2" * 64, "pkgToolSha256": "3" * 64,
        "daemonSha256": "4" * 64, "nativeFilename": "emulebb-rust-0.1.0.pkg",
        "version": "0.1.0", "channel": "stable",
    }


def test_freebsd_upgrade_waits_for_package_add_before_bounded_verification(tmp_path, monkeypatch):
    from emule_test_harness import bsd_native_upgrade

    guest = load_script_module("freebsd_native_upgrade_guest", "freebsd-native-upgrade-guest.py")
    monkeypatch.setattr(guest, "sys", SimpleNamespace(path=[], stderr=None))
    monkeypatch.setattr(guest, "os", SimpleNamespace(environ={}))
    (tmp_path / "inputs.json").write_text(json.dumps(_native_identity()), encoding="utf-8")
    (tmp_path / "upgrade-baseline.json").write_text("{}", encoding="utf-8")
    package = tmp_path / "candidate.pkg"
    calls = []

    def upgrade(inputs, install, *, stage):
        install(inputs.candidate)
        return {}

    def run(command, *, env, check, stdout, timeout=None):
        assert check and env["ASSUME_ALWAYS_YES"] == "yes"
        calls.append((command[3:], timeout))

    monkeypatch.setattr(guest, "subprocess", SimpleNamespace(run=run))
    monkeypatch.setattr(bsd_native_upgrade, "prove_native_upgrade", upgrade)
    guest.prove_upgrade(tmp_path, tmp_path, package)
    assert calls == [(["add", "-fq", str(package)], None), (["check", "-s", "emulebb-rust"], 60)]


@pytest.mark.parametrize("architecture", ["arm64", "x64"])
def test_freebsd_native_replay_binds_exact_disc_boot_image_and_architecture(tmp_path, architecture):
    pins = {name: _pin(tmp_path / name, name.encode()) for name in ("iso", "base")}
    target = f"freebsd-{architecture}-native"
    receipt = {**_native_identity(), "schema": f"emulebb.rust.freebsd-{architecture}-native-replay-media/1",
               "target": target, "status": "verified", "publicationEligible": False,
               "runtimeExecuted": False, "isoSha256": pins["iso"].digest, "bootImageSha256": pins["base"].digest}
    pins["native_media_receipt"] = _pin(tmp_path / "media.json", json.dumps(receipt).encode())
    assert replay._freebsd_native_media(pins, target) == receipt
    with pytest.raises(ValueError, match="exact sealed disc and boot image"):
        replay._freebsd_native_media({**pins, "base": _pin(tmp_path / "different", b"different image")}, target)
    other = "freebsd-x64-native" if architecture == "arm64" else replay.FREEBSD_NATIVE_TARGET
    with pytest.raises(ValueError, match="exact sealed disc and boot image"):
        replay._freebsd_native_media(pins, other)


@pytest.mark.parametrize("failure", [None, "poweroff", "guest-exit", "qemu-exit", "cold-check", "base-changed", "receipt", "abort"])
@pytest.mark.parametrize(("architecture", "cpu", "accelerator"), [
    ("arm64", "aarch64", "kvm"), ("arm64", "aarch64", "tcg"),
    ("x64", "amd64", "kvm"), ("x64", "amd64", "tcg"),
])
def test_freebsd_native_reads_return_only_after_host_and_guest_lifecycle(
    monkeypatch, tmp_path, failure, architecture, cpu, accelerator,
):
    args = argparse.Namespace(target=f"freebsd-{architecture}-native", preflight=False, work_dir=tmp_path / "work",
                              output_dir=tmp_path / "reports")
    media = _native_identity()
    payload = b"native package"
    package = {
        **{name: media[name] for name in ("stageSha256", "pkgManifestSha256", "pkgToolSha256")},
        "schema": "emulebb.rust.freebsd-native-guest-package/1", "file": media["nativeFilename"],
        "os": "FreeBSD", "osVersion": "15.1-RELEASE", "cpu": cpu, "byteCount": len(payload),
        "sha256": hashlib.sha256(payload).hexdigest(),
    }
    if failure == "receipt":
        package["stageSha256"] = "5" * 64
    report = {
        **{name: media[name] for name in ("sourceSha", "harnessSha", "daemonSha256")}, "packageReceipt": package,
        "schema": f"emulebb.rust.freebsd-{architecture}-native-lifecycle/1", "status": "passed", "packageInstalled": True,
        "packageVerified": True, "packageRemoved": True, "profileRetained": True,
        "lifecycle": {"appSourceRevision": media["sourceSha"], "appPlatform": architecture, "restStatus": True,
                      "appBuild": "release", "appVersion": media["version"], "appChannel": media["channel"], "status": "passed",
                      "gracefulShutdown": True, "parallelDownloads": {"status": "passed", "jobs": 16, "deliveries": [0] * 16}},
    }
    pins = {name: _pin(tmp_path / name, name.encode()) for name in ("qemu", "qemu_img", "base", "iso", "firmware", "firmware_vars")}
    monkeypatch.setattr(replay, "FREEBSD_RETURN_BYTES", 32)
    monkeypatch.setattr(replay, "_checked_chain", lambda *_args: {})
    monkeypatch.setattr(replay.subprocess, "check_output", lambda *_args, **_kwargs: "")
    monkeypatch.setattr(replay.subprocess, "run", lambda *_args, **_kwargs: None)
    cold_checks = []

    def cold_check(_image, overlay):
        cold_checks.append(overlay.name)
        return {"commandExit": 0, "check-errors": int(failure == "cold-check")}

    monkeypatch.setattr(replay, "_cold_check", cold_check)

    class FakeProcess:
        pid = 1234
        returncode = int(failure == "qemu-exit")

        def __enter__(self):
            record = json.dumps(report).encode()
            exit_code = b"1" if failure == "guest-exit" else b"0"
            poweroff = b"" if failure == "poweroff" else b"All buffers synced.\n"
            marker = f"EMULEBB_FREEBSD_{architecture.upper()}_RUNTIME_".encode()
            (args.output_dir / "guest-console.log").write_bytes(
                marker + b"RECEIPT " + record + b"\n" + marker + b"EXIT_" + exit_code + b"\n" + poweroff,
            )
            with (args.work_dir / "package-return.raw").open("r+b") as stream:
                stream.write(payload + b"unrelated return disk bytes")
                stream.truncate(replay.FREEBSD_RETURN_BYTES)
            if failure == "base-changed":
                pins["base"].path.write_bytes(b"changed base")
            return self

        def __exit__(self, *_args):
            return None

        poll = Mock(side_effect=[None, None, returncode, returncode])
        kill = Mock()
        wait = Mock()

    process = FakeProcess()
    monkeypatch.setattr(replay.subprocess, "Popen", lambda *_args, **_kwargs: process)
    pause = Mock(side_effect=OSError("interrupted replay") if failure == "abort" else None)
    monkeypatch.setattr(replay, "sleep", pause)
    real_read = replay._read_freebsd_return

    def read_return(disk, receipt, output):
        assert failure is None
        assert cold_checks == ["guest.qcow2", "profile.qcow2"]
        assert (output / "runtime-exit.json").is_file()
        return real_read(disk, receipt, output)

    monkeypatch.setattr(replay, "_read_freebsd_return", read_return)
    if failure == "abort":
        with pytest.raises(OSError, match="interrupted replay"):
            replay._run(args, pins, [], native_media=media, freebsd_accelerator=accelerator)
        process.kill.assert_called_once_with()
        process.wait.assert_called_once_with(timeout=20)
        assert not cold_checks
        for name in (package["file"], "guest-packaging.json", "package-smoke.json", "runtime-exit.json"):
            assert not (args.output_dir / name).exists()
        return
    if failure:
        with pytest.raises((RuntimeError, ValueError)):
            replay._run(args, pins, [], native_media=media, freebsd_accelerator=accelerator)
        assert not (args.output_dir / package["file"]).exists()
        assert not (args.output_dir / "guest-packaging.json").exists()
    else:
        replay._run(args, pins, [], native_media=media, freebsd_accelerator=accelerator)
        assert (args.output_dir / package["file"]).read_bytes() == payload
        assert json.loads((args.output_dir / "guest-packaging.json").read_bytes()) == package
    assert pause.call_count == 2
    process.kill.assert_not_called()
    process.wait.assert_not_called()
    assert json.loads((args.output_dir / "runtime-exit.json").read_bytes())["timeout"] is False


@pytest.mark.parametrize(("byte_count", "actual", "checksum"), [(0, 16, "a" * 64), (17, 16, "a" * 64),
                                                               (3, 15, "a" * 64), (3, 16, "a" * 64)])
def test_freebsd_native_readback_rejects_bad_capacity_byte_counts_and_digest(monkeypatch, tmp_path, byte_count, actual, checksum):
    monkeypatch.setattr(replay, "FREEBSD_RETURN_BYTES", 16)
    disk = tmp_path / "return.raw"
    disk.write_bytes(b"x" * actual)
    package = {"byteCount": byte_count, "file": "emulebb-rust-0.1.0.pkg", "sha256": checksum}
    with pytest.raises(ValueError, match="capacity|byte count|differs from the guest receipt"):
        replay._read_freebsd_return(disk, package, tmp_path)
    assert not (tmp_path / package["file"]).exists()


def test_compose_requires_the_preparation_receipts_exact_roles(tmp_path):
    authority = {
        "origin": "local-development", "publicationEligible": False, "platform": "linux/arm64",
        "version": "0.0.1", "sourceSha": "a" * 40, "harnessSha": "b" * 40, "archiveSha256": "c" * 64,
        "ociManifestDigest": "sha256:" + "d" * 64, "imageManifestDigest": "sha256:" + "e" * 64,
        "imageConfigDigest": "sha256:" + "f" * 64,
        "templateSha256": dict.fromkeys(("compose.example.yaml", "compose.gluetun.example.yaml"), "a" * 64),
    }
    selected = _pin(tmp_path / "auth.json", json.dumps(authority).encode())
    seed = _pin(tmp_path / "cidata.iso", b"seed")
    runtime = _pin(tmp_path / "runtime.iso", b"runtime")
    media = _pin(tmp_path / "media.json", json.dumps({
        "schema": "emulebb.rust.arm64-compose-replay-media/1", "status": "verified", "platform": "linux/arm64",
        "publicationEligible": False, "runtimeExecuted": False, "discs": {
            "cidata.iso": {"sha256": seed.digest},
            "runtime.iso": {"sha256": runtime.digest, "members": {"arm64-compose-authority.json": selected.digest}},
        },
    }).encode())
    pins = {"media_receipt": media, "authority": selected, "iso": seed, "runtime_iso": runtime}
    assert replay._compose_authority(pins) == authority
    with pytest.raises(ValueError, match="disc roles"):
        replay._compose_authority({**pins, "iso": runtime, "runtime_iso": seed})
    changed = _pin(tmp_path / "other.json", json.dumps({**authority, "version": "0.0.2"}).encode())
    with pytest.raises(ValueError, match="Builder authority"):
        replay._compose_authority({**pins, "authority": changed})


@pytest.mark.parametrize(("guest_ok", "cold_ok", "qemu_exit"), [
    (True, True, 0), (False, True, 0), (True, False, 0), (True, True, 1),
])
def test_compose_success_depends_on_guest_serial_and_host_lifecycle(monkeypatch, tmp_path, guest_ok, cold_ok, qemu_exit):
    args = argparse.Namespace(target="arm64-compose", preflight=False, work_dir=tmp_path / "work",
                              output_dir=tmp_path / "reports")
    authority = {"sourceSha": "a" * 40, "harnessSha": "b" * 40, "archiveSha256": "c" * 64,
                 "ociManifestDigest": "sha256:" + "d" * 64, "platform": "linux/arm64", "version": "0.0.1"}
    pins = {key: _pin(tmp_path / key, key.encode()) for key in (
        "base", "qemu_img", "qemu", "iso", "runtime_iso", "firmware", "firmware_vars",
    )}
    monkeypatch.setattr(replay, "_checked_chain", lambda *_args: {pins["base"].path: 6 * 1024**3})
    monkeypatch.setattr(replay.subprocess, "check_output", lambda *_args, **_kwargs: "")
    operations = []
    monkeypatch.setattr(replay.subprocess, "run", lambda command, **_kwargs: operations.append(command))
    monkeypatch.setattr(replay, "_cold_check", lambda *_args: {"commandExit": 0, "check-errors": int(not cold_ok)})

    class FakeProcess:
        pid = 1234
        returncode = qemu_exit

        def __enter__(self):
            (args.output_dir / "guest-console.log").write_bytes(b"mock guest console")
            return self

        def __exit__(self, *_args):
            return None

        def poll(self):
            return self.returncode

    def verify(raw, selected):
        assert raw == b"mock guest console" and selected == authority
        if not guest_ok:
            raise ValueError("Invalid local Compose smoke evidence")
        return {"serialSha256": "e" * 64, "publicationEligible": False}

    monkeypatch.setattr(replay.subprocess, "Popen", lambda *_args, **_kwargs: FakeProcess())
    monkeypatch.setattr(replay, "verify_arm64_compose_serial", verify)
    success = guest_ok and cold_ok and qemu_exit == 0
    if success:
        replay._run(args, pins, [], authority)
    else:
        with pytest.raises(RuntimeError, match="guest shutdown and cold overlay checks"):
            replay._run(args, pins, [], authority)
    assert operations[1][1:] == [
        "resize", "-q", "-f", "qcow2", str(args.work_dir / "guest.qcow2"), str(replay.COMPOSE_DISK_BYTES),
    ]
    assert list(args.work_dir.iterdir()) == [args.work_dir / "vars.fd"]
    report = args.output_dir / "compose-smoke.json"
    if guest_ok:
        proof = json.loads(report.read_text(encoding="utf-8"))
        assert proof["hostLifecycleVerified"] is success and proof["publicationEligible"] is False
    else:
        assert not report.exists()
        assert json.loads((args.output_dir / "runtime-exit.json").read_bytes())["evidenceError"]


def test_replay_rejects_an_unpinned_backing_disk(monkeypatch, tmp_path):
    base, backing = tmp_path / "base", tmp_path / "backing"
    for path in (base, backing):
        path.touch()
    images = {
        str(base): {"format": "qcow2", "full-backing-filename": str(backing)},
        str(backing): {"format": "qcow2"},
    }
    monkeypatch.setattr(replay.subprocess, "check_output", lambda args, **_kwargs: json.dumps(images[args[-1]]).encode())
    with pytest.raises(ValueError, match="unpinned or cyclic"):
        replay._checked_chain(Path("qemu-img"), [replay.Input(base, "0" * 64)], [base])
    replay._checked_chain(Path("qemu-img"), [replay.Input(path, "0" * 64) for path in (base, backing)], [base])


@pytest.mark.parametrize("fail", [False, True])
def test_ibm_z_guest_delegates_complete_smoke_and_exports_its_result(tmp_path, monkeypatch, fail):
    guest = load_script_module("portable_s390x_guest", "portable-s390x-guest.py")
    pins = {"files": {}, "version": "0.1.1", "sourceSha": "a" * 40, "harnessSha": "b" * 40,
            "channel": "stable", "packageSha256": "c" * 64}
    (tmp_path / "inputs.json").write_text(json.dumps(pins), encoding="utf-8")
    os_release = tmp_path / "os-release"
    os_release.write_text("VERSION_CODENAME=noble\nID=ubuntu\n", encoding="utf-8")
    monkeypatch.setattr(guest, "MEDIA", tmp_path)
    monkeypatch.setattr(guest, "WORK", tmp_path / "work")
    monkeypatch.setattr(guest, "Path", lambda path: os_release if path == "/etc/os-release" else Path(path))
    monkeypatch.setattr(guest, "os", Mock(cpu_count=lambda: 2))
    monkeypatch.setattr(guest, "platform", SimpleNamespace(system=lambda: "Linux", machine=lambda: "s390x"))
    monkeypatch.setattr(guest, "struct", SimpleNamespace(calcsize=lambda fmt: 8))
    monkeypatch.setattr(guest, "sys", SimpleNamespace(byteorder="big", executable="python"))
    monkeypatch.setattr(guest, "checkout", lambda label, revision: tmp_path / label)
    monkeypatch.setattr(guest, "emit_report", Mock())
    report = guest.WORK / "smoke.json"

    def run(command, *, check, **kwargs):
        assert check
        if command[0] == "dpkg":
            assert "--install" in command and "timeout" not in kwargs
            return
        if "env" not in kwargs:
            assert kwargs["timeout"] > 0
            return
        assert "timeout" not in kwargs
        assert command[command.index("--portable-http-timeout-seconds") + 1] == "20"
        assert command[command.index("--retained-package-sha256") + 1] == pins["packageSha256"]
        report.write_bytes(b"guest result")
        if fail:
            raise replay.subprocess.CalledProcessError(1, command)

    monkeypatch.setattr(guest, "subprocess", SimpleNamespace(run=run))
    if fail:
        with pytest.raises(replay.subprocess.CalledProcessError):
            guest.main()
    else:
        guest.main()
    guest.emit_report.assert_called_once_with(report)


@pytest.mark.parametrize("case", ["write-error", "started", "other-error", "cold-check"])
def test_ppc64le_initramfs_write_error_is_diagnostic_only(monkeypatch, tmp_path, case):
    args = argparse.Namespace(target="ppc64le", preflight=False, work_dir=tmp_path / "overlay",
                              output_dir=tmp_path / "runtime", source="1" * 40, harness="2" * 40,
                              package="a" * 64, manifest="b" * 64)
    pins = {name: _pin(tmp_path / name, name.encode())
            for name in ("qemu", "qemu_img", "base", "kernel", "initrd", "firmware")}
    serial = b"[    2.187754] Initramfs unpacking failed: write error\r\n"
    if case == "started":
        serial += b"[    3.000000] Run /guest-proof as init process\r\n"
    if case == "other-error":
        serial = serial.replace(b"write error", b"invalid magic")
    cold = {"commandExit": 0, "check-errors": int(case == "cold-check")}
    monkeypatch.setattr(replay, "_checked_chain", lambda *_args: {})
    monkeypatch.setattr(replay, "_require_idle_windows_qemu", lambda: None)
    monkeypatch.setattr(replay, "_cold_check", lambda *_args: cold)
    monkeypatch.setattr(replay.subprocess, "run", Mock())

    def launch(*_args, **_kwargs):
        (args.output_dir / "guest-console.log").write_bytes(serial)
        return nullcontext(SimpleNamespace(pid=1234, returncode=0, poll=lambda: 0))

    process = Mock(side_effect=launch)
    monkeypatch.setattr(replay.subprocess, "Popen", process)
    expected = "initramfs write error" if case == "write-error" else "guest shutdown and cold overlay checks"
    with pytest.raises(RuntimeError, match=expected):
        replay._run(args, pins, [])
    process.assert_called_once()
    outcome = json.loads((args.output_dir / "runtime-exit.json").read_bytes())
    assert outcome["coldChecks"] == [cold] and outcome["baseUnchanged"] is True
    assert outcome["serialSha256"] == hashlib.sha256(serial).hexdigest()
    assert outcome["guestExit"] is None and outcome["shutdownMarker"] is False
    assert outcome.get("earlyBootFailure") == ("ppc64le-initramfs-write-error" if case == "write-error" else None)
    assert not (args.output_dir / "package-smoke.json").exists()


_EARLY_S390X_PANIC = (
    b"[    8.621580] Kernel panic - not syncing: Corrupt kernel stack, can't continue.\r\n"
    b"[    8.621720] CPU: 0 PID: 118 Comm: (udev-worker) Ubuntu test kernel\r\n"
)


@pytest.mark.parametrize(
    "case", ["success", "second-panic", "unclassified", "late-panic", "started", "bad-serial",
             "qemu-failed", "no-shutdown", "cold-check", "changed-base", "changed-iso", "other-target"],
)
def test_ibm_z_retries_only_an_early_udev_panic_after_verified_cleanup(monkeypatch, tmp_path, case):
    args = argparse.Namespace(target="ppc64le" if case == "other-target" else "s390x", preflight=False,
                              work_dir=tmp_path / "overlay", output_dir=tmp_path / "runtime",
                              source="1" * 40, harness="2" * 40, package="a" * 64, manifest="b" * 64)
    first_output = tmp_path / "runtime-early-boot"
    pins = {name: _pin(tmp_path / name, name.encode()) for name in ("qemu", "qemu_img", "base", "iso")}
    report = {
        "status": "passed", "sourceSha": args.source, "harnessSha": args.harness,
        "runtimeExecution": "native", "platform": "linux-s390x-gnu", "results": [{
            "assetSha256": args.package, "packageManifestSha256": args.manifest, "appSourceRevision": args.source,
            "restStatus": True, "gracefulShutdown": True,
            "parallelDownloads": {"status": "passed", "jobs": 16, "deliveries": [{}] * 16},
        }],
    }
    raw_report = json.dumps(report).encode()
    accepted_serial = (
        b"EMULEBB_S390X_TEST_START\nEMULEBB_S390X_RECEIPT_BEGIN 1 " + hashlib.sha256(raw_report).hexdigest().encode()
        + b"\nEMULEBB_S390X_RECEIPT_CHUNK 0 " + base64.b64encode(gzip.compress(raw_report))
        + b"\nEMULEBB_S390X_RECEIPT_END\nEMULEBB_S390X_TEST_EXIT=0\nPower down\n"
    )
    consoles = {
        "unclassified": b"Unexpected QEMU shutdown\n",
        "no-shutdown": accepted_serial.removesuffix(b"Power down\n"),
        "late-panic": _EARLY_S390X_PANIC.replace(b"8.62", b"38.62"),
        "started": b"EMULEBB_S390X_TEST_START\n" + _EARLY_S390X_PANIC,
        "bad-serial": b"EMULEBB_S390X_RECEIPT_BEGIN invalid\n" + _EARLY_S390X_PANIC,
    }
    cold_checks = []
    monkeypatch.setattr(replay, "_checked_chain", lambda *_args: {})
    monkeypatch.setattr(replay.subprocess, "check_output", lambda *_args, **_kwargs: "")
    monkeypatch.setattr(replay.subprocess, "run", lambda *_args, **_kwargs: None)

    def cold_check(_image, overlay):
        cold_checks.append(overlay)
        return {"commandExit": 0, "check-errors": int(case == "cold-check")}

    monkeypatch.setattr(replay, "_cold_check", cold_check)

    class FakeProcess:
        pid = 1234
        returncode = int(case == "qemu-failed")

        def __enter__(self):
            serial = consoles.get(case, _EARLY_S390X_PANIC)
            if cold_checks:
                assert len(cold_checks) == 1
                assert (first_output / "runtime-exit.json").is_file()
                if case != "second-panic":
                    serial = accepted_serial
            (args.output_dir / "guest-console.log").write_bytes(serial)
            if case in {"changed-base", "changed-iso"}:
                pins[case.removeprefix("changed-")].path.write_bytes(b"changed")
            return self

        def __exit__(self, *_args):
            return None

        def poll(self):
            return self.returncode

    monkeypatch.setattr(replay.subprocess, "Popen", lambda *_args, **_kwargs: FakeProcess())
    if case == "success":
        replay._run(args, pins, [])
        assert (args.output_dir / "guest-console.log").read_bytes() == accepted_serial
        assert json.loads((args.output_dir / "package-smoke.json").read_bytes()) == report
        result = json.loads((args.output_dir / "runtime-exit.json").read_bytes())
        assert result["guestExit"] == 0
        assert result["serialSha256"] == hashlib.sha256(accepted_serial).hexdigest()
    else:
        with pytest.raises((RuntimeError, ValueError)):
            replay._run(args, pins, [])
        if case == "no-shutdown":
            assert json.loads((args.output_dir / "runtime-exit.json").read_bytes())["shutdownMarker"] is False
        else:
            assert not (args.output_dir / "package-smoke.json").exists()

    if case in {"success", "second-panic", "changed-iso"}:
        assert (first_output / "guest-console.log").read_bytes() == _EARLY_S390X_PANIC
        first = json.loads((first_output / "runtime-exit.json").read_bytes())
        assert first["earlyBootFailure"] == "s390x-udev-kernel-panic"
        assert first["serialSha256"] == hashlib.sha256(_EARLY_S390X_PANIC).hexdigest()
        assert not (first_output / "package-smoke.json").exists()
    else:
        assert not first_output.exists()
    if case in {"success", "second-panic"}:
        assert cold_checks == [tmp_path / "overlay" / "guest.qcow2", tmp_path / "overlay-retry" / "guest.qcow2"]
        assert (first_output / "runtime-inputs.json").read_bytes() == (args.output_dir / "runtime-inputs.json").read_bytes()
    else:
        assert cold_checks == [tmp_path / "overlay" / "guest.qcow2"]


def test_guest_result_must_prove_exact_identity_and_all_sixteen_transfers():
    asset = {
        "assetSha256": "a" * 64, "packageManifestSha256": "b" * 64, "appSourceRevision": "1" * 40,
        "restStatus": True, "gracefulShutdown": True, "parallelDownloads": {
            "status": "passed", "jobs": 16, "deliveries": [{}] * 16,
        },
    }
    report = {
        "status": "passed", "sourceSha": "1" * 40, "harnessSha": "2" * 40,
        "runtimeExecution": "native", "platform": "linux-s390x-gnu", "results": [asset],
    }
    pins = ("1" * 40, "2" * 40, "a" * 64, "b" * 64)
    replay._require_package_identity("s390x", report, *pins)
    with pytest.raises(ValueError, match="exact package"):
        replay._require_package_identity("ppc64le", report, *pins)
    asset["parallelDownloads"]["deliveries"].pop()
    with pytest.raises(ValueError, match="lifecycle checks"):
        replay._require_package_identity("s390x", report, *pins)
