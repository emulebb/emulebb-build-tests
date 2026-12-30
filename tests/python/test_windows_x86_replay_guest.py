import hashlib
import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

from emule_test_harness import windows_x86_replay_guest as guest
from emule_test_harness.mechanical_guest_volume import mechanical_volume_lease
from emule_test_harness.script_modules import load_script_module
from emule_test_harness.vm_lab_inventory import INVENTORY, SCHEMA
from emule_test_harness.windows_x86_replay_guest import _checked_base, _checked_media


@pytest.mark.parametrize("cancel", [False, True])
def test_unattended_replay_waits_for_exit_or_cancellation(tmp_path, monkeypatch, cancel):
    args = SimpleNamespace(report_dir=tmp_path, qemu_dir=tmp_path, overlay=tmp_path / "guest.qcow2",
                           iso=tmp_path / "input.iso", media_receipt=None, base=tmp_path / "base.qcow2",
                           base_receipt=None, unattended=True)
    proof = {"sourceSha": "a" * 40, "isoSha256": "b" * 64, "packageSha256": "c" * 64}
    monkeypatch.setattr(guest, "_require_no_qemu", lambda: None)
    monkeypatch.setattr(guest, "_checked_media", lambda *_: proof)
    monkeypatch.setattr(guest, "_checked_base", lambda *_, **kw: None)
    sockets = MagicMock()
    sockets.socket.return_value.__enter__.return_value.getsockname.return_value = ("127.0.0.1", 1234)
    monkeypatch.setattr(guest, "socket", sockets)
    processes = MagicMock()
    processes.run.return_value.returncode = 0
    vm = processes.Popen.return_value.__enter__.return_value
    vm.pid, vm.returncode = 42, 0
    vm.poll.side_effect = [None, None] if cancel else [None, 0, 0]
    monkeypatch.setattr(guest, "subprocess", processes)
    clock = MagicMock()
    clock.monotonic.side_effect = [0, 7200]
    monkeypatch.setattr(guest, "time", clock)
    receipt = tmp_path / "runtime-exit.json"
    if cancel:
        clock.sleep.side_effect = KeyboardInterrupt
        with pytest.raises(KeyboardInterrupt):
            guest._run(args)
        vm.terminate.assert_called_once()
        vm.wait.assert_called_once_with(timeout=30)
        assert not receipt.exists()
    else:
        assert guest._run(args) == 0
        vm.terminate.assert_not_called()
        vm.wait.assert_not_called()
        assert json.loads(receipt.read_bytes()) == {
            "qemuExit": 0, "coldDiskCheckExit": 0, "timedOut": False, "elapsedSeconds": 7200, "serialSha256": None,
        }


@pytest.mark.parametrize("exit_code", [0, 7])
def test_guest_smoke_exports_actual_result_without_lifecycle_deadline(tmp_path, monkeypatch, exit_code):
    follow = load_script_module("windows_x86_follow", "windows-x86-replay/follow.py")
    digest = hashlib.sha256(b"fixture").hexdigest()
    spec = {field + "Sha256": digest for field in (
        "package", "manifest", "sbom", "contract", "rustBundle", "harnessBundle",
    )}
    spec.update(version="0.1.1", channel="stable", sourceSha="a" * 40, harnessSha="b" * 40)
    (tmp_path / "input.json").write_text(json.dumps(spec), encoding="utf-8")
    for name in ("package.zip", "manifest.json", "sbom.json", "contract.yaml", "rust.bundle", "harness.bundle"):
        (tmp_path / name).write_bytes(b"fixture")
    records = {}

    def run(command, **kwargs):
        if "stdout" not in kwargs:
            assert kwargs == {"check": True}
            return SimpleNamespace(returncode=0)
        assert "timeout" not in kwargs
        assert command[command.index("--windows-x86-http-timeout-seconds") + 1] == "30"
        assert "--windows-x86-use-package-peer-timeout" in command
        assert "--require-large-file-offsets" in command
        kwargs["stdout"].write(b"smoke log")
        if not exit_code:
            Path(command[command.index("--report-path") + 1]).write_bytes(b"receipt")
        return SimpleNamespace(returncode=exit_code)

    monkeypatch.setattr(follow, "validate_guest", lambda: None)
    monkeypatch.setattr(follow, "serial_record", records.__setitem__)
    monkeypatch.setattr(follow, "os", SimpleNamespace(environ={"PATH": ""}, pathsep=";"))
    monkeypatch.setattr(follow, "sys", SimpleNamespace(argv=["follow.py", tmp_path, tmp_path], executable="python"))
    monkeypatch.setattr(follow, "subprocess", SimpleNamespace(run=run, STDOUT=-2))
    result = follow.run()
    assert result == exit_code
    assert records["LOG"] == b"smoke log"
    if exit_code:
        assert set(records) == {"LOG", "EXIT"}
        assert json.loads(records["EXIT"]) == {"exitCode": exit_code, "harnessSha": spec["harnessSha"]}
    else:
        assert records == {"LOG": b"smoke log", "RECEIPT": b"receipt"}


@pytest.mark.parametrize("compare_failed", [False, True])
def test_seal_requires_successful_disk_conversion_and_comparison(tmp_path, monkeypatch, compare_failed):
    source = tmp_path / "overlay.qcow2"
    source.touch()
    destination = tmp_path / "base.qcow2"
    receipt = tmp_path / "sealed.json"
    (tmp_path / "running.json").write_text(json.dumps({
        "overlay": str(source), "startupProvisioning": True, "restrictedNetworking": True,
        "installerIsoAttached": False, "replayIsoSha256": "a" * 64,
    }), encoding="utf-8")
    (tmp_path / "runtime-exit.json").write_text(
        '{"qemuExit":0,"coldDiskCheckExit":0,"timedOut":false}', encoding="utf-8",
    )
    monkeypatch.setattr(guest, "get_workspace_output_root", lambda: tmp_path)
    (tmp_path / "workspace").mkdir()
    monkeypatch.setattr(guest, "get_required_emule_workspace_root", lambda: tmp_path / "workspace")
    monkeypatch.setattr(guest, "_require_no_qemu", lambda: None)
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)
    monkeypatch.setattr("sys.argv", ["seal", "--qemu-dir", str(tmp_path), "--report-dir", str(tmp_path),
                                     "--destination", str(destination), "--receipt", str(receipt)])
    operations = []

    def run(command, *, check):
        assert check and command[-2:] == [str(source), str(destination)]
        operations.append(command[1])
        if command[1] == "convert":
            destination.touch()
        elif compare_failed:
            raise guest.subprocess.CalledProcessError(1, command)

    def read(command, *, timeout):
        assert timeout > 0 and command[-1] == str(destination)
        operations.append(command[1])
        return b'{"virtual-size":100,"dirty-flag":false,"check-errors":0,"image-end-offset":0}'

    monkeypatch.setattr(guest.subprocess, "run", run)
    monkeypatch.setattr(guest.subprocess, "check_output", read)
    if compare_failed:
        with pytest.raises(guest.subprocess.CalledProcessError):
            guest.seal_main()
        assert not receipt.exists() and operations == ["convert", "compare"]
    else:
        guest.seal_main()
        assert json.loads(receipt.read_bytes())["coldComparedEqual"] is True
        assert operations == ["convert", "compare", "info", "check", "info"]


def test_replay_iso_matches_its_retained_readback(tmp_path):
    iso = tmp_path / "input.iso"
    iso.write_bytes(b"test fixture")
    record = {
        "status": "verified-media-only", "sourceSha": "a" * 40, "version": "0.1.0-nightly",
        "isoSha256": hashlib.sha256(iso.read_bytes()).hexdigest(),
    }
    receipt = tmp_path / "readback.json"
    receipt.write_text(json.dumps(record), encoding="utf-8")
    assert _checked_media(iso, receipt) == record
    iso.write_bytes(b"different fixture")
    with pytest.raises(ValueError, match="differs from its checksum"):
        _checked_media(iso, receipt)


def test_replay_requires_a_standalone_cold_checked_base(tmp_path, monkeypatch):
    disk = tmp_path / "win10x86.qcow2"
    disk.write_bytes(b"fixture")
    receipt = tmp_path / "base.json"
    receipt.write_text(json.dumps({
        "newBase": disk.name, "coldComparedEqual": True, "virtualSizeBytes": 100,
        "integrity": {"check-errors": 0, "image-end-offset": disk.stat().st_size},
    }), encoding="utf-8")
    base = {"virtual-size": 100, "dirty-flag": False}
    monkeypatch.setattr("subprocess.check_output", lambda *args, **kwargs: json.dumps(base).encode("utf-8"))
    _checked_base(tmp_path / "qemu-img", disk, receipt)
    with pytest.raises(ValueError, match="startup provisioning guest"):
        _checked_base(tmp_path / "qemu-img", disk, receipt, unattended=True)
    prepared = json.loads(receipt.read_bytes())
    prepared["startupProvisioningMediaSha256"] = "a" * 64
    receipt.write_text(json.dumps(prepared), encoding="utf-8")
    _checked_base(tmp_path / "qemu-img", disk, receipt, unattended=True)
    base["backing-filename"] = "other.qcow2"
    with pytest.raises(ValueError, match="standalone cold-checked"):
        _checked_base(tmp_path / "qemu-img", disk, receipt)


def test_registered_guest_requires_the_volume_lease_and_run_directory(tmp_path, monkeypatch):
    workspace = tmp_path / "workspace"
    output = tmp_path / "output"
    volume = tmp_path / "volume"
    run = volume / "emulebb-lab" / "runs" / "windows-x86-test"
    run.mkdir(parents=True)
    output.mkdir()
    inventory = workspace / INVENTORY
    inventory.parent.mkdir(parents=True)
    inventory.write_text(json.dumps({
        "schema": SCHEMA,
        "volumes": {"disk": {"root": str(volume), "owner": "Lab operator"}},
        "workloads": {"windows-x86": "disk"},
    }), encoding="utf-8")
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)
    monkeypatch.setattr(guest, "get_required_emule_workspace_root", lambda: workspace)
    monkeypatch.setattr(guest, "get_workspace_output_root", lambda: output)
    calls = []
    monkeypatch.setattr(guest, "_run", lambda args: calls.append(args.overlay) or 0)
    paths = {
        "qemu-dir": volume,
        "iso": run / "replay.iso",
        "media-receipt": output / "media.json",
        "base": volume / "base.qcow2",
        "base-receipt": output / "base.json",
        "overlay": run / "guest.qcow2",
        "report-dir": output / "guest",
    }

    def invoke_guest(overlay):
        paths["overlay"] = overlay
        argv = [part for key, value in paths.items() for part in (f"--{key}", str(value))]
        monkeypatch.setattr("sys.argv", ["guest", "--registered-local-run", *argv])
        return guest.main()

    with pytest.raises(SystemExit, match="2"):
        invoke_guest(run / "guest.qcow2")
    with mechanical_volume_lease(volume):
        with pytest.raises(SystemExit, match="2"):
            invoke_guest(volume / "guest.qcow2")
        assert invoke_guest(run / "guest.qcow2") == 0
    assert calls == [run / "guest.qcow2"]
