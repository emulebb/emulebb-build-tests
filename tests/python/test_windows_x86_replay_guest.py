import hashlib
import json

import pytest

from emule_test_harness import windows_x86_replay_guest as guest
from emule_test_harness.mechanical_guest_volume import mechanical_volume_lease
from emule_test_harness.vm_lab_inventory import INVENTORY, SCHEMA
from emule_test_harness.windows_x86_replay_guest import _checked_base, _checked_media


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
