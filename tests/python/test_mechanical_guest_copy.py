import hashlib
import json
from pathlib import Path
import stat

import pytest

from emule_test_harness import mechanical_guest_copy as guest
from emule_test_harness.mechanical_guest_volume import LEASE_NAME


@pytest.fixture
def copy_inputs(tmp_path, monkeypatch):
    workspace, output, source_root, destination_root = [
        tmp_path / name for name in ("workspace", "output", "disk-a", "disk-b")
    ]
    for path in (workspace, output, source_root, destination_root):
        path.mkdir()
    source = source_root / "sealed.qcow2"
    source.write_bytes(b"verified guest input\0" * 23)
    inventory = tmp_path / "volumes.json"
    inventory.write_text(json.dumps({
        "schema": "emulebb.vm-io-volume-inventory/1", "crossDiskCopiesReserveBoth": True,
        "maxIoHeavyOperationsPerPhysicalDisk": 1, "volumes": [{"root": str(root)} for root in
                                                           (source_root, destination_root)],
    }), encoding="utf-8")
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)

    def identify(path, *, require_single_disk):
        assert require_single_disk
        disk = 3 if path.is_relative_to(source_root) else 4
        return str(path), f"test-volume-{disk}", disk

    monkeypatch.setattr(guest, "_windows_volume_identity", identify)
    return {
        "inventory": inventory, "source_root": source_root, "destination_root": destination_root,
        "source": source, "destination": destination_root / "fresh.qcow2",
        "expected": hashlib.sha256(source.read_bytes()).hexdigest(), "receipt": output / "copy.json",
        "workspace": workspace, "output": output,
    }


def _leases(inputs):
    return [inputs[key] / LEASE_NAME for key in ("source_root", "destination_root")]


def test_copy_holds_both_leases_until_checked_bytes_are_read_back(copy_inputs, monkeypatch):
    leases = _leases(copy_inputs)
    original_readback = guest.file_sha256

    def verify(path: Path):
        assert all(lease.is_dir() for lease in leases)
        assert path.is_relative_to(copy_inputs["destination_root"])
        assert not copy_inputs["destination"].exists()
        return original_readback(path)

    monkeypatch.setattr(guest, "file_sha256", verify)
    guest.copy_guest_input(**copy_inputs)
    destination = copy_inputs["destination"]
    try:
        assert destination.read_bytes() == copy_inputs["source"].read_bytes()
        assert not destination.stat().st_mode & stat.S_IWRITE
        assert json.loads(copy_inputs["receipt"].read_bytes()) == {
            "schema": "emulebb.mechanical-guest-copy/1", "status": "verified",
            "bytes": copy_inputs["source"].stat().st_size, "sourceDisk": 3, "destinationDisk": 4,
            "sha256": copy_inputs["expected"], "destinationReadOnly": True,
        }
        assert all(not lease.exists() for lease in leases)
    finally:
        destination.chmod(stat.S_IREAD | stat.S_IWRITE)


@pytest.mark.parametrize("fault", [
    "existing-file", "second-lease", "unlisted-root", "same-disk", "hosted", "directory", "scratch-denied",
])
def test_copy_refuses_unsafe_admission_without_leaving_a_new_lease(copy_inputs, monkeypatch, fault):
    first, second = _leases(copy_inputs)
    if fault == "existing-file":
        copy_inputs["destination"].write_bytes(b"untouched")
    elif fault == "second-lease":
        second.mkdir()
    elif fault == "unlisted-root":
        other = copy_inputs["destination_root"] / "arbitrary-new-lease-root"
        other.mkdir()
        copy_inputs.update(destination_root=other, destination=other / "fresh.qcow2")
    elif fault == "same-disk":
        monkeypatch.setattr(guest, "_windows_volume_identity", lambda path, **_: (str(path), str(path), 3))
    elif fault == "hosted":
        monkeypatch.setenv("GITHUB_ACTIONS", "true")
    elif fault == "directory":
        folder = copy_inputs["source_root"] / "not-a-regular-image"
        folder.mkdir()
        copy_inputs["source"] = folder
    elif fault == "scratch-denied":
        def denied(**_options):
            raise PermissionError("scratch denied")

        monkeypatch.setattr(guest, "TemporaryDirectory", denied)
    with pytest.raises((OSError, RuntimeError, ValueError)):
        guest.copy_guest_input(**copy_inputs)
    assert not first.exists()
    assert second.exists() is (fault == "second-lease")
    assert not copy_inputs["receipt"].exists()
    if fault == "existing-file":
        assert copy_inputs["destination"].read_bytes() == b"untouched"


@pytest.mark.parametrize("fault", ["source", "readback"])
def test_copy_retains_leases_and_withholds_destination_after_io_failure(copy_inputs, monkeypatch, fault):
    if fault == "source":
        copy_inputs["expected"] = "0" * 64
    else:
        monkeypatch.setattr(guest, "file_sha256", lambda _path: "0" * 64)
    with pytest.raises(ValueError, match="pinned SHA-256"):
        guest.copy_guest_input(**copy_inputs)
    assert all(lease.is_dir() for lease in _leases(copy_inputs))
    assert not copy_inputs["destination"].exists()
    assert not copy_inputs["receipt"].exists()
