import hashlib
import json

import pytest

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
