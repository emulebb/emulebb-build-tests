"""Local-only isolation and returned-evidence checks for the ARM64 Kad fixture."""

import io
import json
import tarfile

import pytest

from emule_test_harness.arm64_kad_replay import TEST, _command, _fixture_result, _unpack_evidence
from emule_test_harness.portable_guest_replay import Input


def _return_disk(path, files):
    with tarfile.open(path, "w:") as archive:
        for name, content in files.items():
            entry = tarfile.TarInfo(name)
            entry.size = len(content)
            archive.addfile(entry, io.BytesIO(content))


def test_guest_has_no_nic_or_graphics_and_only_the_expected_writable_devices(tmp_path):
    pins = {name: Input(tmp_path / name, "") for name in ("qemu", "iso", "firmware")}
    command = _command(pins, tmp_path, tmp_path / "serial.log")
    for flag in ("-display", "-vga", "-monitor", "-nic"):
        assert command[command.index(flag) + 1] == "none"
    assert any("virtio-blk-pci,drive=guest,bootindex=1" in value for value in command)
    assert any("fixture-return,serial=emulebb-kad-return" in value for value in command)
    assert any("id=seed,format=raw,media=cdrom,readonly=on" in value for value in command)


def test_accepts_one_exact_result_and_rejects_unsafe_archive_members(tmp_path):
    disk = tmp_path / "return.raw"
    console = tmp_path / "serial.log"
    report = tmp_path / "evidence"
    report.mkdir()
    console.write_bytes(b"EMULEBB_ARM64_KAD_EVIDENCE=written\nEMULEBB_ARM64_KAD_SHUTDOWN=0\n")
    fixture = {"architecture": "aarch64", "source": "a" * 40, "fixture": TEST,
               "sha256": "b" * 64, "fixtureExit": 0}
    _return_disk(disk, {
        "loader.log": b"loader output", "result.json": json.dumps(fixture).encode("utf-8"),
        "stdout.log": f"test {TEST} ... ok\ntest result: ok. 1 passed; 0 failed\n".encode(),
        "logs/emulebb-rust-diag-1-a1-000001.jsonl": b"{}\n",
    })
    assert _fixture_result(disk, console, report, {"source": "a" * 40, "binarySha256": "b" * 64}, {})
    assert not (report / "stdout.log").exists()
    assert (report / "private/stdout.log").is_file()

    _return_disk(disk, {"../unrelated": b"rejected"})
    with pytest.raises(ValueError, match="unexpected evidence member"):
        _unpack_evidence(disk, report)
