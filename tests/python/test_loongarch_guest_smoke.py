import base64
import gzip
import hashlib
import json
from types import SimpleNamespace

import pytest

from emule_test_harness import loongarch_guest_smoke as smoke
from emule_test_harness.portable_guest_receipt import read_serial_evidence


@pytest.mark.parametrize("prefix", [b"", b"[   24.581259] loong64-proof[319]: "])
def test_read_package_receipt_from_serial(prefix):
    receipt = {"status": "passed", "platform": "linux-loong64-gnu"}
    raw = json.dumps(receipt).encode()
    digest = hashlib.sha256(raw).hexdigest().encode()
    chunk = base64.b64encode(gzip.compress(raw))
    frames = [
        b"EMULEBB_LOONG64_RECEIPT_BEGIN 1 " + digest,
        b"EMULEBB_LOONG64_RECEIPT_CHUNK 0 " + chunk,
        b"EMULEBB_LOONG64_RECEIPT_END",
        b"EMULEBB_LOONG64_FIXTURE_EXIT=0",
    ]
    console = b"\r\n".join(prefix + frame for frame in frames)
    evidence = read_serial_evidence("loong64", console)
    assert evidence["guestReport"] == receipt
    assert evidence["guestExit"] == 0
    with pytest.raises(ValueError, match="receipt hash differs"):
        read_serial_evidence("loong64", console.replace(digest, b"0" * 64))
    with pytest.raises(ValueError, match="frames are out of order"):
        read_serial_evidence("loong64", console.replace(b"CHUNK 0 ", b"CHUNK 1 "))


def test_explicit_qemu_inputs_pin_tools_and_keep_the_offline_guest_topology(tmp_path):
    args = SimpleNamespace(qemu_dir=None, tools_iso=tmp_path / "tools,offline.iso", runtime_iso=tmp_path / "runtime.iso")
    for key, relative in {"qemu": "qemu-system-loongarch64", "qemu_img": "qemu-img", "firmware": "code.fd"}.items():
        path = tmp_path / relative
        content = key.encode()
        path.write_bytes(content)
        setattr(args, key, (str(path), hashlib.sha256(content).hexdigest()))
    tools = smoke._launch_tools(args)
    command = smoke._qemu_command(args, tools, tmp_path / "overlay", tmp_path / "vars", tmp_path / "serial")
    assert command[0] == str(tmp_path / "qemu-system-loongarch64")
    assert command[command.index("-nic") + 1] == "none"
    assert "virtio-blk-pci,drive=guest,bootindex=1" in command
    assert "scsi-cd,drive=tools,bus=fixture.0,scsi-id=0" in command
    assert "scsi-cd,drive=runtime,bus=fixture.0,scsi-id=1" in command
    drives = [option for option in command if "media=cdrom" in option]
    assert len(drives) == 2 and all("readonly=on" in option for option in drives)
    assert "tools,,offline.iso" in drives[0]
    assert any("unit=0,readonly=on" in option for option in command)
    (tmp_path / "code.fd").write_bytes(b"changed firmware")
    with pytest.raises(ValueError, match="expected SHA-256"):
        smoke._launch_tools(args)


def test_windows_portable_tool_directory_keeps_its_original_paths(tmp_path):
    files = (tmp_path / "qemu-system-loongarch64.exe", tmp_path / "qemu-img.exe",
             tmp_path / "share/edk2-loongarch64-code.fd")
    files[-1].parent.mkdir()
    for path in files:
        path.write_bytes(path.name.encode())
    tools = smoke._launch_tools(SimpleNamespace(qemu_dir=tmp_path))
    assert [pin.path for pin in tools.values()] == list(files)


@pytest.mark.parametrize(("system", "listing"), [("nt", '"qemu-system-aarch64.exe","244"'),
                                                   ("posix", "qemu-system-x86\npython")])
def test_disk_slot_rejects_a_running_qemu(monkeypatch, system, listing):
    monkeypatch.setattr(smoke, "os", SimpleNamespace(name=system))
    monkeypatch.setattr(smoke.subprocess, "check_output", lambda *_args, **_kwargs: listing)
    with pytest.raises(RuntimeError, match="release the disk"):
        smoke._require_qemu_slot()


def test_sealed_package_proof_reuses_native_lifecycle_and_adds_exact_sbom():
    pins = {"sourceSha": "a" * 40, "harnessSha": "b" * 40, "packageSha256": "c" * 64,
            "manifestSha256": "d" * 64, "sbomSha256": "e" * 64, "artifact": "loongarch archive"}
    result = {"asset": pins["artifact"], "assetSha256": pins["packageSha256"],
              "packageManifestSha256": pins["manifestSha256"], "sbomSha256": pins["sbomSha256"],
              "appSourceRevision": pins["sourceSha"], "restStatus": True, "gracefulShutdown": True,
              "parallelDownloads": {"status": "passed", "jobs": 16, "deliveries": [{} for _ in range(16)]}}
    report = {"status": "passed", "sourceSha": pins["sourceSha"], "harnessSha": pins["harnessSha"],
              "platform": "linux-loong64-gnu", "runtimeExecution": "native", "results": [result]}
    smoke._verify_guest_package(report, pins)
    for field in ("packageManifestSha256", "appSourceRevision", "gracefulShutdown", "parallelDownloads"):
        changed = {**report, "results": [{key: value for key, value in result.items() if key != field}]}
        with pytest.raises(ValueError, match="required lifecycle checks"):
            smoke._verify_guest_package(changed, pins)
    with pytest.raises(ValueError, match="SBOM differs"):
        smoke._verify_guest_package({**report, "results": [{**result, "sbomSha256": "f" * 64}]}, pins)
    legacy = {key: value for key, value in pins.items() if key not in {"manifestSha256", "sbomSha256"}}
    smoke._verify_guest_package(report, legacy)
    with pytest.raises(ValueError, match="requires sealed manifest and SBOM"):
        smoke._package_digests(legacy)
