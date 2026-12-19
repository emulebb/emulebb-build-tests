import base64
import gzip
import hashlib
import json

import pytest

from emule_test_harness import portable_guest_receipt as portable


@pytest.mark.parametrize(("target", "progress", "expected"), [
    ("freebsd-arm64-native", b"cidata\nintegrity\ndisks\ntransfer", "transfer"),
    ("freebsd-arm64-native", b"cidata\nprivate/path\npackage extra\nnetwork", "network"),
    ("freebsd-arm64-native", b"package\ndisks", None),
    ("freebsd-arm64", b"cidata\nintegrity", None),
])
def test_freebsd_native_progress_is_optional_bounded_and_never_a_verdict(target, progress, expected):
    marker = b"EMULEBB_FREEBSD_ARM64_RUNTIME_PROGRESS "
    console = b"\r\n".join(marker + phase for phase in progress.splitlines())
    receipt = portable.read_serial_evidence(target, console)
    assert receipt.get("guestProgressPhase") == expected
    assert receipt["guestExit"] is None
    assert receipt["guestReport"] is None
    assert receipt["shutdownMarker"] is False
    assert "private/path" not in json.dumps(receipt)


def test_ibm_z_systemd_poweroff_and_checksummed_result():
    raw = json.dumps({"status": "passed", "platform": "linux-s390x-gnu"}).encode()
    digest = hashlib.sha256(raw).hexdigest().encode()
    chunk = base64.b64encode(gzip.compress(raw))
    console = b"\r\n".join([
        b"EMULEBB_S390X_RECEIPT_BEGIN 1 " + digest,
        b"EMULEBB_S390X_RECEIPT_CHUNK 0 " + chunk,
        b"EMULEBB_S390X_RECEIPT_END",
        b"EMULEBB_S390X_TEST_EXIT=0",
        b"[\x1b[0;32m  OK  \x1b[0m] Reached target poweroff.target - System Power Off.",
    ])
    evidence = portable.read_serial_evidence("s390x", console)
    assert evidence["guestExit"] == 0
    assert evidence["shutdownMarker"]
    assert evidence["guestReport"] == json.loads(raw)
    assert not portable.read_serial_evidence("s390x", console.replace(b"poweroff.target", b"reboot.target"))[
        "shutdownMarker"
    ]
    with pytest.raises(ValueError, match="Incomplete guest receipt frames"):
        portable.read_serial_evidence("s390x", console + b"\nEMULEBB_S390X_RECEIPT_END")


def test_loongarch_kernel_poweroff_follows_terminal_metadata():
    console = (
        b"[ 20.000] loong64-proof[55]: EMULEBB_LOONG64_FIXTURE_EXIT=0\n"
        b"\x1b[!p\x1b7\x1b[32766;32766H\x1b[6n\x1b8"
        b"\x1b]3008;end=test\x1b\\[ 21.000] reboot: Power down\r\n"
    )
    evidence = portable.read_serial_evidence("loong64", console)
    assert evidence["guestExit"] == 0
    assert evidence["shutdownMarker"]
    assert evidence["guestReport"] is None
    assert evidence["serialSha256"] == hashlib.sha256(console).hexdigest()
    restarted = portable.read_serial_evidence("loong64", console.replace(b"Power down", b"Restarting system"))
    assert not restarted["shutdownMarker"]


def test_i686_failure_stays_visible_even_with_guest_poweroff():
    evidence = portable.read_serial_evidence(
        "i686",
        b"[ 40.000] emulebb-guest-probe[379]: EMULEBB_I686_ARTIFACT_PROBE_EXIT=1\n"
        b"[ 42.000] reboot: Power down\n",
    )
    assert evidence["guestExit"] == 1
    assert evidence["shutdownMarker"]
    assert evidence["guestReport"] is None


def test_framed_receipt_rejects_unbounded_expansion(monkeypatch):
    raw = b"x" * 1000
    chunk = base64.b64encode(gzip.compress(raw))
    digest = hashlib.sha256(raw).hexdigest().encode()
    monkeypatch.setattr(portable, "MAX_RECEIPT_BYTES", 64)
    with pytest.raises(ValueError, match="decoded size limit"):
        portable.read_serial_evidence(
            "riscv64",
            b"EMULEBB_RISCV64_RECEIPT_BEGIN 1 " + digest
            + b"\nEMULEBB_RISCV64_RECEIPT_CHUNK 0 " + chunk + b"\nEMULEBB_RISCV64_RECEIPT_END\n",
        )
