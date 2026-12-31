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


@pytest.mark.parametrize(("phases", "last"), [
    ("return receipt", "receipt"), ("return receipt drain", "drain"),
    ("return receipt drain complete", "complete"), ("return complete", "complete"),
    ("return drain receipt", None), ("return receipt receipt", None),
])
def test_freebsd_x64_return_progress_cannot_substitute_for_an_exit(phases, last):
    marker = b"EMULEBB_FREEBSD_X64_RUNTIME_"
    console = b"".join(marker + b"PROGRESS " + phase.encode() + b"\r\n" for phase in phases.split())
    receipt = portable.read_serial_evidence("freebsd-x64-native", console + b"All buffers synced.\r\n")
    assert receipt.get("guestProgressPhase") == last
    assert receipt["shutdownMarker"] is True
    assert "guestStage" not in receipt and receipt["guestExit"] is None


@pytest.mark.parametrize("stage", [b"receipt", b"drain"])
def test_freebsd_x64_failed_return_names_the_stage_without_losing_exit(stage):
    marker = b"EMULEBB_FREEBSD_X64_RUNTIME_"
    console = marker + b"STAGE " + stage + b"\n" + marker + b"EXIT_1\nAll buffers synced.\n"
    receipt = portable.read_serial_evidence("freebsd-x64-native", console)
    assert receipt["guestStage"] == stage.decode()
    assert receipt["guestExit"] == 1 and receipt["shutdownMarker"] is True


@pytest.mark.parametrize(("line", "expected"), [
    (b"authenticated REST and WebUI verified, starting direct transfer", "direct"),
    (b"retained direct transfer verified, starting parallel sources", "parallel"),
    (b"8/16 parallel sources ready", "sources-8"),
    (b"12/16 parallel fixtures published and jobs created", "published-12"),
    (b"16/16 parallel jobs started", "started-16"),
    (b"parallel transfers completed", "completed"),
    (b"parallel ownership verified", "concurrent"),
    (b"parallel deliveries verified", "delivered"),
    (b"parallel history verified", "history"),
    (b"parallel sources stopped", "sources-stopped"),
    (b"packaged peers stopped", "peers-stopped"),
    (b"17/16 parallel jobs started", None),
    (b"4/16 parallel jobs started /private/path", None),
])
def test_freebsd_stalled_transfer_exposes_only_bounded_smoke_milestones(line, expected):
    phase = b"EMULEBB_FREEBSD_ARM64_RUNTIME_PROGRESS transfer\r\n"
    logs = b"packageLifecycle: " + line + b"\r\nparallelTransfer: /private/path\r\n"
    receipt = portable.read_serial_evidence("freebsd-arm64-native", phase + logs)
    assert receipt.get("guestTransferMilestone") == expected
    assert receipt["guestProgressPhase"] == "transfer" and receipt["guestExit"] is None
    assert "private" not in json.dumps(receipt)
    assert "guestTransferMilestone" not in portable.read_serial_evidence("freebsd-arm64-native", logs + phase)
    assert "guestTransferMilestone" not in portable.read_serial_evidence(
        "freebsd-arm64-native", phase + logs + b"EMULEBB_FREEBSD_ARM64_RUNTIME_PROGRESS remove\n")


def test_freebsd_transfer_diagnostics_keep_the_last_recognized_checkpoint():
    receipt = portable.read_serial_evidence(
        "freebsd-arm64-native",
        b"EMULEBB_FREEBSD_ARM64_RUNTIME_PROGRESS transfer\n"
        b"packageLifecycle: 16/16 parallel sources ready\n"
        b"packageLifecycle: 4/16 parallel fixtures published and jobs created\n"
        b"packageLifecycle: 5/16 parallel jobs started\n",
    )
    assert receipt["guestTransferMilestone"] == "published-4"
    assert receipt["guestReport"] is None and receipt["shutdownMarker"] is False


@pytest.mark.parametrize("fault", ["before", "after", "duplicate", "count", "path", "unknown", "success", "later"])
def test_transfer_failure_requires_one_bounded_diagnostic_in_a_failed_native_transfer(fault):
    marker = b"EMULEBB_FREEBSD_X64_RUNTIME_"
    begin = marker + b"PROGRESS transfer\r\n"
    end = marker + b"STAGE transfer\r\n" + marker + b"EXIT_1\r\n"
    diagnostic = marker + b"TRANSFER_FAILURE idle status 16 responded\r\n"
    if fault == "before":
        console = diagnostic + begin + end
    elif fault == "after":
        console = begin + end + diagnostic
    elif fault == "duplicate":
        console = begin + diagnostic * 2 + end
    else:
        console = begin + diagnostic + end
        old, new = {
            "count": (b"16", b"17"), "path": (b"status", b"/private/path"),
            "unknown": (b"idle", b"unknown"), "success": (b"EXIT_1", b"EXIT_0"),
            "later": (b"STAGE transfer", b"STAGE remove"),
        }[fault]
        console = console.replace(old, new)
    result = portable.read_serial_evidence("freebsd-x64-native", console)
    assert "guestTransferFailure" not in result and "private" not in json.dumps(result)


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
