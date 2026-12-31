"""Read Phase 2 portable package evidence from an offline QEMU serial log."""

from __future__ import annotations

import argparse
import base64
import binascii
from dataclasses import dataclass
import gzip
import hashlib
from io import BytesIO
import json
from pathlib import Path
import re
import zlib


MAX_RECEIPT_BYTES = 4 * 1024**2
MAX_CONSOLE_BYTES = 64 * 1024**2
MAX_CHUNKS = 10_000
FREEBSD_NATIVE_TARGET = "freebsd-arm64-native"
FREEBSD_NATIVE_TARGETS = {FREEBSD_NATIVE_TARGET: ("arm64", "aarch64"), "freebsd-x64-native": ("x64", "amd64")}
FREEBSD_GUEST_STAGES = (
    b"integrity", b"disks", b"materialize", b"toolchain", b"package", b"network", b"transfer",
    b"upgrade", b"remove", b"return", b"receipt", b"drain", b"complete",
)
FREEBSD_UPGRADE_BASELINE_SOURCE = "808e0c0191e73ca32bcb9abedbdd37c747152968"
FREEBSD_UPGRADE_BASELINE_VERSION = "0.1.0-beta.2.nightly.20261210.g808e0c01"
# A new OSC can interrupt the previous one on the guest console. Stop at its
# opener so the next match removes it without consuming the kernel line.
TERMINAL_CODES = re.compile(
    rb"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b\r\n]*(?:\x07|\x1b\\|(?=\x1b\]))|[78])",
)
SYSTEMD_PREFIX = rb"(?:\[\s*\d+\.\d+\] loong64-proof\[\d+\]: )?"
I686_PREFIX = rb"(?:\[\s*\d+\.\d+\] emulebb-guest-probe\[\d+\]: )?"
LINUX_POWEROFF = re.compile(
    rb"^(?:\[\s*\d+\.\d+\]\s+)?(?:reboot:\s+)?Power down\s*$", re.M,
)
SYSTEMD_POWEROFF = re.compile(
    rb"^\[\s*OK\s*\]\s+Reached target poweroff\.target - System Power Off\.\s*$", re.M,
)


@dataclass(frozen=True)
class SerialProfile:
    marker: bytes
    exit_marker: bytes
    prefix: bytes = b""


PROFILES = {
    "armv7": SerialProfile(b"EMULEBB_ARMV7", b"EMULEBB_GUEST_TEST_EXIT="),
    "riscv64": SerialProfile(b"EMULEBB_RISCV64", b"EMULEBB_GUEST_TEST_EXIT="),
    "ppc64le": SerialProfile(b"EMULEBB_PPC64LE", b"EMULEBB_PPC64LE_TEST_EXIT="),
    "s390x": SerialProfile(b"EMULEBB_S390X", b"EMULEBB_S390X_TEST_EXIT="),
    "loong64": SerialProfile(b"EMULEBB_LOONG64", b"EMULEBB_LOONG64_FIXTURE_EXIT=", SYSTEMD_PREFIX),
    "i686": SerialProfile(b"EMULEBB_I686", b"EMULEBB_I686_ARTIFACT_PROBE_EXIT="),
}


def _decode_chunks(chunks: list[bytes]) -> bytes:
    if sum(map(len, chunks)) > MAX_RECEIPT_BYTES * 2:
        raise ValueError("Guest receipt exceeds the frame limit")
    try:
        compressed = base64.b64decode(b"".join(chunks), validate=True)
        with gzip.GzipFile(fileobj=BytesIO(compressed)) as stream:
            raw = stream.read(MAX_RECEIPT_BYTES + 1)
    except (binascii.Error, EOFError, OSError, zlib.error) as error:
        raise ValueError("Invalid guest receipt encoding") from error
    if len(raw) > MAX_RECEIPT_BYTES:
        raise ValueError("Guest receipt exceeds the decoded size limit")
    return raw


def _object(raw: bytes) -> dict:
    receipt = json.loads(raw)
    if not isinstance(receipt, dict):
        raise ValueError("Guest receipt must contain a JSON object")
    return receipt


def _clean_console(console: bytes) -> bytes:
    if len(console) > MAX_CONSOLE_BYTES:
        raise ValueError("Guest console exceeds the readback limit")
    return TERMINAL_CODES.sub(b"", console)


def read_framed_receipt(console: bytes, profile: SerialProfile) -> dict | None:
    """Recover one ordered, independently checksummed guest receipt."""
    boundary = re.compile(
        rb"^" + profile.prefix + re.escape(profile.marker)
        + rb"_RECEIPT_(BEGIN|CHUNK|END)(?: ([^\r\n]*))?\r?$", re.M,
    )
    frames = iter(boundary.finditer(_clean_console(console)))
    start = next(frames, None)
    if start is None:
        return None
    header = re.fullmatch(rb"(\d{1,5}) ([0-9a-f]{64})", start[2] or b"")
    if start[1] != b"BEGIN" or header is None or not 0 < int(header[1]) <= MAX_CHUNKS:
        raise ValueError("Incomplete guest receipt frames")
    chunks = []
    for index in range(int(header[1])):
        frame = next(frames, None)
        if frame is None or frame[1] != b"CHUNK":
            raise ValueError("Incomplete guest receipt frames")
        part = re.fullmatch(rb"(\d{1,5}) ([A-Za-z0-9+/=]+)", frame[2] or b"")
        if part is None or int(part[1]) != index:
            raise ValueError("Guest receipt frames are out of order")
        chunks.append(part[2])
    end = next(frames, None)
    if end is None or end[1] != b"END" or end[2] is not None or next(frames, None) is not None:
        raise ValueError("Incomplete guest receipt frames")
    raw = _decode_chunks(chunks)
    if hashlib.sha256(raw).hexdigest().encode("ascii") != header[2]:
        raise ValueError("Guest receipt hash differs")
    return _object(raw)


def _read_i686_receipt(console: bytes) -> dict | None:
    parts = re.findall(
        rb"^" + I686_PREFIX + rb"EMULEBB_I686_MANAGED_CHUNK (\d{1,5})/(\d{1,5}) ([A-Za-z0-9+/=]+)\r?$",
        console, re.M,
    )
    if not parts:
        return None
    count = int(parts[0][1])
    if not 0 < count == len(parts) <= MAX_CHUNKS or any(
            int(index) != position or int(total) != count
            for position, (index, total, _) in enumerate(parts, 1)):
        raise ValueError("Incomplete or out-of-order i686 guest receipt frames")
    wrapper = _object(_decode_chunks([chunk for _, _, chunk in parts]))
    report = wrapper.get("harnessReport")
    if not isinstance(report, dict):
        raise ValueError("Missing i686 harness report")
    return report


def _terminal_marker(console: bytes, marker: bytes, prefix: bytes = b"") -> int | None:
    values = re.findall(rb"^" + prefix + re.escape(marker) + rb"([0-9]{1,3})\r?$", console, re.M)
    if len(values) > 1:
        raise ValueError("Guest console contains multiple lifecycle exit markers")
    return int(values[0]) if values else None


def _freebsd_native_progress(console: bytes, marker: bytes) -> str | None:
    """Expose only the last allowlisted phase in an ordered native replay."""
    phases = (b"cidata", *FREEBSD_GUEST_STAGES)
    previous = -1
    for match in re.finditer(rb"^" + marker + rb"PROGRESS ([a-z]{1,16})\r?$", console, re.M):
        phase = match[1]
        if phase not in phases or phases.index(phase) <= previous:
            return None
        previous = phases.index(phase)
    return phases[previous].decode("ascii") if previous >= 0 else None


def _freebsd_transfer_milestone(console: bytes, marker: bytes) -> str | None:
    """Keep only fixed package-smoke milestones after the native transfer stage starts."""
    milestones = {
        b"authenticated REST and WebUI verified, starting direct transfer": "direct",
        b"retained direct transfer verified, starting parallel sources": "parallel",
        b"parallel transfers completed": "completed",
        b"parallel ownership verified": "concurrent",
        b"parallel deliveries verified": "delivered",
        b"parallel history verified": "history",
        b"parallel sources stopped": "sources-stopped",
        b"packaged peers stopped": "peers-stopped",
    }
    for message, label in ((b"sources ready", "sources"), (b"fixtures published and jobs created", "published"),
                           (b"jobs started", "started")):
        for count in (4, 8, 12, 16):
            milestones[f"{count}/16 parallel ".encode("ascii") + message] = f"{label}-{count}"
    transfer = console.rpartition(marker + b"PROGRESS transfer")[2]
    last = None
    for match in re.finditer(rb"^packageLifecycle: ([^\r\n]{1,96})\r?$", transfer, re.M):
        if match[1] in milestones:
            last = milestones[match[1]]
    return last


def _freebsd_transfer_failure(console: bytes, marker: bytes) -> dict | None:
    """Accept a single fixed-format diagnostic between transfer start and stage exit."""
    transfer = console.rpartition(marker + b"PROGRESS transfer")[2].partition(marker + b"STAGE transfer")[0]
    findings = re.finditer(
        rb"^" + marker + rb"TRANSFER_FAILURE "
        rb"(source-shutdown|job-failed|idle|wait|http-status|socket-timeout|http-transport|process-timeout|check) "
        rb"(status|downloads|none) (1[0-6]|[0-9]|-) (responded|failed|none)\r?$", transfer, re.M,
    )
    found = next(findings, None)
    if found is None or next(findings, None) is not None:
        return None
    return {"reason": found[1].decode("ascii"), "lastRead": found[2].decode("ascii"),
            "completedJobs": int(found[3]) if found[3] != b"-" else None, "appProbe": found[4].decode("ascii")}


def read_serial_evidence(target: str, console: bytes) -> dict:
    """Report serial facts independently of the host's exit and cold disk checks."""
    clean = _clean_console(console)
    details = {}
    if target == "i686":
        historical = _read_i686_receipt(clean)
        sealed = read_framed_receipt(clean, PROFILES[target])
        if historical is not None and sealed is not None:
            raise ValueError("i686 guest emitted multiple receipt formats")
        report = sealed if sealed is not None else historical
        guest_exit = _terminal_marker(clean, b"EMULEBB_I686_ARTIFACT_PROBE_EXIT=", I686_PREFIX)
    elif target == "freebsd-arm64" or target in FREEBSD_NATIVE_TARGETS:
        architecture = FREEBSD_NATIVE_TARGETS.get(target, ("arm64", "aarch64"))[0]
        marker = f"EMULEBB_FREEBSD_{architecture.upper()}_RUNTIME_".encode("ascii")
        receipts = re.findall(rb"^" + marker + rb"RECEIPT ([^\r\n]*)\r?$", clean, re.M)
        if len(receipts) > 1 or (receipts and len(receipts[0]) > MAX_RECEIPT_BYTES):
            raise ValueError("Invalid FreeBSD guest receipt")
        report = _object(receipts[0]) if receipts else None
        guest_exit = _terminal_marker(clean, marker + b"EXIT_")
        if target in FREEBSD_NATIVE_TARGETS:
            progress = _freebsd_native_progress(clean, marker)
            if progress is not None:
                details["guestProgressPhase"] = progress
            if progress == "transfer":
                milestone = _freebsd_transfer_milestone(clean, marker)
                if milestone is not None:
                    details["guestTransferMilestone"] = milestone
        stage = re.findall(rb"^" + marker + rb"STAGE ([a-z]+)\r?$", clean, re.M)
        if len(stage) == 1 and stage[0] in FREEBSD_GUEST_STAGES:
            details["guestStage"] = stage[0].decode("ascii")
            if stage[0] == b"transfer" and guest_exit and details.get("guestProgressPhase") == "transfer":
                failure = _freebsd_transfer_failure(clean, marker)
                if failure is not None:
                    details["guestTransferFailure"] = failure
            if stage[0] == b"upgrade":
                steps = re.findall(rb"^" + marker + rb"UPGRADE_STEP ([a-z-]{1,24})\r?$", clean, re.M)
                if steps:
                    details["guestUpgradeStep"] = steps[-1].decode("ascii")
    else:
        profile = PROFILES[target]
        report = read_framed_receipt(console, profile)
        guest_exit = _terminal_marker(clean, profile.exit_marker, profile.prefix)
    powered_down = bool(LINUX_POWEROFF.search(clean) or SYSTEMD_POWEROFF.search(clean))
    if target == "freebsd-arm64" or target in FREEBSD_NATIVE_TARGETS:
        powered_down = bool(re.search(rb"^All buffers synced\.\r?$", clean, re.M))
    return {"target": target, "serialSha256": hashlib.sha256(console).hexdigest(),
            "guestExit": guest_exit, "shutdownMarker": powered_down, "guestReport": report, **details}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("target", choices=[*PROFILES, "i686", "freebsd-arm64", *FREEBSD_NATIVE_TARGETS])
    parser.add_argument("console", type=Path)
    args = parser.parse_args()
    with args.console.open("rb") as stream:
        console = stream.read(MAX_CONSOLE_BYTES + 1)
    print(json.dumps(read_serial_evidence(args.target, console), indent=2))


if __name__ == "__main__":
    main()
