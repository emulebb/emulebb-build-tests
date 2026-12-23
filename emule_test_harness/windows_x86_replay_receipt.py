"""Recover exact Windows x86 package evidence from its isolated guest console."""

from __future__ import annotations

import argparse
import base64
import gzip
import hashlib
from io import BytesIO
import json
import os
from pathlib import Path
import re
import sys
import tempfile

from .paths import get_workspace_output_root


PREFIX = b"EMULEBB-X86-FOLLOW-"
FRAME = re.compile(PREFIX + rb"(LOG|RECEIPT|EXIT|WRAPPER-ERROR) ([a-f0-9]{64}) ([A-Za-z0-9+/=]+)")
MAX_RECORD_BYTES = 4 * 1024 * 1024


def _records(console: bytes) -> dict[bytes, bytes]:
    records = {}
    for line in console.splitlines():
        if not line.startswith(PREFIX):
            continue
        match = FRAME.fullmatch(line)
        if match is None:
            raise ValueError("Malformed Windows x86 replay console record")
        kind, expected, encoded = match.groups()
        if kind in records:
            raise ValueError(f"Duplicate Windows x86 {kind.decode()} record")
        with gzip.GzipFile(fileobj=BytesIO(base64.b64decode(encoded, validate=True))) as compressed:
            raw = compressed.read(MAX_RECORD_BYTES + 1)
        if len(raw) > MAX_RECORD_BYTES or hashlib.sha256(raw).hexdigest().encode("ascii") != expected:
            raise ValueError(f"Windows x86 {kind.decode()} size or SHA-256 differs")
        records[kind] = raw
    terminals = records.keys() - {b"LOG"}
    if len(terminals) != 1 or b"WRAPPER-ERROR" not in terminals and b"LOG" not in records:
        raise ValueError("Windows x86 replay has no unambiguous final console record")
    return records


def _verify_receipt(receipt: dict, media: dict) -> None:
    if (receipt["status"], receipt["platform"], receipt["runtimeExecution"], receipt["sourceSha"], receipt["harnessSha"]) != (
            "passed", "windows-x86", "native", media["sourceSha"], media["harnessSha"]):
        raise ValueError("Windows x86 guest receipt differs from the selected replay source or scope")
    result, = receipt["results"]
    if (result["appVersion"], result["appChannel"], result["appSourceRevision"], result["assetSha256"],
            result["packageManifestSha256"], result["sbomSha256"]) != (
            media["version"], media["channel"], media["sourceSha"], media["packageSha256"],
            media["manifestSha256"], media["sbomSha256"]):
        raise ValueError("Windows x86 guest receipt differs from the selected replay package")


def failure_stage(readback: Path) -> str:
    """Report only a known guest milestone, never text supplied by the guest."""
    if (readback / "guest-wrapper-error.txt").is_file():
        return "guest-wrapper"
    if not (readback / "lifecycle-failure.json").is_file():
        return "receipt-unavailable"
    try:
        with (readback / "lifecycle.log").open("rb") as stream:
            log = stream.read(MAX_RECORD_BYTES)
    except OSError:
        return "lifecycle"
    for marker, stage in (
        (b"Packaged partial checkpoint failed:", "partial-checkpoint"),
        (b"Timed out waiting for packaged verified partial download", "partial-checkpoint"),
        (b"parallelTransfer: ", "parallel-transfer"),
        (b"parallel jobs started", "parallel-start"),
        (b"parallel fixtures published", "parallel-publication"),
        (b"starting parallel sources", "parallel-sources"),
        (b"starting direct transfer", "direct-transfer"),
    ):
        if marker in log:
            return stage
    return "lifecycle"


def _wait_for_guest(serial: Path, media_file: Path, media: dict, package: str, root: Path, output: Path) -> None:
    """Wait once on the selected local QEMU process without controlling it or holding its files."""
    if sys.platform != "win32" or os.environ.get("GITHUB_ACTIONS") == "true":
        raise ValueError("Observing a running replay requires an interactive Windows host")
    if (not re.fullmatch(r"[a-f0-9]{64}", package) or media.get("packageSha256") != package
            or not re.fullmatch(r"[a-f0-9]{40}", media["sourceSha"])
            or not re.fullmatch(r"[a-f0-9]{64}", media["isoSha256"])):
        raise ValueError("Select the exact Windows x86 package and replay media")
    receipt = media_file.resolve(strict=True)
    state = serial.with_name("running.json").resolve(strict=True)
    if (not receipt.is_relative_to(root) or receipt.name != "media.json"
            or serial.resolve() != receipt.parent / "guest" / "guest-serial.log"
            or state != receipt.parent / "guest" / "running.json"
            or not output.is_relative_to(root / "reports") or output.is_relative_to(receipt.parent)):
        raise ValueError("Select one replay and a separate local report folder")
    running = json.loads(state.read_bytes())
    name = f"emulebb-phase2-win10x86-{media['sourceSha'][:8]}"
    if (running.get("name") != name or running.get("packageSha256") != package
            or running.get("replayIsoSha256") != media["isoSha256"] or running.get("unattended") is not True
            or running.get("startupProvisioning") is not False or running.get("restrictedNetworking") is not True
            or type(running.get("pid")) is not int or running["pid"] <= 0):
        raise ValueError("The active Windows x86 guest differs from the selected media")
    import psutil

    guest = psutil.Process(running["pid"])
    argv = guest.cmdline()
    pairs = list(zip(argv, argv[1:]))
    consoles = [Path(value[5:]) for option, value in pairs if option == "-serial" and value.startswith("file:")]
    if (guest.name().lower() != "qemu-system-i386.exe" or ("-name", name) not in pairs
            or consoles != [serial.resolve()]):
        raise ValueError("The selected process is not the owner of this replay console")
    # WHY: Actions removes its temporary report immediately after the job.
    # Waiting for process exit leaves the guest, volume lease and shutdown checks with the runner.
    print("Waiting for the selected Windows x86 guest to exit", flush=True)
    guest.wait()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    for option in ("serial", "media-receipt", "output-dir"):
        parser.add_argument(f"--{option}", type=Path, required=True)
    parser.add_argument("--wait-for-package-sha256", metavar="SHA256",
                        help="On Windows, observe the running guest once and keep a separate local diagnostic.")
    args = parser.parse_args()
    output = args.output_dir.resolve()
    root = get_workspace_output_root().resolve(strict=True)
    if output == root or not output.is_relative_to(root) or output.exists():
        parser.error("Select a fresh evidence folder below the workspace output root")
    media = json.loads(args.media_receipt.read_bytes())
    if media["status"] != "verified-media-only":
        raise ValueError("Select verified replay media")
    observing = args.wait_for_package_sha256 is not None
    if observing:
        _wait_for_guest(args.serial, args.media_receipt, media, args.wait_for_package_sha256, root, output)
    if args.serial.stat().st_size > 16 * 1024 * 1024:
        raise ValueError("Select an exact media receipt and a bounded guest serial log")
    console = args.serial.read_bytes()
    records = _records(console)
    if b"RECEIPT" in records:
        _verify_receipt(json.loads(records[b"RECEIPT"]), media)
    elif b"EXIT" in records:
        failure = json.loads(records[b"EXIT"])
        if (failure["harnessSha"] != media["harnessSha"] or type(failure["exitCode"]) is not int
                or not 0 < failure["exitCode"] <= 255):
            raise ValueError("Windows x86 failure record differs from its selected harness")
    names = {
        b"LOG": "lifecycle.log", b"RECEIPT": "package-smoke.json",
        b"EXIT": "lifecycle-failure.json", b"WRAPPER-ERROR": "guest-wrapper-error.txt",
    }
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=output.parent, prefix=".windows-x86-evidence-") as temporary:
        staging = Path(temporary) / "evidence"
        staging.mkdir()
        passed = b"RECEIPT" in records
        if not observing or not passed:
            for key, data in records.items():
                (staging / names[key]).write_bytes(data)
        if observing:
            diagnostic = {"publicationEligible": False, "packageSha256": args.wait_for_package_sha256,
                          "serialSha256": hashlib.sha256(console).hexdigest(),
                          "stage": "receipt-verified" if passed else failure_stage(staging)}
            (staging / "observation.json").write_text(json.dumps(diagnostic) + "\n", encoding="utf-8")
        staging.rename(output)
    print(output)
    return 0 if b"RECEIPT" in records else 1
