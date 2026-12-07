"""Recover exact Windows x86 package evidence from its isolated guest console."""

from __future__ import annotations

import argparse
import base64
import gzip
import hashlib
from io import BytesIO
import json
from pathlib import Path
import re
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


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    for option in ("serial", "media-receipt", "output-dir"):
        parser.add_argument(f"--{option}", type=Path, required=True)
    args = parser.parse_args()
    output = args.output_dir.resolve()
    root = get_workspace_output_root().resolve(strict=True)
    if output == root or not output.is_relative_to(root) or output.exists():
        parser.error("Select a fresh evidence folder below the workspace output root")
    media = json.loads(args.media_receipt.read_bytes())
    if media["status"] != "verified-media-only" or args.serial.stat().st_size > 16 * 1024 * 1024:
        raise ValueError("Select an exact media receipt and a bounded guest serial log")
    records = _records(args.serial.read_bytes())
    if b"RECEIPT" in records:
        _verify_receipt(json.loads(records[b"RECEIPT"]), media)
    elif b"EXIT" in records:
        failure = json.loads(records[b"EXIT"])
        if failure["harnessSha"] != media["harnessSha"] or not 0 < failure["exitCode"] <= 255:
            raise ValueError("Windows x86 failure record differs from its selected harness")
    names = {
        b"LOG": "lifecycle.log", b"RECEIPT": "package-smoke.json",
        b"EXIT": "lifecycle-failure.json", b"WRAPPER-ERROR": "guest-wrapper-error.txt",
    }
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=output.parent, prefix=".windows-x86-evidence-") as temporary:
        staging = Path(temporary) / "evidence"
        staging.mkdir()
        for key, data in records.items():
            (staging / names[key]).write_bytes(data)
        staging.rename(output)
    print(output)
    return 0 if b"RECEIPT" in records else 1
