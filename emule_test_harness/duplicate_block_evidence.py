"""Compare duplicate upload decisions from two live, process-bound diagnostics runs."""

from __future__ import annotations

import hashlib
from pathlib import Path

from .ed2k_file_observer import OBSERVER_HASH, Ed2kFilePeerObserver
from .rust_metadata import ED2K_PART_SIZE

# Nonzero part and offsets catch confusing relative positions with wire offsets.
BLOCK = (ED2K_PART_SIZE + 4096, ED2K_PART_SIZE + 8192)
FOLLOW_UP = (BLOCK[1], BLOCK[1] + 4096)
QUEUED = "upload_duplicate_queued_block_rejected"
DONE = "upload_duplicate_done_block_rejected"


def observe(*, host: str, port: int, source: str, file_hash: str, fixture: Path) -> dict:
    """Repeat A in a single request, then repeat it with fresh B after receiving A."""
    with fixture.open("rb") as content, Ed2kFilePeerObserver(
        host, port, timeout_seconds=20, source_host=source, tcp_port=5217,
    ) as peer:
        if not peer.filename_available(file_hash) or not peer.start_upload(file_hash):
            raise RuntimeError("Expected an upload grant for the completed comparison file")
        blocks = []
        for expected in (BLOCK, FOLLOW_UP):
            peer.send_range_request(file_hash, [BLOCK, expected])
            start, end = expected
            data = peer.receive_range(file_hash, start, end)
            content.seek(start)
            if data is None or len(data) != end - start or data != content.read(end - start):
                raise RuntimeError("Unexpected upload bytes during duplicate-block comparison")
            blocks.append({"start": start, "end": end, "sha256": hashlib.sha256(data).hexdigest()})
        return {"fileHash": file_hash.lower(), "peerHash": OBSERVER_HASH.hex(), "received": blocks}


def transfer_records(records) -> list[dict]:
    """Keep the original two-client transfer separate from the subsequent upload probe."""
    # Both transfers use the same file. Only the dedicated observer's events
    # belong to the second exchange. Keep unattributed frames in the exact check.
    observer = OBSERVER_HASH.hex()
    return [record for record in records if record.get("keys", {}).get("peerHash") != observer]


def rejections(records, file_hash: str) -> list[dict]:
    """Validate rejection events in run order, excluding observe-only repeat events."""
    selected = [
        event for event in records
        if event["family"] == "bad_peer" and event["event"] in (QUEUED, DONE)
        and event["keys"].get("peerHash") == OBSERVER_HASH.hex()
    ]
    if [event["event"] for event in selected] != [QUEUED, DONE]:
        raise ValueError("Expected exactly one queued rejection followed by one completed rejection")
    observed = []
    for count, event in enumerate(selected, 1):
        body = event["body"]
        state = "queued" if count == 1 else "completed"
        required = {
            "repeatCount": count,
            "windowSeconds": 3600,
            "startOffset": BLOCK[0],
            "endOffset": BLOCK[1],
            "partIndex": 1,
        }
        if (
            event["keys"].get("fileHash") != file_hash.lower()
            or event["severity"] != "medium"
            or body.get("action") != "reject_block_request"
            or body.get("reason") != f"Duplicate upload block request already {state} in slot"
            or "behavior" in body
            or any(type(body.get(key)) is not int or body[key] != value for key, value in required.items())
        ):
            raise ValueError(f"Wrong {state} duplicate-block diagnostic at sequence {event['seq']}")
        observed.append({"event": event["event"], "seq": event["seq"], **body})
    return observed
