"""Keep the two classic server epochs verifiable after packet trace rotation."""

from __future__ import annotations

from datetime import datetime

from . import ed2k_wire

EPOCH_COUNTS = [200, 150]
CATALOG_FILES = 1_000
SOFT_LIMIT = sum(EPOCH_COUNTS)
QUIET_SECONDS = 62.0


def publication_transcript(packets: list[dict], endpoint: str) -> list[dict]:
    """Retain only the login boundaries and raw outbound offers, never login payloads."""
    trace = []
    for packet in packets:
        if (packet["direction"] != "send" or packet["flow"] != "server"
                or packet["remote_addr"] != endpoint
                or packet["opcode"] not in (ed2k_wire.OP_LOGINREQUEST, ed2k_wire.OP_OFFERFILES)):
            continue
        row = {"opcode": packet["opcode"], "tsUtc": packet["ts_utc"], "endpoint": endpoint}
        if packet["opcode"] == ed2k_wire.OP_OFFERFILES:
            row["payloadHex"] = packet["payload_hex"]
        trace.append(row)
        if len(trace) > 6:
            raise ValueError("Unexpected extra login or publication in classic offer witness")
    return trace


def validate_epochs(trace: object, endpoint: str, epochs: int) -> list[int]:
    """Reparse each packet. A reconnect resets the distinct-file budget."""
    if epochs not in (1, 2) or not isinstance(trace, list) or len(trace) != epochs * 3:
        raise ValueError("Expected one login and two classic offers per epoch")
    observed = []
    previous = None
    hashes = set()
    for index, row in enumerate(trace):
        login = index % 3 == 0
        fields = {"opcode", "tsUtc", "endpoint"} if login else {"opcode", "tsUtc", "endpoint", "payloadHex"}
        opcode = ed2k_wire.OP_LOGINREQUEST if login else ed2k_wire.OP_OFFERFILES
        if (not isinstance(row, dict) or set(row) != fields or row["endpoint"] != endpoint
                or type(row["opcode"]) is not int or row["opcode"] != opcode
                or not isinstance(row["tsUtc"], str)):
            raise ValueError("Classic offer witness has an unexpected packet or server")
        stamp = datetime.fromisoformat(row["tsUtc"])
        if stamp.tzinfo is None or (previous is not None and stamp < previous):
            raise ValueError("Classic offer packets must be ordered by absolute time")
        if login:
            if previous is not None and (stamp - previous).total_seconds() < 60:
                raise ValueError("Classic offer epoch did not observe a full quiet tick")
            hashes.clear()
        else:
            if index % 3 == 2 and (stamp - previous).total_seconds() < 59:
                raise ValueError("Classic offer continuation lost its pacing")
            payload = row["payloadHex"]
            if not isinstance(payload, str) or len(payload) > 2 * 1024 * 1024:
                raise ValueError("Classic offer payload is missing or oversized")
            batch = ed2k_wire.decode_offer_files(bytes.fromhex(payload))
            before = len(hashes)
            hashes.update(item["fileHash"] for item in batch)
            if len(hashes) - before != len(batch) or len(batch) != EPOCH_COUNTS[index % 3 - 1]:
                raise ValueError("Classic offers must publish 200 then 150 different files per epoch")
            observed.append(len(batch))
        previous = stamp
    return observed
