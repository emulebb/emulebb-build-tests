"""Verify classic publication after trace rotation or delayed server negotiation."""

from __future__ import annotations

from datetime import datetime
from ipaddress import IPv4Address
from select import select
import socket
import time

from . import ed2k_wire

EPOCH_COUNTS = [200, 150]
CATALOG_FILES = 1_000
SOFT_LIMIT = sum(EPOCH_COUNTS)
QUIET_SECONDS = 62.0

# Final local result type, stock offer string, negotiated offer ID. Keep
# server-specific reply IDs independent of all three fixture expectations.
TYPE_CONTROLS = {
    "Orchid.Book.m4b": ("Audio", "Audio", 1),
    "Orchid.Film.m2ts": ("Video", "Video", 2),
    "Orchid.Photo.cr2": ("Image", "Image", 3),
    "Orchid.Package.msi": ("Pro", "Pro", 4),
    "Orchid.Addon.xpi": ("Pro", "Pro", 4),
    "Orchid.Sheet.xlsx": ("Doc", "Doc", 5),
    "Orchid.Bundle.zip": ("Arc", "Pro", 4),
    "Orchid.Comic.cbz": ("Arc", "Pro", 4),
    "Orchid.Disc.iso": ("Iso", "Pro", 4),
    "Orchid.List.emulecollection": ("EmuleCollection", "EmuleCollection", None),
    # The persisted result keeps its Unknown placeholder when an observation
    # supplies no usable type. Neither name should carry an offer type tag.
    "Orchid.Unknown.zzunknown": ("Unknown", None, None),
    "Orchid": ("Unknown", None, None),
}
OFFER_TYPE_NAMES = (*TYPE_CONTROLS, "mp3")


def check_offered_types(packets: list[dict]) -> dict:
    """Validate the original file-type tags independently of server indexing."""
    logins = [
        bytes.fromhex(p["payload_hex"]) for p in packets
        if p["direction"] == "recv" and p["opcode"] == ed2k_wire.OP_IDCHANGE
    ]
    if len(logins) != 1 or len(logins[0]) < 8:
        raise ValueError("Expected one server login including the TCP capability flags")
    integers = bool(int.from_bytes(logins[0][4:8], "little") & 0x80)
    expected = {
        name: code if integers and code is not None else term
        for name, (_, term, code) in TYPE_CONTROLS.items()
    }
    expected["mp3"] = None
    observed = {}
    for packet in packets:
        if packet["direction"] != "send" or packet["opcode"] != ed2k_wire.OP_OFFERFILES:
            continue
        for row in ed2k_wire.decode_offer_files(bytes.fromhex(packet["payload_hex"]), include_types=True):
            name = row["name"]
            if name in expected:
                if name in observed:
                    raise ValueError(f"Duplicate OFFERFILES control {name}")
                observed[name] = row["fileType"]
    if observed != expected:
        raise ValueError(f"Wrong OFFERFILES type tags (integer flag {integers}): {observed!r}")
    return {"integerTypes": integers, "offeredTypes": observed}


def result_type_tags(packets: list[dict]) -> dict:
    """Record what this server actually returned without prescribing a reply enum."""
    observed = {}
    for packet in packets:
        if packet["direction"] != "recv" or packet["opcode"] != ed2k_wire.OP_SEARCHRESULT:
            continue
        for row in ed2k_wire.decode_search_results(bytes.fromhex(packet["payload_hex"]), include_types=True):
            name = row["name"]
            if name in TYPE_CONTROLS:
                observed[name] = row["fileType"]
    if observed.keys() != TYPE_CONTROLS.keys():
        raise ValueError(f"Missing result packet evidence for {sorted(TYPE_CONTROLS.keys() - observed.keys())}")
    return observed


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


# The server binds this v1 policy at login. Its first IDENT is delayed,
# while the client's local five-second decision and wire clock stay real.
LATE_FILES = 401
LATE_BATCH = 50
_LATE_SIZES = (200,) + (LATE_BATCH,) * 8 + (1,)
_LATE_POLICY = {
    0x88: 1000, 0x89: 5000, "offerfiles_v": 1,
    "offerfiles_batch_max": LATE_BATCH, "offerfiles_min_interval_ms": 500,
}


def _require_tags(decoded: dict, expected: dict) -> None:
    for name, expected_value in expected.items():
        values = [tag["value"] for tag in decoded["tags"] if tag["name"] == name]
        if values != [expected_value]:
            raise ValueError(f"Missing, repeated or incorrect publication tag {name}")


def _offer_hashes(payload: bytes, expected: int, catalog: set[str], indexed: set[str]) -> set[str]:
    rows = ed2k_wire.decode_offer_files(payload)
    hashes = {row["fileHash"] for row in rows}
    if (len(rows) != expected or len(hashes) != expected or hashes - catalog or hashes & indexed
            or any(row["sizeLow"] != 4 or row["sizeHigh"] not in (None, 0) for row in rows)):
        raise ValueError(f"Expected {expected} new 4-byte files in one publication packet")
    return hashes


def _late_progress(status: dict, control, nickname: str) -> dict:
    current = status["servers"]["currentServer"]
    stats = control.stats()["data"]["offer_v1"]
    return {
        "mode": current["offerFilesMode"],
        "maximum": current["offerFilesBatchMax"],
        "spacingMs": current["offerFilesMinIntervalMs"],
        "published": current["offerFilesPublishedEntries"],
        "pending": current["offerFilesPendingEntries"],
        "indexed": int(control.wait_for_client(nickname, 5.0)["shared_files"]),
        **{key: int(stats[key]) for key in ("requested", "sessions", "oversized", "batches", "records")},
    }


def _expect_progress(read, seen: int, accepted: int, *, before_ident: bool = False) -> dict:
    # One fresh upstream process, one v1 login and no other publisher.
    expected = {
        "mode": "legacy", "maximum": 200 if before_ident else LATE_BATCH, "spacingMs": 60_000,
        "published": seen, "pending": LATE_FILES - seen, "indexed": accepted,
        "requested": 1, "sessions": 1, "oversized": 1,
        "batches": (accepted + LATE_BATCH - 1) // LATE_BATCH, "records": accepted,
    }
    deadline = time.monotonic() + 5
    while True:
        actual = read()
        if actual == expected:
            return actual
        if time.monotonic() >= deadline:
            raise ValueError(f"Publication progress diverged, expected {expected}, got {actual}")
        time.sleep(0.05)


def _delay_ident(client, upstream, publisher_port: int, nickname: str) -> tuple[bytes, float]:
    from .native_server_login import receive_frame

    deadline = time.monotonic() + 30
    raw, login = receive_frame(client, deadline)
    if login.opcode != ed2k_wire.OP_LOGINREQUEST:
        raise ValueError("Expected a clear publisher login")
    identity = ed2k_wire.decode_login_request(login.payload)
    if identity["tcp_port"] != publisher_port:
        raise ValueError("Unexpected local publisher port")
    _require_tags(identity, {ed2k_wire.CT_NAME: nickname, "offerfiles_v": 1})
    upstream.sendall(raw)
    # The private managed server has one welcome line and no extra messages.
    assigned = 0.0
    for expected in (ed2k_wire.OP_IDCHANGE, ed2k_wire.OP_SERVERSTATUS, 0x38, ed2k_wire.OP_SERVERIDENT):
        raw, welcome = receive_frame(upstream, deadline)
        if welcome.opcode != expected:
            raise ValueError(f"Unexpected server welcome opcode {welcome.opcode}")
        if expected == ed2k_wire.OP_SERVERIDENT:
            _require_tags(ed2k_wire.decode_server_ident(welcome.payload), _LATE_POLICY)
            return raw, assigned
        if expected == ed2k_wire.OP_IDCHANGE:
            assigned = time.monotonic()
        client.sendall(raw)
    raise ValueError("Missing IDENT")


def _next_publication(client, upstream, deadline: float) -> tuple[bytes, bytes, float] | None:
    from .native_server_login import receive_frame

    # Wait for the next real sender deadline. Service ordinary status and
    # empty keepalives only, without creating a general TCP forwarding path.
    while (remaining := deadline - time.monotonic()) > 0:
        ready, _, _ = select([client, upstream], [], [], remaining)
        if upstream in ready:
            raw, frame = receive_frame(upstream, time.monotonic() + 5)
            if frame.opcode not in (ed2k_wire.OP_SERVERSTATUS, 0x38):
                raise ValueError(f"Unexpected post-login server opcode {frame.opcode}")
            client.sendall(raw)
        if client in ready:
            stamp = time.monotonic()
            raw, frame = receive_frame(client, stamp + 5)
            if frame.opcode != ed2k_wire.OP_OFFERFILES:
                raise ValueError(f"Unexpected publisher opcode {frame.opcode}")
            if frame.payload != bytes(4):
                return raw, frame.payload, stamp
            upstream.sendall(raw)
    return None


def _confirm_index(observer, get, expected: set[str]) -> dict:
    from .ed2k_file_observer import exact_search_row

    discovered, credited = set(), set()
    for file_hash in sorted(expected):
        digest = bytes.fromhex(file_hash)
        row = exact_search_row(observer.search_hash(digest), digest)
        if row is not None and row["size"] == 4:
            discovered.add(row["hash"].lower())
        detail = get(f"/library/files/{file_hash}")
        publication = detail["publication"]["ed2k"]
        if (detail["hash"].lower() == file_hash and publication["state"] == "published"
                and publication["lastSuccessAt"] is not None):
            credited.add(file_hash)
    if discovered != expected or credited != expected:
        raise ValueError(f"Of {len(expected)} distinct files, {len(discovered)} searchable and {len(credited)} credited")
    return {"searched": len(discovered), "credited": len(credited), "hashes": sorted(discovered)}


def _check_publications(client, upstream, evidence, read, ident, assigned, catalog):
    indexed = set()
    packets = evidence["packets"] = []
    previous = assigned
    for number, size in enumerate(_LATE_SIZES):
        observed = _next_publication(client, upstream, previous + (75 if number else 15))
        if observed is None:
            raise TimeoutError(f"Missing OFFERFILES packet {number + 1}")
        raw, payload, stamp = observed
        gap = stamp - previous
        if gap < (59.0 if number else 4.95):
            raise ValueError(f"Premature OFFERFILES after {gap:.3f} seconds")
        previous = stamp
        hashes = _offer_hashes(payload, size, catalog, indexed)
        record = {"count": size, "gapSeconds": round(gap, 3), "hashes": sorted(hashes)}
        packets.append(record)
        upstream.sendall(raw)
        if number == 0:
            # The native server received an invalid packet but indexed nothing.
            record["progress"] = _expect_progress(read, size, 0, before_ident=True)
            time.sleep(max(0.0, assigned + 6.0 - time.monotonic()))
            evidence["identDelaySeconds"] = round(time.monotonic() - assigned, 3)
            client.sendall(ident)
            evidence["afterIdent"] = _expect_progress(read, 0, 0)
        else:
            indexed.update(hashes)
            record["progress"] = _expect_progress(read, len(indexed), len(indexed))
    if indexed != catalog:
        raise ValueError("Reconciled offers do not cover the complete initial catalog")
    if _next_publication(client, upstream, previous + QUIET_SECONDS) is not None:
        raise ValueError("Unexpected additional OFFERFILES packet after reconciliation")
    evidence["quietSeconds"] = QUIET_SECONDS
    evidence["afterQuietTick"] = _expect_progress(read, LATE_FILES, LATE_FILES)


def observe_delayed_offers(
    *, evidence: dict, server_control, server: tuple[str, int], listen: tuple[str, int],
    publisher_port: int, nickname: str, base_url: str, api_key: str,
) -> None:
    """Hold only the native server's first IDENT until the rejected classic batch is visible."""
    from . import rust_local_ed2k
    from .ed2k_file_observer import OBSERVER_HASH, OBSERVER_NICK, OBSERVER_PORT
    from .rust_rest_contract import iter_library_files

    def get(path: str) -> dict:
        return rust_local_ed2k.request_json(base_url, "GET", "/api/v1" + path, api_key)

    def read() -> dict:
        return _late_progress(get("/status"), server_control, nickname)

    for host, _ in (listen, server):
        address = IPv4Address(host)
        if not address.is_private or address.is_unspecified or address.is_multicast or address.is_reserved:
            raise ValueError("Delayed IDENT requires a local private IPv4 fixture")
    catalog = {row["hash"].lower() for row in iter_library_files(get, view="shared")}
    if len(catalog) != LATE_FILES or get("/status")["stats"]["ed2kConnected"] is not False:
        raise ValueError("Expected 401 distinct offline publisher files")
    evidence.update(catalogFiles=len(catalog), batchMax=LATE_BATCH)
    # Keep the auxiliary discovery port local and quiet. Do not let UDP
    # metadata bypass the controlled delay of the native TCP identification.
    with socket.socket() as listener, socket.socket(type=socket.SOCK_DGRAM) as quiet:
        quiet.bind((listen[0], listen[1] + 4))
        listener.bind(listen)
        listener.listen(1)
        listener.settimeout(30)
        rust_local_ed2k.request_json(base_url, "POST", "/api/v1/servers/operations/connect", api_key)
        peer, remote = listener.accept()
        with peer:
            if remote[0] != listen[0]:
                raise ValueError("Unexpected publisher address")
            with socket.create_connection(server, timeout=10, source_address=(listen[0], 0)) as upstream:
                ident, assigned = _delay_ident(peer, upstream, publisher_port, nickname)
                _check_publications(peer, upstream, evidence, read, ident, assigned, catalog)
                with ed2k_wire.Ed2kWireClient(*server, source_address=(listen[0], 0)) as observer:
                    observer.login(user_hash=OBSERVER_HASH, tcp_port=OBSERVER_PORT, nickname=OBSERVER_NICK)
                    evidence["confirmed"] = _confirm_index(observer, get, catalog)
                evidence["final"] = _expect_progress(read, LATE_FILES, LATE_FILES)
