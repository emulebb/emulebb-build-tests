"""#732 controlled Kad publish/search and scripted off-exit reads.

This local control exercises kad.flow.publish and kad.flow.search against one
packaged Rust index. A scripted reader uses fixed TEST-NET aliases in the private VPN.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, closing
from dataclasses import dataclass, replace
import hashlib
from ipaddress import IPv4Address
from pathlib import Path
import select
import socket
import sqlite3
import struct
import time

from . import ed2k_wire as wire, native_kad_admission as admission, native_slot_recycle as slots
from .buddy_callback_probe import _kad_uint128_wire_bytes as wire_id
from .docker_ed2k_source_publisher import encode_hello_answer
from .ed2k_file_observer import Ed2kFilePeerObserver, OBSERVER_HASH
from .inbound_kad_publish import _kad_tag
from .scripted_actions import _md4_digest

PUBLISHER = "203.0.113.20"
READER = "192.0.2.20"
READER_TCP = 41005
READER_UDP = 51004
PAYLOAD = bytes([7]) + slots.PAYLOAD[1:]
FILE_HASH = _md4_digest(PAYLOAD)
TARGET = wire_id(FILE_HASH, "file")
# Keep both targets inside SEARCHTOLERANCE without exempting the publisher
# from normal non-LAN admission. Type 4 is a metadata-only large-file case.
NODE_ID = TARGET[:4] + hashlib.sha256(TARGET).digest()[:12]
LARGE_TARGET = TARGET[:-1] + bytes([TARGET[-1] ^ 1])
LARGE_BYTES = (1 << 32) + len(PAYLOAD)


@dataclass(frozen=True)
class Source:
    """Only the live datagram carries sender. The on-wire UDP tag names a service."""

    identity: bytes
    sender: int
    tcp: int
    crypt: int
    udp: int = 4672

    def tags(self, large: bool) -> bytes:
        size = (_kad_tag(wire.TAGTYPE_UINT64, wire.FT_FILESIZE, struct.pack("<Q", LARGE_BYTES)) if large else
                _kad_tag(wire.TAGTYPE_UINT16, wire.FT_FILESIZE, struct.pack("<H", len(PAYLOAD))))
        return b"".join((
            _kad_tag(wire.TAGTYPE_UINT8, 0xFF, b"\x04" if large else b"\x01"),
            _kad_tag(wire.TAGTYPE_UINT16, 0xFD, struct.pack("<H", self.tcp)),
            _kad_tag(wire.TAGTYPE_UINT16, 0xFC, struct.pack("<H", self.udp)),
            _kad_tag(wire.TAGTYPE_UINT8, 0xF3, bytes([self.crypt])),
            size,
        ))

    def publication(self, large: bool) -> bytes:
        return (b"\xe4\x44" + (LARGE_TARGET if large else TARGET) + wire_id(self.identity, "publisher")
                + b"\x05" + self.tags(large))


A = Source(b"kad-publisher-A!", 51001, 41001, 0)
B = Source(b"kad-publisher-B!", 51002, 41002, 1)
NEW_A = replace(A, crypt=3)
NEW_B = replace(B, crypt=0)
CHURN = replace(B, identity=b"kad-publisher-C!", tcp=41003)
ROTATED = replace(NEW_B, identity=b"kad-publisher-D!", crypt=1)
MOVED = replace(ROTATED, tcp=41004, udp=4673)


@dataclass(frozen=True)
class Step:
    """Each operation ends in an independent, size-qualified source query."""

    action: str
    source: Source | None
    expected: tuple[Source, ...]


# Each clean startup stays within the normal three-publication and three-query
# budgets. Reads after a restart precede *all* new publications to that file.
PHASES = {
    "publish": (
        Step("insert", A, (A,)),
        Step("insert", B, (A, B)),
        Step("refresh", NEW_A, (NEW_A, B)),
    ),
    "replay": (
        Step("restore", None, (NEW_A, B)),
        Step("refuse", CHURN, (NEW_A, B)),
        Step("refresh", NEW_B, (NEW_A, NEW_B)),
    ),
    "expiry": (
        Step("expire", None, (NEW_B,)),
        Step("rotate", ROTATED, (ROTATED,)),
        Step("move", MOVED, (MOVED,)),
    ),
    "reverseLarge": (
        Step("insert", B, (B,)),
        Step("insert", A, (B, A)),
        Step("refresh", NEW_B, (NEW_B, A)),
    ),
}


def decode_results(packet: bytes, expected: tuple[Source, ...], *, large: bool) -> list[dict]:
    """Reject wrong responder, incomplete/merged fields, duplicate IDs and trailing results."""
    target = LARGE_TARGET if large else TARGET
    size = LARGE_BYTES if large else len(PAYLOAD)
    incoming = wire._Reader(packet)
    if incoming.take(34) != b"\xe4\x3b" + NODE_ID + target or incoming.u16() != len(expected):
        raise ValueError("Unexpected Kad index, target or source count")
    pending = {source.identity: source for source in expected}
    results = []
    for _ in expected:
        identity = wire_id(incoming.take(16), "source")
        source = pending.pop(identity, None)
        if source is None or incoming.u8() != 6:
            raise ValueError("Unknown or duplicate Kad publisher or missing source fields")
        parsed = wire.decode_tag_sequence(incoming.take(42 if large else 36), 6)
        widths = {wire.FT_FILESIZE: wire.TAGTYPE_UINT64 if large else wire.TAGTYPE_UINT16, 0xFE: wire.TAGTYPE_UINT32,
                  0xFF: wire.TAGTYPE_UINT8, 0xFD: wire.TAGTYPE_UINT16, 0xFC: wire.TAGTYPE_UINT16, 0xF3: wire.TAGTYPE_UINT8}
        if any(widths.get(name) != encoded[0] for name, _, encoded in parsed):
            raise ValueError("Unexpected Kad source tag type")
        tags = {name: value for name, value, _ in parsed}
        if tags != {wire.FT_FILESIZE: size, 0xFE: int(IPv4Address(PUBLISHER)), 0xFF: 4 if large else 1,
                    0xFD: source.tcp, 0xFC: source.udp, 0xF3: source.crypt}:
            raise ValueError("Kad result changed a publisher's address, service ports, type, size or crypt flags")
        results.append({"id": identity.hex(), "host": str(IPv4Address(tags[0xFE])), "tcp": tags[0xFD],
                        "udp": tags[0xFC], "type": tags[0xFF], "crypt": tags[0xF3]})
    if incoming.remaining:
        raise ValueError("Unexpected Kad source reply length")
    return results


def _serve_block(listener, source: Source) -> None:
    """The publisher serves only the off-exit reader and the complete reserved block."""
    listener.settimeout(5)
    stream, address = listener.accept()
    with stream:
        deadline = time.monotonic() + 5

        def receive():
            return slots._receive(stream, deadline)

        def send(opcode, body=b""):
            stream.sendall(wire.encode_frame(opcode, body))

        hello = receive()
        reader_id = int.from_bytes(socket.inet_aton(READER), "little")
        if (address[0] != READER or (hello.marker, hello.opcode) != (wire.PROTO_EDONKEY, slots.OP_HELLO)
                or hello.payload != wire.peer_hello_payload(OBSERVER_HASH, reader_id, READER_TCP)):
            raise ValueError("Unexpected reader on the shared Kad listener")
        stream.sendall(encode_hello_answer(
            user_hash=source.identity, client_id=int.from_bytes(socket.inet_aton(PUBLISHER), "little"),
            tcp_port=source.tcp, kad_udp_port=source.udp,
        ))
        part, = slots.first_grant(stream=stream, receive=receive, send=send, trace=[], file_hash=FILE_HASH,
                                  file_size=len(PAYLOAD), file_name="shared-source.bin")
        stream.sendall(part.sending_part(0, PAYLOAD))


def _read_blocks(results: list[dict], proof: dict) -> None:
    """Dial only validated rows from the first cold query, independently of Kad ACK counts."""
    with ExitStack() as owned:
        listeners = {s.tcp: (owned.enter_context(socket.create_server((PUBLISHER, s.tcp))), s) for s in (NEW_A, B)}
        # A live listener plus a gateway counter distinguishes REJECT from an absent service.
        try:
            with socket.create_connection((PUBLISHER, A.tcp), timeout=3, source_address=(PUBLISHER, 0)):
                raise RuntimeError("Shared publisher unexpectedly reached the hairpin")
        except ConnectionRefusedError:
            proof["hairpinRejected"] = True
        worker = owned.enter_context(ThreadPoolExecutor(max_workers=1))
        for row in results:
            listener, source = listeners[row["tcp"]]
            serving = worker.submit(_serve_block, listener, source)
            with Ed2kFilePeerObserver(row["host"], row["tcp"], source_host=READER, tcp_port=READER_TCP) as reader:
                proof["connected"] += 1
                hello = reader.transcript[-1]
                answer = wire.Ed2kFrame(hello["protocolMarker"], hello["opcode"], bytes.fromhex(hello["payloadHex"]))
                if (answer.payload[:16].hex() != row["id"]
                        or wire.decode_hello_answer_ports(answer) != (row["tcp"], row["udp"])):
                    raise ValueError("Publisher HELLOANSWER did not match the Kad result")
                if not reader.start_upload(FILE_HASH.hex()):
                    raise ValueError("Publisher refused the off-exit reader")
                data = reader.request_range(FILE_HASH.hex(), 0, len(PAYLOAD))
                serving.result(timeout=6)
                if data != PAYLOAD or _md4_digest(data) != FILE_HASH:
                    raise ValueError("Off-exit reader received a different block")
                proof["blocks"].append({"id": row["id"], "tcp": row["tcp"], "bytes": len(data),
                                        "sha256": hashlib.sha256(data).hexdigest()})
                proof["verifiedBlocks"] += 1


def _publish(sock, step: Step, large: bool) -> dict:
    source = step.source
    packet = source.publication(large)
    sock.send(packet)
    sock.settimeout(2 if step.action == "refuse" else 5)
    try:
        ack = sock.recv(128)
    except TimeoutError:
        if step.action != "refuse":
            raise
        ack = None
    # The stock 1000-slot limit yields 1 for an empty target and 0 for
    # either one or two incumbents. A refusal has no response on the wire.
    load = 1 if step.action == "insert" and len(step.expected) == 1 else 0
    wanted = None if step.action == "refuse" else b"\xe4\x4b" + packet[2:18] + bytes([load])
    if ack != wanted:
        raise ValueError("Unexpected Kad publication acknowledgement or load")
    return {"id": source.identity.hex(), "observedUdp": source.sender, "tcp": source.tcp, "udp": source.udp,
            "ackHex": ack.hex() if ack else None,
            "acknowledged": ack is not None, "load": ack[-1] if ack else None, "datagramHex": packet.hex()}


def run_phase(phase: str, index: tuple[str, int], record) -> None:
    """Run once inside the private gateway. No caller-selected destinations or retry loops."""
    from .gluetun_recovery_peer import READER_PORT, SHARED_IP

    if index != (SHARED_IP, READER_PORT):
        raise ValueError("Expected the isolated Kad index translation")
    large = phase == "reverseLarge"
    target = LARGE_TARGET if large else TARGET
    size = LARGE_BYTES if large else len(PAYLOAD)
    query = b"\xe4\x34" + target + struct.pack("<HQ", 0, size)
    proof = {"kind": "indexPhase", "phase": phase, "index": list(index), "reader": READER, "readerUdp": READER_UDP,
             "steps": [],
             "publisherIp": PUBLISHER, "observedSenderPorts": [], "queryHex": query.hex(),
             "fileHash": wire_id(target, "target").hex(), "fileBytes": size, "accepted": 0, "refreshed": 0,
             "refused": 0, "returned": 0, "connected": 0, "verifiedBlocks": 0, "blocks": []}
    with ExitStack() as owned:
        publishers = {}
        for source in (A, B):
            sock = owned.enter_context(admission._socket(PUBLISHER, source.sender))
            sock.connect(index)
            # A matching PONG independently confirms what the daemon saw.
            admission._measure_ping(sock)
            proof["observedSenderPorts"].append(sock.getsockname()[1])
            publishers[source.sender] = sock
        reader = owned.enter_context(admission._socket(READER, READER_UDP))
        reader.connect(index)
        reader.settimeout(5)
        for step in PHASES[phase]:
            row = {"action": step.action}
            if step.source:
                row["publish"] = _publish(publishers[step.source.sender], step, large)
            reader.send(query)
            packet = reader.recv(2048)
            results = decode_results(packet, step.expected, large=large)
            row.update(results=results, replyBytes=len(packet), replyHex=packet.hex())
            proof["steps"].append(row)
            if step.source:
                if step.action == "refuse":
                    # Require silence AND an independent unchanged pair, then a
                    # successful refresh from the very same observed UDP socket.
                    proof["refused"] += 1
                else:
                    proof["accepted"] += 1
                    if step.action != "insert":
                        proof["refreshed"] += 1
            # Count the independent read of interest once per phase.
            if step.action in ("restore", "expire") or (step.action == "insert" and len(results) == 2):
                proof["returned"] = len(results)
            if step.action == "restore":
                _read_blocks(results, proof)
        if select.select([reader, *publishers.values()], [], [], 0.25)[0]:
            raise RuntimeError("Unmatched or delayed Kad response")
    record(proof)


def check_phase(proof: dict, phase: str) -> None:
    """Reject incomplete peer evidence before the controller accepts a checkpoint."""
    large = phase == "reverseLarge"
    steps = PHASES[phase]
    target = LARGE_TARGET if large else TARGET
    size = LARGE_BYTES if large else len(PAYLOAD)
    returned = 1 if phase == "expiry" else 2
    counts = {
        "accepted": sum(step.source is not None and step.action != "refuse" for step in steps),
        "refreshed": sum(step.action in ("refresh", "rotate", "move") for step in steps),
        "refused": int(phase == "replay"), "returned": returned,
        "connected": 2 if phase == "replay" else 0, "verifiedBlocks": 2 if phase == "replay" else 0,
    }
    if (proof["reader"] != READER or proof["readerUdp"] != READER_UDP or proof["publisherIp"] != PUBLISHER
            or proof["fileBytes"] != size or proof["fileHash"] != wire_id(target, "file").hex()
            or proof["queryHex"] != (b"\xe4\x34" + target + struct.pack("<HQ", 0, size)).hex()
            or proof["observedSenderPorts"] != [A.sender, B.sender]
            or any(type(proof[key]) is not int or proof[key] != count for key, count in counts.items())):
        raise ValueError("Incomplete shared Kad endpoints or counts")
    for step, row in zip(steps, proof["steps"], strict=True):
        packet = bytes.fromhex(row["replyHex"])
        if (row["action"] != step.action or row["replyBytes"] != len(packet)
                or row["results"] != decode_results(packet, step.expected, large=large)):
            raise ValueError("Shared Kad observation does not match its lookup")
        if step.source:
            publication = row["publish"]
            load = None if step.action == "refuse" else int(step.action == "insert" and len(step.expected) == 1)
            ack = None if load is None else (b"\xe4\x4b" + target + bytes([load])).hex()
            if (publication["datagramHex"] != step.source.publication(large).hex()
                    or publication["id"] != step.source.identity.hex() or publication["tcp"] != step.source.tcp
                    or publication["udp"] != step.source.udp or publication["ackHex"] != ack or publication["load"] != load
                    or publication["observedUdp"] != step.source.sender
                    or publication["acknowledged"] is not (step.action != "refuse")):
                raise ValueError("Shared Kad publication is missing its sender or acknowledgement")
        elif "publish" in row:
            raise ValueError("Unexpected publication before cold lookup")
    if phase == "replay":
        expected = [{"id": row["id"], "tcp": row["tcp"], "bytes": len(PAYLOAD),
                     "sha256": hashlib.sha256(PAYLOAD).hexdigest()} for row in proof["steps"][0]["results"]]
        if proof.get("hairpinRejected") is not True or proof["blocks"] != expected:
            raise ValueError("Missing non-hairpin control or verified blocks from both returned publishers")
    elif proof["blocks"]:
        raise ValueError("Unexpected transfer outside the off-exit read")


def check_rows(snapshot: Path, phase: str, *, aged_copy: Path | None = None) -> int:
    """Check the stopped index's durable keys and exact fields. Age only a separate copy."""
    expected = PHASES[phase][-1].expected
    large = phase == "reverseLarge"
    digest = wire_id(LARGE_TARGET, "file") if large else FILE_HASH
    with closing(sqlite3.connect(snapshot.resolve().as_uri() + "?mode=ro", uri=True)) as db:
        rows = db.execute(
            "SELECT publisher_id, ed2k_hash, source_ip, source_tcp_port, source_udp_port, valid, raw_tags "
            "FROM kad_source_publishes WHERE target_node_id=? LIMIT 3", (digest,),
        ).fetchall()
        wanted = {(s.identity, digest, PUBLISHER, s.tcp, s.udp, 1, b"\x05\x00" + s.tags(large)) for s in expected}
        if len(rows) != len(wanted) or set(rows) != wanted:
            raise ValueError("Stopped Kad index did not preserve the exact publisher keys and source fields")
        if aged_copy is not None:
            if phase != "replay" or aged_copy.parent.resolve() != snapshot.parent.resolve():
                raise ValueError("Only a replay checkpoint may seed the isolated expiry control")
            aged_copy.touch(mode=0o600, exist_ok=False)
            with closing(sqlite3.connect(aged_copy)) as aged, aged:
                db.backup(aged)
                changed = aged.execute(
                    "UPDATE kad_source_publishes SET observed_at_s = observed_at_s - ? "
                    "WHERE target_node_id=? AND publisher_id=? AND source_ip=? AND source_tcp_port=? "
                    "AND source_udp_port=? AND valid=1",
                    (5 * 3600 + 1, digest, A.identity, PUBLISHER, A.tcp, A.udp),
                ).rowcount
                if changed != 1:
                    raise RuntimeError("Expected to age precisely A and leave B intact")
    return len(rows)
