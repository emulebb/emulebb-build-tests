from __future__ import annotations

import socket
import struct
from contextlib import ExitStack
from io import BytesIO
from threading import Event
from types import SimpleNamespace
from typing import Any
from unittest.mock import MagicMock

import pytest

from emule_test_harness import native_kad_reask as native
from emule_test_harness import relayed_reask_diagnostic_evidence as evidence
from emule_test_harness import relayed_reask_probe


FILE_HASH = bytes.fromhex("44556677889900112233AABBCCDDEEFF")
SOURCE_HASH = bytes.fromhex("527496B8DAFC1E30527496B8DAFC7E10")
BUDDY_ID = bytes.fromhex("6385A7C9EB0D2F416385A7C9EB0D8F21")
HOST = "127.0.0.1"
SOURCE_TCP_PORT = 31001
SOURCE_UDP_PORT = 31002
BUDDY_UDP_PORT = 31003
REQUESTER_PORTS = {"rust": 31004, "mfc": 31005}
QUEUE_RANK = 37
REQUEST_RAW = (
    bytes((relayed_reask_probe.OP_EMULEPROT, relayed_reask_probe.OP_REASKCALLBACKUDP))
    + BUDDY_ID
    + FILE_HASH
    + bytes.fromhex("0100000000")
)
ACK_RAW = relayed_reask_probe.encode_reask_ack(
    queue_rank=QUEUE_RANK,
    requester_udp_version=4,
)


def control() -> dict[str, object]:
    request = {
        "fileHash": FILE_HASH.hex(),
        "sourceIp": HOST,
        "sourceTcpPort": SOURCE_TCP_PORT,
        "sourceUdpPort": SOURCE_UDP_PORT,
        "sourceUserHash": SOURCE_HASH.hex(),
        "sourceUdpVersion": 4,
        "buddyIp": HOST,
        "buddyUdpPort": BUDDY_UDP_PORT,
        "buddyId": BUDDY_ID.hex(),
    }
    return {
        "request": request,
        "response": {
            "status": 200,
            "json": {
                "accepted": True,
                "fileHash": FILE_HASH.hex(),
                "sourceEndpoint": f"{HOST}:{SOURCE_UDP_PORT}",
                "sourceTcpPort": SOURCE_TCP_PORT,
                "sourceUserHash": SOURCE_HASH.hex(),
                "sourceUdpVersion": 4,
                "buddyEndpoint": f"{HOST}:{BUDDY_UDP_PORT}",
                "buddyId": BUDDY_ID.hex(),
                "state": "queued-lowid-source",
            },
        },
    }


def probe(client: str) -> dict[str, object]:
    decoded = relayed_reask_probe.decode_reask_callback_udp(
        REQUEST_RAW,
        source_udp_version=4,
    )
    return {
        "schema": "emulebb.relayed-reask-probe/1",
        "status": "completed",
        "targetLabel": client,
        "buddyEndpoint": f"{HOST}:{BUDDY_UDP_PORT}",
        "sourceEndpoint": f"{HOST}:{SOURCE_UDP_PORT}",
        "requesterEndpoint": f"{HOST}:{REQUESTER_PORTS[client]}",
        "request": {**decoded, "receivedAt": 1000.0},
        "response": {
            "protocol": relayed_reask_probe.OP_EMULEPROT,
            "opcode": relayed_reask_probe.OP_REASKACK,
            "rawHex": ACK_RAW.hex().upper(),
            "payloadHex": ACK_RAW[2:].hex().upper(),
            "queueRank": QUEUE_RANK,
            "sentBytes": len(ACK_RAW),
            "sentAt": 1000.1,
        },
    }


def sched_record(seq: int, event: str, body: dict[str, object]) -> dict[str, Any]:
    return {
        "schema": "diag_event_v2",
        "seq": seq,
        "family": "sched",
        "event": event,
        "keys": {
            "peer": f"{HOST}:{SOURCE_TCP_PORT}",
            "peerHash": SOURCE_HASH.hex(),
            "fileHash": FILE_HASH.hex(),
        },
        "body": body,
    }


def records() -> list[dict[str, Any]]:
    return [
        sched_record(
            1,
            "udp_reask_source_registered",
            {
                "outcome": "accepted",
                "sourceUdpEndpoint": f"{HOST}:{SOURCE_UDP_PORT}",
                "sourceUdpVersion": 4,
                "lowId": True,
                "buddyEndpoint": f"{HOST}:{BUDDY_UDP_PORT}",
                "buddyId": BUDDY_ID.hex(),
            },
        ),
        sched_record(
            2,
            "udp_reask_schedule_decision",
            {"outcome": "eligible", "reason": "eligible"},
        ),
        sched_record(
            3,
            "udp_reask_decision",
            {
                "outcome": "sent",
                "transportEligible": True,
                "reason": "callback_reask_sent",
                "path": "callback",
            },
        ),
        {
            "schema": "diag_event_v2",
            "seq": 4,
            "family": "ed2k_client_udp",
            "event": "packet",
            "keys": {
                "peer": f"{HOST}:{BUDDY_UDP_PORT}",
                "fileHash": FILE_HASH.hex(),
                "protocolMarker": relayed_reask_probe.OP_EMULEPROT,
                "opcode": relayed_reask_probe.OP_REASKCALLBACKUDP,
                "sendAttemptId": 9,
            },
            "body": {
                "direction": "send",
                "outcome": "attempted",
                "sendAttemptId": 9,
                "role": "buddy_relay_request",
                "transportMode": "plaintext",
                "obfuscated": False,
                "rawHex": REQUEST_RAW.hex(),
                "payloadHexTruncated": False,
            },
        },
        {
            "schema": "diag_event_v2",
            "seq": 5,
            "family": "ed2k_client_udp",
            "event": "send_outcome",
            "keys": {
                "peer": f"{HOST}:{BUDDY_UDP_PORT}",
                "sendAttemptId": 9,
            },
            "body": {
                "sendAttemptId": 9,
                "outcome": "send_succeeded",
                "deliveryKnown": True,
                "role": "buddy_relay_request",
            },
        },
        {
            "schema": "diag_event_v2",
            "seq": 6,
            "family": "ed2k_client_udp",
            "event": "packet",
            "keys": {
                "peer": f"{HOST}:{SOURCE_UDP_PORT}",
                "protocolMarker": relayed_reask_probe.OP_EMULEPROT,
                "opcode": relayed_reask_probe.OP_REASKACK,
            },
            "body": {
                "direction": "recv",
                "outcome": "accepted",
                "phase": "reask_reply",
                "transportMode": "plaintext",
                "obfuscated": False,
                "rawHex": ACK_RAW.hex(),
                "payloadHexTruncated": False,
            },
        },
        sched_record(
            7,
            "udp_reask_reply_applied",
            {
                "outcome": "applied",
                "replyOpcode": relayed_reask_probe.OP_REASKACK,
                "queueRank": QUEUE_RANK,
                "requestPendingAfter": False,
                "remoteQueueFullAfter": False,
            },
        ),
    ]


def native_rows():
    """Start with the same packet transcript, but derive both IDs from an asymmetric Kad record."""
    kad_id = bytes.fromhex("c9a78563412f0debc9a78563218f0deb")
    assert native.wire_id(kad_id, "buddy") == BUDDY_ID
    relay = native.NativeKadPeer(HOST, 41010, BUDDY_UDP_PORT, b"")
    source = native.NativeKadPeer(HOST, SOURCE_TCP_PORT, SOURCE_UDP_PORT, bytes(255 ^ b for b in kad_id), SOURCE_HASH)
    reader = native.NativeKadPeer("192.0.2.1", 41011, REQUESTER_PORTS["rust"], b"")
    entry = native.rendezvous.source_entry(source, relay, FILE_HASH, 256, stock_layout=True, crypt=0)
    assert bytes.fromhex(entry.buddy_id) == kad_id
    index = SimpleNamespace(bind_ip="192.0.2.2", udp_port=41234, node_id=b"I" * 16, returned=Event())
    index.returned.set()
    search = b"\xe4\x3b" + index.node_id + entry.target + b"\x01\x00" + entry.record
    callback = b"\xe4\x52" + kad_id + entry.target + struct.pack("<H", reader.tcp_port)
    held = socket.inet_aton(reader.bind_ip) + struct.pack("<H", reader.udp_port) + REQUEST_RAW[18:]
    rows = records()
    for row in rows:
        row["seq"] += 2
    rows[-1]["body"].update(
        queueRankApplied=True, buddyRankAfter=QUEUE_RANK, sourceRetainedAfter=True,
        nextReaskScheduled=True, udpTotalAfter=1, udpFailedAfter=0,
    )
    rows[:0] = [
        {"family": "kad_udp", "event": "packet", "seq": 1, "keys": {"peer": "192.0.2.2:41234"},
         "body": {"direction": "recv", "outcome": "accepted", "decodedHex": search.hex()}},
        {"family": "kad_udp", "event": "packet", "seq": 2, "keys": {"peer": relay.udp},
         "body": {"direction": "send", "outcome": "send_succeeded", "decodedHex": callback.hex()}},
    ]
    return rows, dict(source=source, reader=reader, relay=relay, digest=FILE_HASH, entry=entry,
                      indexes=[index], held_payload=held)


@pytest.mark.parametrize("reask_first", [False, True])
@pytest.mark.parametrize("fault", [None, "relay", "identity", "filename", "start", "timeout"])
def test_native_ack_requires_both_relays_and_a_live_callback(monkeypatch, reask_first, fault):
    _, args = native_rows()
    source, peer = args["source"], args["reader"]
    reader = native.NativeKadPeer(peer.bind_ip, peer.tcp_port, peer.udp_port, b"", b"R" * 16)
    buddy = bytes.fromhex(args["entry"].buddy_id)
    held = args["held_payload"]
    callback = native.callback(reader, buddy, FILE_HASH)[1]
    encode = native.ed2k_wire.encode_frame

    def mule(opcode, body):
        return bytes([native.wire.OP_EMULEPROT]) + encode(opcode, body)[1:]

    frames = [mule(native.wire.OP_CALLBACK, callback + (b"!" if fault == "relay" else b"")),
              mule(native.serving.REASK_TCP, held)]
    link = MagicMock()
    relay = BytesIO(b"".join(reversed(frames) if reask_first else frames))
    # A normal tick can trail the callback by more than the ACK allowance.
    now = 100.0
    monkeypatch.setattr(native, "time", SimpleNamespace(monotonic=lambda: now))

    def read_relay(size):
        nonlocal now
        if not reask_first and relay.tell() >= len(frames[0]):
            now = 125.0
        return relay.read(size)

    link.recv.side_effect = read_relay
    identity = reader.user_hash + socket.inet_aton(reader.bind_ip) + struct.pack("<H", reader.tcp_port)
    script = BytesIO(
        mule(native.ed2k_wire.OP_EMULEINFO, b"")
        + encode(native.wire.OP_HELLOANSWER, bytes(22) if fault == "identity" else identity)
        + encode(native.slots.OP_REQUESTFILENAME, FILE_HASH + (b"!" if fault == "filename" else b""))
        + encode(native.slots.OP_STARTUPLOADREQ, bytes(16) if fault == "start" else FILE_HASH)
    )
    stream, udp = MagicMock(), MagicMock()
    stream.__enter__.return_value = stream
    stream.recv.side_effect = script.read
    connect = MagicMock(return_value=stream)
    monkeypatch.setattr(socket, "create_connection", connect)
    if fault == "timeout":
        stream.recv.side_effect = TimeoutError

    def ack(payload, address):
        assert relay.read() == script.read() == b""
        stream.__exit__.assert_not_called()
        assert stream.sendall.call_count == 2
        assert stream.sendall.call_args_list[0].args == (native.source_hello(source),)
        name = native.rendezvous.FILE_NAME.encode("ascii")
        answer = encode(native.slots.OP_REQFILENAMEANSWER, FILE_HASH + struct.pack("<H", len(name)) + name)
        assert stream.sendall.call_args.args == (answer,)
        return len(payload)

    udp.sendto.side_effect = ack
    with ExitStack() as owned:
        if fault:
            with pytest.raises(TimeoutError if fault == "timeout" else ValueError):
                native.receive(owned, link, source, udp, reader, buddy, FILE_HASH)
            udp.sendto.assert_not_called()
            if fault == "relay":
                connect.assert_not_called()
            return
        assert native.receive(owned, link, source, udp, reader, buddy, FILE_HASH) == held
        connect.assert_called_once()
        assert connect.call_args.args == ((reader.bind_ip, reader.tcp_port),)
        assert connect.call_args.kwargs["source_address"] == (source.bind_ip, 0)
        assert 0 < connect.call_args.kwargs["timeout"] <= 20
        udp.sendto.assert_called_once_with(ACK_RAW, (reader.bind_ip, reader.udp_port))
    stream.__exit__.assert_called_once()


def test_native_reask_requires_correlated_file_relay_and_application():
    rows, args = native_rows()
    proof = native.evidence(rows, **args)
    assert proof["queueRank"] == QUEUE_RANK
    assert proof["sequences"]["applied"] == 9
    assert proof["waiter"]["buddyRankAfter"] == QUEUE_RANK
    assert proof["heldReaskHex"] == args["held_payload"].hex()


@pytest.mark.parametrize("field, value", [
    ("buddyRankAfter", native.INITIAL_RANK), ("sourceRetainedAfter", False), ("nextReaskScheduled", False),
    ("udpTotalAfter", 2), ("udpTotalAfter", True), ("udpFailedAfter", 1), ("udpFailedAfter", False),
])
def test_native_reask_requires_the_same_retained_waiter(field, value):
    rows, args = native_rows()
    rows[-1]["body"][field] = value
    with pytest.raises(ValueError, match="retained Buddy"):
        native.evidence(rows, **args)


@pytest.mark.parametrize("fault", ["publication", "index", "kad", "wrong-order", "other-id", "endpoint",
                                   "zero-file", "trailing", "ack", "unapplied", "late"])
def test_native_reask_rejects_partial_or_unrelated_evidence(fault):
    rows, args = native_rows()
    if fault == "publication":
        rows[0]["body"]["decodedHex"] += "00"
    elif fault == "index":
        args["indexes"][0].returned.clear()
    elif fault == "kad":
        body = rows[1]["body"]
        body["decodedHex"] = "e452" + BUDDY_ID.hex() + body["decodedHex"][36:]
    elif fault in {"wrong-order", "other-id"}:
        prefix = bytes.fromhex(args["entry"].buddy_id) if fault == "wrong-order" else b"X" * 16
        rows[5]["body"]["rawHex"] = (b"\xc5\x94" + prefix + REQUEST_RAW[18:]).hex()
    elif fault == "endpoint":
        args["held_payload"] = bytes(6) + REQUEST_RAW[18:]
    elif fault == "zero-file":
        args["held_payload"] = args["held_payload"][:6] + bytes(16) + REQUEST_RAW[34:]
    elif fault == "trailing":
        args["held_payload"] += b"\0"
    elif fault == "ack":
        rows[-2]["keys"]["peer"] = args["relay"].udp
    elif fault == "unapplied":
        rows[-1]["body"]["queueRankApplied"] = False
    elif fault == "late":
        rows[0]["seq"] = 10
    with pytest.raises(ValueError):
        native.evidence(rows, **args)


def test_stock_callback_hello_advertises_the_same_udp_identity():
    _, args = native_rows()
    source = args["source"]
    frame = native.ed2k_wire.decode_frame_bytes(native.source_hello(source), peer_protocol=True)
    data = frame.payload
    assert frame.opcode == native.ed2k_wire.OP_HELLO
    assert data[:23] == b"\x10" + SOURCE_HASH + struct.pack("<IH", 1, SOURCE_TCP_PORT)
    assert data[-6:] == bytes(6)
    count = int.from_bytes(data[23:27], "little")
    tags = {k: v for k, v, _ in native.ed2k_wire.decode_tag_sequence(data[27:-6], count)}
    assert tags == {1: native.NICK, 0xF9: SOURCE_UDP_PORT * 65537, 0xFA: 4 << 24}


def relay_rows():
    _, args = native_rows()
    source, reader, entry = args["source"], args["reader"], args["entry"]
    relay = native.NativeKadPeer(HOST, 41010, BUDDY_UDP_PORT, b"", b"C" * 16)
    held = f"{HOST}:50123"
    negative = ("192.0.2.3:41000", b"\xc5\x94" + b"X" * 16 + REQUEST_RAW[18:])
    buddy = bytes.fromhex(entry.buddy_id)
    offer = native.wire.encode_find_buddy_request(buddy_id=buddy, client_hash=SOURCE_HASH, tcp_port=SOURCE_TCP_PORT)
    reply = b"\xe4\x5a" + buddy + native.wire_id(relay.user_hash, "relay") + struct.pack("<H", relay.tcp_port)
    request, callback = native.callback(reader, buddy, FILE_HASH)
    rows = []

    def packet(family, peer, name, direction, outcome, **fields):
        rows.append({"event": "packet", "seq": len(rows) + 1, "keys": {"peer": peer}, "family": family,
                     "body": dict(opcodeName=name, direction=direction, outcome=outcome, **fields)})

    packet("kad_udp", source.udp, "KADEMLIA_FINDBUDDY_REQ", "recv", "accepted", decodedHex=offer.hex())
    packet("kad_udp", source.udp, "KADEMLIA_FINDBUDDY_RES", "send", "send_succeeded", decodedHex=reply.hex())
    packet("ed2k_tcp", held, "OP_HELLO", "recv", "accepted", payloadHex=native.source_hello(source)[6:].hex())
    packet("kad_udp", reader.udp, "KADEMLIA_CALLBACK_REQ", "recv", "accepted", decodedHex=request.hex())
    packet("ed2k_tcp", held, "OP_CALLBACK", "send", "send_succeeded", payloadHex=callback.hex())
    packet("ed2k_client_udp", negative[0], "OP_REASKCALLBACKUDP", "recv", "dropped",
           note="buddy_not_registered", rawHex=negative[1].hex(), obfuscated=False)
    packet("ed2k_client_udp", reader.udp, "OP_REASKCALLBACKUDP", "recv", "accepted",
           note="buddy_relayed", rawHex=REQUEST_RAW.hex(), obfuscated=False)
    packet("ed2k_tcp", held, "OP_REASKCALLBACKTCP", "send", "send_succeeded", payloadHex=args["held_payload"].hex())
    return rows, dict(source=source, reader=reader, relay=relay, digest=FILE_HASH, held=held,
                      entry=entry, payload=args["held_payload"], negative=negative)


def test_stock_requester_binds_the_registered_session_to_both_relays():
    rows, args = relay_rows()
    proof = native.relay_events(rows, **args)
    assert proof["association"]["reply"] == 2
    assert proof["events"]["unrelated"] == 6
    assert proof["events"]["relayed"] == 8


@pytest.mark.parametrize("fault", ["missing", "route", "unrelated", "prefix", "repeat", "bytes"])
def test_stock_requester_rejects_mismatched_or_partial_routes(fault):
    rows, args = relay_rows()
    if fault == "missing":
        del rows[0]
    elif fault == "route":
        rows[-1]["keys"]["peer"] = "192.0.2.4:50123"
    elif fault == "unrelated":
        rows[-3]["body"]["outcome"] = "accepted"
    elif fault == "prefix":
        rows[-2]["body"]["rawHex"] = args["negative"][1].hex()
    elif fault == "repeat":
        rows.append(rows[-1])
    elif fault == "bytes":
        rows[-1]["body"]["payloadHex"] += "00"
    with pytest.raises(ValueError):
        native.relay_events(rows, **args)


def passing_report(
    *,
    rust_records: list[dict[str, Any]] | None = None,
    rust_probe: dict[str, object] | None = None,
) -> dict[str, Any]:
    return evidence.build_relayed_reask_diagnostic_evidence(
        file_hash=FILE_HASH,
        source_host=HOST,
        source_tcp_port=SOURCE_TCP_PORT,
        source_udp_port=SOURCE_UDP_PORT,
        source_user_hash=SOURCE_HASH,
        source_udp_version=4,
        buddy_host=HOST,
        buddy_udp_port=BUDDY_UDP_PORT,
        buddy_id=BUDDY_ID,
        requester_udp_ports=REQUESTER_PORTS,
        queue_rank=QUEUE_RANK,
        controls={"rust": control(), "mfc": control()},
        probe_results={"rust": rust_probe or probe("rust"), "mfc": probe("mfc")},
        rust_records=rust_records or records(),
        mfc_records=records(),
    )


@pytest.mark.unit
def test_bilateral_relayed_reask_is_claimable() -> None:
    report = passing_report()

    evidence.require_relayed_reask_diagnostic_evidence(report)
    assert report["coverageClaims"]["eligibleCoverageIds"] == ["lowid.relayed-reask"]
    assert report["comparison"]["requestBytesEqual"] is True
    assert report["clients"]["rust"]["diagnostics"]["sendAttemptId"] == 9


@pytest.mark.unit
def test_terminal_send_must_join_exact_attempt() -> None:
    wrong = records()
    wrong[4]["keys"]["sendAttemptId"] = 10
    wrong[4]["body"]["sendAttemptId"] = 10

    report = passing_report(rust_records=wrong)

    assert report["ok"] is False
    assert report["clients"]["rust"]["diagnostics"]["counts"]["sendOutcome"] == 0


@pytest.mark.unit
def test_reply_application_must_carry_exact_queue_rank() -> None:
    wrong = records()
    wrong[-1]["body"]["queueRank"] = QUEUE_RANK + 1

    report = passing_report(rust_records=wrong)

    assert report["ok"] is False
    assert report["clients"]["rust"]["diagnostics"]["counts"]["applied"] == 0


@pytest.mark.unit
def test_reply_must_be_captured_before_its_state_application() -> None:
    wrong = records()
    wrong[-2]["seq"] = 7
    wrong[-1]["seq"] = 6

    report = passing_report(rust_records=wrong)

    assert report["ok"] is False
    assert report["clients"]["rust"]["diagnostics"]["ordered"] is False


@pytest.mark.unit
def test_probe_request_bytes_must_match_bilateral_wire() -> None:
    wrong = probe("rust")
    wrong["request"] = {**wrong["request"], "rawHex": REQUEST_RAW[:-1].hex().upper()}

    report = passing_report(rust_probe=wrong)

    assert report["ok"] is False
    assert "client.rust" in report["failures"]
