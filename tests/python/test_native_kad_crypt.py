"""Keep the opaque legacy relay, modern supplement and real transfer evidence distinct."""

import socket
from copy import deepcopy
from dataclasses import replace
from threading import Event
from types import SimpleNamespace

import pytest

from emule_test_harness import ed2k_wire as wire, native_kad_crypt as proof
from emule_test_harness.native_kad_interop import NativeKadPeer

TARGET = NativeKadPeer("198.51.100.2", 5002, 6002, bytes(range(16)), bytes(range(32, 48)))
READER = NativeKadPeer("198.51.100.3", 4662, 4672, bytes(range(16, 32)), bytes(range(64, 80)))
RELAY = NativeKadPeer("198.51.100.4", 5404, 6404, bytes(range(64, 80)), bytes(range(96, 112)))
DIGEST = bytes(range(128, 144))
SEARCH = bytes.fromhex("fffefdfc fbfaf9f8 f7f6f5f4 f3f2f1f0")
REASK_ID = bytes.fromhex("fcfdfeff f8f9fafb f4f5f6f7 f0f1f2f3")
FILE_ID = bytes.fromhex("83828180 87868584 8b8a8988 8f8e8d8c")
CONTROL = bytes(16) + b"\xad" + READER.user_hash + b"\x03" + DIGEST + bytes(4) + b"\x36\x12"
REASK = b"\xc5\x94" + REASK_ID + CONTROL
REQUEST = b"\xe4\x52" + SEARCH + FILE_ID + b"\x36\x12" + bytes(4) + b"\x03" + READER.user_hash


@pytest.mark.parametrize("stock", [True, False])
def test_matches_the_two_native_layouts(stock):
    entry = proof.relay_case.source_entry(TARGET, RELAY, DIGEST, 262144, stock_layout=True, crypt=7)
    tags = {k: v for k, v, _ in wire.decode_tag_sequence(entry.record[17:], entry.record[16])}
    assert tags[0xF8] == SEARCH.hex() and tags[0xF3] == 7 and tags[0xFF] == 3
    assert proof.callback_fields(READER, TARGET, DIGEST) == (REASK, REQUEST)
    classic = SEARCH + FILE_ID + bytes([3, 100, 51, 198, 0x36, 0x12])
    assert proof.expected_held(READER, TARGET, DIGEST, stock) == {
        0x99: classic if stock else classic + b"\x03" + READER.user_hash,
        0x9a: bytes([198, 51, 100, 3, 0x40, 0x12]) + CONTROL,
    }


def transcript():
    packet = {
        "seq": 10, "family": "ed2k_client_udp", "event": "packet",
        "keys": {"peer": RELAY.udp, "sendAttemptId": 12, "protocolMarker": 0xc5, "opcode": 0x94},
        "body": {
            "direction": "send", "outcome": "attempted", "opcodeName": "OP_REASKCALLBACKUDP",
            "role": "buddy_relay_request", "phase": "buddy_relay_request",
            "sendAttemptId": 12, "payloadHexTruncated": False, "payloadLen": len(REASK) - 2,
            "payloadHex": REASK[2:].hex(), "rawHex": REASK.hex(), "rawLen": len(REASK),
            "transportMode": "plaintext", "obfuscated": False,
        },
    }
    sent = deepcopy(packet)
    sent.update(seq=11, event="send_outcome")
    sent["body"].update(deliveryKnown=True, outcome="send_succeeded")
    request = {
        "seq": 12, "family": "kad_udp", "event": "packet", "keys": {"peer": RELAY.udp},
        "body": {"direction": "send", "outcome": "send_succeeded", "opcodeName": "KADEMLIA_CALLBACK_REQ",
                 "decodedHex": REQUEST.hex()},
    }

    def tcp(seq, name, payload, send):
        return {"seq": seq, "event": "packet", "family": "ed2k_tcp", "keys": {"peer": TARGET.bind_ip + ":1234"},
                "body": {"direction": "send" if send else "recv", "outcome": "send_succeeded" if send else "accepted",
                         "opcodeName": name, "payloadHex": payload.hex(), "flow": "listener", "obfuscated": True}}

    tags = ((wire.CT_EMULE_MISCOPTIONS2, 7 << 7), (wire.CT_EMULE_UDPPORTS, TARGET.udp_port),
            (0xfc, int.from_bytes(socket.inet_aton(RELAY.bind_ip), "little")), (0xfd, RELAY.udp_port))
    hello = wire.peer_hello_payload(TARGET.user_hash, 1, TARGET.tcp_port, tags)
    return [packet, sent, request, tcp(13, "OP_HELLO", hello, False),
            tcp(14, "OP_HELLOANSWER", READER.user_hash, True), tcp(15, "OP_REQUESTPARTS", DIGEST, True)]


def evaluate(rows, held=False, captured=None):
    return proof.evidence(
        rows, [REASK, REQUEST] if captured is None else captured, relay=RELAY, reader=READER, target=TARGET,
        digest=DIGEST, held=held,
    )


def test_first_contact_is_bound_to_the_native_policy_and_held_control():
    rows = transcript()
    assert "incomingHello" not in evaluate(rows[:3], held=True)
    result = evaluate(rows)
    assert result["tcpObfuscated"] and result["requestedParts"] == 15
    assert result["hello"]["crypt"] == 7 and result["hello"]["lowId"] == 1
    with pytest.raises(ValueError):
        evaluate(rows, held=True)
    with pytest.raises(ValueError):
        evaluate(rows[:3])


@pytest.mark.parametrize("change", [
    (0, "role", "direct_callback_request"), (1, "deliveryKnown", False), (2, "decodedHex", REQUEST[:36].hex()),
    (3, "obfuscated", False), (3, "payloadHex", "10" + RELAY.user_hash.hex()),
    (4, "obfuscated", False), (5, "payloadHex", TARGET.user_hash.hex()),
])
def test_rejects_mismatched_evidence(change):
    rows = transcript()
    index, key, value = change
    rows[index]["body"][key] = value
    with pytest.raises(ValueError):
        evaluate(rows)


@pytest.mark.parametrize("captured", [[REQUEST], [REQUEST, REASK], [REASK, REQUEST, REASK], [REASK[:-1], REQUEST]])
def test_companion_and_request_each_have_one_independent_witness(captured):
    with pytest.raises(ValueError):
        evaluate(transcript(), captured=captured)


def test_repeated_return_or_mixed_route_is_not_a_first_contact():
    rows = transcript()
    with pytest.raises(ValueError):
        evaluate(rows + [rows[3]])
    for name in ("OP_DIRECTCALLBACKREQ", "OP_CALLBACKREQUEST", "OP_GLOBCALLBACKREQ"):
        alternate = deepcopy(rows[0])
        alternate["body"]["opcodeName"] = name
        with pytest.raises(ValueError):
            evaluate([alternate] + rows)


def test_require_a_firewalled_kad_only_endpoint():
    assert proof.relay_case.kad_only_status("eD2k: Not connected\nKad: Connected (firewalled)") == {
        "serverConnected": False, "kadFirewalled": True,
    }
    assert not proof.relay_case.kad_only_status("eD2k: Not connected\nKad: Not connected")
    with pytest.raises(ValueError):
        proof.relay_case.kad_only_status("eD2k: Connected to server with LowID\nKad: Connected (firewalled)")


def collision_transcript(source_type, *, held=False):
    index = SimpleNamespace(bind_ip="192.0.2.8", udp_port=7100, tcp_port=7101, node_id=b"I" * 16, returned=Event())
    index.returned.set()
    offer = replace(TARGET, bind_ip=READER.bind_ip, tcp_port=READER.tcp_port)
    entry = proof.relay_case.source_entry(
        offer, RELAY, DIGEST, len(proof.relay_case.PAYLOAD), stock_layout=True, crypt=7, source_type=source_type,
    )
    tags = {k: v for k, v, _ in wire.decode_tag_sequence(entry.record[17:], entry.record[16])}
    assert entry.record[:16] == bytes.fromhex("23222120 27262524 2b2a2928 2f2e2d2c")
    assert tags[0xff] == source_type and tags[0xfe].to_bytes(4, "big") == socket.inet_aton(READER.bind_ip)
    assert (tags[0xfd], tags[0xfc], tags[0xf8]) == (READER.tcp_port, TARGET.udp_port, SEARCH.hex())
    search = {
        "seq": 9, "family": "kad_udp", "event": "packet", "keys": {"peer": "192.0.2.8:7100"},
        "body": {"direction": "recv", "outcome": "accepted",
                 "decodedHex": (b"\xe4\x3b" + index.node_id + FILE_ID + b"\x01\x00" + entry.record).hex()},
    }
    sent = {
        "seq": 13, "family": "kad_event", "event": "callback", "keys": {"peer": RELAY.udp},
        "body": {"source": READER.tcp, "outcome": "sent", "fileHash": DIGEST.hex()},
    }
    base = transcript()
    rows = [search, *base[:3], sent]
    if held:
        return rows, index
    hello, answer = base[3:5]
    tags = ((0xfa, 3 << 16), (wire.CT_EMULE_MISCOPTIONS2, 7 << 7), (wire.CT_EMULE_UDPPORTS, TARGET.udp_port),
            (0xfc, int.from_bytes(socket.inet_aton(RELAY.bind_ip), "little")), (0xfd, RELAY.udp_port))
    hello["body"].update(opcode=wire.OP_HELLO, payloadHex=wire.peer_hello_payload(
        TARGET.user_hash, 1, TARGET.tcp_port, tags,
    ).hex())
    hello["seq"], answer["seq"] = 14, 15
    rows.extend((hello, answer))
    remote = hello["keys"]["peer"]

    def packet(seq, opcode, direction, payload=b"", flow="native_download"):
        return {"seq": seq, "family": "ed2k_tcp", "event": "packet", "keys": {"peer": remote, "fileHash": DIGEST.hex()},
                "body": {"flow": flow, "opcodeName": opcode, "direction": direction, "obfuscated": True,
                         "outcome": "accepted" if direction == "recv" else "send_succeeded", "payloadHex": payload.hex()}}

    rows.extend((
        packet(16, "OP_SECIDENTSTATE", "send", b"\x02\x01\x02\x03\x04", "listener"),
        packet(17, "OP_PUBLICKEY", "recv", flow="source_probe"),
        packet(18, "OP_SIGNATURE", "recv", flow="source_probe"),
        {"seq": 19, "family": "ed2k_tcp", "event": "state", "keys": {"peer": remote},
         "body": {"flow": "native_download", "phase": "secure_ident_signature_verified",
                  "note": "signature_len=48 challenge_ip_kind=10 verified=true"}},
        packet(20, "OP_STARTUPLOADREQ", "send", DIGEST), packet(21, "OP_ACCEPTUPLOADREQ", "recv"),
        packet(22, "OP_REQUESTPARTS", "send", DIGEST),
        packet(23, "OP_SENDINGPART", "recv", DIGEST + bytes(8) + b"sample"),
        {"seq": 24, "family": "sched", "event": "download_payload_accepted",
         "keys": {"peer": remote, "jobId": "7"}, "body": {"bytes": len(proof.relay_case.PAYLOAD)}},
    ))
    return rows, index


def check_collision(rows, index, *, source_type=3, held=False, target=TARGET):
    return proof.collision_evidence(
        rows, proof=evaluate(rows, held=held), reader=READER, relay=RELAY, target=target, digest=DIGEST,
        job_id="7", source_type=source_type, indexes=[index], held=held,
    )


@pytest.mark.parametrize("source_type", [3, 5])
def test_collision_joins_the_reported_endpoint_to_the_real_return_and_admitted_bytes(source_type):
    rows, index = collision_transcript(source_type)
    result = check_collision(rows, index, source_type=source_type)
    assert (result["searchResult"], result["callbackSent"], result["firstPayload"]) == (9, 13, 23)
    assert result["secureIdent"]["verified"] == 19 and result["acceptedBytes"] == 256 * 1024
    assert result["sourceType"] == source_type
    with pytest.raises(ValueError):
        check_collision(rows, index, source_type=8 - source_type)
    index.returned.clear()
    with pytest.raises(ValueError):
        check_collision(rows, index, source_type=source_type)


@pytest.mark.parametrize("seq,field,key,value", [
    (9, "body", "outcome", "rejected"), (9, "body", "decodedHex", "e43b"),
    (13, "body", "source", TARGET.tcp), (13, "keys", "peer", TARGET.udp), (13, "body", "fileHash", "00" * 16),
    (14, "body", "flow", "native_download"), (15, "body", "flow", "source_probe"),
    (18, "keys", "peer", TARGET.tcp), (19, "body", "phase", "secure_ident_signature_unverified"),
    (19, "keys", "peer", READER.tcp), (21, "body", "outcome", "rejected"),
    (23, "keys", "peer", TARGET.tcp), (23, "body", "payloadHex", "00" * 32),
    (24, "keys", "jobId", "8"), (24, "body", "bytes", 1), (24, "keys", "peer", TARGET.tcp),
])
def test_collision_rejects_unrelated_or_incomplete_observations(seq, field, key, value):
    rows, index = collision_transcript(3)
    next(row for row in rows if row["seq"] == seq)[field][key] = value
    with pytest.raises(ValueError):
        check_collision(rows, index)


def test_held_collision_refuses_direct_dials_duplicate_dispatch_and_any_payload():
    rows, index = collision_transcript(3, held=True)
    helper = {"seq": 8, "family": "ed2k_tcp", "event": "packet", "keys": {"peer": "192.0.2.8:7101"},
              "body": {"flow": "udp_firewall_check", "opcodeName": "OP_HELLO", "direction": "send"}}
    rows.insert(0, helper)
    assert "secureIdent" not in check_collision(rows, index, held=True)
    live, _ = collision_transcript(3)
    dial = {"seq": 14, "family": "ed2k_tcp", "event": "state", "keys": {"peer": READER.tcp},
            "body": {"flow": "native_download", "phase": "connect_start"}}
    for extra in (dial, rows[-1], live[-1], live[-2], live[-3], {**helper, "keys": {"peer": READER.tcp}}):
        with pytest.raises(ValueError):
            check_collision(rows + [extra], index, held=True)
    for identity in (READER.user_hash, bytes(16), bytes(5) + b"\x0e" + bytes(8) + b"\x6f\x00"):
        with pytest.raises(ValueError, match="distinct"):
            check_collision(rows, index, target=replace(TARGET, user_hash=identity), held=True)
    with pytest.raises(ValueError, match="source type"):
        proof.relay_case.source_entry(TARGET, RELAY, DIGEST, 1024, source_type=6)


@pytest.mark.parametrize("change", ["none", "early", "late", "wrong_job", "duplicate", "active", "payload", "lost"])
def test_blocked_return_requires_one_expired_ticket_and_the_same_idle_source(monkeypatch, tmp_path, change):
    reader = SimpleNamespace(base="fixture", incoming=tmp_path / "incoming")
    idle = {"id": "2", "connectionRoute": "idle", "discoverySource": "kad"}
    expired = {"job_id": "8" if change == "wrong_job" else "7", "error": "callback availability expired"}
    times = iter((0, {"early": 1, "late": 30}.get(change, proof.BLOCKED_SECONDS)))
    monkeypatch.setattr(proof, "time", SimpleNamespace(monotonic=lambda: next(times)))
    monkeypatch.setattr(proof.rest, "wait_for", lambda probe, **opts: probe())
    monkeypatch.setattr(proof.diagnostic_logs, "rust_log_fields",
                        lambda *a, **k: [expired] * (2 if change == "duplicate" else 1))
    monkeypatch.setattr(proof.rest, "callback_source",
                        lambda *a, existing=None: None if change == "lost" and existing else idle)
    monkeypatch.setattr(proof.rest, "download_detail", lambda *a, **k: {
        "payloadVerified": False, "state": "downloading" if change == "active" else "queued",
    })
    monkeypatch.setattr(proof.rest, "download_part_totals", lambda *a: {
        "partCount": 1, "presentBytes": int(change == "payload"), "verifiedBytes": 0,
    })
    if change != "none":
        with pytest.raises(ValueError):
            proof._blocked_return(reader, "fixture", "7", TARGET, DIGEST)
    else:
        result = proof._blocked_return(reader, "fixture", "7", TARGET, DIGEST)
        assert result["source"] == idle and result["presentBytes"] == 0


@pytest.mark.parametrize("stock,source_type", [(True, 3), (False, 5)])
def test_each_relay_preserves_both_controls_then_requires_one_more_native_return(monkeypatch, tmp_path, stock, source_type):
    hosts = [f"198.51.100.{number}" for number in range(10, 16)]
    monkeypatch.setattr(proof.network, "acquire", lambda *a, **k: SimpleNamespace(reader_hosts=hosts))
    monkeypatch.setattr(proof.network, "reader_bridge", lambda *a: object())
    monkeypatch.setattr(proof.native_kad_tcp_check, "start_reachable", lambda *a, **k: RELAY)
    link = object()
    control = SimpleNamespace(address=hosts[4], tcp=5009, owner=b"H" * 16, buddy=b"B" * 16, attach=lambda *a, **k: link)
    monkeypatch.setattr(proof.serving.Peer, "create", lambda *a: control)
    monkeypatch.setattr(proof.serving, "udp", lambda *a: SimpleNamespace(getsockname=lambda: (hosts[4], 5010)))
    calls = []

    def exercise(*, root, target, link=None, collision_type=None, **kwargs):
        calls.append((root.name, target.bind_ip, link, collision_type))
        return {}

    def command(key, name):
        if name == "statistics":
            return f"Callbacks Received: {sum(ip == TARGET.bind_ip for _, ip, _, _ in calls)}"
        return "eD2k: Not connected\nKad: Connected (firewalled)"

    monkeypatch.setattr(proof, "_exercise", exercise)
    monkeypatch.setattr(proof.relay_case, "acquire_target", lambda **k: (TARGET, SimpleNamespace(command=command)))
    report = proof.observe(
        dtt=SimpleNamespace(AMULE_BROWSE_HIGH_ID_NETWORK="fixture", file_sha256=lambda path: "fixture"),
        paths=SimpleNamespace(source_artifacts_dir=tmp_path), args=SimpleNamespace(api_key="fixture"),
        runtime={"source": {"revision": "fixture"}, "executable": tmp_path / "fixture"},
        runner="fixture", rust_repo=tmp_path, stock_seed=tmp_path if stock else None,
    )
    assert calls == [
        ("held", hosts[4], link, None), ("collision-held", hosts[4], link, source_type),
        ("returned", TARGET.bind_ip, None, None), ("collision-returned", TARGET.bind_ip, None, source_type),
    ]
    assert report["target"]["callbacksReceived"] == 1
    assert report["collisionLive"]["callbacksReceivedTotal"] == 2
