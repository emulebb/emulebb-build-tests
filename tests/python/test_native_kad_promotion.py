"""The callback file, queue entry, held socket and returning peer must all agree."""

import json
import socket
import struct
from copy import deepcopy

import pytest

from emule_test_harness import native_direct_callback as queue, native_kad_promotion as proof
from emule_test_harness.native_kad_interop import NativeKadPeer

TARGET = NativeKadPeer("198.51.100.8", 5838, 6838, bytes(range(16)), b"T" * 16)
RELAY = NativeKadPeer("198.51.100.9", 5839, 6839, b"", b"R" * 16)
UPLOADER = NativeKadPeer("198.51.100.10", 5840, 6840, b"", b"U" * 16)
SOURCE, UPLOAD = bytes(range(20, 36)), bytes(range(40, 56))
ACTIVE = {"admitted": 1, "callbacks": 1, "reasks": 0, "written": 1}


def test_only_the_same_jobs_subsequent_admission_retires_the_lookup(tmp_path):
    path = tmp_path / "emulebb-rust.probe.jsonl"

    def emit(message, **values):
        fields = {"message": message, "job_id": 7, "generation": 3, **values}
        with path.open("a", encoding="utf-8") as destination:
            destination.write(json.dumps({
                "fields": fields, "target": proof.diagnostic_logs.DOWNLOAD_PREPARATION_TARGET,
            }) + "\n")

    admission = "download preparation admitted"
    completion = "Kad source supplement finished"
    emit(admission)
    emit(completion, source_count=0)
    emit(admission)
    assert proof.retired_source_search(tmp_path, "7") is None
    emit(completion, source_count=1)
    emit(admission, job_id=9)
    emit(admission, generation=2)
    assert proof.retired_source_search(tmp_path, "7") is None
    emit(admission)
    assert proof.retired_source_search(tmp_path, "7") == {"generation": 3, "sourceCount": 1, "readmitted": True}


def test_promoted_client_must_announce_the_enrolled_buddy_without_direct_udp():
    def hello(direct=False, buddy=RELAY):
        tags = [
            (queue.wire.CT_EMULE_MISCOPTIONS2, (int(direct) << 12) | (1 << 7) | 9),
            (queue.wire.CT_EMULE_UDPPORTS, (TARGET.udp_port << 16) | TARGET.udp_port),
        ]
        if buddy:
            tags += [(0xFC, int.from_bytes(socket.inet_aton(buddy.bind_ip), "little")), (0xFD, buddy.udp_port)]
        return queue.wire.peer_hello_payload(TARGET.user_hash, 7, TARGET.tcp_port, tags)

    result = queue.check_waiter_hello(hello(), TARGET, 1, buddy=RELAY)
    assert result["buddy"] == RELAY.udp and not result["direct"]
    for bad in (hello(True), hello(buddy=None), hello(buddy=UPLOADER)):
        with pytest.raises(ValueError):
            queue.check_waiter_hello(bad, TARGET, 1, buddy=RELAY)


def frame(seq, op, direction, endpoint, raw, *, udp=False):
    return {
        "event": "packet", "family": "kad_udp" if udp else "ed2k_tcp", "seq": seq, "keys": {"peer": endpoint},
        "body": {
            "flow": "listener", "opcodeName": op, "direction": direction, "obfuscated": not udp,
            "outcome": "accepted" if direction == "recv" else "send_succeeded",
            "decodedHex" if udp else "payloadHex": raw.hex(),
        },
    }


def traces():
    buddy = bytes(x ^ 255 for x in TARGET.node_id)
    enrolled = buddy + TARGET.user_hash + struct.pack("<HB", TARGET.tcp_port, 0xC1)
    accepted = buddy + RELAY.user_hash + struct.pack("<H", RELAY.tcp_port)
    hello = b"\x10" + TARGET.user_hash + struct.pack("<IH", 7, TARGET.tcp_port)
    published = bytes.fromhex("fcfdfeff f8f9fafb f4f5f6f7 f0f1f2f3")
    source = b"\x17\x16\x15\x14\x1b\x1a\x19\x18\x1f\x1e\x1d\x1c\x23\x22\x21\x20"
    crypt = b"\x03" + UPLOADER.user_hash
    port = struct.pack("<H", UPLOADER.tcp_port)
    request = b"\xe4\x52" + published + source + port + bytes(4) + crypt
    relay = buddy + source + b"\x0a\x64\x33\xc6" + port + crypt
    held = f"{TARGET.bind_ip}:5050"
    returned = f"{TARGET.bind_ip}:6060"
    return [
        frame(13, "KADEMLIA_CALLBACK_REQ", "send", RELAY.udp, request, udp=True),
        frame(14, "OP_HELLO", "recv", returned, hello),
        frame(15, "OP_HELLOANSWER", "send", returned, UPLOADER.user_hash),
        frame(16, "OP_ACCEPTUPLOADREQ", "send", returned, b""),
        frame(17, "OP_REQUESTPARTS", "recv", returned, UPLOAD),
    ], [
        frame(51, "KADEMLIA_FINDBUDDY_REQ", "recv", TARGET.udp, b"\xe4\x51" + enrolled, udp=True),
        frame(52, "KADEMLIA_FINDBUDDY_RES", "send", TARGET.udp, b"\xe4\x5a" + accepted, udp=True),
        frame(53, "OP_HELLO", "recv", held, hello),
        frame(54, "KADEMLIA_CALLBACK_REQ", "recv", UPLOADER.udp, request, udp=True),
        frame(55, "OP_CALLBACK", "send", held, relay),
    ]


def test_stock_buddy_requires_the_file_on_a_live_server_connection(monkeypatch, tmp_path):
    from types import SimpleNamespace

    case = proof.relay_case
    waiter = case.BuddyWaiter(RELAY)
    waiter.incoming = tmp_path
    serving = []
    monkeypatch.setattr(case, "serving", lambda base, key, count: serving.append(count) or {"active": count})
    digest = case._md4_digest(case.PAYLOAD)
    for valid, running in ((False, True), (True, False), (True, True)):
        waiter.process = SimpleNamespace(is_process_running=lambda running=running: running)
        stream, peer = socket.socketpair()
        with stream, peer:
            waiter.stream = stream
            waiter.referred.set()
            payload = case.wire.encode_offer_file(
                file_hash=digest, name=case.FILE_NAME, size=len(case.PAYLOAD) + int(not valid),
            )
            peer.sendall(case.wire.encode_frame(case.wire.OP_OFFERFILES, payload))
            peer.shutdown(socket.SHUT_WR)
            report = {}
            if not valid:
                with pytest.raises(case.wire.Ed2kWireError):
                    case.wait_for_stock_target(waiter, "base", "key", report)
                assert not serving
                continue
            if not running:
                with pytest.raises(ValueError, match="Stock client stopped"):
                    case.wait_for_stock_target(waiter, "base", "key", report)
                assert not serving
                continue
            target = case.wait_for_stock_target(waiter, "base", "key", report)
            assert isinstance(target, case.native_kad_interop.NativeWaiter)
            assert target.process is waiter.process and target.stream is stream and target.incoming == tmp_path
            assert report == {"offeredFile": digest.hex(), "first": {"active": 1}, "referredOnLookup": True}
            assert serving == [1]


def test_promotion_counts_only_an_independent_file_reask_on_the_held_socket():
    client, relay = traces()
    active = dict(ACTIVE, reasks=1, written=2)

    def check(rows, held, status=active):
        return proof.witnessed_promotion(
            rows, held, target=TARGET, relay=RELAY, uploader=UPLOADER, active=status,
            evidence={"rank": 1, "rankSequence": 11, "detached": True, "beforeRelease": 12},
            upload_hash=UPLOAD, source_hash=SOURCE,
        )

    with pytest.raises(ValueError, match="unaccounted"):
        check(client, relay)
    for key in ACTIVE:
        with pytest.raises(ValueError, match="unaccounted"):
            check(client, relay, {k: v for k, v in ACTIVE.items() if k != key})
    tail = SOURCE + bytes(4)
    raw = b"\xc5\x94" + bytes(x ^ 255 for x in TARGET.node_id) + tail
    attempt = frame(8, "OP_REASKCALLBACKUDP", "send", RELAY.udp, raw[2:])
    attempt["family"] = "ed2k_client_udp"
    attempt["keys"].update(protocolMarker=0xc5, opcode=0x94, sendAttemptId=1)
    attempt["body"].update(
        role="buddy_relay_request", phase="buddy_relay_request", sendAttemptId=1, outcome="attempted",
        payloadHexTruncated=False, payloadLen=len(raw) - 2, rawHex=raw.hex(), rawLen=len(raw),
        transportMode="plaintext", obfuscated=False,
    )
    outcome = dict(deepcopy(attempt), event="send_outcome", seq=9)
    outcome["body"].update(outcome="send_succeeded", deliveryKnown=True)
    received = frame(54, "OP_REASKCALLBACKUDP", "recv", UPLOADER.udp, raw[2:])
    received["family"] = "ed2k_client_udp"
    received["body"].update(rawHex=raw.hex(), note="buddy_relayed")
    payload = socket.inet_aton(UPLOADER.bind_ip) + struct.pack("<H", UPLOADER.udp_port) + tail
    written = frame(55, "OP_REASKCALLBACKTCP", "send", relay[-1]["keys"]["peer"], payload)
    written["body"]["payloadHexTruncated"] = False
    relay[-2]["seq"], relay[-1]["seq"] = 56, 57
    client[:0] = [attempt, outcome]
    relay[3:3] = [received, written]
    assert check(client, relay)["relay"]["reask"] == {"received": 54, "written": 55, "sent": 9}
    for status in (ACTIVE, dict(active, admitted=2), dict(active, callbacks=2), dict(active, written=3)):
        with pytest.raises(ValueError, match="unaccounted"):
            check(client, relay, status)
    for change in ({"seq": 56}, {"keys": {"peer": TARGET.tcp}},
                   {"body": dict(written["body"], payloadHex=(payload[:6] + UPLOAD + bytes(4)).hex())}):
        with pytest.raises(ValueError):
            check(client, relay[:4] + [dict(written, **change)] + relay[5:])
    with pytest.raises(ValueError):
        check(client[1:], relay)
    with pytest.raises(ValueError):
        check(client, relay + [written])


def test_promotion_distinguishes_classic_and_extended_findbuddy():
    def check(client, relay, stock):
        return proof.witnessed_promotion(
            client, relay, target=TARGET, relay=RELAY, uploader=UPLOADER,
            evidence={"rank": 1, "rankSequence": 11, "detached": True, "beforeRelease": 12},
            upload_hash=UPLOAD, source_hash=SOURCE, active=ACTIVE, stock=stock,
        )

    client, relay = traces()
    with pytest.raises(ValueError, match="classic FINDBUDDY"):
        check(client, relay, True)
    request = relay[0]["body"]
    request["decodedHex"] = request["decodedHex"][:-2]
    with pytest.raises(ValueError, match="declare its transports"):
        check(client, relay, False)
    result = check(client, relay, True)
    assert result["relay"]["offer"] == {"request": 51, "reply": 52, "servedOptions": None}
    assert result["uploader"]["promotedGrant"] == 16
    assert proof.relay_case.relay_node_id(stock=True) != proof.relay_case.relay_node_id()
    client[1]["body"]["obfuscated"] = False
    with pytest.raises(ValueError, match="transport violates"):
        check(client, relay, True)


def test_pair_only_releases_nonempty_replies_after_the_other_query(monkeypatch):
    from threading import Event

    direct, buddy = Event(), Event()
    responder = proof._DirectReply.__new__(proof._DirectReply)
    responder.requested, responder.counterpart = direct, buddy
    responder.pair_timeout = False
    monkeypatch.setattr(queue.SourceIndex, "_search_sources", lambda _, body: bytes(36) + body)
    assert responder._search_sources(b"") == bytes(36)
    assert not direct.is_set()
    monkeypatch.setattr(buddy, "wait", lambda seconds: seconds == 8 and buddy.is_set())
    with pytest.raises(ValueError, match="No simultaneous query"):
        responder._search_sources(b"record")
    assert direct.is_set() and responder.pair_timeout
    buddy.set()
    assert responder._search_sources(b"record") == bytes(36) + b"record"
    assert responder.pair_timeout  # A later retry cannot rescue the initial acquisition.


def test_route_pair_requires_one_acquisition_and_independent_indexes(tmp_path, monkeypatch):
    from types import SimpleNamespace

    rows = []
    monkeypatch.setattr(proof.diagnostic_logs, "summarize_download_preparation",
                        lambda *_: {"probeEvents": rows})
    direct = SimpleNamespace(pair_timeout=False, bind_ip="198.51.100.1", evidence=lambda: {"sourceResults": 1})
    buddy = SimpleNamespace(pair_timeout=False, bind_ip="198.51.100.2", returned=SimpleNamespace(is_set=lambda: True))

    def check():
        return proof.qualified_pair(tmp_path, "7", [direct], [buddy])

    assert check() is None
    rows.append({"message": "Kad source supplement finished", "source_count": 1, "generation": 3})
    rows.append(dict(rows[0], source_count=2))
    with pytest.raises(ValueError, match="retained 1 routes"):
        check()
    rows.pop(0)
    assert check() == {"directIndexes": 1, "buddyIndexes": 1, "generation": 3, "sourceCount": 2}
    buddy.pair_timeout = True
    with pytest.raises(ValueError, match="did not overlap"):
        check()
    buddy.pair_timeout = False
    buddy.bind_ip = direct.bind_ip
    with pytest.raises(ValueError, match="independent"):
        check()


def test_source_projection_proves_discovery_route_and_retirement(monkeypatch):
    from types import SimpleNamespace

    row = {
        "id": "9", "userHash": TARGET.user_hash.hex(), "discoverySource": "kad",
        "lowId": True, "address": "", "port": 0, "serverIp": "", "serverPort": 0,
        "viewSharedFiles": False, "connectionRoute": "kadBuddyCallback",
    }
    page = {"meta": {"hasMore": False}, "data": []}
    detail = dict(row)

    def request(base, method, path, key):
        assert (base, method, key) == ("base", "GET", "key")
        if path == "/api/v1/downloads/4/sources?limit=2":
            return page
        assert path == "/api/v1/downloads/4/sources/9"
        return detail

    monkeypatch.setattr(proof.rest, "request_json", request)

    def check(existing=None):
        return proof._fallback_source(
            SimpleNamespace(base="base"), "key", "4", TARGET, existing=existing,
        )

    assert check() is None
    page["data"].append(row)
    assert check() == {"id": "9", "discoverySource": "kad", "connectionRoute": "kadBuddyCallback"}
    with pytest.raises(ValueError, match="identity"):
        check("10")
    for change in (
        {"userHash": RELAY.user_hash.hex()}, {"discoverySource": None}, {"lowId": False},
        {"address": TARGET.bind_ip}, {"serverPort": 4661}, {"port": TARGET.tcp_port},
        {"viewSharedFiles": True}, {"connectionRoute": "directUdpCallback"},
        {"connectionRoute": "unknown"}, {"id": "11"},
    ):
        detail = {**row, **change}
        with pytest.raises(ValueError):
            check()
    detail = {**row, "connectionRoute": "idle"}
    assert check() is None
    row["connectionRoute"] = "idle"
    assert check("9")["connectionRoute"] == "idle"
    page["data"].append(row)
    with pytest.raises(ValueError, match="One source"):
        check()
    page["data"].clear()
    with pytest.raises(ValueError, match="One source"):
        check("9")


def test_fallback_requires_serial_routes_exact_hash_and_native_first_return(monkeypatch):
    client, relay = traces()
    request = client[0]
    request["ts"] = "2026-11-08T08:00:45.000Z"
    old = proof.replace(TARGET, udp_port=5991)
    direct = frame(8, "OP_DIRECTCALLBACKREQ", "send", old.udp, b"", udp=True)
    direct["ts"] = "2026-11-08T08:00:00.000Z"
    # The datagram decoder has independent raw and transport controls.
    # Here the boundary receives its pair of ordered, confirmed send rows.
    def attempted(rows, **kwargs):
        assert kwargs["endpoint"] == old.udp and kwargs["mode"] == "plaintext"
        return {"packet": 8, "sent": 9}

    monkeypatch.setattr(queue, "originated_udp", attempted)
    received = frame(17, "OP_REQUESTPARTS", "send", client[1]["keys"]["peer"], SOURCE)
    valid = [direct, *client[:3], received]

    def check(rows, *, silent=old, stock=False, held=relay):
        return proof.witnessed_fallback(
            rows, held, target=TARGET, relay=RELAY, reader=UPLOADER, silent=silent,
            captured=[b""], source_hash=SOURCE, active=ACTIVE, stock=stock,
        )

    result = check(valid)
    with pytest.raises(ValueError, match="reask"):
        check(valid, held=[*relay, frame(56, "OP_REASKCALLBACKTCP", "send", relay[-1]["keys"]["peer"], b"")])
    assert result["waitSeconds"] == 45
    assert result["requestedParts"] == 17 and result["tcpObfuscated"] is True
    stock_link = deepcopy(relay)
    offer = stock_link[0]["body"]
    offer["decodedHex"] = offer["decodedHex"][:-2]
    with pytest.raises(ValueError, match="transport violates"):
        check(valid, stock=True, held=stock_link)
    first = deepcopy(valid)
    for packet in first[2:]:
        packet["body"]["obfuscated"] = False
    assert check(first, stock=True, held=stock_link)["tcpObfuscated"] is False
    with pytest.raises(ValueError, match="transport violates"):
        check(first)
    stock_link[-1]["body"]["payloadHex"] = stock_link[-1]["body"]["payloadHex"][:-34]
    with pytest.raises(ValueError, match="0x99"):
        check(first, stock=True, held=stock_link)
    for extra in (
        direct, client[1], frame(11, "OP_REASKCALLBACKUDP", "send", RELAY.udp, b""),
        frame(12, "OP_CALLBACKREQUEST", "send", TARGET.udp, b""),
    ):
        with pytest.raises(ValueError):
            check([*valid, extra])
    for silent in (TARGET, proof.replace(old, user_hash=b"X" * 16)):
        with pytest.raises(ValueError):
            check(valid, silent=silent)
    for changes in ({"obfuscated": False}, {"payloadHex": UPLOAD.hex()}):
        wrong = deepcopy(valid)
        wrong[-1]["body"].update(changes)
        with pytest.raises(ValueError):
            check(wrong)
    request["ts"] = "2026-11-08T08:00:03.500Z"
    with pytest.raises(ValueError, match="expire"):
        check(valid)


def test_promotion_requires_a_single_bound_round_trip_and_a_grant_before_parts():
    def check(client, relay, **changes):
        evidence = {"rank": 1, "rankSequence": 11, "detached": True, "beforeRelease": 12, **changes}
        return proof.witnessed_promotion(
            client, relay, target=TARGET, relay=RELAY, uploader=UPLOADER, evidence=evidence,
            upload_hash=UPLOAD, source_hash=SOURCE, active=ACTIVE,
        )

    client, relay = traces()
    assert check(client, relay)["uploader"]["promotedGrant"] == 16
    # Do not accept two agreeing observations in the wrong byte order.
    wrong_client, wrong_relay = deepcopy(client), deepcopy(relay)
    enrolled = relay[4]["body"]["payloadHex"][:32]
    published = client[0]["body"]["decodedHex"][4:36]
    assert published != enrolled
    for row in (wrong_client[0], wrong_relay[3]):
        data = row["body"]["decodedHex"]
        row["body"]["decodedHex"] = data[:4] + enrolled + data[36:]
    with pytest.raises(ValueError, match="extended 0x52"):
        check(wrong_client, wrong_relay)
    wrong_relay = deepcopy(relay)
    forwarded = wrong_relay[4]["body"]
    forwarded["payloadHex"] = published + forwarded["payloadHex"][32:]
    with pytest.raises(ValueError, match="0x99"):
        check(client, wrong_relay)
    for change in ({"rank": 2}, {"beforeRelease": 13}, {"detached": False}):
        with pytest.raises(ValueError):
            check(client, relay, **change)
    for side in (client, relay):
        for i in range(len(side)):
            partial = [*side[:i], *side[i + 1:]]
            with pytest.raises(ValueError):
                check(partial, relay) if side is client else check(client, partial)
    for op in ("OP_DIRECTCALLBACKREQ", "OP_CALLBACKREQUEST", "OP_GLOBCALLBACKREQ", "KADEMLIA_CALLBACK_REQ"):
        with pytest.raises(ValueError):
            check([*client, frame(20, op, "send", TARGET.udp, b"")], relay)
    repeated = frame(16, "OP_STARTUPLOADREQ", "recv", client[1]["keys"]["peer"], UPLOAD)
    with pytest.raises(ValueError):
        check(client[:3] + [repeated] + client[3:], relay)
    for index in (2, 3, 4):
        changed = deepcopy(relay)
        changed[index]["keys"]["peer"] = TARGET.tcp
        with pytest.raises(ValueError):
            check(client, changed)
    changed = deepcopy(client)
    changed[1]["body"]["obfuscated"] = False
    with pytest.raises(ValueError):
        check(changed, relay)
