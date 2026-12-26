"""Validate distinct observed and relay addresses before any application launch."""

from __future__ import annotations

import hashlib
import socket
import sqlite3
import struct
from contextlib import closing

import pytest

from emule_test_harness import ed2k_wire as wire, native_kad_source_replay as replay
from emule_test_harness.inbound_kad_publish import _kad_tag, _kad_text

pytestmark = pytest.mark.unit


def source(route: int) -> replay.Source:
    return replay.Source(route, "198.51.100.7", 4662, 4672, "198.51.100.12", 4700, "198.51.100.3", 4701)


def canonical(s: replay.Source) -> list[bytes]:
    result = [
        _kad_tag(wire.TAGTYPE_UINT8, 0xFF, bytes([s.route])),
        _kad_tag(wire.TAGTYPE_UINT16, 0xFD, struct.pack("<H", s.tcp)),
        _kad_tag(wire.TAGTYPE_UINT32, wire.FT_FILESIZE, struct.pack("<I", len(s.payload))),
        _kad_tag(wire.TAGTYPE_UINT32, 0xFB, socket.inet_aton(s.relay_ip)),
        _kad_tag(wire.TAGTYPE_UINT16, 0xFA, struct.pack("<H", s.relay_port)),
        _kad_tag(wire.TAGTYPE_UINT8, 0xF3, b"\x00"),
    ]
    if s.route == 6:
        return [*result[:3], _kad_tag(wire.TAGTYPE_UINT8, 0xF3, b"\x08")]
    return result + ([_kad_text(0xF8, replay.BUDDY_ID.hex().upper().encode())] if s.route == 3 else [])


@pytest.mark.parametrize("route", [1, 3])
def test_source_replay_distinguishes_alias_and_counts_every_tag(route) -> None:
    s = source(route)
    tags = canonical(s) + [
        _kad_tag(wire.TAGTYPE_UINT32, 0xFE, socket.inet_aton(s.host)[::-1]),
        _kad_tag(wire.TAGTYPE_UINT16, 0xFC, struct.pack("<H", s.udp)),
    ]
    header = b"\xe4\x3b" + s.node_id + s.target + b"\x01\x00" + replay.wire_id(replay.PUBLISHER, "publisher")

    def reply(values):
        return header + bytes([len(values)]) + b"".join(values)

    digest = s.verify_reply(reply(tags))
    assert len(digest) == 64
    reader = "192.0.2.7:4672"
    query = b"\xe4\x34" + s.target + struct.pack("<HQ", 0, len(s.payload))
    rows = [
        {"seq": seq, "family": "kad_udp", "event": "packet", "keys": {"peer": reader},
         "body": {"decodedHex": data.hex(), "outcome": result, "direction": direction}}
        for seq, direction, result, data in ((1, "recv", "accepted", query), (2, "send", "send_succeeded", reply(tags)))
    ]
    assert replay.matched_reader_lookup(rows, reader, s, digest)["reply"] == 2
    def local(seq, frame, outbound):
        return {
            "seq": seq, "family": "kad_udp", "event": "packet", "keys": {"peer": f"{s.host}:{s.udp}"},
            "body": {"decodedHex": frame.hex(), "outcome": "send_succeeded" if outbound else "accepted",
                     "direction": "send" if outbound else "recv"},
        }

    initial = [local(1, s.publication(), False), local(2, b"\xe4\x4b" + s.target + bytes(1), True),
               local(3, query, False), local(4, reply(tags), True)]
    recovered = [*initial[2:], dict(rows[0], seq=6), dict(rows[1], seq=8)]
    assert replay.source_history(initial, recovered, reader, s, digest)["reader"]["reply"] == 8
    for wrong in (initial[1:], initial[:1] + initial[2:], initial * 2):
        with pytest.raises(ValueError):
            replay.source_history(wrong, recovered, reader, s, digest)
    with pytest.raises(ValueError):
        replay.source_history(initial, [*initial[:2], *recovered], reader, s, digest)
    for wrong in (rows[1:], rows[::-1], rows[:1]):
        with pytest.raises(ValueError):
            replay.matched_reader_lookup(wrong, reader, s, digest)
    with pytest.raises(ValueError):
        replay.matched_reader_lookup(rows, reader, s, "0" * 64)
    with pytest.raises(ValueError):
        replay.matched_reader_lookup(rows, reader + "0", s, digest)
    wide = _kad_tag(wire.TAGTYPE_UINT64, 0xFA, struct.pack("<Q", s.relay_port))
    with pytest.raises(ValueError, match="width"):
        s.verify_reply(reply([*tags[:4], wide, *tags[5:]]))
    for field in (0, 3, 4, 5, -2):
        with pytest.raises(ValueError):
            s.verify_reply(reply([*tags, tags[field]]))
    with pytest.raises(ValueError):
        s.verify_reply(reply([*tags[:-2], s.tags()[1], tags[-1]]))
    with pytest.raises(ValueError):
        s.verify_reply(reply(s.tags()))
    with pytest.raises(wire.Ed2kWireError):
        s.verify_reply(reply(tags)[:-1])
    assert s.publication()[:18] == b"\xe4\x44" + s.target


@pytest.mark.parametrize("route", [1, 3])
def test_conflicting_keyword_votes_survive_without_a_republish(route) -> None:
    s = source(route)
    kw = replay.Keyword(s)
    first, second, reader = peers = (f"{s.host}:4000", f"{s.relay_ip}:4001", f"{s.decoy_ip}:4002")
    assert kw.target not in (s.target, s.node_id)
    assert kw.publication(kw.root).endswith(b"\x0a\x01\x00\x36\x14" + hashlib.sha1(s.payload).digest())
    original, replaced = kw.reply(replaced=False), kw.reply(replaced=True)
    assert original[:53] == b"\xe4\x3b" + s.node_id + kw.target + b"\x01\x00" + s.target + b"\x04"
    assert original.endswith(
        b"\x03\x01\x00\x33\xe8\x03\x02\x01\x0a\x01\x00\x37\x2b\x02"
        + b"".join(b"\x01" + value for value in sorted([kw.root, kw.other_root]))
    )
    assert replaced.endswith(b"\x0a\x01\x00\x37\x16\x01\x02" + kw.root)
    ack = b"\xe4\x4b" + kw.target + b"\x03"

    def packets(*items):
        return [
            {"event": "packet", "family": "kad_udp", "keys": {"peer": peer}, "seq": i,
             "body": {"direction": direction, "decodedHex": frame.hex(),
                      "outcome": "accepted" if direction == "recv" else "send_succeeded"}}
            for i, (peer, direction, frame) in enumerate(items, 1)
        ]

    primary = (first, "recv", kw.publication(kw.root)), (first, "send", ack)
    conflicting = (second, "recv", kw.publication(kw.other_root)), (second, "send", ack)
    corrected = (second, "recv", kw.publication(kw.root)), (second, "send", ack)
    query = (reader, "recv", kw.query)
    baseline = query, (reader, "send", original)
    final = query, (reader, "send", replaced)
    initial = packets(*primary, *conflicting, *baseline)
    restored = packets(*baseline, *corrected, *final)
    assert replay.keyword_history(initial, kw, peers, restarted=False) == list(range(1, 7))
    assert replay.keyword_history(restored, kw, peers, restarted=True) == list(range(1, 7))
    for wrong in (
        initial, restored[1:], restored[::-1], packets(*corrected, *baseline, *final),
        packets(*final, *corrected, *final), packets(*baseline, *corrected, *baseline),
        packets(*baseline, *corrected, query, (reader, "send", replaced[:-1])),
    ):
        with pytest.raises(ValueError):
            replay.keyword_history(wrong, kw, peers, restarted=True)
    with pytest.raises(ValueError):
        replay.keyword_history(restored, kw, (first, second, first), restarted=True)
    restored[1]["body"]["outcome"] = "failed"
    with pytest.raises(ValueError):
        replay.keyword_history(restored, kw, peers, restarted=True)


def test_translated_callback_uses_the_observed_udp_socket_and_the_reader_identity():
    s = source(6)
    announced = wire.decode_tag_sequence(s.publication()[35:], s.publication()[34])
    assert {k: v for k, v, _ in announced} == {0xFF: 6, 0xFD: s.tcp, wire.FT_FILESIZE: len(s.payload), 0xF3: 8}
    restored = canonical(s)
    s.validate(struct.pack("<H", len(restored)) + b"".join(restored), saved=True)
    observed = _kad_tag(wire.TAGTYPE_UINT32, 0xFE, socket.inet_aton(s.host)[::-1])
    udp = _kad_tag(wire.TAGTYPE_UINT16, 0xFC, struct.pack("<H", s.udp))
    wrong = _kad_tag(wire.TAGTYPE_UINT16, 0xFC, struct.pack("<H", s.decoy_port))
    tags = [*restored, observed, udp]
    s.validate(bytes([len(tags)]) + b"".join(tags), saved=False)
    for ports in ([], [wrong], [udp, udp]):
        tags = [*restored, observed, *ports]
        with pytest.raises((ValueError, wire.Ed2kWireError)):
            s.validate(bytes([len(tags)]) + b"".join(tags), saved=False)

    reader_hash = bytes(range(16))
    packet = b"\xc5\x95" + struct.pack("<H", 7001) + reader_hash + b"\x01"
    assert replay.direct_request(packet, s, 7001, reader_hash)["callbackSha256"] == hashlib.sha256(packet).hexdigest()
    for invalid in (b"", packet[:-1], b"\xe4" + packet[1:], packet + b"\0",
                    packet[:2] + struct.pack("<H", 7002) + packet[4:], packet[:4] + bytes(17)):
        with pytest.raises(ValueError):
            replay.direct_request(invalid, s, 7001, reader_hash)


@pytest.mark.parametrize("route", [1, 3])
def test_legacy_source_changes_only_the_stopped_fixture_tags(tmp_path, route) -> None:
    profile = tmp_path / "rust-source-index"
    profile.mkdir()
    db = profile / replay.rust_client.RUST_PROFILE_METADATA_FILE
    s = source(route)
    fields = canonical(s)
    raw = struct.pack("<H", len(fields)) + b"".join(fields)
    with closing(sqlite3.connect(db)) as conn, conn:
        conn.execute(
            "CREATE TABLE kad_source_publishes(target_node_id, publisher_id, ed2k_hash, source_ip, "
            "source_tcp_port, source_udp_port, valid, raw_tags, observed_at_s)"
        )
        conn.execute(
            "INSERT INTO kad_source_publishes VALUES (?, ?, ?, ?, ?, ?, 1, ?, 456)",
            (s.file_hash, replay.PUBLISHER, s.file_hash, s.host, s.tcp, s.udp, raw),
        )
    first = replay.verify_checkpoint(db, s, before_restart=True)
    assert replay.verify_checkpoint(profile / "before-source-replay.db", s, before_restart=False) == first
    with pytest.raises(ValueError):
        replay.verify_checkpoint(db, s, before_restart=False)
    with closing(sqlite3.connect(db)) as conn:
        row = conn.execute("SELECT raw_tags, observed_at_s FROM kad_source_publishes").fetchone()
    assert row == (struct.pack("<H", len(s.tags())) + b"".join(s.tags()), 456)


@pytest.mark.parametrize("route", [1, 3, 6])
def test_native_delivery_requires_exact_path_grant_hash_and_quiet_decoys(route):
    s = source(route)
    first = wire.OP_HELLO if route == 1 else wire.OP_HELLOANSWER

    def received(opcode):
        return {"direction": "from-downloader", "marker": wire.PROTO_EDONKEY, "opcode": opcode}

    proof = {
        "route": route, "fileHash": s.file_hash.hex(), "sourceFreeLink": True,
        "receivedBytes": len(s.payload), "receivedSha256": hashlib.sha256(s.payload).hexdigest(),
        "decoyContacts": 0, "auxiliarySourceResults": 0,
        "trace": [
            received(first), received(replay.slots.OP_STARTUPLOADREQ),
            {"direction": "to-downloader", "opcode": replay.slots.OP_ACCEPTUPLOADREQ}, received(wire.OP_REQUESTPARTS),
        ],
    }
    if route == 1:
        proof["directEndpoint"] = [s.host, s.tcp]
    elif route == 6:
        packet = b"\xc5\x95" + struct.pack("<H", 7001) + bytes(range(16)) + b"\x00"
        proof.update(replay.direct_request(packet, s, 7001, bytes(range(16))), readerTcpPort=7001)
    else:
        expected = replay.buddy_callback_probe.encode_callback_request(
            buddy_id=replay.BUDDY_ID, file_hash=s.file_hash, requester_tcp_port=7001,
        )
        digest = hashlib.sha256(expected).hexdigest()
        proof.update(relayEndpoint=[s.relay_ip, s.relay_port], callbackBytes=len(expected),
                     readerTcpPort=7001, callbackPrefixSha256=digest, callbackSha256=digest)
    replay.verify_transfer(proof, s)
    info = {**received(wire.OP_EMULEINFO), "marker": wire.PROTO_EMULE}
    if route != 1:
        replay.verify_transfer({**proof, "trace": [info, *proof["trace"]]}, s)
    else:
        with pytest.raises(ValueError):
            replay.verify_transfer({**proof, "trace": [info, *proof["trace"]]}, s)
    with pytest.raises(ValueError):
        replay.verify_transfer({**proof, "trace": [info, info, *proof["trace"]]}, s)
    for wrong in (
        {"trace": proof["trace"][:-1]}, {"trace": proof["trace"][1:]}, {"trace": proof["trace"][:2]},
        {"decoyContacts": 1}, {"auxiliarySourceResults": 1}, {"sourceFreeLink": False},
        {"receivedSha256": "0" * 64}, {"fileHash": "0" * 32}, {"receivedBytes": len(s.payload) + 1},
        {"directEndpoint": [s.decoy_ip, s.tcp]}, {"relayEndpoint": [s.relay_ip, s.decoy_port]},
    ):
        with pytest.raises(ValueError):
            replay.verify_transfer({**proof, **wrong}, s)
    with pytest.raises(ValueError):
        replay.verify_transfer({**proof, "udpCallbackEndpoint": [s.host, s.decoy_port]}, s)
    if route != 1:
        with pytest.raises(ValueError):
            replay.verify_transfer({**proof, "readerTcpPort": 7002}, s)


def test_replay_claim_needs_all_routes_and_one_consistent_build(tmp_path, monkeypatch):
    from emule_test_harness import protocol_evidence_registration as registrar

    run = tmp_path / "reports" / "live-e2e-suite" / "20261224T123456Z-replay"
    run.mkdir(parents=True)
    calls = []

    def checked(path, client, route):
        assert path == run
        calls.append((client, route))
        return {
            "artifactSha256": hashlib.sha256(f"{client}{route}".encode()).hexdigest(), "runnerRevision": "2" * 40,
            "subjects": [
                {"sourceRevision": "1" * 40},
                {"sourceRevision": "c547b7cf2b6b59d971600111e425330ec8d2944d" if client == "stock" else "3" * 40},
            ],
        }

    monkeypatch.setattr(registrar, "_kad_replay_case", checked)
    issued = registrar.build_kad_registration(run, output_root=tmp_path, source_replay=True)
    assert calls == [("stock", 1), ("stock", 3), ("amule", 1), ("amule", 3)]
    assert [entry["coverageId"] for entry in issued["coverageEvidence"]] == ["kad.flow.search"]
    assert len(issued["independentComparisons"]) == len(issued["evidenceReceipts"]) == 2
    assert all("stock-kad-source" in entry["receiptId"] for entry in issued["evidenceReceipts"])
    assert issued["coverageEvidence"][0]["receiptIds"] == sorted(r["receiptId"] for r in issued["evidenceReceipts"])
