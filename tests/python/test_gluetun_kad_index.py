"""Bounded #732 wire, receipt and stopped-profile checks. No daemon or Docker required."""

from __future__ import annotations

from contextlib import closing, nullcontext
from dataclasses import replace
import hashlib
from ipaddress import IPv4Address
import sqlite3
import struct
from types import SimpleNamespace

import pytest

from emule_test_harness import gluetun_kad_index as kad, gluetun_recovery_peer as peer

INDEX = (peer.SHARED_IP, peer.READER_PORT)


def reply(sources, *, large=False, host=kad.PUBLISHER):
    """Frame stock results independently of the publisher encoder."""
    target = kad.LARGE_TARGET if large else kad.TARGET
    packet = b"\xe4\x3b" + kad.NODE_ID + target + struct.pack("<H", len(sources))
    for source in sources:
        packet += kad.wire_id(source.identity, "id") + b"\x06"
        packet += (b"\x0b\x01\x00\x02" + struct.pack("<Q", kad.LARGE_BYTES) if large
                   else b"\x08\x01\x00\x02" + struct.pack("<H", len(kad.PAYLOAD)))
        packet += b"\x03\x01\x00\xfe" + IPv4Address(host).packed[::-1]
        packet += b"\x09\x01\x00\xff" + bytes([4 if large else 1])
        packet += b"\x08\x01\x00\xfd" + struct.pack("<H", source.tcp)
        packet += b"\x08\x01\x00\xfc" + struct.pack("<H", source.udp)
        packet += b"\x09\x01\x00\xf3" + bytes([source.crypt])
    return packet


@pytest.mark.parametrize("large", [False, True])
def test_complete_results_preserve_associations_and_wire_widths(large):
    a, b = kad.A, kad.B
    assert a.sender != b.sender and a.tcp != b.tcp and a.udp == b.udp
    assert kad.PUBLISHER != kad.READER != INDEX[0]
    good = reply([b, a], large=large)
    assert len(good) == (154 if large else 142)
    rows = kad.decode_results(good, (a, b), large=large)
    assert [(s["id"], s["tcp"], s["crypt"]) for s in rows] == [
        (b.identity.hex(), b.tcp, b.crypt), (a.identity.hex(), a.tcp, a.crypt),
    ]
    for packet in (
        good[:-1], good + b"\x00", good[:2] + bytes(16) + good[18:], good[:18] + bytes(16) + good[34:],
        reply([b], large=large), reply([b, b], large=large), reply([a, b], large=large, host=peer.SHARED_READER),
        reply([replace(b, udp=b.sender), a], large=large), reply([replace(b, crypt=a.crypt), a], large=large),
        reply([replace(a, tcp=b.tcp), b], large=large), reply([a, b], large=not large),
    ):
        with pytest.raises((ValueError, kad.wire.Ed2kWireError)):
            kad.decode_results(packet, (a, b), large=large)


def run_fake_phase(monkeypatch, phase, fault=None):
    """Drive the actual UDP sequencer with fixed datagrams and no network access."""
    large = phase == "reverseLarge"
    target = kad.LARGE_TARGET if large else kad.TARGET
    pending = list(kad.PHASES[phase])
    queries = []
    records = []

    class Udp:
        def __init__(self, ip, port):
            self.endpoint = ip, port

        def __enter__(self):
            return self

        def __exit__(self, *args):
            pass

        def getsockname(self):
            return self.endpoint

        def connect(self, address):
            assert address == INDEX

        def settimeout(self, timeout):
            assert 0 < timeout <= 5

        def send(self, packet):
            step = pending[0]
            if self.endpoint[0] == kad.READER:
                size = kad.LARGE_BYTES if large else len(kad.PAYLOAD)
                assert packet == b"\xe4\x34" + target + struct.pack("<HQ", 0, size)
                queries.append(step.action)
            else:
                assert self.endpoint == (kad.PUBLISHER, step.source.sender)
                assert packet == step.source.publication(large)

        def recv(self, limit):
            step = pending[0]
            if self.endpoint[0] == kad.READER:
                pending.pop(0)
                if step.action == "refuse" and fault == "evict":
                    return reply((kad.NEW_A, kad.CHURN))
                return reply(step.expected[::-1], large=large)
            if step.action == "refuse" and fault != "false-ack":
                raise TimeoutError()
            if fault == "no-refresh" and step.action == "refresh":
                raise TimeoutError()
            load = int(step.action == "insert" and len(step.expected) == 1)
            return b"\xe4\x4b" + target + bytes([100 if fault == "load" else load])

    def read_blocks(results, proof):
        assert queries == ["restore"]
        proof.update(connected=2, verifiedBlocks=2, hairpinRejected=True)
        proof["blocks"] = [{"id": row["id"], "tcp": row["tcp"], "bytes": len(kad.PAYLOAD),
                            "sha256": hashlib.sha256(kad.PAYLOAD).hexdigest()} for row in results]

    monkeypatch.setattr(kad.admission, "_socket", Udp)
    monkeypatch.setattr(kad.admission, "_measure_ping", lambda sock: None)
    monkeypatch.setattr(kad, "_read_blocks", read_blocks)
    monkeypatch.setattr(kad, "select", SimpleNamespace(select=lambda *_: ([1] if fault == "late" else [], [], [])))
    kad.run_phase(phase, INDEX, records.append)
    assert not pending and queries == [step.action for step in kad.PHASES[phase]]
    result, = records
    return result


@pytest.mark.parametrize("phase,counts", [
    ("publish", (3, 1, 0, 2, 0, 0)),
    ("replay", (1, 1, 1, 2, 2, 2)),
    ("expiry", (2, 2, 0, 1, 0, 0)),
    ("reverseLarge", (3, 1, 0, 2, 0, 0)),
])
def test_publications_differ_from_independent_reads_and_deliveries(monkeypatch, phase, counts):
    proof = run_fake_phase(monkeypatch, phase)
    kad.check_phase(proof, phase)
    keys = ("accepted", "refreshed", "refused", "returned", "connected", "verifiedBlocks")
    assert tuple(proof[k] for k in keys) == counts
    if phase == "expiry":
        survivor, rotated, moved = [step["results"][0] for step in proof["steps"]]
        assert survivor["id"] != rotated["id"] == moved["id"]
        assert survivor["tcp"] == rotated["tcp"] != moved["tcp"]
        assert survivor["udp"] == rotated["udp"] != moved["udp"]
    if phase == "replay":
        proof["blocks"][1] = proof["blocks"][0]
        with pytest.raises(ValueError, match="verified blocks"):
            kad.check_phase(proof, phase)
    proof["verifiedBlocks"] += 1
    with pytest.raises(ValueError, match="counts"):
        kad.check_phase(proof, phase)


@pytest.mark.parametrize("fault", ["load", "false-ack", "evict", "no-refresh", "late"])
def test_refusal_requires_unchanged_sources_and_a_later_ack(monkeypatch, fault):
    with pytest.raises((ValueError, RuntimeError, TimeoutError)):
        run_fake_phase(monkeypatch, "replay", fault)


def test_control_never_publishes_to_an_arbitrary_destination(monkeypatch):
    monkeypatch.setattr(kad.admission, "_socket", lambda *_: pytest.fail("Unexpected socket"))
    with pytest.raises(ValueError, match="translation"):
        kad.run_phase("publish", (kad.READER, peer.READER_PORT), lambda _: None)


@pytest.mark.parametrize("fault", [None, "range", "reader", "wrong-file"])
def test_off_exit_listener_requires_exact_file_and_complete_block(monkeypatch, fault):
    wire = kad.wire
    trace = []
    stream = nullcontext()
    stream.sendall = lambda packet: trace.append(wire.decode_frame_bytes(packet))
    address = (kad.PUBLISHER if fault == "reader" else kad.READER, 45001)
    listener = SimpleNamespace(settimeout=lambda _: None, accept=lambda: (stream, address))
    digest = bytes(16) if fault == "wrong-file" else kad.FILE_HASH
    request = digest + struct.pack("<6I", 0, 0, 0, len(kad.PAYLOAD) - (fault == "range"), 0, 0)
    reader_id = int.from_bytes(IPv4Address(kad.READER).packed, "little")
    frames = [
        wire.Ed2kFrame(wire.PROTO_EDONKEY, kad.slots.OP_HELLO,
                       wire.peer_hello_payload(kad.OBSERVER_HASH, reader_id, kad.READER_TCP)),
        wire.Ed2kFrame(wire.PROTO_EDONKEY, kad.slots.OP_STARTUPLOADREQ, digest),
        wire.Ed2kFrame(wire.PROTO_EDONKEY, wire.OP_REQUESTPARTS, request),
    ]
    monkeypatch.setattr(kad.slots, "_receive", lambda *_: frames.pop(0))
    if fault:
        with pytest.raises((ValueError, wire.Ed2kWireError)):
            kad._serve_block(listener, kad.B)
        assert all(frame.opcode != wire.OP_SENDINGPART for frame in trace)
        return
    kad._serve_block(listener, kad.B)
    assert wire.decode_hello_answer_ports(trace[0]) == (kad.B.tcp, kad.B.udp)
    assert trace[0].payload[:16] == kad.B.identity
    assert trace[-1].opcode == wire.OP_SENDINGPART and trace[-1].payload[24:] == kad.PAYLOAD


@pytest.mark.parametrize("fault", [None, "hairpin", "hello", "payload"])
def test_scripted_reader_verifies_each_result_before_counting_a_block(monkeypatch, fault):
    publishers = (kad.B, kad.NEW_A)
    results = kad.decode_results(reply(publishers), publishers, large=False)
    proof = {"connected": 0, "verifiedBlocks": 0, "blocks": []}

    def hairpin(endpoint, *, source_address, timeout):
        assert source_address == (kad.PUBLISHER, 0)
        assert endpoint == (kad.PUBLISHER, kad.A.tcp)
        if fault == "hairpin":
            return nullcontext()
        raise ConnectionRefusedError()

    def observe(host, tcp, *, source_host, tcp_port):
        assert (host, source_host, tcp_port) == (kad.PUBLISHER, kad.READER, kad.READER_TCP)
        source = publishers[proof["connected"]]
        assert tcp == source.tcp
        hello = kad.encode_hello_answer(user_hash=kad.A.identity if fault == "hello" else source.identity,
                                        client_id=42, tcp_port=tcp, kad_udp_port=source.udp)
        return nullcontext(SimpleNamespace(
            transcript=[kad.wire.decode_frame_bytes(hello).evidence("recv")],
            start_upload=lambda digest: digest == kad.FILE_HASH.hex(),
            request_range=lambda digest, start, end: (bytes(len(kad.PAYLOAD)) if fault == "payload"
                                                       else kad.PAYLOAD[start:end]),
        ))

    monkeypatch.setattr(kad, "socket", SimpleNamespace(create_server=lambda _: nullcontext(), create_connection=hairpin))
    monkeypatch.setattr(kad, "_serve_block", lambda *_: None)
    monkeypatch.setattr(kad, "Ed2kFilePeerObserver", observe)
    if fault:
        with pytest.raises((ValueError, RuntimeError)):
            kad._read_blocks(results, proof)
        assert proof["verifiedBlocks"] == 0 and proof["connected"] == int(fault != "hairpin")
        return
    kad._read_blocks(results, proof)
    assert proof["hairpinRejected"] and proof["connected"] == proof["verifiedBlocks"] == 2
    assert [block["id"] for block in proof["blocks"]] == [s.identity.hex() for s in publishers]


def test_expiry_copy_preserves_original_and_only_ages_a(tmp_path):
    source, aged = tmp_path / "replay.db", tmp_path / "aged.db"
    with closing(sqlite3.connect(source)) as db, db:
        db.execute("CREATE TABLE kad_source_publishes(target_node_id, publisher_id, ed2k_hash, source_ip, "
                   "source_tcp_port, source_udp_port, valid, raw_tags, observed_at_s)")
        for entry in (kad.NEW_A, kad.NEW_B):
            db.execute("INSERT INTO kad_source_publishes VALUES(?,?,?,?,?,?,?,?,?)",
                       (kad.FILE_HASH, entry.identity, kad.FILE_HASH, kad.PUBLISHER, entry.tcp, entry.udp, 1,
                        b"\x05\x00" + entry.tags(False), 20000))
    original = source.read_bytes()
    assert kad.check_rows(source, "replay", aged_copy=aged) == 2
    assert source.read_bytes() == original
    with pytest.raises(FileExistsError):
        kad.check_rows(source, "replay", aged_copy=aged)
    with closing(sqlite3.connect(aged)) as db, db:
        assert dict(db.execute("SELECT publisher_id, observed_at_s FROM kad_source_publishes")) == {
            kad.A.identity: 1999, kad.B.identity: 20000,
        }
        db.execute("UPDATE kad_source_publishes SET source_udp_port=?", (kad.B.sender,))
    with pytest.raises(ValueError, match="publisher keys"):
        kad.check_rows(aged, "replay")
