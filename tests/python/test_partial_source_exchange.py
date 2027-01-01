import hashlib
import socket
import struct
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from emule_test_harness import ed2k_wire as wire
from emule_test_harness import partial_source_exchange as sx
from emule_test_harness.local_kad_peer import receive_frame
from emule_test_harness.script_modules import load_script_module

FILE = bytes(range(16))
SEEDER = b"S" * 16
PARTIAL = b"P" * 16
DATA = hashlib.shake_256(b"sample").digest(sx.BLOCK_SIZE)


def _answer(port, *, ip=b"\x01\x00\x00\x7f", identity=SEEDER, server=bytes(6), options=0):
    # Literal reversed HighID bytes keep the vector independent of the decoder.
    return b"\x04" + FILE + b"\x01\x00" + ip + struct.pack("<H", port) + server + identity + bytes([options])


@pytest.mark.parametrize("payload", [
    _answer(4662)[:-1], _answer(4662) + b"\x00", b"\x03" + _answer(4662)[1:],
    b"\x04" + bytes(16) + _answer(4662)[17:], _answer(4662)[:17] + bytes(2) + _answer(4662)[19:],
    _answer(4662, ip=b"\x7f\x00\x00\x01"), _answer(4662, ip=b"\x01\x00\x00\x00"),
    _answer(4662, ip=b"\x01\x02\x00\xc0"), _answer(4663), _answer(0), _answer(4662, identity=PARTIAL),
    _answer(4662, identity=sx.OBSERVER_HASH), _answer(4662, options=7), _answer(4662, server=b"\x01" * 6),
])
def test_only_one_exact_direct_loopback_source_is_dialable(payload):
    with pytest.raises(wire.Ed2kWireError):
        sx.decode_sx2(wire.Ed2kFrame(0xC5, 0x84, payload), FILE, port=4662, user_hash=SEEDER)


@pytest.mark.parametrize("marker,opcode", [(0xE3, 0x84), (0xC5, 0x82), (0xD4, 0x84)])
def test_legacy_and_wrong_protocol_cannot_satisfy_the_single_row_control(marker, opcode):
    with pytest.raises(wire.Ed2kWireError):
        sx.decode_sx2(wire.Ed2kFrame(marker, opcode, _answer(4662)), FILE, port=4662, user_hash=SEEDER)


def _hello(stream, port, identity):
    stream.settimeout(3)
    marker, operation, payload = receive_frame(stream)
    assert (marker, operation, payload[:17]) == (0xE3, 0x01, b"\x10" + sx.OBSERVER_HASH)
    answer = wire.peer_hello_payload(identity, 0, port, ((wire.CT_EMULE_UDPPORTS, 4672),))
    stream.sendall(wire.encode_frame(0x4C, answer[1:]))


@pytest.mark.parametrize("corrupt", [False, True])
def test_solicited_row_and_missing_part_bytes_need_distinct_wire_evidence(corrupt):
    with (socket.create_server((sx.HOST, 0)) as responder, socket.create_server((sx.HOST, 0)) as source,
          ThreadPoolExecutor(max_workers=1) as pool):
        responder.settimeout(3)
        source.settimeout(3)
        sx_port, source_port = responder.getsockname()[1], source.getsockname()[1]
        start = sx.ED2K_PART_SIZE
        end = start + len(DATA)

        def serve():
            stream, _ = responder.accept()
            with stream:
                _hello(stream, sx_port, PARTIAL)
                assert receive_frame(stream) == (0xE3, 0x58, FILE + b"\x02\x00\x01\x00\x00")
                stream.sendall(wire.encode_frame(0x59, FILE + b"\x01\x00X"))
                assert receive_frame(stream) == (0xE3, 0x4F, FILE)
                stream.sendall(wire.encode_frame(0x50, FILE + b"\x02\x00\x01"))
                assert receive_frame(stream) == (0xC5, 0x83, b"\x04\x00\x00" + FILE)
                stream.sendall(b"\xc5" + wire.encode_frame(0x84, _answer(source_port))[1:])
            stream, _ = source.accept()
            with stream:
                _hello(stream, source_port, SEEDER)
                assert receive_frame(stream) == (0xE3, 0x54, FILE)
                stream.sendall(wire.encode_frame(0x55))
                assert receive_frame(stream) == (0xE3, 0x47, FILE + struct.pack("<6I", start, 0, 0, end, 0, 0))
                data = DATA[::-1] if corrupt else DATA
                stream.sendall(wire.RequestedPart(FILE, start, end).sending_part(start, data))

        future = pool.submit(serve)
        answer, block = {}, {}
        endpoint = sx._solicit(SimpleNamespace(tcp=sx_port, user_hash=lambda: PARTIAL), FILE, verified=1,
                                port=source_port, user_hash=SEEDER, evidence=answer)
        assert endpoint == (sx.HOST, source_port)
        assert answer["transcript"][-1]["opcode"] == 0x84 and "verifiedBytes" not in answer
        if corrupt:
            with pytest.raises(RuntimeError, match="original file block"):
                sx._verify_block(endpoint, SEEDER, FILE, start, DATA, block)
        else:
            sx._verify_block(endpoint, SEEDER, FILE, start, DATA, block)
        future.result(timeout=4)
        assert block["transcript"][-1]["opcode"] == 0x46
        assert block["verifiedBytes"] == (0 if corrupt else len(DATA))
        assert (block["receivedSha256"] != block["expectedSha256"]) is corrupt


@pytest.mark.parametrize("change", [
    {"availableParts": 1}, {"partCount": 1}, {"connectionRoute": "idle"}, {"lowId": True},
    {"downloadState": "remembered"}, {"userHash": PARTIAL.hex()}, {"port": 4663},
])
def test_persisted_hints_and_inactive_routes_are_insufficient(monkeypatch, change):
    row = {"address": sx.HOST, "port": 4662, "userHash": SEEDER.hex(), "lowId": False,
           "connectionRoute": "directTcp", "downloadState": "downloading", "availableParts": 2, "partCount": 2}
    monkeypatch.setattr(sx.package, "_download_page", lambda *_: [row])
    partial = SimpleNamespace(base="fixture")
    source = SimpleNamespace(tcp=4662, user_hash=lambda: SEEDER)
    assert sx._live_source(partial, "1", source)["port"] == 4662
    row.update(change)
    with pytest.raises(RuntimeError, match="live direct source"):
        sx._live_source(partial, "1", source)


def test_source_exchange_opt_in_does_not_start_gateway_checks(monkeypatch):
    script = load_script_module("sx2_lease_smoke", "smoke-rust-nat-lease.py")
    selected = Mock()
    monkeypatch.setattr(sx, "qualify_partial_source_exchange", selected)
    monkeypatch.setattr(script, "qualify", Mock(side_effect=AssertionError("Unexpected gateway")))
    monkeypatch.setattr(script, "qualify_external", Mock(side_effect=AssertionError("Unexpected forwarding")))
    monkeypatch.setattr(sys, "argv", ["smoke", "--rust-repo", "fixture", "--partial-source-exchange"])
    script.main()
    selected.assert_called_once_with(Path("fixture"))
