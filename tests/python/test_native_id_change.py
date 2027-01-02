"""Synthetic transcripts for the unchanged-reader client ID experiment."""

import hashlib
import socket
import struct
from unittest.mock import MagicMock

import pytest

from emule_test_harness import ed2k_wire as wire
from emule_test_harness import native_id_change as change

HOST = "198.51.100.241"
ALIASES = [f"198.51.100.{i}" for i in range(242, 248)]
REQUESTER = (ALIASES[2], 5109)
NATIVE = bytes(range(16))
SERVER = ("192.0.2.31", 4661)
TRAILER = bytes.fromhex("c000021f3512")
CONTENTS = bytes(range(256)) * 1024
DIGEST = change._md4_digest(CONTENTS)
HIGH = bytes.fromhex("c63364f4")
BLOCK = CONTENTS[8192:9216]


def _sx(high):
    sources = [
        socket.inet_aton(ip)[::-1] + struct.pack("<H", 5101 + index) + bytes(6)
        + hashlib.sha256(ip.encode("ascii")).digest()[:16] + b"\0"
        for index, ip in enumerate(ALIASES[:2])
    ]
    if high:
        sources.append(HIGH[::-1] + struct.pack("<H", REQUESTER[1]) + TRAILER + change.REQUESTER + b"\0")
    return b"\x04" + DIGEST + struct.pack("<H", len(sources)) + b"".join(sources)


class _Stream:
    """Put short reads through the real peer frame decoders."""

    def __init__(self, data):
        self.data = data
        self.sent = []
        self.closed = False
        self.timeout = 1

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.close()

    def close(self):
        self.closed = True

    def getsockname(self):
        return REQUESTER

    def gettimeout(self):
        return self.timeout

    def settimeout(self, value):
        self.timeout = value

    def recv(self, size):
        assert not self.closed
        length = min(7, size)
        result, self.data = self.data[:length], self.data[length:]
        return result

    def sendall(self, data):
        assert not self.closed
        self.sent.append(data)


def _extended(opcode, data):
    return b"\xc5" + wire.encode_frame(opcode, data)[1:]


@pytest.fixture
def trial(monkeypatch, tmp_path):
    fixture = tmp_path / "Sample.bin"
    fixture.write_bytes(CONTENTS)

    def run(receipt, *, notify=True, fault=None, version=0x00012000):
        sample = change._reader_greeting(2, version, 4662)
        header = b"\x10" + NATIVE + socket.inet_aton(HOST) + sample[21:-6] + TRAILER
        startup = (wire.encode_frame(0x4C, header[1:]) + wire.encode_frame(0x59, DIGEST + b"\x01\x00X")
                   + wire.encode_frame(0x50, DIGEST + bytes(2)))
        address = _extended(0x98, HIGH[::-1] if fault == "observed_ip" else HIGH)
        queued = _Stream(startup + _extended(0x60, b"\x01" + bytes(11)) + address * 2)
        probes = [
            _Stream(startup + _extended(0x84, _sx(visible)))
            for visible in (fault == "early", notify and fault != "ignored", notify and fault != "lost")
        ]
        streams = {ip: peer for ip, peer in zip(ALIASES[2:], [queued, *probes])}

        def connect(endpoint, *, timeout, source_address):
            assert endpoint == (HOST, 4662) and timeout > 0
            if source_address[0] == ALIASES[5]:
                assert queued.closed
            return streams.pop(source_address[0])

        if fault == "identity":
            header = header[:1] + bytes(16) + header[17:]
        if fault == "server":
            header = header[:-2] + b"\x36\x12"
        grant = wire.encode_frame(0x55, b"x" if fault == "grant" else b"")
        data = BLOCK[::-1] if fault == "data" else BLOCK
        block = DIGEST + struct.pack("<II", 8193 if fault == "range" else 8192, 9216) + data
        returning = _Stream(wire.encode_frame(1, header) + grant + wire.encode_frame(0x46, block))
        listener = MagicMock()
        listener.__enter__.return_value = listener
        listener.getsockname.return_value = REQUESTER
        listener.accept.return_value = (returning, (ALIASES[1] if fault == "origin" else HOST, 4111))
        released = []

        def occupy(active, _receipt, **kwargs):
            assert kwargs["holder_ips"] == ALIASES[:2]
            active.callback(released.append, True)

        def select(listeners, _write, _error, timeout):
            assert listeners == [listener] and not streams and queued.closed
            if timeout == 0:
                assert not released
                ready = fault == "premature"
            else:
                assert released == [True]
                ready = fault == "repeat" if timeout == 1 else (notify and fault != "absent") or fault == "extra"
            return ([listener] if ready else [], [], [])

        monkeypatch.setattr(change.native_queued_grant, "occupy_slots", occupy)
        monkeypatch.setattr(socket, "create_connection", connect)
        monkeypatch.setattr(socket, "create_server", lambda endpoint: listener)
        monkeypatch.setattr(change, "select", select)
        change.observe(receipt, host=HOST, port=4662, native_hash=NATIVE, server=SERVER, fixture=fixture,
                       file_hash=DIGEST.hex(), aliases=ALIASES, notify=notify)
        assert all(peer.closed and not peer.data for peer in [queued, *probes])
        return queued.sent, returning.sent

    return run


@pytest.mark.parametrize("version", [0x00012000, 0x03060800])
def test_changed_route_requires_three_sx_observations_and_an_independent_native_grant(trial, version):
    receipt = {}
    queued, returning = trial(receipt, version=version)
    assert [f[5] for f in queued] == [1, 0x58, 0x4F, 0x54, 0x97, 0x4D, 0x97]
    assert queued[0][6:29] == b"\x10" + change.REQUESTER + struct.pack("<IH", 73, 5109)
    assert queued[0][-6:] == TRAILER
    assert queued[5] == bytes.fromhex("e3090000004dc63364f4c000021f")
    assert receipt["notificationFrameHex"] == queued[5].hex()
    assert receipt["before"]["requesterHighIdVisible"] is False
    assert receipt["acceptedHighId"] and receipt["retainedHighId"] and receipt["directGrant"]
    assert [f[5] for f in returning] == [0x4C, 0x47]
    assert returning[0][6:] == change.REQUESTER + HIGH + queued[0][27:]
    assert returning[1][6:] == DIGEST + struct.pack("<6I", 8192, 0, 0, 9216, 0, 0)
    assert receipt["verifiedBytes"] == 1024 and receipt["blockSha256"] == hashlib.sha256(BLOCK).hexdigest()


def test_unmodified_control_neither_sends_a_change_nor_accepts_a_return(trial):
    receipt = {}
    queued, returning = trial(receipt, notify=False)
    assert [f[5] for f in queued] == [1, 0x58, 0x4F, 0x54, 0x97, 0x97]
    assert not returning and not receipt["nativeDirectConnection"] and receipt["verifiedBytes"] == 0
    assert not receipt["acceptedHighId"] and not receipt["retainedHighId"]
    with pytest.raises(ValueError, match="Unchanged LowID"):
        trial({}, notify=False, fault="extra")


@pytest.mark.parametrize("fault", [
    "observed_ip", "early", "ignored", "lost", "premature", "absent", "identity",
    "server", "origin", "grant", "data", "range", "repeat",
])
def test_missing_or_ambiguous_evidence_never_qualifies_the_arm(trial, fault):
    receipt = {}
    with pytest.raises((ValueError, TimeoutError)):
        trial(receipt, fault=fault)
    if fault in ("data", "range"):
        assert receipt["directGrant"] and receipt["verifiedBytes"] == 0
    if fault == "lost":
        assert receipt["acceptedHighId"] and "nativeDirectConnection" not in receipt


@pytest.mark.parametrize("index", [0, 2, 17, 19, 25, -29, -25, -23, -19, -17, -1])
def test_sx_reply_must_include_only_the_exact_listener_server_and_two_holders(index):
    reader = change._Reader(HOST, 4662, NATIVE, TRAILER, DIGEST)
    payload = bytearray(_sx(True))
    payload[index] ^= 1
    with pytest.raises(ValueError):
        change._check_routes(wire.Ed2kFrame(0xC5, 0x84, bytes(payload)), reader, ALIASES[:2], REQUESTER, high=True)


@pytest.mark.parametrize("host,aliases,server", [
    ("192.0.2.1", ALIASES, SERVER), (HOST, ALIASES[:5], SERVER), (HOST, ALIASES[:5] + [HOST], SERVER),
    (HOST, ALIASES, ("0.0.0.0", 4661)), (HOST, ALIASES, (ALIASES[2], 4661)), (HOST, ALIASES, (SERVER[0], 0)),
])
def test_reserved_addresses_are_checked_before_any_connection(host, aliases, server):
    with pytest.raises(ValueError):
        change._validate_addresses(host, aliases, server)

@pytest.mark.parametrize("version", [change.STOCK_VERSION, change.AMULE_VERSION])
def test_native_hello_must_match_the_observed_reader_layout(version):
    sample = change._reader_greeting(2, version, 5109)
    reader = change._Reader(HOST, 5109, NATIVE, TRAILER, DIGEST)
    valid = b"\x10" + NATIVE + socket.inet_aton(HOST) + sample[21:-6] + TRAILER
    assert reader.check_greeting(valid) == version
    with pytest.raises(ValueError, match="layout"):
        reader.check_greeting(wire.peer_hello_payload(NATIVE, 0xF16433C6, 5109, ((0xFB, version),))[:-6] + TRAILER)
    with pytest.raises(ValueError, match="tag"):
        reader.check_greeting(valid.replace(b"\x03\x01\x00\x11\x3c", b"\x03\x01\x00\x11\x3d"))
    with pytest.raises(ValueError, match="version"):
        reader.check_greeting(valid.replace(struct.pack("<I", version), struct.pack("<I", version + 1)))
    if version == change.AMULE_VERSION:
        with pytest.raises(ValueError, match="tag"):
            reader.check_greeting(valid.replace(b"aMule GIT", b"aMule Dev"))


def test_only_the_matching_stream_has_one_address_check_and_one_exact_change():
    query = wire.Ed2kFrame(0xC5, 0x97, b"").evidence("recv")
    expected = HIGH + TRAILER[:4]
    update = wire.Ed2kFrame(0xE3, 0x4D, expected).evidence("recv")
    barrier = wire.Ed2kFrame(0xE3, 0x50, DIGEST + bytes(2)).evidence("recv")
    change._verify_sender_trace([query, update, barrier], expect_query=True, expected=expected)
    change._verify_sender_trace([query, barrier], expect_query=True, expected=None)
    change._verify_sender_trace([barrier], expect_query=False, expected=None)
    for trace in ([update], [query, barrier], [update, query], [query, update, barrier, update],
                  [query, query, update], [query, dict(update, protocolMarker=0xC5)],
                  [query, dict(update, payloadHex=expected[::-1].hex())], [query, dict(update, direction="send")]):
        with pytest.raises(ValueError, match="address check"):
            change._verify_sender_trace(trace, expect_query=True, expected=expected)
    with pytest.raises(ValueError, match="address check"):
        change._verify_sender_trace([query, update], expect_query=True, expected=None)
    with pytest.raises(ValueError, match="address check"):
        change._verify_sender_trace([query], expect_query=False, expected=None)
