"""Packet boundaries for the controlled, opt-in four-slot Buddy case."""

import socket
import struct

import pytest

from emule_test_harness import native_kad_serving as serving


def peer(serial=0):
    return serving.Peer(
        serial, "192.0.2.18", serving.TRANSPORTS[serial], bytes(range(16)), b"c" * 16, 4567,
    )


class Requester:
    def getsockname(self):
        return ("198.51.100.124", 0x1234)


def packet(opcode, payload):
    return struct.pack("<BIB", 0xC5, 1 + len(payload), opcode) + payload


@pytest.mark.parametrize("serial, options", [(0, 64), (1, 128), (2, 192), (3, 0)])
def test_relay_rebuilds_introduction_and_classic_callback_independently(serial, options):
    source = b"\xc6\x33\x64\x7c"
    (request, classic), expected = peer(serial).packets(Requester(), 3, True)
    assert len(request) == 74
    assert request[:6] == b"\xc5\x94\x03\x02\x01\x00"
    assert request[18:35] == bytes(16) + b"\xa0"
    assert request[51] == options
    assert request[68:] == source + b"\x34\x12"
    assert expected[0x9A] == source + b"\x34\x12" + request[18:68]
    assert expected[0x99] == classic[2:34] + source[::-1] + b"\x34\x12"
    (control, alias), check = peer(serial).packets(Requester(), 4, True)
    assert alias[2:18] == control[2:18] != classic[2:18]
    assert check[0x99][:16] == bytes(range(16))
    assert check[0x99][16:32] == alias[18:34]
    first, second = socket.socketpair()
    with first, second:
        data = packet(0x99, expected[0x99]) + packet(0x9A, expected[0x9A])
        second.sendall(packet(0x01, b"") + data)
        assert serving.receive(first, expected) == len(data)


@pytest.mark.parametrize("wrong", ["target", "file", "sender", "duplicate", "early-pong"])
def test_receiver_rejects_other_session_or_duplicate(wrong):
    _, expected = peer().packets(Requester(), 3, True)
    _, other = peer(1).packets(Requester(), 3, True)
    _, later = peer().packets(Requester(), 4, True)
    bad = {
        "target": packet(0x9A, other[0x9A]),
        "file": packet(0x9A, later[0x9A]),
        "sender": packet(0x9A, bytes(6) + expected[0x9A][6:]),
        "duplicate": packet(0x99, expected[0x99]),
        "early-pong": packet(0xA0, b""),
    }
    first, second = socket.socketpair()
    with first, second:
        second.sendall(packet(0x99, expected[0x99]) + bad[wrong])
        with pytest.raises(ValueError, match="Wrong or repeated"):
            serving.receive(first, expected)


def test_account_for_every_delivery_and_refusal_without_counting_a_transfer():
    observations = dict(
        callbacks=4, introductions=12, octets=920, replaced=1, duplicates=4, incompatible=1, malformed=1,
    )
    inner = dict(
        hints=0, punches=0, failures=0, refused=0, expired=0,
        queued=12, written=12, unknown=1, limited=4, incompatible=1, malformed=1, received=19,
    )
    state = dict(
        capacity=4, admitted=5, available=0, dropped=0, limited=0, expired=0, callbacks=4, reasks=0,
        written=16, forwardedBytes=920, rendezvous=inner,
    )
    assert serving.coherent(state, **observations) is state
    assert serving.coherent({**state, "written": 15}, **observations) is None
    for change in (
        {"admitted": 6}, {"available": 1}, {"forwardedBytes": 921}, {"written": 17},
        {"rendezvous": {**inner, "limited": 5}}, {"rendezvous": {**inner, "failures": 1}},
    ):
        with pytest.raises(ValueError):
            serving.coherent({**state, **change}, **observations)


def test_schedule_includes_two_real_keepalives_under_per_ip_budgets():
    total = serving.LIMITS["network.connections.maxConnections"]
    assert serving.CAPACITY == total // 10 == len(serving.TRANSPORTS)
    assert 0 < serving.LIMITS["network.connections.maxHalfOpenConnections"] <= total
    assert serving.ADDRESS_INTERVAL > 30
    assert 4 < serving.RETRY_INTERVAL < serving.ADDRESS_INTERVAL / 3
    assert 600 <= serving.PING_ROUND * serving.ADDRESS_INTERVAL < 780
    assert (serving.ROUNDS - 1) * serving.ADDRESS_INTERVAL >= 1200
    assert (serving.ROUNDS - 1 - 14) * serving.ADDRESS_INTERVAL > 780
