import socket
import struct

import pytest

from emule_test_harness.nat_pmp_gateway import PCP_V2, TCP_MAPPING, UDP_MAPPING, NatPmpGateway


def mapping_request(opcode, internal, seconds):
    return struct.pack("!BBHHHI", 0, opcode, 0, internal, internal, seconds)


def pcp_request(transport, lifetime=120, nonce=bytes(range(12))):
    local = socket.inet_pton(socket.AF_INET6, "::ffff:127.0.0.1")
    return struct.pack("!BBHI16s12sB3xHH16s", 2, 1, 0, lifetime, local, nonce, transport, 41000, 41000, bytes(16))


def test_nat_pmp_epoch_reset_changes_neither_address_nor_elapsed_clock():
    now = 10.0
    tcp, udp = (TCP_MAPPING, 41000), (UDP_MAPPING, 41000)
    gateway = NatPmpGateway("203.0.113.9", {tcp: 42000, udp: 43000}, lease_seconds=12, udp_lease_seconds=4,
                            initial_epoch=900, clock=lambda: now)
    for key, expected in ((tcp, 12), (udp, 4)):
        reply = gateway.reply(mapping_request(*key, 120))
        _, _, _, epoch, _, _, lifetime = struct.unpack("!BBHIHHI", reply)
        assert (epoch, lifetime) == (900, expected)
    now += 4
    assert set(gateway.snapshot()[0]) == {tcp}
    gateway.reply(mapping_request(*udp, 120))
    gateway.seed_unrelated(TCP_MAPPING, 45000, 46000)
    old_address = gateway.reply(b"\x00\x00")
    gateway.restart({tcp: 42001, udp: 43001}, refuse=TCP_MAPPING)
    assert not gateway.snapshot()[0]
    address = gateway.reply(b"\x00\x00")
    assert address[4:8] == bytes(4) and address[8:] == old_address[8:]
    assert struct.unpack("!BBHIHHI", gateway.reply(mapping_request(*tcp, 120))) == (0, 130, 4, 0, 41000, 0, 0)
    now += 1
    reply = gateway.reply(mapping_request(*udp, 2))
    assert struct.unpack("!BBHIHHI", reply) == (0, 129, 0, 1, 41000, 43001, 2)
    active, events = gateway.snapshot()
    assert set(active) == {udp}
    assert [(event.action, event.epoch, event.elapsed_seconds) for event in events[-4:]] == [
        ("restart", 0, 4), ("address", 0, 4), ("refuse", 0, 4), ("grant", 1, 5),
    ]
    assert events[-1].external_port == 43001 and events[-1].lifetime == 2


def test_pcp_v2_uses_nonce_and_transport_across_restart_and_partial_replacement():
    now = 0.0
    tcp, udp = (TCP_MAPPING, 41000), (UDP_MAPPING, 41000)
    gateway = NatPmpGateway("203.0.113.9", {tcp: 42000, udp: 43000}, lease_seconds=5, udp_lease_seconds=20,
                            protocol=PCP_V2, initial_epoch=900, clock=lambda: now)
    for transport, expected, port in ((6, 5, 42000), (17, 20, 43000)):
        request = pcp_request(transport)
        reply = gateway.reply(request)
        assert struct.unpack("!BBHII", reply[:12]) == (2, 129, 0, expected, 900)
        assert reply[12:24] == bytes(12) and reply[24:42] == request[24:42]
        assert int.from_bytes(reply[42:44], "big") == port
        assert reply[44:] == socket.inet_pton(socket.AF_INET6, "::ffff:203.0.113.9")
    assert gateway.reply(pcp_request(17, 0, bytes(12)))[3] == 2
    now = 5
    assert set(gateway.snapshot()[0]) == {udp}
    gateway.reply(pcp_request(6))
    gateway.restart({tcp: 42001, udp: 43001}, refuse=TCP_MAPPING)
    refused = gateway.reply(pcp_request(6))
    assert struct.unpack("!BBHII", refused[:12]) == (2, 129, 2, 1800, 0)
    assert refused[24:] == pcp_request(6)[24:]
    assert gateway.reply(pcp_request(17))[42:44] == (43001).to_bytes(2, "big")
    assert set(gateway.snapshot()[0]) == {udp}
    gateway.refuse_nonzero_requests(False)
    gateway.reply(pcp_request(6))
    assert gateway.reply(pcp_request(17, 0))[4:8] == bytes(4)
    assert set(gateway.snapshot()[0]) == {tcp}


def test_invalid_restart_cannot_mutate_live_gateway_state():
    tcp = (TCP_MAPPING, 41000)
    gateway = NatPmpGateway("203.0.113.9", {tcp: 42000}, protocol=PCP_V2, clock=lambda: 1.0)
    gateway.reply(pcp_request(6))
    before = gateway.snapshot()
    for ports, refusal in (({}, TCP_MAPPING), ({tcp: 0}, UDP_MAPPING), ({tcp: 42001}, 9)):
        with pytest.raises(ValueError):
            gateway.restart(ports, refuse=refusal)
    for packet in (pcp_request(6)[:-1], pcp_request(255), mapping_request(*tcp, 0), b"\x00\x00"):
        assert gateway.reply(packet) is None
    assert gateway.snapshot() == before


def test_same_port_assignment_rotates_only_on_independent_requests():
    tcp, udp = (TCP_MAPPING, 41000), (UDP_MAPPING, 41000)
    gateway = NatPmpGateway("203.0.113.9", {tcp: 42000, udp: 42000})
    for key in (tcp, udp):
        gateway.reply(mapping_request(*key, 100))
    before, _ = gateway.snapshot()
    gateway.replace_assignment("203.0.113.19", {tcp: 42001, udp: 42002})
    assert gateway.snapshot()[0] == before
    assert gateway.reply(b"\0\0")[8:] == socket.inet_aton("203.0.113.19")
    gateway.reply(mapping_request(*tcp, 100))
    rotated, _ = gateway.snapshot()
    assert rotated[tcp].external_port == 42001
    assert rotated[udp] == before[udp]
    gateway.reply(mapping_request(*tcp, 0))
    gateway.reply(mapping_request(*udp, 100))
    final, _ = gateway.snapshot()
    assert set(final) == {udp} and final[udp].external_port == 42002


def test_gateway_reports_real_short_expiry_and_preserves_unrelated_grants():
    now = 0.0
    client = {(TCP_MAPPING, 41000): 42000, (UDP_MAPPING, 41001): 42001}
    gateway = NatPmpGateway("203.0.113.9", client, clock=lambda: now)
    for opcode, port in ((TCP_MAPPING, 41500), (UDP_MAPPING, 41501)):
        gateway.seed_unrelated(opcode, port, port + 1000)
    for key, external in client.items():
        assert struct.unpack("!BBHIHHI", gateway.reply(mapping_request(*key, 3600)))[-2:] == (external, 6)
    initial, _ = gateway.snapshot()
    now = 3.0
    for key in client:
        gateway.reply(mapping_request(*key, 3600))
    renewed, _ = gateway.snapshot()
    assert all(renewed[key].expires_at > initial[key].expires_at for key in client)

    gateway.refuse_nonzero_requests(True)
    now = 7.0
    for key in client:
        assert struct.unpack("!BBHIHHI", gateway.reply(mapping_request(*key, 3600)))[2] == 4
    assert gateway.snapshot()[0] == renewed
    now = 9.0
    assert set(gateway.snapshot()[0]) == set(initial) - set(client)

    gateway.refuse_nonzero_requests(False)
    for key in client:
        gateway.reply(mapping_request(*key, 3600))
        gateway.reply(mapping_request(*key, 0))
    final, events = gateway.snapshot()
    assert set(final) == set(initial) - set(client)
    assert [(entry.opcode, entry.internal_port) for entry in events if entry.action == "delete"] == list(client)
    assert [entry.action for entry in events if (entry.opcode, entry.internal_port) == (TCP_MAPPING, 41000)] == [
        "grant", "renew", "refuse", "expire", "grant", "delete",
    ]


def test_udp_renewal_refusal_preserves_deadline_and_independent_tcp_renewals():
    now = 0.0
    tcp, udp = (TCP_MAPPING, 41000), (UDP_MAPPING, 41001)
    gateway = NatPmpGateway("203.0.113.9", {tcp: 42000, udp: 42001}, clock=lambda: now)
    for key in (tcp, udp):
        gateway.reply(mapping_request(*key, 3600))
    initial, _ = gateway.snapshot()
    gateway.refuse_nonzero_requests(True, opcode=UDP_MAPPING)
    now = 3.0
    for key, code in ((tcp, 0), (udp, 4)):
        assert struct.unpack("!BBHIHHI", gateway.reply(mapping_request(*key, 3600)))[2] == code
    renewed, _ = gateway.snapshot()
    assert renewed[udp] == initial[udp]
    assert renewed[tcp].expires_at > initial[tcp].expires_at
    now = 6.0
    assert gateway.snapshot()[0] == {tcp: renewed[tcp]}
    assert [(event.action, event.elapsed_seconds) for event in gateway.snapshot()[1]
            if event.opcode == UDP_MAPPING] == [("grant", 0.0), ("refuse", 3.0), ("expire", 6.0)]
    gateway.refuse_nonzero_requests(True, opcode=TCP_MAPPING)
    gateway.refuse_nonzero_requests(False, opcode=UDP_MAPPING)
    gateway.reply(mapping_request(*udp, 3600))
    gateway.reply(mapping_request(*tcp, 3600))
    recovered, events = gateway.snapshot()
    assert udp in recovered and recovered[tcp] == renewed[tcp]
    assert events[-1].action == "refuse"


def test_gateway_answers_udp_discovery_and_mapping_on_the_bound_sensor():
    gateway = NatPmpGateway("203.0.113.9", {(TCP_MAPPING, 41000): 42000})
    with gateway.serve(("127.0.0.1", 0), client="127.0.0.1") as server, socket.socket(
        socket.AF_INET, socket.SOCK_DGRAM,
    ) as client:
        client.settimeout(2)
        client.connect(server.endpoint)
        client.send(b"\x00\x00")
        assert client.recv(1024)[-4:] == b"\xcb\x00\x71\x09"
        client.send(mapping_request(TCP_MAPPING, 41000, 600))
        assert struct.unpack("!BBHIHHI", client.recv(1024))[-3:] == (41000, 42000, 6)
        client.send(mapping_request(TCP_MAPPING, 0, 0))
        assert struct.unpack("!BBHIHHI", client.recv(1024))[-3:] == (0, 0, 0)
    assert not gateway.snapshot()[0]
