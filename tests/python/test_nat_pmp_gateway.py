import socket
import struct

from emule_test_harness.nat_pmp_gateway import TCP_MAPPING, UDP_MAPPING, NatPmpGateway


def mapping_request(opcode, internal, seconds):
    return struct.pack("!BBHHHI", 0, opcode, 0, internal, internal, seconds)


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
