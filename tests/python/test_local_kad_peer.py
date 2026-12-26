from __future__ import annotations

import socket
import struct
import time
import urllib.request

import pytest

from emule_test_harness import ed2k_wire
from emule_test_harness.kad_fixture_envelope import decode_fixture_packet, encode_node_id_packet, encode_receiver_key_packet
from emule_test_harness.local_kad_peer import LocalKadPeer, receive_frame
from emule_test_harness.kad_nodes import BootstrapContact, encode_nodes_dat

pytestmark = pytest.mark.unit


def test_keyed_firewall_fixture_matches_receiver_key_vector() -> None:
    packet = encode_receiver_key_packet(bytes.fromhex("e46200a028"), 0x10203040, 0x1234)
    assert packet.hex() == "0234127a5ea09dd919f4a45f77e70fd471420dbdec"


@pytest.mark.parametrize("sender_key", [0, 0x10203040])
def test_node_id_fixture_keeps_the_sender_key(sender_key: int) -> None:
    node_id = bytes(range(16))
    packet = encode_node_id_packet(b"\xe4\x60", node_id, 0x1234, sender_key=sender_key)
    assert decode_fixture_packet(packet, node_id, 0) == (b"\xe4\x60", sender_key)


@pytest.fixture
def witness():
    helper = LocalKadPeer("127.0.0.1", {"127.0.0.1"})
    helper.start()
    try:
        yield helper
    finally:
        helper.close()


def test_contact_import_uses_stock_nodes_dat_without_udp(
    witness: LocalKadPeer,
) -> None:
    with urllib.request.urlopen(witness.nodes_url, timeout=2) as response:
        body = response.read()
    assert body == encode_nodes_dat(
        [
            BootstrapContact("127.0.0.1", witness.udp_port, witness.tcp_port),
        ]
    )
    assert body[12:28] == witness.node_id
    assert witness.evidence().get("priorUdpPackets", 0) == 0


def test_routing_replies_to_node_id_and_receiver_key_envelopes(witness: LocalKadPeer) -> None:
    client_id = bytes(range(16))
    client_key = 0x10203040
    query = b"\xe4\x21\x04" + client_id + witness.node_id
    expected = b"\xe4\x29" + client_id + b"\x00"
    destination = ("127.0.0.1", witness.udp_port)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
        udp.settimeout(2)
        udp.sendto(encode_node_id_packet(query, witness.node_id, 0x1234, sender_key=client_key), destination)
        response, source = udp.recvfrom(128)
        assert source == destination
        assert response[:1] != b"\xe4"
        payload, witness_key = decode_fixture_packet(response, client_id, client_key)
        assert payload == expected
        assert witness_key

        udp.sendto(encode_receiver_key_packet(query, witness_key, 0x5678, sender_key=client_key), destination)
        response, source = udp.recvfrom(128)
        assert source == destination
        assert response[:1] != b"\xe4"
        assert decode_fixture_packet(response, client_id, client_key) == (expected, witness_key)

    evidence = witness.evidence()
    assert evidence["routingReplies"] == evidence["keyedRequests"] == 2


def test_default_keyed_probe_retains_its_tester_and_targets_the_bound_socket(witness: LocalKadPeer) -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
        udp.bind(("127.0.0.1", 0))
        udp.settimeout(2)
        host, internal = udp.getsockname()
        external = 51000 if internal != 51000 else 51001
        assert witness._keyed_probe_ports(internal, external) == (external, internal)
        witness._send_keyed_probe(b"keyed", host, internal, external)
        assert udp.recvfrom(32) == (b"keyed", (witness.bind_ip, witness.udp_port))



@pytest.mark.parametrize("prior_udp", [False, True])
def test_firewall_verdict_disqualifies_prior_udp_contact(
    witness: LocalKadPeer,
    prior_udp: bool,
) -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
        udp.bind(("127.0.0.1", 0))
        udp.settimeout(2)
        port = udp.getsockname()[1]
        if prior_udp:
            udp.sendto(b"\xe4\x00", ("127.0.0.1", witness.udp_port))
            deadline = time.monotonic() + 2
            while witness.evidence().get("priorUdpPackets", 0) == 0:
                assert time.monotonic() < deadline
                time.sleep(0.01)
        with socket.create_connection(
            ("127.0.0.1", witness.tcp_port), timeout=2
        ) as stream:
            hello = (
                bytes([16])
                + bytes([0x11]) * 16
                + struct.pack("<IHIIH", 0, 4662, 0, 0, 0)
            )
            stream.sendall(ed2k_wire.encode_frame(0x01, hello))
            marker, opcode, _payload = receive_frame(stream)
            assert (marker, opcode) == (0xE3, 0x4C)
            request = struct.pack("<HHI", port, port, 0xAABBCCDD)
            stream.sendall(
                bytes([0xC5]) + struct.pack("<I", len(request) + 1) + b"\xa7" + request
            )
            packet, source = udp.recvfrom(64)
        assert source[1] == witness.udp_port
        assert packet == b"\xe4\x62" + bytes([int(prior_udp)]) + struct.pack("<H", port)
        evidence = witness.evidence()
        assert evidence["biasedRequests" if prior_udp else "unbiasedRequests"] == 1
        assert "127.0.0.1" not in str(evidence)


def test_source_publish_and_search_preserve_identity_and_stamp_observed_ip(
    witness: LocalKadPeer,
) -> None:
    target, publisher = b"t" * 16, b"p" * 16
    tags = b"".join(
        b"\x03\x01\x00" + bytes([name]) + struct.pack("<I", value)
        for name, value in [
            (0x02, 12),
            (0xFF, 6),
            (0xFD, 4662),
            (0xFC, 4672),
            (0xFE, 1),
        ]
    )
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
        udp.bind(("127.0.0.1", 0))
        udp.settimeout(2)
        destination = ("127.0.0.1", witness.udp_port)
        udp.sendto(b"\xe4\x21\x04" + target + witness.node_id, destination)
        assert udp.recvfrom(65536)[0] == b"\xe4\x29" + target + b"\x00"
        udp.sendto(b"\xe4\x44" + target + publisher + b"\x05" + tags, destination)
        assert udp.recvfrom(65536)[0] == b"\xe4\x4b" + target + b"\x01"
        udp.sendto(b"\xe4\x34" + target + struct.pack("<HQ", 0, 12), destination)
        result = udp.recvfrom(65536)[0]
    assert result[:36] == b"\xe4\x3b" + witness.node_id + target + b"\x01\x00"
    assert result[36:52] == publisher
    assert result[53:57] == b"\x03\x01\x00\xfe"
    values = {
        name: value
        for name, value, _raw in ed2k_wire.decode_tag_sequence(result[53:], result[52])
    }
    assert values[0xFE] == 0x7F000001
    assert values[0xFD] == 4662
    assert values[0xFF] == 6
    assert witness.evidence()["sourcePublishes"] == 1
    assert witness.evidence()["sourceResults"] == 1


def test_source_index_rejects_malformed_or_oversized_tag_vectors(
    witness: LocalKadPeer,
) -> None:
    with pytest.raises(ed2k_wire.Ed2kWireError):
        witness._store_source(b"t" * 16 + b"p" * 16 + b"\x01\x83", "127.0.0.1")
    with pytest.raises(ValueError):
        witness._store_source(b"t" * 16 + b"p" * 16 + b"\x40", "127.0.0.1")
    with pytest.raises(ValueError, match="length-prefixed"):
        witness._store_source(
            b"t" * 16 + b"p" * 16 + b"\x01\x83\xff" + struct.pack("<I", 6),
            "127.0.0.1",
        )
    assert witness._sources == {}
