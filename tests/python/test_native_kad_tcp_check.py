"""A keyed Kad response alone cannot establish TCP reachability."""

import socket
from contextlib import ExitStack

import pytest

from emule_test_harness import native_kad_tcp_check as checks
from emule_test_harness.kad_fixture_envelope import decode_fixture_packet, encode_node_id_packet
from emule_test_harness.native_kad_interop import NativeKadPeer

HELPER = NativeKadPeer("198.51.100.2", 5002, 6002, bytes(range(16)), bytes(range(32, 48)))
LOCAL = NativeKadPeer("198.51.100.3", 4662, 6203, bytes(range(16, 32)), bytes(range(64, 80)))
REQUEST = bytes.fromhex("e453 3612 43424140 47464544 4b4a4948 4f4e4d4c 03")


def transcript():
    def event(seq, name, data, send=False, udp=False):
        body = {
            "direction": "send" if send else "recv", "outcome": "send_succeeded" if send else "accepted",
            "opcodeName": name, "flow": "kad" if udp else "listener",
        }
        if udp:
            body.update(decodedHex=data.hex(), rawObfuscated=True, transportMode="receiver_verify_key",
                        receiverVerifyKeyValid=not send)
        else:
            body.update(payloadHex=data.hex(), obfuscated=True)
        return {"seq": seq, "event": "packet", "family": "kad_udp" if udp else "ed2k_tcp",
                "keys": {"peer": HELPER.udp if udp else HELPER.bind_ip + ":35120"}, "body": body}

    return [
        event(1, "KADEMLIA2_FIREWALLED2_REQ", REQUEST, send=True, udp=True),
        event(2, "KADEMLIA2_FIREWALLED_RES", b"\xe4\x58" + socket.inet_aton(LOCAL.bind_ip)[::-1], udp=True),
        event(3, "OP_HELLO", b"\x10" + HELPER.user_hash),
        event(4, "OP_HELLOANSWER", LOCAL.user_hash, send=True),
        event(5, "OP_KAD_FWTCPCHECK_ACK", b""),
    ]


def test_matches_both_identities_on_one_native_return():
    rows = transcript()
    assert checks.request_evidence(rows, LOCAL, HELPER) == {
        "request": 1, "reply": 2, "hello": 3, "answer": 4, "ack": 5, "obfuscated": True, "verifiedKey": True,
    }
    # TCP can beat UDP, but the request still has to precede both.
    rows[1]["seq"] = 6
    assert checks.request_evidence(rows, LOCAL, HELPER)["reply"] == 6


@pytest.mark.parametrize("index", range(5))
def test_requires_each_independent_message(index):
    rows = transcript()
    assert checks.request_evidence(rows[:index] + rows[index + 1:], LOCAL, HELPER) is None
    with pytest.raises(ValueError):
        checks.request_evidence(rows + [rows[index]], LOCAL, HELPER)
    rows[index]["keys"]["peer"] = "198.51.100.40:35120"
    assert checks.request_evidence(rows, LOCAL, HELPER) is None


@pytest.mark.parametrize("index, key, value", [
    (0, "transportMode", "node_id"),
    (0, "decodedHex", (REQUEST[:4] + LOCAL.user_hash + b"\x03").hex()),
    (0, "decodedHex", (REQUEST[:-1] + b"\x01").hex()),
    (1, "receiverVerifyKeyValid", False),
    (1, "decodedHex", "e45800000000"),
    (2, "payloadHex", (b"\x10" + LOCAL.user_hash).hex()),
    (3, "payloadHex", HELPER.user_hash.hex()),
    (4, "payloadHex", "01"),
    (4, "obfuscated", False),
])
def test_rejects_wrong_proof_identity_or_policy(index, key, value):
    rows = transcript()
    rows[index]["body"][key] = value
    with pytest.raises(ValueError):
        checks.request_evidence(rows, LOCAL, HELPER)


def test_ack_before_hello_answer_is_not_a_matched_connection():
    rows = transcript()
    rows[3]["seq"] = 6
    with pytest.raises(ValueError):
        checks.request_evidence(rows, LOCAL, HELPER)


def test_only_one_scripted_contact_can_consume_a_keyed_probe_slot():
    loopback = "127.0.0.1"
    client_key = 0x10203040
    with ExitStack() as owned, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
        udp.settimeout(2)
        witness, peers = checks._start_reporters(owned, loopback, [loopback] * 3)
        assert witness is peers[0]
        for peer in peers:
            destination = (loopback, peer.udp_port)
            udp.sendto(encode_node_id_packet(b"\xe4\x01", peer.node_id, 0x1234, sender_key=client_key), destination)
            response, source = udp.recvfrom(128)
            assert source == destination
            assert response[:1] != b"\xe4"
            payload, key = decode_fixture_packet(response, LOCAL.node_id, client_key)
            assert payload[:18] == b"\xe4\x09" + peer.node_id
            assert bool(key) == (peer is witness)
