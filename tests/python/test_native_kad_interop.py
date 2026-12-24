"""Fresh tester, keyed HELLO, and independent legacy control attribution."""

from __future__ import annotations

import json
import struct

import pytest

from emule_test_harness.native_kad_interop import (
    NativeKadPeer, clear_evidence, firewall_evidence, hello_evidence,
)

pytestmark = pytest.mark.unit

PEER = NativeKadPeer("198.51.100.210", 4568, 4587, b"K" * 16)


def _row(seq: int, operation: str, direction: str, **body):
    tcp = operation == "OP_FWCHECKUDPREQ"
    return {
        "seq": seq, "family": "ed2k_tcp" if tcp else "kad_udp", "event": "packet",
        "keys": {"peer": PEER.tcp if tcp else PEER.udp},
        "body": {
            "direction": direction, "opcodeName": operation,
            "outcome": "accepted" if direction == "recv" else "send_succeeded",
            "rawObfuscated": True, "receiverVerifyKeyValid": True, "transportMode": "receiver_verify_key",
            **body,
        },
    }


def test_firewall_evidence_requires_fresh_helper_and_matching_outbound_request() -> None:
    sent = _row(2, "OP_FWCHECKUDPREQ", "send", payloadHex=struct.pack("<HHI", 4672, 0, 12345).hex())
    reply = _row(3, "KADEMLIA2_FIREWALLUDP", "recv", decodedHex="e462004012")
    opened = {"seq": 4, "family": "kad_event", "event": "firewall",
              "body": {"firewalled": False, "milestone": "open"}}
    assert firewall_evidence([sent, reply], PEER, 4672) is None
    assert firewall_evidence([sent, reply, {**opened, "seq": 1}], PEER, 4672) is None
    with pytest.raises(ValueError, match="open verdict"):
        firewall_evidence([sent, reply, {**opened, "body": {"firewalled": True}}], PEER, 4672)
    record = firewall_evidence([sent, reply, opened], PEER, 4672)
    assert record["openVerdict"] == 4
    assert record and record["udpProof"] == 3 and record["freshTester"]
    assert "12345" not in json.dumps(record) and "Hex" not in json.dumps(record)
    assert firewall_evidence([reply], PEER, 4672) is None
    assert firewall_evidence([sent, {**reply, "keys": {"peer": PEER.tcp}}], PEER, 4672) is None
    with pytest.raises(ValueError, match="biased"):
        firewall_evidence([_row(1, "KADEMLIA2_PING", "recv"), sent, reply], PEER, 4672)
    with pytest.raises(ValueError, match="biased"):
        firewall_evidence([sent, _row(3, "KADEMLIA2_PING", "send"), reply, opened], PEER, 4672)
    for field, value in (
        ("rawObfuscated", False), ("receiverVerifyKeyValid", False), ("transportMode", "plaintext"),
        ("decodedHex", "e462014012"), ("decodedHex", "e462004112"),
    ):
        wrong = {**reply, "body": {**reply["body"], field: value}}
        with pytest.raises(ValueError, match="Invalid"):
            firewall_evidence([sent, wrong], PEER, 4672)
    sent["body"]["outcome"] = "send_failed"
    assert firewall_evidence([sent, reply], PEER, 4672) is None


def test_clear_seed_exposes_only_the_chosen_native_peer_after_the_probe() -> None:
    from emule_test_harness.native_kad_interop import LegacyContact

    contact = LegacyContact("127.0.0.1", {"127.0.0.1"})
    try:
        sender = ("127.0.0.1", 4601)
        prefix = b"\xe4\x09" + contact.node_id + struct.pack("<HB", contact.tcp_port, 5)
        assert contact._kad_reply(b"\xe4\x01", sender) == prefix + b"\0\0"
        contact.referral = PEER
        assert contact._kad_reply(b"\xe4\x01", sender) == (
            prefix + b"\x01\x00" + PEER.node_id + bytes([210, 100, 51, 198])
            + struct.pack("<HHB", PEER.udp_port, PEER.tcp_port, 9)
        )
    finally:
        contact.close()


@pytest.mark.parametrize("direction", ["recv", "send"])
def test_hello_binds_both_packets_to_the_selected_native_id(direction: str) -> None:
    sender = PEER.node_id.hex() + struct.pack("<HBB", PEER.tcp_port, 10, 0).hex()
    request = _row(4, "KADEMLIA2_HELLO_REQ", direction, decodedHex="e411" + sender)
    reply = _row(5, "KADEMLIA2_HELLO_RES", "recv" if direction == "send" else "send", decodedHex="e419" + sender)
    assert hello_evidence([request, reply], PEER, 3)["reply"] == 5
    assert hello_evidence([request, reply], PEER, 4) is None
    assert hello_evidence([request], PEER, 3) is None
    assert hello_evidence([reply, request], PEER, 3) is None
    inbound = request if direction == "recv" else reply
    inbound["body"]["receiverVerifyKeyValid"] = False
    assert hello_evidence([request, reply], PEER, 3) is None
    inbound["body"]["receiverVerifyKeyValid"] = True
    for body in (
        (b"F" * 16).hex() + sender[32:],
        PEER.node_id.hex() + struct.pack("<HBB", PEER.tcp_port + 1, 10, 0).hex(),
        PEER.node_id.hex() + struct.pack("<HBB", PEER.tcp_port, 5, 0).hex(),
    ):
        inbound["body"]["decodedHex"] = inbound["body"]["decodedHex"][:4] + body
        assert hello_evidence([request, reply], PEER, 3) is None


def test_legacy_control_needs_a_matching_plaintext_v5_round_trip() -> None:
    contact = PEER.node_id.hex()
    target = "12" * 16
    events = [
        _row(i, name, direction, transportMode="plaintext", rawObfuscated=False, decodedHex=wire)
        for i, (name, direction, wire) in enumerate((
            ("KADEMLIA2_BOOTSTRAP_REQ", "send", "e401"),
            ("KADEMLIA2_BOOTSTRAP_RES", "recv", "e409" + contact + "3412050000"),
            ("KADEMLIA2_REQ", "send", "e4210b" + target + contact),
            ("KADEMLIA2_RES", "recv", "e429" + target + "00"),
        ), 1)
    ]
    assert clear_evidence(events, PEER.udp) == {"bootstrap": 1, "v5Contact": 2, "v5Lookup": 3, "v5Reply": 4}
    assert clear_evidence(events, PEER.tcp) is None
    for missing in range(4):
        assert clear_evidence(events[:missing] + events[missing + 1:], PEER.udp) is None
    events[2]["body"]["rawObfuscated"] = True
    with pytest.raises(ValueError, match="obfuscated"):
        clear_evidence(events, PEER.udp)
