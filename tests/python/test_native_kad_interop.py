"""Fresh tester, keyed HELLO, and independent legacy control attribution."""

from __future__ import annotations

import hashlib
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


def _native_transcript():
    from emule_test_harness import ed2k_wire

    node_id = hashlib.sha256(b"fixture-kad-helper").digest()[:16]
    peer = NativeKadPeer(PEER.bind_ip, PEER.tcp_port, PEER.udp_port, node_id)
    login = ed2k_wire.encode_login_request(user_hash=b"A" * 16, tcp_port=4662, nickname="kad")
    legacy, target = b"L" * 16, b"T" * 16
    advert = b"\xe4\x09" + legacy + struct.pack("<HB", 4668, 5)

    def plain(seq, op, direction, wire):
        row = _row(seq, op, direction, decodedHex=wire.hex(), rawObfuscated=False, transportMode="plaintext")
        row["keys"] = {"peer": "192.0.2.12:4669"}
        return row

    referral = advert + b"\1\0" + node_id + bytes((210, 100, 51, 198)) + struct.pack("<HHB", 4587, 4568, 9)
    events = [
        {"seq": 1, "event": "packet", "family": "ed2k_tcp", "keys": {"peer": "192.0.2.22:4661"},
         "body": {"direction": "send", "opcodeName": "OP_LOGINREQUEST", "payloadHex": login.hex()}},
        plain(2, "KADEMLIA2_BOOTSTRAP_REQ", "send", b"\xe4\1"),
        plain(3, "KADEMLIA2_BOOTSTRAP_RES", "recv", advert + b"\0\0"),
        plain(4, "KADEMLIA2_REQ", "send", b"\xe4\x21\x0b" + target + legacy),
        plain(5, "KADEMLIA2_RES", "recv", b"\xe4\x29" + target + b"\0"),
        _row(6, "OP_FWCHECKUDPREQ", "send", flow="udp_firewall_check", payloadHex=struct.pack("<HHI", 4672, 0, 1).hex()),
        _row(7, "KADEMLIA2_FIREWALLUDP", "recv", decodedHex="e462004012"),
        {"seq": 8, "family": "kad_event", "event": "firewall", "body": {"firewalled": False, "milestone": "open"}},
        plain(9, "KADEMLIA2_BOOTSTRAP_REQ", "send", b"\xe4\1"),
        plain(10, "KADEMLIA2_BOOTSTRAP_RES", "recv", referral),
        {"seq": 11, "family": "kad_event", "event": "bootstrap", "keys": {"peer": peer.udp},
         "body": {"milestone": "bootstrap_contact_added"}},
        _row(12, "KADEMLIA2_HELLO_REQ", "send", transportMode="node_id",
             decodedHex=(b"\xe4\x11" + b"D" * 16 + struct.pack("<HBB", 4662, 10, 0)).hex()),
        _row(13, "KADEMLIA2_HELLO_RES", "recv", trackedRequestOpcode="KADEMLIA2_HELLO_REQ",
             decodedHex=(b"\xe4\x19" + node_id + struct.pack("<HBB", peer.tcp_port, 10, 0)).hex()),
    ]
    events[8]["body"]["requestId"] = events[9]["body"]["requestId"] = 6
    events[9]["body"]["trackedRequestOpcode"] = "KADEMLIA2_BOOTSTRAP_REQ"
    return events, {
        "clear": clear_evidence(events, "192.0.2.12:4669"),
        "firewall": firewall_evidence(events, peer, 4672),
        "hello": hello_evidence(events, peer, 8),
    }


def test_registration_reconstructs_the_complete_exchange() -> None:
    from emule_test_harness.protocol_evidence_registration import _kad_native_transcript

    events, witness = _native_transcript()
    _kad_native_transcript(events, witness, enabled=True, profile_id="fixture")
    with pytest.raises(ValueError, match="advertisement"):
        _kad_native_transcript(events, witness, enabled=False, profile_id="fixture")
    with pytest.raises(ValueError, match="referral"):
        _kad_native_transcript(events, witness, enabled=True, profile_id="other-peer")
    with pytest.raises(ValueError, match="admission"):
        _kad_native_transcript(events[:10] + events[11:], witness, enabled=True, profile_id="fixture")
    events[-1]["body"]["trackedRequestOpcode"] = "KADEMLIA2_REQ"
    with pytest.raises(ValueError, match="Unmatched"):
        _kad_native_transcript(events, witness, enabled=True, profile_id="fixture")


def test_registration_requires_distinct_cases_and_identical_builds(tmp_path, monkeypatch) -> None:
    from emule_test_harness import protocol_evidence_registration as registrar

    run = tmp_path / "reports" / "live-e2e-suite" / "20261224T123456Z-local"
    run.mkdir(parents=True)
    identity = {"sourceRevision": "0" * 40, "executableSha256": "f" * 64}

    def case(path, client, enabled):
        assert path == run
        return {
            "runnerRevision": "1" * 40, "artifactSha256": hashlib.sha256(f"{client}{enabled}".encode()).hexdigest(),
            "subjects": [
                identity if client == "amule" and enabled else {"sourceRevision": "0" * 40, "executableSha256": "f" * 64},
                {"sourceRevision": "c547b7cf2b6b59d971600111e425330ec8d2944d" if client == "stock" else "a" * 40},
            ],
        }

    monkeypatch.setattr(registrar, "_kad_native_case", case)
    summary = registrar.build_kad_registration(run, output_root=tmp_path)
    assert len(summary["independentComparisons"]) == len(summary["evidenceReceipts"]) == 2
    assert all("stock" in r["receiptId"] for r in summary["evidenceReceipts"])
    assert all(len(row["receiptIds"]) == 2 for row in summary["coverageEvidence"])
    identity["executableSha256"] = "b" * 64
    with pytest.raises(ValueError, match="build set"):
        registrar.build_kad_registration(run, output_root=tmp_path)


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
