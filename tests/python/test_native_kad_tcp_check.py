"""A keyed Kad response alone cannot establish TCP reachability."""

import socket
import threading

import pytest

from emule_test_harness import native_kad_tcp_check as checks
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


def test_scripted_peers_cannot_supply_both_confirmations(monkeypatch):
    quota = threading.BoundedSemaphore(1)
    calls = []
    for index in range(3):
        witness = object.__new__(checks._SingleCheck)
        witness.relay = LOCAL
        witness._quota = quota
        monkeypatch.setattr(witness, "check_tcp", calls.append)
        result = witness._kad_reply(REQUEST, (LOCAL.bind_ip, LOCAL.udp_port))
        assert bool(result) == (index == 0)
        assert witness.confirmed == (index == 0)
    assert calls == [LOCAL]
