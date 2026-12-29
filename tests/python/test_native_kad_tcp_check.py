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
            if name == "OP_KAD_FWTCPCHECK_ACK":
                body.update(payloadLen=0, clearFrameHex="c501000000a8", clearFrameLen=6, rawLen=6)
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


def response_transcript():
    rows = transcript()
    for i, event in enumerate(rows):
        body = event["body"]
        send = i in (1, 2, 4)
        body.update(direction="send" if send else "recv", outcome="send_succeeded" if send else "accepted")
        if i < 2:
            event["keys"]["peer"] = LOCAL.udp
            body.update(receiverVerifyKeyValid=not send)
        else:
            event["keys"]["peer"] = LOCAL.tcp
            body.update(flow="kad_firewall_tcp_ack" if send else "kad_tcp_firewall_ack")
    rows[0]["body"]["decodedHex"] = (REQUEST[:-1] + b"\x01").hex()
    ack = rows[4]["body"]
    del ack["payloadHex"], ack["payloadLen"]
    ack.update(attemptedLen=6, writtenLen=6)
    return rows


def test_rust_replies_to_a_verified_request_on_the_advertised_native_port():
    rows = response_transcript()
    assert checks.request_evidence(rows, LOCAL, HELPER, rust_helper=True)["ack"] == 5
    rows[3]["keys"]["peer"] = LOCAL.bind_ip + ":1234"
    assert checks.request_evidence(rows, LOCAL, HELPER, rust_helper=True) is None


@pytest.mark.parametrize("index, key, value", [
    (0, "receiverVerifyKeyValid", False),
    (0, "decodedHex", REQUEST.hex()),
    (1, "decodedHex", "e4580100007f"),
    (2, "obfuscated", False),
    (3, "flow", "listener"),
    (3, "payloadHex", HELPER.user_hash.hex()),
    (4, "flow", "download"),
    (4, "clearFrameHex", "c501000000a7"),
    (4, "clearFrameLen", 7),
    (4, "writtenLen", 5),
    (4, "rawLen", 0),
    (4, "payloadLen", 1),
])
def test_rust_helper_requires_the_right_direction_and_key(index, key, value):
    rows = response_transcript()
    rows[index]["body"][key] = value
    with pytest.raises(ValueError):
        checks.request_evidence(rows, LOCAL, HELPER, rust_helper=True)


def test_native_tcp_verdict_is_independent_of_udp_and_the_ack_request():
    hello = b"\xe4\x19" + LOCAL.node_id + bytes.fromhex("3612 0a")
    options = hello + bytes.fromhex("02 080100fc 3210 090100f2")
    assert checks._tcp_firewalled(options + b"\x06", LOCAL)
    assert not checks._tcp_firewalled(options + b"\x05", LOCAL)
    assert not checks._tcp_firewalled(hello + b"\x00", LOCAL)
    for wrong in (options, options + b"\x00\x00", options + b"\x10", hello + b"\x01" + bytes.fromhex("090100f9 00")):
        with pytest.raises(ValueError):
            checks._tcp_firewalled(wrong, LOCAL)
    with pytest.raises(ValueError):
        checks._tcp_firewalled(options + b"\x00", HELPER)


def test_reverse_accepts_one_scripted_confirmation_only(monkeypatch):
    witness = object.__new__(checks._SingleWitness)
    witness.relay = LOCAL
    calls = []
    monkeypatch.setattr(witness, "check_tcp", calls.append)
    peer = (LOCAL.bind_ip, LOCAL.udp_port)
    assert witness._kad_reply(REQUEST, peer) is None
    witness.armed = True
    assert witness._kad_reply(REQUEST, peer)
    assert witness._kad_reply(REQUEST, peer) is None
    assert calls == [LOCAL]


@pytest.mark.parametrize("keyed", [True, False])
def test_only_one_scripted_contact_can_consume_a_keyed_probe_slot(keyed):
    loopback = "127.0.0.1"
    client_key = 0x10203040
    with ExitStack() as owned, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
        udp.settimeout(2)
        witness, peers = checks._start_reporters(owned, loopback, [loopback] * 3, keyed=keyed)
        assert witness is peers[0]
        for peer in peers:
            destination = (loopback, peer.udp_port)
            udp.sendto(encode_node_id_packet(b"\xe4\x01", peer.node_id, 0x1234, sender_key=client_key), destination)
            response, source = udp.recvfrom(128)
            assert source == destination
            assert response[:1] != b"\xe4"
            payload, key = decode_fixture_packet(response, LOCAL.node_id, client_key)
            assert payload[:18] == b"\xe4\x09" + peer.node_id
            assert bool(key) == (keyed and peer is witness)


def test_consume_only_the_modern_firewall_statistics():
    sample = ("> Firewall check\n> Keys valid: 7\n> Keys missing: 2\n"
              "> Firewall check 2\n> Keys valid: 3\n> Keys missing: 0\n"
              "> Callback\n> Keys valid: 90\n> Keys missing: 1\n")
    assert checks._receiver_keys(sample) == (3, 0)
    for invalid in (sample * 2, sample.replace("Firewall check 2", "Firewall check"),
                    sample.replace("Keys missing: 0", ""), sample.replace("Keys valid: 3", "Keys valid: -1")):
        with pytest.raises(ValueError):
            checks._receiver_keys(invalid)


def test_control_needs_a_live_silent_witness_and_both_receiver_counts():
    loopback = "127.0.0.1"
    replies = iter([(4, 0), (4, 1), (5, 1), (6, 1)])

    def stats():
        valid, missing = next(replies)
        return f"Firewall check 2\nKeys valid: {valid}\nKeys missing: {missing}\n"

    with ExitStack() as owned, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
        udp.bind((loopback, 0))
        udp.settimeout(2)
        helper = NativeKadPeer(loopback, 1, udp.getsockname()[1], HELPER.node_id, HELPER.user_hash)
        verify = checks._declined(owned, loopback, helper, stats=stats)
        data, sender = udp.recvfrom(128)
        assert sender[0] == loopback and len(data) == 21
        assert data[:2] == b"\xe4\x53" and data[-1] == 3 and int.from_bytes(data[2:4], "little")
        assert verify() == {"requests": 1, "udpReplies": 0, "tcpConnections": 0, "receiver": "nativeCounters",
                            "validDelta": 1, "missingDelta": 1}
        with pytest.raises(ValueError):
            verify()
    with pytest.raises(ValueError):
        verify()


@pytest.mark.parametrize("counter", ["priorUdpPackets", "tcpConnections", "udpResets"])
def test_unverified_observer_rejects_any_return(counter):
    with ExitStack() as owned:
        control = checks._start(owned, checks._Unkeyed("127.0.0.1", NativeKadPeer("127.0.0.1", 1, 2, LOCAL.node_id)))
        with pytest.raises(ValueError):
            control.observed()
        control.sent = True
        control._counts[counter] = 1
        with pytest.raises(ValueError):
            control.observed()
        with pytest.raises(ValueError):
            control.request()
