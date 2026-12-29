"""Keep the opaque legacy relay, modern supplement and real transfer evidence distinct."""

import socket
from copy import deepcopy

import pytest

from emule_test_harness import ed2k_wire as wire, native_kad_crypt as proof
from emule_test_harness.native_kad_interop import NativeKadPeer

TARGET = NativeKadPeer("198.51.100.2", 5002, 6002, bytes(range(16)), bytes(range(32, 48)))
READER = NativeKadPeer("198.51.100.3", 4662, 4672, bytes(range(16, 32)), bytes(range(64, 80)))
RELAY = NativeKadPeer("198.51.100.4", 5404, 6404, bytes(range(64, 80)), bytes(range(96, 112)))
DIGEST = bytes(range(128, 144))
SEARCH = bytes.fromhex("fffefdfc fbfaf9f8 f7f6f5f4 f3f2f1f0")
REASK_ID = bytes.fromhex("fcfdfeff f8f9fafb f4f5f6f7 f0f1f2f3")
FILE_ID = bytes.fromhex("83828180 87868584 8b8a8988 8f8e8d8c")
CONTROL = bytes(16) + b"\xad" + READER.user_hash + b"\x03" + DIGEST + bytes(4) + b"\x36\x12"
REASK = b"\xc5\x94" + REASK_ID + CONTROL
REQUEST = b"\xe4\x52" + SEARCH + FILE_ID + b"\x36\x12" + bytes(4) + b"\x03" + READER.user_hash


@pytest.mark.parametrize("stock", [True, False])
def test_matches_the_two_native_layouts(stock):
    entry = proof.relay_case.source_entry(TARGET, RELAY, DIGEST, 262144, stock_layout=True, crypt=7)
    tags = {k: v for k, v, _ in wire.decode_tag_sequence(entry.record[17:], entry.record[16])}
    assert tags[0xF8] == SEARCH.hex() and tags[0xF3] == 7 and tags[0xFF] == 3
    assert proof.callback_fields(READER, TARGET, DIGEST) == (REASK, REQUEST)
    classic = SEARCH + FILE_ID + bytes([3, 100, 51, 198, 0x36, 0x12])
    assert proof.expected_held(READER, TARGET, DIGEST, stock) == {
        0x99: classic if stock else classic + b"\x03" + READER.user_hash,
        0x9a: bytes([198, 51, 100, 3, 0x40, 0x12]) + CONTROL,
    }


def transcript():
    packet = {
        "seq": 10, "family": "ed2k_client_udp", "event": "packet",
        "keys": {"peer": RELAY.udp, "sendAttemptId": 12, "protocolMarker": 0xc5, "opcode": 0x94},
        "body": {
            "direction": "send", "outcome": "attempted", "opcodeName": "OP_REASKCALLBACKUDP",
            "role": "buddy_relay_request", "phase": "buddy_relay_request",
            "sendAttemptId": 12, "payloadHexTruncated": False, "payloadLen": len(REASK) - 2,
            "payloadHex": REASK[2:].hex(), "rawHex": REASK.hex(), "rawLen": len(REASK),
            "transportMode": "plaintext", "obfuscated": False,
        },
    }
    sent = deepcopy(packet)
    sent.update(seq=11, event="send_outcome")
    sent["body"].update(deliveryKnown=True, outcome="send_succeeded")
    request = {
        "seq": 12, "family": "kad_udp", "event": "packet", "keys": {"peer": RELAY.udp},
        "body": {"direction": "send", "outcome": "send_succeeded", "opcodeName": "KADEMLIA_CALLBACK_REQ",
                 "decodedHex": REQUEST.hex()},
    }

    def tcp(seq, name, payload, send):
        return {"seq": seq, "event": "packet", "family": "ed2k_tcp", "keys": {"peer": TARGET.bind_ip + ":1234"},
                "body": {"direction": "send" if send else "recv", "outcome": "send_succeeded" if send else "accepted",
                         "opcodeName": name, "payloadHex": payload.hex(), "flow": "listener", "obfuscated": True}}

    tags = ((wire.CT_EMULE_MISCOPTIONS2, 7 << 7), (wire.CT_EMULE_UDPPORTS, TARGET.udp_port),
            (0xfc, int.from_bytes(socket.inet_aton(RELAY.bind_ip), "little")), (0xfd, RELAY.udp_port))
    hello = wire.peer_hello_payload(TARGET.user_hash, 1, TARGET.tcp_port, tags)
    return [packet, sent, request, tcp(13, "OP_HELLO", hello, False),
            tcp(14, "OP_HELLOANSWER", READER.user_hash, True), tcp(15, "OP_REQUESTPARTS", DIGEST, True)]


def evaluate(rows, held=False, captured=None):
    return proof.evidence(
        rows, [REASK, REQUEST] if captured is None else captured, relay=RELAY, reader=READER, target=TARGET,
        digest=DIGEST, held=held,
    )


def test_first_contact_is_bound_to_the_native_policy_and_held_control():
    rows = transcript()
    assert "incomingHello" not in evaluate(rows[:3], held=True)
    result = evaluate(rows)
    assert result["tcpObfuscated"] and result["requestedParts"] == 15
    assert result["hello"]["crypt"] == 7 and result["hello"]["lowId"] == 1
    with pytest.raises(ValueError):
        evaluate(rows, held=True)
    with pytest.raises(ValueError):
        evaluate(rows[:3])


@pytest.mark.parametrize("change", [
    (0, "role", "direct_callback_request"), (1, "deliveryKnown", False), (2, "decodedHex", REQUEST[:36].hex()),
    (3, "obfuscated", False), (3, "payloadHex", "10" + RELAY.user_hash.hex()),
    (4, "obfuscated", False), (5, "payloadHex", TARGET.user_hash.hex()),
])
def test_rejects_mismatched_evidence(change):
    rows = transcript()
    index, key, value = change
    rows[index]["body"][key] = value
    with pytest.raises(ValueError):
        evaluate(rows)


@pytest.mark.parametrize("captured", [[REQUEST], [REQUEST, REASK], [REASK, REQUEST, REASK], [REASK[:-1], REQUEST]])
def test_companion_and_request_each_have_one_independent_witness(captured):
    with pytest.raises(ValueError):
        evaluate(transcript(), captured=captured)


def test_repeated_return_or_mixed_route_is_not_a_first_contact():
    rows = transcript()
    with pytest.raises(ValueError):
        evaluate(rows + [rows[3]])
    for name in ("OP_DIRECTCALLBACKREQ", "OP_CALLBACKREQUEST", "OP_GLOBCALLBACKREQ"):
        alternate = deepcopy(rows[0])
        alternate["body"]["opcodeName"] = name
        with pytest.raises(ValueError):
            evaluate([alternate] + rows)


def test_require_a_firewalled_kad_only_endpoint():
    assert proof.relay_case.kad_only_status("eD2k: Not connected\nKad: Connected (firewalled)") == {
        "serverConnected": False, "kadFirewalled": True,
    }
    assert not proof.relay_case.kad_only_status("eD2k: Not connected\nKad: Not connected")
    with pytest.raises(ValueError):
        proof.relay_case.kad_only_status("eD2k: Connected to server with LowID\nKad: Connected (firewalled)")
