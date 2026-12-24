"""Unit tests for the SecIdent liveness audit (emule_test_harness.secident_audit)."""

from __future__ import annotations

import struct

import pytest

from emule_test_harness import secident_audit as sia
from emule_test_harness.diag_event_schema import ED2K_TCP_PACKET_VIEW_SCHEMA

pytestmark = pytest.mark.unit


def _hello_payload(miscoptions1: int | None, *, answer: bool = False, long_name: bool = False) -> str:
    """Builds a synthetic OP_HELLO / OP_HELLOANSWER payload with client-hello tags."""

    body = b"" if answer else bytes([16])  # OP_HELLO leads with the hash-size byte
    body += b"\x11" * 16  # user hash
    body += b"\x22" * 4  # client id
    body += struct.pack("<H", 4662)  # tcp port
    tags: list[bytes] = []
    # A short-string nick tag (CT_NAME=0x01, TAGTYPE_STR4) the parser must skip.
    tags.append(bytes([0x80 | 0x14, 0x01]) + b"nick")
    # A uint16 tag (CT_EMULE_VERSION-ish) the parser must skip.
    tags.append(bytes([0x80 | 0x08, 0xFB]) + struct.pack("<H", 0x1234))
    if miscoptions1 is not None:
        if long_name:
            # Long-form name: type u8, u16 name length, name bytes, u32 value.
            tags.append(bytes([0x03]) + struct.pack("<H", 1) + bytes([0xFA]) + struct.pack("<I", miscoptions1))
        else:
            tags.append(bytes([0x80 | 0x03, 0xFA]) + struct.pack("<I", miscoptions1))
    body += struct.pack("<I", len(tags)) + b"".join(tags)
    body += b"\x00" * 4 + struct.pack("<H", 4661)  # server ip + port trailer
    return body.hex()


def _pkt(direction: str, marker: int, opcode: int, payload_hex: str = "") -> dict:
    return {
        "schema": ED2K_TCP_PACKET_VIEW_SCHEMA,
        "flow": "client",
        "direction": direction,
        "protocol_marker": marker,
        "opcode": opcode,
        "payload_hex": payload_hex,
        "payload_len": len(payload_hex) // 2,
    }


MISC1_CRYPTO_ON = (3 << 16) | (4 << 24) | (1 << 20)  # secident=3 + udpVer/dataComp noise
MISC1_CRYPTO_OFF = (4 << 24) | (1 << 20)  # same options with secident bits 0


def test_parse_hello_miscoptions1_compact_and_long_tag_names() -> None:
    assert sia.parse_hello_miscoptions1(_hello_payload(MISC1_CRYPTO_ON), sia.OP_HELLO) == MISC1_CRYPTO_ON
    assert (
        sia.parse_hello_miscoptions1(_hello_payload(MISC1_CRYPTO_ON, long_name=True), sia.OP_HELLO)
        == MISC1_CRYPTO_ON
    )
    assert (
        sia.parse_hello_miscoptions1(_hello_payload(MISC1_CRYPTO_ON, answer=True), sia.OP_HELLOANSWER)
        == MISC1_CRYPTO_ON
    )


def test_parse_hello_miscoptions1_is_none_for_garbage_or_missing_tag() -> None:
    assert sia.parse_hello_miscoptions1("zz", sia.OP_HELLO) is None
    assert sia.parse_hello_miscoptions1("", sia.OP_HELLO) is None
    assert sia.parse_hello_miscoptions1(_hello_payload(None), sia.OP_HELLO) is None


def test_secident_bits_extracts_the_three_bit_field() -> None:
    assert sia.secident_bits(MISC1_CRYPTO_ON) == 3
    assert sia.secident_bits(MISC1_CRYPTO_OFF) == 0


def test_audit_flags_secident_dead_on_zero_hello_bits() -> None:
    packets = [_pkt("send", 0xE3, sia.OP_HELLO, _hello_payload(MISC1_CRYPTO_OFF))]
    audit = sia.audit_client_secident(packets, declared_enabled=True, min_peer_packets=100)
    assert audit["verdict"] == "secident-dead"
    assert "hello-secident-bits-zero" in audit["findings"]
    assert audit["helloSecIdentBits"] == [0]


def test_audit_flags_dead_hello_bits_even_when_declared_state_unknown() -> None:
    # Pre-knob recordings carry no declared state; bits=0 on the wire is still
    # direct evidence of dead crypto and must be loud.
    packets = [_pkt("send", 0xE3, sia.OP_HELLOANSWER, _hello_payload(MISC1_CRYPTO_OFF, answer=True))]
    audit = sia.audit_client_secident(packets, declared_enabled=None, min_peer_packets=100)
    assert audit["verdict"] == "secident-dead"


def test_audit_flags_dead_on_zero_secident_packets_with_peer_traffic() -> None:
    packets = [_pkt("send", 0xE3, 0x58) for _ in range(30)]  # peer traffic, no 0x85/86/87
    audit = sia.audit_client_secident(packets, declared_enabled=True, min_peer_packets=25)
    assert audit["verdict"] == "secident-dead"
    assert "no-secident-packets-with-peer-traffic" in audit["findings"]


def test_audit_ok_with_live_crypto_evidence() -> None:
    packets = [
        _pkt("send", 0xE3, sia.OP_HELLO, _hello_payload(MISC1_CRYPTO_ON)),
        _pkt("send", 0xC5, 0x85),  # OP_PUBLICKEY
        _pkt("recv", 0xC5, 0x86),  # OP_SIGNATURE
        _pkt("recv", 0xC5, 0x87),  # OP_SECIDENTSTATE
    ]
    audit = sia.audit_client_secident(packets, declared_enabled=True, min_peer_packets=1)
    assert audit["verdict"] == "ok"
    assert audit["helloSecIdentBits"] == [3]
    assert audit["secIdentPackets"] == {"send": 1, "recv": 2, "total": 3}


def test_audit_respects_deliberate_off_campaign() -> None:
    packets = [_pkt("send", 0xE3, sia.OP_HELLO, _hello_payload(MISC1_CRYPTO_OFF))] * 30
    audit = sia.audit_client_secident(packets, declared_enabled=False, min_peer_packets=25)
    assert audit["verdict"] == "disabled-by-config"
    assert audit["findings"] == []


def test_audit_not_assessable_without_traffic_or_hellos() -> None:
    audit = sia.audit_client_secident([], declared_enabled=True, min_peer_packets=25)
    assert audit["verdict"] == "not-assessable"


def test_audit_ignores_server_channel_and_incomplete_packet_views() -> None:
    packets = [
        {**_pkt("send", 0xC5, 0x85), "flow": "server"},  # server channel, ignored
        {"flow": "client", "direction": "send", "opcode": 0x85},
    ]
    audit = sia.audit_client_secident(packets, declared_enabled=True, min_peer_packets=1)
    assert audit["clientChannelPackets"] == 0
    assert audit["verdict"] == "not-assessable"


def test_audit_accepts_canonical_packet_view() -> None:
    packet = _pkt("send", 0xC5, 0x85)

    audit = sia.audit_client_secident([packet], declared_enabled=True, min_peer_packets=1)

    assert audit["verdict"] == "ok"
    assert audit["secIdentPackets"]["total"] == 1


@pytest.mark.parametrize("upload", [False, True])
@pytest.mark.parametrize("known", [False, True])
def test_verified_transfer_requires_a_peer_bound_signature_and_grant(upload, known) -> None:
    file_hash = "ab" * 16
    args = dict(upload=upload, expected_ip="198.51.100.1", peer_hash=b"\x11" * 16, peer_port=4662, file_hash=file_hash)
    events = []

    def append(operation, direction, **overrides):
        packet = {
            "obfuscated": upload, "flow": "listener" if upload else "native_download", "opcodeName": operation,
            "direction": direction, "outcome": "send_succeeded" if direction == "send" else "accepted", **overrides,
        }
        event = {
            "seq": len(events) + 1, "family": "ed2k_tcp", "event": "packet", "body": packet,
            "keys": {"peer": "198.51.100.1:4662", "fileHash": file_hash},
        }
        events.append(event)
        return event

    request, reply = ("recv", "send") if upload else ("send", "recv")
    append("OP_HELLO", request, opcode=1, payloadHex=_hello_payload(3 << 16))
    answer = append("OP_HELLOANSWER", reply, opcode=76, payloadHex=_hello_payload(3 << 16, answer=True))
    challenge = append("OP_SECIDENTSTATE", "send", payloadHex="0101000000" if known else "0201000000")
    if not known:
        append("OP_PUBLICKEY", "recv")
    append("OP_SIGNATURE", "recv")
    verdict = append(None, "meta", phase="secure_ident_signature_verified",
                     note="signature_len=48 challenge_ip_kind=none verified=true")
    verdict["event"] = "state"
    append("OP_STARTUPLOADREQ", request)
    grant = append("OP_ACCEPTUPLOADREQ", reply)
    parts = append("OP_REQUESTPARTS", request)
    result = sia.verified_native_transfer(events, **args)
    assert result["tcpObfuscated"] is upload and result["helloAnswer"] == 2
    assert result["publicKeyReceived"] is not known
    assert result["peerSupport"] == 3 and result["variant"] == "v1"
    assert result["verifiedBeforeGrant"] and "payloadHex" not in str(result)
    with pytest.raises(ValueError, match="identity"):
        sia.verified_native_transfer(events, **{**args, "peer_hash": b"Q" * 16})
    for missing in ("OP_SECIDENTSTATE", "OP_SIGNATURE", "OP_ACCEPTUPLOADREQ", "OP_REQUESTPARTS"):
        with pytest.raises(ValueError):
            sia.verified_native_transfer([e for e in events if e["body"]["opcodeName"] != missing], **args)
    with pytest.raises(ValueError):
        sia.verified_native_transfer([events[0], *events], **args)
    with pytest.raises(ValueError):
        sia.verified_native_transfer([*events[:-1], {**parts, "keys": {**parts["keys"], "fileHash": "cd" * 16}}], **args)
    for section, name, value in (
        (answer["body"], "obfuscated", not upload), (challenge["body"], "payloadHex", "0100000000"),
        (grant["body"], "outcome", "rejected"), (verdict["body"], "phase", "secure_ident_signature_unverified"),
        (verdict["keys"], "peer", "198.51.100.1:4663"), (verdict, "seq", parts["seq"] + 1),
    ):
        previous = section[name]
        section[name] = value
        with pytest.raises(ValueError):
            sia.verified_native_transfer(events, **args)
        section[name] = previous


def test_verified_score_uses_detail_for_one_active_native_peer() -> None:
    detail = {
        "address": "198.51.100.1", "port": 4662, "userHash": "11" * 16, "requestedFileHash": "ab" * 16,
        "connected": True, "uploadState": "uploading", "sessionUploadedBytes": 1000,
        "scoreBreakdown": {"creditRatio": 1.0}, "lowId": False, "queueRank": None,
    }
    args = dict(peer_hash=b"\x11" * 16, file_hash="AB" * 16, expected_ip=detail["address"], peer_port=4662)
    score = sia.verified_upload_score(detail, **args)
    assert score["scoreBreakdown"]["creditRatio"] == 1.0 and "address" not in score
    for field, wrong in (
        ("address", "198.51.100.2"), ("port", 4661), ("requestedFileHash", "cd" * 16), ("userHash", "12" * 16),
        ("connected", False), ("scoreBreakdown", None), ("scoreBreakdown", {"creditRatio": 0}),
        ("sessionUploadedBytes", 0), ("uploadState", "waiting"),
    ):
        with pytest.raises(ValueError):
            sia.verified_upload_score({**detail, field: wrong}, **args)


def test_identity_summary_connects_both_deliveries_to_the_same_credit():
    outbound = {"role": "download", "requestMode": "key-and-signature", "publicKeyReceived": True,
                "partRequest": 10, "variant": "v1", "fileHash": "01" * 16}
    inbound = {"role": "upload", "requestMode": "signature-only", "publicKeyReceived": False,
               "hello": 31, "variant": "v1", "fileHash": "02" * 16}
    delivery = {"size": 10 * 1024 * 1024, "sha256": "a" * 64}
    active = {"requestedFileHash": inbound["fileHash"], "uploadState": "uploading",
              "sessionUploadedBytes": 180000, "scoreBreakdown": {"creditRatio": 1.285}}
    report = {
        "download": outbound, "upload": inbound, "active": active, "delivery": delivery,
        "nativeHighId": False, "rustHighId": True, "expectedUploadSha256": delivery["sha256"],
    }
    completed = {"state": "completed", "payloadVerified": True, "delivery": {"state": "delivered"},
                 "hash": outbound["fileHash"], "sizeBytes": 2 * 1024 * 1024}
    checks = {
        "client_id_classes": {"clients": {"client1": {"high_id": True}, "client2": {"high_id": False}}},
        "client1_transfer_completed_file": completed,
    }
    assert sia.verify_identity_result(report, checks) == "v1"
    for section, key, value in (
        (active, "requestedFileHash", outbound["fileHash"]), (active, "scoreBreakdown", {"creditRatio": 1}),
        (delivery, "sha256", "b" * 64), (inbound, "hello", 10), (inbound, "variant", "v2"),
        (inbound, "requestMode", "key-and-signature"), (outbound, "publicKeyReceived", False),
        (completed, "payloadVerified", False), (report, "nativeHighId", True),
    ):
        old = section[key]
        section[key] = value
        with pytest.raises(ValueError):
            sia.verify_identity_result(report, checks)
        section[key] = old
