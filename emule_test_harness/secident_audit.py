"""SecIdent liveness audit over canonical eD2K TCP packet views.

WHY this exists: the 2026-07-04 MFC soak capture ran with SecIdent effectively
dead — zero OP_PUBLICKEY/OP_SIGNATURE/OP_SECIDENTSTATE (0xC5 0x85/86/87) packets
and HELLO ``CT_EMULE_MISCOPTIONS1`` secident bits = 0 — because the launched
profile silently carried ``SecureIdent=0``, and nothing in the diff pipeline
noticed that an entire parity surface had gone quiet. This module detects that
condition from a capture alone so a silenced surface can never pass unremarked
again:

* :func:`parse_hello_miscoptions1` decodes the ``CT_EMULE_MISCOPTIONS1`` (0xFA)
  tag out of a sent OP_HELLO / OP_HELLOANSWER payload;
* :func:`secident_bits` extracts the 3-bit SecIdent support field
  (``BaseClient.cpp``: ``uSupportSecIdent << 16``, value 3 when
  ``CryptoAvailable()``, 0 when crypto is dead);
* :func:`audit_client_secident` combines the client's own sent-HELLO bits with
  the 0x85/86/87 packet counts over the client channel and yields a verdict —
  ``secident-dead`` when the profile claims SecIdent on (or claims nothing) but
  the wire shows it off while real peer traffic was present.
"""

from __future__ import annotations

import re
import struct
from typing import Any

from .packet_trace_diff import canonical_channel

OP_EDONKEYPROT = 0xE3
OP_EMULEPROT = 0xC5
OP_HELLO = 0x01
OP_HELLOANSWER = 0x4C
CT_EMULE_MISCOPTIONS1 = 0xFA

# The SecIdent exchange opcodes (eMule protocol 0xC5).
SECIDENT_OPCODES: dict[int, str] = {
    0x85: "OP_PUBLICKEY",
    0x86: "OP_SIGNATURE",
    0x87: "OP_SECIDENTSTATE",
}

# Minimum client-channel packets before "zero secident packets" counts as
# evidence: with no meaningful peer traffic there was nothing to identify.
DEFAULT_MIN_PEER_PACKETS = 25

_PACKET_DIRECTIONS = ("send", "recv")


def _u16(data: bytes, offset: int) -> int:
    return struct.unpack_from("<H", data, offset)[0]


def _u32(data: bytes, offset: int) -> int:
    return struct.unpack_from("<I", data, offset)[0]


def _read_tag(data: bytes, offset: int) -> tuple[int | None, int | None, int]:
    """Reads one eMule client-hello tag; returns (name_id, int_value, next_offset).

    Handles both the compact form (type | 0x80, one-byte name) and the long form
    (u16 name length + name bytes; ``name_id`` is the byte when the name is one
    byte long). Non-integer tag values are skipped (value ``None``). Raises
    ``ValueError`` on a tag type this parser does not know, so the caller treats
    the whole HELLO as not-assessable instead of misreading it.
    """

    tag_type = data[offset]
    offset += 1
    if tag_type & 0x80:
        tag_type &= 0x7F
        name_id: int | None = data[offset]
        offset += 1
    else:
        name_len = _u16(data, offset)
        offset += 2
        name_id = data[offset] if name_len == 1 else None
        offset += name_len

    value: int | None = None
    if tag_type == 0x09:  # TAGTYPE_UINT8
        value = data[offset]
        offset += 1
    elif tag_type == 0x08:  # TAGTYPE_UINT16
        value = _u16(data, offset)
        offset += 2
    elif tag_type == 0x03:  # TAGTYPE_UINT32
        value = _u32(data, offset)
        offset += 4
    elif tag_type == 0x0B:  # TAGTYPE_UINT64
        value = struct.unpack_from("<Q", data, offset)[0]
        offset += 8
    elif tag_type == 0x02:  # TAGTYPE_STRING
        offset += 2 + _u16(data, offset)
    elif tag_type == 0x01:  # TAGTYPE_HASH16
        offset += 16
    elif tag_type == 0x04:  # TAGTYPE_FLOAT32
        offset += 4
    elif tag_type == 0x05:  # TAGTYPE_BOOL
        offset += 1
    elif tag_type == 0x07:  # TAGTYPE_BLOB (u32 length + data)
        offset += 4 + _u32(data, offset)
    elif 0x11 <= tag_type <= 0x20:  # TAGTYPE_STR1..STR16 (length in the type)
        offset += tag_type - 0x11 + 1
    else:
        raise ValueError(f"unknown hello tag type 0x{tag_type:02X}")
    return name_id, value, offset


def parse_hello_miscoptions1(payload_hex: str, opcode: int) -> int | None:
    """Extracts the ``CT_EMULE_MISCOPTIONS1`` value from a HELLO/HELLOANSWER payload.

    Returns ``None`` when the payload cannot be parsed or carries no
    MISCOPTIONS1 tag — callers must treat that as not-assessable, never as
    bits = 0.
    """

    try:
        data = bytes.fromhex((payload_hex or "").strip())
    except ValueError:
        return None
    try:
        # OP_HELLO leads with the one-byte user-hash size (16); OP_HELLOANSWER
        # starts directly at the user hash.
        offset = 1 if opcode == OP_HELLO else 0
        offset += 16 + 4 + 2  # userhash + clientid + tcp port
        tag_count = _u32(data, offset)
        offset += 4
        if tag_count > 0xFF:
            return None  # implausible; refuse to walk a corrupt payload
        for _ in range(tag_count):
            name_id, value, offset = _read_tag(data, offset)
            if name_id == CT_EMULE_MISCOPTIONS1 and value is not None:
                return int(value)
    except (IndexError, struct.error, ValueError):
        return None
    return None


def secident_bits(miscoptions1: int) -> int:
    """The 3-bit SecIdent support field of MISCOPTIONS1 (``uSupportSecIdent << 16``)."""

    return (int(miscoptions1) >> 16) & 0x7


def audit_client_secident(
    packets: list[dict[str, Any]],
    *,
    declared_enabled: bool | None = None,
    min_peer_packets: int = DEFAULT_MIN_PEER_PACKETS,
) -> dict[str, Any]:
    """Audits one client's recording for SecIdent liveness.

    ``declared_enabled`` is the profile/config claim (``True``/``False``/``None``
    when unrecorded). Verdicts:

    * ``secident-dead`` — the claim is on (or unknown) but the wire shows crypto
      off: the client's own sent HELLOs advertise secident bits = 0, and/or the
      claim is on with zero 0x85/86/87 packets despite ``min_peer_packets`` of
      client-channel traffic;
    * ``disabled-by-config`` — the profile deliberately says off (expected state
      for an off-campaign);
    * ``ok`` — secident evidence present (non-zero hello bits or exchange packets);
    * ``not-assessable`` — no sent HELLO decoded and not enough peer traffic to
      judge absence.
    """

    hello_bits: list[int] = []
    hello_seen = 0
    secident_counts = {"send": 0, "recv": 0}
    client_packets = 0
    for record in packets or []:
        direction = record.get("direction")
        if direction not in _PACKET_DIRECTIONS:
            continue
        if canonical_channel(record.get("flow")) != "client":
            continue
        payload_hex = record.get("payload_hex")
        payload_len = record.get("payload_len")
        if not isinstance(payload_hex, str) or not isinstance(payload_len, int):
            continue
        if len(payload_hex) != payload_len * 2:
            continue
        try:
            marker = int(record.get("protocol_marker") or 0)
            opcode = int(record.get("opcode") or 0)
        except (TypeError, ValueError):
            continue
        client_packets += 1
        if marker == OP_EMULEPROT and opcode in SECIDENT_OPCODES:
            secident_counts[str(direction)] += 1
        if direction == "send" and marker == OP_EDONKEYPROT and opcode in (OP_HELLO, OP_HELLOANSWER):
            hello_seen += 1
            miscoptions1 = parse_hello_miscoptions1(payload_hex, opcode)
            if miscoptions1 is not None:
                hello_bits.append(secident_bits(miscoptions1))

    secident_total = secident_counts["send"] + secident_counts["recv"]
    findings: list[str] = []
    if declared_enabled is not False and hello_bits and all(bits == 0 for bits in hello_bits):
        findings.append("hello-secident-bits-zero")
    if declared_enabled is True and client_packets >= min_peer_packets and secident_total == 0:
        findings.append("no-secident-packets-with-peer-traffic")

    if declared_enabled is False:
        verdict = "disabled-by-config"
    elif findings:
        verdict = "secident-dead"
    elif any(bits > 0 for bits in hello_bits) or secident_total > 0:
        verdict = "ok"
    else:
        verdict = "not-assessable"
    return {
        "verdict": verdict,
        "findings": findings,
        "declaredEnabled": declared_enabled,
        "helloSecIdentBits": sorted(set(hello_bits)),
        "helloSendCount": hello_seen,
        "helloDecodedCount": len(hello_bits),
        "secIdentPackets": {**secident_counts, "total": secident_total},
        "clientChannelPackets": client_packets,
        "minPeerPackets": min_peer_packets,
    }


def verified_native_transfer(
    events, *, peer_hash: bytes, peer_port: int, file_hash: str, upload: bool, expected_ip: str,
    callback: bool = False,
) -> dict[str, Any]:
    """Match one native exchange and its file grant, retaining no raw identity packets."""
    if callback and upload:
        raise ValueError("The callback reader must be downloading")
    request_direction, reply_direction = ("recv", "send") if upload else ("send", "recv")
    # A returning source opens the socket from an ephemeral port. The listener
    # hands that same socket to the probe and download after the HELLO exchange.
    inbound = upload or callback
    hello_direction, answer_direction = ("recv", "send") if inbound else ("send", "recv")
    flows = {"listener"} if upload else {"native_download", "source_probe"}
    if callback:
        flows.add("listener")
    session, endpoint = [], None
    for event in events:
        if event.get("family") != "ed2k_tcp" or event.get("event") not in {"packet", "state"}:
            continue
        body = event["body"]
        if body.get("flow") not in flows:
            continue
        address = event["keys"].get("peer", "")
        if address.rpartition(":")[0] != expected_ip or (not inbound and address != f"{expected_ip}:{peer_port}"):
            continue
        direction, operation = body.get("direction"), body.get("opcodeName")
        if event["event"] == "packet":
            if direction not in _PACKET_DIRECTIONS:
                continue
            if body.get("outcome") != ("send_succeeded" if direction == "send" else "accepted"):
                continue
        if operation == "OP_HELLO" and direction == hello_direction:
            if endpoint is not None:
                raise ValueError("Ambiguous second HELLO during the identity exchange")
            endpoint = address
        if endpoint is None or address != endpoint:
            continue
        if operation == "OP_REQUESTPARTS" and direction == request_direction:
            if event["keys"].get("fileHash", "").lower() != file_hash.lower():
                raise ValueError("Native peer requested a different file after the grant")
            session.append(event)
            break
        if operation in {"OP_HELLO", "OP_HELLOANSWER", "OP_SECIDENTSTATE", "OP_PUBLICKEY", "OP_SIGNATURE",
                         "OP_STARTUPLOADREQ", "OP_ACCEPTUPLOADREQ"} or (
            event["event"] == "state" and body.get("phase", "").startswith("secure_ident_signature_")
        ):
            session.append(event)
            if len(session) > 24:
                raise ValueError("Too many identity events before the first grant")

    def packets(name: str, direction: str):
        return [e for e in session if e["body"].get("opcodeName") == name and e["body"]["direction"] == direction]

    def one(name: str, direction: str):
        matches = packets(name, direction)
        if len(matches) != 1:
            raise ValueError(f"Expected exactly one {direction} {name}, got {len(matches)}")
        return matches[0]

    hello = one("OP_HELLO", hello_direction)
    answer = one("OP_HELLOANSWER", answer_direction)
    if callback and any(row["body"]["flow"] != "listener" for row in (hello, answer)):
        raise ValueError("Expected the callback greeting on the accepted connection")
    obfuscated = hello["body"].get("obfuscated")
    if not isinstance(obfuscated, bool) or answer["body"].get("obfuscated") is not obfuscated:
        raise ValueError("Missing or inconsistent peer transport on HELLO and reply")
    native = hello if inbound else answer
    remote = bytes.fromhex(native["body"]["payloadHex"])
    if inbound:
        if remote[:1] != b"\x10":
            raise ValueError("Invalid native HELLO identity length")
        remote = remote[1:]
    if remote[:16] != peer_hash or int.from_bytes(remote[20:22], "little") != peer_port:
        raise ValueError("Native HELLO identity or TCP port changed")
    capabilities = parse_hello_miscoptions1(native["body"]["payloadHex"], native["body"]["opcode"])
    if capabilities is None or not secident_bits(capabilities):
        raise ValueError("Expected a native peer advertising SecureIdent")
    challenge = one("OP_SECIDENTSTATE", "send")
    challenge_payload = bytes.fromhex(challenge["body"]["payloadHex"])
    if len(challenge_payload) != 5 or challenge_payload[1:] == bytes(4):
        raise ValueError("Invalid verification request")
    mode = challenge_payload[:1].hex()
    keys = packets("OP_PUBLICKEY", "recv")
    incoming = one("OP_SIGNATURE", "recv")
    if mode == "02":
        if len(keys) != 1 or not challenge["seq"] < keys[0]["seq"] < incoming["seq"]:
            raise ValueError("Expected one native public key before first verification")
    elif mode != "01" or keys:
        raise ValueError("Unexpected signature-only exchange")
    verdicts = [e for e in session if e["event"] == "state"]
    if len(verdicts) != 1 or verdicts[0]["body"]["phase"] != "secure_ident_signature_verified":
        raise ValueError("Expected exactly one verified identity verdict before file traffic")
    verdict = verdicts[0]
    start = one("OP_STARTUPLOADREQ", request_direction)
    grant = one("OP_ACCEPTUPLOADREQ", reply_direction)
    parts = one("OP_REQUESTPARTS", request_direction)
    if not (
        hello["seq"] < answer["seq"] < challenge["seq"] < incoming["seq"] < verdict["seq"] < parts["seq"]
        and start["seq"] < grant["seq"] < parts["seq"]
        and start["keys"].get("fileHash", "").lower() == file_hash.lower()
    ):
        raise ValueError("Unrelated or out-of-order native identity and grant")
    matched = re.fullmatch(
        r"signature_len=\d+ challenge_ip_kind=(none|\d+) verified=true", verdict["body"].get("note", ""),
    )
    if not matched:
        raise ValueError("Missing signed address kind in native verdict")
    kind = matched[1]
    return {
        "role": "upload" if upload else "download", "peerSupport": secident_bits(capabilities),
        "tcpObfuscated": obfuscated, "helloAnswer": answer["seq"],
        "hello": hello["seq"], "request": challenge["seq"], "publicKeyReceived": bool(keys),
        "requestMode": "key-and-signature" if mode == "02" else "signature-only",
        "variant": "v1" if kind == "none" else "v2", "addressKind": kind,
        "verified": verdict["seq"], "grant": grant["seq"], "partRequest": parts["seq"],
        "verifiedBeforeGrant": verdict["seq"] < grant["seq"], "fileHash": file_hash.lower(),
    }


def verified_upload_score(
    detail: dict[str, Any], *, file_hash: str, peer_hash: bytes, peer_port: int, expected_ip: str,
) -> dict[str, Any]:
    """Join the live listener verdict to an active upload by peer identity, address and file."""
    if (
        detail.get("address") != expected_ip or detail.get("port") != peer_port
        or detail.get("userHash") != peer_hash.hex() or detail.get("requestedFileHash", "").lower() != file_hash.lower()
        or detail.get("uploadState") != "uploading" or detail.get("connected") is not True
        or detail.get("sessionUploadedBytes", 0) <= 0
    ):
        raise ValueError("Missing or unrelated native upload snapshot")
    score = detail.get("scoreBreakdown")
    if not score or not 1 <= score.get("creditRatio", 0) <= 10:
        raise ValueError("Missing or penalized verified credit")
    return {k: detail[k] for k in (
        "uploadState", "queueRank", "sessionUploadedBytes", "lowId", "scoreBreakdown", "requestedFileHash",
    )}


def verify_identity_result(witness: dict, checks: dict) -> str:
    """Verify that first and returning authentication belong to the two delivered files."""
    outbound, inbound = witness["download"], witness["upload"]
    if (
        outbound.get("role") != "download" or inbound.get("role") != "upload"
        or outbound.get("requestMode") != "key-and-signature" or inbound.get("requestMode") != "signature-only"
        or outbound.get("publicKeyReceived") is not True or inbound.get("publicKeyReceived") is not False
        or inbound["hello"] <= outbound["partRequest"] or inbound["fileHash"] == outbound["fileHash"]
        or outbound.get("variant") not in {"v1", "v2"} or inbound.get("variant") != outbound["variant"]
    ):
        raise ValueError("Expected two distinct grants, one first contact and one returning identity")
    first = checks["client1_transfer_completed_file"]
    active, delivery = witness["active"], witness["delivery"]
    if (
        first.get("state") != "completed" or first.get("payloadVerified") is not True
        or first.get("hash", "").lower() != outbound["fileHash"] or first.get("sizeBytes") != 2 * 1024 * 1024
        or first.get("delivery", {}).get("state") != "delivered"
        or active.get("requestedFileHash", "").lower() != inbound["fileHash"]
        or active.get("uploadState") != "uploading" or not 0 < active.get("sessionUploadedBytes", 0) <= 10 * 1024 * 1024
        or not 1 < active.get("scoreBreakdown", {}).get("creditRatio", 0) <= 10
        or delivery.get("size") != 10 * 1024 * 1024 or delivery.get("sha256") != witness.get("expectedUploadSha256")
        or not re.fullmatch(r"[0-9a-f]{64}", delivery.get("sha256", ""))
    ):
        raise ValueError("Expected matching delivered files and verified active credit")
    assigned = checks["client_id_classes"]["clients"]
    if (
        witness.get("rustHighId") is not assigned["client1"]["high_id"]
        or witness.get("nativeHighId") is not assigned["client2"]["high_id"]
    ):
        raise ValueError("Unexpected server assignment")
    return outbound["variant"]
