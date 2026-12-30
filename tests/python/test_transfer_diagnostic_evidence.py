from __future__ import annotations

import pytest

from emule_test_harness import ed2k_wire as wire
from emule_test_harness import transfer_diagnostic_evidence as evidence

FILE_HASH = "00112233445566778899aabbccddeeff"
FILE_NAME = "fixture.bin"
FILE_SIZE = 9_728_001
AICH_ROOT = bytes.fromhex("44" * 20)
SOURCE_USER_HASH = "77" * 16


def record(
    client: str,
    seq: int,
    family: str,
    event: str,
    *,
    keys: dict[str, object] | None = None,
    body: dict[str, object] | None = None,
) -> dict[str, object]:
    return {
        "schema": "diag_event_v2",
        "client": client,
        "seq": seq,
        "streamSeq": seq,
        "family": family,
        "event": event,
        "keys": keys or {},
        "body": body or {},
    }


def packet_body(
    *,
    direction: str,
    outcome: str,
    opcode: int,
    opcode_name: str,
    payload: bytes,
) -> dict[str, object]:
    frame = bytes([0xC5]) + (len(payload) + 1).to_bytes(4, "little") + bytes([opcode]) + payload
    body: dict[str, object] = {
        "direction": direction,
        "outcome": outcome,
        "opcodeName": opcode_name,
        "protocolMarker": 0xC5,
        "opcode": opcode,
        "clearFrameHex": frame.hex(),
        "payloadHex": payload.hex(),
        "payloadHexTruncated": False,
        "payloadLen": len(payload),
        "transportMode": "plaintext",
        "obfuscated": False,
    }
    if direction == "send":
        body["attemptedLen"] = len(frame)
        body["writtenLen"] = len(frame)
    return body


CLOCK_PEER = "198.51.100.17:4662"
CLOCK_FILES = (FILE_HASH, "83" * 16)  # A hash full of opcode bytes is not a request.


def stock_clock_trace(*, bundled=True, second_tail=b"", second_standalone=False):
    """Two 256 KiB one-part starts, with the same stock HELLOANSWER on both."""
    events = []
    hello = wire.peer_hello_payload(b"R" * 16, 1 << 24, 4663)
    answer = wire.peer_hello_payload(
        bytes.fromhex(SOURCE_USER_HASH), 1 << 24, 4662, ((wire.CT_EMULE_MISCOPTIONS2, 1 << 10),),
    )[1:]
    for index, file_hash in enumerate(CLOCK_FILES):
        digest = bytes.fromhex(file_hash)
        identifier = b"\x03" + digest + (256 * 1024).to_bytes(8, "little")
        tail = second_tail if index else b"\x83\x04\x00\x00" if bundled else b""
        startup = identifier + b"\x58\x01\x00\x00\x00\x00" + tail
        frames = [
            ("send", 0xE3, 0x01, hello), ("recv", 0xE3, 0x4C, answer), ("send", 0xC5, 0xA9, startup),
        ]
        if (not index and not bundled) or (index and second_standalone):
            frames.append(("send", 0xC5, 0x83, b"\x04\x00\x00" + digest))
        frames.extend([
            ("send", 0xE3, 0x47, digest + bytes(12) + (100).to_bytes(4, "little") + bytes(8)),
            ("recv", 0xE3, 0x46, digest + bytes(4) + (100).to_bytes(4, "little") + bytes(100)),
        ])
        for direction, marker, opcode, payload in frames:
            body = packet_body(
                direction=direction, outcome="send_succeeded" if direction == "send" else "accepted",
                opcode=opcode, opcode_name="fixture", payload=payload,
            )
            clear = f"{marker:02x}" + body["clearFrameHex"][2:]
            body.update(
                protocolMarker=marker, rawHex=clear, clearFrameHex=clear, rawLen=len(clear) // 2,
                flow="source_probe" if not bundled and opcode in {1, 0x4C, 0xA9} else "native_download",
            )
            row = record("rust", len(events) + 1, "ed2k_tcp", "packet", body=body,
                         keys={"peer": CLOCK_PEER, "peerHash": SOURCE_USER_HASH})
            row.update(processId=101, runId="isolated", ts=f"2026-01-01T00:0{index * 3}:00Z")
            events.append(row)
        events.append(record("rust", len(events) + 1, "ed2k_tcp", "packet", keys={"peer": CLOCK_PEER},
                             body={"direction": "recv", "outcome": "recv_cancelled", "rawLen": 0}))
    return events


def late_trace():
    records = stock_clock_trace()
    trace = records[:2]

    def add(direction, opcode, payload, time):
        outcome = "send_succeeded" if direction == "send" else "accepted"
        body = packet_body(direction=direction, outcome=outcome, opcode=opcode, opcode_name="test", payload=payload)
        clear = wire.encode_frame(opcode, payload).hex()
        body.update(protocolMarker=0xE3, rawHex=clear, clearFrameHex=clear, rawLen=len(clear) // 2)
        if opcode == 0x56:
            del body["payloadLen"], body["payloadHex"], body["payloadHexTruncated"]
        trace.append({**records[0], "body": body, "ts": time})

    for offset, file_hash in zip((0, 6), CLOCK_FILES):
        time = records[offset]["ts"]
        if offset:
            add("send", 0x56, b"", time)
        add("send", 0x54, bytes.fromhex(file_hash), time)
        add("recv", 0x55, b"", time)
        trace.extend(records[offset + 3:offset + 5])
    return [{**r, "seq": n} for n, r in enumerate(trace, 1)]


def test_native_late_file_requires_one_hello_and_two_complete_grants():
    trace = late_trace()
    options = {"peer": CLOCK_PEER, "peer_hash": SOURCE_USER_HASH, "file_hashes": CLOCK_FILES}
    result = evidence.require_native_late_file(tuple(trace), **options)
    assert (result["hello"], result["answer"], result["cancel"]) == (1, 2, 7)
    assert [leg["payload"] for leg in result["legs"]] == [6, 11]
    for missing in range(len(trace)):
        with pytest.raises(ValueError):
            evidence.require_native_late_file(tuple(trace[:missing] + trace[missing + 1:]), **options)
    for extra in (trace[0], trace[1], trace[3], trace[6], trace[5],
                  {"family": "ed2k_tcp", "event": "packet", "keys": {"peer": CLOCK_PEER},
                   "body": {"rawLen": 0, "direction": "recv", "outcome": "recv_closed"}}):
        with pytest.raises(ValueError):
            evidence.require_native_late_file(tuple(trace[:7] + [extra] + trace[7:]), **options)
    for position in (7, 9, 10):
        broken = trace.copy()
        broken[position] = trace[position - 5]
        with pytest.raises(wire.Ed2kWireError if position == 9 else ValueError):
            evidence.require_native_late_file(tuple(broken), **options)


def check_clock(trace):
    return evidence.require_native_sx2_clock(
        tuple(trace), peer=CLOCK_PEER, peer_hash=SOURCE_USER_HASH, file_hashes=CLOCK_FILES,
    )


@pytest.mark.parametrize("bundled", [True, False])
def test_native_sx2_clock_accepts_both_request_forms(bundled):
    result = check_clock(stock_clock_trace(bundled=bundled))
    assert result["elapsedSeconds"] == 180
    first, second = result["legs"]
    assert first["requests"][0]["form"] == ("embedded" if bundled else "standalone")
    assert second["requests"] == []


@pytest.mark.parametrize("tail", [b"\x83\x04\x00\x00", b"\x81", b"\x83\x04", b"\xff"])
def test_native_sx2_clock_rejects_second_or_ambiguous_request(tail):
    with pytest.raises(ValueError):
        check_clock(stock_clock_trace(second_tail=tail))


def test_native_sx2_clock_rejects_standalone_repeat():
    with pytest.raises(ValueError):
        check_clock(stock_clock_trace(second_standalone=True))


@pytest.mark.parametrize("problem", [
    "missing-first", "wrong-file", "changed-identity", "missing-sx2-capability", "truncated", "failed-write",
    "other-peer", "too-soon", "too-late", "no-delivery", "rotated", "partial-read", "wrong-hash",
])
def test_native_sx2_clock_rejects_missing_or_unrelated_evidence(problem):
    trace = stock_clock_trace()
    second = trace[8]
    if problem == "missing-first":
        trace = stock_clock_trace(bundled=False)
        del trace[3]
    elif problem == "wrong-file":
        second["body"] = trace[2]["body"]
    elif problem in {"changed-identity", "missing-sx2-capability"}:
        digest = b"X" * 16 if problem == "changed-identity" else bytes.fromhex(SOURCE_USER_HASH)
        flags = 0 if problem == "missing-sx2-capability" else 1 << 10
        answer = wire.peer_hello_payload(digest, 1 << 24, 4662, ((wire.CT_EMULE_MISCOPTIONS2, flags),))[1:]
        trace[7]["body"].update(payloadHex=answer.hex(), clearFrameHex=wire.encode_frame(0x4C, answer).hex())
    elif problem == "truncated":
        second["body"]["payloadHexTruncated"] = True
    elif problem == "failed-write":
        second["body"]["writtenLen"] -= 1
    elif problem == "other-peer":
        second["keys"]["peer"] = "198.51.100.17:4664"
    elif problem in {"too-soon", "too-late"}:
        second["ts"] = "2026-01-01T00:02:00Z" if problem == "too-soon" else "2026-01-01T00:40:00Z"
    elif problem == "no-delivery":
        del trace[-2]
    elif problem == "partial-read":
        trace[-1]["body"]["rawLen"] = 1
    elif problem == "wrong-hash":
        second["keys"]["peerHash"] = "55" * 16
    else:
        trace = trace[1:]
    with pytest.raises(ValueError):
        check_clock(trace)


def modern_startup_records() -> tuple[list[dict[str, object]], list[dict[str, object]]]:
    file_identifier = (
        b"\x07"
        + bytes.fromhex(FILE_HASH)
        + FILE_SIZE.to_bytes(8, "little")
        + AICH_ROOT
    )
    multipacket_request = file_identifier + b"\x58\x02\x00\x00\x00\x00\x4f"
    encoded_name = FILE_NAME.encode("utf-8")
    multipacket_answer = (
        file_identifier
        + b"\x59"
        + len(encoded_name).to_bytes(2, "little")
        + encoded_name
        + b"\x50\x02\x00\x03"
    )
    hashset_request = file_identifier + b"\x03"
    hashset_answer = (
        file_identifier
        + b"\x03"
        + bytes.fromhex(FILE_HASH)
        + b"\x02\x00"
        + bytes.fromhex("11" * 16 + "22" * 16)
        + AICH_ROOT
        + b"\x02\x00"
        + bytes.fromhex("55" * 20 + "66" * 20)
    )
    pairs = (
        (0xA9, "OP_MULTIPACKET_EXT2", multipacket_request, "rust"),
        (0xB0, "OP_MULTIPACKETANSWER_EXT2", multipacket_answer, "mfc"),
        (0xB1, "OP_HASHSETREQUEST2", hashset_request, "rust"),
        (0xB2, "OP_HASHSETANSWER2", hashset_answer, "mfc"),
    )
    rust: list[dict[str, object]] = []
    mfc: list[dict[str, object]] = []
    for seq, (opcode, opcode_name, payload, sender) in enumerate(pairs, start=2):
        receiver = "mfc" if sender == "rust" else "rust"
        keys = {"fileHash": FILE_HASH, "protocolMarker": 0xC5, "opcode": opcode}
        send = record(
            sender,
            seq,
            "ed2k_tcp",
            "packet",
            keys=keys,
            body=packet_body(
                direction="send",
                outcome="send_succeeded",
                opcode=opcode,
                opcode_name=opcode_name,
                payload=payload,
            ),
        )
        receive = record(
            receiver,
            seq,
            "ed2k_tcp",
            "packet",
            keys=keys,
            body=packet_body(
                direction="recv",
                outcome="accepted",
                opcode=opcode,
                opcode_name=opcode_name,
                payload=payload,
            ),
        )
        (rust if sender == "rust" else mfc).append(send)
        (rust if receiver == "rust" else mfc).append(receive)
    return rust, mfc


def complete_manifest() -> dict[str, object]:
    return {
        "file_hash": FILE_HASH,
        "canonical_name": FILE_NAME,
        "file_size": FILE_SIZE,
        "completed": True,
        "md4_hashset_acquired": True,
        "md4_hashset": ["11" * 16, "22" * 16],
        "aich_hashset_acquired": True,
        "aich_root": AICH_ROOT.hex(),
        "aich_hashset": ["55" * 20, "66" * 20],
        "sources": [
            {
                "ip": "127.0.0.1",
                "tcp_port": 4662,
                "user_hash": SOURCE_USER_HASH,
            }
        ],
    }


def packet_named(records: list[dict[str, object]], opcode_name: str) -> dict[str, object]:
    return next(record for record in records if record["body"].get("opcodeName") == opcode_name)


def replace_packet_payload(record: dict[str, object], payload: bytes) -> None:
    body = record["body"]
    opcode = int(body["opcode"])
    frame = bytes([0xC5]) + (len(payload) + 1).to_bytes(4, "little") + bytes([opcode]) + payload
    body["payloadHex"] = payload.hex()
    body["payloadLen"] = len(payload)
    body["clearFrameHex"] = frame.hex()
    if body["direction"] == "send":
        body["attemptedLen"] = len(frame)
        body["writtenLen"] = len(frame)


def use_hash_only_request_identifiers(
    rust: list[dict[str, object]],
    mfc: list[dict[str, object]],
) -> None:
    full_identifier_len = 1 + 16 + 8 + 20
    hash_only_identifier = b"\x01" + bytes.fromhex(FILE_HASH)
    for opcode_name in ("OP_MULTIPACKET_EXT2", "OP_HASHSETREQUEST2"):
        for records in (rust, mfc):
            record = packet_named(records, opcode_name)
            payload = bytes.fromhex(str(record["body"]["payloadHex"]))
            replace_packet_payload(record, hash_only_identifier + payload[full_identifier_len:])


def complete_records() -> tuple[list[dict[str, object]], list[dict[str, object]]]:
    request_frame = {
        "direction": "send",
        "outcome": "send_succeeded",
        "opcodeName": "OP_REQUESTPARTS",
        "protocolMarker": 227,
        "opcode": 71,
        "clearFrameHex": "e31100000047aabb",
        "attemptedLen": 8,
        "writtenLen": 8,
        "transportMode": "plaintext",
        "obfuscated": False,
    }
    payload_frame = {
        "direction": "recv",
        "outcome": "accepted",
        "opcodeName": "OP_SENDINGPART",
        "protocolMarker": 227,
        "opcode": 70,
        "clearFrameHex": "e31100000046ccdd",
        "transportMode": "plaintext",
        "obfuscated": False,
    }
    startup_rust, startup_mfc = modern_startup_records()
    rust = [
        *startup_rust,
        record("rust", 1, "sched", "source_engaged", keys={"fileHash": FILE_HASH}, body={"outcome": "engaged"}),
        record(
            "rust",
            11,
            "ed2k_tcp",
            "packet",
            keys={"fileHash": FILE_HASH, "protocolMarker": 227, "opcode": 71},
            body=request_frame,
        ),
        record(
            "rust",
            12,
            "ed2k_tcp",
            "packet",
            keys={"fileHash": FILE_HASH, "protocolMarker": 227, "opcode": 70},
            body=payload_frame,
        ),
        record(
            "rust",
            13,
            "sched",
            "download_payload_accepted",
            keys={"fileHash": FILE_HASH},
            body={"bytes": 2048},
        ),
        record(
            "rust",
            14,
            "sched",
            "download_task_settled",
            keys={"fileHash": FILE_HASH},
            body={"state": "completed", "willReask": False},
        ),
    ]
    mfc = [
        *startup_mfc,
        record(
            "mfc",
            20,
            "sched",
            "shared_publish_offer_batch",
            body={"fileHashes": [FILE_HASH]},
        ),
        record(
            "mfc",
            21,
            "ed2k_tcp",
            "packet",
            keys={"fileHash": FILE_HASH, "protocolMarker": 227, "opcode": 71},
            body={**request_frame, "direction": "recv", "outcome": "accepted"},
        ),
        record(
            "mfc",
            22,
            "ed2k_tcp",
            "packet",
            keys={"fileHash": FILE_HASH, "protocolMarker": 227, "opcode": 70},
            body={**payload_frame, "direction": "send", "outcome": "send_succeeded"},
        ),
        record(
            "mfc",
            23,
            "sched",
            "upload_slot_opened",
            keys={"fileHash": FILE_HASH},
            body={"outcome": "opened"},
        ),
        record(
            "mfc",
            24,
            "sched",
            "upload_request_outcome",
            keys={"fileHash": FILE_HASH},
            body={"outcomeClass": "served", "servedBytes": 0},
        ),
        record(
            "mfc",
            25,
            "sched",
            "upload_payload_accounting",
            keys={"fileHash": FILE_HASH},
            body={"sentFileBytes": 4096},
        ),
    ]
    return rust, mfc


@pytest.mark.parametrize("initial_aich_known", [True, False])
def test_build_transfer_diagnostic_evidence_requires_complete_causal_chain(
    initial_aich_known: bool,
) -> None:
    rust, mfc = complete_records()
    if not initial_aich_known:
        for records in (rust, mfc):
            request = packet_named(records, "OP_MULTIPACKET_EXT2")
            payload = bytes.fromhex(str(request["body"]["payloadHex"]))
            replace_packet_payload(request, b"\x03" + payload[1:25] + payload[45:])

    report = evidence.build_transfer_diagnostic_evidence(
        file_hash=FILE_HASH.upper(),
        expected_file_name=FILE_NAME,
        expected_file_size=FILE_SIZE,
        expected_transport_mode="plaintext",
        expected_payload_encoding="uncompressed",
        rust_manifest=complete_manifest(),
        rust_records=rust,
        mfc_records=mfc,
    )

    assert report["ok"] is True
    assert report["fileHash"] == FILE_HASH
    assert report["startupChecks"]["multipacketRequestSemantics"]["aichRoot"] == (
        AICH_ROOT.hex() if initial_aich_known else None
    )
    assert report["failures"] == []
    assert report["expectedTransportMode"] == "plaintext"
    assert report["expectedPayloadEncoding"] == "uncompressed"
    assert report["wireChecks"]["requestTransport"]["ok"] is True
    assert report["wireChecks"]["payloadTransport"]["ok"] is True
    assert report["coverageClaims"] == {
        "eligibleCoverageIds": [
            "peer.startup.aich",
            "peer.startup.multipacket-ext2",
            "queue.admission",
            "transfer.block.uncompressed",
        ],
        "evidenceLayers": [
            "codec-transcript",
            "deterministic-state-machine",
            "local-cross-client",
        ],
    }
    assert report["clients"]["mfc"]["checks"]["uploadPayloadSent"]["sentFileBytes"] == 4096
    evidence.require_transfer_diagnostic_evidence(report)


@pytest.mark.parametrize(
    ("event_keys", "expected"),
    [
        ({"jobId": "7", "generation": 1}, True),
        ({"jobId": "8", "generation": 1}, False),
        ({"jobId": "7", "fileHash": "22" * 16}, False),
    ],
)
def test_payload_may_use_the_exact_admitted_job_id(event_keys, expected) -> None:
    rust, mfc = complete_records()
    for event in rust:
        if event["event"] == "download_payload_accepted":
            event["keys"] = event_keys

    report = evidence.build_transfer_diagnostic_evidence(
        file_hash=FILE_HASH,
        expected_file_name=FILE_NAME,
        expected_file_size=FILE_SIZE,
        expected_transport_mode="plaintext",
        expected_payload_encoding="uncompressed",
        rust_manifest={**complete_manifest(), "job_id": "7"},
        rust_records=rust,
        mfc_records=mfc,
    )

    assert report["clients"]["rust"]["checks"]["payloadAccepted"]["ok"] is expected
    assert report["ordering"]["rust"]["ok"] is expected


def test_retired_completed_job_uses_explicit_verified_content_hashsets() -> None:
    rust, mfc = complete_records()
    manifest = complete_manifest()
    manifest.update({
        "job_id": "17", "known_file_id": 3, "piece_size": evidence.ED2K_PART_SIZE,
        "internal_storage_retired": True, "terminal_completed_at_s": 101,
        "completion_history": {
            "size_bytes": FILE_SIZE, "aich_root": AICH_ROOT.hex(),
            "first_completed_at_s": 100, "last_completed_at_s": 101,
        },
        "md4_hashset": [], "aich_hashset": [],
    })
    verified = {
        "known_file_id": 3, "display_name": "independent-copy-name.bin",
        "part_size_bytes": evidence.ED2K_PART_SIZE, "part_count": 2,
        "aich_root": AICH_ROOT.hex(),
        "md4_hashset": ["11" * 16, "22" * 16],
        "aich_hashset": ["55" * 20, "66" * 20],
    }
    report = evidence.build_transfer_diagnostic_evidence(
        file_hash=FILE_HASH, expected_file_name=FILE_NAME, expected_file_size=FILE_SIZE,
        expected_transport_mode="plaintext", expected_payload_encoding="uncompressed",
        rust_manifest=manifest, rust_verified_content=verified,
        rust_records=rust, mfc_records=mfc,
    )
    persisted = report["startupChecks"]["persistedManifest"]
    assert report["ok"] is True
    assert persisted["hashsetEvidence"] == "verified_local_content"
    assert persisted["checks"]["canonicalIdentity"] is True
    evidence.require_transfer_diagnostic_evidence(report)


def test_nonretired_job_does_not_substitute_verified_content_for_missing_rows() -> None:
    rust, mfc = complete_records()
    manifest = complete_manifest()
    manifest["md4_hashset"] = []
    verified = {"md4_hashset": ["11" * 16, "22" * 16], "aich_hashset": ["55" * 20, "66" * 20]}
    report = evidence.build_transfer_diagnostic_evidence(
        file_hash=FILE_HASH, expected_file_name=FILE_NAME, expected_file_size=FILE_SIZE,
        expected_transport_mode="plaintext", expected_payload_encoding="uncompressed",
        rust_manifest=manifest, rust_verified_content=verified,
        rust_records=rust, mfc_records=mfc,
    )
    persisted = report["startupChecks"]["persistedManifest"]
    assert report["ok"] is False
    assert persisted["hashsetEvidence"] == "job_rows"
    assert persisted["checks"]["md4Hashset"] is False


@pytest.mark.parametrize("mismatch", ["known-file", "size", "hash"])
def test_retired_job_rejects_mismatched_verified_content_identity(mismatch: str) -> None:
    rust, mfc = complete_records()
    manifest = complete_manifest()
    manifest.update({
        "job_id": "17", "known_file_id": 3, "piece_size": evidence.ED2K_PART_SIZE,
        "internal_storage_retired": True, "terminal_completed_at_s": 101,
        "completion_history": {
            "size_bytes": FILE_SIZE + (1 if mismatch == "size" else 0),
            "aich_root": AICH_ROOT.hex(),
            "first_completed_at_s": 100, "last_completed_at_s": 101,
        },
        "md4_hashset": [], "aich_hashset": [],
    })
    verified = {
        "known_file_id": 4 if mismatch == "known-file" else 3,
        "display_name": FILE_NAME,
        "part_size_bytes": evidence.ED2K_PART_SIZE, "part_count": 2,
        "aich_root": AICH_ROOT.hex(),
        "md4_hashset": ["11" * 16, "22" * 16],
        "aich_hashset": ["55" * 20, "66" * 20],
    }
    if mismatch == "hash":
        manifest["file_hash"] = "33" * 16
    report = evidence.build_transfer_diagnostic_evidence(
        file_hash=FILE_HASH, expected_file_name=FILE_NAME, expected_file_size=FILE_SIZE,
        expected_transport_mode="plaintext", expected_payload_encoding="uncompressed",
        rust_manifest=manifest, rust_verified_content=verified,
        rust_records=rust, mfc_records=mfc,
    )
    persisted = report["startupChecks"]["persistedManifest"]
    assert report["ok"] is False
    assert persisted["hashsetEvidence"] == "verified_local_content"
    assert persisted["checks"]["canonicalIdentity"] is (mismatch == "hash")
    assert persisted["checks"]["fileHash"] is (mismatch != "hash")


def test_build_transfer_diagnostic_evidence_claims_hash_only_metadata_recovery() -> None:
    rust, mfc = complete_records()
    use_hash_only_request_identifiers(rust, mfc)

    report = evidence.build_transfer_diagnostic_evidence(
        file_hash=FILE_HASH,
        expected_file_name=FILE_NAME,
        expected_file_size=FILE_SIZE,
        expected_transport_mode="plaintext",
        expected_payload_encoding="uncompressed",
        rust_manifest=complete_manifest(),
        rust_records=rust,
        mfc_records=mfc,
        metadata_recovery_required=True,
        expected_source_host="127.0.0.1",
        expected_source_port=4662,
        expected_source_user_hash=SOURCE_USER_HASH,
    )

    assert report["ok"] is True
    assert report["metadataRecovery"]["sourceMatch"] is True
    assert report["coverageClaims"]["eligibleCoverageIds"] == [
        "peer.startup.aich",
        "peer.startup.metadata-recovery",
        "peer.startup.multipacket-ext2",
        "queue.admission",
        "transfer.block.uncompressed",
    ]


def test_build_transfer_diagnostic_evidence_rejects_metadata_recovery_source_drift() -> None:
    rust, mfc = complete_records()
    use_hash_only_request_identifiers(rust, mfc)

    report = evidence.build_transfer_diagnostic_evidence(
        file_hash=FILE_HASH,
        expected_file_name=FILE_NAME,
        expected_file_size=FILE_SIZE,
        expected_transport_mode="plaintext",
        expected_payload_encoding="uncompressed",
        rust_manifest=complete_manifest(),
        rust_records=rust,
        mfc_records=mfc,
        metadata_recovery_required=True,
        expected_source_host="127.0.0.1",
        expected_source_port=4662,
        expected_source_user_hash="88" * 16,
    )

    assert report["ok"] is False
    assert report["metadataRecovery"]["sourceMatch"] is False
    assert report["coverageClaims"]["eligibleCoverageIds"] == []


def test_build_transfer_diagnostic_evidence_rejects_hashless_completion() -> None:
    rust, mfc = complete_records()
    rust[-1]["keys"] = {}

    report = evidence.build_transfer_diagnostic_evidence(
        file_hash=FILE_HASH,
        expected_file_name=FILE_NAME,
        expected_file_size=FILE_SIZE,
        expected_transport_mode="plaintext",
        expected_payload_encoding="uncompressed",
        rust_manifest=complete_manifest(),
        rust_records=rust,
        mfc_records=mfc,
    )

    assert report["ok"] is False
    assert report["coverageClaims"]["eligibleCoverageIds"] == []
    assert "Rust settled the exact download task as completed" in report["failures"]
    with pytest.raises(RuntimeError, match="diagnostics are incomplete"):
        evidence.require_transfer_diagnostic_evidence(report)


def test_build_transfer_diagnostic_evidence_rejects_zero_payload() -> None:
    rust, mfc = complete_records()
    mfc[-1]["body"] = {"sentFileBytes": 0}

    report = evidence.build_transfer_diagnostic_evidence(
        file_hash=FILE_HASH,
        expected_file_name=FILE_NAME,
        expected_file_size=FILE_SIZE,
        expected_transport_mode="plaintext",
        expected_payload_encoding="uncompressed",
        rust_manifest=complete_manifest(),
        rust_records=rust,
        mfc_records=mfc,
    )

    assert report["ok"] is False
    assert "MFC sent payload for the exact file" in report["failures"]


def test_build_transfer_diagnostic_evidence_claims_only_observed_compression_variant() -> None:
    rust, mfc = complete_records()
    for packet in (
        packet_named(rust, "OP_SENDINGPART"),
        packet_named(mfc, "OP_SENDINGPART"),
    ):
        packet["keys"]["opcode"] = 64
        packet["body"]["opcode"] = 64
        packet["body"]["opcodeName"] = "OP_COMPRESSEDPART"
        packet["body"]["clearFrameHex"] = "e31100000040ccdd"

    report = evidence.build_transfer_diagnostic_evidence(
        file_hash=FILE_HASH,
        expected_file_name=FILE_NAME,
        expected_file_size=FILE_SIZE,
        expected_transport_mode="plaintext",
        expected_payload_encoding="compressed",
        rust_manifest=complete_manifest(),
        rust_records=rust,
        mfc_records=mfc,
    )

    assert report["ok"] is True
    assert report["coverageClaims"]["eligibleCoverageIds"] == [
        "peer.startup.aich",
        "peer.startup.multipacket-ext2",
        "queue.admission",
        "transfer.block.compressed",
    ]
    assert "transfer.block.invalid-zlib" not in report["coverageClaims"]["eligibleCoverageIds"]
    assert "queue.rank-transition" not in report["coverageClaims"]["eligibleCoverageIds"]
    assert report["wireChecks"]["payloadEncoding"]["ok"] is True


def test_build_transfer_diagnostic_evidence_rejects_unmatched_wire_frame() -> None:
    rust, mfc = complete_records()
    packet_named(mfc, "OP_REQUESTPARTS")["body"]["clearFrameHex"] = "e31100000047ffff"

    report = evidence.build_transfer_diagnostic_evidence(
        file_hash=FILE_HASH,
        expected_file_name=FILE_NAME,
        expected_file_size=FILE_SIZE,
        expected_transport_mode="plaintext",
        expected_payload_encoding="uncompressed",
        rust_manifest=complete_manifest(),
        rust_records=rust,
        mfc_records=mfc,
    )

    assert report["ok"] is False
    assert report["wireChecks"]["requestFrames"]["matchedFrameCount"] == 0
    assert "Rust request frames exactly match MFC receive frames" in report["failures"]


def test_build_transfer_diagnostic_evidence_rejects_out_of_order_chain() -> None:
    rust, mfc = complete_records()
    mfc[-1]["seq"] = 19

    report = evidence.build_transfer_diagnostic_evidence(
        file_hash=FILE_HASH,
        expected_file_name=FILE_NAME,
        expected_file_size=FILE_SIZE,
        expected_transport_mode="plaintext",
        expected_payload_encoding="uncompressed",
        rust_manifest=complete_manifest(),
        rust_records=rust,
        mfc_records=mfc,
    )

    assert report["ok"] is False
    assert report["ordering"]["mfc"]["ok"] is False


def test_build_transfer_diagnostic_evidence_accepts_bilateral_obfuscated_transport() -> None:
    rust, mfc = complete_records()
    for packet in (
        packet_named(rust, "OP_REQUESTPARTS"),
        packet_named(rust, "OP_SENDINGPART"),
        packet_named(mfc, "OP_REQUESTPARTS"),
        packet_named(mfc, "OP_SENDINGPART"),
    ):
        packet["body"]["transportMode"] = "obfuscated"
        packet["body"]["obfuscated"] = True

    report = evidence.build_transfer_diagnostic_evidence(
        file_hash=FILE_HASH,
        expected_file_name=FILE_NAME,
        expected_file_size=FILE_SIZE,
        expected_transport_mode="obfuscated",
        expected_payload_encoding="uncompressed",
        rust_manifest=complete_manifest(),
        rust_records=rust,
        mfc_records=mfc,
    )

    assert report["ok"] is True
    assert report["wireChecks"]["requestTransport"]["expectedObfuscated"] is True
    assert report["wireChecks"]["payloadTransport"]["ok"] is True


def test_build_transfer_diagnostic_evidence_rejects_transport_mismatch() -> None:
    rust, mfc = complete_records()
    rust_payload = packet_named(rust, "OP_SENDINGPART")
    rust_payload["body"]["transportMode"] = "obfuscated"
    rust_payload["body"]["obfuscated"] = True

    report = evidence.build_transfer_diagnostic_evidence(
        file_hash=FILE_HASH,
        expected_file_name=FILE_NAME,
        expected_file_size=FILE_SIZE,
        expected_transport_mode="plaintext",
        expected_payload_encoding="uncompressed",
        rust_manifest=complete_manifest(),
        rust_records=rust,
        mfc_records=mfc,
    )

    assert report["ok"] is False
    assert report["wireChecks"]["payloadTransport"]["ok"] is False
    assert "Payload frames used the selected peer transport on both clients" in report["failures"]


def test_build_transfer_diagnostic_evidence_rejects_wrong_payload_encoding() -> None:
    rust, mfc = complete_records()

    report = evidence.build_transfer_diagnostic_evidence(
        file_hash=FILE_HASH,
        expected_file_name=FILE_NAME,
        expected_file_size=FILE_SIZE,
        expected_transport_mode="plaintext",
        expected_payload_encoding="compressed",
        rust_manifest=complete_manifest(),
        rust_records=rust,
        mfc_records=mfc,
    )

    assert report["ok"] is False
    assert report["wireChecks"]["payloadEncoding"]["observedOpcodes"] == ["OP_SENDINGPART"]
    assert "Payload frames used only the selected encoding" in report["failures"]


def test_build_transfer_diagnostic_evidence_rejects_startup_filename_drift() -> None:
    rust, mfc = complete_records()
    answer = packet_named(mfc, "OP_MULTIPACKETANSWER_EXT2")
    answer["body"]["payloadHex"] = str(answer["body"]["payloadHex"]).replace(
        FILE_NAME.encode("utf-8").hex(),
        "x".encode("utf-8").hex() * len(FILE_NAME),
    )

    report = evidence.build_transfer_diagnostic_evidence(
        file_hash=FILE_HASH,
        expected_file_name=FILE_NAME,
        expected_file_size=FILE_SIZE,
        expected_transport_mode="plaintext",
        expected_payload_encoding="uncompressed",
        rust_manifest=complete_manifest(),
        rust_records=rust,
        mfc_records=mfc,
    )

    assert report["ok"] is False
    assert report["startupChecks"]["multipacketAnswerSemantics"]["ok"] is False
    assert report["coverageClaims"]["eligibleCoverageIds"] == []


def test_build_transfer_diagnostic_evidence_rejects_unpersisted_aich_hashset() -> None:
    rust, mfc = complete_records()
    manifest = complete_manifest()
    manifest["aich_hashset_acquired"] = False
    manifest["aich_hashset"] = []

    report = evidence.build_transfer_diagnostic_evidence(
        file_hash=FILE_HASH,
        expected_file_name=FILE_NAME,
        expected_file_size=FILE_SIZE,
        expected_transport_mode="plaintext",
        expected_payload_encoding="uncompressed",
        rust_manifest=manifest,
        rust_records=rust,
        mfc_records=mfc,
    )

    assert report["ok"] is False
    assert report["startupChecks"]["persistedManifest"]["checks"]["aichAcquired"] is False
    assert report["startupChecks"]["persistedManifest"]["checks"]["aichHashset"] is False
    assert report["coverageClaims"]["eligibleCoverageIds"] == []


@pytest.mark.parametrize("value", ["", "xyz", "0" * 31, "0" * 33])
def test_normalize_ed2k_hash_rejects_invalid_value(value: str) -> None:
    with pytest.raises(ValueError, match="Invalid eD2K hash"):
        evidence.normalize_ed2k_hash(value)
