"""The server budget comes from exact classic packets and independent server counts."""

from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
import struct

import pytest

from emule_test_harness import ed2k_wire, legacy_offer_evidence
from emule_test_harness.protocol_evidence_registration import build_transfer_registration


def _typed_packet(opcode: int, entries: dict) -> dict:
    payload = bytearray(struct.pack("<I", len(entries)))
    for index, (name, kind) in enumerate(entries.items(), 1):
        row = bytearray(ed2k_wire.encode_offer_file(file_hash=bytes([index]) * 16, name=name, size=4)[4:])
        if kind is not None:
            struct.pack_into("<I", row, 22, 3)
            if isinstance(kind, str):
                row.extend(struct.pack("<BBH", 0x82, 3, len(kind)) + kind.encode("ascii"))
            else:
                row.extend(bytes([0x89, 3, kind]))
        payload.extend(row)
    direction = "send" if opcode == ed2k_wire.OP_OFFERFILES else "recv"
    return {"direction": direction, "opcode": opcode, "payload_hex": payload.hex()}


@pytest.mark.parametrize("integers", [True, False])
def test_negotiated_offers_and_search_results_use_independent_type_ids(integers) -> None:
    flags = 0x80 if integers else 0
    login = {"direction": "recv", "opcode": ed2k_wire.OP_IDCHANGE,
             "payload_hex": struct.pack("<II", 42, flags).hex()}
    sent = {
        "Orchid.Book.m4b": 1 if integers else "Audio",
        "Orchid.Film.m2ts": 2 if integers else "Video",
        "Orchid.Photo.cr2": 3 if integers else "Image",
        "Orchid.Sheet.xlsx": 5 if integers else "Doc",
        "Orchid.List.emulecollection": "EmuleCollection",
        "Orchid.Unknown.zzunknown": None, "Orchid": None, "mp3": None,
    }
    for suffix in ("Package.msi", "Addon.xpi", "Bundle.zip", "Comic.cbz", "Disc.iso"):
        sent[f"Orchid.{suffix}"] = 4 if integers else "Pro"
    packet = _typed_packet(ed2k_wire.OP_OFFERFILES, sent)
    check = legacy_offer_evidence.check_offered_types
    assert check([login, packet]) == {"integerTypes": integers, "offeredTypes": sent}
    for bad in ({"mp3": "Audio"}, {"Orchid.List.emulecollection": 8}, {"Orchid.Bundle.zip": 6},
                {"Orchid.Book.m4b": None}, {"Orchid.Disc.iso": "Pro" if integers else 4}):
        with pytest.raises(ValueError, match="Wrong OFFERFILES"):
            check([login, _typed_packet(ed2k_wire.OP_OFFERFILES, sent | bad)])
    with pytest.raises(ValueError, match="Duplicate OFFERFILES"):
        check([login, packet, packet])
    replies = sent.copy()
    del replies["mp3"]
    replies.update({"Orchid.Bundle.zip": 6, "Orchid.Disc.iso": 7, "Orchid.List.emulecollection": 8})
    read = legacy_offer_evidence.result_type_tags
    assert read([packet, _typed_packet(ed2k_wire.OP_SEARCHRESULT, replies)]) == replies
    with pytest.raises(ValueError, match="Missing result packet"):
        read([packet])



def packets():
    epoch = datetime(2026, 1, 1, tzinfo=timezone.utc)

    def packet(offset, opcode, payload):
        return {"flow": "server", "direction": "send", "remote_addr": "192.0.2.1:4661", "opcode": opcode,
                "ts_utc": (epoch + timedelta(seconds=offset)).isoformat(), "payload_hex": payload.hex()}

    def page(start, count):
        return struct.pack("<I", count) + b"".join(
            ed2k_wire.encode_offer_file(
                file_hash=i.to_bytes(16, "little"), name="sample.bin", size=4,
            )[4:] for i in range(start, start + count)
        )

    return [
        row
        for time in (0, 124)
        for row in (
            packet(time, ed2k_wire.OP_LOGINREQUEST, b"omitted"),
            packet(time + 1, ed2k_wire.OP_OFFERFILES, page(1, 200)),
            packet(time + 61, ed2k_wire.OP_OFFERFILES, page(201, 150)),
        )
    ]


def test_native_legacy_witness_replays_two_epochs_and_pins_both_binaries(tmp_path: Path):
    trace = legacy_offer_evidence.publication_transcript(packets(), "192.0.2.1:4661")
    assert all("payloadHex" not in trace[i] for i in (0, 3))
    assert legacy_offer_evidence.validate_epochs(trace[:3], "192.0.2.1:4661", 1) == [200, 150]
    official = "https://github.com/andrey23127/ed2k-server.git"
    source = {"sourceUrl": official, "upstreamUrl": official, "upstreamTip": "a" * 40,
              "sourceRevision": "a" * 40, "sha256": "b" * 64}
    witness = {
        "publicationPackets": trace, "quietSecondsPerConnection": 62, "advertisedSoftLimit": 350,
        "catalogFiles": 1000,
        "initial": {"serverIndexedFiles": 350, "cumulativePacketCounts": [200, 150]},
        "reconnected": {"serverIndexedFiles": 350, "cumulativePacketCounts": [200, 150, 200, 150]},
    }
    limits = {"offerfiles_v1": False, "soft_limit_files": 350}
    report = {
        "suite": "deterministic-two-client-transfer", "status": "passed", "runner_revision": "c" * 40,
        "profiles": {"rust": {"client_key": "emulebb_rust", "app_sha256": "d" * 64, "source_revision": "e" * 40}},
        "ed2k_server": {"limits": limits},
        "network": {"ed2k_server_address": "192.0.2.1", "ports": {"ed2k_tcp": 4661}},
        "checks": {"legacy_offer_budget": witness, "server_build": {"source_build": source},
                   "client1_server_client": {"shared_files": 350}},
    }
    directory = tmp_path / "reports" / "live-e2e-suite" / "20260101T000000Z-run" / "native-ed2k-legacy-offers"
    directory.mkdir(parents=True)
    path = directory / "deterministic-two-client-transfer-result.json"

    def register():
        path.write_text(json.dumps(report), encoding="utf-8")
        return build_transfer_registration(path, output_root=tmp_path)["evidenceReceipt"]

    receipt = register()
    assert receipt["receiptId"] == "rust-ed2k-server-legacy-offers-20260101t000000z"
    assert receipt["coverageIds"] == ["server.offer.legacy-soft-budget"]
    assert receipt["artifactSha256"] == hashlib.sha256(path.read_bytes()).hexdigest()
    assert [s["sourceRevision"] for s in receipt["subjects"]] == ["e" * 40, "a" * 40]
    assert [s["executableSha256"] for s in receipt["subjects"]] == ["d" * 64, "b" * 64]

    report["checks"]["native_download_slot_recycle"] = {}
    with pytest.raises(ValueError, match="slot recycle"):
        register()
    del report["checks"]["native_download_slot_recycle"]

    for row, key, invalid in (
        (limits, "offerfiles_v1", True), (source, "upstreamTip", "f" * 40),
        (source, "sourceUrl", "https://example.invalid/server.git"),
        (witness["initial"], "serverIndexedFiles", 349), (witness, "quietSecondsPerConnection", 0),
        (witness["reconnected"], "cumulativePacketCounts", [200, 150]),
        (trace[4], "endpoint", "192.0.2.2:4661"), (trace[0], "opcode", True),
        (trace[3], "tsUtc", trace[2]["tsUtc"]), (trace[2], "tsUtc", trace[1]["tsUtc"]),
        (trace[5], "payloadHex", trace[1]["payloadHex"]), (witness, "publicationPackets", trace[1:]),
    ):
        saved, row[key] = row[key], invalid
        with pytest.raises(ValueError):
            register()
        row[key] = saved


def test_classic_budget_rejects_duplicate_files_at_the_same_packet_count():
    records = packets()
    payload = bytes.fromhex(records[2]["payload_hex"])
    repeated = ed2k_wire.encode_offer_file(file_hash=(1).to_bytes(16, "little"), name="sample.bin", size=4)[4:]
    records[2]["payload_hex"] = (payload[:4] + repeated + payload[4 + len(repeated):]).hex()
    trace = legacy_offer_evidence.publication_transcript(records, "192.0.2.1:4661")
    with pytest.raises(ValueError, match="different files"):
        legacy_offer_evidence.validate_epochs(trace, "192.0.2.1:4661", 2)


def test_late_policy_requires_its_exact_advertisement():
    expected = {0x88: 1000, "offerfiles_v": 1, "offerfiles_batch_max": 50}
    tags = [{"name": name, "value": value} for name, value in expected.items()]
    legacy_offer_evidence._require_tags({"tags": tags}, expected)
    for invalid in (tags[:-1], tags + tags[-1:], tags[:-1] + [{"name": "offerfiles_batch_max", "value": 200}]):
        with pytest.raises(ValueError, match="offerfiles_batch_max"):
            legacy_offer_evidence._require_tags({"tags": invalid}, expected)


def test_rejected_hashes_can_be_repaired_once_but_never_credited_twice():
    raw = bytes.fromhex(packets()[1]["payload_hex"])
    catalog = {i.to_bytes(16, "little").hex() for i in range(1, 201)}
    check = legacy_offer_evidence._offer_hashes
    assert check(raw, 200, catalog, set()) == catalog
    repeated = ed2k_wire.encode_offer_file(file_hash=(1).to_bytes(16, "little"), name="sample.bin", size=4)
    single = check(repeated, 1, catalog, set())
    for body, count, known, accepted in (
        (raw, 50, catalog, set()), (raw, 200, catalog - single, set()), (raw, 200, catalog, single),
        (struct.pack("<I", 2) + repeated[4:] * 2, 2, catalog, set()),
        (ed2k_wire.encode_offer_file(file_hash=(1).to_bytes(16, "little"), name="sample.bin", size=5),
         1, catalog, set()),
    ):
        with pytest.raises(ValueError, match="publication packet"):
            check(body, count, known, accepted)


@pytest.mark.parametrize("missing", [None, "server", "client", "timestamp"])
def test_final_index_and_last_success_must_agree_by_hash(missing):
    hashes = {bytes([number] * 16).hex() for number in (1, 2)}
    last = max(hashes)

    class Observer:
        @staticmethod
        def search_hash(digest):
            if digest.hex() == last and missing == "server":
                return [{"hash": min(hashes).upper(), "size": 4}]
            return [{"hash": digest.hex().upper(), "size": 4}]

    def get(path):
        digest = path.split("/")[-1]
        status = {"state": "published", "lastSuccessAt": "2026-01-01T01:00:00Z"}
        if digest == last and missing == "client":
            status["state"] = "pending"
        if digest == last and missing == "timestamp":
            status["lastSuccessAt"] = None
        return {"hash": digest, "publication": {"ed2k": status}}

    if missing:
        with pytest.raises(ValueError, match="searchable"):
            legacy_offer_evidence._confirm_index(Observer(), get, hashes)
    else:
        assert legacy_offer_evidence._confirm_index(Observer(), get, hashes) == {
            "searched": 2, "credited": 2, "hashes": sorted(hashes),
        }
