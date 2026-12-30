"""Fixture controls for same-version forced transfer interruption."""

import hashlib
import sqlite3
import struct
import uuid
from contextlib import closing
from types import SimpleNamespace

import pytest

from emule_test_harness import ed2k_wire as wire, release_transfer_recovery as recovery


@pytest.fixture
def tiny(monkeypatch):
    monkeypatch.setattr(recovery, "PART", 32)
    monkeypatch.setattr(recovery, "TAIL", 16)
    monkeypatch.setattr(recovery, "FRAGMENT", 4)


def serve(monkeypatch, seed, slots, proof, *, interrupt, events=None):
    digest = b"H" * 16
    frames = [
        wire.Ed2kFrame(wire.PROTO_EDONKEY, wire.OP_REQUESTPARTS,
                       digest + struct.pack("<6I", start, 0, 0, end, 0, 0))
        for start, end in slots
    ]
    def requests(*args, **kwargs):
        yield from frames
        if events is not None:
            raise EOFError("receiver finished")

    monkeypatch.setattr(recovery.partial, "upload_requests", requests)
    sent = []
    recovery._serve(SimpleNamespace(sendall=sent.append), seed, digest, b"H" * 48,
                    interrupt=interrupt, proof=proof, salvage_events=(lambda: events) if events is not None else None)
    return b"".join(wire.decode_frame_bytes(raw, peer_protocol=True).payload[24:] for raw in sent)


def test_refetch_control_rejects_intact_ranges_even_if_final_bytes_match(monkeypatch, tmp_path, tiny):
    seed = tmp_path / "seed"
    data = bytes(range(80))
    seed.write_bytes(data)
    proof = {}
    initial = serve(monkeypatch, seed, [(0, 32), (32, 64), (64, 80)], proof, interrupt=True)
    assert initial == data[:68] and proof["requestedBytes"] == 80 and proof["servedBytes"] == 68
    # With no proven salvage, require the full damaged part and tail.
    proof = {}
    resumed = serve(monkeypatch, seed, [(32, 64), (64, 80)], proof, interrupt=False)
    assert data[:32] + resumed == data
    assert proof["requestedRangeExclusive"] == [32, 80] and proof["servedBytes"] == 48
    proof = {}
    assert hashlib.sha256(initial[:32] + resumed).digest() == hashlib.sha256(seed.read_bytes()).digest()
    with pytest.raises(RuntimeError, match="intact verified"):
        serve(monkeypatch, seed, [(0, 32), (32, 64), (64, 80)], proof, interrupt=False)
    assert proof["rejectedRange"] == [0, 32] and proof["servedBytes"] == 0
    with pytest.raises(RuntimeError, match="Duplicate"):
        serve(monkeypatch, seed, [(32, 64), (48, 64)], {}, interrupt=False)


def test_rechecked_part_can_reuse_only_confirmed_ich_bytes(monkeypatch, tmp_path, tiny):
    seed = tmp_path / "seed"
    data = bytes(range(80))
    seed.write_bytes(data)
    event = {"message": "ED2K ICH re-hash salvaged corrupted part (gap filled from retained bytes)",
             "piece_index": 1, "file_hash": (b"H" * 16).hex(), "salvaged_bytes": 24}
    proof = {}
    ranges = [(64, 80), (32, 40)]
    resumed = serve(monkeypatch, seed, ranges, proof, interrupt=False, events=[event])
    assert resumed == data[64:] + data[32:40]
    assert proof["servedBytes"] == proof["requestedBytes"] == 24
    assert proof["ichSalvagedBytes"] == 24 and proof["requestedRangesExclusive"] == [[32, 40], [64, 80]]
    assert "requestedRangeExclusive" not in proof
    for changed in ([], [event, event], [dict(event, piece_index=0)], [dict(event, message="unrelated")],
                    [dict(event, file_hash="wrong")], [dict(event, salvaged_bytes=23)]):
        with pytest.raises(RuntimeError, match="salvage"):
            serve(monkeypatch, seed, ranges, {}, interrupt=False, events=changed)
    for missing in ([(33, 41), (64, 80)], [(32, 41), (65, 80)], [(64, 80)]):
        with pytest.raises(RuntimeError, match="salvage"):
            serve(monkeypatch, seed, missing, {}, interrupt=False, events=[event])


def test_missing_requests_cannot_be_counted_as_recovery(monkeypatch, tmp_path, tiny):
    seed = tmp_path / "seed"
    seed.write_bytes(bytes(80))
    with pytest.raises(RuntimeError, match="Incomplete coverage"):
        serve(monkeypatch, seed, [(64, 80)], {}, interrupt=False)


def test_checkpoint_requires_committed_ranges_for_this_job(tmp_path, tiny):
    database = tmp_path / recovery.RUST_PROFILE_METADATA_FILE
    with closing(sqlite3.connect(database)) as writer:
        writer.execute("PRAGMA journal_mode=WAL")
        writer.execute("CREATE TABLE download_job_verified_ranges(job_id, start_offset, end_offset)")
        writer.execute("INSERT INTO download_job_verified_ranges VALUES(1, 0, 32)")
        writer.commit()
        writer.execute("INSERT INTO download_job_verified_ranges VALUES(2, 0, 32)")
        assert not recovery._durable_prefix(tmp_path, "2", 32)
        writer.commit()
        assert recovery._durable_prefix(tmp_path, "2", 32)
        assert not recovery._durable_prefix(tmp_path, "2", 64)
        writer.execute("INSERT INTO download_job_verified_ranges VALUES(2, 48, 64)")
        writer.commit()
        assert not recovery._durable_prefix(tmp_path, "2", 32)


def test_damage_control_touches_only_the_owned_second_part(tmp_path, tiny):
    marker = uuid.uuid4()
    directory = tmp_path / "temp" / f"3-{marker}"
    directory.mkdir(parents=True)
    path = directory / "pieces.bin"
    path.write_bytes(bytes(64))
    authority = directory / f".emulebb-delete-authority-{marker}.tmp"
    authority.write_bytes(bytes(16))
    with pytest.raises(RuntimeError, match="ownership"):
        recovery._damage(path, tmp_path, "3")
    assert path.read_bytes() == bytes(64)
    authority.write_bytes(marker.bytes)
    recovery._damage(path, tmp_path, "3")
    assert path.read_bytes() == bytes(32) + b"\x01" + bytes(31)
