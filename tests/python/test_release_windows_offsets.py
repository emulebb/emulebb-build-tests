"""Synthetic controls for the bounded high-offset package witness."""

import hashlib
import struct
import time
import uuid
from types import SimpleNamespace
from urllib.parse import parse_qs, urlparse

import pytest

from emule_test_harness import release_windows_offsets as offsets
from emule_test_harness import ed2k_wire as wire


@pytest.mark.parametrize("filesystem,sparse,free,reason", [
    ("FAT32", False, 1 << 35, "requires-sparse-ntfs"),
    ("NTFS", False, 1 << 35, "requires-sparse-ntfs"),
    ("NTFS", True, 2 * offsets.SIZE, "insufficient-download-reservation"),
])
def test_unsupported_volume_skips_before_sparse_seek(monkeypatch, tmp_path, filesystem, sparse, free, reason):
    (tmp_path / "temp").mkdir()
    monkeypatch.setattr(offsets, "_volume", lambda _: (filesystem, sparse))
    monkeypatch.setattr(offsets.shutil, "disk_usage", lambda _: SimpleNamespace(free=free, total=1 << 36))
    monkeypatch.setattr(offsets, "_mark_sparse", lambda *_: pytest.fail("must skip before marking any file"))
    proof = offsets.preflight(tmp_path, 32)
    assert proof["status"] == "skipped" and proof["reason"] == reason


def test_sentinel_requires_one_matching_canonical_job_directory(tmp_path, monkeypatch):
    root = tmp_path / "temp"
    directory = root / f"18-{uuid.uuid4()}"
    directory.mkdir(parents=True)
    with pytest.raises(RuntimeError, match="invalid job identity"):
        offsets._seed_sentinel(tmp_path, "*")
    with pytest.raises(RuntimeError, match="Missing offset job"):
        offsets._seed_sentinel(tmp_path, "1")
    with pytest.raises(RuntimeError, match="authority"):
        offsets._seed_sentinel(tmp_path, "18")
    other = root / f"18-{uuid.uuid4()}"
    other.mkdir()
    with pytest.raises(RuntimeError, match="Multiple offset job"):
        offsets._seed_sentinel(tmp_path, "18")
    other.rmdir()
    resolve = type(directory).resolve
    monkeypatch.setattr(type(directory), "resolve",
                        lambda path, **kw: other if path == directory else resolve(path, **kw))
    with pytest.raises(RuntimeError, match="Aliased"):
        offsets._seed_sentinel(tmp_path, "18")
    assert not list(root.glob("*/pieces.bin"))


def test_sentinel_never_replaces_payload_or_uses_unowned_directory(tmp_path):
    marker = uuid.uuid4()
    directory = tmp_path / "temp" / f"7-{marker}"
    directory.mkdir(parents=True)
    authority = directory / f".emulebb-delete-authority-{marker}.tmp"
    authority.write_bytes(bytes(16))
    with pytest.raises(RuntimeError, match="authority"):
        offsets._seed_sentinel(tmp_path, "7")
    authority.write_bytes(marker.bytes)
    path = directory / "pieces.bin"
    path.write_bytes(b"preserved")
    with pytest.raises(FileExistsError):
        offsets._seed_sentinel(tmp_path, "7")
    assert path.read_bytes() == b"preserved"


def test_offset_comparisons_detect_truncation_and_low_overwrite():
    tail = hashlib.shake_256(b"test").digest(offsets.SIZE - offsets.START)

    class File:
        mask = (1 << 64) - 1
        low = offsets.SENTINEL

        def seek(self, position):
            self.offset = position & self.mask

        def read(self, size):
            if self.offset < offsets.START:
                return self.low[self.offset:self.offset + size]
            start = self.offset - offsets.START
            return tail[start:start + size]

    stream = File()
    assert [item["offset"] for item in offsets._compare(stream, tail)] == [
        0, offsets.START, 2**32 - 4096, 2**32 + 4096, offsets.HIGH,
    ]
    stream.mask = (1 << 32) - 1
    with pytest.raises(RuntimeError, match=str(2**32 + 4096)):
        offsets._compare(stream, tail)
    stream.mask = (1 << 64) - 1
    stream.low = tail[-len(stream.low):]
    with pytest.raises(RuntimeError, match="mismatch at 0"):
        offsets._compare(stream, tail)


@pytest.mark.parametrize("case", ["wrong-digest", "outside", "overlap", "empty"])
def test_first_request_must_be_valid_before_any_sentinel_or_data(monkeypatch, tmp_path, case):
    digest = b"D" * 16
    start = offsets.START
    slots = (start, 0, 0, start + 4, 0, 0)
    if case == "outside":
        slots = (start, 1, 0, start + 4, 4, 0)
    elif case == "overlap":
        slots = (start, start + 2, 0, start + 4, start + 6, 0)
    elif case == "empty":
        slots = (0,) * 6
    payload = (b"E" * 16 if case == "wrong-digest" else digest) + struct.pack("<6Q", *slots)
    frame = wire.Ed2kFrame(0xc5, 0xa3, payload)
    monkeypatch.setattr(offsets.partial, "upload_requests", lambda *args, **kw: iter([frame]))
    monkeypatch.setattr(offsets, "_seed_sentinel", lambda *_: pytest.fail("premature sentinel"))
    stream = SimpleNamespace(sendall=lambda _: pytest.fail("unexpected payload"))
    with pytest.raises(RuntimeError, match="block request|advertised parts"):
        offsets._serve(stream, digest, b"", b"12345678", time.monotonic() + 30, profile=tmp_path, job="18")


def test_peer_only_sends_requested_final_parts_and_widens_at_boundary(monkeypatch, tmp_path):
    digest, hashes = b"D" * 16, b"H" * (16 * (offsets.LAST + 1))
    tail = hashlib.shake_256(b"wire").digest(offsets.SIZE - offsets.START)
    frames = [
        (0xe3, wire.OP_HELLO, b"\x10" + bytes(32)),
        (0xe3, wire.OP_REQUESTFILENAME, digest), (0xe3, wire.OP_SETREQFILEID, digest),
        (0xe3, 0x51, digest), (0xe3, 0x54, digest),
    ]
    assert offsets.START < 2**32 < offsets.HIGH < offsets.SIZE
    assert offsets.SIZE - offsets.START + len(offsets.SENTINEL) < offsets.MAX_ALLOCATION
    for base, limit in ((offsets.START, offsets.HIGH), (offsets.HIGH, offsets.SIZE)):
        for start in range(base, limit, 180 * 1024):
            end = min(limit, start + 180 * 1024)
            proto, op, fmt = (0xc5, 0xa3, "<6Q") if end >= 2**32 else (0xe3, 0x47, "<6I")
            frames.append((proto, op, digest + struct.pack(fmt, start, 0, 0, end, 0, 0)))
    sent, seeds = [], []
    marker = uuid.uuid4()
    directory = tmp_path / "temp" / f"18-{marker}"

    def receive(_):
        if len(sent) == 5:
            # The source probe and upload grant use the same socket. Allocate late.
            directory.mkdir(parents=True)
            (directory / f".emulebb-delete-authority-{marker}.tmp").write_bytes(marker.bytes)
        return frames.pop(0)

    monkeypatch.setattr(offsets, "receive_frame", receive)
    monkeypatch.setattr(offsets, "_mark_sparse", lambda _: seeds.append(len(sent)))
    monkeypatch.setattr(offsets, "SENTINEL", b"low sentinel")
    stream = SimpleNamespace(getsockname=lambda: ("192.0.2.42", 4662), settimeout=lambda _: None,
                             sendall=lambda raw: sent.append(wire.decode_frame_bytes(raw, peer_protocol=True)))
    path = offsets._serve(stream, digest, hashes, tail, time.monotonic() + 30, profile=tmp_path, job="18")
    assert seeds == [5]
    assert path == directory.resolve() / "pieces.bin" and path.read_bytes() == offsets.SENTINEL
    assert not frames
    assert sent[2].opcode == wire.OP_FILESTATUS
    assert int.from_bytes(sent[2].payload[16:18], "little") == offsets.LAST + 1
    assert int.from_bytes(sent[2].payload[18:], "little") == 3 << offsets.FIRST
    assert sent[3].payload[18:] == hashes
    cursor = offsets.START
    crossed = False
    for frame in sent[5:]:
        wide = frame.opcode == 0xa2
        assert (frame.marker, frame.opcode) == ((0xc5, 0xa2) if wide else (0xe3, 0x46))
        start, end = struct.unpack_from("<QQ" if wide else "<II", frame.payload, 16)
        assert start == cursor and wide == (end >= 2**32)
        assert frame.payload[32 if wide else 24:] == tail[start - offsets.START:end - offsets.START]
        crossed |= start < 2**32 < end
        cursor = end
    assert cursor == offsets.SIZE and crossed
    wrapped = digest + struct.pack("<6Q", 1, 0, 0, 123, 0, 0)
    with pytest.raises(RuntimeError, match="advertised parts"):
        offsets._requests(wire.Ed2kFrame(0xc5, 0xa3, wrapped), digest)


def test_reopened_checkpoint_requires_both_verified_high_parts_across_all_pages(tmp_path):
    case = offsets.Download("7", "a" * 32, bytes(offsets.SIZE - offsets.START), tmp_path / "pieces.bin")
    rows = []
    for index in range(offsets.LAST + 1):
        start = index * offsets.ED2K_PART_SIZE
        size = min(offsets.ED2K_PART_SIZE, offsets.SIZE - start)
        rows.append({"index": index, "sizeBytes": size, "start": start, "end": start + size - 1,
                     "complete": index >= offsets.FIRST, "presentBytes": size if index >= offsets.FIRST else 0,
                     "corrupted": False})
    job = {"id": case.job, "hash": case.digest, "sizeBytes": offsets.SIZE, "payloadVerified": False,
           "intent": "stopped", "state": "stopped"}

    def get(resource):
        if resource == "/api/v1/downloads/7":
            return {"data": job}
        query = parse_qs(urlparse(resource).query)
        start = int(query.get("cursor", ["0"])[0])
        more = start + 200 < len(rows)
        return {"data": rows[start:start + 200], "meta": {
            "hasMore": more, "nextCursor": str(start + 200) if more else None}}

    assert case.checkpoint(get, stopped=True)["verifiedPartIndices"] == [offsets.FIRST, offsets.LAST]
    job["state"] = "downloading"
    assert case.checkpoint(get, stopped=True) is None
    job["state"] = "stopped"
    for index in (offsets.FIRST, offsets.LAST):
        rows[index]["complete"] = False
        assert case.checkpoint(get, stopped=True) is None
        rows[index]["complete"] = True
    rows[0].update(complete=True, presentBytes=offsets.ED2K_PART_SIZE)
    with pytest.raises(RuntimeError, match="unexpected range"):
        case.checkpoint(get, stopped=True)
