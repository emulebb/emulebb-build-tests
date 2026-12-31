"""Bounded, two-part offset transfer for the Windows ZIP package lifecycle."""

from __future__ import annotations

import ctypes
import hashlib
import os
import shutil
import socket
import stat
import struct
import tempfile
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO
from urllib.parse import urlencode

from . import ed2k_wire as wire
from . import native_partial_publisher as partial
from .local_kad_peer import receive_frame
from .rust_local_ed2k import canonical_download_id, ed2k_link_with_source, wait_for
from .rust_rest_contract import verified_partial_snapshot
from .scripted_actions import ED2K_PART_SIZE, _md4_digest

BOUNDARY = 1 << 32
# Part verification must seek once below the boundary and again strictly
# above it. A single cross-boundary read cannot detect a truncated seek.
FIRST = BOUNDARY // ED2K_PART_SIZE
LAST = FIRST + 1
START = FIRST * ED2K_PART_SIZE
HIGH = LAST * ED2K_PART_SIZE
SIZE = HIGH + 256 * 1024
SENTINEL = b"L" * (SIZE - BOUNDARY)
MAX_ALLOCATION = 16 * 1024**2
NAME = b"eMuleBB.Package.Offset.bin"
OP_REQUESTPARTS_I64, OP_SENDINGPART_I64 = 0xA3, 0xA2


def _volume(file: BinaryIO) -> tuple[str, bool]:
    from msvcrt import get_osfhandle

    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    flags = ctypes.c_uint32()
    name = ctypes.create_unicode_buffer(64)
    handle = ctypes.c_void_p(get_osfhandle(file.fileno()))
    if not kernel.GetVolumeInformationByHandleW(
        handle, None, 0, None, None, ctypes.byref(flags), name, len(name),
    ):
        raise ctypes.WinError(ctypes.get_last_error())
    return name.value, bool(flags.value & 0x40)  # FILE_SUPPORTS_SPARSE_FILES


def _mark_sparse(file: BinaryIO) -> None:
    from msvcrt import get_osfhandle

    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    handle = ctypes.c_void_p(get_osfhandle(file.fileno()))
    returned = ctypes.c_uint32()
    # FSCTL_SET_SPARSE is mandatory before any high write, even on NTFS.
    if not kernel.DeviceIoControl(handle, 0x900C4, None, 0, None, 0, ctypes.byref(returned), None):
        raise ctypes.WinError(ctypes.get_last_error())
    if not (os.fstat(file.fileno()).st_file_attributes & stat.FILE_ATTRIBUTE_SPARSE_FILE):
        raise RuntimeError("Windows did not mark the owned payload sparse")


def _allocation(path: Path) -> int:
    size = ctypes.WinDLL("kernel32", use_last_error=True).GetCompressedFileSizeW
    size.restype = ctypes.c_uint32
    high = ctypes.c_uint32()
    ctypes.set_last_error(0)
    low = size(ctypes.c_wchar_p(str(path)), ctypes.byref(high))
    if low == 0xFFFFFFFF and ctypes.get_last_error():
        raise ctypes.WinError(ctypes.get_last_error())
    allocated = high.value << 32 | low
    if not 0 < allocated <= MAX_ALLOCATION:
        raise RuntimeError(f"Unexpected sparse payload allocation: {allocated} bytes")
    return allocated


def preflight(profile: Path, bits: int) -> dict:
    root = profile / "temp"
    if root.resolve(strict=True) != profile.resolve() / "temp":
        raise RuntimeError("Expected an isolated package transfer root")
    # disk_guard accounts for both temp and incoming on this volume, even
    # though only the two final parts are available.
    usage = shutil.disk_usage(root)
    floor = min(1024**3, max(64 * 1024**2, usage.total // 100))
    with tempfile.TemporaryDirectory(dir=root) as scratch:
        probe = Path(scratch) / "probe"
        with probe.open("xb+") as stream:
            fs, sparse = _volume(stream)
            proof = {"processPointerBits": bits, "filesystem": fs, "logicalSizeBytes": SIZE}
            if fs != "NTFS" or not sparse:
                return dict(proof, status="skipped", reason="requires-sparse-ntfs")
            if usage.free < 2 * SIZE + floor:
                return dict(proof, status="skipped", reason="insufficient-download-reservation")
            _mark_sparse(stream)
            stream.seek(SIZE - 1)
            stream.write(b"Z")
            stream.flush()
            os.fsync(stream.fileno())
            stream.seek(SIZE - 1)
            if stream.read(1) != b"Z" or os.fstat(stream.fileno()).st_size != SIZE:
                raise RuntimeError("Windows sparse filesystem offset probe failed")
        _allocation(probe)
    return dict(proof, status="ready")


def _seed_sentinel(profile: Path, job: str) -> Path:
    root = profile.resolve() / "temp"
    prefix = f"{canonical_download_id(job)}-"
    matches = root.glob(f"{prefix}*")
    directory = next(matches, None)
    if directory is None:
        raise RuntimeError("Missing offset job directory after block request")
    if next(matches, None) is not None:
        raise RuntimeError("Multiple offset job directories after block request")
    if not directory.is_dir() or directory.resolve(strict=True) != directory:
        raise RuntimeError("Aliased or invalid offset job directory")
    try:
        marker = uuid.UUID(directory.name.removeprefix(prefix))
    except ValueError:
        raise RuntimeError("Invalid offset job directory marker") from None
    if directory.name != f"{prefix}{marker}" or marker.version != 4:
        raise RuntimeError("Invalid offset job directory marker")
    authority = directory / f".emulebb-delete-authority-{marker}.tmp"
    try:
        info = authority.lstat()
        owned = (stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_size == 16
                 and authority.read_bytes() == marker.bytes)
    except OSError:
        owned = False
    if not owned:
        raise RuntimeError("The offset job lacks its directory authority")
    # No peer data has been served. Never replace an existing payload.
    path = directory / "pieces.bin"
    with path.open("xb+") as stream:
        _mark_sparse(stream)
        stream.write(SENTINEL)
        stream.flush()
        os.fsync(stream.fileno())
    return path


def _requests(frame: wire.Ed2kFrame, digest: bytes) -> tuple[wire.RequestedPart, ...]:
    if (frame.marker, frame.opcode) == (wire.PROTO_EDONKEY, wire.OP_REQUESTPARTS):
        slots = wire.decode_requested_parts(frame, file_hash=digest, file_size=SIZE)
    elif ((frame.marker, frame.opcode) == (wire.PROTO_EMULE, OP_REQUESTPARTS_I64)
          and len(frame.payload) == 64 and frame.payload[:16] == digest):
        offsets = struct.unpack_from("<6Q", frame.payload, 16)
        slots = tuple(wire.RequestedPart(digest, start, end)
                      for start, end in zip(offsets[:3], offsets[3:]) if start or end)
    else:
        raise RuntimeError("Expected a block request for the offset fixture")
    if not slots or any(not START <= slot.start < slot.end <= SIZE
                        or slot.end - slot.start > wire.MAX_PART_REQUEST_BYTES for slot in slots):
        raise RuntimeError("Offset request outside the advertised parts")
    return slots


def _fragment(slot: wire.RequestedPart, start: int, data: bytes) -> bytes:
    end = start + len(data)
    if end < BOUNDARY:
        return slot.sending_part(start, data)
    payload = slot.file_hash + struct.pack("<QQ", start, end) + data
    return struct.pack("<BIB", wire.PROTO_EMULE, 1 + len(payload), OP_SENDINGPART_I64) + payload


def _serve(stream: socket.socket, digest: bytes, hashes: bytes, tail: bytes, deadline: float, *,
           profile: Path, job: str) -> Path:
    sent = 0
    ranges: list[tuple[int, int]] = []
    path: Path | None = None
    for frame in partial.upload_requests(stream, digest, hashes, name=NAME, offered=3 << FIRST,
                                         identity=b"offset-probe", receive=receive_frame, deadline=deadline,
                                         frame_limit=96):
        slots = _requests(frame, digest)
        for slot in slots:
            if any(slot.start < end and start < slot.end for start, end in ranges):
                raise RuntimeError("Overlapping offset block requests")
            ranges.append((slot.start, slot.end))
            sent += slot.end - slot.start
            if sent > len(tail):
                raise RuntimeError("Offset transfer exceeded its two-part budget")
        if path is None:
            # WHY: TCP accept can precede storage allocation during source probing.
            # Seed only on the first validated block request, before sending any payload.
            path = _seed_sentinel(profile, job)
        for slot in slots:
            for start in range(slot.start, slot.end, 10240):
                end = min(slot.end, start + 10240)
                stream.sendall(_fragment(slot, start, tail[start - START:end - START]))
        if sent == len(tail):
            return path
    raise RuntimeError("Incomplete offset block transfer")


def _compare(stream: BinaryIO, tail: bytes) -> list[dict]:
    # Independent low sentinel covers the entire possible 32-bit wraparound.
    comparisons = []
    for start, end in ((0, len(SENTINEL)), (START, BOUNDARY - 4096),
                       (BOUNDARY - 4096, BOUNDARY + 4096), (BOUNDARY + 4096, HIGH), (HIGH, SIZE)):
        expected = SENTINEL if start == 0 else tail[start - START:end - START]
        stream.seek(start)
        if stream.read(end - start) != expected:
            raise RuntimeError(f"Packaged offset byte mismatch at {start}")
        comparisons.append({"offset": start, "matchedBytes": end - start})
    return comparisons


@dataclass(frozen=True)
class Download:
    job: str
    digest: str
    tail: bytes
    path: Path

    def checkpoint(self, get: Callable[[str], dict], *, stopped: bool) -> dict | None:
        resource = f"/api/v1/downloads/{self.job}"
        download = get(resource)["data"]
        if download.get("state") == "failed":
            raise RuntimeError("Packaged offset download failed")
        parts, query = [], {"limit": 200}
        for _ in range((LAST + 200) // 200):
            page = get(f"{resource}/parts?{urlencode(query)}")
            rows, meta = page["data"], page["meta"]
            if not isinstance(rows, list) or not 0 < len(rows) <= 200:
                raise RuntimeError("Expected a bounded offset part page")
            parts.extend(rows)
            cursor = meta["nextCursor"]
            if meta["hasMore"] is False and cursor is None:
                break
            if meta["hasMore"] is not True or not isinstance(cursor, str) or not 0 < len(cursor) <= 512:
                raise RuntimeError("Invalid offset part cursor")
            query["cursor"] = cursor
        snapshot = verified_partial_snapshot(
            {"download": download, "parts": parts}, download_id=self.job, expected_hash=self.digest,
            expected_size=SIZE,
        )
        if snapshot is None:
            return None
        # Either part can finish first while the other is still being verified.
        if snapshot["verifiedPartIndices"] in ([FIRST], [LAST]):
            return None
        if (len(parts) != LAST + 1 or snapshot["verifiedPartIndices"] != [FIRST, LAST]
                or snapshot["verifiedBytes"] != len(self.tail) or meta["hasMore"] is not False):
            raise RuntimeError("Packaged daemon verified an unexpected range")
        if stopped and (snapshot["intent"], snapshot["state"]) != ("stopped", "stopped"):
            return None
        return snapshot

    def readback(self) -> dict:
        if self.path.stat().st_size != SIZE or self.path.resolve(strict=True) != self.path:
            raise RuntimeError("Expected the same sparse offset file at its full logical length")
        with self.path.open("rb") as stored:
            comparisons = _compare(stored, self.tail)
        return {"allocatedBytes": _allocation(self.path), "comparisons": comparisons}


def transfer(profile: Path, ip: str, admit: Callable[[str, str], str],
             get: Callable[[str], dict], stop: Callable[[str], str]) -> tuple[Download, dict]:
    tail = hashlib.shake_256(b"eMuleBB offset boundary").digest(SIZE - START)
    hashes = (_md4_digest(b"L" * ED2K_PART_SIZE) * FIRST
              + _md4_digest(tail[:ED2K_PART_SIZE]) + _md4_digest(tail[ED2K_PART_SIZE:]))
    digest = _md4_digest(hashes)
    link = f"ed2k://|file|{NAME.decode('ascii')}|{SIZE}|{digest.hex()}|/"
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind((ip, 0))
        listener.listen(1)
        job = admit(ed2k_link_with_source(link, *listener.getsockname()), digest.hex())
        deadline = time.monotonic() + 120
        listener.settimeout(60)
        connection, peer = listener.accept()
        with connection:
            if peer[0] != ip:
                raise RuntimeError("Expected the isolated package leecher")
            path = _serve(connection, digest, hashes, tail, deadline, profile=profile, job=job)
    case = Download(job, digest.hex(), tail, path)
    wait_for(lambda: case.checkpoint(get, stopped=False), timeout_seconds=90, interval_seconds=0.5,
             description="packaged high-part verification", retry_exceptions=())
    if stop(job) != "accepted":
        raise RuntimeError("Offset job did not accept stop")
    before = wait_for(lambda: case.checkpoint(get, stopped=True), timeout_seconds=90, interval_seconds=0.5,
                      description="packaged high-part stop", retry_exceptions=())
    return case, before
