"""Same-binary crash/restart proof using a single bounded, isolated eD2K source."""

from __future__ import annotations

import os
import signal
import socket
import sqlite3
import time
import uuid
from contextlib import closing, contextmanager
from pathlib import Path

from . import ed2k_wire as wire
from . import native_partial_publisher as partial
from .local_kad_peer import receive_frame
from .rust_local_ed2k import ed2k_link_with_source, file_sha256, wait_for
from .rust_metadata import RUST_PROFILE_METADATA_FILE
from .script_modules import load_script_module
from .scripted_actions import ED2K_PART_SIZE as PART, _md4_digest

NAME = "Interrupted.bin"
TAIL = 128 * 1024
FRAGMENT = 8192


def _record_salvage(events, digest, size, ranges, proof):
    """Corroborate every unrequested byte with the receiver's ICH recheck."""
    matches = [event for event in events
               if event.get("message") == "ED2K ICH re-hash salvaged corrupted part (gap filled from retained bytes)"
               and event.get("file_hash") == digest.hex() and event.get("piece_index") == 1]
    saved = size - PART - proof["requestedBytes"]
    # Disjoint ranges within the file must include the changed byte at
    # PART and the entire uncommitted tail, in either request order.
    tail = sum(max(0, end - max(start, 2 * PART)) for start, end in ranges)
    if (size != 2 * PART + TAIL or not 0 < saved < PART or len(matches) != 1
            or matches[0].get("salvaged_bytes") != saved or tail != TAIL
            or not any(start == PART for start, _ in ranges) or proof["servedBytes"] != proof["requestedBytes"]):
        raise RuntimeError("Incomplete transfer without matching ICH salvage evidence")
    proof.update(ichSalvagedBytes=saved, requestedRangesExclusive=[list(pair) for pair in sorted(ranges)])


def _serve(stream, seed: Path, digest: bytes, hashes: bytes, *, interrupt: bool, proof: dict,
           salvage_events=None) -> None:
    """Offer every part. Reject even one request overlapping retained good bytes."""
    size = seed.stat().st_size
    first = 0 if interrupt else PART
    proof.update(requests=0, requestedBytes=0, servedBytes=0, protectedBytes=first)
    ranges = []
    with seed.open("rb") as source:
        frames = partial.upload_requests(
            stream, digest, hashes, name=NAME.encode("ascii"), offered=(1 << (len(hashes) // 16)) - 1,
            identity=b"resume-probe", receive=receive_frame, deadline=time.monotonic() + 120, frame_limit=192,
        )
        while True:
            try:
                frame = next(frames)
            except StopIteration:
                break
            except EOFError:
                if interrupt or salvage_events is None:
                    raise
                _record_salvage(salvage_events(), digest, size, ranges, proof)
                return
            slots = wire.decode_requested_parts(frame, file_hash=digest, file_size=size)
            if not slots:
                raise RuntimeError("Missing valid requests for the isolated transfer")
            for slot in slots:
                start, end = slot.start, slot.end
                proof["requests"] += 1
                proof["requestedBytes"] += end - start
                if start < first:
                    proof["rejectedRange"] = [start, end]
                    raise RuntimeError("Receiver requested intact verified data after the crash")
                if any(start < high and low < end for low, high in ranges):
                    raise RuntimeError("Duplicate request from the isolated receiver")
                ranges.append((start, end))
                # A short final part fits one block. The initial fragment is
                # in flight and cannot be counted as a committed part.
                if interrupt and end > size - TAIL:
                    if (start, end) != (size - TAIL, size):
                        raise RuntimeError("Expected the one-block tail reservation")
                    end = start + FRAGMENT
                source.seek(start)
                for offset in range(start, end, 10240):
                    length = min(10240, end - offset)
                    data = source.read(length)
                    if len(data) != length:
                        raise RuntimeError("Truncated transfer fixture")
                    stream.sendall(slot.sending_part(offset, data))
                    proof["servedBytes"] += length
            # Every counted slot lies in this span and is disjoint. Equality
            # proves no gap, including full refetch of the damaged part.
            if proof["requestedBytes"] == size - first:
                proof["requestedRangeExclusive"] = [first, size]
                return
    raise RuntimeError("Incomplete coverage of requested transfer ranges")


def _durable_prefix(profile: Path, job: str, length: int) -> bool:
    """Read the committed WAL view independently, never raw file length or wire progress."""
    path = profile / RUST_PROFILE_METADATA_FILE
    with closing(sqlite3.connect(path.resolve(strict=True).as_uri() + "?mode=ro", uri=True, timeout=1)) as db:
        rows = db.execute(
            "SELECT start_offset,end_offset FROM download_job_verified_ranges WHERE job_id=? "
            "ORDER BY start_offset LIMIT 2", (int(job),),
        ).fetchall()
    return rows == [(0, length)]


def _checkpoint(package, url, profile, job, digest, size, expected):
    def observe():
        snapshot = package._read_partial_snapshot(url, job, digest, size)
        if snapshot is None:
            return None
        indices = snapshot["verifiedPartIndices"]
        if snapshot["intent"] != "started" or snapshot["state"] in ("failed", "completed"):
            raise RuntimeError("The interrupted download lost its active intent")
        if len(indices) not in expected or indices != list(range(len(indices))):
            return None
        length = len(indices) * PART
        if snapshot["verifiedBytes"] != length or not _durable_prefix(profile, job, length):
            return None
        return {**snapshot, "committedRangeExclusive": [0, length]}

    return wait_for(observe, timeout_seconds=30, interval_seconds=0.1, description="durable partial checkpoint",
                    retry_exceptions=(sqlite3.OperationalError,))


def _damage(path: Path, profile: Path, job: str) -> None:
    """Change one byte of the disposable job's second verified part, only while stopped."""
    directory = path.parent
    marker = uuid.UUID(directory.name.removeprefix(f"{job}-"))
    authority = directory / f".emulebb-delete-authority-{marker}.tmp"
    if (directory != profile.resolve() / "temp" / f"{job}-{marker}" or path.name != "pieces.bin"
            or path.resolve(strict=True) != path or path.stat().st_nlink != 1
            or authority.is_symlink() or authority.stat().st_size != 16 or authority.read_bytes() != marker.bytes):
        raise RuntimeError("Refusing to modify a payload without isolated job ownership")
    with path.open("r+b") as stream:
        stream.seek(PART)
        before = stream.read(1)
        if not before:
            raise RuntimeError("Missing verified part to damage")
        stream.seek(PART)
        stream.write(bytes([before[0] ^ 1]))
        stream.flush()
        os.fsync(stream.fileno())


@contextmanager
def _receiver(smoke, package, binary, profile, sha256, proof):
    if file_sha256(binary) != sha256:
        raise RuntimeError("Selected receiver changed before launch")
    process, _ = smoke.launch(binary, profile)
    try:
        url, app = smoke.ready(process, profile / smoke.LISTENER_RECEIPT, package.API_KEY)
        settings = package.request_json(url, "GET", "/api/v1/settings", package.API_KEY)
        network = settings["effective"]["network"]
        if any(value is not False for value in (network["autoConnect"], network["kadEnabled"],
                                                network["nat"]["enabled"])):
            raise RuntimeError("Expected a manual, local-only receiver")
        identity = {key: app.get(key) for key in ("sourceRevision", "version", "platform")}
        if proof.setdefault("app", identity) != identity:
            raise RuntimeError("Restart changed daemon identity")
        yield process, url
        if process.poll() is None:
            raise RuntimeError("Receiver left running")
    except BaseException as original:
        if process.poll() is None:
            try:
                process.kill()
                process.wait(timeout=10)
            except Exception as cleanup:
                proof["cleanupError"] = type(cleanup).__name__
                original.add_note(f"Receiver cleanup failed: {type(cleanup).__name__}")
        raise


def _accept(listener):
    listener.settimeout(60)
    stream, peer = listener.accept()
    if peer[0] != listener.getsockname()[0]:
        stream.close()
        raise RuntimeError("Unexpected client for the isolated source")
    listener.close()
    return stream


def _connect(package, url):
    package.request_json(url, "POST", "/api/v1/servers/operations/connect", package.API_KEY)


def _case(smoke, package, binary, sha256, source, root, contract, proof):
    damaged = proof["damageControl"]
    count = 2 if damaged else 1
    size = count * PART + TAIL
    profile, incoming, seed = root / "receiver", root / "incoming", root / NAME
    payload = package._write_transfer_payload(seed, size, identity=b"forced-stop")
    with seed.open("rb") as stream:
        hashes = b"".join(_md4_digest(part) for part in iter(lambda: stream.read(PART), b""))
    digest = _md4_digest(hashes)
    ip, reserved = package._local_p2p_ip(), set()
    package._write_profile(
        profile, rust_repo=source, incoming=incoming, rest_port=0, p2p_ip=ip,
        ed2k_port=package._available_unique_port(reserved, host=ip),
        kad_port=package._available_unique_port(reserved, host=ip, socket_type=socket.SOCK_DGRAM),
        runtime_server_endpoint=package._reserve_runtime_server_endpoint(reserved, ip), openapi_contract=contract,
    )
    proof.update(stage="receive", hash=digest.hex(), sizeBytes=size, initialRequests={})
    with _receiver(smoke, package, binary, profile, sha256, proof) as (process, url):
        with socket.socket() as listener:
            listener.bind((ip, package._available_unique_port(reserved, host=ip)))
            endpoint = listener.getsockname()
            listener.listen(1)
            _connect(package, url)
            link = ed2k_link_with_source(f"ed2k://|file|{NAME}|{size}|{digest.hex()}|/", *endpoint)
            job = proof["jobId"] = package._admit_direct_download(url, link, digest.hex())
            with _accept(listener) as stream:
                _serve(stream, seed, digest, hashes, interrupt=True, proof=proof["initialRequests"])
                proof["stage"] = "commit"
                proof["before"] = _checkpoint(package, url, profile, job, digest.hex(), size, (count,))
                if process.poll() is not None:
                    raise RuntimeError("Receiver exited before the forced interruption")
                proof.update(stage="interrupt", incompleteFragmentSentBytes=FRAGMENT,
                             interruptMethod="TerminateProcess" if os.name == "nt" else "SIGKILL")
                process.kill()
                code = proof["forcedExitCode"] = process.wait(timeout=10)
                if code != (1 if os.name == "nt" else -signal.SIGKILL):
                    raise RuntimeError("Expected abrupt termination of the owned receiver")
    storage = profile / "temp"
    proof["stage"] = "stored-bytes"
    path = package._verify_stored_partial(storage, job, payload, proof["before"])
    proof["verifiedBytesAfterKill"] = count * PART
    if damaged:
        _damage(path, profile, job)
        proof["damagedPart"] = 1
    proof["stage"] = "offline-reopen"
    # Reserve the original endpoint without listening. No provider can
    # contribute bytes while we inspect the reopened database and payload.
    with socket.socket() as listener:
        listener.bind(endpoint)
        with _receiver(smoke, package, binary, profile, sha256, proof) as (process, url):
            def checkpoint(counts):
                return _checkpoint(package, url, profile, job, digest.hex(), size, counts)

            after = proof["after"] = checkpoint((1, 2) if damaged else (1,))
            proof["operatorVerify"] = damaged and after["verifiedPartIndices"] == [0, 1]
            if proof["operatorVerify"]:
                proof["stage"] = "verify-damage"
                if package._download_action(url, "verify", job) != "accepted":
                    raise RuntimeError("Receiver did not recheck interrupted storage")
                after = proof["rechecked"] = checkpoint((1,))
            if package._verify_stored_partial(storage, job, payload, after) != path:
                raise RuntimeError("Recovery selected different job storage")
            proof.update(stage="resume", intactBytesBeforeReconnect=PART, providerOfflineAtReopen=True,
                         resumedRequests={})
            listener.listen(1)
            _connect(package, url)
            with _accept(listener) as stream:
                _serve(stream, seed, digest, hashes, interrupt=False, proof=proof["resumedRequests"],
                       salvage_events=(lambda: smoke.shutdown_events(profile)) if damaged else None)
            proof["stage"] = "delivery"
            delivered = package._wait_for_download_delivery(
                url, job, digest.hex(), incoming=incoming, expected_size=size, expected_sha256=payload["sha256"],
            )
            proof["deliveredSha256"] = delivered["deliveredSha256"]
            proof["seedSha256"] = payload["sha256"]
            proof["stage"] = "cleanup"
            package._graceful_shutdown(url, process)
            if (profile / smoke.LISTENER_RECEIPT).exists():
                raise RuntimeError("Receiver left a listener after normal shutdown")
    proof.update(stage="complete", cleanupExitCode=process.returncode, status="passed")


def qualify(smoke, binary: Path, sha256: str, source: Path, output: Path, contract: Path | None, result: dict):
    """Keep this forced interruption distinct from graceful and upgrade evidence."""
    output.mkdir()
    package = load_script_module("crash_package", "smoke-rust-release-package.py")
    for damaged in (False, True):
        proof = {"stage": "prepare", "status": "failed", "damageControl": damaged}
        result["cases"].append(proof)
        _case(smoke, package, binary, sha256, source, output / ("damage" if damaged else "intact"), contract, proof)
    result["status"] = "passed"
