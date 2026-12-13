"""Offline stock hash import and native file-binding evidence."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sqlite3
import stat
import subprocess
import sys
import tempfile
import time
import unicodedata
from contextlib import ExitStack, closing
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath

from . import emule_profile_export
from .live_dependencies import sha256_file
from .paths import get_workspace_output_root
from . import mfc_known_met, rust_native_fingerprint
from .rust_metadata import RUST_PROFILE_METADATA_FILE


def run_json(command: list[str], timeout: int) -> dict:
    """Run an offline product command and parse its JSON result."""
    completed = subprocess.run(command, capture_output=True, text=True, timeout=timeout, check=False)
    if completed.returncode:
        raise RuntimeError(f"offline command failed ({completed.returncode}): {completed.stderr.strip()}")
    return json.loads(completed.stdout)


def measure_import_test(binary: Path, case: str, scratch: Path, timeout: int, heaptrace: Path | None) -> dict:
    """Measure one isolated importer regression without mixing test processes."""
    cases = {
        "maximum-geometry": "maximum_archive_geometry_does_not_hide_recovery_on_either_side_of_a_rejection",
        "100k": "sqlite_import_streams_100k_aliases_without_payload_paths",
    }
    command = [str(binary.resolve(strict=True)), f"profile_import::tests::{cases[case]}", "--exact", "--nocapture"]
    if os.name != "nt" and sys.platform != "linux":
        raise ValueError("Importer memory measurements require Windows or Linux")
    if heaptrace is not None:
        if sys.platform != "linux":
            raise ValueError("Heaptrack requires native Linux")
        command = ["heaptrack", "-o", str(heaptrace.resolve()), *command]
    with tempfile.TemporaryDirectory(dir=scratch) as owned_scratch:
        environment = {**os.environ, "TMPDIR": owned_scratch, "TMP": owned_scratch, "TEMP": owned_scratch}
        if os.name == "nt":
            from . import live_process_monitor as monitor
            started = time.monotonic()
            peak = 0.0
            with tempfile.TemporaryFile(mode="w+", encoding="utf-8", dir=owned_scratch) as output:
                with subprocess.Popen(command, env=environment, stdout=output, stderr=subprocess.STDOUT) as process:
                    handle = monitor.open_process(process.pid)
                    try:
                        while process.poll() is None:
                            try:
                                sample = monitor.sample_process_metrics(handle=handle, started_monotonic=started,
                                                                       last_sample_monotonic=None, last_cpu_seconds=None)
                                peak = max(peak, sample["peak_working_set_mb"])
                            except OSError:
                                if process.poll() is None:
                                    raise
                            if time.monotonic() - started > timeout:
                                raise subprocess.TimeoutExpired(command, timeout)
                            monitor.wait_for_process_exit(handle, 0.02)
                    finally:
                        monitor.close_handle(handle)
                        if process.poll() is None:
                            process.kill()
                    output.seek(0)
                    test_output = output.read()
                exit_code = process.returncode
        else:
            import resource
            completed = subprocess.run(command, env=environment, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                       text=True, timeout=timeout, check=False)
            test_output, exit_code = completed.stdout, completed.returncode
            peak = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss / 1024
    if exit_code or "1 passed; 0 failed" not in test_output or peak <= 0:
        raise RuntimeError(f"isolated import test did not pass with memory evidence: {test_output}")
    return {"case": case, "binarySha256": sha256_file(binary), "peakRssMiB": round(peak, 1),
            "heaptrack": heaptrace is not None, "testOutput": test_output}


def open_profile_snapshot(profile: Path) -> sqlite3.Connection:
    """Open a closed profile without creating cross-platform WAL/shm files."""
    database = profile / RUST_PROFILE_METADATA_FILE
    if not database.is_file():
        raise FileNotFoundError(database)
    wal = database.with_name(database.name + "-wal")
    if wal.exists() and wal.stat().st_size:
        raise RuntimeError("profile still has uncheckpointed WAL data")
    return sqlite3.connect(database.as_uri() + "?mode=ro&immutable=1", uri=True)


def profile_counts(profile: Path) -> dict[str, int]:
    """Read durable hash counts after the offline process has closed SQLite."""
    with closing(open_profile_snapshot(profile)) as connection:
        counts = {
            table: connection.execute(f"SELECT count(*) FROM {table}").fetchone()[0]
            for table in (
                "known_files", "verified_local_content",
                "verified_local_md4_hashes", "verified_local_aich_hashes", "local_file_instances",
                "download_jobs", "shared_directory_roots",
                "aich_recovery_sets", "aich_recovery_parts",
            )
        }
        counts["download_history"] = connection.execute(
            "SELECT count(*) FROM download_content_verifications"
        ).fetchone()[0]
        return counts


def _rows_digest(rows) -> bytes:
    """Fingerprint ordered metadata rows while retaining only one row in memory."""
    digest = hashlib.sha256()
    for row in rows:
        digest.update(json.dumps([value.hex() if isinstance(value, bytes) else value for value in row],
                                 separators=(",", ":")).encode("utf-8") + b"\n")
    return digest.digest()


def _content_digest(connection, content_id: int) -> bytes:
    header = connection.execute(
        """SELECT f.size_bytes, f.aich_root, c.aich_root_verified
           FROM known_files f JOIN verified_local_content c ON c.known_file_id = f.id
           WHERE f.id = ?""", (content_id,),
    ).fetchone()
    hashes = [header]
    # Each child collection contributes its own fixed-size digest, including
    # indices, so missing/reordered hashes cannot resemble an unchanged record.
    for table, column in (("verified_local_md4_hashes", "md4_hash"), ("verified_local_aich_hashes", "aich_hash")):
        hashes.append((_rows_digest(connection.execute(f"SELECT part_index,{column} FROM {table} WHERE known_file_id=? ORDER BY part_index", (content_id,))),))
    return _rows_digest(hashes)


def _recovery_digest(connection, root: bytes, size: int) -> bytes:
    return _rows_digest(connection.execute("SELECT part_index,leaves,part_root FROM aich_recovery_parts WHERE root=? AND size_bytes=? ORDER BY part_index", (root, size)))


def capture_import_baseline(profile: Path, exchange: Path, destination: Path, *,
                            expected_schema_version: int | None = None) -> dict[str, int]:
    """Retain bounded-memory preservation evidence outside the live profile DB.

    Only digests are retained for content/tree metadata; no payload is opened.
    Recovery fingerprints are limited to sets present in the incoming archive.
    """
    result = {"contentRecords": 0, "pathBindings": 0, "recoverySets": 0}
    with closing(sqlite3.connect(destination)) as baseline:
        baseline.executescript("CREATE TABLE content(file_hash BLOB PRIMARY KEY,signature BLOB); CREATE TABLE bindings(platform TEXT,native_path BLOB,signature BLOB,PRIMARY KEY(platform,native_path)); CREATE TABLE recovery(root BLOB,size_bytes INTEGER,signature BLOB,PRIMARY KEY(root,size_bytes));")
        if expected_schema_version is None and not (profile / RUST_PROFILE_METADATA_FILE).exists():
            return result
        with closing(open_profile_snapshot(profile)) as target:
            if expected_schema_version is not None:
                markers = target.execute("SELECT schema_id,schema_version FROM metadata_schema LIMIT 2").fetchall()
                if markers != [("emulebb.metadata", expected_schema_version)]:
                    raise RuntimeError("profile does not have the prepared metadata schema")
            target.execute("ATTACH DATABASE ? AS exchange", (exchange.as_uri() + "?mode=ro&immutable=1",))
            for content_id, file_hash in target.execute("SELECT known_file_id,ed2k_hash FROM verified_local_content JOIN known_files ON known_files.id=known_file_id"):
                baseline.execute("INSERT INTO content VALUES (?,?)", (file_hash, _content_digest(target, content_id)))
                result["contentRecords"] += 1
            for row in target.execute("SELECT p.platform,p.native_path,i.size_bytes,i.verified_fingerprint,f.ed2k_hash FROM local_file_instances i JOIN local_paths p ON p.id=i.path_id JOIN known_files f ON f.id=i.known_file_id"):
                baseline.execute("INSERT INTO bindings VALUES (?,?,?)", (row[0], row[1], _rows_digest([row])))
                result["pathBindings"] += 1
            for root, size in target.execute("SELECT r.root,r.size_bytes FROM aich_recovery_sets r JOIN exchange.recovery_sets e ON e.root=r.root AND e.size_bytes=r.size_bytes"):
                baseline.execute("INSERT INTO recovery VALUES (?,?,?)", (root, size, _recovery_digest(target, root, size)))
                result["recoverySets"] += 1
        baseline.commit()
    return result


def _unchanged_content(target, baseline, content_id: int, file_hash: bytes) -> bool:
    if baseline is None:
        return False
    before = baseline.execute("SELECT signature FROM content WHERE file_hash=?", (file_hash,)).fetchone()
    return before is not None and before[0] == _content_digest(target, content_id)


def _unchanged_binding(target, baseline, row, content_id: int) -> bool:
    if baseline is None:
        return False
    before = baseline.execute("SELECT signature FROM bindings WHERE platform=? AND native_path=?", row[:2]).fetchone()
    return (before is not None and before[0] == _rows_digest([row])
            and _unchanged_content(target, baseline, content_id, row[4]))


def _validate_record_hashes(target, record, md4, aich, row) -> tuple[int, int]:
    if record["aichRoot"] and (row[1] or None) != record["aichRoot"].lower():
        raise RuntimeError("imported hashset differs from the export")
    counts = []
    for table, column, expected in (("verified_local_md4_hashes", "md4_hash", md4), ("verified_local_aich_hashes", "aich_hash", aich)):
        hashes = [r[0] for r in target.execute(f"SELECT {column} FROM {table} WHERE known_file_id=? ORDER BY part_index", (row[0],))]
        if column == "aich_hash" and not expected:
            if not record["aichRoot"]:
                counts.append(len(hashes))
                continue
            if hashes:
                recovered = [r[0] for r in target.execute("SELECT part_root FROM aich_recovery_parts WHERE root=? AND size_bytes=? ORDER BY part_index", (bytes.fromhex(record["aichRoot"]), record["fileSize"]))]
                if recovered != hashes:
                    raise RuntimeError("enriched AICH part hashes differ from recovery cache")
                expected = b"".join(recovered)
        if b"".join(hashes) != expected:
            raise RuntimeError("imported hashset differs from the export")
        counts.append(len(hashes))
    return tuple(counts)


def validate_imported_hashes(profile: Path, exchange: Path, *, rejected_recovery_sets: int = 0,
                             baseline: Path | None = None) -> dict[str, int]:
    """Verify accepted hashes and prove rejected preexisting metadata unchanged."""
    if type(rejected_recovery_sets) is not int or rejected_recovery_sets < 0:
        raise ValueError("rejected recovery count must be a nonnegative integer")
    result = {"verifiedImportedRecords":0,"verifiedMd4Parts":0,"verifiedAichParts":0,"verifiedRecoverySets":0,"verifiedRecoveryParts":0,"unavailableRecoverySets":0,
              "preservedConflictingRecords":0,"retainedExistingRecoverySets":0}
    with ExitStack() as resources, closing(open_profile_snapshot(profile)) as target, closing(sqlite3.connect(exchange.as_uri()+"?mode=ro&immutable=1",uri=True)) as source:
        previous = resources.enter_context(closing(sqlite3.connect(baseline.as_uri()+"?mode=ro&immutable=1",uri=True))) if baseline else None
        for record,md4,aich in source.execute("SELECT record,md4,aich FROM known_files ORDER BY id"):
            record=json.loads(record)
            row = target.execute(
                """SELECT c.known_file_id,
                          CASE WHEN c.aich_root_verified = 1 THEN lower(hex(f.aich_root)) END
                   FROM verified_local_content c JOIN known_files f ON f.id = c.known_file_id
                   WHERE f.ed2k_hash = ? AND f.size_bytes = ?""",
                (bytes.fromhex(record["fileHash"]), record["fileSize"]),
            ).fetchone()
            if row is None:
                if previous is not None and previous.execute("SELECT 1 FROM content WHERE file_hash=?", (bytes.fromhex(record["fileHash"]),)).fetchone():
                    existing = target.execute("SELECT c.known_file_id FROM verified_local_content c JOIN known_files f ON f.id=c.known_file_id WHERE f.ed2k_hash=?", (bytes.fromhex(record["fileHash"]),)).fetchone()
                    if existing is None or not _unchanged_content(target, previous, existing[0], bytes.fromhex(record["fileHash"])):
                        raise RuntimeError("preexisting verified content disappeared or changed size during import")
                continue
            try:
                md4_count, aich_count = _validate_record_hashes(target, record, md4, aich, row)
            except RuntimeError:
                # WHY: a source conflict is not corruption of accepted data.
                # Independently prove exact preservation, never waive by count.
                if not _unchanged_content(target, previous, row[0], bytes.fromhex(record["fileHash"])):
                    raise
                result["preservedConflictingRecords"] += 1
                continue
            result["verifiedMd4Parts"] += md4_count
            result["verifiedAichParts"] += aich_count
            result["verifiedImportedRecords"]+=1
        for root,size in source.execute("SELECT root,size_bytes FROM recovery_sets"):
            if target.execute(
                """SELECT 1 FROM verified_local_content c JOIN known_files f ON f.id = c.known_file_id
                   WHERE c.aich_root_verified = 1 AND f.aich_root = ? AND f.size_bytes = ? LIMIT 1""",
                (root, size),
            ).fetchone() is None:
                continue
            present = target.execute("SELECT 1 FROM aich_recovery_sets WHERE root=? AND size_bytes=?", (root,size)).fetchone()
            target_count = target.execute("SELECT count(*) FROM aich_recovery_parts WHERE root=? AND size_bytes=?", (root,size)).fetchone()[0]
            if present is None:
                if target_count:
                    raise RuntimeError("absent recovery set has partial imported leaves")
                if previous is not None and previous.execute("SELECT 1 FROM recovery WHERE root=? AND size_bytes=?", (root, size)).fetchone():
                    raise RuntimeError("preexisting AICH recovery set disappeared during import")
                result["unavailableRecoverySets"] += 1
                continue
            if target_count != (size + 9_727_999) // 9_728_000:
                raise RuntimeError("imported AICH recovery set is partial or has extra parts")
            for index, length in target.execute("SELECT part_index,length(leaves) FROM aich_recovery_parts WHERE root=? AND size_bytes=? ORDER BY part_index", (root, size)):
                expected_length = (min(size-index*9_728_000,9_728_000)+184_319)//184_320*20
                if index < 0 or index >= target_count or length != expected_length:
                    raise RuntimeError("imported AICH recovery set has invalid part geometry")
            source_count = source.execute("SELECT count(*) FROM recovery_parts WHERE root=? AND size_bytes=?", (root,size)).fetchone()[0]
            differs = source_count != target_count
            for index,leaves in source.execute("SELECT part_index,leaves FROM recovery_parts WHERE root=? AND size_bytes=? ORDER BY part_index",(root,size)):
                row=target.execute("SELECT leaves FROM aich_recovery_parts WHERE root=? AND size_bytes=? AND part_index=?",(root,size,index)).fetchone()
                if row is None or row[0]!=leaves:
                    differs = True
            if differs:
                before = previous.execute("SELECT signature FROM recovery WHERE root=? AND size_bytes=?", (root, size)).fetchone() if previous else None
                if before is None or before[0] != _recovery_digest(target, root, size):
                    raise RuntimeError("imported AICH recovery leaves differ from the export")
                result["retainedExistingRecoverySets"] += 1
                continue
            result["verifiedRecoveryParts"] += target_count
            result["verifiedRecoverySets"]+=1
        # WHY: optional-cache rejection must not abort valid MD4 import,
        # but a rejection count must never excuse partial or altered accepted sets.
        if result["unavailableRecoverySets"] + result["retainedExistingRecoverySets"] != rejected_recovery_sets:
            raise RuntimeError("missing AICH recovery sets do not match reported rejections")
    return result


def mount_argument(value: str) -> tuple[str, str]:
    """Parse an explicit WSL host directory to container directory mapping."""
    source, separator, target = value.partition("=")
    if not separator or not source.startswith("/") or not target.startswith("/"):
        raise argparse.ArgumentTypeError("mount must be /host/path=/container/path")
    return source, target


def validate_stock_records(profile: Path, config: Path, exchange: Path | None = None) -> dict[str, int]:
    """Check stock records against the retained archive, never native staging tables."""
    if exchange is None:
        raise ValueError("stock validation requires the retained exchange archive")
    result = {"verifiedStockRecords": 0, "verifiedStockMd4Parts": 0}
    with closing(sqlite3.connect(exchange.as_uri()+"?mode=ro&immutable=1",uri=True)) as source:
        for entry in mfc_known_met.iter_known_met(config / "known.met"):
            if not entry.name or not entry.size_bytes or len(entry.md4_hashset) != mfc_known_met.expected_md4_hash_count(entry.size_bytes):
                continue
            row=source.execute("SELECT md4,record FROM known_files WHERE json_extract(record,'$.fileHash')=? AND json_extract(record,'$.displayName')=? AND json_extract(record,'$.fileSize')=? AND json_extract(record,'$.modifiedS')=?",(entry.ed2k_hash,entry.name,entry.size_bytes,entry.modified_s)).fetchone()
            if row is None or row[0] != bytes.fromhex(''.join(entry.md4_hashset)) or json.loads(row[1])["aichRoot"] != entry.aich_root:
                raise RuntimeError("stock record differs from portable archive")
            result["verifiedStockRecords"] += 1
            result["verifiedStockMd4Parts"] += len(entry.md4_hashset)
    return result


def source_path_for_binding(platform: str, native: bytes,
                            mappings: tuple[emule_profile_export.PathMapping, ...]) -> Path:
    """Decode native path bytes and reverse explicit container mappings by boundary."""
    if platform == "windows":
        return Path(mfc_known_met.normal_windows_display_path(native.decode("utf-16-le", "surrogatepass")))
    if platform != "unix":
        raise RuntimeError("unsupported native path platform in import audit")
    path = PurePosixPath(native.decode("utf-8", "surrogateescape"))
    if not path.is_absolute() or ".." in path.parts:
        raise RuntimeError("invalid native path in import audit")
    for mapping in sorted(mappings, key=lambda item: len(PurePosixPath(item.target).parts), reverse=True):
        try:
            relative = path.relative_to(PurePosixPath(mapping.target))
        except ValueError:
            continue
        return Path(mapping.source).joinpath(*relative.parts)
    raise RuntimeError("native path has no explicit source mapping")


def _index_stock_names_for_binding_audit(source):
    source.create_function("nfc", 1, lambda name: unicodedata.normalize("NFC", name), deterministic=True)
    source.executescript("""
        CREATE TEMP TABLE binding_names AS
        SELECT id, json_extract(record,'$.displayName') AS spelling,
               nfc(json_extract(record,'$.displayName')) AS canonical,
               json_extract(record,'$.fileSize') AS size_bytes,
               json_extract(record,'$.modifiedS') AS modified_s,
               lower(json_extract(record,'$.fileHash')) AS file_hash,
               lower(json_extract(record,'$.aichRoot')) AS aich_root
        FROM known_files;
        CREATE INDEX binding_names_exact ON binding_names(spelling,size_bytes,modified_s);
        CREATE INDEX binding_names_canonical ON binding_names(canonical,size_bytes,modified_s);
    """)


def _audit_stock_binding_name(source, name, size, modified, record):
    spelling = record["displayName"]
    canonical = unicodedata.normalize("NFC", name)
    exact = name == spelling
    if (record["fileSize"] != size or record["modifiedS"] != modified
            or not exact and unicodedata.normalize("NFC", spelling) != canonical):
        raise RuntimeError("native binding has no unambiguous stock identity match")
    if not exact and source.execute(
        "SELECT 1 FROM binding_names WHERE spelling=? AND size_bytes=? AND modified_s=? LIMIT 1",
        (name, size, modified),
    ).fetchone():
        raise RuntimeError("native binding has no unambiguous stock identity match")
    column, key = ("spelling", name) if exact else ("canonical", canonical)
    identities, roots = source.execute(
        f"""SELECT count(DISTINCT file_hash), count(DISTINCT aich_root)
            FROM binding_names WHERE {column}=? AND size_bytes=? AND modified_s=?""",
        (key, size, modified),
    ).fetchone()
    if identities != 1 or roots > 1:
        raise RuntimeError("native binding has no unambiguous stock identity match")
    return exact


def _linked_archive_record(source, platform, native):
    if platform == "windows":
        spelling = native.decode("utf-16-le", "surrogatepass")
        keys = (spelling, mfc_known_met.normal_windows_display_path(spelling))
    else:
        keys = (native.decode("utf-8", "surrogateescape"),)
    for key in dict.fromkeys(keys):
        record = source.execute(
            "SELECT k.record,k.md4,k.aich FROM file_paths p JOIN known_files k ON k.id=p.known_file_id WHERE p.path=?",
            (key,),
        ).fetchone()
        if record is not None:
            return record
    return None


def validate_native_bindings(profile: Path, job: emule_profile_export.ExportJob, *,
                             host_mappings: tuple[emule_profile_export.PathMapping, ...] | None = None,
                             exchange: Path | None = None, allow_unrelated: bool = False,
                             conflicting_paths: int = 0, baseline: Path | None = None) -> dict[str, int]:
    """Independently check every accepted path, stock match, and native hashset.

    Files are only stat-ed; Windows file-ID checks open handles without reading
    payload bytes. Follow the archive's explicit path link and independently
    check the filename, native fingerprint, and competing stock identities.
    """
    config = emule_profile_export.resolve_emule_config_dir(job.source_profile)
    flavor = emule_profile_export.detect_profile_flavor(config)
    roots = [Path(r.path) for r in emule_profile_export.discover_shared_roots(config, flavor)]
    if host_mappings is not None:
        roots = [Path(emule_profile_export.map_shared_root(str(r), job)) if job.target_platform == "windows"
                 else source_path_for_binding("unix", emule_profile_export.map_shared_root(str(r), job).encode(), host_mappings)
                 for r in roots]
    result = {"verifiedPathBindings": 0, "verifiedNativeMd4Parts": 0,
              "verifiedNativeAichParts": 0, "verifiedWindowsFingerprints": 0,
              "verifiedRemappedPaths": 0, "verifiedExactPathBindings": 0,
              "verifiedNormalizedPathBindings": 0}
    if exchange is None:
        exchange = job.output_manifest
    untouched = skipped_conflicts = 0
    with ExitStack() as resources, closing(open_profile_snapshot(profile)) as target, closing(sqlite3.connect(exchange.as_uri()+"?mode=ro&immutable=1",uri=True)) as source:
        previous = resources.enter_context(closing(sqlite3.connect(baseline.as_uri()+"?mode=ro&immutable=1",uri=True))) if baseline else None
        _index_stock_names_for_binding_audit(source)
        rows = target.execute(
            "SELECT p.platform,p.native_path,i.size_bytes,i.verified_fingerprint,"
            "k.id,k.ed2k_hash,k.size_bytes,k.aich_root,CASE WHEN c.aich_root_verified=1 THEN k.aich_root END "
            "FROM local_file_instances i JOIN local_paths p ON p.id=i.path_id "
            "JOIN known_files k ON k.id=i.known_file_id "
            "JOIN verified_local_content c ON c.known_file_id=k.id"
        )
        for platform, native, size, stored, content_id, file_hash, content_size, root, verified_root in rows:
            candidate = _linked_archive_record(source, platform, native)
            if candidate is None:
                if allow_unrelated:
                    untouched += 1
                    continue
                raise RuntimeError("native binding has no unambiguous stock identity match")
            record = json.loads(candidate[0])
            if allow_unrelated:
                differs = (bytes.fromhex(record["fileHash"]) != file_hash or record["fileSize"] != content_size
                           or bool(record["aichRoot"] and root != bytes.fromhex(record["aichRoot"])))
                if skipped_conflicts < conflicting_paths:
                    try:
                        _validate_record_hashes(target, record, candidate[1], candidate[2], (content_id, verified_root.hex() if verified_root else None))
                    except RuntimeError:
                        differs = True
                if differs and conflicting_paths:
                    if not _unchanged_binding(target, previous, (platform, native, size, stored, file_hash), content_id):
                        raise RuntimeError("conflicting native binding lacks unchanged pre-import evidence")
                    skipped_conflicts += 1
                    continue
            path = source_path_for_binding(platform, native, host_mappings if host_mappings is not None else job.path_mappings)
            if not any(path.is_relative_to(parent) for parent in roots):
                raise RuntimeError("native binding is outside the stock shared roots")
            current = path.stat()
            fingerprint = rust_native_fingerprint.decode_fingerprint(stored)
            if (not stat.S_ISREG(current.st_mode) or size != current.st_size or content_size != size
                    or fingerprint.size_bytes != size
                    or (fingerprint.modified.seconds, fingerprint.modified.nanoseconds)
                    != divmod(current.st_mtime_ns, 1_000_000_000)):
                raise RuntimeError("native binding fingerprint differs from the current source file")
            if platform == "windows":
                if os.name != "nt":
                    raise RuntimeError("Windows file-ID validation requires Windows")
                if rust_native_fingerprint.windows_native_fingerprint(path) != fingerprint:
                    raise RuntimeError("native Windows file identity differs from the source file")
                result["verifiedWindowsFingerprints"] += 1
            else:
                if fingerprint.identity_kind != rust_native_fingerprint.IDENTITY_UNIX:
                    raise RuntimeError("native binding fingerprint belongs to another platform")
                result["verifiedRemappedPaths"] += 1
            exact = _audit_stock_binding_name(source, path.name, size, current.st_mtime_ns // 1_000_000_000, record)
            expected_hash = bytes.fromhex(record["fileHash"])
            expected_root = bytes.fromhex(record["aichRoot"]) if record["aichRoot"] else None
            if file_hash != expected_hash or (expected_root is not None and (root != expected_root or verified_root != expected_root)):
                raise RuntimeError("native content identity differs from the matched stock record")
            try:
                md4_count, aich_count = _validate_record_hashes(
                    target, record, candidate[1], candidate[2], (content_id, verified_root.hex() if verified_root else None),
                )
            except RuntimeError as error:
                raise RuntimeError("native content hashset differs from the matched stock record") from error
            result["verifiedNativeMd4Parts"] += md4_count
            result["verifiedNativeAichParts"] += aich_count
            counter = "verifiedExactPathBindings" if exact else "verifiedNormalizedPathBindings"
            result[counter] += 1
            result["verifiedPathBindings"] += 1
        if skipped_conflicts != conflicting_paths:
            raise RuntimeError("live binding conflicts differ from the import report")
        result["preservedConflictingBindings"] = skipped_conflicts
        if result["verifiedPathBindings"] + untouched + skipped_conflicts != target.execute("SELECT count(*) FROM local_file_instances").fetchone()[0]:
            raise RuntimeError("native bindings contain content without verified hash metadata")
    return result


def prepare_windows_mounts(wsl: list[str], job: emule_profile_export.ExportJob,
                          mounts: list[tuple[str, str]], cleanup: ExitStack) -> None:
    """Temporarily mount missing Windows volumes read-only for the Docker audit."""
    for host, target in mounts:
        source = next((mapping.source for mapping in job.path_mappings if mapping.target == target), None)
        if source is None or not Path(source).is_dir():
            raise ValueError(f"no accessible Windows source mapping for {target}")
        if subprocess.run(wsl + ["mountpoint", "-q", host], check=False).returncode == 0:
            continue
        # Ordinary drive paths are already visible through WSL automounts.
        if host.startswith("/mnt/") and len(host.split("/")[2]) == 1:
            continue
        root_wsl = wsl[:-1] + ["-u", "root", "--"]
        subprocess.run(root_wsl + ["mkdir", "-p", host], check=True)
        subprocess.run(root_wsl + ["mount", "-t", "drvfs", "-o", "ro", Path(source).as_posix(), host], check=True)
        cleanup.callback(subprocess.run, root_wsl + ["umount", host], check=True)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--create-fixture", type=Path, help="Create a fresh synthetic profile from standard MD4 test vectors and exit")
    parser.add_argument("--fixture-flavor", choices=("stock", "mfc"), default="stock",
                        help="Select stock shares or eMuleBB MFC monitored shares for --create-fixture")
    parser.add_argument("--config", type=Path)
    parser.add_argument("--profile", help="Windows path, or WSL path with --image")
    parser.add_argument("--image", help="Use isolated network-none Docker containers in WSL")
    parser.add_argument("--wsl-distro", default="Ubuntu")
    parser.add_argument("--mount", action="append", type=mount_argument, default=[])
    parser.add_argument("--prepare-windows-mounts", action="store_true",
                        help="Temporarily mount missing mapped Windows volumes read-only")
    parser.add_argument("--binary", type=Path)
    parser.add_argument("--measure-import-test", choices=("maximum-geometry", "100k"),
                        help="Measure one exact daemon unit test from --binary")
    parser.add_argument("--scratch", type=Path, help="Owned test scratch directory for memory measurements")
    parser.add_argument("--heaptrace", type=Path, help="Capture Linux allocation stacks for the selected test")
    parser.add_argument("--timeout", type=int, default=7200)
    args = parser.parse_args(argv)
    if args.measure_import_test:
        if args.binary is None or args.scratch is None:
            parser.error("--measure-import-test requires --binary and --scratch")
        print(json.dumps(measure_import_test(args.binary, args.measure_import_test, args.scratch,
                                            args.timeout, args.heaptrace), indent=2))
        return 0
    if args.create_fixture:
        print(json.dumps(create_import_fixture(args.create_fixture, flavor=args.fixture_flavor), indent=2))
        return 0
    if args.config is None or args.profile is None:
        parser.error("--config and --profile are required for an import audit")
    started = time.monotonic()
    output = get_workspace_output_root()
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    report_root = output / "reports" / "stock-hash-import" / ("docker" if args.image else "windows") / stamp
    job = emule_profile_export.load_export_job(args.config)
    if not args.image:
        job = replace(job, target_platform="windows", path_mappings=())
    from .profile_exchange import write_exchange
    report_root.mkdir(parents=True, exist_ok=False)
    manifest_path = report_root / "profile-import.sqlite"
    manifest=write_exchange(replace(job,output_manifest=manifest_path))
    hash_manifest_path=report_root/"portable-hashes.sqlite"
    write_exchange(replace(job,output_manifest=hash_manifest_path,target_platform="windows" if args.image else "unix"),hashes_only=True)
    archives = (manifest_path, hash_manifest_path)
    archive_hashes = {path.name: sha256_file(path) for path in archives}

    wsl = ["wsl.exe", "-d", args.wsl_distro, "--"]
    if args.image:
        if not args.profile.startswith("/"):
            raise ValueError("Docker profile must be an absolute WSL path")
        if manifest["targetPlatform"] != "unix":
            raise ValueError("Docker requires a Linux-target export job")
        windows_profile = subprocess.check_output(wsl + ["wslpath", "-w", args.profile], text=True).strip()
        profile = Path(windows_profile)
        profile.mkdir(parents=True, exist_ok=True)
        manifest_wsl = subprocess.check_output(wsl + ["wslpath", "-a", "-u", manifest_path.as_posix()], text=True).strip()
        hashes_wsl = subprocess.check_output(wsl + ["wslpath", "-a", "-u", hash_manifest_path.as_posix()], text=True).strip()
        # Each invocation creates and removes a distinct container. Data mounts
        # are read-only; the image init and all network startup are bypassed.
        prefix = wsl + ["docker", "run", "--rm", "--network", "none", "--no-healthcheck", "--user", "1000:1000",
                        "--entrypoint", "/usr/lib/emulebb-rust/emulebb-rust",
                        "--mount", f"type=bind,src={args.profile},dst=/profile",
                        "--mount", f"type=bind,src={manifest_wsl},dst=/import.sqlite,readonly",
                        "--mount", f"type=bind,src={hashes_wsl},dst=/hashes.sqlite,readonly"]
        for source, target in args.mount:
            prefix += ["--mount", f"type=bind,src={source},dst={target},readonly"]
        prefix += [args.image, "--profile", "/profile"]
        import_path = "/import.sqlite"
        hashes_path = "/hashes.sqlite"
    else:
        if os.name != "nt":
            raise RuntimeError("native audit requires Windows; use --image for Docker")
        profile = Path(args.profile).resolve()
        binary = args.binary or output / "tools" / "emulebb-rust" / "bin" / "emulebb-rust.exe"
        if not binary.is_file():
            raise FileNotFoundError(binary)
        prefix = [str(binary), "--profile", str(profile)]
        import_path = str(manifest_path)
        hashes_path = str(hash_manifest_path)

    report = {
        "schema": "emulebb.stock-hash-import-audit.v1",
        "target": "docker" if args.image else "windows",
        "image": args.image,
        "profile": str(profile),
        "manifest": str(manifest_path),
        "archiveSha256": archive_hashes,
        "export": manifest["summary"],
        "networkStarted": False,
    }
    report_path = report_root / "summary.json"
    cleanup = ExitStack()
    try:
        if args.image and profile.resolve().is_relative_to(output.resolve()):
            # Reuse the harness's metadata-enabled output view so Linux can
            # enforce private settings permissions without moving generated data
            # outside the inherited workspace output root.
            from .rust_upload_soak import mount_wsl_output_with_metadata, unmount_wsl_output, wsl_metadata_path
            metadata_mount = mount_wsl_output_with_metadata(stamp, profile, distribution=args.wsl_distro)
            cleanup.callback(unmount_wsl_output, metadata_mount, distribution=args.wsl_distro)
            profile_mount = f"type=bind,src={args.profile},dst=/profile"
            prefix[prefix.index(profile_mount)] = f"type=bind,src={wsl_metadata_path(metadata_mount, profile)},dst=/profile"
        if args.prepare_windows_mounts:
            if not args.image:
                raise ValueError("--prepare-windows-mounts requires --image")
            prepare_windows_mounts(wsl, job, args.mount, cleanup)
        report["import"] = run_json(prefix + ["import", "profile", import_path], args.timeout)
        report["hashValidation"] = validate_imported_hashes(profile, manifest_path)
        report["stockValidation"] = validate_stock_records(
            profile, emule_profile_export.resolve_emule_config_dir(job.source_profile), manifest_path,
        )
        report["firstCounts"] = profile_counts(profile)
        report["firstBindingValidation"] = validate_native_bindings(profile, job, exchange=manifest_path)
        report["hashOnlyReimport"] = run_json(
            prefix + ["import", "profile", "--hashes-only", hashes_path], args.timeout,
        )
        report["secondCounts"] = profile_counts(profile)
        report["secondHashValidation"] = validate_imported_hashes(profile, manifest_path)
        report["secondBindingValidation"] = validate_native_bindings(profile, job, exchange=manifest_path)
        if report["hashValidation"] != report["secondHashValidation"]:
            raise RuntimeError("hash validation changed across the hash-only reimport")
        if report["firstBindingValidation"] != report["secondBindingValidation"]:
            raise RuntimeError("native bindings changed across the hash-only reimport")
        if report["firstCounts"] != report["secondCounts"]:
            raise RuntimeError("durable hash counts changed on the repeated offline pass")
        if report["firstBindingValidation"]["verifiedPathBindings"] == 0:
            raise RuntimeError("no imported hashes were bound to target files")
        report["archivesUnchanged"] = {path.name: sha256_file(path) for path in archives} == archive_hashes
        if not report["archivesUnchanged"]:
            raise RuntimeError("offline import modified an input archive")
        report["passed"] = True
    except Exception as error:
        report["passed"] = False
        report["error"] = str(error)
        raise
    finally:
        try:
            cleanup.close()
        finally:
            report["elapsedSeconds"] = round(time.monotonic() - started, 3)
            report_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
            print(json.dumps({"report": str(report_path), **report}, indent=2))
    return 0


def create_import_fixture(root: Path, *, output_root: Path | None = None, flavor: str = "stock") -> dict:
    """Create an isolated stock or MFC profile from RFC 1320 MD4 vectors."""
    if flavor not in {"stock", "mfc"}:
        raise ValueError("Select the stock or MFC fixture flavor")
    import base64
    import hashlib
    import struct
    from .ini import write_utf16_ini_text
    from . import mfc_known_met as known
    root=root.resolve()
    boundary = (output_root if output_root is not None else get_workspace_output_root()).resolve()
    if not root.is_relative_to(boundary):
        raise ValueError("synthetic import fixtures must remain under the workspace output root")
    if root.exists() and any(root.iterdir()):
        raise ValueError("synthetic fixture target must be new or empty")
    config = root / flavor / "config"
    config.mkdir(parents=True)
    shared = root / "shared"
    shared.mkdir()
    incoming = shared
    monitored = root / "monitored" if flavor == "mfc" else None
    if monitored is not None:
        monitored.mkdir()
        incoming = root / "incoming"
        incoming.mkdir()
    vectors=[(b"a","bde52cb31de33e46245e05fbdbd6fb24"),(b"abc","a448017aaf21d8525fc10ae87aa6729d"),(b"message digest","d9130a8164549fe818874806e1c7014b"),(b"a","bde52cb31de33e46245e05fbdbd6fb24")]
    records=[]
    recovery=bytearray(b"\x02")
    timestamp=1_700_000_000
    for index,(payload,md4) in enumerate(vectors):
        name=f"Sample-{index}-caf\u00e9-\u6f22.bin" if index==3 else f"Sample-{index}.bin"
        path = (monitored if monitored is not None and index == 3 else shared) / name
        path.write_bytes(payload)
        os.utime(path,(timestamp,timestamp))
        master=hashlib.sha1(payload).digest()
        def string_tag(identifier,value):
            raw=value.encode("utf-8")
            if not value.isascii():
                raw=b"\xef\xbb\xbf"+raw
            return bytes([known.TAGTYPE_STRING])+struct.pack("<H",1)+bytes([identifier])+struct.pack("<H",len(raw))+raw
        tags=[string_tag(known.FT_FILENAME,name),bytes([known.TAGTYPE_UINT64])+struct.pack("<H",1)+bytes([known.FT_FILESIZE])+struct.pack("<Q",len(payload)),string_tag(known.FT_AICH_HASH,base64.b32encode(master).decode().rstrip("="))]
        records.append(struct.pack("<I",timestamp)+bytes.fromhex(md4)+struct.pack("<HI",0,len(tags))+b"".join(tags))
        recovery+=master+struct.pack("<I",1)+master
    (config/"known.met").write_bytes(bytes([known.MET_HEADER_I64TAGS])+struct.pack("<I",len(records))+b"".join(records))
    (config/"known2_64.met").write_bytes(recovery)
    write_utf16_ini_text(config / "preferences.ini", f"IncomingDir={incoming}\r\n")
    shares = f"{shared}\r\n"
    if monitored is not None:
        shares += f"{monitored}\r\n"
        for sidecar in ("shareddir.monitored.dat", "shareddir.monitor-owned.dat"):
            write_utf16_ini_text(config / sidecar, f"{monitored}\r\n")
    write_utf16_ini_text(config / "shareddir.dat", shares)
    result={"fixture":str(root),"shared":str(shared),"files":len(vectors)}
    for platform in ("windows","linux"):
        job=root/f"{platform}.toml"
        text = (f"schema_version=1\n[source]\nprofile='{(root / flavor).as_posix()}'\n"
                f"flavor='{flavor}'\n[target]\nplatform='{platform}'\n[output]\n"
                f"manifest='{(root / (platform + '.sqlite')).as_posix()}'\n")
        if platform == "linux":
            mappings = [(shared, "/data/sample")]
            if monitored is not None:
                mappings.extend(((incoming, "/data/incoming"), (monitored, "/data/monitored")))
            for path, target in mappings:
                text += f"[[path_mappings]]\nsource='{path.as_posix()}'\ntarget='{target}'\n"
        job.write_text(text,encoding="utf-8",newline="\n")
        result[platform+"Config"]=str(job)
    return result
