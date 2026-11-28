"""Streaming portable profile exchange; only metadata is read, never payloads.

SQLite is the interchange container, independent of the runtime database schema.
Cryptographic acceptance of imported recovery leaves belongs to Rust.
"""
from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import stat
import tempfile
import unicodedata
from contextlib import closing
from dataclasses import asdict
from pathlib import Path

from . import mfc_known_met as known

SCHEMA = "emulebb.profile-exchange.v2"
PART = 9_728_000
BLOCK = 184_320
MAX_FILE = 0x4000000000


def read_exchange_header(path):
    """Read only portable control metadata from a closed exchange database."""
    with closing(sqlite3.connect(path.resolve().as_uri()+"?mode=ro&immutable=1",uri=True)) as db:
        header=json.loads(db.execute("SELECT value FROM header").fetchone()[0])
    if header.get("schema")!=SCHEMA:
        raise ValueError("unsupported profile exchange schema")
    return header


def _select_path_record(db, name, size, modified):
    """Prefer an exact spelling, then a unique compatible NFC identity."""
    by_name = "name" if db.execute(
        "SELECT 1 FROM stock_names WHERE name=? AND size_bytes=? AND modified_s=? LIMIT 1",
        (name, size, modified),
    ).fetchone() else "canonical_name"
    key = name if by_name == "name" else unicodedata.normalize("NFC", name)
    selected = None
    identity = None
    rich_md4 = None
    rich_aich = None
    root = None
    rank = None
    for known_id, file_hash, candidate_root, md4, aich in db.execute(
        f"""SELECT n.id, n.file_hash, n.aich_root, k.md4, k.aich
            FROM stock_names n JOIN known_files k ON k.id=n.id
            WHERE n.{by_name}=? AND n.size_bytes=? AND n.modified_s=? ORDER BY n.id""",
        (key, size, modified),
    ):
        if (identity is not None and (file_hash != identity or md4 != rich_md4)
                or root and candidate_root and root != candidate_root
                or rich_aich and aich and rich_aich != aich):
            return None, "ambiguousPaths"
        identity, rich_md4 = file_hash, md4
        root, rich_aich = root or candidate_root, rich_aich or aich
        candidate_rank = (bool(aich), bool(candidate_root))
        if rank is None or candidate_rank > rank:
            selected, rank = known_id, candidate_rank
    if selected is None:
        canonical = unicodedata.normalize("NFC", name)
        known = db.execute("SELECT 1 FROM stock_names WHERE canonical_name=? LIMIT 1", (canonical,)).fetchone()
        return None, "changedMetadataPaths" if known else "unmatchedPaths"
    return selected, "exact" if by_name == "name" else "normalized"


def _finish_associations(db, summary):
    """Resolve native and mapped path aliases before exposing archive links."""
    db.executescript("""
        CREATE TEMP TABLE conflicting_targets(path TEXT PRIMARY KEY);
        INSERT INTO conflicting_targets
        SELECT p.path
        FROM pending_paths p JOIN stock_names n ON n.id=p.known_id
        GROUP BY p.path
        HAVING count(DISTINCT p.native_id) > 1 OR count(DISTINCT n.file_hash) > 1
            OR count(DISTINCT n.aich_root) > 1 OR count(DISTINCT n.size_bytes) > 1
            OR count(DISTINCT n.md4_digest) > 1 OR count(DISTINCT n.aich_digest) > 1;

        CREATE TEMP TABLE conflicting_objects(native_id TEXT PRIMARY KEY);
        INSERT INTO conflicting_objects
        SELECT p.native_id
        FROM pending_paths p JOIN stock_names n ON n.id=p.known_id
        WHERE p.native_id <> ''
        GROUP BY p.native_id
        HAVING count(DISTINCT n.file_hash) > 1 OR count(DISTINCT n.aich_root) > 1 OR count(DISTINCT n.size_bytes) > 1
            OR count(DISTINCT n.md4_digest) > 1 OR count(DISTINCT n.aich_digest) > 1;

        INSERT OR IGNORE INTO conflicting_targets
        SELECT p.path FROM pending_paths p JOIN conflicting_objects c ON c.native_id=p.native_id;

        INSERT INTO file_paths
        SELECT p.path, min(p.known_id)
        FROM pending_paths p
        WHERE NOT EXISTS (SELECT 1 FROM conflicting_targets c WHERE c.path=p.path)
        GROUP BY p.path;
    """)
    summary["ambiguousPaths"] += db.execute("SELECT count(*) FROM conflicting_targets").fetchone()[0]
    counts = db.execute("""
        SELECT count(*), coalesce(sum(p.normalized), 0)
        FROM file_paths a JOIN (
            SELECT path, known_id, min(normalized) AS normalized
            FROM pending_paths GROUP BY path, known_id
        ) p ON p.path=a.path AND p.known_id=a.known_file_id
    """).fetchone()
    summary["matchedPaths"], summary["normalizedMatchedPaths"] = counts
    summary["exactMatchedPaths"] = counts[0] - counts[1]


def write_exchange(job, *, hashes_only=False, host_mappings=None):
    """Publish one closed, indexed exchange database after a consistent export."""
    from . import emule_profile_export as export
    config = export.resolve_emule_config_dir(job.source_profile)
    flavor = export.detect_profile_flavor(config)
    if job.flavor not in ("auto", flavor):
        raise ValueError("source flavor does not match the selected profile")
    paths = [config / name for name in ("known.met","known2_64.met","preferences.ini","shareddir.dat","shareddir.monitored.dat","shareddir.monitor-owned.dat")]
    before = {p: p.stat() if p.exists() else None for p in paths}
    roots = [] if hashes_only else [
        {"path": export.map_shared_root(r.path, job), "origin": r.origin}
        for r in export.discover_shared_roots(config, flavor)
    ]
    header = {"schema": SCHEMA, "targetPlatform": job.target_platform,
              "source": {"flavor": flavor}, "sharedRoots": roots}
    destination = job.output_manifest
    destination.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=destination.parent, prefix="profile-exchange-", suffix=".tmp", delete=False) as f:
        temporary = Path(f.name)
    summary = {"knownRecords": 0, "recoverySets": 0, "recoveryParts": 0, "skippedKnown": 0,"malformedRecoveryRecords":0,"conflictingRecoverySets":0}
    try:
        with closing(sqlite3.connect(temporary)) as db:
            db.executescript('''
                CREATE TABLE header(value TEXT NOT NULL);
                CREATE TABLE known_files(id INTEGER PRIMARY KEY, record TEXT NOT NULL, md4 BLOB NOT NULL, aich BLOB NOT NULL);
                CREATE INDEX known_match ON known_files(json_extract(record,'$.displayName'),json_extract(record,'$.fileSize'),json_extract(record,'$.modifiedS'));
                CREATE TABLE file_paths(path TEXT PRIMARY KEY,known_file_id INTEGER NOT NULL REFERENCES known_files(id));
                CREATE INDEX file_paths_known_idx ON file_paths(known_file_id);
                CREATE UNIQUE INDEX known_identity ON known_files(json_extract(record,'$.fileHash'),json_extract(record,'$.displayName'),json_extract(record,'$.fileSize'),json_extract(record,'$.modifiedS'));
                CREATE TEMP TABLE stock_names(
                    id INTEGER PRIMARY KEY, name TEXT NOT NULL, canonical_name TEXT NOT NULL,
                    size_bytes INTEGER NOT NULL, modified_s INTEGER NOT NULL,
                    file_hash TEXT NOT NULL, aich_root TEXT, md4_digest BLOB NOT NULL, aich_digest BLOB);
                CREATE INDEX stock_names_exact ON stock_names(name,size_bytes,modified_s);
                CREATE INDEX stock_names_canonical ON stock_names(canonical_name,size_bytes,modified_s);
                CREATE TEMP TABLE pending_paths(
                    path TEXT NOT NULL, known_id INTEGER NOT NULL, native_id TEXT NOT NULL,
                    normalized INTEGER NOT NULL, PRIMARY KEY(path,known_id,native_id));
                CREATE INDEX pending_paths_native ON pending_paths(native_id);
                CREATE TABLE recovery_sets(root BLOB NOT NULL, size_bytes INTEGER NOT NULL, PRIMARY KEY(root,size_bytes));
                CREATE TABLE recovery_parts(root BLOB NOT NULL,size_bytes INTEGER NOT NULL,part_index INTEGER NOT NULL,leaves BLOB NOT NULL,PRIMARY KEY(root,size_bytes,part_index));
                CREATE TABLE wanted_roots(root BLOB NOT NULL,size_bytes INTEGER NOT NULL,PRIMARY KEY(root,size_bytes));
                CREATE TABLE rejected_recovery_sets(root BLOB NOT NULL,size_bytes INTEGER NOT NULL,reason TEXT NOT NULL,PRIMARY KEY(root,size_bytes));
            ''')
            db.execute("INSERT INTO header VALUES (?)", (json.dumps(header),))
            for entry in known.iter_known_met(config / "known.met"):
                size = entry.size_bytes
                if not entry.name or not size or not 0 < size <= MAX_FILE or entry.modified_s <= 0 or len(entry.md4_hashset) != known.expected_md4_hash_count(size):
                    summary["skippedKnown"] += 1
                    continue
                record = export._manifest_known_file({**asdict(entry), "size_bytes": size})
                md4 = bytes.fromhex("".join(record.pop("md4Hashset")))
                aich = bytes.fromhex("".join(record.pop("aichHashset")))
                known_id = db.execute(
                    "INSERT INTO known_files(record,md4,aich) VALUES (?,?,?)", (json.dumps(record), md4, aich),
                ).lastrowid
                db.execute("INSERT INTO stock_names VALUES (?,?,?,?,?,?,?,?,?)", (
                    known_id, entry.name, unicodedata.normalize("NFC", entry.name), size,
                    entry.modified_s, entry.ed2k_hash.lower(), entry.aich_root.lower() if entry.aich_root else None,
                    hashlib.sha256(md4).digest(), hashlib.sha256(aich).digest() if aich else None,
                ))
                if entry.aich_root:
                    db.execute("INSERT OR IGNORE INTO wanted_roots VALUES (?,?)", (bytes.fromhex(entry.aich_root),size))
                summary["knownRecords"] += 1
            summary["matchedPaths"] = 0
            summary["unmatchedPaths"] = 0
            summary["ambiguousPaths"] = 0
            summary["changedMetadataPaths"] = 0
            summary["unavailablePaths"] = 0
            from .profile_import_audit import source_path_for_binding
            for root in export.discover_shared_roots(config, flavor):
                mapped_root = export.map_shared_root(root.path, job) if not hashes_only else root.path
                # WHY: a relocated Windows library may no longer exist at its
                # stock path. Operator mappings describe the actual host view.
                encoding = "utf-16-le" if job.target_platform == "windows" else "utf-8"
                host = (source_path_for_binding(job.target_platform, mapped_root.encode(encoding), host_mappings)
                        if host_mappings else Path(root.path))
                if not host.is_dir():
                    continue
                for directory, _, names in os.walk(host):
                    for name in names:
                        path = Path(directory) / name
                        try:
                            info = path.stat()
                            if not stat.S_ISREG(info.st_mode):
                                continue
                            os.fspath(path.relative_to(host)).encode("utf-8")  # Preserve native spelling.
                        except (OSError, UnicodeEncodeError):
                            summary["unavailablePaths"] += 1
                            summary["unmatchedPaths"] += 1
                            continue
                        known_id, match = _select_path_record(
                            db, name, info.st_size, info.st_mtime_ns // 1_000_000_000,
                        )
                        if known_id is None:
                            summary[match] += 1
                            if match == "changedMetadataPaths":
                                summary["unmatchedPaths"] += 1
                            continue
                        native_id = f"{info.st_dev}:{info.st_ino}" if info.st_ino else ""
                        if match == "normalized" and not native_id:
                            summary["unavailablePaths"] += 1
                            summary["unmatchedPaths"] += 1
                            continue
                        relative = path.relative_to(host)
                        target = (export.ntpath.join(mapped_root, *relative.parts) if job.target_platform == "windows"
                                  else export.posixpath.join(mapped_root, *relative.parts))
                        db.execute("INSERT OR IGNORE INTO pending_paths VALUES (?,?,?,?)",
                                   (target, known_id, native_id, int(match == "normalized")))
            _finish_associations(db, summary)
            recovery = config / "known2_64.met"
            if recovery.exists():
                _copy_recovery(recovery, db, summary)
            summary["recoverySets"]=db.execute("SELECT count(*) FROM recovery_sets").fetchone()[0]
            summary["recoveryParts"]=db.execute("SELECT count(*) FROM recovery_parts").fetchone()[0]
            summary["recoveryWantedSets"]=db.execute("SELECT count(*) FROM wanted_roots").fetchone()[0]
            summary["recoveryMissingSets"]=summary["recoveryWantedSets"]-summary["recoverySets"]
            summary["recoveryLeafHashes"]=db.execute("SELECT coalesce(sum(length(leaves)/20),0) FROM recovery_parts").fetchone()[0]
            db.execute("DROP TABLE wanted_roots")
            db.commit()
            if not summary["knownRecords"]:
                raise ValueError("profile has no reusable known-file records")
        for path, original in before.items():
            current = path.stat() if path.exists() else None
            fingerprint=lambda value: (value.st_size,value.st_mtime_ns,value.st_ino) if value is not None else None
            if fingerprint(current) != fingerprint(original):
                raise RuntimeError("stock metadata changed during export; close MFC before exporting")
        os.replace(temporary, destination)
    finally:
        temporary.unlink(missing_ok=True)
    return {**header,"summary":summary,"outputManifest":str(destination),"written":True}


def _copy_recovery(path, db, summary):
    """Index wanted roots in SQLite; copy a part-sized block at a time."""
    with path.open("rb") as stream:
        length = os.fstat(stream.fileno()).st_size
        if stream.read(1) != b"\x02":
            summary["malformedRecoveryRecords"]+=1
            return
        while stream.tell() < length:
            root = stream.read(20)
            count = stream.read(4)
            if len(root) != 20 or len(count) != 4:
                summary["malformedRecoveryRecords"]+=1
                break
            count = int.from_bytes(count,"little")
            start = stream.tell()
            end = start + count * 20
            if end > length:
                summary["malformedRecoveryRecords"]+=1
                break
            for (size,) in db.execute("SELECT size_bytes FROM wanted_roots WHERE root=?", (root,)).fetchall():
                full, tail = divmod(size,PART)
                expected = full * ((PART+BLOCK-1)//BLOCK) + (tail+BLOCK-1)//BLOCK
                if count != expected:
                    summary["malformedRecoveryRecords"]+=1
                    continue
                if db.execute("SELECT 1 FROM rejected_recovery_sets WHERE root=? AND size_bytes=?",(root,size)).fetchone():
                    continue
                duplicate=db.execute("SELECT 1 FROM recovery_sets WHERE root=? AND size_bytes=?",(root,size)).fetchone() is not None
                stream.seek(start)
                conflict=False
                for index in range((size+PART-1)//PART):
                    n = (min(PART,size-index*PART)+BLOCK-1)//BLOCK * 20
                    leaves = stream.read(n)
                    if duplicate:
                        previous=db.execute("SELECT leaves FROM recovery_parts WHERE root=? AND size_bytes=? AND part_index=?",(root,size,index)).fetchone()
                        conflict=conflict or previous is None or previous[0]!=leaves
                    else:
                        db.execute("INSERT INTO recovery_parts VALUES (?,?,?,?)",(root,size,index,leaves))
                    summary["recoveryParts"] += 1
                if conflict:
                    db.execute("DELETE FROM recovery_parts WHERE root=? AND size_bytes=?",(root,size))
                    db.execute("DELETE FROM recovery_sets WHERE root=? AND size_bytes=?",(root,size))
                    db.execute("INSERT INTO rejected_recovery_sets VALUES (?,?,?)",(root,size,"conflicting leaf records"))
                    summary["conflictingRecoverySets"]+=1
                elif not duplicate:
                    db.execute("INSERT INTO recovery_sets VALUES (?,?)",(root,size))
                summary["recoverySets"] += 1
            stream.seek(end)
