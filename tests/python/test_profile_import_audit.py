"""Guard the offline import audit against hidden hashing or network startup."""

from __future__ import annotations

import argparse
import json
import os
import sqlite3
import tracemalloc
from contextlib import ExitStack
from pathlib import Path
from types import SimpleNamespace

import pytest

from emule_test_harness import profile_import_audit, rust_upload_soak
from emule_test_harness.emule_profile_export import PathMapping
from emule_test_harness.profile_import_audit import mount_argument, validate_imported_hashes
from emule_test_harness.rust_native_fingerprint import NativeFingerprint, NativeTimestamp, encode_fingerprint


def test_container_mount_requires_absolute_explicit_paths() -> None:
    assert mount_argument("/mnt/sample=/data/sample") == ("/mnt/sample", "/data/sample")
    with pytest.raises(argparse.ArgumentTypeError):
        mount_argument("relative=/data/sample")


def test_hash_validation_detects_corruption_even_when_row_counts_match(tmp_path: Path) -> None:
    database = tmp_path / "emulebb-rust-metadata.db"
    with sqlite3.connect(database) as connection:
        connection.executescript("""
            CREATE TABLE known_files(id,ed2k_hash,size_bytes,aich_root);
            CREATE TABLE verified_local_content(known_file_id,aich_root_verified);
            CREATE TABLE verified_local_md4_hashes(known_file_id,part_index,md4_hash);
            CREATE TABLE verified_local_aich_hashes(known_file_id,part_index,aich_hash);
        """)
        connection.execute("INSERT INTO known_files VALUES (1,?,1024,NULL)",(bytes.fromhex("11"*16),))
        connection.execute("INSERT INTO verified_local_content VALUES(1,0)")
        connection.execute("INSERT INTO verified_local_md4_hashes VALUES(1,0,?)",(bytes.fromhex("22"*16),))
    manifest = {"knownFiles": [{
        "fileHash": "11" * 16, "displayName": "Sample.bin", "fileSize": 1024,
        "modifiedS": 1700000000, "aichRoot": None, "md4Hashset": ["22" * 16], "aichHashset": [],
    }]}
    exchange=tmp_path/"exchange.sqlite"
    with sqlite3.connect(exchange) as source:
        source.executescript("CREATE TABLE known_files(id INTEGER PRIMARY KEY,record TEXT,md4 BLOB,aich BLOB); CREATE TABLE recovery_sets(root,size_bytes);")
        record=manifest["knownFiles"][0]
        source.execute("INSERT INTO known_files VALUES(1,?,?,?)",(json.dumps(record),bytes.fromhex("22"*16),b""))
    assert validate_imported_hashes(tmp_path, exchange)["verifiedImportedRecords"] == 1
    with sqlite3.connect(database) as connection:
        connection.execute("UPDATE verified_local_md4_hashes SET md4_hash = ?", (bytes.fromhex("33" * 16),))
    with pytest.raises(RuntimeError, match="hashset differs"):
        validate_imported_hashes(tmp_path, exchange)


@pytest.fixture
def merge_baseline(binding_profile):
    profile, job, database, payload = binding_profile
    with sqlite3.connect(database) as db:
        db.execute("CREATE TABLE aich_recovery_sets(root,size_bytes)")
        db.execute("INSERT INTO aich_recovery_sets VALUES(?,3)", (b"a" * 20,))
        db.execute("INSERT INTO aich_recovery_parts VALUES(?,3,0,?,?)", (b"a" * 20,) * 3)
    with sqlite3.connect(job.output_manifest) as db:
        db.executescript("CREATE TABLE recovery_sets(root,size_bytes); CREATE TABLE recovery_parts(root,size_bytes,part_index,leaves);")
        db.execute("INSERT INTO recovery_sets VALUES(?,3)", (b"a" * 20,))
        db.execute("INSERT INTO recovery_parts VALUES(?,3,0,?)", (b"a" * 20,) * 2)
    baseline = profile.parent / "audit-baseline.sqlite"
    counts = profile_import_audit.capture_import_baseline(profile, job.output_manifest, baseline)
    assert counts == {"contentRecords": 2, "pathBindings": 1, "recoverySets": 1}
    return profile, job, database, baseline


def test_aich_identity_conflict_proves_existing_hashes_and_binding_unchanged(merge_baseline):
    profile, job, database, baseline = merge_baseline
    with sqlite3.connect(job.output_manifest) as db:
        db.execute("UPDATE known_files SET record=json_set(record,'$.aichRoot',?)", ("62" * 20,))
    result = validate_imported_hashes(profile, job.output_manifest, baseline=baseline)
    assert result["preservedConflictingRecords"] == 1
    assert result["verifiedImportedRecords"] == 0
    bindings = profile_import_audit.validate_native_bindings(profile, job, allow_unrelated=True,
                                                           conflicting_paths=1, baseline=baseline)
    assert bindings["preservedConflictingBindings"] == 1
    with sqlite3.connect(database) as db:
        db.execute("UPDATE verified_local_content SET aich_root_verified=0 WHERE known_file_id=1")
    with pytest.raises(RuntimeError, match="hashset differs"):
        validate_imported_hashes(profile, job.output_manifest, baseline=baseline)


def test_rejected_incoming_recovery_can_retain_an_unchanged_existing_tree(merge_baseline):
    profile, job, database, baseline = merge_baseline
    with sqlite3.connect(job.output_manifest) as db:
        db.execute("UPDATE recovery_parts SET leaves=?", (b"b" * 20,))
    result = validate_imported_hashes(profile, job.output_manifest, rejected_recovery_sets=1, baseline=baseline)
    assert result["retainedExistingRecoverySets"] == 1
    assert result["unavailableRecoverySets"] == 0
    with pytest.raises(RuntimeError, match="differ from the export"):
        validate_imported_hashes(profile, job.output_manifest, rejected_recovery_sets=1)
    with sqlite3.connect(database) as db:
        db.execute("UPDATE aich_recovery_parts SET leaves=?", (b"c" * 20,))
    with pytest.raises(RuntimeError, match="differ from the export"):
        validate_imported_hashes(profile, job.output_manifest, rejected_recovery_sets=1, baseline=baseline)


@pytest.mark.parametrize("mutation,message", [
    ("DELETE FROM aich_recovery_parts", "partial"),
    ("DELETE FROM aich_recovery_parts; DELETE FROM aich_recovery_sets", "disappeared"),
    ("DELETE FROM verified_local_content WHERE known_file_id=1", "disappeared"),
    ("UPDATE known_files SET size_bytes=4 WHERE id=1", "changed size"),
])
def test_merge_baseline_never_excuses_lost_or_partial_existing_data(merge_baseline, mutation, message):
    profile, job, database, baseline = merge_baseline
    with sqlite3.connect(database) as db:
        db.executescript(mutation)
    with pytest.raises(RuntimeError, match=message):
        validate_imported_hashes(profile, job.output_manifest, rejected_recovery_sets=1, baseline=baseline)


def test_merge_baseline_streams_100k_contents_and_bindings(merge_baseline):
    profile, job, database, baseline = merge_baseline
    count = 100_000
    with sqlite3.connect(database) as db:
        db.executescript("CREATE INDEX known_id ON known_files(id); CREATE INDEX content_id ON verified_local_content(known_file_id); CREATE INDEX md4_id ON verified_local_md4_hashes(known_file_id); CREATE INDEX aich_id ON verified_local_aich_hashes(known_file_id); CREATE INDEX path_id ON local_paths(id);")
        db.executemany("INSERT INTO known_files VALUES(?,?,3,?)", ((i, i.to_bytes(16, "little"), b"a" * 20) for i in range(3, count + 3)))
        db.executemany("INSERT INTO verified_local_content VALUES(?,1)", ((i,) for i in range(3, count + 3)))
        db.executemany("INSERT INTO local_paths VALUES(?,'unix',?)", ((i, f"/data/sample/Sample-{i}.bin".encode()) for i in range(3, count + 3)))
        fingerprint = db.execute("SELECT verified_fingerprint FROM local_file_instances LIMIT 1").fetchone()[0]
        db.executemany("INSERT INTO local_file_instances VALUES(?,?,3,?)", ((i, i, fingerprint) for i in range(3, count + 3)))
    tracemalloc.start()
    try:
        counts = profile_import_audit.capture_import_baseline(profile, job.output_manifest, baseline.with_name("scale-baseline.sqlite"))
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert counts == {"contentRecords": count + 2, "pathBindings": count + 1, "recoverySets": 1}
    assert peak < 16 * 1024 * 1024


def test_audit_restores_only_its_own_read_only_data_mount(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    calls = []
    def run(command, **kwargs):
        calls.append(command)
        return SimpleNamespace(returncode=1 if "mountpoint" in command else 0)
    monkeypatch.setattr(profile_import_audit.subprocess, "run", run)
    job = SimpleNamespace(path_mappings=(PathMapping(str(tmp_path), "/data/sample"),))
    with ExitStack() as cleanup:
        profile_import_audit.prepare_windows_mounts(
            ["wsl.exe", "-d", "SampleDistro", "--"], job,
            [("/mnt/sample", "/data/sample")], cleanup,
        )
        assert calls[-1][-5:] == ["drvfs", "-o", "ro", tmp_path.as_posix(), "/mnt/sample"]
    assert calls[-1][-2:] == ["umount", "/mnt/sample"]


def test_metadata_output_mount_uses_selected_distribution(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    calls = []
    def run(command, **kwargs):
        calls.append(command)
        return SimpleNamespace(returncode=0, stdout="1000\n")
    monkeypatch.setattr(rust_upload_soak.subprocess, "run", run)
    mountpoint = rust_upload_soak.mount_wsl_output_with_metadata("test", tmp_path, distribution="SampleDistro")
    rust_upload_soak.unmount_wsl_output(mountpoint, distribution="SampleDistro")
    assert all(command[:3] == ["wsl.exe", "-d", "SampleDistro"] for command in calls)


def test_snapshot_does_not_create_cross_platform_sqlite_sidecars(tmp_path: Path) -> None:
    with sqlite3.connect(tmp_path / "emulebb-rust-metadata.db") as connection:
        connection.execute("CREATE TABLE sample(value)")
    connection.close()
    snapshot = profile_import_audit.open_profile_snapshot(tmp_path)
    assert snapshot.execute("SELECT count(*) FROM sample").fetchone()[0] == 0
    snapshot.close()
    assert sorted(path.name for path in tmp_path.iterdir()) == ["emulebb-rust-metadata.db"]
    (tmp_path / "emulebb-rust-metadata.db-wal").write_bytes(b"uncheckpointed data")
    with pytest.raises(RuntimeError, match="uncheckpointed WAL"):
        profile_import_audit.open_profile_snapshot(tmp_path)


def test_offline_failure_retains_the_actual_diagnostic(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(profile_import_audit.subprocess, "run", lambda *args, **kwargs:
                        SimpleNamespace(returncode=1, stderr="sample failure", stdout=""))
    with pytest.raises(RuntimeError, match="sample failure"):
        profile_import_audit.run_json(["sample"], 10)


@pytest.fixture
def binding_profile(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """Provide two content identities so a wrong binding can keep all row counts."""
    shared = tmp_path / "shared"
    shared.mkdir()
    payload = shared / "Sample.bin"
    payload.write_bytes(b"abc")
    config = tmp_path / "stock"
    config.mkdir()
    (config / "known.met").touch()
    profile = tmp_path / "profile"
    profile.mkdir()
    current = payload.stat()
    seconds, nanos = divmod(current.st_mtime_ns, 1_000_000_000)
    fingerprint = encode_fingerprint(NativeFingerprint(1, b"\0" * 16, 3,
                                    NativeTimestamp(seconds, nanos), None))
    database = profile / "emulebb-rust-metadata.db"
    with sqlite3.connect(database) as db:
        db.executescript("""
            CREATE TABLE local_paths(id,platform,native_path);
            CREATE TABLE local_file_instances(path_id,known_file_id,size_bytes,verified_fingerprint);
            CREATE TABLE known_files(id,ed2k_hash,size_bytes,aich_root);
            CREATE TABLE verified_local_content(known_file_id,aich_root_verified);
            CREATE TABLE verified_local_md4_hashes(known_file_id,part_index,md4_hash);
            CREATE TABLE verified_local_aich_hashes(known_file_id,part_index,aich_hash);
            CREATE TABLE aich_recovery_parts(root,size_bytes,part_index,leaves,part_root);
        """)
        db.execute("INSERT INTO local_paths VALUES(1,'unix',?)", (b"/data/sample/Sample.bin",))
        db.execute("INSERT INTO local_file_instances VALUES(1,1,3,?)", (fingerprint,))
        for i in (1, 2):
            db.execute("INSERT INTO known_files VALUES(?,?,3,?)", (i, bytes([i]) * 16, b"a" * 20))
            db.execute("INSERT INTO verified_local_content VALUES(?,1)", (i,))
    exchange=tmp_path/"exchange.sqlite"
    with sqlite3.connect(exchange) as db:
        db.execute("CREATE TABLE known_files(id INTEGER PRIMARY KEY,record TEXT,md4 BLOB,aich BLOB)")
        db.execute("INSERT INTO known_files VALUES(1,?,X'',X'')",(json.dumps({"fileHash":"01"*16,"displayName":"Sample.bin","fileSize":3,"modifiedS":seconds,"aichRoot":"61"*20}),))
        db.execute("CREATE TABLE file_paths(path TEXT PRIMARY KEY,known_file_id INTEGER)")
        db.execute("INSERT INTO file_paths VALUES('/data/sample/Sample.bin',1)")
    monkeypatch.setattr(profile_import_audit.emule_profile_export, "discover_shared_roots",
                        lambda *args: [SimpleNamespace(path=str(shared))])
    job = SimpleNamespace(source_profile=config, output_manifest=exchange, path_mappings=(PathMapping(str(shared), "/data/sample"),))
    return profile, job, database, payload


def test_archive_link_prefers_the_exact_extended_windows_path():
    extended = "\\\\?\\C:\\Shared\\Sample.bin"
    ordinary = "C:\\Shared\\Sample.bin"
    with sqlite3.connect(":memory:") as source:
        source.executescript(
            "CREATE TABLE known_files(id,record,md4,aich);"
            "CREATE TABLE file_paths(path,known_file_id);"
            "INSERT INTO known_files VALUES(1,'ordinary',X'',X''),(2,'extended',X'',X'');"
        )
        source.executemany("INSERT INTO file_paths VALUES(?,?)", [(ordinary, 1), (extended, 2)])
        native = extended.encode("utf-16-le")
        assert profile_import_audit._linked_archive_record(source, "windows", native)[0] == "extended"
        source.execute("DELETE FROM file_paths WHERE path=?", (extended,))
        assert profile_import_audit._linked_archive_record(source, "windows", native)[0] == "ordinary"


def test_native_binding_validation_uses_actual_source_metadata(binding_profile) -> None:
    profile, job, _, _ = binding_profile
    result = profile_import_audit.validate_native_bindings(profile, job)
    assert result["verifiedPathBindings"] == 1
    assert result["verifiedRemappedPaths"] == 1


def test_native_binding_validation_checks_nfc_without_rewriting_the_link(binding_profile) -> None:
    profile, job, database, payload = binding_profile
    stock_name = "Café.bin"
    native_name = "Cafe" + chr(0x301) + ".bin"
    payload.rename(payload.with_name(native_name))
    mapped = f"/data/sample/{native_name}"
    with sqlite3.connect(database) as db:
        db.execute("UPDATE local_paths SET native_path=?", (mapped.encode(),))
    with sqlite3.connect(job.output_manifest) as db:
        db.execute("UPDATE known_files SET record=json_set(record,'$.displayName',?)", (stock_name,))
        db.execute("UPDATE file_paths SET path=?", (mapped,))
    result = profile_import_audit.validate_native_bindings(profile, job)
    assert result["verifiedNormalizedPathBindings"] == 1
    assert result["verifiedExactPathBindings"] == 0


@pytest.mark.parametrize(("mutation", "message"), [
    ("UPDATE local_file_instances SET known_file_id=2", "content identity differs"),
    ("UPDATE verified_local_content SET aich_root_verified=0", "content identity differs"),
    ("UPDATE known_files SET record=json_set(record,'$.displayName','sample.bin')", "unambiguous stock identity"),
    ("UPDATE known_files SET record=json_set(record,'$.modifiedS',json_extract(record,'$.modifiedS')+1)", "unambiguous stock identity"),
    ("UPDATE known_files SET record=json_set(record,'$.fileSize',4)", "unambiguous stock identity"),
    ("INSERT INTO known_files(record,md4,aich) SELECT json_set(record,'$.fileHash','00000000000000000000000000000000'),md4,aich FROM known_files", "unambiguous stock identity"),
    ("INSERT INTO verified_local_md4_hashes VALUES(1,0,zeroblob(16))", "hashset differs"),
    ("INSERT INTO verified_local_aich_hashes VALUES(1,0,zeroblob(20))", "hashset differs"),
    ("DELETE FROM verified_local_content WHERE known_file_id=1", "without verified hash metadata"),
])
def test_native_binding_validation_rejects_wrong_matches_with_same_counts(binding_profile, mutation, message) -> None:
    profile, job, database, _ = binding_profile
    with sqlite3.connect(job.output_manifest if "record=" in mutation or "record,md4,aich" in mutation else database) as db:
        db.execute(mutation)
    with pytest.raises(RuntimeError, match=message):
        profile_import_audit.validate_native_bindings(profile, job)


def test_native_binding_validation_rejects_changed_file_without_reading_it(binding_profile) -> None:
    profile, job, _, payload = binding_profile
    before = payload.stat()
    os.utime(payload, ns=(before.st_atime_ns, before.st_mtime_ns + 1_000_000_000))
    with pytest.raises(RuntimeError, match="fingerprint differs"):
        profile_import_audit.validate_native_bindings(profile, job)


@pytest.mark.parametrize("path", [b"/data/sample-other/Sample.bin", b"/data/sample/../Sample.bin"])
def test_reverse_path_mapping_enforces_boundaries(path: bytes, tmp_path: Path) -> None:
    with pytest.raises(RuntimeError, match="mapping|invalid native path"):
        profile_import_audit.source_path_for_binding("unix", path, (PathMapping(str(tmp_path), "/data/sample"),))


def test_stock_comparison_detects_exporter_identity_corruption(binding_profile, monkeypatch: pytest.MonkeyPatch) -> None:
    profile, job, database, payload = binding_profile
    entry = SimpleNamespace(name="Sample.bin", size_bytes=3, modified_s=payload.stat().st_mtime_ns // 1_000_000_000,
                            ed2k_hash="01" * 16, aich_root="61" * 20, md4_hashset=[], aich_hashset=[])
    monkeypatch.setattr(profile_import_audit.mfc_known_met, "iter_known_met", lambda path: iter([entry]))
    assert profile_import_audit.validate_stock_records(profile, job.source_profile, job.output_manifest)["verifiedStockRecords"] == 1
    with sqlite3.connect(job.output_manifest) as db:
        db.execute("UPDATE known_files SET record=json_set(record,'$.fileHash','00000000000000000000000000000000')")
    with pytest.raises(RuntimeError, match="stock record differs"):
        profile_import_audit.validate_stock_records(profile, job.source_profile, job.output_manifest)


@pytest.mark.parametrize("state,rejections,message", [
    ("absent", 0, "do not match"),
    ("absent", 1, None),
    ("valid", 0, None),
    ("valid", 1, "do not match"),
    ("partial", 1, "partial"),
    ("altered", 0, "leaves differ"),
    ("extra", 0, "extra parts"),
    ("orphan", 1, "partial imported leaves"),
])
def test_recovery_rejections_only_allow_wholly_absent_sets(tmp_path, state, rejections, message):
    root, leaves = b"r" * 20, b"h" * 20
    exchange = tmp_path / "exchange.sqlite"
    with sqlite3.connect(exchange) as db:
        db.executescript("CREATE TABLE known_files(id,record,md4,aich); CREATE TABLE recovery_sets(root,size_bytes); CREATE TABLE recovery_parts(root,size_bytes,part_index,leaves);")
        db.execute("INSERT INTO recovery_sets VALUES(?,3)", (root,))
        db.execute("INSERT INTO recovery_parts VALUES(?,3,0,?)", (root, leaves))
    with sqlite3.connect(tmp_path / "emulebb-rust-metadata.db") as db:
        db.executescript("CREATE TABLE known_files(id,size_bytes,aich_root); CREATE TABLE verified_local_content(known_file_id,aich_root_verified); CREATE TABLE aich_recovery_sets(root,size_bytes); CREATE TABLE aich_recovery_parts(root,size_bytes,part_index,leaves);")
        db.execute("INSERT INTO known_files VALUES(1,3,?)", (root,))
        db.execute("INSERT INTO verified_local_content VALUES(1,1)")
        if state not in ("absent", "orphan"):
            db.execute("INSERT INTO aich_recovery_sets VALUES(?,3)", (root,))
        if state not in ("absent", "partial"):
            db.execute("INSERT INTO aich_recovery_parts VALUES(?,3,0,?)", (root, b"x" * 20 if state == "altered" else leaves))
        if state == "extra":
            db.execute("INSERT INTO aich_recovery_parts VALUES(?,3,1,?)", (root, leaves))
    if message:
        with pytest.raises(RuntimeError, match=message):
            validate_imported_hashes(tmp_path, exchange, rejected_recovery_sets=rejections)
    else:
        result = validate_imported_hashes(tmp_path, exchange, rejected_recovery_sets=rejections)
        assert result["unavailableRecoverySets"] == rejections


def test_import_fixture_mfc_retains_distinct_monitored_and_explicit_roots(tmp_path: Path) -> None:
    root = tmp_path / "mfc-fixture"
    result = profile_import_audit.create_import_fixture(root, output_root=tmp_path, flavor="mfc")
    config = root / "mfc" / "config"
    shared, monitored = root / "shared", root / "monitored"
    assert (config / "shareddir.dat").read_text(encoding="utf-16").splitlines() == [str(shared), str(monitored)]
    for name in ("shareddir.monitored.dat", "shareddir.monitor-owned.dat"):
        assert (config / name).read_text(encoding="utf-16").splitlines() == [str(monitored)]
    assert len(list(shared.iterdir())) == 3
    assert len(list(monitored.iterdir())) == 1
    assert result["files"] == 4
    assert "flavor='mfc'" in Path(result["windowsConfig"]).read_text(encoding="utf-8")
