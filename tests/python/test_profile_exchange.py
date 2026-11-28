from dataclasses import replace
from contextlib import closing
from pathlib import Path
import json
import os
import sqlite3
import tracemalloc
import unicodedata

import pytest

from emule_test_harness import emule_profile_export as export, mfc_known_met as known
from emule_test_harness.profile_exchange import write_exchange, SCHEMA
from test_emule_profile_export import _write_mfc_profile, _write_job


def job_fixture(tmp_path):
    profile=tmp_path/'profile'
    config=_write_mfc_profile(profile)
    config_job=tmp_path/'job.toml'
    _write_job(config_job,source_profile=profile,output_manifest=tmp_path/'exchange.sqlite')
    return export.load_export_job(config_job), config


def test_exchange_packs_recovery_and_is_closed_portable_database(tmp_path,monkeypatch):
    job,config=job_fixture(tmp_path)
    entry=replace(known.parse_known_met(config/'known.met')[0],aich_root='11'*20)
    monkeypatch.setattr(known,'iter_known_met',lambda path:iter([entry]))
    (config/'known2_64.met').write_bytes(b'\x02'+bytes.fromhex(entry.aich_root)+(1).to_bytes(4,'little')+bytes.fromhex(entry.aich_root))
    result=write_exchange(job,hashes_only=True)
    assert result['summary']['recoverySets']==1
    with closing(sqlite3.connect(job.output_manifest)) as db:
        assert json.loads(db.execute('SELECT value FROM header').fetchone()[0])['schema']==SCHEMA
        assert db.execute('SELECT leaves FROM recovery_parts').fetchone()[0]==bytes.fromhex(entry.aich_root)
        assert db.execute('SELECT md4,aich FROM known_files').fetchone()==(b'',b'')
        assert db.execute('PRAGMA integrity_check').fetchone()[0]=='ok'
    assert not job.output_manifest.with_name(job.output_manifest.name+'-wal').exists()


def test_exchange_failure_preserves_previous_export(tmp_path):
    job,config=job_fixture(tmp_path)
    write_exchange(job)
    before=job.output_manifest.read_bytes()
    (config/'known.met').write_bytes(b'\x0ftruncated')
    with pytest.raises(ValueError):
        write_exchange(job)
    assert job.output_manifest.read_bytes()==before
    assert list(tmp_path.glob('profile-exchange-*.tmp'))==[]


@pytest.mark.skipif(os.name != "nt", reason="Windows host path mappings")
def test_windows_exchange_discovers_relocated_library(tmp_path):
    job, config = job_fixture(tmp_path)
    source = str(tmp_path / "unavailable-stock-library")
    host = tmp_path / "relocated-library"
    host.mkdir()
    payload = host / "sample.bin"
    payload.write_bytes(b"x" * 1024)
    os.utime(payload, (1_700_000_000, 1_700_000_000))
    for name in ("shareddir.monitored.dat", "shareddir.monitor-owned.dat"):
        (config / name).unlink()
    (config / "preferences.ini").write_text(f"IncomingDir={source}\r\n", encoding="utf-16")
    (config / "shareddir.dat").write_text(source + "\r\n", encoding="utf-16")
    job = replace(job, path_mappings=(export.PathMapping(source, str(host)),))

    result = write_exchange(job, host_mappings=(export.PathMapping(str(host), str(host)),))

    assert not os.path.exists(source)
    assert result["summary"]["matchedPaths"] == 1
    with closing(sqlite3.connect(job.output_manifest)) as db:
        assert db.execute("SELECT path FROM file_paths").fetchall() == [(str(payload),)]


def test_broken_optional_recovery_cache_preserves_md4_export(tmp_path):
    job,config=job_fixture(tmp_path)
    (config/'known2_64.met').write_bytes(b'\x02truncated')
    result=write_exchange(job)
    assert result['summary']['knownRecords']==1
    assert result['summary']['malformedRecoveryRecords']==1


def test_exchange_streams_100k_aliases_with_bounded_python_memory(tmp_path,monkeypatch):
    job,config=job_fixture(tmp_path)
    entry=known.parse_known_met(config/'known.met')[0]
    monkeypatch.setattr(known,'iter_known_met',lambda path:(replace(entry,name=f'Sample {i}.bin') for i in range(100_001)))
    tracemalloc.start()
    try:
        result=write_exchange(job,hashes_only=True)
        _,peak=tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert result['summary']['knownRecords']==100_001
    assert peak<32*1024*1024
    with closing(sqlite3.connect(job.output_manifest)) as db:
        assert db.execute('SELECT count(*) FROM known_files').fetchone()[0]==100_001

def _normalization_library(tmp_path, monkeypatch):
    job, config = job_fixture(tmp_path)
    shared = tmp_path / "native"
    shared.mkdir()
    monkeypatch.setattr(export, "discover_shared_roots",
                        lambda *_: [export.DiscoveredRoot(str(shared), "explicit")])
    job = replace(job, target_platform="windows" if os.name == "nt" else "linux")
    return job, config, shared


def test_exchange_preserves_the_exact_target_spelling_for_nfc_hash_reuse(tmp_path, monkeypatch):
    job, config, shared = _normalization_library(tmp_path, monkeypatch)
    stock = "Café.bin"
    native = unicodedata.normalize("NFD", stock)
    entry = replace(known.parse_known_met(config / "known.met")[0], name=stock)
    monkeypatch.setattr(known, "iter_known_met", lambda _: iter([entry]))
    path = shared / native
    path.write_bytes(b"x" * entry.size_bytes)
    os.utime(path, (entry.modified_s, entry.modified_s))

    result = write_exchange(job, hashes_only=True)
    assert result["summary"]["exactMatchedPaths"] == 0
    assert result["summary"]["normalizedMatchedPaths"] == 1
    with closing(sqlite3.connect(job.output_manifest)) as db:
        [(linked, record)] = db.execute(
            "SELECT p.path,k.record FROM file_paths p JOIN known_files k ON k.id=p.known_file_id"
        ).fetchall()
    assert Path(linked).name == native
    assert json.loads(record)["displayName"] == stock


def test_exchange_rejects_conflicting_native_aliases_and_compatibility_only_names(tmp_path, monkeypatch):
    job, config, shared = _normalization_library(tmp_path, monkeypatch)
    entry = known.parse_known_met(config / "known.met")[0]
    decomposed = unicodedata.normalize("NFD", "Café.bin")
    alias = shared / "Different.bin"
    path = shared / decomposed
    path.write_bytes(b"x" * entry.size_bytes)
    os.utime(path, (entry.modified_s, entry.modified_s))
    try:
        os.link(path, alias)
    except OSError:
        pytest.skip("filesystem does not expose hard links")
    other = shared / "1.bin"
    other.write_bytes(b"x" * entry.size_bytes)
    os.utime(other, (entry.modified_s, entry.modified_s))
    records = [
        replace(entry, name="Café.bin"),
        replace(entry, name=alias.name, ed2k_hash="22" * 16),
        replace(entry, name="①.bin", ed2k_hash="33" * 16),
    ]
    monkeypatch.setattr(known, "iter_known_met", lambda _: iter(records))

    result = write_exchange(job, hashes_only=True)
    assert result["summary"]["matchedPaths"] == 0
    assert result["summary"]["ambiguousPaths"] == 2
    assert result["summary"]["unmatchedPaths"] == 1
    with closing(sqlite3.connect(job.output_manifest)) as db:
        assert db.execute("SELECT path FROM file_paths").fetchall() == []
