from __future__ import annotations

import json
import mmap
import os
import sqlite3
import stat
import sys
from contextlib import closing
from pathlib import Path
from types import SimpleNamespace

import pytest

from emule_test_harness import rust_shared_library_fixture as fixture
from emule_test_harness import rust_shared_library_storage as storage


@pytest.mark.unit
@pytest.mark.parametrize("budget", ["FILES", "BYTES", "ENTRIES"])
def test_media_cohort_counts_complete_trees_against_a_shared_disk_budget(tmp_path, monkeypatch, budget):
    roots = [tmp_path / name for name in ("private-one", "private-two")]
    for root in roots:
        (root / "private-dir").mkdir(parents=True)
        (root / "private-dir/private-file").write_bytes(b"private-content")
    targets = [SimpleNamespace(root=root, counter_key="disk1") for root in roots]
    maximum = {"FILES": 2, "BYTES": 30, "ENTRIES": 6}[budget]
    key = f"MEDIA_MAX_{budget}_PER_DISK"
    monkeypatch.setattr(fixture, key, maximum)
    admitted = fixture.media_cohort(targets)
    assert admitted["perDisk"] == {"disk1": {"files": 2, "bytes": 30, "entries": 6}}
    assert admitted == fixture.media_cohort(targets[::-1])
    assert "private" not in json.dumps(admitted)
    monkeypatch.setattr(fixture, key, maximum - 1)
    with pytest.raises(RuntimeError, match="per-disk"):
        fixture.media_cohort(targets)
    targets[1].counter_key = "disk2"
    assert len(fixture.media_cohort(targets)["perDisk"]) == 2


@pytest.mark.unit
def test_media_walk_rejects_a_reparse_ancestor_before_opening_child(tmp_path, monkeypatch):
    root = tmp_path / "private-parent"
    child = root / "child"
    child.mkdir(parents=True)
    real_lstat = os.lstat

    def reject_parent(path, *args, **kwargs):
        if storage.logical_path(path) == root:
            return SimpleNamespace(st_mode=stat.S_IFDIR, st_file_attributes=stat.FILE_ATTRIBUTE_REPARSE_POINT)
        if storage.logical_path(path) == child:
            pytest.fail("descended through a reparse point")
        return real_lstat(path, *args, **kwargs)

    monkeypatch.setattr(os, "lstat", reject_parent)
    with pytest.raises(RuntimeError, match="reparse"):
        fixture.media_path_stat(child)


@pytest.mark.unit
def test_media_walk_refuses_aliases_and_linked_payloads(tmp_path):
    root = tmp_path / "private-root"
    root.mkdir()
    payload = root / "original"
    payload.write_bytes(b"data")
    alias = root / "alias"
    alias.hardlink_to(payload)
    with pytest.raises(RuntimeError, match="unique ownership"):
        fixture.media_cohort([SimpleNamespace(root=root, counter_key="disk1")])
    alias.unlink()
    if os.name != "nt":
        alias.symlink_to(tmp_path, target_is_directory=True)
        with pytest.raises(RuntimeError, match="link"):
            fixture.media_cohort([SimpleNamespace(root=root, counter_key="disk1")])


@pytest.mark.unit
def test_media_enumeration_stops_on_the_first_excess_entry(tmp_path, monkeypatch):
    from contextlib import contextmanager

    @contextmanager
    def limited(path):
        def entries():
            yield SimpleNamespace(name="first")
            yield SimpleNamespace(name="excess")
            pytest.fail("continued to enumerate oversized directory")
        yield entries()

    monkeypatch.setattr(fixture, "MEDIA_MAX_ENTRIES_PER_DISK", 2)
    monkeypatch.setattr(os, "scandir", limited)
    with pytest.raises(RuntimeError, match="enumeration"):
        fixture.media_cohort([SimpleNamespace(root=tmp_path, counter_key="disk1")])


@pytest.mark.unit
@pytest.mark.skipif(os.name != "nt", reason="Windows mandatory byte-range locks")
def test_locked_payload_preserves_fingerprint_and_releases_on_failure(tmp_path):
    path = tmp_path / "locked.bin"
    path.write_bytes(b"synthetic")
    original = fixture.windows_native_fingerprint(path)
    with pytest.raises(RuntimeError, match="abort scan"):
        with fixture._locked_payload(path):
            assert fixture.windows_native_fingerprint(path) == original
            with pytest.raises(PermissionError):
                path.read_bytes()
            raise RuntimeError("abort scan")
    assert path.read_bytes() == b"synthetic"
    assert fixture.windows_native_fingerprint(path) == original


@pytest.mark.unit
def test_locked_failure_age_is_guarded_and_scoped():
    with closing(sqlite3.connect(":memory:")) as db:
        db.execute("CREATE TABLE shared_file_scan_failures(path_id, source_fingerprint, updated_at_s, reason)")
        db.executemany("INSERT INTO shared_file_scan_failures VALUES (?, ?, ?, ?)", [
            (1, b"fixture", 100, "ingest I/O failed"),
            (2, b"fixture", 100, "ingest I/O failed"),
            (3, b"fixture", 100, "ingest failed"),
        ])
        db.commit()
        for args in ((1, b"changed", 100), (1, b"fixture", 99), (3, b"fixture", 100)):
            with pytest.raises(RuntimeError, match="changed before cooldown"):
                fixture._age_locked_failure(db, *args)
        fixture._age_locked_failure(db, 1, b"fixture", 100)
        assert db.execute("SELECT updated_at_s FROM shared_file_scan_failures ORDER BY path_id").fetchall() == [
            (39,), (100,), (100,),
        ]


@pytest.mark.unit
def test_production_fixture_has_deterministic_unicode_cohort() -> None:
    first = fixture.relative_file_for_index(fixture.UNICODE_COHORT_START)
    paths = [
        fixture.relative_file_for_index(fixture.UNICODE_COHORT_START + offset)
        for offset in range(len(fixture.UNICODE_FILE_NAMES))
    ]

    assert first == Path("group-098/unicode-cohort/case-00/café-nfc.bin")
    assert len(paths) == 16
    assert len(set(paths)) == len(paths)
    assert paths[1].name == "café-nfd.bin"
    assert paths[9].name == "emoji-🚀-💾.bin"
    assert all(len(path.parts) > 4 for path in paths[-4:])
    assert fixture.unicode_cohort_summary()["fileCount"] == 16


@pytest.mark.unit
def test_prune_superseded_fixture_paths_preserves_neighboring_files(tmp_path: Path) -> None:
    root = tmp_path / "library"
    superseded = fixture.superseded_unicode_baseline_paths()
    for relative in superseded:
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(b"legacy")
    neighbor = root / "group-098" / "leaf-091" / "file-098916.bin"
    neighbor.write_bytes(b"keep")

    removed = fixture.prune_superseded_fixture_paths(root)

    assert removed == len(fixture.UNICODE_FILE_NAMES)
    assert all(not (root / relative).exists() for relative in superseded)
    assert neighbor.read_bytes() == b"keep"
    assert not (root / "group-098" / "leaf-090").exists()


@pytest.mark.unit
def test_native_length_helpers_and_name_probe_are_explicit(tmp_path: Path) -> None:
    expected_emoji_length = 2 if storage.native_length_unit() == "utf16CodeUnits" else 4
    assert storage.native_text_length("🚀") == expected_emoji_length
    assert storage.maximum_native_component_length(tmp_path / "café") >= 4

    capabilities = storage.detect_name_capabilities(tmp_path)

    assert set(capabilities) == {
        "caseDistinctNames",
        "normalizationDistinctNames",
        "caseCollisionDisposition",
        "normalizationCollisionDisposition",
    }
    assert capabilities["caseCollisionDisposition"] in {
        "supported",
        "skipped-native-alias",
    }
    assert capabilities["normalizationCollisionDisposition"] in {
        "supported",
        "skipped-native-alias",
    }
    assert not (tmp_path / ".emulebb-capability-probe").exists()


@pytest.mark.parametrize("limit", ["bytes", "files"])
def test_fixture_writeback_drains_at_owned_byte_and_file_bounds(tmp_path, monkeypatch, limit):
    page = mmap.PAGESIZE
    sizes = [page + 1, 1, 2] if limit == "bytes" else [1, 2, 3]
    submit, complete = storage._SYNC_FILE_RANGE_WRITE, storage._SYNC_FILE_RANGE_COMPLETE
    expected = ([submit, complete, submit, submit, complete, complete] if limit == "bytes"
                else [submit, submit, complete, complete, submit, complete])
    operations = []
    writeback = storage.FixtureWriteback(max_bytes=2 * page if limit == "bytes" else 8 * page,
                                         max_files=2 if limit == "files" else 8)

    def sync(fd, size, flags):
        assert os.fstat(fd).st_size == size
        operations.append((fd, size, flags))

    monkeypatch.setattr(storage, "_writeback_file_range", sync)
    with writeback:
        for i, size in enumerate(sizes):
            # The production atomic path retains open handles across rename on Linux.
            fixture.write_payload(tmp_path / str(i), bytes([i]) * size, atomic=False, writeback=writeback)
        assert operations[-1][2] == submit
    assert [flags for _, _, flags in operations] == expected
    assert [size for _, size, flags in operations if flags == complete] == sizes
    for fd, _, _ in operations:
        with pytest.raises(OSError):
            os.fstat(fd)
    for i, size in enumerate(sizes):
        assert (tmp_path / str(i)).read_bytes() == bytes([i]) * size


@pytest.mark.parametrize("failure", ["submit", "drain", "caller"])
def test_fixture_writeback_closes_all_owned_handles_on_failure(tmp_path, monkeypatch, failure):
    fds = []

    def sync(fd, size, flags):
        if flags == storage._SYNC_FILE_RANGE_WRITE:
            fds.append(fd)
            if failure == "submit" and size == 2:
                raise OSError("submit failed")
        elif failure == "drain":
            raise OSError("drain failed")

    monkeypatch.setattr(storage, "_writeback_file_range", sync)
    writeback = storage.FixtureWriteback()
    with pytest.raises(OSError, match=f"{failure} failed"), writeback:
        for size in (1, 2):
            fixture.write_payload(tmp_path / str(size), bytes(size), atomic=False, writeback=writeback)
        if failure == "caller":
            raise OSError("caller failed")
    assert len(set(fds)) == 2
    for fd in fds:
        with pytest.raises(OSError):
            os.fstat(fd)


def test_fixture_writeback_rejects_oversized_file_before_creating_it(tmp_path):
    writeback = storage.FixtureWriteback(max_bytes=mmap.PAGESIZE)
    path = tmp_path / "payload"
    with pytest.raises(ValueError, match="batch byte limit"), writeback:
        fixture.write_payload(path, bytes(mmap.PAGESIZE + 1), writeback=writeback)
    assert list(tmp_path.iterdir()) == []


@pytest.mark.skipif(sys.platform != "linux", reason="Linux owned-file range writeback")
def test_fixture_writeback_supports_real_atomic_linux_writes(tmp_path):
    path = tmp_path / "payload"
    payload = b"owned fixture sample"
    with storage.FixtureWriteback() as writeback:
        fixture.write_payload(path, payload, writeback=writeback)
    assert path.read_bytes() == payload
    assert list(tmp_path.iterdir()) == [path]
