from __future__ import annotations

import sqlite3
import time
from contextlib import closing
from pathlib import Path

import pytest

from emule_test_harness import rust_metadata
from emule_test_harness.paths import get_required_emule_workspace_root
from emule_test_harness.workspace_layout import contract_repository


def rust_repo() -> Path:
    return contract_repository(get_required_emule_workspace_root(), Path(__file__).resolve().parents[2], "emulebb-rust")


@pytest.mark.parametrize("expected,selected", [(160, 160), (159, 159), (False, 0), (150.0, 150), (147, 150)])
def test_historical_schema_accepts_only_registered_fixture_sources(tmp_path, expected, selected):
    source = tmp_path / "crates/emulebb-metadata/src"
    source.mkdir(parents=True)
    (source / "schema.rs").write_text(
        f'pub const SCHEMA_ID: &str = "emulebb.metadata";\npub const SCHEMA_VERSION: i64 = {selected};\n',
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="historical profile schema"):
        rust_metadata.require_historical_profile_schema(tmp_path, expected)


def test_upgrade_fixture_covers_every_reconstructed_import_profile():
    assert rust_metadata.UPGRADE_FIXTURE_SOURCES == tuple(range(rust_metadata.UPGRADE_FIXTURE_SCHEMA - 1, 148, -1))


@pytest.mark.parametrize("source", rust_metadata.UPGRADE_FIXTURE_SOURCES)
def test_upgrade_fixture_tracks_selected_rust_schema(tmp_path, source):
    database = tmp_path / "metadata.db"
    rust_metadata.create_metadata_db(rust_repo(), database)
    with closing(sqlite3.connect(database)) as conn:
        conn.execute("INSERT INTO profile_compatibility(id, stable_schema) VALUES(1, ?)",
                     (rust_metadata.UPGRADE_FIXTURE_SCHEMA,))
        conn.execute("UPDATE app_settings SET overrides_json = json_object('sharing', "
                     "json_object('kadBuddyMaxSlots', 0, 'kadPublishMaxPacketsPerSecond', 7), "
                     "'network', json_object('autoSeedDiscovery', json('false'), 'autoConnect', json('false'), "
                     "'rememberKadBuddies', json('true'), 'publicStun', json('true')), "
                     "'transfers', json_object('maxConcurrentDownloads', NULL))")
        conn.commit()
        rust_metadata.prepare_upgrade_fixture(conn, source)
        assert bool(conn.execute("PRAGMA table_info(kad_buddy_candidates)").fetchall()) == (source >= 157)
        assert conn.execute(
            "SELECT json_type(overrides_json, '$.network.publicStun'), "
            "json_type(overrides_json, '$.network.rememberKadBuddies'), "
            "json_type(overrides_json, '$.network.autoSeedDiscovery'), "
            "json_type(overrides_json, '$.network.autoConnect') FROM app_settings"
        ).fetchone() == ("true" if source >= 160 else None, "true" if source >= 159 else None,
                         "false" if source >= 158 else None, "false")
        controls = conn.execute(
            "SELECT json_extract(overrides_json, '$.sharing.kadBuddyMaxSlots'), "
            "json_extract(overrides_json, '$.sharing.kadPublishMaxPacketsPerSecond'), "
            "json_type(overrides_json, '$.transfers.maxConcurrentDownloads') FROM app_settings"
        ).fetchone()
        assert controls == ((0, 7, "null") if source >= 156 else (None, None, "null"))
        assert conn.execute("SELECT schema_version FROM metadata_schema").fetchone() == (source,)
        assert conn.execute("PRAGMA integrity_check").fetchall() == [("ok",)]
        assert not conn.execute("PRAGMA foreign_key_check").fetchall()
        route = {row[1] for row in conn.execute("PRAGMA table_info(kad_outbound_publish_schedule)")}
        assert bool(conn.execute("PRAGMA table_info(peer_browse_snapshot_metadata)").fetchall()) == (source >= 155)
        route_columns = {"source_route", "source_ip", "source_tcp_port", "source_udp_port",
                         "buddy_ip", "buddy_kad_port"}
        assert route.intersection(route_columns) == (route_columns if source >= 154 else set())
        sources = {row[1] for row in conn.execute("PRAGMA table_info(download_job_sources)")}
        assert ("kad_low_id" in sources) == (source >= 153)
        assert ("verified_direct_at_s" in sources) == (source >= 161)
        indexes = {row[1] for row in conn.execute("PRAGMA index_list(download_job_sources)")}
        assert ("download_job_sources_verified_direct_idx" in indexes) == (source >= 161)
        assert not conn.execute("PRAGMA table_info(nat_port_hints)").fetchall()
        if source == 149:
            assert not conn.execute("SELECT 1 FROM sqlite_schema WHERE name='profile_compatibility'").fetchall()
        else:
            assert conn.execute("SELECT stable_schema FROM profile_compatibility").fetchone() == (source,)
        with pytest.raises(
            RuntimeError, match=f"requires schema {rust_metadata.UPGRADE_FIXTURE_SCHEMA}, found {source}"
        ):
            rust_metadata.prepare_upgrade_fixture(conn, 149)


@pytest.mark.parametrize("invalid", [148, 160.0, 161.0, 162])
def test_upgrade_fixture_rejects_invalid_sources_before_writing(invalid):
    with closing(sqlite3.connect(":memory:")) as conn:
        with pytest.raises(ValueError, match="unsupported source schema"):
            rust_metadata.prepare_upgrade_fixture(conn, invalid)
        assert not conn.in_transaction


def test_upgrade_fixture_rolls_back_an_unexpected_schema_shape(tmp_path):
    database = tmp_path / "metadata.db"
    rust_metadata.create_metadata_db(rust_repo(), database)
    with closing(sqlite3.connect(database)) as conn:
        conn.execute("DROP INDEX download_job_sources_kad_idx")
        with pytest.raises(sqlite3.OperationalError, match="no such index"):
            rust_metadata.prepare_upgrade_fixture(conn, 149)
        assert conn.execute("SELECT schema_version FROM metadata_schema").fetchone() == (
            rust_metadata.UPGRADE_FIXTURE_SCHEMA,
        )
        assert conn.execute("PRAGMA table_info(nat_port_hints)").fetchall()
        assert "verified_direct_at_s" in {row[1] for row in conn.execute("PRAGMA table_info(download_job_sources)")}
        indexes = {row[1] for row in conn.execute("PRAGMA index_list(download_job_sources)")}
        assert "download_job_sources_verified_direct_idx" in indexes
        assert conn.execute("PRAGMA table_info(peer_browse_snapshot_metadata)").fetchall()
        assert conn.execute("PRAGMA table_info(kad_buddy_candidates)").fetchall()
        assert "source_route" in {row[1] for row in conn.execute("PRAGMA table_info(kad_outbound_publish_schedule)")}


def test_create_metadata_db_preserves_existing_tables_on_schema_collision(tmp_path):
    database = tmp_path / "metadata.db"
    with sqlite3.connect(database) as conn:
        conn.execute("CREATE TABLE discovery_initialization (label TEXT)")
        conn.execute("INSERT INTO discovery_initialization VALUES ('preserved')")

    with pytest.raises(sqlite3.OperationalError, match="discovery_initialization already exists"):
        rust_metadata.create_metadata_db(rust_repo(), database)

    with sqlite3.connect(database) as conn:
        assert conn.execute("SELECT name FROM sqlite_schema").fetchall() == [("discovery_initialization",)]
        assert conn.execute("SELECT label FROM discovery_initialization").fetchall() == [("preserved",)]


def test_create_metadata_db_rolls_back_schema_when_a_seed_fails(tmp_path, monkeypatch):
    database = tmp_path / "metadata.db"
    rust = rust_repo()
    schema = rust_metadata._schema_sql(rust)
    monkeypatch.setattr(rust_metadata, "_schema_sql", lambda _: schema + """
        CREATE TRIGGER fail_settings_seed BEFORE INSERT ON app_settings
        BEGIN SELECT RAISE(ABORT, 'fixture seed fault'); END;
    """)

    with pytest.raises(sqlite3.IntegrityError, match="fixture seed fault"):
        rust_metadata.create_metadata_db(rust, database)

    with sqlite3.connect(database) as conn:
        assert conn.execute("SELECT name FROM sqlite_schema").fetchall() == []


def test_legacy_ratings_belong_only_to_a_fresh_stopped_job(tmp_path):
    database = tmp_path / "metadata.db"
    rust_metadata.create_metadata_db(rust_repo(), database)
    rust_metadata.seed_retained_download_scale(database, count=10)
    job_id = rust_metadata.seed_legacy_peer_ratings(database)
    with sqlite3.connect(database) as conn:
        assert conn.execute("SELECT file_rating FROM download_job_sources WHERE job_id=? ORDER BY id",
                            (job_id,)).fetchall() == [(0,), (1,), (6,), (5,), (6,), (255,)]
    with pytest.raises(ValueError, match="fresh stopped"):
        rust_metadata.seed_legacy_peer_ratings(database)


def test_retained_download_scale_fixture_has_consistent_counts_and_no_storage_authority(tmp_path):
    database = tmp_path / "metadata.db"
    rust_metadata.create_metadata_db(rust_repo(), database)
    counts = rust_metadata.seed_retained_download_scale(database, count=1000)
    assert counts == {"jobs": 1000, "completed": 990, "stopped": 9, "queued": 1}
    with sqlite3.connect(database) as conn:
        assert conn.execute("PRAGMA foreign_key_check").fetchall() == []
        assert conn.execute("SELECT unfinished,completed FROM download_job_counts").fetchone() == (10, 990)
        assert conn.execute("SELECT count(*) FROM download_content_verifications").fetchone() == (990,)
        assert conn.execute("SELECT count(*) FROM download_jobs WHERE storage_path_id IS NOT NULL OR delivery_ownership='owned'").fetchone() == (0,)
        assert conn.execute("SELECT count(*) FROM known_files k JOIN download_jobs j ON k.latest_download_job_id=j.id AND j.known_file_id=k.id").fetchone() == (1000,)
        before = conn.execute("SELECT count(*) FROM known_files").fetchone()
    assert not (tmp_path / "absent-scale-outputs").exists()
    with pytest.raises(ValueError, match="empty download collection"):
        rust_metadata.seed_retained_download_scale(database, count=1000)
    with sqlite3.connect(database) as conn:
        assert conn.execute("SELECT count(*) FROM known_files").fetchone() == before


@pytest.mark.parametrize(("jobs", "unfinished"), [(100, 2), (1000, 20)])
def test_small_retained_fixture_keeps_the_exact_stopped_cohort(tmp_path, jobs, unfinished):
    database = tmp_path / "metadata.db"
    rust_metadata.create_metadata_db(rust_repo(), database)
    counts = rust_metadata.seed_retained_download_scale(database, count=jobs, unfinished_count=unfinished)
    assert counts == {"jobs": jobs, "completed": jobs - unfinished, "stopped": unfinished, "queued": 0}
    with sqlite3.connect(database) as conn:
        assert conn.execute("SELECT unfinished,completed FROM download_job_counts").fetchone() == (
            unfinished, jobs - unfinished,
        )


def test_retained_scale_fixture_rolls_back_the_whole_batch_on_a_write_failure(tmp_path):
    database = tmp_path / "metadata.db"
    rust_metadata.create_metadata_db(rust_repo(), database)
    with sqlite3.connect(database) as conn:
        conn.executescript("""CREATE TRIGGER fail_scale BEFORE INSERT ON download_jobs
                            WHEN new.display_name='retained-000000050.bin'
                            BEGIN SELECT RAISE(ABORT,'fixture fault'); END;""")
    with pytest.raises(sqlite3.IntegrityError, match="fixture fault"):
        rust_metadata.seed_retained_download_scale(database, count=1000)
    with sqlite3.connect(database) as conn:
        for table in ("download_jobs", "known_files", "local_paths", "download_content_verifications"):
            assert conn.execute(f"SELECT count(*) FROM {table}").fetchone() == (0,)
        assert conn.execute("SELECT unfinished,completed FROM download_job_counts").fetchone() == (0, 0)


def test_local_discovery_initializes_both_current_schema_domains(tmp_path):
    database = tmp_path / "metadata.db"
    rust_metadata.create_metadata_db(rust_repo(), database)
    with sqlite3.connect(database) as conn:
        assert conn.execute("SELECT domain, status FROM discovery_initialization ORDER BY domain").fetchall() == [
            ("kad", "pending"), ("servers", "pending")
        ]
    rust_metadata.initialize_local_discovery(rust_repo(), database)
    with sqlite3.connect(database) as conn:
        assert conn.execute("SELECT domain, status FROM discovery_initialization ORDER BY domain").fetchall() == [
            ("kad", "initialized"), ("servers", "initialized")
        ]


def test_local_discovery_missing_domain_rolls_back_without_repair(tmp_path):
    database = tmp_path / "metadata.db"
    rust_metadata.create_metadata_db(rust_repo(), database)
    with sqlite3.connect(database) as conn:
        conn.execute("DELETE FROM discovery_initialization WHERE domain = 'kad'")
    with pytest.raises(RuntimeError, match="both canonical initialization rows"):
        rust_metadata.initialize_local_discovery(rust_repo(), database)
    with sqlite3.connect(database) as conn:
        assert conn.execute("SELECT domain, status FROM discovery_initialization").fetchall() == [("servers", "pending")]


def test_local_discovery_missing_database_is_not_created(tmp_path):
    database = tmp_path / "missing.db"
    with pytest.raises(sqlite3.OperationalError):
        rust_metadata.initialize_local_discovery(rust_repo(), database)
    assert not database.exists()


def test_discovery_snapshot_reads_current_initialization_and_counts(tmp_path):
    database = tmp_path / "metadata.db"
    rust_metadata.create_metadata_db(rust_repo(), database)
    rust_metadata.seed_server(database, {"host": "127.0.0.1", "port": 24661})
    rust_metadata.replace_kad_bootstrap_endpoints(database, ["127.0.0.1:24672"])
    rust_metadata.initialize_local_discovery(rust_repo(), database)
    snapshot = rust_metadata.read_discovery_snapshot(rust_repo(), database)
    assert snapshot == {
        "servers": {"status": "initialized", "count": 1},
        "kad": {"status": "initialized", "revision": 0, "contactCount": 0,
                "bootstrapEndpointCount": 1, "bootstrapEndpoints": ["127.0.0.1:24672"]},
    }


def test_discovery_snapshot_missing_database_is_not_created(tmp_path):
    database = tmp_path / "missing.db"
    with pytest.raises(sqlite3.OperationalError):
        rust_metadata.read_discovery_snapshot(rust_repo(), database)
    assert not database.exists()


def test_discovery_snapshot_rejects_inconsistent_current_marker_without_writes(tmp_path):
    database = tmp_path / "metadata.db"
    rust_metadata.create_metadata_db(rust_repo(), database)
    with sqlite3.connect(database) as connection:
        connection.execute("UPDATE metadata_schema SET schema_version=schema_version+1")
    before = database.read_bytes()
    with pytest.raises(RuntimeError, match="current metadata schema marker"):
        rust_metadata.read_discovery_snapshot(rust_repo(), database)
    assert database.read_bytes() == before


def test_discovery_snapshot_does_not_mix_a_concurrent_initialization(tmp_path, monkeypatch):
    database = tmp_path / "metadata.db"
    rust_metadata.create_metadata_db(rust_repo(), database)
    original_connect = sqlite3.connect
    with original_connect(database) as connection:
        connection.execute("PRAGMA journal_mode=WAL")
    seeded = []

    class SnapshotConnection(_TrackedConnection):
        def execute(self, sql, *args):
            cursor = self._connection.execute(sql, *args)
            if sql.startswith("SELECT schema_id") and not seeded:
                seeded.append(True)
                rust_metadata.seed_server(database, {"host": "127.0.0.1", "port": 24661})
            return cursor

    monkeypatch.setattr(rust_metadata.sqlite3, "connect", lambda *args, **kwargs:
                        SnapshotConnection(original_connect(*args, **kwargs)))
    snapshot = rust_metadata.read_discovery_snapshot(rust_repo(), database)
    assert seeded == [True]
    assert snapshot["servers"] == {"status": "pending", "count": 0}
    with original_connect(database) as connection:
        assert connection.execute("SELECT status FROM discovery_initialization WHERE domain='servers'").fetchone() == ("initialized",)
        assert connection.execute("SELECT count(*) FROM servers").fetchone() == (1,)


def test_local_discovery_wrong_current_marker_does_not_mutate(tmp_path):
    database = tmp_path / "metadata.db"
    rust_metadata.create_metadata_db(rust_repo(), database)
    with sqlite3.connect(database) as conn:
        conn.execute("UPDATE metadata_schema SET schema_version = schema_version + 1")
    with pytest.raises(RuntimeError, match="current metadata schema marker"):
        rust_metadata.initialize_local_discovery(rust_repo(), database)
    with sqlite3.connect(database) as conn:
        assert conn.execute("SELECT domain, status FROM discovery_initialization ORDER BY domain").fetchall() == [
            ("kad", "pending"), ("servers", "pending")
        ]


@pytest.mark.parametrize("operation", ["seed", "clear"])
def test_server_fixture_mutation_rolls_back_when_initialization_row_missing(tmp_path, operation):
    database = tmp_path / "metadata.db"
    rust_metadata.create_metadata_db(rust_repo(), database)
    rust_metadata.seed_server(database, {"host": "192.0.2.10", "port": 4661})
    with sqlite3.connect(database) as conn:
        conn.execute("DELETE FROM discovery_initialization WHERE domain = 'servers'")
        before = conn.execute("SELECT address, port FROM servers").fetchall()
    with pytest.raises(RuntimeError, match="canonical initialization row"):
        if operation == "seed":
            rust_metadata.seed_server(database, {"host": "192.0.2.20", "port": 4661})
        else:
            rust_metadata.clear_servers(database)
    with sqlite3.connect(database) as conn:
        assert conn.execute("SELECT address, port FROM servers").fetchall() == before


def test_library_seed_calendar_times_use_seconds(tmp_path):
    database = tmp_path / "metadata.db"
    rust_metadata.create_metadata_db(rust_repo(), database)
    before = int(time.time())
    rust_metadata.seed_indexed_file(database, ed2k_hash="11" * 16, name="Sample File.bin",
                                    size_bytes=32, origin="local_share")
    with sqlite3.connect(database) as conn:
        for table in ("known_files", "known_file_origins", "file_names", "file_name_origins"):
            first, last = conn.execute(f"SELECT first_seen_at_s,last_seen_at_s FROM {table}").fetchone()
            assert before <= first <= last <= int(time.time())


def test_profile_and_identity_fixture_calendar_times_are_seconds(tmp_path):
    database = tmp_path / "metadata.db"
    before = int(time.time())
    rust_metadata.create_metadata_db(rust_repo(), database)
    rust_metadata.seed_local_user_hash(database, bytes([0x11]) * 16)
    with sqlite3.connect(database) as conn:
        rows = conn.execute("SELECT created_at_s FROM metadata_schema UNION ALL SELECT created_at_s FROM profile UNION ALL SELECT updated_at_s FROM profile UNION ALL SELECT created_at_s FROM local_identities UNION ALL SELECT updated_at_s FROM local_identities").fetchall()
        assert len(rows) == 5
        assert all(before <= row[0] <= int(time.time()) for row in rows)
        conn.execute("UPDATE local_identities SET created_at_s=1")
    rust_metadata.seed_local_user_hash(database, bytes([0x22]) * 16)
    with sqlite3.connect(database) as conn:
        created, updated = conn.execute("SELECT created_at_s,updated_at_s FROM local_identities").fetchone()
        assert created == 1
        assert before <= updated <= int(time.time())


def test_server_fixture_calendar_times_are_seconds_and_preserve_first_seen(tmp_path):
    database = tmp_path / "metadata.db"
    rust_metadata.create_metadata_db(rust_repo(), database)
    before = int(time.time())
    rust_metadata.seed_server(database, {"host": "seed.example", "port": 4661})
    with sqlite3.connect(database) as conn:
        first, last, deleted = conn.execute(
            "SELECT first_seen_at_s,last_seen_at_s,deleted_at_s FROM servers"
        ).fetchone()
        assert before <= first <= int(time.time())
        assert last == first and deleted is None
        conn.execute("UPDATE servers SET first_seen_at_s=1,last_seen_at_s=2")
    rust_metadata.seed_server(database, {"host": "seed.example", "port": 4661})
    with sqlite3.connect(database) as conn:
        first, last = conn.execute("SELECT first_seen_at_s,last_seen_at_s FROM servers").fetchone()
        assert first == 1
        assert before <= last <= int(time.time())


def test_server_fixture_ids_preserve_updates_and_do_not_revive_or_reuse(tmp_path):
    database = tmp_path / "metadata.db"
    rust_metadata.create_metadata_db(rust_repo(), database)
    rust_metadata.seed_server(database, {"host": "seed.example", "port": 4661})
    with sqlite3.connect(database) as conn:
        first = conn.execute("SELECT id FROM servers").fetchone()[0]
    rust_metadata.seed_server(database, {"host": "SEED.EXAMPLE", "port": 4661, "name": "Updated Server"})
    with sqlite3.connect(database) as conn:
        assert conn.execute("SELECT id,address,name FROM servers").fetchall() == [(first, "seed.example", "Updated Server")]
        conn.execute("UPDATE servers SET deleted_at_s=0 WHERE id=?", (first,))
    rust_metadata.seed_server(database, {"host": "seed.example", "port": 4661})
    with sqlite3.connect(database) as conn:
        second = conn.execute("SELECT id FROM servers WHERE deleted_at_s IS NULL").fetchone()[0]
        assert second > first
        assert conn.execute("SELECT deleted_at_s FROM servers WHERE id=?", (first,)).fetchone() == (0,)
    rust_metadata.clear_servers(database)
    rust_metadata.seed_server(database, {"host": "192.0.2.1", "port": 4661})
    with sqlite3.connect(database) as conn:
        assert conn.execute("SELECT id FROM servers").fetchone()[0] > second


def test_failed_server_seed_does_not_complete_initialization(tmp_path):
    database = tmp_path / "metadata.db"
    rust_metadata.create_metadata_db(rust_repo(), database)
    with pytest.raises(sqlite3.IntegrityError):
        rust_metadata.seed_server(database, {
            "host": "192.0.2.10", "port": 4661, "serverPriority": "invalid"
        })
    with sqlite3.connect(database) as conn:
        assert conn.execute("SELECT status FROM discovery_initialization WHERE domain = 'servers'").fetchone() == ("pending",)
        assert conn.execute("SELECT count(*) FROM servers").fetchone() == (0,)


class _TrackedConnection:
    def __init__(self, connection: sqlite3.Connection) -> None:
        self._connection = connection
        self.closed = False

    def __enter__(self) -> _TrackedConnection:
        return self

    def __exit__(self, *args: object) -> bool:
        return self._connection.__exit__(*args)

    def __getattr__(self, name: str) -> object:
        return getattr(self._connection, name)

    def close(self) -> None:
        self.closed = True
        self._connection.close()


@pytest.mark.unit
def test_metadata_writes_close_sqlite_connection(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    metadata_db = tmp_path / rust_metadata.RUST_PROFILE_METADATA_FILE
    rust_metadata.create_metadata_db(rust_repo(), metadata_db)

    original_connect = sqlite3.connect
    tracked: list[_TrackedConnection] = []

    def connect(*args: object, **kwargs: object) -> _TrackedConnection:
        connection = _TrackedConnection(original_connect(*args, **kwargs))
        tracked.append(connection)
        return connection

    monkeypatch.setattr(rust_metadata.sqlite3, "connect", connect)

    rust_metadata.edit_app_settings(rust_repo(), metadata_db, {"network.ed2kEnabled": False})

    assert len(tracked) == 1
    assert tracked[0].closed is True


@pytest.mark.unit
def test_seed_indexed_file_persists_explicit_origin_metadata(tmp_path: Path) -> None:
    metadata_db = tmp_path / rust_metadata.RUST_PROFILE_METADATA_FILE
    rust_metadata.create_metadata_db(rust_repo(), metadata_db)

    rust_metadata.seed_indexed_file(
        metadata_db,
        ed2k_hash="00112233445566778899aabbccddeeff",
        name="Passive Cache Result.bin",
        size_bytes=4096,
        content_type="archive",
        availability_score=2,
        origin="passive_cache",
    )

    with sqlite3.connect(metadata_db) as connection:
        file_origin = connection.execute(
            "SELECT origin, size_bytes, content_type, availability_score "
            "FROM known_file_origins"
        ).fetchone()
        name_origin = connection.execute(
            "SELECT origin FROM file_name_origins"
        ).fetchone()

    assert file_origin == ("passive_cache", 4096, "archive", 2)
    assert name_origin == ("passive_cache",)


@pytest.mark.unit
def test_download_seed_owns_job_identity_hashsets_and_ranges(tmp_path: Path) -> None:
    metadata_db = tmp_path / rust_metadata.RUST_PROFILE_METADATA_FILE
    rust_metadata.create_metadata_db(rust_repo(), metadata_db)
    ed2k_hash = "00112233445566778899aabbccddeeff"
    job_id = rust_metadata.seed_download_job(
        metadata_db, ed2k_hash=ed2k_hash, name="Download.bin",
        size_bytes=8, piece_size=8, completed=True,
        md4_hashset_acquired=True, md4_hashset=["11" * 16],
        aich_hashset_acquired=True, aich_root="22" * 20,
        aich_root_origin="operator_link", aich_hashset=["33" * 20],
        upload_priority="auto",
    )
    manifest = rust_metadata.read_download_job_manifest(metadata_db, job_id)
    assert manifest is not None
    assert manifest["job_id"] == job_id and manifest["file_hash"] == ed2k_hash
    assert manifest["completed"] is True
    assert manifest["upload_priority"] == "auto"
    assert manifest["auto_upload_priority"] is True
    assert manifest["intent"] == "started"
    assert manifest["md4_hashset"] == ["11" * 16]
    assert manifest["aich_hashset"] == ["33" * 20]
    assert (manifest["aich_root"], manifest["aich_root_origin"], manifest["aich_trust_generation"]) == (
        "22" * 20, "operator_link", 1,
    )
    assert (manifest["execution_generation"], manifest["selected_temp_path_id"],
            manifest["storage_path_id"], manifest["storage_directory_marker_id"],
            manifest["terminal_completed_at_s"], manifest["completion_history"]) == (
        0, None, None, None, None, None,
    )
    rust_metadata.require_current_profile_database(rust_repo(), metadata_db)
    with sqlite3.connect(metadata_db) as conn:
        assert conn.execute("SELECT prefix_bytes,present_bytes FROM download_job_pieces WHERE job_id=?", (job_id,)).fetchall() == [(8, 8)]
        assert conn.execute("SELECT checkpointed_bytes FROM download_jobs WHERE id=?", (job_id,)).fetchone() == (8,)
        conn.execute("PRAGMA foreign_keys = ON")
        assert conn.execute("SELECT count(*) FROM verified_local_content").fetchone() == (0,)
        assert conn.execute("SELECT count(*) FROM local_file_instances").fetchone() == (0,)
        assert conn.execute("SELECT aich_root, aich_root_origin FROM known_files").fetchone() == (None, None)
        assert conn.execute("SELECT latest_download_job_id FROM known_files").fetchone() == (int(job_id),)
        conn.execute("UPDATE known_files SET latest_download_job_id = NULL")
        conn.execute("DELETE FROM download_jobs")
        for table in ("download_job_md4_part_hashes", "download_job_aich_part_hashes",
                      "download_job_verified_ranges", "download_job_pieces"):
            assert conn.execute(f"SELECT count(*) FROM {table}").fetchone() == (0,)
        assert conn.execute("SELECT count(*) FROM known_files").fetchone() == (1,)
    assert rust_metadata.read_download_job_manifest(metadata_db, job_id) is None


@pytest.mark.unit
@pytest.mark.parametrize("origin", [None, "local_computed", "network_consensus", "stock_import"])
def test_download_seed_requires_explicit_operator_link_provenance(tmp_path: Path, origin: str | None) -> None:
    metadata_db = tmp_path / rust_metadata.RUST_PROFILE_METADATA_FILE
    rust_metadata.create_metadata_db(rust_repo(), metadata_db)
    with pytest.raises(ValueError, match="explicit operator_link"):
        rust_metadata.seed_download_job(
            metadata_db, ed2k_hash="11" * 16, name="Download.bin", size_bytes=8, piece_size=8,
            aich_root="22" * 20, aich_root_origin=origin,
        )
    with sqlite3.connect(metadata_db) as conn:
        assert conn.execute("SELECT count(*) FROM known_files").fetchone() == (0,)
        assert conn.execute("SELECT count(*) FROM download_jobs").fetchone() == (0,)


@pytest.mark.unit
def test_download_seed_without_root_preserves_no_aich_authority(tmp_path: Path) -> None:
    metadata_db = tmp_path / rust_metadata.RUST_PROFILE_METADATA_FILE
    rust_metadata.create_metadata_db(rust_repo(), metadata_db)
    job_id = rust_metadata.seed_download_job(
        metadata_db, ed2k_hash="11" * 16, name="Download.bin", size_bytes=8, piece_size=8,
        sources=[{"ip": "192.0.2.44", "tcp_port": 4662}],
    )
    manifest = rust_metadata.read_download_job_manifest(metadata_db, job_id)
    assert (manifest["aich_root"], manifest["aich_root_origin"], manifest["aich_trust_generation"]) == (None, None, 0)
    assert manifest["sources"] == [{"ip": "192.0.2.44", "tcp_port": 4662, "user_hash": None}]
    with pytest.raises(ValueError, match="require an accepted root"):
        rust_metadata.seed_download_job(
            metadata_db, ed2k_hash="33" * 16, name="Invalid.bin", size_bytes=8, piece_size=8,
            aich_hashset_acquired=True,
        )
    with sqlite3.connect(metadata_db) as conn:
        assert conn.execute("SELECT count(*) FROM known_files").fetchone() == (1,)


@pytest.mark.unit
@pytest.mark.parametrize("origin", ["local_computed", "stock_import"])
def test_download_seed_inherits_stronger_accepted_identity_without_local_rows(tmp_path: Path, origin: str) -> None:
    metadata_db = tmp_path / rust_metadata.RUST_PROFILE_METADATA_FILE
    rust_metadata.create_metadata_db(rust_repo(), metadata_db)
    with sqlite3.connect(metadata_db) as conn:
        conn.execute(
            "INSERT INTO known_files(ed2k_hash,size_bytes,display_name,aich_root,aich_root_origin,"
            "first_seen_at_s,last_seen_at_s,updated_at_s) VALUES (?,8,'Accepted.bin',?,?,0,0,0)",
            (bytes.fromhex("11" * 16), bytes.fromhex("22" * 20), origin),
        )
    job_id = rust_metadata.seed_download_job(
        metadata_db, ed2k_hash="11" * 16, name="Download.bin", size_bytes=8, piece_size=8,
        aich_root="22" * 20, aich_root_origin="operator_link",
    )
    manifest = rust_metadata.read_download_job_manifest(metadata_db, job_id)
    assert (manifest["aich_root"], manifest["aich_root_origin"], manifest["aich_trust_generation"]) == ("22" * 20, origin, 1)
    with sqlite3.connect(metadata_db) as conn:
        assert conn.execute("SELECT aich_root_origin,display_name FROM known_files").fetchone() == (origin, "Accepted.bin")
        assert conn.execute("SELECT count(*) FROM verified_local_content").fetchone() == (0,)


@pytest.mark.unit
@pytest.mark.parametrize("conflict", ["root", "size"])
def test_download_seed_rejects_accepted_identity_conflicts_before_mutation(tmp_path: Path, conflict: str) -> None:
    metadata_db = tmp_path / rust_metadata.RUST_PROFILE_METADATA_FILE
    rust_metadata.create_metadata_db(rust_repo(), metadata_db)
    with sqlite3.connect(metadata_db) as conn:
        conn.execute(
            "INSERT INTO known_files(ed2k_hash,size_bytes,display_name,aich_root,aich_root_origin,"
            "first_seen_at_s,last_seen_at_s,updated_at_s) VALUES (?,8,'Accepted.bin',?,'stock_import',0,0,0)",
            (bytes.fromhex("11" * 16), bytes.fromhex("22" * 20)),
        )
    with pytest.raises(ValueError, match="conflicts with accepted"):
        rust_metadata.seed_download_job(
            metadata_db, ed2k_hash="11" * 16, name="Changed.bin", size_bytes=9 if conflict == "size" else 8,
            piece_size=8, aich_root="33" * 20 if conflict == "root" else "22" * 20,
            aich_root_origin="operator_link", completed=True,
        )
    with sqlite3.connect(metadata_db) as conn:
        assert conn.execute("SELECT size_bytes,display_name,aich_root_origin FROM known_files").fetchone() == (
            8, "Accepted.bin", "stock_import",
        )
        assert conn.execute("SELECT count(*) FROM download_jobs").fetchone() == (0,)


@pytest.mark.unit
def test_download_seed_rejects_active_job_reseed_without_losing_progress(tmp_path: Path) -> None:
    metadata_db = tmp_path / rust_metadata.RUST_PROFILE_METADATA_FILE
    rust_metadata.create_metadata_db(rust_repo(), metadata_db)
    first_id = rust_metadata.seed_download_job(
        metadata_db, ed2k_hash="11" * 16, name="Download.bin", size_bytes=8, piece_size=8,
        aich_root="22" * 20, aich_root_origin="operator_link", completed=True,
        md4_hashset_acquired=True, md4_hashset=["33" * 16],
    )
    with sqlite3.connect(metadata_db) as conn:
        before = list(conn.iterdump())
    with pytest.raises(ValueError, match="cannot reseed established"):
        rust_metadata.seed_download_job(
            metadata_db, ed2k_hash="11" * 16, name="Changed.bin", size_bytes=8, piece_size=8,
        )
    with sqlite3.connect(metadata_db) as conn:
        assert list(conn.iterdump()) == before
    assert rust_metadata.read_download_job_manifest(metadata_db, first_id)["md4_hashset"] == ["33" * 16]


@pytest.mark.unit
def test_download_manifest_reads_job_identity_without_known_identity_fallback(tmp_path: Path) -> None:
    metadata_db = tmp_path / rust_metadata.RUST_PROFILE_METADATA_FILE
    rust_metadata.create_metadata_db(rust_repo(), metadata_db)
    job_id = rust_metadata.seed_download_job(
        metadata_db, ed2k_hash="11" * 16, name="Download.bin", size_bytes=8, piece_size=8,
    )
    with sqlite3.connect(metadata_db) as conn:
        conn.execute(
            "UPDATE known_files SET size_bytes=8,aich_root=?,aich_root_origin='operator_link'",
            (bytes.fromhex("22" * 20),),
        )
    manifest = rust_metadata.read_download_job_manifest(metadata_db, job_id)
    assert (manifest["aich_root"], manifest["aich_root_origin"], manifest["aich_trust_generation"]) == (None, None, 0)
    with sqlite3.connect(metadata_db) as conn:
        conn.execute(
            "UPDATE download_jobs SET aich_root=?,aich_root_origin='network_consensus',aich_trust_generation=7",
            (bytes.fromhex("33" * 20),),
        )
    manifest = rust_metadata.read_download_job_manifest(metadata_db, job_id)
    assert (manifest["aich_root"], manifest["aich_root_origin"], manifest["aich_trust_generation"]) == (
        "33" * 20, "network_consensus", 7,
    )


@pytest.mark.unit
@pytest.mark.parametrize("history_aich_verified", [0, 1])
def test_download_manifest_reports_scoped_aich_evidence(tmp_path: Path, history_aich_verified: int) -> None:
    metadata_db = tmp_path / rust_metadata.RUST_PROFILE_METADATA_FILE
    rust_metadata.create_metadata_db(rust_repo(), metadata_db)
    with sqlite3.connect(metadata_db) as conn:
        known_file_id = conn.execute(
            "INSERT INTO known_files(ed2k_hash,size_bytes,display_name,aich_root,aich_root_origin,"
            "first_seen_at_s,last_seen_at_s,updated_at_s) VALUES (?,8,'Accepted.bin',?,'stock_import',0,0,0)",
            (bytes.fromhex("11" * 16), bytes.fromhex("22" * 20)),
        ).lastrowid
        conn.execute(
            "INSERT INTO download_content_verifications(known_file_id,display_name,aich_root_verified,"
            "first_verified_at_s,last_verified_at_s) VALUES (?,'History.bin',?,1,2)",
            (known_file_id, history_aich_verified),
        )
        conn.execute(
            "INSERT INTO verified_local_content(known_file_id,display_name,part_size_bytes,part_count,aich_root_verified) "
            "VALUES (?,'Local.bin',8,1,?)", (known_file_id, 1 - history_aich_verified),
        )
    job_id = rust_metadata.seed_download_job(
        metadata_db, ed2k_hash="11" * 16, name="Download.bin", size_bytes=8, piece_size=8,
    )
    manifest = rust_metadata.read_download_job_manifest(metadata_db, job_id)
    assert manifest["aich_root"] == "22" * 20
    assert manifest["completion_history"] == {
        "size_bytes": 8, "aich_root": "22" * 20 if history_aich_verified else None,
        "first_completed_at_s": 1, "last_completed_at_s": 2,
    }
    assert manifest["verified_local_content"]["aich_root"] == (None if history_aich_verified else "22" * 20)


@pytest.mark.unit
def test_download_seed_rolls_back_late_failure_and_does_not_reuse_job_id(tmp_path: Path) -> None:
    metadata_db = tmp_path / rust_metadata.RUST_PROFILE_METADATA_FILE
    rust_metadata.create_metadata_db(rust_repo(), metadata_db)
    first_id = rust_metadata.seed_download_job(
        metadata_db, ed2k_hash="11" * 16, name="Download.bin", size_bytes=8, piece_size=8,
        completed=True, md4_hashset_acquired=True, md4_hashset=["22" * 16],
    )
    with sqlite3.connect(metadata_db) as conn:
        before = list(conn.iterdump())
    with pytest.raises(ValueError, match="fromhex"):
        rust_metadata.seed_download_job(
            metadata_db, ed2k_hash="33" * 16, name="Changed.bin", size_bytes=8, piece_size=8,
            md4_hashset=["invalid-hash"],
        )
    with sqlite3.connect(metadata_db) as conn:
        assert list(conn.iterdump()) == before
        conn.execute("UPDATE known_files SET latest_download_job_id = NULL")
        conn.execute("DELETE FROM download_jobs WHERE id = ?", (int(first_id),))
    second_id = rust_metadata.seed_download_job(
        metadata_db, ed2k_hash="44" * 16, name="New.bin", size_bytes=8, piece_size=8,
    )
    assert int(second_id) > int(first_id)
    assert rust_metadata.read_download_job_manifest(metadata_db, first_id) is None


@pytest.mark.unit
def test_current_profile_preflight_requires_current_job_tables(tmp_path: Path) -> None:
    metadata_db = tmp_path / rust_metadata.RUST_PROFILE_METADATA_FILE
    rust_metadata.create_metadata_db(rust_repo(), metadata_db)
    with sqlite3.connect(metadata_db) as conn:
        conn.execute("DROP TABLE download_job_sources")
    with pytest.raises(RuntimeError, match="download_job_sources"):
        rust_metadata.require_current_profile_database(rust_repo(), metadata_db)


@pytest.mark.unit
def test_download_manifest_read_holds_one_snapshot_across_retirement(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    metadata_db = tmp_path / rust_metadata.RUST_PROFILE_METADATA_FILE
    rust_metadata.create_metadata_db(rust_repo(), metadata_db)
    job_id = rust_metadata.seed_download_job(
        metadata_db, ed2k_hash="11" * 16, name="Download.bin", size_bytes=8, piece_size=8,
        md4_hashset_acquired=True, md4_hashset=["22" * 16],
        sources=[{"ip": "192.0.2.44", "tcp_port": 4662}],
    )
    with sqlite3.connect(metadata_db) as conn:
        assert conn.execute("PRAGMA journal_mode=WAL").fetchone() == ("wal",)
    real_connect = sqlite3.connect
    retired = False

    class SnapshotConnection(sqlite3.Connection):
        def execute(self, sql, parameters=(), /):
            nonlocal retired
            if "FROM download_job_sources WHERE job_id" in sql and not retired:
                retired = True
                with real_connect(metadata_db) as writer:
                    writer.execute("DELETE FROM download_job_sources WHERE job_id = ?", (int(job_id),))
                    writer.execute("DELETE FROM download_job_md4_part_hashes WHERE job_id = ?", (int(job_id),))
            return super().execute(sql, parameters)

    def connection_with_interleaved_retirement(database, *args, **kwargs):
        if "mode=ro" in str(database):
            kwargs["factory"] = SnapshotConnection
        return real_connect(database, *args, **kwargs)

    monkeypatch.setattr(rust_metadata.sqlite3, "connect", connection_with_interleaved_retirement)
    manifest = rust_metadata.read_download_job_manifest(metadata_db, job_id)
    assert retired is True
    assert manifest["sources"] == [{"ip": "192.0.2.44", "tcp_port": 4662, "user_hash": None}]
    assert manifest["md4_hashset"] == ["22" * 16]
    with real_connect(metadata_db) as conn:
        assert conn.execute("SELECT count(*) FROM download_job_sources").fetchone() == (0,)
        assert conn.execute("SELECT count(*) FROM download_job_md4_part_hashes").fetchone() == (0,)


def test_search_observation_fixture_preserves_session_and_global_count_boundaries(tmp_path):
    database = tmp_path / "metadata.db"
    rust_metadata.create_metadata_db(rust_repo(), database)
    fixture = rust_metadata.seed_search_observation_fixture(rust_repo(), database)
    with sqlite3.connect(database) as connection:
        assert connection.execute("PRAGMA foreign_key_check").fetchall() == []
        counts = connection.execute(
            "SELECT o.observation_count,m.observation_count,o.first_seen_at_s,m.first_seen_at_s "
            "FROM search_result_observations m JOIN content_claim_observations o ON o.id=m.observation_id "
            "WHERE m.session_id=? ORDER BY o.id", (int(fixture["sessionId"]),),
        ).fetchall()
        assert counts == [(3,1,10,20),(1,1,30,30)]
        assert connection.execute(
            "SELECT session_id,claim_id,observation_id FROM search_result_source_evidence",
        ).fetchall() == [(int(fixture["sessionId"]), int(fixture["resultId"]), int(fixture["observationIds"][1]))]
        assert connection.execute(
            "SELECT source_count,complete_source_count,file_type,media_title,media_length_seconds,aich_root "
            "FROM content_claim_observations ORDER BY id",
        ).fetchall() == [(7, None, None, None, None, None), (9, 4, "pRo", "Sample Title", 0, bytes(range(20)))]
        assert connection.execute(
            "SELECT file_type,media_title,aich_root,rating FROM search_results WHERE session_id=?", (int(fixture["sessionId"]),),
        ).fetchone() == ("Pro", "Sample Title", bytes(range(20)), None)
        assert fixture["reportedAichHash"] == "AAAQEAYEAUDAOCAJBIFQYDIOB4IBCEQT"
        assert connection.execute("SELECT result_count FROM search_sessions WHERE id=?",(int(fixture["sessionId"]),)).fetchone() == (1,)


def test_canonical_settings_fixture_seeds_every_leaf_and_preserves_modes_and_revisions(tmp_path):
    database = tmp_path / "metadata.db"
    rust_metadata.create_metadata_db(rust_repo(), database)
    defaults = rust_metadata.saved_settings_defaults(rust_repo())
    assert rust_metadata.read_app_settings(database) == (1, {})
    assert rust_metadata.edit_app_settings(rust_repo(), database, {
        "network.nickname": "Sample Client", "transfers.maxConcurrentDownloads": 8,
        "network.nat.backendOrder": ["upnp"],
    }) == 2
    _, saved = rust_metadata.read_app_settings(database)
    assert saved == {
        "network": {"nickname": "Sample Client", "nat": {"backendOrder": ["upnp"]}},
        "transfers": {"maxConcurrentDownloads": 8},
    }
    assert rust_metadata.edit_app_settings(rust_repo(), database, {"transfers.maxConcurrentDownloads": None},
                                         reset=("network.nickname", "network.nat.backendOrder")) == 3
    assert rust_metadata.read_app_settings(database) == (3, {})
    assert rust_metadata.edit_app_settings(rust_repo(), database, {
        "network.nickname": defaults["network"]["nickname"]["value"],
    }) == 4
    assert rust_metadata.read_app_settings(database) == (4, {})


def test_schema_122_settings_fixture_preserves_complete_document_modes_and_revision(tmp_path, monkeypatch):
    database = tmp_path / "metadata.db"
    rust = rust_repo()
    defaults = rust_metadata.saved_settings_defaults(rust)
    schema = rust_metadata._schema_sql(rust).replace("overrides_json", "document_json")
    monkeypatch.setattr(rust_metadata, "_schema_sql", lambda _: schema)
    monkeypatch.setattr(rust_metadata, "_schema_marker", lambda _: ("emulebb.metadata", 122))
    rust_metadata.create_metadata_db(rust, database)
    assert rust_metadata.read_app_settings(database) == (1, defaults)

    assert rust_metadata.edit_app_settings(rust, database, {
        "network.nickname": "Sample Client", "network.nat.backendOrder": ["upnp"],
    }) == 2
    _, saved = rust_metadata.read_app_settings(database)
    assert saved["network"]["nickname"] == {"mode": "custom", "value": "Sample Client"}
    assert saved["network"]["nat"]["backendOrder"] == {"mode": "custom", "value": ["upnp"]}
    assert saved["storage"] == defaults["storage"]
    assert rust_metadata.edit_app_settings(rust, database, {
        "network.nickname": defaults["network"]["nickname"]["value"],
    }, reset=("network.nat.backendOrder",)) == 3
    assert rust_metadata.read_app_settings(database) == (3, defaults)

    with pytest.raises(ValueError, match="Unknown canonical setting key"):
        rust_metadata.edit_app_settings(rust, database, {"network.nickname": "New", "network.extension": True})
    assert rust_metadata.read_app_settings(database) == (3, defaults)
    with sqlite3.connect(database) as conn:
        conn.execute("UPDATE metadata_schema SET schema_version=123")
    with pytest.raises(RuntimeError, match="selected metadata schema marker"):
        rust_metadata.edit_app_settings(rust, database, {"network.nickname": "Wrong schema"})
    with sqlite3.connect(database) as conn:
        assert conn.execute("SELECT revision FROM app_settings").fetchone() == (3,)


@pytest.mark.parametrize("values,reset", [
    ({"network.extension": True}, ()),
    ({"network.nickname": "Sample"}, ("network.nickname",)),
    ({}, ("network.nickname", "network.nickname")),
    ({}, ()),
    ({"storage.tempDirectory": "x" * 140000}, ()),
])
def test_canonical_settings_fixture_rejects_invalid_edits_without_partial_writes(tmp_path, values, reset):
    database = tmp_path / "metadata.db"
    rust_metadata.create_metadata_db(rust_repo(), database)
    before = rust_metadata.read_app_settings(database)
    with pytest.raises(ValueError):
        rust_metadata.edit_app_settings(rust_repo(), database, values, reset=reset)
    assert rust_metadata.read_app_settings(database) == before


def test_canonical_settings_fixture_write_failure_rolls_back_document_and_revision(tmp_path):
    database = tmp_path / "metadata.db"
    rust_metadata.create_metadata_db(rust_repo(), database)
    before = rust_metadata.read_app_settings(database)
    with sqlite3.connect(database) as conn:
        conn.execute("CREATE TRIGGER fail_settings BEFORE UPDATE ON app_settings BEGIN SELECT RAISE(ABORT,'fixture fault'); END")
    with pytest.raises(sqlite3.IntegrityError, match="fixture fault"):
        rust_metadata.edit_app_settings(rust_repo(), database, {"network.nickname": "Sample"})
    assert rust_metadata.read_app_settings(database) == before
