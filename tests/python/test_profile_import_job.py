"""Operator import jobs stay offline and independent of development workspaces."""
from contextlib import closing
from dataclasses import replace
import json
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys
from types import SimpleNamespace
from zipfile import ZipFile

import pytest

from emule_test_harness import profile_import_job as module
from emule_test_harness import rust_client, rust_metadata, rust_shared_library_io


@pytest.fixture
def job(tmp_path):
    stock = tmp_path / "stock"
    stock.mkdir()
    (stock / "known.met").touch()
    backend = "windows" if os.name == "nt" else "docker"
    binary = tmp_path / "client.exe"
    binary.touch()
    media = tmp_path / "media"
    media.mkdir()
    config = tmp_path / "job.toml"
    runtime = f"binary={json.dumps(str(binary))}" if backend == "windows" else "image='local/sample'"
    target = str(media) if backend == "windows" else "/data/shared"
    config.write_text(f"""schema_version=1
[source]
profile='stock'
[target]
backend='{backend}'
profile='destination'
{runtime}
[output]
directory='reports'
[[path_mappings]]
source='D:\\Shared'
host='media'
target={json.dumps(target)}
""", encoding="utf-8")
    return config


@pytest.fixture
def quiet_roots(monkeypatch):
    monkeypatch.setattr(module.export, "discover_shared_roots", lambda *args: [])


@pytest.mark.native
@pytest.mark.skipif(os.name != "nt", reason="packaged Windows profile import")
@pytest.mark.parametrize("flavor", ["stock", "mfc"])
@pytest.mark.parametrize(
    "source_schema",
    [None, *rust_metadata.UPGRADE_FIXTURE_SOURCES, 147],
    ids=["current", *(f"schema-{s}" for s in rust_metadata.UPGRADE_FIXTURE_SOURCES), "published-nightly"],
)
def test_operator_import_reuses_shareddir_hashes_with_existing_profile(tmp_path, flavor, source_schema):
    if package := os.environ.get("EMULEBB_IMPORT_TEST_WINDOWS_ZIP"):
        binary = tmp_path / "emulebb-rust.exe"
        with ZipFile(package) as archive, archive.open("emulebb-rust/emulebb-rust.exe") as member:
            with binary.open("xb") as destination:
                shutil.copyfileobj(member, destination)
    elif executable := os.environ.get("EMULEBB_IMPORT_TEST_BINARY"):
        binary = Path(executable).resolve(strict=True)
    else:
        pytest.skip("Set EMULEBB_IMPORT_TEST_WINDOWS_ZIP or EMULEBB_IMPORT_TEST_BINARY to a stable-channel build")
    previous = os.environ.get("EMULEBB_IMPORT_TEST_PREVIOUS_WINDOWS_ZIP") if source_schema == 147 else None
    if source_schema == 147 and not previous:
        pytest.skip("Set EMULEBB_IMPORT_TEST_PREVIOUS_WINDOWS_ZIP to the published schema-147 build")
    importer = Path(__file__).resolve().parents[2] / "scripts/import-emule-profile.py"
    fixture = tmp_path / "fixture"
    generated = module.audit.create_import_fixture(fixture)
    source = fixture / "stock/config"
    (source / "preferences.ini").unlink()
    media = tmp_path / "relocated-media"
    library = r"D:\Shared"
    source_root = library
    if flavor == "mfc":
        source_root += r"\movies"
        media.mkdir()
        (source / "shareddir.monitored.dat").write_text(library + "\r\n", encoding="utf-16")
        (source / "shareddir.monitor-owned.dat").write_text(source_root + "\r\n", encoding="utf-16")
    (source / "shareddir.dat").write_text(source_root + "\r\n", encoding="utf-16")
    Path(generated["shared"]).rename(media / "movies" if flavor == "mfc" else media)

    destination = tmp_path / "destination"
    prefix = [str(binary), "--profile", str(destination)]
    settings = "emulebb-rust-settings.toml"
    if previous:
        old_binary = tmp_path / "previous-nightly.exe"
        destination.mkdir()
        with ZipFile(previous) as archive:
            with archive.open("emulebb-rust/emulebb-rust.exe") as member, old_binary.open("xb") as target:
                shutil.copyfileobj(member, target)
            (destination / settings).write_bytes(archive.read(f"emulebb-rust/{settings}"))
        setup = [str(old_binary), "--profile", str(destination)]
    else:
        module.audit.run_json(prefix + ["import", "prepare-profile"], 60)
        setup = prefix
    subprocess.run(setup + ["settings", "set", "network.nickname", "Before import"],
                   capture_output=True, text=True, timeout=60, check=True)
    database = destination / module.RUST_PROFILE_METADATA_FILE
    original_settings = (destination / settings).read_bytes()
    buddy_fields = "slot, route_key, ip, udp_port, tcp_port, client_hash, verified_at_s, retry_at_s, unanswered"
    expected_hints = []
    with closing(sqlite3.connect(database)) as db:
        profile_id = db.execute("SELECT uuid FROM profile").fetchone()[0]
        initial_schema, = db.execute("SELECT schema_version FROM metadata_schema").fetchone()
        if previous:
            assert initial_schema == 147
            with db:
                db.execute("""INSERT INTO download_job_outcomes
                              (job_id, ed2k_hash, expected_size_bytes, outcome, outcome_at_s)
                              VALUES (1, zeroblob(16), 1024, 'cancelled', 1)""")
        if source_schema in rust_metadata.UPGRADE_FIXTURE_SOURCES:
            rust_metadata.prepare_upgrade_fixture(db, source_schema)
        # Compare the backup to the actual input, including all columns and indexes.
        schema_sql = "SELECT type, name, tbl_name, sql FROM sqlite_schema ORDER BY type, name"
        original_schema = db.execute(schema_sql).fetchall()
        if source_schema is not None and db.execute("PRAGMA table_info(kad_buddy_candidates)").fetchall():
            # An offline import must preserve hints without using or renewing them.
            expected_hints.append((3, b"r" * 32, 0xC0000209, 4672, 4662, b"u" * 16, 100, 101, 1))
            with db:
                db.executemany(f"INSERT INTO kad_buddy_candidates ({buddy_fields}) VALUES (?,?,?,?,?,?,?,?,?)",
                               expected_hints)

    repair_profile = None
    if previous and flavor == "stock":
        # Use an independent source-schema fixture for the rejected-settings
        # test. The successful import never needs to reopen a restored copy.
        repair_profile = tmp_path / "repair-profile"
        shutil.copytree(destination, repair_profile)

    config = tmp_path / "import.toml"
    config.write_text(f"""schema_version = 1
[source]
profile = 'fixture/stock'
[target]
backend = 'windows'
profile = 'destination'
binary = {json.dumps(str(binary))}
[output]
directory = 'reports'
[[path_mappings]]
source = '{library}'
host = 'relocated-media'
target = {json.dumps(str(media))}
""", encoding="utf-8")
    result = subprocess.run([sys.executable, "-B", str(importer), "--config", str(config)],
                            capture_output=True, text=True, timeout=60)
    report_path, = (tmp_path / "reports").glob("*/summary.json")
    report = json.loads(report_path.read_text(encoding="utf-8"))
    assert result.returncode == 0, (result.stdout, result.stderr, report.get("error"))
    assert report["status"] == "complete"
    assert not report["networkStarted"]
    assert report["auditBaseline"]["contentRecords"] == 0
    assert report["import"]["exactPaths"] == generated["files"]
    assert report["bindingValidation"]["verifiedPathBindings"] == generated["files"]
    assert report["hashValidation"]["verifiedRecoverySets"] == 3
    assert report["counts"]["download_jobs"] == 0
    assert (destination / settings).read_bytes() == original_settings
    with closing(module.audit.open_profile_snapshot(destination)) as db:
        schema, = db.execute("SELECT schema_version FROM metadata_schema").fetchone()
        assert schema == rust_metadata.UPGRADE_FIXTURE_SCHEMA
        assert not db.execute("SELECT 1 FROM nat_port_hints LIMIT 1").fetchone()
        assert not db.execute(
            "SELECT 1 FROM download_job_sources WHERE verified_direct_at_s IS NOT NULL LIMIT 1"
        ).fetchone()
        indexes = {row[1] for row in db.execute("PRAGMA index_list(download_job_sources)")}
        assert "download_job_sources_verified_direct_idx" in indexes
        assert db.execute(f"SELECT {buddy_fields} FROM kad_buddy_candidates").fetchall() == expected_hints
        assert db.execute("SELECT stable_schema, nightly_backup_id FROM profile_compatibility").fetchone() == (
            schema, None,
        )
        assert db.execute("SELECT uuid FROM profile").fetchone() == (profile_id,)
        assert db.execute("SELECT json_extract(overrides_json, '$.network.nickname') FROM app_settings").fetchone() == (
            "Before import",
        )
        assert db.execute("SELECT count(*) FROM known_files").fetchone() == (3,)
        root, = db.execute("""SELECT p.display_path FROM shared_directory_roots s
                            JOIN local_paths p ON s.path_id=p.id WHERE s.enabled=1""").fetchone()
        assert Path(root).samefile(media)
        if previous:
            assert db.execute(
                "SELECT outcome, cancelled_aich_root FROM download_job_outcomes WHERE job_id=1"
            ).fetchone() == ("cancelled", None)
            indexes = {row[1] for row in db.execute("PRAGMA index_list(download_jobs)")}
            assert {"download_jobs_live_storage_identity_idx", "download_jobs_live_storage_marker_idx"} <= indexes
    backups = list(destination.glob(".emulebb-upgrade-*/backup"))
    if source_schema is None:
        assert backups == []
    else:
        backup, = backups
        assert (backup / settings).read_bytes() == original_settings
        with closing(module.audit.open_profile_snapshot(backup)) as db:
            assert db.execute("SELECT schema_version FROM metadata_schema").fetchone() == (source_schema,)
            assert db.execute(schema_sql).fetchall() == original_schema
            if expected_hints:
                assert db.execute(f"SELECT {buddy_fields} FROM kad_buddy_candidates").fetchall() == expected_hints
            assert db.execute("SELECT count(*) FROM known_files").fetchone() == (0,)
            assert db.execute("SELECT json_extract(overrides_json, '$.network.nickname') FROM app_settings").fetchone() == (
                "Before import",
            )
        if repair_profile is not None:
            old = [str(old_binary), "--profile", str(repair_profile)]
            check_startup_after_repair(binary, repair_profile, old, original_settings, schema)


def check_startup_after_repair(binary, profile, old, original_settings, schema):
    interface_key = "network.p2p.bindInterface"
    subprocess.run(old + ["settings", "set", interface_key, "   "],
                   capture_output=True, text=True, timeout=60, check=True)
    report = subprocess.run([str(binary), "--profile", str(profile), "import", "prepare-profile"],
                            capture_output=True, text=True, timeout=60)
    assert report.returncode != 0
    assert "repair the reported setting with the previous build" in report.stderr
    assert interface_key in report.stderr
    bootstrap = profile / "emulebb-rust-settings.toml"
    assert bootstrap.read_bytes() == original_settings
    with closing(module.audit.open_profile_snapshot(profile)) as db:
        assert db.execute("SELECT schema_version FROM metadata_schema").fetchone() == (147,)
        assert db.execute(
            "SELECT json_extract(overrides_json, '$.network.p2p.bindInterface') FROM app_settings"
        ).fetchone() == ("   ",)

    subprocess.run(old + ["settings", "reset", interface_key],
                   capture_output=True, text=True, timeout=60, check=True)
    for key in ("network.ed2kEnabled", "network.kadEnabled"):
        subprocess.run(old + ["settings", "set", key, "false"],
                       capture_output=True, text=True, timeout=60, check=True)
    port = rust_shared_library_io.choose_loopback_port()
    api_key = rust_shared_library_io.API_KEY
    bootstrap.write_text(f'[rest]\nbind_addr = "127.0.0.1:{port}"\napi_key = "{api_key}"\n', encoding="utf-8")
    client = rust_shared_library_io.RestClient(f"http://127.0.0.1:{port}/api/v1", api_key)
    with (profile.parent / "upgrade-startup.log").open("w", encoding="utf-8") as log:
        process = rust_client.spawn_rust_daemon(binary, profile, output_handle=log)
        try:
            rust_shared_library_io.wait_for_rest(client, process, 60.0)
        finally:
            shutdown = rust_shared_library_io.stop_daemon(process, client)
    assert shutdown == {"method": "rest", "exitCode": 0}
    with closing(module.audit.open_profile_snapshot(profile)) as db:
        assert db.execute("SELECT schema_version FROM metadata_schema").fetchone() == (schema,)
        assert db.execute("SELECT json_extract(overrides_json, '$.network.nickname') FROM app_settings").fetchone() == (
            "Before import",
        )


def test_job_resolves_relative_paths_without_workspace(job, quiet_roots, monkeypatch):
    # A fresh interpreter, rather than deleting inherited operator environment.
    env = {k: v for k, v in os.environ.items() if k not in
           ("EMULEBB_WORKSPACE_ROOT", "EMULEBB_WORKSPACE_OUTPUT_ROOT", "CARGO_TARGET_DIR", "X_LOCAL_IP")}
    code = "from pathlib import Path; from emule_test_harness.profile_import_job import load_job; import sys; j=load_job(Path(sys.argv[1])); print(j.profile.name)"
    result = subprocess.run([sys.executable, "-B", "-c", code, str(job)], env=env, capture_output=True, text=True)
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "destination"
    assert not (job.parent / "destination").exists()


@pytest.mark.parametrize("change,message", [
    ("allow_merge=true\n", "unknown"),
    ("schema_version=2\n", "schema_version"),
])
def test_job_rejects_unsupported_controls(job, quiet_roots, change, message):
    text = job.read_text(encoding="utf-8")
    job.write_text(change + text.replace("schema_version=1\n", "") if change.startswith("schema_version") else change + text, encoding="utf-8")
    with pytest.raises(ValueError, match=message):
        module.load_job(job)


def test_existing_destination_is_preserved_for_merge(job, quiet_roots):
    destination = job.parent / "destination"
    destination.mkdir()
    (destination / "keep.txt").write_text("operator data", encoding="utf-8")
    module.load_job(job)
    assert (destination / "keep.txt").read_text(encoding="utf-8") == "operator data"


def test_destination_cannot_overlap_media(job, quiet_roots):
    job.write_text(job.read_text(encoding="utf-8").replace("profile='destination'", "profile='media/child'"), encoding="utf-8")
    with pytest.raises(ValueError, match="overlaps"):
        module.load_job(job)


@pytest.mark.parametrize("unmatched,missing,rejected,expected", [(0, 0, 0, 0), (1, 0, 0, 2), (0, 1, 0, 2), (0, 0, 1, 2)])
def test_operator_status_keeps_valid_import_without_hashing(job, quiet_roots, monkeypatch, unmatched, missing, rejected, expected):
    parsed = module.load_job(job)
    monkeypatch.setattr(module, "write_exchange", lambda *a, **k: {"summary": {"recoveryMissingSets": missing, "skippedKnown": 0}})
    monkeypatch.setattr(module, "command_prefix", lambda *a: ["sample-client"])
    calls = []
    def run(command, timeout):
        calls.append(command)
        return {"rejectedRecoverySets": rejected, "unmatchedPaths": unmatched}
    monkeypatch.setattr(module.audit, "run_json", run)
    for name in ("validate_imported_hashes", "validate_stock_records", "validate_native_bindings", "profile_counts"):
        monkeypatch.setattr(module.audit, name, lambda *a, **k: {})
    code, report = module.run_job(parsed)
    assert code == expected
    assert report["destinationModified"]
    archive = str(Path(report["report"]).parent / "hashes.sqlite") if parsed.backend == "windows" else "/import/hashes.sqlite"
    assert calls == [["sample-client", "import", "profile", archive]]
    assert report["auditBaseline"] == {"contentRecords": 0, "pathBindings": 0, "recoverySets": 0}
    assert Path(report["report"]).is_file()


@pytest.mark.parametrize(("failure", "message"), [
    (None, None),
    ("prepare", "sample preparation failure"),
    ("receipt", "did not report a valid metadata schema version"),
    ("mismatch", "does not have the prepared metadata schema"),
    ("audit", "no such table: verified_local_content"),
])
def test_existing_profile_import_waits_for_preparation_and_current_schema_baseline(
        job, quiet_roots, monkeypatch, failure, message):
    parsed = module.load_job(job)
    parsed.profile.mkdir()
    database = parsed.profile / "emulebb-rust-metadata.db"
    with closing(sqlite3.connect(database)) as db:
        db.executescript("""
            CREATE TABLE metadata_schema(schema_id,schema_version);
            INSERT INTO metadata_schema VALUES ('emulebb.metadata',10000);
            CREATE TABLE known_files(id,ed2k_hash,size_bytes,aich_root);
            INSERT INTO known_files VALUES(1,X'aa',5,NULL);
        """)

    def export_archive(exchange, **kwargs):
        with closing(sqlite3.connect(exchange.output_manifest)) as db:
            db.execute("CREATE TABLE recovery_sets(root,size_bytes)")
        return {"summary": {"recoveryMissingSets": 0, "skippedKnown": 0}}

    calls = []

    def run(command, timeout):
        calls.append(command[1:3])
        if calls[-1] == ["import", "prepare-profile"]:
            if failure == "prepare":
                raise RuntimeError(message)
            if failure == "receipt":
                return {"metadataSchemaVersion": True}
            if failure == "mismatch":
                return {"metadataSchemaVersion": 10001}
            with closing(sqlite3.connect(database)) as db:
                db.executescript("UPDATE metadata_schema SET schema_version=10001")
                if failure is None:
                    db.executescript("""
                        CREATE TABLE verified_local_content(known_file_id,aich_root_verified);
                        INSERT INTO verified_local_content VALUES(1,0);
                        CREATE TABLE verified_local_md4_hashes(known_file_id,part_index,md4_hash);
                        CREATE TABLE verified_local_aich_hashes(known_file_id,part_index,aich_hash);
                        CREATE TABLE local_file_instances(path_id,size_bytes,verified_fingerprint,known_file_id);
                        CREATE TABLE local_paths(id,platform,native_path);
                        CREATE TABLE aich_recovery_sets(root,size_bytes);
                    """)
            return {"metadataSchemaVersion": 10001}
        baseline = next(parsed.output.glob("*/audit-baseline.sqlite"))
        with closing(sqlite3.connect(baseline)) as db:
            assert db.execute("SELECT file_hash FROM content").fetchall() == [(b"\xaa",)]
        return {"rejectedRecoverySets": 0}

    monkeypatch.setattr(module, "write_exchange", export_archive)
    monkeypatch.setattr(module, "command_prefix", lambda *a: ["sample-client"])
    monkeypatch.setattr(module.audit, "run_json", run)
    for name in ("validate_imported_hashes", "validate_stock_records", "validate_native_bindings", "profile_counts"):
        monkeypatch.setattr(module.audit, name, lambda *a, **k: {})
    code, report = module.run_job(parsed)

    assert report["destinationModified"] and not report["networkStarted"]
    assert calls[0] == ["import", "prepare-profile"]
    if failure is None:
        assert code == 0
        assert calls[1:] == [["import", "profile"]]
        assert report["auditBaseline"] == {"contentRecords": 1, "pathBindings": 0, "recoverySets": 0}
    else:
        assert code == 1
        assert len(calls) == 1
        assert message in report["error"]
        assert "import" not in report and "auditBaseline" not in report


@pytest.fixture
def directory_alias(tmp_path):
    """Create a real Windows junction or Unix directory symlink in the test root."""
    actual, alias = tmp_path / "actual media", tmp_path / "alias"
    actual.mkdir()
    if os.name == "nt":
        result = subprocess.run(["cmd", "/c", "mklink", "/J", str(alias), str(actual)], capture_output=True, text=True)
        assert result.returncode == 0, result.stderr
    else:
        alias.symlink_to(actual, target_is_directory=True)
    assert alias.samefile(actual)
    return alias, actual


def test_physical_overlap_handles_aliases_and_nonexistent_children(directory_alias):
    alias, actual = directory_alias
    assert module.paths_overlap(alias, actual / "new" / "profile")
    assert module.paths_overlap(actual, alias / "new" / "reports")
    assert not module.paths_overlap(actual, actual.with_name("actual media-other"))


@pytest.mark.skipif(os.name != "nt", reason="Windows mapping semantics")
def test_windows_mapping_accepts_junction_identity(job, quiet_roots, directory_alias):
    alias, actual = directory_alias
    text = job.read_text(encoding="utf-8").replace("host='media'", "host=" + json.dumps(str(actual)))
    text = text.replace("target=" + json.dumps(str(job.parent / "media")), "target=" + json.dumps(str(alias)))
    job.write_text(text, encoding="utf-8")
    module.load_job(job)


@pytest.mark.parametrize("output", [False, True])
def test_preflight_rejects_profile_or_reports_inside_aliased_share(job, quiet_roots, directory_alias, monkeypatch, output):
    if os.name != "nt":
        pytest.skip("Windows unmapped stock root")
    alias, actual = directory_alias
    text = job.read_text(encoding="utf-8").split("[[path_mappings]]")[0]
    text = text.replace("directory='reports'" if output else "profile='destination'",
                        ("directory=" if output else "profile=") + json.dumps(str(actual / "new")))
    job.write_text(text, encoding="utf-8")
    monkeypatch.setattr(module.export, "discover_shared_roots", lambda *a: [SimpleNamespace(path=str(alias))])
    with pytest.raises(ValueError, match="overlaps"):
        module.load_job(job)
    assert not (actual / "new").exists()


def test_failure_retains_diagnostic(job, quiet_roots, monkeypatch):
    parsed = module.load_job(job)
    def fail(*args, **kwargs):
        raise RuntimeError("sample export failure")
    monkeypatch.setattr(module, "write_exchange", fail)
    code, report = module.run_job(parsed)
    assert code == 1 and not report["destinationModified"]
    assert "sample export failure" in Path(report["report"]).read_text(encoding="utf-8")


def test_docker_command_is_network_none_and_media_readonly(job, quiet_roots, monkeypatch):
    from contextlib import ExitStack
    parsed = replace(module.load_job(job), backend="docker", image="local/sample")
    monkeypatch.setattr(module, "checked", lambda *a: None)
    monkeypatch.setattr(module, "remove_container", lambda *a: None)
    monkeypatch.setattr(module.os, "getuid", lambda: 1000, raising=False)
    monkeypatch.setattr(module.os, "getgid", lambda: 1000, raising=False)
    with ExitStack() as cleanup:
        command = module.command_prefix(parsed, parsed.output, cleanup)
    assert command[command.index("--network") + 1] == "none"
    assert command[command.index("--entrypoint") + 1] == "/usr/lib/emulebb-rust/emulebb-rust"
    assert sum("readonly" in x for x in command) == 2


@pytest.mark.native
@pytest.mark.parametrize("relocated", [False, True])
def test_rejected_aich_keeps_md4_reuse_without_workspace(tmp_path, relocated):
    """A corrupt optional tree preserves valid imported MD4 bindings."""
    if os.name != "nt":
        pytest.skip("Windows executable integration")
    from emule_test_harness.paths import get_workspace_output_root
    from emule_test_harness.profile_import_audit import create_import_fixture

    from emule_test_harness import rust_client
    from emule_test_harness.workspace_layout import resolve_selected_workspace_repo
    rust = resolve_selected_workspace_repo(Path(__file__).resolve().parents[2], "emulebb-rust")
    binary = Path(rust_client.verified_runtime_stage(rust, get_workspace_output_root())["executable"])
    fixture = tmp_path / "fixture"
    create_import_fixture(fixture)
    if relocated:
        destination = fixture / "relocated-library"
        assert destination.resolve().is_relative_to(get_workspace_output_root().resolve())
        (fixture / "shared").rename(destination)
    cache = fixture / "stock/config/known2_64.met"
    data = bytearray(cache.read_bytes())
    # Fixture records contain root(20), count(4), and a single leaf(20).
    # Alter the second record's leaf; keep its framing and master unchanged.
    data[1 + 44 + 24] ^= 1
    cache.write_bytes(data)
    config = tmp_path / "job.toml"
    config.write_text(
        "\n".join(
            [
                "schema_version=1",
                "[source]",
                "profile=" + json.dumps(str(fixture / "stock")),
                "[target]",
                'backend="windows"',
                "profile=" + json.dumps(str(tmp_path / "destination")),
                "binary=" + json.dumps(str(binary)),
                "[output]",
                "directory=" + json.dumps(str(tmp_path / "reports")),
            ]
            + (["[[path_mappings]]",
                "source=" + json.dumps(str(fixture / "shared")),
                "host=" + json.dumps(str(destination)),
                "target=" + json.dumps(str(destination))] if relocated else [])
        ),
        encoding="utf-8",
    )
    env = {
        k: v
        for k, v in os.environ.items()
        if k
        not in (
            "EMULEBB_WORKSPACE_ROOT",
            "EMULEBB_WORKSPACE_OUTPUT_ROOT",
            "CARGO_TARGET_DIR",
            "X_LOCAL_IP",
        )
    }
    script = Path(__file__).resolve().parents[2] / "scripts/import-emule-profile.py"
    result = subprocess.run(
        [sys.executable, "-B", str(script), "--config", str(config)],
        env=env,
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert result.returncode == 2, result.stdout + result.stderr
    report = json.loads(
        next((tmp_path / "reports").glob("*/summary.json")).read_text(encoding="utf-8")
    )
    assert report["import"]["rejectedRecoverySets"] == 1
    assert report["hashValidation"]["unavailableRecoverySets"] == 1
    assert report["bindingValidation"]["verifiedPathBindings"] == 4

    # Repair the optional source cache and merge into the same live profile.
    # Completed MD4 work must survive; only missing AICH is enriched.
    data[1 + 44 + 24] ^= 1
    cache.write_bytes(data)
    known = fixture / "stock/config/known.met"
    original_known = known.read_bytes()
    for scenario in ("clean", "recovery-conflict", "aich-conflict", "ed2k-conflict"):
        import base64
        import hashlib
        source = bytearray(original_known)
        cache.write_bytes(data)
        if scenario == "recovery-conflict":
            corrupt = bytearray(data)
            corrupt[1 + 44 + 24] ^= 1
            cache.write_bytes(corrupt)
        elif scenario == "aich-conflict":
            master = base64.b32encode(hashlib.sha1(b"abc").digest()).rstrip(b"=")
            assert source.count(master) == 1
            source = source.replace(master, b"A" * len(master))
        elif scenario == "ed2k-conflict":
            source[9:25] = bytes.fromhex("11" * 16)
        known.write_bytes(source)
        result = subprocess.run(
            [sys.executable, "-B", str(script), "--config", str(config)],
            env=env,
            capture_output=True,
            text=True,
            timeout=120,
        )
        assert result.returncode == (0 if scenario == "clean" else 2), result.stdout + result.stderr
        latest = max(
            (tmp_path / "reports").glob("*/summary.json"),
            key=lambda p: p.stat().st_mtime_ns,
        )
        merged = json.loads(latest.read_text(encoding="utf-8"))
        assert merged["hashValidation"]["verifiedRecoverySets"] == (2 if scenario in ("recovery-conflict", "aich-conflict") else 3)
        assert merged["hashValidation"]["retainedExistingRecoverySets"] == (1 if scenario == "recovery-conflict" else 0)
        assert merged["hashValidation"]["preservedConflictingRecords"] == (1 if scenario == "aich-conflict" else 0)
        assert merged["counts"]["known_files"] == 3
        assert merged["import"]["conflictingPaths"] == (1 if scenario in ("aich-conflict", "ed2k-conflict") else 0)


@pytest.mark.native
def test_linux_docker_job_from_independent_checkout(tmp_path):
    """Run the Linux operator path against real Docker and a metadata-capable host view."""
    if os.name != "nt" or not os.environ.get("EMULEBB_IMPORT_TEST_IMAGE"):
        pytest.skip("requires Windows/WSL and EMULEBB_IMPORT_TEST_IMAGE")
    from contextlib import ExitStack
    from emule_test_harness import emule_profile_export as export
    from emule_test_harness.profile_import_audit import create_import_fixture

    fixture = tmp_path / "fixture"
    create_import_fixture(fixture)
    state = tmp_path / "linux-state"
    state.mkdir()
    control = tmp_path / "control"
    control.mkdir()
    image = os.environ["EMULEBB_IMPORT_TEST_IMAGE"]
    prep = module.ImportJob(
        export.load_export_job(fixture / "windows.toml"),
        "wsl-docker",
        state,
        control,
        None,
        image,
        "Ubuntu",
        (export.PathMapping(str(fixture / "shared"), "/data/sample"),),
        120,
    )
    with ExitStack() as cleanup:
        prefix = module.command_prefix(prep, control, cleanup)
        view = next(
            arg.split("src=", 1)[1].split(",", 1)[0]
            for arg in prefix
            if "dst=/profile" in arg
        )

        def linux_path(path):
            return subprocess.check_output(
                [
                    "wsl.exe",
                    "-d",
                    "Ubuntu",
                    "--",
                    "wslpath",
                    "-a",
                    "-u",
                    path.as_posix(),
                ],
                text=True,
            ).strip()

        config = state / "linux.toml"
        config.write_text(
            f"""schema_version=1
[source]
profile={json.dumps(linux_path(fixture / "stock"))}
[target]
backend="docker"
image={json.dumps(image)}
profile={json.dumps(view + "/profile")}
[output]
directory={json.dumps(view + "/reports")}
[[path_mappings]]
source={json.dumps(str(fixture / "shared"))}
host={json.dumps(linux_path(fixture / "shared"))}
target="/data/sample"
""",
            encoding="utf-8",
        )
        repo = Path(__file__).resolve().parents[2]
        result = subprocess.run(
            [
                "wsl.exe",
                "-d",
                "Ubuntu",
                "--",
                "python3",
                "-B",
                linux_path(repo / "scripts/import-emule-profile.py"),
                "--config",
                view + "/linux.toml",
            ],
            capture_output=True,
            text=True,
            timeout=120,
        )
        assert result.returncode == 0, result.stdout + result.stderr
        report = json.loads(
            next((state / "reports").glob("*/summary.json")).read_text(encoding="utf-8")
        )
        assert report["hashValidation"]["verifiedRecoverySets"] == 3
        # Repeat against the Linux-created profile, then reject a corrupt
        # incoming optional tree while proving the existing tree is unchanged.
        for corrupt in (False, True):
            if corrupt:
                cache = fixture / "stock/config/known2_64.met"
                data = bytearray(cache.read_bytes())
                data[1 + 44 + 24] ^= 1
                cache.write_bytes(data)
            merged_run = subprocess.run(result.args, capture_output=True, text=True, timeout=120)
            assert merged_run.returncode == (2 if corrupt else 0), merged_run.stdout + merged_run.stderr
            latest = max((state / "reports").glob("*/summary.json"), key=lambda p: p.stat().st_mtime_ns)
            merged = json.loads(latest.read_text(encoding="utf-8"))
            assert merged["auditBaseline"]["contentRecords"] == 3
            assert merged["auditBaseline"]["recoverySets"] == 3
            assert merged["hashValidation"]["retainedExistingRecoverySets"] == int(corrupt)
