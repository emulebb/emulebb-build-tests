from __future__ import annotations

import json
import os
import sqlite3
import ssl
import stat
import io
import struct
import tarfile
import subprocess
import tempfile
import zipfile
from types import SimpleNamespace
from pathlib import Path
from contextlib import closing, contextmanager

import pytest

from emule_test_harness.script_modules import load_script_module


smoke = load_script_module("smoke_rust_release_package", "smoke-rust-release-package.py")


@pytest.mark.parametrize(("arch", "cpus", "timeout"), [("arm64", 1, 20), ("arm64", 2, 3), ("x64", 1, 3)])
def test_freebsd_guest_scopes_portable_http_budget_to_emulated_arm(monkeypatch, tmp_path, arch, cpus, timeout):
    guest = load_script_module("freebsd_package_guest", "freebsd-arm64-native-guest.py")
    monkeypatch.setattr(guest.os, "cpu_count", lambda: cpus)
    inputs = {"version": "0.1.2", "channel": "stable", "sourceSha": "a" * 40}
    seen = []

    def run(*args, **kwargs):
        seen.append((smoke.HTTP_TIMEOUT_SECONDS.get(), smoke.USE_PACKAGE_PEER_TIMEOUT.get()))
        assert kwargs["expected_identity"]["platform"] == arch
        assert not kwargs.get("local_single_transfer")
        return {"status": "passed"}

    result = guest._smoke({**vars(smoke), "_smoke_binary": run}, tmp_path, tmp_path, arch, inputs)
    assert seen == [(timeout, False)]
    assert result == {"status": "passed", "httpSocketTimeoutSeconds": timeout}
    assert smoke.HTTP_TIMEOUT_SECONDS.get() == 3


@pytest.mark.parametrize(("kind", "expected"), [
    ("timeout", "socket-timeout"), ("idle", "idle"), ("status", "http-status"),
    ("failed", "job-failed"), ("shutdown", "source-shutdown"),
])
def test_freebsd_guest_projects_failure_and_never_retries_or_promotes_it(monkeypatch, tmp_path, capsys, kind, expected):
    from emule_test_harness.portable_guest_receipt import read_serial_evidence

    guest = load_script_module("freebsd_package_guest", "freebsd-arm64-native-guest.py")
    monkeypatch.setattr(guest.os, "cpu_count", lambda: 1)
    inputs = {"version": "0.1.2", "channel": "stable", "sourceSha": "a" * 40}
    error = {
        "timeout": TimeoutError("private endpoint"),
        "idle": smoke.WaitDeadlineExceeded("private profile"),
        "status": smoke.RustRestFailure("private", status=503, detail="private"),
    }.get(kind, RuntimeError("private"))
    error.package_smoke_diagnostics = {
        "phase": "parallel-source-shutdown" if kind == "shutdown" else "parallel-transfer-completion",
        "lastRead": {"path": "/downloads?view=all&limit=100", "errorType": "private"},
        "latestJobs": [{"state": "completed", "id": "private"}] * 12 + [{"state": "waiting"}] * 4,
        "failedDownload": {"message": "private"} if kind == "failed" else None,
        "appProbe": {"status": "responded", "detail": "private"},
    }
    calls = []

    def run(*args, **kwargs):
        calls.append(smoke.HTTP_TIMEOUT_SECONDS.get())
        raise error

    with pytest.raises(type(error)) as failure:
        guest._smoke({**vars(smoke), "_smoke_binary": run}, tmp_path, tmp_path, "arm64", inputs)
    assert failure.value is error and calls == [20] and smoke.HTTP_TIMEOUT_SECONDS.get() == 3
    marker = b"EMULEBB_FREEBSD_ARM64_RUNTIME_"
    diagnostic = capsys.readouterr().err.encode("ascii")
    assert b"private" not in diagnostic
    raw = (marker + b"PROGRESS transfer\npackageLifecycle: 16/16 parallel jobs started\n"
           + diagnostic + marker + b"STAGE transfer\n" + marker + b"EXIT_1\nAll buffers synced.\n")
    proof = read_serial_evidence("freebsd-arm64-native", raw)
    assert proof["guestTransferMilestone"] == "started-16" and proof["guestExit"] == 1
    assert proof["guestTransferFailure"] == {
        "reason": expected, "lastRead": "downloads", "completedJobs": 12, "appProbe": "responded",
    }
    assert proof["guestReport"] is None and proof["shutdownMarker"] is True


@pytest.mark.parametrize("fault", [
    None, "writer-enabled", "configured", "initialized", "wrong-process", "missing-enabled",
    "not-boolean", "missing-support", "enabled-route", "accepted", "unauthorized", "bad-url",
    "other-404", "html", "timeout", "unavailable",
])
def test_native_packet_exclusion_needs_live_authenticated_controls(monkeypatch, fault):
    base = "http://127.0.0.1:4711"
    route = "/api/v1/diagnostics/protocol-fixtures/queued-lowid-sources"
    calls = []

    def request(url, **kwargs):
        calls.append(url)
        assert kwargs["api_key"] == smoke.API_KEY
        if url == base + "/api/v1/diagnostics":
            assert kwargs["method"] == "GET"
            if fault == "unavailable":
                raise ConnectionRefusedError()
            if fault == "missing-support":
                raise smoke.RustRestFailure("missing", status=404, detail="{}")
            writer = {"schema": "diag_event_v2", "processId": 43 if fault == "wrong-process" else 42,
                      "enabled": fault == "writer-enabled", "configured": fault == "configured",
                      "initialized": fault == "initialized", "runId": "private-fixture"}
            if fault == "missing-enabled":
                del writer["enabled"]
            if fault == "not-boolean":
                writer["enabled"] = 0
            return json.dumps({"data": {"diagnosticWriter": writer}, "meta": {"apiVersion": "v1"}}).encode()
        assert url == base + route and kwargs["method"] == "POST"
        assert kwargs["json_body"] == {"packageProbe": True}
        if fault == "timeout":
            raise TimeoutError()
        if fault == "accepted":
            return b"{}"
        status, code, message = {
            "unauthorized": (401, "UNAUTHORIZED", "missing or invalid API key"),
            "bad-url": (404, "NOT_FOUND", "Missing page"),
            "other-404": (404, "INVALID_ARGUMENT", "API route not found"),
            "enabled-route": (400, "INVALID_ARGUMENT", "unknown JSON field: packageProbe"),
        }.get(fault, (404, "NOT_FOUND", "API route not found"))
        detail = json.dumps({"error": {"code": code, "message": message, "details": {}}})
        raise smoke.RustRestFailure("probe", status=status, detail="<html>" if fault == "html" else detail)

    monkeypatch.setattr(smoke, "_request", request)
    if fault is None:
        assert smoke._verify_packet_exclusion(base, 42) == {
            "authenticatedSupportStatus": 200, "sameProcess": True, "schema": "diag_event_v2",
            "enabled": False, "configured": False, "initialized": False,
            "fixtureRoute": route, "fixtureStatus": 404, "fixtureCode": "NOT_FOUND",
        }
    else:
        with pytest.raises((RuntimeError, OSError)) as rejected:
            smoke._verify_packet_exclusion(base, 42)
        if fault in {"enabled-route", "writer-enabled"}:
            evidence = rejected.value.package_smoke_diagnostics["packetDiagnostics"]
            assert evidence["enabled"] is (fault == "writer-enabled")
            assert evidence["fixtureStatus"] == (400 if fault == "enabled-route" else 404)
            assert "private-fixture" not in json.dumps(evidence)
    assert calls[0] == base + "/api/v1/diagnostics"


def test_gnu_deb_checks_packet_exclusion_on_extracted_daemon(monkeypatch, tmp_path):
    asset = tmp_path / "sample.deb"
    root = tmp_path / "deb/usr"
    launcher = root / "bin/emulebb-rust-launch"

    def extract(command, *, check):
        assert command == ["dpkg-deb", "-x", str(asset), str(tmp_path / "deb")] and check
        launcher.parent.mkdir(parents=True)
        launcher.touch()

    def startup(binary, webui, scratch, **options):
        assert binary == root / "lib/emulebb-rust/emulebb-rust"
        assert options["verify_packet_exclusion"] is True
        return {"status": "passed"}

    monkeypatch.setattr(smoke.subprocess, "run", extract)
    monkeypatch.setattr(smoke, "_smoke_binary", startup)
    assert smoke._smoke_linux_deb(asset, tmp_path, rust_repo=tmp_path, render_webui=False)["status"] == "passed"


@pytest.mark.native
def test_staged_packet_diagnostics_fails_public_package_check(tmp_path):
    """Use the registered diagnostics stage as a separate known-positive control."""
    from emule_test_harness.paths import get_workspace_output_root
    from emule_test_harness.workspace_layout import resolve_selected_workspace_repo

    output = get_workspace_output_root()
    assert tmp_path.resolve().is_relative_to(output.resolve() / "tmp")
    repo = resolve_selected_workspace_repo(smoke.REPO_ROOT, "emulebb-rust")
    stage = smoke.rust_client.verified_runtime_stage(repo, output, diagnostics=True)
    binary = Path(stage["executable"])
    digest = next(item["sha256"] for item in stage["files"] if item["path"] == "bin/" + binary.name)
    assert smoke.file_sha256(binary) == digest
    profile, log = tmp_path / "profile", tmp_path / "daemon.log"
    port = smoke._available_port()
    url = f"http://127.0.0.1:{port}"
    smoke.rust_client.write_rust_profile(
        profile, rust_repo=repo, rest_addr="127.0.0.1", rest_port=port, api_key=smoke.API_KEY,
        replace_servers=True, local_only_discovery=True,
        settings={"storage.incomingDirectory": str(tmp_path / "incoming"), "sharing.scanOnStartup": False},
    )
    process = smoke.rust_client.start_rust_client_executable(
        binary, profile, log, env=smoke.rust_client.local_packet_diagnostics_env(tmp_path / "diagnostics"),
    )
    try:
        app = smoke._wait_for_rest(url, process, log)
        assert app["name"] == "eMuleBB" and app["apiVersion"] == "v1" and app["lifecycle"]["state"] == "running"
        smoke._verify_unauthenticated_status(url)
        with pytest.raises(RuntimeError, match="exposed packet diagnostics") as rejected:
            smoke._verify_packet_exclusion(url, process.pid)
        proof = rejected.value.package_smoke_diagnostics["packetDiagnostics"]
        assert proof["enabled"] is True
        assert (proof["fixtureStatus"], proof["fixtureCode"]) == (400, "INVALID_ARGUMENT")
        smoke._graceful_shutdown(url, process)
    finally:
        smoke._stop_process(process)
    assert smoke.file_sha256(binary) == digest
    receipt = {"publicationEligible": False, "sourceSha": stage["source"]["revision"],
               "target": stage["target"], "executableSha256": digest, "appBuild": app["build"],
               "appVersion": app["version"], "appPlatform": app["platform"], "packetDiagnostics": proof}
    report = json.dumps(receipt, sort_keys=True)
    (tmp_path / "diagnostics-control.json").write_text(report + "\n", encoding="utf-8")
    print(report)


def test_armv7_ownership_failure_keeps_only_bounded_durable_and_publication_evidence(tmp_path):
    incoming = tmp_path / "incoming"
    incoming.mkdir()
    payload = incoming / "Parallel-00.bin"
    payload.write_bytes(b"verified")
    log = tmp_path / "leecher.log"
    log.write_text(f"publishing delivery payload {smoke.API_KEY} {payload}\n"
                   "unrelated chatter\n", encoding="utf-8")
    db_path = tmp_path / smoke.rust_client.RUST_PROFILE_METADATA_FILE
    with closing(sqlite3.connect(db_path)) as db, db:
        db.executescript(
            "CREATE TABLE download_jobs (id, delivery_state, delivery_ownership, execution_generation, payload_complete, "
            "finalized_at_s, internal_storage_retired, storage_failure_code, source_fingerprint); "
            "CREATE TABLE download_delivery_attempts (job_id, phase, staging_fingerprint, published_fingerprint); "
            "INSERT INTO download_jobs VALUES (2, 'delivered', 'unowned', 1, 1, 7, 1, NULL, X'1020'); "
        )
    direct = {"id": "1", "hash": "a" * 32, "deliveredSha256": "b" * 64, "deliveryOwnership": "owned",
              "observations": [{"deliveredLocationPresent": True}]}
    parallel = {"deliveries": [{**direct, "id": "2", "deliveryOwnership": "unowned"}]}
    with pytest.raises(RuntimeError, match="without ownership") as rejected:
        smoke._require_armv7_delivery_ownership(direct, parallel, profile=tmp_path, incoming=incoming,
                                                log=log, redactions=(str(tmp_path),))
    receipt = tmp_path / "diagnostic.json"
    smoke._write_smoke_failure(receipt, error=rejected.value, asset="known-armv7.tar.zst", digest="d" * 64,
                               source_sha="a" * 40, harness_sha="b" * 40)
    raw = receipt.read_text()
    assert smoke.API_KEY not in raw and "unrelated chatter" not in raw and str(tmp_path) not in raw
    doc = json.loads(raw)
    assert doc["phase"] == "delivery-ownership" and doc["ownedDeliveries"] == 1
    item, = doc["affectedDeliveries"]
    assert (item["id"], item["fixture"], item["nativeFile"]["bytes"]) == ("2", "Parallel-00.bin", 8)
    assert item["durableDelivery"]["delivery_ownership"] == "unowned"
    assert item["durableDelivery"]["fingerprint"] == "1020"
    assert item["durableDelivery"]["attempt_phase"] is None


def test_upgrade_rollback_restores_exact_private_bootstrap(tmp_path):
    profile, backup, retired = (tmp_path / name for name in ("profile", "backup", "retired"))
    profile.mkdir()
    backup.mkdir()
    metadata = smoke.rust_metadata.RUST_PROFILE_METADATA_FILE
    settings = smoke.rust_client.RUST_PROFILE_SETTINGS_FILE
    old_settings = b'[rest]\r\napi_key = "fixture key"\r\n'
    (profile / settings).write_bytes(b"new bootstrap")
    (profile / metadata).write_bytes(b"new database")
    (profile / (metadata + "-wal")).write_bytes(b"new sidecar")
    (backup / settings).write_bytes(old_settings)
    (backup / metadata).write_bytes(b"old database")

    smoke._restore_upgrade_profile(profile, backup, retired)

    assert (profile / settings).read_bytes() == old_settings
    assert (profile / metadata).read_bytes() == b"old database"
    if os.name == "posix":
        assert stat.S_IMODE((profile / settings).stat().st_mode) == 0o600
    assert (retired / settings).read_bytes() == b"new bootstrap"
    assert (retired / (metadata + "-wal")).read_bytes() == b"new sidecar"
    assert not (profile / (metadata + "-wal")).exists()


@pytest.mark.parametrize(("fault", "message"), [
    (None, None),
    ("schema", "proof mode"),
    ("profile", "profile identity"),
    ("overrides", "settings overrides"),
    ("bootstrap", "active bootstrap"),
    ("backup", "migration state"),
    ("pending", "migration state"),
])
def test_stable_continuity_checks_exact_persisted_profile_and_absence_of_migration(tmp_path, fault, message):
    schema, identity, overrides = 150, "fixture-profile", {"network": {"nickname": "Fixture"}}
    settings = tmp_path / smoke.rust_client.RUST_PROFILE_SETTINGS_FILE
    bootstrap = b'[rest]\r\napi_key = "fixture key"\r\n'
    settings.write_bytes(b"replaced bootstrap" if fault == "bootstrap" else bootstrap)
    database = tmp_path / smoke.rust_metadata.RUST_PROFILE_METADATA_FILE
    with closing(sqlite3.connect(database)) as disk, disk:
        disk.executescript("CREATE TABLE metadata_schema (schema_version INTEGER); "
                           "CREATE TABLE profile (uuid TEXT); CREATE TABLE app_settings (overrides_json TEXT);")
        disk.execute("INSERT INTO metadata_schema VALUES (?)", (151 if fault == "schema" else schema,))
        disk.execute("INSERT INTO profile VALUES (?)", ("wrong-profile" if fault == "profile" else identity,))
        disk.execute("INSERT INTO app_settings VALUES (?)", (json.dumps({} if fault == "overrides" else overrides),))
    if fault == "backup":
        (tmp_path / ".emulebb-upgrade-fixture" / "backup").mkdir(parents=True)
    if fault == "pending":
        (tmp_path / ".emulebb-profile-upgrade.json").write_text("{}", encoding="utf-8")

    before = (schema, identity, overrides)
    if fault:
        with pytest.raises(RuntimeError, match=message):
            smoke._verify_portable_profile_transition(tmp_path, bootstrap, before, continuity=True)
    else:
        assert smoke._verify_portable_profile_transition(tmp_path, bootstrap, before, continuity=True) == (150, None)
        with pytest.raises(RuntimeError, match="exactly one backup"):
            smoke._verify_portable_profile_transition(tmp_path, bootstrap, before, continuity=False)


def test_upgrade_checks_the_seeded_verified_part_after_sidecar_refresh(tmp_path, monkeypatch):
    monkeypatch.setattr(smoke.rust_metadata, "ED2K_PART_SIZE", 5)
    seed = tmp_path / "seed.bin"
    seed.write_bytes(b"abcde123")
    root = tmp_path / "transfers"
    root.mkdir()
    pieces = root / "2-marker" / "pieces.bin"
    pieces.parent.mkdir()
    other = root / "1-history" / "pieces.bin"
    other.parent.mkdir()
    other.write_bytes(b"earlier completed transfer")
    pieces.write_bytes(b"\0\0\0\0\0" + b"123")
    (root / "resume.json").write_text("rewritten bookkeeping", encoding="utf-8")
    payload = {"path": str(seed), "sizeBytes": 8}
    checkpoint = {"verifiedPartIndices": [1], "verifiedBytes": 3}
    assert smoke._verify_stored_partial(root, "2", payload, checkpoint) == pieces
    pieces.write_bytes(b"\0\0\0\0\0" + b"124")
    with pytest.raises(RuntimeError, match="verified range"):
        smoke._verify_stored_partial(root, "2", payload, checkpoint)


def test_windows_zip_upgrade_replaces_only_program_files(tmp_path):
    root = tmp_path / "active"
    root.mkdir()
    (root / "webui").mkdir()
    obsolete = root / "webui" / "obsolete.js"
    obsolete.write_bytes(b"old WebUI")
    protected = ("emulebb-rust-settings.toml", "emulebb-rust-metadata.db", "incoming/fixture.bin", "temp/partial")
    for name in protected:
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(b"current user bytes")
    package = tmp_path / "update.zip"
    with zipfile.ZipFile(package, "w") as archive:
        for name in protected:
            archive.writestr(f"emulebb-rust/{name}", "archive content")
        archive.writestr("emulebb-rust/emulebb-rust.exe", "new executable")
        archive.writestr("emulebb-rust/webui/index.html", "new WebUI")
    assert smoke._replace_windows_program(package, root).read_bytes() == b"new executable"
    assert (root / "webui" / "index.html").read_bytes() == b"new WebUI"
    assert not obsolete.exists()
    for name in protected:
        assert (root / name).read_bytes() == b"current user bytes"


def test_windows_zip_upgrade_requires_the_kept_partial_job(monkeypatch):
    before = {"partsTotal": 2, "verifiedPartIndices": [0], "verifiedBytes": 42,
              "state": "stopped", "intent": "stopped"}
    monkeypatch.setattr(smoke, "_read_partial_snapshot", lambda *args: before)
    assert smoke._verify_upgrade_partial("http://127.0.0.1:20017", "1", "a" * 32, {"sizeBytes": 84}, before) == before
    monkeypatch.setattr(smoke, "_read_partial_snapshot", lambda *args: None)
    with pytest.raises(RuntimeError, match="did not retain"):
        smoke._verify_upgrade_partial("http://127.0.0.1:20017", "1", "a" * 32, {"sizeBytes": 84}, before)


@pytest.mark.parametrize("wrong_baseline", [False, True])
@pytest.mark.parametrize("os_name", ["windows", "linux"])
@pytest.mark.parametrize("stable_baseline", [False, True])
def test_portable_upgrade_cli_uses_a_separate_exact_source_receipt(
    tmp_path, monkeypatch, wrong_baseline, os_name, stable_baseline,
):
    from emule_test_harness import paths

    source, old_source = tmp_path / "source", tmp_path / "old-source"
    source.mkdir()
    old_source.mkdir()
    old_zip = tmp_path / "old.zip"
    old_zip.write_bytes(b"baseline package")
    old_digest = smoke.file_sha256(old_zip)
    windows = os_name == "windows"
    release_version = "0.1.1" if stable_baseline else "0.1.0"
    suffix = "windows-x64.zip" if windows else "linux-amd64-musl.tar.zst"
    target = tmp_path / f"emulebb-rust-v{release_version}-{suffix}"
    target.write_bytes(b"target package")
    target_manifest = target.with_name(target.name + ".manifest.json")
    target_manifest.write_text("manifest", encoding="utf-8")
    current_revision, old_revision, harness = "a" * 40, "b" * 40, "c" * 40
    revisions = {source: current_revision, old_source: old_revision, smoke.REPO_ROOT: harness}
    monkeypatch.setattr(paths, "get_workspace_output_root", lambda: tmp_path)
    monkeypatch.setattr(smoke.sys, "platform", "win32" if windows else "linux")
    monkeypatch.setattr(smoke.platform, "system", lambda: os_name.capitalize())
    monkeypatch.setattr(smoke.platform, "machine", lambda: "AMD64")
    monkeypatch.setattr(smoke, "_windows_host_identity", lambda: {"nativeMachine": 0x8664})
    monkeypatch.setattr(smoke, "require_clean_git_source",
                        lambda path, **kwargs: SimpleNamespace(revision=revisions[path]))

    def verify(asset, source_sha, version, target_triple):
        triple = "x86_64-pc-windows-msvc" if windows else "x86_64-unknown-linux-musl"
        assert (asset, source_sha, version, target_triple) == (target, current_revision, release_version, triple)
        return {"sha256": smoke.file_sha256(asset), "sbomSha256": "d" * 64}

    def run(asset, scratch, **inputs):
        assert asset == target and scratch.is_relative_to(tmp_path)
        assert (inputs["old_package"], inputs["old_sha256"], inputs["old_revision"]) == (old_zip, old_digest, old_revision)
        assert inputs["replace_program"] is (smoke._replace_windows_program if windows else smoke._replace_linux_program)
        assert inputs["stable_baseline_version"] == ("0.1.0" if stable_baseline else None)
        assert inputs["stable_baseline_schema"] == (150 if stable_baseline else None)
        proof = "continuity" if stable_baseline else "upgrade"
        return {"status": "passed", "appVersion": release_version, "appBuild": "release", "appPlatform": "x64",
                "appChannel": "stable", "appSourceRevision": current_revision, proof: {}}

    monkeypatch.setattr(smoke, "_verify_package_manifest", verify)
    monkeypatch.setattr(smoke, "_smoke_portable_upgrade", run)
    report = tmp_path / "upgrade.json"
    monkeypatch.setattr(smoke.sys, "argv", [
        "smoke-rust-release-package.py", "--release-dir", str(tmp_path), "--release-version", release_version,
        "--target-os", os_name, "--platform", "x64", "--expected-channel", "stable",
        "--expected-source-sha", current_revision, "--rust-repo", str(source), "--report-path", str(report),
        "--expected-harness-sha", harness,
        "--upgrade-from-windows-zip" if windows else "--upgrade-from-linux-archive", str(old_zip),
        "--upgrade-from-rust-repo", str(old_source),
        "--upgrade-from-sha256", "e" * 64 if wrong_baseline else old_digest,
        *(["--upgrade-from-stable-version", "0.1.0", "--upgrade-from-stable-schema", "150"] if stable_baseline else []),
        *([] if windows else ["--linux-libc", "musl"]),
    ])
    if wrong_baseline:
        with pytest.raises(SystemExit) as failure:
            smoke.main()
        assert failure.value.code == 2
        assert not report.exists()
        return
    assert smoke.main() == 0
    evidence = json.loads(report.read_text(encoding="utf-8"))
    proof = "continuity" if stable_baseline else "upgrade"
    assert evidence["schema"] == f"emulebb.rust.{os_name}-profile-{proof}/1"
    assert evidence["guestClass"] == f"{os_name}-x64"
    assert evidence["harnessSha"] == harness and evidence["runtimeExecution"] == "native"
    assert evidence["results"][0]["assetSha256"] == smoke.file_sha256(target)


def test_stalled_source_diagnostics_capture_only_bounded_fixture_state(monkeypatch):
    calls = []

    def request(_url, method, path, _key):
        assert smoke.HTTP_TIMEOUT_SECONDS.get() == 3
        calls.append((method, path))
        if "/3/" in path:
            raise TimeoutError("private endpoint")
        if "/4/" in path:
            return {"data": [{}] * 9, "meta": {"hasMore": True}}
        return {
            "data": [
                {"address": "192.0.2.1", "port": 1001, "downloadState": "remembered", "queueRank": 2,
                 "availableParts": 1, "downloadRateBytesPerSecond": 0, "lowId": False, "userName": "private"},
                {"address": "192.0.2.2", "port": 1001, "downloadState": "downloading"},
                {"address": "192.0.2.1", "port": 1001, "downloadState": ["private"]},
            ],
            "meta": {"hasMore": False},
        }

    monkeypatch.setattr(smoke, "request_document", request)
    fixtures = [{"jobId": str(i + 1), "sourceIndex": i} for i in range(4)]
    sources = [{"port": 1000 + i} for i in range(4)]
    timeout = smoke.HTTP_TIMEOUT_SECONDS.set(20)
    try:
        result = smoke._parallel_source_inventory("http://127.0.0.1:20017", {"2", "3", "4"},
                                                  fixtures, sources, "192.0.2.1")
        assert smoke.HTTP_TIMEOUT_SECONDS.get() == 20
    finally:
        smoke.HTTP_TIMEOUT_SECONDS.reset(timeout)
    assert calls == [("GET", f"/api/v1/downloads/{id}/sources?limit=8") for id in (2, 3, 4)]
    assert result == [
        {"jobId": "2", "sourceIndex": 1, "sourceRows": 3, "hasMore": False, "fixtureSources": [
            {"state": "remembered", "queueRank": 2, "availableParts": 1,
             "downloadRateBytesPerSecond": 0, "lowId": False}, {"state": "unknown"}]},
        {"jobId": "3", "sourceIndex": 2, "errorType": "TimeoutError"},
        {"jobId": "4", "sourceIndex": 3, "errorType": "RuntimeError"},
    ]


def test_portable_archive_rejects_duplicate_members(tmp_path):
    archive_bytes = io.BytesIO()
    with tarfile.open(fileobj=archive_bytes, mode="w") as archive:
        for name in ("emulebb-rust/README", "./emulebb-rust/README"):
            member = tarfile.TarInfo(name)
            member.size = 1
            archive.addfile(member, io.BytesIO(b"a"))
    archive_bytes.seek(0)
    with pytest.raises(RuntimeError, match="unsafe portable archive member"):
        smoke._extract_portable_stream(archive_bytes, tmp_path)


def test_portable_archive_copies_bytes_without_tarfile_extract_filter(tmp_path, monkeypatch):
    def python311_extract(self, member, path="", set_attrs=True, *, numeric_owner=False):
        pytest.fail("Portable packages must copy admitted file bytes directly")

    monkeypatch.setattr(tarfile.TarFile, "extract", python311_extract)
    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode="w") as archive:
        for name, mode, data in (("emulebb-rust/webui/index.html", 0o2067, b"web"),
                                 ("emulebb-rust/emulebb-rust", 0o4777, b"daemon")):
            member = tarfile.TarInfo(name)
            member.mode = mode
            member.size = len(data)
            archive.addfile(member, io.BytesIO(data))
        for name in ("emulebb-rust", "emulebb-rust/webui"):
            member = tarfile.TarInfo(name)
            member.mode = 0o2777
            member.type = tarfile.DIRTYPE
            archive.addfile(member)
    stream.seek(0)
    smoke._extract_portable_stream(stream, tmp_path)

    root = tmp_path / "emulebb-rust"
    assert (root / "webui/index.html").read_bytes() == b"web"
    assert (root / "emulebb-rust").read_bytes() == b"daemon"
    if os.name != "nt":
        assert stat.S_IMODE((root / "webui").stat().st_mode) == 0o700
        assert stat.S_IMODE((root / "webui/index.html").stat().st_mode) == 0o644
        assert stat.S_IMODE((root / "emulebb-rust").stat().st_mode) == 0o755


@pytest.mark.parametrize("first,second", [
    ("emulebb-rust/webui", "emulebb-rust/webui/index.html"),
    ("emulebb-rust/webui/index.html", "emulebb-rust/webui"),
])
def test_portable_archive_rejects_file_and_implicit_directory_collisions(tmp_path, first, second):
    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode="w") as archive:
        archive.addfile(tarfile.TarInfo(first))
        archive.addfile(tarfile.TarInfo(second))
    stream.seek(0)
    with pytest.raises(RuntimeError, match="unsafe portable archive member collision"):
        smoke._extract_portable_stream(stream, tmp_path)


@pytest.mark.parametrize("linked_destination", [True, False])
def test_portable_archive_rejects_preexisting_symlink_paths(tmp_path, linked_destination):
    destination = tmp_path / "unpacked"
    outside = tmp_path / "outside"
    outside.mkdir()
    link = destination if linked_destination else destination / "emulebb-rust"
    if not linked_destination:
        destination.mkdir()
    try:
        link.symlink_to(outside, target_is_directory=True)
    except OSError:
        pytest.skip("Host cannot create directory symlinks")
    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode="w") as archive:
        archive.addfile(tarfile.TarInfo("emulebb-rust/created"))
    stream.seek(0)
    with pytest.raises(RuntimeError, match="unsafe portable archive"):
        smoke._extract_portable_stream(stream, destination)
    assert list(outside.iterdir()) == []


def test_native_linux_archive_uses_portable_profile_and_keeps_ownership(tmp_path, monkeypatch):
    monkeypatch.setattr(smoke, "_unpack_portable_archive", lambda *_: None)

    def lifecycle(binary, webui, root, **options):
        assert binary == root / "emulebb-rust" / "emulebb-rust"
        assert options["profile_route"] == "portable"
        assert options["verify_profile_ownership"] is True
        return {"profileSelection": {"status": "passed"}}

    monkeypatch.setattr(smoke, "_smoke_binary", lifecycle)
    result = smoke._smoke_portable_archive(tmp_path / "candidate.tar.zst", tmp_path, rust_repo=tmp_path,
                                           render_webui=False, verify_profile_ownership=True)
    assert result["profileSelection"]["status"] == "passed"


@pytest.mark.parametrize("arch,sparse_expected", [("armv7", True), ("i686", True), ("riscv64", False)])
def test_full_portable_smoke_probes_large_offsets_in_32_bit_guests(tmp_path, monkeypatch, arch, sparse_expected):
    monkeypatch.setattr(smoke, "_unpack_portable_archive", lambda *_: None)
    monkeypatch.setattr(smoke, "_verify_portable_port", lambda *_: {"target": arch})

    def lifecycle(*args, **options):
        assert options.get("profile_route") is None
        return {"restStatus": True}

    monkeypatch.setattr(smoke, "_smoke_binary", lifecycle)
    probes = []

    def sparse(directory):
        probes.append(directory)
        return {"offsetBytes": 2**32 + 4096}

    monkeypatch.setattr(smoke, "_verify_sparse_large_offset", sparse)
    asset = tmp_path / "candidate.tar.zst"
    result = smoke._smoke_portable_archive(asset, tmp_path, rust_repo=tmp_path, render_webui=False,
                                         portable_port=(smoke.PORTABLE_PORTS["linux", arch], {}))
    assert probes == ([tmp_path] if sparse_expected else [])
    assert ("sparseLargeFile" in result["portableAbi"]) is sparse_expected


@pytest.mark.parametrize("fault", [None, "abi", "loader", "inventory"])
def test_portable_armv7_audit_binds_hashes_hard_float_abi_and_interpreter(tmp_path, monkeypatch, fault):
    root = tmp_path / "emulebb-rust"
    root.mkdir()
    manifest = {"files": {}}
    for name in ("emulebb-rust", "emulebb-profile-init"):
        executable = root / name
        header = bytearray(64)
        header[:8] = b"\x7fELF\x01\x01\x01\x00"
        struct.pack_into("<H", header, 18, 40)
        struct.pack_into("<I", header, 36, 0x05000200 if fault == "abi" else 0x05000400)
        executable.write_bytes(header)
        executable.chmod(0o755)
        manifest["files"][f"emulebb-rust/{name}"] = smoke.file_sha256(executable)
    if fault == "inventory":
        (root / "unexpected").write_text("unexpected member")
    mode = smoke.stat.S_IMODE
    monkeypatch.setattr(smoke.stat, "S_IMODE", lambda value: 0o755 if os.name == "nt" else mode(value))
    loader = "/lib/ld-linux.so.2" if fault == "loader" else "/lib/ld-linux-armhf.so.3"
    monkeypatch.setattr(smoke.subprocess, "check_output",
                        lambda *args, **kwargs: f"[Requesting program interpreter: {loader}]\n(NEEDED) [libc.so.6]")
    port = smoke.PORTABLE_PORTS["linux", "armv7"]
    if fault:
        with pytest.raises(RuntimeError, match={"abi": "ELF ABI", "loader": "dynamic runtime",
                                               "inventory": "inventory"}[fault]):
            smoke._verify_portable_port(root, manifest, port)
    else:
        result = smoke._verify_portable_port(root, manifest, port)
        assert result["archiveFiles"] == 2
        assert result["executables"]["emulebb-rust"] == {
            "elfBits": 32, "elfMachine": 40, "interpreter": loader, "dynamicLibraries": ["libc.so.6"]}


@pytest.mark.parametrize(("arch", "machine", "encoding", "endian", "flags", "loader"), [
    ("ppc64le", 21, 1, "<", 0x2, "/lib64/ld64.so.2"),
    ("s390x", 22, 2, ">", 0, "/lib/ld64.so.1"),
    ("loong64", 258, 1, "<", 0x43, "/lib64/ld-linux-loongarch-lp64d.so.1"),
])
def test_portable_gnu_elf_requires_the_target_machine_byte_order_and_abi(
    tmp_path, monkeypatch, arch, machine, encoding, endian, flags, loader
):
    executable = tmp_path / "emulebb-rust"
    header = bytearray(64)
    header[:8] = b"\x7fELF" + bytes((2, encoding, 1, 0))
    struct.pack_into(f"{endian}H", header, 18, machine)
    struct.pack_into(f"{endian}I", header, 48, flags)
    executable.write_bytes(header)
    monkeypatch.setattr(smoke.stat, "S_IMODE", lambda _: 0o755)
    monkeypatch.setattr(smoke.subprocess, "check_output",
                        lambda *args, **kwargs: f"[Requesting program interpreter: {loader}]\n(NEEDED) [libc.so.6]")
    port = smoke.PORTABLE_PORTS["linux", arch]
    assert smoke._audit_portable_elf(executable, port)["elfMachine"] == machine
    header[5] = 3 - encoding
    executable.write_bytes(header)
    with pytest.raises(RuntimeError, match="ELF ABI"):
        smoke._audit_portable_elf(executable, port)
    if flags:
        header[5] = encoding
        struct.pack_into(f"{endian}I", header, 48, 0)
        executable.write_bytes(header)
        with pytest.raises(RuntimeError, match="ELF ABI"):
            smoke._audit_portable_elf(executable, port)


@pytest.mark.parametrize(("wrong_guest", "timeout", "fails", "local"), [
    (False, None, False, False),
    (False, 3, False, False),
    (False, 20, False, False),
    (False, 30, False, False),
    (False, 2, False, False),
    (False, 31, False, False),
    (True, 20, False, False),
    (False, 20, True, False),
    (False, 20, False, True),
])
def test_riscv_portable_cli_binds_pinned_archive_to_native_guest(tmp_path, monkeypatch, wrong_guest, timeout, fails, local):
    source = "a" * 40
    harness = "b" * 40
    version = "0.1.0-beta.2"
    asset = tmp_path / f"emulebb-rust-v{version}-linux-riscv64-gnu.tar.zst"
    asset.write_bytes(b"pinned tar.zst")
    sbom = tmp_path / "package.spdx.json"
    sbom.write_text("{}")
    manifest = {"schema": smoke.RELEASE_PACKAGE_SCHEMA, "version": version, "sourceDirty": False,
                "asset": asset.name, "sha256": smoke.file_sha256(asset), "sbom": sbom.name,
                "sbomSha256": smoke.file_sha256(sbom), "source": {"emulebbRust": {"commit": source}},
                "target": "riscv64gc-unknown-linux-gnu"}
    if local:
        manifest.update(origin="local-development", channel="development", workflow=None)
        monkeypatch.delenv("GITHUB_ACTIONS", raising=False)
    asset.with_name(asset.name + ".manifest.json").write_text(json.dumps(manifest))
    monkeypatch.setattr(smoke, "require_clean_git_source", lambda path, **kwargs: SimpleNamespace(
        revision=harness if path == smoke.REPO_ROOT else source))
    monkeypatch.setattr(smoke.platform, "system", lambda: "Linux")
    monkeypatch.setattr(smoke.platform, "machine", lambda: "x86_64" if wrong_guest else "riscv64")

    def probe(path, temp, **kwargs):
        assert path == asset and kwargs["portable_port"] == (smoke.PORTABLE_PORTS["linux", "riscv64"], manifest)
        assert kwargs["expected_identity"]["platform"] == "riscv64"
        assert kwargs.get("local_single_transfer", False) is local
        assert smoke.HTTP_TIMEOUT_SECONDS.get() == (3 if timeout is None else timeout)
        if fails:
            raise TimeoutError("fixture HTTP timeout")
        return {"status": "passed", "appVersion": version, "appBuild": "release", "appPlatform": "riscv64",
                "appChannel": "development" if local else "nightly", "appSourceRevision": source}

    monkeypatch.setattr(smoke, "_smoke_portable_archive", probe)
    report = tmp_path / "smoke.json"
    arguments = ["smoke-rust-release-package.py", "--release-dir", str(tmp_path),
                 "--release-version", version, "--rust-repo", str(tmp_path), "--target-os",
                 "linux", "--platform", "riscv64", "--linux-libc", "gnu", "--report-path",
                 str(report), "--expected-source-sha", source, "--expected-harness-sha",
                 harness, "--retained-package-sha256", manifest["sha256"], "--expected-channel",
                 "development" if local else "nightly"]
    if local:
        arguments.append("--local-portable-single-transfer")
    if timeout is not None:
        arguments.extend(["--portable-http-timeout-seconds", str(timeout)])
    if fails:
        from emule_test_harness import paths

        monkeypatch.setattr(paths, "get_workspace_output_root", lambda: tmp_path)
        failure = tmp_path / "failure.json"
        arguments.extend(["--failure-report-path", str(failure)])
    monkeypatch.setattr(smoke.sys, "argv", arguments)
    if wrong_guest or (timeout is not None and not 3 <= timeout <= 30):
        with pytest.raises(SystemExit):
            smoke.main()
        assert not report.exists()
    elif fails:
        with pytest.raises(TimeoutError, match="fixture HTTP timeout"):
            smoke.main()
        assert not report.exists()
        assert json.loads(failure.read_text())["httpSocketTimeoutSeconds"] == timeout
    else:
        assert smoke.main() == 0
        data = json.loads(report.read_text())
        assert data["platform"] == "linux-riscv64-gnu" and data["runtimeExecution"] == "native"
        assert data.get("httpSocketTimeoutSeconds") == timeout
        assert data["schema"] == ("emulebb.rust.portable-single-transfer/1" if local else "emulebb.rust.package-smoke/3")
        assert data.get("publicationEligible") is (False if local else None)
    assert smoke.HTTP_TIMEOUT_SECONDS.get() == 3


def test_portable_http_timeout_requires_a_registered_lane(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(smoke.sys, "argv", [
        "smoke-rust-release-package.py", "--release-dir", str(tmp_path),
        "--release-version", "0.1.0-beta.2", "--linux-libc", "gnu",
        "--target-os", "linux", "--platform", "x64", "--expected-source-sha", "a" * 40,
        "--portable-http-timeout-seconds", "20",
    ])
    with pytest.raises(SystemExit) as error:
        smoke.main()
    assert error.value.code == 2
    assert "requires a registered native portable port" in capsys.readouterr().err


def test_smoke_timeout_overrides_are_scoped_and_restore_defaults(monkeypatch):
    timeouts = []

    @contextmanager
    def urlopen(request, *, timeout):
        timeouts.append(timeout)
        yield SimpleNamespace(status=200, read=lambda: b"response")

    monkeypatch.setattr(smoke.urllib.request, "urlopen", urlopen)
    assert smoke._request("http://localhost/") == b"response"
    with pytest.raises(RuntimeError, match="fixture"):
        with smoke._smoke_timeouts(30, use_package_peer_timeout=True):
            assert smoke.USE_PACKAGE_PEER_TIMEOUT.get()
            assert smoke._request("http://localhost/") == b"response"
            raise RuntimeError("fixture")
    assert smoke._request("http://localhost/") == b"response"
    assert not smoke.USE_PACKAGE_PEER_TIMEOUT.get()
    assert timeouts == [3, 30, 3]


@pytest.mark.parametrize(("host", "bind_ip"), [
    ("freebsd15", None),
    ("linux", "192.0.2.10"),
    ("win32", "192.0.2.10"),
])
@pytest.mark.parametrize("use_package_peer_timeout", [False, True])
def test_smoke_profile_reserves_server_endpoint_on_the_peer_bind(tmp_path, monkeypatch, host, bind_ip,
                                                               use_package_peer_timeout):
    captured = {}
    monkeypatch.setattr(smoke.sys, "platform", host)
    monkeypatch.setattr(smoke.rust_client, "write_rust_profile", lambda _, **options: captured.update(options))
    reserved_on = []

    def reserve(_ports, *, host):
        reserved_on.append(host)
        return 10004

    monkeypatch.setattr(smoke, "_available_unique_port", reserve)
    runtime_server_endpoint = smoke._reserve_runtime_server_endpoint(set(), "192.0.2.10")
    with smoke._smoke_timeouts(None, use_package_peer_timeout=use_package_peer_timeout):
        smoke._write_profile(tmp_path / "profile", rust_repo=tmp_path, incoming=tmp_path / "incoming",
                             rest_port=10001, ed2k_port=10002, kad_port=10003,
                             runtime_server_endpoint=runtime_server_endpoint, p2p_ip="192.0.2.10")

    assert captured["settings"].get("network.p2p.bindIp") == bind_ip
    assert captured["settings"].get("network.connections.connectTimeoutSeconds") == (
        None if use_package_peer_timeout else 10)
    assert captured["use_system_route"] is (bind_ip is None)
    assert captured["local_only_discovery"] is True
    assert reserved_on == [bind_ip or "127.0.0.1"]
    assert captured["server_endpoint"] == f"{reserved_on[0]}:10004"


def test_failure_receipt_omits_exception_details_and_cannot_overwrite(tmp_path):
    destination = tmp_path / "failure.json"
    failure = TimeoutError("private daemon detail")
    failure.package_smoke_diagnostics = {"phase": "parallel-transfer-completion",
                                         "lastRead": {"path": "/status", "errorType": "TimeoutError"}}
    options = dict(error=failure, asset="fixture.zip", digest="a" * 64,
                   source_sha="b" * 40, harness_sha="c" * 40)
    smoke._write_smoke_failure(destination, **options)
    raw = destination.read_text(encoding="utf-8")
    assert "private daemon detail" not in raw
    assert json.loads(raw)["phase"] == "parallel-transfer-completion"
    assert json.loads(raw)["lastRead"]["path"] == "/status"
    with pytest.raises(FileExistsError):
        smoke._write_smoke_failure(destination, **options)


@pytest.mark.parametrize(("suffix", "manager"), [(".deb", "apt-get"), (".rpm", "dnf")])
def test_installed_package_removal_preserves_profile(tmp_path, monkeypatch, suffix, manager):
    asset = tmp_path / ("candidate" + suffix)
    commands = []
    monkeypatch.setattr(smoke.subprocess, "run", lambda command, **_: commands.append(command))

    def fake_smoke(binary, webui, profile_root, **_):
        assert binary.name == "emulebb-rust"
        assert webui.name == "webui"
        (profile_root / "emulebb-rust-metadata.db").write_bytes(b"fixture")
        return {"status": "passed"}

    monkeypatch.setattr(smoke, "_smoke_binary", fake_smoke)
    result = smoke._smoke_installed_linux(asset, tmp_path)
    assert commands == [[manager, "-y", "install", str(asset)], [manager, "-y", "remove", "emulebb-rust"]]
    assert result["packageManager"] == manager
    assert result["uninstallPreservedProfiles"] == 1


@pytest.mark.parametrize(("distro", "suffix", "manager", "install", "remove"), [
    ("arch", "-arch.pkg.tar.zst", "pacman", ["-U", "--noconfirm"], ["-R", "--noconfirm"]),
    ("alpine", "-alpine.apk", "apk", ["add", "--force-non-repository"], ["del"]),
])
@pytest.mark.parametrize("full", [False, True])
def test_installed_musl_lifecycle_uses_distro_manager(tmp_path, monkeypatch, distro, suffix, manager, install, remove, full):
    asset = tmp_path / ("candidate" + suffix)
    manifest = {"format": distro, "target": "x86_64-unknown-linux-musl"}
    commands = []
    monkeypatch.setattr(smoke.platform, "freedesktop_os_release", lambda: {"ID": distro})
    monkeypatch.setattr(smoke.platform, "machine", lambda: "aarch64")

    def run(command, *, check, timeout=None):
        assert check and timeout == (120 if command[1] == remove[0] else None)
        commands.append(command)

    monkeypatch.setattr(smoke.subprocess, "run", run)
    with pytest.raises(RuntimeError, match="matching manifest, distribution, and CPU"):
        smoke._smoke_installed_linux(asset, tmp_path, manifest=manifest, system_root=tmp_path)
    assert commands == []

    monkeypatch.setattr(smoke.platform, "machine", lambda: "x86_64")
    expected_identity = {"version": "fixture"}

    def audit(actual, os_id, *, system_root):
        assert commands == [[manager, *install, str(asset)]]
        assert actual == manifest and os_id == distro and system_root == tmp_path
        return {"installedFileCount": 5}

    def create_profile(binary, webui, profile_root, identity):
        assert binary == tmp_path / "usr/bin/emulebb-rust"
        assert webui == tmp_path / "usr/lib/emulebb-rust/webui"
        assert identity == expected_identity
        profile = profile_root / ("leecher/profile" if full else "profile")
        profile.mkdir(parents=True)
        (profile / "emulebb-rust-metadata.db").write_bytes(b"fixture")
        (profile / smoke.rust_client.RUST_PROFILE_SETTINGS_FILE).write_bytes(b"fixture")
        return {"status": "passed", "lifecycle": "full" if full else "basic"}

    def fake_full_smoke(binary, webui, profile_root, *, expected_identity, rust_repo, render_webui):
        assert full and rust_repo == tmp_path and not render_webui
        return create_profile(binary, webui, profile_root, expected_identity)

    monkeypatch.setattr(smoke, "_audit_installed_musl", audit)
    monkeypatch.setattr(smoke, "_smoke_basic_startup", create_profile)
    monkeypatch.setattr(smoke, "_smoke_binary", fake_full_smoke)
    result = smoke._smoke_installed_linux(asset, tmp_path, manifest=manifest, system_root=tmp_path,
                                          expected_identity=expected_identity, full_installed_musl=full,
                                          **({"rust_repo": tmp_path, "render_webui": False} if full else {}))
    assert commands == [[manager, *install, str(asset)], [manager, *remove, "emulebb-rust"]]
    assert result["packageManager"] == manager
    assert result["uninstallPreservedProfiles"] == 1
    assert result["installedPackageAudit"]["installedFileCount"] == 5
    assert result["lifecycle"] == ("full" if full else "basic")


def test_installed_musl_audit_checks_all_webui_bytes(tmp_path):
    binary = tmp_path / "usr/bin/emulebb-rust"
    binary.parent.mkdir(parents=True)
    binary.write_bytes(b"fixture")
    web_asset = tmp_path / "usr/lib/emulebb-rust/webui/assets/index.js"
    web_asset.parent.mkdir(parents=True)
    web_asset.write_bytes(b"modified")
    files = {binary.relative_to(tmp_path).as_posix(): smoke.file_sha256(binary),
             web_asset.relative_to(tmp_path).as_posix(): "a" * 64}
    with pytest.raises(RuntimeError, match="inventory or bytes differ"):
        smoke._audit_installed_musl({"files": files}, "alpine", system_root=tmp_path)


@pytest.mark.parametrize("fault", [
    None, "cpu", "distribution", "metadata", "webui", "profile", "launcher", "dependency", "empty-ca", "missing-ca",
])
def test_basic_installed_deb_audits_apt_lifecycle_and_retains_profile(tmp_path, monkeypatch, fault):
    version = "0.1.0-beta.2"
    asset = tmp_path / "candidate.deb"
    system_root = tmp_path / "system"
    runtime = "libc6 (>= 2.38), libgcc-s1 (>= 4.2), ca-certificates"
    if fault == "dependency":
        runtime += " | other"
    manifest = {"platform": "linux-x86_64", "version": version, "runtimeDependencies": runtime}
    expected_identity = {"platform": "x64", "version": version}
    deps = {
        "usr/bin/emulebb-rust": b"launcher",
        "usr/bin/emulebb-rust-launch": b"browser launcher",
        "usr/lib/emulebb-rust/emulebb-rust": b"daemon",
        "usr/lib/emulebb-rust/webui/index.html": b"html",
        "usr/lib/emulebb-rust/webui/assets/index.js": b"javascript",
    }
    profile = tmp_path / "profile"
    settings = profile / smoke.rust_client.RUST_PROFILE_SETTINGS_FILE
    commands = []
    apt_install = ["apt-get", "-y", "install", str(asset)]
    apt_remove = ["apt-get", "-y", "remove", "emulebb-rust"]
    extract = ["dpkg-deb", "--extract", str(asset), str(tmp_path / "deb")]

    def populate(root):
        for name, contents in deps.items():
            path = root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(contents)

    def run(command, **_):
        commands.append(command)
        if command == apt_install:
            populate(system_root)
            if fault == "webui":
                (system_root / "usr/lib/emulebb-rust/webui/assets/index.js").write_bytes(b"changed")
        elif command == extract:
            populate(tmp_path / "deb")
        elif command == apt_remove:
            for name in deps:
                if fault != "launcher" or name != "usr/bin/emulebb-rust-launch":
                    (system_root / name).unlink()
            for name in ("usr/lib/emulebb-rust/webui/assets", "usr/lib/emulebb-rust/webui", "usr/lib/emulebb-rust"):
                (system_root / name).rmdir()
            if fault == "profile":
                settings.write_bytes(b"changed")
        else:
            pytest.fail(f"Unexpected package manager command: {command}")

    def query(command, **_):
        assert command[0] == "dpkg-query" and command[-1] == "emulebb-rust"
        return f"installed\t{'arm64' if fault == 'metadata' else 'amd64'}\t{version}\t{runtime}"

    def load_cas(*, cafile):
        assert commands == [apt_install, extract]
        assert Path(cafile) == system_root / "etc/ssl/certs/ca-certificates.crt"
        if fault == "missing-ca":
            raise FileNotFoundError(cafile)
        return SimpleNamespace(cert_store_stats=lambda: {"x509": 152, "x509_ca": 0 if fault == "empty-ca" else 118})

    def startup(binary, webui, scratch, identity):
        assert fault not in {"dependency", "empty-ca", "missing-ca"}
        assert binary == system_root / "usr/bin/emulebb-rust"
        assert webui == system_root / "usr/lib/emulebb-rust/webui"
        assert scratch == tmp_path and identity == expected_identity
        profile.mkdir()
        settings.write_bytes(b"settings")
        (profile / "emulebb-rust-metadata.db").write_bytes(b"database")
        return {"status": "passed"}

    monkeypatch.setattr(smoke.platform, "system", lambda: "Linux")
    monkeypatch.setattr(smoke.platform, "machine", lambda: "aarch64" if fault == "cpu" else "x86_64")
    monkeypatch.setattr(smoke.platform, "freedesktop_os_release",
                        lambda: {"ID": "fedora" if fault == "distribution" else "debian", "VERSION_ID": "13"})
    monkeypatch.setattr(smoke.subprocess, "run", run)
    monkeypatch.setattr(smoke.subprocess, "check_output", query)
    monkeypatch.setattr(ssl, "create_default_context", load_cas)
    monkeypatch.setattr(smoke, "_smoke_basic_startup", startup)
    options = dict(manifest=manifest, basic_deb=True, system_root=system_root, expected_identity=expected_identity)
    if fault:
        expected = {
            "dependency": "direct ca-certificates dependency",
            "empty-ca": "no trusted CA certificates",
            "missing-ca": "Cannot load installed CA bundle",
        }.get(fault, "matching Debian|metadata differs|bytes differ|Package removal")
        with pytest.raises(RuntimeError, match=expected):
            smoke._smoke_installed_linux(asset, tmp_path, **options)
        if fault in {"cpu", "distribution"}:
            assert commands == []
        else:
            assert commands[0] == apt_install and commands[-1] == apt_remove
    else:
        result = smoke._smoke_installed_linux(asset, tmp_path, **options)
        assert commands == [apt_install, extract, apt_remove]
        assert result["packageManager"] == "apt-get"
        assert result["uninstallPreservedProfiles"] == 1
        assert result["installedPackageAudit"]["distributionVersion"] == "13"
        assert result["installedPackageAudit"]["runtimeDependencies"] == runtime
        assert result["installedPackageAudit"]["installedFileCount"] == len(deps)
        assert result["installedPackageAudit"]["trustedCACertificates"] == 118


@pytest.mark.parametrize("body,code", [
    (b'{"error":{"code":"PERSISTENCE_BUSY","message":"private detail"}}', "PERSISTENCE_BUSY"),
    (b'not-json', None), (b'[]', None),
])
def test_http_failure_keeps_status_and_bounded_error_code_without_secrets(monkeypatch, body, code):
    reads = []
    class Body(io.BytesIO):
        def read(self, size=-1):
            reads.append(size)
            return super().read(size)
    error = smoke.urllib.error.HTTPError("http://127.0.0.1/status", 503, "busy", {}, Body(body))
    def fail(*args, **kwargs):
        raise error
    monkeypatch.setattr(smoke.urllib.request, "urlopen", fail)
    with pytest.raises(smoke.RustRestFailure) as failure:
        smoke._request("http://127.0.0.1/status", api_key="private-api-key")
    assert failure.value.status == 503 and failure.value.__cause__ is error
    assert reads == [8192]
    assert failure.value.response_error.get("code") == code
    assert failure.value.__notes__ == [f"API error code={code!r}"]
    assert "private" not in str(failure.value) + str(failure.value.__notes__)


@pytest.mark.parametrize("outcome", ["success", "busy-success", "busy-exhausted", "closing", "other-503", "storage", "malformed"])
def test_parallel_read_retries_only_recorded_typed_admission_pressure(monkeypatch, outcome):
    attempts, delays, calls = [], [], []
    monkeypatch.setattr(smoke.time, "sleep", delays.append)
    def fetch():
        calls.append(1)
        if outcome == "success" or outcome == "busy-success" and len(calls) == 2:
            return {"value": 7}
        if outcome == "malformed":
            raise ValueError("invalid response")
        code = {"closing": "PERSISTENCE_CLOSING", "other-503": "INTERNAL_SERVER_ERROR",
                "storage": "PERSISTENCE_FAILED"}.get(outcome, "PERSISTENCE_BUSY")
        raise smoke.RustRestFailure("read failed", status=500 if outcome == "storage" else 503,
                                    detail=json.dumps({"error": {"code": code}}))
    if outcome in ("success", "busy-success"):
        assert smoke._parallel_read(fetch, attempts, path="/status") == {"value": 7}
        assert attempts[-1]["httpStatus"] == 200
    else:
        with pytest.raises(ValueError if outcome == "malformed" else smoke.RustRestFailure):
            smoke._parallel_read(fetch, attempts, path="/status")
    expected = 5 if outcome == "busy-exhausted" else 2 if outcome == "busy-success" else 1
    assert len(calls) == len(attempts) == expected
    assert [row["attempt"] for row in attempts] == list(range(1, expected + 1))
    assert all(row["path"] == "/status" for row in attempts)
    assert delays == [0.25 * 2 ** index for index in range(expected - 1)]
    assert [row["retryDelaySeconds"] for row in attempts[:-1]] == delays


@pytest.mark.parametrize("outcome,expected_calls", [
    ("success", 1), ("busy-success", 2), ("busy-exhausted", 5),
    ("commit-unknown", 1), ("storage", 1), ("wrong-hash", 1),
])
@pytest.mark.parametrize("intent", ["started", "stopped"])
def test_download_create_retries_only_busy_for_the_same_download(monkeypatch, outcome, expected_calls, intent):
    attempts, delays, calls = [], [], []
    file_hash = "a" * 32
    link = f"ed2k://|file|test.bin|1024|{file_hash}|/"
    body = {"source": {"type": "ed2k-link", "link": link}, "intent": intent}
    url = "http://127.0.0.1"
    monkeypatch.setattr(smoke.time, "sleep", delays.append)

    def request(base_url, method, path, key, request_body, *, expected_statuses):
        assert (method, path, key) == ("POST", "/api/v1/downloads", smoke.API_KEY)
        assert request_body == body
        calls.append(expected_statuses)
        if outcome == "wrong-hash":
            return {"id": "7", "hash": "b" * 32}
        if outcome == "success" or outcome == "busy-success" and len(calls) == 2:
            return {"id": "7", "hash": file_hash}
        code = {"commit-unknown": "PERSISTENCE_UNAVAILABLE", "storage": "PERSISTENCE_FAILED"}.get(
            outcome, "PERSISTENCE_BUSY")
        raise smoke.RustRestFailure("create failed", status=500 if outcome == "storage" else 503,
                                    detail=json.dumps({"error": {"code": code}}))

    monkeypatch.setattr(smoke, "request_json", request)

    def create():
        if intent == "started":
            return smoke._admit_direct_download(url, link, file_hash)
        return smoke._create_download_job(url, body, file_hash=file_hash, attempts=attempts)

    if outcome in ("success", "busy-success"):
        assert create() == "7"
        if intent == "stopped":
            assert attempts[-1]["id"] == "7"
    else:
        with pytest.raises(RuntimeError if outcome == "wrong-hash" else smoke.RustRestFailure):
            create()
    assert calls == [(201,)] + [(200, 201)] * (expected_calls - 1)
    if intent == "stopped":
        assert [receipt["attempt"] for receipt in attempts] == list(range(1, expected_calls + 1))
        assert all(receipt["hash"] == file_hash for receipt in attempts)
    assert delays == [0.25 * 2 ** index for index in range(expected_calls - 1)]


@pytest.mark.parametrize("outcome", ["busy", "commit", "unknown", "contradictory-busy", "ok-200", "wrong-state"])
def test_controlled_stopped_download_retries_only_precommit_busy(monkeypatch, outcome):
    file_hash = "a" * 32
    fixture_key = "controlled-loopback-test-key"
    body = {"intent": "stopped", "category": "Low-Resource-Disk-Probe"}
    posts, waits, attempts = [], [], []

    def request(_url, method, path, key, request_body, *, expected_statuses):
        assert (method, path, expected_statuses, request_body, key) == (
            "POST", "/api/v1/downloads", (201,), body, fixture_key,
        )
        posts.append(request_body)
        if len(posts) == 1 and outcome in ("busy", "commit", "unknown", "contradictory-busy"):
            code = {"commit": "PERSISTENCE_COMMITTED", "unknown": "PERSISTENCE_UNAVAILABLE"}.get(outcome, "PERSISTENCE_BUSY")
            details = {"committed": True} if outcome == "contradictory-busy" else {}
            raise smoke.RustRestFailure("pressure", status=503,
                                        detail=json.dumps({"error": {"code": code, "details": details}}))
        if outcome == "ok-200":
            raise RuntimeError("unexpected HTTP 200")
        return {"id": "17", "hash": file_hash, "state": "downloading" if outcome == "wrong-state" else "stopped", **body}

    monkeypatch.setattr(smoke, "request_json", request)
    monkeypatch.setattr(smoke.time, "sleep", waits.append)
    def create():
        return smoke._create_download_job("http://127.0.0.1", body, file_hash=file_hash,
                                          attempts=attempts, require_new_stopped=True, api_key=fixture_key)

    if outcome == "busy":
        assert create() == "17"
        assert [row["httpStatus"] for row in attempts] == [503, 201]
        assert attempts[-1]["state"] == "stopped"
        assert len(posts) == 2 and waits == [0.25]
    else:
        with pytest.raises(RuntimeError):
            create()
        assert len(posts) == 1 and not waits


@pytest.mark.parametrize("field", [None, "version", "build", "platform", "channel", "sourceRevision"])
@pytest.mark.parametrize("cpu", ["x64", "riscv64", "x86", "arm", "powerpc64", "s390x", "loongarch64"])
def test_explicit_build_identity_rejects_mismatched_runtime_and_cli(monkeypatch, field, cpu):
    expected = {"version": "0.1.0-beta.2", "build": "release", "platform": cpu,
                "channel": "nightly", "sourceRevision": "a" * 40}
    app = {"name": "eMuleBB", "apiVersion": "v1", "lifecycle": {"state": "running"}, **expected}
    if field is not None:
        app[field] = "wrong"
        with pytest.raises(RuntimeError, match="Packaged REST"):
            smoke._app_metadata(app, expected)
    else:
        assert smoke._app_metadata(app, expected)["appSourceRevision"] == "a" * 40
        if cpu != "x64":
            with pytest.raises(RuntimeError, match="Packaged REST"):
                smoke._app_metadata(app)
    correct = f"emulebb-rust 0.1.0-beta.2 (nightly; {cpu}; {'a' * 40})"
    monkeypatch.setattr(smoke.subprocess, "run", lambda *args, **kwargs:
                        subprocess.CompletedProcess(args, 0, correct if field is None else "emulebb-rust wrong"))
    if field is None:
        assert smoke._verify_cli_identity(Path("daemon"), expected) == correct
    else:
        with pytest.raises(RuntimeError, match="Packaged CLI"):
            smoke._verify_cli_identity(Path("daemon"), expected)


@pytest.mark.parametrize("name,kind", [("../outside", tarfile.REGTYPE),
                                      ("emulebb-rust/../../outside", tarfile.REGTYPE),
                                      ("emulebb-rust/..\\outside", tarfile.REGTYPE),
                                      ("emulebb-rust/README:payload", tarfile.REGTYPE),
                                      ("emulebb-rust/link", tarfile.SYMTYPE),
                                      ("emulebb-rust/link", tarfile.LNKTYPE)])
def test_portable_archive_rejects_escape_paths_and_links(tmp_path, name, kind):
    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode="w") as archive:
        member = tarfile.TarInfo(name)
        member.type = kind
        member.linkname = "/outside"
        archive.addfile(member)
    stream.seek(0)
    with pytest.raises(RuntimeError, match="unsafe"):
        smoke._extract_portable_stream(stream, tmp_path)


def test_package_manifest_rejects_wrong_revision_dirty_source_and_changed_bytes(tmp_path):
    asset = tmp_path / "package.tar.zst"
    asset.write_bytes(b"synthetic archive")
    sbom = tmp_path / "package.spdx.json"
    sbom.write_text("{}")
    data = {"schema": "emulebb.rust.package/2", "version": "0.1.0-beta.2",
            "sbom": sbom.name, "sbomSha256": smoke.file_sha256(sbom),
            "asset": asset.name, "sha256": smoke.file_sha256(asset), "sourceDirty": False, "target": "x86_64-unknown-linux-musl",
            "source": {"emulebbRust": {"commit": "a" * 40}}}
    manifest = asset.with_name(asset.name + ".manifest.json")
    manifest.write_text(json.dumps(data))
    target = data["target"]
    assert smoke._verify_package_manifest(asset, "a" * 40, data["version"], target) == data
    with pytest.raises(RuntimeError, match="provenance"):
        smoke._verify_package_manifest(asset, "a" * 40, data["version"], "aarch64-unknown-linux-musl")
    with pytest.raises(RuntimeError, match="provenance"):
        smoke._verify_package_manifest(asset, "b" * 40, data["version"], target)
    qualification_schema = "emulebb.rust-persistence-qualification-package.v1"
    with pytest.raises(RuntimeError, match="provenance"):
        smoke._verify_package_manifest(asset, "a" * 40, data["version"], target,
                                       expected_schema=qualification_schema)
    data["schema"] = qualification_schema
    manifest.write_text(json.dumps(data))
    with pytest.raises(RuntimeError, match="provenance"):
        smoke._verify_package_manifest(asset, "a" * 40, data["version"], target)
    assert smoke._verify_package_manifest(asset, "a" * 40, data["version"], target,
                                          expected_schema=qualification_schema) == data
    data["schema"] = "emulebb.rust.package/2"
    data["sourceDirty"] = True
    manifest.write_text(json.dumps(data))
    with pytest.raises(RuntimeError, match="provenance"):
        smoke._verify_package_manifest(asset, "a" * 40, data["version"], target)
    data["sourceDirty"] = False
    manifest.write_text(json.dumps(data))
    asset.write_bytes(b"changed archive")
    with pytest.raises(RuntimeError, match="provenance"):
        smoke._verify_package_manifest(asset, "a" * 40, data["version"], target)


def test_temporary_root_does_not_suppress_body_error() -> None:
    with pytest.raises(RuntimeError, match="body failed"):
        with smoke._temporary_root() as temp_root:
            assert temp_root.is_dir()
            raise RuntimeError("body failed")


@pytest.fixture
def ownership_contenders(monkeypatch):
    """Use real benign import inputs while controlling only CLI/REST outcomes."""
    from emule_test_harness.paths import get_workspace_output_root

    # WHY: hosted pytest's default tmp_path can be outside OUTPUT. The real
    # import-fixture owner requires managed scratch even when CLI calls are mocked.
    scratch = get_workspace_output_root() / "tmp/profile-ownership-unit"
    scratch.mkdir(parents=True, exist_ok=True)
    temporary = tempfile.TemporaryDirectory(dir=scratch)
    tmp_path = Path(temporary.name)
    profile = tmp_path / "profile"
    profile.mkdir()
    bootstrap = profile / "emulebb-rust-settings.toml"
    bootstrap.write_text("[rest]\nbind_addr = '127.0.0.1:4711'\n", encoding="utf-8")
    state = {"failure": None, "mutation": None, "calls": 0}

    def offline(command, **kwargs):
        state["calls"] += 1
        if state["mutation"] == "bootstrap":
            bootstrap.write_text("changed bootstrap", encoding="utf-8")
        if state["failure"] == "unrelated":
            return SimpleNamespace(returncode=1, stdout="", stderr="invalid import input")
        return SimpleNamespace(
            returncode=0 if state["failure"] == "success" else 1, stdout="",
            stderr="profile is already in use: fixture; stop its daemon or offline command before retrying",
        )

    def rest(url, **kwargs):
        path = url.removeprefix("http://127.0.0.1:4711")
        changed = state["calls"] > 0
        if path == "/api/v1/settings":
            data = {"effective": {"transfers": {"uploadLimitBytesPerSecond": 2048 if changed and state["mutation"] == "settings" else 1024}}}
            return json.dumps({"data": data, "meta": {"apiVersion": "v1"}}).encode()
        assert path == "/api/v1/library/roots?limit=100"
        return json.dumps({"data": [{"id": "1", "path": "/synthetic/changed", "managed": False}] if changed and state["mutation"] == "roots" else [],
                           "meta": {"apiVersion": "v1", "hasMore": False, "nextCursor": None}}).encode()

    monkeypatch.setattr(smoke.subprocess, "run", offline)
    monkeypatch.setattr(smoke, "_request", rest)
    try:
        yield profile, bootstrap, state, tmp_path
    finally:
        temporary.cleanup()


def test_busy_profile_contenders_require_specific_failure_and_preserve_fixture(ownership_contenders, monkeypatch):
    profile, bootstrap, state, tmp_path = ownership_contenders
    monkeypatch.delenv("EMULEBB_WORKSPACE_OUTPUT_ROOT", raising=False)
    before = bootstrap.read_bytes()
    result = smoke._reject_offline_profile_writers(tmp_path / "daemon", profile, "http://127.0.0.1:4711", tmp_path)
    assert len(result) == 4 and all(item["profileBusy"] for item in result)
    assert state["calls"] == 4 and bootstrap.read_bytes() == before
    # The portable input is real and closed, so a busy verdict is not masking an
    # empty or malformed import archive prepared by this fixture.
    from emule_test_harness.profile_exchange import read_exchange_header
    assert read_exchange_header(tmp_path / "ownership-import/hashes.sqlite")["schema"] == "emulebb.profile-exchange.v2"


@pytest.mark.parametrize("failure", ["unrelated", "success"])
def test_offline_cli_error_or_success_cannot_count_as_profile_busy(ownership_contenders, failure):
    profile, _, state, tmp_path = ownership_contenders
    state["failure"] = failure
    with pytest.raises(RuntimeError, match="did not reject the busy profile"):
        smoke._reject_offline_profile_writers(tmp_path / "daemon", profile, "http://127.0.0.1:4711", tmp_path)
    assert state["calls"] == 1


@pytest.mark.parametrize("mutation", ["bootstrap", "settings", "roots"])
def test_busy_profile_rejection_cannot_hide_profile_mutation(ownership_contenders, mutation):
    profile, _, state, tmp_path = ownership_contenders
    state["mutation"] = mutation
    with pytest.raises(RuntimeError, match="denied offline commands changed"):
        smoke._reject_offline_profile_writers(tmp_path / "daemon", profile, "http://127.0.0.1:4711", tmp_path)


def test_api_key_meets_daemon_production_validation() -> None:
    assert len(smoke.API_KEY.encode("utf-8")) >= 32
    assert smoke.API_KEY.isascii()
    assert smoke.API_KEY.isprintable()
    assert not any(character.isspace() for character in smoke.API_KEY)


def test_failure_diagnostics_survive_profile_cleanup(monkeypatch, tmp_path):
    def logs(url, method, path, key):
        assert key == "caller-diagnostic-key"
        return {"items": [{"message": "socket failure"}]}
    monkeypatch.setattr(smoke, "request_json", logs)
    error = RuntimeError("listener failed")
    log = tmp_path / "daemon.log"
    log.write_text("native error context", encoding="utf-8")
    smoke._attach_failure_diagnostics(error, "seeder", "http://127.0.0.1:4711", log,
                                      api_key="caller-diagnostic-key")
    log.unlink()
    assert "socket failure" in error.__notes__[0]
    assert "native error context" in error.__notes__[1]


def test_transfer_persistence_diagnostics_keep_only_current_process_counters(tmp_path):
    log = tmp_path / "daemon.log"
    usage = (" INFO transfer_persistence: transfer persistence usage charged_bytes=0 "
             "occupied_workers=0 peak_charged_bytes=12000 peak_occupied_workers=4\n")
    log.write_text(
        "2026-12-06T00:00:00Z" + usage +
        '2026-12-06T00:00:00Z INFO transfer_persistence: transfer persistence refusals '
        'stage="admission" cause="worker_limit" count=999\n' +
        smoke.DAEMON_START_MARKER + "\n" +
        "2026-12-06T00:01:00Z" + usage +
        '2026-12-06T00:01:00Z INFO transfer_persistence: transfer persistence refusals '
        'stage="admission" cause="transient_bytes" count=4\n' +
        '2026-12-06T00:01:00Z INFO transfer_persistence: transfer persistence refusals '
        'stage="upload_read" cause="durable_work_waiting" count=7\n' +
        "2026-12-06T00:01:00Z WARN unrelated: private-example.invalid\n",
        encoding="utf-8",
    )
    error = RuntimeError("parallel telemetry failed")
    error.package_smoke_diagnostics = {"phase": "parallel-transfer-completion"}
    smoke._attach_transfer_persistence(error, "leecher", log)
    assert error.package_smoke_diagnostics == {
        "phase": "parallel-transfer-completion",
        "transferPersistence": {"leecher": {
            "chargedBytes": 0, "occupiedWorkers": 0, "peakChargedBytes": 12000, "peakOccupiedWorkers": 4,
            "refusals": [{"stage": "admission", "cause": "transient_bytes", "count": 4},
                         {"stage": "upload_read", "cause": "durable_work_waiting", "count": 7}],
        }},
    }
    assert "private-example.invalid" not in error.__notes__[0] and "999" not in error.__notes__[0]


def test_missing_current_shutdown_does_not_reuse_earlier_persistence_statistics(tmp_path):
    log = tmp_path / "daemon.log"
    log.write_text(
        "2026-12-06T00:00:00Z INFO transfer_persistence: transfer persistence usage charged_bytes=0 "
        "occupied_workers=0 peak_charged_bytes=12000 peak_occupied_workers=4\n"
        + smoke.DAEMON_START_MARKER + "\n",
        encoding="utf-8",
    )
    error = RuntimeError("new daemon failed before orderly shutdown")
    smoke._attach_transfer_persistence(error, "leecher", log)
    assert not hasattr(error, "package_smoke_diagnostics")


def test_failure_diagnostics_preserve_original_error_when_sources_unavailable(monkeypatch, tmp_path):
    def unavailable(*args):
        raise RuntimeError("daemon stopped")
    monkeypatch.setattr(smoke, "request_json", unavailable)
    error = RuntimeError("original failure")
    smoke._attach_failure_diagnostics(error, "seeder", "http://127.0.0.1:4711", tmp_path / "missing.log")
    assert str(error) == "original failure"
    assert all("unavailable" in note for note in error.__notes__)


def test_failure_diagnostics_keep_early_cause_and_final_state_with_bounded_context(monkeypatch, tmp_path):
    monkeypatch.setattr(smoke, "request_json", lambda *args: {"items": []})
    log = tmp_path / "daemon.log"
    log.write_text("initial capacity refusal\n" + "a" * 8000 + "discarded middle" +
                   "b" * 8000 + "\nfinal source state", encoding="utf-8")
    error = RuntimeError("parallel completion failed")
    smoke._attach_failure_diagnostics(error, "leecher", "http://127.0.0.1:4711", log)
    note = error.__notes__[-1]
    assert "initial capacity refusal" in note and "final source state" in note
    assert "discarded middle" not in note and len(note) < 12100


def test_linux_capability_probe_reports_missing_emulated_socket_option(monkeypatch):
    import errno

    class Probe:
        def __enter__(self):
            return self
        def __exit__(self, *args):
            pass
        def bind(self, address):
            assert address == ("127.0.0.1", 0)
        def setsockopt(self, level, option, index):
            raise OSError(errno.ENOPROTOOPT, "Protocol not available")

    monkeypatch.setattr(smoke.sys, "platform", "linux")
    monkeypatch.setattr(smoke.socket, "socket", lambda *args: Probe())
    monkeypatch.setattr(smoke.socket, "if_nametoindex", lambda name: 1, raising=False)
    with pytest.raises(RuntimeError, match="SO_BINDTOIFINDEX.*Protocol not available") as caught:
        smoke._probe_linux_interface_pinning()
    assert "not passing platform coverage" in str(caught.value)
    assert caught.value.__cause__.errno == errno.ENOPROTOOPT


def test_failed_delivery_retains_download_error_context(monkeypatch, tmp_path):
    def fail(*args, **kwargs):
        raise RuntimeError("delivery timed out")
    monkeypatch.setattr(smoke, "wait_for", fail)
    monkeypatch.setattr(smoke, "_download_page", lambda *args: [{"error": "synthetic publication failure"}])
    with pytest.raises(RuntimeError, match="synthetic publication failure"):
        smoke._wait_for_download_delivery("http://127.0.0.1:4711", "7", "a" * 32,
                                          incoming=tmp_path, expected_size=1, expected_sha256="b" * 64)


@pytest.mark.parametrize("system,schema", [("freebsd14", 147), ("win32", 150), ("linux", 150)])
def test_historical_package_profile_keeps_the_selected_schema_and_route(monkeypatch, tmp_path, system, schema):
    calls = []
    monkeypatch.setattr(smoke.sys, "platform", system)
    monkeypatch.setattr(smoke.rust_client, "write_rust_profile", lambda profile, **kw: calls.append(kw))
    endpoint = "127.0.0.1:4661" if system == "freebsd14" else "192.0.2.10:4661"
    smoke._write_profile(tmp_path / "receiver", rust_repo=tmp_path, incoming=tmp_path / "incoming",
                         rest_port=4711, ed2k_port=4662, kad_port=4672, runtime_server_endpoint=endpoint,
                         p2p_ip="192.0.2.10", historical_schema=schema)
    request, = calls
    assert request["historical_schema"] == schema and request["local_only_discovery"]
    assert request["use_system_route"] is (system == "freebsd14")
    assert request["settings"]["network.kadEnabled"] is False


def test_write_profile_isolated_before_first_launch(monkeypatch, tmp_path) -> None:
    calls = []

    def fake_write_rust_profile(profile, **kwargs):
        calls.append((profile, kwargs))

    monkeypatch.setattr(smoke.sys, "platform", "linux")
    monkeypatch.setattr(smoke.rust_client, "write_rust_profile", fake_write_rust_profile)
    profile = tmp_path / "nested" / "profile"
    rust_repo = tmp_path / "rust"
    incoming = tmp_path / "incoming"

    smoke._write_profile(
        profile,
        rust_repo=rust_repo,
        incoming=incoming,
        rest_port=4711,
        ed2k_port=4662,
        kad_port=4672,
        runtime_server_endpoint="192.0.2.10:4661",
        p2p_ip="192.0.2.10",
    )

    assert calls == [(profile, {
        "rust_repo": rust_repo, "rest_addr": "127.0.0.1", "rest_port": 4711,
        "api_key": smoke.API_KEY, "server_endpoint": "192.0.2.10:4661",
        "replace_servers": True, "local_only_discovery": True, "use_system_route": False,
        "settings": {
            "storage.incomingDirectory": str(incoming), "network.autoConnect": False,
            "network.kadEnabled": False, "network.p2p.bindIp": "192.0.2.10",
            "network.p2p.tcpPort": 4662, "network.p2p.udpPort": 4672,
            "network.nat.enabled": False, "sharing.scanOnStartup": False,
            "network.connections.connectTimeoutSeconds": 10,
            "network.servers.reconnectIntervalSeconds": 60,
        },
    })]


def test_webui_asset_paths_accepts_rooted_history_routing_assets() -> None:
    html = '<script src="/assets/app.js"></script><link href="/assets/app.css">'

    assert smoke._webui_asset_paths(html) == ["/assets/app.js", "/assets/app.css"]


def test_webui_asset_paths_accepts_relative_assets() -> None:
    html = '<script src="./assets/app.js"></script>'

    assert smoke._webui_asset_paths(html) == ["/assets/app.js"]


@pytest.mark.parametrize("interrupt", [False, True])
def test_primary_transfer_uses_a_long_windows_root_and_releases_scratch(tmp_path, interrupt):
    from emule_test_harness.rust_shared_library_storage import filesystem_path

    class Interrupted(Exception):
        pass

    try:
        with smoke._temporary_root(directory=tmp_path) as root:
            payload, shared = smoke._primary_transfer(root, 79)
            assert payload["name"] == smoke.TRANSFER_FILE_NAME
            assert Path(filesystem_path(shared / payload["name"])).stat().st_size == 79
            if os.name == "nt":
                assert len(str(shared).encode("utf-16-le")) // 2 > 260
                assert not str(shared).isascii()
                assert shared.is_relative_to(root)
            else:
                assert shared == root / "shared"
            if interrupt:
                raise Interrupted
    except Interrupted:
        assert interrupt
    assert not root.exists()


def test_transfer_payload_is_deterministic(tmp_path) -> None:
    first = smoke._write_transfer_payload(tmp_path / "first.bin", 79)
    second = smoke._write_transfer_payload(tmp_path / "second.bin", 79)

    assert first["sizeBytes"] == 79
    assert first["sha256"] == second["sha256"]
    assert (tmp_path / "first.bin").read_bytes() == (tmp_path / "second.bin").read_bytes()


@pytest.fixture
def transfer_clock(monkeypatch):
    """Simulate a slow guest without sleeping or changing the real polling loop."""
    now = 0

    def sleep(_seconds):
        nonlocal now
        now += 30
        assert now < 1800, "transfer guard did not expire"

    monkeypatch.setattr(smoke.time, "sleep", sleep)
    monkeypatch.setattr(smoke.time, "monotonic", lambda: now)
    return smoke.time.monotonic


@pytest.mark.parametrize("ownership", ["owned", "unowned"])
def test_download_delivery_report_omits_temporary_paths(monkeypatch, tmp_path, ownership, transfer_clock) -> None:
    incoming = tmp_path / "incoming"
    incoming.mkdir()
    delivered = incoming / "payload.bin"
    delivered.write_bytes(b"payload")
    expected_sha256 = smoke.file_sha256(delivered)
    transfer_hash = "00112233445566778899aabbccddeeff"
    requests = []
    exact_delivery_path = "\\\\?\\" + str(delivered) if os.name == "nt" else str(delivered)

    def completed_shared_file(_base_url, method, path, _api_key):
        requests.append((method, path))
        if path == "/api/v1/downloads/7":
            if transfer_clock() < 150:
                return {"id": "7", "hash": transfer_hash, "state": "downloading",
                        "sizeBytes": delivered.stat().st_size, "progress": transfer_clock() / 150}
            return {"id": "7", "hash": transfer_hash, "state": "completed", "payloadVerified": True,
                    "completedAt": 100, "delivery": {"path": exact_delivery_path, "displayPath": str(delivered),
                                                        "state": "delivered", "ownership": ownership}}
        return {
            "hash": transfer_hash,
            "present": True,
            "sizeBytes": delivered.stat().st_size,
        }

    monkeypatch.setattr(
        smoke,
        "request_json",
        completed_shared_file,
    )
    library_path = str(delivered)

    def locations(_base, method, path, _key):
        requests.append((method, path))
        return {"data": [{"path": library_path, "present": True}],
                "meta": {"hasMore": False, "nextCursor": None}}
    monkeypatch.setattr(smoke, "request_document", locations)

    report = smoke._wait_for_download_delivery(
        "http://127.0.0.1:4711",
        "7",
        transfer_hash,
        incoming=incoming,
        expected_size=delivered.stat().st_size,
        expected_sha256=expected_sha256,
    )

    assert report["deliveredPathWithinIncoming"] is True
    assert report["sharedFileRegistered"] is True
    assert report["deliveryOwnership"] == ownership
    assert transfer_clock() == 150
    assert requests == [("GET", "/api/v1/downloads/7")] * 6 + [
        ("GET", f"/api/v1/library/files/{transfer_hash}"),
        ("GET", f"/api/v1/library/files/{transfer_hash}/locations?limit=200")]
    assert str(tmp_path) not in json.dumps(report)


@pytest.mark.parametrize("bad", [True, -1, 1.1, float("inf"), float("nan"), None, "1", {}])
def test_download_progress_rejects_invalid_fractions_or_mismatched_payloads(bad):
    progress = smoke.PayloadProgress(100)
    row = {"hash": "a" * 32, "sizeBytes": 100, "progress": 0.25}
    for change in ({"progress": bad}, {"progress": 0.009}, {"hash": "b" * 32}, {"sizeBytes": 101}):
        smoke._observe_download_progress({**row, **change}, row["hash"], progress)
    assert progress.high_water == {}


def test_delivery_stalls_despite_activity_and_recovered_bytes(monkeypatch, tmp_path, transfer_clock):
    def read(*args):
        tick = transfer_clock() // 30
        return {"id": "7", "hash": "a" * 32, "sizeBytes": 100, "state": "downloading",
                "downloadRateBytesPerSecond": tick, "progress": (tick % 2) * 0.25}

    monkeypatch.setattr(smoke, "request_json", read)
    monkeypatch.setattr(smoke, "_download_page", lambda *args: [])
    with pytest.raises(RuntimeError, match="Timed out"):
        smoke._wait_for_download_delivery("unused", "7", "a" * 32,
                                          incoming=tmp_path, expected_size=100, expected_sha256="b" * 64)
    assert transfer_clock() == 180


@pytest.mark.parametrize(
    "field,value",
    [("hash", "ff" * 16), ("present", False), ("sizeBytes", 99)],
)
def test_download_delivery_rejects_wrong_or_incomplete_shared_content(
    monkeypatch, tmp_path, field, value,
) -> None:
    delivered = tmp_path / "payload.bin"
    delivered.write_bytes(b"payload")
    transfer_hash = "00112233445566778899aabbccddeeff"
    shared = {
        "hash": transfer_hash,
        "present": True,
        "sizeBytes": 7,
    }
    shared[field] = value
    def response(_base, _method, path, _key):
        if path == "/api/v1/downloads/7":
            return {"id": "7", "hash": transfer_hash, "state": "completed", "payloadVerified": True,
                    "completedAt": 100, "delivery": {"path": str(delivered), "displayPath": str(delivered),
                                                        "state": "delivered", "ownership": "owned"}}
        return shared
    monkeypatch.setattr(smoke, "request_json", response)
    monkeypatch.setattr(smoke, "request_document", lambda *_args: {
        "data": [{"path": str(delivered), "present": True}],
        "meta": {"hasMore": False, "nextCursor": None},
    })
    monkeypatch.setattr(smoke, "wait_for", lambda probe, **_kwargs: probe())

    assert (
        smoke._wait_for_download_delivery(
            "http://127.0.0.1:4711",
            "7",
            transfer_hash,
            incoming=tmp_path,
            expected_size=7,
            expected_sha256=smoke.file_sha256(delivered),
        )
        is None
    )


def test_download_delivery_rejects_none_ownership_even_with_matching_bytes(monkeypatch, tmp_path) -> None:
    delivered = tmp_path / "payload.bin"
    delivered.write_bytes(b"payload")
    file_hash = "00112233445566778899aabbccddeeff"
    def response(_base, _method, path, _key):
        if path == "/api/v1/downloads/7":
            return {"id": "7", "hash": file_hash, "state": "completed", "payloadVerified": True,
                    "completedAt": 100, "delivery": {"path": str(delivered), "displayPath": str(delivered),
                                                        "state": "delivered", "ownership": "none"}}
        raise AssertionError("A job without delivery ownership must not reach shared-file proof")
    monkeypatch.setattr(smoke, "request_json", response)
    monkeypatch.setattr(smoke, "wait_for", lambda probe, **_kwargs: probe())
    assert smoke._wait_for_download_delivery("http://127.0.0.1:4711", "7", file_hash,
                                              incoming=tmp_path, expected_size=7,
                                              expected_sha256=smoke.file_sha256(delivered)) is None


def test_download_delivery_never_opens_a_display_only_path(monkeypatch, tmp_path) -> None:
    delivered = tmp_path / "payload.bin"
    delivered.write_bytes(b"payload")
    file_hash = "00112233445566778899aabbccddeeff"

    def response(_base, _method, path, _key):
        assert path == "/api/v1/downloads/7", "Display-only paths cannot reach shared-file proof"
        return {"id": "7", "hash": file_hash, "state": "completed", "payloadVerified": True,
                "completedAt": 100, "delivery": {"path": None, "displayPath": str(delivered),
                                                    "state": "delivered", "ownership": "owned"}}

    monkeypatch.setattr(smoke, "request_json", response)
    monkeypatch.setattr(smoke, "wait_for", lambda probe, **_kwargs: probe())
    assert smoke._wait_for_download_delivery(
        "http://127.0.0.1:4711", "7", file_hash,
        incoming=tmp_path, expected_size=7, expected_sha256=smoke.file_sha256(delivered),
    ) is None


@pytest.mark.parametrize(("machine", "arch", "elf_machine", "loader"), [
    ("x86_64", "x64", 62, "/lib64/ld-linux-x86-64.so.2"),
    ("aarch64", "arm64", 183, "/lib/ld-linux-aarch64.so.1"),
])
@pytest.mark.parametrize("fault", [None, "no-readelf", "nightly-no-readelf", "loader", "abi", "library", "no-glibc"])
def test_linux_appimage_audits_disposable_copy_and_uses_apprun(
    monkeypatch, tmp_path, machine, arch, elf_machine, loader, fault
):
    asset = tmp_path / f"release-linux-{machine}.AppImage"
    asset.write_bytes(b"appimage")
    smoke_root = tmp_path / "smoke with spaces"
    smoke_root.mkdir()
    root = smoke_root / "appimage" / "squashfs-root"
    daemon = root / "usr" / "lib" / "emulebb-rust" / "emulebb-rust"
    executable = root.parent / asset.name
    channel = "nightly" if fault == "nightly-no-readelf" else "stable"
    identity = {"platform": arch, "channel": channel}
    chmod_calls, events = [], []

    def extract(command, *, cwd, **kwargs):
        assert kwargs["check"] and "timeout" not in kwargs
        assert cwd == root.parent and command == [str(executable), "--appimage-extract"]
        assert executable.read_bytes() == asset.read_bytes()
        daemon.parent.mkdir(parents=True)
        (root / "AppRun").write_text("launcher", encoding="utf-8")
        header = bytearray(64)
        header[:8] = b"\x7fELF\x02\x01\x01\x00"
        struct.pack_into("<H", header, 18, 0 if fault == "abi" else elf_machine)
        daemon.write_bytes(header)
        events.append("extract")

    def readelf(command, **kwargs):
        assert command == ["readelf", "-l", "-d", str(daemon)]
        assert kwargs["env"]["LC_ALL"] == "C" and kwargs["timeout"] == 30
        events.append("audit")
        runtime = "/lib/ld-musl.so.1" if fault == "loader" else loader
        library = "/tmp/private.so" if fault == "library" else "libgcc_s.so.1"
        libc = "" if fault == "no-glibc" else "\n(NEEDED) [libc.so.6]"
        return f"[Requesting program interpreter: {runtime}]\n(NEEDED) [{library}]{libc}"

    def lifecycle(binary, webui, scratch, **options):
        assert (binary, webui, scratch) == (daemon, daemon.parent / "webui", smoke_root)
        assert options["app_run"] == root / "AppRun" and options["verify_profile_ownership"] is True
        assert options["profile_route"] == "appimage"
        assert options["expected_identity"] == identity
        events.append("lifecycle")
        return {"status": "passed", "localDownload": {"gracefulShutdowns": 3}}

    available = fault not in {"no-readelf", "nightly-no-readelf"}
    monkeypatch.setattr(smoke.shutil, "which", lambda name: name if available else None)
    monkeypatch.setattr(smoke.os, "chmod", lambda path, mode: chmod_calls.append((path, mode)))
    monkeypatch.setattr(smoke.stat, "S_IMODE", lambda _: 0o755)
    monkeypatch.setattr(smoke.subprocess, "run", extract)
    monkeypatch.setattr(smoke.subprocess, "check_output", readelf)
    monkeypatch.setattr(smoke, "_smoke_binary", lifecycle)
    options = dict(rust_repo=tmp_path / "rust", render_webui=False, verify_profile_ownership=True,
                   expected_identity=identity)
    if fault not in {None, "nightly-no-readelf"}:
        diagnostic = {"no-readelf": "requires readelf", "abi": "ELF ABI", "loader": "dynamic runtime"}
        with pytest.raises(RuntimeError, match=diagnostic.get(fault, "GNU libc")):
            smoke._smoke_linux_appimage(asset, smoke_root, **options)
        assert "lifecycle" not in events
    else:
        report = smoke._smoke_linux_appimage(asset, smoke_root, **options)
        assert report["appImageEntryPoint"] == "AppRun" and report["localDownload"]["gracefulShutdowns"] == 3
        if available:
            assert events == ["extract", "audit", "lifecycle"]
            assert report["daemonElf"] == {"elfBits": 64, "elfMachine": elf_machine, "interpreter": loader,
                                           "dynamicLibraries": ["libgcc_s.so.1", "libc.so.6"]}
        else:
            assert events == ["extract", "lifecycle"] and "daemonElf" not in report
    assert chmod_calls == [(executable, executable.stat().st_mode | stat.S_IXUSR)]


def test_appimage_launcher_uses_explicit_profile_without_browser_probe(monkeypatch, tmp_path):
    profile, app_run = tmp_path / "private profile", tmp_path / "AppRun"
    commands, links = [], []
    monkeypatch.setattr(smoke.shutil, "which", lambda name, *, path: "/usr/bin/dirname" if name == "dirname" else None)
    monkeypatch.setattr(Path, "symlink_to", lambda path, target: links.append((path, target)))
    monkeypatch.setattr(smoke.subprocess, "Popen", lambda args, **options: commands.append((args, options)))
    _, log = smoke._start_daemon(tmp_path / "daemon", profile, tmp_path / "output.log", app_run=app_run)
    log.close()
    (command, options), = commands
    assert command == [str(app_run), "--profile", str(profile)]
    assert options["start_new_session"] is True
    env = options["env"]
    assert env["LD_BIND_NOW"] == "1"
    assert Path(env["PATH"]).parent == tmp_path
    assert links == [(Path(env["PATH"]) / "dirname", "/usr/bin/dirname")]
    launch = smoke.ProfileLaunch([str(app_run)], tmp_path, {"XDG_CONFIG_HOME": str(tmp_path)})
    _, log = smoke._start_daemon(tmp_path / "daemon", profile, tmp_path / "output.log",
                                 app_run=app_run, launch=launch)
    log.close()
    command, options = commands[-1]
    assert command == [str(app_run)] and options["cwd"] == tmp_path
    assert "HOME" not in options["env"] and options["env"]["XDG_CONFIG_HOME"] == str(tmp_path)


@pytest.mark.parametrize("fault", [None, "duplicate", "different-daemon", "different-profile"])
def test_appimage_requires_exactly_one_audited_daemon_and_profile(monkeypatch, tmp_path, fault):
    binary = tmp_path / "daemon"
    other = tmp_path / "different"
    binary.touch()
    other.touch()
    profile = tmp_path / "profile"
    selected = other if fault == "different-profile" else profile
    daemon = SimpleNamespace(pid=21, exe=lambda: str(other if fault == "different-daemon" else binary),
                             cmdline=lambda: ["daemon", "--profile", str(selected)])
    launcher = SimpleNamespace(children=lambda: [daemon] * (2 if fault == "duplicate" else 1))
    monkeypatch.setitem(smoke.sys.modules, "psutil", SimpleNamespace(Process=lambda pid: launcher))
    if fault:
        with pytest.raises(RuntimeError, match="exactly one"):
            smoke._verify_launched_daemon(SimpleNamespace(pid=1), binary, profile)
    else:
        assert smoke._verify_launched_daemon(SimpleNamespace(pid=1), binary, profile) == 21


def test_local_rename_needs_new_report_and_a_guarded_collision(monkeypatch, tmp_path):
    seed = ("192.0.2.7", 4662)
    proof = smoke._StoppedRename("http://local", "17", "a" * 32, tmp_path, seed)
    row = {"id": "17", "hash": "a" * 32, "sizeBytes": smoke.TRANSFER_SIZE_BYTES, "category": None,
           "name": "Chosen?.bin", "sanitizedName": "Chosen_.bin", "nameEditable": True,
           "state": "stopped", "intent": "stopped"}
    writes = []

    def patch(url, *, method, api_key, json_body, expected_statuses):
        assert (url, method, api_key, expected_statuses) == (
            "http://local/api/v1/downloads/17", "PATCH", smoke.API_KEY, (204,))
        writes.append(json_body)
        if len(writes) == 1:
            return b""
        raise smoke.RustRestFailure("rejected", status=409, detail='{"error":{"code":"DOWNLOAD_CONFLICT"}}')

    monkeypatch.setattr(smoke, "_request", patch)
    monkeypatch.setattr(smoke, "request_json", lambda *args: row)
    proof.edit()
    assert (tmp_path / "Chosen_.bin").read_bytes() == b"occupied"
    row["name"] = smoke.TRANSFER_FILE_NAME
    with pytest.raises(RuntimeError, match="Stopped rename"):
        proof.detail()
    row["name"] = "Chosen?.bin"

    observation = {"origin": "peer", "rawName": smoke.TRANSFER_FILE_NAME}
    source = {"address": seed[0], "port": seed[1], "reportedFileNamesHasMore": False,
              "reportedFileNames": [observation]}
    monkeypatch.setattr(smoke, "_download_page", lambda *args: [source])
    baseline = proof.reports()
    assert baseline == 1

    def poll(probe, **options):
        source["reportedFileNames"].append({**observation, "origin": "link"})
        assert probe() is None
        source["reportedFileNames"].append(observation)
        return probe()

    monkeypatch.setattr(smoke, "wait_for", poll)
    assert proof.wait_for_new_report(baseline) == 2
    source["reportedFileNamesHasMore"] = True
    with pytest.raises(RuntimeError, match="untruncated"):
        proof.reports()
    row.update(nameEditable=False, state="completed", delivery={"path": str(tmp_path / "Chosen__01.bin")})
    proof.check_delivery()
    assert writes == [{"expectedName": smoke.TRANSFER_FILE_NAME, "name": "Chosen?.bin"},
                      {"expectedName": "Chosen?.bin", "name": "Late.bin"}]
    (tmp_path / "Chosen_.bin").write_bytes(b"occupied extension")
    with pytest.raises(RuntimeError, match="occupied"):
        proof.check_delivery()
    monkeypatch.setattr(smoke, "_request", lambda *args, **kwargs: b"")
    with pytest.raises(RuntimeError, match="accepted"):
        proof.check_delivery()


def partial_details(*, size=12, verified=True, state="stopped", intent="stopped"):
    first = size * 2 // 3
    return {"download": {"id": "7", "hash": "a" * 32, "sizeBytes": size,
                         "completedAt": None, "payloadVerified": False, "intent": intent, "state": state},
            "parts": [{"index": 0, "start": 0, "end": first - 1, "sizeBytes": first, "presentBytes": first if verified else 0,
                       "complete": verified, "corrupted": False},
                      {"index": 1, "start": first, "end": size - 1, "sizeBytes": size - first,
                       "presentBytes": 0,
                       "complete": False, "corrupted": False}]}


def test_partial_checkpoint_accepts_verified_part_zero_and_omits_paths():
    result = smoke._partial_snapshot(partial_details(), download_id="7", expected_hash="a" * 32,
                                     expected_size=12)
    assert result == {"partsTotal": 2, "verifiedPartIndices": [0], "verifiedBytes": 8,
                      "state": "stopped", "intent": "stopped"}


def test_verified_partial_reads_separate_detail_and_parts_resources(monkeypatch):
    paths = []
    detail = partial_details()
    def api(base_url, method, path, key):
        paths.append(path)
        return detail["download"]
    def page(base_url, path):
        paths.append(path)
        return detail["parts"]
    monkeypatch.setattr(smoke, "_download_page", page)
    monkeypatch.setattr(smoke, "request_json", api)
    monkeypatch.setattr(smoke, "wait_for", lambda probe, **kwargs: probe())
    result = smoke._wait_for_verified_partial("http://127.0.0.1:4711", "7", "a" * 32, 12)
    assert result["verifiedPartIndices"] == [0]
    assert paths == ["/api/v1/downloads/7", "/api/v1/downloads/7/parts?limit=200"]


def test_slow_verified_partial_waits_for_verdict_beyond_initial_deadline(monkeypatch, transfer_clock):
    detail = partial_details(verified=False, state="downloading", intent="started")
    monkeypatch.setattr(smoke, "request_json", lambda *args: detail["download"])

    def parts(*args):
        first = detail["parts"][0]
        first.update(presentBytes=min(8, transfer_clock() // 10), complete=transfer_clock() == 120)
        return detail["parts"]

    monkeypatch.setattr(smoke, "_download_page", parts)
    result = smoke._wait_for_verified_partial("unused", "7", "a" * 32, 12)
    assert transfer_clock() == 120
    assert result == {"partsTotal": 2, "verifiedPartIndices": [0], "verifiedBytes": 8,
                      "state": "downloading", "intent": "started"}


@pytest.mark.parametrize("mode", ["stuck", "oscillating", "malformed", "stop", "missed", "failed"])
def test_partial_guard_has_bounded_private_failure_evidence(monkeypatch, transfer_clock, mode):
    detail = partial_details(verified=False, state="downloading", intent="started")
    detail["download"].update(id="private-job", path="private-path", failure="private-message")
    if mode == "missed":
        detail["download"].update(state="completed", payloadVerified=True, completedAt=100)
    if mode == "failed":
        detail["download"]["state"] = "failed"
    if mode == "malformed":
        detail["download"]["state"] = "private-value"
    monkeypatch.setattr(smoke, "request_json", lambda *args: detail["download"])

    def parts(*args):
        assert mode not in ("missed", "failed")
        tick = transfer_clock() // 30
        if mode == "oscillating":
            detail["parts"][0]["presentBytes"] = tick % 2
        if mode == "malformed":
            detail["parts"][0]["presentBytes"] = (True, -1, 9, "1")[tick % 4]
            detail["parts"][1]["presentBytes"] = tick % 4
        if mode == "stop":
            detail["parts"][0]["presentBytes"] = tick
        return detail["parts"]

    monkeypatch.setattr(smoke, "_download_page", parts)
    terminal = mode in ("missed", "failed")
    with pytest.raises(RuntimeError if terminal else smoke.WaitDeadlineExceeded) as caught:
        smoke._wait_for_verified_partial("private-url", "private-job", "a" * 32, 12, stopped=mode == "stop")
    info = caught.value.package_smoke_diagnostics
    assert info["phase"] == ("verified-partial-stop" if mode == "stop" else "verified-partial")
    assert info["reason"] == {"failed": "download-failed", "missed": "missed-checkpoint",
                               "stop": "stop-timeout"}.get(mode, "stalled")
    assert info["elapsedSeconds"] == transfer_clock() == (0 if terminal else 150 if mode == "oscillating" else 120)
    assert info["partsTotal"] == (None if terminal else 2)
    assert info["samples"] == (1 if terminal else transfer_clock() // 30)
    if mode == "oscillating":
        assert info["highWater"] == {"presentBytes": 1}
        assert info["idleSeconds"] == 120
    if mode == "malformed":
        assert info["state"] == "unknown" and info["highWater"] == {}
    assert "private" not in str(caught.value) + json.dumps(info)
    assert len(json.dumps(info)) < 400


@pytest.mark.parametrize("completed,complete", [(8, False), (7, True), (True, True)])
def test_received_bytes_without_verified_part_are_not_a_checkpoint(completed, complete):
    detail = partial_details()
    detail["parts"][0].update(presentBytes=completed, complete=complete)
    assert smoke._partial_snapshot(detail, download_id="7", expected_hash="a" * 32,
                                   expected_size=12) is None


@pytest.mark.parametrize("fault", ["unverified", "corrupted", "already-complete", "boolean-index", "duplicate-index"])
def test_partial_checkpoint_cannot_be_satisfied_by_invalid_or_nonpartial_state(fault):
    detail = partial_details()
    if fault == "unverified":
        detail["parts"][0]["complete"] = False
    elif fault == "corrupted":
        detail["parts"][0]["corrupted"] = True
    elif fault == "already-complete":
        detail["download"].update(completedAt=100, payloadVerified=True)
    else:
        detail["parts"][0 if fault == "boolean-index" else 1]["index"] = False if fault == "boolean-index" else 0
        with pytest.raises(RuntimeError, match="part geometry"):
            smoke._partial_snapshot(detail, download_id="7", expected_hash="a" * 32,
                                    expected_size=12)
        return
    assert smoke._partial_snapshot(detail, download_id="7", expected_hash="a" * 32,
                                   expected_size=12) is None


@pytest.mark.parametrize("fault", ["truncated-page", "missing-first", "gap", "overlap", "wrong-inclusive-size"])
def test_partial_checkpoint_requires_complete_inclusive_part_geometry(fault):
    detail = partial_details()
    if fault == "truncated-page":
        detail["parts"].pop()
    elif fault == "missing-first":
        detail["parts"].pop(0)
    elif fault == "gap":
        detail["parts"][1].update(start=9, sizeBytes=3)
    elif fault == "overlap":
        detail["parts"][1].update(start=7, sizeBytes=5)
    else:
        detail["parts"][1]["sizeBytes"] += 1
    with pytest.raises(RuntimeError, match="part geometry"):
        smoke._partial_snapshot(detail, download_id="7", expected_hash="a" * 32, expected_size=12)


@pytest.mark.parametrize("document,valid", [({"data": {"ok": True}, "meta": {"apiVersion": "v1"}}, True),
                                            ({"ok": True}, False), ({"data": {}, "meta": {}}, False)])
def test_package_rest_requires_the_current_envelope(monkeypatch, document, valid):
    monkeypatch.setattr(smoke, "_request", lambda *args, **kwargs: json.dumps(document).encode())
    if valid:
        assert smoke.request_json("http://127.0.0.1:4711", "GET", "/api/v1/app", smoke.API_KEY) == {"ok": True}
    else:
        with pytest.raises(RuntimeError, match="v1 data/meta envelope"):
            smoke.request_json("http://127.0.0.1:4711", "GET", "/api/v1/app", smoke.API_KEY)


def test_download_action_requires_exact_successful_207_item(monkeypatch):
    payload = {"data": [{"id": "7", "status": "accepted", "httpStatus": 202}],
               "meta": {"apiVersion": "v1"}}
    calls = []
    def request(url, **kwargs):
        calls.append((url, kwargs))
        return json.dumps(payload).encode()
    monkeypatch.setattr(smoke, "_request", request)
    assert smoke._download_action("http://127.0.0.1:4711", "stop", "7") == "accepted"
    assert calls[0][0].endswith("/api/v1/downloads/stop")
    assert calls[0][1]["expected_statuses"] == (207,)
    assert calls[0][1]["json_body"] == {"ids": ["7"]}
    for item in ({"id": "8", "status": "accepted", "httpStatus": 202},
                 {"id": "7", "status": "failed", "httpStatus": 404,
                  "error": {"code": "NOT_FOUND", "message": "Missing", "details": {}}},
                 {"id": "7", "status": "accepted", "httpStatus": 202, "error": {}},
                 {"id": "7", "status": "unchanged", "httpStatus": 202}):
        payload["data"] = [item]
        with pytest.raises(RuntimeError, match="failed for job 7"):
            smoke._download_action("http://127.0.0.1:4711", "stop", "7")


def test_download_page_requires_settled_bounded_envelope(monkeypatch):
    page = {"data": [{"id": "7"}],
            "meta": {"apiVersion": "v1", "hasMore": False, "nextCursor": None}}
    monkeypatch.setattr(smoke, "_request", lambda *args, **kwargs: json.dumps(page).encode())
    assert smoke._download_page("http://127.0.0.1:4711", "/api/v1/downloads?view=completed") == [{"id": "7"}]
    page["meta"] = {"apiVersion": "v1", "hasMore": True, "nextCursor": "later"}
    with pytest.raises(RuntimeError, match="did not settle"):
        smoke._download_page("http://127.0.0.1:4711", "/api/v1/downloads?view=completed")


@pytest.mark.parametrize("fault", [
    None, "origin", "occupied", "exception", "schema", "status", "identity", "confirmation", "missing-check",
    "intent", "hash", "size", "id", "cleanup", "cleanup-error", "still-queued",
])
def test_packaged_file_link_requires_owned_stopped_confirmation_and_cleanup(tmp_path, monkeypatch, fault):
    from emule_test_harness.android_apk_lifecycle import FILE_LINK_BROWSER_REQUIRED_CHECKS

    identity = {"version": "0.1.2", "build": "release", "platform": "x64",
                "channel": "stable", "sourceRevision": "b" * 40}
    base = "http://127.0.0.1:4711"
    file_hash = "00112233445566778899aabbccddeeff"
    calls = []

    def inventory(url, path):
        assert url == base and path == "/api/v1/downloads?view=all&limit=1"
        calls.append("inventory")
        return [{"id": "7"}] if fault == "occupied" or (fault == "still-queued" and len(calls) > 1) else []

    def browser(**kwargs):
        calls.append("browser")
        assert kwargs == {
            "base_url": base, "api_key": smoke.API_KEY, "report_path": tmp_path / "file-link-browser.json",
            "identity": identity, "file_hash": file_hash, "size_bytes": 1,
            "link": "ed2k://|file|Android%20Intent%20Sample.bin|1|00112233445566778899aabbccddeeff|/",
        }
        if fault == "exception":
            raise smoke.FileLinkBrowserFailure("confirm", "file-link-browser-failed")
        confirmation = {
            "status": "failed" if fault == "confirmation" else "passed",
            "downloadId": "0" if fault == "id" else "8", "hash": "a" * 32 if fault == "hash" else file_hash,
            "intent": "started" if fault == "intent" else "stopped", "sizeBytes": 2 if fault == "size" else 1,
            **{key: True for key in FILE_LINK_BROWSER_REQUIRED_CHECKS},
        }
        if fault == "missing-check":
            del confirmation["cancelWithoutEnqueue"]
        return {"schema": "other" if fault == "schema" else "emulebb-rust.webui-file-link-proof/1",
                "status": "failed" if fault == "status" else "passed",
                "buildIdentity": {} if fault == "identity" else identity, "confirmation": confirmation,
                "cleanup": {"status": "failed" if fault == "cleanup" else "passed",
                            "errorTypes": ["RuntimeError"] if fault == "cleanup-error" else []}, "extra": "private"}

    monkeypatch.setattr(smoke, "_download_page", inventory)
    monkeypatch.setattr(smoke, "run_file_link_browser_proof", browser)
    if fault:
        with pytest.raises(RuntimeError) as failure:
            smoke._verify_packaged_file_link(base + "@external" if fault == "origin" else base, tmp_path, identity)
        if fault == "exception":
            assert failure.value.package_smoke_diagnostics == {
                "phase": "webui-file-link", "browserPhase": "confirm", "code": "file-link-browser-failed",
            }
        assert ("browser" in calls) == (fault not in {"origin", "occupied"})
        return
    result = smoke._verify_packaged_file_link(base, tmp_path, identity)
    assert calls == ["inventory", "browser", "inventory"]
    assert result == {"status": "passed", "intent": "stopped", "sizeBytes": 1, "cleanup": "passed",
                      **{key: True for key in FILE_LINK_BROWSER_REQUIRED_CHECKS}}


@pytest.mark.parametrize(("fault", "appimage", "render", "bound"), [
    (None, False, False, False), (None, True, False, False), ("lost-parts", False, False, False),
    ("lost-setting", False, False, False), ("changed-part-count", False, False, False),
    ("lost-setting", True, False, False), (None, True, True, True), (None, True, True, False),
    (None, False, True, True),
])
@pytest.mark.parametrize("initial_mode", ["default", "custom"])
def test_packaged_restart_reuses_binary_and_profile_without_recreating_job(
    monkeypatch, tmp_path, fault, initial_mode, appimage, render, bound
):
    entry = tmp_path / "AppRun" if appimage else None
    launches, verified, ownership, stopped_groups = [], [], [], []
    monkeypatch.setattr(smoke.signal, "SIGKILL", 9, raising=False)
    monkeypatch.setattr(smoke.os, "killpg", lambda pid, sig: stopped_groups.append((pid, sig)), raising=False)
    binary = tmp_path / "emulebb-rust"
    binary.write_bytes(b"synthetic binary")
    webui = tmp_path / "webui"
    webui.mkdir()
    (webui / "index.html").write_text("SPA")
    processes, starts, operations, closed, checkpoints = [], [], [], [], []
    identity = {"version": "0.1.0-beta.2", "build": "release", "platform": "x64",
                "channel": "stable", "sourceRevision": "a" * 40}
    strict = render and appimage and bound
    links = []

    def file_link(url, root, expected):
        assert strict and root == tmp_path and expected == identity
        assert ownership and not operations  # no server connect or transfer yet
        links.append(url)
        return {"status": "passed"}

    def render_browser(**kwargs):
        assert kwargs["category_root"] == (tmp_path if strict else None)
        return {"status": "passed", "checks": {"settingsForm": {}, "eventStreamNavigationClosures": {},
                                               "categoryEdits": {"status": "passed"}}}

    monkeypatch.setattr(smoke, "_verify_packaged_file_link", file_link)
    monkeypatch.setattr(smoke, "run_webui_live_proof", render_browser)
    monkeypatch.setattr(smoke, "_verify_cli_identity", lambda *args: None)
    initial_limit = 12499968 if initial_mode == "default" else 2000000
    state = {"stopped": False, "limit": initial_limit, "mode": initial_mode,
             "revision": 9007199254740993, "leecherStarts": 0}
    def write_profile(profile, **kwargs):
        profile.mkdir()
        (profile / "emulebb-rust-metadata.db").write_bytes(b"synthetic metadata")
    def start(program, profile, log_path, *, app_run=None):
        launches.append(app_run)
        process = SimpleNamespace(returncode=None, ordinal=len(processes) + 1, pid=100 + len(processes))
        process.poll = lambda: process.returncode
        processes.append(process)
        starts.append((program, profile))
        if profile.name == "leecher-profile":
            state["leecherStarts"] += 1
            if fault == "lost-setting" and state["leecherStarts"] == 2:
                state["limit"] = initial_limit
                state["mode"] = initial_mode
        handle = log_path.open("a")
        return process, handle
    def shutdown(base_url, process):
        closed.append(process.ordinal)
        process.returncode = 0
    def api(base_url, method, path, key, body=None, **kwargs):
        if path == "/api/v1/diagnostics":
            return {"diagnosticWriter": {"schema": "diag_event_v2", "processId": processes[0].pid,
                                         "enabled": False, "configured": False, "initialized": False}}
        operations.append((method, path, body))
        if path == "/api/v1/downloads" and method == "POST":
            assert kwargs["expected_statuses"] == (201,)
            assert body == {"source": {"type": "ed2k-link", "link": body["source"]["link"]},
                            "intent": "started"}
            return {"id": "7", "hash": "a" * 32}
        if path in {"/api/v1/downloads/7", "/api/v1/downloads/7/parts?limit=200"}:
            details = partial_details(size=smoke.TRANSFER_SIZE_BYTES,
                                   verified=not (fault == "lost-parts" and state["leecherStarts"] == 2),
                                   state="stopped" if state["stopped"] else "downloading",
                                   intent="stopped" if state["stopped"] else "started")
            if fault == "changed-part-count" and state["leecherStarts"] == 2:
                second = details["parts"][1]
                original_end = second["end"]
                second["sizeBytes"] //= 2
                second["end"] = second["start"] + second["sizeBytes"] - 1
                details["parts"].append({**second, "index": 2, "start": second["end"] + 1,
                                         "end": original_end, "sizeBytes": original_end - second["end"]})
            return details["download"] if path == "/api/v1/downloads/7" else details["parts"]
        if path == "/api/v1/snapshot":
            return {"downloads": {"unfinished": 0, "completed": 1}}
        return {"ok": True}
    def request(url, **kwargs):
        if url.endswith("/api/v1/diagnostics/protocol-fixtures/queued-lowid-sources"):
            raise smoke.RustRestFailure("missing", status=404, detail=json.dumps({
                "error": {"code": "NOT_FOUND", "message": "API route not found", "details": {}},
            }))
        if url.endswith("/api/v1/status") and "api_key" not in kwargs:
            raise smoke.RustRestFailure("authentication required", status=401, detail='{"error":{"code":"UNAUTHORIZED"}}')
        if url.endswith("/api/v1/settings"):
            method = kwargs.get("method", "GET")
            body = kwargs.get("json_body")
            operations.append((method, "/api/v1/settings", body))
            if method == "PATCH":
                assert body["expectedRevision"] == str(state["revision"])
                if "set" in body:
                    state["limit"] = body["set"]["transfers"]["downloadLimitBytesPerSecond"]
                    state["mode"] = "custom"
                else:
                    assert body["reset"] == ["transfers.downloadLimitBytesPerSecond"]
                    state["limit"], state["mode"] = 12499968, "default"
                state["revision"] += 1
            return json.dumps({
                "data": {"saved": {"transfers": {"downloadLimitBytesPerSecond": {
                    "mode": state["mode"], "value": state["limit"]}}},
                    "effective": {"transfers": {"downloadLimitBytesPerSecond": state["limit"]}}},
                "meta": {"apiVersion": "v1", "settingsRevision": str(state["revision"])},
            }).encode()
        if url.endswith("/api/v1/downloads/7/parts?limit=200"):
            return json.dumps({"data": api(None, "GET", "/api/v1/downloads/7/parts?limit=200", None),
                               "meta": {"apiVersion": "v1", "hasMore": False, "nextCursor": None}}).encode()
        if url.endswith("/api/v1/downloads/stop") or url.endswith("/api/v1/downloads/start"):
            operation = url.rsplit("/", 1)[-1]
            assert kwargs["expected_statuses"] == (207,)
            assert kwargs["json_body"] == {"ids": ["7"]}
            state["stopped"] = operation == "stop"
            operations.append(("POST", f"/api/v1/downloads/{operation}", kwargs["json_body"]))
            return json.dumps({"data": [{"id": "7", "status": "accepted", "httpStatus": 202}],
                               "meta": {"apiVersion": "v1"}}).encode()
        if "/api/v1/downloads?view=completed" in url:
            return json.dumps({"data": [{"id": "7", "hash": "a" * 32}],
                               "meta": {"apiVersion": "v1", "hasMore": False, "nextCursor": None}}).encode()
        if url.endswith("/"):
            return b'<title>eMuleBB WebUI</title><div id="app"></div><script src="/assets/app.js"></script>'
        if "/assets/" in url:
            return b"bundled asset"
        return json.dumps({"data": {"stats": {"ed2kConnected": False}}, "meta": {"apiVersion": "v1"}}).encode()
    ports = iter(range(10000, 10020))
    monkeypatch.setattr(smoke, "_probe_linux_interface_pinning", lambda: None)
    monkeypatch.setattr(smoke, "_local_p2p_ip", lambda: "192.0.2.10")
    monkeypatch.setattr(smoke, "_available_unique_port", lambda *args, **kwargs: next(ports))
    monkeypatch.setattr(smoke, "_write_profile", write_profile)
    monkeypatch.setattr(smoke, "_start_daemon", start)
    monkeypatch.setattr(smoke, "_verify_launched_daemon",
                        lambda process, binary, profile: verified.append((process.ordinal, binary, profile)))
    monkeypatch.setattr(smoke, "_reject_offline_profile_writers",
                        lambda binary, profile, *_: ownership.append((binary, profile)) or [{"profileBusy": True}])
    monkeypatch.setattr(smoke, "_graceful_shutdown", shutdown)
    monkeypatch.setattr(smoke, "_wait_for_rest", lambda *args: {"name": "eMuleBB", "apiVersion": "v1",
                                                               **identity, "lifecycle": {"state": "running"}})
    monkeypatch.setattr(smoke, "request_json", api)
    monkeypatch.setattr(smoke, "_request", request)
    monkeypatch.setattr(smoke.subprocess, "run", lambda *args, **kwargs: subprocess.CompletedProcess(args, 0, "--profile"))
    monkeypatch.setattr(smoke, "publish_shared_tree", lambda *args, **kwargs: {"sharedFiles": {"matched": {
        "hash": "a" * 32, "displayName": smoke.TRANSFER_FILE_NAME, "sizeBytes": smoke.TRANSFER_SIZE_BYTES,
        "ed2kLink": "ed2k://|file|Sample.Payload.bin|12582912|" + "a" * 32 + "|/"}}})
    monkeypatch.setattr(smoke, "_wait_for_download_delivery", lambda *args, **kwargs: {
        "id": args[1], "state": "completed", "deliveredSha256": kwargs["expected_sha256"]})
    def parallel(*args, **kwargs):
        assert len(checkpoints) == 1
        assert checkpoints[0]["delivery"]["deliveredSha256"] == checkpoints[0]["payload"]["sha256"]
        assert checkpoints[0]["partialRestart"]["after"]["verifiedPartIndices"] == [0]
        assert "gracefulShutdowns" not in checkpoints[0]
        return {"status": "passed"}

    monkeypatch.setattr(smoke, "_parallel_download_proof", parallel)
    if fault:
        with pytest.raises(RuntimeError, match="did not survive|did not preserve"):
            smoke._smoke_binary(binary, webui, tmp_path, rust_repo=tmp_path / "rust", render_webui=False,
                                transfer_checkpoint=checkpoints.append, app_run=entry)
        assert checkpoints == []
        assert stopped_groups == ([(102, 9)] if appimage else [])
    else:
        result = smoke._smoke_binary(binary, webui, tmp_path, rust_repo=tmp_path / "rust", render_webui=render,
                                     expected_identity=identity if bound else None,
                                     transfer_checkpoint=checkpoints.append, app_run=entry,
                                     verify_profile_ownership=appimage, verify_packet_exclusion=True)
        assert links == (["http://127.0.0.1:10000"] if strict else [])
        assert result["renderedWebui"] is render
        assert ("webuiFileLink" in result) == ("webuiCategories" in result) == strict
        assert result["packetDiagnostics"]["fixtureStatus"] == 404
        assert not stopped_groups and launches == [None, entry, entry]
        if appimage:
            profile = tmp_path / "leecher-profile"
            assert verified == [(2, binary, profile), (3, binary, profile)]
            assert ownership == [(binary, profile)]
            assert result["profileOwnership"]["offlineSettingsAfterShutdown"] is True
        else:
            assert not verified and not ownership
        assert result["unauthenticatedStatus"] == 401
        assert result["localDownload"]["gracefulShutdowns"] == 3
        assert result["localDownload"]["jobId"] == "7"
        assert result["localDownload"]["retainedCompletedJob"] is True
        assert result["localDownload"]["partialRestart"]["after"]["verifiedPartIndices"] == [0]
        assert closed == [2, 3, 1] and state["limit"] == initial_limit
        assert state["mode"] == initial_mode
        assert len([op for op in operations if op[:2] == ("PATCH", "/api/v1/settings")]) == 2
    assert len(starts) == 3 and starts[1] == starts[2]
    assert len([item for item in operations if item[:2] == ("POST", "/api/v1/downloads")]) == 1
    assert len([item for item in operations if item[:2] == ("GET", "/api/v1/downloads/7")]) == 3
    assert [item[1] for item in operations if item[1] in ("/api/v1/downloads/stop", "/api/v1/downloads/start")] == (
        ["/api/v1/downloads/stop"] if fault else ["/api/v1/downloads/stop", "/api/v1/downloads/start"]
    )
    assert all(process.poll() == 0 for process in processes)


@pytest.mark.parametrize("fault", [None, "startup", "shutdown"])
def test_parallel_source_ownership_drains_every_started_peer(tmp_path, monkeypatch, fault):
    monkeypatch.setattr(smoke, "PARALLEL_DOWNLOAD_COUNT", 4)
    ports, logs, stopped = iter(range(24000, 24100)), [], []
    monkeypatch.setattr(smoke, "_available_unique_port", lambda *args, **kwargs: next(ports))
    monkeypatch.setattr(smoke, "_write_profile", lambda *args, **kwargs: None)
    monkeypatch.setattr(smoke, "request_json", lambda *args, **kwargs: {})
    def start(*args):
        log = io.StringIO()
        logs.append(log)
        return SimpleNamespace(pid=len(logs)), log
    def ready(url, process, path):
        if fault == "startup" and process.pid == 2:
            raise RuntimeError("seed setup failed")
    def stop(url, process, *, on_failure=None):
        stopped.append(process.pid)
        if fault == "shutdown" and process.pid == 2:
            raise RuntimeError("seed cleanup failed")
    monkeypatch.setattr(smoke, "_start_daemon", start)
    monkeypatch.setattr(smoke, "_wait_for_rest", ready)
    monkeypatch.setattr(smoke, "_shutdown_or_stop", stop)
    def run():
        with smoke._parallel_sources(Path("daemon"), tmp_path, rust_repo=tmp_path, p2p_ip="127.0.0.1",
                                     reserved_ports=set(), first_url="http://127.0.0.1:23000",
                                     first_port=23001, first_process=SimpleNamespace(pid=0)) as sources:
            assert len(sources) == 4
    if fault:
        with pytest.raises(RuntimeError, match="seed setup|seed cleanup"):
            run()
    else:
        run()
    assert stopped == ([2, 1] if fault == "startup" else [3, 2, 1])
    assert all(log.closed for log in logs)


@pytest.mark.parametrize("stage", ["daemon-start", "rest-readiness", "ed2k-connect"])
def test_parallel_source_failure_keeps_sanitized_tail_before_cleanup(tmp_path, monkeypatch, stage):
    monkeypatch.setattr(smoke, "PARALLEL_DOWNLOAD_COUNT", 2)
    ports = iter(range(24000, 24004))
    monkeypatch.setattr(smoke, "_available_unique_port", lambda *args, **kwargs: next(ports))
    monkeypatch.setattr(smoke, "_write_profile", lambda *args, **kwargs: None)
    failure = smoke.RustRestFailure("auxiliary startup failed", status=503,
                                    detail='{"error":{"code":"PERSISTENCE_BUSY"}}')
    rest_url = "http://127.0.0.1:24000"
    p2p_ip = "192.0.2.51"
    private_path = "C:\\private\\fixture.db"
    private_hash = "a" * 32
    requests, stopped, open_logs = [], [], []

    def start(binary, profile, log_path):
        log_path.write_text(
            "discarded head\n" + "x" * 9000 + f"\nlate failure {smoke.API_KEY} {private_hash} "
            f"{profile.as_posix()} {private_path} {rest_url} {p2p_ip}\n", encoding="utf-8",
        )
        if stage == "daemon-start":
            raise failure
        log = log_path.open("a", encoding="utf-8")
        open_logs.append(log)
        return SimpleNamespace(pid=1), log

    def ready(*args):
        if stage == "rest-readiness":
            raise failure

    def request(url, method, path, key):
        requests.append((method, path))
        raise failure

    def stop(url, process, *, on_failure=None):
        assert "late failure" in failure.__notes__[-1]
        stopped.append(process.pid)

    monkeypatch.setattr(smoke, "_start_daemon", start)
    monkeypatch.setattr(smoke, "_wait_for_rest", ready)
    monkeypatch.setattr(smoke, "request_json", request)
    monkeypatch.setattr(smoke, "_shutdown_or_stop", stop)
    with pytest.raises(smoke.RustRestFailure) as caught:
        with smoke._parallel_sources(tmp_path / "daemon", tmp_path, rust_repo=tmp_path / "rust",
                                     p2p_ip=p2p_ip, reserved_ports=set(), first_url="http://127.0.0.1:23000",
                                     first_port=23001, first_process=SimpleNamespace(pid=0)):
            pytest.fail("Failed auxiliary source entered the workload")

    assert caught.value is failure
    assert requests == ([("POST", "/api/v1/servers/operations/connect")] if stage == "ed2k-connect" else [])
    assert stopped == ([] if stage == "daemon-start" else [1])
    assert all(log.closed for log in open_logs)
    assert failure.__notes__[0] == f"parallel-source-01 startup stage: {stage}"
    tail = failure.__notes__[-1]
    assert "parallel-source-01 process log tail: late failure" in tail
    assert len(tail) < 6100
    assert all(value not in tail for value in (
        "discarded head", smoke.API_KEY, private_hash, tmp_path.as_posix(), private_path, rest_url, p2p_ip,
    ))
    receipt = tmp_path / "failure.json"
    smoke._write_smoke_failure(receipt, error=failure, asset="package", digest="1" * 64,
                               source_sha="2" * 40, harness_sha="3" * 40)
    evidence = json.loads(receipt.read_bytes())
    assert (evidence["phase"], evidence["peerOrdinal"], evidence["stage"]) == ("parallel-source-startup", 1, stage)
    assert "late failure" not in receipt.read_text(encoding="utf-8")


@pytest.mark.parametrize("sixth_stage", ["already-exited", "rest-shutdown", "wait-for-exit"])
def test_parallel_source_shutdown_preserves_first_failure_before_fallback(tmp_path, monkeypatch, sixth_stage):
    monkeypatch.setattr(smoke, "PARALLEL_DOWNLOAD_COUNT", 7)
    ports = iter(range(24000, 24100))
    logs = []
    peers = {}
    calls = []
    stopped = []
    p2p_ip = "192.0.2.51"

    class Peer:
        def __init__(self, ordinal, path):
            self.ordinal = ordinal
            self.log_path = path
            self.returncode = None

        def poll(self):
            return self.returncode

        def wait(self, timeout):
            assert timeout == 30
            if self.ordinal == 6 and sixth_stage == "wait-for-exit":
                raise subprocess.TimeoutExpired("daemon", timeout)
            self.returncode = 1 if self.ordinal == 3 else 0
            return self.returncode

    def start(binary, profile, path):
        peer = Peer(len(logs) + 1, path)
        log = path.open("a", encoding="utf-8")
        logs.append(log)
        return peer, log

    def ready(url, peer, path):
        path.write_text(f"pre-cleanup source {peer.ordinal} {smoke.API_KEY} {url} {p2p_ip} {tmp_path.as_posix()}\n",
                        encoding="utf-8")
        peers[url] = peer

    def request(url, method, path, api_key, body=None):
        if path == "/api/v1/app/shutdown":
            peer = peers[url]
            calls.append(peer.ordinal)
            if peer.ordinal == 6 and sixth_stage == "rest-shutdown":
                raise smoke.RustRestFailure("private REST body", status=503,
                                            detail='{"error":{"code":"PERSISTENCE_BUSY"}}')
        else:
            assert path == "/api/v1/servers/operations/connect"
        return {}

    def jobs(*args, sources, **kwargs):
        if sixth_stage == "already-exited":
            sources[6]["process"].returncode = 1
        return {"status": "passed"}

    def stop(peer):
        if peer.poll() is None:
            peer.log_path.write_text("fallback cleanup overwrote the process log", encoding="utf-8")
            stopped.append(peer.ordinal)
            peer.returncode = -15

    monkeypatch.setattr(smoke, "_available_unique_port", lambda *_, **__: next(ports))
    monkeypatch.setattr(smoke, "_write_profile", lambda *_, **__: None)
    monkeypatch.setattr(smoke, "_start_daemon", start)
    monkeypatch.setattr(smoke, "_wait_for_rest", ready)
    monkeypatch.setattr(smoke, "request_json", request)
    monkeypatch.setattr(smoke, "_parallel_download_jobs", jobs)
    monkeypatch.setattr(smoke, "_stop_process", stop)
    with pytest.raises(RuntimeError, match="Parallel source shutdown failed") as caught:
        smoke._parallel_download_proof(
            tmp_path, seeder_base_url="http://127.0.0.1:23000", leecher_base_url="http://127.0.0.1:23001",
            p2p_ip=p2p_ip, seeder_ed2k_port=23002, incoming=tmp_path / "incoming",
            seeder_process=SimpleNamespace(), leecher_process=SimpleNamespace(), binary=tmp_path / "daemon",
            rust_repo=tmp_path / "rust", reserved_ports=set(),
        )

    assert calls == list(range(5 if sixth_stage == "already-exited" else 6, 0, -1))
    assert stopped == ([] if sixth_stage == "already-exited" else [6])
    assert all(log.closed for log in logs)
    error = caught.value
    assert any("parallel-source-03 process log tail: pre-cleanup source 3" in note for note in error.__notes__)
    assert any("parallel-source-06 process log tail: pre-cleanup source 6" in note for note in error.__notes__)
    assert not any(value in note for note in error.__notes__ for value in (
        smoke.API_KEY, p2p_ip, tmp_path.as_posix(), "fallback cleanup", "private REST body",
    ))
    report_path = tmp_path / "failure.json"
    smoke._write_smoke_failure(report_path, error=error, asset="package", digest="1" * 64,
                               source_sha="2" * 40, harness_sha="3" * 40)
    report = json.loads(report_path.read_bytes())
    assert report["phase"] == "parallel-source-shutdown"
    assert report["failedSources"] == [
        {"peerOrdinal": 3, "stage": "process-exit", "exitCodeBeforeCleanup": 1, "exitCode": 1, "errorType": "RuntimeError"},
        {"peerOrdinal": 6, "stage": sixth_stage,
         **({"exitCodeBeforeCleanup": 1, "exitCode": 1, "errorType": None} if sixth_stage == "already-exited" else {
             "exitCodeBeforeCleanup": None, "exitCode": -15,
             **({"errorType": "RustRestFailure", "httpStatus": 503} if sixth_stage == "rest-shutdown"
                else {"errorType": "TimeoutExpired"}),
         })},
    ]
    assert "pre-cleanup source" not in report_path.read_text(encoding="utf-8")


@pytest.mark.parametrize("outcome", ["complete", "timeout", "wrong-source-hash", "failed", "slow", "oscillating",
                                     "paced-batch"])
def test_parallel_captures_admission_peak_and_waits_until_every_job_is_complete(
    tmp_path, monkeypatch, outcome, transfer_clock, capsys,
):
    from emule_test_harness import rust_shared_library_io
    count = 16 if outcome == "paced-batch" else 3
    monkeypatch.setattr(smoke, "PARALLEL_DOWNLOAD_COUNT", count)
    monkeypatch.setattr(smoke, "PARALLEL_PAYLOAD_BYTES", 1024)
    observed = []
    class Sampler:
        def __init__(self, *args, observed_pid=None):
            observed.append(observed_pid)
            self.samples = 0
        def maybe_sample(self, **kwargs):
            self.samples += 1
        def summary(self):
            return {"sampleCount": self.samples}
    monkeypatch.setattr(rust_shared_library_io, "ProcessSampler", Sampler)
    monkeypatch.setattr(smoke, "request_document", lambda *args, **kwargs: {
        "data": {}, "meta": {"apiVersion": "v1", "settingsRevision": "1"}})
    sequence, snapshot_calls, page_calls = [], [], []
    def publish(url, key, *, root, file_name, timeout_seconds):
        _, file_hash, _ = smoke.file_digests(root / file_name)
        if outcome == "wrong-source-hash":
            file_hash = "0" * 32
        return {"sharedFiles": {"matched": {"hash": file_hash,
            "ed2kLink": f"ed2k://|file|{file_name}|1024|{file_hash}|/"}}}
    def request(url, method, path, key, body=None, **kwargs):
        if path == "/api/v1/downloads":
            job = {"id": str(len(sequence) + 2), "hash": body["source"]["link"].split("|")[4]}
            sequence.append(job)
            return job
        if path == "/api/v1/snapshot":
            snapshot_calls.append(path)
            return {"downloads": {"unfinished": 0, "completed": 1 if len(snapshot_calls) == 1 else count + 1}}
        if path == "/api/v1/app" and outcome == "timeout":
            return {}
        if path == "/api/v1/downloads/3" and outcome == "failed":
            assert smoke.HTTP_TIMEOUT_SECONDS.get() <= 5
            return {"failure": {"code": "DELIVERY_FAILED", "message": f"reopen payload in {tmp_path / 'incoming'}"}}
        if path == "/api/v1/status":
            # The overlap ends before the final start. Sampling only the
            # completion loop must not manufacture evidence of this peak.
            active = 2 if len(starts) == 2 and not page_calls else 0
            return {"stats": {"downloadResources": {"active": active, "preparing": 0, "waiting": 0,
                "concurrency": {"mode": "fixed", "configuredLimit": count, "target": count, "burstActive": 0},
                "residentMemory": {"usedBytes": 1024, "softTargetBytes": 64 * 1024 * 1024,
                                   "limitBytes": 128 * 1024 * 1024}}}}
        raise AssertionError(path)
    def page(*args):
        page_calls.append(True)
        if outcome == "failed":
            return [{**job, "state": "failed" if job["id"] == "3" else "downloading"} for job in sequence]
        if outcome == "paced-batch":
            # A slow guest may serialize all 16 transfers after initial overlap.
            # Only the next completed payload advances the high-water marks.
            done = transfer_clock() // 90
            return [{**job, "state": "completed" if i < done else "downloading",
                     "sizeBytes": 1024, "progress": 1 if i < done else 0} for i, job in enumerate(sequence)]
        if outcome in ("slow", "oscillating"):
            tick = transfer_clock() // 30
            if outcome == "slow" and tick >= 6:
                return [{**job, "state": "completed"} for job in sequence]
            # Regressions in one row must neither mask nor manufacture another row's progress.
            fractions = [0.75, 0.25 if tick % 2 else 0, 0.25 if tick % 2 else 0]
            if outcome == "slow" and tick >= 4:
                fractions = [0, 0.5, 0]
            return [{**job, "state": "downloading", "sizeBytes": 1024, "progress": fraction}
                    for job, fraction in zip(sequence, fractions, strict=True)]
        return [{**job, "state": "downloading" if len(page_calls) == 1 else "completed"} for job in sequence]
    starts = []
    def start(url, job_id, attempts, *, api_key):
        assert api_key == smoke.API_KEY
        starts.append(("start", job_id))
        attempts.append({"id": job_id, "attempt": 1, "status": "accepted", "httpStatus": 202})
    monkeypatch.setattr(smoke, "publish_shared_tree", publish)
    monkeypatch.setattr(smoke, "request_json", request)
    monkeypatch.setattr(smoke, "_download_page", page)
    monkeypatch.setattr(smoke, "_start_parallel_job", start)
    monkeypatch.setattr(smoke, "_wait_for_download_delivery", lambda url, job_id, *args, **kwargs: {"id": job_id})
    arguments = dict(sources=[
        {"url": f"http://127.0.0.1:{port}", "port": port, "process": object()} for port in range(24001, 24001 + count)],
        leecher_base_url="http://127.0.0.1:24000", p2p_ip="127.0.0.1", incoming=tmp_path / "incoming",
        leecher_process=object(), leecher_pid=312 if outcome == "complete" else None)
    if outcome == "failed":
        with pytest.raises(RuntimeError, match=r"failed state \(jobs 3\)") as failure:
            smoke._parallel_download_jobs(tmp_path, **arguments)
        detail = failure.value.package_smoke_diagnostics["failedDownload"]
        assert (detail["id"], detail["code"]) == ("3", "DELIVERY_FAILED")
        assert detail["message"].startswith("reopen payload in ")
        assert str(tmp_path) not in detail["message"]
        assert any(note.startswith("Parallel failed download: ") for note in failure.value.__notes__)
        return
    if outcome == "wrong-source-hash":
        with pytest.raises(RuntimeError, match="mismatched payload hash") as failure:
            smoke._parallel_download_jobs(tmp_path, **arguments)
        diagnostic = failure.value.package_smoke_diagnostics
        assert diagnostic["phase"] == "parallel-source-publication"
        fixture, = diagnostic["sourceFixtures"]
        assert json.loads(failure.value.__notes__[0].split(": ", 1)[1]) == [fixture]
        assert fixture["sourceIndex"] == 0 and fixture["name"] == "Parallel-00.bin"
        assert fixture["publishedEd2kHash"] == "0" * 32
        assert fixture["expectedEd2kHash"] != fixture["publishedEd2kHash"]
        assert sequence == [] and starts == []
        return
    if outcome == "timeout":
        real_wait_for = smoke.wait_for

        def fail_after_observation(probe, **kwargs):
            assert kwargs["retry_exceptions"] == ()
            assert probe() is None
            return real_wait_for(probe, timeout_seconds=-1, interval_seconds=0,
                                 description="completion deadline", retry_exceptions=())

        def source_inventory(url, unfinished, fixtures, sources, p2p_ip):
            assert url == arguments["leecher_base_url"]
            assert unfinished == {fixture["jobId"] for fixture in fixtures} == {"2", "3", "4"}
            assert sources == arguments["sources"] and p2p_ip == arguments["p2p_ip"]
            return [{"jobId": "3", "sourceRows": 1}]

        monkeypatch.setattr(smoke, "wait_for", fail_after_observation)
        monkeypatch.setattr(smoke, "_parallel_source_inventory", source_inventory)
        with pytest.raises(smoke.WaitDeadlineExceeded, match="completion deadline") as failure:
            smoke._parallel_download_jobs(tmp_path, **arguments)
        completion_note, = [note for note in failure.value.__notes__ if note.startswith("Parallel completion evidence: ")]
        evidence = json.loads(completion_note.split(": ", 1)[1])
        assert evidence["sampledPeaks"]["chargedActive"] == 2
        assert evidence["resourceSamples"] == 5
        assert [row["id"] for row in evidence["latest"]["jobs"]] == ["2", "3", "4"]
        assert all(row["state"] == "downloading" for row in evidence["latest"]["jobs"])
        assert evidence["latest"]["resources"] == {
            "active": 0, "preparing": 0, "waiting": 0, "residentBytes": 1024, "target": 3, "burstActive": 0,
        }
        assert evidence["history"] == [evidence["latest"]]
        diagnostic = failure.value.package_smoke_diagnostics
        assert diagnostic["appProbe"] == {"status": "responded"}
        assert diagnostic["parallelSourceEntries"] == [{"jobId": "3", "sourceRows": 1}]
        assert diagnostic["latestJobs"] == evidence["latest"]["jobs"]
        assert diagnostic["latestResources"] == evidence["latest"]["resources"]
        assert diagnostic["sourceFixtures"] == evidence["sourceFixtures"]
        assert [fixture["jobId"] for fixture in diagnostic["sourceFixtures"]] == ["2", "3", "4"]
        assert all(fixture["expectedEd2kHash"] == fixture["publishedEd2kHash"]
                   for fixture in diagnostic["sourceFixtures"])
        return
    if outcome == "oscillating":
        with pytest.raises(smoke.WaitDeadlineExceeded):
            smoke._parallel_download_jobs(tmp_path, **arguments)
        assert transfer_clock() == 180
        return
    result = smoke._parallel_download_jobs(tmp_path, **arguments)
    milestones = [line for line in capsys.readouterr().err.splitlines() if line.startswith("packageLifecycle: parallel ")]
    assert milestones == [
        "packageLifecycle: parallel transfers completed", "packageLifecycle: parallel ownership verified",
        "packageLifecycle: parallel deliveries verified", "packageLifecycle: parallel history verified",
    ]
    assert observed == [None] * count + [arguments["leecher_pid"]]
    assert result["completionIdleTimeoutSeconds"] == 120.0
    if outcome == "paced-batch":
        assert transfer_clock() == 1440 and len(result["deliveries"]) == 16
        return
    if outcome == "slow":
        assert transfer_clock() == 180 and len(result["deliveries"]) == 3
        return
    assert len(page_calls) == 2
    assert result["admissionResourceSamples"] == 4
    assert result["resourceSamples"] == 6
    assert result["sampledPeaks"]["chargedActive"] == 2
    assert result["readRetries"] == 0 and result["readRequests"] == 9
    assert starts == [("start", "2"), ("start", "3"), ("start", "4")]
    assert len(result["deliveries"]) == 3 and result["controlRetries"] == 0


@pytest.mark.parametrize("outcome", ["success", "busy-then-success", "exhausted", "storage", "other-503", "wrong-status", "unchanged"])
def test_parallel_start_retries_only_recorded_admission_backpressure(monkeypatch, outcome):
    calls, delays, attempts = [], [], []
    def response(url, method, path, key, body, **kwargs):
        calls.append(body)
        assert key == "fixture-key"
        assert method == "POST" and path == "/api/v1/downloads/start"
        assert kwargs["expected_statuses"] == (207,)
        row = {"id": "7", "status": "accepted", "httpStatus": 202}
        if outcome == "exhausted" or (outcome == "busy-then-success" and len(calls) < 3):
            row.update(status="failed", httpStatus=503, error={"code": "DOWNLOAD_UNAVAILABLE"})
        elif outcome == "storage":
            row.update(status="failed", httpStatus=500, error={"code": "DOWNLOAD_FAILED"})
        elif outcome == "other-503":
            row.update(status="failed", httpStatus=503, error={"code": "INTERNAL_SERVER_ERROR"})
        elif outcome == "wrong-status":
            row.update(status="failed", httpStatus=500, error={"code": "DOWNLOAD_UNAVAILABLE"})
        elif outcome == "unchanged":
            row.update(status="unchanged", httpStatus=200)
        return {"data": [row], "meta": {"apiVersion": "v1"}}
    monkeypatch.setattr(smoke, "request_document", response)
    monkeypatch.setattr(smoke.time, "sleep", delays.append)
    if outcome in ("success", "busy-then-success"):
        smoke._start_parallel_job("http://127.0.0.1:24000", "7", attempts, api_key="fixture-key")
    else:
        with pytest.raises(RuntimeError, match="did not settle"):
            smoke._start_parallel_job("http://127.0.0.1:24000", "7", attempts, api_key="fixture-key")
    expected = 3 if outcome == "busy-then-success" else 5 if outcome == "exhausted" else 1
    assert len(calls) == len(attempts) == expected
    assert all(body == {"ids": ["7"]} for body in calls)
    assert [row["attempt"] for row in attempts] == list(range(1, expected + 1))
    assert delays == [0.25 * 2 ** index for index in range(expected - 1)]
    assert [row["retryDelaySeconds"] for row in attempts[:-1]] == delays


def test_parallel_payload_identity_is_distinct_and_repeatable(tmp_path):
    first = smoke._write_transfer_payload(tmp_path / "a.bin", 4096, identity=b"a")
    second = smoke._write_transfer_payload(tmp_path / "b.bin", 4096, identity=b"b")
    repeated = smoke._write_transfer_payload(tmp_path / "again.bin", 4096, identity=b"a")
    assert first["sha256"] != second["sha256"]
    assert first["sha256"] == repeated["sha256"]
    assert first["sizeBytes"] == second["sizeBytes"] == 4096


@pytest.mark.parametrize("fault", [None, "resident", "limit", "soft-target", "active", "mode", "configured", "counter", "missing"])
def test_parallel_resources_preserve_budget_and_fixed_burst_contract(fault):
    resources = {"active": 20, "preparing": 2, "waiting": 3,
                 "concurrency": {"mode": "fixed", "configuredLimit": 16, "target": 16, "burstActive": 4},
                 "residentMemory": {"usedBytes": 128 * 1024 * 1024,
                                    "softTargetBytes": 64 * 1024 * 1024, "limitBytes": 128 * 1024 * 1024}}
    if fault == "resident":
        resources["residentMemory"]["usedBytes"] += 1
    elif fault == "limit":
        resources["residentMemory"]["limitBytes"] *= 2
    elif fault == "soft-target":
        resources["residentMemory"]["softTargetBytes"] = 0
    elif fault == "active":
        resources["active"] = 21
    elif fault == "mode":
        resources["concurrency"]["mode"] = "automatic"
    elif fault == "configured":
        resources["concurrency"]["configuredLimit"] = 17
    elif fault == "counter":
        resources["preparing"] = True
    elif fault == "missing":
        del resources["residentMemory"]
    peaks = {}
    if fault:
        with pytest.raises(RuntimeError, match="resource contract"):
            smoke._record_download_resources(resources, peaks)
        assert peaks == {}
    else:
        smoke._record_download_resources(resources, peaks)
        resources.update(active=0, preparing=0, waiting=0)
        resources["residentMemory"]["usedBytes"] = 0
        smoke._record_download_resources(resources, peaks)
        assert peaks["active"] == 20 and peaks["preparing"] == 2
        assert peaks["residentBytes"] == 128 * 1024 * 1024
        assert peaks["chargedActive"] == 20


@pytest.mark.parametrize(("channel", "fault"), [
    *[("nightly", fault) for fault in (
        None, "wrong-source", "corrupt-sbom", "stem-manifest", "wrong-host", "wrong-cpu", "changed-during-smoke",
        "dirty-harness-before", "dirty-harness-during", "harness-head-change", "wrong-runtime-source",
        "wrong-runtime-channel", "capture-ok", "capture-tampered", "capture-not-created")],
    ("stable", None), ("stable", "wrong-runtime-channel"),
])
def test_main_binds_every_native_package_before_launch_and_retains_exact_source_proof(
        monkeypatch, tmp_path, capsys, channel, fault):
    version = "0.1.0" if channel == "stable" else "0.1.0-beta.2"
    asset = tmp_path / f"emulebb-rust-v{version}-windows-x64.zip"
    asset.write_bytes(b"synthetic Windows package")
    sbom = tmp_path / "package.spdx.json"
    sbom.write_text("{}")
    manifest = {"schema": "emulebb.rust.package/2", "version": version, "sourceDirty": False,
                "asset": asset.name, "sha256": smoke.file_sha256(asset), "sbom": sbom.name,
                "sbomSha256": smoke.file_sha256(sbom), "source": {"emulebbRust": {"commit": "a" * 40}}}
    manifest_path = asset.with_name(asset.name + ".manifest.json")
    if fault == "wrong-source":
        manifest["source"]["emulebbRust"]["commit"] = "b" * 40
    manifest_path.write_text(json.dumps(manifest))
    if fault == "corrupt-sbom":
        sbom.write_text('{"changed":true}')
    elif fault == "stem-manifest":
        manifest_path.rename(asset.with_suffix(".manifest.json"))
    launches = []
    capture = fault is not None and fault.startswith("capture-")
    def probe(*args, **kwargs):
        assert kwargs["expected_identity"] == {"version": version, "build": "release", "platform": "x64",
                                               "channel": channel, "sourceRevision": "a" * 40}
        launches.append(args)
        if fault == "changed-during-smoke":
            asset.write_bytes(b"new package from another operation")
            manifest["sha256"] = smoke.file_sha256(asset)
            manifest_path.write_text(json.dumps(manifest))
        result = {"status": "passed", "appVersion": version, "appBuild": "release",
                "appPlatform": "arm64" if fault == "wrong-cpu" else "x64",
                "appChannel": "beta" if fault == "wrong-runtime-channel" else channel,
                "appSourceRevision": ("b" if fault == "wrong-runtime-source" else "a") * 40}
        if capture:
            image = kwargs["public_capture_path"]
            assert image.parent == report.parent
            if fault != "capture-not-created":
                image.write_bytes(b"synthetic screenshot bytes")
                result["publicWebuiCapture"] = {"file": image.name, "width": 1280, "height": 720,
                                                "view": "Search", "sha256": smoke.file_sha256(image)}
                if fault == "capture-tampered":
                    image.write_bytes(b"different screenshot bytes")
        return result
    @contextmanager
    def temporary(**kwargs):
        root = tmp_path / "run"
        root.mkdir()
        yield root
    report = tmp_path / "smoke.json"
    harness_checks = []
    def harness_source(root, *, label):
        assert root == smoke.REPO_ROOT and label == "Package smoke harness"
        harness_checks.append(root)
        if (fault == "dirty-harness-before" or fault == "dirty-harness-during" and len(harness_checks) == 2):
            raise RuntimeError("Package smoke harness worktree must be clean")
        return SimpleNamespace(revision=("d" if fault == "harness-head-change" and len(harness_checks) == 2 else "c") * 40)
    monkeypatch.setattr(smoke, "require_clean_git_source", harness_source)
    host = {"nativeMachine": 0xAA64 if fault == "wrong-host" else 0x8664, "build": 26100}
    monkeypatch.setattr(smoke, "_windows_host_identity", lambda: host)
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)
    monkeypatch.setattr(smoke, "_temporary_root", temporary)
    monkeypatch.setattr(smoke, "_smoke_windows", probe)
    if capture:
        from emule_test_harness import paths
        monkeypatch.setattr(paths, "get_workspace_output_root", lambda: tmp_path)
    monkeypatch.setattr(smoke.sys, "argv", ["smoke-rust-release-package.py", "--release-dir", str(tmp_path),
                                           "--release-version", version, "--rust-repo", str(tmp_path),
                                           "--target-os", "windows", "--platform", "x64",
                                           "--expected-source-sha", "a" * 40, "--expected-channel", channel,
                                           "--report-path", str(report),
                                           *(["--capture-public-webui", "--render-webui"] if capture else [])])
    if fault not in {None, "capture-ok"}:
        with pytest.raises((RuntimeError, OSError)):
            smoke.main()
        assert not report.exists()
        assert len(launches) == (1 if fault in {"wrong-cpu", "changed-during-smoke", "dirty-harness-during", "harness-head-change",
                                              "wrong-runtime-source", "wrong-runtime-channel", "capture-tampered",
                                              "capture-not-created"} else 0)
    else:
        assert smoke.main() == 0
        result = json.loads(report.read_text())
        assert result["schema"] == "emulebb.rust.package-smoke/3" and result["status"] == "passed"
        assert result["origin"] == "local-development" and result["workflow"] is None
        assert result["sourceSha"] == "a" * 40
        assert result["harnessSha"] == "c" * 40 and len(harness_checks) == 2
        assert result["windowsHost"] == host
        assert result["results"][0]["assetSha256"] == smoke.file_sha256(asset)
        assert result["results"][0]["packageManifestSha256"] == smoke.file_sha256(manifest_path)
        assert result["results"][0]["appChannel"] == channel
        assert ("publicWebuiCapture" in result["results"][0]) == capture
    progress = [json.loads(line) for line in capsys.readouterr().err.splitlines()]
    assert all(item["asset"] == asset.name and item["phase"] == "packaged-lifecycle" for item in progress)
    expected = (["running", "passed"] if len(harness_checks) == 2 else ["running"]) if launches else []
    assert [item["status"] for item in progress] == expected


@pytest.mark.parametrize(("channel", "fault"), [
    ("stable", None), ("nightly", None), ("stable", "channel"), ("stable", "sourceRevision"),
])
def test_musl_archive_verifies_release_identity_without_channel_argument(monkeypatch, tmp_path, channel, fault):
    version = "0.1.0" if channel == "stable" else "0.1.0-beta.2.nightly.20261213.gaaaaaaa"
    source = "a" * 40
    asset = tmp_path / f"emulebb-rust-v{version}-linux-arm64-musl.tar.zst"
    asset.write_bytes(b"synthetic static archive")
    sbom = tmp_path / "package.spdx.json"
    sbom.write_text("{}", encoding="utf-8")
    asset.with_name(asset.name + ".manifest.json").write_text(json.dumps({
        "schema": "emulebb.rust.package/2", "version": version, "channel": channel, "sourceDirty": False,
        "asset": asset.name, "sha256": smoke.file_sha256(asset), "sbom": sbom.name,
        "sbomSha256": smoke.file_sha256(sbom), "source": {"emulebbRust": {"commit": source}},
        "target": "aarch64-unknown-linux-musl",
    }), encoding="utf-8")

    def probe(*args, expected_identity, **kwargs):
        application = {"name": "eMuleBB", "apiVersion": "v1", "version": version, "build": "release",
                       "platform": "arm64", "channel": channel, "sourceRevision": source,
                       "lifecycle": {"state": "running"}}
        if fault == "channel":
            application[fault] = "beta"
        if fault == "sourceRevision":
            application[fault] = "b" * 40
        return {"status": "passed", **smoke._app_metadata(application, expected_identity)}

    report = tmp_path / "smoke.json"
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)
    monkeypatch.setattr(smoke, "require_clean_git_source", lambda *args, **kwargs: SimpleNamespace(revision="c" * 40))
    monkeypatch.setattr(smoke, "_smoke_portable_archive", probe)
    monkeypatch.setattr(smoke.sys, "argv", [
        "smoke-rust-release-package.py", "--release-dir", str(tmp_path), "--release-version", version,
        "--rust-repo", str(tmp_path), "--target-os", "linux", "--linux-libc", "musl", "--platform", "ARM64",
        "--expected-source-sha", source, "--report-path", str(report),
    ])
    if fault:
        with pytest.raises(RuntimeError, match="REST build identity"):
            smoke.main()
        assert not report.exists()
    else:
        assert smoke.main() == 0
        result, = json.loads(report.read_text(encoding="utf-8"))["results"]
        assert result["appChannel"] == channel and result["appSourceRevision"] == source


def _windows_executable_header(machine, magic):
    executable = bytearray(0x58 + 224)
    executable[:2] = b"MZ"
    struct.pack_into("<I", executable, 0x3C, 0x40)
    struct.pack_into("<4sH", executable, 0x40, b"PE\0\0", machine)
    struct.pack_into("<H", executable, 0x54, 224)
    struct.pack_into("<H", executable, 0x58, magic)
    return executable


@pytest.mark.parametrize(("arch", "machine", "magic", "valid"), [
    ("x86", 0x014C, 0x10B, True), ("x64", 0x8664, 0x20B, True), ("arm64", 0xAA64, 0x20B, True),
    ("arm64", 0x8664, 0x20B, False), ("x64", 0xAA64, 0x20B, False), ("arm64", 0xAA64, 0x10B, False),
])
def test_windows_zip_checks_machine_and_imports_before_launch(monkeypatch, tmp_path, arch, machine, magic, valid):
    executable = _windows_executable_header(machine, magic)
    asset = tmp_path / f"release-windows-{arch}.zip"
    with zipfile.ZipFile(asset, "w") as archive:
        archive.writestr("emulebb-rust/emulebb-rust.exe", executable)
    events = []

    def inspect(binary):
        assert binary.read_bytes() == executable
        events.append("imports")
        return ["kernel32.dll"]

    def startup(binary, webui, scratch, **kwargs):
        events.append("startup")
        assert kwargs["verify_packet_exclusion"] is (arch != "x86")
        assert kwargs["large_file_bits"] == {"x86": 32, "x64": 64, "arm64": None}[arch]
        assert kwargs["profile_route"] == "portable"
        return {"status": "passed"}

    from emule_test_harness import windows_console_shutdown

    def console(binary, source, output, **kwargs):
        assert binary.read_bytes() == executable and output == tmp_path / "console"
        events.append("console")
        return {"status": "passed"}

    monkeypatch.setattr(windows_console_shutdown, "qualify", console)
    monkeypatch.setattr(smoke.release_imports, "windows_runtime_imports", inspect)
    monkeypatch.setattr(smoke, "_smoke_binary", startup)
    options = dict(rust_repo=tmp_path, render_webui=False, verify_x86=arch == "x86")
    if valid:
        result = smoke._smoke_windows(asset, tmp_path, **options)
        assert events == ["imports", "startup"] + (["console"] if arch == "x64" else [])
        assert result == {"status": "passed", "runtimeImports": ["kernel32.dll"],
                          **({"windowsConsole": {"status": "passed"}} if arch == "x64" else {})}
    else:
        with pytest.raises(RuntimeError, match="PE32"):
            smoke._smoke_windows(asset, tmp_path, **options)
        assert not events


@pytest.mark.parametrize(("machine", "magic", "valid"), [
    (0x014C, 0x10B, True), (0x8664, 0x20B, False), (0x014C, 0x20B, False),
])
def test_windows_x86_payload_checks_i386_and_pe32(machine, magic, valid):
    executable = _windows_executable_header(machine, magic)
    archive_bytes = io.BytesIO()
    with zipfile.ZipFile(archive_bytes, "w") as archive:
        archive.writestr("emulebb-rust/emulebb-rust.exe", executable)
    with zipfile.ZipFile(archive_bytes) as archive:
        if valid:
            smoke._verify_windows_x86_payload(archive)
        else:
            with pytest.raises(RuntimeError, match="requires an i386 PE32 executable"):
                smoke._verify_windows_x86_payload(archive)


@pytest.mark.parametrize(("platform", "machine", "magic", "error"), [
    ("x64", 0x8664, 0x20B, None),
    ("x86", 0x8664, 0x20B, "source provenance"),
    ("x64", 0xAA64, 0x20B, "AMD64 PE32"),
    ("x64", 0x8664, 0x10B, "AMD64 PE32"),
])
def test_windows_x64_upgrade_admits_standard_release_zip(tmp_path, platform, machine, magic, error):
    version = "0.1.0"
    asset = tmp_path / f"emulebb-rust-v{version}-windows-x64.zip"
    program = "emulebb-rust/emulebb-rust.exe"
    executable = _windows_executable_header(machine, magic)
    with zipfile.ZipFile(asset, "w") as archive:
        archive.writestr(program, executable)
    sbom = tmp_path / "package.spdx.json"
    sbom.write_text("{}")
    data = {"schema": smoke.RELEASE_PACKAGE_SCHEMA, "version": version, "package": "emulebb-rust",
            "platform": platform, "configuration": "Release", "executable": program, "sourceDirty": False,
            "asset": asset.name, "sha256": smoke.file_sha256(asset), "sbom": sbom.name,
            "sbomSha256": smoke.file_sha256(sbom), "source": {"emulebbRust": {"commit": "a" * 40}}}
    asset.with_name(asset.name + ".manifest.json").write_text(json.dumps(data))
    if error:
        with pytest.raises(RuntimeError, match=error):
            smoke._verify_package_manifest(asset, "a" * 40, version, "x86_64-pc-windows-msvc")
    else:
        assert smoke._verify_package_manifest(asset, "a" * 40, version, "x86_64-pc-windows-msvc") == data


@pytest.mark.parametrize(("machine", "validator", "execution"), [
    (0x014C, 0, "native"), (0x8664, 0x014C, "emulated"), (0x8664, 0, "emulated"),
])
def test_windows_x86_receipt_uses_kernel_machine_and_exact_package(monkeypatch, tmp_path, machine, validator, execution):
    version, source, harness = "0.1.0-beta.2", "a" * 40, "b" * 40
    host = {"nativeMachine": machine, "validatorProcessMachine": validator,
            "majorVersion": 10, "minorVersion": 0, "build": 19045, "productType": 1}
    asset = tmp_path / f"emulebb-rust-v{version}-windows-x86.zip"
    asset.write_bytes(b"Windows x86 ZIP fixture")
    digest = smoke.file_sha256(asset)
    sbom = tmp_path / "package.spdx.json"
    sbom.write_text("{}", encoding="utf-8")
    manifest_path = asset.with_name(asset.name + ".manifest.json")
    manifest = {"schema": "emulebb.rust.package/2", "version": version, "sourceDirty": False,
                "asset": asset.name, "sha256": digest, "target": "i686-pc-windows-msvc", "sbom": sbom.name,
                "sbomSha256": smoke.file_sha256(sbom), "source": {"emulebbRust": {"commit": source}}}
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    report = tmp_path / "smoke.json"

    offset_proof = {"status": "passed", "processPointerBits": 32}

    def probe(actual, root, *, expected_identity, verify_x86, **kwargs):
        assert actual == asset and verify_x86 and expected_identity["platform"] == "x86"
        return {"status": "passed", "appVersion": version, "appBuild": "release",
                "appPlatform": "x86", "appChannel": "nightly", "appSourceRevision": source,
                "largeFileOffsets": offset_proof}

    monkeypatch.setattr(smoke.sys, "platform", "win32")
    monkeypatch.setattr(smoke, "_windows_host_identity", lambda: host)
    monkeypatch.setattr(smoke, "require_clean_git_source",
                        lambda root, **_: SimpleNamespace(revision=harness if root == smoke.REPO_ROOT else source))
    monkeypatch.setattr(smoke, "_smoke_windows", probe)
    monkeypatch.setattr(smoke.sys, "argv", [
        "smoke-rust-release-package.py", "--release-dir", str(tmp_path), "--release-version", version,
        "--rust-repo", str(tmp_path), "--target-os", "windows", "--platform", "x86",
        "--expected-source-sha", source, "--expected-harness-sha", harness,
        "--expected-channel", "nightly", "--retained-package-sha256", digest, "--report-path", str(report),
        "--require-large-file-offsets",
    ])
    assert smoke.main() == 0
    receipt = json.loads(report.read_text(encoding="utf-8"))
    assert receipt["windowsHost"] == host and receipt["runtimeExecution"] == execution
    assert receipt["platform"] == "windows-x86" and receipt["harnessSha"] == harness
    assert receipt["results"][0]["assetSha256"] == digest
    assert receipt["results"][0]["largeFileOffsets"] == offset_proof
    offset_proof.update(status="skipped", reason="requires-sparse-ntfs")
    skipped = tmp_path / "skipped.json"
    smoke.sys.argv[smoke.sys.argv.index("--report-path") + 1] = str(skipped)
    with pytest.raises(RuntimeError, match="requires-sparse-ntfs"):
        smoke.main()
    assert not skipped.exists()


@pytest.mark.parametrize(("build", "product_type"), [(7601, 1), (22631, 1), (19045, 3)])
def test_windows_x86_qualification_requires_windows_10_client(build, product_type):
    host = {"nativeMachine": 0x014C, "validatorProcessMachine": 0,
            "majorVersion": 10, "minorVersion": 0, "build": build, "productType": product_type}
    assert not smoke._native_windows_10_x86(host)


@pytest.mark.parametrize(("arch", "deb_arch", "fault"), [
    ("x64", "amd64", None), ("ARM64", "arm64", None),
    ("x64", "amd64", "digest"), ("x64", "amd64", "source"), ("ARM64", "arm64", "sbom"),
])
def test_basic_deb_cli_binds_published_sidecars_without_rust_source(monkeypatch, tmp_path, arch, deb_arch, fault):
    version, source = "0.1.0-beta.2", "a" * 40
    asset = tmp_path / f"emulebb-rust-v{version}-linux-{deb_arch}.deb"
    asset.write_bytes(b"published DEB")
    sbom = tmp_path / "package.sbom.spdx.json"
    sbom.write_bytes(b"sbom")
    manifest_path = asset.with_name(asset.name + ".manifest.json")
    manifest = {"schema": "emulebb.rust.package/2", "version": version, "sourceDirty": False,
                "asset": asset.name, "sha256": smoke.file_sha256(asset),
                "sbom": sbom.name, "sbomSha256": smoke.file_sha256(sbom),
                "source": {"emulebbRust": {"commit": "b" * 40 if fault == "source" else source}}}
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    if fault == "sbom":
        sbom.write_bytes(b"changed")
    launches = []

    def installed(path, scratch, **options):
        assert path == asset and scratch.is_dir()
        assert options["basic_deb"] is True and options["manifest"] == manifest
        assert "rust_repo" not in options
        launches.append(path)
        return {"status": "passed", "appVersion": version, "appBuild": "release", "appPlatform": arch.lower(),
                "appChannel": "beta", "appSourceRevision": source}

    report = tmp_path / "smoke.json"
    monkeypatch.setattr(smoke, "_smoke_installed_linux", installed)
    monkeypatch.setattr(smoke, "require_clean_git_source", lambda *args, **kwargs: SimpleNamespace(revision="c" * 40))
    monkeypatch.setattr(smoke.sys, "argv", [
        "smoke-rust-release-package.py", "--release-dir", str(tmp_path), "--release-version", version,
        "--target-os", "linux", "--platform", arch, "--linux-install", "deb",
        "--basic-deb-sha256", "b" * 64 if fault == "digest" else manifest["sha256"],
        "--expected-source-sha", source, "--expected-channel", "beta", "--report-path", str(report),
    ])
    if fault:
        with pytest.raises(RuntimeError, match="selected package SHA-256|provenance mismatch|SBOM checksum"):
            smoke.main()
        assert not report.exists() and not launches
    else:
        assert smoke.main() == 0
        assert launches == [asset]
        result, = json.loads(report.read_text(encoding="utf-8"))["results"]
        assert result["assetSha256"] == manifest["sha256"]
        assert result["packageManifestSha256"] == smoke.file_sha256(manifest_path)
        assert result["sbomSha256"] == manifest["sbomSha256"]


@pytest.mark.parametrize("universal", [True, False], ids=["universal2", "thin"])
@pytest.mark.parametrize(("arch", "machine", "fault"), [
    ("x64", "x86_64", None), ("arm64", "arm64", None),
    ("arm64", "x86_64", "selected CPU"), ("x64", "x86_64", "native macOS"),
    ("x64", "x86_64", "Rosetta"), ("arm64", "arm64", "Mach-O slice"),
])
def test_dmg_smoke_requires_native_cpu_and_installed_slices(monkeypatch, tmp_path, arch, machine, fault, universal):
    slices = ["arm64", "x86_64"] if universal else [machine]
    asset = tmp_path / "candidate.dmg"
    mounted_app = tmp_path / "mounted" / "eMuleBB Rust.app"
    installed = tmp_path / mounted_app.name / "Contents" / "MacOS"
    events = []

    @contextmanager
    def mount(path, scratch):
        assert path == asset and scratch == tmp_path
        events.append("mount")
        yield mounted_app
        events.append("detach")

    def run(command, **kwargs):
        events.append(command[0])
        if command[0] == "ditto":
            assert kwargs == {"check": True}
            assert command[1:] == [str(mounted_app), str(tmp_path / mounted_app.name)]
        elif command[0] == "codesign":
            assert command[1:] == ["--verify", "--all-architectures", str(installed / "emulebb-rust")]
        else:
            pytest.fail(f"Unexpected command {command[0]}")

    def check_output(command, **kwargs):
        events.append(command[0])
        if command[0] == "sysctl":
            assert command[1:] == ["-in", "sysctl.proc_translated"]
            return "1\n" if fault == "Rosetta" else "\n"
        if command[0] == "otool":
            cpu = slices[events.count("otool") - 1]
            assert command == ["otool", "-arch", cpu, "-L", str(installed / "emulebb-rust")]
            return "daemon:\n\t/usr/lib/libSystem.B.dylib (compatibility version 1.0.0, current version 1.0.0)\n"
        assert command == ["lipo", "-archs", str(installed / "emulebb-rust")]
        return "x86_64\n" if fault == "Mach-O slice" else " ".join(reversed(slices))

    def startup(binary, webui, scratch, identity):
        events.append("startup")
        assert (binary, webui, scratch, identity) == (
            installed / "emulebb-rust", installed / "webui", tmp_path, {"platform": arch})
        return {"status": "passed"}

    def full_startup(binary, webui, scratch, **kwargs):
        assert kwargs == {"rust_repo": tmp_path, "render_webui": True, "verify_profile_ownership": True,
                          "expected_identity": {"platform": arch}, "public_capture_path": None,
                          "app_run": installed / "launch", "profile_route": "bundle"}
        return startup(binary, webui, scratch, kwargs["expected_identity"])

    def qualify():
        if universal:
            return smoke._smoke_macos_universal2(asset, tmp_path, expected_identity={"platform": arch})
        return smoke._smoke_macos(asset, tmp_path, rust_repo=tmp_path, render_webui=True,
                                  verify_profile_ownership=True, expected_identity={"platform": arch})

    monkeypatch.setattr(smoke, "_smoke_binary", full_startup)
    monkeypatch.setattr(smoke.platform, "system", lambda: "Linux" if fault == "native macOS" else "Darwin")
    monkeypatch.setattr(smoke.platform, "machine", lambda: machine)
    monkeypatch.setattr(smoke.platform, "mac_ver", lambda: ("15.7", (), machine))
    monkeypatch.setattr(smoke, "_mounted_macos_app", mount)
    monkeypatch.setattr(smoke, "_smoke_basic_startup", startup)
    monkeypatch.setattr(smoke.subprocess, "run", run)
    monkeypatch.setattr(smoke.subprocess, "check_output", check_output)
    if fault:
        with pytest.raises(RuntimeError, match=fault):
            qualify()
        assert "startup" not in events
        assert ("mount" in events) == (fault == "Mach-O slice")
    else:
        result = qualify()
        checks = ["codesign", "otool", "otool"] if universal else ["otool"]
        assert events == ["sysctl", "mount", "ditto", "detach", "lipo", *checks, "startup"]
        assert result == {"status": "passed", "installedApp": True, "machOSlices": slices,
                          "executedSlice": machine, "macOSVersion": "15.7",
                          "runtimeImports": {cpu: ["/usr/lib/libSystem.B.dylib"] for cpu in slices}}


@pytest.mark.parametrize("fault", [None, "wrong-source", "wrong-digest", "changed-dmg", "changed-receipt"])
def test_universal2_cli_binds_dmg_and_candidate_before_and_after_execution(monkeypatch, tmp_path, fault):
    source = "a" * 40
    version = "0.1.0-beta.2"
    asset = tmp_path / f"emulebb-rust-v{version}-macos-universal2.dmg"
    asset.write_bytes(b"synthetic Universal2 DMG")
    digest = smoke.file_sha256(asset)
    receipt = tmp_path / "candidate.json"
    receipt.write_text(json.dumps({"status": "candidate", "version": version, "asset": asset.name,
                                   "sha256": digest, "source": {"emulebbRust": {
                                       "commit": "b" * 40 if fault == "wrong-source" else source}}}),
                       encoding="utf-8")
    launches = []

    def startup(path, scratch, *, expected_identity):
        assert path == asset and scratch.is_dir()
        assert expected_identity == {"version": version, "build": "release", "platform": "arm64",
                                     "channel": "beta", "sourceRevision": source}
        launches.append(path)
        if fault == "changed-dmg":
            asset.write_bytes(b"modified bytes")
        elif fault == "changed-receipt":
            receipt.write_bytes(receipt.read_bytes() + b"\n")
        return {"status": "passed", "appVersion": version, "appBuild": "release", "appPlatform": "arm64",
                "appChannel": "beta", "appSourceRevision": source}

    report = tmp_path / "report.json"
    monkeypatch.setattr(smoke.platform, "system", lambda: "Darwin")
    monkeypatch.setattr(smoke.platform, "machine", lambda: "arm64")
    monkeypatch.setattr(smoke, "require_clean_git_source", lambda *args, **kwargs: SimpleNamespace(revision="c" * 40))
    monkeypatch.setattr(smoke, "_smoke_macos_universal2", startup)
    monkeypatch.setattr(smoke.sys, "argv", ["smoke-rust-release-package.py", "--release-dir", str(tmp_path),
                                           "--release-version", version, "--target-os", "macos",
                                           "--platform", "ARM64", "--expected-source-sha", source,
                                           "--expected-channel", "beta", "--report-path", str(report),
                                           "--macos-universal2-sha256", "b" * 64 if fault == "wrong-digest" else digest])
    if fault:
        with pytest.raises(RuntimeError, match="candidate checksum|changed during smoke"):
            smoke.main()
        assert not report.exists()
        assert bool(launches) == fault.startswith("changed-")
    else:
        assert smoke.main() == 0
        data = json.loads(report.read_text(encoding="utf-8"))
        assert data["runtimeExecution"] == "native" and data["harnessSha"] == "c" * 40
        result, = data["results"]
        assert result["assetSha256"] == digest
        assert result["candidateManifestSha256"] == smoke.file_sha256(receipt)
        assert result["sourceSha"] == source


def _mobile_args(root):
    return ["smoke-rust-release-package.py", "--release-dir", str(root), "--release-version", "0.1.2",
            "--rust-repo", str(root), "--target-os", "windows", "--platform", "x64",
            "--expected-source-sha", "a" * 40, "--expected-channel", "stable", "--verify-profile-ownership",
            "--render-webui", "--verify-mobile-webui", "--report-path", str(root / "mobile.json")]


@pytest.mark.parametrize("fault", ["--render-webui", "--verify-profile-ownership", "--report-path", "existing",
                                   "channel", "platform", "installed", "linux", "macos", "upgrade", "capture"])
def test_mobile_package_requires_fresh_strict_stable_portable_smoke(monkeypatch, tmp_path, fault):
    args = _mobile_args(tmp_path)
    if fault == "--report-path":
        del args[-2:]
    elif fault.startswith("--"):
        args.remove(fault)
    elif fault == "existing":
        (tmp_path / "mobile.json").write_text("keep")
    elif fault == "channel":
        args[args.index("stable")] = "candidate"
    elif fault == "platform":
        args[args.index("x64")] = "x86"
    elif fault == "installed":
        args[args.index("windows")] = "linux"
        args.extend(["--linux-install", "deb"])
    elif fault in {"linux", "macos"}:
        args[args.index("windows")] = fault
    elif fault == "upgrade":
        args.extend(["--upgrade-from-windows-zip", str(tmp_path / "old.zip")])
    else:
        args.append("--capture-public-webui")
    monkeypatch.setattr(smoke.sys, "argv", args)
    monkeypatch.setattr(smoke, "require_clean_git_source", lambda *a, **kw: pytest.fail("validated too late"))
    with pytest.raises(SystemExit) as failure:
        smoke.main()
    assert failure.value.code == 2
    if fault == "existing":
        assert (tmp_path / "mobile.json").read_text() == "keep"


@pytest.mark.parametrize("libc", [None, "gnu", "musl"])
@pytest.mark.parametrize("complete", [True, False])
def test_mobile_package_receipt_requires_all_four_cases(monkeypatch, tmp_path, libc, complete):
    from emule_test_harness import paths

    args = _mobile_args(tmp_path)
    if libc:
        args[args.index("windows")] = "linux"
        args.extend(["--linux-libc", libc])
    asset = tmp_path / ("emulebb-rust-v0.1.2-" + (f"linux-amd64-{libc}.tar.zst" if libc else "windows-x64.zip"))
    asset.write_bytes(b"synthetic")
    manifest = {"sha256": smoke.file_sha256(asset), "sbomSha256": "d" * 64}
    asset.with_name(asset.name + ".manifest.json").write_text(json.dumps(manifest))
    proof = {"status": "passed", "cases": [
        {"engine": engine, "width": width, "administration": True, "settingsRestored": True,
         "sessionInterrupted": True, "cleanup": True}
        for engine in ("chromium", "webkit") for width in (320, 390)]}
    if not complete:
        proof["cases"].pop()

    def probe(package, root, **options):
        assert package == asset and root.is_relative_to(tmp_path)
        assert options["verify_mobile_webui"] and options["render_webui"] and options["verify_profile_ownership"]
        assert options["expected_identity"]["channel"] == "stable"
        return {"status": "passed", "appVersion": "0.1.2", "appBuild": "release", "appPlatform": "x64",
                "appChannel": "stable", "appSourceRevision": "a" * 40, "webuiMobile": proof}

    monkeypatch.setattr(paths, "get_workspace_output_root", lambda: tmp_path)
    monkeypatch.setattr(smoke, "_windows_host_identity", lambda: {"nativeMachine": 0x8664})
    monkeypatch.setattr(smoke, "require_clean_git_source", lambda *a, **kw: SimpleNamespace(revision="a" * 40))
    monkeypatch.setattr(smoke, "_verify_package_manifest", lambda *_: manifest)
    monkeypatch.setattr(smoke, "_smoke_portable_archive" if libc else "_smoke_windows", probe)
    monkeypatch.setattr(smoke.sys, "argv", args)
    report = tmp_path / "mobile.json"
    if complete:
        assert smoke.main() == 0
        assert json.loads(report.read_text())["results"][0]["webuiMobile"] == proof
    else:
        with pytest.raises(smoke.rust_mobile_package.MobileProofFailure, match="evidence"):
            smoke.main()
        assert not report.exists()


def test_mobile_browser_preflight_precedes_all_package_launches(monkeypatch, tmp_path):
    binary = tmp_path / "daemon"
    binary.write_bytes(b"synthetic")
    (tmp_path / "index.html").write_text("SPA")
    monkeypatch.setattr(smoke, "_probe_linux_interface_pinning", lambda: pytest.fail("preflight too late"))

    def missing():
        raise smoke.rust_mobile_package.MobileProofFailure("browser-preflight", "webkit")

    monkeypatch.setattr(smoke.rust_mobile_package, "require_mobile_browsers", missing)
    with pytest.raises(smoke.rust_mobile_package.MobileProofFailure, match="browser-preflight"):
        smoke._smoke_binary(binary, tmp_path, tmp_path, rust_repo=tmp_path, render_webui=True,
                            verify_profile_ownership=True, verify_mobile_webui=True, profile_route="portable",
                            expected_identity={"channel": "stable"})


@pytest.mark.parametrize("missing", ["--render-webui", "--expected-channel", "--report-path"])
def test_public_capture_requires_explicit_strict_owner_inputs_before_launch(monkeypatch, tmp_path, missing):
    arguments = ["smoke-rust-release-package.py", "--release-dir", str(tmp_path), "--release-version", "0.1.0-beta.2",
                 "--rust-repo", str(tmp_path), "--target-os", "windows", "--platform", "x64",
                 "--expected-source-sha", "a" * 40, "--capture-public-webui"]
    for option, values in (("--render-webui", []), ("--expected-channel", ["candidate"]),
                           ("--report-path", [str(tmp_path / "report.json")])):
        if option != missing:
            arguments.extend([option, *values])
    monkeypatch.setattr(smoke.sys, "argv", arguments)
    monkeypatch.setattr(smoke, "require_clean_git_source", lambda *args, **kwargs: pytest.fail("owner validation too late"))
    with pytest.raises(SystemExit) as error:
        smoke.main()
    assert error.value.code == 2


def test_public_capture_refuses_a_report_outside_owned_output(monkeypatch, tmp_path):
    from emule_test_harness import paths

    output = tmp_path / "output"
    output.mkdir()
    monkeypatch.setattr(paths, "get_workspace_output_root", lambda: output)
    monkeypatch.setattr(smoke, "require_clean_git_source", lambda *args, **kwargs: SimpleNamespace(revision="c" * 40))
    monkeypatch.setattr(smoke.sys, "argv", ["smoke-rust-release-package.py", "--release-dir", str(tmp_path),
        "--release-version", "0.1.0-beta.2", "--rust-repo", str(tmp_path), "--target-os", "windows", "--platform", "x64",
        "--expected-source-sha", "a" * 40, "--expected-channel", "candidate", "--render-webui", "--capture-public-webui",
        "--report-path", str(tmp_path / "outside.json")])
    with pytest.raises(SystemExit) as error:
        smoke.main()
    assert error.value.code == 2
    assert not (tmp_path / "outside.json").exists()
