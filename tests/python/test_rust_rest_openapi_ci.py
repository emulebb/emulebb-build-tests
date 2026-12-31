from __future__ import annotations

import importlib.util
import io
import json
import os
import sys
import sqlite3
import urllib.error
from contextlib import closing
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from emule_test_harness.workspace_layout import resolve_selected_workspace_repo


REPO_ROOT = Path(__file__).resolve().parents[2]


def load_module():
    script_path = REPO_ROOT / "scripts" / "rust-rest-openapi-ci.py"
    spec = importlib.util.spec_from_file_location("rust_rest_openapi_ci_for_tests", script_path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def test_staged_executable_uses_host_suffix(tmp_path: Path) -> None:
    module = load_module()

    expected = "emulebb-rust.exe" if os.name == "nt" else "emulebb-rust"
    assert module.staged_executable(tmp_path) == tmp_path / "tools" / "emulebb-rust" / "bin" / expected


def test_api_key_meets_daemon_production_validation() -> None:
    module = load_module()

    assert len(module.API_KEY.encode("utf-8")) >= 32
    assert module.API_KEY.isascii()
    assert module.API_KEY.isprintable()
    assert not any(character.isspace() for character in module.API_KEY)


@pytest.fixture
def request_body_fixture(monkeypatch):
    module = load_module()
    settings = {"meta": {"settingsRevision": "17"}, "data": {"saved": {}, "effective": {}}}
    expected = [
        (200, None, ""),
        (400, "INVALID_ARGUMENT", "malformed JSON"),
        (200, None, ""),
        (413, "PAYLOAD_TOO_LARGE", "request body exceeds the 1048576-byte limit"),
        (401, "UNAUTHORIZED", "unauthorized"),
        (400, "INVALID_ARGUMENT", "DELETE request bodies are not supported"),
        (200, None, ""),
        (409, "SETTINGS_CONFLICT", "stale revision"),
        (413, "PAYLOAD_TOO_LARGE", "request body exceeds the 262144-byte limit"),
        (413, "PAYLOAD_TOO_LARGE", "Settings document exceeds its serialized byte limit."),
        (200, None, ""),
        (413, "PAYLOAD_TOO_LARGE", "request body exceeds the 8192-byte limit"),
        (200, None, ""),
        (413, "PAYLOAD_TOO_LARGE", "request body exceeds the 8192-byte limit"),
        (200, None, ""),
    ]
    calls = []
    validated = []

    def http_request(base_url, path, **kwargs):
        index = len(calls)
        calls.append((base_url, path, kwargs))
        status, code, message = expected[index]
        payload = json.loads(json.dumps(settings)) if path.endswith("/settings") and status == 200 else {}
        if path.endswith("-file") and status == 200:
            payload = {"data": {"ok": True, "recordsRead": 0, "recordsAccepted": 0, "bootstrapOnly": False}}
        if code:
            payload["error"] = {"code": code, "message": message}
        return {"status": status, "raw_json": payload}

    monkeypatch.setattr(module.rust_rest_conformance, "load_rest_smoke_module",
                        lambda contract: SimpleNamespace(http_request=http_request))
    monkeypatch.setattr(module, "load_openapi_document", lambda contract: {})
    monkeypatch.setattr(module, "openapi_operation_response", lambda document, method, path, status: status)
    monkeypatch.setattr(module, "response_json_schema", lambda response, operation: operation)
    monkeypatch.setattr(module, "validate_openapi_schema", lambda document, schema, payload: validated.append(schema))
    return module, calls, validated, expected, settings


def test_request_body_limit_phase_exercises_boundaries_without_retaining_inputs(request_body_fixture):
    module, calls, validated, expected, _ = request_body_fixture
    result = module.prove_request_body_limits("http://127.0.0.1:1", Path("contract.yaml"))

    assert result["status"] == "passed" and result["settingsUnchanged"] is True
    assert len(result["cases"]) == len(validated) == len(expected)
    assert [len(calls[index][2]["raw_body"]) for index in (2, 7)] == [1_048_576, 262_144]
    header_rejections = [(3, 1_048_577), (4, 1_048_577), (8, 262_145), (11, 8193), (13, 8193)]
    assert all(call[2]["content_type"] == "application/octet-stream" for call in calls[11:])
    assert calls[12][2]["raw_body"] == b"\x0e" + bytes(4)
    assert calls[14][2]["raw_body"] == bytes(4)
    for index, size in header_rejections:
        assert calls[index][2]["raw_body"] is None
        assert calls[index][2]["extra_headers"] == {"Content-Length": str(size), "Expect": "100-continue"}
    assert [calls[index][2]["api_key"] for index in (3, 4)] == [module.API_KEY, None]
    assert calls[5][1] == "/api/v1/friends/" + "ab" * 16
    assert calls[5][2]["method"] == "DELETE" and calls[5][2]["raw_body"] == b"{}"
    assert "DELETE /friends/{userHash} 400" in validated
    assert json.loads(calls[7][2]["raw_body"])["expectedRevision"] != "17"
    saved_request = calls[9][2]["raw_body"]
    assert 131_072 < len(saved_request) < 262_144
    assert json.loads(saved_request)["expectedRevision"] == "17"
    assert module.API_KEY not in json.dumps(result)


def test_request_body_limit_phase_distinguishes_settings_validation_layers(request_body_fixture):
    module, _, _, expected, _ = request_body_fixture
    expected[9] = expected[8]
    with pytest.raises(RuntimeError, match="settingsOverSavedLimit: response came from a different validation layer"):
        module.prove_request_body_limits("http://127.0.0.1:1", Path("contract.yaml"))


@pytest.mark.parametrize(("stage", "error_type", "error_kind"), [
    ("probe-disabled-file-status-after-reopen", TimeoutError, "timeout"),
    ("verify-category-recreation-and-cursor", RuntimeError, "contract"),
])
def test_category_failure_exposes_stage_without_private_exception_text(stage, error_type, error_kind) -> None:
    module = load_module()
    failure = module.CategoryPersistenceError(stage, error_type("synthetic-private"), graceful=True)
    assert failure.evidence == {
        "status": "failed", "stage": stage,
        "errorKind": error_kind, "gracefulTeardown": True,
    }
    assert "synthetic-private" not in str(failure)


def test_category_request_failure_exposes_only_stage_and_status() -> None:
    module = load_module()
    error = urllib.error.HTTPError("https://example.invalid/private", 503, "private", {}, None)
    failure = module.CategoryPersistenceError("read-stopped-download-parts", error, graceful=True)
    assert failure.evidence == {
        "status": "failed", "stage": "read-stopped-download-parts",
        "errorKind": "io", "gracefulTeardown": True, "httpStatus": 503,
    }
    assert "private" not in str(failure)


def test_category_filename_failure_keeps_share_witness() -> None:
    module = load_module()
    witness = {"libraryPresent": True, "sharingEnabled": True, "independentLocationPresent": True}
    failure = module.CategoryPersistenceError(
        "probe-reenabled-filename-after-reopen", TimeoutError(), graceful=True,
        filename_witness=witness,
    )
    assert failure.evidence["reenabledFilenameFailure"] == witness


def retained_scale_subject(tmp_path, monkeypatch):
    from types import SimpleNamespace
    module = load_module()
    shutdowns = []
    process = SimpleNamespace(poll=lambda: None, returncode=0)
    package = SimpleNamespace(
        API_KEY="scale-test-key",
        _start_daemon=lambda exe, profile, log: (process, log.open("w", encoding="utf-8")),
        _graceful_shutdown=lambda base, child: shutdowns.append(child),
    )
    monkeypatch.setattr(module, "load_script_module", lambda *args: package)
    monkeypatch.setattr(module.rust_client, "write_rust_profile", lambda *args, **kwargs: None)
    monkeypatch.setattr(module.rust_metadata, "edit_app_settings", lambda *args, **kwargs: None)
    monkeypatch.setattr(module.rust_metadata, "seed_retained_download_scale", lambda *args: {
        "jobs": 1000, "completed": 990, "stopped": 9, "queued": 1,
    })
    monkeypatch.setattr(module.rust_metadata, "seed_legacy_peer_ratings", lambda db: "1")
    monkeypatch.setattr(module, "load_openapi_document", lambda path: {})
    monkeypatch.setattr(module, "openapi_operation_response", lambda *args: {})
    monkeypatch.setattr(module, "response_json_schema", lambda *args: {})
    monkeypatch.setattr(module, "validate_openapi_schema", lambda *args: None)
    monkeypatch.setattr(module, "verify_listener_receipt", lambda *args: {})
    monkeypatch.setattr(module, "wait_until", lambda name, timeout, predicate: predicate())
    def response(base, path, **kwargs):
        from urllib.parse import urlsplit, parse_qs
        assert kwargs["api_key"] == package.API_KEY
        if path == "/api/v1/status":
            return {"data": {"stats": {"downloadResources": {"active": 0, "preparing": 0, "waiting": 1}, "downloadCount": 1000}}}
        query = parse_qs(urlsplit(path).query)
        if urlsplit(path).path == "/api/v1/downloads/1/comments":
            assert query["limit"] == ["3"]
            if "cursor" in query:
                assert query["cursor"] == ["after-high"]
                items, cursor = [("six", 0), ("last", 0)], None
            else:
                items, cursor = [("zero", 0), ("low", 1), ("high", 5)], "after-high"
            return {"data": [{"comment": note, "rating": vote} for note, vote in items],
                    "meta": {"nextCursor": cursor, "hasMore": bool(cursor)}}
        view = query["view"][0]
        identities = [value for value in range(1000, 0, -1)
                      if view == "all" or (value % 1000 >= 10) == (view == "completed")]
        start = int(query.get("cursor", ["0"])[0])
        page = identities[start:start + 2]  # Shorter than the requested maximum is valid.
        more = start + 2 < len(identities)
        return {"data": [{"id": str(value), "hash": f"{value:032x}"} for value in page],
                "meta": {"hasMore": more, "nextCursor": str(start + 2) if more else None}}
    monkeypatch.setattr(module, "http_json", response)
    root = tmp_path / "scale"
    return module, root, shutdowns


def test_retained_scale_proof_accepts_short_pages_and_reopens_the_profile(tmp_path, monkeypatch):
    module, root, shutdowns = retained_scale_subject(tmp_path, monkeypatch)
    report = module.run_retained_download_scale_phase(executable=tmp_path / "daemon", rust_repo=tmp_path,
                                                      root=root, openapi_contract=tmp_path / "openapi")
    assert report["status"] == "passed"
    assert report["dashboardCounts"] == {"waiting": 1, "downloadCount": 1000}
    assert report["peerComments"] == {"comments": 5, "votes": 2}
    assert {view: (value["rows"], value["pages"]) for view, value in report["views"].items()} == {
        "all": (1000, 500), "completed": (990, 495), "unfinished": (10, 5),
    }
    assert report["restartCountsPreserved"] is True
    assert report["teardown"] == "graceful"
    assert len(shutdowns) == 2


@pytest.mark.parametrize("wrong", [5, 255])
def test_retained_peer_diagnostics_reject_invented_votes(tmp_path, monkeypatch, wrong):
    module, _, _ = retained_scale_subject(tmp_path, monkeypatch)

    def fetch(path):
        response = module.http_json("unused", "/api/v1" + path, api_key="scale-test-key")
        if "cursor" in path:
            response["data"][-1]["rating"] = wrong
        return response

    with pytest.raises(RuntimeError, match="Peer comments or votes"):
        module.retained_peer_ratings({}, fetch, "1")


@pytest.mark.parametrize("rows,meta,error", [
    ([], {"hasMore": False, "nextCursor": None}, "invalid page length"),
    ([{"id": "3"}, {"id": "3"}], {"hasMore": False, "nextCursor": None}, "immutable identities"),
    ([{"id": "3"}], {"hasMore": False, "nextCursor": None}, "omitted jobs"),
    ([{"id": "3"}, {"id": "2"}, {"id": "1"}], {"hasMore": False, "nextCursor": "extra"}, "continuation did not advance"),
    ([{"id": 3}], {"hasMore": False, "nextCursor": None}, "identity is invalid"),
])
def test_retained_scale_proof_rejects_incomplete_or_invalid_pages(tmp_path, monkeypatch, rows, meta, error):
    module, root, shutdowns = retained_scale_subject(tmp_path, monkeypatch)
    valid_response = module.http_json
    def response(base, path, **kwargs):
        if path == "/api/v1/status":
            return valid_response(base, path, **kwargs)
        return {"data": [dict(row, hash=f"{int(row['id']):032x}") for row in rows], "meta": meta}
    monkeypatch.setattr(module, "http_json", response)
    with pytest.raises(RuntimeError, match="scale proof failed"):
        module.run_retained_download_scale_phase(executable=tmp_path / "daemon", rust_repo=tmp_path,
                                                 root=root, openapi_contract=tmp_path / "openapi")
    report = json.loads((root / "report.json").read_text(encoding="utf-8"))
    assert report["status"] == "failed"
    assert error in report["error"]
    assert report["teardown"] == "graceful"
    assert report["physicalLibraryQualified"] is False
    assert report["memoryLimitQualified"] is False
    assert len(shutdowns) == 1


def test_listener_receipt_matches_actual_endpoint_and_instance(tmp_path, monkeypatch):
    from unittest.mock import MagicMock
    module = load_module()
    token = "a" * 32
    (tmp_path / module.LISTENER_RECEIPT_FILE).write_text(json.dumps({
        "boundAddress": "127.0.0.1:32123", "probeHost": "127.0.0.1",
        "probePort": 32123, "instanceId": token,
    }), encoding="utf-8")
    response = MagicMock()
    response.__enter__.return_value = response
    response.status, response.headers = 204, {"X-Emulebb-Instance": token}
    def probe(request, *, timeout):
        assert request.full_url == "http://127.0.0.1:32123/healthz"
        assert timeout == 2.0
        return response
    monkeypatch.setattr(module.urllib.request, "urlopen", probe)
    assert module.verify_listener_receipt(tmp_path, "http://127.0.0.1:32123")["instanceMatched"]
    response.headers = {"X-Emulebb-Instance": "b" * 32}
    with pytest.raises(RuntimeError, match="stale"):
        module.verify_listener_receipt(tmp_path, "http://127.0.0.1:32123")


def test_listener_receipt_wrong_endpoint_fails_before_connecting(tmp_path, monkeypatch):
    module = load_module()
    (tmp_path / module.LISTENER_RECEIPT_FILE).write_text(json.dumps({
        "probeHost": "192.0.2.1", "probePort": 32123, "instanceId": "a" * 32,
    }), encoding="utf-8")
    def forbidden(*args, **kwargs):
        raise AssertionError("Unverified receipt caused a connection")
    monkeypatch.setattr(module.urllib.request, "urlopen", forbidden)
    with pytest.raises(RuntimeError, match="actual fixture endpoint"):
        module.verify_listener_receipt(tmp_path, "http://127.0.0.1:32123")


def test_source_revision_prefers_replay_checkout(tmp_path: Path, monkeypatch) -> None:
    module = load_module()
    monkeypatch.setenv("GITHUB_SHA", "a" * 40)
    monkeypatch.setattr(module.subprocess, "run", lambda *a, **kw:
                        module.subprocess.CompletedProcess(a, 0, stdout="b" * 40 + "\n"))

    assert module.source_revision(tmp_path) == "b" * 40


def test_category_reopen_replay_retains_only_the_selected_phase(tmp_path, monkeypatch):
    module = load_module()
    workspace, output = tmp_path / "workspace", tmp_path / "output"
    source = workspace / "repos/emulebb-rust"
    source.mkdir(parents=True)
    executable = module.staged_executable(output)
    executable.parent.mkdir(parents=True)
    executable.write_bytes(b"test executable")
    monkeypatch.setattr(module, "get_required_emule_workspace_root", lambda: workspace)
    monkeypatch.setattr(module, "get_workspace_output_root", lambda: output)
    observed = {}

    def replay(**kwargs):
        observed.update(kwargs)
        return {"status": "passed", "teardown": "graceful"}

    def forbidden(*args, **kwargs):
        raise AssertionError("The full conformance profile was created during replay")

    monkeypatch.setattr(module, "run_category_persistence_phase", replay)
    monkeypatch.setattr(module.rust_client, "write_rust_profile", forbidden)
    assert module.main(["--rust-repo", str(source), "--category-reopen-only"]) == 0
    assert observed["executable"] == executable
    report = json.loads(next(output.glob("reports/rust-rest-openapi-ci/*/report.json")).read_text())
    assert report["scope"] == "category-reopen" and "conformance" not in report
    assert report["categoryPersistencePhase"] == {"status": "passed", "teardown": "graceful"}


def test_main_rejects_nonpositive_ready_timeout() -> None:
    module = load_module()

    try:
        module.main(["--ready-timeout-seconds", "0"])
    except ValueError as exc:
        assert "must be positive" in str(exc)
    else:
        raise AssertionError("expected nonpositive timeout rejection")


def test_main_passes_explicit_sources(tmp_path, monkeypatch):
    module = load_module()
    rust, contract = tmp_path / "emulebb-rust", tmp_path / "REST-API-OPENAPI.yaml"
    observed = {}
    def campaign(**kwargs):
        observed.update(kwargs)
        return {"status": "passed", "teardown": "not-started"}, tmp_path / "report.json"
    monkeypatch.setattr(module, "run_campaign", campaign)
    assert module.main(["--rust-repo", str(rust), "--openapi-contract", str(contract)]) == 0
    assert observed["rust_repo"] == rust
    assert observed["openapi_contract"] == contract


def test_explicit_source_outside_workspace_fails_before_launch(tmp_path, monkeypatch):
    import pytest
    module = load_module()
    monkeypatch.setattr(module, "get_required_emule_workspace_root", lambda: tmp_path / "workspace")
    monkeypatch.setattr(module, "get_workspace_output_root", lambda: tmp_path / "output")
    with pytest.raises(RuntimeError, match="workspace source boundaries"):
        module.run_campaign(rust_repo=tmp_path / "outside")


def test_registered_stage_failure_precedes_profile_creation_and_launch(tmp_path, monkeypatch):
    import pytest
    module = load_module()
    workspace, output = tmp_path / "workspace", tmp_path / "output"
    source = workspace / "workspaces/agents/sample/emulebb-rust"
    source.mkdir(parents=True)
    monkeypatch.setattr(module, "get_required_emule_workspace_root", lambda: workspace)
    monkeypatch.setattr(module, "get_workspace_output_root", lambda: output)

    def reject(*args):
        raise RuntimeError("runtime bundle bytes differ")

    def forbidden(*args, **kwargs):
        raise AssertionError("profile or daemon creation preceded source admission")

    monkeypatch.setattr(module.rust_client, "verified_runtime_stage", reject)
    monkeypatch.setattr(module.rust_client, "write_rust_profile", forbidden)
    monkeypatch.setattr(module.rust_client, "spawn_rust_daemon", forbidden)
    with pytest.raises(RuntimeError, match="bundle bytes differ"):
        module.run_campaign(rust_repo=source, registered_stage=True)
    assert not output.exists()


def test_fresh_category_fixture_allocates_stable_nonzero_ids_across_reopen(tmp_path):
    module = load_module()
    rust = resolve_selected_workspace_repo(REPO_ROOT, "emulebb-rust")
    database = tmp_path / "metadata.db"
    module.rust_metadata.create_metadata_db(rust, database)
    with closing(sqlite3.connect(database)) as connection:
        with connection:
            first = connection.execute(
                "INSERT INTO categories(name,comment) VALUES ('First','')"
            ).lastrowid
            survivor = connection.execute(
                "INSERT INTO categories(name,comment) VALUES ('Second','')"
            ).lastrowid
            connection.execute("DELETE FROM categories WHERE id=?", (first,))
    with closing(sqlite3.connect(database)) as connection:
        with connection:
            after_reopen = connection.execute(
                "INSERT INTO categories(name,comment) VALUES ('Third','')"
            ).lastrowid
        assert 0 < first < survivor < after_reopen
        assert connection.execute("SELECT id FROM categories ORDER BY id").fetchall() == [
            (survivor,), (after_reopen,)
        ]


def test_download_admission_keeps_allocated_job_id_separate_from_content_hash():
    module = load_module()
    hash_value = "00112233445566778899aabbccddeeff"
    assert module.require_download_id({"id": "27", "hash": hash_value}, hash_value=hash_value) == "27"
    for row in ({"id": 27, "hash": hash_value}, {"id": "0", "hash": hash_value},
                {"id": "027", "hash": hash_value}, {"id": "9223372036854775808", "hash": hash_value},
                {"id": "27", "hash": "f" * 32}):
        with pytest.raises(RuntimeError, match="invalid job identity"):
            module.require_download_id(row, hash_value=hash_value)


@pytest.fixture
def category_admission(monkeypatch):
    module = load_module()
    clock = SimpleNamespace(now=0.0)
    clock.monotonic = lambda: clock.now
    clock.sleep = Mock(side_effect=lambda seconds: setattr(clock, "now", clock.now + seconds))
    monkeypatch.setattr(module, "time", clock)
    connection = Mock()
    monkeypatch.setattr(module.http.client, "HTTPConnection", Mock(return_value=connection))
    row = {"id": "27", "hash": "a" * 32, "name": "Alpha.bin", "category": "Alpha",
           "sizeBytes": 4096, "intent": "stopped"}
    busy = {"error": {"code": "PERSISTENCE_BUSY", "message": "private", "details": {}}}
    evidence = {}

    def response(status, document, location=None):
        body = document if isinstance(document, bytes) else json.dumps(document).encode()
        headers = f"HTTP/1.1 {status} Test\r\nContent-Type: application/json\r\n"
        if location is not None:
            headers += f"Location: {location}\r\n"
        stream = io.BytesIO((headers + "\r\n").encode() + body)
        reply = module.http.client.HTTPResponse(SimpleNamespace(makefile=lambda *args: stream))
        reply.begin()
        return reply

    contract = Path("selected-openapi.yaml")
    validate = Mock()
    monkeypatch.setattr(module, "validate_openapi_operation_response_payload", validate)

    def admit(*replies, deadline=120.0, blank_size_link=False):
        connection.getresponse.side_effect = replies
        return module.admit_category_download(port=1, api_key="private", deadline=deadline, hash_value="a" * 32,
                                              name="Alpha.bin", category=None if blank_size_link else "alpha",
                                              evidence=evidence, openapi_contract=contract,
                                              blank_size_link=blank_size_link)

    return SimpleNamespace(module=module, clock=clock, connection=connection, row=row, busy=busy,
                           evidence=evidence, response=response, admit=admit, validate=validate, contract=contract)


def test_category_admission_repeats_only_identical_refused_request(category_admission):
    case = category_admission
    assert case.admit(case.response(503, case.busy),
                      case.response(201, {"data": case.row}, "/api/v1/downloads/27")) == "27"
    first, second = case.connection.request.call_args_list
    assert first == second
    assert first.args[:2] == ("POST", "/api/v1/downloads")
    assert json.loads(first.args[2]) == {"category": "alpha", "intent": "stopped",
                                        "source": {"type": "content", "name": "Alpha.bin",
                                                   "hash": "a" * 32, "sizeBytes": 4096}}
    case.clock.sleep.assert_called_once_with(0.05)
    assert case.evidence == {"busyRefusals": 1, "httpStatus": 201, "reason": "created"}


def test_blank_size_admission_sends_an_empty_link_field_and_requires_null(category_admission):
    case = category_admission
    row = case.row | {"category": None, "sizeBytes": None, "state": "stopped"}
    location = "/api/v1/downloads/27"
    assert case.admit(case.response(201, {"data": row}, location), blank_size_link=True) == "27"
    sent = json.loads(case.connection.request.call_args.args[2])
    assert sent == {"intent": "stopped",
                    "source": {"type": "ed2k-link", "link": f"ed2k://|file|Alpha.bin||{row['hash']}|/"}}
    case.validate.assert_called_once_with("POST", "/downloads", 201, {"data": row}, case.contract)
    for wrong in (row | {"sizeBytes": 4096}, {key: value for key, value in row.items() if key != "sizeBytes"}):
        with pytest.raises(RuntimeError, match="fields-mismatch"):
            case.admit(case.response(201, {"data": wrong}, location), blank_size_link=True)


def test_category_rename_compares_once_then_reads_after_reopen(category_admission):
    case = category_admission
    before = case.row | {"name": "Beta.bin", "nameEditable": True, "category": "Second-2", "state": "stopped"}
    after = before | {"name": "NUL.txt", "sanitizedName": "NUL_.txt"}
    responses = [
        {"status": 200, "raw_json": {"data": before}},
        {"status": 204, "raw_json": None, "body_text": ""},
        {"status": 409, "raw_json": {"error": {"code": "DOWNLOAD_CONFLICT"}}},
        {"status": 200, "raw_json": {"data": after}},
        {"status": 200, "raw_json": {"data": after}},
    ]
    request = Mock(side_effect=responses)
    options = {"openapi_contract": case.contract, "job_id": "27", "hash_value": before["hash"]}
    for reopened in (False, True):
        case.module.check_category_rename(request, reopened=reopened, **options)
    calls = request.call_args_list
    assert [(call.kwargs["method"], call.kwargs["json_body"]) for call in calls] == [
        ("GET", None), ("PATCH", {"name": "NUL.txt", "expectedName": "Beta.bin"}),
        ("PATCH", {"name": "Stale.bin", "expectedName": "Beta.bin"}), ("GET", None), ("GET", None),
    ]
    assert all(call.args == ("/api/v1/downloads/27",) and not call.kwargs["retry_transient"] for call in calls)
    assert [call.args for call in case.validate.call_args_list] == [
        (call.kwargs["method"], "/downloads/{id}", response["status"], response["raw_json"], case.contract)
        for call, response in zip(calls, responses, strict=True)
    ]
    for change in ({"sanitizedName": "NUL.txt"}, {"name": "Stale.bin"}, {"category": None}, {"hash": "b" * 32}):
        drift = Mock(return_value={"status": 200, "raw_json": {"data": after | change}})
        with pytest.raises(RuntimeError, match="Guarded rename"):
            case.module.check_category_rename(drift, reopened=True, **options)


@pytest.fixture
def blank_link_reopen(category_admission):
    case = category_admission
    unknown = case.row | {"category": None, "sizeBytes": None, "state": "stopped"}
    resolved = unknown | {"sizeBytes": 4096}
    responses = [
        {"status": 200, "raw_json": {"data": unknown}},
        {"status": 204, "raw_json": None, "body_text": ""},
        {"status": 200, "raw_json": {"data": resolved}},
        {"status": 409, "raw_json": {"error": {"code": "DOWNLOAD_CONFLICT"}}},
        {"status": 200, "raw_json": {"data": resolved.copy()}},
    ]
    request = Mock()

    def run():
        request.side_effect = responses
        return case.module.resolve_reopened_blank_link(
            request, openapi_contract=case.contract, job_id="27", hash_value=unknown["hash"], name="Alpha.bin",
        )

    return SimpleNamespace(run=run, responses=responses, request=request, case=case)


def test_reopened_blank_link_validates_each_response_without_retry(blank_link_reopen):
    proof = blank_link_reopen
    assert proof.run() == {"jobId": "27", "unknownAfterReopen": True,
                           "resolvedBytes": 4096, "conflictRejected": True}
    requests = proof.request.call_args_list
    assert [(call.kwargs["method"], call.kwargs["json_body"]) for call in requests] == [
        ("GET", None), ("PATCH", {"sizeBytes": 4096}), ("GET", None),
        ("PATCH", {"sizeBytes": 4097}), ("GET", None),
    ]
    assert all(call.args == ("/api/v1/downloads/27",) and not call.kwargs["retry_transient"] for call in requests)
    assert [call.args for call in proof.case.validate.call_args_list] == [
        (request.kwargs["method"], "/downloads/{id}", response["status"], response["raw_json"], proof.case.contract)
        for request, response in zip(requests, proof.responses, strict=True)
    ]


@pytest.mark.parametrize(("step", "change"), [
    (0, {"sizeBytes": 4096}), (2, {"id": "28"}), (2, {"sizeBytes": None}),
    (4, {"sizeBytes": 4097}), (4, {"intent": "started"}), (4, {"hash": "b" * 32}),
])
def test_reopened_blank_link_rejects_drift(blank_link_reopen, step, change):
    proof = blank_link_reopen
    proof.responses[step]["raw_json"]["data"].update(change)
    with pytest.raises(RuntimeError, match="changed identity"):
        proof.run()
    assert proof.request.call_count == step + 1


@pytest.mark.parametrize(("step", "change"), [
    (1, {"body_text": "unexpected"}), (1, {"status": 503}), (3, {"status": 204}),
    (3, {"raw_json": {"error": {"code": "UNRELATED"}}}),
])
def test_reopened_blank_link_rejects_ambiguous_write(blank_link_reopen, step, change):
    proof = blank_link_reopen
    proof.responses[step].update(change)
    with pytest.raises(RuntimeError, match="HTTP|unrelated conflict"):
        proof.run()
    assert proof.request.call_count == step + 1


@pytest.mark.parametrize(("deadline", "count"), [(120.0, 20), (0.08, 2)])
def test_category_busy_retries_respect_both_deadlines(category_admission, deadline, count):
    case = category_admission
    with pytest.raises(RuntimeError, match="busy-exhausted"):
        case.admit(*(case.response(503, case.busy) for _ in range(count)), deadline=deadline)
    assert case.clock.now < min(1.0, deadline)
    assert case.evidence == {"busyRefusals": count, "httpStatus": 503, "reason": "busy-exhausted"}


@pytest.mark.parametrize(("status", "document"), [
    (200, {"data": {}}), (409, {}), (503, {"error": {"code": "PERSISTENCE_BUSY"}}),
    (503, {"error": {"code": "PERSISTENCE_BUSY", "message": "private", "details": {"committed": True}}}),
    (503, {"error": {"code": "PERSISTENCE_COMMITTED", "message": "private", "details": {"committed": True}}}),
    (503, {"error": {"code": "PERSISTENCE_UNAVAILABLE", "message": "private", "details": {}}}),
    (503, {"error": {"code": "PERSISTENCE_CLOSING", "message": "private", "details": {}}}),
    (503, {"error": {"code": "private", "message": "private", "details": {}}}),
])
def test_category_admission_never_retries_ambiguous_status(category_admission, status, document):
    case = category_admission
    with pytest.raises(RuntimeError, match="unexpected-status") as failed:
        case.admit(case.response(status, document))
    case.clock.sleep.assert_not_called()
    failure = case.module.CategoryPersistenceError("create-download-with-category-directories", failed.value,
                                                  graceful=True, admissions=[case.evidence])
    expected = {"busyRefusals": 0, "httpStatus": status, "reason": "unexpected-status"}
    code = document.get("error", {}).get("code")
    if code in ("PERSISTENCE_COMMITTED", "PERSISTENCE_UNAVAILABLE", "PERSISTENCE_CLOSING"):
        expected["errorCode"] = code
    assert failure.evidence["downloadAdmissions"] == [expected]
    assert "private" not in json.dumps(failure.evidence)


@pytest.mark.parametrize(("change", "reason"), [
    ({"id": "027"}, "invalid-id"), ({"hash": "private"}, "hash-mismatch"),
    ({"category": "private"}, "fields-mismatch"), ({}, "location-mismatch"),
])
def test_category_admission_identifies_response_mismatch(category_admission, change, reason):
    case = category_admission
    location = "/api/v1/downloads/27" if change else "private"
    with pytest.raises(RuntimeError, match=reason) as failure:
        case.admit(case.response(201, {"data": case.row | change}, location))
    assert "private" not in str(failure.value)
    assert case.evidence == {"busyRefusals": 0, "httpStatus": 201, "reason": reason}
    case.connection.request.assert_called_once()


@pytest.mark.parametrize("body", [b"private", b'{"error":{"code":"PERSISTENCE_COMMITTED",'
                                  b'"code":"PERSISTENCE_BUSY","message":"private","details":{}}}'])
def test_category_admission_rejects_ambiguous_json(category_admission, body):
    case = category_admission
    with pytest.raises(RuntimeError, match="invalid-response"):
        case.admit(case.response(503, body))
    assert case.evidence == {"busyRefusals": 0, "httpStatus": 503, "reason": "invalid-response"}
    case.connection.request.assert_called_once()


@pytest.mark.parametrize(("error", "reason"), [(TimeoutError, "timeout"), (OSError, "transport")])
def test_category_admission_never_retries_transport_or_reuses_prior_status(category_admission, error, reason):
    case = category_admission
    with pytest.raises(error) as failure:
        case.admit(case.response(503, case.busy), error("private"))
    assert "private" not in str(failure.value)
    assert case.evidence == {"busyRefusals": 1, "reason": reason}
    assert case.connection.request.call_count == 2


def test_download_action_requires_exact_successful_207_item():
    module = load_module()
    success = {"status": 207, "raw_json": {"data": [
        {"id": "27", "status": "accepted", "httpStatus": 202}]}}
    assert module.require_download_action_result(success, "27") == "accepted"
    unchanged = {"status": 207, "raw_json": {"data": [
        {"id": "27", "status": "unchanged", "httpStatus": 200}]}}
    assert module.require_download_action_result(unchanged, "27") == "unchanged"
    for response in (
        {"status": 200, "raw_json": success["raw_json"]},
        {"status": 207, "raw_json": {"data": [{"id": "28", "status": "accepted", "httpStatus": 202}]}},
        {"status": 207, "raw_json": {"data": [
            {"id": "27", "status": "failed", "httpStatus": 404,
             "error": {"code": "NOT_FOUND", "message": "Missing", "details": {}}}]}},
        {"status": 207, "raw_json": {"data": [
            {"id": "27", "status": "accepted", "httpStatus": 202, "error": {}}]}},
        {"status": 207, "raw_json": {"data": [
            {"id": "27", "status": "unchanged", "httpStatus": 202}]}},
    ):
        with pytest.raises(RuntimeError, match="did not succeed"):
            module.require_download_action_result(response, "27")


def test_main_forwards_registered_stage_selection(tmp_path, monkeypatch):
    module = load_module()
    observed = {}

    def campaign(**kwargs):
        observed.update(kwargs)
        return {"status": "passed", "teardown": "not-started"}, tmp_path / "report.json"

    monkeypatch.setattr(module, "run_campaign", campaign)
    assert module.main(["--registered-stage", "--rust-repo", str(tmp_path)]) == 0
    assert observed["registered_stage"] is True


@pytest.mark.parametrize(("fault", "error"), [
    (None, None),
    ("out-of-order", "Unrelated operator"),
    ("unready", "Listener not ready"),
    ("restarted", "Persistence diagnostics"),
    ("faulted", "Persistence diagnostics"),
    ("stale-service", "Expected one slow"),
    ("stale-queue", "Expected one slow"),
    ("busy", "Expected one slow"),
    ("reset", "Expected one slow"),
    ("extra-admission", "Expected one slow"),
])
def test_persistence_class_latency_uses_fresh_ordered_evidence_and_releases_writer(tmp_path, fault, error):
    from threading import Lock

    module = load_module()
    database = tmp_path / "metadata.db"
    with closing(sqlite3.connect(database)) as db:
        db.execute("CREATE TABLE probe (kind TEXT)")

    observed = []
    counts_lock = Lock()
    started = []
    finished = []

    def write(kind):
        # The real endpoints increment their admission counters before SQLite dispatch.
        with closing(sqlite3.connect(database)) as db:
            with counts_lock:
                if kind == "operator":
                    assert "bulk" in observed
                started.append(kind)
            with db:
                db.execute("INSERT INTO probe VALUES (?)", (kind,))
            with counts_lock:
                finished.append(kind)
        return [{"hash": "private-hash"}]

    def require_ready():
        with closing(sqlite3.connect(database, timeout=0)) as witness:
            with pytest.raises(sqlite3.OperationalError, match="locked"):
                witness.execute("BEGIN IMMEDIATE")
        assert observed == ["bulk", "operator"]
        if fault == "unready":
            raise RuntimeError("Listener not ready")

    def read_diagnostics():
        with counts_lock:
            if started and started[-1] not in observed:
                observed.append(started[-1])
            after = len(finished) == 2
            owner = {"available": True, "faulted": after and fault == "faulted", "slowThresholdMs": 1,
                     "busy": 4 + int(after and fault == "busy")}
            for kind in ("bulk", "operator", "background"):
                extra = kind == "operator" and (after and fault == "extra-admission"
                                                or started == ["bulk"] and fault == "out-of-order")
                owner[kind] = {
                    "admitted": 20 + int(kind in started) + int(extra),
                    "slowAdmission": 2, "slowPublication": 1 - int(after and fault == "reset"),
                    "slowQueue": 3 + int(after and kind == "operator" and fault != "stale-queue"),
                    "slowService": 5 + int(after and kind == "bulk" and fault != "stale-service"),
                }
            return {"processId": 123456 + int(after and fault == "restarted"), "persistence": owner,
                    "private": "private-endpoint"}

    evidence = {}
    options = dict(database=database, read_diagnostics=read_diagnostics, require_ready=require_ready,
                   bulk=lambda: write("bulk"), operator=lambda: write("operator"), evidence=evidence)
    if fault is None:
        assert module.prove_persistence_class_latency(**options) == [{"hash": "private-hash"}]
        assert evidence["readyUnderLock"] is True
        assert evidence["before"]["bulk"]["slowService"] == 5
        assert evidence["after"]["operator"]["slowQueue"] == 4
        assert evidence["classDelta"]["bulk"]["slowService"] == 1
        assert evidence["classDelta"]["operator"]["slowQueue"] == 1
        assert evidence["busyDelta"] == 0
        assert evidence["lockHeldMs"] >= evidence["slowThresholdMs"]
        assert set(evidence["requestMs"]) == {"bulk", "operator"}
    else:
        with pytest.raises(RuntimeError, match=error):
            module.prove_persistence_class_latency(**options)
    assert started == (["bulk"] if fault == "out-of-order" else ["bulk", "operator"])
    assert sorted(finished) == started
    assert "private" not in json.dumps(evidence)
    assert "processId" not in json.dumps(evidence)
    with closing(sqlite3.connect(database, timeout=0)) as connection:
        connection.execute("BEGIN IMMEDIATE")


@pytest.fixture
def friend_fixture(tmp_path):
    module = load_module()
    rust = resolve_selected_workspace_repo(REPO_ROOT, "emulebb-rust")
    tooling = resolve_selected_workspace_repo(REPO_ROOT, "emulebb-tooling")
    database = tmp_path / "metadata.db"
    module.rust_metadata.create_metadata_db(rust, database)
    document = module.load_openapi_document(tooling / "docs/products/emulebb-rust/api/REST-API-OPENAPI.yaml")
    return module, database, document


@pytest.mark.parametrize("paced", [True, False])
def test_writer_contention_requires_in_lock_progress_and_always_releases_database(friend_fixture, monkeypatch, paced):
    from threading import Lock

    module, database, _ = friend_fixture
    monkeypatch.setattr(module, "WRITER_CONTENTION_WRITE_SLOTS", 3)
    # The unit witness substitutes the wire transport and checks the timer
    # decision without introducing a wall-clock sleep.
    monkeypatch.setattr(module, "WRITER_CONTENTION_MIN_PACING_SECONDS", 0.0 if paced else 2.0)
    submitted = []
    submission_lock = Lock()
    sql_lock = Lock()
    observed = []

    def assert_writer_held(label):
        with closing(sqlite3.connect(database, timeout=0)) as witness:
            with pytest.raises(sqlite3.OperationalError, match="locked"):
                witness.execute("BEGIN IMMEDIATE")
        observed.append(label)

    def add_friend(user_hash):
        with submission_lock:
            submitted.append(user_hash)
            if len(submitted) == 4:
                return 503, {"error": {"code": "PERSISTENCE_BUSY"}}
        with sql_lock, closing(sqlite3.connect(database)) as connection, connection:
            connection.execute("INSERT INTO friends(user_hash,name,first_seen_at_s) VALUES (?, 'Probe', 1)",
                               (bytes.fromhex(user_hash),))
        return 200, {"data": {"userHash": user_hash}}

    def read_friends():
        return {row[0] for row in module.friend_database_rows(database)}

    def read_payload():
        assert_writer_held("wire")
        return b"synthetic"

    def start_upload():
        with closing(sqlite3.connect(database, timeout=0)) as witness:
            witness.execute("BEGIN IMMEDIATE")
        observed.append("upload admitted")

    evidence = {}
    options = dict(database=database, add_friend=add_friend, read_friends=read_friends,
                   read_app=lambda: assert_writer_held("rest"), start_upload=start_upload, read_payload=read_payload,
                   expected_payload=b"synthetic", evidence=evidence)
    if paced:
        assert module.prove_sqlite_writer_contention(**options) == set(submitted[:3])
        assert evidence["drain"] == {"admitted": 3, "refused": 1, "cacheMatchesSqlite": True}
        assert evidence["peer"]["verifiedPayloadBytes"] == len(b"synthetic")
    else:
        with pytest.raises(RuntimeError, match="throttle timer"):
            module.prove_sqlite_writer_contention(**options)
    assert observed == ["upload admitted", "rest", "wire"]
    assert read_friends() == set(submitted[:3])
    with closing(sqlite3.connect(database, timeout=0)) as connection:
        connection.execute("BEGIN IMMEDIATE")


@pytest.mark.parametrize("template", ["/uploads/{id}", "/upload-queue/{id}",
                                     "/downloads/{id}/sources/{sourceId}"])
def test_frontdoor_evidence_requires_sql_failure_consistency_and_retry(friend_fixture, template):
    """Exercise evidence qualification with independent SQLite connections, not live peer coverage."""
    module, database, document = friend_fixture
    user_hash = "0123456789abcdef0123456789abcdef"
    ready_calls = []

    def request(method, path, *, expected=200):
        if method == "GET":
            rows = module.friend_database_rows(database)
            return {"json": {"data": {"items": [{"userHash": row[0]} for row in rows if row[6] is None]}}}
        try:
            with closing(sqlite3.connect(database)) as connection:
                with connection:
                    if path.endswith("add-friend"):
                        connection.execute("INSERT INTO friends(user_hash,name,first_seen_at_s) VALUES (?, 'Peer', 1)",
                                           (bytes.fromhex(user_hash),))
                    else:
                        connection.execute("UPDATE friends SET deleted_at_s=2 WHERE user_hash=?", (bytes.fromhex(user_hash),))
        except sqlite3.IntegrityError:
            assert expected == 500
            return {"status": 500, "json": {"error": {"code": "PERSISTENCE_FAILED", "message": "Injected write failure", "details": {}}}}
        assert expected == 200
        data = {"userHash": user_hash} if path.endswith("add-friend") else {"ok": True}
        return {"status": 200, "json": {"data": data, "meta": {"apiVersion": "v1"}}}

    result = module.prove_friend_frontdoor(
        request=request, database=database, prefix="/api/v1/peer-fixture", route_template=template,
        ready=lambda: ready_calls.append(True), user_hash=user_hash, document=document,
    )
    assert len(ready_calls) == 4
    assert result["retryAddAndRemove"] == "passed"
    assert len(result["failures"]) == 2
    assert all(row["code"] == "PERSISTENCE_FAILED" and row["reopenedDatabaseUnchanged"]
               and row["cacheUnchanged"] for row in result["failures"])
    assert module.friend_database_rows(database)[0][6] == 2
    with closing(sqlite3.connect(database)) as connection:
        assert connection.execute("SELECT name FROM sqlite_master WHERE name LIKE 'harness_friend_failure_%'").fetchall() == []


def test_frontdoor_unexpected_response_still_removes_fixture_faults(friend_fixture):
    module, database, document = friend_fixture

    def request(method, path, **kwargs):
        if method == "GET":
            return {"json": {"data": {"items": []}}}
        raise RuntimeError("Peer vanished before mutation response")

    with pytest.raises(RuntimeError, match="Peer vanished"):
        module.prove_friend_frontdoor(
            request=request, database=database, prefix="/api/v1/uploads/peer", route_template="/uploads/{id}",
            ready=lambda: None, user_hash="0123456789abcdef0123456789abcdef", document=document,
        )
    with closing(sqlite3.connect(database)) as connection:
        assert connection.execute("SELECT name FROM sqlite_master WHERE name LIKE 'harness_friend_failure_%'").fetchall() == []
        connection.execute("INSERT INTO friends(user_hash,name,first_seen_at_s) VALUES (zeroblob(16),'Peer',1)")


@pytest.mark.parametrize("more", (True, False))
def test_delayed_page_has_matching_terms_and_an_independent_identity(more):
    module = load_module()
    wire = module.ed2k_wire
    raw = module._search_page("oldquery", "newquery", 42, more=more)
    frame = wire.decode_frame_bytes(raw)
    assert frame.opcode == wire.OP_SEARCHRESULT
    assert frame.payload[-1] == int(more)
    result, = wire.decode_search_results(frame.payload)
    assert result["name"] == "oldquery newquery 42.bin"
    assert result["hash"] == "2A" * 16
    assert result["result_source_id"] == result["result_source_port"] == 0
    snapshot = {"status": "completed", "statusReason": None, "items": [result], "resultCount": 1}
    module._check_search_snapshot(snapshot, status="completed", digests=("2a"*16,))
    with pytest.raises(RuntimeError, match="own result"):
        module._check_search_snapshot(snapshot, status="completed", digests=("2b"*16,))


def test_automatic_search_requests_and_observes_complete_copies_independently(monkeypatch):
    module = load_module()
    wire = module.ed2k_wire
    answer = wire.decode_frame_bytes(module._search_page("sample", "complete", 16, more=False, complete=True))
    item, = wire.decode_search_results(answer.payload)
    assert item["complete_sources"] == 1
    keyword = wire.encode_search_request("sample")
    payload = b"\x00\x00" + keyword + bytes.fromhex("03 01000000 03 0100 30")
    request = SimpleNamespace(opcode=wire.OP_SEARCHREQUEST, payload=payload)
    monkeypatch.setattr(module.native_server_login, "receive_frame", lambda *_: (None, request))
    module._expect_search_command(None, 1, "sample", minimum_complete=1)
    request.payload = keyword
    with pytest.raises(RuntimeError, match="Unexpected command"):
        module._expect_search_command(None, 1, "sample", minimum_complete=1)


@pytest.mark.parametrize("reason, count", [(None, 1), ("global-udp-no-destinations", 1), ("server-continuation-timeout", 1), ("server-page-limit", 6)])
def test_completed_search_requires_the_exact_reason_and_all_results(reason, count):
    module = load_module()
    digests = tuple(f"{marker:02x}" * 16 for marker in range(1, count + 1))
    snapshot = {"status": "completed", "statusReason": reason, "resultCount": count,
                "items": [{"hash": digest} for digest in reversed(digests)]}
    module._check_search_snapshot(snapshot, status="completed", digests=digests, reason=reason)
    for wrong in {None, "server-timeout", "server-continuation-timeout", "server-page-limit"} - {reason}:
        with pytest.raises(RuntimeError, match="statusReason"):
            module._check_search_snapshot(dict(snapshot, statusReason=wrong), status="completed",
                                          digests=digests, reason=reason)
    with pytest.raises(RuntimeError, match="own result"):
        module._check_search_snapshot(dict(snapshot, items=snapshot["items"][1:]), status="completed",
                                      digests=digests, reason=reason)
    del snapshot["statusReason"]
    with pytest.raises(RuntimeError, match="statusReason"):
        module._check_search_snapshot(snapshot, status="completed", digests=digests, reason=reason)


def test_search_candidate_counts_distinguish_unavailable_zero_and_filtered():
    module = load_module()
    progress = {"observedCandidates": 1, "locallyFilteredCandidates": 1}
    module._check_candidate_counts({"progress": progress}, observed=1, filtered=1)
    for wrong in (None, {}, dict(progress, observedCandidates=True),
                  dict(progress, locallyFilteredCandidates=0),
                  {"observedCandidates": 0, "locallyFilteredCandidates": 0}):
        with pytest.raises(RuntimeError, match="candidate counts"):
            module._check_candidate_counts({"progress": wrong}, observed=1, filtered=1)
    with pytest.raises(RuntimeError, match="candidate counts"):
        module._check_candidate_counts({"progress": None}, observed=0, filtered=0)


def test_empty_final_search_page_is_a_valid_zero_result_reply():
    module = load_module()
    wire = module.ed2k_wire
    frame = wire.decode_frame_bytes(module._empty_final_search_page())
    assert frame.opcode == wire.OP_SEARCHRESULT
    assert frame.payload == bytes(5)
    assert wire.decode_search_results(frame.payload) == []


def test_search_completion_fault_is_persistent_scoped_and_removed_on_failure(tmp_path):
    module = load_module()
    database = tmp_path / "search.db"
    with closing(sqlite3.connect(database, isolation_level=None)) as connection:
        connection.executescript("""
            CREATE TABLE search_sessions (id INTEGER, status TEXT, result_count INTEGER);
            INSERT INTO search_sessions VALUES (1, 'running', 0), (2, 'running', 0);
        """)
        complete = "UPDATE search_sessions SET status='completed' WHERE id=1"
        with pytest.raises(RuntimeError, match="failed proof"):
            with module._deny_search_completion(database, "1"):
                connection.execute("UPDATE search_sessions SET result_count=1 WHERE id=1")
                connection.execute("UPDATE search_sessions SET status='completed' WHERE id=2")
                for _ in range(3):
                    with pytest.raises(sqlite3.IntegrityError, match="injected search completion failure"):
                        connection.execute(complete)
                assert connection.execute("SELECT * FROM search_sessions ORDER BY id").fetchall() == [
                    (1, "running", 1), (2, "completed", 0)]
                raise RuntimeError("failed proof")
        connection.execute(complete)
        assert not connection.execute("SELECT name FROM sqlite_master WHERE type='trigger'").fetchall()


def test_search_storage_failure_requires_matching_detail_and_latest_list_entry():
    module = load_module()
    header = {"id": "1", "status": "error", "statusReason": "search-finalization-storage-failed",
              "resultCount": 1, "completedAt": None, "progress": None}
    module._check_failed_search_headers("1", header, {"data": [header]})
    for entries in ([], [header, header]):
        with pytest.raises(RuntimeError, match="Missing or duplicate"):
            module._check_failed_search_headers("1", header, {"data": entries})
    for field, value in dict(id="2", status="running", statusReason=None, resultCount=0,
                             completedAt=1, progress={}).items():
        wrong = {**header, field: value}
        for detail, listed in ((wrong, header), (header, wrong)):
            with pytest.raises(RuntimeError, match="storage failure"):
                module._check_failed_search_headers("1", detail, {"data": [listed]})


def test_reopened_searches_reject_missing_extra_and_cross_session_observations():
    module = load_module()
    expected = {5: ("stopped", None, ("11"*16,)), 6: ("completed", None, ("33"*16,)), 7: ("stopped", None, ()),
                8: ("completed", "server-continuation-timeout", ("44"*16,)), 10: ("running", None, ("55"*16,)),
                9: ("completed", "server-page-limit", tuple(f"{i:02x}" * 16 for i in range(1, 7)))}
    with closing(sqlite3.connect(":memory:")) as connection:
        connection.executescript("""
            CREATE TABLE search_sessions (id, status, status_reason, result_count);
            CREATE TABLE search_results (session_id, claim_id, ed2k_hash);
            CREATE TABLE search_result_observations (session_id, claim_id, observation_count);
            INSERT INTO search_sessions VALUES (5, 'stopped', NULL, 1), (6, 'completed', NULL, 1),
                (7, 'stopped', NULL, 0), (8, 'completed', 'server-continuation-timeout', 1),
                (9, 'completed', 'server-page-limit', 6), (10, 'running', NULL, 1);
            INSERT INTO search_results VALUES (5, 1, X'11111111111111111111111111111111'),
                                              (6, 2, X'33333333333333333333333333333333'),
                                              (8, 3, X'44444444444444444444444444444444'),
                                              (10, 10, X'55555555555555555555555555555555');
            INSERT INTO search_result_observations VALUES (5, 1, 1), (6, 2, 1), (8, 3, 1), (10, 10, 1);
        """)
        with connection:
            for i in range(6, 0, -1):
                connection.execute("INSERT INTO search_results VALUES (9, ?, ?)", (i+3, bytes([i]) * 16))
                connection.execute("INSERT INTO search_result_observations VALUES (9, ?, 1)", (i+3,))
        module.check_reopened_searches(connection, expected)
        for change in (
            "UPDATE search_sessions SET result_count=1 WHERE id=7",
            "UPDATE search_sessions SET status='completed' WHERE id=10",
            "DELETE FROM search_result_observations WHERE session_id=10",
            "UPDATE search_sessions SET status_reason='server-page-limit' WHERE id=6",
            "UPDATE search_sessions SET status_reason=NULL WHERE id=8",
            "UPDATE search_sessions SET status_reason='server-continuation-timeout' WHERE id=9",
            "UPDATE search_result_observations SET observation_count=2 WHERE session_id=8",
            "DELETE FROM search_results WHERE session_id=9 AND claim_id=9",
            "UPDATE search_result_observations SET observation_count=2 WHERE session_id=5",
            "UPDATE search_result_observations SET session_id=5 WHERE session_id=6",
            "DELETE FROM search_result_observations WHERE session_id=5",
            "INSERT INTO search_result_observations VALUES (6, 2, 1)",
            "UPDATE search_results SET ed2k_hash=zeroblob(16) WHERE session_id=6",
        ):
            connection.execute(change)
            with pytest.raises(RuntimeError, match="ownership on disk"):
                module.check_reopened_searches(connection, expected)
            connection.rollback()


def test_friend_fault_refuses_missing_database(tmp_path):
    module = load_module()
    database = tmp_path / "missing.db"
    with pytest.raises(sqlite3.OperationalError):
        module.friend_write_fault(database, enabled=True)
    assert not database.exists()


@pytest.fixture
def peer_phase(friend_fixture, tmp_path, monkeypatch):
    module, database, document = friend_fixture
    fixture_root = tmp_path / "peer-phase"
    stopped = []
    ports = iter(range(24001, 24020))

    def write_profile(profile, *, runtime_server_endpoint, p2p_ip, **kwargs):
        port = 24011 if profile.name == "leecher-two" else 24001
        assert runtime_server_endpoint == f"{p2p_ip}:{port}"
        profile.mkdir(parents=True)
        with closing(sqlite3.connect(database)) as source:
            with closing(sqlite3.connect(profile / module.rust_metadata.RUST_PROFILE_METADATA_FILE)) as target:
                source.backup(target)
        module.rust_metadata.edit_app_settings(
            resolve_selected_workspace_repo(REPO_ROOT, "emulebb-rust"),
            profile / module.rust_metadata.RUST_PROFILE_METADATA_FILE, {"network.p2p.udpPort": 4665})

    def fail_start(*args):
        profile = args[1]
        _, values = module.rust_metadata.read_app_settings(profile / module.rust_metadata.RUST_PROFILE_METADATA_FILE)
        assert values["network"]["p2p"]["udpPort"] == 4665
        assert values["transfers"]["uploadLimitBytesPerSecond"] == 8192
        assert values["transfers"]["upload"]["baseSlots"] == 1
        raise RuntimeError("Daemon launch failed")

    package = SimpleNamespace(_available_unique_port=lambda *args, **kwargs: next(ports),
                              _reserve_runtime_server_endpoint=lambda _, address: f"{address}:{next(ports)}",
                              _write_profile=write_profile, _start_daemon=fail_start,
                              _shutdown_or_stop=lambda base, process: stopped.append(process))
    monkeypatch.setattr(module, "load_script_module", lambda *args: package)
    monkeypatch.setattr(module.rust_rest_conformance, "load_rest_smoke_module", lambda *args: None)
    monkeypatch.setattr(module, "load_openapi_document", lambda *args: document)

    def run():
        return module.run_friend_peer_phase(
            executable=tmp_path / "daemon", rust_repo=resolve_selected_workspace_repo(REPO_ROOT, "emulebb-rust"),
            root=fixture_root, openapi_contract=tmp_path / "contract.yaml")

    return SimpleNamespace(module=module, package=package, stopped=stopped, run=run,
                           report=lambda: json.loads((fixture_root / "report.json").read_text()))


def test_peer_launch_failure_preserves_report_and_closes_owned_fixture(peer_phase):
    with pytest.raises(peer_phase.module.FriendPeerError, match="Local friend-peer proof failed") as failure:
        peer_phase.run()
    assert failure.value.evidence == {"status": "failed", "teardown": [],
                                      "primary": {"stage": "setup", "check": "launch", "role": "seeder"}}
    report = peer_phase.report()
    assert report["status"] == "failed" and "Daemon launch failed" in report["error"]
    assert report["finalDatabases"][0]["reopenedAfterShutdown"]
    assert peer_phase.stopped == [None]


@pytest.mark.parametrize("phase", ["server-udp", "friend"])
def test_campaign_retains_only_safe_local_failure(peer_phase, tmp_path, monkeypatch, phase):
    module = peer_phase.module
    rust = tmp_path / "repos" / "emulebb-rust"
    rust.mkdir(parents=True)
    monkeypatch.setattr(module, "get_required_emule_workspace_root", lambda: tmp_path)
    monkeypatch.setattr(module, "get_workspace_output_root", lambda: tmp_path / "output")
    monkeypatch.setattr(module, "staged_executable", lambda _: Path(__file__))
    monkeypatch.setattr(module, "source_revision", lambda _: "fixture")
    monkeypatch.setattr(module, "choose_loopback_port", lambda: 24000)
    monkeypatch.setattr(module.rust_client, "write_rust_profile", Mock())
    monkeypatch.setattr(module.rust_metadata, "edit_app_settings", Mock())
    monkeypatch.setattr(module.rust_client, "spawn_rust_daemon", Mock(return_value=Mock(poll=lambda: None)))
    monkeypatch.setattr(module.subprocess, "run", Mock(return_value=SimpleNamespace(
        returncode=1, stderr="profile is already in use")))
    monkeypatch.setattr(module, "http_json", Mock(return_value={"ready": True}))
    for name in ("run_settings_cli_phase", "verify_listener_receipt", "prove_request_body_limits"):
        monkeypatch.setattr(module, name, Mock(return_value={}))
    monkeypatch.setattr(module.rust_rest_conformance, "run_response_conformance", Mock(return_value={}))
    if phase == "friend":
        monkeypatch.setattr(module, "run_server_udp_restart", Mock(return_value={"status": "passed"}))
    peer_phase.package._write_profile = Mock(side_effect=RuntimeError("synthetic-private"))
    _, path = module.run_campaign()
    retained = json.loads(path.read_text())
    assert retained["status"] == "failed" and retained["teardown"] == "graceful"
    if phase == "server-udp":
        assert retained["error"] == "RuntimeError: Local server UDP restart proof failed"
        assert retained["serverUdpRestart"] == {"status": "failed", "stage": "setup"}
    else:
        assert retained["error"] == "Local friend-peer proof failed"
        assert retained["friendPeerPhase"] == {"status": "failed", "teardown": [],
                                              "primary": {"stage": "setup", "check": "profile", "role": "seeder"}}
    assert "synthetic-private" not in path.read_text()


@pytest.mark.parametrize("outcome", ["passed", "partial", "teardown", "http-and-teardown", "fault-and-cleanup"])
def test_peer_phase_retains_only_fixed_failure_fields(peer_phase, tmp_path, monkeypatch, outcome):
    module, package = peer_phase.module, peer_phase.package
    package.API_KEY = "synthetic-private"
    listener = Mock()
    monkeypatch.setattr(module.socket, "create_server", Mock(return_value=closing(listener)))
    handoff = Mock(return_value=({1: ("stopped", None, ())}, True))
    reopened = Mock()
    monkeypatch.setattr(module, "prove_search_replacement", handoff)
    monkeypatch.setattr(module, "check_reopened_searches", reopened)
    package._start_daemon = lambda *_: (Mock(poll=Mock(side_effect=[None, 0, 0])), io.StringIO())
    package._write_transfer_payload = lambda path: {"path": path, "name": path.name}
    shared = {"hash": "synthetic-private", "ed2kLink": "synthetic-private"}
    monkeypatch.setattr(module.rust_local_ed2k, "publish_shared_tree",
                        Mock(return_value={"sharedFiles": {"matched": shared}}))
    monkeypatch.setattr(module.rust_local_ed2k, "ed2k_link_with_source", Mock(return_value="synthetic-private"))
    monkeypatch.setattr(module, "validate_openapi_schema", Mock())
    monkeypatch.setattr(module, "wait_until", lambda label, timeout, callback: callback())
    if outcome == "fault-and-cleanup":
        write_fault = module.friend_write_fault
        removals = iter([True])

        def fail_first_removal(database, *, enabled):
            if not enabled and next(removals, False):
                raise sqlite3.OperationalError("synthetic-private")
            write_fault(database, enabled=enabled)

        monkeypatch.setattr(module, "friend_write_fault", fail_first_removal)
    else:
        monkeypatch.setattr(module, "prove_friend_frontdoor", Mock(return_value={"failures": [{}, {}]}))
    if outcome.endswith("teardown"):
        def shutdown(base, process):
            peer_phase.stopped.append(process)
            if len(peer_phase.stopped) == 1:
                raise RuntimeError(f"synthetic-private {tmp_path}")
        package._shutdown_or_stop = shutdown

    def storage(database, job_id):
        if outcome == "partial" and database.parent.name == "leecher-two":
            raise RuntimeError("synthetic-private")
        temp = database.parent / "category-temp"
        marker = str(module.uuid.UUID(int=1))
        path = temp / f"{job_id}-{marker}"
        path.mkdir(exist_ok=True)
        return str(temp), str(path), marker, b"identity"

    monkeypatch.setattr(module, "download_storage_snapshot", storage)
    first, second, third = (str(2**53 + i) for i in range(1, 4))
    searches = iter([first, second, None, third])
    session = {"id": first, "criteria": {"minSizeBytes": "0", "maxSizeBytes": str(2**64 - 1)},
               "resultCount": 0, "status": "stopped", "completedAt": None,
               "progress": {"observedCandidates": 0, "locallyFilteredCandidates": 0}}
    child = {"id": second, "query": "Edited synthetic criteria", "parentSearchId": None, "resultCount": 0}
    deleted = False

    def http_request(base, path, *, method, **kwargs):
        nonlocal deleted
        route = path.removeprefix("/api/v1/")
        status, data = 200, {}
        if route == "searches":
            key = next(searches)
            status = 201 if key else 404
            data = {first: session, second: dict(child, parentSearchId=first), third: {"id": third}}.get(key)
        elif route.endswith("/stop"):
            return {"status": 204, "raw_json": None}
        elif route == f"searches/{first}":
            status, data = (404 if deleted else 200), session
            deleted = method == "DELETE"
        elif route == f"searches/{second}":
            data = child
        elif route.endswith("/results"):
            data = []
        elif route == "settings":
            if outcome == "http-and-teardown":
                return {"status": 503, "raw_json": {"private": f"{package.API_KEY} {tmp_path}"}}
            data = {"effective": {"transfers": {"upload": {"baseSlots": 1, "elasticPercent": 0},
                                                "uploadLimitBytesPerSecond": 8192}}}
        elif route == "downloads":
            status, data = 201, {"hash": shared["hash"], "id": "1"}
        elif route in ("uploads", "upload-queue"):
            data = [{"id": "1", "userHash": route, "requestedFileHash": shared["hash"],
                     "uploadState": "uploading" if route == "uploads" else "queued"}]
        elif route == "uploads/1":
            data = {"userHash": "uploads"}
        elif route == "uploads/1/operations/add-friend":
            return {"status": 409, "raw_json": {"private": package.API_KEY}}
        elif route.endswith("/sources"):
            data = [{"id": "1", "userHash": "synthetic-private"}]
        elif route == "downloads/1":
            data = {"category": None}
        return {"status": status, "raw_json": {"data": data}}

    monkeypatch.setattr(module.rust_rest_conformance, "load_rest_smoke_module",
                        lambda *_: SimpleNamespace(http_request=http_request))
    if outcome == "passed":
        report = peer_phase.run()
        assert report["status"] == "passed" and report["provenRoutes"] == 6
        assert report["sourcePreparationStorage"]["persistedAcrossReopen"]
        assert report["lateSearchPhase"]["persistedAcrossReopen"]
        assert report["lateSearchPhase"]["completed"] == report["lateSearchPhase"]["stopped"] == 4
        assert report["completeSourceSearch"]["persistedAcrossReopen"]
        assert report["completeSourceSearch"]["statusReason"] == "global-udp-no-destinations"
        assert report["locallyFilteredSearch"] == {
            "observedCandidates": 1, "locallyFilteredCandidates": 1, "resultCount": 0,
        }
        assert report["partialSearchPhase"]["persistedAcrossReopen"]
        assert report["searchFinalizationFailure"] == {
            "status": "error", "statusReason": "search-finalization-storage-failed", "listAndDetail": True,
            "results": 1, "observations": 1, "duplicateRequests": 0, "nextSearch": "completed",
            "storedStatus": "running", "verifiedAcrossReopen": True,
        }
        assert report["partialSearchPhase"]["server-continuation-timeout"] == {"results": 1, "moreRequests": 1}
        assert report["partialSearchPhase"]["server-page-limit"] == {"results": 6, "moreRequests": 5}
        assert handoff.call_args.kwargs["listener"] is listener
        assert reopened.call_args.args[1] == handoff.return_value[0]
        listener.close.assert_called_once_with()
    else:
        with pytest.raises(module.FriendPeerError) as failure:
            peer_phase.run()
        primary = {"partial": {"stage": "storage", "check": "allocation", "role": "leecher-two"},
                   "http-and-teardown": {"stage": "transfer", "check": "upload-policy",
                                         "role": "seeder", "httpStatus": 503, "expectedHttpStatus": 200},
                   "fault-and-cleanup": {"stage": "uploads", "check": "add-friend-fault",
                                         "role": "seeder", "httpStatus": 409, "expectedHttpStatus": 500}}.get(outcome)
        teardown = [{"check": "shutdown", "role": "leecher-two"}] if outcome.endswith("teardown") else []
        if outcome == "fault-and-cleanup":
            teardown = [{"check": "remove-fault", "role": "seeder"}]
            assert "expected 500" in peer_phase.report()["error"]
        assert failure.value.evidence == {"status": "failed", "primary": primary, "teardown": teardown}
        assert str(failure.value) == "Local friend-peer proof failed"
    assert len(peer_phase.stopped) == len(peer_phase.report()["finalDatabases"]) == 3


@pytest.mark.parametrize("initialization", ["pending", "initialized"])
def test_kad_import_evidence_requires_real_sql_rollback_and_retry(friend_fixture, initialization):
    """Qualify campaign evidence with real SQL; this is not live daemon coverage."""
    module, database, document = friend_fixture
    rust = resolve_selected_workspace_repo(REPO_ROOT, "emulebb-rust")
    node_id = "0123456789abcdef0123456789abcdef"
    display_id = "67452301efcdab8967452301efcdab89"
    assert display_id != node_id
    with closing(sqlite3.connect(database)) as connection:
        with connection:
            connection.execute("UPDATE discovery_initialization SET status=? WHERE domain='kad'", (initialization,))

    def request(method, path, *, expected=200, body=None):
        if method == "GET":
            rows = module.kad_database_snapshot(rust, database)["contacts"]
            return {"json": {"data": {"items": [{"nodeId": display_id} for row in rows]}}}
        try:
            with closing(sqlite3.connect(database)) as connection:
                with connection:
                    connection.execute(
                        "INSERT INTO kad_routing_contacts VALUES (?,?,24001,24002,9,0,NULL,NULL,"
                        "0,0,0,0,1,'active',0,1,NULL,NULL,1,1)",
                        (bytes.fromhex(node_id), 2130706433))
                    connection.execute("UPDATE discovery_initialization SET status='initialized' WHERE domain='kad'")
                    connection.execute("UPDATE kad_routing_revision SET revision=revision+1 WHERE id=1")
        except sqlite3.IntegrityError:
            assert expected == 500
            return {"json": {"error": {"code": "PERSISTENCE_FAILED", "message": "Routing transaction failed", "details": {}}}}
        assert expected == 200
        return {"json": {"data": {"ok": True, "imported": True}, "meta": {"apiVersion": "v1"}}}

    evidence = module.prove_kad_import(
        request=request, rust_repo=rust, database=database, url="http://127.0.0.1:24003/nodes.dat",
        expected_node_id_wire_hex=node_id, document=document)
    assert evidence["before"]["initialization"] == initialization
    assert evidence["failure"]["routingSnapshotUnchanged"]
    assert evidence["failure"]["liveContactsUnchanged"]
    assert evidence["retry"] == "passed"
    assert len(evidence["after"]["contacts"]) == 1
    assert evidence["nodeIdWireHex"] == node_id
    assert evidence["nodeIdDisplay"] == display_id
    # The restart gate uses the same translation on its independently reopened DB.
    reopened = module.kad_database_snapshot(rust, database)
    assert module.kad_contact_display_ids(reopened) == [display_id]
    with closing(sqlite3.connect(database)) as connection:
        assert connection.execute("SELECT name FROM sqlite_master WHERE name='harness_kad_revision_failure'").fetchall() == []


def test_kad_import_unexpected_response_removes_sql_fault(friend_fixture):
    module, database, document = friend_fixture
    rust = resolve_selected_workspace_repo(REPO_ROOT, "emulebb-rust")

    def request(method, path, **kwargs):
        if method == "GET":
            return {"json": {"data": {"items": []}}}
        raise RuntimeError("Import response transport failed")

    with pytest.raises(RuntimeError, match="transport failed"):
        module.prove_kad_import(request=request, rust_repo=rust, database=database,
                                url="http://127.0.0.1:24003/nodes.dat", expected_node_id_wire_hex="01" * 16,
                                document=document)
    with closing(sqlite3.connect(database)) as connection:
        assert connection.execute("SELECT name FROM sqlite_master WHERE name='harness_kad_revision_failure'").fetchall() == []
        connection.execute("UPDATE kad_routing_revision SET revision=revision+1 WHERE id=1")


def test_kad_fault_refuses_missing_database(tmp_path):
    module = load_module()
    database = tmp_path / "missing.db"
    with pytest.raises(sqlite3.OperationalError):
        module.kad_import_fault(database, enabled=True)
    assert not database.exists()


def test_kad_launch_failure_retains_report_and_closes_local_peer(friend_fixture, tmp_path, monkeypatch):
    import json
    from types import SimpleNamespace
    from emule_test_harness import local_kad_peer

    module, database, document = friend_fixture
    closed = []
    ports = iter(range(24001, 24020))
    fixture = SimpleNamespace(udp_port=24030, tcp_port=24031, start=lambda: None,
                              close=lambda: closed.append(True))
    monkeypatch.setattr(local_kad_peer, "LocalKadPeer", lambda *args: fixture)

    def write_profile(profile, **kwargs):
        profile.mkdir(parents=True)
        with closing(sqlite3.connect(database)) as source:
            with closing(sqlite3.connect(profile / module.rust_metadata.RUST_PROFILE_METADATA_FILE)) as target:
                source.backup(target)

    def fail_start(*args):
        raise RuntimeError("Kad daemon launch failed")

    package = SimpleNamespace(_available_unique_port=lambda *args, **kwargs: next(ports), _start_daemon=fail_start)
    monkeypatch.setattr(module, "load_script_module", lambda *args: package)
    monkeypatch.setattr(module.rust_client, "write_rust_profile", write_profile)
    monkeypatch.setattr(module.rust_rest_conformance, "load_rest_smoke_module", lambda *args: None)
    monkeypatch.setattr(module, "load_openapi_document", lambda *args: document)
    root = tmp_path / "kad-phase"
    with pytest.raises(module.KadPersistenceError, match="Kad persistence proof failed") as failure:
        module.run_kad_persistence_phase(executable=tmp_path / "daemon", rust_repo=tmp_path / "rust",
                                         root=root, openapi_contract=tmp_path / "contract.yaml")
    assert failure.value.evidence == {
        "status": "failed", "stage": "initial-readiness", "errorKind": "contract",
        "gracefulTeardown": True,
    }
    report = json.loads((root / "report.json").read_text())
    assert report["status"] == "failed" and "Kad daemon launch failed" in report["error"]
    assert closed == [True]
