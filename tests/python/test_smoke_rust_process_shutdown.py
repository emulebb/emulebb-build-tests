"""Check that standalone shutdown evidence requires the selected real request."""

import hashlib
import json
import os
import subprocess

import pytest

from emule_test_harness import rust_client, workspace_layout
from emule_test_harness.script_modules import load_script_module


smoke = load_script_module("smoke_rust_process_shutdown", "smoke-rust-process-shutdown.py")


def write_logs(profile, request, *messages):
    logs = profile / "logs"
    logs.mkdir(exist_ok=True)
    events = [request, *({"message": message} for message in messages)]
    (logs / "emulebb-rust.2026-01-01.jsonl").write_text(
        "".join(json.dumps({"fields": event}) + "\n" for event in events), encoding="utf-8",
    )


@pytest.mark.parametrize("route,request_event", [
    ("REST", {"message": smoke.REST_SHUTDOWN}),
    ("SIGTERM", {"message": smoke.PROCESS_SIGNAL, "signal": "SIGTERM"}),
    ("SIGINT", {"message": smoke.PROCESS_SIGNAL, "signal": "Ctrl-C"}),
    ("Ctrl-Break", {"message": smoke.PROCESS_SIGNAL, "signal": "Ctrl-Break"}),
])
def test_selected_request_must_precede_teardown_and_completion(tmp_path, route, request_event):
    write_logs(tmp_path, request_event, smoke.TEARDOWN_START, smoke.TEARDOWN_DONE)
    smoke.verify_shutdown_log(tmp_path, route)

    write_logs(tmp_path, request_event, smoke.TEARDOWN_DONE, smoke.TEARDOWN_START)
    with pytest.raises(RuntimeError, match="teardown start and completion"):
        smoke.verify_shutdown_log(tmp_path, route)


@pytest.mark.parametrize("fault", [None, "missing", "failed", "repeated"])
def test_console_shutdown_requires_one_completed_set_of_checkpoints(tmp_path, fault):
    logs = tmp_path / "logs"
    logs.mkdir()
    rows = [{"message": smoke.PROCESS_SIGNAL, "signal": "Ctrl-C"}, {"message": smoke.TEARDOWN_START}]
    rows.extend({"message": "shutdown phase", "phase": phase, "outcome": "complete"}
                for phase in ("upload_wait", "kad_snapshot", "http_drain", "persistence_drain"))
    if fault == "missing":
        rows.pop()
    if fault == "failed":
        rows[-1]["outcome"] = "failed"
    if fault == "repeated":
        rows.append(rows[-1])
    rows.append({"message": smoke.TEARDOWN_DONE})
    (logs / "emulebb-rust-console.jsonl").write_text(
        "".join(json.dumps({"fields": row}) + "\n" for row in rows), encoding="utf-8",
    )
    if fault:
        with pytest.raises(RuntimeError, match="checkpoint"):
            smoke.verify_shutdown_log(tmp_path, "Ctrl-C", checkpoints=True)
    else:
        smoke.verify_shutdown_log(tmp_path, "Ctrl-C", checkpoints=True)


def test_timeout_or_different_signal_cannot_qualify(tmp_path):
    write_logs(tmp_path, {"message": smoke.PROCESS_SIGNAL, "signal": "SIGTERM"},
               smoke.TEARDOWN_START, smoke.TEARDOWN_DONE)
    with pytest.raises(RuntimeError, match="selected SIGINT"):
        smoke.verify_shutdown_log(tmp_path, "SIGINT")

    write_logs(tmp_path, {"message": smoke.REST_SHUTDOWN}, smoke.TEARDOWN_START,
               "graceful network teardown timed out; forcing shutdown", smoke.TEARDOWN_DONE)
    with pytest.raises(RuntimeError, match="teardown failure"):
        smoke.verify_shutdown_log(tmp_path, "REST")


def test_running_settings_must_confirm_that_public_peer_services_are_disabled(monkeypatch):
    network = {"autoConnect": False, "ed2kEnabled": False, "kadEnabled": False, "nat": {"enabled": False}}
    monkeypatch.setattr(smoke, "request_json", lambda *args: {"effective": {"network": network}})
    smoke.verify_network_profile("http://127.0.0.1", "synthetic")
    network["ed2kEnabled"] = True
    with pytest.raises(RuntimeError, match="must keep automatic peer connections"):
        smoke.verify_network_profile("http://127.0.0.1", "synthetic")


def test_explicit_contract_must_match_workspace_and_digest(tmp_path):
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    contract = workspace / "openapi.yaml"
    contract.write_bytes(b"openapi: 3.1.0\n")
    digest = hashlib.sha256(contract.read_bytes()).hexdigest()
    assert smoke.verify_contract(contract, digest, workspace) == contract
    with pytest.raises(ValueError, match="match its SHA-256 pin"):
        smoke.verify_contract(contract, "0" * 64, workspace)
    outside = tmp_path / "openapi.yaml"
    outside.write_bytes(contract.read_bytes())
    with pytest.raises(ValueError, match="match its SHA-256 pin"):
        smoke.verify_contract(outside, digest, workspace)


def test_verified_contract_does_not_resolve_companion_workspace(tmp_path, monkeypatch):
    contract = tmp_path / "openapi.yaml"
    contract.write_text("components:\n  schemas:\n    SettingsPartial:\n      type: object\n", encoding="utf-8")

    def reject_layout_resolution():
        pytest.fail("An explicit pinned schema should bypass companion workspace selection")

    monkeypatch.setattr(workspace_layout, "resolve_rust_openapi_contract", reject_layout_resolution)
    monkeypatch.setattr(rust_client.rust_metadata, "create_metadata_db", lambda source, database: database.touch())
    monkeypatch.setattr(rust_client.rust_metadata, "edit_app_settings", lambda *args, **kwargs: None)
    profile = tmp_path / "profile"
    rust_client.write_rust_profile(profile, rust_repo=tmp_path, rest_addr="127.0.0.1", rest_port=0,
                                   api_key="synthetic", openapi_contract=contract)
    assert 'bind_addr = "127.0.0.1:0"' in (profile / rust_client.RUST_PROFILE_SETTINGS_FILE).read_text(encoding="utf-8")


def test_launch_disjoins_the_session_and_all_three_terminal_streams(tmp_path, monkeypatch):
    expected_process = object()

    def popen(argv, **options):
        assert argv[-2:] == ["--profile", str(tmp_path)]
        assert options["close_fds"]
        assert all(options[name] == subprocess.DEVNULL for name in ("stdin", "stdout", "stderr"))
        if os.name == "nt":
            assert options["creationflags"] == subprocess.DETACHED_PROCESS | subprocess.CREATE_NEW_PROCESS_GROUP
        else:
            assert options["start_new_session"]
        return expected_process

    monkeypatch.setattr(smoke.subprocess, "Popen", popen)
    process, device = smoke.launch(tmp_path / "emulebb-rust", tmp_path)
    assert process is expected_process
    assert device == ("NUL" if os.name == "nt" else "/dev/null")
