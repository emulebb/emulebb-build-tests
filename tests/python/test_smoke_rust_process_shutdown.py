"""Check that standalone shutdown evidence requires the selected real request."""

import json
import os
import subprocess

import pytest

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
])
def test_selected_request_must_precede_teardown_and_completion(tmp_path, route, request_event):
    write_logs(tmp_path, request_event, smoke.TEARDOWN_START, smoke.TEARDOWN_DONE)
    smoke.verify_shutdown_log(tmp_path, route)

    write_logs(tmp_path, request_event, smoke.TEARDOWN_DONE, smoke.TEARDOWN_START)
    with pytest.raises(RuntimeError, match="teardown start and completion"):
        smoke.verify_shutdown_log(tmp_path, route)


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
