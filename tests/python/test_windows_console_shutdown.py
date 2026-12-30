"""Exercise ownership and drain checks without sending console events."""

import io
import json
import os
import subprocess
import sys
import threading
from contextlib import nullcontext
from types import SimpleNamespace

import pytest

from emule_test_harness import windows_console_shutdown as controls


@pytest.mark.skipif(os.name != "nt", reason="Windows console membership")
def test_worker_is_the_only_console_client_and_retains_the_interpreter_environment():
    # Check the real process boundary without generating a control event.
    probe = (
        "import ctypes, json, os, sys\n"
        "members = (ctypes.c_uint32 * 3)()\n"
        "n = ctypes.WinDLL('kernel32').GetConsoleProcessList(members, len(members))\n"
        "print(json.dumps([os.getpid(), n, list(members[:n]), sys.prefix]))\n"
    )
    with controls._console_python("-c", probe) as worker:
        try:
            payload, error = worker.communicate(timeout=20)
        except subprocess.TimeoutExpired:
            worker.kill()
            worker.communicate()
            raise
        assert worker.returncode == 0, error
        pid, count, members, prefix = json.loads(payload)
        assert (pid, count, members) == (worker.pid, 1, [worker.pid])
        assert os.path.samefile(prefix, sys.prefix)


@pytest.mark.parametrize("route", controls.EVENTS)
def test_controls_only_reach_the_exact_private_console(route):
    current = os.getpid()
    child = SimpleNamespace(pid=current + 1, poll=lambda: None)
    console = controls.Console.__new__(controls.Console)
    console.seen = threading.Event()
    members, calls = [current], []

    def processes(pids, count):
        for index, pid in enumerate(members[:count]):
            pids[index] = pid
        return len(members)

    def generate(code, group):
        calls.append((code, group))
        assert not console._observe(2)  # no console-close handling
        assert console._observe(1 - code) and not console.seen.is_set()
        return console._observe(code)

    console.kernel = SimpleNamespace(GetConsoleProcessList=processes, GenerateConsoleCtrlEvent=generate)
    console.require_members()
    for extra in ([], [current + 2], [child.pid, current + 2], [child.pid, current + 2, current + 3]):
        members[:] = [current, *extra]
        with pytest.raises(RuntimeError, match="unexpected membership"):
            console.send(child, route)
    assert calls == []
    members[:] = [child.pid, current]
    with pytest.raises(RuntimeError, match="unexpected membership"):
        console.require_members()
    console.send(child, route)
    child.poll = lambda: 0
    with pytest.raises(RuntimeError, match="exited"):
        console.send(child, route)
    assert calls == [(controls.EVENTS[route], 0)]


@pytest.mark.parametrize("fault", [None, "short", "wrong-size", "wrong-status", "corrupt"])
def test_drain_spans_a_complete_bounded_fixture(monkeypatch, tmp_path, fault):
    monkeypatch.setattr(controls, "RESPONSE_BLOCKS", 2)
    monkeypatch.setattr(controls, "RESPONSE_BLOCK", b"xyz")
    settings = tmp_path / controls.RUST_PROFILE_SETTINGS_FILE
    settings.write_text("[rest]\n", encoding="utf-8")
    controls._prepare_response(tmp_path)
    assert 'web_root_dir = "webui"' in settings.read_text(encoding="utf-8")
    payload = (tmp_path / "webui/index.html").read_bytes()
    assert payload == b"xyzxyz"
    status = 404 if fault == "wrong-status" else 200
    size = 9 if fault == "wrong-size" else len(payload)
    if fault == "short":
        payload = payload[:-1]
    if fault == "corrupt":
        payload = b"abcxyz"
    raw = f"HTTP/1.1 {status} Test\r\nContent-Length: {size}\r\n\r\n".encode("ascii") + payload
    stream = SimpleNamespace(setsockopt=lambda *a: None, settimeout=lambda t: None, connect=lambda addr: None,
                             sendall=lambda request: None, makefile=lambda mode: io.BytesIO(raw))
    monkeypatch.setattr(controls.socket, "socket", lambda *a: nullcontext(stream))
    if fault:
        with pytest.raises(controls.ConsoleFailure, match="WebUI response"):
            with controls._held_response(20017):
                assert fault in {"short", "corrupt"}
    else:
        with controls._held_response(20017) as response:
            assert response.length == 6


@pytest.mark.parametrize("fault", [None, "no-continue", "unconfirmed", "finished", "finished-on-repeat"])
def test_second_signal_requires_a_held_request_during_real_drain(monkeypatch, tmp_path, fault):
    steps = []
    events = [{"message": "teardown"}]
    if fault == "finished":
        events.append({"message": "shutdown phase", "phase": "http_drain"})
    response = b"HTTP/1.1 417 Failed\r\n\r\n" if fault == "no-continue" else b"HTTP/1.1 100 Continue\r\n\r\n"
    if fault != "unconfirmed":
        response += b"HTTP/1.1 503 Service Unavailable\r\n\r\n"
    monkeypatch.setattr(controls, "_held_response", lambda port: nullcontext())
    stream = SimpleNamespace(sendall=steps.append, makefile=lambda mode: io.BytesIO(response))
    monkeypatch.setattr(controls.socket, "create_connection", lambda *args, **kwargs: nullcontext(stream))

    def send(process, route):
        steps.append(route)
        if fault == "finished-on-repeat" and steps.count(route) == 2:
            events.append({"message": "shutdown phase", "phase": "http_drain"})

    console = SimpleNamespace(send=send)
    smoke = SimpleNamespace(TEARDOWN_START="teardown", shutdown_events=lambda profile: events)
    args = (console, SimpleNamespace(poll=lambda: None), "Ctrl-C", "http://127.0.0.1:20017", "test", tmp_path, smoke)
    if fault:
        with pytest.raises(RuntimeError, match="in-flight|hold the HTTP drain|cancel an incomplete"):
            controls._repeat_during_drain(*args)
        assert len(steps) == {"no-continue": 1, "finished-on-repeat": 3}.get(fault, 2)
    else:
        controls._repeat_during_drain(*args)
        assert b"Expect: 100-continue\r\n" in steps[0] and b"X-API-Key: test\r\n" in steps[0]
        assert steps[1:] == ["Ctrl-C", "Ctrl-C"]


def test_failed_cleanup_preserves_original_stop_error(tmp_path):
    original = ValueError("readiness failed")
    progress, cleanup = {}, []

    def ready(*args):
        raise original

    def kill():
        cleanup.append("owned")
        raise OSError("could not stop")

    process = SimpleNamespace(poll=lambda: None, kill=kill)
    smoke = SimpleNamespace(LISTENER_RECEIPT="listener", ready=ready, launch=lambda *a, **kw: (process, "NUL"))
    with pytest.raises(ValueError) as caught:
        controls._run_daemon(None, smoke, None, None, tmp_path, "test", "REST", {}, progress, reopen=False)
    assert caught.value is original and cleanup == ["owned"]
    assert progress == {"stage": "start", "observedExitCode": None, "cleanupError": "OSError"}


@pytest.mark.parametrize("stale", [True, False])
def test_reopened_process_must_own_the_profile_and_return_the_saved_marker(monkeypatch, tmp_path, stale):
    process = SimpleNamespace(returncode=0, wait=lambda timeout: 0, poll=lambda: 0)
    monkeypatch.setattr(controls.subprocess, "run", lambda *a, **kw: SimpleNamespace(
        returncode=1, stderr=b"profile is already in use: fixture",
    ))
    seen = []
    smoke = SimpleNamespace(
        LISTENER_RECEIPT="listener", SHUTDOWN_TIMEOUT=30, launch=lambda *a, **kw: (process, "NUL"),
        ready=lambda *a: ("loopback", {"version": "test"}), verify_network_profile=lambda *a: None,
        request_rest_shutdown=lambda *a: seen.append("REST"),
    )
    marker = "other" if stale else controls.MARKER
    package = SimpleNamespace(request_document=lambda *a: {"data": {"effective": {"network": {"nickname": marker}}}})
    console = SimpleNamespace(require_members=lambda proc: seen.append("console"))
    args = (console, smoke, package, tmp_path / "daemon", tmp_path, "key", "Ctrl-C", {"version": "test"}, {})
    if stale:
        with pytest.raises(RuntimeError, match="retain the marker"):
            controls._run_daemon(*args, reopen=True)
        assert seen == ["console"]
    else:
        assert controls._run_daemon(*args, reopen=True)["exitCode"] == 0
        assert seen == ["console", "REST"]
