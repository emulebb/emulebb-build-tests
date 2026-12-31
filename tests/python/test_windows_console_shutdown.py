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


@pytest.mark.parametrize("owner", ["worker", "system", "thread", "foreign", "image", "lookalike", "visible"])
def test_classic_window_requires_the_exact_worker_or_system_host(monkeypatch, tmp_path, owner):
    worker = tmp_path / "python.exe"
    system = tmp_path / "System32"
    image = {"system": system / "conhost.exe", "image": tmp_path / "unrelated.exe",
             "lookalike": tmp_path / "conhost.exe"}.get(owner, worker)
    pid = os.getpid() + int(owner in {"foreign", "system", "lookalike"})
    thread = 42 + int(owner == "thread")
    closed = []
    process = SimpleNamespace(GetWindowThreadProcessId=lambda _: (thread, pid),
                              GetModuleFileNameEx=lambda *_: str(image))
    api = SimpleNamespace(GetCurrentThreadId=lambda: 42, GetSystemDirectory=lambda: str(system),
                          OpenProcess=lambda *args: SimpleNamespace(Close=lambda: closed.append(args[-1])))
    gui = SimpleNamespace(GetAncestor=lambda h, _: h, IsWindowVisible=lambda _: owner == "visible",
                          GetClassName=lambda _: "ConsoleWindowClass")
    con = SimpleNamespace(GA_ROOTOWNER=3, PROCESS_QUERY_INFORMATION=1, PROCESS_VM_READ=2)
    monkeypatch.setattr(sys, "_base_executable", str(worker), raising=False)
    for name, module in dict(api=api, process=process, gui=gui, con=con,
                             console=SimpleNamespace(GetConsoleWindow=lambda: 123)).items():
        monkeypatch.setitem(sys.modules, "win32" + name, module)
    if owner in {"system", "worker"}:
        assert controls._classic_window() == (123, thread, pid)
    else:
        with pytest.raises(controls.ConsoleFailure):
            controls._classic_window()
    assert closed == ([] if owner == "visible" else [pid])


@pytest.mark.skipif(os.name != "nt", reason="Windows job objects")
def test_private_close_owns_an_independent_kill_on_close_job():
    import win32job

    info = win32job.JobObjectExtendedLimitInformation
    flag = win32job.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
    with controls._private_job() as first, controls._private_job() as second:
        limits = win32job.QueryInformationJobObject(first, info)
        assert limits["BasicLimitInformation"]["LimitFlags"] & flag
        # Neither job has any members. Changing one must not affect the other.
        limits["BasicLimitInformation"]["LimitFlags"] &= ~flag
        win32job.SetInformationJobObject(first, info, limits)
        assert not win32job.QueryInformationJobObject(first, info)["BasicLimitInformation"]["LimitFlags"] & flag
        assert win32job.QueryInformationJobObject(second, info)["BasicLimitInformation"]["LimitFlags"] & flag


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


@pytest.mark.parametrize("fault", ["changed", "shared", "exited", None])
def test_private_close_only_posts_to_same_owned_console(monkeypatch, fault):
    console = controls.Console.__new__(controls.Console)
    child = SimpleNamespace(pid=os.getpid() + 1, poll=lambda: 0 if fault == "exited" else None)

    def members(pids, size):
        pids[:2] = [os.getpid(), child.pid]
        return 3 if fault == "shared" else 2

    console.kernel = SimpleNamespace(GetConsoleProcessList=members)
    original = (123, 456, 789)
    monkeypatch.setattr(controls, "_classic_window", lambda: (123, 456, 790) if fault == "changed" else original)
    sent = []

    def send():
        controls._post_close(console, child, original, lambda *args: sent.append(args))

    if fault:
        with pytest.raises(controls.ConsoleFailure):
            send()
        assert not sent
    else:
        send()
        assert sent == [(123, 0x0010, 0, 0)] and console.expected == 2


@pytest.mark.parametrize("exit_code", [0, 3221225786])
def test_close_without_checkpoint_is_an_interruption_even_after_zero_exit(exit_code):
    smoke = SimpleNamespace(TEARDOWN_DONE="done", shutdown_events=lambda _: [])
    result = {"exitCode": exit_code, "listenerReceiptRemoved": True}
    controls._close_outcome(smoke, None, result)
    assert result["outcome"] == "interrupted" and not result["finalCheckpoints"]


def test_close_rejects_an_unrelated_graceful_request():
    events = [{"message": "request", "signal": "Ctrl-C"}, {"message": "done"}]
    smoke = SimpleNamespace(TEARDOWN_DONE="done", PROCESS_SIGNAL="request", shutdown_events=lambda _: events)
    with pytest.raises(controls.ConsoleFailure, match="Unexpected shutdown"):
        controls._close_outcome(smoke, None, {})


@pytest.mark.parametrize("fault", ["foreign", "late", "missing", "orphan", "settling", "slow", "timeout", None])
def test_surviving_parent_requires_independent_exit_and_close_evidence(tmp_path, monkeypatch, fault):
    (tmp_path / "ready.json").write_text("[42, 123, 20017]", encoding="ascii")
    closed = []
    handle = SimpleNamespace(Close=lambda: closed.append(True))
    api = SimpleNamespace(DuplicateHandle=lambda *args: handle, GetCurrentProcess=lambda: 11)
    process = SimpleNamespace(GetProcessId=lambda h: 42, GetExitCodeProcess=lambda h: 17)
    event = SimpleNamespace(WAIT_TIMEOUT=258, WAIT_OBJECT_0=0,
                            WaitForSingleObject=lambda h, ms: 258 if not ms or fault == "late" else 0)
    counts = iter([1, 0] if fault == "settling" else [int(fault == "orphan")] * 2)
    job = SimpleNamespace(JobObjectBasicAccountingInformation=1, IsProcessInJob=lambda *args: fault != "foreign",
                          QueryInformationJobObject=lambda *args: {"ActiveProcesses": next(counts)})

    def poll(probe, *, timeout_seconds, **kwargs):
        assert timeout_seconds > 0
        for _ in range(2):
            if (value := probe()) is not None:
                return value
        raise controls.WaitDeadlineExceeded("still occupied")

    monkeypatch.setattr(controls, "wait_for", poll)
    for name, module in dict(api=api, process=process, event=event, job=job,
                             con=SimpleNamespace(DUPLICATE_SAME_ACCESS=2)).items():
        monkeypatch.setitem(sys.modules, "win32" + name, module)
    def wait(*, timeout):
        if fault in ("slow", "timeout"):
            assert 0 < timeout <= 1
        if fault == "timeout":
            raise subprocess.TimeoutExpired("worker", timeout)
        return 9

    if fault in ("slow", "timeout"):
        ticks = iter([0, 29, 29, 29, 29])
        monkeypatch.setattr(controls, "time", SimpleNamespace(monotonic=lambda: next(ticks)))
    worker = SimpleNamespace(_handle=22, poll=lambda: None, wait=wait,
                             stdout=io.BytesIO(b"" if fault == "missing" else b"CTRL_CLOSE_EVENT"))
    result = {}
    if fault not in (None, "settling", "slow"):
        with pytest.raises(controls.ConsoleFailure):
            controls._observe_close(worker, object(), tmp_path, result, 30)
    else:
        assert controls._observe_close(worker, object(), tmp_path, result, 30) == 20017
        assert result["exitCode"] == 17 and result["workerExitCode"] == 9
        assert result["jobEmpty"] and result["closeObserved"]
    assert (tmp_path / "armed").exists() == (fault != "foreign")
    assert closed == [True]
