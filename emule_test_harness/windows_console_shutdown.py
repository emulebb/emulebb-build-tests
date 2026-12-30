"""Qualify a Windows daemon in a fresh hidden console, never the caller's console."""

from __future__ import annotations

import ctypes
import json
import os
import platform
import socket
import subprocess
import sys
import threading
import time
from contextlib import contextmanager
from http.client import HTTPResponse
from pathlib import Path
from urllib.parse import urlsplit
from urllib.request import getproxies, proxy_bypass

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from emule_test_harness.rust_client import RUST_PROFILE_SETTINGS_FILE, stop_process_tree
from emule_test_harness.rust_local_ed2k import file_sha256, wait_for
from emule_test_harness.rust_rest_contract import settings_patch
from emule_test_harness.script_modules import load_script_module

EVENTS = {"Ctrl-C": 0, "Ctrl-Break": 1}
ROUTES = ("REST", *EVENTS)
MARKER = "Console restart witness"
RESPONSE_BLOCK = b"x" * (64 * 1024)
RESPONSE_BLOCKS = 64


class ConsoleFailure(RuntimeError):
    """Fixed local assertions safe to retain alongside a failure receipt."""


class Console:
    """Only the worker that creates the daemon can send console events."""

    def __init__(self):
        self.kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        self.require_members()
        self.seen = threading.Event()
        self.expected = None
        self.handler = ctypes.WINFUNCTYPE(ctypes.c_int, ctypes.c_uint32)(self._observe)
        # Reset any inherited Ctrl+C ignore bit before creating the daemon.
        # Our callback belongs to this process only and stays alive throughout.
        if (not self.kernel.SetConsoleCtrlHandler(None, False)
                or not self.kernel.SetConsoleCtrlHandler(self.handler, True)):
            raise ctypes.WinError(ctypes.get_last_error())

    def _observe(self, event: int) -> bool:
        if event == self.expected:
            self.seen.set()
        return event in EVENTS.values()

    def require_members(self, child=None) -> None:
        pids = (ctypes.c_uint32 * 3)()
        count = self.kernel.GetConsoleProcessList(pids, len(pids))
        expected = {os.getpid()}
        if child is not None:
            if child.poll() is not None:
                raise ConsoleFailure("Owned daemon exited before console control")
            expected.add(child.pid)
        if count != len(expected) or set(pids[:count]) != expected:
            raise ConsoleFailure("Refusing to signal a console with unexpected membership")

    def send(self, child, route: str) -> None:
        self.expected = EVENTS[route]
        self.seen.clear()
        # CTRL_C_EVENT cannot target a process group. Group zero is safe only
        # after proving this new console contains exactly our two processes.
        self.require_members(child)
        if not self.kernel.GenerateConsoleCtrlEvent(self.expected, 0):
            raise ctypes.WinError(ctypes.get_last_error())
        if not self.seen.wait(3):
            raise ConsoleFailure("The isolated console did not deliver the selected event")


def _prepare_response(profile: Path) -> None:
    root = profile / "webui"
    root.mkdir()
    with (root / "index.html").open("xb") as index:
        for _ in range(RESPONSE_BLOCKS):
            index.write(RESPONSE_BLOCK)
    with (profile / RUST_PROFILE_SETTINGS_FILE).open("a", encoding="utf-8") as settings:
        settings.write('\nweb_root_dir = "webui"\n')


@contextmanager
def _held_response(port: int):
    # Keep a dispatched response in flight. The daemon deliberately cancels
    # partial request bodies on shutdown, before they can enter a handler.
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as stream:
        stream.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 16 * 1024)
        stream.settimeout(5)
        stream.connect(("127.0.0.1", port))
        stream.sendall((f"GET /index.html HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n"
                        "Connection: close\r\n\r\n").encode("ascii"))
        with HTTPResponse(stream) as response:
            response.begin()
            if response.status != 200 or response.length != len(RESPONSE_BLOCK) * RESPONSE_BLOCKS:
                raise ConsoleFailure("No confirmed in-flight WebUI response")
            yield response
            for _ in range(RESPONSE_BLOCKS):
                if response.read(len(RESPONSE_BLOCK)) != RESPONSE_BLOCK:
                    raise ConsoleFailure("Interrupted WebUI response during shutdown")


def _repeat_during_drain(console, process, route, address, key, profile, smoke):
    """Observe both request cancellation and graceful response completion."""
    port = urlsplit(address).port
    headers = (f"POST /api/v1/app/shutdown HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n"
               f"X-API-Key: {key}\r\nContent-Type: application/json\r\n"
               "Content-Length: 24\r\nExpect: 100-continue\r\nConnection: close\r\n\r\n")

    def draining():
        if process.poll() is not None:
            raise ConsoleFailure("Daemon exited before the repeat control")
        events = smoke.shutdown_events(profile)
        if any(event.get("message") == "shutdown phase" and event.get("phase") == "http_drain" for event in events):
            raise ConsoleFailure("The pending response did not hold the HTTP drain")
        return True if any(event.get("message") == smoke.TEARDOWN_START for event in events) else None

    with _held_response(port), socket.create_connection(("127.0.0.1", port), timeout=5) as stream:
        stream.sendall(headers.encode("ascii"))
        with stream.makefile("rb") as reply:
            if not reply.readline(128).startswith(b"HTTP/1.1 100 ") or reply.readline(128) != b"\r\n":
                raise ConsoleFailure("No confirmed in-flight shutdown request")
            console.send(process, route)
            if not reply.readline(128).startswith(b"HTTP/1.1 503 "):
                raise ConsoleFailure("Shutdown did not cancel an incomplete request")
        wait_for(draining, timeout_seconds=8, interval_seconds=0.05,
                 description="owned console teardown start", retry_exceptions=(OSError, json.JSONDecodeError))
        console.send(process, route)
        draining()


def _run_daemon(console, smoke, package, binary, profile, key, route, identity, progress, *, reopen):
    listener = profile / smoke.LISTENER_RECEIPT
    progress["stage"] = "reopen" if reopen else "start"
    process, _ = smoke.launch(binary, profile, owned_console=True)
    try:
        address, app = smoke.ready(process, listener, key)
        console.require_members(process)
        if any(app.get(name) != value for name, value in identity.items()):
            raise ConsoleFailure("Unexpected daemon identity")
        smoke.verify_network_profile(address, key)
        progress["stage"] = "profile-owner"
        contender = subprocess.run(
            [str(binary), "--profile", str(profile), "settings", "get", "network.nickname"],
            stdin=subprocess.DEVNULL, capture_output=True, timeout=20, check=False,
        )
        if contender.returncode == 0 or b"profile is already in use:" not in contender.stderr:
            raise ConsoleFailure("The active console daemon did not own the selected profile")
        progress["stage"] = "reopened-marker" if reopen else "save-marker"
        settings = package.request_document(address, "GET", "/api/v1/settings", key)
        if reopen:
            if settings["data"]["effective"]["network"]["nickname"] != MARKER:
                raise ConsoleFailure("The stopped profile did not retain the marker")
        else:
            patch = settings_patch(settings, set_values={"network": {"nickname": MARKER}})
            package.request_document(address, "PATCH", "/api/v1/settings", key, patch)
        progress["stage"] = "stop-reopened" if reopen else "request"
        started = time.monotonic()
        if reopen or route == "REST":
            smoke.request_rest_shutdown(address, key)
        else:
            _repeat_during_drain(console, process, route, address, key, profile, smoke)
        progress["stage"] = "exit"
        process.wait(timeout=max(0.01, smoke.SHUTDOWN_TIMEOUT - (time.monotonic() - started)))
        elapsed = round((time.monotonic() - started) * 1000)
        if process.returncode != 0 or listener.exists() or elapsed > smoke.SHUTDOWN_TIMEOUT * 1000:
            raise ConsoleFailure("Daemon did not exit cleanly and retire the listener")
        if not reopen:
            progress["stage"] = "checkpoints"
            smoke.verify_shutdown_log(profile, route, checkpoints=True)
        return {"exitCode": process.returncode, "elapsedMs": elapsed}
    except BaseException as original:
        progress["observedExitCode"] = process.poll()
        if process.poll() is None:
            try:
                # Only this invocation's directly owned handle. Do not send
                # another event or signal the caller's process group on error.
                process.kill()
                process.wait(timeout=10)
            except Exception as cleanup:
                progress["cleanupError"] = type(cleanup).__name__
                original.add_note(f"Owned daemon cleanup failed: {type(cleanup).__name__}")
        raise


def _worker(spec: dict, result: dict) -> None:
    console = Console()
    if getproxies().get("http") and not proxy_bypass("127.0.0.1"):
        raise ConsoleFailure("Console tests require direct loopback access")
    binary, source, output = (Path(spec[key]) for key in ("binary", "source", "output"))
    if file_sha256(binary) != spec["sha256"]:
        raise ConsoleFailure("Selected Windows daemon bytes changed")
    contract = Path(spec["contract"]) if spec.get("contract") else None
    output.mkdir()
    smoke = load_script_module("standalone_shutdown", "smoke-rust-process-shutdown.py")
    package = load_script_module("package_shutdown", "smoke-rust-release-package.py")
    result.update(os=platform.platform(), deadlineSeconds=smoke.SHUTDOWN_TIMEOUT,
                  binarySha256=spec["sha256"], launchIsolation="new-hidden-console", cases=[])
    for route in ROUTES:
        progress = result["current"] = {"event": route, "stage": "profile"}
        profile = output / route
        key = smoke.prepare_profile(source, profile, contract)
        if route in EVENTS:
            _prepare_response(profile)
        args = (console, smoke, package, binary, profile, key, route, spec["identity"], progress)
        stopped = _run_daemon(*args, reopen=False)
        restarted = _run_daemon(*args, reopen=True)
        result["cases"].append({
            "event": route, **stopped, "repeatDuringDrain": route in EVENTS, "listenerRetired": True,
            "finalCheckpoints": True, "profileBusy": True, "profileReopened": True, "restart": restarted,
        })
    del result["current"]
    result["status"] = "passed"


def _console_python(*args: str) -> subprocess.Popen[bytes]:
    """Start the sole Python worker of a new hidden console."""
    startup = subprocess.STARTUPINFO()
    startup.dwFlags |= subprocess.STARTF_USESHOWWINDOW
    startup.wShowWindow = subprocess.SW_HIDE
    # A Windows venv launcher stays attached and waits for the interpreter.
    # As in multiprocessing.popen_spawn_win32, run the base Python directly
    # and point it at the venv. Never relax the console membership check.
    python = getattr(sys, "_base_executable", None) or sys.executable
    env = None
    if os.path.normcase(python) != os.path.normcase(sys.executable):
        env = {**os.environ, "__PYVENV_LAUNCHER__": sys.executable}
    return subprocess.Popen(
        [python, "-I", "-B", *args], env=env,
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        creationflags=subprocess.CREATE_NEW_CONSOLE, startupinfo=startup, close_fds=True,
    )


def qualify(binary: Path, source: Path, output: Path, *, expected_identity: dict | None = None,
            contract: Path | None = None) -> dict:
    """Run the packaged helper as the sole initial client of a fresh console."""
    if os.name != "nt" or output.exists() or output.is_symlink():
        raise ConsoleFailure("A new disposable Windows console fixture is required")
    digest = file_sha256(binary)
    spec = {"binary": str(binary.resolve()), "source": str(source.resolve()), "output": str(output.resolve()),
            "contract": str(contract.resolve()) if contract else None,
            "sha256": digest, "identity": expected_identity or {}}
    worker = _console_python(str(Path(__file__).resolve()))
    try:
        raw, stderr = worker.communicate(json.dumps(spec).encode("ascii"), timeout=1200)
    except BaseException as original:
        try:
            stop_process_tree(worker)
        except Exception as cleanup:
            original.add_note(f"Owned console cleanup failed: {type(cleanup).__name__}")
        raise
    try:
        result = json.loads(raw)
    except (UnicodeDecodeError, json.JSONDecodeError):
        result = {"status": "failed", "stage": "worker-result",
                  "outputBytes": len(raw), "errorBytes": len(stderr)}
    if (worker.returncode or result.get("status") != "passed" or result.get("binarySha256") != digest
            or file_sha256(binary) != digest or [case["event"] for case in result["cases"]] != list(ROUTES)):
        result.update(status="failed", workerExitCode=worker.returncode)
        failure = RuntimeError(f"Isolated console qualification failed: {result}")
        failure.package_smoke_diagnostics = {"phase": "windows-console", "windowsConsole": result}
        raise failure
    return result


if __name__ == "__main__":
    receipt = {"status": "failed", "current": {"stage": "owned-console"}}
    try:
        _worker(json.load(sys.stdin.buffer), receipt)
    except Exception as error:
        receipt.update(errorType=type(error).__name__, winError=getattr(error, "winerror", None))
        if isinstance(error, ConsoleFailure):
            receipt["reason"] = str(error)
        if hasattr(error, "safe_failure"):
            receipt["rest"] = error.safe_failure
    print(json.dumps(receipt))
    raise SystemExit(0 if receipt["status"] == "passed" else 1)
