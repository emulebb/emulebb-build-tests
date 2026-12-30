#!/usr/bin/env python3
"""Exercise standalone shutdown against one SHA-256-pinned Rust daemon."""

from __future__ import annotations

import argparse
import json
import os
import re
import secrets
import signal
import stat
import subprocess
import sys
from pathlib import Path, PurePosixPath
from urllib.request import getproxies, proxy_bypass
from uuid import uuid4

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from emule_test_harness.paths import get_required_emule_workspace_root, get_workspace_output_root
from emule_test_harness.rust_client import RUST_PROFILE_SETTINGS_FILE, write_rust_profile
from emule_test_harness.rust_local_ed2k import file_sha256, request_json, wait_for


LISTENER_RECEIPT = ".emulebb-rest-listener.json"
PROCESS_SIGNAL = "shutdown requested via process signal"
REST_SHUTDOWN = "shutdown requested via REST"
TEARDOWN_START = "running graceful network teardown"
TEARDOWN_DONE = "daemon shutdown completed"
PROBE_TIMEOUT = 90
SHUTDOWN_TIMEOUT = 30


def launch(executable: Path, profile: Path, *, owned_console: bool = False) -> tuple[subprocess.Popen, str]:
    """Detach by default. Only the isolated console worker inherits its own console."""
    options = {"start_new_session": True}
    null_device = "/dev/null"
    if os.name == "nt":
        options = {} if owned_console else {
            "creationflags": subprocess.DETACHED_PROCESS | subprocess.CREATE_NEW_PROCESS_GROUP,
        }
        null_device = "NUL"
    process = subprocess.Popen(
        [str(executable), "--profile", str(profile)], cwd=profile, close_fds=True,
        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        env={**os.environ, "RUST_LOG": "info"}, **options,
    )
    return process, null_device


def ready(process: subprocess.Popen, listener: Path, key: str) -> tuple[str, dict]:
    def probe() -> tuple[str, dict] | None:
        if process.poll() is not None:
            raise RuntimeError(f"Pinned daemon exited before authenticated readiness with code {process.returncode}")
        if not listener.is_file():
            return None
        details = json.loads(listener.read_text(encoding="utf-8"))
        port = details.get("probePort")
        if (type(port) is not int or not 1 <= port <= 65535
                or details.get("probeHost") != "127.0.0.1" or details.get("boundAddress") != f"127.0.0.1:{port}"):
            raise RuntimeError("The owned profile listener did not bind to an ephemeral loopback port")
        address = f"http://127.0.0.1:{port}"
        app = request_json(address, "GET", "/api/v1/app", key, timeout_seconds=2)
        return (address, app) if app.get("lifecycle", {}).get("state") == "running" else None

    return wait_for(probe, timeout_seconds=PROBE_TIMEOUT, interval_seconds=0.25,
                    description="authenticated standalone daemon readiness", retry_exceptions=(OSError,))


def request_rest_shutdown(address: str, key: str) -> None:
    request_json(address, "POST", "/api/v1/app/shutdown", key, {"confirmShutdown": True})


def verify_network_profile(address: str, key: str) -> None:
    settings = request_json(address, "GET", "/api/v1/settings", key)
    network = settings.get("effective", {}).get("network", {})
    if (any(network.get(name) is not False for name in ("autoConnect", "ed2kEnabled", "kadEnabled"))
            or network.get("nat", {}).get("enabled") is not False):
        raise RuntimeError("The running fixture must keep automatic peer connections, eD2K, Kad and NAT disabled")


def shutdown_events(profile: Path) -> list[dict]:
    logs = sorted((profile / "logs").glob("emulebb-rust*.jsonl"))
    if not logs or len(logs) > 8 or sum(path.stat().st_size for path in logs) > 4 * 1024**2:
        raise RuntimeError("Expected the fresh standalone daemon's bounded profile logs")
    events = []
    for path in logs:
        with path.open(encoding="utf-8") as stream:
            for line in stream:
                events.append(json.loads(line).get("fields", {}))
    return events


def verify_shutdown_log(profile: Path, route: str, *, checkpoints: bool = False) -> None:
    events = shutdown_events(profile)
    messages = [fields.get("message", "") for fields in events]
    if any(message.startswith(("graceful network teardown timed out", "graceful network teardown failed",
                               "daemon terminated with an error")) for message in messages):
        raise RuntimeError("The standalone daemon reported a teardown failure")
    shutdowns = [(index, fields) for index, fields in enumerate(events)
                 if fields.get("message") in (PROCESS_SIGNAL, REST_SHUTDOWN)]
    if len(shutdowns) != 1:
        raise RuntimeError("The profile must record exactly one real shutdown request")
    index, request = shutdowns[0]
    reported_signal = "Ctrl-C" if route == "SIGINT" else route
    expected = (REST_SHUTDOWN, None) if route == "REST" else (PROCESS_SIGNAL, reported_signal)
    if (request.get("message"), request.get("signal")) != expected:
        raise RuntimeError(f"The profile did not record the selected {route} shutdown request")
    try:
        start = messages.index(TEARDOWN_START, index + 1)
        done = messages.index(TEARDOWN_DONE, start + 1)
    except ValueError as error:
        raise RuntimeError("The daemon must record teardown start and completion after shutdown") from error
    if checkpoints:
        required = ("upload_wait", "kad_snapshot", "http_drain", "persistence_drain")
        phases = [fields for fields in events[index + 1:done] if fields.get("message") == "shutdown phase"]
        if (messages.count(TEARDOWN_START) != 1 or messages.count(TEARDOWN_DONE) != 1
                or any(fields.get("outcome") != "complete" for fields in phases)
                or any(sum(fields.get("phase") == name for fields in phases) != 1 for name in required)):
            raise RuntimeError("Missing or repeated final shutdown checkpoint")


def verify_contract(path: Path, digest: str, workspace: Path) -> Path:
    contract = path.resolve(strict=True)
    if (not contract.is_file() or not contract.is_relative_to(workspace)
            or not re.fullmatch(r"[a-f0-9]{64}", digest) or file_sha256(contract) != digest):
        raise ValueError("The explicit workspace OpenAPI contract must match its SHA-256 pin")
    return contract


def prepare_profile(source: Path, profile: Path, openapi_contract: Path | None) -> str:
    key = secrets.token_hex(24)
    write_rust_profile(
        profile, rust_repo=source, rest_addr="127.0.0.1", rest_port=0, api_key=key,
        settings={"network.ed2kEnabled": False, "sharing.scanOnStartup": False},
        local_only_discovery=True, replace_servers=True, kad_bootstrap_nodes=[], openapi_contract=openapi_contract,
    )
    listener = profile / LISTENER_RECEIPT
    if listener.exists() or (profile / "logs").exists():
        raise RuntimeError("A shutdown fixture cannot consume a previous run's listener or logs")
    if os.name != "nt" and stat.S_IMODE((profile / RUST_PROFILE_SETTINGS_FILE).stat().st_mode) != 0o600:
        raise RuntimeError("The fresh POSIX profile storage cannot preserve its required 0600 bootstrap mode")
    return key


def run_case(executable: Path, source: Path, profile: Path, route: str, openapi_contract: Path | None) -> dict:
    key = prepare_profile(source, profile, openapi_contract)
    listener = profile / LISTENER_RECEIPT
    process, null_device = launch(executable, profile)
    address = None
    try:
        if os.name != "nt" and os.getsid(process.pid) != process.pid:
            raise RuntimeError("The owned POSIX daemon did not enter a new session")
        address, app = ready(process, listener, key)
        verify_network_profile(address, key)
        if route == "REST":
            request_rest_shutdown(address, key)
        else:
            process.send_signal(signal.SIGTERM if route == "SIGTERM" else signal.SIGINT)
        if process.wait(timeout=SHUTDOWN_TIMEOUT) != 0:
            raise RuntimeError(f"Pinned daemon exited {process.returncode} after {route}")
        if listener.exists():
            raise RuntimeError("The daemon left its owned listener receipt after shutdown")
        verify_shutdown_log(profile, route)
    except Exception as error:
        if process.poll() is None and address is not None:
            try:
                request_rest_shutdown(address, key)
                process.wait(timeout=SHUTDOWN_TIMEOUT)
            except (OSError, RuntimeError, subprocess.TimeoutExpired):
                error.add_note(f"Owned fixture PID {process.pid} did not confirm graceful cleanup; see {profile}")
        elif process.poll() is None:
            error.add_note(f"Owned fixture PID {process.pid} did not publish authenticated readiness; see {profile}")
        raise
    return {
        "route": route, "pid": process.pid, "exitCode": process.returncode, "teardownCompleted": True,
        "authenticatedReadiness": True, "listenerReceiptRemoved": True,
        "standardStreams": {name: null_device for name in ("stdin", "stdout", "stderr")},
        "launchIsolation": "detached-process" if os.name == "nt" else "new-session",
        "network": "loopback-rest-only", "appSourceRevision": app.get("sourceRevision"),
    }


def run_wsl(distribution: str, workspace: Path, output_root: Path, output: Path, binary: Path,
            digest: str, source: Path, contract: Path, contract_pin: str, *, startup_failures: bool = False) -> None:
    """Use inherited WSL login roots and one owned metadata mount for profile permissions."""
    from emule_test_harness.rust_upload_soak import (
        mount_wsl_output_with_metadata, unmount_wsl_output, wsl_metadata_path,
    )

    wsl = ["wsl.exe", "-d", distribution, "--cd", "/", "--exec"]

    def mapped(path: Path) -> str:
        return subprocess.check_output([*wsl, "wslpath", "-a", str(path)], text=True).strip()

    linux_workspace = mapped(workspace)
    linux_output = mapped(output_root)
    linux_script = mapped(Path(__file__).resolve())
    linux_binary, linux_source, linux_contract = mapped(binary), mapped(source), mapped(contract)
    login_roots = (
        'set -eu; test "$(realpath -- "$EMULEBB_WORKSPACE_ROOT")" = "$1"; '
        'test "$(realpath -- "$EMULEBB_WORKSPACE_OUTPUT_ROOT")" = "$2"; shift 2; '
    )
    subprocess.run([*wsl, "bash", "-lc", login_roots + 'command -v python3 >/dev/null', "smoke",
                    linux_workspace, linux_output], check=True)
    mount = mount_wsl_output_with_metadata(uuid4().hex, output_root, distribution=distribution,
                                           mount_parent=PurePosixPath(linux_output) / "tmp")
    try:
        command = [
            *wsl, "bash", "-lc", login_roots + 'exec python3 -B "$@"', "smoke", linux_workspace, linux_output,
            linux_script, "--binary", linux_binary, "--sha256", digest,
            "--rust-repo", linux_source, "--output-dir", wsl_metadata_path(mount, output),
            "--openapi-contract", linux_contract, contract_pin, *(["--startup-failures"] if startup_failures else []),
        ]
        subprocess.run(command, check=True, stdout=subprocess.DEVNULL)
    finally:
        # A still-running child may pin the mount via its cwd; preserve that profile.
        unmount_wsl_output(mount, distribution=distribution, lazy=False)
    report = output / "result.json"
    if not report.is_file():
        raise RuntimeError("The WSL receipt was not retained at its managed Windows path")
    print(report)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, required=True)
    parser.add_argument("--sha256", required=True)
    parser.add_argument("--rust-repo", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--startup-failures", action="store_true",
                        help="Also qualify rejected starts and loopback UDP conflicts in disposable profiles.")
    parser.add_argument("--openapi-contract", nargs=2, metavar=("PATH", "SHA256"),
                        help="Use a pinned workspace OpenAPI source in a provisioned standalone session")
    parser.add_argument("--wsl", metavar="DISTRO", help="Run the POSIX cases through a provisioned WSL distribution")
    parser.add_argument("--windows-console", action="store_true",
                        help="Also exercise Ctrl+C and Ctrl+Break on a new, isolated Windows console.")
    parser.add_argument("--windows-console-close", action="store_true",
                        help="Observe a private classic console close and test recovery even after interruption.")
    parser.add_argument("--crash-recovery", action="store_true",
                        help="Also interrupt an owned local transfer and prove verified-byte reuse offline.")
    args = parser.parse_args()
    if args.crash_recovery and args.wsl is not None:
        parser.error("--crash-recovery requires a direct native run")
    if args.windows_console_close and (os.name != "nt" or args.wsl is not None):
        parser.error("--windows-console-close requires a native Windows daemon")
    if args.windows_console and (os.name != "nt" or args.wsl is not None):
        parser.error("--windows-console requires a native Windows daemon")
    binary = args.binary.resolve(strict=True)
    workspace = get_required_emule_workspace_root().resolve(strict=True)
    source, output = args.rust_repo.resolve(strict=True), args.output_dir.resolve()
    if (not source.is_relative_to(workspace) or not (source / "Cargo.lock").is_file()
            or not output.is_relative_to(get_workspace_output_root()) or output.exists() or not output.parent.is_dir()):
        parser.error("Select a workspace Rust checkout and a fresh directory below managed output")
    if not binary.is_file() or not re.fullmatch(r"[a-f0-9]{64}", args.sha256) or file_sha256(binary) != args.sha256:
        parser.error("The selected daemon binary must match its explicit SHA-256")
    contract = contract_pin = None
    if args.openapi_contract:
        contract_path, contract_pin = args.openapi_contract
        try:
            contract = verify_contract(Path(contract_path), contract_pin, workspace)
        except (OSError, ValueError) as error:
            parser.error(str(error))
    if args.wsl is not None:
        if os.name != "nt" or contract is None or contract_pin is None:
            parser.error("--wsl requires a Windows host and an exact --openapi-contract input")
        run_wsl(args.wsl, workspace, get_workspace_output_root(), output, binary, args.sha256,
                source, contract, contract_pin, startup_failures=args.startup_failures)
        return
    if getproxies().get("http") and not proxy_bypass("127.0.0.1"):
        parser.error("Standalone shutdown smoke requires direct loopback REST access")
    output.mkdir()
    routes = ("REST",) if os.name == "nt" else ("SIGTERM", "SIGINT")
    report = output / "result.json"
    result = {"schema": "emulebb.standalone-shutdown-smoke.v1", "status": "failed",
              "binarySha256": args.sha256, "cases": []}
    if contract_pin is not None:
        result["openapiContractSha256"] = contract_pin
    try:
        if args.startup_failures:
            from emule_test_harness.startup_supervision import direct_startup

            result["startup"] = {"status": "failed"}
            direct_startup(sys.modules[__name__], binary, source, output / "startup", contract, result["startup"])
        for route in routes:
            result["cases"].append(run_case(binary, source, output / route, route, contract))
        if args.windows_console:
            from emule_test_harness.windows_console_shutdown import qualify

            result["windowsConsole"] = qualify(binary, source, output / "console", contract=contract)
        if args.windows_console_close:
            from emule_test_harness.windows_console_shutdown import qualify_close

            result["windowsConsoleClose"] = {"status": "failed"}
            qualify_close(sys.modules[__name__], binary, args.sha256, source, output / "console-close",
                          contract, result["windowsConsoleClose"])
        if args.crash_recovery:
            from emule_test_harness.release_transfer_recovery import qualify

            result["crashRecovery"] = {"status": "failed", "cases": []}
            qualify(sys.modules[__name__], binary, args.sha256, source, output / "crash", contract,
                    result["crashRecovery"])
        if file_sha256(binary) != args.sha256:
            raise RuntimeError("Pinned daemon bytes changed during the standalone smoke")
        if contract is not None and file_sha256(contract) != contract_pin:
            raise RuntimeError("Pinned OpenAPI contract bytes changed during the standalone smoke")
        result["status"] = "passed"
    except Exception as error:
        result.update(getattr(error, "package_smoke_diagnostics", {}))
        raise
    finally:
        with report.open("x", encoding="utf-8", newline="\n") as stream:
            json.dump(result, stream, indent=2)
            stream.write("\n")
    print(report)


if __name__ == "__main__":
    main()
