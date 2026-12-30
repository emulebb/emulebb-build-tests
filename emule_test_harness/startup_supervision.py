"""Isolated startup failures and fixed-port interruptions, separate from runtime storage loss."""

from __future__ import annotations

import json
import platform
import secrets
import socket
import subprocess
import time
from contextlib import closing, contextmanager
from pathlib import Path

from . import rust_client
from .local_kad_peer import LocalKadPeer
from .rust_local_ed2k import request_json, wait_for

HOST = "127.0.0.1"
FAILURE = "automatic ED2K/Kad startup failed; REST connect remains available"
WAIT_RETRY = "automatic ED2K/Kad startup waiting for route or gateway retry"
ERRORS = {
    "unavailable-profile": b"failed to create default profile",
    "invalid-settings": b"failed to parse settings",
    "rest-port-in-use": b"failed to bind REST/WebUI TCP listener",
    "profile-in-use": b"profile is already in use:",
}


def _reject(binary, profile, key, reason, report):
    """Check the caller's actual exit and diagnostic without retaining stderr."""
    report["stage"] = reason
    failed = subprocess.run(
        [str(binary), "--profile", str(profile)], cwd=profile.parent, stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, check=False, timeout=30,
    )
    if key and key.encode("ascii") in failed.stderr:
        raise RuntimeError("Startup failure exposed a bootstrap key")
    if failed.returncode != 1 or ERRORS[reason] not in failed.stderr:
        raise RuntimeError(f"Missing {reason} startup rejection, exit {failed.returncode}")
    before_logging = reason in ("unavailable-profile", "invalid-settings")
    if before_logging and (profile / "logs").exists():
        raise RuntimeError("Expected rejection before profile logging")
    report["rejected"].append({"reason": reason, "exitCode": failed.returncode, "callerDiagnostic": True,
                               "beforeProfileLogging": reason != "rest-port-in-use"})


@contextmanager
def _running(smoke, binary, profile, key, proof):
    process, _ = smoke.launch(binary, profile)
    listener = profile / smoke.LISTENER_RECEIPT
    try:
        address, _ = smoke.ready(process, listener, key)
        yield address
        smoke.request_rest_shutdown(address, key)
        if process.wait(timeout=smoke.SHUTDOWN_TIMEOUT) != 0 or listener.exists():
            raise RuntimeError("Expected a clean owner exit and retirement of its listener")
        proof["stopExitCode"] = process.returncode
    except BaseException as original:
        if process.poll() is None:
            try:
                process.kill()
                process.wait(timeout=10)
            except Exception as cleanup:
                original.add_note(f"Owned daemon cleanup failed: {type(cleanup).__name__}")
        raise


def _rejected_starts(smoke, binary, source, profile, contract, report):
    profile.write_bytes(b"occupied")
    _reject(binary, profile, None, "unavailable-profile", report)
    if profile.read_bytes() != b"occupied":
        raise RuntimeError("Unavailable profile was overwritten")
    profile.unlink()
    key = smoke.prepare_profile(source, profile, contract)
    path = profile / rust_client.RUST_PROFILE_SETTINGS_FILE
    original = path.read_bytes()
    # Keep the misplaced secret on the invalid line to check pre-log redaction.
    path.write_bytes(original.replace(f'"{key}"'.encode(), f'"{key}'.encode()))
    _reject(binary, profile, key, "invalid-settings", report)
    with socket.socket() as listener:
        listener.bind((HOST, 0))
        listener.listen(1)
        address = f"{HOST}:{listener.getsockname()[1]}"
        path.write_bytes(original.replace(b"127.0.0.1:0", address.encode()))
        _reject(binary, profile, key, "rest-port-in-use", report)
    if (profile / smoke.LISTENER_RECEIPT).exists():
        raise RuntimeError("Rejected startup left a listener receipt")
    report["stage"] = "corrected-start"
    with _running(smoke, binary, profile, key, report) as url:
        if url != f"http://{address}":
            raise RuntimeError("The corrected daemon did not recover its selected port")
        _reject(binary, profile, key, "profile-in-use", report)
        smoke.verify_network_profile(url, key)
    report["stage"] = "reopen"
    with _running(smoke, binary, profile, key, report) as url:
        smoke.verify_network_profile(url, key)
    report.update(reopened=True, directSupervisor="none", automaticRestarts=0)


def _bind_events(smoke, profile, port):
    events = smoke.shutdown_events(profile)
    failures = [event for event in events if event.get("message") == FAILURE]
    retry = sum(event.get("message") == WAIT_RETRY for event in events)
    if retry or len(failures) > 1:
        raise RuntimeError("Unexpected automatic retries for a fixed local port conflict")
    if not failures:
        return None
    if f"failed to initialize Kad runtime for ED2K listener: UDP port {port}:" not in failures[0].get("error", ""):
        raise RuntimeError("Automatic startup did not identify the busy UDP listener")
    return {"automaticFailureEvents": len(failures), "automaticRetryWaits": retry}


def _observe_stopped(url, key, seconds):
    """Poll the real control plane over a bounded interval, including the first retry window."""
    started = time.monotonic()
    samples = 0

    def probe():
        nonlocal samples
        network = request_json(url, "GET", "/api/v1/network", key, timeout_seconds=2)["diagnostics"]
        kad = request_json(url, "GET", "/api/v1/kad", key, timeout_seconds=2)
        if (network["readiness"] != "stopped" or network["endpoints"] or kad["running"] is not False
                or network["forwardedPort"]["source"] != "configured"):
            raise RuntimeError("A configured UDP conflict did not leave the expected stopped network")
        samples += 1
        elapsed = time.monotonic() - started
        if elapsed >= seconds and samples >= 2:
            return {"readiness": "stopped", "kadRunning": False, "samples": samples, "durationMs": round(elapsed * 1000)}

    return wait_for(probe, timeout_seconds=seconds + 6, interval_seconds=0.35,
                    description="responsive REST during UDP conflict", retry_exceptions=())


def _udp_case(smoke, binary, source, profile, contract, proof):
    route = proof["scenario"]
    key = secrets.token_hex(24)
    with closing(LocalKadPeer(HOST, {HOST})) as seed, socket.socket() as server, socket.socket() as tcp, \
            socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as held:
        seed.start()
        server.bind((HOST, 0))
        tcp.bind((HOST, 0))
        held.bind((HOST, 0))
        port = held.getsockname()[1]
        rust_client.write_rust_profile(
            profile, rust_repo=source, rest_addr=HOST, rest_port=0, api_key=key, openapi_contract=contract,
            server_endpoint=f"{HOST}:{server.getsockname()[1]}", replace_servers=True, local_only_discovery=True,
            local_kad_seed=rust_client.kad_nodes.BootstrapContact(HOST, seed.udp_port, seed.tcp_port),
            settings={
                "network.p2p.bindIp": HOST, "network.p2p.udpPort": port, "network.p2p.tcpPort": tcp.getsockname()[1],
                "network.autoConnect": True, "network.ed2kEnabled": True, "network.kadEnabled": True,
                "network.nat.enabled": False, "security.vpnGuard.mode": "off",
                "sharing.scanOnStartup": False, "security.obfuscationEnabled": False,
            },
        )
        tcp.close()
        with _running(smoke, binary, profile, key, proof) as url:
            proof["stage"] = "automatic-failure"
            wait_for(lambda: _bind_events(smoke, profile, port), timeout_seconds=20, interval_seconds=0.2,
                     description="automatic UDP bind failure", retry_exceptions=(OSError, json.JSONDecodeError))
            proof["stage"] = "held"
            proof["held"] = _observe_stopped(url, key, 3)
            if route == "disconnect":
                request_json(url, "POST", "/api/v1/servers/operations/disconnect", key)
            if route != "persistent":
                held.close()
                proof["stage"] = "released"
            proof["after"] = _observe_stopped(url, key, 4)
            if route == "released":
                proof["stage"] = "manual-connect"
                request_json(url, "POST", "/api/v1/servers/operations/connect", key)
                network = request_json(url, "GET", "/api/v1/network", key)["diagnostics"]
                endpoints = [row["localAddress"] for row in network["endpoints"] if row["role"] == "kad_udp"]
                if (network["readiness"] != "ready" or endpoints != [f"{HOST}:{port}"]
                        or network["forwardedPort"]["source"] != "configured"
                        or request_json(url, "GET", "/api/v1/kad", key)["running"] is not True):
                    raise RuntimeError("Manual recovery did not retain the configured UDP endpoint")
                proof["manualConnect"] = "ready-on-configured-port"
        proof.update(_bind_events(smoke, profile, port))
        smoke.verify_shutdown_log(profile, "REST")
    proof["stage"] = "complete"


def direct_startup(smoke, binary: Path, source: Path, output: Path, contract: Path | None, report: dict) -> None:
    output.mkdir()
    report.update(rejected=[], fixedUDP=[], platform=platform.system(), architecture=platform.machine())
    _rejected_starts(smoke, binary, source, output / "profile", contract, report)
    for scenario in ("released", "persistent", "disconnect"):
        report["stage"] = "udp-" + scenario
        proof = {"scenario": scenario, "stage": "launch"}
        report["fixedUDP"].append(proof)
        _udp_case(smoke, binary, source, output / scenario, contract, proof)
    report.update(stage="complete", status="passed")
