"""Run the hosted Windows Rust ZIP through the real first-run WebUI workflow."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import socket
import subprocess
import time
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from .live_dependencies import safe_extract_zip
from .paths import get_workspace_output_root
from . import rust_metadata
from .workspace_layout import resolve_selected_workspace_repo
from .rust_webui_live_proof import (
    ConsumerNetworkWorkflow,
    ConsumerSharedFixture,
    _matched_shared_catalog,
    api_data,
    api_document,
    profile_settings_api_key,
    run_webui_live_proof,
    sanitize_report_text,
)

DEFAULT_MAX_TRANSFER_BYTES = 5 * 1024 * 1024 - 1
DEFAULT_MAX_COMPLETION_BYTES = DEFAULT_MAX_TRANSFER_BYTES
DEFAULT_NETWORK_TIMEOUT_SECONDS = 240.0
DEFAULT_TRANSFER_TIMEOUT_SECONDS = 120.0
REST_PORT = 20017
ED2K_PORT = 20019
KAD_PORT = 20020
PACKAGE_ROOT = "emulebb-rust"
RUN_ID_RE = re.compile(r"^\d{8}T\d{6}Z$")
SHARED_FIXTURE_LAYOUT = (
    ("emulebb-live-share-{run_id}-root.txt", 32 * 1024),
    ("nested/deep/emulebb-live-share-{run_id}-nested.bin", 64 * 1024),
)


@dataclass(frozen=True)
class SuspendedDaemon:
    executable: Path
    settings_path: Path
    api_key: str
    graceful_shutdown: bool


def persist_consumer_report(path: Path, report: dict[str, Any]) -> None:
    """Persist the current report state, including post-run recovery fields."""

    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def sha256_file(path: Path) -> str:
    """Return the streaming SHA-256 digest for one artifact or delivered file."""

    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def create_shared_fixtures(root: Path, run_id: str) -> tuple[ConsumerSharedFixture, ...]:
    """Create a small deterministic recursive share tree for one disposable run."""

    if not RUN_ID_RE.fullmatch(run_id):
        raise RuntimeError("consumer shared fixture requires a canonical run id")
    fixtures: list[ConsumerSharedFixture] = []
    for relative_template, size_bytes in SHARED_FIXTURE_LAYOUT:
        relative = Path(relative_template.format(run_id=run_id.lower()))
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        seed = hashlib.sha256(f"emulebb-consumer-live:{run_id}:{relative.as_posix()}".encode()).digest()
        payload = (seed * ((size_bytes + len(seed) - 1) // len(seed)))[:size_bytes]
        path.write_bytes(payload)
        fixtures.append(
            ConsumerSharedFixture(
                name=path.name,
                relative_path=relative.as_posix(),
                size_bytes=size_bytes,
                sha256=hashlib.sha256(payload).hexdigest(),
            )
        )
    return tuple(fixtures)


def _consumer_run_paths(output_root: Path, run_id: str) -> tuple[Path, Path, Path]:
    """Return the report, extracted package, and disposable profile paths for a run."""

    if not RUN_ID_RE.fullmatch(run_id):
        raise RuntimeError("consumer report contained an invalid run id")
    report_dir = output_root / "reports" / "rust-consumer-live" / run_id
    package_dir = report_dir / "package"
    profile_parent = output_root / "profiles" / "rust-consumer-live" / run_id
    return report_dir, package_dir, profile_parent


def _remove_contained_tree(target: Path, output_root: Path) -> bool:
    """Remove one run-owned tree only when its resolved path is below the output root."""

    root = output_root.resolve()
    resolved = target.resolve()
    if resolved == root or root not in resolved.parents:
        raise RuntimeError("refusing to remove a consumer artifact outside the output root")
    if not target.exists():
        return False
    if target.is_dir():
        shutil.rmtree(target)
    else:
        target.unlink()
    return True


def finalize_consumer_artifacts(report: dict[str, Any]) -> None:
    """Apply pass-clean/fail-retain policy and persist its sanitized outcome."""

    output_root = get_workspace_output_root()
    run_id = str(report.get("runId") or "")
    report_dir, package_dir, profile_parent = _consumer_run_paths(output_root, run_id)
    report_path = report_dir / "rust-consumer-live-result.json"
    if report.get("status") != "passed":
        report["cleanup"] = {
            "policy": "clean-pass-retain-failure",
            "payloadsRetained": True,
            "reason": "run-failed",
        }
        persist_consumer_report(report_path, report)
        return
    removed: list[str] = []
    try:
        if _remove_contained_tree(profile_parent, output_root):
            removed.append("disposable-profile-and-fixtures")
        if _remove_contained_tree(package_dir, output_root):
            removed.append("extracted-package")
        report["cleanup"] = {
            "policy": "clean-pass-retain-failure",
            "payloadsRetained": False,
            "removed": removed,
        }
    except Exception as exc:  # noqa: BLE001 - cleanup is part of the release gate
        report["status"] = "failed"
        report["error"] = {
            "type": type(exc).__name__,
            "message": sanitize_report_text(str(exc) or repr(exc)),
        }
        report["cleanup"] = {
            "policy": "clean-pass-retain-failure",
            "payloadsRetained": True,
            "reason": "cleanup-failed",
        }
    persist_consumer_report(report_path, report)


def verify_release_zip(asset: Path) -> dict[str, Any]:
    """Verify the exact package ZIP and its extracted payload against its manifest."""

    manifest_path = asset.with_name(asset.name.removesuffix(".zip") + ".manifest.json")
    if not asset.is_file() or not manifest_path.is_file():
        raise RuntimeError("consumer live proof requires the hosted ZIP and sibling manifest")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    expected = str(manifest.get("sha256") or "").lower()
    actual = sha256_file(asset)
    if manifest.get("asset") != asset.name or len(expected) != 64 or actual != expected:
        raise RuntimeError("hosted Windows ZIP does not match its release manifest")
    if manifest.get("platform") != "x64" or manifest.get("signed") is not False:
        raise RuntimeError("consumer live proof requires the unsigned Windows x64 beta package")
    return manifest


def verify_extracted_payload(root: Path, manifest: dict[str, Any]) -> int:
    """Verify all extracted package files and reject unmanifested extras."""

    expected = manifest.get("perFileSha256")
    if not isinstance(expected, dict) or not expected:
        raise RuntimeError("release manifest has no per-file SHA-256 map")
    expected_paths = {str(path).replace("\\", "/") for path in expected}
    actual_paths = {
        path.relative_to(root).as_posix()
        for path in root.rglob("*")
        if path.is_file()
    }
    if actual_paths != expected_paths:
        raise RuntimeError("extracted Windows package file set differs from its manifest")
    for relative, digest in expected.items():
        path = root / Path(str(relative))
        if sha256_file(path) != str(digest).lower():
            raise RuntimeError("extracted Windows package file hash differs from its manifest")
    return len(expected_paths)


def _candidate_rows(
    payload: dict[str, Any],
    max_download_bytes: int,
    *,
    require_sha256: bool = False,
) -> list[dict[str, Any]]:
    rows = payload.get("auto_browse", {}).get("direct_bootstrap_transfers", [])
    candidates: list[dict[str, Any]] = []
    for raw in rows if isinstance(rows, list) else []:
        if not isinstance(raw, dict):
            continue
        name = str(raw.get("name") or "")
        transfer_hash = str(raw.get("hash") or "").lower()
        sha256 = str(raw.get("sha256") or "").lower()
        size = raw.get("size")
        suffix = Path(name).suffix.lower()
        if (
            Path(name).name != name
            or suffix != ".pdf"
            or not isinstance(size, int)
            or isinstance(size, bool)
            or not 0 < size <= max_download_bytes
            or len(transfer_hash) != 32
            or any(ch not in "0123456789abcdef" for ch in transfer_hash)
            or (
                require_sha256
                and (len(sha256) != 64 or any(ch not in "0123456789abcdef" for ch in sha256))
            )
        ):
            continue
        candidates.append(
            {
                "name": name,
                "hash": transfer_hash,
                "sha256": sha256,
                "size": size,
                "suffix": suffix,
            }
        )
    return sorted(candidates, key=lambda row: (int(row["size"]), str(row["hash"])))


def load_consumer_transfer(
    inputs_path: Path,
    max_transfer_bytes: int,
    *,
    require_sha256: bool = False,
) -> dict[str, Any]:
    """Load one exact operator-approved public transfer without retaining its identity."""

    payload = json.loads(inputs_path.read_text(encoding="utf-8-sig"))
    candidates = _candidate_rows(payload, max_transfer_bytes, require_sha256=require_sha256)
    if not candidates:
        raise RuntimeError(
            "consumer live proof requires an approved PDF smaller than 5 MiB and no larger than "
            f"{max_transfer_bytes} bytes with exact eD2K hash and size"
            + (", plus SHA-256 for completion mode" if require_sha256 else "")
        )
    return candidates[0]


def _assert_port_available(port: int, *, udp: bool = False) -> None:
    kind = socket.SOCK_DGRAM if udp else socket.SOCK_STREAM
    with socket.socket(socket.AF_INET, kind) as probe:
        if os.name == "nt":
            probe.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        try:
            # WHY: Detect conflicts on every interface before launch. This probe never listens or receives.
            probe.bind(("0.0.0.0", port))
        except OSError as exc:
            protocol = "UDP" if udp else "TCP"
            raise RuntimeError(f"consumer live proof requires free {protocol} port {port}") from exc


def _port_is_claimed(port: int, *, udp: bool = False) -> bool:
    import psutil

    kind = "udp" if udp else "tcp"
    return any(
        connection.pid is not None
        and connection.pid > 0
        and connection.laddr
        and int(connection.laddr.port) == port
        and (udp or connection.status == psutil.CONN_LISTEN)
        for connection in psutil.net_connections(kind=kind)
    )


def _wait_for_p2p_ports(
    process: subprocess.Popen[str],
    log_path: Path,
    timeout_seconds: float,
) -> None:
    deadline = time.monotonic() + timeout_seconds
    while time.monotonic() < deadline:
        if process.poll() is not None:
            tail = log_path.read_text(encoding="utf-8", errors="replace")[-3000:]
            raise RuntimeError(
                f"hosted package exited {process.returncode} before claiming P2P ports: "
                f"{sanitize_report_text(tail)}"
            )
        if _port_is_claimed(ED2K_PORT) and _port_is_claimed(KAD_PORT, udp=True):
            return
        time.sleep(0.25)
    raise RuntimeError("fresh consumer profile did not claim the default eD2K and Kad ports")


def _wait_for_profile(settings_path: Path, process: subprocess.Popen[str], log_path: Path) -> str:
    deadline = time.monotonic() + 90.0
    while time.monotonic() < deadline:
        if process.poll() is not None:
            tail = log_path.read_text(encoding="utf-8", errors="replace")[-3000:]
            raise RuntimeError(
                f"hosted package exited {process.returncode} during first run: "
                f"{sanitize_report_text(tail)}"
            )
        if settings_path.is_file():
            try:
                return profile_settings_api_key(settings_path)
            except (OSError, RuntimeError):
                pass
        time.sleep(0.25)
    raise RuntimeError("hosted package did not create its default profile")


def _wait_for_rest(base_url: str, api_key: str, process: subprocess.Popen[str], log_path: Path) -> None:
    deadline = time.monotonic() + 90.0
    last_error: Exception | None = None
    while time.monotonic() < deadline:
        if process.poll() is not None:
            tail = log_path.read_text(encoding="utf-8", errors="replace")[-3000:]
            raise RuntimeError(
                f"hosted package exited {process.returncode} before REST was ready: "
                f"{sanitize_report_text(tail)}"
            )
        try:
            api_data(base_url, "app", api_key)
            return
        except Exception as exc:  # noqa: BLE001 - keep retrying bounded startup
            last_error = exc
        time.sleep(0.5)
    raise RuntimeError(f"hosted package REST did not become ready: {last_error}")


def _start_daemon(executable: Path, *, launch_cwd: Path, log_path: Path) -> tuple[subprocess.Popen[str], Any]:
    log_path.parent.mkdir(parents=True, exist_ok=True)
    handle = log_path.open("a", encoding="utf-8", newline="\n")
    env = os.environ.copy()
    env["RUST_LOG"] = "info"
    process = subprocess.Popen(
        [str(executable)],
        cwd=launch_cwd,
        env=env,
        stdout=handle,
        stderr=subprocess.STDOUT,
        text=True,
    )
    return process, handle


def _stop_process(process: subprocess.Popen[str]) -> None:
    if process.poll() is not None:
        return
    process.terminate()
    try:
        process.wait(timeout=15)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait(timeout=5)


def _wait_for_clean_exit(process: subprocess.Popen[str]) -> None:
    try:
        process.wait(timeout=45)
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError("hosted package did not exit after WebUI shutdown") from exc
    if process.returncode != 0:
        raise RuntimeError(f"hosted package exited {process.returncode} after WebUI shutdown")


def _suspend_existing_daemon(settings_path: Path) -> SuspendedDaemon:
    """Gracefully stop an idle operator daemon that owns all consumer ports."""

    import psutil

    api_key = profile_settings_api_key(settings_path)
    transfers = api_data(f"http://127.0.0.1:{REST_PORT}", "transfers?limit=500", api_key)
    rows = transfers.get("items", []) if isinstance(transfers, dict) else []
    active = [
        row
        for row in rows
        if isinstance(row, dict)
        and str(row.get("state") or "").lower() not in {"completed", "paused", "stopped"}
    ]
    if active:
        raise RuntimeError("refusing to suspend an operator daemon with active transfers")

    owners: dict[int, set[int]] = {REST_PORT: set(), ED2K_PORT: set(), KAD_PORT: set()}
    for connection in psutil.net_connections(kind="inet"):
        if connection.pid is None or connection.pid <= 0 or not connection.laddr:
            continue
        port = int(connection.laddr.port)
        if port in owners:
            owners[port].add(int(connection.pid))
    rest_owners = owners[REST_PORT]
    if len(rest_owners) != 1:
        raise RuntimeError("consumer ports are not owned by one unambiguous operator daemon")
    owner_pid = next(iter(rest_owners))
    if any(value and value != {owner_pid} for port, value in owners.items() if port != REST_PORT):
        raise RuntimeError("consumer P2P ports conflict with the operator daemon owner")
    process = psutil.Process(owner_pid)
    executable = Path(process.exe()).resolve()
    if executable.name.lower() != "emulebb-rust.exe":
        raise RuntimeError("consumer ports are not owned by emulebb-rust.exe")

    request = Request(
        f"http://127.0.0.1:{REST_PORT}/api/v1/app/shutdown",
        data=b'{"confirmShutdown":true}',
        method="POST",
        headers={"Content-Type": "application/json", "X-API-Key": api_key},
    )
    with urlopen(request, timeout=10.0) as response:
        if not 200 <= response.status < 300:
            raise RuntimeError("operator daemon rejected graceful shutdown")
    graceful_shutdown = True
    try:
        process.wait(timeout=45.0)
    except psutil.TimeoutExpired:
        graceful_shutdown = False
        process.terminate()
        try:
            process.wait(timeout=15.0)
        except psutil.TimeoutExpired:
            process.kill()
            process.wait(timeout=5.0)
    for port, udp in ((REST_PORT, False), (ED2K_PORT, False), (KAD_PORT, True)):
        _assert_port_available(port, udp=udp)
    return SuspendedDaemon(
        executable=executable,
        settings_path=settings_path,
        api_key=api_key,
        graceful_shutdown=graceful_shutdown,
    )


def _restore_existing_daemon(suspended: SuspendedDaemon) -> int:
    """Restart the previously suspended operator daemon with its original profile."""

    profile_dir = suspended.settings_path.parent
    env = os.environ.copy()
    creationflags = int(getattr(subprocess, "DETACHED_PROCESS", 0)) | int(
        getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
    )
    process = subprocess.Popen(
        [str(suspended.executable), "--profile", str(profile_dir)],
        cwd=suspended.executable.parent,
        env=env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        close_fds=True,
        creationflags=creationflags,
    )
    deadline = time.monotonic() + 90.0
    last_error: Exception | None = None
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise RuntimeError(f"restored operator daemon exited {process.returncode} during startup")
        try:
            api_data(f"http://127.0.0.1:{REST_PORT}", "app", suspended.api_key)
            return int(process.pid)
        except Exception as exc:  # noqa: BLE001 - bounded restore readiness poll
            last_error = exc
        time.sleep(0.5)
    raise RuntimeError(f"restored operator daemon REST did not become ready: {last_error}")


def _persistence_snapshot(base_url: str, api_key: str, download_id: str, *, expected_hash: str) -> dict[str, Any]:
    """Read fixed counts and the captured durable job without scanning history."""
    if (not isinstance(download_id, str) or not re.fullmatch(r"[1-9][0-9]{0,18}", download_id)
            or int(download_id) > 9223372036854775807):
        raise RuntimeError("consumer workflow did not retain a canonical download ID")
    searches = api_data(base_url, "searches", api_key)
    search_rows = searches.get("items", []) if isinstance(searches, dict) else []
    snapshot = api_data(base_url, "snapshot?limit=1", api_key)
    counts = snapshot.get("downloads") if isinstance(snapshot, dict) else None
    if (not isinstance(counts, dict) or any(type(counts.get(key)) is not int or counts[key] < 0
                                          for key in ("unfinished", "completed"))):
        raise RuntimeError("persisted download counts did not return nonnegative integers")
    try:
        download = api_data(base_url, f"downloads/{download_id}", api_key)
    except HTTPError as error:
        if error.code != 404:
            raise
        download = None
    if download is not None and (not isinstance(download, dict) or download.get("id") != download_id
                                 or download.get("hash") != expected_hash):
        raise RuntimeError("persisted download identity differs from the captured job")
    return {
        "searchCount": len(search_rows),
        "downloadCount": counts["unfinished"] + counts["completed"],
        "downloadPresent": download is not None,
        "downloadCompleted": bool(download and download.get("state") == "completed"
                                  and download.get("payloadVerified") is True
                                  and isinstance(download.get("delivery"), dict)
                                  and download["delivery"].get("state") == "delivered"),
        "downloadState": str(download.get("state") or "unknown") if download else "deleted",
    }


def _shared_persistence_snapshot(
    base_url: str,
    api_key: str,
    fixtures: tuple[ConsumerSharedFixture, ...],
) -> dict[str, Any]:
    """Verify that the synthetic root and exact shared catalog survive restart."""

    from .rust_rest_contract import iter_library_files, iter_library_locations, iter_library_roots
    fetch = lambda path: api_document(base_url, path, api_key)
    files = list(iter_library_files(fetch, view="shared"))
    matched = _matched_shared_catalog(
        files, fixtures, lambda file_hash: api_data(base_url, f"library/files/{file_hash}", api_key)
    )
    paths = []
    for file in files:
        for location in iter_library_locations(fetch, file["hash"]):
            if location["present"]:
                path = location["path"]
                if path is None:
                    raise RuntimeError("Cannot verify the persisted shared catalog without exact pathnames")
                paths.append(Path(path).resolve())
    roots = [row for row in iter_library_roots(fetch)
             if matched and paths and all(path.is_relative_to(Path(row["path"]).resolve()) for path in paths)]
    if not isinstance(roots, list) or len(roots) != 1 or matched is None:
        raise RuntimeError("synthetic shared root or catalog did not persist across restart")
    return {
        "rootCount": 1,
        "fileCount": len(matched),
        "exactCatalog": True,
        "files": matched,
    }


def run_consumer_live(
    *,
    release_zip: Path,
    inputs_path: Path,
    search_term: str,
    max_transfer_bytes: int,
    max_completion_bytes: int,
    complete_transfer: bool,
    network_timeout_seconds: float,
    transfer_timeout_seconds: float,
) -> dict[str, Any]:
    """Execute the exact-package first-run, live network, persistence, and shutdown proof."""

    if os.name != "nt":
        raise RuntimeError("consumer live proof is a Windows-only release gate")
    if not search_term.strip():
        raise RuntimeError("consumer live proof requires an explicit search term")
    if (
        max_transfer_bytes <= 0
        or max_completion_bytes <= 0
        or network_timeout_seconds <= 0
        or transfer_timeout_seconds <= 0
    ):
        raise RuntimeError("consumer live proof bounds must be positive")
    if max_transfer_bytes > DEFAULT_MAX_TRANSFER_BYTES:
        raise RuntimeError("consumer live proof requires a PDF strictly smaller than 5 MiB")
    manifest = verify_release_zip(release_zip)
    transfer = load_consumer_transfer(
        inputs_path,
        max_transfer_bytes,
        require_sha256=complete_transfer,
    )
    if complete_transfer and int(transfer["size"]) > max_completion_bytes:
        raise RuntimeError(
            "full consumer download completion requires an approved transfer no larger than "
            f"{max_completion_bytes} bytes"
        )
    for port, udp in ((REST_PORT, False), (ED2K_PORT, False), (KAD_PORT, True)):
        _assert_port_available(port, udp=udp)

    run_id = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    output_root = get_workspace_output_root()
    report_dir, package_dir, profile_parent = _consumer_run_paths(output_root, run_id)
    profile_dir = package_dir / PACKAGE_ROOT
    launch_cwd = profile_parent / "shell-cwd"
    fixture_root = profile_parent / "shared-fixtures"
    if profile_dir.exists():
        raise RuntimeError("consumer live proof profile must be fresh")
    report_dir.mkdir(parents=True, exist_ok=False)
    launch_cwd.mkdir(parents=True, exist_ok=False)
    shared_fixtures = create_shared_fixtures(fixture_root, run_id)
    safe_extract_zip(release_zip, package_dir)
    verified_file_count = verify_extracted_payload(package_dir, manifest)
    executable = package_dir / PACKAGE_ROOT / "emulebb-rust.exe"
    if not executable.is_file():
        raise RuntimeError("hosted Windows ZIP is missing emulebb-rust.exe")

    base_url = f"http://127.0.0.1:{REST_PORT}"
    settings_path = profile_dir / "emulebb-rust-settings.toml"
    metadata_path = profile_dir / "emulebb-rust-metadata.db"
    incoming_dir = profile_dir / "incoming"
    log_path = report_dir / "daemon.log"
    report_path = report_dir / "rust-consumer-live-result.json"
    report: dict[str, Any] = {
        "schema": "emulebb.rust-consumer-live.v2",
        "status": "running",
        "runId": run_id,
        "artifact": {
            "name": release_zip.name,
            "sha256": str(manifest["sha256"]),
            "sourceCommit": str(manifest.get("source", {}).get("emulebbRust", {}).get("commit") or ""),
            "verifiedFileCount": verified_file_count,
        },
        "networkMode": "direct-default-route",
        "bindOverride": False,
        "sharedRootCount": 1,
        "sharedFixture": {
            "synthetic": True,
            "rootCount": 1,
            "fileCount": len(shared_fixtures),
            "recursive": any("/" in fixture.relative_path for fixture in shared_fixtures),
            "files": [
                {
                    "name": fixture.name,
                    "relativePath": fixture.relative_path,
                    "sizeBytes": fixture.size_bytes,
                    "sha256": fixture.sha256,
                }
                for fixture in shared_fixtures
            ],
        },
        "search": {
            "operatorProvided": True,
            "methods": ["automatic", "server", "kad"],
        },
        "download": {
            "approved": True,
            "mode": "complete" if complete_transfer else "trigger-observe-stop-delete",
            "pdfOnly": True,
            "strictLessThan5MiB": True,
            "networkBytesRequired": True,
            "maxTransferBytes": max_transfer_bytes,
            "maxCompletionBytes": max_completion_bytes,
        },
        "checks": {},
    }
    process: subprocess.Popen[str] | None = None
    log_handle = None
    api_key = ""
    try:
        process, log_handle = _start_daemon(
            executable,
            launch_cwd=launch_cwd,
            log_path=log_path,
        )
        api_key = _wait_for_profile(settings_path, process, log_path)
        _wait_for_rest(base_url, api_key, process, log_path)
        settings = api_data(base_url, "app/settings", api_key)
        daemon_settings = settings.get("daemon", {}) if isinstance(settings, dict) else {}
        core_settings = settings.get("core", {}) if isinstance(settings, dict) else {}
        nat_settings = settings.get("nat", {}) if isinstance(settings, dict) else {}
        if daemon_settings.get("p2pBindIp") or daemon_settings.get("p2pBindInterface"):
            raise RuntimeError("fresh consumer profile unexpectedly configured a P2P bind override")
        if core_settings.get("autoConnect") is not True:
            raise RuntimeError("fresh consumer profile did not enable automatic network connection")
        if nat_settings.get("enabled") is not True:
            raise RuntimeError("fresh consumer profile did not enable UPnP/NAT mapping")
        if nat_settings.get("requireInitialMapping") is not False:
            raise RuntimeError("fresh consumer profile did not configure UPnP as best effort")
        server_list = api_data(base_url, "servers", api_key)
        server_count = len(server_list.get("items", [])) if isinstance(server_list, dict) else 0
        if server_count == 0:
            raise RuntimeError("fresh consumer profile did not download and import server.met")
        discovery = rust_metadata.read_discovery_snapshot(
            resolve_selected_workspace_repo(Path(__file__).parents[1], "emulebb-rust"), metadata_path)
        if discovery["kad"]["status"] != "initialized" or discovery["kad"]["contactCount"] == 0:
            raise RuntimeError("fresh consumer profile did not initialize Kad contacts in SQLite")
        _wait_for_p2p_ports(process, log_path, min(60.0, network_timeout_seconds))
        report["checks"]["firstRun"] = {
            "freshProfile": metadata_path.is_file(),
            "apiKeyCreated": bool(api_key),
            "p2pBindIpEmpty": not bool(daemon_settings.get("p2pBindIp")),
            "p2pBindInterfaceEmpty": not bool(daemon_settings.get("p2pBindInterface")),
            "tcpPortClaimed": _port_is_claimed(ED2K_PORT),
            "udpPortClaimed": _port_is_claimed(KAD_PORT, udp=True),
            "autoConnectDefault": True,
            "upnpDefaultEnabled": True,
            "upnpBestEffort": True,
            "serverMetDownloadedAndImported": True,
            "serverCount": server_count,
            "discovery": discovery,
        }

        workflow = ConsumerNetworkWorkflow(
            search_term=search_term,
            transfer_name=str(transfer["name"]),
            transfer_hash=str(transfer["hash"]),
            transfer_size=int(transfer["size"]),
            network_timeout_seconds=network_timeout_seconds,
            transfer_timeout_seconds=transfer_timeout_seconds,
            complete_transfer=complete_transfer,
            max_transfer_bytes=max_transfer_bytes,
            shared_root_path=str(fixture_root.resolve()),
            shared_files=shared_fixtures,
        )
        network_proof = run_webui_live_proof(
            base_url=base_url,
            api_key=api_key,
            report_path=report_dir / "network-workflow-webui.json",
            steady_seconds=3.0,
            tab_wait_seconds=0.4,
            timeout_seconds=max(60.0, network_timeout_seconds),
            max_main_thread_busy_ratio=0.25,
            navigation_only=False,
            verify_stale_key_recovery=True,
            consumer_workflow=workflow,
            shutdown_after_proof=True,
        )
        report["checks"]["networkWorkflowWebui"] = network_proof
        shutdown_requested = bool(
            network_proof.get("checks", {}).get("shutdown", {}).get("ok")
        )
        if shutdown_requested:
            try:
                _wait_for_clean_exit(process)
                report["checks"]["networkCleanShutdown"] = True
            except RuntimeError:
                report["checks"]["networkCleanShutdown"] = False
                _stop_process(process)
            process = None
            if log_handle is not None:
                log_handle.close()
                log_handle = None
        if network_proof.get("status") != "passed":
            raise RuntimeError("rendered consumer network workflow failed")
        if not shutdown_requested:
            raise RuntimeError("first-run WebUI proof did not request package shutdown")
        if not report["checks"]["networkCleanShutdown"]:
            raise RuntimeError("hosted package did not exit after network WebUI shutdown")

        workflow_check = network_proof.get("checks", {}).get("consumerNetworkWorkflow", {})
        transfer_check = workflow_check.get("transfer", {}) if isinstance(workflow_check, dict) else {}
        sharing_check = workflow_check.get("sharing", {}) if isinstance(workflow_check, dict) else {}
        if not isinstance(sharing_check, dict) or sharing_check.get("ok") is not True:
            raise RuntimeError("rendered consumer sharing and network publish proof failed")
        report["checks"]["sharing"] = sharing_check
        if complete_transfer:
            delivered = incoming_dir / str(transfer["name"])
            if (
                not delivered.is_file()
                or delivered.stat().st_size != int(transfer["size"])
                or sha256_file(delivered) != str(transfer["sha256"])
            ):
                raise RuntimeError("completed consumer download failed exact size/SHA-256 verification")
            report["checks"]["download"] = {
                "triggered": bool(transfer_check.get("triggeredFromRenderedSearchResult")),
                "identityVerified": bool(transfer_check.get("identityVerified")),
                "delivered": True,
                "sizeVerified": True,
                "sha256Verified": True,
            }
        else:
            report["checks"]["download"] = {
                "triggered": bool(transfer_check.get("triggeredFromRenderedSearchResult")),
                "identityVerified": bool(transfer_check.get("identityVerified")),
                "networkActivityRequired": True,
                "networkActivityObserved": bool(transfer_check.get("networkActivityObserved")),
                "stoppedAfterObservation": bool(transfer_check.get("stoppedFlag")),
                "deletedAfterStop": bool(transfer_check.get("deletedAfterStop")),
            }

        process, log_handle = _start_daemon(
            executable,
            launch_cwd=launch_cwd,
            log_path=log_path,
        )
        restarted_api_key = _wait_for_profile(settings_path, process, log_path)
        if restarted_api_key != api_key:
            raise RuntimeError("default-profile API key changed across restart")
        _wait_for_rest(base_url, api_key, process, log_path)
        persistence = _persistence_snapshot(base_url, api_key, transfer_check["downloadId"],
                                            expected_hash=str(transfer["hash"]))
        shared_persistence = _shared_persistence_snapshot(base_url, api_key, shared_fixtures)
        if persistence["searchCount"] < 3:
            raise RuntimeError("search state did not persist across restart")
        if complete_transfer:
            if not persistence["downloadPresent"] or not persistence["downloadCompleted"]:
                raise RuntimeError("completed download state did not persist across restart")
        elif persistence["downloadCount"] != 0:
            raise RuntimeError("WebUI-deleted transfer queue was not empty after restart")
        second_proof = run_webui_live_proof(
            base_url=base_url,
            api_key=api_key,
            report_path=report_dir / "restart-webui.json",
            steady_seconds=3.0,
            tab_wait_seconds=0.4,
            timeout_seconds=60.0,
            max_main_thread_busy_ratio=0.25,
            navigation_only=True,
            verify_stale_key_recovery=False,
            shutdown_after_proof=True,
        )
        report["checks"]["persistence"] = {
            **persistence,
            "apiKeyStable": True,
            "sharing": shared_persistence,
            "renderedWebui": second_proof,
        }
        if second_proof.get("status") != "passed":
            raise RuntimeError("restart rendered consumer workflow failed")
        _wait_for_clean_exit(process)
        process = None
        report["checks"]["cleanShutdown"] = {
            "firstRun": True,
            "networkWorkflow": bool(report["checks"]["networkCleanShutdown"]),
            "persistence": True,
        }
        report["status"] = "passed"
    except Exception as exc:  # noqa: BLE001 - retain bounded failure evidence
        report["status"] = "failed"
        report["error"] = {
            "type": type(exc).__name__,
            "message": sanitize_report_text(
                str(exc) or repr(exc),
                (
                    search_term,
                    str(transfer.get("name") or ""),
                    str(transfer.get("hash") or ""),
                    str(fixture_root),
                    *(fixture.name for fixture in shared_fixtures),
                ),
            ),
        }
    finally:
        if process is not None:
            _stop_process(process)
        if log_handle is not None:
            log_handle.close()
        report["finishedUtc"] = datetime.now(UTC).isoformat()
        persist_consumer_report(report_path, report)
    return report


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--release-zip", type=Path, required=True)
    parser.add_argument("--inputs", type=Path, required=True)
    parser.add_argument("--search-term", required=True)
    parser.add_argument("--max-transfer-bytes", type=int, default=DEFAULT_MAX_TRANSFER_BYTES)
    parser.add_argument("--max-completion-bytes", type=int, default=DEFAULT_MAX_COMPLETION_BYTES)
    parser.add_argument("--complete-transfer", action="store_true")
    parser.add_argument(
        "--replace-running-profile-settings",
        type=Path,
        help="Gracefully suspend an idle port-owning daemon and restore it after the isolated proof.",
    )
    parser.add_argument(
        "--restore-operator-executable",
        type=Path,
        help="Restore this executable when the operator daemon was already stopped before the proof.",
    )
    parser.add_argument("--network-timeout-seconds", type=float, default=DEFAULT_NETWORK_TIMEOUT_SECONDS)
    parser.add_argument("--transfer-timeout-seconds", type=float, default=DEFAULT_TRANSFER_TIMEOUT_SECONDS)
    return parser


def run(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.restore_operator_executable is not None and args.replace_running_profile_settings is None:
        raise RuntimeError("--restore-operator-executable requires --replace-running-profile-settings")
    suspended: SuspendedDaemon | None = None
    if args.replace_running_profile_settings is not None:
        settings_path = args.replace_running_profile_settings.resolve()
        claimed = any(
            _port_is_claimed(port, udp=udp)
            for port, udp in ((REST_PORT, False), (ED2K_PORT, False), (KAD_PORT, True))
        )
        if claimed:
            suspended = _suspend_existing_daemon(settings_path)
        elif args.restore_operator_executable is not None:
            suspended = SuspendedDaemon(
                executable=args.restore_operator_executable.resolve(),
                settings_path=settings_path,
                api_key=profile_settings_api_key(settings_path),
                graceful_shutdown=False,
            )
        else:
            raise RuntimeError("no running operator daemon was available to suspend")
    report: dict[str, Any] | None = None
    run_error: Exception | None = None
    restore_error: Exception | None = None
    restored_pid = 0
    try:
        report = run_consumer_live(
            release_zip=args.release_zip.resolve(),
            inputs_path=args.inputs.resolve(),
            search_term=str(args.search_term).strip(),
            max_transfer_bytes=int(args.max_transfer_bytes),
            max_completion_bytes=int(args.max_completion_bytes),
            complete_transfer=bool(args.complete_transfer),
            network_timeout_seconds=float(args.network_timeout_seconds),
            transfer_timeout_seconds=float(args.transfer_timeout_seconds),
        )
    except Exception as exc:  # noqa: BLE001 - restore the operator before propagating
        run_error = exc
    finally:
        if suspended is not None:
            try:
                restored_pid = _restore_existing_daemon(suspended)
            except Exception as exc:  # noqa: BLE001 - restoration is part of the gate
                restore_error = exc
    if run_error is not None:
        if restore_error is not None:
            raise RuntimeError(
                "consumer proof failed and the operator daemon could not be restored: "
                f"{sanitize_report_text(str(restore_error) or repr(restore_error))}"
            ) from run_error
        raise run_error
    if report is None:
        raise RuntimeError("consumer proof did not return a report")
    if suspended is not None:
        report["operatorDaemonRestored"] = restore_error is None
        if restored_pid:
            report["operatorDaemonPid"] = restored_pid
        report["operatorDaemonGracefulShutdown"] = suspended.graceful_shutdown
    if restore_error is not None:
        report["status"] = "failed"
        report["error"] = {
            "type": type(restore_error).__name__,
            "message": "operator daemon restore failed: "
            + sanitize_report_text(str(restore_error) or repr(restore_error)),
        }
    finalize_consumer_artifacts(report)
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if report.get("status") == "passed" else 1
