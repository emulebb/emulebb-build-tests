#!/usr/bin/env python3
"""Smoke local transfers, restart, resources and embedded WebUI from native artifacts.

This uses fresh, local-only, non-autoconnecting profiles on the native runner.
The default extracts packages. The explicit installed Linux mode exercises
the package manager in a disposable guest.
"""

from __future__ import annotations

import argparse
import gc
import hashlib
import ipaddress
import json
import os
import platform
import re
import shutil
import signal
import socket
import sqlite3
import stat
import struct
import subprocess
import sys
import tempfile
import tarfile
import time
import urllib.error
import urllib.request
import zipfile
from contextlib import ExitStack, closing, contextmanager, suppress
from collections import deque
from contextvars import ContextVar
from pathlib import Path, PurePosixPath
from typing import Any, Callable, NamedTuple, TextIO

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from emule_test_harness import release_imports, rust_client, rust_metadata  # noqa: E402
from emule_test_harness.rust_rest_contract import verified_partial_snapshot as _partial_snapshot
from emule_test_harness.release_profile_selection import MARKER, ProfileLaunch, ProfileSelection
from emule_test_harness.rust_rest_contract import iter_library_locations, iter_library_roots, settings_patch
from emule_test_harness.build_provenance import require_clean_git_source  # noqa: E402
from emule_test_harness.rust_local_ed2k import (  # noqa: E402
    canonical_download_id,
    ed2k_link_with_source,
    file_sha256,
    PayloadProgress,
    publish_shared_tree,
    require_download_id,
    RustRestFailure,
    WaitDeadlineExceeded,
    wait_for,
)
from emule_test_harness import rust_mobile_package  # noqa: E402
from emule_test_harness.rust_webui_live_proof import (  # noqa: E402
    FileLinkBrowserFailure, run_file_link_browser_proof, run_webui_live_proof, sanitize_report_text,
)
from emule_test_harness.scripted_actions import file_digests  # noqa: E402
from emule_test_harness.transfer_diagnostic_evidence import normalize_ed2k_hash  # noqa: E402

API_KEY = "native-package-smoke-secret-0001"
DAEMON_START_MARKER = "--- packaged daemon start ---"
HTTP_TIMEOUT_SECONDS = ContextVar("package_smoke_http_timeout_seconds", default=3)
USE_PACKAGE_PEER_TIMEOUT = ContextVar("package_smoke_use_package_peer_timeout", default=False)
WEBUI_TITLE = "eMuleBB WebUI"
TRANSFER_FILE_NAME = "eMuleBB.Native.Package.Transfer.bin"
TRANSFER_SIZE_BYTES = 12 * 1024 * 1024
PARTIAL_DOWNLOAD_LIMIT_BYTES_PER_SECOND = 512 * 1024
PARALLEL_DOWNLOAD_COUNT = 16
PARALLEL_PAYLOAD_BYTES = 4 * 1024 * 1024
PARALLEL_UPLOAD_LIMIT_BYTES_PER_SECOND = 64 * 1024
PARALLEL_START_ATTEMPTS = 5
PARALLEL_SOURCE_PROBE_LIMIT = 8
DOWNLOAD_SOURCE_STATES = {
    "downloading", "onqueue", "connected", "connecting", "waitcallback", "waitcallbackkad",
    "reqhashset", "noneededparts", "toomanyconns", "toomanyconnskad", "lowtolowip",
    "banned", "error", "none", "remotequeuefull", "remembered", "unknown",
}


class PortablePort(NamedTuple):
    target: str
    asset_platform: str
    application_arch: str
    guest_machines: tuple[str, ...]
    elf_bits: int
    elf_machine: int
    elf_os_abi: tuple[int, ...]
    interpreter: str
    abi_flags: tuple[int, int] = (0, 0)
    byte_order: str = "little"


PORTABLE_PORTS = {
    ("linux", "riscv64"): PortablePort(
        "riscv64gc-unknown-linux-gnu", "linux-riscv64-gnu", "riscv64", ("riscv64",),
        64, 243, (0, 3), "/lib/ld-linux-riscv64-lp64d.so.1", (0x6, 0x4)),
    ("linux", "armv7"): PortablePort(
        "armv7-unknown-linux-gnueabihf", "linux-armv7-gnu", "arm", ("armv7l",),
        32, 40, (0, 3), "/lib/ld-linux-armhf.so.3", (0xFF000600, 0x05000400)),
    ("linux", "i686"): PortablePort(
        "i686-unknown-linux-gnu", "linux-i686-gnu", "x86", ("i386", "i486", "i586", "i686"),
        32, 3, (0, 3), "/lib/ld-linux.so.2"),
    ("linux", "ppc64le"): PortablePort(
        "powerpc64le-unknown-linux-gnu", "linux-ppc64le-gnu", "powerpc64", ("ppc64le",),
        64, 21, (0, 3), "/lib64/ld64.so.2", (0x3, 0x2)),
    ("linux", "s390x"): PortablePort(
        "s390x-unknown-linux-gnu", "linux-s390x-gnu", "s390x", ("s390x",),
        64, 22, (0, 3), "/lib/ld64.so.1", byte_order="big"),
    ("linux", "loong64"): PortablePort(
        "loongarch64-unknown-linux-gnu", "linux-loong64-gnu", "loongarch64", ("loongarch64",),
        64, 258, (0, 3), "/lib64/ld-linux-loongarch-lp64d.so.1", (0x7, 0x3)),
    ("freebsd", "x64"): PortablePort(
        "x86_64-unknown-freebsd", "freebsd-x64", "x64", ("amd64",),
        64, 62, (9,), "/libexec/ld-elf.so.1"),
    ("freebsd", "arm64"): PortablePort(
        "aarch64-unknown-freebsd", "freebsd-arm64", "arm64", ("aarch64", "arm64"),
        64, 183, (9,), "/libexec/ld-elf.so.1"),
}
PORTABLE_APP_ARCHES = {port.application_arch for port in PORTABLE_PORTS.values()}

# Keep desktop assets separate from the CLI's alternate portable archive routes.
_APPIMAGE_PORTS = {
    "x86_64": PortablePort("x86_64-unknown-linux-gnu", "linux-x86_64", "x64", ("x86_64",),
                           64, 62, (0, 3), "/lib64/ld-linux-x86-64.so.2"),
    "aarch64": PortablePort("aarch64-unknown-linux-gnu", "linux-aarch64", "arm64", ("aarch64",),
                            64, 183, (0, 3), "/lib/ld-linux-aarch64.so.1"),
}

PANEL_ROUTES = {
    "overview": "/api/v1/status",
    "downloads": "/api/v1/downloads",
    "search": "/api/v1/searches",
    "sharing": "/api/v1/library/scan",
    "library": "/api/v1/library/files",
    "uploads": "/api/v1/uploads",
    "network": "/api/v1/network",
    "servers": "/api/v1/servers",
    "kad": "/api/v1/kad",
    "categories": "/api/v1/categories",
    "friends": "/api/v1/friends",
    "settings": "/api/v1/settings",
    "diagnostics": "/api/v1/diagnostics",
    "logs": "/api/v1/logs?limit=20",
}


@contextmanager
def _temporary_root(*, directory: Path | None = None):
    path = Path(tempfile.mkdtemp(prefix="emulebb-rust-package-smoke-", dir=directory))
    try:
        yield path
    finally:
        # The direct transfer intentionally crosses MAX_PATH on Windows.
        cleanup_path = path
        if os.name == "nt":
            from emule_test_harness.rust_shared_library_storage import filesystem_path

            cleanup_path = Path(filesystem_path(path))
        last_error = None
        for _ in range(10):
            try:
                gc.collect()
                shutil.rmtree(cleanup_path)
                break
            except FileNotFoundError:
                break
            except PermissionError as exc:
                last_error = exc
                time.sleep(1)
        else:
            if last_error is not None:
                raise last_error


def _webui_asset_paths(html: str) -> list[str]:
    """Return root-relative asset paths from Vite's relative or rooted output."""

    assets = re.findall(r'(?:src|href)="((?:\./|/)?assets/[^"]+)"', html)
    return ["/" + asset.removeprefix("./").removeprefix("/") for asset in assets]


def _local_p2p_ip() -> str:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        probe.connect(("192.0.2.1", 9))
        address = str(probe.getsockname()[0])
    parsed = ipaddress.IPv4Address(address)
    if parsed.is_loopback or parsed.is_link_local or parsed.is_unspecified:
        raise RuntimeError(f"native package smoke requires a usable local IPv4 interface, got {address}")
    return address


def _probe_linux_interface_pinning() -> None:
    """Check the daemon's required socket capability before starting peers.

    QEMU user-mode does not translate every socket option. A successful ELF
    launch therefore cannot establish that the network runtime is executable.
    """
    if sys.platform != "linux":
        return
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        probe.bind(("127.0.0.1", 0))
        try:
            # Linux UAPI SO_BINDTOIFINDEX = 62 on the supported x64/ARM64 ABIs.
            probe.setsockopt(socket.SOL_SOCKET, getattr(socket, "SO_BINDTOIFINDEX", 62),
                             socket.if_nametoindex("lo"))
        except OSError as error:
            raise RuntimeError(
                "Linux runtime cannot apply required SO_BINDTOIFINDEX interface pinning: "
                f"{error}. User-mode emulation may lack this socket option; "
                "run the packaged lifecycle on a native runner or a full-system VM. "
                "This is a failed runtime check, not passing platform coverage."
            ) from error


def _available_port(host: str = "127.0.0.1", socket_type: int = socket.SOCK_STREAM) -> int:
    with socket.socket(socket.AF_INET, socket_type) as listener:
        listener.bind((host, 0))
        return int(listener.getsockname()[1])


def _available_unique_port(
    reserved: set[int],
    *,
    host: str = "127.0.0.1",
    socket_type: int = socket.SOCK_STREAM,
) -> int:
    while True:
        port = _available_port(host, socket_type)
        if port not in reserved:
            reserved.add(port)
            return port


def _reserve_runtime_server_endpoint(reserved_ports: set[int], p2p_ip: str) -> str:
    # This unused local endpoint starts the peer runtime. Match its interface to
    # the P2P source bind so Windows can make the attempt without WSAEADDRNOTAVAIL.
    host = "127.0.0.1" if sys.platform.startswith(("dragonfly", "freebsd", "netbsd", "openbsd")) else p2p_ip
    return f"{host}:{_available_unique_port(reserved_ports, host=host)}"


def _write_profile(
    profile: Path,
    *,
    rust_repo: Path,
    incoming: Path,
    rest_port: int,
    ed2k_port: int,
    kad_port: int,
    runtime_server_endpoint: str,
    p2p_ip: str,
    openapi_contract: Path | None = None,
    historical_schema: int | None = None,
) -> None:
    settings = {
        'storage.incomingDirectory': str(incoming),
        'network.autoConnect': False,
        'network.kadEnabled': False,
        'network.p2p.tcpPort': ed2k_port,
        'network.p2p.udpPort': kad_port,
        'network.nat.enabled': False,
        'sharing.scanOnStartup': False,
        'network.servers.reconnectIntervalSeconds': 60,
    }
    if not USE_PACKAGE_PEER_TIMEOUT.get():
        settings['network.connections.connectTimeoutSeconds'] = 10
    # An explicit bind requires interface pinning. Use normal OS routing on BSD
    # targets where explicit pinning is unavailable.
    use_system_route = sys.platform.startswith(('dragonfly', 'freebsd', 'netbsd', 'openbsd'))
    if not use_system_route:
        settings['network.p2p.bindIp'] = p2p_ip
    rust_client.write_rust_profile(
        profile,
        rust_repo=rust_repo,
        rest_addr='127.0.0.1',
        rest_port=rest_port,
        api_key=API_KEY,
        server_endpoint=runtime_server_endpoint,
        replace_servers=True,
        local_only_discovery=True,
        use_system_route=use_system_route,
        settings=settings,
        **({"historical_schema": historical_schema} if historical_schema is not None else {}),
        **({"openapi_contract": openapi_contract} if openapi_contract else {}),
    )


def _start_daemon(binary: Path, profile: Path, log_path: Path, *,
                  log_delivery: bool = False, app_run: Path | None = None,
                  launch: ProfileLaunch | None = None) -> tuple[subprocess.Popen[str], TextIO]:
    env = {}
    if app_run is not None and launch is None:
        # WHY: the desktop launcher probes a fixed browser port if it finds xdg-open.
        # Only dirname is needed to resolve the extracted app. Keep the probe off
        # unrelated local services and bind the daemon's dynamic symbols at startup.
        dirname = shutil.which("dirname", path=os.defpath)
        if not dirname:
            raise RuntimeError("AppRun requires the system dirname command")
        commands = Path(tempfile.mkdtemp(prefix="appimage-tools-", dir=profile.parent))
        (commands / "dirname").symlink_to(dirname)
        env.update(PATH=str(commands), XDG_CONFIG_HOME=str(commands), LD_BIND_NOW="1")
    log = log_path.open("a", encoding="utf-8")
    log_filter = "warn,emulebb_core::network_api=info,emulebb_core::download_preparation=trace,transfer_persistence=info"
    if log_delivery:
        log_filter += ",emulebb_ed2k::ed2k_transfer::deliver=debug"
    try:
        log.write(DAEMON_START_MARKER + "\n")
        log.flush()
        process = subprocess.Popen(
            launch.command if launch else [str(app_run or binary), "--profile", str(profile)],
            cwd=launch.cwd if launch else None,
            stdout=log,
            stderr=subprocess.STDOUT,
            # Keep network startup stages and the local admission details needed
            # to explain a source that stays remembered throughout the transfer.
            env={**(launch.env if launch else os.environ), **env, "RUST_LOG": log_filter},
            start_new_session=app_run is not None,
            text=True,
        )
    except Exception:
        log.close()
        raise
    return process, log


def _wait_for_rest(base_url: str, process: subprocess.Popen[str], log_path: Path) -> dict[str, object]:
    def probe() -> dict[str, object] | None:
        if process.poll() is not None:
            tail = log_path.read_text(encoding="utf-8", errors="replace")[-3000:]
            raise RuntimeError(f"packaged daemon exited {process.returncode}: {tail}")
        try:
            return request_json(base_url, "GET", "/api/v1/app", API_KEY)
        except (OSError, urllib.error.URLError, RuntimeError):
            return None

    return wait_for(
        probe,
        timeout_seconds=90.0,
        interval_seconds=0.5,
        description="packaged daemon REST readiness",
    )


def _graceful_shutdown(base_url: str, process: subprocess.Popen[str]) -> None:
    request_json(
        base_url,
        "POST",
        "/api/v1/app/shutdown",
        API_KEY,
        {"confirmShutdown": True},
    )
    process.wait(timeout=30)
    if process.returncode != 0:
        error = RuntimeError(f"packaged daemon exited {process.returncode} after REST shutdown")
        error.shutdown_stage = "process-exit"
        raise error


def _stop_process(process: subprocess.Popen[str] | None) -> None:
    if process is None or process.poll() is not None:
        return
    rust_client.stop_process_tree(process)


def _shutdown_or_stop(base_url: str, process: subprocess.Popen[str] | None, *,
                      on_failure: Callable[[str, int | None, Exception | None], None] | None = None) -> None:
    if process is None:
        return
    code = process.poll()
    if code is not None:
        if code != 0 and on_failure is not None:
            on_failure("already-exited", code, None)
        return
    try:
        _graceful_shutdown(base_url, process)
    except Exception as error:
        try:
            if on_failure is not None:
                stage = getattr(error, "shutdown_stage", "graceful-shutdown")
                if isinstance(error, subprocess.TimeoutExpired):
                    stage = "wait-for-exit"
                elif isinstance(error, RustRestFailure):
                    stage = "rest-shutdown"
                on_failure(stage, process.poll(), error)
        finally:
            _stop_process(process)


def _write_transfer_payload(path: Path, size_bytes: int = TRANSFER_SIZE_BYTES, *, identity: bytes = b"") -> dict[str, object]:
    path.parent.mkdir(parents=True, exist_ok=True)
    # WHY: a repeating payload compresses into one burst and cannot establish a
    # reliable partial checkpoint. SHAKE supplies deterministic incompressible bytes.
    path.write_bytes(hashlib.shake_256(b"emulebb-rust native package transfer smoke" + identity).digest(size_bytes))
    return {
        "name": path.name,
        "path": str(path),
        "sizeBytes": path.stat().st_size,
        "sha256": file_sha256(path),
    }


def _primary_transfer(root: Path, size_bytes: int = TRANSFER_SIZE_BYTES) -> tuple[dict, Path]:
    """Seed from a long Unicode Windows content path while keeping both profiles short."""
    shared = root / "shared"
    if os.name == "nt":
        from emule_test_harness.rust_shared_library_storage import filesystem_path, logical_path

        # Only the fixture writer needs a verbatim spelling. Give REST the normal operator path.
        segment = "\u8cc7\u6599-\u00dc-" + "d" * 62
        shared = logical_path(shared).joinpath(*([segment] * 4))
        path = Path(filesystem_path(shared / TRANSFER_FILE_NAME))
    else:
        path = shared / TRANSFER_FILE_NAME
    return _write_transfer_payload(path, size_bytes), shared


def _read_partial_snapshot(base_url: str, download_id: str, expected_hash: str, expected_size: int,
                           *, observation: dict | None = None) -> dict | None:
    """Read the fixed two-part smoke fixture through separate bounded resources."""
    download = request_json(base_url, "GET", f"/api/v1/downloads/{download_id}", API_KEY)
    if observation is not None:
        if (download.get("id") != download_id or download.get("hash") != expected_hash
                or type(download.get("sizeBytes")) is not int or download["sizeBytes"] != expected_size):
            raise RuntimeError("Packaged partial download identity changed")
        state = download.get("state")
        if state not in ("queued", "waiting-metadata", "downloading", "stopping", "stopped",
                         "verifying", "delivering", "completed", "removing", "failed"):
            state = "unknown"
        observation.update(state=state, partsTotal=None, presentBytes=None, verifiedBytes=None)
        # WHY: completion can retire the part rows. Report a missed checkpoint
        # from the admitted job itself before trying to read its part inventory.
        if state == "failed":
            observation["reason"] = "download-failed"
            return None
        if state == "completed" or download.get("payloadVerified") is True or download.get("completedAt") is not None:
            observation["reason"] = "missed-checkpoint"
            return None
    parts = _download_page(base_url, f"/api/v1/downloads/{download_id}/parts?limit=200")
    snapshot = _partial_snapshot({"download": download, "parts": parts}, download_id=download_id,
                                 expected_hash=expected_hash, expected_size=expected_size)
    if observation is not None:
        observation["partsTotal"] = len(parts)
        if all(type(part.get("presentBytes")) is int and 0 <= part["presentBytes"] <= part["sizeBytes"]
               and type(part.get("complete")) is bool and part.get("corrupted") is False for part in parts):
            observation.update(
                presentBytes=sum(part["presentBytes"] for part in parts),
                verifiedBytes=sum(part["sizeBytes"] for part in parts
                                  if part.get("complete") is True and part["presentBytes"] == part["sizeBytes"]),
            )
    return snapshot


def _wait_for_verified_partial(base_url: str, download_id: str, expected_hash: str,
                               expected_size: int, *, stopped: bool = False) -> dict:
    progress = PayloadProgress(expected_size)
    observation = {"phase": "verified-partial-stop" if stopped else "verified-partial",
                   "state": "unavailable", "samples": 0}

    def probe():
        snapshot = _read_partial_snapshot(base_url, download_id, expected_hash, expected_size, observation=observation)
        observation["samples"] += 1
        if "reason" in observation:
            raise RuntimeError("Packaged download cannot reach a partial checkpoint")
        progress.observe(observation)
        return snapshot if snapshot and (not stopped or (snapshot["intent"] == "stopped"
                                              and snapshot["state"] == "stopped")) else None

    # WHY: a slow guest can still be filling its first part after 90 seconds.
    # Progress buys another idle window, but must never delay a requested stop.
    try:
        return wait_for(probe, timeout_seconds=90.0, interval_seconds=0.1,
                        description="packaged verified partial download" + (" stop" if stopped else ""),
                        retry_exceptions=(OSError, RustRestFailure),
                        extend_seconds=None if stopped else progress.credited_seconds)
    except (RuntimeError, ValueError) as error:
        elapsed = time.monotonic() - progress.started
        timed_out = isinstance(error, WaitDeadlineExceeded)
        reason = "stop-timeout" if stopped else "stalled"
        observation.setdefault("reason", reason if timed_out else "invalid-probe")
        observation.update(elapsedSeconds=round(elapsed, 3), idleSeconds=round(elapsed - progress.credited_seconds(), 3),
                           highWater=progress.high_water)
        failure = (WaitDeadlineExceeded if timed_out else RuntimeError)(
            "Packaged partial checkpoint failed: " + json.dumps(observation, sort_keys=True))
        failure.package_smoke_diagnostics = observation
        raise failure from None


def _app_metadata(app: dict, expected_identity: dict[str, str] | None = None) -> dict:
    platforms = {"x64", "arm64"}
    expected_platform = expected_identity.get("platform") if expected_identity is not None else None
    if expected_platform in PORTABLE_APP_ARCHES:
        platforms.add(expected_platform)
    if (app.get("name") != "eMuleBB" or app.get("apiVersion") != "v1" or app.get("build") != "release"
            or not isinstance(app.get("version"), str) or not app["version"]
            or app.get("platform") not in platforms
            or not isinstance(app.get("lifecycle"), dict) or app["lifecycle"].get("state") != "running"):
        raise RuntimeError("Packaged REST must identify the running release app and CPU")
    result = {"appVersion": app["version"], "appBuild": app["build"], "appPlatform": app["platform"]}
    if expected_identity is not None:
        if any(app.get(key) != value for key, value in expected_identity.items()):
            raise RuntimeError("Packaged REST build identity does not match the selected package")
        result.update(appChannel=app["channel"], appSourceRevision=app["sourceRevision"])
    return result


def _verify_cli_identity(binary: Path, expected_identity: dict[str, str]) -> str:
    """Require the existing CLI version to identify the same package as REST."""
    result = subprocess.run([str(binary), "--version"], capture_output=True, text=True,
                            timeout=20, check=True)
    expected = (f"emulebb-rust {expected_identity['version']} ({expected_identity['channel']}; "
                f"{expected_identity['platform']}; {expected_identity['sourceRevision']})")
    if result.stdout.strip() != expected:
        raise RuntimeError("Packaged CLI build identity does not match the selected package")
    return result.stdout.strip()


def _resolved_delivery_path(path: str | Path) -> Path:
    resolved = Path(path).resolve()
    # Normalize verbatim drive and UNC prefixes for fixture-path comparison.
    # The package proof opens the delivered file by its exact recorded path.
    drive = resolved.drive
    if drive.startswith("\\\\?\\UNC\\"):
        return Path("\\\\" + str(resolved)[8:])
    if drive.startswith("\\\\?\\") and len(drive) == 6 and drive.endswith(":"):
        return Path(str(resolved)[4:])
    return resolved


def _observe_download_progress(download: dict, expected_hash: str, progress: PayloadProgress) -> None:
    """Credit whole payload bytes from a matching detail or list row's bounded fraction."""
    fraction = download.get("progress")
    if (download.get("state") != "failed" and download.get("hash") == expected_hash
            and type(download.get("sizeBytes")) is int
            and download["sizeBytes"] == progress.size
            and type(fraction) in (float, int) and 0 <= fraction <= 1):
        progress.observe({"presentBytes": int(fraction * progress.size)})


def _wait_for_download_delivery(
    base_url: str,
    download_id: str,
    expected_hash: str,
    *,
    incoming: Path,
    expected_size: int,
    expected_sha256: str,
) -> dict[str, object]:
    progress = PayloadProgress(expected_size)
    observations: deque = deque(maxlen=20)

    last_observation: dict[str, object] = {}

    def probe() -> dict[str, object] | None:
        # Completion remains a durable job; its delivery path and the complete
        # library location must agree on the actual delivered bytes.
        download = request_json(base_url, "GET", f"/api/v1/downloads/{download_id}", API_KEY)
        delivery = download.get("delivery")
        last_observation.clear()
        last_observation.update(state=download.get("state"), payloadVerified=download.get("payloadVerified"),
                                completedAt=download.get("completedAt"), delivery=delivery)
        if (download.get("id") != download_id or download.get("hash") != expected_hash):
            raise RuntimeError("Packaged download identity changed before delivery")
        _observe_download_progress(download, expected_hash, progress)
        if (download.get("state") != "completed" or download.get("payloadVerified") is not True
                or not isinstance(download.get("completedAt"), int)
                or not isinstance(delivery, dict) or delivery.get("state") != "delivered"
                or delivery.get("ownership") not in ("owned", "unowned")):
            return None
        delivered_value = delivery.get("path")
        if not isinstance(delivered_value, str) or not delivered_value:
            return None
        display_path = delivery.get("displayPath")
        if not isinstance(display_path, str) or not display_path:
            raise RuntimeError("Packaged delivery has no display path for the selected file")
        try:
            library_file = request_json(base_url, "GET", f"/api/v1/library/files/{expected_hash}", API_KEY)
        except RustRestFailure as error:
            if error.status == 404:
                last_observation["libraryFile"] = "missing"
                return None
            raise
        delivered_path = _resolved_delivery_path(delivered_value)
        locations = iter_library_locations(
            lambda path: request_document(base_url, "GET", "/api/v1" + path, API_KEY), expected_hash
        )
        registered = any(
            location["present"] and location["path"] is not None
            and _resolved_delivery_path(location["path"]) == delivered_path
            for location in locations
        )
        observations.append(
            {
                "present": library_file.get("present"),
                "sizeBytes": library_file.get("sizeBytes"),
                "deliveredLocationPresent": registered,
            }
        )
        last_observation["libraryFile"] = observations[-1]
        if (
            library_file.get("hash") != expected_hash
            or library_file.get("present") is not True
            or library_file.get("sizeBytes") != expected_size
            or not registered
        ):
            return None
        delivered = Path(str(delivered_value))
        if not delivered.is_file():
            last_observation["deliveredFile"] = "missing"
            return None
        if delivered_path.parent != _resolved_delivery_path(incoming):
            raise RuntimeError(f"packaged download was delivered outside the configured incoming directory: {delivered}")
        delivered_sha256 = file_sha256(delivered)
        if delivered.stat().st_size != expected_size or delivered_sha256 != expected_sha256:
            raise RuntimeError("packaged download delivered bytes do not match the shared payload")
        return {
            "id": download_id,
            "hash": expected_hash,
            "state": "completed",
            "completedBytes": expected_size,
            "sharedFileRegistered": True,
            "deliveredPathWithinIncoming": True,
            "deliveredSha256": delivered_sha256,
            "deliveryOwnership": delivery["ownership"],
            "observations": list(observations),
        }

    try:
        return wait_for(
            probe,
            timeout_seconds=120.0,
            extend_seconds=progress.credited_seconds,
            interval_seconds=0.5,
            description=f"packaged local download {download_id} delivery",
        )
    except RuntimeError as error:
        try:
            downloads = _download_page(base_url, "/api/v1/downloads?view=all")
            detail = json.dumps(downloads, sort_keys=True)[-16000:]
        except Exception as snapshot_error:
            detail = str(snapshot_error)
        raise RuntimeError(f"{error}; delivery: {last_observation!r}; final download state: {detail}") from error


def _request(
    url: str,
    *,
    api_key: str | None = None,
    method: str = "GET",
    json_body: dict[str, object] | None = None,
    expected_statuses: tuple[int, ...] | None = None,
    timeout_seconds: float | None = None,
) -> bytes:
    headers = {"X-API-Key": api_key} if api_key else {}
    body = None
    if json_body is not None:
        body = json.dumps(json_body).encode("utf-8")
        headers["Content-Type"] = "application/json"
    request = urllib.request.Request(url, data=body, headers=headers, method=method)
    try:
        timeout = HTTP_TIMEOUT_SECONDS.get() if timeout_seconds is None else timeout_seconds
        with urllib.request.urlopen(request, timeout=timeout) as response:
            accepted = expected_statuses or ((200,) if method == "GET" else (200, 201, 202))
            if response.status not in accepted:
                raise RuntimeError(f"unexpected HTTP {response.status} from {url}")
            return response.read()
    except urllib.error.HTTPError as error:
        detail = error.read(8192).decode("utf-8", errors="replace")
        failure = RustRestFailure(f"{method} {url}: HTTP {error.code}", status=error.code, detail=detail)
        code = failure.response_error.get("code")
        failure.add_note(f"API error code={code[:128] if isinstance(code, str) else None!r}")
        raise failure from error


def request_document(base_url: str, method: str, path: str, api_key: str, body: dict | None = None,
                     *, expected_statuses: tuple[int, ...] | None = None,
                     timeout_seconds: float | None = None) -> dict:
    """Use this smoke's HTTP transport and require the current REST envelope."""
    document = json.loads(_request(base_url + path, method=method, api_key=api_key, json_body=body,
                                   expected_statuses=expected_statuses, timeout_seconds=timeout_seconds))
    if (not isinstance(document, dict) or not isinstance(document.get("data"), (dict, list))
            or not isinstance(document.get("meta"), dict) or document["meta"].get("apiVersion") != "v1"):
        raise RuntimeError("Packaged REST must return the current v1 data/meta envelope")
    return document


def request_json(base_url: str, method: str, path: str, api_key: str, body: dict | None = None,
                 *, expected_statuses: tuple[int, ...] | None = None) -> dict:
    """Read this smoke's object data while retaining envelope checks."""
    data = request_document(base_url, method, path, api_key, body,
                            expected_statuses=expected_statuses)["data"]
    if not isinstance(data, dict):
        raise RuntimeError("Packaged REST object requires the current v1 data/meta envelope")
    return data


def _download_page(base_url: str, path: str) -> list[dict]:
    document = json.loads(_request(base_url + path, api_key=API_KEY))
    rows, meta = document.get("data"), document.get("meta")
    if (not isinstance(rows, list) or not isinstance(meta, dict) or meta.get("apiVersion") != "v1"
            or meta.get("hasMore") is not False or meta.get("nextCursor") is not None):
        raise RuntimeError("Packaged download page did not settle")
    return rows


def _download_action(base_url: str, operation: str, download_id: str) -> str:
    document = json.loads(_request(base_url + f"/api/v1/downloads/{operation}", method="POST",
                                   api_key=API_KEY, json_body={"ids": [download_id]},
                                   expected_statuses=(207,)))
    rows = document.get("data")
    if (not isinstance(document.get("meta"), dict) or document["meta"].get("apiVersion") != "v1"
            or not isinstance(rows, list) or len(rows) != 1 or not isinstance(rows[0], dict)
            or rows[0].get("id") != download_id or rows[0].get("status") not in ("accepted", "unchanged")
            or rows[0].get("httpStatus") not in (200, 202) or "error" in rows[0]
            or (rows[0]["status"] == "unchanged" and rows[0]["httpStatus"] != 200)):
        raise RuntimeError(f"Packaged download {operation} failed for job {download_id}: {document}")
    return rows[0]["status"]


class _StoppedRename(NamedTuple):
    """Local GNU diagnostic only. Keep a new peer report distinct from the stopped job's history."""

    url: str
    job: str
    file_hash: str
    incoming: Path
    seeder: tuple[str, int]

    def detail(self, *, completed: bool = False) -> dict:
        editable = not completed
        row = request_json(self.url, "GET", f"/api/v1/downloads/{self.job}", API_KEY)
        if ((row["id"], row["hash"], row["sizeBytes"], row["category"], row["name"], row["sanitizedName"]) != (
                self.job, self.file_hash, TRANSFER_SIZE_BYTES, None, "Chosen?.bin", "Chosen_.bin")
                or row["nameEditable"] is not editable
                or row["state"] != ("completed" if completed else "stopped")
                or (not completed and row["intent"] != "stopped")):
            raise RuntimeError("Stopped rename did not preserve the expected job and filename")
        return row

    def edit(self) -> None:
        response = _request(self.url + f"/api/v1/downloads/{self.job}", method="PATCH", api_key=API_KEY,
                            json_body={"expectedName": TRANSFER_FILE_NAME, "name": "Chosen?.bin"},
                            expected_statuses=(204,))
        if response:
            raise RuntimeError("Expected an empty rename response")
        self.detail()
        self.incoming.mkdir(parents=True, exist_ok=True)
        with (self.incoming / "Chosen_.bin").open("xb") as stream:
            stream.write(b"occupied")

    def reports(self) -> int:
        rows = _download_page(self.url, f"/api/v1/downloads/{self.job}/sources?limit=16")
        matches = [row for row in rows if (row["address"], row["port"]) == self.seeder]
        if len(matches) != 1 or matches[0]["reportedFileNamesHasMore"] is not False:
            raise RuntimeError("Expected one isolated seeder with an untruncated name history")
        return sum(item["origin"] == "peer" and item["rawName"] == TRANSFER_FILE_NAME
                   for item in matches[0]["reportedFileNames"])

    def wait_for_new_report(self, before: int) -> int:
        def observe():
            count = self.reports()
            return count if count > before else None

        return wait_for(observe, timeout_seconds=120, interval_seconds=0.25, retry_exceptions=(),
                        description="a new filename report from the original seeder after restart")

    def check_delivery(self) -> None:
        try:
            _request(self.url + f"/api/v1/downloads/{self.job}", method="PATCH", api_key=API_KEY,
                     json_body={"expectedName": "Chosen?.bin", "name": "Late.bin"}, expected_statuses=(204,))
        except RustRestFailure as error:
            if error.status != 409 or error.response_error.get("code") != "DOWNLOAD_CONFLICT":
                raise
        else:
            raise RuntimeError("A completed job accepted a rename")
        row = self.detail(completed=True)
        with (self.incoming / "Chosen_.bin").open("rb") as stream:
            occupied = stream.read(9)
        if (occupied != b"occupied"
                or _resolved_delivery_path(row["delivery"]["path"]) != _resolved_delivery_path(self.incoming / "Chosen__01.bin")):
            raise RuntimeError("Delivery did not respect the occupied sanitized filename")


def _admit_direct_download(base_url: str, link: str, ed2k_hash: str) -> str:
    body = {"source": {"type": "ed2k-link", "link": link}, "intent": "started"}
    return _create_download_job(base_url, body, file_hash=ed2k_hash, attempts=[])


def _reject_offline_profile_writers(binary: Path, profile: Path, base_url: str,
                                    temp_root: Path) -> list[dict[str, object]]:
    """Probe the live owner's CLI boundary with valid, disposable offline inputs."""
    from emule_test_harness.emule_profile_export import ExportJob
    from emule_test_harness.profile_exchange import write_exchange
    from emule_test_harness.profile_import_audit import create_import_fixture

    fixture = temp_root / "ownership-import"
    create_import_fixture(fixture, output_root=temp_root)
    # Export only hashes so this ownership probe needs no source-path mapping.
    hashes = fixture / "hashes"
    hashes.mkdir()
    for name in ("known.met", "known2_64.met"):
        shutil.copyfile(fixture / "stock" / "config" / name, hashes / name)
    target_platform = {
        "Windows": "windows", "Linux": "unix", "DragonFly": "unix", "FreeBSD": "unix",
        "NetBSD": "unix", "OpenBSD": "unix", "Darwin": "macos",
    }[platform.system()]
    archive = fixture / "hashes.sqlite"
    write_exchange(ExportJob(fixture / "windows.toml", hashes, "stock", target_platform, archive, ()),
                   hashes_only=True)

    bootstrap = profile / "emulebb-rust-settings.toml"
    before_bootstrap = file_sha256(bootstrap)
    before_settings = request_json(base_url, "GET", "/api/v1/settings", API_KEY)
    before_roots = list(iter_library_roots(lambda path: request_document(base_url, "GET", "/api/v1" + path, API_KEY)))
    contenders = []
    for arguments in (
        ["import", "profile", "--hashes-only", str(archive)],
        ["settings", "get", "network.nickname"],
        ["settings", "set", "network.nickname", "Sample"],
        ["settings", "reset", "network.nickname"],
    ):
        command = " ".join(arguments[:2])
        result = subprocess.run(
            [str(binary), "--profile", str(profile), *arguments],
            capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=20, check=False,
        )
        if (result.returncode == 0 or result.stdout.strip()
                or "profile is already in use:" not in result.stderr
                or "stop its daemon or offline command before retrying" not in result.stderr):
            raise RuntimeError(f"{command} did not reject the busy profile before offline work "
                               f"(exit {result.returncode}): {result.stderr[-2000:]}")
        contenders.append({"command": command, "exitCode": result.returncode, "profileBusy": True})
    if (file_sha256(bootstrap) != before_bootstrap
            or request_json(base_url, "GET", "/api/v1/settings", API_KEY) != before_settings
            or list(iter_library_roots(lambda path: request_document(base_url, "GET", "/api/v1" + path, API_KEY))) != before_roots):
        raise RuntimeError("denied offline commands changed the owned profile's bootstrap, settings or roots")
    return contenders


def _record_download_resources(resources: dict, peaks: dict[str, int]) -> dict[str, int]:
    """Validate an admission observation and update the bounded maxima."""
    try:
        concurrency, resident = resources["concurrency"], resources["residentMemory"]
        values = {"active": resources["active"], "preparing": resources["preparing"],
                  "waiting": resources["waiting"], "residentBytes": resident["usedBytes"],
                  "target": concurrency["target"], "burstActive": concurrency["burstActive"]}
        if (any(type(value) is not int or value < 0 for value in values.values())
                or concurrency["mode"] != "fixed"
                or concurrency["configuredLimit"] != PARALLEL_DOWNLOAD_COUNT
                or resident["softTargetBytes"] != 64 * 1024 * 1024
                or resident["limitBytes"] != 128 * 1024 * 1024
                or values["residentBytes"] > resident["limitBytes"]
                or values["active"] > PARALLEL_DOWNLOAD_COUNT + (PARALLEL_DOWNLOAD_COUNT + 3) // 4):
            raise ValueError("resource contract violated")
    except (KeyError, TypeError, ValueError) as error:
        raise RuntimeError("Packaged parallel download resource contract failed") from error
    for key, value in values.items():
        peaks[key] = max(peaks.get(key, 0), value)
    if values["residentBytes"] > 0:
        peaks["chargedActive"] = max(peaks.get("chargedActive", 0), values["active"])
    return values


def _shutdown_parallel_source(source: dict, ordinal: int, redactions: tuple[str, ...]) -> None:
    def capture(stage: str, code: int | None, cause: Exception | None) -> None:
        record = {"peerOrdinal": ordinal, "stage": stage, "exitCodeBeforeCleanup": code,
                  "errorType": type(cause).__name__ if cause is not None else None}
        if isinstance(cause, RustRestFailure):
            record["httpStatus"] = cause.status
        # The generic cleanup can replace the process exit code and append to its log.
        notes = RuntimeError()
        peer = f"parallel-source-{ordinal:02d}"
        _attach_failure_diagnostics(notes, peer, source["url"], source["logPath"],
                                    log_tail_redactions=(source["url"], *redactions))
        source["shutdownFailure"] = (record, notes.__notes__)

    _shutdown_or_stop(source["url"], source["process"], on_failure=capture)


@contextmanager
def _parallel_sources(binary: Path, temp_root: Path, *, rust_repo: Path, p2p_ip: str,
                      reserved_ports: set[int], first_url: str, first_port: int,
                      first_process: subprocess.Popen[str]):
    """Give each job an independent real peer; always drain fixture processes."""
    sources = [{"url": first_url, "port": first_port, "process": first_process,
                "logPath": temp_root / "seeder.log"}]
    cleanup = ExitStack()
    failed_startup = None
    local_paths = tuple(value for path in (temp_root, rust_repo, binary)
                        if path.is_absolute() for value in (str(path), path.as_posix()))
    redactions = (p2p_ip, *local_paths)
    try:
        for index in range(1, PARALLEL_DOWNLOAD_COUNT):
            root = temp_root / f"parallel-source-{index:02d}"
            root.mkdir()
            rest_port = _available_unique_port(reserved_ports)
            tcp_port = _available_unique_port(reserved_ports, host=p2p_ip)
            _write_profile(root / "profile", rust_repo=rust_repo, incoming=root / "incoming",
                           rest_port=rest_port, ed2k_port=tcp_port,
                           kad_port=_available_unique_port(reserved_ports, host=p2p_ip, socket_type=socket.SOCK_DGRAM),
                           runtime_server_endpoint=_reserve_runtime_server_endpoint(reserved_ports, p2p_ip),
                           p2p_ip=p2p_ip)
            url = f"http://127.0.0.1:{rest_port}"
            log_path = root / "daemon.log"
            stage = "daemon-start"
            try:
                process, log = _start_daemon(binary, root / "profile", log_path)
                source = {"url": url, "port": tcp_port, "process": process, "logPath": log_path}
                cleanup.callback(log.close)
                cleanup.callback(_shutdown_parallel_source, source, index, redactions)
                stage = "rest-readiness"
                _wait_for_rest(url, process, log_path)
                stage = "ed2k-connect"
                request_json(url, "POST", "/api/v1/servers/operations/connect", API_KEY)
            except Exception as error:
                failed_startup = (error, index, log_path)
                error.package_smoke_diagnostics = {
                    "phase": "parallel-source-startup", "peerOrdinal": index, "stage": stage,
                }
                peer = f"parallel-source-{index:02d}"
                error.add_note(f"{peer} startup stage: {stage}")
                _attach_failure_diagnostics(error, peer, url, log_path,
                                            log_tail_redactions=(url, *redactions))
                raise
            sources.append(source)
            ready = len(sources)
            if ready % 4 == 0 or ready == PARALLEL_DOWNLOAD_COUNT:
                print(f"packageLifecycle: {ready}/{PARALLEL_DOWNLOAD_COUNT} parallel sources ready",
                      file=sys.stderr, flush=True)
        yield sources
    finally:
        cleanup.close()
        if failed_startup is not None:
            error, index, log_path = failed_startup
            _attach_transfer_persistence(error, f"parallel-source-{index:02d}", log_path)


def _parallel_download_proof(
    temp_root: Path, *, seeder_base_url: str, leecher_base_url: str,
    p2p_ip: str, seeder_ed2k_port: int, incoming: Path,
    seeder_process: subprocess.Popen[str], leecher_process: subprocess.Popen[str],
    binary: Path, rust_repo: Path, reserved_ports: set[int], measure_fixture_stages: bool = False,
    leecher_pid: int | None = None,
) -> dict[str, object]:
    """Run distinct jobs against independent packaged peers."""
    with _parallel_sources(binary, temp_root, rust_repo=rust_repo, p2p_ip=p2p_ip,
                           reserved_ports=reserved_ports, first_url=seeder_base_url,
                           first_port=seeder_ed2k_port, first_process=seeder_process) as sources:
        try:
            result = _parallel_download_jobs(temp_root, sources=sources, leecher_base_url=leecher_base_url,
                                             p2p_ip=p2p_ip, incoming=incoming, leecher_process=leecher_process,
                                             **({"leecher_pid": leecher_pid} if leecher_pid is not None else {}),
                                             **({"measure_fixture_stages": True} if measure_fixture_stages else {}))
        except Exception as error:
            for index, source in enumerate(sources):
                _attach_failure_diagnostics(error, f"parallel-source-{index:02d}", source["url"], source["logPath"])
            raise
    exits = [source["process"].poll() for source in sources[1:]]
    if any(code != 0 for code in exits):
        error = RuntimeError(f"Parallel source shutdown failed: {exits}")
        failures = []
        for ordinal, (source, code) in enumerate(zip(sources[1:], exits, strict=True), start=1):
            if code == 0:
                continue
            details, notes = source.get("shutdownFailure", ({"peerOrdinal": ordinal, "stage": "after-cleanup"}, ()))
            failures.append({**details, "exitCode": code})
            for note in notes:
                error.add_note(note)
        error.package_smoke_diagnostics = {"phase": "parallel-source-shutdown", "failedSources": failures}
        error.add_note(f"Parallel source shutdown diagnostics: {json.dumps(failures, sort_keys=True)}")
        raise error
    print("packageLifecycle: parallel sources stopped", file=sys.stderr, flush=True)
    result["auxiliarySourceExitCodes"] = exits
    return result


def _start_parallel_job(base_url: str, job_id: str, attempts: list[dict], *, api_key: str) -> None:
    """Record bounded caller retries for explicit admission backpressure only."""
    for attempt in range(1, PARALLEL_START_ATTEMPTS + 1):
        document = request_document(base_url, "POST", "/api/v1/downloads/start", api_key,
                                    {"ids": [job_id]}, expected_statuses=(207,))
        rows = document["data"]
        if (not isinstance(rows, list) or len(rows) != 1 or not isinstance(rows[0], dict)
                or rows[0].get("id") != job_id):
            raise RuntimeError("Parallel start returned an invalid action result")
        row = rows[0]
        error = row.get("error")
        error_code = error.get("code") if isinstance(error, dict) else None
        recorded = {"id": job_id, "attempt": attempt, "status": row.get("status"),
                    "httpStatus": row.get("httpStatus"), "errorCode": error_code}
        attempts.append(recorded)
        if row.get("status") == "accepted" and row.get("httpStatus") == 202 and "error" not in row:
            return
        if (row.get("status") != "failed" or row.get("httpStatus") != 503
                or error_code != "DOWNLOAD_UNAVAILABLE" or attempt == PARALLEL_START_ATTEMPTS):
            raise RuntimeError(f"Parallel start did not settle: {recorded}")
        delay = 0.25 * 2 ** (attempt - 1)
        recorded["retryDelaySeconds"] = delay
        time.sleep(delay)


def _parallel_read(fetch: Callable[[], Any], attempts: list[dict], *, path: str) -> Any:
    """Record bounded client retries for typed read-admission pressure only."""
    for attempt in range(1, PARALLEL_START_ATTEMPTS + 1):
        receipt = {"path": path, "attempt": attempt}
        attempts.append(receipt)
        try:
            value = fetch()
        except RustRestFailure as error:
            code = error.response_error.get("code")
            receipt.update(httpStatus=error.status, errorCode=code[:128] if isinstance(code, str) else None)
            if error.status != 503 or code != "PERSISTENCE_BUSY" or attempt == PARALLEL_START_ATTEMPTS:
                raise
            delay = 0.25 * 2 ** (attempt - 1)
            receipt["retryDelaySeconds"] = delay
            time.sleep(delay)
        except Exception as error:
            receipt["errorType"] = type(error).__name__
            raise
        else:
            receipt["httpStatus"] = 200
            return value


def _create_download_job(base_url: str, body: dict, *, file_hash: str, attempts: list[dict],
                         require_new_stopped: bool = False, api_key: str = API_KEY) -> str:
    """Retry only explicit persistence pressure for the same download identity."""
    for attempt in range(1, PARALLEL_START_ATTEMPTS + 1):
        receipt = {"hash": file_hash, "attempt": attempt}
        attempts.append(receipt)
        try:
            # Existing smoke may read back the same job on a retry. The
            # controlled fixture requires a new admission and refuses 200.
            created = request_json(base_url, "POST", "/api/v1/downloads", api_key, body,
                                   expected_statuses=(201,) if attempt == 1 or require_new_stopped else (200, 201))
            job_id = require_download_id(created, expected_hash=file_hash)
            if require_new_stopped and (
                created.get("intent") != "stopped" or created.get("state") != "stopped"
                or created.get("category") != body.get("category")
            ):
                raise RuntimeError("The new pressure job did not preserve its stopped category admission")
        except RustRestFailure as error:
            code = error.response_error.get("code")
            receipt.update(httpStatus=error.status, errorCode=code[:128] if isinstance(code, str) else None)
            details = error.response_error.get("details", {})
            if (error.status != 503 or code != "PERSISTENCE_BUSY" or attempt == PARALLEL_START_ATTEMPTS
                    or (require_new_stopped and (not isinstance(details, dict) or details.get("committed") is True))):
                error.add_note(f"Download create attempts: {json.dumps(attempts)}")
                raise
            delay = 0.25 * 2 ** (attempt - 1)
            receipt["retryDelaySeconds"] = delay
            time.sleep(delay)
        else:
            receipt["id"] = job_id
            if require_new_stopped:
                receipt.update(httpStatus=201, state="stopped", category=body.get("category"))
            return job_id


def _parallel_source_inventory(base_url: str, unfinished: set[str], fixtures: list[dict],
                               sources: list[dict], p2p_ip: str) -> list[dict]:
    """Capture one bounded source page per unfinished job after a failed run."""
    results = []
    # WHY: failure diagnostics must finish while all source peers are still live.
    timeout = HTTP_TIMEOUT_SECONDS.set(3)
    try:
        for fixture in fixtures:
            job_id = fixture["jobId"]
            if job_id not in unfinished:
                continue
            index = fixture["sourceIndex"]
            result = {"jobId": job_id, "sourceIndex": index}
            results.append(result)
            try:
                document = request_document(
                    base_url, "GET", f"/api/v1/downloads/{job_id}/sources?limit={PARALLEL_SOURCE_PROBE_LIMIT}", API_KEY,
                )
                rows, has_more = document["data"], document["meta"].get("hasMore")
                if (not isinstance(rows, list) or len(rows) > PARALLEL_SOURCE_PROBE_LIMIT
                        or any(not isinstance(row, dict) for row in rows) or type(has_more) is not bool):
                    raise RuntimeError("Unexpected source page shape")
            except Exception as error:
                result["errorType"] = type(error).__name__
                continue
            fixture_sources = []
            for row in rows:
                if (row.get("address"), row.get("port")) != (p2p_ip, sources[index]["port"]):
                    continue
                state = row.get("downloadState")
                if not isinstance(state, str) or state not in DOWNLOAD_SOURCE_STATES:
                    state = "unknown"
                fixture_sources.append({
                    "state": state,
                    **{key: row[key] for key in ("queueRank", "availableParts", "downloadRateBytesPerSecond")
                       if type(row.get(key)) is int and row[key] >= 0},
                    **({"lowId": row["lowId"]} if type(row.get("lowId")) is bool else {}),
                })
            result.update(sourceRows=len(rows), hasMore=has_more, fixtureSources=fixture_sources)
    finally:
        HTTP_TIMEOUT_SECONDS.reset(timeout)
    return results


def _parallel_download_jobs(temp_root: Path, *, sources: list[dict], leecher_base_url: str,
                            p2p_ip: str, incoming: Path, leecher_process: subprocess.Popen[str],
                            measure_fixture_stages: bool = False, leecher_pid: int | None = None) -> dict:
    """Observe admission and verify every delivered byte across independent peers."""
    from emule_test_harness.rust_shared_library_io import ProcessSampler

    settings = request_document(leecher_base_url, "GET", "/api/v1/settings", API_KEY)
    request_document(leecher_base_url, "PATCH", "/api/v1/settings", API_KEY,
                     settings_patch(settings, set_values={"transfers": {
                         "maxConcurrentDownloads": PARALLEL_DOWNLOAD_COUNT,
                         "downloadLimitBytesPerSecond": 1024 * 1024}}))
    baseline = request_json(leecher_base_url, "GET", "/api/v1/snapshot", API_KEY)["downloads"]
    if baseline["unfinished"] != 0:
        raise RuntimeError("Parallel proof requires the preceding transfer to be complete")
    jobs, hashes = {}, set()
    fixtures: list[dict[str, object]] = []
    create_attempts: list[dict] = []
    stage_seconds = dict.fromkeys(("write", "digests", "publish", "configureAndCreate"), 0.0)
    for index, source in enumerate(sources):
        name = f"Parallel-{index:02d}.bin"
        path = temp_root / "parallel-shared" / f"source-{index:02d}" / name
        start = time.monotonic()
        payload = _write_transfer_payload(path, PARALLEL_PAYLOAD_BYTES, identity=name.encode("ascii"))
        written = time.monotonic()
        size, expected_hash, expected_sha256 = file_digests(path)
        hashed = time.monotonic()
        published = publish_shared_tree(source["url"], API_KEY, root=path.parent,
                                        file_name=name, timeout_seconds=60.0)
        shared = time.monotonic()
        detail = published["sharedFiles"]["matched"]
        file_hash = normalize_ed2k_hash(detail["hash"])
        fixture = {"sourceIndex": index, "name": name, "expectedEd2kHash": expected_hash,
                   "publishedEd2kHash": file_hash, "payloadSha256": expected_sha256}
        if (file_hash != expected_hash or size != payload["sizeBytes"]
                or expected_sha256 != payload["sha256"]):
            error = RuntimeError(f"Parallel source {index} published a mismatched payload hash")
            error.package_smoke_diagnostics = {
                "phase": "parallel-source-publication", "sourceFixtures": [*fixtures, fixture],
            }
            error.add_note("Parallel source fixtures: " + json.dumps([*fixtures, fixture], sort_keys=True))
            raise error
        hashes.add(file_hash)
        # WHY: tiny files can finish before the first status response. Pace the
        # real sources so overlapping charged owners remain observable, keeping
        # the concurrency and resident-budget assertions strict.
        source_settings = request_document(source["url"], "GET", "/api/v1/settings", API_KEY)
        request_document(source["url"], "PATCH", "/api/v1/settings", API_KEY,
                         settings_patch(source_settings, set_values={"transfers": {
                             "uploadLimitBytesPerSecond": PARALLEL_UPLOAD_LIMIT_BYTES_PER_SECOND}}))
        body = {"source": {"type": "ed2k-link", "link": ed2k_link_with_source(
            detail["ed2kLink"], p2p_ip, source["port"])}, "intent": "stopped"}
        job_id = _create_download_job(leecher_base_url, body, file_hash=file_hash,
                                      attempts=create_attempts)
        if measure_fixture_stages:
            stage_seconds["write"] += written - start
            stage_seconds["digests"] += hashed - written
            stage_seconds["publish"] += shared - hashed
            stage_seconds["configureAndCreate"] += time.monotonic() - shared
        jobs[job_id] = (file_hash, payload)
        fixtures.append({**fixture, "jobId": job_id})
        prepared = len(fixtures)
        if prepared % 4 == 0 or prepared == PARALLEL_DOWNLOAD_COUNT:
            print(f"packageLifecycle: {prepared}/{PARALLEL_DOWNLOAD_COUNT} parallel fixtures published and jobs created",
                  file=sys.stderr, flush=True)
            if measure_fixture_stages:
                print("parallelFixturePreparation: " + json.dumps({
                    "fixtures": prepared, **{key: round(value, 3) for key, value in stage_seconds.items()},
                }, sort_keys=True), file=sys.stderr, flush=True)
    if len(jobs) != PARALLEL_DOWNLOAD_COUNT or len(hashes) != PARALLEL_DOWNLOAD_COUNT:
        raise RuntimeError("Parallel admission did not produce distinct jobs and hashes")
    samplers = {f"seeder-{index:02d}": ProcessSampler(source["process"], 0.5)
                for index, source in enumerate(sources)}
    # The app launcher's Popen handle owns shutdown, but its child owns the transfer.
    samplers["leecher"] = ProcessSampler(leecher_process, 0.5, observed_pid=leecher_pid)
    for sampler in samplers.values():
        sampler.maybe_sample(force=True)
    peaks: dict[str, int] = {}
    samples = 0
    read_attempts: list[dict] = []

    def observe_resources() -> dict[str, int]:
        nonlocal samples
        for sampler in samplers.values():
            sampler.maybe_sample()
        status = _parallel_read(
            lambda: request_json(leecher_base_url, "GET", "/api/v1/status", API_KEY),
            read_attempts, path="/status",
        )
        observation = _record_download_resources(status["stats"]["downloadResources"], peaks)
        samples += 1
        return observation

    # WHY: mutation admission shares bounded capacity with active payload work.
    # Keep each caller retry explicit in evidence; execution/storage failures
    # never pass through this admission-only retry path.
    control_attempts: list[dict] = []
    try:
        observe_resources()
        for started, job_id in enumerate(jobs, start=1):
            _start_parallel_job(leecher_base_url, job_id, control_attempts, api_key=API_KEY)
            observe_resources()
            if started % 4 == 0 or started == PARALLEL_DOWNLOAD_COUNT:
                print(f"packageLifecycle: {started}/{PARALLEL_DOWNLOAD_COUNT} parallel jobs started",
                      file=sys.stderr, flush=True)
    except Exception as error:
        error.add_note(f"Parallel control attempts: {json.dumps(control_attempts)}")
        error.add_note(f"Parallel read attempts: {json.dumps(read_attempts)}")
        raise
    admission_samples = samples
    completion_started = time.monotonic()
    payloads = {job_id: PayloadProgress(int(payload["sizeBytes"]), started=completion_started)
                for job_id, (_, payload) in jobs.items()}
    progress_history = deque(maxlen=8)
    latest_progress: dict = {}

    def completed() -> bool | None:
        nonlocal latest_progress
        resources = observe_resources()
        rows = {row["id"]: row for row in _parallel_read(
            lambda: _download_page(leecher_base_url, "/api/v1/downloads?view=all&limit=100"),
            read_attempts, path="/downloads?view=all&limit=100",
        )}
        latest_progress = {
            "seconds": round(time.monotonic() - completion_started, 3),
            "resources": resources,
            "jobs": [{key: rows.get(job_id, {}).get(key) for key in
                      ("id", "state", "progress", "waitingReason")} for job_id in jobs],
        }
        if not progress_history or latest_progress["seconds"] - progress_history[-1]["seconds"] >= 15:
            progress_history.append(latest_progress)
            print("parallelTransfer: " + json.dumps(latest_progress, sort_keys=True), file=sys.stderr, flush=True)
        failed = [job_id for job_id in jobs if rows.get(job_id, {}).get("state") == "failed"]
        if failed:
            raise RuntimeError(f"A parallel download entered failed state (jobs {', '.join(failed)})")
        for job_id, (file_hash, _) in jobs.items():
            _observe_download_progress(rows.get(job_id, {}), file_hash, payloads[job_id])
        return True if all(rows.get(job_id, {}).get("state") == "completed" for job_id in jobs) else None

    # WHY: jobs can run serially. Use the latest real advance across the batch
    # without stacking concurrent credits or crediting another job's regression.
    completion_idle_timeout = 120.0
    try:
        wait_for(completed, timeout_seconds=completion_idle_timeout, interval_seconds=0.5,
                 extend_seconds=lambda: max(p.credited_seconds() for p in payloads.values()),
                 description="parallel package transfers", retry_exceptions=())
    except Exception as error:
        app_probe = None
        source_inventory = []
        failed_job = next((row["id"] for row in latest_progress.get("jobs", []) if row["state"] == "failed"), None)
        failed_download = None
        if failed_job is not None:
            failed_download = {"id": failed_job}
            previous_timeout = HTTP_TIMEOUT_SECONDS.set(min(HTTP_TIMEOUT_SECONDS.get(), 5))
            try:
                detail = request_json(leecher_base_url, "GET", f"/api/v1/downloads/{failed_job}", API_KEY)
                fault = detail.get("failure")
                if isinstance(fault, dict):
                    for key in ("code", "message"):
                        value = fault.get(key)
                        if isinstance(value, str):
                            failed_download[key] = sanitize_report_text(
                                value, (API_KEY, leecher_base_url, p2p_ip, str(incoming)),
                            )[:1024]
            except Exception as probe_error:
                failed_download["readErrorType"] = type(probe_error).__name__
            finally:
                HTTP_TIMEOUT_SECONDS.reset(previous_timeout)
            error.add_note("Parallel failed download: " + json.dumps(failed_download, sort_keys=True))
        if isinstance(error, (WaitDeadlineExceeded, TimeoutError)):
            # WHY: this endpoint has no persistence reads. Distinguish a slow
            # status request from a listener that cannot answer a basic read.
            try:
                request_json(leecher_base_url, "GET", "/api/v1/app", API_KEY)
                app_probe = {"status": "responded"}
            except Exception as probe_error:
                app_probe = {"status": "failed", "errorType": type(probe_error).__name__}
            if app_probe["status"] == "responded":
                unfinished = {row["id"] for row in latest_progress.get("jobs", [])
                              if row["id"] is not None and row["state"] != "completed"}
                source_inventory = _parallel_source_inventory(leecher_base_url, unfinished, fixtures, sources, p2p_ip)
                error.add_note("Parallel source entries: " + json.dumps(source_inventory, sort_keys=True))
        error.package_smoke_diagnostics = {
            "phase": "parallel-transfer-completion",
            "elapsedSeconds": round(time.monotonic() - completion_started, 3),
            "resourceSamples": samples,
            "sourceFixtures": fixtures,
            "latestJobs": latest_progress.get("jobs", []),
            "latestResources": latest_progress.get("resources"),
            "appProbe": app_probe,
            "parallelSourceEntries": source_inventory,
            "failedDownload": failed_download,
            "lastRead": {key: read_attempts[-1][key] for key in ("path", "attempt", "errorType", "httpStatus")
                         if key in read_attempts[-1]} if read_attempts else None,
        }
        error.add_note("Parallel completion evidence: " + json.dumps({
            "sampledPeaks": peaks, "resourceSamples": samples,
            "history": list(progress_history), "latest": latest_progress,
            "sourceFixtures": fixtures,
            "controlAttempts": control_attempts,
            "readAttempts": read_attempts,
        }, sort_keys=True))
        raise
    print("packageLifecycle: parallel transfers completed", file=sys.stderr, flush=True)
    if peaks.get("chargedActive", 0) < 2:
        raise RuntimeError(f"Parallel proof did not observe concurrent charged download owners: samples={samples}, peaks={peaks}")
    print("packageLifecycle: parallel ownership verified", file=sys.stderr, flush=True)
    deliveries = [_wait_for_download_delivery(leecher_base_url, job_id, file_hash,
                    incoming=incoming, expected_size=int(payload["sizeBytes"]), expected_sha256=str(payload["sha256"]))
                  for job_id, (file_hash, payload) in jobs.items()]
    print("packageLifecycle: parallel deliveries verified", file=sys.stderr, flush=True)
    counts = _parallel_read(
        lambda: request_json(leecher_base_url, "GET", "/api/v1/snapshot", API_KEY),
        read_attempts, path="/snapshot",
    )["downloads"]
    if counts != {"unfinished": 0, "completed": baseline["completed"] + PARALLEL_DOWNLOAD_COUNT}:
        raise RuntimeError("Parallel jobs did not remain in completed history")
    print("packageLifecycle: parallel history verified", file=sys.stderr, flush=True)
    return {"status": "passed", "jobs": len(jobs), "sourcePeers": len(sources), "payloadBytesEach": PARALLEL_PAYLOAD_BYTES,
            "createAttempts": create_attempts,
            "controlRequests": len(control_attempts), "controlBatchSize": 1,
            "controlRetries": len(control_attempts) - len(jobs), "controlAttempts": control_attempts,
            "readRequests": len(read_attempts), "readAttempts": read_attempts,
            "readRetries": sum("retryDelaySeconds" in attempt for attempt in read_attempts),
            "completionIdleTimeoutSeconds": completion_idle_timeout,
            "deliveries": deliveries, "resourceSamples": samples,
            **({"fixturePreparationSeconds": {key: round(value, 3) for key, value in stage_seconds.items()}}
               if measure_fixture_stages else {}),
            "admissionResourceSamples": admission_samples, "sampledPeaks": peaks,
            "processes": {name: sampler.summary() for name, sampler in samplers.items()},
            "snapshotCounts": counts, "qualificationScope": {"realPayload": True,
                "maximumGeometry": False, "containerMemoryLimitQualified": False}}


def _verify_packet_exclusion(base_url: str, process_id: int) -> dict:
    """Check normal support diagnostics and the packet-only route on the staged process."""
    support = request_json(base_url, "GET", PANEL_ROUTES["diagnostics"], API_KEY)
    writer = support.get("diagnosticWriter")
    flags = ("enabled", "configured", "initialized")
    if (not isinstance(writer, dict) or writer.get("schema") != "diag_event_v2"
            or type(writer.get("processId")) is not int or writer["processId"] != process_id
            or any(type(writer.get(flag)) is not bool for flag in flags)):
        raise RuntimeError("Authenticated diagnostics must identify the packaged daemon and writer state")

    # WHY: The unknown field elicits a specific validation error from a
    # diagnostics binary without creating fixture state or contacting peers.
    path = "/api/v1/diagnostics/protocol-fixtures/queued-lowid-sources"
    try:
        _request(base_url + path, method="POST", api_key=API_KEY, json_body={"packageProbe": True})
    except RustRestFailure as error:
        expected = {
            404: ("NOT_FOUND", "API route not found"),
            400: ("INVALID_ARGUMENT", "unknown JSON field: packageProbe"),
        }.get(error.status)
        if expected is None or error.response_error != {
            "code": expected[0], "message": expected[1], "details": {},
        }:
            raise RuntimeError(f"Unexpected response to packaged diagnostics probe (HTTP {error.status})") from None
        proof = {"authenticatedSupportStatus": 200, "sameProcess": True, "schema": writer["schema"],
                 **{key: writer[key] for key in flags}, "fixtureRoute": path,
                 "fixtureStatus": error.status, "fixtureCode": error.response_error["code"]}
    else:
        raise RuntimeError("Packaged daemon accepted a diagnostics-only operation")
    if proof["fixtureStatus"] != 404 or any(proof[key] for key in flags):
        failure = RuntimeError("Public package exposed packet diagnostics")
        failure.package_smoke_diagnostics = {"phase": "packet-diagnostics", "packetDiagnostics": proof}
        raise failure
    return proof


def _verify_unauthenticated_status(base_url: str) -> None:
    try:
        _request(base_url + "/api/v1/status")
    except RustRestFailure as error:
        if error.status != 401:
            raise
    else:
        raise RuntimeError("Packaged status route granted unauthenticated access.")


def _require_armv7_delivery_ownership(direct: dict, parallel: dict, *, profile: Path,
                                      incoming: Path, log: Path, redactions: tuple[str, ...]) -> None:
    cases = [(TRANSFER_FILE_NAME, direct)]
    cases.extend((f"Parallel-{index:02d}.bin", row) for index, row in enumerate(parallel["deliveries"]))
    failures = [
        {"fixture": name, **{key: row[key] for key in
                            ("id", "hash", "deliveredSha256", "deliveryOwnership", "observations")}}
        for name, row in cases if row["deliveryOwnership"] != "owned"
    ]
    if not failures:
        return
    error = RuntimeError("ARMv7 package delivered verified files without ownership")
    proof = {"phase": "delivery-ownership", "affectedDeliveries": failures,
             "ownedDeliveries": len(cases) - len(failures), "verifiedDeliveries": len(cases),
             "fixturePreparationSeconds": parallel.get("fixturePreparationSeconds", {})}
    error.package_smoke_diagnostics = proof
    for row in failures:
        try:
            info = (incoming / row["fixture"]).stat()
            row["nativeFile"] = {"device": info.st_dev, "inode": info.st_ino, "links": info.st_nlink,
                                 "bytes": info.st_size, "mtimeNs": info.st_mtime_ns, "ctimeNs": info.st_ctime_ns}
        except OSError as fault:
            row["nativeFileError"] = type(fault).__name__
    try:
        path = profile / rust_client.RUST_PROFILE_METADATA_FILE
        with closing(sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True, timeout=0.25)) as db:
            db.row_factory = sqlite3.Row
            for row in failures:
                record = db.execute(
                    "SELECT j.delivery_state, j.delivery_ownership, j.execution_generation, j.payload_complete, "
                    "j.finalized_at_s, j.internal_storage_retired, j.storage_failure_code, "
                    "hex(j.source_fingerprint) AS fingerprint, a.phase AS attempt_phase, "
                    "hex(a.staging_fingerprint) AS staging_fingerprint, "
                    "hex(a.published_fingerprint) AS published_fingerprint FROM download_jobs j "
                    "LEFT JOIN download_delivery_attempts a ON a.job_id = j.id WHERE j.id = ?",
                    (int(row["id"]),),
                ).fetchone()
                row["durableDelivery"] = dict(record) if record is not None else None
    except (OSError, sqlite3.Error) as fault:
        proof["durableDeliveryError"] = type(fault).__name__
    try:
        with log.open("rb") as stream:
            offset = max(0, stream.seek(0, os.SEEK_END) - 64 * 1024)
            stream.seek(offset)
            text = stream.read(64 * 1024)
        if offset:
            text = text.partition(b"\n")[2]
        markers = ("delivery remains pending", "delivery payload", "published delivery", "delivery target")
        lines = [line for line in text.decode("utf-8", errors="replace").splitlines()
                 if any(marker in line for marker in markers)]
        proof["publicationLogs"] = [sanitize_report_text(line, (API_KEY, *redactions))[:500] for line in lines[-32:]]
    except OSError as fault:
        proof["publicationLogsError"] = type(fault).__name__
    raise error


def _verify_packaged_file_link(base_url: str, root: Path, identity: dict[str, str]) -> dict:
    """Run the APK's source-free stopped link on the fresh local seeder before either peer connects."""
    from emule_test_harness.android_apk_lifecycle import (
        FILE_LINK_BROWSER_HASH, FILE_LINK_BROWSER_LINK, FILE_LINK_BROWSER_REQUIRED_CHECKS,
    )

    inventory = "/api/v1/downloads?view=all&limit=1"
    if not re.fullmatch(r"http://127\.0\.0\.1:[1-9][0-9]{0,4}", base_url) or _download_page(base_url, inventory):
        raise RuntimeError("File-link proof requires an empty loopback seeder")
    try:
        proof = run_file_link_browser_proof(
            base_url=base_url, api_key=API_KEY, identity=identity, report_path=root / "file-link-browser.json",
            link=FILE_LINK_BROWSER_LINK, file_hash=FILE_LINK_BROWSER_HASH, size_bytes=1,
        )
    except FileLinkBrowserFailure as error:
        error.package_smoke_diagnostics = {"phase": "webui-file-link", "browserPhase": error.phase, "code": error.code}
        raise
    confirmation = proof.get("confirmation")
    cleanup = proof.get("cleanup")
    if (proof.get("schema") != "emulebb-rust.webui-file-link-proof/1"
            or proof.get("status") != "passed" or proof.get("buildIdentity") != identity
            or not isinstance(confirmation, dict) or confirmation.get("status") != "passed"
            or confirmation.get("intent") != "stopped" or confirmation.get("hash") != FILE_LINK_BROWSER_HASH
            or type(confirmation.get("sizeBytes")) is not int or confirmation["sizeBytes"] != 1
            or any(confirmation.get(key) is not True for key in FILE_LINK_BROWSER_REQUIRED_CHECKS)
            or not isinstance(cleanup, dict) or cleanup.get("status") != "passed" or cleanup.get("errorTypes") != []
            or _download_page(base_url, inventory)):
        raise RuntimeError("Packaged WebUI file-link confirmation or cleanup failed")
    canonical_download_id(confirmation.get("downloadId"))
    return {"status": "passed", "intent": "stopped", "sizeBytes": 1, "cleanup": "passed",
            **{key: confirmation[key] for key in sorted(FILE_LINK_BROWSER_REQUIRED_CHECKS)}}


def _smoke_binary(
    binary: Path,
    webui: Path,
    temp_root: Path,
    *,
    rust_repo: Path,
    render_webui: bool,
    verify_profile_ownership: bool = False,
    verify_mobile_webui: bool = False,
    expected_identity: dict[str, str] | None = None,
    public_capture_path: Path | None = None,
    verify_packet_exclusion: bool = False,
    large_file_bits: int | None = None,
    profile_route: str | None = None,
    transfer_checkpoint: Callable[[dict[str, object]], None] | None = None,
    local_single_transfer: bool = False,
    armv7_delivery_diagnostics: bool = False,
    app_run: Path | None = None,
) -> dict[str, object]:
    if not binary.is_file() or not (webui / "index.html").is_file():
        raise RuntimeError("package is missing its daemon or embedded WebUI")
    if verify_mobile_webui:
        if (not render_webui or not verify_profile_ownership or profile_route != "portable"
                or public_capture_path is not None or (expected_identity or {}).get("channel") != "stable"):
            raise RuntimeError("Mobile WebUI proof requires a fresh strict Stable portable smoke")
        rust_mobile_package.require_mobile_browsers()
    _probe_linux_interface_pinning()
    help_result = subprocess.run(
        [str(binary), "--help"], capture_output=True, text=True, timeout=20, check=True
    )
    required_options = ("--profile",)
    if any(option not in help_result.stdout for option in required_options):
        raise RuntimeError("packaged daemon CLI is missing beta options")
    if expected_identity is not None:
        _verify_cli_identity(binary, expected_identity)

    reserved_ports: set[int] = set()
    p2p_ip = _local_p2p_ip()
    seeder_profile = temp_root / "seeder-profile"
    selection = ProfileSelection(temp_root, binary, app_run, profile_route) if profile_route else None
    direct_launch = selection.prepare_direct_launch(seeder_profile) if selection else None
    if selection:
        selection.initialize()
    leecher_profile = selection.profile if selection else temp_root / "leecher-profile"
    seeder_incoming = temp_root / "seeder-incoming"
    leecher_incoming = temp_root / "leecher-incoming"
    seeder_rest_port = _available_unique_port(reserved_ports)
    seeder_ed2k_port = _available_unique_port(reserved_ports, host=p2p_ip)
    seeder_kad_port = _available_unique_port(reserved_ports, host=p2p_ip, socket_type=socket.SOCK_DGRAM)
    leecher_rest_port = _available_unique_port(reserved_ports)
    leecher_ed2k_port = _available_unique_port(reserved_ports, host=p2p_ip)
    leecher_kad_port = _available_unique_port(reserved_ports, host=p2p_ip, socket_type=socket.SOCK_DGRAM)
    runtime_server_endpoint = _reserve_runtime_server_endpoint(reserved_ports, p2p_ip)
    seeder_base_url = f"http://127.0.0.1:{seeder_rest_port}"
    leecher_base_url = f"http://127.0.0.1:{leecher_rest_port}"
    seeder_log_path = temp_root / "seeder.log"
    leecher_log_path = temp_root / "leecher.log"
    _write_profile(
        seeder_profile,
        rust_repo=rust_repo,
        incoming=seeder_incoming,
        rest_port=seeder_rest_port,
        ed2k_port=seeder_ed2k_port,
        kad_port=seeder_kad_port,
        runtime_server_endpoint=runtime_server_endpoint,
        p2p_ip=p2p_ip,
    )
    _write_profile(
        leecher_profile,
        rust_repo=rust_repo,
        incoming=leecher_incoming,
        rest_port=leecher_rest_port,
        ed2k_port=leecher_ed2k_port,
        kad_port=leecher_kad_port,
        runtime_server_endpoint=runtime_server_endpoint,
        p2p_ip=p2p_ip,
    )

    seeder_process: subprocess.Popen[str] | None = None
    leecher_process: subprocess.Popen[str] | None = None
    log_handles: list[TextIO] = []
    failure = None
    # CLI ownership contenders and source fixtures still address the daemon directly.
    launch_options: dict[str, Any] = {"log_delivery": True} if armv7_delivery_diagnostics else {}
    if app_run is not None:
        launch_options["app_run"] = app_run

    leecher_pid = None

    def leecher_identity(process: subprocess.Popen[str]) -> dict:
        nonlocal leecher_pid
        identity = _app_metadata(_wait_for_rest(leecher_base_url, process, leecher_log_path), expected_identity)
        if app_run is not None:
            leecher_pid = _verify_launched_daemon(process, binary, leecher_profile)
        return identity

    try:
        if selection:
            selection.protect_install()
            launch_options["launch"] = selection.launch(restart=False)
        seeder_process, seeder_log = _start_daemon(
            binary, seeder_profile, seeder_log_path, **({"launch": direct_launch} if direct_launch else {})
        )
        log_handles.append(seeder_log)
        leecher_process, leecher_log = _start_daemon(binary, leecher_profile, leecher_log_path, **launch_options)
        log_handles.append(leecher_log)
        app = _app_metadata(_wait_for_rest(seeder_base_url, seeder_process, seeder_log_path), expected_identity)
        if leecher_identity(leecher_process) != app:
            raise RuntimeError("Packaged peers disagree about their release identity")
        _verify_unauthenticated_status(seeder_base_url)
        _verify_unauthenticated_status(leecher_base_url)
        contenders = None
        if selection:
            selection.verify_owner()
            if direct_launch:
                selection.verify_owner(seeder_profile)
        if verify_profile_ownership:
            contenders = _reject_offline_profile_writers(binary, leecher_profile, leecher_base_url, temp_root)
        feature_proof = {}
        strict_webui = render_webui and verify_profile_ownership and expected_identity is not None
        if strict_webui:
            # Keep the receiver's job IDs, snapshot counts and restart evidence independent.
            feature_proof["webuiFileLink"] = _verify_packaged_file_link(seeder_base_url, temp_root, expected_identity)
            if verify_mobile_webui:
                feature_proof["webuiMobile"] = rust_mobile_package.run_mobile_proof(
                    base_url=seeder_base_url, api_key=API_KEY, identity=expected_identity)
        request_json(seeder_base_url, "POST", "/api/v1/servers/operations/connect", API_KEY)
        request_json(leecher_base_url, "POST", "/api/v1/servers/operations/connect", API_KEY)
        html = _request(seeder_base_url + "/").decode("utf-8")
        status = json.loads(_request(seeder_base_url + "/api/v1/status", api_key=API_KEY))
        if WEBUI_TITLE not in html or '<div id="app"></div>' not in html:
            raise RuntimeError("packaged WebUI index is incomplete")
        assets = _webui_asset_paths(html)
        if not assets or not all(_request(seeder_base_url + asset) for asset in assets):
            raise RuntimeError("packaged WebUI assets are missing")
        data = status.get("data") if isinstance(status, dict) else None
        stats = data.get("stats") if isinstance(data, dict) else None
        if not isinstance(stats, dict) or "ed2kConnected" not in stats:
            raise RuntimeError("packaged REST status is invalid")
        panel_routes = {}
        if verify_packet_exclusion:
            feature_proof["packetDiagnostics"] = _verify_packet_exclusion(seeder_base_url, seeder_process.pid)
        for panel, path in PANEL_ROUTES.items():
            if not (verify_packet_exclusion and panel == "diagnostics"):
                response = json.loads(_request(seeder_base_url + path, api_key=API_KEY))
                if not isinstance(response, dict):
                    raise RuntimeError(f"{panel} panel REST backend returned non-object JSON")
            panel_routes[panel] = path
        rendered_webui = None
        if render_webui:
            rendered_webui = run_webui_live_proof(
                base_url=seeder_base_url,
                api_key=API_KEY,
                report_path=temp_root / "rendered-webui-proof.json",
                steady_seconds=3.0,
                tab_wait_seconds=0.25,
                timeout_seconds=30.0,
                max_main_thread_busy_ratio=0.25,
                navigation_only=True,
                verify_stale_key_recovery=True,
                verify_settings_edits=True,
                category_root=temp_root if strict_webui else None,
                expected_app_identity=expected_identity,
                public_capture_path=public_capture_path,
            )
            if rendered_webui.get("status") != "passed":
                raise RuntimeError(f"packaged rendered WebUI proof failed: {rendered_webui!r}")
            if strict_webui and rendered_webui["checks"].get("categoryEdits", {}).get("status") != "passed":
                raise RuntimeError("Missing packaged category edit proof")
        if not (seeder_profile / "emulebb-rust-metadata.db").exists():
            raise RuntimeError("packaged daemon did not create its profile database")
        if not (leecher_profile / "emulebb-rust-metadata.db").exists():
            raise RuntimeError("packaged leecher did not create its profile database")

        print("packageLifecycle: authenticated REST and WebUI verified, starting direct transfer",
              file=sys.stderr, flush=True)
        payload, shared_root = _primary_transfer(temp_root)
        shared_tree = publish_shared_tree(
            seeder_base_url,
            API_KEY,
            root=shared_root,
            file_name=TRANSFER_FILE_NAME,
            timeout_seconds=60.0,
        )
        shared_files = shared_tree.get("sharedFiles")
        matched = shared_files.get("matched") if isinstance(shared_files, dict) else None
        if not isinstance(matched, dict):
            raise RuntimeError("packaged seeder did not expose the transfer payload")
        transfer_hash = str(matched.get("hash") or "").lower()
        direct_link = ed2k_link_with_source(
            str(matched.get("ed2kLink") or ""),
            p2p_ip,
            seeder_ed2k_port,
        )
        settings = request_document(leecher_base_url, "GET", "/api/v1/settings", API_KEY)
        previous_limit = settings["data"]["saved"]["transfers"]["downloadLimitBytesPerSecond"]
        request_document(leecher_base_url, "PATCH", "/api/v1/settings", API_KEY,
                         settings_patch(settings, set_values={"transfers": {
                             "downloadLimitBytesPerSecond": PARTIAL_DOWNLOAD_LIMIT_BYTES_PER_SECOND}}))
        download_id = _admit_direct_download(leecher_base_url, direct_link, transfer_hash)
        _wait_for_verified_partial(leecher_base_url, download_id, transfer_hash, int(payload["sizeBytes"]))
        if _download_action(leecher_base_url, "stop", download_id) != "accepted":
            raise RuntimeError("Packaged download did not accept stop")
        before = _wait_for_verified_partial(leecher_base_url, download_id, transfer_hash,
                                            int(payload["sizeBytes"]), stopped=True)
        rename = None
        if local_single_transfer:
            rename = _StoppedRename(leecher_base_url, download_id, transfer_hash, leecher_incoming,
                                    (p2p_ip, seeder_ed2k_port))
            rename.edit()
        _graceful_shutdown(leecher_base_url, leecher_process)
        leecher_process = None
        leecher_log.close()
        if selection:
            stored = _verify_stored_partial(leecher_profile / "temp", download_id, payload, before)
            launch_options["launch"] = selection.launch(restart=True)
        leecher_process, leecher_log = _start_daemon(binary, leecher_profile, leecher_log_path, **launch_options)
        log_handles.append(leecher_log)
        if leecher_identity(leecher_process) != app:
            raise RuntimeError("Restarted packaged daemon has a different release identity")
        # Read durable progress before reconnecting or restarting the job; new
        # downloaded parts must not conceal a missing persisted checkpoint.
        after = _read_partial_snapshot(leecher_base_url, download_id, transfer_hash, int(payload["sizeBytes"]))
        if (after is None or after["intent"] != "stopped" or after["state"] != "stopped"
                or after["partsTotal"] != before["partsTotal"]
                or not set(before["verifiedPartIndices"]).issubset(after["verifiedPartIndices"])
                or after["verifiedBytes"] < before["verifiedBytes"]):
            raise RuntimeError("Verified partial data did not survive the same-profile packaged restart")
        if rename:
            rename.detail()
            reports_before = rename.reports()
        settings = request_document(leecher_base_url, "GET", "/api/v1/settings", API_KEY)
        if selection and (settings["data"]["effective"]["network"]["nickname"] != MARKER
                          or _verify_stored_partial(leecher_profile / "temp", download_id, payload, after) != stored):
            raise RuntimeError("The restarted package lost the selected profile marker or transfer root")
        saved_limit = settings["data"]["saved"]["transfers"]["downloadLimitBytesPerSecond"]
        effective_limit = settings["data"]["effective"]["transfers"]["downloadLimitBytesPerSecond"]
        expected_limit = {"mode": "custom", "value": PARTIAL_DOWNLOAD_LIMIT_BYTES_PER_SECOND}
        if saved_limit != expected_limit or effective_limit != PARTIAL_DOWNLOAD_LIMIT_BYTES_PER_SECOND:
            raise RuntimeError("Packaged restart did not preserve the download setting")
        request_json(leecher_base_url, "POST", "/api/v1/servers/operations/connect", API_KEY)
        if previous_limit["mode"] == "default":
            restore = settings_patch(settings, reset=("transfers.downloadLimitBytesPerSecond",))
        else:
            restore = settings_patch(settings, set_values={"transfers": {
                "downloadLimitBytesPerSecond": previous_limit["value"]}})
        # Completed jobs can retire source history. Keep the partial rate limit
        # until the local diagnostic has observed a fresh report for this job.
        if not rename:
            request_document(leecher_base_url, "PATCH", "/api/v1/settings", API_KEY, restore)
        if _download_action(leecher_base_url, "start", download_id) != "accepted":
            raise RuntimeError("Packaged download did not accept restart")
        if rename:
            reports_after = rename.wait_for_new_report(reports_before)
            request_document(leecher_base_url, "PATCH", "/api/v1/settings", API_KEY, restore)
        download_delivery = _wait_for_download_delivery(
            leecher_base_url,
            download_id,
            transfer_hash,
            incoming=leecher_incoming,
            expected_size=int(payload["sizeBytes"]),
            expected_sha256=str(payload["sha256"]),
        )
        completed_page = _download_page(leecher_base_url, "/api/v1/downloads?view=completed&limit=2")
        if [row.get("id") for row in completed_page] != [download_id]:
            raise RuntimeError("Completed download job was not retained in history")
        counts = request_json(leecher_base_url, "GET", "/api/v1/snapshot", API_KEY)["downloads"]
        if counts != {"unfinished": 0, "completed": 1}:
            raise RuntimeError(f"Packaged download snapshot counts differ: {counts}")
        local_download = {
            "payload": {"name": payload["name"], "sizeBytes": payload["sizeBytes"], "sha256": payload["sha256"]},
            "sharedFile": {"hash": transfer_hash, "displayName": matched.get("displayName"),
                           "sizeBytes": matched.get("sizeBytes")},
            "jobId": download_id,
            "delivery": download_delivery,
            "retainedCompletedJob": True,
            "snapshotCounts": counts,
            "sourceDiscovery": "ed2k-link-direct-source",
            "publicDiscoveryDisabled": True,
            "partialRestart": {"before": before, "after": after, "sameProfile": True, "sameBinary": True,
                               "startRequested": True, "downloadLimitRestored": True},
        }
        if rename:
            rename.check_delivery()
            local_download["guardedRename"] = {
                "persistedAfterReopen": True, "peerReportsBeforeResume": reports_before,
                "peerReportsAfterResume": reports_after, "occupiedLeafPreserved": True, "lateEditRejected": True,
            }
        if os.name == "nt":
            units = len(str(shared_root).encode("utf-16-le")) // 2
            if units <= 260:
                raise RuntimeError("Windows package transfer did not exercise a long shared root")
            local_download["sourceRootUtf16Units"] = units
        if transfer_checkpoint is not None:
            transfer_checkpoint(local_download)

        if local_single_transfer:
            print("packageLifecycle: retained direct transfer verified, shutting down local diagnostic",
                  file=sys.stderr, flush=True)
            parallel_evidence = {}
        else:
            print("packageLifecycle: retained direct transfer verified, starting parallel sources",
                  file=sys.stderr, flush=True)
            parallel_evidence = {"parallelDownloads": _parallel_download_proof(
                temp_root, seeder_base_url=seeder_base_url, leecher_base_url=leecher_base_url,
                p2p_ip=p2p_ip, seeder_ed2k_port=seeder_ed2k_port, incoming=leecher_incoming,
                seeder_process=seeder_process, leecher_process=leecher_process,
                binary=binary, rust_repo=rust_repo, reserved_ports=reserved_ports,
                **({"leecher_pid": leecher_pid} if leecher_pid is not None else {}),
                **({"measure_fixture_stages": True} if armv7_delivery_diagnostics else {}))}
        if armv7_delivery_diagnostics:
            _require_armv7_delivery_ownership(
                local_download["delivery"], parallel_evidence["parallelDownloads"],
                profile=leecher_profile, incoming=leecher_incoming, log=leecher_log_path,
                redactions=(str(temp_root), p2p_ip, seeder_base_url, leecher_base_url),
            )
        offset_case = None
        if large_file_bits is not None:
            from emule_test_harness import release_windows_offsets as offsets

            def read_offset(path: str) -> dict:
                return request_document(leecher_base_url, "GET", path, API_KEY)

            if app["appPlatform"] != {32: "x86", 64: "x64"}[large_file_bits]:
                raise RuntimeError("Running daemon CPU differs from the checked Windows PE")
            proof = offsets.preflight(leecher_profile, large_file_bits)
            feature_proof["largeFileOffsets"] = proof
            if proof["status"] == "ready":
                print("packageLifecycle: verifying high-part offsets across 4 GiB", file=sys.stderr, flush=True)
                offset_case, before_offset = offsets.transfer(
                    leecher_profile, p2p_ip,
                    lambda link, digest: _admit_direct_download(leecher_base_url, link, digest),
                    read_offset, lambda job: _download_action(leecher_base_url, "stop", job),
                )
            else:
                print(f"largeFileOffsets skipped: {proof['reason']}", file=sys.stderr, flush=True)
        _graceful_shutdown(leecher_base_url, leecher_process)
        _graceful_shutdown(seeder_base_url, seeder_process)
        print("packageLifecycle: packaged peers stopped", file=sys.stderr, flush=True)
        if offset_case is not None:
            # Preserve the direct transfer's existing restart and snapshot counts.
            # Observe this separate checkpoint before enabling any peer traffic.
            leecher_log.close()
            leecher_process, leecher_log = _start_daemon(binary, leecher_profile, leecher_log_path)
            log_handles.append(leecher_log)
            if leecher_identity(leecher_process) != app:
                raise RuntimeError("High-part restart changed package identity")
            after_offset = offset_case.checkpoint(read_offset, stopped=True)
            if after_offset != before_offset:
                raise RuntimeError("The verified high part did not survive the offline restart")
            proof.update(status="passed", jobId=offset_case.job, hash=offset_case.digest,
                         before=before_offset, after=after_offset, **offset_case.readback())
            _graceful_shutdown(leecher_base_url, leecher_process)
        ownership = {}
        if selection:
            feature_proof["profileSelection"] = selection.finish()
        if contenders is not None:
            offline = subprocess.run(
                [str(binary), "--profile", str(leecher_profile), "settings", "get", "network.nickname"],
                capture_output=True, text=True, encoding="utf-8", timeout=20, check=False,
            )
            if offline.returncode != 0 or not offline.stdout.strip():
                raise RuntimeError("Offline settings did not acquire the stopped profile")
            ownership["profileOwnership"] = {
                "contenders": contenders,
                "bootstrapSettingsAndRootsUnchanged": True,
                "offlineSettingsAfterShutdown": True,
            }
        return {
            "status": "passed",
            **app,
            **ownership,
            "webuiAssets": len(assets),
            "unauthenticatedStatus": 401,
            "restStatus": True,
            "webuiPanelBackends": panel_routes,
            **feature_proof,
            "gracefulShutdown": True,
            "sharedRoots": 1 if local_single_transfer else PARALLEL_DOWNLOAD_COUNT + 1,
            **parallel_evidence,
            "profile": "fresh-local-only",
            "renderedWebui": bool(rendered_webui),
            **({
                "webuiSettings": rendered_webui["checks"]["settingsForm"],
                "webuiEventStreamNavigationClosures": rendered_webui["checks"]["eventStreamNavigationClosures"],
            } if rendered_webui else {}),
            **({"webuiCategories": rendered_webui["checks"]["categoryEdits"]} if strict_webui else {}),
            **({"publicWebuiCapture": rendered_webui["checks"]["publicCapture"]}
               if public_capture_path is not None else {}),
            "localDownload": {**local_download, "gracefulShutdowns": 3},
        }
    except Exception as error:
        failure = error
        if getattr(error, "package_smoke_diagnostics", {}).get("phase") in (
            "verified-partial", "verified-partial-stop", "packet-diagnostics", "webui-file-link", "webui-mobile",
        ):
            # The check already carries a closed projection. Keep raw logs out of its traceback.
            raise
        # Preserve bounded diagnostics before temporary profiles are removed.
        # REST operation errors can contain less context than the daemon logs.
        for name, base_url, log_path in (
            ("seeder", seeder_base_url, seeder_log_path),
            ("leecher", leecher_base_url, leecher_log_path),
        ):
            _attach_failure_diagnostics(
                error, name, base_url, log_path,
                **({"log_tail_redactions": (str(temp_root), p2p_ip, seeder_base_url, leecher_base_url)}
                   if armv7_delivery_diagnostics else {}),
            )
        raise
    finally:
        _shutdown_or_stop(leecher_base_url, leecher_process)
        if app_run is not None and failure is not None and leecher_process is not None:
            # WHY: the wrapper can exit before its background daemon on a failed
            # launch. The session belongs exclusively to this AppRun invocation.
            with suppress(ProcessLookupError):
                os.killpg(leecher_process.pid, signal.SIGKILL)
        _shutdown_or_stop(seeder_base_url, seeder_process)
        for handle in log_handles:
            if not handle.closed:
                handle.close()
        if selection:
            selection.restore_install()
        if failure is not None:
            _attach_transfer_persistence(failure, "seeder", seeder_log_path)
            _attach_transfer_persistence(failure, "leecher", leecher_log_path)
        if os.name == "nt":
            # The Windows loader can briefly retain the just-stopped EXE.
            time.sleep(1)


def _attach_transfer_persistence(error: Exception, peer: str, log_path: Path) -> None:
    """Keep numeric shutdown counters without copying daemon log text."""
    try:
        with log_path.open("rb") as stream:
            offset = max(0, stream.seek(0, os.SEEK_END) - 64 * 1024)
            stream.seek(offset)
            tail = stream.read(64 * 1024)
    except OSError:
        return
    if offset:
        tail = tail.partition(b"\n")[2]
    text = re.sub(r"\x1b\[[0-9;]*m", "", tail.decode("utf-8", errors="replace"))
    usage = None
    refusals = {}
    for line in text.splitlines():
        if line == DAEMON_START_MARKER:
            usage = None
            refusals.clear()
            continue
        match = re.search(
            r"\btransfer_persistence: transfer persistence usage charged_bytes=([0-9]{1,20}) "
            r"occupied_workers=([0-9]{1,20}) peak_charged_bytes=([0-9]{1,20}) "
            r"peak_occupied_workers=([0-9]{1,20})\s*$", line,
        )
        if match:
            usage = dict(zip(("chargedBytes", "occupiedWorkers", "peakChargedBytes", "peakOccupiedWorkers"),
                             map(int, match.groups()), strict=True))
            refusals.clear()
        match = re.search(
            r"\btransfer_persistence: transfer persistence refusals "
            r'stage="?(admission|publication|upload_read)"? '
            r'cause="?(worker_limit|transient_bytes|resident_workers|filesystem_workers|filesystem_bytes|'
            r'upload_bytes|memory_pressure|durable_work_waiting|request_limit)"? count=([0-9]{1,20})\s*$', line,
        )
        if match and usage is not None:
            stage, cause, count = match.groups()
            refusals[stage, cause] = int(count)
    if usage is None:
        return
    diagnostics = getattr(error, "package_smoke_diagnostics", {"phase": "packaged-lifecycle"})
    summary = {
        **usage, "refusals": [{"stage": stage, "cause": cause, "count": count}
                            for (stage, cause), count in sorted(refusals.items())],
    }
    diagnostics.setdefault("transferPersistence", {})[peer] = summary
    error.package_smoke_diagnostics = diagnostics
    error.add_note(f"{peer} transfer persistence: {json.dumps(summary, sort_keys=True)}")


def _attach_failure_diagnostics(error: Exception, name: str, base_url: str, log_path: Path,
                                *, api_key: str = API_KEY,
                                log_tail_redactions: tuple[str, ...] | None = None) -> None:
    """Retain bounded daemon diagnostics without masking the original failure."""
    if log_tail_redactions is not None:
        # The auxiliary may not have a REST listener. Capture its log before
        # cleanup without issuing another request or exposing fixture inputs.
        try:
            with log_path.open("rb") as stream:
                offset = max(0, stream.seek(0, os.SEEK_END) - 6000)
                stream.seek(offset)
                tail = stream.read(6000)
            if offset:
                tail = tail.partition(b"\n")[2]
            sanitized = sanitize_report_text(tail.decode("utf-8", errors="replace"),
                                             (api_key, *log_tail_redactions))
            error.add_note(f"{name} process log tail: {sanitized[-6000:]}")
        except OSError as diagnostic_error:
            error.add_note(f"{name} process diagnostics unavailable: {type(diagnostic_error).__name__}")
        return
    try:
        logs = request_json(base_url, "GET", "/api/v1/logs?limit=20", api_key)
        error.add_note(f"{name} REST logs: {json.dumps(logs, ensure_ascii=True)[-12000:]}")
    except Exception as diagnostic_error:
        error.add_note(f"{name} REST diagnostics unavailable: {diagnostic_error}")
    try:
        process_log = log_path.read_text(encoding="utf-8", errors="replace")
        if len(process_log) > 12000:
            process_log = process_log[:6000] + "\n... middle omitted ...\n" + process_log[-6000:]
        error.add_note(f"{name} process log: {process_log}")
    except OSError as diagnostic_error:
        error.add_note(f"{name} process diagnostics unavailable: {diagnostic_error}")


def _windows_host_identity() -> dict[str, int]:
    """Read the guest OS machine independently of the Python process bitness."""
    import ctypes
    from ctypes import wintypes

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    get_process = kernel32.GetCurrentProcess
    get_process.argtypes = ()
    get_process.restype = wintypes.HANDLE
    get_process_machines = getattr(kernel32, "IsWow64Process2", None)
    if get_process_machines is None:
        raise RuntimeError("Windows host evidence requires Windows 10 version 1709 or later")
    get_process_machines.argtypes = (
        wintypes.HANDLE, ctypes.POINTER(wintypes.USHORT), ctypes.POINTER(wintypes.USHORT),
    )
    get_process_machines.restype = wintypes.BOOL
    process_machine, native_machine = wintypes.USHORT(), wintypes.USHORT()
    if not get_process_machines(get_process(), ctypes.byref(process_machine), ctypes.byref(native_machine)):
        raise ctypes.WinError(ctypes.get_last_error())
    version = sys.getwindowsversion()
    return {
        "nativeMachine": native_machine.value,
        "validatorProcessMachine": process_machine.value,
        "majorVersion": version.major, "minorVersion": version.minor, "build": version.build,
        "productType": version.product_type,
    }


def _native_windows_10_x86(host: dict[str, int]) -> bool:
    return (host["nativeMachine"] == 0x014C and host["validatorProcessMachine"] == 0
            and (host["majorVersion"], host["minorVersion"], host["productType"]) == (10, 0, 1)
            and 10240 <= host["build"] < 22000)


def _verify_windows_payload(archive: zipfile.ZipFile, *, machine: int, magic: int, minimum: int, error: str) -> None:
    with archive.open("emulebb-rust/emulebb-rust.exe") as executable:
        dos = executable.read(0x40)
        if len(dos) != 0x40 or not dos.startswith(b"MZ"):
            raise RuntimeError(error)
        pe_offset = struct.unpack_from("<I", dos, 0x3C)[0]
        if pe_offset < len(dos):
            raise RuntimeError(error)
        executable.seek(pe_offset)
        header = executable.read(24)
        if len(header) != 24 or not header.startswith(struct.pack("<4sH", b"PE\0\0", machine)):
            raise RuntimeError(error)
        size = struct.unpack_from("<H", header, 20)[0]
        optional = executable.read(size)
        if len(optional) != size or size < minimum or not optional.startswith(struct.pack("<H", magic)):
            raise RuntimeError(error)


def _verify_windows_x86_payload(archive: zipfile.ZipFile) -> None:
    _verify_windows_payload(archive, machine=0x014C, magic=0x010B, minimum=96,
                            error="Windows x86 package requires an i386 PE32 executable")


def _verify_windows_64_payload(archive: zipfile.ZipFile, arch: str) -> None:
    machine, label = {"x64": (0x8664, "AMD64"), "arm64": (0xAA64, "ARM64")}[arch]
    _verify_windows_payload(archive, machine=machine, magic=0x020B, minimum=112,
                            error=f"Windows {arch} package requires an {label} PE32+ executable")


def _smoke_windows(
    asset: Path, temp_root: Path, *, rust_repo: Path, render_webui: bool,
    verify_profile_ownership: bool = False,
    verify_mobile_webui: bool = False,
    expected_identity: dict[str, str] | None = None,
    public_capture_path: Path | None = None,
    verify_x86: bool = False,
) -> dict[str, object]:
    arch = (expected_identity or {}).get("platform") or asset.stem.rsplit("-", 1)[-1]
    with zipfile.ZipFile(asset) as archive:
        if verify_x86:
            _verify_windows_x86_payload(archive)
        else:
            _verify_windows_64_payload(archive, arch)
        archive.extractall(temp_root / "unpacked")
    root = temp_root / "unpacked" / "emulebb-rust"
    binary = root / "emulebb-rust.exe"
    imports = release_imports.windows_runtime_imports(binary)
    result = _smoke_binary(
        binary,
        root / "webui",
        temp_root,
        rust_repo=rust_repo,
        render_webui=render_webui,
        verify_profile_ownership=verify_profile_ownership,
        verify_mobile_webui=verify_mobile_webui,
        expected_identity=expected_identity,
        verify_packet_exclusion=not verify_x86,
        large_file_bits=32 if verify_x86 else (64 if arch == "x64" else None),
        profile_route="portable",
        public_capture_path=public_capture_path,
    )
    if not verify_x86 and arch == "x64":
        from emule_test_harness.windows_console_shutdown import qualify

        result["windowsConsole"] = qualify(binary, rust_repo, temp_root / "console", expected_identity=expected_identity)
    return {**result, "runtimeImports": imports}


def _replace_program_files(stage: Path, root: Path, names: tuple[str, ...], previous: Path) -> None:
    """Swap application files and restore the previous set if a replace fails."""
    previous.mkdir()
    saved, installed = [], []
    try:
        for name in names:
            destination = root / name
            if destination.exists():
                destination.replace(previous / name)
                saved.append(name)
            (stage / name).replace(destination)
            installed.append(name)
    except OSError:
        for name in reversed(installed):
            (root / name).replace(stage / name)
        for name in reversed(saved):
            (previous / name).replace(root / name)
        raise


def _replace_windows_program(archive_path: Path, root: Path) -> Path:
    """Replace only the Windows ZIP's daemon and WebUI in the owned fixture."""
    root.mkdir(parents=True, exist_ok=True)
    binary = root / "emulebb-rust.exe"
    with _temporary_root(directory=root) as stage, zipfile.ZipFile(archive_path) as archive:
        program = "emulebb-rust/emulebb-rust.exe"
        webui = "emulebb-rust/webui/"
        members = [name for name in archive.namelist()
                   if name == program or (name.startswith(webui) and not name.endswith("/"))]
        if (program not in members or webui + "index.html" not in members
                or len({name.casefold() for name in members}) != len(members)
                or any(any(part in {"", ".", ".."} or ":" in part or "\\" in part
                           for part in name.split("/")) for name in members)):
            raise RuntimeError("Windows upgrade ZIP has an incomplete or ambiguous program inventory")
        for name in members:
            with archive.open(name) as source:
                destination = stage.joinpath(*name.split("/")[1:])
                destination.parent.mkdir(parents=True, exist_ok=True)
                with destination.open("wb") as target:
                    shutil.copyfileobj(source, target)
        _replace_program_files(stage, root, ("webui", binary.name), stage / "previous-program")
    return binary


def _replace_linux_program(archive_path: Path, root: Path) -> Path:
    """Replace the executable, profile initializer and WebUI from a verified Linux archive."""
    root.mkdir(parents=True, exist_ok=True)
    names = ("webui", "emulebb-profile-init", "emulebb-rust")
    with _temporary_root(directory=root) as staging:
        _unpack_portable_archive(archive_path, staging)
        stage = staging / "emulebb-rust"
        if not (stage / "webui/index.html").is_file() or not all((stage / name).is_file() for name in names[1:]):
            raise RuntimeError("Linux upgrade archive has an incomplete program inventory")
        _replace_program_files(stage, root, names, staging / "previous-program")
    return root / "emulebb-rust"


def _upgrade_database_state(root: Path) -> tuple[int, str, dict]:
    """Read the schema, profile identity and saved overrides without changing SQLite."""
    path = root / rust_metadata.RUST_PROFILE_METADATA_FILE
    with closing(sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)) as db:
        schema, = db.execute("SELECT schema_version FROM metadata_schema").fetchone()
        identity, = db.execute("SELECT uuid FROM profile").fetchone()
        overrides, = db.execute("SELECT overrides_json FROM app_settings").fetchone()
    return schema, identity, json.loads(overrides)


def _verify_upgrade_partial(base_url: str, job: str, ed2k_hash: str, payload: dict, before: dict) -> dict:
    after = _read_partial_snapshot(base_url, job, ed2k_hash, int(payload["sizeBytes"]))
    if after != before:
        raise RuntimeError("The upgrade did not retain the stopped, verified partial download")
    return after


def _verify_stored_partial(root: Path, job: str, payload: dict, checkpoint: dict) -> Path:
    """Match the stopped job's verified byte ranges to the original seeded file."""
    if re.fullmatch(r"[1-9][0-9]*", job) is None:
        raise RuntimeError("The upgrade fixture returned an invalid persisted job identifier")
    stored = [path for path in root.glob(f"{job}-*/pieces.bin") if path.is_file() and not path.is_symlink()]
    if len(stored) != 1 or not stored[0].resolve().is_relative_to(root.resolve()):
        raise RuntimeError("The isolated upgrade fixture must have one owned partial payload")
    verified = 0
    with stored[0].open("rb") as pieces, Path(str(payload["path"])).open("rb") as seed:
        for index in checkpoint["verifiedPartIndices"]:
            offset = index * rust_metadata.ED2K_PART_SIZE
            length = min(rust_metadata.ED2K_PART_SIZE, int(payload["sizeBytes"]) - offset)
            if length <= 0:
                raise RuntimeError("The upgrade fixture reported a verified range outside the seeded payload")
            seed.seek(offset)
            pieces.seek(offset)
            expected = seed.read(length)
            if len(expected) != length or pieces.read(length) != expected:
                raise RuntimeError("The retained partial file differs from the seeded bytes in a verified range")
            verified += length
    if verified <= 0 or verified != checkpoint["verifiedBytes"]:
        raise RuntimeError("The partial payload proof does not cover every verified byte")
    return stored[0]


def _restore_upgrade_profile(profile: Path, backup: Path, retired: Path) -> None:
    retired.mkdir()
    metadata = rust_metadata.RUST_PROFILE_METADATA_FILE
    settings = rust_client.RUST_PROFILE_SETTINGS_FILE
    for name in (metadata, metadata + "-wal", metadata + "-shm", metadata + "-journal",
                 settings, ".emulebb-profile-upgrade.json"):
        path = profile / name
        if path.exists():
            path.replace(retired / name)
    shutil.copyfile(backup / metadata, profile / metadata)
    # The older daemon checks permissions before it opens the restored TOML.
    rust_client.write_private_text(profile / settings, (backup / settings).read_bytes().decode("utf-8"))


def _verify_portable_profile_transition(
    profile: Path, bootstrap_bytes: bytes, before: tuple[int, str, dict], *, continuity: bool,
) -> tuple[int, Path | None]:
    """Read the candidate's persisted profile and require the selected backup policy."""
    settings = rust_client.RUST_PROFILE_SETTINGS_FILE
    if (profile / settings).read_bytes() != bootstrap_bytes:
        raise RuntimeError("The active bootstrap differs from the old profile")
    backups = list(profile.glob(".emulebb-upgrade-*/backup"))
    backup = None
    if continuity:
        if backups or (profile / ".emulebb-profile-upgrade.json").exists():
            raise RuntimeError("Same-schema continuity unexpectedly created migration state")
    else:
        if len(backups) != 1:
            raise RuntimeError("The profile upgrade did not leave exactly one backup")
        backup, = backups
        if _upgrade_database_state(backup) != before or (backup / settings).read_bytes() != bootstrap_bytes:
            raise RuntimeError("The migration backup differs from the old profile")
    schema, identity, overrides = _upgrade_database_state(profile)
    source_schema, source_identity, source_overrides = before
    if (schema != source_schema if continuity else schema <= source_schema):
        raise RuntimeError("The target profile schema does not match the selected proof mode")
    if (identity, overrides) != (source_identity, source_overrides):
        raise RuntimeError("The candidate did not preserve profile identity and settings overrides")
    return schema, backup


def _smoke_portable_upgrade(
    asset: Path, temp_root: Path, *, rust_repo: Path, expected_identity: dict[str, str],
    old_package: Path, old_sha256: str, old_source: Path, old_revision: str,
    replace_program: Callable[[Path, Path], Path],
    record_stage: Callable[[str], None] = lambda _: None,
    p2p_ip: str | None = None,
    stable_baseline_version: str | None = None, stable_baseline_schema: int | None = None,
) -> dict:
    """Verify migration recovery or same-schema continuity with a real partial download."""
    expected_source_schema = stable_baseline_schema if stable_baseline_version is not None else 147
    schema_source = (rust_repo / "crates/emulebb-metadata/src/schema.rs").read_text(encoding="utf-8")
    schema = re.search(r"^pub const SCHEMA_VERSION: i64 = (\d+);$", schema_source, re.MULTILINE)
    if schema is None or expected_source_schema is None or int(schema[1]) < expected_source_schema:
        raise RuntimeError("Selected source schema does not support the profile baseline")
    continuity = int(schema[1]) == expected_source_schema
    reserved: set[int] = set()
    p2p_ip = p2p_ip or _local_p2p_ip()
    endpoint = _reserve_runtime_server_endpoint(reserved, p2p_ip)
    roots = [temp_root / "seeder", temp_root / "receiver"]
    seeder, receiver = roots
    record_stage("candidate-seeder")
    sender = replace_program(asset, seeder)
    record_stage("baseline-package")
    binary = replace_program(old_package, receiver)
    record_stage("candidate-seeder-identity")
    _verify_cli_identity(sender, expected_identity)
    # The baseline executable initializes its own SQLite schema before the
    # fixture writer configures its controlled server list. A historical
    # receiver can still make public STUN requests on manual connection.
    nickname = "Sample Upgrade Client"
    record_stage("baseline-profile-init")
    subprocess.run([str(binary), "--profile", str(receiver), "settings", "set", "network.nickname", nickname],
                   capture_output=True, text=True, timeout=60, check=True)
    record_stage("baseline-profile-config")
    urls, tcp_ports = [], []
    for root, source in zip(roots, (rust_repo, old_source), strict=True):
        port = _available_unique_port(reserved)
        tcp = _available_unique_port(reserved, host=p2p_ip)
        udp = _available_unique_port(reserved, host=p2p_ip, socket_type=socket.SOCK_DGRAM)
        historical = root == receiver and expected_source_schema in (147, 150)
        _write_profile(root, rust_repo=source, incoming=root / "incoming", rest_port=port, ed2k_port=tcp,
                       kad_port=udp, runtime_server_endpoint=endpoint, p2p_ip=p2p_ip,
                       historical_schema=expected_source_schema if historical else None)
        urls.append(f"http://127.0.0.1:{port}")
        tcp_ports.append(tcp)
    bootstrap = receiver / rust_client.RUST_PROFILE_SETTINGS_FILE
    bootstrap_bytes = bootstrap.read_bytes()
    src, dst = urls
    history = _write_transfer_payload(temp_root / "history" / "eMuleBB.Native.Upgrade.History.bin", 128 * 1024)
    partial = _write_transfer_payload(temp_root / "shared" / TRANSFER_FILE_NAME)
    transfer_temp = receiver / "temp"

    with ExitStack() as stack:
        def launch(executable: Path, root: Path, url: str, *, readiness_stage: str | None = None):
            log = temp_root / f"{root.name}.log"
            process, stream = _start_daemon(executable, root, log)
            stack.enter_context(stream)
            stack.callback(_shutdown_or_stop, url, process)
            if readiness_stage is not None:
                record_stage(readiness_stage)
            return process, _wait_for_rest(url, process, log)

        def begin(payload: dict) -> tuple[str, str]:
            match = publish_shared_tree(src, API_KEY, root=Path(str(payload["path"])).parent, file_name=str(payload["name"]),
                                        timeout_seconds=60.0)["sharedFiles"]["matched"]
            ed2k_hash = str(match["hash"]).lower()
            link = ed2k_link_with_source(match["ed2kLink"], p2p_ip, tcp_ports[0])
            return _admit_direct_download(dst, link, ed2k_hash), ed2k_hash

        def deliver(job: str, ed2k_hash: str, payload: dict) -> dict:
            return _wait_for_download_delivery(dst, job, ed2k_hash, incoming=receiver / "incoming",
                                               expected_size=int(payload["sizeBytes"]),
                                               expected_sha256=str(payload["sha256"]))

        record_stage("candidate-seeder-start")
        source_process, source_app = launch(sender, seeder, src, readiness_stage="candidate-seeder-readiness")
        app = _app_metadata(source_app, expected_identity)
        record_stage("baseline-start")
        old_process, raw_baseline = launch(binary, receiver, dst, readiness_stage="baseline-readiness")
        record_stage("baseline-identity")
        baseline = {"version": stable_baseline_version or raw_baseline.get("version"),
                    "build": "release", "platform": "x64",
                    "channel": "stable" if stable_baseline_version else "nightly", "sourceRevision": old_revision}
        _app_metadata(raw_baseline, baseline)
        _verify_cli_identity(binary, baseline)
        record_stage("candidate-seeder-connect")
        request_json(src, "POST", "/api/v1/servers/operations/connect", API_KEY)
        record_stage("baseline-connect")
        request_json(dst, "POST", "/api/v1/servers/operations/connect", API_KEY)
        record_stage("baseline-history")
        history_job, history_hash = begin(history)
        history_delivery = deliver(history_job, history_hash, history)

        settings = request_document(dst, "GET", "/api/v1/settings", API_KEY)
        request_document(dst, "PATCH", "/api/v1/settings", API_KEY, settings_patch(
            settings, set_values={"transfers": {"downloadLimitBytesPerSecond": PARTIAL_DOWNLOAD_LIMIT_BYTES_PER_SECOND}},
        ))
        record_stage("baseline-partial")
        job, ed2k_hash = begin(partial)
        size = int(partial["sizeBytes"])
        _wait_for_verified_partial(dst, job, ed2k_hash, size)
        if _download_action(dst, "stop", job) != "accepted":
            raise RuntimeError("Baseline download did not accept stop")
        before = _wait_for_verified_partial(dst, job, ed2k_hash, size, stopped=True)
        record_stage("baseline-profile")
        _graceful_shutdown(dst, old_process)
        source_schema, profile_id, source_overrides = _upgrade_database_state(receiver)
        if source_schema != expected_source_schema or source_overrides["network"]["nickname"] != nickname:
            raise RuntimeError(f"The baseline package did not leave the required schema-{expected_source_schema} user profile")
        record_stage("baseline-stored-payload")
        partial_storage = _verify_stored_partial(transfer_temp, job, partial, before)
        if list(receiver.glob(".emulebb-upgrade-*/backup")):
            raise RuntimeError("The old fixture already has a migration backup")

        record_stage("candidate-package")
        replace_program(asset, receiver)
        record_stage("candidate-start")
        new_process, new_app = launch(binary, receiver, dst)
        _app_metadata(new_app, expected_identity)
        record_stage("candidate-continuity" if continuity else "candidate-backup")
        target_schema, backup = _verify_portable_profile_transition(
            receiver, bootstrap_bytes, (source_schema, profile_id, source_overrides), continuity=continuity,
        )
        if target_schema != int(schema[1]):
            raise RuntimeError("The installed candidate schema differs from its pinned source")
        record_stage("candidate-partial")
        after = _verify_upgrade_partial(dst, job, ed2k_hash, partial, before)
        if _verify_stored_partial(transfer_temp, job, partial, after) != partial_storage:
            raise RuntimeError("The candidate changed the selected partial payload path")
        record_stage("candidate-history")
        deliver(history_job, history_hash, history)
        record_stage("candidate-defaults")
        settings = request_document(dst, "GET", "/api/v1/settings", API_KEY)["data"]
        defaults = request_document(src, "GET", "/api/v1/settings", API_KEY)["data"]
        default_names = ("maxConcurrentDownloads", "maxSourcesPerFile")
        for name in default_names:
            saved = settings["saved"]["transfers"][name]
            if (saved["mode"] != "default" or saved != defaults["saved"]["transfers"][name]
                    or settings["effective"]["transfers"][name] != defaults["effective"]["transfers"][name]):
                raise RuntimeError(f"The candidate did not use the target default for transfers.{name}")
        automatic = request_json(dst, "GET", "/api/v1/status", API_KEY)["stats"]["downloadResources"]["concurrency"]
        if (automatic["mode"] != "automatic" or automatic["configuredLimit"] is not None
                or type(automatic["target"]) is not int or automatic["target"] < 1):
            raise RuntimeError("The candidate did not retain computed download concurrency")
        record_stage("candidate-ownership")
        ownership = _reject_offline_profile_writers(binary, receiver, dst, temp_root)

        if backup is not None and stable_baseline_version is None:
            _graceful_shutdown(dst, new_process)

            # Restore before resuming so the old database still refers to the
            # original, intact piece directory and its recorded physical identity.
            record_stage("prepare-rollback")
            _restore_upgrade_profile(receiver, backup, temp_root / "upgraded-profile-files")
            record_stage("rollback-package")
            binary = replace_program(old_package, receiver)
            record_stage("rollback-start")
            try:
                restored_process, restored_app = launch(binary, receiver, dst)
            except (OSError, RuntimeError, TimeoutError) as error:
                message = str(error).lower().rsplit(DAEMON_START_MARKER, 1)[-1]
                for phrase, stage in (
                    ("address already in use", "rollback-bind"),
                    ("profile is already in use", "rollback-lock"),
                    ("database is locked", "rollback-sqlite"),
                    ("failed to open metadata", "rollback-sqlite"),
                    ("unable to open database file", "rollback-sqlite"),
                    ("packaged daemon exited", "rollback-exit"),
                    ("rest readiness", "rollback-readiness"),
                ):
                    if phrase in message:
                        record_stage(stage)
                        break
                raise
            record_stage("rollback-identity")
            _app_metadata(restored_app, baseline)
            record_stage("rollback-state")
            if _upgrade_database_state(receiver) != (source_schema, profile_id, source_overrides):
                raise RuntimeError("The old package did not open the restored database and settings")
            record_stage("rollback-payload")
            _verify_upgrade_partial(dst, job, ed2k_hash, partial, before)
            if _verify_stored_partial(transfer_temp, job, partial, before) != partial_storage:
                raise RuntimeError("Rollback changed the selected partial payload path")
            record_stage("rollback-history")
            deliver(history_job, history_hash, history)
            record_stage("rollback-shutdown")
            _graceful_shutdown(dst, restored_process)

            record_stage("candidate-resume")
            binary = replace_program(asset, receiver)
            new_process, new_app = launch(binary, receiver, dst)
            _app_metadata(new_app, expected_identity)
            _verify_upgrade_partial(dst, job, ed2k_hash, partial, before)
            if _verify_stored_partial(transfer_temp, job, partial, before) != partial_storage:
                raise RuntimeError("Candidate reinstall changed the selected partial payload path")
        else:
            record_stage("candidate-resume")
        request_json(dst, "POST", "/api/v1/servers/operations/connect", API_KEY)
        settings = request_document(dst, "GET", "/api/v1/settings", API_KEY)
        request_document(dst, "PATCH", "/api/v1/settings", API_KEY,
                         settings_patch(settings, reset=("transfers.downloadLimitBytesPerSecond",)))
        if _download_action(dst, "start", job) != "accepted":
            raise RuntimeError("Upgraded download did not accept resume")
        delivery = deliver(job, ed2k_hash, partial)
        _graceful_shutdown(dst, new_process)
        _graceful_shutdown(src, source_process)
    record_stage("complete")
    proof_name = "continuity" if continuity else "upgrade"
    mode_evidence = {"migrationBackupAbsent": True} if continuity else {
        "backupBeforeMigration": True, **({"manualRestore": True} if stable_baseline_version is None else {}),
    }
    return {**app, "status": "passed", proof_name: {
        "baseline": {**baseline, "assetSha256": old_sha256, "schema": source_schema},
        "targetSchema": target_schema, "sameProfile": True, **mode_evidence,
        "bootstrapBytesPreserved": True, "savedOverridesPreserved": True, "profileOwnership": ownership,
        "targetDefaults": [f"transfers.{name}" for name in default_names],
        "automaticConcurrency": automatic,
        "gracefulShutdown": True, "completedHistory": history_delivery,
        "partialDownload": {"before": before, "after": after, "payloadBytesPreserved": True, "delivery": delivery},
    }}


_WINDOWS_PORTABLE_DEVICE_NAME = re.compile(
    r"(?:CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|COM[1-9¹²³]|LPT[1-9¹²³])(?:[. ]|$)", re.IGNORECASE,
)


def _require_portable_directory(path: Path) -> None:
    metadata = path.lstat()
    if (not stat.S_ISDIR(metadata.st_mode)
            or getattr(metadata, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
            or (os.name != "nt" and (metadata.st_uid != os.geteuid() or metadata.st_mode & 0o022))):
        raise RuntimeError(f"unsafe portable archive directory: {path}")


def _extract_portable_stream(stream, destination: Path) -> None:
    """Copy regular portable package members into an owned extraction directory."""
    _require_portable_directory(destination)
    destination = destination.resolve(strict=True)
    members: set[PurePosixPath] = set()
    directories: set[PurePosixPath] = set()
    with tarfile.open(fileobj=stream, mode="r|") as archive:
        for member in archive:
            name = PurePosixPath(member.name)
            if (name.is_absolute() or ".." in name.parts or not name.parts
                    or "\\" in member.name or ":" in member.name
                    or name.parts[0] != "emulebb-rust" or name in members
                    or member.type not in {tarfile.REGTYPE, tarfile.AREGTYPE, tarfile.DIRTYPE}
                    or member.sparse is not None or (len(name.parts) == 1 and not member.isdir())
                    or (os.name == "nt" and any(part.endswith((".", " ")) or _WINDOWS_PORTABLE_DEVICE_NAME.match(part)
                                                for part in name.parts))):
                raise RuntimeError(f"unsafe portable archive member: {member.name}")
            if name in directories and not member.isdir():
                raise RuntimeError(f"unsafe portable archive member collision: {member.name}")
            members.add(name)
            ancestor = name if member.isdir() else name.parent
            try:
                for directory in (*reversed(ancestor.parents[:-1]), ancestor):
                    path = destination.joinpath(*directory.parts)
                    if directory in directories:
                        _require_portable_directory(path)
                    else:
                        path.mkdir(mode=0o700)
                        directories.add(directory)
                if member.isdir():
                    continue
                target = destination.joinpath(*name.parts)
                source = archive.extractfile(member)
                if source is None:
                    raise RuntimeError(f"unreadable portable archive member: {member.name}")
                with source, target.open("xb") as output:
                    shutil.copyfileobj(source, output)
                mode = (member.mode & 0o755) | 0o600
                target.chmod(mode if mode & stat.S_IXUSR else mode & ~0o111)
            except FileExistsError as error:
                raise RuntimeError(f"unsafe portable archive member collision: {member.name}") from error


RELEASE_PACKAGE_SCHEMA = "emulebb.rust.package/2"
PERSISTENCE_QUALIFICATION_PACKAGE_SCHEMA = "emulebb.rust-persistence-qualification-package.v1"


def _verify_package_manifest(asset: Path, expected_source_sha: str, expected_version: str,
                              expected_target: str | None = None, *,
                              expected_schema: str = RELEASE_PACKAGE_SCHEMA) -> dict:
    """Verify canonical package provenance and SBOM bytes before any launch."""
    if expected_schema not in (RELEASE_PACKAGE_SCHEMA, PERSISTENCE_QUALIFICATION_PACKAGE_SCHEMA):
        raise ValueError("Unsupported package manifest schema")
    if re.fullmatch(r"[0-9a-f]{40}", expected_source_sha) is None:
        raise RuntimeError("Package smoke requires a full lowercase source SHA")
    manifest = json.loads(asset.with_name(asset.name + ".manifest.json").read_text(encoding="utf-8"))
    # The standard Windows ZIP producer identifies x64 through its platform
    # field. Confirm that legacy manifest shape against the actual PE header.
    windows_x64_zip = (expected_schema == RELEASE_PACKAGE_SCHEMA and expected_target == "x86_64-pc-windows-msvc"
                       and "target" not in manifest and manifest.get("platform") == "x64"
                       and manifest.get("package") == "emulebb-rust" and manifest.get("configuration") == "Release"
                       and manifest.get("executable") == "emulebb-rust/emulebb-rust.exe"
                       and asset.name == f"emulebb-rust-v{expected_version}-windows-x64.zip")
    if (manifest.get("schema") != expected_schema or manifest.get("version") != expected_version
            or manifest.get("asset") != asset.name or manifest.get("sha256") != file_sha256(asset)
            or manifest.get("sourceDirty") is not False
            or (expected_target is not None and manifest.get("target") != expected_target and not windows_x64_zip)
            or manifest.get("source", {}).get("emulebbRust", {}).get("commit") != expected_source_sha):
        raise RuntimeError("Package checksum or source provenance mismatch")
    if expected_target == "x86_64-pc-windows-msvc":
        with zipfile.ZipFile(asset) as archive:
            _verify_windows_64_payload(archive, "x64")
    sbom_name = manifest.get("sbom")
    if (not isinstance(sbom_name, str) or not sbom_name or Path(sbom_name).name != sbom_name
            or "/" in sbom_name or "\\" in sbom_name
            or not (asset.parent / sbom_name).is_file()
            or file_sha256(asset.parent / sbom_name) != manifest.get("sbomSha256")):
        raise RuntimeError("Package SBOM checksum or path does not match provenance")
    return manifest


def _audit_portable_elf(executable: Path, port: PortablePort) -> dict[str, object]:
    """Check the executable ABI independently of the manifest and REST identity."""
    if not executable.is_file() or stat.S_IMODE(executable.stat().st_mode) != 0o755:
        raise RuntimeError(f"Portable archive requires an executable 0755 {executable.name}")
    with executable.open("rb") as stream:
        header = stream.read(64)
    elf_class = port.elf_bits // 32
    data_encoding, endian = (1, "<") if port.byte_order == "little" else (2, ">")
    offset = 48 if port.elf_bits == 64 else 36
    if (len(header) < 64 or header[:7] != b"\x7fELF" + bytes((elf_class, data_encoding, 1))
            or header[7] not in port.elf_os_abi
            or struct.unpack_from(f"{endian}H", header, 18)[0] != port.elf_machine
            or struct.unpack_from(f"{endian}I", header, offset)[0] & port.abi_flags[0] != port.abi_flags[1]):
        raise RuntimeError(f"Portable archive has the wrong ELF ABI in {executable.name}")
    audit = subprocess.check_output(["readelf", "-l", "-d", str(executable)], text=True, timeout=30,
                                    env={**os.environ, "LC_ALL": "C"})
    interpreters = re.findall(r"Requesting program interpreter:\s*([^\]\s]+)", audit)
    libraries = re.findall(r"\(NEEDED\).*?\[([^\]]+)\]", audit)
    if interpreters != [port.interpreter] or not libraries:
        raise RuntimeError(f"Portable archive has the wrong dynamic runtime in {executable.name}")
    return {"elfBits": port.elf_bits, "elfMachine": port.elf_machine, "interpreter": port.interpreter,
            "dynamicLibraries": libraries}


def _verify_portable_port(root: Path, manifest: dict, port: PortablePort) -> dict[str, object]:
    expected_files = manifest.get("files")
    if not isinstance(expected_files, dict) or not expected_files:
        raise RuntimeError("Portable archive manifest is missing its file inventory")
    files = {path.relative_to(root.parent).as_posix(): file_sha256(path)
             for path in root.rglob("*") if path.is_file()}
    sbom_member = "emulebb-rust/SBOM.spdx.json"
    if sbom_member in files:
        if files[sbom_member] != manifest.get("sbomSha256"):
            raise RuntimeError("Portable archive SBOM differs from its manifest")
        if sbom_member not in expected_files:
            files.pop(sbom_member)
    if files != expected_files:
        raise RuntimeError("Portable archive inventory or bytes differ from its manifest")
    names = ("emulebb-rust", "emulebb-profile-init") if port.target.endswith(("gnu", "gnueabihf")) else ("emulebb-rust",)
    return {"target": port.target, "guestOS": platform.system(), "guestMachine": platform.machine(),
            "guestKernel": platform.release(), "archiveFiles": len(files),
            "executables": {name: _audit_portable_elf(root / name, port) for name in names}}


def _verify_sparse_large_offset(directory: Path) -> dict[str, int]:
    """Exercise 64-bit file offsets on the filesystem used by the 32-bit guest."""
    offset = 4 * 1024**3 + 4096
    token = b"eMuleBB portable offset fixture"
    with tempfile.TemporaryFile(dir=directory) as fixture:
        fixture.seek(offset)
        fixture.write(token)
        fixture.flush()
        os.fsync(fixture.fileno())
        storage = os.fstat(fixture.fileno())
        fixture.seek(offset)
        allocated = storage.st_blocks * 512
        if (storage.st_size != offset + len(token) or fixture.read(len(token)) != token
                or allocated > 1024 * 1024):
            raise RuntimeError("Portable guest failed the sparse file check above 4 GiB")
    return {"offsetBytes": offset, "logicalSizeBytes": storage.st_size, "allocatedBytes": allocated}


def _unpack_portable_archive(asset: Path, temp_root: Path) -> None:
    with subprocess.Popen(["zstd", "--decompress", "--stdout", "--", str(asset)],
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE) as process:
        try:
            _extract_portable_stream(process.stdout, temp_root)
        except BaseException:
            process.kill()
            process.communicate()
            raise
        _, errors = process.communicate()
        if process.returncode:
            raise RuntimeError(f"portable archive decompression failed: {errors.decode(errors='replace')[-2000:]}")


def _smoke_portable_archive(asset: Path, temp_root: Path, *, rust_repo: Path,
                            render_webui: bool, verify_profile_ownership: bool = False,
                            verify_mobile_webui: bool = False,
                            expected_identity: dict[str, str] | None = None,
                            public_capture_path: Path | None = None,
                            portable_port: tuple[PortablePort, dict] | None = None,
                            local_single_transfer: bool = False, armv7_delivery_diagnostics: bool = False) -> dict[str, object]:
    _unpack_portable_archive(asset, temp_root)
    root = temp_root / "emulebb-rust"
    evidence = None
    if portable_port is not None:
        port, manifest = portable_port
        evidence = _verify_portable_port(root, manifest, port)
        if port.elf_bits == 32:
            evidence["sparseLargeFile"] = _verify_sparse_large_offset(temp_root)
    result = _smoke_binary(root / "emulebb-rust", root / "webui", temp_root,
                           rust_repo=rust_repo, render_webui=render_webui,
                           verify_profile_ownership=verify_profile_ownership, expected_identity=expected_identity,
                           verify_mobile_webui=verify_mobile_webui,
                           public_capture_path=public_capture_path, local_single_transfer=local_single_transfer,
                           profile_route="portable" if portable_port is None else None,
                           **({"armv7_delivery_diagnostics": True} if armv7_delivery_diagnostics else {}))
    if evidence is not None:
        result["portableAbi"] = evidence
    return result


def _smoke_linux_deb(
    asset: Path, temp_root: Path, *, rust_repo: Path, render_webui: bool,
    verify_profile_ownership: bool = False,
    expected_identity: dict[str, str] | None = None,
    public_capture_path: Path | None = None,
) -> dict[str, object]:
    extracted = temp_root / "deb"
    subprocess.run(["dpkg-deb", "-x", str(asset), str(extracted)], check=True)
    root = extracted / "usr" / "lib" / "emulebb-rust"
    if not (extracted / "usr" / "bin" / "emulebb-rust-launch").is_file():
        raise RuntimeError("DEB is missing its browser launcher")
    return _smoke_binary(
        root / "emulebb-rust",
        root / "webui",
        temp_root,
        rust_repo=rust_repo,
        render_webui=render_webui,
        verify_profile_ownership=verify_profile_ownership,
        expected_identity=expected_identity,
        verify_packet_exclusion=True,
        public_capture_path=public_capture_path,
    )


def _smoke_basic_startup(binary: Path, webui: Path, temp_root: Path,
                         expected_identity: dict[str, str]) -> dict[str, object]:
    """Use the packaged CLI to create a compatible, local-only profile before startup."""
    _probe_linux_interface_pinning()
    _verify_cli_identity(binary, expected_identity)
    profile = temp_root / "profile"
    profile.mkdir()
    rest_port = _available_port()
    rust_client.write_private_text(profile / rust_client.RUST_PROFILE_SETTINGS_FILE,
                                   f'[rest]\nbind_addr = "127.0.0.1:{rest_port}"\napi_key = "{API_KEY}"\n')
    # WHY: the published daemon owns its SQLite schema. The full transfer
    # fixture writes the current source schema and cannot seed older packages.
    for key in ("network.autoConnect", "network.kadEnabled", "network.ed2kEnabled",
                "network.nat.enabled", "sharing.scanOnStartup"):
        subprocess.run([str(binary), "--profile", str(profile), "settings", "set", key, "false"],
                       check=True, timeout=20)
    base_url = f"http://127.0.0.1:{rest_port}"
    log_path = temp_root / "daemon.log"
    process, log = _start_daemon(binary, profile, log_path)
    try:
        app = _app_metadata(_wait_for_rest(base_url, process, log_path), expected_identity)
        _verify_unauthenticated_status(base_url)
        status = request_json(base_url, "GET", "/api/v1/status", API_KEY)
        if not isinstance(status.get("stats"), dict):
            raise RuntimeError("Packaged REST status is invalid.")
        index = _request(base_url + "/")
        html = index.decode("utf-8")
        assets = _webui_asset_paths(html)
        if (WEBUI_TITLE not in html or '<div id="app"></div>' not in html or not assets
                or index != (webui / "index.html").read_bytes()
                or any(_request(base_url + path) != (webui / path.lstrip("/")).read_bytes() for path in assets)):
            raise RuntimeError("The served WebUI does not match the complete installed package.")
        _graceful_shutdown(base_url, process)
    finally:
        _shutdown_or_stop(base_url, process)
        log.close()
    return {"status": "passed", **app, "profile": "fresh-local-only", "unauthenticatedStatus": 401,
            "restStatus": True, "webuiAssets": len(assets), "gracefulShutdown": True}


def _musl_guest_id(package_format: str, machine: str) -> str:
    return "archarm" if package_format == "arch" and machine == "aarch64" else package_format


def _installed_ca_count(system_root: Path) -> int:
    """Read only the installed guest's system bundle, without falling back to other trust stores."""
    import ssl

    bundle = system_root / "etc/ssl/certs/ca-certificates.crt"
    try:
        trusted = ssl.create_default_context(cafile=str(bundle)).cert_store_stats()["x509_ca"]
    except OSError as error:
        raise RuntimeError(f"Cannot load installed CA bundle: {bundle}") from error
    if type(trusted) is not int or trusted < 1:
        raise RuntimeError("Installed CA bundle has no trusted CA certificates.")
    return trusted


def _audit_installed_musl(manifest: dict, distro: str, *, system_root: Path) -> dict[str, object]:
    """Match the entire installed payload and verify its static ABI and CA bundle."""
    files = manifest["files"]
    actual = {"usr/bin/emulebb-rust"}
    for directory in ("usr/lib/emulebb-rust", "usr/share/licenses/emulebb-rust"):
        actual.update(path.relative_to(system_root).as_posix()
                      for path in (system_root / directory).rglob("*") if path.is_file() or path.is_symlink())
    if (actual != set(files) or any((system_root / path).is_symlink() or not (system_root / path).is_file()
                                   or file_sha256(system_root / path) != files[path] for path in actual)):
        raise RuntimeError("Installed package inventory or bytes differ from the source payload and launcher.")

    candidates = {"x86_64": "Advanced Micro Devices X86-64", "aarch64": "AArch64"}
    machine = platform.machine()
    os_release = platform.freedesktop_os_release()
    if (os_release["ID"] != _musl_guest_id(distro, machine) or machine not in candidates
            or manifest.get("target") != f"{machine}-unknown-linux-musl"):
        raise RuntimeError("Installed native package requires its matching Linux distribution and CPU.")
    daemon = system_root / "usr/lib/emulebb-rust/emulebb-rust"
    headers = subprocess.check_output(["readelf", "--file-header", "--program-headers", "--dynamic", str(daemon)],
                                      text=True, timeout=30, env={**os.environ, "LC_ALL": "C"})
    if (not re.search(r"(?m)^\s*Class:\s+ELF64$", headers)
            or not re.search(rf"(?m)^\s*Machine:\s+{candidates[machine]}$", headers)
            or re.search(r"\bINTERP\b|\(NEEDED\)", headers)):
        raise RuntimeError("Installed daemon has a mismatched architecture or needs dynamic runtime libraries.")
    if distro == "alpine":
        dependencies = subprocess.check_output(["apk", "info", "--depends", "emulebb-rust"], text=True, timeout=30)
        if "ca-certificates" not in dependencies.splitlines():
            raise RuntimeError("Alpine package does not declare its CA certificate dependency.")
        tool_packages = ["apk", "list", "--installed", "apk-tools", "ca-certificates"]
    else:
        tool_packages = ["pacman", "-Q", "pacman", "ca-certificates"]
    inventory = subprocess.check_output(tool_packages, text=True, timeout=30).splitlines()
    return {"distribution": os_release["ID"], "distributionVersion": os_release.get("VERSION_ID"),
            "distributionBuildId": os_release.get("BUILD_ID"), "kernel": platform.release(),
            "cpu": machine, "installedFileCount": len(files), "dynamicLibraries": [],
            "packageTools": inventory, "trustedCACertificates": _installed_ca_count(system_root)}


def _audit_installed_deb(asset: Path, temp_root: Path, system_root: Path, *, manifest: dict,
                         os_release: dict[str, str], machine: str) -> dict[str, object]:
    """Check the installed guest's CA roots and match its DEB metadata and files to the package."""
    from emule_test_harness.release_deb import require_ca_dependency

    architecture = {"x86_64": "amd64", "aarch64": "arm64"}[machine]
    metadata = subprocess.check_output(
        ["dpkg-query", "-W", "-f=${db:Status-Status}\\t${Architecture}\\t${Version}\\t${Depends}", "emulebb-rust"],
        text=True, timeout=30,
    ).strip()
    dependencies = manifest["runtimeDependencies"]
    if metadata.split("\t") != ["installed", architecture, manifest["version"], dependencies]:
        raise RuntimeError("Installed DEB metadata differs from the selected package.")
    require_ca_dependency(dependencies)
    extracted = temp_root / "deb"
    subprocess.run(["dpkg-deb", "--extract", str(asset.resolve()), str(extracted)], check=True)
    files = [path for path in extracted.rglob("*") if path.is_file() or path.is_symlink()]
    for packaged in files:
        installed = system_root / packaged.relative_to(extracted)
        if packaged.is_symlink():
            matches = installed.is_symlink() and installed.readlink() == packaged.readlink()
        else:
            matches = not installed.is_symlink() and installed.is_file() and file_sha256(installed) == file_sha256(packaged)
        if not matches:
            raise RuntimeError("Installed DEB bytes differ from the selected package.")
    return {"distribution": os_release["ID"], "distributionVersion": os_release.get("VERSION_ID"),
            "kernel": platform.release(), "cpu": machine, "packageArchitecture": architecture,
            "runtimeDependencies": dependencies, "installedFileCount": len(files),
            "trustedCACertificates": _installed_ca_count(system_root)}


def _smoke_installed_linux(asset: Path, temp_root: Path, *, manifest: dict | None = None, basic_deb: bool = False,
                           full_installed_musl: bool = False, system_root: Path = Path("/"),
                           **options) -> dict[str, object]:
    """Inside a disposable guest, exercise the installed binary and preserve profile data."""
    root = system_root / "usr/lib/emulebb-rust"
    registered = system_root / "usr/bin/emulebb-rust"
    if root.exists() or registered.exists():
        raise RuntimeError("Installed-package smoke requires a disposable guest with no existing eMuleBB package.")
    if asset.suffix == ".deb":
        manager, install, remove = "apt-get", ["-y", "install"], ["-y", "remove"]
    elif asset.suffix == ".rpm":
        manager, install, remove = "dnf", ["-y", "install"], ["-y", "remove"]
    elif asset.name.endswith("-arch.pkg.tar.zst"):
        manager, install, remove = "pacman", ["-U", "--noconfirm"], ["-R", "--noconfirm"]
    elif asset.name.endswith("-alpine.apk"):
        # A diskless guest only needs the local candidate for this boot.
        manager, install, remove = "apk", ["add", "--force-non-repository"], ["del"]
    else:
        raise ValueError("Installed Linux smoke requires a DEB, RPM, Arch package, or Alpine APK.")
    distro = {"pacman": "arch", "apk": "alpine"}.get(manager)
    if full_installed_musl and not distro:
        raise ValueError("Full installed musl smoke requires an Arch package or Alpine APK.")
    if distro and (manifest is None or manifest.get("format") != distro
                   or platform.freedesktop_os_release()["ID"] != _musl_guest_id(distro, platform.machine())
                   or manifest.get("target") != f"{platform.machine()}-unknown-linux-musl"):
        raise RuntimeError("Installed native package requires its matching manifest, distribution, and CPU.")
    if basic_deb:
        if manager != "apt-get" or platform.system() != "Linux":
            raise RuntimeError("Basic installed DEB smoke requires a Linux DEB package and guest.")
        launcher = system_root / "usr/bin/emulebb-rust-launch"
        if launcher.exists() or launcher.is_symlink():
            raise RuntimeError("Basic installed DEB smoke requires a guest with no existing eMuleBB launcher.")
        os_release = platform.freedesktop_os_release()
        machine = platform.machine()
        expected_machine = {"x64": "x86_64", "arm64": "aarch64"}.get(
            (options.get("expected_identity") or {}).get("platform"))
        if (os_release["ID"] not in {"debian", "ubuntu"} or machine != expected_machine or manifest is None
                or manifest.get("platform") != f"linux-{machine}" or not manifest.get("runtimeDependencies")):
            raise RuntimeError("Basic installed DEB smoke requires matching Debian or Ubuntu, CPU, and manifest.")
    if (distro or basic_deb) and not options.get("expected_identity"):
        raise RuntimeError("Installed native package startup requires exact release identity.")
    subprocess.run([manager, *install, str(asset.resolve())], check=True)
    try:
        package_audit = None
        if distro or basic_deb:
            if basic_deb:
                package_audit = _audit_installed_deb(asset, temp_root, system_root, manifest=manifest,
                                                     os_release=os_release, machine=machine)
            else:
                package_audit = _audit_installed_musl(manifest, distro, system_root=system_root)
        if basic_deb or (distro and not full_installed_musl):
            result = _smoke_basic_startup(registered, root / "webui", temp_root, options["expected_identity"])
        else:
            result = _smoke_binary(registered, root / "webui", temp_root, **options)
        if package_audit is not None:
            result["installedPackageAudit"] = package_audit
        profiles = {path: file_sha256(path) for path in temp_root.rglob("emulebb-rust-metadata.db")}
        if not profiles:
            raise RuntimeError("Installed lifecycle did not create a profile database.")
        retained_profiles = profiles.copy()
        if full_installed_musl:
            settings = list(temp_root.rglob(rust_client.RUST_PROFILE_SETTINGS_FILE))
            if not settings:
                raise RuntimeError("Installed musl lifecycle did not create profile settings.")
            retained_profiles.update({path: file_sha256(path) for path in settings})
        elif distro or basic_deb:
            config = temp_root / "profile" / rust_client.RUST_PROFILE_SETTINGS_FILE
            retained_profiles[config] = file_sha256(config)
    finally:
        subprocess.run([manager, *remove, "emulebb-rust"], check=True, timeout=120)
    if (registered.exists() or (distro and (root.exists() or (system_root / "usr/share/licenses/emulebb-rust").exists()))
            or (basic_deb and (root.exists() or launcher.exists() or launcher.is_symlink()))
            or any(not path.is_file() or file_sha256(path) != digest for path, digest in retained_profiles.items())):
        raise RuntimeError("Package removal left its command or changed a disposable profile database.")
    result["packageManager"] = manager
    result["uninstallPreservedProfiles"] = len(profiles)
    return result


def _verify_launched_daemon(process: subprocess.Popen[str], binary: Path, profile: Path) -> int:
    """Require the launcher's only child to run the audited daemon with our disposable profile."""
    import psutil

    children = psutil.Process(process.pid).children()
    if (len(children) != 1 or not binary.samefile(children[0].exe())
            or children[0].cmdline()[1:] != ["--profile", str(profile)]):
        raise RuntimeError("Launcher must start exactly one packaged daemon with the selected profile")
    return children[0].pid


def _smoke_linux_appimage(
    asset: Path, temp_root: Path, *, rust_repo: Path, render_webui: bool,
    verify_profile_ownership: bool = False,
    expected_identity: dict[str, str] | None = None,
    public_capture_path: Path | None = None,
) -> dict[str, object]:
    extracted = temp_root / "appimage"
    extracted.mkdir()
    # WHY: release artifacts can be mounted read-only. Only the disposable
    # execution copy may need an executable bit after crossing a filesystem.
    executable = extracted / asset.name
    shutil.copyfile(asset, executable)
    os.chmod(executable, executable.stat().st_mode | stat.S_IXUSR)
    subprocess.run(
        [str(executable), "--appimage-extract"],
        cwd=extracted,
        check=True,
        stdout=subprocess.DEVNULL,
    )
    root = extracted / "squashfs-root"
    app_run = root / "AppRun"
    if not app_run.is_file() or app_run.is_symlink():
        raise RuntimeError("AppImage is missing a regular AppRun launcher")
    package = root / "usr" / "lib" / "emulebb-rust"
    binary = package / "emulebb-rust"
    evidence: dict[str, object] = {"appImageEntryPoint": app_run.name}
    if shutil.which("readelf"):
        port = _APPIMAGE_PORTS.get(asset.stem.rsplit("-", 1)[-1])
        if port is None or (expected_identity is not None and expected_identity["platform"] != port.application_arch):
            raise RuntimeError("AppImage filename does not match the selected CPU")
        audit = _audit_portable_elf(binary, port)
        libraries = audit["dynamicLibraries"]
        if "libc.so.6" not in libraries or any(not re.fullmatch(r"[A-Za-z0-9_.+-]+", name) for name in libraries):
            raise RuntimeError("AppImage daemon requires GNU libc and shared library names without paths")
        evidence["daemonElf"] = audit
    elif expected_identity is not None and expected_identity["channel"] == "stable":
        raise RuntimeError("Stable AppImage dependency inspection requires readelf from binutils")
    result = _smoke_binary(
        binary,
        package / "webui",
        temp_root,
        rust_repo=rust_repo,
        render_webui=render_webui,
        verify_profile_ownership=verify_profile_ownership,
        expected_identity=expected_identity,
        public_capture_path=public_capture_path,
        app_run=app_run,
        profile_route="appimage",
    )
    return {**result, **evidence}


@contextmanager
def _mounted_macos_app(asset: Path, temp_root: Path):
    mount = temp_root / "mounted"
    mount.mkdir()
    subprocess.run(["hdiutil", "attach", "-readonly", "-nobrowse", "-mountpoint", str(mount),
                    str(asset)], check=True, timeout=60, stdout=subprocess.DEVNULL)
    try:
        app = mount / "eMuleBB Rust.app"
        if not (app / "Contents" / "MacOS" / "launch").is_file():
            raise RuntimeError("DMG app is missing its browser launcher")
        yield app
    finally:
        subprocess.run(["hdiutil", "detach", str(mount)], check=True, timeout=60,
                       stdout=subprocess.DEVNULL)


def _install_macos_app(asset: Path, temp_root: Path, arch: str) -> tuple[Path, str, list[str]]:
    """Detach the image before inspecting and exercising the installed daemon and WebUI."""
    expected_machine = {"x64": "x86_64", "arm64": "arm64"}[arch]
    if platform.system() != "Darwin" or platform.machine() != expected_machine:
        raise RuntimeError("DMG lifecycle requires native macOS on the selected CPU.")
    # Darwin may report x86_64 to a translated Python process on Apple Silicon.
    translated = subprocess.check_output(["sysctl", "-in", "sysctl.proc_translated"], text=True, timeout=10).strip()
    if translated not in ("", "0"):
        raise RuntimeError("DMG lifecycle requires native execution outside Rosetta.")
    with _mounted_macos_app(asset, temp_root) as mounted:
        installed = temp_root / mounted.name
        subprocess.run(["ditto", str(mounted), str(installed)], check=True)
    root = installed / "Contents" / "MacOS"
    binary = root / "emulebb-rust"
    slices = sorted(subprocess.check_output(["lipo", "-archs", str(binary)], text=True, timeout=30).split())
    return root, expected_machine, slices


def _smoke_macos(
    asset: Path, temp_root: Path, *, rust_repo: Path, render_webui: bool,
    verify_profile_ownership: bool = False,
    expected_identity: dict[str, str] | None = None,
    public_capture_path: Path | None = None,
) -> dict[str, object]:
    arch = (expected_identity or {}).get("platform") or asset.stem.rsplit("-", 1)[-1]
    root, expected_machine, slices = _install_macos_app(asset, temp_root, arch)
    if slices != [expected_machine]:
        raise RuntimeError(f"Thin macOS daemon must contain only the {expected_machine} Mach-O slice.")
    binary = root / "emulebb-rust"
    imports = release_imports.macos_runtime_imports(binary, slices)
    result = _smoke_binary(
        binary,
        root / "webui",
        temp_root,
        rust_repo=rust_repo,
        render_webui=render_webui,
        verify_profile_ownership=verify_profile_ownership,
        expected_identity=expected_identity,
        public_capture_path=public_capture_path,
        app_run=root / "launch",
        profile_route="bundle",
    )
    return {**result, "installedApp": True, "machOSlices": slices, "executedSlice": expected_machine,
            "macOSVersion": platform.mac_ver()[0], "runtimeImports": imports}


def _verify_universal2_candidate(asset: Path, expected_source: str, expected_version: str,
                                 expected_sha256: str) -> tuple[dict, str]:
    """Bind the DMG and its producer receipt to the independently selected candidate."""
    receipt = asset.parent / "candidate.json"
    if asset.is_symlink() or receipt.is_symlink() or not receipt.is_file():
        raise RuntimeError("Universal2 requires a regular DMG and producer receipt.")
    raw = receipt.read_bytes()
    manifest = json.loads(raw)
    source = manifest.get("source", {}).get("emulebbRust", {}).get("commit")
    if (manifest.get("status") != "candidate" or manifest.get("asset") != asset.name
            or manifest.get("version") != expected_version or source != expected_source
            or manifest.get("sha256") != expected_sha256 or file_sha256(asset) != expected_sha256):
        raise RuntimeError("Universal2 candidate checksum, source, or asset identity mismatch.")
    return manifest, hashlib.sha256(raw).hexdigest()


def _smoke_macos_universal2(asset: Path, temp_root: Path, *, expected_identity: dict[str, str]) -> dict[str, object]:
    """Install one Universal2 app copy and run the native slice on the selected macOS CPU."""
    root, expected_machine, slices = _install_macos_app(asset, temp_root, expected_identity["platform"])
    binary = root / "emulebb-rust"
    if slices != ["arm64", "x86_64"]:
        raise RuntimeError("Universal2 daemon must contain exactly arm64 and x86_64 Mach-O slices.")
    subprocess.run(["codesign", "--verify", "--all-architectures", str(binary)], check=True, timeout=60)
    imports = release_imports.macos_runtime_imports(binary, slices)
    result = _smoke_basic_startup(binary, root / "webui", temp_root, expected_identity)
    return {**result, "installedApp": True, "machOSlices": slices, "executedSlice": expected_machine,
            "macOSVersion": platform.mac_ver()[0], "runtimeImports": imports}


def _write_smoke_failure(path: Path, *, error: Exception, asset: str, digest: str,
                         source_sha: str, harness_sha: str, http_socket_timeout_seconds: int | None = None) -> None:
    """Retain controlled failure fields without uploading exception text or daemon logs."""
    report = {"schema": "emulebb.rust.package-smoke-failure/1", "status": "failed",
              "asset": asset, "assetSha256": digest, "sourceSha": source_sha, "harnessSha": harness_sha,
              "errorType": type(error).__name__,
              **({"httpSocketTimeoutSeconds": http_socket_timeout_seconds}
                 if http_socket_timeout_seconds is not None else {}),
              **({"peerConnectionTimeout": "package-default"} if USE_PACKAGE_PEER_TIMEOUT.get() else {}),
              **getattr(error, "package_smoke_diagnostics", {"phase": "packaged-lifecycle"})}
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("x", encoding="utf-8") as stream:
        json.dump(report, stream, indent=2, sort_keys=True)
        stream.write("\n")


@contextmanager
def _smoke_timeouts(http_seconds: int | None, *, use_package_peer_timeout: bool = False):
    http_token = HTTP_TIMEOUT_SECONDS.set(HTTP_TIMEOUT_SECONDS.get() if http_seconds is None else http_seconds)
    peer_token = USE_PACKAGE_PEER_TIMEOUT.set(use_package_peer_timeout)
    try:
        yield
    finally:
        USE_PACKAGE_PEER_TIMEOUT.reset(peer_token)
        HTTP_TIMEOUT_SECONDS.reset(http_token)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--release-dir", type=Path, required=True)
    parser.add_argument("--release-version", required=True)
    parser.add_argument("--rust-repo", type=Path, help="Rust source for the full transfer fixture.")
    parser.add_argument("--report-path", type=Path)
    parser.add_argument("--failure-report-path", type=Path, help="Retain a separate sanitized failure receipt.")
    parser.add_argument("--armv7-delivery-diagnostics", action="store_true",
                        help="Retain delivery ownership evidence from a full native ARMv7 GNU replay.")
    parser.add_argument("--target-os", required=True, choices=("windows", "linux", "macos", "freebsd"))
    linux_ports = tuple(arch for os_name, arch in PORTABLE_PORTS if os_name == "linux")
    parser.add_argument("--platform", required=True, choices=("x64", "ARM64", "x86", *linux_ports))
    parser.add_argument("--linux-libc", choices=("gnu", "musl"), help="Test the selected portable Linux archive.")
    parser.add_argument("--linux-install", choices=("deb", "rpm", "arch", "alpine"),
                        help="Install and remove this package in a disposable Linux guest.")
    parser.add_argument("--verify-deb-install", action="store_true",
                        help="Also verify this Stable run's DEB installation on native Debian and Ubuntu containers.")
    parser.add_argument("--full-installed-musl", action="store_true",
                        help="Run the full transfer lifecycle on an installed native Arch or Alpine package.")
    parser.add_argument("--basic-deb-sha256",
                        help="Run schema-independent DEB install smoke against an independently selected package digest.")
    parser.add_argument("--macos-universal2-sha256",
                        help="Select the Universal2 candidate JSON and DMG by the producer's exact DMG digest.")
    parser.add_argument("--expected-source-sha", required=True, help="Full clean source revision required for every tested package.")
    parser.add_argument("--expected-harness-sha", help="Full harness revision for a retained or newly ported package.")
    parser.add_argument("--retained-package-sha256", help="Independently supplied digest of the selected package.")
    parser.add_argument("--upgrade-from-windows-zip", type=Path,
                        help="Run the Windows x64 profile upgrade witness with the published schema-147 ZIP.")
    parser.add_argument("--upgrade-from-linux-archive", type=Path,
                        help="Run the Linux x64 musl upgrade witness with the published schema-147 archive.")
    parser.add_argument("--upgrade-from-sha256", help="Independently pinned SHA-256 of the baseline package.")
    parser.add_argument("--upgrade-from-rust-repo", type=Path, help="Clean Rust checkout from the baseline package.")
    parser.add_argument("--upgrade-from-stable-version",
                        help="Use this published Stable version as the profile baseline.")
    parser.add_argument("--upgrade-from-stable-schema", type=int)
    parser.add_argument("--portable-http-timeout-seconds", type=int, metavar="SECONDS",
                        help="Set a 3–30 second socket timeout for a registered native portable port (default: 3).")
    parser.add_argument("--local-portable-single-transfer", action="store_true",
                        help="Run one verified transfer and restart for a local development GNU portable package.")
    parser.add_argument("--require-large-file-offsets", action="store_true",
                        help="Reject a skipped sparse offset proof for the Windows x86 or x64 ZIP.")
    parser.add_argument("--windows-x86-http-timeout-seconds", type=int, metavar="SECONDS",
                        help="Set a socket timeout of 3–30 seconds for native Windows 10 x86 guest requests (default: 3).")
    parser.add_argument("--windows-x86-use-package-peer-timeout", action="store_true",
                        help="Leave the peer connection deadline at the package default on native Windows 10 x86.")
    parser.add_argument("--expected-channel", choices=("development", "candidate", "beta", "nightly", "stable"),
                        help="Require matching REST, CLI and rendered About build identity.")
    parser.add_argument("--capture-public-webui", action="store_true",
                        help="Opt in to a neutral public screenshot from this fresh synthetic package proof.")
    parser.add_argument(
        "--render-webui",
        action="store_true",
        help="Render the packaged WebUI in Chromium and prove stale-key recovery plus all primary views.",
    )
    parser.add_argument(
        "--verify-profile-ownership",
        action="store_true",
        help="Check that the running packaged daemon rejects offline writers to its disposable profile.",
    )
    parser.add_argument("--verify-mobile-webui", action="store_true",
                        help="Also exercise phone Chromium and WebKit on a fresh strict Stable ZIP or Linux archive.")
    args = parser.parse_args()
    arch = args.platform.lower()
    windows_upgrade = args.upgrade_from_windows_zip is not None
    linux_upgrade = args.upgrade_from_linux_archive is not None
    old_package = args.upgrade_from_windows_zip or args.upgrade_from_linux_archive
    old_source = args.upgrade_from_rust_repo
    old_sha256 = args.upgrade_from_sha256
    stable_baseline_version = args.upgrade_from_stable_version
    stable_baseline_schema = args.upgrade_from_stable_schema
    if (stable_baseline_schema is not None and not stable_baseline_version
            or stable_baseline_version and (not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", stable_baseline_version)
                                            or stable_baseline_schema is None or stable_baseline_schema <= 0)):
        parser.error("Select an exact numbered Stable baseline version and schema together")
    upgrade = any(value is not None for value in (old_package, old_source, old_sha256, stable_baseline_version))
    if args.verify_mobile_webui and (
        not args.verify_profile_ownership or not args.render_webui or args.expected_channel != "stable"
        or args.report_path is None or args.report_path.exists() or args.report_path.is_symlink()
        or arch not in {"x64", "arm64"} or args.linux_install or args.capture_public_webui or upgrade
        or args.expected_harness_sha is not None or args.retained_package_sha256 is not None
        or (args.target_os, args.linux_libc) not in {("windows", None), ("linux", "gnu"), ("linux", "musl")}
    ):
        parser.error("--verify-mobile-webui requires fresh strict Stable Windows ZIP or Linux GNU/musl archive "
                     "smoke with --render-webui, --verify-profile-ownership and a new --report-path")
    if upgrade:
        expected_target_os = "windows" if windows_upgrade else "linux"
        if (windows_upgrade == linux_upgrade or platform.machine().lower() not in {"x86_64", "amd64"}
                or platform.system().lower() != expected_target_os or args.target_os != expected_target_os
                or arch != "x64" or args.render_webui or args.capture_public_webui
                or (linux_upgrade and (args.linux_libc != "musl" or args.linux_install))):
            parser.error("Select one native x64 upgrade route, Windows ZIP or Linux musl archive, with its own report")
        if (old_source is None or not re.fullmatch(r"[0-9a-f]{64}", old_sha256 or "")
                or not args.expected_channel or not args.report_path
                or args.report_path.exists() or args.report_path.is_symlink()):
            parser.error("The upgrade requires its baseline package, SHA-256, clean source, target channel and fresh report")
        if not old_package.is_file() or file_sha256(old_package) != old_sha256:
            parser.error("The baseline package differs from its pinned SHA-256")
        old_revision = require_clean_git_source(old_source, label="Upgrade baseline source").revision
        if stable_baseline_version and (args.expected_channel != "stable" or old_revision == args.expected_source_sha
                                        or stable_baseline_version == args.release_version):
            parser.error("Stable continuity requires a distinct Stable candidate build and version")
    portable_port = PORTABLE_PORTS.get((args.target_os, arch))
    if args.armv7_delivery_diagnostics and (
        (args.target_os, arch, args.linux_libc) != ("linux", "armv7", "gnu")
        or args.local_portable_single_transfer or args.failure_report_path is None
    ):
        parser.error("ARMv7 delivery diagnostics require full native ARMv7 GNU smoke and a failure report path")
    if args.local_portable_single_transfer and (
        portable_port is None or args.target_os != "linux" or args.linux_libc != "gnu"
        or args.expected_channel != "development" or os.environ.get("GITHUB_ACTIONS") == "true"
    ):
        parser.error("The single-transfer diagnostic requires a local development GNU portable package")
    if portable_port is None and (args.target_os == "freebsd" or arch in linux_ports):
        parser.error("Select a supported portable OS and CPU combination")
    if portable_port is not None:
        if args.target_os == "linux" and args.linux_libc != "gnu":
            parser.error("The selected Linux CPU requires --linux-libc gnu")
        if (platform.system().lower() != args.target_os or platform.machine().lower() not in portable_port.guest_machines
                or struct.calcsize("P") * 8 != portable_port.elf_bits or sys.byteorder != portable_port.byte_order):
            parser.error("Portable port qualification requires the matching OS, CPU and native userspace ABI")
        if not args.report_path or args.report_path.exists() or args.report_path.is_symlink():
            parser.error("Portable port qualification requires a fresh --report-path")
        if not args.expected_harness_sha or not args.retained_package_sha256:
            parser.error("Portable port qualification requires the harness SHA and archive digest")
    if args.require_large_file_offsets and (args.target_os != "windows" or arch not in ("x86", "x64") or upgrade):
        parser.error("--require-large-file-offsets needs the Windows x86 or x64 ZIP lifecycle")
    windows_x86 = args.platform == "x86"
    guest_timeout = args.windows_x86_http_timeout_seconds
    portable_timeout = args.portable_http_timeout_seconds
    package_peer_timeout = args.windows_x86_use_package_peer_timeout
    if portable_timeout is not None and (portable_port is None or not 3 <= portable_timeout <= 30):
        parser.error("--portable-http-timeout-seconds requires a registered native portable port and a value from 3 to 30")
    if guest_timeout is not None and (not windows_x86 or not 3 <= guest_timeout <= 30):
        parser.error("--windows-x86-http-timeout-seconds requires Windows x86 and a value from 3 to 30")
    http_timeout = portable_timeout if portable_timeout is not None else guest_timeout
    if windows_x86:
        if args.target_os != "windows" or sys.platform != "win32":
            parser.error("Windows x86 package smoke requires a Windows runner")
        if args.report_path is None or args.report_path.exists() or args.report_path.is_symlink():
            parser.error("Windows x86 package smoke requires a fresh --report-path")
        if args.expected_harness_sha is None or args.retained_package_sha256 is None:
            parser.error("Windows x86 package smoke requires the harness SHA and package digest")
    if (args.linux_libc or args.linux_install) and args.target_os != "linux":
        parser.error("Linux package options require --target-os linux")
    if args.linux_libc and args.linux_install:
        parser.error("Select either a portable archive or an installed Linux package")
    if args.verify_deb_install and (
        args.target_os != "linux" or platform.system() != "Linux" or args.linux_install or args.linux_libc
        or {"x64": "x86_64", "arm64": "aarch64"}.get(arch) != platform.machine().lower()
        or args.expected_channel != "stable" or os.environ.get("GITHUB_ACTIONS") != "true"
        or args.expected_source_sha != os.environ.get("GITHUB_WORKFLOW_SHA")
    ):
        parser.error("--verify-deb-install requires the exact Stable GitHub source and native Linux DEB/AppImage route")
    basic_deb = args.basic_deb_sha256 is not None
    if basic_deb and (args.linux_install != "deb" or re.fullmatch(r"[0-9a-f]{64}", args.basic_deb_sha256) is None):
        parser.error("--basic-deb-sha256 requires --linux-install deb and a full lowercase SHA-256")
    universal2 = args.macos_universal2_sha256 is not None
    if universal2:
        if args.target_os != "macos" or re.fullmatch(r"[0-9a-f]{64}", args.macos_universal2_sha256) is None:
            parser.error("Universal2 requires macOS and a full lowercase DMG SHA-256")
        if args.report_path is None or args.report_path.exists() or args.report_path.is_symlink():
            parser.error("Universal2 requires a fresh --report-path")
    installed_musl = args.linux_install in {"arch", "alpine"}
    if args.full_installed_musl and (not installed_musl or not args.expected_channel):
        parser.error("--full-installed-musl requires --linux-install arch or alpine and --expected-channel")
    basic_startup = (installed_musl and not args.full_installed_musl) or basic_deb or universal2
    if basic_startup and (not args.expected_channel or args.render_webui
                          or args.verify_profile_ownership or args.capture_public_webui):
        parser.error("Basic package startup requires --expected-channel and uses HTTP WebUI checks")
    if not basic_startup and args.rust_repo is None:
        parser.error("The full package smoke requires --rust-repo")
    if re.fullmatch(r"[0-9a-f]{40}", args.expected_source_sha) is None:
        parser.error("--expected-source-sha must be a full lowercase commit SHA")
    if args.capture_public_webui and not (args.render_webui and args.expected_channel and args.report_path):
        parser.error("--capture-public-webui requires --render-webui, --expected-channel and --report-path")
    if args.failure_report_path is not None:
        from emule_test_harness.paths import get_workspace_output_root

        if (not args.failure_report_path.resolve().is_relative_to(get_workspace_output_root())
                or args.failure_report_path.exists() or args.failure_report_path.is_symlink()
                or (args.report_path is not None and args.failure_report_path.resolve() == args.report_path.resolve())):
            parser.error("Failure report needs a fresh, separate path under the workspace output root")
    harness_before = require_clean_git_source(REPO_ROOT, label="Package smoke harness")
    verify_rust = (windows_x86 or portable_port is not None or args.full_installed_musl or upgrade
                   or args.verify_deb_install or args.verify_mobile_webui)
    if verify_rust:
        rust_before = require_clean_git_source(args.rust_repo, label="Package smoke Rust source")
        if rust_before.revision != args.expected_source_sha:
            raise RuntimeError("Package smoke Rust checkout does not match --expected-source-sha")
    stem = f"emulebb-rust-v{args.release_version}"
    portable_asset = f"{stem}-{portable_port.asset_platform}.tar.zst" if portable_port is not None else None
    if upgrade:
        if args.expected_harness_sha != harness_before.revision or args.retained_package_sha256 is not None:
            parser.error("The upgrade witness requires the exact Harness revision and its own baseline package pin")
    elif args.expected_harness_sha is not None or args.retained_package_sha256 is not None:
        arm64 = (args.target_os, arch, platform.machine().lower()) in {
            ("windows", "arm64", "arm64"), ("windows", "arm64", "aarch64"),
        }
        if portable_port is None and not windows_x86 and (sys.platform != "win32" or not arm64):
            parser.error("Retained package replay requires native Windows ARM64")
        if (not args.expected_channel or not args.report_path
                or args.expected_harness_sha != harness_before.revision
                or not re.fullmatch(r"[0-9a-f]{64}", args.retained_package_sha256 or "")):
            parser.error("Retained package replay requires matching harness identity, digest, channel and report")
        retained = args.release_dir / (portable_asset or f"{stem}-windows-{arch}.zip")
        if not retained.is_file() or file_sha256(retained) != args.retained_package_sha256:
            parser.error("Retained package differs from its expected SHA-256")
    windows_host = _windows_host_identity() if args.target_os == "windows" else None
    if windows_upgrade and windows_host["nativeMachine"] != 0x8664:
        parser.error("The Windows ZIP upgrade witness requires a native x64 host")
    if windows_host is not None and not windows_x86:
        if windows_host["nativeMachine"] != {"x64": 0x8664, "arm64": 0xAA64}[arch]:
            raise RuntimeError("Windows ZIP requires the matching native host CPU")
    if windows_host is not None and windows_host["nativeMachine"] == 0x014C and not _native_windows_10_x86(windows_host):
        parser.error("Windows x86 native proof requires 32-bit Windows 10 client")
    if guest_timeout is not None and not _native_windows_10_x86(windows_host):
        parser.error("--windows-x86-http-timeout-seconds requires native Windows 10 x86")
    if package_peer_timeout and (windows_host is None or not _native_windows_10_x86(windows_host)):
        parser.error("--windows-x86-use-package-peer-timeout requires native Windows 10 x86")
    application_arch = arch if portable_port is None else portable_port.application_arch
    expected_target = portable_port.target if portable_port is not None else None
    if windows_x86 or windows_upgrade:
        expected_target = "i686-pc-windows-msvc" if windows_x86 else "x86_64-pc-windows-msvc"
    if args.verify_profile_ownership or args.capture_public_webui or upgrade or args.verify_deb_install:
        from emule_test_harness.paths import get_workspace_output_root

        output = get_workspace_output_root()
        if not output.is_dir():
            parser.error("Profile/public-capture proof requires an existing workspace output directory")
        if args.report_path and not args.report_path.resolve().is_relative_to(output):
            parser.error("Profile/public-capture report must stay under the workspace output root")
        if args.capture_public_webui and args.report_path.is_symlink():
            parser.error("Public capture report must be a regular workspace output path")
        scratch = output / "tmp" / "profile-ownership-package-smoke"
        scratch.mkdir(parents=True, exist_ok=True)
        temporary = _temporary_root(directory=scratch)
    else:
        temporary = _temporary_root()
    with temporary as temp_root, _smoke_timeouts(http_timeout, use_package_peer_timeout=package_peer_timeout):
        if portable_asset is not None:
            assets = [(portable_asset, _smoke_portable_archive)]
        elif args.target_os == "windows":
            assets = [(f"{stem}-windows-{arch}.zip", _smoke_windows)]
        elif args.linux_install:
            package_arch = (("amd64" if arch == "x64" else "arm64") if args.linux_install == "deb"
                            else ("x86_64" if arch == "x64" else "aarch64"))
            suffix = {"arch": "-arch.pkg.tar.zst", "alpine": "-alpine.apk"}.get(args.linux_install,
                                                                            f".{args.linux_install}")
            assets = [(f"{stem}-linux-{package_arch}{suffix}", _smoke_installed_linux)]
        elif args.target_os == "linux" and args.linux_libc:
            package_arch = "amd64" if arch == "x64" else "arm64"
            expected_target = f"{'x86_64' if arch == 'x64' else 'aarch64'}-unknown-linux-{args.linux_libc}"
            assets = [(f"{stem}-linux-{package_arch}-{args.linux_libc}.tar.zst", _smoke_portable_archive)]
        elif args.target_os == "linux":
            deb_arch, image_arch = ("amd64", "x86_64") if arch == "x64" else ("arm64", "aarch64")
            assets = [(f"{stem}-linux-{deb_arch}.deb", _smoke_linux_deb),
                      (f"{stem}-linux-{image_arch}.AppImage", _smoke_linux_appimage)]
        elif universal2:
            assets = [(f"{stem}-macos-universal2.dmg", _smoke_macos_universal2)]
        else:
            assets = [(f"{stem}-macos-{arch}.dmg", _smoke_macos)]
        reports = []
        for name, smoke in assets:
            asset = args.release_dir / name
            if not asset.is_file():
                raise RuntimeError(f"native package is missing: {asset}")
            if universal2:
                candidate_inputs = (asset, args.expected_source_sha, args.release_version, args.macos_universal2_sha256)
                manifest, candidate_digest = _verify_universal2_candidate(*candidate_inputs)
                provenance = {"candidateManifestSha256": candidate_digest}
            else:
                manifest = _verify_package_manifest(asset, args.expected_source_sha, args.release_version, expected_target)
                if args.local_portable_single_transfer and (
                    manifest.get("origin") != "local-development" or manifest.get("channel") != "development"
                    or manifest.get("workflow") is not None
                ):
                    raise RuntimeError("The single-transfer diagnostic requires a local development package manifest")
                if args.retained_package_sha256 and manifest["sha256"] != args.retained_package_sha256:
                    raise RuntimeError("Package manifest differs from the independently selected SHA-256.")
                if basic_deb and manifest["sha256"] != args.basic_deb_sha256:
                    raise RuntimeError("DEB differs from the independently selected package SHA-256.")
            expected_channel = args.expected_channel
            # The pinned musl packager calls the Harness without a channel argument.
            if expected_channel is None and args.linux_libc == "musl":
                archive_channel = manifest.get("channel")
                if archive_channel in ("nightly", "stable"):
                    expected_channel = archive_channel
            expected_identity = None if expected_channel is None else {
                "version": args.release_version, "build": "release", "platform": application_arch,
                "channel": expected_channel, "sourceRevision": args.expected_source_sha,
            }
            child = temp_root / str(len(reports))
            child.mkdir()
            capture = args.report_path.parent / f"{asset.stem}-public-webui.png" if args.capture_public_webui else None
            if capture is not None and (capture.exists() or capture.is_symlink()):
                raise RuntimeError("Public WebUI capture already exists; use a fresh report directory")
            progress = {"asset": name, "assetSha256": manifest["sha256"], "phase": "packaged-lifecycle"}
            started = time.monotonic()
            print(json.dumps({**progress, "status": "running"}), file=sys.stderr, flush=True)
            try:
                installed_deb = None
                if args.verify_deb_install and asset.suffix == ".deb":
                    from emule_test_harness.release_deb import verify_deb_install

                    installed_deb = verify_deb_install(
                        asset, manifest, child, source=args.expected_source_sha, version=args.release_version,
                        arch=arch, harness=REPO_ROOT, harness_sha=harness_before.revision,
                    )
                if upgrade:
                    result = _smoke_portable_upgrade(
                        asset, child, rust_repo=args.rust_repo.resolve(), expected_identity=expected_identity,
                        old_package=old_package, old_sha256=old_sha256, old_source=old_source, old_revision=old_revision,
                        replace_program=_replace_windows_program if windows_upgrade else _replace_linux_program,
                        stable_baseline_version=stable_baseline_version, stable_baseline_schema=stable_baseline_schema,
                    )
                elif universal2:
                    result = smoke(asset, child, expected_identity=expected_identity)
                else:
                    result = smoke(
                        asset, child, render_webui=args.render_webui,
                        verify_profile_ownership=args.verify_profile_ownership,
                        **({"verify_mobile_webui": True} if args.verify_mobile_webui else {}),
                        **({"manifest": manifest} if installed_musl or basic_deb else {}),
                        **({"rust_repo": args.rust_repo.resolve()} if not basic_startup else {}),
                        **({"full_installed_musl": True} if args.full_installed_musl else {}),
                        **({"basic_deb": True} if basic_deb else {}),
                        **({"verify_x86": True} if windows_x86 else {}),
                        **({"portable_port": (portable_port, manifest)} if portable_port is not None else {}),
                        **({"local_single_transfer": True} if args.local_portable_single_transfer else {}),
                        **({"armv7_delivery_diagnostics": True} if args.armv7_delivery_diagnostics else {}),
                        **({"expected_identity": expected_identity} if expected_identity is not None else {}),
                        **({"public_capture_path": capture} if capture is not None else {}),
                    )
                if args.verify_mobile_webui:
                    rust_mobile_package.require_mobile_evidence(result.get("webuiMobile"))
                if args.require_large_file_offsets and result.get("largeFileOffsets", {}).get("status") != "passed":
                    reason = result.get("largeFileOffsets", {}).get("reason", "missing evidence")
                    raise RuntimeError(f"Required packaged large-file offset proof unavailable: {reason}")
                if installed_deb is not None:
                    result["installedDeb"] = installed_deb
            except Exception as error:
                if args.failure_report_path is not None:
                    try:
                        _write_smoke_failure(args.failure_report_path, error=error, asset=name,
                                             digest=manifest["sha256"], source_sha=args.expected_source_sha,
                                             harness_sha=harness_before.revision,
                                             http_socket_timeout_seconds=portable_timeout)
                    except OSError as report_error:
                        error.add_note(f"Could not retain the package smoke failure: {type(report_error).__name__}")
                raise
            if (result.get("status") != "passed" or result.get("appVersion") != args.release_version or result.get("appBuild") != "release"
                    or result.get("appPlatform") != application_arch
                    or (expected_identity is not None and
                        (result.get("appChannel") != expected_channel or
                         result.get("appSourceRevision") != args.expected_source_sha))):
                raise RuntimeError("Running package build identity does not match the selected release asset")
            if universal2:
                unchanged = _verify_universal2_candidate(*candidate_inputs) == (manifest, candidate_digest)
            else:
                unchanged = _verify_package_manifest(asset, args.expected_source_sha, args.release_version, expected_target) == manifest
                provenance = {"packageManifestSha256": file_sha256(asset.with_name(asset.name + ".manifest.json")),
                              "sbomSha256": manifest["sbomSha256"]}
            if not unchanged:
                raise RuntimeError("Package bytes or provenance changed during smoke validation")
            if capture is not None:
                captured = result.get("publicWebuiCapture", {})
                if (not capture.is_file() or captured.get("file") != capture.name
                        or captured.get("sha256") != file_sha256(capture)
                        or (captured.get("width"), captured.get("height"), captured.get("view")) != (1280, 720, "Search")):
                    raise RuntimeError("Public WebUI capture bytes do not match the package proof")
            reports.append({"asset": name, "assetSha256": manifest["sha256"], "sourceSha": args.expected_source_sha,
                            **provenance, **result})
            print(json.dumps({**progress, "status": "passed", "seconds": round(time.monotonic() - started, 3)}),
                  file=sys.stderr, flush=True)
    # WHY: a public pass must identify the exact clean validator, including
    # changes made while the packaged daemons and their restart proof ran.
    harness_after = require_clean_git_source(REPO_ROOT, label="Package smoke harness")
    if harness_after.revision != harness_before.revision:
        raise RuntimeError("Package smoke harness revision changed during validation")
    if verify_rust:
        rust_after = require_clean_git_source(args.rust_repo, label="Package smoke Rust source")
        if rust_after.revision != args.expected_source_sha:
            raise RuntimeError("Package smoke Rust checkout changed during validation")
    if upgrade and (file_sha256(old_package) != old_sha256 or require_clean_git_source(
            old_source, label="Upgrade baseline source").revision != old_revision):
        raise RuntimeError("The upgrade baseline changed during validation")
    machine = platform.machine().lower()
    native_arch = {"x86_64": "x64", "amd64": "x64", "aarch64": "arm64", "arm64": "arm64"}.get(machine)
    native_os = {"Linux": "linux", "Windows": "windows", "Darwin": "macos"}.get(platform.system())
    native = (portable_port is not None
              or (_native_windows_10_x86(windows_host) if windows_x86
                  else (native_arch, native_os) == (arch, args.target_os)))
    hosted = os.environ.get("GITHUB_ACTIONS") == "true"
    proof_name = "continuity" if upgrade and "continuity" in reports[0] else "upgrade"
    schema = f"emulebb.rust.{args.target_os}-profile-{proof_name}/1" if upgrade else "emulebb.rust.package-smoke/3"
    if args.local_portable_single_transfer:
        schema = "emulebb.rust.portable-single-transfer/1"
    report = {
        "schema": schema,
        "status": "passed", "sourceSha": args.expected_source_sha,
        "harnessSha": harness_before.revision,
        "origin": "github-actions" if hosted else "local-development",
        "workflow": {key: os.environ.get(name) for key, name in
                     {"repository": "GITHUB_REPOSITORY", "runId": "GITHUB_RUN_ID",
                      "runAttempt": "GITHUB_RUN_ATTEMPT", "workflowSha": "GITHUB_WORKFLOW_SHA"}.items()} if hosted else None,
        "runtimeExecution": "native" if native else "emulated",
        **({"guestClass": f"{args.target_os}-x64",
            "job": os.environ.get("GITHUB_JOB") if hosted else None} if upgrade else {}),
        **({"windowsHost": windows_host} if windows_host is not None else {}),
        **({"publicationEligible": False} if args.local_portable_single_transfer else {}),
        **({"httpSocketTimeoutSeconds": http_timeout} if http_timeout is not None else {}),
        **({"peerConnectionTimeout": "package-default"} if package_peer_timeout else {}),
        "platform": f"{args.target_os}-{arch}" + (f"-{args.linux_libc}" if args.linux_libc else ""),
        "results": reports,
    }
    report_json = json.dumps(report, indent=2, sort_keys=True) + "\n"
    if args.report_path:
        args.report_path.parent.mkdir(parents=True, exist_ok=True)
        exclusive = windows_x86 or portable_port is not None or upgrade or args.verify_mobile_webui
        with args.report_path.open("x" if exclusive else "w", encoding="utf-8") as stream:
            stream.write(report_json)
    print(report_json, end="")
    return 0


if __name__ == "__main__":
    sys.exit(main())
