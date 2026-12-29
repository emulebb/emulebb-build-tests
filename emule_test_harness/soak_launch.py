"""Shared bring-up for the rust<->MFC soak (launcher + observer reuse this).

Both `scripts/launch-soak.py` (the pure launcher) and
`scripts/converged-soak-observer.py`
(the live observer/analysis) stand up the SAME persistent, isolated profiles under
`$EMULEBB_WORKSPACE_OUTPUT_ROOT/soak/`, connected to the SAME operator eD2K server,
bootstrapped from the SAME nodes.dat, sharing the SAME library roots. This module
holds that common bring-up so the two entry points cannot drift apart.

REST control plane binds X_LOCAL_IP; P2P binds the hide.me tunnel. Nothing
machine-specific is baked in.
"""

from __future__ import annotations

import importlib.util
import ipaddress
import json
import os
import socket
import subprocess
import sys
from pathlib import Path
from types import ModuleType
from typing import Any, Mapping

from . import bounded_process_output, diag_event_runs, hideme_split_tunnel, hideme_vpn, soak_storage, vpn_guard_live
from .rust_client import (
    STOCK_SERVER_KEEPALIVE_MINUTES,
    start_rust_client_executable_with_output,
    stop_process_tree,
    write_rust_profile,
)
from .ini import read_ini_text
from .rust_upload_soak import patch_upload_limit as patch_rust_upload_limit
from .vm_guest_profiles import api_data, retry_http_json, wait_until

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = REPO_ROOT / "scripts"

# Same lab wiring as the converged single-pass orchestrator so both campaigns are
# like-for-like (operator server, high ports, REST api keys, server.met source).
OPERATOR_SERVER = "176.123.5.89:4725"
OPERATOR_SERVER_NAME = "operator-parity"
DEFAULT_SERVER_MET_URL = "https://upd.emule-security.org/server.met"
VPN_TOPOLOGIES = hideme_vpn.VPN_TOPOLOGIES
DEFAULT_MFC_SEED_CONFIG_DIR = REPO_ROOT / "manifests" / "live-profile-seed" / "config"
DEFAULT_DUAL_CLIENT_REST_READY_TIMEOUT_SECONDS = 300.0
RUST_REST_PORT = 4731
MFC_REST_PORT = 4732
RUST_ED2K_PORT = 42662
RUST_KAD_PORT = 42672
MFC_ED2K_PORT = 43662
MFC_KAD_PORT = 43672
MFC_SERVER_UDP_PORT = 43673
# Compatibility aliases for older helper imports.
ED2K_PORT = RUST_ED2K_PORT
KAD_PORT = RUST_KAD_PORT
RUST_API_KEY = "converged-soak-rust-api-key-0001"
MFC_API_KEY = "converged-soak-mfc-api-key-00001"


def require_blocking_vpn_guard_config(
    config_path: Path,
    *,
    allowed_public_ip_cidrs: str = "",
) -> dict[str, str]:
    """Returns one validated fail-closed VPN Guard profile for both clients."""

    resolved_path = config_path.resolve()
    if not resolved_path.is_file():
        raise RuntimeError(f"VPN Guard live config was not found: {resolved_path}")
    config = vpn_guard_live.load_config(resolved_path)
    interface_name = str(config.get("p2pBindInterfaceName") or "").strip()
    if interface_name.casefold() != vpn_guard_live.HIDEME_INTERFACE_NAME:
        raise RuntimeError(f"VPN Guard live config must bind P2P to hide.me, got {interface_name!r}.")
    cidrs = allowed_public_ip_cidrs.strip() or str(config.get("allowedPublicIpCidrs") or "").strip()
    vpn_guard_live.require_hideme_public_cidrs(cidrs)
    return {
        "mode": "block",
        "allowed_public_ip_cidrs": cidrs,
        "config_path": str(resolved_path),
    }
DEFAULT_UPLOAD_LIMIT_KIBPS = 3072
DEFAULT_LOG_TRIM_BYTES = 64 * 1024 * 1024
RUST_DIAGNOSTIC_ENV_KEYS = (
    "EMULEBB_RUST_LOG_DIR",
    "EMULEBB_RUST_DIAG_SEGMENT_BYTES",
    "EMULEBB_RUST_DIAG_SEGMENT_SECONDS",
    "EMULEBB_RUST_DIAG_RETAINED_SEGMENTS",
    "EMULEBB_RUST_DIAG_MAX_TOTAL_BYTES",
    "EMULEBB_RUST_DIAG_MAX_RETAINED_SECONDS",
    "EMULEBB_RUST_DIAG_MIN_FREE_BYTES",
)


def log(message: str) -> None:
    print(f"[soak] {message}", flush=True)


def rust_process_environment(
    *,
    diagnostics_dir: Path | None,
    diagnostic_writer_policy: soak_storage.RustDiagnosticWriterPolicy | None,
    base_environment: Mapping[str, str] | None = None,
) -> dict[str, str]:
    """Builds a deterministic child environment for Rust diagnostics."""

    if diagnostics_dir is None and diagnostic_writer_policy is not None:
        raise ValueError("Rust diagnostic writer policy requires diagnostics to be enabled.")
    environment = dict(os.environ if base_environment is None else base_environment)
    for name in RUST_DIAGNOSTIC_ENV_KEYS:
        environment.pop(name, None)
    if diagnostics_dir is None:
        return environment

    environment["EMULEBB_RUST_LOG_DIR"] = str(diagnostics_dir.resolve())
    if diagnostic_writer_policy is None:
        return environment
    environment.update(
        {
            "EMULEBB_RUST_DIAG_SEGMENT_BYTES": str(
                diagnostic_writer_policy.max_segment_bytes
            ),
            "EMULEBB_RUST_DIAG_SEGMENT_SECONDS": str(
                diagnostic_writer_policy.max_segment_seconds
            ),
            "EMULEBB_RUST_DIAG_RETAINED_SEGMENTS": str(
                diagnostic_writer_policy.retained_segments
            ),
            "EMULEBB_RUST_DIAG_MAX_TOTAL_BYTES": str(
                diagnostic_writer_policy.max_total_bytes
            ),
            "EMULEBB_RUST_DIAG_MAX_RETAINED_SECONDS": str(
                diagnostic_writer_policy.max_retained_seconds
            ),
            "EMULEBB_RUST_DIAG_MIN_FREE_BYTES": str(
                diagnostic_writer_policy.minimum_free_bytes
            ),
        }
    )
    return environment


def require_rust_diagnostic_writer_ready(
    base_url: str,
    policy: soak_storage.RustDiagnosticWriterPolicy,
) -> dict[str, Any]:
    """Requires initialized, fault-free writer health matching the launch policy."""

    payload = retry_http_json(
        "rust diagnostic writer health",
        3,
        base_url,
        "/api/v1/diagnostics",
        api_key=RUST_API_KEY,
    )
    data = api_data(payload)
    health = data.get("diagnosticWriter") if isinstance(data, dict) else None
    if not isinstance(health, dict):
        raise RuntimeError("Rust diagnostics response is missing diagnosticWriter health.")

    mismatches = list(diag_event_runs.diagnostic_writer_health_violations(health))
    expected = {
        "maxSegmentBytes": policy.max_segment_bytes,
        "maxSegmentSeconds": policy.max_segment_seconds,
        "retainedSegments": policy.retained_segments,
        "maxTotalBytes": policy.max_total_bytes,
        "maxRetainedSeconds": policy.max_retained_seconds,
        "minimumFreeBytes": policy.minimum_free_bytes,
    }
    mismatches.extend(
        f"{name}={health.get(name)!r} expected {value!r}"
        for name, value in expected.items()
        if health.get(name) != value
    )
    maximum_growth = health.get("maximumGrowthBytes")
    if (
        isinstance(maximum_growth, bool)
        or not isinstance(maximum_growth, int)
        or maximum_growth < policy.max_segment_bytes
    ):
        mismatches.append(
            "maximumGrowthBytes="
            f"{maximum_growth!r} expected at least {policy.max_segment_bytes!r}"
        )
    bounded_integers = {
        "processId": (1, None),
        "activeSegmentId": (0, None),
        "retainedSegmentCount": (1, policy.retained_segments),
        "retainedBytes": (0, policy.max_total_bytes),
        "availableBytes": (policy.minimum_free_bytes, None),
    }
    for name, (minimum, maximum) in bounded_integers.items():
        value = health.get(name)
        if (
            isinstance(value, bool)
            or not isinstance(value, int)
            or value < minimum
            or (maximum is not None and value > maximum)
        ):
            expected_range = (
                f"at least {minimum}" if maximum is None else f"in {minimum}..={maximum}"
            )
            mismatches.append(f"{name}={value!r} expected {expected_range}")
    for name in ("runId", "activeFileName"):
        value = health.get(name)
        if not isinstance(value, str) or not value:
            mismatches.append(f"{name}={value!r} expected a non-empty string")
    if mismatches:
        raise RuntimeError(
            "Rust diagnostic writer health does not satisfy the soak policy: "
            + "; ".join(mismatches)
        )
    return dict(health)


def resolve_lan_rest_bind_addr(
    lan_bind_addr: str = "",
    *,
    vpn_topology: str = hideme_vpn.VPN_TOPOLOGY_SPLIT_TUNNEL,
) -> str:
    """Returns the REST/control address required by the selected VPN topology."""

    if vpn_topology not in VPN_TOPOLOGIES:
        raise ValueError(f"Unsupported hide.me topology: {vpn_topology!r}.")

    if vpn_topology == hideme_vpn.VPN_TOPOLOGY_FULL_TUNNEL:
        candidate = str(lan_bind_addr or "").strip()
        if not candidate:
            raise RuntimeError("Full-tunnel soak REST/control binding requires explicit --lan-bind-addr 127.0.0.1.")
        try:
            parsed = ipaddress.ip_address(candidate)
        except ValueError as exc:
            raise ValueError(f"Full-tunnel REST/control bind address must be an IP literal, got {candidate!r}.") from exc
        if parsed.version != 4 or not parsed.is_loopback:
            raise ValueError(
                f"Full-tunnel REST/control bind address must be an IPv4 loopback address, got {candidate!r}."
            )
        return candidate

    x_local_ip = os.environ.get("X_LOCAL_IP", "").strip()
    candidate = str(lan_bind_addr or "").strip() or x_local_ip
    if not candidate:
        raise RuntimeError("Soak REST/control binding requires --lan-bind-addr or X_LOCAL_IP.")
    if x_local_ip and candidate != x_local_ip:
        raise ValueError(f"Soak REST/control bind address must match X_LOCAL_IP ({x_local_ip}), got {candidate!r}.")
    try:
        parsed = ipaddress.ip_address(candidate)
    except ValueError as exc:
        raise ValueError(f"LAN REST/control bind address must be an IP literal, got {candidate!r}.") from exc
    if parsed.is_unspecified or parsed.is_loopback:
        raise ValueError(f"LAN REST/control bind address must not be loopback or wildcard, got {candidate!r}.")
    return candidate


def require_bindable_ports(
    bind_address: str,
    probes: tuple[tuple[str, str, int], ...],
) -> dict[str, object]:
    """Require every named TCP or UDP port to bind on one explicit IPv4 address."""

    try:
        address = ipaddress.IPv4Address(bind_address.strip())
    except ipaddress.AddressValueError as exc:
        raise ValueError(
            f"Port bindability probes require an explicit IPv4 address, got {bind_address!r}."
        ) from exc
    if address.is_unspecified:
        raise ValueError("Port bindability probes cannot bind to all network interfaces.")

    results: list[dict[str, object]] = []
    seen: set[tuple[str, int]] = set()
    for label, raw_protocol, port in probes:
        protocol = raw_protocol.strip().lower()
        if protocol not in {"tcp", "udp"}:
            raise ValueError(f"Unsupported port probe protocol for {label}: {raw_protocol!r}.")
        if port < 1 or port > 65535:
            raise ValueError(f"Port probe for {label} must be in the range 1..65535, got {port}.")
        identity = (protocol, port)
        if identity in seen:
            raise ValueError(
                f"Duplicate {protocol.upper()} port probe {port} on {address} for {label}."
            )
        seen.add(identity)

        socket_type = socket.SOCK_STREAM if protocol == "tcp" else socket.SOCK_DGRAM
        try:
            with socket.socket(socket.AF_INET, socket_type) as probe:
                if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
                    probe.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
                probe.bind((str(address), port))
        except OSError as exc:
            raise RuntimeError(
                f"{label} cannot bind {protocol.upper()} {address}:{port}: {exc}"
            ) from exc
        results.append(
            {
                "label": label,
                "protocol": protocol,
                "port": port,
                "bindable": True,
            }
        )

    return {"bindAddress": str(address), "ports": results}


def require_persisted_soak_port_bindability(
    *,
    rest_bind_address: str,
    p2p_bind_address: str,
    rust_rest_port: int = RUST_REST_PORT,
    mfc_rest_port: int = MFC_REST_PORT,
    rust_ed2k_port: int = RUST_ED2K_PORT,
    rust_kad_port: int = RUST_KAD_PORT,
    mfc_ed2k_port: int = MFC_ED2K_PORT,
    mfc_kad_port: int = MFC_KAD_PORT,
    mfc_server_udp_port: int = MFC_SERVER_UDP_PORT,
) -> dict[str, object]:
    """Require every control and P2P port owned by one persisted soak to bind."""

    endpoint_ports = require_distinct_endpoint_ports(
        rust_ed2k_port=rust_ed2k_port,
        rust_kad_port=rust_kad_port,
        mfc_ed2k_port=mfc_ed2k_port,
        mfc_kad_port=mfc_kad_port,
        mfc_server_udp_port=mfc_server_udp_port,
    )
    return {
        "control": require_bindable_ports(
            rest_bind_address,
            (
                ("Rust REST control", "tcp", rust_rest_port),
                ("MFC REST control", "tcp", mfc_rest_port),
            ),
        ),
        "p2p": require_bindable_ports(
            p2p_bind_address,
            (
                ("Rust eD2K", "tcp", endpoint_ports["rust"]["ed2kTcpPort"]),
                ("Rust Kad", "udp", endpoint_ports["rust"]["kadUdpPort"]),
                ("MFC eD2K", "tcp", endpoint_ports["mfc"]["ed2kTcpPort"]),
                ("MFC Kad", "udp", endpoint_ports["mfc"]["kadUdpPort"]),
                (
                    "MFC server UDP",
                    "udp",
                    endpoint_ports["mfc"]["serverUdpPort"],
                ),
            ),
        ),
    }


def require_rust_profile_location(
    rust_profile_dir: Path,
    *,
    output_root: Path,
    vpn_topology: str,
) -> dict[str, object]:
    """Validate the managed or operator-owned profile boundary for one soak."""

    if vpn_topology not in VPN_TOPOLOGIES:
        raise ValueError(f"Unsupported hide.me topology: {vpn_topology!r}.")
    profile = rust_profile_dir.resolve()
    output = output_root.resolve()
    try:
        profile.relative_to(output)
    except ValueError as error:
        if vpn_topology != hideme_vpn.VPN_TOPOLOGY_FULL_TUNNEL:
            raise RuntimeError(
                "Rust profiles outside EMULEBB_WORKSPACE_OUTPUT_ROOT are allowed only for explicit full-tunnel soaks: "
                f"{profile}"
            ) from error
        return {"profileDir": str(profile), "ownership": "operator-external", "external": True}
    return {"profileDir": str(profile), "ownership": "harness-managed", "external": False}


def require_operator_server_endpoint(endpoint: str, *, label: str = "server") -> str:
    """Returns the fixed live-wire operator eD2K server endpoint or raises."""

    endpoint = endpoint.strip()
    if endpoint != OPERATOR_SERVER:
        raise ValueError(f"{label} must be the fixed live-wire ED2K server {OPERATOR_SERVER}, got {endpoint!r}.")
    return endpoint


def require_live_server_endpoint(endpoint: str, *, label: str = "server") -> str:
    """Returns one explicit live eD2K server endpoint or raises."""

    endpoint = endpoint.strip()
    try:
        address, port = server_endpoint_parts(endpoint)
    except ValueError as exc:
        raise ValueError(f"{label} must be an eD2K server endpoint in host:port form, got {endpoint!r}.") from exc
    if not address:
        raise ValueError(f"{label} must include a non-empty host, got {endpoint!r}.")
    if port < 1 or port > 65535:
        raise ValueError(f"{label} port must be in the range 1..65535, got {port}.")
    return endpoint


def require_same_vpn_bind_ip(rust_vpn: dict[str, Any], mfc_vpn: dict[str, Any]) -> str:
    """Returns the common hide.me bind IP or raises when client routing diverges."""

    rust_bind_ip = str(rust_vpn.get("bindIp") or "").strip()
    mfc_bind_ip = str(mfc_vpn.get("bindIp") or "").strip()
    if not rust_bind_ip or not mfc_bind_ip:
        raise RuntimeError(f"hide.me split-tunnel bind IP missing: rust={rust_bind_ip!r}, mfc={mfc_bind_ip!r}.")
    if rust_bind_ip != mfc_bind_ip:
        raise RuntimeError(
            "hide.me split-tunnel bind IP mismatch: "
            f"rust={rust_bind_ip!r}, mfc={mfc_bind_ip!r}. Both clients must use the same VPN adapter."
        )
    return rust_bind_ip


def prepare_hideme_routing(
    topology: str,
    clients: list[tuple[str, str, Path]],
) -> dict[str, object]:
    """Prepare one explicit hide.me topology for the selected client executables."""

    if not clients:
        raise ValueError("At least one client is required for hide.me routing preparation.")
    if topology == hideme_vpn.VPN_TOPOLOGY_FULL_TUNNEL:
        provider = hideme_vpn.require_full_tunnel_ready()
        bind_ip = str(provider["bindIp"])
        return {
            "topology": topology,
            "bindIp": bind_ip,
            "provider": provider,
            "clients": {
                key: {
                    "exe": exe_path.name,
                    "whitelistAdded": False,
                    "bindIp": bind_ip,
                }
                for key, _name, exe_path in clients
            },
        }
    if topology != hideme_vpn.VPN_TOPOLOGY_SPLIT_TUNNEL:
        raise ValueError(f"Unsupported hide.me topology: {topology!r}.")

    statuses = {
        key: {
            "exe": exe_path.name,
            **hideme_split_tunnel.ensure_vpn_ready(exe_path, name=name),
        }
        for key, name, exe_path in clients
    }
    bind_ips = {str(status.get("bindIp") or "").strip() for status in statuses.values()}
    bind_ips.discard("")
    if len(bind_ips) != 1 or any(not str(status.get("bindIp") or "").strip() for status in statuses.values()):
        raise RuntimeError("hide.me split-tunnel client bind IPs are missing or inconsistent.")
    return {
        "topology": topology,
        "bindIp": bind_ips.pop(),
        "provider": None,
        "clients": statuses,
    }


def require_distinct_endpoint_ports(
    *,
    rust_ed2k_port: int,
    rust_kad_port: int,
    mfc_ed2k_port: int,
    mfc_kad_port: int,
    mfc_server_udp_port: int,
) -> dict[str, dict[str, int]]:
    """Reject conflicting sockets within each transport, including MFC's auxiliary UDP port."""

    ports = {
        "rust": {
            "ed2kTcpPort": rust_ed2k_port,
            "kadUdpPort": rust_kad_port,
        },
        "mfc": {
            "ed2kTcpPort": mfc_ed2k_port,
            "kadUdpPort": mfc_kad_port,
            "serverUdpPort": mfc_server_udp_port,
        },
    }
    flattened: list[tuple[str, int]] = [
        (f"{client}.{name}", int(port))
        for client, values in ports.items()
        for name, port in values.items()
    ]
    for name, port in flattened:
        if port < 1 or port > 65535:
            raise ValueError(f"{name} must be in the range 1..65535, got {port}.")
    seen: dict[tuple[str, int], str] = {}
    duplicates: list[str] = []
    for name, port in flattened:
        protocol = "tcp" if name.endswith(".ed2kTcpPort") else "udp"
        existing = seen.get((protocol, port))
        if existing is not None:
            duplicates.append(f"{existing} and {name} both use {protocol.upper()} {port}")
        seen[(protocol, port)] = name
    if duplicates:
        raise ValueError("Soak client P2P ports must be distinct: " + "; ".join(duplicates))
    return ports


def parse_windows_excluded_port_ranges(text: str) -> tuple[range, ...]:
    """Parses ``netsh interface * show excludedportrange`` output into ranges."""

    ranges: list[range] = []
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 2 or not parts[0].isdigit() or not parts[1].isdigit():
            continue
        start = int(parts[0])
        end = int(parts[1])
        if 0 < start <= end <= 65535:
            ranges.append(range(start, end + 1))
    return tuple(ranges)


def require_ports_not_excluded(
    ports: dict[str, dict[str, int]],
    *,
    tcp_excluded: tuple[range, ...] = (),
    udp_excluded: tuple[range, ...] = (),
) -> None:
    """Raises when configured soak ports overlap reserved Windows port ranges."""

    checks = (
        ("rust.ed2kTcpPort", ports["rust"]["ed2kTcpPort"], tcp_excluded),
        ("rust.kadUdpPort", ports["rust"]["kadUdpPort"], udp_excluded),
        ("mfc.ed2kTcpPort", ports["mfc"]["ed2kTcpPort"], tcp_excluded),
        ("mfc.kadUdpPort", ports["mfc"]["kadUdpPort"], udp_excluded),
        ("mfc.serverUdpPort", ports["mfc"]["serverUdpPort"], udp_excluded),
    )
    offenders = [
        f"{name}={port}"
        for name, port, excluded in checks
        if any(port in reserved for reserved in excluded)
    ]
    if offenders:
        raise ValueError("Soak client P2P ports overlap excluded Windows port ranges: " + "; ".join(offenders))


def normalize_shared_root(path: str) -> str:
    """Returns a REST shared-root path with one trailing Windows separator."""

    root = path.strip().replace("/", "\\")
    while root.endswith(("\\", "/")):
        root = root[:-1]
    return f"{root}\\"


def shared_root_path(root: object) -> str:
    """Returns the path component from a shared-root entry."""

    if isinstance(root, dict):
        return str(root.get("path") or "")
    return str(root or "")


def shared_root_is_recursive(root: object) -> bool:
    """Returns whether a shared-root entry is recursive."""

    return bool(root.get("recursive")) if isinstance(root, dict) else False


def normalize_shared_root_entry(root: object) -> object:
    """Returns one REST shared-root payload entry with normalized path spelling."""

    path = normalize_shared_root(shared_root_path(root))
    if shared_root_is_recursive(root):
        return {"path": path, "recursive": True}
    return path


def dedupe_shared_roots(roots: list[object]) -> list[object]:
    """Deduplicates shared roots case-insensitively while preserving order."""

    positions: dict[str, int] = {}
    unique: list[object] = []
    for root in roots:
        normalized = normalize_shared_root_entry(root)
        path = shared_root_path(normalized)
        recursive = shared_root_is_recursive(normalized)
        key = path.casefold()
        if not path.strip("\\"):
            continue
        existing = positions.get(key)
        if existing is not None:
            if recursive and not shared_root_is_recursive(unique[existing]):
                unique[existing] = normalized
            continue
        positions[key] = len(unique)
        unique.append(normalized)
    return unique


def load_shareddir_roots(path: Path, *, extra_roots: list[Path] | None = None) -> list[str]:
    """Loads MFC ``shareddir.dat`` roots plus optional operator content roots."""

    roots = [
        line.strip()
        for line in read_ini_text(path).splitlines()
        if line.strip()
    ]
    for extra_root in extra_roots or []:
        roots.append(str(extra_root))
    return [shared_root_path(root) for root in dedupe_shared_roots(roots)]


def load_shareddir_root_entries(path: Path, *, extra_roots: list[Path] | None = None) -> list[object]:
    """Loads MFC shared roots while preserving monitored recursive-root intent."""

    shared = load_shareddir_roots(path)
    monitored_file = path.with_name("shareddir.monitored.dat")
    monitor_owned_file = path.with_name("shareddir.monitor-owned.dat")
    monitored_text = read_ini_text(monitored_file) if monitored_file.is_file() else ""
    monitor_owned_text = read_ini_text(monitor_owned_file) if monitor_owned_file.is_file() else ""
    monitored = {normalize_shared_root(line).casefold() for line in monitored_text.splitlines() if line.strip()}
    monitor_owned = {
        normalize_shared_root(line).casefold()
        for line in monitor_owned_text.splitlines()
        if line.strip()
    }
    roots: list[object] = []
    for root in shared:
        key = normalize_shared_root(root).casefold()
        if key in monitor_owned:
            continue
        if key in monitored:
            roots.append({"path": root, "recursive": True})
        else:
            roots.append(root)
    for extra_root in extra_roots or []:
        roots.append(str(extra_root))
    return dedupe_shared_roots(roots)


def load_live_wire_shared_root_entries(path: Path) -> list[object]:
    """Loads shared-root intent from live-wire inputs.

    ``shared_directories.shareddir_file`` is the preferred source when present:
    it preserves the MFC persisted tree, including recursive monitored roots via
    sibling ``shareddir.monitored.dat`` and ``shareddir.monitor-owned.dat``.
    ``shared_directories.roots`` remains the explicit fallback.
    """

    data = json.loads(path.read_text(encoding="utf-8-sig"))
    shared = data.get("shared_directories", {})
    if not isinstance(shared, dict):
        return []
    shareddir_file = str(shared.get("shareddir_file") or "").strip()
    if shareddir_file:
        extra_roots = [
            Path(str(root))
            for root in shared.get("extra_roots", [])
            if isinstance(root, str) and root.strip()
        ]
        return load_shareddir_root_entries(Path(shareddir_file), extra_roots=extra_roots)
    roots = shared.get("roots", [])
    if not isinstance(roots, list):
        return []
    return dedupe_shared_roots(roots)


def shared_root_paths(roots: list[object]) -> list[str]:
    """Returns only the path component for shared-root entries."""

    return [shared_root_path(root) for root in roots]


def existing_shared_roots(roots: list[object]) -> tuple[list[object], int]:
    """Returns existing directory roots plus the number skipped as inaccessible."""

    existing: list[object] = []
    skipped = 0
    for root in roots:
        if Path(shared_root_path(root)).is_dir():
            existing.append(root)
        else:
            skipped += 1
    return existing, skipped


def patch_mfc_upload_limit(base_url: str, api_key: str, upload_limit_kibps: int) -> dict[str, Any]:
    """Applies the MFC REST upload cap setting to one live client."""

    return retry_http_json(
        "soak upload limit",
        2,
        base_url,
        "/api/v1/app/settings",
        api_key=api_key,
        method="PATCH",
        body={"core": {"uploadLimitKiBps": upload_limit_kibps}},
        timeout_seconds=15.0,
    )


def api_items(payload: Any, *keys: str, require_dict: bool = False) -> list[Any]:
    """Extracts list rows from common eMuleBB REST envelope shapes.

    Tries the wrapped ``data`` container first, then the top-level payload, matching an
    ``items`` list or any of the caller's named collection keys (e.g. ``servers`` /
    ``transfers``). With ``require_dict`` set, non-dict entries are dropped for callers
    that only want object rows.
    """

    def _rows(value: list[Any]) -> list[Any]:
        return [row for row in value if isinstance(row, dict)] if require_dict else value

    if isinstance(payload, list):
        return _rows(payload)
    if not isinstance(payload, dict):
        return []
    lookup_keys = ("items", *keys)
    data = payload.get("data")
    if isinstance(data, list):
        return _rows(data)
    if isinstance(data, dict):
        for key in lookup_keys:
            value = data.get(key)
            if isinstance(value, list):
                return _rows(value)
    for key in lookup_keys:
        value = payload.get(key)
        if isinstance(value, list):
            return _rows(value)
    return []


def server_endpoint_parts(endpoint: str) -> tuple[str, int]:
    """Returns one live eD2K server endpoint as address and port."""

    address, port_text = endpoint.rsplit(":", 1)
    return address, int(port_text)


def operator_server_parts() -> tuple[str, int]:
    """Returns the default live eD2K operator server as address and port."""

    return server_endpoint_parts(OPERATOR_SERVER)


def ensure_operator_server(
    base_url: str,
    api_key: str,
    *,
    endpoint: str = OPERATOR_SERVER,
    name: str = OPERATOR_SERVER_NAME,
) -> dict[str, Any]:
    """Ensures one configured live eD2K server is present before connect."""

    address, port = server_endpoint_parts(endpoint)
    server = {"address": address, "port": port, "name": name, "static": True}
    servers = retry_http_json(
        "operator server list",
        3,
        base_url,
        "/api/v1/servers",
        api_key=api_key,
        timeout_seconds=15.0,
    )
    rows = api_items(servers, "servers")
    matching = [
        row
        for row in rows
        if isinstance(row, dict)
        and str(row.get("address") or "").casefold() == address.casefold()
        and int(row.get("port") or 0) == port
    ]
    if matching:
        server_info = dict(matching[0])
        if not bool(server_info.get("static")):
            update_result = retry_http_json(
                "operator server static",
                3,
                base_url,
                f"/api/v1/servers/{endpoint}",
                api_key=api_key,
                method="PATCH",
                body={"static": True},
                timeout_seconds=15.0,
            )
            return {
                "preloaded": True,
                "server": server_info,
                "staticUpdated": True,
                "update": update_result,
            }
        return {"preloaded": True, "server": server_info, "staticUpdated": False}
    add_result = retry_http_json(
        "operator server add",
        3,
        base_url,
        "/api/v1/servers",
        api_key=api_key,
        method="POST",
        body=server,
        timeout_seconds=15.0,
    )
    return {"preloaded": False, "server": server, "add": add_result}


def connect_operator_server(
    base_url: str,
    api_key: str,
    *,
    description: str,
    endpoint: str = OPERATOR_SERVER,
    name: str = OPERATOR_SERVER_NAME,
) -> dict[str, Any]:
    """Connects one client to the configured live eD2K server."""

    ensured = ensure_operator_server(base_url, api_key, endpoint=endpoint, name=name)
    connected = retry_http_json(
        description,
        3,
        base_url,
        f"/api/v1/servers/{endpoint}/operations/connect",
        api_key=api_key,
        method="POST",
        body={},
        timeout_seconds=15.0,
    )
    return {"ensure": ensured, "connect": connected}


def latest_diag_event_record(
    packet_dump_dir: Path,
    *,
    client: str,
    families: set[str],
    event: str | None = None,
    flow: str | None = None,
) -> dict[str, Any] | None:
    """Returns the latest matching record from one current unified diagnostic run."""

    try:
        records = diag_event_runs.load_latest_diag_records(
            packet_dump_dir.glob(f"emulebb-{client}-diag-*.jsonl"),
            client=client,
            allow_incomplete_active_tail=True,
        )
    except (OSError, diag_event_runs.DiagnosticTraceError):
        return None
    for record in reversed(records):
        if record.get("family") not in families:
            continue
        if event is not None and record.get("event") != event:
            continue
        body = record.get("body")
        if flow is not None and (not isinstance(body, dict) or body.get("flow") != flow):
            continue
        return dict(record)
    return None


def rust_startup_failure_context(
    *,
    base_url: str,
    api_key: str,
    packet_dump_dir: Path,
    connect_attempts: list[dict[str, Any]],
    latest_error: BaseException,
) -> dict[str, Any]:
    """Collects compact Rust startup state for connection failures."""

    context: dict[str, Any] = {
        "connectAttempts": connect_attempts,
        "error": str(latest_error),
        "latestEd2kServerPacket": latest_diag_event_record(
            packet_dump_dir,
            client="rust",
            families={"ed2k_tcp", "ed2k_server_udp"},
            event="packet",
            flow="server",
        ),
        "latestEd2kTcpPacket": latest_diag_event_record(
            packet_dump_dir,
            client="rust",
            families={"ed2k_tcp"},
            event="packet",
            flow="client",
        ),
    }
    try:
        context["stats"] = retry_http_json(
            "rust stats after connect failure",
            1,
            base_url,
            "/api/v1/stats",
            api_key=api_key,
            timeout_seconds=15.0,
        )
    except Exception as exc:  # noqa: BLE001 - diagnostics must not hide the original failure.
        context["statsError"] = str(exc)
    try:
        context["servers"] = retry_http_json(
            "rust servers after connect failure",
            1,
            base_url,
            "/api/v1/servers",
            api_key=api_key,
            timeout_seconds=15.0,
        )
    except Exception as exc:  # noqa: BLE001 - diagnostics must not hide the original failure.
        context["serversError"] = str(exc)
    return context


def wait_for_mfc_core_rest_ready(base_url: str, api_key: str, timeout_seconds: float) -> dict[str, Any]:
    """Waits for MFC REST surfaces that lag behind the listener on large profiles."""

    def core_ready() -> dict[str, Any] | None:
        status = retry_http_json(
            "MFC status readiness",
            1,
            base_url,
            "/api/v1/status",
            api_key=api_key,
            timeout_seconds=15.0,
        )
        servers = retry_http_json(
            "MFC server-list readiness",
            1,
            base_url,
            "/api/v1/servers",
            api_key=api_key,
            timeout_seconds=15.0,
        )
        return {"status": status, "servers": servers}

    return wait_until("MFC core REST readiness", timeout_seconds, core_ready)


def wait_for_mfc_kad_running(base_url: str, api_key: str, timeout_seconds: float) -> dict[str, Any]:
    """Waits for profile-driven MFC Kad startup without issuing a duplicate action."""

    def kad_running() -> dict[str, Any] | None:
        payload = retry_http_json(
            "MFC Kad readiness",
            1,
            base_url,
            "/api/v1/kad",
            api_key=api_key,
            timeout_seconds=20.0,
        )
        if not isinstance(payload, dict) or not isinstance(payload.get("data"), dict):
            raise RuntimeError("MFC Kad readiness response is missing the current data envelope.")
        kad = payload["data"]
        running = kad.get("running")
        if not isinstance(running, bool):
            raise RuntimeError("MFC Kad readiness response is missing boolean running state.")
        return kad if running else None

    return wait_until("MFC Kad running", timeout_seconds, kad_running)


def apply_mfc_soak_preferences(
    *,
    live_common: ModuleType,
    config_dir: Path,
    upload_limit_kibps: int,
    log_trim_bytes: int,
) -> None:
    """Persists MFC live-soak preferences that must be true before launch."""

    live_common.apply_emule_preferences(
        config_dir,
        (
            ("NetworkED2K", "1"),
            ("NetworkKademlia", "1"),
            ("MaxUpload", str(upload_limit_kibps)),
            ("SaveLogToDisk", "1"),
            ("SaveDebugToDisk", "1"),
            ("VerboseOptions", "1"),
            ("Verbose", "1"),
            ("FullVerbose", "1"),
            ("MaxLogFileSize", str(log_trim_bytes)),
            ("MaxLogBuff", "256"),
            ("LogFileFormat", "0"),
        ),
    )


def apply_mfc_endpoint_ports(
    *,
    live_common: ModuleType,
    config_dir: Path,
    ed2k_port: int,
    kad_port: int,
    server_udp_port: int,
) -> None:
    """Persists the MFC P2P endpoint ports before launch."""

    live_common.apply_emule_preferences(
        config_dir,
        (
            ("Port", str(ed2k_port)),
            ("UDPPort", str(kad_port)),
            ("ServerUDPPort", str(server_udp_port)),
        ),
    )


def load_scripts_module(module_name: str, filename: str) -> ModuleType:
    """Loads one hyphenated helper script from ``scripts/`` as an importable module."""

    module_path = SCRIPTS_DIR / filename
    spec = importlib.util.spec_from_file_location(module_name, module_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load helper module from '{module_path}'.")
    module = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = module
    spec.loader.exec_module(module)
    return module


def load_helper_modules(suffix: str) -> dict[str, ModuleType]:
    """Loads the reused live-driver scripts and pins the rust REST api key.

    ``suffix`` disambiguates the synthetic module names so the launcher and the
    observer can each load their own copies without colliding in ``sys.modules``.
    Returns a dict with ``rust``, ``live_common``, ``rest_smoke``, ``shared_dirs``.
    """

    rust_mod = load_scripts_module(f"rust_live_wire_{suffix}", "rust-live-wire-hideme.py")
    setattr(rust_mod, "API_KEY", RUST_API_KEY)  # noqa: B010 - reused helpers auth with this
    return {
        "rust": rust_mod,
        "live_common": load_scripts_module(f"emule_live_profile_common_{suffix}", "emule-live-profile-common.py"),
        "rest_smoke": load_scripts_module(f"rest_api_smoke_{suffix}", "rest-api-smoke.py"),
        "shared_dirs": load_scripts_module(f"shared_directories_rest_e2e_{suffix}", "shared-directories-rest-e2e.py"),
    }


def rust_stats_connected(stats: dict[str, Any], *, require_kad: bool) -> bool:
    """Returns whether a rust ``/stats`` payload reports the soak's connected state.

    ED2K connectivity is always required. ``require_kad`` additionally requires Kad,
    the stricter gate the restart controller uses. Both the bring-up and restart paths
    read the predicate here so they cannot silently diverge on what "connected" means.
    """

    if not stats.get("ed2kConnected"):
        return False
    if require_kad and not stats.get("kadConnected"):
        return False
    return True


def bring_up_rust(
    *,
    rust_mod: ModuleType,
    exe_path: Path,
    bind_ip: str,
    rest_addr: str,
    rest_port: int,
    profile_dir: Path,
    packet_dump_dir: Path,
    incoming_dir: Path | None,
    bootstrap_nodes: list[str],
    shared_roots: list[object],
    server_met_url: str,
    server_endpoint: str,
    obfuscation: bool,
    timeouts: dict[str, float],
    upload_limit_kibps: int = DEFAULT_UPLOAD_LIMIT_KIBPS,
    ed2k_port: int = RUST_ED2K_PORT,
    kad_port: int = RUST_KAD_PORT,
    enable_udp_reask: bool = True,
    publish_emule_rust_identity: bool = False,
    p2p_bind_ip: str | None = None,
    p2p_bind_interface: str | None = "hide.me",
    nat_enabled: bool = True,
    vpn_guard_mode: str = "off",
    vpn_guard_allowed_public_ip_cidrs: str = "",
    enable_packet_dump: bool = True,
    apply_shared_directories: bool = True,
    ctrl_c_shutdown: bool = False,
    replace_servers: bool = False,
    fallback_server_endpoints: list[str] | None = None,
    daemon_output_path: Path | None = None,
    daemon_output_policy: soak_storage.ArtifactStreamPolicy | None = None,
    diagnostic_writer_policy: soak_storage.RustDiagnosticWriterPolicy | None = None,
) -> dict[str, Any]:
    """Starts the rust daemon on the persistent profile and returns live handles.

    ``enable_udp_reask`` defaults to True to match the rust product default
    (``config.rs`` ``enable_udp_reask: true``); the FEAT-001 client-UDP source
    reask transport multiplexes OP_REASKFILEPING/OP_REASKACK on the shared Kad
    UDP socket, so the soak exercises the same source-discovery path as a
    shipping client instead of an artificially disabled one.
    """

    profile_dir.mkdir(parents=True, exist_ok=True)
    packet_dump_dir.mkdir(parents=True, exist_ok=True)
    base_url = f"http://{rest_addr}:{rest_port}"
    if (daemon_output_path is None) != (daemon_output_policy is None):
        raise ValueError("daemon_output_path and daemon_output_policy must be provided together.")

    write_rust_profile(
        profile_dir,
        rust_repo=REPO_ROOT.parent / 'emulebb-rust',
        rest_addr=rest_addr,
        rest_port=rest_port,
        api_key=RUST_API_KEY,
        server_endpoint=server_endpoint,
        kad_bootstrap_nodes=bootstrap_nodes,
        replace_servers=replace_servers,
        settings={
            'storage.incomingDirectory': str(incoming_dir),
            'network.p2p.bindIp': p2p_bind_ip,
            'network.p2p.bindInterface': p2p_bind_interface,
            'network.p2p.tcpPort': ed2k_port,
            'network.p2p.udpPort': kad_port,
            'security.obfuscationEnabled': obfuscation,
            'network.servers.keepaliveMinutes': STOCK_SERVER_KEEPALIVE_MINUTES,
            'network.nat.enabled': nat_enabled,
            'network.nat.requireInitialMapping': False,
            'security.vpnGuard.mode': vpn_guard_mode,
            'security.vpnGuard.allowedPublicIpCidrs': [str(ipaddress.ip_network(item, strict=False)) for item in (vpn_guard_allowed_public_ip_cidrs or "").split()],
            'network.connections.connectTimeoutSeconds': 10,
            'network.servers.reconnectIntervalSeconds': 60,
        },
    )

    rust_environment = rust_process_environment(
        diagnostics_dir=packet_dump_dir if enable_packet_dump else None,
        diagnostic_writer_policy=diagnostic_writer_policy,
    )
    output_capture = (
        bounded_process_output.AsyncBinaryCapture(
            daemon_output_path,
            max_segment_bytes=daemon_output_policy.max_segment_bytes,
            retained_segments=daemon_output_policy.retained_segments,
        )
        if daemon_output_path is not None and daemon_output_policy is not None
        else None
    )
    handle = None
    try:
        if output_capture is None:
            handle = (profile_dir / "daemon.out").open("a", encoding="utf-8")
            if ctrl_c_shutdown:
                process = start_rust_client_executable_with_output(
                    exe_path,
                    profile_dir,
                    handle,
                    env=rust_environment,
                    new_process_group=True,
                )
            else:
                process = start_rust_client_executable_with_output(
                    exe_path,
                    profile_dir,
                    handle,
                    env=rust_environment,
                )
        else:
            process = start_rust_client_executable_with_output(
                exe_path,
                profile_dir,
                subprocess.PIPE,
                env=rust_environment,
                new_process_group=ctrl_c_shutdown,
                text=False,
            )
            if process.stdout is None:
                raise RuntimeError("Rust daemon bounded output pipe was not created.")
            output_capture.start(
                process.stdout,
                stop_process=lambda: stop_process_tree(process),
            )
    except Exception:
        if "process" in locals():
            stop_process_tree(process)
        if handle is not None:
            handle.close()
        if output_capture is not None:
            output_capture.close()
        raise

    def checked_stats() -> dict[str, Any]:
        if output_capture is not None:
            output_capture.raise_if_failed()
        return rust_mod.get_stats(base_url)

    diagnostic_writer_health = None
    try:
        wait_until("rust REST ready", timeouts["rest"], lambda: checked_stats() or None)
        if diagnostic_writer_policy is not None:
            diagnostic_writer_health = require_rust_diagnostic_writer_ready(
                base_url,
                diagnostic_writer_policy,
            )
        patch_rust_upload_limit(base_url, RUST_API_KEY, upload_limit_kibps)
        if server_met_url:
            rust_mod.import_server_met(base_url, server_met_url)
        retry_http_json(
            "rust kad start", 3, base_url, "/api/v1/kad/operations/start",
            api_key=RUST_API_KEY, method="POST", body={},
        )
        connect_attempts: list[dict[str, Any]] = []
        connect_attempts.append(connect_operator_server(
            base_url,
            RUST_API_KEY,
            description="rust server connect",
            endpoint=server_endpoint,
        ))
        if apply_shared_directories:
            rust_mod.share_directories(base_url, shared_roots)
        else:
            log("rust shared-directory PATCH skipped; reusing existing Rust profile shared roots.")

        def connected() -> dict[str, Any] | None:
            stats = checked_stats()
            return stats if rust_stats_connected(stats, require_kad=False) else None

        try:
            stats = wait_until("rust ED2K connected", timeouts["connect"], connected)
        except Exception as primary_exc:
            latest_exc: BaseException = primary_exc
            stats = None
            for index, fallback_endpoint in enumerate(fallback_server_endpoints or (), start=1):
                log(f"rust primary server did not connect; trying fallback server {fallback_endpoint}")
                try:
                    connect_attempts.append(connect_operator_server(
                        base_url,
                        RUST_API_KEY,
                        description=f"rust fallback server connect {index}",
                        endpoint=fallback_endpoint,
                        name=f"rust-fallback-{index}",
                    ))
                    stats = wait_until(
                        f"rust ED2K connected via fallback server {fallback_endpoint}",
                        timeouts["connect"],
                        connected,
                    )
                    break
                except Exception as fallback_exc:  # noqa: BLE001 - try every explicit fallback before failing.
                    latest_exc = fallback_exc
            if stats is None:
                context = rust_startup_failure_context(
                    base_url=base_url,
                    api_key=RUST_API_KEY,
                    packet_dump_dir=packet_dump_dir,
                    connect_attempts=connect_attempts,
                    latest_error=latest_exc,
                )
                raise RuntimeError(
                    "Timed out waiting for rust ED2K connected; startup context: "
                    + json.dumps(context, sort_keys=True, default=str)
                ) from latest_exc
    except Exception:
        stop_process_tree(process)
        if handle is not None:
            handle.close()
        if output_capture is not None:
            output_capture.close()
            output_capture.raise_if_failed()
        raise
    if output_capture is not None:
        output_capture.raise_if_failed()
    log(f"rust connected (highId={bool(stats.get('ed2kHighId'))}) - REST {base_url}")
    return {
        "process": process,
        "logHandle": handle,
        "outputCapture": output_capture,
        "baseUrl": base_url,
        "profileDir": profile_dir,
        "incomingDir": incoming_dir,
        "packetDumpDir": packet_dump_dir,
        "diagnosticWriterHealth": diagnostic_writer_health,
        "sharedDirectoriesApplied": apply_shared_directories,
    }


def bring_up_mfc(
    *,
    live_common: ModuleType,
    rest_smoke: ModuleType,
    shared_dirs_mod: ModuleType,
    exe_path: Path,
    artifacts_dir: Path,
    seed_config_dir: Path,
    direct_profile_dir: Path | None = None,
    rest_host: str,
    rest_port: int,
    shared_roots: list[object],
    server_endpoint: str,
    obfuscation: bool,
    timeouts: dict[str, float],
    upload_limit_kibps: int = DEFAULT_UPLOAD_LIMIT_KIBPS,
    log_trim_bytes: int = DEFAULT_LOG_TRIM_BYTES,
    ed2k_port: int = MFC_ED2K_PORT,
    kad_port: int = MFC_KAD_PORT,
    server_udp_port: int = MFC_SERVER_UDP_PORT,
    p2p_bind_ip: str | None = None,
    p2p_bind_interface: str | None = "hide.me",
    nat_enabled: bool = True,
    vpn_guard_mode: str = "off",
    vpn_guard_allowed_public_ip_cidrs: str = "",
    secure_ident: bool = True,
    allow_loopback_rest: bool = False,
) -> dict[str, Any]:
    """Launches the MFC diagnostics GUI on the persistent profile (left open).

    ``secure_ident`` pins the eMule ``SecureIdent`` preference explicitly (the
    SecIdent on/off campaign knob); it defaults to ON, the stock eMule default.
    """

    artifacts_dir.mkdir(parents=True, exist_ok=True)
    base_url = f"http://{rest_host}:{rest_port}"
    if direct_profile_dir is None:
        profile = live_common.prepare_profile_base(
            seed_config_dir,
            artifacts_dir,
            shared_dirs=shared_root_paths(shared_roots),
            scenario_id="converged-soak",
            reuse_existing=True,
        )
        config_dir = Path(str(profile["config_dir"]))
        profile_base = Path(str(profile["profile_base"]))
        packet_dump_dir = Path(str(profile["log_dir"]))
        incoming_dir = Path(str(profile["incoming_dir"]))
        replace_shared_roots = True
    else:
        profile_base = direct_profile_dir
        config_dir = profile_base / "config"
        if not (config_dir / "preferences.ini").is_file():
            raise RuntimeError(f"Direct MFC profile is missing config/preferences.ini: {config_dir}")
        packet_dump_dir = profile_base / "logs"
        packet_dump_dir.mkdir(parents=True, exist_ok=True)
        incoming_dir = None
        replace_shared_roots = False

    rest_smoke.configure_webserver_profile(
        config_dir,
        exe_path,
        MFC_API_KEY,
        rest_port,
        rest_host,
        enable_crash_test_endpoint=True,
        allow_loopback=allow_loopback_rest,
    )
    apply_mfc_endpoint_ports(
        live_common=live_common,
        config_dir=config_dir,
        ed2k_port=ed2k_port,
        kad_port=kad_port,
        server_udp_port=server_udp_port,
    )
    resolved_bind_ip = (p2p_bind_ip or "").strip()
    resolved_bind_interface = (p2p_bind_interface or "").strip()
    if resolved_bind_ip and resolved_bind_interface:
        raise ValueError("MFC P2P binding accepts an address or interface, not both.")
    if resolved_bind_interface:
        rest_smoke.apply_p2p_bind_interface_override(config_dir, resolved_bind_interface)
    elif resolved_bind_ip:
        live_common.apply_emule_preferences(
            config_dir,
            (("BindAddr", resolved_bind_ip), ("BindInterface", "")),
        )
    else:
        raise ValueError("MFC P2P binding requires an address or interface.")
    live_common.apply_emule_preferences(
        config_dir,
        (("OpenPortsOnStartUp", "1" if nat_enabled else "0"),),
    )
    live_common.apply_section_preferences(
        config_dir,
        "UPnP",
        (
            ("EnableUPnP", "1" if nat_enabled else "0"),
            ("CloseUPnPOnExit", "1" if nat_enabled else "0"),
        ),
    )
    # VPN Guard on the MFC profile: Block fails the P2P plane closed on bind loss
    # and the CIDR allowlist validates the public exit (workspace Live Test
    # Network Policy; parity with the rust [vpnGuard] config).
    mfc_guard_cidrs = (vpn_guard_allowed_public_ip_cidrs or "").strip()
    mfc_guard_enabled = (vpn_guard_mode or "off").strip().lower() == "block" or bool(mfc_guard_cidrs)
    live_common.apply_emule_preferences(
        config_dir,
        (
            ("VpnGuardMode", "Block" if mfc_guard_enabled else "Off"),
            ("VpnGuardAllowedPublicIpCidrs", mfc_guard_cidrs),
        ),
    )
    # WHY: SecIdent must be an EXPLICIT campaign dimension, never inherited by
    # accident. The 2026-07-04 capture launched a direct operator profile whose
    # preferences.ini carried SecureIdent=0 (and no cryptkey.dat), so
    # CClientCreditsList::InitalizeCrypting() never provisioned a key,
    # CryptoAvailable() was false, and the whole SecIdent parity surface
    # (HELLO MISCOPTIONS1 secident bits, OP_PUBLICKEY/OP_SIGNATURE/
    # OP_SECIDENTSTATE) went silently dead for the entire run. Pinning the pref
    # here makes the launched state deterministic for seeded AND direct profiles;
    # with SecureIdent=1 the app creates cryptkey.dat itself on startup.
    live_common.apply_emule_preferences(
        config_dir,
        (("SecureIdent", "1" if secure_ident else "0"),),
    )
    live_common.apply_private_harness_obfuscation(config_dir, obfuscation)
    apply_mfc_soak_preferences(
        live_common=live_common,
        config_dir=config_dir,
        upload_limit_kibps=upload_limit_kibps,
        log_trim_bytes=log_trim_bytes,
    )

    app = live_common.launch_app(exe_path, profile_base)
    try:
        rest_smoke.wait_for_rest_ready(base_url, MFC_API_KEY, timeouts["rest"])
        wait_for_mfc_core_rest_ready(base_url, MFC_API_KEY, timeouts["rest"])
        try:
            patch_mfc_upload_limit(base_url, MFC_API_KEY, upload_limit_kibps)
        except RuntimeError as exc:
            log(f"MFC upload cap REST patch skipped after persisted profile cap: {type(exc).__name__}")

        connect_operator_server(
            base_url,
            MFC_API_KEY,
            description="MFC server connect",
            endpoint=server_endpoint,
        )
        rest_smoke.observe_server_connect_attempt(base_url, MFC_API_KEY, min(timeouts["connect"], 120.0))
        wait_for_mfc_kad_running(base_url, MFC_API_KEY, timeouts["rest"])
        if replace_shared_roots:
            roots_payload = {
                "confirmReplaceRoots": True,
                "roots": [normalize_shared_root_entry(root) for root in shared_roots],
            }
            shared_dirs_mod.patch_shared_directories(base_url, MFC_API_KEY, roots_payload)
    except Exception:
        try:
            live_common.close_app_cleanly(app)
        except Exception:
            try:
                app.kill()
            except Exception:
                pass
        raise
    log(f"MFC diagnostics GUI up - REST {base_url}, profile {profile_base}")
    return {
        "app": app,
        "baseUrl": base_url,
        "profileDir": profile_base,
        "incomingDir": incoming_dir,
        "packetDumpDir": packet_dump_dir,
        "secureIdent": secure_ident,
        "sharedDirectoriesApplied": replace_shared_roots,
    }
