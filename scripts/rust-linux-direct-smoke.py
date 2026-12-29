"""Bounded direct beta smoke against public ED2K and Kad on WSL or Windows.

The runner creates a fresh external profile, configures no shared roots, leaves
VPN Guard off, and stops the daemon after the observation window. Windows native
mode binds REST to inherited X_LOCAL_IP and can strictly verify either disabled
NAT or forced MiniUPnP; the WSL mode binds to loopback. A transfer is allowed
only when its exact hash, size, and SHA-256 are present in the operator's checked
live-wire input allowlist.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import secrets
import shutil
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from collections import Counter
from pathlib import Path
from typing import Any

SCRIPT_PATH = Path(__file__).resolve()
REPO_ROOT = SCRIPT_PATH.parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from emule_test_harness.direct_safe_corpus import LINUX_PDF_TERMS, MAX_PDF_BYTES
from emule_test_harness.paths import get_workspace_output_root
from emule_test_harness.rust_local_ed2k import download_detail, download_part_totals, require_download_id
from emule_test_harness import (
    diag_event_diff,
    diag_event_runs,
    nat_live_matrix,
    rust_client,
    rust_metadata,
    server_failure_accounting,
)
from emule_test_harness.diag_event_schema import DIAG_EVENT_SCHEMA
from emule_test_harness.rust_client import (
    stop_process_tree,
    write_rust_profile,
)
from emule_test_harness.vm_guest_profiles import api_data, api_rows, http_json, retry_http_json, wait_until

API_KEY = secrets.token_hex(32)
ROUTE_PROBE_IP = "192.0.2.1"
REST_ADDR = "127.0.0.1"
REST_PORT = 4731
ED2K_PORT = 41662
KAD_PORT = 41672
CONNECT_COOLDOWN_SECONDS = 300.0
SERVER_CONNECT_REQUEST_TIMEOUT_SECONDS = 60.0
NAT_MATRIX_TRIGGER_ADDRESS = "192.0.2.1"
NAT_MATRIX_TRIGGER_PORT = 9
NAT_MATRIX_TRIGGER_ENDPOINT = f"{NAT_MATRIX_TRIGGER_ADDRESS}:{NAT_MATRIX_TRIGGER_PORT}"
ALLOWED_TRANSFER_SUFFIXES = {".iso", ".pdf"}
REQUIRED_DIAGNOSTIC_EVENTS = (("ed2k_tcp", "packet"), ("kad_udp", "packet"))


def require_environment() -> tuple[Path, Path]:
    workspace_value = os.environ.get("EMULEBB_WORKSPACE_ROOT", "").strip()
    if not workspace_value:
        raise RuntimeError("EMULEBB_WORKSPACE_ROOT must already be set.")
    workspace_root = Path(workspace_value).resolve()
    if not workspace_root.is_dir():
        raise RuntimeError(f"EMULEBB_WORKSPACE_ROOT is missing: {workspace_root}")
    output_root = get_workspace_output_root()
    return workspace_root, output_root


def resolve_direct_bind_ip() -> str:
    """Return the IPv4 address selected by the host route to the ED2K server."""

    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        # UDP connect selects the outbound interface without sending a packet.
        probe.connect((ROUTE_PROBE_IP, 9))
        address = str(probe.getsockname()[0])
    if not address or address == "0.0.0.0" or address.startswith("127."):
        raise RuntimeError("direct route did not resolve to a non-loopback IPv4 address.")
    return address


def enforce_connect_cooldown(marker: Path) -> None:
    """Keep public ED2K login attempts at least five minutes apart."""

    marker.parent.mkdir(parents=True, exist_ok=True)
    try:
        last_attempt = float(marker.read_text(encoding="ascii").strip())
    except (OSError, ValueError):
        last_attempt = 0.0
    wait_seconds = CONNECT_COOLDOWN_SECONDS - (time.time() - last_attempt)
    if wait_seconds > 0:
        time.sleep(wait_seconds)
    marker.write_text(str(time.time()), encoding="ascii", newline="\n")


def load_safe_transfers(
    inputs_path: Path, required_suffixes: set[str] | None = None, *, iso_entry: int | None = None,
) -> list[dict[str, Any]]:
    payload = json.loads(inputs_path.read_text(encoding="utf-8-sig"))
    rows = payload.get("auto_browse", {}).get("direct_bootstrap_transfers", [])
    if not isinstance(rows, list) or not rows:
        raise RuntimeError("direct smoke requires at least one allowlisted direct bootstrap transfer.")
    if iso_entry is not None:
        if not 1 <= iso_entry <= len(rows):
            raise RuntimeError("invalid 1-based ISO entry in operator inputs")
        rows = [rows[iso_entry - 1]]
        required_suffixes = {".iso"}
    transfers: list[dict[str, Any]] = []
    seen_hashes: set[str] = set()
    for raw_row in rows:
        if not isinstance(raw_row, dict):
            raise RuntimeError("direct bootstrap transfer rows must be objects.")
        row = dict(raw_row)
        transfer_hash = str(row.get("hash") or "").lower()
        sha256 = str(row.get("sha256") or "").lower()
        name = str(row.get("name") or "")
        size = row.get("size")
        suffix = Path(name).suffix.lower()
        if (
            len(transfer_hash) != 32
            or any(ch not in "0123456789abcdef" for ch in transfer_hash)
            or transfer_hash in seen_hashes
            or len(sha256) != 64
            or any(ch not in "0123456789abcdef" for ch in sha256)
            or Path(name).name != name
            or suffix not in ALLOWED_TRANSFER_SUFFIXES
            or not isinstance(size, int)
            or isinstance(size, bool)
            or size <= 0
            or (suffix == ".pdf" and (size > MAX_PDF_BYTES or not any(term in name.casefold() for term in LINUX_PDF_TERMS)))
        ):
            raise RuntimeError("direct bootstrap transfer is not a complete, unique, verified ISO/PDF allowlist entry.")
        seen_hashes.add(transfer_hash)
        transfers.append({"name": name, "hash": transfer_hash, "size": size, "sha256": sha256, "suffix": suffix})
    required = {suffix.lower() if suffix.startswith(".") else f".{suffix.lower()}" for suffix in (required_suffixes or set())}
    available = {str(row["suffix"]) for row in transfers}
    missing = sorted(required - available)
    if missing:
        raise RuntimeError(f"direct smoke allowlist is missing required transfer type(s): {', '.join(missing)}")
    return sorted(transfers, key=lambda row: (row["suffix"] != ".pdf", str(row["name"]).lower()))


def select_probe_rows(rows: list[dict[str, Any]], count: int, required_types: set[str]) -> list[dict[str, Any]]:
    """Prioritize one candidate of each required type before filling a bounded probe set."""

    if not count:
        return []
    if count < len(required_types):
        raise RuntimeError("--probe-count is smaller than the number of required completed types.")
    selected: list[dict[str, Any]] = []
    for suffix in sorted(required_types):
        selected.append(next(row for row in rows if row["suffix"] == f".{suffix}"))
    selected_hashes = {str(row["hash"]) for row in selected}
    for row in rows:
        if len(selected) >= count:
            break
        if str(row["hash"]) not in selected_hashes:
            selected.append(row)
            selected_hashes.add(str(row["hash"]))
    return selected


def verify_completed_probe_types(
    probes: list[dict[str, Any]],
    rows: list[dict[str, Any]],
    incoming_dir: Path,
    required_types: set[str],
) -> dict[str, bool]:
    """Checks downloaded bytes and SHA-256 for each required safe file type."""

    snapshots = {str(probe["hash"]).lower(): probe for probe in probes}
    completed = {suffix: False for suffix in required_types}
    for row in rows:
        suffix = str(row["suffix"]).lstrip(".")
        if suffix not in required_types:
            continue
        snapshot = snapshots.get(str(row["hash"]).lower(), {})
        if not download_completed(snapshot, row):
            continue
        if verified_delivered_path(incoming_dir, row, snapshot) is None:
            raise RuntimeError(f"Completed allowlisted .{suffix} probe was not delivered with its expected size/SHA-256.")
        completed[suffix] = True
    return completed


def sha256_file(path: Path) -> str:
    """Returns the SHA-256 digest of one completed allowlisted download."""

    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def download_completed(snapshot: dict[str, Any], row: dict[str, Any]) -> bool:
    """Require durable payload verification and delivery, not byte presence."""
    delivery = snapshot.get("delivery")
    return (snapshot.get("state") == "completed" and snapshot.get("payloadVerified") is True
            and type(snapshot.get("sizeBytes")) is int and snapshot["sizeBytes"] == row["size"]
            and isinstance(delivery, dict) and delivery.get("state") == "delivered")


def verified_delivered_path(incoming_dir: Path, row: dict[str, Any], snapshot: dict[str, Any]) -> Path | None:
    """Verify the recorded output inside this campaign's incoming directory."""
    recorded = snapshot.get("delivery", {}).get("path")
    if not isinstance(recorded, str) or not recorded:
        return None
    path = Path(recorded)
    if (path.parent.resolve() != incoming_dir.resolve() or path.is_symlink()
            or not path.is_file() or path.stat().st_size != int(row["size"])):
        return None
    if sha256_file(path) == str(row["sha256"]):
        return path
    return None


def audit_existing_delivery(run_dir: Path, inputs_path: Path, required_types: set[str], output_root: Path) -> dict[str, Any]:
    """Independently verifies retained completed probes without changing a live run."""

    if not required_types:
        raise RuntimeError("delivery audit requires at least one --require-completed-type.")
    run_dir = run_dir.resolve(strict=True)
    reports_root = (output_root / "reports").resolve(strict=True)
    if not run_dir.is_relative_to(reports_root) or run_dir.parent.name not in {
        "rust-windows-direct-smoke", "rust-linux-direct-smoke"
    }:
        raise RuntimeError("delivery audit run must be under a direct-smoke reports lane.")
    report = json.loads((run_dir / "report.json").read_text(encoding="utf-8"))
    if report.get("runId") != run_dir.name or not isinstance(report.get("probes"), list):
        raise RuntimeError("delivery audit needs a matching completed campaign report with probes.")
    rows = load_safe_transfers(inputs_path, required_types)
    fingerprints = [
        {"hash": row["hash"], "size": row["size"], "sha256": row["sha256"], "suffix": row["suffix"]}
        for row in rows
    ]
    if fingerprints != report.get("safeTransfers"):
        raise RuntimeError("delivery audit allowlist differs from the campaign allowlist.")
    incoming_dir = output_root / "profiles" / run_dir.parent.name / run_dir.name / "incoming"
    completed_types = verify_completed_probe_types(report["probes"], rows, incoming_dir, required_types)
    verified = []
    snapshots = {str(probe.get("hash", "")).lower(): probe for probe in report["probes"]}
    for row in rows:
        snapshot = snapshots.get(str(row["hash"]).lower(), {})
        if not download_completed(snapshot, row):
            continue
        delivered = verified_delivered_path(incoming_dir, row, snapshot)
        if delivered is None:
            raise RuntimeError("completed allowlisted probe has no size/SHA-256-matching delivered file.")
        verified.append({"hash": row["hash"], "suffix": row["suffix"], "size": row["size"]})
    audit = {
        "schema": "emulebb.rust-direct-delivery-audit.v1",
        "runId": run_dir.name,
        "sourceReportStatus": report.get("status"),
        "sourceReportError": report.get("error"),
        "requiredTypes": sorted(required_types),
        "completedTypes": completed_types,
        "verifiedCompleted": verified,
        "status": "passed" if all(completed_types.values()) else "inconclusive",
    }
    (run_dir / "delivery-audit.json").write_text(
        json.dumps(audit, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n"
    )
    return audit


def wsl_path(path: Path, distribution: str | None) -> str:
    """Translates an existing Windows path through the selected WSL distribution."""

    command = ["wsl.exe"]
    if distribution:
        command.extend(["--distribution", distribution])
    # wsl.exe forwards the command through Linux argument parsing; forward
    # slashes keep a Windows drive path from losing its backslash separators.
    command.extend(["--", "wslpath", "-a", "-u", path.as_posix()])
    result = subprocess.run(command, check=True, capture_output=True, text=True)
    translated = result.stdout.strip()
    if not translated.startswith("/"):
        raise RuntimeError(f"WSL path translation returned an invalid path for {path}.")
    return translated


def run_in_wsl(args: argparse.Namespace) -> int:
    """Relaunches this persisted runner across the Windows-to-WSL boundary."""

    workspace_value = os.environ.get("EMULEBB_WORKSPACE_ROOT", "").strip()
    output_value = os.environ.get("EMULEBB_WORKSPACE_OUTPUT_ROOT", "").strip()
    if not workspace_value or not output_value:
        raise RuntimeError("Windows workspace and output roots must already be present before WSL launch.")
    workspace_root = Path(workspace_value).resolve()
    output_root = Path(output_value).resolve()
    if not workspace_root.is_dir():
        raise RuntimeError(f"Windows workspace root is missing: {workspace_root}")
    if output_root == workspace_root or output_root.is_relative_to(workspace_root):
        raise RuntimeError("Windows output root must remain outside the workspace root.")
    inputs_path = Path(args.inputs).resolve()
    if not inputs_path.is_file():
        raise RuntimeError(f"live input allowlist is missing: {inputs_path}")

    wsl_workspace = wsl_path(workspace_root, args.wsl_distribution)
    wsl_output = wsl_path(output_root, args.wsl_distribution)
    wsl_script = wsl_path(SCRIPT_PATH, args.wsl_distribution)
    wsl_inputs = wsl_path(inputs_path, args.wsl_distribution)
    command = ["wsl.exe"]
    if args.wsl_distribution:
        command.extend(["--distribution", args.wsl_distribution])
    command.extend(
        [
            "--",
            "env",
            f"EMULEBB_WORKSPACE_ROOT={wsl_workspace}",
            f"EMULEBB_WORKSPACE_OUTPUT_ROOT={wsl_output}",
            "python3",
            wsl_script,
            "--wsl-child",
            "--inputs",
            wsl_inputs,
            "--connect-timeout-seconds",
            str(args.connect_timeout_seconds),
            "--observe-seconds",
            str(args.observe_seconds),
            "--transfer-timeout-seconds",
            str(args.transfer_timeout_seconds),
            "--probe-count",
            str(args.probe_count),
            "--host-workspace-root",
            workspace_root.as_posix(),
            "--host-output-root",
            output_root.as_posix(),
        ]
    )
    if args.enable_upnp:
        command.append("--enable-upnp")
    command.extend(["--nat-backend", args.nat_backend])
    if args.nat_matrix:
        command.append("--nat-matrix")
    if args.complete_transfers:
        command.append("--complete-transfers")
    if args.require_diagnostics:
        command.append("--require-diagnostics")
    if args.require_stock_bytes:
        command.append("--require-stock-bytes")
    for suffix in args.require_completed_type:
        command.extend(["--require-completed-type", suffix])
    for suffix in args.require_transfer_type:
        command.extend(["--require-transfer-type", suffix])
    return subprocess.run(command, check=False).returncode


def status(base_url: str) -> dict[str, Any]:
    data = api_data(retry_http_json("status", 2, base_url, "/api/v1/status", api_key=API_KEY))
    stats = data.get("stats") if isinstance(data, dict) else None
    return stats if isinstance(stats, dict) else {}


def kad_status(base_url: str) -> dict[str, Any]:
    data = api_data(retry_http_json("kad", 2, base_url, "/api/v1/kad", api_key=API_KEY))
    return data if isinstance(data, dict) else {}


def nat_status(base_url: str) -> dict[str, Any]:
    data = api_data(retry_http_json("nat", 2, base_url, "/api/v1/nat", api_key=API_KEY))
    return data if isinstance(data, dict) else {}


def webui_ready(base_url: str) -> bool:
    try:
        with urllib.request.urlopen(f"{base_url}/", timeout=5.0) as response:
            return response.status == 200 and b'<div id="app"></div>' in response.read()
    except OSError:
        return False


def post_json(
    base_url: str,
    path: str,
    body: dict[str, Any],
    *,
    timeout_seconds: float = 20.0,
) -> dict[str, Any]:
    request = urllib.request.Request(
        f"{base_url}{path}",
        data=json.dumps(body).encode("utf-8"),
        method="POST",
        headers={"Content-Type": "application/json", "X-API-Key": API_KEY},
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout_seconds) as response:
            payload = json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as error:
        detail = error.read().decode("utf-8", errors="replace")
        raise RuntimeError(f"POST {path} returned HTTP {error.code}: {detail}") from error
    return payload if isinstance(payload, dict) else {}


def request_server_connect(base_url: str) -> dict[str, Any]:
    # The product can spend up to 20 seconds in its required initial UPnP
    # reconcile before this operation replies. Leave ample transport headroom so
    # the harness does not race that intentional product-side bound.
    return post_json(
        base_url,
        "/api/v1/servers/operations/connect",
        {},
        timeout_seconds=SERVER_CONNECT_REQUEST_TIMEOUT_SECONDS,
    )


def request_server_disconnect(base_url: str) -> dict[str, Any]:
    return post_json(base_url, "/api/v1/servers/operations/disconnect", {})


def server_list(base_url: str) -> dict[str, Any]:
    return retry_http_json(
        "servers",
        2,
        base_url,
        "/api/v1/servers",
        api_key=API_KEY,
    )


def add_nat_matrix_trigger_server(base_url: str) -> None:
    """Adds a non-public server whose connect operation starts the NAT runtime."""

    retry_http_json(
        "NAT matrix trigger server add",
        2,
        base_url,
        "/api/v1/servers",
        api_key=API_KEY,
        method="POST",
        body={
            "address": NAT_MATRIX_TRIGGER_ADDRESS,
            "port": NAT_MATRIX_TRIGGER_PORT,
            "name": "NAT matrix trigger",
            "static": False,
            "connect": False,
        },
    )


def request_nat_matrix_trigger_connect(base_url: str) -> dict[str, Any]:
    # TEST-NET-1 cannot contact a public eD2K service. The explicit connect
    # still starts the client runtime and its startup NAT reconciliation.
    return post_json(
        base_url,
        f"/api/v1/servers/{NAT_MATRIX_TRIGGER_ENDPOINT}/operations/connect",
        {},
        timeout_seconds=SERVER_CONNECT_REQUEST_TIMEOUT_SECONDS,
    )


def remove_nat_matrix_trigger_server(base_url: str) -> None:
    retry_http_json(
        "NAT matrix trigger server remove",
        2,
        base_url,
        f"/api/v1/servers/{NAT_MATRIX_TRIGGER_ENDPOINT}",
        api_key=API_KEY,
        method="DELETE",
    )


def add_allowlisted_transfer(base_url: str, row: dict[str, Any]) -> str:
    # Stock MFC EncodeUrlUtf8 percent-encodes spaces and UTF-8 file-name bytes.
    encoded_name = urllib.parse.quote(str(row["name"]), safe="")
    link = f"ed2k://|file|{encoded_name}|{row['size']}|{str(row['hash']).upper()}|/"
    admission = api_data(post_json(base_url, "/api/v1/downloads", {
        "source": {"type": "ed2k-link", "link": link}, "intent": "started",
    }))
    return require_download_id(admission, expected_hash=str(row["hash"]))


def transfer_snapshot(base_url: str, download_id: str, expected_hash: str) -> dict[str, Any]:
    data = download_detail(base_url, API_KEY, download_id, expected_hash=expected_hash)
    if data.get("state") == "failed":
        raise RuntimeError("Direct-smoke download failed; explicit operator action is required")
    return {key: data.get(key) for key in (
        "id", "hash", "state", "sizeBytes", "payloadVerified", "delivery", "completedAt",
        "waitingReason", "observedSourceCounts",
    )} | download_part_totals(base_url, API_KEY, download_id)


def completed_transfer_evidence(
    base_url: str,
    row: dict[str, Any],
    incoming_dir: Path,
    timeout_seconds: float,
    monitor=None,
    *,
    progress: bool = False,
) -> dict[str, Any]:
    """Waits for and verifies one exact allowlisted transfer."""

    download_id = add_allowlisted_transfer(base_url, row)
    deadline = time.monotonic() + timeout_seconds
    snapshot: dict[str, Any] = {}
    last_progress = time.monotonic() - 180
    best_present = best_verified = 0
    while time.monotonic() < deadline:
        if monitor is not None:
            monitor()
        snapshot = transfer_snapshot(base_url, download_id, str(row["hash"]))
        if progress:
            present = snapshot["presentBytes"]
            verified = snapshot["verifiedBytes"]
            # Bound inactivity. Repeated or lost pieces never buy additional time.
            if present > best_present or verified > best_verified:
                best_present = max(best_present, present)
                best_verified = max(best_verified, verified)
                deadline = time.monotonic() + timeout_seconds
            if time.monotonic() - last_progress >= 180:
                last_progress = time.monotonic()
                print(json.dumps({
                    "state": snapshot["state"], "presentBytes": snapshot["presentBytes"],
                    "verifiedBytes": snapshot["verifiedBytes"], "totalBytes": row["size"],
                    "waitingReason": snapshot.get("waitingReason"),
                    "observedSourceCounts": snapshot.get("observedSourceCounts"),
                }), flush=True)
        if download_completed(snapshot, row):
            break
        time.sleep(min(5.0, max(0.1, deadline - time.monotonic())))
    else:
        if not best_present and not int(snapshot.get("presentBytes") or 0):
            return {"id": download_id, "hash": row["hash"], "suffix": row["suffix"], "status": "inconclusive", "reason": "no_payload_observed"}
        if progress:
            return {
                "id": download_id, "hash": row["hash"], "suffix": row["suffix"],
                "status": "inconclusive", "reason": "stalled",
                "presentBytes": best_present, "verifiedBytes": best_verified,
            }
        raise RuntimeError(f"Timed out waiting for allowlisted {row['suffix']} transfer completion: {snapshot}")

    completed_path = wait_until(
        "completed transfer delivery", 30.0,
        lambda: verified_delivered_path(incoming_dir, row, snapshot),
    )
    actual_size = completed_path.stat().st_size
    actual_sha256 = sha256_file(completed_path)
    if actual_size != int(row["size"]) or actual_sha256 != str(row["sha256"]):
        raise RuntimeError(f"Completed allowlisted {row['suffix']} transfer failed size/SHA-256 verification.")
    return {
        "hash": row["hash"],
        "suffix": row["suffix"],
        "expectedSize": row["size"],
        "id": download_id,
        "verifiedBytes": snapshot["sizeBytes"],
        "sizeVerified": True,
        "sha256Verified": True,
        "deliveredName": completed_path.name,
        "status": "passed",
    }


class DiagnosticRunMonitor:
    """Loads the launched daemon's current unified diagnostic run."""

    def __init__(self, dump_dir: Path, process: subprocess.Popen, max_bytes: int = 512 * 1024 * 1024) -> None:
        self.dump_dir = dump_dir
        self.process = process
        self.max_bytes = max_bytes
        self.event_counts: Counter[tuple[str, str]] = Counter()

    def has_required_evidence(self) -> bool:
        return all(self.event_counts[event] > 0 for event in REQUIRED_DIAGNOSTIC_EVENTS)

    def sample(self) -> dict[str, Any]:
        if self.process.poll() is not None:
            raise RuntimeError(f"Rust daemon exited during live diagnostics (code {self.process.returncode}).")
        segments = diag_event_runs.select_latest_diag_run(
            self.dump_dir.glob("emulebb-rust-diag-*.jsonl"),
            client="rust",
            process_id=self.process.pid,
        )
        total_bytes = sum(path.stat().st_size for path in segments)
        if total_bytes > self.max_bytes:
            raise RuntimeError("Live diagnostic run exceeded the bounded retention limit.")
        records = diag_event_runs.load_latest_diag_records(
            segments,
            client="rust",
            process_id=self.process.pid,
            allow_incomplete_active_tail=True,
        )
        audit = diag_event_diff.schema_audit(records, records)
        self.event_counts = Counter(
            {
                (str(event["family"]), str(event["event"])): int(event["rustCount"])
                for event in audit["events"]
                if int(event["rustCount"]) > 0
            }
        )
        self.event_counts[("ed2k_tcp", "packet")] = len(
            diag_event_diff.ed2k_tcp_packet_views(records)
        )
        error_events: Counter[str] = Counter()
        source_software: dict[tuple[str, str], str] = {}
        accepted_source_bytes: Counter[tuple[str, str]] = Counter()
        peak_source_count = 0
        for record in records:
            if record.get("severity") == "error":
                error_events[str(record.get("event") or "unknown")] += 1
            keys = record.get("keys") or {}
            body = record.get("body") or {}
            if not isinstance(keys, dict) or not isinstance(body, dict):
                continue
            if record.get("event") == "source_count":
                count = body.get("sourceCount")
                if isinstance(count, int) and count > peak_source_count:
                    peak_source_count = count
            source_key = (str(keys.get("fileHash") or ""), str(keys.get("peer") or ""))
            if all(source_key):
                software = body.get("clientSoftware")
                if isinstance(software, str) and software:
                    source_software[source_key] = software
                if record.get("event") == "download_payload_accepted":
                    accepted = body.get("bytes")
                    if isinstance(accepted, int) and accepted > 0:
                        accepted_source_bytes[source_key] += accepted
        stock_bytes = sum(
            count for key, count in accepted_source_bytes.items()
            if source_software.get(key, "").lower().startswith("emule ")
        )
        family_events: dict[str, dict[str, int]] = {}
        for (family, event), count in sorted(self.event_counts.items()):
            if count > 0:
                family_events.setdefault(family, {})[event] = count
        return {
            "schema": DIAG_EVENT_SCHEMA,
            "records": len(records),
            "selectedSegments": [path.name for path in segments],
            "familyEvents": family_events,
            "requiredEvidence": {
                f"{family}/{event}": self.event_counts[(family, event)]
                for family, event in REQUIRED_DIAGNOSTIC_EVENTS
            },
            "requiredEvidenceComplete": self.has_required_evidence(),
            "errorEvents": dict(sorted(error_events.items())),
            "acceptedPayloadBytes": sum(accepted_source_bytes.values()),
            "stockIdentifiedAcceptedBytes": stock_bytes,
            "acceptedSourceCount": len(accepted_source_bytes),
            "peakSourceCount": peak_source_count,
            "bytes": total_bytes,
        }


def remove_test_payload(output_root: Path, run_id: str, payload: Path) -> None:
    """Remove only the new run's private incoming and partial files after shutdown."""
    datetime.strptime(run_id, "%Y%m%dT%H%M%SZ")
    expected = output_root.resolve(strict=True) / "profiles" / "rust-windows-direct-smoke" / run_id / "payload"
    if payload.resolve(strict=True) != expected or payload != expected or payload.is_symlink():
        raise RuntimeError("disposable payload is outside the selected run")
    if any(child.name not in {"incoming", "temp"} for child in payload.iterdir()):
        raise RuntimeError("unexpected files in disposable payload root")
    shutil.rmtree(expected)


def windows_runtime(output: Path, *, disposable: bool) -> tuple[Path, Path, dict | None]:
    """Pair native runs with the selected Rust source and its own admitted executable."""
    from emule_test_harness.workspace_layout import resolve_selected_workspace_repo

    source = resolve_selected_workspace_repo(REPO_ROOT, "emulebb-rust")
    if disposable:
        # Avoid packet dumps of an entire multi-GiB ISO.
        identity = rust_client.verified_runtime_stage(source, output)
        return source, Path(identity["executable"]), identity
    executable, identity = rust_client.resolve_diagnostics_executable(source, output)
    return source, executable, identity


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inputs", default=str(REPO_ROOT / "live-wire-inputs.local.json"))
    parser.add_argument(
        "--disposable-iso-entry", type=int, metavar="N",
        help="Windows only. Complete one exact 1-based ISO entry using the registered standard build, "
             "share a local TCP/UDP number and remove that run's delivered and partial bytes on exit.",
    )
    parser.add_argument("--audit-existing-run", type=Path, help="Audit retained delivered probes; never alter the campaign verdict.")
    parser.add_argument("--connect-timeout-seconds", type=float, default=180.0)
    parser.add_argument("--observe-seconds", type=float, default=60.0)
    parser.add_argument("--complete-transfers", action="store_true", help="Download and verify every exact allowlisted transfer.")
    parser.add_argument("--probe-count", type=int, default=0, help="Queue up to 50 allowlisted transfers for bounded source/byte observation.")
    parser.add_argument(
        "--transfer-timeout-seconds", type=float, default=3600.0,
        help="Completion timeout per transfer. For disposable ISOs, maximum inactivity between byte gains.",
    )
    parser.add_argument("--require-transfer-type", action="append", default=[], choices=("iso", "pdf"))
    parser.add_argument("--require-completed-type", action="append", default=[], choices=("iso", "pdf"),
                        help="Require a SHA-256-verified completed probe of this type.")
    parser.add_argument("--require-stock-bytes", action="store_true", help="Require accepted bytes from a stock-identifying live peer.")
    parser.add_argument(
        "--require-diagnostics",
        action="store_true",
        help="Use the diagnostics binary and require unified eD2K TCP and Kad UDP packet evidence.",
    )
    parser.add_argument("--enable-upnp", action="store_true", help="Require live UPnP discovery and TCP/UDP mappings.")
    parser.add_argument(
        "--nat-backend",
        choices=("auto", nat_live_matrix.UPNP_BACKEND),
        default="auto",
        help="Select automatic NAT fallback or force the MiniUPnPc/IGD backend.",
    )
    parser.add_argument(
        "--nat-matrix",
        action="store_true",
        help="Run the capability-aware PCP/NAT-PMP and MiniUPnPc matrix.",
    )
    parser.add_argument("--wsl-distribution")
    parser.add_argument("--native-windows", action="store_true", help="Use the staged Windows diagnostics daemon and direct host route instead of WSL.")
    parser.add_argument("--wsl-child", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--host-workspace-root", help=argparse.SUPPRESS)
    parser.add_argument("--host-output-root", help=argparse.SUPPRESS)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    disposable = args.disposable_iso_entry is not None
    if disposable and (
        not args.native_windows or not args.complete_transfers or args.audit_existing_run
        or args.require_diagnostics or args.require_stock_bytes or args.nat_matrix
        or args.require_transfer_type or args.require_completed_type or args.probe_count
    ):
        raise RuntimeError("disposable ISO requires native --complete-transfers without diagnostics or probes")
    if args.audit_existing_run:
        _, output_root = require_environment()
        audit = audit_existing_delivery(
            args.audit_existing_run, Path(args.inputs).resolve(), set(args.require_completed_type), output_root
        )
        print(json.dumps(audit, sort_keys=True))
        return 0 if audit["status"] == "passed" else 2
    if os.name == "nt" and not args.wsl_child and not args.native_windows:
        return run_in_wsl(args)
    if args.native_windows and (os.name != "nt" or args.wsl_child):
        raise RuntimeError("Native Windows direct mode requires Windows and no WSL child mode.")
    if args.connect_timeout_seconds <= 0 or args.observe_seconds < 0 or args.transfer_timeout_seconds <= 0:
        raise RuntimeError("timeouts must be non-negative and connection/transfer timeouts must be positive.")
    if not 0 <= args.probe_count <= 50 or (args.probe_count and args.complete_transfers):
        raise RuntimeError("--probe-count must be 0..50 and cannot be combined with --complete-transfers.")
    if args.require_completed_type and not args.probe_count:
        raise RuntimeError("--require-completed-type requires --probe-count.")
    if args.require_stock_bytes and not (args.require_diagnostics or args.native_windows):
        raise RuntimeError("--require-stock-bytes requires diagnostics.")
    if args.nat_backend != "auto" and not args.enable_upnp:
        raise RuntimeError("an explicit --nat-backend requires --enable-upnp")
    if args.nat_matrix and args.nat_backend != "auto":
        raise RuntimeError("--nat-matrix cannot be combined with an explicit --nat-backend")
    workspace_root, output_root = require_environment()
    safe_transfers = load_safe_transfers(
        Path(args.inputs).resolve(), set(args.require_transfer_type) | set(args.require_completed_type),
        iso_entry=args.disposable_iso_entry,
    )
    identity = None
    diagnostics_required = args.require_diagnostics or (args.native_windows and not disposable)
    if args.native_windows:
        rust_repo, executable, identity = windows_runtime(output_root, disposable=disposable)
    else:
        rust_repo = workspace_root / "repos" / "emulebb-rust"
        executable_name = "emulebb-rust-diagnostics" if diagnostics_required else "emulebb-rust"
        executable = output_root / "tools" / "emulebb-rust" / "bin" / executable_name
    if not executable.is_file():
        raise RuntimeError(f"staged daemon is missing: {executable}")
    if disposable:
        from emule_test_harness.live_wire_inputs import load_live_wire_inputs

        inputs = load_live_wire_inputs(Path(args.inputs))
        upload_limit = inputs.bandwidth.upload_limit_kibps * 1024
    probe_rows = select_probe_rows(safe_transfers, args.probe_count, set(args.require_completed_type))
    direct_bind_ip = resolve_direct_bind_ip()
    rest_addr = REST_ADDR
    if args.native_windows and direct_bind_ip != os.environ.get("X_LOCAL_IP", "").strip():
        raise RuntimeError("direct route does not match the inherited Windows P2P address")

    run_id = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    lane = "rust-windows-direct-smoke" if args.native_windows else "rust-linux-direct-smoke"
    run_root = output_root / "reports" / lane / run_id
    profile_dir = output_root / "profiles" / lane / run_id
    payload = profile_dir / "payload" if disposable else profile_dir
    incoming_dir = payload / "incoming"
    run_root.mkdir(parents=True, exist_ok=False)
    profile_dir.mkdir(parents=True, exist_ok=False)
    incoming_dir.mkdir(parents=True, exist_ok=False)
    if disposable:
        (payload / "temp").mkdir(exist_ok=False)
    write_rust_profile(
        profile_dir,
        rust_repo=rust_repo,
        rest_addr=rest_addr,
        rest_port=REST_PORT,
        api_key=API_KEY,
        server_endpoint=None,
        replace_servers=False,
        settings={
            'storage.incomingDirectory': str(incoming_dir),
            **({"storage.tempDirectory": str(payload / "temp"),
                "transfers.uploadLimitBytesPerSecond": upload_limit} if disposable else {}),
            'network.ed2kEnabled': True,
            'network.kadEnabled': True,
            'network.autoConnect': False,
            'network.servers.autoReconnect': False,
            'network.p2p.bindIp': direct_bind_ip,
            'network.p2p.tcpPort': ED2K_PORT,
            'network.p2p.udpPort': ED2K_PORT if disposable else KAD_PORT,
            'network.nat.enabled': args.enable_upnp,
            'network.nat.requireInitialMapping': args.enable_upnp and (not args.nat_matrix),
            **({'network.nat.backendOrder': [nat_live_matrix.UPNP_BACKEND]}
               if args.nat_backend == nat_live_matrix.UPNP_BACKEND else {}),
            'sharing.scanOnStartup': False,
            'security.vpnGuard.mode': 'off',
            'network.connections.connectTimeoutSeconds': 10,
            'network.servers.reconnectIntervalSeconds': 60,
        },
    )

    base_url = f"http://{rest_addr}:{REST_PORT}"
    daemon_log = run_root / "daemon.log"
    diagnostic_dir = run_root / "diagnostics"
    if diagnostics_required:
        diagnostic_dir.mkdir(parents=True, exist_ok=True)
    report: dict[str, Any] = {
        "schema": "emulebb.rust-direct-smoke.v3",
        "runId": run_id,
        "networkMode": "direct",
        "vpnGuard": "off",
        "upnp": {"requested": args.enable_upnp, "requestedBackend": args.nat_backend},
        "restLoopback": rest_addr == REST_ADDR,
        "runtimeStage": identity,
        "diagnosticsRequired": diagnostics_required,
        "sharedRootCount": 0,
        "bootstrap": {"mode": "product-first-run"},
        "safeTransfers": [
            {"hash": row["hash"], "size": row["size"], "sha256": row["sha256"], "suffix": row["suffix"]}
            for row in safe_transfers
        ],
    }
    if args.host_workspace_root and args.host_output_root:
        report["wslBoundary"] = {
            "sourceWorkspaceRoot": args.host_workspace_root,
            "sourceOutputRoot": args.host_output_root,
            "translatedWorkspaceRoot": str(workspace_root),
            "translatedOutputRoot": str(output_root),
        }
    handle = daemon_log.open("w", encoding="utf-8", newline="\n")
    launch_env = os.environ.copy()
    if diagnostics_required:
        launch_env["EMULEBB_RUST_LOG_DIR"] = str(diagnostic_dir)
    process = rust_client.spawn_rust_daemon(executable, profile_dir, output_handle=handle, env=launch_env)
    monitor = DiagnosticRunMonitor(diagnostic_dir, process) if diagnostics_required else None
    try:
        wait_until("Rust REST ready", 60.0, lambda: status(base_url) or None)
        report["webuiReady"] = webui_ready(base_url)
        if args.nat_matrix:
            add_nat_matrix_trigger_server(base_url)

            def apply_nat_settings(payload: dict[str, object]) -> dict[str, Any]:
                return http_json(base_url, "/api/v1/settings", api_key=API_KEY,
                                 method="PATCH", body=payload)


            def restart_for_nat() -> None:
                nonlocal process
                post_json(
                    base_url,
                    "/api/v1/app/shutdown",
                    {"confirmShutdown": True},
                )
                try:
                    process.wait(timeout=30)
                except subprocess.TimeoutExpired as error:
                    raise RuntimeError("Rust daemon did not stop cleanly for NAT matrix") from error
                process = rust_client.spawn_rust_daemon(
                    executable,
                    profile_dir,
                    output_handle=handle,
                    env=launch_env,
                )
                if monitor is not None:
                    monitor.process = process
                wait_until("Rust REST restart", 60.0, lambda: status(base_url) or None)
                request_nat_matrix_trigger_connect(base_url)

            report["natMatrix"] = nat_live_matrix.run_matrix(
                read_settings=lambda: http_json(base_url, "/api/v1/settings", api_key=API_KEY),
                apply_settings=apply_nat_settings,
                restart_daemon=restart_for_nat,
                read_nat_status=lambda: http_json(base_url, "/api/v1/nat", api_key=API_KEY),
                read_network=lambda: http_json(base_url, "/api/v1/network", api_key=API_KEY),
                daemon_alive=lambda: process.poll() is None,
            )
            if not report["natMatrix"]["passed"]:
                raise RuntimeError("one or more capability-aware NAT matrix cases failed")
            remove_nat_matrix_trigger_server(base_url)
        server_rows = api_rows(
            retry_http_json("imported servers", 2, base_url, "/api/v1/servers", api_key=API_KEY),
            "servers",
        )
        if not server_rows:
            raise RuntimeError("fresh Rust profile did not import any trusted server.met entries")
        discovery = rust_metadata.read_discovery_snapshot(
            rust_repo, profile_dir / rust_metadata.RUST_PROFILE_METADATA_FILE)
        if discovery["kad"]["status"] != "initialized" or discovery["kad"]["contactCount"] == 0:
            raise RuntimeError("fresh Rust profile did not initialize trusted Kad contacts in SQLite")
        report["bootstrap"] = {
            "mode": "product-first-run",
            "serverCount": len(server_rows),
            "discovery": discovery,
        }
        if args.enable_upnp:
            nat = nat_status(base_url)
            report["upnp"] = {
                "requested": True,
                "requestedBackend": args.nat_backend,
                "enabled": bool(nat.get("enabled")),
                "gatewayDiscovered": bool(nat.get("gatewayDiscovered")),
                "mappingCount": len(nat.get("mappings") or []),
                "backend": nat.get("backend"),
                "protocol": nat.get("protocol"),
                "lastError": nat.get("lastError"),
            }
        else:
            nat = nat_status(base_url)
            report["upnp"] = {
                "requested": False,
                "requestedBackend": args.nat_backend,
                "enabled": bool(nat.get("enabled")),
                "gatewayDiscovered": bool(nat.get("gatewayDiscovered")),
                "mappingCount": len(nat.get("mappings") or []),
                "backend": nat.get("backend"),
                "protocol": nat.get("protocol"),
                "lastError": nat.get("lastError"),
            }
        retry_http_json("kad start", 2, base_url, "/api/v1/kad/operations/start", api_key=API_KEY, method="POST", body={})
        enforce_connect_cooldown(output_root / "live-wire" / ".last-server-connect")
        request_server_connect(base_url)
        def connected_stats() -> dict[str, Any] | None:
            current = status(base_url)
            return current if current.get("ed2kConnected") else None

        stats = wait_until("ED2K connected", args.connect_timeout_seconds, connected_stats)

        def kad_connected() -> dict[str, Any] | None:
            current = kad_status(base_url)
            return current if current.get("connected") and int(current.get("contactCount") or 0) > 0 else None

        try:
            kad = wait_until("Kad connected", args.connect_timeout_seconds, kad_connected)
        except RuntimeError:
            kad = kad_status(base_url)
        report["ed2k"] = {"connected": bool(stats.get("ed2kConnected")), "highId": bool(stats.get("ed2kHighId"))}
        report["kad"] = {
            "running": bool(kad.get("running")),
            "connected": bool(kad.get("connected")),
            "contactCount": int(kad.get("contactCount") or 0),
        }
        probe_ids = {}
        if args.probe_count:
            for row in probe_rows:
                probe_ids[str(row["hash"])] = add_allowlisted_transfer(base_url, row)
        if args.complete_transfers:
            report["transfers"] = []
            for row in safe_transfers:
                report["transfers"].append(
                    completed_transfer_evidence(
                        base_url, row, incoming_dir, args.transfer_timeout_seconds,
                        monitor.sample if monitor else None, progress=disposable,
                    )
                )
        if args.observe_seconds > 0:
            deadline = time.monotonic() + args.observe_seconds
            while time.monotonic() < deadline:
                if monitor:
                    report["diagnostics"] = monitor.sample()
                time.sleep(min(5.0, max(0.1, deadline - time.monotonic())))
        if monitor:
            report["diagnostics"] = monitor.sample()
        if args.probe_count:
            report["probes"] = [
                {"hash": row["hash"], "suffix": row["suffix"],
                 **transfer_snapshot(base_url, probe_ids[str(row["hash"])], str(row["hash"]))}
                for row in probe_rows
            ]
        if args.require_completed_type:
            report["completedTypes"] = verify_completed_probe_types(
                report["probes"], probe_rows, incoming_dir, set(args.require_completed_type)
            )
        final_stats = status(base_url)
        final_kad = kad_status(base_url)
        if args.enable_upnp:
            nat = nat_status(base_url)
            report["upnp"] = {
                "requested": True,
                "requestedBackend": args.nat_backend,
                "enabled": bool(nat.get("enabled")),
                "gatewayDiscovered": bool(nat.get("gatewayDiscovered")),
                "mappingCount": len(nat.get("mappings") or []),
                "backend": nat.get("backend"),
                "protocol": nat.get("protocol"),
                "lastError": nat.get("lastError"),
            }
        else:
            nat = nat_status(base_url)
            report["upnp"] = {
                "requested": False,
                "requestedBackend": args.nat_backend,
                "enabled": bool(nat.get("enabled")),
                "gatewayDiscovered": bool(nat.get("gatewayDiscovered")),
                "mappingCount": len(nat.get("mappings") or []),
                "backend": nat.get("backend"),
                "protocol": nat.get("protocol"),
                "lastError": nat.get("lastError"),
            }
        report["ed2k"] = {
            "connected": bool(final_stats.get("ed2kConnected")),
            "highId": bool(final_stats.get("ed2kHighId")),
        }
        report["kad"] = {
            "running": bool(final_kad.get("running")),
            "connected": bool(final_kad.get("connected")),
            "contactCount": int(final_kad.get("contactCount") or 0),
            "firewallState": final_kad.get("firewallState"),
        }
        if disposable:
            network = final_kad["network"]
            if network["vpnGuard"]["mode"] != "off":
                raise RuntimeError("unexpected guard mode for selected direct route")
            backends = (nat_live_matrix.PCP_BACKEND, nat_live_matrix.UPNP_BACKEND) if args.enable_upnp else ()
            report["sharedPort"] = nat_live_matrix.shared_listener_evidence(
                network, direct_bind_ip, ED2K_PORT, backends=backends,
            )
        if args.native_windows:
            before_disconnect = server_list(base_url)
            report["intentionalDisconnectServer"] = (
                server_failure_accounting.connected_server_snapshot(before_disconnect)
            )
            request_server_disconnect(base_url)
            wait_until(
                "ED2K intentional disconnect",
                30.0,
                lambda: not bool(status(base_url).get("ed2kConnected")),
            )
            report["intentionalDisconnectAccounting"] = (
                server_failure_accounting.compare_after_local_failure(
                    before_disconnect,
                    server_list(base_url),
                )
            )
            if not report["intentionalDisconnectAccounting"]["passed"]:
                raise RuntimeError("intentional disconnect changed ED2K server health")
        connectivity_passed = (
            report["webuiReady"]
            and report["ed2k"]["connected"]
            and (
                args.enable_upnp
                or (
                    not report["upnp"]["enabled"]
                    and not report["upnp"]["gatewayDiscovered"]
                    and report["upnp"]["mappingCount"] == 0
                    and report["upnp"]["backend"] is None
                )
            )
            and (
                not args.enable_upnp
                or args.nat_matrix
                or (
                    report["ed2k"]["highId"]
                    and report["upnp"]["gatewayDiscovered"]
                    and report["upnp"]["mappingCount"] >= 2
                    and (
                        args.nat_backend != nat_live_matrix.UPNP_BACKEND
                        or (
                            report["upnp"]["backend"] == nat_live_matrix.UPNP_BACKEND
                            and report["upnp"]["protocol"] == "upnp_igd"
                        )
                    )
                )
            )
            and report["kad"]["running"]
            and report["kad"]["connected"]
            and report["kad"]["contactCount"] > 0
            and (not monitor or monitor.has_required_evidence())
        )
        transfer_results = report.get("transfers", [])
        if not connectivity_passed:
            report["status"] = "failed"
        elif any(row.get("status") == "inconclusive" for row in transfer_results):
            report["status"] = "inconclusive"
        elif args.probe_count and not (
            any(int(row.get("presentBytes") or 0) > 0 or row.get("payloadVerified") is True for row in report["probes"])
            or int(report.get("diagnostics", {}).get("acceptedPayloadBytes") or 0) > 0
        ):
            report["status"] = "inconclusive"
        elif args.require_completed_type and not all(report["completedTypes"].values()):
            report["status"] = "inconclusive"
        elif args.require_stock_bytes and int(report.get("diagnostics", {}).get("stockIdentifiedAcceptedBytes") or 0) <= 0:
            report["status"] = "inconclusive"
        else:
            report["status"] = "passed"
    except Exception as exc:  # noqa: BLE001 - evidence must survive a live failure
        report["status"] = "failed"
        report["error"] = f"{type(exc).__name__}: {exc}"
        if args.enable_upnp and process.poll() is None:
            try:
                nat = nat_status(base_url)
                report["upnp"] = {
                    "requested": True,
                    "requestedBackend": args.nat_backend,
                    "enabled": bool(nat.get("enabled")),
                    "gatewayDiscovered": bool(nat.get("gatewayDiscovered")),
                    "mappingCount": len(nat.get("mappings") or []),
                    "backend": nat.get("backend"),
                    "lastError": nat.get("lastError"),
                }
            except Exception:  # noqa: BLE001 - preserve primary error
                pass
        if monitor and process.poll() is None:
            try:
                report["diagnostics"] = monitor.sample()
            except Exception as dump_error:  # noqa: BLE001 - preserve primary error
                report["diagnosticsError"] = f"{type(dump_error).__name__}: {dump_error}"
    finally:
        # WHY: force-killing the daemon skips NAT shutdown and can leave the
        # router's test port mappings behind. Ask Rust to exit cleanly first.
        if process.poll() is None:
            try:
                post_json(base_url, "/api/v1/app/shutdown", {"confirmShutdown": True})
                process.wait(timeout=20.0)
                report["teardown"] = "graceful"
            except Exception as exc:  # noqa: BLE001 - retain failure evidence
                try:
                    process.wait(timeout=2.0)
                    report["teardown"] = "graceful-after-response-error"
                except subprocess.TimeoutExpired:
                    report["teardown"] = f"forced: {type(exc).__name__}: {exc}"
                    stop_process_tree(process)
        else:
            report["teardown"] = f"already-exited: {process.returncode}"
        handle.close()
        if disposable:
            if process.poll() is None:
                raise RuntimeError("cannot remove an active transfer")
            remove_test_payload(output_root, run_id, payload)
            report["testPayloadRemoved"] = not payload.exists()
            if not report["testPayloadRemoved"] or not report["teardown"].startswith("graceful"):
                report["status"] = "failed"

    report_path = run_root / "report.json"
    report_path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    if disposable:
        print(json.dumps({
            "runId": run_id, "status": report["status"],
            "testPayloadRemoved": report["testPayloadRemoved"], "teardown": report["teardown"],
        }))
        return {"passed": 0, "failed": 1, "inconclusive": 2}[report["status"]]
    print(json.dumps({
        "report": str(report_path), "status": report.get("status"),
        "error": report.get("error"), "bootstrap": report.get("bootstrap"),
        "ed2k": report.get("ed2k"), "kad": report.get("kad"),
        "upnp": report.get("upnp"), "diagnostics": report.get("diagnostics"),
        "probeCount": len(report.get("probes", [])), "teardown": report.get("teardown"),
    }, sort_keys=True))
    return {"passed": 0, "failed": 1, "inconclusive": 2}.get(str(report.get("status")), 1)


if __name__ == "__main__":
    raise SystemExit(main())
