"""Bidirectional cross-client eD2K transfer between eMuleBB Rust and eMuleBB via REST."""

from __future__ import annotations

import argparse
import json
import shutil
import socket
import subprocess
import sys
import time
from contextlib import ExitStack
from pathlib import Path
from urllib.parse import unquote

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from emule_test_harness.ed2k_file_observer import Ed2kFileObserver  # noqa: E402
from emule_test_harness import ed2k_server as ed2k_harness  # noqa: E402
from emule_test_harness import client_udp_diagnostic_evidence as client_udp  # noqa: E402
from emule_test_harness import converged_live_wire  # noqa: E402
from emule_test_harness import diag_event_diff  # noqa: E402
from emule_test_harness import diag_event_runs  # noqa: E402
from emule_test_harness import mfc_profile_import  # noqa: E402
from emule_test_harness import packet_trace_diff  # noqa: E402
from emule_test_harness import rust_client  # noqa: E402
from emule_test_harness import rust_local_ed2k  # noqa: E402
from emule_test_harness import rust_metadata  # noqa: E402
from emule_test_harness.rust_rest_contract import iter_library_files  # noqa: E402
from emule_test_harness import kad_nodes  # noqa: E402
from emule_test_harness import native_kad_network  # noqa: E402
from emule_test_harness.local_kad_peer import LocalKadPeer  # noqa: E402
from emule_test_harness import rust_upload_soak  # noqa: E402
from emule_test_harness.paths import get_workspace_output_root  # noqa: E402
from emule_test_harness.script_modules import load_script_module  # noqa: E402
from emule_test_harness.multi_client import CLIENT_IDENTITIES  # noqa: E402
from emule_test_harness.workspace_layout import resolve_selected_workspace_repo  # noqa: E402


harness_cli_common = load_script_module("harness_cli_common", "harness-cli-common.py")
live_common = load_script_module("emule_live_profile_common", "emule-live-profile-common.py")
dtt = load_script_module("deterministic_two_client_transfer", "deterministic-two-client-transfer.py")
local_kad = load_script_module("local_kad_swarm_for_rust_mfc", "local-kad-swarm.py")

SUITE_NAME = "emulebb-rust-emulebb-cross-client"
API_KEY = "emulebb-rust-emulebb-cross-client-key"
CLIENT_EMULEBB = CLIENT_IDENTITIES["emulebb"]
CLIENT_RUST = CLIENT_IDENTITIES["emulebb_rust"]
ED2K_PART_SIZE_BYTES = 9_728_000
UNICODE_FIXTURE_SUFFIX = "Unicode-\u00e9-\u6f22"
MFC_PROFILE_SEED_FILES = ("preferences.ini", "preferences.dat", "nodes.dat")


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    """Parses the Rust/eMuleBB cross-client suite arguments."""

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--app-root")
    parser.add_argument("--app-exe")
    parser.add_argument("--profile-seed-dir")
    parser.add_argument("--artifacts-dir")
    parser.add_argument("--keep-artifacts", action="store_true")
    parser.add_argument(
        "--diagnostics", action="store_true",
        help="Capture required current-run source identity and converged packet evidence: run the staged Rust "
        "diagnostics exe with EMULEBB_RUST_LOG_DIR, and use the MFC diagnostics exe "
        "(pass --app-exe pointing at emulebb-diagnostics.exe).",
    )
    parser.add_argument("--configuration", choices=["Debug", "Release"], default="Release")
    parser.add_argument("--api-key", default=API_KEY)
    parser.add_argument("--lan-bind-addr", required=True)
    parser.add_argument("--p2p-bind-interface-name", default="")
    parser.add_argument("--p2p-bind-interface-address")
    parser.add_argument("--rest-ready-timeout-seconds", type=float, default=60.0)
    parser.add_argument("--server-connect-timeout-seconds", type=float, default=120.0)
    parser.add_argument("--link-export-timeout-seconds", type=float, default=180.0)
    parser.add_argument("--server-publish-timeout-seconds", type=float, default=180.0)
    parser.add_argument("--source-withdraw-timeout-seconds", type=float, default=30.0)
    parser.add_argument("--kad-connect-timeout-seconds", type=float, default=120.0)
    parser.add_argument("--transfer-completion-timeout-seconds", type=float, default=900.0)
    parser.add_argument("--fixture-size-bytes", type=int, default=4 * 1024 * 1024)
    parser.add_argument("--verify-source-lifecycle", action="store_true")
    parser.add_argument("--verify-same-session-republish", action="store_true")
    parser.add_argument("--verify-reflected-self-source", action="store_true")
    parser.add_argument("--verify-completed-download-release", action="store_true")
    parser.add_argument("--rust-upload-limit-kibps", type=int)
    parser.add_argument("--emulebb-upload-limit-kibps", type=int)
    parser.add_argument(
        "--rust-kad-enabled",
        action="store_true",
        help="Prove local Rust/MFC Kad bootstrap and contacts alongside the ED2K transfer; default is ED2K-only.",
    )
    parser.add_argument("--ed2k-server-repo")
    parser.add_argument("--ed2k-server-exe")
    return parser.parse_args(argv)


def validate_optional_soak_args(args: argparse.Namespace) -> None:
    """Rejects invalid optional cross-client soak arguments."""

    if getattr(args, "rust_kad_enabled", False) and not getattr(args, "diagnostics", False):
        raise ValueError("Local Kad proof requires --diagnostics for decoded exchange evidence.")
    if getattr(args, "verify_reflected_self_source", False) and not getattr(args, "diagnostics", False):
        raise ValueError("Reflected-self source proof requires --diagnostics for MFC packet evidence.")
    if getattr(args, "verify_completed_download_release", False) and not getattr(args, "diagnostics", False):
        raise ValueError("Completed-download release proof requires --diagnostics for Rust lifecycle evidence.")
    if getattr(args, "verify_reflected_self_source", False):
        if args.fixture_size_bytes <= ED2K_PART_SIZE_BYTES:
            raise ValueError(
                "Reflected-self source proof requires --fixture-size-bytes above one ED2K part."
            )
        if args.rust_upload_limit_kibps is None:
            raise ValueError(
                "Reflected-self source proof requires --rust-upload-limit-kibps to preserve a partial window."
            )

    for name in ("rust_upload_limit_kibps", "emulebb_upload_limit_kibps"):
        value = getattr(args, name)
        if value is not None and value <= 0:
            raise ValueError(f"--{name.replace('_', '-')} must be greater than zero.")
    if not getattr(args, "diagnostics", False):
        raise ValueError("Cross-client source identity proof requires --diagnostics before launch.")


def choose_extra_port(lan_bind_addr: str, used_ports: set[int], *, udp: bool = False) -> int:
    candidate = dtt.choose_available_local_port(lan_bind_addr, used_ports, udp=udp)
    used_ports.add(candidate)
    return candidate


def request_json(base_url: str, method: str, path: str, api_key: str, body: dict[str, object] | None = None,
                 *, expected_status: int = 200, include_meta: bool = False) -> dict[str, object]:
    result = dtt.retry_rest_request(
        base_url,
        path,
        method=method,
        api_key=api_key,
        json_body=body,
        timeout_seconds=30.0,
    )
    if int(result.get("status", 0)) != expected_status:
        raise RuntimeError(f"REST request failed: {method} {path} {dtt.rest_smoke.compact_http_result(result)!r}")
    if include_meta or expected_status == 207:
        dtt.rest_smoke.require_success_envelope(result)
        envelope = result.get("raw_json")
        if not isinstance(envelope, dict):
            raise RuntimeError(f"REST request lost its envelope: {method} {path}")
        return envelope
    return dtt.rest_smoke.require_json_object(result, expected_status)


def kad_request(base_url: str, method: str, path: str, api_key: str,
                body: dict[str, object] | None = None) -> dict[str, object]:
    """Read a Kad operation's data envelope despite route-specific header drift."""

    result = dtt.rest_smoke.http_request(
        base_url, path, method=method, api_key=api_key, json_body=body, request_timeout_seconds=30.0,
    )
    raw = result.get("raw_json")
    if int(result.get("status", 0)) != 200 or not isinstance(raw, dict):
        raise RuntimeError(f"Kad REST request failed: {method} {path}")
    data = raw.get("data")
    meta = raw.get("meta")
    if not isinstance(data, dict) or not isinstance(meta, dict) or meta.get("apiVersion") != "v1":
        raise RuntimeError(f"Kad REST response lost its data envelope: {method} {path}")
    return data


def disconnect_mfc_servers(
    base_url: str,
    api_key: str,
) -> dict[str, object]:
    """Disconnects MFC from ED2K servers through the canonical REST operation."""

    result = dtt.rest_smoke.http_request(
        base_url,
        "/api/v1/servers/operations/disconnect",
        method="POST",
        api_key=api_key,
        json_body={},
        request_timeout_seconds=30.0,
    )
    summary = dtt.rest_smoke.compact_http_result(result)
    if int(result.get("status") or 0) != 200:
        raise AssertionError(summary)
    return summary


def exercise_local_missing_file(address: str, port: int) -> dict[str, object]:
    """Exercise the shared UDP listener even if a short transfer needs no queue reask."""
    # Use the clear v1 request from the stock corpus. This separate negative
    # control does not claim either client queued for the other client's file.
    request = bytes((client_udp.OP_EMULEPROT, client_udp.OP_REASKFILEPING)) + bytes(range(16))
    expected = bytes((client_udp.OP_EMULEPROT, client_udp.OP_FILENOTFOUND))
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as peer:
        # Bind locally before sending and accept a reply only from that listener.
        peer.bind((address, 0))
        peer.connect((address, port))
        peer.settimeout(10.0)
        peer.send(request)
        reply = peer.recv(64)
    if reply != expected:
        raise RuntimeError("Local eD2K UDP missing-file request did not return OP_FILENOTFOUND")
    return {"request": "OP_REASKFILEPING", "reply": "OP_FILENOTFOUND", "version": 1}


def require_diagnostics(
    rust_dir: Path, mfc_dir: Path, *, kad_required: bool, rust_process_id: int, mfc_process_id: int,
) -> dict[str, object]:
    """Reject silent/incomplete diagnostics builds and return compact capture counts."""

    counts: dict[str, object] = {}
    diag_records: dict[str, list[dict[str, object]]] = {}
    for side, directory, process_id in (
        ("rust", rust_dir, rust_process_id), ("emule", mfc_dir, mfc_process_id),
    ):
        records = converged_live_wire.load_current_diag_records(directory, side=side, process_id=process_id)
        diag_records[side] = records
        packet_count = len(diag_event_diff.ed2k_tcp_packet_views(records))
        diag_count = len(records)
        if packet_count == 0 or diag_count == 0:
            raise RuntimeError(
                f"{side} unified diagnostics contain no valid peer packet/event records"
            )
        lifecycle = diag_event_diff.audit_client_udp_lifecycle(records)
        server_lifecycle = diag_event_diff.audit_server_connection_lifecycle(records)
        client_udp_records = [
            record for record in records if record.get("family") == "ed2k_client_udp"
        ]
        counts[side] = {
            "packetRecords": packet_count,
            "eventRecords": diag_count,
            "clientUdp": {
                "records": len(client_udp_records),
                "packets": sum(
                    record.get("event") == "packet" for record in client_udp_records
                ),
                "sendAttempts": lifecycle["attemptCount"],
                "sendTerminals": lifecycle["terminalCount"],
                "outcomes": lifecycle["outcomes"],
            },
            "serverConnection": {
                "attempts": server_lifecycle["attemptCount"],
                "events": server_lifecycle["eventCount"],
                "outcomes": server_lifecycle["outcomes"],
            },
        }
    full_gate = diag_event_diff.full_run_conformance(
        diag_records["rust"],
        diag_records["emule"],
    )
    if not full_gate["ok"]:
        compact_failure = {
            "requiredFamilies": full_gate["familyConformance"]["requiredFamilies"],
            "rustLifecycleViolations": full_gate["clientUdpLifecycle"]["rust"]["violations"],
            "mfcLifecycleViolations": full_gate["clientUdpLifecycle"]["mfc"]["violations"],
            "rustServerLifecycleViolations": full_gate["serverConnectionLifecycle"]["rust"][
                "violations"
            ],
            "mfcServerLifecycleViolations": full_gate["serverConnectionLifecycle"]["mfc"][
                "violations"
            ],
        }
        raise RuntimeError(
            "complete diagnostics capture failed required-family/lifecycle validation: "
            + json.dumps(compact_failure, sort_keys=True)
        )
    counts["mfcSecureIdent"] = require_mfc_secure_ident_clean(mfc_dir / "emulebb-verbose.log")
    if kad_required:
        kad_count = sum(
            record.get("family") == "kad_udp" and record.get("event") == "packet"
            for record in diag_records["rust"]
        )
        if kad_count == 0:
            raise RuntimeError("Rust unified diagnostics did not capture Kad UDP packets")
        counts["rustKadUdpPackets"] = kad_count
    return counts


def load_rust_diag_records(log_dir: Path) -> list[dict[str, object]]:
    """Loads valid Rust diagnostic events in process sequence order."""

    return converged_live_wire.load_current_diag_records(log_dir, side="rust")


def _compact_diag_event(record: dict[str, object]) -> dict[str, object]:
    """Returns report-safe lifecycle evidence from one diagnostic event."""

    return {
        "seq": record.get("seq"),
        "event": record.get("event"),
        "keys": dict(record.get("keys") or {}),
        "body": dict(record.get("body") or {}),
    }


def _completed_download_lifecycle(
    records: list[dict[str, object]],
    transfer_hash: str,
    *,
    admit_after_seq: int = -1,
) -> dict[str, object] | None:
    """Finds one completed, cap-one source lifecycle after an optional fence."""

    normalized_hash = transfer_hash.casefold()
    related = [
        record
        for record in records
        if record.get("family") == "sched"
        and str((record.get("keys") or {}).get("fileHash") or "").casefold() == normalized_hash
    ]
    for admit_index, admit in enumerate(related):
        admit_body = admit.get("body") or {}
        if (
            admit.get("event") != "source_conn_budget"
            or int(admit["seq"]) <= admit_after_seq
            or admit_body.get("outcome") != "admit"
            or admit_body.get("activeConnections") != 1
            or admit_body.get("connectionCap") != 1
        ):
            continue
        peer = str((admit.get("keys") or {}).get("peer") or "")
        engaged = next(
            (
                record
                for record in reversed(related[:admit_index])
                if record.get("event") == "source_engaged"
                and str((record.get("keys") or {}).get("peer") or "") == peer
            ),
            None,
        )
        dropped = next(
            (
                record
                for record in related[admit_index + 1 :]
                if record.get("event") == "source_dropped"
                and str((record.get("keys") or {}).get("peer") or "") == peer
            ),
            None,
        )
        if engaged is None or dropped is None:
            continue
        settled = next(
            (
                record
                for record in related
                if int(record["seq"]) > int(dropped["seq"])
                and record.get("event") == "download_task_settled"
                and (record.get("body") or {}).get("state") == "completed"
                and (record.get("body") or {}).get("willReask") is False
            ),
            None,
        )
        if settled is not None:
            return {
                "transferHash": normalized_hash,
                "peer": peer,
                "sourceEngaged": _compact_diag_event(engaged),
                "connectionAdmitted": _compact_diag_event(admit),
                "sourceDropped": _compact_diag_event(dropped),
                "taskSettled": _compact_diag_event(settled),
            }
    return None


def download_connection_reuse_evidence(
    records: list[dict[str, object]],
    first_transfer_hash: str,
    second_transfer_hash: str,
) -> dict[str, object] | None:
    """Proves a cap-one connection slot is reused after completion."""

    if first_transfer_hash.casefold() == second_transfer_hash.casefold():
        raise ValueError("Connection reuse proof requires two distinct transfer hashes.")
    first = _completed_download_lifecycle(records, first_transfer_hash)
    if first is None:
        return None
    first_settled_seq = int(first["taskSettled"]["seq"])
    second = _completed_download_lifecycle(
        records,
        second_transfer_hash,
        admit_after_seq=first_settled_seq,
    )
    if second is None or second["peer"] != first["peer"]:
        return None
    return {
        "connectionCap": 1,
        "samePeer": True,
        "peer": first["peer"],
        "first": first,
        "second": second,
        "secondAdmissionAfterFirstSettlement": True,
    }


def wait_for_rust_download_connection_reuse(
    log_dir: Path,
    *,
    first_transfer_hash: str,
    second_transfer_hash: str,
    timeout_seconds: float,
) -> dict[str, object]:
    """Waits for ordered cap-one connection reuse evidence in Rust diagnostics."""

    return live_common.wait_for(
        lambda: download_connection_reuse_evidence(
            load_rust_diag_records(log_dir),
            first_transfer_hash,
            second_transfer_hash,
        ),
        timeout_seconds,
        0.25,
        "Rust completed-download connection reuse diagnostics",
    )


PacketTraceCursor = tuple[str, int, int]


def current_mfc_peer_packets(
    log_dir: Path,
    *,
    process_id: int,
) -> tuple[str, list[dict[str, object]]]:
    """Returns one current MFC run id and its normalized peer packets."""

    if not converged_live_wire.find_diag_traces(
        log_dir,
        side="emule",
        process_id=process_id,
    ):
        return "", []
    capture = converged_live_wire.load_current_diag_capture(
        log_dir,
        side="emule",
        process_id=process_id,
        allow_incomplete_active_tail=True,
    )
    records = list(capture.records)
    run_id = str(records[0].get("runId") or "") if records else ""
    return run_id, diag_event_diff.ed2k_tcp_packet_views(records)


def capture_mfc_packet_cursor(
    log_dir: Path,
    *,
    process_id: int,
    timeout_seconds: float,
) -> PacketTraceCursor:
    """Captures the current MFC unified packet position after self-publication."""

    def resolve() -> PacketTraceCursor | None:
        run_id, records = current_mfc_peer_packets(
            log_dir,
            process_id=process_id,
        )
        if not run_id:
            return None
        max_event_seq = max(
            (
                int(record["event_seq"])
                for record in records
                if isinstance(record.get("event_seq"), int)
            ),
            default=-1,
        )
        return run_id, len(records), max_event_seq

    return live_common.wait_for(
        resolve,
        timeout_seconds,
        0.25,
        "MFC packet diagnostics cursor",
    )


def packet_records_after_cursor(
    log_dir: Path,
    cursor: PacketTraceCursor,
    *,
    process_id: int,
) -> list[dict[str, object]]:
    """Reads current-run MFC peer packets written after one captured cursor."""

    cursor_run_id, cursor_count, cursor_event_seq = cursor
    run_id, records = current_mfc_peer_packets(log_dir, process_id=process_id)
    if run_id == cursor_run_id:
        return records[cursor_count:]
    if cursor_event_seq >= 0:
        return [
            record
            for record in records
            if isinstance(record.get("event_seq"), int) and int(record["event_seq"]) > cursor_event_seq
        ]
    return records


def wait_for_reflected_self_source_evidence(
    log_dir: Path,
    cursor: PacketTraceCursor,
    *,
    process_id: int,
    transfer_hash: str,
    requester_port: int,
    expected_publisher_port: int,
    timeout_seconds: float,
) -> dict[str, object]:
    """Waits for a real MFC source request and a reply that excludes MFC itself."""

    return live_common.wait_for(
        lambda: packet_trace_diff.reflected_self_source_evidence(
            packet_records_after_cursor(
                log_dir,
                cursor,
                process_id=process_id,
            ),
            file_hash=transfer_hash,
            requester_port=requester_port,
            expected_publisher_port=expected_publisher_port,
        ),
        timeout_seconds,
        0.25,
        "post-publication MFC source reply excluding its own endpoint",
    )


def require_mfc_secure_ident_clean(log_path: Path) -> dict[str, int]:
    """Reject MFC-side RSA decoder or signature failures seen in the peer run."""
    if not log_path.is_file():
        raise RuntimeError("MFC secure-ident verbose log is missing")
    content = log_path.read_text(encoding="utf-8", errors="replace")
    failures = content.count("Unknown exception in CClientCreditsList::VerifyIdent") + content.count(
        "failed the secure identification"
    )
    if failures:
        raise RuntimeError(f"MFC rejected Rust secure identification {failures} time(s)")
    return {"failureLines": 0}


def current_kad_packet_records(
    diagnostics_dir: Path,
    *,
    side: str,
    process_id: int,
) -> list[dict[str, object]]:
    """Returns current-process unified Kad packet events for one client."""

    if not converged_live_wire.find_diag_traces(
        diagnostics_dir,
        side=side,
        process_id=process_id,
    ):
        return []
    records = converged_live_wire.load_current_diag_records(
        diagnostics_dir,
        side=side,
        process_id=process_id,
        allow_incomplete_active_tail=True,
    )
    return [
        record
        for record in records
        if record.get("family") == "kad_udp" and record.get("event") == "packet"
    ]


RUST_KAD_READY_CONTACTS = 10


def start_local_kad_witnesses(owned: ExitStack, client_addresses: set[str]) -> tuple[str, frozenset[str]]:
    """Supply production bootstrap depth while the two clients own the exchange."""
    peers: list[LocalKadPeer] = []

    def contacts() -> list[kad_nodes.BootstrapContact]:
        return [kad_nodes.BootstrapContact(p.bind_ip, p.udp_port, p.tcp_port) for p in peers]

    for host in native_kad_network.acquire_private_peers(owned, RUST_KAD_READY_CONTACTS):
        peer = LocalKadPeer(host, client_addresses, nodes_contacts=contacts)
        owned.callback(peer.close)
        peers.append(peer)
        peer.start()
    return peers[0].nodes_url, frozenset(f"{p.bind_ip}:{p.udp_port}" for p in peers)


def kad_packet_peer(record: dict[str, object]) -> str:
    keys = record.get("keys")
    return str(keys.get("peer") or "") if isinstance(keys, dict) else ""


def audit_local_kad_diagnostics(
    rust_dir: Path,
    mfc_dir: Path,
    *,
    rust_endpoint: str,
    mfc_endpoint: str,
    rust_process_id: int,
    mfc_process_id: int,
    witness_endpoints: frozenset[str] = frozenset(),
) -> dict[str, int]:
    """Fail a local-only run as soon as either client reaches a nonlocal Kad peer."""

    if witness_endpoints.intersection((rust_endpoint, mfc_endpoint)) or rust_endpoint == mfc_endpoint:
        raise RuntimeError("Local Kad isolation requires distinct client and witness endpoints")

    counts = {"rustPackets": 0, "mfcPackets": 0}
    for side, directory, process_id, count_key, expected_peer in (
        ("rust", rust_dir, rust_process_id, "rustPackets", mfc_endpoint),
        ("emule", mfc_dir, mfc_process_id, "mfcPackets", rust_endpoint),
    ):
        for record in current_kad_packet_records(
            directory,
            side=side,
            process_id=process_id,
        ):
            counts[count_key] += 1
            peer = kad_packet_peer(record)
            if peer != expected_peer and peer not in witness_endpoints:
                raise RuntimeError(
                    f"Local Kad isolation failed: {side} packet reached a nonlocal peer."
                )
    return counts


def local_kad_exchange_evidence(
    rust_dir: Path,
    *,
    process_id: int,
    mfc_endpoint: str,
) -> dict[str, int] | None:
    """Only a direct, decoded Rust/MFC exchange can satisfy the bootstrap proof."""

    required = {
        "send:KADEMLIA2_BOOTSTRAP_REQ",
        "recv:KADEMLIA2_BOOTSTRAP_RES",
        "recv:KADEMLIA2_BOOTSTRAP_REQ",
        "send:KADEMLIA2_BOOTSTRAP_RES",
    }
    counts: dict[str, int] = {}
    for record in current_kad_packet_records(
        rust_dir,
        side="rust",
        process_id=process_id,
    ):
        if kad_packet_peer(record) != mfc_endpoint:
            continue
        body = record.get("body") or {}
        if not isinstance(body, dict):
            continue
        direction = body.get("direction")
        if (direction, body.get("outcome")) not in (("send", "send_succeeded"), ("recv", "accepted")):
            continue
        key = f"{direction}:{body.get('opcodeName')}"
        counts[key] = counts.get(key, 0) + 1
    return {key: counts[key] for key in sorted(required)} if required.issubset(counts) else None


wait_for_rust_rest = rust_local_ed2k.wait_for_rest_ready


def wait_for_rust_ed2k_connected(base_url: str, api_key: str, timeout_seconds: float) -> dict[str, object]:
    def resolve():
        data = request_json(base_url, "GET", "/api/v1/status", api_key)
        stats = data.get("stats") if isinstance(data, dict) else None
        if isinstance(stats, dict) and stats.get("ed2kConnected"):
            return data
        return None

    return live_common.wait_for(resolve, timeout_seconds, 0.5, "emulebb-rust ED2K connected")


def wait_for_rust_download_completed(
    base_url: str,
    api_key: str,
    download_id: str,
    transfer_hash: str,
    *,
    expected_size: int,
    expected_sha256: str,
    timeout_seconds: float,
    snapshot_callback=None,
) -> dict[str, object]:
    """Require one retained job's verified, delivered payload bytes."""

    observations: list[dict[str, object]] = []
    def resolve():
        data = request_json(base_url, "GET", f"/api/v1/downloads/{download_id}", api_key)
        row = dict(data) if isinstance(data, dict) else {"payload": data}
        row["observed_at"] = round(time.time(), 3)
        delivery = data.get("delivery") if isinstance(data, dict) else None
        delivered_path = (Path(delivery["path"]) if isinstance(delivery, dict)
                          and isinstance(delivery.get("path"), str) else None)
        row["delivered_file"] = (dtt.snapshot_file(delivered_path, hash_limit_bytes=expected_size)
                                 if delivered_path is not None else None)
        if snapshot_callback is not None:
            row["snapshot"] = snapshot_callback()
        observations.append(row)
        if (
            isinstance(data, dict)
            and data.get("id") == download_id
            and data.get("hash") == transfer_hash.lower()
            and data.get("state") == "completed"
            and type(data.get("completedAt")) is int
            and data.get("payloadVerified") is True
            and data.get("sizeBytes") == expected_size
            and isinstance(delivery, dict)
            and delivery.get("state") == "delivered"
            and delivery.get("ownership") in ("owned", "unowned")
            and delivered_path is not None and delivered_path.is_absolute()
            and delivered_path.is_file()
            and delivered_path.stat().st_size == expected_size
            and dtt.file_sha256(delivered_path) == expected_sha256
        ):
            result = dict(row)
            result["observations"] = observations[-20:]
            result["deliveryOwnership"] = delivery["ownership"]
            return result
        return None

    return live_common.wait_for(resolve, timeout_seconds, 1.0, f"emulebb-rust download {download_id} completion")


def download_emulebb_fixture_to_rust(
    *,
    emulebb_base_url: str,
    rust_base_url: str,
    file_observer: Ed2kFileObserver,
    api_key: str,
    fixture_path: Path,
    fixture_sha256: str,
    rust_profile: Path,
    rust_diagnostics_dir: Path,
    rust_process_id: int,
    expected_source_endpoint: str,
    expected_source_user_hash: str,
    link_export_timeout_seconds: float,
    server_publish_timeout_seconds: float,
    transfer_completion_timeout_seconds: float,
) -> dict[str, object]:
    """Publishes one MFC fixture and completes its Rust download."""

    shared_file_add = dtt.add_emule_shared_file(emulebb_base_url, api_key, fixture_path)
    shared_file_reload = dtt.reload_emule_shared_files(emulebb_base_url, api_key)
    shared_file_link = dtt.wait_for_emule_shared_file_link(
        emulebb_base_url,
        api_key,
        file_name=fixture_path.name,
        timeout_seconds=link_export_timeout_seconds,
    )
    link = str(shared_file_link["link"])
    link_info = dtt.parse_ed2k_file_link(link)
    transfer_hash = str(link_info["hash"])
    server_file = file_observer.wait_for_file(
        transfer_hash, int(link_info["size"]), server_publish_timeout_seconds,
    )
    search = rust_local_ed2k.wait_for_server_search_result(
        rust_base_url,
        api_key,
        query="emulebb-to-emulebb-rust",
        transfer_hash=transfer_hash,
        timeout_seconds=server_publish_timeout_seconds,
    )
    search_payload = search["search"]
    result = next(row for row in search_payload["items"] if row["hash"] == transfer_hash.lower())
    download = request_json(
        rust_base_url,
        "POST",
        f"/api/v1/searches/{search_payload['id']}/results/{result['id']}/download",
        api_key,
        {"intent": "started"},
        expected_status=201,
    )
    download_id = download.get("id")
    if (not isinstance(download_id, str) or not download_id.isascii()
            or not download_id.isdecimal() or len(download_id) > 19
            or str(int(download_id)) != download_id
            or not 0 < int(download_id) <= 9223372036854775807
            or download.get("hash") != transfer_hash.lower()
            or download.get("sizeBytes") != int(link_info["size"])):
        raise RuntimeError("Rust search download did not return the created job identity.")
    start = None
    if download.get("intent") == "stopped":
        start = request_json(
            rust_base_url, "POST", "/api/v1/downloads/start", api_key,
            {"ids": [download_id]}, expected_status=207,
        )
        items = start.get("data") if isinstance(start, dict) else None
        if (not isinstance(items, list) or len(items) != 1 or not isinstance(items[0], dict)
                or items[0].get("id") != download_id or "error" in items[0]
                or not ((items[0].get("status") == "accepted"
                         and type(items[0].get("httpStatus")) is int
                         and items[0]["httpStatus"] in (200, 202))
                        or (items[0].get("status") == "unchanged"
                            and type(items[0].get("httpStatus")) is int
                            and items[0]["httpStatus"] == 200))):
            raise RuntimeError("Rust download start did not accept the captured job.")
    elif download.get("intent") != "started":
        raise RuntimeError("Rust search download returned an unknown intent.")
    completed_file = wait_for_rust_download_completed(
        rust_base_url,
        api_key,
        download_id,
        transfer_hash,
        expected_size=int(link_info["size"]),
        expected_sha256=fixture_sha256,
        timeout_seconds=transfer_completion_timeout_seconds,
    )
    manifest_metadata = require_rust_download_manifest_metadata(
        rust_profile,
        download_id=download_id,
        transfer_hash=transfer_hash,
        expected_name=decoded_ed2k_link_name(link_info),
        expected_size=int(link_info["size"]),
        require_aich_hashset=True,
        expected_source_endpoint=expected_source_endpoint,
        expected_source_user_hash=expected_source_user_hash,
        rust_diagnostics_dir=rust_diagnostics_dir,
        rust_process_id=rust_process_id,
    )
    return {
        "transferHash": transfer_hash,
        "linkInfo": link_info,
        "sharedFileAdd": shared_file_add,
        "sharedFileReload": shared_file_reload,
        "sharedFileLink": shared_file_link,
        "serverFile": server_file,
        "search": search,
        "download": download,
        "downloadId": download_id,
        "start": start,
        "completedFile": completed_file,
        "manifestMetadata": manifest_metadata,
    }


def require_rust_observed_source_identity(
    diagnostics_dir: Path,
    *,
    process_id: int,
    download_id: str,
    transfer_hash: str,
    source_endpoint: str,
    source_user_hash: str,
) -> dict[str, object]:
    """Require a current-run, job-bound peer identity after source retirement."""

    if type(process_id) is not int or process_id <= 0:
        raise RuntimeError("Rust source identity diagnostics require a positive process ID.")
    try:
        capture = converged_live_wire.load_current_diag_capture(
            diagnostics_dir, side="rust", process_id=process_id,
        )
    except diag_event_runs.DiagnosticTraceError as exc:
        raise RuntimeError(f"Rust source identity diagnostics are incomplete: {exc}") from exc
    if not capture.selected_segments:
        raise RuntimeError("Rust source identity diagnostics have no selected current run.")
    identity = diag_event_runs.diag_segment_identity(capture.selected_segments[0], client="rust")
    if (identity is None or identity[0] != process_id
            or not isinstance(identity[1], str) or not identity[1].strip()):
        raise RuntimeError("Rust source identity diagnostics selected the wrong process run.")
    run_id = identity[1]
    for record in capture.records:
        if record.get("processId") != process_id or record.get("runId") != run_id:
            raise RuntimeError("Rust source identity diagnostics contain a different process run.")
        if record.get("family") != "sched" or record.get("event") != "source_identity":
            continue
        keys = record.get("keys")
        if (isinstance(keys, dict) and keys.get("downloadId") == download_id
                and keys.get("fileHash") == transfer_hash.lower()
                and keys.get("peer") == source_endpoint
                and keys.get("peerHash") == source_user_hash.lower()
                and type(record.get("seq")) is int and record["seq"] >= 0):
            return {
                "provenance": "current_run_source_identity",
                "processId": process_id, "runId": run_id,
                "selectedSegments": [str(path) for path in capture.selected_segments],
                "event": _compact_diag_event(record),
            }
    raise RuntimeError(
        "Rust source identity diagnostics lack the captured job, file, endpoint, and peer hash."
    )


def require_rust_download_manifest_metadata(
    profile_dir: Path,
    *,
    download_id: str,
    transfer_hash: str,
    expected_name: str,
    expected_size: int,
    require_aich_hashset: bool,
    expected_source_endpoint: str,
    expected_source_user_hash: str,
    rust_diagnostics_dir: Path,
    rust_process_id: int,
) -> dict[str, object]:
    """Requires Rust to persist stock metadata learned from a cross-client source."""

    metadata_path = profile_dir / rust_client.RUST_PROFILE_METADATA_FILE
    manifest = rust_metadata.read_download_job_manifest(metadata_path, download_id)
    if manifest is None:
        raise RuntimeError(f"Rust cross-client manifest is missing for job {download_id}.")
    if manifest.get("job_id") != download_id or manifest.get("completed") is not True:
        raise RuntimeError("Rust cross-client metadata lost the captured completed job.")
    expected_part_count = max(1, (expected_size + ED2K_PART_SIZE_BYTES - 1) // ED2K_PART_SIZE_BYTES)
    expected_hashset_count = expected_part_count if expected_part_count > 1 else 0
    md4_hashset = manifest.get("md4_hashset")
    aich_hashset = manifest.get("aich_hashset")
    hashset_evidence = "job_manifest"
    if manifest.get("internal_storage_retired"):
        verified = manifest.get("verified_local_content")
        history = manifest.get("completion_history")
        if (not isinstance(verified, dict) or not isinstance(history, dict)
                or type(manifest.get("terminal_completed_at_s")) is not int
                or manifest["terminal_completed_at_s"] < 0
                or type(manifest.get("known_file_id")) is not int
                or verified.get("known_file_id") != manifest["known_file_id"]
                or verified.get("part_size_bytes") != ED2K_PART_SIZE_BYTES
                or verified.get("part_count") != expected_part_count
                or history.get("size_bytes") != expected_size
                or verified.get("aich_root") != manifest.get("aich_root")
                or history.get("aich_root") != manifest.get("aich_root")):
            raise RuntimeError("Rust retired job lacks coherent verified content and completion history.")
        md4_hashset = verified.get("md4_hashset")
        aich_hashset = verified.get("aich_hashset")
        hashset_evidence = "verified_local_content"
    sources = manifest.get("sources")
    if str(manifest.get("file_hash") or "").lower() != transfer_hash.lower():
        raise RuntimeError("Rust cross-client manifest has the wrong file hash.")
    if manifest.get("canonical_name") != expected_name:
        raise RuntimeError("Rust cross-client manifest did not preserve the canonical file name.")
    if int(manifest.get("file_size") or 0) != expected_size:
        raise RuntimeError("Rust cross-client manifest did not preserve the file size.")
    if manifest.get("md4_hashset_acquired") is not True or not isinstance(md4_hashset, list):
        raise RuntimeError("Rust did not acquire the MD4 hashset from the cross-client source.")
    # WHY: an eD2K single-part file carries an optional MD4 part-hash list. Some clients
    # omit it (the file hash IS that single part hash) while others surface the one part
    # hash. Accept 0 or 1 for a single-part file; require the exact
    # part count for multi-part files. expectedHashsetCount stays 0 for single-part (part
    # hashes beyond the file hash), which the REST manifest contract asserts.
    if expected_part_count > 1:
        if len(md4_hashset) != expected_part_count:
            raise RuntimeError(
                f"Rust acquired {len(md4_hashset)} MD4 parts from the cross-client source, expected {expected_part_count}."
            )
    elif len(md4_hashset) > 1:
        raise RuntimeError(
            f"Rust acquired {len(md4_hashset)} MD4 parts for a single-part file, expected 0 or 1."
        )
    if require_aich_hashset:
        if manifest.get("aich_hashset_acquired") is not True or not isinstance(aich_hashset, list):
            raise RuntimeError("Rust did not acquire the AICH hashset from the cross-client source.")
        if expected_part_count > 1:
            if len(aich_hashset) != expected_part_count:
                raise RuntimeError(
                    f"Rust acquired {len(aich_hashset)} AICH parts from the cross-client source, expected {expected_part_count}."
                )
        elif len(aich_hashset) > 1:
            raise RuntimeError(
                f"Rust acquired {len(aich_hashset)} AICH parts for a single-part file, expected 0 or 1."
            )
    if not is_lower_hex_32(expected_source_user_hash.lower()):
        raise ValueError("Expected MFC source user hash must contain 16 bytes.")
    if manifest.get("internal_storage_retired"):
        source_evidence = require_rust_observed_source_identity(
            rust_diagnostics_dir, process_id=rust_process_id,
            download_id=download_id, transfer_hash=transfer_hash,
            source_endpoint=expected_source_endpoint,
            source_user_hash=expected_source_user_hash,
        )
        source_count = 1
        source_hash_count = 1
    else:
        if not isinstance(sources, list):
            raise RuntimeError("Rust cross-client job sources are missing.")
        matching = [
            source for source in sources
            if isinstance(source, dict)
            and f"{source.get('ip')}:{source.get('tcp_port')}" == expected_source_endpoint
            and source.get("user_hash") == expected_source_user_hash.lower()
        ]
        if not matching:
            raise RuntimeError("Rust cross-client job did not persist the expected source identity.")
        source_evidence = {
            "provenance": "job_source_rows", "downloadId": download_id,
            "fileHash": transfer_hash.lower(), "peer": expected_source_endpoint,
            "peerHash": expected_source_user_hash.lower(),
        }
        source_count = len(sources)
        source_hash_count = len(matching)
    return {
        "metadataPath": str(metadata_path),
        "downloadId": download_id,
        "hashsetEvidence": hashset_evidence,
        "fileHash": str(manifest.get("file_hash") or "").lower(),
        "canonicalName": manifest.get("canonical_name"),
        "fileSize": int(manifest.get("file_size") or 0),
        "expectedPartCount": expected_part_count,
        "expectedHashsetCount": expected_hashset_count,
        "md4HashsetAcquired": bool(manifest.get("md4_hashset_acquired")),
        "md4HashsetCount": len(md4_hashset),
        "aichRoot": str(manifest.get("aich_root") or ""),
        "aichHashsetAcquired": bool(manifest.get("aich_hashset_acquired")),
        "aichHashsetCount": len(aich_hashset) if isinstance(aich_hashset, list) else 0,
        "sourceCount": source_count,
        "sourceUserHashCount": source_hash_count,
        "sourceEvidence": source_evidence,
    }


def is_lower_hex_32(value: str) -> bool:
    """Returns whether a persisted peer hash has the REST manifest shape."""

    return len(value) == 32 and all(char in "0123456789abcdef" for char in value)


def rust_to_emulebb_fixture_name() -> str:
    """Returns the Rust-seeded cross-client Unicode fixture name."""

    return f"emulebb-rust-to-emulebb-{UNICODE_FIXTURE_SUFFIX}.bin"


def rust_shared_tree_fixture_name() -> str:
    """Returns the nested Rust shared-tree fixture name."""

    return f"emulebb-rust-shared-tree-{UNICODE_FIXTURE_SUFFIX}.bin"


def emulebb_to_rust_fixture_name() -> str:
    """Returns the eMuleBB-seeded cross-client Unicode fixture name."""

    return f"emulebb-to-emulebb-rust-{UNICODE_FIXTURE_SUFFIX}.bin"


def emulebb_to_rust_reuse_fixture_name() -> str:
    """Returns the second MFC fixture used for completed-task release proof."""

    return f"emulebb-to-emulebb-rust-reuse-{UNICODE_FIXTURE_SUFFIX}.bin"


def decoded_ed2k_link_name(link_info: dict[str, object]) -> str:
    """Returns the display filename from a parsed ED2K link."""

    return unquote(str(link_info.get("name") or ""))


def completed_incoming_path(incoming_dir: Path, link_info: dict[str, object]) -> Path:
    """Resolve the on-disk name, not the URL-escaped link field."""

    name = decoded_ed2k_link_name(link_info)
    if not name or Path(name).name != name:
        raise ValueError("eD2K link name is not a safe local filename")
    return incoming_dir / name


def write_rust_shared_tree_fixture(root: Path, size_bytes: int) -> dict[str, object]:
    """Writes a throw-away recursive shared tree fixture for Rust upload proof."""

    nested_dir = root / "alpha" / "beta"
    fixture_path = nested_dir / rust_shared_tree_fixture_name()
    fixture_sha256 = dtt.write_fixture_file(fixture_path, size_bytes, seed=0x52555354)
    return {
        "root": str(root),
        "nested_dir": str(nested_dir),
        "path": str(fixture_path),
        "name": fixture_path.name,
        "size": size_bytes,
        "sha256": fixture_sha256,
        "unicode_name": True,
        "recursive": True,
    }


def materialize_local_profile_seed(
    seed_config_dir: Path,
    output_dir: Path,
    *,
    server_address: str,
    server_port: int,
    server_name: str,
) -> Path:
    """Writes a complete local MFC seed profile with the run's ed2k_server server."""

    output_dir.mkdir(parents=True, exist_ok=True)
    for name in MFC_PROFILE_SEED_FILES:
        source = seed_config_dir / name
        if not source.is_file():
            raise RuntimeError(f"Profile seed is missing required file: {source}")
        shutil.copy2(source, output_dir / name)
    dtt.write_server_met(output_dir / "server.met", address=server_address, port=server_port, name=server_name)
    return output_dir


def wait_for_rust_shared_file(
    base_url: str,
    api_key: str,
    *,
    file_name: str,
    timeout_seconds: float,
    root_id: str | None = None,
) -> dict[str, object]:
    """Waits for detached Rust shared-directory hashing to expose one file row."""

    observations: list[dict[str, object]] = []

    def resolve():
        items = list(iter_library_files(
            lambda path: request_json(base_url, "GET", "/api/v1" + path, api_key, include_meta=True),
            view="shared", root_id=root_id, search=file_name if len(file_name) >= 3 else None,
        ))
        status = request_json(base_url, "GET", "/api/v1/status", api_key)
        stats = status.get("stats") if isinstance(status, dict) else None
        matched = next((item for item in items if item["displayName"] == file_name), None)
        observations.append(
            {
                "count": len(items),
                "hashingCount": stats.get("sharedHashingCount") if isinstance(stats, dict) else None,
                "observed_at": round(time.time(), 3),
            }
        )
        if matched is None:
            return None
        detail = request_json(base_url, "GET", f"/api/v1/library/files/{matched['hash']}", api_key)
        if (detail.get("hash") != matched["hash"]
                or not str(detail.get("ed2kLink") or "").startswith("ed2k://|file|")):
            raise RuntimeError("Rust library detail did not expose the selected hash's ED2K link")
        return {
            "count": len(items),
            "matched": detail,
            "observations": observations[-20:],
        }

    return live_common.wait_for(resolve, timeout_seconds, 1.0, f"Rust shared-file {file_name!r}")


def register_rust_shared_root(base_url: str, api_key: str, root: Path) -> dict[str, object]:
    """Create one explicit library root for a fresh test profile."""
    return request_json(
        base_url, "POST", "/api/v1/library/roots", api_key,
        {"path": str(root), "watchEnabled": False}, expected_status=201,
    )


def request_rust_scan(base_url: str, api_key: str) -> dict[str, object]:
    """Check acceptance only. Each scenario waits for its own catalog state."""
    return request_json(base_url, "POST", "/api/v1/library/scan", api_key, expected_status=202)



def publish_rust_shared_tree(
    base_url: str,
    api_key: str,
    *,
    root: Path,
    file_name: str,
    timeout_seconds: float,
) -> dict[str, object]:
    """Configures and reloads one current Rust shared-directory root."""

    directories = register_rust_shared_root(base_url, api_key, root)
    reload_result = request_rust_scan(base_url, api_key)
    shared_files = wait_for_rust_shared_file(
        base_url,
        api_key,
        file_name=file_name,
        timeout_seconds=timeout_seconds,
        root_id=directories["id"],
    )
    return {
        "directories": directories,
        "reload": reload_result,
        "sharedFiles": shared_files,
    }


def wait_for_rust_shared_file_absent(
    base_url: str,
    api_key: str,
    *,
    file_name: str,
    timeout_seconds: float,
) -> dict[str, object]:
    """Waits until one Rust shared-file row leaves the local catalog."""

    observations: list[dict[str, object]] = []

    def resolve():
        items = list(iter_library_files(
            lambda path: request_json(base_url, "GET", "/api/v1" + path, api_key, include_meta=True),
            view="shared", search=file_name if len(file_name) >= 3 else None,
        ))
        present = any(item["displayName"] == file_name for item in items)
        observations.append(
            {
                "count": len(items),
                "present": present,
                "observed_at": round(time.time(), 3),
            }
        )
        if present:
            return None
        return {"absent": True, "observations": observations[-20:]}

    return live_common.wait_for(resolve, timeout_seconds, 1.0, f"Rust shared-file {file_name!r} removal")


def rust_offer_batch_evidence(profile_dir: Path) -> dict[str, object]:
    """Returns compact structured evidence for nonempty Rust ED2K catalog offers."""

    batches: list[dict[str, object]] = []
    for path in sorted((profile_dir / "logs").glob("emulebb-rust*.jsonl")):
        for line in path.read_text(encoding="utf-8-sig").splitlines():
            try:
                row = json.loads(line)
            except json.JSONDecodeError:
                continue
            fields = row.get("fields") if isinstance(row, dict) else None
            if not isinstance(fields, dict):
                continue
            if fields.get("message") != "refreshed ED2K shared catalog advertisement":
                continue
            entries_sent = fields.get("entries_sent")
            if not isinstance(entries_sent, int) or isinstance(entries_sent, bool) or entries_sent <= 0:
                continue
            batches.append(
                {
                    "timestamp": row.get("timestamp"),
                    "entries_sent": entries_sent,
                    "total_entries": fields.get("total_entries"),
                    "published_entries": fields.get("published_entries"),
                    "pending_entries": fields.get("pending_entries"),
                    "wrapped": fields.get("wrapped"),
                    "skipped_duplicate_batch": fields.get("skipped_duplicate_batch"),
                }
            )
    return {"count": len(batches), "latest": batches[-1] if batches else None}


def wait_for_rust_offer_batch(
    profile_dir: Path,
    previous_count: int,
    timeout_seconds: float,
) -> dict[str, object]:
    """Waits for a new nonempty Rust ED2K catalog offer."""

    return live_common.wait_for(
        lambda: (
            evidence
            if int((evidence := rust_offer_batch_evidence(profile_dir))["count"]) > previous_count
            else None
        ),
        timeout_seconds,
        1.0,
        "Rust ED2K shared-catalog offer",
    )


def wait_for_rust_published_entry_count(
    base_url: str,
    api_key: str,
    expected_count: int,
    timeout_seconds: float,
) -> dict[str, object]:
    """Waits until the active Rust server session reports one publication count."""

    def resolve():
        status = request_json(base_url, "GET", "/api/v1/status", api_key)
        servers = status.get("servers") if isinstance(status, dict) else None
        current = servers.get("currentServer") if isinstance(servers, dict) else None
        if not isinstance(current, dict):
            return None
        published = current.get("offerFilesPublishedEntries")
        if not isinstance(published, int) or isinstance(published, bool) or published != expected_count:
            return None
        return {
            "published_entries": published,
            "pending_entries": current.get("offerFilesPendingEntries"),
            "mode": current.get("offerFilesMode"),
        }

    return live_common.wait_for(
        resolve,
        timeout_seconds,
        1.0,
        f"Rust ED2K published-entry count {expected_count}",
    )


def require_single_source_endpoint(
    row: dict[str, object] | None,
    *,
    host: str,
    port: int,
) -> dict[str, object]:
    """Rejects duplicate or substituted sources for one deterministic publisher."""

    if not isinstance(row, dict):
        raise RuntimeError("Rust publisher file disappeared from the ED2K server index.")
    endpoints = row.get("endpoints")
    if (
        int(row.get("sources") or 0) != 1
        or int(row.get("complete_sources") or 0) != 1
        or not isinstance(endpoints, list)
        or len(endpoints) != 1
        or not isinstance(endpoints[0], dict)
        or endpoints[0].get("host") != host
        or int(endpoints[0].get("port") or 0) != port
    ):
        raise RuntimeError(f"Rust publisher did not converge to one exact complete source: {row!r}")
    return row


def verify_rust_same_session_republish(
    *,
    profile_dir: Path,
    base_url: str,
    api_key: str,
    shared_root: Path,
    file_name: str,
    transfer_hash: str,
    client_nick: str,
    endpoint_port: int,
    server_control: ed2k_harness.Ed2kServerControl,
    file_observer: Ed2kFileObserver,
    file_size: int,
    timeout_seconds: float,
) -> dict[str, object]:
    """Unshares and re-shares one file without reconnecting, proving source deduplication."""

    initial_client = server_control.wait_for_client_shared_files(client_nick, 1, timeout_seconds)
    observed_host = str(initial_client.get("ip") or "")
    if not observed_host:
        raise RuntimeError(f"Rust publisher observation has no server-visible IP: {initial_client!r}")
    initial_connected_seconds = initial_client.get("connected_seconds")
    if not isinstance(initial_connected_seconds, int) or initial_connected_seconds < 5:
        raise RuntimeError(
            f"Rust publisher connection is too new for a continuity proof: {initial_client!r}"
        )
    continuity_started = time.monotonic()
    initial_offer = wait_for_rust_offer_batch(profile_dir, 0, timeout_seconds)
    initial_publish_state = wait_for_rust_published_entry_count(
        base_url,
        api_key,
        1,
        timeout_seconds,
    )
    initial_file = require_single_source_endpoint(
        file_observer.observe(transfer_hash, file_size),
        host=observed_host,
        port=endpoint_port,
    )

    clear_roots = rust_local_ed2k.clear_explicit_library_roots(base_url, api_key)
    clear_reload = request_rust_scan(base_url, api_key)
    local_absence = wait_for_rust_shared_file_absent(
        base_url,
        api_key,
        file_name=file_name,
        timeout_seconds=timeout_seconds,
    )
    cleared_publish_state = wait_for_rust_published_entry_count(
        base_url,
        api_key,
        0,
        timeout_seconds,
    )
    retained_server_file = require_single_source_endpoint(
        file_observer.observe(transfer_hash, file_size),
        host=observed_host,
        port=endpoint_port,
    )

    restore_roots = register_rust_shared_root(base_url, api_key, shared_root)
    restore_reload = request_rust_scan(base_url, api_key)
    local_republish = wait_for_rust_shared_file(
        base_url,
        api_key,
        file_name=file_name,
        timeout_seconds=timeout_seconds,
    )
    republish_offer = wait_for_rust_offer_batch(
        profile_dir,
        int(initial_offer["count"]),
        timeout_seconds,
    )
    republished_state = wait_for_rust_published_entry_count(
        base_url,
        api_key,
        1,
        timeout_seconds,
    )
    final_file = require_single_source_endpoint(
        file_observer.observe(transfer_hash, file_size),
        host=observed_host,
        port=endpoint_port,
    )
    final_client = server_control.wait_for_client_shared_files(client_nick, 1, timeout_seconds)
    final_connected_seconds = final_client.get("connected_seconds")
    continuity_elapsed_seconds = time.monotonic() - continuity_started
    minimum_continuous_age = initial_connected_seconds + max(0, int(continuity_elapsed_seconds) - 2)
    if not isinstance(final_connected_seconds, int) or final_connected_seconds < minimum_continuous_age:
        raise RuntimeError(
            "Rust publisher reconnected during the same-session republish proof: "
            f"initial_age={initial_connected_seconds}s final_age={final_connected_seconds!r}s "
            f"elapsed={continuity_elapsed_seconds:.3f}s"
        )

    return {
        "initial": {
            "client": initial_client,
            "file": initial_file,
            "offer": initial_offer,
            "publish_state": initial_publish_state,
            "connected_seconds": initial_connected_seconds,
        },
        "unshared": {
            "roots": clear_roots,
            "reload": clear_reload,
            "local_file": local_absence,
            "publish_state": cleared_publish_state,
            "server_file": retained_server_file,
        },
        "republished": {
            "roots": restore_roots,
            "reload": restore_reload,
            "local_file": local_republish,
            "offer": republish_offer,
            "publish_state": republished_state,
            "client": final_client,
            "server_file": final_file,
            "connected_seconds": final_connected_seconds,
            "continuity_elapsed_seconds": round(continuity_elapsed_seconds, 3),
        },
        "same_session": True,
        "source_count": 1,
    }


def shutdown_rust_client(
    process: subprocess.Popen[str], base_url: str, api_key: str,
) -> tuple[dict[str, object], int]:
    return rust_client.shutdown_via_rest(process, base_url, api_key, request_json=request_json)


def recycle_rust_publisher(
    *,
    process: subprocess.Popen[str],
    executable: Path,
    profile_dir: Path,
    env: dict[str, str],
    output_path: Path,
    base_url: str,
    api_key: str,
    client_nick: str,
    transfer_hash: str,
    endpoint_port: int,
    server_control: ed2k_harness.Ed2kServerControl,
    file_observer: Ed2kFileObserver,
    file_size: int,
    rest_ready_timeout_seconds: float,
    connect_timeout_seconds: float,
    withdraw_timeout_seconds: float,
    publish_timeout_seconds: float,
) -> tuple[subprocess.Popen[str], dict[str, object]]:
    """Cycles one Rust publisher through clean shutdown and same-profile restart."""

    initial_client = server_control.wait_for_client_shared_files(client_nick, 1, publish_timeout_seconds)
    observed_host = str(initial_client.get("ip") or "")
    if not observed_host:
        raise RuntimeError(f"Rust publisher observation has no server-visible IP: {initial_client!r}")
    initial_file = file_observer.wait_for_file(transfer_hash, file_size, publish_timeout_seconds)
    initial_endpoint = file_observer.wait_for_source(
        transfer_hash, file_size,
        observed_host,
        endpoint_port,
        publish_timeout_seconds,
        "Rust ED2K publisher endpoint publication",
    )

    shutdown_request, shutdown_return_code = shutdown_rust_client(process, base_url, api_key)
    withdrawn_client = server_control.wait_for_client_absent(client_nick, withdraw_timeout_seconds)
    withdrawn_endpoint = file_observer.wait_for_source_absent(
        transfer_hash, file_size,
        observed_host,
        endpoint_port,
        withdraw_timeout_seconds,
    )

    republish_started = time.monotonic()
    relaunched_process = rust_client.start_rust_client_executable_append(
        executable,
        profile_dir,
        output_path,
        env=env,
    )
    try:
        rest_ready = wait_for_rust_rest(
            base_url,
            relaunched_process,
            output_path,
            api_key,
            rest_ready_timeout_seconds,
        )
        reconnect = request_json(base_url, "POST", "/api/v1/servers/operations/connect", api_key)
        connected = wait_for_rust_ed2k_connected(base_url, api_key, connect_timeout_seconds)
        reconnected_client = server_control.wait_for_client_shared_files(client_nick, 1, publish_timeout_seconds)
        republished_file = file_observer.wait_for_file(transfer_hash, file_size, publish_timeout_seconds)
        republished_endpoint = file_observer.wait_for_source(
            transfer_hash, file_size,
            observed_host,
            endpoint_port,
            publish_timeout_seconds,
            "Rust ED2K publisher endpoint republication",
        )
    except Exception:
        rust_client.stop_process_tree(relaunched_process)
        raise

    return relaunched_process, {
        "enabled": True,
        "required_by_adapter": False,
        "initial": {
            "client": initial_client,
            "file": initial_file,
            "endpoint": initial_endpoint,
            "observed_host": observed_host,
        },
        "withdrawn": {
            "shutdown_request": shutdown_request,
            "return_code": shutdown_return_code,
            "client": withdrawn_client,
            "endpoint": withdrawn_endpoint,
        },
        "reconnected": {
            "rest_ready": rest_ready,
            "connect": reconnect,
            "status": connected,
            "client": reconnected_client,
        },
        "republished": {
            "file": republished_file,
            "endpoint": republished_endpoint,
            "delay_seconds": round(time.monotonic() - republish_started, 3),
        },
    }


def require_cross_client_requirements(report: dict[str, object]) -> dict[str, object]:
    """Checks the high-level Rust/eMuleBB ED2K parity surfaces proven by the report."""

    fixture = report.get("fixture")
    emulebb_fixture = report.get("emulebb_fixture")
    shared_tree = report.get("rust_shared_tree")
    checks = report.get("checks")
    if (
        not isinstance(fixture, dict)
        or not isinstance(emulebb_fixture, dict)
        or not isinstance(shared_tree, dict)
        or not isinstance(checks, dict)
    ):
        raise RuntimeError("Rust/eMuleBB cross-client report is missing fixture or check sections.")
    rust_fixture_name = str(fixture.get("name") or "")
    emulebb_fixture_name = str(emulebb_fixture.get("name") or "")
    if rust_fixture_name.isascii() or emulebb_fixture_name.isascii():
        raise RuntimeError("Rust/eMuleBB cross-client fixtures did not use Unicode filenames.")
    if shared_tree.get("recursive") is not True or str(shared_tree.get("name") or "").isascii():
        raise RuntimeError("Rust/eMuleBB cross-client report did not prove a recursive Unicode shared-tree fixture.")
    tree_publish = checks.get("rust_shared_tree_publish")
    if not isinstance(tree_publish, dict):
        raise RuntimeError("Rust/eMuleBB cross-client report is missing Rust shared-tree publish evidence.")
    matched = tree_publish.get("sharedFiles", {}).get("matched") if isinstance(tree_publish.get("sharedFiles"), dict) else None
    if not isinstance(matched, dict) or matched.get("displayName") != shared_tree.get("name"):
        raise RuntimeError("Rust/eMuleBB cross-client report did not match the shared-tree fixture in Rust shared files.")
    manifest_metadata = checks.get("rust_emulebb_manifest_metadata")
    if not isinstance(manifest_metadata, dict):
        raise RuntimeError("Rust/eMuleBB cross-client report is missing Rust manifest metadata.")
    if manifest_metadata.get("canonicalName") != emulebb_fixture_name:
        raise RuntimeError("Rust/eMuleBB cross-client manifest did not preserve the Unicode canonical name.")
    if int(manifest_metadata.get("sourceUserHashCount") or 0) < 1:
        raise RuntimeError("Rust/eMuleBB cross-client run did not prove the source user hash identity.")
    expected_hashset_count = int(manifest_metadata.get("expectedHashsetCount") or 0)
    if (
        manifest_metadata.get("md4HashsetAcquired") is not True
        or int(manifest_metadata.get("md4HashsetCount") or 0) != expected_hashset_count
        or manifest_metadata.get("aichHashsetAcquired") is not True
        or int(manifest_metadata.get("aichHashsetCount") or 0) != expected_hashset_count
    ):
        raise RuntimeError("Rust/eMuleBB cross-client manifest did not persist MD4/AICH hashset metadata.")
    return {
        "bidirectionalTransfers": True,
        "unicodeFixtureNames": True,
        "recursiveSharedTreeUpload": True,
        "rustToEmulebbUnicodeName": rust_fixture_name,
        "emulebbToRustUnicodeName": emulebb_fixture_name,
        "rustPersistedSourceUserHash": True,
        "rustPersistedMd4Hashset": True,
        "rustPersistedAichHashset": True,
    }


def main(argv: list[str] | None = None) -> int:
    """Runs the bidirectional Rust/eMuleBB cross-client transfer scenario."""

    args = parse_args(argv)
    validate_optional_soak_args(args)
    paths = harness_cli_common.prepare_run_paths(
        script_file=__file__,
        suite_name=SUITE_NAME,
        configuration=args.configuration,
        workspace_root=None,
        app_root=args.app_root,
        app_exe=args.app_exe,
        artifacts_dir=args.artifacts_dir,
        keep_artifacts=args.keep_artifacts,
    )
    profile_seed_dir = Path(args.profile_seed_dir).resolve() if args.profile_seed_dir else paths.seed_config_dir
    report: dict[str, object] = {
        "suite": SUITE_NAME,
        "status": "running",
        "started_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "clients": [CLIENT_RUST.profile_id, CLIENT_EMULEBB.profile_id],
        "checks": {},
        "source_lifecycle": {"enabled": bool(args.verify_source_lifecycle)},
        "source_negative_cases": {
            "same_session_republish": {"enabled": bool(args.verify_same_session_republish)},
            "reflected_self": {"enabled": bool(args.verify_reflected_self_source)},
        },
        "completed_download_release": {"enabled": bool(args.verify_completed_download_release)},
    }
    server_process: subprocess.Popen | None = None
    rust_process: subprocess.Popen[str] | None = None
    emulebb_app = None
    high_id_pool = None
    owned = ExitStack()
    cleanup: dict[str, object] = {}
    current_phase = "initializing"

    try:
        p2p_address = dtt.resolve_lan_p2p_bind_address(
            lan_bind_addr=args.lan_bind_addr,
            p2p_bind_interface_name=args.p2p_bind_interface_name,
            p2p_bind_interface_address=args.p2p_bind_interface_address,
        )
        ports = dtt.choose_distinct_ports(args.lan_bind_addr)
        used_ports = set(ports.values())
        rust_rest_port = choose_extra_port(args.lan_bind_addr, used_ports)
        mfc_spec = local_kad.KadClientSpec(
            index=1, profile_id=CLIENT_EMULEBB.profile_id, nick=CLIENT_EMULEBB.nick,
            tcp_port=ports["client1_tcp"], udp_port=ports["client1_udp"], rest_port=ports["client1_rest"],
        )
        report["network"] = {
            "lan_bind_addr": args.lan_bind_addr,
            "p2p_bind_interface_name": args.p2p_bind_interface_name,
            "p2p_bind_interface_address": p2p_address,
            "ports": {**ports, "rust_rest": rust_rest_port},
        }
        report["limits"] = {
            "rust_upload_limit_kibps": args.rust_upload_limit_kibps,
            "emulebb_upload_limit_kibps": args.emulebb_upload_limit_kibps,
        }
        report["rust_kad_enabled"] = bool(args.rust_kad_enabled)

        current_phase = "verify_rust_runtime"
        rust_repo = resolve_selected_workspace_repo(REPO_ROOT, "emulebb-rust")
        if not (rust_repo / "Cargo.toml").is_file():
            raise RuntimeError(f"emulebb-rust repo is missing Cargo.toml: {rust_repo}")
        rust_exe, identity = rust_client.resolve_diagnostics_executable(rust_repo, get_workspace_output_root())
        report["checks"]["rust_runtime"] = {
            "path": str(rust_exe),
            "sha256": dtt.file_sha256(rust_exe),
            "source": str(rust_repo),
            **({"sourceRevision": identity["source"]["revision"], "receipt": identity["receipt"]} if identity else {}),
        }

        # The managed upstream server does not probe private WSL addresses.
        # Use separate host-only HighID aliases unless the caller owns the binding.
        if not (args.p2p_bind_interface_name or args.p2p_bind_interface_address):
            current_phase = "provision_local_peers"
            high_id_pool, p2p_address, _ = dtt.provision_windows_high_id_address()
            owned.callback(high_id_pool.release)
            (rust_address,) = high_id_pool.acquire(1)
            report["network"]["p2p_bind_interface_address"] = p2p_address
        else:
            rust_address = p2p_address
        client_p2p_address = p2p_address
        report["network"]["rust_p2p_address"] = rust_address
        # Probe the actual managed alias, after resolution. The ordinary
        # local-cross case keeps its separate numbers and LAN allocator.
        shared_peer = bool(args.rust_kad_enabled and high_id_pool is not None)
        if shared_peer:
            used_ports.update(ports["ed2k_tcp"] + offset for offset in (8, 12, 14))
            rust_ed2k_port = rust_kad_port = rust_upload_soak.free_lan_port_with_udp_offset(
                rust_address, used_ports, udp_offset=0,
            )
        else:
            rust_ed2k_port = choose_extra_port(args.lan_bind_addr, used_ports)
            rust_kad_port = choose_extra_port(args.lan_bind_addr, used_ports, udp=True)
        report["network"]["ports"].update(rust_ed2k=rust_ed2k_port, rust_kad=rust_kad_port)
        rust_spec = local_kad.KadClientSpec(
            index=2, profile_id=CLIENT_RUST.profile_id, nick=CLIENT_RUST.nick,
            tcp_port=rust_ed2k_port, udp_port=rust_kad_port, rest_port=rust_rest_port,
        )

        server_dir = paths.source_artifacts_dir / "ed2k-server"
        current_phase = "start_ed2k_server"
        ed2k_server = ed2k_harness.launch_ed2k_server(
            workspace_root=paths.workspace_root,
            server_dir=server_dir,
            ed2k_port=ports["ed2k_tcp"],
            admin_port=ports["ed2k_admin"],
            token=args.api_key,
            admin_address=args.lan_bind_addr,
            ed2k_address=p2p_address,
            advertised_address_override=p2p_address if high_id_pool is not None else None,
            hairpin_lan_clients=high_id_pool is not None,
            repo_override=args.ed2k_server_repo,
            exe_override=args.ed2k_server_exe,
        )
        server_process = ed2k_server.process
        admin_base_url = ed2k_server.admin_base_url
        server_address = ed2k_server.ed2k_host
        server_endpoint = f"{server_address}:{ed2k_server.ed2k_port}"
        file_observer = Ed2kFileObserver(server_address, ed2k_server.ed2k_port)
        report["network"]["server_endpoint"] = server_endpoint
        report["network"]["client_p2p_address"] = client_p2p_address
        report["checks"]["server_build"] = ed2k_server.build
        report["checks"]["ed2k_server_health"] = ed2k_server.health
        report["ed2k_server"] = ed2k_server.config

        rust_shared_tree = write_rust_shared_tree_fixture(
            paths.source_artifacts_dir / "rust-shared-tree",
            args.fixture_size_bytes,
        )
        fixture_sha256 = str(rust_shared_tree["sha256"])
        report["fixture"] = dict(rust_shared_tree)
        report["rust_shared_tree"] = dict(rust_shared_tree)

        rust_profile = paths.source_artifacts_dir / "rust-profile"
        rust_client.write_rust_profile(
            rust_profile,
            rust_repo=rust_repo,
            rest_addr=args.lan_bind_addr,
            rest_port=rust_rest_port,
            api_key=args.api_key,
            server_endpoint=server_endpoint,
            local_only_discovery=True,
            local_kad_seed=kad_nodes.BootstrapContact(client_p2p_address, mfc_spec.udp_port, mfc_spec.tcp_port) if args.rust_kad_enabled else None,
            settings={
                **({'network.connections.maxConnections': 1,
                    'network.connections.maxHalfOpenConnections': 1,
                    'network.connections.maxNewConnectionsPerFiveSeconds': 1,
                    'transfers.upload.baseSlots': 1}
                   if args.verify_completed_download_release else {}),
                'network.kadEnabled': bool(args.rust_kad_enabled),
                'network.p2p.bindIp': rust_address,
                'network.p2p.tcpPort': rust_ed2k_port,
                'network.nickname': rust_spec.nick,
                'network.p2p.udpPort': rust_kad_port,
                'network.connections.connectTimeoutSeconds': 10,
                'network.servers.reconnectIntervalSeconds': 60,
            },
        )
        report["checks"]["rust_local_discovery"] = rust_metadata.read_discovery_snapshot(
            rust_repo, rust_profile / rust_metadata.RUST_PROFILE_METADATA_FILE)
        current_phase = "launch_rust"
        rust_packet_dir = paths.source_artifacts_dir / "rust-packet-dump"
        env = rust_client.local_packet_diagnostics_env(rust_packet_dir)
        env["RUST_LOG"] = "info,emulebb_core=debug,emulebb_kad_net=debug,emulebb_kad_dht=debug"
        report["rust_packet_dump_dir"] = str(rust_packet_dir)
        rust_process = rust_client.start_rust_client_executable(
            rust_exe, rust_profile, paths.source_artifacts_dir / "rust.out", env=env,
        )
        rust_base_url = f"http://{args.lan_bind_addr}:{rust_rest_port}"
        report["checks"]["rust_rest_ready"] = wait_for_rust_rest(
            rust_base_url,
            rust_process,
            paths.source_artifacts_dir / "rust.out",
            args.api_key,
            args.rest_ready_timeout_seconds,
        )
        if args.rust_upload_limit_kibps is not None:
            report["checks"]["rust_upload_limit"] = rust_upload_soak.patch_upload_limit(
                rust_base_url,
                args.api_key,
                args.rust_upload_limit_kibps,
            )
        report["checks"]["rust_connect"] = request_json(rust_base_url, "POST", "/api/v1/servers/operations/connect", args.api_key)
        report["checks"]["rust_ed2k_connected"] = wait_for_rust_ed2k_connected(rust_base_url, args.api_key, args.server_connect_timeout_seconds)
        if shared_peer:
            report["checks"]["shared_peer"] = rust_local_ed2k.shared_port_evidence(
                report["checks"]["rust_ed2k_connected"], rust_address, rust_ed2k_port,
            )
        report["checks"]["rust_shared_tree_publish"] = publish_rust_shared_tree(
            rust_base_url,
            args.api_key,
            root=Path(str(rust_shared_tree["root"])),
            file_name=str(rust_shared_tree["name"]),
            timeout_seconds=args.link_export_timeout_seconds,
        )
        rust_file = report["checks"]["rust_shared_tree_publish"]["sharedFiles"]["matched"]
        link = str(rust_file["ed2kLink"])
        link_info = dtt.parse_ed2k_file_link(link)
        transfer_hash = str(link_info["hash"])
        report["checks"]["rust_shared_file"] = rust_file
        current_phase = "rust_wire_publication"
        report["checks"]["rust_server_file"] = file_observer.wait_for_file(
            transfer_hash, int(link_info["size"]), args.server_publish_timeout_seconds,
        )
        server_control = ed2k_harness.ed2k_server_control(admin_base_url, args.api_key)
        if args.verify_same_session_republish:
            current_phase = "rust_same_session_republish"
            report["source_negative_cases"]["same_session_republish"] = verify_rust_same_session_republish(
                profile_dir=rust_profile,
                base_url=rust_base_url,
                api_key=args.api_key,
                shared_root=Path(str(rust_shared_tree["root"])),
                file_name=str(rust_shared_tree["name"]),
                transfer_hash=transfer_hash,
                client_nick=CLIENT_RUST.nick,
                endpoint_port=rust_ed2k_port,
                server_control=server_control,
                file_observer=file_observer, file_size=int(link_info["size"]),
                timeout_seconds=args.server_publish_timeout_seconds,
            )
        if args.verify_source_lifecycle:
            current_phase = "rust_source_lifecycle"
            rust_process, lifecycle = recycle_rust_publisher(
                process=rust_process,
                executable=rust_exe,
                env=env,
                profile_dir=rust_profile,
                output_path=paths.source_artifacts_dir / "rust.out",
                base_url=rust_base_url,
                api_key=args.api_key,
                client_nick=CLIENT_RUST.nick,
                transfer_hash=transfer_hash,
                endpoint_port=rust_ed2k_port,
                server_control=server_control,
                file_observer=file_observer, file_size=int(link_info["size"]),
                rest_ready_timeout_seconds=args.rest_ready_timeout_seconds,
                connect_timeout_seconds=args.server_connect_timeout_seconds,
                withdraw_timeout_seconds=args.source_withdraw_timeout_seconds,
                publish_timeout_seconds=args.server_publish_timeout_seconds,
            )
            report["source_lifecycle"] = lifecycle

        emulebb_seed_dir = materialize_local_profile_seed(
            profile_seed_dir,
            paths.source_artifacts_dir / "emulebb-profile-seed",
            server_address=server_address,
            server_port=ed2k_server.ed2k_port,
            server_name="emulebb-local-e2e",
        )
        report["emulebb_profile_seed_dir"] = str(emulebb_seed_dir)
        emulebb = live_common.prepare_scenario_profile(emulebb_seed_dir, paths.source_artifacts_dir, [], CLIENT_EMULEBB.profile_id)
        dtt.configure_client_profile(
            config_dir=Path(emulebb["config_dir"]),
            app_exe=paths.app_exe,
            nick=CLIENT_EMULEBB.nick,
            tcp_port=ports["client1_tcp"],
            udp_port=ports["client1_udp"],
            ed2k_enabled=True,
            autoconnect=False,
            rest_api_key=args.api_key,
            rest_port=ports["client1_rest"],
            lan_bind_addr=args.lan_bind_addr,
            p2p_bind_interface_name=args.p2p_bind_interface_name,
            p2p_bind_addr=client_p2p_address,
        )
        if args.emulebb_upload_limit_kibps is not None:
            live_common.apply_emule_preferences(
                Path(emulebb["config_dir"]),
                (("MaxUpload", str(args.emulebb_upload_limit_kibps)),),
            )
        dtt.write_server_met(
            Path(emulebb["config_dir"]) / "server.met",
            address=server_address,
            port=ed2k_server.ed2k_port,
            name="emulebb-local-e2e",
        )
        if args.rust_kad_enabled:
            live_common.apply_emule_preferences(
                Path(emulebb["config_dir"]), (("NetworkKademlia", "1"), ("DebugClientKadUDP", "1")),
            )
        report["checks"]["mfc_local_nodes_fixture"] = local_kad.write_nodes_dat(
            Path(emulebb["config_dir"]) / "nodes.dat",
            owner=mfc_spec, peers=[mfc_spec, rust_spec], peer_address=rust_address,
        )
        report["checks"]["mfc_local_nodes_preflight"] = local_kad.validate_local_nodes_dat(
            Path(emulebb["config_dir"]) / "nodes.dat",
            peer_address=rust_address, expected_udp_ports={rust_spec.udp_port},
        )
        current_phase = "launch_emulebb"
        emulebb_app = live_common.launch_app(paths.app_exe, Path(emulebb["profile_base"]), minimized_to_tray=True)
        mfc_process_id = live_common.resolve_app_process_id(emulebb_app)
        if mfc_process_id is None:
            raise RuntimeError("Could not resolve the launched MFC process id.")
        emulebb_base_url = f"http://{args.lan_bind_addr}:{ports['client1_rest']}"
        report["checks"]["emulebb_rest_ready"] = dtt.rest_smoke.compact_http_result(
            dtt.rest_smoke.wait_for_rest_ready(emulebb_base_url, args.api_key, args.rest_ready_timeout_seconds)
        )
        if args.rust_kad_enabled:
            current_phase = "local_kad_exchange"
            report["checks"]["mfc_kad_start"] = kad_request(
                emulebb_base_url, "POST", "/api/v1/kad/operations/start", args.api_key, {}
            )
            report["checks"]["rust_kad_start"] = kad_request(
                rust_base_url, "POST", "/api/v1/kad/operations/start", args.api_key, {}
            )
            report["checks"]["mfc_to_rust_kad_bootstrap"] = kad_request(
                emulebb_base_url, "POST", "/api/v1/kad/operations/bootstrap", args.api_key,
                {"address": rust_address, "port": rust_kad_port},
            )
            report["checks"]["rust_to_mfc_kad_bootstrap"] = kad_request(
                rust_base_url, "POST", "/api/v1/kad/operations/bootstrap", args.api_key,
                {"address": client_p2p_address, "port": ports["client1_udp"]},
            )

            rust_endpoint = f"{rust_address}:{rust_kad_port}"
            mfc_endpoint = f"{client_p2p_address}:{mfc_spec.udp_port}"
            nodes_url, witnesses = start_local_kad_witnesses(owned, {rust_address, client_p2p_address})
            report["checks"]["rust_local_kad_witnesses"] = kad_request(
                rust_base_url, "POST", "/api/v1/kad/operations/import-nodes-url", args.api_key,
                {"url": nodes_url},
            )

            def audit_kad_peers() -> None:
                report["checks"]["local_kad_isolation"] = audit_local_kad_diagnostics(
                    rust_packet_dir,
                    Path(emulebb["profile_base"]) / "logs",
                    rust_endpoint=rust_endpoint,
                    mfc_endpoint=mfc_endpoint,
                    rust_process_id=rust_process.pid,
                    mfc_process_id=mfc_process_id,
                    witness_endpoints=witnesses,
                )

            def local_kad_ready() -> dict[str, object] | None:
                audit_kad_peers()
                mfc = kad_request(emulebb_base_url, "GET", "/api/v1/kad", args.api_key)
                rust = kad_request(rust_base_url, "GET", "/api/v1/kad", args.api_key)
                exchange = local_kad_exchange_evidence(
                    rust_packet_dir, process_id=rust_process.pid, mfc_endpoint=mfc_endpoint,
                )
                state = {
                    "mfc": local_kad.compact_local_kad_status(mfc),
                    "rust": local_kad.compact_local_kad_status(rust),
                    "exchange": exchange,
                }
                if (
                    exchange
                    and mfc.get("connected") is True and int(mfc.get("contactCount") or 0) > 0
                    and rust.get("connected") is True and int(rust.get("contactCount") or 0) >= RUST_KAD_READY_CONTACTS
                ):
                    report["checks"].pop("local_kad_pending", None)
                    return state
                report["checks"]["local_kad_pending"] = state
                return None

            report["checks"]["local_kad_ready"] = rust_local_ed2k.wait_for(
                local_kad_ready, timeout_seconds=args.kad_connect_timeout_seconds, interval_seconds=2.0,
                description="Rust/MFC local Kad connectivity", retry_exceptions=(OSError,),
            )
        current_phase = "mfc_server_connect"
        report["checks"]["emulebb_server_connect"] = dtt.add_and_connect_server(
            emulebb_base_url,
            args.api_key,
            address=server_address,
            port=ed2k_server.ed2k_port,
            timeout_seconds=args.server_connect_timeout_seconds,
        )
        if args.diagnostics:
            current_phase = "client_udp_missing_file"
            report["checks"]["local_client_udp"] = {
                "rust": exercise_local_missing_file(rust_address, rust_kad_port),
                "mfc": exercise_local_missing_file(client_p2p_address, mfc_spec.udp_port),
            }
        current_phase = "rust_to_mfc"
        report["checks"]["emulebb_transfer_add"] = dtt.add_transfer(
            emulebb_base_url, args.api_key, link, transfer_hash
        )
        if args.verify_reflected_self_source:
            current_phase = "mfc_reflected_self_source"
            file_observer.wait_for_source(
                transfer_hash, int(link_info["size"]),
                client_p2p_address,
                ports["client1_tcp"],
                args.server_publish_timeout_seconds,
                "MFC requester source publication",
            )
            disconnect_mfc_servers(emulebb_base_url, args.api_key)
            file_observer.wait_for_source_absent(
                transfer_hash, int(link_info["size"]),
                client_p2p_address,
                ports["client1_tcp"],
                args.source_withdraw_timeout_seconds,
                "MFC requester source withdrawal before reconnect",
            )
            mfc_log_dir = Path(emulebb["profile_base"]) / "logs"
            packet_cursor = capture_mfc_packet_cursor(
                mfc_log_dir,
                process_id=mfc_process_id,
                timeout_seconds=args.server_publish_timeout_seconds,
            )
            dtt.add_and_connect_server(
                emulebb_base_url,
                args.api_key,
                address=server_address,
                port=ed2k_server.ed2k_port,
                timeout_seconds=args.server_connect_timeout_seconds,
            )
            file_observer.wait_for_source(
                transfer_hash, int(link_info["size"]),
                client_p2p_address,
                ports["client1_tcp"],
                args.server_publish_timeout_seconds,
                "MFC requester source republication",
            )
            reflected_self = wait_for_reflected_self_source_evidence(
                mfc_log_dir,
                packet_cursor,
                process_id=mfc_process_id,
                transfer_hash=transfer_hash,
                requester_port=ports["client1_tcp"],
                expected_publisher_port=rust_ed2k_port,
                timeout_seconds=args.server_publish_timeout_seconds,
            )
            report["source_negative_cases"]["reflected_self"] = {
                "enabled": True,
                "requester": "mfc",
                "requester_published": True,
                "requester_republished": True,
                **reflected_self,
            }
        completed_path = completed_incoming_path(Path(emulebb["incoming_dir"]), link_info)
        report["checks"]["emulebb_completed_file"] = dtt.wait_for_completed_file(
            completed_path,
            expected_size=int(link_info["size"]),
            expected_sha256=fixture_sha256,
            timeout_seconds=args.transfer_completion_timeout_seconds,
            snapshot_callback=lambda: dtt.collect_client1_transfer_snapshot(
                base_url=emulebb_base_url,
                api_key=args.api_key,
                transfer_hash=transfer_hash,
                incoming_path=completed_path,
                temp_dir=Path(emulebb["temp_dir"]),
                hash_limit_bytes=max(int(link_info["size"]), args.fixture_size_bytes),
            ),
        )
        emulebb_fixture_path = paths.source_artifacts_dir / "emulebb-shared" / emulebb_to_rust_fixture_name()
        emulebb_fixture_sha256 = dtt.write_fixture_file(emulebb_fixture_path, args.fixture_size_bytes, seed=0xE1BB2026)
        report["emulebb_fixture"] = {
            "path": str(emulebb_fixture_path),
            "name": emulebb_fixture_path.name,
            "size": args.fixture_size_bytes,
            "sha256": emulebb_fixture_sha256,
            "unicode_name": True,
        }
        current_phase = "mfc_to_rust"
        reverse_transfer = download_emulebb_fixture_to_rust(
            emulebb_base_url=emulebb_base_url,
            rust_base_url=rust_base_url,
            file_observer=file_observer,
            api_key=args.api_key,
            fixture_path=emulebb_fixture_path,
            fixture_sha256=emulebb_fixture_sha256,
            rust_profile=rust_profile,
            rust_diagnostics_dir=rust_packet_dir,
            rust_process_id=rust_process.pid,
            expected_source_endpoint=f"{client_p2p_address}:{ports['client1_tcp']}",
            expected_source_user_hash=mfc_profile_import.read_preferences_dat_user_hash(
                Path(emulebb["config_dir"]) / "preferences.dat"
            ).hex(),
            link_export_timeout_seconds=args.link_export_timeout_seconds,
            server_publish_timeout_seconds=args.server_publish_timeout_seconds,
            transfer_completion_timeout_seconds=args.transfer_completion_timeout_seconds,
        )
        emulebb_transfer_hash = str(reverse_transfer["transferHash"])
        report["checks"]["emulebb_shared_file_add"] = reverse_transfer["sharedFileAdd"]
        report["checks"]["emulebb_shared_file_reload"] = reverse_transfer["sharedFileReload"]
        report["checks"]["emulebb_shared_file_link"] = reverse_transfer["sharedFileLink"]
        report["checks"]["emulebb_server_file"] = reverse_transfer["serverFile"]
        report["checks"]["rust_reverse_search"] = reverse_transfer["search"]
        report["checks"]["rust_reverse_download"] = reverse_transfer["download"]
        report["checks"]["rust_reverse_start"] = reverse_transfer["start"]
        report["checks"]["rust_completed_reverse_file"] = reverse_transfer["completedFile"]
        report["checks"]["rust_emulebb_manifest_metadata"] = reverse_transfer["manifestMetadata"]
        if args.verify_completed_download_release:
            current_phase = "verify_completed_download_release"
            reuse_fixture_path = (
                paths.source_artifacts_dir / "emulebb-shared" / emulebb_to_rust_reuse_fixture_name()
            )
            reuse_fixture_sha256 = dtt.write_fixture_file(
                reuse_fixture_path,
                args.fixture_size_bytes,
                seed=0xE1BB2027,
            )
            reuse_fixture = {
                "path": str(reuse_fixture_path),
                "name": reuse_fixture_path.name,
                "size": args.fixture_size_bytes,
                "sha256": reuse_fixture_sha256,
                "unicode_name": True,
            }
            report["emulebb_reuse_fixture"] = reuse_fixture
            reuse_transfer = download_emulebb_fixture_to_rust(
                emulebb_base_url=emulebb_base_url,
                rust_base_url=rust_base_url,
                file_observer=file_observer,
                api_key=args.api_key,
                fixture_path=reuse_fixture_path,
                fixture_sha256=reuse_fixture_sha256,
                rust_profile=rust_profile,
                rust_diagnostics_dir=rust_packet_dir,
                rust_process_id=rust_process.pid,
                expected_source_endpoint=f"{client_p2p_address}:{ports['client1_tcp']}",
                expected_source_user_hash=mfc_profile_import.read_preferences_dat_user_hash(
                    Path(emulebb["config_dir"]) / "preferences.dat"
                ).hex(),
                link_export_timeout_seconds=args.link_export_timeout_seconds,
                server_publish_timeout_seconds=args.server_publish_timeout_seconds,
                transfer_completion_timeout_seconds=args.transfer_completion_timeout_seconds,
            )
            release_evidence = wait_for_rust_download_connection_reuse(
                rust_packet_dir,
                first_transfer_hash=emulebb_transfer_hash,
                second_transfer_hash=str(reuse_transfer["transferHash"]),
                timeout_seconds=args.source_withdraw_timeout_seconds,
            )
            report["completed_download_release"] = {
                "enabled": True,
                "fixture": reuse_fixture,
                "transfer": reuse_transfer,
                "diagnostics": release_evidence,
            }
        report["checks"]["rust_emulebb_cross_client_requirements"] = require_cross_client_requirements(report)
        report["checks"]["ed2k_server_stats_final"] = ed2k_harness.admin_request(admin_base_url, args.api_key, "/api/stats")
        if args.diagnostics:
            # The active MFC health sidecar can lag several fast rotations.
            # Stop both writers before the final strict, process-pinned audit.
            current_phase = "diagnostics_shutdown"
            live_common.close_app_cleanly(emulebb_app)
            emulebb_app = None
            cleanup[CLIENT_EMULEBB.profile_id] = {"ok": True}
            _, code = shutdown_rust_client(rust_process, rust_base_url, args.api_key)
            cleanup[CLIENT_RUST.profile_id] = {"ok": True, "returnCode": code}
            current_phase = "diagnostics_capture"
            report["checks"]["diagnostics_capture"] = require_diagnostics(
                rust_packet_dir, Path(emulebb["profile_base"]) / "logs", kad_required=args.rust_kad_enabled,
                rust_process_id=rust_process.pid, mfc_process_id=mfc_process_id,
            )
            if args.rust_kad_enabled:
                audit_kad_peers()
        report["status"] = "passed"
        return 0
    except Exception as exc:
        report["status"] = "failed"
        report["current_phase"] = current_phase
        report["error"] = {"type": type(exc).__name__, "message": str(exc) or repr(exc)}
        if isinstance(exc, dtt.TransferCompletionTimeout):
            report["checks"]["transfer_completion_timeout"] = {"observations": exc.observations}
        return 1
    finally:
        if emulebb_app is not None:
            try:
                live_common.close_app_cleanly(emulebb_app)
                cleanup[CLIENT_EMULEBB.profile_id] = {"ok": True}
            except Exception as exc:
                cleanup[CLIENT_EMULEBB.profile_id] = {"ok": False, "type": type(exc).__name__, "message": str(exc)}
        try:
            rust_client.stop_process_tree(rust_process)
        finally:
            try:
                ed2k_harness.stop_process(server_process)
            finally:
                owned.close()
                if high_id_pool is not None:
                    cleanup["local_peer_addresses"] = {"released": True}
        report["cleanup"] = cleanup
        report["finished_at"] = time.strftime("%Y-%m-%dT%H:%M:%S%z")
        harness_cli_common.write_json_file(paths.source_artifacts_dir / "emulebb-rust-emulebb-cross-client-result.json", report)
        try:
            harness_cli_common.publish_run_artifacts(paths)
            harness_cli_common.publish_latest_report(paths)
        finally:
            harness_cli_common.cleanup_source_artifacts(paths)


if __name__ == "__main__":
    raise SystemExit(main())
