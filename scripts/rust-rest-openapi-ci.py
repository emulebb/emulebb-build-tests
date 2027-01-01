"""Launch a local Rust daemon and gate its live responses against OpenAPI.

This is the CI-owned counterpart to ``check-rust-rest-openapi-responses.py``.
It creates a fresh external profile with networking disabled for response/SSE
conformance, then exercises real friend controls and Kad persistence with
separate loopback-only peers. Every daemon is stopped and evidence is retained.
"""

from __future__ import annotations

import argparse
import hashlib
import http.client
import json
import os
import re
import select
import socket
import sqlite3
import struct
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from contextlib import ExitStack, closing, contextmanager
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

SCRIPT_PATH = Path(__file__).resolve()
REPO_ROOT = SCRIPT_PATH.parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from emule_test_harness import ed2k_wire, native_kad_admission, native_server_login  # noqa: E402
from emule_test_harness import rust_client, rust_local_ed2k, rust_metadata, rust_rest_conformance  # noqa: E402
from emule_test_harness.ed2k_file_observer import Ed2kFilePeerObserver  # noqa: E402
from emule_test_harness.paths import get_required_emule_workspace_root, get_workspace_output_root  # noqa: E402
from emule_test_harness.vm_guest_profiles import http_json, wait_until  # noqa: E402
from emule_test_harness.script_modules import load_script_module  # noqa: E402
from emule_test_harness.rust_openapi_responses import (  # noqa: E402
    load_openapi_document, openapi_operation_response, response_json_schema,
    validate_openapi_operation_response_payload, validate_openapi_schema,
)
from emule_test_harness.rust_rest_contract import iter_categories, settings_patch  # noqa: E402

API_KEY = "rust-rest-openapi-ci-secret-0001"
REST_ADDR = "127.0.0.1"
FRIEND_PEER_BUDGET_SECONDS = 180.0
KAD_IMPORT_BUDGET_SECONDS = 90.0
CATEGORY_BUDGET_SECONDS = 120.0
WRITER_CONTENTION_WRITE_SLOTS = 64
# The daemon's SQLite busy timeout is five seconds. Release before it expires
# so an admitted write can complete, and timeouts cannot masquerade as backpressure.
WRITER_CONTENTION_HOLD_SECONDS = 4.0
WRITER_CONTENTION_UPLOAD_RATE = 2048
WRITER_CONTENTION_UPLOAD_BYTES = 3072
# A frame at this cap uses several paced chunks. Require wire progress long
# enough after locking to witness the active peer's timer.
WRITER_CONTENTION_MIN_PACING_SECONDS = 0.20
LISTENER_RECEIPT_FILE = ".emulebb-rest-listener.json"
FRIEND_FAULT_TRIGGERS = tuple(f"harness_friend_failure_{operation}" for operation in ("insert", "update", "delete"))
SEARCH_STORAGE_FAILURE = "search-finalization-storage-failed"


def verify_listener_receipt(profile: Path, base_url: str) -> dict[str, object]:
    """Match the owned profile's actual listener to its unauthenticated probe."""
    receipt = json.loads((profile / LISTENER_RECEIPT_FILE).read_text(encoding="utf-8"))
    expected = urllib.parse.urlsplit(base_url)
    if (not isinstance(receipt, dict)
            or receipt.get("probeHost") != expected.hostname
            or type(receipt.get("probePort")) is not int
            or receipt["probePort"] != expected.port
            or not isinstance(receipt.get("instanceId"), str)
            or re.fullmatch(r"[0-9a-f]{32}", receipt["instanceId"]) is None):
        raise RuntimeError("Listener receipt does not identify the actual fixture endpoint")
    request = urllib.request.Request(base_url + "/healthz")
    with urllib.request.urlopen(request, timeout=2.0) as response:
        if response.status != 204 or response.headers.get("X-Emulebb-Instance") != receipt["instanceId"]:
            raise RuntimeError("Listener receipt is stale or health endpoint is not ready")
    return {"status": "passed", "configuredPort": receipt["probePort"], "instanceMatched": True}


def prove_request_body_limits(base_url: str, openapi_contract: Path) -> dict[str, object]:
    """Replay authenticated body boundaries on the owned disposable listener."""
    smoke = rust_rest_conformance.load_rest_smoke_module(openapi_contract)
    document = load_openapi_document(openapi_contract)
    cases: dict[str, dict[str, object]] = {}

    def request(case: str, method: str, path: str, expected: int, *, body: bytes | None = None,
                code: str | None = None, message: str | None = None,
                contract_path: str | None = None, authenticated: bool = True,
                reject_before_body: bool = False, media_type: str = "application/json") -> Any:
        headers = None
        if reject_before_body:
            assert body is not None
            # The server can reject from the headers before reading the body.
            headers = {"Content-Length": str(len(body)), "Expect": "100-continue"}
        try:
            response = smoke.http_request(
                base_url, "/api/v1" + path, method=method,
                api_key=API_KEY if authenticated else None,
                raw_body=None if reject_before_body else body,
                content_type=media_type if body is not None else None,
                extra_headers=headers,
            )
        except OSError as exc:
            raise RuntimeError(f"{case}: HTTP transport failed: {exc}") from exc
        if response["status"] != expected:
            raise RuntimeError(f"{case}: expected HTTP {expected}, got {response['status']}")
        payload = response["raw_json"]
        operation = f"{method} {contract_path or path} {expected}"
        schema = response_json_schema(
            openapi_operation_response(document, method, contract_path or path, expected), operation,
        )
        try:
            validate_openapi_schema(document, schema, payload)
        except Exception as exc:  # noqa: BLE001 - keep fixture values out of retained evidence
            raise RuntimeError(f"{case}: response failed OpenAPI validation") from exc
        if code is not None and payload["error"]["code"] != code:
            raise RuntimeError(f"{case}: expected error code {code}")
        if message is not None and payload["error"]["message"] != message:
            raise RuntimeError(f"{case}: response came from a different validation layer")
        cases[case] = {"method": method, "path": contract_path or path, "status": expected,
                       "requestBytes": len(body) if body is not None else 0}
        if reject_before_body:
            cases[case]["headersOnly"] = True
        if code is not None:
            cases[case]["code"] = code
        return payload

    normal_max = 1_048_576
    settings_max = 262_144
    root_path = "/library/roots"
    maximum_body = b" " * normal_max
    over_maximum_body = maximum_body + b" "
    request("ordinaryRead", "GET", root_path, 200)
    request("malformedJson", "GET", root_path, 400, body=b"{", code="INVALID_ARGUMENT")
    request("generalAtLimit", "GET", root_path, 200, body=maximum_body)
    request("generalOverLimit", "GET", root_path, 413, body=over_maximum_body,
            code="PAYLOAD_TOO_LARGE", message=f"request body exceeds the {normal_max}-byte limit",
            reject_before_body=True)
    request("authBeforeLimit", "GET", root_path, 401, body=over_maximum_body,
            code="UNAUTHORIZED", authenticated=False, reject_before_body=True)
    request("unexpectedBody", "DELETE", "/friends/" + "ab" * 16, 400, body=b"{}",
            code="INVALID_ARGUMENT", message="DELETE request bodies are not supported",
            contract_path="/friends/{userHash}")

    before = request("settingsBefore", "GET", "/settings", 200)
    stale = settings_patch(before, set_values={"network": {"servers": {"safeConnect": True}}})
    # Reaching the revision check proves the exact-sized request was admitted
    # without mutating the fixture or changing subsequent conformance inputs.
    stale["expectedRevision"] = "2" if stale["expectedRevision"] == "1" else "1"
    at_settings_limit = json.dumps(stale).encode("utf-8").ljust(settings_max, b" ")
    request("settingsAtTransportLimit", "PATCH", "/settings", 409, body=at_settings_limit,
            code="SETTINGS_CONFLICT")
    request("settingsOverTransportLimit", "PATCH", "/settings", 413, body=at_settings_limit + b" ",
            code="PAYLOAD_TOO_LARGE", message=f"request body exceeds the {settings_max}-byte limit",
            reject_before_body=True)
    # Reuse the Rust route test's synthetic saved-document witness. A valid
    # current revision and a body below the transport limit reach save validation.
    oversized = settings_patch(before, set_values={"storage": {
        "incomingDirectory": "a" * 70_000, "tempDirectory": "b" * 70_000,
    }})
    request("settingsOverSavedLimit", "PATCH", "/settings", 413,
            body=json.dumps(oversized).encode("utf-8"), code="PAYLOAD_TOO_LARGE",
            message="Settings document exceeds its serialized byte limit.")
    after = request("settingsAfter", "GET", "/settings", 200)
    if (before["meta"]["settingsRevision"] != after["meta"]["settingsRevision"]
            or any(before["data"][field] != after["data"][field] for field in ("saved", "effective"))):
        raise RuntimeError("Rejected settings writes changed the saved revision or effective values")
    for kind, path, empty in (
        ("servers", "/servers/operations/import-met-file", rust_rest_conformance.EMPTY_SERVER_MET),
        ("nodes", "/kad/operations/import-nodes-file", rust_rest_conformance.EMPTY_KAD_NODES),
    ):
        request(kind + "Oversize", "POST", path, 413, body=bytes(8193),
                media_type="application/octet-stream", code="PAYLOAD_TOO_LARGE",
                message="request body exceeds the 8192-byte limit", reject_before_body=True)
        response = request(kind + "Empty", "POST", path, 200, body=empty,
                           media_type="application/octet-stream")
        if response["data"] != {"ok": True, "recordsRead": 0, "recordsAccepted": 0, "bootstrapOnly": False}:
            raise RuntimeError(f"{kind}: an empty discovery file reported unexpected records")
    return {"status": "passed", "cases": cases, "settingsUnchanged": True}


def require_download_id(row: dict[str, Any], *, hash_value: str) -> str:
    """Keep the allocated job identity separate from the protocol content hash."""
    job_id = row.get("id")
    if (not isinstance(job_id, str) or not re.fullmatch(r"[1-9][0-9]{0,18}", job_id)
            or int(job_id) > 9223372036854775807 or row.get("hash") != hash_value):
        raise RuntimeError(f"Download admission returned invalid job identity: {row}")
    return job_id


def require_download_action_result(response: dict[str, Any], job_id: str) -> str:
    """An admitted one-job action succeeds only when its exact item succeeds."""
    payload = response.get("raw_json")
    items = payload.get("data") if isinstance(payload, dict) else None
    if (response.get("status") != 207 or not isinstance(items, list) or len(items) != 1
            or not isinstance(items[0], dict) or items[0].get("id") != job_id
            or items[0].get("status") not in ("accepted", "unchanged")
            or items[0].get("httpStatus") not in (200, 202) or "error" in items[0]
            or (items[0]["status"] == "unchanged" and items[0]["httpStatus"] != 200)):
        raise RuntimeError(f"Download action did not succeed for job {job_id}: {response}")
    return items[0]["status"]


def kad_node_id_display(wire_hex: str) -> str:
    """Match NodeId Display: four little-endian CUInt128 words, in word order."""
    return "".join(f"{word:08x}" for word in struct.unpack("<4I", bytes.fromhex(wire_hex)))


def kad_contact_display_ids(snapshot: dict) -> list[str]:
    """Translate SQLite wire identities before comparing REST contact membership."""
    return sorted(kad_node_id_display(row[0]) for row in snapshot["contacts"])


def kad_database_snapshot(rust_repo: Path, database: Path) -> dict[str, object]:
    """Capture current-schema identity and routing evidence from one read-only transaction."""
    with closing(sqlite3.connect(database.resolve().as_uri() + "?mode=ro", uri=True)) as connection:
        with connection:
            connection.execute("BEGIN")
            if connection.execute("SELECT schema_id,schema_version FROM metadata_schema").fetchall() != [rust_metadata._schema_marker(rust_repo)]:
                raise RuntimeError("Kad evidence requires the selected current metadata schema")
            identity = connection.execute(
                "SELECT lower(hex(public_identity)) FROM local_identities WHERE identity_kind='kad-node-id'"
            ).fetchone()
            return {
                "identity": identity[0] if identity else None,
                "initialization": connection.execute(
                    "SELECT status FROM discovery_initialization WHERE domain='kad'").fetchone()[0],
                "revision": connection.execute("SELECT revision FROM kad_routing_revision WHERE id=1").fetchone()[0],
                "contacts": [[value.hex() if isinstance(value, bytes) else value for value in row]
                             for row in connection.execute("SELECT * FROM kad_routing_contacts ORDER BY node_id")],
            }


def kad_import_fault(database: Path, *, enabled: bool) -> None:
    """Make the owned routing transaction abort at its real revision update."""
    with closing(sqlite3.connect(database.resolve().as_uri() + "?mode=rw", uri=True)) as connection:
        with connection:
            connection.execute("BEGIN IMMEDIATE")
            if enabled:
                connection.execute("CREATE TRIGGER harness_kad_revision_failure BEFORE UPDATE ON kad_routing_revision "
                                   "BEGIN SELECT RAISE(ABORT, 'harness Kad revision failure'); END")
            else:
                connection.execute("DROP TRIGGER IF EXISTS harness_kad_revision_failure")


def prove_kad_import(*, request, rust_repo: Path, database: Path, url: str,
                     expected_node_id_wire_hex: str, document: dict) -> dict[str, object]:
    """Prove actual SQL failure rolls back the import before a successful retry."""
    route = "/kad/operations/import-nodes-url"
    before = kad_database_snapshot(rust_repo, database)
    cache_before = request("GET", "/api/v1/kad/nodes")["json"]["data"]
    try:
        kad_import_fault(database, enabled=True)
        response = request("POST", f"/api/v1{route}", expected=500, body={"url": url})
        payload = response["json"]
        if payload.get("error", {}).get("code") != "PERSISTENCE_FAILED":
            raise RuntimeError("Kad revision fault did not return PERSISTENCE_FAILED")
        schema = response_json_schema(openapi_operation_response(document, "POST", route, 500), route)
        validate_openapi_schema(document, schema, payload)
        if kad_database_snapshot(rust_repo, database) != before:
            raise RuntimeError("Failed Kad import changed durable identity/routing state")
        if request("GET", "/api/v1/kad/nodes")["json"]["data"] != cache_before:
            raise RuntimeError("Failed Kad import changed the live contact collection")
    finally:
        kad_import_fault(database, enabled=False)
    response = request("POST", f"/api/v1{route}", body={"url": url})
    schema = response_json_schema(openapi_operation_response(document, "POST", route, 200), route)
    validate_openapi_schema(document, schema, response["json"])
    if response["json"]["data"].get("imported") is not True:
        raise RuntimeError("Kad import retry did not import its local input")
    after = kad_database_snapshot(rust_repo, database)
    ids = [row[0] for row in after["contacts"]]
    cache = request("GET", "/api/v1/kad/nodes")["json"]["data"]
    if (ids != [expected_node_id_wire_hex] or after["initialization"] != "initialized"
            or after["revision"] <= before["revision"]
            or sorted(row["nodeId"] for row in cache["items"]) != kad_contact_display_ids(after)):
        raise RuntimeError("Kad import retry lacks one coherent unique durable/live contact")
    return {"route": route, "failure": {"status": 500, "code": "PERSISTENCE_FAILED",
            "routingSnapshotUnchanged": True, "liveContactsUnchanged": True},
            "retry": "passed", "nodeIdWireHex": expected_node_id_wire_hex,
            "nodeIdDisplay": kad_node_id_display(expected_node_id_wire_hex),
            "before": before, "after": after}


class KadPersistenceError(RuntimeError):
    """Carry bounded Kad failure evidence into the uploaded campaign report."""

    def __init__(self, stage: str, error: Exception | None, *, graceful: bool) -> None:
        self.evidence = {
            "status": "failed",
            "stage": stage,
            "errorKind": (
                "timeout" if isinstance(error, (TimeoutError, subprocess.TimeoutExpired))
                else "io" if isinstance(error, OSError)
                else "sqlite" if isinstance(error, sqlite3.Error)
                else "contract"
            ),
            "gracefulTeardown": graceful,
        }
        super().__init__("Kad persistence proof failed")


def run_kad_persistence_phase(*, executable: Path, rust_repo: Path, root: Path,
                              openapi_contract: Path) -> dict[str, object]:
    """Import, roll back, retry and reopen one local-only Kad profile."""
    from emule_test_harness.local_kad_peer import LocalKadPeer

    package = load_script_module("package_helpers_for_kad_contract", "smoke-rust-release-package.py")
    smoke = rust_rest_conformance.load_rest_smoke_module(openapi_contract)
    document = load_openapi_document(openapi_contract)
    report: dict[str, Any] = {"status": "failed", "networkMode": "loopback-direct-local-only",
                              "budgetSeconds": KAD_IMPORT_BUDGET_SECONDS}
    deadline = time.monotonic() + KAD_IMPORT_BUDGET_SECONDS
    root.mkdir(parents=True, exist_ok=False)
    profile = root / "profile"
    database = profile / rust_metadata.RUST_PROFILE_METADATA_FILE
    process = handle = fixture = None
    base_url = ""
    stage = "fixture-setup"
    failure: Exception | None = None

    def remaining():
        value = deadline - time.monotonic()
        if value <= 0:
            raise RuntimeError("Kad persistence phase exceeded its runtime budget")
        return value

    def request(method, path, *, expected=200, body=None):
        response = smoke.http_request(base_url, path, method=method, api_key=API_KEY, json_body=body,
                                      request_timeout_seconds=min(5.0, remaining()))
        if response["status"] != expected:
            raise RuntimeError(f"Kad phase {method} {path} expected {expected}: {response}")
        return {"status": response["status"], "json": response["raw_json"]}

    def ready():
        if process.poll() is not None:
            raise RuntimeError("Kad persistence daemon exited before readiness")
        return request("GET", "/api/v1/status")

    try:
        fixture = LocalKadPeer(REST_ADDR, {REST_ADDR})
        fixture.start()
        ports: set[int] = set()
        rest_port = package._available_unique_port(ports)
        base_url = f"http://127.0.0.1:{rest_port}"
        rust_client.write_rust_profile(
            profile,
            rust_repo=rust_repo,
            rest_addr=REST_ADDR,
            rest_port=rest_port,
            api_key=API_KEY,
            server_endpoint=f'127.0.0.1:{package._available_unique_port(ports)}',
            local_only_discovery=True,
            local_kad_seed=rust_client.kad_nodes.BootstrapContact(REST_ADDR, fixture.udp_port, fixture.tcp_port),
            settings={
                'network.kadEnabled': True,
                'network.p2p.bindIp': REST_ADDR,
                'network.p2p.tcpPort': package._available_unique_port(ports),
                'network.p2p.udpPort': package._available_unique_port(ports, socket_type=socket.SOCK_DGRAM),
                'network.nat.enabled': False,
                'security.obfuscationEnabled': False,
                'sharing.scanOnStartup': False,
                'network.connections.connectTimeoutSeconds': 10,
                'network.servers.reconnectIntervalSeconds': 60,
            },
        )
        stage = "initial-readiness"
        process, handle = package._start_daemon(executable, profile, root / "daemon.log")
        wait_until("Kad persistence REST readiness", remaining(), ready)
        stage = "network-start"
        request("POST", "/api/v1/kad/operations/stop")
        if request("GET", "/api/v1/kad")["json"]["data"]["running"]:
            raise RuntimeError("Kad import rollback proof requires a stopped runtime")
        # The existing runtime is created through server connect; the only
        # configured server and Kad bootstrap endpoint are loopback fixtures.
        request("POST", "/api/v1/servers/operations/connect")
        request("POST", "/api/v1/kad/operations/start")
        stage = "explicit-bootstrap"
        request("POST", "/api/v1/kad/operations/bootstrap",
                body={"address": REST_ADDR, "port": fixture.udp_port})

        def connected_local_peer():
            status = request("GET", "/api/v1/kad")["json"]["data"]
            evidence = fixture.evidence()
            return evidence if status.get("running") and int(evidence.get("routingReplies", 0)) > 0 else None

        stage = "routing-witness"
        report["localPeer"] = wait_until("real loopback Kad routing reply", remaining(), connected_local_peer)
        report["localPeer"]["nodeIdWireHex"] = fixture.node_id.hex()
        report["localPeer"]["nodeIdDisplay"] = kad_node_id_display(fixture.node_id.hex())
        stage = "stopped-baseline"
        request("POST", "/api/v1/kad/operations/stop")
        if not kad_database_snapshot(rust_repo, database)["identity"]:
            raise RuntimeError("Kad fault baseline requires its established runtime identity")
        stage = "import-and-rollback"
        report["import"] = prove_kad_import(
            request=request, rust_repo=rust_repo, database=database, url=fixture.nodes_url,
            expected_node_id_wire_hex=fixture.node_id.hex(), document=document)
        settled = kad_database_snapshot(rust_repo, database)
        if not settled["identity"] or not settled["contacts"]:
            raise RuntimeError("Kad stop did not retain its durable identity and local contact")
        stage = "shutdown-reopen"
        request("POST", "/api/v1/app/shutdown", body={"confirmShutdown": True})
        process.wait(timeout=min(20.0, remaining()))
        if process.returncode != 0:
            raise RuntimeError("Kad persistence daemon did not stop gracefully")
        handle.close()
        handle = None
        reopened = kad_database_snapshot(rust_repo, database)
        if (reopened["identity"] != settled["identity"] or reopened["initialization"] != settled["initialization"]
                or [row[:4] for row in reopened["contacts"]] != [row[:4] for row in settled["contacts"]]):
            raise RuntimeError("Kad durable identity/contact membership changed after graceful daemon exit")
        stage = "restart-retention"
        process, handle = package._start_daemon(executable, profile, root / "restart.log")
        wait_until("restarted Kad persistence REST readiness", remaining(), ready)
        restarted = kad_database_snapshot(rust_repo, database)
        if restarted != reopened:
            raise RuntimeError("Same-profile restart changed durable Kad identity or contacts")
        request("POST", "/api/v1/servers/operations/connect")
        request("POST", "/api/v1/kad/operations/stop")
        cached_ids = [row["nodeId"] for row in request("GET", "/api/v1/kad/nodes")["json"]["data"]["items"]]
        if sorted(cached_ids) != kad_contact_display_ids(reopened):
            raise RuntimeError("Same-profile restart did not retain Kad identity and contacts")
        if (profile / "nodes.dat").exists():
            raise RuntimeError("Kad runtime created a profile cache file outside SQLite")
        report["reopen"] = {"identityStable": True, "contactsStable": True, "afterRestart": restarted}
        report["status"] = "passed"
        stage = "cleanup"
    except Exception as error:
        failure = error
        report["error"] = f"{type(error).__name__}: {error}"
    finally:
        try:
            if database.is_file():
                kad_import_fault(database, enabled=False)
        except Exception as error:
            failure = failure or error
            report["status"] = "failed"
            report["faultCleanupError"] = str(error)
        try:
            if process is not None and process.poll() is None:
                http_json(base_url, "/api/v1/app/shutdown", api_key=API_KEY, method="POST",
                          body={"confirmShutdown": True}, timeout_seconds=5.0)
                process.wait(timeout=20.0)
            if process is not None and process.poll() != 0:
                raise RuntimeError("Kad persistence daemon did not stop gracefully")
            report["teardown"] = "graceful"
        except Exception as error:
            failure = failure or error
            report["status"] = "failed"
            report["teardown"] = f"forced: {error}"
            if process is not None:
                rust_client.stop_process_tree(process)
        finally:
            if handle is not None:
                handle.close()
            if fixture is not None:
                try:
                    fixture.close()
                except Exception as error:
                    failure = failure or error
                    report["status"] = "failed"
                    report["fixtureCleanupError"] = str(error)
        write_report(root / "report.json", report)
    if report["status"] != "passed":
        raise KadPersistenceError(stage, failure, graceful=report["teardown"] == "graceful")
    return report


def admit_category_download(*, port: int, api_key: str, deadline: float, hash_value: str, name: str,
                            category: str | None, evidence: dict[str, Any], openapi_contract: Path,
                            blank_size_link: bool = False) -> str:
    """Create one stopped job, retaining only closed admission facts for CI."""
    if blank_size_link:
        source = {"type": "ed2k-link", "link": f"ed2k://|file|{urllib.parse.quote(name, safe='')}||{hash_value}|/"}
    else:
        source = {"type": "content", "hash": hash_value, "name": name, "sizeBytes": 4096}
    body = {"source": source, "intent": "stopped"}
    if category is not None:
        body["category"] = category
    payload = json.dumps(body).encode("utf-8")
    headers = {"Content-Type": "application/json; charset=utf-8", "X-API-Key": api_key, "Connection": "close"}
    evidence["busyRefusals"] = 0
    retry_deadline = min(deadline, time.monotonic() + 1.0)

    def reject(reason: str) -> None:
        evidence["reason"] = reason
        raise RuntimeError(f"Category download admission failed: {reason}") from None

    def unique_fields(pairs):
        fields = dict(pairs)
        if len(fields) != len(pairs):
            reject("invalid-response")
        return fields

    # WHY: The shared smoke transport retries generic busy responses and socket errors.
    # A mutation can only be repeated after a confirmed precommit refusal.
    while True:
        remaining = (retry_deadline if evidence["busyRefusals"] else deadline) - time.monotonic()
        if remaining <= 0:
            reject("busy-exhausted" if evidence["busyRefusals"] else "phase-deadline")
        evidence.pop("httpStatus", None)
        try:
            with closing(http.client.HTTPConnection(REST_ADDR, port, timeout=min(5.0, remaining))) as connection:
                connection.request("POST", "/api/v1/downloads", payload, headers)
                with connection.getresponse() as response:
                    status = evidence["httpStatus"] = response.status
                    if status not in (201, 503):
                        reject("unexpected-status")
                    if response.headers.get_content_type() != "application/json":
                        reject("invalid-response")
                    document = json.load(response, object_pairs_hook=unique_fields)
                    location = response.getheader("Location")
        except (ValueError, RecursionError):
            reject("invalid-response")
        except TimeoutError:
            evidence["reason"] = "timeout"
            raise TimeoutError("Category download admission timed out") from None
        except (OSError, http.client.HTTPException):
            evidence["reason"] = "transport"
            raise OSError("Category download admission transport failed") from None
        if status == 201:
            break
        refusal = document.get("error") if isinstance(document, dict) else None
        code = refusal.get("code") if isinstance(refusal, dict) else None
        if code in ("PERSISTENCE_COMMITTED", "PERSISTENCE_UNAVAILABLE", "PERSISTENCE_CLOSING"):
            evidence["errorCode"] = code
            reject("unexpected-status")
        if (not isinstance(refusal, dict) or set(document) != {"error"} or location is not None
                or set(refusal) != {"code", "message", "details"} or not isinstance(refusal["message"], str)
                or code != "PERSISTENCE_BUSY" or refusal["details"] != {}):
            reject("unexpected-status")
        evidence["busyRefusals"] += 1
        if evidence["busyRefusals"] >= 20 or time.monotonic() + 0.05 >= retry_deadline:
            reject("busy-exhausted")
        time.sleep(0.05)

    row = document.get("data") if isinstance(document, dict) else None
    if not isinstance(row, dict):
        reject("invalid-response")
    if row.get("hash") != hash_value:
        reject("hash-mismatch")
    try:
        job_id = require_download_id(row, hash_value=hash_value)
    except RuntimeError:
        reject("invalid-id")
    if location != f"/api/v1/downloads/{job_id}":
        reject("location-mismatch")
    expected_size = None if blank_size_link else 4096
    if ("sizeBytes" not in row or row["sizeBytes"] != expected_size
            or (row.get("name"), row.get("category"), row.get("intent")) != (
                name, category.title() if category is not None else None, "stopped")):
        reject("fields-mismatch")
    validate_openapi_operation_response_payload("POST", "/downloads", 201, document, openapi_contract)
    evidence["reason"] = "created"
    return job_id


def _download_exchange(request, *, openapi_contract: Path, job_id: str):
    """Validate a single job's GET/PATCH calls without retrying ambiguous writes."""
    path = f"/api/v1/downloads/{job_id}"

    def exchange(method: str, status: int, body: dict[str, Any] | None = None) -> Any:
        # The write may already be durable even when the client loses its response.
        response = request(path, method=method, json_body=body, retry_transient=False)
        if response["status"] != status or (status == 204 and response["body_text"] != ""):
            raise RuntimeError(f"Download {method} expected HTTP {status} with the documented body")
        payload = response["raw_json"]
        validate_openapi_operation_response_payload(method, "/downloads/{id}", status, payload, openapi_contract)
        return payload

    return exchange


def check_category_rename(request, *, openapi_contract: Path, job_id: str, hash_value: str, reopened: bool) -> None:
    """Exercise a name-only edit on the stopped job in the surviving category."""
    exchange = _download_exchange(request, openapi_contract=openapi_contract, job_id=job_id)
    if not reopened:
        before = exchange("GET", 200)["data"]
        if before["id"] != job_id or before["name"] != "Beta.bin" or before["nameEditable"] is not True:
            raise RuntimeError("Expected the original editable category download")
        exchange("PATCH", 204, {"name": "NUL.txt", "expectedName": before["name"]})
        stale = exchange("PATCH", 409, {"name": "Stale.bin", "expectedName": before["name"]})
        if stale["error"]["code"] != "DOWNLOAD_CONFLICT":
            raise RuntimeError("Stale rename returned an unrelated conflict")
    row = exchange("GET", 200)["data"]
    if (row["nameEditable"] is not True or (row["id"], row["hash"], row["name"], row["sanitizedName"],
            row["intent"], row["state"], row["sizeBytes"], row["category"]) != (
                job_id, hash_value, "NUL.txt", "NUL_.txt", "stopped", "stopped", 4096, "Second-2")):
        raise RuntimeError("Guarded rename changed identity, state, category or filename projection")


def resolve_reopened_blank_link(request, *, openapi_contract: Path, job_id: str,
                                hash_value: str, name: str) -> dict[str, Any]:
    """Prove a stopped job keeps its identity through restart, size resolution and conflict."""
    exchange = _download_exchange(request, openapi_contract=openapi_contract, job_id=job_id)

    def check_size(expected: int | None) -> None:
        row = exchange("GET", 200)["data"]
        if ((row["id"], row["hash"], row["name"], row["category"], row["intent"], row["state"], row["sizeBytes"])
                != (job_id, hash_value, name, None, "stopped", "stopped", expected)):
            raise RuntimeError("Blank-size download changed identity, state or size")

    check_size(None)
    exchange("PATCH", 204, {"sizeBytes": 4096})
    check_size(4096)
    conflict = exchange("PATCH", 409, {"sizeBytes": 4097})
    if conflict["error"]["code"] != "DOWNLOAD_CONFLICT":
        raise RuntimeError("Contradictory size returned an unrelated conflict")
    check_size(4096)
    return {"jobId": job_id, "unknownAfterReopen": True, "resolvedBytes": 4096, "conflictRejected": True}


class CategoryPersistenceError(RuntimeError):
    """Carry closed category failure evidence into the uploaded campaign report."""

    def __init__(self, stage: str, error: Exception | None, *, graceful: bool,
                 filename_witness: dict[str, Any] | None = None,
                 admissions: list[dict[str, Any]] | None = None) -> None:
        self.evidence = {
            "status": "failed",
            "stage": stage,
            "errorKind": (
                "timeout" if isinstance(error, (TimeoutError, subprocess.TimeoutExpired))
                else "io" if isinstance(error, OSError)
                else "sqlite" if isinstance(error, sqlite3.Error)
                else "contract"
            ),
            "gracefulTeardown": graceful,
        }
        # HTTPError also inherits OSError. A numeric response code distinguishes
        # a rejected request from local I/O without retaining the URL or body.
        if isinstance(error, urllib.error.HTTPError) and 100 <= error.code <= 599:
            self.evidence["httpStatus"] = error.code
        if filename_witness is not None:
            self.evidence["reenabledFilenameFailure"] = filename_witness
        if admissions:
            self.evidence["downloadAdmissions"] = admissions
        super().__init__("Category persistence proof failed")


def run_category_persistence_phase(*, executable: Path, rust_repo: Path, root: Path,
                                   openapi_contract: Path) -> dict[str, object]:
    """Prove category assignment, job identity and complete sharing across restart."""
    package = load_script_module("package_helpers_for_category_contract", "smoke-rust-release-package.py")
    smoke = rust_rest_conformance.load_rest_smoke_module(openapi_contract)
    document = load_openapi_document(openapi_contract)
    root.mkdir(parents=True, exist_ok=False)
    profile = root / "profile"
    incoming = profile / "incoming"
    temp_override = profile / "category-temp"
    destination = profile / "category-destination"
    independent_root = profile / "independent-shared-root"
    for directory in (incoming, temp_override, destination, independent_root):
        directory.mkdir(parents=True, exist_ok=True)
    report: dict[str, Any] = {"status": "failed", "networkMode": "loopback-direct-local-only",
                              "budgetSeconds": CATEGORY_BUDGET_SECONDS}
    deadline = time.monotonic() + CATEGORY_BUDGET_SECONDS
    process = handle = None
    port = choose_loopback_port()
    base_url = f"http://{REST_ADDR}:{port}"
    database = profile / rust_metadata.RUST_PROFILE_METADATA_FILE

    def remaining() -> float:
        value = deadline - time.monotonic()
        if value <= 0:
            raise RuntimeError("Category persistence phase exceeded its runtime budget")
        return value

    def request(method: str, path: str, *, body: dict[str, Any] | None = None) -> Any:
        if method == "PATCH" and path.startswith("/api/v1/downloads/"):
            response = smoke.http_request(base_url, path, method=method, api_key=package.API_KEY,
                                          json_body=body, request_timeout_seconds=min(5.0, remaining()))
            if response["status"] != 204:
                raise RuntimeError(f"Download metadata patch expected 204: {response}")
            return None
        return http_json(base_url, path, api_key=package.API_KEY, method=method, body=body,
                         timeout_seconds=min(5.0, remaining()))["data"]

    def ready() -> object:
        if process is not None and process.poll() is not None:
            raise RuntimeError("Category persistence daemon exited before readiness")
        return request("GET", "/api/v1/status")

    def categories() -> list[dict[str, Any]]:
        return list(iter_categories(lambda path: validated_read("/api/v1" + path, "/categories")))

    def library_files() -> list[dict[str, Any]]:
        from emule_test_harness.rust_rest_contract import iter_library_files
        return list(iter_library_files(lambda path: http_json(base_url, "/api/v1" + path,
            api_key=package.API_KEY, timeout_seconds=min(5.0,remaining()))))

    def library_file_or_none(hash_value: str) -> dict[str, Any] | None:
        try:
            return request("GET", f"/api/v1/library/files/{hash_value}")
        except urllib.error.HTTPError as error:
            if error.code == 404:
                return None
            raise

    def reload_settled() -> object | None:
        directories = request("GET", "/api/v1/library/scan")
        progress = directories.get("reloadProgress")
        if (isinstance(progress, dict) and progress.get("running") is False
                and progress.get("pending") is False and directories.get("hashingCount") == 0):
            return progress
        return None

    def require_category(row: dict[str, Any], *, name: str,
                         temp_dir: str | None, destination_dir: str | None,
                         comment: str) -> None:
        expected = {"name": name, "tempDir": temp_dir,
                    "destinationDir": destination_dir, "comment": comment}
        if row != expected:
            raise RuntimeError(f"Category contract differs: expected {expected}, got {row}")

    def validated_read(path: str, contract_path: str, *, timeout: float = 5.0) -> dict[str, Any]:
        payload = http_json(base_url, path, api_key=package.API_KEY,
                            timeout_seconds=min(timeout, remaining()))
        schema = response_json_schema(openapi_operation_response(document, "GET", contract_path, 200),
                                      f"GET {contract_path} 200")
        validate_openapi_schema(document, schema, payload)
        return payload

    def require_invalid_download_cursor(path: str) -> None:
        response = smoke.http_request(base_url, path, method="GET", api_key=package.API_KEY,
                                      request_timeout_seconds=min(5.0, remaining()))
        payload = response["raw_json"]
        if response["status"] != 400:
            raise RuntimeError(f"Stale category cursor expected HTTP 400, got {response['status']}: {payload}")
        schema = response_json_schema(openapi_operation_response(document, "GET", "/downloads", 400),
                                      "GET /downloads 400")
        validate_openapi_schema(document, schema, payload)
        if payload["error"]["code"] != "INVALID_ARGUMENT":
            raise RuntimeError(f"Stale category cursor returned a different error: {payload}")

    def library_request(method: str, path: str, contract_path: str, status: int,
                    body: dict[str, Any] | None = None) -> Any:
        response = smoke.http_request(base_url, path, method=method, api_key=package.API_KEY,
                                      json_body=body, request_timeout_seconds=min(5.0, remaining()))
        if response["status"] != status:
            raise RuntimeError(f"Library contract expected HTTP {status}: {response}")
        if status == 204:
            if response.get("body_text") != "" or response.get("raw_json") is not None:
                raise RuntimeError("No-content library operation returned a body")
            return None
        payload = response["raw_json"]
        schema = response_json_schema(openapi_operation_response(document, method, contract_path, status),
                                      f"{method} {contract_path} {status}")
        validate_openapi_schema(document, schema, payload)
        return payload["data"]

    def sharing(enabled: bool, selected: list[str], expected: list[str]) -> None:
        rows = library_request("POST", "/api/v1/library/files/sharing", "/library/files/sharing", 207,
                               {"enabled": enabled, "hashes": selected})
        if [row["hash"] for row in rows] != selected or [row["status"] for row in rows] != expected:
            raise RuntimeError(f"Ordered sharing outcomes differ: {rows}")

    def sharing_flags(selected: list[str]) -> list[bool | None]:
        with closing(sqlite3.connect(database)) as connection:
            return [None if (row := connection.execute(
                "SELECT sharing_enabled FROM known_files WHERE ed2k_hash=?", (bytes.fromhex(value),)).fetchone()) is None
                else bool(row[0]) for value in selected]

    def upload_counts(hash_value: str) -> tuple[int, int]:
        with closing(sqlite3.connect(database.resolve().as_uri() + "?mode=ro", uri=True)) as connection:
            row = connection.execute(
                "SELECT all_time_upload_requests,all_time_upload_accepts FROM known_files WHERE ed2k_hash=?",
                (bytes.fromhex(hash_value),),
            ).fetchone()
        if row is None:
            raise RuntimeError("Upload accounting lost the known library hash")
        return int(row[0]), int(row[1])

    def live_upload_counts(hash_value: str) -> tuple[int, int]:
        row = library_file_or_none(hash_value)
        if row is None:
            raise RuntimeError("Live upload accounting lost the physical library entry")
        return int(row["lifetimeUploadRequests"]), int(row["lifetimeAcceptedUploads"])

    def upload_timestamps(hash_value: str) -> tuple[int | None, int | None]:
        with closing(sqlite3.connect(database.resolve().as_uri() + "?mode=ro", uri=True)) as connection:
            row = connection.execute(
                "SELECT last_upload_requested_at_s,last_uploaded_at_s FROM known_files WHERE ed2k_hash=?",
                (bytes.fromhex(hash_value),),
            ).fetchone()
        if row is None:
            raise RuntimeError("Upload timestamps lost the known library hash")
        return row[0], row[1]

    def require_upload_checkpoint(hash_value: str, expected: tuple[int, int]) -> tuple[int, int]:
        def settled() -> tuple[int, int] | None:
            current = upload_counts(hash_value)
            return current if current == expected else None
        return wait_until("upload accounting checkpoint", remaining(), settled)

    def require_file_tags(hash_value: str, names: list[str]) -> None:
        rows = library_request("GET", f"/api/v1/library/files/{hash_value}/tags",
                           "/library/files/{hash}/tags", 200)
        if rows != [{"name": name} for name in names]:
            raise RuntimeError(f"Durable library tag membership differs: {rows}")

    def download(job_id: str) -> dict[str, Any]:
        return request("GET", f"/api/v1/downloads/{job_id}")

    def assignments() -> list[object]:
        return [download(job_id).get("category") for job_id in job_ids]

    def add_download(hash_value: str, name: str, *, category: str | None = None,
                     blank_size_link: bool = False) -> str:
        evidence = {}
        report.setdefault("downloadAdmissions", []).append(evidence)
        return admit_category_download(port=port, api_key=package.API_KEY, deadline=deadline,
                                       hash_value=hash_value, name=name, category=category, evidence=evidence,
                                       openapi_contract=openapi_contract, blank_size_link=blank_size_link)

    def download_request(path: str, **options: Any) -> dict[str, Any]:
        return smoke.http_request(base_url, path, api_key=package.API_KEY,
                                  request_timeout_seconds=min(5.0, remaining()), **options)

    def download_action(operation: str, job_id: str) -> str:
        result = smoke.http_request(base_url, f"/api/v1/downloads/{operation}", method="POST",
                                    api_key=package.API_KEY, json_body={"ids": [job_id]},
                                    request_timeout_seconds=min(5.0, remaining()))
        return require_download_action_result(result, job_id)

    def download_page(path: str) -> list[dict[str, Any]]:
        result = http_json(base_url, path, api_key=package.API_KEY,
                           timeout_seconds=min(5.0, remaining()))
        rows, meta = result.get("data"), result.get("meta")
        if (not isinstance(rows, list) or not isinstance(meta, dict)
                or meta.get("hasMore") is not False or meta.get("nextCursor") is not None):
            raise RuntimeError(f"Small download page did not settle: {result}")
        return rows

    def durable_jobs() -> list[tuple[Any, ...]]:
        with closing(sqlite3.connect(database.resolve().as_uri() + "?mode=ro", uri=True)) as connection:
            if connection.execute("SELECT schema_id,schema_version FROM metadata_schema").fetchall() != [
                    rust_metadata._schema_marker(rust_repo)]:
                raise RuntimeError("Download evidence requires the selected current metadata schema")
            return connection.execute(
                "SELECT j.id,lower(hex(k.ed2k_hash)),c.name,j.intent,"
                "temp.display_path,storage.display_path,j.storage_directory_marker_id,"
                "j.storage_directory_identity FROM download_jobs j "
                "JOIN known_files k ON k.id=j.known_file_id "
                "LEFT JOIN categories c ON c.id=j.category_id "
                "LEFT JOIN local_paths temp ON temp.id=j.selected_temp_path_id "
                "LEFT JOIN local_paths storage ON storage.id=j.storage_path_id "
                "WHERE j.removed_at_s IS NULL ORDER BY j.id"
            ).fetchall()

    hashes = ("00112233445566778899aabbccddeeff", "102132435465768798a9babcbddceeff",
              "2031425364758697a8b9cadbecfd0e1f")
    job_ids: list[str] = []
    stage = "initial-readiness"
    failure = None
    try:
        ports = {port}
        server_endpoint = package._reserve_runtime_server_endpoint(ports, REST_ADDR)
        tcp_port = package._available_unique_port(ports)
        udp_port = package._available_unique_port(ports, socket_type=socket.SOCK_DGRAM)
        package._write_profile(
            profile, rust_repo=rust_repo, incoming=incoming, rest_port=port,
            ed2k_port=tcp_port, kad_port=udp_port, runtime_server_endpoint=server_endpoint,
            p2p_ip=REST_ADDR,
        )
        search_fixture = rust_metadata.seed_search_observation_fixture(rust_repo, database)
        process, handle = package._start_daemon(executable, profile, root / "daemon.log")
        wait_until("category REST readiness", remaining(), ready)
        stage = "limited-support-report"
        support = validated_read("/api/v1/diagnostics/support-report", "/diagnostics/support-report")["data"]
        encoded = json.dumps(support, ensure_ascii=False)
        if package.API_KEY in encoded or json.dumps(str(profile), ensure_ascii=False)[1:-1] in encoded:
            raise RuntimeError("Limited support report contains a private fixture value")
        # Retain proof of the selected schema and bounds without copying any operator data.
        report["supportReport"] = {"status": "passed", "schema": support["schema"],
                                   "records": len(support["recentLogs"]), "snapshot": support["snapshot"]}
        stage = "search-read-contract"
        session_path = f"/api/v1/searches/{search_fixture['sessionId']}"
        session_metadata = validated_read(session_path, "/searches/{searchId}")
        if session_metadata["data"]["resultCount"] != 1 or session_metadata["data"]["status"] != "completed":
            raise RuntimeError("Search metadata lost retained result cardinality or terminal state")
        if session_metadata["data"]["progress"] is not None:
            raise RuntimeError("Historical search invented filter evidence")
        summaries = validated_read(session_path + "/results?limit=1&sort=sources&order=desc", "/searches/{searchId}/results")
        if summaries["data"][0]["id"] != search_fixture["resultId"] or summaries["data"][0]["displayName"] != "Beta.bin":
            raise RuntimeError("Sorted result summary lost its permanent claim identity or selected name")
        selected = validated_read(session_path + "/results/" + search_fixture["resultId"], "/searches/{searchId}/results/{resultId}")
        if selected["data"] != summaries["data"][0] or selected["data"]["sizeBytes"] != search_fixture["sizeBytes"]:
            raise RuntimeError("Selected and paged result summaries disagree or lost the exact byte count")
        if selected["data"]["reportedSourceCounts"] != {"completeSources": 4, "partialSources": 5}:
            raise RuntimeError("Search summary did not project the paired source report")
        if selected["data"]["nameWarning"] is not None:
            raise RuntimeError("Uncorroborated search aliases raised a title warning")
        if selected["data"]["rating"] is not None:
            raise RuntimeError("Search summary assigned a rating to an unrated result")
        if (selected["data"]["aichHash"] != search_fixture["reportedAichHash"]
                or selected["data"]["fileType"] != "Pro"
                or selected["data"]["media"]["title"] != "Sample Title"):
            raise RuntimeError("Search summary changed the reported AICH candidate or classified media")
        observation_path = f"/api/v1/searches/{search_fixture['sessionId']}/results/{search_fixture['resultId']}/observations"
        observation_contract = "/searches/{searchId}/results/{resultId}/observations"
        first_observations = validated_read(observation_path + "?limit=1", observation_contract)
        first_observation = first_observations["data"][0]
        if (first_observation["rawName"] != "Alpha.bin" or first_observation["observationCount"] != 1
                or first_observation["sizeBytes"] != search_fixture["sizeBytes"]
                or first_observation["firstSeenAt"] != 20 or first_observation["sources"] != 7
                or first_observation["completeSources"] is not None or first_observation["aichHash"] is not None
                or first_observation["fileType"] is not None or first_observation["media"]["title"] is not None
                or first_observation["media"]["lengthSeconds"] is not None):
            raise RuntimeError("Observation page mixed global occurrences or invented reported values")
        observation_cursor = first_observations["meta"]["nextCursor"]
        if not first_observations["meta"]["hasMore"] or not observation_cursor:
            raise RuntimeError("Observation first page omitted its bounded continuation")
        second_observations = validated_read(observation_path + "?limit=1&cursor=" + observation_cursor, observation_contract)
        second_observation = second_observations["data"][0]
        if (second_observation["rawName"] != "Beta.bin" or second_observation["sources"] != 9
                or second_observation["sizeBytes"] != search_fixture["sizeBytes"]
                or second_observation["completeSources"] != 4 or second_observation["fileType"] != "pRo"
                or second_observation["media"]["title"] != "Sample Title"
                or second_observation["media"]["lengthSeconds"] != 0
                or second_observation["origin"] != "server" or second_observation["reporterEndpoint"] != "192.0.2.10:4661"
                or second_observation["aichHash"] != search_fixture["reportedAichHash"]
                or second_observations["meta"]["hasMore"]
                or second_observations["meta"]["nextCursor"] is not None):
            raise RuntimeError("Observation continuation changed reported values or session provenance")
        report["searchObservations"] = {"status": "passed", "pages": 2, "rows": 2, "sessionLocalCounts": True,
                                        "rawMetadataPresence": True, "canonicalAichHash": True}
        capture = smoke.http_request(base_url, "/api/v1/diagnostics/bundles", method="POST",
                                     api_key=package.API_KEY, json_body={"confirmCapture": True, "maxBytes": 4194304},
                                     request_timeout_seconds=min(5.0, remaining()))
        if capture["status"] != 200:
            raise RuntimeError(f"Diagnostic capture expected HTTP 200: {capture['status']}")
        bundle = capture["raw_json"]
        bundle_schema = response_json_schema(openapi_operation_response(document, "POST", "/diagnostics/bundles", 200),
                                             "diagnostic capture")
        validate_openapi_schema(document, bundle_schema, bundle)
        snapshot = next(item for item in bundle["operationalSnapshots"]["searches"]["items"]
                        if item["session"]["id"] == search_fixture["sessionId"])
        if snapshot["session"] != session_metadata["data"] or snapshot["results"]["items"] != summaries["data"]:
            raise RuntimeError("Diagnostic search snapshot disagrees with canonical metadata/results")
        report["searchDiagnosticCapture"] = {"status": "passed", "canonicalSummaries": True,
                                             "bundleSchema": bundle["schema"]}

        stage = "start-category-network"
        # WHY: allocation is owned by the bounded network scheduler. Start its
        # loopback-only runtime before asking this fixture to prove storage;
        # a fully disabled profile records intent without running that worker.
        request("POST", "/api/v1/servers/operations/connect")
        stage = "verify-fresh-categories"
        if categories():
            raise RuntimeError("Fresh profile exposed a synthetic category")

        stage = "create-category-with-directories"
        first = request("POST", "/api/v1/categories", body={
            "name": "Alpha", "tempDir": str(temp_override),
            "destinationDir": str(destination), "comment": "First category",
        })
        require_category(first, name="Alpha",
                         temp_dir=str(temp_override), destination_dir=str(destination),
                         comment="First category")
        stage = "create-category-with-defaults"
        second = request("POST", "/api/v1/categories", body={"name": "Second-2", "comment": "Keep"})
        require_category(second, name="Second-2",
                         temp_dir=None, destination_dir=None, comment="Keep")
        stage = "read-category-case-alias"
        require_category(request("GET", "/api/v1/categories/alpha"), name="Alpha",
                         temp_dir=str(temp_override), destination_dir=str(destination),
                         comment="First category")
        stage = "reject-duplicate-category"
        try:
            request("POST", "/api/v1/categories", body={"name": "ALPHA"})
        except urllib.error.HTTPError as error:
            payload = json.load(error)
            if error.code != 409 or payload.get("error", {}).get("code") != "CATEGORY_NAME_CONFLICT":
                raise RuntimeError(f"Category name collision returned {error.code}: {payload}") from error
        else:
            raise RuntimeError("ASCII case-insensitive duplicate category name was accepted")
        stage = "reject-invalid-category-names"
        for invalid_name in (" Alpha", "Alpha Beta", "Alpha.Beta", "Alpha_Beta", "-Alpha", "é", "Alpha\n", "A" * 65):
            try:
                request("POST", "/api/v1/categories", body={"name": invalid_name})
            except urllib.error.HTTPError as error:
                if error.code != 400:
                    raise RuntimeError(f"Invalid category name returned HTTP {error.code}") from error
            else:
                raise RuntimeError(f"Invalid category name was accepted: {invalid_name!r}")

        stage = "edit-category-comment"
        patched = request("PATCH", "/api/v1/categories/ALPHA", body={"comment": "Edited"})
        require_category(patched, name="Alpha",
                         temp_dir=str(temp_override), destination_dir=str(destination),
                         comment="Edited")
        stage = "clear-category-temp-directory"
        patched = request("PATCH", "/api/v1/categories/alpha", body={"tempDir": None})
        require_category(patched, name="Alpha",
                         temp_dir=None, destination_dir=str(destination), comment="Edited")
        stage = "restore-category-temp-directory"
        patched = request("PATCH", "/api/v1/categories/Alpha", body={"tempDir": str(temp_override)})
        require_category(patched, name="Alpha",
                         temp_dir=str(temp_override), destination_dir=str(destination), comment="Edited")

        stage = "create-download-with-category-directories"
        job_ids.append(add_download(hashes[0], "Alpha.bin", category="alpha"))
        stage = "create-download-with-category-defaults"
        job_ids.append(add_download(hashes[1], "Beta.bin", category="second-2"))
        stage = "create-download-without-category"
        job_ids.append(add_download(hashes[2], "Gamma.bin", blank_size_link=True))
        stage = "verify-download-identities"
        if len(set(job_ids)) != 3 or list(map(int, job_ids)) != sorted(map(int, job_ids)):
            raise RuntimeError("Distinct downloads did not receive ordered job IDs")
        stage = "verify-initial-category-assignments"
        if assignments() != ["Alpha", "Second-2", None]:
            raise RuntimeError("Download category assignment differs before deletion")
        stage = "filter-downloads-by-category"
        filtered = download_page("/api/v1/downloads?view=all&category=ALPHA")
        if [row["id"] for row in filtered] != [job_ids[0]] or filtered[0]["hash"] != hashes[0]:
            raise RuntimeError("Case-insensitive category filter did not select the assigned job")
        stage = "verify-download-order"
        all_rows = download_page("/api/v1/downloads?view=all&limit=3")
        if [row["id"] for row in all_rows] != list(reversed(job_ids)):
            raise RuntimeError("Thin download page did not retain descending job identity")
        stage = "verify-snapshot-download-counts"
        counts = request("GET", "/api/v1/snapshot")["downloads"]
        if counts != {"unfinished": 3, "completed": 0}:
            raise RuntimeError(f"Download snapshot counts differ: {counts}")
        stage = "read-first-download-page"
        first_page = validated_read("/api/v1/downloads?view=all&limit=1", "/downloads")
        if ([row["id"] for row in first_page["data"]] != [job_ids[2]]
                or first_page["meta"]["hasMore"] is not True or not first_page["meta"]["nextCursor"]):
            raise RuntimeError("First bounded download page did not expose its continuation")
        query = urllib.parse.urlencode({"view": "all", "limit": 1,
                                        "cursor": first_page["meta"]["nextCursor"]})
        stage = "continue-download-page"
        second_page = validated_read(f"/api/v1/downloads?{query}", "/downloads")
        if [row["id"] for row in second_page["data"]] != [job_ids[1]]:
            raise RuntimeError("Download cursor repeated or skipped the next job")
        stage = "read-stopped-download-detail"
        validated_read(f"/api/v1/downloads/{job_ids[0]}", "/downloads/{id}")
        for resource in ("parts", "sources", "comments"):
            stage = f"read-stopped-download-{resource}"
            payload = validated_read(f"/api/v1/downloads/{job_ids[0]}/{resource}",
                                     f"/downloads/{{id}}/{resource}")
            expected = [{"index": 0, "start": 0, "end": 4095, "sizeBytes": 4096,
                         "presentBytes": 0, "complete": False, "corrupted": False}] if resource == "parts" else []
            if payload["data"] != expected:
                raise RuntimeError(f"Stopped unallocated download returned unexpected {resource}: {payload}")
        report["downloadReadContracts"] = {"detail": "passed", "cursor": "passed",
                                           "parts": "passed", "sources": "passed", "comments": "passed"}
        stage = "rename-stopped-category-download"
        check_category_rename(download_request, openapi_contract=openapi_contract,
                              job_id=job_ids[1], hash_value=hashes[1], reopened=False)
        stage = "source-less-storage-and-assignment"
        if download_action("start", job_ids[0]) != "accepted":
            raise RuntimeError("Stopped download was not started")
        # Explicit start reserves a stable pathname/UUID in SQLite. Only useful
        # source selection may materialize it and acquire filesystem identity.
        # The real-peer phase owns materialized UUID/category storage proof.
        started_row = durable_jobs()[0]
        marker = started_row[6]
        storage_path = Path(started_row[5]) if started_row[5] is not None else None
        if (started_row[3] != "started" or marker is None or str(uuid.UUID(marker)) != marker
                or started_row[4] != str(temp_override) or storage_path is None
                or storage_path.parent.resolve() != temp_override.resolve()
                or storage_path.name != f"{job_ids[0]}-{marker}"
                or started_row[7] is not None or storage_path.exists()):
            raise RuntimeError("Source-less start lost its reserved plan or materialized storage")
        if download_action("stop", job_ids[0]) != "accepted":
            raise RuntimeError("Started download was not stopped")
        stage = "assign-download-category"
        request("PATCH", f"/api/v1/downloads/{job_ids[2]}", body={"category": "ALPHA"})
        if assignments() != ["Alpha", "Second-2", "Alpha"]:
            raise RuntimeError("Download category patch did not return canonical saved spelling")
        stage = "read-first-category-download-page"
        category_page_path = "/api/v1/downloads?view=all&category=alpha&limit=1"
        first_category_page = validated_read(
            "/api/v1/downloads?view=all&category=ALPHA&limit=1", "/downloads"
        )
        category_cursor = first_category_page["meta"]["nextCursor"]
        if (not category_cursor or not first_category_page["meta"]["hasMore"]
                or [row["id"] for row in first_category_page["data"]] != [job_ids[2]]):
            raise RuntimeError("Filtered download page did not return its continuation")
        category_continuation = category_page_path + "&" + urllib.parse.urlencode({"cursor": category_cursor})
        stage = "continue-category-download-page"
        next_category_page = validated_read(category_continuation, "/downloads")
        if [row["id"] for row in next_category_page["data"]] != [job_ids[0]]:
            raise RuntimeError("Category continuation did not accept an ASCII case alias")
        stage = "clear-download-category"
        request("PATCH", f"/api/v1/downloads/{job_ids[2]}", body={"category": None})
        if assignments() != ["Alpha", "Second-2", None]:
            raise RuntimeError("Null download category patch did not clear assignment")

        stage = "share-and-upload-contract"
        category_only = destination / "CategoryOnly.txt"
        category_only_bytes = b"category-only complete share\n"
        duplicate_name = "DuplicateCopy.txt"
        # Use incompressible synthetic data so the paced wire probe below sends
        # one full-size packet across multiple socket writes.
        duplicate_bytes = hashlib.shake_256(b"same complete content in two eligible roots").digest(4096)
        category_copy = destination / duplicate_name
        independent_copy = independent_root / duplicate_name
        category_only.write_bytes(category_only_bytes)
        category_copy.write_bytes(duplicate_bytes)
        independent_copy.write_bytes(duplicate_bytes)
        request("POST", "/api/v1/library/scan")
        wait_until("category root reload", remaining(), reload_settled)

        def category_shares_ready() -> tuple[dict[str, Any], dict[str, Any]] | None:
            rows = library_files()
            try:
                only = rust_local_ed2k.require_library_file(rows, category_only.name)
                duplicate = rust_local_ed2k.require_library_file(rows, duplicate_name)
            except RuntimeError:
                return None
            if all(row["present"] is True for row in (only, duplicate)):
                return only, duplicate
            return None

        only_row, duplicate_row = wait_until("category complete shares", remaining(), category_shares_ready)
        only_hash, duplicate_hash = only_row["hash"], duplicate_row["hash"]
        initial_copies = library_request("GET", f"/api/v1/library/files/{duplicate_hash}/locations",
                                         "/library/files/{hash}/locations", 200)
        if (only_hash == duplicate_hash or len(initial_copies) != 1 or initial_copies[0]["path"] is None
                or not Path(initial_copies[0]["path"]).samefile(category_copy)):
            raise RuntimeError("Category root did not own the initial complete shares")
        library_request("POST", "/api/v1/library/tags", "/library/tags", 201, {"name": "Rotate"})
        library_request("GET", "/api/v1/library/tags/rotate", "/library/tags/{tagName}", 200)
        if library_request("GET", "/api/v1/library/tags", "/library/tags", 200) != [{"name": "Rotate"}]:
            raise RuntimeError("Created tag did not appear in the name collection")
        missing_hash = "ff" * 16
        tag_hashes = [only_hash, missing_hash, duplicate_hash]
        stage = "persistence-class-latency"
        latency: dict[str, Any] = {"status": "failed"}
        report["persistenceClassLatency"] = latency
        outcomes = prove_persistence_class_latency(
            database=database,
            read_diagnostics=lambda: validated_read("/api/v1/diagnostics", "/diagnostics", timeout=1.0)["data"],
            require_ready=lambda: verify_listener_receipt(profile, base_url),
            bulk=lambda: library_request("POST", "/api/v1/library/files/tags/add", "/library/files/tags/add",
                                         207, {"tag": "rotate", "hashes": tag_hashes}),
            operator=lambda: library_request("POST", "/api/v1/library/tags", "/library/tags",
                                             201, {"name": "Probe"}),
            evidence=latency,
        )
        library_request("DELETE", "/api/v1/library/tags/probe", "/library/tags/{tagName}", 204)
        if ([row["hash"] for row in outcomes] != tag_hashes
                or [row["status"] for row in outcomes] != ["accepted", "failed", "accepted"]
                or outcomes[1]["httpStatus"] != 404):
            raise RuntimeError(f"Ordered per-hash tag outcomes differ: {outcomes}")
        require_file_tags(only_hash, ["Rotate"])
        require_file_tags(duplicate_hash, ["Rotate"])
        latency["status"] = "passed"
        stage = "library-root-watch-contract"
        root_collection = "/api/v1/library/roots"
        created_root = library_request("POST", root_collection, "/library/roots", 201,
                                       {"path": str(independent_root), "watchEnabled": False})
        root_id = created_root["id"]
        root_path = f"{root_collection}/{root_id}"
        root_item_contract = "/library/roots/{id}"
        root_rows = library_request("GET", root_collection, "/library/roots", 200)
        for operation, row in (
            ("create", created_root),
            ("get", library_request("GET", root_path, root_item_contract, 200)),
            ("list", next((value for value in root_rows if value["id"] == root_id), None)),
            ("patch", library_request("PATCH", root_path, root_item_contract, 200, {"watchEnabled": False})),
        ):
            if row is None or row["id"] != root_id or row["watchEnabled"] is not False or row["watchState"] != "disabled":
                raise RuntimeError(f"Library root {operation} did not preserve disabled watch policy and coverage")
        report["libraryRootWatchState"] = {"state": "disabled", "operations": ["create", "get", "list", "patch"]}

        stage = "share-and-upload-contract"
        request("POST", "/api/v1/library/scan")
        wait_until("independent root reload", remaining(), reload_settled)
        if independent_copy.read_bytes() != duplicate_bytes:
            raise RuntimeError("Independent complete copy changed before category deletion")
        locations = library_request("GET", f"/api/v1/library/files/{duplicate_hash}/locations",
                                    "/library/files/{hash}/locations", 200)
        # WHY: Windows may return extended-length paths. Compare file identity,
        # preserving those native paths rather than interpreting their spelling.
        if (len(locations) != 2 or not all(row["present"] is True for row in locations)
                or not all(any(row["path"] is not None and Path(row["path"]).samefile(expected) for row in locations)
                           for expected in (category_copy, independent_copy))):
            raise RuntimeError(f"Library locations did not retain both current copies: {locations!r}; "
                               f"expected paths: {[str(category_copy.resolve()), str(independent_copy.resolve())]!r}")

        # Both physical copies are eligible here. Keep one connection and its
        # cached complete reader across REST rotation; a fresh request must fail.
        counts_before = upload_counts(duplicate_hash)
        timestamps_before = upload_timestamps(duplicate_hash)
        if timestamps_before != (None, None):
            raise RuntimeError("A never-uploaded fixture fabricated an upload timestamp")
        upload_started_at = int(time.time())
        peer = Ed2kFilePeerObserver(REST_ADDR, tcp_port, min(5.0, remaining()))
        with peer:
            if not peer.filename_available(duplicate_hash) or not peer.start_upload(duplicate_hash):
                raise RuntimeError("Enabled complete content was not admitted to the local peer")
            if peer.request_range(duplicate_hash, 0, 10) != duplicate_bytes[:10]:
                raise RuntimeError("Local peer received different verified bytes")
            if peer.request_range(duplicate_hash, 10, 20) != duplicate_bytes[10:20]:
                raise RuntimeError("Second request in one upload stint returned different bytes")
            if (counts := live_upload_counts(duplicate_hash)) != (counts_before[0] + 2, counts_before[1] + 1):
                raise RuntimeError("Multiple payload requests did not count as one accepted upload stint")
            sharing(False, [duplicate_hash], ["accepted"])
            if peer.request_range(duplicate_hash, 20, 30) is not None:
                raise RuntimeError("Disabled hash reused a complete reader on the established connection")
            if (counts := live_upload_counts(duplicate_hash)) != (counts_before[0] + 3, counts_before[1] + 1):
                raise RuntimeError("Refused demand changed the accepted-stint count")
            sharing(True, [duplicate_hash], ["accepted"])
            if not peer.start_upload(duplicate_hash) or peer.request_range(duplicate_hash, 30, 40) != duplicate_bytes[30:40]:
                raise RuntimeError("Re-enabled content did not resume the established peer")
            if (counts := live_upload_counts(duplicate_hash)) != (counts_before[0] + 4, counts_before[1] + 1):
                raise RuntimeError("Re-enable duplicated acceptance within the same upload stint")
            sharing_wire = list(peer.transcript)
        require_upload_checkpoint(duplicate_hash, (counts_before[0] + 4, counts_before[1] + 1))
        first_timestamps = upload_timestamps(duplicate_hash)
        if not all(value is not None and upload_started_at <= value <= int(time.time()) for value in first_timestamps):
            raise RuntimeError("Upload request/actual-upload timestamps are not Unix seconds")

        stage = "delete-assigned-category"
        request("DELETE", "/api/v1/categories/ALPHA")
        if assignments() != [None, "Second-2", None]:
            raise RuntimeError("Category deletion did not clear only matching assignments")
        stage = "verify-deleted-category-cursor"
        if validated_read(category_page_path, "/downloads")["data"]:
            raise RuntimeError("Missing category first page returned unrelated downloads")
        require_invalid_download_cursor(category_continuation)

        def category_share_withdrawal() -> dict[str, Any] | None:
            only = library_file_or_none(only_hash)
            survivor = library_file_or_none(duplicate_hash)
            copies = library_request("GET", f"/api/v1/library/files/{duplicate_hash}/locations",
                                    "/library/files/{hash}/locations", 200)
            if (only is not None and only["present"] is False and survivor is not None and survivor["present"] is True
                    and any(row["present"] and row["path"] is not None
                            and Path(row["path"]).samefile(independent_copy) for row in copies)
                    and len(library_files()) == 1):
                return survivor
            return None

        stage = "wait-for-category-share-withdrawal"
        wait_until("category share withdrawal and independent copy", remaining(), category_share_withdrawal)
        stage = "verify-copyless-library-metadata"
        library_request("PATCH", f"/api/v1/library/files/{only_hash}", "/library/files/{hash}", 204,
                        {"uploadPriority": "release", "comment": "Retained local note", "rating": 4})
        local_metadata = library_request("GET", f"/api/v1/library/files/{only_hash}", "/library/files/{hash}", 200)
        if (local_metadata["present"] is not False or local_metadata["uploadPriority"] != "release"
                or local_metadata["comment"] != "Retained local note" or local_metadata["rating"] != 4):
            raise RuntimeError("Copyless library hash did not retain its explicit user metadata")
        if (category_only.read_bytes(), category_copy.read_bytes(), independent_copy.read_bytes()) != (
            category_only_bytes, duplicate_bytes, duplicate_bytes
        ):
            raise RuntimeError("Category deletion changed complete-share files")
        require_file_tags(only_hash, ["Rotate"])
        require_file_tags(duplicate_hash, ["Rotate"])
        selected_sharing = [only_hash, missing_hash, duplicate_hash]
        sharing(False, selected_sharing, ["accepted", "failed", "accepted"])
        sharing(False, selected_sharing, ["unchanged", "failed", "unchanged"])
        if sharing_flags(selected_sharing) != [False, None, False]:
            raise RuntimeError("Sharing mutations changed unknown or durable hash policy unexpectedly")
        # A refused-only connection owns no upload session. Its demand must
        # reach SQLite through final drain even without a session-release flush.
        with Ed2kFilePeerObserver(REST_ADDR, tcp_port, min(5.0, remaining())) as refused_peer:
            if refused_peer.request_range(duplicate_hash, 0, 10) is not None:
                raise RuntimeError("Disabled content admitted refused-only shutdown fixture")
        if live_upload_counts(duplicate_hash) != (counts_before[0] + 5, counts_before[1] + 1):
            raise RuntimeError("Refused-only demand was absent from live accounting")
        stage = "request-shutdown-before-category-reopen"
        request("POST", "/api/v1/app/shutdown", body={"confirmShutdown": True})
        stage = "wait-for-shutdown-before-category-reopen"
        process.wait(timeout=min(20.0, remaining()))
        if process.returncode != 0:
            raise RuntimeError("Category persistence daemon did not stop gracefully")
        handle.close()
        handle = None
        stage = "launch-category-reopen"
        process, handle = package._start_daemon(executable, profile, root / "restart.log")
        stage = "wait-for-category-reopen-readiness"
        wait_until("restarted category REST readiness", remaining(), ready)
        stage = "verify-shutdown-upload-accounting"
        if upload_counts(duplicate_hash) != (counts_before[0] + 5, counts_before[1] + 1):
            raise RuntimeError("Clean shutdown did not persist refused-only demand")
        stage = "reconnect-and-scan-after-category-reopen"
        request("POST", "/api/v1/servers/operations/connect")
        request("POST", "/api/v1/library/scan")
        stage = "wait-for-category-reopen-scan"
        wait_until("restarted category root reload", remaining(), reload_settled)
        stage = "verify-durable-category-assignments"
        surviving = categories()
        if len(surviving) != 1:
            raise RuntimeError("Surviving category membership changed on profile reopen")
        require_category(surviving[0], name="Second-2",
                         temp_dir=None, destination_dir=None, comment="Keep")
        if assignments() != [None, "Second-2", None]:
            raise RuntimeError("Download assignments changed on profile reopen")
        rows = durable_jobs()
        if ([(str(row[0]), row[1], row[2]) for row in rows]
                != list(zip(job_ids, hashes, (None, "Second-2", None)))
                or rows[0][4:8] != started_row[4:8]):
            raise RuntimeError("Job identity, selective category clearing or storage changed on reopen")
        stage = "verify-reopened-category-rename"
        check_category_rename(download_request, openapi_contract=openapi_contract,
                              job_id=job_ids[1], hash_value=hashes[1], reopened=True)
        report["guardedRename"] = {"jobId": job_ids[1], "staleRejected": True, "retainedAfterReopen": True}
        stage = "resolve-reopened-blank-size-link"
        report["blankSizeLink"] = resolve_reopened_blank_link(
            download_request, openapi_contract=openapi_contract, job_id=job_ids[2],
            hash_value=hashes[2], name="Gamma.bin",
        )
        stage = "verify-category-recreation-and-cursor"
        recreated = request("POST", "/api/v1/categories", body={"name": "ALPHA"})
        require_category(recreated, name="ALPHA", temp_dir=None, destination_dir=None, comment="")
        if assignments() != [None, "Second-2", None]:
            raise RuntimeError("Reusing a deleted name changed transfer assignments")
        request("PATCH", f"/api/v1/downloads/{job_ids[2]}", body={"category": "ALPHA"})
        fresh_category_page = validated_read(category_page_path, "/downloads")
        if [row["id"] for row in fresh_category_page["data"]] != [job_ids[2]]:
            raise RuntimeError("Recreated category first page hid a newly assigned download")
        require_invalid_download_cursor(category_continuation)
        request("PATCH", f"/api/v1/downloads/{job_ids[2]}", body={"category": None})
        report["downloadReadContracts"]["categoryCursorLifetime"] = "passed"
        stage = "verify-reopened-sharing-policy"
        if sharing_flags(selected_sharing) != [False, None, False]:
            raise RuntimeError("Sharing policy changed across profile reopen or hydration")
        unavailable_counts_before = upload_counts(only_hash)
        stage = "connect-reopened-upload-peer"
        peer = Ed2kFilePeerObserver(REST_ADDR, tcp_port, min(5.0, remaining()))
        with peer:
            # This retained hash has no copy under a current root after reopen.
            # Demand must still checkpoint without fabricating serving authority.
            stage = "probe-unavailable-upload-range-after-reopen"
            if peer.request_range(only_hash, 0, 10) is not None:
                raise RuntimeError("Unavailable content gained payload authority from demand")
            # An unavailable file gets no standalone filename reply in stock.
            stage = "probe-disabled-file-status-after-reopen"
            if peer.file_status_available(duplicate_hash):
                raise RuntimeError("Restarted disabled hash reported file status as available")
            stage = "probe-disabled-upload-range-after-reopen"
            if peer.request_range(duplicate_hash, 0, 10) is not None:
                raise RuntimeError("Restarted disabled hash accepted a new peer request")
            stage = "verify-refused-upload-timestamp-after-reopen"
            if upload_timestamps(duplicate_hash)[1] != first_timestamps[1]:
                raise RuntimeError("A refused post-restart request changed last actual upload time")
            stage = "restore-sharing-after-reopen"
            sharing(True, [only_hash, duplicate_hash], ["accepted", "accepted"])
            stage = "probe-reenabled-filename-after-reopen"
            try:
                if not peer.filename_available(duplicate_hash):
                    raise RuntimeError("Re-enabled hash was not visible to the new peer")
            except Exception:
                # Keep the first wire probe immediate. Collect bounded evidence
                # only on failure, without putting fixture paths in the report.
                witness: dict[str, Any] = {}
                report["reenabledFilenameFailure"] = witness
                try:
                    witness["independentBytesMatch"] = independent_copy.read_bytes() == duplicate_bytes
                    row = library_file_or_none(duplicate_hash)
                    witness["libraryPresent"] = row["present"] if row is not None else None
                    witness["sharingEnabled"] = row["sharingEnabled"] if row is not None else None
                    locations = library_request("GET", f"/api/v1/library/files/{duplicate_hash}/locations",
                                                "/library/files/{hash}/locations", 200)
                    witness["independentLocationPresent"] = any(
                        location["present"] and location["path"] is not None
                        and Path(location["path"]).samefile(independent_copy)
                        for location in locations
                    )
                    witness["reloadSettled"] = bool(reload_settled())
                except Exception as evidence_error:
                    witness["collectionError"] = type(evidence_error).__name__
                raise
            stage = "probe-reenabled-upload-grant-after-reopen"
            try:
                if not peer.start_upload(duplicate_hash):
                    raise RuntimeError("Re-enabled hash did not admit the new peer's upload")
            except Exception:
                witness = {"wire": [{key: frame[key] for key in ("direction", "protocolMarker", "opcode")}
                                    for frame in peer.transcript[-16:]]}
                report["reenabledUploadGrantFailure"] = witness
                try:
                    witness["sharingEnabled"] = sharing_flags([duplicate_hash])[0]
                    active = request("GET", "/api/v1/uploads")
                    queued = request("GET", "/api/v1/upload-queue")
                    witness["activeFileRows"] = sum(row.get("requestedFileHash") == duplicate_hash for row in active)
                    witness["queuedFileRows"] = sum(row.get("requestedFileHash") == duplicate_hash for row in queued)
                    witness["uploadCounts"] = list(live_upload_counts(duplicate_hash))
                except Exception as evidence_error:
                    witness["collectionError"] = type(evidence_error).__name__
                raise
            stage = "probe-reenabled-upload-payload-after-reopen"
            if peer.request_range(duplicate_hash, 0, 10) != duplicate_bytes[:10]:
                raise RuntimeError("Re-enabled restarted hash returned different bytes")
            sharing_wire.extend(peer.transcript)
        stage = "checkpoint-post-reopen-upload-demand"
        counts_after = require_upload_checkpoint(duplicate_hash, (counts_before[0] + 7, counts_before[1] + 2))
        require_upload_checkpoint(only_hash, (unavailable_counts_before[0] + 1, unavailable_counts_before[1]))
        stage = "verify-durable-upload-timestamps"
        final_timestamps = upload_timestamps(duplicate_hash)
        if not all(value is not None and first_timestamps[index] <= value <= int(time.time()) for index, value in enumerate(final_timestamps)):
            raise RuntimeError("Upload timestamps did not persist and advance across reopen")
        report["uploadTimestamps"] = {"before": list(timestamps_before), "firstCheckpoint": list(first_timestamps),
            "afterRestart": list(final_timestamps), "unixSeconds": True, "refusedRequestRetainsLastUpload": True}
        report["uploadAccounting"] = {"before": list(counts_before), "after": list(counts_after),
            "multiplePacketsOneAcceptedStint": True, "refusedDemandCounted": True,
            "reEnableKeepsSameStint": True, "newSessionAfterRestart": True}
        report["uploadAccounting"]["refusedOnlyDemandFlushedOnShutdown"] = True
        report["uploadAccounting"]["unavailableHashDemandCheckpointed"] = True
        report["librarySharing"] = {"orderedMixedOutcomes": True, "idempotentWrites": True,
            "hashPolicyAcrossCopies": True, "tagsAndFilesPreserved": True, "unknownHashNotCreated": True,
            "persistedAcrossReopen": True, "cachedReaderRefusedOnNewRequest": True,
            "restartHydrationRefusedNewRequest": True, "reEnabledRequestsSucceeded": True,
            "wireTranscript": sharing_wire}
        stage = "restored-library-and-storage"
        wait_until("restarted independent complete share", remaining(), category_share_withdrawal)
        reopened_metadata = library_request("GET", f"/api/v1/library/files/{only_hash}", "/library/files/{hash}", 200)
        if any(reopened_metadata[key] != local_metadata[key] for key in ("uploadPriority", "comment", "rating")):
            raise RuntimeError("Explicit hash metadata changed across profile reopen")
        if (category_only.read_bytes(), category_copy.read_bytes(), independent_copy.read_bytes()) != (
            category_only_bytes, duplicate_bytes, duplicate_bytes
        ):
            raise RuntimeError("Category restart changed complete-share files")
        require_file_tags(only_hash, ["Rotate"])
        require_file_tags(duplicate_hash, ["Rotate"])
        for expected in ("accepted", "unchanged"):
            removed = library_request("POST", "/api/v1/library/files/tags/remove", "/library/files/tags/remove", 207,
                                  {"tag": "ROTATE", "hashes": [only_hash]})
            if removed[0]["status"] != expected:
                raise RuntimeError(f"Tag removal idempotence differs: {removed}")
        require_file_tags(only_hash, [])
        library_request("DELETE", "/api/v1/library/tags/rotate", "/library/tags/{tagName}", 204)
        require_file_tags(duplicate_hash, [])
        library_request("POST", "/api/v1/library/tags", "/library/tags", 201, {"name": "ROTATE"})
        require_file_tags(duplicate_hash, [])
        report["libraryTags"] = {"orderedMixedOutcomes": True, "unavailableContentRetained": True,
                                 "persistedAcrossReopen": True, "idempotentRemoval": True,
                                 "deletionClearedAssignments": True, "recreatedNameHasNoAssignments": True}
        report["categoryNames"] = {"deleted": "Alpha", "survivor": "Second-2", "recreated": "ALPHA"}
        report["assignmentsAfterReopen"] = [None, "Second-2", None]
        report["downloadIds"] = job_ids
        if storage_path.exists():
            raise RuntimeError("Source-less storage materialized during category/restart proof")
        report["storage"] = {"jobId": job_ids[0], "path": str(storage_path), "markerId": marker,
                             "materialized": False, "sourceLessStartPreserved": True,
                             "persistedAcrossReopen": True}
        report["sharing"] = {"withdrawnHash": only_hash, "survivingHash": duplicate_hash,
                             "categoryOnlyWithdrawn": True, "libraryMetadataRetained": True, "independentCompleteCopyRetained": True,
                             "fixtureBytesUnchanged": True}

        stage = "sqlite-writer-contention"
        contention: dict[str, Any] = {"status": "running"}
        report["sqliteWriterContention"] = contention
        snapshot = validated_read("/api/v1/settings", "/settings")
        settings = request("PATCH", "/api/v1/settings", body=settings_patch(
            snapshot, set_values={"transfers": {"uploadLimitBytesPerSecond": WRITER_CONTENTION_UPLOAD_RATE}},
        ))
        if settings["effective"]["transfers"]["uploadLimitBytesPerSecond"] != WRITER_CONTENTION_UPLOAD_RATE:
            raise RuntimeError("Writer contention probe requires the bounded upload cap")

        def read_friends() -> set[str]:
            rows = http_json(base_url, "/api/v1/friends", api_key=package.API_KEY,
                             timeout_seconds=min(1.0, remaining()))["data"]["items"]
            return {row["userHash"].lower() for row in rows}

        def add_friend_once(user_hash: str) -> tuple[int, dict[str, Any]]:
            try:
                response = http_json(base_url, "/api/v1/friends", api_key=package.API_KEY,
                                     method="POST", body={"userHash": user_hash, "name": "Writer contention"},
                                     timeout_seconds=min(8.0, remaining()))
            except urllib.error.HTTPError as error:
                with closing(error):
                    return error.code, json.load(error)
            return 200, response

        def read_unrelated_app() -> None:
            # The dashboard status includes durable counts and can legitimately
            # wait behind SQLite work. App lifecycle is independent of that work.
            response = http_json(base_url, "/api/v1/app", api_key=package.API_KEY,
                                 timeout_seconds=min(1.0, remaining()))
            schema = response_json_schema(openapi_operation_response(document, "GET", "/app", 200),
                                          "GET /app 200")
            validate_openapi_schema(document, schema, response)

        with Ed2kFilePeerObserver(REST_ADDR, tcp_port, min(3.0, remaining())) as peer:
            if not peer.filename_available(duplicate_hash) or not peer.start_upload(duplicate_hash):
                raise RuntimeError("Contention peer did not establish a real upload")
            payload_start = 16
            payload_end = payload_start + WRITER_CONTENTION_UPLOAD_BYTES

            def start_upload_request() -> None:
                # The first verified reply witnesses admission of the same
                # request whose paced second range must continue under lock.
                peer.send_range_request(duplicate_hash, [(0, payload_start), (payload_start, payload_end)])
                if peer.receive_range(duplicate_hash, 0, payload_start) != duplicate_bytes[:payload_start]:
                    raise RuntimeError("Contention peer did not serve the upload baseline")

            expected_friends = prove_sqlite_writer_contention(
                database=database, add_friend=add_friend_once, read_friends=read_friends,
                read_app=read_unrelated_app,
                start_upload=start_upload_request,
                read_payload=lambda: peer.receive_range(duplicate_hash, payload_start, payload_end),
                expected_payload=duplicate_bytes[payload_start:payload_end],
                evidence=contention,
            )

        stage = "sqlite-writer-contention-reopen"
        request("POST", "/api/v1/app/shutdown", body={"confirmShutdown": True})
        process.wait(timeout=min(20.0, remaining()))
        if process.returncode != 0:
            raise RuntimeError("Writer contention daemon did not drain on shutdown")
        handle.close()
        handle = None
        if {row[0] for row in friend_database_rows(database) if row[6] is None} != expected_friends:
            raise RuntimeError("Admitted friend writes changed after shutdown")
        process, handle = package._start_daemon(executable, profile, root / "contention-restart.log")
        wait_until("writer contention daemon restart", remaining(), ready)
        if read_friends() != expected_friends:
            raise RuntimeError("Admitted friend writes changed on daemon reopen")
        contention.update(status="passed", survivedShutdownAndReopen=True)
        report["status"] = "passed"
    except Exception as error:
        failure = error
        report["error"] = f"{type(error).__name__}: {error}"
        if "peer" in locals():
            report["sharingWireFailure"] = list(peer.transcript)
        try:
            fields = ("id", "hash", "category", "intent", "temp", "storage", "marker")
            report["durableJobs"] = [{**dict(zip(fields, row[:7])), "storageIdentityCaptured": row[7] is not None}
                                     for row in durable_jobs()]
        except Exception as evidence_error:
            report["durableJobsError"] = f"{type(evidence_error).__name__}: {evidence_error}"
    finally:
        try:
            if process is not None and process.poll() is None:
                http_json(base_url, "/api/v1/app/shutdown", api_key=package.API_KEY, method="POST",
                          body={"confirmShutdown": True}, timeout_seconds=5.0)
                process.wait(timeout=20.0)
            if process is not None and process.poll() != 0:
                raise RuntimeError("Category persistence daemon did not stop gracefully")
            report["teardown"] = "graceful"
        except Exception as error:
            if failure is None:
                stage, failure = "teardown", error
            report["status"] = "failed"
            report["teardown"] = f"forced: {error}"
            if process is not None:
                rust_client.stop_process_tree(process)
        finally:
            if handle is not None:
                handle.close()
        write_report(root / "report.json", report)
    if report["status"] != "passed":
        raise CategoryPersistenceError(
            stage, failure, graceful=report["teardown"] == "graceful",
            filename_witness=report.get("reenabledFilenameFailure"),
            admissions=report.get("downloadAdmissions"),
        ) from failure
    return report


def prove_persistence_class_latency(*, database: Path, read_diagnostics, require_ready, bulk, operator,
                                    evidence: dict[str, Any]) -> list[dict[str, Any]]:
    """Force one bulk SQLite wait and one short command queued behind it on an owned profile."""
    classes = ("bulk", "operator", "background")
    fields = ("admitted", "slowAdmission", "slowQueue", "slowService", "slowPublication")
    initial = read_diagnostics()
    threshold_ms = initial["persistence"]["slowThresholdMs"]

    def counters(data):
        owner = data["persistence"]
        if (data["processId"] != initial["processId"] or owner["available"] is not True
                or owner["faulted"] is not False or owner["slowThresholdMs"] != threshold_ms):
            raise RuntimeError("Persistence diagnostics changed owner, health or threshold")
        # Retain only fixed numeric counters. Process identity is a continuity check, never evidence.
        return {"busy": owner["busy"], **{kind: {key: owner[kind][key] for key in fields} for kind in classes}}

    before = counters(initial)
    evidence.update(before=before, slowThresholdMs=threshold_ms)

    def timed(action):
        start = time.monotonic()
        result = action()
        return result, round((time.monotonic() - start) * 1000, 2)

    # Observe each admission before submitting the next command. An arbitrary sleep
    # before the second POST could count a socket delay as an owner queue wait.
    uri = database.resolve().as_uri() + "?mode=rw"
    with ThreadPoolExecutor(max_workers=2) as writes, closing(sqlite3.connect(uri, uri=True, timeout=2.0)) as blocker:
        blocker.execute("BEGIN IMMEDIATE")
        locked_at = time.monotonic()
        deadline = locked_at + WRITER_CONTENTION_HOLD_SECONDS
        pending = {}
        try:
            for kind, action in (("bulk", bulk), ("operator", operator)):
                pending[kind] = writes.submit(timed, action)
                while True:
                    current = counters(read_diagnostics())
                    if kind == "bulk" and current["operator"]["admitted"] != before["operator"]["admitted"]:
                        raise RuntimeError("Unrelated operator admitted before the controlled short command")
                    if any(future.done() for future in pending.values()):
                        raise RuntimeError("Persistence command returned before the controlled lock release")
                    if time.monotonic() + threshold_ms / 1000 >= deadline:
                        raise RuntimeError(f"Did not observe {kind} admission within the writer lock budget")
                    if current[kind]["admitted"] > before[kind]["admitted"]:
                        break
                    time.sleep(0.02)
            admitted_at = time.monotonic()
            require_ready()
            evidence["readyUnderLock"] = True
            # Hold for one full reported threshold *after* the short command is queued.
            time.sleep(max(0.0, admitted_at + threshold_ms / 1000 - time.monotonic()))
            if time.monotonic() >= deadline or any(future.done() for future in pending.values()):
                raise RuntimeError("Persistence commands did not remain pending within the writer lock budget")
            evidence["lockHeldMs"] = round((time.monotonic() - locked_at) * 1000, 2)
        finally:
            blocker.rollback()
        outcomes, bulk_ms = pending["bulk"].result()
        _, operator_ms = pending["operator"].result()

    after = counters(read_diagnostics())
    delta = {kind: {key: after[kind][key] - before[kind][key] for key in fields} for kind in classes}
    evidence.update(after=after, classDelta=delta, busyDelta=after["busy"] - before["busy"],
                    requestMs={"bulk": bulk_ms, "operator": operator_ms})
    if (evidence["busyDelta"] or any(value < 0 for row in delta.values() for value in row.values())
            or delta["bulk"]["admitted"] != 1 or delta["operator"]["admitted"] != 1
            or delta["bulk"]["slowService"] != 1 or delta["operator"]["slowQueue"] != 1):
        raise RuntimeError("Expected one slow bulk service and one queued operator without saturation")
    return outcomes


def friend_database_rows(database: Path) -> list[tuple]:
    """Reopen the disposable database read-only for independent durable evidence."""
    with closing(sqlite3.connect(database.resolve().as_uri() + "?mode=ro", uri=True)) as connection:
        return connection.execute(
            "SELECT lower(hex(user_hash)), name, last_address, last_port, first_seen_at_s, "
            "last_seen_at_s, deleted_at_s, id FROM friends ORDER BY user_hash"
        ).fetchall()


def prove_sqlite_writer_contention(*, database: Path, add_friend, read_friends,
                                   read_app, start_upload, read_payload, expected_payload: bytes,
                                   evidence: dict[str, Any]) -> set[str]:
    """Witness wire payload, pacing and REST progress while friend writes wait."""
    baseline = read_friends()
    durable_before = friend_database_rows(database)
    if {row[0] for row in durable_before if row[6] is None} != baseline:
        raise RuntimeError("Friend cache differs from SQLite before writer contention")
    hashes = [f"{0x352:030x}{index:02x}" for index in range(WRITER_CONTENTION_WRITE_SLOTS + 1)]
    if baseline.intersection(hashes):
        raise RuntimeError("Writer contention requires unused synthetic friend identities")

    ready = threading.Barrier(len(hashes) + 1)
    start = threading.Event()
    armed = threading.Event()

    def submit(user_hash: str) -> tuple[int, dict[str, Any]]:
        ready.wait(timeout=8.0)
        if not start.wait(timeout=8.0) or not armed.is_set():
            raise RuntimeError("Writer contention burst was not started")
        return add_friend(user_hash)

    def require_busy(response: tuple[int, dict[str, Any]]) -> None:
        status, body = response
        if status != 503 or body.get("error", {}).get("code") != "PERSISTENCE_BUSY":
            raise RuntimeError("Full persistence admission did not return PERSISTENCE_BUSY")

    with ThreadPoolExecutor(max_workers=len(hashes)) as writes:
        pending = {writes.submit(submit, user_hash): user_hash for user_hash in hashes}
        try:
            ready.wait(timeout=8.0)
            uri = database.resolve().as_uri() + "?mode=rw"
            with closing(sqlite3.connect(uri, uri=True, timeout=2.0)) as blocker:
                start_upload()
                evidence["admittedUploadBeforeLock"] = True
                blocker.execute("BEGIN IMMEDIATE")
                locked_at = time.monotonic()
                armed.set()
                try:
                    start.set()
                    done, _ = wait(pending, timeout=2.0, return_when=FIRST_COMPLETED)
                    if not done:
                        raise RuntimeError("Persistence admission did not saturate before the deadline")
                    for future in done:
                        require_busy(future.result())
                    evidence["saturation"] = {"submitted": len(hashes), "status": 503,
                                               "errorCode": "PERSISTENCE_BUSY"}
                    read_app()
                    evidence["unrelatedRestRead"] = "/api/v1/app"
                    payload_started = time.monotonic()
                    uploaded = read_payload()
                    pacing_seconds = time.monotonic() - payload_started
                    if uploaded != expected_payload:
                        raise RuntimeError("Established peer did not receive verified bytes under contention")
                    if pacing_seconds < WRITER_CONTENTION_MIN_PACING_SECONDS:
                        raise RuntimeError("Peer payload completed before the expected throttle timer")
                    evidence["peer"] = {"verifiedPayloadBytes": len(uploaded),
                                        "pacedPayloadMs": round(pacing_seconds * 1000),
                                        "uploadLimitBytesPerSecond": WRITER_CONTENTION_UPLOAD_RATE}
                    if read_friends() != baseline or friend_database_rows(database) != durable_before:
                        raise RuntimeError("Blocked friend writes altered the REST cache or durable state")
                    held_seconds = time.monotonic() - locked_at
                    if held_seconds >= WRITER_CONTENTION_HOLD_SECONDS:
                        raise RuntimeError("Writer lock overlapped too long to prove bounded, retry-free drain")
                    evidence["lockHeldMs"] = round(held_seconds * 1000)
                finally:
                    blocker.rollback()
        finally:
            start.set()

        admitted = set()
        refused = set()
        for future, user_hash in pending.items():
            status, body = future.result(timeout=8.0)
            if status == 200:
                if body.get("data", {}).get("userHash", "").lower() != user_hash:
                    raise RuntimeError("Friend mutation response changed the requested identity")
                admitted.add(user_hash)
            else:
                require_busy((status, body))
                refused.add(user_hash)

    if len(admitted) != WRITER_CONTENTION_WRITE_SLOTS or len(refused) != 1:
        raise RuntimeError("Friend writes did not admit exactly the bounded slot capacity")
    expected = baseline | admitted
    if read_friends() != expected or {row[0] for row in friend_database_rows(database) if row[6] is None} != expected:
        raise RuntimeError("Drained friend writes differ between the REST cache and SQLite")
    evidence["drain"] = {"admitted": len(admitted), "refused": len(refused), "cacheMatchesSqlite": True}
    return expected


def friend_write_fault(database: Path, *, enabled: bool) -> None:
    """Install/remove deterministic SQLite statement failures in an owned fixture."""
    with closing(sqlite3.connect(database.resolve().as_uri() + "?mode=rw", uri=True)) as connection:
        with connection:
            connection.execute("BEGIN IMMEDIATE")
            for operation, name in zip(("INSERT", "UPDATE", "DELETE"), FRIEND_FAULT_TRIGGERS, strict=True):
                if enabled:
                    # WHY: persistent triggers are visible to daemon connections;
                    # TEMP triggers on this separate fixture connection are not.
                    connection.execute(f"CREATE TRIGGER {name} BEFORE {operation} ON friends "
                                       "BEGIN SELECT RAISE(ABORT, 'harness friend write failure'); END")
                else:
                    connection.execute(f"DROP TRIGGER IF EXISTS {name}")


def prove_friend_frontdoor(*, request, database: Path, prefix: str, route_template: str,
                           ready, user_hash: str, document: dict, checkpoint=lambda check: None,
                           record_cleanup_failure=None) -> dict[str, object]:
    """Exercise actual peer friend controls through failure, consistency and retry."""
    result: dict[str, object] = {"route": route_template, "failures": []}
    for operation in ("add-friend", "remove-friend"):
        checkpoint(f"{operation}-snapshot")
        ready()
        cache_before = request("GET", "/api/v1/friends")["json"]["data"]
        durable_before = friend_database_rows(database)
        rollback_verified = False
        try:
            checkpoint(f"{operation}-fault")
            friend_write_fault(database, enabled=True)
            response = request("POST", f"{prefix}/operations/{operation}", expected=500)
            payload = response["json"]
            if payload.get("error", {}).get("code") != "PERSISTENCE_FAILED":
                raise RuntimeError(f"Friend persistence failure returned the wrong code: {response}")
            schema = response_json_schema(openapi_operation_response(
                document, "POST", f"{route_template}/operations/{operation}", 500), operation)
            validate_openapi_schema(document, schema, payload)
            checkpoint(f"{operation}-rollback")
            if request("GET", "/api/v1/friends")["json"]["data"] != cache_before:
                raise RuntimeError("Failed friend mutation changed the HTTP friend cache")
            if friend_database_rows(database) != durable_before:
                raise RuntimeError("Failed friend mutation changed reopened durable friend state")
            result["failures"].append({"operation": operation, "status": 500, "code": "PERSISTENCE_FAILED",
                                       "cacheUnchanged": True, "reopenedDatabaseUnchanged": True})
            rollback_verified = True
        finally:
            try:
                friend_write_fault(database, enabled=False)
            except Exception as error:
                # WHY: a failed DROP must stop the retry, but must also leave an
                # earlier mutation failure visible when both operations fail.
                if rollback_verified or record_cleanup_failure is None:
                    checkpoint(f"{operation}-remove-fault")
                    raise
                record_cleanup_failure(error)
        checkpoint(f"{operation}-retry")
        ready()
        response = request("POST", f"{prefix}/operations/{operation}")
        schema = response_json_schema(openapi_operation_response(
            document, "POST", f"{route_template}/operations/{operation}", 200), operation)
        validate_openapi_schema(document, schema, response["json"])
        # Successful retry must change both authorities, not merely return 200.
        checkpoint(f"{operation}-membership")
        if request("GET", "/api/v1/friends")["json"]["data"] == cache_before:
            raise RuntimeError("Successful friend retry did not publish the HTTP cache")
        if friend_database_rows(database) == durable_before:
            raise RuntimeError("Successful friend retry did not change durable state")
        cache_after = request("GET", "/api/v1/friends")["json"]["data"]
        visible = any(row["userHash"].lower() == user_hash.lower() for row in cache_after["items"])
        durable = any(row[0] == user_hash.lower() and row[6] is None for row in friend_database_rows(database))
        if visible != (operation == "add-friend") or durable != visible:
            raise RuntimeError("Successful friend retry disagreed with current cache/durable membership")
    result["retryAddAndRemove"] = "passed"
    return result


def download_storage_snapshot(database: Path, job_id: str) -> tuple[Any, ...]:
    """Read only durable storage identity, independently of resident execution."""
    with closing(sqlite3.connect(database.resolve().as_uri() + "?mode=ro", uri=True)) as connection:
        row = connection.execute(
            "SELECT temp.display_path,storage.display_path,j.storage_directory_marker_id,"
            "j.storage_directory_identity FROM download_jobs j "
            "LEFT JOIN local_paths temp ON temp.id=j.selected_temp_path_id "
            "LEFT JOIN local_paths storage ON storage.id=j.storage_path_id WHERE j.id=?",
            (int(job_id),),
        ).fetchone()
    if row is None:
        raise RuntimeError("Storage proof lost the admitted download")
    return row


class FriendPeerError(RuntimeError):
    """Expose only harness-defined checkpoints and numeric HTTP statuses to CI."""

    def __init__(self, primary, teardown):
        self.evidence = {"status": "failed", "primary": primary, "teardown": teardown}
        super().__init__("Local friend-peer proof failed")


def _search_page(term: str, other: str, marker: int, *, more: bool, complete: bool = False) -> bytes:
    # Both query terms match every filename. A local filter must not mask a
    # delayed reply being attributed to the wrong session.
    name = f"{term} {other} {marker}.bin"
    digest = bytes([marker]) * 16
    offer = ed2k_wire.encode_offer_file(file_hash=digest, name=name, size=4096)
    # Replace the complete-file offer sentinel with a neutral search source.
    tags = offer[26:]
    if complete:
        # Supply an independent complete-source count. No availability tag.
        count, = struct.unpack_from("<I", tags)
        tags = (struct.pack("<I", count + 1) + tags[4:]
                + struct.pack("<BHBI", ed2k_wire.TAGTYPE_UINT32, 1, ed2k_wire.FT_COMPLETE_SOURCES, 1))
    page = offer[:20] + bytes(6) + tags + bytes([more])
    items = ed2k_wire.decode_search_results(page)
    if len(items) != 1 or items[0]["hash"] != digest.hex().upper() or items[0]["name"] != name:
        raise RuntimeError("Invalid server result page in the local search fixture")
    return ed2k_wire.encode_frame(ed2k_wire.OP_SEARCHRESULT, page)


def _empty_final_search_page() -> bytes:
    """A valid answer has a four-byte zero count and no further page."""
    return ed2k_wire.encode_frame(ed2k_wire.OP_SEARCHRESULT, bytes(5))


def _expect_search_command(stream, deadline, term=None, *, minimum_complete=None):
    if term is None:
        expected = (0x21, b"")
    else:
        payload = ed2k_wire.encode_search_request(term)
        if minimum_complete is not None:
            payload = (bytes([ed2k_wire.SEARCH_PARAM_BOOLEAN, ed2k_wire.SEARCH_BOOL_AND])
                       + payload + struct.pack("<BIBHB", ed2k_wire.SEARCH_PARAM_NUMERIC32, minimum_complete,
                                               ed2k_wire.SEARCH_OP_GREATER_EQUAL, 1, ed2k_wire.FT_COMPLETE_SOURCES))
        expected = (ed2k_wire.OP_SEARCHREQUEST, payload)
    while True:
        _, frame = native_server_login.receive_frame(stream, deadline)
        if frame.opcode in (0x14, ed2k_wire.OP_OFFERFILES):  # server list request or ordinary offer
            continue
        if (frame.opcode, frame.payload) != expected:
            raise RuntimeError(f"Unexpected command during search replacement: {frame.opcode:#x}")
        return


def _expect_search_silence(stream, duration):
    # Do not consume a partial frame and then treat its timeout as silence.
    end = time.monotonic() + duration
    while (left := end - time.monotonic()) > 0 and select.select([stream], [], [], left)[0]:
        _, frame = native_server_login.receive_frame(stream, end + 1)
        if frame.opcode not in (0x14, ed2k_wire.OP_OFFERFILES):
            raise RuntimeError("Unexpected request while waiting for search silence")


def _check_candidate_counts(snapshot, *, observed, filtered):
    progress = snapshot.get("progress")
    if not isinstance(progress, dict):
        raise RuntimeError("Search has no candidate counts")
    actual = progress.get("observedCandidates"), progress.get("locallyFilteredCandidates")
    if any(type(value) is not int for value in actual) or actual != (observed, filtered):
        raise RuntimeError("Search candidate counts disagree with controlled replies")


def _check_search_snapshot(snapshot, *, status, digests, reason=None):
    if "statusReason" not in snapshot or snapshot["statusReason"] != reason:
        raise RuntimeError("Search statusReason did not match the server reply sequence")
    hashes = sorted(item["hash"].lower() for item in snapshot["items"])
    if snapshot["status"] != status or snapshot["resultCount"] != len(digests) or hashes != sorted(digests):
        raise RuntimeError("A search did not keep exactly its own results")


def _ordinary_udp_walk(request, stream, target):
    """Empty TCP results must cause global keyword and source requests on the restored server."""
    from emule_test_harness.amule_client import file_link

    packets = {"status": target.ordinary()}
    query = "sample"
    session = request("POST", "/searches", {"query": query, "method": "global"})["id"]
    _expect_search_command(stream, time.monotonic() + 12, query)
    stream.sendall(_empty_final_search_page())
    packets["keyword"] = target.ordinary(b"\xe3\x98" + ed2k_wire.encode_search_request(query))
    request("POST", f"/searches/{session}/stop")

    digest = bytes([0x5A]) * 16
    link = file_link("sample.bin", 1024, digest.hex())
    request("POST", "/downloads", {"source": {"type": "ed2k-link", "link": link}, "intent": "started"})
    deadline = time.monotonic() + 12
    while True:
        _, frame = native_server_login.receive_frame(stream, deadline)
        if frame.opcode not in (0x14, ed2k_wire.OP_OFFERFILES):
            break
    if frame.opcode != ed2k_wire.OP_GETSOURCES or frame.payload[:16] != digest:
        raise RuntimeError("Expected a TCP source request for the synthetic download")
    stream.sendall(ed2k_wire.encode_frame(ed2k_wire.OP_FOUNDSOURCES, digest + b"\0"))
    packets["source"] = target.ordinary(ed2k_wire.encode_server_udp_source_v1_request([digest]))
    return packets


def run_server_udp_restart(*, executable: Path, rust_repo: Path, root: Path, openapi_contract: Path,
                           progress: dict[str, str]):
    """Learn a key on loopback, exit cleanly and check the disabled preference in a new process."""
    from emule_test_harness.scripted_ed2k_udp_source import RestartUdpTarget

    package = load_script_module("package_helpers_for_udp_restart", "smoke-rust-release-package.py")
    root.mkdir(parents=True, exist_ok=False)
    profile = root / "profile"
    database = profile / rust_metadata.RUST_PROFILE_METADATA_FILE
    user_hash = bytes.fromhex("01020304050e0708090a0b0c0d0e6f10")

    def request(method, path, body=None):
        return rust_local_ed2k.request_json(base, method, "/api/v1" + path, package.API_KEY, body)

    def saved_target():
        with closing(sqlite3.connect(database.resolve().as_uri() + "?mode=ro", uri=True)) as db:
            return db.execute(
                "SELECT id,enabled,udp_flags,udp_key,udp_key_ip,obfuscation_udp_port FROM servers "
                "WHERE address=? AND port=? AND deleted_at_s IS NULL", (REST_ADDR, target.port),
            ).fetchone()

    with ExitStack() as owned:
        listener = owned.enter_context(socket.create_server((REST_ADDR, 0), backlog=2))
        listener.settimeout(12)
        login = listener.getsockname()[1]
        target = RestartUdpTarget(owned, login)
        ports = {login, target.port, target.port + 4, target.port + 12, target.crypt_port}
        rest = package._available_unique_port(ports)
        base = f"http://{REST_ADDR}:{rest}"
        package._write_profile(
            profile, rust_repo=rust_repo, incoming=profile / "incoming", rest_port=rest,
            ed2k_port=package._available_unique_port(ports),
            kad_port=package._available_unique_port(ports, socket_type=socket.SOCK_DGRAM),
            runtime_server_endpoint=f"{REST_ADDR}:{login}", p2p_ip=REST_ADDR, openapi_contract=openapi_contract,
        )
        rust_metadata.seed_local_user_hash(database, user_hash)
        rust_metadata.edit_app_settings(rust_repo, database, {
            "network.publicStun": False, "network.autoSeedDiscovery": False,
            "security.obfuscationEnabled": True, "network.servers.acceptServerListUpdates": False,
            "network.servers.autoReconnect": False, "network.servers.staticOnly": False,
        })
        rust_metadata.seed_server(database, {"host": REST_ADDR, "port": target.port, "enabled": False})
        server_id = saved_target()[0]
        if saved_target() != (server_id, 0, None, None, None, None):
            raise RuntimeError("UDP fixture must start with an empty disabled target")
        resource = f"/servers/{server_id}"
        client_id = int.from_bytes(socket.inet_aton(REST_ADDR), "little")
        metadata = (target.flags, target.key, client_id, target.crypt_port)
        pids = []
        for enabled in (True, False):
            progress["stage"] = "initial-login" if enabled else "restart-login"
            log = root / ("enabled.log" if enabled else "disabled.log")
            process, handle = package._start_daemon(executable, profile, log)
            with handle, ExitStack() as session:
                session.callback(package._stop_process, process)
                pids.append(process.pid)
                rust_local_ed2k.wait_for_rest_ready(base, process, log, package.API_KEY, 20)
                if request("GET", "/settings")["effective"]["security"]["obfuscationEnabled"] is not enabled:
                    raise RuntimeError("Unexpected effective server obfuscation setting")
                request("POST", "/servers/operations/connect")
                stream, _ = native_kad_admission.accept_plain_server_login(session, listener, expect_probe=enabled)
                native_server_login.send_assignment(
                    stream, time.monotonic() + 12, expected_user_hash=user_hash, flags=0, assigned_id=client_id,
                )
                status = rust_local_ed2k.wait_for_ed2k_connected(base, package.API_KEY, 12)
                observation = status["network"]["diagnostics"]["egress"]["ed2kServer"]
                if not observation or observation["publicIp"] != REST_ADDR:
                    raise RuntimeError("Server login did not restore the key's address")
                # WHY: including the target before login lets the first poll discard a
                # seemingly stale key, making the disabled test pass for the wrong reason.
                if not enabled and saved_target() != (server_id, 0, *metadata):
                    raise RuntimeError("Lost server UDP key or address across process exit")
                request("PATCH", resource, {"enabled": True})
                if enabled:
                    progress["stage"] = "learn-key"
                    target.advertise_key()
                    wait_until("learned server UDP key", 12, lambda: saved_target() == (server_id, 1, *metadata))
                    request("PATCH", resource, {"enabled": False})
                    snapshot = http_json(base, "/api/v1/settings", api_key=package.API_KEY)
                    request("PATCH", "/settings", settings_patch(
                        snapshot, set_values={"security": {"obfuscationEnabled": False}},
                    ))
                else:
                    progress["stage"] = "ordinary-requests"
                    packets = _ordinary_udp_walk(request, stream, target)
                    if saved_target() != (server_id, 1, *metadata):
                        raise RuntimeError("Server UDP key changed during the disabled request walk")
                progress["stage"] = "initial-shutdown" if enabled else "restart-shutdown"
                package._graceful_shutdown(base, process)
                target.require_silence()
        return {"status": "passed", "processIds": pids, "keyAddress": REST_ADDR, "serverPort": target.port,
                "enabledAdvertisedPort": target.crypt_port, "disabledCryptPackets": 0, "ordinaryHex": packets}


@contextmanager
def _deny_search_completion(database, session):
    """Reject only this session's completion while allowing observations to commit."""
    with closing(sqlite3.connect(database.resolve().as_uri() + "?mode=rw", uri=True)) as connection:
        connection.execute(f"""
            CREATE TRIGGER harness_search_completion_failure BEFORE UPDATE OF status ON search_sessions
            WHEN OLD.id = {int(session)} AND OLD.status = 'running' AND NEW.status = 'completed'
            BEGIN SELECT RAISE(ABORT, 'injected search completion failure'); END
        """)
        try:
            yield
        finally:
            connection.execute("DROP TRIGGER harness_search_completion_failure")


def _check_failed_search_headers(session, detail, page):
    """Both endpoints must expose the retired session without inventing settled progress."""
    if len(page["data"]) != 1:
        raise RuntimeError("Missing or duplicate failed search in the latest session page")
    for header in (detail, page["data"][0]):
        if (header["id"] != session or header["status"] != "error"
                or header["statusReason"] != SEARCH_STORAGE_FAILURE or header["resultCount"] != 1
                or header["completedAt"] is not None or header["progress"] is not None):
            raise RuntimeError("Search header did not expose the finalization storage failure")


def prove_search_replacement(*, owned, listener, peer, api_key, remaining, checkpoint):
    """Prove ownership and completion reasons across searches on one server stream."""
    base = peer["base"]
    root = "/api/v1/searches"
    listener.settimeout(min(10, remaining()))
    stream, refused = native_kad_admission.accept_plain_server_login(owned, listener, expect_probe=True)
    native_server_login.send_assignment(
        stream, time.monotonic() + min(10, remaining()), expected_user_hash=peer["userHash"], flags=0)
    rust_local_ed2k.wait_for_ed2k_connected(base, api_key, min(10, remaining()))

    def start(term):
        result = rust_local_ed2k.request_json(base, "POST", root, api_key,
                                             {"query": term, "method": "server"}, expected_status=201)
        return result["id"]

    def await_state(session, state, count, *, wait_for_expiry=False):
        def ready():
            header = rust_local_ed2k.request_json(base, "GET", f"{root}/{session}", api_key)
            if header["status"] == state and header["resultCount"] == count:
                return header
            if header["status"] not in ("queued", "running") or header["resultCount"] > count:
                raise RuntimeError("Search reached an unexpected state before its reply")
            return None
        # Only the intentionally silent continuation waits out the daemon's
        # original search deadline. Keep the phase deadline and normal waits.
        rust_local_ed2k.wait_for(ready, timeout_seconds=remaining() if wait_for_expiry else min(remaining(), 20),
                                 interval_seconds=0.5 if wait_for_expiry else 0.05,
                                 description=f"local search {state}", retry_exceptions=())

    expected = {}

    def verify(session, status, markers, *, reason=None, filtered=0):
        digests = tuple((bytes([value]) * 16).hex() for value in markers)
        snapshot = rust_local_ed2k.read_search_snapshot(base, api_key, session)
        _check_search_snapshot(snapshot, status=status, digests=digests, reason=reason)
        if reason == SEARCH_STORAGE_FAILURE:
            latest = rust_local_ed2k.request_json(base, "GET", f"{root}?limit=1", api_key)
            _check_failed_search_headers(session, snapshot, latest)
            # WHY: REST projects an error for the orphan. The failed write
            # leaves its last committed running header intact on disk.
            status, reason = "running", None
        else:
            # Each controlled page here supplies one distinct hit or no entries.
            _check_candidate_counts(snapshot, observed=len(digests) + filtered, filtered=filtered)
        for item in snapshot["items"]:
            path = f"{root}/{session}/results/{item['id']}/observations?limit=1"
            page = rust_local_ed2k.request_json(base, "GET", path, api_key)
            if page["meta"]["hasMore"] or [row["observationCount"] for row in page["data"]] != [1]:
                raise RuntimeError("Search result did not retain exactly one observation")
        if int(session) in expected:
            raise RuntimeError("Search replacement reused a session")
        expected[int(session)] = (status, reason, digests)

    def drain_then_dispatch(session, term, late_page):
        # An abandoned page has a one-second grace once the next request
        # reaches the server driver. Observe actual dispatch, not creation.
        await_state(session, "running", 0)
        _expect_search_silence(stream, 0.075)
        stream.sendall(late_page)
        _expect_search_command(stream, time.monotonic() + min(remaining(), 10), term)

    # One configured server leaves zero eligible UDP destinations. Automatic
    # must still send the complete-source constraint to that TCP server.
    checkpoint("search", "complete-source-coverage", peer["role"])
    criteria = {"query": "ambercopies", "method": "automatic", "minCompleteSources": 1}
    auto = rust_local_ed2k.request_json(base, "POST", root, api_key, criteria, expected_status=201)["id"]
    _expect_search_command(stream, time.monotonic() + min(remaining(), 20), criteria["query"], minimum_complete=1)
    stream.sendall(_search_page(criteria["query"], "complete", 16, more=False, complete=True))
    await_state(auto, "completed", 1)
    verify(auto, "completed", (16,), reason="global-udp-no-destinations")
    saved = rust_local_ed2k.request_json(base, "GET", f"{root}/{auto}", api_key)
    if saved["resolvedMethod"] != "global" or saved["criteria"]["minCompleteSources"] != 1:
        raise RuntimeError("Automatic search lost the server-only complete-source filter")

    # A usable result without the requested complete-source count reaches
    # local matching but must not create a result row.
    checkpoint("search", "locally-filtered", peer["role"])
    criteria = {"query": "amberfiltered", "method": "server", "minCompleteSources": 1}
    excluded = rust_local_ed2k.request_json(base, "POST", root, api_key, criteria, expected_status=201)["id"]
    _expect_search_command(stream, time.monotonic() + min(remaining(), 20), criteria["query"], minimum_complete=1)
    stream.sendall(_search_page(criteria["query"], "incomplete", 15, more=False))
    await_state(excluded, "completed", 0)
    verify(excluded, "completed", (), filtered=1)

    # None is a genuine zero-result first reply to A, followed by a paged B.
    for i, (continuation, more) in enumerate(((True, True), (True, False), (False, True), (False, None))):
        first, second = f"amberleaf{i}", f"cobaltleaf{i}"
        marker = 17 + 3 * i
        checkpoint("search", "first-page", peer["role"])
        a = start(first)
        _expect_search_command(stream, time.monotonic() + min(remaining(), 20), first)
        if continuation:
            stream.sendall(_search_page(first, second, marker, more=True))
            _expect_search_command(stream, time.monotonic() + min(remaining(), 10))
        await_state(a, "running", int(continuation))
        rust_local_ed2k.request_json(base, "POST", f"{root}/{a}/stop", api_key, expected_status=204)
        checkpoint("search", "stopped-continuation" if continuation else "stopped-first-page", peer["role"])
        b = start(second)
        paged = more is None
        late_page = _empty_final_search_page() if paged else _search_page(first, second, marker + 1, more=more)
        drain_then_dispatch(b, second, late_page)
        stream.sendall(_search_page(first, second, marker + 2, more=paged))
        if paged:
            _expect_search_command(stream, time.monotonic() + min(remaining(), 10))
            await_state(b, "running", 1)
            stream.sendall(_empty_final_search_page())
        await_state(b, "completed", 1)
        checkpoint("search", "result-ownership", peer["role"])
        verify(a, "stopped", (marker,) if continuation else ())
        verify(b, "completed", (marker + 2,))
        _expect_search_silence(stream, 0.075)

    checkpoint("search", "continuation-timeout", peer["role"])
    first, second = "amberbranch", "cobaltbranch"
    a = start(first)
    _expect_search_command(stream, time.monotonic() + min(remaining(), 20), first)
    stream.sendall(_search_page(first, second, 31, more=True))
    _expect_search_command(stream, time.monotonic() + min(remaining(), 10))
    await_state(a, "running", 1)
    await_state(a, "completed", 1, wait_for_expiry=True)

    checkpoint("search", "late-after-timeout", peer["role"])
    b = start(second)
    drain_then_dispatch(b, second, _search_page(first, second, 32, more=True))
    checkpoint("search", "page-limit", peer["role"])
    # All six pages advertise more. Only the first five may elicit 0x21.
    markers = range(33, 39)
    for marker in markers:
        stream.sendall(_search_page(first, second, marker, more=True))
        if marker != markers[-1]:
            _expect_search_command(stream, time.monotonic() + min(remaining(), 10))
    await_state(b, "completed", len(markers))
    _expect_search_silence(stream, 0.075)
    checkpoint("search", "partial-result-ownership", peer["role"])
    verify(a, "completed", (31,), reason="server-continuation-timeout")
    verify(b, "completed", markers, reason="server-page-limit")

    checkpoint("search", "deny-completion", peer["role"])
    first, second = "amberstorage", "cobaltstorage"
    a = start(first)
    _expect_search_command(stream, time.monotonic() + min(remaining(), 20), first)
    with _deny_search_completion(peer["database"], a):
        stream.sendall(_search_page(first, second, 39, more=False))
        await_state(a, "error", 1)
        verify(a, "error", (39,), reason=SEARCH_STORAGE_FAILURE)
        _expect_search_silence(stream, 0.075)
    checkpoint("search", "dispatch-after-storage-failure", peer["role"])
    b = start(second)
    _expect_search_command(stream, time.monotonic() + min(remaining(), 20), second)
    stream.sendall(_search_page(first, second, 40, more=False))
    await_state(b, "completed", 1)
    verify(b, "completed", (40,))
    _expect_search_silence(stream, 0.075)
    return expected, refused


def check_reopened_searches(connection, expected):
    """Check committed headers, session membership and occurrence counts after shutdown."""
    for session, (status, reason, digests) in expected.items():
        rows = connection.execute("""
            SELECT s.status, s.status_reason, s.result_count, r.ed2k_hash, o.observation_count
              FROM search_sessions s
              LEFT JOIN search_results r ON r.session_id = s.id
              LEFT JOIN search_result_observations o
                ON o.session_id = r.session_id AND o.claim_id = r.claim_id
             WHERE s.id = ?
             ORDER BY r.ed2k_hash
        """, (session,)).fetchall()
        results = [(status, reason, len(digests), bytes.fromhex(digest), 1) for digest in sorted(digests)]
        if rows != (results or [(status, reason, 0, None, None)]):
            raise RuntimeError("A search changed its completion reason or result ownership on disk")


def run_friend_peer_phase(*, executable: Path, rust_repo: Path, root: Path,
                          openapi_contract: Path) -> dict[str, object]:
    """Prove six populated peer-control frontdoors using local-only disposable peers."""
    try:
        package = load_script_module("package_helpers_for_friend_contract", "smoke-rust-release-package.py")
        smoke = rust_rest_conformance.load_rest_smoke_module(openapi_contract)
        document = load_openapi_document(openapi_contract)
        deadline = time.monotonic() + FRIEND_PEER_BUDGET_SECONDS
        root.mkdir(parents=True, exist_ok=False)
    except Exception as error:
        raise FriendPeerError({"stage": "setup", "check": "initialize"}, []) from error
    report: dict[str, Any] = {"status": "failed", "networkMode": "loopback-direct-local-only",
                              "budgetSeconds": FRIEND_PEER_BUDGET_SECONDS, "frontdoors": [], "teardown": []}
    peers: list[dict[str, Any]] = []
    ports: set[int] = set()
    primary = None
    teardown = []
    current: dict[str, Any] = {}
    search_sockets = ExitStack()

    def checkpoint(stage, check, role=None):
        # WHY: only fixed fixture labels enter the retained failure report. The
        # local report can contain paths, response bodies and peer identities.
        current.clear()
        current.update(stage=stage, check=check)
        if role is not None:
            current["role"] = role

    def teardown_failure(role, check, error):
        report["status"] = "failed"
        report["teardown"].append(str(error))
        teardown.append({"check": check, "role": role})

    def remaining() -> float:
        value = deadline - time.monotonic()
        if value <= 0:
            raise RuntimeError("Local friend-peer phase exceeded its runtime budget")
        return value

    def request(peer, method, path, *, expected=200, body=None):
        current.pop("httpStatus", None)
        current.pop("expectedHttpStatus", None)
        result = smoke.http_request(peer["base"], path, method=method, api_key=package.API_KEY,
                                    json_body=body, request_timeout_seconds=min(5.0, remaining()))
        if type(result["status"]) is int and 100 <= result["status"] <= 599:
            current["httpStatus"] = result["status"]
        if result["status"] != expected:
            current["expectedHttpStatus"] = expected
            raise RuntimeError(f"Local friend-peer {method} {path} expected {expected}: {result}")
        return {"status": result["status"], "json": result["raw_json"]}

    def data(peer, method, path, body=None):
        value = request(peer, method, path, body=body)["json"]
        return value["data"]

    def poll(label, callback):
        return wait_until(label, remaining(), callback)

    try:
        checkpoint("setup", "reserve-endpoint")
        unused_server_endpoint = package._reserve_runtime_server_endpoint(ports, REST_ADDR)
        for role in ("seeder", "leecher-one", "leecher-two"):
            checkpoint("setup", "profile", role)
            profile = root / role
            peer = {"role": role, "profile": profile, "database": profile / rust_metadata.RUST_PROFILE_METADATA_FILE,
                    "rest": package._available_unique_port(ports), "tcp": package._available_unique_port(ports),
                    "udp": package._available_unique_port(ports, socket_type=socket.SOCK_DGRAM)}
            peer["base"] = f"http://127.0.0.1:{peer['rest']}"
            endpoint = unused_server_endpoint
            if role == "leecher-two":
                # A single persistent loopback server owns only this peer.
                # Keep the seeder's unrelated zero-result control unchanged.
                port = package._available_unique_port(ports, host=REST_ADDR)
                listener = search_sockets.enter_context(socket.create_server((REST_ADDR, port), backlog=2))
                endpoint = f"{REST_ADDR}:{port}"
            package._write_profile(profile, rust_repo=rust_repo, incoming=profile / "incoming", rest_port=peer["rest"],
                                   ed2k_port=peer["tcp"], kad_port=peer["udp"], runtime_server_endpoint=endpoint,
                                   p2p_ip=REST_ADDR)
            seed = hashlib.sha256(f"local-friend-contract-{role}".encode("ascii")).digest()[:16]
            rust_metadata.seed_local_user_hash(peer["database"], seed)
            # The profile owner normalizes the two eMule marker bytes. Pin
            # the stored identity before launch, independently of the login.
            if role == "leecher-two":
                with closing(sqlite3.connect(peer["database"].resolve().as_uri() + "?mode=ro", uri=True)) as conn:
                    peer["userHash"], = conn.execute(
                        "SELECT public_identity FROM local_identities WHERE identity_kind='ed2k-user-hash'"
                    ).fetchone()
            if role == "seeder":
                # Start above JSON's exact-integer range before any session exists.
                # The HTTP contract must preserve these IDs as decimal strings.
                with closing(sqlite3.connect(peer["database"])) as connection:
                    connection.execute("INSERT INTO sqlite_sequence(name,seq) VALUES('search_sessions',?)",
                                       (9_007_199_254_740_992,))
                    connection.commit()
                rust_metadata.seed_indexed_file(peer["database"], ed2k_hash="99" * 16,
                    name="Synthetic.Identity.Proof.bin", size_bytes=4096, origin="passive_cache")
                rust_metadata.edit_app_settings(rust_repo, peer["database"], {
                    "network.autoConnect": False, "network.kadEnabled": False,
                    "transfers.uploadLimitBytesPerSecond": 8192,
                    "transfers.upload.baseSlots": 1, "transfers.upload.elasticPercent": 0,
                })
            peers.append(peer)
            checkpoint("setup", "launch", role)
            peer["process"], peer["log"] = package._start_daemon(executable, profile, root / f"{role}.log")

            def ready(peer=peer):
                if peer["process"].poll() is not None:
                    raise RuntimeError("Local friend peer exited before readiness")
                return request(peer, "GET", "/api/v1/status")

            checkpoint("setup", "rest-ready", role)
            poll(f"{role} REST readiness", ready)
            checkpoint("setup", "connect", role)
            request(peer, "POST", "/api/v1/servers/operations/connect")
            if role == "leecher-two":
                checkpoint("search", "server-login", role)
                peer["expectedSearches"], refused = prove_search_replacement(
                    owned=search_sockets, listener=listener, peer=peer, api_key=package.API_KEY,
                    remaining=remaining, checkpoint=checkpoint)
                report["lateSearchPhase"] = {"stopped": 4, "completed": 4, "lateFirstPage": True,
                                             "emptyFirstReplyThenPagedReplacement": True,
                                             "lateContinuation": [True, False],
                                             "refusedPreferredTransport": refused, "persistedAcrossReopen": False}
                report["completeSourceSearch"] = {
                    "method": "global", "minCompleteSources": 1, "results": 1,
                    "statusReason": "global-udp-no-destinations", "persistedAcrossReopen": False,
                }
                report["locallyFilteredSearch"] = {
                    "observedCandidates": 1, "locallyFilteredCandidates": 1, "resultCount": 0,
                }
                report["searchFinalizationFailure"] = {
                    "status": "error", "statusReason": SEARCH_STORAGE_FAILURE, "listAndDetail": True,
                    "results": 1, "observations": 1, "duplicateRequests": 0, "nextSearch": "completed",
                    "storedStatus": "running", "verifiedAcrossReopen": False,
                }
                report["partialSearchPhase"] = {
                    "completed": 2, "lateContinuationIsolated": True, "observationsPerResult": 1,
                    "server-continuation-timeout": {"results": 1, "moreRequests": 1},
                    "server-page-limit": {"results": 6, "moreRequests": 5},
                    "persistedAcrossReopen": False,
                }
        seeder = peers[0]
        checkpoint("search", "create", "seeder")
        first_search = request(seeder, "POST", "/api/v1/searches",
                               body={"query": "Synthetic identity proof", "method": "server",
                                     "minSizeBytes": "0", "maxSizeBytes": "18446744073709551615"}, expected=201)
        search_id = first_search["json"]["data"]["id"]
        if search_id != "9007199254740993":
            raise RuntimeError("Search identity was not an exact SQLite-allocated decimal string")
        schema = response_json_schema(openapi_operation_response(document, "POST", "/searches", 201), "search create")
        validate_openapi_schema(document, schema, first_search["json"])
        checkpoint("search", "identity", "seeder")
        live_search = data(seeder, "GET", f"/api/v1/searches/{search_id}")
        if live_search["id"] != search_id:
            raise RuntimeError("Full-width search identity did not roundtrip through its resource path")
        for search in (first_search["json"]["data"], live_search):
            _check_candidate_counts(search, observed=0, filtered=0)
            if (search["criteria"]["minSizeBytes"], search["criteria"]["maxSizeBytes"]) != ("0", "18446744073709551615"):
                raise RuntimeError("Exact search-size bounds did not roundtrip through creation and persistence")
        checkpoint("search", "results", "seeder")
        live_results = request(seeder, "GET", f"/api/v1/searches/{search_id}/results")["json"]
        if live_search["resultCount"] != 0 or live_results["data"] != []:
            raise RuntimeError("Live search included results without a network observation")
        result_schema = response_json_schema(openapi_operation_response(document, "GET", "/searches/{searchId}/results", 200), "search results")
        validate_openapi_schema(document, result_schema, live_results)
        checkpoint("search", "indexed-fixture", "seeder")
        with closing(sqlite3.connect(seeder["database"].resolve().as_uri() + "?mode=ro", uri=True)) as connection:
            if connection.execute("SELECT count(*) FROM known_files WHERE ed2k_hash=?", (bytes.fromhex("99" * 16),)).fetchone()[0] != 1:
                raise RuntimeError("Live-search proof lost its matching indexed fixture")
            if connection.execute("SELECT count(*) FROM content_claims").fetchone()[0] != 0:
                raise RuntimeError("Live-search lookup fabricated a permanent network claim")
        checkpoint("search", "stop", "seeder")
        stopped = request(seeder, "POST", f"/api/v1/searches/{search_id}/stop", expected=204)
        if stopped["json"] is not None:
            raise RuntimeError("Search stop returned a body")
        checkpoint("search", "repeat-stop", "seeder")
        request(seeder, "POST", f"/api/v1/searches/{search_id}/stop", expected=204)
        stopped_session = data(seeder, "GET", f"/api/v1/searches/{search_id}")
        _check_candidate_counts(stopped_session, observed=0, filtered=0)
        if stopped_session["status"] != "stopped" or stopped_session["resultCount"] != 0 or stopped_session["completedAt"] is not None:
            raise RuntimeError("Search stop failed to preserve frozen session metadata")
        checkpoint("search", "linked-create", "seeder")
        second_search_response = request(seeder, "POST", "/api/v1/searches",
            body={"parentSearchId":search_id,"query":"Edited synthetic criteria","method":"server"},expected=201)["json"]
        validate_openapi_schema(document, schema, second_search_response)
        second_search=second_search_response["data"]
        if (second_search["id"] != "9007199254740994" or second_search["parentSearchId"] != search_id
                or second_search["query"] != "Edited synthetic criteria" or second_search["resultCount"] != 0):
            raise RuntimeError("Linked creation lost exact identity, supplied criteria or independent membership")
        checkpoint("search", "delete-parent", "seeder")
        request(seeder, "DELETE", f"/api/v1/searches/{search_id}")
        request(seeder, "GET", f"/api/v1/searches/{search_id}", expected=404)
        checkpoint("search", "unlinked-child", "seeder")
        child_response=request(seeder,"GET",f"/api/v1/searches/{second_search['id']}")["json"]
        child_schema=response_json_schema(openapi_operation_response(document,"GET","/searches/{searchId}",200),"linked session metadata")
        validate_openapi_schema(document,child_schema,child_response)
        if child_response["data"]["parentSearchId"] is not None or child_response["data"]["query"] != "Edited synthetic criteria":
            raise RuntimeError("Parent deletion failed to preserve and unlink its child")
        checkpoint("search", "missing-parent", "seeder")
        request(seeder,"POST","/api/v1/searches",expected=404,
                body={"parentSearchId":search_id,"query":"Missing parent proof","method":"server"})
        checkpoint("search", "delete-child", "seeder")
        request(seeder,"POST",f"/api/v1/searches/{second_search['id']}/stop",expected=204)
        request(seeder, "DELETE", f"/api/v1/searches/{second_search['id']}")
        checkpoint("search", "id-reuse", "seeder")
        third_search=request(seeder,"POST","/api/v1/searches",expected=201,
                             body={"query":"Identity nonreuse proof","method":"server"})["json"]["data"]
        if third_search["id"] != "9007199254740995":
            raise RuntimeError("Deletion reused an ID or missing-parent creation consumed an ID")
        request(seeder,"DELETE",f"/api/v1/searches/{third_search['id']}")
        report["searchIdentityPhase"] = {"status": "passed", "stringIds": True,
                                         "beyondJavaScriptSafeInteger": True, "deletedIdNotReused": True,
                                         "networkResultsOnly": True, "indexLookupCreatesNoClaim": True, "stopPreservedSession": True, "linkedCriteria": True, "parentDeletionPreservedChild": True, "missingParentNotAllocated": True}
        checkpoint("transfer", "upload-policy", "seeder")
        transfers = data(seeder, "GET", "/api/v1/settings")["effective"]["transfers"]
        upload = transfers["upload"]
        if (upload["baseSlots"], upload["elasticPercent"], transfers["uploadLimitBytesPerSecond"]) != (1, 0, 8192):
            raise RuntimeError("Local seeder did not admit the required single-slot upload policy")
        report["seederPolicy"] = {"baseSlots": upload["baseSlots"], "elasticPercent": upload["elasticPercent"],
                                  "uploadLimitBytesPerSecond": transfers["uploadLimitBytesPerSecond"]}
        checkpoint("transfer", "publish", "seeder")
        payload = package._write_transfer_payload(root / "shared" / "Synthetic.Friend.Control.bin")
        shared = rust_local_ed2k.publish_shared_tree(
            seeder["base"], package.API_KEY, root=Path(payload["path"]).parent,
            file_name=payload["name"], timeout_seconds=min(60.0, remaining()))
        content = shared["sharedFiles"]["matched"]
        file_hash = content["hash"]
        link = rust_local_ed2k.ed2k_link_with_source(content["ed2kLink"], REST_ADDR, seeder["tcp"])
        for peer in peers[1:]:
            checkpoint("transfer", "category", peer["role"])
            peer["tempOverride"] = peer["profile"] / "category-temp"
            peer["tempOverride"].mkdir()
            request(peer, "POST", "/api/v1/categories",
                    body={"name": "Alpha", "tempDir": str(peer["tempOverride"])})
            checkpoint("transfer", "admit", peer["role"])
            admitted = request(peer, "POST", "/api/v1/downloads", expected=201, body={
                "source": {"type": "ed2k-link", "link": link}, "intent": "started", "category": "Alpha",
            })["json"]["data"]
            peer["downloadId"] = require_download_id(admitted, hash_value=file_hash)

        def populated():
            active = data(seeder, "GET", "/api/v1/uploads")
            queued = data(seeder, "GET", "/api/v1/upload-queue")
            def valid(row):
                return row.get("id") and row.get("userHash") and row.get("requestedFileHash") == file_hash
            active = next((row for row in active if valid(row) and row.get("uploadState") == "uploading"), None)
            queued = next((row for row in queued if valid(row) and row.get("uploadState") == "queued"), None)
            if active and queued:
                if active["userHash"] == queued["userHash"]:
                    raise RuntimeError("Local upload peers must have distinct user identities")
                return active, queued
            return None

        checkpoint("transfer", "active-and-queued", "seeder")
        active, queued = poll("one active and one waiting local upload", populated)
        report["readiness"] = {"active": active["id"], "queued": queued["id"], "fileHash": file_hash}
        for peer in peers[1:]:
            checkpoint("storage", "allocation", peer["role"])
            storage = download_storage_snapshot(peer["database"], peer["downloadId"])
            temp, stored_path, marker, identity = storage
            path = Path(stored_path) if stored_path is not None else None
            if (marker is None or str(uuid.UUID(marker)) != marker or identity is None
                    or temp != str(peer["tempOverride"]) or path is None or not path.is_dir()
                    or path.parent.resolve() != peer["tempOverride"].resolve()
                    or path.name != f"{peer['downloadId']}-{marker}"):
                raise RuntimeError("Useful-source execution lost its allocated UUID storage identity")
            checkpoint("storage", "delete-category", peer["role"])
            request(peer, "DELETE", "/api/v1/categories/Alpha")
            if (data(peer, "GET", f"/api/v1/downloads/{peer['downloadId']}")["category"] is not None
                    or download_storage_snapshot(peer["database"], peer["downloadId"]) != storage):
                raise RuntimeError("Category deletion changed allocated download storage")
            peer["storageSnapshot"] = storage
        report["sourcePreparationStorage"] = {"allocatedJobs": 2, "categoryTempOverride": True,
                                               "uuidIdentity": True, "categoryDeletionPreservedStorage": True}
        for collection, row in (("uploads", active), ("upload-queue", queued)):
            prefix = f"/api/v1/{collection}/{row['id']}"
            def ready(prefix=prefix, row=row):
                observed = data(seeder, "GET", prefix)
                if observed.get("userHash") != row["userHash"]:
                    raise RuntimeError("Local upload identity changed during friend control proof")
            report["frontdoors"].append(prove_friend_frontdoor(
                request=lambda method, path, **kwargs: request(seeder, method, path, **kwargs),
                database=seeder["database"], prefix=prefix,
                route_template=f"/{collection}/{{id}}", ready=ready,
                user_hash=row["userHash"], document=document,
                checkpoint=lambda check: checkpoint(collection, check, "seeder"),
                record_cleanup_failure=lambda error: teardown_failure("seeder", "remove-fault", error)))
        leecher = peers[1]
        source_path = f"/api/v1/downloads/{leecher['downloadId']}/sources"
        checkpoint("source", "identity", leecher["role"])
        source = poll("real local transfer source identity", lambda: next((row for row in data(
            leecher, "GET", source_path) if row.get("id") and row.get("userHash")), None))
        source_id = source["id"]
        if (not isinstance(source_id, str) or not re.fullmatch(r"[1-9][0-9]{0,18}", source_id)
                or int(source_id) > 9223372036854775807):
            raise RuntimeError("Local transfer source returned an invalid source ID")
        source_prefix = f"{source_path}/{source_id}"
        def source_ready():
            observed = data(leecher, "GET", source_prefix)
            if observed.get("id") != source_id or observed.get("userHash") != source["userHash"]:
                raise RuntimeError("Local transfer-source identity changed during proof")
        report["frontdoors"].append(prove_friend_frontdoor(
            request=lambda method, path, **kwargs: request(leecher, method, path, **kwargs),
            database=leecher["database"], prefix=source_prefix,
            route_template="/downloads/{id}/sources/{sourceId}", ready=source_ready,
            user_hash=source["userHash"], document=document,
            checkpoint=lambda check: checkpoint("source", check, leecher["role"]),
            record_cleanup_failure=lambda error: teardown_failure(leecher["role"], "remove-fault", error)))
        checkpoint("coverage", "route-count")
        report["requiredRoutes"] = 6
        report["provenRoutes"] = sum(len(frontdoor["failures"]) for frontdoor in report["frontdoors"])
        if report["provenRoutes"] != report["requiredRoutes"]:
            raise RuntimeError("Local friend frontdoor evidence is incomplete")
        report["status"] = "passed"
    except Exception as error:
        primary = current.copy()
        if isinstance(error, urllib.error.HTTPError) and type(error.code) is int and 100 <= error.code <= 599:
            primary["httpStatus"] = error.code
        report["error"] = f"{type(error).__name__}: {error}"
    finally:
        for peer in reversed(peers):
            process = peer.get("process")
            try:
                friend_write_fault(peer["database"], enabled=False)
            except Exception as error:
                teardown_failure(peer["role"], "remove-fault", error)
            finally:
                try:
                    package._shutdown_or_stop(peer["base"], process)
                    if process is not None and process.poll() != 0:
                        raise RuntimeError("Local friend peer did not stop gracefully")
                except Exception as error:
                    teardown_failure(peer["role"], "shutdown", error)
                finally:
                    if peer.get("log"):
                        try:
                            peer["log"].close()
                        except Exception as error:
                            teardown_failure(peer["role"], "close-log", error)
            try:
                database_exists = peer["database"].is_file()
            except OSError as error:
                teardown_failure(peer["role"], "inspect-database", error)
                continue
            if database_exists:
                check = "reopen-database"
                try:
                    rows = friend_database_rows(peer["database"])
                    with closing(sqlite3.connect(peer["database"].resolve().as_uri() + "?mode=ro", uri=True)) as connection:
                        integrity = connection.execute("PRAGMA quick_check").fetchone()
                        triggers = connection.execute(
                            "SELECT name FROM sqlite_master WHERE type='trigger' AND "
                            "(name LIKE 'harness_friend_failure_%' OR name='harness_search_completion_failure')"
                        ).fetchall()
                        if "expectedSearches" in peer:
                            check = "reopen-searches"
                            check_reopened_searches(connection, peer["expectedSearches"])
                            report["lateSearchPhase"]["persistedAcrossReopen"] = True
                            report["partialSearchPhase"]["persistedAcrossReopen"] = True
                            report["searchFinalizationFailure"]["verifiedAcrossReopen"] = True
                            report["completeSourceSearch"]["persistedAcrossReopen"] = True
                    if integrity != ("ok",) or triggers or (process is not None and process.poll() is None):
                        raise RuntimeError("Local friend fixture teardown or database integrity was incomplete")
                    if "storageSnapshot" in peer:
                        check = "reopen-storage"
                        if download_storage_snapshot(peer["database"], peer["downloadId"]) != peer["storageSnapshot"]:
                            raise RuntimeError("Allocated storage identity changed across shutdown/reopen")
                        # WHY: a second allocation can fail after the first snapshot.
                        # Verify every snapshot without assuming both were recorded.
                        if "sourcePreparationStorage" in report:
                            report["sourcePreparationStorage"]["persistedAcrossReopen"] = True
                    report.setdefault("finalDatabases", []).append({"profile": peer["profile"].name,
                        "friendRows": rows, "reopenedAfterShutdown": True, "integrity": "ok", "faultTriggersRemoved": True})
                except Exception as error:
                    teardown_failure(peer["role"], check, error)
        try:
            search_sockets.close()
        except OSError as error:
            teardown_failure("leecher-two", "close-search-sockets", error)
        try:
            write_report(root / "report.json", report)
        except Exception:
            report["status"] = "failed"
            teardown.append({"check": "write-report"})
    if report["status"] != "passed":
        raise FriendPeerError(primary, teardown)
    return report


def run_settings_cli_phase(executable: Path, profile: Path, rust_repo: Path) -> dict[str, object]:
    """Use the packaged offline command and inspect only its canonical row."""
    def command(*args: str, succeeds: bool = True, selected_profile: bool = True) -> str:
        argv = [str(executable)]
        if selected_profile:
            argv.extend(["--profile", str(profile)])
        argv.extend(["settings", *args])
        result = subprocess.run(argv, capture_output=True, text=True, encoding="utf-8", timeout=20)
        if (result.returncode == 0) != succeeds:
            raise RuntimeError(f"Offline settings command outcome differs: {result.stderr}")
        if succeeds:
            return result.stdout.rstrip("\r\n")
        return result.stderr

    def snapshot() -> tuple[int, str]:
        database = profile / rust_metadata.RUST_PROFILE_METADATA_FILE
        with closing(sqlite3.connect(database.resolve().as_uri() + "?mode=ro", uri=True)) as connection:
            row = connection.execute("SELECT revision,overrides_json FROM app_settings WHERE id=1").fetchone()
        if row is None:
            raise RuntimeError("Offline command did not initialize the typed settings row")
        return int(row[0]), str(row[1])

    if "--profile is required" not in command("get", "network.ed2kEnabled", succeeds=False, selected_profile=False):
        raise RuntimeError("Offline settings did not require an explicit profile")
    if command("get", "network.ed2kEnabled") != "true" or snapshot() != (1, "{}"):
        raise RuntimeError("Fresh offline settings did not resolve the compiled default at revision 1")
    if command("set", "network.nickname", "Sample") != "":
        raise RuntimeError("Successful settings set emitted unexpected stdout")
    if command("get", "network.nickname") != "Sample":
        raise RuntimeError("Settings get did not emit the single plain-text value")
    if command("set", "network.nickname", "Sample") != "" or snapshot()[0] != 3:
        raise RuntimeError("Explicit unchanged settings set did not advance its revision")
    defaults = rust_metadata.saved_settings_defaults(rust_repo)
    backend_default = defaults["network"]["nat"]["backendOrder"]["value"]
    backends = json.dumps(list(reversed(backend_default)), separators=(",", ":"))
    if command("set", "network.nat.backendOrder", backends) != "" or command("get", "network.nat.backendOrder") != backends:
        raise RuntimeError("Offline list values did not use one inline JSON argument")
    nickname_default = defaults["network"]["nickname"]["value"]
    if command("reset", "network.nickname") != "" or command("get", "network.nickname") != nickname_default:
        raise RuntimeError("Offline reset did not select the compiled default")
    before = snapshot()
    if before[0] != 5:
        raise RuntimeError("Offline command revisions include unexpected read-time writes")
    if "network.ed2kEnabled" not in command("set", "network.ed2kEnabled", "invalid", succeeds=False):
        raise RuntimeError("Offline syntax failure did not identify the canonical setting")
    if "network.hostnameLookup.dnsServers" not in command("set", "network.hostnameLookup.enabled", "true", succeeds=False):
        raise RuntimeError("Offline validation did not report its canonical dependent field")
    if snapshot() != before:
        raise RuntimeError("Invalid offline settings changed the document or revision")
    overrides = json.loads(before[1])
    if overrides != {"network": {"nat": {"backendOrder": json.loads(backends)}}}:
        raise RuntimeError("Offline edits retained default values or lost custom overrides")
    # A typed stored combination can become invalid after resolving defaults.
    # Reads must not repair it, while an explicit reset may restore validity.
    overrides["network"]["hostnameLookup"] = {"enabled": True}
    with closing(sqlite3.connect(profile / rust_metadata.RUST_PROFILE_METADATA_FILE)) as connection:
        with connection:
            connection.execute("UPDATE app_settings SET overrides_json=? WHERE id=1", (json.dumps(overrides),))
    unresolved = snapshot()
    command("get", "network.hostnameLookup.enabled", succeeds=False)
    if snapshot() != unresolved:
        raise RuntimeError("Offline read repaired invalid resolved settings")
    if command("reset", "network.hostnameLookup.enabled") != "" or command("get", "network.hostnameLookup.enabled") != "false" or snapshot()[0] != 6:
        raise RuntimeError("An explicit offline reset could not restore valid settings")
    return {"status": "passed", "revision": snapshot()[0], "plainSingleKeyOutput": True,
            "inlineJsonLists": True, "invalidWritesPreserved": True, "explicitProfileRequired": True,
            "canonicalFieldDiagnostics": True, "explicitDefaultResolutionRecovery": True}


def retained_peer_ratings(document, fetch, job_id: str) -> dict[str, int]:
    """Check both short pages, including an invalid rating-only row at the boundary."""
    path = "/downloads/{id}/comments"
    schema = response_json_schema(openapi_operation_response(document, "GET", path, 200), path)
    comments = []
    cursor = None
    for more in (True, False):
        query = {"limit": "3"}
        if cursor is not None:
            query["cursor"] = cursor
        page = fetch(f"/downloads/{job_id}/comments?" + urllib.parse.urlencode(query))
        validate_openapi_schema(document, schema, page)
        cursor = page["meta"]["nextCursor"]
        if page["meta"]["hasMore"] is not more or bool(cursor) != more:
            raise RuntimeError("Unexpected peer comments continuation")
        comments.extend((row["comment"], row["rating"]) for row in page["data"])
    if comments != [("zero", 0), ("low", 1), ("high", 5), ("six", 0), ("last", 0)]:
        raise RuntimeError("Peer comments or votes changed across retained pages")
    return {"comments": len(comments), "votes": sum(1 <= rating <= 5 for _, rating in comments)}


def run_retained_download_scale_phase(*, executable: Path, rust_repo: Path, root: Path,
                                      openapi_contract: Path) -> dict[str, object]:
    """Browse 100k retained jobs and reopen them through the packaged daemon.

    Reuse the existing profile, launch, shutdown and schema helpers. This is
    metadata-scale evidence, not the combined physical-library/container gate.
    """
    root.mkdir(parents=True, exist_ok=False)
    profile = root / "profile"
    port = choose_loopback_port()
    base_url = f"http://{REST_ADDR}:{port}"
    package = load_script_module("package_helpers_for_retained_scale", "smoke-rust-release-package.py")
    api_key = package.API_KEY
    process = handle = None
    report: dict[str, Any] = {"status": "failed", "fixture": "metadata-only",
                              "physicalLibraryQualified": False, "memoryLimitQualified": False}
    try:
        rust_client.write_rust_profile(
            profile,
            rust_repo=rust_repo,
            rest_addr=REST_ADDR,
            rest_port=port,
            api_key=api_key,
            local_only_discovery=True,
            settings={
                'storage.incomingDirectory': str(profile / 'incoming'),
                'network.nat.enabled': False,
                'sharing.scanOnStartup': False,
                'security.vpnGuard.mode': 'off',
            },
        )
        database = profile / rust_metadata.RUST_PROFILE_METADATA_FILE
        rust_metadata.edit_app_settings(rust_repo, database, {
            "network.autoConnect": False, "network.servers.autoReconnect": False,
            "network.ed2kEnabled": False, "network.kadEnabled": False,
        })
        fixture = rust_metadata.seed_retained_download_scale(database)
        comment_job = rust_metadata.seed_legacy_peer_ratings(database)
        report["fixtureCounts"] = fixture
        document = load_openapi_document(openapi_contract)
        schema = response_json_schema(openapi_operation_response(document, "GET", "/downloads", 200), "/downloads")
        process, handle = package._start_daemon(executable, profile, root / "daemon.log")

        def ready():
            if process.poll() is not None:
                raise RuntimeError(f"Retained-scale daemon exited: {process.returncode}")
            try:
                return http_json(base_url, "/api/v1/status", api_key=api_key, timeout_seconds=2.0)
            except (OSError, TimeoutError, urllib.error.URLError, json.JSONDecodeError):
                return None

        wait_until("retained-scale REST readiness", 120.0, ready)
        report["listener"] = verify_listener_receipt(profile, base_url)
        expected_counts = {"waiting": fixture["queued"], "downloadCount": fixture["jobs"]}
        stats = ready()["data"]["stats"]
        report["dashboardCounts"] = {"waiting": stats["downloadResources"]["waiting"], "downloadCount": stats["downloadCount"]}
        if report["dashboardCounts"] != expected_counts:
            raise RuntimeError("Retained-scale dashboard counts differ from the seeded jobs")
        def fetch(path):
            return http_json(base_url, "/api/v1" + path, api_key=api_key, timeout_seconds=30.0)

        report["views"] = rust_rest_conformance.prove_retained_download_pages(
            fetch, fixture, validate_first_page=lambda payload: validate_openapi_schema(document, schema, payload),
        )
        report["peerComments"] = retained_peer_ratings(document, fetch, comment_job)
        package._graceful_shutdown(base_url, process)
        handle.close()
        handle = None
        if (profile / LISTENER_RECEIPT_FILE).exists():
            raise RuntimeError("Retained-scale listener receipt survived shutdown")
        process, handle = package._start_daemon(executable, profile, root / "restart.log")
        wait_until("reopened retained-scale REST readiness", 120.0, ready)
        stats = ready()["data"]["stats"]
        if {"waiting": stats["downloadResources"]["waiting"], "downloadCount": stats["downloadCount"]} != expected_counts:
            raise RuntimeError("Retained job counts changed across clean restart")
        if retained_peer_ratings(document, fetch, comment_job) != report["peerComments"]:
            raise RuntimeError("Peer ratings changed after reopening the retained profile")
        report["restartCountsPreserved"] = True
        report["status"] = "passed"
    except Exception as error:
        report["error"] = f"{type(error).__name__}: {error}"
    finally:
        try:
            if process is not None and process.poll() is None:
                package._graceful_shutdown(base_url, process)
            if process is not None and process.returncode != 0:
                raise RuntimeError(f"Retained-scale daemon exited {process.returncode}")
            report["teardown"] = "graceful" if process is not None else "not-started"
        except Exception as error:
            report.update(status="failed", teardown=f"forced: {error}")
            if process is not None:
                rust_client.stop_process_tree(process)
        finally:
            if handle is not None:
                handle.close()
        write_report(root / "report.json", report)
    if report["status"] != "passed":
        raise RuntimeError(f"Retained download scale proof failed; evidence: {root / 'report.json'}")
    return report


def staged_executable(output_root: Path) -> Path:
    """Returns the orchestrator-staged regular daemon for this host OS."""

    return rust_client.staged_executable(output_root)


def choose_loopback_port() -> int:
    """Reserves an ephemeral loopback port long enough to select its number."""

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind((REST_ADDR, 0))
        return int(listener.getsockname()[1])


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def source_revision(rust_repo: Path) -> str:
    """Identify the checkout, which can differ from the dispatch workflow's SHA."""

    completed = subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=rust_repo,
        capture_output=True,
        text=True,
        check=False,
    )
    if completed.returncode == 0:
        return completed.stdout.strip()
    return os.environ.get("GITHUB_SHA", "").strip() or "unknown"


def write_report(path: Path, report: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")


def run_campaign(*, ready_timeout_seconds: float = 60.0, rust_repo: Path | None = None,
                 openapi_contract: Path | None = None,
                 registered_stage: bool = False,
                 category_reopen_only: bool = False) -> tuple[dict[str, Any], Path]:
    workspace_root = get_required_emule_workspace_root()
    output_root = get_workspace_output_root()
    rust_repo = (rust_repo or workspace_root / "repos" / "emulebb-rust").resolve()
    if openapi_contract is not None:
        openapi_contract = openapi_contract.resolve()
        if not openapi_contract.is_file():
            raise RuntimeError("Selected OpenAPI contract must be an existing file")
    for selected in (rust_repo, openapi_contract):
        if selected is not None and not any(selected.resolve().is_relative_to(workspace_root / boundary)
                                             for boundary in ("repos", "workspaces")):
            raise RuntimeError("Selected REST sources must remain inside workspace source boundaries")
    identity = rust_client.verified_runtime_stage(rust_repo, output_root) if registered_stage else None
    executable = Path(identity["executable"]) if identity else staged_executable(output_root)
    if not rust_repo.is_dir():
        raise RuntimeError(f"emulebb-rust source is missing: {rust_repo}")
    if not executable.is_file():
        raise RuntimeError(f"staged emulebb-rust daemon is missing: {executable}")

    run_id = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    run_root = output_root / "reports" / "rust-rest-openapi-ci" / run_id
    profile_dir = output_root / "profiles" / "rust-rest-openapi-ci" / run_id
    report_path = run_root / "report.json"
    report: dict[str, Any] = {
        "schema": "emulebb.rust-rest-openapi-ci.v1",
        "runId": run_id,
        "status": "failed",
        "scope": "category-reopen" if category_reopen_only else "full",
        "networkMode": "local-disabled",
        "restLoopback": True,
        "sourceRevision": source_revision(rust_repo),
        "sourcePath": str(rust_repo),
        "openapiContract": str(openapi_contract or rust_rest_conformance.RUST_OPENAPI_CONTRACT_PATH),
        "executableSha256": sha256_file(executable),
    }
    if identity:
        report["sourceRevision"] = identity["source"]["revision"]
        report["runtimeStageReceipt"] = identity["receipt"]
        report["runtimeStageTarget"] = identity["target"]
        report["workstream"] = identity["workstream"]
    if category_reopen_only:
        report["networkMode"] = "loopback-direct-local-only"
        report["teardown"] = "unconfirmed"
        try:
            phase = run_category_persistence_phase(
                executable=executable, rust_repo=rust_repo, root=profile_dir / "category-persistence-phase",
                openapi_contract=openapi_contract or rust_rest_conformance.RUST_OPENAPI_CONTRACT_PATH,
            )
            report.update(status="passed", categoryPersistencePhase=phase, teardown=phase["teardown"])
        except CategoryPersistenceError as exc:
            report["categoryPersistencePhase"] = exc.evidence
            report["teardown"] = "graceful" if exc.evidence["gracefulTeardown"] else "unconfirmed"
            report["error"] = str(exc)
        except Exception as exc:  # noqa: BLE001 - keep the replay verdict on fixture setup failure
            report["error"] = f"{type(exc).__name__}: {exc}"
        write_report(report_path, report)
        return report, report_path

    contract_shared_root = profile_dir / "contract-shared-root"
    daemon_log = run_root / "daemon.log"
    port = choose_loopback_port()
    base_url = f"http://{REST_ADDR}:{port}"
    rust_client.write_rust_profile(
        profile_dir,
        rust_repo=rust_repo,
        rest_addr=REST_ADDR,
        rest_port=port,
        api_key=API_KEY,
        local_only_discovery=True,
        settings={
            'storage.incomingDirectory': str(profile_dir / 'incoming'),
            'network.nat.enabled': False,
            'sharing.scanOnStartup': False,
            'security.vpnGuard.mode': 'off',
        },
    )
    metadata_path = profile_dir / rust_metadata.RUST_PROFILE_METADATA_FILE
    rust_metadata.edit_app_settings(rust_repo, metadata_path, {
        "network.autoConnect": False, "network.servers.autoReconnect": False,
        "network.ed2kEnabled": False, "network.kadEnabled": False,
    })
    run_root.mkdir(parents=True, exist_ok=True)
    handle = daemon_log.open("w", encoding="utf-8", newline="\n")
    process = None
    try:
        report["settingsCliPhase"] = run_settings_cli_phase(
            executable, profile_dir / "settings-cli-proof", rust_repo,
        )
        process = rust_client.spawn_rust_daemon(executable, profile_dir, output_handle=handle)

        def rest_ready() -> object | None:
            if process is not None and process.poll() is not None:
                raise RuntimeError(f"Rust daemon exited before REST readiness (code {process.returncode}).")
            try:
                return http_json(base_url, "/api/v1/status", api_key=API_KEY, timeout_seconds=2.0)
            except (OSError, TimeoutError, urllib.error.URLError, json.JSONDecodeError):
                return None

        wait_until("Rust REST ready", ready_timeout_seconds, rest_ready)
        report["listenerReceiptPhase"] = verify_listener_receipt(profile_dir, base_url)
        refused = subprocess.run(
            [str(executable), "--profile", str(profile_dir), "settings", "get", "network.ed2kEnabled"],
            capture_output=True, text=True, encoding="utf-8", timeout=20,
        )
        if refused.returncode == 0 or "profile is already in use" not in refused.stderr:
            raise RuntimeError("Offline settings command bypassed the running daemon's profile lease")
        report["settingsCliPhase"]["runningProfileRefused"] = True
        report["requestBodyLimitPhase"] = prove_request_body_limits(
            base_url, openapi_contract or rust_rest_conformance.RUST_OPENAPI_CONTRACT_PATH,
        )
        previous_contract_shared_root = os.environ.get("EMULEBB_REST_CONTRACT_SHARED_ROOT")
        os.environ["EMULEBB_REST_CONTRACT_SHARED_ROOT"] = str(contract_shared_root)
        try:
            report["conformance"] = rust_rest_conformance.run_response_conformance(
                base_url,
                API_KEY,
                budget="contract",
                **({"openapi_path": openapi_contract} if openapi_contract else {}),
            )
        finally:
            if previous_contract_shared_root is None:
                os.environ.pop("EMULEBB_REST_CONTRACT_SHARED_ROOT", None)
            else:
                os.environ["EMULEBB_REST_CONTRACT_SHARED_ROOT"] = previous_contract_shared_root
        # Retain only a harness-owned stage when a profile, socket or REST operation fails.
        progress = {"stage": "setup"}
        try:
            report["serverUdpRestart"] = run_server_udp_restart(
                executable=executable, rust_repo=rust_repo, root=profile_dir / "server-udp-restart",
                openapi_contract=openapi_contract or rust_rest_conformance.RUST_OPENAPI_CONTRACT_PATH,
                progress=progress,
            )
        except Exception as error:
            report["serverUdpRestart"] = {"status": "failed", **progress}
            raise RuntimeError("Local server UDP restart proof failed") from error
        report["friendPeerPhase"] = run_friend_peer_phase(
            executable=executable, rust_repo=rust_repo, root=profile_dir / "friend-peer-phase",
            openapi_contract=openapi_contract or rust_rest_conformance.RUST_OPENAPI_CONTRACT_PATH,
        )
        report["kadPersistencePhase"] = run_kad_persistence_phase(
            executable=executable, rust_repo=rust_repo, root=profile_dir / "kad-persistence-phase",
            openapi_contract=openapi_contract or rust_rest_conformance.RUST_OPENAPI_CONTRACT_PATH,
        )
        report["categoryPersistencePhase"] = run_category_persistence_phase(
            executable=executable, rust_repo=rust_repo, root=profile_dir / "category-persistence-phase",
            openapi_contract=openapi_contract or rust_rest_conformance.RUST_OPENAPI_CONTRACT_PATH,
        )
        report["retainedDownloadScalePhase"] = run_retained_download_scale_phase(
            executable=executable, rust_repo=rust_repo, root=profile_dir / "retained-download-scale-phase",
            openapi_contract=openapi_contract or rust_rest_conformance.RUST_OPENAPI_CONTRACT_PATH,
        )
        if os.name == "nt":
            from emule_test_harness.rust_shared_library_fixture import prove_locked_read_recovery

            failure_context: dict[str, object] = {"stage": "setup"}
            try:
                report["lockedReadRecovery"] = prove_locked_read_recovery(
                    base_url=base_url, api_key=API_KEY,
                    root=profile_dir / "locked-read", database=metadata_path, failure_context=failure_context,
                )
            except Exception as error:
                # Never copy exception text from SQLite or the file system into this report.
                report["lockedReadRecovery"] = {"status": "failed", **failure_context}
                raise RuntimeError("Windows locked read recovery failed") from error
        report["status"] = "passed"
    except rust_rest_conformance.RestConformanceError as exc:
        report["conformance"] = exc.summary
        report["error"] = "live REST/OpenAPI response conformance failed"
    except CategoryPersistenceError as exc:
        report["categoryPersistencePhase"] = exc.evidence
        report["error"] = str(exc)
    except FriendPeerError as exc:
        report["friendPeerPhase"] = exc.evidence
        report["error"] = str(exc)
    except KadPersistenceError as exc:
        report["kadPersistencePhase"] = exc.evidence
        report["error"] = str(exc)
    except Exception as exc:  # noqa: BLE001 - retain CI launch failures in the report
        report["error"] = f"{type(exc).__name__}: {exc}"
    finally:
        if process is not None and process.poll() is None:
            try:
                http_json(
                    base_url,
                    "/api/v1/app/shutdown",
                    api_key=API_KEY,
                    method="POST",
                    body={"confirmShutdown": True},
                    timeout_seconds=5.0,
                )
                process.wait(timeout=20.0)
                report["teardown"] = "graceful"
                if (profile_dir / LISTENER_RECEIPT_FILE).exists():
                    report["status"] = "failed"
                    report["error"] = "REST listener receipt survived graceful daemon shutdown"
                elif "listenerReceiptPhase" in report:
                    report["listenerReceiptPhase"]["removedOnShutdown"] = True
            except Exception as exc:  # noqa: BLE001 - teardown evidence must survive
                report["teardown"] = f"forced: {type(exc).__name__}: {exc}"
                rust_client.stop_process_tree(process)
        elif process is not None:
            report["teardown"] = f"already-exited: {process.returncode}"
        else:
            report["teardown"] = "not-started"
        handle.close()
        write_report(report_path, report)
    return report, report_path


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ready-timeout-seconds", type=float, default=60.0)
    parser.add_argument("--rust-repo", type=Path)
    parser.add_argument("--openapi-contract", type=Path)
    parser.add_argument("--registered-stage", action="store_true")
    parser.add_argument("--category-reopen-only", action="store_true",
                        help="Replay the category persistence phase without full REST conformance.")
    args = parser.parse_args(argv)
    if args.ready_timeout_seconds <= 0:
        raise ValueError("--ready-timeout-seconds must be positive.")
    selected = {}
    if args.rust_repo:
        selected["rust_repo"] = args.rust_repo
    if args.openapi_contract:
        selected["openapi_contract"] = args.openapi_contract
    if args.registered_stage:
        selected["registered_stage"] = True
    if args.category_reopen_only:
        selected["category_reopen_only"] = True
    report, report_path = run_campaign(ready_timeout_seconds=args.ready_timeout_seconds, **selected)
    print(json.dumps({"report": str(report_path), "status": report["status"], "teardown": report["teardown"]}))
    return 0 if report["status"] == "passed" else 1


if __name__ == "__main__":
    raise SystemExit(main())
