"""Builds catalog registrations from immutable deterministic evidence receipts."""

from __future__ import annotations

import argparse
import base64
import hashlib
import ipaddress
import json
import os
import re
from pathlib import Path
from typing import Any, Callable

from emule_test_harness import diag_event_runs
from emule_test_harness import buddy_callback_diagnostic_evidence
from emule_test_harness import build_provenance
from emule_test_harness import client_udp_diagnostic_evidence
from emule_test_harness import direct_callback_diagnostic_evidence
from emule_test_harness import docker_ed2k_source_publisher
from emule_test_harness import ed2k_protocol_cases
from emule_test_harness import ed2k_wire
from emule_test_harness import kad_nodes
from emule_test_harness import legacy_offer_evidence
from emule_test_harness import native_slot_recycle
from emule_test_harness import relayed_reask_diagnostic_evidence
from emule_test_harness import rust_ed2k
from emule_test_harness import server_callback_diagnostic_evidence
from emule_test_harness import server_login_diagnostic_evidence
from emule_test_harness import server_search_diagnostic_evidence
from emule_test_harness import server_source_diagnostic_evidence
from emule_test_harness import server_tcp_metadata_diagnostic_evidence
from emule_test_harness import server_udp_metadata_diagnostic_evidence
from emule_test_harness import server_udp_source_diagnostic_evidence
from emule_test_harness import scripted_ed2k_udp_source
from emule_test_harness import soak_build_refresh
from emule_test_harness import transfer_diagnostic_evidence

TRANSFER_SUITE = "deterministic-two-client-transfer"
TRANSFER_RUNNER_PATH = "scripts/deterministic-two-client-transfer.py"
CLIENT_UDP_SUITE = "emulebb-rust-reask-cross-client"
CLIENT_UDP_RUNNER_PATH = "scripts/emulebb-rust-reask-cross-client.py"
PROFILE_AUTHORITY = "harness-generated-ephemeral-local-profiles"
RUN_DIRECTORY_PATTERN = re.compile(r"^(?P<stamp>\d{8}T\d{6}Z)-")
GIT_REVISION_PATTERN = re.compile(r"^[0-9a-f]{40}$")
SHA256_PATTERN = re.compile(r"^[0-9a-f]{64}$")
ED2K_HASH_PATTERN = re.compile(r"^[0-9a-f]{32}$")
COMMAND_ID_PATTERN = re.compile(r"^[0-9a-f]{32}$")
SERVER_LOGIN_SCENARIO = "server-login-request"
SERVER_CALLBACK_SCENARIO = "server-callback-reply"
DIRECT_CALLBACK_SCENARIO = "direct-callback"
BUDDY_CALLBACK_SCENARIO = "buddy-callback"
RELAYED_REASK_SCENARIO = "relayed-reask"
SERVER_KEYWORD_SEARCH_SCENARIO = "server-keyword-search"
SERVER_ADVANCED_SEARCH_SCENARIO = "server-advanced-search"
SERVER_TCP_SOURCE_SCENARIO = "server-tcp-source"
SERVER_TCP_METADATA_SCENARIO = "server-tcp-metadata"
SERVER_UDP_METADATA_SCENARIO = "server-udp-metadata"
SERVER_UDP_SOURCE_SCENARIOS = {
    1: "server-udp-source-v1",
    2: "server-udp-source-v2",
}
SERVER_UDP_SOURCE_TRANSCRIPTS = {
    version: f"server-udp-source-v{version}-transcript.json"
    for version in SERVER_UDP_SOURCE_SCENARIOS
}
SERVER_SEARCH_VARIANTS = {
    SERVER_KEYWORD_SEARCH_SCENARIO: server_search_diagnostic_evidence.KEYWORD_VARIANT,
    SERVER_ADVANCED_SEARCH_SCENARIO: server_search_diagnostic_evidence.ADVANCED_VARIANT,
}
SERVER_SEARCH_COVERAGE_IDS = tuple(
    sorted(
        {
            coverage_id
            for coverage_ids in server_search_diagnostic_evidence.COVERAGE_IDS_BY_VARIANT.values()
            for coverage_id in coverage_ids
        }
    )
)
SERVER_SEARCH_EVIDENCE_LAYERS = (
    "codec-transcript",
    "deterministic-state-machine",
    "local-cross-client",
)
SERVER_SOURCE_FILE_HASH = "22334455667788990011aabbccddeeff"
SERVER_SOURCE_FILE_NAME = "deterministic-server-source.bin"
SERVER_SOURCE_FILE_SIZE = 67_890
SERVER_SOURCE_PUBLISHER_NICK = "emulebb-harness-source-publisher"
SERVER_SOURCE_PUBLISHER_HASH = "32547698badcfe1021436587a9cbed0f"
SERVER_METADATA_SEED_NAME = "seed-before-server-ident"
SERVER_UDP_METADATA_SEED_NAME = "seed-before-server-ident"
SERVER_UDP_METADATA_SEED_DESCRIPTION = "seed metadata before server reply"
RELAYED_REASK_FILE_HASH = "44556677889900112233aabbccddeeff"
RELAYED_REASK_FILE_NAME = "deterministic-relayed-reask.bin"
RELAYED_REASK_FILE_SIZE = 34_567
RELAYED_REASK_SOURCE_USER_HASH = "527496b8dafc1e30527496b8dafc7e10"
RELAYED_REASK_BUDDY_ID = "6385a7c9eb0d2f416385a7c9eb0d8f21"
RELAYED_REASK_QUEUE_RANK = 37
BUDDY_CALLBACK_FILE_HASH = "557799bbddff1133557799bbddffb133"
BUDDY_CALLBACK_BUDDY_USER_HASH = "6486a8caec0e20426486a8caec0e7e10"
BUDDY_CALLBACK_BUDDY_ID = "7597b9dbfd1f31537597b9dbfd1f9131"
BUDDY_CALLBACK_REQUESTER_USER_HASH = "86a8caec0e20426486a8caec0e20a242"
BUDDY_CALLBACK_BUDDY_CLIENT_ID = 7
BUDDY_CALLBACK_TARGET_PEER_HELLO_CLIENT_ID = 0
SERVER_IDENT_NAME = "emulebb-local-e2e"
SERVER_IDENT_DESCRIPTION = "Workspace deterministic eMuleBB live E2E server"
SERVER_UDP_METADATA_FILE_HASH = "11223344556677889900AABBCCDDEEFF"
SERVER_UDP_METADATA_FILE_NAME = "deterministic-udp-metadata-file.bin"
SERVER_UDP_METADATA_FILE_SIZE = 54_321
SERVER_UDP_METADATA_PUBLISHER_NICK = "emulebb-harness-udp-metadata-publisher"
SERVER_CALLBACK_REQUESTER_HASH = "426486A8CAEC0E20426486A8CAEC6E00"
SERVER_CALLBACK_REQUESTER_NICK = "emulebb-harness-callback-requester"
SERVER_CALLBACK_FILE_HASH = "33445566778899001122AABBCCDDEEFF"
SERVER_CALLBACK_FILE_NAME = "deterministic-server-callback.bin"
SERVER_CALLBACK_FILE_SIZE = 23_456
SERVER_CALLBACK_TIMEOUT_SECONDS = 20.0
LOWID_SERVER_CALLBACK_COVERAGE_ID = "lowid.server-callback"
SERVER_LOGIN_CASE_AUTHORITY = {
    "plain-server-plain-clients": {
        "transportPlan": ("plaintext",),
        "flags": (False, False, False, False),
        "rustServerMetadataMode": "known",
        "coverageId": "server.connect.plaintext",
    },
    "obfuscated-preferred-fallback": {
        "transportPlan": ("obfuscated", "plaintext"),
        "flags": (False, True, True, False),
        "rustServerMetadataMode": "endpoint-only",
        "coverageId": "server.connect.fallback",
    },
    "obfuscated-required": {
        "transportPlan": ("obfuscated",),
        "flags": (True, True, True, True),
        "rustServerMetadataMode": "known",
        "coverageId": "server.connect.obfuscated",
    },
}


def _object(value: Any, field: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ValueError(f"{field} must be an object")
    return value


def _positive_int(value: Any, field: str) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or value <= 0:
        raise ValueError(f"{field} must be a positive integer")
    return value


def _nonnegative_int(value: Any, field: str) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or value < 0:
        raise ValueError(f"{field} must be a non-negative integer")
    return value


def _lower_hex(value: Any, pattern: re.Pattern[str], field: str) -> str:
    if not isinstance(value, str) or pattern.fullmatch(value) is None:
        raise ValueError(f"{field} is malformed")
    return value


def _canonical_ipv4_endpoint(value: Any, field: str) -> tuple[str, int]:
    if not isinstance(value, str) or value.count(":") != 1:
        raise ValueError(f"{field} must be canonical IPv4 host:port")
    host, port_text = value.rsplit(":", 1)
    try:
        canonical_host = str(ipaddress.IPv4Address(host))
        port = int(port_text)
    except (ipaddress.AddressValueError, ValueError) as exc:
        raise ValueError(f"{field} must be canonical IPv4 host:port") from exc
    if canonical_host != host or not 1 <= port <= 65535 or str(port) != port_text:
        raise ValueError(f"{field} must be canonical IPv4 host:port")
    return host, port


def _file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _first_difference(left: Any, right: Any, path: str = "$") -> str | None:
    if type(left) is not type(right):
        return path
    if isinstance(left, dict):
        if set(left) != set(right):
            return path
        for key in sorted(left):
            difference = _first_difference(left[key], right[key], f"{path}.{key}")
            if difference is not None:
                return difference
        return None
    if isinstance(left, list):
        if len(left) != len(right):
            return path
        for index, (left_item, right_item) in enumerate(zip(left, right, strict=True)):
            difference = _first_difference(
                left_item,
                right_item,
                f"{path}[{index}]",
            )
            if difference is not None:
                return difference
        return None
    return path if left != right else None


def _path_within(value: Any, root: Path, field: str) -> Path:
    if not isinstance(value, str) or not value:
        raise ValueError(f"{field} must be a non-empty path")
    path = Path(value).resolve()
    if not path.is_relative_to(root) or not path.is_file():
        raise ValueError(
            f"{field} must resolve to a file under the immutable run directory"
        )
    return path


def _directory_within(value: Any, root: Path, field: str) -> Path:
    if not isinstance(value, str) or not value:
        raise ValueError(f"{field} must be a non-empty path")
    path = Path(value).resolve()
    if not path.is_relative_to(root) or not path.is_dir():
        raise ValueError(
            f"{field} must resolve to a directory under the immutable run directory"
        )
    return path


def _json_object_file(path: Path, field: str) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"{field} is not a readable JSON file") from exc
    return _object(value, field)


def _profile_by_client_key(profiles: dict[str, Any], client_key: str) -> dict[str, Any]:
    matches = [
        row
        for row in profiles.values()
        if isinstance(row, dict) and row.get("client_key") == client_key
    ]
    if len(matches) != 1:
        raise ValueError(f"profiles must contain exactly one {client_key} subject")
    return matches[0]


def _exact_wire_check(diagnostics: dict[str, Any], name: str) -> dict[str, Any]:
    wire_checks = _object(diagnostics.get("wireChecks"), "diagnostics.wireChecks")
    check = _object(wire_checks.get(name), f"diagnostics.wireChecks.{name}")
    matched = _positive_int(
        check.get("matchedFrameCount"),
        f"diagnostics.wireChecks.{name}.matchedFrameCount",
    )
    if check.get("ok") is not True:
        raise ValueError(f"diagnostics.wireChecks.{name} is not green")
    if (
        check.get("leftFrameCount") != matched
        or check.get("rightFrameCount") != matched
    ):
        raise ValueError(f"diagnostics.wireChecks.{name} is not an exact frame match")
    if (
        check.get("unmatchedLeftFrameCount") != 0
        or check.get("unmatchedRightFrameCount") != 0
    ):
        raise ValueError(f"diagnostics.wireChecks.{name} contains unmatched frames")
    return check


def _exact_startup_check(diagnostics: dict[str, Any], name: str) -> dict[str, Any]:
    startup_checks = _object(
        diagnostics.get("startupChecks"), "diagnostics.startupChecks"
    )
    check = _object(startup_checks.get(name), f"diagnostics.startupChecks.{name}")
    matched = _positive_int(
        check.get("matchedFrameCount"),
        f"diagnostics.startupChecks.{name}.matchedFrameCount",
    )
    if check.get("ok") is not True:
        raise ValueError(f"diagnostics.startupChecks.{name} is not green")
    if (
        check.get("leftFrameCount") != matched
        or check.get("rightFrameCount") != matched
    ):
        raise ValueError(
            f"diagnostics.startupChecks.{name} is not an exact frame match"
        )
    if (
        check.get("unmatchedLeftFrameCount") != 0
        or check.get("unmatchedRightFrameCount") != 0
    ):
        raise ValueError(f"diagnostics.startupChecks.{name} contains unmatched frames")
    return check


def _green_startup_check(diagnostics: dict[str, Any], name: str) -> dict[str, Any]:
    startup_checks = _object(
        diagnostics.get("startupChecks"), "diagnostics.startupChecks"
    )
    check = _object(startup_checks.get(name), f"diagnostics.startupChecks.{name}")
    if check.get("ok") is not True:
        raise ValueError(f"diagnostics.startupChecks.{name} is not green")
    return check


def _derived_transfer_coverage_ids(diagnostics: dict[str, Any]) -> list[str]:
    _exact_startup_check(diagnostics, "multipacketRequestFrames")
    _exact_startup_check(diagnostics, "multipacketAnswerFrames")
    _green_startup_check(diagnostics, "multipacketRequestSemantics")
    _green_startup_check(diagnostics, "multipacketAnswerSemantics")
    _exact_startup_check(diagnostics, "hashsetRequestFrames")
    _exact_startup_check(diagnostics, "hashsetAnswerFrames")
    _green_startup_check(diagnostics, "hashsetRequestSemantics")
    _green_startup_check(diagnostics, "hashsetAnswerSemantics")
    manifest = _green_startup_check(diagnostics, "persistedManifest")
    manifest_checks = _object(
        manifest.get("checks"),
        "diagnostics.startupChecks.persistedManifest.checks",
    )
    if not manifest_checks or any(
        value is not True for value in manifest_checks.values()
    ):
        raise ValueError("diagnostics startup manifest checks are not all green")
    _positive_int(manifest.get("md4HashsetCount"), "persisted MD4 hashset count")
    _positive_int(manifest.get("aichHashsetCount"), "persisted AICH hashset count")
    _exact_wire_check(diagnostics, "requestFrames")
    payload = _exact_wire_check(diagnostics, "payloadFrames")
    opcodes = payload.get("opcodes")
    if (
        not isinstance(opcodes, list)
        or not opcodes
        or not all(isinstance(value, str) for value in opcodes)
    ):
        raise ValueError(
            "diagnostics.wireChecks.payloadFrames.opcodes must be a non-empty string list"
        )
    observed = set(opcodes)
    coverage_ids = [
        "peer.startup.aich",
        "peer.startup.multipacket-ext2",
        "queue.admission",
    ]
    if diagnostics.get("metadataRecoveryRequired") is True:
        metadata_recovery = _object(
            diagnostics.get("metadataRecovery"),
            "diagnostics.metadataRecovery",
        )
        if (
            metadata_recovery.get("ok") is not True
            or metadata_recovery.get("sourceMatch") is not True
        ):
            raise ValueError("diagnostics metadata recovery is not green")
        coverage_ids.append("peer.startup.metadata-recovery")
    if observed.intersection(transfer_diagnostic_evidence.UNCOMPRESSED_PAYLOAD_OPCODES):
        coverage_ids.append("transfer.block.uncompressed")
    if observed.intersection(transfer_diagnostic_evidence.COMPRESSED_PAYLOAD_OPCODES):
        coverage_ids.append("transfer.block.compressed")
    return sorted(coverage_ids)


def _derived_server_search_coverage_ids(
    report: dict[str, Any], diagnostics: dict[str, Any]
) -> list[str]:
    search_value = diagnostics.get("serverSearch")
    if search_value is None:
        if report.get("transfer_scenario") in SERVER_SEARCH_VARIANTS:
            raise ValueError("server search scenario has no diagnostic evidence")
        return []
    scenario = report.get("transfer_scenario")
    variant = SERVER_SEARCH_VARIANTS.get(scenario)
    if variant is None:
        raise ValueError("server search evidence requires a server search scenario")
    search = _object(search_value, "diagnostics.serverSearch")
    if search.get("schema") != server_search_diagnostic_evidence.SCHEMA:
        raise ValueError("server search diagnostics use an unexpected schema")
    if search.get("ok") is not True or search.get("failures") != []:
        raise ValueError("server search diagnostics are not complete")
    if search.get("variant") != variant:
        raise ValueError("server search diagnostics use an unexpected variant")

    expected_ids = list(
        server_search_diagnostic_evidence.COVERAGE_IDS_BY_VARIANT[variant]
    )
    claims = _object(
        search.get("coverageClaims"), "diagnostics.serverSearch.coverageClaims"
    )
    if search.get("observedCoverageIds") != expected_ids:
        raise ValueError("server search diagnostic observations are not exact")
    if claims.get("eligibleCoverageIds") != expected_ids:
        raise ValueError("server search diagnostic claims are not exact")
    if claims.get("evidenceLayers") != list(SERVER_SEARCH_EVIDENCE_LAYERS):
        raise ValueError("server search diagnostic evidence layers are not canonical")

    checks = _object(report.get("checks"), "checks")
    if checks.get("client_server_search_diagnostics") != search:
        raise ValueError(
            "server search diagnostics do not match the pre-transfer snapshot"
        )

    fixture = _object(report.get("server_search_fixture"), "server_search_fixture")
    fixture_hash = _lower_hex(
        fixture.get("hash"),
        ED2K_HASH_PATTERN,
        "server_search_fixture.hash",
    )
    fixture_name = fixture.get("name")
    if not isinstance(fixture_name, str) or not fixture_name:
        raise ValueError("server_search_fixture.name must be a non-empty string")
    fixture_size = _positive_int(fixture.get("size"), "server_search_fixture.size")
    expected_criteria = (
        {}
        if variant == server_search_diagnostic_evidence.KEYWORD_VARIANT
        else {
            "minSizeBytes": fixture_size,
            "maxSizeBytes": fixture_size,
        }
    )
    if search.get("criteria") != expected_criteria:
        raise ValueError("server search diagnostics use unexpected criteria")
    expected_file = {
        "hash": fixture_hash,
        "name": fixture_name,
        "size": fixture_size,
    }
    if search.get("expectedFile") != expected_file:
        raise ValueError(
            "server search expected file does not match server_search_fixture"
        )
    transfer_fixture = _object(report.get("fixture"), "fixture")
    if fixture_hash == str(
        diagnostics.get("fileHash") or ""
    ).casefold() or fixture_name == transfer_fixture.get("name"):
        raise ValueError(
            "server search fixture is not isolated from the MFC transfer fixture"
        )

    def require_fixture_row(value: Any, field: str, *, rust_rest: bool = False) -> dict[str, Any]:
        row = _object(value, field)
        names = [row[key] for key in ("name", "displayName") if key in row]
        sizes = [row[key] for key in ("size", "sizeBytes") if key in row]
        if (
            str(row.get("hash") or "").casefold() != fixture_hash
            or not names
            or any(value != fixture_name for value in names)
            or not sizes
            or any(value != (str(fixture_size) if rust_rest else fixture_size) for value in sizes)
        ):
            raise ValueError(f"{field} does not match server_search_fixture")
        return row

    publication = require_fixture_row(
        fixture.get("publication"),
        "server_search_fixture.publication",
    )
    if (
        publication.get("indexed") is not True
        or publication.get("requested_size") != fixture_size
    ):
        raise ValueError(
            "server_search_fixture publication is not an exact indexed observation"
        )
    publication_result = require_fixture_row(
        publication.get("search_result"),
        "server_search_fixture.publication.search_result",
    )
    publisher = _object(fixture.get("publisher"), "server_search_fixture.publisher")
    if not isinstance(publisher.get("nickname"), str) or not publisher["nickname"]:
        raise ValueError(
            "server_search_fixture.publisher.nickname must be a non-empty string"
        )
    publisher_port = _positive_int(
        publisher.get("tcpPort"),
        "server_search_fixture.publisher.tcpPort",
    )
    publisher_login = _object(
        publisher.get("login"), "server_search_fixture.publisher.login"
    )
    publisher_id = _positive_int(
        publisher_login.get("assigned_id"),
        "server_search_fixture.publisher.login.assigned_id",
    )
    expected_id_kind = (
        "low-id" if publisher_id < ed2k_wire.LOW_ID_CEILING else "high-id"
    )
    if publisher_login.get("id_kind") != expected_id_kind:
        raise ValueError("server search publisher login ID class is inconsistent")
    if (
        publication_result.get("result_source_id") != publisher_id
        or publication_result.get("result_source_port") != publisher_port
    ):
        raise ValueError(
            "server search publication is not joined to the neutral publisher"
        )
    publication_source = _object(
        publication.get("search_source"),
        "server_search_fixture.publication.search_source",
    )
    if (
        publication_source.get("id") != publisher_id
        or publication_source.get("port") != publisher_port
    ):
        raise ValueError(
            "server search publication source reference is not the neutral publisher"
        )
    if publication.get("hash") is None:
        raise ValueError("server_search_fixture publication has no hash")

    network = _object(report.get("network"), "network")
    ports = _object(network.get("ports"), "network.ports")
    server_port = _positive_int(ports.get("ed2k_tcp"), "network.ports.ed2k_tcp")
    if ports.get("search_publisher_tcp") != publisher_port:
        raise ValueError(
            "server search publisher port does not match network provenance"
        )
    server_address = network.get("ed2k_server_address")
    if not isinstance(server_address, str) or not server_address:
        raise ValueError("network.ed2k_server_address must be a non-empty string")
    expected_endpoint = f"{server_address}:{server_port}".casefold()
    if search.get("serverEndpoint") != expected_endpoint:
        raise ValueError("server search diagnostics use an unexpected server endpoint")

    query = search.get("query")
    if not isinstance(query, str) or not query:
        raise ValueError("server search query must be a non-empty string")
    criteria = ed2k_wire.ServerSearchCriteria(
        min_size_bytes=expected_criteria.get("minSizeBytes"),
        max_size_bytes=expected_criteria.get("maxSizeBytes"),
    )
    expected_payload_hex = ed2k_wire.encode_search_request(query, criteria).hex()
    expected_request = {
        "query": query,
        "method": "server",
        "type": "",
        **expected_criteria,
    }
    driven_searches = _object(
        checks.get("client_server_searches"),
        "checks.client_server_searches",
    )
    if set(driven_searches) != {"rust", "mfc"}:
        raise ValueError("driven server searches must contain exactly rust and mfc")
    clients = _object(search.get("clients"), "diagnostics.serverSearch.clients")
    if set(clients) != {"rust", "mfc"}:
        raise ValueError("server search diagnostics must contain exactly rust and mfc")

    comparable_wire_rows: dict[str, dict[str, Any]] = {}
    comparable_rest_rows: dict[str, dict[str, Any]] = {}
    request_payloads: dict[str, str] = {}
    transport_modes: dict[str, tuple[Any, Any]] = {}
    for client in ("rust", "mfc"):
        driven = _object(
            driven_searches.get(client),
            f"checks.client_server_searches.{client}",
        )
        client_request = (
            {**expected_request, **{key: str(value) for key, value in expected_criteria.items()}}
            if client == "rust" else expected_request
        )
        if driven.get("request") != client_request:
            raise ValueError(f"{client} driven server search request is not exact")
        search_id = driven.get("searchId")
        if not isinstance(search_id, str) or not search_id:
            raise ValueError(f"{client} driven server search has no search ID")
        created = _object(
            driven.get("created"),
            f"checks.client_server_searches.{client}.created",
        )
        final_search = _object(
            driven.get("search"),
            f"checks.client_server_searches.{client}.search",
        )
        result = require_fixture_row(
            driven.get("result"),
            f"checks.client_server_searches.{client}.result",
            rust_rest=client == "rust",
        )
        items = final_search.get("items")
        if not isinstance(items, list) or len(items) != 1 or items[0] != result:
            raise ValueError(
                f"{client} driven server search does not contain one exact result"
            )
        require_fixture_row(
            items[0],
            f"checks.client_server_searches.{client}.search.items[0]",
            rust_rest=client == "rust",
        )
        status = final_search.get("status")
        common_rest_exact = bool(
            str(created.get("id") or "") == search_id
            and created.get("query") == query
            and str(final_search.get("id") or "") == search_id
            and final_search.get("query") == query
            and str(status or "").casefold() in {"complete", "completed"}
            and final_search.get("total") == 1
            and str(result.get("searchId") or "") == search_id
        )
        rust_method_exact = bool(
            created.get("requestedMethod") == "server"
            and final_search.get("requestedMethod") == "server"
            and final_search.get("resolvedMethod") == "server"
            and "method" not in created
            and "method" not in final_search
        )
        mfc_method_exact = bool(
            created.get("method") == "server"
            and final_search.get("method") == "server"
            and "requestedMethod" not in created
            and "requestedMethod" not in final_search
            and "resolvedMethod" not in created
            and "resolvedMethod" not in final_search
        )
        if not common_rest_exact or not (
            rust_method_exact if client == "rust" else mfc_method_exact
        ):
            raise ValueError(f"{client} driven server search is not exact")

        client_evidence = _object(
            clients.get(client),
            f"diagnostics.serverSearch.clients.{client}",
        )
        if client_evidence.get("ok") is not True:
            raise ValueError(f"{client} server search evidence is not green")
        rest = _object(
            client_evidence.get("rest"),
            f"diagnostics.serverSearch.clients.{client}.rest",
        )
        rest_result = require_fixture_row(
            rest.get("result"),
            f"diagnostics.serverSearch.clients.{client}.rest.result",
            rust_rest=client == "rust",
        )
        expected_rest_method = (
            {
                "createdRequested": "server",
                "finalRequested": "server",
                "finalResolved": "server",
            }
            if client == "rust"
            else {"created": "server", "final": "server"}
        )
        if (
            rest.get("ok") is not True
            or rest.get("searchId") != search_id
            or rest.get("status") != status
            or rest.get("method") != expected_rest_method
            or rest.get("total") != 1
            or rest.get("exactResultCount") != 1
            or rest_result != result
        ):
            raise ValueError(
                f"{client} REST search evidence is not joined to the driven search"
            )

        wire = _object(
            client_evidence.get("wire"),
            f"diagnostics.serverSearch.clients.{client}.wire",
        )
        request = _object(
            wire.get("request"),
            f"diagnostics.serverSearch.clients.{client}.wire.request",
        )
        reply = _object(
            wire.get("reply"),
            f"diagnostics.serverSearch.clients.{client}.wire.reply",
        )
        request_sequence = _positive_int(
            request.get("sequence"),
            f"{client} server search request sequence",
        )
        reply_sequence = _positive_int(
            reply.get("sequence"),
            f"{client} server search reply sequence",
        )
        _positive_int(request.get("traceId"), f"{client} server search trace ID")
        if client == "rust":
            _positive_int(
                request.get("sendAttemptId"),
                "rust server search send attempt ID",
            )
        if (
            wire.get("ok") is not True
            or request.get("ok") is not True
            or request.get("endpointRequestCount") != 1
            or request.get("exactRequestCount") != 1
            or request.get("payloadHex") != expected_payload_hex
            or request.get("transportMode") != "obfuscated"
        ):
            raise ValueError(
                f"{client} server search request is not singular and exact"
            )
        exact_row = require_fixture_row(
            reply.get("exactRow"),
            f"diagnostics.serverSearch.clients.{client}.wire.reply.exactRow",
        )
        if (
            exact_row.get("result_source_id") != publisher_id
            or exact_row.get("result_source_port") != publisher_port
        ):
            raise ValueError(
                f"{client} server search reply is not sourced by the neutral publisher"
            )
        if (
            reply.get("ok") is not True
            or reply.get("endpointResponseCount") != 1
            or reply.get("traceResponseCount") != 1
            or reply.get("malformedResponseCount") != 0
            or reply.get("decodedRowCount") != 1
            or reply.get("exactRowCount") != 1
            or reply_sequence <= request_sequence
            or reply.get("transportMode") != "obfuscated"
        ):
            raise ValueError(f"{client} server search reply is not singular and causal")

        lifecycle = _object(
            client_evidence.get("lifecycle"),
            f"diagnostics.serverSearch.clients.{client}.lifecycle",
        )
        if lifecycle.get("ok") is not True:
            raise ValueError(f"{client} server search lifecycle is not green")
        if client == "rust":
            active_sequence = _positive_int(
                lifecycle.get("searchActiveSequence"),
                "rust server search active sequence",
            )
            send_sequence = _positive_int(
                lifecycle.get("sendOutcomeSequence"),
                "rust server search send outcome sequence",
            )
            completed_sequence = _positive_int(
                lifecycle.get("completedSequence"),
                "rust server search completed sequence",
            )
            scheduler_sequence = _positive_int(
                lifecycle.get("schedulerSequence"),
                "rust server search scheduler sequence",
            )
            if (
                lifecycle.get("sendOutcomeCount") != 1
                or lifecycle.get("searchActiveCount") != 1
                or lifecycle.get("completedCount") != 1
                or lifecycle.get("schedulerCompletionCount") != 1
                or not (
                    active_sequence
                    < request_sequence
                    < send_sequence
                    < reply_sequence
                    < completed_sequence
                    < scheduler_sequence
                )
            ):
                raise ValueError("rust server search lifecycle is not causally ordered")
        else:
            applied_sequence = _positive_int(
                lifecycle.get("appliedSequence"),
                "mfc server search applied sequence",
            )
            cumulative_after = _positive_int(
                lifecycle.get("cumulativeSourceCountAfter"),
                "mfc server search cumulative source count after",
            )
            if (
                lifecycle.get("appliedCount") != 1
                or applied_sequence <= reply_sequence
                or lifecycle.get("expectedReply") is not True
                or lifecycle.get("wireResultCount") != 1
                or lifecycle.get("cumulativeSourceCountBefore") != 0
                or cumulative_after < 1
                or lifecycle.get("distinctFileCountBefore") != 0
                or lifecycle.get("distinctFileCountAfter") != 1
                or lifecycle.get("moreResultsAvailable") is not False
                or lifecycle.get("outcome") != "accepted"
            ):
                raise ValueError("mfc server search lifecycle is not causally ordered")

        comparable_wire_rows[client] = {
            "hash": str(exact_row.get("hash") or "").casefold(),
            "name": exact_row.get("name", exact_row.get("displayName")),
            "size": exact_row.get("size", exact_row.get("sizeBytes")),
            "sources": _nonnegative_int(
                exact_row.get("sources"),
                f"{client} server search wire source count",
            ),
            "completeSources": _nonnegative_int(
                exact_row.get("complete_sources", exact_row.get("completeSources")),
                f"{client} server search wire complete-source count",
            ),
            "resultSourceId": exact_row.get("result_source_id"),
            "resultSourcePort": exact_row.get("result_source_port"),
        }
        comparable_rest_rows[client] = {
            "hash": str(rest_result.get("hash") or "").casefold(),
            "name": rest_result.get("name", rest_result.get("displayName")),
            "size": fixture_size,
            "sources": _nonnegative_int(
                rest_result.get("sources"),
                f"{client} server search REST source count",
            ),
            "completeSources": _nonnegative_int(
                rest_result.get("complete_sources", rest_result.get("completeSources")),
                f"{client} server search REST complete-source count",
            ),
        }
        comparable_wire_rest_row = {
            key: value
            for key, value in comparable_wire_rows[client].items()
            if key not in {"resultSourceId", "resultSourcePort"}
        }
        if (
            client_evidence.get("wireRestEqual") is not True
            or comparable_wire_rest_row != comparable_rest_rows[client]
        ):
            raise ValueError(
                f"{client} wire result is not joined to its applied REST result"
            )
        request_payloads[client] = request["payloadHex"]
        transport_modes[client] = (
            request.get("transportMode"),
            reply.get("transportMode"),
        )

    comparison = _object(
        search.get("comparison"), "diagnostics.serverSearch.comparison"
    )
    comparison_fields = {
        "ok",
        "requestPayloadEqual",
        "replyRowEqual",
        "restResultEqual",
        "transportModeEqual",
        "rustWireRestEqual",
        "mfcWireRestEqual",
    }
    if set(comparison) != comparison_fields or any(
        comparison.get(field) is not True for field in comparison_fields
    ):
        raise ValueError("bilateral server search comparison is not exact")
    if (
        request_payloads["rust"] != request_payloads["mfc"]
        or comparable_wire_rows["rust"] != comparable_wire_rows["mfc"]
        or comparable_rest_rows["rust"] != comparable_rest_rows["mfc"]
        or transport_modes["rust"] != transport_modes["mfc"]
        or transport_modes["rust"] != ("obfuscated", "obfuscated")
    ):
        raise ValueError("bilateral server search evidence does not compare exactly")

    captures = _object(search.get("captures"), "diagnostics.serverSearch.captures")
    if set(captures) != {"rust", "mfc"}:
        raise ValueError("server search captures must contain exactly rust and mfc")
    for client in ("rust", "mfc"):
        capture = _object(
            captures.get(client),
            f"diagnostics.serverSearch.captures.{client}",
        )
        _positive_int(capture.get("processId"), f"server search {client} process ID")
        segments = capture.get("selectedSegments")
        if (
            not isinstance(segments, list)
            or not segments
            or not all(isinstance(value, str) and value for value in segments)
        ):
            raise ValueError(f"server search {client} capture has no selected segments")
    return expected_ids


def _load_final_capture_subset(
    capture_value: Any,
    final_capture_value: Any,
    *,
    evidence_name: str,
    client: str,
    run_directory: Path,
) -> list[dict[str, Any]]:
    field = f"{evidence_name} {client}"
    capture = _object(
        capture_value,
        f"{evidence_name} capture",
    )
    final_capture = _object(
        final_capture_value,
        f"diagnostics.captures.{client}",
    )
    expected_shape = {"diagnosticsDir", "processId", "selectedSegments"}
    if set(capture) != expected_shape or set(final_capture) != expected_shape:
        raise ValueError(f"{field} capture has an unexpected shape")

    process_id = _positive_int(capture.get("processId"), f"{field} process ID")
    final_process_id = _positive_int(
        final_capture.get("processId"),
        f"final {client} process ID",
    )
    diagnostics_dir = _directory_within(
        capture.get("diagnosticsDir"),
        run_directory,
        f"{field} diagnosticsDir",
    )
    final_diagnostics_dir = _directory_within(
        final_capture.get("diagnosticsDir"),
        run_directory,
        f"final {client} diagnosticsDir",
    )

    def selected_paths(value: Any, selected_field: str) -> list[Path]:
        if not isinstance(value, list) or not value:
            raise ValueError(f"{selected_field} has no selected segments")
        paths = [
            _path_within(item, run_directory, f"{selected_field} selected segment")
            for item in value
        ]
        if len(paths) != len(set(paths)):
            raise ValueError(f"{selected_field} contains duplicate selected segments")
        return paths

    segments = selected_paths(capture.get("selectedSegments"), field)
    final_segments = selected_paths(
        final_capture.get("selectedSegments"),
        f"final {client} capture",
    )
    if (
        process_id != final_process_id
        or diagnostics_dir != final_diagnostics_dir
        or any(not path.is_relative_to(diagnostics_dir) for path in segments)
        or any(
            not path.is_relative_to(final_diagnostics_dir) for path in final_segments
        )
        or not set(segments).issubset(final_segments)
    ):
        raise ValueError(f"{field} capture does not match the final process selection")

    identities = [
        diag_event_runs.diag_segment_identity(path, client=client) for path in segments
    ]
    final_identities = [
        diag_event_runs.diag_segment_identity(path, client=client)
        for path in final_segments
    ]
    if any(identity is None for identity in (*identities, *final_identities)):
        raise ValueError(f"{field} selected segment is not current-schema")
    typed_identities = [identity for identity in identities if identity is not None]
    typed_final_identities = [
        identity for identity in final_identities if identity is not None
    ]
    run_ids = {identity[1] for identity in typed_identities}
    final_run_ids = {identity[1] for identity in typed_final_identities}
    if (
        len(run_ids) != 1
        or len(final_run_ids) != 1
        or run_ids != final_run_ids
        or any(identity[0] != process_id for identity in typed_identities)
        or any(identity[0] != process_id for identity in typed_final_identities)
        or [identity[2] for identity in typed_identities]
        != sorted(identity[2] for identity in typed_identities)
    ):
        raise ValueError(f"{field} selected segments mix or stale the run identity")

    run_id = next(iter(run_ids))
    snapshot = diag_event_runs.load_exact_diag_run_snapshot(
        segments,
        client=client,
        process_id=process_id,
        run_id=run_id,
    )
    if not snapshot.records:
        raise ValueError(f"{field} capture is empty")
    return list(snapshot.records)


def _derived_server_source_coverage_ids(
    report: dict[str, Any],
    diagnostics: dict[str, Any],
    *,
    run_directory: Path,
) -> list[str]:
    source_value = diagnostics.get("serverSource")
    if source_value is None:
        if report.get("transfer_scenario") == SERVER_TCP_SOURCE_SCENARIO:
            raise ValueError("server TCP source scenario has no diagnostic evidence")
        return []
    if report.get("transfer_scenario") != SERVER_TCP_SOURCE_SCENARIO:
        raise ValueError("server source evidence requires its dedicated scenario")

    source = _object(source_value, "diagnostics.serverSource")
    if source.get("schema") != server_source_diagnostic_evidence.SCHEMA:
        raise ValueError("server source diagnostics use an unexpected schema")
    try:
        server_source_diagnostic_evidence.require_server_source_diagnostic_evidence(
            source
        )
    except RuntimeError as exc:
        raise ValueError("server source diagnostics are not complete") from exc
    protocol_case = _object(report.get("protocol_case"), "protocol_case")
    transport_by_case = {
        "plain-server-plain-clients": "plaintext",
        "obfuscated-required": "obfuscated",
    }
    case_name = protocol_case.get("name")
    expected_transport_mode = transport_by_case.get(case_name)
    if expected_transport_mode is None:
        raise ValueError(
            "server source scenario requires the canonical plaintext or obfuscated-required case"
        )
    canonical_case = ed2k_protocol_cases.protocol_surface(
        ed2k_protocol_cases.PROTOCOL_CASE_MAP[case_name]
    )
    if protocol_case != canonical_case:
        raise ValueError(
            "server source protocol case is not the exact canonical surface"
        )
    if source.get("transportMode") != expected_transport_mode:
        raise ValueError(
            "server source diagnostics do not match the selected server transport"
        )
    expected_publisher_server_flags = (
        docker_ed2k_source_publisher.OBFUSCATED_SOURCE_SERVER_FLAGS
        if expected_transport_mode == "obfuscated"
        else docker_ed2k_source_publisher.PLAIN_SERVER_FLAGS
    )
    expected_ids = [
        server_source_diagnostic_evidence.SOURCE_COVERAGE_BY_TRANSPORT[
            expected_transport_mode
        ],
        server_source_diagnostic_evidence.REPLY_COVERAGE_ID,
    ]

    fixture = _object(report.get("server_source_fixture"), "server_source_fixture")
    if (
        str(fixture.get("hash") or "").casefold() != SERVER_SOURCE_FILE_HASH
        or fixture.get("name") != SERVER_SOURCE_FILE_NAME
        or fixture.get("size") != SERVER_SOURCE_FILE_SIZE
    ):
        raise ValueError("server source fixture is not the canonical source fixture")
    publisher = _object(fixture.get("publisher"), "server_source_fixture.publisher")
    publisher_login = _object(
        publisher.get("login"),
        "server_source_fixture.publisher.login",
    )
    publisher_client = _object(
        publisher.get("client"),
        "server_source_fixture.publisher.client",
    )
    publisher_id = _positive_int(
        publisher_login.get("assigned_id"),
        "server source publisher assigned ID",
    )
    publisher_port = _positive_int(
        publisher.get("tcpPort"),
        "server source publisher TCP port",
    )
    try:
        publisher_host = str(
            ipaddress.IPv4Address(str(publisher_client.get("ip") or ""))
        )
    except ipaddress.AddressValueError as exc:
        raise ValueError(
            "server source publisher has no canonical IPv4 identity"
        ) from exc
    encoded_publisher_id = int.from_bytes(
        ipaddress.IPv4Address(publisher_host).packed,
        "little",
    )
    if (
        publisher_id < ed2k_wire.LOW_ID_CEILING
        or publisher_id != encoded_publisher_id
        or publisher_port > 0xFFFF
        or publisher.get("nickname") != SERVER_SOURCE_PUBLISHER_NICK
        or publisher_login.get("id_kind") != "high-id"
        or publisher_client.get("client_name") != SERVER_SOURCE_PUBLISHER_NICK
        or publisher_client.get("nick") != SERVER_SOURCE_PUBLISHER_NICK
        or publisher_client.get("high_id") is not True
        or publisher_client.get("shared_files") != 1
    ):
        raise ValueError("server source publisher is not the canonical HighID fixture")

    runtime = _object(
        publisher.get("runtime"),
        "server_source_fixture.publisher.runtime",
    )
    runtime_server = _object(
        runtime.get("server"),
        "server_source_fixture.publisher.runtime.server",
    )
    runtime_publisher = _object(
        runtime.get("publisher"),
        "server_source_fixture.publisher.runtime.publisher",
    )
    runtime_file = _object(
        runtime.get("file"),
        "server_source_fixture.publisher.runtime.file",
    )
    runtime_login = _object(
        runtime.get("login"),
        "server_source_fixture.publisher.runtime.login",
    )
    runtime_transcript = runtime.get("transcript")
    if not isinstance(runtime_transcript, list):
        raise ValueError("server source publisher runtime transcript is not a list")
    login_payload = ed2k_wire.encode_login_request(
        user_hash=bytes.fromhex(SERVER_SOURCE_PUBLISHER_HASH),
        tcp_port=publisher_port,
        nickname=SERVER_SOURCE_PUBLISHER_NICK,
        server_flags=expected_publisher_server_flags,
    ).hex()
    offer_payload = ed2k_wire.encode_offer_file(
        file_hash=bytes.fromhex(SERVER_SOURCE_FILE_HASH),
        name=SERVER_SOURCE_FILE_NAME,
        size=SERVER_SOURCE_FILE_SIZE,
    ).hex()
    login_frames = [
        row
        for row in runtime_transcript
        if isinstance(row, dict)
        and row.get("direction") == "send"
        and row.get("protocolMarker") == ed2k_wire.PROTO_EDONKEY
        and row.get("opcode") == ed2k_wire.OP_LOGINREQUEST
    ]
    exact_login_frames = [
        row for row in login_frames if row.get("payloadHex") == login_payload
    ]
    offer_frames = [
        row
        for row in runtime_transcript
        if isinstance(row, dict)
        and row.get("direction") == "send"
        and row.get("protocolMarker") == ed2k_wire.PROTO_EDONKEY
        and row.get("opcode") == ed2k_wire.OP_OFFERFILES
    ]
    exact_offer_frames = [
        row for row in offer_frames if row.get("payloadHex") == offer_payload
    ]
    runtime_network = _object(report.get("network"), "network")
    runtime_ports = _object(runtime_network.get("ports"), "network.ports")
    if (
        runtime.get("schema") != docker_ed2k_source_publisher.RECEIPT_SCHEMA
        or runtime.get("status") != "ready"
        or not isinstance(runtime.get("runId"), str)
        or not runtime.get("runId")
        or runtime.get("publisherIp") != publisher_host
        or runtime.get("expectedHighId") != publisher_id
        or runtime_server
        != {
            "host": str(runtime_network.get("ed2k_server_address") or ""),
            "port": runtime_ports.get("ed2k_tcp"),
        }
        or runtime_publisher
        != {
            "nickname": SERVER_SOURCE_PUBLISHER_NICK,
            "tcpPort": publisher_port,
            "userHash": SERVER_SOURCE_PUBLISHER_HASH.upper(),
            "serverFlags": expected_publisher_server_flags,
        }
        or runtime_file
        != {
            "hash": SERVER_SOURCE_FILE_HASH.upper(),
            "name": SERVER_SOURCE_FILE_NAME,
            "size": SERVER_SOURCE_FILE_SIZE,
        }
        or runtime_login != publisher_login
        or not isinstance(runtime.get("identityProbeAnswers"), int)
        or isinstance(runtime.get("identityProbeAnswers"), bool)
        or runtime.get("identityProbeAnswers") < 0
        or len(login_frames) != 1
        or len(exact_login_frames) != 1
        or len(offer_frames) != 1
        or len(exact_offer_frames) != 1
    ):
        raise ValueError("server source publisher runtime receipt is not canonical")

    publication = _object(
        fixture.get("publication"),
        "server_source_fixture.publication",
    )
    publication_result = _object(
        publication.get("search_result"),
        "server_source_fixture.publication.search_result",
    )
    publication_search_source = _object(
        publication.get("search_source"),
        "server_source_fixture.publication.search_source",
    )
    expected_source = {
        "kind": "high-id",
        "client_id": publisher_id,
        "host": publisher_host,
        "port": publisher_port,
        "crypt_options": 0x81 if expected_transport_mode == "obfuscated" else 0,
        "user_hash": (
            SERVER_SOURCE_PUBLISHER_HASH.upper()
            if expected_transport_mode == "obfuscated"
            else None
        ),
    }
    publication_source_reply = _object(
        publication.get("source_reply"),
        "server_source_fixture.publication.source_reply",
    )
    if (
        str(publication.get("hash") or "").casefold() != SERVER_SOURCE_FILE_HASH
        or publication.get("requested_size") != SERVER_SOURCE_FILE_SIZE
        or publication.get("indexed") is not True
        or publication.get("name") != SERVER_SOURCE_FILE_NAME
        or publication.get("size") != SERVER_SOURCE_FILE_SIZE
        or publication.get("sources") != 1
        or publication.get("search_sources") != 1
        or publication.get("complete_sources") != 1
        or publication.get("endpoints") != [expected_source]
        or publication_search_source
        != {
            "kind": "high-id-search-reference",
            "id": publisher_id,
            "port": publisher_port,
        }
        or publication_source_reply
        != {
            "hash": SERVER_SOURCE_FILE_HASH.upper(),
            "source_count": 1,
            "sources": [expected_source],
        }
        or str(publication_result.get("hash") or "").casefold()
        != SERVER_SOURCE_FILE_HASH
        or publication_result.get("name") != SERVER_SOURCE_FILE_NAME
        or publication_result.get("size") != SERVER_SOURCE_FILE_SIZE
        or publication_result.get("sources") != 1
        or publication_result.get("complete_sources") != 1
        or publication_result.get("result_source_id") != publisher_id
        or publication_result.get("result_source_port") != publisher_port
    ):
        raise ValueError(
            "server source publication is not joined to the exact HighID publisher"
        )

    network = _object(report.get("network"), "network")
    ports = _object(network.get("ports"), "network.ports")
    server_port = _positive_int(ports.get("ed2k_tcp"), "network.ports.ed2k_tcp")
    server_address = network.get("ed2k_server_address")
    server_host, endpoint_port = _canonical_ipv4_endpoint(
        source.get("serverEndpoint"),
        "server source endpoint",
    )
    if (
        server_address != server_host
        or server_port != endpoint_port
        or ports.get("source_publisher_tcp") != publisher_port
    ):
        raise ValueError("server source endpoints do not match the managed topology")

    checks = _object(report.get("checks"), "checks")
    if checks.get("client_server_source_diagnostics") != source:
        raise ValueError("server source diagnostics do not match the retained snapshot")
    stimulus = _object(
        checks.get("client_server_source_stimulus"),
        "checks.client_server_source_stimulus",
    )
    expected_link = (
        f"ed2k://|file|{SERVER_SOURCE_FILE_NAME}|{SERVER_SOURCE_FILE_SIZE}|"
        f"{SERVER_SOURCE_FILE_HASH}|/"
    )
    if stimulus != {
        "mode": "source-free-ed2k-link",
        "link": expected_link,
        "hash": SERVER_SOURCE_FILE_HASH,
        "name": SERVER_SOURCE_FILE_NAME,
        "sizeBytes": SERVER_SOURCE_FILE_SIZE,
    }:
        raise ValueError(
            "server source stimulus is not the exact source-free eD2K link"
        )
    transfer_rows = _object(
        checks.get("client_server_source_transfers"),
        "checks.client_server_source_transfers",
    )
    if set(transfer_rows) != {"rust", "mfc"}:
        raise ValueError(
            "server source transfer rows must contain exactly rust and mfc"
        )

    captures = _object(source.get("captures"), "diagnostics.serverSource.captures")
    final_captures = _object(diagnostics.get("captures"), "diagnostics.captures")
    if set(captures) != {"rust", "mfc"} or set(final_captures) != {"rust", "mfc"}:
        raise ValueError("server source captures must contain exactly rust and mfc")
    records = {
        client: _load_final_capture_subset(
            captures.get(client),
            final_captures.get(client),
            evidence_name="server source",
            client=client,
            run_directory=run_directory,
        )
        for client in ("rust", "mfc")
    }
    mfc_shutdown = _object(
        checks.get("mfc_diagnostics_shutdown"),
        "checks.mfc_diagnostics_shutdown",
    )
    if mfc_shutdown.get("ok") is not True or mfc_shutdown.get("processId") != captures[
        "mfc"
    ].get("processId"):
        raise ValueError(
            "server source MFC capture is not joined to the stopped oracle process"
        )

    rebuilt = server_source_diagnostic_evidence.build_server_source_diagnostic_evidence(
        expected_file_hash=SERVER_SOURCE_FILE_HASH,
        expected_file_name=SERVER_SOURCE_FILE_NAME,
        expected_file_size=SERVER_SOURCE_FILE_SIZE,
        server_endpoint=f"{server_host}:{server_port}",
        publisher_client_id=publisher_id,
        publisher_host=publisher_host,
        publisher_tcp_port=publisher_port,
        publisher_user_hash=SERVER_SOURCE_PUBLISHER_HASH,
        expected_transport_mode=expected_transport_mode,
        rust_records=records["rust"],
        mfc_records=records["mfc"],
        transfer_rows=transfer_rows,
    )
    retained_without_capture = {
        key: value for key, value in source.items() if key != "captures"
    }
    if rebuilt != retained_without_capture:
        raise ValueError("server source receipt does not match its immutable captures")

    return expected_ids


def _derived_server_udp_source_version_coverage_ids(
    report: dict[str, Any],
    diagnostics: dict[str, Any],
    *,
    run_directory: Path,
    source_request_version: int,
) -> list[str]:
    scenario = SERVER_UDP_SOURCE_SCENARIOS[source_request_version]
    diagnostic_key = f"serverUdpSourceV{source_request_version}"
    field_prefix = f"client_server_udp_source_v{source_request_version}"
    target_key = f"server_udp_source_v{source_request_version}_target"
    context = f"server UDP source v{source_request_version}"
    source_value = diagnostics.get(diagnostic_key)
    if source_value is None:
        if report.get("transfer_scenario") == scenario:
            raise ValueError(f"{context} scenario has no diagnostic evidence")
        return []
    if report.get("transfer_scenario") != scenario:
        raise ValueError(f"{context} evidence requires its dedicated scenario")

    source = _object(source_value, f"diagnostics.{diagnostic_key}")
    if (
        source.get("schema")
        != server_udp_source_diagnostic_evidence.SCHEMAS[source_request_version]
    ):
        raise ValueError(f"{context} diagnostics use an unexpected schema")
    try:
        server_udp_source_diagnostic_evidence.require_server_udp_source_diagnostic_evidence(
            source,
            source_request_version=source_request_version,
        )
    except RuntimeError as exc:
        raise ValueError(f"{context} diagnostics are not complete") from exc
    expected_ids = list(
        server_udp_source_diagnostic_evidence.ELIGIBLE_COVERAGE_IDS[
            source_request_version
        ]
    )
    if source.get("evidenceLayers") != list(
        server_udp_source_diagnostic_evidence.EVIDENCE_LAYERS
    ):
        raise ValueError(f"{context} evidence layers are not canonical")

    protocol_case = _object(report.get("protocol_case"), "protocol_case")
    canonical_case = ed2k_protocol_cases.protocol_surface(
        ed2k_protocol_cases.PROTOCOL_CASE_MAP["plain-server-plain-clients"]
    )
    if protocol_case != canonical_case:
        raise ValueError(
            f"{context} scenario requires the exact canonical plaintext case"
        )

    fixture = _object(source.get("fixture"), f"diagnostics.{diagnostic_key}.fixture")
    target_host, target_port = _canonical_ipv4_endpoint(
        fixture.get("targetServerEndpoint"),
        f"{context} target endpoint",
    )
    udp_host, udp_port = _canonical_ipv4_endpoint(
        fixture.get("targetUdpEndpoint"),
        f"{context} UDP endpoint",
    )
    try:
        source_host = str(ipaddress.IPv4Address(fixture.get("sourceHost")))
    except ipaddress.AddressValueError as exc:
        raise ValueError(f"{context} source host is not canonical IPv4") from exc
    source_port = _positive_int(
        fixture.get("sourceTcpPort"),
        f"{context} source TCP port",
    )
    expected_source_id = int.from_bytes(
        ipaddress.IPv4Address(source_host).packed,
        "little",
    )
    if source_request_version == 1:
        expected_request = ed2k_wire.encode_server_udp_source_v1_request(
            [bytes.fromhex(SERVER_SOURCE_FILE_HASH)]
        )
    else:
        expected_request = ed2k_wire.encode_server_udp_source_v2_request(
            [(bytes.fromhex(SERVER_SOURCE_FILE_HASH), SERVER_SOURCE_FILE_SIZE)]
        )
    expected_reply = ed2k_wire.encode_server_udp_source_reply(
        file_hash=bytes.fromhex(SERVER_SOURCE_FILE_HASH),
        sources=[(expected_source_id, source_port)],
    )
    expected_fixture = {
        "fileHash": SERVER_SOURCE_FILE_HASH,
        "fileName": SERVER_SOURCE_FILE_NAME,
        "fileSize": SERVER_SOURCE_FILE_SIZE,
        "targetServerEndpoint": f"{target_host}:{target_port}",
        "targetUdpEndpoint": f"{udp_host}:{udp_port}",
        "sourceHost": source_host,
        "sourceClientId": expected_source_id,
        "sourceTcpPort": source_port,
        "requestDatagramHex": expected_request.hex(),
        "replyDatagramHex": expected_reply.hex(),
    }
    if source_request_version == 2:
        expected_fixture["sourceRequestVersion"] = source_request_version
    if fixture != expected_fixture:
        raise ValueError(f"{context} diagnostic fixture is not canonical")

    network = _object(report.get("network"), "network")
    ports = _object(network.get("ports"), "network.ports")
    bind_address = network.get("p2p_bind_interface_address")
    try:
        canonical_bind_address = str(ipaddress.IPv4Address(bind_address))
    except ipaddress.AddressValueError as exc:
        raise ValueError(f"{context} bind address is not canonical IPv4") from exc
    if (
        target_host != canonical_bind_address
        or udp_host != target_host
        or target_port
        != _positive_int(
            ports.get("udp_source_target_tcp"),
            "network.ports.udp_source_target_tcp",
        )
        or udp_port
        != _positive_int(
            ports.get("udp_source_target_udp"),
            "network.ports.udp_source_target_udp",
        )
        or udp_port != target_port + 4
        or source_host != docker_ed2k_source_publisher.PUBLISHER_IP
        or source_port
        != _positive_int(
            ports.get("udp_source_peer_tcp"),
            "network.ports.udp_source_peer_tcp",
        )
        or target_port == ports.get("ed2k_tcp")
    ):
        raise ValueError(f"{context} endpoints do not match the managed topology")

    checks = _object(report.get("checks"), "checks")
    if checks.get(f"{field_prefix}_diagnostics") != source:
        raise ValueError(f"{context} diagnostics do not match the retained snapshot")
    stimulus = _object(
        checks.get(f"{field_prefix}_stimulus"),
        f"checks.{field_prefix}_stimulus",
    )
    expected_link = (
        f"ed2k://|file|{SERVER_SOURCE_FILE_NAME}|{SERVER_SOURCE_FILE_SIZE}|"
        f"{SERVER_SOURCE_FILE_HASH}|/"
    )
    if stimulus != {
        "mode": "source-free-ed2k-link",
        "link": expected_link,
        "hash": SERVER_SOURCE_FILE_HASH,
        "name": SERVER_SOURCE_FILE_NAME,
        "sizeBytes": SERVER_SOURCE_FILE_SIZE,
    }:
        raise ValueError(f"{context} stimulus is not the exact source-free link")

    transcript_path = _path_within(
        str(run_directory / SERVER_UDP_SOURCE_TRANSCRIPTS[source_request_version]),
        run_directory,
        f"{context} transcript",
    )
    try:
        persisted_transcript = json.loads(transcript_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"{context} transcript is not valid JSON") from exc
    target = _object(
        report.get(target_key),
        target_key,
    )
    if persisted_transcript != target:
        raise ValueError(f"{context} report does not match its immutable transcript")
    target_source = _object(target.get("source"), f"{target_key}.source")
    target_events = target.get("events")
    expected_target_keys = {
        "schema",
        "serverEndpoint",
        "udpEndpoint",
        "udpFlags",
        "fileHash",
        "source",
        "events",
    }
    expected_transcript_schema = scripted_ed2k_udp_source.V1_TRANSCRIPT_SCHEMA
    expected_udp_flags = scripted_ed2k_udp_source.SERVER_UDP_FLAG_EXT_GETSOURCES
    if source_request_version == 2:
        expected_target_keys.add("fileSize")
        expected_transcript_schema = scripted_ed2k_udp_source.V2_TRANSCRIPT_SCHEMA
        expected_udp_flags |= scripted_ed2k_udp_source.SERVER_UDP_FLAG_EXT_GETSOURCES2
    if (
        set(target) != expected_target_keys
        or target.get("schema") != expected_transcript_schema
        or target.get("serverEndpoint") != f"{target_host}:{target_port}"
        or target.get("udpEndpoint") != f"{udp_host}:{udp_port}"
        or target.get("udpFlags") != expected_udp_flags
        or str(target.get("fileHash") or "").casefold() != SERVER_SOURCE_FILE_HASH
        or (
            target.get("fileSize") != SERVER_SOURCE_FILE_SIZE
            if source_request_version == 2
            else "fileSize" in target
        )
        or target_source
        != {
            "host": source_host,
            "clientId": expected_source_id,
            "tcpPort": source_port,
        }
        or not isinstance(target_events, list)
    ):
        raise ValueError(f"{context} transcript authority is not canonical")

    status_peers = sorted(
        {
            str(event.get("peer") or "")
            for event in target_events
            if isinstance(event, dict)
            and event.get("direction") == "recv"
            and event.get("opcode") == ed2k_wire.OP_GLOBSERVSTATREQ
            and event.get("accepted") is True
        }
    )
    capabilities = _object(
        checks.get(f"server_udp_source_v{source_request_version}_capabilities"),
        f"checks.server_udp_source_v{source_request_version}_capabilities",
    )
    if (
        capabilities
        != {
            "ok": True,
            "expectedClients": 2,
            "distinctClientCount": 2,
            "peers": status_peers,
            "udpFlags": expected_udp_flags,
        }
        or len(status_peers) != 2
    ):
        raise ValueError(f"{context} capability receipt is not bilateral")

    transfer_rows = _object(
        checks.get(f"{field_prefix}_transfers"),
        f"checks.{field_prefix}_transfers",
    )
    if set(transfer_rows) != {"rust", "mfc"}:
        raise ValueError(f"{context} transfers must contain exactly rust and mfc")

    captures = _object(
        source.get("captures"),
        f"diagnostics.{diagnostic_key}.captures",
    )
    final_captures = _object(diagnostics.get("captures"), "diagnostics.captures")
    if set(captures) != {"rust", "mfc"} or set(final_captures) != {"rust", "mfc"}:
        raise ValueError(f"{context} captures must contain exactly rust and mfc")
    records = {
        client: _load_final_capture_subset(
            captures.get(client),
            final_captures.get(client),
            evidence_name=context,
            client=client,
            run_directory=run_directory,
        )
        for client in ("rust", "mfc")
    }
    mfc_shutdown = _object(
        checks.get("mfc_diagnostics_shutdown"),
        "checks.mfc_diagnostics_shutdown",
    )
    if mfc_shutdown.get("ok") is not True or mfc_shutdown.get("processId") != captures[
        "mfc"
    ].get("processId"):
        raise ValueError(
            f"{context} capture is not joined to the stopped oracle process"
        )

    rebuilt = server_udp_source_diagnostic_evidence.build_server_udp_source_diagnostic_evidence(
        source_request_version=source_request_version,
        expected_file_hash=SERVER_SOURCE_FILE_HASH,
        expected_file_name=SERVER_SOURCE_FILE_NAME,
        expected_file_size=SERVER_SOURCE_FILE_SIZE,
        target_server_endpoint=f"{target_host}:{target_port}",
        target_udp_endpoint=f"{udp_host}:{udp_port}",
        source_host=source_host,
        source_tcp_port=source_port,
        rust_records=records["rust"],
        mfc_records=records["mfc"],
        transfer_rows=transfer_rows,
        fixture_transcript=target,
    )
    retained_without_capture = {
        key: value for key, value in source.items() if key != "captures"
    }
    if rebuilt != retained_without_capture:
        difference = _first_difference(rebuilt, retained_without_capture)
        raise ValueError(
            f"{context} receipt does not match its immutable evidence at {difference}"
        )
    return expected_ids


def _derived_server_udp_source_coverage_ids(
    report: dict[str, Any],
    diagnostics: dict[str, Any],
    *,
    run_directory: Path,
) -> list[str]:
    coverage_ids: list[str] = []
    for source_request_version in SERVER_UDP_SOURCE_SCENARIOS:
        coverage_ids.extend(
            _derived_server_udp_source_version_coverage_ids(
                report,
                diagnostics,
                run_directory=run_directory,
                source_request_version=source_request_version,
            )
        )
    return coverage_ids


def _derived_server_tcp_metadata_coverage_ids(
    report: dict[str, Any], diagnostics: dict[str, Any]
) -> list[str]:
    metadata_value = diagnostics.get("serverTcpMetadata")
    if metadata_value is None:
        if report.get("transfer_scenario") == SERVER_TCP_METADATA_SCENARIO:
            raise ValueError("server TCP metadata scenario has no diagnostic evidence")
        return []
    if report.get("transfer_scenario") != SERVER_TCP_METADATA_SCENARIO:
        raise ValueError("server TCP metadata evidence requires its dedicated scenario")

    metadata = _object(metadata_value, "diagnostics.serverTcpMetadata")
    if metadata.get("schema") != server_tcp_metadata_diagnostic_evidence.SCHEMA:
        raise ValueError("server TCP metadata diagnostics use an unexpected schema")
    if metadata.get("ok") is not True or metadata.get("failures") != []:
        raise ValueError("server TCP metadata diagnostics are not complete")

    expected_ids = list(server_tcp_metadata_diagnostic_evidence.ELIGIBLE_COVERAGE_IDS)
    claims = _object(
        metadata.get("coverageClaims"),
        "diagnostics.serverTcpMetadata.coverageClaims",
    )
    if metadata.get("observedCoverageIds") != expected_ids:
        raise ValueError("server TCP metadata observations are not exact")
    if claims.get("eligibleCoverageIds") != expected_ids:
        raise ValueError("server TCP metadata claims are not exact")
    if claims.get("evidenceLayers") != list(
        server_tcp_metadata_diagnostic_evidence.EVIDENCE_LAYERS
    ):
        raise ValueError("server TCP metadata evidence layers are not canonical")

    checks = _object(report.get("checks"), "checks")
    if checks.get("client_server_tcp_metadata_diagnostics") != metadata:
        raise ValueError(
            "server TCP metadata diagnostics do not match the pre-transfer snapshot"
        )

    endpoint = metadata.get("serverEndpoint")
    if not isinstance(endpoint, str) or endpoint.count(":") != 1:
        raise ValueError(
            "server TCP metadata endpoint must be canonical IPv4 host:port"
        )
    host, port_text = endpoint.rsplit(":", 1)
    try:
        canonical_host = str(ipaddress.IPv4Address(host))
        endpoint_port = int(port_text)
    except (ipaddress.AddressValueError, ValueError) as exc:
        raise ValueError(
            "server TCP metadata endpoint must be canonical IPv4 host:port"
        ) from exc
    if (
        canonical_host != host
        or not 1 <= endpoint_port <= 65535
        or str(endpoint_port) != port_text
    ):
        raise ValueError(
            "server TCP metadata endpoint must be canonical IPv4 host:port"
        )
    if metadata.get("seedName") != SERVER_METADATA_SEED_NAME:
        raise ValueError("server TCP metadata seed name is not canonical")
    expected_ident = {
        "name": SERVER_IDENT_NAME,
        "description": SERVER_IDENT_DESCRIPTION,
    }
    if metadata.get("expectedIdent") != expected_ident:
        raise ValueError("server TCP metadata expected ident is not canonical")

    clients = _object(metadata.get("clients"), "diagnostics.serverTcpMetadata.clients")
    if set(clients) != {"rust", "mfc"}:
        raise ValueError(
            "server TCP metadata clients must contain exactly rust and mfc"
        )
    raw_rest = _object(
        checks.get("client_server_tcp_metadata_rest"),
        "checks.client_server_tcp_metadata_rest",
    )
    if set(raw_rest) != {"rust", "mfc"}:
        raise ValueError(
            "server TCP metadata REST snapshots must contain exactly rust and mfc"
        )

    ident_rows: dict[str, dict[str, Any]] = {}
    transport_rows: dict[str, list[str]] = {}
    for client in ("rust", "mfc"):
        prefix = f"diagnostics.serverTcpMetadata.clients.{client}"
        row = _object(clients.get(client), prefix)
        if set(row) != {"ok", "wire", "applied", "rest"} or row.get("ok") is not True:
            raise ValueError(f"{client} server TCP metadata row is not exact")

        wire = _object(row.get("wire"), f"{prefix}.wire")
        wire_fields = {
            "ok",
            "traceId",
            "packetCounts",
            "sequences",
            "requestPayloadHex",
            "requestOutcome",
            "transportModes",
            "status",
            "ident",
            "decodeErrors",
        }
        if set(wire) != wire_fields or wire.get("ok") is not True:
            raise ValueError(f"{client} server TCP metadata wire row is not exact")
        _positive_int(wire.get("traceId"), f"{prefix}.wire.traceId")
        packet_counts = _object(wire.get("packetCounts"), f"{prefix}.wire.packetCounts")
        if packet_counts != {
            "idChange": 1,
            "getServerList": 1,
            "status": 1,
            "ident": 1,
        }:
            raise ValueError(f"{client} server TCP metadata packets are not singular")
        sequences = _object(wire.get("sequences"), f"{prefix}.wire.sequences")
        if set(sequences) != {"idChange", "request", "status", "ident"}:
            raise ValueError(f"{client} server TCP metadata sequences are malformed")
        id_change_sequence = _positive_int(
            sequences.get("idChange"), f"{prefix}.wire.sequences.idChange"
        )
        request_sequence = _positive_int(
            sequences.get("request"), f"{prefix}.wire.sequences.request"
        )
        status_sequence = _positive_int(
            sequences.get("status"), f"{prefix}.wire.sequences.status"
        )
        ident_sequence = _positive_int(
            sequences.get("ident"), f"{prefix}.wire.sequences.ident"
        )
        if not (
            id_change_sequence < request_sequence < ident_sequence
            and id_change_sequence < status_sequence
        ):
            raise ValueError(
                f"{client} server TCP metadata packets are not causally ordered"
            )
        expected_request_outcome = "attempted" if client == "rust" else "send_succeeded"
        if (
            wire.get("requestPayloadHex") != ""
            or wire.get("requestOutcome") != expected_request_outcome
            or wire.get("decodeErrors") != []
        ):
            raise ValueError(
                f"{client} server TCP metadata request or decode result is not exact"
            )
        transport_modes = wire.get("transportModes")
        if transport_modes != ["obfuscated", "obfuscated", "obfuscated", "obfuscated"]:
            raise ValueError(f"{client} server TCP metadata transport is not exact")
        transport_rows[client] = transport_modes

        status = _object(wire.get("status"), f"{prefix}.wire.status")
        if set(status) != {"users", "files"}:
            raise ValueError(f"{client} server status decode is malformed")
        status_users = _nonnegative_int(
            status.get("users"), f"{prefix}.wire.status.users"
        )
        status_files = _nonnegative_int(
            status.get("files"), f"{prefix}.wire.status.files"
        )

        ident = _object(wire.get("ident"), f"{prefix}.wire.ident")
        if set(ident) != {
            "server_hash",
            "advertised_ip",
            "advertised_port",
            "name",
            "description",
            "tags",
        }:
            raise ValueError(f"{client} server ident decode is malformed")
        server_hash = ident.get("server_hash")
        if (
            not isinstance(server_hash, str)
            or re.fullmatch(r"[0-9A-F]{32}", server_hash) is None
        ):
            raise ValueError(f"{client} server ident hash is malformed")
        advertised_ip = ident.get("advertised_ip")
        try:
            canonical_advertised_ip = str(ipaddress.IPv4Address(advertised_ip))
        except ipaddress.AddressValueError as exc:
            raise ValueError(f"{client} server ident address is malformed") from exc
        if (
            canonical_advertised_ip != advertised_ip
            or ident.get("advertised_port") != endpoint_port
        ):
            raise ValueError(f"{client} server ident endpoint is malformed")
        if (
            ident.get("name") != SERVER_IDENT_NAME
            or ident.get("description") != SERVER_IDENT_DESCRIPTION
        ):
            raise ValueError(
                f"{client} server ident text does not match the canonical server"
            )
        tags = ident.get("tags")
        if not isinstance(tags, list) or not all(
            isinstance(tag, dict) and set(tag) == {"name", "value"} for tag in tags
        ):
            raise ValueError(f"{client} server ident tags are malformed")
        if [
            tag
            for tag in tags
            if tag == {"name": ed2k_wire.ST_SERVERNAME, "value": SERVER_IDENT_NAME}
        ] != [{"name": ed2k_wire.ST_SERVERNAME, "value": SERVER_IDENT_NAME}] or [
            tag
            for tag in tags
            if tag
            == {"name": ed2k_wire.ST_DESCRIPTION, "value": SERVER_IDENT_DESCRIPTION}
        ] != [{"name": ed2k_wire.ST_DESCRIPTION, "value": SERVER_IDENT_DESCRIPTION}]:
            raise ValueError(
                f"{client} server ident tags do not contain the canonical text exactly once"
            )
        ident_rows[client] = ident

        applied = _object(row.get("applied"), f"{prefix}.applied")
        if set(applied) != {"ok", "status", "ident"} or applied.get("ok") is not True:
            raise ValueError(f"{client} server metadata application row is not exact")
        applied_status = _object(applied.get("status"), f"{prefix}.applied.status")
        if set(applied_status) != {"ok", "count", "sequence", "users", "files"}:
            raise ValueError(f"{client} applied server status row is malformed")
        applied_status_sequence = _positive_int(
            applied_status.get("sequence"), f"{prefix}.applied.status.sequence"
        )
        if (
            applied_status.get("ok") is not True
            or applied_status.get("count") != 1
            or applied_status_sequence <= status_sequence
            or applied_status.get("users") != status_users
            or applied_status.get("files") != status_files
        ):
            raise ValueError(
                f"{client} server status is not joined to its post-apply event"
            )
        applied_ident = _object(applied.get("ident"), f"{prefix}.applied.ident")
        if set(applied_ident) != {"ok", "count", "sequence", "name", "description"}:
            raise ValueError(f"{client} applied server ident row is malformed")
        applied_ident_sequence = _positive_int(
            applied_ident.get("sequence"), f"{prefix}.applied.ident.sequence"
        )
        if (
            applied_ident.get("ok") is not True
            or applied_ident.get("count") != 1
            or applied_ident_sequence <= ident_sequence
            or applied_ident.get("name") != ident.get("name")
            or applied_ident.get("description") != ident.get("description")
        ):
            raise ValueError(
                f"{client} server ident is not joined to its post-apply event"
            )

        rest = _object(row.get("rest"), f"{prefix}.rest")
        if set(rest) != {"ok", "seedNameChanged", "connection", "server"}:
            raise ValueError(f"{client} server metadata REST row is malformed")
        connection = _object(rest.get("connection"), f"{prefix}.rest.connection")
        expected_connection = {
            "connected": True,
            "address": host,
            "port": endpoint_port,
        }
        expected_server = {
            "address": host,
            "port": endpoint_port,
            "name": ident["name"],
            "description": ident["description"],
            "users": status_users,
            "files": status_files,
        }
        if (
            rest.get("ok") is not True
            or rest.get("seedNameChanged") is not True
            or connection != expected_connection
            or rest.get("server") != expected_server
        ):
            raise ValueError(
                f"{client} REST state is not joined to its decoded server metadata"
            )
        raw_snapshot = _object(
            raw_rest.get(client), f"checks.client_server_tcp_metadata_rest.{client}"
        )
        if set(raw_snapshot) != {"connectionStatus", "serverEntity"}:
            raise ValueError(f"{client} raw REST snapshot has an unexpected shape")
        raw_status = _object(
            raw_snapshot.get("connectionStatus"),
            f"checks.client_server_tcp_metadata_rest.{client}.connectionStatus",
        )
        raw_current = _object(
            raw_status.get("currentServer"),
            f"checks.client_server_tcp_metadata_rest.{client}.connectionStatus.currentServer",
        )
        if (
            raw_status.get("connected") is not True
            or raw_current.get("current") is not True
        ):
            raise ValueError(
                f"{client} raw REST snapshot is not connected to the current server"
            )
        if any(
            raw_current.get(field) != value
            for field, value in expected_connection.items()
            if field != "connected"
        ):
            raise ValueError(
                f"{client} raw REST connection does not match the diagnostic endpoint"
            )
        raw_entity = _object(
            raw_snapshot.get("serverEntity"),
            f"checks.client_server_tcp_metadata_rest.{client}.serverEntity",
        )
        if any(
            raw_entity.get(field) != value for field, value in expected_server.items()
        ):
            raise ValueError(
                f"{client} raw REST server entity does not match the diagnostic state"
            )

    comparison = _object(
        metadata.get("comparison"), "diagnostics.serverTcpMetadata.comparison"
    )
    comparison_fields = {
        "ok",
        "identEqual",
        "identMatchesExpected",
        "transportModeEqual",
    }
    if set(comparison) != comparison_fields or any(
        comparison.get(field) is not True for field in comparison_fields
    ):
        raise ValueError("bilateral server TCP metadata comparison is not exact")
    if (
        ident_rows["rust"] != ident_rows["mfc"]
        or ident_rows["rust"].get("name") != SERVER_IDENT_NAME
        or ident_rows["rust"].get("description") != SERVER_IDENT_DESCRIPTION
        or transport_rows["rust"] != transport_rows["mfc"]
    ):
        raise ValueError(
            "bilateral server TCP metadata evidence does not compare exactly"
        )

    captures = _object(
        metadata.get("captures"), "diagnostics.serverTcpMetadata.captures"
    )
    if set(captures) != {"rust", "mfc"}:
        raise ValueError(
            "server TCP metadata captures must contain exactly rust and mfc"
        )
    for client in ("rust", "mfc"):
        capture = _object(
            captures.get(client),
            f"diagnostics.serverTcpMetadata.captures.{client}",
        )
        _positive_int(
            capture.get("processId"), f"server TCP metadata {client} process ID"
        )
        segments = capture.get("selectedSegments")
        if (
            not isinstance(segments, list)
            or not segments
            or not all(isinstance(value, str) and value for value in segments)
        ):
            raise ValueError(
                f"server TCP metadata {client} capture has no selected segments"
            )
    return expected_ids


def _load_udp_metadata_capture(
    capture_value: Any,
    *,
    client: str,
    run_directory: Path,
) -> list[dict[str, Any]]:
    capture = _object(
        capture_value,
        f"diagnostics.serverUdpMetadata.captures.{client}",
    )
    if set(capture) != {"diagnosticsDir", "processId", "selectedSegments"}:
        raise ValueError(
            f"server UDP metadata {client} capture has an unexpected shape"
        )
    process_id = _positive_int(
        capture.get("processId"),
        f"server UDP metadata {client} process ID",
    )
    diagnostics_dir = _directory_within(
        capture.get("diagnosticsDir"),
        run_directory,
        f"server UDP metadata {client} diagnosticsDir",
    )
    segment_values = capture.get("selectedSegments")
    if not isinstance(segment_values, list) or not segment_values:
        raise ValueError(
            f"server UDP metadata {client} capture has no selected segments"
        )
    segments = [
        _path_within(
            value,
            run_directory,
            f"server UDP metadata {client} selected segment",
        )
        for value in segment_values
    ]
    if len(segments) != len(set(segments)) or any(
        not path.is_relative_to(diagnostics_dir) for path in segments
    ):
        raise ValueError(
            f"server UDP metadata {client} selected segments are not exact"
        )
    identities = [
        diag_event_runs.diag_segment_identity(path, client=client) for path in segments
    ]
    if any(identity is None for identity in identities):
        raise ValueError(
            f"server UDP metadata {client} selected segment is not current-schema"
        )
    typed_identities = [identity for identity in identities if identity is not None]
    run_ids = {identity[1] for identity in typed_identities}
    if len(run_ids) != 1 or any(
        identity[0] != process_id for identity in typed_identities
    ):
        raise ValueError(
            f"server UDP metadata {client} selected segments mix run identity"
        )
    run_id = next(iter(run_ids))
    snapshot = diag_event_runs.load_exact_diag_run_snapshot(
        segments,
        client=client,
        process_id=process_id,
        run_id=run_id,
    )
    if not snapshot.records:
        raise ValueError(f"server UDP metadata {client} capture is empty")
    return list(snapshot.records)


def _derived_server_udp_metadata_coverage_ids(
    report: dict[str, Any],
    diagnostics: dict[str, Any],
    *,
    run_directory: Path,
) -> list[str]:
    metadata_value = diagnostics.get("serverUdpMetadata")
    if metadata_value is None:
        if report.get("transfer_scenario") == SERVER_UDP_METADATA_SCENARIO:
            raise ValueError("server UDP metadata scenario has no diagnostic evidence")
        return []
    if report.get("transfer_scenario") != SERVER_UDP_METADATA_SCENARIO:
        raise ValueError("server UDP metadata evidence requires its dedicated scenario")

    metadata = _object(metadata_value, "diagnostics.serverUdpMetadata")
    if metadata.get("schema") != server_udp_metadata_diagnostic_evidence.SCHEMA:
        raise ValueError("server UDP metadata diagnostics use an unexpected schema")
    try:
        server_udp_metadata_diagnostic_evidence.require_server_udp_metadata_diagnostic_evidence(
            metadata
        )
    except RuntimeError as exc:
        raise ValueError("server UDP metadata diagnostics are not complete") from exc
    expected_ids = list(server_udp_metadata_diagnostic_evidence.ELIGIBLE_COVERAGE_IDS)
    if metadata.get("evidenceLayers") != list(
        server_udp_metadata_diagnostic_evidence.EVIDENCE_LAYERS
    ):
        raise ValueError("server UDP metadata evidence layers are not canonical")

    checks = _object(report.get("checks"), "checks")
    if checks.get("client_server_udp_metadata_diagnostics") != metadata:
        raise ValueError(
            "server UDP metadata diagnostics do not match the retained snapshot"
        )
    raw_rest = _object(
        checks.get("client_server_udp_metadata_rest"),
        "checks.client_server_udp_metadata_rest",
    )
    if set(raw_rest) != {"rust", "mfc"}:
        raise ValueError(
            "server UDP metadata REST snapshots must contain exactly rust and mfc"
        )

    anchor_endpoint = metadata.get("anchorServerEndpoint")
    target_endpoint = metadata.get("targetServerEndpoint")
    target_udp_endpoint = metadata.get("targetUdpEndpoint")
    anchor_host, anchor_port = _canonical_ipv4_endpoint(
        anchor_endpoint, "server UDP metadata anchor endpoint"
    )
    target_host, target_port = _canonical_ipv4_endpoint(
        target_endpoint, "server UDP metadata target endpoint"
    )
    target_udp_host, target_udp_port = _canonical_ipv4_endpoint(
        target_udp_endpoint, "server UDP metadata target UDP endpoint"
    )
    network = _object(report.get("network"), "network")
    ports = _object(network.get("ports"), "network.ports")
    if (
        anchor_host != target_host
        or target_host != target_udp_host
        or anchor_host != network.get("ed2k_server_address")
        or anchor_port != ports.get("ed2k_tcp")
        or target_port != ports.get("metadata_ed2k_tcp")
        or target_udp_port != ports.get("metadata_ed2k_udp")
        or target_udp_port != target_port + 4
        or anchor_port == target_port
    ):
        raise ValueError(
            "server UDP metadata endpoints do not match the managed topology"
        )
    protocol_case = _object(report.get("protocol_case"), "protocol_case")
    if protocol_case.get("name") != "plain-server-plain-clients":
        raise ValueError(
            "server UDP metadata scenario requires the canonical plaintext case"
        )

    expected = _object(
        metadata.get("expected"), "diagnostics.serverUdpMetadata.expected"
    )
    canonical_expected = {
        "seedName": SERVER_UDP_METADATA_SEED_NAME,
        "seedDescription": SERVER_UDP_METADATA_SEED_DESCRIPTION,
        "name": SERVER_IDENT_NAME,
        "description": SERVER_IDENT_DESCRIPTION,
        "users": 1,
        "files": 1,
    }
    if expected != canonical_expected:
        raise ValueError("server UDP metadata expected values are not canonical")

    target = _object(report.get("udp_metadata_target"), "udp_metadata_target")
    publisher = _object(target.get("publisher"), "udp_metadata_target.publisher")
    publisher_client = _object(
        publisher.get("client"), "udp_metadata_target.publisher.client"
    )
    target_file = _object(target.get("file"), "udp_metadata_target.file")
    endpoints = target_file.get("endpoints")
    if (
        target.get("address") != target_host
        or target.get("tcpPort") != target_port
        or target.get("udpPort") != target_udp_port
        or publisher.get("nickname") != SERVER_UDP_METADATA_PUBLISHER_NICK
        or publisher_client.get("nick") != SERVER_UDP_METADATA_PUBLISHER_NICK
        or publisher_client.get("shared_files") != 1
        or target_file.get("hash") != SERVER_UDP_METADATA_FILE_HASH
        or target_file.get("name") != SERVER_UDP_METADATA_FILE_NAME
        or target_file.get("size") != SERVER_UDP_METADATA_FILE_SIZE
        or target_file.get("requested_size") != SERVER_UDP_METADATA_FILE_SIZE
        or target_file.get("indexed") is not True
        or target_file.get("complete_sources") != 1
        or not isinstance(endpoints, list)
        or len(endpoints) != 1
    ):
        raise ValueError(
            "server UDP metadata target is not the singular canonical fixture"
        )

    captures = _object(
        metadata.get("captures"), "diagnostics.serverUdpMetadata.captures"
    )
    if set(captures) != {"rust", "mfc"}:
        raise ValueError(
            "server UDP metadata captures must contain exactly rust and mfc"
        )
    records = {
        client: _load_udp_metadata_capture(
            captures.get(client),
            client=client,
            run_directory=run_directory,
        )
        for client in ("rust", "mfc")
    }
    rebuilt = server_udp_metadata_diagnostic_evidence.build_server_udp_metadata_diagnostic_evidence(
        anchor_server_endpoint=str(anchor_endpoint),
        target_server_endpoint=str(target_endpoint),
        target_udp_endpoint=str(target_udp_endpoint),
        seed_name=SERVER_UDP_METADATA_SEED_NAME,
        seed_description=SERVER_UDP_METADATA_SEED_DESCRIPTION,
        expected_name=SERVER_IDENT_NAME,
        expected_description=SERVER_IDENT_DESCRIPTION,
        expected_users=1,
        expected_files=1,
        rust_records=records["rust"],
        mfc_records=records["mfc"],
        rest_snapshots=raw_rest,
    )
    retained_without_capture = {
        key: value for key, value in metadata.items() if key != "captures"
    }
    if rebuilt != retained_without_capture:
        raise ValueError(
            "server UDP metadata receipt does not match its immutable captures"
        )
    return expected_ids


def _accepted_lowid_targets(
    login: dict[str, Any],
    *,
    udp_ports: dict[str, Any] | None = None,
) -> dict[str, dict[str, object]]:
    """Derives exact client identities from the accepted bilateral login."""

    login_clients = _object(login.get("clients"), "diagnostics.serverLogin.clients")
    expected_clients = _object(
        login.get("expectedClients"),
        "diagnostics.serverLogin.expectedClients",
    )
    targets: dict[str, dict[str, object]] = {}
    for client in ("rust", "mfc"):
        login_row = _object(
            login_clients.get(client),
            f"diagnostics.serverLogin.clients.{client}",
        )
        expected_client = _object(
            expected_clients.get(client),
            f"diagnostics.serverLogin.expectedClients.{client}",
        )
        decoded_login = _object(
            login_row.get("decodedLogin"),
            f"diagnostics.serverLogin.clients.{client}.decodedLogin",
        )
        decoded_id = _object(
            login_row.get("decodedIdChange"),
            f"diagnostics.serverLogin.clients.{client}.decodedIdChange",
        )
        target_id = _positive_int(
            decoded_id.get("assigned_id"),
            f"{client} callback target ID",
        )
        target_port = _positive_int(
            expected_client.get("tcpPort"),
            f"{client} callback target TCP port",
        )
        target_hash = str(decoded_login.get("user_hash") or "").upper()
        if (
            target_id >= ed2k_wire.LOW_ID_CEILING
            or target_port > 0xFFFF
            or decoded_id.get("id_kind") != "low-id"
            or decoded_login.get("tcp_port") != target_port
            or len(target_hash) != 32
            or any(character not in "0123456789ABCDEF" for character in target_hash)
        ):
            raise ValueError(
                f"{client} callback target is not an exact accepted LowID login"
            )
        target: dict[str, object] = {
            "clientId": target_id,
            "idKind": "low-id",
            "tcpPort": target_port,
            "userHash": target_hash,
        }
        if udp_ports is not None:
            udp_port = _positive_int(
                udp_ports.get(client),
                f"{client} callback target UDP port",
            )
            if udp_port > 0xFFFF:
                raise ValueError(f"{client} callback target UDP port is invalid")
            target["udpPort"] = udp_port
        targets[client] = target
    return targets


def _derived_server_callback_coverage_ids(
    report: dict[str, Any],
    diagnostics: dict[str, Any],
    *,
    run_directory: Path,
) -> list[str]:
    callback_value = diagnostics.get("serverCallback")
    scenario = report.get("transfer_scenario")
    if callback_value is None:
        if scenario == SERVER_CALLBACK_SCENARIO:
            raise ValueError("server callback scenario has no diagnostic evidence")
        return []
    if scenario != SERVER_CALLBACK_SCENARIO:
        raise ValueError("server callback evidence requires its dedicated scenario")

    callback = _object(callback_value, "diagnostics.serverCallback")
    if callback.get("schema") != server_callback_diagnostic_evidence.SCHEMA:
        raise ValueError("server callback diagnostics use an unexpected schema")
    try:
        server_callback_diagnostic_evidence.require_server_callback_diagnostic_evidence(
            callback
        )
    except RuntimeError as exc:
        raise ValueError("server callback diagnostics are not complete") from exc

    protocol_case = _object(report.get("protocol_case"), "protocol_case")
    canonical_case = ed2k_protocol_cases.protocol_surface(
        ed2k_protocol_cases.PROTOCOL_CASE_MAP["plain-server-plain-clients"]
    )
    if protocol_case != canonical_case:
        raise ValueError(
            "server callback scenario requires the canonical plaintext case"
        )

    checks = _object(report.get("checks"), "checks")
    if checks.get("client_server_callback_diagnostics") != callback:
        raise ValueError(
            "server callback diagnostics do not match the retained snapshot"
        )
    login = _object(diagnostics.get("serverLogin"), "diagnostics.serverLogin")
    if checks.get("client_server_login_diagnostics") != login:
        raise ValueError(
            "server callback login evidence does not match its retained snapshot"
        )
    targets = _object(
        checks.get("client_server_callback_targets"),
        "checks.client_server_callback_targets",
    )
    if set(targets) != {"rust", "mfc"}:
        raise ValueError("server callback targets must contain exactly rust and mfc")
    expected_targets = _accepted_lowid_targets(login)
    if targets != expected_targets:
        raise ValueError(
            "server callback targets do not derive exactly from accepted logins"
        )

    network = _object(report.get("network"), "network")
    ports = _object(network.get("ports"), "network.ports")
    server_port = _positive_int(ports.get("ed2k_tcp"), "network.ports.ed2k_tcp")
    requester_port = _positive_int(
        ports.get("callback_requester_tcp"),
        "network.ports.callback_requester_tcp",
    )
    if server_port > 0xFFFF or requester_port > 0xFFFF:
        raise ValueError("server callback topology contains an invalid TCP port")
    server_host, callback_server_port = _canonical_ipv4_endpoint(
        callback.get("serverEndpoint"),
        "server callback endpoint",
    )
    expected_server_endpoint = f"{server_host}:{server_port}"
    expected_requester_endpoint = (
        f"{docker_ed2k_source_publisher.PUBLISHER_IP}:{requester_port}"
    )
    if (
        network.get("ed2k_server_address") != server_host
        or callback_server_port != server_port
        or callback.get("serverEndpoint") != expected_server_endpoint
        or callback.get("requesterEndpoint") != expected_requester_endpoint
    ):
        raise ValueError("server callback endpoints do not match the managed topology")

    requester = _object(
        report.get("server_callback_requester"),
        "server_callback_requester",
    )
    requester_shape = {
        "nickname",
        "ip",
        "tcpPort",
        "userHash",
        "serverFlags",
        "login",
        "client",
        "publication",
        "runtime",
        "windowsRoute",
    }
    if set(requester) != requester_shape:
        raise ValueError("server callback requester has an unexpected shape")
    requester_login = _object(
        requester.get("login"),
        "server_callback_requester.login",
    )
    requester_client = _object(
        requester.get("client"),
        "server_callback_requester.client",
    )
    requester_id = docker_ed2k_source_publisher.PUBLISHER_HIGH_ID
    if (
        requester.get("nickname") != SERVER_CALLBACK_REQUESTER_NICK
        or requester.get("ip") != docker_ed2k_source_publisher.PUBLISHER_IP
        or requester.get("tcpPort") != requester_port
        or requester.get("userHash") != SERVER_CALLBACK_REQUESTER_HASH
        or requester.get("serverFlags")
        != docker_ed2k_source_publisher.PLAIN_SERVER_FLAGS
        or requester_login.get("assigned_id") != requester_id
        or requester_login.get("id_kind") != "high-id"
        or requester_client.get("client_name") != SERVER_CALLBACK_REQUESTER_NICK
        or requester_client.get("nick") != SERVER_CALLBACK_REQUESTER_NICK
        or requester_client.get("ip") != docker_ed2k_source_publisher.PUBLISHER_IP
        or requester_client.get("high_id") is not True
        or requester_client.get("shared_files") != 1
    ):
        raise ValueError(
            "server callback requester is not the canonical HighID fixture"
        )

    runtime = _object(
        requester.get("runtime"),
        "server_callback_requester.runtime",
    )
    runtime_run_id = runtime.get("runId")
    if (
        not isinstance(runtime_run_id, str)
        or COMMAND_ID_PATTERN.fullmatch(runtime_run_id) is None
    ):
        raise ValueError("server callback requester runtime runId is malformed")
    runtime_transcript = runtime.get("transcript")
    if not isinstance(runtime_transcript, list):
        raise ValueError("server callback requester runtime transcript is not a list")
    login_payload = ed2k_wire.encode_login_request(
        user_hash=bytes.fromhex(SERVER_CALLBACK_REQUESTER_HASH),
        tcp_port=requester_port,
        nickname=SERVER_CALLBACK_REQUESTER_NICK,
        server_flags=docker_ed2k_source_publisher.PLAIN_SERVER_FLAGS,
    ).hex()
    offer_payload = ed2k_wire.encode_offer_file(
        file_hash=bytes.fromhex(SERVER_CALLBACK_FILE_HASH),
        name=SERVER_CALLBACK_FILE_NAME,
        size=SERVER_CALLBACK_FILE_SIZE,
    ).hex()
    login_frames = [
        row
        for row in runtime_transcript
        if isinstance(row, dict)
        and row.get("direction") == "send"
        and row.get("protocolMarker") == ed2k_wire.PROTO_EDONKEY
        and row.get("opcode") == ed2k_wire.OP_LOGINREQUEST
    ]
    offer_frames = [
        row
        for row in runtime_transcript
        if isinstance(row, dict)
        and row.get("direction") == "send"
        and row.get("protocolMarker") == ed2k_wire.PROTO_EDONKEY
        and row.get("opcode") == ed2k_wire.OP_OFFERFILES
    ]
    if (
        runtime.get("schema") != docker_ed2k_source_publisher.RECEIPT_SCHEMA
        or runtime.get("status") != "ready"
        or runtime.get("publisherIp") != docker_ed2k_source_publisher.PUBLISHER_IP
        or runtime.get("expectedHighId") != requester_id
        or runtime.get("server") != {"host": server_host, "port": server_port}
        or runtime.get("publisher")
        != {
            "nickname": SERVER_CALLBACK_REQUESTER_NICK,
            "tcpPort": requester_port,
            "userHash": SERVER_CALLBACK_REQUESTER_HASH,
            "serverFlags": docker_ed2k_source_publisher.PLAIN_SERVER_FLAGS,
        }
        or runtime.get("file")
        != {
            "hash": SERVER_CALLBACK_FILE_HASH,
            "name": SERVER_CALLBACK_FILE_NAME,
            "size": SERVER_CALLBACK_FILE_SIZE,
        }
        or runtime.get("login") != requester_login
        or not isinstance(runtime.get("identityProbeAnswers"), int)
        or isinstance(runtime.get("identityProbeAnswers"), bool)
        or runtime.get("identityProbeAnswers") < 0
        or len(login_frames) != 1
        or login_frames[0].get("payloadHex") != login_payload
        or len(offer_frames) != 1
        or offer_frames[0].get("payloadHex") != offer_payload
    ):
        raise ValueError("server callback requester runtime receipt is not canonical")

    requester_directory = (
        run_directory / "ed2k-server" / "callback-requester"
    ).resolve()
    ready_path = _path_within(
        str(requester_directory / f"{runtime_run_id}.publisher-ready.json"),
        run_directory,
        "server callback requester readiness receipt",
    )
    ready_paths = sorted(
        path.resolve() for path in requester_directory.glob("*.publisher-ready.json")
    )
    if (
        ready_paths != [ready_path]
        or _json_object_file(
            ready_path,
            "server callback requester readiness receipt",
        )
        != runtime
    ):
        raise ValueError(
            "server callback requester runtime is not its immutable receipt"
        )

    route = _object(
        requester.get("windowsRoute"),
        "server_callback_requester.windowsRoute",
    )
    if route != {
        "destination": f"{docker_ed2k_source_publisher.PUBLISHER_IP}/32",
        "gateway": server_host,
        "publishedTcpPort": requester_port,
    }:
        raise ValueError("server callback requester route is not exact")

    publication = _object(
        requester.get("publication"),
        "server_callback_requester.publication",
    )
    publication_result = _object(
        publication.get("search_result"),
        "server_callback_requester.publication.search_result",
    )
    expected_source = {
        "client_id": requester_id,
        "crypt_options": 0,
        "host": docker_ed2k_source_publisher.PUBLISHER_IP,
        "kind": "high-id",
        "port": requester_port,
        "user_hash": None,
    }
    if (
        publication.get("hash") != SERVER_CALLBACK_FILE_HASH
        or publication.get("requested_size") != SERVER_CALLBACK_FILE_SIZE
        or publication.get("indexed") is not True
        or publication.get("name") != SERVER_CALLBACK_FILE_NAME
        or publication.get("size") != SERVER_CALLBACK_FILE_SIZE
        or publication.get("sources") != 1
        or publication.get("search_sources") != 1
        or publication.get("complete_sources") != 1
        or publication.get("endpoints") != [expected_source]
        or publication_result.get("hash") != SERVER_CALLBACK_FILE_HASH
        or publication_result.get("name") != SERVER_CALLBACK_FILE_NAME
        or publication_result.get("size") != SERVER_CALLBACK_FILE_SIZE
        or publication_result.get("sources") != 1
        or publication_result.get("complete_sources") != 1
        or publication_result.get("result_source_id") != requester_id
        or publication_result.get("result_source_port") != requester_port
    ):
        raise ValueError(
            "server callback publication is not joined to its HighID requester"
        )

    requester_results = _object(
        checks.get("client_server_callback_requests"),
        "checks.client_server_callback_requests",
    )
    if set(requester_results) != {"rust", "mfc"}:
        raise ValueError("server callback requests must contain exactly rust and mfc")
    control_directory = (requester_directory / "callback-control").resolve()
    if (
        not control_directory.is_relative_to(run_directory)
        or not control_directory.is_dir()
    ):
        raise ValueError(
            "server callback control directory is not immutable run evidence"
        )
    expected_control_names: set[str] = set()
    for client in ("rust", "mfc"):
        result = _object(
            requester_results.get(client),
            f"checks.client_server_callback_requests.{client}",
        )
        command_id = result.get("commandId")
        if (
            not isinstance(command_id, str)
            or COMMAND_ID_PATTERN.fullmatch(command_id) is None
        ):
            raise ValueError(f"{client} server callback commandId is malformed")
        target = expected_targets[client]
        request_payload = ed2k_wire.encode_callback_request(target["clientId"])
        request_path = _path_within(
            str(control_directory / f"{command_id}.request.json"),
            run_directory,
            f"{client} server callback request receipt",
        )
        result_path = _path_within(
            str(control_directory / f"{command_id}.result.json"),
            run_directory,
            f"{client} server callback result receipt",
        )
        expected_control_names.update({request_path.name, result_path.name})
        command = _json_object_file(
            request_path,
            f"{client} server callback request receipt",
        )
        expected_command = {
            "schema": docker_ed2k_source_publisher.CALLBACK_COMMAND_SCHEMA,
            "commandId": command_id,
            "runId": runtime_run_id,
            "targetClientId": target["clientId"],
            "targetLabel": client,
            "timeoutSeconds": SERVER_CALLBACK_TIMEOUT_SECONDS,
            "requestPayloadHex": request_payload.hex().upper(),
        }
        if command != expected_command:
            raise ValueError(f"{client} server callback request receipt is not exact")
        if (
            result.get("commandId") != command_id
            or result.get("runId") != runtime_run_id
            or _json_object_file(
                result_path,
                f"{client} server callback result receipt",
            )
            != result
        ):
            raise ValueError(f"{client} server callback result receipt is not exact")
    actual_control_names = {
        path.name for path in control_directory.iterdir() if path.is_file()
    }
    if actual_control_names != expected_control_names:
        raise ValueError("server callback control directory is not singular and exact")

    captures = _object(
        callback.get("captures"),
        "diagnostics.serverCallback.captures",
    )
    final_captures = _object(diagnostics.get("captures"), "diagnostics.captures")
    if set(captures) != {"rust", "mfc"} or set(final_captures) != {"rust", "mfc"}:
        raise ValueError("server callback captures must contain exactly rust and mfc")
    records = {
        client: _load_final_capture_subset(
            captures.get(client),
            final_captures.get(client),
            evidence_name="server callback",
            client=client,
            run_directory=run_directory,
        )
        for client in ("rust", "mfc")
    }
    mfc_shutdown = _object(
        checks.get("mfc_diagnostics_shutdown"),
        "checks.mfc_diagnostics_shutdown",
    )
    if mfc_shutdown.get("ok") is not True or mfc_shutdown.get("processId") != captures[
        "mfc"
    ].get("processId"):
        raise ValueError("server callback capture is not joined to the stopped oracle")

    rebuilt = (
        server_callback_diagnostic_evidence.build_server_callback_diagnostic_evidence(
            server_endpoint=expected_server_endpoint,
            requester_host=docker_ed2k_source_publisher.PUBLISHER_IP,
            requester_port=requester_port,
            targets=expected_targets,
            requester_results=requester_results,
            rust_records=records["rust"],
            mfc_records=records["mfc"],
        )
    )
    retained_without_capture = {
        key: value for key, value in callback.items() if key != "captures"
    }
    if rebuilt != retained_without_capture:
        raise ValueError(
            "server callback receipt does not match its immutable captures"
        )
    return [
        server_callback_diagnostic_evidence.COVERAGE_ID,
        LOWID_SERVER_CALLBACK_COVERAGE_ID,
    ]


def _derived_direct_callback_coverage_ids(
    report: dict[str, Any],
    diagnostics: dict[str, Any],
    *,
    run_directory: Path,
) -> list[str]:
    callback_value = diagnostics.get("directCallback")
    scenario = report.get("transfer_scenario")
    if callback_value is None:
        if scenario == DIRECT_CALLBACK_SCENARIO:
            raise ValueError("direct callback scenario has no diagnostic evidence")
        return []
    if scenario != DIRECT_CALLBACK_SCENARIO:
        raise ValueError("direct callback evidence requires its dedicated scenario")

    callback = _object(callback_value, "diagnostics.directCallback")
    if callback.get("schema") != direct_callback_diagnostic_evidence.SCHEMA:
        raise ValueError("direct callback diagnostics use an unexpected schema")
    try:
        direct_callback_diagnostic_evidence.require_direct_callback_diagnostic_evidence(
            callback
        )
    except RuntimeError as exc:
        raise ValueError("direct callback diagnostics are not complete") from exc

    protocol_case = _object(report.get("protocol_case"), "protocol_case")
    canonical_case = ed2k_protocol_cases.protocol_surface(
        ed2k_protocol_cases.PROTOCOL_CASE_MAP["plain-server-plain-clients"]
    )
    if protocol_case != canonical_case:
        raise ValueError(
            "direct callback scenario requires the canonical plaintext case"
        )

    checks = _object(report.get("checks"), "checks")
    if checks.get("client_direct_callback_diagnostics") != callback:
        raise ValueError(
            "direct callback diagnostics do not match the retained snapshot"
        )
    login = _object(diagnostics.get("serverLogin"), "diagnostics.serverLogin")
    if checks.get("client_server_login_diagnostics") != login:
        raise ValueError(
            "direct callback login evidence does not match its retained snapshot"
        )

    network = _object(report.get("network"), "network")
    ports = _object(network.get("ports"), "network.ports")
    try:
        requester_host = str(
            ipaddress.IPv4Address(network.get("p2p_bind_interface_address"))
        )
    except ipaddress.AddressValueError as exc:
        raise ValueError("direct callback bind address is not canonical IPv4") from exc
    requester_port = _positive_int(
        ports.get("callback_requester_tcp"),
        "network.ports.callback_requester_tcp",
    )
    udp_ports = {
        "rust": _positive_int(ports.get("client1_udp"), "network.ports.client1_udp"),
        "mfc": _positive_int(ports.get("client2_udp"), "network.ports.client2_udp"),
    }
    if requester_port > 0xFFFF or any(port > 0xFFFF for port in udp_ports.values()):
        raise ValueError("direct callback topology contains an invalid port")
    kad_isolation = _object(
        network.get("directCallbackKadIsolation"),
        "network.directCallbackKadIsolation",
    )
    expected_kad_isolation = {
        "publicDiscovery": False,
        "rustBootstrapSeed": {
            "endpoint": f"{requester_host}:{requester_port}",
            "tcpPort": requester_port,
        },
        "mfcBootstrapSeeds": [],
    }
    if set(kad_isolation) != {*expected_kad_isolation, "launchInputs"} or any(
        kad_isolation.get(field) != value
        for field, value in expected_kad_isolation.items()
    ):
        raise ValueError("direct callback Kad isolation is not exact")

    launch_inputs = _object(
        kad_isolation.get("launchInputs"),
        "network.directCallbackKadIsolation.launchInputs",
    )
    expected_launch_inputs = {
        "rustNodesDat": (
            run_directory / "launch-inputs" / "direct-callback-kad" / "rust-nodes.dat",
            kad_nodes.encode_nodes_dat(
                [
                    kad_nodes.BootstrapContact(
                        requester_host,
                        requester_port,
                        requester_port,
                    )
                ]
            ),
        ),
        "mfcNodesDat": (
            run_directory / "launch-inputs" / "direct-callback-kad" / "mfc-nodes.dat",
            kad_nodes.encode_nodes_dat([]),
        ),
    }
    if set(launch_inputs) != set(expected_launch_inputs):
        raise ValueError("direct callback Kad launch inputs are incomplete")
    for label, (expected_path, expected_payload) in expected_launch_inputs.items():
        receipt = _object(
            launch_inputs.get(label),
            f"network.directCallbackKadIsolation.launchInputs.{label}",
        )
        if set(receipt) != {"path", "sizeBytes", "sha256"}:
            raise ValueError(f"{label} launch-input receipt is not exact")
        retained_path = _path_within(
            receipt.get("path"),
            run_directory,
            f"{label} launch-input path",
        )
        retained_sha256 = _lower_hex(
            receipt.get("sha256"),
            SHA256_PATTERN,
            f"{label} launch-input SHA-256",
        )
        if (
            retained_path != expected_path.resolve()
            or receipt.get("sizeBytes") != len(expected_payload)
            or retained_path.read_bytes() != expected_payload
            or _file_sha256(retained_path) != retained_sha256
        ):
            raise ValueError(
                f"{label} launch input does not match the isolated topology"
            )

    kad_runtimes = _object(
        checks.get("client_direct_callback_kad_running"),
        "checks.client_direct_callback_kad_running",
    )
    if set(kad_runtimes) != {"rust", "mfc"}:
        raise ValueError("direct callback Kad runtimes must contain rust and mfc")
    for client in ("rust", "mfc"):
        runtime = _object(
            kad_runtimes.get(client),
            f"checks.client_direct_callback_kad_running.{client}",
        )
        status = _object(
            runtime.get("status"),
            f"checks.client_direct_callback_kad_running.{client}.status",
        )
        payload = _object(
            status.get("json"),
            f"checks.client_direct_callback_kad_running.{client}.status.json",
        )
        observations = runtime.get("observations")
        if (
            status.get("status") != 200
            or payload.get("running") is not True
            or not isinstance(observations, list)
            or not observations
            or not isinstance(observations[-1], dict)
            or observations[-1].get("running") is not True
        ):
            raise ValueError(f"{client} direct callback Kad runtime is not running")

    targets = _object(
        checks.get("client_direct_callback_targets"),
        "checks.client_direct_callback_targets",
    )
    if set(targets) != {"rust", "mfc"}:
        raise ValueError("direct callback targets must contain exactly rust and mfc")
    expected_targets = _accepted_lowid_targets(login, udp_ports=udp_ports)
    if targets != expected_targets:
        raise ValueError(
            "direct callback targets do not derive exactly from accepted logins"
        )

    requester_results = _object(
        checks.get("client_direct_callback_requests"),
        "checks.client_direct_callback_requests",
    )
    if set(requester_results) != {"rust", "mfc"}:
        raise ValueError("direct callback requests must contain exactly rust and mfc")

    captures = _object(
        callback.get("captures"),
        "diagnostics.directCallback.captures",
    )
    final_captures = _object(diagnostics.get("captures"), "diagnostics.captures")
    if set(captures) != {"rust", "mfc"} or set(final_captures) != {"rust", "mfc"}:
        raise ValueError("direct callback captures must contain exactly rust and mfc")
    records = {
        client: _load_final_capture_subset(
            captures.get(client),
            final_captures.get(client),
            evidence_name="direct callback",
            client=client,
            run_directory=run_directory,
        )
        for client in ("rust", "mfc")
    }
    mfc_shutdown = _object(
        checks.get("mfc_diagnostics_shutdown"),
        "checks.mfc_diagnostics_shutdown",
    )
    if mfc_shutdown.get("ok") is not True or mfc_shutdown.get("processId") != captures[
        "mfc"
    ].get("processId"):
        raise ValueError("direct callback capture is not joined to the stopped oracle")

    rebuilt = (
        direct_callback_diagnostic_evidence.build_direct_callback_diagnostic_evidence(
            requester_host=requester_host,
            requester_tcp_port=requester_port,
            requester_user_hash=bytes.fromhex(SERVER_CALLBACK_REQUESTER_HASH),
            target_host=requester_host,
            targets=expected_targets,
            requester_results=requester_results,
            rust_records=records["rust"],
            mfc_records=records["mfc"],
        )
    )
    retained_without_capture = {
        key: value for key, value in callback.items() if key != "captures"
    }
    if rebuilt != retained_without_capture:
        raise ValueError(
            "direct callback receipt does not match its immutable captures"
        )
    return [direct_callback_diagnostic_evidence.COVERAGE_ID]


def _derived_buddy_callback_coverage_ids(
    report: dict[str, Any],
    diagnostics: dict[str, Any],
    *,
    run_directory: Path,
) -> list[str]:
    callback_value = diagnostics.get("buddyCallback")
    scenario = report.get("transfer_scenario")
    if callback_value is None:
        if scenario == BUDDY_CALLBACK_SCENARIO:
            raise ValueError("buddy callback scenario has no diagnostic evidence")
        return []
    if scenario != BUDDY_CALLBACK_SCENARIO:
        raise ValueError("buddy callback evidence requires its dedicated scenario")

    callback = _object(callback_value, "diagnostics.buddyCallback")
    if callback.get("schema") != buddy_callback_diagnostic_evidence.SCHEMA:
        raise ValueError("buddy callback diagnostics use an unexpected schema")
    try:
        buddy_callback_diagnostic_evidence.require_buddy_callback_diagnostic_evidence(
            callback
        )
    except RuntimeError as exc:
        raise ValueError("buddy callback diagnostics are not complete") from exc

    protocol_case = _object(report.get("protocol_case"), "protocol_case")
    canonical_case = ed2k_protocol_cases.protocol_surface(
        ed2k_protocol_cases.PROTOCOL_CASE_MAP["plain-server-plain-clients"]
    )
    if protocol_case != canonical_case:
        raise ValueError(
            "buddy callback scenario requires the canonical plaintext case"
        )

    checks = _object(report.get("checks"), "checks")
    if checks.get("client_buddy_callback_diagnostics") != callback:
        raise ValueError(
            "buddy callback diagnostics do not match the retained snapshot"
        )
    login = _object(diagnostics.get("serverLogin"), "diagnostics.serverLogin")
    if checks.get("client_server_login_diagnostics") != login:
        raise ValueError(
            "buddy callback login evidence does not match its retained snapshot"
        )

    network = _object(report.get("network"), "network")
    ports = _object(network.get("ports"), "network.ports")
    try:
        host = str(ipaddress.IPv4Address(network.get("p2p_bind_interface_address")))
    except ipaddress.AddressValueError as exc:
        raise ValueError("buddy callback bind address is not canonical IPv4") from exc
    port_names = (
        "client1_udp",
        "client2_udp",
        "buddy_callback_buddy_tcp",
        "buddy_callback_buddy_udp",
        "callback_requester_tcp",
    )
    topology_ports = {
        name: _positive_int(ports.get(name), f"network.ports.{name}")
        for name in port_names
    }
    if any(port > 0xFFFF for port in topology_ports.values()) or len(
        set(topology_ports.values())
    ) != len(topology_ports):
        raise ValueError("buddy callback topology contains invalid or duplicate ports")

    kad_isolation = _object(
        network.get("buddyCallbackKadIsolation"),
        "network.buddyCallbackKadIsolation",
    )
    expected_kad_isolation = {
        "publicDiscovery": False,
        "rustBootstrapSeed": {
            "endpoint": f"{host}:{topology_ports['buddy_callback_buddy_tcp']}",
            "tcpPort": topology_ports["buddy_callback_buddy_tcp"],
        },
        "mfcBootstrapSeeds": [],
    }
    if set(kad_isolation) != {*expected_kad_isolation, "launchInputs"} or any(
        kad_isolation.get(field) != value
        for field, value in expected_kad_isolation.items()
    ):
        raise ValueError("buddy callback Kad isolation is not exact")
    launch_inputs = _object(
        kad_isolation.get("launchInputs"),
        "network.buddyCallbackKadIsolation.launchInputs",
    )
    expected_launch_inputs = {
        "rustKadBootstrap": (
            run_directory / "launch-inputs" / "buddy-callback-kad" / "rust-kad-bootstrap.json",
            json.dumps({
                "status": "initialized",
                "revision": 0,
                "contactCount": 0,
                "bootstrapEndpointCount": 1,
                "bootstrapEndpoints": [f"{host}:{topology_ports['buddy_callback_buddy_tcp']}"],
            }, sort_keys=True).encode("utf-8"),
        ),
        "mfcNodesDat": (
            run_directory / "launch-inputs" / "buddy-callback-kad" / "mfc-nodes.dat",
            kad_nodes.encode_nodes_dat([]),
        ),
    }
    if set(launch_inputs) != set(expected_launch_inputs):
        raise ValueError("buddy callback Kad launch inputs are incomplete")
    for label, (expected_path, expected_payload) in expected_launch_inputs.items():
        receipt = _object(
            launch_inputs.get(label),
            f"network.buddyCallbackKadIsolation.launchInputs.{label}",
        )
        if set(receipt) != {"path", "sizeBytes", "sha256"}:
            raise ValueError(
                f"{label} buddy-callback launch-input receipt is not exact"
            )
        retained_path = _path_within(
            receipt.get("path"),
            run_directory,
            f"{label} buddy-callback launch-input path",
        )
        retained_sha256 = _lower_hex(
            receipt.get("sha256"),
            SHA256_PATTERN,
            f"{label} buddy-callback launch-input SHA-256",
        )
        if (
            retained_path != expected_path.resolve()
            or receipt.get("sizeBytes") != len(expected_payload)
            or retained_path.read_bytes() != expected_payload
            or _file_sha256(retained_path) != retained_sha256
        ):
            raise ValueError(
                f"{label} buddy callback launch input does not match the isolated topology"
            )

    kad_runtimes = _object(
        checks.get("client_buddy_callback_kad_running"),
        "checks.client_buddy_callback_kad_running",
    )
    if set(kad_runtimes) != {"rust", "mfc"}:
        raise ValueError("buddy callback Kad runtimes must contain rust and mfc")
    for client in ("rust", "mfc"):
        runtime = _object(
            kad_runtimes.get(client),
            f"checks.client_buddy_callback_kad_running.{client}",
        )
        status = _object(
            runtime.get("status"),
            f"checks.client_buddy_callback_kad_running.{client}.status",
        )
        payload = _object(
            status.get("json"),
            f"checks.client_buddy_callback_kad_running.{client}.status.json",
        )
        observations = runtime.get("observations")
        if (
            status.get("status") != 200
            or payload.get("running") is not True
            or not isinstance(observations, list)
            or not observations
            or not isinstance(observations[-1], dict)
            or observations[-1].get("running") is not True
        ):
            raise ValueError(f"{client} buddy callback Kad runtime is not running")

    targets = _object(
        checks.get("client_buddy_callback_targets"),
        "checks.client_buddy_callback_targets",
    )
    if set(targets) != {"rust", "mfc"}:
        raise ValueError("buddy callback targets must contain exactly rust and mfc")
    expected_targets = _accepted_lowid_targets(
        login,
        udp_ports={
            "rust": topology_ports["client1_udp"],
            "mfc": topology_ports["client2_udp"],
        },
    )
    for target in expected_targets.values():
        target["peerHelloClientId"] = BUDDY_CALLBACK_TARGET_PEER_HELLO_CLIENT_ID
    if targets != expected_targets:
        raise ValueError(
            "buddy callback targets do not derive exactly from accepted logins"
        )

    expected_stimulus = {
        "mode": "real-kad-request-held-buddy-socket-relay",
        "buddy": {
            "host": host,
            "tcpPort": topology_ports["buddy_callback_buddy_tcp"],
            "udpPort": topology_ports["buddy_callback_buddy_udp"],
            "userHash": BUDDY_CALLBACK_BUDDY_USER_HASH,
            "clientId": BUDDY_CALLBACK_BUDDY_CLIENT_ID,
            "id": BUDDY_CALLBACK_BUDDY_ID,
        },
        "requester": {
            "host": host,
            "tcpPort": topology_ports["callback_requester_tcp"],
            "userHash": BUDDY_CALLBACK_REQUESTER_USER_HASH,
        },
        "fileHash": BUDDY_CALLBACK_FILE_HASH,
    }
    if checks.get("client_buddy_callback_stimulus") != expected_stimulus:
        raise ValueError("buddy callback stimulus is not the canonical local topology")

    controls = _object(
        checks.get("client_buddy_callback_controls"),
        "checks.client_buddy_callback_controls",
    )
    probe_results = _object(
        checks.get("client_buddy_callback_probe"),
        "checks.client_buddy_callback_probe",
    )
    if set(controls) != {"rust", "mfc"} or set(probe_results) != {"rust", "mfc"}:
        raise ValueError("buddy callback controls and probes must contain rust and mfc")

    captures = _object(
        callback.get("captures"),
        "diagnostics.buddyCallback.captures",
    )
    final_captures = _object(diagnostics.get("captures"), "diagnostics.captures")
    if set(captures) != {"rust", "mfc"} or set(final_captures) != {"rust", "mfc"}:
        raise ValueError("buddy callback captures must contain exactly rust and mfc")
    records = {
        client: _load_final_capture_subset(
            captures.get(client),
            final_captures.get(client),
            evidence_name="buddy callback",
            client=client,
            run_directory=run_directory,
        )
        for client in ("rust", "mfc")
    }
    mfc_shutdown = _object(
        checks.get("mfc_diagnostics_shutdown"),
        "checks.mfc_diagnostics_shutdown",
    )
    if mfc_shutdown.get("ok") is not True or mfc_shutdown.get("processId") != captures[
        "mfc"
    ].get("processId"):
        raise ValueError("buddy callback capture is not joined to the stopped oracle")

    rebuilt = (
        buddy_callback_diagnostic_evidence.build_buddy_callback_diagnostic_evidence(
            target_host=host,
            targets=expected_targets,
            controls=controls,
            probe_results=probe_results,
            buddy_host=host,
            buddy_tcp_port=topology_ports["buddy_callback_buddy_tcp"],
            buddy_udp_port=topology_ports["buddy_callback_buddy_udp"],
            buddy_user_hash=bytes.fromhex(BUDDY_CALLBACK_BUDDY_USER_HASH),
            buddy_client_id=BUDDY_CALLBACK_BUDDY_CLIENT_ID,
            buddy_id=bytes.fromhex(BUDDY_CALLBACK_BUDDY_ID),
            file_hash=bytes.fromhex(BUDDY_CALLBACK_FILE_HASH),
            requester_tcp_port=topology_ports["callback_requester_tcp"],
            requester_user_hash=bytes.fromhex(BUDDY_CALLBACK_REQUESTER_USER_HASH),
            rust_records=records["rust"],
            mfc_records=records["mfc"],
        )
    )
    retained_without_capture = {
        key: value for key, value in callback.items() if key != "captures"
    }
    if rebuilt != retained_without_capture:
        raise ValueError("buddy callback receipt does not match its immutable captures")
    return [buddy_callback_diagnostic_evidence.COVERAGE_ID]


def _derived_relayed_reask_coverage_ids(
    report: dict[str, Any],
    diagnostics: dict[str, Any],
    *,
    run_directory: Path,
) -> list[str]:
    reask_value = diagnostics.get("relayedReask")
    scenario = report.get("transfer_scenario")
    if reask_value is None:
        if scenario == RELAYED_REASK_SCENARIO:
            raise ValueError("relayed reask scenario has no diagnostic evidence")
        return []
    if scenario != RELAYED_REASK_SCENARIO:
        raise ValueError("relayed reask evidence requires its dedicated scenario")

    reask = _object(reask_value, "diagnostics.relayedReask")
    if reask.get("schema") != relayed_reask_diagnostic_evidence.SCHEMA:
        raise ValueError("relayed reask diagnostics use an unexpected schema")
    try:
        relayed_reask_diagnostic_evidence.require_relayed_reask_diagnostic_evidence(
            reask
        )
    except RuntimeError as exc:
        raise ValueError("relayed reask diagnostics are not complete") from exc

    protocol_case = _object(report.get("protocol_case"), "protocol_case")
    canonical_case = ed2k_protocol_cases.protocol_surface(
        ed2k_protocol_cases.PROTOCOL_CASE_MAP["plain-server-plain-clients"]
    )
    if protocol_case != canonical_case:
        raise ValueError("relayed reask scenario requires the canonical plaintext case")

    checks = _object(report.get("checks"), "checks")
    if checks.get("client_relayed_reask_diagnostics") != reask:
        raise ValueError("relayed reask diagnostics do not match the retained snapshot")
    network = _object(report.get("network"), "network")
    ports = _object(network.get("ports"), "network.ports")
    try:
        host = str(ipaddress.IPv4Address(network.get("p2p_bind_interface_address")))
    except ipaddress.AddressValueError as exc:
        raise ValueError("relayed reask bind address is not canonical IPv4") from exc
    port_names = (
        "client1_udp",
        "client2_udp",
        "relayed_reask_source_tcp",
        "relayed_reask_source_udp",
        "relayed_reask_buddy_udp",
    )
    topology_ports = {
        name: _positive_int(ports.get(name), f"network.ports.{name}")
        for name in port_names
    }
    if any(port > 0xFFFF for port in topology_ports.values()) or len(
        set(topology_ports.values())
    ) != len(topology_ports):
        raise ValueError("relayed reask topology contains invalid or duplicate ports")

    kad_isolation = _object(
        network.get("relayedReaskKadIsolation"),
        "network.relayedReaskKadIsolation",
    )
    expected_kad_isolation = {
        "publicDiscovery": False,
        "rustBootstrapSeed": {
            "endpoint": f"{host}:{topology_ports['relayed_reask_source_tcp']}",
            "tcpPort": topology_ports["relayed_reask_source_tcp"],
        },
        "mfcBootstrapSeeds": [],
    }
    if set(kad_isolation) != {*expected_kad_isolation, "launchInputs"} or any(
        kad_isolation.get(field) != value
        for field, value in expected_kad_isolation.items()
    ):
        raise ValueError("relayed reask Kad isolation is not exact")
    launch_inputs = _object(
        kad_isolation.get("launchInputs"),
        "network.relayedReaskKadIsolation.launchInputs",
    )
    expected_launch_inputs = {
        "rustNodesDat": (
            run_directory / "launch-inputs" / "relayed-reask-kad" / "rust-nodes.dat",
            kad_nodes.encode_nodes_dat(
                [
                    kad_nodes.BootstrapContact(
                        host,
                        topology_ports["relayed_reask_source_tcp"],
                        topology_ports["relayed_reask_source_tcp"],
                    )
                ]
            ),
        ),
        "mfcNodesDat": (
            run_directory / "launch-inputs" / "relayed-reask-kad" / "mfc-nodes.dat",
            kad_nodes.encode_nodes_dat([]),
        ),
    }
    if set(launch_inputs) != set(expected_launch_inputs):
        raise ValueError("relayed reask Kad launch inputs are incomplete")
    for label, (expected_path, expected_payload) in expected_launch_inputs.items():
        receipt = _object(
            launch_inputs.get(label),
            f"network.relayedReaskKadIsolation.launchInputs.{label}",
        )
        if set(receipt) != {"path", "sizeBytes", "sha256"}:
            raise ValueError(f"{label} relayed-reask launch-input receipt is not exact")
        retained_path = _path_within(
            receipt.get("path"),
            run_directory,
            f"{label} relayed-reask launch-input path",
        )
        retained_sha256 = _lower_hex(
            receipt.get("sha256"),
            SHA256_PATTERN,
            f"{label} relayed-reask launch-input SHA-256",
        )
        if (
            retained_path != expected_path.resolve()
            or receipt.get("sizeBytes") != len(expected_payload)
            or retained_path.read_bytes() != expected_payload
            or _file_sha256(retained_path) != retained_sha256
        ):
            raise ValueError(
                f"{label} relayed-reask launch input does not match the isolated topology"
            )

    kad_runtimes = _object(
        checks.get("client_relayed_reask_kad_running"),
        "checks.client_relayed_reask_kad_running",
    )
    if set(kad_runtimes) != {"rust", "mfc"}:
        raise ValueError("relayed reask Kad runtimes must contain rust and mfc")
    for client in ("rust", "mfc"):
        runtime = _object(
            kad_runtimes.get(client),
            f"checks.client_relayed_reask_kad_running.{client}",
        )
        status = _object(
            runtime.get("status"),
            f"checks.client_relayed_reask_kad_running.{client}.status",
        )
        payload = _object(
            status.get("json"),
            f"checks.client_relayed_reask_kad_running.{client}.status.json",
        )
        observations = runtime.get("observations")
        if (
            status.get("status") != 200
            or payload.get("running") is not True
            or not isinstance(observations, list)
            or not observations
            or not isinstance(observations[-1], dict)
            or observations[-1].get("running") is not True
        ):
            raise ValueError(f"{client} relayed reask Kad runtime is not running")

    expected_link = (
        "ed2k://|file|"
        f"{RELAYED_REASK_FILE_NAME}|{RELAYED_REASK_FILE_SIZE}|"
        f"{RELAYED_REASK_FILE_HASH}|/"
    )
    stimulus = _object(
        checks.get("client_relayed_reask_stimulus"),
        "checks.client_relayed_reask_stimulus",
    )
    expected_stimulus = {
        "mode": "source-free-ed2k-link-plus-diagnostic-lowid-source",
        "link": expected_link,
        "hash": RELAYED_REASK_FILE_HASH,
        "name": RELAYED_REASK_FILE_NAME,
        "sizeBytes": RELAYED_REASK_FILE_SIZE,
        "source": {
            "host": host,
            "tcpPort": topology_ports["relayed_reask_source_tcp"],
            "udpPort": topology_ports["relayed_reask_source_udp"],
            "userHash": RELAYED_REASK_SOURCE_USER_HASH,
            "udpVersion": 4,
        },
        "buddy": {
            "host": host,
            "udpPort": topology_ports["relayed_reask_buddy_udp"],
            "id": RELAYED_REASK_BUDDY_ID,
        },
        "queueRank": RELAYED_REASK_QUEUE_RANK,
    }
    if stimulus != expected_stimulus:
        raise ValueError("relayed reask stimulus is not the canonical fixture")

    transfers = _object(
        checks.get("client_relayed_reask_transfers"),
        "checks.client_relayed_reask_transfers",
    )
    if set(transfers) != {"rust", "mfc"}:
        raise ValueError("relayed reask transfers must contain exactly rust and mfc")
    for client in ("rust", "mfc"):
        transfer_receipt = _object(
            transfers.get(client), f"checks.client_relayed_reask_transfers.{client}"
        )
        add = _object(
            transfer_receipt.get("add"),
            f"checks.client_relayed_reask_transfers.{client}.add",
        )
        item = _object(
            add.get("item"),
            f"checks.client_relayed_reask_transfers.{client}.add.item",
        )
        transfer = _object(
            transfer_receipt.get("transfer"),
            f"checks.client_relayed_reask_transfers.{client}.transfer",
        )
        if (
            item.get("ok") is not True
            or str(item.get("hash") or "").casefold() != RELAYED_REASK_FILE_HASH
            or str(transfer.get("hash") or "").casefold() != RELAYED_REASK_FILE_HASH
            or transfer.get("displayName", transfer.get("name"))
            != RELAYED_REASK_FILE_NAME
            or transfer.get("sizeBytes", transfer.get("size"))
            != RELAYED_REASK_FILE_SIZE
        ):
            raise ValueError(f"{client} relayed reask transfer is not exact")

    controls = _object(
        checks.get("client_relayed_reask_controls"),
        "checks.client_relayed_reask_controls",
    )
    probe_results = _object(
        checks.get("client_relayed_reask_probe"),
        "checks.client_relayed_reask_probe",
    )
    if set(controls) != {"rust", "mfc"} or set(probe_results) != {"rust", "mfc"}:
        raise ValueError("relayed reask controls and probes must contain rust and mfc")

    captures = _object(reask.get("captures"), "diagnostics.relayedReask.captures")
    final_captures = _object(diagnostics.get("captures"), "diagnostics.captures")
    if set(captures) != {"rust", "mfc"} or set(final_captures) != {"rust", "mfc"}:
        raise ValueError("relayed reask captures must contain exactly rust and mfc")
    records = {
        client: _load_final_capture_subset(
            captures.get(client),
            final_captures.get(client),
            evidence_name="relayed reask",
            client=client,
            run_directory=run_directory,
        )
        for client in ("rust", "mfc")
    }
    mfc_shutdown = _object(
        checks.get("mfc_diagnostics_shutdown"),
        "checks.mfc_diagnostics_shutdown",
    )
    if mfc_shutdown.get("ok") is not True or mfc_shutdown.get("processId") != captures[
        "mfc"
    ].get("processId"):
        raise ValueError("relayed reask capture is not joined to the stopped oracle")

    rebuilt = relayed_reask_diagnostic_evidence.build_relayed_reask_diagnostic_evidence(
        file_hash=bytes.fromhex(RELAYED_REASK_FILE_HASH),
        source_host=host,
        source_tcp_port=topology_ports["relayed_reask_source_tcp"],
        source_udp_port=topology_ports["relayed_reask_source_udp"],
        source_user_hash=bytes.fromhex(RELAYED_REASK_SOURCE_USER_HASH),
        source_udp_version=4,
        buddy_host=host,
        buddy_udp_port=topology_ports["relayed_reask_buddy_udp"],
        buddy_id=bytes.fromhex(RELAYED_REASK_BUDDY_ID),
        requester_udp_ports={
            "rust": topology_ports["client1_udp"],
            "mfc": topology_ports["client2_udp"],
        },
        queue_rank=RELAYED_REASK_QUEUE_RANK,
        controls=controls,
        probe_results=probe_results,
        rust_records=records["rust"],
        mfc_records=records["mfc"],
    )
    retained_without_capture = {
        key: value for key, value in reask.items() if key != "captures"
    }
    if rebuilt != retained_without_capture:
        raise ValueError("relayed reask receipt does not match its immutable captures")
    return [relayed_reask_diagnostic_evidence.COVERAGE_ID]


def _derived_server_login_coverage_ids(
    report: dict[str, Any], diagnostics: dict[str, Any]
) -> list[str]:
    login_value = diagnostics.get("serverLogin")
    if login_value is None:
        if report.get("transfer_scenario") in {
            SERVER_LOGIN_SCENARIO,
            SERVER_CALLBACK_SCENARIO,
            DIRECT_CALLBACK_SCENARIO,
            BUDDY_CALLBACK_SCENARIO,
        }:
            raise ValueError(
                "server login scenario has no bilateral diagnostic evidence"
            )
        return []
    if report.get("transfer_scenario") not in {
        SERVER_LOGIN_SCENARIO,
        SERVER_CALLBACK_SCENARIO,
        DIRECT_CALLBACK_SCENARIO,
        BUDDY_CALLBACK_SCENARIO,
    }:
        raise ValueError(
            "server login evidence requires a server login or callback scenario"
        )
    login = _object(login_value, "diagnostics.serverLogin")
    server_login_diagnostic_evidence.require_server_login_diagnostic_evidence(login)
    protocol_case = _object(report.get("protocol_case"), "protocol_case")
    case_name = protocol_case.get("name")
    case_authority = (
        SERVER_LOGIN_CASE_AUTHORITY.get(case_name)
        if isinstance(case_name, str)
        else None
    )
    if case_authority is None:
        raise ValueError(
            "server login evidence requires one canonical transport protocol case"
        )
    expected_transport_plan = list(case_authority["transportPlan"])
    expected_case_flags = dict(
        zip(
            (
                "server_protocol_obfuscation",
                "client_crypt_supported",
                "client_crypt_requested",
                "client_crypt_required",
            ),
            case_authority["flags"],
            strict=True,
        )
    )
    if any(
        protocol_case.get(name) is not value
        for name, value in expected_case_flags.items()
    ):
        raise ValueError(
            "server login protocol case flags do not match its named transport case"
        )
    metadata_mode = case_authority["rustServerMetadataMode"]
    if protocol_case.get("rust_server_metadata_mode") != metadata_mode:
        raise ValueError(
            "server login Rust metadata mode does not match its named transport case"
        )
    if login.get("expectedTransportPlan") != expected_transport_plan:
        raise ValueError(
            "server login expected transport plan does not match the protocol case"
        )

    claims = _object(
        login.get("coverageClaims"), "diagnostics.serverLogin.coverageClaims"
    )
    expected_ids = sorted(
        [
            "server.login.request",
            case_authority["coverageId"],
        ]
    )
    if claims.get("eligibleCoverageIds") != expected_ids:
        raise ValueError("server login diagnostic claims are not exact")
    if claims.get("evidenceLayers") != list(
        server_login_diagnostic_evidence.EVIDENCE_LAYERS
    ):
        raise ValueError("server login diagnostic evidence layers are not canonical")

    checks = _object(report.get("checks"), "checks")
    rust_server_entry = _object(
        checks.get("rust_server_entry"), "checks.rust_server_entry"
    )
    capability_fields = {
        "udpFlags",
        "udpKey",
        "udpKeyIp",
        "obfuscationPortTcp",
        "obfuscationPortUdp",
    }
    if metadata_mode == "endpoint-only" and capability_fields.intersection(
        rust_server_entry
    ):
        raise ValueError("server fallback Rust entry is not endpoint-only")
    if metadata_mode == "known" and not capability_fields.issubset(rust_server_entry):
        raise ValueError("server login Rust entry lacks required capability metadata")
    if checks.get("client_server_login_diagnostics") != login:
        raise ValueError(
            "server login diagnostics do not match the pre-transfer snapshot"
        )
    clients = _object(login.get("clients"), "diagnostics.serverLogin.clients")
    for client in ("rust", "mfc"):
        row = _object(clients.get(client), f"diagnostics.serverLogin.clients.{client}")
        attempt_start_sequences = row.get("attemptStartSequences")
        attempt_trace_ids = row.get("attemptTraceIds")
        attempt_phases = row.get("attemptPhases")
        attempt_states = row.get("attemptStates")
        attempt_start_count = _positive_int(
            row.get("attemptStartCount"),
            f"diagnostics.serverLogin.clients.{client}.attemptStartCount",
        )
        login_packet_count = _positive_int(
            row.get("loginPacketCount"),
            f"diagnostics.serverLogin.clients.{client}.loginPacketCount",
        )
        final_login_packet_count = _positive_int(
            row.get("finalLoginPacketCount"),
            f"diagnostics.serverLogin.clients.{client}.finalLoginPacketCount",
        )
        failed_attempt_login_count = _nonnegative_int(
            row.get("failedAttemptLoginPacketCount"),
            f"diagnostics.serverLogin.clients.{client}.failedAttemptLoginPacketCount",
        )
        connection_failure_count = _nonnegative_int(
            row.get("connectionFailureCount"),
            f"diagnostics.serverLogin.clients.{client}.connectionFailureCount",
        )
        fallback_count = _nonnegative_int(
            row.get("transportFallbackCount"),
            f"diagnostics.serverLogin.clients.{client}.transportFallbackCount",
        )
        accepted_count = _positive_int(
            row.get("loginAcceptedCount"),
            f"diagnostics.serverLogin.clients.{client}.loginAcceptedCount",
        )
        if (
            attempt_start_count != len(expected_transport_plan)
            or attempt_phases != ["connection"] * len(expected_transport_plan)
            or attempt_states != ["connecting"] * len(expected_transport_plan)
            or not isinstance(attempt_start_sequences, list)
            or len(attempt_start_sequences) != len(expected_transport_plan)
            or not all(
                isinstance(value, int) and not isinstance(value, bool) and value > 0
                for value in attempt_start_sequences
            )
            or attempt_start_sequences != sorted(set(attempt_start_sequences))
            or not isinstance(attempt_trace_ids, list)
            or len(attempt_trace_ids) != len(expected_transport_plan)
            or not all(
                isinstance(value, int) and not isinstance(value, bool) and value > 0
                for value in attempt_trace_ids
            )
            or len(set(attempt_trace_ids)) != len(attempt_trace_ids)
            or row.get("attemptPlanExact") is not True
        ):
            raise ValueError(f"{client} server transport attempts are not exact")
        final_attempt_sequence = _positive_int(
            row.get("finalAttemptStartSequence"),
            f"diagnostics.serverLogin.clients.{client}.finalAttemptStartSequence",
        )
        login_sequence = _positive_int(
            row.get("loginSequence"),
            f"diagnostics.serverLogin.clients.{client}.loginSequence",
        )
        id_change_sequence = _positive_int(
            row.get("idChangeSequence"),
            f"diagnostics.serverLogin.clients.{client}.idChangeSequence",
        )
        accepted_sequence = _positive_int(
            row.get("loginAcceptedSequence"),
            f"diagnostics.serverLogin.clients.{client}.loginAcceptedSequence",
        )
        final_trace_id = _positive_int(
            row.get("finalTraceId"),
            f"diagnostics.serverLogin.clients.{client}.finalTraceId",
        )
        final_trace_components = {
            _positive_int(
                row.get(field),
                f"diagnostics.serverLogin.clients.{client}.{field}",
            )
            for field in (
                "finalAttemptTraceId",
                "loginTraceId",
                "idChangeTraceId",
                "loginAcceptedTraceId",
            )
        }
        if final_trace_components != {final_trace_id}:
            raise ValueError(f"{client} final server-login trace IDs are not exact")
        if len(expected_transport_plan) == 1 and (
            attempt_start_sequences != [final_attempt_sequence]
            or attempt_trace_ids != [final_trace_id]
        ):
            raise ValueError(
                f"{client} singular server attempt is not joined to the final trace"
            )
        decoded_login = _object(
            row.get("decodedLogin"),
            f"diagnostics.serverLogin.clients.{client}.decodedLogin",
        )
        decoded_id = _object(
            row.get("decodedIdChange"),
            f"diagnostics.serverLogin.clients.{client}.decodedIdChange",
        )
        if (
            row.get("ok") is not True
            or accepted_count != 1
            or row.get("loginAcceptedPhase") != "connection"
            or row.get("loginAcceptedState") != "connected"
            or final_login_packet_count != 1
            or login_packet_count != 1 + failed_attempt_login_count
            or row.get("loginPacketOutcome") != "attempted"
            or row.get("sendAttemptRecorded") is not True
            or row.get("deliveryProven") is not True
            or row.get("semanticShape") is not True
            or row.get("transportPlanExact") is not True
            or row.get("traceCorrelation") is not True
            or row.get("fallbackCausal") is not True
            or decoded_login.get("client_id") != 0
            or decoded_id.get("id_kind") != "low-id"
            or not final_attempt_sequence
            < login_sequence
            < id_change_sequence
            < accepted_sequence
        ):
            raise ValueError(
                f"{client} server login evidence is not singular and causal"
            )
        final_transport_mode = expected_transport_plan[-1]
        if client == "rust":
            if (
                row.get("sendOutcomeRequired") is not True
                or row.get("sendOutcomeObserved") is not True
            ):
                raise ValueError("Rust server-login send outcome is not recorded")
            send_outcome_sequence = _positive_int(
                row.get("sendOutcomeSequence"),
                "diagnostics.serverLogin.clients.rust.sendOutcomeSequence",
            )
            send_outcome_trace_id = _positive_int(
                row.get("sendOutcomeTraceId"),
                "diagnostics.serverLogin.clients.rust.sendOutcomeTraceId",
            )
            if (
                not login_sequence < send_outcome_sequence < id_change_sequence
                or send_outcome_trace_id != final_trace_id
                or row.get("sendOutcomeTransportMode") != final_transport_mode
            ):
                raise ValueError(
                    "Rust server-login send outcome is not joined to the final attempt"
                )
        elif (
            row.get("sendOutcomeRequired") is not False
            or row.get("sendOutcomeObserved") is not False
            or any(
                row.get(field) is not None
                for field in (
                    "sendOutcomeSequence",
                    "sendOutcomeTraceId",
                    "sendOutcomeTransportMode",
                )
            )
        ):
            raise ValueError(
                "MFC server login contains an unexpected separate send outcome"
            )
        if row.get("transportObservation") != {
            "attempts": expected_transport_plan,
            "login": final_transport_mode,
            "idChange": final_transport_mode,
            "accepted": final_transport_mode,
        }:
            raise ValueError(
                f"{client} server login transport observations are not exact"
            )
        if len(expected_transport_plan) == 2:
            failed_attempt_sequence = _positive_int(
                row.get("failedAttemptStartSequence"),
                f"diagnostics.serverLogin.clients.{client}.failedAttemptStartSequence",
            )
            failure_sequence = _positive_int(
                row.get("connectionFailureSequence"),
                f"diagnostics.serverLogin.clients.{client}.connectionFailureSequence",
            )
            fallback_sequence = _positive_int(
                row.get("transportFallbackSequence"),
                f"diagnostics.serverLogin.clients.{client}.transportFallbackSequence",
            )
            failed_trace_id = _positive_int(
                row.get("failedTraceId"),
                f"diagnostics.serverLogin.clients.{client}.failedTraceId",
            )
            fallback_trace_id = _positive_int(
                row.get("fallbackTraceId"),
                f"diagnostics.serverLogin.clients.{client}.fallbackTraceId",
            )
            failed_attempt_trace_id = _positive_int(
                row.get("failedAttemptTraceId"),
                f"diagnostics.serverLogin.clients.{client}.failedAttemptTraceId",
            )
            expected_failed_login_count = 0 if client == "rust" else 1
            failed_login_fields = {
                "failedAttemptLoginSequence": None,
                "failedAttemptLoginTraceId": None,
                "failedAttemptLoginTransportMode": None,
                "failedAttemptLoginOutcome": None,
            }
            if client == "mfc":
                failed_login_sequence = _positive_int(
                    row.get("failedAttemptLoginSequence"),
                    "diagnostics.serverLogin.clients.mfc.failedAttemptLoginSequence",
                )
                failed_login_trace_id = _positive_int(
                    row.get("failedAttemptLoginTraceId"),
                    "diagnostics.serverLogin.clients.mfc.failedAttemptLoginTraceId",
                )
                failed_login_exact = bool(
                    failed_attempt_sequence < failed_login_sequence < failure_sequence
                    and failed_login_trace_id == failed_attempt_trace_id
                    and row.get("failedAttemptLoginTransportMode") == "obfuscated"
                    and row.get("failedAttemptLoginOutcome") == "attempted"
                )
            else:
                failed_login_exact = all(
                    row.get(field) is expected
                    for field, expected in failed_login_fields.items()
                )
            if (
                connection_failure_count != 1
                or fallback_count != 1
                or failed_attempt_login_count != expected_failed_login_count
                or not failed_login_exact
                or attempt_start_sequences
                != [failed_attempt_sequence, final_attempt_sequence]
                or attempt_trace_ids != [failed_attempt_trace_id, final_trace_id]
                or not failed_attempt_sequence
                < failure_sequence
                < fallback_sequence
                < final_attempt_sequence
                < login_sequence
                or failed_attempt_trace_id != failed_trace_id
                or failed_trace_id != fallback_trace_id
                or failed_trace_id == final_trace_id
                or row.get("connectionFailurePhase") != "connection"
                or row.get("connectionFailureOutcome") != "connection_failed"
                or row.get("connectionFailureTransportMode") != "obfuscated"
                or row.get("transportFallbackPhase") != "connection"
                or row.get("transportFallbackOutcome") != "retrying"
                or row.get("transportFallbackFromMode") != "obfuscated"
                or row.get("transportFallbackToMode") != "plaintext"
                or not isinstance(row.get("fallbackError"), str)
                or not row["fallbackError"]
            ):
                raise ValueError(
                    f"{client} server fallback evidence is not exact and causal"
                )
        elif (
            connection_failure_count != 0
            or fallback_count != 0
            or failed_attempt_login_count != 0
            or any(
                row.get(name) is not expected
                for name, expected in {
                    "failedAttemptStartSequence": None,
                    "connectionFailureSequence": None,
                    "transportFallbackSequence": None,
                    "failedAttemptTraceId": None,
                    "failedTraceId": None,
                    "fallbackTraceId": None,
                    "fallbackError": None,
                    "connectionFailurePhase": None,
                    "connectionFailureOutcome": None,
                    "connectionFailureTransportMode": None,
                    "failedAttemptLoginSequence": None,
                    "failedAttemptLoginTraceId": None,
                    "failedAttemptLoginTransportMode": None,
                    "failedAttemptLoginOutcome": None,
                    "transportFallbackPhase": None,
                    "transportFallbackOutcome": None,
                    "transportFallbackFromMode": None,
                    "transportFallbackToMode": None,
                }.items()
            )
        ):
            raise ValueError(
                f"{client} singular server transport contains fallback evidence"
            )
    if clients["rust"].get("extensionTags") != {"offerfiles_v": 1}:
        raise ValueError("Rust server login has unexpected extension tags")
    if clients["mfc"].get("extensionTags") != {}:
        raise ValueError("MFC server login has unexpected extension tags")

    comparison = _object(login.get("comparison"), "diagnostics.serverLogin.comparison")
    required_comparisons = {
        "bothAccepted",
        "versionEqual",
        "serverFlagsEqual",
        "udpPortsTagEqual",
        "idKindEqual",
        "transportPlanExact",
        "traceCorrelationExact",
        "fallbackSequenceExact",
        "ok",
    }
    if set(comparison) != required_comparisons or any(
        comparison.get(name) is not True for name in required_comparisons
    ):
        raise ValueError("bilateral server login comparison is not exact")

    profiles = _object(report.get("profiles"), "profiles")
    rust_profile = _profile_by_client_key(profiles, "emulebb_rust")
    mfc_profile = _profile_by_client_key(profiles, "mfc_oracle")
    network = _object(report.get("network"), "network")
    ports = _object(network.get("ports"), "network.ports")
    expected_clients = {
        "rust": {
            "nickname": rust_profile.get("nick"),
            "tcpPort": ports.get("client1_tcp"),
        },
        "mfc": {
            "nickname": mfc_profile.get("nick"),
            "tcpPort": ports.get("client2_tcp"),
        },
    }
    if login.get("expectedClients") != expected_clients:
        raise ValueError(
            "server login expected clients do not match profile provenance"
        )
    expected_endpoint = (
        f"{network.get('ed2k_server_address')}:{ports.get('ed2k_tcp')}".casefold()
    )
    if login.get("serverEndpoint") != expected_endpoint:
        raise ValueError("server login diagnostics use an unexpected server endpoint")

    captures = _object(login.get("captures"), "diagnostics.serverLogin.captures")
    for client in ("rust", "mfc"):
        capture = _object(
            captures.get(client), f"diagnostics.serverLogin.captures.{client}"
        )
        _positive_int(capture.get("processId"), f"server login {client} process ID")
        segments = capture.get("selectedSegments")
        if (
            not isinstance(segments, list)
            or not segments
            or not all(isinstance(value, str) and value for value in segments)
        ):
            raise ValueError(f"server login {client} capture has no selected segments")
    return expected_ids


def _coverage_reason(coverage_id: str, diagnostics: dict[str, Any]) -> str:
    if coverage_id == buddy_callback_diagnostic_evidence.COVERAGE_ID:
        callback = _object(
            diagnostics.get("buddyCallback"),
            "diagnostics.buddyCallback",
        )
        clients = _object(
            callback.get("clients"),
            "diagnostics.buddyCallback.clients",
        )
        rust = _object(clients.get("rust"), "diagnostics.buddyCallback.clients.rust")
        mfc = _object(clients.get("mfc"), "diagnostics.buddyCallback.clients.mfc")
        rust_chain = _object(rust.get("causalChain"), "Rust buddy callback chain")
        mfc_chain = _object(mfc.get("causalChain"), "MFC buddy callback chain")
        return (
            "Rust and MFC each accepted the same FINDBUDDY identity, attached the "
            "matching held buddy socket, received byte-identical KADEMLIA_CALLBACK_REQ "
            "traffic, and emitted byte-identical OP_CALLBACK relays at diagnostic "
            f"sequences {rust_chain['callbackRelayed']['sequence']}/"
            f"{mfc_chain['callbackRelayed']['sequence']}."
        )
    if coverage_id == relayed_reask_diagnostic_evidence.COVERAGE_ID:
        reask = _object(
            diagnostics.get("relayedReask"),
            "diagnostics.relayedReask",
        )
        clients = _object(
            reask.get("clients"),
            "diagnostics.relayedReask.clients",
        )
        rust = _object(clients.get("rust"), "diagnostics.relayedReask.clients.rust")
        mfc = _object(clients.get("mfc"), "diagnostics.relayedReask.clients.mfc")
        return (
            "Rust and MFC each registered the same queued LowID source, took the "
            "eligible buddy-relay path, emitted identical OP_REASKCALLBACKUDP bytes, "
            "settled the exact send attempt, and applied the source-endpoint "
            f"OP_REASKACK queue rank at diagnostic sequences "
            f"{rust['diagnostics']['sequences']['applied']}/"
            f"{mfc['diagnostics']['sequences']['applied']}."
        )
    if coverage_id == direct_callback_diagnostic_evidence.COVERAGE_ID:
        callback = _object(
            diagnostics.get("directCallback"),
            "diagnostics.directCallback",
        )
        clients = _object(
            callback.get("clients"),
            "diagnostics.directCallback.clients",
        )
        rust = _object(clients.get("rust"), "diagnostics.directCallback.clients.rust")
        mfc = _object(clients.get("mfc"), "diagnostics.directCallback.clients.mfc")
        return (
            "Rust and MFC each started from an accepted LowID assignment, applied the "
            "same exact direct UDP callback request at diagnostic sequences "
            f"{rust['wireApplication']['sequence']}/"
            f"{mfc['wireApplication']['sequence']}, then connected to the isolated "
            "HighID requester with a HELLO matching the assigned identity."
        )
    if coverage_id == LOWID_SERVER_CALLBACK_COVERAGE_ID:
        callback = _object(
            diagnostics.get("serverCallback"),
            "diagnostics.serverCallback",
        )
        clients = _object(
            callback.get("clients"),
            "diagnostics.serverCallback.clients",
        )
        rust = _object(clients.get("rust"), "diagnostics.serverCallback.clients.rust")
        mfc = _object(clients.get("mfc"), "diagnostics.serverCallback.clients.mfc")
        return (
            "Rust and MFC each started from an accepted LowID assignment, received and "
            "applied the exact server-routed callback at wire/application sequences "
            f"{rust['wire']['sequence']}/{rust['application']['sequence']} and "
            f"{mfc['wire']['sequence']}/{mfc['application']['sequence']}, then connected "
            "to the HighID requester with a HELLO matching the assigned identity."
        )
    if coverage_id == server_callback_diagnostic_evidence.COVERAGE_ID:
        callback = _object(
            diagnostics.get("serverCallback"),
            "diagnostics.serverCallback",
        )
        clients = _object(
            callback.get("clients"),
            "diagnostics.serverCallback.clients",
        )
        rust = _object(clients.get("rust"), "diagnostics.serverCallback.clients.rust")
        mfc = _object(clients.get("mfc"), "diagnostics.serverCallback.clients.mfc")
        return (
            "Rust and MFC each decoded and applied the exact server callback reply at "
            f"wire/application sequences {rust['wire']['sequence']}/"
            f"{rust['application']['sequence']} and {mfc['wire']['sequence']}/"
            f"{mfc['application']['sequence']}, then emitted a callback HELLO matching "
            "its accepted LowID login identity."
        )
    if coverage_id in {
        "server.connect.plaintext",
        "server.connect.obfuscated",
        "server.connect.fallback",
    }:
        login = _object(diagnostics.get("serverLogin"), "diagnostics.serverLogin")
        clients = _object(login.get("clients"), "diagnostics.serverLogin.clients")
        plan = login.get("expectedTransportPlan")
        if coverage_id == "server.connect.fallback":
            return (
                "Rust and MFC each recorded an obfuscated connection failure, a causally "
                "joined plaintext fallback, and an accepted plaintext session at fallback "
                f"sequences {clients['rust']['transportFallbackSequence']}/"
                f"{clients['mfc']['transportFallbackSequence']}."
            )
        return (
            f"Rust and MFC each recorded {plan[0]} transport on login, ID-change, and "
            f"accepted-session transitions at sequences "
            f"{clients['rust']['loginSequence']}/{clients['mfc']['loginSequence']}."
        )
    if coverage_id == "server.login.request":
        login = _object(diagnostics.get("serverLogin"), "diagnostics.serverLogin")
        clients = _object(login.get("clients"), "diagnostics.serverLogin.clients")
        return (
            "Rust and MFC emitted one decoded stock-core login each, followed by exact "
            f"ID-change and accepted-session transitions at sequences "
            f"{clients['rust']['loginSequence']}/{clients['mfc']['loginSequence']}."
        )
    if coverage_id in server_tcp_metadata_diagnostic_evidence.ELIGIBLE_COVERAGE_IDS:
        metadata = _object(
            diagnostics.get("serverTcpMetadata"),
            "diagnostics.serverTcpMetadata",
        )
        clients = _object(
            metadata.get("clients"),
            "diagnostics.serverTcpMetadata.clients",
        )
        rust = _object(
            clients.get("rust"), "diagnostics.serverTcpMetadata.clients.rust"
        )
        mfc = _object(clients.get("mfc"), "diagnostics.serverTcpMetadata.clients.mfc")
        rust_wire = _object(rust.get("wire"), "Rust server TCP metadata wire evidence")
        mfc_wire = _object(mfc.get("wire"), "MFC server TCP metadata wire evidence")
        rust_sequences = _object(
            rust_wire.get("sequences"), "Rust server TCP metadata sequences"
        )
        mfc_sequences = _object(
            mfc_wire.get("sequences"), "MFC server TCP metadata sequences"
        )
        if coverage_id == "server.reply.tcp-ident":
            return (
                "Rust and MFC each decoded and post-applied the same exact server ident, then "
                "exposed it through REST, at wire sequences "
                f"{rust_sequences['ident']}/{mfc_sequences['ident']}."
            )
        return (
            "Rust and MFC each decoded and post-applied one exact server status, then exposed "
            "its per-client dynamic counts through REST, at wire sequences "
            f"{rust_sequences['status']}/{mfc_sequences['status']}."
        )
    if coverage_id in server_udp_metadata_diagnostic_evidence.ELIGIBLE_COVERAGE_IDS:
        metadata = _object(
            diagnostics.get("serverUdpMetadata"),
            "diagnostics.serverUdpMetadata",
        )
        clients = _object(
            metadata.get("clients"), "diagnostics.serverUdpMetadata.clients"
        )
        wires = {
            client: _object(
                _object(clients.get(client), f"UDP metadata {client}").get("wire"),
                f"UDP metadata {client} wire",
            )
            for client in ("rust", "mfc")
        }
        sequences = {
            client: _object(wire.get("sequences"), f"UDP metadata {client} sequences")
            for client, wire in wires.items()
        }
        if coverage_id == "server.reply.udp-description":
            transports = {
                client: _object(
                    _object(
                        wire.get("transports"), f"UDP metadata {client} transports"
                    ).get("description"),
                    f"UDP metadata {client} description transport",
                ).get("transportMode")
                for client, wire in wires.items()
            }
            return (
                "Rust and MFC each causally decoded, applied, and exposed one challenged UDP "
                f"description reply at sequences {sequences['rust']['descriptionReply']}/"
                f"{sequences['mfc']['descriptionReply']} over {transports['rust']}/"
                f"{transports['mfc']} transport."
            )
        return (
            "Rust and MFC each causally decoded, applied, and exposed one challenged UDP "
            f"status reply at sequences {sequences['rust']['statusReply']}/"
            f"{sequences['mfc']['statusReply']}."
        )
    for source_request_version in SERVER_UDP_SOURCE_SCENARIOS:
        diagnostic_key = f"serverUdpSourceV{source_request_version}"
        if (
            diagnostics.get(diagnostic_key) is None
            or coverage_id
            not in server_udp_source_diagnostic_evidence.ELIGIBLE_COVERAGE_IDS[
                source_request_version
            ]
        ):
            continue
        context = f"server UDP source v{source_request_version}"
        source = _object(
            diagnostics.get(diagnostic_key),
            f"diagnostics.{diagnostic_key}",
        )
        clients = _object(
            source.get("clients"),
            f"diagnostics.{diagnostic_key}.clients",
        )
        wires = {
            client: _object(
                _object(clients.get(client), f"{context} {client}").get("wire"),
                f"{context} {client} wire",
            )
            for client in ("rust", "mfc")
        }
        if coverage_id == f"server.source.udp-v{source_request_version}":
            requests = {
                client: _object(
                    wire.get("request"),
                    f"{context} {client} request",
                )
                for client, wire in wires.items()
            }
            request_opcode_name = (
                "OP_GLOBGETSOURCES"
                if source_request_version == 1
                else "OP_GLOBGETSOURCES2"
            )
            opposite_version = 2 if source_request_version == 1 else 1
            return (
                f"Rust and MFC each emitted one identical plaintext UDP v{source_request_version} "
                f"{request_opcode_name} request, with no v{opposite_version} request, at sequences "
                f"{requests['rust']['sequence']}/{requests['mfc']['sequence']}."
            )
        replies = {
            client: _object(
                wire.get("reply"),
                f"{context} {client} reply",
            )
            for client, wire in wires.items()
        }
        applications = {
            client: _object(
                wire.get("application"),
                f"{context} {client} application",
            )
            for client, wire in wires.items()
        }
        return (
            "Rust and MFC each decoded the same singular UDP HighID source and applied "
            "the exact 0-to-1 source-state transition at sequences "
            f"{replies['rust']['sequence']}->{applications['rust']['sequence']}/"
            f"{replies['mfc']['sequence']}->{applications['mfc']['sequence']}."
        )
    if coverage_id in server_source_diagnostic_evidence.ELIGIBLE_COVERAGE_IDS:
        source = _object(diagnostics.get("serverSource"), "diagnostics.serverSource")
        clients = _object(source.get("clients"), "diagnostics.serverSource.clients")
        wires = {
            client: _object(
                _object(clients.get(client), f"server source {client}").get("wire"),
                f"server source {client} wire",
            )
            for client in ("rust", "mfc")
        }
        if (
            coverage_id
            in server_source_diagnostic_evidence.SOURCE_COVERAGE_BY_TRANSPORT.values()
        ):
            requests = {
                client: _object(wire.get("request"), f"server source {client} request")
                for client, wire in wires.items()
            }
            transport_mode = source.get("transportMode")
            return (
                f"Rust and MFC each emitted one identical {transport_mode} GETSOURCES request and "
                f"confirmed delivery at sequences {requests['rust']['sequence']}/"
                f"{requests['mfc']['sequence']}."
            )
        replies = {
            client: _object(wire.get("reply"), f"server source {client} reply")
            for client, wire in wires.items()
        }
        applications = {
            client: _object(
                wire.get("application"),
                f"server source {client} application",
            )
            for client, wire in wires.items()
        }
        return (
            "Rust and MFC each decoded the same singular HighID source and applied the exact "
            f"0-to-1 source-state transition at sequences "
            f"{replies['rust']['sequence']}->{applications['rust']['sequence']}/"
            f"{replies['mfc']['sequence']}->{applications['mfc']['sequence']}."
        )
    if coverage_id in SERVER_SEARCH_COVERAGE_IDS:
        search = _object(diagnostics.get("serverSearch"), "diagnostics.serverSearch")
        clients = _object(search.get("clients"), "diagnostics.serverSearch.clients")
        rust = _object(clients.get("rust"), "diagnostics.serverSearch.clients.rust")
        mfc = _object(clients.get("mfc"), "diagnostics.serverSearch.clients.mfc")
        rust_wire = _object(
            rust.get("wire"), "diagnostics.serverSearch.clients.rust.wire"
        )
        mfc_wire = _object(mfc.get("wire"), "diagnostics.serverSearch.clients.mfc.wire")
        rust_request = _object(
            rust_wire.get("request"),
            "diagnostics.serverSearch.clients.rust.wire.request",
        )
        mfc_request = _object(
            mfc_wire.get("request"),
            "diagnostics.serverSearch.clients.mfc.wire.request",
        )
        if coverage_id in {"server.search.keyword", "server.search.advanced"}:
            search_kind = "keyword" if coverage_id.endswith("keyword") else "advanced"
            return (
                f"Rust and MFC each emitted one identical encoded {search_kind} request over "
                f"obfuscated server transport at sequences "
                f"{rust_request['sequence']}/{mfc_request['sequence']}."
            )
        rust_reply = _object(
            rust_wire.get("reply"),
            "diagnostics.serverSearch.clients.rust.wire.reply",
        )
        mfc_reply = _object(
            mfc_wire.get("reply"),
            "diagnostics.serverSearch.clients.mfc.wire.reply",
        )
        return (
            "Rust and MFC each decoded and applied the same exact server-search result "
            f"at reply sequences {rust_reply['sequence']}/{mfc_reply['sequence']}."
        )
    if coverage_id == "peer.startup.multipacket-ext2":
        request = _exact_startup_check(diagnostics, "multipacketRequestFrames")
        answer = _exact_startup_check(diagnostics, "multipacketAnswerFrames")
        return (
            f"Matched {request['matchedFrameCount']} exact EXT2 startup request and "
            f"{answer['matchedFrameCount']} exact EXT2 answer with decoded filename and status."
        )
    if coverage_id == "peer.startup.aich":
        answer = _exact_startup_check(diagnostics, "hashsetAnswerFrames")
        manifest = _green_startup_check(diagnostics, "persistedManifest")
        return (
            f"Matched {answer['matchedFrameCount']} exact MD4+AICH hashset answer and persisted "
            f"{manifest['aichHashsetCount']} exact AICH part hashes in Rust."
        )
    if coverage_id == "peer.startup.metadata-recovery":
        return (
            "Rust recovered the exact Unicode name, size, MD4/AICH metadata, and source identity "
            "from a causally ordered hash-only startup."
        )
    if coverage_id == "queue.admission":
        mfc = _object(
            _object(diagnostics.get("clients"), "diagnostics.clients").get("mfc"),
            "diagnostics.clients.mfc",
        )
        checks = _object(mfc.get("checks"), "diagnostics.clients.mfc.checks")
        admissions = _object(
            checks.get("uploadRequestServed"),
            "diagnostics.clients.mfc.checks.uploadRequestServed",
        )
        count = _positive_int(
            admissions.get("matchingRecordCount"), "upload request admission count"
        )
        return f"MFC recorded {count} exact-hash upload admissions in the causally ordered completed transfer."
    payload = _exact_wire_check(diagnostics, "payloadFrames")
    count = _positive_int(
        payload.get("matchedFrameCount"), "matched payload frame count"
    )
    variant = "uncompressed" if coverage_id.endswith("uncompressed") else "compressed"
    return f"All {count} {variant} payload frames matched exactly before manifest-backed completion."


def _require_exact_value(value: Any, expected: Any, field: str) -> None:
    difference = _first_difference(value, expected)
    if difference is not None:
        raise ValueError(f"{field} differs at {difference}")


def _client_udp_stock_record(catalog_path: Path) -> dict[str, Any]:
    payload = _json_object_file(catalog_path.resolve(), "protocol parity catalog")
    records = payload.get("records")
    matches = [
        record
        for record in records or []
        if isinstance(record, dict)
        and record.get("recordId") == client_udp_diagnostic_evidence.STOCK_RECORD_ID
    ]
    if len(matches) != 1:
        raise ValueError("catalog must contain one stock client-UDP authority")
    return matches[0]


def _client_udp_stock_authority(
    catalog_path: Path,
    *,
    coverage_id: str,
) -> dict[str, Any]:
    record = _client_udp_stock_record(catalog_path)
    try:
        fixture = base64.b64decode(
            str(record.get("fixtureBase64") or ""), validate=True
        )
    except (TypeError, ValueError) as exc:
        raise ValueError("stock client-UDP corpus is not valid base64") from exc
    digest = hashlib.sha256(fixture).hexdigest()
    expected_digest = client_udp_diagnostic_evidence.STOCK_CORPUS_SHA256
    if (
        record.get("protocol") != "client_udp"
        or record.get("recordType") != "udp-packet"
        or record.get("direction") != "both"
        or record.get("transport") != "udp"
        or coverage_id not in (record.get("coverageIds") or [])
        or record.get("fixtureEncoding") != "concatenated-client-udp-corpus"
        or record.get("fixtureLength") != len(fixture)
        or len(fixture) != 64
        or record.get("payloadDigest") != f"sha256:{expected_digest}"
        or digest != expected_digest
    ):
        raise ValueError("stock client-UDP corpus authority is invalid")
    return {
        "ok": True,
        "recordId": client_udp_diagnostic_evidence.STOCK_RECORD_ID,
        "sha256": digest,
        "length": len(fixture),
        "semanticsOk": True,
    }


def _positive_sequence(value: Any, field: str) -> int:
    return _positive_int(value, field)


def _rebuild_client_udp_ack_evidence(
    report: dict[str, Any],
    *,
    run_directory: Path,
    file_hash: str,
    part_count: int,
    stock_record: dict[str, Any],
    scenario: str,
    client_udp_version: int,
    raw_evidence_schema: str,
    evidence_builder: Callable[..., dict[str, Any]],
    evidence_requirement: Callable[[dict[str, Any]], None],
) -> dict[str, Any]:
    receipt = _object(report.get("rawEvidence"), "rawEvidence")
    if set(receipt) != {"path", "sizeBytes", "sha256"}:
        raise ValueError("rawEvidence receipt is not exact")
    raw_path = _path_within(receipt.get("path"), run_directory, "rawEvidence.path")
    raw_size = _positive_int(receipt.get("sizeBytes"), "rawEvidence.sizeBytes")
    raw_sha256 = _lower_hex(receipt.get("sha256"), SHA256_PATTERN, "rawEvidence.sha256")
    if raw_path.stat().st_size != raw_size or _file_sha256(raw_path) != raw_sha256:
        raise ValueError("rawEvidence bytes do not match the immutable receipt")

    raw = _json_object_file(raw_path, f"client-UDP {scenario} raw evidence")
    if set(raw) != {
        "schema",
        "scenario",
        "clientUdpVersion",
        "fileHash",
        "partCount",
        "transitions",
    }:
        raise ValueError(f"client-UDP {scenario} raw evidence envelope is not exact")
    if (
        raw.get("schema") != raw_evidence_schema
        or raw.get("scenario") != scenario
        or raw.get("clientUdpVersion") != client_udp_version
        or raw.get("fileHash") != file_hash
        or raw.get("partCount") != part_count
    ):
        raise ValueError(f"client-UDP {scenario} raw evidence identity is invalid")
    raw_transitions = raw.get("transitions")
    if not isinstance(raw_transitions, list) or len(raw_transitions) != 2:
        raise ValueError(
            f"client-UDP {scenario} raw evidence must contain two transitions"
        )

    expected_fields = {
        "requester",
        "responder",
        "sourceTcpEndpoint",
        "sourceUdpEndpoint",
        "sourceUserHash",
        "requesterUdpEndpoint",
        "controlReceipt",
        "requesterRecords",
        "responderRecords",
    }
    transitions: list[client_udp_diagnostic_evidence.ClientUdpAckTransition] = []
    for index, value in enumerate(raw_transitions):
        transition = _object(value, f"rawEvidence.transitions[{index}]")
        if set(transition) != expected_fields:
            raise ValueError(f"rawEvidence.transitions[{index}] envelope is not exact")
        requester_records = transition.get("requesterRecords")
        responder_records = transition.get("responderRecords")
        if (
            not isinstance(requester_records, list)
            or not requester_records
            or any(not isinstance(record, dict) for record in requester_records)
            or not isinstance(responder_records, list)
            or not responder_records
            or any(not isinstance(record, dict) for record in responder_records)
        ):
            raise ValueError(
                f"rawEvidence.transitions[{index}] diagnostic records are invalid"
            )
        transitions.append(
            client_udp_diagnostic_evidence.ClientUdpAckTransition(
                requester=str(transition.get("requester") or ""),
                responder=str(transition.get("responder") or ""),
                source_tcp_endpoint=str(transition.get("sourceTcpEndpoint") or ""),
                source_udp_endpoint=str(transition.get("sourceUdpEndpoint") or ""),
                source_user_hash=bytes.fromhex(
                    _lower_hex(
                        transition.get("sourceUserHash"),
                        ED2K_HASH_PATTERN,
                        f"rawEvidence.transitions[{index}].sourceUserHash",
                    )
                ),
                requester_udp_endpoint=str(
                    transition.get("requesterUdpEndpoint") or ""
                ),
                control_receipt=_object(
                    transition.get("controlReceipt"),
                    f"rawEvidence.transitions[{index}].controlReceipt",
                ),
                requester_records=requester_records,
                responder_records=responder_records,
            )
        )

    rebuilt = evidence_builder(
        file_hash=bytes.fromhex(file_hash),
        part_count=part_count,
        stock_record=stock_record,
        transitions=transitions,
    )
    try:
        evidence_requirement(rebuilt)
    except RuntimeError as exc:
        raise ValueError(
            f"raw client-UDP {scenario} diagnostics are not claimable"
        ) from exc
    return rebuilt


def _validate_client_udp_encrypted_packet(
    value: Any,
    *,
    clear_frame_hex: str,
    field: str,
) -> dict[str, Any]:
    packet = _object(value, field)
    raw_hex = str(packet.get("rawHex") or "")
    try:
        raw = bytes.fromhex(raw_hex)
        clear = bytes.fromhex(clear_frame_hex)
    except ValueError as exc:
        raise ValueError(f"{field} contains malformed hex") from exc
    if raw.hex() != raw_hex or len(raw) != len(clear) + 8:
        raise ValueError(f"{field} does not have the exact encrypted wire length")
    if (
        not raw
        or raw == clear
        or raw[0] & 0x01 != 0x01
        or raw[0] in client_udp_diagnostic_evidence.CLIENT_UDP_RESERVED_MARKERS
    ):
        raise ValueError(f"{field} does not have a stock encrypted marker")
    expected = {
        "ok": True,
        "transportMode": "obfuscated",
        "obfuscated": True,
        "rawHex": raw_hex,
        "clearFrameHex": clear_frame_hex,
        "rawLen": len(raw),
        "clearFrameLen": len(clear),
        "overheadBytes": client_udp_diagnostic_evidence.CLIENT_UDP_CRYPT_OVERHEAD,
        "wireMarker": raw[0],
    }
    _require_exact_value(packet, expected, field)
    return expected


def _validate_client_udp_ack_client(
    client_id: str,
    value: Any,
    *,
    file_hash: str,
    part_count: int,
    client_udp_version: int,
    expected_should_crypt: bool | None,
) -> dict[str, Any]:
    client = _object(value, f"evidence.clients.{client_id}")
    responder = "mfc" if client_id == "rust" else "rust"
    if client.get("ok") is not True:
        raise ValueError(f"evidence.clients.{client_id} is not green")
    if client.get("requester") != client_id or client.get("responder") != responder:
        raise ValueError(f"evidence.clients.{client_id} direction is invalid")

    source_tcp_endpoint = str(client.get("sourceTcpEndpoint") or "")
    source_udp_endpoint = str(client.get("sourceUdpEndpoint") or "")
    requester_udp_endpoint = str(client.get("requesterUdpEndpoint") or "")
    source_tcp_host, source_tcp_port = _canonical_ipv4_endpoint(
        source_tcp_endpoint,
        f"evidence.clients.{client_id}.sourceTcpEndpoint",
    )
    source_udp_host, source_udp_port = _canonical_ipv4_endpoint(
        source_udp_endpoint,
        f"evidence.clients.{client_id}.sourceUdpEndpoint",
    )
    requester_udp_host, _requester_udp_port = _canonical_ipv4_endpoint(
        requester_udp_endpoint,
        f"evidence.clients.{client_id}.requesterUdpEndpoint",
    )
    if source_tcp_host != source_udp_host:
        raise ValueError(f"evidence.clients.{client_id} source endpoints disagree")
    source_user_hash = _lower_hex(
        client.get("sourceUserHash"),
        ED2K_HASH_PATTERN,
        f"evidence.clients.{client_id}.sourceUserHash",
    )

    expected_control_request = {
        "fileHash": file_hash,
        "sourceIp": source_tcp_host,
        "sourceTcpPort": source_tcp_port,
        "sourceUdpPort": source_udp_port,
        "sourceUserHash": source_user_hash,
        "sourceUdpVersion": client_udp_version,
    }
    expected_control_response = {
        "status": 200,
        "json": {
            "accepted": True,
            "fileHash": file_hash,
            "sourceEndpoint": source_udp_endpoint,
            "sourceTcpPort": source_tcp_port,
            "sourceUserHash": source_user_hash,
            "sourceUdpVersion": client_udp_version,
            "state": "queued-source-reask-pending",
        },
    }
    control = _object(client.get("control"), f"evidence.clients.{client_id}.control")
    _require_exact_value(
        control,
        {
            "ok": True,
            "request": expected_control_request,
            "response": expected_control_response,
        },
        f"evidence.clients.{client_id}.control",
    )

    request_raw = (
        bytes(
            (
                client_udp_diagnostic_evidence.OP_EMULEPROT,
                client_udp_diagnostic_evidence.OP_REASKFILEPING,
            )
        )
        + bytes.fromhex(file_hash)
        + (
            part_count.to_bytes(2, "little") + bytes((0,))
            if client_udp_version > 3
            else b""
        )
        + (bytes((1, 0)) if client_udp_version > 2 else b"")
    )
    wire = _object(client.get("wire"), f"evidence.clients.{client_id}.wire")
    if wire.get("ok") is not True:
        raise ValueError(f"evidence.clients.{client_id}.wire is not green")
    ack = _object(wire.get("ack"), f"evidence.clients.{client_id}.wire.ack")
    queue_rank = _positive_int(
        ack.get("queueRank"),
        f"evidence.clients.{client_id}.wire.ack.queueRank",
    )
    if queue_rank > 0xFFFF:
        raise ValueError(f"evidence.clients.{client_id} queue rank exceeds u16")
    ack_raw = (
        bytes(
            (
                client_udp_diagnostic_evidence.OP_EMULEPROT,
                client_udp_diagnostic_evidence.OP_REASKACK,
            )
        )
        + (bytes((0, 0)) if client_udp_version > 3 else b"")
        + queue_rank.to_bytes(2, "little")
    )
    expected_request = {
        "ok": True,
        "rawHex": request_raw.hex(),
        "udpVersion": client_udp_version,
        "fileHash": file_hash,
        "partStatus": (
            {
                "wirePartCount": part_count,
                "partStatusBits": "0" * part_count,
                "completeSource": False,
                "rawHex": (part_count.to_bytes(2, "little") + bytes((0,))).hex(),
            }
            if client_udp_version > 3
            else None
        ),
        "completeSourceCount": 1 if client_udp_version > 2 else None,
    }
    expected_ack = {
        "ok": True,
        "rawHex": ack_raw.hex(),
        "udpVersion": client_udp_version,
        "partStatus": (
            {
                "wirePartCount": 0,
                "partStatusBits": None,
                "completeSource": True,
                "rawHex": "0000",
            }
            if client_udp_version > 3
            else None
        ),
        "queueRank": queue_rank,
    }
    _require_exact_value(
        wire,
        {
            "ok": True,
            "request": expected_request,
            "ack": expected_ack,
            "expectedRequestRawHex": request_raw.hex(),
            "expectedAckRawHex": ack_raw.hex(),
        },
        f"evidence.clients.{client_id}.wire",
    )

    clear_transport = None
    encrypted_transport = None
    if expected_should_crypt is False:
        plaintext = {"transportMode": "plaintext", "obfuscated": False}
        clear_transport = {
            "registrationShouldCrypt": False,
            "requestOut": plaintext,
            "requestIn": plaintext,
            "ackOut": plaintext,
            "ackIn": plaintext,
            "ok": True,
        }
        _require_exact_value(
            client.get("clearTransport"),
            clear_transport,
            f"evidence.clients.{client_id}.clearTransport",
        )
    elif expected_should_crypt is True:
        encrypted = _object(
            client.get("encryptedTransport"),
            f"evidence.clients.{client_id}.encryptedTransport",
        )
        request_out = _validate_client_udp_encrypted_packet(
            encrypted.get("requestOut"),
            clear_frame_hex=request_raw.hex(),
            field=f"evidence.clients.{client_id}.encryptedTransport.requestOut",
        )
        request_in = _validate_client_udp_encrypted_packet(
            encrypted.get("requestIn"),
            clear_frame_hex=request_raw.hex(),
            field=f"evidence.clients.{client_id}.encryptedTransport.requestIn",
        )
        ack_out = _validate_client_udp_encrypted_packet(
            encrypted.get("ackOut"),
            clear_frame_hex=ack_raw.hex(),
            field=f"evidence.clients.{client_id}.encryptedTransport.ackOut",
        )
        ack_in = _validate_client_udp_encrypted_packet(
            encrypted.get("ackIn"),
            clear_frame_hex=ack_raw.hex(),
            field=f"evidence.clients.{client_id}.encryptedTransport.ackIn",
        )
        encrypted_transport = {
            "registrationShouldCrypt": True,
            "requestOut": request_out,
            "requestIn": request_in,
            "ackOut": ack_out,
            "ackIn": ack_in,
            "requestWireBytesEqual": request_out["rawHex"] == request_in["rawHex"],
            "ackWireBytesEqual": ack_out["rawHex"] == ack_in["rawHex"],
            "ok": True,
        }
        if (
            encrypted_transport["requestWireBytesEqual"] is not True
            or encrypted_transport["ackWireBytesEqual"] is not True
        ):
            raise ValueError(
                f"evidence.clients.{client_id} encrypted datagram changed in flight"
            )
        _require_exact_value(
            encrypted,
            encrypted_transport,
            f"evidence.clients.{client_id}.encryptedTransport",
        )

    diagnostics = _object(
        client.get("diagnostics"),
        f"evidence.clients.{client_id}.diagnostics",
    )
    expected_counts = {
        "registration": 1,
        "schedule": 1,
        "decision": 1,
        "requestOut": 1,
        "requestTerminal": 1,
        "requestIn": 1,
        "ackOut": 1,
        "ackTerminal": 1,
        "ackIn": 1,
        "applied": 1,
    }
    _require_exact_value(
        diagnostics.get("counts"),
        expected_counts,
        f"evidence.clients.{client_id}.diagnostics.counts",
    )
    requester_sequences = _object(
        diagnostics.get("requesterSequences"),
        f"evidence.clients.{client_id}.diagnostics.requesterSequences",
    )
    responder_sequences = _object(
        diagnostics.get("responderSequences"),
        f"evidence.clients.{client_id}.diagnostics.responderSequences",
    )
    requester_order = (
        "registration",
        "schedule",
        "decision",
        "requestOut",
        "requestTerminal",
        "ackIn",
        "applied",
    )
    responder_order = ("requestIn", "ackOut", "ackTerminal")
    requester_values = [
        _positive_sequence(
            requester_sequences.get(name),
            f"evidence.clients.{client_id}.diagnostics.requesterSequences.{name}",
        )
        for name in requester_order
    ]
    responder_values = [
        _positive_sequence(
            responder_sequences.get(name),
            f"evidence.clients.{client_id}.diagnostics.responderSequences.{name}",
        )
        for name in responder_order
    ]
    if requester_values != sorted(set(requester_values)):
        raise ValueError(
            f"evidence.clients.{client_id} requester sequence is not causal"
        )
    if responder_values != sorted(set(responder_values)):
        raise ValueError(
            f"evidence.clients.{client_id} responder sequence is not causal"
        )
    if (
        diagnostics.get("ok") is not True
        or diagnostics.get("requesterOrdered") is not True
        or diagnostics.get("responderOrdered") is not True
    ):
        raise ValueError(f"evidence.clients.{client_id} diagnostics are not ordered")
    _positive_int(
        diagnostics.get("requestSendAttemptId"),
        f"evidence.clients.{client_id}.diagnostics.requestSendAttemptId",
    )
    _positive_int(
        diagnostics.get("ackSendAttemptId"),
        f"evidence.clients.{client_id}.diagnostics.ackSendAttemptId",
    )

    application = {
        "availablePartsAfter": (part_count if client_udp_version > 3 else None),
        "noNeededPartsAfter": False if client_udp_version > 3 else None,
        "outcome": "applied",
        "partCountAfter": part_count if client_udp_version > 3 else None,
        "partStatusApplied": client_udp_version > 3,
        "partStatusBitsAfter": ("1" * part_count if client_udp_version > 3 else None),
        "partStatusIncluded": client_udp_version > 3,
        "queueRank": queue_rank,
        "queueRankApplied": True,
        "remoteQueueFullAfter": False,
        "replyOpcode": client_udp_diagnostic_evidence.OP_REASKACK,
        "requestPendingAfter": False,
        "sourceUdpEndpoint": source_udp_endpoint,
        "sourceUdpVersion": client_udp_version,
        "wirePartCount": 0 if client_udp_version > 3 else None,
    }
    _require_exact_value(
        client.get("application"),
        application,
        f"evidence.clients.{client_id}.application",
    )
    return {
        "control": {
            "request": expected_control_request,
            "response": expected_control_response,
        },
        "queueRank": queue_rank,
        "requestRawHex": request_raw.hex(),
        "ackRawHex": ack_raw.hex(),
        "application": application,
        "comparableApplication": {
            key: value
            for key, value in application.items()
            if key != "sourceUdpEndpoint"
        },
        "appliedSequence": requester_sequences["applied"],
        "sourceTcpEndpoint": source_tcp_endpoint,
        "sourceUdpEndpoint": source_udp_endpoint,
        "sourceUserHash": source_user_hash,
        "requesterUdpHost": requester_udp_host,
        "clearTransport": clear_transport,
        "encryptedTransport": encrypted_transport,
    }


def _validate_client_udp_queue_full_client(
    client_id: str,
    value: Any,
    *,
    file_hash: str,
    part_count: int,
) -> dict[str, Any]:
    client = _object(value, f"evidence.clients.{client_id}")
    responder = "mfc" if client_id == "rust" else "rust"
    if client.get("ok") is not True:
        raise ValueError(f"evidence.clients.{client_id} is not green")
    if client.get("requester") != client_id or client.get("responder") != responder:
        raise ValueError(f"evidence.clients.{client_id} direction is invalid")

    source_tcp_endpoint = str(client.get("sourceTcpEndpoint") or "")
    source_udp_endpoint = str(client.get("sourceUdpEndpoint") or "")
    requester_udp_endpoint = str(client.get("requesterUdpEndpoint") or "")
    source_tcp_host, source_tcp_port = _canonical_ipv4_endpoint(
        source_tcp_endpoint,
        f"evidence.clients.{client_id}.sourceTcpEndpoint",
    )
    source_udp_host, source_udp_port = _canonical_ipv4_endpoint(
        source_udp_endpoint,
        f"evidence.clients.{client_id}.sourceUdpEndpoint",
    )
    requester_udp_host, requester_udp_port = _canonical_ipv4_endpoint(
        requester_udp_endpoint,
        f"evidence.clients.{client_id}.requesterUdpEndpoint",
    )
    if source_tcp_host != source_udp_host:
        raise ValueError(f"evidence.clients.{client_id} source endpoints disagree")
    source_user_hash = _lower_hex(
        client.get("sourceUserHash"),
        ED2K_HASH_PATTERN,
        f"evidence.clients.{client_id}.sourceUserHash",
    )

    expected_control_request = {
        "fileHash": file_hash,
        "sourceIp": source_tcp_host,
        "sourceTcpPort": source_tcp_port,
        "sourceUdpPort": source_udp_port,
        "sourceUserHash": source_user_hash,
        "sourceUdpVersion": 4,
    }
    expected_control_response = {
        "status": 200,
        "json": {
            "accepted": True,
            "fileHash": file_hash,
            "sourceEndpoint": source_udp_endpoint,
            "sourceTcpPort": source_tcp_port,
            "sourceUserHash": source_user_hash,
            "sourceUdpVersion": 4,
            "state": "queued-source-reask-pending",
        },
    }
    control = {
        "request": expected_control_request,
        "response": expected_control_response,
    }
    _require_exact_value(
        client.get("control"),
        {"ok": True, **control},
        f"evidence.clients.{client_id}.control",
    )

    waiter_removal = _object(
        client.get("waiterRemoval"),
        f"evidence.clients.{client_id}.waiterRemoval",
    )
    waiter = _object(
        waiter_removal.get("waiter"),
        f"evidence.clients.{client_id}.waiterRemoval.waiter",
    )
    waiter_client_id = str(waiter.get("clientId") or "")
    if not waiter_client_id.strip():
        raise ValueError(f"evidence.clients.{client_id} waiter clientId is empty")
    waiter_receipt = {
        "waiter": {
            "clientId": waiter_client_id,
            "address": requester_udp_host,
            "requestedFileHash": file_hash,
            "waitingQueue": True,
        },
        "response": {
            "status": 200,
            "json": {"ok": True, "removed": "queue"},
        },
        "verifiedAbsent": True,
    }
    _require_exact_value(
        waiter_removal,
        {"ok": True, **waiter_receipt},
        f"evidence.clients.{client_id}.waiterRemoval",
    )

    pressure = _object(
        client.get("queuePressure"),
        f"evidence.clients.{client_id}.queuePressure",
    )
    fixture_id = _positive_int(
        pressure.get("fixtureId"),
        f"evidence.clients.{client_id}.queuePressure.fixtureId",
    )
    actual_count = _nonnegative_int(
        pressure.get("actualWaitingUserCount"),
        f"evidence.clients.{client_id}.queuePressure.actualWaitingUserCount",
    )
    effective_count = _nonnegative_int(
        pressure.get("effectiveWaitingUserCount"),
        f"evidence.clients.{client_id}.queuePressure.effectiveWaitingUserCount",
    )
    queue_size = _positive_int(
        pressure.get("queueSize"),
        f"evidence.clients.{client_id}.queuePressure.queueSize",
    )
    if effective_count <= actual_count or effective_count + 50 != queue_size + 1:
        raise ValueError(
            f"evidence.clients.{client_id} queue pressure does not cross the stock margin"
        )
    pressure_request = {
        "fileHash": file_hash,
        "sourceIp": requester_udp_host,
        "sourceUdpPort": requester_udp_port,
    }
    pressure_response = {
        "status": 200,
        "json": {
            "accepted": True,
            "fixtureId": fixture_id,
            "fileHash": file_hash,
            "sourceEndpoint": requester_udp_endpoint,
            "actualWaitingUserCount": actual_count,
            "effectiveWaitingUserCount": effective_count,
            "queueSize": queue_size,
            "expiresAfterMillis": 30000,
            "state": "client-udp-queue-pressure-armed",
        },
    }
    pressure_receipt = {
        "request": pressure_request,
        "response": pressure_response,
    }
    _require_exact_value(
        pressure,
        {
            "ok": True,
            **pressure_receipt,
            "fixtureId": fixture_id,
            "actualWaitingUserCount": actual_count,
            "effectiveWaitingUserCount": effective_count,
            "queueSize": queue_size,
            "queueFullMargin": 50,
        },
        f"evidence.clients.{client_id}.queuePressure",
    )

    request_raw = (
        bytes(
            (
                client_udp_diagnostic_evidence.OP_EMULEPROT,
                client_udp_diagnostic_evidence.OP_REASKFILEPING,
            )
        )
        + bytes.fromhex(file_hash)
        + part_count.to_bytes(2, "little")
        + bytes((0,))
        + bytes((1, 0))
    )
    queue_full_raw = bytes(
        (
            client_udp_diagnostic_evidence.OP_EMULEPROT,
            client_udp_diagnostic_evidence.OP_QUEUEFULL,
        )
    )
    expected_request = {
        "ok": True,
        "rawHex": request_raw.hex(),
        "udpVersion": 4,
        "fileHash": file_hash,
        "partStatus": {
            "wirePartCount": part_count,
            "partStatusBits": "0" * part_count,
            "completeSource": False,
            "rawHex": (part_count.to_bytes(2, "little") + bytes((0,))).hex(),
        },
        "completeSourceCount": 1,
    }
    expected_queue_full = {
        "ok": True,
        "rawHex": queue_full_raw.hex(),
        "payloadLength": 0,
    }
    wire = _object(client.get("wire"), f"evidence.clients.{client_id}.wire")
    _require_exact_value(
        wire,
        {
            "ok": True,
            "request": expected_request,
            "queueFull": expected_queue_full,
            "expectedRequestRawHex": request_raw.hex(),
            "expectedQueueFullRawHex": queue_full_raw.hex(),
        },
        f"evidence.clients.{client_id}.wire",
    )

    diagnostics = _object(
        client.get("diagnostics"),
        f"evidence.clients.{client_id}.diagnostics",
    )
    expected_counts = {
        "registration": 1,
        "schedule": 1,
        "decision": 1,
        "requestOut": 1,
        "requestTerminal": 1,
        "requestIn": 1,
        "fixtureConsumed": 1,
        "queueFullOut": 1,
        "queueFullTerminal": 1,
        "queueFullIn": 1,
        "applied": 1,
        "forbiddenResponderReply": 0,
        "forbiddenRequesterReply": 0,
    }
    _require_exact_value(
        diagnostics.get("counts"),
        expected_counts,
        f"evidence.clients.{client_id}.diagnostics.counts",
    )
    requester_sequences = _object(
        diagnostics.get("requesterSequences"),
        f"evidence.clients.{client_id}.diagnostics.requesterSequences",
    )
    responder_sequences = _object(
        diagnostics.get("responderSequences"),
        f"evidence.clients.{client_id}.diagnostics.responderSequences",
    )
    requester_order = (
        "registration",
        "schedule",
        "decision",
        "requestOut",
        "requestTerminal",
        "queueFullIn",
        "applied",
    )
    requester_values = [
        _positive_sequence(
            requester_sequences.get(name),
            f"evidence.clients.{client_id}.diagnostics.requesterSequences.{name}",
        )
        for name in requester_order
    ]
    if requester_values != sorted(set(requester_values)):
        raise ValueError(
            f"evidence.clients.{client_id} requester sequence is not causal"
        )
    responder_values = {
        name: _positive_sequence(
            responder_sequences.get(name),
            f"evidence.clients.{client_id}.diagnostics.responderSequences.{name}",
        )
        for name in (
            "requestIn",
            "fixtureConsumed",
            "queueFullOut",
            "queueFullTerminal",
        )
    }
    if len(set(responder_values.values())) != len(responder_values) or not (
        responder_values["requestIn"] < responder_values["queueFullOut"]
        and responder_values["fixtureConsumed"]
        < responder_values["queueFullOut"]
        < responder_values["queueFullTerminal"]
    ):
        raise ValueError(
            f"evidence.clients.{client_id} responder sequence is not causal"
        )
    if (
        diagnostics.get("ok") is not True
        or diagnostics.get("requesterOrdered") is not True
        or diagnostics.get("responderOrdered") is not True
    ):
        raise ValueError(f"evidence.clients.{client_id} diagnostics are not ordered")
    _positive_int(
        diagnostics.get("requestSendAttemptId"),
        f"evidence.clients.{client_id}.diagnostics.requestSendAttemptId",
    )
    _positive_int(
        diagnostics.get("queueFullSendAttemptId"),
        f"evidence.clients.{client_id}.diagnostics.queueFullSendAttemptId",
    )

    recorded_application = _object(
        client.get("application"),
        f"evidence.clients.{client_id}.application",
    )
    udp_total_after = _positive_int(
        recorded_application.get("udpTotalAfter"),
        f"evidence.clients.{client_id}.application.udpTotalAfter",
    )
    application = {
        "availablePartsAfter": None,
        "nextReaskScheduled": True,
        "noNeededPartsAfter": None,
        "outcome": "applied",
        "partCountAfter": None,
        "partStatusApplied": False,
        "partStatusBitsAfter": None,
        "partStatusIncluded": False,
        "queueRank": 0,
        "queueRankApplied": True,
        "remoteQueueFullAfter": True,
        "replyOpcode": client_udp_diagnostic_evidence.OP_QUEUEFULL,
        "requestPendingAfter": False,
        "sourceRetainedAfter": True,
        "sourceUdpEndpoint": source_udp_endpoint,
        "sourceUdpVersion": 4,
        "udpFailedAfter": 0,
        "udpTotalAfter": udp_total_after,
        "wirePartCount": None,
    }
    _require_exact_value(
        recorded_application,
        application,
        f"evidence.clients.{client_id}.application",
    )
    return {
        "control": control,
        "waiterRemoval": waiter_receipt,
        "queuePressure": pressure_receipt,
        "requestRawHex": request_raw.hex(),
        "queueFullRawHex": queue_full_raw.hex(),
        "application": application,
        "comparableApplication": {
            key: value
            for key, value in application.items()
            if key not in {"sourceUdpEndpoint", "udpTotalAfter"}
        },
        "appliedSequence": requester_sequences["applied"],
        "sourceTcpEndpoint": source_tcp_endpoint,
        "sourceUdpEndpoint": source_udp_endpoint,
        "sourceUserHash": source_user_hash,
    }


def _validate_client_udp_file_not_found_client(
    client_id: str,
    value: Any,
    *,
    current: bool,
    file_hash: str,
    part_count: int,
) -> dict[str, Any]:
    """Re-derive one direction of the exact file-not-found transition."""

    client = _object(value, f"evidence.clients.{client_id}")
    responder = "mfc" if client_id == "rust" else "rust"
    if client.get("ok") is not True:
        raise ValueError(f"evidence.clients.{client_id} is not green")
    if client.get("requester") != client_id or client.get("responder") != responder:
        raise ValueError(f"evidence.clients.{client_id} direction is invalid")

    source_tcp_endpoint = str(client.get("sourceTcpEndpoint") or "")
    source_udp_endpoint = str(client.get("sourceUdpEndpoint") or "")
    requester_udp_endpoint = str(client.get("requesterUdpEndpoint") or "")
    source_tcp_host, source_tcp_port = _canonical_ipv4_endpoint(
        source_tcp_endpoint,
        f"evidence.clients.{client_id}.sourceTcpEndpoint",
    )
    source_udp_host, source_udp_port = _canonical_ipv4_endpoint(
        source_udp_endpoint,
        f"evidence.clients.{client_id}.sourceUdpEndpoint",
    )
    _canonical_ipv4_endpoint(
        requester_udp_endpoint,
        f"evidence.clients.{client_id}.requesterUdpEndpoint",
    )
    if source_tcp_host != source_udp_host:
        raise ValueError(f"evidence.clients.{client_id} source endpoints disagree")
    source_user_hash = _lower_hex(
        client.get("sourceUserHash"),
        ED2K_HASH_PATTERN,
        f"evidence.clients.{client_id}.sourceUserHash",
    )

    control = {
        "request": {
            "fileHash": file_hash,
            "sourceIp": source_tcp_host,
            "sourceTcpPort": source_tcp_port,
            "sourceUdpPort": source_udp_port,
            "sourceUserHash": source_user_hash,
            "sourceUdpVersion": 4,
        },
        "response": {
            "status": 200,
            "json": {
                "accepted": True,
                "fileHash": file_hash,
                "sourceEndpoint": source_udp_endpoint,
                "sourceTcpPort": source_tcp_port,
                "sourceUserHash": source_user_hash,
                "sourceUdpVersion": 4,
                "state": "queued-source-reask-pending",
            },
        },
    }
    _require_exact_value(
        client.get("control"),
        {"ok": True, **control},
        f"evidence.clients.{client_id}.control",
    )

    withdrawal = _object(
        client.get("sharedWithdrawal"),
        f"evidence.clients.{client_id}.sharedWithdrawal",
    )
    method = str(withdrawal.get("method") or "")
    fixture_path = str(withdrawal.get("fixturePath") or "")
    if not fixture_path.strip():
        raise ValueError(
            f"evidence.clients.{client_id} shared withdrawal fixture path is invalid"
        )
    expected_method = "file-move" if client_id == "rust" else "shared-roots-cleared"
    if method != expected_method:
        raise ValueError(
            f"evidence.clients.{client_id} shared withdrawal method is invalid"
        )
    method_receipt: dict[str, object]
    if method == "file-move":
        moved_to_path = str(withdrawal.get("movedToPath") or "")
        if (
            not moved_to_path.strip()
            or fixture_path.casefold() == moved_to_path.casefold()
        ):
            raise ValueError(
                f"evidence.clients.{client_id} shared withdrawal paths are invalid"
            )
        method_receipt = {"movedToPath": moved_to_path}
    elif current:
        roots = _object(withdrawal.get("libraryRoots"), "evidence.sharedWithdrawal.libraryRoots")
        removed = roots.get("removed")
        if (
            not isinstance(removed, list)
            or len(removed) != 1
            or not client_udp_diagnostic_evidence.is_rust_resource_id(removed[0])
        ):
            raise ValueError("evidence.sharedWithdrawal must identify one removed library root")
        method_receipt = {"libraryRoots": {"removed": removed}}
    else:
        shared_directories = _object(
            withdrawal.get("sharedDirectories"),
            f"evidence.clients.{client_id}.sharedWithdrawal.sharedDirectories",
        )
        directory_request = _object(
            shared_directories.get("request"),
            f"evidence.clients.{client_id}.sharedWithdrawal.sharedDirectories.request",
        )
        _require_exact_value(
            directory_request,
            {"roots": [], "confirmReplaceRoots": True},
            f"evidence.clients.{client_id}.sharedWithdrawal.sharedDirectories.request",
        )
        directory_response = _object(
            shared_directories.get("response"),
            f"evidence.clients.{client_id}.sharedWithdrawal.sharedDirectories.response",
        )
        directory_json = directory_response.get("json")
        if directory_json is not None and not isinstance(directory_json, dict):
            raise ValueError(
                f"evidence.clients.{client_id} shared-directory response JSON is invalid"
            )
        method_receipt = {
            "sharedDirectories": {
                "request": {"roots": [], "confirmReplaceRoots": True},
                "response": {"status": 200, "json": directory_json},
            }
        }
    reload_response = _object(
        withdrawal.get("reloadResponse"),
        f"evidence.clients.{client_id}.sharedWithdrawal.reloadResponse",
    )
    reload_json = reload_response.get("json")
    if reload_json is not None and not isinstance(reload_json, dict):
        raise ValueError(
            f"evidence.clients.{client_id} reload response JSON is invalid"
        )
    async_scan = current and responder == "rust"
    if async_scan:
        progress = _object(
            _object(reload_json, "evidence.reloadResponse.json").get("reloadProgress"),
            "evidence.reloadResponse.reloadProgress",
        )
        if "errorCode" not in progress or progress["errorCode"] is not None:
            raise ValueError("evidence.sharedWithdrawal lacks a clean scan acknowledgement")
    withdrawal_receipt = {
        "fileHash": file_hash,
        "method": method,
        "fixturePath": fixture_path,
        **method_receipt,
        "presentBefore": True,
        "reloadResponse": {"status": 202 if async_scan else 200, "json": reload_json},
        "absentAfter": True,
    }
    _require_exact_value(
        withdrawal,
        {"ok": True, **withdrawal_receipt},
        f"evidence.clients.{client_id}.sharedWithdrawal",
    )

    source_absence_receipt = {
        "fileHash": file_hash,
        "sourceTcpEndpoint": source_tcp_endpoint,
        "sourceUserHash": source_user_hash,
        "verifiedAbsent": True,
    }
    if current and client_id == "rust":
        absence = _object(client.get("sourceAbsence"), "evidence.clients.rust.sourceAbsence")
        job_id = absence.get("downloadId")
        if not client_udp_diagnostic_evidence.is_rust_resource_id(job_id):
            raise ValueError("evidence.clients.rust.sourceAbsence has an invalid downloadId")
        source_absence_receipt["downloadId"] = job_id
    _require_exact_value(
        client.get("sourceAbsence"),
        {"ok": True, **source_absence_receipt},
        f"evidence.clients.{client_id}.sourceAbsence",
    )

    request_raw = (
        bytes(
            (
                client_udp_diagnostic_evidence.OP_EMULEPROT,
                client_udp_diagnostic_evidence.OP_REASKFILEPING,
            )
        )
        + bytes.fromhex(file_hash)
        + part_count.to_bytes(2, "little")
        + bytes((0,))
        + bytes((1, 0))
    )
    file_not_found_raw = bytes(
        (
            client_udp_diagnostic_evidence.OP_EMULEPROT,
            client_udp_diagnostic_evidence.OP_FILENOTFOUND,
        )
    )
    expected_request = {
        "ok": True,
        "rawHex": request_raw.hex(),
        "udpVersion": 4,
        "fileHash": file_hash,
        "partStatus": {
            "wirePartCount": part_count,
            "partStatusBits": "0" * part_count,
            "completeSource": False,
            "rawHex": (part_count.to_bytes(2, "little") + bytes((0,))).hex(),
        },
        "completeSourceCount": 1,
    }
    expected_file_not_found = {
        "ok": True,
        "rawHex": file_not_found_raw.hex(),
        "payloadLength": 0,
    }
    wire = _object(client.get("wire"), f"evidence.clients.{client_id}.wire")
    _require_exact_value(
        wire,
        {
            "ok": True,
            "request": expected_request,
            "fileNotFound": expected_file_not_found,
            "expectedRequestRawHex": request_raw.hex(),
            "expectedFileNotFoundRawHex": file_not_found_raw.hex(),
        },
        f"evidence.clients.{client_id}.wire",
    )

    diagnostics = _object(
        client.get("diagnostics"),
        f"evidence.clients.{client_id}.diagnostics",
    )
    expected_counts = {
        "registration": 1,
        "schedule": 1,
        "decision": 1,
        "requestOut": 1,
        "requestTerminal": 1,
        "requestIn": 1,
        "fileNotFoundOut": 1,
        "fileNotFoundTerminal": 1,
        "fileNotFoundIn": 1,
        "applied": 1,
        "deadListed": 1,
        "dropped": 1,
        "forbiddenResponderReply": 0,
        "forbiddenRequesterReply": 0,
        "forbiddenSwap": 0,
    }
    _require_exact_value(
        diagnostics.get("counts"),
        expected_counts,
        f"evidence.clients.{client_id}.diagnostics.counts",
    )
    requester_sequences = _object(
        diagnostics.get("requesterSequences"),
        f"evidence.clients.{client_id}.diagnostics.requesterSequences",
    )
    responder_sequences = _object(
        diagnostics.get("responderSequences"),
        f"evidence.clients.{client_id}.diagnostics.responderSequences",
    )
    requester_order = (
        "registration",
        "schedule",
        "decision",
        "requestOut",
        "requestTerminal",
        "fileNotFoundIn",
        "applied",
        "deadListed",
        "dropped",
    )
    requester_values = [
        _positive_sequence(
            requester_sequences.get(name),
            f"evidence.clients.{client_id}.diagnostics.requesterSequences.{name}",
        )
        for name in requester_order
    ]
    if requester_values != sorted(set(requester_values)):
        raise ValueError(
            f"evidence.clients.{client_id} requester sequence is not causal"
        )
    responder_order = (
        "requestIn",
        "fileNotFoundOut",
        "fileNotFoundTerminal",
    )
    responder_values = [
        _positive_sequence(
            responder_sequences.get(name),
            f"evidence.clients.{client_id}.diagnostics.responderSequences.{name}",
        )
        for name in responder_order
    ]
    if responder_values != sorted(set(responder_values)):
        raise ValueError(
            f"evidence.clients.{client_id} responder sequence is not causal"
        )
    if (
        diagnostics.get("ok") is not True
        or diagnostics.get("requesterOrdered") is not True
        or diagnostics.get("responderOrdered") is not True
    ):
        raise ValueError(f"evidence.clients.{client_id} diagnostics are not ordered")
    _positive_int(
        diagnostics.get("requestSendAttemptId"),
        f"evidence.clients.{client_id}.diagnostics.requestSendAttemptId",
    )
    _positive_int(
        diagnostics.get("fileNotFoundSendAttemptId"),
        f"evidence.clients.{client_id}.diagnostics.fileNotFoundSendAttemptId",
    )

    application = {
        "availablePartsAfter": None,
        "noNeededPartsAfter": None,
        "outcome": "applied",
        "partCountAfter": None,
        "partStatusApplied": False,
        "partStatusBitsAfter": None,
        "partStatusIncluded": False,
        "queueRankApplied": False,
        "remoteQueueFullAfter": False,
        "replyOpcode": client_udp_diagnostic_evidence.OP_FILENOTFOUND,
        "requestPendingAfter": False,
        "sourceUdpEndpoint": source_udp_endpoint,
        "sourceUdpVersion": 4,
        "wirePartCount": None,
    }
    _require_exact_value(
        client.get("application"),
        application,
        f"evidence.clients.{client_id}.application",
    )
    dead_list = {
        "outcome": "dead_listed",
        "reason": "udp_fnf",
        "blockSecs": 2700,
    }
    _require_exact_value(
        client.get("deadList"),
        dead_list,
        f"evidence.clients.{client_id}.deadList",
    )
    return {
        "control": control,
        "sharedWithdrawal": withdrawal_receipt,
        "sourceAbsence": source_absence_receipt,
        "requestRawHex": request_raw.hex(),
        "fileNotFoundRawHex": file_not_found_raw.hex(),
        "application": application,
        "comparableApplication": {
            key: value
            for key, value in application.items()
            if key != "sourceUdpEndpoint"
        },
        "deadList": dead_list,
        "appliedSequence": requester_sequences["applied"],
        "deadListedSequence": requester_sequences["deadListed"],
        "droppedSequence": requester_sequences["dropped"],
        "sourceTcpEndpoint": source_tcp_endpoint,
        "sourceUdpEndpoint": source_udp_endpoint,
        "sourceUserHash": source_user_hash,
    }


def _validate_high_id_observation(
    value: Any,
    field: str,
    *,
    minimum_shared_files: int = 0,
) -> None:
    row = _object(value, field)
    if row.get("highId") is not True or not str(row.get("clientName") or ""):
        raise ValueError(f"{field} is not an exact HighID observation")
    try:
        ipaddress.IPv4Address(str(row.get("address") or ""))
    except ipaddress.AddressValueError as exc:
        raise ValueError(f"{field}.address is not IPv4") from exc
    shared_files = _nonnegative_int(row.get("sharedFiles"), f"{field}.sharedFiles")
    if shared_files < minimum_shared_files:
        raise ValueError(f"{field} did not publish the required shared file")


def _validate_client_udp_build(
    builds: dict[str, Any],
    *,
    build_key: str,
    authority_id: str,
    expected_command: list[str],
) -> dict[str, str]:
    build = _object(builds.get(build_key), f"builds.{build_key}")
    executable_sha256 = _lower_hex(
        build.get("sha256"),
        SHA256_PATTERN,
        f"builds.{build_key}.sha256",
    )
    receipt = _object(build.get("build"), f"builds.{build_key}.build")
    if receipt.get("schema") != build_provenance.BUILD_RECEIPT_SCHEMA:
        raise ValueError(f"builds.{build_key}.build has the wrong schema")
    _require_exact_value(
        receipt.get("command"),
        expected_command,
        f"builds.{build_key}.build.command",
    )
    if receipt.get("returnCode") != 0:
        raise ValueError(f"builds.{build_key}.build did not succeed")
    for field in (
        "sourceCleanBefore",
        "sourceCleanAfter",
        "orchestratorCleanBefore",
        "orchestratorCleanAfter",
    ):
        if receipt.get(field) is not True:
            raise ValueError(f"builds.{build_key}.build.{field} must be true")
    source_revision = _lower_hex(
        receipt.get("sourceRevision"),
        GIT_REVISION_PATTERN,
        f"builds.{build_key}.build.sourceRevision",
    )
    builder_revision = _lower_hex(
        receipt.get("orchestratorRevision"),
        GIT_REVISION_PATTERN,
        f"builds.{build_key}.build.orchestratorRevision",
    )
    if build_key == "ed2kServer":
        # WHY: The checkout can lag the archive Builder fetched and compiled.
        # Register only the revision bound to these bytes by the same Builder.
        archive = _object(build.get("sourceBuild"), "builds.ed2kServer.sourceBuild")
        if (
            not rust_ed2k.is_current_server_source(archive)
            or archive.get("sha256") != executable_sha256
            or archive.get("builderRevision") != builder_revision
        ):
            raise ValueError("builds.ed2kServer.sourceBuild does not match the official upstream build")
        source_revision = archive["sourceRevision"]
    return {
        "authorityId": authority_id,
        "executableSha256": executable_sha256,
        "sourceRevision": source_revision,
    }


def _client_udp_build_provenance(
    report: dict[str, Any],
) -> tuple[str, list[dict[str, str]]]:
    """Validate authoritative campaign builds and return compact receipt subjects."""

    builds = _object(report.get("builds"), "builds")
    runner = _object(builds.get("runner"), "builds.runner")
    if runner.get("sourceClean") is not True:
        raise ValueError("builds.runner.sourceClean must be true")
    runner_revision = _lower_hex(
        runner.get("sourceRevision"),
        GIT_REVISION_PATTERN,
        "builds.runner.sourceRevision",
    )
    specifications = (
        (
            "mfcDiagnostics",
            "mfc-oracle",
            soak_build_refresh.diagnostics_build_command("mfc", clean=True),
        ),
        (
            "rustDiagnostics",
            "rust-product",
            soak_build_refresh.diagnostics_build_command("rust", clean=True),
        ),
        (
            "ed2kServer",
            "ed2k-server-dependency",
            rust_ed2k.server_build_command(clean=True),
        ),
    )
    subjects = [
        _validate_client_udp_build(
            builds,
            build_key=build_key,
            authority_id=authority_id,
            expected_command=expected_command,
        )
        for build_key, authority_id, expected_command in specifications
    ]
    return runner_revision, subjects


def _build_client_udp_ack_registration(
    report_path: Path,
    *,
    output_root: Path,
    catalog_path: Path | None = None,
    scenario: str,
    campaign_schema: str,
    evidence_schema: str,
    coverage_id: str,
    client_udp_version: int,
    receipt_suffix: str,
    reason: str,
    expected_transport_mode: str,
    expected_should_crypt: bool | None,
    raw_evidence_schema: str | None = None,
    evidence_builder: Callable[..., dict[str, Any]] | None = None,
    evidence_requirement: Callable[[dict[str, Any]], None] | None = None,
) -> dict[str, Any]:
    """Independently validate one immutable bilateral request/ACK campaign."""

    resolved_output = output_root.resolve()
    resolved_report = report_path.resolve()
    if (
        not resolved_report.is_relative_to(resolved_output)
        or not resolved_report.is_file()
    ):
        raise ValueError(
            "report must be an existing file under EMULEBB_WORKSPACE_OUTPUT_ROOT"
        )
    relative_report = resolved_report.relative_to(resolved_output)
    if "latest" in relative_report.parts:
        raise ValueError(
            "report must use an immutable timestamped run path, not latest"
        )
    run_directory = resolved_report.parent
    stamp_match = RUN_DIRECTORY_PATTERN.match(run_directory.name)
    if stamp_match is None:
        raise ValueError("report parent must be a timestamped client-UDP run directory")

    report = _json_object_file(resolved_report, "client-UDP campaign report")
    if type(client_udp_version) is not int or client_udp_version not in (1, 2, 3, 4):
        raise ValueError(
            "ACK campaign client UDP version must be exactly 1, 2, 3, or 4"
        )
    if (
        report.get("schema") != campaign_schema
        or report.get("suite") != CLIENT_UDP_SUITE
        or report.get("scenario") != scenario
        or report.get("clientUdpVersion") != client_udp_version
        or report.get("status") != "passed"
        or report.get("currentPhase") != "complete"
        or report.get("coverageId") != coverage_id
    ):
        raise ValueError(f"report is not a completed client-UDP {scenario} campaign")

    network = _object(report.get("network"), "network")
    if (
        network.get("publicTraffic") is not False
        or network.get("transportMode") != expected_transport_mode
    ):
        raise ValueError(
            f"client-UDP {scenario} campaign has the wrong local transport mode"
        )

    fixture = _object(report.get("fixture"), "fixture")
    fixture_path = _path_within(fixture.get("path"), run_directory, "fixture.path")
    fixture_size = _positive_int(fixture.get("sizeBytes"), "fixture.sizeBytes")
    part_count = _positive_int(fixture.get("partCount"), "fixture.partCount")
    if fixture_path.stat().st_size != fixture_size or part_count != 1:
        raise ValueError(
            f"client-UDP {scenario} fixture is not the recorded one-part file"
        )

    evidence = _object(report.get("evidence"), "evidence")
    if (
        evidence.get("schema") != evidence_schema
        or evidence.get("ok") is not True
        or evidence.get("failures") != []
        or evidence.get("partCount") != part_count
    ):
        raise ValueError(f"client-UDP {scenario} evidence envelope is invalid")
    file_hash = _lower_hex(
        evidence.get("fileHash"), ED2K_HASH_PATTERN, "evidence.fileHash"
    )
    selected_catalog = (
        catalog_path.resolve()
        if catalog_path is not None
        else Path(__file__).resolve().parent.parent
        / "manifests"
        / "protocol-parity-catalog.json"
    )
    stock_record = _client_udp_stock_record(selected_catalog)
    stock_authority = _client_udp_stock_authority(
        selected_catalog,
        coverage_id=coverage_id,
    )
    _require_exact_value(
        evidence.get("stockAuthority"), stock_authority, "evidence.stockAuthority"
    )
    _require_exact_value(
        evidence.get("coverageClaims"),
        {
            "eligibleCoverageIds": [coverage_id],
            "evidenceLayers": list(client_udp_diagnostic_evidence.EVIDENCE_LAYERS),
        },
        "evidence.coverageClaims",
    )
    if raw_evidence_schema is not None:
        if evidence_builder is None or evidence_requirement is None:
            raise ValueError("raw client-UDP evidence has no independent reducer")
        rebuilt_evidence = _rebuild_client_udp_ack_evidence(
            report,
            run_directory=run_directory,
            file_hash=file_hash,
            part_count=part_count,
            stock_record=stock_record,
            scenario=scenario,
            client_udp_version=client_udp_version,
            raw_evidence_schema=raw_evidence_schema,
            evidence_builder=evidence_builder,
            evidence_requirement=evidence_requirement,
        )
        _require_exact_value(evidence, rebuilt_evidence, "evidence")

    clients = _object(evidence.get("clients"), "evidence.clients")
    if set(clients) != {"rust", "mfc"}:
        raise ValueError(
            f"client-UDP {scenario} evidence must contain exactly Rust and MFC"
        )
    validated = {
        client_id: _validate_client_udp_ack_client(
            client_id,
            clients[client_id],
            file_hash=file_hash,
            part_count=part_count,
            client_udp_version=client_udp_version,
            expected_should_crypt=expected_should_crypt,
        )
        for client_id in ("rust", "mfc")
    }
    comparison = {
        "requestBytesEqual": validated["rust"]["requestRawHex"]
        == validated["mfc"]["requestRawHex"],
        "ackBytesEqual": validated["rust"]["ackRawHex"]
        == validated["mfc"]["ackRawHex"],
        "queueRankEqual": validated["rust"]["queueRank"]
        == validated["mfc"]["queueRank"],
        "applicationEqual": validated["rust"]["comparableApplication"]
        == validated["mfc"]["comparableApplication"],
        "bothApplied": True,
    }
    comparison["ok"] = all(comparison.values())
    _require_exact_value(evidence.get("comparison"), comparison, "evidence.comparison")
    if comparison["ok"] is not True:
        raise ValueError(f"client-UDP {scenario} bilateral comparison is not exact")

    checks = _object(report.get("checks"), "checks")
    direction_checks = {
        "rust": _object(
            checks.get("rustRequesterMfcResponder"),
            "checks.rustRequesterMfcResponder",
        ),
        "mfc": _object(
            checks.get("mfcRequesterRustResponder"),
            "checks.mfcRequesterRustResponder",
        ),
    }
    for client_id, check in direction_checks.items():
        if check.get("fileHash") != file_hash:
            raise ValueError(f"{client_id} direction check has the wrong file hash")
        _require_exact_value(
            check.get("control"),
            validated[client_id]["control"],
            f"checks.{client_id}.control",
        )
        if check.get("applicationSequence") != validated[client_id]["appliedSequence"]:
            raise ValueError(f"{client_id} direction application sequence disagrees")

    rust_check = direction_checks["rust"]
    capacity = _object(rust_check.get("capacity"), "checks.rust.capacity")
    if (
        capacity.get("baseSlots") != 2
        or capacity.get("elasticSlots") != 0
        or capacity.get("effectiveSlotCap") != 2
        or capacity.get("activeSlots") != 2
    ):
        raise ValueError(
            "MFC responder upload slots were not deterministically occupied"
        )
    _validate_high_id_observation(
        rust_check.get("publication"),
        "checks.rust.publication",
        minimum_shared_files=1,
    )
    rust_high_id_clients = rust_check.get("rustHighIdClients")
    if not isinstance(rust_high_id_clients, list) or len(rust_high_id_clients) != 3:
        raise ValueError("Rust requester phase must observe three exact HighID clients")
    for index, observation in enumerate(rust_high_id_clients):
        _validate_high_id_observation(
            observation,
            f"checks.rust.rustHighIdClients[{index}]",
        )
    if expected_should_crypt is True:
        rust_source_host, _rust_source_port = _canonical_ipv4_endpoint(
            validated["rust"]["sourceTcpEndpoint"],
            "validated Rust source endpoint",
        )
        if rust_check["publication"].get("address") != rust_source_host:
            raise ValueError(
                "encrypted Rust direction responder HighID is not its wire address"
            )
        rust_high_id_addresses = {
            str(observation.get("address") or "")
            for observation in rust_high_id_clients
            if isinstance(observation, dict)
        }
        if validated["rust"]["requesterUdpHost"] not in rust_high_id_addresses:
            raise ValueError(
                "encrypted Rust requester HighID is not its UDP wire address"
            )
    registration = _object(rust_check.get("registration"), "checks.rust.registration")
    _require_exact_value(
        registration,
        {
            "fileHash": file_hash,
            "sourceTcpEndpoint": validated["rust"]["sourceTcpEndpoint"],
            "sourceUdpEndpoint": validated["rust"]["sourceUdpEndpoint"],
            "sourceUserHash": validated["rust"]["sourceUserHash"],
            "sourceUdpVersion": client_udp_version,
        },
        "checks.rust.registration",
    )

    mfc_check = direction_checks["mfc"]
    _validate_high_id_observation(
        mfc_check.get("publication"),
        "checks.mfc.publication",
        minimum_shared_files=1,
    )
    _validate_high_id_observation(
        mfc_check.get("occupierHighIdClient"),
        "checks.mfc.occupierHighIdClient",
    )
    _validate_high_id_observation(
        mfc_check.get("mfcHighIdClient"),
        "checks.mfc.mfcHighIdClient",
    )
    if expected_should_crypt is True:
        mfc_source_host, _mfc_source_port = _canonical_ipv4_endpoint(
            validated["mfc"]["sourceTcpEndpoint"],
            "validated MFC source endpoint",
        )
        if mfc_check["publication"].get("address") != mfc_source_host:
            raise ValueError(
                "encrypted MFC direction responder HighID is not its wire address"
            )
        if (
            mfc_check["mfcHighIdClient"].get("address")
            != validated["mfc"]["requesterUdpHost"]
        ):
            raise ValueError(
                "encrypted MFC requester HighID is not its UDP wire address"
            )
    occupied_slot = _object(mfc_check.get("occupiedSlot"), "checks.mfc.occupiedSlot")
    occupied_policy = _object(
        occupied_slot.get("policy"),
        "checks.mfc.occupiedSlot.policy",
    )
    if (
        occupied_slot.get("fileHash") != file_hash
        or _positive_int(
            occupied_slot.get("slotOpenedSequence"),
            "checks.mfc.occupiedSlot.slotOpenedSequence",
        )
        <= 0
        or occupied_policy.get("baseSlots") != 1
        or occupied_policy.get("elasticSlots") != 0
        or occupied_policy.get("effectiveSlotCap") != 1
    ):
        raise ValueError("Rust responder production upload slot was not occupied")
    queue_source = _object(mfc_check.get("queueSource"), "checks.mfc.queueSource")
    source_host, source_port = _canonical_ipv4_endpoint(
        validated["mfc"]["sourceTcpEndpoint"],
        "validated MFC source endpoint",
    )
    _require_exact_value(
        queue_source,
        {
            "queueRank": validated["mfc"]["queueRank"],
            "sourceIp": source_host,
            "sourceTcpPort": source_port,
            "sourceUserHash": validated["mfc"]["sourceUserHash"],
        },
        "checks.mfc.queueSource",
    )

    runner_revision, subjects = _client_udp_build_provenance(report)

    stamp = stamp_match.group("stamp").lower()
    receipt_id = f"rust-mfc-client-udp-{receipt_suffix}-{stamp}"
    evidence_layers = list(client_udp_diagnostic_evidence.EVIDENCE_LAYERS)
    receipt = {
        "artifactLocator": f"output-root:{relative_report.as_posix()}",
        "artifactSha256": _file_sha256(resolved_report),
        "coverageIds": [coverage_id],
        "evidenceLayers": evidence_layers,
        "profileAuthority": PROFILE_AUTHORITY,
        "receiptId": receipt_id,
        "runnerPath": CLIENT_UDP_RUNNER_PATH,
        "runnerRevision": runner_revision,
        "subjects": subjects,
    }
    coverage_evidence = {
        "coverageId": coverage_id,
        "evidenceLayers": evidence_layers,
        "reason": reason,
        "receiptIds": [receipt_id],
        "verdict": "parity",
    }
    return {"coverageEvidence": [coverage_evidence], "evidenceReceipt": receipt}


def _build_client_udp_v2_registration(
    report_path: Path,
    *,
    output_root: Path,
    catalog_path: Path | None = None,
) -> dict[str, Any]:
    """Independently validates one immutable bilateral V2 campaign receipt."""

    return _build_client_udp_ack_registration(
        report_path,
        output_root=output_root,
        catalog_path=catalog_path,
        scenario="v2",
        campaign_schema="emulebb-build-tests.client-udp-v2-campaign.v1",
        evidence_schema=client_udp_diagnostic_evidence.V2_SCHEMA,
        coverage_id=client_udp_diagnostic_evidence.V2_COVERAGE_ID,
        client_udp_version=2,
        receipt_suffix="v2",
        reason=(
            "Rust and MFC advertised client UDP v2, emitted byte-identical direct "
            "v2 hash-only reasks and rank-only ACKs, then causally applied the same "
            "queue rank without complete-source or part-status fields."
        ),
        expected_transport_mode="plaintext",
        expected_should_crypt=None,
        raw_evidence_schema=client_udp_diagnostic_evidence.V2_RAW_EVIDENCE_SCHEMA,
        evidence_builder=(
            client_udp_diagnostic_evidence.build_client_udp_v2_diagnostic_evidence
        ),
        evidence_requirement=(
            client_udp_diagnostic_evidence.require_client_udp_v2_diagnostic_evidence
        ),
    )


def _build_client_udp_v1_registration(
    report_path: Path,
    *,
    output_root: Path,
    catalog_path: Path | None = None,
) -> dict[str, Any]:
    """Independently validates one immutable bilateral V1 campaign receipt."""

    return _build_client_udp_ack_registration(
        report_path,
        output_root=output_root,
        catalog_path=catalog_path,
        scenario="v1",
        campaign_schema="emulebb-build-tests.client-udp-v1-campaign.v1",
        evidence_schema=client_udp_diagnostic_evidence.V1_SCHEMA,
        coverage_id=client_udp_diagnostic_evidence.V1_COVERAGE_ID,
        client_udp_version=1,
        receipt_suffix="v1",
        reason=(
            "Rust and MFC advertised client UDP v1, emitted byte-identical direct "
            "v1 hash-only reasks and rank-only ACKs, then causally applied the same "
            "queue rank without complete-source or part-status fields."
        ),
        expected_transport_mode="plaintext",
        expected_should_crypt=None,
        raw_evidence_schema=client_udp_diagnostic_evidence.V1_RAW_EVIDENCE_SCHEMA,
        evidence_builder=(
            client_udp_diagnostic_evidence.build_client_udp_v1_diagnostic_evidence
        ),
        evidence_requirement=(
            client_udp_diagnostic_evidence.require_client_udp_v1_diagnostic_evidence
        ),
    )


def _build_client_udp_v3_registration(
    report_path: Path,
    *,
    output_root: Path,
    catalog_path: Path | None = None,
) -> dict[str, Any]:
    """Independently validates one immutable bilateral V3 campaign receipt."""

    return _build_client_udp_ack_registration(
        report_path,
        output_root=output_root,
        catalog_path=catalog_path,
        scenario="v3",
        campaign_schema="emulebb-build-tests.client-udp-v3-campaign.v1",
        evidence_schema=client_udp_diagnostic_evidence.V3_SCHEMA,
        coverage_id=client_udp_diagnostic_evidence.V3_COVERAGE_ID,
        client_udp_version=3,
        receipt_suffix="v3",
        reason=(
            "Rust and MFC advertised client UDP v3, emitted byte-identical direct "
            "v3 reasks and ACKs without v4 part-status fields, then causally "
            "applied the same queue rank without synthesizing part availability."
        ),
        expected_transport_mode="plaintext",
        expected_should_crypt=None,
        raw_evidence_schema=client_udp_diagnostic_evidence.V3_RAW_EVIDENCE_SCHEMA,
        evidence_builder=(
            client_udp_diagnostic_evidence.build_client_udp_v3_diagnostic_evidence
        ),
        evidence_requirement=(
            client_udp_diagnostic_evidence.require_client_udp_v3_diagnostic_evidence
        ),
    )


def _build_client_udp_v4_registration(
    report_path: Path,
    *,
    output_root: Path,
    catalog_path: Path | None = None,
) -> dict[str, Any]:
    """Independently validates one immutable bilateral V4 campaign receipt."""

    return _build_client_udp_ack_registration(
        report_path,
        output_root=output_root,
        catalog_path=catalog_path,
        scenario="v4",
        campaign_schema="emulebb-build-tests.client-udp-v4-campaign.v1",
        evidence_schema=client_udp_diagnostic_evidence.SCHEMA,
        coverage_id=client_udp_diagnostic_evidence.COVERAGE_ID,
        client_udp_version=4,
        receipt_suffix="v4",
        reason=(
            "Rust and MFC emitted byte-identical direct V4 reasks and ACKs, then "
            "applied the same queue-rank and complete-source state through causally "
            "ordered bilateral diagnostics."
        ),
        expected_transport_mode="plaintext",
        expected_should_crypt=None,
    )


def _build_client_udp_clear_registration(
    report_path: Path,
    *,
    output_root: Path,
    catalog_path: Path | None = None,
) -> dict[str, Any]:
    """Independently validates one immutable bilateral clear campaign receipt."""

    return _build_client_udp_ack_registration(
        report_path,
        output_root=output_root,
        catalog_path=catalog_path,
        scenario="clear",
        campaign_schema="emulebb-build-tests.client-udp-clear-campaign.v1",
        evidence_schema=client_udp_diagnostic_evidence.CLEAR_SCHEMA,
        coverage_id=client_udp_diagnostic_evidence.CLEAR_COVERAGE_ID,
        client_udp_version=4,
        receipt_suffix="clear",
        reason=(
            "Rust and MFC each selected the non-crypt client-UDP path, emitted the "
            "same clear OP_EMULEPROT reask and ACK bytes, and causally applied the "
            "same queue-rank and complete-source state."
        ),
        expected_transport_mode="plaintext",
        expected_should_crypt=False,
        raw_evidence_schema=client_udp_diagnostic_evidence.CLEAR_RAW_EVIDENCE_SCHEMA,
        evidence_builder=(
            client_udp_diagnostic_evidence.build_client_udp_clear_diagnostic_evidence
        ),
        evidence_requirement=(
            client_udp_diagnostic_evidence.require_client_udp_clear_diagnostic_evidence
        ),
    )


def _build_client_udp_encrypted_registration(
    report_path: Path,
    *,
    output_root: Path,
    catalog_path: Path | None = None,
) -> dict[str, Any]:
    """Independently validates one immutable bilateral encrypted receipt."""

    return _build_client_udp_ack_registration(
        report_path,
        output_root=output_root,
        catalog_path=catalog_path,
        scenario="encrypted",
        campaign_schema="emulebb-build-tests.client-udp-encrypted-campaign.v1",
        evidence_schema=client_udp_diagnostic_evidence.ENCRYPTED_SCHEMA,
        coverage_id=client_udp_diagnostic_evidence.ENCRYPTED_COVERAGE_ID,
        client_udp_version=4,
        receipt_suffix="encrypted",
        reason=(
            "Rust and MFC each selected the crypt client-UDP path, exchanged "
            "stock eight-byte obfuscated envelopes around identical clear V4 "
            "reask and ACK frames, and causally applied the same queue state."
        ),
        expected_transport_mode="obfuscated",
        expected_should_crypt=True,
        raw_evidence_schema=(
            client_udp_diagnostic_evidence.ENCRYPTED_RAW_EVIDENCE_SCHEMA
        ),
        evidence_builder=(
            client_udp_diagnostic_evidence.build_client_udp_encrypted_diagnostic_evidence
        ),
        evidence_requirement=(
            client_udp_diagnostic_evidence.require_client_udp_encrypted_diagnostic_evidence
        ),
    )


def _build_client_udp_queue_full_registration(
    report_path: Path,
    *,
    output_root: Path,
    catalog_path: Path | None = None,
) -> dict[str, Any]:
    """Independently validates one immutable bilateral queue-full receipt."""

    resolved_output = output_root.resolve()
    resolved_report = report_path.resolve()
    if (
        not resolved_report.is_relative_to(resolved_output)
        or not resolved_report.is_file()
    ):
        raise ValueError(
            "report must be an existing file under EMULEBB_WORKSPACE_OUTPUT_ROOT"
        )
    relative_report = resolved_report.relative_to(resolved_output)
    if "latest" in relative_report.parts:
        raise ValueError(
            "report must use an immutable timestamped run path, not latest"
        )
    run_directory = resolved_report.parent
    stamp_match = RUN_DIRECTORY_PATTERN.match(run_directory.name)
    if stamp_match is None:
        raise ValueError("report parent must be a timestamped client-UDP run directory")

    report = _json_object_file(resolved_report, "client-UDP campaign report")
    coverage_id = client_udp_diagnostic_evidence.QUEUE_FULL_COVERAGE_ID
    if (
        report.get("schema") != "emulebb-build-tests.client-udp-queue-full-campaign.v1"
        or report.get("suite") != CLIENT_UDP_SUITE
        or report.get("scenario") != "queue-full"
        or report.get("clientUdpVersion") != 4
        or report.get("status") != "passed"
        or report.get("currentPhase") != "complete"
        or report.get("coverageId") != coverage_id
    ):
        raise ValueError("report is not a completed client-UDP queue-full campaign")

    network = _object(report.get("network"), "network")
    if (
        network.get("publicTraffic") is not False
        or network.get("transportMode") != "plaintext"
    ):
        raise ValueError(
            "client-UDP queue-full campaign must be local plaintext traffic"
        )

    fixture = _object(report.get("fixture"), "fixture")
    fixture_path = _path_within(fixture.get("path"), run_directory, "fixture.path")
    fixture_size = _positive_int(fixture.get("sizeBytes"), "fixture.sizeBytes")
    part_count = _positive_int(fixture.get("partCount"), "fixture.partCount")
    if fixture_path.stat().st_size != fixture_size or part_count != 1:
        raise ValueError(
            "client-UDP queue-full fixture is not the recorded one-part file"
        )

    evidence = _object(report.get("evidence"), "evidence")
    if (
        evidence.get("schema") != client_udp_diagnostic_evidence.QUEUE_FULL_SCHEMA
        or evidence.get("ok") is not True
        or evidence.get("failures") != []
        or evidence.get("partCount") != part_count
    ):
        raise ValueError("client-UDP queue-full evidence envelope is invalid")
    file_hash = _lower_hex(
        evidence.get("fileHash"), ED2K_HASH_PATTERN, "evidence.fileHash"
    )
    selected_catalog = (
        catalog_path.resolve()
        if catalog_path is not None
        else Path(__file__).resolve().parent.parent
        / "manifests"
        / "protocol-parity-catalog.json"
    )
    stock_authority = _client_udp_stock_authority(
        selected_catalog,
        coverage_id=coverage_id,
    )
    _require_exact_value(
        evidence.get("stockAuthority"), stock_authority, "evidence.stockAuthority"
    )
    evidence_layers = list(client_udp_diagnostic_evidence.EVIDENCE_LAYERS)
    _require_exact_value(
        evidence.get("coverageClaims"),
        {
            "eligibleCoverageIds": [coverage_id],
            "evidenceLayers": evidence_layers,
        },
        "evidence.coverageClaims",
    )

    clients = _object(evidence.get("clients"), "evidence.clients")
    if set(clients) != {"rust", "mfc"}:
        raise ValueError(
            "client-UDP queue-full evidence must contain exactly Rust and MFC"
        )
    validated = {
        client_id: _validate_client_udp_queue_full_client(
            client_id,
            clients[client_id],
            file_hash=file_hash,
            part_count=part_count,
        )
        for client_id in ("rust", "mfc")
    }
    comparison = {
        "requestBytesEqual": validated["rust"]["requestRawHex"]
        == validated["mfc"]["requestRawHex"],
        "queueFullBytesEqual": validated["rust"]["queueFullRawHex"]
        == validated["mfc"]["queueFullRawHex"],
        "applicationEqual": validated["rust"]["comparableApplication"]
        == validated["mfc"]["comparableApplication"],
        "bothApplied": True,
    }
    comparison["ok"] = all(comparison.values())
    _require_exact_value(evidence.get("comparison"), comparison, "evidence.comparison")
    if comparison["ok"] is not True:
        raise ValueError("client-UDP queue-full bilateral comparison is not exact")

    checks = _object(report.get("checks"), "checks")
    direction_checks = {
        "rust": _object(
            checks.get("rustRequesterMfcResponder"),
            "checks.rustRequesterMfcResponder",
        ),
        "mfc": _object(
            checks.get("mfcRequesterRustResponder"),
            "checks.mfcRequesterRustResponder",
        ),
    }
    for client_id, check in direction_checks.items():
        if check.get("fileHash") != file_hash:
            raise ValueError(f"{client_id} direction check has the wrong file hash")
        _require_exact_value(
            check.get("control"),
            validated[client_id]["control"],
            f"checks.{client_id}.control",
        )
        _require_exact_value(
            check.get("waiterRemoval"),
            validated[client_id]["waiterRemoval"],
            f"checks.{client_id}.waiterRemoval",
        )
        _require_exact_value(
            check.get("queuePressure"),
            validated[client_id]["queuePressure"],
            f"checks.{client_id}.queuePressure",
        )
        if check.get("applicationSequence") != validated[client_id]["appliedSequence"]:
            raise ValueError(f"{client_id} direction application sequence disagrees")

    rust_check = direction_checks["rust"]
    capacity = _object(rust_check.get("capacity"), "checks.rust.capacity")
    if (
        capacity.get("baseSlots") != 2
        or capacity.get("elasticSlots") != 0
        or capacity.get("effectiveSlotCap") != 2
        or capacity.get("activeSlots") != 2
    ):
        raise ValueError(
            "MFC responder upload slots were not deterministically occupied"
        )
    _validate_high_id_observation(
        rust_check.get("publication"),
        "checks.rust.publication",
        minimum_shared_files=1,
    )
    rust_high_id_clients = rust_check.get("rustHighIdClients")
    if not isinstance(rust_high_id_clients, list) or len(rust_high_id_clients) != 3:
        raise ValueError("Rust requester phase must observe three exact HighID clients")
    for index, observation in enumerate(rust_high_id_clients):
        _validate_high_id_observation(
            observation,
            f"checks.rust.rustHighIdClients[{index}]",
        )
    registration = _object(rust_check.get("registration"), "checks.rust.registration")
    _require_exact_value(
        registration,
        {
            "fileHash": file_hash,
            "sourceTcpEndpoint": validated["rust"]["sourceTcpEndpoint"],
            "sourceUdpEndpoint": validated["rust"]["sourceUdpEndpoint"],
            "sourceUserHash": validated["rust"]["sourceUserHash"],
            "sourceUdpVersion": 4,
        },
        "checks.rust.registration",
    )

    mfc_check = direction_checks["mfc"]
    _validate_high_id_observation(
        mfc_check.get("publication"),
        "checks.mfc.publication",
        minimum_shared_files=1,
    )
    _validate_high_id_observation(
        mfc_check.get("occupierHighIdClient"),
        "checks.mfc.occupierHighIdClient",
    )
    _validate_high_id_observation(
        mfc_check.get("mfcHighIdClient"),
        "checks.mfc.mfcHighIdClient",
    )
    occupied_slot = _object(mfc_check.get("occupiedSlot"), "checks.mfc.occupiedSlot")
    occupied_policy = _object(
        occupied_slot.get("policy"),
        "checks.mfc.occupiedSlot.policy",
    )
    if (
        occupied_slot.get("fileHash") != file_hash
        or _positive_int(
            occupied_slot.get("slotOpenedSequence"),
            "checks.mfc.occupiedSlot.slotOpenedSequence",
        )
        <= 0
        or occupied_policy.get("baseSlots") != 1
        or occupied_policy.get("elasticSlots") != 0
        or occupied_policy.get("effectiveSlotCap") != 1
    ):
        raise ValueError("Rust responder production upload slot was not occupied")
    queue_source = _object(mfc_check.get("queueSource"), "checks.mfc.queueSource")
    source_host, source_port = _canonical_ipv4_endpoint(
        validated["mfc"]["sourceTcpEndpoint"],
        "validated MFC source endpoint",
    )
    _positive_int(queue_source.get("queueRank"), "checks.mfc.queueSource.queueRank")
    _require_exact_value(
        {
            key: queue_source.get(key)
            for key in ("sourceIp", "sourceTcpPort", "sourceUserHash")
        },
        {
            "sourceIp": source_host,
            "sourceTcpPort": source_port,
            "sourceUserHash": validated["mfc"]["sourceUserHash"],
        },
        "checks.mfc.queueSource",
    )

    runner_revision, subjects = _client_udp_build_provenance(report)

    stamp = stamp_match.group("stamp").lower()
    receipt_id = f"rust-mfc-client-udp-queue-full-{stamp}"
    receipt = {
        "artifactLocator": f"output-root:{relative_report.as_posix()}",
        "artifactSha256": _file_sha256(resolved_report),
        "coverageIds": [coverage_id],
        "evidenceLayers": evidence_layers,
        "profileAuthority": PROFILE_AUTHORITY,
        "receiptId": receipt_id,
        "runnerPath": CLIENT_UDP_RUNNER_PATH,
        "runnerRevision": runner_revision,
        "subjects": subjects,
    }
    coverage_evidence = {
        "coverageId": coverage_id,
        "evidenceLayers": evidence_layers,
        "reason": (
            "Rust and MFC each produced and applied the same clear zero-payload "
            "queue-full reply after exact real-waiter removal and one causally "
            "consumed stock queue-pressure prerequisite."
        ),
        "receiptIds": [receipt_id],
        "verdict": "parity",
    }
    return {"coverageEvidence": [coverage_evidence], "evidenceReceipt": receipt}


def _build_client_udp_file_not_found_registration(
    report_path: Path,
    *,
    output_root: Path,
    catalog_path: Path | None = None,
) -> dict[str, Any]:
    """Independently validate one immutable bilateral file-not-found receipt."""

    resolved_output = output_root.resolve()
    resolved_report = report_path.resolve()
    if (
        not resolved_report.is_relative_to(resolved_output)
        or not resolved_report.is_file()
    ):
        raise ValueError(
            "report must be an existing file under EMULEBB_WORKSPACE_OUTPUT_ROOT"
        )
    relative_report = resolved_report.relative_to(resolved_output)
    if "latest" in relative_report.parts:
        raise ValueError(
            "report must use an immutable timestamped run path, not latest"
        )
    run_directory = resolved_report.parent
    stamp_match = RUN_DIRECTORY_PATTERN.match(run_directory.name)
    if stamp_match is None:
        raise ValueError("report parent must be a timestamped client-UDP run directory")

    report = _json_object_file(resolved_report, "client-UDP campaign report")
    coverage_id = client_udp_diagnostic_evidence.FILE_NOT_FOUND_COVERAGE_ID
    # Historical receipts used synchronous shared-directory replacement
    # and hash-addressed downloads. Never mix evidence across API generations.
    current = report.get("schema") == client_udp_diagnostic_evidence.FILE_NOT_FOUND_CAMPAIGN_SCHEMA
    diagnostics_schema = (
        client_udp_diagnostic_evidence.FILE_NOT_FOUND_SCHEMA
        if current else "emulebb-build-tests.client-udp-file-not-found-diagnostics.v1"
    )
    if (
        (not current and report.get("schema") != "emulebb-build-tests.client-udp-file-not-found-campaign.v1")
        or report.get("suite") != CLIENT_UDP_SUITE
        or report.get("scenario") != "file-not-found"
        or report.get("clientUdpVersion") != 4
        or report.get("status") != "passed"
        or report.get("currentPhase") != "complete"
        or report.get("coverageId") != coverage_id
    ):
        raise ValueError("report is not a completed client-UDP file-not-found campaign")

    network = _object(report.get("network"), "network")
    if (
        network.get("publicTraffic") is not False
        or network.get("transportMode") != "plaintext"
    ):
        raise ValueError(
            "client-UDP file-not-found campaign must be local plaintext traffic"
        )

    fixture = _object(report.get("fixture"), "fixture")
    fixture_path = _path_within(fixture.get("path"), run_directory, "fixture.path")
    fixture_size = _positive_int(fixture.get("sizeBytes"), "fixture.sizeBytes")
    part_count = _positive_int(fixture.get("partCount"), "fixture.partCount")
    if fixture_path.stat().st_size != fixture_size or part_count != 1:
        raise ValueError(
            "client-UDP file-not-found fixture is not the recorded one-part file"
        )

    evidence = _object(report.get("evidence"), "evidence")
    if (
        evidence.get("schema") != diagnostics_schema
        or evidence.get("ok") is not True
        or evidence.get("failures") != []
        or evidence.get("partCount") != part_count
    ):
        raise ValueError("client-UDP file-not-found evidence envelope is invalid")
    file_hash = _lower_hex(
        evidence.get("fileHash"), ED2K_HASH_PATTERN, "evidence.fileHash"
    )
    selected_catalog = (
        catalog_path.resolve()
        if catalog_path is not None
        else Path(__file__).resolve().parent.parent
        / "manifests"
        / "protocol-parity-catalog.json"
    )
    stock_authority = _client_udp_stock_authority(
        selected_catalog,
        coverage_id=coverage_id,
    )
    _require_exact_value(
        evidence.get("stockAuthority"), stock_authority, "evidence.stockAuthority"
    )
    evidence_layers = list(client_udp_diagnostic_evidence.EVIDENCE_LAYERS)
    _require_exact_value(
        evidence.get("coverageClaims"),
        {
            "eligibleCoverageIds": [coverage_id],
            "evidenceLayers": evidence_layers,
        },
        "evidence.coverageClaims",
    )

    clients = _object(evidence.get("clients"), "evidence.clients")
    if set(clients) != {"rust", "mfc"}:
        raise ValueError(
            "client-UDP file-not-found evidence must contain exactly Rust and MFC"
        )
    validated = {
        client_id: _validate_client_udp_file_not_found_client(
            client_id,
            clients[client_id],
            current=current,
            file_hash=file_hash,
            part_count=part_count,
        )
        for client_id in ("rust", "mfc")
    }
    comparison = {
        "requestBytesEqual": validated["rust"]["requestRawHex"]
        == validated["mfc"]["requestRawHex"],
        "fileNotFoundBytesEqual": validated["rust"]["fileNotFoundRawHex"]
        == validated["mfc"]["fileNotFoundRawHex"],
        "applicationEqual": validated["rust"]["comparableApplication"]
        == validated["mfc"]["comparableApplication"],
        "deadListEqual": validated["rust"]["deadList"] == validated["mfc"]["deadList"],
        "bothDropped": True,
    }
    comparison["ok"] = all(comparison.values())
    _require_exact_value(evidence.get("comparison"), comparison, "evidence.comparison")
    if comparison["ok"] is not True:
        raise ValueError("client-UDP file-not-found bilateral comparison is not exact")

    checks = _object(report.get("checks"), "checks")
    direction_checks = {
        "rust": _object(
            checks.get("rustRequesterMfcResponder"),
            "checks.rustRequesterMfcResponder",
        ),
        "mfc": _object(
            checks.get("mfcRequesterRustResponder"),
            "checks.mfcRequesterRustResponder",
        ),
    }
    for client_id, check in direction_checks.items():
        if check.get("fileHash") != file_hash:
            raise ValueError(f"{client_id} direction check has the wrong file hash")
        _require_exact_value(
            check.get("control"),
            validated[client_id]["control"],
            f"checks.{client_id}.control",
        )
        _require_exact_value(
            check.get("sharedWithdrawal"),
            validated[client_id]["sharedWithdrawal"],
            f"checks.{client_id}.sharedWithdrawal",
        )
        _require_exact_value(
            check.get("sourceAbsence"),
            validated[client_id]["sourceAbsence"],
            f"checks.{client_id}.sourceAbsence",
        )
        for check_field, validated_field in (
            ("applicationSequence", "appliedSequence"),
            ("deadListedSequence", "deadListedSequence"),
            ("droppedSequence", "droppedSequence"),
        ):
            if check.get(check_field) != validated[client_id][validated_field]:
                raise ValueError(f"{client_id} direction {check_field} disagrees")

        withdrawal = validated[client_id]["sharedWithdrawal"]
        withdrawn_fixture_path = Path(withdrawal["fixturePath"]).resolve()
        if withdrawn_fixture_path != fixture_path:
            raise ValueError(
                f"{client_id} direction withdrew a different shared fixture"
            )
        if withdrawal["method"] == "file-move":
            moved_to_path = Path(withdrawal["movedToPath"]).resolve()
            if (
                not moved_to_path.is_relative_to(run_directory)
                or moved_to_path.is_relative_to(fixture_path.parent)
                or moved_to_path.exists()
            ):
                raise ValueError(
                    f"{client_id} direction withdrawal path does not prove restoration"
                )

    rust_check = direction_checks["rust"]
    capacity = _object(rust_check.get("capacity"), "checks.rust.capacity")
    if (
        capacity.get("baseSlots") != 2
        or capacity.get("elasticSlots") != 0
        or capacity.get("effectiveSlotCap") != 2
        or capacity.get("activeSlots") != 2
    ):
        raise ValueError(
            "MFC responder upload slots were not deterministically occupied"
        )
    _validate_high_id_observation(
        rust_check.get("publication"),
        "checks.rust.publication",
        minimum_shared_files=1,
    )
    rust_high_id_clients = rust_check.get("rustHighIdClients")
    if not isinstance(rust_high_id_clients, list) or len(rust_high_id_clients) != 3:
        raise ValueError("Rust requester phase must observe three exact HighID clients")
    for index, observation in enumerate(rust_high_id_clients):
        _validate_high_id_observation(
            observation,
            f"checks.rust.rustHighIdClients[{index}]",
        )
    registration = _object(rust_check.get("registration"), "checks.rust.registration")
    _require_exact_value(
        registration,
        {
            "fileHash": file_hash,
            "sourceTcpEndpoint": validated["rust"]["sourceTcpEndpoint"],
            "sourceUdpEndpoint": validated["rust"]["sourceUdpEndpoint"],
            "sourceUserHash": validated["rust"]["sourceUserHash"],
            "sourceUdpVersion": 4,
        },
        "checks.rust.registration",
    )

    mfc_check = direction_checks["mfc"]
    _validate_high_id_observation(
        mfc_check.get("publication"),
        "checks.mfc.publication",
        minimum_shared_files=1,
    )
    _validate_high_id_observation(
        mfc_check.get("occupierHighIdClient"),
        "checks.mfc.occupierHighIdClient",
    )
    _validate_high_id_observation(
        mfc_check.get("mfcHighIdClient"),
        "checks.mfc.mfcHighIdClient",
    )
    occupied_slot = _object(mfc_check.get("occupiedSlot"), "checks.mfc.occupiedSlot")
    occupied_policy = _object(
        occupied_slot.get("policy"),
        "checks.mfc.occupiedSlot.policy",
    )
    if (
        occupied_slot.get("fileHash") != file_hash
        or _positive_int(
            occupied_slot.get("slotOpenedSequence"),
            "checks.mfc.occupiedSlot.slotOpenedSequence",
        )
        <= 0
        or occupied_policy.get("baseSlots") != 1
        or occupied_policy.get("elasticSlots") != 0
        or occupied_policy.get("effectiveSlotCap") != 1
    ):
        raise ValueError("Rust responder production upload slot was not occupied")
    queue_source = _object(mfc_check.get("queueSource"), "checks.mfc.queueSource")
    source_host, source_port = _canonical_ipv4_endpoint(
        validated["mfc"]["sourceTcpEndpoint"],
        "validated MFC source endpoint",
    )
    _positive_int(queue_source.get("queueRank"), "checks.mfc.queueSource.queueRank")
    _require_exact_value(
        {
            key: queue_source.get(key)
            for key in ("sourceIp", "sourceTcpPort", "sourceUserHash")
        },
        {
            "sourceIp": source_host,
            "sourceTcpPort": source_port,
            "sourceUserHash": validated["mfc"]["sourceUserHash"],
        },
        "checks.mfc.queueSource",
    )

    runner_revision, subjects = _client_udp_build_provenance(report)

    stamp = stamp_match.group("stamp").lower()
    receipt_id = f"rust-mfc-client-udp-file-not-found-{stamp}"
    receipt = {
        "artifactLocator": f"output-root:{relative_report.as_posix()}",
        "artifactSha256": _file_sha256(resolved_report),
        "coverageIds": [coverage_id],
        "evidenceLayers": evidence_layers,
        "profileAuthority": PROFILE_AUTHORITY,
        "receiptId": receipt_id,
        "runnerPath": CLIENT_UDP_RUNNER_PATH,
        "runnerRevision": runner_revision,
        "subjects": subjects,
    }
    coverage_evidence = {
        "coverageId": coverage_id,
        "evidenceLayers": evidence_layers,
        "reason": (
            "Rust and MFC each produced the same clear zero-payload file-not-found "
            "reply after exact shared-hash withdrawal, then causally applied it, "
            "dead-listed the source for 2700 seconds, and removed the source."
        ),
        "receiptIds": [receipt_id],
        "verdict": "parity",
    }
    return {"coverageEvidence": [coverage_evidence], "evidenceReceipt": receipt}


def build_client_udp_registration(
    report_path: Path,
    *,
    scenario: str,
    output_root: Path,
    catalog_path: Path | None = None,
) -> dict[str, Any]:
    """Independently validates one explicit canonical client-UDP scenario."""

    if scenario == "v1":
        return _build_client_udp_v1_registration(
            report_path,
            output_root=output_root,
            catalog_path=catalog_path,
        )
    if scenario == "v2":
        return _build_client_udp_v2_registration(
            report_path,
            output_root=output_root,
            catalog_path=catalog_path,
        )
    if scenario == "v3":
        return _build_client_udp_v3_registration(
            report_path,
            output_root=output_root,
            catalog_path=catalog_path,
        )
    if scenario == "v4":
        return _build_client_udp_v4_registration(
            report_path,
            output_root=output_root,
            catalog_path=catalog_path,
        )
    if scenario == "clear":
        return _build_client_udp_clear_registration(
            report_path,
            output_root=output_root,
            catalog_path=catalog_path,
        )
    if scenario == "encrypted":
        return _build_client_udp_encrypted_registration(
            report_path,
            output_root=output_root,
            catalog_path=catalog_path,
        )
    if scenario == "queue-full":
        return _build_client_udp_queue_full_registration(
            report_path,
            output_root=output_root,
            catalog_path=catalog_path,
        )
    if scenario == "file-not-found":
        return _build_client_udp_file_not_found_registration(
            report_path,
            output_root=output_root,
            catalog_path=catalog_path,
        )
    raise ValueError(f"unsupported client-UDP scenario: {scenario!r}")


def _recheck_native_identity(
    report_path: Path, witness: dict[str, Any], network: dict[str, Any], checks: dict[str, Any],
) -> str:
    """Rebuild both verdicts and ordered file grants from one Rust process."""
    from emule_test_harness import secident_audit

    case = report_path.parent
    directory = _directory_within(str(case / "diagnostics" / "rust"), case, "native identity trace")
    pid = _positive_int(witness.get("processId"), "identity process")
    files = sorted(directory.glob("*.jsonl"))
    identities = [diag_event_runs.diag_segment_identity(path, client="rust") for path in files]
    if (
        not files or any(i is None or i[0] != pid for i in identities)
        or len({i[1] for i in identities}) != 1
        or [i[2] for i in identities] != list(range(len(files)))
        or any(path.resolve().parent != directory for path in files)
    ):
        raise ValueError("Identity check needs a single complete Rust process")

    def events():
        # Keep only one segment in memory, even when delivery itself is verbose.
        previous = 0
        for file, name in zip(files, identities):
            for row in diag_event_runs.load_diag_event_segment(file):
                if (
                    (row["processId"], row["runId"], row["segmentId"]) != name
                    or row["seq"] != previous + 1 or row["client"] != "rust"
                ):
                    raise ValueError("Missing or unrelated identity event")
                previous = row["seq"]
                yield row

    incoming = _object(witness.get("upload"), "upload proof")
    outgoing = _object(witness.get("download"), "download proof")
    hello = next((row for row in events() if row["seq"] == incoming.get("hello")), None)
    if not hello:
        raise ValueError("Missing the inbound native HELLO")
    remote = bytes.fromhex(hello["body"].get("payloadHex", ""))[1:17]
    if len(remote) != 16 or hashlib.sha256(remote).hexdigest() != witness.get("peerIdentitySha256"):
        raise ValueError("Unexpected native identity on the listener")
    port = _positive_int(_object(network.get("ports"), "ports").get("client2_tcp"), "native TCP port")
    for proof, upload in ((outgoing, False), (incoming, True)):
        actual = secident_audit.verified_native_transfer(
            events(), peer_hash=remote, peer_port=port, upload=upload, file_hash=proof["fileHash"],
            expected_ip=network["p2p_bind_interface_address"],
        )
        if actual != proof:
            raise ValueError("Identity proof differs from the matching trace")
    return secident_audit.verify_identity_result(witness, checks)


def _build_native_identity_registration(
    report: dict[str, Any], report_path: Path, relative_report: Path,
) -> dict[str, Any]:
    """The native implementation determines the covered negotiation variant."""
    location = relative_report.parent
    stamp = RUN_DIRECTORY_PATTERN.match(location.parent.name)
    if (location.parent.parent.name != "live-e2e-suite" or stamp is None or
            location.name not in {"native-ed2k-secure-ident-stock", "native-ed2k-secure-ident-amule"}):
        raise ValueError("Expected an isolated native SecureIdent run")
    stock = location.name.endswith("-stock")
    profiles = _object(report.get("profiles"), "profiles")
    native = _profile_by_client_key(profiles, "stock_emule" if stock else "amule")
    rust = _profile_by_client_key(profiles, "emulebb_rust")
    source = _object(native.get("availability"), "native availability")
    revision = _lower_hex(source.get("source_revision"), GIT_REVISION_PATTERN, "native source revision")
    if stock and revision != "c547b7cf2b6b59d971600111e425330ec8d2944d":
        raise ValueError("Unexpected frozen stock revision")
    checks = report["checks"]
    server = _object(_object(checks.get("server_build"), "server").get("source_build"), "server build")
    upstream = "https://github.com/andrey23127/ed2k-server.git"
    if (server.get("sourceUrl") != upstream or server.get("upstreamUrl") != upstream
            or server.get("upstreamTip") != server.get("sourceRevision")):
        raise ValueError("Expected the official eD2K server tip for this run")
    variant = _recheck_native_identity(
        report_path, _object(checks["native_secure_identity"], "native verification"),
        _object(report.get("network"), "network"), checks,
    )
    receipt = {
        "artifactLocator": f"output-root:{relative_report.as_posix()}",
        "artifactSha256": _file_sha256(report_path),
        "runnerPath": TRANSFER_RUNNER_PATH,
        "runnerRevision": _lower_hex(report.get("runner_revision"), GIT_REVISION_PATTERN, "runner revision"),
        "subjects": [
            {
                "authorityId": "rust-product",
                "executableSha256": _lower_hex(rust.get("app_sha256"), SHA256_PATTERN, "Rust binary"),
                "sourceRevision": _lower_hex(rust.get("source_revision"), GIT_REVISION_PATTERN, "Rust revision"),
            },
            {
                "authorityId": "stock-instrumented" if stock else "amule",
                "executableSha256": _lower_hex(native.get("app_sha256"), SHA256_PATTERN, "native binary"),
                "sourceRevision": revision,
            },
            {
                "authorityId": "ed2k-server-dependency",
                "executableSha256": _lower_hex(server.get("sha256"), SHA256_PATTERN, "server binary"),
                "sourceRevision": _lower_hex(server.get("sourceRevision"), GIT_REVISION_PATTERN, "server source"),
            },
        ],
    }
    if not stock:
        return {"independentComparison": receipt, "variant": variant}
    coverage = "ident." + variant
    layers = ["codec-transcript", "deterministic-state-machine", "local-cross-client"]
    name = f"rust-stock-identity-{variant}-{stamp.group('stamp').lower()}"
    receipt.update(coverageIds=[coverage], evidenceLayers=layers, profileAuthority=PROFILE_AUTHORITY, receiptId=name)
    return {
        "coverageEvidence": [{
            "coverageId": coverage, "evidenceLayers": layers, "verdict": "parity", "receiptIds": [name],
            "reason": (
                "Rust verified stock on an outbound file transfer and verified its returning signature "
                "without requesting the key again. The reverse upload received credit and delivered the requested file."
            ),
        }],
        "evidenceReceipt": receipt,
    }


def _build_native_slot_recycle_registration(
    report: dict[str, Any], report_path: Path, relative_report: Path,
) -> dict[str, Any]:
    witnesses = _object(report["checks"]["native_download_slot_recycle"], "native slot recycle witnesses")
    profiles = _object(report.get("profiles"), "profiles")
    layers = ["codec-transcript", "deterministic-state-machine", "local-cross-client"]
    expected_suffix = [
        {"direction": "to-downloader", "opcode": 0x55},
        {"direction": "from-downloader", "marker": 0xE3, "opcode": 0x47},
        {"direction": "to-downloader", "sentRange": [0, 10_240]},
        {"direction": "to-downloader", "opcode": 0x57},
        {"direction": "to-downloader", "opcode": 0x5C, "rank": 7},
        {"direction": "to-downloader", "marker": 0xC5, "opcode": 0x97},
        {"direction": "from-downloader", "marker": 0xC5, "opcode": 0x98},
        {"direction": "to-downloader", "opcode": 0x55},
        {"direction": "from-downloader", "marker": 0xE3, "opcode": 0x47},
        {"direction": "to-downloader", "sentRange": [10_240, 32_768]},
    ]
    subjects = []
    for witness_key, client_key, authority, variant in (
        ("rust", "emulebb_rust", "rust-product", 1),
        ("stock_emule", "stock_emule", "stock-instrumented", 2),
    ):
        witness = _object(witnesses.get(witness_key), f"{witness_key} recycle witness")
        delivered = _object(witness.get("delivery"), f"{witness_key} delivery")
        trace = witness.get("trace")
        expected_file_hash, expected_sha256 = native_slot_recycle.fixture_identity(variant)
        if (
            not isinstance(trace, list)
            or trace[-len(expected_suffix):] != expected_suffix
            or witness.get("firstRange") != [0, 32_768]
            or witness.get("regrantedRange") != [10_240, 32_768]
            or witness.get("fileHash") != expected_file_hash
            or delivered.get("size") != 32_768
            or delivered.get("sha256") != expected_sha256
        ):
            raise ValueError(f"{witness_key} did not prove the exact same-socket recycle sequence")
        profile = _profile_by_client_key(profiles, client_key)
        revision = profile.get("source_revision")
        if authority == "stock-instrumented":
            revision = _object(profile.get("availability"), "stock profile availability").get("source_revision")
            if revision != "c547b7cf2b6b59d971600111e425330ec8d2944d":
                raise ValueError("Slot recycle witness requires the frozen stock runtime")
        subjects.append({
            "authorityId": authority,
            "executableSha256": _lower_hex(profile.get("app_sha256"), SHA256_PATTERN, "executable SHA-256"),
            "sourceRevision": _lower_hex(revision, GIT_REVISION_PATTERN, "source revision"),
        })
    stamp = next((match.group("stamp").lower() for part in relative_report.parts
                  if (match := RUN_DIRECTORY_PATTERN.match(part))), None)
    if stamp is None:
        raise ValueError("Slot recycle receipt must be in a timestamped native run")
    coverage = "download.slot-recycle-regrant"
    receipt_id = f"rust-stock-download-slot-recycle-{stamp}"
    return {
        "coverageEvidence": [{
            "coverageId": coverage,
            "evidenceLayers": layers,
            "reason": "Rust and frozen stock each preserved the prefix and completed via a same-socket regrant.",
            "receiptIds": [receipt_id],
            "verdict": "parity",
        }],
        "evidenceReceipt": {
            "artifactLocator": f"output-root:{relative_report.as_posix()}",
            "artifactSha256": _file_sha256(report_path),
            "coverageIds": [coverage],
            "evidenceLayers": layers,
            "profileAuthority": PROFILE_AUTHORITY,
            "receiptId": receipt_id,
            "runnerPath": TRANSFER_RUNNER_PATH,
            "runnerRevision": _lower_hex(report.get("runner_revision"), GIT_REVISION_PATTERN, "runner revision"),
            "subjects": subjects,
        },
    }


def _build_native_legacy_offer_registration(
    report: dict[str, Any], report_path: Path, relative_report: Path,
) -> dict[str, Any]:
    """Recheck both exact packet budgets and the official server's independent index."""
    checks = report["checks"]
    witness = _object(checks.get("legacy_offer_budget"), "classic offer witness")
    network = _object(report.get("network"), "network")
    ports = _object(network.get("ports"), "ports")
    endpoint = f"{network.get('ed2k_server_address')}:{_positive_int(ports.get('ed2k_tcp'), 'server TCP port')}"
    _canonical_ipv4_endpoint(endpoint, "classic server")
    counts = legacy_offer_evidence.validate_epochs(witness.get("publicationPackets"), endpoint, 2)
    catalog_count = legacy_offer_evidence.CATALOG_FILES
    limit = legacy_offer_evidence.SOFT_LIMIT
    server = _object(report.get("ed2k_server"), "server")
    limits = _object(server.get("limits"), "server limits")
    if (limits.get("offerfiles_v1") is not False or limits.get("soft_limit_files") != limit
            or witness.get("advertisedSoftLimit") != limit or witness.get("catalogFiles") != catalog_count
            or witness.get("quietSecondsPerConnection") != legacy_offer_evidence.QUIET_SECONDS):
        raise ValueError("Classic offer budget requires the known soft limit and quiet control")
    for phase, expected in (("initial", counts[:2]), ("reconnected", counts)):
        state = _object(witness.get(phase), phase)
        if state.get("serverIndexedFiles") != limit or state.get("cumulativePacketCounts") != expected:
            raise ValueError(f"Classic offer {phase} count disagrees with the wire or server")
    if _object(checks.get("client1_server_client"), "server client").get("shared_files") != limit:
        raise ValueError("Server must retain the exact classic offer budget")
    profile = _profile_by_client_key(_object(report.get("profiles"), "profiles"), "emulebb_rust")
    server_build = _object(checks.get("server_build"), "server build")
    source = _object(server_build.get("source_build"), "server source")
    official = "https://github.com/andrey23127/ed2k-server.git"
    if (source.get("sourceUrl") != official or source.get("upstreamUrl") != official
            or source.get("upstreamTip") != source.get("sourceRevision")):
        raise ValueError("Classic offer witness needs the official ed2k-server tip selected for the run")
    directory = relative_report.parent
    if directory.name == "native-ed2k-legacy-offers" and directory.parent.parent.name == "live-e2e-suite":
        directory = directory.parent
    match = RUN_DIRECTORY_PATTERN.match(directory.name)
    if not match:
        raise ValueError("Classic offer receipt requires a timestamped deterministic run")
    coverage = "server.offer.legacy-soft-budget"
    layers = ["codec-transcript", "deterministic-state-machine"]
    receipt_id = f"rust-ed2k-server-legacy-offers-{match.group('stamp').lower()}"
    return {
        "coverageEvidence": [{
            "coverageId": coverage,
            "evidenceLayers": layers,
            "reason": "Both classic sessions sent 200 then 150 distinct offers, stopped at 350 and stayed quiet.",
            "receiptIds": [receipt_id],
            "verdict": "parity",
        }],
        "evidenceReceipt": {
            "artifactLocator": f"output-root:{relative_report.as_posix()}",
            "artifactSha256": _file_sha256(report_path),
            "coverageIds": [coverage],
            "evidenceLayers": layers,
            "profileAuthority": PROFILE_AUTHORITY,
            "receiptId": receipt_id,
            "runnerPath": TRANSFER_RUNNER_PATH,
            "runnerRevision": _lower_hex(report.get("runner_revision"), GIT_REVISION_PATTERN, "runner revision"),
            "subjects": [
                {
                    "authorityId": "rust-product",
                    "executableSha256": _lower_hex(profile.get("app_sha256"), SHA256_PATTERN, "Rust binary"),
                    "sourceRevision": _lower_hex(profile.get("source_revision"), GIT_REVISION_PATTERN, "Rust source"),
                },
                {
                    "authorityId": "ed2k-server-dependency",
                    "executableSha256": _lower_hex(source.get("sha256"), SHA256_PATTERN, "server binary"),
                    "sourceRevision": _lower_hex(source.get("sourceRevision"), GIT_REVISION_PATTERN, "server source"),
                },
            ],
        },
    }


def build_transfer_registration(
    report_path: Path, *, output_root: Path
) -> dict[str, Any]:
    """Validate one immutable deterministic report and its scoped subjects."""

    resolved_output = output_root.resolve()
    resolved_report = report_path.resolve()
    if (
        not resolved_report.is_relative_to(resolved_output)
        or not resolved_report.is_file()
    ):
        raise ValueError(
            "report must be an existing file under EMULEBB_WORKSPACE_OUTPUT_ROOT"
        )
    relative_report = resolved_report.relative_to(resolved_output)
    if "latest" in relative_report.parts:
        raise ValueError(
            "report must use an immutable timestamped run path, not latest"
        )
    report = json.loads(resolved_report.read_text(encoding="utf-8"))
    if not isinstance(report, dict):
        raise ValueError("report must be a JSON object")
    if report.get("suite") != TRANSFER_SUITE or report.get("status") != "passed":
        raise ValueError(
            "report must be a passed deterministic-two-client-transfer receipt"
        )
    if isinstance(report.get("checks"), dict) and "native_secure_identity" in report["checks"]:
        if {"legacy_offer_budget", "native_download_slot_recycle"}.intersection(report["checks"]):
            raise ValueError("A SecureIdent receipt must describe just one scenario")
        return _build_native_identity_registration(report, resolved_report, relative_report)
    if isinstance(report.get("checks"), dict) and "native_download_slot_recycle" in report["checks"]:
        if "legacy_offer_budget" in report["checks"]:
            raise ValueError("A slot recycle receipt cannot claim a classic offer scenario")
        return _build_native_slot_recycle_registration(report, resolved_report, relative_report)
    if isinstance(report.get("checks"), dict) and "legacy_offer_budget" in report["checks"]:
        return _build_native_legacy_offer_registration(report, resolved_report, relative_report)
    run_directory = resolved_report.parent
    stamp_match = RUN_DIRECTORY_PATTERN.match(run_directory.name)
    if (
        stamp_match is None
        and report.get("transfer_scenario") == BUDDY_CALLBACK_SCENARIO
        and run_directory.name == "native-ed2k-buddy-callback"
        and run_directory.parent.parent.name == "live-e2e-suite"
    ):
        stamp_match = RUN_DIRECTORY_PATTERN.match(run_directory.parent.name)
    if stamp_match is None:
        raise ValueError(
            "report parent must be a timestamped deterministic transfer run directory"
        )
    runner_revision = _lower_hex(
        report.get("runner_revision"), GIT_REVISION_PATTERN, "runner_revision"
    )

    diagnostics = _object(report.get("diagnostics"), "diagnostics")
    transfer_diagnostic_evidence.require_transfer_diagnostic_evidence(diagnostics)
    claims = _object(diagnostics.get("coverageClaims"), "diagnostics.coverageClaims")
    claim_ids = claims.get("eligibleCoverageIds")
    expected_ids = sorted(
        [
            *_derived_transfer_coverage_ids(diagnostics),
            *_derived_server_login_coverage_ids(report, diagnostics),
            *_derived_server_search_coverage_ids(report, diagnostics),
            *_derived_server_source_coverage_ids(
                report,
                diagnostics,
                run_directory=run_directory,
            ),
            *_derived_server_udp_source_coverage_ids(
                report,
                diagnostics,
                run_directory=run_directory,
            ),
            *_derived_server_tcp_metadata_coverage_ids(report, diagnostics),
            *_derived_server_udp_metadata_coverage_ids(
                report,
                diagnostics,
                run_directory=run_directory,
            ),
            *_derived_server_callback_coverage_ids(
                report,
                diagnostics,
                run_directory=run_directory,
            ),
            *_derived_direct_callback_coverage_ids(
                report,
                diagnostics,
                run_directory=run_directory,
            ),
            *_derived_buddy_callback_coverage_ids(
                report,
                diagnostics,
                run_directory=run_directory,
            ),
            *_derived_relayed_reask_coverage_ids(
                report,
                diagnostics,
                run_directory=run_directory,
            ),
        ]
    )
    if not isinstance(claim_ids, list) or any(
        not isinstance(coverage_id, str) for coverage_id in claim_ids
    ):
        raise ValueError("diagnostic coverage claims are not a string list")
    if claim_ids != sorted(set(claim_ids)):
        raise ValueError(
            "diagnostic coverage claims are not a sorted unique string list"
        )
    overclaims = sorted(set(claim_ids) - set(expected_ids))
    if overclaims:
        raise ValueError(
            "diagnostic coverage claims exceed the decisive wire evidence: "
            f"{overclaims}"
        )
    expected_layers = list(transfer_diagnostic_evidence.EVIDENCE_LAYERS)
    if claims.get("evidenceLayers") != expected_layers:
        raise ValueError(
            "diagnostic coverage claims do not declare the canonical evidence layers"
        )

    fixture = _object(report.get("fixture"), "fixture")
    fixture_size = _positive_int(fixture.get("size"), "fixture.size")
    fixture_sha256 = _lower_hex(fixture.get("sha256"), SHA256_PATTERN, "fixture.sha256")
    fixture_path = _path_within(fixture.get("path"), run_directory, "fixture.path")
    if (
        fixture_path.stat().st_size != fixture_size
        or _file_sha256(fixture_path) != fixture_sha256
    ):
        raise ValueError("fixture bytes do not match the receipt")

    if "peer.startup.metadata-recovery" in expected_ids:
        if report.get("transfer_scenario") != "hash-only-metadata-recovery":
            raise ValueError(
                "metadata recovery evidence requires the hash-only transfer scenario"
            )
        stimulus = _object(
            _object(report.get("checks"), "checks").get("client1_transfer_stimulus"),
            "checks.client1_transfer_stimulus",
        )
        if stimulus.get("mode") != "hash-only-direct-source-link-with-profile-identity":
            raise ValueError(
                "metadata recovery evidence requires an identity-bearing hash-only stimulus"
            )
        input_metadata = _object(
            stimulus.get("inputMetadata"), "stimulus.inputMetadata"
        )
        authority_metadata = _object(
            stimulus.get("authorityMetadata"), "stimulus.authorityMetadata"
        )
        if (
            input_metadata.get("name") != diagnostics.get("fileHash")
            or input_metadata.get("size") != 0
            or str(input_metadata.get("hash") or "").lower()
            != diagnostics.get("fileHash")
        ):
            raise ValueError(
                "metadata recovery stimulus contains source filename or size metadata"
            )
        if (
            authority_metadata.get("name") != fixture.get("name")
            or authority_metadata.get("size") != fixture_size
            or str(authority_metadata.get("hash") or "").lower()
            != diagnostics.get("fileHash")
        ):
            raise ValueError(
                "metadata recovery authority metadata does not match the fixture"
            )

    checks = _object(report.get("checks"), "checks")
    completed = _object(
        checks.get("client1_transfer_completed_file"),
        "checks.client1_transfer_completed_file",
    )
    delivery = _object(completed.get("delivery"), "completed transfer delivery")
    if (
        completed.get("state") != "completed"
        or completed.get("payloadVerified") is not True
        or completed.get("delivered_file_size") != fixture_size
        or delivery.get("state") != "delivered"
    ):
        raise ValueError("completed transfer does not contain the full fixture")
    if str(completed.get("hash") or "").lower() != diagnostics.get("fileHash"):
        raise ValueError("completed transfer hash does not match diagnostics")
    delivered_path = _path_within(
        delivery.get("path"), run_directory, "completed delivery.path"
    )
    if (
        delivered_path.stat().st_size != fixture_size
        or _file_sha256(delivered_path) != fixture_sha256
    ):
        raise ValueError("delivered file bytes do not match the fixture")

    profiles = _object(report.get("profiles"), "profiles")
    rust = _profile_by_client_key(profiles, "emulebb_rust")
    mfc = _profile_by_client_key(profiles, "mfc_oracle")
    mfc_availability = _object(mfc.get("availability"), "MFC profile availability")
    subjects = [
        {
            "authorityId": "mfc-oracle",
            "executableSha256": _lower_hex(
                mfc.get("app_sha256"), SHA256_PATTERN, "MFC executable SHA-256"
            ),
            "sourceRevision": _lower_hex(
                mfc_availability.get("source_revision"),
                GIT_REVISION_PATTERN,
                "MFC source revision",
            ),
        },
        {
            "authorityId": "rust-product",
            "executableSha256": _lower_hex(
                rust.get("app_sha256"), SHA256_PATTERN, "Rust executable SHA-256"
            ),
            "sourceRevision": _lower_hex(
                rust.get("source_revision"),
                GIT_REVISION_PATTERN,
                "Rust source revision",
            ),
        },
    ]
    stamp = stamp_match.group("stamp").lower()
    receipt_id = f"rust-mfc-transfer-{stamp}"
    receipt = {
        "artifactLocator": f"output-root:{relative_report.as_posix()}",
        "artifactSha256": _file_sha256(resolved_report),
        "coverageIds": expected_ids,
        "evidenceLayers": expected_layers,
        "profileAuthority": PROFILE_AUTHORITY,
        "receiptId": receipt_id,
        "runnerPath": TRANSFER_RUNNER_PATH,
        "runnerRevision": runner_revision,
        "subjects": subjects,
    }
    coverage_evidence = [
        {
            "coverageId": coverage_id,
            "evidenceLayers": expected_layers,
            "reason": _coverage_reason(coverage_id, diagnostics),
            "receiptIds": [receipt_id],
            "verdict": "parity",
        }
        for coverage_id in expected_ids
    ]
    return {"coverageEvidence": coverage_evidence, "evidenceReceipt": receipt}


def _kad_native_transcript(
    events: list[dict[str, Any]], witness: dict[str, Any], *, enabled: bool, profile_id: str,
) -> None:
    """Rebuild the joins from the saved packets, including the post-proof referral."""
    from emule_test_harness import native_kad_interop as interop

    if not events or events[0].get("seq") != 1:
        raise ValueError("Missing beginning of the Kad diagnostic run")
    packets = [r for r in events if r["event"] == "packet"]
    indexed = {r["seq"]: r for r in packets}
    login = [r for r in packets if r["family"] == "ed2k_tcp" and r["body"].get("opcodeName") == "OP_LOGINREQUEST"]
    if len(login) != 1 or login[0]["body"].get("direction") != "send":
        raise ValueError("Expected a single outgoing server login")
    tags = ed2k_wire.decode_login_request(bytes.fromhex(login[0]["body"]["payloadHex"]))["tags"]
    flags = [tag["value"] for tag in tags if tag["name"] == ed2k_wire.CT_SERVER_FLAGS]
    if len(flags) != 1 or bool(flags[0] & ed2k_wire.SRVCAP_SUPPORTCRYPT) != enabled:
        raise ValueError("Unexpected eD2K obfuscation advertisement")

    clear = _object(witness.get("clear"), "v5 control")
    fw = _object(witness.get("firewall"), "firewall proof")
    hello = _object(witness.get("hello"), "native HELLO")
    order = [
        clear.get("bootstrap"), clear.get("v5Contact"), clear.get("v5Lookup"), clear.get("v5Reply"),
        fw.get("tcpRequest"), fw.get("udpProof"), fw.get("openVerdict"), hello.get("request"), hello.get("reply"),
    ]
    if any(type(i) is not int or i <= 0 for i in order) or order != sorted(set(order)):
        raise ValueError("Kad evidence is incomplete or out of order")
    if any(i not in indexed for i in order if i != fw["openVerdict"]):
        raise ValueError("Missing Kad evidence packet")

    legacy = indexed[clear["bootstrap"]]["keys"]["peer"]
    _require_exact_value(interop.clear_evidence(packets, legacy), clear, "v5 control")
    request = indexed[fw["tcpRequest"]]
    udp = indexed[fw["udpProof"]]
    tcp_ip, tcp_port = _canonical_ipv4_endpoint(request["keys"]["peer"], "tester TCP")
    udp_ip, udp_port = _canonical_ipv4_endpoint(udp["keys"]["peer"], "tester UDP")
    if tcp_ip != udp_ip or request["body"].get("flow") != "udp_firewall_check":
        raise ValueError("Unrelated Kad tester endpoints or TCP flow")
    expected_id = hashlib.sha256(f"{profile_id}-kad-helper".encode()).digest()[:16]
    peer = interop.NativeKadPeer(tcp_ip, tcp_port, udp_port, expected_id)
    port = int.from_bytes(bytes.fromhex(request["body"]["payloadHex"])[:2], "little")
    if not port:
        raise ValueError("Missing local UDP port")
    _require_exact_value(interop.firewall_evidence(events, peer, port), fw, "firewall proof")

    # A new bootstrap introduces the helper only after the unsolicited proof.
    interval = [r for r in events if fw["openVerdict"] < r["seq"] < hello["request"]]
    probes = [
        r for r in interval if r["family"] == "kad_udp" and r["keys"].get("peer") == legacy
        and r["body"].get("opcodeName") == "KADEMLIA2_BOOTSTRAP_REQ" and r["body"].get("outcome") == "send_succeeded"
    ]
    introductions = [
        r for r in interval if r["family"] == "kad_udp" and r["keys"].get("peer") == legacy
        and r["body"].get("opcodeName") == "KADEMLIA2_BOOTSTRAP_RES" and r["body"].get("outcome") == "accepted"
    ]
    advertised = bytes.fromhex(indexed[clear["v5Contact"]]["body"]["decodedHex"])
    referral = (
        advertised[:21] + b"\x01\0" + expected_id + ipaddress.IPv4Address(udp_ip).packed[::-1]
        + udp_port.to_bytes(2, "little") + tcp_port.to_bytes(2, "little") + b"\x09"
    )
    if (
        len(probes) != 1 or len(introductions) != 1 or probes[0]["seq"] >= introductions[0]["seq"]
        or probes[0]["body"].get("requestId") is None
        or probes[0]["body"]["requestId"] != introductions[0]["body"].get("requestId")
        or any(r["body"].get("rawObfuscated") is not False for r in probes + introductions)
        or bytes.fromhex(probes[0]["body"]["decodedHex"]) != b"\xe4\x01"
        or bytes.fromhex(introductions[0]["body"]["decodedHex"]) != referral
        or introductions[0]["body"].get("trackedRequestOpcode") != "KADEMLIA2_BOOTSTRAP_REQ"
        or not any(
            r["seq"] > introductions[0]["seq"] and r["family"] == "kad_event"
            and r["body"].get("milestone") == "bootstrap_contact_added" and r["keys"].get("peer") == peer.udp
            for r in interval
        )
    ):
        raise ValueError("Missing post-verdict referral and route admission")
    _require_exact_value(interop.hello_evidence(packets, peer, fw["openVerdict"]), hello, "HELLO")
    sent, received = (indexed[hello[key]]["body"] for key in ("request", "reply"))
    if (
        hello.get("origin") != "send" or hello.get("outbound") != "node_id"
        or hello.get("inbound") != "receiver_verify_key"
        or received.get("trackedRequestOpcode") != "KADEMLIA2_HELLO_REQ"
        or not bytes.fromhex(sent["decodedHex"]).startswith(b"\xe4\x11")
        or not bytes.fromhex(received["decodedHex"]).startswith(b"\xe4\x19")
    ):
        raise ValueError("Unmatched E4 NodeID request and receiver-key response")


_KAD_CLAIMS = {
    "kad.crypto.node-id": "Rust sent a NodeID HELLO to frozen stock with both eD2K settings. Stock answered that request.",
    "kad.crypto.receiver-key": "Both stock HELLO replies verified the receiver key and matched the admitted endpoint and ID.",
    "kad.flow.firewall": "The exact fresh tester answered each TCP request by keyed UDP on the advertised port before the open verdict.",
    "kad.frame.e4": "Rust admitted the referred contact and exchanged E4 HELLO frames with the matching stock peer.",
}


def _kad_case_files(run: Path, name: str, key: str) -> tuple[Path, Path, dict[str, Any]]:
    case = _directory_within(str(run / name), run, name)
    report = _path_within(str(case / "local-kad-mixed-client-swarm-result.json"), case, "Kad report")
    data = _json_object_file(report, "Kad report")
    if (
        data.get("status") != "passed" or data.get("suite") != "local-kad-mixed-client-swarm"
        or data.get("network_class") != "local-live-stack"
    ):
        raise ValueError("Expected a passed local Kad case")
    return case, report, _object(_object(data.get("checks"), "checks").get(key), name)


def _kad_native_case(run: Path, client: str, enabled: bool) -> dict[str, Any]:
    """Read one terminal LAN report and verify a single contiguous process trace."""
    name = f"native-kad-verify-{client}-{'enabled' if enabled else 'disabled'}"
    case, report, result = _kad_case_files(run, name, "nativeFirewall")
    proof = _object(result.get("nativePeer"), "native peer")
    oracle = _object(proof.get("oracle"), "native oracle")
    identifier = "stock_emule" if client == "stock" else "amule"
    if (
        result.get("verdict") != "independent-keyed"
        or _positive_int(result.get("distinctPongReporters"), "PONG reporters") < 2
        or proof.get("ed2kObfuscation") is not enabled
        or proof.get("refusedPreferredTransport") is not enabled
        or _object(proof.get("cleanup"), "native teardown").get("ok") is not True
        or oracle.get("key") != identifier or oracle.get("available") is not True
        or not oracle.get("profile_id")
    ):
        raise ValueError(f"Unexpected native peer, setting or verdict in {name}")
    log_path = _path_within(str(case / "rust-native-firewall.out"), case, "Rust Kad log")
    log = log_path.read_text(encoding="utf-8")
    if (
        "isolated diagnostics disabled optional public STUN probes" not in log
        or "Kad UDP firewall check completed from" not in log
        or "Kad UDP firewall check round produced no verdict" in log
    ):
        raise ValueError("Missing isolated Kad success or conflicting result")
    files = sorted((case / "diagnostics" / "rust").glob("*.jsonl"))
    identities = [diag_event_runs.diag_segment_identity(path, client="rust") for path in files]
    if (
        not files or any(item is None or not path.resolve().is_relative_to(case) for path, item in zip(files, identities))
        or len({item[:2] for item in identities}) != 1
        or [item[2] for item in identities] != list(range(len(files)))
    ):
        raise ValueError("Expected one complete Rust process trace")
    pid, run_id, _ = identities[0]
    snapshot = diag_event_runs.load_exact_diag_run_snapshot(files, client="rust", process_id=pid, run_id=run_id)
    _kad_native_transcript(list(snapshot.records), proof, enabled=enabled, profile_id=oracle["profile_id"])
    return _kad_receipt(run, report, client, result, proof, oracle)


def _kad_replay_case(run: Path, client: str, route: int) -> dict[str, Any]:
    """Only Rust supplies the record. The downloader has no other source or server result."""
    from emule_test_harness import native_kad_source_replay as replay

    selector = "stock" if client == "stock" else "source"
    name = f"native-kad-{selector}-replay-{'direct' if route == 1 else 'buddy'}"
    case, report, result = _kad_case_files(run, name, "sourceReplay")
    source = replay.Source(**_object(result.get("fixture"), "fixture"))
    proof = _object(result.get("transfer"), "native source transfer")
    oracle = _object(proof.get("identity"), "independent reader")
    expected = "stock_emule" if client == "stock" else "amule"
    if (
        route != source.route or oracle.get("key") != expected or oracle.get("available") is not True
        or result.get("publishedOnce") is not True or result.get("historicalTagsReplayed") is not True
        or result.get("publisherEndpoint") != [source.host, source.tcp]
        or _object(proof.get("cleanup"), "reader teardown").get("ok") is not True
    ):
        raise ValueError("Expected the assigned source, route and native reader")
    digest = _lower_hex(result.get("sourceReplySha256"), SHA256_PATTERN, "restored source result")
    _lower_hex(result.get("canonicalSavedTagsSha256"), SHA256_PATTERN, "canonical source tags")
    if digest != result.get("beforeRestartSha256"):
        raise ValueError("Source reply changed after restart")
    pids = result.get("cleanShutdownPids")
    if not isinstance(pids, list) or len(pids) != 2:
        raise ValueError("Expected publication and recovery processes")
    traces = []
    for phase, pid in zip(("publication", "recovery"), pids):
        directory = _directory_within(str(case / "diagnostics" / phase), case, phase)
        log = _path_within(str(case / f"rust-index-{phase}.out"), case, "index log")
        if "isolated diagnostics disabled optional public STUN probes" not in log.read_text(encoding="utf-8"):
            raise ValueError("Missing public STUN isolation")
        traces.append(replay.read_index_trace(directory, _positive_int(pid, phase)))
    if traces[0][0]["runId"] == traces[1][0]["runId"]:
        raise ValueError("Expected a fresh process after shutdown")
    reader = proof.get("readerKadEndpoint")
    if not isinstance(reader, str) or reader.partition(":")[0] in {source.host, source.relay_ip, source.decoy_ip}:
        raise ValueError("Expected a separate native reader")
    history = replay.source_history(*traces, reader, source, digest)
    if result.get("history") != history:
        raise ValueError("Source trace and reported lookup differ")
    replay.verify_transfer(proof, source)
    return _kad_receipt(run, report, client, result, proof, oracle)


def _kad_receipt(
    run: Path, report: Path, client: str, result: dict, proof: dict, oracle: dict,
) -> dict[str, Any]:
    return {
        "artifactLocator": f"output-root:reports/live-e2e-suite/{run.name}/{report.parent.name}/{report.name}",
        "artifactSha256": _file_sha256(report),
        "runnerRevision": _lower_hex(result.get("runnerRevision"), GIT_REVISION_PATTERN, "runner revision"),
        "subjects": [
            {
                "authorityId": "rust-product",
                "sourceRevision": _lower_hex(result.get("sourceRevision"), GIT_REVISION_PATTERN, "Rust revision"),
                "executableSha256": _lower_hex(result.get("rustExecutableSha256"), SHA256_PATTERN, "Rust binary"),
            },
            {
                "authorityId": "stock-instrumented" if client == "stock" else "amule",
                "sourceRevision": _lower_hex(oracle.get("source_revision"), GIT_REVISION_PATTERN, "oracle revision"),
                "executableSha256": _lower_hex(proof.get("executableSha256"), SHA256_PATTERN, "oracle binary"),
            },
        ],
    }


def build_kad_registration(run: Path, *, output_root: Path, source_replay: bool = False) -> dict[str, Any]:
    """Register only frozen stock claims, requiring the independent aMule comparison too."""
    root = output_root.resolve()
    if "latest" in run.parts:
        raise ValueError("Expected an immutable Kad run")
    run = _directory_within(str(run), root, "Kad LAN run")
    stamp = RUN_DIRECTORY_PATTERN.match(run.name)
    if run.parent != root / "reports" / "live-e2e-suite" or stamp is None:
        raise ValueError("Expected an immutable Kad LAN run under reports/live-e2e-suite")
    if source_replay:
        stock = [_kad_replay_case(run, "stock", route) for route in (1, 3)]
        independent = [_kad_replay_case(run, "amule", route) for route in (1, 3)]
        labels = ("source-direct", "source-buddy")
        claims = {
            "kad.flow.search": (
                "Stock requested the exact target and size from a restarted Rust index. "
                "Each matched reply led to the expected direct or Buddy route and a verified native download."
            ),
        }
    else:
        labels = ("disabled", "enabled")
        claims = _KAD_CLAIMS
        stock = [_kad_native_case(run, "stock", enabled) for enabled in (False, True)]
        independent = [_kad_native_case(run, "amule", enabled) for enabled in (False, True)]
    cases = stock + independent
    if (
        stock[0]["subjects"][1]["sourceRevision"] != "c547b7cf2b6b59d971600111e425330ec8d2944d"
        or any(case["runnerRevision"] != stock[0]["runnerRevision"] for case in cases)
        or any(case["subjects"][0] != stock[0]["subjects"][0] for case in cases)
        or stock[0]["subjects"] != stock[1]["subjects"] or independent[0]["subjects"] != independent[1]["subjects"]
        or len({case["artifactSha256"] for case in cases}) != len(cases)
    ):
        raise ValueError("Expected distinct reports on one Rust, stock, aMule and runner build set")
    layers = ["codec-transcript", "deterministic-state-machine", "local-cross-client"]
    for case, mode in zip(stock, labels):
        case.update({
            "coverageIds": sorted(claims),
            "evidenceLayers": layers,
            "profileAuthority": PROFILE_AUTHORITY,
            "receiptId": f"rust-stock-kad-{mode}-{stamp.group('stamp').lower()}",
            "runnerPath": "scripts/local-kad-mixed-client-swarm.py",
        })
    return {
        "coverageEvidence": [
            {
                "coverageId": name, "evidenceLayers": layers, "reason": reason,
                "receiptIds": sorted(case["receiptId"] for case in stock), "verdict": "parity",
            }
            for name, reason in claims.items()
        ],
        "evidenceReceipts": stock,
        "independentComparisons": independent,
    }


def run_kad_registration_cli(argv: list[str] | None = None) -> int:
    """Print registration rows without modifying either the evidence or the catalog."""
    parser = argparse.ArgumentParser(description="Recheck native Kad firewall, HELLO or source-replay receipts.")
    parser.add_argument("--source-replay", action="store_true", help="Verify the two restored source routes")
    parser.add_argument("--run", type=Path, required=True)
    args = parser.parse_args(argv)
    inherited = os.environ.get("EMULEBB_WORKSPACE_OUTPUT_ROOT")
    if not inherited:
        parser.error("EMULEBB_WORKSPACE_OUTPUT_ROOT is required")
    registration = build_kad_registration(args.run, output_root=Path(inherited), source_replay=args.source_replay)
    print(json.dumps(registration, indent=2, sort_keys=True))
    return 0


def run_transfer_registration_cli(argv: list[str] | None = None) -> int:
    """Validates a local receipt and prints deterministic catalog registration JSON."""

    parser = argparse.ArgumentParser(
        description="Build protocol catalog rows from one immutable deterministic transfer receipt."
    )
    parser.add_argument("--report", type=Path, required=True)
    parser.add_argument("--output-root", type=Path)
    args = parser.parse_args(argv)
    output_root = args.output_root
    if output_root is None:
        inherited = os.environ.get("EMULEBB_WORKSPACE_OUTPUT_ROOT")
        if not inherited:
            parser.error("EMULEBB_WORKSPACE_OUTPUT_ROOT is required")
        output_root = Path(inherited)
    registration = build_transfer_registration(args.report, output_root=output_root)
    print(json.dumps(registration, indent=2, sort_keys=True))
    return 0


def run_client_udp_registration_cli(argv: list[str] | None = None) -> int:
    """Validates one bilateral client-UDP receipt and prints its registration."""

    parser = argparse.ArgumentParser(
        description="Build protocol catalog rows from one client-UDP campaign receipt."
    )
    parser.add_argument(
        "--scenario",
        choices=[
            "v1",
            "v2",
            "v3",
            "v4",
            "clear",
            "encrypted",
            "queue-full",
            "file-not-found",
        ],
        required=True,
    )
    parser.add_argument("--report", type=Path, required=True)
    parser.add_argument("--output-root", type=Path)
    parser.add_argument("--catalog", type=Path)
    args = parser.parse_args(argv)
    output_root = args.output_root
    if output_root is None:
        inherited = os.environ.get("EMULEBB_WORKSPACE_OUTPUT_ROOT")
        if not inherited:
            parser.error("EMULEBB_WORKSPACE_OUTPUT_ROOT is required")
        output_root = Path(inherited)
    registration = build_client_udp_registration(
        args.report,
        scenario=args.scenario,
        output_root=output_root,
        catalog_path=args.catalog,
    )
    print(json.dumps(registration, indent=2, sort_keys=True))
    return 0
