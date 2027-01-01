"""Deterministic two-client eD2K transfer through the workspace ED2K server."""

from __future__ import annotations

import argparse
import itertools
import ipaddress
import json
import os
import random
import re
import socket
import struct
import subprocess
import sys
import time
import urllib.error
import urllib.parse
from contextlib import ExitStack
from dataclasses import dataclass, replace
from datetime import datetime
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from emule_test_harness import ed2k_server  # noqa: E402
from emule_test_harness import ed2k_file_observer  # noqa: E402
from emule_test_harness import ed2k_protocol_cases  # noqa: E402
from emule_test_harness import ed2k_wire  # noqa: E402
from emule_test_harness import amule_client  # noqa: E402
from emule_test_harness import buddy_callback_diagnostic_evidence  # noqa: E402
from emule_test_harness import buddy_callback_probe  # noqa: E402
from emule_test_harness import converged_live_wire  # noqa: E402
from emule_test_harness.diag_event_diff import ed2k_tcp_packet_view, ed2k_tcp_packet_views  # noqa: E402
from emule_test_harness import direct_callback_diagnostic_evidence  # noqa: E402
from emule_test_harness import direct_callback_probe  # noqa: E402
from emule_test_harness import docker_ed2k_source_publisher  # noqa: E402
from emule_test_harness import kad_nodes  # noqa: E402
from emule_test_harness import legacy_offer_evidence  # noqa: E402
from emule_test_harness import mfc_known_met  # noqa: E402
from emule_test_harness import mfc_profile_import  # noqa: E402
from emule_test_harness import relayed_reask_diagnostic_evidence  # noqa: E402
from emule_test_harness import relayed_reask_probe  # noqa: E402
from emule_test_harness import rust_client  # noqa: E402
from emule_test_harness import rust_local_ed2k  # noqa: E402
from emule_test_harness import rust_upload_soak  # noqa: E402
from emule_test_harness import rust_metadata  # noqa: E402
from emule_test_harness import server_login_diagnostic_evidence  # noqa: E402
from emule_test_harness import server_callback_diagnostic_evidence  # noqa: E402
from emule_test_harness.server_failure_accounting import ANSI_ESCAPE_RE  # noqa: E402
from emule_test_harness import server_search_diagnostic_evidence  # noqa: E402
from emule_test_harness import server_source_diagnostic_evidence  # noqa: E402
from emule_test_harness import server_tcp_metadata_diagnostic_evidence  # noqa: E402
from emule_test_harness import server_udp_metadata_diagnostic_evidence  # noqa: E402
from emule_test_harness import server_udp_source_diagnostic_evidence  # noqa: E402
from emule_test_harness import scripted_ed2k_udp_source  # noqa: E402
from emule_test_harness import transfer_diagnostic_evidence  # noqa: E402
from emule_test_harness import duplicate_block_evidence  # noqa: E402
from emule_test_harness.ini import read_ini_text  # noqa: E402
from emule_test_harness.lan_ip_pool import LanIpPool  # noqa: E402
from emule_test_harness import native_queued_grant  # noqa: E402
from emule_test_harness import native_windows_network  # noqa: E402
from emule_test_harness import windows_processes  # noqa: E402
from emule_test_harness.paths import get_workspace_output_root  # noqa: E402
from emule_test_harness.workspace_layout import resolve_selected_workspace_repo  # noqa: E402
from emule_test_harness.multi_client import (  # noqa: E402
    CLIENT_IDENTITIES,
    STOCK_EMULE_LOG_FILENAME,
    ClientAvailability,
    git_head_revision,
    resolve_amule_client,
    resolve_mfc_oracle_client,
    resolve_stock_emule_client,
)
from emule_test_harness.script_modules import load_script_module  # noqa: E402


harness_cli_common = load_script_module("harness_cli_common", "harness-cli-common.py")
live_common = load_script_module(
    "emule_live_profile_common", "emule-live-profile-common.py", desktop_owner=__name__,
)
rest_smoke = load_script_module("rest_api_smoke", "rest-api-smoke.py", desktop_owner=__name__)

SUITE_NAME = "deterministic-two-client-transfer"
API_KEY = "deterministic-two-client-transfer-key"
DEFAULT_FIXTURE_SIZE_BYTES = 132 * 1024 * 1024
DEFAULT_SERVER_PROTOCOL_FIXTURE_SIZE_BYTES = 10 * 1024 * 1024
WIRE_IDENTITY_NICKNAME = "https://emulebb.org"
LEGACY_OFFER_CATALOG_COUNT = legacy_offer_evidence.CATALOG_FILES
LEGACY_OFFER_SOFT_LIMIT = legacy_offer_evidence.SOFT_LIMIT
LEGACY_OFFER_QUIET_SECONDS = legacy_offer_evidence.QUIET_SECONDS
UNLIMITED_OFFER_CATALOG_COUNT = 201
UNLIMITED_OFFER_DEADLINE_SECONDS = 70.0
NATIVE_BROWSE_MEDIA = "00000_000_browse alpha.mp3"
NATIVE_BROWSE_MAX_BUCKETS = 271
NATIVE_BROWSE_FILES_PER_BUCKET = 369
NATIVE_BROWSE_READY_SECONDS = 900
NATIVE_BROWSE_CATALOG_TIMEOUT_SECONDS = 180
DETERMINISTIC_BANDWIDTH_LIMIT_KIB = 262144
DETERMINISTIC_BANDWIDTH_CAPACITY_KIB = 327680
DETERMINISTIC_MAX_UPLOAD_CLIENTS = 32
ED2K_LOCAL_PORT_MIN = 20000
ED2K_LOCAL_PORT_MAX = 49151
ED2K_HASH_PATTERN = re.compile(r"^[0-9a-fA-F]{32}$")
SHARED_FILES_ROUTE = "/api/v1/shared-files"
CLIENT01 = CLIENT_IDENTITIES["emulebb_rust"]
FULL_METADATA_LINK = "full-metadata-link"
HASH_ONLY_METADATA_RECOVERY = "hash-only-metadata-recovery"
SERVER_LOGIN_REQUEST = "server-login-request"
SERVER_CALLBACK_REPLY = "server-callback-reply"
NATIVE_SX2_CALLBACK = "native-sx2-callback"
NATIVE_SERVER_SIZE_BOUNDARY = "native-server-size-boundary"
NATIVE_SMART_ID = "native-smart-id"
NATIVE_PEER_LISTENER = "native-peer-listener"
NATIVE_SX2_FIXTURE_SIZE_BYTES = 10 * 1024 * 1024
DIRECT_CALLBACK = "direct-callback"
BUDDY_CALLBACK = "buddy-callback"
RELAYED_REASK = "relayed-reask"
RELAYED_REASK_HIGH_ID_NETWORK = "192.0.2.0/24"
AMULE_BROWSE_HIGH_ID_NETWORK = "198.51.100.0/24"
RELAYED_REASK_HIGH_ID_FIRST_OCTET4 = 241
RELAYED_REASK_HIGH_ID_LAST_OCTET4 = 250
SERVER_KEYWORD_SEARCH = "server-keyword-search"
SERVER_ADVANCED_SEARCH = "server-advanced-search"
SERVER_TCP_SOURCE = "server-tcp-source"
SERVER_TCP_METADATA = "server-tcp-metadata"
SERVER_UDP_METADATA = "server-udp-metadata"
SERVER_UDP_SOURCE_V1 = "server-udp-source-v1"
SERVER_UDP_SOURCE_V2 = "server-udp-source-v2"
SERVER_UDP_SOURCE_VERSIONS = {
    SERVER_UDP_SOURCE_V1: 1,
    SERVER_UDP_SOURCE_V2: 2,
}
SERVER_METADATA_SEED_NAME = "seed-before-server-ident"
SERVER_METADATA_SEED_DESCRIPTION = "seed metadata before server reply"
SERVER_IDENT_NAME = "emulebb-local-e2e"
SERVER_IDENT_DESCRIPTION = "Workspace deterministic eMuleBB live E2E server"
SERVER_SEARCH_QUERY = "deterministicparitysearch"
SERVER_SEARCH_FILE_HASH = bytes.fromhex("00112233445566778899AABBCCDDEEFF")
SERVER_SEARCH_FILE_NAME = "deterministicparitysearch-result.bin"
SERVER_SEARCH_FILE_SIZE = 12_345
SERVER_SEARCH_VARIANTS = {
    SERVER_KEYWORD_SEARCH: server_search_diagnostic_evidence.KEYWORD_VARIANT,
    SERVER_ADVANCED_SEARCH: server_search_diagnostic_evidence.ADVANCED_VARIANT,
}
SERVER_SEARCH_CRITERIA = {
    SERVER_KEYWORD_SEARCH: ed2k_wire.ServerSearchCriteria(),
    SERVER_ADVANCED_SEARCH: ed2k_wire.ServerSearchCriteria(
        min_size_bytes=SERVER_SEARCH_FILE_SIZE,
        max_size_bytes=SERVER_SEARCH_FILE_SIZE,
    ),
}
SERVER_SEARCH_PUBLISHER_HASH = bytes.fromhex("102132435465768798A9BACBDCEDFE0F")
SERVER_SEARCH_PUBLISHER_NICK = "emulebb-harness-search-publisher"
SERVER_SOURCE_FILE_HASH = bytes.fromhex("22334455667788990011AABBCCDDEEFF")
SERVER_SOURCE_FILE_NAME = "deterministic-server-source.bin"
SERVER_SOURCE_FILE_SIZE = 67_890
SERVER_SOURCE_PUBLISHER_HASH = bytes.fromhex("32547698BADCFE1021436587A9CBED0F")
SERVER_SOURCE_PUBLISHER_NICK = "emulebb-harness-source-publisher"
SERVER_CALLBACK_REQUESTER_HASH = bytes.fromhex("426486A8CAEC0E20426486A8CAEC6E00")
SERVER_CALLBACK_REQUESTER_NICK = "emulebb-harness-callback-requester"
SERVER_CALLBACK_CONNECT_TIMEOUT_SECONDS = 20.0
SERVER_CALLBACK_FILE_HASH = bytes.fromhex("33445566778899001122AABBCCDDEEFF")
SERVER_CALLBACK_FILE_NAME = "deterministic-server-callback.bin"
SERVER_CALLBACK_FILE_SIZE = 23_456
RELAYED_REASK_FILE_HASH = bytes.fromhex("44556677889900112233AABBCCDDEEFF")
RELAYED_REASK_FILE_NAME = "deterministic-relayed-reask.bin"
RELAYED_REASK_FILE_SIZE = 34_567
RELAYED_REASK_SOURCE_USER_HASH = bytes.fromhex("527496B8DAFC1E30527496B8DAFC7E10")
RELAYED_REASK_BUDDY_ID = bytes.fromhex("6385A7C9EB0D2F416385A7C9EB0D8F21")
RELAYED_REASK_QUEUE_RANK = 37
BUDDY_CALLBACK_FILE_HASH = bytes.fromhex("557799BBDDFF1133557799BBDDFFB133")
BUDDY_CALLBACK_BUDDY_USER_HASH = bytes.fromhex("6486A8CAEC0E20426486A8CAEC0E7E10")
BUDDY_CALLBACK_BUDDY_ID = bytes.fromhex("7597B9DBFD1F31537597B9DBFD1F9131")
BUDDY_CALLBACK_REQUESTER_USER_HASH = bytes.fromhex("86A8CAEC0E20426486A8CAEC0E20A242")
BUDDY_CALLBACK_BUDDY_CLIENT_ID = 7
BUDDY_CALLBACK_TARGET_PEER_HELLO_CLIENT_ID = 0
SERVER_UDP_METADATA_FILE_HASH = bytes.fromhex("11223344556677889900AABBCCDDEEFF")
SERVER_UDP_METADATA_FILE_NAME = "deterministic-udp-metadata-file.bin"
SERVER_UDP_METADATA_FILE_SIZE = 54_321
SERVER_UDP_METADATA_PUBLISHER_HASH = bytes.fromhex("21436587A9CBED0F1032547698BADCFE")
SERVER_UDP_METADATA_PUBLISHER_NICK = "emulebb-harness-udp-metadata-publisher"
TRANSFER_SCENARIOS = (
    FULL_METADATA_LINK,
    HASH_ONLY_METADATA_RECOVERY,
    SERVER_LOGIN_REQUEST,
    SERVER_CALLBACK_REPLY,
    NATIVE_SX2_CALLBACK,
    NATIVE_SERVER_SIZE_BOUNDARY,
    NATIVE_SMART_ID,
    NATIVE_PEER_LISTENER,
    DIRECT_CALLBACK,
    BUDDY_CALLBACK,
    RELAYED_REASK,
    SERVER_KEYWORD_SEARCH,
    SERVER_ADVANCED_SEARCH,
    SERVER_TCP_SOURCE,
    SERVER_TCP_METADATA,
    SERVER_UDP_METADATA,
    SERVER_UDP_SOURCE_V1,
    SERVER_UDP_SOURCE_V2,
)

SERVER_MET_HEADER = 0xE0
TAGTYPE_STRING = 0x02
TAGTYPE_UINT32 = 0x03
ST_SERVERNAME = 0x01
ST_DESCRIPTION = 0x0B
ST_PREFERENCE = 0x0E
ST_UDPFLAGS = 0x92
SERVER_PRIORITY_NORMAL = 0
SERVER_PRIORITY_HIGH = 1
SERVER_PRIORITY_LOW = 2


class TransferCompletionTimeout(RuntimeError):
    """Raised when client1 never materializes the expected completed file."""

    def __init__(self, observations: list[dict[str, object]]) -> None:
        super().__init__("Timed out waiting for completed deterministic transfer file.")
        self.observations = observations


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    """Parses the standalone deterministic transfer suite arguments."""

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--app-root")
    parser.add_argument("--app-exe")
    parser.add_argument("--client2-app-exe")
    parser.add_argument(
        "--client2-identity",
        choices=["mfc_oracle", "stock_emule", "amule"],
        default="mfc_oracle",
    )
    parser.add_argument(
        "--protocol-case",
        choices=tuple(ed2k_protocol_cases.PROTOCOL_CASE_MAP),
        help="Required authoritative transport case for the MFC diagnostics oracle.",
    )
    parser.add_argument(
        "--transfer-scenario",
        choices=TRANSFER_SCENARIOS,
        default=FULL_METADATA_LINK,
        help="Deterministic transfer-input state to prove.",
    )
    parser.add_argument("--client2-control-exe")
    parser.add_argument("--amule-revision", help="Official aMule revision selected for this run.")
    parser.add_argument("--profile-seed-dir")
    parser.add_argument("--artifacts-dir")
    parser.add_argument("--keep-artifacts", action="store_true")
    parser.add_argument(
        "--configuration", choices=["Debug", "Release"], default="Release"
    )
    parser.add_argument("--api-key", default=API_KEY)
    parser.add_argument("--lan-bind-addr", required=True)
    parser.add_argument(
        "--p2p-bind-interface-name",
        default="",
        help="Optional non-loopback interface for an explicitly routed campaign.",
    )
    parser.add_argument(
        "--p2p-bind-interface-address",
        help="Optional unicast IPv4 P2P bind; deterministic local campaigns default to 127.0.0.1.",
    )
    parser.add_argument(
        "--ed2k-server-connect-address",
        help="Optional Windows-reachable server IPv4; the managed WSL server defaults to 127.0.0.1.",
    )
    parser.add_argument("--rest-ready-timeout-seconds", type=float, default=60.0)
    parser.add_argument("--server-connect-timeout-seconds", type=float, default=120.0)
    parser.add_argument("--link-export-timeout-seconds", type=float, default=180.0)
    parser.add_argument("--server-publish-timeout-seconds", type=float, default=180.0)
    parser.add_argument("--source-withdraw-timeout-seconds", type=float, default=30.0)
    parser.add_argument(
        "--transfer-completion-timeout-seconds", type=float, default=900.0
    )
    parser.add_argument("--fixture-size-bytes", type=int)
    parser.add_argument("--verify-source-lifecycle", action="store_true")
    parser.add_argument("--verify-peer-browse", action="store_true")
    parser.add_argument("--verify-disconnected-peer-browse", action="store_true")
    parser.add_argument("--verify-automatic-peer-browse", action="store_true")
    parser.add_argument("--verify-native-identity", action="store_true")
    parser.add_argument("--verify-queued-grant", action="store_true")
    parser.add_argument("--verify-native-id-change", choices=("control", "high"),
                        help="Keep the native upload queue alive while a scripted peer changes ID")
    parser.add_argument("--verify-native-sx2-clock", action="store_true")
    parser.add_argument("--verify-native-late-file", action="store_true")
    parser.add_argument("--verify-duplicate-blocks", action="store_true")
    parser.add_argument("--verify-native-large-file-status", action="store_true")
    parser.add_argument("--verify-native-partial-threshold", action="store_true")
    parser.add_argument("--verify-download-slot-recycle", action="store_true")
    parser.add_argument("--native-browse-buckets", type=int, default=0)
    parser.add_argument("--native-reverse-browse-buckets", type=int, default=0)
    parser.add_argument("--verify-offerfiles-v1-stock-fallback", action="store_true")
    parser.add_argument("--verify-legacy-offer-budget", action="store_true")
    parser.add_argument("--verify-unlimited-offers", action="store_true")
    parser.add_argument("--verify-delayed-offers", action="store_true")
    parser.add_argument("--verify-search-phrases", action="store_true")
    parser.add_argument("--verify-rust-wire-identity", choices=("emulebbRust", "stockEmule072a"))
    parser.add_argument("--ed2k-server-repo")
    parser.add_argument("--ed2k-server-exe")
    args = parser.parse_args(argv)
    if args.fixture_size_bytes is None:
        args.fixture_size_bytes = (
            NATIVE_SX2_FIXTURE_SIZE_BYTES if args.transfer_scenario == NATIVE_SX2_CALLBACK
            else DEFAULT_SERVER_PROTOCOL_FIXTURE_SIZE_BYTES
            if args.transfer_scenario
            in {
                SERVER_LOGIN_REQUEST,
                SERVER_CALLBACK_REPLY,
                DIRECT_CALLBACK,
                BUDDY_CALLBACK,
                RELAYED_REASK,
                *SERVER_SEARCH_VARIANTS,
                SERVER_TCP_SOURCE,
                SERVER_TCP_METADATA,
                SERVER_UDP_METADATA,
                *SERVER_UDP_SOURCE_VERSIONS,
            }
            else DEFAULT_FIXTURE_SIZE_BYTES
        )
    return args


def historical_server_allowed(args: argparse.Namespace) -> bool:
    """Only explicit stock comparisons can opt into an archived upstream server."""
    return (
        args.client2_identity == "stock_emule"
        and not args.verify_unlimited_offers and not args.verify_search_phrases and not args.verify_delayed_offers
        and not args.verify_native_identity and not args.verify_queued_grant and not args.verify_native_id_change
        and not args.verify_native_sx2_clock
        and not args.verify_native_late_file
    )


def validate_args(args: argparse.Namespace) -> None:
    """Rejects unsupported deterministic transfer evidence combinations."""

    if args.verify_native_id_change and (
        args.client2_identity not in {"stock_emule", "amule"} or args.transfer_scenario != FULL_METADATA_LINK
        or args.fixture_size_bytes != 256 * 1024 or args.ed2k_server_repo or args.ed2k_server_connect_address
        or args.p2p_bind_interface_name or args.p2p_bind_interface_address
        or any(value for name, value in vars(args).items()
               if name.startswith("verify_") and name != "verify_native_id_change")
    ):
        raise ValueError("ID change requires one isolated stock or aMule queue with a 256 KiB fixture")

    if args.verify_native_sx2_clock and (
        args.client2_identity != "stock_emule" or args.transfer_scenario != FULL_METADATA_LINK
        or args.fixture_size_bytes != 256 * 1024 or args.ed2k_server_repo or args.ed2k_server_connect_address
        or args.p2p_bind_interface_name or args.p2p_bind_interface_address
        or any(value for name, value in vars(args).items()
               if name.startswith("verify_") and name != "verify_native_sx2_clock")
    ):
        raise ValueError("SX2 clock requires an isolated stock transfer with two 256 KiB fixtures")

    if args.verify_native_late_file and (
        args.client2_identity not in {"stock_emule", "amule"} or args.transfer_scenario != FULL_METADATA_LINK
        or args.fixture_size_bytes != 2 * 1024 * 1024 or args.ed2k_server_repo or args.ed2k_server_connect_address
        or args.p2p_bind_interface_name or args.p2p_bind_interface_address
        or any(value for name, value in vars(args).items()
               if name.startswith("verify_") and name != "verify_native_late_file")
    ):
        raise ValueError("Late file requires an isolated stock or aMule transfer with two 2 MiB fixtures")

    if args.verify_delayed_offers and (
        args.client2_identity != "stock_emule" or args.transfer_scenario != FULL_METADATA_LINK
        or args.ed2k_server_repo or args.ed2k_server_connect_address
        or any(value for name, value in vars(args).items()
               if name.startswith("verify_") and name != "verify_delayed_offers")
    ):
        raise ValueError("Delayed offers require the current managed server and an isolated publishing session.")

    if args.verify_duplicate_blocks and (
        args.client2_identity != "mfc_oracle" or args.protocol_case != "plain-server-plain-clients"
        or args.transfer_scenario != FULL_METADATA_LINK or args.verify_source_lifecycle
        or args.fixture_size_bytes < duplicate_block_evidence.FOLLOW_UP[1]
        or args.p2p_bind_interface_name or args.p2p_bind_interface_address or args.ed2k_server_connect_address
    ):
        raise ValueError("Duplicate blocks need an isolated full-link plaintext MFC case with a second part")

    if args.verify_queued_grant and (
        args.client2_identity not in {"stock_emule", "amule"} or args.transfer_scenario != FULL_METADATA_LINK
        or args.verify_legacy_offer_budget or args.verify_download_slot_recycle or args.verify_rust_wire_identity
        or args.verify_search_phrases or args.verify_unlimited_offers or args.verify_offerfiles_v1_stock_fallback
        or args.verify_native_partial_threshold or args.verify_native_large_file_status or args.verify_native_identity
        or args.verify_peer_browse or args.verify_source_lifecycle or args.fixture_size_bytes != 256 * 1024
    ):
        raise ValueError("Queued grant needs one fresh 256 KiB stock or aMule transfer")

    if args.verify_native_identity and (
        args.client2_identity not in {"stock_emule", "amule"} or args.transfer_scenario != FULL_METADATA_LINK
        or args.verify_legacy_offer_budget or args.verify_download_slot_recycle or args.verify_rust_wire_identity
        or args.verify_search_phrases or args.verify_unlimited_offers or args.verify_offerfiles_v1_stock_fallback
        or args.verify_native_partial_threshold or args.verify_native_large_file_status
        or args.verify_peer_browse or args.verify_source_lifecycle or args.fixture_size_bytes != 2 * 1024 * 1024
    ):
        raise ValueError("Native identity needs one fresh 2 MiB stock or aMule transfer")

    if args.verify_rust_wire_identity and (
        args.client2_identity != "stock_emule"
        or args.transfer_scenario != FULL_METADATA_LINK
        or args.ed2k_server_exe is None
        or args.verify_legacy_offer_budget
    ):
        raise ValueError("Rust wire identity proof requires a stock full-link transfer with an explicit local server.")

    if args.verify_search_phrases and (
        args.verify_unlimited_offers or args.verify_legacy_offer_budget or args.verify_offerfiles_v1_stock_fallback
        or args.verify_rust_wire_identity or args.transfer_scenario != FULL_METADATA_LINK
        or args.client2_identity != "stock_emule"
    ):
        raise ValueError("Phrase searches require a separate stock full-link session and the current server.")

    if args.verify_unlimited_offers and (
        args.verify_legacy_offer_budget or args.verify_offerfiles_v1_stock_fallback
        or args.verify_rust_wire_identity or args.transfer_scenario != FULL_METADATA_LINK
        or args.client2_identity != "stock_emule"
    ):
        raise ValueError("Unlimited offers require a separate stock full-link session with v1 disabled.")

    if args.verify_legacy_offer_budget and (
        args.verify_offerfiles_v1_stock_fallback
        or args.transfer_scenario != FULL_METADATA_LINK
    ):
        raise ValueError("The legacy offer budget requires a full-link session with OFFERFILES v1 disabled.")

    if args.verify_download_slot_recycle and args.client2_identity != "stock_emule":
        raise ValueError("Download slot recycle comparison requires the stock eMule adapter")

    if args.transfer_scenario in {NATIVE_SX2_CALLBACK, NATIVE_SERVER_SIZE_BOUNDARY, NATIVE_SMART_ID, NATIVE_PEER_LISTENER} and (
        args.client2_identity not in {"stock_emule", "amule"} or args.verify_source_lifecycle
    ):
        raise ValueError("The selected native protocol case requires a separate stock eMule or aMule profile.")

    if args.transfer_scenario in {NATIVE_SMART_ID, NATIVE_PEER_LISTENER} and (
        args.p2p_bind_interface_name or args.p2p_bind_interface_address or args.ed2k_server_connect_address
        or args.ed2k_server_exe or args.ed2k_server_repo
    ):
        raise ValueError("The native fixture owns the isolated test address and scripted server endpoints.")

    browse_bucket_counts = (args.native_browse_buckets, args.native_reverse_browse_buckets)
    if args.verify_disconnected_peer_browse and (not args.verify_peer_browse or any(browse_bucket_counts)):
        raise ValueError("Disconnected peer browse requires the single-fixture peer browse case.")
    if args.verify_automatic_peer_browse and (
        not args.verify_peer_browse or args.verify_disconnected_peer_browse or any(browse_bucket_counts)
    ):
        raise ValueError("Automatic peer browse requires the connected single-fixture peer browse case.")
    if any(not 0 <= count <= NATIVE_BROWSE_MAX_BUCKETS for count in browse_bucket_counts):
        raise ValueError("Native browse accepts at most 271 fixture buckets.")
    if any(browse_bucket_counts) and not args.verify_peer_browse:
        raise ValueError("Native browse buckets require --verify-peer-browse.")
    if args.native_browse_buckets and args.verify_source_lifecycle:
        raise ValueError("Run server source lifecycle separately from native catalog browsing.")
    if (args.verify_native_large_file_status or args.verify_native_partial_threshold) and (
        args.client2_identity not in {"stock_emule", "amule"} or args.transfer_scenario != FULL_METADATA_LINK
    ):
        raise ValueError("Native file metadata checks require a stock or aMule full-link transfer.")
    if args.verify_peer_browse and (
        args.client2_identity not in {"stock_emule", "amule"} or args.transfer_scenario != FULL_METADATA_LINK
    ):
        raise ValueError("Peer browse requires the stock eMule or aMule full-link transfer.")
    if args.verify_offerfiles_v1_stock_fallback:
        if args.client2_identity not in {"stock_emule", "amule"}:
            raise ValueError(
                "OFFERFILES v1 fallback proof requires stock_emule or amule client2."
            )
        if not args.verify_source_lifecycle:
            raise ValueError(
                "OFFERFILES v1 fallback proof requires --verify-source-lifecycle."
            )
    if args.client2_identity == "mfc_oracle" and args.protocol_case is None:
        raise ValueError("MFC oracle transfers require an explicit --protocol-case.")
    if (
        args.client2_identity == "mfc_oracle"
        and args.fixture_size_bytes <= rust_metadata.ED2K_PART_SIZE
    ):
        raise ValueError(
            "MFC oracle transfers require a fixture larger than one eD2K part "
            f"({rust_metadata.ED2K_PART_SIZE} bytes) for canonical startup evidence."
        )
    if args.client2_identity != "mfc_oracle" and args.protocol_case is not None:
        raise ValueError(
            "--protocol-case is valid only with --client2-identity mfc_oracle."
        )
    if args.transfer_scenario == HASH_ONLY_METADATA_RECOVERY:
        if args.client2_identity != "mfc_oracle":
            raise ValueError(
                "Hash-only metadata recovery requires the MFC diagnostics oracle."
            )
        if args.protocol_case != "obfuscated-required":
            raise ValueError(
                "Hash-only metadata recovery uses the single canonical obfuscated-required case."
            )
    if args.transfer_scenario in SERVER_SEARCH_VARIANTS:
        if args.client2_identity != "mfc_oracle":
            raise ValueError("Server search requires the MFC diagnostics oracle.")
        if args.protocol_case != "obfuscated-required":
            raise ValueError(
                "Server search uses the single canonical obfuscated-required case."
            )
    if args.transfer_scenario == SERVER_TCP_SOURCE:
        if args.client2_identity != "mfc_oracle":
            raise ValueError(
                "TCP server-source proof requires the MFC diagnostics oracle."
            )
        if args.protocol_case not in {
            "plain-server-plain-clients",
            "obfuscated-required",
        }:
            raise ValueError(
                "TCP server-source proof requires the canonical plaintext or obfuscated-required case."
            )
    if args.transfer_scenario == SERVER_TCP_METADATA:
        if args.client2_identity != "mfc_oracle":
            raise ValueError(
                "TCP server metadata proof requires the MFC diagnostics oracle."
            )
        if args.protocol_case != "obfuscated-required":
            raise ValueError(
                "TCP server metadata proof uses the single canonical obfuscated-required case."
            )
    if args.transfer_scenario == SERVER_UDP_METADATA:
        if args.client2_identity != "mfc_oracle":
            raise ValueError(
                "UDP server metadata proof requires the MFC diagnostics oracle."
            )
        if args.protocol_case != "plain-server-plain-clients":
            raise ValueError(
                "UDP server metadata proof uses the single canonical plaintext case."
            )
    if args.transfer_scenario in SERVER_UDP_SOURCE_VERSIONS:
        source_request_version = SERVER_UDP_SOURCE_VERSIONS[args.transfer_scenario]
        if args.client2_identity != "mfc_oracle":
            raise ValueError(
                f"UDP v{source_request_version} server-source proof requires the MFC diagnostics oracle."
            )
        if args.protocol_case != "plain-server-plain-clients":
            raise ValueError(
                f"UDP v{source_request_version} server-source proof uses the single canonical plaintext case."
            )
    if args.transfer_scenario == SERVER_LOGIN_REQUEST:
        if args.client2_identity != "mfc_oracle":
            raise ValueError("Server login proof requires the MFC diagnostics oracle.")
        if args.protocol_case not in {
            "plain-server-plain-clients",
            "obfuscated-preferred-fallback",
            "obfuscated-required",
        }:
            raise ValueError(
                "Server login proof requires a canonical plaintext, obfuscated, or fallback case."
            )
    if args.transfer_scenario in {
        SERVER_CALLBACK_REPLY,
        DIRECT_CALLBACK,
        BUDDY_CALLBACK,
        RELAYED_REASK,
    }:
        if args.client2_identity != "mfc_oracle":
            raise ValueError("Callback proof requires the MFC diagnostics oracle.")
        if args.protocol_case != "plain-server-plain-clients":
            raise ValueError("Callback proof uses the single canonical plaintext case.")


def rust_diagnostics_child_env(diagnostics_dir: Path, *, full_transfer: bool = False) -> dict[str, str]:
    """Builds a child-only Rust diagnostics environment without mutating operator state."""

    env = rust_client.local_packet_diagnostics_env(diagnostics_dir)
    # Packet JSON includes the payload and both clear and wire frames in hex.
    # The 132 MiB comparison needs its startup frames beyond the normal 8 x 64 MiB.
    # Keep explicit operator limits and the daemon's default retention elsewhere.
    if full_transfer and "EMULEBB_RUST_DIAG_SEGMENT_BYTES" not in env:
        env.setdefault("EMULEBB_RUST_DIAG_RETAINED_SEGMENTS", "20")
    return env


def prepare_legacy_offer_catalog(
    root: Path, base_url: str, api_key: str, timeout_seconds: float,
    *, count: int = LEGACY_OFFER_CATALOG_COUNT, names: tuple[str, ...] = (),
) -> None:
    """Hydrate the complete synthetic catalog before the first server login."""
    root.mkdir()
    for index in range(count):
        name = names[index] if index < len(names) else f"sample-{index:04}.bin"
        (root / name).write_bytes(index.to_bytes(4, "little"))
    rust_local_ed2k.request_json(
        base_url, "POST", "/api/v1/library/roots", api_key,
        {"path": str(root), "watchEnabled": False},
    )

    def catalog_ready():
        response = rust_local_ed2k.request_json(
            base_url, "GET", "/api/v1/library/files?view=shared&limit=1&countTotal=true", api_key,
        )
        total = response["meta"]["total"]
        if total > count:
            raise RuntimeError(f"Legacy offer catalog has unexpected additional shares: {total}")
        return total if total == count else None

    rust_local_ed2k.wait_for(
        catalog_ready, timeout_seconds=timeout_seconds, interval_seconds=0.25,
        description="complete legacy offer catalog", retry_exceptions=(),
    )


def legacy_offer_packet_counts(records, server_endpoint: str) -> list[int]:
    """Read exact row counts from outbound server packet payloads."""
    packets = ed2k_tcp_packet_views(records)
    return [
        len(ed2k_wire.decode_offer_files(bytes.fromhex(packet["payload_hex"])))
        for packet in packets
        if packet["direction"] == "send"
        and packet["flow"] == "server"
        and packet["remote_addr"] == server_endpoint
        and packet["opcode"] == ed2k_wire.OP_OFFERFILES
    ]


def require_unlimited_offer_packets(packets, catalog: set[str], evidence: dict) -> str:
    """Join the second offer to the one offline hash absent from the first packet."""
    offers = [packet for packet in packets if packet["opcode"] == ed2k_wire.OP_OFFERFILES]
    batches = [
        [row["fileHash"] for row in ed2k_wire.decode_offer_files(bytes.fromhex(packet["payload_hex"]))]
        for packet in offers
    ]
    counts = [len(batch) for batch in batches]
    logins = sum(packet["opcode"] == ed2k_wire.OP_LOGINREQUEST for packet in packets)
    evidence.update(packetCounts=counts, loginCount=logins)
    if logins != 1 or counts != [200, 1]:
        raise RuntimeError(f"Expected one login and OFFERFILES [200, 1], observed logins={logins}, batches={counts}")
    remainder = catalog - set(batches[0])
    if len(catalog) != UNLIMITED_OFFER_CATALOG_COUNT or remainder != set(batches[1]):
        raise RuntimeError("Second OFFERFILES did not publish the unique remaining catalog hash")
    first, second = (datetime.fromisoformat(packet["ts_utc"]) for packet in offers)
    interval = (second - first).total_seconds()
    evidence["intervalSeconds"] = interval
    if not 59 <= interval <= UNLIMITED_OFFER_DEADLINE_SECONDS:
        raise RuntimeError(f"Expected a 60-second classic OFFERFILES interval, observed {interval}s")
    return batches[1][0]


PHRASE_SEARCH_FILES = (
    "Alpha.Beta.xlsx", "Beta.Alpha.xlsx", "Alpha.Other.Beta.xlsx", "Alpha.Beta.wv",
    *legacy_offer_evidence.TYPE_CONTROLS,
)


def publish_phrase_search_files(publisher, observer, timeout_seconds: float) -> list[dict]:
    """Publish distinguishable controls in one packet before the Rust login."""
    entries = [
        {"hash": (bytes([index]) * 16).hex(), "name": name, "size": SERVER_SEARCH_FILE_SIZE + index}
        for index, name in enumerate(PHRASE_SEARCH_FILES, start=1)
    ]
    payload = struct.pack("<I", len(entries)) + b"".join(
        ed2k_wire.encode_offer_file(file_hash=bytes.fromhex(entry["hash"]),
                                    name=entry["name"], size=entry["size"])[4:]
        for entry in entries
    )
    publisher.send(ed2k_wire.OP_OFFERFILES, payload)
    for entry in entries:
        observed = observer.wait_for_file(entry["hash"], entry["size"], timeout_seconds)
        if observed.get("indexed") is not True or observed.get("name") != entry["name"]:
            raise RuntimeError(f"Phrase search control was not indexed correctly: {observed}")
    return entries


def observe_phrase_searches(
    base_url: str, api_key: str, entries: list[dict], timeout_seconds: float, evidence: list[dict],
) -> None:
    """Check exact sets so reordered words, gaps, omissions and duplicates all fail."""
    cases = [
        ("Alpha Beta", "", (0, 1, 2, 3)),
        ('"Alpha Beta"', "", (0, 3)),
        ('"Alpha Beta"', "doc", (0,)),
        ('"Alpha Beta"', "audio", (3,)),
    ]
    controls = legacy_offer_evidence.TYPE_CONTROLS
    for family in ("", "audio", "video", "image", "pro", "doc", "arc", "iso", "emulecollection"):
        indices = tuple(
            i for i, entry in enumerate(entries) if entry["name"] in controls
            and (not family or controls[entry["name"]][0].lower() == family)
        )
        cases.append(("Orchid", family, indices))
    for query, family, indices in cases:
        request = {"query": query, "type": family, "method": "server"}
        created = rust_local_ed2k.request_json(base_url, "POST", "/api/v1/searches", api_key, request)
        search_id = str(created["id"])

        def completed(search_id=search_id):
            page = rust_local_ed2k.read_search_snapshot(base_url, api_key, search_id)
            state = str(page["status"]).casefold()
            if state in {"error", "cancelled", "failed"}:
                raise RuntimeError(f"Server search failed: {page}")
            return page if state in {"complete", "completed"} else None

        page = ed2k_file_observer.wait_for("completed phrase search", timeout_seconds, completed)
        actual = sorted((row["hash"].casefold(), row.get("displayName", row.get("name"))) for row in page["items"])
        expected = sorted((entries[i]["hash"], entries[i]["name"]) for i in indices)
        evidence.append({"request": request, "id": search_id, "expected": expected, "actual": actual})
        if actual != expected or int(page["total"]) != len(expected):
            raise RuntimeError(f"Server search returned the wrong rows: {evidence[-1]}")
        if query == "Orchid":
            families = {row["hash"].casefold(): row["fileType"] for row in page["items"]}
            evidence[-1]["resultTypes"] = families
            if families != {digest: controls[name][0] for digest, name in expected}:
                raise RuntimeError(f"Wrong local search families: {evidence[-1]}")


def observe_unlimited_offers(
    *, evidence: dict, catalog: set[str], base_url: str, api_key: str,
    server_control: ed2k_server.Ed2kServerControl, file_observer: ed2k_file_observer.Ed2kFileObserver,
    diagnostics_dir: Path, process_id: int, timeout_seconds: float,
) -> None:
    """Prove unlimited classic publication in one real session, retaining partial failure evidence."""
    policy = server_control.stats()["data"]
    evidence.update(catalogFiles=len(catalog), softLimit=policy["soft_limit_files"], v1=policy["offerfiles_v1"])
    if evidence["softLimit"] != 0 or evidence["v1"] is not False:
        raise RuntimeError("Unlimited offers require server soft_limit_files=0 and offerfiles_v1=false")

    def snapshot(indexed: int) -> dict:
        status = rust_local_ed2k.request_json(base_url, "GET", "/api/v1/status", api_key)
        diagnostics = rust_local_ed2k.request_json(base_url, "GET", "/api/v1/diagnostics", api_key)
        current = status["servers"]["currentServer"]
        return {
            "serverIndexedFiles": indexed, "mode": current["offerFilesMode"],
            "published": current["offerFilesPublishedEntries"], "pending": current["offerFilesPendingEntries"],
            "diagnostics": diagnostics["ed2kPublish"],
        }

    def indexed_count() -> int:
        return int(server_control.wait_for_client(CLIENT01.nick, 5.0)["shared_files"])

    initial = server_control.wait_for_client_shared_files(CLIENT01.nick, 200, min(timeout_seconds, 30.0))
    evidence["initial"] = snapshot(int(initial["shared_files"]))
    if evidence["initial"]["serverIndexedFiles"] != 200:
        raise RuntimeError("Expected 200 indexed files before the first classic tick")

    # Stop at the first missed tick so a stalled 200-file session retains its actual progress.
    deadline = time.monotonic() + min(timeout_seconds, UNLIMITED_OFFER_DEADLINE_SECONDS)
    indexed = 200
    while indexed == 200 and time.monotonic() < deadline:
        time.sleep(1.0)
        indexed = indexed_count()
    evidence["nextTick"] = snapshot(indexed)
    if indexed == len(catalog):
        time.sleep(LEGACY_OFFER_QUIET_SECONDS)
        evidence["quietSeconds"] = LEGACY_OFFER_QUIET_SECONDS
        evidence["afterQuietTick"] = snapshot(indexed_count())
    capture = converged_live_wire.load_current_diag_capture(
        diagnostics_dir, side="rust", process_id=process_id, allow_incomplete_active_tail=True,
    )
    endpoint = f"{file_observer.host}:{file_observer.port}"
    if indexed != len(catalog):
        evidence["packetCounts"] = legacy_offer_packet_counts(capture.records, endpoint)
        raise RuntimeError(
            f"Unlimited OFFERFILES indexed {indexed} of {len(catalog)} after one tick, "
            f"batches={evidence['packetCounts']} client published={evidence['nextTick']['published']} "
            f"pending={evidence['nextTick']['pending']}"
        )
    packets = [
        packet for packet in ed2k_tcp_packet_views(capture.records)
        if packet["flow"] == "server" and packet["remote_addr"] == endpoint
    ]
    final = evidence["afterQuietTick"]
    sent = [p for p in packets if p["direction"] == "send"]
    tail_hash = require_unlimited_offer_packets(sent, catalog, evidence)
    evidence.update(legacy_offer_evidence.check_offered_types(packets))
    observation = file_observer.observe(tail_hash, 4)
    evidence["tailSearch"] = observation
    if observation["indexed"] is not True:
        raise RuntimeError("Exact-hash search did not find the second OFFERFILES batch")
    if (final["serverIndexedFiles"] != len(catalog) or final["mode"] != "legacy"
            or final["published"] != len(catalog) or final["pending"] != 0):
        raise RuntimeError("Unlimited legacy OFFERFILES failed to settle at 201 published, 0 pending")


def observe_legacy_offer_budget(
    *, base_url: str, api_key: str, server_endpoint: str,
    server_control: ed2k_server.Ed2kServerControl, diagnostics_dir: Path,
    process_id: int, timeout_seconds: float,
) -> dict[str, object]:
    """Require the same bounded legacy publication before and after a real reconnect."""
    trace = []

    def require_epoch(epochs: int) -> dict[str, object]:
        nonlocal trace
        observed = server_control.wait_for_client_shared_files(
            CLIENT01.nick, LEGACY_OFFER_SOFT_LIMIT, timeout_seconds,
        )
        if int(observed["shared_files"]) != LEGACY_OFFER_SOFT_LIMIT:
            raise RuntimeError("Server observed more shares than its legacy soft limit")
        # Allow another full 60-second legacy publication interval to elapse.
        time.sleep(LEGACY_OFFER_QUIET_SECONDS)
        capture = converged_live_wire.load_current_diag_capture(
            diagnostics_dir, side="rust", process_id=process_id, allow_incomplete_active_tail=True,
        )
        packets = ed2k_tcp_packet_views(capture.records)
        current = legacy_offer_evidence.publication_transcript(packets, server_endpoint)
        if current[:len(trace)] != trace:
            raise RuntimeError("First classic offer epoch changed across reconnect")
        trace = current
        actual = legacy_offer_evidence.validate_epochs(trace, server_endpoint, epochs)
        return {"cumulativePacketCounts": actual, "serverIndexedFiles": int(observed["shared_files"])}

    first = require_epoch(1)
    rust_local_ed2k.request_json(base_url, "POST", "/api/v1/servers/operations/disconnect", api_key)
    server_control.wait_for_client_absent(CLIENT01.nick, timeout_seconds)
    rust_local_ed2k.request_json(base_url, "POST", "/api/v1/servers/operations/connect", api_key)
    rust_local_ed2k.wait_for_ed2k_connected(base_url, api_key, timeout_seconds)
    second = require_epoch(2)
    return {
        "catalogFiles": LEGACY_OFFER_CATALOG_COUNT,
        "advertisedSoftLimit": LEGACY_OFFER_SOFT_LIMIT,
        "quietSecondsPerConnection": LEGACY_OFFER_QUIET_SECONDS,
        "publicationPackets": trace,
        "initial": first,
        "reconnected": second,
    }


def collect_transfer_diagnostics(
    *,
    download_id: str,
    file_hash: str,
    expected_file_name: str,
    expected_file_size: int,
    expected_transport_mode: str,
    expected_payload_encoding: str,
    rust_metadata_path: Path,
    metadata_recovery_required: bool,
    expected_source_host: str,
    expected_source_port: int,
    expected_source_user_hash: str,
    buddy_callback_evidence: dict[str, object] | None,
    direct_callback_evidence: dict[str, object] | None,
    relayed_reask_evidence: dict[str, object] | None,
    server_callback_evidence: dict[str, object] | None,
    server_login_evidence: dict[str, object] | None,
    server_search_evidence: dict[str, object] | None,
    server_source_evidence: dict[str, object] | None,
    server_tcp_metadata_evidence: dict[str, object] | None,
    server_udp_metadata_evidence: dict[str, object] | None,
    rust_diagnostics_dir: Path,
    rust_process_id: int,
    mfc_diagnostics_dir: Path,
    mfc_process_id: int,
    verify_duplicate_blocks: bool = False,
) -> dict[str, object]:
    """Loads the two current runs and builds the exact-hash transfer gate."""

    rust_capture = converged_live_wire.load_current_diag_capture(
        rust_diagnostics_dir,
        side="rust",
        process_id=rust_process_id,
        allow_incomplete_active_tail=True,
    )
    mfc_capture = converged_live_wire.load_current_diag_capture(
        mfc_diagnostics_dir,
        side="emule",
        process_id=mfc_process_id,
        allow_incomplete_active_tail=True,
    )
    manifest = rust_metadata.read_download_job_manifest(rust_metadata_path, download_id)
    if (not isinstance(manifest, dict) or manifest.get("job_id") != download_id
            or manifest.get("file_hash") != file_hash.lower()
            or manifest.get("file_size") != expected_file_size):
        raise RuntimeError("Rust diagnostic metadata lost the captured job identity or size.")
    verified_content = (manifest.get("verified_local_content")
                        if manifest.get("internal_storage_retired") is True else None)
    rust_records, mfc_records = rust_capture.records, mfc_capture.records
    if verify_duplicate_blocks:
        rust_records = duplicate_block_evidence.transfer_records(rust_records)
        mfc_records = duplicate_block_evidence.transfer_records(mfc_records)
    evidence = transfer_diagnostic_evidence.build_transfer_diagnostic_evidence(
        file_hash=file_hash,
        expected_file_name=expected_file_name,
        expected_file_size=expected_file_size,
        expected_transport_mode=expected_transport_mode,
        expected_payload_encoding=expected_payload_encoding,
        rust_manifest=manifest,
        rust_verified_content=verified_content,
        rust_records=rust_records,
        mfc_records=mfc_records,
        metadata_recovery_required=metadata_recovery_required,
        expected_source_host=expected_source_host,
        expected_source_port=expected_source_port,
        expected_source_user_hash=expected_source_user_hash,
    )
    extra_claims: set[str] = set()
    if buddy_callback_evidence is not None:
        buddy_callback_diagnostic_evidence.require_buddy_callback_diagnostic_evidence(
            buddy_callback_evidence
        )
        evidence["buddyCallback"] = buddy_callback_evidence
        extra_claims.update(
            buddy_callback_evidence["coverageClaims"]["eligibleCoverageIds"]
        )
    if direct_callback_evidence is not None:
        direct_callback_diagnostic_evidence.require_direct_callback_diagnostic_evidence(
            direct_callback_evidence
        )
        evidence["directCallback"] = direct_callback_evidence
        extra_claims.update(
            direct_callback_evidence["coverageClaims"]["eligibleCoverageIds"]
        )
    if relayed_reask_evidence is not None:
        relayed_reask_diagnostic_evidence.require_relayed_reask_diagnostic_evidence(
            relayed_reask_evidence
        )
        evidence["relayedReask"] = relayed_reask_evidence
        extra_claims.update(
            relayed_reask_evidence["coverageClaims"]["eligibleCoverageIds"]
        )
    if server_callback_evidence is not None:
        server_callback_diagnostic_evidence.require_server_callback_diagnostic_evidence(
            server_callback_evidence
        )
        evidence["serverCallback"] = server_callback_evidence
        extra_claims.update(
            server_callback_evidence["coverageClaims"]["eligibleCoverageIds"]
        )
    if server_login_evidence is not None:
        server_login_diagnostic_evidence.require_server_login_diagnostic_evidence(
            server_login_evidence
        )
        evidence["serverLogin"] = server_login_evidence
        extra_claims.update(
            server_login_evidence["coverageClaims"]["eligibleCoverageIds"]
        )
    if server_search_evidence is not None:
        server_search_diagnostic_evidence.require_server_search_diagnostic_evidence(
            server_search_evidence
        )
        evidence["serverSearch"] = server_search_evidence
        extra_claims.update(
            server_search_evidence["coverageClaims"]["eligibleCoverageIds"]
        )
    if server_source_evidence is not None:
        server_source_diagnostic_evidence.require_server_source_diagnostic_evidence(
            server_source_evidence
        )
        evidence["serverSource"] = server_source_evidence
        extra_claims.update(
            server_source_evidence["coverageClaims"]["eligibleCoverageIds"]
        )
    if server_tcp_metadata_evidence is not None:
        server_tcp_metadata_diagnostic_evidence.require_server_tcp_metadata_diagnostic_evidence(
            server_tcp_metadata_evidence
        )
        evidence["serverTcpMetadata"] = server_tcp_metadata_evidence
        extra_claims.update(
            server_tcp_metadata_evidence["coverageClaims"]["eligibleCoverageIds"]
        )
    if server_udp_metadata_evidence is not None:
        server_udp_metadata_diagnostic_evidence.require_server_udp_metadata_diagnostic_evidence(
            server_udp_metadata_evidence
        )
        evidence["serverUdpMetadata"] = server_udp_metadata_evidence
        extra_claims.update(server_udp_metadata_evidence["eligibleCoverageIds"])
    if extra_claims:
        transfer_claims = evidence["coverageClaims"]["eligibleCoverageIds"]
        evidence["coverageClaims"]["eligibleCoverageIds"] = sorted(
            {*transfer_claims, *extra_claims}
        )
    evidence["captures"] = {
        "rust": {
            "processId": rust_process_id,
            "diagnosticsDir": str(rust_diagnostics_dir),
            "selectedSegments": [str(path) for path in rust_capture.selected_segments],
        },
        "mfc": {
            "processId": mfc_process_id,
            "diagnosticsDir": str(mfc_diagnostics_dir),
            "selectedSegments": [str(path) for path in mfc_capture.selected_segments],
        },
    }
    if verify_duplicate_blocks:
        evidence["duplicateBlocks"] = {
            "rust": duplicate_block_evidence.rejections(rust_capture.records, file_hash),
            "mfc": duplicate_block_evidence.rejections(mfc_capture.records, file_hash),
        }
    return evidence


def collect_server_login_diagnostics(
    *,
    server_endpoint: str,
    rust_nickname: str,
    rust_tcp_port: int,
    mfc_nickname: str,
    mfc_tcp_port: int,
    expected_transport_plan: tuple[str, ...],
    rust_diagnostics_dir: Path,
    rust_process_id: int,
    mfc_diagnostics_dir: Path,
    mfc_process_id: int,
) -> dict[str, object]:
    """Snapshots bilateral login evidence before transfer traffic can rotate it."""

    rust_capture = converged_live_wire.load_current_diag_capture(
        rust_diagnostics_dir,
        side="rust",
        process_id=rust_process_id,
        allow_incomplete_active_tail=True,
    )
    mfc_capture = converged_live_wire.load_current_diag_capture(
        mfc_diagnostics_dir,
        side="emule",
        process_id=mfc_process_id,
        allow_incomplete_active_tail=True,
    )
    evidence = server_login_diagnostic_evidence.build_server_login_diagnostic_evidence(
        server_endpoint=server_endpoint,
        rust_nickname=rust_nickname,
        rust_tcp_port=rust_tcp_port,
        mfc_nickname=mfc_nickname,
        mfc_tcp_port=mfc_tcp_port,
        expected_transport_plan=expected_transport_plan,
        rust_records=rust_capture.records,
        mfc_records=mfc_capture.records,
    )
    evidence["captures"] = {
        "rust": {
            "processId": rust_process_id,
            "diagnosticsDir": str(rust_diagnostics_dir),
            "selectedSegments": [str(path) for path in rust_capture.selected_segments],
        },
        "mfc": {
            "processId": mfc_process_id,
            "diagnosticsDir": str(mfc_diagnostics_dir),
            "selectedSegments": [str(path) for path in mfc_capture.selected_segments],
        },
    }
    return evidence


def callback_targets_from_login_evidence(
    login_evidence: dict[str, object],
) -> dict[str, dict[str, object]]:
    """Returns exact LowID callback targets from the accepted bilateral logins."""

    server_login_diagnostic_evidence.require_server_login_diagnostic_evidence(
        login_evidence
    )
    clients = login_evidence.get("clients")
    expected_clients = login_evidence.get("expectedClients")
    if not isinstance(clients, dict) or not isinstance(expected_clients, dict):
        raise RuntimeError("Server-login evidence has no callback target identities.")
    targets: dict[str, dict[str, object]] = {}
    for client in ("rust", "mfc"):
        row = clients.get(client)
        expected = expected_clients.get(client)
        if not isinstance(row, dict) or not isinstance(expected, dict):
            raise RuntimeError(
                f"Server-login evidence has no {client} callback target."
            )
        decoded_login = row.get("decodedLogin")
        decoded_id = row.get("decodedIdChange")
        if not isinstance(decoded_login, dict) or not isinstance(decoded_id, dict):
            raise RuntimeError(
                f"Server-login evidence has no decoded {client} identity."
            )
        target = {
            "clientId": decoded_id.get("assigned_id"),
            "idKind": decoded_id.get("id_kind"),
            "tcpPort": expected.get("tcpPort"),
            "userHash": str(decoded_login.get("user_hash") or "").upper(),
        }
        if (
            target["idKind"] != "low-id"
            or not isinstance(target["clientId"], int)
            or not 0 < target["clientId"] < ed2k_wire.LOW_ID_CEILING
            or not isinstance(target["tcpPort"], int)
            or not 0 < target["tcpPort"] <= 0xFFFF
            or len(target["userHash"]) != 32
        ):
            raise RuntimeError(
                f"Server-login {client} callback target is invalid: {target!r}"
            )
        targets[client] = target
    return targets


def collect_server_callback_diagnostics(
    *,
    server_endpoint: str,
    requester_port: int,
    targets: dict[str, object],
    requester_results: dict[str, object],
    rust_diagnostics_dir: Path,
    rust_process_id: int,
    mfc_diagnostics_dir: Path,
    mfc_process_id: int,
) -> dict[str, object]:
    """Snapshots the bilateral callback reply before later transfer traffic."""

    rust_capture = converged_live_wire.load_current_diag_capture(
        rust_diagnostics_dir,
        side="rust",
        process_id=rust_process_id,
        allow_incomplete_active_tail=True,
    )
    mfc_capture = converged_live_wire.load_current_diag_capture(
        mfc_diagnostics_dir,
        side="emule",
        process_id=mfc_process_id,
        allow_incomplete_active_tail=True,
    )
    evidence = (
        server_callback_diagnostic_evidence.build_server_callback_diagnostic_evidence(
            server_endpoint=server_endpoint,
            requester_host=docker_ed2k_source_publisher.PUBLISHER_IP,
            requester_port=requester_port,
            targets=targets,
            requester_results=requester_results,
            rust_records=rust_capture.records,
            mfc_records=mfc_capture.records,
        )
    )
    evidence["captures"] = {
        "rust": {
            "processId": rust_process_id,
            "diagnosticsDir": str(rust_diagnostics_dir),
            "selectedSegments": [str(path) for path in rust_capture.selected_segments],
        },
        "mfc": {
            "processId": mfc_process_id,
            "diagnosticsDir": str(mfc_diagnostics_dir),
            "selectedSegments": [str(path) for path in mfc_capture.selected_segments],
        },
    }
    return evidence


def collect_direct_callback_diagnostics(
    *,
    requester_host: str,
    requester_port: int,
    targets: dict[str, object],
    requester_results: dict[str, object],
    rust_diagnostics_dir: Path,
    rust_process_id: int,
    mfc_diagnostics_dir: Path,
    mfc_process_id: int,
) -> dict[str, object]:
    """Snapshots exact bilateral direct-callback evidence before transfer traffic."""

    rust_capture = converged_live_wire.load_current_diag_capture(
        rust_diagnostics_dir,
        side="rust",
        process_id=rust_process_id,
        allow_incomplete_active_tail=True,
    )
    mfc_capture = converged_live_wire.load_current_diag_capture(
        mfc_diagnostics_dir,
        side="emule",
        process_id=mfc_process_id,
        allow_incomplete_active_tail=True,
    )
    evidence = (
        direct_callback_diagnostic_evidence.build_direct_callback_diagnostic_evidence(
            requester_host=requester_host,
            requester_tcp_port=requester_port,
            requester_user_hash=SERVER_CALLBACK_REQUESTER_HASH,
            target_host=requester_host,
            targets=targets,
            requester_results=requester_results,
            rust_records=rust_capture.records,
            mfc_records=mfc_capture.records,
        )
    )
    evidence["captures"] = {
        "rust": {
            "processId": rust_process_id,
            "diagnosticsDir": str(rust_diagnostics_dir),
            "selectedSegments": [str(path) for path in rust_capture.selected_segments],
        },
        "mfc": {
            "processId": mfc_process_id,
            "diagnosticsDir": str(mfc_diagnostics_dir),
            "selectedSegments": [str(path) for path in mfc_capture.selected_segments],
        },
    }
    return evidence


def collect_buddy_callback_diagnostics(
    *,
    target_host: str,
    targets: dict[str, object],
    controls: dict[str, object],
    probe_results: dict[str, object],
    buddy_tcp_port: int,
    buddy_udp_port: int,
    requester_tcp_port: int,
    rust_diagnostics_dir: Path,
    rust_process_id: int,
    mfc_diagnostics_dir: Path,
    mfc_process_id: int,
) -> dict[str, object]:
    """Snapshots exact bilateral Kad buddy-callback causal evidence."""

    rust_capture = converged_live_wire.load_current_diag_capture(
        rust_diagnostics_dir,
        side="rust",
        process_id=rust_process_id,
        allow_incomplete_active_tail=True,
    )
    mfc_capture = converged_live_wire.load_current_diag_capture(
        mfc_diagnostics_dir,
        side="emule",
        process_id=mfc_process_id,
        allow_incomplete_active_tail=True,
    )
    evidence = (
        buddy_callback_diagnostic_evidence.build_buddy_callback_diagnostic_evidence(
            target_host=target_host,
            targets=targets,
            controls=controls,
            probe_results=probe_results,
            buddy_host=target_host,
            buddy_tcp_port=buddy_tcp_port,
            buddy_udp_port=buddy_udp_port,
            buddy_user_hash=BUDDY_CALLBACK_BUDDY_USER_HASH,
            buddy_client_id=BUDDY_CALLBACK_BUDDY_CLIENT_ID,
            buddy_id=BUDDY_CALLBACK_BUDDY_ID,
            file_hash=BUDDY_CALLBACK_FILE_HASH,
            requester_tcp_port=requester_tcp_port,
            requester_user_hash=BUDDY_CALLBACK_REQUESTER_USER_HASH,
            rust_records=rust_capture.records,
            mfc_records=mfc_capture.records,
        )
    )
    evidence["captures"] = {
        "rust": {
            "processId": rust_process_id,
            "diagnosticsDir": str(rust_diagnostics_dir),
            "selectedSegments": [str(path) for path in rust_capture.selected_segments],
        },
        "mfc": {
            "processId": mfc_process_id,
            "diagnosticsDir": str(mfc_diagnostics_dir),
            "selectedSegments": [str(path) for path in mfc_capture.selected_segments],
        },
    }
    return evidence


def wait_for_buddy_socket_readiness(
    *,
    client: str,
    diagnostics_dir: Path,
    side: str,
    process_id: int,
    buddy_host: str,
    buddy_tcp_port: int,
) -> dict[str, object]:
    """Waits for the exact diagnostic state that can accept a callback relay."""

    def resolve() -> dict[str, object] | None:
        capture = converged_live_wire.load_current_diag_capture(
            diagnostics_dir,
            side=side,
            process_id=process_id,
            allow_incomplete_active_tail=True,
        )
        return buddy_callback_diagnostic_evidence.buddy_socket_readiness(
            capture.records,
            client=client,
            buddy_host=buddy_host,
            buddy_user_hash=BUDDY_CALLBACK_BUDDY_USER_HASH,
            buddy_id=BUDDY_CALLBACK_BUDDY_ID,
            buddy_tcp_port=buddy_tcp_port,
        )

    return live_common.wait_for(
        resolve,
        SERVER_CALLBACK_CONNECT_TIMEOUT_SECONDS,
        0.1,
        f"{client} held buddy relay readiness",
    )


def collect_relayed_reask_diagnostics(
    *,
    source_host: str,
    source_tcp_port: int,
    source_udp_port: int,
    buddy_host: str,
    buddy_udp_port: int,
    requester_udp_ports: dict[str, int],
    controls: dict[str, object],
    probe_results: dict[str, object],
    rust_diagnostics_dir: Path,
    rust_process_id: int,
    mfc_diagnostics_dir: Path,
    mfc_process_id: int,
) -> dict[str, object]:
    """Snapshots exact bilateral relayed-reask evidence before transfer traffic."""

    rust_capture = converged_live_wire.load_current_diag_capture(
        rust_diagnostics_dir,
        side="rust",
        process_id=rust_process_id,
        allow_incomplete_active_tail=True,
    )
    mfc_capture = converged_live_wire.load_current_diag_capture(
        mfc_diagnostics_dir,
        side="emule",
        process_id=mfc_process_id,
        allow_incomplete_active_tail=True,
    )
    evidence = (
        relayed_reask_diagnostic_evidence.build_relayed_reask_diagnostic_evidence(
            file_hash=RELAYED_REASK_FILE_HASH,
            source_host=source_host,
            source_tcp_port=source_tcp_port,
            source_udp_port=source_udp_port,
            source_user_hash=RELAYED_REASK_SOURCE_USER_HASH,
            source_udp_version=4,
            buddy_host=buddy_host,
            buddy_udp_port=buddy_udp_port,
            buddy_id=RELAYED_REASK_BUDDY_ID,
            requester_udp_ports=requester_udp_ports,
            queue_rank=RELAYED_REASK_QUEUE_RANK,
            controls=controls,
            probe_results=probe_results,
            rust_records=rust_capture.records,
            mfc_records=mfc_capture.records,
        )
    )
    evidence["captures"] = {
        "rust": {
            "processId": rust_process_id,
            "diagnosticsDir": str(rust_diagnostics_dir),
            "selectedSegments": [str(path) for path in rust_capture.selected_segments],
        },
        "mfc": {
            "processId": mfc_process_id,
            "diagnosticsDir": str(mfc_diagnostics_dir),
            "selectedSegments": [str(path) for path in mfc_capture.selected_segments],
        },
    }
    return evidence


def collect_server_search_diagnostics(
    *,
    variant: str,
    query: str,
    criteria: ed2k_wire.ServerSearchCriteria,
    expected_file_hash: str,
    expected_file_name: str,
    expected_file_size: int,
    server_endpoint: str,
    driven_searches: dict[str, dict[str, object]],
    rust_diagnostics_dir: Path,
    rust_process_id: int,
    mfc_diagnostics_dir: Path,
    mfc_process_id: int,
) -> dict[str, object]:
    """Snapshots bilateral search evidence before transfer traffic can rotate it."""

    rust_capture = converged_live_wire.load_current_diag_capture(
        rust_diagnostics_dir,
        side="rust",
        process_id=rust_process_id,
        allow_incomplete_active_tail=True,
    )
    mfc_capture = converged_live_wire.load_current_diag_capture(
        mfc_diagnostics_dir,
        side="emule",
        process_id=mfc_process_id,
        allow_incomplete_active_tail=True,
    )
    evidence = (
        server_search_diagnostic_evidence.build_server_search_diagnostic_evidence(
            variant=variant,
            query=query,
            criteria=criteria,
            expected_file_hash=expected_file_hash,
            expected_file_name=expected_file_name,
            expected_file_size=expected_file_size,
            server_endpoint=server_endpoint,
            rust_records=rust_capture.records,
            mfc_records=mfc_capture.records,
            driven_searches=driven_searches,
        )
    )
    evidence["captures"] = {
        "rust": {
            "processId": rust_process_id,
            "diagnosticsDir": str(rust_diagnostics_dir),
            "selectedSegments": [str(path) for path in rust_capture.selected_segments],
        },
        "mfc": {
            "processId": mfc_process_id,
            "diagnosticsDir": str(mfc_diagnostics_dir),
            "selectedSegments": [str(path) for path in mfc_capture.selected_segments],
        },
    }
    return evidence


def collect_server_source_diagnostics(
    *,
    expected_file_hash: str,
    expected_file_name: str,
    expected_file_size: int,
    server_endpoint: str,
    publisher_client_id: int,
    publisher_host: str,
    publisher_tcp_port: int,
    publisher_user_hash: str,
    expected_transport_mode: str,
    transfer_rows: dict[str, dict[str, object]],
    rust_diagnostics_dir: Path,
    rust_process_id: int,
    mfc_diagnostics_dir: Path,
    mfc_process_id: int,
) -> dict[str, object]:
    """Snapshots bilateral TCP source-discovery evidence before later traffic."""

    rust_capture = converged_live_wire.load_current_diag_capture(
        rust_diagnostics_dir,
        side="rust",
        process_id=rust_process_id,
        allow_incomplete_active_tail=True,
    )
    mfc_capture = converged_live_wire.load_current_diag_capture(
        mfc_diagnostics_dir,
        side="emule",
        process_id=mfc_process_id,
        allow_incomplete_active_tail=True,
    )
    evidence = (
        server_source_diagnostic_evidence.build_server_source_diagnostic_evidence(
            expected_file_hash=expected_file_hash,
            expected_file_name=expected_file_name,
            expected_file_size=expected_file_size,
            server_endpoint=server_endpoint,
            publisher_client_id=publisher_client_id,
            publisher_host=publisher_host,
            publisher_tcp_port=publisher_tcp_port,
            publisher_user_hash=publisher_user_hash,
            expected_transport_mode=expected_transport_mode,
            rust_records=rust_capture.records,
            mfc_records=mfc_capture.records,
            transfer_rows=transfer_rows,
        )
    )
    evidence["captures"] = {
        "rust": {
            "processId": rust_process_id,
            "diagnosticsDir": str(rust_diagnostics_dir),
            "selectedSegments": [str(path) for path in rust_capture.selected_segments],
        },
        "mfc": {
            "processId": mfc_process_id,
            "diagnosticsDir": str(mfc_diagnostics_dir),
            "selectedSegments": [str(path) for path in mfc_capture.selected_segments],
        },
    }
    return evidence


def collect_server_udp_source_diagnostics(
    *,
    source_request_version: int,
    expected_file_hash: str,
    expected_file_name: str,
    expected_file_size: int,
    target_server_endpoint: str,
    target_udp_endpoint: str,
    source_host: str,
    source_tcp_port: int,
    transfer_rows: dict[str, dict[str, object]],
    fixture_transcript: dict[str, object],
    rust_diagnostics_dir: Path,
    rust_process_id: int,
    mfc_diagnostics_dir: Path,
    mfc_process_id: int,
) -> dict[str, object]:
    """Snapshots bilateral UDP source evidence before later transfer traffic."""

    rust_capture = converged_live_wire.load_current_diag_capture(
        rust_diagnostics_dir,
        side="rust",
        process_id=rust_process_id,
        allow_incomplete_active_tail=True,
    )
    mfc_capture = converged_live_wire.load_current_diag_capture(
        mfc_diagnostics_dir,
        side="emule",
        process_id=mfc_process_id,
        allow_incomplete_active_tail=True,
    )
    evidence = server_udp_source_diagnostic_evidence.build_server_udp_source_diagnostic_evidence(
        source_request_version=source_request_version,
        expected_file_hash=expected_file_hash,
        expected_file_name=expected_file_name,
        expected_file_size=expected_file_size,
        target_server_endpoint=target_server_endpoint,
        target_udp_endpoint=target_udp_endpoint,
        source_host=source_host,
        source_tcp_port=source_tcp_port,
        rust_records=rust_capture.records,
        mfc_records=mfc_capture.records,
        transfer_rows=transfer_rows,
        fixture_transcript=fixture_transcript,
    )
    evidence["captures"] = {
        "rust": {
            "processId": rust_process_id,
            "diagnosticsDir": str(rust_diagnostics_dir),
            "selectedSegments": [str(path) for path in rust_capture.selected_segments],
        },
        "mfc": {
            "processId": mfc_process_id,
            "diagnosticsDir": str(mfc_diagnostics_dir),
            "selectedSegments": [str(path) for path in mfc_capture.selected_segments],
        },
    }
    return evidence


def collect_server_tcp_metadata_diagnostics(
    *,
    server_endpoint: str,
    rest_snapshots: dict[str, dict[str, object]],
    rust_diagnostics_dir: Path,
    rust_process_id: int,
    mfc_diagnostics_dir: Path,
    mfc_process_id: int,
) -> dict[str, object]:
    """Snapshots bilateral TCP metadata evidence before transfer traffic rotates it."""

    rust_capture = converged_live_wire.load_current_diag_capture(
        rust_diagnostics_dir,
        side="rust",
        process_id=rust_process_id,
        allow_incomplete_active_tail=True,
    )
    mfc_capture = converged_live_wire.load_current_diag_capture(
        mfc_diagnostics_dir,
        side="emule",
        process_id=mfc_process_id,
        allow_incomplete_active_tail=True,
    )
    evidence = server_tcp_metadata_diagnostic_evidence.build_server_tcp_metadata_diagnostic_evidence(
        server_endpoint=server_endpoint,
        seed_name=SERVER_METADATA_SEED_NAME,
        expected_name=SERVER_IDENT_NAME,
        expected_description=SERVER_IDENT_DESCRIPTION,
        rust_records=rust_capture.records,
        mfc_records=mfc_capture.records,
        rest_snapshots=rest_snapshots,
    )
    evidence["captures"] = {
        "rust": {
            "processId": rust_process_id,
            "diagnosticsDir": str(rust_diagnostics_dir),
            "selectedSegments": [str(path) for path in rust_capture.selected_segments],
        },
        "mfc": {
            "processId": mfc_process_id,
            "diagnosticsDir": str(mfc_diagnostics_dir),
            "selectedSegments": [str(path) for path in mfc_capture.selected_segments],
        },
    }
    return evidence


def collect_server_udp_metadata_diagnostics(
    *,
    anchor_server_endpoint: str,
    target_server_endpoint: str,
    target_udp_endpoint: str,
    rest_snapshots: dict[str, dict[str, object]],
    rust_diagnostics_dir: Path,
    rust_process_id: int,
    mfc_diagnostics_dir: Path,
    mfc_process_id: int,
) -> dict[str, object]:
    """Snapshots bilateral challenged UDP metadata evidence before transfer traffic."""

    rust_capture = converged_live_wire.load_current_diag_capture(
        rust_diagnostics_dir,
        side="rust",
        process_id=rust_process_id,
        allow_incomplete_active_tail=True,
    )
    mfc_capture = converged_live_wire.load_current_diag_capture(
        mfc_diagnostics_dir,
        side="emule",
        process_id=mfc_process_id,
        allow_incomplete_active_tail=True,
    )
    evidence = server_udp_metadata_diagnostic_evidence.build_server_udp_metadata_diagnostic_evidence(
        anchor_server_endpoint=anchor_server_endpoint,
        target_server_endpoint=target_server_endpoint,
        target_udp_endpoint=target_udp_endpoint,
        seed_name=SERVER_METADATA_SEED_NAME,
        seed_description=SERVER_METADATA_SEED_DESCRIPTION,
        expected_name=SERVER_IDENT_NAME,
        expected_description=SERVER_IDENT_DESCRIPTION,
        expected_users=1,
        expected_files=1,
        rust_records=rust_capture.records,
        mfc_records=mfc_capture.records,
        rest_snapshots=rest_snapshots,
    )
    evidence["captures"] = {
        "rust": {
            "processId": rust_process_id,
            "diagnosticsDir": str(rust_diagnostics_dir),
            "selectedSegments": [str(path) for path in rust_capture.selected_segments],
        },
        "mfc": {
            "processId": mfc_process_id,
            "diagnosticsDir": str(mfc_diagnostics_dir),
            "selectedSegments": [str(path) for path in mfc_capture.selected_segments],
        },
    }
    return evidence


def require_offerfiles_v1_stock_fallback(
    stats: dict[str, object],
    *,
    client_identity: str,
) -> dict[str, object]:
    """Requires a valid v1 server to keep stock-family sessions legacy."""

    data = stats.get("data")
    if not isinstance(data, dict):
        raise RuntimeError(f"ED2K server stats payload is missing data: {stats!r}")
    if data.get("offerfiles_v1") is not True:
        raise RuntimeError(
            "OFFERFILES v1 fallback proof requires an enabled server extension."
        )
    if data.get("offerfiles_v1_error") is not None or not data.get(
        "offerfiles_v1_policy"
    ):
        raise RuntimeError(
            "OFFERFILES v1 fallback proof requires a valid advertised policy."
        )
    counters = data.get("offer_v1")
    if not isinstance(counters, dict):
        raise RuntimeError("ED2K server stats are missing OFFERFILES v1 counters.")
    observed = {
        name: int(counters.get(name) or 0)
        for name in ("requested", "sessions", "batches", "records", "oversized")
    }
    nonzero = {name: value for name, value in observed.items() if value != 0}
    if nonzero:
        raise RuntimeError(
            f"Stock-family client leaked into OFFERFILES v1 negotiation: {nonzero!r}"
        )
    return {
        "clientIdentity": client_identity,
        "serverExtensionEnabled": True,
        "serverPolicyValid": True,
        "customCapabilityRequested": False,
        "customAdvertisementSent": False,
        "negotiatedBatches": 0,
        "negotiatedRecords": 0,
        "oversizedNegotiatedBatches": 0,
    }


def workspace_manifest_path(workspace_root: Path) -> Path:
    """Returns the generated workspace manifest path."""

    return workspace_root / "deps.json"


def resolve_manifest_repo(workspace_root: Path, repo_key: str) -> Path:
    """Resolves one repo path from the generated workspace manifest."""

    manifest_path = workspace_manifest_path(workspace_root)
    payload = json.loads(manifest_path.read_text(encoding="utf-8"))
    repos = payload.get("workspace", {}).get("repos", {})
    value = repos.get(repo_key)
    if not isinstance(value, str) or not value.strip():
        raise RuntimeError(
            f"Workspace manifest does not define workspace.repos.{repo_key}."
        )
    return (manifest_path.parent / value).resolve()


def resolve_client2_availability(
    workspace_root: Path,
    configuration: str,
    override: str | None,
    identity_key: str = "mfc_oracle",
    control_override: str | None = None,
    *,
    amule_revision: str | None = None,
    amule_require_gui: bool = False,
) -> ClientAvailability:
    """Resolves the selected reference publisher and its source identity."""

    if identity_key == "stock_emule":
        return resolve_stock_emule_client(workspace_root, configuration, override)
    if identity_key == "amule":
        return resolve_amule_client(
            workspace_root,
            executable_override=override,
            control_override=control_override,
            expected_revision=amule_revision,
            require_gui=amule_require_gui,
        )
    return resolve_mfc_oracle_client(
        workspace_root,
        configuration,
        override,
        flavor="diagnostics",
    )


def resolve_client2_app_exe(
    workspace_root: Path,
    configuration: str,
    override: str | None,
    identity_key: str = "mfc_oracle",
    control_override: str | None = None,
) -> Path:
    """Resolves the MFC parity peer client executable."""

    availability = resolve_client2_availability(
        workspace_root,
        configuration,
        override,
        identity_key,
        control_override,
    )
    if not availability.available or availability.executable is None:
        raise RuntimeError(
            f"Client2 {availability.identity.product} executable was not found: {availability.reason}."
        )
    return availability.executable


def resolve_client2_control_exe(
    workspace_root: Path,
    executable_override: str | None,
    override: str | None,
    identity_key: str,
) -> Path | None:
    """Resolves the optional control executable required by client2."""

    if identity_key != "amule":
        return None
    availability = resolve_amule_client(
        workspace_root,
        executable_override=executable_override,
        control_override=override,
    )
    if not availability.available or availability.control_executable is None:
        raise RuntimeError(
            f"Client2 {availability.identity.product} control was not found: {availability.reason}."
        )
    return availability.control_executable


def is_port_available(
    port: int,
    *,
    host: str,
    udp: bool = False,
) -> bool:
    """Reports whether a TCP or UDP port can be bound locally."""

    try:
        bind_address = ipaddress.IPv4Address(host.strip())
    except ipaddress.AddressValueError as exc:
        raise ValueError("Port probes require an explicit IPv4 bind address.") from exc
    if bind_address.is_unspecified:
        raise ValueError("Port probes cannot bind to all network interfaces.")
    family = socket.AF_INET
    sock_type = socket.SOCK_DGRAM if udp else socket.SOCK_STREAM
    with socket.socket(family, sock_type) as probe:
        try:
            probe.bind((str(bind_address), port))
        except OSError:
            return False
    return True


def require_local_control_bind_addr(lan_bind_addr: str | None = None) -> str:
    """Returns the explicit IPv4 bind used by this deterministic local suite."""

    candidate = lan_bind_addr or rest_smoke.lan_bind_addr_from_env()
    # An explicit control IP needs no Windows desktop or MFC API contract.
    return require_unicast_ipv4(candidate or "", option_name="The explicit LAN address")


def choose_tcp_port_with_udp_offset(
    lan_bind_addr: str | None = None, offset: int = 4
) -> int:
    """Chooses a TCP port whose conventional ED2K UDP status port is free."""

    lan_bind_addr = require_local_control_bind_addr(lan_bind_addr)
    max_tcp_port = min(ED2K_LOCAL_PORT_MAX, 65535 - offset)
    if ED2K_LOCAL_PORT_MIN > max_tcp_port:
        raise RuntimeError("ED2K local port scan range cannot fit the UDP offset.")
    start = random.randrange(ED2K_LOCAL_PORT_MIN, max_tcp_port + 1)
    candidates = itertools.chain(
        range(start, max_tcp_port + 1), range(ED2K_LOCAL_PORT_MIN, start)
    )
    for port in candidates:
        if is_port_available(port, host=lan_bind_addr) and is_port_available(
            port + offset,
            host=lan_bind_addr,
            udp=True,
        ):
            return port
    raise RuntimeError("Could not allocate a TCP port with a free ED2K UDP offset.")


def choose_available_local_port(
    lan_bind_addr: str,
    used: set[int],
    *,
    udp: bool = False,
) -> int:
    """Chooses an unused local TCP/UDP port outside the Windows ephemeral range."""

    start = random.randrange(ED2K_LOCAL_PORT_MIN, ED2K_LOCAL_PORT_MAX + 1)
    candidates = itertools.chain(
        range(start, ED2K_LOCAL_PORT_MAX + 1), range(ED2K_LOCAL_PORT_MIN, start)
    )
    for candidate in candidates:
        if candidate not in used and is_port_available(
            candidate,
            host=lan_bind_addr,
            udp=udp,
        ):
            return candidate
    raise RuntimeError("Could not allocate a local port in the ED2K harness range.")


def choose_server_port_block(lan_bind_addr: str, used: set[int]) -> int:
    """Chooses one TCP base with every upstream server UDP companion free."""

    maximum_base = ED2K_LOCAL_PORT_MAX - 14
    start = random.randrange(ED2K_LOCAL_PORT_MIN, maximum_base + 1)
    candidates = itertools.chain(
        range(start, maximum_base + 1),
        range(ED2K_LOCAL_PORT_MIN, start),
    )
    for tcp_port in candidates:
        block = (tcp_port, *(tcp_port + offset for offset in (4, 8, 12, 14)))
        if any(port in used for port in block):
            continue
        if not is_port_available(tcp_port, host=lan_bind_addr):
            continue
        if not all(
            is_port_available(port, host=lan_bind_addr, udp=True) for port in block[1:]
        ):
            continue
        used.update(block)
        return tcp_port
    raise RuntimeError("Could not allocate a complete local ED2K server port block.")


def select_shared_identity_port(ports: dict[str, int], peer_address: str) -> None:
    """Exercise both native transfer directions with a single Rust peer port."""
    used = set(ports.values())
    # Offset listeners belong to the eD2K server, not to either client.
    used.update(ports["ed2k_tcp"] + offset for offset in (8, 12, 14))
    shared = rust_upload_soak.free_lan_port_with_udp_offset(peer_address, used, udp_offset=0)
    ports["client1_tcp"] = ports["client1_udp"] = shared


def choose_distinct_ports(
    lan_bind_addr: str | None = None,
    *,
    include_search_publisher: bool = False,
    include_source_publisher: bool = False,
    include_callback_requester: bool = False,
    include_buddy_callback_probe: bool = False,
    include_relayed_reask_probe: bool = False,
    include_metadata_target: bool = False,
    include_udp_source_target: bool = False,
) -> dict[str, int]:
    """Allocates the suite's local ports without intentional reuse."""

    ports: dict[str, int] = {}
    used: set[int] = set()

    def add(name: str, value: int) -> None:
        if value in used:
            raise RuntimeError(f"Port allocation collision for {name}: {value}")
        used.add(value)
        ports[name] = value

    lan_bind_addr = require_local_control_bind_addr(lan_bind_addr)
    ed2k_tcp = choose_tcp_port_with_udp_offset(lan_bind_addr)
    add("ed2k_tcp", ed2k_tcp)
    add("ed2k_udp", ed2k_tcp + 4)
    if include_metadata_target or include_udp_source_target:
        # The upstream server also owns +8/+12/+14. Reserve the anchor's full
        # block before choosing a second server even though callers consume
        # only its TCP and primary UDP ports directly.
        used.update(ed2k_tcp + offset for offset in (8, 12, 14))
        target_tcp = choose_server_port_block(lan_bind_addr, used)
        if include_metadata_target:
            ports["metadata_ed2k_tcp"] = target_tcp
            ports["metadata_ed2k_udp"] = target_tcp + 4
        else:
            ports["udp_source_target_tcp"] = target_tcp
            ports["udp_source_target_udp"] = target_tcp + 4
    for name in (
        "ed2k_admin",
        *(("metadata_ed2k_admin",) if include_metadata_target else ()),
        "client1_rest",
        "client2_rest",
        "client1_tcp",
        "client1_udp",
        "client2_tcp",
        "client2_udp",
        "client2_ec",
        *(("search_publisher_tcp",) if include_search_publisher else ()),
        *(("source_publisher_tcp",) if include_source_publisher else ()),
        *(("callback_requester_tcp",) if include_callback_requester else ()),
        *(
            ("buddy_callback_buddy_tcp", "buddy_callback_buddy_udp")
            if include_buddy_callback_probe
            else ()
        ),
        *(
            (
                "relayed_reask_source_tcp",
                "relayed_reask_source_udp",
                "relayed_reask_buddy_udp",
            )
            if include_relayed_reask_probe
            else ()
        ),
        *(("metadata_publisher_tcp",) if include_metadata_target else ()),
        *(("udp_source_peer_tcp",) if include_udp_source_target else ()),
    ):
        try:
            availability_host = "127.0.0.1" if name == "client2_ec" else lan_bind_addr
            add(
                name,
                choose_available_local_port(
                    availability_host,
                    used,
                    udp=name.endswith("_udp"),
                ),
            )
        except RuntimeError as exc:
            raise RuntimeError(f"Could not allocate port for {name}.") from exc
    return ports


def write_server_met(path: Path, *, address: str, port: int, name: str) -> None:
    """Writes a minimal eMule-compatible `server.met` containing one local server."""

    write_server_met_entries(
        path,
        [
            {
                "address": address,
                "port": port,
                "name": name,
                "priority": SERVER_PRIORITY_NORMAL,
            }
        ],
    )


def write_server_met_entries(path: Path, entries: list[dict[str, object]]) -> None:
    """Writes ordered deterministic server entries with explicit priorities."""

    if not entries:
        raise ValueError("server.met requires at least one server entry.")
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = bytearray()
    payload.extend(struct.pack("<BI", SERVER_MET_HEADER, len(entries)))
    for entry in entries:
        address = str(entry.get("address") or "")
        port = int(entry.get("port") or 0)
        name = str(entry.get("name") or "")
        priority = int(entry.get("priority", SERVER_PRIORITY_NORMAL))
        if not 0 < port <= 65535:
            raise ValueError("Server port must be in the range 1..65535.")
        if priority not in {
            SERVER_PRIORITY_NORMAL,
            SERVER_PRIORITY_HIGH,
            SERVER_PRIORITY_LOW,
        }:
            raise ValueError(
                "Server priority must be normal (0), high (1), or low (2)."
            )
        tags = [
            build_old_ed2k_string_tag(ST_SERVERNAME, name),
            build_old_ed2k_string_tag(
                ST_DESCRIPTION,
                str(entry.get("description") or "workspace deterministic ED2K server"),
            ),
            build_old_ed2k_u32_tag(ST_PREFERENCE, priority),
        ]
        if "udp_flags" in entry:
            tags.append(build_old_ed2k_u32_tag(ST_UDPFLAGS, int(entry["udp_flags"])))
        payload.extend(ipaddress.IPv4Address(address).packed)
        payload.extend(struct.pack("<HI", port, len(tags)))
        for tag in tags:
            payload.extend(tag)
    path.write_bytes(bytes(payload))


def build_old_ed2k_string_tag(name_id: int, value: str) -> bytes:
    """Builds one old-style eD2K string tag as stored in `server.met`."""

    encoded = value.encode("mbcs" if os.name == "nt" else "utf-8")
    if len(encoded) > 0xFFFF:
        raise ValueError("server.met tag string is too long.")
    return struct.pack("<BHBH", TAGTYPE_STRING, 1, name_id, len(encoded)) + encoded


def build_old_ed2k_u32_tag(name_id: int, value: int) -> bytes:
    """Builds one old-style eD2K uint32 tag as stored in `server.met`."""

    if not 0 <= value <= 0xFFFF_FFFF:
        raise ValueError("server.met uint32 tag value is out of range.")
    return struct.pack("<BHBI", TAGTYPE_UINT32, 1, name_id, value)


def parse_ed2k_file_link(link: str) -> dict[str, object]:
    """Parses the deterministic eD2K file link exported by client2."""

    parts = link.strip().split("|")
    if len(parts) < 6 or parts[0] != "ed2k://" or parts[1] != "file":
        raise ValueError(f"Unsupported eD2K file link: {link!r}")
    name = parts[2]
    size = int(parts[3])
    file_hash = parts[4].lower()
    if not ED2K_HASH_PATTERN.match(file_hash):
        raise ValueError(f"Invalid eD2K hash in exported link: {file_hash!r}")
    return {"name": name, "size": size, "hash": file_hash}


def extract_ed2k_link(body: dict[str, object]) -> str | None:
    """Returns the first eD2K file link from accepted REST response shapes."""

    for key in ("link", "ed2kLink"):
        value = body.get(key)
        if isinstance(value, str) and value.startswith("ed2k://|file|"):
            return value
    for key in ("links", "ed2kLinks"):
        value = body.get(key)
        if isinstance(value, list):
            for item in value:
                if isinstance(item, str) and item.startswith("ed2k://|file|"):
                    return item
    return None


def shared_file_row_ed2k_link(
    row: dict[str, object], *, file_name: str, file_hash: str
) -> str | None:
    """Builds an eD2K link from a published shared-file row when the route cannot."""

    if row.get("publishedEd2k") is False:
        return None
    size = row.get("sizeBytes", row.get("size"))
    if isinstance(size, bool) or not isinstance(size, int) or size <= 0:
        return None
    quoted_name = urllib.parse.quote(file_name, safe="")
    return f"ed2k://|file|{quoted_name}|{size}|{file_hash}|/"


def start_stopped_download(base_url: str, api_key: str, download_id: str) -> dict[str, object]:
    """Require the Start batch to admit this stopped job for execution."""
    rows = response_payload(rest_smoke.http_request(
        base_url, "/api/v1/downloads/start", method="POST", api_key=api_key,
        json_body={"ids": [download_id]},
    ), 207)
    item = rust_local_ed2k.require_download_batch({"data": rows}, download_id)
    if (item["status"], item["httpStatus"]) != ("accepted", 202):
        raise RuntimeError("Rust did not start the stopped browse fixture")
    return item


def response_payload(result: dict[str, object], expected_status: int) -> object:
    """Returns a REST payload without requiring harness-wide smoke assertions."""

    if int(result.get("status", 0)) != expected_status:
        raise AssertionError(rest_smoke.compact_http_result(result))
    raw = result.get("raw_json")
    if isinstance(raw, dict) and "data" in raw and "meta" in raw:
        return raw["data"]
    return result.get("json")


def rows_from_result(result: dict[str, object]) -> list[object]:
    """Extracts REST rows from either a raw array or paged envelope."""

    payload = response_payload(result, 200)
    if isinstance(payload, dict) and isinstance(payload.get("items"), list):
        return list(payload["items"])
    if isinstance(payload, list):
        return list(payload)
    raise AssertionError(rest_smoke.compact_http_result(result))


def ed2k_link_body_from_result(result: dict[str, object]) -> dict[str, object]:
    """Extracts an eD2K link route object from a successful REST response."""

    payload = response_payload(result, 200)
    if isinstance(payload, dict):
        return payload
    raise AssertionError(rest_smoke.compact_http_result(result))


def write_fixture_file(path: Path, size_bytes: int, *, seed: int = 0xED2B2026) -> str:
    """Writes deterministic low-compressibility bytes and returns the SHA-256 proof hash."""

    if size_bytes <= 0:
        raise ValueError("Fixture size must be greater than zero.")
    path.parent.mkdir(parents=True, exist_ok=True)
    import random

    remaining = size_bytes
    import hashlib

    digest = hashlib.sha256()
    rng = random.Random(seed)
    with path.open("wb") as handle:
        while remaining > 0:
            chunk_size = min(64 * 1024, remaining)
            chunk = bytes(rng.getrandbits(8) for _ in range(chunk_size))
            handle.write(chunk)
            digest.update(chunk)
            remaining -= chunk_size
    return digest.hexdigest()


def file_sha256(path: Path) -> str:
    """Returns one file's SHA-256 hex digest."""

    import hashlib

    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def retain_launch_input(source: Path, destination: Path) -> dict[str, object]:
    """Retains one pre-launch input outside the client-mutated profile tree."""

    return write_launch_input(source.read_bytes(), destination)


def write_launch_input(payload: bytes, destination: Path) -> dict[str, object]:
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_bytes(payload)
    return {
        "path": str(destination),
        "sizeBytes": len(payload),
        "sha256": file_sha256(destination),
    }


def wait_for_exported_link(path: Path, timeout_seconds: float) -> str:
    """Waits for client2 to export a non-empty eD2K link file."""

    def resolve():
        if not path.is_file():
            return None
        text = path.read_text(encoding="utf-8", errors="replace").strip()
        return text if text.startswith("ed2k://|file|") else None

    return live_common.wait_for(
        resolve, timeout_seconds, 1.0, "client2 exported eD2K link"
    )


def wait_for_mfc_mutation_ready(
    base_url: str, api_key: str, timeout_seconds: float
) -> dict[str, object]:
    """Waits until the MFC oracle has completed startup and accepts mutations."""

    observations: list[dict[str, object]] = []

    def resolve():
        try:
            result = rest_smoke.http_request(
                base_url,
                "/api/v1/app",
                api_key=api_key,
                request_timeout_seconds=10.0,
            )
        except (OSError, urllib.error.URLError) as exc:
            observations.append(
                {
                    "errorType": type(exc).__name__,
                    "errorMessage": str(exc) or repr(exc),
                }
            )
            return None

        response = rest_smoke.compact_http_result(result)
        payload = result.get("json")
        lifecycle = payload.get("lifecycle") if isinstance(payload, dict) else None
        observation: dict[str, object] = {"response": response}
        if isinstance(lifecycle, dict):
            observation["lifecycle"] = lifecycle
        observations.append(observation)

        if (
            int(result.get("status", 0)) != 200
            or not isinstance(lifecycle, dict)
            or lifecycle.get("state") != "running"
            or lifecycle.get("startupComplete") is not True
            or lifecycle.get("acceptingMutations") is not True
        ):
            return None
        return {
            "response": response,
            "lifecycle": lifecycle,
            "observations": observations[-20:],
        }

    try:
        return live_common.wait_for(
            resolve,
            timeout_seconds,
            1.0,
            "MFC oracle mutation readiness",
        )
    except Exception as exc:
        raise RuntimeError(
            "Timed out waiting for the MFC oracle to accept mutations. "
            f"Observations: {observations[-20:]!r}"
        ) from exc


def add_emule_shared_file(
    base_url: str, api_key: str, file_path: Path
) -> dict[str, object]:
    """Adds one eMuleBB seed file to the shared-file model through REST."""

    result = rest_smoke.http_request(
        base_url,
        SHARED_FILES_ROUTE,
        method="POST",
        api_key=api_key,
        json_body={"path": str(file_path.resolve())},
        request_timeout_seconds=30.0,
    )
    if int(result.get("status", 0)) != 200:
        raise RuntimeError(
            f"Adding eMuleBB shared file failed: {rest_smoke.compact_http_result(result)!r}"
        )
    return rest_smoke.compact_http_result(result)


def reload_emule_shared_files(base_url: str, api_key: str) -> dict[str, object]:
    """Requests a native eMuleBB shared-files reload through REST."""

    result = rest_smoke.http_request(
        base_url,
        f"{SHARED_FILES_ROUTE}/operations/reload",
        method="POST",
        api_key=api_key,
        json_body={},
        request_timeout_seconds=30.0,
    )
    if int(result.get("status", 0)) != 200:
        raise RuntimeError(
            f"Reloading eMuleBB shared files failed: {rest_smoke.compact_http_result(result)!r}"
        )
    return rest_smoke.compact_http_result(result)


def wait_for_emule_shared_file_link(
    base_url: str,
    api_key: str,
    *,
    file_name: str,
    timeout_seconds: float,
) -> dict[str, object]:
    """Waits until eMuleBB exposes a shared-file row and ED2K link for one file."""

    observations: list[dict[str, object]] = []

    def resolve():
        rows_result = rest_smoke.http_request(
            base_url,
            f"{SHARED_FILES_ROUTE}?offset=0&limit=100",
            api_key=api_key,
            request_timeout_seconds=10.0,
        )
        try:
            rows = rows_from_result(rows_result)
        except Exception as exc:
            observations.append(
                {
                    "error": type(exc).__name__,
                    "result": rest_smoke.compact_http_result(rows_result),
                    "observed_at": round(time.time(), 3),
                }
            )
            raise
        observations.append({"count": len(rows), "observed_at": round(time.time(), 3)})
        for row in rows:
            if not isinstance(row, dict) or row.get("name") != file_name:
                continue
            file_hash = row.get("hash")
            if not isinstance(file_hash, str) or not ED2K_HASH_PATTERN.match(file_hash):
                continue
            normalized_hash = file_hash.lower()
            link_result = rest_smoke.http_request(
                base_url,
                f"{SHARED_FILES_ROUTE}/{normalized_hash}/ed2k-link",
                api_key=api_key,
                request_timeout_seconds=10.0,
            )
            link_observation: dict[str, object] = {
                "count": len(rows),
                "hash": normalized_hash,
                "observed_at": round(time.time(), 3),
            }
            try:
                body = ed2k_link_body_from_result(link_result)
                link = extract_ed2k_link(body)
                if link is None:
                    link_observation["link_error"] = "missing_ed2k_link"
                    link_observation["link_body"] = body
                else:
                    link_observation["link_source"] = "route"
            except Exception as exc:
                link = None
                link_observation["link_error"] = type(exc).__name__
                link_observation["link_result"] = rest_smoke.compact_http_result(
                    link_result
                )
            if link is None:
                link = shared_file_row_ed2k_link(
                    row, file_name=file_name, file_hash=normalized_hash
                )
                if link is not None:
                    link_observation["link_source"] = "shared_file_row"
            observations.append(link_observation)
            if link is not None:
                return {
                    "file": dict(row),
                    "hash": normalized_hash,
                    "link": link,
                    "observations": observations[-20:],
                }
        return None

    try:
        return live_common.wait_for(
            resolve, timeout_seconds, 1.0, f"eMuleBB shared link for {file_name}"
        )
    except Exception as exc:
        raise RuntimeError(
            f"Timed out waiting for eMuleBB shared link. Observations: {observations[-20:]!r}"
        ) from exc


def wait_for_file(
    path: Path, timeout_seconds: float, description: str
) -> dict[str, object]:
    """Waits for a file artifact to be created."""

    def resolve():
        if not path.is_file():
            return None
        return {
            "path": str(path),
            "size": path.stat().st_size,
        }

    return live_common.wait_for(resolve, timeout_seconds, 0.5, description)


def compact_transfer_http(result: dict[str, object]) -> dict[str, object]:
    """Returns a compact REST result while preserving transfer JSON payloads for diagnostics."""

    compact: dict[str, object] = {
        "status": int(result["status"]),
        "content_type": result.get("content_type"),
    }
    payload = result.get("json")
    if isinstance(payload, dict):
        compact["json"] = payload
    elif isinstance(payload, list):
        compact["json"] = payload
    elif isinstance(result.get("body_text"), str):
        compact["body_text"] = str(result["body_text"])[:2000]
    return compact


def snapshot_file(path: Path, *, hash_limit_bytes: int) -> dict[str, object]:
    """Returns stable filesystem state for one path without reading very large files by accident."""

    if not path.exists():
        return {"path": str(path), "exists": False}
    stat = path.stat()
    snapshot: dict[str, object] = {
        "path": str(path),
        "exists": True,
        "is_file": path.is_file(),
        "size": stat.st_size,
        "last_write_time": stat.st_mtime,
    }
    if path.is_file() and stat.st_size <= hash_limit_bytes:
        snapshot["sha256"] = file_sha256(path)
    return snapshot


def snapshot_directory(path: Path, *, hash_limit_bytes: int) -> list[dict[str, object]]:
    """Returns a deterministic shallow file listing for one directory."""

    if not path.is_dir():
        return []
    rows = [
        snapshot_file(child, hash_limit_bytes=hash_limit_bytes)
        for child in sorted(path.iterdir(), key=lambda item: item.name.lower())
    ]
    return rows


def collect_client1_download_snapshot(
    *, base_url: str, api_key: str, download_id: str, incoming_path: Path, temp_dir: Path,
    hash_limit_bytes: int,
) -> dict[str, object]:
    """Inspect a Rust download using its allocated job ID."""
    return _collect_download_snapshot(
        base_url, api_key, "download", f"/api/v1/downloads/{download_id}",
        incoming_path, temp_dir, hash_limit_bytes,
    )


def collect_client1_transfer_snapshot(
    *, base_url: str, api_key: str, transfer_hash: str, incoming_path: Path, temp_dir: Path,
    hash_limit_bytes: int,
) -> dict[str, object]:
    """Inspect an MFC transfer using its eD2K hash."""
    return _collect_download_snapshot(
        base_url, api_key, "transfer", f"/api/v1/transfers/{transfer_hash}",
        incoming_path, temp_dir, hash_limit_bytes,
    )


def _collect_download_snapshot(
    base_url: str, api_key: str, label: str, route: str, incoming_path: Path, temp_dir: Path,
    hash_limit_bytes: int,
) -> dict[str, object]:
    """Record the requester REST evidence alongside the on-disk transfer state."""

    snapshot: dict[str, object] = {
        "observed_at": round(time.time(), 3),
        "incoming_file": snapshot_file(
            incoming_path, hash_limit_bytes=hash_limit_bytes
        ),
        "incoming_dir": snapshot_directory(
            incoming_path.parent, hash_limit_bytes=hash_limit_bytes
        ),
        "temp_dir": snapshot_directory(temp_dir, hash_limit_bytes=hash_limit_bytes),
    }
    endpoints = {label: route, "details": route + "/details", "sources": route + "/sources"}
    for name, endpoint in endpoints.items():
        try:
            snapshot[name] = compact_transfer_http(
                rest_smoke.http_request(
                    base_url, endpoint, api_key=api_key, request_timeout_seconds=10.0
                )
            )
        except Exception as exc:
            snapshot[name] = {
                "error_type": type(exc).__name__,
                "error_message": str(exc) or repr(exc),
            }
    return snapshot


def wait_for_completed_file(
    path: Path,
    *,
    expected_size: int,
    expected_sha256: str,
    timeout_seconds: float,
    snapshot_callback=None,
) -> dict[str, object]:
    """Waits until client1 completes the transferred file with exact bytes."""

    observations: list[dict[str, object]] = []
    deadline = time.monotonic() + timeout_seconds

    while time.monotonic() < deadline:
        if not path.is_file():
            row: dict[str, object] = {
                "exists": False,
                "observed_at": round(time.time(), 3),
            }
        else:
            size = path.stat().st_size
            row = {"exists": True, "size": size, "observed_at": round(time.time(), 3)}
            if size == expected_size:
                digest = file_sha256(path)
                row["sha256"] = digest
                if digest == expected_sha256:
                    row["observations"] = observations[-20:]
                    return row
        if snapshot_callback is not None:
            row["snapshot"] = snapshot_callback()
        observations.append(row)
        time.sleep(1.0)

    final_row: dict[str, object] = {
        "exists": path.is_file(),
        "observed_at": round(time.time(), 3),
    }
    if path.is_file():
        final_row["size"] = path.stat().st_size
        if final_row["size"] == expected_size:
            final_row["sha256"] = file_sha256(path)
    if snapshot_callback is not None:
        final_row["snapshot"] = snapshot_callback()
    observations.append(final_row)
    raise TransferCompletionTimeout(observations[-20:])


def discover_interface_ipv4(interface_name: str) -> str:
    """Finds an IPv4 address for a named interface or the first usable LAN interface."""

    candidates: set[ipaddress.IPv4Address] = set()
    if os.name == "nt":
        try:
            for value in windows_processes.collect_adapter_ipv4_addresses(
                interface_name
            ):
                candidates.add(ipaddress.IPv4Address(value))
        except Exception as exc:
            if interface_name.strip():
                raise RuntimeError(
                    f"Could not query Windows adapter IPv4 addresses for interface {interface_name!r}. "
                    "Pass --p2p-bind-interface-address to the suite if automatic discovery is unsuitable."
                ) from exc
    if not interface_name.strip():
        for host in {socket.gethostname(), socket.getfqdn()}:
            try:
                for family, _, _, _, sockaddr in socket.getaddrinfo(
                    host, None, socket.AF_INET
                ):
                    if family == socket.AF_INET and sockaddr:
                        candidates.add(ipaddress.IPv4Address(str(sockaddr[0])))
            except OSError:
                continue
    usable = [
        address
        for address in candidates
        if not (address.is_loopback or address.is_link_local or address.is_unspecified)
    ]
    if not usable:
        target = (
            f"interface {interface_name!r}"
            if interface_name.strip()
            else "a usable non-loopback LAN interface"
        )
        raise RuntimeError(
            f"Could not discover IPv4 address for {target}. "
            "Pass --p2p-bind-interface-address to the suite if automatic discovery is unsuitable."
        )
    usable.sort(
        key=lambda address: (
            0 if str(address).startswith("192.") else 1,
            0 if address.is_private else 1,
            str(address),
        )
    )
    return str(usable[0])


def require_unicast_ipv4(value: str, *, option_name: str) -> str:
    """Validates one concrete IPv4 endpoint without excluding loopback."""

    raw_address = str(value).strip()
    try:
        address = ipaddress.ip_address(raw_address)
    except ValueError as exc:
        raise ValueError(
            f"{option_name} must be an IPv4 address, got {raw_address!r}."
        ) from exc
    if (
        not isinstance(address, ipaddress.IPv4Address)
        or address.is_unspecified
        or address.is_multicast
    ):
        raise ValueError(
            f"{option_name} must be a usable unicast IPv4 address, got {raw_address!r}."
        )
    return str(address)


def resolve_lan_p2p_bind_address(
    *,
    lan_bind_addr: str,
    p2p_bind_interface_name: str = "",
    p2p_bind_interface_address: str | None = None,
) -> str:
    """Resolves a non-loopback P2P bind for routed LAN/VPN campaigns."""

    explicit_address = str(p2p_bind_interface_address or "").strip()
    if explicit_address:
        return rest_smoke.require_lan_bind_addr(
            explicit_address,
            option_name="--p2p-bind-interface-address",
        )
    interface_name = str(p2p_bind_interface_name or "").strip()
    if interface_name:
        return discover_interface_ipv4(interface_name)
    return rest_smoke.require_lan_bind_addr(lan_bind_addr)


def resolve_local_p2p_bind_address(
    *,
    p2p_bind_interface_name: str = "",
    p2p_bind_interface_address: str | None = None,
) -> str:
    """Resolves the P2P bind used by the deterministic local clients."""

    explicit_address = str(p2p_bind_interface_address or "").strip()
    if explicit_address:
        return require_unicast_ipv4(
            explicit_address, option_name="--p2p-bind-interface-address"
        )
    interface_name = str(p2p_bind_interface_name or "").strip()
    if interface_name:
        return discover_interface_ipv4(interface_name)
    return "127.0.0.1"


def resolve_ed2k_server_connect_address(override: str | None) -> str | None:
    """Validates an optional Windows override for the managed WSL endpoint."""

    value = str(override or "").strip()
    if not value:
        return None
    return require_unicast_ipv4(value, option_name="--ed2k-server-connect-address")


def resolve_managed_server_p2p_bind_address(
    *,
    current_address: str,
    server_address: str,
    server_port: int,
    p2p_bind_interface_name: str = "",
    p2p_bind_interface_address: str | None = None,
) -> str:
    """Uses the host route to a non-loopback managed server unless explicitly bound."""

    if p2p_bind_interface_name.strip() or str(p2p_bind_interface_address or "").strip():
        return current_address
    server_ip = ipaddress.ip_address(server_address)
    if server_ip.is_loopback:
        return current_address
    return require_unicast_ipv4(
        ed2k_server.resolve_route_bind_ip(server_address, server_port),
        option_name="managed ED2K server route",
    )


def provision_windows_high_id_address(*, amule_source_link: bool = False) -> tuple[LanIpPool, str, str]:
    """Provisions one temporary address on the Windows side of the WSL route."""
    _, windows_route_address = ed2k_server.resolve_managed_server_windows_route()
    # aMule filters TEST-NET-1 in source links and allows TEST-NET-2
    # for test peers. eD2K-server rejects RFC1918 hairpin addresses.
    candidate_network = AMULE_BROWSE_HIGH_ID_NETWORK if amule_source_link else RELAYED_REASK_HIGH_ID_NETWORK
    pool = LanIpPool(
        windows_route_address,
        prefix_length=32,
        candidate_network=candidate_network,
        first_octet4=RELAYED_REASK_HIGH_ID_FIRST_OCTET4,
        last_octet4=RELAYED_REASK_HIGH_ID_LAST_OCTET4,
    )
    try:
        (address,) = pool.acquire(1, probe_lan=False)
        return pool, address, windows_route_address
    except BaseException:
        pool.release()
        raise


def configure_client_profile(
    *,
    config_dir: Path,
    app_exe: Path,
    nick: str,
    tcp_port: int,
    udp_port: int,
    ed2k_enabled: bool,
    autoconnect: bool,
    rest_api_key: str | None = None,
    rest_port: int | None = None,
    lan_bind_addr: str = "",
    enable_diagnostic_rest_endpoints: bool = False,
    p2p_bind_interface_name: str = "",
    p2p_bind_addr: str = "",
    crypt_layer_supported: bool | None = None,
    crypt_layer_requested: bool | None = None,
    crypt_layer_required: bool | None = None,
    crypt_tcp_padding_length: int | None = None,
    add_servers_from_server: bool = False,
    network_kademlia: bool = False,
) -> None:
    """Applies deterministic network and optional REST settings to one profile."""

    bind_interface = p2p_bind_interface_name.strip()
    effective_p2p_bind_addr = "" if bind_interface else p2p_bind_addr.strip()
    values: list[tuple[str, str]] = [
        ("Nick", nick),
        ("Port", str(tcp_port)),
        ("UDPPort", str(udp_port)),
        ("ServerUDPPort", "65535"),
        ("ConfirmExit", "0"),
        ("Autoconnect", "1" if autoconnect else "0"),
        ("Reconnect", "0"),
        ("NetworkED2K", "1" if ed2k_enabled else "0"),
        ("NetworkKademlia", "1" if network_kademlia else "0"),
        ("AutoConnectStaticOnly", "0"),
        ("AddServersFromServer", "1" if add_servers_from_server else "0"),
        ("SafeServerConnect", "0"),
        ("FilterBadIPs", "0"),
        ("AllowLocalHostIP", "1"),
        ("GeoLocationLookupEnabled", "0"),
        ("IPFilterEnabled", "0"),
        ("DownloadCapacity", str(DETERMINISTIC_BANDWIDTH_CAPACITY_KIB)),
        ("UploadCapacity", str(DETERMINISTIC_BANDWIDTH_CAPACITY_KIB)),
        ("UploadCapacityNew", str(DETERMINISTIC_BANDWIDTH_CAPACITY_KIB)),
        ("MaxUpload", str(DETERMINISTIC_BANDWIDTH_LIMIT_KIB)),
        ("MaxDownload", str(DETERMINISTIC_BANDWIDTH_LIMIT_KIB)),
        ("CommitFiles", "2"),
        ("FileBufferSize", "16384"),
        ("FileBufferTimeLimit", "1"),
        ("AllocateFullFile", "0"),
        ("SparsePartFiles", "0"),
        ("CloseUPnPOnExit", "0"),
        ("SaveLogToDisk", "1"),
        ("SaveDebugToDisk", "1"),
        ("VerboseOptions", "1"),
        ("Verbose", "1"),
        ("FullVerbose", "1"),
        ("MaxLogFileSize", "10485760"),
        ("MaxLogBuff", "256"),
        ("LogFileFormat", "0"),
        ("BindInterface", bind_interface),
        ("BindAddr", effective_p2p_bind_addr),
        (
            "BlockNetworkWhenBindUnavailableAtStartup",
            "1" if bind_interface or effective_p2p_bind_addr else "0",
        ),
    ]
    if crypt_layer_supported is not None:
        values.append(("CryptLayerSupported", "1" if crypt_layer_supported else "0"))
    if crypt_layer_requested is not None:
        values.append(("CryptLayerRequested", "1" if crypt_layer_requested else "0"))
    if crypt_layer_required is not None:
        values.append(("CryptLayerRequired", "1" if crypt_layer_required else "0"))
    if crypt_tcp_padding_length is not None:
        values.append(("CryptTCPPaddingLength", str(crypt_tcp_padding_length)))
    live_common.apply_emule_preferences(config_dir, tuple(values))
    live_common.apply_section_preferences(
        config_dir,
        "UploadPolicy",
        (("MaxUploadClientsAllowed", str(DETERMINISTIC_MAX_UPLOAD_CLIENTS)),),
    )
    live_common.apply_section_preferences(
        config_dir,
        "UPnP",
        (("EnableUPnP", "0"),),
    )
    if rest_api_key is not None and rest_port is not None:
        live_common.apply_webserver_profile(
            config_dir,
            live_common.WebServerProfileSpec(
                app_exe=app_exe,
                api_key=rest_api_key,
                port=rest_port,
                lan_bind_addr=require_local_control_bind_addr(lan_bind_addr),
                enable_crash_test_endpoint=enable_diagnostic_rest_endpoints,
            ),
        )


def retry_rest_request(
    base_url: str,
    path: str,
    *,
    api_key: str,
    timeout_seconds: float,
    request_timeout_seconds: float = 30.0,
    **kwargs,
) -> dict[str, object]:
    """Retries transient REST socket failures during live client startup."""

    observations: list[dict[str, object]] = []

    def resolve():
        try:
            result = rest_smoke.http_request(
                base_url,
                path,
                api_key=api_key,
                request_timeout_seconds=request_timeout_seconds,
                **kwargs,
            )
        except (OSError, TimeoutError, urllib.error.URLError) as exc:
            observations.append(
                {
                    "type": type(exc).__name__,
                    "message": str(exc),
                    "observed_at": round(time.time(), 3),
                }
            )
            return None
        if observations:
            result = dict(result)
            result["transient_errors"] = observations[-5:]
        return result

    try:
        return live_common.wait_for(
            resolve, timeout_seconds, 0.5, f"REST request {path}"
        )
    except RuntimeError as exc:
        raise RuntimeError(
            f"{exc}. REST transient observations: {observations[-5:]}"
        ) from exc


def add_and_connect_server(
    base_url: str, api_key: str, *, address: str, port: int, timeout_seconds: float
) -> dict[str, object]:
    """Ensures the local ED2K server exists and waits until eMule connects to it."""

    server = {"address": address, "port": port, "name": "emulebb-local-e2e"}
    servers_result = retry_rest_request(
        base_url,
        "/api/v1/servers",
        api_key=api_key,
        timeout_seconds=timeout_seconds,
    )
    server_rows = rows_from_result(servers_result)
    matching_rows = [
        row
        for row in server_rows
        if isinstance(row, dict)
        and str(row.get("address") or "").lower() == address.lower()
        and int(row.get("port") or 0) == port
    ]
    add_summary: dict[str, object]
    if matching_rows:
        add_summary = {"preloaded": True, "server": dict(matching_rows[0])}
    else:
        add_result = retry_rest_request(
            base_url,
            "/api/v1/servers",
            method="POST",
            api_key=api_key,
            json_body=server,
            timeout_seconds=timeout_seconds,
        )
        if int(add_result.get("status", 0)) != 200:
            raise RuntimeError(
                f"Adding local ED2K server failed: {rest_smoke.compact_http_result(add_result)!r}"
            )
        rest_smoke.require_json_object(add_result, 200)
        add_summary = rest_smoke.compact_http_result(add_result)

    connect_result = retry_rest_request(
        base_url,
        f"/api/v1/servers/{address}:{port}/operations/connect",
        method="POST",
        api_key=api_key,
        json_body={},
        timeout_seconds=timeout_seconds,
    )
    if int(connect_result.get("status", 0)) != 200:
        raise RuntimeError(
            f"Connecting local ED2K server failed: {rest_smoke.compact_http_result(connect_result)!r}"
        )
    connect_summary = rest_smoke.compact_http_result(connect_result)
    connect_payload = response_payload(connect_result, 200)
    if not isinstance(connect_payload, dict):
        raise RuntimeError(
            f"Connecting local ED2K server returned a non-object payload: {connect_summary!r}"
        )
    connected = wait_for_emule_server_connected(
        base_url,
        api_key,
        expected_server=server,
        timeout_seconds=timeout_seconds,
    )
    return {
        "server": server,
        "servers_before_connect": rest_smoke.compact_http_result(servers_result),
        "add": add_summary,
        "connect": connect_summary,
        "connected": connected,
    }


def observe_client_id_classes(
    server_control: ed2k_server.Ed2kServerControl,
    *,
    client1: dict[str, object],
    client1_port: int,
    client2: dict[str, object],
    client2_port: int,
) -> dict[str, object]:
    """Records server-assigned ID classes without making transfer depend on them."""

    def compact_client(client: dict[str, object], port: int) -> dict[str, object]:
        return {
            "name": str(client.get("client_name") or client.get("nick") or ""),
            "ip": str(client.get("ip") or ""),
            "port": int(port),
            "high_id": client.get("high_id") is True,
        }

    clients = {
        "client1": compact_client(client1, client1_port),
        "client2": compact_client(client2, client2_port),
    }
    evidence: dict[str, object] = {
        "high_id_required_for_transfer": False,
        "all_high_id": all(client["high_id"] is True for client in clients.values()),
        "clients": clients,
    }
    verification: dict[str, object] = {"available": False}
    try:
        stats = server_control.stats()
        data = stats.get("data") if isinstance(stats, dict) else None
        if isinstance(data, dict):
            for key in (
                "highid_observe_verified",
                "highid_observe_verified_marker",
                "highid_observe_mismatch",
                "highid_observe_no_answer",
                "highid_observe_skipped",
                "highid_observe_reasons",
            ):
                if key in data:
                    verification[key] = data[key]
            verification["available"] = len(verification) > 1
    except Exception as exc:
        verification["error"] = {
            "type": type(exc).__name__,
            "message": str(exc) or repr(exc),
        }
    evidence["server_highid_verification"] = verification
    return evidence


def wait_for_emule_server_connected(
    base_url: str,
    api_key: str,
    *,
    expected_server: dict[str, object],
    timeout_seconds: float,
) -> dict[str, object]:
    """Waits for the deterministic ED2K server while preserving poll observations."""

    observations: list[dict[str, object]] = []
    expected_address = str(expected_server.get("address") or "").lower()
    expected_port = int(expected_server.get("port") or 0)

    def resolve():
        result = rest_smoke.http_request(
            base_url,
            "/api/v1/status",
            api_key=api_key,
            request_timeout_seconds=10.0,
        )
        try:
            payload = response_payload(result, 200)
        except Exception as exc:
            observations.append(
                {
                    "error": type(exc).__name__,
                    "result": rest_smoke.compact_http_result(result),
                    "observed_at": round(time.time(), 3),
                }
            )
            return None
        if not isinstance(payload, dict):
            observations.append(
                {
                    "error": "non_object_payload",
                    "result": rest_smoke.compact_http_result(result),
                    "observed_at": round(time.time(), 3),
                }
            )
            return None

        status_payload = rest_smoke.get_server_status_payload(payload)
        snapshot = rest_smoke.compact_server_status(status_payload)
        snapshot["observed_at"] = round(time.time(), 3)
        observations.append(snapshot)

        current_server = status_payload.get("currentServer")
        matches_expected = False
        if isinstance(current_server, dict):
            matches_expected = (
                str(current_server.get("address") or "").lower() == expected_address
                and int(current_server.get("port") or 0) == expected_port
            )
        if status_payload.get("connected") and matches_expected:
            return {
                "status": rest_smoke.compact_http_result(result),
                "observations": observations[-30:],
            }
        return None

    try:
        return live_common.wait_for(
            resolve, timeout_seconds, 1.0, "deterministic ED2K server connected state"
        )
    except RuntimeError as exc:
        raise RuntimeError(
            f"Timed out waiting for deterministic ED2K server connection. Observations: {observations[-30:]!r}"
        ) from exc


def add_transfer(
    base_url: str, api_key: str, link: str, transfer_hash: str
) -> dict[str, object]:
    """Queue an eD2K link through the MFC transfer REST surface."""

    result = rest_smoke.http_request(
        base_url,
        "/api/v1/transfers",
        method="POST",
        api_key=api_key,
        json_body={"link": link, "paused": False, "categoryId": 0},
        request_timeout_seconds=30.0,
    )
    summary = rest_smoke.compact_http_result(result)
    payload = response_payload(result, 200)
    rows = (
        (payload.get("items") or payload.get("results"))
        if isinstance(payload, dict)
        else None
    )
    if not isinstance(rows, list) or not rows:
        raise AssertionError(summary)
    item = rows[0]
    if (
        not isinstance(item, dict)
        or item.get("ok") is not True
        or str(item.get("hash") or "").lower() != transfer_hash.lower()
    ):
        raise AssertionError(summary)
    return {"response": summary, "item": item}


def post_rust_download(base_url: str, api_key: str, link: str, *,
                       intent: str) -> tuple[dict[str, object], list[dict[str, object]]]:
    """Submit one link and leave success-envelope checks to the calling campaign."""
    # Same bounded backoff as release smoke. Retry only an unambiguous
    # refusal before creation. A lost reply can mean the job already exists.
    retry_delays = (0.25, 0.5, 1.0, 2.0)
    refusals = []
    for attempt in range(len(retry_delays) + 1):
        result = rest_smoke.http_request(
            base_url, "/api/v1/downloads", method="POST", api_key=api_key,
            json_body={"source": {"type": "ed2k-link", "link": link}, "intent": intent},
            request_timeout_seconds=30.0, retry_transient=False,
        )
        status = result.get("status")
        if status in (200, 201):
            break
        raw = result.get("raw_json")
        error = raw.get("error") if isinstance(raw, dict) else None
        if (
            status != 503 or not isinstance(error, dict)
            or error.get("code") != "PERSISTENCE_BUSY" or error.get("details") != {}
            or attempt == len(retry_delays)
        ):
            raise AssertionError({"response": rest_smoke.compact_http_result(result), "busyRetries": refusals})
        delay = retry_delays[attempt]
        refusals.append({"status": status, "code": error["code"], "retryAfterSeconds": delay})
        time.sleep(delay)
    return result, refusals


def add_download(base_url: str, api_key: str, link: str, expected_hash: str, *,
                 intent: str = "started") -> dict[str, object]:
    """Admit one Rust job and retain the allocated ID returned by the daemon."""
    result, refusals = post_rust_download(base_url, api_key, link, intent=intent)
    item = response_payload(result, result["status"])
    job_id = item.get("id") if isinstance(item, dict) else None
    if (not isinstance(job_id, str) or not re.fullmatch(r"[1-9][0-9]{0,18}", job_id)
            or int(job_id) > 9223372036854775807
            or item.get("hash") != expected_hash.lower()):
        raise AssertionError(rest_smoke.compact_http_result(result))
    return {
        "response": rest_smoke.compact_http_result(result), "item": item, "jobId": job_id,
        "busyRetries": refusals,
    }


def admit_late_file(base, key, job, digest, size, pair, alternate_hash, *, timeout):
    """Bracket B admission with evidence of A's active partial payload on the same job."""
    def partial():
        row = rust_local_ed2k.download_detail(base, key, job, expected_hash=digest)
        if row["state"] == "completed":
            raise RuntimeError("First delivery preceded late admission")
        if row["state"] != "downloading":
            return None
        present = rust_local_ed2k.download_part_totals(base, key, job)["presentBytes"]
        return present if 0 < present < size else None

    pair["beforeBytes"] = rust_local_ed2k.wait_for(
        partial, timeout_seconds=min(90, timeout), interval_seconds=0.1,
        description="partial primary download before late file", retry_exceptions=(),
    )
    pair["alternateRequestedAt"] = datetime.now().astimezone().isoformat(timespec="milliseconds")
    second = add_download(base, key, pair["alternateTransferLink"], alternate_hash)
    pair["alternateAdmittedAt"] = datetime.now().astimezone().isoformat(timespec="milliseconds")
    pair["afterBytes"] = partial()
    if pair["afterBytes"] is None or pair["afterBytes"] < pair["beforeBytes"]:
        raise RuntimeError("Lost primary transfer during late admission")
    return second


def wait_for_download(base_url: str, api_key: str, *, download_id: str,
                      expected_hash: str, expected_name: str, expected_size: int,
                      timeout_seconds: float) -> dict[str, object]:
    """Require one exact Rust job by its allocated identity."""
    observations: list[dict[str, object]] = []

    def resolve() -> dict[str, object] | None:
        result = rest_smoke.http_request(base_url, f"/api/v1/downloads/{download_id}",
                                         api_key=api_key, request_timeout_seconds=10.0)
        row = response_payload(result, 200)
        if not isinstance(row, dict):
            raise AssertionError(rest_smoke.compact_http_result(result))
        observations.append({**row, "observed_at": round(time.time(), 3)})
        if (row.get("id") == download_id and row.get("hash") == expected_hash.lower()
                and row.get("name") == expected_name and row.get("sizeBytes") == expected_size):
            return {**row, "observations": observations[-20:]}
        return None

    return live_common.wait_for(resolve, timeout_seconds, 0.25, f"Rust download {download_id}")


def wait_for_download_sources(base_url: str, api_key: str, *, download_id: str,
                              expected_hash: str, expected_name: str, expected_size: int,
                              timeout_seconds: float) -> dict[str, object]:
    """Require an applied source on the exact Rust job and bounded source page."""
    observations: list[dict[str, object]] = []

    def resolve() -> dict[str, object] | None:
        job_result = rest_smoke.http_request(base_url, f"/api/v1/downloads/{download_id}",
                                             api_key=api_key, request_timeout_seconds=10.0)
        job = response_payload(job_result, 200)
        if (not isinstance(job, dict) or job.get("id") != download_id
                or job.get("hash") != expected_hash.lower() or job.get("name") != expected_name
                or job.get("sizeBytes") != expected_size):
            return None
        result = rest_smoke.http_request(base_url, f"/api/v1/downloads/{download_id}/sources",
                                         api_key=api_key, request_timeout_seconds=10.0)
        raw = result.get("raw_json")
        rows = raw.get("data") if isinstance(raw, dict) else None
        meta = raw.get("meta") if isinstance(raw, dict) else None
        if (result.get("status") != 200 or not isinstance(rows, list) or not isinstance(meta, dict)
                or meta.get("apiVersion") != "v1"
                or meta.get("hasMore") not in (True, False)
                or (meta["hasMore"] is False and meta.get("nextCursor") is not None)
                or (meta["hasMore"] is True and not isinstance(meta.get("nextCursor"), str))):
            raise AssertionError(rest_smoke.compact_http_result(result))
        observations.append({"sourceCount": len(rows), "observed_at": round(time.time(), 3)})
        if any(isinstance(row, dict) and isinstance(row.get("id"), str) and row["id"] for row in rows):
            return {**job, "sources": len(rows), "observations": observations[-20:]}
        return None

    return live_common.wait_for(resolve, timeout_seconds, 0.25, f"Rust download {download_id} source")


def native_browse_silent_mp3(*, reverse: bool = False) -> bytes:
    """Build tagged silence, with no media files or encoder dependencies."""
    # Both KnownFile.cpp (stock) and mediaprobe/tags.cpp (aMule) read
    # ID3v2.3 text. Use Latin-1, the v2.3 encoding for these ASCII fields.
    frames = bytearray()
    for tag, text in ((b"TPE1", "Example Artist"), (b"TALB", "Example Album"), (b"TIT2", "Example Title")):
        value = b"\0" + text.encode("ascii")
        frames.extend(tag + struct.pack(">I", len(value)) + b"\0\0" + value)
    size = bytes((len(frames) >> shift) & 127 for shift in (21, 14, 7, 0))
    # MPEG-1 Layer III silence at 48 kHz and 128 kbps. One extra frame
    # gives the reverse file a distinct hash while retaining three whole seconds.
    return b"ID3\x03\0\0" + size + frames + (b"\xff\xfb\x94\x00" + bytes(380)) * (131 if reverse else 130)


def configure_native_browse_metadata(
    artifacts: Path, identity: str, config: Path, executable: Path, digest: str,
) -> str:
    """Rate only the generated media hash in the publisher's fresh profile."""
    from emule_test_harness.ini import upsert_ini_section_value, write_utf16_ini_text

    if identity not in {"stock_emule", "amule"} or not re.fullmatch(r"[a-f0-9]{32}", digest):
        raise ValueError("Invalid native browse publisher or fixture hash")
    run = artifacts.resolve()
    profile = run / "profiles" / CLIENT_IDENTITIES[identity].profile_id
    expected = profile / "profile-base" / "config" if identity == "stock_emule" else profile / "config"
    config = config.resolve(strict=True)
    if not run.is_relative_to(get_workspace_output_root().resolve()) or config != expected:
        raise RuntimeError("Refusing to change a profile outside the native browse run")
    # Stock AbstractFile.cpp and aMule KnownFile.cpp load Rate from a
    # file-hash group. Native CreateOfferedFilePacket scales it by 51.
    ratings = config / ("fileinfo.ini" if identity == "stock_emule" else "amule.conf")
    preferences = config / "preferences.ini" if identity == "stock_emule" else ratings
    if ratings.resolve() != ratings or preferences.resolve() != preferences:
        raise RuntimeError("Native browse settings must belong to the disposable profile")
    contents = read_ini_text(ratings) if ratings.is_file() else ""
    contents = upsert_ini_section_value(contents, digest.upper(), "Rate", "4")
    if identity == "stock_emule":
        live_common.apply_emule_preferences(config, (("ExtractMetaData", "1"),))
        write_utf16_ini_text(ratings, contents)
        return "stock-id3"
    if not ratings.is_file():
        raise RuntimeError("Missing generated aMule configuration")
    contents = upsert_ini_section_value(contents, "MediaMetadata", "Enabled", "1")
    rust_client.write_private_text(ratings, contents)
    # AutoDetectPath in MediaProbe.cpp looks beside the native Windows client.
    return "amule-helper-present" if executable.with_name("amule-media-probe.exe").is_file() else "amule-helper-missing"


def require_native_browse_metadata(row: dict, probe: str) -> None:
    """Check the exact tags available from this publisher for the rated fixture."""
    expected: dict[str, object] = {"rating": 4}
    observed = row.get("peerMetadata")
    if probe not in {"stock-id3", "amule-helper-present", "amule-helper-missing"}:
        raise ValueError("Unknown native media probe")
    # An installed aMule can also resolve its helper by a build-relative path.
    # If it emitted media, require the complete set even without a sibling.
    if probe != "amule-helper-missing" or observed != expected:
        expected.update(artist="Example Artist", album="Example Album", title="Example Title",
                        lengthSeconds=3, bitrateKbps=128)
        if probe != "stock-id3":
            expected["codec"] = "mp3"
    if observed != expected or any(type(observed[key]) is not type(value) for key, value in expected.items()):
        raise RuntimeError(f"Native browse metadata mismatch for {probe}: {repr(observed)[:320]}")


def native_browse_catalog(root: Path, buckets: int) -> tuple[list[Path], dict[str, tuple[int, str, str]]]:
    """Create named, independently hashed files and return their leaf directories."""
    from emule_test_harness.scripted_actions import file_digests

    generator = load_script_module("native_peer_browse_fixture", "create-long-paths-tree.py")
    generator.build_shared_directory_browse_stress(
        root,
        bucket_count=buckets,
        files_per_bucket=NATIVE_BROWSE_FILES_PER_BUCKET,
        min_file_count=buckets * NATIVE_BROWSE_FILES_PER_BUCKET,
    )
    leaves = set()
    expected = {}
    # Retain the bucket sizes and full 100,000-row ceiling, including the
    # transferred sparse control. Change one generated .bin into tagged silence.
    selected = generator.make_browse_stress_file_name(0, 0)
    for path in root.glob("group_*/bucket_*/*.bin"):
        if path.name == selected:
            media = path.with_name(NATIVE_BROWSE_MEDIA)
            if media.exists():
                raise RuntimeError("Native browse fixture requires a fresh catalog")
            path = path.rename(media)
            path.write_bytes(native_browse_silent_mp3())
        size, digest, _ = file_digests(path)
        leaves.add(path.parent)
        expected[path.name] = (size, digest, path.parent.name)
    if NATIVE_BROWSE_MEDIA not in expected or len(expected) != buckets * NATIVE_BROWSE_FILES_PER_BUCKET:
        raise RuntimeError("Native browse fixture did not produce the requested unique names")
    return sorted(leaves), expected


def wait_for_stock_browse_catalog(app, expected_count: int) -> None:
    """Observe the stock global share count after its hashing queue drains."""
    ui = load_script_module("stock_peer_browse_search_ui", "search-ui-live.py")

    def ready() -> bool:
        main = live_common.find_process_main_window(app)
        if main is None:
            return False
        # Stock resource.h IDC_TRAFFIC_TEXT and SharedFilesCtrl.cpp ShowFilesCount.
        count = ui.find_control(main.handle, 2069, "Static")
        return app.window(handle=count).window_text().rstrip().endswith(f"({expected_count})")

    live_common.wait_for(ready, NATIVE_BROWSE_READY_SECONDS, 1, "stock shared catalog ready")


def native_browse_fixture_link(fixture: Path, expected_sha256: str) -> str:
    """Build the direct-link identity independently of the server's offer quota."""
    from emule_test_harness.scripted_actions import file_digests

    size, file_hash, sha256 = file_digests(fixture)
    if sha256 != expected_sha256:
        raise RuntimeError("Native browse transfer fixture changed after generation")
    return amule_client.file_link(fixture.name, size, file_hash)


def require_wire_identity(
    packets: list[dict[str, object]],
    *,
    peer: str,
    server: str,
    mode: str,
    build_version: str,
) -> dict[str, object]:
    """Validate the outgoing Rust HELLO, stock response, and Rust server login."""
    mod_version = None if mode == "stockEmule072a" else f"emulebb-rust-{build_version.lower()}"
    hellos = []
    stock_responses = []
    logins = []
    for packet in packets:
        if packet["protocol_marker"] != ed2k_wire.PROTO_EDONKEY:
            continue
        address, direction, opcode = packet["remote_addr"], packet["direction"], packet["opcode"]
        if address == peer and direction == "send" and opcode == ed2k_wire.OP_HELLO:
            frame = bytes.fromhex(str(packet["payload_hex"]))
            if len(frame) < 33 or frame[0] != 16:
                raise ValueError("Rust sent a malformed peer HELLO prefix.")
            hellos.append(ed2k_wire.decode_login_request(frame[1:-6]))
        elif address == peer and direction == "recv" and opcode == ed2k_wire.OP_HELLOANSWER:
            stock_responses.append(packet)
        elif address == server and packet["flow"] == "server" and direction == "send" and opcode == ed2k_wire.OP_LOGINREQUEST:
            logins.append(ed2k_wire.decode_login_request(bytes.fromhex(str(packet["payload_hex"]))))
    if not hellos or not stock_responses or not logins:
        raise RuntimeError("Rust wire identity proof requires a HELLO exchange with stock and an eD2K server login.")

    def tags(packet: dict[str, object], tag_name: int) -> list[object]:
        return [tag["value"] for tag in packet["tags"] if tag["name"] == tag_name]

    expected_mod_tags = [] if mod_version is None else [mod_version]
    for message in (*hellos, *logins):
        if tags(message, ed2k_wire.CT_NAME) != [WIRE_IDENTITY_NICKNAME] or tags(message, 0xFB) != [0x00012000]:
            raise RuntimeError("Wire nickname or numeric stock version differs from the selected identity proof.")
    for hello in hellos:
        if tags(hello, 0x55) != expected_mod_tags:
            raise RuntimeError("Rust peer HELLO mod tag differs from the selected mode and build version.")
    if any(tags(login, 0x55) for login in logins):
        raise RuntimeError("Rust sent a peer-only mod tag in a server login.")
    return {
        "mode": mode, "buildVersion": build_version, "nickname": WIRE_IDENTITY_NICKNAME,
        "peerNumericVersion": 0x00012000, "peerModVersion": mod_version,
        "helloCount": len(hellos), "stockHelloAnswerCount": len(stock_responses), "serverLoginCount": len(logins),
    }


def decode_native_sx2_receipt(
    packets, *, seed: str, server: str, target_id: int, target_port: int, target_hash: bytes,
    file_hash: bytes, callback_seq: int,
) -> dict[str, object]:
    """Decode the solicited v4 row from Rust's independent wire trace before the callback."""
    request, answer = [], []
    for packet in packets:
        if packet["remote_addr"] != seed or packet.get("protocol_marker") != ed2k_wire.PROTO_EMULE:
            continue
        if (packet["direction"], packet["opcode"]) == ("send", ed2k_wire.OP_REQUESTSOURCES2):
            request.append(packet)
        if (packet["direction"], packet["opcode"]) == ("recv", ed2k_wire.OP_ANSWERSOURCES2):
            answer.append(packet)
    if len(request) != 1 or len(answer) != 1:
        raise RuntimeError(f"Expected one SX2 exchange on the seed, saw {len(request)} requests and {len(answer)} replies")
    sent, received = request[0], answer[0]
    if (sent["flow"] != "native_download" or received["flow"] != sent["flow"]
            or not sent["trace_key"] or sent["trace_key"] != received["trace_key"]
            or sent["outcome"] != "send_succeeded" or received["outcome"] != "accepted"):
        raise RuntimeError("The SX2 request and response did not complete on the original seed trace")
    if (not sent["event_seq"] < received["event_seq"] < callback_seq
            or sent["payload_hex"] != "040000" + file_hash.hex()):
        raise RuntimeError("Missing solicited SX2 request for the original file before the callback")
    layout = struct.Struct("<B16sHIH4sH16sB")
    payload = bytes.fromhex(received["payload_hex"])
    if len(payload) != layout.size:
        raise RuntimeError("Expected one complete SX2 v4 result")
    version, digest, count, low_id, port, address, service, peer, flags = layout.unpack(payload)
    observed = f"{socket.inet_ntoa(address)}:{service}"
    if ((version, digest, count, low_id, port, observed, peer, flags)
            != (4, file_hash, 1, target_id, target_port, server, target_hash, 0)
            or not 0 < low_id < ed2k_wire.LOW_ID_CEILING):
        raise RuntimeError("SX2 result did not identify this server, LowID, listener and file")
    return {"request": sent["event_seq"], "reply": received["event_seq"], "version": version,
            "server": observed, "lowId": low_id, "port": port, "userHash": peer.hex(), "hash": digest.hex()}



def require_native_sx2_callback_transfer(
    rust_diagnostics_dir: Path,
    *,
    process_id: int,
    server: str,
    seed: str,
    target_port: int,
    target_id: int,
    target_hash: bytes,
    file_hash: bytes,
) -> dict[str, object]:
    """Correlate the server request, the native inbound HELLO, and original download startup."""
    capture = converged_live_wire.load_current_diag_capture(
        rust_diagnostics_dir, side="rust", process_id=process_id, allow_incomplete_active_tail=True,
    )
    packets = ed2k_tcp_packet_views(capture.records)
    callback_id = struct.pack("<I", target_id).hex()
    callbacks = [
        packet for packet in packets
        if packet["flow"] == "server" and packet["remote_addr"] == server
        and packet["direction"] == "send" and packet["protocol_marker"] == ed2k_wire.PROTO_EDONKEY
        and packet["opcode"] == ed2k_wire.OP_CALLBACKREQUEST and packet["payload_hex"] == callback_id
    ]
    native_hellos = [
        packet for packet in packets
        if packet["flow"] == "listener" and packet["direction"] == "recv"
        and packet["protocol_marker"] == ed2k_wire.PROTO_EDONKEY and packet["opcode"] == ed2k_wire.OP_HELLO
        and packet["payload_hex"].startswith("10" + target_hash.hex())
    ]
    if len(callbacks) != 1 or len(native_hellos) != 1:
        raise RuntimeError(
            f"Expected one eD2K callback and matching native HELLO; found {len(callbacks)} and {len(native_hellos)}"
        )
    callback, hello = callbacks[0], native_hellos[0]
    send_outcomes = [
        record for record in capture.records
        if record.get("family") == "ed2k_tcp" and record.get("event") == "send_outcome"
        and record["body"].get("traceKey") == callback["trace_key"]
        and record["body"].get("sendAttemptId") == callback.get("send_attempt_id")
        and record["body"].get("outcome") == "send_succeeded"
    ]
    by_file = [
        packet for packet in packets
        if packet["remote_addr"] == hello["remote_addr"] and packet["direction"] == "send"
        and packet["flow"] == "source_probe" and packet["phase"] == "file_request"
        and str(packet["peer_hash"] or "").lower() == target_hash.hex()
        and packet["event_seq"] > hello["event_seq"]
        and str(packet["file_hash"] or "").lower() == file_hash.hex()
    ]
    if len(send_outcomes) != 1 or callback["event_seq"] >= hello["event_seq"] or not by_file:
        raise RuntimeError("Native callback did not causally start the original download on its inbound connection")
    empty_server_sources = [
        packet for packet in packets
        if packet["trace_key"] == callback["trace_key"] and packet["direction"] == "recv"
        and packet["opcode"] == ed2k_wire.OP_FOUNDSOURCES and packet["payload_hex"] == file_hash.hex() + "00"
        and packet["event_seq"] < callback["event_seq"]
    ]
    if not empty_server_sources:
        raise RuntimeError("The same Rust server connection did not prove an empty source lookup")
    decoded = decode_native_sx2_receipt(
        packets, seed=seed, server=server, target_id=target_id, target_port=target_port, target_hash=target_hash,
        file_hash=file_hash, callback_seq=callback["event_seq"],
    )
    return {
        "solicitedSource": decoded,
        "callbackRequest": callback, "nativeHello": hello, "originalFileStartup": by_file[0],
        "callbackSendOutcome": send_outcomes[0],
        "emptyServerSourceReplies": empty_server_sources,
        "diagnosticSegments": [str(path) for path in capture.selected_segments],
    }


def native_sx2_callback_notification(
    follow_output: str, *, server: str, target_hash: bytes, target_id: int, expected_callback: bytes,
) -> dict[str, object] | None:
    """Identify the native login and exact callback reply on one reassembled TCP stream."""
    nodes = {}
    senders = (bytearray(), bytearray())
    for line in follow_output.splitlines():
        node = re.fullmatch(r"Node ([01]): (.+)", line)
        if node is not None:
            nodes[node[2]] = int(node[1])
            continue
        if re.fullmatch(r"\s*[0-9a-fA-F]+", line):
            senders[int(line[0].isspace())].extend(bytes.fromhex(line))
    if server not in nodes:
        return None

    def frames(data: bytearray):
        offset = 0
        while len(data) - offset >= 6:
            size = int.from_bytes(data[offset + 1 : offset + 5], "little") + 5
            if size < 6 or offset + size > len(data):
                raise ed2k_wire.Ed2kWireError("Callback capture has an incomplete TCP frame")
            yield ed2k_wire.decode_frame_bytes(bytes(data[offset : offset + size]))
            offset += size

    server_side = nodes[server]
    client_data = senders[1 - server_side]
    if (
        len(client_data) < 22 or client_data[0] != ed2k_wire.PROTO_EDONKEY
        or client_data[5] != ed2k_wire.OP_LOGINREQUEST or client_data[6:22] != target_hash
    ):
        return None
    login = next(frames(client_data))
    assignment = None
    for frame in frames(senders[server_side]):
        if frame.opcode == ed2k_wire.OP_IDCHANGE and frame.payload[:4] == struct.pack("<I", target_id):
            assignment = frame
        if frame.opcode == ed2k_wire.OP_CALLBACKREQUESTED and frame.payload == expected_callback and assignment:
            return {"login": login.evidence("tx"), "assignment": assignment.evidence("rx"), "notification": frame.evidence("rx")}
    raise RuntimeError("The captured native login did not receive the expected server callback notification")


def capture_native_sx2_callback(
    capture_path: Path, *, server: str, target_hash: bytes, target_id: int, requester: tuple[str, int],
) -> dict[str, object]:
    """Require the matching 0x35 on the native target's own server connection."""
    tshark = ("tshark", "-n", "-r", str(capture_path))
    stream_ids = native_windows_network.run_checked((*tshark, "-T", "fields", "-e", "tcp.stream")).stdout.splitlines()
    expected_callback = ipaddress.IPv4Address(requester[0]).packed + struct.pack("<H", requester[1])
    for stream_id in sorted({value for value in stream_ids if value.isascii() and value.isdecimal()}, key=int):
        follow = native_windows_network.run_checked((*tshark, "-q", "-z", f"follow,tcp,raw,{stream_id}")).stdout
        evidence = native_sx2_callback_notification(
            follow, server=server, target_hash=target_hash, target_id=target_id, expected_callback=expected_callback,
        )
        if evidence is not None:
            return {**evidence, "tcpStream": int(stream_id), "capture": str(capture_path)}
    raise RuntimeError("No TCP capture stream matched the selected native callback target login")


def verify_native_browse_catalog(fetch, first_page, expected, *, sparse_name: str, probe: str) -> dict:
    """Compare the full listing and retain only the two independently identified controls."""
    witnesses = {}
    total = len(expected)
    remaining = expected.copy()
    offset, page = 0, first_page
    while offset < total:
        files = page.get("files")
        if (page.get("status") != "complete" or page.get("total") != total
                or page.get("offset") != offset or not isinstance(files, list) or not files):
            raise RuntimeError(f"Invalid native browse page at {offset} for {total} files")
        for row in files:
            name = row.get("displayName")
            directory = row.get("directory") or ""
            leaf = directory.replace("\\", "/").rstrip("/").rsplit("/", 1)[-1]
            actual = (row.get("sizeBytes"), row.get("fileHash"), leaf)
            if actual != remaining.pop(name, None):
                raise RuntimeError(f"Unexpected, duplicate or mismatched native browse row {name!r}: {actual!r}")
            if name == NATIVE_BROWSE_MEDIA:
                require_native_browse_metadata(row, probe)
                witnesses["rated"] = row
            elif "peerMetadata" in row:
                raise RuntimeError(f"Sparse native browse row unexpectedly carries metadata: {name!r}")
            elif name == sparse_name:
                witnesses["sparse"] = row
        offset += len(files)
        if offset < total:
            page = fetch(offset)
    if remaining:
        raise RuntimeError(f"Native browse omitted {len(remaining)} catalog entries")
    if set(witnesses) != {"rated", "sparse"}:
        raise RuntimeError("Native browse must contain both rated and sparse controls")
    return witnesses


def require_native_browse_transfer_progress(
    diagnostics: Path, *, process_id: int, peer: str | None, file_hash: str, upload: bool = False,
    reverse: ReverseBrowseEvidence | None = None,
) -> dict[str, object]:
    """Require accepted transfer payload between directory requests and replies."""
    from datetime import datetime

    from emule_test_harness.diag_event_runs import load_diag_event_segment, select_latest_diag_run

    if reverse is not None and (not upload or peer is not None or file_hash != reverse.fixture.anchor_hash):
        raise ValueError("Reverse browse requires the listener's own anchor and negotiated peer")
    paths = select_latest_diag_run(diagnostics.glob("*.jsonl"), client="rust", process_id=process_id)
    flow = "listener" if upload else "native_download"
    request_outcome, reply_outcome = ("accepted", "send_succeeded") if upload else ("send_succeeded", "accepted")
    browse_start = browse_end = None
    covered_bytes = files_at_last_reply = 0
    for path in paths:
        for event in load_diag_event_segment(path, allow_incomplete_tail=True):
            keys, body = event.get("keys", {}), event.get("body", {})
            # Scheduler outcomes use the advertised endpoint, not the TCP source port.
            # This isolated upload has exactly one peer for the anchor hash.
            if (upload and event.get("event") == "upload_request_outcome"
                    and body.get("outcome") == "requestWindowFull"
                    and str(keys.get("fileHash")).casefold() == file_hash.casefold()):
                raise RuntimeError(f"Native browse upload lost a request (requestWindowFull): "
                                   f"{body.get('requestedBytes')} bytes")
            if body.get("flow") != flow or (peer is not None and keys.get("peer") != peer):
                continue
            if reverse is not None and not reverse.observe(event, process_id):
                continue
            operation, outcome = body.get("opcodeName"), body.get("outcome")
            if operation == "OP_ASKSHAREDDIRS" and outcome == request_outcome:
                if browse_start is not None:
                    raise RuntimeError("More than one native browse start on the download")
                browse_start = event
                peer = keys["peer"]
            elif browse_start is not None and outcome == reply_outcome:
                if operation == "OP_SENDINGPART" and keys.get("fileHash") == file_hash:
                    covered_bytes += body["payloadLen"] - 24
                elif operation == "OP_ASKSHAREDFILESDIRANS":
                    browse_end, files_at_last_reply = event, covered_bytes
    if browse_start is None or browse_end is None or files_at_last_reply <= 0:
        raise RuntimeError("No accepted file bytes between native directory browse start and last reply")
    return {
        "firstSequence": browse_start["seq"],
        "lastSequence": browse_end["seq"],
        "payloadBytesDuringBrowse": files_at_last_reply,
        "elapsedSeconds": (datetime.fromisoformat(browse_end["ts"]) - datetime.fromisoformat(browse_start["ts"])).total_seconds(),
        **({"reverseMetadata": reverse.finish()} if reverse is not None else {}),
    }


def observe_native_peer_browse(
    base_url: str, api_key: str, download_id: str, *,
    host: str, port: int, file_hash: str, name: str, size: int,
    expected_catalog: dict[str, tuple[int, str, str]] | None = None,
    media_probe: str | None = None,
    disconnected: bool = False,
) -> dict[str, object]:
    """Browse the native publisher and match the fixture in its catalog."""
    sources = f"/api/v1/downloads/{download_id}/sources"

    def eligible_source() -> dict[str, object] | None:
        result = rest_smoke.http_request(base_url, sources, api_key=api_key)
        return next((row for row in rows_from_result(result)
                     if isinstance(row, dict) and row.get("address") == host
                     and row.get("port") == port and row.get("viewSharedFiles") is (not disconnected)
                     and isinstance(row.get("id"), str) and row["id"]), None)

    source = live_common.wait_for(eligible_source, 30, 0.1, "native browse source")
    path = f"{sources}/{source['id']}/operations/browse"
    started = response_payload(rest_smoke.http_request(base_url, path, method="POST", api_key=api_key), 200)
    browse_id = started.get("browseId") if isinstance(started, dict) else None
    if not isinstance(browse_id, str) or not browse_id.isascii() or not browse_id.isdecimal():
        raise RuntimeError("Rust did not return a peer browse identifier")

    def fetch_page(offset: int) -> dict[str, object]:
        query = "limit=200"
        if offset:
            query += f"&offset={offset}"
        result = rest_smoke.http_request(base_url, f"{path}/{browse_id}?{query}", api_key=api_key)
        page = response_payload(result, 200)
        if not isinstance(page, dict) or page.get("browseId") != browse_id:
            raise RuntimeError("Peer browse page has a different request identity")
        return page

    def completed_page() -> dict[str, object] | None:
        page = fetch_page(0)
        return None if page.get("status") == "pending" else page

    started_at = time.monotonic()
    # aMule can still be answering the 9,964-row fixture after two
    # minutes while the same connection continues to deliver file parts.
    completion_timeout = NATIVE_BROWSE_CATALOG_TIMEOUT_SECONDS if expected_catalog is not None else 30
    page = live_common.wait_for(
        completed_page, completion_timeout, 0.1, "completed native peer browse",
    )
    if page.get("status") != "complete":
        raise RuntimeError(f"Native peer browse ended with status {page.get('status')!r}")
    files = page.get("files")
    if not isinstance(files, list):
        raise RuntimeError("Native peer browse did not return a file list")
    if expected_catalog is not None:
        if media_probe is None:
            raise RuntimeError("Missing native publisher metadata setup")
        controls = verify_native_browse_catalog(
            fetch_page, page, expected_catalog, sparse_name=name, probe=media_probe,
        )
        elapsed = round(time.monotonic() - started_at, 3)
        snapshots = [
            verify_saved_peer_browse(base_url, api_key, f"{host}:{port}", row, exact=True,
                                     user_hash=source.get("userHash"))
            for row in controls.values()
        ]
        if snapshots[0] != snapshots[1]:
            raise RuntimeError("Native browse controls came from different saved snapshots")
        return {"status": page["status"], "browseId": browse_id, "userHash": source.get("userHash"),
                "total": page["total"], "verifiedCatalog": True,
                "elapsedSecondsIncludingPaging": elapsed, "mediaProbe": media_probe,
                "metadataControls": controls, "savedMetadataControls": snapshots[0]}
    matches = [
        row for row in files
        if isinstance(row, dict)
        and (row.get("fileHash"), row.get("displayName"), row.get("sizeBytes")) == (file_hash, name, size)
    ]
    if len(matches) != 1:
        raise RuntimeError("Native peer browse did not list exactly one matching fixture")
    report = {"status": page["status"], "browseId": browse_id, "userHash": source.get("userHash"),
              "total": page["total"], "file": matches[0]}
    if disconnected:
        report["disconnectedAtStart"] = True
    return report


def verify_saved_peer_browse(base_url: str, api_key: str, endpoint: str,
                             fixture: dict[str, object], *, automatic: bool = False, exact: bool = False,
                             user_hash: str | None = None) -> dict[str, object]:
    """Cross-check the roster and saved-list routes used by the embedded WebUI."""
    def read_saved() -> dict[str, object] | None:
        roster = response_payload(rest_smoke.http_request(
            base_url, "/api/v1/peers?limit=200", api_key=api_key,
        ), 200)
        if not isinstance(roster, list):
            raise RuntimeError("Known peer roster did not return a data array")
        peer = next((row for row in roster if row["endpoint"] == endpoint
                     and row["lastSuccessfulAt"] is not None), None)
        if peer is None:
            return None
        if user_hash and peer["userHash"].lower() != user_hash.lower():
            raise RuntimeError("Saved native browse publisher differs from the live source")
        if automatic and (peer["friendName"] is not None or peer["lastAttemptStatus"] != "complete"
                          or peer["lastAttemptAt"] is None):
            raise RuntimeError("Automatic browse did not record a completed non-friend attempt")
        query = urllib.parse.urlencode({"filter": fixture["displayName"], "limit": 10})
        page = response_payload(rest_smoke.http_request(
            base_url, f"/api/v1/peers/{peer['id']}/browse-snapshot?{query}", api_key=api_key,
        ), 200)
        files = page["files"]
        if (page["savedAt"] != peer["lastSuccessfulAt"] or len(files) != 1
                or any(files[0].get(key) != value for key, value in fixture.items())
                or (exact and (page.get("offset") != 0 or page.get("total") != 1 or files[0] != fixture))):
            raise RuntimeError("Saved peer browse differs from the completed listing")
        return {"peerId": peer["id"], "savedAt": page["savedAt"], "verifiedFixture": True}

    return live_common.wait_for(read_saved, 60 if automatic else 15, 0.1, "saved peer browse")


@dataclass(frozen=True)
class ReverseBrowseFixture:
    anchor_name: str
    anchor_hash: str
    anchor_sha256: str
    anchor_size: int
    source_link: str
    canary: dict[str, object]
    expected_count: int | None
    rated: dict[str, object] | None = None


class ReverseBrowseEvidence:
    """Join a native HELLO, requests, exact Rust offers and anchor progress on one listener connection."""

    operations = {
        "OP_HELLO": (ed2k_wire.OP_HELLO, "recv"),
        "OP_ASKSHAREDDIRS": (ed2k_wire.OP_ASKSHAREDDIRS, "recv"),
        "OP_ASKSHAREDDIRSANS": (ed2k_wire.OP_ASKSHAREDDIRSANS, "send"),
        "OP_ASKSHAREDFILESDIR": (ed2k_wire.OP_ASKSHAREDFILESDIR, "recv"),
        "OP_ASKSHAREDFILESDIRANS": (ed2k_wire.OP_ASKSHAREDFILESDIRANS, "send"),
        "OP_SENDINGPART": (ed2k_wire.OP_SENDINGPART, "send"),
    }

    def __init__(self, fixture: ReverseBrowseFixture, *, identity: str, host: str, port: int, user_hash: bytes):
        if (identity not in {"amule", "stock_emule"} or not fixture.rated or not fixture.expected_count
                or len(user_hash) != 16):
            raise ValueError("Reverse browse requires a native requester and the two catalog controls")
        self.fixture, self.identity = fixture, identity
        self.host, self.port, self.user_hash = host, port, user_hash
        self.expected = {bytes.fromhex(row["hash"]): row for row in (fixture.canary, fixture.rated)}
        self.hellos = {}
        self.endpoint = None
        self.labels = None
        self.pending = {}
        self.controls = {}
        self.total = 0
        self.replies = 0

    def observe(self, event: dict, process_id: int) -> bool:
        """Consume only packets needed by the existing single pass over Rust diagnostics."""
        body, keys = event["body"], event["keys"]
        peer = keys.get("peer", "")
        operation = self.operations.get(body.get("opcodeName"))
        if (not operation or event.get("family") != "ed2k_tcp" or event.get("event") != "packet"
                or event.get("client") != "rust" or event.get("processId") != process_id
                or peer.rpartition(":")[0] != self.host):
            return False
        opcode, direction = operation
        if opcode != ed2k_wire.OP_HELLO and peer not in self.hellos:
            if opcode == ed2k_wire.OP_ASKSHAREDDIRS:
                raise RuntimeError("No native HELLO matching the reverse browse profile and port")
            return False
        # The 10 MiB anchor outlives the browse. Avoid decoding transfer payloads
        # outside the interval in which directory replies can still advance.
        if opcode == ed2k_wire.OP_SENDINGPART and (
                peer != self.endpoint or keys.get("fileHash") != self.fixture.anchor_hash
                or (self.replies and not self.pending and not self.labels)):
            return False
        packet = ed2k_tcp_packet_view(event)
        if (packet is None or packet["protocol_marker"] != ed2k_wire.PROTO_EDONKEY
                or packet["opcode"] != opcode or packet["direction"] != direction
                or packet["outcome"] != ("accepted" if direction == "recv" else "send_succeeded")):
            raise RuntimeError("Incomplete or mismatched native reverse browse packet")
        payload = bytes.fromhex(packet["payload_hex"])
        if ed2k_wire.encode_frame(opcode, payload).hex() != packet["clear_frame_hex"]:
            raise RuntimeError("Native reverse browse packet differs from its clear frame")
        if opcode == ed2k_wire.OP_HELLO:
            if peer == self.endpoint:
                raise RuntimeError("Native reverse browse connection changed during the transfer")
            self.hellos.pop(peer, None)
            digest, port, version = ed2k_wire.decode_browse_requester(payload)
            if digest != self.user_hash or port != self.port:
                return False
            # Both selected native builds use compact numeric tags and integer duration.
            if (version >> 24 != (3 if self.identity == "amule" else 0)
                    or (version & 0x00FFFF80) < ((42 << 10) | (7 << 7))):
                raise RuntimeError("Unexpected native reverse browse software or capabilities")
            self.hellos[peer] = (event["seq"], version, packet["transport_mode"])
            return False
        if (packet["peer_hash"] != self.user_hash.hex()
                or packet["transport_mode"] != self.hellos[peer][2]):
            raise RuntimeError("Reverse browse peer identity or transport changed")
        if opcode == ed2k_wire.OP_ASKSHAREDDIRS:
            self.endpoint = peer
        elif peer != self.endpoint:
            return False
        elif opcode == ed2k_wire.OP_ASKSHAREDDIRSANS:
            if self.labels is not None:
                raise RuntimeError("Duplicate Rust browse directory list")
            self.labels = ed2k_wire.decode_browse_directories(payload)
        elif opcode == ed2k_wire.OP_ASKSHAREDFILESDIR:
            label = ed2k_wire.decode_browse_directory_request(payload)
            if not self.labels or label not in self.labels:
                raise RuntimeError("Unannounced or repeated native browse directory request")
            self.labels.remove(label)
            self.pending[label] = event["seq"]
        elif opcode == ed2k_wire.OP_ASKSHAREDFILESDIRANS:
            label, count, rows = ed2k_wire.decode_browse_directory_reply(payload, controls=set(self.expected))
            request = self.pending.pop(label, None)
            if request is None or request >= event["seq"]:
                raise RuntimeError("Native browse directory reply has no matching request")
            self.total += count
            self.replies += 1
            for digest, tags in rows.items():
                self._control(digest, tags, label, request, event["seq"])
        elif opcode == ed2k_wire.OP_SENDINGPART:
            if len(payload) <= 24 or payload[:16].hex() != self.fixture.anchor_hash:
                raise RuntimeError("Invalid native reverse browse anchor payload")
            start, end = struct.unpack_from("<II", payload, 16)
            if end - start != len(payload) - 24 or end > self.fixture.anchor_size:
                raise RuntimeError("Invalid native reverse browse anchor range")
        return True

    def _control(self, digest: bytes, tags: dict, label: bytes, request: int, reply: int) -> None:
        row = self.expected[digest]
        role = "rated" if row is self.fixture.rated else "sparse"
        expected = {ed2k_wire.FT_FILENAME: row["displayName"], ed2k_wire.FT_FILESIZE: row["sizeBytes"]}
        media = {}
        if role == "rated":
            # Stock names the media fields. aMule uses numeric IDs. The
            # verified local MP3 extractor deliberately leaves codec absent.
            fields = (range(0xD0, 0xD5) if self.identity == "amule"
                      else ("Artist", "Album", "Title", "length", "bitrate"))
            values = ("Example Artist", "Example Album", "Example Title", 3, 128)
            media = {ed2k_wire.FT_FILERATING: 4 * 51, **dict(zip(fields, values, strict=True))}
            expected.update(media)
        actual = {key: value for key, (_, value) in tags.items() if key != ed2k_wire.FT_FILETYPE}
        if (role in self.controls or not re.fullmatch(rb"Shared [0-9]{4}", label) or actual != expected
                or any(type(actual[k]) is not type(v) for k, v in expected.items())
                or any(bool(raw & ed2k_wire.TAG_SHORT_NAME) != isinstance(k, int) for k, (raw, _) in tags.items())
                or any(isinstance(v, int) and tags[k][0] & 0x7F != ed2k_wire.TAGTYPE_UINT8 for k, v in media.items())):
            raise RuntimeError(f"Reverse browse {role} control has duplicate or mismatched native tags")
        self.controls[role] = {
            "fileHash": digest.hex(), "displayName": row["displayName"], "sizeBytes": row["sizeBytes"],
            "directory": label.decode("ascii"), "requestSequence": request, "replySequence": reply,
            "wireMetadata": {f"0x{k:02x}" if isinstance(k, int) else k: actual[k] for k in media},
        }

    def finish(self) -> dict:
        import hashlib

        if (self.pending or self.labels is None or self.labels - {b"!Incomplete Files"}
                or self.total != self.fixture.expected_count or set(self.controls) != {"rated", "sparse"}):
            raise RuntimeError("Native reverse browse did not return the complete catalog and both metadata controls")
        sequence, version, transport = self.hellos[self.endpoint]
        return {"identity": self.identity, "helloSequence": sequence, "versionTag": version, "transport": transport,
                "peerIdentitySha256": hashlib.sha256(self.user_hash).hexdigest(), "peer": self.endpoint,
                "total": self.total, "directoryReplies": self.replies, "controls": self.controls}


def publish_reverse_browse_fixture(
    base_url: str, api_key: str, share: Path, *, host: str, port: int,
    canary_size: int = 4096, buckets: int = 0,
) -> ReverseBrowseFixture:
    """Publish an anchor with a direct link and a separate unrequested canary."""
    from emule_test_harness.rust_rest_contract import iter_library_files
    from emule_test_harness.scripted_actions import file_digests

    anchor = share / "RustBrowseAnchor.bin"
    canary = share / "Canary" / ("000000RustBrowseCanary.bin" if buckets else "RustBrowseCanary.bin")
    media = canary.with_name("000001RustBrowseMedia.mp3")
    expected_count = None
    if buckets:
        count_route = "/api/v1/library/files?view=shared&limit=1&countTotal=true"
        before = rust_local_ed2k.request_json(base_url, "GET", count_route, api_key).get("meta", {}).get("total")
        if type(before) is not int or before not in (0, 1):
            raise RuntimeError("Unexpected existing share count in the isolated reverse-browse profile")
        generator = load_script_module("native_peer_browse_fixture", "create-long-paths-tree.py")
        catalog = share / "catalog"
        generated_count = buckets * NATIVE_BROWSE_FILES_PER_BUCKET
        generator.build_shared_directory_browse_stress(
            catalog, bucket_count=buckets, files_per_bucket=NATIVE_BROWSE_FILES_PER_BUCKET,
            min_file_count=generated_count,
        )
        # Replace two generated entries and keep the sparse UI canary first.
        canary.parent.mkdir(parents=True)
        first_bucket = catalog / "group_000_browse buckets" / "bucket_00000"
        (first_bucket / generator.make_browse_stress_file_name(0, 0)).rename(canary)
        (first_bucket / generator.make_browse_stress_file_name(0, 2)).rename(media)
        media.write_bytes(native_browse_silent_mp3(reverse=True))
        if before:
            # Rust also shares the fresh file completed by the forward transfer.
            (first_bucket / generator.make_browse_stress_file_name(0, 1)).unlink()
        expected_count = generated_count + 1
    anchor_sha256 = write_fixture_file(anchor, 10 * 1024 * 1024, seed=148)
    write_fixture_file(canary, canary_size, seed=149)
    publication = rust_local_ed2k.publish_shared_tree(
        base_url, api_key, root=share, file_name=anchor.name,
        timeout_seconds=NATIVE_BROWSE_READY_SECONDS if buckets else 60,
    )
    root_id = str(publication["directories"]["id"])
    if expected_count is not None:
        def full_catalog():
            page = rust_local_ed2k.request_json(base_url, "GET", count_route, api_key)
            if page.get("meta", {}).get("total") != expected_count:
                return False
            # The library count can see committed memberships before the peer
            # serving catalog has been rebuilt. Wait for both observations.
            scan = rust_local_ed2k.request_json(base_url, "GET", "/api/v1/library/scan", api_key)
            progress = scan.get("reloadProgress") or {}
            return (
                scan.get("hashingCount") == 0
                and progress.get("phase") == "idle"
                and progress.get("running") is False
                and progress.get("pending") is False
            )

        live_common.wait_for(full_catalog, NATIVE_BROWSE_READY_SECONDS, 1, "Rust reverse browse catalog ready")
    anchor_row = publication["sharedFiles"]["matched"]
    # Stock parses sources from the extension after the first slash.
    link = f"{anchor_row['ed2kLink']}|sources,{host}:{port}|/"
    rows = iter_library_files(
        lambda path: rust_local_ed2k.request_json(base_url, "GET", "/api/v1" + path, api_key),
        view="shared", root_id=root_id, search=canary.name,
    )
    expected = rust_local_ed2k.require_library_file(rows, canary.name)
    rated = None
    if buckets:
        if (expected["sizeBytes"], expected["hash"]) != file_digests(canary)[:2]:
            raise RuntimeError("Reverse browse canary differs from the local fixture")
        size, digest, _ = file_digests(media)
        route = f"/api/v1/library/files/{digest}"
        # The shared-file edit contract requires the comment and rating together.
        rust_local_ed2k.request_json(
            base_url, "PATCH", route, api_key, {"comment": "", "rating": 4}, expected_status=204,
        )
        detail = rust_local_ed2k.request_json(base_url, "GET", route, api_key)
        rated = {"displayName": media.name, "hash": digest, "sizeBytes": size}
        if (any(detail.get(key) != value for key, value in rated.items()) or detail.get("rating") != 4
                or detail.get("present") is not True or detail.get("sharingEnabled") is not True):
            raise RuntimeError("Rust did not publish the exact rated reverse browse control")
    return ReverseBrowseFixture(
        anchor.name, str(anchor_row["hash"]), anchor_sha256, anchor.stat().st_size,
        link, expected, expected_count, rated,
    )


def observe_native_identity(
    *, args, paths, diagnostics, process_id, base_url, p2p_address, ports, client, app, control,
    initial_hash, report,
) -> None:
    """Reverse one real transfer on the same two profiles and compare the admission modes."""
    import hashlib

    from emule_test_harness import diag_event_runs, secident_audit

    def events():
        for part in diag_event_runs.select_latest_diag_run(
            diagnostics.glob("*.jsonl"), client="rust", process_id=process_id,
        ):
            yield from diag_event_runs.load_diag_event_segment(part, allow_incomplete_tail=True)

    identity = {
        "peer_hash": native_network_user_hash(Path(client["config_dir"]), args.client2_identity),
        "peer_port": ports["client2_tcp"], "expected_ip": p2p_address,
    }
    report["processId"] = process_id
    report["peerIdentitySha256"] = hashlib.sha256(identity["peer_hash"]).hexdigest()
    report["download"] = secident_audit.verified_native_transfer(
        events(), **identity, file_hash=initial_hash, upload=False,
    )
    if report["download"]["requestMode"] != "key-and-signature":
        raise RuntimeError("Fresh Rust profile did not request the native peer's public key")
    anchor = publish_reverse_browse_fixture(
        base_url, args.api_key, paths.source_artifacts_dir / "identity-share",
        host=p2p_address, port=ports["client1_tcp"],
    )
    report["expectedUploadSha256"] = anchor.anchor_sha256
    incoming = Path(client["incoming_dir"]) / anchor.anchor_name
    if incoming.exists():
        raise RuntimeError("Expected an unused native transfer destination")
    if args.client2_identity == "stock_emule":
        submit_stock_download_link(app, anchor.source_link)
    else:
        amule_client.run_command(
            control, ec_port=ports["client2_ec"], ec_password=args.api_key, command=f"add {anchor.source_link}",
        )

    def selected_score():
        rows = rows_from_result(rest_smoke.http_request(base_url, "/api/v1/uploads", api_key=args.api_key))
        active = [row for row in rows if isinstance(row, dict)
                  and row.get("requestedFileHash", "").lower() == anchor.anchor_hash.lower()
                  and row.get("uploadState") == "uploading" and row.get("sessionUploadedBytes", 0) > 0]
        if not active:
            return None
        if len(active) != 1:
            raise RuntimeError("Ambiguous active upload for the returning native peer")
        detail = rust_local_ed2k.request_json(base_url, "GET", f"/api/v1/uploads/{active[0]['id']}", args.api_key)
        return secident_audit.verified_upload_score(detail, **identity, file_hash=anchor.anchor_hash)

    report["active"] = live_common.wait_for(
        selected_score, args.transfer_completion_timeout_seconds, 0.25, "active native upload and scoring details",
    )
    if report["active"]["scoreBreakdown"]["creditRatio"] <= 1:
        raise RuntimeError("Verified peer did not receive credit from the preceding download")
    report["delivery"] = wait_for_completed_file(
        incoming, expected_size=anchor.anchor_size, expected_sha256=anchor.anchor_sha256,
        timeout_seconds=args.transfer_completion_timeout_seconds,
    )
    report["upload"] = secident_audit.verified_native_transfer(
        events(), **identity, file_hash=anchor.anchor_hash, upload=True,
    )
    if (report["upload"]["requestMode"] != "signature-only"
            or report["upload"]["hello"] <= report["download"]["partRequest"]):
        raise RuntimeError("Expected a new connection using the original verified key")


def wait_for_reverse_browse_upload(base_url: str, api_key: str, file_hash: str) -> None:
    """Start the native browse after Rust has already served part of the anchor."""
    def active_anchor():
        rows = rows_from_result(rest_smoke.http_request(base_url, "/api/v1/uploads", api_key=api_key))
        return any(
            isinstance(row, dict)
            and row.get("requestedFileHash") == file_hash
            and row.get("uploadState") == "uploading"
            and row.get("sessionUploadedBytes", 0) > 0
            for row in rows
        )

    live_common.wait_for(active_anchor, 45, 0.1, "active Rust reverse-browse anchor upload")


def stock_client_id_after(log: Path, previous: os.stat_result) -> int | None:
    """Read a stock OP_IDCHANGE acknowledgement written after a reconnect."""
    with log.open("rb") as stream:
        current = os.fstat(stream.fileno())
        same_file = (current.st_dev, current.st_ino) == (previous.st_dev, previous.st_ino)
        offset = previous.st_size if same_file and current.st_size >= previous.st_size else 0
        offset = max(offset, current.st_size - 128 * 1024)
        stream.seek(offset + offset % 2)
        tail = stream.read(128 * 1024).decode("utf-16-le", errors="replace")
    client_ids = re.findall(r"New client ID is ([1-9][0-9]*)\s*$", tail, flags=re.MULTILINE)
    return int(client_ids[-1]) if client_ids else None


def stock_process_main_window(app):
    """Resolve and verify the main window of this isolated stock process."""
    import win32process

    main = live_common.find_process_main_window(app)
    pid = live_common.resolve_app_process_id(app)
    if main is None or pid is None or win32process.GetWindowThreadProcessId(main.handle)[1] != pid:
        raise RuntimeError("Stock command requires the isolated client's main window")
    return main, pid


def submit_stock_download_link(app, link: str) -> None:
    """Admit a link in the specified stock process through its Direct Download dialog."""
    import win32con
    import win32gui
    import win32process

    main, pid = stock_process_main_window(app)
    # Stock MenuCmds.h and resource.h at ac3d52e. Post the modal command
    # first so its message loop can accept the link from this process.
    win32gui.PostMessage(main.handle, win32con.WM_COMMAND, 10247, 0)  # MP_HM_DIRECT_DOWNLOAD

    def direct_download_dialog() -> int | None:
        dialogs = []

        def visit(hwnd, _):
            if (win32gui.GetWindow(hwnd, win32con.GW_OWNER) == main.handle
                    and win32process.GetWindowThreadProcessId(hwnd)[1] == pid
                    and win32gui.IsWindowVisible(hwnd) and win32gui.GetClassName(hwnd) == "#32770"):
                dialogs.append(hwnd)
            return True

        win32gui.EnumWindows(visit, None)
        return next((hwnd for hwnd in dialogs if win32gui.GetDlgItem(hwnd, 2010)), None)

    dialog = live_common.wait_for(direct_download_dialog, 10, 0.1, "stock Direct Download dialog")
    edit = win32gui.GetDlgItem(dialog, 2010)  # IDC_ELINK
    win32gui.SendMessage(edit, win32con.WM_SETTEXT, 0, link)
    if win32gui.SendMessage(edit, win32con.WM_GETTEXTLENGTH, 0, 0) != len(link):
        raise RuntimeError("Stock Direct Download did not accept the fixture link")
    win32gui.PostMessage(win32gui.GetDlgItem(dialog, win32con.IDOK), win32con.BM_CLICK, 0, 0)
    live_common.wait_for(lambda: not win32gui.IsWindowVisible(dialog), 10, 0.1, "stock link admission")


def observe_stock_browsing_rust(
    app, base_url: str, api_key: str, fixture: ReverseBrowseFixture, *,
    server_control: ed2k_server.Ed2kServerControl, stock_log_dir: Path, rust_nickname: str,
) -> dict[str, object]:
    """Use the native stock source command and look for an unrequested canary."""
    import win32con
    import win32gui

    ui = load_script_module("stock_peer_browse_search_ui", "search-ui-live.py")
    anchor_name, link, expected = fixture.anchor_name, fixture.source_link, fixture.canary

    main, pid = stock_process_main_window(app)
    # Stock's connected LowID source filter rejects its local IP even when
    # the direct source uses another port. Use the explicit link offline.
    win32gui.SendMessage(main.handle, win32con.WM_COMMAND, 10209, 0)  # MP_HM_CON
    server_control.wait_for_client_absent(CLIENT_IDENTITIES["stock_emule"].nick, 10)
    submit_stock_download_link(app, link)
    # Stock schedules peer connections only while connected to a network.
    stock_log = stock_log_dir / STOCK_EMULE_LOG_FILENAME
    previous_log = stock_log.stat()
    win32gui.SendMessage(main.handle, win32con.WM_COMMAND, 10209, 0)  # MP_HM_CON
    server_control.wait_for_client(CLIENT_IDENTITIES["stock_emule"].nick, 15)
    client_id = live_common.wait_for(
        lambda: stock_client_id_after(stock_log, previous_log), 120, 0.2, "stock processed server login",
    )
    win32gui.SendMessage(main.handle, win32con.WM_COMMAND, 10211, 0)  # MP_HM_TRANSFER
    downloads = ui.find_control(main.handle, 2048, "SysListView32")  # IDC_DOWNLOADLIST
    handle = ui.open_process(pid)
    try:
        def find_row(control: int, label: str) -> tuple[int, str] | None:
            for index in range(ui.get_list_count(control)):
                text = ui.get_list_item_text(handle, control, index, 0)
                if text == label:
                    return index, text
            return None

        def find_rust_source() -> tuple[int, str] | None:
            anchor_row = find_row(downloads, anchor_name)
            if anchor_row is None:
                return None
            ui.select_list_row(handle, downloads, anchor_row[0])
            win32gui.SendMessage(downloads, win32con.WM_KEYDOWN, win32con.VK_ADD, 0)
            return find_row(downloads, rust_nickname)

        index, _ = live_common.wait_for(find_rust_source, 30, 0.2, "Rust source row")
        ui.select_list_row(handle, downloads, index)
        if fixture.expected_count is not None:
            wait_for_reverse_browse_upload(base_url, api_key, fixture.anchor_hash)
        win32gui.SendMessage(downloads, win32con.WM_COMMAND, 10106, 0)  # MP_SHOWLIST
        ui.open_search_page(main.handle)
        results = ui.find_control(main.handle, 2172, "SysListView32")  # IDC_SEARCHLIST
        result_count = None
        if fixture.expected_count is not None:
            def complete_stock_count():
                count = ui.get_list_count(results)
                return count if count == fixture.expected_count else None

            result_count = live_common.wait_for(complete_stock_count, 300, 0.2, "complete stock peer result count")
        index, _ = live_common.wait_for(
            lambda: find_row(results, expected["displayName"]), 30, 0.2, "stock remote canary",
        )
        row = ui.get_search_result_row(handle, results, index)
    finally:
        ui.close_process(handle)
    size = ui.parse_display_size_bytes(row["size"])
    if row["hash"] != expected["hash"] or size != expected["sizeBytes"]:
        raise RuntimeError("Stock remote canary differs from the Rust catalog")
    return {
        "status": "complete", "displayName": row["name"], "fileHash": row["hash"], "sizeBytes": size,
        "nativeServerClientId": client_id,
        **({"resultCount": result_count} if result_count is not None else {}),
    }


def wait_for_transfer(
    base_url: str,
    api_key: str,
    *,
    transfer_hash: str,
    expected_name: str,
    expected_size: int,
    timeout_seconds: float,
) -> dict[str, object]:
    """Wait for one exact MFC transfer without requiring discovered sources."""

    observations: list[dict[str, object]] = []

    def resolve() -> dict[str, object] | None:
        result = rest_smoke.http_request(
            base_url,
            f"/api/v1/transfers/{transfer_hash}",
            api_key=api_key,
            request_timeout_seconds=10.0,
        )
        payload = response_payload(result, 200)
        if not isinstance(payload, dict):
            raise AssertionError(rest_smoke.compact_http_result(result))
        row = dict(payload)
        observations.append({**row, "observed_at": round(time.time(), 3)})
        if (
            str(row.get("hash") or "").casefold() == transfer_hash.casefold()
            and row.get("displayName", row.get("name")) == expected_name
            and row.get("sizeBytes", row.get("size")) == expected_size
        ):
            return {**row, "observations": observations[-20:]}
        return None

    return live_common.wait_for(
        resolve,
        timeout_seconds,
        0.25,
        f"queued transfer {transfer_hash}",
    )


def install_queued_lowid_source(
    base_url: str,
    api_key: str,
    *,
    file_hash: bytes,
    source_host: str,
    source_tcp_port: int,
    source_udp_port: int,
    source_user_hash: bytes,
    source_udp_version: int,
    buddy_host: str,
    buddy_udp_port: int,
    buddy_id: bytes,
) -> dict[str, object]:
    """Installs one exact diagnostics-only queued LowID source and wakes reask."""

    request = {
        "fileHash": file_hash.hex(),
        "sourceIp": source_host,
        "sourceTcpPort": source_tcp_port,
        "sourceUdpPort": source_udp_port,
        "sourceUserHash": source_user_hash.hex(),
        "sourceUdpVersion": source_udp_version,
        "buddyIp": buddy_host,
        "buddyUdpPort": buddy_udp_port,
        "buddyId": buddy_id.hex(),
    }
    expected = {
        "accepted": True,
        "fileHash": file_hash.hex(),
        "sourceEndpoint": f"{source_host}:{source_udp_port}",
        "sourceTcpPort": source_tcp_port,
        "sourceUserHash": source_user_hash.hex(),
        "sourceUdpVersion": source_udp_version,
        "buddyEndpoint": f"{buddy_host}:{buddy_udp_port}",
        "buddyId": buddy_id.hex(),
        "state": "queued-lowid-source",
    }
    result = rest_smoke.http_request(
        base_url,
        "/api/v1/diagnostics/protocol-fixtures/queued-lowid-sources",
        method="POST",
        api_key=api_key,
        json_body=request,
        request_timeout_seconds=30.0,
    )
    payload = response_payload(result, 200)
    if payload != expected:
        raise RuntimeError(
            "Queued LowID source control returned a non-canonical receipt: "
            f"expected={expected!r} actual={payload!r}"
        )
    return {
        "request": request,
        "response": rest_smoke.compact_http_result(result),
    }


def prepare_buddy_relay_eligibility(
    base_url: str,
    api_key: str,
) -> dict[str, object]:
    """Prepares the diagnostics-only open relay state and retains its receipt."""

    request = {
        "method": "POST",
        "path": buddy_callback_diagnostic_evidence.CONTROL_PATH,
    }
    expected = {
        "prepared": True,
        "tcpFirewalled": False,
        "udpVerified": True,
        "udpOpen": True,
        "state": "buddy-relay-eligible",
    }
    result = rest_smoke.http_request(
        base_url,
        request["path"],
        method=request["method"],
        api_key=api_key,
        request_timeout_seconds=30.0,
    )
    payload = response_payload(result, 200)
    if payload != expected:
        raise RuntimeError(
            "Buddy relay eligibility control returned a non-canonical receipt: "
            f"expected={expected!r} actual={payload!r}"
        )
    return {
        "request": request,
        "response": rest_smoke.compact_http_result(result),
    }


def wait_for_transfer_sources(
    base_url: str,
    api_key: str,
    *,
    transfer_hash: str,
    expected_name: str,
    expected_size: int,
    timeout_seconds: float,
) -> dict[str, object]:
    """Wait for one exact MFC transfer to expose an applied source."""

    observations: list[dict[str, object]] = []

    def resolve() -> dict[str, object] | None:
        result = rest_smoke.http_request(
            base_url,
            f"/api/v1/transfers/{transfer_hash}",
            api_key=api_key,
            request_timeout_seconds=10.0,
        )
        payload = response_payload(result, 200)
        if not isinstance(payload, dict):
            raise AssertionError(rest_smoke.compact_http_result(result))
        row = dict(payload)
        observations.append({**row, "observed_at": round(time.time(), 3)})
        row_hash = str(row.get("hash") or "").casefold()
        row_name = row.get("displayName", row.get("name"))
        row_size = row.get("sizeBytes", row.get("size"))
        source_count = row.get("sources")
        exact = bool(
            row_hash == transfer_hash.casefold()
            and row_name == expected_name
            and row_size == expected_size
            and isinstance(source_count, int)
            and not isinstance(source_count, bool)
            and source_count >= 1
        )
        if exact:
            return {**row, "observations": observations[-20:]}
        return None

    return live_common.wait_for(
        resolve,
        timeout_seconds,
        0.25,
        f"applied server source for transfer {transfer_hash}",
    )


def read_preferences_snapshot(config_dir: Path) -> dict[str, object]:
    """Returns the bind and port preferences that matter for this suite."""

    text = read_ini_text(config_dir / "preferences.ini")
    keys = (
        "Nick",
        "Port",
        "UDPPort",
        "BindInterface",
        "BindAddr",
        "Autoconnect",
        "NetworkED2K",
        "NetworkKademlia",
        "DownloadCapacity",
        "UploadCapacity",
        "UploadCapacityNew",
        "MaxUpload",
        "MaxDownload",
        "MaxUploadClientsAllowed",
        "CryptLayerSupported",
        "CryptLayerRequested",
        "CryptLayerRequired",
        "CryptTCPPaddingLength",
    )
    snapshot: dict[str, object] = {}
    for key in keys:
        match = re.search(rf"(?im)^{re.escape(key)}=(.*)$", text)
        snapshot[key] = match.group(1).strip() if match else None
    return snapshot


def require_known_met_fixture(
    known_met_path: Path,
    *,
    file_name: str,
    file_size: int,
) -> mfc_known_met.KnownMetEntry:
    """Returns the unique stock-client hash-cache row for one fixture."""

    matches = [
        entry
        for entry in mfc_known_met.parse_known_met(known_met_path)
        if entry.name == file_name and entry.size_bytes == file_size
    ]
    if len(matches) != 1:
        raise RuntimeError(
            f"Expected one known.met row for {file_name!r} size {file_size}, found {len(matches)}."
        )
    return matches[0]


def known_met_entry_link(entry: mfc_known_met.KnownMetEntry) -> str:
    """Builds an eD2K file link from one persisted stock hash-cache row."""

    if not entry.name or entry.size_bytes is None:
        raise RuntimeError(
            f"known.met fixture row is missing identity fields: {entry!r}"
        )
    encoded_name = urllib.parse.quote(entry.name, safe="")
    return f"ed2k://|file|{encoded_name}|{entry.size_bytes}|{entry.ed2k_hash.upper()}|/"


def recycle_publisher(
    *,
    app,
    app_exe: Path,
    profile_base: Path,
    base_url: str,
    api_key: str,
    client_nick: str,
    transfer_hash: str,
    file_size: int,
    source_host: str,
    source_port: int,
    server_control: ed2k_server.Ed2kServerControl,
    file_observer: ed2k_file_observer.Ed2kFileObserver,
    rest_ready_timeout_seconds: float,
    withdraw_timeout_seconds: float,
    publish_timeout_seconds: float,
) -> tuple[object, dict[str, object]]:
    """Closes one publisher, proves withdrawal, then relaunches and republishes it."""

    live_common.close_app_cleanly(app)
    withdrawn_client = server_control.wait_for_client_absent(
        client_nick,
        withdraw_timeout_seconds,
    )
    withdrawn_source = file_observer.wait_for_source_absent(
        transfer_hash,
        file_size,
        source_host,
        source_port,
        withdraw_timeout_seconds,
    )

    relaunched_app = live_common.launch_app(
        app_exe,
        profile_base,
        minimized_to_tray=True,
    )
    try:
        rest_ready = rest_smoke.compact_http_result(
            rest_smoke.wait_for_rest_ready(
                base_url,
                api_key,
                rest_ready_timeout_seconds,
            )
        )
        shared_files_reload = reload_emule_shared_files(base_url, api_key)
        reconnected_client = server_control.wait_for_client(
            client_nick,
            publish_timeout_seconds,
        )
        republished_source = file_observer.wait_for_source(
            transfer_hash,
            file_size,
            source_host,
            source_port,
            publish_timeout_seconds,
            "ED2K publisher source republication",
        )
    except Exception:
        live_common.close_app_cleanly(relaunched_app)
        raise

    return relaunched_app, {
        "withdrawn": {
            "client": withdrawn_client,
            "source": withdrawn_source,
        },
        "reconnected": {
            "rest_ready": rest_ready,
            "shared_files_reload": shared_files_reload,
            "client": reconnected_client,
        },
        "republished": {
            "source": republished_source,
        },
    }


def recycle_stock_publisher(
    *,
    app,
    app_exe: Path,
    profile_base: Path,
    config_dir: Path,
    client_nick: str,
    fixture_file: Path,
    source_port: int,
    server_control: ed2k_server.Ed2kServerControl,
    file_observer: ed2k_file_observer.Ed2kFileObserver,
    withdraw_timeout_seconds: float,
    publish_timeout_seconds: float,
) -> tuple[object, str, dict[str, object]]:
    """Cycles a stock publisher using profile files instead of unavailable REST control."""

    initial_client = server_control.wait_for_client_shared_files(
        client_nick,
        1,
        publish_timeout_seconds,
    )
    observed_host = str(initial_client.get("ip") or "")
    if not observed_host:
        raise RuntimeError(
            f"Stock publisher observation has no server-visible IP: {initial_client!r}"
        )

    live_common.close_app_cleanly(app)
    withdrawn_client = server_control.wait_for_client_absent(
        client_nick,
        withdraw_timeout_seconds,
    )
    known_entry = require_known_met_fixture(
        config_dir / "known.met",
        file_name=fixture_file.name,
        file_size=fixture_file.stat().st_size,
    )
    transfer_hash = known_entry.ed2k_hash
    file_size = fixture_file.stat().st_size
    withdrawn_source = file_observer.wait_for_source_absent(
        transfer_hash,
        file_size,
        observed_host,
        source_port,
        withdraw_timeout_seconds,
    )

    relaunched_app = live_common.launch_app(
        app_exe,
        profile_base,
        minimized_to_tray=True,
    )
    try:
        reconnected_client = server_control.wait_for_client_shared_files(
            client_nick,
            1,
            publish_timeout_seconds,
        )
        republished_file = file_observer.wait_for_file(
            transfer_hash,
            file_size,
            publish_timeout_seconds,
        )
        republished_source = file_observer.wait_for_source(
            transfer_hash,
            file_size,
            observed_host,
            source_port,
            publish_timeout_seconds,
            "stock ED2K publisher source republication",
        )
    except Exception:
        live_common.close_app_cleanly(relaunched_app)
        raise

    return (
        relaunched_app,
        known_met_entry_link(known_entry),
        {
            "enabled": True,
            "required_by_adapter": True,
            "initial": {
                "connected": initial_client,
                "published_file_count": int(initial_client.get("shared_files") or 0),
                "observed_host": observed_host,
            },
            "withdrawn": {
                "client": withdrawn_client,
                "source": withdrawn_source,
            },
            "reconnected": {
                "client": reconnected_client,
            },
            "republished": {
                "file": republished_file,
                "source": republished_source,
            },
            "known_met": {
                "hash": transfer_hash,
                "name": known_entry.name,
                "size": known_entry.size_bytes,
            },
        },
    )


def prepare_amule_profile(
    source_artifacts_dir: Path, profile_id: str
) -> dict[str, Path]:
    """Creates an empty aMule-native profile layout under one retained run."""

    profile_base = source_artifacts_dir / "profiles" / profile_id
    profile = {
        "profile_base": profile_base,
        "config_dir": profile_base / "config",
        "incoming_dir": profile_base / "incoming",
        "temp_dir": profile_base / "temp",
    }
    for directory in profile.values():
        directory.mkdir(parents=True, exist_ok=True)
    return profile


def native_network_user_hash(config_dir: Path, identity: str) -> bytes:
    digest = mfc_profile_import.read_preferences_dat_user_hash(config_dir / "preferences.dat")
    if identity == "amule":
        # Fresh aMule profiles can persist their generated bytes before setting its eMule marker.
        return digest[:5] + b"\x0e" + digest[6:14] + b"\x6f" + digest[15:]
    return digest


def launch_native_server_fixture(
    owned: ExitStack, native: ClientAvailability, profile: dict, args: argparse.Namespace,
    ports: dict[str, int], bind_address: str, shared_dir: Path, *, automatic_smart_id: bool = False,
    cleanup: dict | None = None,
    local_kad_seed: tuple[str, int] | None = None,
    crypt_options: int = 0,
    scoped_control: amule_client.ScopedControl | None = None,
    required_kad_only: bool = False,
):
    """Start and tear down a native client through the existing profile adapters."""
    if native.executable is None:
        raise RuntimeError(f"Missing native executable: {native.reason}")
    config_dir = Path(profile["config_dir"])
    if scoped_control and (native.identity.key != "amule" or native.control_executable != scoped_control.executable
                        or config_dir != scoped_control.config_dir):
        raise ValueError("Reader control is not from this profile and build")
    if native.identity.key == "amule":
        if native.control_executable is None:
            raise RuntimeError("Native aMule fixture requires its matching control executable")
        guest = ({"wsl_distribution": scoped_control.distribution}
                 if isinstance(scoped_control, amule_client.WslControl) else {})
        amule_client.configure_profile(
            config_dir=config_dir, incoming_dir=Path(profile["incoming_dir"]), temp_dir=Path(profile["temp_dir"]),
            shared_dir=shared_dir, nick=native.identity.nick,
            tcp_port=ports["client2_tcp"], udp_port=ports["client2_udp"],
            ec_port=ports["client2_ec"], ec_password=args.api_key, bind_address=bind_address,
            create_sparse_files=False, automatic_smart_id=automatic_smart_id,
            local_kad_seed=local_kad_seed,
            required_kad_only=required_kad_only,
            **guest,
        )
        if isinstance(scoped_control, amule_client.NamespaceControl):
            guest["command_prefix"] = tuple(scoped_control.prefix())
        app = amule_client.launch_daemon(native.executable, config_dir, **guest)
    else:
        configure_client_profile(
            config_dir=config_dir, app_exe=native.executable, nick=native.identity.nick,
            tcp_port=ports["client2_tcp"], udp_port=ports["client2_udp"],
            ed2k_enabled=not required_kad_only, autoconnect=True, p2p_bind_addr=bind_address,
            crypt_layer_supported=bool(crypt_options & 1), crypt_layer_requested=bool(crypt_options & 2),
            crypt_layer_required=bool(crypt_options & 4),
            network_kademlia=local_kad_seed is not None,
        )
        if local_kad_seed is not None:
            # The only known peers and fallback URL belong to this test.
            address, port = local_kad_seed
            if not (config_dir / "nodes.dat").is_file():
                raise RuntimeError("A native Kad profile requires isolated seeds")
            live_common.apply_emule_preferences(
                config_dir, (
                    ("KadNodesUrl", f"http://{address}:{port}/nodes.dat"),
                    ("AddServersFromClient", "0"), ("Serverlist", "0"),
                    ("Check4NewVersionDelay", "5"), ("VersionCheckLastAutomatic", str(int(time.time()))),
                ),
            )
        if automatic_smart_id:
            live_common.apply_emule_preferences(
                config_dir, (
                    ("SmartIdCheck", "1"), ("SafeServerConnect", "1"), ("Reconnect", "1"),
                    ("Scoresystem", "0"), ("UserSortedServerList", "0"),
                    ("Serverlist", "0"), ("AddServersFromClient", "0"),
                    ("Check4NewVersionDelay", "5"), ("VersionCheckLastAutomatic", str(int(time.time()))),
                ),
            )
            live_common.apply_section_preferences(config_dir, "Proxy", (("ProxyEnableProxy", "0"),))
            live_common.apply_section_preferences(config_dir, "WebServer", (("Enabled", "0"),))
        app = live_common.launch_app(
            native.executable, Path(profile["profile_base"]),
            minimized_to_tray=not required_kad_only, requires_interactive_ui=required_kad_only,
        )

    def stop() -> None:
        try:
            if native.identity.key == "amule":
                result = amule_client.shutdown_daemon(
                    app, scoped_control or native.control_executable, ec_port=ports["client2_ec"], ec_password=args.api_key,
                )
                if cleanup is not None:
                    cleanup.update(result)
                    if result["return_code"] != 0 or result["already_exited"]:
                        raise RuntimeError("aMule did not finish an owned clean shutdown")
            else:
                live_common.close_app_cleanly(app)
        except Exception as error:
            if cleanup is not None:
                cleanup.update(ok=False, errorType=type(error).__name__, error=str(error))
            raise
        if cleanup is not None:
            cleanup["ok"] = True

    owned.callback(stop)
    return app


def observe_native_server_size_boundary(
    paths, args: argparse.Namespace, profile_seed_dir: Path, bind_address: str,
    results: dict[str, object],
) -> None:
    """Capture native TCP and UDP requests and offers from two fresh capability profiles."""
    from emule_test_harness import native_large_file_status

    native = resolve_client2_availability(
        paths.workspace_root, args.configuration, args.client2_app_exe,
        args.client2_identity, args.client2_control_exe,
        amule_revision=args.amule_revision,
    )
    if native.executable is None or (args.client2_identity == "amule" and native.control_executable is None):
        raise RuntimeError(f"Could not resolve the native boundary oracle: {native.reason}")
    results["native_oracle"] = native.as_report()
    source_flags = scripted_ed2k_udp_source.SERVER_UDP_FLAG_EXT_GETSOURCES
    sized_flags = source_flags | scripted_ed2k_udp_source.SERVER_UDP_FLAG_EXT_GETSOURCES2
    large_flag = scripted_ed2k_udp_source.SERVER_UDP_FLAG_LARGEFILES
    port_choices = choose_distinct_ports(bind_address)
    used = set(port_choices.values())
    for capable in (False, True):
        case = "large-files" if capable else "legacy"
        root = paths.source_artifacts_dir / case
        profile_id = f"{native.identity.profile_id}-{case}"
        if args.client2_identity == "amule":
            profile = prepare_amule_profile(root, profile_id)
        else:
            profile = live_common.prepare_scenario_profile(profile_seed_dir, root, [], profile_id)
        config_dir = Path(profile["config_dir"])
        temp_dir = Path(profile["temp_dir"])
        fixtures = native_large_file_status.seed_offer_partials(temp_dir)
        jobs = tuple((row["name"], row["sizeBytes"], bytes.fromhex(row["fileHash"])) for row in fixtures)
        case_result: dict[str, object] = {"seededPartialFiles": fixtures}
        results[case] = case_result
        with ExitStack() as owned:
            anchor_port = choose_server_port_block(bind_address, used)
            listener = owned.enter_context(socket.create_server((bind_address, anchor_port)))
            listener.settimeout(args.server_connect_timeout_seconds)
            entries = [{
                "address": bind_address, "port": anchor_port, "name": f"{case}-tcp-anchor",
                "priority": SERVER_PRIORITY_HIGH,
            }]
            probes = {}
            if not capable:
                # Native global walks skip the active TCP server. Each UDP flag
                # combination therefore gets a separate run-owned server entry.
                for label, flags in (
                    ("legacy-sized", sized_flags),
                    ("large-sized", sized_flags | large_flag),
                    ("large-hash-only", source_flags | large_flag),
                ):
                    udp_target = choose_server_port_block(bind_address, used)
                    probe = scripted_ed2k_udp_source.ScriptedEd2kUdpSourceServer.for_legacy_size_boundary(
                        bind_host=bind_address, server_tcp_port=udp_target, udp_flags=flags,
                        transcript_path=root / f"{label}-udp.jsonl", jobs=jobs,
                    )
                    probe.start()
                    owned.callback(probe.stop)
                    probes[label] = probe
                    entries.append({
                        "address": bind_address, "port": udp_target, "name": label,
                        "priority": SERVER_PRIORITY_LOW, "udp_flags": flags,
                    })
            write_server_met_entries(config_dir / "server.met", entries)
            launch_native_server_fixture(owned, native, profile, args, port_choices, bind_address, root / "empty-share")
            stream, _ = listener.accept()
            owned.enter_context(stream)
            case_result["tcp"] = native_large_file_status.observe_tcp_source_requests(
                stream, capable=capable, expected_user_hash=native_network_user_hash(config_dir, args.client2_identity),
                timeout_seconds=args.server_connect_timeout_seconds, jobs=jobs, require_partial_offers=True,
            )
            case_result["udp"] = {
                label: probe.wait_for_boundary_requests(args.server_connect_timeout_seconds)
                for label, probe in probes.items()
            }


def observe_native_smart_id(
    paths, args: argparse.Namespace, profile_seed_dir: Path, bind_address: str,
    results: dict[str, object],
) -> None:
    """Exercise one native automatic Smart ID sequence on a disposable test address."""
    from emule_test_harness import native_server_login
    from emule_test_harness.live_profiles import deterministic_user_hash
    from emule_test_harness.scripted_actions import file_digests

    if ipaddress.IPv4Address(bind_address) not in ipaddress.IPv4Network(AMULE_BROWSE_HIGH_ID_NETWORK):
        raise ValueError("Native Smart ID requires its owned TEST-NET-2 address.")
    native = resolve_client2_availability(
        paths.workspace_root, args.configuration, args.client2_app_exe,
        args.client2_identity, args.client2_control_exe, amule_revision=args.amule_revision,
    )
    if not native.available or native.executable is None:
        raise RuntimeError(f"Could not resolve the native Smart ID oracle: {native.reason}")
    identity = native.identity.key
    # aMule #3084 restored progression past a rejected automatic login.
    # Witness both zero cases without changing either client's retry budget.
    assignments = native_server_login.smart_id_assignments(identity, pending_zero=True)
    root = paths.source_artifacts_dir / NATIVE_SMART_ID
    share = root / "share" / "smart-id-offer.bin"
    sha256 = write_fixture_file(share, 4097)
    size, ed2k_hash, verified_sha256 = file_digests(share)
    if sha256 != verified_sha256 or size != 4097:
        raise RuntimeError("Native Smart ID share did not match its seed receipt.")
    profile_id = f"{native.identity.profile_id}-smart-id"
    if identity == "amule":
        profile = prepare_amule_profile(root, profile_id)
        # Both clients read the same version/hash prefix. Seed it before launch
        # so the observed LOGINREQUEST cannot be attributed to another profile.
        live_common.write_preferences_dat(
            profile["config_dir"] / "preferences.dat",
            user_hash=deterministic_user_hash(profile_id),
        )
    else:
        profile = live_common.prepare_scenario_profile(profile_seed_dir, root, [str(share.parent)], profile_id)
    config_dir = Path(profile["config_dir"])
    expected_user_hash = native_network_user_hash(config_dir, identity)
    ports = choose_distinct_ports(bind_address)
    used = set(ports.values())
    transcript: list[dict[str, object]] = []
    cleanup: dict[str, object] = {}
    evidence = {
        "schema": "emulebb.native-smart-id/1",
        "nativeOracle": native.as_report(),
        "pendingZero": True,
        "establishedZero": True,
        "executableSha256": file_sha256(native.executable),
        "sourceBuildReceiptVerified": identity == "amule" and native.build_receipt is not None,
        "bindAddress": bind_address,
        "loginUserHash": expected_user_hash.hex().upper(),
        "seededShare": {"fileName": share.name, "sizeBytes": size, "fileHash": ed2k_hash, "sha256": sha256},
        "attempts": transcript,
        "cleanup": cleanup,
    }
    results["nativeSmartId"] = evidence
    amule_resets: list[tuple[str, int]] | None = [] if identity == "amule" else None
    with ExitStack() as owned:
        listeners, entries = [], []
        for index in range(len(assignments)):
            port = choose_server_port_block(bind_address, used)
            listeners.append(owned.enter_context(socket.create_server((bind_address, port))))
            entries.append({
                "address": bind_address, "port": port, "name": f"smart-id-{index + 1}",
                "priority": SERVER_PRIORITY_NORMAL,
            })
        server_met = config_dir / "server.met"
        write_server_met_entries(server_met, entries)
        evidence.update(serverEntries=entries, serverMetSha256=file_sha256(server_met))
        launch_native_server_fixture(
            owned, native, profile, args, ports, bind_address, share.parent,
            automatic_smart_id=True, cleanup=cleanup,
        )
        native_server_login.observe_smart_id_assignments(
            listeners, identity=identity, expected_user_hash=expected_user_hash,
            expected_shared_hash=bytes.fromhex(ed2k_hash), expected_shared_size=size,
            pending_zero=True, check_established=True, follow_native_order=True,
            timeout_seconds=args.server_connect_timeout_seconds, transcript=transcript,
            amule_resets=amule_resets,
        )
    if amule_resets is not None:
        native_server_login.confirm_amule_resets(config_dir / "logfile", amule_resets)
        evidence["confirmedResets"] = [
            {"serverEndpoint": endpoint, "assignedId": assigned_id} for endpoint, assigned_id in amule_resets
        ]


def observe_amule_publisher(
    *,
    control_exe: Path,
    ec_port: int,
    ec_password: str,
    client_nick: str,
    fixture_file: Path,
    source_port: int,
    server_control: ed2k_server.Ed2kServerControl,
    file_observer: ed2k_file_observer.Ed2kFileObserver,
    publish_timeout_seconds: float,
) -> tuple[str, dict[str, object]]:
    """Observes one official aMule publication without changing its session."""

    control_ready = amule_client.wait_for_control(
        control_exe,
        ec_port=ec_port,
        ec_password=ec_password,
        timeout_seconds=publish_timeout_seconds,
    )
    shared = amule_client.wait_for_shared_file_hash(
        control_exe,
        ec_port=ec_port,
        ec_password=ec_password,
        file_name=fixture_file.name,
        timeout_seconds=publish_timeout_seconds,
    )
    transfer_hash = str(shared["hash"])
    connected = server_control.wait_for_client_shared_files(
        client_nick, 1, publish_timeout_seconds
    )
    observed_host = str(connected.get("ip") or "")
    if not observed_host:
        raise RuntimeError(
            f"aMule publisher observation has no server-visible IP: {connected!r}"
        )
    file_size = fixture_file.stat().st_size
    published = file_observer.wait_for_file(
        transfer_hash,
        file_size,
        publish_timeout_seconds,
    )
    source = file_observer.wait_for_source(
        transfer_hash,
        file_size,
        observed_host,
        source_port,
        publish_timeout_seconds,
        "aMule ED2K publisher source publication",
    )
    link = amule_client.file_link(
        fixture_file.name, fixture_file.stat().st_size, transfer_hash
    )
    return link, {
        "control": control_ready,
        "shared": shared,
        "connected": connected,
        "published": published,
        "source": source,
        "observed_host": observed_host,
    }


def recycle_amule_publisher(
    *,
    app,
    daemon_exe: Path,
    control_exe: Path,
    config_dir: Path,
    ec_port: int,
    ec_password: str,
    client_nick: str,
    fixture_file: Path,
    source_port: int,
    server_control: ed2k_server.Ed2kServerControl,
    file_observer: ed2k_file_observer.Ed2kFileObserver,
    withdraw_timeout_seconds: float,
    publish_timeout_seconds: float,
) -> tuple[object, str, dict[str, object]]:
    """Cycles an official aMule publisher through its native EC control surface."""

    link, initial = observe_amule_publisher(
        control_exe=control_exe,
        ec_port=ec_port,
        ec_password=ec_password,
        client_nick=client_nick,
        fixture_file=fixture_file,
        source_port=source_port,
        server_control=server_control,
        file_observer=file_observer,
        publish_timeout_seconds=publish_timeout_seconds,
    )
    transfer_hash = str(initial["shared"]["hash"])
    observed_host = str(initial["observed_host"])

    shutdown = amule_client.shutdown_daemon(
        app,
        control_exe,
        ec_port=ec_port,
        ec_password=ec_password,
    )
    withdrawn_client = server_control.wait_for_client_absent(
        client_nick, withdraw_timeout_seconds
    )
    file_size = fixture_file.stat().st_size
    withdrawn_source = file_observer.wait_for_source_absent(
        transfer_hash,
        file_size,
        observed_host,
        source_port,
        withdraw_timeout_seconds,
    )

    republish_started = time.monotonic()
    relaunched_app = amule_client.launch_daemon(daemon_exe, config_dir)
    try:
        reconnected_control = amule_client.wait_for_control(
            control_exe,
            ec_port=ec_port,
            ec_password=ec_password,
            timeout_seconds=publish_timeout_seconds,
        )
        reconnected_client = server_control.wait_for_client_shared_files(
            client_nick, 1, publish_timeout_seconds
        )
        republished_file = file_observer.wait_for_file(
            transfer_hash,
            file_size,
            publish_timeout_seconds,
        )
        republished_source = file_observer.wait_for_source(
            transfer_hash,
            file_size,
            observed_host,
            source_port,
            publish_timeout_seconds,
            "aMule ED2K publisher source republication",
        )
    except Exception:
        try:
            amule_client.shutdown_daemon(
                relaunched_app,
                control_exe,
                ec_port=ec_port,
                ec_password=ec_password,
            )
        except Exception:
            pass
        raise

    return (
        relaunched_app,
        link,
        {
            "enabled": True,
            "required_by_adapter": False,
            "initial": initial,
            "withdrawn": {
                "shutdown": shutdown,
                "client": withdrawn_client,
                "source": withdrawn_source,
            },
            "reconnected": {
                "control": reconnected_control,
                "client": reconnected_client,
            },
            "republished": {
                "file": republished_file,
                "source": republished_source,
                "delay_seconds": round(time.monotonic() - republish_started, 3),
            },
        },
    )


def main(argv: list[str] | None = None) -> int:
    """Runs the deterministic two-client transfer suite."""

    args = parse_args(argv)
    rust_nickname = WIRE_IDENTITY_NICKNAME if args.verify_rust_wire_identity else CLIENT01.nick
    validate_args(args)
    client2_identity = CLIENT_IDENTITIES[args.client2_identity]
    protocol_case = (
        ed2k_protocol_cases.PROTOCOL_CASE_MAP[args.protocol_case]
        if args.protocol_case is not None
        else None
    )
    udp_source_request_version = SERVER_UDP_SOURCE_VERSIONS.get(args.transfer_scenario)
    server_search_variant = SERVER_SEARCH_VARIANTS.get(args.transfer_scenario)
    server_search_criteria = SERVER_SEARCH_CRITERIA.get(args.transfer_scenario)
    udp_source_version_token = (
        f"v{udp_source_request_version}"
        if udp_source_request_version is not None
        else None
    )
    udp_source_target_report_key = (
        f"server_udp_source_{udp_source_version_token}_target"
        if udp_source_version_token is not None
        else None
    )
    udp_source_diagnostics_key = (
        f"serverUdpSourceV{udp_source_request_version}"
        if udp_source_request_version is not None
        else None
    )
    paths = harness_cli_common.prepare_run_paths(
        script_file=__file__,
        suite_name=SUITE_NAME,
        configuration=args.configuration,
        workspace_root=None,
        app_root=args.app_root,
        app_exe=args.app_exe,
        artifacts_dir=args.artifacts_dir,
        keep_artifacts=args.keep_artifacts,
        require_app_exe=args.client2_identity not in {"stock_emule", "amule"},
    )
    profile_seed_dir = (
        Path(args.profile_seed_dir).resolve()
        if args.profile_seed_dir
        else paths.seed_config_dir
    )
    report: dict[str, object] = {
        "suite": SUITE_NAME,
        "status": "running",
        "started_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "runner_revision": git_head_revision(REPO_ROOT),
        "checks": {},
        "protocol_case": (
            ed2k_protocol_cases.protocol_surface(protocol_case)
            if protocol_case is not None
            else None
        ),
        "transfer_scenario": args.transfer_scenario,
        "source_lifecycle": {"enabled": bool(args.verify_source_lifecycle)},
        "offerfiles_v1_stock_fallback": {
            "enabled": bool(args.verify_offerfiles_v1_stock_fallback),
        },
    }
    server_process: subprocess.Popen | None = None
    metadata_server_process: subprocess.Popen | None = None
    metadata_server_address: str | None = None
    server_control: ed2k_server.Ed2kServerControl | None = None
    file_observer: ed2k_file_observer.Ed2kFileObserver | None = None
    client1_process = None
    client2_app = None
    client2_control_exe: Path | None = None
    client2_process_id: int | None = None
    server_search_publisher: ed2k_wire.Ed2kWireClient | None = None
    server_source_publisher: (
        docker_ed2k_source_publisher.DockerEd2kSourcePublisherHandle | None
    ) = None
    server_callback_requester: (
        docker_ed2k_source_publisher.DockerEd2kSourcePublisherHandle | None
    ) = None
    direct_callback_requester: direct_callback_probe.DirectCallbackProbe | None = None
    buddy_callback_fixture: buddy_callback_probe.BuddyCallbackProbe | None = None
    relayed_reask_fixture: relayed_reask_probe.RelayedReaskProbe | None = None
    rust_isolated_kad_seed: kad_nodes.BootstrapContact | None = None
    direct_callback_kad_isolation: dict[str, object] | None = None
    buddy_callback_kad_isolation: dict[str, object] | None = None
    relayed_reask_kad_isolation: dict[str, object] | None = None
    source_publisher_login: dict[str, object] | None = None
    source_server_transport_mode: str | None = None
    metadata_server_publisher: ed2k_wire.Ed2kWireClient | None = None
    udp_source_fixture: scripted_ed2k_udp_source.ScriptedEd2kUdpSourceServer | None = (
        None
    )
    server_login_evidence: dict[str, object] | None = None
    direct_callback_evidence: dict[str, object] | None = None
    buddy_callback_evidence: dict[str, object] | None = None
    buddy_callback_diagnostic_candidate: dict[str, object] | None = None
    relayed_reask_evidence: dict[str, object] | None = None
    relayed_reask_diagnostic_candidate: dict[str, object] | None = None
    server_callback_evidence: dict[str, object] | None = None
    server_search_evidence: dict[str, object] | None = None
    server_source_evidence: dict[str, object] | None = None
    server_tcp_metadata_evidence: dict[str, object] | None = None
    server_udp_metadata_evidence: dict[str, object] | None = None
    server_udp_source_evidence: dict[str, object] | None = None
    test_high_id_pool: LanIpPool | None = None
    test_high_id_address: str | None = None
    native_sx2_callback = args.transfer_scenario == NATIVE_SX2_CALLBACK
    native_pair = args.verify_native_sx2_clock or args.verify_native_late_file
    unindexed = native_sx2_callback or native_pair
    queue_fixture = args.verify_queued_grant or args.verify_native_id_change is not None
    native_sx2_capture: native_windows_network.ManagedDumpcapCapture | None = None
    grant_capture: native_windows_network.ManagedDumpcapCapture | None = None
    native_target_bind_address = ""
    verify_amule_browse = args.verify_peer_browse and args.client2_identity == "amule"
    # The baseline checks both directions. Each scale input selects its publisher.
    forward_scale = args.native_browse_buckets > 0
    reverse_scale = args.native_reverse_browse_buckets > 0
    verify_forward_browse = args.verify_peer_browse and (forward_scale or not reverse_scale)
    verify_reverse_browse = (
        args.verify_peer_browse and not args.verify_disconnected_peer_browse
        and not args.verify_automatic_peer_browse
        and (reverse_scale or not forward_scale)
    )
    current_phase = "initializing"

    try:
        if args.transfer_scenario == NATIVE_PEER_LISTENER:
            from emule_test_harness import native_peer_listener

            current_phase = "native_peer_listener"
            native_peer_listener.observe(sys.modules[__name__], paths, args, profile_seed_dir, report["checks"])
            report["status"] = "passed"
            return 0
        if args.transfer_scenario == NATIVE_SMART_ID:
            current_phase = "native_smart_id"
            test_high_id_pool, test_high_id_address, _ = provision_windows_high_id_address(amule_source_link=True)
            observe_native_smart_id(paths, args, profile_seed_dir, test_high_id_address, report["checks"])
            report["status"] = "passed"
            return 0
        p2p_address = resolve_local_p2p_bind_address(
            p2p_bind_interface_name=args.p2p_bind_interface_name,
            p2p_bind_interface_address=args.p2p_bind_interface_address,
        )
        if args.transfer_scenario == NATIVE_SERVER_SIZE_BOUNDARY:
            current_phase = "native_server_size_boundary"
            observe_native_server_size_boundary(paths, args, profile_seed_dir, p2p_address, report["checks"])
            report["status"] = "passed"
            return 0
        amule_availability = None
        if args.client2_identity == "amule":
            current_phase = "verify_amule_source"
            amule_availability = resolve_client2_availability(
                paths.workspace_root, args.configuration, args.client2_app_exe,
                args.client2_identity, args.client2_control_exe,
                amule_revision=args.amule_revision,
                amule_require_gui=verify_amule_browse and verify_reverse_browse,
            )
            if not amule_availability.available:
                raise RuntimeError(f"Could not verify the aMule reference client: {amule_availability.reason}")
        use_test_net_2 = (
            verify_amule_browse or unindexed or args.verify_native_identity
            or queue_fixture or args.verify_duplicate_blocks
        )
        if args.transfer_scenario == RELAYED_REASK or use_test_net_2:
            if args.p2p_bind_interface_name or args.p2p_bind_interface_address:
                raise ValueError(
                    "This scenario owns its deterministic HighID address; "
                    "do not pass a P2P bind override"
                )
            current_phase = "provision_test_high_id_address"
            (
                test_high_id_pool,
                test_high_id_address,
                windows_route_address,
            ) = provision_windows_high_id_address(
                amule_source_link=use_test_net_2,
            )
            p2p_address = test_high_id_address
            if native_sx2_callback:
                # The server's public alias leads exclusively to the Rust listener.
                native_target_bind_address = windows_route_address
        server_connect_address = resolve_ed2k_server_connect_address(
            args.ed2k_server_connect_address
        )
        ports = choose_distinct_ports(
            args.lan_bind_addr,
            include_search_publisher=args.transfer_scenario in SERVER_SEARCH_VARIANTS or args.verify_search_phrases,
            include_source_publisher=args.transfer_scenario == SERVER_TCP_SOURCE,
            include_callback_requester=args.transfer_scenario
            in {SERVER_CALLBACK_REPLY, DIRECT_CALLBACK, BUDDY_CALLBACK},
            include_buddy_callback_probe=args.transfer_scenario == BUDDY_CALLBACK,
            include_relayed_reask_probe=args.transfer_scenario == RELAYED_REASK,
            include_metadata_target=args.transfer_scenario == SERVER_UDP_METADATA,
            include_udp_source_target=udp_source_request_version is not None,
        )
        if args.verify_native_identity:
            select_shared_identity_port(ports, p2p_address)
        report["network"] = {
            "p2p_bind_interface_name": args.p2p_bind_interface_name,
            "p2p_bind_interface_address": p2p_address,
            "ed2k_server_connect_address": server_connect_address,
            "ports": ports,
        }
        if test_high_id_address is not None:
            report["network"]["high_id_authority"] = {
                "mode": "upstream-server-identity-probe",
                "address": test_high_id_address,
                "interfaceAddress": windows_route_address,
                "candidateNetwork": test_high_id_pool.candidate_network,
                "ephemeral": True,
            }

        fixture_dir = paths.source_artifacts_dir / "client2-shared"
        fixture_name = (
            "deterministic-transfer-Unicode-é-漢.bin"
            if args.transfer_scenario == HASH_ONLY_METADATA_RECOVERY
            else "deterministicserverlogin-fixture.bin"
            if args.transfer_scenario == SERVER_LOGIN_REQUEST
            else "deterministicservercallback-transfer.bin"
            if args.transfer_scenario == SERVER_CALLBACK_REPLY
            else "deterministic-native-sx2-transfer.bin"
            if native_sx2_callback
            else "deterministicdirectcallback-transfer.bin"
            if args.transfer_scenario == DIRECT_CALLBACK
            else "deterministicbuddycallback-transfer.bin"
            if args.transfer_scenario == BUDDY_CALLBACK
            else "deterministicserversearch-transfer.bin"
            if args.transfer_scenario in SERVER_SEARCH_VARIANTS
            else "deterministicserversource-transfer.bin"
            if args.transfer_scenario == SERVER_TCP_SOURCE
            else "deterministicservertcpmetadata-transfer.bin"
            if args.transfer_scenario == SERVER_TCP_METADATA
            else "deterministicserverudpmetadata-transfer.bin"
            if args.transfer_scenario == SERVER_UDP_METADATA
            else f"deterministicserverudpsourcev{udp_source_request_version}-transfer.bin"
            if udp_source_request_version is not None
            else "deterministic-two-client-transfer.bin"
        )
        fixture_file = fixture_dir / fixture_name
        fixture_pattern = (
            protocol_case.fixture_pattern
            if protocol_case is not None
            else ed2k_protocol_cases.LOW_COMPRESSIBILITY
        )
        fixture_sha256 = ed2k_protocol_cases.write_fixture(
            fixture_file,
            args.fixture_size_bytes,
            fixture_pattern,
        )
        report["fixture"] = {
            "path": str(fixture_file),
            "name": fixture_file.name,
            "size": args.fixture_size_bytes,
            "sha256": fixture_sha256,
            "pattern": fixture_pattern,
        }
        unindexed_link = native_browse_fixture_link(fixture_file, fixture_sha256) if unindexed else None
        unindexed_fixture_hashes = (
            (str(parse_ed2k_file_link(unindexed_link)["hash"]),) if unindexed_link is not None else ()
        )
        if native_pair:
            pair_name = "native_late_file" if args.verify_native_late_file else "native_sx2_clock"
            alternate = fixture_dir / ("deterministic-native-late-alternate.bin" if args.verify_native_late_file
                                       else "deterministic-native-sx2-alternate.bin")
            alternate_sha256 = write_fixture_file(alternate, args.fixture_size_bytes, seed=0xED2B0609)
            alternate_link = native_browse_fixture_link(alternate, alternate_sha256)
            alternate_hash = str(parse_ed2k_file_link(alternate_link)["hash"])
            if alternate_hash.lower() == unindexed_fixture_hashes[0].lower():
                raise RuntimeError("Native pair requires distinct files")
            unindexed_fixture_hashes += (alternate_hash,)
            pair = report["checks"][pair_name] = {
                "alternateFile": alternate.name, "alternateSha256": alternate_sha256,
            }

        server_dir = paths.source_artifacts_dir / "ed2k-server"
        current_phase = "start_ed2k_server"
        server_launch = ed2k_server.launch_ed2k_server(
            workspace_root=paths.workspace_root,
            server_dir=server_dir,
            ed2k_port=ports["ed2k_tcp"],
            admin_port=ports["ed2k_admin"],
            token=args.api_key,
            admin_address=args.lan_bind_addr,
            ed2k_address=p2p_address,
            windows_client_address=server_connect_address,
            repo_override=args.ed2k_server_repo,
            exe_override=args.ed2k_server_exe,
            allow_historical=historical_server_allowed(args),
            protocol_obfuscation=(
                protocol_case.server_protocol_obfuscation
                if protocol_case is not None
                else not (unindexed or queue_fixture or args.verify_delayed_offers)
            ),
            offerfiles_v1=args.verify_offerfiles_v1_stock_fallback or args.verify_delayed_offers,
            offerfiles_batch_max=legacy_offer_evidence.LATE_BATCH if args.verify_delayed_offers else None,
            hard_limit_files=5000 if args.verify_delayed_offers else 200_000,
            soft_limit_files=(
                1000 if args.verify_delayed_offers else 0 if args.verify_unlimited_offers
                else LEGACY_OFFER_SOFT_LIMIT if args.verify_legacy_offer_budget else 5_000
            ),
            server_udp=(
                protocol_case.server_udp if protocol_case is not None else True
            ),
            advertised_address_override=test_high_id_address,
            hairpin_lan_clients=test_high_id_address is not None,
            unindexed_fixture_hashes=unindexed_fixture_hashes,
        )
        server_process = server_launch.process
        admin_base_url = server_launch.admin_base_url
        server_address = server_launch.ed2k_host
        if test_high_id_address is None:
            p2p_address = resolve_managed_server_p2p_bind_address(
                current_address=p2p_address,
                server_address=server_address,
                server_port=ports["ed2k_tcp"],
                p2p_bind_interface_name=args.p2p_bind_interface_name,
                p2p_bind_interface_address=args.p2p_bind_interface_address,
            )
        server_control = ed2k_server.ed2k_server_control(admin_base_url, args.api_key)
        file_observer = ed2k_file_observer.Ed2kFileObserver(
            server_address,
            ports["ed2k_tcp"],
        )
        report["checks"]["server_build"] = server_launch.build
        report["checks"]["ed2k_server_health"] = server_launch.health
        report["ed2k_server"] = server_launch.config
        report["network"]["p2p_bind_interface_address"] = p2p_address
        report["network"]["ed2k_server_connect_address"] = server_address
        report["network"]["ed2k_server_address"] = server_address
        if native_sx2_callback:
            report["network"]["native_low_id_bind_address"] = native_target_bind_address

        if args.transfer_scenario == DIRECT_CALLBACK:
            rust_isolated_kad_seed = kad_nodes.BootstrapContact(
                p2p_address,
                ports["callback_requester_tcp"],
                ports["callback_requester_tcp"],
            )
            direct_callback_kad_isolation = {
                "publicDiscovery": False,
                "rustBootstrapSeed": {
                    "endpoint": rust_isolated_kad_seed.endpoint,
                    "tcpPort": rust_isolated_kad_seed.tcp_port,
                },
                "mfcBootstrapSeeds": [],
            }
            report["network"]["directCallbackKadIsolation"] = (
                direct_callback_kad_isolation
            )
        elif args.transfer_scenario == BUDDY_CALLBACK:
            rust_isolated_kad_seed = kad_nodes.BootstrapContact(
                p2p_address,
                ports["buddy_callback_buddy_tcp"],
                ports["buddy_callback_buddy_tcp"],
            )
            buddy_callback_kad_isolation = {
                "publicDiscovery": False,
                "rustBootstrapSeed": {
                    "endpoint": rust_isolated_kad_seed.endpoint,
                    "tcpPort": rust_isolated_kad_seed.tcp_port,
                },
                "mfcBootstrapSeeds": [],
            }
            report["network"]["buddyCallbackKadIsolation"] = (
                buddy_callback_kad_isolation
            )
        elif args.transfer_scenario == RELAYED_REASK:
            rust_isolated_kad_seed = kad_nodes.BootstrapContact(
                p2p_address,
                ports["relayed_reask_source_tcp"],
                ports["relayed_reask_source_tcp"],
            )
            relayed_reask_kad_isolation = {
                "publicDiscovery": False,
                "rustBootstrapSeed": {
                    "endpoint": rust_isolated_kad_seed.endpoint,
                    "tcpPort": rust_isolated_kad_seed.tcp_port,
                },
                "mfcBootstrapSeeds": [],
            }
            report["network"]["relayedReaskKadIsolation"] = relayed_reask_kad_isolation

        if args.transfer_scenario == SERVER_CALLBACK_REPLY:
            current_phase = "start_server_callback_requester"
            server_callback_requester = (
                docker_ed2k_source_publisher.start_docker_ed2k_source_publisher(
                    server_host=server_address,
                    server_port=ports["ed2k_tcp"],
                    publisher_port=ports["callback_requester_tcp"],
                    server_flags=docker_ed2k_source_publisher.PLAIN_SERVER_FLAGS,
                    user_hash=SERVER_CALLBACK_REQUESTER_HASH,
                    file_hash=SERVER_CALLBACK_FILE_HASH,
                    file_name=SERVER_CALLBACK_FILE_NAME,
                    file_size=SERVER_CALLBACK_FILE_SIZE,
                    run_dir=server_dir / "callback-requester",
                    repo_root=REPO_ROOT,
                    nickname=SERVER_CALLBACK_REQUESTER_NICK,
                    wsl_distribution=(
                        os.environ.get("EMULEBB_TEST_WSL_DISTRIBUTION", "").strip()
                        or None
                    ),
                    readiness_timeout_seconds=args.server_publish_timeout_seconds,
                    windows_routable=True,
                )
            )
            requester_login = dict(server_callback_requester.receipt["login"])
            if (
                requester_login.get("id_kind") != "high-id"
                or requester_login.get("assigned_id")
                != docker_ed2k_source_publisher.PUBLISHER_HIGH_ID
            ):
                raise RuntimeError(
                    "Deterministic callback requester did not receive its exact HighID: "
                    f"{requester_login!r}"
                )
            requester_client = server_control.wait_for_client(
                SERVER_CALLBACK_REQUESTER_NICK,
                args.server_publish_timeout_seconds,
            )
            requester_publication = file_observer.wait_for_file(
                SERVER_CALLBACK_FILE_HASH.hex(),
                SERVER_CALLBACK_FILE_SIZE,
                args.server_publish_timeout_seconds,
            )
            report["server_callback_requester"] = {
                "nickname": SERVER_CALLBACK_REQUESTER_NICK,
                "ip": docker_ed2k_source_publisher.PUBLISHER_IP,
                "tcpPort": ports["callback_requester_tcp"],
                "userHash": SERVER_CALLBACK_REQUESTER_HASH.hex().upper(),
                "serverFlags": docker_ed2k_source_publisher.PLAIN_SERVER_FLAGS,
                "login": requester_login,
                "client": requester_client,
                "publication": requester_publication,
                "runtime": server_callback_requester.receipt,
                "windowsRoute": server_callback_requester.windows_route,
            }

        if udp_source_request_version is not None:
            current_phase = f"start_udp_source_v{udp_source_request_version}_target"
            udp_source_fixture = scripted_ed2k_udp_source.ScriptedEd2kUdpSourceServer(
                bind_host=p2p_address,
                server_tcp_port=ports["udp_source_target_tcp"],
                file_hash=SERVER_SOURCE_FILE_HASH,
                source_request_version=udp_source_request_version,
                file_size=(
                    SERVER_SOURCE_FILE_SIZE if udp_source_request_version == 2 else None
                ),
                source_host=docker_ed2k_source_publisher.PUBLISHER_IP,
                source_tcp_port=ports["udp_source_peer_tcp"],
                transcript_path=(
                    paths.source_artifacts_dir
                    / f"server-udp-source-v{udp_source_request_version}-transcript.json"
                ),
            )
            udp_source_fixture.start()
            if udp_source_target_report_key is None:
                raise RuntimeError("UDP source target report key was not initialized.")
            report[udp_source_target_report_key] = udp_source_fixture.snapshot()

        if args.transfer_scenario == SERVER_UDP_METADATA:
            current_phase = "start_udp_metadata_target_server"
            metadata_server_launch = ed2k_server.launch_ed2k_server(
                workspace_root=paths.workspace_root,
                server_dir=paths.source_artifacts_dir / "ed2k-metadata-target-server",
                ed2k_port=ports["metadata_ed2k_tcp"],
                admin_port=ports["metadata_ed2k_admin"],
                token=args.api_key,
                admin_address=args.lan_bind_addr,
                ed2k_address=p2p_address,
                windows_client_address=server_address,
                repo_override=args.ed2k_server_repo,
                exe_override=str(server_launch.server_exe),
                protocol_obfuscation=False,
                server_udp=True,
            )
            metadata_server_process = metadata_server_launch.process
            metadata_server_address = metadata_server_launch.ed2k_host
            metadata_server_control = ed2k_server.ed2k_server_control(
                metadata_server_launch.admin_base_url,
                args.api_key,
            )
            metadata_file_observer = ed2k_file_observer.Ed2kFileObserver(
                metadata_server_address,
                ports["metadata_ed2k_tcp"],
            )
            current_phase = "publish_udp_metadata_target_fixture"
            metadata_server_publisher = ed2k_wire.Ed2kWireClient(
                metadata_server_address,
                ports["metadata_ed2k_tcp"],
                args.server_publish_timeout_seconds,
            )
            metadata_server_publisher.connect()
            metadata_publisher_login = metadata_server_publisher.login(
                user_hash=SERVER_UDP_METADATA_PUBLISHER_HASH,
                tcp_port=ports["metadata_publisher_tcp"],
                nickname=SERVER_UDP_METADATA_PUBLISHER_NICK,
            )
            metadata_server_publisher.offer_file(
                file_hash=SERVER_UDP_METADATA_FILE_HASH,
                name=SERVER_UDP_METADATA_FILE_NAME,
                size=SERVER_UDP_METADATA_FILE_SIZE,
            )
            metadata_target_client = metadata_server_control.wait_for_client(
                SERVER_UDP_METADATA_PUBLISHER_NICK,
                args.server_publish_timeout_seconds,
            )
            metadata_target_file = metadata_file_observer.wait_for_file(
                SERVER_UDP_METADATA_FILE_HASH.hex(),
                SERVER_UDP_METADATA_FILE_SIZE,
                args.server_publish_timeout_seconds,
            )
            report["udp_metadata_target"] = {
                "build": metadata_server_launch.build,
                "server": metadata_server_launch.config,
                "health": metadata_server_launch.health,
                "address": metadata_server_address,
                "tcpPort": ports["metadata_ed2k_tcp"],
                "udpPort": ports["metadata_ed2k_udp"],
                "publisher": {
                    "nickname": SERVER_UDP_METADATA_PUBLISHER_NICK,
                    "tcpPort": ports["metadata_publisher_tcp"],
                    "login": metadata_publisher_login,
                    "client": metadata_target_client,
                },
                "file": metadata_target_file,
                "stats": metadata_server_control.stats(),
            }

        if args.transfer_scenario in SERVER_SEARCH_VARIANTS or args.verify_search_phrases:
            current_phase = "publish_server_search_fixture"
            server_search_publisher = ed2k_wire.Ed2kWireClient(
                server_address,
                ports["ed2k_tcp"],
                args.server_publish_timeout_seconds,
            )
            server_search_publisher.connect()
            publisher_login = server_search_publisher.login(
                user_hash=SERVER_SEARCH_PUBLISHER_HASH,
                tcp_port=ports["search_publisher_tcp"],
                nickname=SERVER_SEARCH_PUBLISHER_NICK,
            )
        if args.verify_search_phrases:
            report["phrase_search_files"] = publish_phrase_search_files(
                server_search_publisher, file_observer, args.server_publish_timeout_seconds,
            )
        if args.transfer_scenario in SERVER_SEARCH_VARIANTS:
            server_search_publisher.offer_file(
                file_hash=SERVER_SEARCH_FILE_HASH,
                name=SERVER_SEARCH_FILE_NAME,
                size=SERVER_SEARCH_FILE_SIZE,
            )
            search_publication = file_observer.wait_for_file(
                SERVER_SEARCH_FILE_HASH.hex(),
                SERVER_SEARCH_FILE_SIZE,
                args.server_publish_timeout_seconds,
            )
            report["server_search_fixture"] = {
                "hash": SERVER_SEARCH_FILE_HASH.hex(),
                "name": SERVER_SEARCH_FILE_NAME,
                "size": SERVER_SEARCH_FILE_SIZE,
                "publisher": {
                    "nickname": SERVER_SEARCH_PUBLISHER_NICK,
                    "tcpPort": ports["search_publisher_tcp"],
                    "login": publisher_login,
                },
                "publication": search_publication,
            }
            search_publication_row = search_publication.get("search_result")
            if (
                search_publication.get("indexed") is not True
                or str(search_publication.get("hash") or "").casefold()
                != SERVER_SEARCH_FILE_HASH.hex()
                or search_publication.get("name") != SERVER_SEARCH_FILE_NAME
                or search_publication.get("size") != SERVER_SEARCH_FILE_SIZE
                or not isinstance(search_publication_row, dict)
                or search_publication_row.get("result_source_id")
                != publisher_login.get("assigned_id")
                or search_publication_row.get("result_source_port")
                != ports["search_publisher_tcp"]
            ):
                raise RuntimeError(
                    f"Deterministic server search fixture differs after publication: {search_publication!r}"
                )

        if args.transfer_scenario == SERVER_TCP_SOURCE:
            current_phase = "publish_server_source_fixture"
            source_transport_plan = ed2k_protocol_cases.required_server_transport_plan(
                protocol_case
            )
            if len(source_transport_plan) != 1:
                raise RuntimeError(
                    "Server-source proof requires one deterministic server transport."
                )
            source_server_transport_mode = source_transport_plan[0]
            source_publisher_server_flags = (
                docker_ed2k_source_publisher.OBFUSCATED_SOURCE_SERVER_FLAGS
                if source_server_transport_mode == "obfuscated"
                else docker_ed2k_source_publisher.PLAIN_SERVER_FLAGS
            )
            server_source_publisher = (
                docker_ed2k_source_publisher.start_docker_ed2k_source_publisher(
                    server_host=server_address,
                    server_port=ports["ed2k_tcp"],
                    publisher_port=ports["source_publisher_tcp"],
                    server_flags=source_publisher_server_flags,
                    user_hash=SERVER_SOURCE_PUBLISHER_HASH,
                    file_hash=SERVER_SOURCE_FILE_HASH,
                    file_name=SERVER_SOURCE_FILE_NAME,
                    file_size=SERVER_SOURCE_FILE_SIZE,
                    run_dir=server_dir / "source-publisher",
                    repo_root=REPO_ROOT,
                    nickname=SERVER_SOURCE_PUBLISHER_NICK,
                    wsl_distribution=(
                        os.environ.get("EMULEBB_TEST_WSL_DISTRIBUTION", "").strip()
                        or None
                    ),
                    readiness_timeout_seconds=args.server_publish_timeout_seconds,
                )
            )
            source_publisher_login = dict(server_source_publisher.receipt["login"])
            if (
                source_publisher_login.get("id_kind") != "high-id"
                or source_publisher_login.get("assigned_id")
                != docker_ed2k_source_publisher.PUBLISHER_HIGH_ID
            ):
                raise RuntimeError(
                    "Deterministic server-source publisher must receive its exact HighID: "
                    f"{source_publisher_login!r}"
                )
            source_publisher_client = server_control.wait_for_client(
                SERVER_SOURCE_PUBLISHER_NICK,
                args.server_publish_timeout_seconds,
            )
            if (
                source_publisher_client.get("high_id") is not True
                or source_publisher_client.get("ip")
                != docker_ed2k_source_publisher.PUBLISHER_IP
                or source_publisher_client.get("shared_files") != 1
            ):
                raise RuntimeError(
                    "Managed server did not observe the exact HighID source publisher: "
                    f"{source_publisher_client!r}"
                )
            source_publication = file_observer.wait_for_file(
                SERVER_SOURCE_FILE_HASH.hex(),
                SERVER_SOURCE_FILE_SIZE,
                args.server_publish_timeout_seconds,
            )
            source_publication_row = source_publication.get("search_result")
            if (
                source_publication.get("indexed") is not True
                or source_publication.get("name") != SERVER_SOURCE_FILE_NAME
                or source_publication.get("size") != SERVER_SOURCE_FILE_SIZE
                or not isinstance(source_publication_row, dict)
                or source_publication_row.get("result_source_id")
                != source_publisher_login.get("assigned_id")
                or source_publication_row.get("result_source_port")
                != ports["source_publisher_tcp"]
            ):
                raise RuntimeError(
                    "Deterministic server-source fixture differs after publication: "
                    f"{source_publication!r}"
                )
            report["server_source_fixture"] = {
                "hash": SERVER_SOURCE_FILE_HASH.hex(),
                "name": SERVER_SOURCE_FILE_NAME,
                "size": SERVER_SOURCE_FILE_SIZE,
                "publisher": {
                    "nickname": SERVER_SOURCE_PUBLISHER_NICK,
                    "tcpPort": ports["source_publisher_tcp"],
                    "login": source_publisher_login,
                    "client": source_publisher_client,
                    "runtime": server_source_publisher.receipt,
                },
                "publication": source_publication,
            }

        browse_leaves, browse_catalog = [], None
        if args.native_browse_buckets:
            current_phase = "generate_native_browse_catalog"
            browse_leaves, browse_catalog = native_browse_catalog(
                fixture_dir / "catalog", args.native_browse_buckets,
            )
            report["fixture"]["nativeBrowse"] = {
                "leafDirectories": len(browse_leaves),
                "shareCount": len(browse_catalog) + 1,
            }

        rust_repo = resolve_selected_workspace_repo(REPO_ROOT, "emulebb-rust")
        output_root = get_workspace_output_root()
        rust_exe, runtime_identity = rust_client.resolve_diagnostics_executable(rust_repo, output_root)
        rust_profile = paths.source_artifacts_dir / "profiles" / CLIENT01.profile_id
        rust_incoming = rust_profile / "incoming"
        rust_incoming.mkdir(parents=True, exist_ok=True)
        rust_output = paths.source_artifacts_dir / "rust-client.out"
        rust_diagnostics_dir = paths.source_artifacts_dir / "diagnostics" / "rust"
        rust_diagnostics_env = rust_diagnostics_child_env(
            rust_diagnostics_dir,
            full_transfer=(
                args.client2_identity == "mfc_oracle" and args.fixture_size_bytes >= DEFAULT_FIXTURE_SIZE_BYTES
            ),
        )
        rust_server_entry = (
            ed2k_protocol_cases.rust_server_entry(
                protocol_case,
                server_address,
                ports["ed2k_tcp"],
            )
            if protocol_case is not None
            else None
        )
        if rust_server_entry is not None:
            if (
                args.transfer_scenario == SERVER_UDP_METADATA
                or udp_source_request_version is not None
            ):
                rust_server_entry = {**rust_server_entry, "serverPriority": "high"}
            if args.transfer_scenario == SERVER_TCP_METADATA:
                rust_server_entry = {
                    **rust_server_entry,
                    "name": SERVER_METADATA_SEED_NAME,
                    "description": "seed metadata before OP_SERVERIDENT",
                }
        client_server = f"{server_address}:{ports['ed2k_tcp']}"
        if args.verify_delayed_offers:
            used = set(ports.values()) | {ports["ed2k_tcp"] + offset for offset in (8, 12, 14)}
            ports["delayed_ident_tcp"] = choose_server_port_block(p2p_address, used)
            client_server = f"{p2p_address}:{ports['delayed_ident_tcp']}"
        rust_client.write_rust_profile(
            rust_profile,
            rust_repo=rust_repo,
            rest_addr=args.lan_bind_addr,
            rest_port=ports['client1_rest'],
            api_key=args.api_key,
            server_endpoint=client_server,
            replace_servers=args.verify_delayed_offers,
            server_entry=rust_server_entry,
            local_only_discovery=True,
            local_kad_seed=rust_isolated_kad_seed,
            settings={
                'storage.incomingDirectory': str(rust_incoming),
                'network.kadEnabled': args.transfer_scenario in {DIRECT_CALLBACK, BUDDY_CALLBACK, RELAYED_REASK},
                'network.p2p.bindIp': p2p_address,
                'network.p2p.tcpPort': ports['client1_tcp'],
                **({"network.nickname": rust_nickname} if not args.verify_rust_wire_identity else {}),
                **({"network.wireIdentity": "stockEmule072a"} if args.verify_rust_wire_identity == "stockEmule072a" else {}),
                'network.p2p.udpPort': ports['client1_udp'],
                'security.obfuscationEnabled': (
                    protocol_case.client_crypt_supported if protocol_case is not None
                    else not (unindexed or args.verify_download_slot_recycle or queue_fixture
                              or args.verify_delayed_offers)
                ),
                'network.servers.acceptServerListUpdates': args.transfer_scenario == SERVER_TCP_METADATA,
                'network.connections.connectTimeoutSeconds': 10,
                'network.servers.reconnectIntervalSeconds': 60,
                **({'network.peerBrowsing.autoBrowseEnabled': True}
                   if args.verify_automatic_peer_browse else {}),
                **({'transfers.uploadLimitBytesPerSecond': 262_144} if args.verify_native_identity else {}),
                # Observe the admitted server route before the 10 MiB delivery retires.
                **({'transfers.downloadLimitBytesPerSecond': 1_048_576} if native_sx2_callback else {}),
                # Keep A active long enough to admit B after a confirmed block, without pausing the socket.
                **({'transfers.downloadLimitBytesPerSecond': 262_144} if args.verify_native_late_file else {}),
                **({'transfers.uploadLimitBytesPerSecond': 65_536 if verify_amule_browse else 262_144,
                    'transfers.upload.sharedFilesVisibility': 'everyone'}
                   if args.verify_peer_browse else {}),
            },
        )
        if args.transfer_scenario == SERVER_UDP_METADATA:
            if metadata_server_address is None:
                raise RuntimeError(
                    "UDP metadata target server address was not initialized."
                )
            rust_metadata.seed_server(
                rust_profile / rust_client.RUST_PROFILE_METADATA_FILE,
                {
                    "host": metadata_server_address,
                    "port": ports["metadata_ed2k_tcp"],
                    "name": SERVER_METADATA_SEED_NAME,
                    "description": SERVER_METADATA_SEED_DESCRIPTION,
                    "serverPriority": "low",
                    "staticServer": True,
                    "enabled": True,
                    "udpFlags": 0,
                    "obfuscationPortTcp": 0,
                },
            )
        if udp_source_request_version is not None:
            if udp_source_fixture is None:
                raise RuntimeError("UDP source target was not initialized.")
            rust_metadata.seed_server(
                rust_profile / rust_client.RUST_PROFILE_METADATA_FILE,
                {
                    "host": p2p_address,
                    "port": ports["udp_source_target_tcp"],
                    "name": f"scripted-udp-source-v{udp_source_request_version}-target",
                    "description": (
                        f"Harness-owned UDP source v{udp_source_request_version} target"
                    ),
                    "serverPriority": "low",
                    "staticServer": True,
                    "enabled": True,
                    "udpFlags": udp_source_fixture.udp_flags,
                    "obfuscationPortTcp": 0,
                },
            )
        if rust_server_entry is not None:
            report["checks"]["rust_server_entry"] = rust_server_entry

        publisher_profile = {
            "client_key": CLIENT01.key,
            "nick": rust_nickname,
            "profile_dir": str(rust_profile),
            "app_exe": str(rust_exe),
            "app_sha256": file_sha256(rust_exe),
            "source_repo": str(rust_repo),
            "source_revision": (runtime_identity["source"]["revision"]
                                if runtime_identity else git_head_revision(rust_repo)),
            **({"runtime_stage_receipt": runtime_identity["receipt"]} if runtime_identity else {}),
            "settings": str(rust_profile / rust_client.RUST_PROFILE_SETTINGS_FILE),
            "metadata": str(rust_profile / rust_client.RUST_PROFILE_METADATA_FILE),
            "diagnostics_dir": str(rust_diagnostics_dir),
        }

        def launch_publisher() -> str:
            nonlocal client1_process
            client1_process = rust_client.start_rust_client_executable(
                rust_exe,
                rust_profile,
                rust_output,
                env=rust_diagnostics_env,
            )
            base_url = f"http://{args.lan_bind_addr}:{ports['client1_rest']}"
            report["checks"]["client1_rest_ready"] = rust_local_ed2k.wait_for_rest_ready(
                base_url,
                client1_process,
                rust_output,
                args.api_key,
                args.rest_ready_timeout_seconds,
            )
            return base_url

        if args.verify_delayed_offers:
            # Only the Rust publisher and a stock-wire search observer participate.
            report["profiles"] = {CLIENT01.profile_id: publisher_profile}
            current_phase = "prepare_delayed_offers"
            base_url = launch_publisher()
            prepare_legacy_offer_catalog(
                paths.source_artifacts_dir / "delayed-offer-library", base_url, args.api_key,
                args.server_publish_timeout_seconds, count=legacy_offer_evidence.LATE_FILES,
            )
            current_phase = "observe_delayed_offers"
            evidence = report["checks"]["delayed_offers"] = {}
            legacy_offer_evidence.observe_delayed_offers(
                evidence=evidence, server_control=server_control, server=(server_address, ports["ed2k_tcp"]),
                listen=(p2p_address, ports["delayed_ident_tcp"]), publisher_port=ports["client1_tcp"],
                nickname=rust_nickname, base_url=base_url, api_key=args.api_key,
            )
            report["status"] = "passed"
            return 0
        if args.client2_identity == "amule":
            client2 = prepare_amule_profile(
                paths.source_artifacts_dir, client2_identity.profile_id
            )
        else:
            client2 = live_common.prepare_scenario_profile(
                profile_seed_dir,
                paths.source_artifacts_dir,
                [],
                client2_identity.profile_id,
            )
        client2_availability = amule_availability or resolve_client2_availability(
            paths.workspace_root,
            args.configuration,
            args.client2_app_exe,
            args.client2_identity,
            args.client2_control_exe,
            amule_revision=args.amule_revision,
            amule_require_gui=verify_amule_browse and verify_reverse_browse,
        )
        if (
            not client2_availability.available
            or client2_availability.executable is None
        ):
            raise RuntimeError(
                f"Client2 {client2_availability.identity.product} executable was not found: "
                f"{client2_availability.reason}."
            )
        client2_app_exe = client2_availability.executable
        client2_control_exe = client2_availability.control_executable
        if args.client2_identity == "amule" and client2_control_exe is None:
            raise RuntimeError(
                f"Client2 {client2_availability.identity.product} control was not found: "
                f"{client2_availability.reason}."
            )
        # Publication uses the official daemon. Only the requester test needs wx controls.
        if client2_availability.gui_executable is not None:
            client2_app_exe = client2_availability.gui_executable
            client2_availability = replace(client2_availability, executable=client2_app_exe)
        if args.client2_identity == "amule":
            # For the requester proof, reproduce the server-verified HighID
            # route instead of relying on Windows to select the managed alias.
            amule_bind_address = (
                p2p_address if args.verify_native_identity or queue_fixture or args.verify_native_late_file or (
                    verify_amule_browse and verify_reverse_browse
                )
                else native_target_bind_address
            )
            amule_client.configure_profile(
                config_dir=Path(client2["config_dir"]),
                incoming_dir=Path(client2["incoming_dir"]),
                temp_dir=Path(client2["temp_dir"]),
                shared_dir=fixture_dir,
                nick=client2_identity.nick,
                tcp_port=ports["client2_tcp"],
                udp_port=ports["client2_udp"],
                ec_port=ports["client2_ec"],
                ec_password=args.api_key,
                allow_peer_browse=args.verify_peer_browse,
                additional_shared_dirs=tuple(browse_leaves),
                create_sparse_files=not (args.verify_native_large_file_status or args.verify_native_partial_threshold),
                flush_partial_fixture=args.verify_native_partial_threshold,
                bind_address=amule_bind_address,
                queued_upload=queue_fixture,
            )
        else:
            plain_fixture = args.verify_download_slot_recycle or queue_fixture or native_pair
            fixture_crypt_override = False if plain_fixture else None
            configure_client_profile(
                config_dir=Path(client2["config_dir"]),
                app_exe=client2_app_exe,
                nick=client2_identity.nick,
                tcp_port=ports["client2_tcp"],
                udp_port=ports["client2_udp"],
                ed2k_enabled=True,
                autoconnect=True,
                rest_api_key=args.api_key,
                rest_port=ports["client2_rest"],
                lan_bind_addr=args.lan_bind_addr,
                enable_diagnostic_rest_endpoints=(
                    args.client2_identity == "mfc_oracle"
                ),
                p2p_bind_interface_name=args.p2p_bind_interface_name,
                p2p_bind_addr=native_target_bind_address or p2p_address,
                network_kademlia=(
                    args.transfer_scenario
                    in {DIRECT_CALLBACK, BUDDY_CALLBACK, RELAYED_REASK}
                ),
                crypt_layer_supported=(
                    protocol_case.client_crypt_supported
                    if protocol_case is not None
                    else fixture_crypt_override
                ),
                crypt_layer_requested=(
                    protocol_case.client_crypt_requested
                    if protocol_case is not None
                    else fixture_crypt_override
                ),
                crypt_layer_required=(
                    protocol_case.client_crypt_required
                    if protocol_case is not None
                    else fixture_crypt_override
                ),
                crypt_tcp_padding_length=(
                    ed2k_protocol_cases.PROTOCOL_PADDING_LENGTH
                    if protocol_case is not None
                    else None
                ),
                add_servers_from_server=(args.transfer_scenario == SERVER_TCP_METADATA),
            )
            if queue_fixture:
                live_common.apply_emule_preferences(
                    Path(client2["config_dir"]),
                    (("UploadCapacityNew", "4"), ("MaxUpload", "4"), ("USSEnabled", "0")),
                )
            if args.verify_peer_browse:
                live_common.apply_emule_preferences(
                    Path(client2["config_dir"]), (("SeeShare", "0"), ("MaxUpload", "1024")),
                )
            if args.transfer_scenario == DIRECT_CALLBACK:
                # MFC treats a private-only Kad routing table as LAN mode, where
                # stock deliberately reports TCP-open and rejects direct callbacks.
                # An empty nodes.dat keeps Kad running, offline, and firewalled.
                kad_nodes.write_nodes_dat(
                    Path(client2["config_dir"]) / "nodes.dat",
                    [],
                )
                if direct_callback_kad_isolation is None:
                    raise RuntimeError(
                        "Direct callback Kad isolation was not initialized."
                    )
                launch_inputs = (
                    paths.source_artifacts_dir / "launch-inputs" / "direct-callback-kad"
                )
                direct_callback_kad_isolation["launchInputs"] = {
                    "rustNodesDat": retain_launch_input(
                        rust_profile / "nodes.dat",
                        launch_inputs / "rust-nodes.dat",
                    ),
                    "mfcNodesDat": retain_launch_input(
                        Path(client2["config_dir"]) / "nodes.dat",
                        launch_inputs / "mfc-nodes.dat",
                    ),
                }
            elif args.transfer_scenario == BUDDY_CALLBACK:
                kad_nodes.write_nodes_dat(
                    Path(client2["config_dir"]) / "nodes.dat",
                    [],
                )
                if buddy_callback_kad_isolation is None:
                    raise RuntimeError(
                        "Buddy callback Kad isolation was not initialized."
                    )
                launch_inputs = (
                    paths.source_artifacts_dir / "launch-inputs" / "buddy-callback-kad"
                )
                rust_discovery = rust_metadata.read_discovery_snapshot(
                    rust_repo, rust_profile / rust_metadata.RUST_PROFILE_METADATA_FILE,
                )
                buddy_callback_kad_isolation["launchInputs"] = {
                    "rustKadBootstrap": write_launch_input(
                        json.dumps(rust_discovery["kad"], sort_keys=True).encode("utf-8"),
                        launch_inputs / "rust-kad-bootstrap.json",
                    ),
                    "mfcNodesDat": retain_launch_input(
                        Path(client2["config_dir"]) / "nodes.dat",
                        launch_inputs / "mfc-nodes.dat",
                    ),
                }
            elif args.transfer_scenario == RELAYED_REASK:
                kad_nodes.write_nodes_dat(
                    Path(client2["config_dir"]) / "nodes.dat",
                    [],
                )
                if relayed_reask_kad_isolation is None:
                    raise RuntimeError(
                        "Relayed reask Kad isolation was not initialized."
                    )
                launch_inputs = (
                    paths.source_artifacts_dir / "launch-inputs" / "relayed-reask-kad"
                )
                relayed_reask_kad_isolation["launchInputs"] = {
                    "rustNodesDat": retain_launch_input(
                        rust_profile / "nodes.dat",
                        launch_inputs / "rust-nodes.dat",
                    ),
                    "mfcNodesDat": retain_launch_input(
                        Path(client2["config_dir"]) / "nodes.dat",
                        launch_inputs / "mfc-nodes.dat",
                    ),
                }
        if args.client2_identity == "stock_emule":
            live_common.write_shared_directories_file(
                Path(client2["config_dir"]) / "shareddir.dat",
                [live_common.win_path(path, trailing_slash=True) for path in (fixture_dir, *browse_leaves)],
            )
        media_probe = None
        if browse_catalog is not None:
            media_probe = configure_native_browse_metadata(
                paths.source_artifacts_dir, args.client2_identity, Path(client2["config_dir"]),
                client2_app_exe, browse_catalog[NATIVE_BROWSE_MEDIA][1],
            )
            report["fixture"]["nativeBrowse"]["mediaProbe"] = media_probe
        client2_server_met = Path(client2["config_dir"]) / "server.met"
        if (
            args.transfer_scenario == SERVER_UDP_METADATA
            or udp_source_request_version is not None
        ):
            if args.transfer_scenario == SERVER_UDP_METADATA:
                if metadata_server_address is None:
                    raise RuntimeError(
                        "UDP metadata target server address was not initialized."
                    )
                target_address = metadata_server_address
                target_port = ports["metadata_ed2k_tcp"]
                target_name = SERVER_METADATA_SEED_NAME
                target_description = SERVER_METADATA_SEED_DESCRIPTION
            else:
                target_address = p2p_address
                target_port = ports["udp_source_target_tcp"]
                target_name = (
                    f"scripted-udp-source-v{udp_source_request_version}-target"
                )
                target_description = (
                    f"Harness-owned UDP source v{udp_source_request_version} target"
                )
            write_server_met_entries(
                client2_server_met,
                [
                    {
                        "address": server_address,
                        "port": ports["ed2k_tcp"],
                        "name": SERVER_IDENT_NAME,
                        "description": SERVER_IDENT_DESCRIPTION,
                        "priority": SERVER_PRIORITY_HIGH,
                    },
                    {
                        "address": target_address,
                        "port": target_port,
                        "name": target_name,
                        "description": target_description,
                        "priority": SERVER_PRIORITY_LOW,
                    },
                ],
            )
        else:
            write_server_met(
                client2_server_met,
                address=server_address,
                port=ports["ed2k_tcp"],
                name=(
                    SERVER_METADATA_SEED_NAME
                    if args.transfer_scenario == SERVER_TCP_METADATA
                    else SERVER_IDENT_NAME
                ),
            )

        report["profiles"] = {
            CLIENT01.profile_id: publisher_profile,
            client2_identity.profile_id: {
                "client_key": client2_identity.key,
                "nick": client2_identity.nick,
                "profile_base": str(client2["profile_base"]),
                "config_dir": str(client2["config_dir"]),
                "incoming_dir": str(client2["incoming_dir"]),
                "temp_dir": str(client2["temp_dir"]),
                "app_exe": str(client2_app_exe),
                "app_sha256": file_sha256(client2_app_exe),
                "availability": client2_availability.as_report(),
                "preferences": (
                    amule_client.profile_snapshot(Path(client2["config_dir"]))
                    if args.client2_identity == "amule"
                    else read_preferences_snapshot(Path(client2["config_dir"]))
                ),
                "control_exe": str(client2_control_exe)
                if client2_control_exe is not None
                else None,
            },
        }

        current_phase = "launch_client2"
        if native_sx2_callback:
            capture_interface = native_windows_network.resolve_capture_interface(
                native_windows_network.discover_capture_interfaces(),
                native_windows_network.resolve_windows_adapter_hints(native_target_bind_address),
            )
            native_sx2_capture = native_windows_network.ManagedDumpcapCapture(
                output_path=paths.source_artifacts_dir / "native-sx2-server.pcapng",
                capture_filter=f"host {server_address} and tcp port {ports['ed2k_tcp']}",
                interface=capture_interface, maximum_size_kib=1024,
            ).start()
        if args.client2_identity == "amule":
            client2_app = amule_client.launch_daemon(
                client2_app_exe, Path(client2["config_dir"])
            )
        else:
            client2_app = live_common.launch_app(
                client2_app_exe,
                Path(client2["profile_base"]),
                minimized_to_tray=True,
            )
            client2_process_id = live_common.resolve_app_process_id(client2_app)
            if client2_process_id is None:
                raise RuntimeError(
                    "Could not resolve the launched client2 process identity."
                )
        if unindexed:
            if unindexed_link is None:
                raise RuntimeError("Native file link was not initialized")
            current_phase = "native_sx2_low_id_login" if native_sx2_callback else f"{pair_name}_login"
            connected = server_control.wait_for_client(
                client2_identity.nick, args.server_connect_timeout_seconds,
            )
            if connected.get("high_id") is not native_pair:
                raise RuntimeError(f"Wrong native publisher ID class: {connected!r}")
            if args.client2_identity == "amule":
                amule_client.wait_for_shared_file_count(
                    client2_control_exe, ec_port=ports["client2_ec"], ec_password=args.api_key,
                    expected=len(unindexed_fixture_hashes), timeout_seconds=args.server_publish_timeout_seconds,
                )
            else:
                wait_for_stock_browse_catalog(client2_app, len(unindexed_fixture_hashes))
            exported_link = unindexed_link
            link_info = parse_ed2k_file_link(exported_link)
            transfer_hash = str(link_info["hash"])
            isolated = file_observer.observe(transfer_hash, int(link_info["size"]))
            if isolated["indexed"] or isolated["sources"] != 0:
                raise RuntimeError("The unindexed fixture unexpectedly appeared in server search or sources")
            if args.verify_native_late_file:
                pair["serverIsolation"] = isolated
                pair["alternateServerIsolation"] = file_observer.observe(alternate_hash, args.fixture_size_bytes)
                if pair["alternateServerIsolation"]["indexed"] or pair["alternateServerIsolation"]["sources"] != 0:
                    raise RuntimeError("Late fixture appeared in server search or sources")
            else:
                report["checks"]["native_sx2_server_isolation"] = isolated
            report["checks"]["client2_server_client"] = connected
            report["checks"]["client2_shared_file_link"] = {
                "adapter": "unindexed-native-publisher", "link": exported_link, "parsed": link_info,
            }
        elif browse_catalog is not None:
            current_phase = "native_browse_catalog_ready"
            if args.client2_identity == "stock_emule":
                wait_for_stock_browse_catalog(client2_app, len(browse_catalog) + 1)
            # aMule opens EC before startup and server negotiation finish.
            # Wait for registration before reading its live share statistics.
            connected = server_control.wait_for_client(
                client2_identity.nick, args.server_publish_timeout_seconds,
            )
            if args.client2_identity == "amule":
                amule_client.wait_for_shared_file_count(
                    client2_control_exe, ec_port=ports["client2_ec"], ec_password=args.api_key,
                    expected=len(browse_catalog) + 1, timeout_seconds=NATIVE_BROWSE_READY_SECONDS,
                )
            exported_link = native_browse_fixture_link(fixture_file, fixture_sha256)
            link_info = parse_ed2k_file_link(exported_link)
            transfer_hash = str(link_info["hash"])
            browse_catalog[fixture_file.name] = (int(link_info["size"]), transfer_hash, fixture_dir.name)
            # The scale case uses the local peer catalog and a direct-source transfer.
            # A server offering a subset of the library need not index the transfer fixture.
            report["network"]["client2_server_observed_address"] = connected.get("ip")
            report["checks"]["client2_server_client"] = connected
            report["checks"]["client2_shared_file_link"] = {
                "adapter": "independently-hashed-direct-source-fixture",
                "link": exported_link,
                "parsed": link_info,
            }
        elif args.client2_identity == "stock_emule":
            current_phase = "client2_stock_source_lifecycle"
            client2_app, exported_link, stock_lifecycle = recycle_stock_publisher(
                app=client2_app,
                app_exe=client2_app_exe,
                profile_base=Path(client2["profile_base"]),
                config_dir=Path(client2["config_dir"]),
                client_nick=client2_identity.nick,
                fixture_file=fixture_file,
                source_port=ports["client2_tcp"],
                server_control=server_control,
                file_observer=file_observer,
                withdraw_timeout_seconds=args.source_withdraw_timeout_seconds,
                publish_timeout_seconds=args.server_publish_timeout_seconds,
            )
            link_info = parse_ed2k_file_link(exported_link)
            transfer_hash = str(link_info["hash"])
            report["checks"]["client2_shared_file_link"] = {
                "adapter": "known.met",
                "link": exported_link,
                "parsed": link_info,
            }
            report["checks"]["client2_server_client"] = stock_lifecycle["reconnected"][
                "client"
            ]
            report["checks"]["client2_server_file"] = stock_lifecycle["republished"][
                "file"
            ]
            report["source_lifecycle"] = stock_lifecycle
            report["network"]["client2_server_observed_address"] = stock_lifecycle[
                "initial"
            ]["observed_host"]
        elif args.client2_identity == "amule":
            if client2_control_exe is None:
                raise RuntimeError("aMule client2 requires amulecmd control.")
            if args.verify_source_lifecycle:
                current_phase = "client2_amule_source_lifecycle"
                client2_app, exported_link, amule_lifecycle = recycle_amule_publisher(
                    app=client2_app,
                    daemon_exe=client2_app_exe,
                    control_exe=client2_control_exe,
                    config_dir=Path(client2["config_dir"]),
                    ec_port=ports["client2_ec"],
                    ec_password=args.api_key,
                    client_nick=client2_identity.nick,
                    fixture_file=fixture_file,
                    source_port=ports["client2_tcp"],
                    server_control=server_control,
                    file_observer=file_observer,
                    withdraw_timeout_seconds=args.source_withdraw_timeout_seconds,
                    publish_timeout_seconds=args.server_publish_timeout_seconds,
                )
                publication = amule_lifecycle["republished"]
                report["source_lifecycle"] = amule_lifecycle
                report["network"]["client2_server_observed_address"] = amule_lifecycle[
                    "initial"
                ]["observed_host"]
            else:
                current_phase = "client2_amule_publication"
                exported_link, amule_observation = observe_amule_publisher(
                    control_exe=client2_control_exe,
                    ec_port=ports["client2_ec"],
                    ec_password=args.api_key,
                    client_nick=client2_identity.nick,
                    fixture_file=fixture_file,
                    source_port=ports["client2_tcp"],
                    server_control=server_control,
                    file_observer=file_observer,
                    publish_timeout_seconds=args.server_publish_timeout_seconds,
                )
                publication = amule_observation
                report["network"]["client2_server_observed_address"] = (
                    amule_observation["observed_host"]
                )
            link_info = parse_ed2k_file_link(exported_link)
            transfer_hash = str(link_info["hash"])
            report["checks"]["client2_shared_file_link"] = {
                "adapter": "amule-ec",
                "link": exported_link,
                "parsed": link_info,
            }
            report["checks"]["client2_server_client"] = publication.get(
                "client", publication.get("connected")
            )
            report["checks"]["client2_server_file"] = publication.get(
                "file", publication.get("published")
            )
        else:
            client2_base_url = f"http://{args.lan_bind_addr}:{ports['client2_rest']}"
            report["checks"]["client2_rest_ready"] = rest_smoke.compact_http_result(
                rest_smoke.wait_for_rest_ready(
                    client2_base_url, args.api_key, args.rest_ready_timeout_seconds
                )
            )
            report["checks"]["client2_mutation_ready"] = wait_for_mfc_mutation_ready(
                client2_base_url,
                args.api_key,
                args.rest_ready_timeout_seconds,
            )
            report["checks"]["client2_shared_file_add"] = add_emule_shared_file(
                client2_base_url,
                args.api_key,
                fixture_file,
            )
            report["checks"]["client2_shared_files_reload"] = reload_emule_shared_files(
                client2_base_url,
                args.api_key,
            )
            shared_link = wait_for_emule_shared_file_link(
                client2_base_url,
                args.api_key,
                file_name=fixture_file.name,
                timeout_seconds=args.link_export_timeout_seconds,
            )
            exported_link = str(shared_link["link"])
            link_info = parse_ed2k_file_link(exported_link)
            report["checks"]["client2_shared_file_link"] = {
                **shared_link,
                "parsed": link_info,
            }
            transfer_hash = str(link_info["hash"])
            report["checks"]["client2_server_client"] = server_control.wait_for_client(
                client2_identity.nick,
                args.server_connect_timeout_seconds,
            )
            published_file = file_observer.wait_for_file(
                transfer_hash,
                int(link_info["size"]),
                args.server_publish_timeout_seconds,
            )
            report["checks"]["client2_server_file"] = published_file
        if args.verify_source_lifecycle and args.client2_identity not in {
            "stock_emule",
            "amule",
        }:
            current_phase = "client2_source_lifecycle_initial_source"
            observed_host = str(
                report["checks"]["client2_server_client"].get("ip") or ""
            )
            if not observed_host:
                raise RuntimeError(
                    "MFC publisher server observation has no source address."
                )
            published_source = file_observer.wait_for_source(
                transfer_hash,
                int(link_info["size"]),
                observed_host,
                ports["client2_tcp"],
                args.server_publish_timeout_seconds,
            )
            report["network"]["client2_server_observed_address"] = observed_host
            current_phase = "client2_source_lifecycle_reconnect"
            client2_app, lifecycle = recycle_publisher(
                app=client2_app,
                app_exe=client2_app_exe,
                profile_base=Path(client2["profile_base"]),
                base_url=client2_base_url,
                api_key=args.api_key,
                client_nick=client2_identity.nick,
                transfer_hash=transfer_hash,
                file_size=int(link_info["size"]),
                source_host=observed_host,
                source_port=ports["client2_tcp"],
                server_control=server_control,
                file_observer=file_observer,
                rest_ready_timeout_seconds=args.rest_ready_timeout_seconds,
                withdraw_timeout_seconds=args.source_withdraw_timeout_seconds,
                publish_timeout_seconds=args.server_publish_timeout_seconds,
            )
            client2_process_id = live_common.resolve_app_process_id(client2_app)
            if client2_process_id is None:
                raise RuntimeError(
                    "Could not resolve the recycled client2 process identity."
                )
            report["source_lifecycle"] = {
                "enabled": True,
                "initial": {
                    "connected": report["checks"]["client2_server_client"],
                    "published": published_file,
                    "source": published_source,
                },
                **lifecycle,
            }
            report["checks"]["client2_server_client"] = lifecycle["reconnected"][
                "client"
            ]

        current_phase = "launch_client1"
        base_url = launch_publisher()
        if args.verify_legacy_offer_budget or args.verify_unlimited_offers:
            current_phase = "prepare_legacy_offer_catalog"
            prepare_legacy_offer_catalog(
                paths.source_artifacts_dir / "legacy-offer-library", base_url,
                args.api_key, args.server_publish_timeout_seconds,
                count=UNLIMITED_OFFER_CATALOG_COUNT if args.verify_unlimited_offers else LEGACY_OFFER_CATALOG_COUNT,
                names=legacy_offer_evidence.OFFER_TYPE_NAMES if args.verify_unlimited_offers else (),
            )
        if args.verify_unlimited_offers:
            from emule_test_harness.rust_rest_contract import iter_library_files

            catalog = {
                row["hash"] for row in iter_library_files(
                    lambda path: rust_local_ed2k.request_json(base_url, "GET", "/api/v1" + path, args.api_key),
                    view="shared",
                )
            }
            if len(catalog) != UNLIMITED_OFFER_CATALOG_COUNT or rust_local_ed2k.request_json(
                base_url, "GET", "/api/v1/status", args.api_key,
            )["stats"]["ed2kConnected"] is not False:
                raise RuntimeError("Expected 201 distinct offline shares before server login")
        current_phase = "client1_server_connect"
        report["checks"]["client1_server_connect"] = rust_local_ed2k.request_json(
            base_url,
            "POST",
            "/api/v1/servers/operations/connect",
            args.api_key,
        )
        report["checks"]["client1_ed2k_connected"] = (
            rust_local_ed2k.wait_for_ed2k_connected(
                base_url,
                args.api_key,
                args.server_connect_timeout_seconds,
            )
        )
        if args.verify_native_identity:
            report["checks"]["shared_peer"] = rust_local_ed2k.shared_port_evidence(
                report["checks"]["client1_ed2k_connected"], p2p_address, ports["client1_tcp"],
            )
        if args.verify_search_phrases:
            current_phase = "observe_phrase_searches"
            report["checks"]["phrase_searches"] = []
            observe_phrase_searches(
                base_url, args.api_key, report["phrase_search_files"], args.server_publish_timeout_seconds,
                report["checks"]["phrase_searches"],
            )
            capture = converged_live_wire.load_current_diag_capture(
                rust_diagnostics_dir, side="rust", process_id=client1_process.pid, allow_incomplete_active_tail=True,
            )
            endpoint = f"{file_observer.host}:{file_observer.port}"
            report["checks"]["result_type_tags"] = legacy_offer_evidence.result_type_tags([
                p for p in ed2k_tcp_packet_views(capture.records)
                if p["flow"] == "server" and p["remote_addr"] == endpoint
            ])
        if args.verify_unlimited_offers:
            current_phase = "observe_unlimited_offers"
            report["checks"]["unlimited_offers"] = {}
            observe_unlimited_offers(
                evidence=report["checks"]["unlimited_offers"], catalog=catalog, base_url=base_url,
                api_key=args.api_key, server_control=server_control, file_observer=file_observer,
                diagnostics_dir=rust_diagnostics_dir, process_id=client1_process.pid,
                timeout_seconds=args.server_publish_timeout_seconds,
            )
        if args.verify_legacy_offer_budget:
            current_phase = "observe_legacy_offer_budget"
            report["checks"]["legacy_offer_budget"] = observe_legacy_offer_budget(
                base_url=base_url, api_key=args.api_key,
                server_endpoint=f"{server_address}:{ports['ed2k_tcp']}",
                server_control=server_control, diagnostics_dir=rust_diagnostics_dir,
                process_id=client1_process.pid, timeout_seconds=args.server_publish_timeout_seconds,
            )
        report["checks"]["client1_server_client"] = server_control.wait_for_client(
            rust_nickname,
            args.server_connect_timeout_seconds,
        )

        if args.transfer_scenario in {
            DIRECT_CALLBACK,
            BUDDY_CALLBACK,
            RELAYED_REASK,
        }:
            if args.transfer_scenario == DIRECT_CALLBACK:
                kad_start_key = "client1_direct_callback_kad_start"
                kad_running_key = "client_direct_callback_kad_running"
            elif args.transfer_scenario == BUDDY_CALLBACK:
                kad_start_key = "client1_buddy_callback_kad_start"
                kad_running_key = "client_buddy_callback_kad_running"
            else:
                kad_start_key = "client1_relayed_reask_kad_start"
                kad_running_key = "client_relayed_reask_kad_running"
            current_phase = "start_client1_isolated_kad_runtime"
            report["checks"][kad_start_key] = rust_local_ed2k.request_json(
                base_url,
                "POST",
                "/api/v1/kad/operations/start",
                args.api_key,
            )
            current_phase = "wait_for_isolated_kad_runtimes"
            kad_running: dict[str, object] = {}
            for client, kad_base_url in (
                ("mfc", client2_base_url),
                ("rust", base_url),
            ):
                try:
                    kad_running[client] = rest_smoke.wait_for_kad_running(
                        kad_base_url,
                        args.api_key,
                        args.server_connect_timeout_seconds,
                    )
                except Exception as exc:
                    report["checks"][kad_running_key] = kad_running
                    raise RuntimeError(
                        f"{client} Kad runtime did not start for "
                        f"{args.transfer_scenario}: {exc}"
                    ) from exc
            report["checks"][kad_running_key] = kad_running

        current_phase = "observe_client_id_classes"
        report["checks"]["client_id_classes"] = observe_client_id_classes(
            server_control,
            client1=report["checks"]["client1_server_client"],
            client1_port=ports["client1_tcp"],
            client2=report["checks"]["client2_server_client"],
            client2_port=ports["client2_tcp"],
        )

        if udp_source_request_version is not None:
            if client2_process_id is None:
                raise RuntimeError(
                    f"Bilateral UDP v{udp_source_request_version} server-source diagnostics "
                    "require the MFC process identity."
                )
            if udp_source_fixture is None:
                raise RuntimeError(
                    f"UDP v{udp_source_request_version} source target was not initialized."
                )
            check_prefix = f"client_server_udp_source_v{udp_source_request_version}"
            current_phase = (
                f"wait_for_udp_source_v{udp_source_request_version}_capabilities"
            )
            report["checks"][
                f"server_udp_source_v{udp_source_request_version}_capabilities"
            ] = udp_source_fixture.wait_for_status_clients(
                2,
                args.server_connect_timeout_seconds,
            )
            source_link = (
                "ed2k://|file|"
                f"{urllib.parse.quote(SERVER_SOURCE_FILE_NAME, safe='')}|"
                f"{SERVER_SOURCE_FILE_SIZE}|{SERVER_SOURCE_FILE_HASH.hex()}|/"
            )
            report["checks"][f"{check_prefix}_stimulus"] = {
                "mode": "source-free-ed2k-link",
                "link": source_link,
                "hash": SERVER_SOURCE_FILE_HASH.hex(),
                "name": SERVER_SOURCE_FILE_NAME,
                "sizeBytes": SERVER_SOURCE_FILE_SIZE,
            }
            source_transfer_rows: dict[str, dict[str, object]] = {}
            current_phase = (
                f"mfc_server_udp_source_v{udp_source_request_version}_transfer"
            )
            report["checks"][
                f"mfc_server_udp_source_v{udp_source_request_version}_transfer_add"
            ] = add_transfer(
                client2_base_url,
                args.api_key,
                source_link,
                SERVER_SOURCE_FILE_HASH.hex(),
            )
            source_transfer_rows["mfc"] = wait_for_transfer_sources(
                client2_base_url,
                args.api_key,
                transfer_hash=SERVER_SOURCE_FILE_HASH.hex(),
                expected_name=SERVER_SOURCE_FILE_NAME,
                expected_size=SERVER_SOURCE_FILE_SIZE,
                timeout_seconds=args.server_publish_timeout_seconds,
            )
            current_phase = (
                f"rust_server_udp_source_v{udp_source_request_version}_transfer"
            )
            report["checks"][
                f"rust_server_udp_source_v{udp_source_request_version}_transfer_add"
            ] = add_download(
                base_url,
                args.api_key,
                source_link,
                SERVER_SOURCE_FILE_HASH.hex(),
            )
            source_transfer_rows["rust"] = wait_for_download_sources(
                base_url,
                args.api_key,
                download_id=report["checks"][f"rust_server_udp_source_v{udp_source_request_version}_transfer_add"]["jobId"],
                expected_hash=SERVER_SOURCE_FILE_HASH.hex(),
                expected_name=SERVER_SOURCE_FILE_NAME,
                expected_size=SERVER_SOURCE_FILE_SIZE,
                timeout_seconds=args.server_publish_timeout_seconds,
            )
            report["checks"][f"{check_prefix}_transfers"] = source_transfer_rows
            current_phase = (
                f"collect_server_udp_source_v{udp_source_request_version}_diagnostics"
            )
            fixture_transcript = udp_source_fixture.snapshot()
            if udp_source_target_report_key is None:
                raise RuntimeError("UDP source target report key was not initialized.")
            report[udp_source_target_report_key] = fixture_transcript
            server_udp_source_evidence = collect_server_udp_source_diagnostics(
                source_request_version=udp_source_request_version,
                expected_file_hash=SERVER_SOURCE_FILE_HASH.hex(),
                expected_file_name=SERVER_SOURCE_FILE_NAME,
                expected_file_size=SERVER_SOURCE_FILE_SIZE,
                target_server_endpoint=(
                    f"{p2p_address}:{ports['udp_source_target_tcp']}"
                ),
                target_udp_endpoint=f"{p2p_address}:{ports['udp_source_target_udp']}",
                source_host=docker_ed2k_source_publisher.PUBLISHER_IP,
                source_tcp_port=ports["udp_source_peer_tcp"],
                transfer_rows=source_transfer_rows,
                fixture_transcript=fixture_transcript,
                rust_diagnostics_dir=rust_diagnostics_dir,
                rust_process_id=int(client1_process.pid),
                mfc_diagnostics_dir=Path(client2["log_dir"]),
                mfc_process_id=client2_process_id,
            )
            report["checks"][f"{check_prefix}_diagnostics"] = server_udp_source_evidence
            server_udp_source_diagnostic_evidence.require_server_udp_source_diagnostic_evidence(
                server_udp_source_evidence,
                source_request_version=udp_source_request_version,
            )
            udp_source_fixture.stop()

        if args.transfer_scenario == SERVER_TCP_METADATA:
            if client2_process_id is None:
                raise RuntimeError(
                    "Bilateral TCP server metadata diagnostics require the MFC process identity."
                )
            current_phase = "wait_for_applied_server_tcp_metadata"
            rest_snapshots = {
                "rust": rust_local_ed2k.wait_for_server_list_metadata(
                    base_url,
                    args.api_key,
                    current_server_address=server_address,
                    current_server_port=ports["ed2k_tcp"],
                    metadata_server_address=server_address,
                    metadata_server_port=ports["ed2k_tcp"],
                    expected_name=SERVER_IDENT_NAME,
                    expected_description=SERVER_IDENT_DESCRIPTION,
                    timeout_seconds=args.server_connect_timeout_seconds,
                ),
                "mfc": rust_local_ed2k.wait_for_server_list_metadata(
                    client2_base_url,
                    args.api_key,
                    current_server_address=server_address,
                    current_server_port=ports["ed2k_tcp"],
                    metadata_server_address=server_address,
                    metadata_server_port=ports["ed2k_tcp"],
                    expected_name=SERVER_IDENT_NAME,
                    expected_description=SERVER_IDENT_DESCRIPTION,
                    timeout_seconds=args.server_connect_timeout_seconds,
                ),
            }
            report["checks"]["client_server_tcp_metadata_rest"] = rest_snapshots
            current_phase = "collect_server_tcp_metadata_diagnostics"
            server_tcp_metadata_evidence = collect_server_tcp_metadata_diagnostics(
                server_endpoint=f"{server_address}:{ports['ed2k_tcp']}",
                rest_snapshots=rest_snapshots,
                rust_diagnostics_dir=rust_diagnostics_dir,
                rust_process_id=int(client1_process.pid),
                mfc_diagnostics_dir=Path(client2["log_dir"]),
                mfc_process_id=client2_process_id,
            )
            report["checks"]["client_server_tcp_metadata_diagnostics"] = (
                server_tcp_metadata_evidence
            )
            server_tcp_metadata_diagnostic_evidence.require_server_tcp_metadata_diagnostic_evidence(
                server_tcp_metadata_evidence
            )

        if args.transfer_scenario == SERVER_UDP_METADATA:
            if client2_process_id is None:
                raise RuntimeError(
                    "Bilateral UDP server metadata diagnostics require the MFC process identity."
                )
            if metadata_server_address is None:
                raise RuntimeError(
                    "UDP metadata target server address was not initialized."
                )
            current_phase = "wait_for_applied_server_udp_metadata"
            udp_rest_snapshots = {
                "rust": rust_local_ed2k.wait_for_server_list_metadata(
                    base_url,
                    args.api_key,
                    current_server_address=server_address,
                    current_server_port=ports["ed2k_tcp"],
                    metadata_server_address=metadata_server_address,
                    metadata_server_port=ports["metadata_ed2k_tcp"],
                    expected_name=SERVER_IDENT_NAME,
                    expected_description=SERVER_IDENT_DESCRIPTION,
                    expected_users=1,
                    expected_files=1,
                    timeout_seconds=args.server_connect_timeout_seconds,
                ),
                "mfc": rust_local_ed2k.wait_for_server_list_metadata(
                    client2_base_url,
                    args.api_key,
                    current_server_address=server_address,
                    current_server_port=ports["ed2k_tcp"],
                    metadata_server_address=metadata_server_address,
                    metadata_server_port=ports["metadata_ed2k_tcp"],
                    expected_name=SERVER_IDENT_NAME,
                    expected_description=SERVER_IDENT_DESCRIPTION,
                    expected_users=1,
                    expected_files=1,
                    timeout_seconds=args.server_connect_timeout_seconds,
                ),
            }
            report["checks"]["client_server_udp_metadata_rest"] = udp_rest_snapshots
            current_phase = "collect_server_udp_metadata_diagnostics"
            server_udp_metadata_evidence = collect_server_udp_metadata_diagnostics(
                anchor_server_endpoint=f"{server_address}:{ports['ed2k_tcp']}",
                target_server_endpoint=(
                    f"{metadata_server_address}:{ports['metadata_ed2k_tcp']}"
                ),
                target_udp_endpoint=(
                    f"{metadata_server_address}:{ports['metadata_ed2k_udp']}"
                ),
                rest_snapshots=udp_rest_snapshots,
                rust_diagnostics_dir=rust_diagnostics_dir,
                rust_process_id=int(client1_process.pid),
                mfc_diagnostics_dir=Path(client2["log_dir"]),
                mfc_process_id=client2_process_id,
            )
            report["checks"]["client_server_udp_metadata_diagnostics"] = (
                server_udp_metadata_evidence
            )
            server_udp_metadata_diagnostic_evidence.require_server_udp_metadata_diagnostic_evidence(
                server_udp_metadata_evidence
            )

        if args.transfer_scenario in {
            SERVER_LOGIN_REQUEST,
            SERVER_CALLBACK_REPLY,
            DIRECT_CALLBACK,
            BUDDY_CALLBACK,
        }:
            if client2_process_id is None:
                raise RuntimeError(
                    "Bilateral server-login diagnostics require the MFC process identity."
                )
            current_phase = "collect_server_login_diagnostics"
            server_login_evidence = collect_server_login_diagnostics(
                server_endpoint=f"{server_address}:{ports['ed2k_tcp']}",
                rust_nickname=CLIENT01.nick,
                rust_tcp_port=ports["client1_tcp"],
                mfc_nickname=client2_identity.nick,
                mfc_tcp_port=ports["client2_tcp"],
                expected_transport_plan=ed2k_protocol_cases.required_server_transport_plan(
                    protocol_case
                ),
                rust_diagnostics_dir=rust_diagnostics_dir,
                rust_process_id=int(client1_process.pid),
                mfc_diagnostics_dir=Path(client2["log_dir"]),
                mfc_process_id=client2_process_id,
            )
            report["checks"]["client_server_login_diagnostics"] = server_login_evidence
            server_login_diagnostic_evidence.require_server_login_diagnostic_evidence(
                server_login_evidence
            )

        if args.transfer_scenario == DIRECT_CALLBACK:
            if client2_process_id is None or server_login_evidence is None:
                raise RuntimeError(
                    "Bilateral direct-callback proof requires MFC and server-login evidence."
                )
            current_phase = "derive_direct_callback_targets"
            callback_targets = callback_targets_from_login_evidence(
                server_login_evidence
            )
            callback_targets = {
                "mfc": {
                    **callback_targets["mfc"],
                    "udpPort": ports["client2_udp"],
                },
                "rust": {
                    **callback_targets["rust"],
                    "udpPort": ports["client1_udp"],
                },
            }
            report["checks"]["client_direct_callback_targets"] = callback_targets
            direct_callback_requester = direct_callback_probe.DirectCallbackProbe(
                bind_host=p2p_address,
                tcp_port=ports["callback_requester_tcp"],
                user_hash=SERVER_CALLBACK_REQUESTER_HASH,
            )
            direct_callback_requester.start()
            direct_callback_results: dict[str, object] = {}
            for client, udp_port in (
                ("mfc", ports["client2_udp"]),
                ("rust", ports["client1_udp"]),
            ):
                current_phase = f"request_{client}_direct_callback"
                result = direct_callback_requester.request(
                    target_host=p2p_address,
                    target_udp_port=udp_port,
                    target_label=client,
                    timeout_seconds=SERVER_CALLBACK_CONNECT_TIMEOUT_SECONDS,
                )
                target = callback_targets[client]
                callback_connection = result.get("callbackConnection")
                if not isinstance(callback_connection, dict):
                    raise RuntimeError(
                        f"{client} direct callback produced no HELLO observation: {result!r}"
                    )
                expected_identity = (
                    str(target["userHash"]).upper(),
                    target["clientId"],
                    target["tcpPort"],
                )
                observed_identity = (
                    callback_connection.get("userHash"),
                    callback_connection.get("clientId"),
                    callback_connection.get("tcpPort"),
                )
                if observed_identity != expected_identity:
                    raise RuntimeError(
                        f"{client} direct-callback HELLO identity differs: "
                        f"expected={expected_identity!r} observed={observed_identity!r}"
                    )
                direct_callback_results[client] = result
            report["checks"]["client_direct_callback_requests"] = (
                direct_callback_results
            )
            current_phase = "collect_direct_callback_diagnostics"
            direct_callback_evidence = collect_direct_callback_diagnostics(
                requester_host=p2p_address,
                requester_port=ports["callback_requester_tcp"],
                targets=callback_targets,
                requester_results=direct_callback_results,
                rust_diagnostics_dir=rust_diagnostics_dir,
                rust_process_id=int(client1_process.pid),
                mfc_diagnostics_dir=Path(client2["log_dir"]),
                mfc_process_id=client2_process_id,
            )
            report["checks"]["client_direct_callback_diagnostics"] = (
                direct_callback_evidence
            )
            direct_callback_diagnostic_evidence.require_direct_callback_diagnostic_evidence(
                direct_callback_evidence
            )

        if args.transfer_scenario == BUDDY_CALLBACK:
            if client2_process_id is None or server_login_evidence is None:
                raise RuntimeError(
                    "Bilateral buddy-callback proof requires MFC and server-login evidence."
                )
            current_phase = "derive_buddy_callback_targets"
            callback_targets = callback_targets_from_login_evidence(
                server_login_evidence
            )
            callback_targets = {
                "mfc": {
                    **callback_targets["mfc"],
                    "udpPort": ports["client2_udp"],
                    "peerHelloClientId": BUDDY_CALLBACK_TARGET_PEER_HELLO_CLIENT_ID,
                },
                "rust": {
                    **callback_targets["rust"],
                    "udpPort": ports["client1_udp"],
                    "peerHelloClientId": BUDDY_CALLBACK_TARGET_PEER_HELLO_CLIENT_ID,
                },
            }
            report["checks"]["client_buddy_callback_targets"] = callback_targets
            report["checks"]["client_buddy_callback_stimulus"] = {
                "mode": "real-kad-request-held-buddy-socket-relay",
                "buddy": {
                    "host": p2p_address,
                    "tcpPort": ports["buddy_callback_buddy_tcp"],
                    "udpPort": ports["buddy_callback_buddy_udp"],
                    "userHash": BUDDY_CALLBACK_BUDDY_USER_HASH.hex(),
                    "clientId": BUDDY_CALLBACK_BUDDY_CLIENT_ID,
                    "id": BUDDY_CALLBACK_BUDDY_ID.hex(),
                },
                "requester": {
                    "host": p2p_address,
                    "tcpPort": ports["callback_requester_tcp"],
                    "userHash": BUDDY_CALLBACK_REQUESTER_USER_HASH.hex(),
                },
                "fileHash": BUDDY_CALLBACK_FILE_HASH.hex(),
            }
            buddy_callback_fixture = buddy_callback_probe.BuddyCallbackProbe(
                bind_host=p2p_address,
                buddy_tcp_port=ports["buddy_callback_buddy_tcp"],
                buddy_udp_port=ports["buddy_callback_buddy_udp"],
                buddy_user_hash=BUDDY_CALLBACK_BUDDY_USER_HASH,
                buddy_id=BUDDY_CALLBACK_BUDDY_ID,
                file_hash=BUDDY_CALLBACK_FILE_HASH,
                requester_tcp_port=ports["callback_requester_tcp"],
                requester_user_hash=BUDDY_CALLBACK_REQUESTER_USER_HASH,
                buddy_client_id=BUDDY_CALLBACK_BUDDY_CLIENT_ID,
            )
            buddy_callback_fixture.start()
            controls: dict[str, object] = {}
            probe_results: dict[str, object] = {}
            for client, client_base_url in (
                ("mfc", client2_base_url),
                ("rust", base_url),
            ):
                current_phase = f"prepare_{client}_buddy_relay_eligibility"
                controls[client] = prepare_buddy_relay_eligibility(
                    client_base_url,
                    args.api_key,
                )
                target = callback_targets[client]
                current_phase = f"request_{client}_buddy_callback"
                probe_results[client] = buddy_callback_fixture.request(
                    target_label=client,
                    target_host=p2p_address,
                    target_tcp_port=int(target["tcpPort"]),
                    target_udp_port=int(target["udpPort"]),
                    target_user_hash=bytes.fromhex(str(target["userHash"])),
                    target_server_client_id=int(target["clientId"]),
                    target_peer_hello_client_id=int(target["peerHelloClientId"]),
                    wait_for_relay_ready=lambda client=client: (
                        wait_for_buddy_socket_readiness(
                            client=client,
                            diagnostics_dir=(
                                Path(client2["log_dir"])
                                if client == "mfc"
                                else rust_diagnostics_dir
                            ),
                            side="emule" if client == "mfc" else "rust",
                            process_id=(
                                client2_process_id
                                if client == "mfc"
                                else int(client1_process.pid)
                            ),
                            buddy_host=p2p_address,
                            buddy_tcp_port=ports["buddy_callback_buddy_tcp"],
                        )
                    ),
                    timeout_seconds=SERVER_CALLBACK_CONNECT_TIMEOUT_SECONDS,
                )
            report["checks"]["client_buddy_callback_controls"] = controls
            report["checks"]["client_buddy_callback_probe"] = probe_results

            current_phase = "collect_buddy_callback_diagnostics"

            def resolve_buddy_callback_evidence() -> dict[str, object] | None:
                nonlocal buddy_callback_diagnostic_candidate
                buddy_callback_diagnostic_candidate = (
                    collect_buddy_callback_diagnostics(
                        target_host=p2p_address,
                        targets=callback_targets,
                        controls=controls,
                        probe_results=probe_results,
                        buddy_tcp_port=ports["buddy_callback_buddy_tcp"],
                        buddy_udp_port=ports["buddy_callback_buddy_udp"],
                        requester_tcp_port=ports["callback_requester_tcp"],
                        rust_diagnostics_dir=rust_diagnostics_dir,
                        rust_process_id=int(client1_process.pid),
                        mfc_diagnostics_dir=Path(client2["log_dir"]),
                        mfc_process_id=client2_process_id,
                    )
                )
                report["checks"]["client_buddy_callback_diagnostics_candidate"] = (
                    buddy_callback_diagnostic_candidate
                )
                return (
                    buddy_callback_diagnostic_candidate
                    if buddy_callback_diagnostic_candidate.get("ok") is True
                    else None
                )

            buddy_callback_evidence = live_common.wait_for(
                resolve_buddy_callback_evidence,
                20.0,
                0.2,
                "bilateral buddy-callback causal diagnostics",
            )
            report["checks"]["client_buddy_callback_diagnostics"] = (
                buddy_callback_evidence
            )
            report["checks"].pop("client_buddy_callback_diagnostics_candidate", None)
            buddy_callback_diagnostic_evidence.require_buddy_callback_diagnostic_evidence(
                buddy_callback_evidence
            )
            buddy_callback_fixture.close()
            buddy_callback_fixture = None

        if args.transfer_scenario == RELAYED_REASK:
            if client2_process_id is None:
                raise RuntimeError(
                    "Bilateral relayed-reask proof requires the MFC process identity."
                )
            relayed_link = (
                "ed2k://|file|"
                f"{urllib.parse.quote(RELAYED_REASK_FILE_NAME, safe='')}|"
                f"{RELAYED_REASK_FILE_SIZE}|{RELAYED_REASK_FILE_HASH.hex()}|/"
            )
            report["checks"]["client_relayed_reask_stimulus"] = {
                "mode": "source-free-ed2k-link-plus-diagnostic-lowid-source",
                "link": relayed_link,
                "hash": RELAYED_REASK_FILE_HASH.hex(),
                "name": RELAYED_REASK_FILE_NAME,
                "sizeBytes": RELAYED_REASK_FILE_SIZE,
                "source": {
                    "host": p2p_address,
                    "tcpPort": ports["relayed_reask_source_tcp"],
                    "udpPort": ports["relayed_reask_source_udp"],
                    "userHash": RELAYED_REASK_SOURCE_USER_HASH.hex(),
                    "udpVersion": 4,
                },
                "buddy": {
                    "host": p2p_address,
                    "udpPort": ports["relayed_reask_buddy_udp"],
                    "id": RELAYED_REASK_BUDDY_ID.hex(),
                },
                "queueRank": RELAYED_REASK_QUEUE_RANK,
            }
            relayed_transfers: dict[str, object] = {}
            for client, client_base_url in (
                ("mfc", client2_base_url),
                ("rust", base_url),
            ):
                current_phase = f"queue_{client}_relayed_reask_transfer"
                if client == "rust":
                    add_receipt = add_download(client_base_url, args.api_key, relayed_link,
                                               RELAYED_REASK_FILE_HASH.hex())
                    transfer_row = wait_for_download(
                        client_base_url, args.api_key, download_id=add_receipt["jobId"],
                        expected_hash=RELAYED_REASK_FILE_HASH.hex(), expected_name=RELAYED_REASK_FILE_NAME,
                        expected_size=RELAYED_REASK_FILE_SIZE,
                        timeout_seconds=args.server_publish_timeout_seconds,
                    )
                else:
                    add_receipt = add_transfer(client_base_url, args.api_key, relayed_link,
                                               RELAYED_REASK_FILE_HASH.hex())
                    transfer_row = wait_for_transfer(
                        client_base_url, args.api_key, transfer_hash=RELAYED_REASK_FILE_HASH.hex(),
                        expected_name=RELAYED_REASK_FILE_NAME, expected_size=RELAYED_REASK_FILE_SIZE,
                        timeout_seconds=args.server_publish_timeout_seconds,
                    )
                relayed_transfers[client] = {
                    "add": add_receipt,
                    "transfer": transfer_row,
                }
            report["checks"]["client_relayed_reask_transfers"] = relayed_transfers

            relayed_reask_fixture = relayed_reask_probe.RelayedReaskProbe(
                buddy_host=p2p_address,
                buddy_udp_port=ports["relayed_reask_buddy_udp"],
                source_host=p2p_address,
                source_udp_port=ports["relayed_reask_source_udp"],
                buddy_id=RELAYED_REASK_BUDDY_ID,
                file_hash=RELAYED_REASK_FILE_HASH,
                source_udp_version=4,
                requester_udp_version=4,
                queue_rank=RELAYED_REASK_QUEUE_RANK,
            )
            relayed_reask_fixture.start()
            controls: dict[str, object] = {}
            probe_results: dict[str, object] = {}
            for client, client_base_url, requester_udp_port in (
                ("mfc", client2_base_url, ports["client2_udp"]),
                ("rust", base_url, ports["client1_udp"]),
            ):
                current_phase = f"trigger_{client}_relayed_reask"
                controls[client] = install_queued_lowid_source(
                    client_base_url,
                    args.api_key,
                    file_hash=RELAYED_REASK_FILE_HASH,
                    source_host=p2p_address,
                    source_tcp_port=ports["relayed_reask_source_tcp"],
                    source_udp_port=ports["relayed_reask_source_udp"],
                    source_user_hash=RELAYED_REASK_SOURCE_USER_HASH,
                    source_udp_version=4,
                    buddy_host=p2p_address,
                    buddy_udp_port=ports["relayed_reask_buddy_udp"],
                    buddy_id=RELAYED_REASK_BUDDY_ID,
                )
                probe_results[client] = relayed_reask_fixture.receive_and_ack(
                    target_label=client,
                    expected_requester_host=p2p_address,
                    expected_requester_udp_port=requester_udp_port,
                    timeout_seconds=SERVER_CALLBACK_CONNECT_TIMEOUT_SECONDS,
                )
            report["checks"]["client_relayed_reask_controls"] = controls
            report["checks"]["client_relayed_reask_probe"] = probe_results

            current_phase = "collect_relayed_reask_diagnostics"

            def resolve_relayed_reask_evidence() -> dict[str, object] | None:
                nonlocal relayed_reask_diagnostic_candidate
                relayed_reask_diagnostic_candidate = collect_relayed_reask_diagnostics(
                    source_host=p2p_address,
                    source_tcp_port=ports["relayed_reask_source_tcp"],
                    source_udp_port=ports["relayed_reask_source_udp"],
                    buddy_host=p2p_address,
                    buddy_udp_port=ports["relayed_reask_buddy_udp"],
                    requester_udp_ports={
                        "rust": ports["client1_udp"],
                        "mfc": ports["client2_udp"],
                    },
                    controls=controls,
                    probe_results=probe_results,
                    rust_diagnostics_dir=rust_diagnostics_dir,
                    rust_process_id=int(client1_process.pid),
                    mfc_diagnostics_dir=Path(client2["log_dir"]),
                    mfc_process_id=client2_process_id,
                )
                report["checks"]["client_relayed_reask_diagnostics_candidate"] = (
                    relayed_reask_diagnostic_candidate
                )
                return (
                    relayed_reask_diagnostic_candidate
                    if relayed_reask_diagnostic_candidate.get("ok") is True
                    else None
                )

            relayed_reask_evidence = live_common.wait_for(
                resolve_relayed_reask_evidence,
                20.0,
                0.2,
                "bilateral relayed-reask causal diagnostics",
            )
            report["checks"]["client_relayed_reask_diagnostics"] = (
                relayed_reask_evidence
            )
            report["checks"].pop("client_relayed_reask_diagnostics_candidate", None)
            relayed_reask_diagnostic_evidence.require_relayed_reask_diagnostic_evidence(
                relayed_reask_evidence
            )
            relayed_reask_fixture.close()
            relayed_reask_fixture = None

        if args.transfer_scenario == SERVER_CALLBACK_REPLY:
            if client2_process_id is None:
                raise RuntimeError(
                    "Bilateral server-callback diagnostics require the MFC process identity."
                )
            if server_callback_requester is None or server_login_evidence is None:
                raise RuntimeError(
                    "Server callback requester or login evidence is unavailable."
                )
            current_phase = "derive_server_callback_targets"
            callback_targets = callback_targets_from_login_evidence(
                server_login_evidence
            )
            callback_results: dict[str, object] = {}
            report["checks"]["client_server_callback_targets"] = callback_targets
            for client in ("mfc", "rust"):
                current_phase = f"request_{client}_server_callback"
                target_id = callback_targets[client]["clientId"]
                if not isinstance(target_id, int):
                    raise RuntimeError(
                        f"{client} callback target has no numeric LowID."
                    )
                callback_results[client] = server_callback_requester.request_callback(
                    target_client_id=target_id,
                    target_label=client,
                    timeout_seconds=SERVER_CALLBACK_CONNECT_TIMEOUT_SECONDS,
                )
            report["checks"]["client_server_callback_requests"] = callback_results
            current_phase = "collect_server_callback_diagnostics"
            server_callback_evidence = collect_server_callback_diagnostics(
                server_endpoint=f"{server_address}:{ports['ed2k_tcp']}",
                requester_port=ports["callback_requester_tcp"],
                targets=callback_targets,
                requester_results=callback_results,
                rust_diagnostics_dir=rust_diagnostics_dir,
                rust_process_id=int(client1_process.pid),
                mfc_diagnostics_dir=Path(client2["log_dir"]),
                mfc_process_id=client2_process_id,
            )
            report["checks"]["client_server_callback_diagnostics"] = (
                server_callback_evidence
            )
            server_callback_diagnostic_evidence.require_server_callback_diagnostic_evidence(
                server_callback_evidence
            )

        if args.transfer_scenario in SERVER_SEARCH_VARIANTS:
            if client2_process_id is None:
                raise RuntimeError(
                    "Bilateral server-search diagnostics require the MFC process identity."
                )
            driven_searches: dict[str, dict[str, object]] = {}
            report["checks"]["client_server_searches"] = driven_searches
            search_failures: dict[str, dict[str, str]] = {}
            if server_search_variant is None or server_search_criteria is None:
                raise RuntimeError("Server search scenario has no variant contract.")
            current_phase = f"rust_server_{server_search_variant}_search"
            try:
                driven_searches["rust"] = rust_local_ed2k.run_single_server_search(
                    base_url,
                    args.api_key,
                    query=SERVER_SEARCH_QUERY,
                    criteria=server_search_criteria,
                    expected_hash=SERVER_SEARCH_FILE_HASH.hex(),
                    expected_name=SERVER_SEARCH_FILE_NAME,
                    expected_size=SERVER_SEARCH_FILE_SIZE,
                    timeout_seconds=args.server_publish_timeout_seconds,
                )
            except rust_local_ed2k.ServerSearchFailure as exc:
                driven_searches["rust"] = exc.evidence
                search_failures["rust"] = {
                    "type": type(exc).__name__,
                    "message": str(exc),
                }
            current_phase = f"mfc_server_{server_search_variant}_search"
            try:
                driven_searches["mfc"] = rust_local_ed2k.run_single_server_search(
                    client2_base_url,
                    args.api_key,
                    query=SERVER_SEARCH_QUERY,
                    criteria=server_search_criteria,
                    expected_hash=SERVER_SEARCH_FILE_HASH.hex(),
                    expected_name=SERVER_SEARCH_FILE_NAME,
                    expected_size=SERVER_SEARCH_FILE_SIZE,
                    timeout_seconds=args.server_publish_timeout_seconds,
                    mfc=True,
                )
            except rust_local_ed2k.ServerSearchFailure as exc:
                driven_searches["mfc"] = exc.evidence
                search_failures["mfc"] = {
                    "type": type(exc).__name__,
                    "message": str(exc),
                }
            current_phase = "collect_server_search_diagnostics"
            server_search_evidence = collect_server_search_diagnostics(
                variant=server_search_variant,
                query=SERVER_SEARCH_QUERY,
                criteria=server_search_criteria,
                expected_file_hash=SERVER_SEARCH_FILE_HASH.hex(),
                expected_file_name=SERVER_SEARCH_FILE_NAME,
                expected_file_size=SERVER_SEARCH_FILE_SIZE,
                server_endpoint=f"{server_address}:{ports['ed2k_tcp']}",
                driven_searches=driven_searches,
                rust_diagnostics_dir=rust_diagnostics_dir,
                rust_process_id=int(client1_process.pid),
                mfc_diagnostics_dir=Path(client2["log_dir"]),
                mfc_process_id=int(client2_process_id),
            )
            report["checks"]["client_server_search_diagnostics"] = (
                server_search_evidence
            )
            if search_failures:
                report["checks"]["client_server_search_failures"] = search_failures
                raise RuntimeError(
                    f"Deterministic bilateral server search failed: {search_failures!r}"
                )
            server_search_diagnostic_evidence.require_server_search_diagnostic_evidence(
                server_search_evidence
            )

        if args.transfer_scenario == SERVER_TCP_SOURCE:
            if client2_process_id is None:
                raise RuntimeError(
                    "Bilateral server-source diagnostics require the MFC process identity."
                )
            if source_publisher_login is None:
                raise RuntimeError("Server-source publisher login was not initialized.")
            if source_server_transport_mode is None:
                raise RuntimeError("Server-source transport mode was not initialized.")
            publisher_client_id = source_publisher_login.get("assigned_id")
            if not isinstance(publisher_client_id, int) or isinstance(
                publisher_client_id, bool
            ):
                raise RuntimeError(
                    f"Server-source publisher login has no assigned client ID: {source_publisher_login!r}"
                )
            source_link = (
                "ed2k://|file|"
                f"{urllib.parse.quote(SERVER_SOURCE_FILE_NAME, safe='')}|"
                f"{SERVER_SOURCE_FILE_SIZE}|{SERVER_SOURCE_FILE_HASH.hex()}|/"
            )
            report["checks"]["client_server_source_stimulus"] = {
                "mode": "source-free-ed2k-link",
                "link": source_link,
                "hash": SERVER_SOURCE_FILE_HASH.hex(),
                "name": SERVER_SOURCE_FILE_NAME,
                "sizeBytes": SERVER_SOURCE_FILE_SIZE,
            }
            source_transfer_rows: dict[str, dict[str, object]] = {}
            current_phase = "mfc_server_source_transfer"
            report["checks"]["mfc_server_source_transfer_add"] = add_transfer(
                client2_base_url,
                args.api_key,
                source_link,
                SERVER_SOURCE_FILE_HASH.hex(),
            )
            source_transfer_rows["mfc"] = wait_for_transfer_sources(
                client2_base_url,
                args.api_key,
                transfer_hash=SERVER_SOURCE_FILE_HASH.hex(),
                expected_name=SERVER_SOURCE_FILE_NAME,
                expected_size=SERVER_SOURCE_FILE_SIZE,
                timeout_seconds=args.server_publish_timeout_seconds,
            )
            current_phase = "rust_server_source_transfer"
            report["checks"]["rust_server_source_transfer_add"] = add_download(
                base_url,
                args.api_key,
                source_link,
                SERVER_SOURCE_FILE_HASH.hex(),
            )
            source_transfer_rows["rust"] = wait_for_download_sources(
                base_url,
                args.api_key,
                download_id=report["checks"]["rust_server_source_transfer_add"]["jobId"],
                expected_hash=SERVER_SOURCE_FILE_HASH.hex(),
                expected_name=SERVER_SOURCE_FILE_NAME,
                expected_size=SERVER_SOURCE_FILE_SIZE,
                timeout_seconds=args.server_publish_timeout_seconds,
            )
            report["checks"]["client_server_source_transfers"] = source_transfer_rows
            current_phase = "collect_server_source_diagnostics"
            server_source_evidence = collect_server_source_diagnostics(
                expected_file_hash=SERVER_SOURCE_FILE_HASH.hex(),
                expected_file_name=SERVER_SOURCE_FILE_NAME,
                expected_file_size=SERVER_SOURCE_FILE_SIZE,
                server_endpoint=f"{server_address}:{ports['ed2k_tcp']}",
                publisher_client_id=publisher_client_id,
                publisher_host=docker_ed2k_source_publisher.PUBLISHER_IP,
                publisher_tcp_port=ports["source_publisher_tcp"],
                publisher_user_hash=SERVER_SOURCE_PUBLISHER_HASH.hex(),
                expected_transport_mode=source_server_transport_mode,
                transfer_rows=source_transfer_rows,
                rust_diagnostics_dir=rust_diagnostics_dir,
                rust_process_id=int(client1_process.pid),
                mfc_diagnostics_dir=Path(client2["log_dir"]),
                mfc_process_id=client2_process_id,
            )
            report["checks"]["client_server_source_diagnostics"] = (
                server_source_evidence
            )
            server_source_diagnostic_evidence.require_server_source_diagnostic_evidence(
                server_source_evidence
            )

        source_user_hash = None
        source_connect_options = None
        stimulus_mode = "direct-source-link"
        if protocol_case is not None:
            source_user_hash = mfc_profile_import.read_preferences_dat_user_hash(
                Path(client2["config_dir"]) / "preferences.dat"
            ).hex()
            source_connect_options = ed2k_protocol_cases.client_connect_options(
                protocol_case
            )
            stimulus_mode = "direct-source-link-with-profile-identity"
        if native_pair:
            if not report["checks"]["client_id_classes"]["all_high_id"]:
                raise RuntimeError("Native pair requires two verified HighID clients")
            source_user_hash = native_network_user_hash(Path(client2["config_dir"]), args.client2_identity).hex()
            stimulus_mode = "direct-source-link-with-profile-identity"
        transfer_base_link = exported_link
        input_link_info = link_info
        if args.transfer_scenario == HASH_ONLY_METADATA_RECOVERY:
            transfer_base_link = f"ed2k://|file|{transfer_hash}|0|{transfer_hash}|/"
            input_link_info = parse_ed2k_file_link(transfer_base_link)
            stimulus_mode = "hash-only-direct-source-link-with-profile-identity"
        direct_source_link = rust_local_ed2k.ed2k_link_with_source(
            transfer_base_link,
            p2p_address,
            ports["client2_tcp"],
            source_user_hash,
            source_connect_options,
        )
        report["checks"]["client1_transfer_stimulus"] = {
            "mode": stimulus_mode,
            "baseLink": transfer_base_link,
            "transferLink": direct_source_link,
            "inputMetadata": {
                "name": input_link_info["name"],
                "size": input_link_info["size"],
                "hash": input_link_info["hash"],
            },
            "authorityMetadata": {
                "name": fixture_file.name,
                "size": link_info["size"],
                "hash": link_info["hash"],
            },
            "source": {
                "host": p2p_address,
                "port": ports["client2_tcp"],
                "userHash": source_user_hash,
                "connectOptions": source_connect_options,
            },
        }
        current_phase = "add_transfer"
        if native_sx2_callback:
            if report["checks"]["client1_server_client"].get("high_id") is not True:
                raise RuntimeError("Native SX2 callback requires a server-verified Rust HighID")
            def native_low_id_assignment() -> tuple[str, int] | None:
                log = server_launch.log_path.read_text(encoding="utf-8", errors="replace")
                for line in reversed(ANSI_ESCAPE_RE.sub("", log).splitlines()):
                    if "client logged in" not in line or f"nick={client2_identity.nick} " not in line:
                        continue
                    match = re.search(r"\bid=(\d+) high_id=false\b", line)
                    if match is not None:
                        return line, int(match.group(1))
                return None

            target_login, target_id = live_common.wait_for(
                native_low_id_assignment, 15.0, 0.25, "server-recorded native LowID assignment",
            )
            target_user_hash = native_network_user_hash(Path(client2["config_dir"]), args.client2_identity)
            seed_host = test_high_id_pool.acquire(1)[0]
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as seed_listener:
                seed_listener.bind((seed_host, 0))
                seed_listener.listen(1)
                seed_listener.settimeout(30)
                seed_port = seed_listener.getsockname()[1]
                seed_link = rust_local_ed2k.ed2k_link_with_source(exported_link, seed_host, seed_port)
                report["checks"]["client1_transfer_stimulus"].update({
                    "mode": "solicited-sx2-low-id", "transferLink": seed_link,
                    "source": {"host": seed_host, "port": seed_port},
                })
                admission = add_download(base_url, args.api_key, seed_link, transfer_hash)
                current_phase = "native_sx2_solicitation"
                stream, _ = seed_listener.accept()
                with stream:
                    current_phase = "native_sx2_seed_session"
                    receipt = ed2k_wire.serve_solicited_sx2_low_id(
                        stream,
                        seed=(seed_host, seed_port), seed_user_hash=bytes.fromhex("FC18432949914E25BCF165525D104F70"),
                        file_hash=bytes.fromhex(transfer_hash), file_name=fixture_file.name,
                        target_id=target_id, target_port=ports["client2_tcp"],
                        target_user_hash=target_user_hash, server=(server_address, ports["ed2k_tcp"]),
                        timeout_seconds=10,
                    )
            report["checks"]["native_sx2_solicitation"] = {
                "serverLogin": target_login, "targetUserHash": target_user_hash.hex(),
                "targetId": target_id, "serverIndexMissing": True, "peerFrames": receipt,
            }
            current_phase = "complete_native_sx2_callback_transfer"
        elif args.verify_native_id_change:
            from emule_test_harness import native_id_change

            current_phase = "native_id_change"
            if report["checks"]["client_id_classes"]["clients"]["client2"]["high_id"] is not True:
                raise RuntimeError("Native ID observer requires a reachable, independently verified reader")
            trial = report["checks"]["native_id_change"] = {
                "case": args.verify_native_id_change, "role": "scripted-peer-to-native-reader",
            }
            native_id_change.observe(
                trial, host=p2p_address, port=ports["client2_tcp"],
                native_hash=native_network_user_hash(Path(client2["config_dir"]), args.client2_identity),
                server=(server_address, ports["ed2k_tcp"]), fixture=fixture_file, file_hash=transfer_hash,
                aliases=test_high_id_pool.acquire(6, probe_lan=False), notify=args.verify_native_id_change == "high",
            )
            report["status"] = "passed"
            return 0
        elif args.verify_queued_grant:
            current_phase = "native_queued_grant"
            assigned = report["checks"]["client_id_classes"]["clients"]
            if any(assigned[side]["high_id"] is not True for side in ("client1", "client2")):
                raise RuntimeError("Native queue test requires two verified HighID clients")
            holder_ips = test_high_id_pool.acquire(2, probe_lan=False)
            grant_capture = native_queued_grant.start_capture(paths.source_artifacts_dir, p2p_address, ports)
            grant = report["checks"]["native_queued_grant"] = {}
            admission = native_queued_grant.queue_and_reask(
                grant, holder_ips=holder_ips, host=p2p_address, ports=ports,
                file_hash=transfer_hash, fixture=fixture_file,
                add=lambda: add_download(base_url, args.api_key, direct_source_link, transfer_hash),
                log_dir=rust_diagnostics_dir, process=client1_process,
                base_url=base_url, api_key=args.api_key,
            )
            current_phase = "complete_native_queued_grant"
        else:
            intent = "stopped" if args.verify_disconnected_peer_browse else "started"
            if args.verify_native_late_file:
                pair["primaryRequestedAt"] = datetime.now().astimezone().isoformat(timespec="milliseconds")
            admission = add_download(base_url, args.api_key, direct_source_link, transfer_hash, intent=intent)
        download_id = admission["jobId"]
        report["checks"]["client1_transfer_add"] = admission
        if native_pair:
            pair["alternateTransferLink"] = rust_local_ed2k.ed2k_link_with_source(
                alternate_link, p2p_address, ports["client2_tcp"], source_user_hash,
            )
        if args.verify_native_late_file:
            current_phase = "native_late_file_admit_during_primary"
            second = admit_late_file(
                base_url, args.api_key, download_id, transfer_hash, args.fixture_size_bytes,
                pair, alternate_hash, timeout=args.transfer_completion_timeout_seconds,
            )
            current_phase = "complete_native_late_file"
        if args.verify_automatic_peer_browse:
            current_phase = "rust_automatically_browses_native_publisher"
            endpoint = f"{p2p_address}:{ports['client2_tcp']}"
            fixture = {"displayName": fixture_file.name, "fileHash": transfer_hash, "sizeBytes": int(link_info["size"])}
            report["checks"]["automatic_peer_browse"] = verify_saved_peer_browse(
                base_url, args.api_key, endpoint, fixture, automatic=True,
            )
        elif verify_forward_browse:
            admitted_job = admission["item"]
            if args.verify_disconnected_peer_browse and (
                    admitted_job.get("intent"), admitted_job.get("state")) != ("stopped", "stopped"):
                raise RuntimeError("The disconnected peer browse requires a freshly stopped job")
            current_phase = "rust_browses_native_publisher"
            report["checks"]["rust_browses_native_publisher"] = observe_native_peer_browse(
                base_url, args.api_key, download_id, host=p2p_address, port=ports["client2_tcp"],
                file_hash=transfer_hash, name=fixture_file.name, size=int(link_info["size"]),
                expected_catalog=browse_catalog, media_probe=media_probe,
                disconnected=args.verify_disconnected_peer_browse,
            )
            if args.verify_disconnected_peer_browse:
                from emule_test_harness.rust_webui_live_proof import verify_saved_peer_browse_ui
                native_browse = report["checks"]["rust_browses_native_publisher"]
                endpoint = f"{p2p_address}:{ports['client2_tcp']}"
                report["checks"]["saved_peer_browse"] = verify_saved_peer_browse(
                    base_url, args.api_key, endpoint, native_browse["file"],
                )
                verify_saved_peer_browse_ui(base_url=base_url, api_key=args.api_key, endpoint=endpoint,
                                            display_name=fixture_file.name, file_hash=transfer_hash)
                report["checks"]["saved_peer_browse"]["verifiedWebUi"] = True
                job = response_payload(rest_smoke.http_request(
                    base_url, f"/api/v1/downloads/{download_id}", api_key=args.api_key,
                ), 200)
                if (job.get("intent"), job.get("state"), job.get("progress")) != (
                        "stopped", "stopped", admitted_job.get("progress")):
                    raise RuntimeError("Peer browse changed the stopped download's lifecycle or progress")
                report["checks"]["rust_browses_native_publisher"]["jobRemainedStopped"] = True
                report["checks"]["client1_transfer_start_after_browse"] = (
                    start_stopped_download(base_url, args.api_key, download_id)
                )
            current_phase = "complete_transfer"
        observe_transfer = None
        if native_sx2_callback:
            source = report["checks"]["native_sx2_source"] = {"reads": 0}

            def read_sx2():
                return rust_local_ed2k.callback_source(
                    base_url, args.api_key, download_id, target_user_hash, existing=source.get("id"),
                    server=(server_address, ports["ed2k_tcp"]), seed=(seed_host, seed_port),
                )

            def observe_transfer():
                row = rust_local_ed2k.download_detail(base_url, args.api_key, download_id, expected_hash=transfer_hash)
                source["reads"] += 1
                current = read_sx2()
                if current is not None:
                    source["id"] = current["id"]
                    if current["connectionRoute"] == "serverCallback" and row["state"] == "downloading":
                        source["active"] = current
                return row

        report["checks"]["client1_transfer_completed_file"] = (
            rust_local_ed2k.wait_for_download_completed(
                base_url,
                args.api_key,
                download_id,
                expected_hash=transfer_hash,
                expected_size=int(link_info["size"]),
                expected_sha256=fixture_sha256,
                expected_delivery_path=rust_incoming / fixture_file.name,
                timeout_seconds=min(args.transfer_completion_timeout_seconds, 180.0)
                if native_sx2_callback else args.transfer_completion_timeout_seconds,
                request_detail=observe_transfer,
            )
        )
        if native_sx2_callback:
            current_phase = "verify_native_sx2_callback_transfer"
            report["checks"]["native_sx2_callback_transfer"] = require_native_sx2_callback_transfer(
                rust_diagnostics_dir,
                process_id=client1_process.pid,
                server=f"{server_address}:{ports['ed2k_tcp']}",
                seed=f"{seed_host}:{seed_port}", target_port=ports["client2_tcp"],
                target_id=target_id,
                target_hash=target_user_hash,
                file_hash=bytes.fromhex(transfer_hash),
            )
            network_capture = native_sx2_capture.stop()
            report["checks"]["native_sx2_callback_notification"] = capture_native_sx2_callback(
                network_capture.output_path, server=f"{server_address}:{ports['ed2k_tcp']}",
                target_hash=target_user_hash, target_id=target_id,
                requester=(p2p_address, ports["client1_tcp"]),
            )
            if "active" not in source:
                raise RuntimeError(f"No active server callback in {source['reads']} download observations")

            def retired():
                current = read_sx2()
                return current if current and current["connectionRoute"] == "idle" else None

            source["released"] = rust_local_ed2k.wait_for(
                retired, timeout_seconds=15, interval_seconds=0.25, retry_exceptions=(),
                description="same LowID from source exchange after callback retirement",
            )
        if args.verify_native_sx2_clock:
            current_phase = "native_sx2_clock_second_download"
            # Cross the old 120 s control after verified delivery. Check actual packet times below.
            time.sleep(121)
            isolated = file_observer.observe(alternate_hash, args.fixture_size_bytes)
            if isolated["indexed"] or isolated["sources"] != 0:
                raise RuntimeError("The alternate SX2 fixture appeared in server search or sources")
            pair["alternateServerIsolation"] = isolated
            second = add_download(base_url, args.api_key, pair["alternateTransferLink"], alternate_hash)
        if native_pair:
            if second["jobId"] == download_id:
                raise RuntimeError("Native pair reused the first download ID")
            pair["jobIds"] = [download_id, second["jobId"]]
            pair["alternateDelivery"] = rust_local_ed2k.wait_for_download_completed(
                base_url, args.api_key, second["jobId"], expected_hash=alternate_hash,
                expected_size=args.fixture_size_bytes, expected_sha256=alternate_sha256,
                expected_delivery_path=rust_incoming / alternate.name,
                timeout_seconds=args.transfer_completion_timeout_seconds,
            )
        if args.verify_queued_grant:
            current_phase = "verify_queued_grant"
            native_queued_grant.verify_capture(
                grant, grant_capture.stop().output_path, host=p2p_address, ports=ports, file_hash=transfer_hash,
            )
        if args.verify_source_lifecycle:
            report["source_lifecycle"]["completed"] = report["checks"][
                "client1_transfer_completed_file"
            ]
        if browse_catalog is not None:
            current_phase = "prove_transfer_progress_during_native_browse"
            report["checks"]["native_browse_transfer_progress"] = require_native_browse_transfer_progress(
                rust_diagnostics_dir, process_id=client1_process.pid,
                peer=f"{p2p_address}:{ports['client2_tcp']}", file_hash=transfer_hash,
            )
        if args.verify_native_identity:
            current_phase = "native_secure_identity"
            assigned = report["checks"]["client_id_classes"]["clients"]
            evidence = report["checks"]["native_secure_identity"] = {
                "rustHighId": assigned["client1"]["high_id"], "nativeHighId": assigned["client2"]["high_id"],
            }
            observe_native_identity(
                args=args, paths=paths, diagnostics=rust_diagnostics_dir, process_id=client1_process.pid,
                base_url=base_url, p2p_address=p2p_address, ports=ports, client=client2,
                app=client2_app, control=client2_control_exe, initial_hash=transfer_hash, report=evidence,
            )
            from emule_test_harness import secident_audit
            secident_audit.verify_identity_result(evidence, report["checks"])
        reverse_browse = None
        if verify_reverse_browse:
            current_phase = "publish_rust_reverse_browse_fixture"
            if verify_amule_browse:
                if report["checks"]["client1_server_client"].get("high_id") is not True:
                    raise RuntimeError("Native aMule browse requires a server-verified Rust HighID")
                native_client = report["checks"]["client2_server_client"]
                if native_client.get("high_id") is not True or native_client.get("ip") != p2p_address:
                    raise RuntimeError("Native aMule requester did not register HighID on the managed address")
            reverse_browse = publish_reverse_browse_fixture(
                base_url, args.api_key, paths.source_artifacts_dir / "rust-browse-share",
                host=p2p_address, port=ports["client1_tcp"], canary_size=137 if verify_amule_browse else 4096,
                buckets=args.native_reverse_browse_buckets,
            )
            reverse_destination = Path(client2["incoming_dir"]) / reverse_browse.anchor_name
            if reverse_destination.exists():
                raise RuntimeError("Native incoming directory already contains the browse anchor")
        if reverse_browse is not None and args.client2_identity == "stock_emule":
            current_phase = "stock_browses_rust_publisher"
            report["checks"]["stock_browses_rust_publisher"] = observe_stock_browsing_rust(
                client2_app, base_url, args.api_key, reverse_browse, server_control=server_control,
                stock_log_dir=Path(client2["log_dir"]), rust_nickname=rust_nickname,
            )
        elif reverse_browse is not None:
            from emule_test_harness.amule_browse_ui import browse_rust_shares
            from emule_test_harness.emule_met_dump import dump_file

            current_phase = "amule_browses_rust_publisher"
            amule_client.run_command(
                client2_control_exe, ec_port=ports["client2_ec"], ec_password=args.api_key,
                command=f"add {reverse_browse.source_link}",
            )
            if reverse_browse.expected_count is not None:
                wait_for_reverse_browse_upload(base_url, args.api_key, reverse_browse.anchor_hash)
            canary = reverse_browse.canary
            canary_name = canary["displayName"]
            amule_temp = Path(client2["temp_dir"])
            before_browse = set(amule_temp.glob("*.part.met"))
            browse = browse_rust_shares(
                process_id=client2_app.pid, peer_name=rust_nickname, anchor_name=reverse_browse.anchor_name,
                file_name=canary_name, expected_count=reverse_browse.expected_count,
                timeout_seconds=300 if reverse_browse.expected_count is not None else 90,
            )
            current_phase = "amule_verifies_native_browse_result"

            def browse_metadata():
                for path in sorted(set(amule_temp.glob("*.part.met")) - before_browse):
                    part = dump_file(path, summary=True)
                    for record in part.get("records", []):
                        fields = record["fields"]
                        if fields.get("fileName") != canary_name:
                            continue
                        size, digest = fields.get("sizeBytes"), record["ed2kHash"]
                        if size != canary["sizeBytes"] or digest != canary["hash"].lower():
                            raise RuntimeError("aMule browse canary size or eD2K hash differs from the Rust catalog")
                        return {"displayName": canary_name, "sizeBytes": size, "fileHash": digest,
                                "oracleMetadata": path.name}
                return None

            browse.update(live_common.wait_for(browse_metadata, 15, 0.25, "aMule native browse canary metadata"))
            report["checks"]["amule_browses_rust_publisher"] = browse
        if reverse_browse is not None and reverse_browse.expected_count is not None:
            current_phase = "verify_native_reverse_browse_transfer"
            report["checks"]["native_reverse_browse_completed_anchor"] = wait_for_completed_file(
                reverse_destination, expected_size=reverse_browse.anchor_size,
                expected_sha256=reverse_browse.anchor_sha256,
                timeout_seconds=args.transfer_completion_timeout_seconds,
            )
            report["checks"]["native_reverse_browse_transfer_progress"] = require_native_browse_transfer_progress(
                rust_diagnostics_dir, process_id=client1_process.pid,
                peer=None, file_hash=reverse_browse.anchor_hash, upload=True,
                reverse=ReverseBrowseEvidence(
                    reverse_browse, identity=args.client2_identity, host=p2p_address, port=ports["client2_tcp"],
                    user_hash=native_network_user_hash(Path(client2["config_dir"]), args.client2_identity),
                ),
            )
        if args.verify_native_large_file_status:
            from emule_test_harness import native_large_file_status

            current_phase = "native_standalone_large_file_status"
            if args.client2_identity == "stock_emule":
                for link in native_large_file_status.source_less_links():
                    submit_stock_download_link(client2_app, link)
            else:
                for link in native_large_file_status.source_less_links():
                    amule_client.run_command(client2_control_exe, ec_port=ports["client2_ec"],
                                             ec_password=args.api_key, command=f"add {link}")
            report["checks"]["native_standalone_large_file_status"] = native_large_file_status.observe(
                args.client2_identity, p2p_address, ports["client2_tcp"], Path(client2["temp_dir"]),
            )
        if args.verify_native_partial_threshold:
            from emule_test_harness.native_partial_threshold import observe_threshold

            def submit_partial_link(link: str) -> None:
                if args.client2_identity == "stock_emule":
                    submit_stock_download_link(client2_app, link)
                else:
                    amule_client.run_command(
                        client2_control_exe, ec_port=ports["client2_ec"], ec_password=args.api_key,
                        command=f"add {link}",
                    )

            current_phase = "native_partial_metadata_threshold"
            _, route_address = ed2k_server.resolve_managed_server_windows_route()
            with LanIpPool(
                route_address, prefix_length=32, candidate_network=AMULE_BROWSE_HIGH_ID_NETWORK,
                first_octet4=RELAYED_REASK_HIGH_ID_FIRST_OCTET4, last_octet4=RELAYED_REASK_HIGH_ID_LAST_OCTET4,
            ) as source_pool:
                first, second = source_pool.acquire(2)
                report["checks"]["native_partial_metadata_threshold"] = observe_threshold(
                    identity=args.client2_identity, host=p2p_address, port=ports["client2_tcp"],
                    temp_dir=Path(client2["temp_dir"]), aliases=(first, second), submit_link=submit_partial_link,
                )
        if args.verify_download_slot_recycle:
            from emule_test_harness import native_slot_recycle

            current_phase = "native_download_slot_recycle"
            _, route_address = ed2k_server.resolve_managed_server_windows_route()
            with LanIpPool(
                route_address,
                prefix_length=32,
                candidate_network=AMULE_BROWSE_HIGH_ID_NETWORK,
                first_octet4=RELAYED_REASK_HIGH_ID_FIRST_OCTET4,
                last_octet4=RELAYED_REASK_HIGH_ID_LAST_OCTET4,
            ) as source_pool:
                (fixture_address,) = source_pool.acquire(1)
                witnesses = {}
                for identity, variant, submit_link, incoming in (
                    ("rust", 1, lambda link, file_hash: add_download(
                        base_url, args.api_key, link, file_hash
                    ), rust_incoming),
                    ("stock_emule", 2, lambda link, _file_hash: submit_stock_download_link(client2_app, link),
                     Path(client2["incoming_dir"])),
                ):
                    witness = native_slot_recycle.observe(fixture_address, variant, submit_link)
                    witness["delivery"] = wait_for_completed_file(
                        incoming / native_slot_recycle.FILE_NAME,
                        expected_size=len(native_slot_recycle.PAYLOAD),
                        expected_sha256=witness["sha256"],
                        timeout_seconds=45,
                    )
                    witnesses[identity] = witness
                report["checks"]["native_download_slot_recycle"] = witnesses
        if args.verify_duplicate_blocks:
            current_phase = "duplicate_block_uploads"
            (address,) = test_high_id_pool.acquire(1, probe_lan=False)
            observations = report["checks"]["duplicateBlockUploads"] = {}
            for client, port in (("rust", ports["client1_tcp"]), ("mfc", ports["client2_tcp"])):
                current_phase = f"duplicate_block_uploads_{client}"
                observations[client] = duplicate_block_evidence.observe(
                    host=p2p_address, port=port, source=address, file_hash=transfer_hash, fixture=fixture_file,
                )
        final_transfer = rest_smoke.http_request(
            base_url, f"/api/v1/downloads/{download_id}", api_key=args.api_key
        )
        report["checks"]["client1_transfer_final_rest"] = compact_transfer_http(
            final_transfer
        )
        server_stats = server_control.stats()
        report["checks"]["ed2k_server_stats_final"] = server_stats
        if args.client2_identity == "mfc_oracle":
            if client2_process_id is None:
                raise RuntimeError(
                    "MFC diagnostics require the launched process identity."
                )
            current_phase = "stop_mfc_for_diagnostics"
            live_common.close_app_cleanly(client2_app)
            client2_app = None
            report["checks"]["mfc_diagnostics_shutdown"] = {
                "ok": True,
                "processId": client2_process_id,
            }
            current_phase = "collect_transfer_diagnostics"
            diagnostics = collect_transfer_diagnostics(
                download_id=download_id,
                file_hash=transfer_hash,
                expected_file_name=fixture_file.name,
                expected_file_size=int(link_info["size"]),
                expected_transport_mode=ed2k_protocol_cases.expected_peer_transport_mode(
                    protocol_case
                ),
                expected_payload_encoding=ed2k_protocol_cases.expected_payload_encoding(
                    protocol_case
                ),
                rust_metadata_path=rust_profile
                / rust_client.RUST_PROFILE_METADATA_FILE,
                metadata_recovery_required=(
                    args.transfer_scenario == HASH_ONLY_METADATA_RECOVERY
                ),
                expected_source_host=p2p_address,
                expected_source_port=ports["client2_tcp"],
                expected_source_user_hash=source_user_hash,
                buddy_callback_evidence=buddy_callback_evidence,
                direct_callback_evidence=direct_callback_evidence,
                relayed_reask_evidence=relayed_reask_evidence,
                server_callback_evidence=server_callback_evidence,
                server_login_evidence=server_login_evidence,
                server_search_evidence=server_search_evidence,
                server_source_evidence=server_source_evidence,
                server_tcp_metadata_evidence=server_tcp_metadata_evidence,
                server_udp_metadata_evidence=server_udp_metadata_evidence,
                rust_diagnostics_dir=rust_diagnostics_dir,
                rust_process_id=int(client1_process.pid),
                mfc_diagnostics_dir=Path(client2["log_dir"]),
                mfc_process_id=client2_process_id,
                verify_duplicate_blocks=args.verify_duplicate_blocks,
            )
            diagnostics["externalAuthorities"] = {
                "wirePublication": report["checks"]["client2_server_file"],
                "transferStimulus": report["checks"]["client1_transfer_stimulus"],
                "completedFile": report["checks"]["client1_transfer_completed_file"],
            }
            if server_udp_source_evidence is not None:
                if (
                    udp_source_request_version is None
                    or udp_source_diagnostics_key is None
                ):
                    raise RuntimeError(
                        "UDP source evidence identity was not initialized."
                    )
                server_udp_source_diagnostic_evidence.require_server_udp_source_diagnostic_evidence(
                    server_udp_source_evidence,
                    source_request_version=udp_source_request_version,
                )
                diagnostics[udp_source_diagnostics_key] = server_udp_source_evidence
                coverage_ids = diagnostics["coverageClaims"]["eligibleCoverageIds"]
                diagnostics["coverageClaims"]["eligibleCoverageIds"] = sorted(
                    {
                        *coverage_ids,
                        *server_udp_source_evidence["eligibleCoverageIds"],
                    }
                )
            report["diagnostics"] = diagnostics
            transfer_diagnostic_evidence.require_transfer_diagnostic_evidence(
                diagnostics
            )
        else:
            report["diagnostics"] = {
                "required": False,
                "reason": f"{args.client2_identity} does not emit the MFC oracle diagnostic contract",
            }
        if args.verify_offerfiles_v1_stock_fallback:
            report["offerfiles_v1_stock_fallback"] = {
                "enabled": True,
                **require_offerfiles_v1_stock_fallback(
                    server_stats,
                    client_identity=args.client2_identity,
                ),
            }
        if args.verify_native_large_file_status:
            current_phase = "native_shared_hashsets"
            report["checks"]["native_shared_hashsets"] = native_large_file_status.observe_shared_hashsets(
                args.client2_identity, p2p_address, ports["client2_tcp"], transfer_hash, int(link_info["size"]),
            )
        if args.verify_rust_wire_identity:
            current_phase = "verify_rust_wire_identity"
            version = subprocess.check_output([str(rust_exe), "--version"], text=True, timeout=20).split()
            if len(version) < 2 or version[0] != "emulebb-rust":
                raise RuntimeError("Failed to read the identity probe daemon's build version.")
            capture = converged_live_wire.load_current_diag_capture(
                rust_diagnostics_dir, side="rust", process_id=client1_process.pid,
                allow_incomplete_active_tail=True,
            )
            report["checks"]["rustWireIdentity"] = require_wire_identity(
                ed2k_tcp_packet_views(capture.records),
                peer=f"{p2p_address}:{ports['client2_tcp']}",
                server=f"{server_address}:{ports['ed2k_tcp']}",
                mode=args.verify_rust_wire_identity,
                build_version=version[1],
            )
        current_phase = "native_transfer_shutdown"
        _, code = rust_client.shutdown_via_rest(
            client1_process, base_url, args.api_key, request_json=rust_local_ed2k.request_json,
        )
        report["checks"]["client1_shutdown"] = {"returnCode": code}
        if native_pair:
            current_phase = f"verify_{pair_name}"
            # Require the final, contiguous run. An incomplete active tail cannot prove absence.
            capture = converged_live_wire.load_current_diag_capture(
                rust_diagnostics_dir, side="rust", process_id=client1_process.pid,
            )
            check_pair = (transfer_diagnostic_evidence.require_native_late_file if args.verify_native_late_file
                          else transfer_diagnostic_evidence.require_native_sx2_clock)
            pair["packets"] = check_pair(
                capture.records, peer=f"{p2p_address}:{ports['client2_tcp']}", peer_hash=source_user_hash,
                file_hashes=(transfer_hash, alternate_hash),
            )
            if args.verify_native_late_file:
                a, b = pair["packets"]["legs"]
                for leg, start in ((a, pair["primaryRequestedAt"]), (b, pair["alternateRequestedAt"])):
                    delay = datetime.fromisoformat(leg["payloadAt"]) - datetime.fromisoformat(start)
                    leg["apiRequestToPayloadMs"] = delay.total_seconds() * 1000
        report["status"] = "passed"
        return 0
    except Exception as exc:
        report["status"] = "failed"
        report["current_phase"] = current_phase
        report["error"] = {"type": type(exc).__name__, "message": str(exc) or repr(exc)}
        if server_login_evidence is not None:
            diagnostics = report.setdefault("diagnostics", {})
            diagnostics["serverLogin"] = server_login_evidence
        if direct_callback_evidence is not None:
            diagnostics = report.setdefault("diagnostics", {})
            diagnostics["directCallback"] = direct_callback_evidence
        if buddy_callback_evidence is not None:
            diagnostics = report.setdefault("diagnostics", {})
            diagnostics["buddyCallback"] = buddy_callback_evidence
        elif buddy_callback_diagnostic_candidate is not None:
            diagnostics = report.setdefault("diagnostics", {})
            diagnostics["buddyCallbackCandidate"] = buddy_callback_diagnostic_candidate
        if relayed_reask_evidence is not None:
            diagnostics = report.setdefault("diagnostics", {})
            diagnostics["relayedReask"] = relayed_reask_evidence
        elif relayed_reask_diagnostic_candidate is not None:
            diagnostics = report.setdefault("diagnostics", {})
            diagnostics["relayedReaskCandidate"] = relayed_reask_diagnostic_candidate
        if server_callback_evidence is not None:
            diagnostics = report.setdefault("diagnostics", {})
            diagnostics["serverCallback"] = server_callback_evidence
        if server_search_evidence is not None:
            diagnostics = report.setdefault("diagnostics", {})
            diagnostics["serverSearch"] = server_search_evidence
        if server_source_evidence is not None:
            diagnostics = report.setdefault("diagnostics", {})
            diagnostics["serverSource"] = server_source_evidence
        if server_tcp_metadata_evidence is not None:
            diagnostics = report.setdefault("diagnostics", {})
            diagnostics["serverTcpMetadata"] = server_tcp_metadata_evidence
        if server_udp_metadata_evidence is not None:
            diagnostics = report.setdefault("diagnostics", {})
            diagnostics["serverUdpMetadata"] = server_udp_metadata_evidence
        if server_udp_source_evidence is not None:
            diagnostics = report.setdefault("diagnostics", {})
            diagnostics[udp_source_diagnostics_key or "serverUdpSource"] = (
                server_udp_source_evidence
            )
        if isinstance(exc, TransferCompletionTimeout):
            if current_phase == "verify_native_reverse_browse_transfer":
                failure = {"observations": exc.observations}
                report["checks"]["native_reverse_browse_timeout"] = failure
                try:
                    failure["progress"] = require_native_browse_transfer_progress(
                        rust_diagnostics_dir, process_id=client1_process.pid,
                        peer=None, file_hash=reverse_browse.anchor_hash, upload=True,
                    )
                except (OSError, RuntimeError, ValueError) as error:
                    failure["diagnosticError"] = str(error)
            else:
                report["checks"]["client1_transfer_completion_timeout"] = {"observations": exc.observations}
        return 1
    except KeyboardInterrupt:
        report["status"] = "interrupted"
        report["current_phase"] = current_phase
        report["error"] = {
            "type": "KeyboardInterrupt",
            "message": "operator interrupted campaign",
        }
        return 130
    finally:
        close_results: dict[str, object] = {}
        if grant_capture is not None and grant_capture.is_running:
            try:
                grant_capture.stop()
                close_results["native_queued_capture"] = {"ok": True}
            except Exception as exc:
                close_results["native_queued_capture"] = {"ok": False, "message": str(exc)}
        if native_sx2_capture is not None and native_sx2_capture.is_running:
            try:
                native_sx2_capture.stop()
                close_results["native_sx2_capture"] = {"ok": True}
            except Exception as exc:
                close_results["native_sx2_capture"] = {"ok": False, "message": str(exc)}
        if udp_source_fixture is not None:
            try:
                udp_source_fixture.stop()
                target_key = udp_source_target_report_key or "server_udp_source_target"
                report[target_key] = udp_source_fixture.snapshot()
                close_results[target_key] = {"ok": True}
            except Exception as exc:
                target_key = udp_source_target_report_key or "server_udp_source_target"
                close_results[target_key] = {
                    "ok": False,
                    "type": type(exc).__name__,
                    "message": str(exc),
                }
        if server_search_publisher is not None:
            try:
                server_search_publisher.close()
                close_results["server_search_publisher"] = {"ok": True}
            except Exception as exc:
                close_results["server_search_publisher"] = {
                    "ok": False,
                    "type": type(exc).__name__,
                    "message": str(exc),
                }
        if server_source_publisher is not None:
            try:
                server_source_publisher.cleanup()
                close_results["server_source_publisher"] = {"ok": True}
            except Exception as exc:
                close_results["server_source_publisher"] = {
                    "ok": False,
                    "type": type(exc).__name__,
                    "message": str(exc),
                }
        if server_callback_requester is not None:
            try:
                server_callback_requester.cleanup()
                close_results["server_callback_requester"] = {"ok": True}
            except Exception as exc:
                close_results["server_callback_requester"] = {
                    "ok": False,
                    "type": type(exc).__name__,
                    "message": str(exc),
                }
        if direct_callback_requester is not None:
            try:
                direct_callback_requester.close()
                close_results["direct_callback_requester"] = {"ok": True}
            except Exception as exc:
                close_results["direct_callback_requester"] = {
                    "ok": False,
                    "type": type(exc).__name__,
                    "message": str(exc),
                }
        if buddy_callback_fixture is not None:
            try:
                buddy_callback_fixture.close()
                close_results["buddy_callback_fixture"] = {"ok": True}
            except Exception as exc:
                close_results["buddy_callback_fixture"] = {
                    "ok": False,
                    "type": type(exc).__name__,
                    "message": str(exc),
                }
        if relayed_reask_fixture is not None:
            try:
                relayed_reask_fixture.close()
                close_results["relayed_reask_fixture"] = {"ok": True}
            except Exception as exc:
                close_results["relayed_reask_fixture"] = {
                    "ok": False,
                    "type": type(exc).__name__,
                    "message": str(exc),
                }
        if metadata_server_publisher is not None:
            try:
                metadata_server_publisher.close()
                close_results["metadata_server_publisher"] = {"ok": True}
            except Exception as exc:
                close_results["metadata_server_publisher"] = {
                    "ok": False,
                    "type": type(exc).__name__,
                    "message": str(exc),
                }
        if client1_process is not None:
            try:
                rust_client.stop_process_tree(client1_process)
                close_results[CLIENT01.profile_id] = {
                    "ok": True,
                    "return_code": client1_process.poll(),
                }
            except Exception as exc:
                close_results[CLIENT01.profile_id] = {
                    "ok": False,
                    "type": type(exc).__name__,
                    "message": str(exc),
                }
        if client2_app is not None:
            try:
                if args.client2_identity == "amule":
                    if client2_control_exe is None:
                        raise RuntimeError("aMule cleanup requires amulecmd control.")
                    close_results[client2_identity.profile_id] = {
                        "ok": True,
                        "result": amule_client.shutdown_daemon(
                            client2_app,
                            client2_control_exe,
                            ec_port=ports["client2_ec"],
                            ec_password=args.api_key,
                        ),
                    }
                else:
                    live_common.close_app_cleanly(client2_app)
                    close_results[client2_identity.profile_id] = {"ok": True}
            except Exception as exc:
                close_results[client2_identity.profile_id] = {
                    "ok": False,
                    "type": type(exc).__name__,
                    "message": str(exc),
                }
        ed2k_server.stop_process(metadata_server_process)
        ed2k_server.stop_process(server_process)
        if test_high_id_pool is not None:
            test_high_id_pool.release()
            cleanup_key = (
                "relayed_reask_high_id_address" if args.transfer_scenario == RELAYED_REASK
                else "native_late_file_high_id_address" if args.verify_native_late_file
                else "native_sx2_high_id_address" if unindexed
                else "native_smart_id_address" if args.transfer_scenario == NATIVE_SMART_ID
                else "native_identity_high_id_address" if args.verify_native_identity
                else "native_queued_high_id_address" if queue_fixture
                else "amule_browse_high_id_address"
            )
            close_results[cleanup_key] = {
                "ok": True,
                "address": test_high_id_address,
            }
        report["cleanup"] = close_results
        report["finished_at"] = time.strftime("%Y-%m-%dT%H:%M:%S%z")
        report_path = (
            paths.source_artifacts_dir / "deterministic-two-client-transfer-result.json"
        )
        harness_cli_common.write_json_file(report_path, report)
        try:
            harness_cli_common.publish_run_artifacts(paths)
            harness_cli_common.publish_latest_report(paths)
        finally:
            harness_cli_common.cleanup_source_artifacts(paths)


if __name__ == "__main__":
    raise SystemExit(main())
