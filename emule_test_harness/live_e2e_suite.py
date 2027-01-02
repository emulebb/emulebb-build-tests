"""Aggregate live UI, REST, and live-wire E2E suite orchestration."""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable


from emule_test_harness.artifact_names import result_file_name
from emule_test_harness.live_seed_sources import EMULE_SECURITY_HOME_URL
from emule_test_harness import (
    campaign_scenarios,
    cpu_profile,
    live_dependencies,
    live_wire_inputs,
    local_swarm_media,
    vpn_guard_live,
    windows_processes,
)


class LiveE2EArgumentParser(argparse.ArgumentParser):
    """ArgumentParser that records options whose defaults are profile-sensitive."""

    def parse_args(self, args=None, namespace=None):  # type: ignore[override]
        parsed = super().parse_args(args, namespace)
        tokens = list(sys.argv[1:] if args is None else args)
        parsed._arr_download_proof_mode_explicit = "--arr-download-proof-mode" in tokens
        parsed._live_wire_inputs_file_explicit = "--live-wire-inputs-file" in tokens
        return parsed


SHARED_FILES_UI_CORE_SCENARIOS = (
    "fixture-three-files",
    "generated-robustness-recursive",
    "duplicate-startup-reuse",
    "dynamic-folder-lifecycle",
    "monitored-folder-events",
)
SHARED_FILES_UI_STRESS_SCENARIOS = (
    "tree-refresh-stress-50k",
)
SHARED_FILES_UI_SMOKE_STRESS_SCENARIOS = (
    "tree-refresh-smoke-1k",
)
SHARED_FILES_UI_FULL_STRESS_SCENARIOS = SHARED_FILES_UI_SMOKE_STRESS_SCENARIOS + SHARED_FILES_UI_STRESS_SCENARIOS
SHARED_FILES_UI_ADMIN_SCENARIOS = (
    "monitored-folder-events-vhd",
)
SHARED_FILES_UI_SCENARIOS = (
    SHARED_FILES_UI_CORE_SCENARIOS
    + SHARED_FILES_UI_SMOKE_STRESS_SCENARIOS
    + SHARED_FILES_UI_STRESS_SCENARIOS
    + SHARED_FILES_UI_ADMIN_SCENARIOS
)
CONFIG_STABILITY_UI_SCENARIOS = (
    "long-config-settings-roundtrip",
    "long-config-shared-stress",
)
STARTUP_DIAGNOSTICS_SCENARIOS = (
    "baseline-no-shares",
    "fixture-three-files",
    "long-paths-root-only",
    "long-paths-recursive",
    "long-path-output-root-only",
    "long-path-output-recursive",
    "long-path-emule-fixture-root-only",
    "long-path-emule-fixture-recursive",
    "shared-files-robustness-root-only",
    "shared-files-robustness-recursive",
)
DEFAULT_REST_SEARCH_COUNT = 6
DEFAULT_REST_DOWNLOAD_TRIGGER_COUNT = 1
DEFAULT_ARR_DIRECT_SEARCH_STRESS_COUNT = 6
DEFAULT_ARR_PROWLARR_SEARCH_STRESS_COUNT = 4
BETA_GREEN_ARR_DIRECT_SEARCH_STRESS_COUNT = 2
BETA_GREEN_ARR_PROWLARR_SEARCH_STRESS_COUNT = 1
LOCAL_SWARM_ARR_SUITE_NAMES = ("radarr-emulebb-local", "sonarr-emulebb-local")
DEFAULT_EMULE_CONNECTION_TIMEOUT_SECONDS = 60.0
DEFAULT_ARR_SEARCH_TIMEOUT_SECONDS = 90.0
DEFAULT_DOCUMENT_DOWNLOAD_TIMEOUT_SECONDS = 300.0
DEFAULT_MEDIA_ACQUISITION_TIMEOUT_MINUTES = 30.0
DEFAULT_ARR_DOWNLOAD_PROOF_MODE = "complete"
DEFAULT_REST_COLD_START_DUMP_STRESS_WAVES = 4
DEFAULT_REST_COLD_START_DUMP_STRESS_SEARCHES_PER_WAVE = 12
DEFAULT_REST_COLD_START_DUMP_STRESS_MAX_CONCURRENT_SEARCHES = 8
DEFAULT_REST_COLD_START_DUMP_STRESS_SEARCH_OBSERVATION_TIMEOUT_SECONDS = 60.0
DEFAULT_REST_COLD_START_DUMP_STRESS_DOWNLOADS_PER_WAVE = 600
DEFAULT_REST_COLD_START_DUMP_STRESS_DOWNLOADS_PER_SEARCH = 50
DEFAULT_REST_COLD_START_DUMP_STRESS_MAX_MISSING_DOWNLOAD_TRIGGERS = 0
DEFAULT_REST_COLD_START_DUMP_STRESS_SYNTHETIC_QUEUE_FILL_COUNT = 0
DEFAULT_REST_COLD_START_DUMP_STRESS_SYNTHETIC_QUEUE_FILL_SIZE_BYTES = 1024 * 1024
DEFAULT_REST_COLD_START_DUMP_STRESS_SYNTHETIC_QUEUE_FILL_BATCH_SIZE = 50
DEFAULT_REST_COLD_START_DUMP_STRESS_TARGET_COMPLETED_DOWNLOADS = 0
DEFAULT_REST_COLD_START_DUMP_STRESS_COMPLETION_TIMEOUT_SECONDS = 1800.0
DEFAULT_REST_COLD_START_DUMP_STRESS_MAX_ACTIVE_DOWNLOADS = 512
DEFAULT_REST_COLD_START_DUMP_STRESS_DOWNLOAD_CHURN_INTERVAL_SECONDS = 0.0
DEFAULT_REST_COLD_START_DUMP_STRESS_DOWNLOAD_REMOVE_COUNT_PER_CHURN = 0
DEFAULT_REST_COLD_START_DUMP_STRESS_RESOURCE_MONITOR_INTERVAL_SECONDS = 5.0
DEFAULT_REST_COLD_START_DUMP_STRESS_POST_DRAIN_SECONDS = 30.0
DEFAULT_REST_COLD_START_DUMP_STRESS_TOOL_TIMEOUT_SECONDS = 60.0
DEFAULT_REST_COLD_START_DUMP_STRESS_CPU_PROFILE_MAX_FILE_MB = cpu_profile.DEFAULT_CPU_PROFILE_MAX_FILE_MB
DEFAULT_REST_COLD_START_DUMP_STRESS_CPU_PROFILE_STACK_MIN_HITS = 10
DEFAULT_GODZILLA_VHD_SIZE_MB = 128 * 1024
GODZILLA_STAGES = ("full", "launch-scale")
DEFAULT_GODZILLA_STAGE = "full"
RELEASE_EXPANDED_GODZILLA_STAGE = "launch-scale"
DEFAULT_GODZILLA_TOTAL_CLIENT_COUNT = 30
DEFAULT_GODZILLA_PEER_TRANSFER_COUNT = 300
DEFAULT_GODZILLA_HARNESS_TRANSFER_COUNT = 300
DEFAULT_GODZILLA_EMULEBB_FILES = 600
DEFAULT_GODZILLA_EXTRA_EMULEBB_FILES = 50
DEFAULT_GODZILLA_HARNESS_FILES = 400
DEFAULT_GODZILLA_ADVERSE_KILL_CYCLES = 2
DEFAULT_GODZILLA_ADVERSE_KILL_WARMUP_SECONDS = 45.0
DEFAULT_GODZILLA_ADVERSE_RECOVERY_TIMEOUT_SECONDS = 300.0
NATIVE_ED2K_FILE_METADATA_SUITE = "native-ed2k-file-metadata"
NATIVE_ED2K_LEGACY_OFFERS_SUITE = "native-ed2k-legacy-offers"
NATIVE_ED2K_UNLIMITED_OFFERS_SUITE = "native-ed2k-unlimited-offers"
NATIVE_ED2K_DELAYED_OFFERS_SUITE = "native-ed2k-delayed-offers"
NATIVE_ED2K_PHRASE_SEARCH_SUITE = "native-ed2k-phrase-search"
NATIVE_ED2K_BUDDY_CALLBACK_SUITE = "native-ed2k-buddy-callback"
NATIVE_DUPLICATE_BLOCKS = "native-ed2k-duplicate-blocks"
NATIVE_SX2_CLOCK = "native-ed2k-sx2-clock-stock"
NATIVE_LATE_FILES = ("native-ed2k-late-file-stock", "native-ed2k-late-file-amule")
NATIVE_ID_CHANGE_SUITES = {
    f"native-ed2k-id-change-{case}-{peer}": (case, identity)
    for peer, identity in (("stock", "stock_emule"), ("amule", "amule"))
    for case in ("control", "high")
}
NATIVE_QUEUED_CALLBACK_SUITES = tuple(
    f"native-kad-queued-callback-{policy}"
    for policy in (
        "disabled", "optional", "required", "missing-address", "required-missing-address",
        "disabled-missing-address", "peer-disabled", "peer-disabled-missing-address",
    )
)
NATIVE_DIRECT_CALLBACK_SUITES = tuple(
    f"native-kad-direct-callback-{policy}"
    for policy in (
        "disabled", "optional", "required", "disabled-required", "missing-address", "required-missing-address",
        "disabled-missing-address", "disabled-required-missing-address", "peer-disabled", "peer-disabled-missing-address",
    )
)
ED2K_SERVER_EXE_SUITE_NAMES = {
    "deterministic-two-client-transfer",
    NATIVE_DUPLICATE_BLOCKS,
    "native-ed2k-secure-ident-stock",
    "native-ed2k-secure-ident-amule",
    "native-ed2k-queued-grant-stock",
    "native-ed2k-queued-grant-amule",
    *NATIVE_ID_CHANGE_SUITES,
    NATIVE_SX2_CLOCK,
    *NATIVE_LATE_FILES,
    "native-download-slot-recycle",
    "multi-client-p2p-matrix",
    NATIVE_ED2K_FILE_METADATA_SUITE,
    NATIVE_ED2K_LEGACY_OFFERS_SUITE,
    NATIVE_ED2K_UNLIMITED_OFFERS_SUITE,
    NATIVE_ED2K_DELAYED_OFFERS_SUITE,
    NATIVE_ED2K_PHRASE_SEARCH_SUITE,
    NATIVE_ED2K_BUDDY_CALLBACK_SUITE,
    "godzilla-local-swarm",
    "local-parity-swarm-matrix",
    "local-ed2k-search-soak",
    "local-ed2k-chaos-mode",
    "radarr-emulebb-local",
    "sonarr-emulebb-local",
}
CLIENT2_APP_EXE_SUITE_NAMES = {
    "deterministic-two-client-transfer",
    NATIVE_DUPLICATE_BLOCKS,
    "multi-client-p2p-matrix",
    "godzilla-local-swarm",
    "local-ed2k-search-soak",
    "local-ed2k-chaos-mode",
    "radarr-emulebb-local",
    "sonarr-emulebb-local",
}
DEFAULT_SHARED_FILES_UI_CPU_PROFILE_MAX_FILE_MB = cpu_profile.DEFAULT_CPU_PROFILE_MAX_FILE_MB
DEFAULT_SHARED_FILES_UI_CPU_PROFILE_STACK_MIN_HITS = 10
DEFAULT_PROFILE_CPU_MAX_FILE_MB = cpu_profile.DEFAULT_CPU_PROFILE_MAX_FILE_MB
DEFAULT_PROFILE_CPU_STACK_MIN_HITS = 10
DEFAULT_PROFILE_RESOURCE_MONITOR_INTERVAL_SECONDS = 2.0
DEFAULT_SEARCH_UI_SEARCH_ROUNDS = 1
DEFAULT_SEARCH_UI_DOWNLOAD_LIFECYCLE_COUNT = 1
DEFAULT_RESOURCE_UI_LANGUAGE_TIMEOUT_SECONDS = 120.0
HIDE_ME_REMOTE_HOST_PATTERN = re.compile(r"\bRemote host resolved:\s*(?P<ip>\d{1,3}(?:\.\d{1,3}){3})\b")
EMULEBB_PUBLIC_IPV4_PROBE_PATTERN = re.compile(r"\bVPN public IPv4 probe:\s+.*\bpublicIp=(?P<ip>\d{1,3}(?:\.\d{1,3}){3})\b")
DEFAULT_ARR_CONTROLLER_STORAGE_VHD_SIZE_MB = 32768
RELEASE_EXPANDED_REST_SEARCH_COUNT_PER_NETWORK = 50
RELEASE_EXPANDED_REST_DOWNLOAD_TRIGGER_COUNT = 100
RELEASE_EXPANDED_REST_STRESS_DURATION_SECONDS = 45.0
RELEASE_EXPANDED_REST_STRESS_CONCURRENCY = 8
RELEASE_EXPANDED_REST_STRESS_MAX_FAILURES = 0
RELEASE_EXPANDED_REST_LEAK_CHURN_CYCLES = 4
RELEASE_EXPANDED_REST_COLD_START_DUMP_STRESS_WAVES = 1
RELEASE_EXPANDED_REST_COLD_START_DUMP_STRESS_SEARCHES_PER_WAVE = 3
RELEASE_EXPANDED_REST_COLD_START_DUMP_STRESS_MAX_CONCURRENT_SEARCHES = 2
RELEASE_EXPANDED_REST_COLD_START_DUMP_STRESS_DOWNLOADS_PER_WAVE = 0
RELEASE_EXPANDED_REST_COLD_START_DUMP_STRESS_POST_DRAIN_SECONDS = 5.0
RELEASE_EXPANDED_QUICK_REST_COLD_START_DUMP_STRESS_MAX_MISSING_DOWNLOAD_TRIGGERS = 50
RELEASE_EXPANDED_QUICK_REST_COLD_START_DUMP_STRESS_SYNTHETIC_QUEUE_FILL_COUNT = 100
RELEASE_EXPANDED_SEARCH_UI_SEARCH_ROUNDS = 2
RELEASE_EXPANDED_SEARCH_UI_DOWNLOAD_LIFECYCLE_COUNT = 2
BETA_RELEASE_REST_COLD_START_DUMP_STRESS_WAVES = 1
BETA_RELEASE_REST_COLD_START_DUMP_STRESS_SEARCHES_PER_WAVE = 3
BETA_RELEASE_REST_COLD_START_DUMP_STRESS_MAX_CONCURRENT_SEARCHES = 2
BETA_RELEASE_REST_COLD_START_DUMP_STRESS_DOWNLOADS_PER_WAVE = 0
BETA_RELEASE_REST_COLD_START_DUMP_STRESS_POST_DRAIN_SECONDS = 5.0
STABILIZATION_REST_STRESS_DURATION_SECONDS = 120.0
STABILIZATION_REST_STRESS_CONCURRENCY = 16
STABILIZATION_REST_STRESS_MAX_FAILURES = 0
STABILIZATION_REST_LEAK_CHURN_CYCLES = 8
STABILIZATION_REST_COLD_START_DUMP_STRESS_WAVES = 2
STABILIZATION_REST_COLD_START_DUMP_STRESS_SEARCHES_PER_WAVE = 6
STABILIZATION_REST_COLD_START_DUMP_STRESS_MAX_CONCURRENT_SEARCHES = 4
STABILIZATION_REST_COLD_START_DUMP_STRESS_DOWNLOADS_PER_WAVE = 150
STABILIZATION_REST_COLD_START_DUMP_STRESS_DOWNLOADS_PER_SEARCH = 25
STABILIZATION_REST_COLD_START_DUMP_STRESS_SYNTHETIC_QUEUE_FILL_COUNT = 300
STABILIZATION_REST_COLD_START_DUMP_STRESS_POST_DRAIN_SECONDS = 15.0
STABILIZATION_REST_COLD_START_DUMP_STRESS_DOWNLOAD_CHURN_INTERVAL_SECONDS = 10.0
STABILIZATION_REST_COLD_START_DUMP_STRESS_DOWNLOAD_REMOVE_COUNT_PER_CHURN = 20
STABILIZATION_SEARCH_UI_SEARCH_ROUNDS = 3
STABILIZATION_SEARCH_UI_DOWNLOAD_LIFECYCLE_COUNT = 2
CONTROLLER_SURFACE_ARR_DOWNLOAD_PROOF_MODE = "handoff"
TEST_NETWORKS = ("default", "offline", "lan", "vpn", "all")
TEST_NETWORK_SCOPES = ("offline", "lan", "vpn")
TEST_NETWORK_ALLOWED_SCOPES = {
    "default": {"offline", "lan"},
    "offline": {"offline"},
    "lan": {"lan"},
    "vpn": {"vpn"},
    "all": set(TEST_NETWORK_SCOPES),
}
LAN_BIND_ADDR_SUITE_NAMES = frozenset(
    {
        "auto-browse-live",
        "category-incoming-path-matrix",
        "deterministic-two-client-transfer",
        NATIVE_DUPLICATE_BLOCKS,
        "disk-space-guard-live",
        "godzilla-local-swarm",
        "local-dumps-crash-smoke",
        "local-parity-swarm-matrix",
        "local-ed2k-chaos-mode",
        "local-ed2k-search-soak",
        "shared-directory-browse-stress",
        "local-kad-mixed-client-swarm",
        "native-kad-firewall-disconnect",
        "native-kad-firewall-keyed-probe",
        "native-kad-firewall-translation",
        "native-kad-firewall-silence",
        "native-kad-firewall-recovery",
        "native-kad-buddy-readiness",
        "native-kad-buddy-rotation",
        "native-kad-stock-buddy-rotation",
        "native-kad-buddy-rendezvous",
        "native-kad-buddy-nat",
        "native-kad-buddy-nat-restricted",
        "native-kad-buddy-nat-quic",
        "native-kad-buddy-nat-utp",
        "native-kad-buddy-promotion",
        "native-kad-buddy-mixed-promotion",
        "native-kad-stock-buddy-promotion",
        "native-kad-buddy-fallback",
        "native-kad-stock-buddy-fallback",
        "native-kad-tcp-check-stock",
        "native-kad-tcp-check-amule",
        "native-kad-buddy-crypt-stock",
        "native-kad-buddy-crypt-amule",
        "native-kad-buddy-reask-relay-stock",
        "native-kad-buddy-reask-relay-amule",
        "native-kad-buddy-reask-requester-stock",
        "native-kad-buddy-serving",
        "native-kad-buddy-capacity",
        "native-kad-target-correlation",
        "native-kad-verify-stock-disabled",
        "native-kad-verify-stock-enabled",
        "native-kad-verify-amule-disabled",
        "native-kad-verify-amule-enabled",
        "native-kad-source-replay-direct",
        "native-kad-source-replay-buddy",
        "native-kad-stock-replay-direct",
        "native-kad-stock-replay-buddy",
        "native-kad-source-replay-translated",
        "native-kad-stock-replay-translated",
        *NATIVE_DIRECT_CALLBACK_SUITES,
        *NATIVE_QUEUED_CALLBACK_SUITES,
        "native-kad-ingress-admission",
        "native-ed2k-listener-stock",
        "native-ed2k-listener-amule",
        "native-ed2k-smart-id-stock",
        "native-ed2k-smart-id-amule",
        "native-ed2k-secure-ident-stock",
        "native-ed2k-secure-ident-amule",
        "native-ed2k-queued-grant-stock",
        "native-ed2k-queued-grant-amule",
        *NATIVE_ID_CHANGE_SUITES,
        NATIVE_SX2_CLOCK,
        *NATIVE_LATE_FILES,
        "native-download-slot-recycle",
        "local-kad-swarm",
        "multi-client-p2p-matrix",
        NATIVE_ED2K_FILE_METADATA_SUITE,
        NATIVE_ED2K_LEGACY_OFFERS_SUITE,
        NATIVE_ED2K_UNLIMITED_OFFERS_SUITE,
        NATIVE_ED2K_DELAYED_OFFERS_SUITE,
        NATIVE_ED2K_PHRASE_SEARCH_SUITE,
        NATIVE_ED2K_BUDDY_CALLBACK_SUITE,
        "package-helper-integration",
        "preference-ui",
        "prowlarr-emulebb",
        "radarr-emulebb",
        "radarr-emulebb-local",
        "rest-api",
        "rest-cold-start-dump-stress",
        "search-ui-live",
        "shared-directories-rest",
        "sonarr-emulebb",
        "sonarr-emulebb-local",
        "vhd-partfile-recovery",
        "vhd-profile-durability",
    }
)
LAN_INTERFACE_ENV = "EMULEBB_TEST_LAN_INTERFACE"
LAN_IP_RESOLVED_ENV = "EMULEBB_TEST_LAN_IP_RESOLVED"
X_LOCAL_IP_ENV = "X_LOCAL_IP"
VPN_INTERFACE_ENV = "EMULEBB_TEST_VPN_INTERFACE"
VPN_IP_RESOLVED_ENV = "EMULEBB_TEST_VPN_IP_RESOLVED"
NETWORK_CONTEXT_JSON_ENV = "EMULEBB_TEST_NETWORK_CONTEXT_JSON"


@dataclass(frozen=True)
class SuiteSpec:
    """One child live E2E suite invoked by the aggregate runner."""

    name: str
    script_name: str
    category: str
    network_scope: str = "offline"
    scenarios: tuple[str, ...] = ()
    accepts_startup_trace_mode: bool = False
    accepts_shared_root: bool = False
    uses_live_seed_refresh: bool = False
    is_rest_api: bool = False
    is_auto_browse: bool = False
    is_prowlarr_emulebb: bool = False
    is_arr_emulebb: bool = False
    is_rest_cold_start_dump_stress: bool = False
    is_search_ui_live: bool = False
    is_resource_ui_smoke: bool = False
    is_package_helper_integration: bool = False
    accepts_vpn_guard_profile: bool = False
    accepts_mounted_shared_root: bool = False
    requires_admin_volume_fixtures: bool = False
    accepts_admin_volume_fixtures: bool = False
    default_enabled: bool = True


SUITE_SPECS = (
    SuiteSpec(
        name="resource-ui-smoke",
        script_name="resource-ui-smoke.py",
        category="ui",
        is_resource_ui_smoke=True,
        default_enabled=False,
    ),
    SuiteSpec(
        name="command-line-smoke",
        script_name="command-line-smoke.py",
        category="startup",
        default_enabled=False,
    ),
    SuiteSpec(name="preference-ui", script_name="preference-ui-e2e.py", category="ui"),
    SuiteSpec(
        name="shared-files-ui",
        script_name="shared-files-ui-e2e.py",
        category="ui",
        scenarios=SHARED_FILES_UI_CORE_SCENARIOS,
        accepts_startup_trace_mode=True,
        accepts_shared_root=True,
        accepts_admin_volume_fixtures=True,
    ),
    SuiteSpec(
        name="config-stability-ui",
        script_name="config-stability-ui-e2e.py",
        category="ui",
        scenarios=CONFIG_STABILITY_UI_SCENARIOS,
        accepts_startup_trace_mode=True,
        accepts_shared_root=True,
    ),
    SuiteSpec(
        name="search-ui-live",
        script_name="search-ui-live.py",
        category="ui",
        network_scope="vpn",
        uses_live_seed_refresh=True,
        is_search_ui_live=True,
        accepts_vpn_guard_profile=True,
        default_enabled=False,
    ),
    SuiteSpec(
        name="deterministic-two-client-transfer",
        script_name="deterministic-two-client-transfer.py",
        category="protocol",
        network_scope="lan",
        default_enabled=False,
    ),
    SuiteSpec(
        name=NATIVE_DUPLICATE_BLOCKS,
        script_name="deterministic-two-client-transfer.py",
        category="protocol",
        network_scope="lan",
        default_enabled=False,
    ),
    SuiteSpec(
        name="multi-client-p2p-matrix",
        script_name="multi-client-p2p-matrix.py",
        category="protocol",
        network_scope="lan",
        default_enabled=False,
    ),
    SuiteSpec(
        name=NATIVE_ED2K_FILE_METADATA_SUITE,
        script_name="multi-client-p2p-matrix.py",
        category="protocol",
        network_scope="lan",
        default_enabled=False,
    ),
    SuiteSpec(
        name=NATIVE_ED2K_LEGACY_OFFERS_SUITE,
        script_name="deterministic-two-client-transfer.py",
        category="protocol",
        network_scope="lan",
        default_enabled=False,
    ),
    SuiteSpec(
        name=NATIVE_ED2K_UNLIMITED_OFFERS_SUITE,
        script_name="deterministic-two-client-transfer.py",
        category="protocol",
        network_scope="lan",
        default_enabled=False,
    ),
    SuiteSpec(
        name=NATIVE_ED2K_DELAYED_OFFERS_SUITE,
        script_name="deterministic-two-client-transfer.py",
        category="protocol",
        network_scope="lan",
        default_enabled=False,
    ),
    SuiteSpec(
        name=NATIVE_ED2K_PHRASE_SEARCH_SUITE,
        script_name="deterministic-two-client-transfer.py",
        category="protocol",
        network_scope="lan",
        default_enabled=False,
    ),
    SuiteSpec(
        name=NATIVE_ED2K_BUDDY_CALLBACK_SUITE,
        script_name="deterministic-two-client-transfer.py",
        category="protocol",
        network_scope="lan",
        default_enabled=False,
    ),
    SuiteSpec(
        name="godzilla-local-swarm",
        script_name="godzilla-local-swarm.py",
        category="protocol",
        network_scope="lan",
        default_enabled=False,
        requires_admin_volume_fixtures=True,
    ),
    SuiteSpec(
        name="local-parity-swarm-matrix",
        script_name="local-parity-swarm-matrix.py",
        category="protocol",
        network_scope="lan",
        default_enabled=False,
    ),
    SuiteSpec(
        name="shared-directory-browse-stress",
        script_name="shared-directory-browse-stress.py",
        category="protocol",
        network_scope="lan",
        accepts_shared_root=True,
        default_enabled=False,
    ),
    SuiteSpec(
        name="local-ed2k-search-soak",
        script_name="local-ed2k-search-soak.py",
        category="protocol",
        network_scope="lan",
        default_enabled=False,
    ),
    SuiteSpec(
        name="local-ed2k-chaos-mode",
        script_name="local-ed2k-chaos-mode.py",
        category="protocol",
        network_scope="lan",
        accepts_admin_volume_fixtures=True,
        default_enabled=False,
    ),
    SuiteSpec(
        name="local-kad-swarm",
        script_name="local-kad-swarm.py",
        category="protocol",
        network_scope="lan",
        default_enabled=False,
    ),
    SuiteSpec(
        name="local-kad-mixed-client-swarm",
        script_name="local-kad-mixed-client-swarm.py",
        category="protocol",
        network_scope="lan",
        default_enabled=False,
    ),
    SuiteSpec(
        name="native-ed2k-listener-stock",
        script_name="deterministic-two-client-transfer.py",
        category="protocol",
        network_scope="lan",
        default_enabled=False,
    ),
    SuiteSpec(
        name="native-ed2k-listener-amule",
        script_name="deterministic-two-client-transfer.py",
        category="protocol",
        network_scope="lan",
        default_enabled=False,
    ),
    SuiteSpec(
        name="native-ed2k-smart-id-stock",
        script_name="deterministic-two-client-transfer.py",
        category="protocol",
        network_scope="lan",
        default_enabled=False,
    ),
    SuiteSpec(
        name="native-ed2k-smart-id-amule",
        script_name="deterministic-two-client-transfer.py",
        category="protocol",
        network_scope="lan",
        default_enabled=False,
    ),
    SuiteSpec(
        name="native-ed2k-secure-ident-stock",
        script_name="deterministic-two-client-transfer.py",
        category="protocol",
        network_scope="lan",
        default_enabled=False,
    ),
    SuiteSpec(
        name="native-ed2k-secure-ident-amule",
        script_name="deterministic-two-client-transfer.py",
        category="protocol",
        network_scope="lan",
        default_enabled=False,
    ),
    SuiteSpec(
        name="native-ed2k-queued-grant-stock",
        script_name="deterministic-two-client-transfer.py",
        category="protocol",
        network_scope="lan",
        default_enabled=False,
    ),
    SuiteSpec(
        name="native-ed2k-queued-grant-amule",
        script_name="deterministic-two-client-transfer.py",
        category="protocol",
        network_scope="lan",
        default_enabled=False,
    ),
    *(
        SuiteSpec(
            name=name,
            script_name="deterministic-two-client-transfer.py",
            category="protocol",
            network_scope="lan",
            default_enabled=False,
        )
        for name in (*NATIVE_ID_CHANGE_SUITES, *NATIVE_LATE_FILES)
    ),
    SuiteSpec(
        name=NATIVE_SX2_CLOCK,
        script_name="deterministic-two-client-transfer.py",
        category="protocol",
        network_scope="lan",
        default_enabled=False,
    ),
    SuiteSpec(
        name="native-download-slot-recycle",
        script_name="deterministic-two-client-transfer.py",
        category="protocol",
        network_scope="lan",
        default_enabled=False,
    ),
    SuiteSpec(
        name="native-kad-firewall-disconnect",
        script_name="local-kad-mixed-client-swarm.py",
        category="protocol",
        network_scope="lan",
        default_enabled=False,
    ),
    SuiteSpec(
        name="native-kad-firewall-keyed-probe",
        script_name="local-kad-mixed-client-swarm.py",
        category="protocol",
        network_scope="lan",
        default_enabled=False,
    ),
    SuiteSpec(
        name="native-kad-firewall-translation",
        script_name="local-kad-mixed-client-swarm.py",
        category="protocol",
        network_scope="lan",
        default_enabled=False,
    ),
    SuiteSpec(
        name="native-kad-firewall-silence",
        script_name="local-kad-mixed-client-swarm.py",
        category="protocol",
        network_scope="lan",
        default_enabled=False,
    ),
    SuiteSpec(
        name="native-kad-firewall-recovery",
        script_name="local-kad-mixed-client-swarm.py",
        category="protocol",
        network_scope="lan",
        default_enabled=False,
    ),
    SuiteSpec(
        name="native-kad-buddy-readiness",
        script_name="local-kad-mixed-client-swarm.py",
        category="protocol",
        network_scope="lan",
        default_enabled=False,
    ),
    SuiteSpec(
        name="native-kad-buddy-rotation",
        script_name="local-kad-mixed-client-swarm.py",
        category="protocol",
        network_scope="lan",
        default_enabled=False,
    ),
    SuiteSpec(
        name="native-kad-stock-buddy-rotation",
        script_name="local-kad-mixed-client-swarm.py",
        category="protocol",
        network_scope="lan",
        default_enabled=False,
    ),
    SuiteSpec(
        name="native-kad-buddy-rendezvous",
        script_name="local-kad-mixed-client-swarm.py",
        category="protocol",
        network_scope="lan",
        default_enabled=False,
    ),
    SuiteSpec(
        name="native-kad-buddy-nat",
        script_name="local-kad-mixed-client-swarm.py",
        category="protocol",
        network_scope="lan",
        default_enabled=False,
    ),
    SuiteSpec(
        name="native-kad-buddy-nat-restricted",
        script_name="local-kad-mixed-client-swarm.py",
        category="protocol",
        network_scope="lan",
        default_enabled=False,
    ),
    SuiteSpec(
        name="native-kad-buddy-nat-quic",
        script_name="local-kad-mixed-client-swarm.py",
        category="protocol",
        network_scope="lan",
        default_enabled=False,
    ),
    SuiteSpec(
        name="native-kad-buddy-nat-utp",
        script_name="local-kad-mixed-client-swarm.py",
        category="protocol",
        network_scope="lan",
        default_enabled=False,
    ),
    SuiteSpec(
        name="native-kad-buddy-promotion",
        script_name="local-kad-mixed-client-swarm.py",
        category="protocol",
        network_scope="lan",
        default_enabled=False,
    ),
    SuiteSpec(
        name="native-kad-buddy-mixed-promotion",
        script_name="local-kad-mixed-client-swarm.py",
        category="protocol",
        network_scope="lan",
        default_enabled=False,
    ),
    SuiteSpec(
        name="native-kad-stock-buddy-promotion",
        script_name="local-kad-mixed-client-swarm.py",
        category="protocol",
        network_scope="lan",
        default_enabled=False,
    ),
    SuiteSpec(
        name="native-kad-buddy-fallback",
        script_name="local-kad-mixed-client-swarm.py",
        category="protocol",
        network_scope="lan",
        default_enabled=False,
    ),
    SuiteSpec(
        name="native-kad-stock-buddy-fallback",
        script_name="local-kad-mixed-client-swarm.py",
        category="protocol",
        network_scope="lan",
        default_enabled=False,
    ),
    SuiteSpec(
        name="native-kad-tcp-check-stock",
        script_name="local-kad-mixed-client-swarm.py",
        category="protocol",
        network_scope="lan",
        default_enabled=False,
    ),
    SuiteSpec(
        name="native-kad-tcp-check-amule",
        script_name="local-kad-mixed-client-swarm.py",
        category="protocol",
        network_scope="lan",
        default_enabled=False,
    ),
    SuiteSpec(
        name="native-kad-buddy-crypt-stock",
        script_name="local-kad-mixed-client-swarm.py",
        category="protocol",
        network_scope="lan",
        default_enabled=False,
    ),
    SuiteSpec(
        name="native-kad-buddy-crypt-amule",
        script_name="local-kad-mixed-client-swarm.py",
        category="protocol",
        network_scope="lan",
        default_enabled=False,
    ),
    SuiteSpec(
        name="native-kad-buddy-reask-relay-stock",
        script_name="local-kad-mixed-client-swarm.py",
        category="protocol",
        network_scope="lan",
        default_enabled=False,
    ),
    SuiteSpec(
        name="native-kad-buddy-reask-relay-amule",
        script_name="local-kad-mixed-client-swarm.py",
        category="protocol",
        network_scope="lan",
        default_enabled=False,
    ),
    SuiteSpec(
        name="native-kad-buddy-reask-requester-stock",
        script_name="local-kad-mixed-client-swarm.py",
        category="protocol",
        network_scope="lan",
        default_enabled=False,
    ),
    SuiteSpec(
        name="native-kad-buddy-serving",
        script_name="local-kad-mixed-client-swarm.py",
        category="protocol",
        network_scope="lan",
        default_enabled=False,
    ),
    SuiteSpec(
        name="native-kad-buddy-capacity",
        script_name="local-kad-mixed-client-swarm.py",
        category="protocol",
        network_scope="lan",
        default_enabled=False,
    ),
    SuiteSpec(
        name="native-kad-target-correlation",
        script_name="local-kad-mixed-client-swarm.py",
        category="protocol",
        network_scope="lan",
        default_enabled=False,
    ),
    SuiteSpec(
        name="native-kad-verify-stock-disabled",
        script_name="local-kad-mixed-client-swarm.py",
        category="protocol",
        network_scope="lan",
        default_enabled=False,
    ),
    SuiteSpec(
        name="native-kad-verify-stock-enabled",
        script_name="local-kad-mixed-client-swarm.py",
        category="protocol",
        network_scope="lan",
        default_enabled=False,
    ),
    SuiteSpec(
        name="native-kad-verify-amule-disabled",
        script_name="local-kad-mixed-client-swarm.py",
        category="protocol",
        network_scope="lan",
        default_enabled=False,
    ),
    SuiteSpec(
        name="native-kad-verify-amule-enabled",
        script_name="local-kad-mixed-client-swarm.py",
        category="protocol",
        network_scope="lan",
        default_enabled=False,
    ),
    SuiteSpec(
        name="native-kad-source-replay-direct",
        script_name="local-kad-mixed-client-swarm.py",
        category="protocol",
        network_scope="lan",
        default_enabled=False,
    ),
    SuiteSpec(
        name="native-kad-source-replay-buddy",
        script_name="local-kad-mixed-client-swarm.py",
        category="protocol",
        network_scope="lan",
        default_enabled=False,
    ),
    SuiteSpec(
        name="native-kad-stock-replay-direct",
        script_name="local-kad-mixed-client-swarm.py",
        category="protocol",
        network_scope="lan",
        default_enabled=False,
    ),
    SuiteSpec(
        name="native-kad-stock-replay-buddy",
        script_name="local-kad-mixed-client-swarm.py",
        category="protocol",
        network_scope="lan",
        default_enabled=False,
    ),
    *(
        SuiteSpec(
            name=name,
            script_name="local-kad-mixed-client-swarm.py",
            category="protocol",
            network_scope="lan",
            default_enabled=False,
        )
        for name in ("native-kad-source-replay-translated", "native-kad-stock-replay-translated")
    ),
    *(
        SuiteSpec(
            name=name,
            script_name="local-kad-mixed-client-swarm.py",
            category="protocol",
            network_scope="lan",
            default_enabled=False,
        )
        for name in (*NATIVE_DIRECT_CALLBACK_SUITES, *NATIVE_QUEUED_CALLBACK_SUITES)
    ),
    SuiteSpec(
        name="native-kad-ingress-admission",
        script_name="local-kad-mixed-client-swarm.py",
        category="protocol",
        network_scope="lan",
        default_enabled=False,
    ),
    SuiteSpec(
        name="shared-hash-ui",
        script_name="shared-hash-ui-e2e.py",
        category="ui",
        accepts_startup_trace_mode=True,
    ),
    SuiteSpec(
        name="startup-diagnostics",
        script_name="startup-diagnostics-scenarios.py",
        category="ui",
        scenarios=STARTUP_DIAGNOSTICS_SCENARIOS,
        accepts_startup_trace_mode=True,
        accepts_shared_root=True,
    ),
    SuiteSpec(
        name="shared-directories-rest",
        script_name="shared-directories-rest-e2e.py",
        category="rest",
        accepts_mounted_shared_root=True,
        accepts_admin_volume_fixtures=True,
    ),
    SuiteSpec(
        name="shared-cache-volume-identity",
        script_name="shared-cache-volume-identity.py",
        category="storage",
        requires_admin_volume_fixtures=True,
        default_enabled=False,
    ),
    SuiteSpec(
        name="shared-cache-invalidation",
        script_name="shared-cache-invalidation.py",
        category="storage",
        requires_admin_volume_fixtures=True,
        default_enabled=False,
    ),
    SuiteSpec(
        name="unc-mapped-drive-identity",
        script_name="unc-mapped-drive-identity.py",
        category="storage",
        requires_admin_volume_fixtures=True,
        default_enabled=False,
    ),
    SuiteSpec(
        name="vhd-long-path-special-names",
        script_name="vhd-long-path-special-names.py",
        category="storage",
        requires_admin_volume_fixtures=True,
        default_enabled=False,
    ),
    SuiteSpec(
        name="rest-api",
        script_name="rest-api-smoke.py",
        category="rest",
        network_scope="vpn",
        uses_live_seed_refresh=True,
        is_rest_api=True,
        accepts_vpn_guard_profile=True,
    ),
    SuiteSpec(
        name="disk-space-guard-live",
        script_name="disk-space-guard-live.py",
        category="storage",
        requires_admin_volume_fixtures=True,
        default_enabled=False,
    ),
    SuiteSpec(
        name="vhd-profile-isolation",
        script_name="vhd-profile-isolation.py",
        category="storage",
        requires_admin_volume_fixtures=True,
        default_enabled=False,
    ),
    SuiteSpec(
        name="vhd-profile-durability",
        script_name="vhd-profile-durability.py",
        category="storage",
        network_scope="vpn",
        accepts_vpn_guard_profile=True,
        requires_admin_volume_fixtures=True,
        default_enabled=False,
    ),
    SuiteSpec(
        name="category-incoming-path-matrix",
        script_name="category-incoming-path-matrix.py",
        category="storage",
        requires_admin_volume_fixtures=True,
        default_enabled=False,
    ),
    SuiteSpec(
        name="vhd-partfile-recovery",
        script_name="vhd-partfile-recovery.py",
        category="storage",
        requires_admin_volume_fixtures=True,
        default_enabled=False,
    ),
    SuiteSpec(
        name="admin-volume-cleanup-audit",
        script_name="admin-volume-cleanup-audit.py",
        category="storage",
        requires_admin_volume_fixtures=True,
        default_enabled=False,
    ),
    SuiteSpec(
        name="rest-cold-start-dump-stress",
        script_name="rest-cold-start-dump-stress.py",
        category="rest",
        network_scope="vpn",
        uses_live_seed_refresh=True,
        is_rest_cold_start_dump_stress=True,
        accepts_vpn_guard_profile=True,
        default_enabled=False,
    ),
    SuiteSpec(
        name="local-dumps-crash-smoke",
        script_name="local-dumps-crash-smoke.py",
        category="rest",
        network_scope="vpn",
        accepts_vpn_guard_profile=True,
        default_enabled=False,
    ),
    SuiteSpec(
        name="live-process-monitor",
        script_name="live-process-monitor.py",
        category="diagnostics",
        network_scope="vpn",
        accepts_vpn_guard_profile=True,
        default_enabled=False,
    ),
    SuiteSpec(
        name="package-helper-integration",
        script_name="package-helper-integration.py",
        category="rest",
        network_scope="offline",
        is_package_helper_integration=True,
        default_enabled=False,
    ),
    SuiteSpec(
        name="prowlarr-emulebb",
        script_name="prowlarr-emulebb-live.py",
        category="rest",
        network_scope="vpn",
        uses_live_seed_refresh=True,
        is_prowlarr_emulebb=True,
        accepts_vpn_guard_profile=True,
        default_enabled=False,
    ),
    SuiteSpec(
        name="radarr-emulebb",
        script_name="radarr-emulebb-live.py",
        category="live-wire",
        network_scope="vpn",
        uses_live_seed_refresh=True,
        is_arr_emulebb=True,
        accepts_vpn_guard_profile=True,
        accepts_admin_volume_fixtures=True,
        default_enabled=False,
    ),
    SuiteSpec(
        name="sonarr-emulebb",
        script_name="sonarr-emulebb-live.py",
        category="live-wire",
        network_scope="vpn",
        uses_live_seed_refresh=True,
        is_arr_emulebb=True,
        accepts_vpn_guard_profile=True,
        accepts_admin_volume_fixtures=True,
        default_enabled=False,
    ),
    SuiteSpec(
        name="radarr-emulebb-local",
        script_name="radarr-emulebb-local.py",
        category="rest",
        network_scope="lan",
        default_enabled=False,
        is_arr_emulebb=True,
        accepts_admin_volume_fixtures=True,
    ),
    SuiteSpec(
        name="sonarr-emulebb-local",
        script_name="sonarr-emulebb-local.py",
        category="rest",
        network_scope="lan",
        default_enabled=False,
        is_arr_emulebb=True,
        accepts_admin_volume_fixtures=True,
    ),
    SuiteSpec(
        name="auto-browse-live",
        script_name="auto-browse-live.py",
        category="live-wire",
        network_scope="vpn",
        uses_live_seed_refresh=True,
        is_auto_browse=True,
        accepts_vpn_guard_profile=True,
    ),
)
SUITE_NAMES = tuple(spec.name for spec in SUITE_SPECS)
SUITE_INCONCLUSIVE_RETURN_CODE = 2
PROFILE_SUITE_NAMES = {
    "protocol-parity": (
        "deterministic-two-client-transfer",
        "rest-api",
    ),
    "multi-client-p2p": (
        "multi-client-p2p-matrix",
        "local-ed2k-search-soak",
        "local-ed2k-chaos-mode",
        "local-kad-swarm",
        "local-kad-mixed-client-swarm",
    ),
    "multi-client-p2p-required": (
        "multi-client-p2p-matrix",
        "local-ed2k-search-soak",
        "local-ed2k-chaos-mode",
        "local-kad-swarm",
        "local-kad-mixed-client-swarm",
    ),
    "beta-green": (
        "shared-directories-rest",
        "rest-api",
    ),
    "controller-surface": (
        "rest-api",
    ),
    "installer-controller-surface": (
        "command-line-smoke",
        "rest-api",
        "prowlarr-emulebb",
        "radarr-emulebb",
        "sonarr-emulebb",
    ),
    "installer-controller-surface-soak": (
        "live-process-monitor",
    ),
    "controller-local": (
        "radarr-emulebb-local",
        "sonarr-emulebb-local",
    ),
    "package-helpers": (
        "package-helper-integration",
    ),
    "beta-release": (
        "command-line-smoke",
        "shared-directories-rest",
        "rest-api",
        "rest-cold-start-dump-stress",
    ),
    "release-expanded": (
        "command-line-smoke",
        "preference-ui",
        "shared-files-ui",
        "config-stability-ui",
        "shared-hash-ui",
        "startup-diagnostics",
        "search-ui-live",
        "deterministic-two-client-transfer",
        "godzilla-local-swarm",
        "shared-directories-rest",
        "shared-cache-volume-identity",
        "shared-cache-invalidation",
        "unc-mapped-drive-identity",
        "vhd-long-path-special-names",
        "rest-api",
        "disk-space-guard-live",
        "vhd-profile-isolation",
        "vhd-profile-durability",
        "category-incoming-path-matrix",
        "vhd-partfile-recovery",
        "admin-volume-cleanup-audit",
        "rest-cold-start-dump-stress",
        "local-dumps-crash-smoke",
        "auto-browse-live",
    ),
    "release-expanded-quick": (
        "command-line-smoke",
        "preference-ui",
        "shared-files-ui",
        "config-stability-ui",
        "shared-hash-ui",
        "startup-diagnostics",
        "search-ui-live",
        "shared-directories-rest",
        "shared-cache-invalidation",
        "unc-mapped-drive-identity",
        "vhd-long-path-special-names",
        "rest-api",
        "disk-space-guard-live",
        "vhd-partfile-recovery",
        "admin-volume-cleanup-audit",
        "rest-cold-start-dump-stress",
    ),
    "stabilization-stress": (
        "shared-files-ui",
        "search-ui-live",
        "deterministic-two-client-transfer",
        "godzilla-local-swarm",
        "shared-directories-rest",
        "shared-directory-browse-stress",
        "rest-api",
        "rest-cold-start-dump-stress",
        "local-dumps-crash-smoke",
    ),
    "stabilization-stress-quick": (
        "shared-files-ui",
        "search-ui-live",
        "shared-directories-rest",
        "rest-api",
        "rest-cold-start-dump-stress",
        "local-dumps-crash-smoke",
    ),
    "cpu-heavy": (
        "shared-files-ui",
    ),
    "cpu-heavy-quick": (
        "shared-files-ui",
    ),
    "ui-resource-depth": (
        "resource-ui-smoke",
        "preference-ui",
    ),
    "diagnostics-soak": (
        "live-process-monitor",
    ),
}
LIVE_E2E_PROFILES = ("default", *PROFILE_SUITE_NAMES.keys())
BROAD_DIAGNOSTIC_PROFILE_NAMES = {
    "release-expanded",
    "stabilization-stress",
    "cpu-heavy",
    "diagnostics-soak",
    "installer-controller-surface-soak",
}
CPU_PROFILED_SUITE_NAMES = {
    "preference-ui",
    "shared-files-ui",
    "shared-hash-ui",
    "search-ui-live",
    "resource-ui-smoke",
    "rest-api",
    "rest-cold-start-dump-stress",
}


def enable_default_rest_transport_adversity(args: argparse.Namespace) -> None:
    """Enables the transport-adversity probe that matches the selected REST scheme."""

    if args.rest_webserver_scheme == "https":
        if args.rest_tls_handshake_adversity_budget == "off":
            args.rest_tls_handshake_adversity_budget = "smoke"
        return

    if args.rest_socket_adversity_budget == "off":
        args.rest_socket_adversity_budget = "smoke"


def resolve_suite_specs(selected_names: list[str] | None) -> tuple[SuiteSpec, ...]:
    """Resolves selected suite names while preserving the canonical order."""

    if not selected_names:
        return tuple(spec for spec in SUITE_SPECS if spec.default_enabled)

    requested = set(selected_names)
    return tuple(spec for spec in SUITE_SPECS if spec.name in requested)


def normalize_test_network(value: str) -> str:
    normalized = value.strip().lower()
    if normalized not in TEST_NETWORK_ALLOWED_SCOPES:
        raise ValueError(f"Unsupported test network: {value}")
    return normalized


def filter_suite_specs_for_network(
    specs: tuple[SuiteSpec, ...],
    test_network: str,
) -> tuple[tuple[SuiteSpec, ...], list[dict[str, str]]]:
    """Filters aggregate child suites by the selected workspace network scope."""

    normalized = normalize_test_network(test_network)
    allowed_scopes = TEST_NETWORK_ALLOWED_SCOPES[normalized]
    included = tuple(spec for spec in specs if spec.network_scope in allowed_scopes)
    skipped = [
        {
            "name": spec.name,
            "category": spec.category,
            "network_scope": spec.network_scope,
            "reason": f"excluded by test_network={normalized}",
        }
        for spec in specs
        if spec.network_scope not in allowed_scopes
    ]
    return included, skipped


def apply_profile_defaults(args: argparse.Namespace) -> None:
    """Applies named live E2E profile defaults before validation and command building."""

    if args.profile == "default":
        apply_godzilla_stage_default(args)
        return

    if not args.suite:
        args.suite = list(PROFILE_SUITE_NAMES[args.profile])

    if args.profile in BROAD_DIAGNOSTIC_PROFILE_NAMES:
        args.profile_cpu = True
        args.profile_cpu_stack = True
        args.profile_memory = True
        if (
            args.rest_cold_start_dump_stress_resource_monitor_interval_seconds
            == DEFAULT_REST_COLD_START_DUMP_STRESS_RESOURCE_MONITOR_INTERVAL_SECONDS
        ):
            args.rest_cold_start_dump_stress_resource_monitor_interval_seconds = DEFAULT_PROFILE_RESOURCE_MONITOR_INTERVAL_SECONDS
        if not args.rest_cold_start_dump_stress_cpu_profile:
            args.rest_cold_start_dump_stress_cpu_profile = True
        if not args.rest_cold_start_dump_stress_cpu_profile_stack:
            args.rest_cold_start_dump_stress_cpu_profile_stack = True

    if args.arr_direct_search_stress_count == DEFAULT_ARR_DIRECT_SEARCH_STRESS_COUNT:
        args.arr_direct_search_stress_count = BETA_GREEN_ARR_DIRECT_SEARCH_STRESS_COUNT
    if args.arr_prowlarr_search_stress_count == DEFAULT_ARR_PROWLARR_SEARCH_STRESS_COUNT:
        args.arr_prowlarr_search_stress_count = BETA_GREEN_ARR_PROWLARR_SEARCH_STRESS_COUNT

    if (
        args.profile in {"controller-surface", "installer-controller-surface"}
        and args.arr_download_proof_mode == DEFAULT_ARR_DOWNLOAD_PROOF_MODE
        and not getattr(args, "_arr_download_proof_mode_explicit", False)
    ):
        args.arr_download_proof_mode = CONTROLLER_SURFACE_ARR_DOWNLOAD_PROOF_MODE

    if args.profile == "release-expanded-quick":
        args.admin_volume_fixtures = True
        if not args.preference_ui_directories_tree_stress:
            args.preference_ui_directories_tree_stress = True
        if "shared-files-ui" in (args.suite or ()) and not args.shared_files_ui_scenario:
            args.shared_files_ui_scenario = list(SHARED_FILES_UI_SMOKE_STRESS_SCENARIOS)
        if args.rest_coverage_budget == "contract":
            args.rest_coverage_budget = "contract-stress"
        if args.rest_stress_duration_seconds == 30.0:
            args.rest_stress_duration_seconds = 15.0
        if args.rest_stress_concurrency == 4:
            args.rest_stress_concurrency = 2
        if args.rest_stress_max_failures == 1:
            args.rest_stress_max_failures = 0
        enable_default_rest_transport_adversity(args)
        if args.rest_leak_churn_budget == "off":
            args.rest_leak_churn_budget = "smoke"
        if args.rest_leak_churn_cycles is None:
            args.rest_leak_churn_cycles = 1
        if not args.rest_stop_start_after_churn:
            args.rest_stop_start_after_churn = True
        if args.rest_cold_start_dump_stress_waves == DEFAULT_REST_COLD_START_DUMP_STRESS_WAVES:
            args.rest_cold_start_dump_stress_waves = 1
        if args.rest_cold_start_dump_stress_searches_per_wave == DEFAULT_REST_COLD_START_DUMP_STRESS_SEARCHES_PER_WAVE:
            args.rest_cold_start_dump_stress_searches_per_wave = 2
        if args.rest_cold_start_dump_stress_max_concurrent_searches == DEFAULT_REST_COLD_START_DUMP_STRESS_MAX_CONCURRENT_SEARCHES:
            args.rest_cold_start_dump_stress_max_concurrent_searches = 2
        if args.rest_cold_start_dump_stress_downloads_per_wave == DEFAULT_REST_COLD_START_DUMP_STRESS_DOWNLOADS_PER_WAVE:
            args.rest_cold_start_dump_stress_downloads_per_wave = 0
        if (
            args.rest_cold_start_dump_stress_max_missing_download_triggers
            == DEFAULT_REST_COLD_START_DUMP_STRESS_MAX_MISSING_DOWNLOAD_TRIGGERS
        ):
            args.rest_cold_start_dump_stress_max_missing_download_triggers = (
                RELEASE_EXPANDED_QUICK_REST_COLD_START_DUMP_STRESS_MAX_MISSING_DOWNLOAD_TRIGGERS
            )
        if (
            args.rest_cold_start_dump_stress_synthetic_queue_fill_count
            == DEFAULT_REST_COLD_START_DUMP_STRESS_SYNTHETIC_QUEUE_FILL_COUNT
        ):
            args.rest_cold_start_dump_stress_synthetic_queue_fill_count = (
                RELEASE_EXPANDED_QUICK_REST_COLD_START_DUMP_STRESS_SYNTHETIC_QUEUE_FILL_COUNT
            )
        if args.rest_cold_start_dump_stress_post_drain_seconds == DEFAULT_REST_COLD_START_DUMP_STRESS_POST_DRAIN_SECONDS:
            args.rest_cold_start_dump_stress_post_drain_seconds = 5.0

    if args.profile in {"multi-client-p2p-required"}:
        args.multi_client_require_optional_clients = True

    if args.profile == "release-expanded":
        args.admin_volume_fixtures = True
        if "godzilla-local-swarm" in (args.suite or ()) and args.godzilla_stage is None:
            args.godzilla_stage = RELEASE_EXPANDED_GODZILLA_STAGE
        if not args.preference_ui_directories_tree_stress:
            args.preference_ui_directories_tree_stress = True
        if args.rest_server_search_count == DEFAULT_REST_SEARCH_COUNT:
            args.rest_server_search_count = RELEASE_EXPANDED_REST_SEARCH_COUNT_PER_NETWORK
        if args.rest_kad_search_count == DEFAULT_REST_SEARCH_COUNT:
            args.rest_kad_search_count = RELEASE_EXPANDED_REST_SEARCH_COUNT_PER_NETWORK
        if args.rest_download_trigger_count == DEFAULT_REST_DOWNLOAD_TRIGGER_COUNT:
            args.rest_download_trigger_count = RELEASE_EXPANDED_REST_DOWNLOAD_TRIGGER_COUNT
        if args.rest_coverage_budget == "contract":
            args.rest_coverage_budget = "contract-stress"
        if args.rest_stress_duration_seconds == 30.0:
            args.rest_stress_duration_seconds = RELEASE_EXPANDED_REST_STRESS_DURATION_SECONDS
        if args.rest_stress_concurrency == 4:
            args.rest_stress_concurrency = RELEASE_EXPANDED_REST_STRESS_CONCURRENCY
        if args.rest_stress_max_failures == 1:
            args.rest_stress_max_failures = RELEASE_EXPANDED_REST_STRESS_MAX_FAILURES
        enable_default_rest_transport_adversity(args)
        if args.rest_leak_churn_budget == "off":
            args.rest_leak_churn_budget = "smoke"
        if args.rest_leak_churn_cycles is None:
            args.rest_leak_churn_cycles = RELEASE_EXPANDED_REST_LEAK_CHURN_CYCLES
        if not args.rest_stop_start_after_churn:
            args.rest_stop_start_after_churn = True
        if args.rest_cold_start_dump_stress_waves == DEFAULT_REST_COLD_START_DUMP_STRESS_WAVES:
            args.rest_cold_start_dump_stress_waves = RELEASE_EXPANDED_REST_COLD_START_DUMP_STRESS_WAVES
        if args.rest_cold_start_dump_stress_searches_per_wave == DEFAULT_REST_COLD_START_DUMP_STRESS_SEARCHES_PER_WAVE:
            args.rest_cold_start_dump_stress_searches_per_wave = RELEASE_EXPANDED_REST_COLD_START_DUMP_STRESS_SEARCHES_PER_WAVE
        if args.rest_cold_start_dump_stress_max_concurrent_searches == DEFAULT_REST_COLD_START_DUMP_STRESS_MAX_CONCURRENT_SEARCHES:
            args.rest_cold_start_dump_stress_max_concurrent_searches = (
                RELEASE_EXPANDED_REST_COLD_START_DUMP_STRESS_MAX_CONCURRENT_SEARCHES
            )
        if args.rest_cold_start_dump_stress_downloads_per_wave == DEFAULT_REST_COLD_START_DUMP_STRESS_DOWNLOADS_PER_WAVE:
            args.rest_cold_start_dump_stress_downloads_per_wave = RELEASE_EXPANDED_REST_COLD_START_DUMP_STRESS_DOWNLOADS_PER_WAVE
        if args.rest_cold_start_dump_stress_post_drain_seconds == DEFAULT_REST_COLD_START_DUMP_STRESS_POST_DRAIN_SECONDS:
            args.rest_cold_start_dump_stress_post_drain_seconds = RELEASE_EXPANDED_REST_COLD_START_DUMP_STRESS_POST_DRAIN_SECONDS
        if args.search_ui_search_rounds == DEFAULT_SEARCH_UI_SEARCH_ROUNDS:
            args.search_ui_search_rounds = RELEASE_EXPANDED_SEARCH_UI_SEARCH_ROUNDS
        if args.search_ui_download_lifecycle_count == DEFAULT_SEARCH_UI_DOWNLOAD_LIFECYCLE_COUNT:
            args.search_ui_download_lifecycle_count = RELEASE_EXPANDED_SEARCH_UI_DOWNLOAD_LIFECYCLE_COUNT

    if args.profile == "stabilization-stress":
        args.admin_volume_fixtures = True
        if "godzilla-local-swarm" in (args.suite or ()) and args.godzilla_stage is None:
            args.godzilla_stage = RELEASE_EXPANDED_GODZILLA_STAGE
        if "shared-files-ui" in (args.suite or ()) and not args.shared_files_ui_scenario:
            args.shared_files_ui_scenario = list(SHARED_FILES_UI_FULL_STRESS_SCENARIOS)
        if args.rest_coverage_budget == "contract":
            args.rest_coverage_budget = "contract-stress"
        if args.rest_stress_budget == "smoke":
            args.rest_stress_budget = "soak"
        if args.rest_stress_duration_seconds == 30.0:
            args.rest_stress_duration_seconds = STABILIZATION_REST_STRESS_DURATION_SECONDS
        if args.rest_stress_concurrency == 4:
            args.rest_stress_concurrency = STABILIZATION_REST_STRESS_CONCURRENCY
        if args.rest_stress_max_failures == 1:
            args.rest_stress_max_failures = STABILIZATION_REST_STRESS_MAX_FAILURES
        enable_default_rest_transport_adversity(args)
        if args.rest_leak_churn_budget == "off":
            args.rest_leak_churn_budget = "smoke"
        if args.rest_leak_churn_cycles is None:
            args.rest_leak_churn_cycles = STABILIZATION_REST_LEAK_CHURN_CYCLES
        if not args.rest_stop_start_after_churn:
            args.rest_stop_start_after_churn = True
        if args.rest_cold_start_dump_stress_waves == DEFAULT_REST_COLD_START_DUMP_STRESS_WAVES:
            args.rest_cold_start_dump_stress_waves = STABILIZATION_REST_COLD_START_DUMP_STRESS_WAVES
        if args.rest_cold_start_dump_stress_searches_per_wave == DEFAULT_REST_COLD_START_DUMP_STRESS_SEARCHES_PER_WAVE:
            args.rest_cold_start_dump_stress_searches_per_wave = STABILIZATION_REST_COLD_START_DUMP_STRESS_SEARCHES_PER_WAVE
        if args.rest_cold_start_dump_stress_max_concurrent_searches == DEFAULT_REST_COLD_START_DUMP_STRESS_MAX_CONCURRENT_SEARCHES:
            args.rest_cold_start_dump_stress_max_concurrent_searches = STABILIZATION_REST_COLD_START_DUMP_STRESS_MAX_CONCURRENT_SEARCHES
        if args.rest_cold_start_dump_stress_downloads_per_wave == DEFAULT_REST_COLD_START_DUMP_STRESS_DOWNLOADS_PER_WAVE:
            args.rest_cold_start_dump_stress_downloads_per_wave = STABILIZATION_REST_COLD_START_DUMP_STRESS_DOWNLOADS_PER_WAVE
        if args.rest_cold_start_dump_stress_downloads_per_search == DEFAULT_REST_COLD_START_DUMP_STRESS_DOWNLOADS_PER_SEARCH:
            args.rest_cold_start_dump_stress_downloads_per_search = STABILIZATION_REST_COLD_START_DUMP_STRESS_DOWNLOADS_PER_SEARCH
        if args.rest_cold_start_dump_stress_synthetic_queue_fill_count == DEFAULT_REST_COLD_START_DUMP_STRESS_SYNTHETIC_QUEUE_FILL_COUNT:
            args.rest_cold_start_dump_stress_synthetic_queue_fill_count = (
                STABILIZATION_REST_COLD_START_DUMP_STRESS_SYNTHETIC_QUEUE_FILL_COUNT
            )
        if args.rest_cold_start_dump_stress_download_churn_interval_seconds == DEFAULT_REST_COLD_START_DUMP_STRESS_DOWNLOAD_CHURN_INTERVAL_SECONDS:
            args.rest_cold_start_dump_stress_download_churn_interval_seconds = (
                STABILIZATION_REST_COLD_START_DUMP_STRESS_DOWNLOAD_CHURN_INTERVAL_SECONDS
            )
        if args.rest_cold_start_dump_stress_download_remove_count_per_churn == DEFAULT_REST_COLD_START_DUMP_STRESS_DOWNLOAD_REMOVE_COUNT_PER_CHURN:
            args.rest_cold_start_dump_stress_download_remove_count_per_churn = (
                STABILIZATION_REST_COLD_START_DUMP_STRESS_DOWNLOAD_REMOVE_COUNT_PER_CHURN
            )
        if args.rest_cold_start_dump_stress_post_drain_seconds == DEFAULT_REST_COLD_START_DUMP_STRESS_POST_DRAIN_SECONDS:
            args.rest_cold_start_dump_stress_post_drain_seconds = STABILIZATION_REST_COLD_START_DUMP_STRESS_POST_DRAIN_SECONDS
        if args.search_ui_search_rounds == DEFAULT_SEARCH_UI_SEARCH_ROUNDS:
            args.search_ui_search_rounds = STABILIZATION_SEARCH_UI_SEARCH_ROUNDS
        if args.search_ui_download_lifecycle_count == DEFAULT_SEARCH_UI_DOWNLOAD_LIFECYCLE_COUNT:
            args.search_ui_download_lifecycle_count = STABILIZATION_SEARCH_UI_DOWNLOAD_LIFECYCLE_COUNT

    if args.profile == "stabilization-stress-quick":
        if "shared-files-ui" in (args.suite or ()) and not args.shared_files_ui_scenario:
            args.shared_files_ui_scenario = list(SHARED_FILES_UI_SMOKE_STRESS_SCENARIOS)
        if args.rest_coverage_budget == "contract":
            args.rest_coverage_budget = "contract-stress"
        if args.rest_stress_duration_seconds == 30.0:
            args.rest_stress_duration_seconds = 15.0
        if args.rest_stress_concurrency == 4:
            args.rest_stress_concurrency = 2
        if args.rest_stress_max_failures == 1:
            args.rest_stress_max_failures = 0
        enable_default_rest_transport_adversity(args)
        if args.rest_leak_churn_budget == "off":
            args.rest_leak_churn_budget = "smoke"
        if args.rest_leak_churn_cycles is None:
            args.rest_leak_churn_cycles = 1
        if not args.rest_stop_start_after_churn:
            args.rest_stop_start_after_churn = True
        if args.rest_cold_start_dump_stress_waves == DEFAULT_REST_COLD_START_DUMP_STRESS_WAVES:
            args.rest_cold_start_dump_stress_waves = 1
        if args.rest_cold_start_dump_stress_searches_per_wave == DEFAULT_REST_COLD_START_DUMP_STRESS_SEARCHES_PER_WAVE:
            args.rest_cold_start_dump_stress_searches_per_wave = 2
        if args.rest_cold_start_dump_stress_max_concurrent_searches == DEFAULT_REST_COLD_START_DUMP_STRESS_MAX_CONCURRENT_SEARCHES:
            args.rest_cold_start_dump_stress_max_concurrent_searches = 2
        if args.rest_cold_start_dump_stress_downloads_per_wave == DEFAULT_REST_COLD_START_DUMP_STRESS_DOWNLOADS_PER_WAVE:
            args.rest_cold_start_dump_stress_downloads_per_wave = 20
        if args.rest_cold_start_dump_stress_downloads_per_search == DEFAULT_REST_COLD_START_DUMP_STRESS_DOWNLOADS_PER_SEARCH:
            args.rest_cold_start_dump_stress_downloads_per_search = 5
        if args.rest_cold_start_dump_stress_synthetic_queue_fill_count == DEFAULT_REST_COLD_START_DUMP_STRESS_SYNTHETIC_QUEUE_FILL_COUNT:
            args.rest_cold_start_dump_stress_synthetic_queue_fill_count = 25
        if args.rest_cold_start_dump_stress_post_drain_seconds == DEFAULT_REST_COLD_START_DUMP_STRESS_POST_DRAIN_SECONDS:
            args.rest_cold_start_dump_stress_post_drain_seconds = 5.0

    if args.profile == "cpu-heavy":
        if "shared-files-ui" in (args.suite or ()) and not args.shared_files_ui_scenario:
            args.shared_files_ui_scenario = list(SHARED_FILES_UI_FULL_STRESS_SCENARIOS)
        if args.shared_files_tree_stress_churn_cycles is None:
            args.shared_files_tree_stress_churn_cycles = 80
        args.shared_files_ui_cpu_profile = True
        args.shared_files_ui_cpu_profile_stack = True

    if args.profile == "cpu-heavy-quick":
        if "shared-files-ui" in (args.suite or ()) and not args.shared_files_ui_scenario:
            args.shared_files_ui_scenario = list(SHARED_FILES_UI_SMOKE_STRESS_SCENARIOS)
        if args.shared_files_tree_stress_churn_cycles is None:
            args.shared_files_tree_stress_churn_cycles = 8
        args.shared_files_ui_cpu_profile = True
        args.shared_files_ui_cpu_profile_stack = True

    if args.profile == "beta-release":
        if args.rest_cold_start_dump_stress_waves == DEFAULT_REST_COLD_START_DUMP_STRESS_WAVES:
            args.rest_cold_start_dump_stress_waves = BETA_RELEASE_REST_COLD_START_DUMP_STRESS_WAVES
        if args.rest_cold_start_dump_stress_searches_per_wave == DEFAULT_REST_COLD_START_DUMP_STRESS_SEARCHES_PER_WAVE:
            args.rest_cold_start_dump_stress_searches_per_wave = BETA_RELEASE_REST_COLD_START_DUMP_STRESS_SEARCHES_PER_WAVE
        if args.rest_cold_start_dump_stress_max_concurrent_searches == DEFAULT_REST_COLD_START_DUMP_STRESS_MAX_CONCURRENT_SEARCHES:
            args.rest_cold_start_dump_stress_max_concurrent_searches = BETA_RELEASE_REST_COLD_START_DUMP_STRESS_MAX_CONCURRENT_SEARCHES
        if args.rest_cold_start_dump_stress_downloads_per_wave == DEFAULT_REST_COLD_START_DUMP_STRESS_DOWNLOADS_PER_WAVE:
            args.rest_cold_start_dump_stress_downloads_per_wave = BETA_RELEASE_REST_COLD_START_DUMP_STRESS_DOWNLOADS_PER_WAVE
        if args.rest_cold_start_dump_stress_post_drain_seconds == DEFAULT_REST_COLD_START_DUMP_STRESS_POST_DRAIN_SECONDS:
            args.rest_cold_start_dump_stress_post_drain_seconds = BETA_RELEASE_REST_COLD_START_DUMP_STRESS_POST_DRAIN_SECONDS
    apply_godzilla_stage_default(args)


def apply_godzilla_stage_default(args: argparse.Namespace) -> None:
    """Fills the Godzilla stage only after profile-specific staged defaults can apply."""

    if args.godzilla_stage is None:
        args.godzilla_stage = DEFAULT_GODZILLA_STAGE


def build_python_command(python_executable: str) -> list[str]:
    """Builds the Python executable prefix, including `py -3` when needed."""

    command = [python_executable]
    if Path(python_executable).stem.lower() == "py":
        command.append("-3")
    return command


def build_suite_command(
    *,
    spec: SuiteSpec,
    scripts_dir: Path,
    python_executable: str,
    workspace_root: Path,
    configuration: str,
    artifacts_dir: Path,
    app_root: Path | None = None,
    app_exe: Path | None = None,
    seed_config_dir: Path | None = None,
    live_process_monitor_profile_dir: Path | None = None,
    startup_trace_mode: str = "required",
    shared_root: Path | None = None,
    preference_ui_directories_tree_stress: bool = False,
    shared_files_ui_scenarios: tuple[str, ...] | None = None,
    shared_files_tree_stress_churn_cycles: int | None = None,
    skip_live_seed_refresh: bool = False,
    rest_server_search_count: int = DEFAULT_REST_SEARCH_COUNT,
    rest_kad_search_count: int = DEFAULT_REST_SEARCH_COUNT,
    rest_download_trigger_count: int = DEFAULT_REST_DOWNLOAD_TRIGGER_COUNT,
    rest_search_method_override: str | None = None,
    rest_webserver_scheme: str = "https",
    rest_coverage_budget: str = "contract",
    rest_stress_budget: str = "smoke",
    rest_stress_duration_seconds: float = 30.0,
    rest_stress_concurrency: int = 4,
    rest_stress_max_failures: int = 1,
    rest_stress_request_timeout_seconds: float = 5.0,
    rest_socket_adversity_budget: str = "off",
    rest_tls_handshake_adversity_budget: str = "off",
    rest_leak_churn_budget: str = "off",
    rest_leak_churn_cycles: int | None = None,
    rest_stop_start_after_churn: bool = False,
    vpn_guard_live_config: Path | None = None,
    vpn_guard_allowed_public_ip_cidrs: str = "",
    vpn_guard_scenario: str = "success",
    vpn_guard_expected_startup_block: bool = False,
    multi_client_require_optional_clients: bool = False,
    multi_client_native_sx2: str | None = None,
    amule_revision: str | None = None,
    multi_client_native_size_boundary: str | None = None,
    p2p_bind_interface_name: str = "hide.me",
    p2p_bind_interface_address: str | None = None,
    godzilla_visible_ui: bool = False,
    godzilla_p2p_bind_interface_address: str | None = None,
    godzilla_cpu_profile: bool = False,
    godzilla_stage: str = DEFAULT_GODZILLA_STAGE,
    godzilla_vhd_runtime_root: str = "drive-letter",
    godzilla_total_client_count: int = DEFAULT_GODZILLA_TOTAL_CLIENT_COUNT,
    godzilla_peer_transfer_count: int = DEFAULT_GODZILLA_PEER_TRANSFER_COUNT,
    godzilla_harness_transfer_count: int = DEFAULT_GODZILLA_HARNESS_TRANSFER_COUNT,
    godzilla_emulebb_files: int = DEFAULT_GODZILLA_EMULEBB_FILES,
    godzilla_extra_emulebb_files: int = DEFAULT_GODZILLA_EXTRA_EMULEBB_FILES,
    godzilla_harness_files: int = DEFAULT_GODZILLA_HARNESS_FILES,
    godzilla_adverse_kill_cycles: int = DEFAULT_GODZILLA_ADVERSE_KILL_CYCLES,
    godzilla_adverse_kill_warmup_seconds: float = DEFAULT_GODZILLA_ADVERSE_KILL_WARMUP_SECONDS,
    godzilla_adverse_recovery_timeout_seconds: float = DEFAULT_GODZILLA_ADVERSE_RECOVERY_TIMEOUT_SECONDS,
    live_wire_inputs_file: Path | None = None,
    search_ui_search_rounds: int = DEFAULT_SEARCH_UI_SEARCH_ROUNDS,
    search_ui_download_lifecycle_count: int = DEFAULT_SEARCH_UI_DOWNLOAD_LIFECYCLE_COUNT,
    arr_direct_search_stress_count: int = DEFAULT_ARR_DIRECT_SEARCH_STRESS_COUNT,
    arr_prowlarr_search_stress_count: int = DEFAULT_ARR_PROWLARR_SEARCH_STRESS_COUNT,
    allow_prowlarr_live_search_availability_gap: bool = False,
    emule_connection_timeout_seconds: float = DEFAULT_EMULE_CONNECTION_TIMEOUT_SECONDS,
    arr_search_timeout_seconds: float = DEFAULT_ARR_SEARCH_TIMEOUT_SECONDS,
    document_download_timeout_seconds: float = DEFAULT_DOCUMENT_DOWNLOAD_TIMEOUT_SECONDS,
    media_acquisition_timeout_minutes: float = DEFAULT_MEDIA_ACQUISITION_TIMEOUT_MINUTES,
    arr_download_proof_mode: str = DEFAULT_ARR_DOWNLOAD_PROOF_MODE,
    radarr_movie_root: str | None = None,
    sonarr_series_root: str | None = None,
    rest_cold_start_dump_stress_waves: int = DEFAULT_REST_COLD_START_DUMP_STRESS_WAVES,
    rest_cold_start_dump_stress_searches_per_wave: int = DEFAULT_REST_COLD_START_DUMP_STRESS_SEARCHES_PER_WAVE,
    rest_cold_start_dump_stress_max_concurrent_searches: int = DEFAULT_REST_COLD_START_DUMP_STRESS_MAX_CONCURRENT_SEARCHES,
    rest_cold_start_dump_stress_search_observation_timeout_seconds: float = DEFAULT_REST_COLD_START_DUMP_STRESS_SEARCH_OBSERVATION_TIMEOUT_SECONDS,
    rest_cold_start_dump_stress_downloads_per_wave: int = DEFAULT_REST_COLD_START_DUMP_STRESS_DOWNLOADS_PER_WAVE,
    rest_cold_start_dump_stress_downloads_per_search: int = DEFAULT_REST_COLD_START_DUMP_STRESS_DOWNLOADS_PER_SEARCH,
    rest_cold_start_dump_stress_max_missing_download_triggers: int = DEFAULT_REST_COLD_START_DUMP_STRESS_MAX_MISSING_DOWNLOAD_TRIGGERS,
    rest_cold_start_dump_stress_synthetic_queue_fill_count: int = DEFAULT_REST_COLD_START_DUMP_STRESS_SYNTHETIC_QUEUE_FILL_COUNT,
    rest_cold_start_dump_stress_synthetic_queue_fill_size_bytes: int = DEFAULT_REST_COLD_START_DUMP_STRESS_SYNTHETIC_QUEUE_FILL_SIZE_BYTES,
    rest_cold_start_dump_stress_synthetic_queue_fill_batch_size: int = DEFAULT_REST_COLD_START_DUMP_STRESS_SYNTHETIC_QUEUE_FILL_BATCH_SIZE,
    rest_cold_start_dump_stress_target_completed_downloads: int = DEFAULT_REST_COLD_START_DUMP_STRESS_TARGET_COMPLETED_DOWNLOADS,
    rest_cold_start_dump_stress_completion_timeout_seconds: float = DEFAULT_REST_COLD_START_DUMP_STRESS_COMPLETION_TIMEOUT_SECONDS,
    rest_cold_start_dump_stress_max_active_downloads: int = DEFAULT_REST_COLD_START_DUMP_STRESS_MAX_ACTIVE_DOWNLOADS,
    rest_cold_start_dump_stress_allow_required_zero_result_searches: bool = False,
    rest_cold_start_dump_stress_skip_transfer_cleanup: bool = False,
    rest_cold_start_dump_stress_download_churn_interval_seconds: float = DEFAULT_REST_COLD_START_DUMP_STRESS_DOWNLOAD_CHURN_INTERVAL_SECONDS,
    rest_cold_start_dump_stress_download_remove_count_per_churn: int = DEFAULT_REST_COLD_START_DUMP_STRESS_DOWNLOAD_REMOVE_COUNT_PER_CHURN,
    rest_cold_start_dump_stress_resource_monitor_interval_seconds: float = DEFAULT_REST_COLD_START_DUMP_STRESS_RESOURCE_MONITOR_INTERVAL_SECONDS,
    rest_cold_start_dump_stress_post_drain_seconds: float = DEFAULT_REST_COLD_START_DUMP_STRESS_POST_DRAIN_SECONDS,
    rest_cold_start_dump_stress_tool_timeout_seconds: float = DEFAULT_REST_COLD_START_DUMP_STRESS_TOOL_TIMEOUT_SECONDS,
    rest_cold_start_dump_stress_enable_umdh: bool = False,
    rest_cold_start_dump_stress_skip_umdh_diffs: bool = False,
    rest_cold_start_dump_stress_cpu_profile: bool = False,
    rest_cold_start_dump_stress_cpu_profile_max_file_mb: int = DEFAULT_REST_COLD_START_DUMP_STRESS_CPU_PROFILE_MAX_FILE_MB,
    rest_cold_start_dump_stress_cpu_profile_stack: bool = False,
    rest_cold_start_dump_stress_cpu_profile_stack_min_hits: int = DEFAULT_REST_COLD_START_DUMP_STRESS_CPU_PROFILE_STACK_MIN_HITS,
    rest_cold_start_dump_stress_cpu_profile_symbols_required: bool = True,
    rest_cold_start_dump_stress_skip_dumps: bool = False,
    local_kad_bootstrap_mode: str = "rest",
    local_kad_nodes_dat_fixture_mode: str = "valid",
    resource_ui_language_timeout_seconds: float = DEFAULT_RESOURCE_UI_LANGUAGE_TIMEOUT_SECONDS,
    mounted_shared_root: Path | None = None,
    admin_volume_fixtures: bool = False,
    vhd_size_mb: int = 256,
    mount_root: Path | None = None,
    keep_admin_fixtures: bool = False,
    dependency_mode: str = "cache-only",
    dependency_channel: str = "pinned",
    dependency_cache_root: Path | None = None,
    refresh_dependencies: bool = False,
    ed2k_server_exe: Path | None = None,
    client2_app_exe: Path | None = None,
    prowlarr_exe: Path | None = None,
    radarr_exe: Path | None = None,
    sonarr_exe: Path | None = None,
    lan_bind_addr: str | None = None,
    fail_fast: bool = False,
) -> list[str]:
    """Builds one child suite command line."""

    command = build_python_command(python_executable)
    command.extend(
        [
            str((scripts_dir / spec.script_name).resolve()),
            "--configuration",
            configuration,
            "--artifacts-dir",
            str((artifacts_dir / spec.name).resolve()),
        ]
    )
    if app_root is not None:
        command.extend(["--app-root", str(app_root.resolve())])
    if spec.name == "local-parity-swarm-matrix" and client2_app_exe is not None:
        # A mixed selection may have a standard app or installer as the primary.
        app_exe = client2_app_exe
    if app_exe is not None:
        command.extend(["--app-exe", str(app_exe.resolve())])
    if seed_config_dir is not None:
        command.extend(["--profile-seed-dir", str(seed_config_dir.resolve())])
        if spec.name == "live-process-monitor" and live_process_monitor_profile_dir is None:
            command.extend(["--profile-dir", str(seed_config_dir.parent.resolve())])
    if spec.name == "live-process-monitor" and live_process_monitor_profile_dir is not None:
        command.extend(["--profile-dir", str(live_process_monitor_profile_dir.resolve())])
    if lan_bind_addr and spec.name in LAN_BIND_ADDR_SUITE_NAMES:
        command.extend(["--lan-bind-addr", lan_bind_addr])
    if spec.accepts_startup_trace_mode:
        command.extend(["--startup-trace-mode", startup_trace_mode])
    if spec.accepts_shared_root and shared_root is not None:
        command.extend(["--shared-root", str(shared_root.resolve())])
    if spec.accepts_mounted_shared_root and mounted_shared_root is not None:
        command.extend(["--mounted-shared-root", str(mounted_shared_root.resolve())])
    if spec.requires_admin_volume_fixtures or spec.accepts_admin_volume_fixtures:
        if admin_volume_fixtures:
            command.append("--admin-volume-fixtures")
        if spec.is_arr_emulebb:
            suite_vhd_size_mb = max(vhd_size_mb, DEFAULT_ARR_CONTROLLER_STORAGE_VHD_SIZE_MB)
        elif spec.name == "godzilla-local-swarm":
            suite_vhd_size_mb = max(vhd_size_mb, DEFAULT_GODZILLA_VHD_SIZE_MB)
        else:
            suite_vhd_size_mb = vhd_size_mb
        command.extend(["--vhd-size-mb", str(suite_vhd_size_mb)])
        if mount_root is not None:
            command.extend(["--mount-root", str(mount_root.resolve())])
        if keep_admin_fixtures:
            command.append("--keep-admin-fixtures")
    if spec.name == "preference-ui" and preference_ui_directories_tree_stress:
        command.append("--directories-tree-stress")
        if shared_root is not None:
            command.extend(["--shared-root", str(shared_root.resolve())])
    if spec.is_resource_ui_smoke:
        release_languages_json = workspace_root.parent.parent / "repos" / "emulebb-tooling" / "helpers" / "rc-release-languages.json"
        command.extend(["--release-languages-json", str(release_languages_json.resolve())])
        command.extend(["--language-scope", "release"])
        command.extend(["--language-timeout-seconds", str(resource_ui_language_timeout_seconds)])
        if fail_fast:
            command.append("--fail-fast-languages")
    if spec.name == "shared-files-ui" and shared_files_tree_stress_churn_cycles is not None:
        command.extend(["--tree-stress-churn-cycles", str(shared_files_tree_stress_churn_cycles)])
    scenario_names = shared_files_ui_scenarios if spec.name == "shared-files-ui" and shared_files_ui_scenarios else spec.scenarios
    if spec.name == "shared-files-ui" and admin_volume_fixtures and not shared_files_ui_scenarios:
        scenario_names = tuple(dict.fromkeys((*scenario_names, *SHARED_FILES_UI_ADMIN_SCENARIOS)))
    for scenario in scenario_names:
        command.extend(["--scenario", scenario])
    if spec.uses_live_seed_refresh and skip_live_seed_refresh:
        command.append("--skip-live-seed-refresh")
    if spec.is_rest_api:
        if live_wire_inputs_file is not None:
            command.extend(["--live-wire-inputs-file", str(live_wire_inputs_file.resolve())])
        command.extend(["--server-search-count", str(rest_server_search_count)])
        command.extend(["--kad-search-count", str(rest_kad_search_count)])
        command.extend(["--live-download-trigger-count", str(rest_download_trigger_count)])
        if rest_search_method_override:
            command.extend(["--search-method-override", rest_search_method_override])
        command.extend(["--webserver-scheme", rest_webserver_scheme])
        command.extend(["--rest-coverage-budget", rest_coverage_budget])
        command.extend(["--rest-stress-budget", rest_stress_budget])
        command.extend(["--rest-stress-duration-seconds", str(rest_stress_duration_seconds)])
        command.extend(["--rest-stress-concurrency", str(rest_stress_concurrency)])
        command.extend(["--rest-stress-max-failures", str(rest_stress_max_failures)])
        command.extend(["--rest-stress-request-timeout-seconds", str(rest_stress_request_timeout_seconds)])
        command.extend(["--rest-socket-adversity-budget", rest_socket_adversity_budget])
        command.extend(["--rest-tls-handshake-adversity-budget", rest_tls_handshake_adversity_budget])
        command.extend(["--rest-leak-churn-budget", rest_leak_churn_budget])
        if rest_leak_churn_cycles is not None:
            command.extend(["--rest-leak-churn-cycles", str(rest_leak_churn_cycles)])
        if rest_stop_start_after_churn:
            command.append("--rest-stop-start-after-churn")
        if vpn_guard_live_config is not None:
            command.extend(["--vpn-guard-live-config", str(vpn_guard_live_config.resolve())])
        if vpn_guard_scenario != "off":
            command.append("--vpn-guard-enabled")
        if vpn_guard_scenario != "off" and vpn_guard_allowed_public_ip_cidrs:
            command.extend(["--vpn-guard-allowed-public-ip-cidrs", vpn_guard_allowed_public_ip_cidrs])
        command.extend(["--vpn-guard-scenario", vpn_guard_scenario])
        if vpn_guard_expected_startup_block:
            command.append("--vpn-guard-expected-startup-block")
        command.append("--enable-upnp")
        if p2p_bind_interface_name:
            command.extend(["--p2p-bind-interface-name", p2p_bind_interface_name])
    if spec.is_auto_browse:
        if live_wire_inputs_file is not None:
            command.extend(["--live-wire-inputs-file", str(live_wire_inputs_file.resolve())])
    if spec.is_auto_browse and p2p_bind_interface_name:
        command.extend(["--p2p-bind-interface-name", p2p_bind_interface_name])
    if (
        spec.accepts_vpn_guard_profile
        and not spec.is_rest_api
        and vpn_guard_scenario != "off"
        and p2p_bind_interface_name
    ):
        command.append("--vpn-guard-enabled")
        if vpn_guard_allowed_public_ip_cidrs:
            command.extend(["--vpn-guard-allowed-public-ip-cidrs", vpn_guard_allowed_public_ip_cidrs])
    if spec.is_package_helper_integration:
        command.extend(["--dependency-mode", dependency_mode])
        command.extend(["--dependency-channel", dependency_channel])
        if dependency_cache_root is not None:
            command.extend(["--dependency-cache-root", str(live_dependencies.dependency_cache_root(dependency_cache_root))])
        if refresh_dependencies:
            command.append("--refresh-dependencies")
        if prowlarr_exe is not None:
            command.extend(["--prowlarr-exe", str(prowlarr_exe.resolve())])
        if radarr_exe is not None:
            command.extend(["--radarr-exe", str(radarr_exe.resolve())])
        if sonarr_exe is not None:
            command.extend(["--sonarr-exe", str(sonarr_exe.resolve())])
    if spec.is_search_ui_live:
        if live_wire_inputs_file is not None:
            command.extend(["--live-wire-inputs-file", str(live_wire_inputs_file.resolve())])
        if p2p_bind_interface_name:
            command.extend(["--p2p-bind-interface-name", p2p_bind_interface_name])
        command.extend(["--ui-search-rounds", str(search_ui_search_rounds)])
        command.extend(["--ui-download-lifecycle-count", str(search_ui_download_lifecycle_count)])
    if spec.name == "multi-client-p2p-matrix" and multi_client_require_optional_clients:
        command.append("--require-optional-clients")
    id_change = NATIVE_ID_CHANGE_SUITES.get(spec.name)
    if amule_revision and (
        spec.name in {"multi-client-p2p-matrix", NATIVE_ED2K_FILE_METADATA_SUITE, "native-kad-buddy-rotation",
                       "native-kad-buddy-rendezvous", "native-kad-buddy-promotion", "native-kad-buddy-fallback",
                       "native-kad-buddy-mixed-promotion",
                       "native-kad-tcp-check-amule", "native-kad-buddy-reask-relay-amule",
                       "native-kad-buddy-crypt-stock", "native-kad-buddy-crypt-amule",
                       "native-kad-buddy-nat", "native-kad-buddy-nat-restricted",
                       "native-kad-buddy-nat-quic", "native-kad-buddy-nat-utp"}
        or spec.name.startswith(("native-kad-verify-amule-", "native-kad-source-replay-"))
        or (id_change is not None and id_change[1] == "amule")
        or spec.name in {
            "native-ed2k-secure-ident-amule", "native-ed2k-listener-amule", "native-ed2k-queued-grant-amule",
            "native-ed2k-smart-id-amule", "native-ed2k-late-file-amule",
        }
    ):
        command.extend(["--amule-revision", amule_revision])
    native_matrix_selection = multi_client_native_sx2 or multi_client_native_size_boundary
    if spec.name == NATIVE_ED2K_FILE_METADATA_SUITE:
        command.extend([
            "--fixture-size-bytes", "77824000",
            "--verify-native-partial-threshold",
            "--verify-native-large-file-status",
            "--require-scenario", "rust-downloads-from-stock-emule",
            "--require-scenario", "rust-downloads-from-amule",
        ])
    if spec.name == "multi-client-p2p-matrix" and native_matrix_selection is not None:
        command.append("--verify-native-sx2-callback" if multi_client_native_sx2 else "--verify-native-size-boundary")
        if native_matrix_selection in {"stock", "both"}:
            command.extend(["--require-scenario", "rust-downloads-from-stock-emule"])
        if native_matrix_selection in {"amule", "both"}:
            command.extend(["--require-scenario", "rust-downloads-from-amule"])
    if spec.name == "deterministic-two-client-transfer":
        command.extend(["--protocol-case", "obfuscated-preferred"])
    if spec.name == NATIVE_DUPLICATE_BLOCKS:
        command.extend([
            "--protocol-case", "plain-server-plain-clients", "--verify-duplicate-blocks",
            "--fixture-size-bytes", "12582912",
        ])
    if spec.name == NATIVE_ED2K_LEGACY_OFFERS_SUITE:
        command.extend(["--client2-identity", "stock_emule", "--verify-legacy-offer-budget"])
    if spec.name == NATIVE_ED2K_UNLIMITED_OFFERS_SUITE:
        command.extend(["--client2-identity", "stock_emule", "--verify-unlimited-offers"])
    if spec.name == NATIVE_ED2K_DELAYED_OFFERS_SUITE:
        command.extend(["--client2-identity", "stock_emule", "--verify-delayed-offers"])
    if spec.name == NATIVE_ED2K_PHRASE_SEARCH_SUITE:
        command.extend(["--client2-identity", "stock_emule", "--verify-search-phrases"])
    if spec.name == NATIVE_ED2K_BUDDY_CALLBACK_SUITE:
        command.extend([
            "--protocol-case", "plain-server-plain-clients",
            "--transfer-scenario", "buddy-callback",
        ])
    if spec.name in {"native-ed2k-smart-id-stock", "native-ed2k-smart-id-amule"}:
        identity = "stock_emule" if spec.name.endswith("-stock") else "amule"
        command.extend(["--client2-identity", identity, "--transfer-scenario", "native-smart-id"])
    if spec.name in {"native-ed2k-listener-stock", "native-ed2k-listener-amule"}:
        identity = "stock_emule" if spec.name.endswith("-stock") else "amule"
        command.extend(["--client2-identity", identity, "--transfer-scenario", "native-peer-listener"])
    if spec.name in {"native-ed2k-secure-ident-stock", "native-ed2k-secure-ident-amule"}:
        identity = "stock_emule" if spec.name.endswith("-stock") else "amule"
        command.extend([
            "--client2-identity", identity, "--verify-native-identity", "--fixture-size-bytes", "2097152",
        ])
    if spec.name in {"native-ed2k-queued-grant-stock", "native-ed2k-queued-grant-amule"}:
        identity = "stock_emule" if spec.name.endswith("-stock") else "amule"
        command.extend([
            "--client2-identity", identity, "--verify-queued-grant", "--fixture-size-bytes", "262144",
        ])
    if id_change is not None:
        case, identity = id_change
        command.extend([
            "--client2-identity", identity, "--verify-native-id-change", case, "--fixture-size-bytes", "262144",
        ])
    if spec.name in NATIVE_LATE_FILES:
        identity = "amule" if spec.name.endswith("-amule") else "stock_emule"
        command.extend([
            "--client2-identity", identity, "--verify-native-late-file", "--fixture-size-bytes", "2097152",
        ])
    if spec.name == NATIVE_SX2_CLOCK:
        command.extend([
            "--client2-identity", "stock_emule", "--verify-native-sx2-clock", "--fixture-size-bytes", "262144",
        ])
    if spec.name == "native-download-slot-recycle":
        command.extend([
            "--client2-identity", "stock_emule",
            "--transfer-scenario", "native-sx2-callback",
            "--verify-download-slot-recycle",
        ])
    firewall_case = {
        "native-kad-firewall-disconnect": "disconnect",
        "native-kad-firewall-keyed-probe": "keyed-probe",
        "native-kad-firewall-translation": "translation",
        "native-kad-firewall-silence": "silent",
        "native-kad-firewall-recovery": "recovery",
        "native-kad-buddy-readiness": "buddy",
        "native-kad-buddy-rotation": "buddy-rotation",
        "native-kad-stock-buddy-rotation": "stock-buddy-rotation",
        "native-kad-buddy-rendezvous": "buddy-rendezvous",
        "native-kad-buddy-nat": "buddy-nat",
        "native-kad-buddy-nat-restricted": "buddy-nat-restricted",
        "native-kad-buddy-nat-quic": "buddy-nat-quic",
        "native-kad-buddy-nat-utp": "buddy-nat-utp",
        "native-kad-buddy-promotion": "buddy-promotion",
        "native-kad-buddy-mixed-promotion": "buddy-mixed-promotion",
        "native-kad-stock-buddy-promotion": "stock-buddy-promotion",
        "native-kad-buddy-fallback": "buddy-fallback",
        "native-kad-stock-buddy-fallback": "stock-buddy-fallback",
        "native-kad-tcp-check-stock": "tcp-check-stock",
        "native-kad-tcp-check-amule": "tcp-check-amule",
        "native-kad-buddy-crypt-stock": "buddy-crypt-stock",
        "native-kad-buddy-crypt-amule": "buddy-crypt-amule",
        "native-kad-buddy-reask-relay-stock": "buddy-reask-relay-stock",
        "native-kad-buddy-reask-relay-amule": "buddy-reask-relay-amule",
        "native-kad-buddy-reask-requester-stock": "buddy-reask-requester-stock",
        "native-kad-buddy-serving": "buddy-serving",
        "native-kad-buddy-capacity": "buddy-capacity",
        "native-kad-target-correlation": "correlation",
        "native-kad-verify-stock-disabled": "verify-stock-disabled",
        "native-kad-verify-stock-enabled": "verify-stock-enabled",
        "native-kad-verify-amule-disabled": "verify-amule-disabled",
        "native-kad-verify-amule-enabled": "verify-amule-enabled",
    }.get(spec.name)
    if firewall_case:
        command.extend(["--native-firewall-case", firewall_case])
    if spec.name.startswith(("native-kad-source-replay-", "native-kad-stock-replay-")):
        prefix = "stock-" if spec.name.startswith("native-kad-stock-") else ""
        command.extend(["--native-source-replay", prefix + spec.name.rsplit("-", 1)[1]])
    if spec.name.startswith("native-kad-direct-callback-"):
        command.extend(["--native-direct-callback", spec.name.removeprefix("native-kad-direct-callback-")])
    if spec.name.startswith("native-kad-queued-callback-"):
        command.extend(["--native-queued-callback", spec.name.removeprefix("native-kad-queued-callback-")])
    if spec.name == "native-kad-ingress-admission":
        command.append("--native-ingress-admission")
    if spec.name in ED2K_SERVER_EXE_SUITE_NAMES and ed2k_server_exe is not None:
        command.extend(["--ed2k-server-exe", str(ed2k_server_exe.resolve())])
    if spec.name in CLIENT2_APP_EXE_SUITE_NAMES and client2_app_exe is not None:
        command.extend(["--client2-app-exe", str(client2_app_exe.resolve())])
    if (
        spec.name
        in {
            "deterministic-two-client-transfer",
            "multi-client-p2p-matrix",
            "godzilla-local-swarm",
            "local-ed2k-search-soak",
            "local-ed2k-chaos-mode",
            "local-kad-swarm",
            "local-kad-mixed-client-swarm",
        }
        and p2p_bind_interface_name
        and p2p_bind_interface_name != "hide.me"
        and not (spec.name == "multi-client-p2p-matrix" and multi_client_native_sx2)
    ):
        command.extend(["--p2p-bind-interface-name", p2p_bind_interface_name])
    if (
        spec.name
        in {
            "deterministic-two-client-transfer",
            "multi-client-p2p-matrix",
            "godzilla-local-swarm",
            "local-ed2k-search-soak",
            "local-ed2k-chaos-mode",
            "local-kad-swarm",
            "local-kad-mixed-client-swarm",
        }
        and p2p_bind_interface_address
        and not (spec.name == "godzilla-local-swarm" and godzilla_p2p_bind_interface_address)
        and not (spec.name == "multi-client-p2p-matrix" and multi_client_native_sx2)
    ):
        command.extend(["--p2p-bind-interface-address", p2p_bind_interface_address])
    if spec.name == "local-parity-swarm-matrix":
        command.extend([
            "--mfc-count", "1", "--rust-count", "2", "--queue-slot-cap", "1",
            "--cell", "transfer", "--cell", "queuing",
        ])
    if spec.name == "godzilla-local-swarm":
        if godzilla_visible_ui:
            command.append("--visible-ui")
        if godzilla_p2p_bind_interface_address:
            command.extend(["--p2p-bind-interface-address", godzilla_p2p_bind_interface_address])
        if godzilla_cpu_profile:
            command.append("--cpu-profile")
        command.extend(["--stage", godzilla_stage])
        command.extend(["--vhd-runtime-root", godzilla_vhd_runtime_root])
        command.extend(["--total-client-count", str(godzilla_total_client_count)])
        command.extend(["--peer-transfer-count", str(godzilla_peer_transfer_count)])
        command.extend(["--harness-transfer-count", str(godzilla_harness_transfer_count)])
        command.extend(["--emulebb-files", str(godzilla_emulebb_files)])
        command.extend(["--extra-emulebb-files", str(godzilla_extra_emulebb_files)])
        command.extend(["--harness-files", str(godzilla_harness_files)])
        command.extend(["--adverse-kill-cycles", str(godzilla_adverse_kill_cycles)])
        command.extend(["--adverse-kill-warmup-seconds", str(godzilla_adverse_kill_warmup_seconds)])
        command.extend(["--adverse-recovery-timeout-seconds", str(godzilla_adverse_recovery_timeout_seconds)])
    if spec.name == "local-kad-swarm":
        command.extend(["--bootstrap-mode", local_kad_bootstrap_mode])
        command.extend(["--nodes-dat-fixture-mode", local_kad_nodes_dat_fixture_mode])
        if local_kad_nodes_dat_fixture_mode == "truncated":
            command.extend(["--min-contacts-per-client", "0"])
    if spec.is_prowlarr_emulebb:
        if live_wire_inputs_file is not None:
            command.extend(["--live-wire-inputs-file", str(live_wire_inputs_file.resolve())])
        command.extend(["--rest-webserver-scheme", rest_webserver_scheme])
        command.extend(["--rest-ready-timeout-seconds", str(emule_connection_timeout_seconds)])
        command.extend(["--emule-connection-timeout-seconds", str(emule_connection_timeout_seconds)])
        command.extend(["--result-timeout-seconds", str(arr_search_timeout_seconds)])
        command.extend(["--document-download-timeout-seconds", str(document_download_timeout_seconds)])
        command.extend(["--direct-search-stress-count", str(arr_direct_search_stress_count)])
        command.extend(["--prowlarr-search-stress-count", str(arr_prowlarr_search_stress_count)])
        if allow_prowlarr_live_search_availability_gap:
            command.append("--allow-live-search-availability-gap")
        command.append("--enable-upnp")
        if p2p_bind_interface_name:
            command.extend(["--p2p-bind-interface-name", p2p_bind_interface_name])
    if spec.is_arr_emulebb:
        if live_wire_inputs_file is not None:
            command.extend(["--live-wire-inputs-file", str(live_wire_inputs_file.resolve())])
        command.extend(["--rest-webserver-scheme", rest_webserver_scheme])
        command.extend(["--rest-ready-timeout-seconds", str(emule_connection_timeout_seconds)])
        command.extend(["--emule-connection-timeout-seconds", str(emule_connection_timeout_seconds)])
        command.extend(["--result-timeout-seconds", str(arr_search_timeout_seconds)])
        command.extend(["--radarr-release-timeout-seconds", str(arr_search_timeout_seconds)])
        command.extend(["--acquisition-timeout-minutes", str(media_acquisition_timeout_minutes)])
        command.extend(["--download-proof-mode", arr_download_proof_mode])
        if spec.name in {"radarr-emulebb", "radarr-emulebb-local"} and radarr_movie_root is not None:
            command.extend(["--radarr-movie-root", str(radarr_movie_root)])
        if spec.name in {"sonarr-emulebb", "sonarr-emulebb-local"} and sonarr_series_root is not None:
            command.extend(["--sonarr-series-root", str(sonarr_series_root)])
        if prowlarr_exe is not None:
            command.extend(["--prowlarr-exe", str(prowlarr_exe.resolve())])
        if radarr_exe is not None:
            command.extend(["--radarr-exe", str(radarr_exe.resolve())])
        if sonarr_exe is not None:
            command.extend(["--sonarr-exe", str(sonarr_exe.resolve())])
        command.append("--enable-upnp")
        if p2p_bind_interface_name and spec.name not in {"radarr-emulebb-local", "sonarr-emulebb-local"}:
            command.extend(["--p2p-bind-interface-name", p2p_bind_interface_name])
        if p2p_bind_interface_address and spec.name in {"radarr-emulebb-local", "sonarr-emulebb-local"}:
            command.extend(["--p2p-bind-interface-address", p2p_bind_interface_address])
    if spec.is_rest_cold_start_dump_stress:
        if live_wire_inputs_file is not None:
            command.extend(["--live-wire-inputs-file", str(live_wire_inputs_file.resolve())])
        command.append("--enable-upnp")
        if p2p_bind_interface_name:
            command.extend(["--p2p-bind-interface-name", p2p_bind_interface_name])
        command.extend(["--waves", str(rest_cold_start_dump_stress_waves)])
        command.extend(["--searches-per-wave", str(rest_cold_start_dump_stress_searches_per_wave)])
        command.extend(["--max-concurrent-searches", str(rest_cold_start_dump_stress_max_concurrent_searches)])
        command.extend(["--search-observation-timeout-seconds", str(rest_cold_start_dump_stress_search_observation_timeout_seconds)])
        command.extend(["--downloads-per-wave", str(rest_cold_start_dump_stress_downloads_per_wave)])
        command.extend(["--downloads-per-search", str(rest_cold_start_dump_stress_downloads_per_search)])
        command.extend(["--max-missing-download-triggers", str(rest_cold_start_dump_stress_max_missing_download_triggers)])
        command.extend(["--synthetic-queue-fill-count", str(rest_cold_start_dump_stress_synthetic_queue_fill_count)])
        command.extend(["--synthetic-queue-fill-size-bytes", str(rest_cold_start_dump_stress_synthetic_queue_fill_size_bytes)])
        command.extend(["--synthetic-queue-fill-batch-size", str(rest_cold_start_dump_stress_synthetic_queue_fill_batch_size)])
        command.extend(["--target-completed-downloads", str(rest_cold_start_dump_stress_target_completed_downloads)])
        command.extend(["--completion-timeout-seconds", str(rest_cold_start_dump_stress_completion_timeout_seconds)])
        command.extend(["--max-active-downloads", str(rest_cold_start_dump_stress_max_active_downloads)])
        if rest_cold_start_dump_stress_allow_required_zero_result_searches:
            command.append("--allow-required-zero-result-searches")
        if rest_cold_start_dump_stress_skip_transfer_cleanup:
            command.append("--skip-transfer-cleanup")
        command.extend(["--download-churn-interval-seconds", str(rest_cold_start_dump_stress_download_churn_interval_seconds)])
        command.extend(["--download-remove-count-per-churn", str(rest_cold_start_dump_stress_download_remove_count_per_churn)])
        command.extend(["--resource-monitor-interval-seconds", str(rest_cold_start_dump_stress_resource_monitor_interval_seconds)])
        command.extend(["--post-drain-seconds", str(rest_cold_start_dump_stress_post_drain_seconds)])
        command.extend(["--tool-timeout-seconds", str(rest_cold_start_dump_stress_tool_timeout_seconds)])
        if rest_cold_start_dump_stress_enable_umdh:
            command.append("--enable-umdh")
        if rest_cold_start_dump_stress_skip_umdh_diffs:
            command.append("--skip-umdh-diffs")
        if rest_cold_start_dump_stress_cpu_profile:
            command.append("--cpu-profile")
        command.extend(["--cpu-profile-max-file-mb", str(rest_cold_start_dump_stress_cpu_profile_max_file_mb)])
        if rest_cold_start_dump_stress_cpu_profile_stack:
            command.append("--cpu-profile-stack")
        command.extend(["--cpu-profile-stack-min-hits", str(rest_cold_start_dump_stress_cpu_profile_stack_min_hits)])
        if not rest_cold_start_dump_stress_cpu_profile_symbols_required:
            command.append("--no-cpu-profile-symbols-required")
        if rest_cold_start_dump_stress_skip_dumps:
            command.append("--skip-dumps")
    if spec.name == "local-dumps-crash-smoke" and p2p_bind_interface_name:
        command.extend(["--p2p-bind-interface-name", p2p_bind_interface_name])
    if spec.name in {"vhd-profile-durability", "live-process-monitor"} and p2p_bind_interface_name:
        command.extend(["--p2p-bind-interface-name", p2p_bind_interface_name])
    return command


def run_suite_command(command: list[str]) -> int:
    """Wait for the child suite's own verdict and clean up on cancellation."""

    # WHY: descendants must inherit the CI process group to receive SIGTERM directly.
    process = subprocess.Popen(command)
    try:
        return process.wait()
    except (KeyboardInterrupt, SystemExit):
        terminate_suite_child(process, command)
        try:
            process.wait(timeout=10.0)
        except subprocess.TimeoutExpired:
            pass
        raise


def build_vpn_guard_hook_context(
    *,
    app_exe: Path,
    p2p_bind_interface_name: str,
    allowed_public_ip_cidrs: str,
) -> dict[str, str]:
    """Builds placeholders for campaign-level VPN Guard hooks."""

    return {
        "app_exe": str(app_exe.resolve()),
        "p2p_bind_interface_name": p2p_bind_interface_name,
        "allowed_public_ip_cidrs": allowed_public_ip_cidrs,
    }


def run_vpn_guard_hook_sequence(config: dict[str, object], names: tuple[str, ...], context: dict[str, str]) -> list[dict[str, object]]:
    """Runs one ordered VPN Guard hook sequence and requires configured hooks to pass."""

    results: list[dict[str, object]] = []
    for name in names:
        result = vpn_guard_live.run_hook(config, name, context)
        vpn_guard_live.require_hook_ok(result)
        results.append(result)
    return results


def setup_vpn_guard_campaign_scenario(
    config: dict[str, object] | None,
    scenario: str,
    context: dict[str, str],
) -> list[dict[str, object]]:
    """Applies the requested VPN Guard state before one live-wire suite."""

    if config is None or scenario == "off":
        return []
    if scenario == "vpn-off":
        return run_vpn_guard_hook_sequence(config, ("removeAllowlistEmulebb", "disconnect", "checkDisconnected"), context)
    if scenario == "not-allowlisted":
        return run_vpn_guard_hook_sequence(config, ("connect", "removeAllowlistEmulebb", "checkConnected", "checkNotAllowlisted"), context)
    return run_vpn_guard_hook_sequence(config, ("connect", "allowlistEmulebb", "checkConnected", "checkAllowlisted"), context)


def restore_vpn_guard_campaign_scenario(
    config: dict[str, object] | None,
    scenario: str,
    context: dict[str, str],
) -> list[dict[str, object]]:
    """Restores the operator VPN state after one live-wire suite."""

    if config is None or scenario == "off":
        return []
    return run_vpn_guard_hook_sequence(config, ("connect", "allowlistEmulebb", "checkConnected", "checkAllowlisted"), context)


def child_command_markers(command: list[str]) -> list[str]:
    """Returns command-line markers that identify one live-suite child root."""

    markers = [Path(command[0]).name] if command else []
    for argument in command[1:]:
        path_name = Path(argument).name
        if path_name.endswith(".py"):
            markers.append(path_name)
            break
    return markers


def terminate_suite_child(process: subprocess.Popen, command: list[str]) -> dict[str, object]:
    """Stop the owned child without signalling the shared POSIX process group."""

    if os.name == "nt":
        try:
            return windows_processes.terminate_process_tree(
                process.pid,
                expected_command_line_markers=child_command_markers(command),
            )
        except Exception as exc:
            return {
                "command": "wmi-terminate",
                "return_code": 1,
                "error": str(exc) or repr(exc),
                "type": type(exc).__name__,
            }
    try:
        process.kill()
        return {"command": "kill", "return_code": 0}
    except OSError as exc:
        return {"command": "kill", "return_code": 1, "error": str(exc)}


@dataclass(frozen=True)
class SuiteCpuProfileOptions:
    """Resolved CPU profiling settings for one aggregate child suite."""

    enabled: bool
    source: str
    max_file_mb: int
    stack: bool
    stack_min_hits: int
    symbols_required: bool


def resolve_suite_cpu_profile_options(spec: SuiteSpec, args: argparse.Namespace) -> SuiteCpuProfileOptions:
    """Returns the effective CPU profiling settings for one child suite."""

    if bool(args.profile_cpu) and spec.name in CPU_PROFILED_SUITE_NAMES:
        return SuiteCpuProfileOptions(
            enabled=True,
            source="profile-cpu",
            max_file_mb=args.profile_cpu_max_file_mb,
            stack=bool(args.profile_cpu_stack),
            stack_min_hits=args.profile_cpu_stack_min_hits,
            symbols_required=bool(args.profile_symbols_required),
        )
    if spec.name == "shared-files-ui" and bool(args.shared_files_ui_cpu_profile):
        return SuiteCpuProfileOptions(
            enabled=True,
            source="shared-files-ui-cpu-profile",
            max_file_mb=args.shared_files_ui_cpu_profile_max_file_mb,
            stack=bool(args.shared_files_ui_cpu_profile_stack),
            stack_min_hits=args.shared_files_ui_cpu_profile_stack_min_hits,
            symbols_required=bool(args.shared_files_ui_cpu_profile_symbols_required),
        )
    return SuiteCpuProfileOptions(
        enabled=False,
        source="disabled",
        max_file_mb=args.profile_cpu_max_file_mb,
        stack=False,
        stack_min_hits=args.profile_cpu_stack_min_hits,
        symbols_required=True,
    )


def should_profile_shared_files_ui_suite(spec: SuiteSpec, args: argparse.Namespace) -> bool:
    """Returns whether the shared-files UI child suite should run under ETW CPU profiling."""

    return spec.name == "shared-files-ui" and resolve_suite_cpu_profile_options(spec, args).enabled


def run_suite_command_with_optional_cpu_profile(
    command: list[str],
    *,
    spec: SuiteSpec,
    args: argparse.Namespace,
    child_artifacts_dir: Path,
    app_exe: Path,
) -> tuple[int, dict[str, object] | None]:
    """Runs one child suite, optionally wrapped in a bounded xperf CPU profile."""

    profile_options = resolve_suite_cpu_profile_options(spec, args)
    if not profile_options.enabled:
        return run_suite_command(command), None

    profile_paths = cpu_profile.build_cpu_profile_paths(child_artifacts_dir)
    profile_result: dict[str, object] = {
        "enabled": True,
        "tool": "xperf",
        "source": profile_options.source,
        "profile_paths": {
            "etl": str(profile_paths.etl_path),
            "detail": str(profile_paths.detail_path),
            "summary": str(profile_paths.summary_path),
            "stack": str(profile_paths.stack_path),
        },
        "max_file_mb": profile_options.max_file_mb,
        "stack": profile_options.stack,
        "stack_min_hits": profile_options.stack_min_hits,
    }
    tools = cpu_profile.discover_cpu_profile_tools()
    if not tools.xperf:
        profile_result["status"] = "failed"
        profile_result["error"] = "xperf was not found."
        return run_suite_command(command), profile_result

    pdb_path = cpu_profile.resolve_app_pdb_path(app_exe)
    if profile_options.symbols_required and not pdb_path.is_file():
        profile_result["status"] = "failed"
        profile_result["error"] = f"Required app symbols were not found: {pdb_path}"
        return run_suite_command(command), profile_result

    start = cpu_profile.start_cpu_profile(
        tools=tools,
        paths=profile_paths,
        max_file_mb=profile_options.max_file_mb,
        timeout_seconds=30.0,
    )
    profile_result["start"] = start
    return_code = run_suite_command(command)
    stop = cpu_profile.stop_cpu_profile(tools=tools, paths=profile_paths, timeout_seconds=60.0)
    profile_result["stop"] = stop

    if start.get("return_code") == 0 and stop.get("return_code") == 0 and profile_paths.etl_path.is_file():
        export = cpu_profile.export_cpu_profile(
            tools=tools,
            paths=profile_paths,
            app_exe=app_exe,
            timeout_seconds=90.0,
            include_stack=profile_options.stack,
            stack_min_hits=profile_options.stack_min_hits,
        )
        detail_summary = cpu_profile.parse_xperf_profile_detail_file(profile_paths.detail_path)
        stack_summary = (
            cpu_profile.parse_xperf_stack_report_file(profile_paths.stack_path)
            if profile_options.stack
            else {"available": False, "reason": "stack export disabled"}
        )
        combined_summary = {"detail": detail_summary, "stack": stack_summary}
        profile_paths.summary_path.parent.mkdir(parents=True, exist_ok=True)
        profile_paths.summary_path.write_text(json.dumps(combined_summary, indent=2, sort_keys=True), encoding="utf-8")
        profile_result["export"] = export
        profile_result["summary"] = combined_summary
        profile_result["status"] = "passed" if detail_summary.get("available") else "failed"
    else:
        profile_result["status"] = "failed"

    return return_code, profile_result


def env_workspace_root_matches(workspace_root: Path) -> bool:
    """Returns whether EMULEBB_WORKSPACE_ROOT already covers a workspace child root."""

    env_root = os.environ.get("EMULEBB_WORKSPACE_ROOT")
    if not env_root:
        return False
    return (Path(env_root).resolve() / "workspaces" / workspace_root.name).resolve() == workspace_root.resolve()


def get_suite_status_from_return_code(return_code: int) -> str:
    """Maps one child process return code into an aggregate suite status."""

    if return_code == 0:
        return "passed"
    return "failed"


def read_child_suite_result(child_artifacts_dir: Path) -> dict[str, object] | None:
    """Reads a child suite result file when the child runner published one."""

    result_paths = sorted(child_artifacts_dir.glob("*-result.json"))
    result_path = result_paths[0] if result_paths else child_artifacts_dir / result_file_name(child_artifacts_dir.name)
    if not result_path.is_file():
        return None
    try:
        payload = json.loads(result_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    return payload if isinstance(payload, dict) else None


def is_strict_ipv4_literal(value: str) -> bool:
    parts = value.strip().split(".")
    if len(parts) != 4:
        return False
    for part in parts:
        if not part.isdecimal() or int(part) > 255:
            return False
    return True


def newest_files(paths: list[Path]) -> list[Path]:
    def sort_key(path: Path) -> float:
        try:
            return path.stat().st_mtime
        except OSError:
            return 0.0

    return sorted(paths, key=sort_key, reverse=True)


def parse_latest_hide_me_remote_host_ipv4(logs_dir: Path) -> dict[str, object]:
    """Returns the newest hide.me Remote host resolved IPv4 from local logs."""

    if not logs_dir.is_dir():
        return {"found": False, "reason": f"hide.me logs directory is missing: {logs_dir}"}
    for path in newest_files([item for item in logs_dir.glob("*.txt") if item.is_file()]):
        try:
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue
        for line_number, line in reversed(list(enumerate(lines, start=1))):
            match = HIDE_ME_REMOTE_HOST_PATTERN.search(line)
            if not match:
                continue
            ip_address = match.group("ip")
            if is_strict_ipv4_literal(ip_address):
                return {
                    "found": True,
                    "ip": ip_address,
                    "source": "hide.me Remote host resolved",
                    "log_path": str(path),
                    "line_number": line_number,
                }
    return {"found": False, "reason": f"no hide.me Remote host resolved IPv4 found under {logs_dir}"}


def read_log_text(path: Path) -> str:
    """Reads UTF-8 or UTF-16 log text with replacement for damaged bytes."""

    data = path.read_bytes()
    if data.startswith(b"\xff\xfe") or data.startswith(b"\xfe\xff"):
        return data.decode("utf-16", errors="replace")
    return data.decode("utf-8", errors="replace")


def unique_probe_roots(primary_root: Path, extra_roots: Iterable[Path] = ()) -> list[Path]:
    """Returns ordered unique roots searched for eMuleBB probe logs."""

    roots: list[Path] = []
    seen: set[str] = set()
    for root in (primary_root, *extra_roots):
        resolved = root.resolve()
        key = str(resolved).casefold()
        if key in seen:
            continue
        seen.add(key)
        roots.append(resolved)
    return roots


def parse_latest_emulebb_public_probe_ipv4(artifacts_dir: Path, extra_roots: Iterable[Path] = ()) -> dict[str, object]:
    """Returns the newest eMuleBB startup public IPv4 probe line from known log roots."""

    search_roots = unique_probe_roots(artifacts_dir, extra_roots)
    log_paths = [
        item
        for root in search_roots
        if root.exists()
        for item in root.rglob("emulebb-verbose*.log")
        if item.is_file()
    ]
    for path in newest_files(log_paths):
        try:
            lines = read_log_text(path).splitlines()
        except OSError:
            continue
        for line_number, line in reversed(list(enumerate(lines, start=1))):
            match = EMULEBB_PUBLIC_IPV4_PROBE_PATTERN.search(line)
            if not match:
                continue
            ip_address = match.group("ip")
            if is_strict_ipv4_literal(ip_address):
                return {
                    "found": True,
                    "ip": ip_address,
                    "source": "eMuleBB VPN public IPv4 probe",
                    "log_path": str(path),
                    "line_number": line_number,
                }
    return {
        "found": False,
        "reason": "no eMuleBB VPN public IPv4 probe line found under "
        + ", ".join(str(root) for root in search_roots),
    }


def wait_for_emulebb_public_probe_ipv4(
    artifacts_dir: Path,
    *,
    extra_roots: Iterable[Path] = (),
    timeout_seconds: float = 15.0,
) -> dict[str, object]:
    """Waits briefly for the child profile log to expose the public IPv4 probe."""

    deadline = time.monotonic() + max(0.0, timeout_seconds)
    last_result = parse_latest_emulebb_public_probe_ipv4(artifacts_dir, extra_roots)
    while not last_result.get("found") and time.monotonic() < deadline:
        time.sleep(0.5)
        last_result = parse_latest_emulebb_public_probe_ipv4(artifacts_dir, extra_roots)
    return last_result


def build_vpn_public_ip_check(
    *,
    child_artifacts_dir: Path,
    p2p_bind_interface_name: str,
    network_scope: str,
    allowed_public_ip_cidrs: str | None = None,
    appdata_dir: str | None = None,
    emulebb_probe_roots: Iterable[Path] = (),
    probe_wait_seconds: float = 15.0,
) -> dict[str, object]:
    """Compares eMuleBB's bound public IPv4 probe with hide.me's selected remote host."""

    if network_scope != "vpn" or p2p_bind_interface_name.strip().casefold() != "hide.me":
        return {
            "enabled": False,
            "reason": f"network_scope={network_scope}, p2p_bind_interface_name={p2p_bind_interface_name}",
        }
    if allowed_public_ip_cidrs is not None and not allowed_public_ip_cidrs.strip():
        return {
            "enabled": False,
            "reason": "allowed_public_ip_cidrs is empty; bind-interface guard does not run public IPv4 probe",
        }

    appdata = Path(appdata_dir or os.environ.get("APPDATA", ""))
    hide_me = (
        parse_latest_hide_me_remote_host_ipv4(appdata / "Hide.me" / "Logs")
        if str(appdata)
        else {"found": False, "reason": "APPDATA is not set"}
    )
    emulebb = wait_for_emulebb_public_probe_ipv4(
        child_artifacts_dir,
        extra_roots=emulebb_probe_roots,
        timeout_seconds=probe_wait_seconds,
    )
    matched = bool(hide_me.get("found")) and bool(emulebb.get("found")) and hide_me.get("ip") == emulebb.get("ip")
    return {
        "enabled": True,
        "matched": matched,
        "expected": hide_me,
        "actual": emulebb,
    }


def extract_child_resource_diagnostics(child_result: dict[str, object] | None) -> dict[str, object] | None:
    """Extracts bounded memory/resource diagnostics from a child suite report."""

    if not child_result:
        return None
    diagnostics = child_result.get("diagnostics")
    if not isinstance(diagnostics, dict):
        return None
    extracted: dict[str, object] = {}
    resource_monitor = diagnostics.get("resource_monitor")
    if isinstance(resource_monitor, dict):
        extracted["resource_monitor"] = {
            key: value
            for key, value in resource_monitor.items()
            if key in {"enabled", "interval_seconds", "summary", "thread_alive_after_stop", "sample_file"}
        }
    for key in ("resource_deltas", "findings"):
        value = diagnostics.get(key)
        if isinstance(value, dict):
            extracted[key] = value
    if "resource_deltas" not in extracted:
        resource_deltas = child_result.get("resource_deltas")
        if isinstance(resource_deltas, dict):
            extracted["resource_deltas"] = resource_deltas
    return extracted or None


def suite_p2p_bind_interface_name(spec: SuiteSpec, default_interface_name: str, lan_interface_name: str) -> str:
    """Returns the interface alias to pass to one child suite."""

    if spec.network_scope == "lan":
        return ""
    return default_interface_name


def suite_p2p_bind_interface_address(spec: SuiteSpec, lan_interface_address: str, vpn_interface_address: str = "") -> str | None:
    """Returns the resolved interface IPv4 to pass to child suites that need it."""

    if spec.name == "deterministic-two-client-transfer":
        # REST stays on the LAN. Let the managed server choose the P2P
        # route to WSL unless the standalone client was explicitly bound.
        return None
    if spec.network_scope == "lan" and lan_interface_address:
        return lan_interface_address
    return None


def campaign_scenario_network_contract(scenario_id: str, key: str) -> dict[str, object]:
    """Returns the shared network contract for a reusable campaign scenario."""

    scenario = None
    if scenario_id:
        scenario = campaign_scenarios.REUSABLE_CAMPAIGN_SCENARIO_BY_SCENARIO_ID.get(scenario_id)
    if scenario is None and key:
        scenario = campaign_scenarios.REUSABLE_CAMPAIGN_SCENARIO_BY_KEY.get(key)
    if scenario is None:
        return {}
    return {
        "network_scope": scenario.network_scope,
        "local_test_network": scenario.local_test_network,
        "local_allowed_network_scopes": list(scenario.local_allowed_network_scopes),
        "control_bind_scope": scenario.control_bind_scope,
        "p2p_mode": scenario.p2p_mode,
        "p2p_bind_scope": scenario.p2p_bind_scope,
    }


def build_parser() -> argparse.ArgumentParser:
    """Builds the aggregate live E2E argument parser."""

    parser = LiveE2EArgumentParser()
    parser.add_argument("--app-root")
    parser.add_argument("--app-exe")
    parser.add_argument("--profile-seed-dir")
    parser.add_argument("--live-process-monitor-profile-dir")
    parser.add_argument("--artifacts-dir")
    parser.add_argument("--keep-artifacts", action="store_true")
    parser.add_argument("--configuration", choices=["Debug", "Release"], default="Release")
    parser.add_argument("--startup-trace-mode", choices=["required", "optional"], default="required")
    parser.add_argument("--shared-root", default=r"C:\tmp\00_long_paths")
    parser.add_argument(
        "--mounted-shared-root",
        help="Optional dedicated mounted-folder path passed to the shared-directories REST E2E suite.",
    )
    parser.add_argument("--admin-volume-fixtures", action="store_true")
    parser.add_argument("--vhd-size-mb", type=int, default=256)
    parser.add_argument("--mount-root")
    parser.add_argument("--keep-admin-fixtures", action="store_true")
    parser.add_argument("--dependency-mode", choices=["cache-only", "auto-download", "off"], default="cache-only")
    parser.add_argument("--dependency-channel", choices=["pinned", "latest"], default="pinned")
    parser.add_argument("--dependency-cache-root", help="Confirm EMULEBB_WORKSPACE_OUTPUT_ROOT/cache/test-tools-cache")
    parser.add_argument("--refresh-dependencies", action="store_true")
    parser.add_argument("--ed2k-server-exe")
    parser.add_argument("--amule-revision", help="Official aMule revision selected for this run.")
    parser.add_argument("--client2-app-exe")
    parser.add_argument("--prowlarr-exe")
    parser.add_argument("--radarr-exe")
    parser.add_argument("--sonarr-exe")
    parser.add_argument("--preference-ui-directories-tree-stress", action="store_true")
    parser.add_argument("--shared-files-ui-scenario", action="append", choices=SHARED_FILES_UI_SCENARIOS)
    parser.add_argument("--shared-files-tree-stress-churn-cycles", type=int)
    parser.add_argument("--shared-files-ui-cpu-profile", action="store_true")
    parser.add_argument(
        "--shared-files-ui-cpu-profile-max-file-mb",
        type=int,
        default=DEFAULT_SHARED_FILES_UI_CPU_PROFILE_MAX_FILE_MB,
    )
    parser.add_argument("--shared-files-ui-cpu-profile-stack", action="store_true")
    parser.add_argument(
        "--shared-files-ui-cpu-profile-stack-min-hits",
        type=int,
        default=DEFAULT_SHARED_FILES_UI_CPU_PROFILE_STACK_MIN_HITS,
    )
    parser.add_argument(
        "--shared-files-ui-cpu-profile-symbols-required",
        action=argparse.BooleanOptionalAction,
        default=True,
    )
    parser.add_argument("--profile-cpu", action="store_true")
    parser.add_argument("--profile-cpu-max-file-mb", type=int, default=DEFAULT_PROFILE_CPU_MAX_FILE_MB)
    parser.add_argument("--profile-cpu-stack", action="store_true")
    parser.add_argument("--profile-cpu-stack-min-hits", type=int, default=DEFAULT_PROFILE_CPU_STACK_MIN_HITS)
    parser.add_argument("--profile-symbols-required", action=argparse.BooleanOptionalAction, default=True)
    parser.add_argument("--profile-memory", action="store_true")
    parser.add_argument(
        "--profile-resource-interval-seconds",
        type=float,
        default=DEFAULT_PROFILE_RESOURCE_MONITOR_INTERVAL_SECONDS,
    )
    parser.add_argument("--suite", action="append", choices=SUITE_NAMES)
    parser.add_argument("--profile", choices=LIVE_E2E_PROFILES, default="default")
    parser.add_argument("--test-network", choices=TEST_NETWORKS, default="default")
    parser.add_argument("--campaign-scenario-key", default="")
    parser.add_argument("--campaign-scenario-id", default="")
    parser.add_argument("--campaign-scenario-vm-profile", default="")
    parser.add_argument("--campaign-scenario-local-suite", action="append")
    parser.add_argument("--campaign-scenario-uses-local-swarm", action="store_true")
    parser.add_argument("--fail-fast", action="store_true")
    parser.add_argument(
        "--plan-only",
        action="store_true",
        help="Resolve and report child suite commands without launching them.",
    )
    parser.add_argument("--resource-ui-language-timeout-seconds", type=float, default=DEFAULT_RESOURCE_UI_LANGUAGE_TIMEOUT_SECONDS)
    parser.add_argument("--skip-live-seed-refresh", action="store_true")
    parser.add_argument("--rest-server-search-count", type=int, default=DEFAULT_REST_SEARCH_COUNT)
    parser.add_argument("--rest-kad-search-count", type=int, default=DEFAULT_REST_SEARCH_COUNT)
    parser.add_argument("--rest-download-trigger-count", type=int, default=DEFAULT_REST_DOWNLOAD_TRIGGER_COUNT)
    parser.add_argument("--rest-search-method-override", choices=["automatic", "server", "global", "kad"])
    parser.add_argument("--rest-webserver-scheme", choices=["http", "https"], default="https")
    parser.add_argument("--local-kad-bootstrap-mode", choices=["rest", "preseed", "both"], default="rest")
    parser.add_argument("--local-kad-nodes-dat-fixture-mode", choices=["valid", "truncated", "stale"], default="valid")
    parser.add_argument("--rest-coverage-budget", choices=["smoke", "contract", "contract-stress"], default="contract")
    parser.add_argument("--rest-stress-budget", choices=["off", "smoke", "soak"], default="smoke")
    parser.add_argument("--rest-stress-duration-seconds", type=float, default=30.0)
    parser.add_argument("--rest-stress-concurrency", type=int, default=4)
    parser.add_argument("--rest-stress-max-failures", type=int, default=1)
    parser.add_argument("--rest-stress-request-timeout-seconds", type=float, default=5.0)
    parser.add_argument("--rest-socket-adversity-budget", choices=["off", "smoke"], default="off")
    parser.add_argument("--rest-tls-handshake-adversity-budget", choices=["off", "smoke"], default="off")
    parser.add_argument("--rest-leak-churn-budget", choices=["off", "smoke", "soak"], default="off")
    parser.add_argument("--rest-leak-churn-cycles", type=int)
    parser.add_argument("--rest-stop-start-after-churn", action="store_true")
    parser.add_argument("--vpn-guard-live-config")
    parser.add_argument("--vpn-guard-allowed-public-ip-cidrs", default="")
    parser.add_argument("--vpn-guard-scenario", choices=["off", "success", "not-allowlisted", "vpn-off"], default="success")
    parser.add_argument("--vpn-guard-expected-startup-block", action="store_true")
    parser.add_argument("--multi-client-require-optional-clients", action="store_true")
    native_matrix_cases = parser.add_mutually_exclusive_group()
    native_matrix_cases.add_argument("--multi-client-native-sx2", choices=("stock", "amule", "both"))
    native_matrix_cases.add_argument("--multi-client-native-size-boundary", choices=("stock", "amule", "both"))
    parser.add_argument("--arr-direct-search-stress-count", type=int, default=DEFAULT_ARR_DIRECT_SEARCH_STRESS_COUNT)
    parser.add_argument("--arr-prowlarr-search-stress-count", type=int, default=DEFAULT_ARR_PROWLARR_SEARCH_STRESS_COUNT)
    parser.add_argument("--emule-connection-timeout-seconds", type=float, default=DEFAULT_EMULE_CONNECTION_TIMEOUT_SECONDS)
    parser.add_argument("--arr-search-timeout-seconds", type=float, default=DEFAULT_ARR_SEARCH_TIMEOUT_SECONDS)
    parser.add_argument("--document-download-timeout-seconds", type=float, default=DEFAULT_DOCUMENT_DOWNLOAD_TIMEOUT_SECONDS)
    parser.add_argument("--media-acquisition-timeout-minutes", type=float, default=DEFAULT_MEDIA_ACQUISITION_TIMEOUT_MINUTES)
    parser.add_argument(
        "--arr-download-proof-mode",
        choices=["complete", "handoff"],
        default=DEFAULT_ARR_DOWNLOAD_PROOF_MODE,
    )
    parser.add_argument("--radarr-movie-root")
    parser.add_argument("--sonarr-series-root")
    parser.add_argument("--rest-cold-start-dump-stress-waves", type=int, default=DEFAULT_REST_COLD_START_DUMP_STRESS_WAVES)
    parser.add_argument(
        "--rest-cold-start-dump-stress-searches-per-wave",
        type=int,
        default=DEFAULT_REST_COLD_START_DUMP_STRESS_SEARCHES_PER_WAVE,
    )
    parser.add_argument(
        "--rest-cold-start-dump-stress-max-concurrent-searches",
        type=int,
        default=DEFAULT_REST_COLD_START_DUMP_STRESS_MAX_CONCURRENT_SEARCHES,
    )
    parser.add_argument(
        "--rest-cold-start-dump-stress-search-observation-timeout-seconds",
        type=float,
        default=DEFAULT_REST_COLD_START_DUMP_STRESS_SEARCH_OBSERVATION_TIMEOUT_SECONDS,
    )
    parser.add_argument(
        "--rest-cold-start-dump-stress-downloads-per-wave",
        type=int,
        default=DEFAULT_REST_COLD_START_DUMP_STRESS_DOWNLOADS_PER_WAVE,
    )
    parser.add_argument(
        "--rest-cold-start-dump-stress-downloads-per-search",
        type=int,
        default=DEFAULT_REST_COLD_START_DUMP_STRESS_DOWNLOADS_PER_SEARCH,
    )
    parser.add_argument(
        "--rest-cold-start-dump-stress-max-missing-download-triggers",
        type=int,
        default=DEFAULT_REST_COLD_START_DUMP_STRESS_MAX_MISSING_DOWNLOAD_TRIGGERS,
    )
    parser.add_argument(
        "--rest-cold-start-dump-stress-synthetic-queue-fill-count",
        type=int,
        default=DEFAULT_REST_COLD_START_DUMP_STRESS_SYNTHETIC_QUEUE_FILL_COUNT,
    )
    parser.add_argument(
        "--rest-cold-start-dump-stress-synthetic-queue-fill-size-bytes",
        type=int,
        default=DEFAULT_REST_COLD_START_DUMP_STRESS_SYNTHETIC_QUEUE_FILL_SIZE_BYTES,
    )
    parser.add_argument(
        "--rest-cold-start-dump-stress-synthetic-queue-fill-batch-size",
        type=int,
        default=DEFAULT_REST_COLD_START_DUMP_STRESS_SYNTHETIC_QUEUE_FILL_BATCH_SIZE,
    )
    parser.add_argument(
        "--rest-cold-start-dump-stress-target-completed-downloads",
        type=int,
        default=DEFAULT_REST_COLD_START_DUMP_STRESS_TARGET_COMPLETED_DOWNLOADS,
    )
    parser.add_argument(
        "--rest-cold-start-dump-stress-completion-timeout-seconds",
        type=float,
        default=DEFAULT_REST_COLD_START_DUMP_STRESS_COMPLETION_TIMEOUT_SECONDS,
    )
    parser.add_argument(
        "--rest-cold-start-dump-stress-max-active-downloads",
        type=int,
        default=DEFAULT_REST_COLD_START_DUMP_STRESS_MAX_ACTIVE_DOWNLOADS,
    )
    parser.add_argument("--rest-cold-start-dump-stress-allow-required-zero-result-searches", action="store_true")
    parser.add_argument("--rest-cold-start-dump-stress-skip-transfer-cleanup", action="store_true")
    parser.add_argument(
        "--rest-cold-start-dump-stress-download-churn-interval-seconds",
        type=float,
        default=DEFAULT_REST_COLD_START_DUMP_STRESS_DOWNLOAD_CHURN_INTERVAL_SECONDS,
    )
    parser.add_argument(
        "--rest-cold-start-dump-stress-download-remove-count-per-churn",
        type=int,
        default=DEFAULT_REST_COLD_START_DUMP_STRESS_DOWNLOAD_REMOVE_COUNT_PER_CHURN,
    )
    parser.add_argument(
        "--rest-cold-start-dump-stress-resource-monitor-interval-seconds",
        type=float,
        default=DEFAULT_REST_COLD_START_DUMP_STRESS_RESOURCE_MONITOR_INTERVAL_SECONDS,
    )
    parser.add_argument(
        "--rest-cold-start-dump-stress-post-drain-seconds",
        type=float,
        default=DEFAULT_REST_COLD_START_DUMP_STRESS_POST_DRAIN_SECONDS,
    )
    parser.add_argument(
        "--rest-cold-start-dump-stress-tool-timeout-seconds",
        type=float,
        default=DEFAULT_REST_COLD_START_DUMP_STRESS_TOOL_TIMEOUT_SECONDS,
    )
    parser.add_argument("--rest-cold-start-dump-stress-enable-umdh", action="store_true")
    parser.add_argument("--rest-cold-start-dump-stress-skip-umdh-diffs", action="store_true")
    parser.add_argument("--rest-cold-start-dump-stress-cpu-profile", action="store_true")
    parser.add_argument(
        "--rest-cold-start-dump-stress-cpu-profile-max-file-mb",
        type=int,
        default=DEFAULT_REST_COLD_START_DUMP_STRESS_CPU_PROFILE_MAX_FILE_MB,
    )
    parser.add_argument("--rest-cold-start-dump-stress-cpu-profile-stack", action="store_true")
    parser.add_argument(
        "--rest-cold-start-dump-stress-cpu-profile-stack-min-hits",
        type=int,
        default=DEFAULT_REST_COLD_START_DUMP_STRESS_CPU_PROFILE_STACK_MIN_HITS,
    )
    parser.add_argument(
        "--rest-cold-start-dump-stress-cpu-profile-symbols-required",
        action=argparse.BooleanOptionalAction,
        default=True,
    )
    parser.add_argument("--rest-cold-start-dump-stress-skip-dumps", action="store_true")
    parser.add_argument("--lan-bind-addr")
    parser.add_argument("--p2p-bind-interface-name", default="hide.me")
    parser.add_argument(
        "--live-wire-inputs-file",
        default=str(live_wire_inputs.get_default_inputs_path(Path(__file__).resolve().parent.parent)),
    )
    parser.add_argument("--search-ui-search-rounds", type=int, default=DEFAULT_SEARCH_UI_SEARCH_ROUNDS)
    parser.add_argument("--search-ui-download-lifecycle-count", type=int, default=DEFAULT_SEARCH_UI_DOWNLOAD_LIFECYCLE_COUNT)
    parser.add_argument("--godzilla-visible-ui", action="store_true")
    parser.add_argument("--godzilla-p2p-bind-interface-address")
    parser.add_argument("--godzilla-cpu-profile", action="store_true")
    parser.add_argument("--godzilla-stage", choices=GODZILLA_STAGES)
    parser.add_argument("--godzilla-vhd-runtime-root", choices=["drive-letter"], default="drive-letter")
    parser.add_argument("--godzilla-total-client-count", type=int, default=DEFAULT_GODZILLA_TOTAL_CLIENT_COUNT)
    parser.add_argument("--godzilla-peer-transfer-count", type=int, default=DEFAULT_GODZILLA_PEER_TRANSFER_COUNT)
    parser.add_argument("--godzilla-harness-transfer-count", type=int, default=DEFAULT_GODZILLA_HARNESS_TRANSFER_COUNT)
    parser.add_argument("--godzilla-emulebb-files", type=int, default=DEFAULT_GODZILLA_EMULEBB_FILES)
    parser.add_argument("--godzilla-extra-emulebb-files", type=int, default=DEFAULT_GODZILLA_EXTRA_EMULEBB_FILES)
    parser.add_argument("--godzilla-harness-files", type=int, default=DEFAULT_GODZILLA_HARNESS_FILES)
    parser.add_argument("--godzilla-adverse-kill-cycles", type=int, default=DEFAULT_GODZILLA_ADVERSE_KILL_CYCLES)
    parser.add_argument("--godzilla-adverse-kill-warmup-seconds", type=float, default=DEFAULT_GODZILLA_ADVERSE_KILL_WARMUP_SECONDS)
    parser.add_argument("--godzilla-adverse-recovery-timeout-seconds", type=float, default=DEFAULT_GODZILLA_ADVERSE_RECOVERY_TIMEOUT_SECONDS)
    return parser


def validate_args(args: argparse.Namespace) -> None:
    """Validates aggregate runner arguments that affect child network searches."""

    if args.dependency_cache_root is not None:
        live_dependencies.dependency_cache_root(Path(args.dependency_cache_root))
    if args.rest_server_search_count < 0 or args.rest_kad_search_count < 0:
        raise ValueError("REST live search counts must be zero or greater.")
    if args.rest_download_trigger_count < 0:
        raise ValueError("REST live download trigger count must be zero or greater.")
    if args.rest_stress_duration_seconds <= 0:
        raise ValueError("REST stress duration must be greater than zero.")
    if args.rest_stress_concurrency <= 0:
        raise ValueError("REST stress concurrency must be greater than zero.")
    if args.rest_stress_max_failures < 0:
        raise ValueError("REST stress max failures must be zero or greater.")
    if args.rest_stress_request_timeout_seconds <= 0:
        raise ValueError("REST stress request timeout must be greater than zero.")
    if args.rest_stop_start_after_churn and args.rest_leak_churn_budget == "off":
        raise ValueError("REST stop/start after churn requires --rest-leak-churn-budget.")
    if args.godzilla_total_client_count < 3 or args.godzilla_total_client_count > DEFAULT_GODZILLA_TOTAL_CLIENT_COUNT:
        raise ValueError(f"Godzilla total client count must be between 3 and {DEFAULT_GODZILLA_TOTAL_CLIENT_COUNT}.")
    if args.godzilla_peer_transfer_count <= 0 or args.godzilla_harness_transfer_count <= 0:
        raise ValueError("Godzilla transfer counts must be greater than zero.")
    if min(args.godzilla_emulebb_files, args.godzilla_extra_emulebb_files, args.godzilla_harness_files) <= 0:
        raise ValueError("Godzilla generated library file counts must be greater than zero.")
    if args.godzilla_adverse_kill_cycles < 0:
        raise ValueError("Godzilla adverse kill cycles must be zero or greater.")
    if args.godzilla_adverse_kill_warmup_seconds < 0:
        raise ValueError("Godzilla adverse kill warmup seconds must be zero or greater.")
    if args.godzilla_adverse_recovery_timeout_seconds <= 0:
        raise ValueError("Godzilla adverse recovery timeout must be greater than zero.")
    if args.arr_direct_search_stress_count <= 0:
        raise ValueError("Arr direct search stress count must be greater than zero.")
    if args.arr_prowlarr_search_stress_count <= 0:
        raise ValueError("Arr Prowlarr search stress count must be greater than zero.")
    if args.emule_connection_timeout_seconds <= 0:
        raise ValueError("eMule connection timeout must be greater than zero.")
    if args.arr_search_timeout_seconds <= 0:
        raise ValueError("Arr search timeout must be greater than zero.")
    if args.document_download_timeout_seconds <= 0:
        raise ValueError("Document download timeout must be greater than zero.")
    if args.media_acquisition_timeout_minutes <= 0:
        raise ValueError("Media acquisition timeout must be greater than zero.")
    if args.rest_cold_start_dump_stress_waves <= 0:
        raise ValueError("REST cold-start dump stress waves must be greater than zero.")
    if args.rest_cold_start_dump_stress_searches_per_wave <= 0:
        raise ValueError("REST cold-start dump stress searches per wave must be greater than zero.")
    if args.rest_cold_start_dump_stress_max_concurrent_searches <= 0:
        raise ValueError("REST cold-start dump stress concurrency must be greater than zero.")
    if args.rest_cold_start_dump_stress_search_observation_timeout_seconds <= 0:
        raise ValueError("REST cold-start dump stress search observation timeout must be greater than zero.")
    if args.rest_cold_start_dump_stress_downloads_per_wave < 0:
        raise ValueError("REST cold-start dump stress downloads per wave must be zero or greater.")
    if args.rest_cold_start_dump_stress_downloads_per_search < 0:
        raise ValueError("REST cold-start dump stress downloads per search must be zero or greater.")
    if args.rest_cold_start_dump_stress_max_missing_download_triggers < 0:
        raise ValueError("REST cold-start dump stress max missing download triggers must be zero or greater.")
    if args.rest_cold_start_dump_stress_synthetic_queue_fill_count < 0:
        raise ValueError("REST cold-start dump stress synthetic queue fill count must be zero or greater.")
    if args.rest_cold_start_dump_stress_synthetic_queue_fill_size_bytes <= 0:
        raise ValueError("REST cold-start dump stress synthetic queue fill size bytes must be greater than zero.")
    if args.rest_cold_start_dump_stress_synthetic_queue_fill_batch_size <= 0:
        raise ValueError("REST cold-start dump stress synthetic queue fill batch size must be greater than zero.")
    if args.rest_cold_start_dump_stress_target_completed_downloads < 0:
        raise ValueError("REST cold-start dump stress target completed downloads must be zero or greater.")
    if args.rest_cold_start_dump_stress_completion_timeout_seconds <= 0:
        raise ValueError("REST cold-start dump stress completion timeout must be greater than zero.")
    if args.rest_cold_start_dump_stress_max_active_downloads <= 0:
        raise ValueError("REST cold-start dump stress max active downloads must be greater than zero.")
    if args.rest_cold_start_dump_stress_download_churn_interval_seconds < 0:
        raise ValueError("REST cold-start dump stress download churn interval must be zero or greater.")
    if args.rest_cold_start_dump_stress_download_remove_count_per_churn < 0:
        raise ValueError("REST cold-start dump stress download remove count must be zero or greater.")
    if args.rest_cold_start_dump_stress_resource_monitor_interval_seconds < 0:
        raise ValueError("REST cold-start dump stress resource monitor interval must be zero or greater.")
    if args.rest_cold_start_dump_stress_post_drain_seconds < 0:
        raise ValueError("REST cold-start dump stress post-drain seconds must be zero or greater.")
    if args.rest_cold_start_dump_stress_tool_timeout_seconds <= 0:
        raise ValueError("REST cold-start dump stress tool timeout must be greater than zero.")
    if args.rest_cold_start_dump_stress_cpu_profile_max_file_mb <= 0:
        raise ValueError("REST cold-start dump stress CPU profile max file MB must be greater than zero.")
    if args.rest_cold_start_dump_stress_cpu_profile_stack_min_hits <= 0:
        raise ValueError("REST cold-start dump stress CPU profile stack min hits must be greater than zero.")
    if args.shared_files_ui_cpu_profile_max_file_mb <= 0:
        raise ValueError("Shared Files UI CPU profile max file MB must be greater than zero.")
    if args.shared_files_ui_cpu_profile_stack_min_hits <= 0:
        raise ValueError("Shared Files UI CPU profile stack min hits must be greater than zero.")
    if args.profile_cpu_max_file_mb <= 0:
        raise ValueError("CPU profile max file MB must be greater than zero.")
    if args.profile_cpu_stack_min_hits <= 0:
        raise ValueError("CPU profile stack min hits must be greater than zero.")
    if args.profile_resource_interval_seconds <= 0:
        raise ValueError("Profile resource monitor interval must be greater than zero.")
    if args.vhd_size_mb <= 0:
        raise ValueError("Admin volume fixture VHD size must be greater than zero.")
    if args.search_ui_search_rounds <= 0:
        raise ValueError("Search UI rounds must be greater than zero.")
    if args.search_ui_download_lifecycle_count <= 0:
        raise ValueError("Search UI download lifecycle count must be greater than zero.")


def run_live_e2e_suite(args: argparse.Namespace, harness_cli_common) -> dict[str, object]:
    """Runs the selected live E2E suites and returns the aggregate summary."""

    explicit_suite_names = tuple(args.suite or ())
    apply_profile_defaults(args)
    if (
        args.profile_memory
        and args.rest_cold_start_dump_stress_resource_monitor_interval_seconds
        == DEFAULT_REST_COLD_START_DUMP_STRESS_RESOURCE_MONITOR_INTERVAL_SECONDS
    ):
        args.rest_cold_start_dump_stress_resource_monitor_interval_seconds = args.profile_resource_interval_seconds
    validate_args(args)
    paths = harness_cli_common.prepare_run_paths(
        script_file=__file__,
        suite_name="live-e2e-suite",
        configuration=args.configuration,
        workspace_root=None,
        app_root=args.app_root,
        app_exe=args.app_exe,
        artifacts_dir=args.artifacts_dir,
        keep_artifacts=args.keep_artifacts,
    )
    requested_specs = resolve_suite_specs(args.suite)
    selected_specs, skipped_suites = filter_suite_specs_for_network(requested_specs, args.test_network)
    selected_vpn_guard_profiles = any(spec.accepts_vpn_guard_profile and spec.network_scope == "vpn" for spec in selected_specs)
    vpn_guard_config_path = Path(args.vpn_guard_live_config) if args.vpn_guard_live_config else None
    if selected_vpn_guard_profiles and args.vpn_guard_scenario != "off" and (
        vpn_guard_config_path is None or not vpn_guard_config_path.is_file()
    ):
        raise ValueError("VPN Guard live-wire scenarios require --vpn-guard-live-config.")
    vpn_guard_config = vpn_guard_live.load_config(vpn_guard_config_path) if vpn_guard_config_path is not None and vpn_guard_config_path.is_file() else None
    effective_vpn_guard_live_config_path = vpn_guard_config_path if vpn_guard_config is not None else None
    effective_vpn_guard_allowed_public_ip_cidrs = args.vpn_guard_allowed_public_ip_cidrs.strip()
    if not effective_vpn_guard_allowed_public_ip_cidrs and vpn_guard_config is not None:
        effective_vpn_guard_allowed_public_ip_cidrs = str(vpn_guard_config.get("allowedPublicIpCidrs") or "").strip()
    if args.vpn_guard_scenario == "off":
        effective_vpn_guard_allowed_public_ip_cidrs = ""
    if selected_vpn_guard_profiles and vpn_guard_config is not None and args.vpn_guard_scenario != "off":
        args.p2p_bind_interface_name = str(vpn_guard_config.get("p2pBindInterfaceName") or "").strip()
    if selected_vpn_guard_profiles and args.vpn_guard_scenario != "off" and args.p2p_bind_interface_name.casefold() != "hide.me":
        raise ValueError("VPN Guard live-wire scenarios must bind P2P through hide.me.")
    if selected_vpn_guard_profiles and args.vpn_guard_scenario == "not-allowlisted" and not effective_vpn_guard_allowed_public_ip_cidrs:
        raise ValueError("VPN Guard not-allowlisted scenarios require allowed public IP CIDRs.")
    if any(spec.requires_admin_volume_fixtures for spec in selected_specs) and not args.admin_volume_fixtures:
        raise ValueError("Selected admin storage live suites require --admin-volume-fixtures.")
    scripts_dir = Path(__file__).resolve().parent.parent / "scripts"
    python_executable = harness_cli_common.find_python_executable()
    seed_config_dir = Path(args.profile_seed_dir).resolve() if args.profile_seed_dir else None
    live_process_monitor_profile_dir = (
        Path(args.live_process_monitor_profile_dir).resolve()
        if args.live_process_monitor_profile_dir
        else None
    )
    shared_root = Path(args.shared_root).resolve() if args.shared_root else None
    radarr_movie_root = args.radarr_movie_root.strip() if args.radarr_movie_root else None
    sonarr_series_root = args.sonarr_series_root.strip() if args.sonarr_series_root else None
    mounted_shared_root = Path(args.mounted_shared_root) if args.mounted_shared_root else None
    mount_root = Path(args.mount_root) if args.mount_root else None
    shared_files_ui_scenarios = tuple(args.shared_files_ui_scenario or ())
    lan_bind_interface_name = os.environ.get(LAN_INTERFACE_ENV, "").strip()
    lan_bind_interface_address = os.environ.get(LAN_IP_RESOLVED_ENV, "").strip()
    lan_bind_addr = str(args.lan_bind_addr or "").strip() or os.environ.get(X_LOCAL_IP_ENV, "").strip()
    vpn_bind_interface_name = os.environ.get(VPN_INTERFACE_ENV, "").strip()
    vpn_bind_interface_address = os.environ.get(VPN_IP_RESOLVED_ENV, "").strip()
    network_context_json = os.environ.get(NETWORK_CONTEXT_JSON_ENV, "").strip()
    if any(spec.name in LAN_BIND_ADDR_SUITE_NAMES for spec in selected_specs) and not lan_bind_addr:
        raise ValueError("Selected live suites require --lan-bind-addr or X_LOCAL_IP for LAN REST/control binding.")
    resolved_shared_files_ui_scenarios = list(
        shared_files_ui_scenarios
        or next(
            (spec.scenarios for spec in selected_specs if spec.name == "shared-files-ui"),
            (),
        )
    )
    if (
        args.admin_volume_fixtures
        and any(spec.name == "shared-files-ui" for spec in selected_specs)
        and not shared_files_ui_scenarios
    ):
        resolved_shared_files_ui_scenarios = list(dict.fromkeys((*resolved_shared_files_ui_scenarios, *SHARED_FILES_UI_ADMIN_SCENARIOS)))
    live_wire_inputs_file = live_wire_inputs.resolve_inputs_path(
        Path(__file__).resolve().parent.parent,
        args.live_wire_inputs_file,
    )
    explicit_live_wire_inputs_file = bool(getattr(args, "_live_wire_inputs_file_explicit", False))
    selected_local_swarm_arr = any(spec.name in LOCAL_SWARM_ARR_SUITE_NAMES for spec in selected_specs)
    local_swarm_live_wire_inputs_file: Path | None = None
    if selected_local_swarm_arr and not explicit_live_wire_inputs_file:
        local_swarm_live_wire_inputs_file = local_swarm_media.write_generated_local_swarm_inputs(
            paths.source_artifacts_dir / local_swarm_media.GENERATED_INPUTS_FILE_NAME,
        )

    summary: dict[str, object] = {
        "generated_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "status": "passed",
        "suite": "live-e2e-suite",
        "profile": args.profile,
        "test_network": normalize_test_network(args.test_network),
        "network_scopes": sorted({spec.network_scope for spec in selected_specs}),
        "skipped_suites": skipped_suites,
        "network_context": {
            "json_path": network_context_json,
            "lan": {
                "interface_name": lan_bind_interface_name,
                "ip_address": lan_bind_interface_address,
            },
            "lan_bind_address": lan_bind_addr,
            "vpn": {
                "interface_name": vpn_bind_interface_name,
                "ip_address": vpn_bind_interface_address,
            },
        },
        "profile_suite_selection_applied": args.profile != "default" and not explicit_suite_names,
        "explicit_suite_names": list(explicit_suite_names),
        "configuration": args.configuration,
        "app_exe": str(paths.app_exe),
        "workspace_root": str(paths.workspace_root),
        "app_root": str(paths.app_root),
        "live_process_monitor_profile_dir": (
            str(live_process_monitor_profile_dir)
            if live_process_monitor_profile_dir is not None
            else None
        ),
        "artifact_dir": str(paths.run_report_dir),
        "latest_report_dir": str(paths.latest_report_dir),
        "source_artifact_dir": str(paths.source_artifacts_dir),
        "local_dumps": paths.local_dumps,
        "live_seed_source_url": EMULE_SECURITY_HOME_URL,
        "live_seed_refresh_enabled": not args.skip_live_seed_refresh,
        "live_wire_inputs_file": str(live_wire_inputs_file),
        "live_wire_inputs_file_explicit": explicit_live_wire_inputs_file,
        "local_swarm_live_wire_inputs_file": (
            str(local_swarm_live_wire_inputs_file) if local_swarm_live_wire_inputs_file is not None else None
        ),
        "local_swarm_media": {
            "enabled": local_swarm_live_wire_inputs_file is not None,
            "radarr_movie": local_swarm_media.DEFAULT_RADARR_MOVIE_TITLE,
            "sonarr_series": local_swarm_media.DEFAULT_SONARR_SERIES_TITLE,
            "sonarr_series_year": local_swarm_media.DEFAULT_SONARR_SERIES_YEAR,
        },
        "search_ui": {
            "search_rounds": args.search_ui_search_rounds,
            "download_lifecycle_count": args.search_ui_download_lifecycle_count,
        },
        "shared_files_ui_scenarios": resolved_shared_files_ui_scenarios,
        "shared_files_ui_cpu_profile": {
            "enabled": bool(args.shared_files_ui_cpu_profile),
            "max_file_mb": args.shared_files_ui_cpu_profile_max_file_mb,
            "stack": bool(args.shared_files_ui_cpu_profile_stack),
            "stack_min_hits": args.shared_files_ui_cpu_profile_stack_min_hits,
            "symbols_required": bool(args.shared_files_ui_cpu_profile_symbols_required),
        },
        "profiling": {
            "cpu": {
                "enabled": bool(args.profile_cpu),
                "suite_names": [spec.name for spec in selected_specs if spec.name in CPU_PROFILED_SUITE_NAMES],
                "max_file_mb": args.profile_cpu_max_file_mb,
                "stack": bool(args.profile_cpu_stack),
                "stack_min_hits": args.profile_cpu_stack_min_hits,
                "symbols_required": bool(args.profile_symbols_required),
            },
            "memory": {
                "enabled": bool(args.profile_memory),
                "resource_interval_seconds": args.profile_resource_interval_seconds,
                "rest_cold_start_resource_interval_seconds": args.rest_cold_start_dump_stress_resource_monitor_interval_seconds,
            },
        },
        "preference_ui_directories_tree_stress": bool(args.preference_ui_directories_tree_stress),
        "rest_coverage_budget": args.rest_coverage_budget,
        "rest_stress_budget": args.rest_stress_budget,
        "rest_stress_duration_seconds": args.rest_stress_duration_seconds,
        "rest_stress_concurrency": args.rest_stress_concurrency,
        "rest_stress_max_failures": args.rest_stress_max_failures,
        "rest_stress_request_timeout_seconds": args.rest_stress_request_timeout_seconds,
        "rest_socket_adversity_budget": args.rest_socket_adversity_budget,
        "rest_tls_handshake_adversity_budget": args.rest_tls_handshake_adversity_budget,
        "rest_leak_churn_budget": args.rest_leak_churn_budget,
        "rest_leak_churn_cycles": args.rest_leak_churn_cycles,
        "rest_stop_start_after_churn": bool(args.rest_stop_start_after_churn),
        "vpn_guard": {
            "live_config": str(effective_vpn_guard_live_config_path or ""),
            "allowed_public_ip_cidrs": effective_vpn_guard_allowed_public_ip_cidrs,
            "scenario": args.vpn_guard_scenario,
            "expected_startup_block": bool(args.vpn_guard_expected_startup_block),
        },
        "multi_client_p2p_matrix": {
            "require_optional_clients": bool(args.multi_client_require_optional_clients),
            "native_sx2": args.multi_client_native_sx2,
            "native_size_boundary": args.multi_client_native_size_boundary,
            "amule_revision": args.amule_revision,
        },
        "rest_download_trigger_count": args.rest_download_trigger_count,
        "rest_search_method_override": args.rest_search_method_override,
        "local_kad_bootstrap_mode": args.local_kad_bootstrap_mode,
        "local_kad_nodes_dat_fixture_mode": args.local_kad_nodes_dat_fixture_mode,
        "weak_path_matrix": {
            "adversity": {
                "rest_socket_adversity_budget": args.rest_socket_adversity_budget,
                "rest_tls_handshake_adversity_budget": args.rest_tls_handshake_adversity_budget,
                "rest_leak_churn_budget": args.rest_leak_churn_budget,
                "rest_stop_start_after_churn": bool(args.rest_stop_start_after_churn),
                "local_dumps_crash_smoke": any(spec.name == "local-dumps-crash-smoke" for spec in selected_specs),
            },
            "live_download_triggers": {
                "server_search_count": args.rest_server_search_count,
                "kad_search_count": args.rest_kad_search_count,
                "required_queued_triggers": args.rest_download_trigger_count,
                "success_policy": "accepted_and_materialized_in_transfer_queue",
            },
            "ui": {
                "resource_ui_smoke": any(spec.name == "resource-ui-smoke" for spec in selected_specs),
                "preference_ui": any(spec.name == "preference-ui" for spec in selected_specs),
                "preference_ui_directories_tree_stress": bool(args.preference_ui_directories_tree_stress),
                "shared_files_ui": any(spec.name == "shared-files-ui" for spec in selected_specs),
                "shared_hash_ui": any(spec.name == "shared-hash-ui" for spec in selected_specs),
                "search_ui_live": any(spec.name == "search-ui-live" for spec in selected_specs),
                "shared_directories_rest": any(spec.name == "shared-directories-rest" for spec in selected_specs),
            },
            "storage": {
                "shared_cache_volume_identity": any(spec.name == "shared-cache-volume-identity" for spec in selected_specs),
                "shared_cache_invalidation": any(spec.name == "shared-cache-invalidation" for spec in selected_specs),
                "unc_mapped_drive_identity": any(spec.name == "unc-mapped-drive-identity" for spec in selected_specs),
                "vhd_long_path_special_names": any(spec.name == "vhd-long-path-special-names" for spec in selected_specs),
                "disk_space_guard_live": any(spec.name == "disk-space-guard-live" for spec in selected_specs),
                "vhd_profile_isolation": any(spec.name == "vhd-profile-isolation" for spec in selected_specs),
                "vhd_profile_durability": any(spec.name == "vhd-profile-durability" for spec in selected_specs),
                "category_incoming_path_matrix": any(spec.name == "category-incoming-path-matrix" for spec in selected_specs),
                "vhd_partfile_recovery": any(spec.name == "vhd-partfile-recovery" for spec in selected_specs),
                "admin_volume_cleanup_audit": any(spec.name == "admin-volume-cleanup-audit" for spec in selected_specs),
                "admin_volume_fixtures": bool(args.admin_volume_fixtures),
            },
            "integrations": {
                "arr_live_wire_suites": [
                    spec.name
                    for spec in selected_specs
                    if spec.is_prowlarr_emulebb or spec.is_arr_emulebb
                ],
            },
        },
        "arr_direct_search_stress_count": args.arr_direct_search_stress_count,
        "arr_prowlarr_search_stress_count": args.arr_prowlarr_search_stress_count,
        "child_suite_timeout_seconds": None,
        "emule_connection_timeout_seconds": args.emule_connection_timeout_seconds,
        "arr_search_timeout_seconds": args.arr_search_timeout_seconds,
        "document_download_timeout_seconds": args.document_download_timeout_seconds,
        "media_acquisition_timeout_minutes": args.media_acquisition_timeout_minutes,
        "arr_download_proof_mode": args.arr_download_proof_mode,
        "radarr_movie_root_configured": bool(args.radarr_movie_root),
        "radarr_movie_root_present": bool(args.radarr_movie_root),
        "sonarr_series_root_configured": bool(args.sonarr_series_root),
        "sonarr_series_root_present": bool(args.sonarr_series_root),
        "mounted_shared_root_configured": mounted_shared_root is not None,
        "mounted_shared_root": str(mounted_shared_root) if mounted_shared_root is not None else None,
        "admin_volume_fixtures": {
            "enabled": bool(args.admin_volume_fixtures),
            "vhd_size_mb": args.vhd_size_mb,
            "mount_root": str(mount_root) if mount_root is not None else None,
            "keep": bool(args.keep_admin_fixtures),
            "suite_names": [
                spec.name
                for spec in selected_specs
                if spec.requires_admin_volume_fixtures or spec.accepts_admin_volume_fixtures
            ],
        },
        "godzilla_local_swarm": {
            "visible_ui": bool(args.godzilla_visible_ui),
            "p2p_bind_interface_address": args.godzilla_p2p_bind_interface_address,
            "cpu_profile": bool(args.godzilla_cpu_profile),
            "stage": args.godzilla_stage,
            "vhd_runtime_root": args.godzilla_vhd_runtime_root,
            "total_client_count": args.godzilla_total_client_count,
            "peer_transfer_count": args.godzilla_peer_transfer_count,
            "harness_transfer_count": args.godzilla_harness_transfer_count,
            "emulebb_files": args.godzilla_emulebb_files,
            "extra_emulebb_files": args.godzilla_extra_emulebb_files,
            "harness_files": args.godzilla_harness_files,
            "adverse_kill_cycles": args.godzilla_adverse_kill_cycles,
            "adverse_kill_warmup_seconds": args.godzilla_adverse_kill_warmup_seconds,
            "adverse_recovery_timeout_seconds": args.godzilla_adverse_recovery_timeout_seconds,
        },
        "rest_cold_start_dump_stress": {
            "waves": args.rest_cold_start_dump_stress_waves,
            "searches_per_wave": args.rest_cold_start_dump_stress_searches_per_wave,
            "max_concurrent_searches": args.rest_cold_start_dump_stress_max_concurrent_searches,
            "search_observation_timeout_seconds": args.rest_cold_start_dump_stress_search_observation_timeout_seconds,
            "downloads_per_wave": args.rest_cold_start_dump_stress_downloads_per_wave,
            "downloads_per_search": args.rest_cold_start_dump_stress_downloads_per_search,
            "max_missing_download_triggers": args.rest_cold_start_dump_stress_max_missing_download_triggers,
            "synthetic_queue_fill_count": args.rest_cold_start_dump_stress_synthetic_queue_fill_count,
            "synthetic_queue_fill_size_bytes": args.rest_cold_start_dump_stress_synthetic_queue_fill_size_bytes,
            "synthetic_queue_fill_batch_size": args.rest_cold_start_dump_stress_synthetic_queue_fill_batch_size,
            "target_completed_downloads": args.rest_cold_start_dump_stress_target_completed_downloads,
            "completion_timeout_seconds": args.rest_cold_start_dump_stress_completion_timeout_seconds,
            "max_active_downloads": args.rest_cold_start_dump_stress_max_active_downloads,
            "allow_required_zero_result_searches": bool(args.rest_cold_start_dump_stress_allow_required_zero_result_searches),
            "skip_transfer_cleanup": bool(args.rest_cold_start_dump_stress_skip_transfer_cleanup),
            "download_churn_interval_seconds": args.rest_cold_start_dump_stress_download_churn_interval_seconds,
            "download_remove_count_per_churn": args.rest_cold_start_dump_stress_download_remove_count_per_churn,
            "resource_monitor_interval_seconds": args.rest_cold_start_dump_stress_resource_monitor_interval_seconds,
            "post_drain_seconds": args.rest_cold_start_dump_stress_post_drain_seconds,
            "tool_timeout_seconds": args.rest_cold_start_dump_stress_tool_timeout_seconds,
            "enable_umdh": bool(args.rest_cold_start_dump_stress_enable_umdh),
            "skip_umdh_diffs": bool(args.rest_cold_start_dump_stress_skip_umdh_diffs),
            "cpu_profile": bool(args.rest_cold_start_dump_stress_cpu_profile),
            "cpu_profile_max_file_mb": args.rest_cold_start_dump_stress_cpu_profile_max_file_mb,
            "cpu_profile_stack": bool(args.rest_cold_start_dump_stress_cpu_profile_stack),
            "cpu_profile_stack_min_hits": args.rest_cold_start_dump_stress_cpu_profile_stack_min_hits,
            "cpu_profile_symbols_required": bool(args.rest_cold_start_dump_stress_cpu_profile_symbols_required),
            "skip_dumps": bool(args.rest_cold_start_dump_stress_skip_dumps),
        },
        "rest_contract_completeness_expected": args.rest_coverage_budget != "smoke",
        "dependency_resolution": {
            "mode": args.dependency_mode,
            "channel": args.dependency_channel,
            "cache_root": args.dependency_cache_root,
            "refresh": bool(args.refresh_dependencies),
        },
        "local_dependency_overrides": {
            "ed2k_server_exe": args.ed2k_server_exe,
            "client2_app_exe": args.client2_app_exe,
        },
        "arr_live_wire_suites": [
            spec.name
            for spec in selected_specs
            if spec.is_prowlarr_emulebb or spec.is_arr_emulebb
        ],
        "fail_fast": bool(args.fail_fast),
        "plan_only": bool(args.plan_only),
        "strict_success_required": True,
        "suites": [],
    }
    if args.campaign_scenario_key or args.campaign_scenario_id:
        summary["campaign_scenario"] = {
            "key": args.campaign_scenario_key,
            "scenario_id": args.campaign_scenario_id,
            "vm_profile": args.campaign_scenario_vm_profile,
            "local_suites": list(args.campaign_scenario_local_suite or ()),
            "execution_mode": "local",
            "uses_local_swarm": bool(args.campaign_scenario_uses_local_swarm),
            **campaign_scenario_network_contract(args.campaign_scenario_id, args.campaign_scenario_key),
        }

    for spec in selected_specs:
        child_artifacts_dir = paths.source_artifacts_dir / spec.name
        child_p2p_bind_interface_name = suite_p2p_bind_interface_name(
            spec,
            args.p2p_bind_interface_name,
            lan_bind_interface_name,
        )
        p2p_lan_address = lan_bind_addr if spec.network_scope == "lan" or args.campaign_scenario_uses_local_swarm else ""
        child_p2p_bind_interface_address = suite_p2p_bind_interface_address(
            spec,
            p2p_lan_address,
            vpn_bind_interface_address,
        )
        child_live_wire_inputs_file = (
            local_swarm_live_wire_inputs_file
            if spec.name in LOCAL_SWARM_ARR_SUITE_NAMES and local_swarm_live_wire_inputs_file is not None
            else live_wire_inputs_file
        )
        command = build_suite_command(
            spec=spec,
            scripts_dir=scripts_dir,
            python_executable=python_executable,
            workspace_root=paths.workspace_root,
            configuration=args.configuration,
            artifacts_dir=paths.source_artifacts_dir,
            app_root=paths.app_root,
            app_exe=paths.app_exe,
            seed_config_dir=seed_config_dir,
            live_process_monitor_profile_dir=live_process_monitor_profile_dir,
            startup_trace_mode=args.startup_trace_mode,
            shared_root=shared_root,
            preference_ui_directories_tree_stress=args.preference_ui_directories_tree_stress,
            shared_files_ui_scenarios=shared_files_ui_scenarios or None,
            shared_files_tree_stress_churn_cycles=args.shared_files_tree_stress_churn_cycles,
            skip_live_seed_refresh=args.skip_live_seed_refresh,
            rest_server_search_count=args.rest_server_search_count,
            rest_kad_search_count=args.rest_kad_search_count,
            rest_download_trigger_count=args.rest_download_trigger_count,
            rest_search_method_override=args.rest_search_method_override,
            rest_webserver_scheme=args.rest_webserver_scheme,
            rest_coverage_budget=args.rest_coverage_budget,
            rest_stress_budget=args.rest_stress_budget,
            rest_stress_duration_seconds=args.rest_stress_duration_seconds,
            rest_stress_concurrency=args.rest_stress_concurrency,
            rest_stress_max_failures=args.rest_stress_max_failures,
            rest_stress_request_timeout_seconds=args.rest_stress_request_timeout_seconds,
            rest_socket_adversity_budget=args.rest_socket_adversity_budget,
            rest_tls_handshake_adversity_budget=args.rest_tls_handshake_adversity_budget,
            rest_leak_churn_budget=args.rest_leak_churn_budget,
            rest_leak_churn_cycles=args.rest_leak_churn_cycles,
            rest_stop_start_after_churn=args.rest_stop_start_after_churn,
            vpn_guard_live_config=effective_vpn_guard_live_config_path,
            vpn_guard_allowed_public_ip_cidrs=effective_vpn_guard_allowed_public_ip_cidrs,
            vpn_guard_scenario=args.vpn_guard_scenario,
            vpn_guard_expected_startup_block=args.vpn_guard_expected_startup_block,
            multi_client_require_optional_clients=args.multi_client_require_optional_clients,
            multi_client_native_sx2=args.multi_client_native_sx2,
            amule_revision=args.amule_revision,
            multi_client_native_size_boundary=args.multi_client_native_size_boundary,
            p2p_bind_interface_name=child_p2p_bind_interface_name,
            p2p_bind_interface_address=child_p2p_bind_interface_address,
            godzilla_visible_ui=args.godzilla_visible_ui,
            godzilla_p2p_bind_interface_address=args.godzilla_p2p_bind_interface_address,
            godzilla_cpu_profile=args.godzilla_cpu_profile,
            godzilla_stage=args.godzilla_stage,
            godzilla_vhd_runtime_root=args.godzilla_vhd_runtime_root,
            godzilla_total_client_count=args.godzilla_total_client_count,
            godzilla_peer_transfer_count=args.godzilla_peer_transfer_count,
            godzilla_harness_transfer_count=args.godzilla_harness_transfer_count,
            godzilla_emulebb_files=args.godzilla_emulebb_files,
            godzilla_extra_emulebb_files=args.godzilla_extra_emulebb_files,
            godzilla_harness_files=args.godzilla_harness_files,
            godzilla_adverse_kill_cycles=args.godzilla_adverse_kill_cycles,
            godzilla_adverse_kill_warmup_seconds=args.godzilla_adverse_kill_warmup_seconds,
            godzilla_adverse_recovery_timeout_seconds=args.godzilla_adverse_recovery_timeout_seconds,
            live_wire_inputs_file=child_live_wire_inputs_file,
            search_ui_search_rounds=args.search_ui_search_rounds,
            search_ui_download_lifecycle_count=args.search_ui_download_lifecycle_count,
            arr_direct_search_stress_count=args.arr_direct_search_stress_count,
            arr_prowlarr_search_stress_count=args.arr_prowlarr_search_stress_count,
            allow_prowlarr_live_search_availability_gap=args.profile
            in {"controller-surface", "installer-controller-surface"},
            emule_connection_timeout_seconds=args.emule_connection_timeout_seconds,
            arr_search_timeout_seconds=args.arr_search_timeout_seconds,
            document_download_timeout_seconds=args.document_download_timeout_seconds,
            media_acquisition_timeout_minutes=args.media_acquisition_timeout_minutes,
            arr_download_proof_mode=args.arr_download_proof_mode,
            radarr_movie_root=radarr_movie_root,
            sonarr_series_root=sonarr_series_root,
            rest_cold_start_dump_stress_waves=args.rest_cold_start_dump_stress_waves,
            rest_cold_start_dump_stress_searches_per_wave=args.rest_cold_start_dump_stress_searches_per_wave,
            rest_cold_start_dump_stress_max_concurrent_searches=args.rest_cold_start_dump_stress_max_concurrent_searches,
            rest_cold_start_dump_stress_search_observation_timeout_seconds=args.rest_cold_start_dump_stress_search_observation_timeout_seconds,
            rest_cold_start_dump_stress_downloads_per_wave=args.rest_cold_start_dump_stress_downloads_per_wave,
            rest_cold_start_dump_stress_downloads_per_search=args.rest_cold_start_dump_stress_downloads_per_search,
            rest_cold_start_dump_stress_max_missing_download_triggers=args.rest_cold_start_dump_stress_max_missing_download_triggers,
            rest_cold_start_dump_stress_synthetic_queue_fill_count=args.rest_cold_start_dump_stress_synthetic_queue_fill_count,
            rest_cold_start_dump_stress_synthetic_queue_fill_size_bytes=args.rest_cold_start_dump_stress_synthetic_queue_fill_size_bytes,
            rest_cold_start_dump_stress_synthetic_queue_fill_batch_size=args.rest_cold_start_dump_stress_synthetic_queue_fill_batch_size,
            rest_cold_start_dump_stress_target_completed_downloads=args.rest_cold_start_dump_stress_target_completed_downloads,
            rest_cold_start_dump_stress_completion_timeout_seconds=args.rest_cold_start_dump_stress_completion_timeout_seconds,
            rest_cold_start_dump_stress_max_active_downloads=args.rest_cold_start_dump_stress_max_active_downloads,
            rest_cold_start_dump_stress_allow_required_zero_result_searches=args.rest_cold_start_dump_stress_allow_required_zero_result_searches,
            rest_cold_start_dump_stress_skip_transfer_cleanup=args.rest_cold_start_dump_stress_skip_transfer_cleanup,
            rest_cold_start_dump_stress_download_churn_interval_seconds=args.rest_cold_start_dump_stress_download_churn_interval_seconds,
            rest_cold_start_dump_stress_download_remove_count_per_churn=args.rest_cold_start_dump_stress_download_remove_count_per_churn,
            rest_cold_start_dump_stress_resource_monitor_interval_seconds=args.rest_cold_start_dump_stress_resource_monitor_interval_seconds,
            rest_cold_start_dump_stress_post_drain_seconds=args.rest_cold_start_dump_stress_post_drain_seconds,
            rest_cold_start_dump_stress_tool_timeout_seconds=args.rest_cold_start_dump_stress_tool_timeout_seconds,
            rest_cold_start_dump_stress_enable_umdh=args.rest_cold_start_dump_stress_enable_umdh,
            rest_cold_start_dump_stress_skip_umdh_diffs=args.rest_cold_start_dump_stress_skip_umdh_diffs,
            rest_cold_start_dump_stress_cpu_profile=args.rest_cold_start_dump_stress_cpu_profile,
            rest_cold_start_dump_stress_cpu_profile_max_file_mb=args.rest_cold_start_dump_stress_cpu_profile_max_file_mb,
            rest_cold_start_dump_stress_cpu_profile_stack=args.rest_cold_start_dump_stress_cpu_profile_stack,
            rest_cold_start_dump_stress_cpu_profile_stack_min_hits=args.rest_cold_start_dump_stress_cpu_profile_stack_min_hits,
            rest_cold_start_dump_stress_cpu_profile_symbols_required=args.rest_cold_start_dump_stress_cpu_profile_symbols_required,
            rest_cold_start_dump_stress_skip_dumps=args.rest_cold_start_dump_stress_skip_dumps,
            local_kad_bootstrap_mode=args.local_kad_bootstrap_mode,
            local_kad_nodes_dat_fixture_mode=args.local_kad_nodes_dat_fixture_mode,
            resource_ui_language_timeout_seconds=args.resource_ui_language_timeout_seconds,
            mounted_shared_root=mounted_shared_root,
            admin_volume_fixtures=args.admin_volume_fixtures,
            vhd_size_mb=args.vhd_size_mb,
            mount_root=mount_root,
            keep_admin_fixtures=args.keep_admin_fixtures,
            dependency_mode=args.dependency_mode,
            dependency_channel=args.dependency_channel,
            dependency_cache_root=Path(args.dependency_cache_root) if args.dependency_cache_root else None,
            refresh_dependencies=args.refresh_dependencies,
            ed2k_server_exe=Path(args.ed2k_server_exe) if args.ed2k_server_exe else None,
            client2_app_exe=Path(args.client2_app_exe) if args.client2_app_exe else None,
            prowlarr_exe=Path(args.prowlarr_exe) if args.prowlarr_exe else None,
            radarr_exe=Path(args.radarr_exe) if args.radarr_exe else None,
            sonarr_exe=Path(args.sonarr_exe) if args.sonarr_exe else None,
            lan_bind_addr=lan_bind_addr or None,
            fail_fast=args.fail_fast,
        )
        started = time.monotonic()
        vpn_guard_hook_context = build_vpn_guard_hook_context(
            app_exe=paths.app_exe,
            p2p_bind_interface_name=child_p2p_bind_interface_name,
            allowed_public_ip_cidrs=effective_vpn_guard_allowed_public_ip_cidrs,
        )
        vpn_guard_setup_hooks: list[dict[str, object]] = []
        vpn_guard_restore_hooks: list[dict[str, object]] = []
        if args.plan_only:
            return_code = 0
            suite_cpu_profile = None
            child_result = None
            suite_status = "planned"
        else:
            vpn_guard_setup_hooks = setup_vpn_guard_campaign_scenario(
                vpn_guard_config if spec.accepts_vpn_guard_profile else None,
                args.vpn_guard_scenario,
                vpn_guard_hook_context,
            )
            try:
                return_code, suite_cpu_profile = run_suite_command_with_optional_cpu_profile(
                    command,
                    spec=spec,
                    args=args,
                    child_artifacts_dir=child_artifacts_dir,
                    app_exe=paths.app_exe,
                )
            finally:
                vpn_guard_restore_hooks = restore_vpn_guard_campaign_scenario(
                    vpn_guard_config if spec.accepts_vpn_guard_profile else None,
                    args.vpn_guard_scenario,
                    vpn_guard_hook_context,
                )
            child_result = read_child_suite_result(child_artifacts_dir)
            suite_status = get_suite_status_from_return_code(return_code)
        result = {
            "name": spec.name,
            "category": spec.category,
            "network_scope": spec.network_scope,
            "status": suite_status,
            "return_code": return_code,
            "timed_out": False,
            "timeout_seconds": None,
            "duration_seconds": round(time.monotonic() - started, 3),
            "artifacts_dir": str(child_artifacts_dir.resolve()),
            "command": command,
            "p2p_bind_interface_name": child_p2p_bind_interface_name,
            "p2p_bind_interface_address": child_p2p_bind_interface_address or "",
            "scenario_names": (
                list(shared_files_ui_scenarios)
                if spec.name == "shared-files-ui" and shared_files_ui_scenarios
                else list(spec.scenarios)
            ),
            "uses_live_seed_refresh": bool(spec.uses_live_seed_refresh and not args.skip_live_seed_refresh),
        }
        if suite_cpu_profile is not None:
            result["cpu_profile"] = suite_cpu_profile
            result.setdefault("diagnostics", {})["cpu_profile"] = suite_cpu_profile  # type: ignore[index]
            if suite_cpu_profile.get("status") == "failed" and suite_status == "passed":
                suite_status = "failed"
                result["status"] = suite_status
        if args.profile_memory:
            resource_diagnostics = extract_child_resource_diagnostics(child_result)
            result.setdefault("diagnostics", {})["resources"] = (  # type: ignore[index]
                resource_diagnostics
                or {
                    "resource_monitor": {
                        "enabled": False,
                        "reason": "child result did not publish resource diagnostics",
                    }
                }
            )
        if spec.name == "preference-ui":
            result["directories_tree_stress"] = bool(args.preference_ui_directories_tree_stress)
        if spec.is_resource_ui_smoke:
            result["language_scope"] = "release"
        if spec.accepts_vpn_guard_profile:
            result["vpn_guard"] = dict(summary["vpn_guard"])  # type: ignore[arg-type]
            result["vpn_guard_hooks"] = {
                "setup": vpn_guard_setup_hooks,
                "restore": vpn_guard_restore_hooks,
            }
        if spec.is_rest_api:
            result.update(
                {
                    "rest_coverage_budget": args.rest_coverage_budget,
                    "rest_stress_budget": args.rest_stress_budget,
                    "rest_stress_duration_seconds": args.rest_stress_duration_seconds,
                    "rest_stress_concurrency": args.rest_stress_concurrency,
                    "rest_stress_max_failures": args.rest_stress_max_failures,
                    "rest_stress_request_timeout_seconds": args.rest_stress_request_timeout_seconds,
                    "rest_socket_adversity_budget": args.rest_socket_adversity_budget,
                    "rest_tls_handshake_adversity_budget": args.rest_tls_handshake_adversity_budget,
                    "rest_leak_churn_budget": args.rest_leak_churn_budget,
                    "rest_leak_churn_cycles": args.rest_leak_churn_cycles,
                    "rest_stop_start_after_churn": bool(args.rest_stop_start_after_churn),
                    "rest_download_trigger_count": args.rest_download_trigger_count,
                    "rest_search_method_override": args.rest_search_method_override,
                    "rest_contract_completeness_expected": args.rest_coverage_budget != "smoke",
                }
            )
        if spec.is_search_ui_live:
            result.update(
                {
                    "live_wire_inputs_file": str(child_live_wire_inputs_file),
                    "search_ui_search_rounds": args.search_ui_search_rounds,
                    "search_ui_download_lifecycle_count": args.search_ui_download_lifecycle_count,
                }
            )
        if spec.is_prowlarr_emulebb or spec.is_arr_emulebb:
            arr_result = {
                "arr_integration": True,
                "live_wire_inputs_file": str(child_live_wire_inputs_file),
                "emule_connection_timeout_seconds": args.emule_connection_timeout_seconds,
                "arr_search_timeout_seconds": args.arr_search_timeout_seconds,
            }
            if spec.is_prowlarr_emulebb:
                arr_result.update(
                    {
                        "arr_direct_search_stress_count": args.arr_direct_search_stress_count,
                        "arr_prowlarr_search_stress_count": args.arr_prowlarr_search_stress_count,
                        "document_download_timeout_seconds": args.document_download_timeout_seconds,
                    }
                )
            if spec.is_arr_emulebb:
                arr_result["media_acquisition_timeout_minutes"] = args.media_acquisition_timeout_minutes
                if spec.name == "radarr-emulebb":
                    arr_result["radarr_movie_root_configured"] = bool(args.radarr_movie_root)
                if spec.name == "sonarr-emulebb":
                    arr_result["sonarr_series_root_configured"] = bool(args.sonarr_series_root)
            result.update(arr_result)
        if spec.is_rest_cold_start_dump_stress:
            result.update(
                {
                    "live_wire_inputs_file": str(child_live_wire_inputs_file),
                    "rest_cold_start_dump_stress": dict(summary["rest_cold_start_dump_stress"]),  # type: ignore[arg-type]
                }
            )
        if spec.requires_admin_volume_fixtures or spec.accepts_admin_volume_fixtures:
            result["admin_volume_fixture"] = dict(summary["admin_volume_fixtures"])  # type: ignore[arg-type]
        emulebb_probe_roots = (
            [live_process_monitor_profile_dir]
            if spec.name == "live-process-monitor" and live_process_monitor_profile_dir is not None
            else []
        )
        vpn_public_ip_check = build_vpn_public_ip_check(
            child_artifacts_dir=child_artifacts_dir,
            p2p_bind_interface_name=child_p2p_bind_interface_name,
            network_scope=spec.network_scope,
            allowed_public_ip_cidrs=effective_vpn_guard_allowed_public_ip_cidrs,
            emulebb_probe_roots=emulebb_probe_roots,
        )
        result["vpn_public_ip_check"] = vpn_public_ip_check
        if vpn_public_ip_check.get("enabled") and not vpn_public_ip_check.get("matched"):
            suite_status = "failed"
            result["status"] = suite_status
        summary["suites"].append(result)  # type: ignore[index]
        if suite_status == "failed":
            summary["status"] = "failed"
            if args.fail_fast:
                break

    if args.plan_only and summary["status"] == "passed":
        summary["status"] = "planned"
    summary["local_dump_files"] = harness_cli_common.collect_local_dump_files(paths.local_dumps)
    result_path = paths.source_artifacts_dir / result_file_name(paths.suite_name)
    harness_cli_common.write_json_file(result_path, summary)
    harness_cli_common.publish_run_artifacts(paths)
    harness_cli_common.publish_latest_report(paths)
    harness_cli_common.cleanup_source_artifacts(paths)
    return summary
