"""SSD fixture and read-only multi-disk I/O characterization for eMuleBB Rust."""

from __future__ import annotations

import argparse
import errno
import hashlib
import ipaddress
import json
import math
import os
import platform
import re
import shlex
import socket
import sqlite3
import shutil
import stat
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from contextlib import ExitStack, closing, nullcontext
from dataclasses import dataclass, field
from datetime import datetime, timezone
from functools import cache
from itertools import islice
from pathlib import Path
from typing import Callable, TypedDict

from . import (
    armv7_resource_admission,
    diagnostic_logs,
    ed2k_file_observer,
    ed2k_server as ed2k_harness,
    kad_nodes,
    native_slot_recycle,
    rust_client,
    rust_cgroup_budget,
    rust_local_ed2k,
    rust_metadata,
    rust_openapi_responses,
    rust_rest_conformance,
    rust_rest_contract,
    rust_shared_library_fixture as fixture,
    rust_shared_library_storage as storage,
)
from .rust_local_ed2k import PayloadProgress
from .rust_shared_library_kad import CoupledKadPublications, summarize_database_work
from .paths import (
    get_required_emule_workspace_root,
    get_workspace_output_root,
    path_is_relative_to,
)
from .script_modules import load_script_module

REPORT_SCHEMA = "emulebb.rust-shared-library-io.v8"
RETAINED_DOWNLOAD_EXPECTED = {
    "downloadJobs": 100_000,
    "unfinishedDownloads": 1_000,
    "completedDownloads": 99_000,
    "startedDownloads": 100,
    "stoppedDownloads": 900,
}
MEDIA_REPORT_SCHEMA = "emulebb.rust-shared-library-media-io.v4"
LAN_STARTUP_REPORT_SCHEMA = "emulebb.rust-shared-library-lan-startup.v1"
OFFERFILES_SCALE_REPORT_SCHEMA = "emulebb.rust-offerfiles-scale.v1"
OWNER_SCHEMA = "emulebb.rust-shared-library-io-owner.v1"
FIXTURE_SCHEMA = fixture.FIXTURE_SCHEMA
API_KEY = "rust-shared-library-io-local-only-key"
COUPLED_P2P_IP = "127.0.0.1"
COUPLED_KAD_PORT = 20020
COUPLED_SCAN_POLL_SECONDS = 0.25
PERSISTENCE_POLICY_ENV = "EMULEBB_PERSISTENCE_QUALIFICATION"
PERSISTENCE_POLICIES = ("adaptive", "fixed", "scaled-bytes", "candidate-eight")
PERSISTENCE_TRACE_TARGET = "transfer_persistence"
PERSISTENCE_SHUTDOWN_LOG_MAX_BYTES = 1024 * 1024
LARGER_HOST_MEMORY_BYTES = 4 * 1024 ** 3
LARGER_HOST_CPUS = 8
DEFAULT_TIMEOUT_SECONDS = 2 * 60 * 60
INITIAL_SCAN_NO_PROGRESS_SECONDS = 5 * 60
CATALOG_FENCE_POLL_SECONDS = 0.5
DEFAULT_WATCHER_TIMEOUT_SECONDS = 10 * 60
DEFAULT_WATCHER_POLL_SECONDS = 0.5
STARTUP_SHARED_CATALOG_COHORT = 200
CATALOG_HYDRATION_TIMEOUT_SECONDS = 15 * 60
DEFAULT_LAN_STARTUP_TIMEOUT_SECONDS = 5 * 60
DEFAULT_OFFERFILES_SCALE_TIMEOUT_SECONDS = 3 * 60 * 60
HOSTED_LIBRARY_DISK_RESERVE_BYTES = 2 * 1024 ** 3
STATUS_LATENCY_LIMIT_SECONDS = 10.0
LOW_RESOURCE_PROFILES = {
    "regression-256": (256, 1_000, 20, 30 * 60),
    "advisory-128": (128, 100, 2, 10 * 60),
}
LIBRARY_CONTAINER_AMD64_TARGET = "x86_64-unknown-linux-gnu"
LIBRARY_CONTAINER_ARM64_TARGET = "aarch64-unknown-linux-gnu"
LIBRARY_CONTAINER_TARGETS = {
    LIBRARY_CONTAINER_AMD64_TARGET: ("x86_64", "amd64"),
    LIBRARY_CONTAINER_ARM64_TARGET: ("aarch64", "arm64"),
}
LIBRARY_FILES_PROBE_PATH = "/library/files?view=shared&limit=1&countTotal=true"
LIBRARY_FILE_SORTS = (
    "displayName", "sizeBytes", "sessionUploadedBytes", "sessionUploadRequests",
    "sessionAcceptedUploads", "lifetimeUploadedBytes", "lifetimeUploadRequests",
    "lifetimeAcceptedUploads", "lastUploadRequestedAt", "lastUploadedAt",
)
LIBRARY_SUBSTRING_PROBES = ("FiLe-000", "CASE-VARIANT", "[bracketed]", "a_%", "CAF\u00c9")
OFFERFILES_SCALE_BATCH_MAX = 200
OFFERFILES_SCALE_MIN_INTERVAL_MS = 500
OFFERFILES_SCALE_MEMORY_LIMIT_BYTES = 512 * 1024 * 1024
OFFERFILES_SCALE_PACING_TOLERANCE_SECONDS = 2.0
ACTIVE_LOCAL_SOURCES_SQL = """
    SELECT local_file_instances.path_id,
           local_file_instances.known_file_id,
           local_file_instances.size_bytes,
           local_file_instances.verified_fingerprint
    FROM local_file_instances
    WHERE EXISTS (
      SELECT 1 FROM shared_file_memberships
      JOIN shared_directory_roots
        ON shared_directory_roots.id = shared_file_memberships.root_id
      WHERE shared_file_memberships.path_id = local_file_instances.path_id
      AND shared_file_memberships.removed_at_s IS NULL
      AND shared_directory_roots.enabled = 1
      AND shared_directory_roots.deleted_at_s IS NULL
      AND shared_directory_roots.accessible = 1
      AND shared_directory_roots.shareable = 1
    )
"""
DEFAULT_MEDIA_ROOTS_FILE = (
    Path(__file__).resolve().parent.parent
    / "live-wire-emulebb-rust-sharedroots.local.txt"
)


@cache
def _lan_transfer_harness():
    """Load Windows cross-client controls only for the LAN-specific commands."""
    return load_script_module("deterministic_two_client_transfer_shared_library_io",
                              "deterministic-two-client-transfer.py")


@cache
def _lan_kad_harness():
    """Keep LAN swarm dependencies out of the portable library/history campaign."""
    return load_script_module("local_kad_swarm_shared_library_io", "local-kad-swarm.py")


@cache
def _native_transfer_harness():
    """Reuse native package payload, port and explicit client-admission helpers."""
    return load_script_module("package_transfer_shared_library_io", "smoke-rust-release-package.py")


@dataclass(frozen=True)
class HarnessPaths:
    """Canonical source, fixture, run, and report paths for this harness."""

    workspace_root: Path
    output_root: Path
    rust_repo: Path
    scenario_root: Path
    fixture_root: Path
    manifest_path: Path
    owner_path: Path
    runs_root: Path
    reports_root: Path
    staged_executable: Path | None


def resolve_paths(*, rust_repo: Path | None = None, registered_stage: bool = False,
                  require_runtime: bool = False) -> HarnessPaths:
    """Resolve mandatory operator state without mutating environment variables."""

    workspace_root = get_required_emule_workspace_root()
    output_root = get_workspace_output_root()
    explicit_source = rust_repo is not None
    rust_repo = (rust_repo or workspace_root / "repos" / "emulebb-rust").resolve()
    scenario_root = output_root / "profiles" / "emulebb-rust-shared-library-io"
    reports_root = output_root / "reports" / "emulebb-rust" / "shared-library-io"
    executable = rust_client.staged_executable(output_root)
    boundary = workspace_root / "workspaces" / "agents"
    if registered_stage:
        if not explicit_source or not rust_repo.is_relative_to(boundary):
            raise RuntimeError("Registered campaign requires an explicit managed Rust source")
        from .workspace_layout import resolve_selected_workspace_repo

        selected = resolve_selected_workspace_repo(Path(__file__).parents[1], "emulebb-rust")
        if rust_repo != selected:
            raise RuntimeError("Campaign Rust source differs from the registered companion")
        parts = rust_repo.relative_to(boundary).parts
        if len(parts) != 2 or parts[1] != "emulebb-rust":
            raise RuntimeError("Campaign requires a registered Rust repository root")
        scenario_root = output_root / "profiles" / "workstreams" / parts[0] / "emulebb-rust-shared-library-io"
        reports_root = output_root / "reports" / "workstreams" / parts[0] / "shared-library-io"
        # Fixture preparation needs no executable. Runtime admission must never
        # fall back to the operator stage when the selected receipt is missing.
        executable = None
        if require_runtime:
            executable = Path(rust_client.verified_runtime_stage(rust_repo, output_root)["executable"])
    elif rust_repo.is_relative_to(boundary):
        raise RuntimeError("Managed campaign requires --registered-stage")
    if not rust_repo.is_dir():
        raise RuntimeError(
            f"emulebb-rust repository is missing below EMULEBB_WORKSPACE_ROOT: {rust_repo}"
        )
    if not path_is_relative_to(scenario_root, output_root):
        raise RuntimeError(
            "shared-library I/O scenario root escaped EMULEBB_WORKSPACE_OUTPUT_ROOT"
        )
    return HarnessPaths(
        workspace_root=workspace_root,
        output_root=output_root,
        rust_repo=rust_repo,
        scenario_root=scenario_root,
        fixture_root=scenario_root / "fixture" / "library",
        manifest_path=scenario_root / "fixture-manifest.json",
        owner_path=scenario_root / ".emulebb-rust-shared-library-io-owner.json",
        runs_root=scenario_root / "runs",
        reports_root=reports_root,
        staged_executable=executable,
    )


def path_fingerprint(path: Path) -> str:
    """Return a stable non-reversible identifier without publishing a local path."""

    normalized = os.path.normcase(str(path.resolve())).encode(
        "utf-8", errors="surrogatepass"
    )
    return hashlib.sha256(normalized).hexdigest()[:16]


def utc_now() -> str:
    return (
        datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
    )


def write_json(path: Path, payload: object) -> None:
    """Atomically writes a human-readable JSON artifact."""

    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(
        json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    os.replace(temporary, path)


def fixture_manifest(
    spec: FixtureSpec, *, status: str, disk_number: int | None
) -> dict[str, object]:
    return {
        "schema": FIXTURE_SCHEMA,
        "status": status,
        "contentGeneration": "base-v2",
        "generatedAtUtc": utc_now(),
        "cacheCondition": "bestEffort",
        "cacheFlushAttempted": False,
        "targetRoots": [{"role": "ssdBaseline", "diskNumber": disk_number}],
        "fileCount": spec.file_count,
        "totalBytes": spec.total_bytes,
        "layout": {
            "topDirectories": spec.top_directories,
            "leafDirectoriesPerTop": spec.leaf_directories_per_top,
            "filesPerLeaf": spec.files_per_leaf,
        },
        "sizeBuckets": [
            {"count": spec.small_count, "sizeBytes": spec.small_size},
            {"count": spec.medium_count, "sizeBytes": spec.medium_size},
            {"count": spec.large_count, "sizeBytes": spec.large_size},
        ],
        "mutation": {
            "fileCount": len(mutation_indices(spec)),
            "totalBytes": expected_mutation_bytes(spec),
        },
        "longPaths": {
            "fileCount": fixture.baseline_long_path_count(spec),
            "minimumRelativeCharacters": fixture.LONG_PATH_MIN_RELATIVE_CHARS,
            "maximumComponentCharacters": fixture.LONG_SEGMENT_LENGTH,
            "nativeLengthUnit": storage.native_length_unit(),
        },
        "unicodeCohort": fixture.unicode_cohort_summary(spec),
        "watcherCohort": fixture.watcher_cohort_summary(),
    }


def sanitized_disk_inventory(rows: list[dict[str, object]]) -> list[dict[str, object]]:
    """Remove local paths while retaining capacity/topology evidence."""

    sanitized: list[dict[str, object]] = []
    for row in rows:
        volumes = []
        volume_rows = row.get("volumes") or []
        if isinstance(volume_rows, dict):
            volume_rows = [volume_rows]
        for volume in volume_rows:
            if not isinstance(volume, dict):
                continue
            access_paths = volume.get("accessPaths") or []
            if isinstance(access_paths, str):
                access_paths = [access_paths]
            volumes.append(
                {
                    "mountPointFingerprints": [
                        path_fingerprint(Path(value))
                        for value in access_paths
                        if isinstance(value, str) and value
                    ],
                    "sizeBytes": volume.get("sizeBytes"),
                    "freeBytes": volume.get("freeBytes"),
                }
            )
        sanitized.append(
            {
                key: row.get(key)
                for key in (
                    "diskNumber",
                    "friendlyName",
                    "busType",
                    "mediaType",
                    "sizeBytes",
                    "healthStatus",
                    "operationalStatus",
                )
            }
            | {"volumes": volumes}
        )
    return sanitized


# Public facade aliases keep existing harness imports stable while the implementation
# is split by responsibility.
FixtureSpec = fixture.FixtureSpec
PRODUCTION_SPEC = fixture.PRODUCTION_SPEC
MIB = fixture.MIB
MUTATION_COUNTS = fixture.MUTATION_COUNTS
file_size_for_index = fixture.file_size_for_index
relative_file_for_index = fixture.relative_file_for_index
iter_fixture_files = fixture.iter_fixture_files
mutation_indices = fixture.mutation_indices
expected_mutation_bytes = fixture.expected_mutation_bytes
deterministic_payload = fixture.deterministic_payload
validate_fixture = fixture.validate_fixture
_write_payload = fixture.write_payload
physical_disk_inventory = storage.physical_disk_inventory
assert_ssd_target = storage.assert_ssd_target


def target_disk(
    paths: HarnessPaths, inventory: list[dict[str, object]]
) -> dict[str, object]:
    return storage.target_disk(paths.scenario_root, paths.output_root, inventory)


def load_media_roots(path: Path) -> list[Path]:
    """Load private operator roots without publishing their names in reports."""

    path = path.absolute()
    if not stat.S_ISREG(fixture.media_path_stat(path).st_mode):
        raise RuntimeError("multi-HDD roots list must be an ordinary file")
    with storage.open_binary(path, "rb") as stream:
        contents = stream.read(65537)
    if len(contents) > 65536:
        raise RuntimeError("multi-HDD roots list exceeds 64 KiB")
    roots: list[Path] = []
    seen: set[str] = set()
    for line_number, raw_line in enumerate(
        contents.decode("utf-8-sig").splitlines(), start=1
    ):
        value = raw_line.strip()
        if not value or value.startswith("#"):
            continue
        candidate = Path(value)
        if not candidate.is_absolute():
            raise RuntimeError(f"multi-HDD root on line {line_number} must be absolute")
        if len(roots) >= fixture.MEDIA_MAX_ROOTS:
            raise RuntimeError("multi-HDD root count exceeds budget")
        if candidate == candidate.parent or not stat.S_ISDIR(fixture.media_path_stat(candidate).st_mode):
            raise RuntimeError(
                f"multi-HDD root on line {line_number} is not an existing directory"
            )
        resolved = candidate.resolve(strict=True)
        key = os.path.normcase(str(resolved))
        if key in seen:
            raise RuntimeError(f"multi-HDD root on line {line_number} is duplicated")
        seen.add(key)
        roots.append(resolved)
    if not roots:
        raise RuntimeError("multi-HDD roots file contains no directories")
    for index, root in enumerate(roots):
        for other in roots[index + 1 :]:
            if path_is_relative_to(root, other) or path_is_relative_to(other, root):
                raise RuntimeError("multi-HDD roots must not overlap or nest")
    return sorted(roots, key=os.fsencode)


def media_storage_targets(
    roots: list[Path], inventory: list[dict[str, object]], *, allow_non_hdd: bool
) -> list[storage.StorageTarget]:
    """Resolve private roots to distinct physical-disk evidence."""

    targets: list[storage.StorageTarget] = []
    devices: dict[int, str] = {}
    for index, root in enumerate(roots):
        target = storage.target_disk(root, Path(root.anchor), inventory)
        media_type = str(target.get("mediaType") or "Unspecified")
        if media_type.casefold() != "hdd" and not allow_non_hdd:
            raise RuntimeError(
                f"multi-HDD root {index + 1} resolved to {media_type!r}; "
                "use --allow-non-hdd only for an intentional mixed-media run"
            )
        counter_key = target.get("counterKey")
        if not isinstance(counter_key, str) or not counter_key.strip():
            raise RuntimeError("multi-HDD root has no physical-disk counter")
        counter_key = counter_key.casefold()
        if sum(str(row.get("counterKey")).casefold() == counter_key for row in inventory) != 1:
            raise RuntimeError("multi-HDD counter mapping is missing or ambiguous")
        # The general SSD helper permits a first extent. A per-device ceiling
        # needs proof that a volume belongs to a single physical device.
        if os.name == "nt":
            _, volume, number = storage._windows_volume_identity(root, require_single_disk=True)
            if (number is None or number != target.get("diskNumber") or volume != target.get("volumeName")
                    or counter_key != f"physicaldrive{number}"):
                raise RuntimeError("multi-HDD volume has ambiguous physical backing")
        device = fixture.media_path_stat(root).st_dev
        if devices.setdefault(device, counter_key) != counter_key:
            raise RuntimeError("one media device resolved to multiple counters")
        targets.append(
            storage.StorageTarget(
                role=f"mediaRoot{index + 1}",
                root=root,
                disk_number=target.get("diskNumber"),
                counter_key=counter_key,
                media_type=media_type,
                bus_type=str(target.get("busType") or ""),
                friendly_name=str(target.get("friendlyName") or ""),
                mount_path=Path(str(target.get("mountPath") or root.anchor)),
                expected_file_count=0,
                expected_bytes=0,
            )
        )
    return targets


def distinct_counter_keys(
    targets: list[storage.StorageTarget],
) -> list[str | int]:
    """Return stable physical counters in first-root order."""

    result: list[str | int] = []
    seen: set[str] = set()
    for target in targets:
        if target.counter_key is None:
            continue
        key = str(target.counter_key).casefold()
        if key not in seen:
            seen.add(key)
            result.append(target.counter_key)
    return result


def prepare_fixture(
    paths: HarnessPaths,
    *,
    allow_non_ssd: bool = False,
    spec: FixtureSpec = PRODUCTION_SPEC,
    observe_progress: Callable[[int], object] | None = None,
    writeback: storage.FixtureWriteback | None = None,
    guest_fixture_target: dict[str, object] | None = None,
) -> dict[str, object]:
    """Create or resume the owned synthetic library; never removes user data."""

    spec.validate()
    if guest_fixture_target is None:
        target = target_disk(paths, physical_disk_inventory())
        assert_ssd_target(target, allow_non_ssd=allow_non_ssd)
    else:
        target = guest_fixture_target
    reported_target = {"role": "ssdBaseline" if guest_fixture_target is None else "guestExt4"} | {
        key: target.get(key) for key in ("diskNumber", "counterKey", "mediaType", "busType", "friendlyName")
    }
    if paths.scenario_root.exists() and not paths.owner_path.is_file():
        raise RuntimeError(
            f"refusing to use unowned scenario directory: {paths.scenario_root}"
        )
    if paths.owner_path.is_file():
        owner = json.loads(paths.owner_path.read_text(encoding="utf-8"))
        if owner.get("schema") != OWNER_SCHEMA:
            raise RuntimeError("fixture ownership marker is invalid")
    if paths.owner_path.is_file() and paths.manifest_path.is_file():
        existing = json.loads(paths.manifest_path.read_text(encoding="utf-8"))
        if existing.get("schema") != FIXTURE_SCHEMA:
            raise RuntimeError(
                "fixture manifest is not v2; run cleanup --confirm-delete and prepare again"
            )
        if (
            existing.get("schema") == FIXTURE_SCHEMA
            and existing.get("status") == "prepared"
        ):
            validation = validate_fixture(paths.fixture_root, spec)
            if validation["ok"]:
                return {
                    "status": "prepared",
                    "createdCount": 0,
                    "reusedCount": spec.file_count,
                    "elapsedSeconds": 0.0,
                    "fixture": validation,
                    "contentGeneration": existing.get("contentGeneration"),
                    "targetRoots": [reported_target],
                }
    space = fixture_space_preflight(paths, spec, target)
    storage.make_directories(paths.scenario_root)
    if not paths.owner_path.exists():
        write_json(
            paths.owner_path, {"schema": OWNER_SCHEMA, "createdAtUtc": utc_now()}
        )
    write_json(
        paths.manifest_path,
        fixture_manifest(
            spec, status="preparing", disk_number=target.get("diskNumber")
        ),
    )

    created = 0
    reused = 0
    pruned = fixture.prune_superseded_fixture_paths(paths.fixture_root, spec)
    started = time.monotonic()
    with writeback if writeback is not None else nullcontext():
        for index, path, size in iter_fixture_files(paths.fixture_root, spec):
            if storage.is_file(path) and storage.stat(path).st_size == size:
                reused += 1
                continue
            _write_payload(path, deterministic_payload(index, size), writeback=writeback)
            created += 1
            if (created + reused) % 1000 == 0:
                print(
                    f"prepared {created + reused:,}/{spec.file_count:,} files", flush=True
                )
                if observe_progress is not None:
                    observe_progress(created + reused)
    validation = validate_fixture(paths.fixture_root, spec)
    if not validation["ok"]:
        raise RuntimeError(f"fixture validation failed: {validation}")
    manifest = fixture_manifest(
        spec, status="prepared", disk_number=target.get("diskNumber")
    )
    manifest["fixtureFingerprint"] = path_fingerprint(paths.fixture_root)
    manifest["validation"] = validation
    write_json(paths.manifest_path, manifest)
    return {
        "status": "prepared",
        "createdCount": created,
        "reusedCount": reused,
        "prunedCount": pruned,
        "spacePreflight": space,
        "elapsedSeconds": round(time.monotonic() - started, 3),
        "fixture": validation,
        "targetRoots": [reported_target],
    }


def fixture_space_preflight(paths: HarnessPaths, spec: FixtureSpec,
                            target: dict[str, object]) -> dict[str, int]:
    """Admit remaining fixture bytes before changing ownership or payload files."""
    remaining = 0
    largest = 0
    for _index, path, size in iter_fixture_files(paths.fixture_root, spec):
        if storage.is_file(path) and storage.stat(path).st_size == size:
            continue
        remaining += size
        largest = max(largest, size)
    probe = Path(str(target.get("mountPath") or paths.output_root))
    while not probe.exists() and probe != probe.parent:
        probe = probe.parent
    free = shutil.disk_usage(probe).free
    # WHY: payload replacement retains the previous file until an atomic rename.
    # Reserve one extra temporary payload, without crediting future pruning.
    required = remaining + largest
    if free < required:
        raise RuntimeError(f"Insufficient fixture space: need {required} bytes, available {free}")
    return {"remainingPayloadBytes": remaining, "requiredFreeBytes": required, "availableFreeBytes": free}


def load_prepared_manifest(paths: HarnessPaths) -> dict[str, object]:
    if not paths.owner_path.is_file() or not paths.manifest_path.is_file():
        raise RuntimeError("fixture is not prepared; run the prepare subcommand first")
    owner = json.loads(paths.owner_path.read_text(encoding="utf-8"))
    manifest = json.loads(paths.manifest_path.read_text(encoding="utf-8"))
    if owner.get("schema") != OWNER_SCHEMA:
        raise RuntimeError("fixture ownership marker is invalid")
    if manifest.get("schema") != FIXTURE_SCHEMA:
        raise RuntimeError(
            "fixture manifest is not v2; run cleanup --confirm-delete and prepare again"
        )
    if manifest.get("status") != "prepared":
        raise RuntimeError("fixture preparation did not complete")
    return manifest


def update_fixture_generation(paths: HarnessPaths, generation: str) -> None:
    """Persist which deterministic content generation currently occupies the tree."""

    manifest = load_prepared_manifest(paths)
    manifest["contentGeneration"] = generation
    manifest["generationUpdatedAtUtc"] = utc_now()
    write_json(paths.manifest_path, manifest)


# These implementations own long-path-safe fixture mutation after the facade's
# legacy helpers above have finished defining the command surface.
mutate_fixture = fixture.mutate_fixture
restore_fixture_baseline = fixture.restore_fixture_baseline


def choose_loopback_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


class RestClient:
    """Authenticated REST client that records status-call latency and errors."""

    def __init__(self, base_url: str, api_key: str) -> None:
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key
        self.samples: list[dict[str, object]] = []
        self.errors: list[dict[str, object]] = []

    def request(
        self,
        method: str,
        path: str,
        body: dict[str, object] | None = None,
        *,
        timeout_seconds: float = 120.0,
        record: bool = True,
    ) -> dict[str, object]:
        payload = None if body is None else json.dumps(body).encode("utf-8")
        request = urllib.request.Request(
            self.base_url + path,
            data=payload,
            method=method,
            headers={"X-API-Key": self.api_key, "Accept": "application/json"},
        )
        if payload is not None:
            request.add_header("Content-Type", "application/json; charset=utf-8")
        started = time.monotonic()
        try:
            with urllib.request.urlopen(request, timeout=timeout_seconds) as response:
                text = response.read().decode("utf-8")
            parsed = json.loads(text) if text else {}
            data = (
                parsed.get("data")
                if isinstance(parsed, dict) and isinstance(parsed.get("data"), dict)
                else parsed
            )
            if not isinstance(data, dict):
                raise RuntimeError("REST response was not a JSON object")
            return data
        except Exception as exc:
            if record:
                self.errors.append(
                    {"method": method, "path": path.split("?", 1)[0] if "cursor=" in path else path,
                     "errorType": type(exc).__name__}
                )
            raise
        finally:
            if record:
                self.samples.append(
                    {
                        "method": method,
                        "path": path.split("?", 1)[0],
                        "latencySeconds": round(time.monotonic() - started, 6),
                    }
                )


def _persistence_read(fetch: Callable[[float], dict], evidence: dict, *, deadline: float) -> dict:
    """Observe typed read pressure within the caller's existing monotonic window."""
    started = time.monotonic()
    busy_started = None
    while (left := deadline - time.monotonic()) > 0:
        try:
            result = fetch(min(left, STATUS_LATENCY_LIMIT_SECONDS))
        except (rust_local_ed2k.RustRestFailure, urllib.error.HTTPError) as error:
            if isinstance(error, rust_local_ed2k.RustRestFailure):
                busy = error.status == 503 and error.response_error.get("code") == "PERSISTENCE_BUSY"
            else:
                if error.code != 503:
                    raise
                try:
                    busy = json.loads(error.read(8192))["error"]["code"] == "PERSISTENCE_BUSY"
                except (ValueError, TypeError, KeyError):
                    busy = False
                finally:
                    error.close()
            if not busy:
                raise
            observed = time.monotonic()
            if busy_started is None:
                busy_started = observed
            evidence.update(httpStatus=503, errorCode="PERSISTENCE_BUSY")
            evidence["busyResponses"] = evidence.get("busyResponses", 0) + 1
            evidence["lastBusyElapsedSeconds"] = round(observed - started, 3)
            time.sleep(max(0.0, min(0.5, deadline - observed)))
        else:
            finished = time.monotonic()
            if finished > deadline:
                raise TimeoutError("Persistence read exceeded its observation window")
            evidence["successfulReads"] = evidence.get("successfulReads", 0) + 1
            if busy_started is not None:
                evidence["recoveredReads"] = evidence.get("recoveredReads", 0) + 1
                evidence["maxBusySeconds"] = max(evidence.get("maxBusySeconds", 0),
                                                 round(finished - busy_started, 3))
            return result
    if busy_started is not None:
        evidence["unrecoveredBusySeconds"] = round(time.monotonic() - busy_started, 3)
        raise TimeoutError("PERSISTENCE_BUSY did not clear before the read observation ended")
    raise TimeoutError("Persistence read has no time left in the observation window")


def wait_for_rest(
    client: RestClient, process: subprocess.Popen[str], timeout_seconds: float
) -> None:
    deadline = time.monotonic() + timeout_seconds
    last_error: Exception | None = None
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise RuntimeError(
                f"emulebb-rust exited during REST startup with code {process.returncode}"
            )
        try:
            client.request(
                "GET", "/library/scan", timeout_seconds=2.0, record=False
            )
            return
        except Exception as exc:  # noqa: BLE001 - preserve only the final error type below
            last_error = exc
        time.sleep(0.25)
    raise RuntimeError(
        f"REST did not become ready: {type(last_error).__name__ if last_error else 'timeout'}"
    )


def _load_psutil():
    try:
        import psutil  # type: ignore[import-not-found]
    except ImportError as exc:
        raise RuntimeError(
            "run requires the build-tests live dependency 'psutil'"
        ) from exc
    return psutil


def disk_io_snapshot(counter_key: str | int | None) -> dict[str, int] | None:
    return storage.disk_io_snapshot(counter_key)


def counter_delta(
    before: dict[str, int] | None, after: dict[str, int] | None
) -> dict[str, int] | None:
    if before is None or after is None:
        return None
    return {
        key: max(0, int(after.get(key, 0)) - int(before.get(key, 0))) for key in before
    }


class ProcessSampler:
    """Collect compact process CPU, memory, handle, and I/O observations."""

    def __init__(self, process: subprocess.Popen[str], interval_seconds: float, *, observed_pid: int | None = None) -> None:
        psutil = _load_psutil()
        self.process = psutil.Process(process.pid if observed_pid is None else observed_pid)
        self.controller = psutil.Process(os.getpid())
        self.metric_errors: dict[str, str] = {}
        self.interval_seconds = interval_seconds
        self.next_sample = 0.0
        self.samples: list[dict[str, object]] = []

    def maybe_sample(self, *, force: bool = False) -> None:
        now = time.monotonic()
        if not force and now < self.next_sample:
            return
        self.next_sample = now + self.interval_seconds
        try:
            memory = self.process.memory_info()
            cpu = self.process.cpu_times()
        except Exception as error:  # A process may exit between poll and sample.
            self.metric_errors["cpuMemory"] = type(error).__name__
            return
        try:
            io = self.process.io_counters()
        except Exception as error:
            # WHY: restricted /proc I/O access must not discard observable RSS/CPU.
            self.metric_errors["io"] = type(error).__name__
            io = None
        try:
            handles = self.process.num_handles() if os.name == "nt" else None
        except Exception as error:
            self.metric_errors["handles"] = type(error).__name__
            handles = None
        try:
            controller_rss = int(self.controller.memory_info().rss)
        except Exception as error:
            self.metric_errors["controllerMemory"] = type(error).__name__
            controller_rss = None
        peak = getattr(memory, "peak_wset", None)
        private = getattr(memory, "private", None)
        self.samples.append({
            "cpuSeconds": round(float(cpu.user + cpu.system), 3),
            "workingSetBytes": int(memory.rss),
            "lifetimePeakWorkingSetBytes": int(peak) if peak is not None else None,
            # Virtual address space is not private resident or committed memory.
            "privateBytes": int(private) if private is not None else None,
            "controllerWorkingSetBytes": controller_rss,
            "handleCount": int(handles) if handles is not None else None,
            **{key: int(getattr(io, attribute)) if io is not None else None for key, attribute in (
                ("readCount", "read_count"), ("writeCount", "write_count"),
                ("readBytes", "read_bytes"), ("writeBytes", "write_bytes"),
            )},
        })

    def summary(self, start_index: int = 0) -> dict[str, object]:
        rows = self.samples[start_index:]
        if not rows:
            return {"sampleCount": 0, "metricErrors": dict(self.metric_errors)}
        first, last = rows[0], rows[-1]

        def observed_max(key: str) -> int | None:
            return max((int(row[key]) for row in rows if row.get(key) is not None), default=None)

        def observed_delta(key: str) -> int | None:
            return int(last[key]) - int(first[key]) if first[key] is not None and last[key] is not None else None

        return {
            "sampleCount": len(rows),
            "lifetimeCpuSeconds": float(last["cpuSeconds"]),
            "cpuSecondsDelta": round(float(last["cpuSeconds"]) - float(first["cpuSeconds"]), 3),
            "peakWorkingSetBytes": observed_max("workingSetBytes"),
            "lifetimePeakWorkingSetBytes": observed_max("lifetimePeakWorkingSetBytes"),
            "peakPrivateBytes": observed_max("privateBytes"),
            "peakControllerWorkingSetBytes": observed_max("controllerWorkingSetBytes"),
            "peakHandleCount": observed_max("handleCount"),
            "readBytesDelta": observed_delta("readBytes"),
            "writeBytesDelta": observed_delta("writeBytes"),
            "readCountDelta": observed_delta("readCount"),
            "writeCountDelta": observed_delta("writeCount"),
            "metricErrors": dict(self.metric_errors),
        }


PROGRESS_FIELDS = (
    "phase",
    "running",
    "pending",
    "scannedCount",
    "plannedHashCount",
    "reusedCount",
    "newCount",
    "changedCount",
    "missingFingerprintCount",
    "statFailedCount",
    "skippedFailedCount",
    "skippedIntakeCount",
    "prunedCount",
    "staleHashCount",
    "diskCount",
    "activeHashCount",
    "hashedCount",
    "failedHashCount",
    "plannedHashBytes",
    "completedHashBytes",
    "plannedReadBytes",
    "completedReadBytes",
    "readRateBytesPerSec",
    "startedAt",
    "updatedAt",
)


def compact_progress(data: dict[str, object]) -> dict[str, object]:
    progress = (
        data.get("reloadProgress")
        if isinstance(data.get("reloadProgress"), dict)
        else {}
    )
    return {field: progress.get(field) for field in PROGRESS_FIELDS} | {
        "diskActiveCounts": [
            disk.get("activeCount")
            for disk in progress.get("disks", [])
            if isinstance(disk, dict)
        ]
    }


def startup_catalog_cohort_accepted(observed: object, expected: int) -> bool:
    """Require the validated startup cohort without assuming full hydration."""

    return (
        type(observed) is int
        and min(STARTUP_SHARED_CATALOG_COHORT, expected) <= observed <= expected
    )


def wait_for_shared_catalog_hydration(
    *,
    client: RestClient,
    process: subprocess.Popen[str],
    expected: int,
    timeout_seconds: float,
    poll_seconds: float,
) -> dict[str, object]:
    """Prove background catalog hydration reaches the durable share count."""

    started = time.monotonic()
    deadline = started + timeout_seconds
    last_total: object = None
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise RuntimeError(
                f"emulebb-rust exited during catalog hydration with code {process.returncode}"
            )
        shared = client.request(
            "GET", LIBRARY_FILES_PROBE_PATH, timeout_seconds=STATUS_LATENCY_LIMIT_SECONDS
        )
        last_total = shared["meta"]["total"]
        if last_total == expected:
            return {
                "sharedFilesTotal": last_total,
                "elapsedSeconds": round(time.monotonic() - started, 3),
            }
        if type(last_total) is int and last_total > expected:
            raise RuntimeError("catalog hydration exceeded the expected share count")
        time.sleep(max(1.0, poll_seconds))
    raise TimeoutError(
        f"catalog hydration did not reach {expected} shares within "
        f"{timeout_seconds:.0f}s (last total {last_total})"
    )


def reload_log_offsets(profile_dir: Path) -> dict[Path, int]:
    """Mark existing log bytes before starting a campaign phase."""
    return {path: path.stat().st_size for path in (profile_dir / "logs").glob("emulebb-rust*.jsonl")}


def reload_execution(data: dict[str, object]) -> dict[str, object]:
    """Read the decision from this completion only. Legacy logs have no decision."""
    flags = ("catalogReused", "inventoryStaged")
    counters = ("stagedPayloadBytes", "inventoryPageRows", "inventoryPageBytes",
                "rootCommitMillis", "catalogPublishMillis")
    if not any(key in data for key in flags + counters):
        return {}
    if (any(type(data.get(key)) is not bool for key in flags)
            or any(type(data.get(key)) is not int or not 0 <= data[key] < 2 ** 64 for key in counters)
            or not data["inventoryPageRows"] or not data["inventoryPageBytes"]
            or (not data["inventoryStaged"] and data["stagedPayloadBytes"] != 0)
            or (data["inventoryStaged"] and data["scannedCount"] and not data["stagedPayloadBytes"])):
        raise RuntimeError("reload completion log has invalid execution evidence")
    return {key: data[key] for key in flags + counters}


def completed_reload_from_logs(
    profile_dir: Path, offsets: dict[Path, int], expected_scanned: int,
) -> dict[str, object] | None:
    """Stream the first current completion, retaining only validated fields."""
    fields = [field for field in PROGRESS_FIELDS if field not in {
        "phase", "running", "pending", "readRateBytesPerSec",
    }]
    for data in diagnostic_logs.rust_log_fields(
        profile_dir / "logs", offsets, target="emulebb_core::shared_directories",
        messages=("shared-directory reload completed",),
    ):
        if any(type(data.get(field)) is not int or data[field] < 0 for field in fields):
            raise RuntimeError("reload completion log has invalid counters")
        if data["scannedCount"] == expected_scanned:
            result = {field: data[field] for field in fields} | {"phase": "idle"}
            if execution := reload_execution(data):
                result["reloadExecution"] = execution
            return result
    return None


class InitialScanStalled(TimeoutError):
    """The initial scan stopped advancing its bounded workload counters."""


@dataclass
class InitialScanBudget:
    """Credit elapsed scan time only through the last verified counter advance."""

    started: float
    expected_files: int
    expected_bytes: int
    last_progress: float | None = None
    high_water: dict[str, int] = field(default_factory=dict)

    @property
    def credited_seconds(self) -> float:
        return 0.0 if self.last_progress is None else self.last_progress - self.started

    def observe(self, progress: dict[str, object], now: float) -> None:
        counters = {"scannedCount": self.expected_files, "hashedCount": self.expected_files,
                    "completedReadBytes": self.expected_bytes}
        advanced = False
        for name, limit in counters.items():
            value = progress.get(name)
            if type(value) is int and self.high_water.get(name, 0) < value <= limit:
                self.high_water[name] = value
                advanced = True
        if advanced:
            self.last_progress = now

    def check_idle(self, now: float) -> None:
        last_progress = self.started if self.last_progress is None else self.last_progress
        if now - last_progress >= INITIAL_SCAN_NO_PROGRESS_SECONDS:
            raise InitialScanStalled("Initial scan counters stopped advancing")


def wait_for_reload(
    *,
    label: str,
    client: RestClient,
    process: subprocess.Popen[str],
    sampler: ProcessSampler,
    disk_counter_key: str | int | None,
    expected_scanned: int,
    timeout_seconds: float,
    poll_seconds: float,
    completion_logs: tuple[Path, dict[Path, int]] | None = None,
    observe: Callable[[dict[str, object]], None] | None = None,
    initial_budget: InitialScanBudget | None = None,
    read_request: Callable[..., dict] | None = None,
) -> dict[str, object]:
    """Poll one reload to completion while retaining only sanitized counters."""

    started = time.monotonic()
    deadline = started + timeout_seconds
    process_start = len(sampler.samples)
    disk_before = disk_io_snapshot(disk_counter_key)
    max_active = 0
    max_disk_active = 0
    read = read_request or client.request
    observations: list[dict[str, object]] = []
    final: dict[str, object] | None = None
    completed_reload: dict[str, object] | None = None
    while time.monotonic() < deadline + (initial_budget.credited_seconds if initial_budget else 0):
        if process.poll() is not None:
            raise RuntimeError(
                f"emulebb-rust exited during {label} with code {process.returncode}"
            )
        if initial_budget is not None:
            initial_budget.check_idle(time.monotonic())
        sampler.maybe_sample()
        data = read(
            "GET", "/library/scan", timeout_seconds=STATUS_LATENCY_LIMIT_SECONDS
        )
        progress = compact_progress(data)
        if initial_budget is not None:
            initial_budget.observe(progress, time.monotonic())
        if observe is not None:
            observe(progress)
        max_active = max(max_active, int(progress.get("activeHashCount") or 0))
        max_disk_active = max(
            max_disk_active,
            *(int(value or 0) for value in progress["diskActiveCounts"]),
            0,
        )
        if not observations or time.monotonic() - started >= len(observations) * 30:
            observations.append(progress)
            print(f"{label}: scanned={progress.get('scannedCount')} hashed={progress.get('hashedCount')} "
                  f"active={progress.get('activeHashCount')} readBytes={progress.get('completedReadBytes')}",
                  file=sys.stderr, flush=True)
        if (
            progress.get("running") is False
            and progress.get("pending") is False
            and int(data.get("hashingCount") or 0) == 0
        ):
            # A queued reconciliation can replace the live counters with a
            # zero-file pass before polling observes the completed main scan.
            if completion_logs is not None:
                completed_reload = completed_reload_from_logs(*completion_logs, expected_scanned)
                if completed_reload is None:
                    time.sleep(poll_seconds)
                    continue
            elif int(progress.get("scannedCount") or 0) != expected_scanned:
                time.sleep(poll_seconds)
                continue
            final = progress
            break
        time.sleep(poll_seconds)
    if final is None:
        raise TimeoutError(f"{label} did not settle within {timeout_seconds:.0f}s")
    sampler.maybe_sample(force=True)
    disk_after = disk_io_snapshot(disk_counter_key)
    shared_started = time.monotonic()
    shared = read(
        "GET",
        LIBRARY_FILES_PROBE_PATH,
        timeout_seconds=STATUS_LATENCY_LIMIT_SECONDS,
    )
    shared_elapsed = time.monotonic() - shared_started
    return {
        "label": label,
        "elapsedSeconds": round(time.monotonic() - started, 3),
        "sharedFilesTotal": shared["meta"]["total"],
        "sharedFilesRequestSeconds": round(shared_elapsed, 6),
        "progress": completed_reload if completed_reload is not None else final,
        "settledProgress": final,
        "completionSource": "structuredLog" if completion_logs is not None else "liveProgress",
        "maxActiveHashCount": max_active,
        "maxPerDiskActiveCount": max_disk_active,
        "process": sampler.summary(process_start),
        "physicalDiskIoDelta": counter_delta(disk_before, disk_after),
        "observations": observations[-20:],
    }


def disk_io_snapshots(
    counter_keys: list[str | int],
) -> dict[str, dict[str, int] | None]:
    return {str(key): disk_io_snapshot(key) for key in counter_keys}


def disk_io_deltas(
    before: dict[str, dict[str, int] | None],
    after: dict[str, dict[str, int] | None],
) -> dict[str, dict[str, int] | None]:
    # A reset or partial counter set breaks the interval. Saturating it to
    # zero could be misread as proof that the no-change pass did no I/O.
    result = {}
    for key, start in before.items():
        end = after.get(key)
        if not start or not end or start.keys() != end.keys() or any(
            type(value) is not int or type(end[field]) is not int or not 0 <= value <= end[field]
            for field, value in start.items()
        ):
            result[key] = None
        else:
            result[key] = {name: end[name] - value for name, value in start.items()}
    return result


def _disk_activity_consistent(progress: dict) -> bool:
    """Aggregate and per-disk counters must describe the same active workers at every poll."""
    active = progress.get("activeHashCount")
    counts = progress["diskActiveCounts"]
    return (type(active) is int and all(type(count) is int and count >= 0 for count in counts)
            and sum(counts) == active)


def run_dynamic_reload_phase(
    *,
    label: str,
    action: Callable[[], object],
    client: RestClient,
    process: subprocess.Popen[str],
    sampler: ProcessSampler,
    counter_keys: list[str | int],
    timeout_seconds: float,
    poll_seconds: float,
    expected_scanned: int | None = None,
    checkpoint: Callable[[dict[str, object]], None] | None = None,
) -> dict[str, object]:
    """Run a reload whose real-media file count is intentionally unknown."""

    disk_before = disk_io_snapshots(counter_keys)
    previous = disk_before
    lost: set[str] = set()

    def disk_evidence() -> dict[str, dict[str, int] | None]:
        nonlocal previous
        current = disk_io_snapshots(counter_keys)
        lost.update(k for k, delta in disk_io_deltas(previous, current).items() if delta is None)
        previous = current
        deltas = disk_io_deltas(disk_before, current)
        for key in lost:
            deltas[key] = None
        return deltas

    process_start = len(sampler.samples)
    started = time.monotonic()
    deadline = started + timeout_seconds
    action()
    disk_activity_consistent = True
    next_observation = started
    max_active = 0
    max_disk_active = 0
    observations: list[dict[str, object]] = []
    final: dict[str, object] | None = None
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise RuntimeError(
                f"emulebb-rust exited during {label} with code {process.returncode}"
            )
        sampler.maybe_sample()
        data = client.request(
            "GET", "/library/scan", timeout_seconds=STATUS_LATENCY_LIMIT_SECONDS
        )
        progress = compact_progress(data)
        disk_activity_consistent &= _disk_activity_consistent(progress)
        scanned = int(progress.get("scannedCount") or 0)
        max_active = max(max_active, int(progress.get("activeHashCount") or 0))
        max_disk_active = max(
            max_disk_active,
            *(int(value or 0) for value in progress["diskActiveCounts"]),
            0,
        )
        if time.monotonic() >= next_observation:
            next_observation = time.monotonic() + 30
            observations.append(progress)
            del observations[:-20]
            if checkpoint is not None:
                checkpoint(
                    {
                        "label": label,
                        "status": "running",
                        "elapsedSeconds": round(time.monotonic() - started, 3),
                        "progress": progress,
                        "maxActiveHashCount": max_active,
                        "maxPerDiskActiveCount": max_disk_active,
                        "diskActivityConsistent": disk_activity_consistent,
                        "process": sampler.summary(process_start),
                        "physicalDiskIoDeltas": disk_evidence(),
                        "observations": observations.copy(),
                    }
                )
        count_ok = expected_scanned is None or scanned == expected_scanned
        if (
            count_ok
            and progress.get("running") is False
            and progress.get("pending") is False
            and int(data.get("hashingCount") or 0) == 0
        ):
            final = progress
            break
        time.sleep(poll_seconds)
    if final is None:
        raise TimeoutError(f"{label} did not settle within {timeout_seconds:.0f}s")
    sampler.maybe_sample(force=True)
    disk_deltas = disk_evidence()
    shared = client.request(
        "GET",
        LIBRARY_FILES_PROBE_PATH,
        timeout_seconds=STATUS_LATENCY_LIMIT_SECONDS,
    )
    return {
        "label": label,
        "elapsedSeconds": round(time.monotonic() - started, 3),
        "sharedFilesTotal": shared["meta"]["total"],
        "progress": final,
        "maxActiveHashCount": max_active,
        "maxPerDiskActiveCount": max_disk_active,
        "diskActivityConsistent": disk_activity_consistent,
        "process": sampler.summary(process_start),
        "physicalDiskIoDeltas": disk_deltas,
        "observations": observations.copy(),
    }


def profile_storage_snapshot(profile_dir: Path) -> dict[str, object]:
    database = profile_dir / rust_metadata.RUST_PROFILE_METADATA_FILE
    paths = (database, Path(str(database) + "-wal"), Path(str(database) + "-shm"))
    transfer_root = profile_dir / "transfers"
    transfer_directory_count = 0
    transfer_file_count = 0
    if transfer_root.is_dir():
        for entry in os.scandir(transfer_root):
            transfer_directory_count += int(entry.is_dir(follow_symlinks=False))
            transfer_file_count += int(entry.is_file(follow_symlinks=False))
    counts: dict[str, int] = {}
    if database.is_file():
        with closing(sqlite3.connect(
            f"file:{database.as_posix()}?mode=ro", uri=True, timeout=30
        )) as connection:
            active_sources = ACTIVE_LOCAL_SOURCES_SQL
            for key, query in {
                "knownFiles": "SELECT COUNT(*) FROM known_files",
                "verifiedContentRows": "SELECT COUNT(*) FROM verified_local_content",
                "localInstanceRows": "SELECT COUNT(*) FROM local_file_instances",
                "downloadJobs": "SELECT COUNT(*) FROM download_jobs WHERE removed_at_s IS NULL",
                "unfinishedDownloads": "SELECT COUNT(*) FROM download_jobs WHERE removed_at_s IS NULL AND finalized_at_s IS NULL",
                "completedDownloads": "SELECT COUNT(*) FROM download_jobs WHERE removed_at_s IS NULL AND finalized_at_s IS NOT NULL",
                "startedDownloads": "SELECT COUNT(*) FROM download_jobs WHERE removed_at_s IS NULL AND finalized_at_s IS NULL AND intent='started' AND delete_requested_at_s IS NULL",
                "stoppedDownloads": "SELECT COUNT(*) FROM download_jobs WHERE removed_at_s IS NULL AND finalized_at_s IS NULL AND intent='stopped' AND delete_requested_at_s IS NULL",
                "activeShareSources": f"WITH active_sources AS ({active_sources}) SELECT COUNT(*) FROM active_sources",
                "activeShareBytes": f"WITH active_sources AS ({active_sources}) SELECT coalesce(sum(size_bytes), 0) FROM active_sources",
                "activeLongPathSources": f"""
                    WITH active_sources AS ({active_sources})
                    SELECT COUNT(*) FROM active_sources
                    JOIN local_paths ON local_paths.id = active_sources.path_id
                    WHERE length(local_paths.display_path) > 260
                """,
                "invalidActiveShareIntegrity": f"""
                    WITH active_sources AS ({active_sources})
                    SELECT COUNT(*) FROM active_sources
                    JOIN known_files ON known_files.id = active_sources.known_file_id
                    LEFT JOIN verified_local_content
                      ON verified_local_content.known_file_id = known_files.id
                    WHERE verified_local_content.known_file_id IS NULL
                       OR verified_local_content.aich_root_verified != 1
                       OR coalesce(length(known_files.aich_root), 0) != 20
                       OR verified_local_content.part_size_bytes <= 0
                       OR known_files.size_bytes != active_sources.size_bytes
                       OR length(active_sources.verified_fingerprint) = 0
                       OR (SELECT COUNT(*) FROM verified_local_md4_hashes
                           WHERE known_file_id = known_files.id) != verified_local_content.part_count
                       OR (SELECT COUNT(*) FROM verified_local_aich_hashes
                           WHERE known_file_id = known_files.id) != verified_local_content.part_count
                """,
                "activeMemberships": "SELECT COUNT(*) FROM shared_file_memberships WHERE removed_at_s IS NULL",
                "scanFailures": "SELECT COUNT(*) FROM shared_file_scan_failures",
            }.items():
                counts[key] = int(connection.execute(query).fetchone()[0])
    return {
        "databaseBytes": paths[0].stat().st_size if paths[0].is_file() else 0,
        "walBytes": paths[1].stat().st_size if paths[1].is_file() else 0,
        "shmBytes": paths[2].stat().st_size if paths[2].is_file() else 0,
        "transferDirectoryCount": transfer_directory_count,
        "transferRootFileCount": transfer_file_count,
        "rowCounts": counts,
    }


def storage_acceptance(
    snapshot: dict[str, object],
    *,
    expected_active: int,
    expected_bytes: int,
    expected_minimum_long: int,
    expected_known: int | None = None,
) -> dict[str, bool]:
    counts = (
        snapshot.get("rowCounts") if isinstance(snapshot.get("rowCounts"), dict) else {}
    )
    checks = {
        "databaseActiveShares": counts.get("activeShareSources") == expected_active,
        "databaseActiveBytes": counts.get("activeShareBytes") == expected_bytes,
        "databaseHashIntegrity": counts.get("invalidActiveShareIntegrity") == 0,
        "databaseLongPathShares": int(counts.get("activeLongPathSources") or 0)
        >= expected_minimum_long,
        "databaseScanFailures": counts.get("scanFailures") == 0,
    }
    if expected_known is not None:
        checks["databaseKnownFiles"] = counts.get("knownFiles") == expected_known
    return checks


def retained_download_observation(
    client: RestClient, expected: dict[str, int] = RETAINED_DOWNLOAD_EXPECTED,
) -> dict[str, object]:
    """Capture the combined workload's public counts without timing promises."""
    counts = client.request("GET", "/snapshot")["downloads"]
    stats = client.request("GET", "/stats")
    resources = stats.get("downloadResources", {})
    observed = {
        "unfinished": counts.get("unfinished"), "completed": counts.get("completed"),
        "total": stats.get("downloadCount"),
        "started": sum(resources.get(key, 0) for key in ("active", "preparing", "waiting")),
    }
    observed["ok"] = observed == {
        "unfinished": expected["unfinishedDownloads"],
        "completed": expected["completedDownloads"],
        "total": expected["downloadJobs"],
        "started": expected["startedDownloads"],
    }
    return observed


@dataclass
class LibraryPagePair:
    """Keep only two matching requests and the deep boundary outside public evidence."""

    first: str = field(default="", repr=False)
    deep: str = field(default="", repr=False)
    depth: int = 0
    rows: int = 0
    boundary: tuple[str, str] | None = field(default=None, repr=False)


def _shared_name_key(row: dict) -> tuple[str, str]:
    if row.get("present") is not True or row.get("sharingEnabled") is not True:
        raise RuntimeError("library shared traversal returned an ineligible row")
    return row["displayName"].lower(), row["hash"]


def prove_library_reads(
    fetch_page: Callable[[str], dict], *, spec: FixtureSpec,
    sample: Callable[[], object],
    page_pair: LibraryPagePair | None = None,
) -> dict[str, object]:
    """Stream all sort directions and literal searches, retaining only page summaries.

    Run against the unchanged baseline, before watcher mutations or uploads.
    These statistics therefore exercise large equal-key cohorts, not live counters.
    """
    traversals = []
    for sort, order, search in [
        (sort, order, None) for sort in LIBRARY_FILE_SORTS for order in ("asc", "desc")
    ] + [("displayName", "asc", query) for query in LIBRARY_SUBSTRING_PROBES]:
        started = time.monotonic()
        page_count = 0
        max_page_latency = 0.0
        first_page = last_page = None
        previous = None
        row_count = 0

        def fetch(path: str) -> dict:
            nonlocal page_count, first_page, last_page, max_page_latency
            page_started = time.monotonic()
            document = fetch_page(path)
            latency = time.monotonic() - page_started
            max_page_latency = max(max_page_latency, latency)
            rows = document.get("data", [])
            if page_pair is not None and (sort, order, search) == ("displayName", "asc", None):
                target = spec.file_count * 9 // 10
                if not row_count:
                    page_pair.first = path
                    page_pair.rows = len(rows)
                elif (len(rows) == page_pair.rows
                      and (not page_pair.deep or abs(row_count - target) < abs(page_pair.depth - target))):
                    page_pair.deep, page_pair.depth, page_pair.boundary = path, row_count, previous
            summary = {
                "latencySeconds": round(latency, 6),
                "rows": len(rows),
                "firstHash": rows[0].get("hash") if rows else None,
                "lastHash": rows[-1].get("hash") if rows else None,
            }
            page_count += 1
            if first_page is None:
                first_page = summary
            last_page = summary
            sample()
            return document

        for row in rust_rest_contract.iter_library_files(
            fetch, view="shared", sort=sort, order=order, search=search,
        ):
            name, file_hash = _shared_name_key(row)
            if search is not None and search.lower() not in name:
                raise RuntimeError("library substring traversal returned a nonmatching name")
            if sort == "displayName":
                key = (name, file_hash)
            else:
                value = row.get(sort)
                nullable = sort in ("sizeBytes", "lastUploadRequestedAt", "lastUploadedAt")
                if (value is None and not nullable) or (
                    value is not None and (type(value) is not int or value < 0)
                ):
                    raise RuntimeError(f"library sort {sort} returned an invalid value")
                key = (value is not None, value if value is not None else 0, row["hash"])
            if previous is not None and not (key > previous if order == "asc" else key < previous):
                raise RuntimeError(f"library {sort}/{order} traversal did not strictly advance")
            previous = key
            row_count += 1
            if row_count > spec.file_count:
                raise RuntimeError("library traversal exceeded the unchanged baseline")
        expected = spec.file_count if search is None else sum(
            search.lower() in fixture.relative_file_for_index(index, spec).name.lower()
            for index in range(spec.file_count)
        )
        if row_count != expected:
            raise RuntimeError(f"library {sort}/{order} traversal returned {row_count}, expected {expected}")
        traversals.append({
            "sort": sort, "order": order, "search": search, "rows": row_count,
            "pages": page_count, "firstPage": first_page, "lastPage": last_page,
            "maxPageLatencySeconds": round(max_page_latency, 6),
            "elapsedSeconds": round(time.monotonic() - started, 3),
        })
    return {"ok": True, "traversals": traversals}


def _validate_coupled_page(document: dict, path: str, boundary: tuple[str, str] | None) -> int:
    """Validate a single replay without following its next cursor over HTTP."""
    cursor = urllib.parse.parse_qs(urllib.parse.urlsplit(path).query).get("cursor", [None])[0]
    previous = boundary
    count = 0
    # The canonical iterator validates continuation metadata only when resumed.
    # Terminate locally at that point, after checking that replay also advanced.
    def page(request: str) -> dict:
        if "cursor=" not in request:
            return document
        if document["meta"]["nextCursor"] == cursor:
            raise RuntimeError("coupled library cursor did not advance")
        return {"data": [], "meta": {"hasMore": False, "nextCursor": None}}

    for row in rust_rest_contract.iter_library_files(page, view="shared", sort="displayName"):
        key = _shared_name_key(row)
        if previous is not None and key <= previous:
            raise RuntimeError("coupled library page did not strictly advance")
        previous = key
        count += 1
    if not count:
        raise RuntimeError("coupled library page was empty")
    return count


def _compare_library_pages(
    pair: LibraryPagePair, comparison: dict, payload_bytes: int, *,
    snapshot: Callable[[], dict], read_page: Callable[[str, dict], dict],
) -> None:
    """Bracket each request separately. Verification can stop between pages."""
    before = snapshot()
    trial = {"before": before}
    comparison["samples"].append(trial)
    if before["activeHashCount"] <= 0 or not 0 < before["presentBytes"] < payload_bytes:
        trial["duringHashing"] = False
        return
    for label, path, boundary, prior, following in (
        ("first", pair.first, None, "before", "between"),
        ("deep", pair.deep, pair.boundary, "between", "after"),
    ):
        metrics = trial[label] = {}
        started = time.monotonic()
        try:
            document = read_page(path, metrics)
        finally:
            metrics["elapsedSeconds"] = round(time.monotonic() - started, 6)
        metrics["rows"] = _validate_coupled_page(document, path, boundary)
        if metrics["rows"] != pair.rows:
            raise RuntimeError("coupled library page size differed from the baseline")
        left, right = trial[prior], snapshot()
        trial[following] = right
        metrics["duringHashing"] = left["activeHashCount"] > 0 and right["activeHashCount"] > 0
        for key in ("presentBytes", "verifiedBytes"):
            metrics[key + "Delta"] = right[key] - left[key]
    comparison["completedPairs"] += 1
    trial["duringHashing"] = trial["first"]["duringHashing"] and trial["deep"]["duringHashing"]
    for key in ("presentBytes", "verifiedBytes"):
        trial[key + "Delta"] = trial["after"][key] - before[key]
    if trial["duringHashing"]:
        comparison["pairsDuringHashing"] += 1
        comparison["status"] = "hashing-observed"
        if trial["verifiedBytesDelta"] > 0:
            comparison["pairsWithVerifiedGrowthDuringHashing"] += 1


class UploadListPoller:
    """Keep bounded Uploads-screen traffic active through verified transfer progress."""

    def __init__(self, peers: dict[str, RestClient]) -> None:
        self.stop = threading.Event()
        self.samples: dict[str, dict[str, float | int]] = {}
        self.threads: list[threading.Thread] = []
        self.peers = peers
        for label, peer in peers.items():
            for resource in ("uploads", "upload-queue"):
                counts = {"ok": 0, "unavailable": 0, "errors": 0, "latencyTotalSeconds": 0.0,
                          "latencyMaxSeconds": 0.0, "nonempty": 0,
                          "successfulHeadersTotalSeconds": 0.0, "successfulHeadersMaxSeconds": 0.0}
                self.samples[f"{label}/{resource}"] = counts
                thread = threading.Thread(target=self._poll, args=(peer, resource, counts), daemon=True)
                self.threads.append(thread)
                thread.start()

    def _poll(self, peer: RestClient, resource: str, counts: dict[str, float | int]) -> None:
        query = f"/{resource}?limit=100&countTotal=true"
        request = urllib.request.Request(peer.base_url + query, headers={"X-API-Key": peer.api_key})
        while not self.stop.is_set():
            started = time.monotonic()
            try:
                with urllib.request.urlopen(request, timeout=5) as response:
                    # Measure the successful page before the intentional slow body read.
                    headers_latency = time.monotonic() - started
                    self.stop.wait(0.1)
                    payload = json.load(response)
                rows = payload.get("data") if isinstance(payload, dict) else None
                if not isinstance(rows, list):
                    raise ValueError("upload page has invalid rows")
                counts["ok"] += 1
                counts["nonempty"] += bool(rows)
                counts["successfulHeadersTotalSeconds"] += headers_latency
                counts["successfulHeadersMaxSeconds"] = max(counts["successfulHeadersMaxSeconds"], headers_latency)
            except urllib.error.HTTPError as error:
                with closing(error):
                    if error.code == 503:
                        counts["unavailable"] += 1
                    else:
                        counts["errors"] += 1
            except (OSError, ValueError):
                counts["errors"] += 1
            finally:
                latency = time.monotonic() - started
                counts["latencyTotalSeconds"] += latency
                counts["latencyMaxSeconds"] = max(counts["latencyMaxSeconds"], latency)
            self.stop.wait(0.25)

    def finish(self) -> dict[str, object]:
        self.stop.set()
        for thread in self.threads:
            thread.join(timeout=6)
        if any(thread.is_alive() for thread in self.threads):
            raise RuntimeError("upload list polling did not stop")
        for counts in self.samples.values():
            trials = counts["ok"] + counts["unavailable"] + counts["errors"]
            counts["unavailableRate"] = counts["unavailable"] / max(trials, 1)
            counts["latencyMeanSeconds"] = counts["latencyTotalSeconds"] / max(trials, 1)
            if counts["ok"]:
                counts["successfulHeadersMeanSeconds"] = counts["successfulHeadersTotalSeconds"] / counts["ok"]
        return self.samples

    def verify_recovery(self) -> None:
        if any(counts["ok"] == 0 or counts["errors"] for counts in self.samples.values()):
            raise RuntimeError("upload list polling did not complete valid pages")
        if self.samples["source/uploads"]["nonempty"] == 0:
            raise RuntimeError("upload list polling did not observe active serving")
        for peer in self.peers.values():
            for resource in ("uploads", "upload-queue"):
                rust_local_ed2k.wait_for(
                    lambda: peer.request("GET", f"/{resource}?limit=100", timeout_seconds=2, record=False),
                    timeout_seconds=10, interval_seconds=0.25, description=f"{resource} recovery",
                    retry_exceptions=(urllib.error.HTTPError,),
                )


class _MissingHashingOverlap(RuntimeError):
    """The complete transfer lifecycle passed without concurrent hashing."""


def require_low_resource_activation_server(native, base_url: str, expected: dict) -> dict:
    """Require the same single enabled static loopback endpoint around restart."""
    servers = rust_rest_contract.iter_servers(
        lambda path: native.request_document(base_url, "GET", "/api/v1" + path, API_KEY),
    )
    rows = list(islice(servers, 2))
    if (len(rows) != 1 or rows[0].get("address") != COUPLED_P2P_IP
            or rows[0].get("static") is not True or rows[0].get("enabled") is not True
            or any(rows[0].get(key) != expected.get(key) for key in ("id", "address", "port"))):
        raise RuntimeError("Low-resource transport requires the same single enabled static loopback server")
    return {key: rows[0][key] for key in ("id", "address", "port", "static", "enabled")}


def reactivate_low_resource_receiver(native, base_url: str, evidence: dict) -> None:
    """Restore public eD2K transport only after the local activation fixture checks out."""
    evidence["activationServerAfterRestart"] = require_low_resource_activation_server(
        native, base_url, evidence["activationServer"],
    )
    acknowledgement = native.request_json(base_url, "POST", "/api/v1/servers/operations/connect", API_KEY)
    rust_openapi_responses.validate_openapi_schema_component_payload("ServerConnectAcknowledgement", acknowledgement)
    evidence["networkActivationAfterRestart"] = acknowledgement


def _read_post_restart_detail(native, base_url: str, path: str, deadline: float,
                              read_attempts: list[dict], observation: dict) -> dict:
    """Bound each completion GET by the existing poll deadline and retain its timing."""
    def fetch() -> dict:
        started = time.monotonic()
        remaining = deadline - started
        if remaining <= 0:
            raise rust_local_ed2k.WaitDeadlineExceeded("Post-restart download detail deadline expired")
        observation["attemptCount"] += 1
        attempt = {"attempt": observation["attemptCount"]}
        timeout = native.HTTP_TIMEOUT_SECONDS
        token = timeout.set(min(timeout.get(), remaining))
        try:
            return native.request_json(base_url, "GET", "/api/v1" + path, API_KEY)
        except TimeoutError:
            observation["timeoutCount"] += 1
            observation["timeoutAttempts"].append(attempt)
            raise
        finally:
            timeout.reset(token)
            attempt["latencySeconds"] = round(time.monotonic() - started, 6)
            observation["lastAttempt"] = attempt

    return native._parallel_read(fetch, read_attempts, path=path)


def verify_coupled_watcher(
    *, run_root: Path, watch_root: Path, profile_dir: Path,
    observe: Callable[[], dict[str, object]], timeout_seconds: float,
    payload_progress: PayloadProgress | None = None,
) -> dict[str, object]:
    """Witness a watched file's durable admission and removal during the transfer."""
    deadline = time.monotonic() + timeout_seconds
    staged = run_root / "watch-probe-coupled.bin"
    probe_dir = watch_root / "_watcher-probe-v2"
    probe_dir.mkdir(exist_ok=True)
    probe = probe_dir / staged.name
    if probe.exists():
        raise RuntimeError("coupled watcher probe already exists in the fresh fixture")
    key = _normalized_path_key(probe)
    staged.write_bytes(b"foundation coupled watcher evidence\n" * 1024)
    before = observe()
    if payload_progress is not None:
        payload_progress.observe(before)
    staged.replace(probe)
    try:
        def admitted_with_progress() -> dict[str, object] | None:
            row = _watcher_database_rows(profile_dir).get(key)
            progress = observe()
            if payload_progress is not None:
                payload_progress.observe(progress)
            if (row and row["completed"] == 1 and row["md4Acquired"] == 1
                    and row["aichAcquired"] == 1
                    and progress["verifiedBytes"] > before["verifiedBytes"]):
                return progress
            return None

        advanced = rust_local_ed2k.wait_for(
            admitted_with_progress, timeout_seconds=max(0, deadline - time.monotonic()),
            interval_seconds=0.5, description="watched-file admission during verified transfer progress",
            retry_exceptions=(sqlite3.OperationalError,),
            **({"extend_seconds": payload_progress.credited_seconds} if payload_progress is not None else {}),
        )
    finally:
        probe.unlink(missing_ok=True)
    rust_local_ed2k.wait_for(
        lambda: True if key not in _watcher_database_rows(profile_dir) else None,
        timeout_seconds=(timeout_seconds if payload_progress is not None else max(0, deadline - time.monotonic())),
        interval_seconds=0.5,
        description="watched-file removal without an explicit scan",
        retry_exceptions=(sqlite3.OperationalError,),
    )
    return {"verifiedBytesBefore": before["verifiedBytes"],
            "verifiedBytesAfter": advanced["verifiedBytes"], "watcherRemovalVerified": True}


def run_coupled_reload(
    *, paths: HarnessPaths, run_root: Path, profile_dir: Path, client: RestClient,
    process: subprocess.Popen[str], sampler: ProcessSampler,
    receiver_log_path: Path,
    reload_args: dict[str, object], evidence: dict[str, object],
    before_scan: Callable[[], None] | None = None,
    poll_upload_lists: bool = False,
    measure_webui: bool = False,
    require_hashing_overlap: bool = True,
    kad_publications: CoupledKadPublications | None = None,
    watch_root: Path | None = None,
    page_pair: LibraryPagePair | None = None,
    low_resource_restart: Callable[..., tuple] | None = None,
    retained_expected: dict[str, int] | None = None,
    low_disk_transfer: Callable[[str, int], None] | None = None,
    productive_guest: bool = False,
) -> dict[str, object]:
    """Verify real payload progress during hashing, then restore the job cohort.

    Both real daemons inherit the campaign cgroup. The extra client-owned hash
    remains known after explicit removal; baseline jobs and library copies do not
    change. Failure evidence is updated in the caller-owned report throughout.
    """
    if productive_guest and (low_resource_restart is None or watch_root is None):
        raise ValueError("Guest progress credit requires the bounded watcher and partial restart workload")
    native = _native_transfer_harness()
    base_url = client.base_url.removesuffix("/api/v1")
    # The native guest's phases have their own I/O and progress bounds.
    # A preceding productive phase must not consume the next phase's allowance.
    deadline = math.inf if productive_guest else time.monotonic() + float(reload_args["timeout_seconds"])
    source_process = source_client = source_sampler = None
    upload_poller = webui = None
    read_attempts: list[dict] = []
    start_attempts: list[dict] = []
    # A warm, small mutation can hash between the normal scan polls.
    coupled_poll_seconds = min(float(reload_args["poll_seconds"]), COUPLED_SCAN_POLL_SECONDS)
    evidence.update(status="running", readAttempts=read_attempts, startAttempts=start_attempts,
                    observations=[], overlapObservations=0, activeHashObservations=0,
                    scanPollSeconds=coupled_poll_seconds)

    def remaining() -> float:
        value = deadline - time.monotonic()
        if value <= 0:
            raise TimeoutError("coupled scan/transfer exceeded the campaign deadline")
        return value

    def read(path: str) -> dict:
        return native._parallel_read(
            lambda: native.request_json(base_url, "GET", "/api/v1" + path, API_KEY),
            read_attempts, path=path,
        )

    def startup_quiescent() -> bool | None:
        sampler.maybe_sample()
        with receiver_log_path.open(encoding="utf-8", errors="replace") as log:
            initialized = any("initial shared-directory reload disabled by daemon settings" in line
                              for line in log)
        scan = read("/library/scan")
        progress = compact_progress(scan)
        ready = (progress.get("running") is False and progress.get("pending") is False
                 and scan.get("hashingCount") == 0)
        evidence["startupQuiescence"] = {"initialized": initialized, "scanQuiescent": ready}
        return True if initialized and ready else None

    try:
        rust_local_ed2k.wait_for(
            startup_quiescent, timeout_seconds=min(CATALOG_HYDRATION_TIMEOUT_SECONDS, remaining()),
            interval_seconds=0.5,
            description="coupled receiver startup quiescence", retry_exceptions=(),
        )
        openapi = rust_openapi_responses.load_openapi_document()
        resource_schema = rust_openapi_responses.openapi_schema_component(openapi, "DownloadResources")
        acknowledgement_schema = rust_openapi_responses.openapi_schema_component(
            openapi, "ServerConnectAcknowledgement")
        payload_path = run_root / "coupled-source-data" / "Foundation.Coupled.Payload.bin"
        payload_mib = 24 if low_resource_restart is not None else 64
        payload = native._write_transfer_payload(payload_path, payload_mib * 1024 * 1024,
                                                 identity=b"foundation-coupled-scan")
        ip = COUPLED_P2P_IP
        ports: set[int] = {20019, COUPLED_KAD_PORT}
        source_tcp = native._available_unique_port(ports, host=ip)
        source_udp = native._available_unique_port(ports, host=ip, socket_type=socket.SOCK_DGRAM)
        source_rest = choose_loopback_port()
        source_profile = run_root / "coupled-source-profile"
        rust_client.write_rust_profile(
            source_profile, rust_repo=paths.rust_repo, rest_addr="127.0.0.1", rest_port=source_rest,
            api_key=API_KEY, local_only_discovery=True, replace_servers=True,
            settings={"network.ed2kEnabled": True, "network.kadEnabled": False,
                      "network.p2p.bindIp": ip, "network.p2p.tcpPort": source_tcp,
                      "network.p2p.udpPort": source_udp, "sharing.scanOnStartup": False,
                      "transfers.uploadLimitBytesPerSecond": 512 * 1024,
                      "storage.incomingDirectory": str(source_profile / "incoming")},
        )
        source_process, source_client, source_sampler = start_configured_daemon(
            paths, source_profile, run_root / "coupled-source.log",
            rest_address="127.0.0.1", rest_port=source_rest,
        )
        # The existing manual-connect profiles intentionally start no P2P runtime.
        # Use the public activation path with one uncontactable local server,
        # matching package smoke without adding a server process or outside route.
        ports.add(source_rest)
        server_port = native._available_unique_port(ports, host=ip)
        evidence["networkActivation"] = {}
        server_settings = {"address": ip, "port": server_port}
        if low_resource_restart is not None:
            # The loopback endpoint deliberately refuses connections. A static
            # fixture survives the product's persisted non-static dead-server
            # retirement so the receiver can explicitly reconnect after restart.
            server_settings.update(static=True, enabled=True)
        for label, url in (("source", source_client.base_url.removesuffix("/api/v1")),
                           ("receiver", base_url)):
            created = native.request_json(url, "POST", "/api/v1/servers", API_KEY,
                                          server_settings, expected_statuses=(201,))
            if low_resource_restart is not None and label == "receiver":
                evidence["activationServer"] = require_low_resource_activation_server(
                    native, url, {**server_settings, "id": created.get("id")},
                )
            activated = native.request_json(url, "POST", "/api/v1/servers/operations/connect", API_KEY)
            evidence["networkActivation"][label] = activated
            rust_openapi_responses.validate_openapi_schema(openapi, acknowledgement_schema, activated)
        if kad_publications is not None:
            client.request("POST", "/kad/operations/start", {})
            evidence["kadReadiness"] = kad_publications.prove_ready()
        source_scan = InitialScanBudget(time.monotonic(), 1, payload["sizeBytes"]) if productive_guest else None

        def credit_source_scan() -> float:
            assert source_scan is not None
            scan = source_client.request("GET", "/library/scan", timeout_seconds=STATUS_LATENCY_LIMIT_SECONDS)
            source_scan.observe(compact_progress(scan), time.monotonic())
            return source_scan.credited_seconds

        if source_scan is not None:
            evidence["sourceScanHighWater"] = source_scan.high_water
        published = rust_local_ed2k.publish_shared_tree(
            source_client.base_url.removesuffix("/api/v1"), API_KEY,
            root=payload_path.parent, file_name=payload_path.name, timeout_seconds=min(120, remaining()),
            **({"observe_pending": credit_source_scan} if source_scan is not None else {}),
        )["sharedFiles"]["matched"]
        file_hash = published["hash"]
        admission = native.request_json(base_url, "POST", "/api/v1/downloads", API_KEY,
            {"source": {"type": "ed2k-link", "link": rust_local_ed2k.ed2k_link_with_source(
                published["ed2kLink"], ip, source_tcp)}, "intent": "stopped"}, expected_statuses=(201,))
        job_id = rust_local_ed2k.require_download_id(admission, expected_hash=file_hash)
        evidence.update(jobId=job_id, hash=file_hash, payloadBytes=payload["sizeBytes"],
                        payloadSha256=payload["sha256"], sourceUploadLimitBytesPerSecond=512 * 1024)
        if measure_webui:
            from .rust_webui_live_proof import MixedTransferWebUi

            # Mount the stopped job before the transfer clock starts. Browser work
            # is opt-in on the host and never runs in the cgroup qualification.
            webui = MixedTransferWebUi(
                evidence=evidence.setdefault("webui", {}), sampler=sampler,
                events=lambda: client.request("GET", "/events/status", timeout_seconds=5, record=False),
            )
            webui.start(base_url, API_KEY, job_id)
        if poll_upload_lists:
            upload_poller = UploadListPoller({"source": source_client, "receiver": client})
        delivery_log_offsets = reload_log_offsets(profile_dir)
        started_transfer = time.monotonic()
        native._start_parallel_job(base_url, job_id, start_attempts, api_key=API_KEY)
        previous_hashing_bytes = None
        last_print = 0.0
        last_library_probe = 0.0
        if watch_root is not None:
            evidence["libraryPaging"] = {"completedTraversals": 0, "duringHashing": 0}
            if page_pair is not None:
                evidence["libraryPaging"]["comparison"] = {
                    "status": "not-observed" if page_pair.deep else "no-comparable-baseline-page",
                    "sort": "displayName", "order": "asc", "limit": 200,
                    "baselineRowsBeforeDeep": page_pair.depth,
                    "samples": [], "completedPairs": 0, "pairsDuringHashing": 0,
                    "pairsWithVerifiedGrowthDuringHashing": 0,
                }
        if kad_publications is not None:
            evidence["kadSamplesDuringHashing"] = 0

        def read_library_page(path: str, paging: dict | None = None) -> dict:
            if paging is None:
                paging = evidence["libraryPaging"]

            def fetch() -> dict:
                timeout = min(STATUS_LATENCY_LIMIT_SECONDS, remaining())
                started = time.monotonic()
                try:
                    document = native.request_document(
                        base_url, "GET", "/api/v1" + path, API_KEY, timeout_seconds=timeout,
                    )
                finally:
                    elapsed = time.monotonic() - started
                    paging["pageAttempts"] = paging.get("pageAttempts", 0) + 1
                    paging["lastPageLatencySeconds"] = elapsed
                    paging["maxPageLatencySeconds"] = max(paging.get("maxPageLatencySeconds", 0), elapsed)
                if elapsed > timeout:
                    raise TimeoutError("coupled library page exceeded its observation budget")
                return document

            try:
                return native._parallel_read(fetch, read_attempts, path=path.split("?", 1)[0])
            except rust_local_ed2k.RustRestFailure as error:
                # WHY: the native transport includes the full cursor URL in its exception.
                raise rust_local_ed2k.RustRestFailure(
                    f"GET /library/files HTTP {error.status}", status=error.status,
                    detail=json.dumps({"error": {"code": error.response_error.get("code")}}),
                ) from None
            except RuntimeError as error:
                if path in str(error):
                    raise RuntimeError("unexpected coupled library page response") from None
                raise

        def part_totals() -> dict:
            return native._parallel_read(
                lambda: rust_local_ed2k.download_part_totals(base_url, API_KEY, job_id),
                read_attempts, path=f"/downloads/{job_id}/parts",
            )

        def paging_snapshot() -> dict:
            progress = compact_progress(read("/library/scan"))
            totals = part_totals()
            return {"activeHashCount": int(progress.get("activeHashCount") or 0),
                    "presentBytes": totals["presentBytes"], "verifiedBytes": totals["verifiedBytes"]}

        def observe(progress: dict[str, object], *, detail: dict | None = None) -> dict[str, object]:
            nonlocal previous_hashing_bytes, last_print, last_library_probe
            source_sampler.maybe_sample()
            sampler.maybe_sample()
            row = read(f"/downloads/{job_id}") if detail is None else detail
            totals = part_totals()
            resources = read("/stats")["downloadResources"]
            rust_openapi_responses.validate_openapi_schema(openapi, resource_schema, resources)
            resident = resources["residentMemory"]
            if (resident["usedBytes"] > resident["limitBytes"]
                    or resident["limitBytes"] != 128 * 1024 * 1024
                    or resident["softTargetBytes"] != 64 * 1024 * 1024):
                raise RuntimeError("coupled transfer exceeded the resident budget contract")
            observed = {"state": row.get("state"), "waitingReason": row.get("waitingReason"),
                        "presentBytes": totals["presentBytes"], "verifiedBytes": totals["verifiedBytes"],
                        "activeHashCount": int(progress.get("activeHashCount") or 0),
                        "active": resources.get("active"), "preparing": resources.get("preparing"),
                        "residentMemory": resources.get("residentMemory"),
                        "concurrency": resources.get("concurrency")}
            evidence["latest"] = observed
            if 0 < observed["presentBytes"] < payload["sizeBytes"]:
                if webui is not None:
                    webui.observe(observed["presentBytes"])
                sampled_kad = traversed_pages = False
                if kad_publications is not None:
                    sample = kad_publications.sample()
                    sampled_kad = bool(sample) and all(
                        family["acked"] > 0 for family in sample["families"].values()
                    )
                if watch_root is not None and time.monotonic() - last_library_probe >= 2.0:
                    started = time.monotonic()
                    # Require an actual continuation page through the canonical cursor helper.
                    rows = rust_rest_contract.iter_library_files(
                        read_library_page, view="shared", limit=50,
                    )
                    if len(list(islice(rows, 51))) != 51:
                        raise RuntimeError("coupled library traversal did not reach page two")
                    paging = evidence["libraryPaging"]
                    paging["completedTraversals"] += 1
                    paging["maxSeconds"] = max(paging.get("maxSeconds", 0), time.monotonic() - started)
                    last_library_probe = time.monotonic()
                    traversed_pages = True
                if observed["activeHashCount"] > 0 and (sampled_kad or traversed_pages):
                    after_probe = compact_progress(read("/library/scan"))
                    if int(after_probe.get("activeHashCount") or 0) > 0:
                        if sampled_kad:
                            evidence["kadSamplesDuringHashing"] += 1
                        if traversed_pages:
                            evidence["libraryPaging"]["duringHashing"] += 1
                if (watch_root is not None and page_pair is not None and page_pair.deep
                        and observed["activeHashCount"] > 0):
                    comparison = evidence["libraryPaging"]["comparison"]
                    if not comparison["samples"] or (traversed_pages and len(comparison["samples"]) < 3):
                        _compare_library_pages(
                            page_pair, comparison, payload["sizeBytes"],
                            snapshot=paging_snapshot, read_page=read_library_page,
                        )
            if observed["activeHashCount"] > 0:
                evidence["activeHashObservations"] += 1
                if previous_hashing_bytes is not None and observed["presentBytes"] > previous_hashing_bytes:
                    evidence["overlapObservations"] += 1
                previous_hashing_bytes = observed["presentBytes"]
            if row.get("state") == "failed":
                raise RuntimeError("coupled payload entered failed state")
            if time.monotonic() - last_print >= 15:
                evidence["observations"] = (evidence["observations"] + [observed])[-20:]
                print("coupledTransfer: " + json.dumps(observed, sort_keys=True), file=sys.stderr, flush=True)
                last_print = time.monotonic()
            return observed

        rust_local_ed2k.wait_for(
            lambda: True if 0 < observe({})["presentBytes"] < payload["sizeBytes"] else None,
            timeout_seconds=min(120, remaining()), interval_seconds=0.5,
            description="coupled payload byte progress before scan", retry_exceptions=(),
        )
        if watch_root is not None:
            watch_progress = PayloadProgress(payload["sizeBytes"]) if productive_guest else None
            if watch_progress is not None:
                evidence["watcherPayloadHighWater"] = watch_progress.high_water
            evidence["watcherDuringPayload"] = verify_coupled_watcher(
                run_root=run_root, watch_root=watch_root, profile_dir=profile_dir,
                observe=lambda: observe({}), timeout_seconds=min(40, remaining()),
                **({"payload_progress": watch_progress} if watch_progress is not None else {}),
            )
        changed = {}
        if low_resource_restart is not None:
            client, sampler = low_resource_restart(
                job_id=job_id, file_hash=file_hash, payload=payload, timeout_seconds=remaining(),
            )
        else:
            if before_scan is not None:
                before_scan()
            if "completion_logs" in reload_args:
                reload_args = {**reload_args, "completion_logs": (profile_dir, reload_log_offsets(profile_dir))}
            client.request("POST", "/library/scan", {})
            changed = wait_for_reload(client=client, process=process, sampler=sampler,
                                      **{**reload_args, "timeout_seconds": remaining(),
                                         "poll_seconds": coupled_poll_seconds}, observe=observe)
            evidence["mutationScan"] = changed
        completion_deadline = min(deadline, time.monotonic() + 300)
        completion_progress = PayloadProgress(payload["sizeBytes"]) if productive_guest else None
        if completion_progress is not None:
            evidence["completionPayloadHighWater"] = completion_progress.high_water
        completion_poll_seconds = 0.5
        detail_observation = None
        path = f"/downloads/{job_id}"
        if low_resource_restart is not None:
            detail_observation = {"path": "/api/v1" + path, "attemptCount": 0, "timeoutCount": 0, "timeoutAttempts": []}
            evidence["postRestartCompletionDetail"] = detail_observation

        def completion_probe() -> bool | None:
            detail = None
            if detail_observation is not None:
                request_deadline = completion_deadline + (completion_progress.credited_seconds() if completion_progress else 0)
                try:
                    detail = _read_post_restart_detail(native, base_url, path, request_deadline,
                                                       read_attempts, detail_observation)
                except TimeoutError as error:
                    # This one read can time out while delivery is still committing.
                    if request_deadline - time.monotonic() <= completion_poll_seconds:
                        raise rust_local_ed2k.WaitDeadlineExceeded(
                            "Post-restart download detail deadline expired after a transport timeout"
                        ) from error
                    return None
            observed = observe({}, detail=detail)
            if completion_progress is not None:
                completion_progress.observe(observed)
            return True if observed["state"] == "completed" else None

        rust_local_ed2k.wait_for(
            completion_probe,
            timeout_seconds=min(300, remaining()), interval_seconds=completion_poll_seconds,
            description="coupled payload completion after scan", retry_exceptions=(),
            **({"extend_seconds": completion_progress.credited_seconds} if completion_progress is not None else {}),
        )
        delivered = rust_local_ed2k.wait_for_download_completed(
            base_url, API_KEY, job_id, expected_hash=file_hash, expected_size=payload["sizeBytes"],
            expected_sha256=payload["sha256"], expected_delivery_path=profile_dir / "incoming" / payload_path.name,
            timeout_seconds=min(300, remaining()),
        )
        delivered_at = time.monotonic() if webui is not None else None
        evidence["delivery"] = {"state": delivered["state"], "ownership": delivered["deliveryOwnership"],
                                "verifiedSha256": payload["sha256"]}
        evidence["deliveryIo"] = diagnostic_logs.summarize_rust_delivery_io(
            profile_dir / "logs", delivery_log_offsets,
        )
        evidence["verifiedTransferBytesPerSecond"] = payload["sizeBytes"] / max(time.monotonic() - started_transfer, 0.001)
        if upload_poller is not None:
            evidence["uploadListPolling"] = upload_poller.finish()
            upload_poller.verify_recovery()
            evidence["uploadListsRecovered"] = True
            upload_poller = None
        if delivered["deliveryOwnership"] != "owned":
            raise RuntimeError("coupled fixture output is not owned by its download")
        if webui is not None:
            webui.finish(delivered_at)
            webui.close()
            webui = None
        removed = native.request_document(base_url, "POST", "/api/v1/downloads/remove", API_KEY,
                                           {"ids": [job_id], "deleteData": True}, expected_statuses=(207,))
        outcome = rust_local_ed2k.require_download_batch(removed, job_id)
        if outcome.get("status") != "accepted" or outcome.get("httpStatus") != 202:
            raise RuntimeError("coupled fixture removal was not accepted")

        retirement_seconds = min(120, remaining())
        retirement_deadline = time.monotonic() + retirement_seconds
        retirement_pressure: dict = {}
        if productive_guest:
            evidence["retirementReadPressure"] = retirement_pressure
            print("regression-256: observing exact fixture retirement", file=sys.stderr, flush=True)

        def retirement_read(path: str) -> dict:
            if not productive_guest:
                return read(path)

            def fetch(timeout: float) -> dict:
                return native.request_document(base_url, "GET", "/api/v1" + path, API_KEY,
                                               timeout_seconds=timeout)["data"]

            route = "libraryDetail" if path.startswith("/library/") else "download"
            return _persistence_read(fetch, retirement_pressure.setdefault(route, {}), deadline=retirement_deadline)

        def retired() -> bool | None:
            try:
                retirement_read(f"/downloads/{job_id}")
            except rust_local_ed2k.RustRestFailure as error:
                if error.status != 404 or error.response_error.get("code") != "NOT_FOUND":
                    raise
            else:
                evidence["retirement"] = {"jobAbsent": False}
                return None
            if productive_guest:
                evidence["retirement"] = {"jobAbsent": True, "libraryPresent": None,
                                          "outputExists": (profile_dir / "incoming" / payload_path.name).exists()}
            file = retirement_read(f"/library/files/{file_hash}")
            if type(file.get("present")) is not bool or (productive_guest and file.get("hash") != file_hash):
                raise RuntimeError("coupled retirement requires the exact library presence readback")
            evidence["retirement"] = {"jobAbsent": True, "libraryPresent": file["present"],
                                      "outputExists": (profile_dir / "incoming" / payload_path.name).exists()}
            return True if not file["present"] and not evidence["retirement"]["outputExists"] else None

        rust_local_ed2k.wait_for(retired, timeout_seconds=retirement_seconds, interval_seconds=0.5,
                                description="coupled fixture retirement", retry_exceptions=())
        evidence["baselineRestored"] = (
            retained_download_observation(client)
            if retained_expected is None else retained_download_observation(client, retained_expected)
        )
        if low_resource_restart is not None and watch_root is not None:
            if evidence["libraryPaging"]["completedTraversals"] == 0:
                raise RuntimeError("low-resource transfer had no overlapping paged read")
        if low_disk_transfer is not None and evidence["baselineRestored"]["ok"]:
            low_disk_transfer(source_client.base_url.removesuffix("/api/v1"), source_tcp)
        evidence["ok"] = (not require_hashing_overlap or evidence["overlapObservations"] > 0) and evidence["baselineRestored"]["ok"]
        evidence["status"] = "passed" if evidence["ok"] else "failed"
    except Exception as error:
        evidence["status"] = "failed"
        restarted_log = run_root / "receiver-restart.log"
        if productive_guest and restarted_log.is_file():
            receiver_log_path = restarted_log
        native._attach_failure_diagnostics(error, "coupled-receiver", base_url, receiver_log_path,
                                           api_key=API_KEY)
        if source_client is not None:
            native._attach_failure_diagnostics(
                error, "coupled-source", source_client.base_url.removesuffix("/api/v1"),
                run_root / "coupled-source.log", api_key=API_KEY,
            )
        evidence["failureDiagnostics"] = list(getattr(error, "__notes__", ()))
        error.add_note("Coupled transfer evidence: " + json.dumps(evidence, sort_keys=True))
        raise
    finally:
        try:
            if webui is not None:
                webui.close()
            if kad_publications is not None:
                evidence["kadPublications"] = kad_publications.evidence()
            if upload_poller is not None:
                evidence["uploadListPolling"] = upload_poller.finish()
        finally:
            evidence["sourceShutdown"] = stop_daemon(source_process, source_client)
        if source_sampler is not None:
            evidence["sourceProcess"] = source_sampler.summary()
    evidence["ok"] = evidence["ok"] and evidence["sourceShutdown"].get("exitCode") == 0
    if not evidence["ok"]:
        evidence["status"] = "failed"
        if evidence["baselineRestored"]["ok"] and evidence["sourceShutdown"].get("exitCode") == 0:
            raise _MissingHashingOverlap("coupled transfer completed without hashing overlap")
        raise RuntimeError("coupled hashing/transfer overlap or baseline restoration failed")
    return changed


def kad_database_work_observed(work: dict) -> bool:
    """Require successful work before shutdown and unambiguous evidence on both sides."""
    return (
        any(row["succeeded"] > 0 for row in work["steadyState"]["operations"].values())
        and all(
            phase["parseFailures"] == 0
            and all(row["failed"] == 0 for row in phase["operations"].values())
            for phase in work.values()
        )
    )


def run_coupled_preflight(
    paths: HarnessPaths, run_root: Path, evidence: dict[str, object], *,
    poll_upload_lists: bool = False, prove_kad: bool = False, measure_webui: bool = False,
) -> None:
    """Prove native wiring and strict overlap rejection before preparing the library.

    The receiver has the full retained-job cohort but no populated library.
    Only the negative control must reach the missing-overlap failure. The
    host transfer instead checks upload polling and durable Kad writes.
    """
    run_root.mkdir(parents=True)
    profile = run_root / "receiver-profile"
    process = client = sampler = None
    transfer_key = "transfer" if poll_upload_lists else "negativeControl"
    evidence.update(status="running", **{transfer_key: {}})
    kad_publications = CoupledKadPublications((COUPLED_P2P_IP, COUPLED_KAD_PORT)) if prove_kad else None
    kad_options = {"coupled_kad": True, "trace_source_preparation": True} if prove_kad else {}
    receiver_log = run_root / "receiver.log"
    shutdown_offset = None
    try:
        process, client, sampler = start_daemon(
            paths, profile, receiver_log, choose_loopback_port(),
            retained_downloads=RETAINED_DOWNLOAD_EXPECTED["downloadJobs"], p2p_bind_ip=COUPLED_P2P_IP,
            **kad_options,
        )
        try:
            run_coupled_reload(
                paths=paths, run_root=run_root, profile_dir=profile,
                client=client, process=process, sampler=sampler, evidence=evidence[transfer_key],
                poll_upload_lists=poll_upload_lists, require_hashing_overlap=not poll_upload_lists,
                measure_webui=measure_webui,
                kad_publications=kad_publications,
                receiver_log_path=receiver_log,
                reload_args={"label": "emptyLibraryPreflight", "disk_counter_key": None,
                             "expected_scanned": 0, "timeout_seconds": 600, "poll_seconds": 0.5},
            )
        except _MissingHashingOverlap:
            if poll_upload_lists:
                raise
            evidence["expectedOverlapRejection"] = True
        else:
            if not poll_upload_lists:
                raise RuntimeError("empty-library preflight unexpectedly qualified hashing overlap")
        if poll_upload_lists and prove_kad:
            # Split measured writes from the final drain without a second reader on the live DB.
            shutdown_offset = receiver_log.stat().st_size
    except BaseException:
        evidence["status"] = "failed"
        raise
    finally:
        evidence["receiverShutdown"] = stop_daemon(process, client)
        if sampler is not None:
            evidence["receiverProcess"] = sampler.summary()
        if prove_kad:
            try:
                evidence["sourcePreparation"] = diagnostic_logs.summarize_download_preparation(
                    profile / "logs", evidence[transfer_key].get("jobId"),
                )
            except (OSError, ValueError) as error:
                evidence["sourcePreparation"] = {"errorType": type(error).__name__}
    shutdown = evidence["receiverShutdown"]
    if shutdown.get("exitCode") != 0 or (poll_upload_lists and shutdown.get("method") != "rest"):
        evidence["status"] = "failed"
        raise RuntimeError("coupled preflight receiver did not stop gracefully")
    if kad_publications is not None:
        try:
            if shutdown_offset is not None:
                work = evidence["kadDatabaseWork"] = summarize_database_work(receiver_log, shutdown_offset)
                if not kad_database_work_observed(work):
                    raise RuntimeError("Missing or unsuccessful steady-state Kad database work")
            evidence["kadPersisted"] = kad_publications.verify_persisted(
                profile / rust_metadata.RUST_PROFILE_METADATA_FILE
            )
        except Exception:
            evidence["status"] = "failed"
            raise
    evidence["status"] = "passed"


def run_mixed_transfer(paths: HarnessPaths, *, measure_webui: bool = False) -> Path:
    """Exercise transfer, queue polling and loopback Kad without a library scale claim."""
    run_id = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + f"-{os.getpid()}"
    report_path = paths.reports_root / f"rust-mixed-transfer-{run_id}.json"
    evidence: dict[str, object] = {"schema": "emulebb.rust-mixed-transfer.v1", "runId": run_id}
    try:
        run_coupled_preflight(paths, paths.runs_root / f"mixed-transfer-{run_id}", evidence,
                              poll_upload_lists=True, prove_kad=True, measure_webui=measure_webui)
        # A broken observation must fail the requested proof without skipping
        # delivery, removal, shutdown or independent durable Kad verification.
        if measure_webui and evidence["transfer"].get("webui", {}).get("status") != "passed":
            evidence["status"] = "failed"
            raise RuntimeError("Mixed-transfer WebUI measurement incomplete")
    finally:
        write_json(report_path, evidence)
    return report_path


def start_daemon(
    paths: HarnessPaths, profile_dir: Path, log_path: Path, port: int,
    *, retained_downloads: int = 0, unfinished_downloads: int | None = None,
    trace_metadata: bool = False, heap_profile_dir: Path | None = None,
    p2p_bind_ip: str | None = None, coupled_kad: bool = False,
    persistence_policy: str | None = None, trace_source_preparation: bool = False,
    peer_connect_timeout_seconds: int | None = None,
) -> tuple[subprocess.Popen[str], RestClient, ProcessSampler]:
    if coupled_kad and p2p_bind_ip != COUPLED_P2P_IP:
        raise ValueError("coupled Kad requires an IPv4 loopback receiver")
    if persistence_policy is not None and (not coupled_kad or persistence_policy not in PERSISTENCE_POLICIES):
        raise ValueError("persistence policy requires the coupled Kad receiver")
    rust_client.write_rust_profile(
        profile_dir,
        rust_repo=paths.rust_repo,
        rest_addr='127.0.0.1',
        rest_port=port,
        api_key=API_KEY,
        local_only_discovery=True,
        replace_servers=True,
        kad_bootstrap_nodes=[] if coupled_kad else None,
        settings={
            'storage.incomingDirectory': str(profile_dir / 'incoming'),
            'network.autoConnect': False,
            'network.nat.enabled': False,
            'sharing.scanOnStartup': False,
            **({'network.connections.connectTimeoutSeconds': peer_connect_timeout_seconds}
               if peer_connect_timeout_seconds is not None else {}),
            **({'network.p2p.bindIp': p2p_bind_ip} if p2p_bind_ip is not None else {}),
            **({'network.p2p.udpPort': COUPLED_KAD_PORT, 'security.obfuscationEnabled': False}
               if coupled_kad else {}),
        },
    )
    rust_metadata.edit_app_settings(
        paths.rust_repo, profile_dir / rust_metadata.RUST_PROFILE_METADATA_FILE,
        {"network.autoConnect": False, "network.ed2kEnabled": p2p_bind_ip is not None,
         "network.kadEnabled": coupled_kad},
    )
    if retained_downloads:
        rust_metadata.seed_retained_download_scale(
            profile_dir / rust_metadata.RUST_PROFILE_METADATA_FILE, count=retained_downloads,
            **({"unfinished_count": unfinished_downloads} if unfinished_downloads is not None else {}),
        )
    process_env = (
        os.environ.copy()
        if trace_metadata or coupled_kad or trace_source_preparation or p2p_bind_ip is not None
        else None
    )
    if trace_metadata:
        process_env["RUST_LOG"] = process_env.get("RUST_LOG", "info") + ",emulebb_metadata=debug,emulebb_core::shared_file_api=debug"
    if coupled_kad:
        process_env["RUST_LOG"] = process_env.get("RUST_LOG", "info") + ",emulebb_core::persistence_owner::kad=debug"
    if trace_source_preparation:
        process_env["RUST_LOG"] = process_env.get("RUST_LOG", "info") + f",{diagnostic_logs.DOWNLOAD_PREPARATION_TARGET}=debug"
    if p2p_bind_ip is not None:
        process_env["RUST_LOG"] = process_env.get("RUST_LOG", "info") + f",{diagnostic_logs.DELIVERY_IO_TARGET}=debug"
    return start_configured_daemon(
        paths,
        profile_dir,
        log_path,
        rest_address="127.0.0.1",
        rest_port=port,
        process_env=process_env,
        heap_profile_dir=heap_profile_dir,
        persistence_policy=persistence_policy,
    )


def start_configured_daemon(
    paths: HarnessPaths,
    profile_dir: Path,
    log_path: Path,
    *,
    rest_address: str,
    rest_port: int,
    process_env: dict[str, str] | None = None,
    heap_profile_dir: Path | None = None,
    persistence_policy: str | None = None,
) -> tuple[subprocess.Popen[str], RestClient, ProcessSampler]:
    """Start one already-configured profile and attach REST/resource observers."""

    if paths.staged_executable is None:
        raise RuntimeError("Campaign runtime bundle was not admitted")
    if process_env is not None or persistence_policy is not None or PERSISTENCE_POLICY_ENV in os.environ:
        process_env = dict(os.environ if process_env is None else process_env)
        process_env.pop(PERSISTENCE_POLICY_ENV, None)
        if persistence_policy is not None:
            process_env[PERSISTENCE_POLICY_ENV] = persistence_policy
            process_env["RUST_LOG"] = process_env.get("RUST_LOG", "info") + f",{PERSISTENCE_TRACE_TARGET}=info"
    started_at = time.monotonic()
    if heap_profile_dir is not None:
        heap_profile_dir.mkdir(parents=True, exist_ok=False)
        with log_path.open("w", encoding="utf-8") as output:
            process = rust_client.spawn_rust_daemon(paths.staged_executable, profile_dir,
                output_handle=output, env=process_env,
                command_prefix=("heaptrack", "-o", str(heap_profile_dir / "daemon")))
    elif process_env is None:
        process = rust_client.start_rust_client_executable(paths.staged_executable, profile_dir, log_path)
    else:
        process = rust_client.start_rust_client_executable(paths.staged_executable, profile_dir, log_path, env=process_env)
    client = RestClient(f"http://{rest_address}:{rest_port}/api/v1", API_KEY)
    try:
        wait_for_rest(client, process, 300.0 if heap_profile_dir is not None else 60.0)
        client.startup_seconds = time.monotonic() - started_at
        observed_pid = None
        if heap_profile_dir is not None:
            # Observe the daemon, not heaptrack's shell/interpreter processes.
            children = _load_psutil().Process(process.pid).children(recursive=True)
            matches = [child.pid for child in children if Path(child.exe()).resolve() == paths.staged_executable.resolve()]
            if len(matches) != 1:
                raise RuntimeError("Heap profiler did not expose one admitted daemon child")
            observed_pid = matches[0]
        sampler = ProcessSampler(process, 2.0, observed_pid=observed_pid)
        sampler.maybe_sample(force=True)
        return process, client, sampler
    except BaseException:
        # Ownership transfers to the caller only on a successful return.
        stop_daemon(process, client)
        raise


def stop_daemon(
    process: subprocess.Popen[str] | None, client: RestClient | None
) -> dict[str, object]:
    if process is None:
        return {"method": "notStarted"}
    if process.poll() is not None:
        return {"method": "alreadyExited", "exitCode": process.returncode}
    try:
        if client is not None:
            client.request(
                "POST", "/app/shutdown", {"confirmShutdown": True}, timeout_seconds=5.0
            )
        process.wait(timeout=30)
        return {"method": "rest", "exitCode": process.returncode}
    except Exception:
        rust_client.stop_process_tree(process, timeout_seconds=10.0)
        return {"method": "forcedFallback", "exitCode": process.returncode}


def _require_private_lan_ip(address: str) -> None:
    ip = ipaddress.IPv4Address(address)
    if not ip.is_loopback and not any(ip in ipaddress.IPv4Network(cidr) for cidr in (
        "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
    )):
        raise ValueError("LAN startup requires a private or loopback IPv4 address")


def _configure_lan_startup_profile(
    *,
    paths: HarnessPaths,
    profile_dir: Path,
    spec,
    peer_spec,
    lan_bind_addr: str,
    p2p_bind_ip: str,
    peer_ip: str,
    witnesses: frozenset[str],
    server_endpoint: str,
    initial_reload: bool,
    shared_root: Path | None,
) -> dict[str, object]:
    """Create one isolated Rust profile whose discovery is restricted to the owned LAN peers."""

    _require_private_lan_ip(lan_bind_addr)
    _require_private_lan_ip(p2p_bind_ip)
    _require_private_lan_ip(server_endpoint.rpartition(":")[0])
    for endpoint in witnesses:
        _require_private_lan_ip(endpoint.rpartition(":")[0])
    _require_private_lan_ip(peer_ip)
    if p2p_bind_ip == peer_ip:
        raise ValueError("Kad routing requires distinct client addresses")
    peer = kad_nodes.BootstrapContact(peer_ip, peer_spec.udp_port, peer_spec.tcp_port)
    rust_client.write_rust_profile(
        profile_dir,
        rust_repo=paths.rust_repo,
        rest_addr=lan_bind_addr,
        rest_port=spec.rest_port,
        api_key=API_KEY,
        server_endpoint=server_endpoint,
        local_kad_seed=peer,
        local_only_discovery=True,
        replace_servers=True,
        settings={
            'storage.incomingDirectory': str(profile_dir / 'incoming'),
            'network.autoConnect': True,
            'network.p2p.bindIp': p2p_bind_ip,
            'network.nickname': spec.nick,
            'network.ed2kEnabled': True,
            'network.p2p.tcpPort': spec.tcp_port,
            'network.p2p.udpPort': spec.udp_port,
            'network.kadEnabled': True,
            'network.nat.enabled': False,
            'sharing.scanOnStartup': initial_reload,
            'network.connections.connectTimeoutSeconds': 10,
            'network.servers.reconnectIntervalSeconds': 60,
        },
    )
    metadata_path = profile_dir / rust_metadata.RUST_PROFILE_METADATA_FILE
    # WHY: The regular daemon needs ten distinct routing IPs. Keep the real
    # opposite client first for publication and supplement it with owned peers.
    rust_metadata.replace_kad_bootstrap_endpoints(metadata_path, [peer.endpoint, *sorted(witnesses)])
    if shared_root is not None:
        rust_metadata.seed_shared_directory_roots(
            metadata_path,
            [
                {
                    "path": str(shared_root) + os.sep,
                    "monitorOwned": False,
                    "shareable": True,
                    "accessible": True,
                }
            ],
        )
    discovery = rust_metadata.read_discovery_snapshot(paths.rust_repo, metadata_path)
    return {
        "profileFingerprint": path_fingerprint(profile_dir),
        "initialSharedDirectoryReload": initial_reload,
        "sharedRootFingerprint": (
            path_fingerprint(shared_root) if shared_root is not None else None
        ),
        "discovery": discovery,
    }


def lan_startup_overlap_acceptance(
    observation: dict[str, object], *, expected_file_count: int
) -> dict[str, object]:
    """Evaluate proof that both networks publish before the initial scan settles."""

    progress = (
        observation.get("progress")
        if isinstance(observation.get("progress"), dict)
        else {}
    )
    ed2k_publish = (
        observation.get("ed2kPublish")
        if isinstance(observation.get("ed2kPublish"), dict)
        else {}
    )
    kad_publish = (
        observation.get("kadPublish")
        if isinstance(observation.get("kadPublish"), dict)
        else {}
    )
    target_kad = (
        observation.get("targetKad")
        if isinstance(observation.get("targetKad"), dict)
        else {}
    )
    seed_kad = (
        observation.get("seedKad")
        if isinstance(observation.get("seedKad"), dict)
        else {}
    )
    shared_files_total = int(observation.get("sharedFilesTotal") or 0)
    planned_hash_count = int(progress.get("plannedHashCount") or 0)
    hashed_count = int(progress.get("hashedCount") or 0)
    checks = {
        "initialReloadStillRunning": progress.get("running") is True,
        "initialIngestionIncomplete": planned_hash_count > 0
        and hashed_count < planned_hash_count,
        "partialCatalogAvailable": 0 < shared_files_total < expected_file_count,
        "ed2kConnected": observation.get("ed2kConnected") is True,
        "ed2kBatchPublished": int(ed2k_publish.get("publishedEntries") or 0) > 0,
        "ed2kServerObservedTarget": int(
            observation.get("serverTargetPublicationCount") or 0
        )
        > 0,
        "targetKadConnected": target_kad.get("connected") is True
        and int(target_kad.get("contactCount") or 0) > 0,
        "seedKadConnected": seed_kad.get("connected") is True
        and int(seed_kad.get("contactCount") or 0) > 0,
        "kadPublishWorkerActive": kad_publish.get("phase") == "publishing"
        and kad_publish.get("running") is True,
        "kadKeywordPublishStarted": int(kad_publish.get("keywordAttempted") or 0) > 0,
        "kadSourcePublishStarted": int(kad_publish.get("sourceAttempted") or 0) > 0,
    }
    return {"ok": all(checks.values()), "checks": checks}


def offer_v1_counters(server_status: dict[str, object]) -> dict[str, int]:
    """Extract the stable numeric OFFERFILES v1 counters from server status."""

    data = server_status.get("data")
    if not isinstance(data, dict):
        raise RuntimeError("ED2K server status is missing data.")
    offer_v1 = data.get("offer_v1")
    if not isinstance(offer_v1, dict):
        raise RuntimeError("ED2K server status is missing offer_v1 counters.")
    fields = (
        "requested",
        "sessions",
        "batches",
        "records",
        "oversized",
        "conn_waits",
        "conn_wait_ms",
        "global_waits",
        "global_wait_ms",
        "global_wait_max_ms",
        "global_waiting_now",
    )
    return {field: int(offer_v1.get(field) or 0) for field in fields}


def offer_v1_counter_delta(
    before: dict[str, int], after: dict[str, int]
) -> dict[str, int]:
    """Return monotonic OFFERFILES v1 counter deltas for one connection epoch."""

    return {
        field: max(0, int(after.get(field, 0)) - int(before.get(field, 0)))
        for field in before
        if field != "sessions" and field != "global_waiting_now"
    }


def read_offerfiles_server_stats(admin_base_url: str) -> dict[str, object]:
    """Read the Rust server endpoint that owns OFFERFILES policy and counters."""

    return ed2k_harness.admin_request(
        admin_base_url, API_KEY, "/api/stats", timeout_seconds=5.0
    )


def launched_server_endpoint(server: ed2k_harness.Ed2kServerLaunch) -> str:
    """Return the client-reachable endpoint selected by the managed launcher."""

    return f"{server.ed2k_host}:{server.ed2k_port}"


def launched_client_bind_address(server: ed2k_harness.Ed2kServerLaunch) -> str:
    """Select a source binding compatible with the managed server route."""

    if server.ed2k_host == "127.0.0.1":
        return server.ed2k_host
    return ed2k_harness.resolve_route_bind_ip(server.ed2k_host, server.ed2k_port)


def load_offerfiles_scale_resume(
    paths: HarnessPaths, run_id: str
) -> tuple[Path, Path, Path, dict[str, object]]:
    """Load a retained campaign only after its cold-scan checkpoint passed."""

    if not run_id or Path(run_id).name != run_id or run_id in {".", ".."}:
        raise RuntimeError("OFFERFILES scale resume run ID must be one path segment")
    run_root = paths.runs_root / f"offerfiles-scale-{run_id}"
    report_path = paths.reports_root / f"rust-offerfiles-scale-{run_id}.json"
    profile_dir = run_root / "profile"
    if not storage.is_directory(run_root) or not report_path.is_file():
        raise RuntimeError(f"retained OFFERFILES scale run was not found: {run_id}")
    report = json.loads(report_path.read_text(encoding="utf-8"))
    if report.get("schema") != OFFERFILES_SCALE_REPORT_SCHEMA or report.get("runId") != run_id:
        raise RuntimeError("retained OFFERFILES scale report identity is invalid")
    offline_scan = report.get("offlineScan")
    offline_shutdown = report.get("offlineShutdown")
    if (
        not isinstance(offline_scan, dict)
        or not isinstance(offline_scan.get("acceptance"), dict)
        or offline_scan["acceptance"].get("ok") is not True
        or not isinstance(offline_shutdown, dict)
        or offline_shutdown.get("method") != "rest"
        or offline_shutdown.get("exitCode") != 0
    ):
        raise RuntimeError("retained OFFERFILES scale cold-scan checkpoint did not pass")
    metadata_path = profile_dir / rust_metadata.RUST_PROFILE_METADATA_FILE
    if not metadata_path.is_file():
        raise RuntimeError("retained OFFERFILES scale profile metadata is missing")

    # Keep prior counters, logs and the server directory intact across retries.
    # Only the accepted profile and the canonical report name are shared.
    attempt = datetime.now(timezone.utc).strftime("repeat-%Y%m%dT%H%M%S%fZ") + f"-{os.getpid()}"
    run_root = run_root / attempt
    storage.make_directories(run_root)
    write_json(run_root / "previous-report.json", report)
    attempts = report.get("attempts")
    if not isinstance(attempts, list):
        attempts = []
    attempts.append(
        {
            key: report.get(key)
            for key in ("status", "startedAtUtc", "finishedAtUtc", "error")
            if report.get(key) is not None
        }
    )
    report["attempts"] = attempts
    report["attemptDirectory"] = attempt
    for key in (
        "cancellationEpoch",
        "completionEpoch",
        "completionShutdown",
        "elapsedSeconds",
        "error",
        "finalShutdown",
        "finishedAtUtc",
        "server",
    ):
        report.pop(key, None)
    report["status"] = "running"
    report["resumedAtUtc"] = utc_now()
    report["resumeCount"] = len(attempts)
    return run_root, profile_dir, report_path, report


def offerfiles_scale_cancellation_acceptance(
    *,
    before: dict[str, int],
    after_shutdown: dict[str, int],
    after_settle: dict[str, int],
    shutdown: dict[str, object],
    client_absent: bool,
    expected_total_records: int = 100_000,
    batch_max: int = OFFERFILES_SCALE_BATCH_MAX,
) -> dict[str, object]:
    """Evaluate clean cancellation of a partially completed publication epoch."""

    delta = offer_v1_counter_delta(before, after_shutdown)
    total_batches = expected_total_records // batch_max
    checks = {
        "oneNegotiatedSession": delta.get("requested") == 1,
        "oneAdvertisedSession": after_shutdown.get("sessions")
        == before.get("sessions", 0) + 1,
        "partialBatchRange": 0 < delta.get("batches", 0) < total_batches,
        "fullSizedPartialBatches": delta.get("records")
        == delta.get("batches", 0) * batch_max,
        "noOversizedBatch": delta.get("oversized") == 0,
        "clientPacedWithoutServerWait": delta.get("conn_waits") == 0,
        "noGlobalThrottle": delta.get("global_waits") == 0,
        "sessionCounterSettled": after_settle.get("sessions")
        == after_shutdown.get("sessions"),
        "globalWaiterReleased": after_shutdown.get("global_waiting_now") == 0,
        "countersSettled": after_settle.get("batches")
        == after_shutdown.get("batches")
        and after_settle.get("records") == after_shutdown.get("records"),
        "restShutdown": shutdown.get("method") == "rest"
        and shutdown.get("exitCode") == 0,
        "clientAbsent": client_absent,
    }
    return {"ok": all(checks.values()), "checks": checks, "delta": delta}


def offerfiles_scale_completion_acceptance(
    *,
    before: dict[str, int],
    after: dict[str, int],
    elapsed_seconds: float,
    client_evidence: dict[str, object],
    process_summary: dict[str, object],
    expected_records: int = 100_000,
    batch_max: int = OFFERFILES_SCALE_BATCH_MAX,
    min_interval_ms: int = OFFERFILES_SCALE_MIN_INTERVAL_MS,
    memory_limit_bytes: int = OFFERFILES_SCALE_MEMORY_LIMIT_BYTES,
) -> dict[str, object]:
    """Evaluate full reconnect publication, pacing, and process-memory bounds."""

    expected_batches = expected_records // batch_max
    minimum_elapsed_seconds = max(0, expected_batches - 1) * min_interval_ms / 1000
    delta = offer_v1_counter_delta(before, after)
    checks = {
        "oneNegotiatedSession": delta.get("requested") == 1,
        "enoughBatchesForRecordCount": delta.get("batches", 0) >= expected_batches,
        "allRecordsPublished": delta.get("records") == expected_records,
        "noOversizedBatch": delta.get("oversized") == 0,
        "clientPacedWithoutServerWait": delta.get("conn_waits") == 0,
        "noGlobalThrottle": delta.get("global_waits") == 0,
        "minimumPacingElapsed": elapsed_seconds
        + OFFERFILES_SCALE_PACING_TOLERANCE_SECONDS
        >= minimum_elapsed_seconds,
        "negotiatedMode": client_evidence.get("mode") == "negotiatedV1",
        "negotiatedBatchMax": client_evidence.get("batchMax") == batch_max,
        "negotiatedMinInterval": client_evidence.get("minIntervalMs")
        == min_interval_ms,
        "clientPublishedAll": client_evidence.get("publishedEntries")
        == expected_records,
        "clientPendingEmpty": client_evidence.get("pendingEntries") == 0,
        "clientPumpSettled": client_evidence.get("sessionPumpActive") is False,
        "serverIndexedAll": client_evidence.get("serverSharedFiles")
        == expected_records,
        "workingSetBounded": int(process_summary.get("peakWorkingSetBytes") or 0)
        <= memory_limit_bytes,
        "privateBytesBounded": int(process_summary.get("peakPrivateBytes") or 0)
        <= memory_limit_bytes,
    }
    return {
        "ok": all(checks.values()),
        "checks": checks,
        "delta": delta,
        "expectedBatches": expected_batches,
        "minimumElapsedSeconds": minimum_elapsed_seconds,
        "memoryLimitBytes": memory_limit_bytes,
    }


def offerfiles_client_evidence(
    status: dict[str, object],
    diagnostics: dict[str, object],
    *,
    server_shared_files: int | None = None,
) -> dict[str, object]:
    """Extract negotiated publication evidence from current REST response shapes."""

    servers = status.get("servers") if isinstance(status.get("servers"), dict) else {}
    current_server = (
        servers.get("currentServer")
        if isinstance(servers.get("currentServer"), dict)
        else {}
    )
    publish = (
        diagnostics.get("ed2kPublish")
        if isinstance(diagnostics.get("ed2kPublish"), dict)
        else {}
    )
    session_published = current_server.get("offerFilesPublishedEntries")
    session_pending = current_server.get("offerFilesPendingEntries")
    has_session_progress = isinstance(session_published, int) and isinstance(
        session_pending, int
    )
    return {
        "mode": current_server.get("offerFilesMode"),
        "batchMax": current_server.get("offerFilesBatchMax"),
        "minIntervalMs": current_server.get("offerFilesMinIntervalMs"),
        "publishedEntries": (
            session_published if has_session_progress else publish.get("publishedEntries")
        ),
        "pendingEntries": session_pending if has_session_progress else publish.get("pendingEntries"),
        "sessionPumpActive": (
            session_pending > 0 if has_session_progress else publish.get("sessionPumpActive")
        ),
        "serverSharedFiles": server_shared_files,
    }


def _lan_startup_observation(
    *,
    target_client: RestClient,
    target_base_url: str,
    seed_base_url: str,
    admin_base_url: str,
    target_nick: str,
) -> dict[str, object]:
    directories = target_client.request(
        "GET", "/library/scan", timeout_seconds=STATUS_LATENCY_LIMIT_SECONDS
    )
    shared = target_client.request(
        "GET",
        LIBRARY_FILES_PROBE_PATH,
        timeout_seconds=STATUS_LATENCY_LIMIT_SECONDS,
    )
    status = target_client.request(
        "GET", "/status", timeout_seconds=STATUS_LATENCY_LIMIT_SECONDS
    )
    diagnostics = target_client.request(
        "GET", "/diagnostics", timeout_seconds=STATUS_LATENCY_LIMIT_SECONDS
    )
    target_kad = rust_local_ed2k.request_json(
        target_base_url, "GET", "/api/v1/kad", API_KEY
    )
    seed_kad = rust_local_ed2k.request_json(
        seed_base_url, "GET", "/api/v1/kad", API_KEY
    )
    server_stats = ed2k_harness.admin_request(
        admin_base_url, API_KEY, "/api/status", timeout_seconds=5.0
    )
    server_clients = ed2k_harness.admin_request(
        admin_base_url, API_KEY, "/api/clients", timeout_seconds=5.0
    )
    client_rows = server_clients.get("data")
    if not isinstance(client_rows, list):
        client_rows = []
    target_client = next(
        (
            row
            for row in client_rows
            if isinstance(row, dict)
            and str(row.get("nick") or row.get("client_name") or "") == target_nick
        ),
        {},
    )
    server_stats_data = server_stats.get("data")
    if not isinstance(server_stats_data, dict):
        server_stats_data = {}
    stats = status.get("stats") if isinstance(status.get("stats"), dict) else {}
    return {
        "observedAtUtc": utc_now(),
        "progress": compact_progress(directories),
        "hashingCount": directories.get("hashingCount"),
        "sharedFilesTotal": shared["meta"]["total"],
        "ed2kConnected": stats.get("ed2kConnected"),
        "ed2kPublish": diagnostics.get("ed2kPublish"),
        "kadPublish": diagnostics.get("kadPublish"),
        "targetKad": _lan_kad_harness().compact_local_kad_status(target_kad),
        "seedKad": _lan_kad_harness().compact_local_kad_status(seed_kad),
        "serverFileCount": int(server_stats_data.get("file_count") or 0),
        "serverTargetPublicationCount": int(target_client.get("shared_files") or 0),
        "serverTargetPublishedHashes": [],
    }


def run_lan_startup_campaign(
    paths: HarnessPaths, args: argparse.Namespace
) -> tuple[Path, dict[str, object]]:
    """Prove LAN eD2K/Kad readiness and publication during the 100k startup scan."""

    from . import rust_shared_library_kad_discovery as discovery

    observe_seconds = getattr(args, "kad_observe_seconds", 0)
    sample_seed = getattr(args, "kad_sample_seed", 720)
    discovery.validate_options(observe_seconds, sample_seed)
    manifest = load_prepared_manifest(paths)
    validation = validate_fixture(paths.fixture_root)
    if not validation["ok"]:
        raise RuntimeError(f"fixture failed pre-run validation: {validation}")
    if paths.staged_executable is None or not paths.staged_executable.is_file():
        raise RuntimeError(
            f"staged emulebb-rust executable is missing: {paths.staged_executable}"
        )
    inventory = physical_disk_inventory()
    target_disk_row = target_disk(paths, inventory)
    assert_ssd_target(target_disk_row, allow_non_ssd=args.allow_non_ssd)

    lan_bind_addr = _lan_transfer_harness().rest_smoke.require_lan_bind_addr(args.lan_bind_addr)
    _require_private_lan_ip(lan_bind_addr)
    ports = _lan_transfer_harness().choose_distinct_ports(lan_bind_addr)
    seed_spec = _lan_kad_harness().KadClientSpec(
        index=1,
        profile_id="rust-lan-seed",
        nick="rust-lan-seed",
        tcp_port=ports["client1_tcp"],
        udp_port=ports["client1_udp"],
        rest_port=ports["client1_rest"],
    )
    target_spec = _lan_kad_harness().KadClientSpec(
        index=2,
        profile_id="rust-library-target",
        nick="rust-library-target",
        tcp_port=ports["client2_tcp"],
        udp_port=ports["client2_udp"],
        rest_port=ports["client2_rest"],
    )
    run_id = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + f"-{os.getpid()}"
    run_root = paths.runs_root / f"lan-startup-{run_id}"
    if storage.is_directory(run_root):
        raise RuntimeError("generated LAN startup run directory already exists")
    storage.make_directories(run_root)
    report_path = paths.reports_root / f"rust-shared-library-lan-startup-{run_id}.json"
    owned = ExitStack()
    report: dict[str, object] = {
        "schema": LAN_STARTUP_REPORT_SCHEMA,
        "status": "running",
        "runId": run_id,
        "startedAtUtc": utc_now(),
        "networkClass": "lan-only",
        "fixture": {
            "fingerprint": path_fingerprint(paths.fixture_root),
            "fileCount": validation["fileCount"],
            "totalBytes": validation["totalBytes"],
            "longPathFileCount": validation["longPathFileCount"],
            "contentGeneration": manifest.get("contentGeneration"),
        },
        "network": {
            "bindAddress": lan_bind_addr,
            "ports": ports,
            "publicDiscoveryEnabled": False,
        },
        "paths": {
            "runFingerprint": path_fingerprint(run_root),
            "outputRootFingerprint": path_fingerprint(paths.output_root),
        },
        "observations": [],
    }
    if observe_seconds:
        report["executableSha256"] = rust_local_ed2k.file_sha256(paths.staged_executable)
    seed_profile = run_root / "seed-profile"
    target_profile = run_root / "target-profile"
    seed_process: subprocess.Popen[str] | None = None
    target_process: subprocess.Popen[str] | None = None
    server_process: subprocess.Popen | None = None
    seed_client: RestClient | None = None
    target_client: RestClient | None = None
    started = time.monotonic()
    try:
        server_repo = Path(args.ed2k_server_repo).resolve() if args.ed2k_server_repo else None
        if server_repo is not None and not (server_repo / "Cargo.toml").is_file():
            raise RuntimeError(f"Rust ed2k-server repo is missing Cargo.toml: {server_repo}")
        server = ed2k_harness.launch_ed2k_server(
            workspace_root=paths.workspace_root,
            server_dir=run_root / "ed2k-server",
            ed2k_port=ports["ed2k_tcp"],
            admin_port=ports["ed2k_admin"],
            token=API_KEY,
            admin_address=lan_bind_addr,
            ed2k_address=lan_bind_addr,
            repo_override=str(server_repo) if server_repo is not None else None,
            exe_override=args.ed2k_server_exe,
        )
        server_process = server.process
        report["server"] = {
            "health": server.health,
            "build": server.build,
        }

        # Windows runs the managed server in WSL. The REST listener address
        # need not be the address used to reach that server.
        _require_private_lan_ip(server.ed2k_host)
        server_endpoint = launched_server_endpoint(server)
        p2p_bind_ip = launched_client_bind_address(server)
        _require_private_lan_ip(p2p_bind_ip)
        proof = discovery.start_publication_witnesses(
            owned, p2p_bind_ip, target_spec.udp_port, observe_seconds=observe_seconds,
        )
        witnesses = proof.endpoints
        report["network"].update(
            serverEndpoint=server_endpoint, p2pBindIp=p2p_bind_ip, kadWitnessCount=len(witnesses),
            seedBindIp=proof.seed_ip, readerBindIp=proof.reader_ip,
        )
        report["profiles"] = {
            "seed": _configure_lan_startup_profile(
                paths=paths,
                profile_dir=seed_profile,
                spec=seed_spec,
                peer_spec=target_spec,
                lan_bind_addr=lan_bind_addr,
                p2p_bind_ip=proof.seed_ip,
                peer_ip=p2p_bind_ip,
                witnesses=witnesses,
                server_endpoint=server_endpoint,
                initial_reload=False,
                shared_root=None,
            ),
            "target": _configure_lan_startup_profile(
                paths=paths,
                profile_dir=target_profile,
                spec=target_spec,
                peer_spec=seed_spec,
                lan_bind_addr=lan_bind_addr,
                p2p_bind_ip=p2p_bind_ip,
                peer_ip=proof.seed_ip,
                witnesses=witnesses,
                server_endpoint=server_endpoint,
                initial_reload=True,
                shared_root=paths.fixture_root,
            ),
        }
        seed_log = run_root / "seed.log"
        seed_process = rust_client.start_rust_client_executable(
            paths.staged_executable, seed_profile, seed_log
        )
        seed_client = RestClient(
            f"http://{lan_bind_addr}:{seed_spec.rest_port}/api/v1", API_KEY
        )
        wait_for_rest(seed_client, seed_process, args.rest_ready_timeout_seconds)
        seed_base_url = f"http://{lan_bind_addr}:{seed_spec.rest_port}"
        rust_local_ed2k.request_json(
            seed_base_url, "POST", "/api/v1/kad/operations/start", API_KEY, {}
        )

        if observe_seconds:
            proof.advertise_index(
                seed_profile / rust_metadata.RUST_PROFILE_METADATA_FILE,
                seed_spec.udp_port, seed_spec.tcp_port,
            )
        target_launched = time.monotonic()
        target_log = run_root / "target.log"
        target_process = rust_client.start_rust_client_executable(
            paths.staged_executable, target_profile, target_log
        )
        target_client = RestClient(
            f"http://{lan_bind_addr}:{target_spec.rest_port}/api/v1", API_KEY
        )
        wait_for_rest(target_client, target_process, args.rest_ready_timeout_seconds)
        target_base_url = f"http://{lan_bind_addr}:{target_spec.rest_port}"
        rust_local_ed2k.request_json(
            target_base_url, "POST", "/api/v1/kad/operations/start", API_KEY, {}
        )
        rust_local_ed2k.request_json(
            target_base_url,
            "POST",
            "/api/v1/kad/operations/bootstrap",
            API_KEY,
            {"address": proof.seed_ip, "port": seed_spec.udp_port},
        )
        rust_local_ed2k.request_json(
            seed_base_url,
            "POST",
            "/api/v1/kad/operations/bootstrap",
            API_KEY,
            {"address": p2p_bind_ip, "port": target_spec.udp_port},
        )

        deadline = started + args.timeout_seconds
        final_observation: dict[str, object] | None = None
        while time.monotonic() < deadline:
            if seed_process.poll() is not None or target_process.poll() is not None:
                raise RuntimeError(
                    "a Rust LAN startup peer exited before overlap evidence completed"
                )
            observation = _lan_startup_observation(
                target_client=target_client,
                target_base_url=target_base_url,
                seed_base_url=seed_base_url,
                admin_base_url=server.admin_base_url,
                target_nick=target_spec.nick,
            )
            acceptance = lan_startup_overlap_acceptance(
                observation, expected_file_count=PRODUCTION_SPEC.file_count
            )
            checks = acceptance["checks"]
            if not proof.armed.is_set() and checks["targetKadConnected"] and checks["seedKadConnected"]:
                proof.armed.set()
                rust_local_ed2k.request_json(
                    target_base_url, "POST", "/api/v1/kad/operations/recheck-firewall", API_KEY, {}
                )
            report["firewall"] = proof.evidence()
            checks["verifiedPublisherProbe"] = report["firewall"]["ok"]
            acceptance["ok"] = all(checks.values())
            observation["acceptance"] = acceptance
            observations = report["observations"]
            if isinstance(observations, list):
                observations.append(observation)
                if len(observations) > 30:
                    del observations[:-30]
            if acceptance["ok"]:
                final_observation = observation
                break
            time.sleep(args.poll_seconds)
        if final_observation is None:
            checks = report["observations"][-1]["acceptance"]["checks"] if report["observations"] else {}
            missing = ", ".join(name for name, passed in checks.items() if not passed)
            raise TimeoutError(
                "LAN startup did not prove eD2K/Kad publication before the initial scan settled"
                f" (missing at last sample: {missing or 'no observation'})"
            )
        report["overlapEvidence"] = final_observation
        report["acceptance"] = final_observation["acceptance"]
        if observe_seconds:
            witness = report["kadDiscovery"] = {}
            sampler = ProcessSampler(target_process, interval_seconds=5.0)
            monitor = RestClient(target_client.base_url, API_KEY)

            def fetch_status() -> dict:
                if seed_process.poll() is not None or target_process.poll() is not None:
                    raise RuntimeError("A controlled Kad peer exited during discovery")
                sampler.maybe_sample(force=True)
                return monitor.request("GET", "/status", timeout_seconds=STATUS_LATENCY_LIMIT_SECONDS)

            def checkpoint() -> None:
                witness["storeReferrals"] = sum(peer.store_referrals_sent for peer in proof.reporters)
                witness["firewallRenewals"] = proof.renewal_evidence()
                witness["targetProcess"] = sampler.summary()
                witness["foregroundRest"] = {**rest_summary([monitor]), **_get_latency_summary([monitor])}
                write_json(report_path, report)

            try:
                discovery.observe(
                    seconds=observe_seconds, seed=sample_seed, root=paths.fixture_root,
                    target_db=target_profile / rust_metadata.RUST_PROFILE_METADATA_FILE,
                    seed_db=seed_profile / rust_metadata.RUST_PROFILE_METADATA_FILE,
                    address=p2p_bind_ip, seed_ip=proof.seed_ip, reader_ip=proof.reader_ip,
                    target_spec=target_spec, seed_spec=seed_spec,
                    launched=target_launched, report=witness,
                    fetch_status=fetch_status, checkpoint=checkpoint,
                )
                if sampler.summary()["sampleCount"] < 2:
                    raise RuntimeError("Kad observation needs target CPU and memory samples")
                witness["continuity"] = discovery.publication_continuity(
                    witness["samples"], proof.renewal_evidence(),
                )
                if not witness["continuity"]["ok"]:
                    raise RuntimeError("Kad observation did not sustain LowID publication and UDP verification")
            finally:
                checkpoint()
        report["elapsedSeconds"] = round(time.monotonic() - started, 3)
        report["status"] = "passed"
    except Exception as exc:
        report["status"] = "failed"
        report["error"] = {"type": type(exc).__name__, "message": str(exc)}
        raise
    finally:
        with owned:
            owned.callback(ed2k_harness.stop_process, server_process)
            report["shutdown"] = {
                "target": stop_daemon(target_process, target_client),
                "seed": stop_daemon(seed_process, seed_client),
            }
        if report.get("status") == "passed" and "kadDiscovery" in report:
            witness = report["kadDiscovery"]
            witness["routingFixtureSources"] = proof.stopped_source_summary()
            if graceful_shutdowns(report["shutdown"], ("target", "seed")):
                witness["completedPublicationWindows"] = discovery.completed_publication_windows(
                    target_profile / "logs", witness,
                )
        report["finishedAtUtc"] = utc_now()
        write_json(report_path, report)
    return report_path, report


def offerfiles_scale_samples(
    client: RestClient, expected_records: int, *, settled: bool = False,
) -> list[dict]:
    """Select fixed catalog positions before startup verification changes the shared view."""
    # This isolated profile has only the accepted fixture. At startup the
    # shared projection can still be just the first verified hash cohort.
    view = "shared" if settled else "allKnown"

    def fetch(path: str) -> dict:
        page = client.request("GET", path)
        if page["meta"].get("total") != expected_records:
            raise RuntimeError(f"Unexpected {view} total for independent OFFERFILES samples")
        return page

    boundary = OFFERFILES_SCALE_BATCH_MAX
    rows = rust_rest_contract.iter_library_files(
        fetch, view=view, count_total=True, sort="displayName", limit=boundary,
    )
    positions = {1, boundary, boundary + 1}
    samples = [
        {"libraryPosition": position, "hash": row["hash"], "sizeBytes": row["sizeBytes"]}
        for position, row in enumerate(islice(rows, boundary + 1), start=1)
        if position in positions
    ]
    last = next(rust_rest_contract.iter_library_files(
        fetch, view=view, count_total=True, sort="displayName", order="desc", limit=1,
    ), None)
    if last is None or len(samples) != len(positions):
        raise RuntimeError("Missing library rows for independent OFFERFILES samples")
    samples.append({"libraryPosition": expected_records, "hash": last["hash"], "sizeBytes": last["sizeBytes"]})
    if len({row["hash"] for row in samples}) != len(samples):
        raise RuntimeError("Independent OFFERFILES samples must have distinct hashes")
    return samples


def verify_offerfiles_scale_positions(samples: list[dict], settled: list[dict]) -> None:
    """Require identical size and hash at all four positions after every share is visible."""
    selected = [{key: row[key] for key in ("libraryPosition", "hash", "sizeBytes")} for row in samples]
    if selected != settled:
        raise RuntimeError("Final shared library positions differ from the retained OFFERFILES samples")


def observe_offerfiles_scale_samples(
    samples: list[dict], observer: ed2k_file_observer.Ed2kFileObserver, *,
    started: float, published: int, final: bool,
) -> None:
    """Record sampled upper bounds from process launch and recheck every hash at rest."""
    for sample in samples:
        if not final and "firstIndexedSeconds" in sample:
            continue
        observed = observer.observe(sample["hash"], sample["sizeBytes"])
        sample.update(
            indexed=observed["indexed"],
            sources=observed["sources"],
            searchSources=observed["search_sources"],
            observerIdKind=observed["observer_login"]["id_kind"],
            publisherReference=(observed["search_source"] or {}).get("kind"),
            attempts=sample.get("attempts", 0) + 1,
        )
        if observed["indexed"] is True and "firstIndexedSeconds" not in sample:
            sample["firstIndexedSeconds"] = round(time.monotonic() - started, 3)
            sample["publishedAtPoll"] = published


def _offerfiles_scale_policy_acceptance(
    server_status: dict[str, object], *, expected_files: int
) -> dict[str, object]:
    data = server_status.get("data")
    if not isinstance(data, dict):
        data = {}
    checks = {
        "enabled": data.get("offerfiles_v1") is True,
        "valid": data.get("offerfiles_v1_error") is None,
        "softLimit": data.get("soft_limit_files") == expected_files,
        "hardLimitAboveBatch": int(data.get("hard_limit_files") or 0)
        > OFFERFILES_SCALE_BATCH_MAX,
        "policyReported": bool(str(data.get("offerfiles_v1_policy") or "")),
    }
    return {"ok": all(checks.values()), "checks": checks}


def _configure_offerfiles_scale_profile(
    *,
    paths: HarnessPaths,
    profile_dir: Path,
    lan_bind_addr: str,
    p2p_bind_ip: str,
    rest_port: int,
    ed2k_port: int,
    kad_port: int,
    server_endpoint: str,
    client_nick: str,
) -> None:
    rust_client.write_rust_profile(
        profile_dir,
        rust_repo=paths.rust_repo,
        rest_addr=lan_bind_addr,
        rest_port=rest_port,
        api_key=API_KEY,
        server_endpoint=server_endpoint,
        local_only_discovery=True,
        replace_servers=True,
        settings={
            'storage.incomingDirectory': str(profile_dir / 'incoming'),
            'network.autoConnect': True,
            'network.kadEnabled': False,
            'network.p2p.bindIp': p2p_bind_ip,
            'network.p2p.tcpPort': ed2k_port,
            'network.nickname': client_nick,
            'network.p2p.udpPort': kad_port,
            'network.nat.enabled': False,
            'sharing.scanOnStartup': False,
            'network.connections.connectTimeoutSeconds': 10,
            'network.servers.reconnectIntervalSeconds': 60,
        },
    )
    rust_metadata.edit_app_settings(
        paths.rust_repo, profile_dir / rust_metadata.RUST_PROFILE_METADATA_FILE,
        {"network.autoConnect": True, "network.ed2kEnabled": True, "network.kadEnabled": False},
    )


def _wait_for_offerfiles_batches(
    *,
    admin_base_url: str,
    process: subprocess.Popen[str],
    sampler: ProcessSampler,
    before: dict[str, int],
    minimum_batches: int,
    timeout_seconds: float,
    poll_seconds: float,
) -> dict[str, object]:
    started = time.monotonic()
    deadline = started + timeout_seconds
    observations: list[dict[str, object]] = []
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise RuntimeError(
                f"emulebb-rust exited during OFFERFILES cancellation epoch with code {process.returncode}"
            )
        sampler.maybe_sample()
        status = read_offerfiles_server_stats(admin_base_url)
        counters = offer_v1_counters(status)
        delta = offer_v1_counter_delta(before, counters)
        observations.append(
            {
                "elapsedSeconds": round(time.monotonic() - started, 3),
                "counters": counters,
                "delta": delta,
            }
        )
        if delta.get("batches", 0) >= minimum_batches:
            sampler.maybe_sample(force=True)
            return {
                "elapsedSeconds": round(time.monotonic() - started, 3),
                "counters": counters,
                "delta": delta,
                "process": sampler.summary(),
                "observations": observations[-30:],
            }
        time.sleep(poll_seconds)
    raise TimeoutError(
        f"OFFERFILES cancellation epoch did not reach {minimum_batches} batches"
    )


def _wait_for_offerfiles_completion(
    *,
    admin_base_url: str,
    control: ed2k_harness.Ed2kServerControl,
    client_nick: str,
    client: RestClient,
    process: subprocess.Popen[str],
    sampler: ProcessSampler,
    before: dict[str, int],
    expected_records: int,
    observer: ed2k_file_observer.Ed2kFileObserver,
    launched: float,
    timeout_seconds: float,
    poll_seconds: float,
) -> dict[str, object]:
    started = time.monotonic()
    deadline = started + timeout_seconds
    first_batch_at: float | None = None
    samples = offerfiles_scale_samples(client, expected_records)
    next_sample = 1
    sample_interval = max(1, expected_records // 10)
    observations: list[dict[str, object]] = []
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise RuntimeError(
                f"emulebb-rust exited during OFFERFILES completion epoch with code {process.returncode}"
            )
        sampler.maybe_sample()
        server_status = read_offerfiles_server_stats(admin_base_url)
        counters = offer_v1_counters(server_status)
        delta = offer_v1_counter_delta(before, counters)
        now = time.monotonic()
        if first_batch_at is None and delta.get("batches", 0) > 0:
            first_batch_at = now
        observations.append(
            {
                "elapsedSeconds": round(now - started, 3),
                "counters": counters,
                "delta": delta,
            }
        )
        # A bounded number of independent lookups during publication. The
        # server's priority order need not match the REST display-name order.
        published = delta.get("records", 0)
        if next_sample <= published < expected_records:
            observe_offerfiles_scale_samples(
                samples, observer, started=launched, published=published, final=False,
            )
            next_sample = (published // sample_interval + 1) * sample_interval
        if delta.get("records", 0) >= expected_records:
            status = client.request(
                "GET", "/status", timeout_seconds=STATUS_LATENCY_LIMIT_SECONDS
            )
            diagnostics = client.request(
                "GET", "/diagnostics", timeout_seconds=STATUS_LATENCY_LIMIT_SECONDS
            )
            client_evidence = offerfiles_client_evidence(status, diagnostics)
            if not (
                client_evidence.get("publishedEntries") == expected_records
                and client_evidence.get("pendingEntries") == 0
                and client_evidence.get("sessionPumpActive") is False
            ):
                time.sleep(poll_seconds)
                continue
            server_client = control.wait_for_client_shared_files(
                client_nick,
                expected_records,
                min(30.0, max(1.0, deadline - time.monotonic())),
            )
            client_evidence["serverSharedFiles"] = server_client.get("shared_files")
            verify_offerfiles_scale_positions(
                samples, offerfiles_scale_samples(client, expected_records, settled=True),
            )
            observe_offerfiles_scale_samples(
                samples, observer, started=launched, published=published, final=True,
            )
            sampler.maybe_sample(force=True)
            return {
                "elapsedSeconds": round(
                    now - (first_batch_at if first_batch_at is not None else started), 3
                ),
                "counters": counters,
                "delta": delta,
                "clientEvidence": client_evidence,
                "process": sampler.summary(),
                "verifiedReaderPositions": True,
                "readerSamples": samples,
                "reader": samples[2],  # Preserve the original second-page evidence.
                "observations": observations[-30:],
            }
        time.sleep(poll_seconds)
    raise TimeoutError(
        f"OFFERFILES completion epoch did not publish {expected_records} records"
    )


def run_offerfiles_scale_campaign(
    paths: HarnessPaths, args: argparse.Namespace
) -> tuple[Path, dict[str, object]]:
    """Prove 100k negotiated publication pacing, cancellation, reconnect, and memory."""

    manifest = load_prepared_manifest(paths)
    if manifest.get("contentGeneration") == "mutation-v2":
        restore_fixture_baseline(paths.fixture_root)
        update_fixture_generation(paths, "base-v2")
    elif manifest.get("contentGeneration") != "base-v2":
        raise RuntimeError(
            "fixture content generation is unknown; rerun prepare after cleanup"
        )
    validation = validate_fixture(paths.fixture_root)
    if not validation["ok"]:
        raise RuntimeError(f"fixture failed pre-run validation: {validation}")
    if paths.staged_executable is None or not paths.staged_executable.is_file():
        raise RuntimeError(
            f"staged emulebb-rust executable is missing: {paths.staged_executable}"
        )
    inventory = physical_disk_inventory()
    target_disk_row = target_disk(paths, inventory)
    assert_ssd_target(target_disk_row, allow_non_ssd=args.allow_non_ssd)

    lan_bind_addr = _lan_transfer_harness().rest_smoke.require_lan_bind_addr(args.lan_bind_addr)
    ports = _lan_transfer_harness().choose_distinct_ports(lan_bind_addr)
    client_nick = "rust-offerfiles-scale"
    if args.resume_run_id:
        run_id = args.resume_run_id
        run_root, profile_dir, report_path, report = load_offerfiles_scale_resume(
            paths, run_id
        )
    else:
        run_id = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + f"-{os.getpid()}"
        run_root = paths.runs_root / f"offerfiles-scale-{run_id}"
        if storage.is_directory(run_root):
            raise RuntimeError("generated OFFERFILES scale run directory already exists")
        storage.make_directories(run_root)
        profile_dir = run_root / "profile"
        report_path = paths.reports_root / f"rust-offerfiles-scale-{run_id}.json"
        report = {
            "schema": OFFERFILES_SCALE_REPORT_SCHEMA,
            "status": "running",
            "runId": run_id,
            "startedAtUtc": utc_now(),
            "networkClass": "lan-only",
            "fixture": {
                "fingerprint": path_fingerprint(paths.fixture_root),
                "fileCount": validation["fileCount"],
                "totalBytes": validation["totalBytes"],
                "longPathFileCount": validation["longPathFileCount"],
            },
            "paths": {
                "runFingerprint": path_fingerprint(run_root),
                "outputRootFingerprint": path_fingerprint(paths.output_root),
            },
        }
    process: subprocess.Popen[str] | None = None
    client: RestClient | None = None
    server_process: subprocess.Popen | None = None
    overall_started = time.monotonic()
    deadline = overall_started + args.timeout_seconds

    def remaining_seconds() -> float:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError(
                f"campaign exceeded the {args.timeout_seconds:.0f}s overall timeout"
            )
        return remaining

    try:
        server_repo = Path(args.ed2k_server_repo).resolve() if args.ed2k_server_repo else None
        if server_repo is not None and not (server_repo / "Cargo.toml").is_file():
            raise RuntimeError(f"Rust ed2k-server repo is missing Cargo.toml: {server_repo}")
        server = ed2k_harness.launch_ed2k_server(
            workspace_root=paths.workspace_root,
            server_dir=run_root / "ed2k-server",
            ed2k_port=ports["ed2k_tcp"],
            admin_port=ports["ed2k_admin"],
            token=API_KEY,
            admin_address=lan_bind_addr,
            ed2k_address=lan_bind_addr,
            repo_override=str(server_repo) if server_repo is not None else None,
            exe_override=args.ed2k_server_exe,
            offerfiles_v1=True,
            soft_limit_files=PRODUCTION_SPEC.file_count,
            hard_limit_files=200_000,
        )
        server_process = server.process
        server_endpoint = launched_server_endpoint(server)
        p2p_bind_ip = launched_client_bind_address(server)
        control = ed2k_harness.ed2k_server_control(server.admin_base_url, API_KEY)
        initial_server_status = read_offerfiles_server_stats(server.admin_base_url)
        report["server"] = {
            "health": server.health,
            "build": server.build,
            "policy": _offerfiles_scale_policy_acceptance(
                initial_server_status, expected_files=PRODUCTION_SPEC.file_count
            ),
        }
        if not report["server"]["policy"]["ok"]:
            raise RuntimeError("local Rust server did not expose the required v1 scale policy")

        if not args.resume_run_id:
            process, client, sampler = start_daemon(
                paths, profile_dir, run_root / "offline-scan.log", choose_loopback_port()
            )
            client.request(
                "POST", "/library/roots",
                {"path": str(paths.fixture_root) + os.sep, "watchEnabled": False},
            )
            offline_scan = wait_for_reload(
                label="offerfilesOfflineScan",
                client=client,
                process=process,
                sampler=sampler,
                disk_counter_key=target_disk_row.get("counterKey"),
                expected_scanned=PRODUCTION_SPEC.file_count,
                timeout_seconds=remaining_seconds(),
                poll_seconds=args.poll_seconds,
            )
            offline_scan["acceptance"] = phase_acceptance(
                offline_scan,
                {
                    "sharedFilesTotal": PRODUCTION_SPEC.file_count,
                    "scannedCount": PRODUCTION_SPEC.file_count,
                    "plannedHashCount": PRODUCTION_SPEC.file_count,
                    "hashedCount": PRODUCTION_SPEC.file_count,
                    "reusedCount": 0,
                    "plannedReadBytes": PRODUCTION_SPEC.total_bytes,
                    "diskCount": 1,
                    "newCount": PRODUCTION_SPEC.file_count,
                },
            )
            report["offlineScan"] = offline_scan
            report["offlineShutdown"] = stop_daemon(process, client)
            if report["offlineShutdown"].get("method") != "rest":
                raise RuntimeError("offline scan process did not stop through REST")
            process = None
            client = None

        _configure_offerfiles_scale_profile(
            paths=paths,
            profile_dir=profile_dir,
            lan_bind_addr=lan_bind_addr,
            p2p_bind_ip=p2p_bind_ip,
            rest_port=ports["client1_rest"],
            ed2k_port=ports["client1_tcp"],
            kad_port=ports["client1_udp"],
            server_endpoint=server_endpoint,
            client_nick=client_nick,
        )
        process_env = dict(os.environ)
        process_env["RUST_LOG"] = process_env.get("RUST_LOG", "info") + ",emulebb_ed2k::ed2k_server::startup=debug"
        cancellation_before = offer_v1_counters(initial_server_status)
        process, client, sampler = start_configured_daemon(
            paths,
            profile_dir,
            run_root / "cancel-epoch.log",
            rest_address=lan_bind_addr,
            rest_port=ports["client1_rest"],
            process_env=process_env,
        )
        cancellation_progress = _wait_for_offerfiles_batches(
            admin_base_url=server.admin_base_url,
            process=process,
            sampler=sampler,
            before=cancellation_before,
            minimum_batches=args.cancel_after_batches,
            timeout_seconds=min(120.0, remaining_seconds()),
            poll_seconds=args.poll_seconds,
        )
        cancellation_shutdown = stop_daemon(process, client)
        process = None
        client = None
        control.wait_for_client_absent(client_nick, min(30.0, remaining_seconds()))
        after_shutdown_status = read_offerfiles_server_stats(server.admin_base_url)
        after_shutdown = offer_v1_counters(after_shutdown_status)
        time.sleep(args.settle_seconds)
        after_settle_status = read_offerfiles_server_stats(server.admin_base_url)
        after_settle = offer_v1_counters(after_settle_status)
        cancellation_acceptance = offerfiles_scale_cancellation_acceptance(
            before=cancellation_before,
            after_shutdown=after_shutdown,
            after_settle=after_settle,
            shutdown=cancellation_shutdown,
            client_absent=True,
        )
        report["cancellationEpoch"] = {
            "progress": cancellation_progress,
            "shutdown": cancellation_shutdown,
            "afterShutdown": after_shutdown,
            "afterSettle": after_settle,
            "acceptance": cancellation_acceptance,
        }
        if not cancellation_acceptance["ok"]:
            raise RuntimeError("OFFERFILES cancellation epoch failed acceptance")

        completion_before = after_settle
        launched = time.monotonic()
        process, client, sampler = start_configured_daemon(
            paths,
            profile_dir,
            run_root / "completion-epoch.log",
            rest_address=lan_bind_addr,
            rest_port=ports["client1_rest"],
            process_env=process_env,
        )
        completion = _wait_for_offerfiles_completion(
            admin_base_url=server.admin_base_url,
            control=control,
            client_nick=client_nick,
            client=client,
            process=process,
            sampler=sampler,
            before=completion_before,
            expected_records=PRODUCTION_SPEC.file_count,
            observer=ed2k_file_observer.Ed2kFileObserver(server.ed2k_host, server.ed2k_port),
            launched=launched,
            timeout_seconds=remaining_seconds(),
            poll_seconds=args.poll_seconds,
        )
        completion_acceptance = offerfiles_scale_completion_acceptance(
            before=completion_before,
            after=completion["counters"],
            elapsed_seconds=float(completion["elapsedSeconds"]),
            client_evidence=completion["clientEvidence"],
            process_summary=completion["process"],
        )
        completion["acceptance"] = completion_acceptance
        report["completionEpoch"] = completion
        if not completion_acceptance["ok"]:
            raise RuntimeError("OFFERFILES completion epoch failed acceptance")
        samples = completion["readerSamples"]
        if not all(sample["indexed"] is True for sample in samples):
            raise RuntimeError("Independent reader did not find every OFFERFILES sample")
        times = [sample["firstIndexedSeconds"] for sample in samples]
        completion["firstDiscoverableSampleSeconds"] = min(times)
        completion["lastDiscoverableSampleSeconds"] = max(times)
        completion_shutdown = stop_daemon(process, client)
        process = None
        client = None
        control.wait_for_client_absent(client_nick, min(30.0, remaining_seconds()))
        report["completionShutdown"] = completion_shutdown
        if completion_shutdown.get("method") != "rest":
            raise RuntimeError("OFFERFILES completion process did not stop through REST")
        report["elapsedSeconds"] = round(time.monotonic() - overall_started, 3)
        report["status"] = "passed"
    except Exception as exc:
        report["status"] = "failed"
        report["error"] = {"type": type(exc).__name__, "message": str(exc)}
        raise
    finally:
        report["finalShutdown"] = stop_daemon(process, client)
        ed2k_harness.stop_process(server_process)
        report["finishedAtUtc"] = utc_now()
        write_json(report_path, report)
    return report_path, report


def phase_acceptance(
    phase: dict[str, object], expected: dict[str, int]
) -> dict[str, object]:
    progress = phase.get("progress") if isinstance(phase.get("progress"), dict) else {}
    checks = {
        "sharedFilesTotal": phase.get("sharedFilesTotal")
        == expected["sharedFilesTotal"],
        "scannedCount": progress.get("scannedCount") == expected["scannedCount"],
        "plannedHashCount": progress.get("plannedHashCount")
        == expected["plannedHashCount"],
        "hashedCount": progress.get("hashedCount") == expected["hashedCount"],
        "failedHashCount": progress.get("failedHashCount") == 0,
        "statFailedCount": progress.get("statFailedCount") == 0,
        "skippedFailedCount": progress.get("skippedFailedCount") == 0,
        "skippedIntakeCount": progress.get("skippedIntakeCount") == 0,
        "reusedCount": progress.get("reusedCount") == expected["reusedCount"],
        "plannedReadBytes": progress.get("plannedReadBytes")
        == expected["plannedReadBytes"],
        "completedReadBytes": progress.get("completedReadBytes")
        == expected["plannedReadBytes"],
        "diskCount": progress.get("diskCount") == expected["diskCount"],
        "serializedPerDisk": int(phase.get("maxPerDiskActiveCount") or 0) <= 1,
        "serializedSingleDisk": expected["diskCount"] != 1
        or int(phase.get("maxActiveHashCount") or 0) <= 1,
    }
    if "changedCount" in expected:
        checks["changedCount"] = (
            progress.get("changedCount") == expected["changedCount"]
        )
    if "newCount" in expected:
        checks["newCount"] = progress.get("newCount") == expected["newCount"]
    return {"ok": all(checks.values()), "checks": checks}


@dataclass
class WarmReloadProbe:
    """Bound foreground traffic to one page per active phase of the extra reload."""

    client: RestClient
    sampler: ProcessSampler
    reads: dict[str, dict] = field(default_factory=dict)

    @staticmethod
    def active_phase(progress: dict[str, object]) -> str | None:
        phase = progress.get("phase")
        if (progress.get("running") is True and progress.get("pending") is False
                and phase in ("scanning", "planning", "hashing", "rebuilding")):
            return phase
        return None

    def __call__(self, progress: dict[str, object]) -> None:
        phase = self.active_phase(progress)
        if phase is None or phase in self.reads:
            return
        self.sampler.maybe_sample(force=True)
        started = time.monotonic()
        shared = self.client.request(
            "GET", LIBRARY_FILES_PROBE_PATH, timeout_seconds=STATUS_LATENCY_LIMIT_SECONDS
        )
        elapsed = time.monotonic() - started
        after = compact_progress(self.client.request(
            "GET", "/library/scan", timeout_seconds=STATUS_LATENCY_LIMIT_SECONDS
        ))
        self.sampler.maybe_sample(force=True)
        if type(shared["meta"]["total"]) is not int:
            raise RuntimeError("invalid foreground share count")
        self.reads[phase] = {
            "elapsedSeconds": round(elapsed, 6),
            "sharedFilesTotal": shared["meta"]["total"],
            "activeBeforeAndAfter": self.active_phase(after) is not None,
        }


def warm_reuse_checks(phase: dict, expected_files: int) -> dict[str, bool]:
    """An unchanged payload count alone cannot establish reuse of the catalog."""
    execution = phase["progress"].get("reloadExecution", {})
    process = phase["process"]
    rows = phase["storage"]["rowCounts"]
    reads = phase["foregroundReads"].values()
    return {
        "explicitCatalogReuse": phase["completionSource"] == "structuredLog"
        and execution.get("catalogReused") is True,
        "boundedStaging": execution.get("inventoryStaged") is True
        and execution["stagedPayloadBytes"] > 0
        and execution["inventoryPageRows"] <= 256 and execution["inventoryPageBytes"] <= 512 * 1024,
        "unchangedFiles": all(phase["progress"].get(key) == 0 for key in (
            "changedCount", "missingFingerprintCount", "staleHashCount", "plannedHashBytes", "completedHashBytes",
        )),
        "downloadRowsPreserved": all(rows.get(k) == v for k, v in RETAINED_DOWNLOAD_EXPECTED.items()),
        "foregroundReadDuringReload": any(row["activeBeforeAndAfter"] for row in reads),
        "foregroundCountsExact": all(row["sharedFilesTotal"] == expected_files for row in reads),
        "workingSetSampled": process.get("sampleCount", 0) > 0 and (process.get("peakWorkingSetBytes") or 0) > 0,
    }


def _media_storage_matches(snapshot: dict, cohort: dict) -> bool:
    """Each distinct source counts, even when several paths share one hash."""
    counts = snapshot.get("rowCounts") or {}
    disks = cohort["perDisk"].values()
    expected = {
        "activeShareSources": sum(disk["files"] for disk in disks),
        "activeShareBytes": sum(disk["bytes"] for disk in disks),
        "invalidActiveShareIntegrity": 0, "scanFailures": 0, "downloadJobs": 0,
    }
    return all(type(counts.get(k)) is int and counts[k] == value for k, value in expected.items())


def _media_phase_checks(phase: dict, cohort: dict) -> dict[str, bool]:
    """Require positive observations of inactivity and clean progress, including on restart."""
    progress = phase.get("progress") or {}
    disks = cohort["perDisk"]
    deltas = phase.get("physicalDiskIoDeltas") or {}
    complete = isinstance(deltas, dict) and deltas.keys() == disks.keys() and all(
        isinstance(row, dict) and _media_counters_present(row) for row in deltas.values()
    )
    return {
        "settled": progress.get("running") is False and progress.get("pending") is False,
        "exactCohort": progress.get("scannedCount") == sum(disk["files"] for disk in disks.values()),
        "catalogIntact": _media_storage_matches(phase.get("storage") or {}, cohort),
        "diskCountersAvailable": complete,
        "workersAccountedFor": phase.get("diskActivityConsistent") is True,
        "noFailures": all(type(progress.get(k)) is int and progress[k] == 0 for k in (
            "failedHashCount", "statFailedCount", "skippedFailedCount", "skippedIntakeCount"
        )),
    }


def media_initial_acceptance(phase: dict, *, cohort: dict) -> dict[str, object]:
    progress = phase.get("progress") or {}
    disk_count = len(cohort["perDisk"])
    planned = progress.get("plannedHashCount")
    peak = phase.get("maxActiveHashCount")
    shared = phase.get("sharedFilesTotal")
    checks = _media_phase_checks(phase, cohort)
    checks.update(
        hashPlanCompleted=type(planned) is int and planned > 0 and progress.get("hashedCount") == planned,
        physicalDiskCount=progress.get("diskCount") == disk_count,
        crossDiskConcurrency=type(peak) is int and 2 <= peak <= disk_count,
        serializedPerDisk=phase.get("maxPerDiskActiveCount") == 1,
        physicalReadsObserved=checks["diskCountersAvailable"] and all(
            row["read_count"] > 0 and row["read_bytes"] > 0 for row in phase["physicalDiskIoDeltas"].values()
        ),
        catalogNonEmpty=type(shared) is int and 0 < shared <= sum(row["files"] for row in cohort["perDisk"].values()),
    )
    return {"ok": all(checks.values()), "checks": checks}


def media_no_change_acceptance(phase: dict, *, initial: dict, cohort: dict) -> dict[str, object]:
    progress = phase.get("progress") or {}
    checks = _media_phase_checks(phase, cohort)
    checks.update(
        catalogStable=phase.get("sharedFilesTotal") == initial.get("sharedFilesTotal"),
        allReused=progress.get("reusedCount") == progress.get("scannedCount"),
        noActivity=phase.get("maxActiveHashCount") == phase.get("maxPerDiskActiveCount") == 0,
        noPayloadWork=all(type(progress.get(k)) is int and progress[k] == 0 for k in (
            "plannedHashCount", "hashedCount", "plannedReadBytes", "completedReadBytes", "diskCount"
        )),
    )
    return {"ok": all(checks.values()), "checks": checks}


def graceful_shutdowns(report: dict[str, object], phases: tuple[str, ...]) -> bool:
    """Require a graceful zero exit for every expected process lifetime."""
    for phase in phases:
        result = report.get(phase)
        if (not isinstance(result, dict) or result.get("method") != "rest"
                or type(result.get("exitCode")) is not int or result["exitCode"] != 0):
            return False
    return True


def rest_summary(clients: list[RestClient]) -> dict[str, object]:
    samples = [sample for client in clients for sample in client.samples]
    errors = [error for client in clients for error in client.errors]
    latencies = [float(sample["latencySeconds"]) for sample in samples]
    status_latencies = [
        float(sample["latencySeconds"])
        for sample in samples
        if sample.get("method") == "GET" and sample.get("path") == "/library/scan"
    ]
    return {
        "requestCount": len(samples),
        "errorCount": len(errors),
        "errors": errors,
        "maxLatencySeconds": max(latencies, default=0.0),
        "maxStatusLatencySeconds": max(status_latencies, default=0.0),
        "statusLatencyLimitSeconds": STATUS_LATENCY_LIMIT_SECONDS,
    }


def _get_latency_summary(clients: list[RestClient]) -> dict[str, int | float | None]:
    """Report the nearest-rank p95 of recorded GET attempts across receivers."""
    samples = sorted(float(row["latencySeconds"]) for client in clients for row in client.samples
                     if row["method"] == "GET")
    return {"getCount": len(samples),
            "getP95Seconds": samples[math.ceil(len(samples) * 0.95) - 1] if samples else None}


def _normalized_path_key(path: str | Path) -> str:
    logical = storage.logical_path(path)
    normalized = os.path.normpath(os.path.abspath(os.fspath(logical)))
    return os.path.normcase(normalized)


def _watcher_loss_revision(profile_dir: Path, root_id: str) -> int:
    """Read one subscribed root's durable loss watermark for explicit recovery."""
    database = profile_dir / rust_metadata.RUST_PROFILE_METADATA_FILE
    with closing(sqlite3.connect(
        f"file:{database.as_posix()}?mode=ro", uri=True, timeout=5
    )) as connection:
        row = connection.execute(
            "SELECT watch_loss_revision FROM shared_directory_roots "
            "WHERE id = ? AND enabled = 1 AND deleted_at_s IS NULL", (root_id,),
        ).fetchone()
    if row is None:
        raise RuntimeError("Watcher recovery root no longer exists")
    return int(row[0])


def _watcher_database_rows(profile_dir: Path) -> dict[str, dict[str, object]]:
    """Read active watcher-probe identities without returning paths to reports."""

    database = profile_dir / rust_metadata.RUST_PROFILE_METADATA_FILE
    if not database.is_file():
        return {}
    with closing(sqlite3.connect(
        f"file:{database.as_posix()}?mode=ro", uri=True, timeout=5
    )) as connection:
        rows = connection.execute(
            f"""
            WITH active_sources AS ({ACTIVE_LOCAL_SOURCES_SQL})
            SELECT lower(hex(known_files.ed2k_hash)),
                   verified_local_content.display_name, known_files.size_bytes,
                   (verified_local_content.known_file_id IS NOT NULL),
                   (SELECT COUNT(*) FROM verified_local_md4_hashes
                    WHERE known_file_id = known_files.id) = verified_local_content.part_count,
                   (SELECT COUNT(*) FROM verified_local_aich_hashes
                    WHERE known_file_id = known_files.id) = verified_local_content.part_count,
                   CASE WHEN verified_local_content.aich_root_verified = 1 THEN length(known_files.aich_root) END,
                   local_paths.display_path,
                   length(active_sources.verified_fingerprint)
            FROM active_sources
            JOIN known_files ON known_files.id = active_sources.known_file_id
            LEFT JOIN verified_local_content
              ON verified_local_content.known_file_id = known_files.id
            JOIN local_paths ON local_paths.id = active_sources.path_id
            WHERE local_paths.display_path GLOB '*watch-probe-*.bin'
            """
        ).fetchall()
    return {
        _normalized_path_key(str(row[7])): {
            "hash": str(row[0]),
            "name": str(row[1]),
            "sizeBytes": int(row[2]),
            "completed": int(row[3]),
            "md4Acquired": int(row[4]),
            "aichAcquired": int(row[5]),
            "aichRootBytes": int(row[6] or 0),
            "sourceFingerprintBytes": int(row[8] or 0),
            "sourcePath": str(row[7]),
        }
        for row in rows
    }


def _expected_watcher_paths(
    fixture_root: Path, *, renamed: bool
) -> dict[str, dict[str, object]]:
    expected: dict[str, dict[str, object]] = {}
    for index in range(fixture.WATCHER_FILE_COUNT):
        path = fixture_root / fixture.watcher_relative_file(index, renamed=renamed)
        expected[_normalized_path_key(path)] = {
            "sizeBytes": fixture.watcher_size_for_index(index),
            "pathClass": "long"
            if index >= fixture.WATCHER_FILE_COUNT - fixture.WATCHER_LONG_PATH_COUNT
            else "normal",
        }
    return expected


def _watcher_row_evidence(
    rows: dict[str, dict[str, object]],
    expected: dict[str, dict[str, object]],
    *,
    previous_hashes: dict[str, str] | None = None,
    require_changed_hashes: bool = False,
    require_same_hashes: bool = False,
) -> tuple[dict[str, object], bool]:
    actual_keys = set(rows)
    expected_keys = set(expected)
    invalid_integrity = sum(
        1
        for key, row in rows.items()
        if key not in expected
        or row["sizeBytes"] != expected[key]["sizeBytes"]
        or row["completed"] != 1
        or row["md4Acquired"] != 1
        or row["aichAcquired"] != 1
        or row["aichRootBytes"] != 20
        or row["sourceFingerprintBytes"] == 0
    )
    normal_count = sum(
        1
        for key in actual_keys & expected_keys
        if expected[key]["pathClass"] == "normal"
    )
    long_count = sum(
        1 for key in actual_keys & expected_keys if expected[key]["pathClass"] == "long"
    )
    current_hashes = {key: str(row["hash"]) for key, row in rows.items()}
    hash_transition_ok = True
    if previous_hashes is not None:
        comparable = expected_keys & set(previous_hashes) & set(current_hashes)
        if require_changed_hashes:
            hash_transition_ok = len(comparable) == len(expected_keys) and all(
                previous_hashes[key] != current_hashes[key] for key in comparable
            )
        elif require_same_hashes:
            # Renames change path keys. Content identity is therefore compared as sets.
            hash_transition_ok = set(previous_hashes.values()) == set(
                current_hashes.values()
            )
    evidence = {
        "activeCount": len(rows),
        "normalPathCount": normal_count,
        "longPathCount": long_count,
        "totalBytes": sum(int(row["sizeBytes"]) for row in rows.values()),
        "missingPathCount": len(expected_keys - actual_keys),
        "unexpectedPathCount": len(actual_keys - expected_keys),
        "invalidIntegrityCount": invalid_integrity,
        "hashTransitionOk": hash_transition_ok,
    }
    ok = actual_keys == expected_keys and invalid_integrity == 0 and hash_transition_ok
    return evidence, ok


def _sample_watcher_rest(
    client: RestClient,
    rows: dict[str, dict[str, object]],
    expected: dict[str, dict[str, object]],
) -> dict[str, object]:
    """Verify a bounded 20+20 normal/long sample without paginating 100k rows."""

    selected: list[tuple[str, dict[str, object]]] = []
    for path_class in ("normal", "long"):
        candidates = sorted(
            (
                (key, rows[key])
                for key in set(rows) & set(expected)
                if expected[key]["pathClass"] == path_class
            ),
            key=lambda item: str(item[1]["hash"]),
        )
        selected.extend(candidates[:20])
    failures = 0
    for key, row in selected:
        data = client.request(
            "GET",
            f"/library/files/{row['hash']}",
            timeout_seconds=STATUS_LATENCY_LIMIT_SECONDS,
        )
        locations = rust_rest_contract.iter_library_locations(
            lambda path: client.request(
                "GET", path, timeout_seconds=STATUS_LATENCY_LIMIT_SECONDS
            ),
            str(row["hash"]).lower(),
        )
        matching_location = any(
            location["present"] and location["path"] is not None and _normalized_path_key(location["path"]) == key
            for location in locations
        )
        if (
            str(data.get("hash") or "").casefold() != str(row["hash"]).casefold()
            or int(data.get("sizeBytes") or -1) != int(row["sizeBytes"])
            or not matching_location
        ):
            failures += 1
    return {
        "sampleCount": len(selected),
        "failureCount": failures,
        "normalSampleCount": min(
            20, sum(1 for value in expected.values() if value["pathClass"] == "normal")
        ),
        "longSampleCount": min(
            20, sum(1 for value in expected.values() if value["pathClass"] == "long")
        ),
    }


class WatcherConvergenceError(TimeoutError):
    """A strict watcher failure carrying only sanitized phase evidence."""

    def __init__(self, phase_report: dict[str, object]) -> None:
        self.phase_report = phase_report
        reason = (
            "did not converge"
            if not phase_report["acceptance"]["checks"]["converged"]
            else "failed strict post-convergence acceptance"
        )
        super().__init__(f"{phase_report['label']} {reason}")


def run_watcher_phase(
    *,
    label: str,
    watch_root_id: str,
    action: Callable[[], dict[str, int]],
    expected_paths: dict[str, dict[str, object]],
    expected_catalog_total: int,
    client: RestClient,
    process: subprocess.Popen[str],
    sampler: ProcessSampler,
    profile_dir: Path,
    disk_counter_key: str | int | None,
    timeout_seconds: float,
    poll_seconds: float,
    previous_hashes: dict[str, str] | None = None,
    require_changed_hashes: bool = False,
    require_same_hashes: bool = False,
    spec: FixtureSpec = PRODUCTION_SPEC,
) -> tuple[dict[str, object], dict[str, str]]:
    """Prove exact live convergence with bounded, revision-proven recovery.

    Saturated native notifications may set scanRequired. Record that public
    signal and exercise the operator's scan action. Permit a second explicit
    acknowledgement only for a newer durable loss revision; never retry a
    failed scan or accept a root that still requires scanning.
    """

    started = time.monotonic()
    deadline = started + timeout_seconds
    process_start = len(sampler.samples)
    disk_before = disk_io_snapshot(disk_counter_key)
    root_path = f"/library/roots/{watch_root_id}"
    before_root = client.request("GET", root_path)
    if before_root["scanRequired"] is not False or before_root["watchEnabled"] is not True:
        raise RuntimeError("Watcher phase requires an enabled root with an acknowledged baseline")
    operation = action()
    print(f"{label}: mutation complete; checking exact content and root acknowledgement",
          file=sys.stderr, flush=True)
    scan_required_observed = False
    recovery_scans: list[dict[str, object]] = []
    observed_loss_revision: int | None = None
    recovery_failure: str | None = None
    root_scan_required = True
    final_rows: dict[str, dict[str, object]] = {}
    final_evidence, _ = _watcher_row_evidence(
        {},
        expected_paths,
        previous_hashes=previous_hashes,
        require_changed_hashes=require_changed_hashes,
        require_same_hashes=require_same_hashes,
    )
    shared_total: int | None = None
    converged = False
    class_convergence: dict[str, float | None] = {"normal": None, "long": None}
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise RuntimeError(
                f"emulebb-rust exited during {label} with code {process.returncode}"
            )
        sampler.maybe_sample()
        try:
            shared = client.request(
                "GET",
                LIBRARY_FILES_PROBE_PATH,
                timeout_seconds=STATUS_LATENCY_LIMIT_SECONDS,
            )
            shared_total = int(shared["meta"]["total"] or 0)
            rows = _watcher_database_rows(profile_dir)
            evidence, rows_ok = _watcher_row_evidence(
                rows,
                expected_paths,
                previous_hashes=previous_hashes,
                require_changed_hashes=require_changed_hashes,
                require_same_hashes=require_same_hashes,
            )
            final_rows = rows
            final_evidence = evidence
            root = client.request("GET", root_path)
            if root["watchEnabled"] is not True:
                raise RuntimeError("Watcher root was disabled during the mutation phase")
            root_scan_required = root["scanRequired"]
            if root_scan_required is True:
                scan_required_observed = True
                revision = _watcher_loss_revision(profile_dir, watch_root_id)
                observed_loss_revision = revision
                if recovery_scans and revision <= recovery_scans[-1]["observedLossRevision"]:
                    recovery_failure = "scanDidNotAcknowledgeObservedLoss"
                    break
                if len(recovery_scans) >= 2:
                    recovery_failure = "newLossAfterAcknowledgmentBudget"
                    break
                recovery = {"observedLossRevision": revision}
                recovery_scans.append(recovery)
                print(f"{label}: explicit acknowledgement {len(recovery_scans)} for loss revision {revision}",
                      file=sys.stderr, flush=True)
                recovery["scan"] = run_dynamic_reload_phase(
                        label=f"{label}ExplicitRecovery{len(recovery_scans)}",
                        action=lambda: client.request("POST", "/library/scan", {}),
                        client=client, process=process, sampler=sampler,
                        counter_keys=[] if disk_counter_key is None else [disk_counter_key],
                        timeout_seconds=max(0.0, deadline - time.monotonic()),
                        poll_seconds=poll_seconds,
                )
                continue
            for path_class in class_convergence:
                if class_convergence[path_class] is not None:
                    continue
                if expected_paths:
                    class_expected = {
                        key: value
                        for key, value in expected_paths.items()
                        if value["pathClass"] == path_class
                    }
                    class_rows = {
                        key: value
                        for key, value in rows.items()
                        if key in class_expected
                    }
                    class_previous = (
                        {
                            key: value
                            for key, value in previous_hashes.items()
                            if ("watcher-long-segment" in key) == (path_class == "long")
                        }
                        if previous_hashes is not None
                        else None
                    )
                    _, class_ok = _watcher_row_evidence(
                        class_rows,
                        class_expected,
                        previous_hashes=class_previous,
                        require_changed_hashes=require_changed_hashes,
                        require_same_hashes=require_same_hashes,
                    )
                else:
                    class_ok = not rows
                if class_ok:
                    class_convergence[path_class] = round(time.monotonic() - started, 3)
            if shared_total == expected_catalog_total and rows_ok and root_scan_required is False:
                converged = True
                break
        except sqlite3.OperationalError:
            pass
        time.sleep(poll_seconds)
    sampler.maybe_sample(force=True)
    disk_after = disk_io_snapshot(disk_counter_key)
    rest_sample = (
        _sample_watcher_rest(client, final_rows, expected_paths)
        if converged and expected_paths
        else {
            "sampleCount": 0,
            "failureCount": 0,
            "normalSampleCount": 0,
            "longSampleCount": 0,
        }
    )
    elapsed = time.monotonic() - started
    storage_snapshot = profile_storage_snapshot(profile_dir)
    acceptance_checks = {
        "converged": converged,
        "catalogTotal": shared_total == expected_catalog_total,
        "exactPaths": final_evidence["missingPathCount"] == 0
        and final_evidence["unexpectedPathCount"] == 0,
        "metadataIntegrity": final_evidence["invalidIntegrityCount"] == 0,
        "hashTransition": final_evidence["hashTransitionOk"] is True,
        "restIdentitySample": rest_sample["failureCount"] == 0,
        "rootScanAcknowledged": root_scan_required is False,
    } | storage_acceptance(
        storage_snapshot,
        expected_active=expected_catalog_total,
        expected_bytes=spec.total_bytes
        + sum(int(value["sizeBytes"]) for value in expected_paths.values()),
        expected_minimum_long=fixture.baseline_long_path_count(spec)
        + sum(1 for value in expected_paths.values() if value["pathClass"] == "long"),
    )
    report = {
        "label": label,
        "elapsedSeconds": round(elapsed, 3),
        "operation": operation,
        "sharedFilesTotal": shared_total,
        "database": final_evidence,
        "restIdentitySample": rest_sample,
        "watchRecovery": {
            "scanRequiredObserved": scan_required_observed,
            "explicitScanCount": len(recovery_scans),
            "scanRequiredAfter": root_scan_required,
            "observedLossRevision": observed_loss_revision,
            "failure": recovery_failure,
            "scans": recovery_scans,
        },
        "throughput": {
            "filesPerSecond": round(operation["fileCount"] / elapsed, 3),
            "mibPerSecond": round(operation["totalBytes"] / MIB / elapsed, 3),
        },
        "pathClassConvergenceSeconds": class_convergence,
        "process": sampler.summary(process_start),
        "physicalDiskIoDelta": counter_delta(disk_before, disk_after),
        "storage": storage_snapshot,
        "acceptance": {
            "ok": converged and all(acceptance_checks.values()),
            "checks": acceptance_checks,
        },
    }
    if not report["acceptance"]["ok"]:
        raise WatcherConvergenceError(report)
    print(f"{label}: exact content and root acknowledgement passed",
          file=sys.stderr, flush=True)
    return report, {key: str(row["hash"]) for key, row in final_rows.items()}


def watcher_log_summary(log_paths: list[Path]) -> dict[str, object]:
    marker_counts = {
        "logByteCount": 0,
        "nonEmptyLogCount": 0,
        "watcherRegistrations": 0,
        "autoShared": 0,
        "autoRemoved": 0,
        "watcherErrors": 0,
    }
    error_markers = (
        "failed to auto-share monitored file",
        "failed to auto-remove monitored file",
        "shared-directory watcher reported an error",
        "failed to create shared-directory watcher",
        "failed to watch shared directory",
    )
    finalization_markers = {
        "rootCommitStarted": "shared-directory reload committing root memberships",
        "rootCommitFinished": "shared-directory reload committed root memberships",
        "catalogRebuildStarted": "shared-directory reload rebuilding complete catalog",
        "reloadFinished": "shared-directory reload completed",
    }
    finalization_counts = dict.fromkeys(finalization_markers, 0)
    last_finalization_event = None
    for path in log_paths:
        if not path.is_file():
            continue
        byte_count = path.stat().st_size
        marker_counts["logByteCount"] += byte_count
        marker_counts["nonEmptyLogCount"] += int(byte_count > 0)
        # Keep failure reporting bounded when a long campaign has large logs.
        # Only fixed event names and counters enter the report, never log text.
        with path.open(encoding="utf-8", errors="replace") as lines:
            for line in lines:
                marker_counts["watcherRegistrations"] += int(
                    "watching shared directory for auto-pickup" in line
                )
                marker_counts["autoShared"] += int("auto-shared monitored file" in line)
                marker_counts["autoRemoved"] += int(
                    "auto-removed monitored file from shared catalog" in line
                )
                marker_counts["watcherErrors"] += int(
                    any(marker in line for marker in error_markers)
                )
                for event, marker in finalization_markers.items():
                    if marker in line:
                        finalization_counts[event] += 1
                        last_finalization_event = event
    return {**marker_counts, "reloadFinalization": {
        **finalization_counts, "lastEvent": last_finalization_event,
    }}


def copy_replay_database(paths: HarnessPaths, run_id: str, profile_dir: Path, *, source_report: Path | None = None) -> dict[str, object]:
    """Snapshot a current owned baseline without modifying the failed original."""
    if not run_id or Path(run_id).name != run_id or run_id in {".", ".."}:
        raise RuntimeError("replay run ID must be one path segment")
    source_run = (paths.runs_root / run_id).resolve(strict=True)
    if source_run.parent != paths.runs_root.resolve(strict=True):
        raise RuntimeError("replay source escaped the owned runs root")
    report_path = source_report if source_report is not None else paths.reports_root / f"rust-shared-library-io-{run_id}.json"
    report_bytes = report_path.read_bytes()
    report = json.loads(report_bytes)
    if (report.get("schema") != REPORT_SCHEMA or report.get("runId") != run_id
            or report.get("paths", {}).get("fixtureFingerprint") != path_fingerprint(paths.fixture_root)):
        raise RuntimeError("replay source identity does not match this fixture")
    phases = report.get("phases", [])
    checks = phases[0].get("acceptance", {}).get("checks", {}) if phases else {}
    if not all(checks.get(key) is True for key in (
        "databaseActiveBytes", "databaseActiveShares", "databaseHashIntegrity",
        "databaseKnownFiles", "databaseLongPathShares", "databaseScanFailures",
    )):
        raise RuntimeError("replay source has no verified complete library baseline")
    source_db = source_run / "profile" / rust_metadata.RUST_PROFILE_METADATA_FILE
    rust_metadata.require_current_profile_database(paths.rust_repo, source_db)
    storage.make_directories(profile_dir)
    target_db = profile_dir / rust_metadata.RUST_PROFILE_METADATA_FILE
    if target_db.exists():
        raise RuntimeError("replay destination database already exists")
    with closing(sqlite3.connect(source_db.resolve().as_uri() + "?mode=ro", uri=True)) as source:
        with closing(sqlite3.connect(target_db)) as target:
            source.backup(target)
    rust_metadata.require_current_profile_database(paths.rust_repo, target_db)
    rows = profile_storage_snapshot(profile_dir)["rowCounts"]
    if any(rows.get(key) != value for key, value in RETAINED_DOWNLOAD_EXPECTED.items()):
        raise RuntimeError("replay download fixture differs from the combined workload")
    return {"sourceRunId": run_id, "sourceReportSha256": hashlib.sha256(report_bytes).hexdigest()}


def container_capacity(
    library_files: int, *, larger_host: bool, persistence_policy: str | None,
) -> tuple[FixtureSpec, int, int]:
    """Resolve the fixed capacity tiers or the explicit larger-host comparison."""
    spec, memory_bytes = fixture.capacity_tier(library_files)
    if not larger_host:
        return spec, memory_bytes, 1
    if spec != PRODUCTION_SPEC or persistence_policy not in PERSISTENCE_POLICIES:
        raise ValueError("--larger-host requires 100000 library files and an explicit --persistence-policy")
    return spec, LARGER_HOST_MEMORY_BYTES, LARGER_HOST_CPUS


def verify_persistence_policy(log_path: Path, evidence: dict, *, memory_bytes: int, cpus: int) -> None:
    """Require the receiver's startup decision and its exact admitted limits."""
    marker = f"{PERSISTENCE_TRACE_TARGET}: resolved transfer persistence limits"
    with log_path.open(encoding="utf-8", errors="replace") as output:
        messages = list(islice((line.split(marker, 1)[1] for line in output if marker in line), 2))
    if len(messages) != 1:
        raise RuntimeError("Expected one receiver persistence policy startup event")
    fields = dict(field.split("=", 1) for field in shlex.split(messages[0]))
    observed = {"policy": fields.get("policy"), "source": fields.get("source")}
    for field, key in (("memory_bytes", "memoryBytes"), ("effective_cpus", "effectiveCpus"),
                       ("transient_bytes", "transientBytes"), ("work_units", "workUnits")):
        value = fields.get(field)
        observed[key] = None if value in (None, "None") else int(value)
    evidence["observed"] = observed

    policy = evidence["requested"]
    fixed = policy == "fixed"
    transient_bytes = 8 * 1024 ** 2 if fixed else memory_bytes // 64
    work_cap = {"fixed": 4, "scaled-bytes": 4, "candidate-eight": 8, "adaptive": 12}[policy]
    expected = {
        "policy": policy,
        "source": "fixed" if fixed else "linux_cgroup_and_process",
        "memoryBytes": None if fixed else memory_bytes,
        "effectiveCpus": None if fixed else cpus,
        "transientBytes": transient_bytes,
        "workUnits": min(work_cap, 3 + cpus, transient_bytes // (2 * 1024 ** 2)),
    }
    evidence["verified"] = observed == expected
    if not evidence["verified"]:
        raise RuntimeError("Receiver persistence policy startup evidence differs from the required limits or source")


def receiver_persistence_usage(log_path: Path, shutdown_offset: int, limits: dict) -> dict:
    """Read the receiver's final registry report without retaining raw log fields."""
    with log_path.open("rb") as output:
        output.seek(shutdown_offset)
        tail = output.read(PERSISTENCE_SHUTDOWN_LOG_MAX_BYTES + 1)
    if len(tail) > PERSISTENCE_SHUTDOWN_LOG_MAX_BYTES:
        raise RuntimeError("Receiver persistence shutdown evidence exceeded its read budget")

    usage_fields = ("charged_bytes", "occupied_workers", "peak_charged_bytes", "peak_occupied_workers")
    refusal_causes = {
        "admission": {"worker_limit", "transient_bytes", "resident_workers", "filesystem_workers", "filesystem_bytes"},
        "publication": {"transient_bytes"},
        "upload_read": {"memory_pressure", "durable_work_waiting", "request_limit", "transient_bytes", "upload_bytes"},
    }

    def counter(value: str) -> int:
        if not (1 <= len(value) <= 20 and value.isascii() and value.isdecimal()):
            raise ValueError("invalid persistence counter")
        return int(value)

    usage = None
    refusals = {}
    target_marker = (" " + PERSISTENCE_TRACE_TARGET + ": ").encode("ascii")
    for line in tail.splitlines(keepends=True):
        _, _, message = line.partition(target_marker)
        if message.startswith(b"transfer persistence usage"):
            event, suffix = "usage", message[len(b"transfer persistence usage"):]
        elif message.startswith(b"transfer persistence refusals"):
            event, suffix = "refusal", message[len(b"transfer persistence refusals"):]
        else:
            continue
        try:
            if not suffix.startswith(b" ") or not line.endswith(b"\n"):
                raise ValueError("unfinished persistence record")
            parts = shlex.split(suffix.decode("ascii"))
            fields = dict(part.split("=", 1) for part in parts)
            if len(parts) != len(fields):
                raise ValueError("duplicate persistence field")
            if event == "usage":
                if usage is not None or fields.keys() != set(usage_fields):
                    raise ValueError("ambiguous persistence usage")
                usage = tuple(counter(fields[name]) for name in usage_fields)
            else:
                if usage is None or fields.keys() != {"stage", "cause", "count"}:
                    raise ValueError("invalid persistence refusal")
                category = (fields["stage"], fields["cause"])
                count = counter(fields["count"])
                if count == 0 or category in refusals or category[1] not in refusal_causes.get(category[0], ()):
                    raise ValueError("invalid persistence refusal category")
                refusals[category] = count
        except (UnicodeError, ValueError):
            raise RuntimeError("Invalid receiver persistence shutdown evidence") from None

    if usage is None:
        raise RuntimeError("Receiver persistence usage is missing from shutdown evidence")
    charged, workers, peak_charged, peak_workers = usage
    if not (charged <= peak_charged <= limits["transientBytes"] and workers <= peak_workers <= limits["workUnits"]):
        raise RuntimeError("Receiver persistence usage exceeds verified limits")
    return {
        "chargedBytes": charged,
        "occupiedWorkers": workers,
        "peakChargedBytes": peak_charged,
        "peakOccupiedWorkers": peak_workers,
        "refusals": [{"stage": stage, "cause": cause, "count": count}
                     for (stage, cause), count in sorted(refusals.items())],
        "totalRefusals": sum(refusals.values()),
    }


def run_campaign(
    paths: HarnessPaths, args: argparse.Namespace, *, replay_report: Path | None = None,
    heap_profile_dir: Path | None = None, stop_after_watcher_create: bool = False,
    spec: FixtureSpec = PRODUCTION_SPEC, memory_bytes: int | None = None,
    larger_host: bool = False, persistence_policy_evidence: dict | None = None,
    productive_initial_scan: bool = False,
) -> tuple[Path, dict[str, object]]:
    """Run initial scan, watcher lifecycle, reload, and persistence phases."""

    verify_warm_reuse = getattr(args, "verify_warm_reuse", False)
    if verify_warm_reuse and (args.watcher_replay_from is not None or stop_after_watcher_create):
        raise ValueError("Warm reuse verification requires a full library campaign")
    policy = persistence_policy_evidence["requested"] if persistence_policy_evidence is not None else None
    cpus = 1
    if policy is not None and (memory_bytes is None or args.watcher_replay_from is not None):
        raise ValueError("persistence policy requires a full container campaign")
    if productive_initial_scan and (policy is None or larger_host):
        raise ValueError("Productive initial scan requires an explicit persistence policy at a standard capacity tier")
    if memory_bytes is not None:
        capacity_spec, capacity_memory, cpus = container_capacity(
            spec.file_count, larger_host=larger_host, persistence_policy=policy,
        )
        if (capacity_spec, capacity_memory) != (spec, memory_bytes):
            raise RuntimeError("Library fixture and memory limit are not an approved capacity tier")
    resource_budget_before = rust_cgroup_budget.sample_budget()
    manifest = load_prepared_manifest(paths)
    if manifest.get("fileCount") != spec.file_count or manifest.get("totalBytes") != spec.total_bytes:
        raise RuntimeError("Prepared fixture differs from the selected capacity tier")
    watch_root = paths.scenario_root / "watcher-library"
    # Probe data is isolated from the large, unwatched baseline root.
    storage.remove_tree(watch_root / "_watcher-probe-v2")
    storage.make_directories(watch_root)
    storage.remove_tree(paths.scenario_root / "watcher-staging")
    restored = {"fileCount": 0, "totalBytes": 0}
    if manifest.get("contentGeneration") == "mutation-v2":
        # A replay reuses the current physical generation and its matching
        # snapshot. Restoring bytes would invalidate that snapshot's proofs.
        if args.watcher_replay_from is None:
            restored = restore_fixture_baseline(paths.fixture_root, spec)
            update_fixture_generation(paths, "base-v2")
    elif manifest.get("contentGeneration") != "base-v2":
        raise RuntimeError(
            "fixture content generation is unknown; rerun prepare after cleanup"
        )
    validation = validate_fixture(paths.fixture_root, spec)
    if not validation["ok"]:
        raise RuntimeError(f"fixture failed pre-run validation: {validation}")
    if paths.staged_executable is None or not paths.staged_executable.is_file():
        raise RuntimeError(
            f"staged emulebb-rust executable is missing: {paths.staged_executable}"
        )
    inventory = physical_disk_inventory()
    target = target_disk(paths, inventory)
    assert_ssd_target(target, allow_non_ssd=args.allow_non_ssd)

    run_id = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + f"-{os.getpid()}"
    run_root = paths.runs_root / run_id
    profile_dir = run_root / "profile"
    staging_root = paths.scenario_root / "watcher-staging"
    if storage.is_directory(run_root):
        raise RuntimeError("generated run directory already exists")
    storage.make_directories(run_root)
    report_path = paths.reports_root / f"rust-shared-library-io-{run_id}.json"
    mount_path = str(target.get("mountPath") or paths.output_root.anchor)
    storage_targets = [
        storage.StorageTarget(
            role="ssdBaseline",
            root=paths.fixture_root,
            disk_number=target.get("diskNumber"),
            counter_key=target.get("counterKey"),
            media_type=str(target.get("mediaType") or "Unspecified"),
            bus_type=str(target.get("busType") or ""),
            friendly_name=str(target.get("friendlyName") or ""),
            mount_path=Path(mount_path),
            expected_file_count=spec.file_count,
            expected_bytes=spec.total_bytes,
        )
    ]
    receiver_startup_seconds: dict[str, float] = {}
    report: dict[str, object] = {
        "schema": REPORT_SCHEMA,
        "status": "running",
        "runId": run_id,
        "startedAtUtc": utc_now(),
        "cacheCondition": {
            "classification": "bestEffortInitial",
            "cacheFlushAttempted": False,
            "coldClaimAllowed": False,
        },
        "paths": {
            "fixtureFingerprint": path_fingerprint(paths.fixture_root),
            "profileFingerprint": path_fingerprint(profile_dir),
            "outputRootFingerprint": path_fingerprint(paths.output_root),
        },
        "fixture": validation,
        "retainedDownloadFixture": dict(RETAINED_DOWNLOAD_EXPECTED),
        "capacityTarget": {"libraryFiles": spec.file_count, "retainedJobs": RETAINED_DOWNLOAD_EXPECTED["downloadJobs"],
                           "memoryBytes": memory_bytes},
        "qualificationScope": {
            "physicalLibrary": True, "downloadHistory": "metadata-only",
            "containerLimitsEnforced": False,
            "initialPayloadHashing": args.watcher_replay_from is None,
            "fullCampaign": args.watcher_replay_from is None,
        },
        "preRunBaselineRestore": restored,
        "targetRoots": [item.sanitized(path_fingerprint) for item in storage_targets],
        "diskInventory": sanitized_disk_inventory(inventory),
        "phases": [],
        "watcherLifecycle": [],
        "downloadSnapshots": [],
        "receiverStartupSeconds": receiver_startup_seconds,
    }
    if persistence_policy_evidence is not None:
        report["persistencePolicy"] = persistence_policy_evidence
    process: subprocess.Popen[str] | None = None
    client: RestClient | None = None
    clients: list[RestClient] = []
    samplers: list[ProcessSampler] = []
    log_paths: list[Path] = []
    overall_started = time.monotonic()
    overall_deadline = overall_started + args.timeout_seconds
    credited_scan_seconds = 0.0
    initial_budget = None

    def remaining_seconds() -> float:
        remaining = overall_deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError(
                f"campaign exceeded the {overall_deadline - overall_started:.0f}s overall allowance"
            )
        return remaining

    def watcher_timeout() -> float:
        return min(args.watcher_timeout_seconds, remaining_seconds())

    try:
        replay = args.watcher_replay_from is not None
        if replay:
            report["replay"] = copy_replay_database(paths, args.watcher_replay_from, profile_dir, source_report=replay_report)
        initial_completion_logs = (profile_dir, reload_log_offsets(profile_dir))
        initial_log = run_root / "initial.log"
        log_paths.append(initial_log)
        process, client, sampler = start_daemon(
            paths, profile_dir, initial_log, choose_loopback_port(),
            retained_downloads=0 if replay else RETAINED_DOWNLOAD_EXPECTED["downloadJobs"],
            trace_metadata=replay,
            heap_profile_dir=heap_profile_dir,
        )
        receiver_startup_seconds["initial"] = client.startup_seconds
        clients.append(client)
        samplers.append(sampler)
        report["downloadSnapshots"].append(retained_download_observation(client))
        if replay:
            client.request("POST", "/library/scan", {})
        else:
            client.request("POST", "/library/roots", {"path": str(watch_root), "watchEnabled": True})
            client.request(
                "POST", "/library/roots",
                {"path": str(paths.fixture_root) + os.sep, "watchEnabled": False},
            )
        if productive_initial_scan:
            initial_budget = InitialScanBudget(time.monotonic(), spec.file_count, spec.total_bytes)
        initial = wait_for_reload(
            label="watcherReplayBaseline" if replay else "bestEffortInitial",
            client=client,
            process=process,
            sampler=sampler,
            disk_counter_key=target.get("counterKey"),
            expected_scanned=spec.file_count,
            timeout_seconds=remaining_seconds(),
            poll_seconds=args.poll_seconds,
            completion_logs=initial_completion_logs,
            initial_budget=initial_budget,
        )
        if initial_budget is not None:
            credited_scan_seconds = initial_budget.credited_seconds
            overall_deadline += credited_scan_seconds
        initial["storage"] = profile_storage_snapshot(profile_dir)
        initial["acceptance"] = phase_acceptance(
            initial,
            {
                "sharedFilesTotal": spec.file_count,
                "scannedCount": spec.file_count,
                "plannedHashCount": 0 if replay else spec.file_count,
                "hashedCount": 0 if replay else spec.file_count,
                "reusedCount": spec.file_count if replay else 0,
                "plannedReadBytes": 0 if replay else spec.total_bytes,
                "diskCount": 0 if replay else 1,
                "newCount": 0 if replay else spec.file_count,
            },
        )
        initial["acceptance"]["checks"].update(
            storage_acceptance(
                initial["storage"],
                expected_active=spec.file_count,
                expected_bytes=spec.total_bytes,
                expected_minimum_long=fixture.baseline_long_path_count(spec),
                expected_known=None if replay else spec.file_count + RETAINED_DOWNLOAD_EXPECTED["downloadJobs"],
            )
        )
        initial["acceptance"]["ok"] = all(initial["acceptance"]["checks"].values())
        report["phases"].append(initial)
        read_start = len(sampler.samples)
        report["downloadTraversal"] = {
            "views": rust_rest_conformance.prove_retained_download_pages(
                lambda path: client.request("GET", path, timeout_seconds=30.0),
                {"jobs": RETAINED_DOWNLOAD_EXPECTED["downloadJobs"],
                 "completed": RETAINED_DOWNLOAD_EXPECTED["completedDownloads"],
                 "stopped": RETAINED_DOWNLOAD_EXPECTED["stoppedDownloads"],
                 "queued": RETAINED_DOWNLOAD_EXPECTED["startedDownloads"]},
                sample=lambda: sampler.maybe_sample(),
            ),
            "process": sampler.summary(read_start),
        }

        def fetch_library_page(path: str) -> dict:
            return client.request("GET", path, timeout_seconds=min(120.0, remaining_seconds()))

        read_start = len(sampler.samples)
        page_pair = LibraryPagePair()
        report["libraryReads"] = prove_library_reads(
            fetch_library_page, spec=spec, sample=sampler.maybe_sample, page_pair=page_pair,
        )
        report["libraryReads"]["process"] = sampler.summary(read_start)

        root_update_started = time.monotonic()
        roots = list(rust_rest_contract.iter_library_roots(lambda path: client.request("GET", path)))
        baseline = next(row for row in roots if _normalized_path_key(row["path"]) == _normalized_path_key(paths.fixture_root))
        watched = next(row for row in roots if _normalized_path_key(row["path"]) == _normalized_path_key(watch_root))
        report["rootWatchPolicy"] = {"largeRootEnabled": baseline["watchEnabled"], "watcherRootEnabled": watched["watchEnabled"]}
        updated = client.request("PATCH", f"/library/roots/{baseline['id']}", {"watchEnabled": False})
        report["populatedRootUpdate"] = {
            "elapsedSeconds": round(time.monotonic() - root_update_started, 3),
            "resourceId": updated["id"],
            "ok": updated["id"] == baseline["id"] and updated["watchEnabled"] is False
                and _normalized_path_key(updated["path"]) == _normalized_path_key(paths.fixture_root),
        }
        if not report["populatedRootUpdate"]["ok"]:
            raise RuntimeError("populated root policy update changed resource identity")

        report["watcherStaging"] = fixture.stage_watcher_cohort(staging_root)
        created_paths = _expected_watcher_paths(watch_root, renamed=False)
        renamed_paths = _expected_watcher_paths(watch_root, renamed=True)
        created, created_hashes = run_watcher_phase(
            spec=spec, label="watcherCreate", watch_root_id=watched["id"],
            action=lambda: fixture.install_watcher_cohort(
                staging_root, watch_root
            ),
            expected_paths=created_paths,
            expected_catalog_total=spec.file_count
            + fixture.WATCHER_FILE_COUNT,
            client=client,
            process=process,
            sampler=sampler,
            profile_dir=profile_dir,
            disk_counter_key=target.get("counterKey"),
            timeout_seconds=watcher_timeout(),
            poll_seconds=args.watcher_poll_seconds,
        )
        report["watcherLifecycle"].append(created)
        if stop_after_watcher_create:
            # This diagnostic deliberately omits the remaining qualification phases.
            report.update(status="diagnosticComplete", acceptance={"ok": False},
                          diagnostic={"watcherCreateComplete": True, "workloadQualified": False})
            report["qualificationScope"]["fullCampaign"] = False
            return report_path, report
        modified, modified_hashes = run_watcher_phase(
            spec=spec, label="watcherModify", watch_root_id=watched["id"],
            action=lambda: fixture.modify_watcher_cohort(watch_root),
            expected_paths=created_paths,
            expected_catalog_total=spec.file_count
            + fixture.WATCHER_FILE_COUNT,
            client=client,
            process=process,
            sampler=sampler,
            profile_dir=profile_dir,
            disk_counter_key=target.get("counterKey"),
            timeout_seconds=watcher_timeout(),
            poll_seconds=args.watcher_poll_seconds,
            previous_hashes=created_hashes,
            require_changed_hashes=True,
        )
        report["watcherLifecycle"].append(modified)
        renamed, renamed_hashes = run_watcher_phase(
            spec=spec, label="watcherRename", watch_root_id=watched["id"],
            action=lambda: fixture.rename_watcher_cohort(watch_root),
            expected_paths=renamed_paths,
            expected_catalog_total=spec.file_count
            + fixture.WATCHER_FILE_COUNT,
            client=client,
            process=process,
            sampler=sampler,
            profile_dir=profile_dir,
            disk_counter_key=target.get("counterKey"),
            timeout_seconds=watcher_timeout(),
            poll_seconds=args.watcher_poll_seconds,
            previous_hashes=modified_hashes,
            require_same_hashes=True,
        )
        report["watcherLifecycle"].append(renamed)
        deleted, _ = run_watcher_phase(
            spec=spec, label="watcherDelete", watch_root_id=watched["id"],
            action=lambda: fixture.delete_watcher_cohort(watch_root),
            expected_paths={},
            expected_catalog_total=spec.file_count,
            client=client,
            process=process,
            sampler=sampler,
            profile_dir=profile_dir,
            disk_counter_key=target.get("counterKey"),
            timeout_seconds=watcher_timeout(),
            poll_seconds=args.watcher_poll_seconds,
            previous_hashes=renamed_hashes,
        )
        report["watcherLifecycle"].append(deleted)
        if replay:
            report["downloadSnapshots"].append(retained_download_observation(client))
        sampler.maybe_sample(force=True)
        report["initialShutdown"] = stop_daemon(process, client)
        process = None
        client = None

        if replay:
            rows = deleted["storage"]["rowCounts"]
            checks = {
                "baseline": initial["acceptance"]["ok"],
                "populatedRootUpdate": report["populatedRootUpdate"]["ok"],
            "optionalRootWatching": report["rootWatchPolicy"] == {"largeRootEnabled": False, "watcherRootEnabled": True},
                "watcherLifecycle": len(report["watcherLifecycle"]) == 4
                    and all(phase["acceptance"]["ok"] for phase in report["watcherLifecycle"]),
                "downloadRowsPreserved": all(rows.get(key) == value for key, value in RETAINED_DOWNLOAD_EXPECTED.items()),
                "downloadRestCounts": all(value["ok"] for value in report["downloadSnapshots"]),
                "gracefulShutdown": graceful_shutdowns(report, ("initialShutdown",)),
                "noWatcherErrors": watcher_log_summary(log_paths)["watcherErrors"] == 0,
                "noRestErrors": rest_summary(clients)["errorCount"] == 0,
            }
            report["acceptance"] = {"scope": "watcherReplay", "ok": all(checks.values()), "checks": checks}
            report["status"] = "passed" if report["acceptance"]["ok"] else "failed"
            return report_path, report

        restart_log = run_root / "restart.log"
        log_paths.append(restart_log)
        process, client, sampler = start_daemon(
            paths, profile_dir, restart_log, choose_loopback_port()
        )
        receiver_startup_seconds["warmRestart"] = client.startup_seconds
        clients.append(client)
        samplers.append(sampler)
        report["downloadSnapshots"].append(retained_download_observation(client))
        warm_shared = client.request(
            "GET",
            LIBRARY_FILES_PROBE_PATH,
            timeout_seconds=STATUS_LATENCY_LIMIT_SECONDS,
        )
        warm_dirs = client.request(
            "GET", "/library/scan", timeout_seconds=STATUS_LATENCY_LIMIT_SECONDS
        )
        report["warmRestart"] = {
            "sharedFilesTotal": warm_shared["meta"]["total"],
            "hashingCount": warm_dirs.get("hashingCount"),
            "watcherActiveCount": len(_watcher_database_rows(profile_dir)),
            "storage": profile_storage_snapshot(profile_dir),
        }
        report["warmRestart"]["hydration"] = wait_for_shared_catalog_hydration(
            client=client,
            process=process,
            expected=spec.file_count,
            timeout_seconds=min(CATALOG_HYDRATION_TIMEOUT_SECONDS, remaining_seconds()),
            poll_seconds=args.poll_seconds,
        )

        def run_no_change(*, witness: bool = False) -> dict:
            probe = WarmReloadProbe(client, sampler) if witness else None
            no_change_completion_logs = (profile_dir, reload_log_offsets(profile_dir))
            client.request("POST", "/library/scan", {})
            no_change = wait_for_reload(
                label="warmReuseWitness" if witness else "noChangeReload",
                client=client,
                process=process,
                sampler=sampler,
                disk_counter_key=target.get("counterKey"),
                expected_scanned=spec.file_count,
                timeout_seconds=remaining_seconds(),
                poll_seconds=min(args.poll_seconds, COUPLED_SCAN_POLL_SECONDS) if witness else args.poll_seconds,
                observe=probe,
                completion_logs=no_change_completion_logs,
            )
            no_change["storage"] = profile_storage_snapshot(profile_dir)
            no_change["acceptance"] = phase_acceptance(
                no_change,
                {
                    "sharedFilesTotal": spec.file_count,
                    "scannedCount": spec.file_count,
                    "plannedHashCount": 0,
                    "hashedCount": 0,
                    "reusedCount": spec.file_count,
                    "plannedReadBytes": 0,
                    "diskCount": 0,
                    "newCount": 0,
                },
            )
            no_change["acceptance"]["checks"].update(
                storage_acceptance(
                    no_change["storage"],
                    expected_active=spec.file_count,
                    expected_bytes=spec.total_bytes,
                    expected_minimum_long=fixture.baseline_long_path_count(spec),
                )
            )
            if probe is not None:
                no_change["foregroundReads"] = probe.reads
                no_change["acceptance"]["checks"].update(warm_reuse_checks(no_change, spec.file_count))
            no_change["acceptance"]["ok"] = all(no_change["acceptance"]["checks"].values())
            return no_change

        report["phases"].append(run_no_change())
        if verify_warm_reuse:
            # Startup hydration may require a rebuild first. Keep the original
            # three phases and their acceptance independent of this extra pass.
            report["warmReuseWitness"] = run_no_change(witness=True)
        sampler.maybe_sample(force=True)
        report["preMutationShutdown"] = stop_daemon(process, client)
        process = None
        client = None

        def prepare_coupled_mutation() -> None:
            report["mutation"] = mutate_fixture(paths.fixture_root, spec)
            update_fixture_generation(paths, "mutation-v2")

        mutation_log = run_root / "mutation.log"
        log_paths.append(mutation_log)
        mutation_completion_logs = (profile_dir, reload_log_offsets(profile_dir))
        kad_publications = (
            CoupledKadPublications((COUPLED_P2P_IP, COUPLED_KAD_PORT))
            if memory_bytes is not None else None
        )
        process, client, sampler = start_daemon(
            paths, profile_dir, mutation_log, choose_loopback_port(),
            p2p_bind_ip=COUPLED_P2P_IP, coupled_kad=kad_publications is not None,
            persistence_policy=policy,
        )
        receiver_startup_seconds["mutationRestart"] = client.startup_seconds
        clients.append(client)
        samplers.append(sampler)
        if persistence_policy_evidence is not None:
            verify_persistence_policy(mutation_log, persistence_policy_evidence, memory_bytes=memory_bytes, cpus=cpus)
        report["downloadSnapshots"].append(retained_download_observation(client))
        report["coupledTransfer"] = {}
        changed = run_coupled_reload(
            paths=paths, run_root=run_root, profile_dir=profile_dir,
            client=client, process=process, sampler=sampler, evidence=report["coupledTransfer"],
            receiver_log_path=mutation_log,
            before_scan=prepare_coupled_mutation,
            poll_upload_lists=True,
            kad_publications=kad_publications,
            watch_root=watch_root if kad_publications is not None else None,
            page_pair=page_pair,
            reload_args={"label": "onePercentMutation", "disk_counter_key": target.get("counterKey"),
                         "expected_scanned": spec.file_count, "timeout_seconds": remaining_seconds(),
                         "poll_seconds": args.poll_seconds, "completion_logs": mutation_completion_logs},
        )
        report["qualificationScope"]["activePayloadDuringHashing"] = True
        changed["storage"] = profile_storage_snapshot(profile_dir)
        changed["acceptance"] = phase_acceptance(
            changed,
            {
                "sharedFilesTotal": spec.file_count,
                "scannedCount": spec.file_count,
                "plannedHashCount": len(mutation_indices(spec)),
                "hashedCount": len(mutation_indices(spec)),
                "reusedCount": spec.file_count - len(mutation_indices(spec)),
                "plannedReadBytes": expected_mutation_bytes(spec),
                "diskCount": 1,
                "changedCount": len(mutation_indices(spec)),
                "newCount": 0,
            },
        )
        changed["acceptance"]["checks"].update(
            storage_acceptance(
                changed["storage"],
                expected_active=spec.file_count,
                expected_bytes=spec.total_bytes,
                expected_minimum_long=fixture.baseline_long_path_count(spec),
            )
        )
        changed["acceptance"]["ok"] = all(changed["acceptance"]["checks"].values())
        report["phases"].append(changed)
        sampler.maybe_sample(force=True)
        shutdown_offset = mutation_log.stat().st_size if kad_publications is not None else 0
        report["mutationShutdown"] = stop_daemon(process, client)
        process = None
        client = None
        if persistence_policy_evidence is not None:
            persistence_policy_evidence["usage"] = receiver_persistence_usage(
                mutation_log, shutdown_offset, persistence_policy_evidence["observed"],
            )
        if kad_publications is not None:
            report["coupledTransfer"]["kadDatabaseWork"] = summarize_database_work(
                mutation_log, shutdown_offset
            )
            report["coupledTransfer"]["kadPersisted"] = kad_publications.verify_persisted(
                profile_dir / rust_metadata.RUST_PROFILE_METADATA_FILE
            )

        final_log = run_root / "final-restart.log"
        log_paths.append(final_log)
        process, client, sampler = start_daemon(
            paths, profile_dir, final_log, choose_loopback_port()
        )
        receiver_startup_seconds["finalRestart"] = client.startup_seconds
        clients.append(client)
        samplers.append(sampler)
        report["downloadSnapshots"].append(retained_download_observation(client))
        final_shared = client.request(
            "GET",
            LIBRARY_FILES_PROBE_PATH,
            timeout_seconds=STATUS_LATENCY_LIMIT_SECONDS,
        )
        final_dirs = client.request(
            "GET", "/library/scan", timeout_seconds=STATUS_LATENCY_LIMIT_SECONDS
        )
        report["finalRestart"] = {
            "sharedFilesTotal": final_shared["meta"]["total"],
            "hashingCount": final_dirs.get("hashingCount"),
            "watcherActiveCount": len(_watcher_database_rows(profile_dir)),
            "storage": profile_storage_snapshot(profile_dir),
        }
        report["finalRestart"]["hydration"] = wait_for_shared_catalog_hydration(
            client=client,
            process=process,
            expected=spec.file_count,
            timeout_seconds=min(CATALOG_HYDRATION_TIMEOUT_SECONDS, remaining_seconds()),
            poll_seconds=args.poll_seconds,
        )
        sampler.maybe_sample(force=True)
        report["finalShutdown"] = stop_daemon(process, client)
        process = None
        client = None
        if kad_publications is not None:
            report["coupledTransfer"]["kadPersistedAfterRestart"] = kad_publications.verify_persisted(
                profile_dir / rust_metadata.RUST_PROFILE_METADATA_FILE
            )

        rest = rest_summary(clients)
        logs = watcher_log_summary(log_paths)
        report["rest"] = rest
        report["watcherLogs"] = logs
        warm = report["warmRestart"]
        final = report["finalRestart"]
        phase_results = [phase["acceptance"]["ok"] for phase in report["phases"]]
        watcher_results = [
            phase["acceptance"]["ok"] for phase in report["watcherLifecycle"]
        ]
        functional_watcher_registration = len(watcher_results) == 4 and all(
            watcher_results
        )
        report["watcherRegistrationEvidence"] = {
            "method": (
                "tracingLog"
                if int(logs["watcherRegistrations"]) > 0
                else "functionalLifecycle"
            ),
            "logMarkerCount": int(logs["watcherRegistrations"]),
            "successfulLifecyclePhaseCount": sum(
                bool(value) for value in watcher_results
            ),
        }
        storage_snapshots = [phase["storage"] for phase in report["phases"]] + [warm["storage"], final["storage"]]
        global_checks = {
            "coupledPayloadDuringHashing": report["coupledTransfer"]["ok"] is True,
            "libraryReadTraversal": report["libraryReads"]["ok"] is True,
            "populatedRootUpdate": report["populatedRootUpdate"]["ok"],
            "optionalRootWatching": report["rootWatchPolicy"] == {"largeRootEnabled": False, "watcherRootEnabled": True},
            "resourceSamplesPresent": len(samplers) == 4
                and all(sampler.summary().get("sampleCount", 0) > 0 for sampler in samplers),
            "gracefulShutdowns": graceful_shutdowns(report, (
                "initialShutdown", "preMutationShutdown", "mutationShutdown", "finalShutdown",
            )),
            "retainedDownloadRowsPreserved": all(
                snapshot["rowCounts"].get(key) == expected
                for snapshot in storage_snapshots for key, expected in RETAINED_DOWNLOAD_EXPECTED.items()
            ),
            "retainedDownloadRestCounts": len(report["downloadSnapshots"]) == 4
                and all(value["ok"] is True for value in report["downloadSnapshots"]),
            "fixtureExact": validation["ok"] is True,
            "longPathBaselineExact": validation["longPathFileCount"]
            == fixture.baseline_long_path_count(spec),
            "warmRestartCatalogCohort": startup_catalog_cohort_accepted(
                warm["sharedFilesTotal"], spec.file_count
            ),
            "warmRestartCatalogHydrated": warm["hydration"]["sharedFilesTotal"]
            == spec.file_count,
            "warmRestartIdle": int(warm["hashingCount"] or 0) == 0,
            "warmRestartNoWatcherRows": int(warm["watcherActiveCount"]) == 0,
            "warmRestartStorage": all(
                storage_acceptance(
                    warm["storage"],
                    expected_active=spec.file_count,
                    expected_bytes=spec.total_bytes,
                    expected_minimum_long=fixture.baseline_long_path_count(spec),
                ).values()
            ),
            "finalRestartCatalogCohort": startup_catalog_cohort_accepted(
                final["sharedFilesTotal"], spec.file_count
            ),
            "finalRestartCatalogHydrated": final["hydration"]["sharedFilesTotal"]
            == spec.file_count,
            "finalRestartIdle": int(final["hashingCount"] or 0) == 0,
            "finalRestartNoWatcherRows": int(final["watcherActiveCount"]) == 0,
            "finalRestartStorage": all(
                storage_acceptance(
                    final["storage"],
                    expected_active=spec.file_count,
                    expected_bytes=spec.total_bytes,
                    expected_minimum_long=fixture.baseline_long_path_count(spec),
                ).values()
            ),
            "mutationExact": report["mutation"]
            == {
                "fileCount": len(mutation_indices(spec)),
                "totalBytes": expected_mutation_bytes(spec),
            },
            "watcherRegistered": int(logs["watcherRegistrations"]) > 0
            or functional_watcher_registration,
            "noWatcherErrors": int(logs["watcherErrors"]) == 0,
            "noRestErrors": rest["errorCount"] == 0,
            "withinTimeout": time.monotonic() <= overall_deadline,
        }
        if kad_publications is not None:
            coupled = report["coupledTransfer"]
            database_work = coupled["kadDatabaseWork"]
            global_checks.update(
                kadPublicationWhileHashing=coupled["kadSamplesDuringHashing"] > 0,
                libraryPagingWhileHashing=coupled["libraryPaging"]["duringHashing"] > 0,
                watcherDuringVerifiedTransfer=coupled["watcherDuringPayload"]["watcherRemovalVerified"],
                kadPersistenceSurvivedRestart=(
                    coupled["kadPersisted"] == coupled["kadPersistedAfterRestart"]
                ),
                kadDatabaseWorkObserved=kad_database_work_observed(database_work),
            )
        if verify_warm_reuse:
            global_checks["warmCatalogReuse"] = report["warmReuseWitness"]["acceptance"]["ok"] is True
        report["acceptance"] = {
            "ok": all(phase_results)
            and all(watcher_results)
            and all(global_checks.values()),
            "phaseResults": phase_results,
            "watcherResults": watcher_results,
            "globalChecks": global_checks,
        }
        report["status"] = "passed" if report["acceptance"]["ok"] else "failed"
    except WatcherConvergenceError as exc:
        report["watcherLifecycle"].append(exc.phase_report)
        report["status"] = "failed"
        report["error"] = {
            "type": type(exc).__name__,
            "phase": exc.phase_report["label"],
        }
        raise
    except Exception as exc:
        report["status"] = "failed"
        report["error"] = {"type": type(exc).__name__}
        raise
    finally:
        if process is not None:
            report["emergencyShutdown"] = stop_daemon(process, client)
        storage.remove_tree(staging_root)
        storage.remove_tree(watch_root / "_watcher-probe-v2")
        report["rest"] = {**rest_summary(clients), **_get_latency_summary(clients)}
        report["watcherLogs"] = watcher_log_summary(log_paths)
        report["processes"] = [sampler.summary() for sampler in samplers]
        rust_cgroup_budget.finish_report(report, resource_budget_before, memory_bytes=memory_bytes, cpus=cpus)
        report["finishedAtUtc"] = utc_now()
        report["elapsedSeconds"] = round(time.monotonic() - overall_started, 3)
        if initial_budget is not None:
            report["campaignTimeBudget"] = {
                "baseAllowanceSeconds": args.timeout_seconds,
                "initialScanNoProgressSeconds": INITIAL_SCAN_NO_PROGRESS_SECONDS,
                "initialScanVerifiedProgressSeconds": round(initial_budget.credited_seconds, 3),
                "initialScanCreditAppliedSeconds": round(credited_scan_seconds, 3),
                "initialScanHighWater": initial_budget.high_water,
                "effectiveAllowanceSeconds": round(overall_deadline - overall_started, 3),
            }
        write_json(report_path, report)
    return report_path, report


def media_campaign_paths(paths: HarnessPaths) -> tuple[Path, Path]:
    """Preserve the selected workstream's profile and report boundaries."""
    scenario_root = paths.scenario_root.with_name("emulebb-rust-shared-library-media-io")
    reports_root = paths.reports_root.with_name("shared-library-media-io")
    if not all(path_is_relative_to(root, paths.output_root) for root in (scenario_root, reports_root)):
        raise RuntimeError("multi-HDD campaign escaped EMULEBB_WORKSPACE_OUTPUT_ROOT")
    return scenario_root, reports_root


def _select_media(
    paths: HarnessPaths, roots_file: Path, allow_non_hdd: bool
) -> tuple[list[storage.StorageTarget], dict]:
    """Only complete, explicitly listed trees are eligible for a recursive scan."""
    roots = load_media_roots(roots_file)
    if any(path_is_relative_to(roots_file, root)
           or path_is_relative_to(paths.output_root, root)
           or path_is_relative_to(root, paths.output_root) for root in roots):
        raise RuntimeError("keep the media input and campaign files separate")
    targets = media_storage_targets(roots, physical_disk_inventory(), allow_non_hdd=allow_non_hdd)
    return targets, fixture.media_cohort(targets)


def _media_counters_present(counts: dict[str, int] | None) -> bool:
    return bool(counts) and all(type(counts.get(field)) is int and counts[field] >= 0
                                for field in ("read_count", "write_count", "read_bytes", "write_bytes"))


def _require_media_counters(keys: list[str | int]) -> None:
    """A retained physical read count cannot stand in for a missing live device."""
    if not all(_media_counters_present(disk_io_snapshot(key)) for key in keys):
        raise RuntimeError("multi-HDD disk counters are unavailable")


def _media_source(paths: HarnessPaths) -> dict[str, str]:
    from .build_provenance import require_clean_git_source

    if paths.staged_executable is None or not paths.staged_executable.is_file():
        raise RuntimeError("missing staged multi-HDD executable")
    return {
        "rustRevision": require_clean_git_source(paths.rust_repo, label="Rust").revision,
        "harnessRevision": require_clean_git_source(Path(__file__).resolve().parents[1], label="Harness").revision,
        "executableSha256": rust_local_ed2k.file_sha256(paths.staged_executable),
    }


def _media_checkpoint(profile: Path, report: dict) -> str:
    """Bind initial evidence to the stopped profile, including any retained WAL."""
    proof = hashlib.sha256()
    for key in ("runId", "source", "paths", "cohort", "phases", "initialShutdown", "initialRest"):
        proof.update(json.dumps(report[key], sort_keys=True).encode())
    database = rust_metadata.RUST_PROFILE_METADATA_FILE
    for name in (database, rust_client.RUST_PROFILE_SETTINGS_FILE, database + "-wal", database + "-journal"):
        path = profile / name
        try:
            info = fixture.media_path_stat(path)
        except FileNotFoundError:
            if name.endswith(("-wal", "-journal")):
                continue
            raise RuntimeError("multi-HDD checkpoint lacks the stopped profile") from None
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or name.endswith("-journal"):
            raise RuntimeError("invalid multi-HDD checkpoint profile")
        proof.update(rust_local_ed2k.file_sha256(path).encode())
    return proof.hexdigest()


def _load_media_checkpoint(report_path: Path, profile: Path, expected: dict) -> dict:
    """Only resume after a fully accepted initial phase, never a live progress sample."""
    info = fixture.media_path_stat(report_path)
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > 1024 * 1024:
        raise RuntimeError("invalid multi-HDD checkpoint report")
    report = json.loads(report_path.read_text(encoding="utf-8"))
    if (not isinstance(report, dict) or report.get("status") != "initialAccepted"
            or "inProgressPhase" in report or "emergencyShutdown" in report
            or "error" in report or "warmRestart" in report
            or any(report.get(key) != value for key, value in expected.items())
            or not graceful_shutdowns(report, ("initialShutdown",))
            or not isinstance(report.get("initialRest"), dict)
            or report["initialRest"].get("errorCount") != 0
            or not isinstance(report.get("phases"), list) or len(report["phases"]) != 1
            or not isinstance(report["phases"][0], dict)
            or report.get("checkpoint") != _media_checkpoint(profile, report)):
        raise RuntimeError("multi-HDD checkpoint does not match the accepted initial run")
    phase = report["phases"][0]
    acceptance = media_initial_acceptance(phase, cohort=expected["cohort"])
    if (phase.get("label") != "multiHddInitial" or phase.get("acceptance") != acceptance
            or not acceptance["ok"]):
        raise RuntimeError("multi-HDD initial phase was not accepted")
    return report


def run_media_campaign(
    paths: HarnessPaths, args: argparse.Namespace
) -> tuple[Path, dict[str, object]]:
    """Hash operator-selected media roots without mutating their contents."""

    run_id = args.resume_run_id
    if run_id is None:
        run_id = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + f"-{os.getpid()}"
    elif not re.fullmatch(r"[0-9]{8}T[0-9]{6}Z-[0-9]+", run_id):
        raise RuntimeError("invalid multi-HDD resume run ID")
    roots_file = Path(args.roots_file).absolute()
    targets, cohort = _select_media(paths, roots_file, args.allow_non_hdd)
    counter_keys = distinct_counter_keys(targets)
    if len(counter_keys) < max(2, args.minimum_disks):
        raise RuntimeError("multi-HDD run lacks the required independent disks")
    _require_media_counters(counter_keys)
    scenario_root, reports_root = media_campaign_paths(paths)
    run_root = scenario_root / "runs" / run_id
    profile_dir = run_root / "profile"
    report_path = reports_root / f"rust-shared-library-media-io-{run_id}.json"
    identity = {
        "schema": MEDIA_REPORT_SCHEMA,
        "runId": run_id,
        "mode": "readOnlyExistingMedia",
        "source": _media_source(paths),
        "sourceRootCount": len(targets),
        "physicalDiskCount": len(counter_keys),
        "cohort": cohort,
        "paths": {
            "rootsFileFingerprint": path_fingerprint(roots_file),
            "profileFingerprint": path_fingerprint(profile_dir),
            "outputRootFingerprint": path_fingerprint(paths.output_root),
        },
    }
    if args.resume_run_id:
        report = _load_media_checkpoint(report_path, profile_dir, identity)
        report.update(status="running", resumedAtUtc=utc_now())
        report.pop("finishedAtUtc", None)
    else:
        if report_path.exists() or run_root.exists():
            raise RuntimeError("generated multi-HDD campaign already exists")
        run_root.mkdir(parents=True)
        report = dict(identity, status="running", startedAtUtc=utc_now(), phases=[])

    process: subprocess.Popen[str] | None = None
    client: RestClient | None = None
    clients: list[RestClient] = []
    started = time.monotonic()
    deadline = started + args.timeout_seconds

    def remaining_seconds() -> float:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("multi-HDD campaign exceeded its time budget")
        return remaining

    def checkpoint(phase: dict[str, object]) -> None:
        report["inProgressPhase"] = phase
        report["rest"] = rest_summary(clients)
        report["elapsedSeconds"] = round(time.monotonic() - started, 3)
        write_json(report_path, report)

    def verify_cohort() -> None:
        _, current = _select_media(paths, roots_file, args.allow_non_hdd)
        if current != cohort:
            raise RuntimeError("multi-HDD cohort changed after admission")
        _require_media_counters(counter_keys)

    def create_roots() -> None:
        for target in targets:
            # The REST operation admits the whole directory, never a prefix.
            if fixture.media_cohort(targets) != cohort:
                raise RuntimeError("multi-HDD cohort changed before root submission")
            client.request("POST", "/library/roots", {"path": str(target.root), "watchEnabled": False})

    write_json(report_path, report)
    try:
        if not args.resume_run_id:
            process, client, sampler = start_daemon(
                paths, profile_dir, run_root / "initial.log", choose_loopback_port()
            )
            clients.append(client)
            initial = run_dynamic_reload_phase(
                label="multiHddInitial", action=create_roots, client=client, process=process,
                sampler=sampler, counter_keys=counter_keys, timeout_seconds=remaining_seconds(),
                poll_seconds=args.poll_seconds, checkpoint=checkpoint,
            )
            report.pop("inProgressPhase", None)
            initial["storage"] = profile_storage_snapshot(profile_dir)
            initial["acceptance"] = media_initial_acceptance(initial, cohort=cohort)
            report["phases"].append(initial)
            report["initialShutdown"] = stop_daemon(process, client)
            process = None
            client = None
            report["initialRest"] = rest_summary(clients)
            verify_cohort()
            if (not initial["acceptance"]["ok"] or report["initialRest"]["errorCount"]
                    or not graceful_shutdowns(report, ("initialShutdown",))):
                report.update(status="failed", acceptance={"ok": False})
                return report_path, report
            report.update(status="initialAccepted", checkpoint=_media_checkpoint(profile_dir, report))
            write_json(report_path, report)
            if args.stop_after_initial:
                return report_path, report
            report["status"] = "running"

        initial = report["phases"][0]
        verify_cohort()
        process, client, sampler = start_daemon(
            paths, profile_dir, run_root / "restart.log", choose_loopback_port()
        )
        clients.append(client)
        warm_shared = client.request(
            "GET", LIBRARY_FILES_PROBE_PATH, timeout_seconds=STATUS_LATENCY_LIMIT_SECONDS
        )
        warm_dirs = client.request(
            "GET", "/library/scan", timeout_seconds=STATUS_LATENCY_LIMIT_SECONDS
        )
        report["warmRestart"] = {
            "sharedFilesTotal": warm_shared["meta"]["total"],
            "hashingCount": warm_dirs.get("hashingCount"),
            "storage": profile_storage_snapshot(profile_dir),
        }
        verify_cohort()
        no_change = run_dynamic_reload_phase(
            label="multiHddNoChangeReload",
            action=lambda: client.request("POST", "/library/scan", {}),
            client=client, process=process, sampler=sampler, counter_keys=counter_keys,
            timeout_seconds=remaining_seconds(), poll_seconds=args.poll_seconds,
            expected_scanned=int(initial["progress"]["scannedCount"]), checkpoint=checkpoint,
        )
        report.pop("inProgressPhase", None)
        no_change["storage"] = profile_storage_snapshot(profile_dir)
        no_change["acceptance"] = media_no_change_acceptance(no_change, initial=initial, cohort=cohort)
        report["phases"].append(no_change)
        report["finalShutdown"] = stop_daemon(process, client)
        process = None
        client = None
        verify_cohort()

        warm = report["warmRestart"]
        global_checks = {
            "readOnlyMode": report["mode"] == "readOnlyExistingMedia",
            "initialAccepted": initial["acceptance"]["ok"] is True,
            "warmCatalogStable": warm["sharedFilesTotal"] == initial["sharedFilesTotal"],
            "warmIdle": warm["hashingCount"] == 0,
            "warmStorageIntact": _media_storage_matches(warm["storage"], cohort),
            "noChangeAccepted": no_change["acceptance"]["ok"] is True,
            "noRestErrors": rest_summary(clients)["errorCount"] == 0,
            "gracefulShutdowns": graceful_shutdowns(report, ("initialShutdown", "finalShutdown")),
            "withinTimeout": time.monotonic() - started <= args.timeout_seconds,
        }
        report["acceptance"] = {
            "ok": all(global_checks.values()),
            "globalChecks": global_checks,
            "phaseResults": [initial["acceptance"]["ok"], no_change["acceptance"]["ok"]],
        }
        report["status"] = "passed" if report["acceptance"]["ok"] else "failed"
    except KeyboardInterrupt:
        report["status"] = "interrupted"
        report["error"] = {"type": "KeyboardInterrupt"}
    except Exception as exc:
        report["status"] = "failed"
        report["error"] = {"type": type(exc).__name__}
        raise
    finally:
        if process is not None:
            report["emergencyShutdown"] = stop_daemon(process, client)
        report["rest"] = rest_summary(clients)
        report["finishedAtUtc"] = utc_now()
        report["elapsedSeconds"] = round(time.monotonic() - started, 3)
        write_json(report_path, report)
    return report_path, report


def describe_media_roots(
    paths: HarnessPaths, roots_file: Path, *, allow_non_hdd: bool
) -> dict[str, object]:
    targets, cohort = _select_media(paths, roots_file.absolute(), allow_non_hdd)
    return {
        "schema": MEDIA_REPORT_SCHEMA,
        "command": "media-describe",
        "mode": "readOnlyExistingMedia",
        "sourceRootCount": len(targets),
        "physicalDiskCount": len(distinct_counter_keys(targets)),
        "cohort": cohort,
        "commands": {"run": "python -B scripts/rust-shared-library-io.py media-run"},
    }


def inspect_partial_media_run(
    paths: HarnessPaths, run_id: str | None
) -> dict[str, object]:
    """Summarize the durable, path-free evidence left by an interrupted run."""

    scenario_root, reports_root = media_campaign_paths(paths)
    runs_root = scenario_root / "runs"
    if run_id:
        run_root = runs_root / run_id
    else:
        candidates = sorted(
            (entry for entry in runs_root.iterdir() if entry.is_dir()),
            key=lambda entry: entry.stat().st_mtime_ns,
            reverse=True,
        )
        if not candidates:
            raise RuntimeError("no retained multi-HDD run exists")
        run_root = candidates[0]
    resolved_run = run_root.resolve(strict=True)
    if resolved_run.parent != runs_root.resolve(strict=True):
        raise RuntimeError("partial inspection target escaped the managed runs root")
    profile_dir = resolved_run / "profile"
    database = profile_dir / rust_metadata.RUST_PROFILE_METADATA_FILE
    if not database.is_file():
        raise RuntimeError("retained multi-HDD run has no metadata database")
    snapshot = profile_storage_snapshot(profile_dir)
    with closing(sqlite3.connect(
        f"file:{database.as_posix()}?mode=ro", uri=True, timeout=30
    )) as connection:
        hash_rows, hash_bytes = connection.execute(
            """
            SELECT COUNT(*), coalesce(sum(k.size_bytes), 0)
            FROM verified_local_content AS c
            JOIN known_files AS k ON k.id = c.known_file_id
            WHERE c.aich_root_verified = 1
              AND length(k.aich_root) = 20
              AND (SELECT COUNT(*) FROM verified_local_md4_hashes
                   WHERE known_file_id = k.id) = c.part_count
              AND (SELECT COUNT(*) FROM verified_local_aich_hashes
                   WHERE known_file_id = k.id) = c.part_count
            """
        ).fetchone()
    log_path = resolved_run / "initial.log"
    log_lines = (
        log_path.read_text(encoding="utf-8", errors="replace").splitlines()
        if log_path.is_file()
        else []
    )
    probe_errors = sum("reached probe limit" in line for line in log_lines)
    error_lines = sum(" ERROR " in line for line in log_lines)
    counts = snapshot["rowCounts"]
    retained_report_path = (
        reports_root / f"rust-shared-library-media-io-{resolved_run.name}.json"
    )
    retained_report: dict[str, object] = {}
    if retained_report_path.is_file():
        candidate = json.loads(retained_report_path.read_text(encoding="utf-8"))
        if (
            isinstance(candidate, dict)
            and candidate.get("schema") in {MEDIA_REPORT_SCHEMA, "emulebb.rust-shared-library-media-io.v3"}
            and candidate.get("runId") == resolved_run.name
        ):
            retained_report = candidate
    retained_progress = (
        retained_report.get("inProgressPhase")
        if isinstance(retained_report.get("inProgressPhase"), dict)
        else None
    )
    checks = {
        "hashesCommitted": int(hash_rows) > 0,
        "allKnownRowsHaveHashes": int(hash_rows) == int(counts.get("knownFiles") or 0),
        "activeSourcesCoverHashes": int(counts.get("activeShareSources") or 0)
        >= int(hash_rows),
        "hashIntegrity": int(counts.get("invalidActiveShareIntegrity") or 0) == 0,
        "scanFailures": int(counts.get("scanFailures") or 0) == 0,
        "noUnexpectedErrors": error_lines == probe_errors,
        "noDownloadJobs": counts.get("downloadJobs") == 0,
    }
    return {
        "schema": MEDIA_REPORT_SCHEMA,
        "command": "media-inspect",
        "status": "healthyPartial" if all(checks.values()) else "partialWithErrors",
        "runId": resolved_run.name,
        "profileFingerprint": path_fingerprint(profile_dir),
        "committedHashes": {
            "fileCount": int(hash_rows),
            "totalBytes": int(hash_bytes),
        },
        "storage": snapshot,
        "logs": {
            "lineCount": len(log_lines),
            "errorCount": error_lines,
            "mediaProbeLimitErrorCount": probe_errors,
            "unexpectedErrorCount": error_lines - probe_errors,
        },
        "retainedProgress": retained_progress,
        "checks": checks,
        "limitations": {
            "cleanCompletion": retained_report.get("status") == "passed",
            "liveProgressCountersRetained": retained_progress is not None,
            "perDiskIoDeltasRetained": bool(
                retained_progress
                and isinstance(retained_progress.get("physicalDiskIoDeltas"), dict)
            ),
        },
    }


def describe(paths: HarnessPaths) -> dict[str, object]:
    inventory = physical_disk_inventory()
    target = target_disk(paths, inventory)
    commands = {
        "prepare": "python scripts/rust-shared-library-io.py prepare",
        "run": "python scripts/rust-shared-library-io.py run",
        "lanStartup": "python scripts/rust-shared-library-io.py lan-startup --lan-bind-addr <LAN-IP>",
        "cleanup": "python scripts/rust-shared-library-io.py cleanup --confirm-delete",
    }
    boundary = paths.workspace_root / "workspaces" / "agents"
    if paths.rust_repo.is_relative_to(boundary):
        workstream = paths.rust_repo.relative_to(boundary).parts[0]
        commands = {action: f"python -m emule_workspace test rust-shared-library-io {action} --workstream {workstream}"
                    for action in ("describe", "prepare", "run")}
    return {
        "schema": REPORT_SCHEMA,
        "command": "describe",
        "fixturePath": str(paths.fixture_root),
        "fixtureFingerprint": path_fingerprint(paths.fixture_root),
        "reportDirectory": str(paths.reports_root),
        "stagedExecutable": str(paths.staged_executable) if paths.staged_executable else None,
        "rustSource": str(paths.rust_repo),
        "scenarioRoot": str(paths.scenario_root),
        "fixture": fixture_manifest(
            PRODUCTION_SPEC, status="planned", disk_number=target.get("diskNumber")
        ),
        "targetRoots": [
            {"role": "ssdBaseline"}
            | {
                key: target.get(key)
                for key in (
                    "diskNumber",
                    "counterKey",
                    "mediaType",
                    "busType",
                    "friendlyName",
                    "mountPath",
                )
            }
        ],
        "physicalDisks": inventory,
        "preparationState": (
            {"ownerPresent": paths.owner_path.is_file(),
             "manifest": json.loads(paths.manifest_path.read_text(encoding="utf-8"))}
            if paths.manifest_path.is_file() else {"ownerPresent": paths.owner_path.is_file(), "manifest": None}
        ),
        "commands": commands,
    }


def cleanup(paths: HarnessPaths, *, confirmed: bool) -> dict[str, object]:
    """Delete only this harness's owned profile/fixture tree after confirmation."""

    if not confirmed:
        raise RuntimeError("cleanup requires --confirm-delete")
    expected = paths.output_root / "profiles" / "emulebb-rust-shared-library-io"
    if paths.scenario_root.resolve() != expected.resolve() or not path_is_relative_to(
        paths.scenario_root, paths.output_root
    ):
        raise RuntimeError("cleanup target is not the exact managed scenario root")
    if not paths.owner_path.is_file():
        raise RuntimeError("cleanup refused because the ownership marker is missing")
    owner = json.loads(paths.owner_path.read_text(encoding="utf-8"))
    if owner.get("schema") != OWNER_SCHEMA:
        raise RuntimeError("cleanup refused because the ownership marker is invalid")
    storage.remove_tree(paths.scenario_root)
    return {
        "status": "removed",
        "recoverable": False,
        "targetFingerprint": path_fingerprint(expected),
    }


def extract_container_archive(archive: Path, unpacked: Path) -> Path:
    """Extract an admitted portable archive into a fresh native directory."""
    package = load_script_module("shared_library_portable_package", "smoke-rust-release-package.py")
    unpacked.mkdir(parents=True, exist_ok=False)
    with subprocess.Popen(["zstd", "--decompress", "--stdout", "--", str(archive)],
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE) as process:
        try:
            package._extract_portable_stream(process.stdout, unpacked)
        except BaseException:
            process.kill()
            process.communicate()
            raise
        _, errors = process.communicate()
        if process.returncode:
            raise RuntimeError(f"Campaign archive decompression failed: {errors.decode(errors='replace')[-2000:]}")
    return unpacked / "emulebb-rust/emulebb-rust"


def low_resource_capacity(profile: str) -> tuple[FixtureSpec, dict[str, int]]:
    """Resolve the fixed local workload and kernel budget."""
    memory_mib, files, unfinished, seconds = LOW_RESOURCE_PROFILES[profile]
    spec = FixtureSpec(
        top_directories=files // 100, leaf_directories_per_top=10,
        small_count=files * 8 // 10, medium_count=files * 15 // 100, large_count=files * 5 // 100,
        small_size=4096, medium_size=16384, large_size=65536,
    )
    return spec, {"libraryFiles": files, "memoryBytes": memory_mib * 1024 * 1024,
                  "retainedJobs": files, "incompleteJobs": unfinished, "observationSeconds": seconds}


def _armv7_guest_fixture_target(native_root: Path) -> dict[str, object]:
    """Verify the writable fixture is on the sealed guest's mounted virtio ext4 disk."""
    mount = Path("/run/emulebb-package")
    device = Path("/dev/vda")
    candidates = [entry for entry in _load_psutil().disk_partitions(all=True) if entry.mountpoint == str(mount)]
    if (len(candidates) != 1 or candidates[0].device != str(device) or candidates[0].fstype != "ext4"
            or "rw" not in candidates[0].opts.split(",") or not native_root.is_relative_to(mount)
            or native_root.stat().st_dev != device.stat().st_rdev):
        raise RuntimeError("ARMv7 fixture must use the exact writable virtio ext4 profile mount")
    return {"mountPath": str(mount), "counterKey": "vda", "busType": "virtio", "friendlyName": "Guest profile disk"}


class LowDiskCapacity(TypedDict):
    totalBytes: int
    availableBytes: int
    totalInodes: int
    availableInodes: int


def low_disk_capacity(root: Path) -> LowDiskCapacity:
    stat = os.statvfs(root)
    return {
        "totalBytes": stat.f_blocks * stat.f_frsize,
        "availableBytes": stat.f_bavail * stat.f_frsize,
        "totalInodes": stat.f_files,
        "availableInodes": stat.f_favail,
    }


def _validate_low_disk_post(openapi: dict, route: str, body: dict) -> None:
    operation = openapi["paths"][route.removeprefix("/api/v1")]["post"]
    schema = operation["requestBody"]["content"]["application/json"]["schema"]
    rust_openapi_responses.validate_openapi_schema(openapi, schema, body)


def _low_disk_rest_requests(openapi: dict, incoming: Path) -> dict[str, dict]:
    """Check the exact wire shape before running the resource gate."""
    category = "Low-Resource-Disk-Probe"
    # Replace the sample link, job ID and exact generation with native response values.
    sample_link = f"ed2k://|file|Foundation.Low.Disk.Payload.bin|131072|{'a' * 32}|/"
    requests = {
        "/api/v1/categories": {"name": category, "destinationDir": str(incoming)},
        "/api/v1/downloads": {"source": {"type": "ed2k-link", "link": sample_link},
                              "intent": "stopped", "category": category},
        "/api/v1/downloads/start": {"retryDelivery": {"id": "1", "generation": "1"}},
        "/api/v1/downloads/remove": {"ids": ["1"], "deleteData": True},
    }
    for route, body in requests.items():
        _validate_low_disk_post(openapi, route, body)
    return requests


def _wait_for_open_catalog_fence(profile: Path, offsets: dict[Path, int], expected_files: int,
                                 process: subprocess.Popen[str], evidence: dict) -> int:
    """Select a fresh cut that is still open at the next ordinary catalog poll."""
    first: tuple[int, float] | None = None

    def probe() -> int | None:
        nonlocal first
        if process.poll() is not None:
            raise RuntimeError("The receiver exited before opening the catalog publication fence")
        cuts = diagnostic_logs.catalog_root_fences(profile / "logs", offsets)
        opened = [epoch for epoch, cut in cuts.items()
                  if cut.get("acquired") is True and "settledRootEpoch" not in cut]
        if len(opened) > 1:
            raise RuntimeError("More than one root catalog publication fence is active")
        evidence["settledFencesBeforeArming"] = sum(
            cut.get("acquired") is True and "settledRootEpoch" in cut for cut in cuts.values()
        )
        if not opened:
            first = None
            if completed_reload_from_logs(profile, offsets, expected_files) is not None:
                raise RuntimeError("The catalog scan completed before a sustained open fence could be armed")
            return None
        epoch, now = opened[0], time.monotonic()
        if first is None or epoch != first[0]:
            first = (epoch, now)
        elif now >= first[1] + CATALOG_FENCE_POLL_SECONDS:
            evidence["armingOpenSeconds"] = round(now - first[1], 3)
            return epoch
        return None

    return rust_local_ed2k.wait_for(
        probe, timeout_seconds=INITIAL_SCAN_NO_PROGRESS_SECONDS, interval_seconds=CATALOG_FENCE_POLL_SECONDS,
        description="a fresh catalog publication fence open across consecutive polls", retry_exceptions=(),
    )


def _stage_catalog_overlap_copies(root: Path, spec: FixtureSpec) -> Path:
    """Add one owned copy for each unique file without changing its content."""
    copies = root / "_overlap-memberships-before"
    copies.mkdir()
    device = root.stat().st_dev
    for _, original, size in iter_fixture_files(root, spec):
        sample = original.stat()
        if original.is_symlink() or not original.is_file() or sample.st_size != size or sample.st_dev != device:
            raise RuntimeError("Catalog overlap requires the exact owned baseline fixture")
        target = copies / original.relative_to(root)
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(original, target)
    return copies


def low_resource_disk_recovery(
    root: Path, evidence: dict, *, run_root: Path, receiver_url: str, source_url: str, source_port: int,
    openapi: dict, requests: dict[str, dict], persistence_backpressure: bool = False,
    settle_receiver_catalog: Callable[[], None] | None = None,
) -> None:
    """Drive real delivery through ENOSPC and recover the same verified job."""
    floor = 1024 * 1024
    payload_bytes = native_slot_recycle.PRESSURE_PAYLOAD_BYTES
    before = low_disk_capacity(root)
    if (root.is_symlink() or not root.is_mount() or before["totalBytes"] != 4 * 1024 * 1024
            or before["totalInodes"] != 64 or before["availableBytes"] < floor + payload_bytes
            or not 2 < before["availableInodes"] <= 64):
        raise RuntimeError("Low-disk delivery requires a fresh bounded tmpfs with a 64-inode budget")
    evidence.update(schema="emulebb.rust-low-disk-delivery.v1", before=before, recovered=False)
    incoming, pressure = root / "incoming", root / "pressure"
    incoming.mkdir()
    pressure.mkdir()
    native = _native_transfer_harness()
    key = "minFreeIncomingBytes"
    setting = f"storage.{key}"
    settings_path = "/api/v1/settings"
    snapshot = native.request_document(receiver_url, "GET", settings_path, API_KEY)
    saved = snapshot["data"]["saved"]["storage"][key]
    changed = native.request_document(receiver_url, "PATCH", settings_path, API_KEY,
                                      rust_rest_contract.settings_patch(snapshot, set_values={"storage": {key: floor}}))
    if changed["data"]["effective"]["storage"][key] != floor:
        raise RuntimeError("Low-disk delivery requires the fixed incoming reserve to take effect live")
    evidence["incomingReserveBytes"] = floor
    category_request = requests["/api/v1/categories"]
    native.request_json(receiver_url, "POST", "/api/v1/categories", API_KEY,
                        category_request, expected_statuses=(200,))
    payload_path = run_root / "low-disk-seed" / "Foundation.Low.Disk.Payload.bin"
    payload = native._write_transfer_payload(payload_path, payload_bytes, identity=b"low-resource-disk")
    published = rust_local_ed2k.publish_shared_tree(
        source_url, API_KEY, root=payload_path.parent, file_name=payload_path.name,
    )["sharedFiles"]["matched"]
    file_hash = published["hash"]
    link = rust_local_ed2k.ed2k_link_with_source(published["ed2kLink"], COUPLED_P2P_IP, source_port)
    download = requests["/api/v1/downloads"]
    download["source"]["link"] = link
    _validate_low_disk_post(openapi, "/api/v1/downloads", download)
    if settle_receiver_catalog is not None:
        settle_receiver_catalog()
        attempts: list[dict] = []
        evidence["admissionAttempts"] = attempts
        job_id = native._create_download_job(
            receiver_url, download, file_hash=file_hash, attempts=attempts, require_new_stopped=True, api_key=API_KEY,
        )
    else:
        admission = native.request_json(
            receiver_url, "POST", "/api/v1/downloads", API_KEY, download, expected_statuses=(201,),
        )
        job_id = rust_local_ed2k.require_download_id(admission, expected_hash=file_hash)
    job_path = f"/api/v1/downloads/{job_id}"
    read_pressure: dict = {}
    if persistence_backpressure:
        evidence["readPressure"] = read_pressure

    def read_job(phase: str, deadline: float) -> dict:
        if not persistence_backpressure:
            return native.request_json(receiver_url, "GET", job_path, API_KEY)

        def fetch(timeout: float) -> dict:
            return native.request_document(receiver_url, "GET", job_path, API_KEY, timeout_seconds=timeout)["data"]

        return _persistence_read(fetch, read_pressure.setdefault(phase, {}), deadline=deadline)

    start_attempts: list[dict] = []
    evidence.update(jobId=job_id, hash=file_hash, expectedSha256=payload["sha256"], startAttempts=start_attempts)
    filler_paths = []
    try:
        # Exhaust only inode capacity so the daemon sees enough available bytes
        # to transfer into profile storage. The category output then fails at
        # the real filesystem create call without a timing race.
        for index in range(low_disk_capacity(root)["availableInodes"] + 1):
            filler = pressure / f"{index:03d}.pressure"
            try:
                filler.touch(exist_ok=False)
            except OSError as failure:
                if failure.errno != errno.ENOSPC:
                    raise
                evidence["pressureErrno"] = failure.errno
                break
            filler_paths.append(filler)
        exhausted = low_disk_capacity(root)
        evidence["exhausted"] = exhausted
        if (evidence.get("pressureErrno") != errno.ENOSPC or exhausted["availableInodes"] != 0
                or exhausted["availableBytes"] < floor + payload_bytes):
            raise RuntimeError("Bounded volume did not isolate inode exhaustion from transfer admission")
        native._start_parallel_job(receiver_url, job_id, start_attempts, api_key=API_KEY)
        failure_started = time.monotonic()
        failure_deadline = failure_started + 90
        last_sample = failure_started - 15

        def failed_delivery() -> dict | None:
            nonlocal last_sample
            row = read_job("expectedEnospc", failure_deadline)
            if (row.get("id"), row.get("hash")) != (job_id, file_hash):
                raise RuntimeError("Low-disk readback must identify the exact pressure job")
            fault = row.get("failure") or {}
            if persistence_backpressure:
                latest = {key: row.get(key) for key in ("state", "intent", "waitingReason", "progress",
                                                       "payloadVerified", "observedSourceCounts")}
                latest["failureCode"] = fault.get("code")
                now = time.monotonic()
                if latest != evidence.get("latestJob") or now - last_sample >= 15:
                    sample = {"elapsedSeconds": round(now - failure_started, 3), **latest}
                    evidence["jobSamples"] = (evidence.get("jobSamples", []) + [sample])[-12:]
                    print("regression-256 low-disk job: " + json.dumps(sample, sort_keys=True), file=sys.stderr, flush=True)
                    last_sample = now
                evidence["latestJob"] = latest
            if row["state"] == "completed":
                raise RuntimeError("The low-disk transfer unexpectedly completed while inodes were exhausted")
            if row["state"] != "failed":
                return None
            fault_schema = rust_openapi_responses.openapi_schema_component(openapi, "DownloadFailure")
            rust_openapi_responses.validate_openapi_schema(openapi, fault_schema, fault)
            if (row.get("id") != job_id or row.get("hash") != file_hash or row.get("payloadVerified") is not True
                    or fault.get("code") != "DELIVERY_FAILED"
                    or "os error 28" not in fault.get("message", "").lower()):
                raise RuntimeError("Daemon failure did not prove ENOSPC delivering the verified job")
            retry = row.get("deliveryRetry")
            if not isinstance(retry, dict) or retry.get("mode") != "manual":
                raise RuntimeError("Verified ENOSPC must expose a manual delivery retry")
            retry_schema = rust_openapi_responses.openapi_schema_component(openapi, "DownloadDeliveryRetry")
            rust_openapi_responses.validate_openapi_schema(openapi, retry_schema, retry)
            return {"code": fault["code"], "errno": errno.ENOSPC, "payloadVerified": True,
                    "jobId": job_id, "hash": file_hash, "generation": retry["generation"]}

        evidence["daemonFailure"] = rust_local_ed2k.wait_for(
            failed_delivery, timeout_seconds=max(0, failure_deadline - time.monotonic()), interval_seconds=0.5,
            description="verified payload delivery rejected with ENOSPC", retry_exceptions=(),
        )
    finally:
        for filler in filler_paths:
            filler.unlink()
        evidence["afterPressureRelease"] = low_disk_capacity(root)
    # Retry the exact observed failure once. A general start could obscure a retransfer.
    route = "/api/v1/downloads/start"
    retry_body = {"retryDelivery": {"id": job_id, "generation": evidence["daemonFailure"]["generation"]}}
    _validate_low_disk_post(openapi, route, retry_body)
    evidence["deliveryRetryRequest"] = retry_body
    retried = native.request_document(
        receiver_url, "POST", route, API_KEY, retry_body, expected_statuses=(207,),
    )
    response = rust_openapi_responses.openapi_operation_response(openapi, "POST", "/downloads/start", 207)
    schema = rust_openapi_responses.response_json_schema(response, "POST /downloads/start 207")
    rust_openapi_responses.validate_openapi_schema(openapi, schema, retried)
    result = rust_local_ed2k.require_download_batch(retried, job_id)
    if result.get("status") != "accepted":
        raise RuntimeError("Verified ENOSPC delivery retry did not accept the observed generation")
    evidence["deliveryRetry"] = result
    delivered_path = incoming / payload_path.name
    retry_deadline = time.monotonic() + 90
    delivered = rust_local_ed2k.wait_for_download_completed(
        receiver_url, API_KEY, job_id, expected_hash=file_hash, expected_size=payload_bytes,
        expected_sha256=payload["sha256"], expected_delivery_path=delivered_path, timeout_seconds=90,
        **({"request_detail": lambda: read_job("verifiedDelivery", retry_deadline)} if persistence_backpressure else {}),
    )
    if delivered["deliveryOwnership"] != "owned":
        raise RuntimeError("Low-disk delivery output does not belong to the scenario job")
    evidence["delivery"] = {"jobId": job_id, "hash": file_hash, "sha256": payload["sha256"], "reusedJob": True}
    removal = requests["/api/v1/downloads/remove"]
    removal["ids"] = [job_id]
    _validate_low_disk_post(openapi, "/api/v1/downloads/remove", removal)
    removed = native.request_document(
        receiver_url, "POST", "/api/v1/downloads/remove", API_KEY, removal, expected_statuses=(207,),
    )
    response = rust_openapi_responses.openapi_operation_response(openapi, "POST", "/downloads/remove", 207)
    schema = rust_openapi_responses.response_json_schema(response, "POST /downloads/remove 207")
    rust_openapi_responses.validate_openapi_schema(openapi, schema, removed)
    if rust_local_ed2k.require_download_batch(removed, job_id).get("status") != "accepted":
        raise RuntimeError("Low-disk transfer could not retire its copied output")

    retirement_deadline = time.monotonic() + 60

    def retired() -> bool | None:
        try:
            read_job("retirement", retirement_deadline)
        except rust_local_ed2k.RustRestFailure as error:
            if error.status != 404 or error.response_error.get("code") != "NOT_FOUND":
                raise
            response = rust_openapi_responses.openapi_operation_response(openapi, "GET", "/downloads/{id}", 404)
            schema = rust_openapi_responses.response_json_schema(response, "GET /downloads/{id} 404")
            rust_openapi_responses.validate_openapi_schema(openapi, schema, {"error": error.response_error})
            return True if not delivered_path.exists() else None
        return None

    rust_local_ed2k.wait_for(retired, timeout_seconds=60, interval_seconds=0.5,
                            description="low-disk fixture retirement", retry_exceptions=())
    snapshot = native.request_document(receiver_url, "GET", settings_path, API_KEY)
    restored = native.request_document(
        receiver_url, "PATCH", settings_path, API_KEY, rust_rest_contract.restore_settings_patch(snapshot, {setting: saved}),
    )
    if restored["data"]["saved"]["storage"][key] != saved:
        raise RuntimeError("Low-disk delivery did not restore the receiver's original free-space reserve")
    evidence["recovered"] = True


def run_low_resource_campaign(
    paths: HarnessPaths, spec: FixtureSpec, profile: str, capacity: dict[str, int], result: dict,
    *, guest_fixture_target: dict[str, object] | None = None, catalog_overlap: bool = False,
    workstream_contract: tuple[Path, str] | None = None,
) -> None:
    """Exercise the small fixture and a same-profile transfer restart inside one cap."""
    files, jobs, unfinished = (capacity[key] for key in ("libraryFiles", "retainedJobs", "incompleteJobs"))
    expected = {"downloadJobs": jobs, "unfinishedDownloads": unfinished,
                "completedDownloads": jobs - unfinished, "startedDownloads": 0}
    def stage(name: str) -> None:
        result["firstBlocker"] = name
        print(f"{profile}: {name}", file=sys.stderr, flush=True)

    low_disk_root = Path("/emulebb-low-disk")
    disk_contract = None
    if result["gate"]:
        stage("low-disk-contract")
        contract = rust_openapi_responses.OPENAPI_CONTRACT_PATH
        toolchain = json.loads((paths.rust_repo / "tools/ci-toolchain.json").read_text(encoding="utf-8"))
        if hashlib.sha256(contract.read_bytes()).hexdigest() != toolchain["openapi_sha256"]:
            raise RuntimeError("Low-disk proof requires the exact Rust source OpenAPI pin")
        # A pre-merge ARMv7 run also pins the clean Tooling companion.
        # Exercise its active wire contract without altering the source pin.
        if workstream_contract is not None:
            contract, provider_sha256 = workstream_contract
            if (guest_fixture_target is None or not catalog_overlap
                    or hashlib.sha256(contract.read_bytes()).hexdigest() != provider_sha256):
                raise RuntimeError("The local ARMv7 overlap requires its exact workstream OpenAPI pin")
            result["workstreamOpenApiSha256"] = provider_sha256
        openapi = rust_openapi_responses.load_openapi_document(contract)
        disk_contract = (openapi, _low_disk_rest_requests(openapi, low_disk_root / "incoming"))

    stage("fixture")
    result["preparation"] = prepare_fixture(paths, allow_non_ssd=True, spec=spec, guest_fixture_target=guest_fixture_target)
    run_root = paths.runs_root / "low-resource"
    run_root.mkdir(parents=True)
    profile_dir = run_root / "receiver"
    log_path = run_root / "receiver.log"
    port = choose_loopback_port()
    clients: list[RestClient] = []
    process = client = sampler = None
    transfer: dict = {}
    result["transfer"] = transfer
    duration = capacity["observationSeconds"]
    started = time.monotonic()
    sustained_samples = 0
    read_pressure: dict = {}
    if guest_fixture_target is not None:
        result["resourceReadPressure"] = read_pressure

    def observe_read(path: str) -> dict:
        if guest_fixture_target is None:
            return client.request("GET", path, timeout_seconds=15)
        route = path.split("?", 1)[0]
        return _persistence_read(lambda timeout: client.request("GET", path, timeout_seconds=timeout),
                                 read_pressure.setdefault(route, {}), deadline=time.monotonic() + 15)

    def library_pages() -> None:
        rows = rust_rest_contract.iter_library_files(
            observe_read, view="shared", limit=50,
        )
        if len(list(islice(rows, 51))) != 51:
            raise RuntimeError("Small library did not expose a continuation page")

    def restart(*, job_id: str, file_hash: str, payload: dict, timeout_seconds: float) -> tuple:
        nonlocal process, client, sampler
        stage("verified-partial")
        native = _native_transfer_harness()
        base_url = client.base_url.removesuffix("/api/v1")
        size = int(payload["sizeBytes"])
        path = f"/downloads/{job_id}/parts?limit=200"

        def partial(stopped: bool) -> dict | None:
            pages = client.request("GET", path)
            if pages.get("meta", {}).get("hasMore") is not False:
                raise RuntimeError("Partial verification requires all parts in the bounded page")
            data = {"download": client.request("GET", f"/downloads/{job_id}"), "parts": pages.get("data")}
            snapshot = rust_rest_contract.verified_partial_snapshot(
                data, download_id=job_id, expected_hash=file_hash, expected_size=size,
            )
            if snapshot and (not stopped or (snapshot["intent"] == "stopped" and snapshot["state"] == "stopped")):
                return snapshot
            return None

        def wait_partial(stopped: bool) -> dict:
            return rust_local_ed2k.wait_for(
                lambda: partial(stopped), timeout_seconds=min(90, timeout_seconds),
                interval_seconds=0.5, description="low-resource verified partial checkpoint",
                retry_exceptions=(),
            )

        wait_partial(False)
        stopped = native.request_document(
            base_url, "POST", "/api/v1/downloads/stop", API_KEY, {"ids": [job_id]}, expected_statuses=(207,),
        )
        if rust_local_ed2k.require_download_batch(stopped, job_id).get("status") != "accepted":
            raise RuntimeError("Low-resource partial download did not stop")
        before = wait_partial(True)
        transfer["partialBeforeRestart"] = before
        stage("restart")
        shutdown = stop_daemon(process, client)
        transfer["preRestartShutdown"] = shutdown
        if shutdown.get("method") != "rest" or shutdown.get("exitCode") != 0:
            raise RuntimeError("Receiver pre-restart shutdown was not graceful")
        stored = native._verify_stored_partial(profile_dir / "temp", job_id, payload, before)
        process, client, sampler = start_configured_daemon(
            paths, profile_dir, run_root / "receiver-restart.log", rest_address="127.0.0.1", rest_port=port,
        )
        transfer["restartSeconds"] = client.startup_seconds
        clients.append(client)
        after = partial(True)
        if after != before or native._verify_stored_partial(profile_dir / "temp", job_id, payload, after) != stored:
            raise RuntimeError("Receiver restart changed the persisted verified partial")
        transfer["partialAfterRestart"] = after
        stage("transfer-resume")
        reactivate_low_resource_receiver(native, base_url, transfer)
        native._start_parallel_job(base_url, job_id, transfer["startAttempts"], api_key=API_KEY)
        return client, sampler

    def catalog_readback(offsets, budget, physical_files, *, read_pressure=None):
        def fetch(method: str, path: str, *, timeout_seconds: float) -> dict:
            return _persistence_read(
                lambda timeout: client.request(method, path, timeout_seconds=timeout),
                read_pressure.setdefault(path.split("?", 1)[0], {}), deadline=time.monotonic() + timeout_seconds,
            )

        settled = wait_for_reload(
            label="lowResourceCatalog", client=client, process=process, sampler=sampler, disk_counter_key=None,
            expected_scanned=physical_files, completion_logs=(profile_dir, offsets),
            timeout_seconds=INITIAL_SCAN_NO_PROGRESS_SECONDS, poll_seconds=0.5, initial_budget=budget,
            read_request=fetch if read_pressure is not None else None,
        )
        if settled["sharedFilesTotal"] != files:
            raise RuntimeError("The full settled receiver catalog differs from the expected logical count")
        return {
            "sharedFilesTotal": settled["sharedFilesTotal"], "elapsedSeconds": settled["elapsedSeconds"],
            "completionSource": settled["completionSource"], "running": settled["settledProgress"]["running"],
            "pending": settled["settledProgress"]["pending"], "physicalFilesScanned": settled["progress"]["scannedCount"],
        }

    def request_catalog() -> None:
        client.request("POST", "/library/scan", {}, timeout_seconds=STATUS_LATENCY_LIMIT_SECONDS)

    def prove_low_disk(source_url: str, source_port: int) -> None:
        stage("low-disk-recovery")
        disk: dict = {}
        result["boundedFilesystem"] = disk
        assert disk_contract is not None
        openapi, requests = disk_contract

        def settle_catalog() -> None:
            stage("low-disk-catalog")
            offsets = reload_log_offsets(profile_dir)
            budget = InitialScanBudget(time.monotonic(), files, spec.total_bytes)
            request_catalog()
            disk["receiverCatalog"] = catalog_readback(
                offsets, budget, files, read_pressure=disk.setdefault("preparationReadPressure", {}),
            )
            stage("low-disk-recovery")

        low_resource_disk_recovery(
            low_disk_root, disk, run_root=run_root, receiver_url=client.base_url.removesuffix("/api/v1"),
            source_url=source_url, source_port=source_port, openapi=openapi, requests=requests,
            **({"persistence_backpressure": True, "settle_receiver_catalog": settle_catalog}
               if guest_fixture_target is not None else {}),
        )
        result["retainedAfterLowDisk"] = retained_download_observation(client, expected)
        if not result["retainedAfterLowDisk"]["ok"]:
            raise RuntimeError("The low-disk transfer did not restore the exact retained cohort")

    def prove_catalog_overlap() -> None:
        stage("multipart-catalog-preparation")
        witness: dict = {}
        result["multipartOverlap"] = witness
        logs = profile_dir / "logs"
        database = profile_dir / rust_metadata.RUST_PROFILE_METADATA_FILE
        native = _native_transfer_harness()
        base = client.base_url.removesuffix("/api/v1")
        physical_files = files * 2
        physical_bytes = spec.total_bytes * 2
        seed_file = run_root / "multipart-source" / "Foundation.Catalog.Overlap.Payload.bin"
        retained_timeout = observe_read("/settings")["effective"]["network"]["connections"]["connectTimeoutSeconds"]
        if retained_timeout != result["overlapPeerAllowanceSeconds"]:
            raise RuntimeError("The restarted receiver lost the effective controlled-peer allowance")
        roots = list(rust_rest_contract.iter_library_roots(observe_read))
        matched = [row for row in roots if _normalized_path_key(row["path"]) == _normalized_path_key(paths.fixture_root)]
        if len(matched) != 1 or matched[0]["watchEnabled"] is not True or matched[0]["managed"] is not False:
            raise RuntimeError("Catalog overlap requires the previously proven owned watcher")
        root = matched[0]

        def set_watcher(enabled: bool) -> None:
            updated = client.request("PATCH", f"/library/roots/{root['id']}", {"watchEnabled": enabled},
                                     timeout_seconds=STATUS_LATENCY_LIMIT_SECONDS)
            if (updated["id"] != root["id"] or updated["watchEnabled"] is not enabled
                    or _normalized_path_key(updated["path"]) != _normalized_path_key(paths.fixture_root)):
                raise RuntimeError("Catalog overlap changed the synthetic root identity or watcher setting")

        load_prepared_manifest(paths)
        set_watcher(False)
        print(f"regression-256: preparing {files} owned membership copies", file=sys.stderr, flush=True)
        copies = _stage_catalog_overlap_copies(paths.fixture_root, spec)
        witness["membershipFixture"] = {"watcherDisabled": True, "aliasFiles": files}
        offsets = reload_log_offsets(profile_dir)
        budget = InitialScanBudget(time.monotonic(), physical_files, physical_bytes)
        request_catalog()
        witness["preparedCatalog"] = catalog_readback(
            offsets, budget, physical_files, read_pressure=witness.setdefault("preparationReadPressure", {}),
        )
        if not any(cut.get("acquired") is True and cut.get("settledRootEpoch") == epoch + 1
                   for epoch, cut in diagnostic_logs.catalog_root_fences(logs, offsets).items()):
            raise RuntimeError("The patched daemon must report its complete catalog fence")

        stage("multipart-hydration")
        with native_slot_recycle.HeldHashsetPeer() as peer:
            file_hash, port = peer.stage(seed_file)
            size = native_slot_recycle.OVERLAP_PAYLOAD_BYTES
            seed_link = f"ed2k://|file|{seed_file.name}|{size}|{file_hash}|/"
            body = {"intent": "stopped", "source": {"type": "ed2k-link", "link":
                    rust_local_ed2k.ed2k_link_with_source(seed_link, COUPLED_P2P_IP, port)}}
            witness.update(fileHash=file_hash, payloadBytes=size, payloadSha256=peer.sha256, partHashes=peer.part_hashes,
                           admissionAttempts=[], startAttempts=[])
            job_id = native._create_download_job(base, body, file_hash=file_hash, attempts=witness["admissionAttempts"],
                                                 require_new_stopped=True, api_key=API_KEY)
            witness["jobId"] = job_id
            native._start_parallel_job(base, job_id, witness["startAttempts"], api_key=API_KEY)
            peer.wait_for_hashset_request(time.monotonic() + 120)

            def read_manifest() -> dict:
                row = rust_metadata.read_download_job_manifest(database, job_id)
                if (row is None or (row["job_id"], row["file_hash"], row["file_size"]) != (job_id, file_hash, size)
                        or row["storage_path_id"] is None or row["selected_temp_path_id"] is None or row["completed"]):
                    raise RuntimeError("The prepared peer must belong to the exact hydrated unfinished job")
                return {"jobId": job_id, "fileHash": file_hash, "generation": row["execution_generation"],
                        "storagePathId": row["storage_path_id"], "selectedTempPathId": row["selected_temp_path_id"],
                        "md4Acquired": row["md4_hashset_acquired"], "partHashes": row["md4_hashset"]}

            before = read_manifest()
            if before["md4Acquired"] is not False or before["partHashes"]:
                raise RuntimeError("The hydrated job already owns MD4 before the controlled response")
            witness["hydration"] = before
            witness["hashsetRequestReady"] = True
            print("regression-256: hydrated multipart MD4 request held before scan", file=sys.stderr, flush=True)
            moved = copies.with_name("_overlap-memberships-after")
            if moved.exists():
                raise RuntimeError("Select a fresh synthetic catalog membership target")
            copies.rename(moved)
            witness["membershipFixture"]["aliasesMoved"] = files

            stage("multipart-catalog-overlap")
            offsets = reload_log_offsets(profile_dir)
            budget = InitialScanBudget(time.monotonic(), physical_files, physical_bytes)
            request_catalog()
            epoch = _wait_for_open_catalog_fence(profile_dir, offsets, physical_files, process, witness)
            witness["armedRootEpoch"] = epoch
            peer.release_hashset(time.monotonic() + STATUS_LATENCY_LIMIT_SECONDS)
            witness["hashsetReleased"] = True
            print(f"regression-256: matching multipart MD4 response released at root epoch {epoch}", file=sys.stderr, flush=True)

            witness["readPressure"] = {}
            witness["catalog"] = catalog_readback(offsets, budget, physical_files, read_pressure=witness["readPressure"])
            witness["settledRootEpoch"] = diagnostic_logs.catalog_root_fences(logs, offsets).get(epoch, {}).get("settledRootEpoch")
            witness.update(diagnostic_logs.md4_catalog_publication(logs, offsets, job_id=job_id, file_hash=file_hash, epoch=epoch))
            armv7_resource_admission.require_catalog_overlap(witness, job_id=job_id, file_hash=file_hash)
            after = read_manifest()
            witness["persistedHashset"] = after
            if (before["generation"] != witness["wait"]["generation"]
                    or after != {**before, "md4Acquired": True, "partHashes": peer.part_hashes}):
                raise RuntimeError("The admitted generation did not persist the exact released MD4 hashset")

            stage("multipart-delivery")
            witness["servedBytes"] = peer.serve_payload(90)
            delivered_path = profile_dir / "incoming" / seed_file.name
            delivered = rust_local_ed2k.wait_for_download_completed(
                base, API_KEY, job_id, expected_hash=file_hash, expected_size=size,
                expected_sha256=peer.sha256, expected_delivery_path=delivered_path, timeout_seconds=90,
            )
            if delivered["deliveryOwnership"] != "owned":
                raise RuntimeError("The overlap fixture delivery is not owned by its exact admitted job")
            witness["delivery"] = {"jobId": job_id, "fileHash": file_hash, "ownership": "owned", "sha256": peer.sha256}
        removed = native.request_document(base, "POST", "/api/v1/downloads/remove", API_KEY,
                                           {"ids": [job_id], "deleteData": True}, expected_statuses=(207,))
        outcome = rust_local_ed2k.require_download_batch(removed, job_id)
        if outcome.get("status") != "accepted" or outcome.get("httpStatus") != 202:
            raise RuntimeError("The overlap fixture retirement was not admitted")
        deadline = time.monotonic() + 120

        def retired() -> bool | None:
            try:
                _persistence_read(
                    lambda timeout: native.request_document(base, "GET", f"/api/v1/downloads/{job_id}", API_KEY,
                                                           timeout_seconds=timeout),
                    witness.setdefault("retirementReadPressure", {}), deadline=deadline,
                )
            except rust_local_ed2k.RustRestFailure as error:
                if error.status != 404 or error.response_error.get("code") != "NOT_FOUND":
                    raise
                return True if not delivered_path.exists() else None
            return None

        rust_local_ed2k.wait_for(retired, timeout_seconds=120, interval_seconds=0.5,
                                description="exact multipart fixture retirement", retry_exceptions=())
        witness["jobRetired"] = True
        set_watcher(True)
        witness["watcherRestored"] = True
        witness["baselineRestored"] = retained_download_observation(client, expected)
        if not witness["baselineRestored"]["ok"]:
            raise RuntimeError("The multipart fixture did not restore the exact retained cohort")


    try:
        stage("startup")
        peer_allowance = armv7_resource_admission.OVERLAP_PEER_ALLOWANCE_SECONDS
        process, client, sampler = start_daemon(
            paths, profile_dir, log_path, port, retained_downloads=jobs,
            unfinished_downloads=unfinished, p2p_bind_ip=COUPLED_P2P_IP,
            **({"peer_connect_timeout_seconds": peer_allowance} if catalog_overlap else {}),
        )
        result["startupSeconds"] = client.startup_seconds
        clients.append(client)
        if catalog_overlap:
            settings = observe_read("/settings")
            retained_timeout = settings["effective"]["network"]["connections"]["connectTimeoutSeconds"]
            if retained_timeout != peer_allowance:
                raise RuntimeError("The sealed overlap peer requires its effective connection observation allowance")
            result["overlapPeerAllowanceSeconds"] = retained_timeout
        stage("library-and-history")
        result["retainedDownloadFixture"] = retained_download_observation(client, expected)
        if not result["retainedDownloadFixture"]["ok"]:
            raise RuntimeError("Low-resource retained fixture differed from its profile")
        client.request("POST", "/library/roots", {"path": str(paths.fixture_root), "watchEnabled": True})
        guest_scan = InitialScanBudget(time.monotonic(), files, spec.total_bytes) if guest_fixture_target else None
        try:
            initial = wait_for_reload(
                label="lowResourceInitial", client=client, process=process, sampler=sampler,
                disk_counter_key=None, expected_scanned=files, poll_seconds=0.5,
                timeout_seconds=INITIAL_SCAN_NO_PROGRESS_SECONDS if guest_scan else 180, initial_budget=guest_scan,
            )
        finally:
            if guest_scan is not None:
                result["initialScanProgress"] = {
                    "idleLimitSeconds": INITIAL_SCAN_NO_PROGRESS_SECONDS, "highWater": guest_scan.high_water,
                    "creditedSeconds": round(guest_scan.credited_seconds, 3),
                }
        result["initialCatalog"] = initial["sharedFilesTotal"]
        if initial["sharedFilesTotal"] != files:
            raise RuntimeError("Low-resource shared catalog differed from its profile")
        library_pages()
        stage("transfer-and-watcher" if result["gate"] else "transfer")
        run_coupled_reload(
            paths=paths, run_root=run_root, client=client, process=process, sampler=sampler,
            profile_dir=profile_dir, receiver_log_path=log_path, evidence=transfer,
            reload_args={"timeout_seconds": 480, "poll_seconds": 0.5},
            require_hashing_overlap=False, watch_root=paths.fixture_root if result["gate"] else None,
            low_resource_restart=restart, retained_expected=expected,
            low_disk_transfer=prove_low_disk if result["gate"] else None,
            **({"productive_guest": True} if guest_fixture_target else {}),
        )
        if catalog_overlap:
            prove_catalog_overlap()
        stage("sustained-rest")
        while True:
            observe_read("/stats")
            library_pages()
            sampler.maybe_sample()
            sustained_samples += 1
            elapsed = time.monotonic() - started
            if elapsed >= duration and (guest_fixture_target is None or sustained_samples >= 2):
                break
            print(f"{profile}: {elapsed:.0f}/{duration}s, REST and library paging responding", file=sys.stderr, flush=True)
            time.sleep(min(15, duration - elapsed) if elapsed < duration else 15)
        stage("shutdown")
        result["observationSeconds"] = elapsed
        result["sustainedRestSamples"] = sustained_samples
        result["receiverShutdown"] = stop_daemon(process, client)
        if result["receiverShutdown"].get("method") != "rest" or result["receiverShutdown"].get("exitCode") != 0:
            raise RuntimeError("Final receiver shutdown was not graceful")
        result.update(status="passed", acceptance={"ok": True}, firstBlocker=None)
    finally:
        if "receiverShutdown" not in result:
            result["receiverShutdown"] = stop_daemon(process, client)
        if sampler is not None:
            result["receiverProcess"] = sampler.summary()
        result["rest"] = {**_get_latency_summary(clients),
                          "errorCount": sum(len(source.errors) for source in clients)}


def run_container_campaign(args: argparse.Namespace, *, armv7_guest: bool = False,
                           catalog_overlap: bool = False,
                           workstream_contract: tuple[Path, str] | None = None) -> dict[str, object]:
    """Admit a verified archive and reuse the full campaign inside a capped container."""
    from .build_provenance import require_clean_git_source

    profile = getattr(args, "resource_profile", None)
    verify_warm_reuse = getattr(args, "verify_warm_reuse", False)
    if profile and verify_warm_reuse:
        raise ValueError("Warm reuse verification requires a full library campaign")
    target = getattr(args, "target", LIBRARY_CONTAINER_AMD64_TARGET)
    platforms = ({"armv7-unknown-linux-gnueabihf": ("armv7l",)}
                 if armv7_guest else LIBRARY_CONTAINER_TARGETS)
    if target not in platforms:
        raise ValueError("Unsupported Linux library campaign target")
    if armv7_guest and (profile != "regression-256" or args.hosted_disk_preflight):
        raise ValueError("The native ARMv7 guest only supports the local 256 MiB regression")
    if catalog_overlap and not armv7_guest:
        raise ValueError("Catalog overlap requires the sealed ARMv7 regression")
    if workstream_contract is not None and not catalog_overlap:
        raise ValueError("A workstream API contract requires the sealed ARMv7 overlap guest")
    arm64 = target == LIBRARY_CONTAINER_ARM64_TARGET
    if arm64 and profile != "regression-256":
        raise ValueError("ARM64 library campaigns require --resource-profile regression-256")
    if profile:
        if args.larger_host or args.persistence_policy is not None or (args.hosted_disk_preflight and not arm64):
            raise ValueError("Low-resource profiles require a standard package without a persistence override. "
                             "These profiles support hosted disk preflight for ARM64 regression.")
        spec, capacity = low_resource_capacity(profile)
        memory_bytes, cpus = capacity["memoryBytes"], 1
    else:
        spec, memory_bytes, cpus = container_capacity(
            args.library_files, larger_host=args.larger_host, persistence_policy=args.persistence_policy,
        )
        capacity = {"libraryFiles": spec.file_count, "memoryBytes": memory_bytes,
                    "retainedJobs": RETAINED_DOWNLOAD_EXPECTED["downloadJobs"]}
    if sys.platform != "linux":
        raise RuntimeError("Container campaign requires native Linux execution")
    machine = platform.machine().lower()
    if machine not in platforms[target]:
        raise RuntimeError(f"Container campaign target {target} does not match the native Linux machine {machine}")
    output = get_workspace_output_root().resolve()
    native, reports = args.native_root.resolve(), args.report_root.resolve()
    archive, rust_repo = args.archive.resolve(), args.rust_repo.resolve()
    archive_root = Path("/qualification-inputs/release") if armv7_guest else output
    if (not native.is_relative_to(output) or native == output
            or not reports.is_relative_to(output) or reports.is_relative_to(native)
            or not archive.is_relative_to(archive_root) or not archive.is_file()):
        raise RuntimeError("Container campaign paths must stay in their owned output boundaries")
    if not native.is_dir() or any(item.name != "tmp" for item in native.iterdir()):
        raise RuntimeError("Container campaign requires a fresh native volume")
    if require_clean_git_source(rust_repo, label="container Rust").revision != args.source_sha:
        raise RuntimeError("Container Rust source differs from the admitted archive")
    reports.mkdir(parents=True, exist_ok=True)
    result = {"schema": "emulebb.rust-container-campaign.v1", "status": "running",
              "capacityTarget": capacity, "target": target,
              "qualificationScope": {"containerLimitsEnforced": False}, "acceptance": {"ok": False}}
    if profile:
        result.update(profile=profile, gate=profile == "regression-256", firstBlocker="kernel-budget")
    policy_evidence = None
    if args.persistence_policy is not None:
        policy_evidence = {"requested": args.persistence_policy, "observed": None, "verified": False, "usage": None}
        result["persistencePolicy"] = policy_evidence
    before = None
    writeback = None
    advisory_workload_failure = False
    try:
        before = rust_cgroup_budget.sample_budget()
        if before is None or not rust_cgroup_budget.matches_target(before, memory_bytes, cpus=cpus):
            raise RuntimeError("Container campaign kernel limits do not match the required budget")
        if profile and set(before.get("cpuThrottling", {})) != set(rust_cgroup_budget.CPU_THROTTLE_COUNTERS):
            raise RuntimeError("Low-resource campaign requires kernel CPU throttling counters")
        if args.hosted_disk_preflight:
            if profile:
                result["firstBlocker"] = "hosted-disk-preflight"
            # WHY: the runner's advertised SSD does not describe the free space
            # on the Docker volume after the archive and runtime image arrive.
            reserve = HOSTED_LIBRARY_DISK_RESERVE_BYTES
            disk = {"fixtureBytes": spec.total_bytes, "reserveBytes": reserve,
                    "nativeFreeBytes": shutil.disk_usage(native).free,
                    "reportFreeBytes": shutil.disk_usage(reports).free}
            disk["admitted"] = (disk["nativeFreeBytes"] >= spec.total_bytes + reserve
                                and disk["reportFreeBytes"] >= reserve)
            result["hostedDiskPreflight"] = disk
            if policy_evidence is not None:
                writeback = storage.FixtureWriteback()
                result["fixtureWriteback"] = writeback.evidence()
            admission = {"schema": "emulebb.rust-hosted-library-disk-admission.v1",
                         "sourceSha": args.source_sha, "target": target, "capacityTarget": capacity, "kernelBudget": before,
                         "hostedDiskPreflight": disk, "persistencePolicy": args.persistence_policy}
            if writeback is not None:
                admission["fixtureWriteback"] = result["fixtureWriteback"]
            write_json(reports / "hosted-disk-admission.json", admission)
            if not disk["admitted"]:
                raise RuntimeError("Hosted runner does not have space for the fixture and working data")
        if profile:
            result["firstBlocker"] = "archive"
        package = load_script_module("shared_library_portable_package", "smoke-rust-release-package.py")
        manifest = package._verify_package_manifest(
            archive, args.source_sha, args.version, target,
            expected_schema=(package.PERSISTENCE_QUALIFICATION_PACKAGE_SCHEMA if policy_evidence is not None
                             else package.RELEASE_PACKAGE_SCHEMA),
        )
        unpacked = native / "runtime"
        executable = extract_container_archive(archive, unpacked)
        if armv7_guest:
            if workstream_contract is not None and (
                manifest.get("channel") != "development" or manifest.get("origin") != "local-development"
            ):
                raise RuntimeError("A workstream contract cannot qualify a hosted package")
            package._verify_portable_port(executable.parent, manifest, package.PORTABLE_PORTS["linux", "armv7"])
        scenario = native / "scenario"
        paths = HarnessPaths(
            workspace_root=get_required_emule_workspace_root(), output_root=output, rust_repo=rust_repo,
            scenario_root=scenario, fixture_root=scenario / "fixture/library",
            manifest_path=scenario / "fixture-manifest.json",
            owner_path=scenario / ".emulebb-rust-shared-library-io-owner.json",
            runs_root=scenario / "runs", reports_root=reports / "campaign",
            staged_executable=executable,
        )
        if profile:
            result.update(sourceSha=args.source_sha, archiveSha256=manifest["sha256"])
            # The controller can disappear with the process tree during OOM.
            # Retain admission outside the disposable native volume before any
            # campaign phase can allocate additional workload memory.
            write_json(reports / "container-admission.json", {
                "schema": "emulebb.rust-low-resource-admission.v1", "profile": profile,
                "capacityTarget": capacity, "target": target, "sourceSha": args.source_sha,
                "archiveSha256": manifest["sha256"],
                "kernelBudget": before,
            })
            if armv7_guest:
                result["firstBlocker"] = "guest-profile-mount"
                guest_fixture_target = _armv7_guest_fixture_target(native)
                run_low_resource_campaign(paths, spec, profile, capacity, result,
                                          guest_fixture_target=guest_fixture_target, catalog_overlap=catalog_overlap,
                                          workstream_contract=workstream_contract)
            else:
                run_low_resource_campaign(paths, spec, profile, capacity, result)
            return result
        result["coupledPreflight"] = {}
        run_coupled_preflight(paths, native / "preflight", result["coupledPreflight"], prove_kad=True)
        # Docker's physical backing may be opaque. Retain the actual inventory;
        # this campaign qualifies resource limits and correctness, not SSD speed.
        controller = _load_psutil().Process(os.getpid())
        result["controllerMemory"] = {"beforePreparationWorkingSetBytes": int(controller.memory_info().rss)}

        def record_preparation_memory(phase: str, count: int) -> dict:
            counters = rust_cgroup_budget.sample_memory_pressure()
            if counters:
                evidence = {"phase": phase, "preparedFiles": count, "counters": counters}
                print("fixtureMemory: " + json.dumps(evidence, sort_keys=True), flush=True)
            return counters

        result["preparation"] = prepare_fixture(
            paths, allow_non_ssd=True, spec=spec,
            observe_progress=lambda count: record_preparation_memory("writing", count),
            writeback=writeback,
        )
        result["controllerMemory"]["afterPreparationWorkingSetBytes"] = int(controller.memory_info().rss)
        checkpoint = record_preparation_memory("before-campaign", spec.file_count)
        if checkpoint:
            result["controllerMemory"]["cgroupBeforeCampaign"] = checkpoint
        campaign_args = build_parser().parse_args(["run", "--allow-non-ssd"])
        campaign_args.verify_warm_reuse = verify_warm_reuse
        report_path, report = run_campaign(
            paths, campaign_args, spec=spec, memory_bytes=memory_bytes,
            larger_host=args.larger_host, persistence_policy_evidence=policy_evidence,
            productive_initial_scan=(policy_evidence is not None and not args.larger_host
                                     and not args.hosted_disk_preflight),
        )
        if policy_evidence is not None and (policy_evidence["verified"] is not True or policy_evidence["usage"] is None):
            raise RuntimeError("Container campaign did not verify the receiver persistence policy and usage")
        result.update(status=report["status"], campaignReport=str(report_path),
                      sourceSha=args.source_sha, archiveSha256=manifest["sha256"],
                      acceptance={"ok": report.get("acceptance", {}).get("ok") is True})
    except BaseException as error:
        result.update(status="failed", error=type(error).__name__)
        advisory_workload_failure = (
            profile == "advisory-128" and isinstance(error, (RuntimeError, TimeoutError))
            and result["firstBlocker"] not in {"kernel-budget", "archive", "fixture"}
        )
        if not advisory_workload_failure:
            raise
        result["failureMessage"] = str(error)
    finally:
        # Cover extraction and fixture preparation as well as all daemon phases.
        workload_completed = result["status"] == "passed"
        rust_cgroup_budget.finish_report(result, before, memory_bytes=memory_bytes, cpus=cpus)
        if profile and before is not None:
            kernel = result["kernelResourceBudget"]
            counters = kernel.get("cpuThrottlingDelta", {})
            accounting_available = (set(counters) == set(rust_cgroup_budget.CPU_THROTTLE_COUNTERS)
                                    and all(n >= 0 for n in counters.values()))
            if not accounting_available:
                result.update(status="failed", acceptance={"ok": False})
            if result["status"] == "failed" and result["firstBlocker"] is None:
                result["firstBlocker"] = "kernel-resource-accounting"
            oom_seen = kernel.get("checks", {}).get("noOomEvents") is False
            if (profile == "advisory-128" and result["status"] == "failed" and accounting_available
                    and result["qualificationScope"]["containerLimitsEnforced"]
                    and (advisory_workload_failure or (workload_completed and oom_seen))):
                result["status"] = "advisoryFailed"
        write_json(reports / "container-result.json", result)
    return result


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rust-repo", type=Path)
    parser.add_argument("--registered-stage", action="store_true")
    subparsers = parser.add_subparsers(dest="command", required=True)
    subparsers.add_parser(
        "describe",
        help="show disks, paths, and the exact fixture plan without creating it",
    )
    prepare = subparsers.add_parser(
        "prepare", help="create or resume the deterministic 100k-file SSD fixture"
    )
    prepare.add_argument("--allow-non-ssd", action="store_true")
    run = subparsers.add_parser(
        "run", help="run initial, warm/no-change, and mutation characterization phases"
    )
    run.add_argument("--timeout-seconds", type=float, default=DEFAULT_TIMEOUT_SECONDS)
    run.add_argument("--poll-seconds", type=float, default=2.0)
    run.add_argument(
        "--watcher-timeout-seconds",
        type=float,
        default=DEFAULT_WATCHER_TIMEOUT_SECONDS,
    )
    run.add_argument(
        "--watcher-poll-seconds",
        type=float,
        default=DEFAULT_WATCHER_POLL_SECONDS,
    )
    run.add_argument("--allow-non-ssd", action="store_true")
    run.add_argument("--watcher-replay-from", help="copy an owned verified baseline for focused watcher/restart proof; excludes initial hashing qualification")
    container = subparsers.add_parser("container-run", help="run the full campaign from a verified native archive")
    container.add_argument("--archive", type=Path, required=True)
    container.add_argument("--source-sha", required=True)
    container.add_argument("--version", required=True)
    container.add_argument("--target", choices=LIBRARY_CONTAINER_TARGETS, default=LIBRARY_CONTAINER_AMD64_TARGET,
                           help="Require a native runtime and archive for this GNU target")
    container.add_argument("--native-root", type=Path, required=True)
    container.add_argument("--report-root", type=Path, required=True)
    for command in (run, container):
        command.add_argument("--verify-warm-reuse", action="store_true",
                             help="Require an extra same-process reload with explicit catalog reuse and bounded staging")
    capacity = container.add_mutually_exclusive_group(required=True)
    capacity.add_argument("--library-files", type=int, choices=(50_000, 100_000))
    capacity.add_argument("--resource-profile", choices=LOW_RESOURCE_PROFILES)
    container.add_argument("--persistence-policy", choices=PERSISTENCE_POLICIES,
                           help="Select and verify the coupled receiver's qualification policy")
    container.add_argument("--larger-host", action="store_true",
                           help="Use 4 GiB and eight CPUs with the 100000-file policy comparison")
    container.add_argument("--hosted-disk-preflight", action="store_true",
                           help="Reserve working space in the measured Docker volume before extracting the archive")
    heap = subparsers.add_parser("container-heap-profile", help="diagnostic copied-profile watcher replay; never workload qualification")
    heap.add_argument("--archive", type=Path, required=True)
    heap.add_argument("--source-sha", required=True)
    heap.add_argument("--version", required=True)
    heap.add_argument("--source-receipt", type=Path, required=True)
    heap.add_argument("--report-root", type=Path, required=True)
    lan_startup = subparsers.add_parser(
        "lan-startup",
        help=(
            "prove local eD2K/Kad connectivity and publication while the 100k "
            "initial scan is still running"
        ),
    )
    lan_startup.add_argument("--lan-bind-addr", required=True)
    lan_startup.add_argument(
        "--timeout-seconds",
        type=float,
        default=DEFAULT_LAN_STARTUP_TIMEOUT_SECONDS,
    )
    lan_startup.add_argument("--poll-seconds", type=float, default=1.0)
    lan_startup.add_argument("--rest-ready-timeout-seconds", type=float, default=60.0)
    lan_startup.add_argument(
        "--kad-observe-seconds", type=int, default=0,
        help="after startup overlap, sample isolated Kad discovery for 300 to 604800 seconds (0 disables)",
    )
    lan_startup.add_argument("--kad-sample-seed", type=int, default=720, help="unsigned 32-bit fixture seed")
    lan_startup.add_argument("--allow-non-ssd", action="store_true")
    lan_startup.add_argument("--ed2k-server-repo")
    lan_startup.add_argument("--ed2k-server-exe")
    offerfiles_scale = subparsers.add_parser(
        "offerfiles-scale",
        help=(
            "prove negotiated 100k OFFERFILES pacing, cancellation, reconnect, "
            "and memory bounds"
        ),
    )
    offerfiles_scale.add_argument("--lan-bind-addr", required=True)
    offerfiles_scale.add_argument(
        "--timeout-seconds",
        type=float,
        default=DEFAULT_OFFERFILES_SCALE_TIMEOUT_SECONDS,
    )
    offerfiles_scale.add_argument("--poll-seconds", type=float, default=0.25)
    offerfiles_scale.add_argument("--cancel-after-batches", type=int, default=3)
    offerfiles_scale.add_argument("--settle-seconds", type=float, default=2.0)
    offerfiles_scale.add_argument("--allow-non-ssd", action="store_true")
    offerfiles_scale.add_argument("--ed2k-server-repo")
    offerfiles_scale.add_argument("--ed2k-server-exe")
    offerfiles_scale.add_argument(
        "--resume-run-id",
        help="resume a retained run after its accepted cold-scan checkpoint",
    )
    mixed = subparsers.add_parser("mixed-transfer",
                                  help="verify transfer, upload polling and Kad persistence on the host")
    mixed.add_argument("--measure-webui", action="store_true",
                       help="measure the embedded Downloads view with the installed headless Chromium")
    media_describe = subparsers.add_parser(
        "media-describe",
        help="check bounded private media directories using only filesystem metadata",
    )
    media_describe.add_argument(
        "--roots-file", type=Path, default=DEFAULT_MEDIA_ROOTS_FILE
    )
    media_describe.add_argument("--allow-non-hdd", action="store_true")
    media_run = subparsers.add_parser(
        "media-run",
        help="run initial and warm scans of complete, quiescent media directories within per-disk limits",
    )
    media_run.add_argument("--roots-file", type=Path, default=DEFAULT_MEDIA_ROOTS_FILE)
    media_run.add_argument("--timeout-seconds", type=float, default=12 * 60 * 60)
    media_run.add_argument("--poll-seconds", type=float, default=2.0)
    media_run.add_argument("--minimum-disks", type=int, default=2)
    media_run.add_argument("--allow-non-hdd", action="store_true")
    handoff = media_run.add_mutually_exclusive_group()
    handoff.add_argument("--stop-after-initial", action="store_true",
                         help="retain a stopped profile after an accepted initial scan")
    handoff.add_argument("--resume-run-id", help="run the warm phase of an accepted multi-HDD checkpoint")
    media_inspect = subparsers.add_parser(
        "media-inspect",
        help="inspect durable path-free evidence from an interrupted media run",
    )
    media_inspect.add_argument("--run-id")
    cleanup_parser = subparsers.add_parser(
        "cleanup", help="remove only the owned fixture/profile tree"
    )
    cleanup_parser.add_argument("--confirm-delete", action="store_true")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.command == "container-heap-profile":
            from .rust_library_heap_profile import run
            result = run(args)
            print(json.dumps(result, indent=2, sort_keys=True))
            return 0 if result["status"] == "diagnosticComplete" else 1
        if args.command == "container-run":
            result = run_container_campaign(args)
            print(json.dumps(result, indent=2, sort_keys=True))
            return 0 if result["status"] in ("passed", "advisoryFailed") else 1
        paths = resolve_paths(rust_repo=args.rust_repo, registered_stage=args.registered_stage,
                              require_runtime=args.command not in {"describe", "prepare"})
        if args.command == "describe":
            result = describe(paths)
        elif args.command == "prepare":
            result = prepare_fixture(paths, allow_non_ssd=args.allow_non_ssd)
        elif args.command == "mixed-transfer":
            report_path = run_mixed_transfer(paths, measure_webui=args.measure_webui)
            result = {"status": "passed", "reportPath": str(report_path)}
        elif args.command == "run":
            if (
                args.timeout_seconds <= 0
                or args.poll_seconds <= 0
                or args.watcher_timeout_seconds <= 0
                or args.watcher_poll_seconds <= 0
            ):
                raise RuntimeError("timeouts and poll interval must be positive")
            report_path, report = run_campaign(paths, args)
            result = {
                "status": report["status"],
                "reportPath": str(report_path),
                "reportFingerprint": path_fingerprint(report_path),
            }
        elif args.command == "lan-startup":
            if (
                args.timeout_seconds <= 0
                or args.poll_seconds <= 0
                or args.rest_ready_timeout_seconds <= 0
            ):
                raise RuntimeError(
                    "LAN startup timeouts and poll interval must be positive"
                )
            report_path, report = run_lan_startup_campaign(paths, args)
            result = {
                "status": report["status"],
                "reportPath": str(report_path),
                "reportFingerprint": path_fingerprint(report_path),
            }
        elif args.command == "offerfiles-scale":
            if (
                args.timeout_seconds <= 0
                or args.poll_seconds <= 0
                or args.cancel_after_batches <= 0
                or args.settle_seconds <= 0
            ):
                raise RuntimeError(
                    "OFFERFILES scale timeout, poll, cancellation, and settle values must be positive"
                )
            report_path, report = run_offerfiles_scale_campaign(paths, args)
            result = {
                "status": report["status"],
                "reportPath": str(report_path),
                "reportFingerprint": path_fingerprint(report_path),
            }
        elif args.command == "media-describe":
            result = describe_media_roots(
                paths, args.roots_file, allow_non_hdd=args.allow_non_hdd
            )
        elif args.command == "media-run":
            if (
                not math.isfinite(args.timeout_seconds) or args.timeout_seconds <= 0
                or not math.isfinite(args.poll_seconds) or args.poll_seconds <= 0
                or args.minimum_disks < 2
            ):
                raise RuntimeError(
                    "media timeout/poll must be positive and minimum disks at least two"
                )
            report_path, report = run_media_campaign(paths, args)
            result = {
                "status": report["status"],
                "runId": report["runId"],
                "reportFingerprint": path_fingerprint(report_path),
            }
        elif args.command == "media-inspect":
            result = inspect_partial_media_run(paths, args.run_id)
        elif args.command == "cleanup":
            result = cleanup(paths, confirmed=args.confirm_delete)
        else:  # pragma: no cover - argparse enforces this
            raise RuntimeError(f"unsupported command: {args.command}")
        print(json.dumps(result, indent=2, sort_keys=True))
        if result.get("status") == "interrupted":
            return 130
        return 0 if result.get("status") not in {"failed"} else 1
    except (
        OSError,
        RuntimeError,
        ValueError,
        TimeoutError,
        urllib.error.URLError,
    ) as exc:
        # Storage APIs and external topology tools can include private paths.
        message = type(exc).__name__ if args.command.startswith("media-") else str(exc)
        print(f"ERROR: {message}", file=sys.stderr)
        return 1


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
