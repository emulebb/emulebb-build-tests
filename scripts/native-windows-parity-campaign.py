"""Build and run the CI-054 native Windows Rust/MFC parity campaign."""

from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import IO, Sequence

SCRIPT_PATH = Path(__file__).resolve()
REPO_ROOT = SCRIPT_PATH.parent.parent
WORKSPACE_ROOT = REPO_ROOT.parent.parent
BUILD_REPO = WORKSPACE_ROOT / "repos" / "emulebb-build"
RUST_REPO = WORKSPACE_ROOT / "repos" / "emulebb-rust"
MFC_REPO = WORKSPACE_ROOT / "workspaces" / "workspace" / "app" / "emulebb-main"

if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from emule_test_harness import converged_live_wire as clw  # noqa: E402
from emule_test_harness.native_parity_inputs import (  # noqa: E402
    load_ed2k_link_fixture,
    load_native_parity_config,
    load_shared_path_fixture,
)
from emule_test_harness.paths import get_required_emule_workspace_root, get_workspace_output_root  # noqa: E402


@dataclass(frozen=True)
class StepResult:
    name: str
    return_code: int
    proof_sha256: str | None = None


@dataclass(frozen=True)
class NativeInputPin:
    """Stable private identity of every ignored native-campaign input."""

    download_count: int
    shared_path_count: int
    config_content_digest: str
    download_content_digest: str
    shared_paths_content_digest: str
    download_path_digest: str
    shared_paths_path_digest: str


@dataclass(frozen=True)
class PriorStageProvenance:
    """Validated reusable build/deterministic evidence from one prior report."""

    report_digest: str
    build_steps: tuple[StepResult, ...]
    deterministic_steps: tuple[StepResult, ...]


@dataclass(frozen=True)
class CompletionSet:
    """Private completed-file identities from one client/connectivity recording."""

    expected_count: int
    files: tuple[tuple[str, int, str], ...]


class IncompleteCompletionEvidence(RuntimeError):
    """The recording is valid but did not complete every pinned fixture."""


REQUIRED_COMPLETION_RECORDINGS = frozenset(
    {"upnp-rust", "upnp-mfc", "firewalled-rust", "firewalled-mfc"}
)
CAPTURE_CONTINUE_CODES = frozenset({0, 1, 3})
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
ED2K_RE = re.compile(r"^[0-9a-f]{32}$")
CAMPAIGN_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,95}$")
WINDOWS_RESERVED_NAMES = frozenset(
    {"CON", "PRN", "AUX", "NUL"}
    | {f"COM{index}" for index in range(1, 10)}
    | {f"LPT{index}" for index in range(1, 10)}
)
FRESH_BUILD_STEP_NAMES = tuple(f"fresh-build-{index}" for index in range(1, 6))
CAMPAIGN_CASES = ("upnp", "firewalled")
CAMPAIGN_CLIENTS = ("rust", "mfc")
LIVE_STEP_NAMES = tuple(
    name
    for case in CAMPAIGN_CASES
    for name in (*(f"capture-{case}-{client}" for client in CAMPAIGN_CLIENTS), f"offline-{case}")
)
CAMPAIGN_SCHEMA = "native_windows_parity_campaign_v3"
CATALOG_STEP = "deterministic-catalog"
STOCK_STEP = "deterministic-stock-oracle"
DETERMINISTIC_STEP_NAMES = (CATALOG_STEP, STOCK_STEP)
DETERMINISTIC_RECEIPTS = {
    CATALOG_STEP: Path("stage-evidence/protocol-catalog.json"),
    STOCK_STEP: Path("stage-evidence/stock-oracle/stock-protocol-oracle-proof-result.json"),
}
STOCK_PROOF_PACKAGES = (
    "emulebb-ed2k", "emulebb-kad-dht", "emulebb-kad-net", "emulebb-kad-proto", "emulebb-core",
)


def _utc_stamp() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")


def _validated_campaign_name(value: str) -> str:
    """Require one privacy-safe leaf below the output-root reports directory."""

    if (
        value in {".", ".."}
        or ".." in value
        or value.rstrip(". ") != value
        or CAMPAIGN_NAME_RE.fullmatch(value) is None
        or value.split(".", 1)[0].upper() in WINDOWS_RESERVED_NAMES
    ):
        raise RuntimeError(
            "Campaign must be one short ASCII leaf using letters, digits, dot, dash, or underscore."
        )
    return value


def _offline_result_requires_abort(return_code: int) -> bool:
    """Stop public execution once the offline evidence reader is not trustworthy."""

    return return_code not in CAPTURE_CONTINUE_CODES


def build_commands(python: str = sys.executable) -> tuple[tuple[str, ...], ...]:
    common = ("--platform", "x64", "--build-output-mode", "ErrorsOnly")
    return (
        (
            python, "-m", "emule_workspace", "build", "clients", "--client", "emulebb-rust",
            "--config", "Release", *common, "--clean",
        ),
        (
            python, "-m", "emule_workspace", "build", "clients", "--client", "emulebb-rust",
            "--config", "Release", *common, "--diagnostics",
        ),
        (
            python, "-m", "emule_workspace", "build", "app", "--variant", "main",
            "--config", "Debug", *common, "--clean",
        ),
        (
            python, "-m", "emule_workspace", "build", "app", "--variant", "main",
            "--config", "Release", *common, "--clean",
        ),
        (
            python, "-m", "emule_workspace", "build", "app", "--variant", "main",
            "--config", "Release", *common, "--diagnostics", "--clean",
        ),
    )


def _run(command: Sequence[str], *, cwd: Path, stdout: IO[str] | None = None) -> int:
    return subprocess.run(tuple(command), cwd=cwd, check=False, stdout=stdout).returncode


def _git(repo: Path, *args: str) -> str:
    completed = subprocess.run(
        ("git", *args), cwd=repo, check=True, capture_output=True, text=True
    )
    return completed.stdout.strip()


def require_clean_current_repositories(*, fetch: bool = True) -> dict[str, str]:
    repositories = {
        "build_tests": REPO_ROOT,
        "rust": RUST_REPO,
        "build": BUILD_REPO,
        "mfc": MFC_REPO,
    }
    revisions: dict[str, str] = {}
    for name, repo in repositories.items():
        if fetch:
            _git(repo, "fetch", "--prune")
        if _git(repo, "status", "--porcelain"):
            raise RuntimeError(f"Campaign repository {name} has uncommitted changes.")
        try:
            behind = int(_git(repo, "rev-list", "--count", "HEAD..@{upstream}"))
        except subprocess.CalledProcessError as exc:
            raise RuntimeError(f"Campaign repository {name} has no usable upstream.") from exc
        if behind:
            raise RuntimeError(f"Campaign repository {name} is behind its upstream.")
        revisions[name] = _git(repo, "rev-parse", "HEAD")
    return revisions


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _stable_file_digest(path: Path, *, label: str) -> str:
    """Hash one private input while rejecting an in-progress rewrite."""

    try:
        before = path.stat()
        digest = _sha256(path)
        after = path.stat()
    except OSError:
        raise RuntimeError(f"The operator-local {label} could not be pinned.") from None
    if (before.st_size, before.st_mtime_ns) != (after.st_size, after.st_mtime_ns):
        raise RuntimeError(f"The operator-local {label} changed while it was pinned.")
    return digest


def _private_path_digest(path: Path) -> str:
    """Fingerprint a resolved private path without retaining it in evidence."""

    return hashlib.sha256(str(path.resolve()).casefold().encode("utf-8")).hexdigest()


def pin_native_inputs(inputs_path: Path) -> NativeInputPin:
    """Pin config plus both fixtures while keeping paths and contents private."""

    config_digest = _stable_file_digest(
        inputs_path, label="native campaign configuration"
    )
    config = load_native_parity_config(inputs_path)
    download_digest = _stable_file_digest(
        config.ed2k_links_file,
        label="download fixture",
    )
    downloads = load_ed2k_link_fixture(config.ed2k_links_file)
    if (
        _stable_file_digest(config.ed2k_links_file, label="download fixture")
        != download_digest
    ):
        raise RuntimeError(
            "The operator-local download fixture changed while it was pinned."
        )
    shared_paths_digest = _stable_file_digest(
        config.shared_paths_file,
        label="shared-path fixture",
    )
    shared_paths = load_shared_path_fixture(config.shared_paths_file)
    if (
        _stable_file_digest(config.shared_paths_file, label="shared-path fixture")
        != shared_paths_digest
    ):
        raise RuntimeError(
            "The operator-local shared-path fixture changed while it was pinned."
        )
    if (
        _stable_file_digest(inputs_path, label="native campaign configuration")
        != config_digest
    ):
        raise RuntimeError(
            "The operator-local native campaign configuration changed while it was pinned."
        )
    return NativeInputPin(
        download_count=len(downloads),
        shared_path_count=len(shared_paths),
        config_content_digest=config_digest,
        download_content_digest=download_digest,
        shared_paths_content_digest=shared_paths_digest,
        download_path_digest=_private_path_digest(config.ed2k_links_file),
        shared_paths_path_digest=_private_path_digest(config.shared_paths_file),
    )


def _validated_stage_steps(
    payload: dict[str, object],
    *,
    stage: str,
    expected_names: tuple[str, ...],
) -> tuple[StepResult, ...]:
    stage_provenance = payload.get("stageProvenance")
    section = stage_provenance.get(stage) if isinstance(stage_provenance, dict) else None
    if not isinstance(section, dict) or section.get("validated") is not True:
        raise RuntimeError(f"Prior provenance does not validate its {stage} stage.")
    mode = section.get("mode")
    source_digest = section.get("sourceReportSha256")
    if (
        mode not in ("executed", "reused")
        or (mode == "reused" and (not isinstance(source_digest, str) or not SHA256_RE.fullmatch(source_digest)))
        or (mode == "executed" and "sourceReportSha256" in section)
    ):
        raise RuntimeError(f"Prior provenance has invalid {stage} stage origin.")
    rows = section.get("steps")
    if not isinstance(rows, list):
        raise RuntimeError(f"Prior provenance has no {stage} step evidence.")

    parsed: list[StepResult] = []
    for row in rows:
        if not isinstance(row, dict):
            raise RuntimeError(f"Prior provenance has malformed {stage} step evidence.")
        name = row.get("name")
        return_code = row.get("returnCode")
        proof_digest = row.get("proofSha256")
        if (
            not isinstance(name, str)
            or type(return_code) is not int
            or (stage == "build" and "proofSha256" in row)
            or (stage == "deterministic" and (not isinstance(proof_digest, str) or not SHA256_RE.fullmatch(proof_digest)))
        ):
            raise RuntimeError(f"Prior provenance has malformed {stage} step evidence.")
        parsed.append(StepResult(name, return_code, proof_digest))
    if not _stage_passed(parsed, expected_names):
        raise RuntimeError(
            f"Prior provenance does not prove a complete, ordered {stage} stage."
        )
    return tuple(parsed)


def _stage_passed(steps: Sequence[StepResult], expected_names: Sequence[str]) -> bool:
    return tuple(step.name for step in steps) == tuple(expected_names) and all(
        step.return_code == 0 for step in steps
    )


def _deterministic_receipt_digest(name: str, directory: Path, revisions: dict[str, str]) -> str:
    """Require the exact passing material from the two maintained deterministic tools."""

    path = directory / DETERMINISTIC_RECEIPTS[name]
    digest = _stable_file_digest(path, label=name)
    payload = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(payload, dict):
        raise RuntimeError(f"{name} did not emit an evidence object.")
    if name == CATALOG_STEP:
        if payload.get("schema") != "emulebb-build-tests.protocol-parity-catalog-report" or payload.get("valid") is not True:
            raise RuntimeError("Protocol catalog receipt failed validation.")
    else:
        source_revisions = {"rust": revisions["rust"], "builder": revisions["build"], "harness": revisions["build_tests"]}
        checks = payload.get("checks")
        requirements = checks.get("stock_protocol_oracle_requirements") if isinstance(checks, dict) else None
        rows = payload.get("rustProofExecutions")
        if (
            payload.get("suite") != "stock-protocol-oracle-proof"
            or payload.get("status") != "passed"
            or payload.get("sourceRevisions") != source_revisions
            or not isinstance(requirements, dict)
            or not all(requirements.get(field) is True for field in (
                "allRequirementsPassed", "rustProofExecutionRequired", "rustProofExecutionsPassed",
            ))
            or not isinstance(rows, list)
            or not all(isinstance(row, dict) and row.get("status") == "passed" and type(row.get("returnCode")) is int
                       and row["returnCode"] == 0 for row in rows)
            or tuple(row.get("package") for row in rows) != STOCK_PROOF_PACKAGES
        ):
            raise RuntimeError("Stock oracle receipt does not prove all selected Rust package executions.")
    if _stable_file_digest(path, label=name) != digest:
        raise RuntimeError(f"{name} receipt changed while it was validated.")
    return digest


def validate_prior_stage_provenance(
    report_path: Path,
    *,
    current_revisions: dict[str, str],
    current_binary_provenance: dict[str, dict[str, object]],
    require_build: bool,
    require_deterministic: bool,
) -> PriorStageProvenance:
    """Validate and import requested stage evidence from a prior campaign report."""

    try:
        report_digest = _stable_file_digest(
            report_path, label="prior provenance report"
        )
        payload = json.loads(report_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        raise RuntimeError("The prior provenance report is not valid JSON.") from None
    if not isinstance(payload, dict):
        raise RuntimeError("The prior provenance report must contain one JSON object.")
    if payload.get("schema") != CAMPAIGN_SCHEMA:
        raise RuntimeError("The prior provenance report has an unsupported schema.")
    if payload.get("sourceRevisions") != current_revisions:
        raise RuntimeError(
            "Prior provenance source revisions do not match the current campaign."
        )
    if payload.get("binaryProvenance") != current_binary_provenance:
        raise RuntimeError(
            "Prior provenance binaries do not match the staged campaign binaries."
        )
    build_steps = (
        _validated_stage_steps(
            payload,
            stage="build",
            expected_names=FRESH_BUILD_STEP_NAMES,
        )
        if require_build
        else ()
    )
    deterministic_steps = (
        _validated_stage_steps(
            payload,
            stage="deterministic",
            expected_names=DETERMINISTIC_STEP_NAMES,
        )
        if require_deterministic
        else ()
    )
    for step in deterministic_steps:
        if _deterministic_receipt_digest(step.name, report_path.parent, current_revisions) != step.proof_sha256:
            raise RuntimeError("Prior provenance deterministic receipt digest does not match.")
    if (
        _stable_file_digest(report_path, label="prior provenance report")
        != report_digest
    ):
        raise RuntimeError(
            "The prior provenance report changed while it was validated."
        )
    return PriorStageProvenance(
        report_digest=report_digest,
        build_steps=build_steps,
        deterministic_steps=deterministic_steps,
    )


def stage_provenance_section(
    *,
    reused: bool,
    steps: Sequence[StepResult],
    expected_names: Sequence[str],
    source_report_digest: str | None = None,
) -> dict[str, object]:
    """Render self-contained, path-free proof for one campaign stage."""

    section: dict[str, object] = {
        "mode": "reused" if reused else "executed",
        "validated": _stage_passed(steps, expected_names),
        "steps": [
            {
                "name": step.name,
                "returnCode": step.return_code,
                **({"proofSha256": step.proof_sha256} if step.proof_sha256 is not None else {}),
            }
            for step in steps
        ],
    }
    if reused:
        if not steps and source_report_digest is None:
            section["mode"] = "not-reached"
            return section
        if (
            source_report_digest is None
            or SHA256_RE.fullmatch(source_report_digest) is None
        ):
            raise RuntimeError(
                "Reused stage provenance requires a valid report digest."
            )
        section["sourceReportSha256"] = source_report_digest
    return section


def _new_recording(
    campaign_dir: Path,
    client: str,
    previous: set[Path],
) -> Path:
    current = set(campaign_dir.glob(f"{client}-*.zip"))
    created = current - previous
    if len(created) != 1:
        raise RuntimeError("The capture did not create exactly one new recording archive.")
    return created.pop()


def load_completion_set(recording: Path, expected_count: int) -> CompletionSet:
    """Read private completion identities without returning them in campaign output."""

    with zipfile.ZipFile(recording) as archive:
        names = [name for name in archive.namelist() if name.casefold().endswith("results.json")]
        if len(names) != 1:
            raise RuntimeError("The recording does not contain exactly one results document.")
    private_path = (
        recording.with_name(f"{recording.stem}-private-artifacts")
        / "completion-private.json"
    )
    if not private_path.is_file():
        raise RuntimeError("The recording is missing its private completion sidecar.")
    section = json.loads(private_path.read_text(encoding="utf-8"))
    if not isinstance(section, dict) or section.get("required") is not True:
        raise RuntimeError("The recording did not opt in to native completion evidence.")
    if section.get("expectedCount") != expected_count:
        raise RuntimeError("The recording completion count does not match the pinned fixture.")
    rows = section.get("files")
    if not isinstance(rows, list) or len(rows) != expected_count:
        raise IncompleteCompletionEvidence(
            "The recording does not contain every required completion."
        )

    files: list[tuple[str, int, str]] = []
    seen: set[str] = set()
    for row in rows:
        if not isinstance(row, dict):
            raise RuntimeError("The recording contains malformed completion evidence.")
        action_id = str(row.get("actionId") or "")
        size_bytes = row.get("sizeBytes")
        ed2k_hash = str(row.get("ed2kHash") or "").casefold()
        sha256 = str(row.get("sha256") or "").casefold()
        if (
            not action_id
            or action_id in seen
            or row.get("status") != "verified"
            or row.get("sizeVerified") is not True
            or row.get("ed2kVerified") is not True
            or not isinstance(size_bytes, int)
            or isinstance(size_bytes, bool)
            or size_bytes <= 0
            or ED2K_RE.fullmatch(ed2k_hash) is None
            or SHA256_RE.fullmatch(sha256) is None
        ):
            raise RuntimeError("The recording contains malformed completion evidence.")
        seen.add(action_id)
        files.append((action_id, size_bytes, sha256))
    return CompletionSet(expected_count=expected_count, files=tuple(sorted(files)))


def compare_cross_case_completions(
    completion_sets: dict[str, CompletionSet], expected_count: int
) -> dict[str, object]:
    """Require four equivalent completion sets while emitting no content digests."""

    findings: list[str] = []
    if set(completion_sets) != REQUIRED_COMPLETION_RECORDINGS:
        findings.append("completion-recordings-missing")
    structurally_complete = not findings
    if structurally_complete and any(
        completion.expected_count != expected_count
        or len(completion.files) != expected_count
        for completion in completion_sets.values()
    ):
        findings.append("completion-count-mismatch")
        structurally_complete = False

    equivalent = False
    if structurally_complete:
        values = list(completion_sets.values())
        equivalent = all(completion.files == values[0].files for completion in values[1:])
        if not equivalent:
            findings.append("completion-set-mismatch")
    return {
        "complete": structurally_complete,
        "equivalent": equivalent,
        "scope": "all-four-recordings-private-sha256",
        "expectedFileCount": expected_count,
        "recordingCount": len(completion_sets),
        "findings": findings,
    }


def adjudicate_campaign(
    steps: list[StepResult],
    completion_acceptance: dict[str, object],
    *,
    fixture_unchanged: bool,
    stages_valid: bool,
) -> tuple[str, int]:
    """Reduce stage results with fixture/completion acceptance as hard gates."""

    return_codes = [step.return_code for step in steps]
    harness_step_failed = any(
        step.return_code != 0 and step.name.startswith("fresh-build-")
        or step.return_code != 0 and step.name.startswith("deterministic-")
        or step.return_code == 2 and step.name.startswith("capture-")
        or step.return_code == 2 and step.name.startswith("offline-")
        or step.return_code != 0 and step.name.startswith("fixture-pin-")
        or step.return_code != 0 and step.name.startswith("completion-evidence-")
        for step in steps
    )
    if (
        not stages_valid
        or harness_step_failed
        or any(code > 3 for code in return_codes)
        or not fixture_unchanged
    ):
        return "harness-failure", 2
    capture_divergence = any(
        step.return_code == 1 and step.name.startswith("capture-") for step in steps
    )
    if completion_acceptance.get("complete") is not True:
        if capture_divergence:
            return "divergence", 1
        if 3 in return_codes:
            return "inconclusive-external", 3
        return "harness-failure", 2
    if completion_acceptance.get("equivalent") is not True:
        return "divergence", 1
    if any(
        step.return_code == 1 and step.name.startswith("offline-")
        or step.return_code == 1 and step.name.startswith("capture-")
        for step in steps
    ):
        return "divergence", 1
    if 3 in return_codes:
        return "inconclusive-external", 3
    live_steps = [step for step in steps if step.name.startswith(("capture-", "offline-"))]
    if not _stage_passed(live_steps, LIVE_STEP_NAMES):
        return "harness-failure", 2
    return "parity", 0


def collect_binary_provenance(output_root: Path) -> dict[str, dict[str, object]]:
    binaries = {
        "rust_regular_release": clw.resolve_rust_regular_exe(output_root),
        "rust_diagnostics_release": clw.resolve_rust_diagnostics_exe(output_root),
        "mfc_debug": output_root / "builds/app/main/x64/Debug/standard/bin/emulebb.exe",
        "mfc_regular_release": output_root / "builds/app/main/x64/Release/standard/bin/emulebb.exe",
        "mfc_diagnostics_release": clw.resolve_mfc_diagnostics_exe(output_root),
    }
    provenance: dict[str, dict[str, object]] = {}
    for name, path in binaries.items():
        if not path.is_file():
            raise RuntimeError(f"Fresh build did not stage required binary {name}.")
        provenance[name] = {
            "path": str(path),
            "sizeBytes": path.stat().st_size,
            "sha256": _sha256(path),
        }
    return provenance


def sanitized_binary_provenance(
    provenance: dict[str, dict[str, object]], output_root: Path
) -> dict[str, dict[str, object]]:
    """Remove absolute operator paths while retaining reproducible binary identity."""

    sanitized: dict[str, dict[str, object]] = {}
    for role, row in provenance.items():
        path = Path(str(row["path"])).resolve()
        try:
            staged_path = str(path.relative_to(output_root.resolve()))
        except ValueError as exc:
            raise RuntimeError("A staged binary is outside the workspace output root.") from exc
        sanitized[role] = {
            "stagedPath": staged_path,
            "sizeBytes": row["sizeBytes"],
            "sha256": row["sha256"],
        }
    return sanitized


def deterministic_commands(summary_dir: Path) -> tuple[tuple[str, ...], ...]:
    return (
        (sys.executable, str(REPO_ROOT / "scripts/validate-protocol-catalog.py"), "--format", "json"),
        (
            sys.executable,
            str(REPO_ROOT / "scripts/stock-protocol-oracle-proof.py"),
            "--execute-rust-proofs",
            "--artifacts-dir", str((summary_dir / DETERMINISTIC_RECEIPTS[STOCK_STEP]).parent),
        ),
    )


def run_deterministic_step(
    name: str, command: Sequence[str], summary_dir: Path, revisions: dict[str, str],
) -> StepResult:
    path = summary_dir / DETERMINISTIC_RECEIPTS[name]
    if name == CATALOG_STEP:
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("x", encoding="utf-8") as stdout:
            code = _run(command, cwd=REPO_ROOT, stdout=stdout)
    else:
        code = _run(command, cwd=REPO_ROOT)
    if code != 0:
        return StepResult(name, code)
    try:
        return StepResult(name, 0, _deterministic_receipt_digest(name, summary_dir, revisions))
    except (OSError, RuntimeError, ValueError):
        return StepResult(name, 2)


def _capture_command(*, client: str, case: str, campaign: str, inputs: Path) -> tuple[str, ...]:
    return (
        sys.executable,
        str(REPO_ROOT / "scripts/soak-scripted-capture.py"),
        "--client", client,
        "--route", "direct",
        "--connectivity", case,
        "--campaign", campaign,
        "--inputs", str(inputs),
        "--fresh-profile",
    )


def _offline_command(rust_recording: Path, mfc_recording: Path) -> tuple[str, ...]:
    """Bind offline adjudication to the two archives created by this run."""

    return (
        sys.executable,
        str(REPO_ROOT / "scripts/soak-offline-diff.py"),
        "--rust", str(rust_recording),
        "--mfc", str(mfc_recording),
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inputs", type=Path, default=REPO_ROOT / "live-wire-inputs.local.json")
    parser.add_argument("--campaign", default=None)
    parser.add_argument("--skip-build", action="store_true")
    parser.add_argument("--skip-deterministic", action="store_true")
    parser.add_argument(
        "--prior-provenance",
        type=Path,
        help=(
            "Prior native-parity summary proving the exact source revisions, staged "
            "binaries, and every skipped stage. Required with either skip option."
        ),
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if get_required_emule_workspace_root().resolve() != WORKSPACE_ROOT:
        raise RuntimeError("The native parity campaign requires its canonical workspace checkout.")
    local_address = os.environ.get("X_LOCAL_IP", "").strip()
    if not local_address:
        raise RuntimeError("X_LOCAL_IP must be inherited for the native campaign.")
    output_root = get_workspace_output_root()
    inputs = args.inputs.resolve()
    if not inputs.is_file():
        raise RuntimeError("The ignored native campaign input file is missing.")
    if (args.skip_build or args.skip_deterministic) and args.prior_provenance is None:
        raise RuntimeError(
            "--prior-provenance is required with --skip-build or --skip-deterministic."
        )
    if (
        not args.skip_build
        and not args.skip_deterministic
        and args.prior_provenance is not None
    ):
        raise RuntimeError("--prior-provenance is only valid when a stage is skipped.")

    input_pin = pin_native_inputs(inputs)
    revisions = require_clean_current_repositories()
    campaign_root = _validated_campaign_name(
        args.campaign or f"ci-054-native-{_utc_stamp()}"
    )
    reports_root = output_root / "soak" / "reports"
    summary_dir = reports_root / campaign_root
    summary_path = summary_dir / "native-parity-summary.json"
    if (
        args.prior_provenance is not None
        and args.prior_provenance.resolve() == summary_path.resolve()
    ):
        raise RuntimeError("Prior provenance must not be the current campaign summary.")
    reserved_output_dirs = (
        summary_dir,
        *(reports_root / f"{campaign_root}-{case}" for case in CAMPAIGN_CASES),
    )
    if any(path.exists() for path in reserved_output_dirs):
        raise RuntimeError("Campaign output destinations must be new and unused.")
    summary_dir.mkdir(parents=True, exist_ok=False)
    steps: list[StepResult] = []
    completion_sets: dict[str, CompletionSet] = {}
    fixture_unchanged = True
    prior_provenance: PriorStageProvenance | None = None

    if not args.skip_build:
        for name, command in zip(FRESH_BUILD_STEP_NAMES, build_commands(), strict=True):
            code = _run(command, cwd=BUILD_REPO)
            steps.append(StepResult(name, code))
            if code != 0:
                break

    binaries = (
        collect_binary_provenance(output_root)
        if not any(step.return_code for step in steps)
        else {}
    )
    sanitized_binaries = sanitized_binary_provenance(binaries, output_root)
    if binaries and args.prior_provenance is not None:
        prior_provenance = validate_prior_stage_provenance(
            args.prior_provenance.resolve(),
            current_revisions=revisions,
            current_binary_provenance=sanitized_binaries,
            require_build=args.skip_build,
            require_deterministic=args.skip_deterministic,
        )
    build_steps = (
        prior_provenance.build_steps if args.skip_build and prior_provenance is not None
        else tuple(step for step in steps if step.name.startswith("fresh-build-"))
    )
    if binaries and _stage_passed(build_steps, FRESH_BUILD_STEP_NAMES) and not args.skip_deterministic:
        for name, command in zip(DETERMINISTIC_STEP_NAMES, deterministic_commands(summary_dir), strict=True):
            step = run_deterministic_step(name, command, summary_dir, revisions)
            steps.append(step)
            if step.return_code != 0:
                break

    deterministic_steps = (
        prior_provenance.deterministic_steps if args.skip_deterministic and prior_provenance is not None
        else tuple(step for step in steps if step.name.startswith("deterministic-"))
    )
    if args.skip_deterministic and prior_provenance is not None:
        for step in deterministic_steps:
            relative = DETERMINISTIC_RECEIPTS[step.name]
            dest = summary_dir / relative
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(args.prior_provenance.resolve().parent / relative, dest)
    build_stage = stage_provenance_section(
        reused=args.skip_build, steps=build_steps, expected_names=FRESH_BUILD_STEP_NAMES,
        source_report_digest=prior_provenance.report_digest if args.skip_build and prior_provenance else None,
    )
    deterministic_stage = stage_provenance_section(
        reused=args.skip_deterministic, steps=deterministic_steps, expected_names=DETERMINISTIC_STEP_NAMES,
        source_report_digest=prior_provenance.report_digest if args.skip_deterministic and prior_provenance else None,
    )

    def material_matches() -> bool:
        try:
            return (
                require_clean_current_repositories(fetch=False) == revisions
                and sanitized_binary_provenance(collect_binary_provenance(output_root), output_root) == sanitized_binaries
                and all(_deterministic_receipt_digest(step.name, summary_dir, revisions) == step.proof_sha256
                        for step in deterministic_steps)
            )
        except (OSError, RuntimeError, ValueError, subprocess.CalledProcessError):
            return False

    stages_valid = bool(binaries and build_stage["validated"] and deterministic_stage["validated"]) and material_matches()
    abort_live_matrix = False
    if stages_valid:
        for case in CAMPAIGN_CASES:
            case_campaign = f"{campaign_root}-{case}"
            case_dir = output_root / "soak" / "reports" / case_campaign
            case_recordings: dict[str, Path] = {}
            for client in CAMPAIGN_CLIENTS:
                try:
                    if pin_native_inputs(inputs) != input_pin:
                        raise RuntimeError("native input pin changed")
                except (OSError, RuntimeError):
                    fixture_unchanged = False
                    steps.append(StepResult(f"fixture-pin-{case}-{client}", 2))
                    abort_live_matrix = True
                    break
                previous_recordings = set(case_dir.glob(f"{client}-*.zip"))
                code = _run(
                    _capture_command(client=client, case=case, campaign=case_campaign, inputs=inputs),
                    cwd=REPO_ROOT,
                )
                steps.append(StepResult(f"capture-{case}-{client}", code))
                if code in CAPTURE_CONTINUE_CODES:
                    try:
                        recording = _new_recording(case_dir, client, previous_recordings)
                        case_recordings[client] = recording
                        try:
                            completion_sets[f"{case}-{client}"] = load_completion_set(
                                recording, input_pin.download_count
                            )
                        except IncompleteCompletionEvidence:
                            if code not in (1, 3):
                                raise
                    except (OSError, RuntimeError, ValueError, zipfile.BadZipFile, json.JSONDecodeError):
                        steps.append(StepResult(f"completion-evidence-{case}-{client}", 2))
                        abort_live_matrix = True
                        break
                if code not in CAPTURE_CONTINUE_CODES:
                    abort_live_matrix = True
                    break
            if abort_live_matrix:
                break
            if all(
                step.return_code in CAPTURE_CONTINUE_CODES
                for step in steps
                if step.name.startswith(f"capture-{case}-")
            ) and len([step for step in steps if step.name.startswith(f"capture-{case}-")]) == 2:
                code = _run(
                    _offline_command(case_recordings["rust"], case_recordings["mfc"]),
                    cwd=REPO_ROOT,
                )
                steps.append(StepResult(f"offline-{case}", code))
                if _offline_result_requires_abort(code):
                    abort_live_matrix = True
                    break

    try:
        fixture_unchanged = fixture_unchanged and pin_native_inputs(inputs) == input_pin
    except (OSError, RuntimeError):
        fixture_unchanged = False
    if not fixture_unchanged and not any(step.name.startswith("fixture-pin-") for step in steps):
        steps.append(StepResult("fixture-pin-final", 2))

    completion_acceptance = compare_cross_case_completions(
        completion_sets, input_pin.download_count
    )
    final_stages_valid = stages_valid and material_matches()
    if build_stage["validated"] and deterministic_stage["validated"] and not final_stages_valid:
        build_stage["validated"] = deterministic_stage["validated"] = False
    verdict, exit_code = adjudicate_campaign(
        steps,
        completion_acceptance,
        fixture_unchanged=fixture_unchanged,
        stages_valid=final_stages_valid,
    )

    summary = {
        "schema": CAMPAIGN_SCHEMA,
        "campaign": campaign_root,
        "verdict": verdict,
        "exitCode": exit_code,
        "sourceRevisions": revisions,
        "binaryProvenance": sanitized_binaries,
        "stageProvenance": {
            "build": build_stage,
            "deterministic": deterministic_stage,
        },
        "fixturePin": {
            "fileCount": input_pin.download_count,
            "sharedPathCount": input_pin.shared_path_count,
            "unchanged": fixture_unchanged,
        },
        "nativeInputPin": {
            "configurationPinned": True,
            "downloadFixturePinned": True,
            "sharedPathsFixturePinned": True,
            "downloadFileCount": input_pin.download_count,
            "sharedPathCount": input_pin.shared_path_count,
            "unchanged": fixture_unchanged,
        },
        "completionAcceptance": completion_acceptance,
        "steps": [step.__dict__ for step in steps],
    }
    summary_path.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(f"campaign verdict: {verdict} (exit {exit_code})")
    print(f"summary: {summary_path}")
    return exit_code


def _cli_main() -> int:
    """Map unexpected orchestration failures to sanitized harness failure."""

    try:
        return main()
    except KeyboardInterrupt:
        raise
    except Exception as error:  # noqa: BLE001 - orchestration errors are never divergences
        print(f"harness-failure: {type(error).__name__}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(_cli_main())
