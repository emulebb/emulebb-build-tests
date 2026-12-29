"""Pure orchestration checks for the CI-054 campaign wrapper."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import sys
import zipfile
from pathlib import Path
from types import ModuleType, SimpleNamespace

import pytest

pytestmark = pytest.mark.unit

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
SCRIPT = REPO_ROOT / "scripts" / "native-windows-parity-campaign.py"


def _load() -> ModuleType:
    spec = importlib.util.spec_from_file_location("native_windows_parity_campaign", SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def test_fresh_build_order_retains_regular_rust_before_diagnostics() -> None:
    module = _load()
    commands = module.build_commands("python")

    assert "--clean" in commands[0]
    assert "--diagnostics" not in commands[0]
    assert "--diagnostics" in commands[1]
    assert "--clean" not in commands[1]
    assert all(command[:5] == ("python", "-B", "-m", "emule_workspace", "build") for command in commands)
    assert commands[2][5:7] == ("app", "--variant")
    assert ("--config", "Debug") == commands[2][8:10]
    assert "--diagnostics" in commands[4]


def test_native_cases_are_direct_and_share_one_case_campaign() -> None:
    module = _load()
    inputs = Path("ignored-inputs.json")

    rust = module._capture_command(
        client="rust", case="firewalled", campaign="campaign-firewalled", inputs=inputs
    )
    mfc = module._capture_command(
        client="mfc", case="firewalled", campaign="campaign-firewalled", inputs=inputs
    )

    assert rust[rust.index("--route") + 1] == "direct"
    assert rust[rust.index("--connectivity") + 1] == "firewalled"
    assert rust[rust.index("--campaign") + 1] == "campaign-firewalled"
    assert mfc[mfc.index("--campaign") + 1] == "campaign-firewalled"
    assert "--fresh-profile" in rust and "--fresh-profile" in mfc


@pytest.mark.parametrize(
    "value",
    (
        "..",
        ".",
        "../escape",
        "nested/case",
        "nested\\case",
        "C:\\escape",
        "bad value",
        "case..escape",
        "case.",
        "CON",
    ),
)
def test_campaign_name_rejects_path_escape_and_non_leaf_values(value: str) -> None:
    module = _load()

    with pytest.raises(RuntimeError, match="Campaign must be one short ASCII leaf"):
        module._validated_campaign_name(value)


def test_campaign_name_accepts_sanitized_leaf() -> None:
    module = _load()

    assert module._validated_campaign_name("ci-054-native_20261012.upnp") == (
        "ci-054-native_20261012.upnp"
    )


def test_offline_harness_failure_aborts_later_public_cases() -> None:
    module = _load()

    assert module._offline_result_requires_abort(2) is True
    assert module._offline_result_requires_abort(4) is True
    assert module._offline_result_requires_abort(0) is False
    assert module._offline_result_requires_abort(1) is False
    assert module._offline_result_requires_abort(3) is False


def test_offline_command_binds_exact_new_recordings() -> None:
    module = _load()
    rust = Path("reports/case/rust-new.zip")
    mfc = Path("reports/case/mfc-new.zip")

    command = module._offline_command(rust, mfc)

    assert "--campaign" not in command
    assert command[command.index("--rust") + 1] == str(rust)
    assert command[command.index("--mfc") + 1] == str(mfc)


def test_cli_maps_unexpected_failures_to_sanitized_harness_exit(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    module = _load()
    monkeypatch.setattr(
        module,
        "main",
        lambda: (_ for _ in ()).throw(RuntimeError("private campaign path")),
    )

    assert module._cli_main() == 2
    stderr = capsys.readouterr().err
    assert stderr == "harness-failure: RuntimeError\n"
    assert "private campaign path" not in stderr


def test_deterministic_stage_runs_catalog_and_stock_oracle() -> None:
    module = _load()
    commands = module.deterministic_commands(Path("report"))
    rendered = [" ".join(command) for command in commands]

    assert any("validate-protocol-catalog.py" in command for command in rendered)
    assert any("stock-protocol-oracle-proof.py" in command for command in rendered)
    assert len(commands) == len(module.DETERMINISTIC_STEP_NAMES) == 2


def test_native_input_pin_covers_config_and_both_fixture_files(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    module = _load()
    config = tmp_path / "inputs.json"
    config.write_bytes(b'{"native_windows_parity": {}}\n')
    downloads = tmp_path / "downloads.txt"
    downloads.write_bytes(b"synthetic download fixture bytes\n")
    shared_paths = tmp_path / "shared-paths.txt"
    shared_paths.write_bytes(b"synthetic shared-path fixture bytes\n")
    monkeypatch.setattr(
        module,
        "load_native_parity_config",
        lambda _inputs: SimpleNamespace(
            ed2k_links_file=downloads,
            shared_paths_file=shared_paths,
        ),
    )
    monkeypatch.setattr(
        module, "load_ed2k_link_fixture", lambda _path: (object(), object())
    )
    monkeypatch.setattr(
        module, "load_shared_path_fixture", lambda _path: ("C:\\Share",)
    )

    pin = module.pin_native_inputs(config)

    assert pin.download_count == 2
    assert pin.shared_path_count == 1
    assert pin.config_content_digest == hashlib.sha256(config.read_bytes()).hexdigest()
    assert (
        pin.download_content_digest
        == hashlib.sha256(downloads.read_bytes()).hexdigest()
    )
    assert (
        pin.shared_paths_content_digest
        == hashlib.sha256(shared_paths.read_bytes()).hexdigest()
    )


def test_native_input_pin_changes_when_config_or_shared_fixture_changes(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    module = _load()
    config = tmp_path / "inputs.json"
    config.write_text("first config\n", encoding="utf-8")
    downloads = tmp_path / "downloads.txt"
    downloads.write_text("download fixture\n", encoding="utf-8")
    shared_paths = tmp_path / "shared-paths.txt"
    shared_paths.write_text("shared fixture\n", encoding="utf-8")
    monkeypatch.setattr(
        module,
        "load_native_parity_config",
        lambda _inputs: SimpleNamespace(
            ed2k_links_file=downloads,
            shared_paths_file=shared_paths,
        ),
    )
    monkeypatch.setattr(module, "load_ed2k_link_fixture", lambda _path: (object(),))
    monkeypatch.setattr(
        module, "load_shared_path_fixture", lambda _path: ("C:\\Share",)
    )

    original = module.pin_native_inputs(config)
    shared_paths.write_text("changed shared fixture\n", encoding="utf-8")
    assert module.pin_native_inputs(config) != original
    shared_paths.write_text("shared fixture\n", encoding="utf-8")
    config.write_text("changed config\n", encoding="utf-8")
    assert module.pin_native_inputs(config) != original


def test_binary_provenance_summary_uses_output_relative_paths(tmp_path: Path) -> None:
    module = _load()
    binary = tmp_path / "builds" / "rust" / "client.exe"
    binary.parent.mkdir(parents=True)
    binary.write_bytes(b"binary")
    raw = {
        "rust": {
            "path": str(binary),
            "sizeBytes": 6,
            "sha256": "a" * 64,
        }
    }

    result = module.sanitized_binary_provenance(raw, tmp_path)

    assert result["rust"]["stagedPath"] == str(Path("builds/rust/client.exe"))
    assert str(tmp_path) not in json.dumps(result)


def _prior_summary(
    module: ModuleType, report: Path,
    *,
    revisions: dict[str, str],
    binaries: dict[str, dict[str, object]],
) -> dict[str, object]:
    for name in module.DETERMINISTIC_STEP_NAMES:
        _write_deterministic_receipt(module, name, report.parent, revisions)
    return {
        "schema": module.CAMPAIGN_SCHEMA,
        "sourceRevisions": revisions,
        "binaryProvenance": binaries,
        "stageProvenance": {
            "build": module.stage_provenance_section(
                reused=False, expected_names=module.FRESH_BUILD_STEP_NAMES,
                steps=tuple(module.StepResult(name, 0) for name in module.FRESH_BUILD_STEP_NAMES),
            ),
            "deterministic": module.stage_provenance_section(
                reused=False, expected_names=module.DETERMINISTIC_STEP_NAMES,
                steps=tuple(module.StepResult(
                    name, 0, module._deterministic_receipt_digest(name, report.parent, revisions),
                ) for name in module.DETERMINISTIC_STEP_NAMES),
            ),
        },
    }


def _write_deterministic_receipt(module: ModuleType, name: str, directory: Path, revisions: dict[str, str]) -> None:
    if name == module.CATALOG_STEP:
        payload = {"schema": "emulebb-build-tests.protocol-parity-catalog-report", "valid": True}
    else:
        payload = {
            "suite": "stock-protocol-oracle-proof", "status": "passed",
            "sourceRevisions": {"rust": revisions["rust"], "builder": revisions["build"], "harness": revisions["build_tests"]},
            "checks": {"stock_protocol_oracle_requirements": {
                "allRequirementsPassed": True, "rustProofExecutionRequired": True, "rustProofExecutionsPassed": True,
            }},
            "rustProofExecutions": [
                {"package": package, "status": "passed", "returnCode": 0}
                for package in module.STOCK_PROOF_PACKAGES
            ],
        }
    destination = directory / module.DETERMINISTIC_RECEIPTS[name]
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(json.dumps(payload), encoding="utf-8")


SELECTED_REVISIONS = {"rust": "1" * 40, "mfc": "2" * 40, "build": "3" * 40, "build_tests": "4" * 40}


def test_skip_stage_provenance_requires_exact_revisions_binaries_and_steps(
    tmp_path: Path,
) -> None:
    module = _load()
    revisions = SELECTED_REVISIONS
    binaries = {
        "rust": {
            "stagedPath": "builds/rust/client.exe",
            "sizeBytes": 6,
            "sha256": "a" * 64,
        }
    }
    report = tmp_path / "native-parity-summary.json"
    report.write_text(
        json.dumps(_prior_summary(module, report, revisions=revisions, binaries=binaries)),
        encoding="utf-8",
    )

    proof = module.validate_prior_stage_provenance(
        report,
        current_revisions=revisions,
        current_binary_provenance=binaries,
        require_build=True,
        require_deterministic=True,
    )

    assert [step.name for step in proof.build_steps] == list(
        module.FRESH_BUILD_STEP_NAMES
    )
    assert [step.name for step in proof.deterministic_steps] == list(
        module.DETERMINISTIC_STEP_NAMES
    )
    assert proof.report_digest == hashlib.sha256(report.read_bytes()).hexdigest()


@pytest.mark.parametrize("mismatch", [
    "revision", "binary", "step", "order", "duplicate", "nonzero", "wrong-mode", "modified-receipt", "missing-receipt",
])
def test_skip_stage_provenance_rejects_mismatched_or_incomplete_proof(
    tmp_path: Path,
    mismatch: str,
) -> None:
    module = _load()
    revisions = SELECTED_REVISIONS
    binaries = {
        "rust": {
            "stagedPath": "builds/rust/client.exe",
            "sizeBytes": 6,
            "sha256": "a" * 64,
        }
    }
    report = tmp_path / "native-parity-summary.json"
    payload = _prior_summary(module, report, revisions=revisions, binaries=binaries)
    section = payload["stageProvenance"]["deterministic"]
    steps = section["steps"]
    if mismatch == "revision":
        payload["sourceRevisions"] = {"rust": "2" * 40}
    elif mismatch == "binary":
        payload["binaryProvenance"] = {}
    elif mismatch == "step":
        steps.pop()
    elif mismatch == "order":
        steps.reverse()
    elif mismatch == "duplicate":
        steps[1] = steps[0]
    elif mismatch == "nonzero":
        steps[0]["returnCode"] = 1
    elif mismatch == "wrong-mode":
        section["mode"] = "reused"
    else:
        evidence = tmp_path / module.DETERMINISTIC_RECEIPTS[module.CATALOG_STEP]
        if mismatch == "modified-receipt":
            evidence.write_text(evidence.read_text(encoding="utf-8") + "\n", encoding="utf-8")
        else:
            evidence.unlink()
    report.write_text(json.dumps(payload), encoding="utf-8")

    with pytest.raises((RuntimeError, FileNotFoundError)):
        module.validate_prior_stage_provenance(
            report,
            current_revisions=revisions,
            current_binary_provenance=binaries,
            require_build=True,
            require_deterministic=True,
        )


def test_reused_stage_provenance_is_self_contained_and_path_free() -> None:
    module = _load()
    digest = "a" * 64
    steps = tuple(module.StepResult(name, 0) for name in module.FRESH_BUILD_STEP_NAMES)

    section = module.stage_provenance_section(
        reused=True,
        steps=steps,
        expected_names=module.FRESH_BUILD_STEP_NAMES,
        source_report_digest=digest,
    )

    assert section == {
        "mode": "reused",
        "validated": True,
        "steps": [
            {"name": name, "returnCode": 0} for name in module.FRESH_BUILD_STEP_NAMES
        ],
        "sourceReportSha256": digest,
    }


@pytest.mark.parametrize("version", [1, 2])
def test_obsolete_stage_provenance_cannot_be_reused(tmp_path: Path, version: int) -> None:
    module = _load()
    report = tmp_path / "obsolete-native-parity-summary.json"
    report.write_text(json.dumps({"schema": f"native_windows_parity_campaign_v{version}"}), encoding="utf-8")
    with pytest.raises(RuntimeError, match="unsupported schema"):
        module.validate_prior_stage_provenance(
            report, current_revisions=SELECTED_REVISIONS, current_binary_provenance={},
            require_build=True, require_deterministic=True,
        )


def test_stage_provenance_does_not_validate_a_partial_successful_stage() -> None:
    module = _load()
    section = module.stage_provenance_section(
        reused=False,
        steps=(module.StepResult("fresh-build-1", 0),),
        expected_names=module.FRESH_BUILD_STEP_NAMES,
    )

    assert section["validated"] is False


def _completion_set(module: ModuleType, digest: str, *, size: int = 10):
    return module.CompletionSet(
        expected_count=1,
        files=(("action-0004", size, digest),),
    )


def test_load_completion_set_accepts_private_verified_evidence(tmp_path: Path) -> None:
    module = _load()
    archive_path = tmp_path / "rust-recording.zip"
    payload = {
        "required": True,
        "expectedCount": 1,
        "files": [
            {
                "actionId": "action-0004",
                "status": "verified",
                "sizeBytes": 10,
                "sizeVerified": True,
                "ed2kVerified": True,
                "ed2kHash": "1" * 32,
                "sha256": "a" * 64,
            }
        ],
    }
    with zipfile.ZipFile(archive_path, "w") as archive:
        archive.writestr("rust-run/results.json", "{}")
    private_dir = tmp_path / "rust-recording-private-artifacts"
    private_dir.mkdir()
    (private_dir / "completion-private.json").write_text(
        json.dumps(payload), encoding="utf-8"
    )

    completion = module.load_completion_set(archive_path, 1)

    assert completion.expected_count == 1
    assert completion.files == (("action-0004", 10, "a" * 64),)


def test_cross_case_acceptance_requires_all_four_equivalent_without_emitting_hashes() -> None:
    module = _load()
    digest = "a" * 64
    sets = {
        key: _completion_set(module, digest)
        for key in module.REQUIRED_COMPLETION_RECORDINGS
    }

    acceptance = module.compare_cross_case_completions(sets, 1)

    assert acceptance == {
        "complete": True,
        "equivalent": True,
        "scope": "all-four-recordings-private-sha256",
        "expectedFileCount": 1,
        "recordingCount": 4,
        "findings": [],
    }
    assert digest not in json.dumps(acceptance)


def test_cross_case_acceptance_detects_private_digest_difference_without_emitting_it() -> None:
    module = _load()
    sets = {
        key: _completion_set(module, "a" * 64)
        for key in module.REQUIRED_COMPLETION_RECORDINGS
    }
    sets["firewalled-mfc"] = _completion_set(module, "b" * 64)

    acceptance = module.compare_cross_case_completions(sets, 1)

    assert acceptance["complete"] is True
    assert acceptance["equivalent"] is False
    assert acceptance["findings"] == ["completion-set-mismatch"]
    rendered = json.dumps(acceptance)
    assert "a" * 64 not in rendered and "b" * 64 not in rendered


def test_aggregate_parity_is_blocked_by_missing_or_different_completion_sets() -> None:
    module = _load()

    assert module.adjudicate_campaign(
        [],
        {"complete": False, "equivalent": False},
        fixture_unchanged=True,
        stages_valid=True,
    ) == ("harness-failure", 2)
    assert module.adjudicate_campaign(
        [],
        {"complete": True, "equivalent": False},
        fixture_unchanged=True,
        stages_valid=True,
    ) == ("divergence", 1)
    assert module.adjudicate_campaign(
        [module.StepResult(module.STOCK_STEP, 1)],
        {"complete": False, "equivalent": False},
        fixture_unchanged=True,
        stages_valid=False,
    ) == ("harness-failure", 2)
    assert module.adjudicate_campaign(
        [],
        {"complete": True, "equivalent": True},
        fixture_unchanged=False,
        stages_valid=True,
    ) == ("harness-failure", 2)
    assert module.adjudicate_campaign(
        [],
        {"complete": True, "equivalent": True},
        fixture_unchanged=True,
        stages_valid=True,
    ) == ("harness-failure", 2)


@pytest.mark.parametrize("mutation", ["none", "missing-capture", "missing-offline", "reordered", "duplicate", "missing-stage"])
def test_parity_requires_the_ordered_live_inventory_and_valid_stages(mutation: str) -> None:
    module = _load()
    steps = [module.StepResult(name, 0) for name in module.LIVE_STEP_NAMES]
    if mutation == "missing-capture":
        steps.pop(0)
    elif mutation == "missing-offline":
        steps.pop()
    elif mutation == "reordered":
        steps.reverse()
    elif mutation == "duplicate":
        steps.append(steps[0])
    assert module.adjudicate_campaign(
        steps, {"complete": True, "equivalent": True},
        fixture_unchanged=True, stages_valid=mutation != "missing-stage",
    ) == (("parity", 0) if mutation == "none" else ("harness-failure", 2))


def test_capture_exit_taxonomy_preserves_divergence_and_external_cases() -> None:
    module = _load()
    assert module.CAPTURE_CONTINUE_CODES == {0, 1, 3}

    assert module.adjudicate_campaign(
        [module.StepResult("capture-upnp-rust", 1)],
        {"complete": False, "equivalent": False},
        fixture_unchanged=True,
        stages_valid=True,
    ) == ("divergence", 1)
    assert module.adjudicate_campaign(
        [module.StepResult("capture-upnp-rust", 2)],
        {"complete": True, "equivalent": True},
        fixture_unchanged=True,
        stages_valid=True,
    ) == ("harness-failure", 2)
    assert module.adjudicate_campaign(
        [module.StepResult("capture-upnp-rust", 3)],
        {"complete": True, "equivalent": True},
        fixture_unchanged=True,
        stages_valid=True,
    ) == ("inconclusive-external", 3)


@pytest.fixture
def mocked_campaign(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    module = _load()
    inputs = tmp_path / "inputs.json"
    inputs.write_text("{}", encoding="utf-8")
    inputs_pin = module.NativeInputPin(1, 1, *("a" * 64 for _ in range(5)))
    binaries = {"rust": {"path": str(tmp_path / "rust.exe"), "sizeBytes": 7, "sha256": "b" * 64}}
    calls = []
    controls = {"invalid_stock_source": False}
    monkeypatch.setattr(module, "get_required_emule_workspace_root", lambda: module.WORKSPACE_ROOT)
    monkeypatch.setattr(module, "get_workspace_output_root", lambda: tmp_path)
    monkeypatch.setattr(module, "pin_native_inputs", lambda path: inputs_pin)
    monkeypatch.setattr(module, "require_clean_current_repositories", lambda **kwargs: SELECTED_REVISIONS)
    monkeypatch.setattr(module, "collect_binary_provenance", lambda output: binaries)
    monkeypatch.setattr(module, "_new_recording", lambda directory, client, previous: directory / f"{client}.zip")
    monkeypatch.setattr(module, "load_completion_set", lambda recording, count: _completion_set(module, "c" * 64))
    monkeypatch.setenv("X_LOCAL_IP", "192.0.2.10")

    def run(command, *, cwd, stdout=None):
        if "-m" in command:
            calls.append("build")
        else:
            script = Path(command[1]).name
            calls.append(script)
            if script == "validate-protocol-catalog.py":
                json.dump({"schema": "emulebb-build-tests.protocol-parity-catalog-report", "valid": True}, stdout)
            elif script == "stock-protocol-oracle-proof.py":
                receipt_dir = Path(command[command.index("--artifacts-dir") + 1])
                revisions = SELECTED_REVISIONS
                if controls["invalid_stock_source"]:
                    revisions = {**revisions, "rust": "f" * 40}
                _write_deterministic_receipt(module, module.STOCK_STEP, receipt_dir.parent.parent, revisions)
        return 0

    monkeypatch.setattr(module, "_run", run)

    def run_campaign(name, *arguments):
        code = module.main(["--inputs", str(inputs), "--campaign", name, *arguments])
        report = tmp_path / "soak" / "reports" / name / "native-parity-summary.json"
        return code, report, json.loads(report.read_text(encoding="utf-8"))

    return module, run_campaign, calls, controls


@pytest.mark.parametrize("mode", ["build", "deterministic", "both"])
def test_fresh_and_reused_campaigns_require_the_same_evidence_inventory(mocked_campaign, mode: str) -> None:
    module, run_campaign, calls, _ = mocked_campaign
    code, prior, fresh = run_campaign("fresh")
    assert code == 0 and fresh["verdict"] == "parity"
    assert fresh["schema"] == module.CAMPAIGN_SCHEMA
    assert all(section["validated"] for section in fresh["stageProvenance"].values())
    assert [row["name"] for row in fresh["steps"] if row["name"].startswith(("capture-", "offline-"))] == list(module.LIVE_STEP_NAMES)

    calls.clear()
    skips = ("build", "deterministic") if mode == "both" else (mode,)
    code, reused, report = run_campaign("reusing", "--prior-provenance", str(prior), *(f"--skip-{stage}" for stage in skips))
    assert code == 0 and report["verdict"] == "parity"
    for stage, section in report["stageProvenance"].items():
        assert section["validated"] is True
        assert section["mode"] == ("reused" if stage in skips else "executed")
        assert ("sourceReportSha256" in section) == (stage in skips)
    assert calls.count("build") == (0 if "build" in skips else 5)
    assert calls.count("stock-protocol-oracle-proof.py") == (0 if "deterministic" in skips else 1)
    assert calls.count("soak-scripted-capture.py") == 4
    assert calls.count("soak-offline-diff.py") == 2
    assert module.validate_prior_stage_provenance(
        reused, current_revisions=SELECTED_REVISIONS, current_binary_provenance=report["binaryProvenance"],
        require_build=True, require_deterministic=True,
    )


def test_zero_exit_with_inexact_stock_receipt_cannot_start_live_capture(mocked_campaign) -> None:
    module, run_campaign, calls, controls = mocked_campaign
    controls["invalid_stock_source"] = True

    code, _, report = run_campaign("wrong-source")

    assert code == 2 and report["verdict"] == "harness-failure"
    assert report["stageProvenance"]["deterministic"]["validated"] is False
    assert report["steps"][-1]["name"] == module.STOCK_STEP
    assert calls[-1] == "stock-protocol-oracle-proof.py"
