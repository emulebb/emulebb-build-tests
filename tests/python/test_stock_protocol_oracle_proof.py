from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

def load_suite_module():
    """Loads the hyphenated stock oracle proof script for unit tests."""

    repo_root = Path(__file__).resolve().parents[2]
    module_path = repo_root / "scripts" / "stock-protocol-oracle-proof.py"
    spec = importlib.util.spec_from_file_location("stock_protocol_oracle_proof_test_module", module_path)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def test_build_checks_reports_complete_binary_state_and_anchor_evidence() -> None:
    module = load_suite_module()
    manifest_path = module.default_catalog_path(Path(__file__).resolve().parents[2])
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))

    checks = module.build_checks(manifest, ())

    assert checks == {
        "allRequirementsPassed": True,
        "validationErrorCount": 0,
        "validationErrors": [],
        "requiredCoverageCount": 109,
        "coverageGroupCount": 21,
        "stockRecordCount": 25,
        "binaryVectorCount": 19,
        "stateVectorCount": 6,
        "sourceAnchorCount": 32,
        "rustProofSelectorCount": 67,
        "rustProofExecutionRequired": False,
        "rustProofExpectedPackageCount": 5,
        "rustProofPackageCount": 0,
        "rustProofPackages": [],
        "rustProofExecutionsPassed": False,
        "stockSourceRevisionPinned": True,
        "sourceAnchorsPassed": True,
        "rustProofSelectorsPassed": True,
        "binaryDigestsPassed": True,
    }


def test_build_checks_surfaces_anchor_and_digest_failures() -> None:
    module = load_suite_module()
    manifest_path = module.default_catalog_path(Path(__file__).resolve().parents[2])
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))

    checks = module.build_checks(
        manifest,
        (
            "stock source anchor drift for tags",
            "records[1].payloadDigest does not match fixtureBase64",
        ),
    )

    assert checks["allRequirementsPassed"] is False
    assert checks["sourceAnchorsPassed"] is False
    assert checks["binaryDigestsPassed"] is False


@pytest.mark.parametrize("workstream", [None, "protocol-proof"])
def test_rust_proof_packages_run_through_workspace_wrapper(
    monkeypatch, tmp_path: Path, workstream: str | None,
) -> None:
    module = load_suite_module()
    workspace_root = tmp_path / "workspace"
    parent = workspace_root / "repos" if workstream is None else workspace_root / "workspaces" / "agents" / workstream
    build_repo = parent / "emulebb-build"
    build_repo.mkdir(parents=True)
    calls = []

    def fake_run(command, **kwargs):
        calls.append((command, kwargs))
        return module.subprocess.CompletedProcess(command, 0, stdout="passed\n", stderr="")

    monkeypatch.setattr(module.subprocess, "run", fake_run)

    rows = module.run_rust_proof_packages(build_repo, workstream=workstream)

    assert [row["package"] for row in rows] == list(module.RUST_PROOF_PACKAGES)
    assert [row["status"] for row in rows] == ["passed"] * 5
    assert all(call[1]["cwd"] == build_repo for call in calls)
    prefix = ["-B", "-m", "emule_workspace", "test", "rust-unit", "--package"]
    suffix = [] if workstream is None else ["--workstream", workstream]
    assert [call[0][1:] for call in calls] == [[*prefix, name, *suffix] for name in module.RUST_PROOF_PACKAGES]


def test_build_checks_requires_every_rust_proof_package_when_execution_is_blocking() -> None:
    module = load_suite_module()
    manifest_path = module.default_catalog_path(Path(__file__).resolve().parents[2])
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    rows = [{"package": package, "status": "passed"} for package in module.RUST_PROOF_PACKAGES]

    checks = module.build_checks(manifest, (), rows, execution_required=True)

    assert checks["allRequirementsPassed"] is True
    assert checks["rustProofExecutionRequired"] is True
    assert checks["rustProofPackageCount"] == 5
    assert checks["rustProofExecutionsPassed"] is True

    rows[-1]["status"] = "failed"
    failed = module.build_checks(manifest, (), rows, execution_required=True)
    assert failed["allRequirementsPassed"] is False
    assert failed["rustProofExecutionsPassed"] is False


@pytest.mark.parametrize("drifted", [False, True])
def test_managed_oracle_binds_catalog_and_execution_to_the_same_sources(
    monkeypatch, tmp_path: Path, drifted: bool,
) -> None:
    module = load_suite_module()
    manifest = module.default_catalog_path(module.REPO_ROOT)
    worktree = tmp_path / "workspaces" / "agents" / "wire-parity"
    harness = worktree / "emulebb-build-tests"
    rust = worktree / "emulebb-rust"
    builder = worktree / "emulebb-build"
    output = tmp_path / "output"
    artifacts = output / "run"
    revisions = {rust: "a" * 40, builder: "b" * 40, harness: "c" * 40}

    def selected(caller, repository):
        assert caller == harness
        return {"emulebb-rust": rust, "emulebb-build": builder}[repository]

    def validate(path, **options):
        assert path == manifest
        assert options["rust_root"] == rust
        return SimpleNamespace(passed=True, errors=())

    def execute(cwd, *, workstream):
        assert cwd == builder and workstream == "wire-parity"
        if drifted:
            revisions[rust] = "d" * 40
        return [{"package": package, "status": "passed"} for package in module.RUST_PROOF_PACKAGES]

    monkeypatch.setattr(module, "REPO_ROOT", harness)
    monkeypatch.setattr(module, "get_required_emule_workspace_root", lambda: tmp_path)
    monkeypatch.setattr(module, "get_workspace_output_root", lambda: output)
    monkeypatch.setattr(module, "resolve_selected_workspace_repo", selected)
    monkeypatch.setattr(module, "validate_protocol_catalog", validate)
    monkeypatch.setattr(module, "run_rust_proof_packages", execute)
    monkeypatch.setattr(module, "require_clean_git_source",
                        lambda repo, *, label: SimpleNamespace(revision=revisions[repo]))
    args = ["--execute-rust-proofs", "--manifest-path", str(manifest), "--artifacts-dir", str(artifacts)]
    if drifted:
        with pytest.raises(RuntimeError, match="source changed"):
            module.main(args)
        assert not artifacts.exists()
    else:
        assert module.main(args) == 0
        report = json.loads((artifacts / f"{module.SUITE_NAME}-result.json").read_text(encoding="utf-8"))
        assert report["sourceRevisions"] == {"rust": "a" * 40, "builder": "b" * 40, "harness": "c" * 40}
        assert report["workstream"] == "wire-parity"
