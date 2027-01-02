from __future__ import annotations

from fnmatch import fnmatchcase

import json
import os
import re
import sqlite3
import subprocess
from contextlib import closing
from pathlib import Path

import yaml


def test_fast_harness_ci_deduplicates_only_delivery_branch_pushes() -> None:
    workflow = Path(__file__).resolve().parents[2] / ".github/workflows/fast-harness-ci.yml"
    triggers = yaml.load(workflow.read_text(encoding="utf-8"), Loader=yaml.BaseLoader)["on"]
    assert set(triggers) == {"push", "pull_request", "workflow_dispatch"}
    assert set(triggers["push"]) == {"branches-ignore", "tags"}
    assert triggers["push"]["tags"] == ["**"]

    ignores = triggers["push"]["branches-ignore"]
    assert ignores == ["stale/**", "**-delivery"]
    # Both filters use GitHub's ** wildcard, which includes slash.
    for branch in (
        "stale/distribution-phase-4-full-history",
        "fix/distribution-phase-4-bsd-failure-sample-delivery",
        "feature/release/companion-delivery",
    ):
        assert any(fnmatchcase(branch, pattern) for pattern in ignores)
    for branch in ("main", "fix/distribution-phase-4-bsd-failure-sample", "feature/release-delivery-scratch"):
        assert not any(fnmatchcase(branch, pattern) for pattern in ignores)


def test_fast_harness_ci_pins_companions_for_contract_tests() -> None:
    workflow = (
        Path(__file__).resolve().parents[2]
        / ".github"
        / "workflows"
        / "fast-harness-ci.yml"
    )
    text = workflow.read_text(encoding="utf-8")

    workflow_data = yaml.safe_load(text)
    steps = workflow_data["jobs"]["python-harness"]["steps"]
    for repository in ("emulebb-rust", "emulebb-tooling", "emulebb-build"):
        checkout = next(step["with"] for step in steps
                        if step.get("with", {}).get("repository") == f"emulebb/{repository}")
        assert checkout["path"] == f"repos/{repository}"
        assert re.fullmatch(r"[0-9a-f]{40}", checkout["ref"])


def test_fast_harness_ci_checks_out_app_main_for_source_parity() -> None:
    workflow = (
        Path(__file__).resolve().parents[2]
        / ".github"
        / "workflows"
        / "fast-harness-ci.yml"
    )
    text = workflow.read_text(encoding="utf-8")

    assert "repository: emulebb/emulebb\n          ref: main" in text
    assert "path: workspaces/workspace/app/emulebb-main" in text


def test_fast_harness_ci_materializes_pinned_protocol_authorities() -> None:
    repo_root = Path(__file__).resolve().parents[2]
    workflow = yaml.safe_load(
        (repo_root / ".github" / "workflows" / "fast-harness-ci.yml").read_text(
            encoding="utf-8"
        )
    )
    catalog = json.loads(
        (repo_root / "manifests" / "protocol-parity-catalog.json").read_text(
            encoding="utf-8"
        )
    )
    authorities = {
        authority["authorityId"]: authority for authority in catalog["authorities"]
    }
    checkout_by_path = {
        step["with"]["path"]: step["with"]
        for step in workflow["jobs"]["python-harness"]["steps"]
        if re.fullmatch(r"actions/checkout@[0-9a-f]{40}", step.get("uses", ""))
        and "path" in step.get("with", {})
    }
    expected_repositories = {
        "stock-source": "irwir/eMule",
        "stock-instrumented": "emulebb/emulebb",
        "ed2k-server-dependency": "andrey23127/ed2k-server",
        "amule": "amule-org/amule",
    }

    for authority_id, repository in expected_repositories.items():
        authority = authorities[authority_id]
        checkout = checkout_by_path[authority["path"]]
        assert checkout["repository"] == repository
        assert checkout.get("ref") == authority.get("revision")
        if authority_id in {"ed2k-server-dependency", "amule"}:
            assert "ref" not in checkout


def test_fast_harness_ci_sets_canonical_cargo_target_dir() -> None:
    workflow = (
        Path(__file__).resolve().parents[2]
        / ".github"
        / "workflows"
        / "fast-harness-ci.yml"
    )
    text = workflow.read_text(encoding="utf-8")

    assert "builds\\rust\\target" in text
    assert "CARGO_TARGET_DIR=$cargoTargetDir" in text


def test_fast_harness_ci_runs_rust_openapi_route_drift_check() -> None:
    workflow = (
        Path(__file__).resolve().parents[2]
        / ".github"
        / "workflows"
        / "fast-harness-ci.yml"
    )
    jobs = yaml.safe_load(workflow.read_text(encoding="utf-8"))["jobs"]
    preflight = jobs["openapi-preflight"]
    windows = jobs["python-harness"]
    assert all(job.get("timeout-minutes", 360) == 360 for job in jobs.values())
    assert windows["needs"] == "openapi-preflight"
    assert any(step.get("run") == "python -B scripts/check-rust-openapi-routes.py"
               for step in preflight["steps"])
    command = next(step["run"] for step in preflight["steps"] if step["name"] == "Check stock oracle and Harness log artifact names")
    assert "tests/python/test_stock_protocol_oracle_proof.py" in command
    assert "tests/python/test_log_artifact_names.py::test_harness_log_readers_use_current_app_log_names" in command
    for repository in ("emulebb-rust", "emulebb-tooling"):
        selected = [
            next(step["with"] for step in job["steps"]
                 if step.get("with", {}).get("repository") == f"emulebb/{repository}")
            for job in (preflight, windows)
        ]
        assert selected[0] == selected[1]


def test_fast_harness_ci_pinned_api_and_upgrade_inputs(tmp_path: Path) -> None:
    """Exercise the exact checkouts used by hosted preflight before pushing."""
    from emule_test_harness import rust_metadata, rust_openapi_routes, rust_rest_conformance
    from emule_test_harness.rust_openapi_responses import load_openapi_document
    from emule_test_harness.paths import get_required_emule_workspace_root
    from emule_test_harness.workspace_layout import contract_repository

    harness = Path(__file__).resolve().parents[2]
    root = get_required_emule_workspace_root()
    workflow = yaml.safe_load((harness / ".github/workflows/fast-harness-ci.yml").read_text(encoding="utf8"))
    steps = workflow["jobs"]["openapi-preflight"]["steps"]

    def extract(repository: str, files: tuple[str, ...]) -> Path:
        repo = contract_repository(root, harness, repository)
        revision = next(step["with"]["ref"] for step in steps
                        if step.get("with", {}).get("repository") == f"emulebb/{repository}")
        assert re.fullmatch(r"[0-9a-f]{40}", revision)
        snapshot = tmp_path / repository
        # Git's pre-push hook may supply its own repository and index. Read
        # only the named data blobs from the selected companion, never HEAD.
        env = {key: value for key, value in os.environ.items()
               if key not in {"GIT_DIR", "GIT_COMMON_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_PREFIX"}}
        for filename in files:
            blob = subprocess.run(["git", "-C", str(repo), "cat-file", "blob", f"{revision}:{filename}"],
                                  env=env, capture_output=True, timeout=30, check=False)
            assert blob.returncode == 0, f"Fetch {repository} {revision} and verify {filename} before pushing"
            target = snapshot / filename
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(blob.stdout)
        return snapshot

    rest = "crates/emulebb-rest/src/"
    settings = "crates/emulebb-settings/src/surface.rs"
    metadata = "crates/emulebb-metadata/src/"
    rust = extract("emulebb-rust", (
        rest + "routes.rs", rest + "route_metadata.rs", rest + "route_body_metadata.rs",
        rest + "responses.rs", rest + "error_code.rs", settings, metadata + "schema.rs", metadata + "schema.sql",
    ))
    api = "docs/products/emulebb-rust/api/REST-API-OPENAPI.yaml"
    tooling = extract("emulebb-tooling", (api,))
    assert rust_openapi_routes.run_cli([
        "--rust-routes", str(rust / rest / "routes.rs"),
        "--route-metadata", str(rust / rest / "route_metadata.rs"),
        "--route-body-metadata", str(rust / rest / "route_body_metadata.rs"),
        "--rust-responses", str(rust / rest / "responses.rs"),
        "--settings-surface", str(rust / settings),
        "--openapi", str(tooling / api),
    ]) == 0, "Review the paired fast-harness-ci.yml Rust and Tooling pins"
    # Matching route names do not catch a stale support-report disclosure.
    def disclosure(contract: Path | None = None) -> str:
        schemas = load_openapi_document(contract)["components"]["schemas"]
        return schemas["SupportReport"]["properties"]["included"]["const"]

    assert disclosure(tooling / api) == disclosure(), "Review the support-report fixture and both CI pins"
    # Route coverage alone cannot prove that every required body has a safe probe.
    smoke = rust_rest_conformance.load_rest_smoke_module(tooling / api)
    coverage = smoke.assert_contract_routes_match_openapi()
    assert coverage["ok"], coverage
    database = tmp_path / "pinned.db"
    rust_metadata.create_metadata_db(rust, database)
    with closing(sqlite3.connect(database)) as conn:
        assert conn.execute("SELECT schema_version FROM metadata_schema").fetchone() == (
            rust_metadata.UPGRADE_FIXTURE_SCHEMA,
        ), "The pinned Rust schema and reverse upgrade fixture must advance together"
