from argparse import Namespace
import json
from pathlib import Path
import subprocess
import tarfile

import pytest

from emule_test_harness import loongarch_runtime_fixture as fixture
from emule_test_harness.loongarch_replay_media import GUEST_FILES, _prepare_payload
from emule_test_harness.loongarch_runtime_fixture import stage_fixture
from emule_test_harness.rust_local_ed2k import file_sha256


def _git(path, *args):
    return subprocess.check_output(["git", "-C", str(path), *args], text=True, timeout=15).strip()


def _checkout(path, name):
    path.mkdir()
    _git(path, "init", "-q")
    _git(path, "config", "user.name", "fixture")
    _git(path, "config", "user.email", "fixture@example.invalid")
    (path / "source").write_text(name, encoding="utf-8")
    _git(path, "add", "source")
    _git(path, "commit", "-qm", "selected")
    revision = _git(path, "rev-parse", "HEAD")
    _git(path, "remote", "add", "origin", "https://example.invalid/source")
    (path / "source").write_text("dirty local checkout", encoding="utf-8")
    return revision


@pytest.fixture
def inputs(tmp_path, request):
    rust, harness = tmp_path / "rust", tmp_path / "harness"
    source_sha = _checkout(rust, "rust selected tree")
    harness_sha = _checkout(harness, "harness selected tree")
    version = getattr(request, "param", "0.1.0-beta.2.nightly.20261208.g" + source_sha[:8])
    package = tmp_path / f"emulebb-rust-v{version}-linux-loong64-gnu.tar.zst"
    sbom = tmp_path / f"emulebb-rust-v{version}-linux-loong64-gnu.sbom.spdx.json"
    package.write_bytes(b"sealed package")
    sbom.write_bytes(b"sealed SBOM")
    manifest = package.with_name(package.name + ".manifest.json")
    payload = {
        "schema": "emulebb.rust.package/2", "target": "loongarch64-unknown-linux-gnu", "platform": "linux-loong64-gnu",
        "version": version, "channel": "development", "origin": "local-development", "sourceDirty": False,
        "source": {"emulebbRust": {"commit": source_sha}}, "asset": package.name, "sha256": file_sha256(package),
        "sbom": sbom.name, "sbomSha256": file_sha256(sbom),
    }
    manifest.write_text(json.dumps(payload), encoding="utf-8")
    contract = tmp_path / "openapi.yaml"
    contract.write_text("openapi: 3.1.0\n", encoding="utf-8")
    tools = tmp_path / "tools.iso"
    tools.write_bytes(b"sealed tools")
    args = Namespace(
        package=[str(package), file_sha256(package)], manifest_sha256=file_sha256(manifest),
        rust_repo=rust, harness_repo=harness, source_sha=source_sha, harness_sha=harness_sha,
        contract=[str(contract), file_sha256(contract)], tools_iso=[str(tools), file_sha256(tools)],
        output=tmp_path / "fixture", hosted_run=False, retained_hosted_run=None,
    )
    return args, manifest, payload


def test_stage_binds_commit_tree_guest_files_and_exact_package(tmp_path, inputs):
    args, manifest, payload = inputs
    result = stage_fixture(args)
    assert set(result["files"]) == GUEST_FILES
    assert result["publicationEligible"] is False and result["runtimeExecuted"] is False
    for name, revision, tree in (
        ("rust", args.source_sha, "rust selected tree"), ("harness", args.harness_sha, "harness selected tree"),
    ):
        capsule = tmp_path / f"{name}-capsule"
        with tarfile.open(args.output / f"{name}-git.tar.gz") as archive:
            archive.extractall(capsule, filter="data")
        assert _git(capsule, "rev-parse", "HEAD") == revision
        assert _git(capsule, "rev-list", "--count", "HEAD") == "1"
        assert _git(capsule, "show", "HEAD:source") == tree
        assert _git(capsule, "remote") == ""
    package = Path(args.package[0])
    _prepare_payload(package, args.output, result)
    manifest.write_text(json.dumps({**payload, "additional": "different manifest digest"}), encoding="utf-8")
    with pytest.raises(ValueError, match="staged package and provenance"):
        _prepare_payload(package, args.output, result)


@pytest.mark.parametrize("suffix", [".tar.gz", ".tar"])
def test_source_capsule_cli_archives_only_exact_committed_bytes(tmp_path, monkeypatch, capsys, suffix):
    workspace, output = tmp_path / "workspace", tmp_path / "output"
    (workspace / "workspaces").mkdir(parents=True)
    output.mkdir()
    repo = workspace / "workspaces" / "rust"
    revision = _checkout(repo, "selected")
    monkeypatch.setattr(fixture, "get_required_emule_workspace_root", lambda: workspace)
    monkeypatch.setattr(fixture, "get_workspace_output_root", lambda: output)
    capsule = output / ("source" + suffix)
    args = ["--repo", str(repo), "--revision", revision, "--output", str(capsule)]
    fixture._source_capsule_command(args)
    assert capsys.readouterr().out.strip() == f"{file_sha256(capsule)}  {capsule}"
    with tarfile.open(capsule) as archive:
        archive.extractall(tmp_path / "archived", filter="data")
    assert _git(tmp_path / "archived", "rev-parse", "HEAD") == revision
    assert _git(tmp_path / "archived", "rev-list", "--count", "HEAD") == "1"
    assert _git(tmp_path / "archived", "remote") == ""
    assert _git(tmp_path / "archived", "show", "HEAD:source") == "selected"
    with pytest.raises(SystemExit):
        fixture._source_capsule_command(args)


@pytest.mark.parametrize(("repository", "mode"), [("emulebb/emulebb-rust", "nightly"), ("emulebb/emulebb-build", "diagnostic")])
def test_hosted_mode_requires_the_exact_clean_nightly_run_and_attempt(inputs, monkeypatch, repository, mode):
    args, manifest, payload = inputs
    args.hosted_run = True
    context = {"repository": repository, "runId": "100", "runAttempt": "2", "workflowSha": "c" * 40}
    for name, value in (
        ("GITHUB_ACTIONS", "true"), ("GITHUB_REPOSITORY", context["repository"]),
        ("GITHUB_RUN_ID", context["runId"]), ("GITHUB_RUN_ATTEMPT", context["runAttempt"]),
        ("GITHUB_WORKFLOW_SHA", context["workflowSha"]), ("PORT_MODE", mode),
    ):
        monkeypatch.setenv(name, value)
    payload.update(origin="github-actions", channel="nightly", workflow={**context, "runAttempt": "1"})
    manifest.write_text(json.dumps(payload), encoding="utf-8")
    args.manifest_sha256 = file_sha256(manifest)
    with pytest.raises(ValueError, match="exact release archive from this workflow run and attempt"):
        stage_fixture(args)
    assert not args.output.exists()
    payload["workflow"] = context
    manifest.write_text(json.dumps(payload), encoding="utf-8")
    args.manifest_sha256 = file_sha256(manifest)
    result = stage_fixture(args)
    assert result["workflow"] == context and result["channel"] == "nightly"
    _prepare_payload(Path(args.package[0]), args.output, result)
    del result["schema"]
    with pytest.raises(ValueError, match="staged package and provenance"):
        _prepare_payload(Path(args.package[0]), args.output, result)


@pytest.mark.parametrize("inputs", ["0.1.0"], indirect=True)
def test_hosted_stable_binds_workflow_channel_run_and_attempt(inputs, monkeypatch):
    args, manifest, payload = inputs
    args.hosted_run = True
    workflow = {"repository": "emulebb/emulebb-rust", "runId": "100", "runAttempt": "2", "workflowSha": args.source_sha}
    for name, value in (
        ("GITHUB_ACTIONS", "true"), ("GITHUB_REPOSITORY", workflow["repository"]),
        ("GITHUB_RUN_ID", workflow["runId"]), ("GITHUB_RUN_ATTEMPT", workflow["runAttempt"]),
        ("GITHUB_WORKFLOW_SHA", workflow["workflowSha"]),
    ):
        monkeypatch.setenv(name, value)
    payload.update(origin="github-actions", channel="stable", workflow=workflow)
    for selected_channel, producer in (
        ("nightly", workflow), ("stable", {**workflow, "runId": "101"}),
        ("stable", {**workflow, "runAttempt": "1"}), ("stable", {**workflow, "workflowSha": "c" * 40}),
    ):
        monkeypatch.setenv("PORT_MODE", selected_channel)
        manifest.write_text(json.dumps({**payload, "workflow": producer}), encoding="utf-8")
        args.manifest_sha256 = file_sha256(manifest)
        with pytest.raises(ValueError, match="exact release archive from this workflow run and attempt"):
            stage_fixture(args)
        assert not args.output.exists()

    manifest.write_text(json.dumps(payload), encoding="utf-8")
    args.manifest_sha256 = file_sha256(manifest)
    for selected_channel in ("", "diagnostic"):
        monkeypatch.setenv("PORT_MODE", selected_channel)
        with pytest.raises(ValueError, match="workflow's selected Nightly or Stable channel"):
            stage_fixture(args)
        assert not args.output.exists()

    monkeypatch.setenv("PORT_MODE", "stable")
    result = stage_fixture(args)
    assert result["workflow"] == workflow and result["channel"] == "stable" and result["version"] == "0.1.0"
    _prepare_payload(Path(args.package[0]), args.output, result)


def test_retained_hosted_package_keeps_producer_identity_and_local_scope(inputs):
    args, manifest, payload = inputs
    args.retained_hosted_run = ("100", "2", "c" * 40)
    context = {"repository": "emulebb/emulebb-build", "runId": "100", "runAttempt": "2", "workflowSha": "c" * 40}
    payload.update(origin="github-actions", channel="nightly", workflow={**context, "runId": "101"})
    manifest.write_text(json.dumps(payload), encoding="utf-8")
    args.manifest_sha256 = file_sha256(manifest)
    with pytest.raises(ValueError, match="exact release archive from this workflow run and attempt"):
        stage_fixture(args)
    payload["workflow"] = context
    manifest.write_text(json.dumps(payload), encoding="utf-8")
    args.manifest_sha256 = file_sha256(manifest)
    result = stage_fixture(args)
    assert result["workflow"] == context
    assert result["replayScope"] == "retained-hosted-package-local-replay" and result["publicationEligible"] is False
    _prepare_payload(Path(args.package[0]), args.output, result)
