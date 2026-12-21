from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from emule_test_harness.script_modules import load_script_module


smoke = load_script_module("smoke_rust_chocolatey", "smoke-rust-chocolatey.py")


@pytest.mark.parametrize(("operation", "limit"), [
    ("install", None), ("upgrade", None), ("uninstall", 300), ("--version", 300),
])
def test_chocolatey_bounds_queries_and_cleanup_only(monkeypatch, operation, limit):
    def run(command, *, timeout, **kwargs):
        assert command == ["choco", operation] and timeout == limit
        return SimpleNamespace(returncode=0, stdout="output")

    monkeypatch.setattr(smoke.subprocess, "run", run)
    assert smoke.choco_command("choco", operation) == "output"


@pytest.mark.parametrize("fault", [None, "different-schema", "profile-replaced"])
def test_chocolatey_upgrade_and_rollback_verify_the_exact_package_and_same_profile(tmp_path, monkeypatch, fault):
    choco_root = tmp_path / "choco"
    executable = choco_root / "bin" / "choco.exe"
    executable.parent.mkdir(parents=True)
    executable.touch()
    monkeypatch.setenv("ChocolateyInstall", str(choco_root))
    monkeypatch.setattr(smoke.shutil, "which", lambda name: str(executable))
    monkeypatch.setattr(smoke.PACKAGE_SMOKE, "_windows_host_identity",
                        lambda: {"nativeMachine": smoke.WINDOWS_MACHINES["x64"]})

    versions, manifests, sources = {}, {}, {}
    for index in (1, 2):
        version = f"0.1.0-beta.{index}"
        source_sha = str(index) * 40
        src = tmp_path / f"src-{index}"
        schema_path = src / "crates/emulebb-metadata/src/schema.rs"
        schema_path.parent.mkdir(parents=True)
        schema = 136 if index == 2 and fault == "different-schema" else 122
        schema_path.write_text(f"pub const SCHEMA_VERSION: i64 = {schema};\n", encoding="utf-8")
        sources[src] = source_sha
        package = tmp_path / f"emulebb-rust.{version}.nupkg"
        package.write_bytes(version.encode())
        manifest = {"sha256": str(index) * 64}
        manifests[version] = manifest
        versions[index] = SimpleNamespace(
            package=package, expected_package_sha256=smoke.file_sha256(package),
            expected_payload_sha256=manifest["sha256"], expected_source_sha=source_sha,
            release_dir=tmp_path, release_version=version, rust_repo=src, platform="x64",
        )
    monkeypatch.setattr(smoke, "require_clean_git_source",
                        lambda repo, **kwargs: SimpleNamespace(revision=sources.get(repo, "c" * 40)))
    monkeypatch.setattr(smoke.PACKAGE_SMOKE, "_verify_package_manifest",
                        lambda path, source, version: manifests[version])

    update = versions[2]
    plan = tmp_path / "update.json"
    plan.write_text(json.dumps({
        "package": update.package.name, "packageSha256": update.expected_package_sha256,
        "payloadSha256": update.expected_payload_sha256, "sourceSha": update.expected_source_sha,
        "releaseDir": ".", "version": update.release_version, "rustRepo": update.rust_repo.name,
    }), encoding="utf-8")
    baseline = versions[1]
    baseline.update_fixture = plan
    active_payload, profiles, operations, observed_releases = [], [], [], []
    installed = choco_root / "lib" / smoke.PACKAGE_ID

    def run_choco(binary, operation, *arguments):
        assert binary == str(executable)
        if operation == "--version":
            return "2.7.5"
        operations.append((operation, arguments))
        if operation == "uninstall":
            installed.rmdir()
            return ""
        version = arguments[arguments.index("--version") + 1]
        selected = next(candidate for candidate in versions.values() if candidate.release_version == version)
        feed = Path(arguments[arguments.index("--source") + 1])
        assert smoke.file_sha256(feed / selected.package.name) == selected.expected_package_sha256
        installed.mkdir(parents=True, exist_ok=True)
        active_payload[:] = [selected.expected_payload_sha256]
        if operation == "upgrade" and fault == "profile-replaced":
            (profiles[0] / "metadata.sqlite").write_bytes(b"changed by package manager")
        return ""

    def check_installed(root, manifest):
        assert root == installed and manifest["sha256"] == active_payload[0]
        manifest["executableSha256"] = active_payload[0]
        return root / "emulebb-rust.exe", root / "webui"

    download = {"jobId": "5"}

    def first_launch(binary, webui, lifecycle, **kwargs):
        profile = lifecycle / "leecher-profile"
        profile.mkdir()
        (profile / "metadata.sqlite").write_bytes(b"retained download")
        profiles.append(profile)
        return {"localDownload": download}

    def retained(binary, webui, profile, log_path, identity, original_download):
        assert profiles == [profile] and original_download is download
        assert (profile / "metadata.sqlite").read_bytes() == b"retained download"
        observed_releases.append(identity["version"])
        return {"appVersion": identity["version"], "sameProfile": True}

    monkeypatch.setattr(smoke, "choco_command", run_choco)
    monkeypatch.setattr(smoke, "_check_installed", check_installed)
    monkeypatch.setattr(smoke.PACKAGE_SMOKE, "_smoke_binary", first_launch)
    monkeypatch.setattr(smoke, "_verify_retained_profile", retained)
    report = {}
    if fault == "different-schema":
        with pytest.raises(RuntimeError, match="compatible metadata schema"):
            smoke.qualify(baseline, report)
        assert operations == []
    elif fault == "profile-replaced":
        with pytest.raises(RuntimeError, match="modified the external"):
            smoke.qualify(baseline, report)
        assert [name for name, _ in operations] == ["install", "upgrade", "uninstall"]
        assert observed_releases == []
    else:
        smoke.qualify(baseline, report)
        assert [name for name, _ in operations] == ["install", "upgrade", "upgrade", "uninstall"]
        assert "--allow-downgrade" not in operations[1][1]
        assert "--allow-downgrade" in operations[2][1]
        assert observed_releases == [update.release_version, baseline.release_version]
        assert report["sameProfileMetadataSchema"] == 122
        assert report["externalProfileRetained"] and report["packageRemoved"]
        assert [row["operation"] for row in report["updateRollback"]] == ["update", "rollback"]
