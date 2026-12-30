"""Isolated checks for the Stable DEB proof without a Docker daemon."""

from __future__ import annotations

import json
import subprocess
from types import SimpleNamespace

import pytest

from emule_test_harness import paths, release_deb as deb
from emule_test_harness.script_modules import load_script_module


smoke = load_script_module("smoke_rust_deb_install", "smoke-rust-release-package.py")
VERSION = "0.1.2"
SOURCE = "a" * 40
HARNESS = "b" * 40


@pytest.fixture
def selected(monkeypatch, tmp_path):
    for key, value in {
        "GITHUB_ACTIONS": "true", "GITHUB_REPOSITORY": "emulebb/emulebb-rust", "GITHUB_RUN_ID": "71",
        "GITHUB_RUN_ATTEMPT": "2", "GITHUB_WORKFLOW_SHA": SOURCE, "EMULEBB_BUILD_TESTS_REF": HARNESS,
    }.items():
        monkeypatch.setenv(key, value)
    monkeypatch.setattr(paths, "get_workspace_output_root", lambda: tmp_path)
    monkeypatch.setattr(smoke.platform, "system", lambda: "Linux")
    monkeypatch.setattr(smoke.platform, "machine", lambda: "x86_64")
    # An earlier successful package job in the same run is valid on retry.
    return {"origin": "github-actions", "workflow": {
        "repository": "emulebb/emulebb-rust", "runId": "71", "runAttempt": "1", "workflowSha": SOURCE,
    }}


def _manifest(asset, selected, machine):
    asset.write_bytes(b"package")
    sbom = asset.with_name(asset.name + ".sbom.spdx.json")
    sbom.write_bytes(b"sbom")
    manifest = {**selected, "schema": "emulebb.rust.package/2", "version": VERSION, "sourceDirty": False,
                "source": {"emulebbRust": {"commit": SOURCE}}, "platform": f"linux-{machine}",
                "asset": asset.name, "sha256": smoke.file_sha256(asset), "sbom": sbom.name,
                "sbomSha256": smoke.file_sha256(sbom), "runtimeDependencies": "libc6 (>= 2.35), ca-certificates"}
    asset.with_name(asset.name + ".manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    return manifest


def _receipt(asset, manifest, distro="debian", arch="x64", machine="x86_64", package_arch="amd64"):
    return {
        "schema": "emulebb.rust.package-smoke/3", "sourceSha": SOURCE, "harnessSha": HARNESS,
        "status": "passed", "runtimeExecution": "native", "platform": f"linux-{arch}",
        "results": [{
            "asset": asset.name, "assetSha256": manifest["sha256"], "sbomSha256": manifest["sbomSha256"],
            "packageManifestSha256": smoke.file_sha256(asset.with_name(asset.name + ".manifest.json")),
            "status": "passed", "sourceSha": SOURCE, "appChannel": "stable", "appBuild": "release",
            "appVersion": VERSION, "appSourceRevision": SOURCE, "appPlatform": arch, "profile": "fresh-local-only",
            "unauthenticatedStatus": 401, "restStatus": True, "webuiAssets": 3, "gracefulShutdown": True,
            "packageManager": "apt-get", "uninstallPreservedProfiles": 1, "installedPackageAudit": {
                "distribution": distro, "distributionVersion": "13" if distro == "debian" else "24.04",
                "kernel": "6.8.0", "cpu": machine, "packageArchitecture": package_arch, "installedFileCount": 19,
                "runtimeDependencies": manifest["runtimeDependencies"], "trustedCACertificates": 118,
            },
        }],
    }


def _arguments(root, cpu="x64"):
    return ["smoke-rust-release-package.py", "--verify-deb-install", "--release-dir", str(root),
            "--release-version", VERSION, "--rust-repo", str(root / "rust"), "--expected-channel", "stable",
            "--expected-source-sha", SOURCE, "--target-os", "linux", "--platform", cpu,
            "--verify-profile-ownership", "--report-path", str(root / "receipt.json")]


@pytest.mark.parametrize(("cpu", "package_arch", "machine"), [
    ("x64", "amd64", "x86_64"), ("ARM64", "arm64", "aarch64"),
])
def test_stable_installs_only_same_run_deb_in_both_native_guests(
    monkeypatch, tmp_path, selected, cpu, package_arch, machine
):
    arch = cpu.lower()
    asset = tmp_path / f"emulebb-rust-v{VERSION}-linux-{package_arch}.deb"
    manifest = _manifest(asset, selected, machine)
    image = tmp_path / f"emulebb-rust-v{VERSION}-linux-{machine}.AppImage"
    _manifest(image, selected, machine)
    launches, reports, native = [], {}, []
    monkeypatch.setenv("GITHUB_TOKEN", "fixture-must-never-be-forwarded")
    monkeypatch.setattr(smoke.platform, "machine", lambda: machine)
    monkeypatch.setattr(smoke.sys, "argv", _arguments(tmp_path, cpu))

    def smoke_identity(path, **kwargs):
        assert path in (smoke.REPO_ROOT, tmp_path / "rust")
        return SimpleNamespace(revision=HARNESS if path == smoke.REPO_ROOT else SOURCE)

    def stage(source, target, revision, **kwargs):
        assert source == smoke.REPO_ROOT and revision == HARNESS
        (target / ".git").mkdir(parents=True)
        launches.append(target.parent)

    def engine(command, **kwargs):
        assert command[3:] == ["version", "--format", "{{.Server.Os}}/{{.Server.Arch}}"]
        return f"linux/{package_arch}\n"

    def docker(command, **kwargs):
        work, = launches
        assert command[:6] == ["docker", "--config", str(work / "docker"), "run", "--rm", "--init"]
        assert kwargs["check"] and kwargs["timeout"] > 0 and kwargs["stdin"] == subprocess.DEVNULL
        assert command[command.index("--platform") + 1] == f"linux/{package_arch}"
        assert "fixture-must-never-be-forwarded" not in str(command) and "GITHUB_TOKEN" not in str(command)
        assert [command[i + 1] for i, word in enumerate(command) if word == "--env"] == [
            "DEBIAN_FRONTEND=noninteractive", "GIT_OPTIONAL_LOCKS=0",
        ]
        assert "--privileged" not in command and "--volume" not in command
        pin = command[command.index("sh") - 1]
        distro = pin.partition("@")[0]
        assert pin == deb.IMAGES[distro] and distro not in reports
        assert (work / "harness/.git").is_dir()
        assert {file.name for file in (work / "inputs").iterdir()} == {
            asset.name, asset.name + ".manifest.json", manifest["sbom"],
        }
        assert [command[i + 1] for i, word in enumerate(command) if word == "--mount"] == [
            f"type=bind,src={work / 'harness'},dst=/harness,readonly",
            f"type=bind,src={work / 'inputs'},dst=/candidates,readonly",
            f"type=bind,src={work / distro},dst=/reports",
        ]
        guest = command[command.index("-c") + 1]
        assert "python3 git" in guest and "path-include=/usr/share/doc/emulebb-rust/*" in guest
        assert "safe.directory /harness" in guest
        assert "python3 -B /harness/scripts/smoke-rust-release-package.py" in guest
        args = command[command.index("installed-deb") + 1:]
        assert "--verify-deb-install" not in args
        for option, expected in {"--release-dir": "/candidates", "--platform": cpu, "--linux-install": "deb",
                                 "--release-version": VERSION, "--expected-source-sha": SOURCE,
                                 "--basic-deb-sha256": manifest["sha256"], "--expected-channel": "stable",
                                 "--report-path": "/reports/result.json"}.items():
            assert args[args.index(option) + 1] == expected
        report = _receipt(asset, manifest, distro, arch, machine, package_arch)
        reports[distro] = {"image": pin, "result": report["results"][0]}
        (work / distro / "result.json").write_text(json.dumps(report), encoding="utf-8")

    def lifecycle(path, scratch, **kwargs):
        assert kwargs["verify_profile_ownership"] is True
        native.append(path)
        return {"status": "passed", "appVersion": VERSION, "appBuild": "release",
                "appPlatform": arch, "appSourceRevision": SOURCE, "appChannel": "stable"}

    monkeypatch.setattr(smoke, "require_clean_git_source", smoke_identity)
    monkeypatch.setattr(deb, "_stage_harness", stage)
    monkeypatch.setattr(deb.subprocess, "check_output", engine)
    monkeypatch.setattr(deb.subprocess, "run", docker)
    monkeypatch.setattr(deb, "remove_container", lambda *_: pytest.fail("unexpected cleanup"))
    monkeypatch.setattr(smoke, "_smoke_linux_deb", lifecycle)
    monkeypatch.setattr(smoke, "_smoke_linux_appimage", lifecycle)
    assert smoke.main() == 0
    first, second = json.loads((tmp_path / "receipt.json").read_bytes())["results"]
    assert native == [asset, image] and set(reports) == {"debian", "ubuntu"}
    assert first["installedDeb"] == reports and "installedDeb" not in second and not launches[0].exists()


@pytest.mark.parametrize(("section", "key", "value"), [
    ("report", "sourceSha", "c" * 40), ("report", "harnessSha", "c" * 40),
    ("report", "runtimeExecution", "emulated"), ("report", "results", []),
    ("result", "asset", "different.deb"), ("result", "assetSha256", "c" * 64),
    ("result", "packageManifestSha256", "c" * 64), ("result", "sbomSha256", "c" * 64),
    ("result", "appSourceRevision", "c" * 40), ("result", "appPlatform", "arm64"),
    ("result", "appVersion", "0.1.1"), ("result", "appChannel", "nightly"),
    ("result", "uninstallPreservedProfiles", True), ("result", "restStatus", 1),
    ("result", "gracefulShutdown", False), ("result", "webuiAssets", 0),
    ("audit", "distribution", "ubuntu"), ("audit", "cpu", "aarch64"),
    ("audit", "packageArchitecture", "arm64"), ("audit", "runtimeDependencies", "other"),
    ("audit", "kernel", ""), ("audit", "installedFileCount", False),
    ("audit", "trustedCACertificates", None), ("audit", "trustedCACertificates", True),
    ("audit", "trustedCACertificates", 0), ("audit", "trustedCACertificates", -1),
    ("audit", "trustedCACertificates", "118"),
])
def test_rejects_unrelated_or_incomplete_install(tmp_path, selected, section, key, value):
    asset = tmp_path / f"emulebb-rust-v{VERSION}-linux-amd64.deb"
    manifest = _manifest(asset, selected, "x86_64")
    receipt = _receipt(asset, manifest)
    result, = receipt["results"]
    target = {"report": receipt, "result": result, "audit": result["installedPackageAudit"]}[section]
    if value is None:
        del target[key]
    else:
        target[key] = value
    report = tmp_path / "child.json"
    report.write_text(json.dumps(receipt), encoding="utf-8")
    with pytest.raises(RuntimeError, match="Installed DEB"):
        deb._child_result(report, distro="debian", manifest=manifest, source=SOURCE, harness_sha=HARNESS,
                          manifest_sha=smoke.file_sha256(asset.with_name(asset.name + ".manifest.json")),
                          version=VERSION, arch="x64")


@pytest.mark.parametrize("fault", ["local", "nightly", "source", "portable", "install", "emulated"])
def test_cli_rejects_wrong_deb_install_route_before_launch(monkeypatch, tmp_path, selected, fault):
    arguments = _arguments(tmp_path)
    if fault == "local":
        monkeypatch.delenv("GITHUB_ACTIONS")
    elif fault == "nightly":
        arguments[arguments.index("stable")] = "nightly"
    elif fault == "source":
        arguments[arguments.index(SOURCE)] = "d" * 40
    elif fault == "portable":
        arguments.extend(["--linux-libc", "gnu"])
    elif fault == "install":
        arguments.extend(["--linux-install", "deb"])
    else:
        monkeypatch.setattr(smoke.platform, "machine", lambda: "aarch64")
    monkeypatch.setattr(smoke.sys, "argv", arguments)
    monkeypatch.setattr(smoke, "require_clean_git_source", lambda *_a, **_k: pytest.fail("unexpected launch"))
    with pytest.raises(SystemExit) as error:
        smoke.main()
    assert error.value.code == 2


@pytest.mark.parametrize("fault", ["other-run", "future-attempt", "harness", "engine"])
def test_rejects_wrong_producer_or_engine_before_install(monkeypatch, tmp_path, selected, fault):
    asset = tmp_path / f"emulebb-rust-v{VERSION}-linux-amd64.deb"
    manifest = _manifest(asset, selected, "x86_64")
    if fault == "other-run":
        manifest["workflow"]["runId"] = "72"
    elif fault == "future-attempt":
        manifest["workflow"]["runAttempt"] = "3"
    elif fault == "harness":
        monkeypatch.setenv("EMULEBB_BUILD_TESTS_REF", "d" * 40)
    monkeypatch.setattr(deb.subprocess, "check_output", lambda *_a, **_k: "linux/arm64")
    monkeypatch.setattr(deb, "_stage_harness", lambda *_a, **_k: pytest.fail("unexpected staging"))
    with pytest.raises(RuntimeError, match="Docker engine" if fault == "engine" else "GitHub run"):
        deb.verify_deb_install(asset, manifest, tmp_path, source=SOURCE, version=VERSION, arch="x64",
                               harness=tmp_path / "harness", harness_sha=HARNESS)


@pytest.mark.parametrize("dependency", [
    "libc6", "libc6, ca-certificates-java", "libc6, ca-certificates | other", "libc6, other | ca-certificates",
    "libc6,\nca-certificates",
])
def test_deb_requires_direct_ca_dependency_before_guest_launch(monkeypatch, tmp_path, selected, dependency):
    asset = tmp_path / f"emulebb-rust-v{VERSION}-linux-amd64.deb"
    manifest = _manifest(asset, selected, "x86_64")
    manifest["runtimeDependencies"] = dependency
    monkeypatch.setattr(deb.subprocess, "check_output", lambda *_a, **_k: pytest.fail("unexpected guest setup"))
    with pytest.raises(RuntimeError, match="direct ca-certificates dependency"):
        deb.verify_deb_install(asset, manifest, tmp_path, source=SOURCE, version=VERSION, arch="x64",
                               harness=tmp_path / "harness", harness_sha=HARNESS)


def test_container_timeout_removes_only_owned_name(monkeypatch, tmp_path):
    commands, cleanup = [], []

    def timeout(command, **kwargs):
        commands.append(command)
        raise subprocess.TimeoutExpired(command, kwargs["timeout"])

    monkeypatch.setattr(deb.subprocess, "run", timeout)
    monkeypatch.setattr(deb, "remove_container", lambda *args: cleanup.append(args))
    with pytest.raises(subprocess.TimeoutExpired):
        deb._run_guest(tmp_path, "debian", arch="x64", source=SOURCE, version=VERSION, digest="a" * 64)
    command, = commands
    assert cleanup == [(command[:3], command[command.index("--name") + 1], 30)]
