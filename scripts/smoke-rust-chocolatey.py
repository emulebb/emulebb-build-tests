#!/usr/bin/env python3
"""Install and qualify an exact Chocolatey candidate in a disposable Windows guest."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
import tomllib

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from emule_test_harness.build_provenance import require_clean_git_source
from emule_test_harness.rust_local_ed2k import file_sha256
from emule_test_harness.script_modules import load_script_module


PACKAGE_ID = "emulebb-rust"
WINDOWS_MACHINES = {"x64": 0x8664, "arm64": 0xAA64}
PACKAGE_SMOKE = load_script_module("rust_chocolatey_lifecycle", "smoke-rust-release-package.py")


def choco_command(executable: str, *args: str) -> str:
    """Fail closed on a package manager error and keep its console output."""
    timeout = None if args[0] in {"install", "upgrade"} else 300
    result = subprocess.run([executable, *args], capture_output=True, text=True, errors="replace", timeout=timeout)
    if result.returncode:
        print(result.stdout[-2500:] + result.stderr[-2500:], file=sys.stderr)
        raise RuntimeError(f"Chocolatey {args[0]} exited with status {result.returncode}")
    return result.stdout


def profile_files(profile: Path) -> dict[str, str]:
    return {path.relative_to(profile).as_posix(): file_sha256(path)
            for path in profile.rglob("*") if path.is_file()}


def _admit_candidate(args: argparse.Namespace) -> dict:
    if args.package.is_symlink() or file_sha256(args.package) != args.expected_package_sha256:
        raise RuntimeError("Chocolatey candidate SHA-256 mismatch")
    if args.package.name != f"{PACKAGE_ID}.{args.release_version}.nupkg":
        raise RuntimeError("Chocolatey candidate filename does not match the selected release")

    payload = args.release_dir / f"emulebb-rust-v{args.release_version}-windows-{args.platform}.zip"
    manifest = PACKAGE_SMOKE._verify_package_manifest(payload, args.expected_source_sha, args.release_version)
    if manifest["sha256"] != args.expected_payload_sha256:
        raise RuntimeError("Windows ZIP differs from the independently selected payload digest")
    return manifest


def _source_schema(args: argparse.Namespace) -> int:
    source = require_clean_git_source(args.rust_repo, label="Chocolatey payload source")
    if source.revision != args.expected_source_sha:
        raise RuntimeError("Rust fixture does not match the expected release source")
    schema = (args.rust_repo / "crates/emulebb-metadata/src/schema.rs").read_text(encoding="utf-8")
    match = re.search(r"(?m)^pub const SCHEMA_VERSION: i64 = ([0-9]+);$", schema)
    if match is None:
        raise RuntimeError("Chocolatey payload source has no verifiable metadata schema")
    return int(match[1])


def _load_update_fixture(path: Path, platform: str) -> argparse.Namespace:
    fixture = json.loads(path.read_text(encoding="utf-8"))
    names = {"package", "packageSha256", "payloadSha256", "sourceSha", "releaseDir", "version", "rustRepo"}
    if not isinstance(fixture, dict) or set(fixture) != names or any(
        not isinstance(fixture[name], str) or not fixture[name] for name in names
    ):
        raise ValueError("Chocolatey update fixture requires the exact candidate and source fields")
    for name, size in (("packageSha256", 64), ("payloadSha256", 64), ("sourceSha", 40)):
        if re.fullmatch(rf"[0-9a-f]{{{size}}}", fixture[name]) is None:
            raise ValueError(f"Invalid Chocolatey update fixture digest: {name}")
    return argparse.Namespace(
        package=(path.parent / fixture["package"]).resolve(strict=True),
        expected_package_sha256=fixture["packageSha256"], expected_payload_sha256=fixture["payloadSha256"],
        expected_source_sha=fixture["sourceSha"], release_dir=(path.parent / fixture["releaseDir"]).resolve(strict=True),
        release_version=fixture["version"], rust_repo=(path.parent / fixture["rustRepo"]).resolve(strict=True),
        platform=platform,
    )


def _check_installed(installed: Path, manifest: dict) -> tuple[Path, Path]:
    root = installed / "tools" / "emulebb-rust"
    binary = root / "emulebb-rust.exe"
    webui = root / "webui"
    if file_sha256(binary) != manifest["executableSha256"]:
        raise RuntimeError("Chocolatey installed a daemon different from the admitted Windows ZIP")
    for relative, digest in manifest["perFileSha256"].items():
        if relative.startswith("emulebb-rust/webui/"):
            asset = root / relative.removeprefix("emulebb-rust/")
            if not asset.resolve().is_relative_to(webui.resolve()) or file_sha256(asset) != digest:
                raise RuntimeError("Chocolatey installed WebUI assets different from the admitted Windows ZIP")
    return binary, webui


def _build_identity(args: argparse.Namespace) -> dict:
    return {"version": args.release_version, "build": "release", "platform": args.platform,
            "channel": "nightly", "sourceRevision": args.expected_source_sha}


def _verify_retained_profile(binary: Path, webui: Path, profile: Path, log_path: Path,
                             identity: dict, original_download: dict) -> dict:
    config = profile / PACKAGE_SMOKE.rust_client.RUST_PROFILE_SETTINGS_FILE
    with config.open("rb") as stream:
        rest = tomllib.load(stream)["rest"]
    if (re.fullmatch(r"127\.0\.0\.1:[1-9][0-9]{0,4}", rest["bind_addr"]) is None
            or rest["api_key"] != PACKAGE_SMOKE.API_KEY):
        raise RuntimeError("The retained profile is not the isolated Chocolatey fixture")
    url = f"http://{rest['bind_addr']}"
    PACKAGE_SMOKE._verify_cli_identity(binary, identity)
    process, log = PACKAGE_SMOKE._start_daemon(binary, profile, log_path)
    try:
        app = PACKAGE_SMOKE._app_metadata(PACKAGE_SMOKE._wait_for_rest(url, process, log_path), identity)
        if PACKAGE_SMOKE._request(url + "/") != (webui / "index.html").read_bytes():
            raise RuntimeError("The upgraded or rolled-back daemon served a different WebUI")
        payload = original_download["payload"]
        delivery = PACKAGE_SMOKE._wait_for_download_delivery(
            url, original_download["jobId"], original_download["sharedFile"]["hash"],
            incoming=profile.parent / "leecher-incoming",
            expected_size=payload["sizeBytes"], expected_sha256=payload["sha256"],
        )
        PACKAGE_SMOKE._graceful_shutdown(url, process)
        return {**app, "sameProfile": True, "gracefulShutdown": True, "retainedDelivery": delivery}
    finally:
        PACKAGE_SMOKE._shutdown_or_stop(url, process)
        log.close()


def qualify(args: argparse.Namespace, report: dict) -> None:
    source = require_clean_git_source(args.rust_repo, label="Chocolatey payload source")
    if source.revision != args.expected_source_sha:
        raise RuntimeError("Rust fixture does not match the expected release source")
    report["harnessSha"] = require_clean_git_source(PACKAGE_SMOKE.REPO_ROOT, label="Chocolatey smoke harness").revision
    report["windows"] = PACKAGE_SMOKE._windows_host_identity()
    if report["windows"]["nativeMachine"] != WINDOWS_MACHINES[args.platform]:
        raise RuntimeError("The guest's native Windows machine differs from the selected platform")
    manifest = _admit_candidate(args)
    report["payloadSha256"] = manifest["sha256"]
    update = None
    if args.update_fixture is not None:
        update = _load_update_fixture(args.update_fixture, args.platform)
        if update.release_version == args.release_version or update.expected_source_sha == args.expected_source_sha:
            raise RuntimeError("Chocolatey update requires a distinct package and source release")
        schema = _source_schema(args)
        if _source_schema(update) != schema:
            raise RuntimeError("Chocolatey update and rollback require one compatible metadata schema")
        update_manifest = _admit_candidate(update)
        report["sameProfileMetadataSchema"] = schema
    executable = shutil.which("choco")
    chocolatey_home = os.environ.get("ChocolateyInstall")
    if executable is None or not chocolatey_home:
        raise RuntimeError("Chocolatey must already be provisioned in the disposable guest")
    choco_root = Path(chocolatey_home).resolve(strict=True)
    if not Path(executable).resolve().is_relative_to(choco_root):
        raise RuntimeError("Resolved Chocolatey executable is outside its install directory")
    installed = choco_root / "lib" / PACKAGE_ID
    if installed.exists() or installed.is_symlink():
        raise RuntimeError("A clean guest with no existing eMuleBB Chocolatey package is required")
    report["chocolateyVersion"] = choco_command(executable, "--version").strip()

    with TemporaryDirectory(prefix="emulebb-chocolatey-") as temp_root:
        scratch = Path(temp_root)
        feed = scratch / "feed"
        feed.mkdir()
        for candidate in (args,) if update is None else (args, update):
            staged = feed / candidate.package.name
            shutil.copyfile(candidate.package, staged)
            if file_sha256(staged) != candidate.expected_package_sha256:
                raise RuntimeError("The staged Chocolatey install input changed")
        lifecycle = scratch / "lifecycle"
        lifecycle.mkdir()
        try:
            report["phase"] = "install"
            choco_command(executable, "install", PACKAGE_ID, "--version", args.release_version, "--source",
                          str(feed), "--yes", "--no-progress", "--limit-output")
            binary, webui = _check_installed(installed, manifest)
            report["executableSha256"] = manifest["executableSha256"]
            report["phase"] = "lifecycle"
            report["lifecycle"] = PACKAGE_SMOKE._smoke_binary(binary, webui, lifecycle, rust_repo=args.rust_repo,
                                                              render_webui=False, expected_identity=_build_identity(args))
            profile = lifecycle / "leecher-profile"
            before_uninstall = profile_files(profile)
            if not before_uninstall or profile.resolve().is_relative_to(choco_root):
                raise RuntimeError("The lifecycle did not create a nonempty external profile")
            if update is not None:
                report["updateRollback"] = []
                for phase, candidate, expected in (("update", update, update_manifest), ("rollback", args, manifest)):
                    report["phase"] = phase
                    before_transaction = profile_files(profile)
                    flags = ("--allow-downgrade",) if phase == "rollback" else ()
                    choco_command(executable, "upgrade", PACKAGE_ID, "--version", candidate.release_version,
                                  "--source", str(feed), "--pre", "--yes", "--no-progress", "--limit-output", *flags)
                    if profile_files(profile) != before_transaction:
                        raise RuntimeError(f"Chocolatey {phase} modified the external eMuleBB profile")
                    binary, webui = _check_installed(installed, expected)
                    verified = _verify_retained_profile(
                        binary, webui, profile, scratch / f"{phase}.log", _build_identity(candidate),
                        report["lifecycle"]["localDownload"],
                    )
                    report["updateRollback"].append({
                        "operation": phase, "packageSha256": candidate.expected_package_sha256,
                        "payloadSha256": expected["sha256"], "profileRetainedByPackageManager": True,
                        **verified,
                    })
                before_uninstall = profile_files(profile)
        finally:
            if installed.exists():
                original_error = sys.exception()
                try:
                    choco_command(executable, "uninstall", PACKAGE_ID, "--yes", "--no-progress", "--limit-output")
                    if installed.exists() or installed.is_symlink():
                        raise RuntimeError("Chocolatey uninstall left the installed package directory")
                except Exception as cleanup_error:
                    if original_error is None:
                        report["phase"] = "uninstall"
                        raise
                    original_error.add_note(str(cleanup_error))
        report["phase"] = "retention"
        if profile_files(profile) != before_uninstall:
            raise RuntimeError("Chocolatey uninstall changed the external eMuleBB profile")
        report.update(packageRemoved=True, externalProfileRetained=True, phase="complete")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--disposable-guest", required=True, action="store_true")
    parser.add_argument("--package", required=True, type=Path)
    parser.add_argument("--expected-package-sha256", required=True)
    parser.add_argument("--expected-payload-sha256", required=True)
    parser.add_argument("--expected-source-sha", required=True)
    parser.add_argument("--platform", required=True, choices=tuple(WINDOWS_MACHINES))
    parser.add_argument("--release-dir", required=True, type=Path)
    parser.add_argument("--release-version", required=True)
    parser.add_argument("--rust-repo", required=True, type=Path)
    parser.add_argument("--update-fixture", type=Path, help="Verify an exact compatible update and rollback on the same profile.")
    parser.add_argument("--report-path", required=True, type=Path)
    args = parser.parse_args()
    if sys.platform != "win32":
        parser.error("Chocolatey qualification requires a disposable Windows guest")
    if any(re.fullmatch(r"[0-9a-f]{64}", value) is None
           for value in (args.expected_package_sha256, args.expected_payload_sha256)):
        parser.error("Package and payload identifiers must be full lowercase SHA-256 values")
    if re.fullmatch(r"[0-9a-f]{40}", args.expected_source_sha) is None:
        parser.error("Source must be a full lowercase commit SHA")
    report = {"schema": "emulebb.rust.chocolatey-smoke/1", "status": "failed", "phase": "admission",
              "packageSha256": args.expected_package_sha256, "platform": args.platform,
              "releaseVersion": args.release_version, "sourceSha": args.expected_source_sha}
    with args.report_path.open("x", encoding="utf-8") as stream:
        try:
            qualify(args, report)
            report["status"] = "passed"
        finally:
            json.dump(report, stream, indent=2, sort_keys=True)
            stream.write("\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
