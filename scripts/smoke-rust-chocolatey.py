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

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from emule_test_harness.build_provenance import require_clean_git_source
from emule_test_harness.rust_local_ed2k import file_sha256
from emule_test_harness.script_modules import load_script_module


PACKAGE_ID = "emulebb-rust"
WINDOWS_MACHINES = {"x64": 0x8664, "arm64": 0xAA64}
PACKAGE_SMOKE = load_script_module("rust_chocolatey_lifecycle", "smoke-rust-release-package.py")


def choco_command(executable: str, *args: str) -> str:
    """Fail closed on a package manager error and keep its console output."""
    result = subprocess.run([executable, *args], capture_output=True, text=True, errors="replace", timeout=300)
    if result.returncode:
        print(result.stdout[-2500:] + result.stderr[-2500:], file=sys.stderr)
        raise RuntimeError(f"Chocolatey {args[0]} exited with status {result.returncode}")
    return result.stdout


def profile_files(profile: Path) -> dict[str, str]:
    return {path.relative_to(profile).as_posix(): file_sha256(path)
            for path in profile.rglob("*") if path.is_file()}


def qualify(args: argparse.Namespace, report: dict) -> None:
    source = require_clean_git_source(args.rust_repo, label="Chocolatey payload source")
    if source.revision != args.expected_source_sha:
        raise RuntimeError("Rust fixture does not match the expected release source")
    report["harnessSha"] = require_clean_git_source(PACKAGE_SMOKE.REPO_ROOT, label="Chocolatey smoke harness").revision
    report["windows"] = PACKAGE_SMOKE._windows_host_identity()
    if report["windows"]["nativeMachine"] != WINDOWS_MACHINES[args.platform]:
        raise RuntimeError("The guest's native Windows machine differs from the selected platform")
    if args.package.is_symlink() or file_sha256(args.package) != args.expected_package_sha256:
        raise RuntimeError("Chocolatey candidate SHA-256 mismatch")
    if args.package.name != f"{PACKAGE_ID}.{args.release_version}.nupkg":
        raise RuntimeError("Chocolatey candidate filename does not match the selected release")

    payload = args.release_dir / f"emulebb-rust-v{args.release_version}-windows-{args.platform}.zip"
    manifest = PACKAGE_SMOKE._verify_package_manifest(payload, args.expected_source_sha, args.release_version)
    if manifest["sha256"] != args.expected_payload_sha256:
        raise RuntimeError("Windows ZIP differs from the independently selected payload digest")
    report["payloadSha256"] = manifest["sha256"]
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
        staged = feed / args.package.name
        shutil.copyfile(args.package, staged)
        if file_sha256(staged) != args.expected_package_sha256:
            raise RuntimeError("The staged Chocolatey install input changed")
        lifecycle = scratch / "lifecycle"
        lifecycle.mkdir()
        try:
            report["phase"] = "install"
            choco_command(executable, "install", PACKAGE_ID, "--version", args.release_version, "--source",
                          str(feed), "--yes", "--no-progress", "--limit-output")
            root = installed / "tools" / "emulebb-rust"
            binary = root / "emulebb-rust.exe"
            webui = root / "webui"
            files = manifest["perFileSha256"]
            if file_sha256(binary) != manifest["executableSha256"]:
                raise RuntimeError("Chocolatey installed a daemon different from the admitted Windows ZIP")
            for relative, digest in files.items():
                if relative.startswith("emulebb-rust/webui/"):
                    asset = root / relative.removeprefix("emulebb-rust/")
                    if not asset.resolve().is_relative_to(webui.resolve()) or file_sha256(asset) != digest:
                        raise RuntimeError("Chocolatey installed WebUI assets different from the admitted Windows ZIP")
            report["executableSha256"] = manifest["executableSha256"]
            report["phase"] = "lifecycle"
            identity = {"version": args.release_version, "build": "release", "platform": args.platform,
                        "channel": "nightly", "sourceRevision": args.expected_source_sha}
            report["lifecycle"] = PACKAGE_SMOKE._smoke_binary(binary, webui, lifecycle, rust_repo=args.rust_repo,
                                                              render_webui=False, expected_identity=identity)
            profile = lifecycle / "leecher-profile"
            before_uninstall = profile_files(profile)
            if not before_uninstall or profile.resolve().is_relative_to(choco_root):
                raise RuntimeError("The lifecycle did not create a nonempty external profile")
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
