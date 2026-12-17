"""Prepare the sealed native LoongArch lifecycle kit without starting a guest."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile
from tempfile import TemporaryDirectory

from .loongarch_replay_media import FIXTURE_SCHEMA, GUEST_FILES
from .paths import get_required_emule_workspace_root, get_workspace_output_root
from .portable_cidata_media import _archive, _hosted_workflow
from .portable_guest_replay import Input
from .rust_local_ed2k import file_sha256


TEMPLATES = Path(__file__).resolve().parents[1] / "manifests/loongarch-runtime"


def _git(directory: Path, *args: str) -> str:
    return subprocess.check_output(
        ["git", "-C", str(directory), *args], text=True, timeout=120,
    ).strip()


def _capsule(repo: Path, revision: str, output: Path, scratch: Path) -> None:
    if re.fullmatch(r"[0-9a-f]{40}", revision) is None or _git(repo, "rev-parse", f"{revision}^{{commit}}") != revision:
        raise ValueError("Each source capsule requires an exact full Git commit SHA")
    compressed = output.name.endswith(".tar.gz")
    bare = scratch / output.name.removesuffix(".tar.gz" if compressed else ".tar")
    _git(scratch, "init", "--quiet", "--bare", "--template=", "--initial-branch=fixture", str(bare))
    # A local fetch copies the selected commit and tree without copying checkout
    # metadata, remote credentials, or dirty files from the source repository.
    _git(bare, "-c", "protocol.file.allow=always", "fetch", "--quiet", "--no-tags", "--no-write-fetch-head",
         "--depth=1", repo.as_uri(), f"{revision}:refs/heads/fixture")
    if _git(bare, "rev-parse", "HEAD") != revision or _git(bare, "rev-list", "--count", "HEAD") != "1":
        raise ValueError("Source capsule differs from the selected one-commit snapshot")
    with tarfile.open(output, "x:gz" if compressed else "x") as archive:
        archive.add(bare, arcname=".")


def _source_capsule_command(argv: list[str]) -> None:
    parser = argparse.ArgumentParser(description="Archive one exact commit as a bare, shallow guest source capsule.")
    parser.add_argument("--repo", type=Path, required=True)
    parser.add_argument("--revision", required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args(argv)
    workspace = get_required_emule_workspace_root().resolve(strict=True)
    root = get_workspace_output_root().resolve(strict=True)
    repo, output = args.repo.resolve(strict=True), args.output.resolve()
    if (not any(repo.is_relative_to(workspace / boundary) for boundary in ("repos", "workspaces"))
            or not output.is_relative_to(root) or output.exists() or not output.parent.is_dir()
            or not output.name.endswith((".tar.gz", ".tar"))):
        parser.error("Select a managed repo and a fresh .tar.gz or .tar under the workspace output root")
    try:
        with TemporaryDirectory(dir=output.parent, prefix="exact-source-capsule-") as temporary:
            directory = Path(temporary)
            capsule = directory / output.name
            _capsule(repo, args.revision, capsule, directory)
            os.link(capsule, output)
    except (OSError, subprocess.SubprocessError, ValueError) as error:
        parser.error(str(error))
    print(f"{file_sha256(output)}  {output}")


def stage_fixture(args: argparse.Namespace) -> dict:
    package = Input.read(args.package)
    workflow = _hosted_workflow() if args.hosted_run else None
    channel = "nightly"
    if workflow is not None:
        # The Builder job selects the release channel before downloading the archive.
        channel = os.environ.get("PORT_MODE", "")
        if channel == "diagnostic" and workflow["repository"] == "emulebb/emulebb-build":
            channel = "nightly"
        if channel not in {"nightly", "stable"}:
            raise ValueError("Hosted LoongArch replay requires the workflow's selected Nightly or Stable channel")
    if args.retained_hosted_run is not None:
        run_id, attempt, revision = args.retained_hosted_run
        if (args.hosted_run or any(re.fullmatch(r"[1-9][0-9]*", value) is None for value in (run_id, attempt))
                or re.fullmatch(r"[0-9a-f]{40}", revision) is None):
            raise ValueError("Select a separate retained LoongArch build run, attempt, and exact Builder commit")
        workflow = {"repository": "emulebb/emulebb-build", "runId": run_id,
                    "runAttempt": attempt, "workflowSha": revision}
    manifest, archive_pin, sbom_pin = _archive("loong64", package, args.manifest_sha256, args.source_sha, workflow, channel)
    contract = Input.read(args.contract)
    tools = Input.read(args.tools_iso)
    with TemporaryDirectory(dir=args.output.parent, prefix="loong64-runtime-") as temporary:
        scratch = Path(temporary)
        stage = scratch / "fixture"
        stage.mkdir()
        for name in ("run-in-guest.sh", "run-package.py"):
            # Normalize checkout line endings for the guest shell.
            (stage / name).write_text((TEMPLATES / name).read_text(encoding="utf-8"), encoding="utf-8", newline="\n")
        shutil.copyfile(contract.path, stage / "contract.yaml")
        if file_sha256(stage / "contract.yaml") != contract.digest:
            raise ValueError("Staged OpenAPI contract differs from its digest")
        _capsule(args.rust_repo, args.source_sha, stage / "rust-git.tar.gz", scratch)
        _capsule(args.harness_repo, args.harness_sha, stage / "harness-git.tar.gz", scratch)
        hashes = {name: file_sha256(stage / name) for name in sorted(GUEST_FILES)}
        result = {
            "schema": FIXTURE_SCHEMA, "status": "verified-guest-inputs",
            "sourceSha": args.source_sha, "harnessSha": args.harness_sha, "runtimePlatform": "loong64",
            "version": manifest["version"], "channel": manifest["channel"], "guestVcpus": 2,
            "harnessDeadlineSeconds": 4800, "httpTimeoutSeconds": 30, "files": hashes,
            "packageSha256": package.digest, "manifestSha256": archive_pin.digest, "sbomSha256": sbom_pin.digest,
            "toolMediaSha256": tools.digest, "runtimeExecuted": False, "publicationEligible": False,
        }
        if workflow is not None:
            result["workflow"] = workflow
        if args.retained_hosted_run is not None:
            result["replayScope"] = "retained-hosted-package-local-replay"
        stage.rename(args.output)
    return result


def main() -> None:
    if sys.argv[1:2] == ["source-capsule"]:
        _source_capsule_command(sys.argv[2:])
        return
    parser = argparse.ArgumentParser(description=__doc__, epilog="Use source-capsule --help to archive an exact source commit.")
    for flag in ("package", "contract", "tools-iso"):
        parser.add_argument(f"--{flag}", nargs=2, metavar=("PATH", "SHA256"), required=True)
    for flag in ("manifest-sha256", "source-sha", "harness-sha"):
        parser.add_argument(f"--{flag}", required=True)
    for flag in ("rust-repo", "harness-repo", "output", "receipt"):
        parser.add_argument(f"--{flag}", type=lambda value: Path(value).resolve(), required=True)
    origin = parser.add_mutually_exclusive_group()
    origin.add_argument("--hosted-run", action="store_true",
                        help="Require a package from the selected channel and current GitHub Actions attempt")
    origin.add_argument("--retained-hosted-run", nargs=3, metavar=("RUN_ID", "ATTEMPT", "BUILDER_SHA"),
                        help="Replay a previously verified GitHub Actions package locally")
    args = parser.parse_args()
    root = get_workspace_output_root().resolve(strict=True)
    if (any(not path.is_relative_to(root) or path.exists() or not path.parent.is_dir()
            for path in (args.output, args.receipt)) or args.receipt.is_relative_to(args.output)):
        parser.error("Select a fresh fixture directory and separate new receipt under the workspace output root")
    try:
        result = stage_fixture(args)
        with args.receipt.open("x", encoding="utf-8", newline="\n") as stream:
            json.dump(result, stream, indent=2, sort_keys=True)
            stream.write("\n")
    except (OSError, subprocess.SubprocessError, ValueError) as error:
        parser.error(str(error))
    print(args.receipt)


if __name__ == "__main__":
    main()
