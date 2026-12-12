"""Qualify one hosted Windows x86 ZIP using the dedicated replay guest."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys


ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from emule_test_harness.paths import get_workspace_output_root  # noqa: E402
from emule_test_harness.rust_local_ed2k import file_sha256  # noqa: E402
from emule_test_harness.windows_x86_replay_media import GUEST_TOOLS  # noqa: E402


def pinned_bundle(repo: Path, revision: str, destination: Path) -> None:
    """Capture a verified checkout's committed source without private checkout state."""
    command = ["git", "-C", str(repo)]
    actual = subprocess.check_output([*command, "rev-parse", "HEAD"], text=True, timeout=20).strip()
    if actual != revision:
        raise ValueError("The selected source checkout moved before replay")
    subprocess.run([*command, "bundle", "create", str(destination), "HEAD"], check=True, timeout=180)


def run_script(name: str, *args: str | Path, check: bool = True) -> int:
    """Use the maintained replay entry point with this interpreter."""
    return subprocess.run([sys.executable, "-B", ROOT / "scripts" / name, *args], check=check).returncode


def verify_release_ref(channel: str, package: Path, source: str, rust_repo: Path) -> None:
    ref = os.environ.get("GITHUB_REF")
    if os.name != "nt" or os.environ.get("GITHUB_ACTIONS") != "true":
        raise ValueError("Windows x86 qualification requires the dedicated Windows Actions runner")
    if channel == "nightly":
        if ref != "refs/heads/main":
            raise ValueError("Nightly Windows x86 qualification requires main")
        return
    version = re.fullmatch(r"emulebb-rust-v((?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*)){2})-windows-x86\.zip", package.name)
    event = os.environ.get("GITHUB_EVENT_NAME")
    tagged = version is not None and ref == f"refs/tags/rust-v{version[1]}" and event in {"push", "workflow_dispatch"}
    rehearsal = ref == "refs/heads/main" and event == "workflow_dispatch"
    if (version is None or not (tagged or rehearsal) or os.environ.get("GITHUB_REPOSITORY") != "emulebb/emulebb-rust"
            or os.environ.get("GITHUB_WORKFLOW_REF") != f"emulebb/emulebb-rust/.github/workflows/release.yml@{ref}"
            or re.fullmatch(r"[0-9a-f]{40}", source) is None
            or source != os.environ.get("GITHUB_SHA") or source != os.environ.get("GITHUB_WORKFLOW_SHA")):
        raise ValueError("Stable Windows x86 qualification requires the exact release tag or a rehearsal on main")
    if tagged:
        git = ["git", "-C", str(rust_repo)]
        subprocess.run([*git, "fetch", "--no-tags", "origin", "refs/heads/main"], check=True, timeout=90)
        subprocess.run([*git, "merge-base", "--is-ancestor", source, "FETCH_HEAD"], check=True, timeout=20)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    for flag in ("package", "contract", "rust-repo", "report-dir"):
        parser.add_argument(f"--{flag}", type=Path, required=True)
    for flag in ("source-sha", "harness-sha"):
        parser.add_argument(f"--{flag}", required=True)
    parser.add_argument("--channel", choices=("nightly", "stable"), default="nightly")
    args = parser.parse_args()
    output = get_workspace_output_root().resolve(strict=True)
    report = args.report_dir.resolve()
    if report == output or not report.is_relative_to(output):
        parser.error("Use a fresh receipt folder under the workspace output root")
    package = args.package.resolve(strict=True)
    rust_repo = args.rust_repo.resolve(strict=True)
    try:
        verify_release_ref(args.channel, package, args.source_sha, rust_repo)
    except ValueError as error:
        parser.error(str(error))
    operator = {}
    for key in ("QEMU_DIR", "BASE", "BASE_RECEIPT", "TOOLS", "TOOLS_RECEIPT"):
        value = os.environ.get(f"EMULEBB_WINDOWS_X86_{key}")
        if not value:
            parser.error(f"Configure EMULEBB_WINDOWS_X86_{key} on the dedicated runner")
        operator[key] = Path(value).resolve(strict=True)
    workflow = {"repository": os.environ["GITHUB_REPOSITORY"], "runId": os.environ["GITHUB_RUN_ID"],
                "runAttempt": os.environ["GITHUB_RUN_ATTEMPT"], "workflowSha": args.source_sha}
    manifest = package.with_name(package.name + ".manifest.json")
    report.mkdir(parents=True, exist_ok=False)
    kit = report / "guest-inputs"
    kit.mkdir()
    receipt = json.loads(operator["TOOLS_RECEIPT"].read_bytes())
    for name in GUEST_TOOLS:
        item = operator["TOOLS"] / name
        if file_sha256(item) != receipt["tools"][name]:
            raise ValueError(f"Retained Windows x86 guest tool differs from its receipt: {name}")
        shutil.copyfile(item, kit / name)
    contract = kit / "contract.yaml"
    shutil.copyfile(args.contract, contract)
    pinned_bundle(rust_repo, args.source_sha, kit / "rust.bundle")
    pinned_bundle(ROOT, args.harness_sha, kit / "harness.bundle")
    producer = report / "producer.json"
    producer.write_text(json.dumps(workflow) + "\n", encoding="utf-8")
    base = operator["BASE"]
    replay_name = f"replay-{workflow['runId']}-{workflow['runAttempt']}"
    iso = base.with_name(f"{replay_name}.iso")
    media_receipt = report / "media.json"
    run_script("prepare-windows-x86-replay-media.py", "--package", package, "--guest-inputs", kit,
               "--output", iso, "--receipt", media_receipt, "--source-sha", args.source_sha,
               "--harness-sha", args.harness_sha, "--contract-sha256", file_sha256(contract),
               "--producer-workflow", producer, "--manifest-sha256", file_sha256(manifest),
               "--channel", args.channel)
    overlay = base.with_name(f"{replay_name}.qcow2")
    guest = report / "guest"
    status = run_script("run-windows-x86-replay.py", "--qemu-dir", operator["QEMU_DIR"], "--iso", iso,
                        "--media-receipt", media_receipt, "--base", base, "--base-receipt",
                        operator["BASE_RECEIPT"], "--overlay", overlay, "--report-dir", guest, "--unattended", check=False)
    serial = guest / "guest-serial.log"
    if not serial.is_file():
        return status or 1
    readback = run_script("read-windows-x86-replay.py", "--serial", serial, "--media-receipt", media_receipt,
                          "--output-dir", report / "readback", check=False)
    return status or readback


if __name__ == "__main__":
    raise SystemExit(main())
