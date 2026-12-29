"""Qualify one hosted Windows x86 ZIP using the dedicated replay guest."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import traceback
from uuid import uuid4


ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from emule_test_harness.mechanical_guest_volume import (  # noqa: E402
    VOLUME_ROOT_ENV,
    configured_volume,
    inherited_volume,
    mechanical_volume_lease,
)
from emule_test_harness.paths import get_required_emule_workspace_root, get_workspace_output_root  # noqa: E402
from emule_test_harness.rust_local_ed2k import file_sha256  # noqa: E402
from emule_test_harness.vm_lab_inventory import legacy_proof, load_inventory, run_directory, workload_volume  # noqa: E402
from emule_test_harness.windows_x86_replay_media import GUEST_TOOLS, load_iso_writer  # noqa: E402
from emule_test_harness.windows_x86_replay_receipt import failure_stage  # noqa: E402


def pinned_bundle(repo: Path, revision: str, destination: Path, *, ref: str = "HEAD", log=None) -> None:
    """Capture a verified checkout's committed source without private checkout state."""
    command = ["git", "-C", str(repo)]
    actual = subprocess.check_output([*command, "rev-parse", ref + "^{commit}"], text=True, timeout=20, stderr=log).strip()
    if actual != revision:
        raise ValueError("The selected source checkout moved before replay")
    subprocess.run([*command, "bundle", "create", str(destination), ref],
                   check=True, stdout=log, stderr=log)


def run_script(name: str, *args: str | Path, check: bool = True, log=None) -> int:
    """Use the maintained replay entry point with this interpreter."""
    return subprocess.run([sys.executable, "-B", ROOT / "scripts" / name, *args],
                          check=check, stdout=log, stderr=log).returncode


def local_placement() -> tuple[dict, str, Path, Path]:
    """Resolve the Windows x86 placement for both preview and execution."""
    if os.name != "nt" or os.environ.get("GITHUB_ACTIONS") == "true":
        raise ValueError("Local VM placement requires an interactive Windows host")
    workspace = get_required_emule_workspace_root()
    inventory = load_inventory(workspace)
    volume_id, volume = workload_volume(workspace, inventory, "windows-x86")
    inherited = inherited_volume()
    # WHY: the default disk can serve a different workload. Only accept that
    # split when both the default and the assigned disk are registered.
    default = inventory.get("storage", {}).get("environment", {}).get(VOLUME_ROOT_ENV)
    if default and inherited is not None:
        if inherited != Path(default) or not any(row.get("root") and Path(row["root"]) == inherited
                                                 for row in inventory["volumes"].values()):
            raise ValueError("The inherited mechanical volume disagrees with the registered default")
    elif inherited is not None and inherited != volume:
        raise ValueError("The inherited mechanical volume disagrees with the registered Windows x86 volume")
    return inventory, volume_id, volume, run_directory(volume, f"windows-x86-{uuid4().hex}")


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
        subprocess.run([*git, "fetch", "--no-tags", "origin", "refs/heads/main"], check=True)
        subprocess.run([*git, "merge-base", "--is-ancestor", source, "FETCH_HEAD"], check=True, timeout=20)


def published_replay_inputs(package: Path, selected_digest: str, source: str) -> tuple[dict, str]:
    """Select the original GitHub producer behind an independently pinned published manifest."""
    manifest = package.with_name(package.name + ".manifest.json")
    if not re.fullmatch(r"[0-9a-f]{64}", selected_digest) or file_sha256(manifest) != selected_digest:
        raise ValueError("Published Windows x86 manifest differs from the selected release digest")
    record = json.loads(manifest.read_bytes())
    workflow = record["workflow"]
    version = record["version"]
    if (record["asset"] != package.name or record["sha256"] != file_sha256(package)
            or record["origin"] != "github-actions" or workflow["repository"] != "emulebb/emulebb-rust"
            or workflow["workflowSha"] != source or record["source"]["emulebbRust"]["commit"] != source
            or not re.fullmatch(r"[0-9a-f]{40}", source)
            or not re.fullmatch(r"[0-9A-Za-z.-]+[.-]nightly\.[0-9]{8}\.g[0-9a-f]{7,40}", version)
            or not source.startswith(version.rsplit(".g", 1)[1])):
        raise ValueError("Select the exact published Windows x86 Nightly ZIP and Rust source")
    return workflow, "refs/tags/rust-v" + version


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    inspection = parser.add_mutually_exclusive_group()
    inspection.add_argument("--plan-placement", action="store_true", help="Preview local placement without staging a guest.")
    inspection.add_argument("--resolve-legacy-proof", metavar="ID", help="Print an existing private proof path.")
    for flag in ("package", "contract", "rust-repo", "report-dir"):
        parser.add_argument(f"--{flag}", type=Path)
    for flag in ("source-sha", "harness-sha"):
        parser.add_argument(f"--{flag}")
    parser.add_argument("--channel", choices=("nightly", "stable"), default="nightly")
    parser.add_argument("--require-mechanical-volume-lease", action="store_true",
                        help="Require the dedicated runner's shared mechanical guest volume.")
    parser.add_argument("--replay-published-manifest-sha256",
                        help="On an interactive Windows host, replay the exact published Nightly with a local receipt.")
    parser.add_argument("--operator-inputs", type=Path, help="Operator-local JSON map for a published ZIP replay.")
    parser.add_argument("--preflight", action="store_true", help="Verify published replay inputs without staging a guest.")
    args = parser.parse_args()
    try:
        if args.plan_placement:
            _, volume_id, _, planned = local_placement()
            print(f"Windows x86 volume {volume_id}: {planned}")
            return 0
        if args.resolve_legacy_proof:
            if os.environ.get("GITHUB_ACTIONS") == "true":
                raise ValueError("Private VM lab proofs can only be resolved locally")
            print(legacy_proof(load_inventory(get_required_emule_workspace_root()), args.resolve_legacy_proof))
            return 0
        required = ("package", "contract", "rust_repo", "report_dir", "source_sha", "harness_sha")
        missing = [f"--{name.replace('_', '-')}" for name in required if getattr(args, name) is None]
        if missing:
            parser.error(f"the following arguments are required: {', '.join(missing)}")
        local_pin = args.replay_published_manifest_sha256
        inventory, volume_id, volume, local_run = local_placement() if local_pin is not None else (None, None, None, None)
    except (RuntimeError, ValueError, OSError) as error:
        parser.error(str(error))
    try:
        load_iso_writer()
    except ImportError:
        parser.error("Install scripts/windows-x86-replay/host-requirements.txt in the replay host interpreter")
    output = get_workspace_output_root().resolve(strict=True)
    report = args.report_dir.resolve()
    if report == output or not report.is_relative_to(output):
        parser.error("Use a fresh receipt folder under the workspace output root")
    if local_run is not None and not args.preflight and report.exists():
        parser.error("Use a fresh receipt folder under the workspace output root")
    package = args.package.resolve(strict=True)
    rust_repo = args.rust_repo.resolve(strict=True)
    if local_pin is None and (args.operator_inputs is not None or args.preflight):
        parser.error("The operator input file and preflight are for local published ZIP replay only")
    try:
        if local_pin is not None:
            if os.name != "nt" or os.environ.get("GITHUB_ACTIONS") == "true" or args.channel != "nightly":
                raise ValueError("Published ZIP replay requires interactive local Windows and the Nightly channel")
            workflow, rust_ref = published_replay_inputs(package, local_pin, args.source_sha)
        else:
            verify_release_ref(args.channel, package, args.source_sha, rust_repo)
            workflow = {"repository": os.environ["GITHUB_REPOSITORY"], "runId": os.environ["GITHUB_RUN_ID"],
                        "runAttempt": os.environ["GITHUB_RUN_ATTEMPT"], "workflowSha": args.source_sha}
            rust_ref = "HEAD"
    except (KeyError, OSError, TypeError, ValueError) as error:
        parser.error(str(error))
    try:
        inputs = json.loads(args.operator_inputs.read_bytes())["environment"] if args.operator_inputs else os.environ
        if not hasattr(inputs, "get"):
            raise ValueError("Expected a mapping")
    except (KeyError, OSError, TypeError, ValueError):
        parser.error("Could not read the operator-local Windows guest input map")
    operator = {}
    for key in ("QEMU_DIR", "BASE", "BASE_RECEIPT", "TOOLS", "TOOLS_RECEIPT"):
        value = inputs.get(f"EMULEBB_WINDOWS_X86_{key}")
        if not value:
            parser.error(f"Configure EMULEBB_WINDOWS_X86_{key} on the dedicated runner")
        try:
            operator[key] = Path(value).resolve(strict=True)
        except (OSError, RuntimeError):
            parser.error(f"Select an existing EMULEBB_WINDOWS_X86_{key} input on the dedicated runner")
    try:
        if local_run is None:
            volume = configured_volume(required=args.require_mechanical_volume_lease)
    except ValueError as error:
        parser.error(str(error))
    if volume is not None:
        workspace = get_required_emule_workspace_root().resolve(strict=True)
        base = operator["BASE"]
        if volume.is_relative_to(workspace) or not base.is_relative_to(volume):
            parser.error("Select the sealed Windows base on the configured guest volume outside the source workspace")
        if local_run is not None:
            base_root = volume / "emulebb-lab" / "bases"
            try:
                if not base.is_relative_to(base_root) and base != legacy_proof(inventory, "windows-x86-unattended-base"):
                    raise ValueError("Select a Windows base from the registered bases directory or its pinned legacy entry")
            except (OSError, ValueError) as error:
                parser.error(str(error))
        try:
            base_mode = base.stat().st_mode
        except OSError:
            parser.error("Could not read the configured Windows base attributes")
        if not stat.S_ISREG(base_mode) or base_mode & stat.S_IWRITE:
            parser.error("Mark the sealed Windows base read-only before qualification")
    if local_run is not None:
        print(f"Windows x86 volume {volume_id}: {local_run}", flush=True)
    if args.preflight:
        for repo, ref, expected in ((rust_repo, rust_ref, args.source_sha), (ROOT, "HEAD", args.harness_sha)):
            observed = subprocess.check_output(["git", "-C", str(repo), "rev-parse", ref + "^{commit}"],
                                               text=True, timeout=20).strip()
            if observed != expected:
                parser.error("The selected Rust or Harness revision differs from the planned replay")
        metadata = json.loads(package.with_name(package.name + ".manifest.json").read_bytes())
        sbom = package.with_name(package.name.removesuffix(".zip") + ".sbom.spdx.json")
        if file_sha256(sbom) != metadata["sbomSha256"] or not args.contract.is_file():
            parser.error("The published SBOM or selected OpenAPI contract is missing or differs")
        receipt = json.loads(operator["TOOLS_RECEIPT"].read_bytes())
        for name in GUEST_TOOLS:
            if file_sha256(operator["TOOLS"] / name) != receipt["tools"][name]:
                parser.error("The retained Windows x86 guest tooling differs from its trusted receipt")
        print("Published Windows x86 replay input checks passed")
        return 0
    if volume is None:
        report.mkdir(parents=True, exist_ok=False)
        return qualify(args, package, rust_repo, report, operator, workflow)

    try:
        with mechanical_volume_lease(volume) as lease:
            report.mkdir(parents=True, exist_ok=False)
            with (report / "qualification.log").open("xb") as log:
                try:
                    result = qualify(args, package, rust_repo, report, operator, workflow, lease=lease, log=log,
                                     rust_ref=rust_ref, manifest_pin=local_pin, local_run=local_run)
                    if local_pin is not None:
                        (report / "local-replay.json").write_text(json.dumps({
                            "origin": "local-development", "publicationEligible": False,
                            "sourceSha": args.source_sha, "harnessSha": args.harness_sha,
                            "publishedManifestSha256": local_pin, "producerWorkflow": workflow, "exitCode": result,
                        }) + "\n", encoding="utf-8")
                    return result
                except Exception:
                    # The subprocess trace can include operator-local media paths.
                    log.write(traceback.format_exc().encode("utf-8", errors="backslashreplace"))
                    raise RuntimeError("Windows x86 qualification stopped; inspect the runner-local diagnostics "
                                       "and recover the guest volume lease") from None
    except RuntimeError as error:
        parser.error(str(error))
    except OSError:
        parser.error("Could not operate the shared guest volume; inspect the runner-local inputs and lease")


def qualify(args, package: Path, rust_repo: Path, report: Path, operator: dict, workflow: dict,
            *, lease: Path | None = None, log=None, rust_ref: str = "HEAD", manifest_pin: str | None = None,
            local_run: Path | None = None) -> int:
    """Run the exact package witness and reclaim its leased scratch after shutdown."""
    manifest = package.with_name(package.name + ".manifest.json")
    base = operator["BASE"]
    if local_run is not None:
        local_run = run_directory(lease.parent, local_run.name)
        local_run.mkdir(parents=True)
        iso = local_run / "replay.iso"
        overlay = local_run / "guest.qcow2"
    else:
        replay_name = f"replay-{workflow['runId']}-{workflow['runAttempt']}"
        iso = base.with_name(f"{replay_name}.iso")
        overlay = base.with_name(f"{replay_name}.qcow2")
    partial_iso = iso.with_suffix(".partial.iso")
    if lease is not None and any(path.exists() or path.is_symlink() for path in (iso, partial_iso, overlay)):
        raise FileExistsError("Use fresh guest scratch for the selected run attempt")
    kit = (lease if lease is not None else report) / "guest-inputs"
    kit.mkdir()
    receipt = json.loads(operator["TOOLS_RECEIPT"].read_bytes())
    for name in GUEST_TOOLS:
        item = operator["TOOLS"] / name
        if file_sha256(item) != receipt["tools"][name]:
            raise ValueError(f"Retained Windows x86 guest tool differs from its receipt: {name}")
        shutil.copyfile(item, kit / name)
    contract = kit / "contract.yaml"
    shutil.copyfile(args.contract, contract)
    pinned_bundle(rust_repo, args.source_sha, kit / "rust.bundle", ref=rust_ref, log=log)
    pinned_bundle(ROOT, args.harness_sha, kit / "harness.bundle", log=log)
    producer = report / "producer.json"
    producer.write_text(json.dumps(workflow) + "\n", encoding="utf-8")
    media_receipt = report / "media.json"
    volume_kit = ("--leased-guest-kit",) if lease is not None else ()
    registered_run = ("--registered-local-run",) if local_run is not None else ()
    run_script("prepare-windows-x86-replay-media.py", "--package", package, "--guest-inputs", kit,
               "--output", iso, "--receipt", media_receipt, "--source-sha", args.source_sha,
               "--harness-sha", args.harness_sha, "--contract-sha256", file_sha256(contract),
               "--producer-workflow", producer, "--manifest-sha256", manifest_pin or file_sha256(manifest),
               "--channel", args.channel, *volume_kit, *registered_run, log=log)
    guest = report / "guest"
    status = run_script("run-windows-x86-replay.py", "--qemu-dir", operator["QEMU_DIR"], "--iso", iso,
                        "--media-receipt", media_receipt, "--base", base, "--base-receipt",
                        operator["BASE_RECEIPT"], "--overlay", overlay, "--report-dir", guest, "--unattended",
                        *registered_run, check=False, log=log)
    if lease is not None:
        # WHY: A return from the replay driver alone cannot exclude a surviving
        # QEMU process. This receipt is written after the guest and cold check end.
        final = json.loads((guest / "runtime-exit.json").read_bytes())
        if any(type(final.get(key)) is not int for key in ("qemuExit", "coldDiskCheckExit")):
            raise ValueError("The replay driver did not confirm guest shutdown and cold disk check")
    serial = guest / "guest-serial.log"
    readback = 1
    if serial.is_file():
        readback = run_script("read-windows-x86-replay.py", "--serial", serial, "--media-receipt", media_receipt,
                              "--output-dir", report / "readback", check=False, log=log)
    if lease is not None:
        iso.unlink()
        overlay.unlink()
        for name in (*GUEST_TOOLS, "contract.yaml", "rust.bundle", "harness.bundle"):
            (kit / name).unlink()
        kit.rmdir()
        if local_run is not None:
            local_run.rmdir()
    if status or readback:
        # WHY: the runner deletes its temporary report. Retain only a fixed stage and exit codes.
        stage = "replay-driver" if status else failure_stage(report / "readback")
        print(f"Windows x86 failure stage={stage} replayExit={status} readbackExit={readback}",
              file=sys.stderr, flush=True)
    return status or readback


if __name__ == "__main__":
    raise SystemExit(main())
