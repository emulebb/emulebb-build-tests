"""Verify inputs and assemble a read-only Windows x86 package replay disc."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
from zipfile import ZipFile

from .mechanical_guest_volume import LEASE_NAME, configured_volume
from .paths import get_required_emule_workspace_root, get_workspace_output_root
from .rust_local_ed2k import file_sha256
from .vm_lab_inventory import load_inventory, workload_volume


GUEST_TOOLS = ("python.zip", "git.zip", "deps.zip", "psutil.zip")
GUEST_BOOTSTRAP = ("follow.py", "follow.cmd", "route.cmd")
STARTUP_PROVISIONING = ("boot.cmd", "setup.cmd")
PRIMARY_NAMES = {
    "input.json": "INPUT.JSN", "manifest.json": "MANIFEST.JSN", "sbom.json": "SBOM.JSN",
    "contract.yaml": "CONTRACT.YML", "harness.bundle": "HARNESS.BDL", "rust.bundle": "RUST.BDL",
}


class _DigestWriter:
    """Hash PyCdlib's ISO member readback without making a second copy."""

    def __init__(self) -> None:
        self.digest = hashlib.sha256()

    def write(self, data: bytes) -> int:
        self.digest.update(data)
        return len(data)


def _verify_executable(package: Path, manifest: dict) -> None:
    """Check the candidate's PE32 format and digest before guest-only execution."""
    with ZipFile(package) as archive:
        daemons = [name for name in archive.namelist() if name.rsplit("/", 1)[-1] == "emulebb-rust.exe"]
        if len(daemons) != 1:
            raise ValueError("Expected one Windows daemon in the package")
        with archive.open(daemons[0]) as executable:
            header = executable.read(64)
            if len(header) != 64 or header[:2] != b"MZ":
                raise ValueError("Packaged daemon has no DOS executable header")
            executable.seek(int.from_bytes(header[60:64], "little"))
            coff = executable.read(24)
            if (len(coff) != 24 or coff[:6] != b"PE\0\0\x4c\x01"
                    or executable.read(2) != b"\x0b\x01"):
                raise ValueError("Packaged daemon has no x86 PE32 header")
            executable.seek(0)
            if hashlib.file_digest(executable, "sha256").hexdigest() != manifest["executableSha256"]:
                raise ValueError("Packaged executable differs from its manifest")


def _verify_package_origin(manifest: dict, workflow: dict | None) -> None:
    if workflow is not None and (
        not isinstance(workflow, dict)
        or set(workflow) != {"repository", "runId", "runAttempt", "workflowSha"}
        or not all(isinstance(value, str) for value in workflow.values())
        or re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", workflow["repository"]) is None
        or any(re.fullmatch(r"[1-9][0-9]*", workflow[name]) is None for name in ("runId", "runAttempt"))
        or re.fullmatch(r"[0-9a-f]{40}", workflow["workflowSha"]) is None
    ):
        raise ValueError("Select the exact repository, run ID, attempt, and workflow revision")
    origin = "github-actions" if workflow is not None else "local-development"
    if manifest.get("origin") != origin or manifest.get("workflow") != workflow:
        raise ValueError("Windows x86 manifest producer differs from the selected origin and workflow")


def load_iso_writer():
    """Check the pinned host ISO dependency without staging guest media."""
    from pycdlib import PyCdlib

    return PyCdlib


def _write_iso(files: dict[str, Path], hashes: dict[str, str], staging: Path) -> None:
    iso_writer = load_iso_writer()
    image = iso_writer()
    image.new(joliet=3, vol_ident="EMULEBB_X86_QA")
    try:
        for name, path in files.items():
            primary = PRIMARY_NAMES.get(name, name.upper())
            image.add_file(str(path), iso_path=f"/{primary};1", joliet_path=f"/{name}")
        image.write(str(staging))
    finally:
        image.close()

    image.open(str(staging))
    try:
        for name, expected in hashes.items():
            reader = _DigestWriter()
            image.get_file_from_iso_fp(reader, joliet_path=f"/{name}")
            if reader.digest.hexdigest() != expected:
                raise ValueError(f"ISO readback differs for {name}")
    finally:
        image.close()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    for flag in ("package", "guest-inputs", "output", "receipt"):
        parser.add_argument(f"--{flag}", type=Path, required=True)
    for flag in ("source-sha", "harness-sha", "contract-sha256"):
        parser.add_argument(f"--{flag}", required=True)
    parser.add_argument("--channel", choices=("nightly", "stable"), default="nightly")
    parser.add_argument("--producer-workflow", type=Path, help="Independently selected Actions producer workflow JSON.")
    parser.add_argument("--manifest-sha256", help="Independently selected manifest digest for the hosted ZIP.")
    parser.add_argument("--retained-bootstrap", action="store_true",
                        help="Use retained guest scripts from the kit for a historical local replay.")
    parser.add_argument("--leased-guest-kit", action="store_true",
                        help="Use the qualification kit inside the held mechanical guest volume lease.")
    parser.add_argument("--registered-local-run", action="store_true",
                        help="Resolve the leased Windows x86 run from the local inventory.")
    parser.add_argument("--provision-startup", action="store_true",
                        help="Include the startup installer for a separate local provisioning overlay.")
    args = parser.parse_args()
    for digest, length in ((args.source_sha, 40), (args.harness_sha, 40), (args.contract_sha256, 64)):
        if re.fullmatch(rf"[0-9a-f]{{{length}}}", digest) is None:
            parser.error("Select full lowercase source revisions and contract digest")
    if (args.producer_workflow is None) != (args.manifest_sha256 is None):
        parser.error("Hosted replay requires both the producer workflow and the manifest digest")
    if args.manifest_sha256 is not None and re.fullmatch(r"[0-9a-f]{64}", args.manifest_sha256) is None:
        parser.error("Select the full lowercase manifest digest")
    if args.retained_bootstrap and args.producer_workflow is not None:
        parser.error("Hosted replay requires the maintained guest scripts")
    if args.provision_startup and (args.retained_bootstrap or os.environ.get("GITHUB_ACTIONS") == "true"):
        parser.error("Startup provisioning requires the maintained scripts and a local operator run")
    workflow = None
    if args.producer_workflow is not None:
        workflow = json.loads(args.producer_workflow.read_text(encoding="utf-8-sig"))
        if not isinstance(workflow, dict):
            parser.error("Producer workflow must be a JSON object")

    root = get_workspace_output_root().resolve(strict=True)
    package, kit, receipt = (path.resolve() for path in (args.package, args.guest_inputs, args.receipt))
    output = args.output.resolve()
    if not all(path.is_relative_to(root) for path in (package, receipt)):
        parser.error("Package and receipt must be below the workspace output root")
    if args.registered_local_run and (not args.leased_guest_kit or os.environ.get("GITHUB_ACTIONS") == "true"):
        parser.error("Registered replay media requires a leased local run")
    if args.leased_guest_kit:
        try:
            if args.registered_local_run:
                workspace = get_required_emule_workspace_root().resolve(strict=True)
                _, volume = workload_volume(workspace, load_inventory(workspace), "windows-x86")
                if output.parent.parent != volume / "emulebb-lab/runs" or not output.parent.is_dir():
                    raise ValueError("Use the registered Windows x86 run directory")
            else:
                volume = configured_volume(required=True)
        except ValueError as error:
            parser.error(str(error))
        lease = volume / LEASE_NAME
        if (not lease.is_dir() or lease.resolve() != lease or kit != lease / "guest-inputs"
                or not output.is_relative_to(volume)):
            parser.error("Use the active mechanical volume lease for guest inputs and media")
    elif not kit.is_relative_to(root):
        parser.error("Guest inputs must be below the workspace output root")
    if output.is_relative_to(get_required_emule_workspace_root().resolve(strict=True)):
        parser.error("Replay media must be outside the source workspace")
    staging = output.with_suffix(".partial.iso")
    match = re.fullmatch(r"emulebb-rust-v(\d+\.\d+\.\d+(?:[.-][A-Za-z0-9]+)*)-windows-x86\.zip", package.name)
    if (match is None or output.suffix != ".iso" or receipt.suffix != ".json"
            or any(path.exists() for path in (output, staging, receipt))):
        parser.error("Select a Windows x86 package and fresh ISO and receipt paths")
    version = match[1]
    if args.channel == "stable" and re.fullmatch(r"(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*)){2}", version) is None:
        parser.error("Stable replay requires a numbered package version")
    files = {
        "package.zip": package, "manifest.json": package.with_name(package.name + ".manifest.json"),
        "sbom.json": package.with_suffix(".sbom.spdx.json"),
    }
    for name in ("contract.yaml", "rust.bundle", "harness.bundle", *GUEST_TOOLS):
        files[name] = kit / name
    bootstrap = kit if args.retained_bootstrap else Path(__file__).resolve().parents[1] / "scripts" / "windows-x86-replay"
    bootstrap_names = GUEST_BOOTSTRAP + (STARTUP_PROVISIONING if args.provision_startup else ())
    for name in bootstrap_names:
        files[name] = bootstrap / name
    hashes = {name: file_sha256(path) for name, path in files.items()}
    if args.manifest_sha256 is not None and hashes["manifest.json"] != args.manifest_sha256:
        raise ValueError("Windows x86 manifest differs from the independently selected digest")
    manifest = json.loads(files["manifest.json"].read_text(encoding="utf-8-sig"))
    _verify_package_origin(manifest, workflow)
    if (manifest["version"], manifest["target"], manifest["source"]["emulebbRust"]["commit"],
            manifest["sha256"], manifest["sbomSha256"], hashes["contract.yaml"]) != (
            version, "i686-pc-windows-msvc", args.source_sha,
            hashes["package.zip"], hashes["sbom.json"], args.contract_sha256):
        raise ValueError("Exact Windows x86 manifest, package, SBOM, or OpenAPI identity differs")
    for name, revision in (("rust.bundle", args.source_sha), ("harness.bundle", args.harness_sha)):
        heads = subprocess.check_output(["git", "bundle", "list-heads", str(files[name])], text=True, timeout=15)
        if not any(line.startswith(revision + " ") for line in heads.splitlines()):
            raise ValueError(f"{name} does not advertise {revision}")
    spec = {
        "version": version, "channel": args.channel, "sourceSha": args.source_sha, "harnessSha": args.harness_sha,
        "packageSha256": hashes["package.zip"], "manifestSha256": hashes["manifest.json"], "sbomSha256": hashes["sbom.json"],
        "contractSha256": hashes["contract.yaml"], "rustBundleSha256": hashes["rust.bundle"],
        "harnessBundleSha256": hashes["harness.bundle"],
    }
    _verify_executable(package, manifest)
    with tempfile.TemporaryDirectory(dir=kit, prefix="x86-replay-") as temporary:
        scratch = Path(temporary)
        files["input.json"] = scratch / "input.json"
        files["input.json"].write_text(json.dumps(spec, indent=2) + "\n", encoding="utf-8")
        hashes["input.json"] = file_sha256(files["input.json"])
        _write_iso(files, hashes, staging)
    staging.rename(output)
    result = dict(spec, isoSha256=file_sha256(output), status="verified-media-only",
                  packageOrigin=manifest["origin"], producerWorkflow=workflow,
                  tools={name: hashes[name] for name in GUEST_TOOLS},
                  startupProvisioning=args.provision_startup,
                  bootstrap={name: hashes[name] for name in bootstrap_names})
    with receipt.open("x", encoding="utf-8") as stream:
        stream.write(json.dumps(result, indent=2) + "\n")
    print(receipt)
