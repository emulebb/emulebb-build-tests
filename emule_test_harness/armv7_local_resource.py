"""Run the local ARMv7 overlap profile through the existing media and guest owners."""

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

from .armv7_resource_admission import OVERLAP_REGRESSION_MODE, require_regression
from .loongarch_runtime_fixture import _capsule
from .mechanical_guest_volume import configured_volume, mechanical_volume_lease
from .paths import get_required_emule_workspace_root, get_workspace_output_root
from .portable_cidata_media import _archive
from .portable_guest_replay import Input, _pinned_document, _readonly_image
from .portable_initramfs_media import GIT_SHA, SHA256
from .rust_local_ed2k import file_sha256
from .vm_lab_inventory import load_inventory, run_directory, workload_volume

CONTRACT = Path("docs/products/emulebb-rust/api/REST-API-OPENAPI.yaml")
SCHEMA = "emulebb.armv7-local-inputs/1"
MEDIA = ("staged-packages", "signed-boot", "kernel", "storage-kernel", "smoke-dependencies", "local-profile-base")
TOOLS = ("qemu", "qemu-img")


def source_contract(rust: Path, tooling: Path, report: Path) -> tuple[str, Input]:
    """The guest verifies the Rust tree's OpenAPI digest, even on an advancing Tooling branch."""
    pins = json.loads((rust / "tools/ci-toolchain.json").read_bytes())
    revision = pins["inputs"]["emulebb-tooling"]
    digest = pins["openapi_sha256"]
    if not re.fullmatch(GIT_SHA, revision) or not re.fullmatch(SHA256, digest):
        raise ValueError("Expected an immutable Tooling revision and OpenAPI digest")
    dest = report / "rust-pin-openapi.yaml"
    with dest.open("xb") as output:
        subprocess.run(["git", "cat-file", "blob", f"{revision}:{CONTRACT.as_posix()}"],
                       cwd=tooling, stdout=output, check=True)
    return revision, Input.read([str(dest), digest])


def select(document: dict, *, output: Path, volume: Path) -> dict[str, Input]:
    """Resolve operator pins against just the managed output and the assigned disk."""
    if document.get("schema") != SCHEMA or set(document) != {"schema", *MEDIA, *TOOLS}:
        raise ValueError("Select all ARMv7 local media receipts and tool digests")
    pins = {}
    for name in (*MEDIA, *TOOLS):
        row = document[name]
        root = volume if name in {"kernel", "local-profile-base"} else output
        if (not isinstance(row, list) or len(row) != 2 or not all(isinstance(field, str) for field in row)
                or Path(row[0]).anchor or ".." in Path(row[0]).parts):
            raise ValueError(f"Select a relative file and SHA-256 for {name}")
        path = root / row[0]
        if path.resolve(strict=True) != path or not path.is_relative_to(root):
            raise ValueError(f"Keep {name} at its assigned local path")
        pins[name] = Input.read([str(path), row[1]])
    if not _readonly_image(pins["local-profile-base"].path):
        raise ValueError("Use an immutable profile base")
    return pins


def pair(name: str, pin: Input) -> list[str]:
    return ["--" + name, str(pin.path), pin.digest]


def invoke(module: str, arguments: list[str]) -> None:
    subprocess.run([sys.executable, "-B", "-m", "emule_test_harness." + module, *arguments],
                   cwd=Path(__file__).resolve().parents[1], check=True)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inputs", nargs=2, required=True)
    parser.add_argument("--package", nargs=2, required=True)
    parser.add_argument("--manifest-sha256", required=True)
    for name in ("rust", "builder", "tooling"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--source-sha", required=True)
    parser.add_argument("--harness-sha", required=True)
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--preflight", action="store_true")
    args = parser.parse_args()
    workspace = get_required_emule_workspace_root().resolve(strict=True)
    output = get_workspace_output_root().resolve(strict=True)
    _, volume = workload_volume(workspace, load_inventory(workspace), "linux-package")
    if os.environ.get("GITHUB_ACTIONS") == "true" or volume != configured_volume(required=True):
        parser.error("Use the registered local Linux package volume")
    for fields in (args.inputs, args.package):
        if not Path(fields[0]).resolve(strict=True).is_relative_to(output):
            parser.error("Select local inputs and a development package under the managed output")
    inputs = Input.read(args.inputs)
    package = Input.read(args.package)
    _archive("armv7", package, args.manifest_sha256, args.source_sha)
    with mechanical_volume_lease(volume, read_only=True):
        pins = select(_pinned_document(inputs), output=output, volume=volume)
    label = args.run_id
    work = run_directory(volume, label)
    report = output / "reports" / "armv7-local" / label
    if report.resolve() != report:
        raise ValueError("Unexpected redirect of the ARMv7 report")
    if not report.is_dir() or any(report.iterdir()):
        parser.error("Use a fresh Builder report directory")
    print(f"ARMv7 local evidence: {report}", flush=True)
    locks = args.builder / "emule_workspace/release_assets/linux-ports"
    sources = {"lock": locks / "armv7-rootfs-package-lock.json",
               "smoke-dependency-lock": locks / "armv7-smoke-dependency-lock.json",
               "workstream-contract": args.tooling / CONTRACT}
    contract_revision, pins["contract"] = source_contract(args.rust, args.tooling, report)
    for name, path in sources.items():
        dest = report / path.name
        shutil.copyfile(path, dest)
        pins[name] = Input.read([str(dest), file_sha256(path)])
    with TemporaryDirectory(dir=report) as scratch:
        for name, repo, sha in (("rust-git", args.rust, args.source_sha),
                                ("harness-git", Path(__file__).resolve().parents[1], args.harness_sha)):
            dest = report / (name + ".tar.gz")
            _capsule(repo.resolve(strict=True), sha, dest, Path(scratch))
            pins[name] = Input(dest, file_sha256(dest))
    with mechanical_volume_lease(volume):
        work.mkdir(parents=True)
    initrd, receipt = work / "regression.cpio", report / "media.json"
    invoke("armv7_package_media", [
        "--mode", OVERLAP_REGRESSION_MODE, "--source-sha", args.source_sha, "--harness-sha", args.harness_sha,
        *pair("package", package), "--manifest-sha256", args.manifest_sha256,
        *(arg for key, pin in pins.items() if key not in TOOLS for arg in pair(key, pin)),
        "--output", str(initrd), "--receipt", str(receipt),
    ])
    media = Input(receipt, file_sha256(receipt))
    proof = _pinned_document(media)
    provider = pins["workstream-contract"].digest
    if (proof["openApiSha256"] != pins["contract"].digest
            or proof["members"]["workstream-openapi.yaml"] != provider):
        raise ValueError("ARMv7 media lost the source or workstream contract")
    arguments = [
        "armv7", "--source", args.source_sha, "--harness", args.harness_sha,
        "--package", package.digest, "--manifest", args.manifest_sha256,
        *pair("base", pins["local-profile-base"]), *pair("kernel", pins["kernel"]),
        *pair("qemu", pins["qemu"]), *pair("qemu-img", pins["qemu-img"]),
        *pair("initrd", Input(initrd, proof["initramfsSha256"])),
        *pair("local-armv7-overlap-regression-receipt", media),
        "--work-dir", str(work / "runtime"), "--output-dir", str(report / "runtime"),
    ]
    invoke("portable_guest_replay", [*arguments, "--preflight"])
    (report / "preflight.json").write_text(json.dumps({
        "inputsSha256": inputs.digest, "mediaSha256": media.digest, "status": "verified",
        "openApiSha256": pins["contract"].digest, "openApiToolingRevision": contract_revision,
        "workstreamOpenApiSha256": provider,
        "mode": OVERLAP_REGRESSION_MODE, "publicationEligible": False,
    }, indent=2) + "\n", encoding="utf-8")
    if args.preflight:
        return
    invoke("portable_guest_replay", arguments)
    result = json.loads((report / "runtime/resource-regression.json").read_bytes())
    require_regression(result, proof)
    if result["campaign"].get("workstreamOpenApiSha256") != provider:
        raise ValueError("The ARMv7 workload did not use the selected workstream contract")
    if result["hostLifecycleVerified"] is not True or result["mediaReceiptSha256"] != media.digest:
        raise ValueError("Missing the stopped guest or exact sealed media")


if __name__ == "__main__":
    main()
