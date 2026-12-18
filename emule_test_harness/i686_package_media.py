"""Seal a verified Builder i686 archive for isolated local Bookworm package smoke."""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import re
from tempfile import TemporaryDirectory

from .armv7_package_media import _assemble_package_capsule
from .armv7_userspace_boot import _staged_package_files
from .mechanical_guest_volume import local_media_volume, mechanical_volume_lease
from .paths import get_required_emule_workspace_root, get_workspace_output_root
from .portable_cidata_media import _archive
from .portable_guest_replay import Input, _pinned_document, _readonly_image, _write_json
from .portable_initramfs_media import GIT_SHA
from .riscv64_package_media import _verified_archive
from .rust_local_ed2k import file_sha256
from .signed_storage_probe import _i686_storage_inputs


_LOCK_SHA256 = "cdfd9db265cb4196377f8f4f9c530e71bae096e4572e4977fc54ecab9f48cf40"


def _runtime_packages(pins: dict[str, Input]) -> tuple[list[tuple[Path, str, int]], tuple[str, str, int, int, int]]:
    stage_pin, lock_pin, storage_pin = (pins[key] for key in ("staged_packages", "lock", "storage"))
    stage, lock, storage = map(_pinned_document, (stage_pin, lock_pin, storage_pin))
    expected = {
        "schema": "emulebb.i686.runtime-packages/1", "scope": "signed-deb-inputs", "status": "passed",
        "guestArchitecture": "i386", "packageCount": 89, "rootfsAssembled": False, "runtimeExecuted": False,
        "packageSmokeExecuted": False, "publicationEligible": False, "packageLockSha256": _LOCK_SHA256,
    }
    if (lock_pin.digest != _LOCK_SHA256 or any(stage.get(key) != value for key, value in expected.items())
            or any(stage.get(key) != storage.get(key) for key in (
                "snapshot", "signer", "inReleaseSha256", "packageIndexSha256", "archiveKeyringSha256",
            )) or stage.get("rootfsExclusions") != lock.get("rootfsExclusions")):
        raise ValueError("Select the exact i686 Bookworm signed runtime closure")
    omission, = stage["rootfsExclusions"]
    directory = (omission["packageSha256"], omission["member"], omission["uid"], omission["gid"], omission["mode"])
    return _staged_package_files(stage_pin, stage, lock), directory


def seal_capsule(pins: dict[str, Input], output: Path, source: str, harness: str, manifest_sha: str) -> dict:
    if os.environ.get("GITHUB_ACTIONS") == "true" or any(re.fullmatch(GIT_SHA, sha) is None for sha in (source, harness)):
        raise ValueError("Select a local diagnostic and exact Rust and Harness revisions")
    if output.exists():
        raise FileExistsError(output)
    proof = _pinned_document(pins["storage_proof"])
    expected = {
        "schema": "emulebb.i686.storage-boot/1", "scope": "local-storage-boot", "status": "passed",
        "guestMachine": "i686", "guestShutdown": True, "persistedAcrossRemount": True,
        "runtimeExecuted": True, "packageSmokeExecuted": False, "publicationEligible": False,
    }
    if (any(proof.get(key) != value for key, value in expected.items()) or not _readonly_image(pins["base"].path)
            or proof.get("coldCheck", {}).get("commandExit") != 0 or proof.get("coldCheck", {}).get("check-errors") != 0
            or any(proof.get("inputsSha256", {}).get(key) != pins[key].digest for key in ("base", "firmware", "kernel", "storage"))):
        raise ValueError("Select the exact signed i686 kernel, firmware, and pristine base that passed storage replay")
    package = pins["package"]
    authority = _verified_archive(pins["authority"], package, manifest_sha, source, target="i686-unknown-linux-gnu")
    metadata, manifest, sbom = _archive("i686", package, manifest_sha, source, authority["workflow"], "nightly",
                                       local_i686_archive=True)
    if sbom.digest != authority["sbomSha256"]:
        raise ValueError("The i686 archive SBOM differs from its verified artifact")
    _, _, modules = _i686_storage_inputs(pins)
    packages, omission = _runtime_packages(pins)
    materials = {"rust.pack": pins["rust_pack"], "harness.pack": pins["harness_pack"], "contract.yaml": pins["contract"],
                 **{f"release/{item.path.name}": item for item in (package, manifest, sbom)}}
    identity = {"target": "i686", "mode": "full-smoke", "sourceSha": source, "harnessSha": harness,
                "packageSha256": package.digest, "manifestSha256": manifest.digest, "sbomSha256": sbom.digest,
                "version": metadata["version"], "channel": metadata["channel"]}
    members = _assemble_package_capsule(output, packages, modules, identity, materials, omit_package_directory=omission)
    return {
        **identity, "members": members, "openApiSha256": pins["contract"].digest,
        "schema": "emulebb.rust.portable-replay-media/1", "status": "verified",
        "initramfsSha256": file_sha256(output), "kernelSha256": pins["kernel"].digest,
        "firmwareSha256": pins["firmware"].digest, "profileDiskSha256": pins["base"].digest,
        "profileDiskBytes": pins["base"].path.stat().st_size, "signedBootReceiptSha256": pins["storage"].digest,
        "storageKernelReceiptSha256": pins["storage"].digest, "storageProofSha256": pins["storage_proof"].digest,
        "smokeDependenciesReceiptSha256": pins["staged_packages"].digest, "rootfsLockSha256": pins["lock"].digest,
        "packageOrigin": metadata["origin"], "packageWorkflow": authority["workflow"], "artifactId": authority["artifactId"],
        "packageAuthoritySha256": pins["authority"].digest, "artifactDigest": authority["artifactDigest"],
        "runtimeExecuted": False, "packageSmokeExecuted": False, "publicationEligible": False,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    inputs = ("storage", "kernel", "firmware", "base", "storage-proof", "staged-packages", "lock",
              "package", "authority", "rust-pack", "harness-pack", "contract")
    for key in inputs:
        parser.add_argument(f"--{key}", nargs=2, metavar=("PATH", "SHA256"), required=True)
    for key in ("source-sha", "harness-sha", "manifest-sha256"):
        parser.add_argument(f"--{key}", required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--receipt", type=Path, required=True)
    args = parser.parse_args()
    workspace = get_required_emule_workspace_root().resolve(strict=True)
    managed = get_workspace_output_root().resolve(strict=True)
    output, receipt = args.output.resolve(), args.receipt.resolve()
    selected = {key: getattr(args, key) for key in (flag.replace("-", "_") for flag in inputs)}
    volume = local_media_volume(output, workspace, managed, [Path(path) for path, _ in selected.values()])
    if (os.environ.get("GITHUB_ACTIONS") == "true" or output.suffix != ".cpio" or output == receipt
            or not receipt.is_relative_to(managed) or any(path.exists() or not path.parent.is_dir() for path in (output, receipt))
            or any(not Path(selected[key][0]).resolve().is_relative_to(volume) for key in ("base", "kernel", "firmware"))):
        parser.error("Use fresh local paths and keep the i686 disk and boot files on the leased volume")
    failure = None
    with mechanical_volume_lease(volume) as lease:
        try:
            pins = {key: Input.read(value) for key, value in selected.items()}
            with TemporaryDirectory(prefix="i686-capsule-", dir=lease) as directory:
                staged = Path(directory) / output.name
                proof = seal_capsule(pins, staged, args.source_sha, args.harness_sha, args.manifest_sha256)
                os.link(staged, output)
            _write_json(receipt, proof)
        except Exception as error:
            if output.exists():
                raise
            failure = error
    if failure is not None:
        raise failure


if __name__ == "__main__":
    main()
