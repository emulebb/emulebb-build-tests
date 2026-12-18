"""Seal a verified Builder i686 or POWER64LE archive for isolated local package smoke."""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import re
from tempfile import TemporaryDirectory

from .armv7_package_media import _assemble_package_capsule
from .armv7_userspace_boot import _extract_storage_modules, _staged_package_files
from .mechanical_guest_volume import local_media_volume, mechanical_volume_lease
from .paths import get_required_emule_workspace_root, get_workspace_output_root
from .portable_cidata_media import GNU_TARGETS, _archive
from .portable_guest_replay import Input, _pinned_document, _readonly_image, _write_json
from .portable_initramfs_media import GIT_SHA
from .riscv64_package_media import _verified_archive
from .rust_local_ed2k import file_sha256
from .signed_storage_probe import _PORTS, _i686_storage_inputs, _storage_inputs


_RUNTIME_LOCKS = {
    "i686": ("cdfd9db265cb4196377f8f4f9c530e71bae096e4572e4977fc54ecab9f48cf40", 89),
    "ppc64le": ("f4fd2ef8dc7544a1b7e7c9ec9fa016cb60e72b62514862859cf7199b5f7315e8", 84),
}


def _runtime_packages(target: str, pins: dict[str, Input]) -> tuple[
    list[tuple[Path, str, int]], tuple[str, str, int, int, int] | None,
]:
    stage_pin, lock_pin, storage_pin = (pins[key] for key in ("staged_packages", "lock", "storage"))
    stage, lock, storage = map(_pinned_document, (stage_pin, lock_pin, storage_pin))
    lock_sha, package_count = _RUNTIME_LOCKS[target]
    expected = {
        "schema": f"emulebb.{target}.runtime-packages/1", "scope": "signed-deb-inputs", "status": "passed",
        "guestArchitecture": _PORTS[target].architecture, "packageCount": package_count,
        "rootfsAssembled": False, "runtimeExecuted": False, "publicationEligible": False, "packageLockSha256": lock_sha,
    }
    if (lock_pin.digest != lock_sha or any(stage.get(key) != value for key, value in expected.items())
            or any(stage.get(key) != storage.get(key) for key in (
                "snapshot", "signer", "inReleaseSha256", "packageIndexSha256", "archiveKeyringSha256",
            )) or stage.get("rootfsExclusions") != lock.get("rootfsExclusions")):
        raise ValueError(f"Select the exact {target} signed runtime closure")
    directory = None
    if target == "i686":
        omission, = stage["rootfsExclusions"]
        directory = (omission["packageSha256"], omission["member"], omission["uid"], omission["gid"], omission["mode"])
    return _staged_package_files(stage_pin, stage, lock), directory


def seal_capsule(target: str, pins: dict[str, Input], output: Path, source: str, harness: str, manifest_sha: str) -> dict:
    if os.environ.get("GITHUB_ACTIONS") == "true" or any(re.fullmatch(GIT_SHA, sha) is None for sha in (source, harness)):
        raise ValueError("Select a local diagnostic and exact Rust and Harness revisions")
    if output.exists():
        raise FileExistsError(output)
    proof = _pinned_document(pins["storage_proof"])
    expected = {
        "schema": f"emulebb.{target}.storage-boot/1", "scope": "local-storage-boot", "status": "passed",
        "guestMachine": target, "guestShutdown": True, "persistedAcrossRemount": True,
        "runtimeExecuted": True, "packageSmokeExecuted": False, "publicationEligible": False,
    }
    storage_inputs = ("base", "firmware", "kernel", "storage")
    if target == "ppc64le":
        storage_inputs += ("busybox",)
    if (any(proof.get(key) != value for key, value in expected.items()) or not _readonly_image(pins["base"].path)
            or proof.get("coldCheck", {}).get("commandExit") != 0 or proof.get("coldCheck", {}).get("check-errors") != 0
            or any(proof.get("inputsSha256", {}).get(key) != pins[key].digest for key in storage_inputs)):
        raise ValueError(f"Select the exact signed {target} kernel, firmware, and pristine base that passed storage replay")
    package = pins["package"]
    authority = _verified_archive(pins["authority"], package, manifest_sha, source, target=GNU_TARGETS[target])
    metadata, manifest, sbom = _archive(target, package, manifest_sha, source, authority["workflow"], "nightly",
                                       local_signed_gnu_archive=True)
    if sbom.digest != authority["sbomSha256"]:
        raise ValueError(f"The {target} archive SBOM differs from its verified artifact")
    if target == "i686":
        _, _, modules = _i686_storage_inputs(pins)
    else:
        kernel_deb, _ = _storage_inputs(target, pins)
        port = _PORTS[target]
        modules = _extract_storage_modules(kernel_deb.path, port.release, port.modules,
                                           elf_class=2, machine=port.elf_machine, max_bytes=8 * 1024 * 1024)
    packages, omission = _runtime_packages(target, pins)
    materials = {"rust.pack": pins["rust_pack"], "harness.pack": pins["harness_pack"], "contract.yaml": pins["contract"],
                 **{f"release/{item.path.name}": item for item in (package, manifest, sbom)}}
    identity = {"target": target, "mode": "full-smoke", "sourceSha": source, "harnessSha": harness,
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
    parser.add_argument("target", choices=_RUNTIME_LOCKS)
    inputs = ("storage", "kernel", "firmware", "base", "storage-proof", "staged-packages", "lock",
              "package", "authority", "rust-pack", "harness-pack", "contract")
    for key in inputs:
        parser.add_argument(f"--{key}", nargs=2, metavar=("PATH", "SHA256"), required=True)
    parser.add_argument("--busybox", nargs=2, metavar=("PATH", "SHA256"))
    for key in ("source-sha", "harness-sha", "manifest-sha256"):
        parser.add_argument(f"--{key}", required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--receipt", type=Path, required=True)
    args = parser.parse_args()
    workspace = get_required_emule_workspace_root().resolve(strict=True)
    managed = get_workspace_output_root().resolve(strict=True)
    output, receipt = args.output.resolve(), args.receipt.resolve()
    selected = {key: getattr(args, key) for key in (flag.replace("-", "_") for flag in inputs)}
    if bool(args.busybox) != (args.target == "ppc64le"):
        parser.error("POWER64LE boot uses a separate signed BusyBox receipt")
    if args.busybox:
        selected["busybox"] = args.busybox
    volume = local_media_volume(output, workspace, managed, [Path(path) for path, _ in selected.values()])
    if (os.environ.get("GITHUB_ACTIONS") == "true" or output.suffix != ".cpio" or output == receipt
            or not receipt.is_relative_to(managed) or any(path.exists() or not path.parent.is_dir() for path in (output, receipt))
            or any(not Path(selected[key][0]).resolve().is_relative_to(volume) for key in ("base", "kernel", "firmware"))):
        parser.error("Use fresh local paths and keep the guest disk and boot files on the leased volume")
    failure = None
    with mechanical_volume_lease(volume) as lease:
        try:
            pins = {key: Input.read(value) for key, value in selected.items()}
            with TemporaryDirectory(prefix=f"{args.target}-capsule-", dir=lease) as directory:
                staged = Path(directory) / output.name
                proof = seal_capsule(args.target, pins, staged, args.source_sha, args.harness_sha, args.manifest_sha256)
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
