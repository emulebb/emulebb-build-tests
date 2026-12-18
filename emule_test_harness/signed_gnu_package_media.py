"""Seal a verified Builder i686 or POWER64LE archive for isolated package smoke."""

from __future__ import annotations

import argparse
from contextlib import nullcontext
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
from .riscv64_package_media import _diagnostic_workflow, _prove_hosted_storage, _verified_archive
from .rust_local_ed2k import file_sha256
from .signed_storage_probe import _PORTS, _i686_storage_inputs, _package, _storage_inputs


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


def _verified_local_storage(target: str, pins: dict[str, Input]) -> None:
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


def _hosted_kernel_modules(target: str, pins: dict[str, Input], workflow: dict[str, str]) -> dict[str, bytes]:
    storage, packages, firmware = (_pinned_document(pins[key]) for key in ("storage", "staged_packages", "firmware_receipt"))
    for document in (storage, packages, firmware):
        if (document.get("origin") != "github-actions" or document.get("workflow") != workflow
                or document.get("status") != "passed" or document.get("runtimeExecuted") is not False
                or document.get("publicationEligible") is not False):
            raise ValueError(f"Hosted {target} storage, package, and firmware staging must match this exact attempt")
    platform_firmware = pins["firmware"]
    if (firmware.get("schema") != "emulebb.ubuntu.noble-qemu-firmware/1" or firmware.get("target") != target
            or firmware.get("firmware", {}).get("sha256") != platform_firmware.digest
            or firmware.get("firmware", {}).get("bytes") != platform_firmware.path.stat().st_size
            or not _readonly_image(pins["base"].path)):
        raise ValueError(f"Hosted {target} requires its verified Ubuntu firmware and a read-only base")
    if target == "i686":
        _, _, modules = _i686_storage_inputs(pins, workflow)
        return modules
    port = _PORTS[target]
    kernel = pins["kernel"]
    if (storage.get("schema") != "emulebb.ppc64le.storage-kernel/1" or storage.get("scope") != "signed-storage-kernel"
            or storage.get("guestArchitecture") != port.architecture or storage.get("kernelRelease") != port.release
            or storage.get("kernelSha256") != kernel.digest or storage.get("kernelBytes") != kernel.path.stat().st_size
            or platform_firmware.path.name.lower() != "slof.bin"):
        raise ValueError("Hosted POWER64LE storage must select the exact signed Debian kernel and SLOF")
    filename = f"debs/linux-image-{port.release}_6.12.117-1_{port.architecture}.deb"
    kernel_deb = _package(pins["storage"], storage.get("kernelPackage"), filename, port)
    return _extract_storage_modules(kernel_deb.path, port.release, port.modules,
                                    elf_class=2, machine=port.elf_machine, max_bytes=8 * 1024 * 1024)


def seal_capsule(target: str, pins: dict[str, Input], output: Path, source: str, harness: str, manifest_sha: str,
                 *, hosted_evidence: Path | None = None) -> dict:
    hosted = hosted_evidence is not None
    if hosted != (os.environ.get("GITHUB_ACTIONS") == "true") or any(
        re.fullmatch(GIT_SHA, sha) is None for sha in (source, harness)
    ):
        raise ValueError("Select exact Rust and Harness revisions and the matching replay environment")
    if output.exists():
        raise FileExistsError(output)
    package = pins["package"]
    authority = _verified_archive(pins["authority"], package, manifest_sha, source, target=GNU_TARGETS[target])
    if hosted:
        workflow = _diagnostic_workflow(target)
        if authority["workflow"] != workflow:
            raise ValueError(f"Hosted {target} replay requires the package from this exact attempt")
    else:
        _verified_local_storage(target, pins)
    metadata, manifest, sbom = _archive(target, package, manifest_sha, source, authority["workflow"], "nightly",
                                       signed_gnu_builder_diagnostic=True)
    if sbom.digest != authority["sbomSha256"]:
        raise ValueError(f"The {target} archive SBOM differs from its verified artifact")
    if hosted:
        modules = _hosted_kernel_modules(target, pins, workflow)
    elif target == "i686":
        _, _, modules = _i686_storage_inputs(pins)
    else:
        kernel_deb, _ = _storage_inputs(target, pins)
        port = _PORTS[target]
        modules = _extract_storage_modules(kernel_deb.path, port.release, port.modules,
                                           elf_class=2, machine=port.elf_machine, max_bytes=8 * 1024 * 1024)
    packages, omission = _runtime_packages(target, pins)
    if hosted_evidence is not None:
        storage_proof = _prove_hosted_storage(pins, modules, packages, workflow, output.parent / "storage",
                                              hosted_evidence, target=target)
    else:
        storage_proof = pins["storage_proof"]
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
        "storageKernelReceiptSha256": pins["storage"].digest, "storageProofSha256": storage_proof.digest,
        **({"firmwareReceiptSha256": pins["firmware_receipt"].digest} if hosted else {}),
        "smokeDependenciesReceiptSha256": pins["staged_packages"].digest, "rootfsLockSha256": pins["lock"].digest,
        "packageOrigin": metadata["origin"], "packageWorkflow": authority["workflow"], "artifactId": authority["artifactId"],
        "packageAuthoritySha256": pins["authority"].digest, "artifactDigest": authority["artifactDigest"],
        "runtimeExecuted": False, "packageSmokeExecuted": False, "publicationEligible": False,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("target", choices=_RUNTIME_LOCKS)
    inputs = ("storage", "kernel", "firmware", "base", "staged-packages", "lock",
              "package", "authority", "rust-pack", "harness-pack", "contract")
    for key in inputs:
        parser.add_argument(f"--{key}", nargs=2, metavar=("PATH", "SHA256"), required=True)
    local_only = ("storage-proof", "busybox")
    hosted_only = ("qemu", "qemu-img", "firmware-receipt")
    for key in (*local_only, *hosted_only):
        parser.add_argument(f"--{key}", nargs=2, metavar=("PATH", "SHA256"))
    for key in ("source-sha", "harness-sha", "manifest-sha256"):
        parser.add_argument(f"--{key}", required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--receipt", type=Path, required=True)
    parser.add_argument("--hosted-scratch", action="store_true")
    parser.add_argument("--hosted-storage-evidence-dir", type=Path)
    args = parser.parse_args()
    workspace = get_required_emule_workspace_root().resolve(strict=True)
    managed = get_workspace_output_root().resolve(strict=True)
    output, receipt = args.output.resolve(), args.receipt.resolve()
    keys = (flag.replace("-", "_") for flag in (*inputs, *local_only, *hosted_only))
    selected = {key: value for key in keys if (value := getattr(args, key))}
    if (args.hosted_scratch != (os.environ.get("GITHUB_ACTIONS") == "true") or output.suffix != ".cpio"
            or output == receipt or not receipt.is_relative_to(managed)
            or any(path.exists() or not path.parent.is_dir() for path in (output, receipt))):
        parser.error("Use fresh paths in the matching signed GNU replay environment")
    disk_keys = ("base", "kernel", "firmware")
    hosted_evidence = None
    if args.hosted_scratch:
        if (args.storage_proof or args.busybox or not args.hosted_storage_evidence_dir
                or not all(flag.replace("-", "_") in selected for flag in hosted_only)):
            parser.error("Hosted scratch requires its firmware receipt, QEMU tools, and a fresh storage evidence directory")
        hosted_evidence = args.hosted_storage_evidence_dir.resolve()
        if (not all(path.is_relative_to(managed) for path in (output, hosted_evidence))
                or hosted_evidence.exists() or not hosted_evidence.parent.is_dir()
                or any(not Path(selected[key][0]).resolve().is_relative_to(managed) for key in disk_keys)):
            parser.error("Place the hosted GNU disk, boot media, and evidence under managed runner scratch")
        lease = nullcontext()
    else:
        if (not args.storage_proof or bool(args.busybox) != (args.target == "ppc64le")
                or args.hosted_storage_evidence_dir or any(flag.replace("-", "_") in selected for flag in hosted_only)):
            parser.error("Local staging requires a retained storage proof and the POWER64LE BusyBox receipt when selected")
        volume = local_media_volume(output, workspace, managed, [Path(path) for path, _ in selected.values()])
        if any(not Path(selected[key][0]).resolve().is_relative_to(volume) for key in disk_keys):
            parser.error("Keep the guest disk and boot files on the selected local volume")
        lease = mechanical_volume_lease(volume)
    failure = None
    with lease as local_lease:
        try:
            pins = {key: Input.read(value) for key, value in selected.items()}
            with TemporaryDirectory(prefix=f"{args.target}-capsule-", dir=local_lease or output.parent) as directory:
                staged = Path(directory) / output.name
                proof = seal_capsule(args.target, pins, staged, args.source_sha, args.harness_sha, args.manifest_sha256,
                                     hosted_evidence=hosted_evidence)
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
