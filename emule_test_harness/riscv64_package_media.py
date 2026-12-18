"""Seal a prior hosted RISC-V64 archive for an isolated, nonpublishing local replay."""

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
from .portable_cidata_media import _archive
from .portable_guest_replay import Input, _pinned_document, _readonly_image, _write_json
from .portable_initramfs_media import GIT_SHA
from .rust_local_ed2k import file_sha256
from .signed_storage_probe import _PORTS, _storage_inputs


_LOCK_SHA256 = "7a34740d241c0f869c678ae54d18629e2f5cbe72252437042bf9d1375b2c176b"


def _verified_archive(authority: Input, package: Input, manifest_sha: str, source: str) -> dict:
    proof = _pinned_document(authority)
    expected = {
        "scope": "archive and hosted producer provenance", "target": "riscv64gc-unknown-linux-gnu",
        "status": "passed", "archiveSha256": package.digest, "manifestSha256": manifest_sha,
        "rustSha": source, "sameRunGuestExecuted": False, "publicationEligible": False,
    }
    workflow = proof.get("workflow")
    if (any(proof.get(key) != value for key, value in expected.items()) or proof.get("publicationEligible") is not False
            or proof.get("sameRunGuestExecuted") is not False or type(proof.get("artifactId")) is not int
            or proof["artifactId"] <= 0 or re.fullmatch(r"sha256:[a-f0-9]{64}", str(proof.get("artifactDigest"))) is None
            or re.fullmatch(r"[a-f0-9]{64}", str(proof.get("sbomSha256"))) is None
            or not isinstance(workflow, dict) or set(workflow) != {"repository", "runId", "runAttempt", "workflowSha"}
            or workflow["repository"] != "emulebb/emulebb-build"
            or re.fullmatch(GIT_SHA, str(workflow["workflowSha"])) is None
            or any(re.fullmatch(r"[1-9][0-9]*", str(workflow[key])) is None for key in ("runId", "runAttempt"))):
        raise ValueError("Select a verified archive-only receipt from the exact RISC-V64 Builder attempt")
    return proof


def _runtime_packages(pins: dict[str, Input]) -> list[tuple[Path, str, int]]:
    receipt, lock, boot = pins["staged_packages"], pins["lock"], pins["boot"]
    staged, expected, media = map(_pinned_document, (receipt, lock, boot))
    metadata = {
        "schema": "emulebb.riscv64.runtime-packages/1", "scope": "signed-deb-inputs", "guestArchitecture": "riscv64",
        "status": "passed", "runtimeExecuted": False, "rootfsAssembled": False, "publicationEligible": False,
        "packageLockSha256": _LOCK_SHA256, "packageCount": 84, "roleCounts": {"base": 29, "native-tools": 50, "smoke": 9},
    }
    if (lock.digest != _LOCK_SHA256 or expected.get("schema") != "emulebb.riscv64-native-userspace-inputs/1"
            or any(staged.get(key) != value for key, value in metadata.items())
            or any(staged.get(key) != media.get(key) for key in ("signer", "archiveKeyringSha256", "packageIndexSha256"))
            or any(staged.get(key) != expected.get(key) or staged.get(key) != media.get(key)
                   for key in ("snapshot", "inReleaseSha256"))
            or expected.get("indexSha256") != media.get("packageIndexSha256")):
        raise ValueError("Select the reviewed RISC-V64 runtime closure from the same signed Debian snapshot")
    return _staged_package_files(receipt, staged, expected)


def _verified_storage(pins: dict[str, Input]) -> None:
    proof = _pinned_document(pins["storage_proof"])
    expected = {
        "schema": "emulebb.riscv64.storage-boot/1", "scope": "local-storage-boot", "status": "passed",
        "guestMachine": "riscv64", "guestShutdown": True, "persistedAcrossRemount": True,
        "runtimeExecuted": True, "packageSmokeExecuted": False, "publicationEligible": False,
    }
    if (any(proof.get(key) != value for key, value in expected.items()) or not _readonly_image(pins["base"].path)
            or proof.get("coldCheck", {}).get("commandExit") != 0 or proof.get("coldCheck", {}).get("check-errors") != 0
            or any(proof.get("inputsSha256", {}).get(key) != pins[key].digest
                   for key in ("base", "boot", "busybox", "firmware", "kernel", "storage"))):
        raise ValueError("Select the exact signed inputs and read-only base that passed the RISC-V64 storage replay")


def seal_capsule(pins: dict[str, Input], output: Path, source: str, harness: str, manifest_sha: str) -> dict:
    if os.environ.get("GITHUB_ACTIONS") == "true" or any(re.fullmatch(GIT_SHA, sha) is None for sha in (source, harness)):
        raise ValueError("Select local replay and exact Rust and Harness commits")
    if output.exists():
        raise FileExistsError(output)
    _verified_storage(pins)
    package = pins["package"]
    authority = _verified_archive(pins["authority"], package, manifest_sha, source)
    metadata, manifest, sbom = _archive("riscv64", package, manifest_sha, source, authority["workflow"], "nightly",
                                       local_riscv64_archive=True)
    if sbom.digest != authority["sbomSha256"]:
        raise ValueError("The RISC-V64 archive SBOM differs from its verified artifact")
    kernel_deb, _ = _storage_inputs("riscv64", pins)
    port = _PORTS["riscv64"]
    modules = _extract_storage_modules(kernel_deb.path, port.release, port.modules, elf_class=2,
                                       machine=port.elf_machine, max_bytes=8 * 1024 * 1024)
    packages = _runtime_packages(pins)
    materials = {"rust-git.tar.gz": pins["rust_git"], "harness-git.tar.gz": pins["harness_git"],
                 "contract.yaml": pins["contract"], **{f"release/{item.path.name}": item for item in (package, manifest, sbom)}}
    identity = {"target": "riscv64", "mode": "full-smoke", "sourceSha": source, "harnessSha": harness,
                "packageSha256": package.digest, "manifestSha256": manifest.digest, "sbomSha256": sbom.digest,
                "version": metadata["version"], "channel": metadata["channel"]}
    members = _assemble_package_capsule(output, packages, modules, identity, materials)
    return {
        **identity, "members": members, "openApiSha256": pins["contract"].digest,
        "schema": "emulebb.rust.portable-replay-media/1", "status": "verified",
        "initramfsSha256": file_sha256(output), "kernelSha256": pins["kernel"].digest,
        "firmwareSha256": pins["firmware"].digest, "profileDiskSha256": pins["base"].digest,
        "profileDiskBytes": pins["base"].path.stat().st_size, "signedBootReceiptSha256": pins["boot"].digest,
        "storageKernelReceiptSha256": pins["storage"].digest, "storageProofSha256": pins["storage_proof"].digest,
        "smokeDependenciesReceiptSha256": pins["staged_packages"].digest, "rootfsLockSha256": pins["lock"].digest,
        "packageOrigin": metadata["origin"], "packageWorkflow": authority["workflow"],
        "packageAuthoritySha256": pins["authority"].digest,
        "artifactId": authority["artifactId"], "artifactDigest": authority["artifactDigest"],
        "runtimeExecuted": False, "packageSmokeExecuted": False, "publicationEligible": False,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    inputs = ("boot", "storage", "busybox", "kernel", "firmware", "base", "storage-proof", "staged-packages", "lock",
              "package", "authority", "rust-git", "harness-git", "contract")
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
        parser.error("Use fresh local paths and keep the RISC-V64 disks and boot files on the leased volume")
    failure = None
    with mechanical_volume_lease(volume) as lease:
        try:
            pins = {key: Input.read(value) for key, value in selected.items()}
            with TemporaryDirectory(prefix="riscv64-capsule-", dir=lease) as directory:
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
