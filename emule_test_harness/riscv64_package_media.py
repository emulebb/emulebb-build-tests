"""Seal an exact Builder RISC-V64 archive for isolated, nonpublishing replay."""

from __future__ import annotations

import argparse
from contextlib import nullcontext
import json
import os
from pathlib import Path
import re
from tempfile import TemporaryDirectory

from .armv7_package_media import _assemble_package_capsule
from .armv7_userspace_boot import _extract_storage_modules, _staged_package_files
from .mechanical_guest_volume import local_media_volume, mechanical_volume_lease
from .paths import get_required_emule_workspace_root, get_workspace_output_root
from .portable_cidata_media import _archive, _hosted_workflow
from .portable_guest_replay import GUESTS, Input, _checked_chain, _confirmed_tools, _pinned_document, _readonly_image, _write_json
from .portable_initramfs_media import GIT_SHA
from .rust_local_ed2k import file_sha256
from .signed_storage_probe import _PORTS, _package, _run_storage_probe, _storage_initrd, _storage_inputs


_LOCK_SHA256 = "7a34740d241c0f869c678ae54d18629e2f5cbe72252437042bf9d1375b2c176b"


def _diagnostic_workflow(target: str = "riscv64") -> dict[str, str]:
    workflow = _hosted_workflow()
    branch = os.environ.get("GITHUB_REF_NAME")
    event_path = os.environ.get("GITHUB_EVENT_PATH")
    if not event_path:
        raise ValueError("Hosted GNU scratch requires the Builder workflow dispatch input")
    event = json.loads(Path(event_path).read_bytes())
    default_branch = event.get("repository", {}).get("default_branch")
    if (os.environ.get("GITHUB_EVENT_NAME") != "workflow_dispatch" or os.environ.get("GITHUB_REF_TYPE") != "branch"
            or not branch or not default_branch or branch in {"main", default_branch}
            or event.get("inputs", {}).get("gnu_port_preflight") != f"{target}-runtime"
            or workflow["repository"] != "emulebb/emulebb-build"
            or os.environ.get("GITHUB_WORKFLOW_REF")
            != f"emulebb/emulebb-build/.github/workflows/rust-distribution-candidates.yml@refs/heads/{branch}"
            or os.environ.get("GITHUB_SHA") != workflow["workflowSha"]):
        raise ValueError("Hosted GNU scratch is limited to the exact noncanonical Builder diagnostic")
    return workflow


def _verified_archive(authority: Input, package: Input, manifest_sha: str, source: str,
                      *, target: str = "riscv64gc-unknown-linux-gnu") -> dict:
    proof = _pinned_document(authority)
    expected = {
        "scope": "archive and hosted producer provenance", "target": target,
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
        raise ValueError(f"Select a verified archive-only receipt from the exact {target} Builder attempt")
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


def _hosted_storage_inputs(pins: dict[str, Input], workflow: dict) -> Input:
    boot, stage, closure = (_pinned_document(pins[key]) for key in ("boot", "storage", "staged_packages"))
    for document, schema in ((boot, "media-preflight"), (stage, "storage-kernel"), (closure, "runtime-packages")):
        if (document.get("schema") != f"emulebb.riscv64.{schema}/1" or document.get("workflow") != workflow
                or document.get("origin") != "github-actions" or document.get("status") != "passed"
                or document.get("runtimeExecuted") is not False or document.get("publicationEligible") is not False
                or any(not boot.get(key) or document.get(key) != boot[key] for key in (
                    "snapshot", "signer", "inReleaseSha256", "packageIndexSha256", "archiveKeyringSha256",
                ))):
            raise ValueError(f"The RISC-V64 {schema} receipt must come from this hosted attempt")
    port = _PORTS["riscv64"]
    kernel = pins["kernel"]
    if (stage.get("scope") != "signed-storage-kernel" or stage.get("kernelRelease") != port.release
            or any(item.get("kernelSha256") != kernel.digest or item.get("kernelBytes") != kernel.path.stat().st_size
                   for item in (boot, stage))
            or stage.get("installerChecksumsSha256") != boot.get("installerChecksumsSha256")
            or boot.get("firmwareSha256") != pins["firmware"].digest or not _readonly_image(pins["base"].path)):
        raise ValueError("The hosted RISC-V64 replay requires its signed kernel and firmware and a read-only profile base")
    filename = f"debs/linux-image-{port.release}_6.12.117-1_{port.architecture}.deb"
    return _package(pins["storage"], stage.get("kernelPackage"), filename, port)


def _prove_hosted_storage(pins: dict[str, Input], modules: dict[str, bytes], packages: list[tuple[Path, str, int]],
                          workflow: dict, work: Path, evidence: Path, *, target: str = "riscv64") -> Input:
    candidates = [(path, digest) for path, digest, _ in packages if path.name.startswith("busybox-static_")]
    if len(candidates) != 1:
        raise ValueError(f"The exact signed {target} closure must include the reviewed static BusyBox")
    shell = Input(*candidates[0])
    _confirmed_tools(pins["qemu"], pins["qemu_img"], GUESTS[target])
    base = pins["base"]
    _checked_chain(pins["qemu_img"].path, [base], [base.path])
    work.mkdir()
    evidence.mkdir()
    probe = {key: pins[key] for key in ("base", "storage", "staged_packages", "firmware", "kernel", "qemu", "qemu_img")}
    if target == "riscv64":
        probe["boot"] = pins["boot"]
    else:
        probe["firmware_receipt"] = pins["firmware_receipt"]
    probe["initrd"] = _storage_initrd(target, work / "storage.cpio", shell, modules)
    observed = _run_storage_probe(target, probe, work, evidence)
    receipt = evidence / f"{target}-storage-boot.json"
    _write_json(receipt, {
        "schema": f"emulebb.{target}.storage-boot/1", "scope": "hosted-storage-boot", "status": "passed",
        "origin": "github-actions", "workflow": workflow, "inputsSha256": {key: pin.digest for key, pin in probe.items()},
        "busyboxPackageSha256": shell.digest, "storageModules": list(modules),
        "runtimeExecuted": True, "packageSmokeExecuted": False, "publicationEligible": False, **observed,
    })
    return Input(receipt, file_sha256(receipt))


def seal_capsule(pins: dict[str, Input], output: Path, source: str, harness: str, manifest_sha: str,
                 *, hosted_evidence: Path | None = None) -> dict:
    hosted = hosted_evidence is not None
    if hosted != (os.environ.get("GITHUB_ACTIONS") == "true") or any(
        re.fullmatch(GIT_SHA, sha) is None for sha in (source, harness)
    ):
        raise ValueError("Select the exact Rust and Harness commits and the matching replay environment")
    if output.exists():
        raise FileExistsError(output)
    package = pins["package"]
    authority = _verified_archive(pins["authority"], package, manifest_sha, source)
    if hosted:
        workflow = _diagnostic_workflow()
        if authority["workflow"] != workflow:
            raise ValueError("Hosted replay requires the RISC-V64 package from this exact attempt")
        kernel_deb = _hosted_storage_inputs(pins, workflow)
    else:
        _verified_storage(pins)
        kernel_deb, _ = _storage_inputs("riscv64", pins)
    metadata, manifest, sbom = _archive("riscv64", package, manifest_sha, source, authority["workflow"], "nightly",
                                       riscv64_builder_diagnostic=True)
    if sbom.digest != authority["sbomSha256"]:
        raise ValueError("The RISC-V64 archive SBOM differs from its verified artifact")
    port = _PORTS["riscv64"]
    modules = _extract_storage_modules(kernel_deb.path, port.release, port.modules, elf_class=2,
                                       machine=port.elf_machine, max_bytes=8 * 1024 * 1024)
    packages = _runtime_packages(pins)
    if hosted_evidence is not None:
        storage_proof = _prove_hosted_storage(pins, modules, packages, workflow, output.parent / "storage", hosted_evidence)
    else:
        storage_proof = pins["storage_proof"]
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
        "storageKernelReceiptSha256": pins["storage"].digest, "storageProofSha256": storage_proof.digest,
        "smokeDependenciesReceiptSha256": pins["staged_packages"].digest, "rootfsLockSha256": pins["lock"].digest,
        "packageOrigin": metadata["origin"], "packageWorkflow": authority["workflow"],
        "packageAuthoritySha256": pins["authority"].digest,
        "artifactId": authority["artifactId"], "artifactDigest": authority["artifactDigest"],
        "runtimeExecuted": False, "packageSmokeExecuted": False, "publicationEligible": False,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    inputs = ("boot", "storage", "busybox", "kernel", "firmware", "base", "storage-proof", "staged-packages", "lock",
              "package", "authority", "rust-git", "harness-git", "contract", "qemu", "qemu-img")
    for key in inputs:
        parser.add_argument(f"--{key}", nargs=2, metavar=("PATH", "SHA256"),
                            required=key not in {"busybox", "storage-proof", "qemu", "qemu-img"})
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
    selected = {key: value for key in (flag.replace("-", "_") for flag in inputs) if (value := getattr(args, key))}
    if (args.hosted_scratch != (os.environ.get("GITHUB_ACTIONS") == "true") or output.suffix != ".cpio" or output == receipt
            or not receipt.is_relative_to(managed) or any(path.exists() or not path.parent.is_dir() for path in (output, receipt))):
        parser.error("Use fresh RISC-V64 media and receipt paths in the matching execution environment")
    disk_keys = ("base", "kernel", "firmware")
    hosted_evidence = None
    if args.hosted_scratch:
        if (args.busybox or args.storage_proof or not all((args.qemu, args.qemu_img, args.hosted_storage_evidence_dir))):
            parser.error("Hosted RISC-V64 staging runs its own storage probe with the signed runtime BusyBox")
        hosted_evidence = args.hosted_storage_evidence_dir.resolve()
        if (not all(path.is_relative_to(managed) for path in (output, hosted_evidence))
                or hosted_evidence.exists() or not hosted_evidence.parent.is_dir()
                or any(not Path(selected[key][0]).resolve().is_relative_to(managed) for key in disk_keys)):
            parser.error("Use managed hosted scratch for the RISC-V64 disk, boot media, and evidence")
        lease = nullcontext()
    else:
        if args.qemu or args.qemu_img or args.hosted_storage_evidence_dir or not all((args.busybox, args.storage_proof)):
            parser.error("Local RISC-V64 staging requires the retained signed BusyBox and local storage proof")
        volume = local_media_volume(output, workspace, managed, [Path(path) for path, _ in selected.values()])
        if any(not Path(selected[key][0]).resolve().is_relative_to(volume) for key in disk_keys):
            parser.error("Put RISC-V64 disks and boot files on the selected local volume")
        lease = mechanical_volume_lease(volume)
    failure = None
    with lease as local_lease:
        try:
            pins = {key: Input.read(value) for key, value in selected.items()}
            with TemporaryDirectory(prefix="riscv64-capsule-", dir=local_lease or output.parent) as directory:
                staged = Path(directory) / output.name
                proof = seal_capsule(pins, staged, args.source_sha, args.harness_sha, args.manifest_sha256,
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
