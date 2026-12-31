"""Seal an ARMv7 package guest from signed Debian and exact package inputs."""

from __future__ import annotations

import argparse
from contextlib import nullcontext
import hashlib
import json
import os
from pathlib import Path
import re
from tempfile import TemporaryDirectory

from . import armv7_resource_admission, rust_cgroup_budget
from .armv7_userspace_boot import (
    INITRAMFS_PAGE_BYTES, InitramfsFootprint, _GUEST_INIT, _assemble, _package_pins,
    _smoke_dependency_pins, _storage_modules,
)
from .mechanical_guest_volume import configured_volume, mechanical_volume_lease
from .paths import get_required_emule_workspace_root, get_workspace_output_root
from .portable_cidata_media import _archive, _gnu_guest_workflow
from .portable_guest_replay import PPC64LE_KERNEL_MEMORY_MIB, Input, _pinned_document, _readonly_image, _write_json
from .portable_initramfs_media import GIT_SHA, MAX_ARCHIVE_BYTES
from .rust_local_ed2k import file_sha256


_PACKAGE_INIT = _GUEST_INIT.with_name("armv7-package-guest.py")
_AUTHORITY_SCHEMA = "emulebb.armv7-gnu-package-authority/1"
_MODES = ("profile-preflight", "full-smoke", *armv7_resource_admission.REGRESSION_MODES)
_DIGEST = r"[a-f0-9]{64}"


def _authority(pin: Input | None, source: str, package: Input, manifest_sha: str, *, hosted: bool) -> dict | None:
    if pin is None:
        if hosted:
            raise ValueError("Hosted ARMv7 staging requires independent package artifact authority")
        return None
    doc = _pinned_document(pin)
    current, channel = _gnu_guest_workflow("armv7", source) if hosted else (None, "nightly")
    expected = {
        "schema": _AUTHORITY_SCHEMA, "origin": "github-actions", "sourceSha": source,
        "channel": channel, "packageSha256": package.digest, "manifestSha256": manifest_sha,
    }
    workflow = doc.get("workflow")
    if (any(doc.get(key) != value for key, value in expected.items()) or doc.get("publicationEligible") is not False
            or type(doc.get("artifactId")) is not int or doc["artifactId"] <= 0
            or any(re.fullmatch(_DIGEST, str(doc.get(key))) is None for key in ("artifactSha256", "sbomSha256"))
            or not isinstance(workflow, dict) or set(workflow) != {"repository", "runId", "runAttempt", "workflowSha"}
            or workflow["repository"] != (current["repository"] if current else "emulebb/emulebb-build")
            or re.fullmatch(GIT_SHA, str(workflow["workflowSha"])) is None
            or any(re.fullmatch(r"[1-9][0-9]*", str(workflow[key])) is None for key in ("runId", "runAttempt"))):
        raise ValueError("ARMv7 package authority does not identify the exact hosted artifact")
    if hosted and workflow != current:
        raise ValueError("The ARMv7 package authority must match this exact hosted workflow attempt")
    return doc


def _read_member(pin: Input) -> bytes:
    if not 0 < pin.path.stat().st_size <= MAX_ARCHIVE_BYTES:
        raise ValueError(f"Guest capsule member exceeds its size limit: {pin.path.name}")
    raw = pin.path.read_bytes()
    if hashlib.sha256(raw).hexdigest() != pin.digest:
        raise ValueError(f"Guest capsule member differs from the selected pin: {pin.path.name}")
    return raw


def _check_ppc64le_capacity(image: InitramfsFootprint, memory_mib: int) -> None:
    # WHY: The signed Debian kernel reserves the archive until extraction finishes. Its tmpfs
    # defaults to half of available pages. Budget 128 MiB for kernel/firmware (observed 84 MiB)
    # and keep 32 MiB free on the extracted root. The actual guest boot remains mandatory.
    pages_per_mib = (1 << 20) // INITRAMFS_PAGE_BYTES
    archive_pages = (image.archive_bytes + INITRAMFS_PAGE_BYTES - 1) // INITRAMFS_PAGE_BYTES
    tmpfs_pages = ((memory_mib - 128) * pages_per_mib - archive_pages) // 2
    spare_pages = tmpfs_pages - image.payload_pages
    details = (f"guestMiB={memory_mib} archiveBytes={image.archive_bytes} members={image.members} "
               f"payloadPages={image.payload_pages} tmpfsPages={tmpfs_pages} sparePages={spare_pages}")
    if spare_pages < 32 * pages_per_mib or image.members + 1 > tmpfs_pages:
        raise ValueError(f"PPC64LE initramfs exceeds the extraction budget: {details}")
    print(f"PPC64LE initramfs extraction budget: {details}", flush=True)


def _assemble_package_capsule(output: Path, packages: list[tuple[Path, str, int]], modules: dict[str, bytes],
                              pins: dict, materials: dict[str, Input], *,
                              omit_package_directory: tuple[str, str, int, int, int] | None = None) -> dict[str, str]:
    boot_init = _GUEST_INIT.read_bytes()
    members = {**{name: pin.digest for name, pin in materials.items()},
               "armv7_boot_init.py": hashlib.sha256(boot_init).hexdigest()}
    payload = {name: _read_member(pin) for name, pin in materials.items()}
    payload["armv7_boot_init.py"] = boot_init
    if pins["mode"] in armv7_resource_admission.REGRESSION_MODES:
        for module in (armv7_resource_admission, rust_cgroup_budget):
            path = Path(module.__file__)
            name = f"budget/emule_test_harness/{path.name}"
            payload[name] = path.read_bytes()
            members[name] = hashlib.sha256(payload[name]).hexdigest()
    payload["inputs.json"] = (json.dumps({**pins, "files": members}, sort_keys=True, indent=2) + "\n").encode("ascii")
    init = _PACKAGE_INIT.read_bytes()
    if pins.get("target") == "i686":
        init = init.replace(b"#!/usr/bin/python3.13\n", b"#!/usr/bin/python3.11\n", 1)
    image = _assemble(
        output, packages, init, modules, qualification_files=payload,
        **({"omit_package_directory": omit_package_directory} if omit_package_directory is not None else {}),
    )
    if pins.get("target") == "ppc64le":
        _check_ppc64le_capacity(image, PPC64LE_KERNEL_MEMORY_MIB)
    return members


def seal_capsule(
    *, mode: str, output: Path, staged_packages: Input, lock: Input, signed_boot: Input, kernel: Input,
    storage_kernel: Input, smoke_dependencies: Input, smoke_dependency_lock: Input, package: Input,
    manifest_sha: str, source: str, harness: str, rust_git: Input, harness_git: Input, contract: Input,
    authority: Input | None, hosted: bool, local_profile_base: Input | None = None,
    workstream_contract: Input | None = None,
) -> dict:
    if mode not in _MODES or any(re.fullmatch(GIT_SHA, sha) is None for sha in (source, harness)):
        raise ValueError("Select an exact ARMv7 diagnostic scope, Rust revision and Harness revision")
    regression = mode in armv7_resource_admission.REGRESSION_MODES
    if regression and (hosted or local_profile_base is None):
        raise ValueError("ARMv7 resource regression requires a local sealed profile base")
    if workstream_contract is not None and (
        hosted or authority is not None or mode != armv7_resource_admission.OVERLAP_REGRESSION_MODE
    ):
        raise ValueError("An additional API contract requires the local development overlap regression")
    expected = _authority(authority, source, package, manifest_sha, hosted=hosted)
    origin = expected["workflow"] if expected else None
    channel = expected["channel"] if expected else "development"
    if channel == "stable" and mode != "full-smoke":
        raise ValueError("ARMv7 Stable replay requires the full package lifecycle")
    metadata, manifest, sbom = _archive(
        "armv7", package, manifest_sha, source, origin, channel, signed_gnu_guest=expected is not None,
    )
    if expected and (metadata["version"] != expected.get("version") or sbom.digest != expected["sbomSha256"]):
        raise ValueError("ARMv7 package version or SBOM differs from independent artifact authority")
    if local_profile_base is not None and (
        hosted or local_profile_base.path.suffix.lower() != ".qcow2" or not _readonly_image(local_profile_base.path)
    ):
        raise ValueError("Select an immutable local ARMv7 qcow2 profile base")

    packages = _package_pins(staged_packages, lock, signed_boot, kernel)
    runtime_dependencies = _smoke_dependency_pins(smoke_dependencies, smoke_dependency_lock, lock)
    modules = _storage_modules(storage_kernel, lock, kernel)
    materials = {
        "rust-git.tar.gz": rust_git, "harness-git.tar.gz": harness_git, "contract.yaml": contract,
        **{f"release/{pin.path.name}": pin for pin in (package, manifest, sbom)},
    }
    if workstream_contract is not None:
        materials["workstream-openapi.yaml"] = workstream_contract
    pins = {"sourceSha": source, "harnessSha": harness, "packageSha256": package.digest,
            "manifestSha256": manifest.digest, "sbomSha256": sbom.digest,
            "version": metadata["version"], "channel": channel, "mode": mode}
    if regression:
        pins["resourceBudget"] = armv7_resource_admission.REGRESSION_BUDGET
    members = _assemble_package_capsule(output, [*packages, *runtime_dependencies], modules, pins, materials)
    return {
        **pins, "members": members, "openApiSha256": contract.digest,
        "schema": "emulebb.rust.portable-replay-media/1", "target": "armv7",
        "status": "verified", "initramfsSha256": file_sha256(output), "kernelSha256": kernel.digest,
        "packageOrigin": metadata["origin"], "packageWorkflow": origin,
        "packageAuthoritySha256": authority.digest if authority else None,
        "artifactId": expected["artifactId"] if expected else None,
        "artifactSha256": expected["artifactSha256"] if expected else None,
        "runtimeExecuted": False, "packageSmokeExecuted": False, "publicationEligible": False,
        **({"mixedWorkloadExecuted": False} if regression else {}),
        "stagedPackageReceiptSha256": staged_packages.digest, "rootfsLockSha256": lock.digest,
        "signedBootReceiptSha256": signed_boot.digest, "storageKernelReceiptSha256": storage_kernel.digest,
        "smokeDependenciesReceiptSha256": smoke_dependencies.digest, "smokeDependencyLockSha256": smoke_dependency_lock.digest,
        **({"profileDiskSha256": local_profile_base.digest,
            "profileDiskBytes": local_profile_base.path.stat().st_size} if local_profile_base else {}),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    inputs = ("staged-packages", "lock", "signed-boot", "kernel", "storage-kernel", "smoke-dependencies",
              "smoke-dependency-lock", "package", "rust-git", "harness-git", "contract", "workstream-contract",
              "authority", "local-profile-base")
    for key in inputs:
        parser.add_argument(f"--{key}", nargs=2, metavar=("PATH", "SHA256"),
                            required=key not in {"authority", "workstream-contract", "local-profile-base"})
    parser.add_argument("--mode", required=True, choices=_MODES)
    parser.add_argument("--source-sha", required=True)
    parser.add_argument("--harness-sha", required=True)
    parser.add_argument("--manifest-sha256", required=True)
    parser.add_argument("--hosted-scratch", action="store_true")
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--receipt", required=True, type=Path)
    args = parser.parse_args()
    workspace = get_required_emule_workspace_root().resolve(strict=True)
    managed = get_workspace_output_root().resolve(strict=True)
    output, receipt = args.output.resolve(), args.receipt.resolve()
    if (output.suffix != ".cpio" or output == receipt or output.is_relative_to(workspace)
            or not receipt.is_relative_to(managed)
            or any(path.exists() or not path.parent.is_dir() for path in (output, receipt))
            or args.hosted_scratch != (os.environ.get("GITHUB_ACTIONS") == "true")):
        parser.error("Use fresh ARMv7 media paths and select hosted scratch only in GitHub Actions")
    if args.hosted_scratch:
        if not output.is_relative_to(managed) or args.local_profile_base is not None:
            parser.error("Hosted ARMv7 media needs managed runner scratch without a local profile base")
        lease = nullcontext()
    else:
        volume = configured_volume(required=True)
        assert volume is not None
        if (volume.is_relative_to(workspace) or workspace.is_relative_to(volume) or not output.is_relative_to(volume)
                or not args.local_profile_base):
            parser.error("Place local ARMv7 media on the selected mechanical volume outside sources")
        lease = mechanical_volume_lease(volume)
    failure = None
    with lease as leased_path:
        try:
            pins = {}
            for key in (flag.replace("-", "_") for flag in inputs):
                selected = getattr(args, key)
                if not args.hosted_scratch and selected and not any(
                    Path(selected[0]).resolve(strict=True).is_relative_to(root)
                    for root in ((volume,) if key in {"kernel", "local_profile_base"} else (volume, managed))
                ):
                    raise ValueError("Put local ARMv7 capsule inputs on the selected volume or managed output")
                pins[key] = Input.read(selected) if selected else None
            with TemporaryDirectory(prefix="armv7-capsule-", dir=leased_path or output.parent) as directory:
                staged = Path(directory) / output.name
                proof = seal_capsule(
                    **pins, mode=args.mode, output=staged, manifest_sha=args.manifest_sha256,
                    source=args.source_sha, harness=args.harness_sha, hosted=args.hosted_scratch,
                )
                os.link(staged, output)
            _write_json(receipt, proof)
        except (OSError, RuntimeError, ValueError) as error:
            # WHY: A rejected input or discarded private capsule leaves no guest or published disk artifact.
            if output.exists():
                raise
            failure = error
    if failure is not None:
        raise failure


if __name__ == "__main__":
    main()
