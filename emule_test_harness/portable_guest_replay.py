"""Replay a pinned package or ARM64 Compose fixture in a disposable offline QEMU guest."""

from __future__ import annotations

import argparse
from collections.abc import Callable
from contextlib import ExitStack
from dataclasses import dataclass
from functools import partial
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import sleep
from urllib.request import urlopen

from . import armv7_resource_admission
from .arm64_compose_receipt import MAC, PLATFORM, _pins, verify_arm64_compose_serial
from .mechanical_guest_volume import configured_volume, mechanical_volume_lease, record_windows_qemu_custody
from .paths import get_required_emule_workspace_root, get_workspace_output_root
from .portable_guest_receipt import (
    FREEBSD_NATIVE_TARGET, FREEBSD_NATIVE_TARGETS, FREEBSD_UPGRADE_BASELINE_SOURCE, FREEBSD_UPGRADE_BASELINE_VERSION,
    MAX_CONSOLE_BYTES, MAX_RECEIPT_BYTES, _object, read_serial_evidence,
)
from .rust_local_ed2k import file_sha256


@dataclass(frozen=True)
class Guest:
    qemu_arch: str
    machine: str
    cpu: str | None
    bus: str
    boot: str
    memory: int
    platform: str


GUESTS = {
    "armv7": Guest("arm", "virt", "cortex-a15", "device", "kernel", 1024, "linux-armv7-gnu"),
    "riscv64": Guest("riscv64", "virt", None, "device", "kernel", 1536, "linux-riscv64-gnu"),
    "ppc64le": Guest("ppc64", "pseries", "power9", "pci", "iso", 1024, "linux-ppc64le-gnu"),
    "s390x": Guest("s390x", "s390-ccw-virtio", "max", "ccw", "iso", 1024, "linux-s390x-gnu"),
    "i686": Guest("i386", "q35", "max", "pci", "iso", 1536, "linux-i686-gnu"),
    "freebsd-arm64": Guest("aarch64", "virt,gic-version=3", "cortex-a72", "pci", "uefi", 3072, "arm64"),
    FREEBSD_NATIVE_TARGET: Guest("aarch64", "virt,gic-version=host", "host", "pci", "uefi", 4096, "arm64"),
    "freebsd-x64-native": Guest("x86_64", "q35", "host", "pci", "uefi", 4096, "x64"),
    "arm64-compose": Guest("aarch64", "virt,gic-version=3", "cortex-a72", "pci", "uefi", 2048, PLATFORM),
}
COMPOSE_DISK_BYTES = 10 * 1024**3
FREEBSD_RETURN_BYTES = 128 * 1024**2
FREEBSD_RETURN_SERIAL = "emulebb-pkg-return"
FREEBSD_PROFILE_SERIAL = "emulebb-profile"
LOCAL_SINGLE_TRANSFER_TARGETS = {"ppc64le", "i686", "armv7", "riscv64"}
# WHY: The full signed userspace needs room for both the reserved initrd and the unpacked tmpfs.
PPC64LE_KERNEL_MEMORY_MIB = 2048
PPC64LE_BASE_NAME = "debian-13-generic-ppc64el-20261130-2678.qcow2"
PPC64LE_BASE_URL = f"https://cloud.debian.org/images/cloud/trixie/20261130-2678/{PPC64LE_BASE_NAME}"
PPC64LE_BASE_SIZE = 397344768
PPC64LE_BASE_SHA512 = (
    "d70c94e569941745d521f9c7fa4381d06e8b6a4f5881b02e1578ffadc5d170dfe77890bcdd8c37ba6c8b2ea3819259340b4"
    "77fb00e1ccda540bbff15527ab45c"
)


@dataclass(frozen=True)
class Input:
    path: Path
    digest: str

    @classmethod
    def read(cls, fields: list[str]) -> Input:
        """Resolve one local file and verify its operator-supplied SHA-256."""
        path, digest = fields
        pin = cls(Path(path).resolve(strict=True), digest)
        pin.verify()
        return pin

    def verify(self) -> None:
        if (
            not self.path.is_file()
            or re.fullmatch(r"[a-f0-9]{64}", self.digest) is None
            or file_sha256(self.path) != self.digest
        ):
            raise ValueError(f"Replay input does not match the expected SHA-256: {self.path.name}")


def _confirmed_tools(qemu: Input, image: Input, guest: Guest) -> None:
    if (qemu.path.stem.lower() != f"qemu-system-{guest.qemu_arch}"
            or image.path.stem.lower() != "qemu-img"):
        raise ValueError(f"Replay requires a pinned qemu-system-{guest.qemu_arch} and qemu-img")


def _pinned_document(pin: Input) -> dict:
    with pin.path.open("rb") as stream:
        data = stream.read(MAX_RECEIPT_BYTES + 1)
    if len(data) > MAX_RECEIPT_BYTES or hashlib.sha256(data).hexdigest() != pin.digest:
        raise ValueError("Replay metadata differs from its pin or exceeds the size limit")
    return _object(data)


def _readonly_image(path: Path) -> bool:
    info = path.stat()
    if not stat.S_ISREG(info.st_mode):
        return False
    if os.name == "nt":
        return bool(info.st_file_attributes & stat.FILE_ATTRIBUTE_READONLY)
    return not bool(info.st_mode & (stat.S_IWUSR | stat.S_IWGRP | stat.S_IWOTH))


def _armv7_regression_selection(args: argparse.Namespace):
    overlap = getattr(args, "local_armv7_overlap_regression_receipt", None)
    if overlap:
        return overlap, armv7_resource_admission.OVERLAP_REGRESSION_MODE
    return getattr(args, "local_armv7_regression_receipt", None), armv7_resource_admission.REGRESSION_MODE


def _local_replay_volume(args: argparse.Namespace, workspace: Path, output: Path) -> Path:
    """Admit same-volume local media before performing any guest disk reads."""
    admission = getattr(args, "local_armv7_resource_admission_receipt", None)
    regression, regression_mode = _armv7_regression_selection(args)
    armv7_diagnostic = getattr(args, "local_armv7_diagnostic_receipt", None) or regression
    riscv64_diagnostic = getattr(args, "local_riscv64_diagnostic_receipt", None)
    i686_diagnostic = getattr(args, "local_i686_diagnostic_receipt", None)
    power_diagnostic = getattr(args, "local_ppc64le_diagnostic_receipt", None)
    direct_diagnostic = i686_diagnostic or power_diagnostic
    diagnostic = armv7_diagnostic or riscv64_diagnostic or direct_diagnostic
    if (admission or armv7_diagnostic) and args.target != "armv7":
        raise ValueError("Resource admission and full diagnostics require the local ARMv7 guest")
    if riscv64_diagnostic and args.target != "riscv64":
        raise ValueError("The RISC-V64 diagnostic requires the local RISC-V64 guest")
    if i686_diagnostic and args.target != "i686":
        raise ValueError("The signed i686 diagnostic requires the local i686 guest")
    if power_diagnostic and args.target != "ppc64le":
        raise ValueError("The signed POWER64LE diagnostic requires the local pseries guest")
    if args.target not in LOCAL_SINGLE_TRANSFER_TARGETS or os.environ.get("GITHUB_ACTIONS") == "true":
        raise ValueError("Local replay requires a portable GNU guest")
    volume = configured_volume(required=True, workspace=workspace)
    assert volume is not None
    if (volume.is_relative_to(workspace) or workspace.is_relative_to(volume)
            or not args.work_dir.is_relative_to(volume)):
        raise ValueError("Put the local guest work directory on the selected mechanical volume outside sources")
    receipt_path, receipt_digest = admission or diagnostic or args.local_single_transfer_receipt
    receipt = Path(receipt_path).resolve(strict=True)
    if not receipt.is_relative_to(output):
        raise ValueError("The local replay media receipt must be under the workspace output root")
    media = _pinned_document(Input(receipt, receipt_digest))
    boot_key = "initrd" if GUESTS[args.target].boot == "kernel" or direct_diagnostic else "iso"
    media_key = "initramfsSha256" if boot_key == "initrd" else "isoSha256"
    scope = armv7_resource_admission.MEDIA_SCOPE if admission else "single-transfer"
    expected = {"schema": "emulebb.rust.portable-replay-media/1", "target": args.target,
                "status": "verified", "runtimeExecuted": False,
                "publicationEligible": False, "sourceSha": args.source, "harnessSha": args.harness,
                "packageSha256": args.package, "manifestSha256": args.manifest,
                media_key: getattr(args, boot_key)[1],
                **({"mode": regression_mode if regression else "full-smoke"}
                   if diagnostic else {"smokeScope": scope})}
    if any(media.get(key) != value for key, value in expected.items()) or (
        media.get("runtimeExecuted") is not False or media.get("publicationEligible") is not False
    ):
        raise ValueError("Local replay media receipt differs from the exact replay scope or inputs")
    if admission and (not isinstance(media.get("members"), dict) or re.fullmatch(
            r"[a-f0-9]{64}", str(media["members"].get(armv7_resource_admission.GUEST_ENTRYPOINT))) is None):
        raise ValueError("The resource admission media receipt must pin the probe entrypoint")
    if regression and (
        media.get("resourceBudget") != armv7_resource_admission.REGRESSION_BUDGET
        or media.get("mixedWorkloadExecuted") is not False
    ):
        raise ValueError("ARMv7 regression media must pin the exact unexecuted workload and kernel budget")
    if diagnostic and (
        media.get("packageSmokeExecuted") is not False or any(
            re.fullmatch(r"[a-f0-9]{64}", str(media.get(key))) is None
            for key in ("storageKernelReceiptSha256", "smokeDependenciesReceiptSha256", "sbomSha256")
        )
        or (media.get("packageOrigin"), media.get("channel")) not in {
            ("github-actions", "nightly"), ("local-development", "development"),
        }
    ):
        raise ValueError("The full diagnostic requires exact prepared storage, smoke dependencies, and SBOM")
    if (riscv64_diagnostic or direct_diagnostic) and (
        (media.get("packageOrigin"), media.get("channel")) != ("github-actions", "nightly")
        or re.fullmatch(r"[a-f0-9]{64}", str(media.get("storageProofSha256"))) is None
        or re.fullmatch(r"[a-f0-9]{64}", str(media.get("packageAuthoritySha256"))) is None
        or not isinstance(media.get("packageWorkflow"), dict)
        or media["packageWorkflow"].get("repository") != "emulebb/emulebb-build"
    ):
        raise ValueError("The signed diagnostic requires verified local storage and the exact Builder archive")
    kernel_field = "kernelSha256" if diagnostic else "bootImageSha256"
    if boot_key == "initrd" and media.get(kernel_field) != args.kernel[1]:
        raise ValueError("The local replay must use the pinned kernel for this initramfs")
    if boot_key == "initrd" and (
        args.backing_file or media.get("profileDiskSha256") != args.base[1]
        or re.fullmatch(r"[a-f0-9]{64}", str(media.get("signedBootReceiptSha256"))) is None
    ):
        raise ValueError("The local replay must use its pinned pristine profile disk and signed boot media")
    if (args.target == "riscv64" or direct_diagnostic) and media.get("firmwareSha256") != args.firmware[1]:
        raise ValueError("The local replay must use its pinned OpenSBI or platform BIOS firmware")
    disk_inputs = [args.base, *args.backing_file]
    boot_inputs = [part for part in (args.iso, args.initrd, args.kernel, args.firmware) if part]
    for selected in [*disk_inputs, *boot_inputs]:
        if not Path(selected[0]).resolve(strict=True).is_relative_to(volume):
            raise ValueError("Stage every guest disk and boot input on the selected mechanical volume first")
    for selected in disk_inputs:
        path = Path(selected[0]).resolve(strict=True)
        if not _readonly_image(path):
            raise ValueError(f"Seal the guest base read-only before replay: {path.name}")
        if boot_key == "initrd" and path.stat().st_size != media.get("profileDiskBytes"):
            raise ValueError("The local profile disk size differs from media staging")
    return volume


def _admit_hosted_direct_media(args: argparse.Namespace, output: Path) -> None:
    from .portable_cidata_media import _gnu_guest_workflow

    workflow, channel = _gnu_guest_workflow(args.target, args.source)
    receipt = Input.read(args.hosted_signed_gnu_receipt)
    if not receipt.path.is_relative_to(output) or args.backing_file or not args.work_dir.is_relative_to(output):
        raise ValueError("Hosted native GNU replay requires managed scratch and one pristine base")
    media = _pinned_document(receipt)
    expected = {
        "schema": "emulebb.rust.portable-replay-media/1", "target": args.target, "status": "verified",
        "mode": "full-smoke", "runtimeExecuted": False, "publicationEligible": False, "packageSmokeExecuted": False,
        "sourceSha": args.source, "harnessSha": args.harness, "packageSha256": args.package, "manifestSha256": args.manifest,
        "packageOrigin": "github-actions", "channel": channel, "packageWorkflow": workflow,
        "initramfsSha256": args.initrd[1], "kernelSha256": args.kernel[1],
        "firmwareSha256": args.firmware[1], "profileDiskSha256": args.base[1],
    }
    if (any(media.get(key) != value for key, value in expected.items())
            or media.get("publicationEligible") is not False or media.get("runtimeExecuted") is not False
            or (channel == "stable" and media.get("version") != os.environ.get("RELEASE_VERSION"))
            or media.get("packageSmokeExecuted") is not False or any(
                re.fullmatch(r"[a-f0-9]{64}", str(media.get(key))) is None
                for key in ("storageProofSha256", "firmwareReceiptSha256", "packageAuthoritySha256", "sbomSha256")
            )):
        raise ValueError("Hosted native GNU media must match the exact workflow attempt and signed inputs")
    for part in (args.base, args.initrd, args.kernel, args.firmware):
        if not Path(part[0]).resolve(strict=True).is_relative_to(output):
            raise ValueError("Hosted native GNU boot files must remain in managed scratch")
    base = Path(args.base[0]).resolve(strict=True)
    if not _readonly_image(base) or base.stat().st_size != media.get("profileDiskBytes"):
        raise ValueError("Hosted native GNU replay must use its verified read-only profile base")


def _download_ppc64le_base(staged: Path) -> str:
    """Read back exactly the disk bytes already pinned by the historical guest."""
    digest, sha256 = hashlib.sha512(), hashlib.sha256()
    received = 0
    with urlopen(PPC64LE_BASE_URL, timeout=90) as response, staged.open("xb") as stream:
        if not response.geturl().startswith("https://"):
            raise ValueError("PPC64LE cloud base intake requires HTTPS through any redirect")
        while block := response.read(min(1024**2, PPC64LE_BASE_SIZE - received + 1)):
            received += len(block)
            if received > PPC64LE_BASE_SIZE:
                raise ValueError("PPC64LE cloud base exceeds its pinned size")
            stream.write(block)
            digest.update(block)
            sha256.update(block)
    if received != PPC64LE_BASE_SIZE or digest.hexdigest() != PPC64LE_BASE_SHA512:
        raise ValueError("PPC64LE cloud base differs from its pinned SHA-512 or size")
    admitted = sha256.hexdigest()
    if file_sha256(staged) != admitted:
        raise ValueError("PPC64LE cloud base differs on disk readback")
    return admitted


def _intake_ppc64le_base(work_dir: Path, output_dir: Path, workspace: Path) -> Path:
    """Stage the pinned PPC64LE cloud base without opening the guest disk."""
    if os.environ.get("GITHUB_ACTIONS") == "true":
        raise ValueError("PPC64LE cloud base intake is local-only")
    volume = configured_volume(required=True, workspace=workspace)
    assert volume is not None
    if (volume.is_relative_to(workspace) or workspace.is_relative_to(volume)
            or not work_dir.is_relative_to(volume)):
        raise ValueError("Place the PPC64LE cloud base on the selected mechanical volume outside sources")
    if work_dir.exists() or output_dir.exists():
        raise ValueError("Use fresh PPC64LE cloud base and report directories")
    asset = work_dir / PPC64LE_BASE_NAME
    receipt = output_dir / "base-intake.json"
    with mechanical_volume_lease(volume) as lease:
        if work_dir.exists() or output_dir.exists():
            raise ValueError("Use fresh PPC64LE cloud base and report directories")
        error = None
        with TemporaryDirectory(prefix="ppc64le-base-intake-", dir=lease) as temporary:
            staged = Path(temporary) / PPC64LE_BASE_NAME
            try:
                sha256 = _download_ppc64le_base(staged)
            except (OSError, ValueError) as failure:
                # No guest or staged base owns the disk after a rejected download.
                error = failure
            if error is None:
                work_dir.mkdir()
                output_dir.mkdir()
                os.link(staged, asset)
                staged.unlink()
                asset.chmod(stat.S_IREAD if os.name == "nt" else 0o444)
                if not _readonly_image(asset):
                    raise RuntimeError("The verified PPC64LE cloud base could not be sealed read-only")
                _write_json(receipt, {"schema": "emulebb.rust.ppc64le-base-intake/1", "status": "verified",
                                      "source": PPC64LE_BASE_URL, "file": asset.name, "bytes": PPC64LE_BASE_SIZE,
                                      "sha512": PPC64LE_BASE_SHA512, "sha256": sha256, "readOnly": True})
    if error is not None:
        raise error
    return receipt


def _intake_ppc64le_command(argv: list[str]) -> None:
    parser = argparse.ArgumentParser(description="Seal the independently pinned local PPC64LE Debian base.")
    parser.add_argument("--work-dir", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args(argv)
    work_dir, output_dir = args.work_dir.resolve(), args.output_dir.resolve()
    workspace = get_required_emule_workspace_root().resolve(strict=True)
    output = get_workspace_output_root().resolve(strict=True)
    if (not output_dir.is_relative_to(output) or output_dir == output
            or any(path.exists() or not path.parent.is_dir() for path in (work_dir, output_dir))
            or work_dir.is_relative_to(output_dir) or output_dir.is_relative_to(work_dir)):
        parser.error("Use distinct fresh work and report directories with reports under the workspace output root")
    try:
        print(_intake_ppc64le_base(work_dir, output_dir, workspace))
    except (OSError, RuntimeError, ValueError) as error:
        parser.error(str(error))


def _freebsd_native_media(pins: dict[str, Input], target: str = FREEBSD_NATIVE_TARGET) -> dict:
    media = _pinned_document(pins["native_media_receipt"])
    architecture, _ = FREEBSD_NATIVE_TARGETS[target]
    if (media.get("schema") != f"emulebb.rust.freebsd-{architecture}-native-replay-media/1"
            or media.get("target") != target or media.get("status") != "verified"
            or media.get("isoSha256") != pins["iso"].digest or media.get("bootImageSha256") != pins["base"].digest
            or media.get("channel") not in ("development", "nightly", "stable")
            or media.get("publicationEligible") is not False or media.get("runtimeExecuted") is not False):
        raise ValueError("Native FreeBSD replay requires the exact sealed disc and boot image")
    for fields, pattern in (
        (("sourceSha", "harnessSha", "builderSha", "toolingSha"), r"[a-f0-9]{40}"),
        (("stageSha256", "pkgManifestSha256", "pkgToolSha256", "daemonSha256"), r"[a-f0-9]{64}"),
        (("nativeFilename",), r"emulebb-rust-[0-9][a-zA-Z0-9.]*\.pkg"),
        (("version",), r"[0-9][a-zA-Z0-9.-]{1,95}"),
    ):
        if any(not isinstance(media.get(key), str) or not re.fullmatch(pattern, media[key]) for key in fields):
            raise ValueError("Native FreeBSD replay media has invalid authorities")
    if "upgradeBaseline" in media:
        baseline, members = media["upgradeBaseline"], media.get("members")
        if (architecture != "x64" or not isinstance(baseline, dict) or not isinstance(members, dict)
                or baseline.get("sourceSha") != FREEBSD_UPGRADE_BASELINE_SOURCE
                or baseline.get("version") != FREEBSD_UPGRADE_BASELINE_VERSION
                or any(not isinstance(baseline.get(key), str) or re.fullmatch(r"[a-f0-9]{64}", baseline[key]) is None
                       for key in ("packageSha256", "manifestSha256", "sourceArchiveSha256", "daemonSha256"))
                or members.get("upgrade-baseline.pkg") != baseline["packageSha256"]
                or members.get("upgrade-source.tar") != baseline["sourceArchiveSha256"]):
            raise ValueError("Native FreeBSD replay media has an invalid upgrade baseline")
    return media


def _compose_authority(pins: dict[str, Input]) -> dict:
    media = _pinned_document(pins["media_receipt"])
    authority = _pinned_document(pins["authority"])
    _pins(authority)
    if (media.get("schema") != "emulebb.rust.arm64-compose-replay-media/1"
            or media.get("status") != "verified" or media.get("platform") != PLATFORM
            or media.get("runtimeExecuted") is not False or media.get("publicationEligible") is not False
            or authority.get("origin") != "local-development" or authority.get("platform") != PLATFORM
            or authority.get("publicationEligible") is not False):
        raise ValueError("Expected verified local ARM64 Compose preparation evidence")
    try:
        seed, runtime = (media["discs"][name] for name in ("cidata.iso", "runtime.iso"))
        roles = seed["sha256"], runtime["sha256"], runtime["members"]["arm64-compose-authority.json"]
    except (KeyError, TypeError) as error:
        raise ValueError("Compose preparation receipt lacks both disc roles and the Builder authority") from error
    if roles != (pins["iso"].digest, pins["runtime_iso"].digest, pins["authority"].digest) or roles[0] == roles[1]:
        raise ValueError("Compose optical disc roles or Builder authority differ from the preparation receipt")
    helpers = runtime["members"].get("preloaded-helpers.json")
    if helpers is not None:
        if not isinstance(helpers, str) or re.fullmatch(r"[a-f0-9]{64}", helpers) is None:
            raise ValueError("Compose preparation receipt contains an invalid helper-receipt SHA-256")
        authority["preloadedHelpersSha256"] = helpers
    return authority


def _checked_chain(image: Path, bases: list[Input], roots: list[Path]) -> dict[Path, int]:
    expected = {pin.path for pin in bases}
    observed = set()
    capacities = {}
    for root in roots:
        path = root
        chain = set()
        while path not in observed:
            if path in chain or path not in expected:
                raise ValueError("Replay disk has an unpinned or cyclic backing image")
            chain.add(path)
            raw = subprocess.check_output(
                [str(image), "info", "-f", "qcow2", "--output=json", str(path)], timeout=90,
            )
            item = json.loads(raw)
            if item.get("format") != "qcow2":
                raise ValueError("Replay disk has a non-qcow2 backing image")
            size = item.get("virtual-size")
            if type(size) is int and size > 0:
                capacities[path] = size
            backing = item.get("full-backing-filename")
            if not backing:
                if item.get("backing-filename"):
                    raise ValueError("Replay disk backing filename could not be resolved")
                break
            # WHY: check each backing path before opening it. The QEMU chain option
            # follows the image's references automatically, including remote paths.
            if "://" in backing:
                raise ValueError("Replay disk backing images must be local")
            path = Path(backing).resolve()
        observed.update(chain)
    if observed != expected:
        raise ValueError("A pinned backing image is absent from the selected replay disk chains")
    return capacities


def _qemu_path(path: Path) -> str:
    # WHY: QEMU uses a doubled comma for a literal comma in a key-value option.
    return str(path).replace(",", ",,")


def _disk(path: Path, key: str, bus: str, *, boot: bool, format_name: str = "qcow2", serial: str = "") -> list[str]:
    suffix = ",bootindex=1" if boot else ""
    if serial:
        suffix += f",serial={serial}"
    return [
        "-drive", f"if=none,id={key},format={format_name},file={_qemu_path(path)}",
        "-device", f"virtio-blk-{bus},drive={key}{suffix}",
    ]


def _qemu_command(target: str, pins: dict[str, Input], overlay: Path | None, console: Path,
                  profile_overlay: Path | None = None, return_disk: Path | None = None,
                  *, freebsd_accelerator: str = "kvm", armv7_admission: bool = False) -> list[str]:
    guest = GUESTS[target]
    kernel_boot = guest.boot == "kernel" or (target in {"i686", "ppc64le"} and "kernel" in pins)
    memory = PPC64LE_KERNEL_MEMORY_MIB if target == "ppc64le" and kernel_boot else guest.memory
    machine, cpu, cpus = guest.machine, guest.cpu, "2"
    accelerator = {"armv7": "tcg"}.get(target, "tcg,thread=multi")
    if target in FREEBSD_NATIVE_TARGETS:
        if freebsd_accelerator == "kvm":
            accelerator = "kvm"
        else:
            cpu = "max"
    if target == "freebsd-arm64" or (target == FREEBSD_NATIVE_TARGET and freebsd_accelerator == "tcg"):
        # Replay the existing FreeBSD TCG machine configuration when hosted KVM is unavailable.
        software_guest = GUESTS["freebsd-arm64"]
        machine, cpu, cpus = software_guest.machine, software_guest.cpu, "1"
        accelerator = "tcg,thread=single"
    command = [
        str(pins["qemu"].path), "-machine", machine, "-accel", accelerator,
        "-smp", cpus, "-m", str(memory),
        "-display", "none", "-vga", "none", "-monitor", "none", "-serial", f"file:{console}", "-no-reboot",
    ]
    if cpu:
        command.extend(["-cpu", cpu])
    if overlay is not None:
        command.extend(_disk(overlay, "guest", guest.bus, boot=not kernel_boot))
    elif target != "armv7":
        raise ValueError("Diskless boot is only supported for the ARMv7 guest")
    if kernel_boot:
        console_device = {"armv7": "ttyAMA0", "ppc64le": "hvc0"}.get(target, "ttyS0")
        entrypoint = ("/qualification-inputs/" + armv7_resource_admission.GUEST_ENTRYPOINT
                      if armv7_admission else "/guest-proof")
        command.extend([
            "-nic", "none", "-kernel", str(pins["kernel"].path), "-initrd", str(pins["initrd"].path),
            "-append", f"console={console_device} rdinit={entrypoint} panic=-1",
        ])
        if target in {"riscv64", "i686", "ppc64le"}:
            command.extend(["-bios", str(pins["firmware"].path)])
    else:
        command.extend([
            "-drive", f"if=none,id=fixture,format=raw,media=cdrom,readonly=on,file={_qemu_path(pins['iso'].path)}",
            "-device", f"virtio-scsi-{guest.bus},id=fixture-scsi",
            "-device", "scsi-cd,drive=fixture,bus=fixture-scsi.0",
        ])
        if target == "arm64-compose":
            command.extend([
                "-drive", f"if=none,id=runtime,format=raw,media=cdrom,readonly=on,file={_qemu_path(pins['runtime_iso'].path)}",
                "-device", "scsi-cd,drive=runtime,bus=fixture-scsi.0,scsi-id=1",
            ])
        if guest.boot == "uefi":
            command.extend([
                "-drive", f"if=pflash,format=raw,unit=0,readonly=on,file={_qemu_path(pins['firmware'].path)}",
                "-drive", f"if=pflash,format=raw,unit=1,file={_qemu_path(overlay.with_name('vars.fd'))}",
            ])
            if target == "freebsd-arm64" or target in FREEBSD_NATIVE_TARGETS:
                assert profile_overlay is not None
                serial = FREEBSD_PROFILE_SERIAL if target in FREEBSD_NATIVE_TARGETS else ""
                command.extend(_disk(profile_overlay, "profile", guest.bus, boot=False, serial=serial))
            if target in FREEBSD_NATIVE_TARGETS:
                assert return_disk is not None
                command.extend(_disk(return_disk, "package-return", guest.bus, boot=False,
                                     format_name="raw", serial=FREEBSD_RETURN_SERIAL))
            # The retained guests can use a guest default route without external access or host forwarding.
            if target in FREEBSD_NATIVE_TARGETS:
                # The guest boots from its pinned disk. Disable the optional PXE ROM,
                # which minimal QEMU installations may omit.
                command.extend(["-netdev", "user,id=guest-net,restrict=on",
                                "-device", "virtio-net-pci,netdev=guest-net,romfile="])
            else:
                nic = "user,restrict=on,model=virtio-net-pci"
                if target == "arm64-compose":
                    nic += f",mac={MAC},ipv6=off"
                command.extend(["-nic", nic])
        else:
            command.extend(["-nic", "none"])
    return command


def _write_json(path: Path, result: dict) -> None:
    with path.open("x", encoding="utf-8", newline="\n") as stream:
        json.dump(result, stream, indent=2, sort_keys=True)
        stream.write("\n")


def _require_package_identity(
    target: str, result: dict | None, source: str, harness: str, package: str, manifest: str,
    *, platform: str | None = None, local_single_transfer: bool = False,
) -> None:
    if local_single_transfer and result and "harnessReport" in result:
        result = result["harnessReport"]
    if (not result or result.get("sourceSha") != source or result.get("harnessSha") != harness
            or result.get("status") != "passed"):
        raise ValueError("Guest did not prove the selected source and Harness revisions")
    if target == "freebsd-arm64":
        asset = result.get("lifecycle", {})
        received = (result.get("archiveSha256"), result.get("archiveManifestSha256"), asset.get("appPlatform"))
    else:
        assets = result.get("results", [])
        if result.get("runtimeExecution") != "native" or len(assets) != 1:
            raise ValueError("Replay requires one native package result")
        asset = assets[0]
        received = (asset.get("assetSha256"), asset.get("packageManifestSha256"), result.get("platform"))
    parallel = asset.get("parallelDownloads", {})
    expected_platform = GUESTS[target].platform if platform is None else platform
    if (received != (package, manifest, expected_platform)
            or asset.get("appSourceRevision") != source or asset.get("restStatus") is not True
            or asset.get("gracefulShutdown") is not True):
        raise ValueError("Guest result does not match the exact package and required lifecycle checks")
    if local_single_transfer:
        download = asset.get("localDownload", {})
        payload, delivery = download.get("payload", {}), download.get("delivery", {})
        digest = payload.get("sha256")
        restart = download.get("partialRestart", {})
        before = restart.get("before", {})
        if (result.get("schema") != "emulebb.rust.portable-single-transfer/1"
                or result.get("publicationEligible") is not False or result.get("origin") != "local-development"
                or result.get("workflow") is not None or asset.get("appChannel") != "development"
                or asset.get("unauthenticatedStatus") != 401 or not asset.get("webuiAssets")
                or re.fullmatch(r"[a-f0-9]{64}", str(digest)) is None or delivery.get("deliveredSha256") != digest
                or delivery.get("state") != "completed" or payload.get("sizeBytes") != 12 * 1024**2
                or delivery.get("completedBytes") != payload["sizeBytes"] or download.get("retainedCompletedJob") is not True
                or download.get("gracefulShutdowns") != 3 or before != restart.get("after")
                or restart.get("sameProfile") is not True or restart.get("sameBinary") is not True
                or before.get("state") != "stopped" or type(before.get("verifiedBytes")) is not int
                or not 0 < before["verifiedBytes"] < payload["sizeBytes"]
                or (target in {"armv7", "i686"} and asset.get("portableAbi", {}).get(
                    "sparseLargeFile", {}).get("offsetBytes", 0) <= 2**32)):
            raise ValueError("Guest did not prove the local single-transfer and restart checks")
    elif parallel.get("status") != "passed" or parallel.get("jobs") != 16 or len(parallel.get("deliveries", [])) != 16:
        raise ValueError("Guest result does not match the exact package and required lifecycle checks")


def _require_local_armv7_report(report: dict, media: dict) -> None:
    item, = report["results"]
    if (report.get("schema") != "emulebb.rust.package-smoke/3" or report.get("origin") != "local-development"
            or report.get("workflow") is not None or item.get("appChannel") != media.get("channel")
            or item.get("sbomSha256") != media["sbomSha256"]
            or item.get("portableAbi", {}).get("sparseLargeFile", {}).get("offsetBytes", 0) <= 2**32
            or item.get("localDownload", {}).get("delivery", {}).get("deliveryOwnership") != "owned"
            or any(row.get("deliveryOwnership") != "owned" for row in item["parallelDownloads"]["deliveries"])):
        raise ValueError("ARMv7 local diagnostic failed exact artifact, native sparse-file, or delivery ownership checks")


def _require_local_signed_port_report(target: str, report: dict, media: dict) -> None:
    item, = report["results"]
    if (report.get("schema") != "emulebb.rust.package-smoke/3" or report.get("origin") != "local-development"
            or report.get("workflow") is not None or item.get("appChannel") != media.get("channel")
            or item.get("sbomSha256") != media["sbomSha256"] or item.get("unauthenticatedStatus") != 401
            or not item.get("webuiAssets")):
        raise ValueError(f"{target} local diagnostic failed archive identity or authenticated service checks")
    if target == "i686" and item.get("portableAbi", {}).get("sparseLargeFile", {}).get("offsetBytes", 0) <= 2**32:
        raise ValueError("The i686 package did not demonstrate native file offsets above 4 GiB")


def _cold_check(image: Path, overlay: Path) -> dict:
    check = subprocess.run(
        [str(image), "check", "-f", "qcow2", "--output=json", str(overlay)],
        capture_output=True, timeout=90, check=False,
    )
    return {"commandExit": check.returncode, **json.loads(check.stdout or b"{}")}


def _require_freebsd_native_report(report: dict | None, media: dict, target: str = FREEBSD_NATIVE_TARGET) -> dict:
    architecture, cpu = FREEBSD_NATIVE_TARGETS[target]
    if (not report or report.get("schema") != f"emulebb.rust.freebsd-{architecture}-native-lifecycle/1"
            or any(report.get(key) != media[key] for key in ("sourceSha", "harnessSha", "daemonSha256"))
            or report.get("status") != "passed"
            or any(report.get(key) is not True for key in ("packageInstalled", "packageVerified", "packageRemoved",
                                                          "profileRetained"))):
        raise ValueError("Native FreeBSD guest did not prove the selected package lifecycle")
    asset = report.get("lifecycle")
    parallel = asset.get("parallelDownloads") if isinstance(asset, dict) else None
    if (not isinstance(asset, dict) or asset.get("appSourceRevision") != media["sourceSha"]
            or asset.get("appPlatform") != architecture or asset.get("restStatus") is not True
            or asset.get("appVersion") != media["version"] or asset.get("appChannel") != media["channel"]
            or asset.get("appBuild") != "release" or asset.get("status") != "passed"
            or asset.get("gracefulShutdown") is not True or not isinstance(parallel, dict) or parallel.get("status") != "passed"
            or parallel.get("jobs") != 16 or not isinstance(parallel.get("deliveries"), list) or len(parallel["deliveries"]) != 16):
        raise ValueError("Native FreeBSD package did not pass its installed runtime checks")
    package = report.get("packageReceipt")
    expected = {
        "schema": "emulebb.rust.freebsd-native-guest-package/1", "stageSha256": media["stageSha256"],
        "pkgToolSha256": media["pkgToolSha256"], "pkgManifestSha256": media["pkgManifestSha256"],
        "file": media["nativeFilename"], "os": "FreeBSD", "cpu": cpu,
    }
    if (not isinstance(package, dict) or any(package.get(key) != value for key, value in expected.items())
            or not re.fullmatch(r"15\.1-RELEASE(?:-p[0-9]+)?", str(package.get("osVersion", "")))
            or type(package.get("byteCount")) is not int or not 0 < package["byteCount"] <= FREEBSD_RETURN_BYTES
            or not isinstance(package.get("sha256"), str) or not re.fullmatch(r"[a-f0-9]{64}", package["sha256"])):
        raise ValueError("Native FreeBSD guest package receipt differs from the sealed stage")
    _require_freebsd_upgrade(report.get("nativeUpgrade"), media, package)
    return package


def _require_freebsd_upgrade(report: dict | None, media: dict, package: dict) -> None:
    """Check the package-manager and exact persistent-profile witness together."""
    selected = media.get("upgradeBaseline")
    if selected is None:
        if report is not None:
            raise ValueError("FreeBSD guest reported an unselected native upgrade")
        return
    if (not isinstance(report, dict) or report.get("schema") != "emulebb.freebsd.native-profile-upgrade/1"
            or report.get("status") != "passed" or report.get("packageManager") != "pkg"
            or report.get("packageReplaceCount") != 4 or report.get("candidatePackageSha256") != package["sha256"]
            or report.get("appVersion") != media["version"] or report.get("appSourceRevision") != media["sourceSha"]
            or report.get("appChannel") != media["channel"] or report.get("appPlatform") != "x64"):
        raise ValueError("FreeBSD native upgrade receipt differs from the selected package pair or source")
    proof = report.get("upgrade", {})
    baseline = proof.get("baseline", {})
    if (baseline.get("sourceRevision") != selected["sourceSha"] or baseline.get("assetSha256") != selected["packageSha256"]
            or baseline.get("version") != selected["version"] or baseline.get("schema") != 147
            or type(proof.get("targetSchema")) is not int or proof["targetSchema"] <= 147
            or any(proof.get(key) is not True for key in ("sameProfile", "backupBeforeMigration", "bootstrapBytesPreserved",
                                                        "savedOverridesPreserved", "manualRestore", "gracefulShutdown"))):
        raise ValueError("FreeBSD native upgrade did not bind the baseline schema, backup and restore")
    ownership = proof.get("profileOwnership", [])
    concurrency = proof.get("automaticConcurrency", {})
    if (not isinstance(ownership, list) or not ownership or any(row.get("profileBusy") is not True for row in ownership)
            or concurrency.get("mode") != "automatic" or concurrency.get("configuredLimit") is not None
            or type(concurrency.get("target")) is not int or concurrency["target"] < 1
            or proof.get("targetDefaults") != ["transfers.maxConcurrentDownloads", "transfers.maxSourcesPerFile"]):
        raise ValueError("FreeBSD native upgrade did not prove exclusive profile ownership and migrated defaults")
    partial = proof.get("partialDownload", {})
    before = partial.get("before", {})
    final = partial.get("delivery", {})
    history = proof.get("completedHistory", {})
    if (before != partial.get("after") or before.get("state") != "stopped" or before.get("intent") != "stopped"
            or before.get("partsTotal") != 2 or type(before.get("verifiedBytes")) is not int
            or before.get("verifiedPartIndices") not in ([0], [1])
            or not 0 < before["verifiedBytes"] < 12 * 1024**2 or partial.get("payloadBytesPreserved") is not True
            or history.get("id") == final.get("id")):
        raise ValueError("FreeBSD native upgrade did not preserve the verified stopped transfer")
    for delivery, size in ((history, 128 * 1024), (final, 12 * 1024**2)):
        digest = hashlib.shake_256(b"emulebb-rust native package transfer smoke").digest(size)
        if (delivery.get("state") != "completed" or delivery.get("completedBytes") != size
                or not isinstance(delivery.get("id"), str) or not delivery["id"]
                or delivery.get("deliveredPathWithinIncoming") is not True
                or delivery.get("sharedFileRegistered") is not True
                or delivery.get("deliveredSha256") != hashlib.sha256(digest).hexdigest()):
            raise ValueError("FreeBSD native upgrade lacked verified historical or resumed delivery")


def _read_freebsd_return(disk: Path, package: dict, output: Path) -> Path:
    """Read exactly the serial-bound bytes from an owned, cold raw return disk."""
    size = package["byteCount"]
    if (type(size) is not int or not 0 < size <= FREEBSD_RETURN_BYTES
            or not re.fullmatch(r"emulebb-rust-[0-9][a-zA-Z0-9.]*\.pkg", package["file"]) or disk.is_symlink()
            or not disk.is_file() or disk.stat().st_size != FREEBSD_RETURN_BYTES):
        raise ValueError("Native FreeBSD return disk has the wrong capacity or byte count")
    asset = output / package["file"]
    digest = hashlib.sha256()
    with disk.open("rb") as stream, asset.open("xb") as target:
        try:
            while size:
                block = stream.read(min(size, 1024 * 1024))
                if not block:
                    raise ValueError("Native FreeBSD return disk ended before the package byte count")
                target.write(block)
                digest.update(block)
                size -= len(block)
            if digest.hexdigest() != package["sha256"]:
                raise ValueError("Native FreeBSD returned package differs from the guest receipt")
        except (OSError, ValueError):
            target.close()
            asset.unlink()
            raise
    return asset


class _EarlyS390xBootPanic(RuntimeError):
    """The disposable guest halted before qualification and may be booted once more."""


class _CleanLocalGuestFailure(RuntimeError):
    """Qualification failed after the local guest stopped and cold disk checks passed."""


def _s390x_early_boot_panic(console: bytes) -> bool:
    # WHY: udev can also run after boot. Require the observed kernel diagnostic
    # during initial boot and no smoke-start, receipt, or exit markers.
    if b"EMULEBB_S390X_" in console:
        return False
    return re.search(
        rb"^\[ *(?:[0-9]|[12][0-9])\.[0-9]+\] Kernel panic - not syncing: Corrupt kernel stack, can't continue\.\r?\n"
        rb"\[ *[0-9]+\.[0-9]+\] CPU: [0-9]+ PID: [0-9]+ Comm: \(udev-worker\) [^\r\n]+\r?$",
        console, re.M,
    ) is not None


def _wait_for_guest_exit(process: subprocess.Popen) -> None:
    """Poll for guest shutdown so Windows hosts can handle cancellation during long replays."""
    while process.poll() is None:
        sleep(1)


def _run(
    args: argparse.Namespace, pins: dict[str, Input], backing: list[Input], authority: dict | None = None,
    *, native_media: dict | None = None, freebsd_accelerator: str = "kvm",
    before_mutation: Callable[[], None] = lambda: None,
    local_lease: Path | None = None,
) -> None:
    run_once = partial(_run_once, pins=pins, backing=backing, authority=authority,
                       native_media=native_media, freebsd_accelerator=freebsd_accelerator,
                       before_mutation=before_mutation, local_lease=local_lease)
    try:
        run_once(args)
    except _EarlyS390xBootPanic:
        # The first attempt joined QEMU and proved the overlay and base intact.
        # Preserve its receipts under a diagnostic-only path. The pinned ISO
        # stays in place and the verifier consumes the normal runtime paths.
        first_output = args.output_dir.with_name(args.output_dir.name + "-early-boot")
        retry_work = args.work_dir.with_name(args.work_dir.name + "-retry")
        if first_output.exists() or first_output.is_symlink() or retry_work.exists() or retry_work.is_symlink():
            raise RuntimeError("IBM Z cold-boot retry requires fresh work and evidence paths")
        args.output_dir.rename(first_output)
        if any(file_sha256(pin.path) != pin.digest for pin in pins.values()):
            raise ValueError("IBM Z replay inputs changed before the cold-boot retry")
        print("IBM Z guest panicked during early udev boot. Retrying once with a fresh overlay.", flush=True)
        run_once(argparse.Namespace(**(vars(args) | {"work_dir": retry_work})))


def _require_idle_windows_qemu() -> None:
    if os.name == "nt":
        running = subprocess.check_output(["tasklist.exe", "/fo", "csv", "/nh"], text=True, timeout=20)
        if re.search(r'^"qemu-system-', running, re.I | re.M):
            raise RuntimeError("Wait for the running QEMU guest to release the disk")


def _run_once(
    args: argparse.Namespace, pins: dict[str, Input], backing: list[Input], authority: dict | None = None,
    *, before_mutation: Callable[[], None], local_lease: Path | None, native_media: dict | None = None,
    freebsd_accelerator: str = "kvm",
) -> None:
    guest = GUESTS[args.target]
    image = pins["qemu_img"].path
    bases = [pins["base"]]
    capacities = _checked_chain(image, [*bases, *backing], [pin.path for pin in bases])
    if authority is not None and pins["base"].path not in capacities:
        raise ValueError("Compose replay guest base has no verified virtual capacity")
    if args.preflight:
        print(f"{args.target} replay inputs verified")
        return
    _require_idle_windows_qemu()
    before_mutation()
    args.work_dir.mkdir()
    args.output_dir.mkdir()
    overlays = [args.work_dir / "guest.qcow2"]
    create = [str(image), "create", "-q", "-f", "qcow2"]
    subprocess.run([*create, "-F", "qcow2", "-b", str(pins["base"].path), str(overlays[0])],
                   check=True, timeout=90)
    if guest.boot == "uefi":
        shutil.copyfile(pins["firmware_vars"].path, args.work_dir / "vars.fd")
    if args.target == "freebsd-arm64" or args.target in FREEBSD_NATIVE_TARGETS:
        overlays.append(args.work_dir / "profile.qcow2")
        subprocess.run([*create, str(overlays[1]), "12G"], check=True, timeout=90)
    if args.target == "s390x":
        subprocess.run([str(image), "resize", "-q", "-f", "qcow2", str(overlays[0]), "5G"],
                       check=True, timeout=90)
    if authority is not None and capacities[pins["base"].path] < COMPOSE_DISK_BYTES:
        # WHY: the retained Docker parent is 6 GiB. Grow only the fresh sparse replay overlay.
        subprocess.run([str(image), "resize", "-q", "-f", "qcow2", str(overlays[0]), str(COMPOSE_DISK_BYTES)],
                       check=True, timeout=90)
    return_disk = None
    if native_media is not None:
        return_disk = args.work_dir / "package-return.raw"
        with return_disk.open("xb") as stream:
            stream.truncate(FREEBSD_RETURN_BYTES)
    console = args.output_dir / "guest-console.log"
    armv7_admission = bool(getattr(args, "local_armv7_resource_admission_receipt", None))
    regression, regression_mode = _armv7_regression_selection(args)
    diagnostic = (getattr(args, "local_armv7_diagnostic_receipt", None)
                  or regression
                  or getattr(args, "local_riscv64_diagnostic_receipt", None)
                  or getattr(args, "local_i686_diagnostic_receipt", None)
                  or getattr(args, "local_ppc64le_diagnostic_receipt", None))
    hosted_diagnostic = getattr(args, "hosted_signed_gnu_receipt", None)
    command = _qemu_command(args.target, pins, overlays[0], console, overlays[1] if len(overlays) == 2 else None,
                            return_disk, freebsd_accelerator=freebsd_accelerator, armv7_admission=armv7_admission)
    if native_media is not None:
        identity = {key: native_media[key] for key in (
            "sourceSha", "harnessSha", "builderSha", "toolingSha", "stageSha256", "daemonSha256", "pkgToolSha256",
            "version", "channel",
        )}
    elif authority is None:
        identity = {"sourceSha": args.source, "harnessSha": args.harness,
                    "packageSha256": args.package, "manifestSha256": args.manifest}
    else:
        identity = {key: authority[key] for key in (
            "sourceSha", "harnessSha", "archiveSha256", "ociManifestDigest", "platform", "version",
        )}
    _write_json(args.output_dir / "runtime-inputs.json", {
        "target": args.target, **identity,
        **({"smokeScope": armv7_resource_admission.MEDIA_SCOPE} if armv7_admission else {}),
        **({"resourceProfile": regression_mode} if regression else {}),
        **({"executionOrigin": "local-development", "mediaReceiptSha256": diagnostic[1]} if diagnostic else {}),
        **({"executionOrigin": "github-actions", "mediaReceiptSha256": hosted_diagnostic[1]} if hosted_diagnostic else {}),
        "mediaSha256": {key: pin.digest for key, pin in pins.items()},
        "backingSha256": [pin.digest for pin in backing],
    })
    flags = subprocess.CREATE_NO_WINDOW | subprocess.BELOW_NORMAL_PRIORITY_CLASS if os.name == "nt" else 0
    custody = None
    with (args.output_dir / "qemu.log").open("xb") as log, subprocess.Popen(
        command, stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT, creationflags=flags,
    ) as process:
        try:
            print(f"{args.target} replay guest PID {process.pid}", flush=True)
            if local_lease is not None and os.name == "nt":
                media_paths = [pin.path for key, pin in pins.items() if key not in {"qemu", "qemu_img"}]
                try:
                    custody = record_windows_qemu_custody(
                        local_lease, process.pid, command, [*media_paths, *(pin.path for pin in backing), *overlays],
                    )
                except (OSError, ValueError, RuntimeError, ImportError):
                    # WHY: Missing custody cannot authorize concurrency. Preserve
                    # the serial run and its ordinary shutdown and disk checks.
                    custody = None
                if custody is None:
                    print(f"{args.target} exact QEMU custody unavailable", flush=True)
            _wait_for_guest_exit(process)
        finally:
            if process.poll() is None:
                process.kill()
                process.wait(timeout=20)
    evidence = {"guestExit": None, "shutdownMarker": False, "serialSha256": None, "guestReport": None}
    evidence_error = None
    raw = b""
    if console.is_file():
        try:
            with console.open("rb") as stream:
                raw = stream.read(MAX_CONSOLE_BYTES + 1)
            if authority is None:
                evidence = read_serial_evidence(args.target, raw)
            else:
                proof = verify_arm64_compose_serial(raw, authority)
                evidence = {"guestExit": 0, "shutdownMarker": True, "serialSha256": proof["serialSha256"],
                            "guestReport": proof}
        except ValueError as error:
            evidence_error = str(error)
    report = evidence.pop("guestReport")
    if report is not None and regression:
        _write_json(args.output_dir / "resource-regression-guest.json", report)
    elif report is not None and authority is None and native_media is None and not armv7_admission:
        if report.get("schema") == "emulebb.rust.package-smoke-failure/1":
            if (type(evidence["guestExit"]) is int and evidence["guestExit"] > 0 and report.get("status") == "failed"
                    and (report.get("sourceSha"), report.get("harnessSha"), report.get("assetSha256"))
                    == (args.source, args.harness, args.package)):
                _write_json(args.output_dir / "package-smoke-failure.json", report)
        else:
            _write_json(args.output_dir / "package-smoke.json", report)
    cold = [_cold_check(image, overlay) for overlay in overlays]
    base_unchanged = all(file_sha256(pin.path) == pin.digest for pin in [*bases, *backing])
    host_clean = (process.returncode == 0 and base_unchanged
                  and all(row["commandExit"] == 0 and row.get("check-errors") == 0 for row in cold))
    completed = host_clean and evidence["guestExit"] == 0 and evidence["shutdownMarker"]
    clean_local_failure = ((armv7_admission or diagnostic or getattr(args, "local_single_transfer_receipt", None)) and host_clean
                           and evidence_error is None and evidence["shutdownMarker"]
                           and type(evidence["guestExit"]) is int and evidence["guestExit"] > 0)
    initramfs_write_error = (
        args.target == "ppc64le" and "initrd" in pins and host_clean and evidence_error is None
        and report is None and evidence["guestExit"] is None and not evidence["shutdownMarker"]
        and b"EMULEBB_PPC64LE_" not in raw and b"Run /guest-proof as init process" not in raw
        and re.search(rb"^\[ *[0-9]+\.[0-9]+\] Initramfs unpacking failed: write error\r?$", raw, re.M) is not None
    )
    early_boot_panic = (args.target == "s390x" and not backing and host_clean and evidence_error is None
                        and report is None and evidence["guestExit"] is None and not evidence["shutdownMarker"]
                        and _s390x_early_boot_panic(raw))
    if report is not None and authority is not None:
        report["hostLifecycleVerified"] = completed
        _write_json(args.output_dir / "compose-smoke.json", report)
    _write_json(args.output_dir / "runtime-exit.json", {
        **evidence, "qemuExit": process.returncode, "timeout": False, "coldChecks": cold,
        "baseUnchanged": base_unchanged, "evidenceError": evidence_error, "publicationEligible": False,
        **({"exactQemuCustodyRecorded": custody is not None} if local_lease is not None and os.name == "nt" else {}),
        **({"cleanGuestFailure": True} if clean_local_failure else {}),
        **({"earlyBootFailure": "ppc64le-initramfs-write-error"} if initramfs_write_error else {}),
        **({"earlyBootFailure": "s390x-udev-kernel-panic"} if early_boot_panic else {}),
        **({"qemuAccelerator": freebsd_accelerator} if native_media is not None else {}),
    })
    if initramfs_write_error:
        raise RuntimeError("ppc64le kernel reported an initramfs write error before /guest-proof started")
    if early_boot_panic:
        raise _EarlyS390xBootPanic("IBM Z guest halted during early udev boot")
    if clean_local_failure:
        if custody is not None:
            custody.unlink()
        raise _CleanLocalGuestFailure(f"Local replay guest failed with exit {evidence['guestExit']} and shut down cleanly")
    if not completed:
        raise RuntimeError("Replay did not complete guest shutdown and cold overlay checks")
    if native_media is not None:
        package = _require_freebsd_native_report(report, native_media, args.target)
        assert return_disk is not None
        _read_freebsd_return(return_disk, package, args.output_dir)
        _write_json(args.output_dir / "guest-packaging.json", package)
        _write_json(args.output_dir / "package-smoke.json", {**report, "hostLifecycleVerified": True,
                                                            "publicationEligible": False,
                                                            "qemuAccelerator": freebsd_accelerator})
    elif armv7_admission:
        try:
            armv7_resource_admission.require_admission(report, source=args.source, harness=args.harness,
                                                       package=args.package, manifest=args.manifest)
        except ValueError as error:
            if custody is not None:
                custody.unlink()
            raise _CleanLocalGuestFailure(str(error)) from error
        assert report is not None
        _write_json(args.output_dir / "resource-admission.json", {**report, "hostLifecycleVerified": True})
    elif regression:
        try:
            media = _pinned_document(Input.read(regression))
            armv7_resource_admission.require_regression(report, media)
        except ValueError as error:
            if custody is not None:
                custody.unlink()
            raise _CleanLocalGuestFailure(str(error)) from error
        assert report is not None
        _write_json(args.output_dir / "resource-regression.json", {
            **report, "hostLifecycleVerified": True, "mediaReceiptSha256": regression[1],
            "serialSha256": evidence["serialSha256"], "publicationEligible": False,
        })
    elif authority is None:
        try:
            _require_package_identity(args.target, report, args.source, args.harness, args.package, args.manifest,
                                      local_single_transfer=bool(getattr(args, "local_single_transfer_receipt", None)))
            if diagnostic:
                media = _pinned_document(Input.read(diagnostic))
                if args.target == "armv7":
                    _require_local_armv7_report(report, media)
                else:
                    _require_local_signed_port_report(args.target, report, media)
        except ValueError as error:
            if not diagnostic:
                raise
            if custody is not None:
                custody.unlink()
            raise _CleanLocalGuestFailure(str(error)) from error
        if diagnostic:
            _write_json(args.output_dir / f"{args.target}-local-diagnostic.json", {
                "schema": f"emulebb.{args.target}-local-diagnostic/1", "status": "passed", "origin": "local-development",
                "publicationEligible": False, "packageSmokeExecuted": True, "mediaReceiptSha256": diagnostic[1],
                "packageOrigin": media["packageOrigin"], "packageWorkflow": media["packageWorkflow"],
                "serialSha256": evidence["serialSha256"], **identity,
            })
    if custody is not None:
        custody.unlink()


def main() -> None:
    if sys.argv[1:2] == ["intake-ppc64le-base"]:
        _intake_ppc64le_command(sys.argv[2:])
        return
    parser = argparse.ArgumentParser(description=__doc__, epilog="Use intake-ppc64le-base --help to stage the local PPC64LE base.")
    parser.add_argument("target", choices=GUESTS)
    compose_help = {
        "iso": "Pinned fixture ISO. For ARM64 Compose this is the CIDATA disc.",
        "runtime-iso": "Pinned second ARM64 Compose disc containing the runtime inputs.",
        "media-receipt": "Pinned ARM64 Compose preparation receipt binding both disc roles.",
        "authority": "Pinned ARM64 Compose Builder authority identifying the archive and source.",
        "native-media-receipt": "Pinned FreeBSD native media receipt that identifies the exact stage and boot inputs.",
    }
    for key in ("qemu", "qemu-img", "base", "kernel", "initrd", "iso", "firmware", "firmware-vars",
                "runtime-iso", "media-receipt", "authority", "native-media-receipt"):
        parser.add_argument(f"--{key}", nargs=2, metavar=("PATH", "SHA256"),
                            required=key in {"qemu", "qemu-img", "base"}, help=compose_help.get(key))
    parser.add_argument("--backing-file", nargs=2, action="append", default=[], metavar=("PATH", "SHA256"))
    for key in ("source", "harness", "package", "manifest"):
        parser.add_argument(f"--{key}")
    parser.add_argument("--work-dir", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--preflight", action="store_true", help="Verify pinned inputs only")
    scope = parser.add_mutually_exclusive_group()
    scope.add_argument("--local-single-transfer-receipt", nargs=2, metavar=("PATH", "SHA256"),
                       help="Require a verified diagnostic receipt and the selected local mechanical volume lease")
    scope.add_argument("--local-armv7-resource-admission-receipt", nargs=2, metavar=("PATH", "SHA256"),
                       help="Replay the sealed ARMv7 capability probe without executing the mixed workload")
    scope.add_argument("--local-armv7-regression-receipt", nargs=2, metavar=("PATH", "SHA256"),
                       help="Run the sealed ARMv7 30-minute mixed workload under the local disk lease")
    scope.add_argument("--local-armv7-overlap-regression-receipt", nargs=2, metavar=("PATH", "SHA256"),
                       help="Run the sealed ARMv7 mixed workload with a verified MD4/catalog publication overlap")
    scope.add_argument("--local-armv7-diagnostic-receipt", nargs=2, metavar=("PATH", "SHA256"),
                       help="Validate a sealed ARMv7 full-smoke capsule under the local physical disk lease")
    scope.add_argument("--local-riscv64-diagnostic-receipt", nargs=2, metavar=("PATH", "SHA256"),
                       help="Replay a verified Builder RISC-V64 archive locally without release admission")
    scope.add_argument("--local-i686-diagnostic-receipt", nargs=2, metavar=("PATH", "SHA256"),
                       help="Replay a verified Builder i686 archive with the signed Bookworm kernel")
    scope.add_argument("--local-ppc64le-diagnostic-receipt", nargs=2, metavar=("PATH", "SHA256"),
                       help="Replay a verified Builder POWER64LE archive with the signed pseries kernel")
    scope.add_argument("--hosted-signed-gnu-receipt", nargs=2, metavar=("PATH", "SHA256"),
                       help="Replay the i686 or POWER64LE package from this exact hosted workflow attempt")
    parser.add_argument("--freebsd-accelerator", choices=("kvm", "tcg"),
                        help="FreeBSD ARM64 native package replay accelerator (default: kvm).")
    args = parser.parse_args()
    git_sha, sha256 = r"[a-f0-9]{40}", r"[a-f0-9]{64}"
    compose = args.target == "arm64-compose"
    native = args.target in FREEBSD_NATIVE_TARGETS
    identity = (args.source, args.harness, args.package, args.manifest)
    if (compose or native) and any(value is not None for value in identity):
        parser.error("Use the pinned replay authority to identify the selected artifacts, source and Harness")
    if args.freebsd_accelerator is not None and not native:
        parser.error("The accelerator selection applies to FreeBSD native package replay")
    if native and (not sys.platform.startswith("linux") or os.uname().machine != GUESTS[args.target].qemu_arch):
        parser.error("FreeBSD native package replay requires a Linux host of the selected architecture")
    if not (compose or native) and not all(
        value and re.fullmatch(pattern, value) for value, pattern in zip(identity, (git_sha, git_sha, sha256, sha256))
    ):
        parser.error("Provide exact source and Harness commits and package and manifest SHA-256 digests")
    good = {"armv7": {"kernel", "initrd"}, "riscv64": {"kernel", "initrd", "firmware"},
            "freebsd-arm64": {"iso", "firmware", "firmware_vars"},
            **{target: {"iso", "firmware", "firmware_vars", "native_media_receipt"} for target in FREEBSD_NATIVE_TARGETS},
            "arm64-compose": {"iso", "runtime_iso", "firmware", "firmware_vars", "media_receipt", "authority"}}
    if args.local_i686_diagnostic_receipt:
        good["i686"] = {"kernel", "initrd", "firmware"}
    if args.local_ppc64le_diagnostic_receipt:
        good["ppc64le"] = {"kernel", "initrd", "firmware"}
    if args.hosted_signed_gnu_receipt:
        if args.target not in {"i686", "ppc64le"}:
            parser.error("Hosted signed GNU replay supports the i686 and POWER64LE direct boot routes")
        good[args.target] = {"kernel", "initrd", "firmware"}
    boot_keys = {key for key in ("kernel", "initrd", "iso", "firmware", "firmware_vars",
                                "runtime_iso", "media_receipt", "authority", "native_media_receipt") if getattr(args, key)}
    if boot_keys != good.get(args.target, {"iso"}):
        parser.error(f"Select these boot inputs for {args.target}: {', '.join(sorted(good.get(args.target, {'iso'})))}")
    args.work_dir = args.work_dir.resolve()
    args.output_dir = args.output_dir.resolve()
    workspace = get_required_emule_workspace_root().resolve(strict=True)
    output = get_workspace_output_root().resolve(strict=True)
    if (args.work_dir.is_relative_to(workspace) or not args.output_dir.is_relative_to(output)
            or any(path.exists() or not path.parent.is_dir() for path in (args.work_dir, args.output_dir))
            or args.work_dir.is_relative_to(args.output_dir) or args.output_dir.is_relative_to(args.work_dir)):
        parser.error("Use distinct fresh directories outside sources, with reports under the workspace output root")
    volume = None
    if args.hosted_signed_gnu_receipt:
        try:
            _admit_hosted_direct_media(args, output)
        except (OSError, ValueError) as error:
            parser.error(str(error))
    if (args.local_single_transfer_receipt or args.local_armv7_resource_admission_receipt
            or args.local_armv7_regression_receipt
            or args.local_armv7_overlap_regression_receipt
            or args.local_armv7_diagnostic_receipt or args.local_riscv64_diagnostic_receipt
            or args.local_i686_diagnostic_receipt or args.local_ppc64le_diagnostic_receipt):
        try:
            volume = _local_replay_volume(args, workspace, output)
        except (OSError, ValueError) as error:
            parser.error(str(error))
    mutation_started = False
    clean_failure = None

    def mark_mutation() -> None:
        nonlocal mutation_started
        mutation_started = True

    with ExitStack() as owned:
        local_lease = owned.enter_context(mechanical_volume_lease(volume, read_only=args.preflight)) if volume else None
        try:
            documents = {"media_receipt", "authority"} if compose else {"native_media_receipt"} if native else set()
            pins = {key: Input.read(getattr(args, key)) for key in ("qemu", "qemu_img", "base", *sorted(boot_keys - documents))}
            for key in documents:
                path, digest = getattr(args, key)
                pins[key] = Input(Path(path).resolve(strict=True), digest)
            authority = _compose_authority(pins) if compose else None
            native_media = _freebsd_native_media(pins, args.target) if native else None
            backing = [Input.read(pair) for pair in args.backing_file]
            _confirmed_tools(pins["qemu"], pins["qemu_img"], GUESTS[args.target])
            _run(args, pins, backing, authority, native_media=native_media,
                 freebsd_accelerator=args.freebsd_accelerator or "kvm", before_mutation=mark_mutation,
                 local_lease=local_lease)
        except _CleanLocalGuestFailure as error:
            clean_failure = error
        except BaseException as error:
            # WHY: Admission held the same atomic lease but created no guest or scratch to recover.
            if volume is None or mutation_started:
                raise
            clean_failure = error
    if clean_failure is not None:
        raise clean_failure


if __name__ == "__main__":
    main()
