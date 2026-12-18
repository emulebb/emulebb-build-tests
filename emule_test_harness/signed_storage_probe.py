"""Prove signed Debian GNU port boot and virtio storage on a leased local disk."""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import hashlib
import os
from pathlib import Path
import re
import shutil
import subprocess

from .armv7_userspace_boot import _assemble, _extract_storage_modules
from .mechanical_guest_volume import local_media_volume, mechanical_volume_lease
from .paths import get_required_emule_workspace_root, get_workspace_output_root
from .portable_guest_receipt import MAX_CONSOLE_BYTES, read_serial_evidence
from .portable_guest_replay import (
    GUESTS, Input, _checked_chain, _cold_check, _confirmed_tools, _disk, _pinned_document, _qemu_command,
    _readonly_image, _require_idle_windows_qemu, _write_json,
)
from .rust_local_ed2k import file_sha256


_FILESYSTEM_MODULES = (
    ("virtio_blk", "drivers/block"),
    ("crc32c_generic", "crypto"),
    ("crc16", "lib"),
    ("mbcache", "fs"),
    ("jbd2", "fs/jbd2"),
    ("ext4", "fs/ext4"),
)
_GUEST_INIT = Path(__file__).resolve().parents[1] / "scripts" / "signed-storage-boot-init.sh"


@dataclass(frozen=True)
class Port:
    architecture: str
    machine: str
    release: str
    elf_machine: int
    modules: tuple[tuple[str, str], ...]


_PORTS = {
    "riscv64": Port("riscv64", "riscv64", "6.12.117+deb13-riscv64", 243,
                    (("virtio_mmio", "drivers/virtio"), *_FILESYSTEM_MODULES)),
    "ppc64le": Port("ppc64el", "ppc64le", "6.12.117+deb13-powerpc64le", 21, _FILESYSTEM_MODULES),
    "i686": Port("i386", "i686", "6.1.0-50-686-pae", 3, (
        ("virtio", "drivers/virtio"), ("virtio_ring", "drivers/virtio"),
        ("virtio_pci_modern_dev", "drivers/virtio"), ("virtio_pci_legacy_dev", "drivers/virtio"),
        ("virtio_pci", "drivers/virtio"), *_FILESYSTEM_MODULES,
    )),
}


def _package(receipt: Input, row: object, expected: str, port: Port) -> Input:
    if (not isinstance(row, dict) or row.get("localFile") != expected or row.get("architecture") != port.architecture
            or not isinstance(row.get("sha256"), str)):
        raise ValueError(f"Unexpected {port.architecture} input: {expected}")
    path = receipt.path.parent / expected
    if path.resolve(strict=True) != path or path.stat().st_size != row.get("bytes"):
        raise ValueError(f"Staged {port.architecture} input differs from its receipt: {expected}")
    return Input.read([str(path), row["sha256"]])


def _i686_storage_inputs(pins: dict[str, Input], workflow: dict[str, str] | None = None) -> tuple[Input, Input, dict[str, bytes]]:
    storage = pins["storage"]
    port = _PORTS["i686"]
    receipt = _pinned_document(storage)
    kernel = pins["kernel"]
    expected = {
        "schema": "emulebb.i686.signed-storage-inputs/1", "scope": "signed-bookworm-storage-and-static-busybox-inputs",
        "origin": "github-actions" if workflow else "local-development", "workflow": workflow,
        "status": "passed", "guestArchitecture": "i386", "kernelRelease": port.release,
        "runtimeExecuted": False, "guestExecuted": False, "packageSmokeExecuted": False, "publicationEligible": False,
    }
    if (any(receipt.get(key) != value for key, value in expected.items())
            or receipt.get("kernel", {}).get("sha256") != kernel.digest
            or receipt.get("kernel", {}).get("bytes") != kernel.path.stat().st_size
            or pins["firmware"].path.name.lower() != "bios-256k.bin"):
        raise ValueError("Select the verified i686 signed storage receipt and pinned SeaBIOS")
    deb = _package(storage, receipt.get("kernelPackage"), f"debs/linux-image-{port.release}_6.1.176-1_i386.deb", port)
    shell = _package(storage, receipt.get("busyboxPackage"), "debs/busybox-static_1.35.0-4+deb12u1+b1_i386.deb", port)
    modules = _extract_storage_modules(deb.path, port.release, port.modules, elf_class=1, machine=port.elf_machine,
                                       max_bytes=2 * 1024 * 1024, module_root="lib/modules", compressed=False)
    rows = receipt.get("storageModuleOrder")
    if not isinstance(rows, list) or [row.get("name") for row in rows] != list(modules):
        raise ValueError("The i686 module order differs from the signed stage")
    for row in rows:
        raw = modules[row["name"]]
        if row.get("bytes") != len(raw) or row.get("sha256") != hashlib.sha256(raw).hexdigest():
            raise ValueError(f"The signed i686 module differs from its receipt: {row['name']}")
    return deb, shell, modules


def _storage_inputs(target: str, pins: dict[str, Input]) -> tuple[Input, Input]:
    port = _PORTS[target]
    storage, busybox, kernel, firmware = (pins[key] for key in ("storage", "busybox", "kernel", "firmware"))
    modules, shell = map(_pinned_document, (storage, busybox))
    authority = [("storage-kernel", "local-development", modules), ("static-busybox", "local-development", shell)]
    if target == "riscv64":
        media = _pinned_document(pins["boot"])
        authority.append(("media-preflight", "github-actions", media))
        if (media.get("kernelSha256") != kernel.digest or media.get("kernelBytes") != kernel.path.stat().st_size
                or modules.get("installerChecksumsSha256") != media.get("installerChecksumsSha256")
                or shell.get("expectedStorageKernelSha256") != kernel.digest or media.get("firmwareSha256") != firmware.digest
                or shell.get("scope") != "signed-static-busybox-storage-input"):
            raise ValueError("The RISC-V64 receipts do not identify the supplied kernel and firmware")
        shell_package = shell.get("busyboxPackage")
    else:
        if (shell.get("scope") != "signed-static-busybox" or shell.get("storageKernelReceiptSha256") != storage.digest
                or firmware.path.name.lower() != "slof.bin"):
            raise ValueError("Select the matching signed PPC64EL BusyBox and pinned SLOF firmware")
        shell_package = shell.get("package")
    for schema, origin, record in authority:
        if (record.get("schema") != f"emulebb.{target}.{schema}/1" or record.get("status") != "passed"
                or record.get("origin") != origin
                or (schema != "media-preflight" and record.get("guestArchitecture") != port.architecture)
                or record.get("runtimeExecuted") is not False or record.get("publicationEligible") is not False
                or any(not modules.get(key) or record.get(key) != modules[key] for key in (
                    "snapshot", "signer", "inReleaseSha256", "packageIndexSha256", "archiveKeyringSha256",
                ))):
            raise ValueError(f"Select matching signed Debian {target} receipts: {schema}")
    if (modules.get("scope") != "signed-storage-kernel" or modules.get("kernelRelease") != port.release
            or modules.get("kernelSha256") != kernel.digest or modules.get("kernelBytes") != kernel.path.stat().st_size):
        raise ValueError(f"The {target} storage receipt does not identify the supplied kernel")
    kernel_name = f"debs/linux-image-{port.release}_6.12.117-1_{port.architecture}.deb"
    kernel_deb = _package(storage, modules.get("kernelPackage"), kernel_name, port)
    shell_deb = _package(busybox, shell_package, f"busybox-static_1.37.0-6+b9_{port.architecture}.deb", port)
    return kernel_deb, shell_deb


def _serial_proof(target: str, console: Path) -> dict:
    port = _PORTS[target]
    with console.open("rb") as stream:
        raw = stream.read(MAX_CONSOLE_BYTES + 1)
    lifecycle = read_serial_evidence(target, raw)
    markers = re.findall(rb"^EMULEBB_" + target.upper().encode("ascii") + rb"_STORAGE ([^\r\n]*)\r?$", raw, re.M)
    if (lifecycle["guestExit"] != 0 or not lifecycle["shutdownMarker"]
            or markers != [f"{port.machine} {port.release} ext4 lo".encode("ascii")]):
        raise RuntimeError(f"{target} guest did not prove a persistent ext4 remount and clean shutdown")
    return {"serialSha256": lifecycle["serialSha256"], "guestShutdown": True, "guestExit": 0,
            "guestMachine": port.machine, "kernelRelease": port.release, "filesystem": "ext4",
            "interfaces": ["lo"], "persistedAcrossRemount": True}


def _storage_command(target: str, pins: dict[str, Input], overlay: Path, console: Path) -> list[str]:
    if target == "riscv64":
        return _qemu_command(target, pins, overlay, console)
    guest = GUESTS[target]
    console_device = "hvc0" if target == "ppc64le" else "ttyS0"
    return [
        str(pins["qemu"].path), "-machine", guest.machine, "-cpu", guest.cpu, "-accel", "tcg,thread=multi",
        "-smp", "2", "-m", str(guest.memory), "-display", "none", "-monitor", "none", "-serial", f"file:{console}",
        "-no-reboot", "-nic", "none", "-bios", str(pins["firmware"].path), "-kernel", str(pins["kernel"].path),
        "-initrd", str(pins["initrd"].path), "-append", f"console={console_device} rdinit=/guest-proof panic=-1",
        *_disk(overlay, "guest", guest.bus, boot=False),
    ]


class _StorageWitnessRejected(RuntimeError):
    """The guest exited and the cold storage checks passed."""


def _storage_initrd(target: str, initrd: Path, shell: Input, modules: dict[str, bytes]) -> Input:
    init = _GUEST_INIT.read_bytes().replace(b"\r\n", b"\n")
    if target == "i686":
        init = init.replace(b"#!/usr/bin/busybox sh\n", b"#!/bin/busybox sh\n", 1)
    _assemble(initrd, [(shell.path, shell.digest, shell.path.stat().st_size)], init, modules)
    return Input(initrd, file_sha256(initrd))


def _run_storage_probe(target: str, pins: dict[str, Input], work: Path, output: Path) -> dict:
    image, base = pins["qemu_img"].path, pins["base"]
    overlay, console = work / "storage.qcow2", output / "guest-console.log"
    with (output / "qemu.log").open("xb") as log:
        subprocess.run([str(image), "create", "-q", "-f", "qcow2", "-F", "qcow2", "-b", str(base.path), str(overlay)],
                       check=True, stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT, timeout=90)
        subprocess.run(_storage_command(target, pins, overlay, console), check=True, stdin=subprocess.DEVNULL,
                       stdout=log, stderr=subprocess.STDOUT)
    cold = _cold_check(image, overlay)
    if cold.get("commandExit") != 0 or cold.get("check-errors") != 0:
        raise RuntimeError(f"{target} storage overlay failed its cold check")
    for key in ("kernel", "firmware", "base", "initrd"):
        pins[key].verify()
    try:
        proof = _serial_proof(target, console)
    except (RuntimeError, ValueError) as error:
        raise _StorageWitnessRejected(str(error)) from error
    return {"coldCheck": cold, **proof}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("target", choices=_PORTS)
    for key in ("boot", "storage", "busybox", "kernel", "firmware", "base", "qemu", "qemu-img"):
        parser.add_argument(f"--{key}", nargs=2, required=key not in {"boot", "busybox"}, metavar=("PATH", "SHA256"))
    parser.add_argument("--work-dir", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args()
    work, output = args.work_dir.resolve(), args.output_dir.resolve()
    workspace = get_required_emule_workspace_root().resolve(strict=True)
    managed = get_workspace_output_root().resolve(strict=True)
    target = args.target
    if bool(args.boot) != (target == "riscv64"):
        parser.error("The hosted signed boot receipt applies to RISC-V64")
    if bool(args.busybox) != (target != "i686"):
        parser.error("The i686 storage receipt already includes its signed BusyBox")
    report_keys = ("storage", "qemu", "qemu_img")
    if args.busybox:
        report_keys += ("busybox",)
    if target == "riscv64":
        media_keys = ("base", "kernel", "firmware")
        report_keys += ("boot",)
    else:
        media_keys = ("base",)
        report_keys += ("kernel", "firmware")
    volume = local_media_volume(work, workspace, managed, [Path(getattr(args, key)[0]) for key in (*media_keys, *report_keys)])
    if (os.environ.get("GITHUB_ACTIONS") == "true" or not output.is_relative_to(managed)
            or any(path.exists() or not path.parent.is_dir() for path in (work, output))
            or work.is_relative_to(output) or output.is_relative_to(work)
            or any(not Path(getattr(args, key)[0]).resolve().is_relative_to(volume) for key in media_keys)
            or any(not Path(getattr(args, key)[0]).resolve().is_relative_to(managed) for key in report_keys)):
        parser.error("Use fresh local directories, same-volume boot media, and managed receipts and tools")

    pins = {key: Input.read(getattr(args, key)) for key in report_keys}
    image = pins["qemu_img"].path
    _confirmed_tools(pins["qemu"], pins["qemu_img"], GUESTS[target])
    admission_error = None
    with mechanical_volume_lease(volume):
        try:
            pins.update({key: Input.read(getattr(args, key)) for key in media_keys})
            if target == "i686":
                kernel_deb, shell_deb, modules = _i686_storage_inputs(pins)
            else:
                kernel_deb, shell_deb = _storage_inputs(target, pins)
                port = _PORTS[target]
                modules = _extract_storage_modules(kernel_deb.path, port.release, port.modules,
                                                   elf_class=2, machine=port.elf_machine, max_bytes=8 * 1024 * 1024)
            base = pins["base"]
            if not _readonly_image(base.path):
                raise ValueError("The guest base image must be read-only")
            _checked_chain(image, [base], [base.path])
            _require_idle_windows_qemu()
            work.mkdir()
            output.mkdir()
            if target != "riscv64":
                for key in ("kernel", "firmware"):
                    source = pins[key]
                    path = work / source.path.name
                    with source.path.open("rb") as src, path.open("xb") as dest:
                        shutil.copyfileobj(src, dest)
                    pins[key] = Input.read([str(path), source.digest])
            pins["initrd"] = _storage_initrd(target, work / "storage.cpio", shell_deb, modules)
        except Exception as error:
            # No guest has started. Release the disk before reporting admission failure.
            admission_error = error
        else:
            try:
                proof = _run_storage_probe(target, pins, work, output)
            except _StorageWitnessRejected as error:
                admission_error = error
            else:
                _write_json(output / f"{target}-storage-boot.json", {
                    "schema": f"emulebb.{target}.storage-boot/1", "status": "passed", "scope": "local-storage-boot",
                    "runtimeExecuted": True, "packageSmokeExecuted": False, "publicationEligible": False,
                    "inputsSha256": {key: pin.digest for key, pin in pins.items()},
                    "kernelPackageSha256": kernel_deb.digest, "busyboxPackageSha256": shell_deb.digest,
                    "storageModules": list(modules), **proof,
                })
    if admission_error is not None:
        raise admission_error


if __name__ == "__main__":
    main()
