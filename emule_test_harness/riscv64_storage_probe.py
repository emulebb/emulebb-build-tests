"""Prove signed Debian RISC-V64 boot and virtio storage on a leased local disk."""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import re
import subprocess

from .armv7_userspace_boot import _assemble, _extract_storage_modules
from .mechanical_guest_volume import local_media_volume, mechanical_volume_lease
from .paths import get_required_emule_workspace_root, get_workspace_output_root
from .portable_guest_receipt import MAX_CONSOLE_BYTES, read_serial_evidence
from .portable_guest_replay import (
    GUESTS, Input, _checked_chain, _cold_check, _confirmed_tools, _pinned_document, _qemu_command,
    _readonly_image, _require_idle_windows_qemu, _write_json,
)
from .rust_local_ed2k import file_sha256


_RELEASE = "6.12.117+deb13-riscv64"
_MODULES = (
    ("virtio_mmio", "drivers/virtio"),
    ("virtio_blk", "drivers/block"),
    ("crc32c_generic", "crypto"),
    ("crc16", "lib"),
    ("mbcache", "fs"),
    ("jbd2", "fs/jbd2"),
    ("ext4", "fs/ext4"),
)
_GUEST_INIT = Path(__file__).resolve().parents[1] / "scripts" / "riscv64-storage-boot-init.sh"


def _package(receipt: Input, row: object, expected: str) -> Input:
    if (not isinstance(row, dict) or row.get("localFile") != expected or row.get("architecture") != "riscv64"
            or not isinstance(row.get("sha256"), str)):
        raise ValueError(f"Unexpected RISC-V64 input: {expected}")
    path = receipt.path.parent / expected
    if path.resolve(strict=True) != path or path.stat().st_size != row.get("bytes"):
        raise ValueError(f"Staged RISC-V64 input differs from its receipt: {expected}")
    return Input.read([str(path), row["sha256"]])


def _storage_inputs(boot: Input, storage: Input, busybox: Input, kernel: Input, firmware: Input) -> tuple[Input, Input]:
    media, modules, shell = map(_pinned_document, (boot, storage, busybox))
    for index, (record, schema) in enumerate(zip((media, modules, shell), (
        "media-preflight", "storage-kernel", "static-busybox",
    ), strict=True)):
        if (record.get("schema") != f"emulebb.riscv64.{schema}/1" or record.get("status") != "passed"
                or record.get("origin") != ("local-development" if index else "github-actions")
                or record.get("runtimeExecuted") is not False or record.get("publicationEligible") is not False
                or any(not media.get(key) or record.get(key) != media[key] for key in (
                    "snapshot", "signer", "inReleaseSha256", "packageIndexSha256", "archiveKeyringSha256",
                ))):
            raise ValueError(f"Select matching signed Debian RISC-V64 receipts: {schema}")
    if (modules.get("scope") != "signed-storage-kernel" or shell.get("scope") != "signed-static-busybox-storage-input"
            or modules.get("kernelRelease") != _RELEASE
            or any(item.get("kernelSha256") != kernel.digest or item.get("kernelBytes") != kernel.path.stat().st_size
                   for item in (media, modules))
            or modules.get("installerChecksumsSha256") != media.get("installerChecksumsSha256")
            or shell.get("expectedStorageKernelSha256") != kernel.digest or media.get("firmwareSha256") != firmware.digest):
        raise ValueError("The RISC-V64 receipts do not identify the supplied kernel and firmware")
    kernel_deb = _package(storage, modules.get("kernelPackage"), f"debs/linux-image-{_RELEASE}_6.12.117-1_riscv64.deb")
    shell_deb = _package(busybox, shell.get("busyboxPackage"), "busybox-static_1.37.0-6+b9_riscv64.deb")
    return kernel_deb, shell_deb


def _serial_proof(console: Path) -> dict:
    with console.open("rb") as stream:
        raw = stream.read(MAX_CONSOLE_BYTES + 1)
    lifecycle = read_serial_evidence("riscv64", raw)
    markers = re.findall(rb"^EMULEBB_RISCV64_STORAGE ([^\r\n]*)\r?$", raw, re.M)
    if (lifecycle["guestExit"] != 0 or not lifecycle["shutdownMarker"]
            or markers != [f"riscv64 {_RELEASE} ext4 lo".encode("ascii")]):
        raise RuntimeError("RISC-V64 guest did not prove a persistent ext4 remount and clean shutdown")
    return {"serialSha256": lifecycle["serialSha256"], "guestShutdown": True, "guestExit": 0,
            "guestMachine": "riscv64", "kernelRelease": _RELEASE, "filesystem": "ext4",
            "interfaces": ["lo"], "persistedAcrossRemount": True}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("boot", "storage", "busybox", "kernel", "firmware", "base", "qemu", "qemu-img"):
        parser.add_argument(f"--{key}", nargs=2, required=True, metavar=("PATH", "SHA256"))
    parser.add_argument("--work-dir", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args()
    work, output = args.work_dir.resolve(), args.output_dir.resolve()
    workspace = get_required_emule_workspace_root().resolve(strict=True)
    managed = get_workspace_output_root().resolve(strict=True)
    media_keys = ("kernel", "firmware", "base")
    report_keys = ("boot", "storage", "busybox", "qemu", "qemu_img")
    volume = local_media_volume(work, workspace, managed, [Path(getattr(args, key)[0]) for key in (*media_keys, *report_keys)])
    if (os.environ.get("GITHUB_ACTIONS") == "true" or not output.is_relative_to(managed)
            or any(path.exists() or not path.parent.is_dir() for path in (work, output))
            or work.is_relative_to(output) or output.is_relative_to(work)
            or any(not Path(getattr(args, key)[0]).resolve().is_relative_to(volume) for key in media_keys)
            or any(not Path(getattr(args, key)[0]).resolve().is_relative_to(managed) for key in report_keys)):
        parser.error("Use fresh local directories, same-volume boot media, and managed receipts and tools")

    pins = {key: Input.read(getattr(args, key)) for key in report_keys}
    image = pins["qemu_img"].path
    _confirmed_tools(pins["qemu"], pins["qemu_img"], GUESTS["riscv64"])
    admission_error = None
    with mechanical_volume_lease(volume):
        try:
            pins.update({key: Input.read(getattr(args, key)) for key in media_keys})
            kernel_deb, shell_deb = _storage_inputs(*(pins[key] for key in ("boot", "storage", "busybox", "kernel", "firmware")))
            modules = _extract_storage_modules(kernel_deb.path, _RELEASE, _MODULES,
                                               elf_class=2, machine=243, max_bytes=8 * 1024 * 1024)
            base = pins["base"]
            if not _readonly_image(base.path):
                raise ValueError("The RISC-V64 base image must be read-only")
            _checked_chain(image, [base], [base.path])
            _require_idle_windows_qemu()
            work.mkdir()
            output.mkdir()
            initrd = work / "storage.cpio"
            _assemble(initrd, [(shell_deb.path, shell_deb.digest, shell_deb.path.stat().st_size)],
                      _GUEST_INIT.read_bytes().replace(b"\r\n", b"\n"), modules)
        except Exception as error:
            # No guest has started. Release the disk before reporting admission failure.
            admission_error = error
        else:
            pins["initrd"] = Input(initrd, file_sha256(initrd))
            overlay, console = work / "storage.qcow2", output / "guest-console.log"
            with (output / "qemu.log").open("xb") as log:
                subprocess.run([str(image), "create", "-q", "-f", "qcow2", "-F", "qcow2", "-b", str(base.path), str(overlay)],
                               check=True, stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT, timeout=90)
                subprocess.run(_qemu_command("riscv64", pins, overlay, console), check=True, stdin=subprocess.DEVNULL,
                               stdout=log, stderr=subprocess.STDOUT)
            cold = _cold_check(image, overlay)
            if cold.get("commandExit") != 0 or cold.get("check-errors") != 0:
                raise RuntimeError("RISC-V64 storage overlay failed its cold check")
            for key in (*media_keys, "initrd"):
                pins[key].verify()
            try:
                proof = _serial_proof(console)
            except (RuntimeError, ValueError) as error:
                admission_error = error
            else:
                _write_json(output / "riscv64-storage-boot.json", {
                    "schema": "emulebb.riscv64.storage-boot/1", "status": "passed", "scope": "local-storage-boot",
                    "runtimeExecuted": True, "packageSmokeExecuted": False, "publicationEligible": False,
                    "inputsSha256": {key: pin.digest for key, pin in pins.items()}, "coldCheck": cold,
                    "storageModules": list(modules), **proof,
                })
    if admission_error is not None:
        raise admission_error


if __name__ == "__main__":
    main()
