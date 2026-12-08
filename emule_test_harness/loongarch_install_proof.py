"""Verify offline LoongArch installer and first-boot serial evidence."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re

from .paths import get_workspace_output_root
from .portable_guest_receipt import MAX_CONSOLE_BYTES, SYSTEMD_PREFIX, _clean_console, _object, read_serial_evidence
from .portable_guest_replay import Input


MAX_EXIT_BYTES = 64 * 1024
UEFI_CONSOLE_CODES = re.compile(rb"\x1b(?:P[^\x1b\r\n]*\x1b\\|[78])")
UEFI_DISK_BOOT = re.compile(
    rb'^BdsDxe: starting Boot[0-9a-f]{4} "[^"\r\n]+" from HD\([0-9]+,GPT,[0-9a-f-]+,0x[0-9a-f]+,0x[0-9a-f]+\)'
    rb'/\\EFI\\(?:debian\\grubloongarch64\.efi|boot\\bootloongarch64\.efi)\r?$', re.I | re.M,
)
INSTALLED_MARKERS = re.compile(rb"^EMULEBB_LOONG64_INSTALLED_(BEGIN|END)\r?$", re.M)
INSTALLED_BLOCK = re.compile(
    rb"^EMULEBB_LOONG64_INSTALLED_BEGIN\r?\n"
    rb"loongarch64\r?\n"
    rb"loong64\r?\n"
    rb"(glibc [0-9]+\.[0-9]+(?:\.[0-9]+)?)\r?\n"
    rb"(/dev/vda[1-9][0-9]* ext4)\r?\n"
    rb"EMULEBB_LOONG64_INSTALLED_END\r?$", re.M,
)


def _phase(console: bytes, exit_record: bytes, stage: str) -> tuple[bytes, dict]:
    # The retained UEFI console leaves DCS queries and cursor-save/restore
    # escapes immediately before some systemd and power-off lines.
    clean = UEFI_CONSOLE_CODES.sub(b"", _clean_console(console))
    evidence = read_serial_evidence("loong64", clean)
    process = _object(exit_record)
    digest = hashlib.sha256(console).hexdigest()
    if (process.get("serialSha256") != digest or type(process.get("qemuExit")) is not int
            or process["qemuExit"] != 0 or process.get("monitorStop") is not False
            or process.get("guestPowerDown") is not True or not evidence["shutdownMarker"]):
        raise ValueError(f"LoongArch {stage} log lacks a matching clean QEMU exit and guest power-off")
    evidence["serialSha256"] = digest
    return re.sub(rb"^" + SYSTEMD_PREFIX, b"", clean, flags=re.M), evidence


def prove_installed_guest(install_serial: bytes, install_exit: bytes, boot_serial: bytes, boot_exit: bytes) -> dict:
    """Build the proof consumed by the retained LoongArch replay launcher."""
    installer, install = _phase(install_serial, install_exit, "installer")
    if (b"Finishing the installation" not in installer or INSTALLED_MARKERS.search(installer)
            or install["guestExit"] is not None or install["guestReport"] is not None):
        raise ValueError("LoongArch serial log lacks a distinct completed installer phase")
    console, boot = _phase(boot_serial, boot_exit, "first boot")
    block = INSTALLED_BLOCK.search(console)
    if (INSTALLED_MARKERS.findall(console) != [b"BEGIN", b"END"] or block is None
            or boot["guestExit"] != 0 or boot["guestReport"] is not None):
        raise ValueError("LoongArch first boot lacks one exact native LoongArch GNU/ext4 proof")
    # WHY: The native markers can also be printed by a manually supplied
    # kernel. Require firmware to select the installed disk before them.
    disk_boot = UEFI_DISK_BOOT.search(console)
    if (disk_boot is None or disk_boot.end() > block.start()
            or b"QemuLoadKernelImage: command line:" in console or b"Finishing the installation" in console):
        raise ValueError("LoongArch first boot lacks a UEFI boot from the installed GPT disk")
    return {
        "status": "installed-os-serial-proof",
        "machine": "loongarch64",
        "dpkgArchitecture": "loong64",
        "glibc": block[1].decode("ascii"),
        "rootFilesystem": block[2].decode("ascii"),
        "bootSource": "uefi-gpt-disk",
        "serialSha256": boot["serialSha256"],
        "installerSerialSha256": install["serialSha256"],
        "installerExitSha256": hashlib.sha256(install_exit).hexdigest(),
        "firstBootExitSha256": hashlib.sha256(boot_exit).hexdigest(),
        "guestPowerDown": True,
        "qemuExit": 0,
        "packageExecuted": False,
        "publicationEligible": False,
    }


def _pinned_bytes(fields: list[str], limit: int) -> bytes:
    pin = Input.read(fields)
    with pin.path.open("rb") as stream:
        raw = stream.read(limit + 1)
    if not 0 < len(raw) <= limit or hashlib.sha256(raw).hexdigest() != pin.digest:
        raise ValueError(f"LoongArch evidence differs from its pin or exceeds its size limit: {pin.path.name}")
    return raw


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    for flag in ("install-serial", "install-exit", "first-boot-serial", "first-boot-exit"):
        parser.add_argument(f"--{flag}", nargs=2, metavar=("PATH", "SHA256"), required=True)
    parser.add_argument("--receipt", type=Path, required=True)
    args = parser.parse_args()
    output = get_workspace_output_root().resolve(strict=True)
    receipt = args.receipt.resolve()
    if not receipt.is_relative_to(output) or receipt.exists() or not receipt.parent.is_dir():
        parser.error("Select a fresh receipt under the workspace output root")
    try:
        report = prove_installed_guest(
            _pinned_bytes(args.install_serial, MAX_CONSOLE_BYTES), _pinned_bytes(args.install_exit, MAX_EXIT_BYTES),
            _pinned_bytes(args.first_boot_serial, MAX_CONSOLE_BYTES), _pinned_bytes(args.first_boot_exit, MAX_EXIT_BYTES),
        )
    except (OSError, ValueError) as error:
        parser.error(str(error))
    with receipt.open("x", encoding="utf-8", newline="\n") as stream:
        json.dump(report, stream, indent=2, sort_keys=True)
        stream.write("\n")
    print(receipt)
