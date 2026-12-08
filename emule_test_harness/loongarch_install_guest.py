"""Build and prove an offline Debian LoongArch fixture on pinned Linux x64 QEMU."""

from __future__ import annotations

import argparse
from contextlib import suppress
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import time

from .loongarch_guest_smoke import _disk_check, _require_qemu_slot, _write_receipt
from .loongarch_host_tools import verify_host_tools
from .loongarch_install_proof import UEFI_CONSOLE_CODES, _phase, prove_installed_guest
from .loongarch_installer_media import INITRD, INPUTS, INSTALLER, KERNEL, KERNEL_APPEND, SIGNER
from .paths import exclusive_file_lock, get_required_emule_workspace_root, get_workspace_output_root
from .portable_guest_receipt import MAX_CONSOLE_BYTES, _clean_console, read_serial_evidence
from .portable_guest_replay import Input, _checked_chain, _pinned_document, _qemu_path
from .rust_local_ed2k import file_sha256


INSTALLER_TIMEOUT = 4800
FIRST_BOOT_TIMEOUT = 700
DISK_BYTES = 6 * 1024**3


def _admit_media(directory: Path, iso: Path, receipt: Input) -> dict[str, Input]:
    media = _pinned_document(receipt)
    if (
        media.get("schema") != "emulebb.rust.loongarch-installer-media/1"
        or media.get("status") != "verified-offline-installer-media"
        or media.get("installerFilename") != INSTALLER
        or media.get("signer") != SIGNER
        or media.get("configurationFiles") != {name: digest for name, (_mode, digest) in INPUTS.items()}
        or media.get("kernelAppend") != KERNEL_APPEND
        or media.get("targetDisk") != "/dev/vda"
        or media.get("mediaNetwork") != "none"
        or media.get("runtimeExecuted") is not False
        or media.get("publicationEligible") is not False
    ):
        raise ValueError("Select verified offline LoongArch installer media")
    for name in ("installerSha256", "signedManifestSha256", "signatureSha256", "keyringSha256",
                 "originalInitrdSha256", "configurationSha256"):
        digest = media.get(name)
        if not isinstance(digest, str) or re.fullmatch(r"[a-f0-9]{64}", digest) is None:
            raise ValueError(f"Missing or invalid LoongArch installer receipt SHA-256: {name}")
    pins = {"iso": Input.read([str(iso), media["installerSha256"]])}
    for role, filename in (("kernel", KERNEL), ("initrd", INITRD)):
        pin = media.get(role)
        path = directory / filename
        if (not isinstance(pin, dict) or pin.get("file") != filename
                or not isinstance(pin.get("sha256"), str) or path.is_symlink()):
            raise ValueError(f"Missing fixed LoongArch installer staging path: {filename}")
        pins[role] = Input.read([str(path), pin["sha256"]])
    return pins


def _command(tools: dict[str, Path], disk: Path, nvram: Path, serial: Path,
             media: dict[str, Input] | None = None) -> list[str]:
    command = [
        str(tools["qemu"]), "-machine", "virt", "-cpu", "la464", "-accel", "tcg,thread=multi",
        "-smp", "2", "-m", "1536" if media is not None else "1024", "-display", "none",
        "-monitor", "stdio", "-serial", f"file:{serial}", "-nic", "none", "-no-reboot",
        "-drive", f"if=pflash,format=raw,unit=0,readonly=on,file={_qemu_path(tools['firmware'])}",
        "-drive", f"if=pflash,format=raw,unit=1,file={_qemu_path(nvram)}",
        "-drive", f"file={_qemu_path(disk)},if=none,format=qcow2,id=guest",
        "-device", "virtio-blk-pci,drive=guest,bootindex=1",
    ]
    if media is not None:
        command.extend([
            "-kernel", str(media["kernel"].path), "-initrd", str(media["initrd"].path),
            "-append", KERNEL_APPEND,
            "-drive", f"file={_qemu_path(media['iso'].path)},if=none,format=raw,media=cdrom,id=installer,readonly=on",
            "-device", "virtio-scsi-pci,id=instscsi", "-device", "scsi-cd,drive=installer,bus=instscsi.0",
        ])
    return command


def _boot(phase: str, timeout: int, tools: dict[str, Path], disk: Path, nvram: Path, output: Path,
          media: dict[str, Input] | None = None) -> tuple[bytes, bytes]:
    serial = output / f"{phase}-serial.log"
    command = _command(tools, disk, nvram, serial, media)
    started = time.monotonic()
    timed_out = False
    with (output / f"{phase}-qemu.log").open("xb") as log, subprocess.Popen(
        command, stdin=subprocess.PIPE, stdout=log, stderr=subprocess.STDOUT,
    ) as guest:
        try:
            _write_receipt(output / f"{phase}-process.json", {
                "pid": guest.pid, "phase": phase, "network": "none", "machine": "virt", "cpu": "la464",
                "deadlineSeconds": timeout,
            })
            print(f"LoongArch {phase} guest PID {guest.pid}", flush=True)
            try:
                guest.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                timed_out = True
                with suppress(BrokenPipeError, subprocess.TimeoutExpired):
                    guest.communicate(b"quit\n", timeout=15)
        finally:
            if guest.poll() is None:
                guest.kill()
                guest.wait(timeout=15)

    console = b""
    if serial.exists():
        with serial.open("rb") as stream:
            console = stream.read(MAX_CONSOLE_BYTES + 1)
    evidence = {
        "qemuExit": guest.returncode, "monitorStop": timed_out,
        "serialSha256": None, "guestPowerDown": False,
        "elapsedSeconds": round(time.monotonic() - started, 1),
    }
    exit_path = output / f"{phase}-exit.json"
    try:
        if len(console) <= MAX_CONSOLE_BYTES:
            evidence["serialSha256"] = hashlib.sha256(console).hexdigest()
            clean = UEFI_CONSOLE_CODES.sub(b"", _clean_console(console))
            evidence["guestPowerDown"] = read_serial_evidence("loong64", clean)["shutdownMarker"]
    finally:
        _write_receipt(exit_path, evidence)
    return console, exit_path.read_bytes()


def _run(args: argparse.Namespace, media: dict[str, Input], receipt: Input, host: dict) -> None:
    tools = {name: Path(tool["path"]) for name, tool in host["tools"].items()}
    image = tools["qemu_img"]
    args.work_dir.mkdir()
    args.output_dir.mkdir()
    disk = args.work_dir / "guest.qcow2"
    nvram = args.work_dir / "vars.fd"
    _write_receipt(args.output_dir / "host-tools.json", host)
    subprocess.run([str(image), "create", "-q", "-f", "qcow2", str(disk), str(DISK_BYTES)],
                   check=True, timeout=30)
    shutil.copyfile(tools["firmware_vars"], nvram)
    installer = _boot("install", INSTALLER_TIMEOUT, tools, disk, nvram, args.output_dir, media)
    _phase(*installer, "installer")
    first_boot = _boot("first-boot", FIRST_BOOT_TIMEOUT, tools, disk, nvram, args.output_dir)
    proof = prove_installed_guest(*installer, *first_boot)
    cold_check = _disk_check(image, disk)
    base = Input(disk, file_sha256(disk))
    if _checked_chain(image, [base], [disk]).get(disk) != DISK_BYTES:
        raise ValueError("Expected a standalone six-GiB LoongArch guest disk")
    _write_receipt(args.output_dir / "installed-proof.json", {
        **proof,
        "baseDiskSha256": base.digest,
        "baseVarsSha256": file_sha256(nvram),
        "coldDiskCheck": cold_check,
        "mediaReceiptSha256": receipt.digest,
        "installerSha256": media["iso"].digest,
        "kernelSha256": media["kernel"].digest,
        "initrdSha256": media["initrd"].digest,
        "launchToolSha256": {key: tool["sha256"] for key, tool in host["tools"].items()},
    })


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    for flag in ("iso", "media-dir", "qemu", "qemu-img", "firmware", "firmware-vars", "work-dir", "output-dir"):
        parser.add_argument(f"--{flag}", type=lambda value: Path(value).resolve(), required=True)
    parser.add_argument("--media-receipt", nargs=2, metavar=("PATH", "SHA256"), required=True)
    args = parser.parse_args()
    workspace = get_required_emule_workspace_root().resolve(strict=True)
    output_root = get_workspace_output_root().resolve(strict=True)
    if (not args.output_dir.is_relative_to(output_root) or args.work_dir.is_relative_to(workspace)
            or args.work_dir.exists() or args.output_dir.exists()
            or args.work_dir.is_relative_to(args.output_dir) or args.output_dir.is_relative_to(args.work_dir)):
        parser.error("Select separate fresh report and VM directories, with the VM directory outside the source workspace")
    try:
        with exclusive_file_lock(output_root / ".qemu-guest-disk.lock",
                                 busy_message="Wait for the active QEMU disk replay"):
            _require_qemu_slot()
            paths = {name: getattr(args, name) for name in ("qemu", "qemu_img", "firmware", "firmware_vars")}
            host = verify_host_tools(paths)
            receipt = Input.read(args.media_receipt)
            media = _admit_media(args.media_dir, args.iso, receipt)
            _run(args, media, receipt, host)
    except (OSError, RuntimeError, subprocess.SubprocessError, ValueError) as error:
        parser.error(str(error))
    print(args.output_dir / "installed-proof.json")
