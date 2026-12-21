"""Run the LoongArch package lifecycle from a verified, installed QEMU guest."""

from __future__ import annotations

import argparse
from contextlib import suppress
import json
import os
from pathlib import Path
import re
import shutil
import subprocess

from .mechanical_guest_volume import local_or_hosted_disk_lease
from .paths import get_required_emule_workspace_root, get_workspace_output_root
from .portable_guest_receipt import MAX_CONSOLE_BYTES, read_serial_evidence
from .portable_guest_replay import Input, _checked_chain, _qemu_path, _require_package_identity, _wait_for_guest_exit
from .rust_local_ed2k import file_sha256


PLATFORM = "linux-loong64-gnu"


def _write_receipt(path: Path, result: dict) -> None:
    with path.open("x", encoding="utf-8") as output:
        json.dump(result, output, indent=2, sort_keys=True)
        output.write("\n")


def _wait_for_power_down(guest: subprocess.Popen, record: Path, phase: str, details: dict) -> None:
    """Wait for guest shutdown. Bound only cleanup after interruption or host failure."""
    try:
        _write_receipt(record, {"pid": guest.pid, "network": "none", "deadlineSeconds": None, **details})
        print(f"LoongArch {phase} guest PID {guest.pid}", flush=True)
        _wait_for_guest_exit(guest)
    finally:
        if guest.poll() is None:
            with suppress(OSError, subprocess.TimeoutExpired):
                guest.communicate(b"quit\n", timeout=15)
            if guest.poll() is None:
                guest.kill()
                guest.wait(timeout=15)


def _disk_check(image: Path, disk: Path) -> dict:
    raw = subprocess.check_output([str(image), "check", "-f", "qcow2", "--output=json", str(disk)], timeout=90)
    result = json.loads(raw)
    if result["check-errors"] != 0:
        raise ValueError(f"LoongArch disk failed qcow2 integrity checks: {disk.name}")
    return result


def _require_qemu_slot() -> None:
    if os.name == "nt":
        command = ["tasklist.exe", "/fo", "csv", "/nh"]
        prefix = r'^"qemu-system-'
    else:
        command = ["ps", "-eo", "comm="]
        prefix = r"^\s*qemu-system-"
    active = subprocess.check_output(command, text=True, timeout=20)
    if re.search(prefix, active, re.I | re.M):
        raise RuntimeError("Wait for the running QEMU guest to release the disk")


def _launch_tools(args: argparse.Namespace) -> dict[str, Input]:
    if args.qemu_dir is not None:
        paths = {"qemu": "qemu-system-loongarch64.exe", "qemu_img": "qemu-img.exe",
                 "firmware": "share/edk2-loongarch64-code.fd"}
        return {name: Input(args.qemu_dir / path, file_sha256(args.qemu_dir / path)) for name, path in paths.items()}
    tools = {name: Input.read(getattr(args, name)) for name in ("qemu", "qemu_img", "firmware")}
    if tools["qemu"].path.stem != "qemu-system-loongarch64" or tools["qemu_img"].path.stem != "qemu-img":
        raise ValueError("LoongArch replay requires pinned qemu-system-loongarch64 and qemu-img tools")
    return tools


def _qemu_command(args: argparse.Namespace, tools: dict[str, Input], overlay: Path,
                  nvram: Path, serial: Path) -> list[str]:
    return [
        str(tools["qemu"].path), "-machine", "virt", "-cpu", "la464", "-accel", "tcg,thread=multi", "-smp", "2", "-m", "1536",
        "-display", "none", "-vga", "none", "-monitor", "stdio", "-serial", f"file:{serial}", "-nic", "none", "-no-reboot",
        "-drive", f"if=pflash,format=raw,unit=0,readonly=on,file={_qemu_path(tools['firmware'].path)}",
        "-drive", f"if=pflash,format=raw,unit=1,file={_qemu_path(nvram)}",
        "-drive", f"file={_qemu_path(overlay)},if=none,format=qcow2,id=guest",
        "-device", "virtio-blk-pci,drive=guest,bootindex=1",
        "-device", "virtio-scsi-pci,id=fixture",
        "-drive", f"file={_qemu_path(args.tools_iso)},if=none,format=raw,media=cdrom,id=tools,readonly=on",
        "-device", "scsi-cd,drive=tools,bus=fixture.0,scsi-id=0",
        "-drive", f"file={_qemu_path(args.runtime_iso)},if=none,format=raw,media=cdrom,id=runtime,readonly=on",
        "-device", "scsi-cd,drive=runtime,bus=fixture.0,scsi-id=1",
    ]


def _verify_guest_package(receipt: dict | None, pins: dict) -> None:
    if (receipt is None or receipt.get("status") != "passed" or receipt.get("sourceSha") != pins["sourceSha"]
            or receipt.get("harnessSha") != pins["harnessSha"] or receipt.get("platform") != PLATFORM
            or receipt.get("runtimeExecution") != "native" or len(receipt.get("results", [])) != 1):
        raise ValueError("LoongArch guest did not prove the selected package identity")
    asset = receipt["results"][0]
    if (asset.get("asset"), asset.get("assetSha256")) != (pins["artifact"], pins["packageSha256"]):
        raise ValueError("LoongArch guest did not prove the selected package identity")
    if "manifestSha256" in pins or "sbomSha256" in pins:
        manifest, sbom = _package_digests(pins)
        _require_package_identity("loong64", receipt, pins["sourceSha"], pins["harnessSha"], pins["packageSha256"],
                                  manifest, platform=PLATFORM)
        if asset.get("sbomSha256") != sbom:
            raise ValueError("LoongArch guest SBOM differs from the sealed media")


def _package_digests(pins: dict) -> tuple[str, str]:
    manifest, sbom = pins.get("manifestSha256"), pins.get("sbomSha256")
    if any(not isinstance(pin, str) or re.fullmatch(r"[0-9a-f]{64}", pin) is None for pin in (manifest, sbom)):
        raise ValueError("LoongArch replay requires sealed manifest and SBOM digests")
    return manifest, sbom


def _run(args: argparse.Namespace, pins: dict, tools: dict[str, Input], base_sha: str) -> None:
    proof = json.loads(args.boot_proof.read_bytes())
    if (proof["status"], proof["machine"], proof["dpkgArchitecture"], proof["guestPowerDown"], proof["qemuExit"]) != (
            "installed-os-serial-proof", "loongarch64", "loong64", True, 0):
        raise ValueError("Use the first-boot proof from the installed Debian loong64 guest")
    if re.fullmatch(r"/dev/vda\d+ ext4", proof["rootFilesystem"]) is None:
        raise ValueError("The installed LoongArch guest must have an ext4 root")
    if proof["serialSha256"] != file_sha256(args.boot_serial):
        raise ValueError("Installed guest serial log differs from its verified boot proof")

    image = tools["qemu_img"].path
    if args.qemu_dir is None:
        # The explicit input mode admits a complete installed disk as its only backing file.
        base = Input(args.base_disk, base_sha)
        _checked_chain(image, [base], [base.path])
    base_check = _disk_check(image, args.base_disk)
    args.work_dir.mkdir()
    args.output_dir.mkdir()
    overlay = args.work_dir / "guest.qcow2"
    nvram = args.work_dir / "vars.fd"
    serial = args.output_dir / "guest.log"
    subprocess.run([str(image), "create", "-q", "-f", "qcow2", "-F", "qcow2",
                    "-b", str(args.base_disk), str(overlay)], check=True, timeout=45)
    shutil.copyfile(args.base_vars, nvram)
    command = _qemu_command(args, tools, overlay, nvram, serial)
    flags = subprocess.BELOW_NORMAL_PRIORITY_CLASS | subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0
    with (args.output_dir / "qemu.log").open("xb") as log, subprocess.Popen(
        command, stdin=subprocess.PIPE, stdout=log, stderr=subprocess.STDOUT,
        creationflags=flags,
    ) as guest:
        _wait_for_power_down(guest, args.output_dir / "process.json", "package lifecycle", {
            "inputIsoSha256": pins["isoSha256"], "baseSha256": base_sha, "baseColdCheck": base_check,
            "launchToolSha256": {name: pin.digest for name, pin in tools.items()},
        })

    with serial.open("rb") as stream:
        evidence = read_serial_evidence("loong64", stream.read(MAX_CONSOLE_BYTES + 1))
    cold = _disk_check(image, overlay)
    result = {
        "qemuExit": guest.returncode, "guestExit": evidence["guestExit"],
        "coldCheck": cold, "baseUnchanged": file_sha256(args.base_disk) == base_sha,
        "poweredDown": evidence["shutdownMarker"], "timeout": False, "serialSha256": evidence["serialSha256"],
        "publicationEligible": False,
    }
    _write_receipt(args.output_dir / "runtime-exit.json", result)
    receipt = evidence["guestReport"]
    if receipt is not None:
        _write_receipt(args.output_dir / "package-smoke.json", receipt)
    if (result["qemuExit"] != 0 or result["guestExit"] != 0 or not result["baseUnchanged"]
            or not result["poweredDown"]):
        raise RuntimeError("LoongArch package lifecycle did not complete guest shutdown and cold disk checks")
    _verify_guest_package(receipt, pins)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    for flag in ("base-disk", "base-vars", "boot-proof", "boot-serial", "runtime-iso", "runtime-pins",
                 "tools-iso", "work-dir", "output-dir"):
        parser.add_argument(f"--{flag}", type=lambda value: Path(value).resolve(), required=True)
    parser.add_argument("--qemu-dir", type=lambda value: Path(value).resolve(), help="Existing Windows portable QEMU directory")
    for flag in ("qemu", "qemu-img", "firmware"):
        parser.add_argument(f"--{flag}", nargs=2, metavar=("PATH", "SHA256"))
    fixture_files = ("base-disk", "base-vars", "boot-proof", "runtime-pins")
    for flag in fixture_files:
        parser.add_argument(f"--{flag}-sha256", help="Required for explicit pinned QEMU inputs")
    args = parser.parse_args()
    explicit = args.qemu_dir is None
    pins_supplied = [args.qemu, args.qemu_img, args.firmware,
                     *(getattr(args, flag.replace("-", "_") + "_sha256") for flag in fixture_files)]
    if (explicit and not all(pins_supplied)) or (not explicit and (os.name != "nt" or any(pins_supplied))):
        parser.error("Select either the Windows QEMU directory or all explicit tool and fixture SHA-256 pins")
    workspace = get_required_emule_workspace_root().resolve(strict=True)
    output = get_workspace_output_root().resolve(strict=True)
    if (not args.output_dir.is_relative_to(output) or args.work_dir.is_relative_to(workspace)
            or args.work_dir.exists() or args.output_dir.exists()):
        parser.error("Select a fresh workspace report directory and a fresh VM directory outside the source workspace")
    with local_or_hosted_disk_lease(output, workspace, args.work_dir) as local:
        _require_qemu_slot()
        tools = _launch_tools(args)
        if explicit:
            for flag in fixture_files:
                attribute = flag.replace("-", "_")
                Input(getattr(args, attribute), getattr(args, attribute + "_sha256")).verify()
        pins = json.loads(args.runtime_pins.read_bytes())
        if explicit:
            _package_digests(pins)
        if (pins["status"] != "verified-offline-media" or file_sha256(args.runtime_iso) != pins["isoSha256"]
                or file_sha256(args.tools_iso) != pins["toolMediaSha256"]):
            raise ValueError("LoongArch media differs from its readback receipt")
        base_sha = args.base_disk_sha256 if explicit else file_sha256(args.base_disk)
        _run(args, pins, tools, base_sha)
        if local:
            (args.work_dir / "guest.qcow2").unlink()
            (args.work_dir / "vars.fd").unlink()
            args.work_dir.rmdir()
