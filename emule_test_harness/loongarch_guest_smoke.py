"""Run the LoongArch package lifecycle from a verified, installed QEMU guest."""

from __future__ import annotations

import argparse
import base64
from contextlib import suppress
import gzip
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess

from .paths import get_required_emule_workspace_root, get_workspace_output_root
from .rust_local_ed2k import file_sha256


GUEST_TIMEOUT_SECONDS = 5500
PROOF_PREFIX = rb"(?:\[\s*\d+\.\d+\] loong64-proof\[\d+\]: )?"


def _console_values(console: bytes, pattern: bytes) -> list:
    return re.findall(rb"^" + PROOF_PREFIX + pattern + rb"\r?$", console, re.M)


def _read_receipt(console: bytes) -> dict | None:
    starts = _console_values(console, rb"EMULEBB_LOONG64_RECEIPT_BEGIN (\d+) ([0-9a-f]{64})")
    chunks = _console_values(console, rb"EMULEBB_LOONG64_RECEIPT_CHUNK (\d+) ([A-Za-z0-9+/=]+)")
    ends = _console_values(console, rb"EMULEBB_LOONG64_RECEIPT_END")
    if not (starts or chunks or ends):
        return None
    if len(starts) != 1 or len(ends) != 1 or not 0 < len(chunks) == int(starts[0][0]) <= 10_000:
        raise ValueError("Incomplete LoongArch receipt frames")
    if [int(index) for index, _ in chunks] != list(range(len(chunks))):
        raise ValueError("LoongArch receipt frames are out of order")
    raw = gzip.decompress(base64.b64decode(b"".join(body for _, body in chunks), validate=True))
    if hashlib.sha256(raw).hexdigest().encode("ascii") != starts[0][1]:
        raise ValueError("LoongArch receipt hash differs")
    return json.loads(raw)


def _write_receipt(path: Path, result: dict) -> None:
    with path.open("x", encoding="utf-8") as output:
        json.dump(result, output, indent=2, sort_keys=True)
        output.write("\n")


def _disk_check(image: Path, disk: Path) -> dict:
    raw = subprocess.check_output([str(image), "check", "-f", "qcow2", "--output=json", str(disk)], timeout=90)
    result = json.loads(raw)
    if result["check-errors"] != 0:
        raise ValueError(f"LoongArch disk failed qcow2 integrity checks: {disk.name}")
    return result


def _run(args: argparse.Namespace, pins: dict) -> None:
    active = subprocess.check_output(["tasklist.exe", "/fo", "csv", "/nh"], text=True, timeout=20)
    if re.search(r'^"qemu-system-', active, re.I | re.M):
        raise RuntimeError("Wait for the running QEMU guest to release the disk")
    proof = json.loads(args.boot_proof.read_bytes())
    if (proof["status"], proof["machine"], proof["dpkgArchitecture"], proof["guestPowerDown"], proof["qemuExit"]) != (
            "installed-os-serial-proof", "loongarch64", "loong64", True, 0):
        raise ValueError("Use the first-boot proof from the installed Debian loong64 guest")
    if re.fullmatch(r"/dev/vda\d+ ext4", proof["rootFilesystem"]) is None:
        raise ValueError("The installed LoongArch guest must have an ext4 root")
    if proof["serialSha256"] != file_sha256(args.boot_serial):
        raise ValueError("Installed guest serial log differs from its verified boot proof")

    image = args.qemu_dir / "qemu-img.exe"
    firmware = args.qemu_dir / "share/edk2-loongarch64-code.fd"
    executable = args.qemu_dir / "qemu-system-loongarch64.exe"
    base_sha = file_sha256(args.base_disk)
    base_check = _disk_check(image, args.base_disk)
    args.work_dir.mkdir()
    args.output_dir.mkdir()
    overlay = args.work_dir / "guest.qcow2"
    nvram = args.work_dir / "vars.fd"
    serial = args.output_dir / "guest.log"
    subprocess.run([str(image), "create", "-q", "-f", "qcow2", "-F", "qcow2",
                    "-b", str(args.base_disk), str(overlay)], check=True, timeout=45)
    shutil.copyfile(args.base_vars, nvram)
    command = [
        str(executable), "-machine", "virt", "-cpu", "la464", "-accel", "tcg,thread=multi", "-smp", "2", "-m", "1536",
        "-display", "none", "-monitor", "stdio", "-serial", f"file:{serial}", "-nic", "none", "-no-reboot",
        "-drive", f"if=pflash,format=raw,unit=0,readonly=on,file={firmware}",
        "-drive", f"if=pflash,format=raw,unit=1,file={nvram}",
        "-drive", f"file={overlay},if=none,format=qcow2,id=guest",
        "-device", "virtio-blk-pci,drive=guest,bootindex=1",
        "-device", "virtio-scsi-pci,id=fixture",
        "-drive", f"file={args.tools_iso},if=none,format=raw,media=cdrom,id=tools,readonly=on",
        "-device", "scsi-cd,drive=tools,bus=fixture.0,scsi-id=0",
        "-drive", f"file={args.runtime_iso},if=none,format=raw,media=cdrom,id=runtime,readonly=on",
        "-device", "scsi-cd,drive=runtime,bus=fixture.0,scsi-id=1",
    ]
    timed_out = False
    with (args.output_dir / "qemu.log").open("xb") as log, subprocess.Popen(
        command, stdin=subprocess.PIPE, stdout=log, stderr=subprocess.STDOUT,
        creationflags=subprocess.BELOW_NORMAL_PRIORITY_CLASS | subprocess.CREATE_NO_WINDOW,
    ) as guest:
        try:
            _write_receipt(args.output_dir / "process.json", {
                "pid": guest.pid, "network": "none", "deadlineSeconds": GUEST_TIMEOUT_SECONDS,
                "inputIsoSha256": pins["isoSha256"], "baseSha256": base_sha, "baseColdCheck": base_check,
            })
            print(f"LoongArch package lifecycle guest PID {guest.pid}", flush=True)
            try:
                guest.wait(timeout=GUEST_TIMEOUT_SECONDS)
            except subprocess.TimeoutExpired:
                timed_out = True
                with suppress(BrokenPipeError, subprocess.TimeoutExpired):
                    guest.communicate(b"quit\n", timeout=15)
        finally:
            if guest.poll() is None:
                guest.kill()
                guest.wait(timeout=15)

    console = serial.read_bytes()
    exit_codes = _console_values(console, rb"EMULEBB_LOONG64_FIXTURE_EXIT=(\d+)")
    cold = _disk_check(image, overlay)
    result = {
        "qemuExit": guest.returncode, "guestExit": int(exit_codes[0]) if len(exit_codes) == 1 else None,
        "coldCheck": cold, "baseUnchanged": file_sha256(args.base_disk) == base_sha,
        "poweredDown": b"Power down" in console, "timeout": timed_out, "serialSha256": file_sha256(serial),
    }
    _write_receipt(args.output_dir / "runtime-exit.json", result)
    receipt = _read_receipt(console)
    if receipt is not None:
        _write_receipt(args.output_dir / "package-smoke.json", receipt)
    if (timed_out or result["qemuExit"] != 0 or result["guestExit"] != 0 or not result["baseUnchanged"]
            or not result["poweredDown"] or receipt is None or receipt.get("status") != "passed"
            or receipt.get("sourceSha") != pins["sourceSha"] or receipt.get("harnessSha") != pins["harnessSha"]
            or receipt.get("platform") != "linux-loong64-gnu" or receipt.get("runtimeExecution") != "native"
            or len(receipt.get("results", [])) != 1 or receipt["results"][0].get("asset") != pins["artifact"]
            or receipt["results"][0].get("assetSha256") != pins["packageSha256"]):
        raise RuntimeError("LoongArch package lifecycle did not produce the exact passing receipt")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    for flag in ("qemu-dir", "base-disk", "base-vars", "boot-proof", "boot-serial", "runtime-iso", "runtime-pins",
                 "tools-iso", "work-dir", "output-dir"):
        parser.add_argument(f"--{flag}", type=lambda value: Path(value).resolve(), required=True)
    args = parser.parse_args()
    workspace = get_required_emule_workspace_root().resolve(strict=True)
    output = get_workspace_output_root().resolve(strict=True)
    if (not args.output_dir.is_relative_to(output) or args.work_dir.is_relative_to(workspace)
            or args.work_dir.exists() or args.output_dir.exists()):
        parser.error("Select a fresh workspace report directory and a fresh VM directory outside the source workspace")
    pins = json.loads(args.runtime_pins.read_bytes())
    if (pins["status"] != "verified-offline-media" or file_sha256(args.runtime_iso) != pins["isoSha256"]
            or file_sha256(args.tools_iso) != pins["toolMediaSha256"]):
        raise ValueError("LoongArch media differs from its readback receipt")
    _run(args, pins)
