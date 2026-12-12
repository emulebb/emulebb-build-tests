"""Prove that an official NetBSD image reaches its native serial login."""

from __future__ import annotations

import argparse
import gzip
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
from time import monotonic

from .mechanical_guest_volume import configured_volume, mechanical_volume_lease
from .openbsd_installer import InstallerCleanupError, _start_guest
from .paths import get_required_emule_workspace_root, get_workspace_output_root
from .portable_guest_replay import Input, _pinned_document


_IMAGES = {
    "arm64": ("arm64.img.gz", 3573760, "aarch64", "GENERIC64",
              "c5f05c5997c351d2eb30916e17248202851d1a649cbff068348620a1c62c59837a9fa"
              "6cce5ae734221a9c24743ab88d3cb7e30506cd648b26a3d3e8ee518e379"),
    "x64": ("NetBSD-11.1-amd64-live.img.gz", 3905536, "x86_64", "GENERIC",
            "7a65863f0d14cfcc5cc7d1e18f56a4b997d2a813cecdce5c766c169d906e4a692"
            "857b7922d5a7c222ca3977de44e56186893157225270bd15587bb640de70ee9"),
}
_LOGIN = re.compile(rb"^\r?(?:[a-zA-Z0-9.-]+ )?login:\s*$", re.M)
_CONSOLE_PREFIX = rb"^\r?(?:\[ *\d+\.\d+\] )?"
_ROOT = re.compile(_CONSOLE_PREFIX + rb"root on (?:dk\d+|(?:ld|sd|wd)\d+[a-z])\b", re.M)
_BIOS_MENU = re.compile(rb"(?:Boot normally|Press return to boot now|seconds remaining)", re.I)
_BIOS_PROMPT = re.compile(rb"^\r?>\s*$", re.M)
_ROOT_LOGIN = re.compile(rb"(?:^\r?[^\r\n]{0,48}# ?$|^\r?Password:\s*$)", re.M)
_BASE_TOOLS = re.compile(rb"^\r?EMULEBB_NETBSD_BASE_(?:OK (aarch64|x86_64) ([0-9]{1,12})|MISSING)\r?\n", re.M)
_SCRATCH_OK = re.compile(rb"^\r?EMULEBB_NETBSD_SCRATCH_(?:OK ([0-9]{1,12})|FAILED ([a-z]+))\r?\n", re.M)
_SCRATCH_BYTES = 16 * 1024**3


def _scratch_device(trace: bytes) -> str:
    sectors = str(_SCRATCH_BYTES // 512).encode("ascii")
    devices = re.findall(_CONSOLE_PREFIX + rb"((?:ld|sd)[0-9]{1,2}): 16384 MB,[^\r\n]+"
                         rb"512 bytes/sect x " + sectors + rb" sectors\r?\n", trace, re.M)
    if len(devices) != 1:
        raise RuntimeError("NetBSD did not report exactly one disk matching the scratch capacity")
    return devices[0].decode("ascii")


def _prepare_guest_scratch(console, device: str, deadline: float) -> dict:
    after = len(console.raw)
    # gpt create refuses a disk carrying an existing partition table without -f.
    console.serial.sendall(
        f"gpt create {device} && gpt add -a 1m -l emulebb-scratch {device} && echo BSD_GPT_OK "
        "|| echo EMULEBB_NETBSD_SCRATCH_FAILED gpt\r".encode("ascii")
    )
    partitioned = re.compile(rb"^\r?(?:BSD_GPT_OK|EMULEBB_NETBSD_SCRATCH_FAILED gpt)\r?\n", re.M)
    trace = console.wait_for_serial(partitioned, deadline, after=after)
    if _SCRATCH_OK.search(trace):
        raise RuntimeError("NetBSD could not partition its fresh scratch disk")
    after = len(console.raw)
    console.serial.sendall(
        (f"w=$(dkctl {device} listwedges | awk '$2==\"emulebb-scratch,\" {{sub(/:$/,\"\",$1); print $1}}'); "
         "case \"$w\" in dk[0-9]|dk[0-9][0-9]) echo BSD_WEDGE_OK \"$w\";; "
         "*) echo EMULEBB_NETBSD_SCRATCH_FAILED wedge;; esac\r").encode("ascii")
    )
    wedge = re.compile(rb"^\r?(?:BSD_WEDGE_OK (dk[0-9]{1,2})|EMULEBB_NETBSD_SCRATCH_FAILED wedge)\r?\n", re.M)
    match = wedge.search(console.wait_for_serial(wedge, deadline, after=after))
    if match[1] is None:
        raise RuntimeError("NetBSD scratch partition did not register its owned disk wedge")
    partition = match[1].decode("ascii")
    after = len(console.raw)
    console.serial.sendall(
        (f"newfs -O 2 /dev/r{partition} && mount /dev/{partition} /mnt && "
         "echo emulebb > /mnt/scratch-probe && test \"$(cat /mnt/scratch-probe)\" = emulebb && "
         "df -Pk /mnt | awk 'NR==2 {print \"EMULEBB_NETBSD_SCRATCH_OK\",$4}' "
         "|| echo EMULEBB_NETBSD_SCRATCH_FAILED format\r").encode("ascii")
    )
    result = _SCRATCH_OK.search(console.wait_for_serial(_SCRATCH_OK, deadline, after=after))
    if result[1] is None or int(result[1]) < 8 * 1024**2:
        raise RuntimeError("NetBSD scratch filesystem lacks the required writable capacity")
    after = len(console.raw)
    console.serial.sendall(b"umount /mnt && echo BSD_SCRATCH_UNMOUNTED\r")
    console.wait_for_serial(re.compile(rb"^\r?BSD_SCRATCH_UNMOUNTED\r?$", re.M), deadline, after=after)
    return {"capacityBytes": _SCRATCH_BYTES, "availableKiB": int(result[1]), "filesystem": "ffs", "unmounted": True}


def _boot(args, volume: Path, scratch: Path, directory: Path, media: dict) -> dict:
    name, sectors, machine, kernel, sha512 = _IMAGES[args.architecture]
    image_bytes = sectors * 512
    image = volume / "bsd-release-media" / f"netbsd-{args.architecture}-boot" / name
    if image.resolve() != image:
        raise ValueError("NetBSD image escaped the managed media path")
    selected = Input.read([str(image), media["sha256"]])
    with image.open("rb") as stream:
        if hashlib.file_digest(stream, "sha512").hexdigest() != sha512:
            raise ValueError("NetBSD image differs from its published SHA-512")
    raw, disk, variables = (scratch / name for name in ("netbsd.raw", "netbsd.qcow2", "netbsd-vars.fd"))
    with gzip.open(image, "rb") as source, raw.open("xb") as destination:
        for block in iter(lambda: source.read(1024 * 1024), b""):
            if destination.tell() + len(block) > image_bytes:
                raise ValueError("NetBSD raw disk exceeds the official GPT image size")
            destination.write(block)
        if destination.tell() != image_bytes:
            raise ValueError("NetBSD raw disk is truncated")
    subprocess.run([str(args.qemu_img.path), "create", "-f", "qcow2", "-F", "raw", "-b", str(raw), str(disk)],
                   check=True, capture_output=True, timeout=20)
    data = None
    if args.probe_scratch:
        data = scratch / "netbsd-data.qcow2"
        subprocess.run([str(args.qemu_img.path), "create", "-f", "qcow2", str(data), str(_SCRATCH_BYTES)],
                       check=True, capture_output=True, timeout=20)
    firmware = None
    if args.architecture == "arm64":
        shutil.copyfile(args.firmware_vars.path, variables)
        firmware = (args.firmware_code, variables)
    deadline = monotonic() + args.deadline_seconds
    with _start_guest(args.qemu, directory, iso=None, disk=disk, accelerator="tcg",
                      firmware=firmware, virtio_block=firmware is not None, memory_mib=4096, data_disk=data) as console:
        if firmware is None:
            console.wait_for_loader(deadline, _BIOS_MENU)
            console.loader_keyboard(" 3")
            console.loader_keyboard("consdev com0\n")
            console.wait_for_serial(_BIOS_PROMPT, deadline)
            console.serial.sendall(b"boot\r")
        trace = console.wait_for_serial(_LOGIN, deadline)
        kernel_pattern = _CONSOLE_PREFIX + rb"NetBSD 11\.1 \(" + kernel.encode("ascii") + rb"\)"
        if re.search(kernel_pattern, trace, re.M) is None or _ROOT.search(trace) is None:
            raise RuntimeError("NetBSD serial login lacked the expected native kernel and disk root")
        base = None
        capacity = None
        if args.probe_native_base or data is not None:
            after = len(console.raw)
            console.serial.sendall(b"root\r")
            shell = console.wait_for_serial(_ROOT_LOGIN, deadline, after=after)
            if shell.rstrip().endswith(b"Password:"):
                raise RuntimeError("NetBSD stock image requested a password for root login")
            after = len(console.raw)
            console.serial.sendall(
                b"(for tool in cc ar pkg_add pkg_create; do command -v \"$tool\" || exit 1; done) >/dev/null && "
                b"echo EMULEBB_NETBSD_BASE_OK \"$(uname -p)\" \"$(df -Pk / | awk 'NR==2 {print $4}')\" "
                b"|| echo EMULEBB_NETBSD_BASE_MISSING\r"
            )
            tools = _BASE_TOOLS.search(console.wait_for_serial(_BASE_TOOLS, deadline, after=after))
            if tools[1] is None:
                raise RuntimeError("NetBSD stock image lacks a compiler, archiver or package tool")
            if tools[1].decode("ascii") != machine:
                raise RuntimeError("NetBSD reported the wrong native toolchain architecture")
            base = {"compilerAndArchiverOnPath": True, "packageToolsOnPath": True, "rootAvailableKiB": int(tools[2])}
        if data is not None:
            capacity = _prepare_guest_scratch(console, _scratch_device(trace), deadline)
        console.qmp("quit")
        if console.process.wait(timeout=10) != 0:
            raise RuntimeError("NetBSD boot probe did not end cleanly")
    selected.verify()
    return {
        "schema": "emulebb.netbsd.bootable-image/1", "status": "passed", "osVersion": "11.1",
        "architecture": args.architecture, "imageSha256": selected.digest, "imageSha512": sha512,
        "qemuSha256": args.qemu.digest, "qemuImgSha256": args.qemu_img.digest,
        "serialSha256": hashlib.sha256(console.raw).hexdigest(),
        "accelerator": "tcg", "nativeDiskRoot": True, "serialLogin": True, "publicationEligible": False,
        **({"nativeBase": base} if base is not None else {}),
        **({"scratch": capacity} if capacity is not None else {}),
        **({"firmwareCodeSha256": args.firmware_code.digest, "firmwareVarsSha256": args.firmware_vars.digest}
           if firmware is not None else {}),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--architecture", choices=_IMAGES, default="arm64")
    for name in ("qemu", "qemu-img", "media"):
        parser.add_argument(f"--{name}", required=True, nargs=2, metavar=("PATH", "SHA256"))
    for name in ("firmware-code", "firmware-vars"):
        parser.add_argument(f"--{name}", nargs=2, metavar=("PATH", "SHA256"))
    parser.add_argument("--report-dir", required=True, type=Path)
    parser.add_argument("--deadline-seconds", type=int, default=140)
    parser.add_argument("--probe-native-base", action="store_true", help="Verify the stock compiler and package tools.")
    parser.add_argument("--probe-scratch", action="store_true", help="Verify a fresh writable guest build disk.")
    args = parser.parse_args()
    try:
        if not 30 <= args.deadline_seconds <= 240:
            raise ValueError("Choose a serial probe deadline between 30 and 240 seconds")
        if (bool(args.firmware_code), bool(args.firmware_vars)) != (args.architecture == "arm64",) * 2:
            raise ValueError("ARM64 requires pinned UEFI code and variable templates. x64 uses BIOS.")
        for name in ("qemu", "qemu_img", *(("firmware_code", "firmware_vars") if args.firmware_code else ())):
            setattr(args, name, Input.read(getattr(args, name)))
        asset, _, machine, _, checksum = _IMAGES[args.architecture]
        if (args.qemu.path.stem, args.qemu_img.path.stem) != (f"qemu-system-{machine}", "qemu-img"):
            raise ValueError("Select the requested architecture QEMU executable and QEMU disk tool")
        media = _pinned_document(Input.read(args.media))
        if (media.get("status"), media.get("target"), media.get("asset"), media.get("checksum")) != (
            "verified", f"netbsd-{args.architecture}-boot", asset, checksum,
        ):
            raise ValueError("Select the verified official NetBSD boot image for the requested architecture")
        output = get_workspace_output_root().resolve(strict=True)
        workspace = get_required_emule_workspace_root().resolve(strict=True)
        volume = configured_volume(required=True)
        directory = args.report_dir.resolve()
        if (directory == output or not directory.is_relative_to(output)
                or volume.is_relative_to(workspace) or workspace.is_relative_to(volume)):
            raise ValueError("Place the report below workspace output and the guest volume outside sources")
        directory.mkdir(parents=True, exist_ok=False)
        failure = None
        with mechanical_volume_lease(volume) as scratch:
            safe_to_cleanup = True
            try:
                result = _boot(args, volume, scratch, directory, media)
            except InstallerCleanupError:
                safe_to_cleanup = False
                raise
            except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
                failure = error
            finally:
                if safe_to_cleanup:
                    for name in ("netbsd.qcow2", "netbsd.raw", "netbsd-vars.fd", "netbsd-data.qcow2"):
                        (scratch / name).unlink(missing_ok=True)
        if failure is not None:
            raise failure
        (directory / "validation.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        parser.error(str(error))


if __name__ == "__main__":
    main()
