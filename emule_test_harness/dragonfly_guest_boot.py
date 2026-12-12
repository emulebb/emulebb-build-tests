"""Verify serial boot of the official offline DragonFly release image."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
from time import monotonic

from .mechanical_guest_volume import configured_volume, mechanical_volume_lease
from .openbsd_installer import InstallerCleanupError, InstallerConsole, _start_guest
from .paths import get_required_emule_workspace_root, get_workspace_output_root
from .portable_guest_replay import Input, _pinned_document


_ASSET = "dfly-x86_64-6.4.2_REL.iso"
_SHA256 = "972edc4ce9421cba501fbeb2f41dbc7236526441beb113d6204aa62ef0a5d63c"
_MD5 = "fdab09ac37cf427b8c01de5d54bfd1d7"
_MENU = re.compile(rb"Escape to loader prompt", re.I)
_PROMPT = re.compile(rb"^\r?(?:OK|loader>|dloader>)\s*$", re.M)
_KERNEL = re.compile(rb"\bDragonFly(?:BSD)?\s+v?6\.4\.2-RELEASE\b", re.I)
_LOGIN = re.compile(rb"^\r?(?:[a-zA-Z0-9.-]+ )?login:\s*$", re.M)
_ROOT_LOGIN = re.compile(rb"^\r?(?:[^\r\n]{0,64}# ?|Password:)\r?$", re.M)
_NATIVE_BASE = re.compile(rb"^\r?EMULEBB_DFLY_BASE_OK x86_64((?: [01]){5})\r?\n", re.M)
_BASE_TOOLS = ("cc", "ar", "pkg", "diskinfo", "newfs")
_SCRATCH_BYTES = 16 * 1024**3
_SCRATCH_RESULT = re.compile(rb"^\r?EMULEBB_DFLY_DISK_(?:OK ([0-9]{1,12})|FAILED)\r?\n", re.M)


def _probe_scratch(console: InstallerConsole, deadline: float) -> dict:
    """Format only the single blank disk attached to this read-only CD boot."""
    after = len(console.raw)
    capacity = f"{_SCRATCH_BYTES:012x}"
    console.serial.sendall(
        ("sh -c 'diskinfo /dev/da0 | grep -Eq "
         f"\"^/dev/da0 +blksize=512 +offset=0x0{{12}} size=0x{capacity} \" && "
         "gpt create da0 && gpt add -i 1 -t dfly da0 && "
         "newfs /dev/da0s1 && mount -t ufs /dev/da0s1 /mnt && "
         "echo emulebb > /mnt/probe && grep -qx emulebb /mnt/probe && "
         "space=$(df -Pk /mnt | tail -1 | tr -s \" \" | cut -d \" \" -f 4) && "
         "umount /mnt && echo EMULEBB_DFLY_DISK_OK \"$space\" || echo EMULEBB_DFLY_DISK_FAILED'\r").encode("ascii")
    )
    result = _SCRATCH_RESULT.search(console.wait_for_serial(_SCRATCH_RESULT, deadline, after=after))
    if result[1] is None or int(result[1]) < 8 * 1024**2:
        raise RuntimeError("DragonFly did not verify a writable scratch filesystem and clean unmount")
    return {"capacityBytes": _SCRATCH_BYTES, "availableKiB": int(result[1]), "filesystem": "ufs", "unmounted": True}


def _boot(qemu: Input, iso: Input, directory: Path, seconds: int, *, probe_native_base: bool = False,
          disk: Path | None = None) -> dict:
    deadline = monotonic() + seconds
    with _start_guest(qemu, directory, iso=iso, disk=disk, accelerator="tcg", memory_mib=1536) as console:
        console.wait_for_loader(deadline, _MENU)
        console.loader_keyboard("9")
        console.loader_keyboard("set console=comconsole\n")
        console.wait_for_serial(_PROMPT, deadline)
        after = len(console.raw)
        console.serial.sendall(b"menu\r")
        console.wait_for_serial(_MENU, deadline, after=after)
        console.serial.sendall(b"1")
        trace = console.wait_for_serial(_LOGIN, deadline, after=after)
        if _KERNEL.search(trace) is None:
            raise RuntimeError("DragonFly login did not identify the selected native kernel")
        base = None
        capacity = None
        if probe_native_base or disk is not None:
            after = len(console.raw)
            console.serial.sendall(b"root\r")
            shell = console.wait_for_serial(_ROOT_LOGIN, deadline, after=after)
            if _ROOT_LOGIN.search(shell)[0].rstrip().endswith(b"Password:"):
                raise RuntimeError("DragonFly installer requested a password at the root prompt")
            after = len(console.raw)
            tools = " ".join(_BASE_TOOLS)
            console.serial.sendall(
                ("sh -c 'test \"$(id -u)\" = 0 || exit 1; "
                 "printf \"EMULEBB_DFLY_BASE_OK %s\" \"$(uname -m)\"; "
                 f"for tool in {tools}; do "
                 "if command -v \"$tool\" >/dev/null 2>&1; then printf \" 1\"; else printf \" 0\"; fi; "
                 "done; printf \"\\n\"'\r").encode("ascii")
            )
            match = _NATIVE_BASE.search(console.wait_for_serial(_NATIVE_BASE, deadline, after=after))
            base = dict(zip(_BASE_TOOLS, (value == b"1" for value in match[1].split()), strict=True))
            if disk is not None:
                capacity = _probe_scratch(console, deadline)
        console.qmp("quit")
        if console.process.wait(timeout=10) != 0:
            raise RuntimeError("DragonFly boot probe did not end cleanly")
    iso.verify()
    result = {"schema": "emulebb.dragonfly.installer-boot/1", "status": "passed", "osVersion": "6.4.2",
              "architecture": "x86_64", "installerSha256": iso.digest, "qemuSha256": qemu.digest,
              "serialSha256": hashlib.sha256(console.raw).hexdigest(), "serialLogin": True,
              "publicationEligible": False}
    if base is not None:
        result["nativeBase"] = {"rootShell": True, "toolsOnPath": base}
    if capacity is not None:
        result["scratch"] = capacity
    return result


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qemu", required=True, nargs=2, metavar=("PATH", "SHA256"))
    parser.add_argument("--media", required=True, nargs=2, metavar=("PATH", "SHA256"))
    parser.add_argument("--report-dir", required=True, type=Path)
    parser.add_argument("--deadline-seconds", type=int, default=180)
    parser.add_argument("--probe-native-base", action="store_true")
    parser.add_argument("--scratch-qemu-img", nargs=2, metavar=("PATH", "SHA256"))
    args = parser.parse_args()
    try:
        if not 30 <= args.deadline_seconds <= 240:
            raise ValueError("Choose a serial probe deadline between 30 and 240 seconds")
        qemu = Input.read(args.qemu)
        if qemu.path.stem != "qemu-system-x86_64":
            raise ValueError("Select the pinned x86-64 QEMU")
        image_tool = Input.read(args.scratch_qemu_img) if args.scratch_qemu_img else None
        if image_tool is not None and image_tool.path.stem != "qemu-img":
            raise ValueError("Select the pinned qemu-img for the DragonFly scratch disk")
        media = _pinned_document(Input.read(args.media))
        if (media.get("target"), media.get("asset"), media.get("sha256"), media.get("checksum"), media.get("status")) != (
            "dragonfly-x64", _ASSET, _SHA256, _MD5, "verified",
        ):
            raise ValueError("Select the admitted DragonFly 6.4.2 image")
        volume = configured_volume(required=True)
        output = get_workspace_output_root().resolve(strict=True)
        workspace = get_required_emule_workspace_root().resolve(strict=True)
        directory = args.report_dir.resolve()
        if (directory == output or not directory.is_relative_to(output) or volume.is_relative_to(workspace)
                or workspace.is_relative_to(volume)):
            raise ValueError("Place the report below workspace output and the guest volume outside sources")
        path = volume / "bsd-release-media" / "dragonfly-x64" / _ASSET
        if path.resolve() != path:
            raise ValueError("DragonFly media escaped its admitted path")
        directory.mkdir(parents=True, exist_ok=False)
        failure = None
        with mechanical_volume_lease(volume):
            disk = None
            unsafe = False
            try:
                if image_tool is not None:
                    fresh = volume / "dragonfly-scratch.qcow2"
                    if fresh.exists() or fresh.is_symlink():
                        raise ValueError("DragonFly scratch path must be fresh")
                    disk = fresh
                    subprocess.run([str(image_tool.path), "create", "-f", "qcow2", str(disk), str(_SCRATCH_BYTES)],
                                   check=True, timeout=20, capture_output=True)
                result = _boot(qemu, Input.read([str(path), _SHA256]), directory, args.deadline_seconds,
                               probe_native_base=args.probe_native_base, disk=disk)
                if image_tool is not None:
                    cold = subprocess.check_output([str(image_tool.path), "check", "-f", "qcow2", "--output=json", str(disk)],
                                                   timeout=40)
                    if json.loads(cold).get("check-errors") != 0:
                        raise RuntimeError("DragonFly scratch disk did not pass its cold image check")
                    result["scratch"]["coldQcow2Verified"] = True
            except InstallerCleanupError:
                unsafe = True
                raise
            except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
                failure = error
            finally:
                if disk is not None and not unsafe:
                    disk.unlink(missing_ok=True)
        if failure is not None:
            raise failure
        (directory / "validation.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        parser.error(str(error))


if __name__ == "__main__":
    main()
