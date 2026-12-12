"""Verify serial boot of the official offline DragonFly release image."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
from time import monotonic

from .mechanical_guest_volume import configured_volume, mechanical_volume_lease
from .openbsd_installer import InstallerCleanupError, _start_guest
from .paths import get_required_emule_workspace_root, get_workspace_output_root
from .portable_guest_replay import Input, _pinned_document


_ASSET = "dfly-x86_64-6.4.2_REL.iso"
_SHA256 = "972edc4ce9421cba501fbeb2f41dbc7236526441beb113d6204aa62ef0a5d63c"
_MD5 = "fdab09ac37cf427b8c01de5d54bfd1d7"
_MENU = re.compile(rb"Escape to loader prompt", re.I)
_PROMPT = re.compile(rb"^\r?(?:OK|loader>|dloader>)\s*$", re.M)
_KERNEL = re.compile(rb"\bDragonFly(?:BSD)?\s+v?6\.4\.2-RELEASE\b", re.I)
_LOGIN = re.compile(rb"^\r?(?:[a-zA-Z0-9.-]+ )?login:\s*$", re.M)


def _boot(qemu: Input, iso: Input, directory: Path, seconds: int) -> dict:
    deadline = monotonic() + seconds
    with _start_guest(qemu, directory, iso=iso, disk=None, accelerator="tcg", memory_mib=1536) as console:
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
        console.qmp("quit")
        if console.process.wait(timeout=10) != 0:
            raise RuntimeError("DragonFly boot probe did not end cleanly")
    iso.verify()
    return {"schema": "emulebb.dragonfly.installer-boot/1", "status": "passed", "osVersion": "6.4.2",
            "architecture": "x86_64", "installerSha256": iso.digest, "qemuSha256": qemu.digest,
            "serialSha256": hashlib.sha256(console.raw).hexdigest(), "serialLogin": True,
            "publicationEligible": False}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qemu", required=True, nargs=2, metavar=("PATH", "SHA256"))
    parser.add_argument("--media", required=True, nargs=2, metavar=("PATH", "SHA256"))
    parser.add_argument("--report-dir", required=True, type=Path)
    parser.add_argument("--deadline-seconds", type=int, default=180)
    args = parser.parse_args()
    try:
        if not 30 <= args.deadline_seconds <= 240:
            raise ValueError("Choose a serial probe deadline between 30 and 240 seconds")
        qemu = Input.read(args.qemu)
        if qemu.path.stem != "qemu-system-x86_64":
            raise ValueError("Select the pinned x86-64 QEMU")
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
            try:
                result = _boot(qemu, Input.read([str(path), _SHA256]), directory, args.deadline_seconds)
            except InstallerCleanupError:
                raise
            except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
                failure = error
        if failure is not None:
            raise failure
        (directory / "validation.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        parser.error(str(error))


if __name__ == "__main__":
    main()
