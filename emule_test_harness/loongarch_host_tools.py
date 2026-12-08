"""Validate the pinned Debian x64 QEMU tools for a LoongArch replay."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import platform
import re
import subprocess

from .paths import get_workspace_output_root
from .portable_guest_replay import Input


MANIFEST = Path(__file__).resolve().parents[1] / "manifests/loongarch-linux-host-tools.json"


def _verified_tools(paths: dict[str, Path], manifest: dict) -> dict[str, Input]:
    if paths.keys() != manifest["tools"].keys():
        raise ValueError("Provide both QEMU binaries and both LoongArch firmware files")
    tools = {name: Input.read([str(path), manifest["tools"][name]["sha256"]]) for name, path in paths.items()}
    for name in ("qemu", "qemu_img"):
        if tools[name].path.name != manifest["tools"][name]["filename"]:
            raise ValueError(f"Expected the installed {manifest['tools'][name]['filename']} executable")
    return tools


def verify_host_tools(paths: dict[str, Path]) -> dict:
    """Verify installed bytes and inspect QEMU capabilities without booting a guest."""
    if (platform.system(), platform.machine()) != ("Linux", "x86_64"):
        raise ValueError("LoongArch host-tool validation requires Linux x64")
    manifest = json.loads(MANIFEST.read_bytes())
    tools = _verified_tools(paths, manifest)
    version = re.escape(manifest["qemuVersion"])
    for name, prefix in (("qemu", "QEMU emulator version"), ("qemu_img", "qemu-img version")):
        version_text = subprocess.check_output([str(tools[name].path), "--version"], text=True, timeout=15)
        if re.match(rf"{prefix} {version}(?:\s|$)", version_text) is None:
            raise ValueError(f"Expected {prefix} {manifest['qemuVersion']}")
    qemu = str(tools["qemu"].path)
    machines = subprocess.check_output([qemu, "-machine", "help"], text=True, timeout=15)
    cpus = subprocess.check_output([qemu, "-cpu", "help"], text=True, timeout=15)
    if not re.search(r"^\s*virt\s", machines, re.M) or not re.search(r"\bla464\b", cpus):
        raise ValueError("Pinned QEMU must expose the LoongArch virt machine and la464 CPU")
    return {
        "schema": "emulebb.rust.loongarch-host-tools/1",
        "status": "verified",
        "hostPlatform": manifest["hostPlatform"],
        "qemuVersion": manifest["qemuVersion"],
        "guestMachine": "virt",
        "guestCpu": "la464",
        "tools": {name: {"path": str(tool.path), "sha256": tool.digest} for name, tool in tools.items()},
        "runtimeExecuted": False,
        "publicationEligible": False,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, epilog=(
        "Use the Debian Trixie backports packages and decompress the upstream firmware files listed in "
        "manifests/loongarch-linux-host-tools.json. The blank vars file is for installation. "
        "An installed guest replay uses its own pinned variable store."
    ))
    parser.add_argument("--qemu", type=Path, default=Path("/usr/bin/qemu-system-loongarch64"))
    parser.add_argument("--qemu-img", type=Path, default=Path("/usr/bin/qemu-img"))
    parser.add_argument("--firmware", type=Path, required=True)
    parser.add_argument("--firmware-vars", type=Path, required=True)
    parser.add_argument("--receipt", type=Path, required=True)
    args = parser.parse_args()
    output_root = get_workspace_output_root().resolve(strict=True)
    receipt = args.receipt.resolve()
    if not receipt.is_relative_to(output_root) or receipt.exists() or not receipt.parent.is_dir():
        parser.error("Select a fresh receipt under the workspace output root")
    try:
        result = verify_host_tools({name: getattr(args, name) for name in ("qemu", "qemu_img", "firmware", "firmware_vars")})
    except (OSError, subprocess.SubprocessError, ValueError) as error:
        parser.error(str(error))
    with receipt.open("x", encoding="utf-8", newline="\n") as stream:
        json.dump(result, stream, indent=2, sort_keys=True)
        stream.write("\n")
    print(receipt)
