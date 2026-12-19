"""Read back live local Windows QEMU disk custody without authorizing a launch."""

import argparse
import csv
import json
import math
import os
from pathlib import Path
import stat
import subprocess

from .mechanical_guest_copy import _inventory_volumes, _physical_volume
from .mechanical_guest_volume import LEASE_NAME, QEMU_CUSTODY_NAME, QEMU_CUSTODY_SCHEMA, qemu_command_sha256
from .paths import get_workspace_output_root
from .portable_guest_replay import Input, _qemu_command, _readonly_image


def _qemu_pids() -> set[int]:
    output = subprocess.check_output(["tasklist.exe", "/fo", "csv", "/nh"], text=True, timeout=20)
    return {int(row[1]) for row in csv.reader(output.splitlines())
            if row and row[0].lower().startswith("qemu-system-")}


def _live_command(pid: int, owner_pid: int) -> tuple[float, float, list[str]]:
    try:
        import psutil
    except ImportError:
        raise ValueError("Live custody readback requires the Harness host's pinned psutil") from None

    try:
        process, owner = psutil.Process(pid), psutil.Process(owner_pid)
        with process.oneshot():
            created, reported_owner = process.create_time(), process.ppid()
            command = [str(Path(process.exe()).resolve(strict=True)), *process.cmdline()[1:]]
        owner_created = owner.create_time()
        owner_args = owner.cmdline()
        owner_module = owner_args.index("-m") + 1
        if (reported_owner == owner_pid and created >= owner_created > 0
                and all(math.isfinite(value) for value in (created, owner_created))
                and owner_args[owner_module:owner_module + 2] == ["emule_test_harness.portable_guest_replay", "armv7"]
                and process.is_running() and owner.is_running()):
            return created, owner_created, command
    except (OSError, ValueError, psutil.Error):
        pass
    raise ValueError("QEMU or its recorded owner is no longer the same live process")


def _receipt(root: Path) -> dict:
    lease = root / LEASE_NAME
    path = lease / QEMU_CUSTODY_NAME
    if (path.resolve(strict=True) != path or not lease.is_dir()
            or not stat.S_ISREG(path.lstat().st_mode)):
        raise ValueError("Peer custody must be a regular record inside its active lease")
    with path.open("rb") as stream:
        raw = stream.read(16 * 1024 + 1)
    if len(raw) > 16 * 1024:
        raise ValueError("Peer custody record exceeds the readback size bound")
    obj = json.loads(raw)
    if (not isinstance(obj, dict) or obj.get("schema") != QEMU_CUSTODY_SCHEMA
            or any(type(obj.get(key)) is not int or obj[key] <= 0 for key in ("pid", "ownerPid"))
            or any(type(obj.get(key)) not in (int, float) for key in ("processCreatedAt", "ownerCreatedAt"))
            or type(obj.get("diskNumber")) is not int
            or obj["pid"] == obj["ownerPid"] or obj.get("volumeRoot") != str(root)
            or not isinstance(obj.get("mediaPaths"), list) or not obj["mediaPaths"]
            or any(not isinstance(value, str) for value in obj["mediaPaths"])):
        raise ValueError("Peer custody record does not name a valid process, owner and media set")
    return obj


def _command_media(command: list[str], output: Path) -> tuple[set[Path], Path]:
    qemu = Path(command[0])
    if qemu.stem.lower() != "qemu-system-arm":
        raise ValueError("Peer command is outside the supported portable ARMv7 replay")

    def value(flag: str) -> str:
        return command[command.index(flag) + 1]

    try:
        drive = value("-drive").split(",file=", 1)[1].replace(",,", ",")
        serial = value("-serial").removeprefix("file:")
        raw = [Path(drive), Path(value("-kernel")), Path(value("-initrd")), Path(serial)]
        if not all(path.is_absolute() for path in raw):
            raise ValueError("Relative file binding")
        overlay, kernel, initrd, console = [path.resolve(strict=True) for path in raw]
        pins = {"qemu": Input(qemu, ""), "kernel": Input(kernel, ""), "initrd": Input(initrd, "")}
        expected = [_qemu_command("armv7", pins, overlay, console, armv7_admission=admission)
                    for admission in (False, True)]
    except (IndexError, OSError, ValueError):
        raise ValueError("Peer command does not bind its portable ARMv7 media") from None
    if command not in expected or not console.is_relative_to(output):
        raise ValueError("Peer command or console path differs from a maintained portable ARMv7 replay")
    return {overlay, kernel, initrd}, console


def _validate_peer(root: Path, identity: tuple[str, int], active: set[int], output: Path,
                   disk_numbers: set[int]) -> dict:
    record = _receipt(root)
    pid, owner = record["pid"], record["ownerPid"]
    if pid not in active:
        raise ValueError("Peer custody is stale or its process is unknown")
    created, owner_created, command = _live_command(pid, owner)
    digest = qemu_command_sha256(command)
    if (record.get("processCreatedAt"), record.get("ownerCreatedAt"), record.get("executable"),
            record.get("commandSha256"), record.get("volumeId"), record.get("diskNumber")) != (
            created, owner_created, command[0], digest, *identity,
    ):
        raise ValueError("Peer custody does not match its live process, command or physical volume")
    attached, console = _command_media(command, output)
    paths = {Path(raw) for raw in record["mediaPaths"]}
    if (len(paths) != 4 or len(record["mediaPaths"]) != 4 or not attached < paths
            or any(not path.is_relative_to(root) or path.resolve(strict=True) != path or not path.is_file()
                   or _physical_volume(path) != identity for path in paths)
            or _physical_volume(console)[1] in disk_numbers):
        raise ValueError("Peer custody does not cover its same-disk media and separate managed console")
    if not _readonly_image(next(iter(paths - attached))):
        raise ValueError("Peer custody must retain the one sealed immutable ARMv7 base")
    if (record != _receipt(root) or (created, owner_created, command) != _live_command(pid, owner)
            or _physical_volume(root) != identity):
        raise ValueError("Peer custody changed during observation")
    return {"pid": pid, "diskNumber": identity[1], "commandSha256": digest, "declaredMediaFiles": len(paths)}


def observe_disjoint_custody(inventory: Path, selected: Path, protected: Path, peers: list[Path],
                             output: Path) -> dict:
    if any(not path.is_absolute() for path in (inventory, selected, protected, *peers)):
        raise ValueError("Supply explicit absolute inventory and lease paths")
    roles = _inventory_volumes(inventory)
    roots = [path.resolve(strict=True) for path in (selected, protected, *peers)]
    if (not peers or len(set(roots)) != len(roots) or any(path not in roles or not path.is_dir() for path in roots)
            or any(child.is_relative_to(parent) for child in roots for parent in roots if child != parent)):
        raise ValueError("Select distinct non-nested lease roots explicitly listed in the operator inventory")
    reservations = {path for path, role in roles.items() if isinstance(role, str) and "windows x86" in role.lower()}
    if reservations != {roots[1]}:
        raise ValueError("Supply the inventory's exact protected Windows x86 lease root")
    identities = [_physical_volume(path) for path in roots]
    disks = {disk for _, disk in identities}
    if len(disks) != len(roots) or len({volume for volume, _ in identities}) != len(roots):
        raise ValueError("Selected, peer and protected roots must resolve to separate physical disks")
    for root in roots[:2]:
        if os.path.lexists(root / LEASE_NAME):
            raise ValueError("Selected or protected Windows x86 disk has an active or unresolved lease")
    active = _qemu_pids()
    evidence = [_validate_peer(root, identity, active, output, disks)
                for root, identity in zip(roots[2:], identities[2:], strict=True)]
    if ({peer["pid"] for peer in evidence} != active or len(evidence) != len(active)
            or active != _qemu_pids() or any(os.path.lexists(root / LEASE_NAME) for root in roots[:2])
            or identities != [_physical_volume(path) for path in roots]):
        raise ValueError("Observed QEMU processes, protected reservation or physical roots changed or are unknown")
    return {"schema": "emulebb.windows-qemu-disjoint-custody/1", "status": "observed",
            "launchAuthorized": False, "selectedDisk": identities[0][1], "protectedDisk": identities[1][1],
            "peers": evidence}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("inventory", "selected-volume", "protected-volume"):
        parser.add_argument(f"--{name}", required=True, type=Path)
    parser.add_argument("--peer-volume", action="append", required=True, type=Path)
    args = parser.parse_args()
    if os.name != "nt" or os.environ.get("GITHUB_ACTIONS") == "true":
        parser.error("Live custody readback runs only on the local Windows host")
    try:
        result = observe_disjoint_custody(args.inventory, args.selected_volume, args.protected_volume,
                                          args.peer_volume, get_workspace_output_root().resolve(strict=True))
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as error:
        parser.error(str(error))
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
