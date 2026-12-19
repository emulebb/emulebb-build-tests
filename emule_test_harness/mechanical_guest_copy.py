"""Copy one digest-pinned guest input under both Windows mechanical disk leases."""

from __future__ import annotations

import argparse
from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
from tempfile import TemporaryDirectory

from .mechanical_guest_volume import mechanical_volume_lease
from .paths import get_required_emule_workspace_root, get_workspace_output_root
from .rust_local_ed2k import file_sha256
from .rust_shared_library_storage import _windows_volume_identity


_BLOCK_BYTES = 1024**2
_INVENTORY_BYTES = 64 * 1024


def _inventory_volumes(inventory: Path) -> dict[Path, object]:
    with inventory.open("rb") as stream:
        raw = stream.read(_INVENTORY_BYTES + 1)
    if len(raw) > _INVENTORY_BYTES:
        raise ValueError("The operator volume inventory exceeds the size bound")
    record = json.loads(raw)
    if (not isinstance(record, dict) or record.get("schema") != "emulebb.vm-io-volume-inventory/1"
            or record.get("crossDiskCopiesReserveBoth") is not True
            or record.get("maxIoHeavyOperationsPerPhysicalDisk") != 1
            or not isinstance(record.get("volumes"), list)):
        raise ValueError("Select the operator's mechanical-volume inventory with both-disk reservation")
    roots = {}
    for row in record["volumes"]:
        if not isinstance(row, dict) or not isinstance(row.get("root"), str):
            raise ValueError("The inventory must name each exact absolute lease root")
        root = Path(row["root"])
        if not root.is_absolute():
            raise ValueError("The inventory must name each exact absolute lease root")
        # A separate inventory member can be absent without affecting these two disks.
        roots[root.resolve()] = row.get("preferredWorkload")
    if len(roots) != len(record["volumes"]):
        raise ValueError("The inventory must not name one lease root twice")
    return roots


def _physical_volume(path: Path) -> tuple[str, int]:
    _, volume, disk = _windows_volume_identity(path, require_single_disk=True)
    if not volume or disk is None:
        raise ValueError("The selected path must identify one physical Windows disk")
    return volume, disk


def _fresh(path: Path) -> bool:
    return not path.exists() and not path.is_symlink()


def _source_state(path: Path) -> os.stat_result:
    state = path.lstat()
    if (not stat.S_ISREG(state.st_mode) or getattr(state, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
            or state.st_size <= 0):
        raise ValueError("The source must be one nonempty regular VM input")
    return state


def _copy_and_readback(source: Path, destination: Path, source_state: os.stat_result, expected: str, staged: Path) -> None:
    digest = hashlib.sha256()
    remaining = source_state.st_size
    with source.open("rb") as incoming, staged.open("xb") as outgoing:
        if not os.path.samestat(source_state, os.fstat(incoming.fileno())):
            raise ValueError("The source changed after admission")
        while remaining and (chunk := incoming.read(min(_BLOCK_BYTES, remaining))):
            outgoing.write(chunk)
            digest.update(chunk)
            remaining -= len(chunk)
        if remaining or incoming.read(1) or digest.hexdigest() != expected:
            raise ValueError("Source bytes differ from the pinned SHA-256 or initial size")
        outgoing.flush()
        os.fsync(outgoing.fileno())
    if file_sha256(staged) != expected:
        raise ValueError("Full destination disk readback differs from the pinned SHA-256")
    # WHY: The final name receives the exact checked inode in a no-replace operation.
    os.link(staged, destination)
    staged.unlink()
    destination.chmod(stat.S_IREAD)
    if destination.stat().st_mode & stat.S_IWRITE:
        raise RuntimeError("The copied VM input could not be sealed read-only")


def copy_guest_input(
    *,
    inventory: Path,
    source_root: Path,
    source: Path,
    destination_root: Path,
    destination: Path,
    expected: str,
    receipt: Path,
    workspace: Path,
    output: Path,
) -> None:
    """Admit physical roots and hold both locks through full destination readback."""
    if os.name != "nt" or os.environ.get("GITHUB_ACTIONS") == "true":
        raise ValueError("Mechanical guest copy runs only on the local Windows host")
    if any(not path.is_absolute() for path in (inventory, source_root, source, destination_root, destination, receipt)):
        raise ValueError("Select explicit absolute input and output paths")
    if re.fullmatch(r"[a-f0-9]{64}", expected) is None:
        raise ValueError("Provide the independently selected lowercase source SHA-256")
    roots = _inventory_volumes(inventory)
    source_root, destination_root = [path.resolve(strict=True) for path in (source_root, destination_root)]
    if (source_root not in roots or destination_root not in roots or source_root.is_relative_to(destination_root)
            or destination_root.is_relative_to(source_root)
            or any(not root.is_dir() or root.is_relative_to(workspace) or workspace.is_relative_to(root)
                   for root in (source_root, destination_root))):
        raise ValueError("Select two distinct exact operator lease roots outside sources")
    if not _fresh(destination) or not _fresh(receipt):
        raise ValueError("Use fresh destination and receipt paths")
    source_parent, destination_parent = [path.parent.resolve(strict=True) for path in (source, destination)]
    source, destination, receipt = source_parent / source.name, destination_parent / destination.name, receipt.resolve()
    if (not source.is_relative_to(source_root) or not destination.is_relative_to(destination_root)
            or not receipt.is_relative_to(output) or not receipt.parent.is_dir()
            or ":" in source.name or ":" in destination.name):
        raise ValueError("Keep VM files on their nominated disks and the receipt under the managed output root")
    source_volume = _physical_volume(source_root)
    destination_volume = _physical_volume(destination_root)
    if (source_volume[1] == destination_volume[1] or source_volume[0] == destination_volume[0]
            or _physical_volume(source_parent) != source_volume or _physical_volume(destination_parent) != destination_volume):
        raise ValueError("The selected files and lease roots must be on two different physical disks")
    admission_error = None
    with ExitStack() as leases:
        try:
            held = {root: leases.enter_context(mechanical_volume_lease(root))
                    for root in sorted((source_root, destination_root), key=str)}
            if (_physical_volume(source_root) != source_volume or _physical_volume(destination_root) != destination_volume
                    or _physical_volume(source_parent) != source_volume
                    or _physical_volume(destination_parent) != destination_volume):
                raise ValueError("The selected physical mounts changed while acquiring the disk leases")
            source_state = _source_state(source)
            if not _fresh(destination) or not _fresh(receipt):
                raise ValueError("Use fresh destination and receipt paths")
            if shutil.disk_usage(destination_parent).free < source_state.st_size:
                raise ValueError("The selected destination disk lacks room for the complete VM input")
            scratch = Path(leases.enter_context(TemporaryDirectory(prefix="copy-", dir=held[destination_root])))
        except BaseException as error:
            # No payload I/O has begun. Release any lease acquired before this failed admission.
            admission_error = error
        if admission_error is None:
            _copy_and_readback(source, destination, source_state, expected, scratch / "guest-input.partial")
            with receipt.open("x", encoding="utf-8", newline="\n") as stream:
                json.dump({"schema": "emulebb.mechanical-guest-copy/1", "status": "verified", "bytes": source_state.st_size,
                           "sourceDisk": source_volume[1], "destinationDisk": destination_volume[1],
                           "sha256": expected, "destinationReadOnly": True}, stream, indent=2, sort_keys=True)
                stream.write("\n")
    if admission_error is not None:
        raise admission_error


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    for field in ("inventory", "source-root", "source", "destination-root", "destination", "receipt"):
        parser.add_argument(f"--{field}", type=Path, required=True)
    parser.add_argument("--sha256", required=True, help="Independently selected SHA-256 of the VM input")
    args = parser.parse_args()
    try:
        copy_guest_input(inventory=args.inventory, source_root=args.source_root, source=args.source,
                         destination_root=args.destination_root, destination=args.destination, expected=args.sha256,
                         receipt=args.receipt, workspace=get_required_emule_workspace_root().resolve(strict=True),
                         output=get_workspace_output_root().resolve(strict=True))
    except (OSError, RuntimeError, ValueError) as error:
        parser.error(str(error))
    print(args.receipt)


if __name__ == "__main__":
    main()
