"""Resolve local VM placement and historical references from the operator inventory."""

import json
from pathlib import Path
import re
import shutil

from .rust_shared_library_storage import _windows_volume_identity


INVENTORY = Path("workspaces/.local/vm-lab/vm-io-volumes.local.json")
SCHEMA = "emulebb.vm-io-volume-inventory/2"
BSD_MEDIA = Path("emulebb-lab/media/bsd")
BSD_BASES = Path("emulebb-lab/bases/bsd")


def load_inventory(workspace: Path) -> dict:
    """Read the single workspace-local inventory."""
    path = workspace / INVENTORY
    try:
        if path.resolve(strict=True) != path:
            raise ValueError("Keep the VM lab inventory at its workspace-local path")
        payload = json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError) as error:
        raise ValueError(f"Cannot read the VM lab inventory at {INVENTORY}") from error
    if not isinstance(payload, dict) or payload.get("schema") != SCHEMA:
        raise ValueError(f"The VM lab inventory must use {SCHEMA}")
    return payload


def workload_volume(workspace: Path, inventory: dict, workload: str) -> tuple[str, Path]:
    """Resolve the single registered volume assigned to a workload."""
    assignments = inventory.get("workloads")
    volume_id = assignments.get(workload) if isinstance(assignments, dict) else None
    return _registered_volume(workspace, inventory, volume_id, workload)


def default_volume(workspace: Path, inventory: dict, inherited: Path) -> Path:
    """Check the default disk without borrowing an unrelated workload assignment."""
    volumes = inventory.get("volumes")
    if not isinstance(volumes, dict):
        raise ValueError("Register the default mechanical volume in the VM lab inventory")
    matches = [key for key, row in volumes.items() if isinstance(row, dict)
               and isinstance(row.get("root"), str) and Path(row["root"]) == inherited]
    if len(matches) != 1:
        raise ValueError("Select exactly one registered default mechanical volume")
    if "storage" in inventory:
        default = inventory["storage"].get("environment", {}).get("EMULEBB_MECHANICAL_VOLUME_ROOT")
        if not default or Path(default) != inherited:
            raise ValueError("The inherited mechanical volume disagrees with the registered default")
    return _registered_volume(workspace, inventory, matches[0], "default mechanical volume")[1]


def _registered_volume(workspace: Path, inventory: dict, volume_id: str | None, workload: str) -> tuple[str, Path]:
    volumes = inventory.get("volumes")
    row = volumes.get(volume_id) if isinstance(volumes, dict) and isinstance(volume_id, str) else None
    if not isinstance(row, dict) or not isinstance(row.get("root"), str) or not row.get("owner"):
        raise ValueError(f"Assign {workload} to a registered, owned VM lab volume")
    path = Path(row["root"])
    if not path.is_absolute():
        raise ValueError(f"VM lab volume {volume_id} requires an absolute root")
    try:
        root = path.resolve(strict=True)
    except OSError as error:
        raise ValueError(f"VM lab volume {volume_id} is unavailable") from error
    if root != path or not root.is_dir() or root.is_relative_to(workspace) or workspace.is_relative_to(root):
        raise ValueError(f"VM lab volume {volume_id} requires an existing directory outside the workspace")
    # WHY: replay and package launchers also call this resolver directly.
    # Verify the assigned disk after remounts before planning any new run.
    if "storage" in inventory:
        storage = inventory["storage"]
        pin = storage.get("identities", {}).get(volume_id, {})
        mount, uid, number = _windows_volume_identity(root, require_single_disk=True)
        if not uid or number is None or uid != pin.get("volumeId") or str(mount) != pin.get("mount"):
            raise ValueError(f"Unexpected physical disk for {workload}")
        usage = shutil.disk_usage(root)
        reserve = storage.get("reservePercent", 0)
        if not 10 <= reserve < 100 or usage.free * 100 <= usage.total * reserve:
            raise ValueError(f"Insufficient free space reserve for {workload}")
    return volume_id, root


def run_directory(volume: Path, run_id: str) -> Path:
    """Plan a fresh run directory without creating it."""
    if re.fullmatch(r"[a-z0-9][a-z0-9-]*", run_id) is None:
        raise ValueError("VM lab run IDs must use lowercase letters, digits, and hyphens")
    path = volume / "emulebb-lab" / "runs" / run_id
    if path.resolve() != path or path.exists():
        raise ValueError("Use a fresh VM lab run directory on the selected volume")
    if any(parent.exists() and not parent.is_dir() for parent in (path.parent, path.parent.parent)):
        raise ValueError("The registered VM lab run directory is blocked by a file")
    return path


def legacy_proof(inventory: dict, proof_id: str) -> Path:
    """Resolve a historical path for reference without using it as a destination."""
    proofs = inventory.get("legacyProofs")
    row = proofs.get(proof_id) if isinstance(proofs, dict) else None
    if not isinstance(row, dict) or not isinstance(row.get("path"), str):
        raise ValueError(f"Unknown local VM lab proof {proof_id}")
    path = Path(row["path"])
    if not path.is_absolute() or not path.exists():
        raise ValueError(f"Local VM lab proof {proof_id} is unavailable")
    return path.resolve(strict=True)
