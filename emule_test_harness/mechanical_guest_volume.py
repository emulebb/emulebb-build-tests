"""Share one physical guest disk between local host launchers."""

from contextlib import contextmanager
import hashlib
import json
import math
import os
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Iterator

from .paths import exclusive_file_lock
from .rust_shared_library_storage import _windows_volume_identity
from .vm_lab_inventory import INVENTORY, default_volume, load_inventory, run_directory, workload_volume


VOLUME_ROOT_ENV = "EMULEBB_MECHANICAL_VOLUME_ROOT"
LEASE_NAME = ".emulebb-guest-volume.lease"
QEMU_CUSTODY_NAME = "qemu-custody.json"
QEMU_CUSTODY_SCHEMA = "emulebb.windows-qemu-disk-custody/1"


def configured_volume(
    *, required: bool = False, workload: str | None = None, workspace: Path | None = None,
) -> Path | None:
    """Validate the disk actually used by a named workload or a default-volume guest."""
    if workspace is None and os.environ.get("EMULEBB_WORKSPACE_ROOT"):
        workspace = Path(os.environ["EMULEBB_WORKSPACE_ROOT"]).resolve(strict=True)
    if workspace is not None and os.path.lexists(workspace / INVENTORY):
        inventory = load_inventory(workspace)
        if workload:
            return workload_volume(workspace, inventory, workload)[1]
        volume = inherited_volume(required=True)
        assert volume is not None
        return default_volume(workspace, inventory, volume)
    return inherited_volume(required=required)


def inherited_volume(*, required: bool = False) -> Path | None:
    """Read the default for comparison. Use configured_volume before accessing a disk."""
    value = os.environ.get(VOLUME_ROOT_ENV)
    if not value and not required:
        return None
    if not value or not Path(value).is_absolute():
        raise ValueError(f"Configure {VOLUME_ROOT_ENV} as an existing absolute directory")
    try:
        volume = Path(value).resolve(strict=True)
    except (OSError, RuntimeError):
        raise ValueError(f"Configure {VOLUME_ROOT_ENV} as an existing absolute directory") from None
    if volume != Path(value) or not volume.is_dir():
        raise ValueError(f"Configure {VOLUME_ROOT_ENV} as an existing absolute directory")
    return volume


def local_media_volume(destination: Path, workspace: Path, output: Path, inputs: list[Path]) -> Path:
    """Select one local media volume with no inputs on another mechanical disk."""
    volume = configured_volume(required=True, workspace=workspace)
    assert volume is not None
    if (volume.is_relative_to(workspace) or workspace.is_relative_to(volume)
            or not destination.is_relative_to(volume)):
        raise ValueError("Put the diagnostic media on the selected mechanical volume outside sources")
    if any(not (path.is_relative_to(volume) or path.is_relative_to(output))
           for path in (item.resolve(strict=True) for item in inputs)):
        raise ValueError("Keep media inputs on the selected volume or under the managed output root")
    return volume


@contextmanager
def mechanical_volume_lease(volume: Path, *, read_only: bool = False) -> Iterator[Path]:
    """Hold the disk for a guest operation or read-only preflight.

    Use read_only only when the holder cannot launch a guest or write scratch data.
    Otherwise the owner must raise if a guest may still be active or cleanup failed.
    """
    lease = volume / LEASE_NAME
    try:
        # WHY: One atomic directory creation is observed through both host and
        # guest mounts of the same filesystem and survives loss of the runner.
        lease.mkdir()
    except FileExistsError:
        raise RuntimeError("The mechanical guest volume is already leased or awaiting recovery") from None
    try:
        yield lease
    except BaseException:
        if read_only:
            lease.rmdir()
        raise
    else:
        lease.rmdir()


def _windows_qemu_identity(pid: int, command: list[str]) -> tuple[float, float] | None:
    import psutil

    try:
        process = psutil.Process(pid)
        with process.oneshot():
            created = process.create_time()
            if (process.ppid() != os.getpid() or Path(process.exe()).resolve(strict=True) != Path(command[0])
                    or process.cmdline()[1:] != command[1:]):
                return None
        owner_started = psutil.Process(os.getpid()).create_time()
        if not process.is_running():
            return None
    except (OSError, ValueError, psutil.Error):
        return None
    if not all(math.isfinite(start) and start > 0 for start in (created, owner_started)) or created < owner_started:
        return None
    return created, owner_started


def qemu_command_sha256(command: list[str]) -> str:
    return hashlib.sha256(json.dumps(command, ensure_ascii=True).encode("ascii")).hexdigest()


def record_windows_qemu_custody(lease: Path, pid: int, command: list[str], media_paths: list[Path]) -> Path | None:
    """Record an exactly attributed child and its full declared media set under the owned lease."""
    if os.name != "nt":
        return None
    if lease.name != LEASE_NAME or not lease.is_dir() or lease.resolve(strict=True) != lease:
        raise ValueError("QEMU custody requires the owned physical-volume lease")
    volume = lease.parent
    paths = sorted({path.resolve(strict=True) for path in media_paths})
    if not paths or any(not path.is_relative_to(volume) or not path.is_file() for path in paths):
        return None
    _, volume_id, disk_number = _windows_volume_identity(volume, require_single_disk=True)
    if not volume_id or disk_number is None or any(
        _windows_volume_identity(path, require_single_disk=True)[1:] != (volume_id, disk_number) for path in paths
    ):
        return None
    process = _windows_qemu_identity(pid, command)
    if process is None:
        return None
    receipt = {
        "schema": QEMU_CUSTODY_SCHEMA, "pid": pid, "processCreatedAt": process[0],
        "ownerPid": os.getpid(), "ownerCreatedAt": process[1], "executable": command[0],
        "commandSha256": qemu_command_sha256(command), "volumeRoot": str(volume), "volumeId": volume_id,
        "diskNumber": disk_number, "mediaPaths": [str(path) for path in paths],
    }
    destination = lease / QEMU_CUSTODY_NAME
    with TemporaryDirectory(prefix="record-", dir=lease) as temporary:
        staged = Path(temporary) / QEMU_CUSTODY_NAME
        with staged.open("x", encoding="utf-8", newline="\n") as stream:
            json.dump(receipt, stream, sort_keys=True)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        # WHY: Publish one complete record without overwriting prior custody.
        os.link(staged, destination)
    return destination


@contextmanager
def local_or_hosted_disk_lease(output: Path, workspace: Path, work_dir: Path) -> Iterator[bool]:
    """Serialize a local guest on the physical volume or a hosted guest on its runner."""
    if not os.path.lexists(workspace / INVENTORY):
        if (os.environ.get("GITHUB_ACTIONS") != "true" or os.environ.get(VOLUME_ROOT_ENV)
                or work_dir.resolve() != work_dir or not work_dir.is_relative_to(output) or work_dir == output):
            raise ValueError("Use a registered local VM lab or a GitHub Actions disk under the runner output")
        with exclusive_file_lock(output / ".qemu-guest-disk.lock", busy_message="Wait for the active QEMU disk replay"):
            yield False
        return
    inherited = inherited_volume(required=True)
    assert inherited is not None
    volume = default_volume(workspace, load_inventory(workspace), inherited)
    if work_dir != run_directory(volume, work_dir.name):
        raise ValueError("Place local guest disks in emulebb-lab/runs/<run-id> on the selected mechanical volume")
    with mechanical_volume_lease(volume):
        yield True
