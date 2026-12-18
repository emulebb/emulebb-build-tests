"""Share one physical guest disk between local host launchers."""

from contextlib import contextmanager
import os
from pathlib import Path
from typing import Iterator

from .paths import exclusive_file_lock


VOLUME_ROOT_ENV = "EMULEBB_MECHANICAL_VOLUME_ROOT"
LEASE_NAME = ".emulebb-guest-volume.lease"


def configured_volume(*, required: bool = False) -> Path | None:
    """Resolve the operator-selected local directory shared by disk users."""
    value = os.environ.get(VOLUME_ROOT_ENV)
    if not value and not required:
        return None
    if not value or not Path(value).is_absolute():
        raise ValueError(f"Configure {VOLUME_ROOT_ENV} as an existing absolute directory")
    try:
        volume = Path(value).resolve(strict=True)
    except (OSError, RuntimeError):
        raise ValueError(f"Configure {VOLUME_ROOT_ENV} as an existing absolute directory") from None
    if not volume.is_dir():
        raise ValueError(f"Configure {VOLUME_ROOT_ENV} as an existing absolute directory")
    return volume


def local_media_volume(destination: Path, workspace: Path, output: Path, inputs: list[Path]) -> Path:
    """Select one local media volume with no inputs on another mechanical disk."""
    volume = configured_volume(required=True)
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


@contextmanager
def local_or_hosted_disk_lease(output: Path, workspace: Path, work_dir: Path) -> Iterator[bool]:
    """Serialize a local guest on the physical volume or a hosted guest on its runner."""
    volume = configured_volume()
    if volume is None:
        with exclusive_file_lock(output / ".qemu-guest-disk.lock", busy_message="Wait for the active QEMU disk replay"):
            yield False
        return
    if volume.is_relative_to(workspace) or workspace.is_relative_to(volume) or not work_dir.is_relative_to(volume):
        raise ValueError("Place local guest disks on the selected mechanical volume outside sources")
    with mechanical_volume_lease(volume):
        yield True
