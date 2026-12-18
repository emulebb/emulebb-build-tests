"""Probe the 256 MiB resource environment from the disposable ARMv7 guest."""

from __future__ import annotations

import ctypes
import json
import os
from pathlib import Path
import platform
import sys
from tempfile import TemporaryFile

from .rust_cgroup_budget import CPU_THROTTLE_COUNTERS, matches_target, sample_budget


SCHEMA = "emulebb.armv7-resource-admission/1"
MEDIA_SCOPE = "armv7-resource-admission"
GUEST_ENTRYPOINT = "armv7-resource-admission.pyz"
MEMORY_BYTES = 256 * 1024**2
CPU_PERIOD_MICROS = 100_000
LOW_DISK_BYTES = 4 * 1024**2
LOW_DISK_INODES = 64
WORKER_ID = 65534
_CGROUP = Path("/sys/fs/cgroup")
_LOW_DISK = Path("/emulebb-low-disk")
_MAX_REPORT_BYTES = 8192
_CLONE_NEWCGROUP = 0x02000000
_CLONE_NEWNS = 0x00020000
_MS_RDONLY = 1
_MS_NOSUID = 2
_MS_NODEV = 4
_MS_NOEXEC = 8
_MS_REC = 16384
_MS_PRIVATE = 1 << 18
_PR_SET_NO_NEW_PRIVS = 38


def _checked(operation, *args) -> None:
    if operation(*args) != 0:
        errno = ctypes.get_errno()
        raise OSError(errno, os.strerror(errno), operation.__name__)


def _mount(libc, kind: bytes | None, path: Path, *, flags: int = 0, options: bytes | None = None) -> None:
    _checked(libc.mount, kind, os.fsencode(path), kind, ctypes.c_ulong(flags), options)


def _configure_leaf(root: Path) -> Path:
    controllers = set((root / "cgroup.controllers").read_text(encoding="ascii").split())
    if not {"cpu", "memory"} <= controllers:
        raise RuntimeError("ARMv7 guest is missing the cgroup v2 CPU or memory controller")
    (root / "cgroup.subtree_control").write_text("+cpu +memory", encoding="ascii")
    leaf = root / "emulebb-admission"
    leaf.mkdir()
    (leaf / "cpu.max").write_text(f"{CPU_PERIOD_MICROS} {CPU_PERIOD_MICROS}", encoding="ascii")
    (leaf / "memory.max").write_text(str(MEMORY_BYTES), encoding="ascii")
    (leaf / "memory.swap.max").write_text("0", encoding="ascii")
    return leaf


def _check_worker_report(report: dict) -> None:
    memory = report["kernelBudget"]
    if (report["uid"] != WORKER_ID or report["gid"] != WORKER_ID or report["supplementaryGroups"] != []
            or report["noNewPrivileges"] is not True or report["cgroupMountReadOnly"] is not True
            or not memory or not matches_target(memory, MEMORY_BYTES)
            or memory["scope"] != "campaign-process-tree"
            or len(memory["scopeIdentity"]) != 2
            or any(type(number) is not int or number < 0 for number in memory["scopeIdentity"])
            or memory["cpuPeriodMicros"] != CPU_PERIOD_MICROS
            or set(memory.get("cpuThrottling", {})) != set(CPU_THROTTLE_COUNTERS)
            or any(memory[count] != 0 for count in ("oom", "oomKill", "oomGroupKill"))):
        raise RuntimeError("ARMv7 worker did not observe the exact private cgroup budget")
    disk = report["lowDisk"]
    if (disk["mount"] is not True or disk["restricted"] is not True or disk["totalBytes"] != LOW_DISK_BYTES
            or disk["totalInodes"] != LOW_DISK_INODES or disk["writable"] is not True
            or disk["availableBytes"] != LOW_DISK_BYTES or disk["availableInodes"] != LOW_DISK_INODES - 1):
        raise RuntimeError("ARMv7 worker did not observe a fresh writable bounded tmpfs")


def _observe_worker() -> dict:
    disk = os.statvfs(_LOW_DISK)
    restricted = os.ST_NOSUID | os.ST_NODEV | os.ST_NOEXEC
    probe = _LOW_DISK / "admission-write"
    with probe.open("xb") as stream:
        stream.write(b"capability")
    probe.unlink()
    privileges = Path("/proc/self/status").read_text(encoding="ascii").splitlines()
    report = {
        "uid": os.getuid(), "gid": os.getgid(), "supplementaryGroups": os.getgroups(),
        "noNewPrivileges": "NoNewPrivs:\t1" in privileges,
        "cgroupMountReadOnly": bool(os.statvfs(_CGROUP).f_flag & os.ST_RDONLY),
        "kernelBudget": sample_budget(),
        "lowDisk": {
            "mount": _LOW_DISK.is_mount(), "writable": True,
            "restricted": disk.f_flag & restricted == restricted,
            "totalBytes": disk.f_blocks * disk.f_frsize, "availableBytes": disk.f_bavail * disk.f_frsize,
            "totalInodes": disk.f_files, "availableInodes": disk.f_favail,
        },
    }
    _check_worker_report(report)
    return report


def _worker(libc, leaf: Path) -> dict:
    # WHY: A cgroup namespace root is fixed at unshare time. Join the leaf first,
    # then remount cgroup2 so the shared sampler sees that root and its own PID.
    (leaf / "cgroup.procs").write_text("0", encoding="ascii")
    _checked(libc.unshare, _CLONE_NEWNS | _CLONE_NEWCGROUP)
    _mount(libc, None, Path("/"), flags=_MS_REC | _MS_PRIVATE)
    _checked(libc.umount, os.fsencode(_CGROUP))
    _mount(libc, b"cgroup2", _CGROUP, flags=_MS_RDONLY | _MS_NOSUID | _MS_NODEV | _MS_NOEXEC)
    _LOW_DISK.mkdir(mode=0o755, exist_ok=True)
    _mount(libc, b"tmpfs", _LOW_DISK, flags=_MS_NOSUID | _MS_NODEV | _MS_NOEXEC,
           options=b"size=4m,nr_inodes=64,mode=1777")
    os.setgroups([])
    os.setgid(WORKER_ID)
    os.setuid(WORKER_ID)
    _checked(libc.prctl, _PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)
    return _observe_worker()


def run_admission() -> dict:
    """Check the real guest kernel without starting the mixed workload or a daemon.

    Call only from the sealed boot entrypoint before any package execution.
    The guest supervisor must supply a mounted procfs and an unused cgroup mountpoint.
    """
    if sys.platform != "linux" or platform.machine() != "armv7l" or os.getpid() != 1 or os.getuid() != 0:
        raise RuntimeError("ARMv7 admission requires the disposable Linux guest init process")
    if not Path("/proc/self/cgroup").is_file() or not _CGROUP.is_dir() or _CGROUP.is_mount():
        raise RuntimeError("ARMv7 admission needs procfs and a fresh cgroup2 mountpoint")
    libc = ctypes.CDLL(None, use_errno=True)
    _mount(libc, b"cgroup2", _CGROUP, flags=_MS_NOSUID | _MS_NODEV | _MS_NOEXEC)
    leaf = _configure_leaf(_CGROUP)
    with TemporaryFile() as output:
        worker = os.fork()
        if worker == 0:
            status = 1
            try:
                output.write(json.dumps(_worker(libc, leaf)).encode("ascii"))
                output.flush()
                status = 0
            except (OSError, RuntimeError, ValueError, KeyError) as error:
                print(f"ARMv7 admission worker: {error}", file=sys.stderr, flush=True)
            finally:
                os._exit(status)
        _, status = os.waitpid(worker, 0)
        if status != 0:
            raise RuntimeError("ARMv7 admission worker failed")
        output.seek(0)
        raw = output.read(_MAX_REPORT_BYTES + 1)
    if not raw or len(raw) > _MAX_REPORT_BYTES:
        raise RuntimeError("ARMv7 admission worker receipt is missing or too large")
    report = json.loads(raw)
    _check_worker_report(report)
    # WHY: The uncapped supervisor can still see a killed child's counters.
    events = dict(line.split() for line in (leaf / "memory.events").read_text(encoding="ascii").splitlines())
    if any(int(events[key]) for key in ("oom", "oom_kill", "oom_group_kill")):
        raise RuntimeError("ARMv7 admission cgroup recorded an OOM")
    return {"schema": SCHEMA, "status": "passed", "guestMachine": "armv7l", "publicationEligible": False,
            "mixedWorkloadExecuted": False, "worker": report}


def require_admission(report: dict | None, *, source: str, harness: str, package: str, manifest: str) -> None:
    """Require the selected package identity and capability-only runtime evidence."""
    expected = {
        "schema": SCHEMA, "status": "passed", "guestMachine": "armv7l",
        "sourceSha": source, "harnessSha": harness, "packageSha256": package, "manifestSha256": manifest,
    }
    if (not isinstance(report, dict) or any(report.get(key) != value for key, value in expected.items())
            or report.get("publicationEligible") is not False or report.get("mixedWorkloadExecuted") is not False):
        raise ValueError("ARMv7 capability receipt differs from the selected package or probe scope")
    try:
        _check_worker_report(report["worker"])
    except (KeyError, TypeError, RuntimeError, ValueError) as error:
        raise ValueError("Invalid ARMv7 worker capability evidence") from error
