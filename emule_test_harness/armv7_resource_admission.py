"""Probe the 256 MiB resource environment from the disposable ARMv7 guest."""

from __future__ import annotations

import ctypes
import errno
import json
from math import isfinite
import os
from pathlib import Path
import platform
import re
import sys
from tempfile import TemporaryFile

from .rust_cgroup_budget import CPU_THROTTLE_COUNTERS, matches_target, sample_budget


SCHEMA = "emulebb.armv7-resource-admission/1"
MEDIA_SCOPE = "armv7-resource-admission"
GUEST_ENTRYPOINT = "armv7-resource-admission.pyz"
REGRESSION_MODE = "regression-256"
OVERLAP_REGRESSION_MODE = "regression-256-overlap"
REGRESSION_MODES = (REGRESSION_MODE, OVERLAP_REGRESSION_MODE)
OVERLAP_PEER_ALLOWANCE_SECONDS = 5 * 60
OVERLAP_PAYLOAD_BYTES = 9_912_320
REGRESSION_SCHEMA = "emulebb.armv7-resource-regression/1"
REGRESSION_SECONDS = 1800
MEMORY_BYTES = 256 * 1024**2
CPU_PERIOD_MICROS = 100_000
LOW_DISK_BYTES = 4 * 1024**2
LOW_DISK_INODES = 64
REGRESSION_BUDGET = {"memoryMaxBytes": MEMORY_BYTES, "swapMaxBytes": 0, "cpuQuotaMicros": CPU_PERIOD_MICROS,
                     "cpuPeriodMicros": CPU_PERIOD_MICROS, "observationSeconds": REGRESSION_SECONDS}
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


def enter_guest_budget(libc, leaf: Path, *, uid: int, gid: int) -> None:
    """Put the calling process and its descendants in the private guest budget."""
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
    os.setgid(gid)
    os.setuid(uid)
    _checked(libc.prctl, _PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)


def _worker(libc, leaf: Path) -> dict:
    enter_guest_budget(libc, leaf, uid=WORKER_ID, gid=WORKER_ID)
    return _observe_worker()


def prepare_guest_budget(libc) -> Path:
    """Mount a clean cgroup hierarchy in the disposable ARMv7 guest."""
    if not Path("/proc/self/cgroup").is_file() or not _CGROUP.is_dir() or _CGROUP.is_mount():
        raise RuntimeError("ARMv7 resource proof needs procfs and a fresh cgroup2 mountpoint")
    _mount(libc, b"cgroup2", _CGROUP, flags=_MS_NOSUID | _MS_NODEV | _MS_NOEXEC)
    return _configure_leaf(_CGROUP)


def guest_oom_events(leaf: Path) -> dict[str, int]:
    events = dict(line.split() for line in (leaf / "memory.events").read_text(encoding="ascii").splitlines())
    return {key: int(events[key]) for key in ("oom", "oom_kill", "oom_group_kill")}


def run_admission() -> dict:
    """Check the real guest kernel without starting the mixed workload or a daemon.

    Call only from the sealed boot entrypoint before any package execution.
    The guest supervisor must supply a mounted procfs and an unused cgroup mountpoint.
    """
    if sys.platform != "linux" or platform.machine() != "armv7l" or os.getpid() != 1 or os.getuid() != 0:
        raise RuntimeError("ARMv7 admission requires the disposable Linux guest init process")
    libc = ctypes.CDLL(None, use_errno=True)
    leaf = prepare_guest_budget(libc)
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
    if any(guest_oom_events(leaf).values()):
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


def require_catalog_overlap(witness: dict, *, job_id: str, file_hash: str) -> None:
    """Require the admitted job to wait on and publish after the same odd catalog cut."""
    try:
        epoch = witness["armedRootEpoch"]
        waiting, published = witness["wait"], witness["publication"]
        settled = witness["settledRootEpoch"]
        publish_epoch = published["publishedRootEpoch"]
        catalog = witness["catalog"]
        reads = witness["readPressure"]
        expected = {"jobId": job_id, "fileHash": file_hash, "rootEpoch": epoch, "generation": waiting["generation"]}
        if (type(epoch) is not int or epoch < 1 or epoch % 2 != 1 or type(settled) is not int or settled != epoch + 1
                or type(waiting["generation"]) is not int or waiting["generation"] < 0
                or waiting != expected or published != {**expected, "publishedRootEpoch": publish_epoch}
                or type(publish_epoch) is not int or publish_epoch < settled or publish_epoch % 2 != 0
                or catalog["sharedFilesTotal"] != 1000 or catalog["completionSource"] != "structuredLog"
                or catalog["physicalFilesScanned"] != 2000
                or catalog["running"] is not False or catalog["pending"] is not False
                or set(reads) != {"/library/scan", "/library/files"}):
            raise ValueError("Incomplete causal MD4/catalog overlap evidence")
        for item in reads.values():
            busy, recovered = item.get("busyResponses", 0), item.get("recoveredReads", 0)
            successes = item["successfulReads"]
            if (type(successes) is not int or successes < 1 or type(busy) is not int or type(recovered) is not int
                    or not 0 <= recovered <= min(busy, successes) or "unrecoveredBusySeconds" in item
                    or (busy and (recovered < 1 or item.get("httpStatus") != 503
                                  or item.get("errorCode") != "PERSISTENCE_BUSY"
                                  or not 0 <= item["maxBusySeconds"] <= 10))):
                raise ValueError("Catalog persistence readback did not settle")
    except (KeyError, TypeError, ValueError) as error:
        raise ValueError("Invalid ARMv7 MD4/catalog overlap evidence") from error


def require_multipart_overlap(witness: dict, *, separate_disk_job: str) -> None:
    """Match the post-hydration wire and persisted MD4 evidence to owned delivery."""
    job, file_hash = witness["jobId"], witness["fileHash"]
    require_catalog_overlap(witness, job_id=job, file_hash=file_hash)
    admitted = witness["admissionAttempts"]
    created = {"attempt": len(admitted), "hash": file_hash, "id": job, "httpStatus": 201,
               "state": "stopped", "category": None}
    if (job == separate_disk_job or not 1 <= len(admitted) <= 5 or admitted[-1] != created
            or any(row.get("hash") != file_hash or row.get("attempt") != index
                   or row.get("httpStatus") != 503 or row.get("errorCode") != "PERSISTENCE_BUSY"
                   or "id" in row for index, row in enumerate(admitted[:-1], 1))):
        raise ValueError("The multipart overlap requires one new distinct stopped job")
    part_hashes, before, sha256 = witness["partHashes"], witness["hydration"], witness["payloadSha256"]
    if (re.fullmatch(r"[a-f0-9]{32}", file_hash) is None or re.fullmatch(r"[a-f0-9]{64}", sha256) is None
            or not isinstance(part_hashes, list) or len(part_hashes) != 2
            or any(re.fullmatch(r"[a-f0-9]{32}", part) is None for part in part_hashes)
            or (before["jobId"], before["fileHash"], before["generation"]) != (job, file_hash, witness["wait"]["generation"])
            or any(type(before[key]) is not int or before[key] <= 0 for key in ("storagePathId", "selectedTempPathId"))
            or before["md4Acquired"] is not False or before["partHashes"] != []
            or witness["persistedHashset"] != {**before, "md4Acquired": True, "partHashes": part_hashes}
            or witness["hashsetRequestReady"] is not True or witness["hashsetReleased"] is not True
            or witness["servedBytes"] != OVERLAP_PAYLOAD_BYTES or witness["payloadBytes"] != OVERLAP_PAYLOAD_BYTES
            or witness["membershipFixture"] != {"watcherDisabled": True, "aliasFiles": 1000, "aliasesMoved": 1000}
            or any(witness["preparedCatalog"].get(key) != witness["catalog"][key] for key in (
                "sharedFilesTotal", "physicalFilesScanned", "running", "pending", "completionSource",
            ))
            or witness["delivery"] != {"jobId": job, "fileHash": file_hash, "ownership": "owned", "sha256": sha256}
            or witness["jobRetired"] is not True or witness["watcherRestored"] is not True
            or witness["baselineRestored"]["ok"] is not True):
        raise ValueError("The multipart overlap must retain exact hydration, publication and delivery")


def require_delivery_retry(disk: dict) -> None:
    """Match the exact failed generation to the one accepted retry of that job."""
    delivery = disk["delivery"]
    job, generation = delivery["jobId"], disk["daemonFailure"]["generation"]
    if (not isinstance(generation, str) or not re.fullmatch(r"[1-9][0-9]{0,18}", generation)
            or int(generation) > 2**63 - 1
            or disk["daemonFailure"] != {"code": "DELIVERY_FAILED", "errno": errno.ENOSPC,
                                        "payloadVerified": True, "jobId": job, "hash": delivery["hash"],
                                        "generation": generation}
            or disk["deliveryRetryRequest"] != {"retryDelivery": {"id": job, "generation": generation}}
            or disk["deliveryRetry"] != {"id": job, "status": "accepted", "httpStatus": 202}):
        raise ValueError("Incomplete ARMv7 generation-scoped delivery retry")


def require_regression(report: dict | None, media: dict) -> None:
    """Require the distinct 30-minute workload proof, independent of boot success."""
    if not isinstance(report, dict) or not all(report.get(key) == media[key] for key in (
        "sourceSha", "harnessSha", "packageSha256", "manifestSha256", "sbomSha256",
    )):
        raise ValueError("ARMv7 regression receipt differs from the selected sealed archive")
    expected = {
        "schema": REGRESSION_SCHEMA, "status": "passed", "guestMachine": "armv7l",
        "profile": REGRESSION_MODE, "workerExit": 0,
        "supervisorOomEvents": {"oom": 0, "oom_kill": 0, "oom_group_kill": 0},
    }
    if (any(report.get(key) != value for key, value in expected.items())
            or report.get("publicationEligible") is not False or report.get("packageSmokeExecuted") is not False
            or report.get("mixedWorkloadExecuted") is not True):
        raise ValueError("ARMv7 regression did not complete within the selected resource profile")
    mode = media.get("mode", REGRESSION_MODE)
    if mode not in REGRESSION_MODES or report.get("mode", REGRESSION_MODE) != mode:
        raise ValueError("ARMv7 regression evidence does not match the selected workload mode")
    try:
        campaign = report["campaign"]
        kernel = campaign["kernelResourceBudget"]
        before, after = kernel["before"], kernel["after"]
        transfer = campaign["transfer"]
        watcher = transfer["watcherDuringPayload"]
        disk = campaign["boundedFilesystem"]
        catalog = disk["receiverCatalog"]
        require_delivery_retry(disk)
        if (campaign["status"] != "passed" or campaign["acceptance"]["ok"] is not True
                or campaign["firstBlocker"] is not None or campaign["profile"] != REGRESSION_MODE
                or campaign["target"] != "armv7-unknown-linux-gnueabihf"
                or (campaign["sourceSha"], campaign["archiveSha256"]) != (media["sourceSha"], media["packageSha256"])
                or campaign["capacityTarget"] != {"libraryFiles": 1000, "memoryBytes": MEMORY_BYTES,
                                                  "retainedJobs": 1000, "incompleteJobs": 20,
                                                  "observationSeconds": REGRESSION_SECONDS}
                or campaign["initialCatalog"] != 1000 or campaign["retainedDownloadFixture"]["ok"] is not True
                or campaign["retainedAfterLowDisk"]["ok"] is not True
                or not isfinite(campaign["observationSeconds"]) or campaign["observationSeconds"] < REGRESSION_SECONDS
                or type(campaign["sustainedRestSamples"]) is not int or campaign["sustainedRestSamples"] < 2
                or campaign["receiverShutdown"]["method"] != "rest" or campaign["receiverShutdown"]["exitCode"] != 0
                or kernel["ok"] is not True or kernel["checks"] != {"sameScope": True, "limitsUnchanged": True,
                                                                  "noOomEvents": True}
                or before["scopeIdentity"] != after["scopeIdentity"]
                or any(sample["scope"] != "campaign-process-tree" or any(sample[key] != REGRESSION_BUDGET[key]
                       for key in ("memoryMaxBytes", "swapMaxBytes", "cpuQuotaMicros", "cpuPeriodMicros"))
                       or any(sample[count] != 0 for count in ("oom", "oomKill", "oomGroupKill"))
                       for sample in (before, after))
                or set(kernel["cpuThrottlingDelta"]) != set(CPU_THROTTLE_COUNTERS)
                or any(type(value) is not int or value < 0 for value in kernel["cpuThrottlingDelta"].values())
                or transfer["ok"] is not True or transfer["libraryPaging"]["completedTraversals"] < 1
                or watcher["watcherRemovalVerified"] is not True
                or watcher["verifiedBytesAfter"] <= watcher["verifiedBytesBefore"]
                or not transfer["partialBeforeRestart"] or transfer["partialBeforeRestart"] != transfer["partialAfterRestart"]
                or transfer["delivery"] != {"state": "completed", "ownership": "owned",
                                            "verifiedSha256": transfer["payloadSha256"]}
                or transfer["retirement"] != {"jobAbsent": True, "libraryPresent": False, "outputExists": False}
                or catalog["sharedFilesTotal"] != 1000 or catalog["completionSource"] != "structuredLog"
                or catalog["running"] is not False or catalog["pending"] is not False
                or disk["before"]["totalBytes"] != LOW_DISK_BYTES or disk["before"]["totalInodes"] != LOW_DISK_INODES
                or disk["pressureErrno"] != errno.ENOSPC or disk["exhausted"]["availableInodes"] != 0
                or disk["recovered"] is not True or disk["delivery"]["reusedJob"] is not True
                or disk["expectedSha256"] != disk["delivery"]["sha256"]):
            raise ValueError("Incomplete ARMv7 mixed workload evidence")
        if mode == OVERLAP_REGRESSION_MODE:
            if campaign["overlapPeerAllowanceSeconds"] != OVERLAP_PEER_ALLOWANCE_SECONDS:
                raise ValueError("ARMv7 overlap requires its verified local peer allowance")
            require_multipart_overlap(campaign["multipartOverlap"], separate_disk_job=disk["delivery"]["jobId"])
    except (KeyError, TypeError, ValueError) as error:
        raise ValueError("Invalid ARMv7 mixed workload evidence") from error
