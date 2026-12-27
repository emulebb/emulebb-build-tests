from copy import deepcopy
import errno
from pathlib import Path
from runpy import run_path
from types import SimpleNamespace

import pytest

from emule_test_harness import armv7_resource_admission as admission
from emule_test_harness.portable_guest_receipt import read_serial_evidence


@pytest.fixture
def worker_report():
    return {
        "uid": 65534, "gid": 65534, "supplementaryGroups": [],
        "noNewPrivileges": True, "cgroupMountReadOnly": True,
        "kernelBudget": {
            "scope": "campaign-process-tree", "scopeIdentity": [1, 2],
            "memoryMaxBytes": 268435456, "swapMaxBytes": 0,
            "cpuQuotaMicros": 100000, "cpuPeriodMicros": 100000,
            "cpuThrottling": {"nr_periods": 0, "nr_throttled": 0, "throttled_usec": 0},
            "oom": 0, "oomKill": 0, "oomGroupKill": 0,
        },
        "lowDisk": {
            "mount": True, "writable": True, "restricted": True, "totalBytes": 4194304, "availableBytes": 4194304,
            "totalInodes": 64, "availableInodes": 63,
        },
    }


def test_requires_disposable_guest_init(monkeypatch):
    monkeypatch.setattr(admission, "sys", SimpleNamespace(platform="linux"))
    monkeypatch.setattr(admission.platform, "machine", lambda: "aarch64")
    with pytest.raises(RuntimeError, match="disposable Linux guest init process"):
        admission.run_admission()


@pytest.mark.parametrize("controllers", ["cpu", "memory", "io cpu"])
def test_refuses_missing_kernel_controller(tmp_path, controllers):
    (tmp_path / "cgroup.controllers").write_text(controllers, encoding="ascii")
    with pytest.raises(RuntimeError, match="CPU or memory controller"):
        admission._configure_leaf(tmp_path)
    assert not (tmp_path / "emulebb-admission").exists()


def test_configures_exact_cgroup_before_worker_starts(tmp_path):
    (tmp_path / "cgroup.controllers").write_text("io memory cpu", encoding="ascii")
    leaf = admission._configure_leaf(tmp_path)
    assert (tmp_path / "cgroup.subtree_control").read_text(encoding="ascii") == "+cpu +memory"
    assert (leaf / "cpu.max").read_text(encoding="ascii") == "100000 100000"
    assert (leaf / "memory.max").read_text(encoding="ascii") == "268435456"
    assert (leaf / "memory.swap.max").read_text(encoding="ascii") == "0"


@pytest.mark.parametrize(("section", "key", "value"), [
    (None, "gid", 0),
    (None, "supplementaryGroups", [0]),
    (None, "cgroupMountReadOnly", False),
    (None, "noNewPrivileges", False),
    (None, "kernelBudget", None),
    ("kernelBudget", "scope", "root"),
    ("kernelBudget", "scopeIdentity", [True, 2]),
    ("kernelBudget", "memoryMaxBytes", 268435455),
    ("kernelBudget", "swapMaxBytes", None),
    ("kernelBudget", "cpuQuotaMicros", 200000),
    ("kernelBudget", "cpuPeriodMicros", 0),
    ("kernelBudget", "cpuThrottling", {"nr_throttled": 0}),
    ("kernelBudget", "oomGroupKill", 1),
    ("lowDisk", "mount", False),
    ("lowDisk", "writable", False),
    ("lowDisk", "restricted", False),
    ("lowDisk", "totalBytes", 8388608),
    ("lowDisk", "totalInodes", 128),
    ("lowDisk", "availableInodes", 62),
])
def test_rejects_unqualified_observations(worker_report, section, key, value):
    bad_report = deepcopy(worker_report)
    if section is None:
        bad_report[key] = value
    else:
        bad_report[section][key] = value
    admission._check_worker_report(worker_report)
    with pytest.raises(RuntimeError, match="did not observe"):
        admission._check_worker_report(bad_report)


def test_armv7_capability_receipt_round_trips_through_the_existing_serial_reader(worker_report, capsys):
    entrypoint = Path(__file__).resolve().parents[2] / "scripts" / "armv7-resource-admission-init.py"
    emit = run_path(str(entrypoint))["_emit"]
    selected = {"sourceSha": "a" * 40, "harnessSha": "b" * 40, "packageSha256": "c" * 64, "manifestSha256": "d" * 64}
    report = {"schema": admission.SCHEMA, "status": "passed", "guestMachine": "armv7l", "publicationEligible": False,
              "mixedWorkloadExecuted": False, "worker": worker_report, **selected}
    emit(report)
    console = capsys.readouterr().out.encode("ascii") + b"EMULEBB_GUEST_TEST_EXIT=0\nreboot: Power down\n"
    facts = read_serial_evidence("armv7", console)
    assert facts["guestExit"] == 0 and facts["shutdownMarker"] and facts["guestReport"] == report
    arguments = {"source": selected["sourceSha"], "harness": selected["harnessSha"],
                 "package": selected["packageSha256"], "manifest": selected["manifestSha256"]}
    admission.require_admission(facts["guestReport"], **arguments)
    for bad in ({"mixedWorkloadExecuted": True}, {"packageSha256": "e" * 64}, {"publicationEligible": True}):
        with pytest.raises(ValueError, match="selected package or probe scope"):
            admission.require_admission({**facts["guestReport"], **bad}, **arguments)


def test_worker_joins_leaf_before_private_namespace_and_drops_privileges(monkeypatch, tmp_path, worker_report):
    calls = []
    low_disk = tmp_path / "low-disk"
    monkeypatch.setattr(admission, "_LOW_DISK", low_disk)
    libc = SimpleNamespace(unshare="unshare", umount="umount", prctl="prctl")
    uid = admission.WORKER_ID

    def checked(operation, *args):
        assert (tmp_path / "cgroup.procs").read_text(encoding="ascii") == "0"
        calls.append((operation, *args))

    def mount(_libc, kind, path, *, flags=0, options=None):
        calls.append((kind, path.name, flags, options))

    monkeypatch.setattr(admission, "_checked", checked)
    monkeypatch.setattr(admission, "_mount", mount)
    monkeypatch.setattr(admission, "os", SimpleNamespace(
        fsencode=lambda path: path.as_posix().encode("ascii"),
        setgroups=lambda groups: calls.append(("groups", groups)),
        setgid=lambda gid: calls.append(("gid", gid)),
        setuid=lambda user: calls.append(("uid", user)),
    ))
    monkeypatch.setattr(admission, "_observe_worker", lambda: worker_report)
    assert admission._worker(libc, tmp_path) == worker_report
    assert calls == [
        ("unshare", admission._CLONE_NEWNS | admission._CLONE_NEWCGROUP),
        (None, "", admission._MS_REC | admission._MS_PRIVATE, None),
        ("umount", admission._CGROUP.as_posix().encode("ascii")),
        (b"cgroup2", "cgroup", 15, None),
        (b"tmpfs", "low-disk", 14, b"size=4m,nr_inodes=64,mode=1777"),
        ("groups", []), ("gid", uid), ("uid", uid),
        ("prctl", admission._PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0),
    ]


@pytest.mark.parametrize("fault", [
    None, "short", "scope", "oom", "watcher", "archive", "same-job", "retirement-busy", "catalog-busy",
    "generation", "stale", "numeric", "zero", "overflow", "no-retry", "wrong-job", "rejected", "generic-start",
])
def test_armv7_regression_requires_exact_archive_duration_and_mixed_work(worker_report, fault):
    media = {"sourceSha": "a" * 40, "harnessSha": "b" * 40, "packageSha256": "c" * 64,
             "manifestSha256": "d" * 64, "sbomSha256": "e" * 64}
    worker = worker_report["kernelBudget"]
    transfer = {
        "ok": True, "libraryPaging": {"completedTraversals": 2},
        "watcherDuringPayload": {"watcherRemovalVerified": True, "verifiedBytesBefore": 1, "verifiedBytesAfter": 2},
        "partialBeforeRestart": {"downloadId": "fixture"}, "partialAfterRestart": {"downloadId": "fixture"},
        "payloadSha256": "f" * 64, "delivery": {"state": "completed", "ownership": "owned", "verifiedSha256": "f" * 64},
        "retirement": {"jobAbsent": True, "libraryPresent": False, "outputExists": False},
    }
    report = {
        **media, "schema": admission.REGRESSION_SCHEMA, "status": "passed", "guestMachine": "armv7l",
        "profile": admission.REGRESSION_MODE, "publicationEligible": False, "packageSmokeExecuted": False,
        "mixedWorkloadExecuted": True, "workerExit": 0, "supervisorOomEvents": {"oom": 0, "oom_kill": 0, "oom_group_kill": 0},
        "campaign": {
            "status": "passed", "acceptance": {"ok": True}, "firstBlocker": None, "profile": admission.REGRESSION_MODE,
            "target": "armv7-unknown-linux-gnueabihf", "sourceSha": media["sourceSha"], "archiveSha256": media["packageSha256"],
            "capacityTarget": {"libraryFiles": 1000, "memoryBytes": 268435456, "retainedJobs": 1000, "incompleteJobs": 20,
                               "observationSeconds": 1800},
            "initialCatalog": 1000, "retainedDownloadFixture": {"ok": True}, "retainedAfterLowDisk": {"ok": True},
            "observationSeconds": 1800.01, "sustainedRestSamples": 100, "receiverShutdown": {"method": "rest", "exitCode": 0},
            "kernelResourceBudget": {"before": worker, "after": deepcopy(worker), "ok": True,
                                     "checks": {"sameScope": True, "limitsUnchanged": True, "noOomEvents": True},
                                     "cpuThrottlingDelta": worker["cpuThrottling"]},
            "transfer": transfer,
            "boundedFilesystem": {"before": {"totalBytes": 4194304, "totalInodes": 64}, "pressureErrno": errno.ENOSPC,
                                  "exhausted": {"availableInodes": 0}, "recovered": True,
                                  "receiverCatalog": {"sharedFilesTotal": 1000, "completionSource": "structuredLog",
                                                      "running": False, "pending": False},
                                  "daemonFailure": {"code": "DELIVERY_FAILED", "errno": errno.ENOSPC,
                                                    "payloadVerified": True, "jobId": "1", "hash": "2" * 32,
                                                    "generation": "9007199254740993"},
                                  "deliveryRetryRequest": {"retryDelivery": {"id": "1", "generation": "9007199254740993"}},
                                  "deliveryRetry": {"id": "1", "status": "accepted", "httpStatus": 202},
                                  "delivery": {"reusedJob": True, "sha256": "1" * 64, "jobId": "1", "hash": "2" * 32},
                                  "expectedSha256": "1" * 64},
        },
    }
    campaign = report["campaign"]
    disk = campaign["boundedFilesystem"]
    if fault == "short":
        campaign["observationSeconds"] = 1799.9
    elif fault == "scope":
        campaign["kernelResourceBudget"]["after"]["scopeIdentity"] = [2, 3]
    elif fault == "oom":
        report["supervisorOomEvents"]["oom_kill"] = 1
    elif fault == "watcher":
        transfer["watcherDuringPayload"]["verifiedBytesAfter"] = 1
    elif fault == "archive":
        report["packageSha256"] = "2" * 64
    elif fault == "same-job":
        campaign["boundedFilesystem"]["delivery"]["reusedJob"] = False
    elif fault == "retirement-busy":
        transfer["retirement"]["libraryPresent"] = None
    elif fault == "catalog-busy":
        campaign["boundedFilesystem"]["receiverCatalog"]["pending"] = True
    elif fault == "generation":
        del disk["daemonFailure"]["generation"]
    elif fault == "stale":
        disk["deliveryRetryRequest"]["retryDelivery"]["generation"] = "9007199254740992"
    elif fault in ("numeric", "zero", "overflow"):
        generation = {"numeric": 3, "zero": "0", "overflow": "9223372036854775808"}[fault]
        disk["daemonFailure"]["generation"] = disk["deliveryRetryRequest"]["retryDelivery"]["generation"] = generation
    elif fault == "no-retry":
        del disk["deliveryRetry"]
    elif fault == "wrong-job":
        disk["deliveryRetry"]["id"] = "2"
    elif fault == "rejected":
        disk["deliveryRetry"]["status"] = "rejected"
    elif fault == "generic-start":
        disk["deliveryRetryRequest"] = {"ids": ["1"]}
    if fault:
        with pytest.raises(ValueError, match="ARMv7"):
            admission.require_regression(report, media)
    else:
        admission.require_regression(report, media)
        media["mode"] = admission.OVERLAP_REGRESSION_MODE
        with pytest.raises(ValueError, match="selected workload mode"):
            admission.require_regression(report, media)
        report["mode"] = admission.OVERLAP_REGRESSION_MODE
        with pytest.raises(ValueError, match="Invalid ARMv7 mixed workload evidence"):
            admission.require_regression(report, media)


@pytest.mark.parametrize("fault", [None, "generation", "different-cut", "unsettled-cut", "busy", "missing-commit"])
def test_catalog_overlap_requires_exact_odd_wait_even_publish_and_read_recovery(fault):
    waiting = {"jobId": "1002", "fileHash": "a" * 32, "rootEpoch": 13, "generation": 4}
    witness = {
        "armedRootEpoch": 13, "settledRootEpoch": 14, "wait": waiting,
        "publication": {**waiting, "publishedRootEpoch": 14},
        "catalog": {"sharedFilesTotal": 1000, "completionSource": "structuredLog", "running": False, "pending": False,
                    "physicalFilesScanned": 2000},
        "readPressure": {
            "/library/scan": {"successfulReads": 4},
            "/library/files": {"busyResponses": 20, "recoveredReads": 1, "successfulReads": 1,
                               "httpStatus": 503, "errorCode": "PERSISTENCE_BUSY", "maxBusySeconds": 9.9},
        },
    }
    if fault == "generation":
        witness["publication"]["generation"] += 1
    elif fault == "different-cut":
        waiting["rootEpoch"] -= 2
    elif fault == "unsettled-cut":
        witness["settledRootEpoch"] = None
    elif fault == "busy":
        witness["readPressure"]["/library/files"]["unrecoveredBusySeconds"] = 10
    elif fault == "missing-commit":
        del witness["publication"]
    if fault:
        with pytest.raises(ValueError, match="Invalid ARMv7 MD4/catalog overlap"):
            admission.require_catalog_overlap(witness, job_id="1002", file_hash="a" * 32)
    else:
        admission.require_catalog_overlap(witness, job_id="1002", file_hash="a" * 32)


@pytest.mark.parametrize("fault", [None, "generation", "hashset", "delivery", "reuse-disk-job"])
def test_multipart_overlap_requires_exact_persisted_hashset_before_owned_delivery(fault):
    job, file_hash, sha256 = "1002", "a" * 32, "c" * 64
    identity = {"jobId": job, "fileHash": file_hash, "generation": 4}
    wait = {**identity, "rootEpoch": 13}
    before = {**identity, "storagePathId": 1, "selectedTempPathId": 2, "md4Acquired": False, "partHashes": []}
    hashes = ["a" * 32, "b" * 32]
    catalog = {"sharedFilesTotal": 1000, "physicalFilesScanned": 2000, "completionSource": "structuredLog",
               "running": False, "pending": False}
    witness = {
        **identity, "armedRootEpoch": 13, "settledRootEpoch": 14, "wait": wait,
        "publication": {**wait, "publishedRootEpoch": 14}, "catalog": catalog,
        "readPressure": {key: {"successfulReads": 1} for key in ("/library/scan", "/library/files")},
        "admissionAttempts": [{"attempt": 1, "hash": file_hash, "id": job, "httpStatus": 201,
                               "state": "stopped", "category": None}],
        "partHashes": hashes, "hydration": before, "payloadSha256": sha256,
        "persistedHashset": {**before, "md4Acquired": True, "partHashes": hashes.copy()},
        "hashsetRequestReady": True, "hashsetReleased": True,
        "servedBytes": admission.OVERLAP_PAYLOAD_BYTES, "payloadBytes": admission.OVERLAP_PAYLOAD_BYTES,
        "membershipFixture": {"watcherDisabled": True, "aliasFiles": 1000, "aliasesMoved": 1000},
        "preparedCatalog": catalog.copy(), "delivery": {"jobId": job, "fileHash": file_hash,
                                                        "ownership": "owned", "sha256": sha256},
        "jobRetired": True, "watcherRestored": True, "baselineRestored": {"ok": True},
    }
    separate_disk_job = job if fault == "reuse-disk-job" else "1001"
    if fault == "generation":
        witness["persistedHashset"]["generation"] += 1
    elif fault == "hashset":
        witness["persistedHashset"]["partHashes"].reverse()
    elif fault == "delivery":
        witness["delivery"]["ownership"] = "unowned"
    if fault:
        with pytest.raises(ValueError, match="The multipart overlap"):
            admission.require_multipart_overlap(witness, separate_disk_job=separate_disk_job)
    else:
        admission.require_multipart_overlap(witness, separate_disk_job=separate_disk_job)
