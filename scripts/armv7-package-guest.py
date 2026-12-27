#!/usr/bin/python3.13
"""Run native package smoke from a sealed signed Debian guest."""

import argparse
import base64
import ctypes
import gzip
import hashlib
import json
import os
from pathlib import Path
import platform
import runpy
import socket
import stat
import struct
import subprocess
import sys
import tarfile


MEDIA = Path("/qualification-inputs")
WORK = Path("/run/emulebb-package")
_WORKSPACE = WORK / "workspace"
_OUTPUT = WORK / "output"
_SCRATCH = _OUTPUT / "scratch"
_REPORT = _OUTPUT / "smoke.json"
_FAILURE_REPORT = _OUTPUT / "smoke-failure.json"
_REGRESSION = "regression-256"
_OVERLAP_REGRESSION = "regression-256-overlap"
_REGRESSIONS = (_REGRESSION, _OVERLAP_REGRESSION)
_REGRESSION_REPORTS = _OUTPUT / "regression"
_GID, _UID = 1235, 1234
_FIXTURE_IP = "192.0.2.2"
_PORTS = {
    "armv7": ("armv7l", 4, 379),  # Linux ARM EABI finit_module
    "riscv64": ("riscv64", 8, 273),  # Linux asm-generic finit_module
    "i686": ("i686", 4, 350),
    "ppc64le": ("ppc64le", 8, 353),
}
_EXIT_MARKERS = {"i686": "EMULEBB_I686_ARTIFACT_PROBE_EXIT", "ppc64le": "EMULEBB_PPC64LE_TEST_EXIT"}


def _inputs():
    pins = json.loads((MEDIA / "inputs.json").read_bytes())
    target = pins.get("target", "armv7")
    if (target not in _PORTS or pins["mode"] not in {"profile-preflight", "full-smoke", *_REGRESSIONS}
            or (target != "armv7" and pins["mode"] != "full-smoke")):
        raise ValueError("Unexpected native package fixture scope")
    for name, digest in pins["files"].items():
        member = MEDIA / name
        if member.is_symlink() or not member.is_file() or not member.resolve().is_relative_to(MEDIA):
            raise ValueError(f"Expected regular sealed guest member: {name}")
        with member.open("rb") as stream:
            if hashlib.file_digest(stream, "sha256").hexdigest() != digest:
                raise ValueError(f"Sealed guest member differs from its pin: {name}")
    return pins


def _checkout(label, revision, *, use_pack=False):
    name = {"rust": "emulebb-rust", "harness": "emulebb-build-tests"}[label]
    repo = _WORKSPACE / "repos" / name
    git_dir = repo / ".git"

    def git(*args, payload=None):
        return subprocess.check_output(
            ["git", "-C", str(repo), "-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false", *args],
            text=True, stdin=payload, timeout=90,
        ).strip()

    if use_pack:
        # Bookworm's Python has no tar data filter. Import a verified Git pack
        # with the fixture's explicit one-commit shallow boundary instead.
        repo.mkdir(parents=True)
        git("init", "--quiet", "--template=", "--initial-branch=fixture")
        (git_dir / "shallow").write_text(revision + "\n", encoding="ascii")
        with (MEDIA / f"{label}.pack").open("rb") as pack:
            git("index-pack", "--stdin", "--strict", payload=pack)
        git("update-ref", "refs/heads/fixture", revision)
        git("fsck", "--strict", "--no-reflogs")
    else:
        git_dir.mkdir(parents=True)
        with tarfile.open(MEDIA / f"{label}-git.tar.gz") as archive:
            archive.extractall(git_dir, filter="data")
    git("config", "--local", "core.bare", "false")
    git("config", "--local", "core.filemode", "true")
    git("checkout", "--quiet", "--detach", revision)
    if git("rev-parse", "HEAD") != revision or git("status", "--porcelain"):
        raise RuntimeError(f"Unexpected exact {label} fixture checkout")
    return repo


def _emit(report, target="armv7"):
    with report.open("rb") as stream:
        raw = stream.read(4 * 1024**2 + 1)
    if not 0 < len(raw) <= 4 * 1024**2:
        raise RuntimeError("Native smoke report exceeds the serial receipt bound")
    encoded = base64.b64encode(gzip.compress(raw, mtime=0)).decode("ascii")
    chunks = [encoded[offset:offset + 192] for offset in range(0, len(encoded), 192)]
    prefix = f"EMULEBB_{target.upper()}_RECEIPT"
    print(f"{prefix}_BEGIN {len(chunks)} {hashlib.sha256(raw).hexdigest()}")
    for index, chunk in enumerate(chunks):
        print(f"{prefix}_CHUNK {index} {chunk}")
    print(f"{prefix}_END", flush=True)


def _profile_preflight(smoke_path, rust, scratch, pins):
    proof = runpy.run_path(str(smoke_path))
    proof["_probe_linux_interface_pinning"]()
    address = proof["_local_p2p_ip"]()
    if address != _FIXTURE_IP or sorted(name for _, name in socket.if_nameindex()) != ["lo"]:
        raise RuntimeError("ARMv7 package smoke route did not stay on the private TEST-NET loopback")
    ports = set()
    rest = proof["_available_unique_port"](ports)
    ed2k = proof["_available_unique_port"](ports, host=address)
    kad = proof["_available_unique_port"](ports, host=address, socket_type=socket.SOCK_DGRAM)
    endpoint = proof["_reserve_runtime_server_endpoint"](ports, address)
    incoming = scratch / "incoming"
    incoming.mkdir()
    profile = scratch / "profile"
    proof["_write_profile"](profile, rust_repo=rust, incoming=incoming, rest_port=rest, ed2k_port=ed2k,
                            kad_port=kad, runtime_server_endpoint=endpoint, p2p_ip=address)
    ownership = proof["rust_client"]
    files = [profile / ownership.RUST_PROFILE_METADATA_FILE, profile / ownership.RUST_PROFILE_SETTINGS_FILE]
    if any(not item.is_file() or item.stat().st_uid != _UID or item.stat().st_gid != _GID for item in files):
        raise RuntimeError("ARMv7 profile preflight did not prove owned SQLite and settings files")
    with _REPORT.open("x", encoding="ascii") as report:
        json.dump({
            "schema": "emulebb.armv7-package-prerequisites/1", "status": "passed", "publicationEligible": False,
            "packageSmokeExecuted": False, "runtimeExecution": "native", "platform": "linux-armv7-gnu",
            "nonrootUid": _UID, "nonrootGid": _GID, "privateRouteAddress": address,
            "socketInterfacePinning": True, "profilePrepared": True,
            **{key: pins[key] for key in ("sourceSha", "harnessSha", "packageSha256", "manifestSha256", "sbomSha256")},
        }, report, sort_keys=True)


def _worker():
    if (os.getuid(), os.getgid(), os.getgroups()) != (_UID, _GID, []):
        raise RuntimeError("Package smoke must execute with only its guest user credentials")
    pins = _inputs()
    target = pins.get("target", "armv7")
    use_pack = target in {"i686", "ppc64le"}
    rust = _checkout("rust", pins["sourceSha"], use_pack=use_pack)
    harness = _checkout("harness", pins["harnessSha"], use_pack=use_pack)
    smoke = harness / "scripts/smoke-rust-release-package.py"
    if pins["mode"] == "profile-preflight":
        _profile_preflight(smoke, rust, _SCRATCH, pins)
    elif pins["mode"] in _REGRESSIONS:
        _run_regression(pins, rust, harness)
    else:
        command = [
            sys.executable, "-B", str(smoke), "--target-os", "linux", "--platform", target, "--linux-libc", "gnu",
            "--release-dir", str(MEDIA / "release"), "--release-version", pins["version"], "--rust-repo", str(rust),
            "--expected-source-sha", pins["sourceSha"], "--expected-harness-sha", pins["harnessSha"],
            "--expected-channel", pins["channel"], "--retained-package-sha256", pins["packageSha256"],
            "--portable-http-timeout-seconds", "20", "--report-path", str(_REPORT),
            "--failure-report-path", str(_FAILURE_REPORT),
        ]
        if target == "armv7":
            command.append("--armv7-delivery-diagnostics")
        subprocess.run(command, check=True)


def _run_regression(pins, rust, harness):
    sys.path.insert(0, str(harness))
    from emule_test_harness.armv7_resource_admission import REGRESSION_BUDGET
    from emule_test_harness.rust_shared_library_io import run_container_campaign

    if (pins["resourceBudget"] != REGRESSION_BUDGET or [name for _, name in socket.if_nameindex()] != ["lo"]
            or not os.statvfs("/sys/fs/cgroup").f_flag & os.ST_RDONLY
            or "NoNewPrivs:\t1" not in Path("/proc/self/status").read_text(encoding="ascii").splitlines()):
        raise RuntimeError("ARMv7 regression requires the isolated private nonroot resource environment")
    archive, = (MEDIA / "release").glob("*.tar.zst")
    native = _OUTPUT / "regression-native"
    native.mkdir()
    provider = pins["files"].get("workstream-openapi.yaml")
    if provider is not None and (pins["mode"] != _OVERLAP_REGRESSION or pins["channel"] != "development"):
        raise ValueError("A workstream API contract requires a local development overlap run")
    result = run_container_campaign(argparse.Namespace(
        resource_profile=_REGRESSION, target="armv7-unknown-linux-gnueabihf",
        larger_host=False, hosted_disk_preflight=False, persistence_policy=None,
        native_root=native, report_root=_REGRESSION_REPORTS, archive=archive, rust_repo=rust,
        source_sha=pins["sourceSha"], version=pins["version"],
    ), armv7_guest=True, catalog_overlap=pins["mode"] == _OVERLAP_REGRESSION,
        workstream_contract=(MEDIA / "workstream-openapi.yaml", provider) if provider else None)
    if result["status"] != "passed":
        raise RuntimeError(f"ARMv7 regression failed at {result['firstBlocker']}")


def _supervise_regression(command, env, libc, pins):
    sys.path.insert(0, str(MEDIA / "budget"))
    from emule_test_harness import armv7_resource_admission as budget

    leaf = budget.prepare_guest_budget(libc)
    worker = subprocess.run(command, cwd=_WORKSPACE, env=env, check=False,
                            preexec_fn=lambda: budget.enter_guest_budget(libc, leaf, uid=_UID, gid=_GID))
    observed = _REGRESSION_REPORTS / "container-result.json"
    campaign = {}
    if observed.exists() and stat.S_ISREG(observed.lstat().st_mode):
        with observed.open("rb") as stream:
            raw = stream.read(1024**2 + 1)
        if 0 < len(raw) <= 1024**2:
            campaign = json.loads(raw)
    events = budget.guest_oom_events(leaf)
    passed = worker.returncode == 0 and not any(events.values()) and campaign.get("status") == "passed"
    report = {key: pins[key] for key in ("sourceSha", "harnessSha", "packageSha256", "manifestSha256", "sbomSha256")}
    report.update(schema=budget.REGRESSION_SCHEMA, status="passed" if passed else "failed", guestMachine="armv7l",
                  profile=_REGRESSION, publicationEligible=False, packageSmokeExecuted=False,
                  mixedWorkloadExecuted=passed, campaign=campaign, supervisorOomEvents=events,
                  workerExit=worker.returncode)
    if pins["mode"] == _OVERLAP_REGRESSION:
        report["mode"] = _OVERLAP_REGRESSION
    if passed:
        try:
            budget.require_regression(report, pins)
        except ValueError:
            report.update(status="failed", mixedWorkloadExecuted=False, failure="incomplete-evidence")
            passed = False
    with _REPORT.open("x", encoding="ascii") as stream:
        json.dump(report, stream, sort_keys=True)
    _emit(_REPORT)
    if not passed:
        raise RuntimeError(f"ARMv7 regression worker did not qualify, exit={worker.returncode}, oom={events}")


def _drop_worker_privileges():
    os.setgroups([])
    os.setgid(_GID)
    os.setuid(_UID)


def _provision_worker_environment():
    for directory in (_WORKSPACE, _OUTPUT, _SCRATCH):
        directory.mkdir(mode=0o700)
        os.chown(directory, _UID, _GID)
    return {
        "PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "NO_PROXY": "*", "LC_ALL": "C.UTF-8",
        "HOME": str(_SCRATCH), "TMPDIR": str(_SCRATCH), "PYTHONDONTWRITEBYTECODE": "1",
        "EMULEBB_WORKSPACE_ROOT": str(_WORKSPACE), "EMULEBB_WORKSPACE_OUTPUT_ROOT": str(_OUTPUT),
        "EMULEBB_REST_OPENAPI_CONTRACT_PATH": str(MEDIA / "contract.yaml"),
    }


def _main():
    machine = platform.machine()
    pointer_bytes = struct.calcsize("P")
    if ((os.getpid(), os.getuid(), sys.byteorder, os.cpu_count()) != (1, 0, "little", 2)
            or (machine, pointer_bytes) not in {p[:2] for p in _PORTS.values()}):
        raise RuntimeError("Package witness must be the native two-CPU guest init")
    libc = ctypes.CDLL(None, use_errno=True)
    result = 1
    exit_marker = _EXIT_MARKERS.get(machine, "EMULEBB_GUEST_TEST_EXIT")
    try:
        pins = _inputs()
        target = pins.get("target", "armv7")
        expected_machine, expected_pointer_bytes, module_syscall = _PORTS[target]
        if (machine, pointer_bytes) != (expected_machine, expected_pointer_bytes):
            raise RuntimeError(f"{target} package witness does not match the booted guest ABI")
        bootstrap = runpy.run_path(str(MEDIA / "armv7_boot_init.py"))
        checked = bootstrap["checked"]
        for filesystem, mountpoint in ((b"proc", b"/proc"), (b"sysfs", b"/sys"), (b"devtmpfs", b"/dev")):
            checked(libc.mount, filesystem, mountpoint, filesystem, ctypes.c_ulong(0), None)
        bootstrap["storage_proof"](libc, Path("/emulebb-storage"), module_syscall=module_syscall)
        busybox = "/bin/busybox" if target == "i686" else "/usr/bin/busybox"
        for arguments in (("link", "set", "lo", "up"), ("address", "add", _FIXTURE_IP + "/24", "dev", "lo")):
            subprocess.run([busybox, "ip", *arguments], check=True, timeout=10)
        WORK.mkdir()
        mountpoint = os.fsencode(WORK)
        # The packaged executable and SQLite live on this owned ext4 disk.
        checked(libc.mount, b"/dev/vda", mountpoint, b"ext4", ctypes.c_ulong(2 | 4), None)  # nosuid,nodev
        try:
            env = _provision_worker_environment()
            command = [sys.executable, "-B", __file__, "--worker"]
            if pins["mode"] in _REGRESSIONS:
                _supervise_regression(command, env, libc, pins)
            else:
                try:
                    subprocess.run(command, cwd=_WORKSPACE, env=env, preexec_fn=_drop_worker_privileges, check=True)
                except subprocess.CalledProcessError:
                    if _FAILURE_REPORT.is_file():
                        _emit(_FAILURE_REPORT, target)
                    raise
                else:
                    _emit(_REPORT, target)
        finally:
            checked(libc.umount, mountpoint)
        result = 0
    except (OSError, RuntimeError, ValueError, KeyError, subprocess.SubprocessError) as error:
        print(f"Native package guest: {error}", file=sys.stderr, flush=True)
    finally:
        print(f"{exit_marker}={result}", flush=True)
        os.sync()
        if libc.reboot(0x4321FEDC) != 0:
            raise OSError(ctypes.get_errno(), "Native package guest poweroff failed")


if __name__ == "__main__":
    if sys.argv[1:] == ["--worker"]:
        _worker()
    else:
        _main()
