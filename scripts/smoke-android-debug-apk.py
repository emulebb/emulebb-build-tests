#!/usr/bin/env python3
"""Verify one debug APK starts and initializes its native profile on an emulator."""

from __future__ import annotations

import argparse
import base64
import json
import re
import shlex
import sqlite3
import subprocess
import sys
import tempfile
import time
import tomllib
from contextlib import closing
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from emule_test_harness.android_adb_failure import AdbOperationFailure
from emule_test_harness.android_apk_device import existing_adb_server_version
from emule_test_harness.android_apk_lifecycle import (
    APPLICATION_ID, LEANBACK_CATEGORY, MAIN_ACTIVITIES, SETUP_SERVICE_PHASES, ProductionUi, _initial_visibility_facts,
    _request, _require_storage_defaults, admit_debug_payload, dpad_activate, require_fresh_seed_discovery_disabled,
    wait_dpad_state as _wait_tv_state,
)
from emule_test_harness.android_emulator import _app_identity
from emule_test_harness.paths import get_workspace_output_root
from emule_test_harness.rust_metadata import RUST_PROFILE_METADATA_FILE, UPGRADE_FIXTURE_SCHEMA, prepare_upgrade_fixture


PROFILE = "files/profile"
PROFILE_SETTINGS = f"{PROFILE}/emulebb-rust-settings.toml"
PROFILE_DATABASE = f"{PROFILE}/{RUST_PROFILE_METADATA_FILE}"


def launch_main(adb, evidence):
    """Validate the explicitly requested MainActivity on an owned non-TV guest."""
    result = adb("shell", "am", "start", "-W", "-n", f"{APPLICATION_ID}/.MainActivity", check=False)
    lines = result.stdout.splitlines()
    activities = [line.removeprefix("Activity: ") for line in lines if line.startswith("Activity: ")]
    evidence.update(activityCommandExitCode=result.returncode, activityStatusOk="Status: ok" in lines,
                    activityReported=bool(activities), activityMatches=activities == [] or (
                        len(activities) == 1 and activities[0] in MAIN_ACTIVITIES))
    if result.returncode or not evidence["activityStatusOk"] or not evidence["activityMatches"]:
        raise RuntimeError("Android did not start the explicitly requested MainActivity")


def _run_as_shell(adb, command):
    # WHY: adb shell joins arguments remotely. Quote the full script and use the
    # shell builtin rather than relying on a standalone test applet in old guests.
    return adb("shell", "run-as", APPLICATION_ID, "sh", "-c", shlex.quote(command), check=False)


def _startup_diagnostics(adb, evidence):
    """Collect fixed booleans and exit codes while the failed app is still installed."""
    for key, command in (
        ("runAsShellExitCode", "true"),
        ("profileDirectoryExitCode", "test -d files/profile"),
        ("profileSettingsExistsExitCode", f"test -e {PROFILE_SETTINGS}"),
        ("profileSettingsNonemptyExitCode", f"test -s {PROFILE_SETTINGS}"),
    ):
        try:
            evidence[key] = _run_as_shell(adb, command).returncode
        except (OSError, RuntimeError, subprocess.SubprocessError):
            evidence[key] = None
    try:
        result = adb("shell", "pidof", APPLICATION_ID, check=False)
        evidence["applicationProcessPresent"] = result.returncode == 0 and bool(
            re.fullmatch(r"[0-9]+(?: [0-9]+)*", result.stdout.strip()))
    except (OSError, RuntimeError, subprocess.SubprocessError):
        evidence["applicationProcessPresent"] = None


def _write_report(path, report):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("x", encoding="utf-8") as stream:
        json.dump(report, stream, indent=2)
        stream.write("\n")


def launch_leanback(adb, evidence):
    """Resolve the app's implicit Leanback filter and launch the selected activity."""
    feature = adb("shell", "pm", "has-feature", "android.software.leanback", check=False)
    evidence["leanbackFeatureAvailable"] = feature.returncode == 0 and feature.stdout.strip() == "true"
    if not evidence["leanbackFeatureAvailable"]:
        raise RuntimeError("Debug TV smoke requires a guest exposing the Leanback feature")
    intent = ("-a", "android.intent.action.MAIN", "-c", LEANBACK_CATEGORY)
    query = adb("shell", "cmd", "package", "resolve-activity", "--brief", *intent, "-p", APPLICATION_ID,
                check=False)
    resolved = query.stdout.split()
    evidence.update(leanbackResolveExitCode=query.returncode,
                    leanbackResolvedMainActivity=bool(resolved) and resolved[-1] in MAIN_ACTIVITIES)
    if query.returncode or not evidence["leanbackResolvedMainActivity"]:
        raise RuntimeError("Leanback launcher intent did not resolve to eMuleBB MainActivity")
    component = resolved[-1]
    # Leanback launchers start the component selected by the launcher filter.
    # An implicit am start limits resolution to CATEGORY_DEFAULT filters.
    result = adb("shell", "am", "start", "-W", *intent, "-n", component, check=False)
    lines = result.stdout.splitlines()
    launched = [line.removeprefix("Activity: ") for line in lines if line.startswith("Activity: ")]
    evidence.update(activityCommandExitCode=result.returncode, activityStatusOk="Status: ok" in lines,
                    activityReported=bool(launched),
                    activityMatches=len(launched) == 1 and launched[0] in MAIN_ACTIVITIES)
    if result.returncode or not evidence["activityStatusOk"] or not evidence["activityMatches"]:
        raise RuntimeError("Android did not start the resolved Leanback activity")
    return component


def _debug_tv_api_key(adb):
    """Read the masked TV key into memory through the admitted debug package."""
    document = adb("exec-out", "run-as", APPLICATION_ID, "cat", PROFILE_SETTINGS).stdout
    if len(document.encode("utf-8")) <= 16384:
        try:
            rest = tomllib.loads(document).get("rest")
        except tomllib.TOMLDecodeError:
            rest = None
        if isinstance(rest, dict):
            key = rest.get("api_key")
            if isinstance(key, str) and re.fullmatch(r"[0-9a-f]{64}", key):
                return key
    raise RuntimeError("Debug TV profile did not contain its generated API key")


def _ui_command(adb, *command):
    try:
        return adb(*command).stdout
    except subprocess.CalledProcessError as error:
        # The shared UI reader recognizes a missing fresh dump by this
        # classification and retries within its existing attempt limit.
        raise AdbOperationFailure(command, exit_code=error.returncode, stderr=error.stderr,
                                  message="Owned Android UI ADB command failed") from None


def _tv_initial_status(adb, ui):
    observation = ui.setup_observation
    present = observation.get("controls", {}).get("service_status", {}).get("present")
    phase = observation.get("networkWait", {}).get("phase")
    owner = ui.hierarchy_owner
    resumed = _initial_visibility_facts(lambda *args: adb("shell", *args, timeout=3).stdout)["resumed"]
    return {
        "hierarchyOwner": owner if owner in {"owned", "mixed", "other", "empty"} else "unavailable",
        "resumedActivity": resumed,
        "serviceStatusVisible": present if type(present) is bool else None,
        "servicePhase": phase if phase in SETUP_SERVICE_PHASES else "unavailable",
    }


def smoke_expanded_daemon(adb, identity, *, tv_dpad=False, api=None, startup_evidence=None, fresh_profile=True):
    """Exercise startup and shutdown through the app's own controls on an owned guest."""
    ui = ProductionUi(lambda *command: _ui_command(adb, *command), prefix=())

    def wait_state(expected):
        if tv_dpad:
            _wait_tv_state(ui, expected)
        else:
            ui.wait_state(expected)

    try:
        wait_state("Stopped")
    except (OSError, RuntimeError, subprocess.SubprocessError):
        if tv_dpad and startup_evidence is not None:
            startup_evidence["tvInitialStatus"] = _tv_initial_status(adb, ui)
        raise
    key = _debug_tv_api_key(adb) if tv_dpad else ui.find("api_key", enabled=True).get("text", "")
    if re.fullmatch(r"[0-9a-f]{64}", key) is None:
        raise RuntimeError("Debug app did not expose a generated API key")
    forwarded = adb("forward", "--no-rebind", "tcp:0", "tcp:20017").stdout.strip()
    if not forwarded.isdecimal() or not 1 <= int(forwarded) <= 65535:
        raise RuntimeError("Debug app smoke could not allocate a private ADB forward")
    port = int(forwarded)
    try:
        if tv_dpad:
            if "use_app_storage" in ui.inspect():
                dpad_activate(ui, "use_app_storage")
                if startup_evidence is not None:
                    startup_evidence["appStorageSelected"] = True
            dpad_activate(ui, "start_service")
        else:
            ui.click("start_service")
        wait_state("Running")
        status, raw = _request(port, "/api/v1/app", key)
        if status != 200 or _request(port, "/api/v1/app")[0] != 401:
            raise RuntimeError("Debug app REST authentication did not pass")
        _app_identity(json.loads(raw), identity)
        if fresh_profile:
            require_fresh_seed_discovery_disabled(port, key)
        status, body = _request(port, "/")
        if status != 200 or b"<html" not in body.lower():
            raise RuntimeError("Debug app did not serve its bundled WebUI")
        if tv_dpad:
            _require_storage_defaults(port, key)
            dpad_activate(ui, "stop_service")
        else:
            if api == 30:
                _require_storage_defaults(port, key, shared_exchange=True)
            elif api in (28, 29):
                _require_storage_defaults(port, key)
            ui.click("stop_service")
        wait_state("Stopped")
        try:
            _request(port, "/api/v1/app", key)
        except ConnectionError:
            pass
        else:
            raise RuntimeError("Debug app listener still responds after shutdown")
    finally:
        adb("forward", "--remove", f"tcp:{port}")
        ui.shell("rm", "-f", ui.path)


def _profile_bytes(adb, path):
    return adb("exec-out", "run-as", APPLICATION_ID, "cat", path, binary=True).stdout


def _replace_profile_fixture(adb, path, contents):
    # Windows ADB may interpret stdin as text. Decode ASCII on the guest so
    # database bytes and bootstrap contents survive the transfer unchanged.
    command = f"umask 077; base64 -d > {path}.fixture && mv -f {path}.fixture {path}"
    adb("shell", "-T", "run-as", APPLICATION_ID, "sh", "-c", shlex.quote(command),
        binary=True, input=base64.encodebytes(contents))
    written = _profile_bytes(adb, path)
    if written != contents:
        raise RuntimeError(f"The debug profile fixture did not match its source "
                           f"({len(written)} bytes written, {len(contents)} expected)")


def _snapshot_profile_database(adb, source, target):
    target.write_bytes(_profile_bytes(adb, source))
    wal = f"{source}-wal"
    probe = _run_as_shell(adb, f"test -f {wal}")
    if probe.stdout.strip() or probe.stderr.strip() or probe.returncode not in (0, 1):
        raise RuntimeError("Could not inspect the stopped debug profile WAL")
    if probe.returncode == 0:
        target.with_name(f"{target.name}-wal").write_bytes(_profile_bytes(adb, wal))


def smoke_schema_149_upgrade(adb, identity, output):
    """Recreate schema 149 in the stopped, disposable debug app."""
    bootstrap = _profile_bytes(adb, PROFILE_SETTINGS)
    if bootstrap.count(b"0.0.0.0:20017") != 1:
        raise RuntimeError("The debug app did not save the expected listener")
    # Leave the app's fields at port 20017. A prior on-disk address distinguishes
    # a backup taken before the Start tap's settings save from one taken after it.
    old_bootstrap = bootstrap.replace(b"0.0.0.0:20017", b"0.0.0.0:20018")
    with tempfile.TemporaryDirectory(prefix="android-upgrade-fixture-", dir=output) as directory:
        candidate = Path(directory) / RUST_PROFILE_METADATA_FILE
        _snapshot_profile_database(adb, PROFILE_DATABASE, candidate)
        with closing(sqlite3.connect(candidate)) as database:
            database.execute("PRAGMA journal_mode=DELETE")
            prepare_upgrade_fixture(database, 149)
        adb("shell", "run-as", APPLICATION_ID, "rm", "-f",
            f"{PROFILE_DATABASE}-wal", f"{PROFILE_DATABASE}-shm")
        _replace_profile_fixture(adb, PROFILE_DATABASE, candidate.read_bytes())
    _replace_profile_fixture(adb, PROFILE_SETTINGS, old_bootstrap)

    smoke_expanded_daemon(adb, identity, api=28, fresh_profile=False)

    backups = _run_as_shell(adb, f"printf '%s\\n' {PROFILE}/.emulebb-upgrade-*/backup").stdout.splitlines()
    backup_pattern = rf"{PROFILE}/\.emulebb-upgrade-[0-9a-f-]{{36}}/backup"
    if len(backups) != 1 or not re.fullmatch(backup_pattern, backups[0]):
        raise RuntimeError("Android Start did not retain one schema upgrade backup")
    if _profile_bytes(adb, f"{backups[0]}/emulebb-rust-settings.toml") != old_bootstrap:
        raise RuntimeError("Android Start overwrote the bootstrap before its upgrade backup")
    current = tomllib.loads(_profile_bytes(adb, PROFILE_SETTINGS).decode("utf-8"))
    if current["rest"]["bind_addr"] != "0.0.0.0:20017":
        raise RuntimeError("Android Start did not apply the requested listener after upgrading")
    with tempfile.TemporaryDirectory(prefix="android-upgrade-proof-", dir=output) as directory:
        for filename, expected in ((f"{backups[0]}/{RUST_PROFILE_METADATA_FILE}", 149),
                                   (PROFILE_DATABASE, UPGRADE_FIXTURE_SCHEMA)):
            snapshot = Path(directory) / f"schema-{expected}.sqlite"
            _snapshot_profile_database(adb, filename, snapshot)
            with closing(sqlite3.connect(snapshot)) as database:
                if database.execute("SELECT schema_version FROM metadata_schema").fetchone() != (expected,):
                    raise RuntimeError("Android source backup or destination had the wrong schema")
    return {"sourceSchema": 149, "targetSchema": UPGRADE_FIXTURE_SCHEMA,
            "sourceBootstrapPreserved": True, "newBootstrapApplied": True}


def _translated_guest(adb, args, host, api):
    """Admit only an explicit ARM slice on the empty API 30 translation guest."""
    if (host != "x86_64" or args.abi not in {"arm64-v8a", "armeabi-v7a"}
            or not args.universal_tv or (args.min_sdk, args.expected_api, api) != (28, 30, 30)):
        raise RuntimeError("Select a matching emulator or the API 30 universal ARM debug smoke")

    def shell(*command):
        return adb("shell", *command).stdout.strip()

    if (shell("getprop", "ro.debuggable") != "1" or shell("id", "-u") != "2000"
            or shell("am", "get-current-user") != "0" or shell("pm", "list", "packages", "-u", APPLICATION_ID)):
        raise RuntimeError("Select an empty, debuggable emulator with the default shell and user")
    advertised = shell("getprop", "ro.product.cpu.abilist").split(",")
    bridge = shell("getprop", "ro.dalvik.vm.native.bridge")
    if (advertised[0] != host or args.abi not in advertised
            or not all(re.fullmatch(r"[a-zA-Z0-9_-]{1,32}", item) for item in advertised)
            or not re.fullmatch(r"lib[a-zA-Z0-9_-]{1,96}\.so", bridge)):
        raise RuntimeError("The emulator cannot translate the selected ARM ABI")
    return {"guestAbi": host, "advertisedAbis": advertised, "nativeBridge": True, "executionMode": "translated"}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--adb", type=Path, required=True)
    parser.add_argument("--serial", required=True)
    parser.add_argument("--server-port", type=int, default=5037)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--manifest-sha256", required=True)
    parser.add_argument("--source-sha", required=True)
    parser.add_argument("--certificate-sha256", required=True)
    parser.add_argument("--abi", choices=("arm64-v8a", "x86_64", "armeabi-v7a", "x86"), required=True)
    parser.add_argument("--min-sdk", type=int, choices=(28, 31), default=31)
    parser.add_argument("--expected-api", type=int, choices=(28, 29, 30, 36), default=28)
    parser.add_argument("--universal-tv", action="store_true")
    parser.add_argument("--tv-dpad", action="store_true")
    parser.add_argument("--schema-149-upgrade", action="store_true")
    parser.add_argument("--report", type=Path, required=True)
    args = parser.parse_args()
    if args.abi == "x86" and (args.min_sdk != 28 or args.expected_api != 28 or args.universal_tv):
        parser.error("The x86 diagnostic APK requires the 32-bit Android 9 API 28 guest")
    if args.tv_dpad != (args.expected_api == 36) or (
        args.tv_dpad and (not args.universal_tv or args.min_sdk != 28 or args.abi != "x86_64")
    ):
        parser.error("TV D-pad smoke requires the universal API 28 debug APK on the x86_64 API 36 TV guest")
    if args.schema_149_upgrade and (args.min_sdk, args.expected_api, args.abi, args.universal_tv) != (
        28, 28, "x86_64", False
    ):
        parser.error("The schema upgrade fixture requires the single-ABI x86_64 Android 9 debug smoke")
    output = get_workspace_output_root().resolve()
    if not (args.manifest.resolve().is_relative_to(output) and args.report.resolve().is_relative_to(output)):
        parser.error("Package and report must be within the inherited output root")
    if (not args.adb.is_absolute() or not args.adb.is_file() or not re.fullmatch(r"emulator-[0-9]+", args.serial)
            or not 1 <= args.server_port <= 65535 or args.report.exists()):
        parser.error("Select a local emulator, an explicit ADB tool and a new report path")
    package = admit_debug_payload(args.manifest.parent, args.manifest.name, source_sha=args.source_sha,
                                  manifest_sha256=args.manifest_sha256, expected_cert_sha256=args.certificate_sha256,
                                  abi=args.abi, min_sdk=args.min_sdk, universal_tv=args.universal_tv)
    server_version = existing_adb_server_version(args.server_port)
    version = subprocess.run([str(args.adb), "version"], check=True, capture_output=True, text=True, timeout=10)
    match = re.search(r"Android Debug Bridge version 1\.0\.(\d+)\b", version.stdout)
    if not match or int(match[1]) != server_version:
        raise RuntimeError("ADB tool differs from the existing emulator server")

    def adb(*command: str, check=True, timeout=15, binary=False, input=None):
        if existing_adb_server_version(args.server_port) != server_version:
            raise RuntimeError("ADB server changed during debug smoke")
        return subprocess.run([str(args.adb), "-P", str(args.server_port), "-s", args.serial, *command],
                              check=check, timeout=timeout, capture_output=True, text=not binary, input=input)

    if (adb("shell", "getprop", "ro.kernel.qemu").stdout.strip() != "1"
            or adb("shell", "getprop", "sys.boot_completed").stdout.strip() != "1"):
        raise RuntimeError("Select a booted emulator")
    api = int(adb("shell", "getprop", "ro.build.version.sdk").stdout.strip())
    if api < args.min_sdk or (args.min_sdk == 28 and api != args.expected_api):
        raise RuntimeError("Debug smoke requires a guest matching the selected SDK test path")
    host = adb("shell", "getprop", "ro.product.cpu.abi").stdout.strip()
    guest = {}
    install_flags = ()
    if host != args.abi:
        guest = _translated_guest(adb, args, host, api)
        # WHY: a universal APK would otherwise run its x86_64 slice. Refuse replacement
        # even if another installation appeared after the empty-guest check.
        install_flags = ("-R", "--abi", args.abi)
    if args.abi == "x86":
        machine = adb("shell", "uname", "-m").stdout.strip()
        abi32 = adb("shell", "getprop", "ro.product.cpu.abilist32").stdout.strip()
        abi64 = adb("shell", "getprop", "ro.product.cpu.abilist64").stdout.strip()
        if (machine, abi32, abi64) != ("i686", "x86", ""):
            raise RuntimeError("The x86 diagnostic APK requires an i686 kernel and x86-only userspace")
        guest = {"kernelMachine": machine, "abis32": [abi32], "abis64": []}
    installed = adb("shell", "pm", "list", "packages", APPLICATION_ID).stdout.splitlines()
    if f"package:{APPLICATION_ID}" in installed:
        raise RuntimeError("Debug smoke requires an emulator without an existing eMuleBB installation")
    adb("install", *install_flags, package["payloadPath"], timeout=120)
    tv_evidence = {}
    startup = {}
    stage = "package-abi"
    native_initialized = False
    report = {"abi": args.abi, "sourceSha": args.source_sha, "apkSha256": package["apk"]["sha256"],
              "manifestSha256": args.manifest_sha256, "androidApiLevel": api,
              "packagedAbis": package["abis"], "publishable": False, **guest}
    try:
        if args.universal_tv or args.abi == "x86":
            details = adb("shell", "dumpsys", "package", APPLICATION_ID).stdout
            if re.findall(r"(?m)^\s*primaryCpuAbi=([^\s]+)\s*$", details) != [args.abi]:
                raise RuntimeError("The installed debug package selected an unexpected ABI")
            if args.abi == "x86" or host != args.abi:
                report["installedPrimaryAbi"] = args.abi
        if args.min_sdk == 28 and api == 30:
            stage = "app-managed-storage"
            adb("shell", "appops", "set", APPLICATION_ID, "MANAGE_EXTERNAL_STORAGE", "allow")
        # Follow the production smoke's fresh-guest wake and insecure keyguard dismissal.
        stage = "wake-display"
        adb("shell", "input", "keyevent", "KEYCODE_WAKEUP")
        stage = "dismiss-keyguard"
        adb("shell", "wm", "dismiss-keyguard")
        if args.tv_dpad:
            stage = "launch-leanback"
            tv_evidence["resolvedActivity"] = launch_leanback(adb, startup)
        else:
            stage = "launch-main"
            launch_main(adb, startup)
        stage = "native-profile"
        deadline = time.monotonic() + 45
        while True:
            settings = _run_as_shell(adb, f"test -s {PROFILE_SETTINGS}")
            startup["lastProfileProbeExitCode"] = settings.returncode
            if settings.returncode == 0:
                native_initialized = True
                break
            if time.monotonic() >= deadline:
                raise RuntimeError("The debug APK did not initialize its native settings profile")
            time.sleep(1)
        if args.min_sdk == 28:
            stage = "daemon-lifecycle"
            smoke_expanded_daemon(adb, package["buildIdentity"], tv_dpad=args.tv_dpad, api=api,
                                  startup_evidence=startup)
        if args.schema_149_upgrade:
            stage = "profile-upgrade"
            report["profileUpgrade"] = smoke_schema_149_upgrade(adb, package["buildIdentity"], output)
        if args.tv_dpad:
            tv_evidence.update(launcherCategory=LEANBACK_CATEGORY, startControl="start_service",
                               stopControl="stop_service", activation="dpad-center", appManagedStorage=True,
                               televisionGuest="android-tv", deviceQualification="emulator-only")
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError):
        _startup_diagnostics(adb, startup)
        _write_report(args.report, {**report, "status": "failed", "failureStage": stage,
                                    "nativeProfileInitialized": native_initialized,
                                    "authenticatedDaemonSmoke": False, "startupEvidence": startup})
        raise
    finally:
        adb("uninstall", APPLICATION_ID, timeout=60)
    _write_report(args.report, {**report, "status": "passed", "nativeProfileInitialized": native_initialized,
                                "authenticatedDaemonSmoke": args.min_sdk == 28,
                                **({"tvEvidence": tv_evidence} if args.tv_dpad else {"startupEvidence": startup})})
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
