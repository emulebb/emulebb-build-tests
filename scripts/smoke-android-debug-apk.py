#!/usr/bin/env python3
"""Verify one debug APK starts and initializes its native profile on an emulator."""

from __future__ import annotations

import argparse
import json
import re
import shlex
import subprocess
import sys
import time
import tomllib
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from emule_test_harness.android_adb_failure import AdbOperationFailure
from emule_test_harness.android_apk_device import existing_adb_server_version
from emule_test_harness.android_apk_lifecycle import (
    APPLICATION_ID, SETUP_SERVICE_PHASES, ProductionUi, _initial_visibility_facts,
    _request, _require_storage_defaults, admit_debug_payload,
)
from emule_test_harness.android_emulator import _app_identity
from emule_test_harness.paths import get_workspace_output_root


LEANBACK_CATEGORY = "android.intent.category.LEANBACK_LAUNCHER"
PROFILE_SETTINGS = "files/profile/emulebb-rust-settings.toml"
MAIN_ACTIVITIES = {f"{APPLICATION_ID}/.MainActivity", f"{APPLICATION_ID}/{APPLICATION_ID}.MainActivity"}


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


def _wait_tv_state(ui, expected, timeout=90):
    # MainActivity keeps the status above the TV's focusable controls in a
    # ScrollView. An owned lower viewport may omit it from the hierarchy.
    deadline = time.monotonic() + timeout
    up_moves = 0
    while True:
        nodes = ui.inspect()
        status = nodes.get("service_status")
        if ui.hierarchy_owner == "owned" and status is not None and status.get("package") == APPLICATION_ID:
            state = status.get("text")
            if state == expected:
                return
            if state == "Failed":
                break
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        if (ui.hierarchy_owner == "owned" and status is None and up_moves < 12
                and ui.navigation_snapshot.get("focusedControl") != "ambiguous"):
            ui.shell("input", "dpad", "keyevent", "KEYCODE_DPAD_UP")
            up_moves += 1
        time.sleep(min(1, remaining))
    raise RuntimeError("APK did not reach expected service state: " + expected)


def dpad_activate(ui, control):
    """Send Center only after the enabled control is the observed app-owned focus."""
    resource = f"{APPLICATION_ID}:id/{control}"
    for attempt in range(21):
        nodes = ui.elements()
        focused = [node for node in nodes if node.get("focused") == "true"]
        if ui.hierarchy_owner != "owned" or len(focused) > 1:
            raise RuntimeError("TV D-pad smoke requires an unambiguous, app-owned window and focus")
        if focused and focused[0].get("resource-id") == resource:
            if focused[0].get("enabled") == "true" and focused[0].get("clickable") == "true":
                ui.shell("input", "dpad", "keyevent", "KEYCODE_DPAD_CENTER")
                return
        elif attempt < 20:
            direction = "KEYCODE_DPAD_UP" if attempt < 10 else "KEYCODE_DPAD_DOWN"
            ui.shell("input", "dpad", "keyevent", direction)
        if attempt < 20:
            time.sleep(0.25)
    raise RuntimeError("TV D-pad did not reach the enabled eMuleBB control: " + control)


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


def smoke_expanded_daemon(adb, identity, *, tv_dpad=False, api=None, startup_evidence=None):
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
    parser.add_argument("--report", type=Path, required=True)
    args = parser.parse_args()
    if args.abi == "x86" and (args.min_sdk != 28 or args.expected_api != 28 or args.universal_tv):
        parser.error("The x86 diagnostic APK requires the 32-bit Android 9 API 28 guest")
    if args.tv_dpad != (args.expected_api == 36) or (
        args.tv_dpad and (not args.universal_tv or args.min_sdk != 28 or args.abi != "x86_64")
    ):
        parser.error("TV D-pad smoke requires the universal API 28 debug APK on the x86_64 API 36 TV guest")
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

    def adb(*command: str, check=True, timeout=15):
        if existing_adb_server_version(args.server_port) != server_version:
            raise RuntimeError("ADB server changed during debug smoke")
        return subprocess.run([str(args.adb), "-P", str(args.server_port), "-s", args.serial, *command],
                              check=check, timeout=timeout, capture_output=True, text=True)

    if (adb("shell", "getprop", "ro.kernel.qemu").stdout.strip() != "1"
            or adb("shell", "getprop", "sys.boot_completed").stdout.strip() != "1"
            or adb("shell", "getprop", "ro.product.cpu.abi").stdout.strip() != args.abi):
        raise RuntimeError("Select a booted emulator with the package ABI")
    api = int(adb("shell", "getprop", "ro.build.version.sdk").stdout.strip())
    if api < args.min_sdk or (args.min_sdk == 28 and api != args.expected_api):
        raise RuntimeError("Debug smoke requires a guest matching the selected SDK test path")
    guest = {}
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
    adb("install", package["payloadPath"], timeout=120)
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
            if args.abi == "x86":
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
