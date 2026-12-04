#!/usr/bin/env python3
"""Verify one debug APK starts and initializes its native profile on an emulator."""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from emule_test_harness.android_apk_device import existing_adb_server_version
from emule_test_harness.android_apk_lifecycle import APPLICATION_ID, ProductionUi, _request, admit_debug_payload
from emule_test_harness.android_emulator import _app_identity
from emule_test_harness.paths import get_workspace_output_root


def smoke_expanded_daemon(adb, identity):
    """Exercise startup and shutdown through the app's own controls on an owned guest."""
    ui = ProductionUi(lambda *command: adb(*command).stdout, prefix=())
    ui.wait_state("Stopped")
    key = ui.find("api_key", enabled=True).get("text", "")
    if re.fullmatch(r"[0-9a-f]{64}", key) is None:
        raise RuntimeError("Debug app did not expose a generated API key")
    forwarded = adb("forward", "--no-rebind", "tcp:0", "tcp:20017").stdout.strip()
    if not forwarded.isdecimal() or not 1 <= int(forwarded) <= 65535:
        raise RuntimeError("Debug app smoke could not allocate a private ADB forward")
    port = int(forwarded)
    try:
        ui.click("start_service")
        ui.wait_state("Running")
        status, raw = _request(port, "/api/v1/app", key)
        if status != 200 or _request(port, "/api/v1/app")[0] != 401:
            raise RuntimeError("Debug app REST authentication did not pass")
        _app_identity(json.loads(raw), identity)
        status, body = _request(port, "/")
        if status != 200 or b"<html" not in body.lower():
            raise RuntimeError("Debug app did not serve its bundled WebUI")
        ui.click("stop_service")
        ui.wait_state("Stopped")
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
    parser.add_argument("--abi", choices=("arm64-v8a", "x86_64", "armeabi-v7a"), required=True)
    parser.add_argument("--min-sdk", type=int, choices=(28, 31), default=31)
    parser.add_argument("--expected-api", type=int, choices=(28, 29, 30), default=28)
    parser.add_argument("--universal-tv", action="store_true")
    parser.add_argument("--report", type=Path, required=True)
    args = parser.parse_args()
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
    installed = adb("shell", "pm", "list", "packages", APPLICATION_ID).stdout.splitlines()
    if f"package:{APPLICATION_ID}" in installed:
        raise RuntimeError("Debug smoke requires an emulator without an existing eMuleBB installation")
    adb("install", package["payloadPath"], timeout=120)
    try:
        if args.universal_tv:
            details = adb("shell", "dumpsys", "package", APPLICATION_ID).stdout
            if re.findall(r"(?m)^\s*primaryCpuAbi=([^\s]+)\s*$", details) != [args.abi]:
                raise RuntimeError("The universal development APK selected an unexpected ABI")
        if args.min_sdk == 28 and api == 30:
            adb("shell", "appops", "set", APPLICATION_ID, "MANAGE_EXTERNAL_STORAGE", "allow")
        adb("shell", "am", "start", "-W", "-n", f"{APPLICATION_ID}/.MainActivity")
        deadline = time.monotonic() + 45
        while True:
            settings = adb("shell", "run-as", APPLICATION_ID, "test", "-s",
                           "files/profile/emulebb-rust-settings.toml", check=False)
            if settings.returncode == 0:
                break
            if time.monotonic() >= deadline:
                raise RuntimeError("The debug APK did not initialize its native settings profile")
            time.sleep(1)
        if args.min_sdk == 28:
            smoke_expanded_daemon(adb, package["buildIdentity"])
    finally:
        adb("uninstall", APPLICATION_ID, timeout=60)
    args.report.parent.mkdir(parents=True, exist_ok=True)
    with args.report.open("x", encoding="utf-8") as report:
        json.dump({"status": "passed", "abi": args.abi, "sourceSha": args.source_sha,
                   "apkSha256": package["apk"]["sha256"], "manifestSha256": args.manifest_sha256,
                   "nativeProfileInitialized": True, "androidApiLevel": api, "packagedAbis": package["abis"],
                   "authenticatedDaemonSmoke": args.min_sdk == 28, "publishable": False}, report, indent=2)
        report.write("\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
