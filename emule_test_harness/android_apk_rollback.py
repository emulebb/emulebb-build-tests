"""Check rollback mechanics on the isolated API 34 qualification emulator."""

from __future__ import annotations

import re
import shlex

from .android_apk_lifecycle import APPLICATION_ID, PREFIX


def probe_rollback_snapshot(command, payload: dict, set_stage) -> dict:
    """Recover a private app-data marker and the exact baseline APK from one snapshot."""
    def shell(*arguments: str) -> str:
        return command(*PREFIX, "shell", *arguments)

    def snapshot(operation: str) -> None:
        result = command(*PREFIX, "emu", "avd", "snapshot", operation, "emulebb-pre-update", timeout=120)
        if result.splitlines()[-1:] != ["OK"]:
            raise RuntimeError(f"Owned Android snapshot {operation} did not succeed")

    def wait_for_adbd() -> None:
        command(*PREFIX, "wait-for-device", timeout=45)

    def verify_baseline_apk() -> None:
        paths = shell("pm", "path", APPLICATION_ID).splitlines()
        if len(paths) != 1 or re.fullmatch(r"package:/data/app/[A-Za-z0-9_~=./-]+/base\.apk", paths[0]) is None:
            raise RuntimeError("Owned Android snapshot requires one installed APK")
        digest = shell("sha256sum", paths[0].removeprefix("package:")).split()
        if not digest or digest[0] != payload["apk"]["sha256"]:
            raise RuntimeError("Owned Android baseline APK differs from the signed fixture")

    set_stage("guest")
    if (shell("getprop", "ro.kernel.qemu") != "1" or shell("getprop", "ro.build.version.sdk") != "34"
            or shell("getprop", "ro.debuggable") != "1" or shell("id", "-u") != "2000"):
        raise RuntimeError("Rollback snapshot preflight requires a fresh debuggable API 34 emulator")
    set_stage("adb-root")
    command(*PREFIX, "root")
    wait_for_adbd()
    if shell("id", "-u") != "0":
        raise RuntimeError("Owned Android adbd did not grant private app-data access")

    set_stage("install")
    installation = command(*PREFIX, "install", "--no-streaming", payload["payloadPath"], timeout=120)
    if installation.splitlines()[-1:] != ["Success"]:
        raise RuntimeError("Owned Android baseline APK could not be installed for snapshot restore")
    verify_baseline_apk()
    set_stage("private-data")
    data = f"/data/user/0/{APPLICATION_ID}"
    marker = f"{data}/emulebb-rollback-preflight"
    owner = shell("stat", "-c", "%u:%g", data)
    if re.fullmatch(r"1[0-9]{4}:1[0-9]{4}", owner) is None:
        raise RuntimeError("Owned Android app data lacks the selected package UID and GID")
    shell("sh", "-c", shlex.quote(f"printf emulebb-rollback-check > {marker}"))
    shell("chmod", "600", marker)
    shell("chown", owner, marker)
    shell("sync")
    set_stage("save")
    snapshot("save")
    set_stage("remove")
    if command(*PREFIX, "uninstall", APPLICATION_ID, timeout=60) != "Success":
        raise RuntimeError("Owned Android baseline APK could not be removed before snapshot restore")
    if command(*PREFIX, "shell", "pm", "path", APPLICATION_ID, check=False):
        raise RuntimeError("Owned Android snapshot did not have a changed package state to restore")

    set_stage("load")
    snapshot("load")
    wait_for_adbd()
    set_stage("readback")
    if (shell("id", "-u") != "0" or shell("stat", "-c", "%u:%g:%a", marker) != f"{owner}:600"
            or shell("cat", marker) != "emulebb-rollback-check"):
        raise RuntimeError("Owned Android snapshot did not recover app-private data and its permissions")
    verify_baseline_apk()
    set_stage("cleanup")
    snapshot("delete")
    if command(*PREFIX, "uninstall", APPLICATION_ID, timeout=60) != "Success":
        raise RuntimeError("Owned Android rollback preflight could not clear its baseline APK")
    command(*PREFIX, "unroot")
    wait_for_adbd()
    if shell("id", "-u") != "2000":
        raise RuntimeError("Owned Android adbd did not restore its ordinary shell user")
    return {"schema": "emulebb.android.apk-rollback-preflight/1", "status": "passed",
            "apkSha256": payload["apk"]["sha256"], "guestApi": 34,
            "privateDataAccess": True, "snapshotRestoredAppData": True, "snapshotRestoredExactApk": True}
