"""Check rollback mechanics on the isolated API 34 qualification emulator."""

from __future__ import annotations

import re
import shlex
from subprocess import TimeoutExpired

from .android_apk_lifecycle import APPLICATION_ID, PREFIX


class OwnedAndroidInstall:
    """Share installation and byte checks between the two owned emulator transports."""

    def __init__(self, command, prefix):
        if prefix not in (PREFIX, ("-s", "emulator-5580")):
            raise ValueError("The upgrade requires an owned emulator")
        self.command = command
        self.prefix = prefix

    def shell(self, *arguments: str) -> str:
        return self.command(*self.prefix, "shell", *arguments)

    def verify_apk(self, payload: dict) -> None:
        paths = self.shell("pm", "path", APPLICATION_ID).splitlines()
        if len(paths) != 1 or re.fullmatch(r"package:/data/app/[A-Za-z0-9_~=./-]+/base\.apk", paths[0]) is None:
            raise RuntimeError("Owned Android guest requires one installed APK")
        digest = self.shell("sha256sum", paths[0].removeprefix("package:")).split()
        if not digest or digest[0] != payload["apk"]["sha256"]:
            raise RuntimeError("Owned Android installed APK differs from the signed fixture")

    def install(self, payload: dict, *, replace: bool = False) -> None:
        options = ("-r",) if replace else ()
        result = self.command(*self.prefix, "install", *options, "--no-streaming", payload["payloadPath"], timeout=120)
        if result.splitlines()[-1:] != ["Success"]:
            from .android_adb_failure import AdbOperationFailure

            if "Failure [" in result:
                raise AdbOperationFailure(("install",), stderr=result, message="Owned Android ADB command failed")
            raise RuntimeError("Owned Android APK replacement did not report success" if replace else
                               "Owned Android baseline APK could not be installed for snapshot restore")
        self.verify_apk(payload)


class OwnedAndroidSnapshot(OwnedAndroidInstall):
    """Operate on the one disposable API 34 emulator owned by the guest probe."""

    def __init__(self, command):
        super().__init__(command, PREFIX)

    def snapshot(self, operation: str) -> None:
        result = self.command(*PREFIX, "emu", "avd", "snapshot", operation, "emulebb-pre-update", timeout=120)
        if result.splitlines()[-1:] != ["OK"]:
            raise RuntimeError(f"Owned Android snapshot {operation} did not succeed")

    def wait_for_adbd(self, *, timeout: int = 45) -> None:
        self.command(*PREFIX, "wait-for-device", timeout=timeout)

    def restore(self, payload: dict, set_stage) -> None:
        """Verify the old APK even if a completed snapshot lost its console reply."""
        set_stage("load")
        try:
            self.snapshot("load")
        except TimeoutExpired:
            # The console can lose its reply during the restore. Never submit a
            # second load while the first may be applying.
            set_stage("restore-adbd-after-timeout")
        else:
            set_stage("restore-adbd")
        try:
            self.wait_for_adbd(timeout=12)
        except TimeoutExpired:
            set_stage("restore-adbd-reconnect")
            devices = self.command("devices", timeout=5).splitlines()
            if (devices[:1] != ["List of devices attached"]
                    or any(line.split()[0] != PREFIX[1] for line in devices[1:] if line.strip())):
                raise RuntimeError("Android snapshot reconnect requires the owned ADB server")
            # Loading a snapshot can leave the old offline transport registered.
            self.command("reconnect", "offline", timeout=8)
            self.wait_for_adbd(timeout=20)
        set_stage("restore-root")
        if self.shell("id", "-u") != "0":
            raise RuntimeError("Android rollback lost its owned app-data inspection access")
        set_stage("restore-apk")
        self.verify_apk(payload)

    def root(self, set_stage) -> None:
        set_stage("guest")
        if (self.shell("getprop", "ro.kernel.qemu") != "1" or self.shell("getprop", "ro.build.version.sdk") != "34"
                or self.shell("getprop", "ro.debuggable") != "1" or self.shell("id", "-u") != "2000"):
            raise RuntimeError("Rollback snapshot preflight requires a fresh debuggable API 34 emulator")
        set_stage("adb-root")
        self.command(*PREFIX, "root")
        self.wait_for_adbd()
        if self.shell("id", "-u") != "0":
            raise RuntimeError("Owned Android adbd did not grant private app-data access")


def probe_rollback_snapshot(command, payload: dict, set_stage) -> dict:
    """Recover a private app-data marker and the exact baseline APK from one snapshot."""
    guest = OwnedAndroidSnapshot(command)
    shell = guest.shell
    guest.root(set_stage)
    set_stage("install")
    guest.install(payload)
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
    guest.snapshot("save")
    set_stage("remove")
    if command(*PREFIX, "uninstall", APPLICATION_ID, timeout=60) != "Success":
        raise RuntimeError("Owned Android baseline APK could not be removed before snapshot restore")
    if command(*PREFIX, "shell", "pm", "path", APPLICATION_ID, check=False):
        raise RuntimeError("Owned Android snapshot did not have a changed package state to restore")

    guest.restore(payload, set_stage)
    set_stage("readback")
    if (shell("stat", "-c", "%u:%g:%a", marker) != f"{owner}:600"
            or shell("cat", marker) != "emulebb-rollback-check"):
        raise RuntimeError("Owned Android snapshot did not recover app-private data and its permissions")
    set_stage("cleanup")
    guest.snapshot("delete")
    if command(*PREFIX, "uninstall", APPLICATION_ID, timeout=60) != "Success":
        raise RuntimeError("Owned Android rollback preflight could not clear its baseline APK")
    command(*PREFIX, "unroot")
    guest.wait_for_adbd()
    if shell("id", "-u") != "2000":
        raise RuntimeError("Owned Android adbd did not restore its ordinary shell user")
    return {"schema": "emulebb.android.apk-rollback-preflight/1", "status": "passed",
            "apkSha256": payload["apk"]["sha256"], "guestApi": 34,
            "privateDataAccess": True, "snapshotRestoredAppData": True, "snapshotRestoredExactApk": True}
