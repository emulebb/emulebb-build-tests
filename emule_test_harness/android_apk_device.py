"""Bounded physical-phone admission and smoke; preserve the operator ADB server.

WHY: the emulator owner owns a disposable guest and intentionally changes boot,
permissions and power state. A real phone needs a separate, narrower owner.
"""
from __future__ import annotations

import hashlib
import http.client
import json
import math
import os
from pathlib import Path
import re
import shlex
import socket
import subprocess
import sys
import time
from dataclasses import dataclass

from .android_apk_lifecycle import (
    APPLICATION_ID, APK_NAVIGATION_CONTROLS, LEANBACK_CATEGORY, MAIN_ACTIVITIES, PRODUCTION_ABIS,
    TV_DEVELOPMENT_ABIS, DeviceUiUnavailable, ProductionUi, _request, admit_production_certificate,
    require_fresh_seed_discovery_disabled, required_apk_cases, wait_dpad_state,
)
from .android_apk_profile import OwnedUpdateApproval, admit_owned_update, admit_storage_configuration, read_hashed_receipt
from .android_adb_failure import AdbOperationFailure, StartupSummaryCapture
from .rust_rest_contract import iter_library_roots


@dataclass(frozen=True)
class OwnedResetApproval:
    """Authority to uninstall only the previously verified owned package."""
    device_hash: str
    installed: dict


@dataclass(frozen=True)
class ThemeChangeApproval:
    """A recognized mode to which this exact device can be restored."""
    device_hash: str
    baseline: str


class _ThemeNotSettled(RuntimeError):
    """A recognized activity or window still shows the previous theme."""


def _admit_reset(receipt: dict, *, device_hash: str, signer: str) -> OwnedResetApproval:
    if (receipt.get("schema") != "emulebb.android.physical-device/1"
            or receipt.get("status") not in {"passed", "setup-required"}
            or receipt.get("ownedInstallation") is not True or receipt.get("debugBuild") is not False
            or receipt.get("deviceSerialSha256") != device_hash or receipt.get("signerSha256") != signer
            or not isinstance(receipt.get("apkSha256"), str)
            or re.fullmatch(r"[0-9a-f]{64}", receipt["apkSha256"]) is None
            or type(receipt.get("versionCode")) is not int or receipt["versionCode"] < 1
            or not isinstance(receipt.get("versionName"), str) or not receipt["versionName"]):
        raise RuntimeError("Reset requires the exact owned production installation receipt")
    return OwnedResetApproval(device_hash, receipt)


def _guard_default_directories(shell) -> None:
    """Allow only empty canonical children; never enumerate their contents into evidence."""
    script = ("root=/sdcard/Download/eMuleBB; "
        "test \"$(readlink -f /sdcard/Download)\" = /storage/emulated/0/Download || exit 1; "
        "if test -L \"$root\" || { test -e \"$root\" && ! test -d \"$root\"; }; then exit 1; fi; "
        "for leaf in Incoming Shared; do p=\"$root/$leaf\"; "
        "if test -L \"$p\" || { test -e \"$p\" && ! test -d \"$p\"; }; then exit 1; fi; "
        "if test -d \"$p\"; then test \"$(readlink -f \"$p\")\" = \"/storage/emulated/0/Download/eMuleBB/$leaf\" || exit 1; "
        "listing=$(ls -A \"$p\") || exit 1; test -z \"$listing\" || exit 1; fi; done; "
        "if test -d \"$root\"; then test \"$(readlink -f \"$root\")\" = /storage/emulated/0/Download/eMuleBB || exit 1; "
        "ls -A \"$root\" >/dev/null || exit 1; for p in \"$root\"/* \"$root\"/.[!.]* \"$root\"/..?*; do "
        "test -e \"$p\" || test -L \"$p\" || continue; "
        "case \"${p##*/}\" in Incoming|Shared) ;; *) exit 1 ;; esac; done; fi; echo safe")
    if shell("sh", "-c", shlex.quote(script)) != "safe":
        raise RuntimeError("Default phone directories are redirected or contain existing files")


def _verify_reset_candidate(payload: dict) -> None:
    path = Path(payload["payloadPath"])
    if path.is_symlink() or not path.is_file():
        raise RuntimeError("Owned reset requires the admitted candidate APK")
    with path.open("rb") as stream:
        if hashlib.file_digest(stream, "sha256").hexdigest() != payload["apk"]["sha256"]:
            raise RuntimeError("Owned reset candidate APK bytes changed")


def _verify_fresh_storage(settings: dict, roots: list[dict]) -> None:
    from .android_apk_profile import INCOMING, SHARED
    entries = roots
    if (settings.get("effective", {}).get("storage", {}).get("incomingDirectory") != INCOMING
            or settings.get("saved", {}).get("storage", {}).get("incomingDirectory", {}).get("value") != INCOMING
            or settings.get("application", {}).get("pendingRestart") or settings.get("application", {}).get("failed") or not isinstance(entries, list)
            or any(not isinstance(root, dict) or not isinstance(root.get("path"), str) for root in entries)
            or {root["path"] for root in entries} != {SHARED, INCOMING}
            or {root["path"] for root in entries if root.get("managed") is False} != {SHARED}
            or any(root.get("watchEnabled") is not False for root in entries)):
        raise RuntimeError("Fresh profile REST storage defaults differ")


def _window_bar_appearance(block: str) -> str:
    """Read AOSP LayoutParams' complete outer mAttrs, including zero appearance."""
    matches = list(re.finditer(r"(?m)^([ \t]*)mAttrs=\{", block))
    if len(matches) != 1:
        raise RuntimeError("Owned window attributes are unavailable")
    match = matches[0]
    start = match.end() - 1
    depth = 0
    end = None
    for index in range(start, len(block)):
        if block[index] == "{":
            depth += 1
        elif block[index] == "}":
            depth -= 1
            if depth == 0:
                end = index
                break
    if end is None:
        raise RuntimeError("Owned window attributes are incomplete")
    attrs = block[start:end + 1]
    flags = re.findall(r"(?m)^" + re.escape(match[1]) + r"  fl=([^\n}]*)", attrs)
    if (re.search(r"\bty=", attrs.partition("\n")[0]) is None or len(flags) != 1
            or re.match(r"\s*Requested w=\d+ h=\d+ mLayoutSeq=", block[end + 1:]) is None):
        raise RuntimeError("Owned window attributes are unrecognized")
    # WHY: Android can dump 32-bit LayoutParams flags as hex; require the
    # actual FLAG_SECURE bit or its exact symbolic token before changing theme.
    def decode(value, bits):
        value = value.strip()
        if re.fullmatch(r"[0-9a-fA-F]+", value) and len(value) <= 8:
            number = int(value, 16)
            return {name for name, bit in bits.items() if number & bit}
        if (re.fullmatch(r"[A-Z][A-Z_0-9]*(?:\s+[A-Z][A-Z_0-9]*)*", value)
                and all(re.fullmatch(r"[0-9a-fA-F]+", token) is None for token in value.split())):
            return set(value.split())
        raise RuntimeError("Owned window attributes are unrecognized")

    if "SECURE" not in decode(flags[0], {"SECURE": 0x2000}):
        raise RuntimeError("Owned window attributes are unrecognized")
    appearances = re.findall(r"(?m)^" + re.escape(match[1]) + r"  apr=([^\n}]*)", attrs)
    if len(appearances) > 1:
        raise RuntimeError("Owned window appearance is ambiguous")
    return " ".join(sorted(decode(appearances[0], {
        "LIGHT_STATUS_BARS": 0x8, "LIGHT_NAVIGATION_BARS": 0x10,
    }))) if appearances else ""


def _configuration_night_mode(config: str) -> str:
    """Classify a complete Android Configuration.toString() night qualifier."""
    # WHY: AOSP Android 12–17 prints no qualifier for day and `?night` for
    # undefined; require its configuration shape before interpreting absence.
    if re.match(r"^\{[0-9]+\.[0-9]+(?:[Ee][+-]?[0-9]+)? +(?:\?|[0-9]+)mcc(?:\?|[0-9]+)mnc(?:\s|})", config) is None:
        raise RuntimeError("Owned activity night configuration is unrecognized")
    depth = 0
    qualifiers = []
    for match in re.finditer(r"[{}]|[^\s{}]+", config):
        token = match[0]
        if token == "{":
            depth += 1
        elif token == "}":
            depth -= 1
            if depth < 0 or (depth == 0 and match.end() != len(config)):
                raise RuntimeError("Owned activity night configuration is unrecognized")
        elif token in {"night", "?night"}:
            if depth != 1:
                raise RuntimeError("Owned activity night configuration is unrecognized")
            qualifiers.append(token)
        elif depth == 1 and (token == "notnight" or token.startswith(("night=", "?night="))):
            raise RuntimeError("Owned activity night configuration is unrecognized")
    if depth != 0:
        raise RuntimeError("Owned activity night configuration is unrecognized")
    if len(qualifiers) > 1:
        raise RuntimeError("Owned activity night configuration is unrecognized")
    return {"night": "yes", "?night": "undefined"}.get(qualifiers[0], "no") if qualifiers else "no"


def _check_system_theme(command, prefix: tuple, open_main, journal=None) -> dict:
    """Temporarily switch only night mode, restoring its exact recognized setting."""
    def shell(*args, **kwargs):
        return command(*prefix, "shell", *args, **kwargs)
    baseline = shell("cmd", "uimode", "night")
    match = re.fullmatch(r"Night mode: (yes|no|auto)", baseline)
    if match is None:
        raise RuntimeError("System night mode baseline is not exactly restorable")
    def observe(mode=None):
        def unavailable(message):
            # WHY: activity recreation can temporarily remove owned records after
            # a mode switch; baseline admission must still fail before mutation.
            raise (RuntimeError if mode is None else _ThemeNotSettled)(message)

        activity = shell("dumpsys", "activity", "activities")
        window = shell("dumpsys", "window", "windows")
        # Bound inspection to the app's resumed activity and its own window;
        # neither raw dumps nor UI hierarchy are retained.
        resumed = re.search(r"(?m)^.*(?:topResumedActivity|mResumedActivity).*" + re.escape(APPLICATION_ID) + r"/\.MainActivity\b.*$", activity)
        blocks = re.split(r"(?m)^\s*Window #\d+ ", window)
        owned = [block for block in blocks[1:] if re.search(r"\bu0 " + re.escape(APPLICATION_ID) + r"/" + re.escape(APPLICATION_ID) + r"\.MainActivity\b", block.partition("\n")[0])]
        if len(owned) > 1:
            raise RuntimeError("Theme observation has ambiguous owned windows")
        # A present, unique owned window must remain secure even while the
        # activity is being recreated; invalid attributes are never retried.
        appearance = _window_bar_appearance(owned[0]).split() if len(owned) == 1 else None
        activity_blocks = re.split(r"(?m)^\s*\*?\s*Hist\s+#\d+:", activity)
        own_activity = [block for block in activity_blocks[1:] if re.search(r"\bu0 " + re.escape(APPLICATION_ID) + r"/\.MainActivity\b", block.partition("\n")[0])]
        if len(own_activity) > 1:
            raise RuntimeError("Theme observation has ambiguous owned activities")
        config_lines = re.findall(r"(?m)^[ \t]*CurrentConfiguration\b[^\n]*$", own_activity[0]) if own_activity else []
        if len(config_lines) > 1:
            raise RuntimeError("Owned activity night configuration is ambiguous")
        config = re.fullmatch(r"[ \t]*CurrentConfiguration=([^\n]*)", config_lines[0]) if config_lines else None
        if config_lines and config is None:
            raise RuntimeError("Owned activity night configuration is unrecognized")
        actual_mode = _configuration_night_mode(config[1]) if config is not None else None
        if resumed is None or not owned:
            unavailable("Theme observation requires the resumed owned activity and window")
        if config is None:
            unavailable("Owned activity night configuration is unavailable")
        if actual_mode == "undefined":
            unavailable("Owned activity night configuration is undefined")
        if mode is not None and actual_mode != mode:
            raise _ThemeNotSettled("Owned activity night configuration has not settled")
        if mode is not None and any((flag in appearance) != (mode == "no") for flag in
                ("LIGHT_STATUS_BARS", "LIGHT_NAVIGATION_BARS")):
            raise _ThemeNotSettled("Owned window bar appearance has not settled")

    observe()
    approval = ThemeChangeApproval(hashlib.sha256(prefix[1].encode()).hexdigest(), match[1])
    state = {"baseline": approval.baseline, "status": "in-progress", "baselineRestored": False}
    if journal is not None:
        journal(state)
    checks_passed = False
    try:
        for mode in ("yes", "no"):
            shell("cmd", "uimode", "night", mode, theme_change=approval)
            open_main()
            deadline = time.monotonic() + 5
            while True:
                try:
                    observe(mode)
                    break
                except _ThemeNotSettled:
                    if time.monotonic() >= deadline:
                        raise
                    time.sleep(0.25)
        checks_passed = True
    finally:
        restored = False
        try:
            shell("cmd", "uimode", "night", approval.baseline, theme_change=approval)
            if shell("cmd", "uimode", "night") != baseline:
                raise RuntimeError("System night mode restoration failed")
            restored = True
        finally:
            state.update(status="passed" if checks_passed and restored else "failed", baselineRestored=restored)
            if checks_passed:
                state["nightAndDay"] = "passed"
            if journal is not None:
                journal(state)
    return state


def _safe_service_phase(text: str | None) -> str:
    """Classify only source-owned status values; never retain arbitrary screen text."""
    if text in {"Stopped", "Starting", "Running", "Stopping", "Failed"}:
        return text
    if text == "Service connection interrupted":
        return "connection-interrupted"
    return "unrecognized"


def _visible_app_version(ui: ProductionUi, version: str) -> dict:
    node = ui.find("app_version")
    size = re.findall(r"(\d+)x(\d+)", ui.shell("wm", "size"))
    bounds = re.fullmatch(r"\[(\d+),(\d+)\]\[(\d+),(\d+)\]", node.get("bounds", ""))
    if (node.get("text") != "eMuleBB " + version or node.get("visible-to-user") == "false"
            or not size or bounds is None):
        raise RuntimeError("Physical app version label is absent, mismatched or not visible")
    width, height = map(int, size[-1])
    x1, y1, x2, y2 = map(int, bounds.groups())
    if not (0 <= x1 < x2 <= width and 0 < y1 < y2 < height):
        raise RuntimeError("Physical app version label is clipped outside the display")
    return {"versionName": version, "bounds": [x1, y1, x2, y2],
            "displayBounds": [0, 0, width, height], "whollyVisible": True}


def _trusted_chooser_component(component: str) -> bool:
    return re.fullmatch(r"(?:android|com\.android\.intentresolver)/[\w.$]+", component) is not None


def _resolve_system_chooser(ui: ProductionUi) -> str:
    document = ui.shell("cmd", "package", "resolve-activity", "--brief", "--user", "0", "-a", "android.intent.action.CHOOSER")
    component = document.splitlines()[-1] if document.splitlines() else ""
    if not _trusted_chooser_component(component):
        raise RuntimeError("Android chooser resolution did not select a trusted platform package")
    return component


def _owned_system_chooser(document: str, *, resolved_component: str) -> bool:
    if not _trusted_chooser_component(resolved_component):
        return False
    resumed = re.search(r"(?:mResumedActivity|topResumedActivity)[^\n]*ActivityRecord\{([0-9a-f]+) u0 "
                        r"([^\s}]+)", document)
    if resumed is None or resumed[2] != resolved_component:
        return False
    records = list(re.finditer(r"(?m)^\s*(?:\*\s+)?Hist\s+#\d+:\s+ActivityRecord\{([0-9a-f]+) u0 ([^\s}]+)[^\n]*", document))
    for index, record in enumerate(records):
        if record[1] == resumed[1] and record[2] == resumed[2]:
            block = document[record.end():records[index + 1].start() if index + 1 < len(records) else len(document)]
            return re.search(r"\blaunchedFromPackage=" + re.escape(APPLICATION_ID) + r"(?:\s|$)", block) is not None
    return False


def _share_diagnostics_without_sending(ui: ProductionUi) -> dict:
    component = _resolve_system_chooser(ui)
    ui.click("share_diagnostics")
    deadline = time.monotonic() + 30
    while not _owned_system_chooser(ui.shell("dumpsys", "activity", "activities"), resolved_component=component):
        if time.monotonic() >= deadline:
            raise RuntimeError("Diagnostic ZIP did not open its owned Android system chooser")
        time.sleep(0.5)
    # Only dismiss the verified chooser; never inspect or select its recipients.
    ui.shell("input", "keyevent", "KEYCODE_BACK")
    ui.wait_state("Stopped", timeout=30)
    return {"status": "passed", "chooser": "android-system", "launchedFromOwnedApp": True,
            "recipientSelected": False, "dismissed": True}


def _ui_failure_metadata(ui: ProductionUi) -> dict:
    """Retain only resource IDs/boolean flags and foreground package, never UI values."""
    result = {"foregroundPackage": None}
    if getattr(ui, "last_action", None) is not None:
        result["lastAction"] = ui.last_action
    errors = []
    try:
        navigation = ui.failure_navigation() if hasattr(ui, "failure_navigation") else {}
        if isinstance(navigation, dict) and navigation.get("control") in APK_NAVIGATION_CONTROLS:
            safe = {"control": navigation["control"]}
            for name in ("displayBounds", "scrollBounds", "lastGesture"):
                value = navigation.get(name)
                if isinstance(value, list) and len(value) == 4 and all(type(n) is int and 0 <= n <= 32768 for n in value):
                    safe[name] = value
            for name in ("forwardAttempts", "backwardAttempts", "forwardProgress", "backwardProgress"):
                if type(navigation.get(name)) is int and 0 <= navigation[name] <= 6:
                    safe[name] = navigation[name]
            if type(navigation.get("imeVisible")) is bool:
                safe["imeVisible"] = navigation["imeVisible"]
            result["navigation"] = safe
    except Exception as error:
        errors.append({"action": "navigation", "errorType": type(error).__name__})
    try:
        elements = ui.elements()
        status = next((node for node in elements if node.get("resource-id") == APPLICATION_ID + ":id/service_status"), {})
        result["servicePhase"] = _safe_service_phase(status.get("text"))
        controls = []
        for node in elements:
            resource = node.get("resource-id", "")
            if re.fullmatch(r"[A-Za-z0-9_.]+:id/[A-Za-z0-9_]+", resource):
                controls.append({"resourceId": resource, **{flag: node.get(flag) == "true" for flag in (
                    "enabled", "clickable", "checkable", "checked", "focusable", "focused", "scrollable", "password")}})
        result.update(hierarchyNodeCount=len(elements), resourceControlCount=len(controls),
                      controls=controls[:128], controlsTruncated=len(controls) > 128)
    except Exception as error:
        errors.append({"action": "resource-ids", "errorType": type(error).__name__})
    try:
        activities = ui.shell("dumpsys", "activity", "activities")
        match = re.search(r"(?:mResumedActivity|topResumedActivity)[^\n]*?\b([A-Za-z0-9_]+(?:\.[A-Za-z0-9_]+)+)/", activities)
        if match:
            result["foregroundPackage"] = match[1]
    except Exception as error:
        errors.append({"action": "foreground-package", "errorType": type(error).__name__})
    if errors:
        result["inspectionErrors"] = errors
    return result


def runtime_permission_granted(document: str, permission: str, *, require_record: bool = False) -> bool:
    """Read only the selected package's User 0 runtime-permission grant record."""
    if len(document.encode("utf-8")) > 1024**2:
        raise RuntimeError("Android package permission dump exceeds its bound")
    lines = document.splitlines()

    def block(start):
        indent = len(lines[start]) - len(lines[start].lstrip())
        end = start + 1
        while end < len(lines):
            line = lines[end]
            if line.strip() and (len(line) - len(line.lstrip()) <= indent
                                 or re.match(r"\s*Package \[", line)):
                break
            end += 1
        return range(start + 1, end)

    packages = [index for index, line in enumerate(lines)
                if re.match(r"\s*Package \[" + re.escape(APPLICATION_ID) + r"\](?:\s|$)", line)]
    if len(packages) != 1:
        raise RuntimeError("Android permission dump does not identify one selected package")
    users = [index for index in block(packages[0]) if re.match(r"\s*User 0:(?:\s|$)", lines[index])]
    if len(users) != 1 or re.search(r"\binstalled=true\b", lines[users[0]]) is None:
        raise RuntimeError("Android permission dump does not identify the installed primary-user package")
    sections = [index for index in block(users[0]) if lines[index].strip() == "runtime permissions:"]
    if not sections:
        if require_record:
            raise RuntimeError("Android package is missing the selected runtime permission record")
        return False
    if len(sections) != 1:
        raise RuntimeError("Android package has ambiguous runtime permission sections")
    matches = []
    for index in block(sections[0]):
        match = re.match(r"\s*" + re.escape(permission) + r":\s*granted=(true|false)(?:,|\s|$)", lines[index])
        if match:
            matches.append(match[1] == "true")
    if len(matches) > 1:
        raise RuntimeError("Android package has ambiguous runtime permission records")
    if require_record and not matches:
        raise RuntimeError("Android package is missing the selected runtime permission record")
    return bool(matches and matches[0])


def _normal_permission_setup(ui: ProductionUi, *, api: int, changes: list) -> dict:
    """Grant only this owned install through app buttons and unambiguous stock UI."""
    def granted(permission):
        if permission == "MANAGE_EXTERNAL_STORAGE":
            return bool(re.search(r"MANAGE_EXTERNAL_STORAGE:\s*allow\b", ui.shell(
                "appops", "get", "--user", "0", APPLICATION_ID, permission)))
        return runtime_permission_granted(ui.shell("dumpsys", "package", APPLICATION_ID),
                                          "android.permission." + permission)

    def foreground(package):
        return bool(re.search(r"(?:mResumedActivity|topResumedActivity)[^\n]*\b" + re.escape(package) + r"/",
                              ui.shell("dumpsys", "activity", "activities")))

    def rectangle(node):
        match = re.fullmatch(r"\[(\d{1,5}),(\d{1,5})\]\[(\d{1,5}),(\d{1,5})\]", node.get("bounds", ""))
        if match is None:
            return None
        x1, y1, x2, y2 = map(int, match.groups())
        if x2 <= x1 or y2 <= y1 or max(x1, y1, x2, y2) > 32768:
            return None
        return x1, y1, x2, y2

    def tap(node):
        bounds = rectangle(node)
        if bounds is None:
            return False
        x1, y1, x2, y2 = bounds
        ui.shell("input", "tap", str((x1 + x2) // 2), str((y1 + y2) // 2))
        return True

    settings_diagnostic = None

    def settings_snapshot(elements, *, foreground_matched, app_visible, candidates):
        # Only closed categories and bounded geometry survive the Settings snapshot.
        ids = {"android:id/switch_widget": "android-switch", "android:id/checkbox": "android-checkbox",
               "com.android.settings:id/switch_widget": "settings-switch"}
        classes = {"android.widget.Switch": "switch", "android.widget.CheckBox": "checkbox",
                   "android.widget.ToggleButton": "toggle", "androidx.appcompat.widget.SwitchCompat": "switch-compat"}
        def boolean(value):
            return {"true": True, "false": False}.get(value)
        def control(node):
            match = re.fullmatch(r"\[(\d{1,5}),(\d{1,5})\]\[(\d{1,5}),(\d{1,5})\]", node.get("bounds", ""))
            bounds = [int(part) for part in match.groups()] if match else None
            if bounds is not None and any(part > 32768 for part in bounds):
                bounds = None
            return {"resource": ids.get(node.get("resource-id"), "other"),
                    "class": classes.get(node.get("class"), "other"), "bounds": bounds,
                    "checked": boolean(node.get("checked")), "enabled": boolean(node.get("enabled"))}
        controls = [node for node in elements if node.get("package") == "com.android.settings"
                    and node.get("checkable") == "true"]
        return {"foregroundMatched": foreground_matched, "ownAppVisible": app_visible,
                "candidateCount": min(len(candidates), 9), "controls": [control(node) for node in controls[:8]],
                "controlsTruncated": len(controls) > 8}

    def allow(permission, button, *, settings=False):
        nonlocal settings_diagnostic
        if granted(permission):
            return True
        ui.click(button)
        try:
            deadline = time.monotonic() + 10
            candidates = []
            label_tapped = False
            change = None
            while True:
                elements = ui.elements()
                packages = {"com.android.settings"} if settings else {
                    "com.android.permissioncontroller", "com.google.android.permissioncontroller"}
                active = next((package for package in packages if foreground(package)), None)
                app_visible = any(node.get("package") in packages and
                    (node.get("text", "").strip() == "eMuleBB" if settings else "eMuleBB" in node.get("text", ""))
                    for node in elements)
                if not settings:
                    app_visible = active is not None and any(node.get("package") == active and
                        "eMuleBB" in node.get("text", "") for node in elements)
                if active is not None and app_visible:
                    if settings:
                        candidates = [node for node in elements if node.get("package") == active
                                      and node.get("enabled") == "true" and node.get("checkable") == "true"]
                    else:
                        candidates = [node for node in elements if node.get("package") == active
                                      and node.get("enabled") == "true" and node.get("clickable") == "true"
                                      and node.get("resource-id") in {package + ":id/permission_allow_button" for package in packages}]
                    if settings:
                        settings_diagnostic = settings_snapshot(elements, foreground_matched=True,
                                                                app_visible=True, candidates=candidates)
                        if len(candidates) > 1 and not label_tapped:
                            labels = [node for node in elements if node.get("package") == active
                                      and node.get("text", "").strip() == "eMuleBB" and node.get("enabled") == "true"]
                            checkables = [node for node in elements if node.get("package") == active
                                          and node.get("checkable") == "true"]
                            label_bounds = rectangle(labels[0]) if len(labels) == 1 else None
                            switch_bounds = [rectangle(node) for node in checkables]
                            if label_bounds is not None and all(bounds is not None for bounds in switch_bounds):
                                x = (label_bounds[0] + label_bounds[2]) // 2
                                y = (label_bounds[1] + label_bounds[3]) // 2
                                if not any(x1 <= x < x2 and y1 <= y < y2 for x1, y1, x2, y2 in switch_bounds):
                                    tap(labels[0])
                                    label_tapped = True
                                    change = {"permission": permission, "method": "normal-settings-ui",
                                              "before": "denied", "after": "unconfirmed"}
                                    changes.append(change)
                                    if granted(permission):
                                        change["after"] = "granted"
                                        return True
                                    if time.monotonic() < deadline:
                                        continue
                    break
                if settings:
                    settings_diagnostic = settings_snapshot(elements, foreground_matched=active is not None,
                                                            app_visible=app_visible, candidates=[])
                if time.monotonic() >= deadline:
                    if settings:
                        settings_diagnostic["reason"] = "foreground-or-label-timeout"
                    return False
                time.sleep(0.5)
            # Never guess between Samsung/stock controls or turn an existing
            # grant off. Ambiguous UI remains an explicit manual setup step.
            if len(candidates) != 1 or settings and candidates[0].get("checked") != "false":
                if settings:
                    settings_diagnostic["reason"] = "candidate-count" if len(candidates) != 1 else "checked-state"
                return False
            # The label may itself grant access, including after the immediate check.
            if settings and label_tapped and granted(permission):
                change["after"] = "granted"
                return True
            if not tap(candidates[0]):
                if settings:
                    settings_diagnostic["reason"] = "invalid-bounds"
                return False
            if change is None:
                change = {"permission": permission, "method": "normal-settings-ui" if settings else "normal-permission-dialog",
                          "before": "denied", "after": "unconfirmed"}
                changes.append(change)
            deadline = time.monotonic() + 10
            while not granted(permission):
                if time.monotonic() >= deadline:
                    if settings:
                        settings_diagnostic["reason"] = "grant-timeout"
                    return False
                time.sleep(0.5)
            change["after"] = "granted"
            if settings:
                settings_diagnostic["reason"] = "grant-confirmed"
            return True
        finally:
            ui.shell("input", "keyevent", "KEYCODE_BACK")
            ui.shell("am", "start", "-W", "--user", "0", "-n", APPLICATION_ID + "/.MainActivity")
            if _safe_service_phase(ui.find("service_status").get("text")) not in {"Stopped", "Failed"}:
                raise RuntimeError("Physical app changed service phase during normal permission setup")

    complete = allow("MANAGE_EXTERNAL_STORAGE", "grant_all_files_access", settings=True)
    if complete and api >= 33:
        complete = allow("POST_NOTIFICATIONS", "allow_notifications")
    if complete and api >= 37:
        complete = allow("ACCESS_LOCAL_NETWORK", "allow_local_network")
    result = {"complete": complete, "allFiles": granted("MANAGE_EXTERNAL_STORAGE"),
              "localNetworkRequired": api >= 37,
              "localNetwork": granted("ACCESS_LOCAL_NETWORK") if api >= 37 else "not-required",
              "notifications": granted("POST_NOTIFICATIONS") if api >= 33 else "not-required", "batteryExemption": "not-inspected"}
    if not result["allFiles"] and settings_diagnostic is not None:
        result["setupDiagnostic"] = settings_diagnostic
    return result


def _physical_process_resources(port: int, key: str) -> dict:
    """Require real Android RSS and a settled CPU interval, retaining numeric fields only."""
    deadline = time.monotonic() + 15
    while True:
        status, raw = _request(port, "/api/v1/diagnostics", key)
        document = json.loads(raw)
        resources = document.get("data", {}).get("processResources") if isinstance(document, dict) else None
        if status != 200 or not isinstance(resources, dict):
            raise RuntimeError("Physical diagnostics did not expose process resource counters")
        sampled = resources.get("sampledAt")
        memory = resources.get("residentMemoryBytes")
        cpu = resources.get("cpuUsagePercent")
        interval = resources.get("cpuSampleIntervalMs")
        if type(sampled) is not int or sampled < 0 or type(memory) is not int or memory <= 0:
            raise RuntimeError("Physical process memory sample is missing or invalid")
        if cpu is not None and (type(cpu) not in {int, float} or not math.isfinite(cpu) or cpu < 0):
            raise RuntimeError("Physical process CPU sample is invalid")
        if interval is not None and (type(interval) is not int or interval < 0):
            raise RuntimeError("Physical process CPU sample interval is invalid")
        if cpu is not None and interval is not None and interval > 0:
            return {"sampledAt": sampled, "residentMemoryBytes": memory,
                    "cpuUsagePercent": cpu, "cpuSampleIntervalMs": interval}
        if time.monotonic() >= deadline:
            raise RuntimeError("Physical process CPU sample did not settle within its bound")
        time.sleep(0.5)


def _stopped_service_flags(ui: ProductionUi) -> dict:
    """Independently require the owned service's foreground/start flags to clear."""
    deadline = time.monotonic() + 15
    while True:
        document = ui.shell("dumpsys", "activity", "services", APPLICATION_ID)
        if "ACTIVITY MANAGER SERVICES" not in document:
            raise RuntimeError("Physical foreground-service state is unavailable")
        present = "DaemonService" in document
        foreground = re.findall(r"\bisForeground=(true|false)\b", document)
        requested = re.findall(r"\bstartRequested=(true|false)\b", document)
        flag_tokens = re.findall(r"\b(isForeground|startRequested|foregroundId|delayedStop|lastStartId)=([^\s]*)", document)
        if any((value not in {"true", "false"} if name in {"isForeground", "startRequested", "delayedStop"}
                else re.fullmatch(r"[0-9]+", value) is None) for name, value in flag_tokens):
            raise RuntimeError("Physical foreground-service flags are unrecognized")
        pending = any(value == "true" if name == "delayedStop" else int(value) != 0
                      for name, value in flag_tokens if name in {"delayedStop", "foregroundId"})
        # AOSP ServiceRecord.dump omits foreground fields when both are clear,
        # and omits the start group when !startRequested && !delayedStop &&
        # lastStartId == 0. Require the complete owned bound-record shape,
        # including binding sections AFTER that group, before trusting absence.
        # frameworks/base/services/core/java/com/android/server/am/ServiceRecord.java
        bound_never_started = (present and not flag_tokens
            and len(re.findall(r"\bServiceRecord\{", document)) == 1
            and re.search(r"(?m)^\s*\* ServiceRecord\{[^\n]*\bu0 " + re.escape(APPLICATION_ID)
                          + r"/\.DaemonService(?: c:" + re.escape(APPLICATION_ID) + r")?\}", document) is not None
            and re.search(r"(?m)^\s*intent=\{[^\n]*\bcmp=" + re.escape(APPLICATION_ID) + r"/\.DaemonService(?:\s|\})", document) is not None
            and re.search(r"(?m)^\s*packageName=" + re.escape(APPLICATION_ID) + r"\s*$", document) is not None
            and re.search(r"(?m)^\s*app=ProcessRecord\{[^\n]+\}", document) is not None
            and re.search(r"(?s)\bcreateTime=[^\n]+\n\s*lastActivity=[^\n]+.*?\n\s*Bindings:\s*\n"
                          r".*?\bIntentBindRecord\{.*?\bAppBindRecord\{.*?\n\s*All Connections:\s*\n"
                          r"[^\n]*\bConnectionRecord\{[^\n]+\}", document) is not None)
        if not present or (not pending and "true" not in foreground and "true" not in requested
                           and (requested or bound_never_started)):
            return {"present": present, "foreground": False, "startRequested": False}
        if time.monotonic() >= deadline:
            raise RuntimeError("Physical service remained foreground or start-requested after Stop")
        time.sleep(0.5)


def existing_adb_server_version(port: int) -> int:
    """Read the documented host:version service without starting/replacing ADB."""
    def receive(stream, count):
        value = b""
        while len(value) < count:
            chunk = stream.recv(count - len(value))
            if not chunk:
                raise RuntimeError("Existing ADB server returned an incomplete version")
            value += chunk
        return value

    # WHY: the adb CLI automatically kills/restarts a mismatched server. Query
    # its bounded, read-only host service before allowing that CLI near it.
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=3) as stream:
            stream.sendall(b"000chost:version")
            if receive(stream, 4) != b"OKAY":
                raise RuntimeError("Existing ADB server refused version admission")
            length = int(receive(stream, 4), 16)
            if not 0 < length <= 16:
                raise RuntimeError("Existing ADB server version exceeds its bound")
            raw = receive(stream, length)
            if re.fullmatch(rb"[0-9a-fA-F]{1,8}", raw) is None:
                raise RuntimeError("Existing ADB server returned an invalid version")
            return int(raw, 16)
    except (OSError, ValueError):
        raise RuntimeError("Physical testing requires the existing local operator ADB server") from None


class AdbDevice:
    """Use one exact connected Wi-Fi serial; never manage server or transports."""

    def __init__(self, adb: Path, serial: str, *, server_port: int = 5037):
        if (not adb.is_absolute() or not adb.is_file() or not isinstance(serial, str)
                or not 1 <= len(serial) <= 256 or any(char.isspace() or ord(char) < 33 for char in serial)
                or (":" not in serial and "_adb-tls-connect._tcp" not in serial)
                or type(server_port) is not int or not 1 <= server_port <= 65535):
            raise ValueError("Select an installed ADB tool, exact Wi-Fi serial and existing server port")
        self.adb, self.serial, self.server_port = adb, serial, server_port
        self.version = existing_adb_server_version(server_port)
        try:
            result = subprocess.run([str(adb), "version"], capture_output=True, text=True, timeout=10, check=False)
        except (OSError, subprocess.SubprocessError):
            raise RuntimeError("Selected ADB tool version inspection failed") from None
        match = re.search(r"Android Debug Bridge version 1\.0\.(\d+)\b", result.stdout)
        if result.returncode or match is None or int(match[1]) != self.version:
            raise RuntimeError("Selected ADB tool differs from the operator server; refusing to restart it")

    def command(self, *arguments, check=True, timeout=10, binary=False, owned_update: OwnedUpdateApproval | None = None,
                owned_reset: OwnedResetApproval | None = None, theme_change: ThemeChangeApproval | None = None):
        if arguments[:2] != ("-s", self.serial):
            raise RuntimeError("Physical ADB operations require the exact admitted device serial")
        if len(arguments) < 3 or arguments[2] in {
            "start-server", "kill-server", "connect", "disconnect", "pair", "root", "unroot",
            "reboot", "remount", "reverse",
        }:
            raise RuntimeError("Physical owner cannot manage ADB transports or destructive device lifecycle")
        if arguments[2] == "uninstall" and (arguments[3:] != ("--user", "0", APPLICATION_ID)
                or not isinstance(owned_reset, OwnedResetApproval)
                or owned_reset.device_hash != hashlib.sha256(self.serial.encode()).hexdigest()):
            raise RuntimeError("Physical owner cannot uninstall without exact owned reset admission")
        if arguments[2] == "install":
            if any(flag in arguments[3:] for flag in {"-d", "--enable-rollback"}):
                raise RuntimeError("Physical owner cannot downgrade an installed phone package")
            if "-r" in arguments[3:]:
                if not isinstance(owned_update, OwnedUpdateApproval) or arguments[-1] != owned_update.target_path:
                    raise RuntimeError("Physical owner cannot replace a package without verified owned-update admission")
                with Path(owned_update.target_path).open("rb") as stream:
                    if hashlib.file_digest(stream, "sha256").hexdigest() != owned_update.target_sha256:
                        raise RuntimeError("Admitted phone update APK bytes changed before installation")
        if arguments[2] == "shell":
            action = arguments[3:]
            if action[:2] == ("cmd", "uimode") and action != ("cmd", "uimode", "night"):
                if (len(action) != 4 or action[:3] != ("cmd", "uimode", "night")
                        or action[3] not in {"yes", "no", "auto"}
                        or not isinstance(theme_change, ThemeChangeApproval)
                        or theme_change.baseline not in {"yes", "no", "auto"}
                        or theme_change.device_hash != hashlib.sha256(self.serial.encode()).hexdigest()):
                    raise RuntimeError("System theme change requires exact restorable admission")
            if (action[:2] in {("pm", "clear"), ("pm", "uninstall"), ("pm", "grant"), ("pm", "revoke"),
                               ("appops", "set"), ("appops", "reset"), ("am", "force-stop"),
                               ("dumpsys", "deviceidle"), ("dumpsys", "battery")}
                    or action[:1] in {("reboot",), ("settings",), ("svc",)}):
                raise RuntimeError("Physical owner cannot reset app, permissions, power or network state")
        if existing_adb_server_version(self.server_port) != self.version:
            raise RuntimeError("Operator ADB server version changed during physical testing")
        try:
            result = subprocess.run([str(self.adb), "-H", "127.0.0.1", "-P", str(self.server_port), *arguments],
                                    capture_output=True, text=not binary, timeout=timeout, check=False)
        except (OSError, subprocess.SubprocessError) as error:
            raise AdbOperationFailure(arguments[2:], error=error) from None
        if len(result.stdout) > 1024**2 or len(result.stderr) > 1024**2 or check and result.returncode:
            # Raw output can contain private endpoints, paths or the visible key.
            raise AdbOperationFailure(arguments[2:], exit_code=result.returncode, stderr=result.stderr,
                output_bound=len(result.stdout) > 1024**2 or len(result.stderr) > 1024**2)
        return (result.stdout if binary else result.stdout.strip()) if result.returncode == 0 else (b"" if binary else "")

    def spawn_peer(self, adb, child, executable, cwd, library_dir, report_dir):
        """Own one selected-device CLI client; discard potentially private native logs."""
        return spawn_owned_peer(self.adb, self.serial, self.server_port, self.version,
                                executable, cwd, library_dir, report_dir)

    @staticmethod
    def stop_peer_client(process):
        """Stop only the owned local ADB client after guest identity-aware cleanup."""
        from .rust_client import stop_process_tree
        stop_process_tree(process)


def spawn_owned_peer(adb, serial, server_port, version, executable, cwd, library_dir, report_dir):
    """Start one CLI child on the owner's explicit server and serial."""
    if (re.fullmatch(r"/data/local/tmp/emulebb-apk-peer-[0-9a-f]{32}", cwd) is None
            or executable != cwd + "/emulebb-rust" or library_dir != cwd):
        raise RuntimeError("APK peer launcher requires its fresh owned temporary directory")
    if existing_adb_server_version(server_port) != version:
        raise RuntimeError("Selected ADB server version changed before peer launch")
    script = ("cd " + shlex.quote(cwd) + " && printf '%s\\n' \"$$\" > "
              + shlex.quote(cwd + "/owned-daemon.pid") + " && exec env LD_LIBRARY_PATH="
              + shlex.quote(library_dir) + " " + shlex.quote(executable))
    options = {"creationflags": subprocess.CREATE_NEW_PROCESS_GROUP} if os.name == "nt" else {"start_new_session": True}
    try:
        process = subprocess.Popen([str(adb), "-H", "127.0.0.1", "-P", str(server_port),
            "-s", serial, "shell", "sh", "-c", shlex.quote(script)], env=os.environ.copy(),
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, **options)
    except (OSError, subprocess.SubprocessError) as error:
        raise AdbOperationFailure(("shell", "sh"), error=error) from None
    capture = StartupSummaryCapture(report_dir)
    try:
        capture.start(process.stdout, stop_process=lambda: AdbDevice.stop_peer_client(process))
    except BaseException:
        AdbDevice.stop_peer_client(process)
        capture.close()
        raise
    return process, capture


def _owned_installation(path: Path | None, digest: str | None, *, payload: dict, device_hash: str) -> bool:
    """Resume only a hash-bound receipt for this harness's previously absent install."""
    if path is None and digest is None:
        return False
    if (path is None or not isinstance(digest, str) or re.fullmatch(r"[0-9a-f]{64}", digest) is None
            or path.is_symlink() or not path.is_file() or path.stat().st_size > 65536):
        raise RuntimeError("Physical runtime resume requires a bounded installation receipt and exact hash")
    raw = path.read_bytes()
    if hashlib.sha256(raw).hexdigest() != digest:
        raise RuntimeError("Physical installation receipt hash differs")
    value = json.loads(raw)
    return (isinstance(value, dict) and value.get("schema") == "emulebb.android.physical-device/1"
            and value.get("status") in {"passed", "setup-required"} and value.get("ownedInstallation") is True
            and value.get("deviceSerialSha256") == device_hash and value.get("apkSha256") == payload["apk"]["sha256"]
            and value.get("signerSha256") == payload["signerSha256"] and value.get("versionCode") == payload["versionCode"])


def probe_physical_device(command, payload: dict, *, serial: str, output_root: Path, report_dir: Path,
                          expected_cert_sha256: str,
                          execute: bool = False, installation_receipt: Path | None = None,
                          installation_receipt_sha256: str | None = None, dwell_seconds: int = 30,
                          render_webui: bool = False, configure_storage: bool = False,
                          allow_owned_compatible_update: bool = False,
                          configuration_receipt: Path | None = None, configuration_receipt_sha256: str | None = None,
                          compatibility_receipt: Path | None = None, compatibility_receipt_sha256: str | None = None,
                          peer_payload: dict | None = None, rust_source: Path | None = None,
                          peer_launcher=None, peer_client_cleanup=None, probe_local_listeners: bool = False,
                          cleanup_transfer_report: Path | None = None, cleanup_transfer_report_sha256: str | None = None,
                          cleanup_transfer_fixture_sha256: str | None = None, reset_owned_profile: bool = False,
                          verify_fresh_defaults: bool = False, check_system_theme: bool = False,
                          universal_api28: bool = False, tv_dpad: bool = False) -> Path:
    """Admit/install or run a bounded owned-phone smoke without resetting user state.

    Runtime is limited to a package installed here while previously absent, or a
    prior hash-bound receipt for that installation. Unknown existing profiles are
    read-only. The default seed setting does not guarantee network isolation.
    """
    admit_production_certificate(payload, expected_cert_sha256=expected_cert_sha256)
    expected_abis = TV_DEVELOPMENT_ABIS if universal_api28 else PRODUCTION_ABIS
    if payload.get("minSdk") != (28 if universal_api28 else 31) or payload.get("abis") != list(expected_abis):
        raise ValueError("Physical qualification requires the selected signed APK SDK floor and exact ABI inventory")
    cleanup_inputs = (cleanup_transfer_report, cleanup_transfer_report_sha256, cleanup_transfer_fixture_sha256)
    if any(type(flag) is not bool for flag in (reset_owned_profile, verify_fresh_defaults, check_system_theme, tv_dpad)):
        raise ValueError("Physical opt-ins must be booleans")
    if tv_dpad and (not execute or not universal_api28 or render_webui or configure_storage
            or reset_owned_profile or verify_fresh_defaults or check_system_theme or allow_owned_compatible_update
            or probe_local_listeners or peer_payload is not None or any(x is not None for x in (
                configuration_receipt, configuration_receipt_sha256, *cleanup_inputs))):
        raise ValueError("TV D-pad launch requires the signed universal APK and exclusive owned execution")
    if (reset_owned_profile or verify_fresh_defaults or check_system_theme) and not execute:
        raise ValueError("Physical opt-ins require explicit runtime execution")
    if reset_owned_profile and (allow_owned_compatible_update or configure_storage or peer_payload is not None
            or probe_local_listeners or any(x is not None for x in cleanup_inputs)
            or configuration_receipt is not None or configuration_receipt_sha256 is not None
            or compatibility_receipt is not None or compatibility_receipt_sha256 is not None):
        raise ValueError("Owned reset requires exclusive profile execution")
    if verify_fresh_defaults and (configure_storage or configuration_receipt is not None
            or configuration_receipt_sha256 is not None or any(x is not None for x in cleanup_inputs)):
        raise ValueError("Fresh default verification forbids configured storage and fixture cleanup")
    if any(value is not None for value in cleanup_inputs) and (not all(value is not None for value in cleanup_inputs)
            or not execute or peer_payload is not None or probe_local_listeners or configure_storage):
        raise ValueError("Owned fixture cleanup requires all three authorities and exclusive owned execution")
    if probe_local_listeners and (not execute or peer_payload is None):
        raise ValueError("Local listener probe requires owned runtime and full admitted peer inputs")
    if peer_payload is not None and (not execute or rust_source is None or not rust_source.is_dir()
            or peer_launcher is None or peer_client_cleanup is None):
        raise ValueError("Physical transfer requires explicit owned runtime, source and peer launcher")
    if configure_storage and not execute:
        raise ValueError("Approved phone storage configuration requires explicit runtime execution")
    if not allow_owned_compatible_update and (compatibility_receipt is not None or compatibility_receipt_sha256 is not None):
        raise ValueError("Compatible phone update evidence requires explicit update opt-in")
    if type(dwell_seconds) is not int or not 15 <= dwell_seconds <= 300:
        raise ValueError("Physical foreground observation must be between 15 and 300 seconds")
    if type(payload.get("versionCode")) is not int or not 1 <= payload["versionCode"] <= 2_100_000_000:
        raise ValueError("Physical admission requires the producer's exact APK versionCode")
    device_hash = hashlib.sha256(serial.encode()).hexdigest()
    configured_storage = None
    update_approval = None
    reset_approval = (_admit_reset(read_hashed_receipt(installation_receipt, installation_receipt_sha256),
        device_hash=device_hash, signer=expected_cert_sha256) if reset_owned_profile else None)
    if reset_approval is not None:
        _verify_reset_candidate(payload)
    if allow_owned_compatible_update:
        update_approval = admit_owned_update(payload, device_hash=device_hash, expected_cert_sha256=expected_cert_sha256,
            installation=read_hashed_receipt(installation_receipt, installation_receipt_sha256),
            configuration=read_hashed_receipt(configuration_receipt, configuration_receipt_sha256),
            compatibility=read_hashed_receipt(compatibility_receipt, compatibility_receipt_sha256))
        configured_storage = read_hashed_receipt(configuration_receipt, configuration_receipt_sha256)
    elif configuration_receipt is not None or configuration_receipt_sha256 is not None:
        configured_storage = read_hashed_receipt(configuration_receipt, configuration_receipt_sha256)
    output_root = output_root.resolve()
    if (not output_root.is_dir() or report_dir.exists() or report_dir.is_symlink()
            or not report_dir.resolve().is_relative_to(output_root) or report_dir.resolve() == output_root):
        raise RuntimeError("Physical evidence requires a fresh directory below the configured output root")
    report_dir.mkdir(parents=True, mode=0o700)
    report = report_dir / "physical-device.json"
    value = {"schema": "emulebb.android.physical-device/1", "status": "failed", "phase": "device-admission",
             "scope": ("physical-tv-leanback-launch" if tv_dpad else
                       "physical-foreground-smoke" if execute else "physical-admission"),
             "deviceSerialSha256": device_hash, "apkSha256": payload["apk"]["sha256"],
             "sourceRevision": payload["buildIdentity"]["sourceRevision"], "signerSha256": payload["signerSha256"],
             "versionCode": payload["versionCode"], "ownedInstallation": False, "runtimeExecution": "not-run",
             "debugBuild": payload.get("debug"),
             "transfer": "not-run", "endurance": "not-run", "permissionChanges": [], "cases": []}
    if reset_approval is not None:
        value["resetJournal"] = []
        value["ownedReset"] = {"status": "in-progress", "installationReceiptSha256": installation_receipt_sha256,
            "oldApkSha256": reset_approval.installed["apkSha256"], "newApkSha256": payload["apk"]["sha256"]}
    prefix = ("-s", serial)
    ui = None
    port = None
    remote_port = None
    attempted_start = False
    key = None
    previous_bootstrap = None

    def shell(*args, **kwargs):
        return command(*prefix, "shell", *args, **kwargs)

    def open_main():
        # A normal wake event exposes UI without changing timeouts or bypassing
        # a PIN; ProductionUi still rejects an observed locked device.
        shell("input", "keyevent", "KEYCODE_WAKEUP")
        shell("am", "start", "-W", "--user", "0", "-n", APPLICATION_ID + "/.MainActivity")

    def passed(name):
        value["cases"].append({"name": name, "status": "passed"})

    def reset_step(step):
        value["resetJournal"].append(step)
        report.write_text(json.dumps(value, indent=2) + "\n", encoding="utf-8")

    def app():
        from .android_emulator import _app_identity
        status, raw = _request(port, "/api/v1/app", key)
        if status != 200:
            raise RuntimeError("Physical APK authenticated REST failed")
        _app_identity(json.loads(raw), payload["buildIdentity"])

    def assert_stopped():
        deadline = time.monotonic() + 30
        quiet_since = None
        while True:
            try:
                _request(port, "/api/v1/app", key)
            except (OSError, http.client.HTTPException):
                if quiet_since is None:
                    quiet_since = time.monotonic()
                if time.monotonic() - quiet_since >= 2:
                    return
            else:
                quiet_since = None
            if time.monotonic() >= deadline:
                raise RuntimeError("Physical APK Stop left its REST listener active")
            time.sleep(1)

    def restart_for_storage():
        nonlocal attempted_start
        value["phase"] = "restart-approved-storage-stop"
        open_main()
        ui.click("stop_service")
        ui.wait_state("Stopped", timeout=30)
        assert_stopped()
        _stopped_service_flags(ui)
        attempted_start = False
        value["phase"] = "restart-approved-storage-start"
        attempted_start = True
        ui.click("start_service")
        ui.wait_state("Running")
        app()

    try:
        if command(*prefix, "get-state") != "device":
            raise RuntimeError("Selected Wi-Fi device is not connected and authorized")
        if shell("am", "get-current-user") != "0":
            raise RuntimeError("Initial physical qualification supports only the primary Android user")
        api = int(shell("getprop", "ro.build.version.sdk"))
        required_apk_cases(api, universal_api28=universal_api28)
        page_size = int(shell("getconf", "PAGESIZE"))
        advertised_abis = shell("getprop", "ro.product.cpu.abilist").split(",")
        abis = [abi for abi in payload["abis"] if abi in advertised_abis]
        if shell("getprop", "ro.kernel.qemu") not in {"", "0"} or page_size not in {4096, 16384}:
            raise RuntimeError("Selected target is not a supported physical Android device")
        if not abis:
            raise RuntimeError("Physical device has no supported APK ABI")
        value.update(androidApiLevel=api, pageSizeBytes=page_size,
                     abis64=[abi for abi in PRODUCTION_ABIS if abi in advertised_abis], runnableApkAbis=abis)
        passed("physical-api-page-size-abi")
        package = shell("pm", "path", "--user", "0", APPLICATION_ID, check=False)
        if reset_approval is not None:
            if not package:
                raise RuntimeError("Owned reset requires the old installed package")
            old_paths = package.splitlines()
            if len(old_paths) != 1 or not old_paths[0].startswith("package:/data/app/"):
                raise RuntimeError("Owned reset requires one installed base package")
            old_sha = shell("sha256sum", shlex.quote(old_paths[0][8:])).split()
            details = shell("dumpsys", "package", APPLICATION_ID)
            version = re.search(r"\bversionCode=(\d+)\b", details)
            name = re.search(r"(?m)^\s*versionName=(\S+)", details)
            users = re.findall(r"\bUser (\d+):[^\n]*\binstalled=true\b", details)
            if (not old_sha or old_sha[0] != reset_approval.installed["apkSha256"]
                    or version is None or int(version[1]) != reset_approval.installed["versionCode"]
                    or name is None or name[1] != reset_approval.installed["versionName"] or users != ["0"]):
                raise RuntimeError("Owned reset installed bytes, version or user differs")
            reset_step("old-installation-verified")
            ui = ProductionUi(command, prefix=prefix)
            open_main()
            state = _safe_service_phase(ui.find("service_status").get("text"))
            if state in {"Starting", "Running"}:
                ui.click("stop_service")
                ui.wait_state("Stopped", timeout=30)
            elif state not in {"Stopped", "Failed"}:
                raise RuntimeError("Owned reset requires a stable stopped service")
            bind = ui.find("bind_addr", enabled=True).get("text", "")
            match = re.fullmatch(r"(?:0\.0\.0\.0|127\.0\.0\.1|\[::\]|\[::1\]):([1-9][0-9]*)", bind)
            if match is None or int(match[1]) > 65535:
                raise RuntimeError("Owned reset cannot verify the previous REST listener")
            remote_port = int(match[1])
            port_text = command(*prefix, "forward", "--no-rebind", "tcp:0", f"tcp:{remote_port}")
            if re.fullmatch(r"[1-9][0-9]*", port_text) is None or int(port_text) > 65535:
                raise RuntimeError("Owned reset cannot allocate its listener probe")
            port = int(port_text)
            assert_stopped()
            _stopped_service_flags(ui)
            reset_step("normal-stop-and-rest-quiet-verified")
            _verify_reset_candidate(payload)
            reset_step("uninstall-attempted")
            command(*prefix, "uninstall", "--user", "0", APPLICATION_ID, timeout=120, owned_reset=reset_approval)
            if shell("pm", "path", "--user", "0", APPLICATION_ID, check=False):
                raise RuntimeError("Owned reset uninstall did not remove the package")
            reset_step("uninstall-verified")
            command(*prefix, "forward", "--remove", f"tcp:{port}")
            port = remote_port = None
            package = ""
        if not package:
            if update_approval is not None:
                raise RuntimeError("Compatible update expected its owned installed package to remain present")
            known = shell("dumpsys", "package", APPLICATION_ID)
            if reset_approval is None and "Package [" + APPLICATION_ID + "]" in known:
                raise RuntimeError("Existing or retained package data prevents a fresh physical installation")
            value["phase"] = "install-absent-package"
            command(*prefix, "install", "--no-streaming", "--user", "0", payload["payloadPath"], timeout=120)
            value["ownedInstallation"] = True
            value["freshInstallation"] = True
            if reset_approval is not None:
                reset_step("new-installation-performed")
            package = shell("pm", "path", "--user", "0", APPLICATION_ID)
        else:
            value["ownedInstallation"] = _owned_installation(installation_receipt, installation_receipt_sha256,
                                                           payload=payload, device_hash=device_hash)
            if value["ownedInstallation"]:
                previous = read_hashed_receipt(installation_receipt, installation_receipt_sha256)
                value["freshInstallation"] = (previous.get("freshInstallation") is True
                    and previous.get("runtimeExecution") == "not-run")
        paths = package.splitlines()
        if len(paths) != 1 or not paths[0].startswith("package:/data/app/"):
            raise RuntimeError("Physical APK must be one installed base package")
        result = shell("sha256sum", shlex.quote(paths[0][8:])).split()
        installed_sha = result[0] if result else None
        if installed_sha != payload["apk"]["sha256"]:
            if update_approval is None or installed_sha != update_approval.installed["apkSha256"]:
                raise RuntimeError("Existing physical APK differs; refusing to update or reset its profile")
            details = shell("dumpsys", "package", APPLICATION_ID)
            version = re.search(r"\bversionCode=(\d+)\b", details)
            name = re.search(r"(?m)^\s*versionName=(\S+)", details)
            if (version is None or int(version[1]) != update_approval.installed["versionCode"]
                    or name is None or name[1] != update_approval.installed["versionName"]
                    or any(int(user) != 0 for user in re.findall(r"\bUser (\d+):[^\n]*\binstalled=true\b", details))):
                raise RuntimeError("Compatible update installed version or user ownership differs")
            value["phase"] = "stop-owned-service-before-compatible-update"
            ui = ProductionUi(command, prefix=prefix)
            open_main()
            state = _safe_service_phase(ui.find("service_status").get("text"))
            if state in {"Starting", "Running"}:
                ui.click("stop_service")
                ui.wait_state("Stopped", timeout=30)
            elif state not in {"Stopped", "Failed"}:
                raise RuntimeError("Owned compatible update requires a stable quiescent service")
            bind = ui.find("bind_addr", enabled=True).get("text", "")
            match = re.fullmatch(r"(?:0\.0\.0\.0|127\.0\.0\.1|\[::\]|\[::1\]):([1-9][0-9]*)", bind)
            if match is None or int(match[1]) > 65535:
                raise RuntimeError("Owned update cannot verify the previous REST listener")
            remote_port = int(match[1])
            previous_bootstrap = {"bind": bind, "key": ui.find("api_key", enabled=True).get("text", "")}
            if len(previous_bootstrap["key"]) < 32:
                raise RuntimeError("Owned update cannot inspect its existing bootstrap preferences")
            forwarded = command(*prefix, "forward", "--no-rebind", "tcp:0", f"tcp:{remote_port}")
            if re.fullmatch(r"[1-9][0-9]*", forwarded) is None or int(forwarded) > 65535:
                raise RuntimeError("Owned update cannot allocate its previous-listener probe")
            port = int(forwarded)
            assert_stopped()
            _stopped_service_flags(ui)
            value["phase"] = "install-owned-compatible-update"
            command(*prefix, "install", "-r", "--no-streaming", "--user", "0", payload["payloadPath"],
                    timeout=120, owned_update=update_approval)
            package = shell("pm", "path", "--user", "0", APPLICATION_ID)
            paths = package.splitlines()
            if len(paths) != 1 or not paths[0].startswith("package:/data/app/"):
                raise RuntimeError("Compatible update did not produce one base package")
            result = shell("sha256sum", shlex.quote(paths[0][8:])).split()
            if not result or result[0] != payload["apk"]["sha256"]:
                raise RuntimeError("Compatible update installed bytes differ from the admitted APK")
        if update_approval is not None:
            value["ownedInstallation"] = True
            value["ownedCompatibleUpdate"] = {"fromSourceRevision": update_approval.installed["sourceRevision"],
                "fromApkSha256": update_approval.installed["apkSha256"], "metadataSchemaSha256": update_approval.schema_sha256,
                "configurationReceiptSha256": configuration_receipt_sha256,
                "installationPerformed": installed_sha != payload["apk"]["sha256"], "resetOrMigration": False}
        details = shell("dumpsys", "package", APPLICATION_ID)
        version = re.search(r"\bversionCode=(\d+)\b", details)
        name = re.search(r"(?m)^\s*versionName=(\S+)", details)
        if (version is None or int(version[1]) != payload["versionCode"] or name is None
                or name[1] != payload["buildIdentity"]["version"]):
            raise RuntimeError("Physical installed APK version differs from its producer receipt")
        value["versionName"] = name[1]
        installed_abis = re.findall(r"(?m)^\s*primaryCpuAbi=([a-z0-9_-]+)\s*$", details)
        if len(installed_abis) != 1 or installed_abis[0] not in abis:
            raise RuntimeError("Selected physical APK ABI differs from the device's runnable APK slices")
        value["installedAbi"] = installed_abis[0]
        if universal_api28:
            firmware = shell("getprop", "ro.build.version.incremental").strip()
            if re.fullmatch(r"[a-zA-Z0-9_.-]{1,100}", firmware):
                value["firmwareBuild"] = firmware
            intent = ("-a", "android.intent.action.MAIN", "-c", LEANBACK_CATEGORY)
            launch = shell("cmd", "package", "resolve-activity", "--brief", "--user", "0",
                           *intent, "-p", APPLICATION_ID, check=False)
            resolved = launch.split()
            component = resolved[-1] if resolved and resolved[-1] in MAIN_ACTIVITIES else None
            value["leanbackLauncherResolved"] = component is not None
        value["certificateAdmission"] = "exact-producer-admitted-apk-bytes"
        if reset_approval is not None:
            # WHY: a later smoke failure must not strand the newly verified
            # owned install behind a failed runtime receipt or the old APK hash.
            admission = {name: value[name] for name in ("schema", "deviceSerialSha256", "apkSha256",
                "sourceRevision", "signerSha256", "versionCode", "versionName", "debugBuild")}
            admission.update(status="passed", phase="installation-admitted", ownedInstallation=True,
                             freshInstallation=True, runtimeExecution="not-run")
            admission_bytes = (json.dumps(admission, indent=2) + "\n").encode("utf-8")
            admission_path = report_dir / "installation-receipt.json"
            with admission_path.open("xb") as stream:
                stream.write(admission_bytes)
                stream.flush()
                os.fsync(stream.fileno())
            value["ownedReset"]["newInstallationReceipt"] = {
                "path": admission_path.name, "sha256": hashlib.sha256(admission_bytes).hexdigest()}
            reset_step("new-installation-verified")
        if verify_fresh_defaults and not value.get("freshInstallation"):
            raise RuntimeError("Fresh defaults require an admitted fresh installation")
        passed("installed-apk-version-bytes-certificate")
        if previous_bootstrap is not None:
            value["phase"] = "verify-owned-update-bootstrap-preservation"
            open_main()
            if (ui.find("bind_addr", enabled=True).get("text") != previous_bootstrap["bind"]
                    or ui.find("api_key", enabled=True).get("text") != previous_bootstrap["key"]):
                raise RuntimeError("Owned compatible update changed bootstrap preferences")
            value["ownedCompatibleUpdate"]["bootstrapPreferencesPreserved"] = True
        if configured_storage is not None:
            if update_approval is None:
                admit_storage_configuration(configured_storage, installation=value)
            value["admittedStorageConfiguration"] = {"incomingDir": configured_storage["incomingDir"],
                "sharedRoot": configured_storage["sharedRoot"], "receiptSha256": configuration_receipt_sha256}
        if not execute:
            value["status"] = "passed"
            return report
        if not value["ownedInstallation"]:
            raise RuntimeError("Unknown installed phone profile is read-only; provide this harness's installation receipt")
        if tv_dpad:
            value["phase"] = "tv-leanback-launch"
            if component is None:
                raise RuntimeError("Leanback launcher intent did not resolve to eMuleBB MainActivity")
            shell("input", "keyevent", "KEYCODE_WAKEUP")
            launched = shell("am", "start", "-W", "--user", "0", *intent, "-n", component).splitlines()
            activities = [line.removeprefix("Activity: ") for line in launched if line.startswith("Activity: ")]
            if "Status: ok" not in launched or len(activities) != 1 or activities[0] not in MAIN_ACTIVITIES:
                raise RuntimeError("Android did not start the resolved Leanback activity")
            ui = ProductionUi(command, prefix=prefix)
            value["phase"] = "tv-owned-service-status-visible"
            value["tvLauncher"] = {"category": LEANBACK_CATEGORY, "navigation": "dpad",
                                   "observedServicePhase": wait_dpad_state(ui, None)}
            passed("physical-tv-leanback-launch-and-owned-status")
            value.update(status="passed", phase="complete")
            return report
        if render_webui:
            from .rust_webui_live_proof import require_file_link_browser
            require_file_link_browser()
        value["phase"] = "normal-app-launch"
        if ui is None:
            ui = ProductionUi(command, prefix=prefix)
        open_main()
        if check_system_theme:
            value["phase"] = "verify-system-theme"
            def save_theme_journal(state):
                value["systemTheme"] = dict(state)
                report.write_text(json.dumps(value, indent=2) + "\n", encoding="utf-8")
            value["systemTheme"] = _check_system_theme(command, prefix, open_main, save_theme_journal)
            passed("physical-system-theme-day-and-night")
        value["phase"] = "verify-public-app-version-visible"
        value["appVersion"] = _visible_app_version(ui, value["versionName"])
        passed("physical-public-version-wholly-visible")
        value["phase"] = "inspect-initial-service-phase"
        state = _safe_service_phase(ui.find("service_status").get("text"))
        value["initialServicePhase"] = state
        if state in {"Starting", "Running"}:
            value["phase"] = "normalize-owned-service-stop"
            value["initialServiceNormalization"] = {"from": state, "method": "normal-ui-stop", "status": "attempted"}
            # Also attempt a graceful stop on failure: the exact installed APK
            # and prior owned-install receipt already admit this running service.
            attempted_start = True
            ui.click("stop_service")
            ui.wait_state("Stopped", timeout=30)
            attempted_start = False
            value["initialServiceNormalization"]["status"] = "passed"
            passed("owned-existing-service-gracefully-stopped")
        elif state not in {"Stopped", "Failed"}:
            raise RuntimeError("Physical app has no stable admitted service phase")
        value["phase"] = "normal-permission-ui"
        value["permissions"] = _normal_permission_setup(ui, api=api, changes=value["permissionChanges"])
        if not value["permissions"]["complete"]:
            value.update(status="setup-required", phase="complete-permissions-in-normal-app-ui")
            return report
        # A fresh Incoming folder is implicitly shared. Never enumerate or
        # publish pre-existing phone files before REST can select a test root.
        if configured_storage is None:
            value["phase"] = "inspect-empty-default-incoming"
            _guard_default_directories(shell)
            passed("empty-default-incoming-before-first-start")
        value["phase"] = "read-bootstrap-bind-address"
        bind = ui.find("bind_addr", enabled=True).get("text", "")
        match = re.fullmatch(r"(?:0\.0\.0\.0|127\.0\.0\.1|\[::\]|\[::1\]):([1-9][0-9]*)", bind)
        if match is None or int(match[1]) > 65535:
            raise RuntimeError("Physical smoke requires wildcard or loopback REST reachable through its owned forward")
        if remote_port is not None and int(match[1]) != remote_port:
            raise RuntimeError("Owned compatible update changed its persisted REST port unexpectedly")
        remote_port = int(match[1])
        value["phase"] = "read-bootstrap-api-key"
        key = ui.find("api_key", enabled=True).get("text", "")
        if not 32 <= len(key) <= 512 or any(ord(char) < 33 or ord(char) > 126 for char in key):
            raise RuntimeError("Physical app UI did not expose a valid generated API key")
        if port is None:
            value["phase"] = "allocate-owned-rest-forward"
            forwarded = command(*prefix, "forward", "--no-rebind", "tcp:0", f"tcp:{remote_port}")
            if re.fullmatch(r"[1-9][0-9]*", forwarded) is None or int(forwarded) > 65535:
                raise RuntimeError("Physical smoke could not allocate its private REST forward")
            port = int(forwarded)
        value.update(phase="ordinary-default-first-start", networkIsolation="not-claimed",
                     startupNetworkBehavior="production-profile-settings")
        attempted_start = True
        ui.click("start_service")
        ui.wait_state("Running")
        if _request(port, "/api/v1/app")[0] != 401:
            raise RuntimeError("Physical APK REST did not enforce authentication")
        app()
        value["runtimeExecution"] = "executed"
        passed("authenticated-source-bound-physical-readiness")
        if value.get("freshInstallation") is True and configured_storage is None and state == "Stopped":
            value["phase"] = "verify-fresh-seed-discovery"
            require_fresh_seed_discovery_disabled(port, key)
            value["startupNetworkBehavior"] = "automatic-seed-discovery-disabled-by-default"
            passed("fresh-seed-discovery-disabled")
        if verify_fresh_defaults:
            from .rust_local_ed2k import request_json
            value["phase"] = "verify-fresh-storage-defaults"
            base = f"http://127.0.0.1:{port}"
            _verify_fresh_storage(request_json(base, "GET", "/api/v1/settings", key),
                                  list(iter_library_roots(lambda path: request_json(base, "GET", "/api/v1" + path, key))))
            value["freshDefaults"] = {"incoming": "canonical", "sharedRoots": "canonical"}
            passed("fresh-storage-defaults-after-start")
        if configured_storage is not None:
            from .rust_local_ed2k import request_json
            value["phase"] = "verify-prepared-storage-after-start"
            try:
                settings = request_json(f"http://127.0.0.1:{port}", "GET", "/api/v1/settings", key)
                roots = list(iter_library_roots(lambda path: request_json(f"http://127.0.0.1:{port}", "GET", "/api/v1" + path, key)))
                if (settings["effective"]["storage"]["incomingDirectory"] != configured_storage["incomingDir"]
                        or settings["saved"]["storage"]["incomingDirectory"]["value"] != configured_storage["incomingDir"]
                        or settings["application"]["pendingRestart"] or settings["application"]["failed"]
                        or configured_storage["sharedRoot"] not in {root.get("path") for root in roots}):
                    raise RuntimeError("Prepared phone storage settings differ")
            except Exception:
                raise RuntimeError("Phone storage configuration did not survive startup/update") from None
            passed("prepared-storage-configuration-survives-startup")
        if configure_storage:
            from .android_apk_profile import configure_storage as prepare_storage
            value["phase"] = "persist-approved-storage-configuration"
            value["storageConfiguration"] = prepare_storage(command, prefix=prefix,
                base_url=f"http://127.0.0.1:{port}", api_key=key, payload=payload, device_hash=device_hash,
                report_path=report_dir / "storage-configuration.json", restart_service=restart_for_storage)
            passed("approved-storage-configuration-persisted")
        status, body = _request(port, "/")
        if status != 200 or b"<html" not in body.lower():
            raise RuntimeError("Physical APK did not serve its bundled WebUI")
        value["webui"] = {"served": True, "rendered": "not-run"}
        passed("physical-bundled-webui-served")
        value["phase"] = "physical-process-resources"
        value["processResources"] = _physical_process_resources(port, key)
        passed("physical-process-resources")
        if cleanup_transfer_report is not None:
            from .android_apk_cleanup import cleanup_report_fixture
            value["phase"] = "cleanup-retained-owned-fixture"
            value["ownedFixtureCleanup"] = cleanup_report_fixture(command, prefix=prefix,
                retained_report=cleanup_transfer_report, report_sha256=cleanup_transfer_report_sha256,
                fixture_sha256=cleanup_transfer_fixture_sha256, output_root=output_root,
                device_hash=device_hash, expected_cert_sha256=expected_cert_sha256,
                base_url=f"http://127.0.0.1:{port}", api_key=key, report_path=report_dir / "owned-fixture-cleanup.json")
            passed("retained-owned-fixture-removed")
        if peer_payload is not None:
            from .android_apk_peer import CampaignFailure, probe_local_listeners as listener_probe, transfer_proof
            if peer_payload.get("abi") not in abis or peer_payload.get("buildIdentity") != payload["buildIdentity"]:
                raise RuntimeError("Physical peer differs from the installed application source or ABI")
            value["phase"] = "controlled-physical-transfer"
            result_key = "listenerProbe" if probe_local_listeners else "transfer"
            try:
                operation = listener_probe if probe_local_listeners else transfer_proof
                value[result_key] = operation(command, peer_payload, apk_port=port, api_key=key,
                    adb="selected-physical-adb", child={}, report_dir=report_dir, rust_source=rust_source,
                    restart_service=restart_for_storage, prefix=prefix,
                    spawn_daemon=peer_launcher, stop_client=peer_client_cleanup)
            except CampaignFailure as error:
                value[result_key] = {"status": "failed", "failure": error.failure}
                value["phase"] = "controlled-transfer-" + error.failure["phase"]
                raise RuntimeError("Controlled physical transfer failed: " + error.failure["code"]) from None
            except Exception:
                raise RuntimeError("Controlled physical transfer or owned cleanup failed") from None
            passed("physical-local-listener-control-probe" if probe_local_listeners else "physical-local-transfer-delivery-collision-and-restart")
        if render_webui:
            from .rust_webui_live_proof import run_webui_live_proof
            browser = run_webui_live_proof(base_url=f"http://127.0.0.1:{port}", api_key=key,
                report_path=report_dir / "physical-webui.json", steady_seconds=1, tab_wait_seconds=0.1,
                timeout_seconds=15, max_main_thread_busy_ratio=1, navigation_only=True)
            if browser.get("status") != "passed":
                raise RuntimeError("Physical bundled WebUI browser proof failed")
            value["webui"]["rendered"] = "passed"
            passed("physical-bundled-webui-rendered")
        value["phase"] = "bounded-foreground-observation"
        started = time.monotonic()
        samples = 0
        while True:
            app()
            samples += 1
            elapsed = time.monotonic() - started
            if elapsed >= dwell_seconds:
                break
            time.sleep(min(5, dwell_seconds - elapsed))
        value["foregroundObservation"] = {"seconds": round(elapsed, 3), "samples": samples}
        passed("bounded-physical-foreground-observation")
        value["phase"] = "normal-ui-stop"
        open_main()
        ui.click("stop_service")
        value["phase"] = "wait-normal-ui-stop"
        ui.wait_state("Stopped", timeout=30)
        value["phase"] = "verify-stopped-rest-listener"
        assert_stopped()
        value["phase"] = "verify-stopped-service-flags"
        value["stoppedService"] = _stopped_service_flags(ui)
        attempted_start = False
        passed("physical-graceful-stop")
        value["phase"] = "share-diagnostics-system-chooser-without-sending"
        value["diagnosticsShare"] = _share_diagnostics_without_sending(ui)
        assert_stopped()
        _stopped_service_flags(ui)
        passed("physical-diagnostics-chooser-without-sending")
        value.update(status="passed", phase="complete")
        return report
    except DeviceUiUnavailable as error:
        value["errorType"] = type(error).__name__
        if ui is not None:
            value["uiFailure"] = _ui_failure_metadata(ui)
        if error.reason == "device-locked" and not attempted_start:
            value.update(status="setup-required", phase="unlock-device-before-ui-interaction")
            return report
        raise
    except Exception as error:
        value["errorType"] = type(error).__name__
        if ui is not None:
            value["uiFailure"] = _ui_failure_metadata(ui)
        raise
    finally:
        active_failure = sys.exc_info()[0] is not None
        cleanup_errors = []
        if attempted_start and ui is not None:
            try:
                open_main()
                state = ui.find("service_status").get("text")
                if state in {"Running", "Starting"}:
                    ui.click("stop_service")
                    ui.wait_state("Stopped", timeout=30)
                elif state not in {"Stopped", "Failed"}:
                    ui.wait_state("Stopped", timeout=30)
                assert_stopped()
                _stopped_service_flags(ui)
            except Exception as error:
                cleanup_errors.append({"action": "normal-ui-stop", "errorType": type(error).__name__})
        if port is not None:
            try:
                rows = [row.split() for row in command(*prefix, "forward", "--list").splitlines()]
                existing = [row for row in rows if len(row) == 3 and row[1] == f"tcp:{port}"]
                if existing and existing != [[serial, f"tcp:{port}", f"tcp:{remote_port}"]]:
                    raise RuntimeError("Physical REST forward ownership changed; refusing removal")
                if existing:
                    command(*prefix, "forward", "--remove", f"tcp:{port}")
            except Exception as error:
                cleanup_errors.append({"action": "remove-owned-forward", "errorType": type(error).__name__})
        if ui is not None:
            try:
                shell("rm", "-f", ui.path)
            except Exception as error:
                cleanup_errors.append({"action": "remove-transient-ui", "errorType": type(error).__name__})
        if cleanup_errors:
            value.update(status="failed", cleanupErrors=cleanup_errors)
        if "ownedReset" in value:
            value["ownedReset"]["status"] = "passed" if value["status"] == "passed" else "failed"
        report.write_text(json.dumps(value, indent=2) + "\n", encoding="utf-8")
        if cleanup_errors and not active_failure:
            raise RuntimeError("Physical smoke cleanup failed; inspect its sanitized receipt")
