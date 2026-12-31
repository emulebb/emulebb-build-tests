"""Exercise production APK controls on the existing owned, isolated Android guest.

This module never starts an ADB server or emulator, reads private application
storage, or installs test-only control receivers. UI credentials stay in memory.
"""
from __future__ import annotations

from collections.abc import Callable
import hashlib
import http.client
from ipaddress import IPv4Address
import json
from pathlib import Path
import re
import shlex
import sys
import time
import xml.etree.ElementTree as ET
import zipfile
from uuid import uuid4

APPLICATION_ID = "org.emulebb.android"
ANDROID_DISABLED_BY_DEFAULT = ("autoSeedDiscovery", "publicStun")
LEANBACK_CATEGORY = "android.intent.category.LEANBACK_LAUNCHER"
MAIN_ACTIVITIES = {f"{APPLICATION_ID}/.MainActivity", f"{APPLICATION_ID}/{APPLICATION_ID}.MainActivity"}
PREFIX = ("-s", "emulator-5554")
PRODUCTION_ABIS = ("arm64-v8a", "x86_64")
TV_DEVELOPMENT_ABIS = (*PRODUCTION_ABIS, "armeabi-v7a")
SUPPORTED_ANDROID_APIS = frozenset({31, 32, 33, 34, 35, 36, 37})
OLDER_ANDROID_APIS = frozenset({28, 29, 30})
MIN_SCREEN_OFF_DWELL_SECONDS = 60
MIN_SCREEN_OFF_SAMPLES = 3
UI_DUMP_BYTE_LIMIT = 65536
# WHY: Android's power dump can exceed the ADB output bound. Consume it on
# device and emit only a closed state while pipefail preserves dump errors.
# AOSP's two-space global field is distinct from unindented power-group fields.
POWER_WAKEFULNESS_SCRIPT = (
    "set -o pipefail || exit 1; dumpsys power | awk '"
    "/^  mWakefulness=/ { n++; "
    "if ($0 ~ /^  mWakefulness=(Asleep|Dozing)[[:space:]]*$/) asleep=1; else asleep=0 } "
    "END { if (n != 1) print \"unknown\"; else if (asleep) print \"sleep\"; else print \"other\" }'")
# Only query these global fields after a rejected interaction. Preserve
# duplicate or malformed records as ambiguity without copying their text.
NOTIFICATION_POWER_SCRIPT = (
    "set -o pipefail || exit 1; dumpsys power | awk -F= '"
    "/^  m(Wakefulness|IsPowered|StayOn)=/ { "
    "print substr($1,3) \"=\" (NF==2 && $2 ~ /^(Awake|Asleep|Dreaming|Dozing|true|false)$/ ? $2 : \"unknown\") }'")
TRANSFER_FAILURE_PHASES = frozenset({
    "admit-original-settings", "admit-prior-downloads-and-roots", "admit-network-binding", "fixture-directory-create",
    "fixture-occupant-push", "persist-fixture-settings", "restart-fixture-destination", "verify-fixture-destination",
    "peer-profile-seed", "peer-home-create", "peer-profile-push", "peer-binary-push-and-hash", "peer-process-spawn",
    "peer-process-admission", "peer-rest-forward", "peer-source-bound-readiness", "peer-ready", "peer-graceful-shutdown",
    "peer-shared-fixture-push", "peer-shared-file-hash", "directed-local-listener-start", "enqueue-owned-transfer",
    "await-completed-delivery", "verify-delivered-path-and-size", "verify-delivered-bytes", "verify-collision-preserved",
    "restart-completed-delivery", "verify-completed-delivery-metadata", "verify-completed-download-evidence",
    "verify-completed-delivery-bytes", "cleanup-remove-owned-transfer", "cleanup-restore-original-settings", "cleanup-remove-owned-fixture",
} | {role + "-listener-" + step for role in ("app", "peer") for step in (
    "server-inventory", "allocate-owned-loopback-endpoint", "server-create", "created-configuration-admission",
    "directed-connect", "connect-acknowledgement", "ready", "owned-server-disable-precondition", "owned-server-disable",
    "owned-disabled-row-verification", "preexisting-server-configuration-preservation")})
ADB_OPERATIONS = frozenset({
    "shell-mkdir", "shell-chmod", "shell-sha256", "shell-cat", "shell-script", "shell-input", "shell-dumpsys",
    "shell-wm-size", "shell-ui-snapshot-cleanup", "shell-uiautomator-dump", "binary-read", "push", "forward",
    "install", "device-command",
})
ADB_REASONS = frozenset({
    "unclassified-command-failure", "output-bound-exceeded", "command-timeout", "permission-denied",
    "operation-not-permitted", "missing-file", "already-exists", "no-space", "connection-reset",
    "unclassified-os-error", "unsupported-option", "device-offline", "device-not-found", "transport-closed",
})
REST_CODES = frozenset({"BAD_REQUEST", "INVALID_ARGUMENT", "NOT_FOUND", "EMULE_ERROR", "INTERNAL_SERVER_ERROR", "UNAUTHORIZED", "FORBIDDEN", "DOWNLOAD_CONFLICT", "unrecognized"})
REST_CONTEXTS = frozenset({"ed2k-not-configured", "ed2k-disabled", "ed2k-no-server", "vpn-guard-blocked", "client-udp-version", "kad-listener-initialization", "ed2k-listener-bind", "nat-initial-reconcile", "nat-initial-timeout", "local-bind-interface-missing", "server-not-found", "unrecognized"})
FIXTURE_CODES = frozenset({"inventory-invalid", "inventory-limit", "nonce-invalid", "payload-authority-invalid", "protected-root", "unsafe-directory-type", "directory-redirected", "unknown-contents", "unsafe-entry-type", "entry-changed-before-delete", "entry-delete-failed", "directory-remove-failed"})
APK_LIFECYCLE_STAGES = frozenset({
    "install", "installed-identity", "rest-forward", "initial-start", "initial-wait-running",
    "initial-authentication", "fresh-seed-discovery", "app-managed-storage", "bundled-webui",
    "graceful-stop", "notification-denial",
    "notification-restoration", "all-files-denial", "all-files-revocation",
    "all-files-restoration-grant", "all-files-restoration-reopen", "all-files-restoration-start",
    "all-files-restoration-wait-running", "all-files-restoration-authentication",
    "local-network-revocation", "local-network-restoration", "explicit-stop",
    "task-manager-stop", "force-stop", "restart", "local-transfer",
    "file-link-intents", "file-link-stop-request", "file-link-stop-observe", "file-link-resolve-activity",
    "file-link-cold-and-pending", "file-link-start-and-receive",
    "file-link-browser-resolve", "file-link-browser-dispatch", "file-link-browser-return",
    "file-link-webui-confirmation", "screen-off-doze", "case-coverage",
    "all-files-access", "notification-permission", "android-api", "local-network-permission",
    "battery-exemption", "wake-display", "dismiss-keyguard", "launch-main", "wait-stopped",
    "read-api-key", "validate-api-key", "signed-upgrade",
})
APK_LIFECYCLE_FAILURE_CODES = frozenset({
    "adb-command-failed", "command-timeout", "device-locked", "app-not-visible",
    "ui-too-large", "ui-malformed", "ui-ambiguous", "display-size-unavailable",
    "control-unreachable", "control-disabled", "control-invalid-bounds", "control-unsafe-bounds",
    "expected-state-not-reached",
    "invalid-generated-key", "listener-still-running",
    "rest-authentication-failed", "connection-error", "http-error",
    "file-link-browser-timeout", "file-link-browser-cleanup", "file-link-browser-failed",
    "file-link-queue-changed", "other",
})
SETUP_SERVICE_PHASES = frozenset({"Stopped", "Starting", "Running", "Stopping", "Failed"})
SETUP_CONTROL_NAMES = frozenset({"service_status", "api_key"})
APK_NAVIGATION_CONTROLS = frozenset({
    "service_status", "api_key", "start_service", "stop_service", "open_webui",
    "pending_link", "pending_link_error", "app_version", "bind_addr", "save_settings",
    "grant_all_files_access", "allow_notifications", "allow_local_network", "share_diagnostics",
})
APK_POST_FAILURE_ERROR_CATEGORIES = frozenset({
    "foreground-promotion-denied", "required-files-permission",
    "required-local-network-permission", "recovery-budget-blocked", "unknown",
    "native-library-unavailable", "bootstrap-unavailable", "payload-storage-unavailable",
    "webui-assets-invalid", "lifecycle-state-write-failed", "native-runtime-failed",
    "native-status-failed", "native-stop-failed", "native-protocol-invalid", "native-ownership-conflict",
    "bootstrap-invalid", "bootstrap-io", "profile-ownership", "metadata-startup", "incoming-storage",
    "rest-listen-failed", "logging-init-failed", "native-host-invalid", "os-path-missing",
    "os-access-denied", "os-storage-full", "os-storage-readonly", "os-address-in-use",
    "os-address-unavailable", "os-resource-unavailable", "os-io-failed", "os-operation-failed",
    "network-default-route-missing", "network-default-route-ambiguous", "network-binding-invalid",
    "network-interface-inventory-failed", "network-config-invalid",
})
APK_FILE_LINK_CASES = frozenset({
    "os-file-link-resolution", "cold-file-link-without-autostart",
    "pending-and-repeated-intents-without-autostart", "malformed-and-nonfile-intents-rejected",
    "start-and-repeated-intents-without-enqueue", "native-browser-dispatch-without-enqueue",
    "bundled-webui-confirmation",
})
# Share the stopped, source-free fixture with the desktop package smoke.
FILE_LINK_BROWSER_HASH = "00112233445566778899aabbccddeeff"
FILE_LINK_BROWSER_LINK = f"ed2k://|file|Android%20Intent%20Sample.bin|1|{FILE_LINK_BROWSER_HASH}|/"
FILE_LINK_BROWSER_REQUIRED_CHECKS = frozenset({
    "signInPreserved", "cancelWithoutEnqueue", "explicitConfirmation", "repeatedNavigationWithoutEnqueue",
})
_APK_START_CASES = frozenset({
    "installed-apk-identity", "fresh-setup", "authenticated-source-bound-readiness", "bundled-webui",
    "graceful-stop",
})
_APK_BASE_CASES = _APK_START_CASES | {
    "all-files-denial-and-runtime-revocation",
    "explicit-stop-remains-stopped",
    "force-stop-remains-stopped", "restart", "local-transfer-and-delivery-collision",
    "completed-delivery-survives-restart", "file-link-intents-and-webui-confirmation", "screen-off-doze-observation",
}
_OLDER_APK_BASE_CASES = _APK_START_CASES | {"restart"}


def required_apk_cases(api: int, *, universal_api28: bool = False) -> set[str]:
    """Return the exact trusted qualification contract for the observed guest API.

    Candidate admission imports this stdlib-only owner from a verified harness
    revision and authorizes the universal contract independently of the report.
    """
    if universal_api28 and type(api) is int and api in OLDER_ANDROID_APIS:
        storage = "all-files-denial-and-runtime-revocation" if api == 30 else "app-managed-storage-defaults"
        return {*_OLDER_APK_BASE_CASES, storage}
    if type(api) is not int or api not in SUPPORTED_ANDROID_APIS:
        raise ValueError("APK qualification supports only Android APIs 31 through 37")
    cases = set(_APK_BASE_CASES)
    if api >= 33:
        cases.add("notification-denied-service-start")
        cases.add("task-manager-stop-remains-stopped")
    if api == 37:
        cases.add("android17-local-network-denial-and-revocation")
    return cases


def admit_production_certificate(payload: dict, *, expected_cert_sha256: str) -> None:
    """Require independently supplied release-signing authority, never self-expectation."""
    if not isinstance(expected_cert_sha256, str) or re.fullmatch(r"[0-9a-f]{64}", expected_cert_sha256) is None:
        raise ValueError("APK qualification requires an explicit trusted production certificate SHA-256")
    if payload.get("debug") is not False or payload.get("signerSha256") != expected_cert_sha256:
        raise RuntimeError("APK qualification requires a production release signed by the trusted certificate")


def admit_upgrade_baseline(root: Path, manifest_name: str, *, source_sha: str, manifest_sha256: str,
                           expected_cert_sha256: str) -> dict:
    """Verify the pinned historical universal APK without selecting any sibling."""
    # WHY: Builder downloads only the published universal APK and its pinned
    # receipt. Candidate admission must still verify every required sibling.
    value = _admit_payload(root, manifest_name, source_sha=source_sha, manifest_sha256=manifest_sha256,
                           expected_cert_sha256=expected_cert_sha256, debug=False,
                           abis=TV_DEVELOPMENT_ABIS, min_sdk=28)
    identity = value["buildIdentity"]
    expected = f"emulebb-rust-v{identity['version']}-android-universal.apk"
    if identity["channel"] not in {"nightly", "stable"} or value["apk"]["path"] != expected:
        raise RuntimeError("APK upgrade baseline requires the published universal APK")
    return value


def admit_payload(root: Path, manifest_name: str, *, source_sha: str, manifest_sha256: str,
                  expected_cert_sha256: str, universal_api28: bool = False, standalone_abi: str | None = None) -> dict:
    """Bind the release receipt and all its sibling APKs before selecting install bytes."""
    if standalone_abi is not None and (not universal_api28 or standalone_abi not in TV_DEVELOPMENT_ABIS):
        raise ValueError("Select a supported standalone API 28 ABI")
    value = _admit_payload(root, manifest_name, source_sha=source_sha, manifest_sha256=manifest_sha256,
                           expected_cert_sha256=expected_cert_sha256, debug=False,
                           abis=TV_DEVELOPMENT_ABIS if universal_api28 else PRODUCTION_ABIS,
                           min_sdk=28 if universal_api28 else 31)
    version = value["buildIdentity"]["version"]
    # Earlier tag and nightly receipts are pinned by their callers. They predate
    # standalone APKs and must never be treated as a standalone selection.
    if not universal_api28 or (standalone_abi is None and "standaloneApks" not in value
                               and re.fullmatch(r"0\.1\.[01](?:-[A-Za-z0-9.-]+)?", version)):
        return value
    records = value.get("standaloneApks")
    stem = f"emulebb-rust-v{version}-android-"
    if (not isinstance(records, dict) or set(records) != set(TV_DEVELOPMENT_ABIS)
            or not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+(?:-[A-Za-z0-9.-]+)?", version)
            or value["apk"]["path"] != stem + "universal.apk"):
        raise RuntimeError("API 28 receipt requires the exact standalone APK inventory")
    for abi, item in records.items():
        if (not isinstance(item, dict) or set(item) != {"path", "sha256", "sizeBytes"}
                or item["path"] != stem + abi + ".apk"):
            raise RuntimeError("Invalid standalone APK identity")
        verified_apk(root / item["path"], item, abi)
    if standalone_abi is None:
        return value
    selected = records[standalone_abi]
    return {**value, "apk": selected, "abis": [standalone_abi], "payloadPath": str(root / selected["path"])}


def verified_apk(path: Path, item: dict, abi: str) -> None:
    """Check retained singleton bytes and JNI selection, independently of the archive's name."""
    size, digest = item.get("sizeBytes"), item.get("sha256")
    if (type(size) is not int or not 0 < size <= 512 * 1024**2 or not isinstance(digest, str)
            or re.fullmatch("[0-9a-f]{64}", digest) is None or path.is_symlink() or not path.is_file()
            or path.stat().st_size != size):
        raise RuntimeError("Standalone APK is missing, redirected or changed")
    with path.open("rb") as stream:
        if hashlib.file_digest(stream, "sha256").hexdigest() != digest:
            raise RuntimeError("Standalone APK payload hash differs")
        with zipfile.ZipFile(stream) as archive:
            libraries = [name for name in archive.namelist() if name.startswith("lib/") and not name.endswith("/")]
    jni = f"lib/{abi}/libemulebb_android.so"
    if sorted(libraries) not in ([jni], sorted([jni, f"lib/{abi}/libc++_shared.so"])):
        raise RuntimeError("Standalone APK must contain only the selected native ABI")


def admit_debug_payload(root: Path, manifest_name: str, *, source_sha: str, manifest_sha256: str,
                        expected_cert_sha256: str, abi: str, min_sdk: int = 31,
                        universal_tv: bool = False) -> dict:
    """Admit an ABI-specific or explicitly selected universal debug package."""
    if min_sdk not in {28, 31} or not (abi in {"arm64-v8a", "x86_64"} or (min_sdk == 28 and abi in {"armeabi-v7a", "x86"})):
        raise ValueError("Select a supported debug ABI and SDK floor")
    if universal_tv and (min_sdk != 28 or abi == "x86"):
        raise ValueError("Select an API 28 universal TV development ABI")
    abis = TV_DEVELOPMENT_ABIS if universal_tv else (abi,)
    return _admit_payload(root, manifest_name, source_sha=source_sha, manifest_sha256=manifest_sha256,
                          expected_cert_sha256=expected_cert_sha256, debug=True, abis=abis, min_sdk=min_sdk)


def _admit_payload(root: Path, manifest_name: str, *, source_sha: str, manifest_sha256: str,
                   expected_cert_sha256: str, debug: bool, abis: tuple[str, ...], min_sdk: int) -> dict:
    if (re.fullmatch(r"[0-9a-f]{40}", source_sha) is None
            or re.fullmatch(r"[0-9a-f]{64}", manifest_sha256) is None
            or Path(manifest_name).name != manifest_name or "\\" in manifest_name):
        raise ValueError("APK admission requires immutable source and manifest identities")
    manifest = root / manifest_name
    if (root.is_symlink() or manifest.is_symlink() or not manifest.is_file()
            or manifest.stat().st_size > 65536):
        raise RuntimeError("APK receipt must be a bounded regular file")
    raw = manifest.read_bytes()
    if hashlib.sha256(raw).hexdigest() != manifest_sha256:
        raise RuntimeError("APK receipt hash differs")
    value = json.loads(raw)
    if not isinstance(value, dict):
        raise RuntimeError("APK receipt must contain an object")
    if debug:
        if (re.fullmatch(r"[0-9a-f]{64}", expected_cert_sha256) is None or value.get("debug") is not True
                or value.get("abis") != list(abis) or value.get("signerSha256") != expected_cert_sha256):
            raise RuntimeError("Debug smoke requires the selected APK ABIs and exact debug signer")
    else:
        admit_production_certificate(value, expected_cert_sha256=expected_cert_sha256)
    identity = value.get("buildIdentity", {})
    apk = value.get("apk", {})
    if (value.get("schema") != "emulebb.android.apk-package/2" or value.get("status") != "passed"
            or value.get("applicationId") != APPLICATION_ID or value.get("minSdk") != min_sdk
            or value.get("abis") != list(abis)
            or value.get("targetSdk") != 37
            or type(value.get("versionCode")) is not int or not 1 <= value["versionCode"] <= 2_100_000_000
            or value.get("source", {}).get("emulebbRust", {}).get("commit") != source_sha
            or identity.get("sourceRevision") != source_sha
            or not isinstance(identity.get("version"), str) or not identity["version"]
            or identity.get("channel") not in {"development", "nightly", "stable"}
            or re.fullmatch(r"[0-9a-f]{64}", value.get("signerSha256", "")) is None
            or not isinstance(apk.get("path"), str) or Path(apk["path"]).name != apk["path"]
            or "\\" in apk["path"] or not apk["path"].endswith(".apk")
            or type(apk.get("sizeBytes")) is not int or not 0 < apk["sizeBytes"] <= 512 * 1024**2
            or re.fullmatch(r"[0-9a-f]{64}", apk.get("sha256", "")) is None):
        raise RuntimeError("APK receipt does not identify the selected signed Android build")
    path = root / apk["path"]
    if path.is_symlink() or not path.is_file() or path.stat().st_size != apk["sizeBytes"]:
        raise RuntimeError("APK receipt payload is missing, redirected or changed")
    with path.open("rb") as stream:
        if hashlib.file_digest(stream, "sha256").hexdigest() != apk["sha256"]:
            raise RuntimeError("APK payload hash differs")
    return {**value, "payloadPath": str(path)}


def _ui_tree(xml: str) -> ET.Element:
    if len(xml.encode("utf-8")) > UI_DUMP_BYTE_LIMIT:
        raise RuntimeError("APK UI exceeds its inspection bound")
    try:
        return ET.fromstring(xml)
    except ET.ParseError:
        raise RuntimeError("APK UI dump is malformed") from None


def ui_elements(xml: str) -> list[dict[str, str]]:
    """Parse a bounded transient hierarchy; callers must not retain its values."""
    return [dict(node.attrib) for node in _ui_tree(xml).iter("node")]


_NON_APPLICATION_WINDOW_TYPES = {
    "TYPE_INPUT_METHOD": "input-method",
    "TYPE_SYSTEM": "system",
    "TYPE_ACCESSIBILITY_OVERLAY": "accessibility-overlay",
    "TYPE_SPLIT_SCREEN_DIVIDER": "split-screen-divider",
    "TYPE_MAGNIFICATION_OVERLAY": "magnification-overlay",
    "TYPE_WINDOW_CONTROL": "window-control",
}


def _focused_app_hierarchy(xml: str, *, require_service_status: bool,
                           window_diagnostics: dict[str, str] | None = None) -> tuple[str | None, str]:
    """Return only an admitted hierarchy and a fixed selection outcome."""
    tree = _ui_tree(xml)
    if tree.tag != "displays":
        raise RuntimeError("APK UI all-windows dump has an unexpected root")
    displays = tree.findall("./display[@id='0']")
    if len(displays) != 1:
        return None, "display-missing" if not displays else "display-ambiguous"
    windows = list(displays[0].iter("window"))
    if any(window.get("focused") not in {"true", "false"} for window in windows):
        return None, "focus-invalid"
    focused = [window for window in windows if window.get("focused") == "true"]
    if len(focused) != 1:
        return None, "focus-missing" if not focused else "focus-ambiguous"
    window_type = focused[0].get("type")
    if window_type != "TYPE_APPLICATION":
        if window_diagnostics is not None:
            window_diagnostics["windowType"] = _NON_APPLICATION_WINDOW_TYPES.get(window_type or "", "unknown")
        return None, "focus-not-application"
    hierarchies = focused[0].findall("hierarchy")
    if len(hierarchies) != 1 or len(hierarchies[0].findall("node")) != 1:
        return None, "hierarchy-invalid"
    hierarchy = hierarchies[0]
    nodes = list(hierarchy.iter("node"))
    if any(node.get("package") != APPLICATION_ID for node in nodes):
        return None, "hierarchy-not-owned"
    control_ids = [node.get("resource-id", "") for node in nodes
                   if node.get("resource-id", "").startswith(APPLICATION_ID + ":id/")]
    if not control_ids:
        return None, "controls-missing"
    if len(control_ids) != len(set(control_ids)):
        return None, "controls-ambiguous"
    if require_service_status and APPLICATION_ID + ":id/service_status" not in control_ids:
        return None, "service-status-missing"
    return ET.tostring(hierarchy, encoding="unicode"), "accepted"


def ui_nodes(xml: str) -> dict[str, dict[str, str]]:
    """Read resource IDs from a bounded production UI dump without retaining it."""
    result = {}
    for node in ui_elements(xml):
        resource = node.get("resource-id", "")
        if resource.startswith(APPLICATION_ID + ":id/"):
            name = resource.split("/", 1)[1]
            if name in result:
                raise RuntimeError("APK UI has ambiguous resource controls")
            result[name] = node
    return result


class DeviceUiUnavailable(RuntimeError):
    """A fixed, non-sensitive reason why production UI interaction is unsafe."""

    def __init__(self, reason, *, hierarchy_owner=None, policy_signal=None):
        self.reason = reason
        self.hierarchy_owner = hierarchy_owner
        self.policy_signal = policy_signal
        self.notification_guard = None
        super().__init__("Android device is locked" if reason == "device-locked" else "Production Android app UI is not visible")


def _lifecycle_failure(error: Exception, stage: str, observation: dict) -> dict:
    """Project only fixed lifecycle facts; arbitrary exception/UI text stays in memory."""
    import subprocess
    messages = {
        "Owned Android ADB command failed": "adb-command-failed",
        "APK UI exceeds its inspection bound": "ui-too-large",
        "APK UI dump is malformed": "ui-malformed",
        "APK UI has ambiguous resource controls": "ui-ambiguous",
        "Cannot determine owned Android display dimensions": "display-size-unavailable",
        "APK did not reach expected service state: Stopped": "expected-state-not-reached",
        "APK UI must expose a valid generated API key": "invalid-generated-key",
        "APK Stop left the REST listener running": "listener-still-running",
        "APK authenticated REST failed": "rest-authentication-failed",
        "APK file-link browser proof did not finish cleanly": "file-link-browser-failed",
        "APK file-link browser proof changed the transfer queue": "file-link-queue-changed",
    }
    code = messages.get(str(error), "other")
    if isinstance(error, DeviceUiUnavailable) and error.reason in {"device-locked", "app-not-visible"}:
        code = error.reason
    elif isinstance(error, subprocess.TimeoutExpired):
        code = "command-timeout"
    elif isinstance(error, ConnectionError):
        code = "connection-error"
    elif isinstance(error, http.client.HTTPException):
        code = "http-error"
    else:
        for state in SETUP_SERVICE_PHASES:
            if str(error) == "APK did not reach expected service state: " + state:
                code = "expected-state-not-reached"
        for name in SETUP_CONTROL_NAMES | {"start_service", "stop_service"}:
            if str(error) == "APK required control is not reachable: " + name:
                code = "control-unreachable"
            elif str(error) == "APK required control remains disabled: " + name:
                code = "control-disabled"
            elif str(error) == "APK required control has invalid bounds: " + name:
                code = "control-invalid-bounds"
            elif str(error) == "APK required control has no safe visible tap bounds: " + name:
                code = "control-unsafe-bounds"
    failure = {"stage": stage, "code": code, **observation}
    from .android_adb_failure import AdbOperationFailure
    from .android_apk_peer import CampaignFailure, safe_completion_failure
    if stage == "file-link-webui-confirmation":
        from .rust_webui_live_proof import FileLinkBrowserFailure
        if isinstance(error, FileLinkBrowserFailure):
            failure.update(code=error.code, fileLinkBrowser={"phase": error.phase})
    if isinstance(error, AdbOperationFailure):
        failure["adb"] = _safe_adb_failure(error.safe_failure)
    if isinstance(error, CampaignFailure):
        detail = error.failure
        if (isinstance(detail, dict) and isinstance(detail.get("phase"), str)
                and detail["phase"] in TRANSFER_FAILURE_PHASES and detail.get("code") == detail["phase"] + "-failed"):
            safe = {"phase": detail["phase"], "code": detail["code"]}
            if isinstance(detail.get("adb"), dict):
                safe["adb"] = _safe_adb_failure(detail["adb"])
            rest = detail.get("rest")
            if isinstance(rest, dict):
                safe_rest = {}
                if type(rest.get("httpStatus")) is int and 100 <= rest["httpStatus"] <= 599:
                    safe_rest["httpStatus"] = rest["httpStatus"]
                for name, allowed in (("apiCode", REST_CODES), ("coreContext", REST_CONTEXTS)):
                    if isinstance(rest.get(name), str) and rest[name] in allowed:
                        safe_rest[name] = rest[name]
                if safe_rest:
                    safe["rest"] = safe_rest
            fixture = detail.get("ownedFixture")
            if isinstance(fixture, dict) and isinstance(fixture.get("code"), str) and fixture["code"] in FIXTURE_CODES:
                safe["ownedFixture"] = {"code": fixture["code"]}
                if type(fixture.get("filesRemoved")) is int and 0 <= fixture["filesRemoved"] <= 2:
                    safe["ownedFixture"]["filesRemoved"] = fixture["filesRemoved"]
            if detail["phase"] == "await-completed-delivery":
                completion = safe_completion_failure(detail.get("completion"))
                if completion is not None:
                    safe["completion"] = completion
            failure["transfer"] = safe
    return failure


def _safe_adb_failure(value: dict) -> dict:
    """Project only fixed ADB operation, reason and bounded exit category."""
    # Release admission loads this module directly from the pinned Harness checkout.
    from .android_adb_failure import APK_INSTALL_REASONS

    result = {}
    reasons = ADB_REASONS.union(APK_INSTALL_REASONS.values())
    for name, allowed in (("operation", ADB_OPERATIONS), ("reason", reasons)):
        if isinstance(value.get(name), str) and value[name] in allowed:
            result[name] = value[name]
    exit_code = value.get("exitCode")
    result["exitCategory"] = ("success" if exit_code == 0 else "nonzero" if exit_code > 0 else "signal") if type(exit_code) is int else "unavailable"
    return result


def _diagnostic_bounds(value: str) -> list[int] | None:
    """Admit only bounded numeric geometry, never arbitrary UI attribute text."""
    match = re.fullmatch(r"\[(\d{1,5}),(\d{1,5})\]\[(\d{1,5}),(\d{1,5})\]", value)
    if match:
        rectangle = [int(item) for item in match.groups()]
        if max(rectangle) <= 32768:
            return rectangle
    return None


def _post_failure_error_category(message: str) -> str:
    """Discard dynamic error data after matching source-owned stages or OS tails.

    These messages come from the Kotlin shell, JNI host and daemon error chains.
    A category describes the observed post-failure UI, not when the error arose:
    persisted last-error has no boot/session timestamp.
    """
    exact = {
        "required-files-permission": {"All-files access is required. Open the app to grant it.",
            "All-files access was revoked; stopping the daemon", "Grant all-files access before starting"},
        "required-local-network-permission": {"Local-network permission is required. Open the app to grant it.",
            "Local-network permission was revoked; stopping the daemon", "Allow local-network access before starting"},
        "recovery-budget-blocked": {"Repeated service termination; open the app and press Start to retry"},
        "native-library-unavailable": {"Cannot load the packaged native daemon"},
        "bootstrap-unavailable": {"Open eMuleBB and complete setup before starting"},
        "payload-storage-unavailable": {"Payload storage is unavailable"},
        "webui-assets-invalid": {"Cannot create WebUI directory", "Packaged WebUI is incomplete",
            "Missing packaged WebUI", "Cannot create WebUI assets"},
        "lifecycle-state-write-failed": {"Cannot persist explicit service start", "Cannot persist service state"},
        "native-runtime-failed": {"Service startup failed", "Native runtime failed", "native runtime failed"},
        "native-status-failed": {"Cannot inspect native runtime"},
        "native-stop-failed": {"Native Stop failed", "Native Stop failed. Use Android app settings to force-stop eMuleBB.",
            "Native shutdown could not be confirmed. Use Android app settings to force-stop eMuleBB."},
        "native-protocol-invalid": {"Native operation failed", "invalid host request", "host state unavailable", "process logging state unavailable"},
        "native-ownership-conflict": {"previous runtime is still draining", "one Android service process owns one logging profile"},
        "bootstrap-invalid": {"rest.bind_addr is required", "rest.api_key is required and must not be empty",
            "rest.api_key must not have leading or trailing whitespace",
            "rest.api_key must contain only printable ASCII characters without spaces",
            "rest.api_key is a placeholder and must be replaced", "rest.api_key must contain at least 32 bytes of secret material"},
        "native-host-invalid": {"profile directory must be absolute", "host directories must be absolute", "host folders must be absolute",
            "profile has no parent", "WebUI assets must belong to the application directory", "current WebUI assets are not ready",
            "asset cleanup escaped application directory", "embedded host readiness receiver closed before startup",
            "embedded host readiness receiver closed during startup"},
        "network-binding-invalid": {"network.p2p.bindIp or network.p2p.bindInterface is required when VPN Guard blocks public P2P"},
        "network-config-invalid": {"network.p2p.udpPort is required when P2P is enabled",
            "network.p2p.tcpPort is required when P2P is enabled"},
    }
    for category, messages in exact.items():
        if message in messages:
            return category
    promotion_errors = {"ForegroundServiceStartNotAllowedException", "SecurityException", "MissingForegroundServiceTypeException",
                        "InvalidForegroundServiceTypeException", "ForegroundServiceTypeNotAllowedException",
                        "IllegalArgumentException", "IllegalStateException"}
    if message in {"Android refused the foreground service: " + error for error in promotion_errors}:
        return "foreground-promotion-denied"
    prefixes = {
        "bootstrap-invalid": ("invalid bootstrap: ", "failed to parse settings "),
        "bootstrap-io": ("failed to read settings ", "failed to inspect settings "),
        "profile-ownership": ("profile is already in use: ", "failed to resolve writable profile ",
            "failed to open ownership lock for profile ", "failed to acquire exclusive ownership of profile ", "failed to create default profile "),
        "metadata-startup": ("failed to open metadata store under ",),
        "incoming-storage": ("failed to create incoming dir ",),
        "webui-assets-invalid": ("rest.web_root_dir must be an existing directory: ", "rest.web_root_dir must contain index.html: "),
        "rest-listen-failed": ("failed to bind REST/WebUI TCP listener at ",),
        "network-default-route-missing": ("network.p2p.bindIp or network.p2p.bindInterface is required because no default-route IPv4 interface was detected; ",),
        "network-default-route-ambiguous": ("network.p2p.bindIp or network.p2p.bindInterface is required because multiple default-route IPv4 interfaces were detected; ",),
    }
    for category, starts in prefixes.items():
        if message.startswith(starts):
            return category
    contexts = {
        "bootstrap-invalid": ("invalid REST bind address",),
        "bootstrap-io": ("failed to publish bootstrap settings",),
        "metadata-startup": ("failed to load daemon settings", "failed to load kad settings", "failed to load Kad bootstrap endpoints",
            "failed to load ed2k settings", "invalid ed2k settings", "failed to load nat settings", "invalid NAT config in metadata store"),
        "logging-init-failed": ("failed to install the process logging subscriber",),
        "network-interface-inventory-failed": ("failed to enumerate local interfaces",),
    }
    for category, starts in contexts.items():
        if any(message == start or message.startswith(start + ": ") for start in starts):
            return category
    if message.startswith("profile settings ") and message.endswith("; rest.api_key requires owner-only permissions (chmod 600)"):
        return "bootstrap-invalid"
    if message.startswith("network.p2p.bindInterface ") and (message.endswith((" did not resolve to an IPv4 address", " is ambiguous"))
            or " resolved to non-IPv4 address " in message):
        return "network-binding-invalid"
    # WHY: bare Rust/JVM I/O messages can contain only a private path/address.
    # Match terminal platform signatures after stage contexts, then discard all
    # free-form data; words like permission/socket/SQLite alone prove nothing.
    errno_categories = {1: "os-access-denied", 2: "os-path-missing", 5: "os-io-failed", 11: "os-resource-unavailable",
        12: "os-resource-unavailable", 13: "os-access-denied", 17: "os-operation-failed", 20: "os-operation-failed",
        21: "os-operation-failed", 22: "os-operation-failed", 24: "os-resource-unavailable", 28: "os-storage-full",
        30: "os-storage-readonly", 38: "os-operation-failed", 95: "os-operation-failed", 98: "os-address-in-use", 99: "os-address-unavailable"}
    for number, category in errno_categories.items():
        if message.endswith(f" (os error {number})"):
            return category
    for suffix, category in {" (No such file or directory)": "os-path-missing", " (Permission denied)": "os-access-denied",
                            " (Read-only file system)": "os-storage-readonly", " (No space left on device)": "os-storage-full"}.items():
        if message.endswith(suffix):
            return category
    return "unknown"


def _post_failure_ui(ui) -> dict:
    """Read a closed error classification from the existing bound production UI."""
    for attempt in range(3):
        phase = ui.find("service_status").get("text")
        nodes = ui.elements()
        status_indices = [index for index, node in enumerate(nodes) if node.get("resource-id") == APPLICATION_ID + ":id/service_status"]
        category = "unknown"
        # MainActivity places its anonymous error TextView directly after status.
        # Do not classify credentials, help text, or another window's messages.
        if len(status_indices) == 1 and status_indices[0] + 1 < len(nodes):
            error = nodes[status_indices[0] + 1]
            if (error.get("package") == APPLICATION_ID and error.get("class") == "android.widget.TextView"
                    and not error.get("resource-id")):
                category = _post_failure_error_category(error.get("text", ""))
        # WHY: initial Stopped alone cannot prove a Binder STATUS reply.
        if phase in SETUP_SERVICE_PHASES - {"Stopped"} or category != "unknown":
            facts = {"errorCategory": category}
            if phase in SETUP_SERVICE_PHASES:
                facts["servicePhase"] = phase
            return facts
        if attempt < 2:
            time.sleep(1)
    return {"errorCategory": "unknown"}


def _diagnostic_read(shell, *args) -> str | None:
    try:
        value = shell(*args)
        return value if isinstance(value, str) and len(value.encode("utf-8")) <= 65536 else None
    except Exception:
        return None


def _startup_routes(shell) -> dict:
    """Classify framework, main-table and app-UID route lookups without retaining route data."""
    facts = {key: "unavailable" for key in ("frameworkDefault", "kernelIpv4MainDefault", "kernelIpv6MainDefault")}
    connectivity = _diagnostic_read(shell, "dumpsys", "connectivity")
    if connectivity is not None:
        defaults = re.findall(r"(?im)^[ \t]*Active default network:[ \t]*(\d+|none)[ \t]*\r?$", connectivity)
        if len(defaults) == 1:
            facts["frameworkDefault"] = "present" if defaults[0].isdigit() else "absent"
    for family, key in (("-4", "kernelIpv4MainDefault"), ("-6", "kernelIpv6MainDefault")):
        routes = _diagnostic_read(shell, "ip", family, "route", "show", "table", "main", "default")
        if routes is not None:
            if not routes.strip():
                facts[key] = "absent"
            elif re.search(r"(?m)^default(?:[ \t]|$)", routes):
                facts[key] = "present"
    packages = _diagnostic_read(shell, "cmd", "package", "list", "packages", "-U", APPLICATION_ID)
    if packages is not None:
        uids = re.findall(r"(?m)^package:" + re.escape(APPLICATION_ID) + r" uid:([1-9][0-9]{0,8})\s*$", packages)
        if len(uids) == 1:
            sources = []
            # Keep one outcome per fixed query in order without retaining its operands.
            queries = []
            for reference in ("1.1.1.1", "8.8.8.8"):
                route = _diagnostic_read(shell, "ip", "-4", "route", "get", reference, "uid", uids[0])
                if route is None:
                    queries.append("query-failed")
                    continue
                matches = re.findall(r"\bsrc\b(?:[ \t]+(\S+))?", route)
                if not matches:
                    queries.append("source-absent")
                    continue
                try:
                    source = IPv4Address(matches[0]) if len(matches) == 1 else None
                except ValueError:
                    source = None
                if source is None:
                    queries.append("query-failed")
                else:
                    queries.append("source-present")
                    sources.append(source)
            facts["uidIpv4RouteQueries"] = queries
            if len(sources) == 2:
                facts["uidIpv4RouteSources"] = "same" if sources[0] == sources[1] else "different"
            else:
                facts["uidIpv4RouteSources"] = "one-reported" if sources else "neither-reported"
    return facts


def _window_focus(windows: str) -> str:
    """Classify focus without retaining the activity or window identifier."""
    focus = re.findall(r"(?m)^[ \t]*mCurrentFocus[ \t]*=[ \t]*([^\n]+)", windows)
    if len(focus) == 1:
        focused_window = focus[0].strip()
        if focused_window == "null":
            return "absent"
        if match := re.fullmatch(r"Window\{[^\n]*?\bu0[ \t]+([^\s}]+)[ \t]*\}", focused_window):
            owned_activity = {APPLICATION_ID + "/.MainActivity", APPLICATION_ID + "/" + APPLICATION_ID + ".MainActivity"}
            return "owned" if match[1] in owned_activity else "other"
    return "unavailable"


def _default_display_focus(shell) -> str:
    """Sample display zero after the visibility attempt without storing dumpsys output."""
    displays = _diagnostic_read(shell, "dumpsys", "window", "displays") or ""
    sections = re.split(r"(?m)^[ \t]*Display:[ \t]+mDisplayId=(\d+)\b[^\n]*$", displays)
    default_displays = [section for display, section in zip(sections[1::2], sections[2::2]) if display == "0"]
    return _window_focus(default_displays[0]) if len(default_displays) == 1 else "unavailable"


def _api33_keyguard_signal(policy: str) -> str | None:
    """! Require one live KeyguardStateMonitor for the disposable Android 13 user."""
    # Android 13 KeyguardServiceDelegate.reset sets showingAndNotOccluded=true.
    # Only a failed service bind clears it. The state and input callbacks update
    # KeyguardStateMonitor instead. Never infer visibility from a missing field.
    direct = re.search(r"(?m)^\s*(mShowingLockscreen|mKeyguardShowing)\s*[:=]\s*true\b", policy)
    if direct:
        return direct[1]
    lines = policy.splitlines()
    delegates = [i for i, row in enumerate(lines) if row.strip() == "KeyguardServiceDelegate"]
    monitors = [i for i, row in enumerate(lines) if row.strip() == "KeyguardStateMonitor"]
    if len(delegates) != 1 or len(monitors) != 1 or delegates[0] >= monitors[0]:
        return "monitor-unavailable"
    start, monitor = delegates[0], monitors[0]
    prefix = lines[start].removesuffix("KeyguardServiceDelegate") + "  "
    if (lines[monitor] != prefix + "KeyguardStateMonitor"
            or any(not row.startswith(prefix) for row in lines[start + 1:monitor])):
        return "monitor-unavailable"
    fields = {}
    for row in lines[monitor + 1:]:
        if not row.startswith(prefix + "  "):
            break
        name, _, value = row.removeprefix(prefix + "  ").partition("=")
        if name in {"mCurrentUserId", "mIsShowing", "mInputRestricted"}:
            if name in fields:
                return "monitor-unavailable"
            fields[name] = value
    if fields.get("mCurrentUserId") != "0":
        return "monitor-unavailable"
    for key in ("mIsShowing", "mInputRestricted"):
        if fields.get(key) == "true":
            return key
        if fields.get(key) != "false":
            return "monitor-unavailable"
    return None


def _initial_visibility_facts(shell, *, hosted_api33=False) -> dict:
    """Read only closed owned-window, process and keyguard facts; never launch."""
    facts = {key: "unavailable" for key in ("resumed", "window", "process", "keyguard")}
    owned_activity = {APPLICATION_ID + "/.MainActivity", APPLICATION_ID + "/" + APPLICATION_ID + ".MainActivity"}
    activity = _diagnostic_read(shell, "dumpsys", "activity", "activities") or ""
    resumed = re.findall(r"(?m)^.*(?:topResumedActivity|mResumedActivity)[^\n]*\bu0\s+([^\s}]+)", activity)
    if resumed and len(set(resumed)) == 1:
        facts["resumed"] = "owned" if resumed[0] in owned_activity else "other"
    windows = _diagnostic_read(shell, "dumpsys", "window", "windows") or ""
    if re.search(r"(?m)^\s*Window #\d+ ", windows):
        owned = re.findall(r"(?m)^\s*Window #\d+ [^\n]*\bu0 " + re.escape(APPLICATION_ID) + r"/" + re.escape(APPLICATION_ID) + r"\.MainActivity(?=[\s}:])", windows)
        facts["window"] = "present" if len(owned) == 1 else "absent" if not owned else "unavailable"
    focus = _window_focus(windows)
    if focus != "unavailable":
        facts["windowFocus"] = focus
    pid = (_diagnostic_read(shell, "pidof", APPLICATION_ID) or "").strip()
    if re.fullmatch(r"\d+(?:\s+\d+)*", pid):
        facts["process"] = "present"
    policy = _diagnostic_read(shell, "dumpsys", "window", "policy") or ""
    if hosted_api33:
        signal = _api33_keyguard_signal(policy)
        if signal != "monitor-unavailable":
            facts["keyguard"] = "showing" if signal else "hidden"
        return facts
    values = re.findall(r"(?m)^\s*(?:mShowingLockscreen|mKeyguardShowing|showingAndNotOccluded)\s*[:=]\s*(true|false)\b", policy)
    if values and len(set(values)) == 1:
        facts["keyguard"] = "showing" if values[0] == "true" else "hidden"
    return facts


def _wait_for_initial_controls(wait_state, shell, relaunch, recovery: dict, *, observed_hierarchy,
                               enable_focused_window=None, hosted_api33=False) -> None:
    """Reacquire only the owned fresh activity once, before exercising service startup."""
    try:
        wait_state("Stopped")
    except DeviceUiUnavailable as error:
        if error.reason != "app-not-visible":
            raise
        facts = _initial_visibility_facts(shell, hosted_api33=hosted_api33)
        if owner := observed_hierarchy():
            facts["hierarchyOwner"] = owner
        recovery["firstVisibility"] = facts
        if (facts["resumed"] != "owned" or facts["window"] != "present"
                or facts["process"] != "present" or facts["keyguard"] == "showing"
                or (hosted_api33 and facts["keyguard"] != "hidden")):
            raise
        # WHY: an owned resumed window can yield a foreign accessibility root.
        # Reset the fresh activity once without tapping the foreign hierarchy.
        recovery["attempted"] = True
        relaunch()
        recovery["relaunchCompleted"] = True
        if owner == "other" and enable_focused_window is not None:
            enable_focused_window()
        wait_state("Stopped")
        recovery["appControlsReturned"] = True


def _require_notifications_denied(shell) -> None:
    from .android_apk_device import runtime_permission_granted

    if runtime_permission_granted(shell("dumpsys", "package", APPLICATION_ID),
                                  "android.permission.POST_NOTIFICATIONS", require_record=True):
        raise RuntimeError("Android notification permission remained granted after revocation")


def _notification_visibility(error: DeviceUiUnavailable, shell, *, hosted_api33=False) -> dict:
    """! Preserve the failed guard separately from later read-only AVD observations."""
    facts = {"source": "system-ui" if error.reason == "device-locked" else "hierarchy"}
    if error.notification_guard in {"wait-stopped", "navigate-start", "before-start", "recheck-start", "wait-running"}:
        facts["guard"] = error.notification_guard
    if error.hierarchy_owner in {"owned", "other", "mixed", "empty"}:
        facts["hierarchyOwner"] = error.hierarchy_owner
    if error.policy_signal in {"mShowingLockscreen", "mKeyguardShowing", "showingAndNotOccluded", "multiple",
                               "mIsShowing", "mInputRestricted", "monitor-unavailable"}:
        facts.update(source="window-policy", policySignal=error.policy_signal)
    power = _diagnostic_read(shell, "sh", "-c", shlex.quote(NOTIFICATION_POWER_SCRIPT)) or ""
    for name, allowed in (("wakefulness", {"Awake", "Asleep", "Dreaming", "Dozing"}),
                          ("isPowered", {"true", "false"}), ("stayOn", {"true", "false"})):
        field = "m" + name[0].upper() + name[1:]
        values = re.findall(r"(?m)^" + field + r"=([^\n]*)$", power)
        if len(values) == 1 and values[0] in allowed:
            facts[name] = values[0]
    visibility = _initial_visibility_facts(shell, hosted_api33=hosted_api33)
    facts.update({key: visibility[key] for key in ("windowFocus", "keyguard", "resumed") if key in visibility})
    return facts


def _start_after_notification_revoke(ui, diagnostic_shell, launch: str, authenticated, *,
                                     allow_focused_window: bool) -> None:
    """Reacquire stopped, owned controls without repeating a service action."""
    guard = "wait-stopped"

    def require_denied_before_tap():
        nonlocal guard
        guard = "before-start"
        if signal := ui._keyguard_signal():
            reason = "app-not-visible" if signal == "monitor-unavailable" else "device-locked"
            raise DeviceUiUnavailable(reason, hierarchy_owner=ui.hierarchy_owner, policy_signal=signal)
        _require_notifications_denied(ui.shell)
        guard = "recheck-start"

    previous_fallback = ui.focused_window_fallback
    ui.focused_window_fallback = False
    ui.require_owned_hierarchy = True
    try:
        try:
            ui.wait_state("Stopped", observe_only=True)
        except DeviceUiUnavailable as error:
            if (not allow_focused_window or error.reason != "app-not-visible" or ui.hierarchy_owner != "other"
                    or not isinstance(launch, str)
                    or re.findall(r"(?m)^Status:\s*(ok|timeout|error)\s*$", launch) != ["ok"]):
                raise
            facts = _initial_visibility_facts(diagnostic_shell)
            if any(facts.get(name) != value for name, value in (
                ("resumed", "owned"), ("window", "present"), ("process", "present"), ("keyguard", "hidden"),
            )):
                raise
            ui.focused_window_fallback = True
            controls = ui.inspect()
            if ui.hierarchy_owner != "owned" or controls.get("service_status", {}).get("text") != "Stopped":
                raise
        guard = "navigate-start"
        ui.click("start_service", before_tap=require_denied_before_tap)
        guard = "wait-running"
        ui.wait_state("Running")
        authenticated()
        _require_notifications_denied(ui.shell)
    except DeviceUiUnavailable as error:
        error.notification_guard = guard
        raise
    finally:
        ui.require_owned_hierarchy = False
        ui.focused_window_fallback = previous_fallback


def _start_after_local_network_revoke(ui, permission: str) -> None:
    from .android_apk_device import runtime_permission_granted

    def require_denied_before_tap():
        if ui._keyguard_signal():
            raise DeviceUiUnavailable("device-locked")
        if runtime_permission_granted(ui.shell("dumpsys", "package", APPLICATION_ID),
                                      permission, require_record=True):
            raise RuntimeError("Android local-network permission remained granted after revocation")

    previous_owned = ui.require_owned_hierarchy
    ui.require_owned_hierarchy = True
    try:
        ui.wait_for_owned_app()
        ui.click("start_service", before_tap=require_denied_before_tap)
    finally:
        ui.require_owned_hierarchy = previous_owned


def wait_dpad_state(ui, expected, timeout=90):
    # MainActivity keeps the status above the TV's focusable controls in a
    # ScrollView. An owned lower viewport may omit it from the hierarchy.
    deadline = time.monotonic() + timeout
    up_moves = 0
    while True:
        nodes = ui.inspect()
        status = nodes.get("service_status")
        if ui.hierarchy_owner == "owned" and status is not None and status.get("package") == APPLICATION_ID:
            state = status.get("text")
            if state == expected or (expected is None and state in SETUP_SERVICE_PHASES):
                return state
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
    if expected is None:
        raise RuntimeError("APK did not display a recognized service state")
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


class ProductionUi:
    """Inspect only the production app UI on one explicitly selected device."""

    def __init__(self, command, *, prefix=PREFIX, exercise_apk36_recovery=False):
        self.command = command
        self.prefix = tuple(prefix)
        self.path = "/data/local/tmp/emulebb-apk-ui-" + uuid4().hex + ".xml"
        self.last_action = None
        self.setup_observation = {}
        self.navigation = {}
        self.scroll_bounds = None
        self.navigation_snapshot = {}
        self.pointer_scroll = None
        self.hierarchy_owner = None
        self.focused_window_fallback = False
        self.hosted_api33 = False
        self.require_owned_hierarchy = False
        self.focused_window_used = False
        self.focused_window_selection = "not-observed"
        self.focused_window_diagnostics = {}
        self.exercise_apk36_recovery = exercise_apk36_recovery

    def shell(self, *args):
        return self.command(*self.prefix, "shell", *args)

    def _hierarchy(self, *, all_windows=False):
        from .android_adb_failure import AdbOperationFailure

        # WHY: during window transitions a dump can exit nonzero or leave
        # no file. Share one budget across both observations. Invalidate even
        # a partial dump before retry so an old screen cannot authorize a tap.
        for attempt in range(3):
            self.shell("rm", "-f", self.path)
            try:
                if all_windows:
                    # AOSP waits up to ten seconds for idle before dumping.
                    self.command(*self.prefix, "shell", "uiautomator", "dump", "--windows", self.path, timeout=15)
                else:
                    self.shell("uiautomator", "dump", self.path)
                # The hierarchy can contain the visible credential. Keep it
                # in memory and out of diagnostic artifacts.
                return self.shell("cat", self.path)
            except AdbOperationFailure as error:
                failure = error.safe_failure
                retryable = (failure["operation"], failure["reason"]) in {
                    ("shell-cat", "missing-file"),
                    ("shell-uiautomator-dump", "unclassified-command-failure"),
                }
                if attempt == 2 or not retryable or (failure["exitCode"] or 0) <= 0:
                    raise
                time.sleep(0.25)

    def _observe_hierarchy(self, *, allow_focused_window=False):
        """Classify package ownership in the current snapshot without retaining its values."""
        self.hierarchy_owner = None
        if self.exercise_apk36_recovery and not self.focused_window_used:
            # Inject only the ordinary observation. The all-window dump,
            # owned-window selection and following interactions use the real guest.
            hierarchy = '<hierarchy><node package="org.example.fixture"/></hierarchy>'
        else:
            hierarchy = self._hierarchy()
        elements = ui_elements(hierarchy)
        packages = {node["package"] for node in elements if node.get("package")}
        if not elements:
            self.hierarchy_owner = "empty"
        elif APPLICATION_ID in packages:
            self.hierarchy_owner = "owned" if len(packages) == 1 else "mixed"
        elif packages:
            self.hierarchy_owner = "other"
        if allow_focused_window and self.focused_window_fallback and self.hierarchy_owner == "other":
            # Preserve a safe outcome even when the dump or parser raises.
            self.focused_window_selection = "dump-unavailable"
            self.focused_window_diagnostics = {}
            windows = self._hierarchy(all_windows=True)
            self.focused_window_selection = "dump-invalid"
            selected, self.focused_window_selection = _focused_app_hierarchy(
                windows, require_service_status=not self.focused_window_used,
                window_diagnostics=self.focused_window_diagnostics,
            )
            if selected is not None:
                self.hierarchy_owner = "owned"
                self.focused_window_used = True
                return selected, ui_elements(selected)
        return hierarchy, elements

    def inspect(self):
        # WHY: retain phase and network wait only from the same bounded UI
        # snapshot, including an explicit unknown for missing or duplicate IDs.
        self.setup_observation = {"networkWait": {"state": "unavailable"}}
        self.navigation_snapshot = {"focusedControl": "unavailable"}
        hierarchy, elements = self._observe_hierarchy(allow_focused_window=True)
        owned_nodes = [node for node in elements if node.get("package") == APPLICATION_ID]
        focused = [node for node in owned_nodes if node.get("focused") == "true"]
        if len(focused) == 1:
            resource = focused[0].get("resource-id", "")
            self.navigation_snapshot = {"focusedControl": resource.removeprefix(APPLICATION_ID + ":id/")
                if resource in {APPLICATION_ID + ":id/bind_addr", APPLICATION_ID + ":id/api_key"} else "other-owned"}
        else:
            self.navigation_snapshot = {"focusedControl": "unavailable" if not owned_nodes else "none" if not focused else "ambiguous"}
        wait = [node for node in elements if node.get("resource-id") == APPLICATION_ID + ":id/network_wait_status" and node.get("package") == APPLICATION_ID]
        phases = [node for node in elements if node.get("resource-id") == APPLICATION_ID + ":id/service_status" and node.get("package") == APPLICATION_ID]
        if len(wait) == 1:
            text = wait[0].get("text")
            self.setup_observation["networkWait"]["state"] = {"Waiting for a usable default network": "waiting", "": "not-waiting"}.get(text, "unavailable")
        if len(phases) == 1 and phases[0].get("text") in SETUP_SERVICE_PHASES:
            self.setup_observation["networkWait"]["phase"] = phases[0]["text"]
        nodes = ui_nodes(hierarchy)
        scrolls = [node for node in elements if node.get("package") == APPLICATION_ID and node.get("class") == "android.widget.ScrollView"]
        containers = [_diagnostic_bounds(node.get("bounds", "")) for node in scrolls]
        self.scroll_bounds = containers[0] if len(containers) == 1 and containers[0] is not None else None
        if len(scrolls) == 1 and scrolls[0].get("scrollable") in {"true", "false"}:
            self.navigation_snapshot["scrollable"] = scrolls[0]["scrollable"] == "true"
        # WHY: setup failures precede daemon diagnostics; retain only closed
        # control flags and service phases, never the visible credential/text.
        self.setup_observation["controls"] = {
            name: {"present": name in nodes, "enabled": nodes.get(name, {}).get("enabled") == "true"}
            for name in sorted(SETUP_CONTROL_NAMES)}
        phase = nodes.get("service_status", {}).get("text")
        if phase in SETUP_SERVICE_PHASES:
            self.setup_observation["servicePhase"] = phase
        return nodes

    def failure_navigation(self):
        """Classify owned focus and IME state without retaining UI or dump text."""
        facts = dict(self.navigation)
        if not facts:
            return facts
        facts.update(self.navigation_snapshot)
        facts["imeInputShown"] = "unavailable"
        try:
            document = self.shell("dumpsys", "input_method")
            if isinstance(document, str) and len(document.encode("utf-8")) > 65536:
                facts["imeInputShown"] = "oversize"
            elif isinstance(document, str):
                shown = re.findall(r"\bmInputShown=(true|false)\b", document)
                if len(shown) == 1:
                    facts["imeInputShown"] = "shown" if shown[0] == "true" else "hidden"
                    facts["imeVisible"] = shown[0] == "true"
                elif len(shown) > 1:
                    facts["imeInputShown"] = "ambiguous"
        except Exception as error:
            from .android_adb_failure import AdbOperationFailure
            if isinstance(error, AdbOperationFailure) and error.safe_failure.get("reason") == "output-bound-exceeded":
                facts["imeInputShown"] = "oversize"
        return facts

    def elements(self):
        """Inspect stock permission UI only in memory, with the same size bound."""
        return self._observe_hierarchy()[1]

    def _keyguard_signal(self):
        policy = self.shell("dumpsys", "window", "policy")
        if self.hosted_api33:
            return _api33_keyguard_signal(policy)
        signals = re.findall(r"(?m)^\s*(mShowingLockscreen|mKeyguardShowing|showingAndNotOccluded)\s*[:=]\s*true\b", policy)
        if not signals:
            return None
        return signals[0] if len(signals) == 1 else "multiple"

    def _require_app(self, nodes):
        if nodes and (not self.require_owned_hierarchy or self.hierarchy_owner == "owned"):
            return
        owner = self.hierarchy_owner
        elements = self.elements()
        locked = any(node.get("resource-id") in {
            "com.android.systemui:id/keyguard_root_view", "com.android.systemui:id/keyguard_status_view",
        } for node in elements)
        signal = None if locked else self._keyguard_signal()
        locked = locked or signal not in {None, "monitor-unavailable"}
        raise DeviceUiUnavailable("device-locked" if locked else "app-not-visible",
                                  hierarchy_owner=owner, policy_signal=signal)

    def wait_for_owned_app(self, timeout=90):
        """Observe the production hierarchy before existing control navigation."""
        deadline = time.monotonic() + timeout
        while True:
            try:
                self._require_app(self.inspect())
                return
            except DeviceUiUnavailable as failure:
                remaining = deadline - time.monotonic()
                if failure.reason != "app-not-visible" or remaining <= 0:
                    raise
                time.sleep(min(1, remaining))

    def find(self, name, *, enabled=False):
        size = re.findall(r"(\d+)x(\d+)", self.shell("wm", "size"))
        if not size:
            raise RuntimeError("Cannot determine owned Android display dimensions")
        width, height = map(int, size[-1])
        self.navigation = ({"control": name, "forwardAttempts": 0, "backwardAttempts": 0,
                            "forwardProgress": 0, "backwardProgress": 0}
                           if name in APK_NAVIGATION_CONTROLS else {})
        if self.navigation and 0 < width <= 32768 and 0 < height <= 32768:
            self.navigation["displayBounds"] = [0, 0, width, height]
        deadline = time.monotonic() + 60
        while True:
            nodes = self.inspect()
            if self.navigation and self.scroll_bounds is not None:
                self.navigation["scrollBounds"] = self.scroll_bounds
            self._require_app(nodes)
            if name in nodes:
                node = nodes[name]
                if not enabled or node.get("enabled") == "true":
                    return node
                if time.monotonic() >= deadline:
                    raise RuntimeError("APK required control remains disabled: " + name)
                time.sleep(1)
                continue
            # Production controls may span several scrollable viewports.
            for direction in (1, -1):
                lane = 0
                stalled = 0
                wheel = False
                for _ in range(6):
                    self._require_app(nodes)
                    left, top, right, bottom = self.scroll_bounds or (0, 0, width, height)
                    right, bottom = min(right, width), min(bottom, height)
                    if right - left < 4 or bottom - top < 4:
                        raise RuntimeError("APK scroll viewport has invalid bounds")
                    span = bottom - top
                    near, far = top + span // 4, top + span * 3 // 4
                    first, last = (far, near) if direction == 1 else (near, far)
                    x = left + (right - left) * (2, 1, 3)[lane] // 4
                    before = {(key, tuple(_diagnostic_bounds(node.get("bounds", "")) or [])) for key, node in nodes.items()}
                    # WHY: API 37 sometimes delivered no viewport movement from
                    # any touch lane. Use Android's discrete scroll event once
                    # two touch gestures stall, within the same attempt budget.
                    if not wheel and stalled >= 2:
                        if self.pointer_scroll is None:
                            self.pointer_scroll = "scroll <x> <y>" in self.shell("input", "help")
                        wheel = self.pointer_scroll
                    if wheel:
                        y = top + span // 2
                        self.shell("input", "mouse", "scroll", str(x), str(y), "--axis", f"VSCROLL,{-6 * direction}")
                        gesture = [x, y, x, y]
                    else:
                        self.shell("input", "swipe", str(x), str(first), str(x), str(last), "250")
                        gesture = [x, first, x, last]
                    nodes = self.inspect()
                    after = {(key, tuple(_diagnostic_bounds(node.get("bounds", "")) or [])) for key, node in nodes.items()}
                    moved = before != after
                    # WHY: API 37 sometimes returned identical owned layouts
                    # after repeated center swipes. Try another lane within the
                    # observed viewport and keep checking the actual controls.
                    if not moved:
                        lane = (lane + 1) % 3
                        stalled += 1
                    else:
                        stalled = 0
                    if self.navigation:
                        prefix = "forward" if direction == 1 else "backward"
                        self.navigation[prefix + "Attempts"] = min(6, self.navigation[prefix + "Attempts"] + 1)
                        self.navigation[prefix + "Progress"] = min(6, self.navigation[prefix + "Progress"] + int(moved))
                        if max(gesture) <= 32768:
                            self.navigation["lastGesture"] = gesture
                        if self.scroll_bounds is not None:
                            self.navigation["scrollBounds"] = self.scroll_bounds
                    if name in nodes:
                        break
                if name in nodes:
                    break
            if name not in nodes:
                raise RuntimeError("APK required control is not reachable: " + name)

    def click(self, name, *, before_tap=None):
        size = re.findall(r"(\d+)x(\d+)", self.shell("wm", "size"))
        if not size:
            raise RuntimeError("Cannot determine owned Android display dimensions")
        width, height = map(int, size[-1])
        top, bottom = height // 8, height * 7 // 8
        for attempt in range(7):
            node = self.find(name, enabled=True)
            bounds = re.fullmatch(r"\[(\d+),(\d+)\]\[(\d+),(\d+)\]", node.get("bounds", ""))
            if bounds is None:
                raise RuntimeError("APK required control has invalid bounds: " + name)
            x1, y1, x2, y2 = map(int, bounds.groups())
            self.last_action = {"resourceId": APPLICATION_ID + ":id/" + name, "bounds": [x1, y1, x2, y2],
                                "viewport": [0, top, width, bottom], "scrollAttempts": attempt, "tapped": False}
            if 0 <= x1 < x2 <= width and top <= y1 < y2 <= bottom:
                if before_tap is not None:
                    before_tap()
                current = self.inspect()
                self._require_app(current)
                if (name not in current or current[name].get("bounds") != node.get("bounds")
                        or current[name].get("enabled") != "true"):
                    continue
                self.shell("input", "tap", str((x1 + x2) // 2), str((y1 + y2) // 2))
                self.last_action["tapped"] = True
                return
            if attempt == 6 or x2 <= x1 or y2 <= y1:
                raise RuntimeError("APK required control has no safe visible tap bounds: " + name)
            # Immutable older APKs can draw behind gesture/status bars. Move the
            # whole control into the central content area before any tap.
            first, last = (height * 3 // 4, height // 2) if y2 > bottom else (height // 4, height // 2)
            self._require_app(self.inspect())
            self.shell("input", "swipe", str(width // 2), str(first), str(width // 2), str(last), "250")

    def wait_state(self, expected, timeout=90, *, observe_only=False):
        deadline = time.monotonic() + timeout
        while True:
            try:
                if observe_only:
                    nodes = self.inspect()
                    self._require_app(nodes)
                    state = nodes.get("service_status", {}).get("text", "")
                else:
                    state = self.find("service_status").get("text", "")
            except DeviceUiUnavailable as failure:
                if failure.reason != "app-not-visible":
                    raise
                # WHY: an owned launch can precede its accessible controls.
                # Reinspect within this wait's bound without acting on unknown UI.
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise
                time.sleep(min(1, remaining))
                if time.monotonic() >= deadline:
                    raise
                continue
            if state == expected:
                return
            if state == "Failed" or time.monotonic() >= deadline:
                raise RuntimeError("APK did not reach expected service state: " + expected)
            time.sleep(1)


def _request(port: int, path: str, key: str | None = None) -> tuple[int, bytes]:
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
    try:
        connection.request("GET", path, headers={} if key is None else {"X-API-Key": key})
        response = connection.getresponse()
        body = response.read(1024 * 1024 + 1)
        if len(body) > 1024 * 1024:
            raise RuntimeError("APK REST response exceeds its inspection bound")
        return response.status, body
    finally:
        connection.close()


def require_android_network_settings(document: dict | None, overrides: dict) -> None:
    """Check independent Android defaults and any explicit choices in a stopped profile."""
    match document:
        case {"meta": {"apiVersion": "v1"}, "data": {
            "saved": {"network": dict() as saved}, "effective": {"network": dict() as effective},
        }}:
            network = overrides.get("network", {})
            if not isinstance(network, dict):
                raise RuntimeError("Invalid Android network settings overrides")
            for name in ANDROID_DISABLED_BY_DEFAULT:
                value = network.get(name, False)
                mode = "custom" if name in network else "default"
                leaf = saved.get(name)
                if (type(value) is not bool or not isinstance(leaf, dict) or leaf.get("mode") != mode
                        or leaf.get("value") is not value or effective.get(name) is not value):
                    raise RuntimeError(f"Android settings mismatch for network.{name}")
        case _:
            raise RuntimeError("Invalid Android settings envelope for network.autoSeedDiscovery and network.publicStun")


def require_fresh_seed_discovery_disabled(port: int, key: str) -> None:
    """Verify both network defaults before configuring a fresh Android profile."""
    status, raw = _request(port, "/api/v1/settings", key)
    try:
        document = json.loads(raw) if status == 200 else None
    except ValueError:
        document = None
    require_android_network_settings(document, {})


def _require_storage_defaults(port: int, key: str, *, shared_exchange: bool = False) -> None:
    """Verify fresh Android storage defaults through authenticated REST."""
    def read(path):
        status, raw = _request(port, path, key)
        document = json.loads(raw) if status == 200 else None
        if (not isinstance(document, dict) or not isinstance(document.get("meta"), dict)
                or document["meta"].get("apiVersion") != "v1"):
            raise RuntimeError("APK storage defaults did not return the authenticated REST envelope")
        return document

    settings = read("/api/v1/settings").get("data")
    effective = settings.get("effective") if isinstance(settings, dict) else None
    storage = effective.get("storage") if isinstance(effective, dict) else None
    roots = read("/api/v1/library/roots?limit=10")
    rows = roots.get("data")
    if (not isinstance(storage, dict) or not isinstance(rows, list) or len(rows) > 10
            or roots["meta"].get("hasMore") is not False or roots["meta"].get("nextCursor") is not None):
        raise RuntimeError("APK did not return complete fresh storage defaults")
    bases = (f"/storage/emulated/0/Android/data/{APPLICATION_ID}/files",
             f"/data/user/0/{APPLICATION_ID}/files", f"/data/data/{APPLICATION_ID}/files")
    if not any(storage.get("tempDirectory") == base + "/transfers" for base in bases):
        raise RuntimeError("APK fresh temporary storage is not app-managed")
    exchange_bases = ("/storage/emulated/0/Download/eMuleBB",) if shared_exchange else bases
    if not any(storage.get("incomingDirectory") == base + "/Incoming"
               and any(isinstance(row, dict) and row.get("path") == base + "/Shared" and row.get("managed") is False
                       for row in rows) for base in exchange_bases):
        raise RuntimeError("APK fresh incoming and shared folders differ from the selected storage mode")


def exercise(command, payload: dict, *, report_dir: Path, soak_seconds: int = 0,
             peer_payload: dict | None = None, rust_source: Path | None = None,
             adb: str | None = None, child: dict | None = None, qualify_file_links: bool = False,
             universal_api28: bool = False, expected_runtime_abi: str = "x86_64",
             exercise_apk36_recovery: bool = False, release_display: Callable[[], None] | None = None,
             upgrade_to: dict | None = None,
             upgrade_stage=None, upgrade_schemas: tuple[int, int] | None = None) -> dict:
    """Install and exercise the actual APK through its normal UI and loopback REST.

    The caller owns a fresh disposable guest. Long screen-off observation is an
    explicitly selected campaign, never an implicit nightly duration.
    """
    if type(soak_seconds) is not int or not 0 <= soak_seconds <= 7 * 86400:
        raise ValueError("APK observation must be bounded to at most seven days")
    if universal_api28 and (payload.get("minSdk") != 28 or payload.get("abis") != list(TV_DEVELOPMENT_ABIS)
                            or payload.get("debug") is not False or expected_runtime_abi not in TV_DEVELOPMENT_ABIS):
        raise ValueError("Universal APK exercise requires an admitted signed API 28 APK and its selected runtime ABI")
    if not universal_api28 and payload.get("minSdk") == 28:
        raise ValueError("API 28 APK exercise requires the explicit universal production contract")
    if upgrade_to is not None and (not universal_api28 or soak_seconds or exercise_apk36_recovery
                                   or peer_payload is None or rust_source is None or adb is None or child is None
                                   or upgrade_stage is None or upgrade_schemas is None):
        raise ValueError("Signed profile upgrade requires the disposable universal APK guest and an admitted peer")
    cases = []
    result = {"schema": "emulebb.android.apk-lifecycle/1", "status": "failed",
              "apkSha256": payload["apk"]["sha256"], "sourceRevision": payload["buildIdentity"]["sourceRevision"],
              "signerSha256": payload["signerSha256"], "runtimeExecution": "not-run",
              "deviceQualification": "emulator-only", "cases": cases,
              "localTransfer": "not-run", "fileLinks": "not-run", "physicalDevice": "not-run"}
    port = None
    installed = False
    setup_stage = "install"
    initial_launch_result = "unavailable"
    screen_substage = None
    post_failure_ui = None
    primary_ui_observation = None
    ui = ProductionUi(command, exercise_apk36_recovery=exercise_apk36_recovery)
    ui_path = ui.path
    inspect, find, click, wait_state = ui.inspect, ui.find, ui.click, ui.wait_state

    def shell(*args):
        return command(*PREFIX, "shell", *args)

    def diagnostic_shell(*args):
        return command(*PREFIX, "shell", *args, timeout=3)

    def assert_listener_stopped(quiet_seconds=2, *, fail_on_response=False):
        deadline = time.monotonic() + max(30, quiet_seconds + 5)
        quiet_since = None
        while True:
            try:
                _request(port, "/api/v1/app", key)
            except (OSError, http.client.HTTPException):
                if quiet_since is None:
                    quiet_since = time.monotonic()
                if time.monotonic() - quiet_since >= quiet_seconds:
                    return
            else:
                if fail_on_response:
                    raise RuntimeError("APK Stop left the REST listener running")
                quiet_since = None
            if time.monotonic() >= deadline:
                raise RuntimeError("APK Stop left the REST listener running")
            time.sleep(1)

    def reopen():
        return shell("am", "start", "-W", "-n", APPLICATION_ID + "/.MainActivity")

    def relaunch_initial_activity():
        # WHY: only an observation after relaunch can describe its resulting UI.
        ui.hierarchy_owner = None
        shell("am", "start", "-W", "-S", "-n", APPLICATION_ID + "/.MainActivity")

    def enable_focused_window():
        ui.focused_window_fallback = True

    def prepare_fresh_guest_ui(*, initial=False):
        nonlocal setup_stage
        # WHY: sys.boot_completed does not imply a visible unlocked display.
        # This owned fresh guest uses normal wake/insecure-keyguard dismissal;
        # secure credential challenges still fail the existing UI admission.
        if initial:
            setup_stage = "wake-display"
        shell("input", "keyevent", "KEYCODE_WAKEUP")
        if initial:
            setup_stage = "dismiss-keyguard"
        shell("wm", "dismiss-keyguard")

    def authenticated():
        from .android_emulator import _app_identity
        status, raw = _request(port, "/api/v1/app", key)
        if status != 200:
            raise RuntimeError("APK authenticated REST failed")
        _app_identity(json.loads(raw), payload["buildIdentity"])

    def passed(name):
        cases.append({"name": name, "status": "passed"})

    def require_coverage():
        nonlocal setup_stage
        setup_stage = "case-coverage"
        if len(cases) != len(required) or {case["name"] for case in cases} != required:
            raise RuntimeError("APK qualification case coverage differs from its trusted source contract")

    def file_link_intents():
        nonlocal setup_stage

        from .rust_local_ed2k import request_json
        from .rust_webui_live_proof import run_file_link_browser_proof
        from .rust_rest_contract import iter_downloads

        proof = {"schema": "emulebb.android.apk-file-links/1", "status": "failed", "cases": []}
        result["fileLinks"] = proof
        file_hash, link = FILE_LINK_BROWSER_HASH, FILE_LINK_BROWSER_LINK
        base = f"http://127.0.0.1:{port}"

        def case(name):
            proof["cases"].append({"name": name, "status": "passed"})

        def dispatch(value):
            # ADB shell reparses arguments; raw eD2K pipes must never become a
            # guest shell pipeline. No raw hierarchy or intent dump is retained.
            shell("am", "start", "-W", "-a", "android.intent.action.VIEW",
                  "-c", "android.intent.category.BROWSABLE", "-d", shlex.quote(value))

        def pending():
            if link not in find("pending_link").get("text", ""):
                raise RuntimeError("APK did not preserve the requested pending file link")

        def download_signature():
            # WHY: retained history is unbounded, while progress metadata can
            # change normally. Stream immutable identities instead of truncating
            # the collection or holding every job in memory.
            digest, count = hashlib.sha256(), 0
            for item in iter_downloads(lambda path: request_json(base, "GET", "/api/v1" + path, key)):
                file_hash = item.get("hash")
                if not isinstance(file_hash, str) or re.fullmatch(r"[0-9a-f]{32}", file_hash) is None:
                    raise RuntimeError("APK file-link proof received an invalid download identity")
                digest.update(json.dumps([item["id"], file_hash], separators=(",", ":")).encode() + b"\n")
                count += 1
            return count, digest.hexdigest()

        baseline = download_signature()
        setup_stage = "file-link-stop-request"
        click("stop_service")
        setup_stage = "file-link-stop-observe"
        wait_state("Stopped")
        assert_listener_stopped()
        setup_stage = "file-link-resolve-activity"
        resolved = shell("cmd", "package", "resolve-activity", "--brief", "-a", "android.intent.action.VIEW",
                         "-c", "android.intent.category.BROWSABLE", "-d", shlex.quote(link))
        if (not resolved.splitlines() or resolved.splitlines()[-1]
                not in {APPLICATION_ID + "/.MainActivity", APPLICATION_ID + "/" + APPLICATION_ID + ".MainActivity"}):
            raise RuntimeError("Android does not resolve eD2K file links to the production app")
        case("os-file-link-resolution")
        setup_stage = "file-link-cold-and-pending"
        shell("am", "force-stop", APPLICATION_ID)
        dispatch(link)
        pending()
        wait_state("Stopped")
        assert_listener_stopped()
        case("cold-file-link-without-autostart")
        reopen()
        pending()
        dispatch(link)
        pending()
        assert_listener_stopped()
        case("pending-and-repeated-intents-without-autostart")
        for invalid in ("ed2k://|file|Invalid.bin|1|invalid|/", "ed2k://|server|127.0.0.1|4661|/"):
            dispatch(invalid)
            if not find("pending_link_error").get("text", ""):
                raise RuntimeError("APK accepted a malformed or unsupported eD2K intent")
            if inspect().get("pending_link", {}).get("text"):
                raise RuntimeError("APK retained an invalid pending file link")
            assert_listener_stopped()
        case("malformed-and-nonfile-intents-rejected")
        setup_stage = "file-link-start-and-receive"
        dispatch(link)
        pending()
        click("start_service")
        wait_state("Running")
        authenticated()
        pending()
        dispatch(link)
        pending()
        if download_signature() != baseline:
            raise RuntimeError("APK intent reception silently changed the download jobs")
        case("start-and-repeated-intents-without-enqueue")
        setup_stage = "file-link-browser-resolve"
        browser = shell("cmd", "package", "resolve-activity", "--brief", "-a", "android.intent.action.VIEW",
                        "-c", "android.intent.category.BROWSABLE", "-d", base + "/")
        component = browser.splitlines()[-1] if browser.splitlines() else ""
        package = component.partition("/")[0]
        # WHY: resolve-activity can return the platform resolver when no default
        # browser is selected. Its resumed window is not browser-dispatch proof.
        if "/" not in component or package in {APPLICATION_ID, "android", "com.android.intentresolver"}:
            raise RuntimeError("APK file-link proof requires an installed guest default browser")
        setup_stage = "file-link-browser-dispatch"
        click("open_webui")
        deadline = time.monotonic() + 30
        while True:
            activities = shell("dumpsys", "activity", "activities")
            if re.search(r"(?:mResumedActivity|topResumedActivity)[^\n]*\b" + re.escape(package) + r"/", activities):
                break
            if time.monotonic() >= deadline:
                raise RuntimeError("APK did not dispatch the WebUI to the actual guest browser")
            time.sleep(1)
        setup_stage = "file-link-browser-return"
        reopen()
        if inspect().get("pending_link", {}).get("text") or download_signature() != baseline:
            raise RuntimeError("APK browser dispatch retained its pending link or enqueued it")
        case("native-browser-dispatch-without-enqueue")
        setup_stage = "file-link-webui-confirmation"
        proof["browser"] = run_file_link_browser_proof(base_url=base, api_key=key, link=link,
            file_hash=file_hash, size_bytes=1, report_path=report_dir / "apk-file-link-browser.json",
            identity=payload["buildIdentity"])
        browser_proof = proof["browser"]
        if browser_proof.get("status") != "passed":
            raise RuntimeError("APK file-link browser proof did not finish cleanly")
        if download_signature() != baseline:
            raise RuntimeError("APK file-link browser proof changed the transfer queue")
        authenticated()
        case("bundled-webui-confirmation")
        proof["status"] = "passed"

    recovery = {}
    try:
        command(*PREFIX, "install", "--no-streaming", payload["payloadPath"], timeout=120)
        installed = True
        setup_stage = "installed-identity"
        package_path = shell("pm", "path", APPLICATION_ID)
        paths = package_path.splitlines()
        if len(paths) != 1 or not paths[0].startswith("package:/data/app/"):
            raise RuntimeError("APK installation must produce exactly one base package")
        if shell("sha256sum", paths[0][8:]).split()[0] != payload["apk"]["sha256"]:
            raise RuntimeError("Installed APK bytes differ from qualified payload")
        package = shell("dumpsys", "package", APPLICATION_ID)
        codes = re.findall(r"\bversionCode=(\d+)\b", package)
        if len(codes) != 1 or int(codes[0]) != payload["versionCode"]:
            raise RuntimeError("Installed APK versionCode differs from qualified payload")
        result["versionCode"] = int(codes[0])
        if universal_api28:
            selected = re.findall(r"(?m)^\s*primaryCpuAbi=([^\s]+)\s*$", package)
            if selected != [expected_runtime_abi] or shell("getprop", "ro.product.cpu.abi") != expected_runtime_abi:
                raise RuntimeError("Installed APK and guest CPU do not match the selected runtime ABI")
            result["installedAbi"] = expected_runtime_abi
        passed("installed-apk-identity")
        setup_stage = "android-api"
        api = int(shell("getprop", "ro.build.version.sdk"))
        required = required_apk_cases(api, universal_api28=universal_api28)
        result["androidApiLevel"] = api
        older = api in OLDER_ANDROID_APIS
        if universal_api28:
            result["qualificationMode"] = "older-api-basic" if older else "modern-full"
            if older and (peer_payload is not None or qualify_file_links or soak_seconds):
                raise ValueError("Android APIs 28–30 basic qualification does not select transfer, file-link, or Doze cases")
            if not older and (peer_payload is None or not qualify_file_links):
                raise ValueError("Android APIs 31–37 universal qualification requires its full transfer and file-link cases")
        if api >= 30:
            setup_stage = "all-files-access"
            shell("appops", "set", APPLICATION_ID, "MANAGE_EXTERNAL_STORAGE", "allow")
        if api >= 33:
            setup_stage = "notification-permission"
            shell("pm", "grant", APPLICATION_ID, "android.permission.POST_NOTIFICATIONS")
        if api >= 37:
            setup_stage = "local-network-permission"
            shell("pm", "grant", APPLICATION_ID, "android.permission.ACCESS_LOCAL_NETWORK")
        setup_stage = "battery-exemption"
        shell("dumpsys", "deviceidle", "whitelist", "+" + APPLICATION_ID)
        prepare_fresh_guest_ui(initial=True)
        setup_stage = "launch-main"
        launch = reopen()
        statuses = re.findall(r"(?m)^Status:\s*(ok|timeout|error)\s*$", launch) if isinstance(launch, str) else []
        initial_launch_result = statuses[0] if len(statuses) == 1 else "unavailable"
        setup_stage = "wait-stopped"
        # These are the verified producer and boot inputs carried into the
        # isolated emulator container by Builder.
        channel = payload["buildIdentity"]["channel"]
        hosted_universal = (universal_api28 and expected_runtime_abi == "x86_64"
                            and payload.get("origin") == "github-actions"
                            and channel in {"nightly", "stable"})
        use_focused_window = api == 36 and hosted_universal
        ui.hosted_api33 = api == 33 and hosted_universal
        if exercise_apk36_recovery and (not use_focused_window or channel != "nightly"):
            raise RuntimeError("Recovery replay requires the hosted API 36 Nightly proof inputs")

        def wait_initial_state(expected):
            timeout = 3 if exercise_apk36_recovery and not ui.focused_window_fallback else 90
            return wait_state(expected, timeout=timeout)

        try:
            _wait_for_initial_controls(wait_initial_state, diagnostic_shell, relaunch_initial_activity,
                recovery, observed_hierarchy=lambda: ui.hierarchy_owner, hosted_api33=ui.hosted_api33,
                enable_focused_window=enable_focused_window if use_focused_window else None)
            if exercise_apk36_recovery and not ui.focused_window_used:
                raise RuntimeError("Recovery replay did not exercise the focused-window path")
        finally:
            if recovery.get("attempted"):
                if ui.focused_window_fallback:
                    recovery["focusedWindowFallbackUsed"] = ui.focused_window_used
                    recovery["focusedWindowFallback"] = {
                        "selection": ui.focused_window_selection,
                        "defaultDisplayFocus": _default_display_focus(diagnostic_shell),
                        **ui.focused_window_diagnostics,
                    }
                result["initialVisibilityRecovery"] = recovery
        setup_stage = "read-api-key"
        key = find("api_key", enabled=True).get("text", "")
        setup_stage = "validate-api-key"
        if len(key) < 32 or not all(33 <= ord(c) <= 126 for c in key):
            raise RuntimeError("APK UI must expose a valid generated API key")
        passed("fresh-setup")
        setup_stage = "rest-forward"
        forward = command(*PREFIX, "forward", "--no-rebind", "tcp:0", "tcp:20017")
        if re.fullmatch(r"[1-9][0-9]*", forward) is None or int(forward) > 65535:
            raise RuntimeError("APK REST forward must allocate a private local port")
        port = int(forward)
        setup_stage = "initial-start"
        if older:
            assert_listener_stopped(fail_on_response=True)
        click("start_service")
        setup_stage = "initial-wait-running"
        wait_state("Running")
        setup_stage = "initial-authentication"
        if _request(port, "/api/v1/app")[0] != 401:
            raise RuntimeError("APK REST must require authentication")
        authenticated()
        result["runtimeExecution"] = "executed"
        if universal_api28:
            result["runtimeAbi"] = expected_runtime_abi
        # The upgrade lane starts a pinned older APK here. Only its replacement
        # must resolve the candidate defaults against the retained overrides.
        if upgrade_to is None:
            setup_stage = "fresh-seed-discovery"
            require_fresh_seed_discovery_disabled(port, key)
        passed("authenticated-source-bound-readiness")
        if api < 30:
            setup_stage = "app-managed-storage"
            _require_storage_defaults(port, key)
            passed("app-managed-storage-defaults")
        setup_stage = "bundled-webui"
        status, body = _request(port, "/")
        if status != 200 or b"<html" not in body.lower():
            raise RuntimeError("APK must serve the bundled WebUI")
        passed("bundled-webui")
        if upgrade_to is not None:
            from .android_apk_upgrade import exercise_signed_upgrade

            def stop_upgrade_service():
                reopen()
                click("stop_service")
                wait_state("Stopped")
                assert_listener_stopped()

            def start_upgrade_service():
                reopen()
                wait_state("Stopped")
                click("start_service")
                wait_state("Running")

            setup_stage = "signed-upgrade"
            result["profileUpgrade"] = exercise_signed_upgrade(command, payload, upgrade_to, port=port,
                api_key=key, report_dir=report_dir, peer=peer_payload, adb=adb, child=child, rust_source=rust_source,
                start_service=start_upgrade_service, stop_service=stop_upgrade_service, set_stage=upgrade_stage,
                baseline_schema=upgrade_schemas[0], target_schema=upgrade_schemas[1])
            result["status"] = "passed"
            return result
        setup_stage = "graceful-stop"
        click("stop_service")
        wait_state("Stopped")
        assert_listener_stopped()
        passed("graceful-stop")

        if api >= 33:
            # Runtime notification denial exists only from Android 13 onward.
            setup_stage = "notification-denial"
            shell("pm", "revoke", APPLICATION_ID, "android.permission.POST_NOTIFICATIONS")
            # WHY: Status checks at boot do not prove that this disposable
            # guest still has an interactive display after permission changes.
            if hosted_universal:
                prepare_fresh_guest_ui()
                launch = reopen()
                _start_after_notification_revoke(ui, diagnostic_shell, launch, authenticated,
                                                 allow_focused_window=use_focused_window)
            else:
                reopen()
                click("start_service")
                wait_state("Running")
                authenticated()
            passed("notification-denied-service-start")
            setup_stage = "notification-restoration"
            shell("pm", "grant", APPLICATION_ID, "android.permission.POST_NOTIFICATIONS")
            reopen()
            click("stop_service")
            wait_state("Stopped")
            assert_listener_stopped()

        if api >= 30:
            setup_stage = "all-files-denial"
            shell("appops", "set", APPLICATION_ID, "MANAGE_EXTERNAL_STORAGE", "deny")
            reopen()
            click("start_service")
            assert_listener_stopped()
            shell("appops", "set", APPLICATION_ID, "MANAGE_EXTERNAL_STORAGE", "allow")
            reopen()
            click("start_service")
            wait_state("Running")
            authenticated()
            setup_stage = "all-files-revocation"
            shell("appops", "set", APPLICATION_ID, "MANAGE_EXTERNAL_STORAGE", "deny")
            reopen()
            assert_listener_stopped()
            passed("all-files-denial-and-runtime-revocation")
            setup_stage = "all-files-restoration-grant"
            shell("appops", "set", APPLICATION_ID, "MANAGE_EXTERNAL_STORAGE", "allow")
            setup_stage = "all-files-restoration-reopen"
            reopen()
            setup_stage = "all-files-restoration-start"
            click("start_service")
            setup_stage = "all-files-restoration-wait-running"
            wait_state("Running")
            setup_stage = "all-files-restoration-authentication"
            authenticated()

        if older:
            setup_stage = "restart"
            if api < 30:
                reopen()
                wait_state("Stopped")
                assert_listener_stopped(fail_on_response=True)
                click("start_service")
                wait_state("Running")
                authenticated()
                _require_storage_defaults(port, key)
            click("stop_service")
            wait_state("Stopped")
            assert_listener_stopped()
            passed("restart")
            require_coverage()
            result["status"] = "passed"
            return result

        if api >= 37:
            local_network = "android.permission.ACCESS_LOCAL_NETWORK"
            setup_stage = "local-network-revocation"
            shell("pm", "revoke", APPLICATION_ID, local_network)
            ui.hierarchy_owner = None
            reopen()
            assert_listener_stopped()
            _start_after_local_network_revoke(ui, local_network)
            assert_listener_stopped()
            setup_stage = "local-network-restoration"
            shell("pm", "grant", APPLICATION_ID, local_network)
            ui.hierarchy_owner = None
            reopen()
            click("start_service")
            wait_state("Running")
            authenticated()
            passed("android17-local-network-denial-and-revocation")

        # Each intentional stop must remain stopped after Main binds again.
        stops = [("explicit-stop", "ui")]
        if api >= 33:
            stops.append(("task-manager-stop", "task"))
        stops.append(("force-stop", "force"))
        for stage, stop in stops:
            setup_stage = stage
            reopen()
            wait_state("Running")
            authenticated()
            if stop == "ui":
                click("stop_service")
                wait_state("Stopped")
            elif stop == "task":
                shell("cmd", "activity", "stop-app", APPLICATION_ID)
            else:
                shell("am", "force-stop", APPLICATION_ID)
            assert_listener_stopped(quiet_seconds=5)
            reopen()
            wait_state("Stopped")
            assert_listener_stopped(quiet_seconds=30, fail_on_response=True)
            passed(stage + "-remains-stopped")
            click("start_service")
            wait_state("Running")
            authenticated()
        setup_stage = "restart"
        passed("restart")
        if peer_payload is not None:
            setup_stage = "local-transfer"
            from .android_apk_peer import transfer_proof
            if rust_source is None or adb is None or child is None:
                raise RuntimeError("APK transfer proof requires the owned native peer execution context")
            def restart_transfer_service():
                reopen()
                click("stop_service")
                wait_state("Stopped")
                assert_listener_stopped()
                click("start_service")
                wait_state("Running")
                authenticated()
            result["localTransfer"] = transfer_proof(command, peer_payload, apk_port=port, api_key=key,
                adb=adb, child=child, report_dir=report_dir, rust_source=rust_source,
                restart_service=restart_transfer_service)
            passed("local-transfer-and-delivery-collision")
            if result["localTransfer"].get("completedDeliverySurvivesRestart") is not True:
                raise RuntimeError("APK transfer did not prove completed delivery restart")
            passed("completed-delivery-survives-restart")
        if qualify_file_links:
            setup_stage = "file-link-intents"
            file_link_intents()
            passed("file-link-intents-and-webui-confirmation")
        # The foreground service must survive closing its visible shell.
        setup_stage = "screen-off-doze"
        screen_substage = "home"
        shell("input", "keyevent", "KEYCODE_HOME")
        screen_substage = "home-check"
        activities = shell("dumpsys", "activity", "activities")
        resumed = re.findall(r"(?m)^.*(?:topResumedActivity|mResumedActivity)[^\n]*\bu0\s+([^\s}]+)", activities)
        if not resumed or len(set(resumed)) != 1 or resumed[0].startswith(APPLICATION_ID + "/"):
            raise RuntimeError("APK activity did not leave the foreground after Home")
        screen_substage = "home-authentication"
        authenticated()
        screen_substage = "sleep"
        if release_display is not None:
            release_display()
        shell("input", "keyevent", "KEYCODE_SLEEP")
        screen_substage = "unplug"
        shell("dumpsys", "battery", "unplug")
        screen_substage = "force-idle"
        shell("dumpsys", "deviceidle", "force-idle")
        def assert_idle_screen_off():
            nonlocal screen_substage
            screen_substage = "check-idle"
            if shell("dumpsys", "deviceidle", "get", "deep") != "IDLE":
                raise RuntimeError("APK Doze proof did not retain actual deep idle")
            screen_substage = "check-power"
            if shell("sh", "-c", shlex.quote(POWER_WAKEFULNESS_SCRIPT)) != "sleep":
                raise RuntimeError("APK screen-off proof did not observe a sleeping device")

        assert_idle_screen_off()
        started = time.monotonic()
        dwell = max(MIN_SCREEN_OFF_DWELL_SECONDS, soak_seconds)
        samples = 0
        while True:
            assert_idle_screen_off()
            screen_substage = "sample-authentication"
            authenticated()
            samples += 1
            elapsed = time.monotonic() - started
            result["endurance"] = {"requestedSeconds": soak_seconds,
                                   "activityClosed": True,
                                   "minimumDwellSeconds": MIN_SCREEN_OFF_DWELL_SECONDS,
                                   "minimumSamples": MIN_SCREEN_OFF_SAMPLES,
                                   "observedSeconds": round(elapsed, 3), "samples": samples,
                                   "over24Hours": elapsed > 86400}
            (report_dir / "apk-progress.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
            if elapsed >= dwell and samples >= MIN_SCREEN_OFF_SAMPLES:
                break
            time.sleep(max(0, min(30, dwell - elapsed)))
        passed("screen-off-doze-observation")
        if peer_payload is not None and qualify_file_links:
            require_coverage()
        result["status"] = "passed"
        return result
    except Exception as error:
        if setup_stage is not None:
            result["failure"] = _lifecycle_failure(error, setup_stage,
                primary_ui_observation if primary_ui_observation is not None else ui.setup_observation)
            if setup_stage == "notification-denial" and isinstance(error, DeviceUiUnavailable):
                result["failure"]["notificationVisibility"] = _notification_visibility(
                    error, diagnostic_shell, hosted_api33=ui.hosted_api33)
            if setup_stage == "screen-off-doze" and screen_substage is not None:
                result["failure"]["substage"] = screen_substage
            if setup_stage == "wait-stopped":
                first_visibility = recovery.get("firstVisibility", {})
                ran = recovery.get("attempted") is True
                relaunch_completed = recovery.get("relaunchCompleted") is True
                visibility = {"ran": ran, "decision": "not-visibility-failure", "result": "not-run"}
                if first_visibility:
                    visibility.update(decision="visibility-not-qualified", firstVisibility=first_visibility)
                if ran:
                    visibility.update(decision="relaunch-owned-activity",
                                      result="controls-wait-failed" if relaunch_completed else "relaunch-failed")
                if relaunch_completed and ui.hierarchy_owner is not None:
                    visibility["postRelaunchHierarchyOwner"] = ui.hierarchy_owner
                if "focusedWindowFallback" in recovery:
                    visibility["focusedWindowFallback"] = recovery["focusedWindowFallback"]
                result["failure"]["visibilityRecovery"] = visibility
                if result["failure"]["code"] == "app-not-visible":
                    result["failure"]["initialLaunch"] = {"result": initial_launch_result, **{
                        key: first_visibility[key] for key in ("resumed", "window", "process", "keyguard")
                        if key in first_visibility}}
            if (setup_stage == "initial-wait-running"
                    and result["failure"].get("networkWait", {}).get("state") == "waiting"):
                result["failure"]["startupRoutes"] = _startup_routes(diagnostic_shell)
            if result["failure"]["code"] in {"control-unreachable", "control-disabled", "control-invalid-bounds",
                    "control-unsafe-bounds", "device-locked", "app-not-visible"}:
                try:
                    navigation = ui.failure_navigation()
                    if navigation:
                        result["failure"]["navigation"] = navigation
                except Exception:
                    pass
            if installed and ui.setup_observation.get("controls"):
                # Other lifecycle failures may already expose the real error.
                # Inspect only an existing app window; never launch or press
                # Start to diagnose it, and never replace the primary failure.
                try:
                    if ui.inspect():
                        post_failure_ui = _post_failure_ui(ui)
                except Exception:
                    pass
            if post_failure_ui is not None:
                result["failure"]["postFailureUi"] = post_failure_ui
        raise
    finally:
        active_failure = sys.exc_info()[0] is not None
        cleanup_errors = []
        # A force-stop is cleanup only, never evidence of graceful service Stop.
        actions = []
        if installed:
            actions.append(("force-stop", lambda: shell("am", "force-stop", APPLICATION_ID)))
        if port is not None:
            actions.append(("remove-forward", lambda: command(*PREFIX, "forward", "--remove", "tcp:" + str(port))))
        actions.extend([
            ("exit-doze", lambda: shell("dumpsys", "deviceidle", "unforce")),
            ("reset-battery", lambda: shell("dumpsys", "battery", "reset")),
            ("remove-ui-dump", lambda: shell("rm", "-f", ui_path)),
        ])
        for name, action in actions:
            try:
                action()
            except Exception as error:
                cleanup_errors.append({"action": name, "errorType": type(error).__name__})
        if cleanup_errors:
            result.update(status="failed", cleanupErrors=cleanup_errors)
        (report_dir / "apk-lifecycle.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
        if cleanup_errors and not active_failure:
            raise RuntimeError("APK lifecycle cleanup failed")
