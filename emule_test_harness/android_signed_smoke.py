"""Local-only signed APK smoke for Builder's fresh read-only emulator.

The hosted API 34 qualification remains responsible for transfer and migration
proof. This lane exercises actual package replacement and the bundled WebUI.
"""
from __future__ import annotations

import argparse
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
from tempfile import TemporaryDirectory
import time
from uuid import uuid4

from .android_adb_failure import AdbOperationFailure
from .android_apk_device import existing_adb_server_version
from .android_apk_lifecycle import (
    APPLICATION_ID, SETUP_SERVICE_PHASES, TV_DEVELOPMENT_ABIS, ProductionUi, _initial_visibility_facts,
    _diagnostic_read, _lifecycle_failure, _post_failure_ui, _request, _startup_routes, admit_payload,
    admit_upgrade_baseline, require_android_network_settings, require_fresh_seed_discovery_disabled, verified_apk,
)
from .android_apk_upgrade import BOOTSTRAP, PROFILE, capture_stopped_profile, require_upgrade_pair
from .android_emulator import _app_identity
from .paths import get_workspace_output_root
from .rust_local_ed2k import request_json, require_download_id
from .rust_rest_contract import settings_patch


PREFIX = ("-s", "emulator-5580")
ARM64 = "arm64-v8a"
QUEUE_SAMPLE = "AndroidUpgradeSample.bin"


def _admit_test_apk(manifest: Path, digest: str, source: str, signer: str) -> dict:
    """Keep a locally signed F-Droid copy outside all production and debug admission paths."""
    if (manifest.is_symlink() or not manifest.is_file() or not 0 < manifest.stat().st_size <= 65536
            or not re.fullmatch("[a-f0-9]{40}", source) or not re.fullmatch("[a-f0-9]{64}", signer)):
        raise ValueError("Select the bounded test receipt, source and disposable certificate")
    raw = manifest.read_bytes()
    if hashlib.sha256(raw).hexdigest() != digest:
        raise RuntimeError("F-Droid test receipt hash differs")
    value = json.loads(raw)
    identity, item = value["buildIdentity"], value["apk"]
    if (value.get("schema") != "emulebb.android.fdroid-test-apk/1" or value.get("publishable") is not False
            or value.get("status") != "passed" or value.get("debug") is not False
            or value.get("applicationId") != APPLICATION_ID or value.get("abis") != [ARM64]
            or value.get("minSdk") != 28 or value.get("targetSdk") != 37 or value.get("signerSha256") != signer
            or type(value.get("versionCode")) is not int or not 0 < value["versionCode"] <= 2_100_000_000
            or identity.get("channel") != "stable" or identity.get("sourceRevision") != source
            or not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", identity.get("version", ""))
            or not re.fullmatch("[a-f0-9]{64}", value.get("unsignedSha256", ""))
            or value["unsignedSha256"] == item.get("sha256") or item.get("path") != "arm64-test.apk"):
        raise RuntimeError("F-Droid smoke requires the exact local test-signed ARM64 release")
    path = manifest.parent / item["path"]
    verified_apk(path, item, ARM64)
    return {**value, "payloadPath": str(path)}


def _adb(adb: Path, port: int):
    """Issue commands only to the already-running Builder ADB server and emulator."""
    if (not adb.is_absolute() or not adb.is_file() or not 1024 <= port <= 65535 or port == 5037
            or os.environ.get("ANDROID_ADB_SERVER_PORT") != str(port) or os.environ.get("ADB_USB") != "0"):
        raise ValueError("The signed smoke requires Builder's private emulator server")
    version = subprocess.run([adb, "version"], check=True, capture_output=True, text=True, timeout=10)
    match = re.search(r"Android Debug Bridge version 1\.0\.(\d+)\b", version.stdout)
    if not match:
        raise RuntimeError("Unknown local ADB tool")

    def command(*args, timeout=20, check=True, binary=False):
        if args[:2] != PREFIX or existing_adb_server_version(port) != int(match[1]):
            raise RuntimeError("Owned emulator transport changed")
        result = subprocess.run([adb, "-P", str(port), *args], stdin=subprocess.DEVNULL,
                                capture_output=True, timeout=timeout)
        excessive = max(len(result.stdout), len(result.stderr)) > 1024 * 1024
        if excessive or check and result.returncode:
            raise AdbOperationFailure(args[2:], exit_code=result.returncode, stderr=result.stderr + result.stdout,
                                      output_bound=excessive, message="Owned emulator operation failed")
        if binary:
            return b"" if result.returncode else result.stdout
        return "" if result.returncode else result.stdout.decode("utf-8").strip()

    return command


def _offline(shell, api, *, install=False):
    """Reject non-loopback traffic from the entire disposable guest, including DNS."""
    for tool in ("iptables", "ip6tables"):
        # Keep API 34 as the silent-drop control. On other images avoid holding
        # framework callers in silent packet timeouts. No packet may leave.
        reason = "icmp-port-unreachable" if tool == "iptables" else "icmp6-port-unreachable"
        target = ("REJECT", "--reject-with", reason) if api != 34 else ("DROP",)
        rule = ("!", "-o", "lo", "-j", *target)
        if install:
            shell(tool, "-w", "5", "-I", "OUTPUT", "1", *rule)
        shell(tool, "-w", "5", "-C", "OUTPUT", *rule)
        if shell(tool, "-w", "5", "-S", "OUTPUT", "1").split() != ["-A", "OUTPUT", *rule]:
            raise RuntimeError("Guest egress denial is not the first output rule")


def _disable_portal_checks(shell):
    shell("settings", "put", "global", "captive_portal_mode", "0")
    if shell("settings", "get", "global", "captive_portal_mode") != "0":
        raise RuntimeError("Could not disable captive portal checks in the disposable guest")


def _prepare(command, shell, api, abi, evidence):
    if (shell("getprop", "ro.kernel.qemu") != "1" or shell("getprop", "ro.debuggable") != "1"
            or shell("getprop", "sys.boot_completed") != "1" or shell("getprop", "ro.build.version.sdk") != str(api)
            or shell("id", "-u") != "2000" or shell("am", "get-current-user") != "0"
            or shell("pm", "list", "packages", "-u", APPLICATION_ID)):
        raise RuntimeError("Select an empty, debuggable Android emulator owned by Builder")
    host = shell("getprop", "ro.product.cpu.abi")
    advertised = shell("getprop", "ro.product.cpu.abilist").split(",")
    bridge = shell("getprop", "ro.dalvik.vm.native.bridge")
    if host != "x86_64" or not all(re.fullmatch("[a-zA-Z0-9_-]{1,32}", item) for item in advertised):
        raise RuntimeError("Unknown emulator architecture")
    translated = host != abi
    evidence.update(guestAbi=host, advertisedAbis=advertised, nativeBridge=bool(bridge and bridge != "0"))
    if abi not in advertised or translated and not evidence["nativeBridge"]:
        raise RuntimeError("This guest cannot execute the selected ABI")
    evidence["executionMode"] = "translated" if translated else "native"
    if api == 30:
        # Android 11 can discard the guest's only Wi-Fi route after a failed
        # connectivity check. Never let the app use a public network to pass it.
        _disable_portal_checks(shell)
    command(*PREFIX, "root")
    command(*PREFIX, "wait-for-device", timeout=45)
    if shell("id", "-u") != "0":
        raise RuntimeError("Fresh emulator requires guest-level offline enforcement")
    _offline(shell, api, install=True)
    evidence["guestEgress"] = "non-loopback-ipv4-and-ipv6-blocked"
    shell("input", "keyevent", "KEYCODE_WAKEUP")
    shell("wm", "dismiss-keyguard")
    evidence["guestEgressTarget"] = "REJECT" if api != 34 else "DROP"


def _installed(shell, package, abi):
    paths = shell("pm", "path", APPLICATION_ID).splitlines()
    if len(paths) != 1 or not paths[0].startswith("package:/data/app/"):
        raise RuntimeError("Expected a single installed base APK")
    digest = shell("sha256sum", shlex.quote(paths[0][8:])).split()[0]
    details = shell("dumpsys", "package", APPLICATION_ID)
    uid = re.fullmatch(r"package:" + re.escape(APPLICATION_ID) + r" uid:([0-9]+)",
                       shell("pm", "list", "packages", "-U", APPLICATION_ID))
    if (not uid or not 10000 <= int(uid[1]) < 100000 or digest != package["apk"]["sha256"]
            or re.findall(r"\bversionCode=(\d+)\b", details) != [str(package["versionCode"])]
            or re.findall(r"(?m)^\s*versionName=(\S+)", details) != [package["buildIdentity"]["version"]]
            or re.findall(r"(?m)^\s*primaryCpuAbi=(\S+)", details) != [abi]):
        raise RuntimeError("Installed package bytes, identity or selected ABI differ")
    return {"installedAbi": abi, "apkSha256": digest, "uid": int(uid[1]), "versionCode": package["versionCode"],
            "buildIdentity": package["buildIdentity"]}


def _foreground(shell, uid):
    service = shell("dumpsys", "activity", "services", APPLICATION_ID + "/.DaemonService")
    pid = shell("pidof", APPLICATION_ID + ":daemon")
    if (not re.fullmatch(r"[1-9][0-9]*", pid) or not re.search(r"\bisForeground=true\b", service)
            or not re.search(r"(?m)^Uid:\s+" + str(uid) + r"\b", shell("cat", f"/proc/{pid}/status"))):
        raise RuntimeError("The signed daemon is not running as a foreground service under the package UID")
    return pid


def _webui(base, key, capture, expected_download=None):
    """Render only our disposable app's empty listing or the single stopped test job."""
    from playwright.sync_api import sync_playwright
    from .rust_webui_live_proof import browser_api_key_write_script

    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(headless=True, args=["--disable-background-networking"])
        try:
            page = browser.new_page(viewport={"width": 390, "height": 844}, device_scale_factor=3,
                                    is_mobile=True, has_touch=True, service_workers="block")
            page.route("**/*", lambda route: route.continue_() if route.request.url.startswith(base + "/")
                       else route.abort())
            for path, label in (("/searches", "Search"), ("/downloads", "Downloads")):
                page.goto(base + path)
                if path == "/searches":
                    page.evaluate(browser_api_key_write_script(key))
                    page.reload()
                nav = page.get_by_role("navigation", name="Phone views")
                nav.get_by_role("link", name=label, exact=True).wait_for(state="visible")
                if label == "Search":
                    page.get_by_role("heading", name="Search", exact=True).wait_for(state="visible")
                else:
                    table = page.get_by_role("table", name="Downloads", exact=True)
                    table.get_by_text(expected_download or "No downloads.", exact=True).wait_for(state="visible")
                    if expected_download and table.locator("tbody > tr").count() != 1:
                        raise RuntimeError("Only the retained sample should appear in this fresh guest")
                if (page.url != base + path or page.get_by_placeholder("X-API-Key").is_visible()
                        or key in page.locator("body").inner_text()
                        or page.locator("input[type=password]:visible").count()):
                    raise RuntimeError("Unexpected authentication or sensitive browser surface")
                if capture:
                    page.screenshot(path=str(capture / f"phone-{label.lower()}.png"), animations="disabled",
                                    caret="hide", full_page=False)
        finally:
            browser.close()


def _loader_status(shell, uid):
    """Only classify this guest app's library load. Discard all linker text."""
    if type(uid) is not int or not 10000 <= uid < 100000:
        return "unavailable"
    # A tail limit applies to the whole device before the UID filter. The
    # admitted guest app has a fresh UID and _diagnostic_read bounds output.
    messages = _diagnostic_read(shell, "logcat", "-b", "main", "-d", "--uid=" + str(uid),
                                "-s", "nativeloader:V", "linker:V", "ndk_translation:V")
    if not messages:
        return "unavailable"
    for line in reversed(messages.splitlines()):
        if "libemulebb_android.so" not in line:
            continue
        for phrase, category in (
            ("cannot locate symbol", "missing-symbol"),
            ("not accessible for the namespace", "namespace"),
            ("wrong ELF class", "elf-class"),
            ("is for EM_", "architecture"),
            ("not found", "missing-library"),
            ("dlopen failed", "load-failed"),
            (": ok", "loaded"),
        ):
            if phrase in line:
                return category
    return "unclassified"


def _bootstrap_progress(shell):
    """Check setup milestones in this disposable guest without reading any profile bytes."""
    progress = {}
    for name, kind, path in (("directory", "-d", PROFILE), ("settings", "-s", PROFILE + "/" + BOOTSTRAP)):
        result = _diagnostic_read(shell, "test", kind, shlex.quote(path), "&&", "echo", "present",
                                  "||", "echo", "absent")
        progress[name] = result if result in {"present", "absent"} else "unknown"
    return progress


def _failure(ui, phase, error, uid=None):
    """Reuse the production harness's closed classifications. Keep arbitrary UI and error text in memory."""
    failure = _lifecycle_failure(error, phase, {})
    if phase.startswith("transfer-") and failure.get("code") == "other":
        # Distinguish transport, fixture and admission failures without
        # recording arbitrary exception messages or private process data.
        failure["errorType"] = type(error).__name__
    if failure["code"] in {"device-locked", "app-not-visible"}:
        failure["visibility"] = _initial_visibility_facts(ui.shell)
    if phase.endswith("-credential") and uid is not None:
        failure["nativeLoader"] = _loader_status(ui.shell, uid)
        failure["setupProgress"] = _bootstrap_progress(ui.shell)
    if phase.endswith(("-credential", "-running", "-stop")):
        network = getattr(ui, "setup_observation", {}).get("networkWait", {})
        state = network.get("state")
        if state in {"waiting", "not-waiting", "unavailable"}:
            failure["networkWait"] = {"state": state}
            if network.get("phase") in SETUP_SERVICE_PHASES:
                failure["networkWait"]["phase"] = network["phase"]
            if state == "waiting":
                failure["startupRoutes"] = _startup_routes(ui.shell)
        try:
            if ui.inspect():
                failure["postFailureUi"] = _post_failure_ui(ui)
        except Exception:
            pass
    return failure


def _queue_witness(base, key, job_id):
    """Keep one stopped eD2K job across replacement without contacting a peer."""
    path = "/api/v1/downloads"
    file_hash = "00112233445566778899aabbccddeeff"
    if job_id is None:
        link = f"ed2k://|file|{QUEUE_SAMPLE}|1|{file_hash}|/"
        row = request_json(base, "POST", path, key,
                           {"source": {"type": "ed2k-link", "link": link}, "intent": "stopped"},
                           expected_status=201)
        job_id = require_download_id(row, expected_hash=file_hash)
    row = request_json(base, "GET", f"{path}/{job_id}", key)
    if (require_download_id(row, expected_hash=file_hash) != job_id or row.get("sizeBytes") != 1
            or row.get("intent") != "stopped" or row.get("state") != "stopped"):
        raise RuntimeError("Stopped download identity or state did not survive")
    return job_id


def _health_instance(port):
    """Distinguish a route replacement from an in-process daemon restart."""
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        connection.request("GET", "/healthz")
        response = connection.getresponse()
        instance = response.getheader("x-emulebb-instance")
        if response.status != 204 or not instance:
            raise RuntimeError("Missing the running REST instance")
        return instance
    finally:
        connection.close()


def _guest_addresses(shell):
    """Match the active address without recording an interface name or IP."""
    addresses = shell("ip", "-o", "-4", "address", "show")
    rows = re.findall(r"(?m)^\d+:\s+([^\s@]+)(?:@\S+)?\s+inet\s+([0-9.]+)/", addresses)
    networks = {}
    for name, address in rows:
        kind = "other"
        if re.fullmatch(r"wlan\d+", name):
            kind = "wifi"
        elif name.startswith(("rmnet", "ccmni")):
            kind = "cellular"
        elif re.fullmatch(r"eth\d+", name):
            kind = "ethernet"
        networks[address] = kind if address not in networks else "ambiguous"
    return {ip for ip, kind in networks.items() if kind == "wifi"}, networks


def _airplane_mode(shell, enabled):
    shell("cmd", "connectivity", "airplane-mode", "enable" if enabled else "disable")
    if shell("settings", "get", "global", "airplane_mode_on") != ("1" if enabled else "0"):
        raise RuntimeError("Could not switch the disposable guest radio")


def _switch_wifi(shell, api, connected):
    # Wi-Fi may stay suppressed if enabled during airplane mode. Cycle
    # both together while mobile data and off-guest traffic remain blocked.
    _airplane_mode(shell, not connected)
    if api == 37:
        shell("cmd", "wifi", "set-wifi-enabled", "enabled" if connected else "disabled")
    else:
        shell("svc", "wifi", "enable" if connected else "disable")


def _failed_wifi(shell):
    routes = _startup_routes(shell)
    setting = _diagnostic_read(shell, "settings", "get", "global", "wifi_on")
    routes["wifiSetting"] = setting if setting in {"0", "1", "2", "3"} else "unknown"
    status = _diagnostic_read(shell, "cmd", "wifi", "status") or ""
    routes["wifiEnabled"] = "Wifi is enabled" in status
    routes["wifiConnected"] = "Wifi is connected to " in status
    return routes


def _prepare_wifi(shell, api, evidence):
    """Establish the isolated AVD route before starting either version of the app."""
    _offline(shell, api)
    _disable_portal_checks(shell)
    shell("svc", "data", "disable")
    evidence["guestRadioPolicy"] = "outage"
    # An existing network may already have failed Android's Internet check.
    # Recreate it with probes off. Never lift either guest egress rule.
    for action in ("disable", "enable"):
        started = time.monotonic()
        _switch_wifi(shell, api, action == "enable")
        _offline(shell, api)
        stable_since = previous = None
        while True:
            wifi = _guest_addresses(shell)[0]
            now = time.monotonic()
            evidence["wifiSetup"] = {"action": action, "wifiAddress": bool(wifi),
                                     "elapsedMs": round((now - started) * 1000)}
            if now - started > 75:
                evidence["startupRoutes"] = _failed_wifi(shell)
                raise RuntimeError("Isolated guest Wi-Fi did not settle before installation")
            if bool(wifi) == (action == "enable"):
                if previous != wifi:
                    stable_since = now
                if now - stable_since >= 2:
                    break
            previous = wifi
            time.sleep(0.5)
        _offline(shell, api)


def _route_recovery(shell, api, uid, port, key, job_id, observation):
    """Drop and restore only the disposable AVD's simulated Wi-Fi under the egress deny rules."""
    _offline(shell, api)
    instance = _health_instance(port)
    pid = _foreground(shell, uid)
    base = f"http://127.0.0.1:{port}"
    job_id = _queue_witness(base, key, job_id)
    observation["samples"] = {}
    previous_address = None
    for phase in ("before", "offline", "restored"):
        connected = phase != "offline"
        observation["phase"] = phase
        _offline(shell, api)
        started = time.monotonic()
        if phase != "before":
            _switch_wifi(shell, api, connected)
        _offline(shell, api)
        stable_since = None
        while True:
            if _health_instance(port) != instance:
                raise RuntimeError("Route loss restarted the daemon")
            binding = request_json(base, "GET", "/api/v1/network", key)["binding"]
            selected = binding["activeConfiguredAddress"]
            state = binding["resolveResult"]
            # Cross-check the app's actual admitted address against the kernel
            # rather than treating acceptance of the svc request as a transition.
            wifi, networks = _guest_addresses(shell)
            now = time.monotonic()
            observation["samples"][phase] = {
                "elapsedMs": round((now - started) * 1000),
                "state": state if state in {"waiting", "default", "resolved"} else "other",
                "wifiAddress": bool(wifi), "bound": bool(selected), "boundToWifi": selected in wifi,
                "selectedNetwork": networks.get(selected, "absent" if selected else "none"),
                "previousAddress": bool(selected) and selected == previous_address,
            }
            ready = (state == "default" and selected in wifi if connected
                     else state == "waiting" and not wifi and selected == "")
            if ready:
                if stable_since is None:
                    stable_since = now
                # A callback alone can produce a momentary waiting state.
                if now - stable_since >= (1 if connected else 5):
                    break
            else:
                stable_since = None
            if now - started > 75:
                observation["startupRoutes"] = _failed_wifi(shell)
                raise RuntimeError("Android binding did not follow the Wi-Fi transition")
            time.sleep(0.5)
        _offline(shell, api)
        if _foreground(shell, uid) != pid:
            raise RuntimeError("The foreground process changed during network recovery")
        _queue_witness(base, key, job_id)
        if phase == "before":
            previous_address = selected
    observation.update(phase="complete", reusedAddress=selected == previous_address, sameProcess=True,
                       sameInstance=True, sameStoppedDownload=True)


def _partial_upgrade(command, args, ui, *, baseline, candidate, peer, port, key, uid, evidence):
    """Reuse the production transfer case on Builder's private, egress-blocked API 34 guest."""
    from .android_apk_device import AdbDevice, spawn_owned_peer
    from .android_apk_upgrade import exercise_signed_upgrade
    from .workspace_layout import resolve_selected_workspace_repo

    shell = ui.shell
    source = resolve_selected_workspace_repo(Path(__file__).resolve().parents[1], "emulebb-rust")
    version = existing_adb_server_version(args.server_port)

    def mark(phase):
        evidence["phase"] = "transfer-" + phase
        _offline(shell, args.expected_api)

    def launch(adb, child, executable, cwd, library_dir, report_dir):
        _offline(shell, args.expected_api)
        return spawn_owned_peer(args.adb, PREFIX[1], args.server_port, version,
                                executable, cwd, library_dir, report_dir)

    def start():
        if evidence["phase"] == "transfer-candidate-start":
            installed = _installed(shell, candidate, args.abi)
            if installed["uid"] != uid:
                raise RuntimeError("Signed replacement changed the UID")
            evidence["candidate"] = installed
        shell("am", "start", "-W", "-n", APPLICATION_ID + "/.MainActivity")
        ui.wait_state("Stopped")
        if ui.find("api_key", enabled=True).get("text", "") != key:
            raise RuntimeError("Signed replacement changed the bootstrap key")
        ui.click("start_service")
        ui.wait_state("Running")
        _foreground(shell, uid)
        if "candidate" in evidence:
            evidence["candidate"]["foregroundService"] = True

    def stop():
        _offline(shell, args.expected_api)
        ui.click("stop_service")
        ui.wait_state("Stopped")

    # The migration proof reads private bootstrap and SQLite copies. Keep
    # only the bounded, structured result after closing the guest session.
    with TemporaryDirectory(dir=args.report.parent) as scratch:
        proof = exercise_signed_upgrade(
            command, baseline, candidate, port=port, api_key=key, report_dir=Path(scratch),
            peer=peer, adb=str(args.adb), child={}, rust_source=source,
            start_service=start, stop_service=stop, set_stage=mark,
            baseline_schema=args.previous_schema, target_schema=args.current_schema,
            prefix=PREFIX, spawn_daemon=launch, stop_client=AdbDevice.stop_peer_client,
        )
    mark("complete")
    if not evidence.get("candidate", {}).get("foregroundService"):
        raise RuntimeError("Missing signed upgrade service evidence")
    evidence.update(profileUpgrade=proof, sameUid=True, sameBootstrapKey=True)
    evidence["candidate"].update(authenticated=True, gracefulStop=True)


def _partial_peer(args, output, candidate):
    """Allow an exact native package pair only on the matching offline transfer lane."""
    from .android_apk_peer import admit_peer

    selection = (args.partial_peer, args.partial_peer_sha256, args.previous_schema, args.current_schema)
    if all(value is None for value in selection):
        return None
    if (not all(selection) or args.fdroid or args.capture_webui or args.route_recovery
            or args.abi != "x86_64" or args.expected_api != 34 or args.baseline_abi != "matching"
            or not 0 < args.previous_schema <= args.current_schema
            or args.partial_peer.is_symlink()
            or args.partial_peer.resolve().parent != output / "packages/android-apk-peer"
            or not re.fullmatch("[a-f0-9]{32}", args.partial_peer.name)):
        raise ValueError("Signed transfer requires the exact local API 34 x86_64 pair")
    return admit_peer(args.partial_peer, manifest_sha256=args.partial_peer_sha256,
                      identity=candidate["buildIdentity"], expected_abi=args.abi)


def _exercise(command, args, candidate, baseline, evidence, *, peer=None):
    ui = ProductionUi(command, prefix=PREFIX)
    shell = ui.shell
    evidence["phase"] = "guest-isolation"
    _prepare(command, shell, args.expected_api, args.abi, evidence)
    if args.route_recovery or peer is not None:
        evidence["phase"] = "guest-wifi"
        _prepare_wifi(shell, args.expected_api, evidence)
    port = command(*PREFIX, "forward", "--no-rebind", "tcp:0", "tcp:20017")
    if not re.fullmatch("[1-9][0-9]*", port) or int(port) > 65535:
        raise RuntimeError("Expected a private guest REST forward")
    key, prior_state, uid, job_id = None, None, None, None
    nickname = "Upgrade " + uuid4().hex[:12]
    base = f"http://127.0.0.1:{port}"
    try:
        stages = []
        if baseline is not None:
            evidence["baselineSelection"] = args.baseline_abi
            if args.baseline_abi == "reselect":
                if evidence["executionMode"] != "translated":
                    raise RuntimeError("Reselecting the old package requires a translated target ABI")
                # Initialize the old package under its preferred ABI. Reinstall
                # those exact bytes with the requested ABI and prove 0.1.1 can
                # serve that same profile before admitting the newer APK.
                stages.append(("initial", baseline, evidence["guestAbi"]))
            first_abi = evidence["guestAbi"] if args.baseline_abi == "guest-default" else args.abi
            stages.append(("baseline", baseline, first_abi))
        stages.append(("candidate", candidate, args.abi))
        for stage, package, expected_abi in stages:
            evidence["phase"] = stage + "-install"
            _offline(shell, args.expected_api)
            flags = ("-r",) if uid is not None else ()
            if len(package["abis"]) > 1 and expected_abi != evidence["guestAbi"]:
                flags += ("--abi", expected_abi)
            result = command(*PREFIX, "install", "--no-streaming", *flags, package["payloadPath"], timeout=120)
            if result.splitlines()[-1:] != ["Success"]:
                raise RuntimeError("Android package manager rejected the signed APK")
            installed = evidence[stage] = _installed(shell, package, expected_abi)
            if uid is not None and installed["uid"] != uid:
                raise RuntimeError("Package replacement changed the Android UID")
            uid = installed["uid"]
            if args.expected_api >= 30:
                shell("appops", "set", APPLICATION_ID, "MANAGE_EXTERNAL_STORAGE", "allow")
            if args.expected_api >= 33:
                shell("pm", "grant", APPLICATION_ID, "android.permission.POST_NOTIFICATIONS")
            if args.expected_api >= 37:
                shell("pm", "grant", APPLICATION_ID, "android.permission.ACCESS_LOCAL_NETWORK")
            shell("dumpsys", "deviceidle", "whitelist", "+" + APPLICATION_ID)
            evidence["phase"] = stage + "-launcher"
            _offline(shell, args.expected_api)
            shell("am", "start", "-W", "-n", APPLICATION_ID + "/.MainActivity")
            ui.wait_state("Stopped")
            evidence["phase"] = stage + "-credential"
            generated = ui.find("api_key", enabled=True).get("text", "")
            if not re.fullmatch("[!-~]{32,}", generated):
                raise RuntimeError("APK UI must expose a valid generated API key")
            if key is not None and generated != key:
                raise RuntimeError("Generated bootstrap authentication changed during upgrade")
            key = generated
            evidence["phase"] = stage + "-start"
            ui.click("start_service")
            evidence["phase"] = stage + "-running"
            ui.wait_state("Running")
            evidence["phase"] = stage + "-foreground"
            _foreground(shell, uid)
            evidence["phase"] = stage + "-readiness"
            status, raw = _request(int(port), "/api/v1/app", key)
            if status != 200 or _request(int(port), "/api/v1/app")[0] != 401:
                raise RuntimeError("Expected the same authenticated daemon API")
            _app_identity(json.loads(raw), package["buildIdentity"])
            if baseline is None:
                evidence["phase"] = "candidate-fresh-seed-discovery"
                require_fresh_seed_discovery_disabled(int(port), key)
                evidence["phase"] = "candidate-readiness"
            status, html = _request(int(port), "/")
            if status != 200 or b"<html" not in html.lower():
                raise RuntimeError("Missing bundled WebUI")
            installed.update(foregroundService=True, authenticated=True, bundledWebui=True)
            if peer is not None:
                if stage != "baseline":
                    raise RuntimeError("Transfer can start only on the published installation")
                _partial_upgrade(command, args, ui, baseline=baseline, candidate=candidate, peer=peer,
                                 port=int(port), key=key, uid=uid, evidence=evidence)
                return
            if baseline is not None:
                evidence["phase"] = stage + "-settings"
                status, raw = _request(int(port), "/api/v1/settings", key)
                if status != 200:
                    raise RuntimeError("Settings did not load")
                settings = json.loads(raw)
                if prior_state is None:
                    patch = settings_patch(settings, set_values={"network": {"nickname": nickname}})
                    changed = request_json(base, "PATCH", "/api/v1/settings", key, patch)
                    if changed["application"]["failed"]:
                        raise RuntimeError("Baseline profile setting was rejected")
                elif settings["data"]["effective"]["network"]["nickname"] != nickname:
                    raise RuntimeError("The updated daemon did not use the persisted profile setting")
                if stage == "candidate":
                    require_android_network_settings(settings, prior_state[2])
                evidence["phase"] = stage + "-queue"
                if prior_state is not None and job_id is None:
                    raise RuntimeError("Missing baseline download")
                job_id = _queue_witness(base, key, job_id)
            if stage == "candidate":
                evidence["phase"] = stage + "-browser"
                _webui(base, key, args.report.parent if args.capture_webui else None,
                       QUEUE_SAMPLE if job_id is not None else None)
                installed.update(renderedWebui=True, capturedWebui=args.capture_webui)
                if args.route_recovery:
                    evidence["phase"] = "candidate-route-recovery"
                    installed["routeRecovery"] = {}
                    _route_recovery(shell, args.expected_api, uid, int(port), key, job_id, installed["routeRecovery"])
            evidence["phase"] = stage + "-stop"
            _offline(shell, args.expected_api)
            ui.click("stop_service")
            ui.wait_state("Stopped")
            installed["gracefulStop"] = True
            if baseline is not None:
                evidence["phase"] = stage + "-profile"
                with TemporaryDirectory(dir=args.report.parent) as scratch:
                    state = capture_stopped_profile(command, PREFIX, PROFILE, Path(scratch) / "profile")
                if not state[1] or state[2]["network"]["nickname"] != nickname:
                    raise RuntimeError("Stopped package did not persist the configured profile")
                installed["profileSchema"] = state[0]
                if prior_state is not None:
                    if prior_state[1:] != state[1:]:
                        raise RuntimeError("Profile UUID or persisted application settings changed")
                    if stage == "candidate":
                        evidence.update(sameUid=True, sameProfile=True, sameSettings=True, sameBootstrapKey=True,
                                        sameStoppedDownload=True)
                prior_state = state
    except Exception as error:
        evidence["failure"] = _failure(ui, evidence["phase"], error, uid)
        raise
    finally:
        try:
            command(*PREFIX, "forward", "--remove", f"tcp:{port}")
        except Exception as error:
            # A transport loss can fail the active step and then the removal.
            # Report both while keeping the original stage and failure primary.
            if "failure" not in evidence:
                evidence["phase"] = "remove-forward"
                raise
            evidence["forwardRemovalFailure"] = _lifecycle_failure(error, "remove-forward", {})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--adb", type=Path, required=True)
    parser.add_argument("--serial", choices=[PREFIX[1]], required=True)
    parser.add_argument("--server-port", type=int, required=True)
    parser.add_argument("--expected-api", type=int, choices=(28, 30, 34, 37), required=True)
    parser.add_argument("--abi", choices=TV_DEVELOPMENT_ABIS, required=True)
    parser.add_argument("--report", type=Path, required=True)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--manifest-sha256", required=True)
    parser.add_argument("--source-sha", required=True)
    parser.add_argument("--expected-cert-sha256", required=True)
    parser.add_argument("--baseline", type=Path)
    parser.add_argument("--baseline-source-sha")
    parser.add_argument("--baseline-manifest-sha256")
    parser.add_argument("--baseline-abi", choices=("matching", "guest-default", "reselect"), default="matching")
    parser.add_argument("--universal-api28", action="store_true")
    parser.add_argument("--fdroid", action="store_true")
    parser.add_argument("--capture-webui", action="store_true")
    parser.add_argument("--route-recovery", action="store_true")
    parser.add_argument("--partial-peer", type=Path)
    parser.add_argument("--partial-peer-sha256")
    parser.add_argument("--previous-schema", type=int)
    parser.add_argument("--current-schema", type=int)
    args = parser.parse_args()
    output = get_workspace_output_root().resolve()
    inputs = (args.baseline, args.baseline_manifest_sha256, args.baseline_source_sha)
    if (args.fdroid and (args.universal_api28 or any(inputs) or args.baseline_abi != "matching" or args.abi != ARM64)
            or not args.fdroid and not all(inputs) or args.baseline_abi == "reselect" and args.abi == "x86_64"
            or args.report.exists() or args.report.is_symlink() or args.report.parent.is_symlink()
            or not re.fullmatch("[a-f0-9]{64}", args.expected_cert_sha256)
            or not re.fullmatch("[a-f0-9]{64}", args.manifest_sha256)
            or args.report.parent.resolve().parent != output / "reports/android-signed-apk-smoke"
            or not re.fullmatch("[a-f0-9]{32}", args.report.parent.name)
            or any(path is not None and not path.resolve().is_relative_to(output)
                   for path in (args.manifest, args.baseline))):
        parser.error("Use Builder with an isolated output directory and exactly one signed test mode")
    scope = "github-universal-upgrade" if args.universal_api28 else "github-standalone-upgrade"
    evidence = {"schema": "emulebb.android.local-signed-smoke/1", "status": "failed", "phase": "admission",
                "publishable": False, "scope": "fdroid-test" if args.fdroid else scope,
                "requestedAbi": args.abi, "androidApiLevel": args.expected_api, "signerSha256": args.expected_cert_sha256,
                "manifestSha256": args.manifest_sha256}
    try:
        baseline = None
        if args.fdroid:
            candidate = _admit_test_apk(args.manifest, args.manifest_sha256, args.source_sha, args.expected_cert_sha256)
            evidence["unsignedSha256"] = candidate["unsignedSha256"]
        else:
            candidate = admit_payload(args.manifest.parent, args.manifest.name, source_sha=args.source_sha,
                manifest_sha256=args.manifest_sha256, expected_cert_sha256=args.expected_cert_sha256,
                universal_api28=True, standalone_abi=None if args.universal_api28 else args.abi)
            baseline = admit_upgrade_baseline(
                args.baseline.parent, args.baseline.name, source_sha=args.baseline_source_sha,
                manifest_sha256=args.baseline_manifest_sha256, expected_cert_sha256=args.expected_cert_sha256,
            )
            require_upgrade_pair(baseline, candidate)
            evidence["baselineManifestSha256"] = args.baseline_manifest_sha256
        peer = _partial_peer(args, output, candidate)
        if peer:
            evidence.update(scope=scope + "-partial", peerManifestSha256=args.partial_peer_sha256)
        _exercise(_adb(args.adb, args.server_port), args, candidate, baseline, evidence, peer=peer)
        evidence.update(status="passed", phase="complete")
    except Exception as error:
        if isinstance(error, AdbOperationFailure):
            evidence["adbFailure"] = error.safe_failure
        # Never retain raw browser, service, XML, settings or ADB diagnostics.
        raise RuntimeError("Local signed APK smoke failed at " + evidence["phase"]) from None
    finally:
        with args.report.open("x", encoding="utf-8") as stream:
            json.dump(evidence, stream, indent=2)
            stream.write("\n")
