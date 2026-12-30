"""Offline signed-emulator admission, package identity and continuity contracts."""
from __future__ import annotations

import hashlib
import json
from types import SimpleNamespace
import zipfile

import pytest

from emule_test_harness import android_signed_smoke as smoke


def test_private_adb_preserves_the_native_peer_invocation(tmp_path, monkeypatch):
    from emule_test_harness.android_emulator import _daemon_identity

    adb = tmp_path / "adb"
    adb.touch()
    home = "/data/local/tmp/emulebb-apk-peer-" + "a" * 32
    executable = home + "/emulebb-rust"
    digest = "c" * 64
    cmdline = executable.encode() + b"\0"
    responses = {
        ("shell", "readlink", "/proc/12/exe"): executable.encode() + b"\n",
        ("shell", "readlink", "/proc/12/cwd"): home.encode() + b"\n",
        ("shell", "sha256sum", "/proc/12/exe"): digest.encode() + b"  /proc/12/exe\n",
        ("shell", "cat", "/proc/12/stat"): b"12 (emulebb-rust) S " + b"1 " * 18 + b"42\n",
    }

    def run(argv, **options):
        if argv == [adb, "version"]:
            return SimpleNamespace(stdout="Android Debug Bridge version 1.0.41\n")
        assert argv[:5] == [adb, "-P", "54321", *smoke.PREFIX]
        arguments = tuple(argv[5:])
        raw = cmdline if arguments == ("exec-out", "cat", "/proc/12/cmdline") else responses[arguments]
        return SimpleNamespace(stdout=raw, stderr=b"", returncode=0)

    monkeypatch.setenv("ANDROID_ADB_SERVER_PORT", "54321")
    monkeypatch.setenv("ADB_USB", "0")
    monkeypatch.setattr(smoke, "existing_adb_server_version", lambda port: 41)
    monkeypatch.setattr(smoke, "subprocess", SimpleNamespace(run=run, DEVNULL=-3))
    command = smoke._adb(adb, 54321)

    def verify():
        return _daemon_identity(command, "12", executable, digest, home, prefix=smoke.PREFIX)

    assert verify() == ("12", "42")
    cmdline = cmdline + b"unexpected\0"
    with pytest.raises(RuntimeError, match="invocation differs"):
        verify()
    cmdline = b"x" * (1024 * 1024 + 1)
    with pytest.raises(smoke.AdbOperationFailure):
        verify()


def test_local_fdroid_copy_is_bound_to_its_own_signer_and_native_abi(tmp_path):
    apk = tmp_path / "arm64-test.apk"
    with zipfile.ZipFile(apk, "w") as archive:
        archive.writestr("lib/arm64-v8a/libemulebb_android.so", b"test fixture")
    item = {"path": apk.name, "sizeBytes": apk.stat().st_size, "sha256": hashlib.sha256(apk.read_bytes()).hexdigest()}
    value = {"schema": "emulebb.android.fdroid-test-apk/1", "publishable": False, "status": "passed",
             "applicationId": smoke.APPLICATION_ID, "abis": [smoke.ARM64], "signerSha256": "a" * 64,
             "debug": False, "minSdk": 28, "targetSdk": 37, "versionCode": 1002, "unsignedSha256": "f" * 64,
             "buildIdentity": {"version": "0.1.2", "channel": "stable", "sourceRevision": "c" * 40}, "apk": item}
    path = tmp_path / "manifest.json"

    def admit(**changes):
        raw = json.dumps({**value, **changes}).encode()
        path.write_bytes(raw)
        return smoke._admit_test_apk(path, hashlib.sha256(raw).hexdigest(), "c" * 40, "a" * 64)

    assert admit()["payloadPath"] == str(apk)
    for bad in ({"debug": True}, {"publishable": True}, {"abis": ["x86_64"]}, {"signerSha256": "f" * 64},
                {"schema": "emulebb.android.apk-package/2"}, {"unsignedSha256": item["sha256"]}):
        with pytest.raises(RuntimeError, match="F-Droid"):
            admit(**bad)
    apk.write_bytes(b"substitute")
    with pytest.raises(RuntimeError, match="changed"):
        admit()


@pytest.mark.parametrize("api", [28, 30, 34, 37])
def test_guest_requires_non_loopback_denial_for_both_protocols(api):
    seen = []

    def shell(tool, *args):
        reason = "icmp-port-unreachable" if tool == "iptables" else "icmp6-port-unreachable"
        target = "REJECT --reject-with " + reason if api != 34 else "DROP"
        rule = "! -o lo -j " + target
        seen.append((tool, args[2]))
        if "-S" in args:
            return "-A OUTPUT " + rule
        assert " ".join(args).endswith(rule)

    smoke._offline(shell, api, install=True)
    assert seen == [(tool, action) for tool in ("iptables", "ip6tables") for action in ("-I", "-C", "-S")]
    with pytest.raises(RuntimeError, match="first output rule"):
        smoke._offline(lambda *args: "-A OUTPUT -j ACCEPT", api)


def test_unavailable_native_bridge_rejects_arm_before_installing_anything():
    properties = {"ro.kernel.qemu": "1", "ro.debuggable": "1", "sys.boot_completed": "1",
                  "ro.build.version.sdk": "37", "ro.product.cpu.abi": "x86_64",
                  "ro.product.cpu.abilist": "x86_64,arm64-v8a", "ro.dalvik.vm.native.bridge": "0"}

    def shell(*args):
        if args[0] == "getprop":
            return properties[args[1]]
        return {"id": "2000", "am": "0", "pm": ""}[args[0]]

    evidence = {}
    with pytest.raises(RuntimeError, match="cannot execute"):
        smoke._prepare(lambda *args: pytest.fail("ADB state changed"), shell, 37, smoke.ARM64, evidence)
    assert evidence["guestAbi"] == "x86_64" and not evidence["nativeBridge"]


@pytest.mark.parametrize("api", [30, 34, 37])
def test_owned_guest_keeps_network_checks_offline(monkeypatch, api):
    root = False
    calls = []
    properties = {"ro.kernel.qemu": "1", "ro.debuggable": "1", "sys.boot_completed": "1",
                  "ro.build.version.sdk": str(api), "ro.product.cpu.abi": "x86_64",
                  "ro.product.cpu.abilist": "x86_64,arm64-v8a", "ro.dalvik.vm.native.bridge": "bridge"}

    def shell(*args):
        calls.append(args)
        if args[0] == "getprop":
            return properties[args[1]]
        if args[0] == "settings":
            assert api == 30 and not root and args[2:4] == ("global", "captive_portal_mode")
            return "0"
        return {"id": "0" if root else "2000", "am": "0", "pm": "", "input": "", "wm": ""}[args[0]]

    def command(*args, **kwargs):
        nonlocal root
        if args[-1] == "root":
            root = True

    monkeypatch.setattr(smoke, "_offline", lambda shell, version, **kw: calls.append(("isolate", version)))
    evidence = {}
    smoke._prepare(command, shell, api, smoke.ARM64, evidence)
    assert evidence["executionMode"] == "translated"
    assert ("isolate", api) in calls
    assert evidence["guestEgressTarget"] == ("REJECT" if api != 34 else "DROP")
    assert (("settings", "put", "global", "captive_portal_mode", "0") in calls) == (api == 30)


def test_loader_status_is_scoped_to_the_admitted_uid_and_discards_dynamic_text():
    def shell(*args):
        assert "--uid=12345" in args and "-t" not in args
        return ("libemulebb_android.so: dlopen failed: cannot locate symbol secret\n"
                "unrelated.so: ok")

    assert smoke._loader_status(shell, 12345) == "missing-symbol"
    assert smoke._loader_status(lambda *args: "arbitrary private text", 12345) == "unclassified"
    assert smoke._loader_status(lambda *args: "Z" * 65537, 12345) == "unavailable"
    assert smoke._loader_status(lambda *args: pytest.fail("unexpected read"), 0) == "unavailable"


@pytest.mark.parametrize("readable", [True, False])
def test_startup_failure_retains_only_closed_service_facts(readable):
    secret = "credential-do-not-retain"

    class UI:
        setup_observation = {"networkWait": {"state": "not-waiting", "phase": "Failed", "text": secret}}

        def inspect(self):
            if not readable:
                raise ValueError(secret)
            return {"api_key": {"text": secret}}

        def find(self, name):
            assert name == "service_status"
            return {"text": "Failed"}

        def elements(self):
            return [{"resource-id": smoke.APPLICATION_ID + ":id/service_status"},
                    {"package": smoke.APPLICATION_ID, "class": "android.widget.TextView",
                     "text": "Cannot load the packaged native daemon"},
                    {"text": secret}]

    error = RuntimeError("APK did not reach expected service state: Running")
    failure = smoke._failure(UI(), "baseline-running", error)
    assert failure["code"] == "expected-state-not-reached"
    assert failure["networkWait"] == {"state": "not-waiting", "phase": "Failed"}
    if readable:
        assert failure["postFailureUi"] == {"servicePhase": "Failed", "errorCategory": "native-library-unavailable"}
    else:
        assert "postFailureUi" not in failure
    failure2 = smoke._failure(UI(), "candidate-credential", RuntimeError("APK UI must expose a valid generated API key"))
    assert failure2["code"] == "invalid-generated-key"
    assert failure2.get("postFailureUi") == failure.get("postFailureUi")
    assert smoke._failure(UI(), "candidate-install", RuntimeError(secret)) == {
        "code": "other", "stage": "candidate-install"}
    assert secret not in json.dumps([failure, failure2])


def test_bootstrap_diagnostics_only_report_presence():
    def check(*args):
        assert args[0] == "test" and args[1] in {"-d", "-s"}
        return "present" if args[1] == "-d" else "do not retain this error"

    assert smoke._bootstrap_progress(check) == {"directory": "present", "settings": "unknown"}


def test_fresh_fdroid_checks_discovery_before_opening_the_webui(tmp_path, monkeypatch):
    events, evidence = [], {"guestAbi": "arm64-v8a"}
    args = SimpleNamespace(abi="arm64-v8a", expected_api=34, capture_webui=False, route_recovery=False,
                           report=tmp_path / "report.json")
    package = {"payloadPath": "sample.apk", "buildIdentity": {}, "abis": [args.abi]}
    key = "a" * 40
    ui = SimpleNamespace(shell=lambda *args: None, click=lambda name: None, wait_state=lambda state: None,
                         find=lambda *args, **kwargs: {"text": key})

    def command(*args, **kwargs):
        return "Success" if args[2] == "install" else "8011"

    def request(port, path, supplied=None):
        if path == "/":
            return 200, b"<html>"
        return (200, b"{}") if supplied == key else (401, b"")

    monkeypatch.setattr(smoke, "ProductionUi", lambda *args, **kwargs: ui)
    for name in ("_prepare", "_offline", "_foreground", "_app_identity"):
        monkeypatch.setattr(smoke, name, lambda *args: None)
    monkeypatch.setattr(smoke, "_installed", lambda *args: {"uid": 10000})
    monkeypatch.setattr(smoke, "_request", request)
    monkeypatch.setattr(smoke, "require_fresh_seed_discovery_disabled",
                        lambda port, credential: events.append(("discovery", port, credential == key)))
    monkeypatch.setattr(smoke, "_webui", lambda *args: events.append("webui"))
    smoke._exercise(command, args, package, None, evidence)
    assert events == [("discovery", 8011, True), "webui"]


@pytest.mark.parametrize("universal", [False, True])
@pytest.mark.parametrize("selection", ["matching", "guest-default", "reselect"])
@pytest.mark.parametrize("broken", [
    None, "uid", "credential", "uuid", "settings", "stun", "lost-forward", "combined", "job", "intent", "state", "size",
])
def test_upgrade_replaces_real_path_and_requires_continuity(tmp_path, monkeypatch, broken, selection, universal):
    installs, fixture, evidence = [], {}, {}
    key = "a" * 40
    args = SimpleNamespace(abi="arm64-v8a", expected_api=34, capture_webui=False, route_recovery=False,
                           baseline_abi=selection, report=tmp_path / "report.json")
    candidate_name = "new-universal.apk" if universal else "single.apk"
    candidate = {"payloadPath": candidate_name, "buildIdentity": {"version": "0.1.2"},
                 "abis": smoke.TV_DEVELOPMENT_ABIS if universal else [args.abi]}
    baseline = {"payloadPath": "universal.apk", "buildIdentity": {"version": "0.1.1"},
                "abis": smoke.TV_DEVELOPMENT_ABIS}

    def command(*arguments, **kwargs):
        assert arguments[:2] == smoke.PREFIX
        if arguments[2] == "forward":
            if arguments[3] == "--remove" and broken in {"lost-forward", "combined"}:
                raise RuntimeError("forward failed " + key)
            return "8011"
        assert arguments[2] == "install"
        installs.append(arguments[3:])
        return "Success"

    def request(port, path, supplied=None):
        if path == "/":
            return 200, b"<html>"
        if supplied is None:
            return 401, b""
        name = "reset" if broken == "settings" else fixture.get("nickname")
        data = {"effective": {"network": {"nickname": name}}}
        if len(installs) == (3 if selection == "reselect" else 2):
            data["saved"] = {"network": {
                "autoSeedDiscovery": {"mode": "default", "value": False},
                "publicStun": {"mode": "default", "value": False},
            }}
            data["effective"]["network"].update(autoSeedDiscovery=False, publicStun=broken == "stun")
        return 200, json.dumps({"data": data, "meta": {"apiVersion": "v1", "settingsRevision": "1"}}).encode()

    job = {"id": "17", "hash": "00112233445566778899aabbccddeeff", "sizeBytes": 1,
           "intent": "stopped", "state": "stopped"}
    queue_reads = []

    def api_call(base, method, path, supplied, body=None, **options):
        if method == "PATCH":
            fixture.update(body["set"]["network"])
            return {"application": {"failed": []}}
        assert supplied == key
        if method == "POST":
            assert len(installs) == 1 and path == "/api/v1/downloads" and options["expected_status"] == 201
            assert body["intent"] == "stopped" and job["hash"] in body["source"]["link"]
            return job
        assert method == "GET" and path == "/api/v1/downloads/17"
        queue_reads.append(len(installs))
        overrides = {"job": {"id": "18"}, "intent": {"intent": "started"}, "state": {"state": "paused"},
                     "size": {"sizeBytes": 2}}
        return {**job, **(overrides.get(broken, {}) if len(installs) == 2 else {})}

    def profile(*args):
        return 150, "other" if broken == "uuid" and len(installs) == 2 else "id", {"network": fixture}

    class UI:
        def __init__(self, *args, **kwargs):
            pass

        def find(self, *args, **kwargs):
            return {"text": key + ("x" if len(installs) == 2 and broken in {"credential", "combined"} else "")}

        def shell(self, *args, **kwargs):
            pass

        click = wait_state = shell

    def prepare(*args):
        evidence.update(executionMode="translated", guestAbi="x86_64")

    def installed(shell, package, abi):
        expected = "x86_64" if len(installs) == 1 and selection != "matching" else "arm64-v8a"
        assert abi == expected
        return {"uid": 10000 + (len(installs) if broken == "uid" else 0)}

    monkeypatch.setattr(smoke, "_prepare", prepare)
    for name in ("_offline", "_webui", "_app_identity", "_foreground"):
        monkeypatch.setattr(smoke, name, lambda *args: None)
    monkeypatch.setattr(smoke, "ProductionUi", UI)
    monkeypatch.setattr(smoke, "_request", request)
    monkeypatch.setattr(smoke, "require_fresh_seed_discovery_disabled",
                        lambda *args: pytest.fail("Signed upgrades use the previous profile"))
    monkeypatch.setattr(smoke, "request_json", api_call)
    monkeypatch.setattr(smoke, "capture_stopped_profile", profile)
    monkeypatch.setattr(smoke, "_installed", installed)
    if broken == "lost-forward":
        with pytest.raises(RuntimeError, match="forward failed"):
            smoke._exercise(command, args, candidate, baseline, evidence)
        assert evidence["phase"] == "remove-forward"
    elif broken:
        with pytest.raises(RuntimeError, match="UID|authentication|UUID|setting|download"):
            smoke._exercise(command, args, candidate, baseline, evidence)
        assert "sameProfile" not in evidence
        if broken == "combined":
            failed_stage = "baseline" if selection == "reselect" else "candidate"
            assert evidence["failure"]["stage"] == failed_stage + "-credential"
            assert evidence["forwardRemovalFailure"] == {"code": "other", "stage": "remove-forward"}
    else:
        smoke._exercise(command, args, candidate, baseline, evidence)
        abi_args = ("--abi", "arm64-v8a") if selection == "matching" else ()
        assert installs[0] == ("--no-streaming", *abi_args, "universal.apk")
        assert evidence["baselineSelection"] == selection
        if selection == "reselect":
            assert installs[1] == ("--no-streaming", "-r", "--abi", "arm64-v8a", "universal.apk")
            assert "initial" in evidence and evidence["baseline"]["gracefulStop"]
        candidate_args = ("--abi", "arm64-v8a") if universal else ()
        assert installs[-1] == ("--no-streaming", "-r", *candidate_args, candidate_name)
        assert evidence["sameUid"] and evidence["sameProfile"] and evidence["sameBootstrapKey"]
        assert evidence["sameSettings"] and evidence["candidate"]["renderedWebui"]
        assert evidence["sameStoppedDownload"]
        assert queue_reads == ([1, 2, 3] if selection == "reselect" else [1, 2])
    assert key not in json.dumps(evidence)


@pytest.mark.parametrize("broken", [None, "portal", "radio", "stale", "no-address", "filter"])
def test_guest_route_settles_before_either_package_is_installed(monkeypatch, broken):
    trace, evidence = [], {}
    address = "10.0.2.17"
    clock = 0
    action = None
    enabled_at = None

    def advance(seconds):
        nonlocal clock
        clock += seconds

    def shell(*args):
        nonlocal action, enabled_at
        trace.append(args)
        if args[:2] == ("settings", "get"):
            if args[-1] == "airplane_mode_on":
                return "1" if trace[-2][-1] == "enable" and broken != "radio" else "0"
            return "1" if broken == "portal" else "0"
        if args[:2] == ("svc", "wifi"):
            action = args[-1]
            if action == "enable":
                enabled_at = clock
        if args[0] == "ip":
            other = "3: rmnet0    inet 10.0.0.1/24 scope global rmnet0"
            if action == "disable" and broken != "stale" or broken == "no-address":
                return other
            # A short-lived offer must not admit the baseline.
            value = "10.0.2.19" if enabled_at is not None and clock - enabled_at < 1.5 else address
            return other + f"\n12: wlan0    inet {value}/24 scope global wlan0"
        return ""

    def check(target, api):
        assert target is shell and api == 34
        if broken == "filter" and action == "disable":
            raise RuntimeError("egress rule lost")
        trace.append(("isolated",))

    monkeypatch.setattr(smoke, "time", SimpleNamespace(monotonic=lambda: clock, sleep=advance))
    monkeypatch.setattr(smoke, "_offline", check)
    if broken:
        with pytest.raises(RuntimeError, match="portal|radio|settle|egress"):
            smoke._prepare_wifi(shell, 34, evidence)
        assert enabled_at is None or broken == "no-address"
    else:
        smoke._prepare_wifi(shell, 34, evidence)
        assert trace[0] == trace[-1] == ("isolated",)
        assert evidence["guestRadioPolicy"] == "outage"
        assert [op[-1] for op in trace if op[0] == "cmd"] == ["enable", "disable"]
        assert [op[1:] for op in trace if op[0] == "svc"] == [
            ("data", "disable"), ("wifi", "disable"), ("wifi", "enable")]
        assert evidence["wifiSetup"] == {"action": "enable", "wifiAddress": True, "elapsedMs": 3500}
        assert enabled_at == 2
    assert "10.0." not in json.dumps(evidence)


@pytest.mark.parametrize("broken", [None, "enable", "disable"])
@pytest.mark.parametrize("api", [28, 30, 34, 37])
def test_airplane_mode_covers_only_the_outage(broken, api):
    calls = []
    airplane = None

    def shell(*args):
        nonlocal airplane
        calls.append(args)
        if args[:3] == ("cmd", "connectivity", "airplane-mode"):
            airplane = args[3]
        if args == ("settings", "get", "global", "airplane_mode_on"):
            return "1" if (airplane == "enable") != (airplane == broken) else "0"
        if args[:3] == ("cmd", "wifi", "set-wifi-enabled"):
            assert args[3] == ("disabled" if airplane == "enable" else "enabled")
        if args[:2] == ("svc", "wifi"):
            assert args[2] == ("disable" if airplane == "enable" else "enable")
        return ""

    def cycle():
        smoke._switch_wifi(shell, api, False)
        smoke._switch_wifi(shell, api, True)

    if broken:
        with pytest.raises(RuntimeError, match="guest radio"):
            cycle()
        assert calls[-1][-1] == "airplane_mode_on"
    else:
        cycle()
        assert [call[-1] for call in calls if call[:2] == ("cmd", "connectivity")] == ["enable", "disable"]
        assert [call[-1] for call in calls if call[1] == "wifi"] == (
            ["disabled", "enabled"] if api == 37 else ["disable", "enable"])


def test_wifi_failure_limits_framework_and_radio_diagnostics(monkeypatch):
    monkeypatch.setattr(smoke, "_startup_routes", lambda _: {})
    result = smoke._failed_wifi(
        lambda *args: "Wifi is enabled\nWifi is connected to private" if args[0] == "cmd" else "private")
    assert result == {"wifiSetting": "unknown", "wifiEnabled": True, "wifiConnected": True}


def test_guest_uses_a_unique_wifi_address_for_route_proof():
    rows = ("1: lo    inet 127.0.0.1/8 scope host lo\n"
            "3: rmnet_data0@rmnet_ipa0    inet 10.0.0.1/24 scope global\n"
            "4: eth0    inet 10.0.0.2/24 scope global\n"
            "10: wlan0    inet 10.0.0.2/24 scope global\n"
            "12: wlan1@if5    inet 10.0.0.3/24 scope global")
    wifi, networks = smoke._guest_addresses(lambda *args: rows)
    assert wifi == {"10.0.0.3"}
    assert networks == {"127.0.0.1": "other", "10.0.0.1": "cellular", "10.0.0.2": "ambiguous", "10.0.0.3": "wifi"}


@pytest.mark.parametrize("case", ["offline", "api", "abi", "fdroid", "route", "capture", "bridge",
                                  "schema", "unowned", "no-hash", "unselected"])
def test_partial_upgrade_admits_one_separate_offline_guest(tmp_path, monkeypatch, case):
    from emule_test_harness import android_apk_peer

    path = tmp_path / "packages/android-apk-peer" / ("d" * 32)
    path.mkdir(parents=True)
    args = SimpleNamespace(
        partial_peer=path, partial_peer_sha256="b" * 64, previous_schema=150, current_schema=152,
        abi="x86_64", expected_api=34, baseline_abi="matching", route_recovery=False, fdroid=False, capture_webui=False,
    )
    identity = {"version": "0.1.2"}
    calls = []
    monkeypatch.setattr(android_apk_peer, "admit_peer", lambda *a, **kw: calls.append((a, kw)) or "ok")
    candidate = {"buildIdentity": identity}
    if case == "offline":
        assert smoke._partial_peer(args, tmp_path, candidate) == "ok"
        assert calls == [((path,), dict(manifest_sha256="b" * 64, identity=identity, expected_abi="x86_64"))]
        return
    if case == "unselected":
        args.partial_peer = args.partial_peer_sha256 = args.previous_schema = args.current_schema = None
        assert smoke._partial_peer(args, tmp_path, candidate) is None
    else:
        changes = {
            "api": {"expected_api": 37}, "abi": {"abi": "arm64-v8a"}, "fdroid": {"fdroid": True},
            "route": {"route_recovery": True}, "capture": {"capture_webui": True},
            "bridge": {"baseline_abi": "guest-default"}, "schema": {"current_schema": 149},
            "unowned": {"partial_peer": tmp_path}, "no-hash": {"partial_peer_sha256": None},
        }
        vars(args).update(changes[case])
        with pytest.raises(ValueError, match="exact local"):
            smoke._partial_peer(args, tmp_path, candidate)
    assert calls == []


def test_guest_replacement_checks_the_selected_device_and_installed_bytes():
    from emule_test_harness.android_apk_rollback import OwnedAndroidInstall

    calls = []

    def command(*args, **kw):
        calls.append(args)
        assert args[:2] == smoke.PREFIX
        if args[2] == "install":
            assert "-r" in args and args[-1] == "candidate.apk"
            return "Success"
        if args[3] == "pm":
            return "package:/data/app/guest/base.apk"
        assert args[3] == "sha256sum"
        return "a" * 64 + "  /data/app/guest/base.apk"

    with pytest.raises(ValueError, match="owned emulator"):
        OwnedAndroidInstall(command, ("-s", "device"))
    install = OwnedAndroidInstall(command, smoke.PREFIX)
    payload = {"payloadPath": "candidate.apk", "apk": {"sha256": "a" * 64}}
    install.install(payload, replace=True)
    assert len(calls) == 3
    payload["apk"]["sha256"] = "c" * 64
    with pytest.raises(RuntimeError, match="installed APK"):
        install.install(payload, replace=True)


@pytest.mark.parametrize("change", [None, "uid", "key", "unverified"])
def test_private_peer_and_replacement_keep_the_original_owner(tmp_path, monkeypatch, change):
    from emule_test_harness import android_apk_device, android_apk_upgrade, workspace_layout

    calls = []
    args = SimpleNamespace(expected_api=34, server_port=6012, abi="x86_64", report=tmp_path / "report",
                           previous_schema=150, current_schema=152, adb=tmp_path / "adb")
    ui = SimpleNamespace(shell=lambda *a: None, click=lambda item: calls.append(item),
                         wait_state=lambda state: None, find=lambda *a, **kw: {"text": "changed" if change == "key" else "k"})
    evidence = {}
    monkeypatch.setattr(workspace_layout, "resolve_selected_workspace_repo", lambda *a: tmp_path)
    monkeypatch.setattr(smoke, "existing_adb_server_version", lambda port: 41)
    monkeypatch.setattr(smoke, "_offline", lambda shell, api: calls.append("offline"))
    monkeypatch.setattr(smoke, "_foreground", lambda shell, uid: calls.append(uid))
    monkeypatch.setattr(smoke, "_installed", lambda *a: {"uid": 13 if change == "uid" else 12})
    monkeypatch.setattr(android_apk_device, "spawn_owned_peer", lambda *a: calls.append(a))

    def exercise(command, old, new, **kw):
        assert old == "published" and new == "selected"
        assert kw["prefix"] == smoke.PREFIX and kw["api_key"] == "k"
        assert kw["report_dir"].parent == tmp_path and kw["rust_source"] == tmp_path
        assert kw["baseline_schema"] == 150 and kw["target_schema"] == 152
        kw["spawn_daemon"]("ignore", {}, "exe", "cwd", "lib", "log")
        assert calls[-1][:4] == (args.adb, smoke.PREFIX[1], 6012, 41)
        kw["set_stage"]("candidate-start")
        if change != "unverified":
            kw["start_service"]()
            kw["stop_service"]()
        return {"status": "passed"}

    monkeypatch.setattr(android_apk_upgrade, "exercise_signed_upgrade", exercise)
    def run():
        smoke._partial_upgrade(None, args, ui, baseline="published", candidate="selected", peer={},
                               port=1256, key="k", uid=12, evidence=evidence)

    if change:
        with pytest.raises(RuntimeError, match="UID|bootstrap key|service evidence"):
            run()
        assert "profileUpgrade" not in evidence
    else:
        run()
        assert evidence["sameUid"] and evidence["sameBootstrapKey"]
        assert evidence["profileUpgrade"]["status"] == "passed"
        assert evidence["candidate"]["gracefulStop"] and 12 in calls
        assert "start_service" in calls and "stop_service" in calls and calls.count("offline") >= 4
    assert not list(tmp_path.iterdir())


@pytest.mark.parametrize("broken", [None, "stale", "no-change", "restart", "new-process", "lost-job", "filter"])
def test_only_continuous_service_and_matching_routes_prove_recovery(monkeypatch, broken):
    trace, observation = [], {}
    address = "10.0.2.17"
    key = "disposable-credential"
    clock = 0
    online = True

    def advance(seconds):
        nonlocal clock
        clock += seconds

    def shell(*args):
        nonlocal online
        trace.append(args)
        if args == ("settings", "get", "global", "airplane_mode_on"):
            return "1" if trace[-2][-1] == "enable" else "0"
        if args[:2] == ("svc", "wifi"):
            online = args[-1] == "enable"
        if args[0] == "ip":
            return f"12: wlan0    inet {address}/24 scope global wlan0" if online or broken == "no-change" else ""
        return ""

    def binding(base, method, path, supplied):
        assert supplied == key and method == "GET" and path == "/api/v1/network"
        ready = online or broken == "stale"
        return {"binding": {"resolveResult": "default" if ready else "waiting",
                            "activeConfiguredAddress": address if ready else ""}}

    def queue(base, supplied, job_id):
        assert supplied == key and job_id in (None, "job")
        if not online and broken == "lost-job":
            raise RuntimeError("missing download")
        return "job"

    def filter_check(target, api):
        assert target is shell and api == 34
        if broken == "filter" and not online:
            raise RuntimeError("egress filter removed")
        trace.append(("isolated",))

    monkeypatch.setattr(smoke, "time", SimpleNamespace(monotonic=lambda: clock, sleep=advance))
    monkeypatch.setattr(smoke, "_offline", filter_check)
    monkeypatch.setattr(smoke, "_queue_witness", queue)
    monkeypatch.setattr(smoke, "_foreground", lambda *_: "2" if not online and broken == "new-process" else "1")
    monkeypatch.setattr(smoke, "_health_instance", lambda _: "new" if not online and broken == "restart" else "old")
    monkeypatch.setattr(smoke, "request_json", binding)
    args = (shell, 34, 10100, 8123, key, None, observation)
    if broken:
        with pytest.raises(RuntimeError, match="binding|restarted|foreground|download|egress"):
            smoke._route_recovery(*args)
        assert observation["phase"] != "complete"
    else:
        smoke._route_recovery(*args)
        assert observation["phase"] == "complete"
        assert observation["samples"]["offline"]["elapsedMs"] >= 5000
        assert observation["samples"]["restored"]["boundToWifi"] and observation["reusedAddress"]
        assert trace[0] == ("isolated",) and trace[-1] == ("isolated",)
        assert [op[1:] for op in trace if op[0] == "svc"] == [("wifi", "disable"), ("wifi", "enable")]
    assert all(secret not in json.dumps(observation) for secret in [key, address])
