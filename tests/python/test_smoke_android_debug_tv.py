"""Debug TV smoke proves the real TV launcher and app-owned D-pad activation."""
import subprocess
from types import SimpleNamespace

import pytest

from emule_test_harness.script_modules import load_script_module


tv = load_script_module("smoke_android_debug_apk", "smoke-android-debug-apk.py")


@pytest.mark.parametrize(
    "fault", [None, "feature", "resolution", "resolve-exit", "launch", "launch-exit", "foreign-activity"],
)
def test_leanback_launch_dispatches_only_the_implicitly_resolved_component(fault):
    commands = []
    evidence = {}
    component = f"{tv.APPLICATION_ID}/.MainActivity"

    def adb(*args, check):
        assert not check
        commands.append(args)
        if "has-feature" in args:
            return SimpleNamespace(stdout="false" if fault == "feature" else "true", returncode=0)
        if "resolve-activity" in args:
            assert "-n" not in args and args[-2:] == ("-p", tv.APPLICATION_ID)
            assert tv.LEANBACK_CATEGORY in args
            stdout = "No activity found" if fault == "resolution" else f"priority=0\n{component}\n"
            return SimpleNamespace(stdout=stdout, returncode=int(fault == "resolve-exit"))
        assert args[-2:] == ("-n", component) and tv.LEANBACK_CATEGORY in args
        status = "timeout" if fault == "launch" else "ok"
        activity = "other.package/.Activity" if fault == "foreign-activity" else component
        return SimpleNamespace(stdout=f"Status: {status}\nActivity: {activity}\n",
                               returncode=int(fault == "launch-exit"))

    if fault:
        with pytest.raises(RuntimeError):
            tv.launch_leanback(adb, evidence)
    else:
        assert tv.launch_leanback(adb, evidence) == component

    dispatch = fault not in {"feature", "resolution", "resolve-exit"}
    assert sum("am" in command for command in commands) == dispatch
    assert evidence["leanbackFeatureAvailable"] is (fault != "feature")
    if fault != "feature":
        assert evidence["leanbackResolveExitCode"] == int(fault == "resolve-exit")
        assert evidence["leanbackResolvedMainActivity"] is (fault != "resolution")
    if dispatch:
        assert evidence["activityCommandExitCode"] == int(fault == "launch-exit")
        assert evidence["activityStatusOk"] is (fault != "launch")
        assert evidence["activityMatches"] is (fault != "foreign-activity")
        assert all(isinstance(value, (bool, int)) for value in evidence.values())


@pytest.mark.parametrize(("outcome", "attempts"), [
    ("one-missing", 2), ("always-missing", 3), ("permission", 1), ("malformed", 1),
])
def test_debug_ui_adapter_uses_the_bounded_missing_hierarchy_retry(monkeypatch, outcome, attempts):
    commands = []
    reads = 0
    monkeypatch.setattr(tv.time, "sleep", lambda _seconds: None)

    def adb(*command):
        nonlocal reads
        commands.append(command)
        if command[:2] != ("shell", "cat"):
            return SimpleNamespace(stdout="")
        reads += 1
        if outcome == "always-missing" or (outcome == "one-missing" and reads == 1):
            stderr = "cat: private-debug-path: No such file or directory"
        elif outcome == "permission":
            stderr = "cat: private-debug-path: Permission denied"
        else:
            hierarchy = "<hierarchy>" if outcome == "malformed" else (
                f'<hierarchy><node package="{tv.APPLICATION_ID}" /></hierarchy>'
            )
            return SimpleNamespace(stdout=hierarchy)
        raise subprocess.CalledProcessError(1, command, output="private-debug-data", stderr=stderr)

    ui = tv.ProductionUi(lambda *command: tv._ui_command(adb, *command), prefix=())
    if outcome == "one-missing":
        assert ui.elements()[0]["package"] == tv.APPLICATION_ID
        assert ui.hierarchy_owner == "owned"
    elif outcome == "malformed":
        with pytest.raises(RuntimeError, match="dump is malformed"):
            ui.elements()
    else:
        with pytest.raises(tv.AdbOperationFailure) as error:
            ui.elements()
        reason = "permission-denied" if outcome == "permission" else "missing-file"
        assert error.value.safe_failure == {"operation": "shell-cat", "reason": reason, "exitCode": 1}
        assert "private-debug" not in str(error.value)

    assert reads == attempts
    assert commands == [
        ("shell", "rm", "-f", ui.path),
        ("shell", "uiautomator", "dump", ui.path),
        ("shell", "cat", ui.path),
    ] * attempts


@pytest.mark.parametrize(("owner", "present", "phase", "component"), [
    ("owned", True, "Failed", ".MainActivity"),
    ("mixed", True, "private-status", ".MainActivity"),
    ("other", False, None, ".OtherActivity"),
    (None, None, None, None),
])
def test_failed_initial_tv_wait_records_only_closed_status_facts(monkeypatch, owner, present, phase, component):
    def wait_state(selected_ui, expected):
        assert selected_ui is ui and expected == "Stopped"
        raise RuntimeError("APK did not reach expected service state: Stopped")

    ui = SimpleNamespace(hierarchy_owner=owner, setup_observation={
        "controls": {"service_status": {"present": present}, "api_key": {"text": "private-key"}},
        "networkWait": {"phase": phase}, "servicePhase": "private-text",
    })
    monkeypatch.setattr(tv, "ProductionUi", lambda *args, **kwargs: ui)
    monkeypatch.setattr(tv, "_wait_tv_state", wait_state)

    def adb(*args, timeout):
        assert args[:1] == ("shell",) and timeout == 3
        stdout = ""
        if args == ("shell", "dumpsys", "activity", "activities") and component:
            stdout = f"topResumedActivity=ActivityRecord{{a u0 {tv.APPLICATION_ID}/{component} t1}}"
        return SimpleNamespace(stdout=stdout)

    evidence = {}
    with pytest.raises(RuntimeError, match="expected service state: Stopped"):
        tv.smoke_expanded_daemon(adb, {}, tv_dpad=True, startup_evidence=evidence)
    assert evidence == {"tvInitialStatus": {
        "hierarchyOwner": owner or "unavailable",
        "resumedActivity": {".MainActivity": "owned", ".OtherActivity": "other", None: "unavailable"}[component],
        "serviceStatusVisible": present,
        "servicePhase": phase if phase == "Failed" else "unavailable",
    }}


@pytest.mark.parametrize("phase", ["Stopped", "Running"])
def test_tv_wait_reveals_a_clipped_status_using_only_owned_dpad_up(monkeypatch, phase):
    package = tv.APPLICATION_ID
    lower = f'<node package="{package}" resource-id="{package}:id/save_settings" focused="true" />'
    status = f'<node package="{package}" resource-id="{package}:id/service_status" text="{phase}" />'
    other = '<node package="other.package" />'
    # A mixed window displaying the expected text cannot qualify or get input.
    snapshots = iter((other + status, lower, status))
    inspected = []
    commands = []
    ui = tv.ProductionUi(lambda *command: commands.append(command), prefix=())

    def hierarchy():
        snapshot = next(snapshots)
        inspected.append(snapshot)
        return f'<hierarchy><node package="{package}" class="android.widget.ScrollView" scrollable="true">{snapshot}</node></hierarchy>'

    monkeypatch.setattr(ui, "_hierarchy", hierarchy)
    monkeypatch.setattr(tv.time, "sleep", lambda _seconds: None)
    tv._wait_tv_state(ui, phase)
    assert inspected == [other + status, lower, status]
    assert commands == [("shell", "input", "dpad", "keyevent", "KEYCODE_DPAD_UP")]


def test_tv_wait_bounds_navigation_when_status_remains_clipped(monkeypatch):
    package = tv.APPLICATION_ID
    commands = []
    ui = tv.ProductionUi(lambda *command: commands.append(command), prefix=())
    monkeypatch.setattr(ui, "_hierarchy", lambda: (
        f'<hierarchy><node package="{package}" resource-id="{package}:id/save_settings" /></hierarchy>'
    ))
    ticks = iter(range(22))
    monkeypatch.setattr(tv.time, "monotonic", lambda: next(ticks))
    monkeypatch.setattr(tv.time, "sleep", lambda _seconds: None)
    with pytest.raises(RuntimeError, match="expected service state: Stopped"):
        tv._wait_tv_state(ui, "Stopped", timeout=20)
    assert commands == [("shell", "input", "dpad", "keyevent", "KEYCODE_DPAD_UP")] * 12


@pytest.mark.parametrize("fault", [None, "foreign-window", "ambiguous-focus", "disabled"])
def test_dpad_center_requires_an_enabled_owned_focused_control(monkeypatch, fault):
    commands = []
    target = f"{tv.APPLICATION_ID}:id/start_service"

    def elements():
        control = {"resource-id": target, "focused": "true", "enabled": "true", "clickable": "true"}
        if fault == "ambiguous-focus":
            return [control, dict(control)]
        if fault == "disabled":
            control["enabled"] = "false"
        if fault is None and not commands:
            return [{"resource-id": f"{tv.APPLICATION_ID}:id/save_settings", "focused": "true"}]
        return [control]

    monkeypatch.setattr(tv.time, "sleep", lambda _seconds: None)
    ui = SimpleNamespace(elements=elements, hierarchy_owner="mixed" if fault == "foreign-window" else "owned",
                         shell=lambda *args: commands.append(args))
    if fault:
        with pytest.raises(RuntimeError):
            tv.dpad_activate(ui, "start_service")
        assert not commands
    else:
        tv.dpad_activate(ui, "start_service")
        assert commands == [
            ("input", "dpad", "keyevent", "KEYCODE_DPAD_UP"),
            ("input", "dpad", "keyevent", "KEYCODE_DPAD_CENTER"),
        ]


@pytest.mark.parametrize(("status", "activity", "passed"), [
    ("ok", ".MainActivity", True), ("ok", None, True), ("timeout", None, False),
    ("ok", ".OtherActivity", False),
])
def test_debug_phone_launch_classifies_activity_result(status, activity, passed):
    output = f"Status: {status}\n"
    if activity:
        output += f"Activity: {tv.APPLICATION_ID}/{activity}\n"
    evidence = {}

    def adb(*args, check):
        assert not check and args[-2:] == ("-n", f"{tv.APPLICATION_ID}/.MainActivity")
        return SimpleNamespace(stdout=output, returncode=0)

    if passed:
        tv.launch_main(adb, evidence)
    else:
        with pytest.raises(RuntimeError):
            tv.launch_main(adb, evidence)
    assert evidence["activityReported"] is bool(activity)
    assert evidence["activityStatusOk"] is (status == "ok")


def test_debug_profile_diagnostics_use_quoted_shell_builtins():
    commands = []

    def adb(*args, check):
        assert not check
        commands.append(args)
        return SimpleNamespace(stdout="123 456", returncode=0 if args[-1] != "'test -s files/profile/emulebb-rust-settings.toml'" else 1)

    evidence = {}
    tv._startup_diagnostics(adb, evidence)
    assert commands[3] == ("shell", "run-as", tv.APPLICATION_ID, "sh", "-c",
                           "'test -s files/profile/emulebb-rust-settings.toml'")
    assert evidence == {"runAsShellExitCode": 0, "profileDirectoryExitCode": 0,
                        "profileSettingsExistsExitCode": 0, "profileSettingsNonemptyExitCode": 1,
                        "applicationProcessPresent": True}


@pytest.mark.parametrize("storage_choice", [False, True])
@pytest.mark.parametrize("fresh_profile", [True, False])
def test_tv_readiness_checks_app_managed_storage_and_proves_shutdown(monkeypatch, storage_choice, fresh_profile):
    key = "a" * 64
    identity = {"version": "synthetic"}
    events = []
    ui = SimpleNamespace(find=lambda *args, **kwargs: pytest.fail("TV must not read the masked UI field"),
                         shell=lambda *args: events.append(args), path="/owned-ui.xml",
                         inspect=lambda: {"use_app_storage": {}} if storage_choice else {})

    def adb(*args):
        if args[:2] == ("exec-out", "run-as"):
            assert args[-1] == tv.PROFILE_SETTINGS
            return SimpleNamespace(stdout=f'[rest]\napi_key = "{key}"\n')
        events.append(args)
        return SimpleNamespace(stdout="49152")

    def request(port, path, credential=None):
        assert port == 49152
        if ("activate", "stop_service") in events:
            raise ConnectionError("Stopped")
        if path == "/":
            return 200, b"<html>"
        assert path == "/api/v1/app"
        return (200, b"{}") if credential == key else (401, b"")

    monkeypatch.setattr(tv, "ProductionUi", lambda *a, **k: ui)
    monkeypatch.setattr(tv, "_wait_tv_state", lambda selected, phase: events.append((phase, selected is ui)))
    monkeypatch.setattr(tv, "dpad_activate", lambda selected, control: events.append(("activate", control)))
    monkeypatch.setattr(tv, "_request", request)
    monkeypatch.setattr(tv, "_app_identity", lambda _document, expected: events.append(("identity", expected)))
    monkeypatch.setattr(tv, "require_fresh_seed_discovery_disabled", lambda port, credential: events.append(
        ("discovery", port, credential == key)))
    monkeypatch.setattr(tv, "_require_storage_defaults", lambda port, credential: events.append(
        ("app-managed", port, credential == key)))
    evidence = {}
    tv.smoke_expanded_daemon(adb, identity, tv_dpad=True, startup_evidence=evidence, fresh_profile=fresh_profile)
    assert evidence.get("appStorageSelected", False) is storage_choice
    assert events == [
        ("Stopped", True), ("forward", "--no-rebind", "tcp:0", "tcp:20017"),
        *([("activate", "use_app_storage")] if storage_choice else []),
        ("activate", "start_service"), ("Running", True), ("identity", identity),
        *([("discovery", 49152, True)] if fresh_profile else []),
        ("app-managed", 49152, True), ("activate", "stop_service"), ("Stopped", True),
        ("forward", "--remove", "tcp:49152"), ("rm", "-f", "/owned-ui.xml"),
    ]


@pytest.mark.parametrize("abi", ["arm64-v8a", "armeabi-v7a"])
@pytest.mark.parametrize("wrong_abi", [False, True])
def test_translated_debug_smoke_forces_and_proves_one_arm_slice(monkeypatch, tmp_path, abi, wrong_abi):
    properties = {"ro.kernel.qemu": "1", "sys.boot_completed": "1", "ro.build.version.sdk": "30",
                  "ro.product.cpu.abi": "x86_64", "ro.debuggable": "1",
                  "ro.product.cpu.abilist": "x86_64,x86,arm64-v8a,armeabi-v7a",
                  "ro.dalvik.vm.native.bridge": "libndk_translation.so"}
    commands = []
    reports = []
    lifecycle = []
    payload = str(tmp_path / "universal.apk")

    def run(command, **kwargs):
        if command[1:] == ["version"]:
            return SimpleNamespace(stdout="Android Debug Bridge version 1.0.41")
        args = tuple(command[5:])
        commands.append(args)
        output = ""
        if args[:2] == ("shell", "getprop"):
            output = properties[args[2]]
        elif args == ("shell", "id", "-u"):
            output = "2000"
        elif args == ("shell", "am", "get-current-user"):
            output = "0"
        elif args == ("shell", "dumpsys", "package", tv.APPLICATION_ID):
            output = "primaryCpuAbi=" + ("x86_64" if wrong_abi else abi)
        return SimpleNamespace(stdout=output, returncode=0)

    monkeypatch.setattr(tv.sys, "argv", [
        "smoke", "--adb", tv.sys.executable, "--serial", "emulator-5580",
        "--manifest", str(tmp_path / "manifest.json"), "--manifest-sha256", "a" * 64,
        "--source-sha", "b" * 40, "--certificate-sha256", "c" * 64,
        "--abi", abi, "--min-sdk", "28", "--expected-api", "30", "--universal-tv",
        "--report", str(tmp_path / "smoke.json"),
    ])
    monkeypatch.setattr(tv, "get_workspace_output_root", lambda: tmp_path)
    monkeypatch.setattr(tv, "admit_debug_payload", lambda *args, **kwargs: {
        "payloadPath": payload, "abis": ["arm64-v8a", "x86_64", "armeabi-v7a"],
        "apk": {"sha256": "d" * 64}, "buildIdentity": {},
    })
    monkeypatch.setattr(tv, "existing_adb_server_version", lambda port: 41)
    monkeypatch.setattr(tv.subprocess, "run", run)
    monkeypatch.setattr(tv, "_write_report", lambda path, report: reports.append(report))
    monkeypatch.setattr(tv, "launch_main", lambda *args: None)
    monkeypatch.setattr(tv, "smoke_expanded_daemon", lambda *args, **kwargs: lifecycle.append(kwargs["api"]))
    if wrong_abi:
        with pytest.raises(RuntimeError, match="unexpected ABI"):
            tv.main()
        assert not lifecycle and reports[0]["failureStage"] == "package-abi"
    else:
        assert tv.main() == 0
        assert lifecycle == [30] and reports[0]["authenticatedDaemonSmoke"]
        assert reports[0]["installedPrimaryAbi"] == reports[0]["abi"] == abi
        assert reports[0]["guestAbi"] == "x86_64" and reports[0]["executionMode"] == "translated"
        assert reports[0]["nativeBridge"] and not reports[0]["publishable"]
    assert [c for c in commands if c[0] == "install"] == [("install", "-R", "--abi", abi, payload)]
    assert commands[-1] == ("uninstall", tv.APPLICATION_ID)


@pytest.mark.parametrize(("field", "value"), [
    ("abi", "x86"), ("host", "x86"), ("min_sdk", 31), ("api", 29), ("expected_api", 28),
    ("universal_tv", False), ("ro.debuggable", "0"), ("-u", "0"), ("get-current-user", "10"),
    (tv.APPLICATION_ID, "package:" + tv.APPLICATION_ID), ("ro.product.cpu.abilist", "x86_64,armeabi-v7a"),
    ("ro.product.cpu.abilist", "x86_64,,arm64-v8a"), ("ro.dalvik.vm.native.bridge", ""),
    ("ro.dalvik.vm.native.bridge", "0"), ("ro.dalvik.vm.native.bridge", "/bad/path.so"),
])
def test_translated_debug_rejects_unsupported_or_stale_guest_before_install(field, value):
    values = {"abi": "arm64-v8a", "host": "x86_64", "min_sdk": 28, "expected_api": 30, "api": 30,
              "universal_tv": True, "ro.debuggable": "1", "-u": "2000", "get-current-user": "0",
              tv.APPLICATION_ID: "", "ro.product.cpu.abilist": "x86_64,arm64-v8a",
              "ro.dalvik.vm.native.bridge": "libndk_translation.so", field: value}

    def adb(*command):
        assert command[0] == "shell"
        return SimpleNamespace(stdout=values[command[-1]])

    with pytest.raises(RuntimeError):
        tv._translated_guest(adb, SimpleNamespace(**values), values["host"], values["api"])
