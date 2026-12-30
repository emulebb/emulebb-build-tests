"""APK admission and production controls reject substituted or ambiguous evidence."""
import hashlib
import json
from pathlib import Path
from runpy import run_path
import zipfile

import pytest

from emule_test_harness import android_apk_lifecycle as subject
from emule_test_harness.android_adb_failure import AdbOperationFailure

SOURCE = "a" * 40


def focused_windows(controls: str, *, display="0", window_type="TYPE_APPLICATION",
                    focused="true", extra_windows="") -> str:
    return (f'<displays><display id="{display}">'
            f'<window type="{window_type}" focused="{focused}" active="false">'
            f'<hierarchy rotation="0"><node package="{subject.APPLICATION_ID}">{controls}</node></hierarchy>'
            f'</window>{extra_windows}</display></displays>')


def app_control(name, text=""):
    return (f'<node package="{subject.APPLICATION_ID}" resource-id="{subject.APPLICATION_ID}:id/{name}" '
            f'text="{text}" enabled="true" bounds="[400,500][500,600]"/>')


@pytest.mark.parametrize("fault, reason", [
    ("secondary-display", "display-missing"), ("two-displays", "display-ambiguous"),
    ("invalid-focus", "focus-invalid"), ("no-focus", "focus-missing"), ("duplicate-focus", "focus-ambiguous"),
    ("foreign-node", "hierarchy-not-owned"), ("foreign-window-type", "focus-not-application"),
    ("missing-hierarchy", "hierarchy-invalid"), ("missing-controls", "controls-missing"),
    ("duplicate-control", "controls-ambiguous"), ("missing-status", "service-status-missing"),
])
def test_focused_app_selection_rejects_unsafe_windows(fault, reason):
    status = app_control("service_status", "Stopped")
    options = {
        "secondary-display": {"display": "1"},
        "invalid-focus": {"focused": "synthetic-private"},
        "no-focus": {"focused": "false"},
        "duplicate-focus": {"extra_windows": '<window focused="true" type="TYPE_SYSTEM"/>'},
        "foreign-window-type": {"window_type": "TYPE_SYSTEM"},
    }
    if fault == "foreign-node":
        status += '<node package="synthetic.private"/>'
    elif fault == "missing-controls":
        status = ""
    elif fault == "duplicate-control":
        status += status
    elif fault == "missing-status":
        status = app_control("api_key")
    xml = focused_windows(status, **options.get(fault, {}))
    if fault == "two-displays":
        xml = xml.replace("</displays>", '<display id="0"/></displays>')
    elif fault == "missing-hierarchy":
        xml = xml.replace("<hierarchy", "<foreign-root").replace("</hierarchy>", "</foreign-root>")
    assert subject._focused_app_hierarchy(xml, require_service_status=True) == (None, reason)


@pytest.mark.parametrize(("window_type", "expected"), [
    ("TYPE_INPUT_METHOD", "input-method"),
    ("TYPE_SYSTEM", "system"),
    ("TYPE_ACCESSIBILITY_OVERLAY", "accessibility-overlay"),
    ("TYPE_MAGNIFICATION_OVERLAY", "magnification-overlay"),
    ("TYPE_SPLIT_SCREEN_DIVIDER", "split-screen-divider"),
    ("TYPE_WINDOW_CONTROL", "window-control"),
    ("synthetic-private/path", "unknown"),
    ("", "unknown"),
])
def test_focused_window_rejection_records_type_without_accepting_its_controls(window_type, expected):
    xml = focused_windows(app_control("service_status", "synthetic-private-control"), window_type=window_type)
    xml = xml.replace("<window ", '<window title="synthetic-private-window" ')
    details = {}
    assert subject._focused_app_hierarchy(xml, require_service_status=True, window_diagnostics=details) == (
        None, "focus-not-application",
    )
    assert details == {"windowType": expected}


@pytest.mark.parametrize("xml, error", [("<displays>", "malformed"), ("<hierarchy/>", "unexpected root"),
                                      ("x" * 65537, "inspection bound")],
                         ids=["malformed", "incorrect-root", "oversized"])
def test_focused_app_selection_rejects_invalid_dumps(xml, error):
    with pytest.raises(RuntimeError, match=error):
        subject._focused_app_hierarchy(xml, require_service_status=True)


def test_focused_window_is_fresh_and_only_production_inspection_can_use_it():
    calls = []
    foreign = '<hierarchy><node package="synthetic.private" text="foreign-private-text"/></hierarchy>'
    selected = focused_windows(app_control("service_status", "Stopped") + app_control("start_service"),
                               extra_windows='<window focused="false" type="TYPE_SYSTEM"/>')
    file_contents = {}

    def command(*args, **kwargs):
        call = args[2:]
        calls.append(call)
        if call == ("shell", "wm", "size"):
            return "Physical size: 1080x1920"
        if call[:3] == ("shell", "rm", "-f"):
            file_contents.pop(call[-1], None)
        if call[:3] == ("shell", "uiautomator", "dump"):
            assert call[-1] not in file_contents
            if "--windows" in call:
                assert kwargs == {"timeout": 15}
            file_contents[call[-1]] = selected if "--windows" in call else foreign
        if call[:2] == ("shell", "cat"):
            return file_contents[call[-1]]
        return ""

    ui = subject.ProductionUi(command)
    assert not ui.inspect() and ui.hierarchy_owner == "other"
    assert not any("--windows" in call for call in calls)
    ui.focused_window_fallback = True
    assert ui.elements()[0]["package"] == "synthetic.private"
    assert not any("--windows" in call for call in calls)
    ui.click("start_service")
    assert ui.focused_window_used and ui.hierarchy_owner == "owned"
    assert sum("--windows" in call for call in calls) == 2
    assert calls[-1] == ("shell", "input", "tap", "450", "550")

    selected = focused_windows(app_control("service_status", "Stopped") + app_control("start_service"), focused="false")
    with pytest.raises(subject.DeviceUiUnavailable):
        ui.click("start_service")
    assert sum(call[:3] == ("shell", "input", "tap") for call in calls) == 1


def test_recovery_fixture_only_replaces_ordinary_hierarchy_until_real_window_is_found(monkeypatch):
    ui = subject.ProductionUi(lambda *_args: "", exercise_apk36_recovery=True)
    selected = focused_windows(app_control("service_status", "Stopped"))
    calls = []

    def hierarchy(*, all_windows=False):
        calls.append(all_windows)
        return selected if all_windows else f'<hierarchy>{app_control("service_status", "Stopped")}</hierarchy>'

    monkeypatch.setattr(ui, "_hierarchy", hierarchy)
    ui._observe_hierarchy(allow_focused_window=True)
    assert calls == [] and ui.hierarchy_owner == "other"
    ui.focused_window_fallback = True
    ui._observe_hierarchy(allow_focused_window=True)
    assert calls == [True] and ui.focused_window_used and ui.hierarchy_owner == "owned"
    ui._observe_hierarchy(allow_focused_window=True)
    assert calls == [True, False] and ui.hierarchy_owner == "owned"


def test_wait_state_reinspects_transient_absence_without_acting_on_unknown_ui(monkeypatch):
    calls = []
    clock = [0]
    monkeypatch.setattr(subject.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(subject.time, "sleep", lambda seconds: clock.__setitem__(0, clock[0] + seconds))

    def command(*args):
        calls.append(args)
        if args[-2:-1] == ("cat",):
            if clock[0] == 0:
                return '<hierarchy><node resource-id="com.android.launcher:id/workspace"/></hierarchy>'
            return '<hierarchy><node resource-id="org.emulebb.android:id/service_status" text="Stopped"/></hierarchy>'
        if args[-2:] == ("wm", "size"):
            return "Physical size: 1080x1920"
        if args[-3:] == ("dumpsys", "window", "policy"):
            return "mKeyguardShowing=false"
        return ""

    ui = subject.ProductionUi(command)
    ui.wait_state("Stopped", timeout=3)
    assert clock[0] == 1
    assert sum(call[-2:-1] == ("cat",) for call in calls) == 3
    assert not any("input" in call or "am" in call or "pm" in call or "appops" in call for call in calls)


def test_wait_state_persistent_absence_keeps_typed_failure_and_deadline(monkeypatch):
    clock, reads, sleeps = [0], [], []
    monkeypatch.setattr(subject.time, "monotonic", lambda: clock[0])

    def sleep(seconds):
        sleeps.append(seconds)
        clock[0] += seconds

    def missing(name):
        reads.append(clock[0])
        raise subject.DeviceUiUnavailable("app-not-visible")

    monkeypatch.setattr(subject.time, "sleep", sleep)
    ui = subject.ProductionUi(lambda *args: pytest.fail("Unexpected UI action"))
    monkeypatch.setattr(ui, "find", missing)
    with pytest.raises(subject.DeviceUiUnavailable) as caught:
        ui.wait_state("Stopped", timeout=2.5)
    assert caught.value.reason == "app-not-visible"
    assert subject._lifecycle_failure(caught.value, "wait-stopped", {})["code"] == "app-not-visible"
    assert reads == [0, 1, 2] and sleeps == [1, 1, 0.5] and clock[0] == 2.5


@pytest.mark.parametrize("failure", [subject.DeviceUiUnavailable("device-locked"),
    AdbOperationFailure(("shell", "dumpsys"), exit_code=1), RuntimeError("Unrelated failure")])
def test_wait_state_does_not_retry_lock_or_command_errors(monkeypatch, failure):
    ui = subject.ProductionUi(lambda *args: pytest.fail("Unexpected UI action"))
    monkeypatch.setattr(subject.time, "sleep", lambda seconds: pytest.fail("Unexpected retry"))

    def fail(name):
        raise failure

    monkeypatch.setattr(ui, "find", fail)
    with pytest.raises(type(failure)) as caught:
        ui.wait_state("Stopped")
    assert caught.value is failure


def test_wait_state_failed_service_remains_immediate(monkeypatch):
    ui = subject.ProductionUi(lambda *args: pytest.fail("Unexpected UI action"))
    monkeypatch.setattr(ui, "find", lambda name: {"text": "Failed"})
    monkeypatch.setattr(subject.time, "sleep", lambda seconds: pytest.fail("Unexpected retry"))
    with pytest.raises(RuntimeError, match="APK did not reach expected service state: Stopped"):
        ui.wait_state("Stopped")


@pytest.mark.parametrize("returns", [True, False])
def test_initial_controls_relaunch_only_once_for_an_owned_invisible_activity(monkeypatch, returns):
    facts = {"resumed": "owned", "window": "present", "process": "present", "keyguard": "unavailable"}
    monkeypatch.setattr(subject, "_initial_visibility_facts", lambda shell, *, hosted_api33: facts)
    waits, relaunches, recovery = [], [], {}

    def wait(state):
        waits.append(state)
        if len(waits) == 1 or not returns:
            raise subject.DeviceUiUnavailable("app-not-visible")

    def exercise():
        subject._wait_for_initial_controls(wait, None, lambda: relaunches.append(True), recovery,
                                           observed_hierarchy=lambda: "other")

    if returns:
        exercise()
        assert recovery["appControlsReturned"] is True
    else:
        with pytest.raises(subject.DeviceUiUnavailable):
            exercise()
        assert "appControlsReturned" not in recovery
    assert waits == ["Stopped", "Stopped"]
    assert relaunches == [True]
    assert recovery["firstVisibility"] == {**facts, "hierarchyOwner": "other"}


@pytest.mark.parametrize("outcome", ["not-run", "relaunch-failed", "controls-wait-failed"])
def test_initial_app_not_visible_records_original_launch_and_precleanup_facts(tmp_path, monkeypatch, outcome):
    peer, admitted = guest(tmp_path, monkeypatch)
    eligible = outcome != "not-run"
    owned = subject.APPLICATION_ID
    activity = owned + "/" + owned + ".MainActivity" if eligible else "synthetic.private/.Home"
    relaunched = False

    def command(*arguments, **kwargs):
        nonlocal relaunched
        args = arguments[2:]
        result = peer.command(*arguments, **kwargs)
        if args[:3] == ('shell', 'am', 'start'):
            if "-S" in args:
                relaunched = True
                if outcome == "relaunch-failed":
                    raise RuntimeError("synthetic-private-launch-error")
            return 'Status: ok\nprivate-launch-data'
        if args[:2] == ('shell', 'cat') and '/emulebb-apk-ui-' in args[-1]:
            return ('<hierarchy/>' if relaunched else
                    '<hierarchy><node package="synthetic.private" text="private-credential"/></hierarchy>')
        if args == ('shell', 'dumpsys', 'window', 'policy'):
            return 'mKeyguardShowing=false\nprivate-data'
        if args == ('shell', 'dumpsys', 'activity', 'activities'):
            return f'topResumedActivity=ActivityRecord{{a u0 {activity} t1}}\nprivate-data'
        if args == ('shell', 'dumpsys', 'window', 'windows'):
            return f'Window #0 Window{{a u0 {activity}}}:\nmCurrentFocus=Window{{b u0 synthetic.private/.Overlay}}\nprivate-data'
        if args == ('shell', 'pidof', subject.APPLICATION_ID):
            return '1234'
        return result

    with pytest.raises(RuntimeError if outcome == "relaunch-failed" else subject.DeviceUiUnavailable):
        subject.exercise(command, admitted, report_dir=tmp_path)
    result = json.loads((tmp_path / 'apk-lifecycle.json').read_text())
    failure = result["failure"]
    facts = {"resumed": "owned" if eligible else "other", "window": "present" if eligible else "absent",
             "process": "present", "keyguard": "hidden"}
    assert failure["code"] == ("other" if outcome == "relaunch-failed" else "app-not-visible")
    if outcome == "relaunch-failed":
        assert "initialLaunch" not in failure
    else:
        assert failure["initialLaunch"] == {"result": "ok", **facts}
    expected = {"ran": eligible,
                "decision": "relaunch-owned-activity" if eligible else "visibility-not-qualified",
                "result": outcome, "firstVisibility": {**facts, "windowFocus": "other", "hierarchyOwner": "other"}}
    if outcome == "controls-wait-failed":
        expected["postRelaunchHierarchyOwner"] = "empty"
    assert failure["visibilityRecovery"] == expected
    cleanup = next(index for index, call in enumerate(peer.calls) if call[2:5] == ('shell', 'am', 'force-stop'))
    assert all(len(indices := [index for index, call in enumerate(peer.calls) if call[2:] == command]) == 1
               and indices[0] < cleanup for command in (
        ('shell', 'dumpsys', 'activity', 'activities'), ('shell', 'dumpsys', 'window', 'windows'),
        ('shell', 'pidof', subject.APPLICATION_ID)))
    assert sum(call[2:5] == ('shell', 'am', 'start') for call in peer.calls) == 1 + eligible
    assert 'private' not in json.dumps(result)


@pytest.mark.parametrize("api, origin, channel, universal_api28, selection", [
    (36, "github-actions", "nightly", True, "accepted"),
    (36, "github-actions", "nightly", True, "focus-not-application"),
    (36, "github-actions", "stable", True, "accepted"),
    (35, "github-actions", "nightly", True, None),
    (37, "github-actions", "nightly", True, None),
    (36, "github-actions", "development", True, None),
    (36, "local-development", "nightly", True, None),
    (36, "local-development", "stable", True, None),
    (36, "github-actions", "nightly", False, None),
])
def test_focused_window_recovery_only_admits_hosted_api36_release_builds(
        tmp_path, monkeypatch, api, origin, channel, universal_api28, selection):
    peer, admitted = guest(tmp_path, monkeypatch, universal_api28=universal_api28, channel=channel)
    peer.api = api
    admitted["origin"] = origin
    use_windows = False
    marker = RuntimeError("sentinel after successful setup")
    activity = subject.APPLICATION_ID + "/" + subject.APPLICATION_ID + ".MainActivity"
    foreign = '<hierarchy><node package="synthetic.private"/></hierarchy>'
    selected = focused_windows(app_control("service_status", "Stopped") + app_control("api_key", peer.key),
                               window_type="TYPE_SYSTEM" if selection == "focus-not-application" else "TYPE_APPLICATION")

    def command(*arguments, **kwargs):
        nonlocal use_windows
        result = peer.command(*arguments, **kwargs)
        args = arguments[2:]
        if args == ("shell", "dumpsys", "activity", "activities"):
            return f"topResumedActivity=ActivityRecord{{a u0 {activity} t1}}"
        if args == ("shell", "dumpsys", "window", "windows"):
            return f"Window #0 Window{{a u0 {activity}}}:"
        if args == ("shell", "dumpsys", "window", "displays"):
            return ("Display: mDisplayId=0\n  mCurrentFocus=Window{a u0 synthetic.private/.Overlay}\n"
                    f"Display: mDisplayId=1\n  mCurrentFocus=Window{{b u0 {activity}}}")
        if args == ("shell", "dumpsys", "window", "policy"):
            return "mKeyguardShowing=false"
        if args == ("shell", "pidof", subject.APPLICATION_ID):
            return "123"
        if args[:3] == ("shell", "uiautomator", "dump"):
            use_windows = "--windows" in args
        if args[:2] == ("shell", "cat") and "/emulebb-apk-ui-" in args[-1]:
            return selected if use_windows else foreign
        if args[:1] == ("forward",) and "--remove" not in args:
            raise marker
        return result

    with pytest.raises(RuntimeError if selection == "accepted" else subject.DeviceUiUnavailable) as error:
        subject.exercise(command, admitted, report_dir=tmp_path, universal_api28=universal_api28,
                         peer_payload={}, qualify_file_links=True)
    result = json.loads((tmp_path / "apk-lifecycle.json").read_text())
    assert any("--windows" in call for call in peer.calls) is (selection is not None)
    assert peer.key not in json.dumps(result)
    assert "synthetic.private" not in json.dumps(result)
    recovery = result["initialVisibilityRecovery"]
    if selection is not None:
        expected = {"defaultDisplayFocus": "other", "selection": selection}
        if selection == "focus-not-application":
            expected["windowType"] = "system"
        assert recovery["focusedWindowFallback"] == expected
    else:
        assert "focusedWindowFallback" not in recovery
    if selection == "accepted":
        assert error.value is marker
        assert recovery["focusedWindowFallbackUsed"] is True
        assert recovery["appControlsReturned"] is True
        assert result["failure"]["stage"] == "rest-forward"
    else:
        assert result["failure"]["code"] == "app-not-visible"
        if selection is None:
            assert "focusedWindowFallbackUsed" not in recovery
        else:
            assert recovery["focusedWindowFallbackUsed"] is False
            assert result["failure"]["visibilityRecovery"]["focusedWindowFallback"] == recovery["focusedWindowFallback"]


def test_startup_routes_distinguish_framework_state_kernel_state_and_unavailable():
    from subprocess import TimeoutExpired

    def shell(*args):
        if args == ("dumpsys", "connectivity"):
            return "Active default network: none\nprivate-network-data"
        if args == ("ip", "-4", "route", "show", "table", "main", "default"):
            return "default via private-gateway dev private-interface"
        raise TimeoutExpired("private-route-command", 3)

    assert subject._startup_routes(shell) == {
        "frameworkDefault": "absent", "kernelIpv4MainDefault": "present",
        "kernelIpv6MainDefault": "unavailable",
    }


def test_startup_routes_do_not_treat_oversize_or_ambiguous_output_as_absence():
    replies = iter(("Active default network: none\nActive default network: 12",
                    "z" * 65537, ""))
    assert subject._startup_routes(lambda *args: next(replies)) == {
        "frameworkDefault": "unavailable", "kernelIpv4MainDefault": "unavailable",
        "kernelIpv6MainDefault": "absent",
    }


@pytest.mark.parametrize("other_source, expected", [
    ("192.168.1.10", "same"), ("192.168.1.11", "different"), (None, "one-reported"),
])
def test_startup_route_diagnostics_compare_app_uid_sources_without_exposing_them(other_source, expected):
    def shell(*args):
        if args == ("cmd", "package", "list", "packages", "-U", subject.APPLICATION_ID):
            return f"package:{subject.APPLICATION_ID} uid:10123"
        if args == ("ip", "-4", "route", "get", "1.1.1.1", "uid", "10123"):
            return "1.1.1.1 dev private-interface src 192.168.1.10"
        if args == ("ip", "-4", "route", "get", "8.8.8.8", "uid", "10123") and other_source:
            return f"8.8.8.8 dev private-interface src {other_source}"
        return ""

    result = subject._startup_routes(shell)
    assert result["uidIpv4RouteSources"] == expected
    assert result["uidIpv4RouteQueries"] == ["source-present", "source-present" if other_source else "source-absent"]
    assert "192.168." not in json.dumps(result) and "10123" not in json.dumps(result)


@pytest.mark.parametrize("invalid_reply", [
    pytest.param(None, id="command-error"),
    pytest.param("z" * 65537, id="oversized-output"),
    pytest.param("src private-address", id="invalid-source"),
    pytest.param("src 192.0.2.1 src 192.0.2.2", id="ambiguous-source"),
])
def test_startup_routes_distinguish_failed_query_from_success_without_source(invalid_reply):
    def shell(*args):
        if args[:4] == ("cmd", "package", "list", "packages"):
            return f"package:{subject.APPLICATION_ID} uid:10123"
        if args[:5] == ("ip", "-4", "route", "get", "1.1.1.1"):
            if invalid_reply is None:
                raise RuntimeError("private-route-command")
            return invalid_reply
        if args[:5] == ("ip", "-4", "route", "get", "8.8.8.8"):
            return "unreachable dev private-interface"
        return ""

    result = subject._startup_routes(shell)
    assert result["uidIpv4RouteQueries"] == ["query-failed", "source-absent"]
    assert result["uidIpv4RouteSources"] == "neither-reported"
    assert all(private not in json.dumps(result)
               for private in ("private", "10123", subject.APPLICATION_ID, "192.0.2.", "1.1.1.1", "8.8.8.8"))


def test_lifecycle_projects_typed_browser_failure_phase():
    from emule_test_harness.rust_webui_live_proof import FileLinkBrowserFailure

    error = FileLinkBrowserFailure("verify-persistence", "file-link-browser-timeout")
    assert subject._lifecycle_failure(error, "file-link-webui-confirmation", {}) == {
        "stage": "file-link-webui-confirmation", "code": "file-link-browser-timeout",
        "fileLinkBrowser": {"phase": "verify-persistence"},
    }


@pytest.mark.parametrize("api", [31, 32, 33, 34, 35, 36, 37])
def test_trusted_case_contract_has_an_explicit_per_api_permission_matrix(api):
    cases = subject.required_apk_cases(api)
    assert {"local-transfer-and-delivery-collision", "completed-delivery-survives-restart",
            "file-link-intents-and-webui-confirmation", "screen-off-doze-observation"} <= cases
    assert {"explicit-stop-remains-stopped", "force-stop-remains-stopped", "restart"} <= cases
    assert ("task-manager-stop-remains-stopped" in cases) == (api >= 33)
    assert not any("boot" in case for case in cases)
    assert ("notification-denied-service-start" in cases) == (api >= 33)
    assert ("android17-local-network-denial-and-revocation" in cases) == (api == 37)
    cases.clear()
    assert subject.required_apk_cases(api)
    assert subject.SUPPORTED_ANDROID_APIS == frozenset({31, 32, 33, 34, 35, 36, 37})


@pytest.mark.parametrize("api", [False, True, None, "37", 37.0, 28, 30, 38, 100])
def test_trusted_case_contract_rejects_implicit_or_future_api_coverage(api):
    with pytest.raises(ValueError, match="only Android APIs 31 through 37"):
        subject.required_apk_cases(api)


@pytest.mark.parametrize("api", [28, 29, 30])
def test_older_case_contract_is_explicit_and_keeps_the_phone_permission_case(api):
    cases = subject.required_apk_cases(api, universal_api28=True)
    assert cases == {
        "installed-apk-identity", "fresh-setup", "authenticated-source-bound-readiness", "bundled-webui",
        "graceful-stop", "restart",
        "all-files-denial-and-runtime-revocation" if api == 30 else "app-managed-storage-defaults",
    }
    for modern_api in subject.SUPPORTED_ANDROID_APIS:
        assert subject.required_apk_cases(modern_api, universal_api28=True) == subject.required_apk_cases(modern_api)


def payload(tmp_path, mutate=lambda value: None, *, apk_basename="application.apk"):
    apk = tmp_path / apk_basename
    apk.write_bytes(b"synthetic signed APK")
    value = {"schema": "emulebb.android.apk-package/2", "status": "passed",
             "source": {"emulebbRust": {"commit": SOURCE}}, "applicationId": subject.APPLICATION_ID,
             "minSdk": 31, "targetSdk": 37, "debug": False, "versionCode": 42,
             "abis": list(subject.PRODUCTION_ABIS),
             "buildIdentity": {"sourceRevision": SOURCE, "version": "0.1.0-test", "channel": "development"},
             "signerSha256": "b" * 64,
             "apk": {"path": apk.name, "sizeBytes": apk.stat().st_size,
                     "sha256": hashlib.sha256(apk.read_bytes()).hexdigest()}}
    mutate(value)
    raw = json.dumps(value).encode()
    (tmp_path / "manifest.json").write_bytes(raw)
    return hashlib.sha256(raw).hexdigest()


def test_source_and_actual_apk_bytes_are_bound(tmp_path):
    digest = payload(tmp_path)
    admit = run_path(subject.__file__)["admit_payload"]
    admitted = admit(tmp_path, "manifest.json", source_sha=SOURCE, manifest_sha256=digest,
                     expected_cert_sha256="b" * 64)
    assert admitted["payloadPath"] == str(tmp_path / "application.apk")
    (tmp_path / "application.apk").write_bytes(b"substituted APK bytes")
    with pytest.raises(RuntimeError, match="changed|hash differs"):
        subject.admit_payload(tmp_path, "manifest.json", source_sha=SOURCE, manifest_sha256=digest,
                              expected_cert_sha256="b" * 64)


def test_debug_smoke_admits_only_the_requested_abi_and_signer(tmp_path):
    digest = payload(tmp_path, lambda value: value.update(debug=True, abis=["arm64-v8a"]))
    options = dict(source_sha=SOURCE, manifest_sha256=digest, expected_cert_sha256="b" * 64)
    admitted = subject.admit_debug_payload(tmp_path, "manifest.json", abi="arm64-v8a", **options)
    assert admitted["abis"] == ["arm64-v8a"]
    with pytest.raises(RuntimeError, match="selected APK ABIs"):
        subject.admit_debug_payload(tmp_path, "manifest.json", abi="x86_64", **options)
    with pytest.raises(RuntimeError, match="production release"):
        subject.admit_payload(tmp_path, "manifest.json", **options)


@pytest.mark.parametrize("abi", ["armeabi-v7a", "x86"])
def test_api28_32_bit_debug_admission_preserves_the_production_sdk_gate(tmp_path, abi):
    basename = "emulebb-rust-v0.1.0-nightly-android-x86-debug.apk" if abi == "x86" else "application.apk"
    digest = payload(tmp_path, lambda value: value.update(minSdk=28, debug=True, abis=[abi]), apk_basename=basename)
    options = dict(source_sha=SOURCE, manifest_sha256=digest, expected_cert_sha256="b" * 64)
    admitted = subject.admit_debug_payload(tmp_path, "manifest.json", abi=abi, min_sdk=28, **options)
    assert admitted["minSdk"] == 28
    assert Path(admitted["payloadPath"]).name == basename
    with pytest.raises(ValueError, match="SDK floor"):
        subject.admit_debug_payload(tmp_path, "manifest.json", abi=abi, **options)
    if abi == "x86":
        with pytest.raises(ValueError, match="TV development ABI"):
            subject.admit_debug_payload(tmp_path, "manifest.json", abi=abi, min_sdk=28, universal_tv=True, **options)

    options["manifest_sha256"] = payload(tmp_path, lambda value: value.update(minSdk=28))
    with pytest.raises(RuntimeError, match="selected signed Android build"):
        subject.admit_payload(tmp_path, "manifest.json", **options)


@pytest.mark.parametrize("abi", subject.TV_DEVELOPMENT_ABIS)
def test_api28_universal_debug_smoke_requires_the_complete_abi_inventory(tmp_path, abi):
    def create(abis):
        return payload(tmp_path, lambda value: value.update(minSdk=28, debug=True, abis=list(abis)))

    def admit(digest, universal_tv):
        return subject.admit_debug_payload(tmp_path, "manifest.json", source_sha=SOURCE, manifest_sha256=digest,
                                           expected_cert_sha256="b" * 64, abi=abi, min_sdk=28,
                                           universal_tv=universal_tv)

    all_abis = create(subject.TV_DEVELOPMENT_ABIS)
    assert admit(all_abis, True)["abis"] == list(subject.TV_DEVELOPMENT_ABIS)
    with pytest.raises(RuntimeError, match="selected APK ABIs"):
        admit(all_abis, False)
    with pytest.raises(RuntimeError, match="selected APK ABIs"):
        admit(create((abi,)), True)


def universal_payload(tmp_path, **changes):
    return payload(tmp_path, lambda value: value.update({"minSdk": 28, "abis": list(subject.TV_DEVELOPMENT_ABIS), **changes}))


def standalone_payload(root, *, changed=None, swapped=False, version="0.1.2-nightly.20261225.abcdef1",
                       channel="nightly"):
    stem = f"emulebb-rust-v{version}-android-"
    records = {}
    for abi in subject.TV_DEVELOPMENT_ABIS:
        apk = root / (stem + abi + ".apk")
        with zipfile.ZipFile(apk, "w") as archive:
            target = "arm64-v8a" if swapped else abi
            archive.writestr(f"lib/{target}/libemulebb_android.so", b"fixture")
        records[abi] = {"path": apk.name, "sizeBytes": apk.stat().st_size,
                        "sha256": hashlib.sha256(apk.read_bytes()).hexdigest()}

    def update(value):
        value.update(minSdk=28, abis=list(subject.TV_DEVELOPMENT_ABIS), standaloneApks=records)
        value["buildIdentity"].update(version=version, channel=channel)
        if changed:
            changed(value)

    return payload(root, update, apk_basename=stem + "universal.apk")


@pytest.mark.parametrize(("version", "channel"), [
    ("0.1.0-beta.2.nightly.20261210.g808e0c01", "nightly"), ("0.1.1", "stable"), ("0.1.2", "stable"),
])
def test_upgrade_baseline_binds_only_its_pinned_universal_pair(tmp_path, version, channel):
    name = f"emulebb-rust-v{version}-android-universal.apk"
    if version == "0.1.2":
        # A new release carries all four APKs. Builder fetches only the old
        # universal one and its receipt, even when the receipt lists siblings.
        complete = tmp_path / "published"
        complete.mkdir()
        digest = standalone_payload(complete, version=version, channel=channel)
        for item in (name, "manifest.json"):
            (tmp_path / item).write_bytes((complete / item).read_bytes())
    else:
        def configure(value):
            value.update(minSdk=28, abis=list(subject.TV_DEVELOPMENT_ABIS))
            value["buildIdentity"].update(version=version, channel=channel)

        digest = payload(tmp_path, configure, apk_basename=name)
    options = dict(source_sha=SOURCE, manifest_sha256=digest, expected_cert_sha256="b" * 64)
    if version == "0.1.2":
        with pytest.raises(RuntimeError, match="Standalone APK is missing"):
            subject.admit_payload(tmp_path, "manifest.json", universal_api28=True, **options)
    admitted = subject.admit_upgrade_baseline(tmp_path, "manifest.json", **options)
    assert admitted["payloadPath"] == str(tmp_path / name)
    for key, wrong in (("source_sha", "c" * 40), ("manifest_sha256", "d" * 64), ("expected_cert_sha256", "e" * 64)):
        with pytest.raises(RuntimeError):
            subject.admit_upgrade_baseline(tmp_path, "manifest.json", **{**options, key: wrong})
    apk = tmp_path / name
    apk.write_bytes(bytes(apk.stat().st_size))
    with pytest.raises(RuntimeError, match="hash differs"):
        subject.admit_upgrade_baseline(tmp_path, "manifest.json", **options)


def test_upgrade_baseline_rejects_other_apk_names(tmp_path):
    digest = universal_payload(tmp_path, buildIdentity=dict(sourceRevision=SOURCE, version="0.1.2", channel="stable"))
    with pytest.raises(RuntimeError, match="published universal"):
        subject.admit_upgrade_baseline(tmp_path, "manifest.json", source_sha=SOURCE,
                                       manifest_sha256=digest, expected_cert_sha256="b" * 64)


@pytest.mark.parametrize("abi", subject.TV_DEVELOPMENT_ABIS)
def test_signed_standalone_admission_checks_all_siblings_even_for_universal(tmp_path, abi):
    options = dict(source_sha=SOURCE, manifest_sha256=standalone_payload(tmp_path),
                   expected_cert_sha256="b" * 64, universal_api28=True)
    universal = subject.admit_payload(tmp_path, "manifest.json", **options)
    selected = subject.admit_payload(tmp_path, "manifest.json", standalone_abi=abi, **options)
    assert selected["abis"] == [abi]
    assert selected["apk"] == universal["standaloneApks"][abi]
    assert selected["payloadPath"] == str(tmp_path / selected["apk"]["path"])
    assert selected["versionCode"] == universal["versionCode"]
    sibling = next(item for other, item in universal["standaloneApks"].items() if other != abi)
    path = tmp_path / sibling["path"]
    path.write_bytes(bytes(path.stat().st_size))
    for selection in [None, abi]:
        with pytest.raises(RuntimeError, match="hash differs"):
            subject.admit_payload(tmp_path, "manifest.json", standalone_abi=selection, **options)


@pytest.mark.parametrize("changed", [
    lambda value: value.pop("standaloneApks"),
    lambda value: value["standaloneApks"].pop("armeabi-v7a"),
    lambda value: value["standaloneApks"]["x86_64"].update(path="../bad.apk"),
    lambda value: value["standaloneApks"]["x86_64"].update(sizeBytes=True),
])
def test_signed_new_receipts_reject_missing_or_unsafe_standalones(tmp_path, changed):
    with pytest.raises(RuntimeError, match="[Ss]tandalone"):
        subject.admit_payload(tmp_path, "manifest.json", source_sha=SOURCE, expected_cert_sha256="b" * 64,
                              universal_api28=True, manifest_sha256=standalone_payload(tmp_path, changed=changed))


def test_standalone_admission_rejects_swapped_abi_and_legacy_selection(tmp_path):
    options = dict(source_sha=SOURCE, expected_cert_sha256="b" * 64, standalone_abi="x86_64", universal_api28=True)
    with pytest.raises(RuntimeError, match="selected native ABI"):
        subject.admit_payload(tmp_path, "manifest.json", manifest_sha256=standalone_payload(tmp_path, swapped=True),
                              **options)
    with pytest.raises(RuntimeError, match="inventory"):
        subject.admit_payload(tmp_path, "manifest.json", manifest_sha256=universal_payload(tmp_path), **options)


def test_signed_universal_api28_admission_requires_trusted_opt_in(tmp_path):
    digest = universal_payload(tmp_path)
    options = dict(source_sha=SOURCE, manifest_sha256=digest, expected_cert_sha256="b" * 64)
    with pytest.raises(RuntimeError, match="selected signed Android build"):
        subject.admit_payload(tmp_path, "manifest.json", **options)
    admitted = subject.admit_payload(tmp_path, "manifest.json", universal_api28=True, **options)
    assert admitted["minSdk"] == 28 and admitted["abis"] == list(subject.TV_DEVELOPMENT_ABIS)
    (tmp_path / "application.apk").write_bytes(b"synthetic signed apK")
    with pytest.raises(RuntimeError, match="payload hash differs"):
        subject.admit_payload(tmp_path, "manifest.json", universal_api28=True, **options)


@pytest.mark.parametrize("changes", [{"minSdk": 31}, {"abis": list(subject.PRODUCTION_ABIS)},
                                    {"debug": True}, {"signerSha256": "c" * 64}])
def test_signed_universal_api28_rejects_incomplete_contract(tmp_path, changes):
    digest = universal_payload(tmp_path, **changes)
    with pytest.raises(RuntimeError, match="selected signed Android build|trusted certificate"):
        subject.admit_payload(tmp_path, "manifest.json", source_sha=SOURCE, manifest_sha256=digest,
                              expected_cert_sha256="b" * 64, universal_api28=True)


@pytest.mark.parametrize("field,value", [("schema", "emulebb.android.apk-package/1"),
    ("status", "failed"), ("applicationId", "org.example.other"),
    ("minSdk", 34), ("targetSdk", 34), ("signerSha256", "unsigned"),
    ("versionCode", None), ("versionCode", True), ("versionCode", 0), ("versionCode", 2_100_000_001)])
def test_wrong_publication_contract_is_rejected(tmp_path, field, value):
    digest = payload(tmp_path, lambda document: document.update({field: value}))
    with pytest.raises(RuntimeError, match="selected signed|trusted certificate"):
        subject.admit_payload(tmp_path, "manifest.json", source_sha=SOURCE, manifest_sha256=digest,
                              expected_cert_sha256="b" * 64)


def test_source_substitution_is_rejected(tmp_path):
    digest = payload(tmp_path)
    with pytest.raises(RuntimeError, match="selected signed"):
        subject.admit_payload(tmp_path, "manifest.json", source_sha="c" * 40, manifest_sha256=digest,
                              expected_cert_sha256="b" * 64)
    with pytest.raises(RuntimeError, match="receipt hash"):
        subject.admit_payload(tmp_path, "manifest.json", source_sha=SOURCE, manifest_sha256="d" * 64,
                              expected_cert_sha256="b" * 64)


def test_apk_path_cannot_escape_payload(tmp_path):
    digest = payload(tmp_path, lambda document: document["apk"].update(path="../outside.apk"))
    with pytest.raises(RuntimeError, match="selected signed"):
        subject.admit_payload(tmp_path, "manifest.json", source_sha=SOURCE, manifest_sha256=digest,
                              expected_cert_sha256="b" * 64)


@pytest.mark.parametrize("changes", [{"debug": True}, {"debug": None}, {"debug": 0}, {"signerSha256": "c" * 64}])
def test_qualification_rejects_debug_and_payload_selected_signing_authority(tmp_path, changes):
    digest = payload(tmp_path, lambda document: document.update(changes))
    with pytest.raises(RuntimeError, match="production release signed by the trusted certificate"):
        subject.admit_payload(tmp_path, "manifest.json", source_sha=SOURCE, manifest_sha256=digest,
                              expected_cert_sha256="b" * 64)


@pytest.mark.parametrize("authority", [None, "", "b" * 63, "B" * 64, False])
def test_qualification_has_no_missing_or_implicit_expected_certificate(authority):
    with pytest.raises(ValueError, match="explicit trusted production certificate"):
        subject.admit_production_certificate({"debug": False, "signerSha256": "b" * 64},
                                             expected_cert_sha256=authority)


def test_production_ui_has_unambiguous_resource_ids():
    xml = '<hierarchy><node resource-id="org.emulebb.android:id/start_service" text="Start" /></hierarchy>'
    assert subject.ui_nodes(xml)["start_service"]["text"] == "Start"
    with pytest.raises(RuntimeError, match="ambiguous"):
        subject.ui_nodes(xml.replace("</hierarchy>", xml[11:]))
    with pytest.raises(RuntimeError, match="malformed"):
        subject.ui_nodes("<broken")


def test_ui_errors_do_not_echo_credential_text():
    secret = "synthetic-private-key-not-for-receipts"
    with pytest.raises(RuntimeError) as error:
        subject.ui_nodes('<hierarchy text="' + secret + '">')
    assert secret not in str(error.value)


@pytest.mark.parametrize('label,expected', [
    ('Waiting for a usable default network', 'waiting'), ('', 'not-waiting'),
    ('private-value', 'unavailable'), (None, 'unavailable'), ('duplicate', 'unavailable'),
])
def test_network_wait_and_phase_are_same_snapshot_closed_values(label, expected):
    node = '' if label is None else '<node package="org.emulebb.android" resource-id="org.emulebb.android:id/network_wait_status" text="' + ('private-value' if label == 'duplicate' else label) + '"/>'
    if label == 'duplicate':
        node += node
    xml = '<hierarchy><node package="org.emulebb.android" resource-id="org.emulebb.android:id/service_status" text="Starting"/>' + node + '</hierarchy>'
    ui = subject.ProductionUi(lambda *args: xml if args[-2:-1] == ('cat',) else '')
    if label == 'duplicate':
        with pytest.raises(RuntimeError, match='ambiguous'):
            ui.inspect()
    else:
        ui.inspect()
    assert ui.setup_observation['networkWait'] == {'state': expected, 'phase': 'Starting'}
    assert 'private-value' not in json.dumps(ui.setup_observation)


def test_campaign_failure_carries_only_closed_typed_details():
    from emule_test_harness.android_apk_peer import CampaignFailure
    failure = {'phase': 'await-completed-delivery', 'code': 'await-completed-delivery-failed',
        'errorType': 'private', 'rest': {'httpStatus': 409, 'apiCode': 'DOWNLOAD_CONFLICT',
            'coreContext': 'unrecognized', 'raw': 'private'},
        'adb': {'operation': 'push', 'reason': 'no-space', 'exitCode': 7, 'raw': 'private'},
        'ownedFixture': {'code': 'inventory-invalid', 'filesRemoved': 1, 'raw': 'private'}}
    result = subject._lifecycle_failure(CampaignFailure(failure), 'local-transfer', {})
    assert result['code'] == 'other'
    assert result['transfer'] == {'phase': 'await-completed-delivery', 'code': 'await-completed-delivery-failed',
        'rest': {'httpStatus': 409, 'apiCode': 'DOWNLOAD_CONFLICT', 'coreContext': 'unrecognized'},
        'adb': {'operation': 'push', 'reason': 'no-space', 'exitCategory': 'nonzero'},
        'ownedFixture': {'code': 'inventory-invalid', 'filesRemoved': 1}}
    assert 'private' not in json.dumps(result)
    failure['phase'] = 'private'
    assert 'transfer' not in subject._lifecycle_failure(CampaignFailure(failure), 'local-transfer', {})


def test_campaign_completion_failure_projects_only_validated_fields_for_await_phase():
    from emule_test_harness.android_apk_peer import CampaignFailure
    completion = {"reason": "deadline-exhausted", "samples": [
        {"sharedLookup": "missing", "transferPresence": "present", "state": "delivering", "progress": 1.0,
         "sizeBytes": 262144, "payloadVerified": True, "deliveryState": "pending",
         "deliveryOwnership": "none", "deliveryPathPresent": False, "path": "private"},
        {"sharedLookup": "unavailable", "transferPresence": "ambiguous", "state": "delivering", "path": "private"}],
        "raw": "private"}
    failure = {"phase": "await-completed-delivery", "code": "await-completed-delivery-failed", "completion": completion}
    result = subject._lifecycle_failure(CampaignFailure(failure), "local-transfer", {})
    safe = result["transfer"]["completion"]
    assert safe["reason"] == "deadline-exhausted" and len(safe["samples"]) == 2
    assert safe["samples"][0] == {key: value for key, value in completion["samples"][0].items() if key != "path"}
    assert safe["samples"][1] == {"sharedLookup": "unavailable", "transferPresence": "ambiguous"}
    assert "private" not in json.dumps(result)
    failure.update(phase="enqueue-owned-transfer", code="enqueue-owned-transfer-failed")
    assert "completion" not in subject._lifecycle_failure(CampaignFailure(failure), "local-transfer", {})["transfer"]


class Guest:
    """Minimal production UI/ADB peer, with independently observed REST state."""

    def __init__(self, admitted):
        self.payload = admitted
        self.running = False
        self.calls = []
        self.key = "synthetic-private-key-not-for-receipts"
        self.allow_unauthenticated = False
        self.files_allowed = True
        self.local_allowed = True
        self.notifications_allowed = False
        self.desired = False
        self.api = 37
        self.guest_abi = self.installed_abi = "x86_64"
        self.storage_root = f"/storage/emulated/0/Android/data/{subject.APPLICATION_ID}/files"
        self.storage_defaults = True
        self.doze_state = "IDLE"
        self.pending_link = ""
        self.pending_error = ""
        self.browser = True
        self.intent_autostart = False
        self.accept_invalid = False

    def command(self, *arguments, **kwargs):
        self.calls.append(arguments)
        args = arguments[2:]
        if args[:4] == ("shell", "cmd", "package", "resolve-activity"):
            if "ed2k:" in args[-1]:
                return subject.APPLICATION_ID + "/.MainActivity"
            return "com.android.browser/.MainActivity" if self.browser else "No activity found"
        if args[:4] == ("shell", "dumpsys", "activity", "activities"):
            return "topResumedActivity=ActivityRecord{abc u0 com.android.browser/.MainActivity t1}"
        if args[:3] == ("shell", "am", "start") and "-d" in args:
            import shlex
            link = shlex.split(args[args.index("-d") + 1])[0]
            valid = "00112233445566778899aabbccddeeff" in link
            self.pending_link = link if valid or self.accept_invalid else ""
            self.pending_error = "" if self.pending_link else "Unsupported or malformed eD2K file link"
            if self.intent_autostart:
                self.running = True
        if args == ("shell", "wm", "size"):
            return "Physical size: 1080x1920"
        if args == ("shell", "getprop", "ro.build.version.sdk"):
            return str(self.api)
        if args == ("shell", "getprop", "ro.product.cpu.abi"):
            return self.guest_abi
        if args == ("shell", "dumpsys", "deviceidle", "get", "deep"):
            return self.doze_state
        if args == ("shell", "sh", "-c", subject.shlex.quote(subject.POWER_WAKEFULNESS_SCRIPT)):
            return "sleep"
        if args[:3] == ("shell", "appops", "set"):
            self.files_allowed = args[-1] == "allow"
            if not self.files_allowed:
                self.running = self.desired = False
        if args[:3] in (("shell", "pm", "grant"), ("shell", "pm", "revoke")):
            if args[-1] == "android.permission.POST_NOTIFICATIONS":
                self.notifications_allowed = args[2] == "grant"
            if args[-1] == "android.permission.ACCESS_LOCAL_NETWORK":
                self.local_allowed = args[2] == "grant"
                if not self.local_allowed:
                    self.running = self.desired = False
        if args[:1] == ("forward",) and "--remove" not in args:
            return "12345"
        if args[:3] == ("shell", "pm", "path"):
            return "package:/data/app/synthetic/base.apk"
        if args == ("shell", "dumpsys", "package", subject.APPLICATION_ID):
            identity = (f"Package [org.emulebb.android]\n  versionCode={self.payload['versionCode']} "
                        f"minSdk={self.payload['minSdk']} targetSdk=37\n  primaryCpuAbi={self.installed_abi}\n")
            if self.api >= 33:
                identity += ("    User 0: installed=true\n      runtime permissions:\n"
                             f"        android.permission.POST_NOTIFICATIONS: granted={str(self.notifications_allowed).lower()}\n")
            if self.api >= 37:
                identity += f"        android.permission.ACCESS_LOCAL_NETWORK: granted={str(self.local_allowed).lower()}\n"
            return identity
        if args[:2] == ("shell", "sha256sum"):
            return self.payload["apk"]["sha256"] + " /data/app/synthetic/base.apk"
        if args[:2] == ("shell", "cat"):
            state = "Running" if self.running else "Stopped"
            hierarchy = ('<hierarchy><node resource-id="org.emulebb.android:id/service_status" text="' + state
                    + '"/><node resource-id="org.emulebb.android:id/api_key" enabled="true" text="' + self.key
                    + '"/>'
                    '<node resource-id="org.emulebb.android:id/pending_link" text="' + self.pending_link + '"/>'
                    '<node resource-id="org.emulebb.android:id/pending_link_error" text="' + self.pending_error + '"/>'
                    '<node resource-id="org.emulebb.android:id/open_webui" enabled="true" bounds="[600,500][700,600]"/>'
                    '<node resource-id="org.emulebb.android:id/start_service" enabled="true" bounds="[0,500][100,600]"/>'
                    '<node resource-id="org.emulebb.android:id/stop_service" enabled="true" bounds="[200,500][300,600]"/>'
                    '</hierarchy>')
            if self.api >= 37:
                return hierarchy.replace("<node ", '<node package="org.emulebb.android" ')
            return hierarchy
        if args[:3] == ("shell", "input", "tap"):
            if args[3] == "650":
                self.pending_link = ""
            else:
                self.running = self.desired = args[3] == "50" and self.files_allowed and self.local_allowed
        if args[:3] == ("shell", "am", "force-stop"):
            self.running = self.desired = False
        if args[:4] == ("shell", "cmd", "activity", "stop-app"):
            self.running = self.desired = False
        return ""

    def request(self, port, path, key=None):
        assert port == 12345
        if not self.running:
            raise ConnectionRefusedError()
        if path == "/":
            return 200, b"<html>bundled application</html>"
        if key is None:
            return (200 if self.allow_unauthenticated else 401), b"{}"
        assert key == self.key
        if path == "/api/v1/settings":
            incoming = self.storage_root if self.storage_defaults else "/storage/emulated/0/Download/eMuleBB"
            return 200, json.dumps({"meta": {"apiVersion": "v1"}, "data": {
                "saved": {"network": {
                    "autoSeedDiscovery": {"mode": "default", "value": False},
                    "publicStun": {"mode": "default", "value": False},
                }},
                "effective": {"network": {"autoSeedDiscovery": False, "publicStun": False}, "storage": {
                    "incomingDirectory": incoming + "/Incoming", "tempDirectory": self.storage_root + "/transfers",
                }},
            }}).encode()
        if path == "/api/v1/library/roots?limit=10":
            return 200, json.dumps({"meta": {"apiVersion": "v1", "hasMore": False, "nextCursor": None},
                                   "data": [{"managed": False, "path": self.storage_root + "/Shared"}]}).encode()
        return 200, json.dumps({"meta": {"apiVersion": "v1"},
                                "data": {"name": "eMuleBB", "apiVersion": "v1",
                                         **self.payload["buildIdentity"],
                                         "lifecycle": {"state": "running"}}}).encode()


def guest(tmp_path, monkeypatch, *, universal_api28=False, channel="development"):
    identity = {"sourceRevision": SOURCE, "version": "0.1.0" if channel == "stable" else "0.1.0-test",
                "channel": channel}
    digest = (universal_payload(tmp_path, buildIdentity=identity) if universal_api28
              else payload(tmp_path, lambda value: value.update(buildIdentity=identity)))
    admitted = subject.admit_payload(tmp_path, "manifest.json", source_sha=SOURCE, manifest_sha256=digest,
                                     expected_cert_sha256="b" * 64, universal_api28=universal_api28)
    peer = Guest(admitted)
    monkeypatch.setattr(subject, "_request", peer.request)
    clock = [0.0]
    monkeypatch.setattr(subject.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(subject.time, "sleep", lambda seconds: clock.__setitem__(0, clock[0] + seconds))
    return peer, admitted


@pytest.mark.parametrize("api", [28, 29, 30])
def test_signed_older_guest_executes_only_its_contract(tmp_path, monkeypatch, api):
    peer, admitted = guest(tmp_path, monkeypatch, universal_api28=True)
    peer.api = api
    result = subject.exercise(peer.command, admitted, report_dir=tmp_path, universal_api28=True)
    required = subject.required_apk_cases(api, universal_api28=True)
    assert result["status"] == "passed" and result["runtimeExecution"] == "executed"
    assert result["qualificationMode"] == "older-api-basic" and result["androidApiLevel"] == api
    assert result["runtimeAbi"] == "x86_64" and result["installedAbi"] == "x86_64"
    assert result["localTransfer"] == result["fileLinks"] == "not-run" and "endurance" not in result
    assert {case["name"] for case in result["cases"]} == required
    operations = [args[-1] for args in peer.calls if "MANAGE_EXTERNAL_STORAGE" in args]
    assert operations == (["allow", "deny", "allow", "deny", "allow"] if api == 30 else [])
    receipt = (tmp_path / "apk-lifecycle.json").read_text(encoding="utf-8")
    assert peer.key not in receipt and peer.storage_root not in receipt


@pytest.mark.parametrize("fault", [
    "custom", "saved-on", "effective-on", "missing-saved", "missing-effective",
    "saved-number", "effective-number", "wrong-envelope", "malformed", "unauthorized",
])
@pytest.mark.parametrize("setting", ["autoSeedDiscovery", "publicStun"])
def test_fresh_apk_checks_network_defaults_before_webui_and_fixture_setup(tmp_path, monkeypatch, fault, setting):
    peer, admitted = guest(tmp_path, monkeypatch)

    def request(port, path, key=None):
        assert path != "/"
        status, raw = peer.request(port, path, key)
        if path != "/api/v1/settings":
            return status, raw
        assert key == peer.key
        if fault == "malformed":
            return 200, b"{"
        document = json.loads(raw)
        saved = document["data"]["saved"]["network"]
        effective = document["data"]["effective"]["network"]
        if fault == "custom":
            saved[setting]["mode"] = "custom"
        elif fault == "missing-saved":
            del saved[setting]
        elif fault == "missing-effective":
            del effective[setting]
        elif fault in {"saved-on", "saved-number"}:
            saved[setting]["value"] = True if fault == "saved-on" else 0
        elif fault in {"effective-on", "effective-number"}:
            effective[setting] = True if fault == "effective-on" else 0
        elif fault == "wrong-envelope":
            del document["meta"]
        else:
            status = 401
        return status, json.dumps(document).encode()

    monkeypatch.setattr(subject, "_request", request)
    with pytest.raises(RuntimeError, match=setting):
        subject.exercise(peer.command, admitted, report_dir=tmp_path)
    receipt = json.loads((tmp_path / "apk-lifecycle.json").read_text(encoding="utf-8"))
    assert receipt["status"] == "failed" and receipt["failure"]["stage"] == "fresh-seed-discovery"
    assert peer.key not in json.dumps(receipt)


def test_signed_upgrade_does_not_require_candidate_defaults_from_the_old_apk(tmp_path, monkeypatch):
    from emule_test_harness import android_apk_upgrade

    peer, admitted = guest(tmp_path, monkeypatch, universal_api28=True)
    peer.api = 34
    monkeypatch.setattr(subject, "require_fresh_seed_discovery_disabled",
                        lambda *args: pytest.fail("An upgrade starts the older APK first"))
    monkeypatch.setattr(android_apk_upgrade, "exercise_signed_upgrade", lambda *args, **kwargs: {"status": "passed"})
    result = subject.exercise(peer.command, admitted, report_dir=tmp_path, universal_api28=True,
                              peer_payload={}, rust_source=tmp_path, adb="adb", child={}, qualify_file_links=True,
                              upgrade_to={}, upgrade_stage=lambda phase: None, upgrade_schemas=(150, 160))
    assert result["profileUpgrade"]["status"] == "passed"


def test_api29_rejects_public_defaults_even_after_authentication(tmp_path, monkeypatch):
    peer, admitted = guest(tmp_path, monkeypatch, universal_api28=True)
    peer.api, peer.storage_defaults = 29, False
    with pytest.raises(RuntimeError, match="storage mode|temporary storage is not app-managed"):
        subject.exercise(peer.command, admitted, report_dir=tmp_path, universal_api28=True)
    receipt = json.loads((tmp_path / "apk-lifecycle.json").read_text(encoding="utf-8"))
    assert receipt["status"] == "failed" and receipt["failure"]["stage"] == "app-managed-storage"
    assert "app-managed-storage-defaults" not in {case["name"] for case in receipt["cases"]}


@pytest.mark.parametrize("wrong_field", ["guest_abi", "installed_abi"])
def test_older_signed_guest_cannot_claim_an_unexecuted_abi(tmp_path, monkeypatch, wrong_field):
    peer, admitted = guest(tmp_path, monkeypatch, universal_api28=True)
    peer.api = 28
    setattr(peer, wrong_field, "armeabi-v7a")
    with pytest.raises(RuntimeError, match="do not match the selected runtime ABI"):
        subject.exercise(peer.command, admitted, report_dir=tmp_path, universal_api28=True)
    receipt = json.loads((tmp_path / "apk-lifecycle.json").read_text(encoding="utf-8"))
    assert receipt["runtimeExecution"] == "not-run" and "runtimeAbi" not in receipt


def test_modern_universal_guest_cannot_select_the_older_basic_contract(tmp_path, monkeypatch):
    peer, admitted = guest(tmp_path, monkeypatch, universal_api28=True)
    with pytest.raises(ValueError, match="requires its full transfer and file-link cases"):
        subject.exercise(peer.command, admitted, report_dir=tmp_path, universal_api28=True)


def test_signed_universal_exercise_requires_the_trusted_opt_in(tmp_path, monkeypatch):
    peer, admitted = guest(tmp_path, monkeypatch, universal_api28=True)
    with pytest.raises(ValueError, match="explicit universal production contract"):
        subject.exercise(peer.command, admitted, report_dir=tmp_path)
    assert not peer.calls


def test_transient_delayed_restart_after_task_manager_stop_cannot_pass_stopped_observation(tmp_path, monkeypatch):
    peer, admitted = guest(tmp_path, monkeypatch)
    clock, state = [0.0], {'taskStopped': False, 'reopened': None, 'responded': False}
    monkeypatch.setattr(subject.time, 'monotonic', lambda: clock[0])
    monkeypatch.setattr(subject.time, 'sleep', lambda seconds: clock.__setitem__(0, clock[0] + seconds))
    def command(*args, **kwargs):
        result = peer.command(*args, **kwargs)
        if args[2:6] == ('shell', 'cmd', 'activity', 'stop-app'):
            state['taskStopped'] = True
        if state['taskStopped'] and args[2:5] == ('shell', 'am', 'start'):
            state['reopened'] = clock[0]
        return result
    def request(*args, **kwargs):
        if state['reopened'] is not None and clock[0] - state['reopened'] >= 10 and not state['responded']:
            state['responded'] = True
            return 200, b'{}'
        return peer.request(*args, **kwargs)
    monkeypatch.setattr(subject, '_request', request)
    with pytest.raises(RuntimeError, match='listener running'):
        subject.exercise(command, admitted, report_dir=tmp_path)
    result = json.loads((tmp_path / 'apk-lifecycle.json').read_text())
    assert result['failure']['stage'] == 'task-manager-stop'
    assert 'task-manager-stop-remains-stopped' not in {case['name'] for case in result['cases']}


def test_home_must_leave_app_foreground_before_screen_off(tmp_path, monkeypatch):
    peer, admitted = guest(tmp_path, monkeypatch)
    def command(*args, **kwargs):
        result = peer.command(*args, **kwargs)
        if args[2:] == ('shell', 'dumpsys', 'activity', 'activities'):
            return 'topResumedActivity=ActivityRecord{abc u0 org.emulebb.android/.MainActivity t1}'
        return result
    with pytest.raises(RuntimeError, match='activity did not leave'):
        subject.exercise(command, admitted, report_dir=tmp_path)
    result = json.loads((tmp_path / 'apk-lifecycle.json').read_text())
    assert result['failure']['stage'] == 'screen-off-doze' and 'endurance' not in result
    assert not any(call[2:] == ('shell', 'input', 'keyevent', 'KEYCODE_SLEEP') for call in peer.calls)


@pytest.mark.parametrize("release_fails", [False, True])
def test_held_guest_display_released_before_sleep_and_doze(tmp_path, monkeypatch, release_fails):
    peer, admitted = guest(tmp_path, monkeypatch)
    events = []

    def release_display():
        events.append("release")
        if release_fails:
            raise RuntimeError("Display power setting did not change")

    def command(*args, **kwargs):
        for event in ("KEYCODE_HOME", "KEYCODE_SLEEP", "unplug", "force-idle"):
            if args[-1] == event:
                events.append(event)
        return peer.command(*args, **kwargs)

    if release_fails:
        with pytest.raises(RuntimeError, match="Display power"):
            subject.exercise(command, admitted, report_dir=tmp_path, release_display=release_display)
        report = json.loads((tmp_path / "apk-lifecycle.json").read_text())
        assert report["failure"]["stage"] == "screen-off-doze"
        assert events[-2:] == ["KEYCODE_HOME", "release"] and "KEYCODE_SLEEP" not in events
    else:
        result = subject.exercise(command, admitted, report_dir=tmp_path, release_display=release_display)
        assert result["status"] == "passed"
        assert events[-5:] == ["KEYCODE_HOME", "release", "KEYCODE_SLEEP", "unplug", "force-idle"]
    assert events.count("release") == 1


def test_screen_off_failure_retains_exact_substage_and_closed_adb_category(tmp_path, monkeypatch):
    from emule_test_harness.android_adb_failure import AdbOperationFailure
    peer, admitted = guest(tmp_path, monkeypatch)
    def command(*args, **kwargs):
        if args[2:] == ('shell', 'dumpsys', 'battery', 'unplug'):
            raise AdbOperationFailure(args[2:], exit_code=1, stderr='permission denied private',
                                      message='Owned Android ADB command failed')
        return peer.command(*args, **kwargs)
    with pytest.raises(RuntimeError, match='Owned Android ADB command failed'):
        subject.exercise(command, admitted, report_dir=tmp_path)
    result = json.loads((tmp_path / 'apk-lifecycle.json').read_text())
    assert result['failure']['stage'] == 'screen-off-doze'
    assert result['failure']['code'] == 'adb-command-failed' and result['failure']['substage'] == 'unplug'
    assert result['failure']['adb'] == {'operation': 'shell-dumpsys', 'reason': 'permission-denied', 'exitCategory': 'nonzero'}
    assert 'private' not in json.dumps(result)


@pytest.mark.parametrize('power_result', ['other', 'unknown', 'sleep\nprivate'])
def test_screen_off_rejects_any_nonexact_power_result(tmp_path, monkeypatch, power_result):
    peer, admitted = guest(tmp_path, monkeypatch)
    def command(*args, **kwargs):
        result = peer.command(*args, **kwargs)
        if args[2:] == ('shell', 'sh', '-c', subject.shlex.quote(subject.POWER_WAKEFULNESS_SCRIPT)):
            return power_result
        return result
    with pytest.raises(RuntimeError, match='sleeping device'):
        subject.exercise(command, admitted, report_dir=tmp_path)
    result = json.loads((tmp_path / 'apk-lifecycle.json').read_text())
    assert result['failure']['substage'] == 'check-power' and result['status'] == 'failed'
    assert 'screen-off-doze-observation' not in {case['name'] for case in result['cases']}
    assert 'private' not in json.dumps(result)


def _power_test_shell():
    """Use an Android-like pipefail shell, never Windows' WSL launcher."""
    import os
    import shutil
    if os.name != 'nt':
        return shutil.which('mksh') or shutil.which('bash')
    git = shutil.which('git')
    if git:
        candidate = Path(git).resolve().parent.parent / 'bin' / 'bash.exe'
        if candidate.is_file():
            return str(candidate)
    return None


@pytest.mark.parametrize('power,expected', [
    ('  mWakefulness=Asleep', 'sleep'), ('  mWakefulness=Dozing', 'sleep'),
    ('  mWakefulness=Awake', 'other'), ('  mWakefulness=Asleep-extra', 'other'),
    ('  mWakefulness=', 'other'), ('missing', 'unknown'),
    ('  mWakefulness=Asleep\n  mWakefulness=Dozing', 'unknown'),
    ('POWER MANAGER (dumpsys power)\nPower Manager State:\n  mWakefulness=Asleep\n'
     'Power Group User Activity:\ngroupId: 0\nmWakefulness=1\ngroupId: 1\nmWakefulness=0', 'sleep'),
    ('Power Manager State:\n  mWakefulness=Dozing\nPower Group User Activity:\ngroupId: 0\nmWakefulness=1', 'sleep'),
    ('Power Manager State:\n  mWakefulness=Awake\nPower Group User Activity:\ngroupId: 0\nmWakefulness=0', 'other'),
    ('Power Group User Activity:\ngroupId: 0\nmWakefulness=0', 'unknown'),
    ('  mWakefulness=Asleep\nmWakefulness=0\n  mWakefulness=Awake', 'unknown'),
])
def test_power_filter_executes_actual_shell_classifier(power, expected):
    import subprocess
    shell = _power_test_shell()
    if shell is None:
        pytest.skip('POSIX shell unavailable')
    script = ("dumpsys() { printf '%070000d\\n' 0; printf '%s\\n' " + subject.shlex.quote(power) +
              "; }; " + subject.POWER_WAKEFULNESS_SCRIPT)
    result = subprocess.run([shell, '-c', script], capture_output=True, text=True, timeout=10, check=False)
    assert result.returncode == 0 and result.stdout.strip() == expected
    assert len(result.stdout) < 16


@pytest.mark.parametrize('failure', ['dumpsys', 'awk', 'pipefail'])
def test_power_filter_propagates_command_failures_even_with_valid_looking_output(failure):
    import subprocess
    shell = _power_test_shell()
    if shell is None:
        pytest.skip('POSIX shell unavailable')
    prefix = ("dumpsys() { printf '%s\\n' '  mWakefulness=Asleep'; " +
              ('return 7;' if failure == 'dumpsys' else 'return 0;') + ' }; ')
    if failure == 'awk':
        prefix += 'awk() { return 9; }; '
    elif failure == 'pipefail':
        prefix += 'set() { return 2; }; '
    result = subprocess.run([shell, '-c', prefix + subject.POWER_WAKEFULNESS_SCRIPT],
                            capture_output=True, text=True, timeout=10, check=False)
    assert result.returncode != 0


@pytest.mark.parametrize("secure", [False, True])
def test_initial_owned_guest_wakes_and_dismisses_only_insecure_keyguard_before_ui_read(tmp_path, monkeypatch, secure):
    peer, admitted = guest(tmp_path, monkeypatch)
    display = {"awake": False, "locked": True, "firstUiRead": None}

    def command(*arguments, **kwargs):
        args = arguments[2:]
        result = peer.command(*arguments, **kwargs)
        if args == ("shell", "input", "keyevent", "KEYCODE_WAKEUP"):
            display["awake"] = True
        if args == ("shell", "wm", "dismiss-keyguard"):
            assert display["awake"], "normal wake must precede keyguard dismissal"
            display["locked"] = secure
        if args[:3] == ("shell", "am", "start"):
            assert display["awake"], "am start alone cannot establish display readiness"
        if args[:2] == ("shell", "cat") and "/emulebb-apk-ui-" in args[-1]:
            if display["firstUiRead"] is None:
                display["firstUiRead"] = (display["awake"], display["locked"])
            if display["locked"]:
                return '<hierarchy><node resource-id="com.android.systemui:id/keyguard_root_view"/></hierarchy>'
        return result

    if secure:
        with pytest.raises(subject.DeviceUiUnavailable, match="locked"):
            subject.exercise(command, admitted, report_dir=tmp_path)
        result = json.loads((tmp_path / "apk-lifecycle.json").read_text())
        assert result["runtimeExecution"] == "not-run"
        assert display["firstUiRead"] == (True, True)
        assert result["failure"]["visibilityRecovery"] == {
            "ran": False, "decision": "not-visibility-failure", "result": "not-run",
        }
        assert not any(call[2:5] == ("shell", "input", "tap") or call[2:5] == ("shell", "input", "swipe") for call in peer.calls)
    else:
        result = subject.exercise(command, admitted, report_dir=tmp_path)
        assert result["status"] == "passed" and display["firstUiRead"] == (True, False)
    initial_launch = next(index for index, call in enumerate(peer.calls) if call[2:5] == ("shell", "am", "start"))
    assert peer.calls[initial_launch - 2:initial_launch] == [
        (*subject.PREFIX, "shell", "input", "keyevent", "KEYCODE_WAKEUP"),
        (*subject.PREFIX, "shell", "wm", "dismiss-keyguard")]
    assert not any(call[2:5] == ("shell", "input", "text") for call in peer.calls)


@pytest.mark.parametrize(("channel", "api"), [
    *[("development", api) for api in range(31, 38)], ("stable", 37),
])
def test_lifecycle_uses_production_controls_and_persists_no_credentials(tmp_path, monkeypatch, channel, api):
    peer, admitted = guest(tmp_path, monkeypatch, channel=channel)
    peer.api = api
    result = subject.exercise(peer.command, admitted, report_dir=tmp_path)
    assert result["status"] == "passed"
    assert result["androidApiLevel"] == api
    assert result["versionCode"] == admitted["versionCode"]
    expected = [
        "installed-apk-identity", "fresh-setup", "authenticated-source-bound-readiness",
        "bundled-webui", "graceful-stop"]
    if api >= 33:
        expected.append("notification-denied-service-start")
    expected.append("all-files-denial-and-runtime-revocation")
    if api == 37:
        expected.append("android17-local-network-denial-and-revocation")
    expected.append("explicit-stop-remains-stopped")
    if api >= 33:
        expected.append("task-manager-stop-remains-stopped")
    expected.extend(["force-stop-remains-stopped", "restart", "screen-off-doze-observation"])
    assert [case["name"] for case in result["cases"]] == expected
    assert set(expected) == subject.required_apk_cases(api) - {
        "local-transfer-and-delivery-collision", "completed-delivery-survives-restart",
        "file-link-intents-and-webui-confirmation"}
    assert result["localTransfer"] == "not-run"
    assert result["physicalDevice"] == "not-run"
    assert result["endurance"]["samples"] == 3
    assert result["endurance"]["minimumSamples"] == subject.MIN_SCREEN_OFF_SAMPLES == 3
    assert result["endurance"]["minimumDwellSeconds"] == subject.MIN_SCREEN_OFF_DWELL_SECONDS == 60
    assert result["endurance"]["activityClosed"] is True
    assert not any(call[2:] == ("reboot",) for call in peer.calls)
    notification_ops = [call for call in peer.calls if "android.permission.POST_NOTIFICATIONS" in call]
    assert bool(notification_ops) is (api >= 33)
    assert any(call[2:6] == ("shell", "cmd", "activity", "stop-app") for call in peer.calls) is (api >= 33)
    assert result["endurance"]["observedSeconds"] == 60
    assert result["endurance"]["over24Hours"] is False
    assert peer.running is False
    assert any(call[2:4] == ("forward", "--remove") for call in peer.calls)
    for path in (tmp_path / "apk-progress.json", tmp_path / "apk-lifecycle.json"):
        assert peer.key not in path.read_text()


API33_POLICY = """WINDOW MANAGER POLICY STATE
  KeyguardServiceDelegate
    showing=false
    showingAndNotOccluded=true
    inputRestricted=false
    KeyguardStateMonitor
      mIsShowing=false
      mSimSecure=false
      mInputRestricted=false
      mTrusted=false
      mCurrentUserId=0
"""


@pytest.mark.parametrize("api", [33, 34, 35, 36, 37])
@pytest.mark.parametrize(("visibility", "permission", "expected_start"), [
    ("owned", "denied", True), ("delayed", "denied", True), ("recoverable", "denied", True),
    ("relocked", "denied", True), ("locked-policy", "denied", False), ("lost-owner", "denied", False),
    ("foreign", "denied", False), ("foreign-focus", "denied", False), ("mixed", "denied", False),
    ("locked", "denied", False), ("unconfirmed-launch", "denied", False),
    ("unknown-keyguard", "denied", False),
    ("restricted", "denied", False), ("ambiguous-monitor", "denied", False),
    ("owned", "granted", False), ("owned", "missing", False),
    ("owned", "granted-after-start", True),
])
def test_hosted_starts_after_notification_revoke_only_with_owned_ready_controls_and_denial(
        tmp_path, monkeypatch, api, visibility, permission, expected_start):
    peer, admitted = guest(tmp_path, monkeypatch, universal_api28=True, channel="stable")
    stub_modern_qualification(monkeypatch)
    peer.api = api
    admitted["origin"] = "github-actions"
    notification = "android.permission.POST_NOTIFICATIONS"
    if visibility == "recoverable":
        expected_start = api == 36
    display_steps = []
    after_revoke = False
    primary_reads = 0
    all_windows = False
    recovery_count = 0
    start_count = 0
    permission_checks = []

    def command(*arguments, **kwargs):
        nonlocal after_revoke, primary_reads, all_windows, recovery_count, start_count
        args = arguments[2:]
        if after_revoke and args == ("shell", "sh", "-c", subject.shlex.quote(subject.NOTIFICATION_POWER_SCRIPT)):
            return "mWakefulness=Awake\nmIsPowered=true\nmStayOn=false\nprivate-power-data"
        result = peer.command(*arguments, **kwargs)
        if args == ("shell", "pm", "revoke", subject.APPLICATION_ID, notification):
            assert not after_revoke
            after_revoke = True
        if args == ("shell", "pm", "grant", subject.APPLICATION_ID, notification):
            after_revoke = False
        if not after_revoke:
            return result
        if args == ("shell", "input", "keyevent", "KEYCODE_WAKEUP"):
            display_steps.append("wake")
        if args == ("shell", "wm", "dismiss-keyguard"):
            display_steps.append("dismiss")
        if args[:3] == ("shell", "am", "start"):
            display_steps.append("reopen")
            assert "-S" not in args
            return "Status: timeout\n" if visibility == "unconfirmed-launch" else "Status: ok\nprivate-launch-data"
        if args[:3] == ("shell", "uiautomator", "dump"):
            all_windows = "--windows" in args
            if all_windows:
                recovery_count += 1
        if args[:2] == ("shell", "cat"):
            owned = result if api >= 37 else result.replace("<node ", '<node package="org.emulebb.android" ')
            if all_windows:
                if visibility == "foreign-focus":
                    return ('<displays><display id="0"><window focused="true" type="TYPE_APPLICATION">'
                            '<hierarchy><node package="synthetic.foreign"/></hierarchy>'
                            '</window></display></displays>')
                return ('<displays><display id="0"><window focused="true" type="TYPE_APPLICATION">'
                        + owned.replace("<hierarchy>", '<hierarchy><node package="org.emulebb.android">')
                               .replace("</hierarchy>", "</node></hierarchy>")
                        + "</window></display></displays>")
            primary_reads += 1
            if (visibility in {"owned", "locked-policy", "restricted", "ambiguous-monitor"}
                    or (visibility == "delayed" and primary_reads >= 3)):
                return owned
            if visibility == "lost-owner" and not permission_checks:
                return owned
            if visibility == "relocked" and display_steps == ["wake", "dismiss", "reopen"]:
                return owned
            if visibility == "mixed":
                return owned.replace("</hierarchy>", '<node package="synthetic.foreign"/></hierarchy>')
            if visibility in {"locked", "relocked"}:
                return ('<hierarchy><node package="com.android.systemui" '
                        'resource-id="com.android.systemui:id/keyguard_root_view"/></hierarchy>')
            return '<hierarchy><node package="synthetic.foreign" text="private-overlay"/></hierarchy>'
        if args == ("shell", "dumpsys", "activity", "activities"):
            activity = "synthetic.foreign/.Overlay" if visibility == "foreign" else subject.APPLICATION_ID + "/.MainActivity"
            return f"topResumedActivity=ActivityRecord{{a u0 {activity} t1}}\n"
        if args == ("shell", "dumpsys", "window", "windows"):
            return f"Window #0 Window{{a u0 {subject.APPLICATION_ID}/{subject.APPLICATION_ID}.MainActivity}}:\n"
        if args == ("shell", "dumpsys", "window", "policy"):
            if visibility == "restricted":
                return API33_POLICY.replace("mInputRestricted=false", "mInputRestricted=true")
            if visibility == "ambiguous-monitor":
                return API33_POLICY + API33_POLICY
            if visibility == "locked-policy":
                return "mKeyguardShowing=true\n"
            if api == 33 and visibility != "unknown-keyguard":
                return API33_POLICY
            return "" if visibility == "unknown-keyguard" else "mKeyguardShowing=false\n"
        if args == ("shell", "pidof", subject.APPLICATION_ID):
            return "1234\n"
        if args == ("shell", "dumpsys", "package", subject.APPLICATION_ID):
            permission_checks.append(start_count)
            granted = permission == "granted" or (permission == "granted-after-start" and start_count)
            record = "" if permission == "missing" else f"        {notification}: granted={str(bool(granted)).lower()}\n"
            return result.replace(f"        {notification}: granted=false\n", record)
        if args[:4] == ("shell", "input", "tap", "50"):
            start_count += 1
        return result

    passed = expected_start and permission != "granted-after-start"
    options = {"report_dir": tmp_path, "universal_api28": True, "peer_payload": {},
               "rust_source": tmp_path, "adb": "adb", "child": {}, "qualify_file_links": True}
    if passed:
        result = subject.exercise(command, admitted, **options)
        assert result["status"] == "passed"
        assert permission_checks == [0, 1]
    else:
        with pytest.raises(RuntimeError):
            subject.exercise(command, admitted, **options)
        result = json.loads((tmp_path / "apk-lifecycle.json").read_text())
        assert result["failure"]["stage"] == "notification-denial"
        if api == 33 and visibility in {"restricted", "ambiguous-monitor"}:
            facts = result["failure"]["notificationVisibility"]
            assert facts["guard"] == "before-start" and facts["hierarchyOwner"] == "owned"
            if visibility == "restricted":
                assert facts["policySignal"] == "mInputRestricted" and facts["keyguard"] == "showing"
            else:
                assert facts["policySignal"] == "monitor-unavailable" and facts["keyguard"] == "unavailable"
                assert result["failure"]["code"] == "app-not-visible"
        if visibility in {"locked-policy", "locked", "lost-owner"}:
            facts = result["failure"]["notificationVisibility"]
            assert facts["wakefulness"] == "Awake" and facts["isPowered"] == "true" and facts["stayOn"] == "false"
            assert facts["resumed"] == "owned"
            if visibility == "locked-policy":
                assert facts["source"] == "window-policy" and facts["guard"] == "before-start"
                assert facts["policySignal"] == "mKeyguardShowing" and facts["hierarchyOwner"] == "owned"
            elif visibility == "locked":
                assert facts["source"] == "system-ui" and facts["guard"] == "wait-stopped"
                assert facts["hierarchyOwner"] == "other" and "policySignal" not in facts
            else:
                assert facts["source"] == "hierarchy" and facts["guard"] == "recheck-start"
        if permission != "denied":
            assert "notificationVisibility" not in result["failure"]
        assert "private-power-data" not in json.dumps(result)
    assert result["runtimeExecution"] == "executed"
    assert any(case["name"] == "notification-denied-service-start" for case in result["cases"]) is passed
    assert start_count == int(expected_start)
    assert display_steps == ["wake", "dismiss", "reopen"]
    assert bool(recovery_count) is (api == 36 and visibility in {"recoverable", "foreign-focus"})
    assert "private-launch-data" not in json.dumps(result) and "private-overlay" not in json.dumps(result)


@pytest.mark.parametrize("policy, signal", [
    ("  mShowingLockscreen=true\n  showingAndNotOccluded=false", "mShowingLockscreen"),
    ("mKeyguardShowing: true\nmKeyguardShowing=false", "mKeyguardShowing"),
    ("showingAndNotOccluded=true\nmKeyguardShowing=true", "multiple"),
    ("mKeyguardShowing=false\nunrelated=true", None),
])
def test_notification_keyguard_signal_preserves_every_positive_guard(policy, signal):
    ui = subject.ProductionUi(lambda *args: policy)
    assert ui._keyguard_signal() == signal


@pytest.mark.parametrize("policy, signal", [
    (API33_POLICY, None),
    (API33_POLICY + "  mKeyguardShowing=true\n", "mKeyguardShowing"),
    (API33_POLICY + "  mShowingLockscreen=true\n", "mShowingLockscreen"),
    (API33_POLICY.replace("mIsShowing=false", "mIsShowing=true"), "mIsShowing"),
    (API33_POLICY.replace("mInputRestricted=false", "mInputRestricted=true"), "mInputRestricted"),
    (API33_POLICY.replace("mCurrentUserId=0", "mCurrentUserId=1"), "monitor-unavailable"),
    (API33_POLICY.replace("mIsShowing=false", "mIsShowing=false\n      mIsShowing=true"), "monitor-unavailable"),
    (API33_POLICY.replace("mInputRestricted=false", "mInputRestricted=unknown"), "monitor-unavailable"),
    (API33_POLICY.replace("mIsShowing=false", "mIsShowing=false-extra"), "monitor-unavailable"),
    (API33_POLICY.replace("KeyguardStateMonitor", "another-service"), "monitor-unavailable"),
    (API33_POLICY.replace("KeyguardStateMonitor", "  KeyguardStateMonitor"), "monitor-unavailable"),
    (API33_POLICY.replace("mIsShowing", "  mIsShowing"), "monitor-unavailable"),
    (API33_POLICY.replace("KeyguardServiceDelegate", "another-service"), "monitor-unavailable"),
    (API33_POLICY + API33_POLICY, "monitor-unavailable"),
    (API33_POLICY.replace("      mCurrentUserId", "    unrelated\n      mCurrentUserId"), "monitor-unavailable"),
    ("showingAndNotOccluded=true\n", "monitor-unavailable"),
    ("", "monitor-unavailable"),
])
def test_hosted_api33_uses_live_user_zero_keyguard_and_input_callbacks(policy, signal):
    ui = subject.ProductionUi(lambda *args: policy)
    ui.hosted_api33 = True
    assert ui._keyguard_signal() == signal
    assert subject.ProductionUi(lambda *args: API33_POLICY)._keyguard_signal() == "showingAndNotOccluded"


def test_notification_power_filter_uses_only_global_fields_and_fixed_values():
    import subprocess
    shell = _power_test_shell()
    if shell is None:
        pytest.skip("POSIX shell unavailable")
    power = ("  mWakefulness=Awake\n  mIsPowered=true\n  mStayOn=false\n  mPrivate=private\n"
             "mWakefulness=0\n  mStayOn=private\n  mWakefulness=Asleep-private")
    script = ("dumpsys() { printf '%070000d\\n' 0; printf '%s\\n' " + subject.shlex.quote(power) +
              "; }; " + subject.NOTIFICATION_POWER_SCRIPT)
    raw = subprocess.run([shell, "-c", script], capture_output=True, text=True, check=True).stdout
    assert "private" not in raw and len(raw) < 128
    error = subject.DeviceUiUnavailable("device-locked", policy_signal="multiple")
    facts = subject._notification_visibility(error, lambda *args: raw)
    assert facts["isPowered"] == "true" and facts["policySignal"] == "multiple"
    assert "wakefulness" not in facts and "stayOn" not in facts


def test_notification_visibility_unavailable_diagnostics_do_not_replace_primary_failure():
    def unavailable(*args):
        raise RuntimeError("private-diagnostic")
    error = subject.DeviceUiUnavailable("device-locked", policy_signal="mShowingLockscreen")
    facts = subject._notification_visibility(error, unavailable)
    assert facts["source"] == "window-policy" and facts["keyguard"] == "unavailable"
    assert "wakefulness" not in facts and "private-diagnostic" not in json.dumps(facts)


@pytest.mark.parametrize(("visibility", "permission", "expected_taps"), [
    ("owned", "denied", 1), ("delayed", "denied", 1), ("disabled", "denied", 1), ("failed-state", "denied", 1),
    ("foreign", "denied", 0), ("mixed", "denied", 0), ("duplicate", "denied", 0),
    ("locked", "denied", 0), ("owned-becomes-foreign", "denied", 0),
    ("owned", "granted", 0), ("owned", "missing", 0),
])
def test_hosted_api37_requires_owned_visible_start_and_explicit_local_network_denial(
        tmp_path, monkeypatch, visibility, permission, expected_taps):
    peer, admitted = guest(tmp_path, monkeypatch, universal_api28=True, channel="stable")
    stub_modern_qualification(monkeypatch)
    peer.api = 37
    admitted["origin"] = "github-actions"
    local_network = "android.permission.ACCESS_LOCAL_NETWORK"
    case = {"revokes": 0, "reopens": 0, "reads": 0, "taps": 0, "permission_checks": 0, "denied": False}
    foreign = '<hierarchy><node package="synthetic.foreign" text="private-overlay"/></hierarchy>'
    listener_observations = set()

    def request(port, path, key=None):
        if case["denied"] and path == "/api/v1/app":
            listener_observations.add(case["taps"])
        return peer.request(port, path, key)

    monkeypatch.setattr(subject, "_request", request)

    def command(*arguments, **kwargs):
        args = arguments[2:]
        result = peer.command(*arguments, **kwargs)
        if args == ("shell", "pm", "revoke", subject.APPLICATION_ID, local_network):
            case["revokes"] += 1
            case["denied"] = True
        if args == ("shell", "pm", "grant", subject.APPLICATION_ID, local_network):
            case["denied"] = False
        if not case["denied"]:
            return result
        if args[:3] == ("shell", "am", "start"):
            case["reopens"] += 1
            assert "-S" not in args
        if args[:2] == ("shell", "cat"):
            case["reads"] += 1
            if visibility == "foreign" or (visibility == "delayed" and case["reads"] <= 4):
                return foreign
            if visibility == "mixed":
                return result.replace("</hierarchy>", foreign.removeprefix("<hierarchy>"))
            if visibility == "duplicate":
                return result.replace("</hierarchy>",
                    '<node package="org.emulebb.android" resource-id="org.emulebb.android:id/start_service"/></hierarchy>')
            if visibility == "disabled" and case["reads"] <= 2:
                return result.replace('id/start_service" enabled="true"', 'id/start_service" enabled="false"')
            if visibility == "failed-state":
                return result.replace('id/service_status" text="Stopped"', 'id/service_status" text="Failed"')
            if visibility == "owned-becomes-foreign" and case["permission_checks"]:
                return foreign
        if args == ("shell", "dumpsys", "window", "policy") and visibility == "locked":
            return "mKeyguardShowing=true\n"
        if args == ("shell", "dumpsys", "package", subject.APPLICATION_ID):
            case["permission_checks"] += 1
            if permission == "missing":
                return result.replace(local_network + ": granted=false", "")
            if permission == "granted":
                return result.replace(local_network + ": granted=false", local_network + ": granted=true")
        if args[:3] == ("shell", "input", "tap"):
            assert args[3] == "50"
            case["taps"] += 1
        assert args[:3] != ("shell", "input", "swipe")
        return result

    options = {"report_dir": tmp_path, "universal_api28": True, "peer_payload": {},
               "rust_source": tmp_path, "adb": "adb", "child": {}, "qualify_file_links": True}
    if expected_taps:
        result = subject.exercise(command, admitted, **options)
        assert result["status"] == "passed" and len(result["cases"]) == 16
        assert peer.local_allowed is True
        assert case["permission_checks"] == 1
        assert listener_observations == {0, 1}
    else:
        with pytest.raises(RuntimeError):
            subject.exercise(command, admitted, **options)
        result = json.loads((tmp_path / "apk-lifecycle.json").read_text())
        assert result["failure"]["stage"] == "local-network-revocation"
        assert peer.local_allowed is False
    assert case["revokes"] == case["reopens"] == 1
    assert case["taps"] == expected_taps
    assert result["runtimeExecution"] == "executed"
    assert any(c["name"] == "android17-local-network-denial-and-revocation" for c in result["cases"]) is bool(expected_taps)
    assert "private-overlay" not in json.dumps(result)


@pytest.mark.parametrize("details", ["Unknown command", "versionCode=41", "versionCode=42\nversionCode=43"])
def test_guest_does_not_claim_install_identity_for_missing_wrong_or_ambiguous_version(tmp_path, monkeypatch, details):
    peer, admitted = guest(tmp_path, monkeypatch)

    def command(*arguments, **kwargs):
        if arguments[2:] == ("shell", "dumpsys", "package", subject.APPLICATION_ID):
            return details
        return peer.command(*arguments, **kwargs)

    with pytest.raises(RuntimeError, match="Installed APK versionCode"):
        subject.exercise(command, admitted, report_dir=tmp_path)
    result = json.loads((tmp_path / "apk-lifecycle.json").read_text())
    assert result["runtimeExecution"] == "not-run" and result["cases"] == []
    assert not any(call[2:5] == ("shell", "am", "start") for call in peer.calls)


def test_slow_doze_requests_still_require_three_authenticated_samples_without_negative_sleep(tmp_path, monkeypatch):
    peer, admitted = guest(tmp_path, monkeypatch)
    request, advance = peer.request, subject.time.sleep
    samples, sleeps = [], []

    def slow_request(port, path, key=None):
        result = request(port, path, key)
        if key is not None and any(call[2:] == ("shell", "dumpsys", "deviceidle", "force-idle") for call in peer.calls):
            advance(65)
            samples.append(path)
        return result

    def sleep(seconds):
        assert seconds >= 0
        sleeps.append(seconds)
        advance(seconds)

    monkeypatch.setattr(subject, "_request", slow_request)
    monkeypatch.setattr(subject.time, "sleep", sleep)
    result = subject.exercise(peer.command, admitted, report_dir=tmp_path)
    assert result["status"] == "passed" and result["endurance"]["samples"] == 3
    assert result["endurance"]["observedSeconds"] == 195
    assert samples == ["/api/v1/app"] * 3 and 0 in sleeps


def test_successful_force_idle_command_is_not_enough_to_claim_doze(tmp_path, monkeypatch):
    peer, admitted = guest(tmp_path, monkeypatch)
    peer.doze_state = "ACTIVE"
    with pytest.raises(RuntimeError, match="actual deep idle"):
        subject.exercise(peer.command, admitted, report_dir=tmp_path)
    result = json.loads((tmp_path / "apk-lifecycle.json").read_text())
    assert result["status"] == "failed"
    assert "screen-off-doze-observation" not in [case["name"] for case in result["cases"]]


@pytest.mark.parametrize("exit_state", ["awake", "active"])
def test_dwell_does_not_pass_if_guest_leaves_screen_off_deep_doze(tmp_path, monkeypatch, exit_state):
    peer, admitted = guest(tmp_path, monkeypatch)
    polls = [0]

    def command(*arguments, **kwargs):
        args = arguments[2:]
        if args == ("shell", "dumpsys", "deviceidle", "get", "deep"):
            polls[0] += 1
            if polls[0] >= 3 and exit_state == "active":
                return "ACTIVE"
        if args == ("shell", "sh", "-c", subject.shlex.quote(subject.POWER_WAKEFULNESS_SCRIPT)) and polls[0] >= 3 and exit_state == "awake":
            return "other"
        return peer.command(*arguments, **kwargs)

    with pytest.raises(RuntimeError, match="deep idle|sleeping device"):
        subject.exercise(command, admitted, report_dir=tmp_path)
    result = json.loads((tmp_path / "apk-lifecycle.json").read_text())
    assert result["status"] == "failed" and result["endurance"]["observedSeconds"] == 0
    assert "screen-off-doze-observation" not in [case["name"] for case in result["cases"]]


@pytest.mark.parametrize("api", [31, 32, 33, 34, 35, 36, 37])
def test_permission_changes_that_close_activity_require_real_launcher_reopen(tmp_path, monkeypatch, api):
    peer, admitted = guest(tmp_path, monkeypatch)
    peer.api = api
    visible = [False]
    closures = []

    def command(*arguments, **kwargs):
        args = arguments[2:]
        permission_change = args[:3] in (("shell", "pm", "revoke"), ("shell", "pm", "grant"))
        storage_change = args[:3] == ("shell", "appops", "set")
        if permission_change or storage_change:
            visible[0] = False
            closures.append(args)
        if args[:3] == ("shell", "am", "start"):
            visible[0] = True
        if args[:2] == ("shell", "uiautomator"):
            assert visible[0], "The production activity must be reopened after permission changes"
        return peer.command(*arguments, **kwargs)

    result = subject.exercise(command, admitted, report_dir=tmp_path)
    assert result["status"] == "passed" and len(closures) >= (8 if api >= 33 else 5)


@pytest.mark.parametrize("failure", [None, "autostart", "invalid", "browser", "android-resolver", "modern-resolver", "enqueue", "browser-proof", "browser-timeout", "history-tail"])
@pytest.mark.parametrize("paged_history", [False, True])
def test_real_intent_dispatch_requires_user_start_and_explicit_browser_confirmation(tmp_path, monkeypatch, failure, paged_history):
    from emule_test_harness import rust_local_ed2k, rust_webui_live_proof
    peer, admitted = guest(tmp_path, monkeypatch)
    peer.intent_autostart = failure == "autostart"
    peer.accept_invalid = failure == "invalid"
    peer.browser = failure != "browser"
    baseline = [{"id": str(value), "hash": "b" * 32, "sizeBytes": 262144}
                for value in range(401 if paged_history else 1, 0, -1)]
    browser_calls = []
    resolver = {"android-resolver": "android/com.android.internal.app.ResolverActivity",
                "modern-resolver": "com.android.intentresolver/.ResolverActivity"}.get(failure)

    def command(*args, **kwargs):
        value = peer.command(*args, **kwargs)
        if resolver:
            if args[2:6] == ("shell", "cmd", "package", "resolve-activity") and "ed2k:" not in args[-1]:
                return resolver
            if args[2:6] == ("shell", "dumpsys", "activity", "activities"):
                # Even a visible resumed resolver must not count as a browser.
                return "mResumedActivity: " + resolver
        return value

    def request(base, method, route, key, body=None):
        from urllib.parse import parse_qs, urlsplit
        query = parse_qs(urlsplit(route).query)
        assert key == peer.key and method == "GET" and urlsplit(route).path == "/api/v1/downloads"
        assert query["view"] == ["all"] and query["limit"] == ["200"]
        rows = baseline + ([{"id": "402", "hash": "c" * 32, "sizeBytes": 1}]
                           if failure == "enqueue" and peer.pending_link else [])
        if failure == "history-tail" and peer.pending_link:
            rows = rows[:-1]
        rows = sorted(rows, key=lambda row: int(row["id"]), reverse=True)
        offset = int(query.get("cursor", ["0"])[0])
        more = offset + 200 < len(rows)
        return {"data": rows[offset:offset + 200],
                "meta": {"hasMore": more, "nextCursor": str(offset + 200) if more else None}}


    def browser(**kwargs):
        assert kwargs["api_key"] == peer.key and kwargs["file_hash"] == "00112233445566778899aabbccddeeff"
        assert kwargs["size_bytes"] == 1 and kwargs["identity"] == admitted["buildIdentity"]
        browser_calls.append(kwargs["link"])
        if failure == "browser-timeout":
            raise rust_webui_live_proof.FileLinkBrowserFailure("confirm", "file-link-browser-timeout")
        return {"status": "failed" if failure == "browser-proof" else "passed"}

    monkeypatch.setattr(rust_local_ed2k, "request_json", request)
    monkeypatch.setattr(rust_webui_live_proof, "run_file_link_browser_proof", browser)
    if failure:
        messages = {"autostart": "expected service state", "invalid": "malformed or unsupported",
                    "browser": "installed guest default browser", "enqueue": "silently changed", "history-tail": "silently changed",
                    "browser-proof": "did not finish cleanly", "browser-timeout": "confirmation proof failed",
                    "android-resolver": "installed guest default browser",
                    "modern-resolver": "installed guest default browser"}
        with pytest.raises(RuntimeError, match=messages[failure]):
            subject.exercise(command, admitted, report_dir=tmp_path, qualify_file_links=True)
        result = json.loads((tmp_path / "apk-lifecycle.json").read_text())
        assert result["status"] == result["fileLinks"]["status"] == "failed"
        if failure == "browser-timeout":
            assert result["failure"]["code"] == "file-link-browser-timeout"
            assert result["failure"]["fileLinkBrowser"] == {"phase": "confirm"}
        if resolver:
            assert not browser_calls
            assert "native-browser-dispatch-without-enqueue" not in {case["name"] for case in result["fileLinks"]["cases"]}
    else:
        result = subject.exercise(command, admitted, report_dir=tmp_path, qualify_file_links=True)
        assert result["status"] == result["fileLinks"]["status"] == "passed"
        assert len(browser_calls) == 1
        assert [case["name"] for case in result["fileLinks"]["cases"]] == [
            "os-file-link-resolution", "cold-file-link-without-autostart", "pending-and-repeated-intents-without-autostart",
            "malformed-and-nonfile-intents-rejected", "start-and-repeated-intents-without-enqueue",
            "native-browser-dispatch-without-enqueue", "bundled-webui-confirmation"]
        assert {case["name"] for case in result["fileLinks"]["cases"]} == subject.APK_FILE_LINK_CASES
    assert peer.key not in (tmp_path / "apk-lifecycle.json").read_text()


@pytest.mark.parametrize(("stage", "operation", "service_running", "projected_operation"), [
    ("file-link-stop-request", ("shell", "wm", "size"), True, "shell-wm-size"),
    ("file-link-stop-observe", ("shell", "wm", "size"), False, "shell-wm-size"),
    ("file-link-stop-observe", ("shell", "rm", "-f"), False, "shell-ui-snapshot-cleanup"),
    ("file-link-stop-observe", ("shell", "uiautomator", "dump"), False, "shell-uiautomator-dump"),
    ("file-link-resolve-activity", ("shell", "cmd", "package", "resolve-activity"), False, "device-command"),
])
def test_file_link_preflight_retains_the_failed_operation_stage(
        tmp_path, monkeypatch, stage, operation, service_running, projected_operation):
    from emule_test_harness import rust_local_ed2k

    peer, admitted = guest(tmp_path, monkeypatch)
    peer.api = 32
    file_link_started = False
    failures = 0
    injected_failures = 3 if projected_operation == "shell-uiautomator-dump" else 1
    failed_path = None
    private = "synthetic-private-output ed2k://fixture /private/android/path"

    def downloads(*args, **kwargs):
        nonlocal file_link_started
        file_link_started = True
        return {"data": [], "meta": {"hasMore": False, "nextCursor": None}}

    def command(*arguments, **kwargs):
        nonlocal failures, failed_path
        args = arguments[2:]
        if (file_link_started and failures < injected_failures and peer.running is service_running
                and args[:len(operation)] == operation):
            failures += 1
            failed_path = next((argument for argument in args if argument.startswith("/data/local/tmp/")), None)
            raise AdbOperationFailure(args, exit_code=1, stderr=private, message="Owned Android ADB command failed")
        return peer.command(*arguments, **kwargs)

    monkeypatch.setattr(rust_local_ed2k, "request_json", downloads)
    with pytest.raises(AdbOperationFailure):
        subject.exercise(command, admitted, report_dir=tmp_path, qualify_file_links=True)

    raw = (tmp_path / "apk-lifecycle.json").read_text(encoding="utf-8")
    failure = json.loads(raw)["failure"]
    assert failures == injected_failures
    assert failure["stage"] == stage and stage in subject.APK_LIFECYCLE_STAGES
    assert failure["code"] == "adb-command-failed"
    assert failure["adb"] == {"exitCategory": "nonzero", "operation": projected_operation,
                              "reason": "unclassified-command-failure"}
    assert not any(args[2:5] == ("shell", "am", "start") and "-d" in args for args in peer.calls)
    assert all(value not in raw for value in private.split())
    assert failed_path is None or failed_path not in raw


@pytest.mark.parametrize("arguments", [
    ("shell", "wm", "size", "320x240"),
    ("shell", "rm", "-f", "/data/local/tmp/synthetic-private.xml"),
    ("shell", "uiautomator", "events"),
])
def test_other_adb_commands_keep_the_generic_failure_category(arguments):
    failure = AdbOperationFailure(arguments, exit_code=1, stderr="private native output")
    assert failure.safe_failure == {
        "operation": "device-command", "reason": "unclassified-command-failure", "exitCode": 1,
    }
    assert "private" not in str(failure)


def stub_modern_qualification(monkeypatch):
    from emule_test_harness import android_apk_peer, rust_local_ed2k, rust_webui_live_proof
    digest = "d" * 64
    monkeypatch.setattr(android_apk_peer, "transfer_proof", lambda *args, **kwargs: {
        "status": "passed", "sha256": digest, "completedDeliverySurvivesRestart": True})
    monkeypatch.setattr(android_apk_peer, "guest_sha256", lambda *args: digest)
    monkeypatch.setattr(rust_local_ed2k, "request_json", lambda *args, **kwargs: {"data": [], "meta": {"hasMore": False, "nextCursor": None}})
    monkeypatch.setattr(rust_webui_live_proof, "run_file_link_browser_proof", lambda **kwargs: {"status": "passed"})


@pytest.mark.parametrize("api", [31, 32, 33, 34, 35, 36, 37])
@pytest.mark.parametrize("universal_api28", [False, True])
def test_full_official_path_matches_source_owned_case_contract(tmp_path, monkeypatch, api, universal_api28):
    peer, admitted = guest(tmp_path, monkeypatch, universal_api28=universal_api28)
    peer.api = api
    stub_modern_qualification(monkeypatch)
    result = subject.exercise(peer.command, admitted, report_dir=tmp_path, peer_payload={},
                              rust_source=tmp_path, adb="adb", child={}, qualify_file_links=True,
                              universal_api28=universal_api28)
    assert result["status"] == "passed"
    if universal_api28:
        assert result["qualificationMode"] == "modern-full" and result["runtimeAbi"] == "x86_64"
    assert {case["name"] for case in result["cases"]} == subject.required_apk_cases(api)
    assert len(result["cases"]) == len(subject.required_apk_cases(api))


def test_scrollable_production_ui_does_not_require_controls_in_one_viewport(tmp_path, monkeypatch):
    import xml.etree.ElementTree as ET
    peer, admitted = guest(tmp_path, monkeypatch)
    viewport = [0]

    def scrolling_command(*args, **kwargs):
        raw = peer.command(*args, **kwargs)
        if args[2:5] == ("shell", "input", "swipe"):
            viewport[0] = 1 if int(args[8]) < int(args[6]) else 0
        if args[2:4] == ("shell", "cat") and args[4] != "/proc/sys/kernel/random/boot_id":
            root = ET.fromstring(raw)
            visible = {"service_status", "api_key"} if viewport[0] == 0 else {"start_service", "stop_service"}
            for node in list(root):
                if node.get("resource-id", "").split("/")[-1] not in visible:
                    root.remove(node)
            return ET.tostring(root, encoding="unicode")
        return raw

    result = subject.exercise(scrolling_command, admitted, report_dir=tmp_path)
    assert result["status"] == "passed"
    assert any(call[2:5] == ("shell", "input", "swipe") for call in peer.calls)


def test_transfer_and_restart_verdicts_use_actual_peer_fixture_result(tmp_path, monkeypatch):
    from emule_test_harness import android_apk_peer
    peer, admitted = guest(tmp_path, monkeypatch)
    calls = []
    digest = "d" * 64
    delivered = "/storage/emulated/0/Download/Android Sample (1).bin"

    def transfer(command, payload, **kwargs):
        assert kwargs["api_key"] == peer.key
        assert kwargs["apk_port"] == 12345
        kwargs["restart_service"]()
        calls.append(payload)
        return {"status": "passed", "sha256": digest, "completedDeliverySurvivesRestart": True, "collisionPreserved": True}

    monkeypatch.setattr(android_apk_peer, "transfer_proof", transfer)
    monkeypatch.setattr(android_apk_peer, "guest_sha256", lambda command, path: digest if path == delivered else None)
    result = subject.exercise(peer.command, admitted, report_dir=tmp_path, peer_payload={"sourceRevision": SOURCE},
                              rust_source=tmp_path, adb="owned-adb", child={})
    assert calls == [{"sourceRevision": SOURCE}]
    assert result["localTransfer"]["status"] == "passed"
    assert {"local-transfer-and-delivery-collision", "completed-delivery-survives-restart"} <= {case["name"] for case in result["cases"]}
    assert peer.key not in json.dumps(result)


def test_failed_authentication_cleans_up_without_claiming_runtime_success(tmp_path, monkeypatch):
    peer, admitted = guest(tmp_path, monkeypatch)
    peer.allow_unauthenticated = True
    with pytest.raises(RuntimeError, match="require authentication"):
        subject.exercise(peer.command, admitted, report_dir=tmp_path)
    receipt = json.loads((tmp_path / "apk-lifecycle.json").read_text())
    assert receipt["status"] == "failed"
    assert receipt["runtimeExecution"] == "not-run"
    assert "authenticated-source-bound-readiness" not in [case["name"] for case in receipt["cases"]]
    assert peer.key not in json.dumps(receipt)
    assert peer.running is False
    assert any(call[2:4] == ("forward", "--remove") for call in peer.calls)


def test_install_failure_does_not_claim_execution_and_still_writes_receipt(tmp_path, monkeypatch):
    peer, admitted = guest(tmp_path, monkeypatch)

    def broken_install(*args, **kwargs):
        if args[2] == "install":
            raise RuntimeError("installation failed")
        return peer.command(*args, **kwargs)

    with pytest.raises(RuntimeError, match="installation failed"):
        subject.exercise(broken_install, admitted, report_dir=tmp_path)
    result = json.loads((tmp_path / "apk-lifecycle.json").read_text())
    assert result["runtimeExecution"] == "not-run"
    assert result["status"] == "failed"
    assert not result["cases"]
    assert result["failure"] == {"stage": "install", "code": "other"}


@pytest.mark.parametrize("arguments,stage", [
    (("appops", "set", subject.APPLICATION_ID, "MANAGE_EXTERNAL_STORAGE", "allow"), "all-files-access"),
    (("pm", "grant", subject.APPLICATION_ID, "android.permission.POST_NOTIFICATIONS"), "notification-permission"),
    (("getprop", "ro.build.version.sdk"), "android-api"),
    (("dumpsys", "deviceidle", "whitelist", "+" + subject.APPLICATION_ID), "battery-exemption"),
    (("input", "keyevent", "KEYCODE_WAKEUP"), "wake-display"),
    (("wm", "dismiss-keyguard"), "dismiss-keyguard"),
    (("am", "start", "-W", "-n", subject.APPLICATION_ID + "/.MainActivity"), "launch-main"),
])
def test_fresh_setup_command_failure_records_exact_stage_without_private_text(tmp_path, monkeypatch, arguments, stage):
    peer, admitted = guest(tmp_path, monkeypatch)
    private = "synthetic-private-command-and-key-value"

    def command(*args, **kwargs):
        if args[2:] == ("shell", *arguments):
            raise RuntimeError(private)
        if args[2:5] == ("shell", "am", "force-stop"):
            raise RuntimeError("synthetic-private-cleanup-value")
        return peer.command(*args, **kwargs)

    with pytest.raises(RuntimeError, match=private):
        subject.exercise(command, admitted, report_dir=tmp_path)
    result = json.loads((tmp_path / "apk-lifecycle.json").read_text())
    assert result["failure"] == {"stage": stage, "code": "other"}
    assert result["runtimeExecution"] == "not-run"
    assert result["cases"] == [{"name": "installed-apk-identity", "status": "passed"}]
    assert result["cleanupErrors"] == [{"action": "force-stop", "errorType": "RuntimeError"}]
    assert "synthetic-private" not in json.dumps(result) and peer.key not in json.dumps(result)
    assert any(call[2:5] == ("shell", "dumpsys", "battery") for call in peer.calls)


@pytest.mark.parametrize("operation", ["grant", "reopen", "start", "wait-running", "authentication"])
def test_post_revocation_failure_identifies_actual_restoration_operation(tmp_path, monkeypatch, operation):
    peer, admitted = guest(tmp_path, monkeypatch)
    grants = [0]
    private = "synthetic-private-restoration-error"
    click, wait, request = subject.ProductionUi.click, subject.ProductionUi.wait_state, peer.request

    def fail_if(target):
        if grants[0] == 3 and operation == target:
            raise RuntimeError(private)

    def command(*args, **kwargs):
        if args[2:] == ("shell", "appops", "set", subject.APPLICATION_ID, "MANAGE_EXTERNAL_STORAGE", "allow"):
            grants[0] += 1
            fail_if("grant")
        if args[2:5] == ("shell", "am", "start"):
            fail_if("reopen")
        return peer.command(*args, **kwargs)

    def clicking(ui, name):
        if name == "start_service":
            fail_if("start")
        return click(ui, name)

    def waiting(ui, expected, **kwargs):
        if expected == "Running":
            fail_if("wait-running")
        return wait(ui, expected, **kwargs)

    def requesting(port, path, key=None):
        if key is not None:
            fail_if("authentication")
        return request(port, path, key)

    monkeypatch.setattr(subject.ProductionUi, "click", clicking)
    monkeypatch.setattr(subject.ProductionUi, "wait_state", waiting)
    monkeypatch.setattr(subject, "_request", requesting)
    with pytest.raises(RuntimeError, match=private):
        subject.exercise(command, admitted, report_dir=tmp_path)
    result = json.loads((tmp_path / "apk-lifecycle.json").read_text())
    failure = result["failure"]
    assert failure["stage"] == "all-files-restoration-" + operation and failure["code"] == "other"
    assert failure["servicePhase"] in subject.SETUP_SERVICE_PHASES
    assert set(failure["controls"]) == subject.SETUP_CONTROL_NAMES
    assert result["runtimeExecution"] == "executed" and len(result["cases"]) == 7
    assert result["cases"][-1]["name"] == "all-files-denial-and-runtime-revocation"
    assert private not in json.dumps(result) and peer.key not in json.dumps(result)


@pytest.mark.parametrize("phase", ["Stopped", "Starting", "Running", "Stopping", "Failed", "synthetic-private-phase"])
def test_ui_observation_retains_only_known_controls_booleans_and_service_phase(phase):
    private = "synthetic-private-key-value"
    xml = ('<hierarchy><node resource-id="org.emulebb.android:id/service_status" text="' + phase + '"/>'
           '<node resource-id="org.emulebb.android:id/api_key" text="' + private + '" enabled="true"/>'
           '<node resource-id="org.emulebb.android:id/unknown_private" text="' + private + '"/></hierarchy>')
    ui = subject.ProductionUi(lambda *args: xml if args[-2:-1] == ("cat",) else "")
    ui.inspect()
    observed = ui.setup_observation
    assert observed["controls"] == {"service_status": {"present": True, "enabled": False},
                                    "api_key": {"present": True, "enabled": True}}
    assert observed.get("servicePhase") == (phase if phase in subject.SETUP_SERVICE_PHASES else None)
    assert "synthetic-private" not in json.dumps(observed)


@pytest.mark.parametrize("error,code", [
    (RuntimeError("Owned Android ADB command failed"), "adb-command-failed"),
    (subject.DeviceUiUnavailable("device-locked"), "device-locked"),
    (subject.DeviceUiUnavailable("app-not-visible"), "app-not-visible"),
    (RuntimeError("APK required control remains disabled: api_key"), "control-disabled"),
    (RuntimeError("APK required control is not reachable: api_key"), "control-unreachable"),
    (RuntimeError("APK did not reach expected service state: Running"), "expected-state-not-reached"),
    (RuntimeError("APK UI must expose a valid generated API key"), "invalid-generated-key"),
    (RuntimeError("synthetic-private-error"), "other"),
])
def test_lifecycle_failure_codes_are_closed_and_never_copy_exception_text(error, code):
    result = subject._lifecycle_failure(error, "read-api-key", {})
    assert result == {"stage": "read-api-key", "code": code}
    assert code in subject.APK_LIFECYCLE_FAILURE_CODES


@pytest.mark.parametrize("fault,stage,code", [
    ("disabled-key", "read-api-key", "control-disabled"),
    ("invalid-key", "validate-api-key", "invalid-generated-key"),
    ("failed-state", "wait-stopped", "expected-state-not-reached"),
])
def test_fresh_ui_admission_failure_keeps_actual_stage_and_safe_observation(tmp_path, monkeypatch, fault, stage, code):
    import xml.etree.ElementTree as ET
    peer, admitted = guest(tmp_path, monkeypatch)

    def command(*args, **kwargs):
        raw = peer.command(*args, **kwargs)
        if args[2:4] == ("shell", "cat") and "/emulebb-apk-ui-" in args[-1]:
            root = ET.fromstring(raw)
            for node in root:
                name = node.get("resource-id", "").split("/")[-1]
                if name == "api_key" and fault == "disabled-key":
                    node.set("enabled", "false")
                elif name == "api_key" and fault == "invalid-key":
                    node.set("text", "bad")
                elif name == "service_status" and fault == "failed-state":
                    node.set("text", "Failed")
            return ET.tostring(root, encoding="unicode")
        return raw

    with pytest.raises(RuntimeError):
        subject.exercise(command, admitted, report_dir=tmp_path)
    result = json.loads((tmp_path / "apk-lifecycle.json").read_text())
    assert result["failure"]["stage"] == stage and result["failure"]["code"] == code
    assert result["failure"]["servicePhase"] == ("Failed" if fault == "failed-state" else "Stopped")
    assert result["failure"]["controls"]["api_key"] == {"present": True, "enabled": fault != "disabled-key"}
    assert result["runtimeExecution"] == "not-run" and len(result["cases"]) == 1
    assert peer.key not in json.dumps(result)


@pytest.mark.parametrize("ime", ["true", "false", "unknown", "ambiguous", "oversize", "query-failed"])
@pytest.mark.parametrize("moves", [False, True])
def test_failed_navigation_records_numeric_progress_and_only_unambiguous_ime_visibility(ime, moves):
    calls = []
    scrolls = [0]
    private = "synthetic-private-ui-and-ime-text"

    def command(*args):
        call = args[2:]
        calls.append(call)
        if call == ("shell", "wm", "size"):
            return "Physical size: 1080x1920"
        if call[:3] == ("shell", "input", "swipe"):
            scrolls[0] += 1
        if call[:2] == ("shell", "cat"):
            # Moving bounds demonstrate scroll progress without retaining text.
            y = 100 + (scrolls[0] if moves else 0)
            return ('<hierarchy><node class="android.widget.ScrollView" package="org.emulebb.android" bounds="[0,24][1080,1800]">'
                    '<node resource-id="org.emulebb.android:id/service_status" text="Stopped" bounds="[0,' + str(y) + '][500,200]"/>'
                    '<node text="' + private + '"/></node></hierarchy>')
        if call == ("shell", "dumpsys", "input_method"):
            if ime == "query-failed":
                raise RuntimeError(private)
            if ime == "oversize":
                return "mInputShown=true " + "x" * 65536
            if ime == "ambiguous":
                return "mInputShown=true mInputShown=false " + private
            return "mInputShown=" + ime + " " + private
        return ""

    ui = subject.ProductionUi(command)
    with pytest.raises(RuntimeError, match="not reachable"):
        ui.find("start_service", enabled=True)
    facts = ui.failure_navigation()
    assert facts["control"] == "start_service" and facts["control"] in subject.APK_NAVIGATION_CONTROLS
    assert facts["displayBounds"] == [0, 0, 1080, 1920]
    assert facts["scrollBounds"] == [0, 24, 1080, 1800]
    x = 540 if moves else 810
    assert facts["lastGesture"] == [x, 468, x, 1356]
    assert {field: facts[field] for field in ("forwardAttempts", "backwardAttempts", "forwardProgress", "backwardProgress")} == {
        "forwardAttempts": 6, "backwardAttempts": 6,
        "forwardProgress": 6 if moves else 0, "backwardProgress": 6 if moves else 0}
    assert facts.get("imeVisible") == ({"true": True, "false": False}.get(ime))
    assert private not in json.dumps(facts)
    assert not any(call[:3] == ("shell", "input", "tap") for call in calls)


def test_start_after_force_stop_uses_another_scroll_lane_when_center_does_not_move():
    gestures = []
    taps = []
    reached = False

    def command(*args):
        nonlocal reached
        call = args[2:]
        if call == ("shell", "wm", "size"):
            return "Physical size: 1080x1920"
        if call[:3] == ("shell", "input", "swipe"):
            gesture = tuple(map(int, call[3:7]))
            gestures.append(gesture)
            reached = gesture == (330, 1290, 330, 430)
        if call[:3] == ("shell", "input", "tap"):
            taps.append(tuple(map(int, call[3:])))
        if call[:2] == ("shell", "cat"):
            start = ('<node package="org.emulebb.android" resource-id="org.emulebb.android:id/start_service" '
                     'enabled="true" bounds="[200,1000][800,1100]"/>') if reached else ""
            return ('<hierarchy><node class="android.widget.ScrollView" package="org.emulebb.android" '
                    'scrollable="true" bounds="[120,0][960,1720]">'
                    '<node package="org.emulebb.android" resource-id="org.emulebb.android:id/service_status" '
                    'text="Stopped" enabled="true" bounds="[200,80][800,160]"/>' + start + '</node></hierarchy>')
        return ""

    ui = subject.ProductionUi(command)
    ui.click("start_service")
    assert gestures == [(540, 1290, 540, 430), (330, 1290, 330, 430)]
    assert taps == [(500, 1050)]
    assert ui.navigation["forwardProgress"] == 1


def test_start_after_stalled_touch_lanes_uses_supported_discrete_scroll():
    inputs = []
    reached = False

    def command(*args):
        nonlocal reached
        call = args[2:]
        if call == ("shell", "wm", "size"):
            return "Physical size: 1080x1920"
        if call == ("shell", "input", "help"):
            return "scroll <x> <y> [axis_value] (for pointer-based sources)"
        if call[:2] == ("shell", "input"):
            inputs.append(call[2:])
            reached |= call[2:4] == ("mouse", "scroll")
        if call[:2] == ("shell", "cat"):
            start = ('<node package="org.emulebb.android" resource-id="org.emulebb.android:id/start_service" '
                     'enabled="true" bounds="[200,1000][800,1100]"/>') if reached else ""
            return ('<hierarchy><node class="android.widget.ScrollView" package="org.emulebb.android" '
                    'scrollable="true" bounds="[120,0][960,1720]">'
                    '<node package="org.emulebb.android" resource-id="org.emulebb.android:id/service_status" '
                    'text="Stopped" enabled="true" bounds="[200,80][800,160]"/>' + start + '</node></hierarchy>')
        return ""

    ui = subject.ProductionUi(command)
    ui.click("start_service")
    assert inputs == [
        ("swipe", "540", "1290", "540", "430", "250"),
        ("swipe", "330", "1290", "330", "430", "250"),
        ("mouse", "scroll", "750", "860", "--axis", "VSCROLL,-6"),
        ("tap", "500", "1050"),
    ]
    assert ui.navigation["forwardProgress"] == 1


@pytest.mark.parametrize('focus,expected', [
    ('bind_addr', 'bind_addr'), ('api_key', 'api_key'), ('unknown_private', 'other-owned'),
    ('none', 'none'), ('duplicate', 'ambiguous'),
])
@pytest.mark.parametrize('ime,expected_ime', [
    ('true', 'shown'), ('false', 'hidden'), ('ambiguous', 'ambiguous'),
    ('oversize', 'oversize'), ('adb-bound', 'oversize'), ('missing', 'unavailable'),
])
def test_navigation_failure_classifies_owned_focus_scroll_and_ime_without_text(focus, expected, ime, expected_ime):
    private = 'synthetic-private-key-and-xml'
    focused = '' if focus == 'none' else (
        '<node package="org.emulebb.android" resource-id="org.emulebb.android:id/' +
        ('bind_addr' if focus == 'duplicate' else focus) + '" focused="true" text="' + private + '"/>')
    if focus == 'duplicate':
        focused += '<node package="org.emulebb.android" resource-id="org.emulebb.android:id/api_key" focused="true"/>'
    hierarchy = ('<hierarchy><node package="org.emulebb.android" class="android.widget.ScrollView" '
                 'scrollable="true" bounds="[0,0][1080,1920]">' + focused + '</node></hierarchy>')
    def command(*args):
        if args[-2:-1] == ('cat',):
            return hierarchy
        if args[-2:] == ('dumpsys', 'input_method'):
            if ime == 'adb-bound':
                raise AdbOperationFailure(('shell', 'dumpsys'), output_bound=True)
            if ime == 'oversize':
                return 'x' * 65537
            if ime == 'ambiguous':
                return 'mInputShown=true\nmInputShown=false'
            return 'mInputShown=' + ime if ime in {'true', 'false'} else private
        return ''
    ui = subject.ProductionUi(command)
    ui.navigation = {'control': 'start_service'}
    ui.inspect()
    facts = ui.failure_navigation()
    assert facts['focusedControl'] == expected and facts['scrollable'] is True
    assert facts['imeInputShown'] == expected_ime
    assert private not in json.dumps(facts)


@pytest.mark.parametrize("reason,failed_reads,expected_attempts", [
    ("missing-file", 1, 2),
    ("missing-file", 3, 3),
    ("permission-denied", 1, 1),
])
def test_browser_return_retries_only_missing_fresh_hierarchy(monkeypatch, reason, failed_reads, expected_attempts):
    calls = []
    reads = 0
    missing = "No such file or directory" if reason == "missing-file" else "Permission denied"
    sleeps = []
    monkeypatch.setattr(subject.time, "sleep", sleeps.append)

    def command(*args):
        nonlocal reads
        call = args[2:]
        calls.append(call)
        if call[:2] == ("shell", "cat"):
            reads += 1
            if reads <= failed_reads:
                raise AdbOperationFailure(call, exit_code=1, stderr=missing)
            return "<hierarchy/>"
        return ""

    ui = subject.ProductionUi(command)
    if failed_reads < expected_attempts:
        assert ui._hierarchy() == "<hierarchy/>"
    else:
        with pytest.raises(AdbOperationFailure, match=reason):
            ui._hierarchy()
    assert calls == [("shell", "rm", "-f", ui.path), ("shell", "uiautomator", "dump", ui.path),
                     ("shell", "cat", ui.path)] * expected_attempts
    assert sleeps == [0.25] * (expected_attempts - 1)


@pytest.mark.parametrize("all_windows", [False, True])
@pytest.mark.parametrize("outcomes,expected", [
    (["dump", "fresh"], "fresh"),
    (["missing", "dump", "fresh"], "fresh"),
    (["dump", "missing", "dump"], "unclassified-command-failure"),
    (["dump", "dump", "dump"], "unclassified-command-failure"),
    (["denied"], "permission-denied"),
    (["offline"], "device-offline"),
    (["signal"], "unclassified-command-failure"),
    (["no-status"], "unclassified-command-failure"),
    (["read"], "unclassified-command-failure"),
])
def test_hierarchy_retries_only_incomplete_observations_with_one_budget(monkeypatch, all_windows, outcomes, expected):
    sleeps, pending = [], list(outcomes)
    monkeypatch.setattr(subject.time, "sleep", sleeps.append)
    snapshot = "stale"
    invalidations = 0

    def command(*args, **kwargs):
        nonlocal snapshot, invalidations
        call = args[2:]
        if call == ("shell", "rm", "-f", ui.path):
            invalidations += 1
            snapshot = None
        elif call[:3] == ("shell", "uiautomator", "dump"):
            assert snapshot is None and call[-1] == ui.path
            assert ("--windows" in call) == all_windows
            snapshot = pending.pop(0)
            if snapshot in {"dump", "denied", "offline", "signal", "no-status"}:
                detail = {"denied": "Permission denied", "offline": "device offline"}.get(snapshot, "unknown")
                code = {"signal": -9, "no-status": None}.get(snapshot, 1)
                raise AdbOperationFailure(call, exit_code=code, stderr=detail)
        else:
            assert call == ("shell", "cat", ui.path)
            assert snapshot in {"missing", "read", "fresh"}
            if snapshot != "fresh":
                detail = "No such file or directory" if snapshot == "missing" else "unknown"
                raise AdbOperationFailure(call, exit_code=1, stderr=detail)
            return "<hierarchy/>"
        return ""

    ui = subject.ProductionUi(command)
    if expected == "fresh":
        assert ui._hierarchy(all_windows=all_windows) == "<hierarchy/>"
    else:
        with pytest.raises(AdbOperationFailure, match=expected):
            ui._hierarchy(all_windows=all_windows)
    assert not pending and invalidations == len(outcomes)
    assert sleeps == [0.25] * (len(outcomes) - 1)


@pytest.mark.parametrize("fault", ["null-root", "idle-timeout", "silent-no-write", "partial-write", "invalidation-failed", None])
def test_each_hierarchy_requires_a_fresh_owned_dump_before_controls_can_authorize_a_tap(fault):
    files, calls = {}, []
    old = ('<hierarchy><node resource-id="org.emulebb.android:id/service_status" text="Stopped"/>'
           '<node resource-id="org.emulebb.android:id/start_service" enabled="true" bounds="[50,500][150,600]"/>'
           '<node resource-id="org.emulebb.android:id/api_key" text="synthetic-private-old-key"/></hierarchy>')
    fresh = old.replace("[50,500][150,600]", "[300,500][400,600]").replace("old-key", "fresh-key")

    def command(*args):
        call = args[2:]
        calls.append(call)
        if call == ("shell", "wm", "size"):
            return "Physical size: 1080x1920"
        if call[:3] == ("shell", "rm", "-f"):
            assert call == ("shell", "rm", "-f", ui.path)
            if fault == "invalidation-failed":
                raise RuntimeError("Owned Android ADB command failed")
            files.pop(ui.path, None)
        if call[:3] == ("shell", "uiautomator", "dump"):
            assert ui.path not in files, "each dump must invalidate its previous owned hierarchy"
            if fault == "null-root":
                return "ERROR: null root node returned by UiTestAutomationBridge."
            if fault == "idle-timeout":
                return "ERROR: could not get idle state."
            if fault == "silent-no-write":
                return ""
            files[ui.path] = "<hierarchy>" if fault == "partial-write" else fresh
            return "UI hierchary dumped to: " + ui.path
        if call[:2] == ("shell", "cat"):
            if ui.path not in files:
                raise RuntimeError("Owned Android ADB command failed")
            return files[ui.path]
        return ""

    ui = subject.ProductionUi(command)
    files[ui.path] = old
    if fault is not None:
        with pytest.raises(RuntimeError, match="ADB command failed|dump is malformed"):
            ui.click("start_service")
        assert not any(call[:3] == ("shell", "input", "tap") for call in calls)
        assert ui.setup_observation == {"networkWait": {"state": "unavailable"}}
        if fault == "invalidation-failed":
            assert files[ui.path] == old
            assert not any(call[:2] in {("shell", "cat"), ("shell", "uiautomator")} for call in calls)
        else:
            assert files.get(ui.path) != old
    else:
        ui.click("start_service")
        assert ("shell", "input", "tap", "350", "550") in calls
        dumps = [index for index, call in enumerate(calls) if call[:3] == ("shell", "uiautomator", "dump")]
        assert len(dumps) == 2 and all(calls[index - 1] == ("shell", "rm", "-f", ui.path) for index in dumps)
    assert "synthetic-private" not in json.dumps(ui.setup_observation)


def test_initial_visibility_facts_do_not_retain_unrelated_values():
    docs = {('dumpsys', 'activity', 'activities'): 'topResumedActivity=ActivityRecord{a u0 org.emulebb.android/.MainActivity t1}\n',
            ('dumpsys', 'window', 'windows'): 'Window #0 Window{a u0 org.emulebb.android/org.emulebb.android.MainActivity}:\n',
            ('pidof', subject.APPLICATION_ID): '1234',
            ('dumpsys', 'window', 'policy'): 'mKeyguardShowing=false\n'}
    facts = subject._initial_visibility_facts(lambda *args: docs.get(args, '') + '\nprivate-value')
    assert facts == {'resumed': 'owned', 'window': 'present', 'process': 'unavailable', 'keyguard': 'hidden'}
    assert 'private' not in json.dumps(facts)
    docs[('dumpsys', 'window', 'windows')] = 'Window #0 Window{a u0 org.emulebb.android/org.emulebb.android.MainActivity.Other}:\n'
    docs[('dumpsys', 'activity', 'activities')] = 'topResumedActivity=ActivityRecord{a u0 org.emulebb.android/.MainActivity.Other t1}\n'
    facts = subject._initial_visibility_facts(lambda *args: docs.get(args, ''))
    assert facts['window'] == 'absent' and facts['resumed'] == 'other'
    docs[('dumpsys', 'window', 'windows')] = 'Window #0 Window{a u0 org.emulebb.android/org.emulebb.android.MainActivity-extra}:\n'
    assert subject._initial_visibility_facts(lambda *args: docs.get(args, ''))['window'] == 'absent'


@pytest.mark.parametrize("message,category", [
    ("Android refused the foreground service: ForegroundServiceStartNotAllowedException", "foreground-promotion-denied"),
    ("All-files access was revoked; stopping the daemon", "required-files-permission"),
    ("Local-network permission is required. Open the app to grant it.", "required-local-network-permission"),
    ("Repeated service termination; open the app and press Start to retry", "recovery-budget-blocked"),
    ("Android refused the foreground service: synthetic-private-error", "unknown"),
    ("synthetic-private-arbitrary-error", "unknown"),
])
def test_post_failure_ui_projects_only_exact_known_errors_from_own_text_labels(message, category):
    from types import SimpleNamespace
    ui = SimpleNamespace(find=lambda name, **kwargs: {"text": "Stopped"},
        elements=lambda: [{"package": subject.APPLICATION_ID, "class": "android.widget.TextView",
                           "resource-id": subject.APPLICATION_ID + ":id/service_status", "text": "Stopped"},
                          {"package": subject.APPLICATION_ID, "class": "android.widget.TextView", "text": message},
                          {"package": subject.APPLICATION_ID, "class": "android.widget.EditText", "text": "synthetic-private-key"},
                          {"package": "com.android.other", "class": "android.widget.TextView",
                           "text": "All-files access was revoked; stopping the daemon"}])
    facts = subject._post_failure_ui(ui)
    assert facts == ({"errorCategory": "unknown"} if category == "unknown" else {"servicePhase": "Stopped", "errorCategory": category})
    assert category in subject.APK_POST_FAILURE_ERROR_CATEGORIES
    assert "synthetic-private" not in json.dumps(facts)


@pytest.mark.parametrize("message,category", [
    ("Cannot load the packaged native daemon", "native-library-unavailable"),
    ("Open eMuleBB and complete setup before starting", "bootstrap-unavailable"),
    ("Payload storage is unavailable", "payload-storage-unavailable"),
    ("Packaged WebUI is incomplete", "webui-assets-invalid"),
    ("Cannot persist service state", "lifecycle-state-write-failed"),
    ("Native runtime failed", "native-runtime-failed"),
    ("Cannot inspect native runtime", "native-status-failed"),
    ("Native Stop failed", "native-stop-failed"),
    ("process logging state unavailable", "native-protocol-invalid"),
    ("previous runtime is still draining", "native-ownership-conflict"),
    ("invalid bootstrap: synthetic-private-context", "bootstrap-invalid"),
    ("rest.api_key must contain at least 32 bytes of secret material", "bootstrap-invalid"),
    ("invalid REST bind address: synthetic-private-context", "bootstrap-invalid"),
    ("failed to read settings synthetic-private-path: Permission denied (os error 13)", "bootstrap-io"),
    ("failed to publish bootstrap settings: synthetic-private-cause", "bootstrap-io"),
    ("profile settings synthetic-private-path have mode 644; rest.api_key requires owner-only permissions (chmod 600)", "bootstrap-invalid"),
    ("profile is already in use: synthetic-private-path; stop its daemon or offline command before retrying", "profile-ownership"),
    ("failed to resolve writable profile synthetic-private-path: synthetic-private-cause", "profile-ownership"),
    ("failed to open metadata store under synthetic-private-path: Permission denied (os error 13)", "metadata-startup"),
    ("failed to load daemon settings: synthetic-private-cause", "metadata-startup"),
    ("invalid NAT config in metadata store", "metadata-startup"),
    ("failed to create incoming dir synthetic-private-path: Permission denied (os error 13)", "incoming-storage"),
    ("rest.web_root_dir must contain index.html: synthetic-private-path", "webui-assets-invalid"),
    ("failed to bind REST/WebUI TCP listener at synthetic-private-address: Address in use (os error 98)", "rest-listen-failed"),
    ("failed to install the process logging subscriber: synthetic-private-cause", "logging-init-failed"),
    ("embedded host readiness receiver closed during startup", "native-host-invalid"),
    ("network.p2p.bindIp or network.p2p.bindInterface is required because no default-route IPv4 interface was detected; while stopped, use --profile PATH settings set network.p2p.bindInterface NAME", "network-default-route-missing"),
    ("network.p2p.bindIp or network.p2p.bindInterface is required because multiple default-route IPv4 interfaces were detected; while the daemon is stopped, run emulebb-rust --profile <PATH> settings set network.p2p.bindInterface <NAME>", "network-default-route-ambiguous"),
    ("network.p2p.bindIp or network.p2p.bindInterface is required when VPN Guard blocks public P2P", "network-binding-invalid"),
    ('network.p2p.bindInterface "synthetic-private-interface" did not resolve to an IPv4 address', "network-binding-invalid"),
    ('network.p2p.bindInterface "synthetic-private-interface" is ambiguous', "network-binding-invalid"),
    ('network.p2p.bindInterface "synthetic-private-interface" resolved to non-IPv4 address synthetic-private-address', "network-binding-invalid"),
    ("failed to enumerate local interfaces: synthetic-private-cause", "network-interface-inventory-failed"),
    ("network.p2p.udpPort is required when P2P is enabled", "network-config-invalid"),
    ("network.p2p.tcpPort is required when P2P is enabled", "network-config-invalid"),
])
def test_post_failure_source_stage_wins_over_dynamic_path_and_lower_level_errno(message, category):
    result = subject._post_failure_error_category(message)
    assert result == category and result in subject.APK_POST_FAILURE_ERROR_CATEGORIES
    assert "synthetic-private" not in result


@pytest.mark.parametrize("number,category", [
    (1, "os-access-denied"), (2, "os-path-missing"), (5, "os-io-failed"), (11, "os-resource-unavailable"),
    (12, "os-resource-unavailable"), (13, "os-access-denied"), (17, "os-operation-failed"), (20, "os-operation-failed"),
    (21, "os-operation-failed"), (22, "os-operation-failed"), (24, "os-resource-unavailable"), (28, "os-storage-full"),
    (30, "os-storage-readonly"), (38, "os-operation-failed"), (95, "os-operation-failed"), (98, "os-address-in-use"),
    (99, "os-address-unavailable"),
])
def test_bare_rust_os_errors_have_only_finite_terminal_categories(number, category):
    assert subject._post_failure_error_category(f"synthetic-private-value (os error {number})") == category
    assert subject._post_failure_error_category(f"synthetic-private-value (os error {number}) trailing text") == "unknown"


@pytest.mark.parametrize("suffix,category", [
    ("No such file or directory", "os-path-missing"), ("Permission denied", "os-access-denied"),
    ("Read-only file system", "os-storage-readonly"), ("No space left on device", "os-storage-full"),
])
def test_bare_jvm_io_errors_discard_path_and_match_only_exact_terminal_signature(suffix, category):
    assert subject._post_failure_error_category("synthetic-private-path (" + suffix + ")") == category
    assert subject._post_failure_error_category("synthetic-private-path (" + suffix + ") trailing text") == "unknown"


@pytest.mark.parametrize("message", [
    "synthetic-private-path: permission socket SQLite failure", "Permission denied", "No such file or directory",
    "synthetic-private-value (os error 100)", "synthetic-private-value (os error 101)",
    "synthetic-private-value (os error 013)", "synthetic-private-value (os error -13)",
    "synthetic text: failed to read settings synthetic-private-path",
    "failed to load daemon settingsX: synthetic-private-cause", "invalid REST bind addressed synthetic-private-value",
    "profile settings synthetic-private-path without exact permission suffix",
])
def test_unmatched_error_text_does_not_become_an_invented_stage_or_errno(message):
    assert subject._post_failure_error_category(message) == "unknown"


@pytest.mark.parametrize("fault", ["missing-error", "credential", "other-window", "named-help", "duplicate-status", "missing-status"])
def test_post_failure_error_context_cannot_come_from_key_help_or_another_window(fault):
    from types import SimpleNamespace
    status = {"resource-id": subject.APPLICATION_ID + ":id/service_status", "package": subject.APPLICATION_ID,
              "class": "android.widget.TextView", "text": "Stopped"}
    error = {"package": subject.APPLICATION_ID, "class": "android.widget.TextView", "text": "Cannot load the packaged native daemon"}
    nodes = [status, error]
    if fault == "missing-error":
        nodes = [status, {**error, "text": "Files: allowed; synthetic-private-key"},
                 {**error, "resource-id": subject.APPLICATION_ID + ":id/api_key", "class": "android.widget.EditText"}]
    elif fault == "credential":
        nodes[1] = {**error, "class": "android.widget.EditText", "text": "failed to read settings synthetic-private-key"}
    elif fault == "other-window":
        nodes[1] = {**error, "package": "com.android.other"}
    elif fault == "named-help":
        nodes[1] = {**error, "resource-id": subject.APPLICATION_ID + ":id/storage_paths"}
    elif fault == "duplicate-status":
        nodes += [status, error]
    elif fault == "missing-status":
        nodes = [error]
    ui = SimpleNamespace(find=lambda name, **kwargs: {"text": "Stopped"},
                         elements=lambda: nodes)
    facts = subject._post_failure_ui(ui)
    assert facts == {"errorCategory": "unknown"}


@pytest.mark.parametrize("observer_fails", [False, True])
def test_initial_failed_service_uses_existing_ui_error_without_relaunch_or_replacing_primary_failure(tmp_path, monkeypatch, observer_fails):
    import xml.etree.ElementTree as ET
    peer, admitted = guest(tmp_path, monkeypatch)
    peer.api = 34
    start_seen = [False]

    def command(*args, **kwargs):
        raw = peer.command(*args, **kwargs)
        if args[2:6] == ("shell", "input", "tap", "50"):
            start_seen[0] = True
        if start_seen[0] and args[2:4] == ("shell", "cat") and "/emulebb-apk-ui-" in args[-1]:
            root = ET.fromstring(raw)
            for index, node in enumerate(root):
                if node.get("resource-id") == subject.APPLICATION_ID + ":id/service_status":
                    node.set("text", "Failed")
                    root.insert(index + 1, ET.Element("node", {
                        "package": subject.APPLICATION_ID, "class": "android.widget.TextView",
                        "text": "failed to create incoming dir synthetic-private-path: Permission denied (os error 13)"}))
                    break
            return ET.tostring(root, encoding="unicode")
        return raw

    if observer_fails:
        def unavailable(*args, **kwargs):
            raise RuntimeError("synthetic-private-observer-error")
        monkeypatch.setattr(subject, "_post_failure_ui", unavailable)
    with pytest.raises(RuntimeError, match="APK did not reach expected service state: Running"):
        subject.exercise(command, admitted, report_dir=tmp_path)
    result = json.loads((tmp_path / "apk-lifecycle.json").read_text())
    failure = result["failure"]
    assert failure["stage"] == "initial-wait-running" and failure["code"] == "expected-state-not-reached"
    assert failure["servicePhase"] == "Failed"
    assert result["status"] == "failed" and result["runtimeExecution"] == "not-run"
    assert [case["name"] for case in result["cases"]] == ["installed-apk-identity", "fresh-setup"]
    if observer_fails:
        assert "postFailureUi" not in failure
    else:
        assert failure["postFailureUi"] == {"servicePhase": "Failed", "errorCategory": "incoming-storage"}
    assert len([args for args in peer.calls if args[2:5] == ("shell", "am", "start")]) == 1
    assert [args[2:] for args in peer.calls if args[2:5] == ("shell", "input", "tap")] == [("shell", "input", "tap", "50", "550")]
    assert "synthetic-private" not in json.dumps(result) and peer.key not in json.dumps(result)


def test_initial_network_wait_captures_route_facts_before_cleanup(tmp_path, monkeypatch):
    import xml.etree.ElementTree as ET

    peer, admitted = guest(tmp_path, monkeypatch)
    peer.api = 31
    start_seen = False
    probes = []
    answers = {
        ("dumpsys", "connectivity"): "Active default network: none\nsensitive",
        ("ip", "-4", "route", "show", "table", "main", "default"): "default via private-gateway",
        ("ip", "-6", "route", "show", "table", "main", "default"): "",
    }

    def command(*args, **kwargs):
        nonlocal start_seen
        raw = peer.command(*args, **kwargs)
        action = args[3:]
        if action in answers:
            probes.append((action, kwargs.get("timeout")))
            return answers[action]
        if args[2:6] == ("shell", "input", "tap", "50"):
            start_seen = True
        if start_seen and args[2:4] == ("shell", "cat") and "/emulebb-apk-ui-" in args[-1]:
            root = ET.fromstring(raw)
            for node in root:
                if node.get("resource-id") == subject.APPLICATION_ID + ":id/service_status":
                    node.set("text", "Starting")
                    node.set("package", subject.APPLICATION_ID)
            ET.SubElement(root, "node", {
                "package": subject.APPLICATION_ID,
                "resource-id": subject.APPLICATION_ID + ":id/network_wait_status",
                "text": "Waiting for a usable default network",
            })
            return ET.tostring(root, encoding="unicode")
        return raw

    with pytest.raises(RuntimeError, match="APK did not reach expected service state: Running"):
        subject.exercise(command, admitted, report_dir=tmp_path)
    report = (tmp_path / "apk-lifecycle.json").read_text()
    failure = json.loads(report)["failure"]
    assert failure["stage"] == "initial-wait-running"
    assert failure["networkWait"] == {"phase": "Starting", "state": "waiting"}
    assert failure["startupRoutes"] == {
        "frameworkDefault": "absent", "kernelIpv4MainDefault": "present", "kernelIpv6MainDefault": "absent",
    }
    assert probes == [(probe, 3) for probe in answers]
    cleanup = next(index for index, call in enumerate(peer.calls) if call[2:5] == ("shell", "am", "force-stop"))
    assert all(next(index for index, call in enumerate(peer.calls) if call[3:] == probe) < cleanup
               for probe in answers)
    assert "sensitive" not in report and "private-gateway" not in report and peer.key not in report


@pytest.mark.parametrize("channel_field", ["releaseChannel", "channel"])
def test_missing_or_mismatched_channel_cannot_satisfy_source_identity(tmp_path, monkeypatch, channel_field):
    peer, admitted = guest(tmp_path, monkeypatch, channel="stable")

    def wrong_shape(port, path, key=None):
        status, raw = peer.request(port, path, key)
        if key is not None and path == "/api/v1/app":
            value = json.loads(raw)
            value["data"].pop("channel")
            value["data"][channel_field] = "nightly"
            raw = json.dumps(value).encode()
        return status, raw

    monkeypatch.setattr(subject, "_request", wrong_shape)
    with pytest.raises(RuntimeError, match="identify the requested"):
        subject.exercise(peer.command, admitted, report_dir=tmp_path)
    result = json.loads((tmp_path / "apk-lifecycle.json").read_text())
    assert result["runtimeExecution"] == "not-run"
    assert result["status"] == "failed"


def test_cleanup_attempts_every_action_and_preserves_original_failure(tmp_path, monkeypatch):
    peer, admitted = guest(tmp_path, monkeypatch)
    peer.allow_unauthenticated = True

    def broken_stop(*args, **kwargs):
        result = peer.command(*args, **kwargs)
        if args[2:5] == ("shell", "am", "force-stop"):
            raise RuntimeError("cleanup failure")
        return result

    with pytest.raises(RuntimeError, match="require authentication"):
        subject.exercise(broken_stop, admitted, report_dir=tmp_path)
    result = json.loads((tmp_path / "apk-lifecycle.json").read_text())
    assert result["cleanupErrors"] == [{"action": "force-stop", "errorType": "RuntimeError"}]
    assert any(call[2:5] == ("shell", "dumpsys", "battery") for call in peer.calls)
    assert any(call[2:4] == ("forward", "--remove") for call in peer.calls)
