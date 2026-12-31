"""Guest proof rejects mismatches and always tears down its owned resources."""
from __future__ import annotations

import json
import hashlib
from pathlib import Path
import signal
import subprocess
import struct
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from emule_test_harness import android_emulator as subject
from emule_test_harness import android_apk_rollback


PROPERTIES = {"sdk": "37", "codename": "REL", "machine": "x86_64", "pageSize": "16384",
              "abis64": "x86_64,arm64-v8a", "qemu": "1"}


@pytest.mark.parametrize("lost_private_data", [False, True])
@pytest.mark.parametrize("lost_console_reply", [False, True])
def test_rollback_preflight_checks_exact_package_and_private_data(lost_private_data, lost_console_reply):
    app = android_apk_rollback.APPLICATION_ID
    data = f"/data/user/0/{app}"
    marker = f"{data}/emulebb-rollback-preflight"
    apk = "/data/app/owned/base.apk"
    digest = "a" * 64
    calls, stages = [], []
    values = {
        ("getprop", "ro.kernel.qemu"): "1", ("getprop", "ro.build.version.sdk"): "34",
        ("getprop", "ro.debuggable"): "1", ("id", "-u"): ["2000", "0", "0", "2000"],
        ("pm", "path", app): [f"package:{apk}", "", f"package:{apk}"],
        ("sha256sum", apk): f"{digest}  {apk}", ("stat", "-c", "%u:%g", data): "10123:10123",
        ("stat", "-c", "%u:%g:%a", marker): "10123:10123:600",
        ("cat", marker): "" if lost_private_data else "emulebb-rollback-check",
    }

    def command(*arguments, **kwargs):
        assert arguments[:2] == android_apk_rollback.PREFIX
        action = arguments[2:]
        calls.append(action)
        if action[0] == "emu":
            if action[3] == "load" and lost_console_reply:
                raise subprocess.TimeoutExpired(action, 120)
            return "OK"
        if action[0] == "install":
            assert action[1] == "--no-streaming"
            return "Performing Push Install\nSuccess"
        if action[0] == "uninstall":
            return "Success"
        value = values.get(action[1:], "") if action[0] == "shell" else ""
        return value.pop(0) if isinstance(value, list) else value

    payload = {"apk": {"sha256": digest}, "payloadPath": "/apk-payload/baseline.apk"}
    if lost_private_data:
        with pytest.raises(RuntimeError, match="recover app-private data"):
            android_apk_rollback.probe_rollback_snapshot(command, payload, stages.append)
        assert stages[-1] == "readback"
        return
    receipt = android_apk_rollback.probe_rollback_snapshot(command, payload, stages.append)
    assert receipt["apkSha256"] == digest and receipt["snapshotRestoredAppData"] is True
    assert stages[-1] == "cleanup"
    assert ("restore-adbd-after-timeout" in stages) is lost_console_reply
    assert [call[3] for call in calls if call[0] == "emu"] == ["save", "load", "delete"]
    assert calls.count(("shell", "sha256sum", apk)) == 2


@pytest.mark.parametrize("other_device", [False, True])
def test_rollback_reconnects_only_the_owned_adb_server_after_wait_timeout(other_device):
    apk = "/data/app/owned/base.apk"
    digest = "a" * 64
    listing = "List of devices attached\nemulator-5554\toffline"
    if other_device:
        listing += "\nother-device\tdevice"
    command = Mock(side_effect=["OK", subprocess.TimeoutExpired("wait-for-device", 12), listing,
                                "", "", "0", f"package:{apk}", f"{digest}  {apk}"])
    snapshot = android_apk_rollback.OwnedAndroidSnapshot(command)
    stages = []
    if other_device:
        with pytest.raises(RuntimeError, match="owned ADB server"):
            snapshot.restore({"apk": {"sha256": digest}}, stages.append)
        assert command.call_count == 3
        return
    snapshot.restore({"apk": {"sha256": digest}}, stages.append)
    assert stages == ["load", "restore-adbd", "restore-adbd-reconnect", "restore-root", "restore-apk"]
    assert [(call.args, call.kwargs) for call in command.call_args_list[3:5]] == [
        (("reconnect", "offline"), {"timeout": 8}),
        ((*android_apk_rollback.PREFIX, "wait-for-device"), {"timeout": 20}),
    ]


@pytest.mark.parametrize("page", [4096, 16384])
def test_kernel_auxv_reads_page_size_without_exposing_process_addresses(page):
    data = struct.pack("<QQQQQQ", 33, 0xABCDEF, 6, page, 0, 0)
    assert subject.page_size_from_auxv(data) == page


def test_kernel_auxv_can_explicitly_select_a_32_bit_guest():
    data = struct.pack("<10I", 33, 0xABCDEF, 6, 4096, 0, 0, 0, 0, 0, 0)
    assert subject.page_size_from_auxv(data, word_bytes=4) == 4096


@pytest.mark.parametrize("data", [b"", b"x" * 17, b"x" * 65552,
    struct.pack("<QQ", 0, 0), struct.pack("<QQ", 6, 4096),
    struct.pack("<QQQQ", 6, 8192, 0, 0), struct.pack("<QQQQQQ", 6, 4096, 6, 4096, 0, 0),
    struct.pack("<QQQQQQ", 0, 0, 6, 4096, 0, 0), struct.pack("<IIII", 6, 4096, 0, 0),
], ids=["empty", "truncated", "oversized", "missing-page", "unterminated", "unsupported-page",
        "duplicate-page", "early-terminator", "elf32"])
def test_invalid_kernel_auxv_cannot_create_page_size_evidence(data):
    with pytest.raises(RuntimeError, match="auxiliary vector"):
        subject.page_size_from_auxv(data)


@pytest.mark.parametrize(("key", "bad"), [
    ("sdk", "36"), ("codename", "PREVIEW"), ("machine", "aarch64"),
    ("pageSize", "4096"), ("abis64", "arm64-v8a"), ("qemu", "0"),
])
def test_guest_mismatch_is_not_qualified(key, bad):
    with pytest.raises(RuntimeError, match="does not match"):
        subject.validate_guest({**PROPERTIES, key: bad}, api=37, page_size=16384)


def test_guest_facts_do_not_claim_arm_runtime():
    result = subject.validate_guest(PROPERTIES, api=37, page_size=16384)
    assert result["machine"] == "x86_64"
    assert result["supported64BitAbis"] == ["x86_64", "arm64-v8a"]
    assert "applicationQualification" not in result


@pytest.fixture
def isolated(monkeypatch, tmp_path):
    monkeypatch.setattr(subject.platform, "system", lambda: "Linux")
    monkeypatch.setattr(subject.platform, "machine", lambda: "x86_64")
    monkeypatch.setattr(subject.os, "getuid", lambda: 1000, raising=False)
    monkeypatch.setattr(subject.socket, "if_nameindex", lambda: [(1, "lo")])
    original_is_file = Path.is_file
    monkeypatch.setattr(Path, "is_file", lambda p: True if p.as_posix() == "/.dockerenv" else original_is_file(p))
    listener = Mock()
    listener.__enter__ = Mock(return_value=listener)
    listener.__exit__ = Mock(return_value=False)
    listener.connect_ex.return_value = 111
    monkeypatch.setattr(subject.socket, "socket", lambda: listener)
    monkeypatch.setattr(subject.shutil, "disk_usage", lambda p: SimpleNamespace(free=20 * 1024**3))
    sdk = tmp_path / "sdk"
    image = sdk / "system-images/android-37.2/google_apis_ps16k/x86_64"
    image.mkdir(parents=True)
    (image / "system.img").touch()
    output = tmp_path / "output"
    output.mkdir()
    arguments = dict(sdk_root=sdk, image_dir=image, output_root=output,
                     report_dir=output / "guest", api=37, page_size=16384)
    return arguments, listener


@pytest.mark.parametrize("unsafe", ["root", "network", "adb", "existing", "outside", "image"])
def test_preflight_does_not_spawn_or_adopt_processes(isolated, monkeypatch, unsafe):
    arguments, listener = isolated
    spawn = Mock(side_effect=AssertionError("must not spawn"))
    monkeypatch.setattr(subject.subprocess, "run", spawn)
    if unsafe == "root":
        monkeypatch.setattr(subject.os, "getuid", lambda: 0)
    elif unsafe == "network":
        monkeypatch.setattr(subject.socket, "if_nameindex", lambda: [(1, "lo"), (2, "eth0")])
    elif unsafe == "adb":
        listener.connect_ex.return_value = 0
    elif unsafe == "existing":
        arguments["report_dir"].mkdir()
    elif unsafe == "outside":
        arguments["report_dir"] = arguments["output_root"].parent / "outside"
    elif unsafe == "image":
        arguments["image_dir"] = arguments["output_root"]
    with pytest.raises(RuntimeError):
        subject.probe_guest(**arguments)
    spawn.assert_not_called()


def test_missing_kvm_never_falls_back(isolated, monkeypatch):
    arguments, _ = isolated
    calls = Mock(return_value=SimpleNamespace(returncode=1))
    monkeypatch.setattr(subject.subprocess, "run", calls)
    with pytest.raises(RuntimeError, match="usable KVM"):
        subject.probe_guest(**arguments)
    assert not arguments["report_dir"].exists()
    assert calls.call_args.args[0][-1] == "-accel-check"


def test_apk_qualification_needs_independent_certificate_before_guest_execution(isolated, monkeypatch):
    arguments, _ = isolated
    arguments.update(apk_source_sha="a" * 40, apk_manifest_sha256="b" * 64,
                     apk_manifest_name="synthetic.apk.manifest.json")
    spawn = Mock(side_effect=AssertionError("must not spawn"))
    monkeypatch.setattr(subject.subprocess, "run", spawn)
    with pytest.raises(ValueError, match="trusted expected certificate"):
        subject.probe_guest(**arguments)
    spawn.assert_not_called()
    assert not arguments["report_dir"].exists()


@pytest.mark.parametrize(("bad_input", "message"), [
    ({"universal_api28": False}, "API 31–37 guest"),
    ({"apk_source_sha": None, "apk_manifest_sha256": None, "apk_manifest_name": None,
      "expected_cert_sha256": None}, "selected signed APK"),
    ({"page_size": 16384}, "4K guest"),
    ({"apk_peer_manifest_sha256": "d" * 64}, "without peer or endurance inputs"),
    ({"apk_rust_source": Path("/synthetic-source")}, "without peer or endurance inputs"),
    ({"apk_soak_seconds": 60}, "without peer or endurance inputs"),
])
def test_older_apk_preflight_rejects_inputs_outside_the_trusted_contract(isolated, monkeypatch, bad_input, message):
    arguments, _ = isolated
    arguments.update(api=28, page_size=4096, universal_api28=True, apk_source_sha="a" * 40,
                     apk_manifest_sha256="b" * 64, apk_manifest_name="synthetic.apk.manifest.json",
                     expected_cert_sha256="c" * 64)
    arguments.update(bad_input)
    spawn = Mock(side_effect=AssertionError("must not spawn"))
    monkeypatch.setattr(subject.subprocess, "run", spawn)
    with pytest.raises(ValueError, match=message):
        subject.probe_guest(**arguments)
    spawn.assert_not_called()


@pytest.mark.parametrize("universal_api28", [False, True])
def test_modern_apk_keeps_its_peer_prerequisite(isolated, monkeypatch, universal_api28):
    from emule_test_harness import android_apk_lifecycle

    arguments, _ = isolated
    arguments.update(apk_source_sha="a" * 40, apk_manifest_sha256="b" * 64,
                     apk_manifest_name="synthetic.apk.manifest.json", expected_cert_sha256="c" * 64,
                     universal_api28=universal_api28)
    monkeypatch.setattr(android_apk_lifecycle, "admit_payload", Mock(return_value={"buildIdentity": {}}))
    spawn = Mock(side_effect=AssertionError("must not spawn"))
    monkeypatch.setattr(subject.subprocess, "run", spawn)
    with pytest.raises(ValueError, match="requires its source-bound native peer"):
        subject.probe_guest(**arguments)
    spawn.assert_not_called()


@pytest.mark.parametrize("api", [31, 32, 34])
@pytest.mark.parametrize("case", ["healthy", "transient", "recover", "stale", "missing", "ambiguous", "link-local", "invalid", "no-default"])
def test_hosted_guest_network_precedes_install_and_never_retries_an_app(monkeypatch, api, case):
    calls, clock = [], 0
    radio = None

    def advance(seconds):
        nonlocal clock
        clock += seconds

    def command(*args):
        nonlocal radio
        assert args[:3] == ("-s", "emulator-5554", "shell")
        args = args[3:]
        calls.append(args)
        if args[0] == "getprop":
            return str(api) if args[1] == "ro.build.version.sdk" else "1"
        if args[0] == "id":
            return "2000"
        if args[0] == "am":
            return "0"
        if args[:2] == ("settings", "get"):
            return "1" if args[-1] == "airplane_mode_on" and calls[-2][-1] == "enable" else "0"
        if args[:2] == ("svc", "wifi"):
            radio = args[2]
        if args == ("ip", "-o", "-4", "address", "show"):
            if case == "missing" or (case == "recover" and radio != "enable") or (radio == "disable" and case != "stale"):
                return ""
            address = "169.254.1.1" if case == "link-local" else (
                "192.0.2.10" if case == "transient" and clock < 1.5 else "192.0.2.11")
            if case == "invalid":
                address = "999.0.2.1"
            row = f"12: wlan0    inet {address}/24 scope global wlan0"
            return row + ("\n13: eth0    inet 192.0.2.11/24 scope global eth0" if case == "ambiguous" else "")
        if args == ("dumpsys", "connectivity"):
            return "Active default network: " + ("none" if case in ("stale", "no-default") else "123")
        return ""

    monkeypatch.setattr(subject, "time", SimpleNamespace(monotonic=lambda: clock, sleep=advance))
    if case in ("healthy", "transient", "recover"):
        subject._prepare_hosted_apk_network(command, api)
        assert clock == {"healthy": 2, "transient": 3.5, "recover": 12}[case]
    else:
        with pytest.raises(RuntimeError, match="lacks stable IPv4"):
            subject._prepare_hosted_apk_network(command, api)
    assert ("settings", "put", "global", "captive_portal_mode", "0") in calls
    expected = [] if case in ("healthy", "transient") else ["disable"] if case == "stale" else ["disable", "enable"]
    assert [args[2] for args in calls if args[:2] == ("svc", "wifi")] == expected
    assert [args[2] for args in calls if args[:2] == ("svc", "data")] == (["disable"] if expected else [])
    assert not any("root" in args or "install" in args for args in calls)
    assert clock <= 113


@pytest.mark.parametrize("api, change", [(30, None), (33, None), (34, "pm"), (31, "ro.kernel.qemu"), (32, "ro.debuggable"),
                                          (31, "ro.build.version.sdk"), (32, "sys.boot_completed"),
                                          (31, "id"), (32, "am"), (31, "pm")])
def test_hosted_network_rejects_wrong_owner_before_any_mutation(api, change):
    def command(*args):
        assert args[:3] == ("-s", "emulator-5554", "shell")
        tool, key = args[3:5]
        if tool == "getprop":
            return "0" if key == change else str(api) if key == "ro.build.version.sdk" else "1"
        assert tool in {"id", "am", "pm"}
        return "other" if tool == change else {"id": "2000", "am": "0", "pm": ""}[tool]

    with pytest.raises(RuntimeError, match="fresh debuggable guest"):
        subject._prepare_hosted_apk_network(command, api)


@pytest.mark.parametrize("outcome", ["success", "guest-mismatch", "exit", "timeout", "capture", "adb-start",
                                    "cleanup", "late-capture", "transient-adb", "tls-success", "tls-failure", "tls-shell-binary",
                                    "tls-adb-failure", "apk-api28", "apk-api29", "apk-api30", "apk-wrong-api",
                                    "apk-modern", "apk-legacy", "apk-hosted31", "apk-hosted32", "apk-network-error",
                                    "apk-hosted33", "apk-hosted34", "apk-hosted34-rollback", "apk-local34", "apk-display-drift",
                                    "apk-display-transient", "apk-display-error"])
def test_lifecycle_retains_truthful_report_and_cleans_up(isolated, monkeypatch, outcome):
    arguments, _ = isolated
    apk_scope = None
    network = Mock(side_effect=RuntimeError("Guest IPv4 unavailable") if outcome == "apk-network-error" else None)
    monkeypatch.setattr(subject, "_prepare_hosted_apk_network", network)
    if outcome.startswith("apk-"):
        from emule_test_harness import android_apk_lifecycle, android_apk_peer, rust_webui_live_proof

        api = {"apk-api28": 28, "apk-api29": 29, "apk-api30": 30, "apk-wrong-api": 28,
               "apk-hosted31": 31, "apk-hosted32": 32, "apk-network-error": 31, "apk-hosted33": 33,
               "apk-hosted34": 34, "apk-hosted34-rollback": 34, "apk-local34": 34,
               "apk-display-drift": 33, "apk-display-transient": 36}.get(outcome, 37)
        older = api < 31
        arguments.update(api=api, page_size=4096 if api < 35 else 16384, universal_api28=outcome != "apk-legacy",
                         apk_source_sha="a" * 40, apk_manifest_sha256="b" * 64,
                         apk_manifest_name="synthetic.apk.manifest.json", expected_cert_sha256="c" * 64)
        if not older:
            arguments.update(apk_peer_manifest_sha256="d" * 64, apk_rust_source=arguments["output_root"].parent)
        signed = {"buildIdentity": {"sourceRevision": "a" * 40}}
        if outcome == "apk-hosted34-rollback":
            arguments.update(apk34_rollback_preflight=True)
            monkeypatch.setattr(android_apk_rollback, "probe_rollback_snapshot", Mock(return_value={"status": "passed"}))
        if api in (31, 32, 33) or older or outcome.startswith(("apk-hosted", "apk-display-")):
            signed["origin"] = "github-actions"
        peer = {"syntheticPeer": True}
        admit = Mock(return_value=signed)
        admit_peer = Mock(return_value=peer)
        browser = Mock()
        apk_proof = Mock(return_value={"status": "passed", "runtimeAbi": "x86_64"})

        def interactive_checks(*_, release_display, **kwargs):
            if release_display is not None:
                release_display()
            return apk_proof.return_value

        apk_proof.side_effect = interactive_checks
        monkeypatch.setattr(android_apk_lifecycle, "admit_payload", admit)
        monkeypatch.setattr(android_apk_lifecycle, "exercise", apk_proof)
        monkeypatch.setattr(android_apk_peer, "admit_peer", admit_peer)
        monkeypatch.setattr(rust_webui_live_proof, "require_file_link_browser", browser)
        apk_scope = "apk-basic" if older else "apk-lifecycle"
    if outcome.startswith("tls-"):
        arguments.update(tls_source_sha="1" * 40, tls_manifest_sha256="2" * 64)
        monkeypatch.setattr(subject, "_tls_payload", lambda *args, **kwargs: {"synthetic": True})
        proof = Mock(return_value={"status": "passed"})
        if outcome == "tls-failure": proof.side_effect = RuntimeError("TLS case failed")
        if outcome == "tls-shell-binary":
            def binary_shell(command, *args, **kwargs):
                data = command("-s", "emulator-5554", "shell", "sh", "-c", "'find /owned -print0'", binary=True)
                assert data == b"/owned/Android Sample (1).bin\0"
                return {"status": "passed"}
            proof.side_effect = binary_shell
        if outcome == "tls-adb-failure":
            def failing_shell(command, *args, **kwargs):
                from emule_test_harness.android_adb_failure import AdbOperationFailure
                with pytest.raises(AdbOperationFailure, match='Owned Android ADB command failed') as error:
                    command('-s', 'emulator-5554', 'shell', 'dumpsys', 'battery', 'unplug')
                assert error.value.safe_failure == {'operation': 'shell-dumpsys', 'reason': 'permission-denied', 'exitCode': 1}
                raise error.value
            proof.side_effect = failing_shell
        monkeypatch.setattr(subject, "_run_tls_payload", proof)
    commands = []
    process = Mock(pid=42, stdout=Mock())
    process.poll.return_value = 1 if outcome == "exit" else None
    capture = Mock()
    if outcome == "capture":
        capture.raise_if_failed.side_effect = RuntimeError("capture failed")
    if outcome == "late-capture":
        capture.raise_if_failed.side_effect = [None, RuntimeError("capture failed")]
    monkeypatch.setattr(subject, "AsyncBinaryCapture", Mock(return_value=capture))
    monkeypatch.setattr(subject.subprocess, "Popen", Mock(return_value=process))
    stopped = Mock()
    if outcome == "cleanup":
        stopped.side_effect = RuntimeError("cleanup failed")
    monkeypatch.setattr(subject, "_stop_group", stopped)
    sleep = Mock()
    monkeypatch.setattr(subject.time, "sleep", sleep)
    clock = iter([0, 1 if outcome == "transient-adb" else 301])
    monkeypatch.setattr(subject.time, "monotonic", lambda: next(clock))
    by_property = {"ro.build.version.sdk": "29" if outcome == "apk-wrong-api" else str(arguments["api"]),
                   "ro.build.version.codename": "REL",
                   "ro.product.cpu.abilist64": "x86_64", "ro.kernel.qemu": "1",
                   "-m": "x86_64"}

    def run(command, **kwargs):
        commands.append(command)
        last = command[-1]
        if outcome == 'tls-adb-failure' and last == 'unplug':
            return SimpleNamespace(returncode=1, stdout='', stderr='permission denied private')
        if last == "start-server" and outcome == "adb-start":
            raise subprocess.TimeoutExpired(command, 10)
        if last == "sys.boot_completed":
            if outcome == "transient-adb" and sum(c[-1] == last for c in commands) == 1:
                raise subprocess.TimeoutExpired(command, 10)
            text = "" if outcome == "timeout" else "1"
        else:
            text = by_property.get(last, "")
        if command[-4:] == ["settings", "get", "global", "stay_on_while_plugged_in"]:
            if outcome == "apk-display-error":
                return SimpleNamespace(returncode=1, stdout="", stderr="permission denied private")
            transient = outcome == "apk-display-transient" and sum(c[-1] == last for c in commands) == 1
            text = "0" if outcome == "apk-display-drift" or transient else commands[-2][-1]
        if last == "/proc/self/auxv":
            assert kwargs["text"] is False
            text = struct.pack("<QQQQ", 6, 4096 if outcome == "guest-mismatch" else arguments["page_size"], 0, 0)
        if "find /owned -print0" in last:
            assert command[5:8] == ["shell", "sh", "-c"] and kwargs["text"] is False
            text = b"/owned/Android Sample (1).bin\0"
        return SimpleNamespace(returncode=0, stdout=text, stderr="")

    monkeypatch.setattr(subject.subprocess, "run", run)
    passed = outcome in {"success", "transient-adb", "tls-success", "tls-shell-binary",
                         "apk-api28", "apk-api29", "apk-api30", "apk-modern", "apk-legacy", "apk-hosted33",
                         "apk-hosted31", "apk-hosted32", "apk-hosted34", "apk-hosted34-rollback", "apk-local34",
                         "apk-display-transient"}
    if passed:
        report = subject.probe_guest(**arguments)
        assert report == arguments["report_dir"] / "report.json"
    else:
        with pytest.raises((RuntimeError, subprocess.TimeoutExpired)):
            subject.probe_guest(**arguments)
    result = json.loads((arguments["report_dir"] / "report.json").read_text())
    assert result["status"] == ("passed" if passed else "failed")
    assert result["scope"] == (apk_scope if passed and apk_scope else "guest-boot")
    assert result["applicationQualification"] == (apk_scope if passed and apk_scope else "not-run")
    expected_phase = {"adb-start": "adb-start", "exit": "guest-boot", "timeout": "guest-boot",
                      "capture": "guest-boot", "guest-mismatch": "guest-validation", "apk-wrong-api": "guest-validation",
                      "apk-network-error": "guest-validation",
                      "apk-display-drift": "apk-display-setup", "apk-display-error": "apk-display-setup",
                      "tls-failure": "tls-execution",
                      "tls-adb-failure": "tls-execution"}.get(outcome, "complete")
    assert result["phase"] == expected_phase
    if outcome == "guest-mismatch":
        assert result["observedGuest"]["pageSize"] == "4096"
    if outcome == "exit":
        assert result["emulatorExitCode"] == 1
    assert commands[-1][-1] == "kill-server"
    display_commands = [c[5:] for c in commands if "stay_on_while_plugged_in" in c]
    assert not any("screen_off_timeout" in c for c in commands)
    if outcome in ("apk-hosted31", "apk-hosted32", "apk-hosted34", "apk-network-error"):
        network.assert_called_once()
        assert network.call_args.args[1] == api
    else:
        network.assert_not_called()
    if outcome.startswith(("apk-hosted", "apk-display-")):
        assert "property" not in result
        assert ("rollbackPreflight" in result) == (outcome == "apk-hosted34-rollback")
        assert result["guest"]["sdk"] == api
        assert sum(c[-1] == "/proc/self/auxv" for c in commands) == 1
        cycles = {"apk-display-drift": 3, "apk-display-transient": 2}.get(outcome, 1)
        assert sleep.call_count == cycles - 1
        assert display_commands == [
            ["shell", "settings", "put", "global", "stay_on_while_plugged_in", "7"],
            ["shell", "settings", "get", "global", "stay_on_while_plugged_in"],
        ] * cycles + ([
            ["shell", "settings", "put", "global", "stay_on_while_plugged_in", "0"],
            ["shell", "settings", "get", "global", "stay_on_while_plugged_in"],
        ] if passed else [])
    else:
        assert not display_commands
    if outcome.startswith("tls-"):
        proof.assert_called_once()
        assert result.get("tls") == ({"status": "passed"} if passed else None)
    if apk_scope:
        admit.assert_called_once_with(Path("/apk-payload"), "synthetic.apk.manifest.json", source_sha="a" * 40,
                                      manifest_sha256="b" * 64, expected_cert_sha256="c" * 64,
                                      universal_api28=arguments["universal_api28"])
        if older:
            admit_peer.assert_not_called()
            browser.assert_not_called()
        else:
            admit_peer.assert_called_once_with(Path("/apk-peer-payload"), manifest_sha256="d" * 64,
                                              identity=signed["buildIdentity"], expected_abi="x86_64")
            browser.assert_called_once_with()
        if passed:
            apk_proof.assert_called_once()
            assert apk_proof.call_args.args[1] == signed
            options = apk_proof.call_args.kwargs
            assert callable(options["release_display"]) == bool(display_commands)
            assert options["universal_api28"] is arguments["universal_api28"]
            assert options["expected_runtime_abi"] == "x86_64" and options["qualify_file_links"] is (not older)
            assert options["peer_payload"] == (None if older else peer)
            assert result["apk"]["runtimeAbi"] == "x86_64"
        else:
            apk_proof.assert_not_called()
    stopped.assert_called_once_with(None if outcome == "adb-start" else process)
    if outcome != "adb-start":
        capture.close.assert_called_once()
        for command in commands:
            if "shell" in command or "exec-out" in command:
                assert command[3:5] == ["-s", "emulator-5554"]


def test_stop_never_signals_an_unowned_process_group(monkeypatch):
    process = Mock(pid=42)
    process.poll.return_value = None
    monkeypatch.setattr(subject.os, "getpgid", lambda pid: 99, raising=False)
    kill = Mock()
    monkeypatch.setattr(subject.os, "killpg", kill, raising=False)
    with pytest.raises(RuntimeError, match="outside its owned"):
        subject._stop_group(process)
    kill.assert_not_called()


def test_stop_escalates_only_owned_group(monkeypatch):
    monkeypatch.setattr(subject.signal, "SIGKILL", 9, raising=False)
    process = Mock(pid=42)
    process.poll.return_value = None
    process.wait.side_effect = [subprocess.TimeoutExpired("emulator", 10), 0]
    monkeypatch.setattr(subject.os, "getpgid", lambda pid: pid, raising=False)
    kill = Mock()
    monkeypatch.setattr(subject.os, "killpg", kill, raising=False)
    subject._stop_group(process)
    assert kill.call_args_list[0].args == (42, signal.SIGTERM)
    assert kill.call_args_list[1].args == (42, signal.SIGKILL)


def tls_manifest(root):
    root.mkdir()
    files = {}
    for name in ("core-tests", "daemon-tests", "emulebb-rust"):
        data = ("synthetic " + name).encode()
        (root / name).write_bytes(data)
        files[name] = {"sizeBytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}
    value = {"schema": "emulebb.android.tls-payload/2", "status": "passed", "abi": "x86_64",
             "sourceDirty": False, "source": {"emulebbRust": {"commit": "1" * 40}}, "files": files,
             "buildIdentity": {"version": "0.1.0-beta.2", "channel": "development", "sourceRevision": "1" * 40, "platform": "x64", "build": "release"}}
    (root / "manifest.json").write_text(json.dumps(value))
    return value


@pytest.mark.parametrize("bad", [None, "manifest-hash", "file-hash", "source", "dirty", "abi", "extra", "size",
                                 "missing", "old-schema", "bad-channel"])
def test_tls_payload_binds_regular_fixed_files_and_source(tmp_path, bad):
    root = tmp_path / "payload"
    value = tls_manifest(root)
    value["buildIdentity"]["channel"] = "unknown" if bad == "bad-channel" else "stable"
    if bad == "source": value["source"]["emulebbRust"]["commit"] = "2" * 40
    if bad == "dirty": value["sourceDirty"] = True
    if bad == "abi": value["abi"] = "arm64-v8a"
    if bad == "extra": value["files"]["other-program"] = value["files"]["core-tests"]
    if bad == "size": value["files"]["core-tests"]["sizeBytes"] = 2**30 + 1
    if bad == "old-schema": value["schema"] = "emulebb.android.tls-payload/1"
    manifest = root / "manifest.json"
    manifest.write_text(json.dumps(value))
    digest = hashlib.sha256(manifest.read_bytes()).hexdigest()
    if bad == "manifest-hash": digest = "0" * 64
    if bad == "file-hash": (root / "core-tests").write_bytes(b"changed")
    if bad == "missing": (root / "daemon-tests").unlink()
    if bad is None:
        assert subject._tls_payload(root, source_sha="1" * 40, manifest_sha256=digest) == value
    else:
        with pytest.raises(RuntimeError):
            subject._tls_payload(root, source_sha="1" * 40, manifest_sha256=digest)


def libtest_output(case):
    return (f"running 1 test\ntest {case} ... ok\n\n"
            "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 42 filtered out; finished in 0.01s\n")


@pytest.mark.parametrize("bad", [None, "zero", "ignored", "failed", "extra", "wrong-name", "summary", "panic"])
def test_tls_result_requires_one_actual_named_test(bad):
    case = subject.TLS_CASES["core"][0]
    text = libtest_output(case)
    if bad == "zero": text = text.replace("running 1 test", "running 0 tests").replace("1 passed", "0 passed")
    if bad == "ignored": text = text.replace(" ... ok", " ... ignored").replace("0 ignored", "1 ignored")
    if bad == "failed": text = text.replace("0 failed", "1 failed")
    if bad == "extra": text += "test another_case ... ok\n"
    if bad == "wrong-name": text = text.replace(case, "other_case")
    if bad == "summary": text += text
    if bad == "panic": text += "panicked at synthetic failure\n"
    if bad is None:
        assert subject._tls_case_result(text, case) == {"name": case, "passed": 1, "failed": 0, "ignored": 0}
    else:
        with pytest.raises(RuntimeError, match="exactly one"):
            subject._tls_case_result(text, case)


def test_tls_upload_bounds_all_files_and_preserves_verified_bytes(tmp_path, monkeypatch):
    payload = tls_manifest(tmp_path / "payload")
    now = 1000
    progress = {}
    seen = []

    def command(*args, timeout):
        nonlocal now
        step = progress["uploadStep"]
        seen.append((step, timeout))
        now += min(timeout, {"mkdir": 20, "push": 115, "sha256sum": 113, "chmod": 22}[step])
        if step == "sha256sum":
            return payload["files"][progress["uploadFile"]]["sha256"] + "  " + args[-1]
        return ""

    monkeypatch.setattr(subject.time, "monotonic", lambda: now)
    with pytest.raises(TimeoutError, match="file preparation"):
        subject._upload_tls_files(command, ("-s", "emulator-5554"), "/owned", payload["files"], progress)
    assert seen == [("mkdir", 30), ("push", 120), ("sha256sum", 120), ("chmod", 30), ("push", 30)]
    assert progress == {"uploadFile": list(payload["files"])[1], "uploadStep": "sha256sum"}


@pytest.mark.parametrize("outcome", ["success", "guest-hash", "hash-timeout", "test-failure", "timeout"])
def test_tls_adb_uses_only_fixed_cases_and_always_removes_owned_guest_directory(tmp_path, monkeypatch, outcome):
    payload = tls_manifest(tmp_path / "payload")
    calls = []
    directory = None
    progress = {}
    startup = Mock(return_value={"status": "passed"})
    monkeypatch.setattr(subject, "_fresh_profile_startup", startup)

    def command(*arguments, **kwargs):
        nonlocal directory
        calls.append(arguments)
        if "mkdir" in arguments:
            directory = arguments[-1]
        if "sha256sum" in arguments:
            name = arguments[-1].split("/")[-1]
            assert kwargs["timeout"] == 120
            if outcome == "hash-timeout":
                raise subprocess.TimeoutExpired("owned-adb", kwargs["timeout"])
            digest = "0" * 64 if outcome == "guest-hash" else payload["files"][name]["sha256"]
            return digest + "  " + arguments[-1]
        if "--exact" in arguments:
            assert kwargs["timeout"] == 30
            if outcome == "timeout": raise subprocess.TimeoutExpired("owned-adb", 30)
            if outcome == "test-failure": return "running 0 tests\n"
            return libtest_output(arguments[arguments.index("--exact") + 1])
        return ""

    if outcome == "success":
        value = subject._run_tls_payload(command, payload, adb="owned-adb", child={}, report_dir=tmp_path, progress=progress)
        assert len(value["cases"]) == 6 and value["status"] == "passed"
        assert {item["name"] for item in value["cases"]} == {case for cases in subject.TLS_CASES.values() for case in cases}
        assert value["freshProfileRestReadiness"] == "passed" and value["startup"] == {"status": "passed"}
        startup.assert_called_once()
        assert set(progress["completedCases"]) == {case for cases in subject.TLS_CASES.values() for case in cases}
    else:
        with pytest.raises((RuntimeError, subprocess.TimeoutExpired)):
            subject._run_tls_payload(command, payload, adb="owned-adb", child={}, report_dir=tmp_path, progress=progress)
        startup.assert_not_called()
        if outcome in {"guest-hash", "hash-timeout"}:
            assert progress["failureStage"] == "payload-upload"
            assert progress["uploadFile"] == next(iter(payload["files"]))
            assert progress["uploadStep"] == "sha256sum"
            assert not any("chmod" in call for call in calls)
        else:
            assert progress["failureStage"] == "tls-test"
            assert "uploadFile" not in progress and "uploadStep" not in progress
    assert calls[-1] == ("-s", "emulator-5554", "shell", "rm", "-rf", directory)
    assert directory.startswith("/data/local/tmp/emulebb-tls-")
    assert all(call[:2] == ("-s", "emulator-5554") for call in calls)


BOOTSTRAP = '[rest]\nbind_addr = "0.0.0.0:20017"\napi_key = "SyntheticAndroidKeyMaterial1234567890"\n'


@pytest.mark.parametrize("bad", [None, "camel", "short", "space", "listener", "malformed", "extra", "oversize"])
def test_actual_bootstrap_contract_never_accepts_aliases_or_bad_keys(bad):
    text = BOOTSTRAP
    if bad == "camel": text = text.replace("bind_addr", "bindAddr")
    if bad == "short": text = text.replace("SyntheticAndroidKeyMaterial1234567890", "short")
    if bad == "space": text = text.replace("SyntheticAndroidKeyMaterial1234567890", " SyntheticAndroidKeyMaterial1234567890")
    if bad == "listener": text = text.replace("0.0.0.0", "127.0.0.1")
    if bad == "malformed": text += "invalid[[["
    if bad == "extra": text += 'legacy_key = "unsupported"\n'
    if bad == "oversize": text += "#" * 65537
    if bad is None:
        assert subject._bootstrap_api_key(text) == "SyntheticAndroidKeyMaterial1234567890"
    else:
        with pytest.raises(RuntimeError) as error:
            subject._bootstrap_api_key(text)
        assert "SyntheticAndroidKeyMaterial" not in str(error.value)


@pytest.mark.parametrize("listener", ["127.0.0.1:20017", "0.0.0.0:20018", "192.0.2.1:20017", "[::]:20017"])
def test_actual_bootstrap_requires_exact_current_default_listener(listener):
    with pytest.raises(RuntimeError) as error:
        subject._bootstrap_api_key(BOOTSTRAP.replace("0.0.0.0:20017", listener))
    assert str(error.value) == "Android generated bootstrap must use the current snake_case bootstrap contract"


@pytest.mark.parametrize("bad", [None, "exe", "hash", "cwd", "argv", "stat", "pid"])
def test_process_identity_binds_pid_birth_executable_bytes_and_default_invocation(bad):
    path, cwd, sha = "/owned/exe/emulebb-rust", "/owned/caller", "1" * 64
    def command(*arguments, **kwargs):
        target = arguments[-1]
        if "readlink" in arguments:
            value = cwd if target.endswith("/cwd") else path
            return "/foreign" if bad == ("cwd" if target.endswith("/cwd") else "exe") else value
        if "sha256sum" in arguments:
            return ("2" * 64 if bad == "hash" else sha) + "  " + target
        if target.endswith("/cmdline"):
            assert kwargs["binary"] is True
            return path.encode() + (b"\0--profile\0other\0" if bad == "argv" else b"\0")
        return "bad stat" if bad == "stat" else "42 (emulebb-rust) S " + " ".join(["0"] * 18 + ["12345"])
    if bad is None:
        assert subject._daemon_identity(command, "42", path, sha, cwd) == ("42", "12345")
    else:
        with pytest.raises(RuntimeError):
            subject._daemon_identity(command, "not-a-pid" if bad == "pid" else "42", path, sha, cwd)


@pytest.mark.parametrize("outcome", ["success", "unauthorized-open", "auth-failure", "source", "version",
                                    "cwd-profile", "discovery", "stun",
                                    "permissions", "short-key", "pid-reused", "timeout", "exit", "forward-cleanup", "early-exit"])
def test_production_first_launch_proof_requires_auth_identity_and_graceful_owned_shutdown(tmp_path, monkeypatch, outcome):
    payload = tls_manifest(tmp_path / "payload")
    calls = []
    progress = {}
    process, capture = Mock(), Mock()
    process.poll.return_value = 1 if outcome == "early-exit" else None
    if outcome == "early-exit":
        (tmp_path / "daemon-startup.log").write_text(
            "API key: SyntheticPrivateValue\nError: failed to enumerate local interfaces\n"
            "Operation not permitted (os error 1)\n")
    def wait(timeout):
        assert timeout == 30
        if outcome == "timeout": raise subprocess.TimeoutExpired("owned-adb", 30)
        process.poll.return_value = 1 if outcome == "exit" else 0
        return process.poll.return_value
    process.wait.side_effect = wait
    launcher = Mock(return_value=(process, capture))
    monkeypatch.setattr(subject, "_start_production_daemon", launcher)
    stopped = Mock()
    monkeypatch.setattr(subject, "_stop_group", stopped)
    identities = Mock(return_value=("42", "100"))
    if outcome == "pid-reused": identities.side_effect = [("42", "100"), ("42", "200"), ("42", "200")]
    monkeypatch.setattr(subject, "_daemon_identity", identities)
    expected = payload["buildIdentity"]
    app = {**expected, "name": "eMuleBB", "apiVersion": "v1", "lifecycle": {"state": "running"}}
    if outcome == "source": app["sourceRevision"] = "9" * 40
    if outcome == "version": app["version"] = "wrong-version"
    def request(port, api_key=None):
        assert port == 32123
        if api_key is None: return (200 if outcome == "unauthorized-open" else 401), {}
        assert identities.call_count == 1, "the owned PID birth must be bound before authenticated REST"
        assert api_key == "SyntheticAndroidKeyMaterial1234567890"
        return (401 if outcome == "auth-failure" else 200), {"data": app, "meta": {"apiVersion": "v1"}}
    def settings(port, path, key):
        assert (port, path, key) == (32123, "/api/v1/settings", "SyntheticAndroidKeyMaterial1234567890")
        assert identities.call_count == 1
        return 200, json.dumps({"meta": {"apiVersion": "v1"}, "data": {
            "saved": {"network": {
                "autoSeedDiscovery": {"mode": "default", "value": False},
                "publicStun": {"mode": "default", "value": False},
            }},
            "effective": {"network": {"autoSeedDiscovery": outcome == "discovery", "publicStun": outcome == "stun"}},
        }}).encode()
    monkeypatch.setattr("emule_test_harness.android_apk_lifecycle._request", settings)
    monkeypatch.setattr(subject, "_rest_app", request)
    def command(*arguments, **kwargs):
        calls.append(arguments)
        if "--no-rebind" in arguments: return "32123"
        if "--remove" in arguments and outcome == "forward-cleanup": raise RuntimeError("forward cleanup failed")
        if "test" in arguments and arguments[-1].startswith("/owned/caller-cwd/") and outcome == "cwd-profile":
            raise RuntimeError("caller CWD contains a profile")
        if "stat" in arguments: return "644" if outcome == "permissions" else "600"
        if "head" in arguments:
            assert identities.call_count == 1, "the owned PID birth must precede bootstrap inspection"
            return BOOTSTRAP.replace("SyntheticAndroidKeyMaterial1234567890", "short") if outcome == "short-key" else BOOTSTRAP
        if "cat" in arguments: return "42"
        return ""
    if outcome == "success":
        result = subject._fresh_profile_startup(command, payload, "/owned", adb="private-adb", child={}, report_dir=tmp_path, progress=progress)
        assert result["status"] == "passed" and result["profilePlacement"] == "executable-directory"
        assert result["unauthenticatedStatus"] == 401 and result["authenticatedStatus"] == 200
        assert result["shutdown"] == {"signal": "SIGTERM", "identityVerified": True, "exitCode": 0, "graceful": True, "forwardRemoved": True}
        assert result["app"]["sourceRevision"] == expected["sourceRevision"]
        assert "SyntheticAndroidKeyMaterial" not in json.dumps(result)
        assert not stopped.called
    else:
        with pytest.raises((RuntimeError, subprocess.TimeoutExpired)):
            subject._fresh_profile_startup(command, payload, "/owned", adb="private-adb", child={}, report_dir=tmp_path, progress=progress)
        if outcome in {"discovery", "stun"}:
            assert progress["failureStage"] == "fresh-seed-discovery"
        if outcome in {"source", "version", "pid-reused", "timeout"}:
            assert progress["failureStage"] == {"source": "app-identity", "version": "app-identity",
                                                "pid-reused": "shutdown-identity", "timeout": "shutdown-wait"}[outcome]
    assert calls[-1] == ("-s", "emulator-5554", "forward", "--remove", "tcp:32123")
    capture.close.assert_called_once()
    assert launcher.call_args.args[2:5] == ("/owned/startup-exe/emulebb-rust", "/owned/caller-cwd", "/owned")
    signals = [call for call in calls if "kill" in call]
    if outcome == "pid-reused":
        assert not signals and stopped.called
    if outcome in {"success", "exit", "forward-cleanup"}:
        assert signals == [("-s", "emulator-5554", "shell", "kill", "-TERM", "42")]
    if outcome == "early-exit":
        assert progress["daemonExitCode"] == 1
        assert progress["startupFailure"]["context"] == "interface-enumeration"
        assert progress["startupFailure"]["systemCondition"] == "operation-not-permitted"
        assert not signals and not stopped.called
        assert "SyntheticPrivateValue" not in json.dumps(progress["startupFailure"])


def test_fixed_daemon_launcher_has_no_profile_or_key_arguments_and_owns_bounded_private_log(tmp_path, monkeypatch):
    process, capture = Mock(pid=42, stdout=Mock()), Mock()
    spawn = Mock(return_value=process)
    sink = Mock(return_value=capture)
    monkeypatch.setattr(subject.subprocess, "Popen", spawn)
    monkeypatch.setattr(subject, "AsyncBinaryCapture", sink)
    subject._start_production_daemon("private-adb", {"PRESERVED": "value"}, "/owned/exe/emulebb-rust", "/owned/cwd", "/owned", tmp_path)
    arguments = spawn.call_args.args[0]
    assert arguments[:7] == ["private-adb", "-P", "5037", "-s", "emulator-5554", "shell", "sh"]
    assert "--profile" not in str(arguments) and "api_key" not in str(arguments)
    assert "exec env LD_LIBRARY_PATH=/owned /owned/exe/emulebb-rust" in arguments[-1]
    assert spawn.call_args.kwargs["start_new_session"] is True
    sink.assert_called_once_with(tmp_path / "daemon-startup.log", max_segment_bytes=65536, retained_segments=2)


@pytest.mark.parametrize("message,context", [
    ("CANNOT LINK EXECUTABLE /private/path", "dynamic-linker"),
    ("/system/bin/sh: inaccessible or not found", "shell-launch"),
    ("Expect rustls-platform-verifier to be initialized", "platform-verifier-uninitialized"),
    ("failed to enumerate local interfaces", "interface-enumeration"),
    ("failed to acquire exclusive ownership of profile /private/path", "profile-lock"),
    ("failed to open metadata store under /private/path", "metadata-open"),
    ("failed to create default profile /private/path", "profile-directory"),
    ("failed to open retained logs under /private/path", "logging-initialization"),
    ("invalid canonical bootstrap template", "bootstrap-template"),
    ("profile settings /private/path requires owner-only permissions", "bootstrap-permissions"),
    ("failed to load daemon settings", "settings-load"),
    ("failed to parse settings /private/path", "bootstrap-parse"),
    ("rest.api_key is a placeholder", "bootstrap-key-validation"),
    ("unrecognized private diagnostic", "unknown"),
])
def test_private_startup_capture_returns_only_fixed_context_and_condition_codes(tmp_path, message, context):
    path = tmp_path / "daemon-startup.log"
    subject.rotated_path(path, 1).write_text("Created eMuleBB profile at /private/profile\nAPI key: SyntheticPrivateValue\n")
    path.write_text("starting emulebb-rust\n" + message + "\nOperation not supported (os error 95)\n")
    result = subject._startup_failure_context(path)
    assert result == {"context": context, "systemCondition": "operation-not-supported",
                      "errorSource": "private-console", "privateOutputAvailable": True,
                      "bootstrapCreated": True, "runtimeEntered": True, "daemonRunErrorReported": False}
    assert "SyntheticPrivateValue" not in json.dumps(result) and "/private/" not in json.dumps(result)


def test_private_startup_capture_never_reads_oversized_or_missing_segments(tmp_path):
    path = tmp_path / "daemon-startup.log"
    path.write_bytes(b"x" * 65537)
    result = subject._startup_failure_context(path)
    assert result == {"context": "unknown", "systemCondition": "unknown", "privateOutputAvailable": False,
                      "errorSource": "private-console", "bootstrapCreated": False, "runtimeEntered": False, "daemonRunErrorReported": False}


def test_startup_file_probe_exposes_only_fixed_profile_presence_booleans():
    calls = []
    def command(*arguments):
        calls.append(arguments)
        if "emulebb-rust-settings.toml" in arguments[-1]: return "present"
        if ".emulebb-profile.lock" in arguments[-1]: return "absent"
        return "synthetic-private-output"
    assert subject._startup_file_flags(command, "/owned/startup-exe") == {"bootstrapExists": True, "leaseExists": False}
    assert len(calls) == 3 and all(call[:5] == ("-s", "emulator-5554", "shell", "sh", "-c") for call in calls)
    assert all("--profile" not in str(call) and "api_key" not in str(call) for call in calls)


@pytest.mark.parametrize("outcome", ["fatal", "warning-only", "wrong-target", "malformed", "multiple", "bad-error",
                                    "oversize-file", "oversize-record", "oversize-return", "changed", "invalid-name", "utf8", "unavailable", "deep-json"])
def test_retained_jsonl_classifies_only_one_exact_fatal_error_field(outcome):
    directory = "/owned/startup-exe"
    filename = "emulebb-rust.2026-11-13.jsonl"
    error = ("p2pBindIp or p2pBindInterface is required because no default-route IPv4 interface was detected; "
             "private path /private/profile and key SyntheticPrivateValue")
    fatal = {"level": "ERROR", "target": "emulebb_rust",
             "fields": {"message": "daemon terminated with an error", "error": error}}
    warning = {"level": "WARN", "target": "emulebb_rust",
               "fields": {"message": "unrelated warning", "error": "failed to enumerate local interfaces"}}
    if outcome == "wrong-target": fatal["target"] = "unrelated"
    if outcome == "bad-error": fatal["fields"]["error"] = {"private": "SyntheticPrivateValue"}
    if outcome == "oversize-record": fatal["fields"]["error"] = "x" * 32769
    records = [warning] if outcome == "warning-only" else [warning, fatal]
    if outcome == "multiple": records.append(fatal)
    data = ("\n".join(json.dumps(item) for item in records) + "\n").encode()
    if outcome == "malformed": data = b"invalid private JSON\n"
    if outcome == "utf8": data = b"\xff\n"
    if outcome == "deep-json": data = b"[" * 2000 + b"0" + b"]" * 2000
    calls = []
    def command(*arguments, **kwargs):
        calls.append(arguments)
        if outcome == "unavailable": raise RuntimeError("private transport detail")
        if "ls" in arguments: return "../private/path" if outcome == "invalid-name" else filename
        if "stat" in arguments:
            return "65537" if outcome == "oversize-file" else str(len(data) + (1 if outcome == "changed" else 0))
        if "exec-out" in arguments:
            assert kwargs["binary"] is True
            assert arguments[3:6] == ("head", "-c", "65537")
            return b"x" * 65537 if outcome == "oversize-return" else data
        return ""
    value = subject._retained_fatal_context(command, directory)
    if outcome == "fatal":
        assert value == {"context": "p2p-default-route-missing", "systemCondition": "unknown",
                         "errorSource": "retained-jsonl", "fatalRecordStatus": "matched"}
    else:
        assert value["context"] == "unknown"
        assert value["fatalRecordStatus"] == {"warning-only": "missing", "wrong-target": "missing", "malformed": "malformed",
            "multiple": "ambiguous", "bad-error": "malformed", "oversize-file": "unbounded", "oversize-record": "unbounded",
            "oversize-return": "unbounded", "changed": "changed", "invalid-name": "unbounded", "utf8": "malformed",
            "unavailable": "unavailable", "deep-json": "malformed"}[outcome]
    assert "SyntheticPrivateValue" not in json.dumps(value) and "/private/" not in json.dumps(value)
    assert all(call[:2] == ("-s", "emulator-5554") for call in calls)


@pytest.mark.parametrize("error,context", [
    ("failed to generate ED2K secure-ident RSA keypair", "secure-ident-generation"),
    ("failed to bind REST/WebUI TCP listener at /private/listener", "rest-listener-bind"),
    ("p2pBindIp or p2pBindInterface is required because multiple default-route IPv4 interfaces were detected", "p2p-default-route-ambiguous"),
    ("p2pBindIp or p2pBindInterface is required when VPN Guard blocks public P2P", "p2p-vpn-binding-required"),
    ("failed to inventory ED2K transfer root /private/root", "transfer-root-inventory"),
    ("core settings snapshot is missing", "core-settings-missing"),
    ("no such table: private_table", "sqlite-schema-table"),
])
def test_fatal_context_codes_cover_real_post_entry_owner_and_backend_families(error, context):
    assert subject._classify_startup_error(error.encode())["context"] == context
