"""The private Buddy run must demonstrate translation at two different routers."""

from __future__ import annotations

import json
from contextlib import ExitStack
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from emule_test_harness import amule_client, native_kad_nat as nat, native_kad_nat_guest as guest

ROLES = ("attempted", "peer_in", "peer_out", "peer_tcp", "signal_in", "signal_out", "observed", "remapped")


@pytest.mark.parametrize("option,handler", [
    ("--buddy-keepalive", "observe_keepalive"),
    ("--port-restart", "observe_port_restart"),
])
def test_guest_scenarios_run_separately_from_lease_fixtures(monkeypatch, tmp_path, option, handler):
    from emule_test_harness import script_modules

    entry = script_modules.load_script_module("keepalive_entry", "smoke-rust-nat-lease.py")
    run = Mock()
    monkeypatch.setattr(guest, handler, run)
    monkeypatch.setattr(entry, "qualify", lambda *_args, **_kwargs: pytest.fail("unexpected daemon"))
    argv = ["smoke", "--rust-repo", str(tmp_path), option]
    monkeypatch.setattr(entry.sys, "argv", argv)
    entry.main()
    run.assert_called_once_with(tmp_path)
    other = "--port-restart" if option == "--buddy-keepalive" else "--buddy-keepalive"
    for conflict in (other, "--partial-source-exchange", "--gluetun-control", "--gateway-restart"):
        monkeypatch.setattr(entry.sys, "argv", [*argv, conflict])
        with pytest.raises(SystemExit):
            entry.main()
    run.assert_called_once()


@pytest.mark.parametrize("input_name", ["executable", "openapi"])
def test_port_restart_rejects_changed_guest_inputs(tmp_path, input_name):
    inputs = {"executable": tmp_path / "emulebb-rust-diagnostics", "openapi": tmp_path / "contract.yaml"}
    for name, path in inputs.items():
        path.write_bytes(name.encode("ascii"))
    config = {
        "case": guest.PORT_RESTART, "rust": str(tmp_path / "emulebb-rust"),
        "sha256": {name: guest._sha256(path) for name, path in inputs.items()},
        **{name: str(path) for name, path in inputs.items()},
    }
    guest._verify_port_inputs(config)
    with pytest.raises(ValueError, match="Unexpected port restart"):
        guest._verify_port_inputs(dict(config, sha256={}))
    inputs[input_name].write_bytes(b"superseded")
    with pytest.raises(ValueError, match=f"mismatch for {input_name}"):
        guest._verify_port_inputs(config)


def test_linux_pair_defers_desktop_imports_for_each_swarm(tmp_path, monkeypatch):
    from emule_test_harness import script_modules

    monkeypatch.setattr(script_modules.sys, "platform", "linux")
    for owner in ("first", "second"):
        monkeypatch.setitem(script_modules.sys.modules, f"{owner}_desktop", None)
    calls = []
    (tmp_path / "desktop-helper.py").write_text(
        "calls.append(__name__)\nvalue = 17\n", encoding="utf-8",
    )

    def load(owner):
        return script_modules.load_script_module(
            "desktop", "desktop-helper.py", scripts_dir=tmp_path,
            initial_globals={"calls": calls}, desktop_owner=owner,
        )

    first, second = load("first"), load("second")
    assert calls == []
    assert second.value == first.value == 17
    assert calls == ["second_desktop", "first_desktop"]



@pytest.mark.parametrize(("suffix", "flag"), [("quic", 0x40), ("utp", 0x80)])
def test_single_transport_must_be_declared_by_both_external_endpoints(suffix, flag):
    fixture = guest.Pair({"case": f"buddy-nat-{suffix}"}, None, None, None, None)
    assert not fixture.restricted
    assert fixture.transport(flag | 0x21, flag | 0x01) == suffix
    for invalid in (0, 0xC0, 0xC0 ^ flag):
        with pytest.raises(ValueError, match="transport"):
            fixture.transport(invalid | 0x21, flag | 0x01)
        with pytest.raises(ValueError, match="transport"):
            fixture.transport(flag | 0x21, invalid | 0x01)
    stock = guest.Pair({"case": "buddy-nat"}, None, None, None, None)
    assert stock.transport(0xE1, 0xC1) is None
    with pytest.raises(ValueError, match="transport"):
        stock.transport(flag, flag)


@pytest.mark.parametrize(("suffix", "expected"), [
    ("", None), ("-restricted", None), ("-quic", "quic"), ("-utp", "utp"),
])
def test_native_case_selects_exactly_its_verified_pair(monkeypatch, tmp_path, suffix, expected):
    from emule_test_harness import rust_client

    monkeypatch.setattr(guest, "os", SimpleNamespace(name="nt"))
    monkeypatch.setattr(rust_client, "verified_runtime_stage", lambda *args, **kwargs: {})
    dtt = SimpleNamespace(resolve_amule_client=Mock(return_value=SimpleNamespace(available=False, reason="test")),
                          get_workspace_output_root=lambda: tmp_path)
    args = SimpleNamespace(native_firewall_case="buddy-nat" + suffix, amule_revision="b" * 40)
    paths = SimpleNamespace(workspace_root=tmp_path)
    with pytest.raises(RuntimeError, match="current Linux aMule"):
        guest.observe(dtt=dtt, paths=paths, args=args, rust_repo=tmp_path)
    dtt.resolve_amule_client.assert_called_once_with(
        tmp_path, expected_revision=args.amule_revision, linux_reader=True, linux_only_transport=expected,
        require_media_probe=False,
    )


def counters(**values):
    return {
        name: {"bytes": values.get(name, 0), "packets": (values.get(name, 0) + 499) // 500}
        for name in ROLES
    }


def transfer(*, restricted=False):
    size = 262144
    before = [counters(observed=60), counters()]
    after = [
        counters(observed=600, signal_in=800, attempted=110 if not restricted else 0,
                 peer_in=110 if not restricted else 0, peer_out=size if not restricted else 64),
        counters(observed=300, signal_out=300, attempted=size if not restricted else 64,
                 remapped=64 if restricted else 0,
                 peer_in=size if not restricted else 0, peer_out=110 if not restricted else 0),
    ]
    return dict(before=before, after=after, restricted=restricted, size=size, delivered=not restricted)


@pytest.mark.parametrize("restricted", [True, False])
def test_translators_need_real_post_request_attempts_and_both_signal_legs(restricted):
    values = transfer(restricted=restricted)
    verdict = nat.evidence(**values)
    assert verdict["intermediaryIpBytes"] == 1100
    assert verdict["routers"][0]["observed"] == {"bytes": 540, "packets": 1}
    assert verdict["restricted"] is restricted
    for role, field in ((0, "signal_in"), (1, "signal_out")):
        invalid = transfer(restricted=restricted)
        invalid["after"][role][field] = {"bytes": 0, "packets": 0}
        with pytest.raises(ValueError, match="Both legs"):
            nat.evidence(**invalid)
    for row in values["after"]:
        row["attempted"] = {"bytes": 0, "packets": 0}
    with pytest.raises(ValueError, match="crossed"):
        nat.evidence(**values)


@pytest.mark.parametrize("fault", [
    "wrong-direction", "no-return", "rollback", "boolean", "partial", "unsent",
    "tcp", "relay", "missing-router", "direct-under-restriction", "unexpected-delivery",
])
def test_counter_proof_cannot_substitute_signalling_for_transfer(fault):
    values = transfer(restricted=fault in {"direct-under-restriction", "unexpected-delivery"})
    target, reader = values["after"]
    if fault == "wrong-direction":
        target["peer_out"]["bytes"] = values["size"] - 1
    elif fault == "no-return":
        reader["peer_out"] = {"bytes": 0, "packets": 0}
    elif fault == "rollback":
        target["observed"]["bytes"] = 57
    elif fault == "boolean":
        target["signal_in"]["bytes"] = True
    elif fault == "partial":
        reader["observed"]["packets"] = 0
    elif fault == "unsent":
        values["delivered"] = False
    elif fault == "tcp":
        target["peer_tcp"] = {"bytes": 56, "packets": 1}
    elif fault == "relay":
        reader["signal_in"] = {"bytes": values["size"], "packets": 200}
    elif fault == "missing-router":
        values["before"].pop()
    elif fault == "direct-under-restriction":
        reader["peer_in"] = {"bytes": 222, "packets": 1}
    elif fault == "unexpected-delivery":
        values["delivered"] = True
    with pytest.raises(ValueError):
        nat.evidence(**values)


def test_restricted_attempts_require_the_other_routers_remapped_port():
    values = transfer(restricted=True)
    values["after"][1]["remapped"] = {"bytes": 0, "packets": 0}
    with pytest.raises(ValueError, match="destination-specific UDP source port"):
        nat.evidence(**values)



def test_no_external_route_or_unbound_ingress_and_no_host_firewall():
    normal = nat._rules(nat.TARGET, False)
    restricted = nat._rules(nat.TARGET, True)
    assert 'ip saddr 203.0.113.222 ip daddr 198.51.100.221 udp dport @active dnat to 10.64.1.2' in normal
    assert "timeout 6m" in normal and "size 1" in normal
    assert "dnat" not in restricted and "snat to 198.51.100.221:43211" in restricted
    assert restricted.index("snat to 198.51.100.221:43211") < restricted.index("snat to 198.51.100.221:41102")
    assert "udp sport 44212 counter name remapped" in restricted
    assert "remapped" not in normal and ":43211" not in normal
    for rules in (normal, restricted):
        assert "flush" not in rules and "policy drop" in rules and "0.0.0.0/0" not in rules
    with pytest.raises(ValueError):
        nat._rules(SimpleNamespace(), False)
    with pytest.raises(ValueError):
        nat._rules(nat.READER, 1)


@pytest.mark.parametrize("condition", ["host", "mount", "unexpected-link", "route", "uid0", "user-range"])
def test_no_setup_outside_a_fresh_unprivileged_namespace(monkeypatch, condition, tmp_path):
    before = ("uts0", "net0", "user0", "mnt0")
    after = ("uts1", "net0" if condition == "host" else "net1", "user1", "mnt0" if condition == "mount" else "mnt1")
    monkeypatch.setattr(nat, "isolation_parent", lambda: after)
    mapping = {"uid0": "0 0 1", "user-range": "0 1000 10"}.get(condition, "0 1000 1")
    monkeypatch.setattr(Path, "read_text", lambda *a, **kw: mapping)
    links = '[{"ifname":"lo"}]' if condition != "unexpected-link" else '[{"ifname":"eth0"}]'
    routes = "[]" if condition != "route" else '[{"dst":"default"}]'
    command = Mock(side_effect=[links, routes])
    monkeypatch.setattr(nat, "_command", command)
    with ExitStack() as owned, pytest.raises(RuntimeError):
        nat.open_lab(owned, before, (nat.RELAY,), profiles=tmp_path / "private-profiles", restricted=False)
    assert [c.args[:4] for c in command.call_args_list] == [
        ("ip", "-j", "link", "show"), ("ip", "-j", "route", "show"),
    ]


def test_guest_will_not_accept_an_ordinary_profile_directory(tmp_path, monkeypatch):
    command = Mock()
    monkeypatch.setattr(nat, "_command", command)
    profiles = tmp_path / "private-profiles"
    with pytest.raises(RuntimeError, match="owner-only"):
        nat._private_profiles(profiles)
    assert command.call_args.args[:4] == ("mount", "--no-mtab", "-t", "tmpfs")
    assert "nodev,nosuid,noexec" in command.call_args.args[-3]
    assert command.call_args.args[-1] == str(profiles)
    with pytest.raises(FileExistsError):
        nat._private_profiles(profiles)
    assert command.call_count == 1



def test_scoped_control_never_dials_the_host_or_exposes_the_password(monkeypatch, tmp_path):
    run = Mock(return_value=SimpleNamespace(returncode=0, stdout="OK"))
    monkeypatch.setattr(amule_client.subprocess, "run", run)
    config = tmp_path / "client"
    command = ["nsenter", "--net=/proc/98/ns/net", "--", *nat.CLIENT_COMMAND]
    control = amule_client.NamespaceControl(tmp_path / "amulecmd", config, lambda: command)
    assert amule_client.run_command(control, ec_port=42203, ec_password="test-only", command="status") == "OK"
    argv = run.call_args.args[0]
    assert argv[:len(command)] == command and "--host=127.0.0.1" in argv
    assert "--config-file=" + str(config / "remote.conf") in argv
    assert run.call_args.kwargs["input"] == "test-only\n" and "test-only" not in str(argv)


def test_no_time_based_pass_without_a_terminal_native_result(tmp_path):
    fixture = guest.Pair({}, None, None, None, None)
    stats = "Rendezvous Connected: 0\nRendezvous Accepted: 1"
    evidence = ("Requested Rendezvous Connected: 0\nRequested Rendezvous Sent: 1\n"
                "Requested Rendezvous Timed Out: 1\nRequested Rendezvous Failed: 0")
    outcome = fixture.check_failure(lambda: stats, lambda _: evidence, tmp_path / "absent", 1)
    assert outcome["timedOut"] == 1
    with pytest.raises(ValueError, match="accepted introduction"):
        fixture.check_failure(lambda: stats.replace("Accepted: 1", "Accepted: 0"), lambda _: evidence,
                              tmp_path / "absent", 1)
    with pytest.raises(ValueError, match="unexpectedly produced"):
        fixture.check_failure(lambda: stats, lambda _: evidence.replace("Connected: 0", "Connected: 1"),
                              tmp_path / "absent", 1)


def test_selected_linux_stage_must_match_both_the_target_and_executable(tmp_path, monkeypatch):
    from emule_test_harness import rust_client

    source = tmp_path / "workspaces/agents/native/emulebb-rust"
    root = tmp_path / "tools/workstreams/native/emulebb-rust" / guest.TARGET_TRIPLE
    binary = root / "bin/emulebb-rust-diagnostics"
    binary.parent.mkdir(parents=True)
    binary.write_bytes(b"Linux diagnostic fixture")
    receipt = {"schema": "emulebb.rust-runtime-stage/1", "workstream": "native", "target": root.name,
               "source": {"path": str(source), "revision": "b" * 40},
               "stageRoot": str(root), "executable": str(binary), "receipt": str(root / "stage.json")}
    verify = Mock(return_value=SimpleNamespace(returncode=0, stdout=json.dumps(receipt)))
    monkeypatch.setattr(rust_client, "get_required_emule_workspace_root", lambda: tmp_path)
    monkeypatch.setattr(rust_client, "resolve_selected_workspace_repo", lambda *_: source.parent / "emulebb-build")
    monkeypatch.setattr(rust_client.subprocess, "run", verify)
    assert rust_client.verified_runtime_stage(source, tmp_path, diagnostics=True, target=root.name) == receipt
    assert verify.call_args.args[0][-2:] == ["--target", root.name]
    verify.return_value.stdout = json.dumps({**receipt, "target": "x86_64-pc-windows-msvc"})
    with pytest.raises(RuntimeError, match="selected guest target"):
        rust_client.verified_runtime_stage(source, tmp_path, diagnostics=True, target=root.name)
    with pytest.raises(ValueError):
        rust_client.verified_runtime_stage(source, tmp_path, target=root.name)


def test_wsl_script_uses_harness_python_entry_and_existing_pid_owner(monkeypatch, tmp_path):
    from emule_test_harness import rust_ed2k

    monkeypatch.setattr(rust_ed2k, "wsl_path", lambda path, _: "/converted/" + path.name)
    launch = Mock()
    monkeypatch.setattr(rust_ed2k.subprocess, "Popen", launch)
    options = {"distribution": "Ubuntu", "python_script": True}
    args = ([], tmp_path / "guest.log", tmp_path / "guest.pid")
    process = rust_ed2k.start_wsl_managed_executable(Path(guest.__file__), *args, **options)
    assert process.proxy == launch.return_value
    assert launch.call_args.args[0][-6:] == [
        "--pid-file", "/converted/guest.pid", "--", "/usr/bin/python3", "-B", "/converted/native_kad_nat_guest.py",
    ]
    with pytest.raises(ValueError, match="Harness"):
        rust_ed2k.start_wsl_managed_executable(tmp_path / "other.py", *args, **options)
    assert launch.call_count == 1
