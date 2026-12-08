"""Synthetic provider reset evidence without Docker, a provider or credentials."""

from contextlib import contextmanager
from copy import deepcopy
import json
from threading import Event
import tomllib
from types import SimpleNamespace

import pytest

from emule_test_harness import gluetun_provider_recovery as subject


@pytest.mark.parametrize("fault", [None, "published", "writable", "firewall", "app-command", "broad-role"])
def test_control_overlay_proves_only_the_loopback_api_fixture(tmp_path, fault):
    overlay, auth, key = subject.control_overlay(tmp_path)
    role, = tomllib.loads(auth.read_text())["roles"]
    assert role["routes"] == ["GET /v1/vpn/status", "PUT /v1/vpn/status"]
    assert role["auth"] == "apikey" and role["apikey"] == key
    assert key not in overlay.read_text()
    base = {"services": {
        "gluetun": {"environment": {"VPN_TYPE": "openvpn"}, "volumes": [], "ports": [
            {"host_ip": "127.0.0.1", "published": "20017", "target": 20017, "protocol": "tcp"},
        ]},
        "emulebb-rust": {"network_mode": "service:gluetun"},
    }}
    resolved = deepcopy(base)
    fixture = json.loads(overlay.read_text())["services"]["gluetun"]
    resolved["services"]["gluetun"]["environment"].update(fixture["environment"])
    resolved["services"]["gluetun"]["volumes"].extend(fixture["volumes"])
    client = resolved["services"]["gluetun"]
    if fault == "published":
        client["ports"].append({"target": 8000})
    elif fault == "writable":
        client["volumes"][0]["read_only"] = False
    elif fault == "firewall":
        client["environment"]["FIREWALL"] = "off"
    elif fault == "app-command":
        resolved["services"]["emulebb-rust"]["command"] = ["new-command"]
    elif fault == "broad-role":
        client["environment"]["HTTP_CONTROL_SERVER_AUTH_DEFAULT_ROLE"] = '{"auth":"none"}'
    if fault is None:
        subject.admit_control_overlay(base, resolved, auth)
    else:
        with pytest.raises(ValueError):
            subject.admit_control_overlay(base, resolved, auth)


@pytest.mark.parametrize(("config", "expected"), [
    ("proto tcp-client\nremote 192.0.2.12 443\n", ("tcp", "192.0.2.12", 443)),
    ("remote 192.0.2.12 1443 udp4\n", ("udp", "192.0.2.12", 1443)),
    ("remote 192.0.2.12\nrport 443\n", ("udp", "192.0.2.12", 443)),
    ("remote 192.0.2.12\nremote 192.0.2.14\n", None),
    ("remote provider.invalid 443 udp\n", None),
    ("remote 192.0.2.12 443 unknown\n", None),
])
def test_openvpn_carrier_has_one_exact_numeric_endpoint(tmp_path, config, expected):
    path = tmp_path / "custom.conf"
    path.write_text(config)
    if expected is None:
        with pytest.raises(ValueError, match="single explicit IPv4"):
            subject.carrier_endpoint(path)
    else:
        assert subject.carrier_endpoint(path) == expected


def test_control_authentication_is_sent_only_over_stdin():
    calls = []

    def docker(*arguments, **kwargs):
        calls.append(arguments)
        assert kwargs["input_text"] == "X-API-Key: ephemeral-test-key\n"
        assert "ephemeral-test-key" not in " ".join(arguments)
        assert arguments[-1] == "http://127.0.0.1:8000/v1/vpn/status"
        return SimpleNamespace(returncode=0, stdout='{"status":"running"}')

    assert subject._control(docker, "app", "ephemeral-test-key") == "running"
    subject._control(docker, "app", "ephemeral-test-key", "stopped")
    assert "--request" not in calls[0] and '{"status": "stopped"}' in calls[1]


@pytest.mark.parametrize("fault", [None, "no-carrier", "not-ready", "exited", "dropped"])
def test_sensor_requires_real_carrier_and_complete_bounded_off_tunnel_capture(monkeypatch, fault):
    commands = []
    running = True

    def docker(*arguments, **kwargs):
        nonlocal running
        commands.append(arguments)
        if arguments[0] == "run" and "--rm" in arguments:
            assert arguments[-1] == "ip and tcp and dst host 192.0.2.12 and dst port 443"
            ok = fault != "no-carrier"
            return SimpleNamespace(returncode=0 if ok else 124, stdout="carrier" if ok else "")
        if arguments[0] == "run" and "--detach" in arguments:
            assert arguments[-1] == "(ip or ip6) and (tcp or udp) and not (ip and tcp and dst host 192.0.2.12 and dst port 443)"
        if arguments[0] == "logs":
            stderr = ("listening on eth0" if running else
                      "0 packets captured\n" + ("1" if fault == "dropped" else "0") + " packets dropped by kernel")
            return SimpleNamespace(stderr="" if fault == "not-ready" else stderr)
        if arguments[0] == "inspect":
            return SimpleNamespace(stdout="true" if running and fault != "exited" else "false")
        if arguments[0] == "kill":
            running = False
        return SimpleNamespace()

    def wait(probe, seconds, description):
        if not (value := probe()):
            raise RuntimeError(description)
        return value

    monkeypatch.setattr(subject, "_wait", wait)
    if fault:
        with pytest.raises(RuntimeError):
            with subject._packet_sensor(docker, "client", "campaign", "sensor-image", ("tcp", "192.0.2.12", 443)):
                pass
    else:
        with subject._packet_sensor(docker, "client", "campaign", "sensor-image", ("tcp", "192.0.2.12", 443)):
            pass
    if fault != "no-carrier":
        assert commands[-1] == ("rm", "--force", "campaign-egress-proof")


def _network(index, address, refresh, *, connected=True, kad_open=True):
    address = address or "192.0.2.2"
    mappings = [
        {"name": name, "backend": "pcp-natpmp", "protocol": protocol,
         "localAddr": f"{address}:{port}", "externalAddr": f"192.0.2.200:{port + 1}",
         "leaseKind": "finite", "leaseExpiresInSecs": 22}
        for name, protocol, port in (("ed2k_tcp", "tcp", 20019), ("kad_udp", "udp", 20020))
    ] if connected else []
    return {
        "/status": {"data": {
            "stats": {"ed2kConnected": connected, "ed2kHighId": connected},
            "kad": {"running": connected, "connected": connected, "firewallState": "open" if kad_open else "unknown"},
            "network": {
                "binding": {"resolveResult": "resolved" if connected else "waiting",
                            "activeConfiguredAddress": address if connected else None, "activeInterfaceIndex": index},
                "diagnostics": {"readiness": "ready", "endpoints": [
                    {"role": role, "localAddress": row["localAddr"], "advertisedPort": int(row["externalAddr"].split(":")[1]),
                     "gatewayGrant": {"externalAddress": row["externalAddr"], "backend": "pcp-natpmp", "leaseKind": "finite"}}
                    for role, row in zip(("ed2k_peer_tcp", "kad_udp"), mappings)
                ]},
            },
        }},
        "/nat": {"data": {"enabled": True, "backend": "pcp-natpmp", "protocol": "nat_pmp_v0",
                          "lastRefreshUnixSecs": refresh, "mappings": mappings}},
        "/servers": {"data": {"items": [{"endpoint": "fixture.invalid:4661", "enabled": True, "failedCount": 0}]}},
    }


@pytest.mark.parametrize("fault", [None, "restarted-daemon", "stale-leases", "same-index", "kad-not-open"])
def test_provider_proof_requires_autonomous_recovery_and_fresh_leases(monkeypatch, fault):
    stage, controls = "initial", []
    before = _network(5, "192.0.2.2", 50)
    after = _network(5 if fault == "same-index" else 6, "192.0.2.2",
                     50 if fault == "stale-leases" else 55, kad_open=fault != "kad-not-open")
    stopped = _network(None, None, 50, connected=False)

    def control(docker, app, key, action=None):
        nonlocal stage
        if action is not None:
            controls.append(action)
            stage = "outage" if action == "stopped" else "after"
        return "stopped" if stage == "outage" else "running"

    def read(endpoint):
        return {"initial": before, "outage": stopped, "after": after}[stage][endpoint]

    def tunnel(*args):
        return {"initial": (5, "192.0.2.2"), "outage": None,
                "after": (after["/status"]["data"]["network"]["binding"]["activeInterfaceIndex"], "192.0.2.2")}[stage]

    def wait(probe, seconds, description):
        if not (value := probe()):
            raise RuntimeError(description)
        return value

    @contextmanager
    def observation(*args):
        yield

    monkeypatch.setattr(subject, "_control", control)
    monkeypatch.setattr(subject, "tunnel_identity", tunnel)
    monkeypatch.setattr(subject, "process_identity",
                        lambda *_: 42 if fault == "restarted-daemon" and stage == "after" else 41)
    monkeypatch.setattr(subject, "_packet_sensor", observation)
    monkeypatch.setattr(subject, "_observe_rest", observation)
    monkeypatch.setattr(subject, "_wait", wait)

    def docker(*arguments):
        if arguments == ("inspect", "--format", "{{.State.Health.Status}}", "client"):
            return SimpleNamespace(stdout="healthy")
        assert arguments == ("exec", "client", "iptables", "-S", "OUTPUT")
        return SimpleNamespace(stdout="-P OUTPUT DROP")

    args = dict(client="client", app="app", project="campaign", capture_image="sensor",
                carrier=("udp", "192.0.2.12", 443), control_key="fixture", read=read)
    if fault:
        with pytest.raises(RuntimeError, match="provider recovery did not restore|replaced a container"):
            subject.prove_provider_reset(docker, **args)
    else:
        result = subject.prove_provider_reset(docker, **args)
        assert result["sameDaemon"] and result["tunnelInterfaceRecreated"] and result["authenticatedRestContinuous"]
        assert result["ed2kHighId"] and result["kadOpen"] and result["tcpNatPmp"] and result["udpNatPmp"]
        assert result["offTunnelPacketCount"] == 0 and result["tunnelIpv4Changed"] is False
    assert controls == ["stopped", "running"]


def test_rest_monitor_rejects_a_failure_between_two_successful_samples():
    unavailable, observed = Event(), Event()

    def read():
        if unavailable.is_set():
            observed.set()
            raise RuntimeError("synthetic outage")

    with pytest.raises(RuntimeError, match="Authenticated REST did not stay available"):
        with subject._observe_rest(read):
            unavailable.set()
            assert observed.wait(3)
            unavailable.clear()
