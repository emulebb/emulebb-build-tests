import io
import json
from contextlib import nullcontext
from types import SimpleNamespace
from urllib.error import HTTPError

import pytest

from emule_test_harness import rust_windows_vpn as vpn
from emule_test_harness.rust_windows_vpn import WireTarget, require_wire_evidence


@pytest.mark.parametrize(("address", "control_tcp", "valid"), [
    ("93.184.216.34", 4663, True),
    ("192.0.2.34", 4663, False),
    ("93.184.216.34", 4662, False),
    ("93.184.216.34", True, False),
])
def test_wire_target_requires_unicast_and_distinct_fixture_ports(tmp_path, address, control_tcp, valid):
    path = tmp_path / "inputs.json"
    path.write_text(json.dumps({"rust_windows_vpn": {
        "address": address, "ed2k_port": 4662, "kad_port": 4672,
        "control_tcp_port": control_tcp, "control_udp_port": 4673,
    }}), encoding="utf-8")
    if valid:
        assert WireTarget.load(path).capture_filter == (
            "dst host 93.184.216.34 and (tcp dst port 4662 or udp dst port 4672 "
            "or tcp dst port 4663 or udp dst port 4673)"
        )
    else:
        with pytest.raises(ValueError):
            WireTarget.load(path)


def test_live_capture_requires_observable_controls_and_no_physical_product_traffic():
    tunnel = {"ed2k": 1, "kad": 1}
    physical = {"ed2k": 0, "kad": 0, "controlTcp": 1, "controlUdp": 1}
    require_wire_evidence(tunnel, physical, tunnel)
    with pytest.raises(AssertionError, match="Physical interface carried"):
        require_wire_evidence(tunnel, {**physical, "kad": 1}, tunnel)
    with pytest.raises(RuntimeError, match="did not see both control probes"):
        require_wire_evidence(tunnel, {**physical, "controlTcp": 0}, tunnel)
    with pytest.raises(RuntimeError, match="after readmission"):
        require_wire_evidence(tunnel, physical, {**tunnel, "ed2k": 0})


def test_registered_campaign_drives_both_protocols_across_all_phases(tmp_path, monkeypatch):
    monkeypatch.setattr(vpn, "os", SimpleNamespace(name="nt", environ={"X_LOCAL_IP": "192.0.2.100"}))
    monkeypatch.setattr(vpn, "get_workspace_output_root", lambda: tmp_path)
    monkeypatch.setattr(vpn, "time", SimpleNamespace(sleep=lambda seconds: None, time_ns=lambda: 1))
    monkeypatch.setattr(vpn.WireTarget, "load", lambda path: WireTarget("93.184.216.34", 4662, 4672, 4663, 4673))
    monkeypatch.setattr(vpn.hideme_vpn, "require_full_tunnel_ready", lambda: {"bindIp": "127.0.0.1"})
    monkeypatch.setattr(vpn.hideme_vpn, "hideme_adapter_up", lambda: False)
    monkeypatch.setattr(vpn.rust_client, "verified_runtime_stage", lambda *args: {"executable": "fixture.exe"})
    prepared = {}
    monkeypatch.setattr(vpn.rust_client, "write_rust_profile", lambda profile, **kwargs: prepared.update(kwargs))
    monkeypatch.setattr(vpn, "initialize_local_discovery", lambda *args: None)
    monkeypatch.setattr(vpn.rust_client, "spawn_rust_daemon", lambda *args, **kwargs:
                        SimpleNamespace(wait=lambda timeout: 0))
    monkeypatch.setattr(vpn.rust_client, "stop_process_tree", lambda process: None)
    monkeypatch.setattr(vpn.capture, "resolve_windows_adapter_hints", lambda address:
                        SimpleNamespace(guid=address, alias=address))
    monkeypatch.setattr(vpn.capture, "discover_capture_interfaces", lambda: [])
    monkeypatch.setattr(vpn.capture, "resolve_capture_interface", lambda interfaces, hints:
                        SimpleNamespace(device=hints.guid))
    monkeypatch.setattr(vpn.capture, "ManagedDumpcapCapture", lambda **kwargs:
                        nullcontext(SimpleNamespace(output_path=kwargs["output_path"])))
    physical = {"ed2k": 0, "kad": 0, "controlTcp": 1, "controlUdp": 1}
    monkeypatch.setattr(vpn, "wire_counts", lambda path, target:
                        physical if path.stem == "physical" else {"ed2k": 1, "kad": 1})
    phase = "up"
    requests = []

    def wait(description, timeout, callback):
        nonlocal phase
        if description == "hide.me withdrawal":
            phase = "down"
        elif description == "hide.me restoration":
            phase = "restored"
        result = callback()
        assert result, description
        return result

    def api(url, path, **kwargs):
        requests.append((phase, path))
        if path.endswith("/network"):
            return {"data": {
                "vpnGuard": {"startupBlocked": phase == "down"},
                "binding": {"activeInterfaceName": "127.0.0.1"},
                "diagnostics": {"readiness": "waiting_for_binding" if phase == "down" else "ready"},
            }}
        if phase == "down":
            error = b'{"error":{"code":"INVALID_ARGUMENT","message":"blocked by VPN guard: fixture"}}'
            raise HTTPError(url, 400, "", {}, io.BytesIO(error))
        return {"data": {"id": 7}}

    monkeypatch.setattr(vpn, "wait_until", wait)
    monkeypatch.setattr(vpn, "http_json", api)
    controls = []
    monkeypatch.setattr(vpn, "send_controls", lambda source, target: controls.append((phase, source)))
    report = json.loads(vpn.qualify(tmp_path, tmp_path, 20).read_text(encoding="utf-8"))
    assert report["passed"] and report["restDenied"]
    assert controls == [("down", "192.0.2.100")]
    assert prepared["rest_addr"] == "127.0.0.1"
    settings = prepared["settings"]
    assert settings["network.p2p.udpPort"] not in (settings["network.p2p.tcpPort"],
                                                    settings["network.p2p.tcpPort"] + 4)
    for state in ("up", "down", "restored"):
        assert (state, "/api/v1/servers/7/operations/connect") in requests
        assert (state, "/api/v1/kad/operations/bootstrap") in requests
