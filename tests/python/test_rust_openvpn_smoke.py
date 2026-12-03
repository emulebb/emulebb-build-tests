from __future__ import annotations

import argparse
import importlib.util
import json
import shlex
import sys
from pathlib import Path

import urllib.request

import pytest


def load_module():
    script = Path(__file__).resolve().parents[2] / "scripts" / "smoke-rust-openvpn.py"
    spec = importlib.util.spec_from_file_location("rust_openvpn_smoke_under_test", script)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def test_run_search_reads_canonical_items_and_total(monkeypatch) -> None:
    module = load_module()
    requests: list[tuple[str, str, dict[str, object] | None]] = []

    def request_json(
        url: str,
        _key: str,
        *,
        method: str = "GET",
        payload: dict[str, object] | None = None,
    ) -> dict[str, object]:
        requests.append((url, method, payload))
        if method == "POST":
            return {"data": {"id": "7"}}
        if method == "DELETE":
            return {"data": {}}
        return {
            "data": {
                "status": "complete",
                "items": [{"hash": "a" * 32}, {"hash": "b" * 32}],
                "total": 5,
            }
        }

    monkeypatch.setattr(module, "request_json", request_json)
    result = module.run_search(
        "http://127.0.0.1:14712/api/v1",
        "secret",
        method="server",
        query="ubuntu",
        timeout_seconds=60,
    )

    assert result["maximumResultCount"] == 5
    assert result["finalStatus"] == "complete"
    assert result["samples"][-1]["resultCount"] == 5
    assert result["samples"][-1]["pageItemCount"] == 2
    assert [row[1] for row in requests] == ["POST", "GET", "DELETE"]


def test_openvpn_compose_keeps_control_port_image_and_log_selection() -> None:
    compose = (
        Path(__file__).resolve().parents[2]
        / "scripts"
        / "rust-openvpn"
        / "compose.yaml"
    ).read_text(encoding="utf-8")

    assert '"127.0.0.1:14712:20017/tcp"' in compose
    assert "${EMULEBB_TEST_RUST_LOG-info}" in compose
    assert "${EMULEBB_TEST_RUST_IMAGE-ghcr.io/emulebb/emulebb-rust:0.1.0-beta.1}" in compose


def test_openvpn_smoke_exposes_controlled_tunnel_delay() -> None:
    script = (
        Path(__file__).resolve().parents[2] / "scripts" / "smoke-rust-openvpn.py"
    ).read_text(encoding="utf-8")

    assert '"--tunnel-egress-delay-ms"' in script
    assert '"netem"' in script


def test_openvpn_smoke_includes_tunnel_failure_accounting_and_recovery() -> None:
    script = (
        Path(__file__).resolve().parents[2] / "scripts" / "smoke-rust-openvpn.py"
    ).read_text(encoding="utf-8")

    assert '"stop", "--timeout", "10", "openvpn"' in script
    assert '"start", "openvpn"' in script
    assert '"restart", "emulebb-rust"' in script
    assert "rustRestartedForNamespaceRecovery" in script
    assert "compare_after_local_failure" in script
    assert "offTunnelPacketCount" in script


def test_reachability_treats_connection_reset_as_not_ready(monkeypatch) -> None:
    module = load_module()

    def reset(*_args, **_kwargs):
        raise ConnectionResetError(104, "reset")

    monkeypatch.setattr(urllib.request, "urlopen", reset)

    assert module.url_is_reachable("http://127.0.0.1:14712/status", "key") is False



def test_openvpn_resolver_requires_a_routable_ipv4_endpoint() -> None:
    endpoint = load_module().dns_endpoint
    assert endpoint("10.8.0.1:53") == "10.8.0.1:53"
    assert endpoint("192.0.2.53:0053") == "192.0.2.53:53"
    for invalid in (
        "127.0.0.11:53", "0.0.0.0:53", "224.0.0.1:53", "255.255.255.255:53",
        "192.0.2.53", "192.0.2.53:0", "192.0.2.53:65536", "[::1]:53", "resolver.example:53",
    ):
        with pytest.raises(argparse.ArgumentTypeError):
            endpoint(invalid)



def test_openvpn_profile_applies_resolver_list_through_offline_settings() -> None:
    module = load_module()
    resolvers = ["10.8.0.1:53", "10.8.0.2:5353"]
    profile = module.openvpn_profile_settings("interface", resolvers)
    script = module.rust_client.container_profile_setup_script(profile)
    arguments = next(shlex.split(line) for line in script.splitlines() if "dnsServers" in line)
    assert json.loads(arguments[-1]) == resolvers
    assert module.openvpn_profile_settings("none", []) == {}



def test_selected_tunnel_loss_requires_guard_denial_over_live_rest(monkeypatch) -> None:
    module = load_module()
    calls = []

    def request(_container, url, _key, *, method="GET", expected_status=200):
        calls.append((url, method, expected_status))
        if method == "GET":
            return {"data": {
                "diagnostics": {"readiness": "waiting_for_binding"},
                "vpnGuard": {"startupBlocked": True},
            }}
        return {"error": {"code": "INVALID_ARGUMENT", "message": "blocked by VPN guard: route lost"}}

    monkeypatch.setattr(module, "container_request_json", request)
    api = "http://127.0.0.1:20017/api/v1"
    module.require_tunnel_guard_denial("rust", api, "key")
    assert calls == [(api + "/network", "GET", 200), (api + "/servers/operations/connect", "POST", 400)]
