from __future__ import annotations

import argparse
import importlib.util
import json
import os
import shlex
import shutil
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import urllib.error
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


def test_run_search_reads_current_session_and_bounded_page(monkeypatch) -> None:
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
        if url.endswith("/searches/7/results?limit=2"):
            return {"data": [{"id": "1"}, {"id": "2"}]}
        return {"data": {
            "id": "7", "status": "completed", "requestedMethod": "server", "resultCount": 5,
        }}

    monkeypatch.setattr(module, "request_json", request_json)
    result = module.run_search(
        "http://127.0.0.1:14712/api/v1",
        "secret",
        method="server",
        query="ubuntu",
        timeout_seconds=60,
    )

    assert result["maximumResultCount"] == 5
    assert result["finalStatus"] == "completed" and result["timedOut"] is False
    assert result["samples"][-1]["resultCount"] == 5
    assert result["samples"][-1]["pageItemCount"] == 2
    assert [row[1] for row in requests] == ["POST", "GET", "GET", "DELETE"]


def _poll_search(monkeypatch, method, states, idle=10):
    module = load_module()
    now = 0.0
    calls = []
    updates = iter(states)

    def advance(seconds):
        nonlocal now
        assert 0 < seconds <= 5
        now += seconds

    def request(url, key, *, method="GET", payload=None):
        calls.append(method)
        if method == "POST":
            return {"data": {"id": "7"}}
        if method == "DELETE":
            return {}
        if url.endswith("/results?limit=2"):
            return {"data": [{}] * min(2, state["resultCount"])}
        state.update(next(updates))
        return {"data": state.copy()}

    state = {"id": "7", "status": "running", "requestedMethod": method, "resultCount": 0}
    monkeypatch.setattr(module, "time", SimpleNamespace(monotonic=lambda: now, sleep=advance))
    monkeypatch.setattr(module, "request_json", request)
    result = module.run_search("api", "key", method=method, query="fixture", timeout_seconds=idle)
    assert calls[-1] == "DELETE" and calls.count("DELETE") == 1
    assert result["samples"][-1]["elapsedSeconds"] == now
    return result


@pytest.mark.parametrize(("method", "idle"), [("global", 90), ("kad", 120)])
def test_live_search_keeps_progressing_past_original_deadline(monkeypatch, method, idle):
    states = [{"resultCount": i} for i in range(idle // 5 + 2)]
    states.append({"status": "completed"})
    result = _poll_search(monkeypatch, method, states, idle)
    assert result["finalStatus"] == "completed" and not result["timedOut"]
    assert result["samples"][-1]["elapsedSeconds"] > idle
    assert result["samples"][-1]["pageItemCount"] == 2


def test_empty_global_search_gets_credit_for_start_and_new_servers(monkeypatch):
    sweep = {"phase": "global-server-sweep", "unit": "servers", "totalUnits": 3}
    result = _poll_search(monkeypatch, "global", [
        {"status": "queued"}, {"status": "running"}, {},
        {"progress": {**sweep, "completedUnits": 1}}, {},
        {"progress": {**sweep, "completedUnits": 2}}, {"status": "completed"},
    ])
    assert not result["timedOut"]
    assert result["samples"][-1]["pageItemCount"] == 0


def test_live_search_does_not_renew_on_fluctuating_or_invalid_progress(monkeypatch):
    sweep = {"phase": "global-server-sweep", "unit": "servers", "totalUnits": 3}
    result = _poll_search(monkeypatch, "global", [
        {"resultCount": 5, "progress": {**sweep, "completedUnits": 2}},
        {"resultCount": 4, "progress": {**sweep, "completedUnits": 1}},
        {"resultCount": 5, "progress": {**sweep, "completedUnits": 2}},
        {"progress": {**sweep, "completedUnits": 4}},
        {"progress": {"phase": "other", "completedUnits": 3}},
    ], idle=17)
    assert result["timedOut"] and result["maximumResultCount"] == 5
    assert result["samples"][-1]["elapsedSeconds"] == 17
    assert all("pageItemCount" not in sample for sample in result["samples"])


def test_long_search_retains_bounded_samples_and_final_page(monkeypatch):
    result = _poll_search(monkeypatch, "kad", [
        *({"resultCount": i} for i in range(150)), {"status": "completed"},
    ])
    assert result["sampleCount"] == 151
    assert len(result["samples"]) == 128
    assert result["samples"][-1]["pageItemCount"] == 2
    assert result["maximumResultCount"] == 149


def test_diagnostic_capture_is_bounded_independently_of_search(monkeypatch, tmp_path):
    module = load_module()
    calls = []
    monkeypatch.setattr(module, "docker", lambda *args: calls.append(args))
    monkeypatch.setattr(module, "time", SimpleNamespace(sleep=lambda _: None))
    module.start_packet_capture(
        namespace_container="vpn", capture_name="search", capture_image="image",
        capture_mount="proof", pcap_name="trace.pcap",
    )
    args, = calls
    assert args[args.index("-c") + 1] == "32768"
    assert args[args.index("-s") + 1] == "2048"
    pcap = tmp_path / "trace.pcap"
    pcap.write_bytes(bytes(24))
    for packets in (32767, 32768):
        monkeypatch.setattr(module, "decoded_packet_count", lambda **_: packets)
        summary = module.packet_capture_summary(
            capture_image="image", capture_mount="proof", pcap=pcap, tun_ip="127.0.0.1",
        )
        assert summary["packetLimitReached"] is (packets == 32768)


def test_openvpn_compose_keeps_control_port_image_and_log_selection() -> None:
    compose = (
        Path(__file__).resolve().parents[2]
        / "scripts"
        / "rust-openvpn"
        / "compose.yaml"
    ).read_text(encoding="utf-8")

    assert '"127.0.0.1:14712:20017/tcp"' in compose
    assert "}/custom.conf:/gluetun/custom.conf:ro" in compose
    assert "}/ca.pem:/gluetun/ca.pem:ro" in compose
    assert "}/StaticKey.pem:/gluetun/StaticKey.pem:ro" in compose
    assert "}:/gluetun" not in compose
    assert "secrets: [openvpn_user, openvpn_password]" in compose
    assert '${EMULEBB_TEST_HIDEME_FORWARDING:-0}' in compose
    assert "/run/openvpn:mode=0700" in compose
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

    monkeypatch.setattr(module._CONTROL, "open", reset)

    assert module.url_is_reachable("http://127.0.0.1:14712/status") is False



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
    assert profile["network.hostnameLookup.enabled"] == "true"
    assert script.index("dnsServers") < script.index("hostnameLookup.enabled") < script.index("bindInterface")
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


@pytest.mark.parametrize("bad", [
    {"id": "8"}, {"requestedMethod": "server"}, {"status": "error"}, {"status": "stopped"},
    {"status": "complete"}, {"resultCount": True}, {"resultCount": -1}, {"resultCount": 1},
])
def test_live_search_rejects_stale_or_inconsistent_evidence(monkeypatch, bad) -> None:
    module = load_module()
    calls = []

    def request(url, key, *, method="GET", payload=None):
        calls.append(method)
        if "/results?" in url:
            return {"data": []}
        return {"data": {
            "id": "7", "status": "completed", "requestedMethod": "kad", "resultCount": 0,
            **(bad if method == "GET" else {}),
        }}

    monkeypatch.setattr(module, "request_json", request)
    with pytest.raises(RuntimeError):
        module.run_search("api", "test", method="kad", query="test", timeout_seconds=1)
    assert calls[-1] == "DELETE"


def test_live_status_requires_an_active_session_not_just_saved_contacts() -> None:
    module = load_module()
    data = {"stats": {"ed2kConnected": True}, "kad": {"connected": False, "contactCount": 100}}
    assert module.public_network_state({"data": data}) == (True, 0)
    data["kad"]["connected"] = True
    assert module.public_network_state({"data": data}) == (True, 100)


def test_control_key_is_not_in_process_arguments(monkeypatch) -> None:
    module = load_module()

    def docker(*args, stdin_text):
        assert "-i" in args and "@-" in args and "fake-control-key" not in str(args)
        assert args[args.index("curl") + 1:args.index("curl") + 4] == ("--disable", "--noproxy", "*")
        assert stdin_text == "X-API-Key: fake-control-key\n"
        return module.subprocess.CompletedProcess(args, 0, stdout='{"data":{}}\n200')

    monkeypatch.setattr(module, "docker", docker)
    assert module.container_request_json("rust", "api", "fake-control-key") == {"data": {}}


def test_control_rejects_redirects_and_ambient_proxies(monkeypatch):
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from threading import Thread

    seen = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            seen.append((self.path, self.headers.get("X-API-Key")))
            self.send_response(302 if self.path == "/redirect" else 401)
            self.send_header("Location", "/other")
            self.end_headers()

        def log_message(self, *args):
            pass

    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        url = f"http://127.0.0.1:{server.server_port}"
        # If urllib loads an ambient proxy, the server receives an absolute URI.
        monkeypatch.setattr(urllib.request, "getproxies", lambda: {"http": url})
        monkeypatch.setattr(urllib.request, "proxy_bypass", lambda _: False)
        module = load_module()
        worker = Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            with pytest.raises(urllib.error.HTTPError) as error:
                module.request_json(url + "/redirect", "control-test")
            error.value.close()
            assert error.value.code == 302
            assert module.url_is_reachable(url + "/probe")
        finally:
            server.shutdown()
            worker.join()
    assert seen == [("/redirect", "control-test"), ("/probe", None)]


def test_management_block_precedes_both_starts_and_keeps_tunnel_closed(monkeypatch):
    module = load_module()
    script = module.SCRIPT_PATH.read_text(encoding="utf-8")
    owner = (module.SCRIPT_PATH.parent / "rust-openvpn" / "openvpn-entrypoint.sh").read_text(encoding="utf-8")
    rule = "-i tun+ -p tcp --dport 20017 -j DROP"
    assert owner.index("iptables -I INPUT 1 " + rule) < owner.index("exec openvpn")
    starts = script.split("        require_management_block(openvpn)")
    assert len(starts) == 3
    assert "prepare_container_profile" in starts[1]
    assert '"restart", "emulebb-rust"' in starts[2]
    assert script.index("sensor = arm_transition_capture(") < script.index('"stop", "--timeout", "10", "openvpn"')
    assert script.index("require_tunnel_guard_denial(rust") < script.index("finish_transition_capture(sensor)")

    def denied(*args):
        assert args == ("exec", "test", "iptables", "-C", "INPUT", *rule.split())
        raise RuntimeError("missing rule")

    monkeypatch.setattr(module, "docker", denied)
    with pytest.raises(RuntimeError, match="missing rule"):
        module.require_management_block("test")


@pytest.mark.parametrize("transport,expected", [("UDPv4", "udp"), ("TCPv4_CLIENT", "tcp")])
def test_transition_excludes_only_the_live_outer_flow(monkeypatch, transport, expected):
    module = load_module()
    monkeypatch.setattr(module, "docker", lambda *args: module.subprocess.CompletedProcess(
        args, 0, stdout="2: eth0@if65: <UP,LOWER_UP>"))
    monkeypatch.setattr(module, "container_logs", lambda _: (
        "UDPv4 link remote: [AF_INET]8.8.8.8:100\n"
        f"{transport} link remote: [AF_INET]9.9.9.9:444\n"
    ))
    scope, encrypted = module.carrier_filter("owned", "172.20.0.7")
    observed = "veth In IP 172.20.0.7.44556 > 9.9.9.9.444: short"
    assert module.transition_filter(scope, encrypted, "172.20.0.7", observed) == (
        "ifindex 65 and inbound and ip and (tcp or udp) and not ("
        f"{expected} and src host 172.20.0.7 and dst host 9.9.9.9 and dst port 444 and src port 44556)"
    )
    with pytest.raises(RuntimeError, match="source port"):
        module.transition_filter(scope, encrypted, "172.20.0.8", observed)
    monkeypatch.setattr(module, "container_logs", lambda _: "no selected carrier")
    with pytest.raises(RuntimeError, match="carrier"):
        module.carrier_filter("owned", "172.20.0.7")


@pytest.mark.parametrize("alive,count,drops", [(False, 1, 0), (True, 1, 0), (True, 0, 1), (True, 0, 0)])
def test_transition_rejects_one_packet_drops_or_an_early_exit(monkeypatch, alive, count, drops):
    module = load_module()
    seen = []

    def docker(*args, **kwargs):
        seen.append(args[0])
        return module.subprocess.CompletedProcess(
            args, 0,
            stdout=str(alive).lower() if args[0] == "inspect" else "0\n",
            stderr=f"{count} packets captured\n{drops} packets dropped by kernel\n",
        )

    monkeypatch.setattr(module, "docker", docker)
    monkeypatch.setattr(module.time, "sleep", lambda _: None)
    if alive and count == drops == 0:
        module.finish_transition_capture("owned")
        assert seen == ["inspect", "kill", "wait", "logs", "rm"]
    else:
        with pytest.raises(RuntimeError, match="off-tunnel"):
            module.finish_transition_capture("owned")


def test_shared_listeners_require_the_interface_guard_and_one_lease_owner() -> None:
    module = load_module()
    for raw in ("0", "+9000", "1_000", "20017", "65536"):
        with pytest.raises(argparse.ArgumentTypeError):
            module.shared_listener_port(raw)
    port = module.shared_listener_port("41662")
    with pytest.raises(ValueError):
        module.openvpn_profile_settings("none", [], port)
    with pytest.raises(ValueError):
        module.openvpn_profile_settings("interface-ip", ["192.0.2.1:53"], port)
    settings = module.openvpn_profile_settings("interface", ["192.0.2.1:53"], port)
    assert settings["security.vpnGuard.mode"] == "block"
    assert settings["network.p2p.bindInterface"] == "tun0"
    assert settings["network.p2p.tcpPort"] == settings["network.p2p.udpPort"] == "41662"
    assert settings["network.nat.enabled"] == "true"
    assert json.loads(settings["network.nat.backendOrder"]) == ["pcp-natpmp"]
    assert "network.nat.pcpServerIp" not in settings
    assert "network.p2p.bindIp" not in settings
    assert "obfuscation" not in str(settings)


@pytest.mark.parametrize("enabled,login,expected", [
    ("0", "fixture", "fixture"),
    ("1", "fixture", "fixture@pf"),
    ("1", "fixture@pf", "fixture@pf"),
    ("1", "two\nlines", None),
    ("1", "", None),
    ("bad", "fixture", None),
])
def test_ephemeral_tunnel_login(tmp_path, enabled, login, expected):
    # Exercise only the account file writer, using synthetic inputs under the test root.
    shell = shutil.which("sh")
    if os.name == "nt" and (git := shutil.which("git")):
        git_shell = Path(git).resolve().parents[1] / "bin" / "sh.exe"
        if git_shell.is_file():
            shell = str(git_shell)
    if not shell:
        pytest.skip("POSIX shell or Git for Windows required for container entrypoint")
    owner = Path(__file__).resolve().parents[2] / "scripts" / "rust-openvpn" / "openvpn-entrypoint.sh"
    entry = owner.read_text(encoding="utf-8")
    writer = entry[entry.index("umask 077"):entry.index("exec openvpn")].replace("/run/", "./run/")
    secrets_dir = tmp_path / "run" / "secrets"
    secrets_dir.mkdir(parents=True)
    account = secrets_dir / "openvpn_user"
    secret = secrets_dir / "openvpn_password"
    original = (login + "\r\n").encode()
    account.write_bytes(original)
    secret.write_bytes(b"synthetic$phrase\r\n")
    proc = subprocess.run(
        [shell, "-s"], input="set -eu\n" + writer, text=True, capture_output=True, cwd=tmp_path,
        env={**os.environ, "EMULEBB_TEST_HIDEME_FORWARDING": enabled}, check=False,
    )
    assert proc.stdout == proc.stderr == ""
    assert account.read_bytes() == original
    assert secret.read_bytes() == b"synthetic$phrase\r\n"
    if expected is None:
        assert proc.returncode != 0
    else:
        assert proc.returncode == 0
        target = tmp_path / "run" / "openvpn" / "auth.conf"
        assert target.read_bytes() == (expected + "\nsynthetic$phrase\n").encode()
        if os.name != "nt":
            assert target.stat().st_mode & 0o777 == 0o600


@pytest.mark.parametrize(("next_hop", "expected"), [("via 192.0.2.1 ", True), ("", False)])
def test_tunnel_next_hop_uses_the_public_route_and_still_checks_dns(monkeypatch, next_hop, expected):
    module = load_module()
    routes = {
        "1.1.1.1": f"1.1.1.1 {next_hop}dev tun0 src 192.0.2.7",
        "192.0.2.53": "192.0.2.53 dev tun0 src 192.0.2.7",
    }
    monkeypatch.setattr(module, "docker", lambda *args: SimpleNamespace(stdout=routes[args[-1]]))
    assert module.require_tunnel_routes("vpn", ["192.0.2.53:53"]) is expected
    routes["192.0.2.53"] = "192.0.2.53 via 192.0.2.1 dev eth0"
    with pytest.raises(RuntimeError, match="did not use tun0"):
        module.require_tunnel_routes("vpn", ["192.0.2.53:53"])


@pytest.mark.parametrize(("message", "reason"), [
    (None, None),
    ("no route-matching PCP/NAT-PMP server was discovered", "no_matching_gateway"),
    ("pin native PCP/NAT-PMP control socket", "binding_failed"),
    ("libpcpnatpmp failed to initialize a client context", "client_init_failed"),
    ("PCP/NAT-PMP mapping timed out; gateway result codes: 0", "mapping_timeout"),
    ("PCP/NAT-PMP mapping failed; gateway result codes: 2", "mapping_failed"),
    ("automatic retry deferred", "deferred"),
    ("unexpected provider diagnostic", "other"),
])
def test_forwarding_error_reports_only_fixed_categories(message, reason):
    module = load_module()
    snapshot = {key: {"grant": None} for key in ("tcp", "udp")}
    error = f"NAT reconcile failed after 1 backend: private detail 192.0.2.1: {message}" if message else None
    result = module.forwarding_observation(snapshot, {"enabled": True, "lastError": error})
    assert result["failureReason"] == reason
    assert result["reportedError"] is bool(message)
    assert not result["bothGranted"] and not result["gatewayDiscovered"]
    assert "private detail" not in str(result) and "192.0.2.1" not in str(result)


def test_requested_forwarding_requires_current_grants_on_both_sides_of_replacement():
    module = load_module()
    owner = module.nat_live_matrix.PCP_BACKEND
    nat = {"enabled": True, "backend": owner, "protocol": "nat_pmp_v0", "gatewayDiscovered": True}
    grant = {"backend": owner, "leaseKind": "finite", "leaseExpiresInSecs": 12}
    active = {"grant": grant}
    missing = {"grant": None}
    good = module.forwarding_observation({"tcp": active, "udp": active}, {"data": nat})
    report = {"forwarding": {"beforeOutage": good, "afterRecovery": good}}
    assert module.forwarding_verified(report)
    for protocol in ("tcp", "udp"):
        for invalid in (missing, {"grant": dict(grant, leaseExpiresInSecs=0)}):
            ports = {"tcp": active, "udp": active, protocol: invalid}
            partial = module.forwarding_observation(ports, dict(nat, lastError="private detail"))
            assert partial["activeGrants"][protocol] is False
            assert "private detail" not in str(partial)
            for phase in ("beforeOutage", "afterRecovery", "afterTransfer"):
                run = {"forwarding": {**report["forwarding"], phase: partial}}
                if phase == "afterTransfer":
                    run["sharedPortAfterTransfer"] = ports
                assert not module.forwarding_verified(run)
    with pytest.raises(RuntimeError, match="owner"):
        module.forwarding_observation({}, dict(nat, backend="upnp"))


def test_openvpn_document_uses_only_selected_inputs_and_exit_policy(tmp_path) -> None:
    module = load_module()
    config = tmp_path / "guard.json"
    policy = {
        "schema": module.vpn_guard_live.SCHEMA,
        "p2pBindInterfaceName": "unused-host-adapter",
        "allowedPublicIpCidrs": "1.1.1.0/24",
    }
    config.write_text(json.dumps(policy), encoding="utf-8")
    assert module.public_exit_prefixes(config) == ["1.1.1.0/24"]
    for bad in ("", [], "10.0.0.0/8", "invalid"):
        config.write_text(json.dumps(policy | {"allowedPublicIpCidrs": bad}), encoding="utf-8")
        with pytest.raises(RuntimeError):
            module.public_exit_prefixes(config)
    inputs = tmp_path / "inputs.json"
    terms = {"generic_open": ["unrelated"], "documents": ["LiNuX"]}
    values = {
        "schema": module.live_wire_inputs.SCHEMA, "search_terms": terms,
        "bandwidth": {"upload_limit_kibps": 7},
    }
    inputs.write_text(json.dumps(values), encoding="utf-8")
    assert module.document_inputs(inputs) == ("linux", 7 * 1024)
    terms["documents"] = ["other"]
    inputs.write_text(json.dumps(values), encoding="utf-8")
    with pytest.raises(RuntimeError, match="no approved"):
        module.document_inputs(inputs)


def test_openvpn_document_checks_selected_query_size_and_exact_output(monkeypatch) -> None:
    module = load_module()
    candidate = {"displayName": "Linux primer.pdf", "hash": "a" * 32, "sizeBytes": "600", "sources": 3}
    results = [
        candidate | {"displayName": "archive.pdf", "sources": 20},
        candidate | {"displayName": "linux.exe", "sources": 15},
        candidate | {"sizeBytes": str(module.MAX_PDF_BYTES + 1), "sources": 12},
        candidate | {"hash": "a", "sources": 8}, candidate,
    ]
    delivered = "/data/incoming/network-sample.pdf"

    def request(url, key, *, method="GET", payload=None):
        if method == "DELETE":
            return {}
        if url.endswith("/searches"):
            assert payload["extension"] == "pdf"
            assert payload["maxSizeBytes"] == str(module.MAX_PDF_BYTES)
            return {"data": {"id": "6"}}
        if url.endswith("/searches/6/results?limit=100"):
            return {"data": results}
        if url.endswith("/searches/6"):
            return {"data": {
                "id": "6", "requestedMethod": "kad", "status": "completed", "resultCount": len(results),
            }}
        if url.endswith("/downloads"):
            assert payload["source"]["link"].startswith("ed2k://|file|network-sample.pdf|600|")
            return {"data": {"id": "8", "hash": candidate["hash"]}}
        assert url.endswith("/downloads/8")
        return {"data": {
            "id": "8", "hash": candidate["hash"], "state": "completed", "sizeBytes": 600,
            "completedAt": 1, "payloadVerified": True, "delivery": {"state": "delivered", "path": delivered},
        }}

    def digest(_run, container, path, size):
        assert (container, path, size) == ("only", delivered, 600)
        return "b" * 64

    monkeypatch.setattr(module, "request_json", request)
    monkeypatch.setattr(module.vpn_transfer_completion, "container_delivery_digest", digest)
    documents = []
    report = module.run_search(
        "local", "key", method="kad", query="linux", timeout_seconds=2, document_candidates=documents,
    )
    assert "primer" not in str(report)
    assert len(documents) == 1 and documents[0]["sources"] == 3
    result = module.download_document("local", "key", "only", documents[0], "/data/incoming", 2)
    assert result == {
        "status": "passed", "downloadId": "8", "verifiedBytes": 600,
        "payloadVerified": True, "observedSha256": "b" * 64,
    }
    with pytest.raises(RuntimeError, match="delivery path"):
        module.download_document("local", "key", "only", documents[0], "/other", 2)
