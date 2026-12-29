from __future__ import annotations

import copy
from pathlib import Path

import pytest

from emule_test_harness import nat_live_matrix, rust_metadata
from emule_test_harness.workspace_layout import resolve_selected_workspace_repo


def test_vpn_address_gateway_and_igd_match_port_forward_helper_semantics() -> None:
    assert (
        nat_live_matrix.tunnel_ipv4(
            "7: tun0 inet 10.46.56.2/24 scope global tun0\n"
        )
        == "10.46.56.2"
    )
    assert (
        nat_live_matrix.tunnel_gateway(
            "10.46.56.0/24 dev tun0 scope link src 10.46.56.2\n"
            "10.46.56.1 dev tun0 scope link\n"
        )
        == "10.46.56.1"
    )
    assert (
        nat_live_matrix.tunnel_gateway("default via 10.8.0.1 dev tun0\n")
        == "10.8.0.1"
    )
    assert nat_live_matrix.igd_ipv4("http://10.255.255.250:1900/gateDesc.xml") == (
        "10.255.255.250"
    )


def status(**overrides: object) -> dict[str, object]:
    value: dict[str, object] = {
        "enabled": True,
        "gatewayDiscovered": False,
        "backend": None,
        "protocol": None,
        "bindIp": None,
        "pcpServerIp": None,
        "igdIp": None,
        "mappings": [],
        "lastError": None,
    }
    value.update(overrides)
    return {"data": value}


def test_matrix_cases_cover_default_isolated_and_forced_fallback() -> None:
    cases = nat_live_matrix.matrix_cases()

    assert [case["name"] for case in cases] == [
        "default-auto",
        "pcp-only",
        "miniupnpc-only",
        "forced-pcp-failure-miniupnpc-fallback",
    ]
    assert cases[0]["backendOrder"] is None
    assert cases[-1]["pcpServerIp"] == "192.0.2.1"
    values = nat_live_matrix.settings_values(cases[0])
    assert values["security"] == {"obfuscationEnabled": False}
    assert values["network"]["p2p"] == {"bindIp": None, "tcpPort": 41662, "udpPort": 41672}


def test_vpn_matrix_pins_tunnel_gateway_and_explicit_igd() -> None:
    cases = nat_live_matrix.matrix_cases(
        bind_ip="10.8.0.2", pcp_server_ip="10.8.0.1", igd_ip="10.8.0.1"
    )

    assert cases[0]["pcpServerIp"] == "10.8.0.1"
    assert cases[1]["pcpServerIp"] == "10.8.0.1"
    assert cases[2]["pcpServerIp"] is None
    assert all(case["bindIp"] == "10.8.0.2" for case in cases)
    assert all(case["igdIp"] == "10.8.0.1" for case in cases)
    assert nat_live_matrix.settings_values(cases[1])["network"]["nat"] == {
        "enabled": True, "requireInitialMapping": False, "backendOrder": ["pcp-natpmp"],
        "pcpServerIp": "10.8.0.1", "igdIp": "10.8.0.1",
    }


def listener_grants(backend: str) -> list[dict[str, object]]:
    return [
        {"name": "ed2k_tcp", "protocol": "tcp", "localAddr": "192.0.2.20:41662",
         "externalAddr": "198.51.100.20:51662", "leaseKind": "finite",
         "leaseExpiresInSecs": 75, "backend": backend},
        {"name": "kad_udp", "protocol": "udp", "localAddr": "192.0.2.20:41672",
         "externalAddr": "198.51.100.20:41672", "leaseKind": "unknown",
         "leaseExpiresInSecs": None, "backend": backend},
    ]


@pytest.mark.parametrize(("case_index", "backend", "protocol"), [
    (1, "pcp-natpmp", "pcp_v2"),
    (2, "upnp", "upnp_igd"),
])
def test_supported_result_requires_a_negotiated_protocol(case_index, backend, protocol) -> None:
    case = nat_live_matrix.matrix_cases()[case_index]
    result = nat_live_matrix.evaluate_case(
        case,
        status(
            gatewayDiscovered=True,
            backend=backend,
            protocol=protocol,
            mappings=listener_grants(backend),
        ),
        duration_seconds=1.0,
        daemon_alive=True,
        maximum_seconds=60.0,
    )

    assert result["passed"] is True
    assert result["capability"] == "supported"
    assert [(grant["name"], grant["externalPort"], grant["translated"]) for grant in result["grants"]] == [
        ("ed2k_tcp", 51662, True), ("kad_udp", 41672, False),
    ]


@pytest.mark.parametrize("invalid", [
    {"leaseKind": "finite", "leaseExpiresInSecs": None},
    {"leaseKind": "unknown", "leaseExpiresInSecs": 75},
    {"protocol": "tcp"},
    {"localAddr": "192.0.2.20:41662"},
])
def test_live_grant_rejects_invalid_lease_or_listener(invalid) -> None:
    backend = nat_live_matrix.PCP_BACKEND
    mappings = listener_grants(backend)
    mappings[1].update(invalid)
    result = nat_live_matrix.evaluate_case(
        nat_live_matrix.matrix_cases()[1],
        status(gatewayDiscovered=True, backend=backend, protocol="pcp_v2", mappings=mappings),
        duration_seconds=1.0, daemon_alive=True, maximum_seconds=60.0,
    )
    assert result["passed"] is False
    assert result["failures"][0].startswith("kad_udp grant")


def test_live_grants_require_each_named_listener() -> None:
    backend = nat_live_matrix.PCP_BACKEND
    tcp, _ = listener_grants(backend)
    result = nat_live_matrix.evaluate_case(
        nat_live_matrix.matrix_cases()[1],
        status(gatewayDiscovered=True, backend=backend, protocol="pcp_v2", mappings=[tcp, tcp]),
        duration_seconds=1.0, daemon_alive=True, maximum_seconds=60.0,
    )
    assert result["passed"] is False
    assert result["failures"] == [
        "expected exactly one ed2k_tcp grant", "expected exactly one kad_udp grant",
    ]


def test_clean_unsupported_default_proves_both_attempts() -> None:
    case = nat_live_matrix.matrix_cases()[0]
    result = nat_live_matrix.evaluate_case(
        case,
        status(
            lastError=(
                "NAT reconcile failed after 2 backends: pcp_natpmp: timed out; "
                "upnp_miniupnpc: no gateway"
            )
        ),
        duration_seconds=3.0,
        daemon_alive=True,
        maximum_seconds=60.0,
    )

    assert result["passed"] is True
    assert result["capability"] == "unsupported"


def test_unsupported_result_fails_when_fallback_attempt_is_missing() -> None:
    case = nat_live_matrix.matrix_cases()[-1]
    result = nat_live_matrix.evaluate_case(
        case,
        status(pcpServerIp="192.0.2.1", lastError="NAT reconcile failed after 1 backend: timed out"),
        duration_seconds=3.0,
        daemon_alive=True,
        maximum_seconds=60.0,
    )

    assert result["passed"] is False
    assert "did not prove 2 backend attempt(s)" in result["failures"][0]


def test_required_vpn_capability_rejects_clean_unsupported_result() -> None:
    case = nat_live_matrix.matrix_cases()[1]
    result = nat_live_matrix.evaluate_case(
        case,
        status(lastError="NAT reconcile failed after 1 backend: unavailable"),
        duration_seconds=3.0,
        daemon_alive=True,
        maximum_seconds=60.0,
        require_supported=True,
    )

    assert result["capability"] == "unsupported"
    assert result["passed"] is False
    assert "required live NAT capability was unsupported" in result["failures"]


@pytest.mark.parametrize("fault", [None, "conflict", "lost-effective", "unapplied"])
def test_matrix_checks_revision_and_effective_settings_before_nat(monkeypatch, fault):
    from emule_test_harness.rust_openapi_responses import (
        load_openapi_document, openapi_schema_component, validate_openapi_schema,
    )
    repo = Path(__file__).resolve().parents[2]
    rust = resolve_selected_workspace_repo(repo, "emulebb-rust")
    tooling = resolve_selected_workspace_repo(repo, "emulebb-tooling")
    document = load_openapi_document(tooling / "docs/products/emulebb-rust/api/REST-API-OPENAPI.yaml")
    schema = openapi_schema_component(document, "SettingsPatch")
    defaults = rust_metadata.saved_settings_defaults(rust)
    saved = copy.deepcopy(defaults)
    def resolve(branch):
        return branch["value"] if set(branch) == {"mode", "value"} else {k: resolve(v) for k, v in branch.items()}
    effective = resolve(saved)
    cases = nat_live_matrix.matrix_cases()
    current = -1
    reads, writes = [0, 0, 0, 0], []
    revision = 9007199254740993
    def read_settings():
        return {"data": {"saved": copy.deepcopy(saved), "effective": copy.deepcopy(effective),
                         "application": {"failed": [], "pendingRestart": ["network.nat.enabled"]
                                         if fault == "unapplied" and current >= 0 else []}},
                "meta": {"settingsRevision": str(revision)}}
    def apply_settings(payload):
        nonlocal revision
        writes.append(payload)
        validate_openapi_schema(document, schema, payload)
        assert payload["expectedRevision"] == str(revision)
        if fault == "conflict":
            raise RuntimeError("SETTINGS_CONFLICT")
        def apply(branch, values):
            for key, value in values.items():
                if isinstance(value, dict):
                    apply(branch[key], value)
                else:
                    branch[key] = {"mode": "custom", "value": value}
        apply(saved, payload["set"])
        if "reset" in payload:
            assert payload["reset"] == ["network.nat.backendOrder"]
            saved["network"]["nat"]["backendOrder"] = copy.deepcopy(defaults["network"]["nat"]["backendOrder"])
        revision += 1
        return read_settings()
    def restart_daemon():
        nonlocal current, effective
        current += 1
        effective = resolve(saved)
        if fault == "lost-effective":
            effective["network"]["p2p"]["tcpPort"] = 1
    def read_nat_status():
        reads[current] += 1
        case = cases[current]
        if reads[current] == 1:
            return status(pcpServerIp=case["pcpServerIp"])
        count = len(case["attemptedBackends"])
        noun = "backend" if count == 1 else "backends"
        return status(pcpServerIp=case["pcpServerIp"], lastRefreshUnixSecs=1,
                      lastError=f"NAT reconcile failed after {count} {noun}: unavailable")
    monkeypatch.setattr(nat_live_matrix.time, "sleep", lambda _seconds: None)
    kwargs = dict(read_settings=read_settings, apply_settings=apply_settings, restart_daemon=restart_daemon,
                  read_nat_status=read_nat_status, read_network=lambda: pytest.fail('unexpected network read'),
                  daemon_alive=lambda: True)
    if fault:
        with pytest.raises(RuntimeError, match="SETTINGS_CONFLICT|did not retain or apply|remain unapplied"):
            nat_live_matrix.run_matrix(**kwargs)
        assert len(writes) == 1 and reads == [0, 0, 0, 0]
    else:
        result = nat_live_matrix.run_matrix(**kwargs)
        assert result["passed"] is True and reads == [2, 2, 2, 2]
        assert len(writes) == 4
        assert writes[0]["reset"] == ["network.nat.backendOrder"]
        assert writes[-1]["set"]["network"]["nat"]["backendOrder"] == ["pcp-natpmp", "upnp"]



@pytest.mark.parametrize("advertised", [51662, 41662])
def test_advertisement_is_joined_to_the_translated_grant(advertised) -> None:
    backend = nat_live_matrix.PCP_BACKEND
    mappings = listener_grants(backend)
    endpoints = [
        {
            "role": role,
            "localAddress": row["localAddr"],
            "advertisedPort": port,
            "gatewayGrant": {
                "backend": backend,
                "externalAddress": row["externalAddr"],
                "leaseKind": row["leaseKind"],
                # The independent reads can span a lease countdown tick.
                "leaseExpiresInSecs": 74 if row["leaseKind"] == "finite" else None,
            },
        }
        for row, role, port in zip(mappings, ("ed2k_peer_tcp", "kad_udp"), (advertised, 41672))
    ]
    ports, failures = nat_live_matrix._advertised_ports(
        status(mappings=mappings),
        {"data": {"diagnostics": {"readiness": "ready", "endpoints": endpoints}}},
    )
    assert ports["kad_udp"] == 41672
    if advertised == 51662:
        assert ports["ed2k_peer_tcp"] == 51662
        assert failures == []
    else:
        assert failures == ["ed2k_peer_tcp advertised port did not match the gateway grant"]
        assert "ed2k_peer_tcp" not in ports


def shared_status():
    return {"data": {
        "stats": {"ed2kConnected": True},
        "kad": {"connected": True, "contactCount": 3, "firewallState": "firewalled"},
        "network": {
            "ports": {"tcp": 41662, "udp": 41662},
            "binding": {"activeInterfaceName": "tun0", "activeConfiguredAddress": "10.8.0.2"},
            "vpnGuard": {"mode": "block", "startupBlocked": False, "egressVerified": False, "allowedPublicIpCidrs": []},
            "diagnostics": {
                "readiness": "ready", "ed2kServerVerdict": "low_id",
                "ed2kCallbackRefreshPending": False, "kadTcpVerdict": "open", "kadUdpVerdict": "firewalled",
                "endpoints": [{
                    "role": role, "advertisedPort": port, "localAddress": "10.8.0.2:41662",
                    "gatewayGrant": {
                        "backend": "pcp-natpmp", "externalAddress": f"192.0.2.2:{port}",
                        "leaseKind": "finite", "leaseExpiresInSecs": 75,
                    },
                    "inbound": {"status": "unknown"},
                } for role, port in (("ed2k_peer_tcp", 51662), ("kad_udp", 51672))],
            },
        },
    }}


def test_live_shared_listeners_keep_grants_separate_from_inbound_proof() -> None:
    status = shared_status()
    check = nat_live_matrix.shared_port_evidence
    evidence = check(status, "10.8.0.2", 41662)
    assert evidence["tcp"]["grant"]["externalPort"] == 51662
    assert evidence["udp"]["grant"]["externalPort"] == 51672
    assert "verifiedPort" not in evidence["tcp"] and "verifiedPort" not in evidence["udp"]
    assert evidence["ed2kServerVerdict"] == "low_id" and evidence["kadFirewallState"] == "firewalled"
    assert evidence["ed2kCallbackRefreshPending"] is False
    assert evidence["kadTcpVerdict"] == "open" and evidence["kadUdpVerdict"] == "firewalled"
    assert evidence["egressVerified"] is False
    assert "192.0.2." not in str(evidence) and "10.8." not in str(evidence)
    tcp, udp = status["data"]["network"]["diagnostics"]["endpoints"]
    tcp.update(gatewayGrant=None, advertisedPort=41662)
    udp["inbound"] = {"status": "peer_verified", "externalAddress": "192.0.2.2:51672"}
    partial = check(status, "10.8.0.2", 41662)
    assert partial["tcp"]["grant"] is None and partial["udp"]["verifiedPort"] == 51672


@pytest.mark.parametrize("fault", [
    "duplicate", "address", "guard", "binding", "advertisement", "evidence", "owner", "session",
    "tcp_verdict", "udp_verdict", "callback_refresh",
])
def test_live_shared_listeners_reject_stale_or_unguarded_state(fault) -> None:
    status = shared_status()
    network = status["data"]["network"]
    rows = network["diagnostics"]["endpoints"]
    if fault == "duplicate":
        rows.append(rows[0])
    elif fault == "address":
        rows[1]["localAddress"] = "10.8.0.4:41662"
    elif fault == "guard":
        network["vpnGuard"]["startupBlocked"] = True
    elif fault == "binding":
        network["binding"]["activeInterfaceName"] = "eth0"
    elif fault == "advertisement":
        rows[1]["advertisedPort"] = 51662
    elif fault == "evidence":
        rows[1]["inbound"] = {"status": "peer_verified", "externalAddress": "192.0.2.2:51662"}
    elif fault == "owner":
        rows[1]["gatewayGrant"]["backend"] = "upnp"
    elif fault == "tcp_verdict":
        network["diagnostics"]["kadTcpVerdict"] = "high_id"
    elif fault == "udp_verdict":
        network["diagnostics"]["kadUdpVerdict"] = True
    elif fault == "callback_refresh":
        network["diagnostics"]["ed2kCallbackRefreshPending"] = "false"
    else:
        status["data"]["kad"]["connected"] = False
    with pytest.raises(RuntimeError):
        nat_live_matrix.shared_port_evidence(status, "10.8.0.2", 41662)


def test_exit_allowlist_is_required_on_every_shared_port_observation() -> None:
    status = shared_status()
    guard = status["data"]["network"]["vpnGuard"]
    policy = ["192.0.2.0/24"]

    def observe():
        return nat_live_matrix.shared_port_evidence(status, "10.8.0.2", 41662, exit_policy=policy)

    with pytest.raises(RuntimeError):
        observe()
    guard.update(allowedPublicIpCidrs=policy, publicIp="192.0.2.30")
    with pytest.raises(RuntimeError):
        observe()
    guard.update(egressVerified=True, publicIp="198.51.100.10")
    with pytest.raises(RuntimeError):
        observe()
    guard.update(publicIp="192.0.2.30")
    assert observe()["egressVerified"] is True
    guard.update(allowedPublicIpCidrs=[])
    with pytest.raises(RuntimeError):
        observe()


def test_direct_listener_uses_current_udp_proof_without_relabeling_grant() -> None:
    network = shared_status()["data"]["network"]
    network["binding"]["activeInterfaceName"] = None
    network["vpnGuard"]["mode"] = "off"
    tcp, udp = network["diagnostics"]["endpoints"]
    for row in (tcp, udp):
        row["gatewayGrant"]["backend"] = "upnp"
    udp.update(advertisedPort=43100, inbound={"status": "peer_verified", "externalAddress": "192.0.2.2:43100"})
    evidence = nat_live_matrix.shared_listener_evidence(network, "10.8.0.2", 41662, backends=("upnp",))
    assert evidence["udp"]["verifiedPort"] == evidence["udp"]["advertisedPort"] == 43100
    assert evidence["udp"]["grant"]["externalPort"] == 51672
    with pytest.raises(RuntimeError):
        nat_live_matrix.shared_listener_evidence(network, "10.8.0.2", 41662, backends=())
    udp.update(inbound={"status": "unknown"})
    with pytest.raises(RuntimeError, match="advertisement"):
        nat_live_matrix.shared_listener_evidence(network, "10.8.0.2", 41662, backends=("upnp",))
