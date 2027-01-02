import json
import socket
import sys
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from http.client import HTTPConnection
from types import SimpleNamespace

import pytest

from emule_test_harness import ed2k_wire, external_port_lease, nat_lease_campaign
from emule_test_harness.external_port_lease import GluetunControl, observed_external_port, write_assignment
from emule_test_harness.nat_lease_campaign import (
    EXTERNAL_ADDRESS, GATEWAY, LOOPBACK, accept_server_login, check_publication, lease_ports,
    peer_advertisement, require_quiet_server,
)
from emule_test_harness.nat_live_matrix import PCP_BACKEND
from emule_test_harness.nat_pmp_gateway import NAT_PMP, PCP_V2
from emule_test_harness.script_modules import load_script_module


def test_lease_profile_disables_public_probes_without_disabling_kad(monkeypatch, tmp_path):
    values = {}
    initialized = []
    monkeypatch.setattr(nat_lease_campaign.rust_client, "write_rust_profile",
                        lambda path, **options: values.update(options))
    monkeypatch.setattr(nat_lease_campaign, "initialize_local_discovery",
                        lambda repo, db: initialized.append(db))
    nat_lease_campaign._write_lease_profile(tmp_path, tmp_path, rest_port=41000, api_key="fixture",
                                           server_port=41001, local=(41002, 41002))
    assert initialized == [tmp_path / nat_lease_campaign.rust_client.RUST_PROFILE_METADATA_FILE]
    assert values["rest_addr"] == LOOPBACK and values["server_endpoint"] == f"{LOOPBACK}:41001"
    assert values["replace_servers"] is True and values["kad_bootstrap_nodes"] == []
    settings = values["settings"]
    assert settings["network.publicStun"] is False and settings["network.autoSeedDiscovery"] is False
    assert settings["network.kadEnabled"] is True and settings["network.ed2kEnabled"] is True
    assert settings["network.p2p.bindIp"] == LOOPBACK
    assert settings["network.nat.backendOrder"] == [PCP_BACKEND] and settings["network.nat.pcpServerIp"] == GATEWAY


@pytest.mark.parametrize("selection, expected", [([], [PCP_V2, NAT_PMP]), ([PCP_V2], [PCP_V2]), ([NAT_PMP], [NAT_PMP])])
def test_restart_is_an_isolated_opt_in_only(monkeypatch, selection, expected):
    script = load_script_module("nat_lease_smoke", "smoke-rust-nat-lease.py")
    monkeypatch.setattr(sys, "argv", ["smoke", "--rust-repo", "fixture", "--gateway-restart", *selection])
    calls = []
    monkeypatch.setattr(script, "qualify", lambda repo, **options: calls.append(options))
    monkeypatch.setattr(script, "qualify_external", lambda *args, **kwargs: pytest.fail("Unexpected forwarding lane"))
    script.main()
    assert calls == [{"layout": "shared-translated", "restart_protocol": protocol} for protocol in expected]


@pytest.mark.parametrize("protocol", [NAT_PMP, PCP_V2])
@pytest.mark.parametrize("ports", [(42001, 43001), (41000, 43001), (42001, 41000)])
def test_restart_publication_distinguishes_translated_and_withdrawn_ports(protocol, ports):
    local = (41000, 41000)
    listener = f"{LOOPBACK}:41000"
    rows, endpoints = [], []
    roles = (("ed2k_tcp", "tcp", "ed2k_peer_tcp"), ("kad_udp", "udp", "kad_udp"))
    for (name, transport, role), port in zip(roles, ports, strict=True):
        grant = None
        if port != 41000:
            external = f"{EXTERNAL_ADDRESS}:{port}"
            lease = {"backend": PCP_BACKEND, "leaseKind": "finite", "leaseExpiresInSecs": 8}
            grant = {**lease, "externalAddress": external}
            rows.append({**lease, "name": name, "protocol": transport, "localAddr": listener, "externalAddr": external})
        endpoints.append({"role": role, "localAddress": listener, "advertisedPort": port, "gatewayGrant": grant})
    nat = {"backend": PCP_BACKEND, "protocol": protocol, "pcpServerIp": GATEWAY, "mappings": rows,
           "observedExternalAddresses": [EXTERNAL_ADDRESS],
           "gateway": {"gatewayIp": GATEWAY, "localIp": LOOPBACK, "externalIp": EXTERNAL_ADDRESS}}
    network = {"diagnostics": {"endpoints": endpoints}}
    check_publication(nat, network, protocol, local, ports)
    for item, key, wrong in (
        (nat, "protocol", "pcp_v1"), (nat["gateway"], "gatewayIp", "127.0.0.3"),
        (nat, "mappings", rows + [rows[0]]), (nat, "observedExternalAddresses", [EXTERNAL_ADDRESS, "203.0.113.19"]),
        (rows[0], "externalAddr", f"{EXTERNAL_ADDRESS}:42000"), (rows[0], "protocol", "wrong"),
        (rows[0], "localAddr", f"{LOOPBACK}:41001"), (rows[0], "leaseKind", "permanent"),
        (rows[0], "leaseExpiresInSecs", 120), (rows[0], "leaseExpiresInSecs", None),
        (endpoints[0], "role", "kad_udp"), (endpoints[0], "advertisedPort", 42000),
        (endpoints[1], "localAddress", f"{LOOPBACK}:42000"),
        (endpoints[1], "gatewayGrant", {"backend": PCP_BACKEND, "externalAddress": f"{EXTERNAL_ADDRESS}:43000",
                                         "leaseKind": "finite"}),
    ):
        original, item[key] = item[key], wrong
        with pytest.raises(AssertionError):
            check_publication(nat, network, protocol, local, ports)
        item[key] = original


@pytest.mark.parametrize("protocol", [NAT_PMP, PCP_V2])
def test_restart_withdrawal_requires_retiring_old_gateway_observations(protocol):
    local = (41000, 41000)
    nat = {"backend": PCP_BACKEND, "protocol": protocol, "pcpServerIp": GATEWAY, "mappings": [],
           "observedExternalAddresses": [], "gateway": {
               "gatewayIp": GATEWAY, "localIp": LOOPBACK, "externalIp": None,
           }}
    network = {"diagnostics": {"endpoints": [
        {"role": role, "localAddress": f"{LOOPBACK}:41000", "advertisedPort": 41000, "gatewayGrant": None}
        for role in ("ed2k_peer_tcp", "kad_udp")
    ]}}
    check_publication(nat, network, protocol, local, local)
    for obj, key, stale in [(nat, "observedExternalAddresses", [EXTERNAL_ADDRESS]),
                            (nat["gateway"], "externalIp", EXTERNAL_ADDRESS),
                            (network["diagnostics"]["endpoints"][1], "advertisedPort", 43001)]:
        previous, obj[key] = obj[key], stale
        with pytest.raises(AssertionError):
            check_publication(nat, network, protocol, local, local)
        obj[key] = previous


def test_control_assignment_fixture_only_accepts_its_dedicated_route(tmp_path):
    with ExitStack() as owned:
        control = GluetunControl(owned, tmp_path, port=0)
        key = (tmp_path / "gluetun-api-key").read_text(encoding="ascii").strip()

        def read():
            connection = HTTPConnection("127.0.0.1", control.port, timeout=2)
            try:
                connection.request("GET", "/v1/portforward", headers={"X-API-Key": key})
                reply = connection.getresponse()
                return reply.status, json.loads(reply.read())
            finally:
                connection.close()

        assert read() == (200, {"port": 0, "ports": None})
        control.assign(45678)
        assert read() == (200, {"port": 45678, "ports": [45678]})
        assert control.reply(503, {}) is not None
        assert read() == (503, {})
        assert control.verified_polls(tmp_path) == 3
        with pytest.raises(OSError):
            GluetunControl(owned, tmp_path, port=control.port)
        assert control._read("/other", [key]) == (403, {})
        assert control._read("/v1/portforward", None) == (403, {})
        with pytest.raises(AssertionError, match="Unexpected Gluetun request"):
            control.verified_polls(tmp_path)


def test_control_assignment_rejects_a_leaked_fixture_key(tmp_path):
    with ExitStack() as owned:
        control = GluetunControl(owned, tmp_path, port=0)
        key = (tmp_path / "gluetun-api-key").read_text(encoding="ascii").strip()
        control._read("/v1/portforward", [key])
        (tmp_path / "daemon.log").write_text(key, encoding="ascii")
        with pytest.raises(AssertionError, match="credential reached") as caught:
            control.verified_polls(tmp_path)
        assert key not in str(caught.value)


def test_owner_waits_past_the_route_sample_millisecond(tmp_path, monkeypatch):
    ticks = iter((60_000_000, 60_999_999, 59_000_000, 63_000_000))
    sleeps = []
    monkeypatch.setattr(external_port_lease, "time", SimpleNamespace(time_ns=ticks.__next__, sleep=sleeps.append))
    grant = write_assignment(tmp_path, 40120, validity_ms=15_000)
    assert sleeps == [0.001] * 3
    assert grant == {"port": 40120, "issuedAtUnixMs": 63, "expiresAtUnixMs": 15_063}
    assert json.loads((tmp_path / "lease.json").read_text(encoding="ascii")) == grant


def test_stalled_owner_clock_preserves_the_installed_file(tmp_path, monkeypatch):
    installed = tmp_path / "lease.json"
    installed.write_bytes(b"previous lease")
    ticks = iter([60_000_000] * 33)
    monkeypatch.setattr(external_port_lease, "time", SimpleNamespace(time_ns=ticks.__next__, sleep=lambda _: None))
    with pytest.raises(TimeoutError, match="lease clock did not advance"):
        write_assignment(tmp_path, 40121)
    assert installed.read_bytes() == b"previous lease"
    assert not (tmp_path / "owner.tmp").exists()


def test_external_owner_replaces_a_bounded_lease_in_the_mounted_directory(tmp_path):
    previous = write_assignment(tmp_path, 40120)
    new = write_assignment(tmp_path, 40121, validity_ms=15_000)
    assert new["port"] != previous["port"]
    assert new["issuedAtUnixMs"] > previous["issuedAtUnixMs"]
    assert new["expiresAtUnixMs"] == new["issuedAtUnixMs"] + 15_000
    assert json.loads((tmp_path / "lease.json").read_text(encoding="ascii")) == new
    assert not (tmp_path / "owner.tmp").exists()


def test_external_grant_needs_both_bound_and_advertised_ports_on_the_selected_interface():
    endpoints = [{"role": role, "localAddress": "127.0.0.1:45678", "advertisedPort": 45678,
                  "gatewayGrant": None} for role in ("ed2k_peer_tcp", "kad_udp")]
    status = {"source": "leaseFile", "status": "assigned", "port": 45678, "bindConflict": False}
    binding = {"activeConfiguredAddress": "127.0.0.1", "activeInterfaceId": "fixture", "resolveResult": "resolved"}
    network = {"diagnostics": {"forwardedPort": status, "endpoints": endpoints}, "binding": binding}
    assert observed_external_port(network, 45678, "fixture")
    assert not observed_external_port(network, 45678, "other")
    assert not observed_external_port(network, 45678, "fixture", source="gluetun")
    status["source"] = "gluetun"
    assert observed_external_port(network, 45678, "fixture", source="gluetun")
    status["source"] = "leaseFile"
    assert not observed_external_port(network, 45679, "fixture")
    for field, key, value in (
        (status, "status", "waiting"), (status, "bindConflict", True),
        (binding, "resolveResult", "waiting"), (binding, "activeConfiguredAddress", "127.0.0.2"),
        (endpoints[0], "advertisedPort", 45679), (endpoints[1], "localAddress", "127.0.0.1:45679"),
        (endpoints[0], "gatewayGrant", {"leaseKind": "finite"}), (endpoints[1], "role", "ed2k_peer_tcp"),
    ):
        original, field[key] = field[key], value
        assert not observed_external_port(network, 45678, "fixture")
        field[key] = original


def test_external_witness_needs_the_correct_pong_port():
    from emule_test_harness.native_kad_admission import PING, PONG, observe_loopback_ping

    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as service:
        service.bind(("127.0.0.1", 0))
        service.settimeout(3)

        def respond():
            request, origin = service.recvfrom(64)
            assert request == PING
            service.sendto(PONG + b"\0\0", origin)
            service.sendto(PONG + origin[1].to_bytes(2, "little"), origin)
            return origin[1]

        with ThreadPoolExecutor(max_workers=1) as pool:
            witness = pool.submit(respond)
            assert observe_loopback_ping(service.getsockname()[1]) == witness.result(timeout=4)


@pytest.mark.parametrize("layout,local_same,public_same", [
    ("separate", False, False), ("shared", True, True), ("shared-translated", True, False),
])
def test_lease_ports_keep_protocol_namespaces_independent(layout, local_same, public_same):
    used = set()
    (tcp, udp), (external_tcp, external_udp) = lease_ports(layout, used)
    assert (tcp == udp) is local_same
    assert (external_tcp == external_udp) is public_same
    assert {tcp, udp} <= used
    assert 1 <= external_tcp <= 65535 and 1 <= external_udp <= 65535
    with socket.create_server(("127.0.0.1", tcp)), socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as shared:
        shared.bind(("127.0.0.1", udp))
        assert shared.getsockname()[1] == udp


def test_probe_reads_actual_peer_tcp_port_and_kad_half_of_udp_tag():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener, ThreadPoolExecutor(max_workers=1) as pool:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        listener.settimeout(3)
        payload = ed2k_wire.peer_hello_payload(
            bytes(range(16)), 0, 42000, ((ed2k_wire.CT_EMULE_UDPPORTS, 42001 << 16 | 43000),),
        )

        def respond():
            connection, _ = listener.accept()
            with connection:
                connection.settimeout(2)
                assert connection.recv(1024)[0] == ed2k_wire.PROTO_EDONKEY
                info = ed2k_wire.encode_frame(ed2k_wire.OP_EMULEINFO, b"\x30\x01")
                connection.sendall(bytes([ed2k_wire.PROTO_EMULE]) + info[1:])
                connection.sendall(ed2k_wire.encode_frame(ed2k_wire.OP_HELLOANSWER, payload[1:]))

        response = pool.submit(respond)
        assert peer_advertisement(listener.getsockname()[1], bytes(range(1, 17))) == (42000, 42001)
        response.result(timeout=3)


@pytest.mark.parametrize("port,match", [(41001, True), (4662, True), (41001, False)])
def test_server_evidence_checks_identity_and_callback_port(port, match):
    expected = bytes(range(16))
    login = ed2k_wire.encode_login_request(
        user_hash=expected if match else bytes(range(1, 17)), tcp_port=port, nickname="lease",
    )
    with socket.create_server(("127.0.0.1", 0)) as server:
        require_quiet_server(server)
        with socket.create_connection(server.getsockname(), timeout=3) as client:
            client.sendall(ed2k_wire.encode_frame(ed2k_wire.OP_LOGINREQUEST, login))
            with pytest.raises(AssertionError, match="Unsolicited"):
                require_quiet_server(server)
            if not match:
                with pytest.raises(ed2k_wire.Ed2kWireError, match="selected client"):
                    accept_server_login(server, 41001, expected)
            elif port != 41001:
                with pytest.raises(AssertionError, match="callback port"):
                    accept_server_login(server, 41001, expected)
            else:
                with accept_server_login(server, 41001, expected):
                    data = client.makefile("rb")
                    with data:
                        frame = ed2k_wire.decode_frame_bytes(data.read(14))
                    assert frame.opcode == ed2k_wire.OP_IDCHANGE
            require_quiet_server(server)


def test_probe_rejects_hello_answer_without_a_udp_ports_tag():
    payload = ed2k_wire.peer_hello_payload(bytes(16), 0, 42000)
    frame = ed2k_wire.decode_frame_bytes(ed2k_wire.encode_frame(ed2k_wire.OP_HELLOANSWER, payload[1:]))
    with pytest.raises(ed2k_wire.Ed2kWireError, match="numeric peer UDP ports tag"):
        ed2k_wire.decode_hello_answer_ports(frame)
