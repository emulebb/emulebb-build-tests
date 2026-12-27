import json
import socket
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from http.client import HTTPConnection

import pytest

from emule_test_harness import ed2k_wire
from emule_test_harness.external_port_lease import GluetunControl, observed_external_port, write_assignment
from emule_test_harness.nat_lease_campaign import (
    accept_server_login, lease_ports, peer_advertisement, require_quiet_server,
)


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


def test_external_owner_replaces_a_bounded_lease_in_the_mounted_directory(tmp_path):
    previous = write_assignment(tmp_path, 40120)
    new = write_assignment(tmp_path, 40121, validity_ms=15_000)
    assert new["port"] != previous["port"]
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
