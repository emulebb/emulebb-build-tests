import socket
from concurrent.futures import ThreadPoolExecutor

import pytest

from emule_test_harness import ed2k_wire
from emule_test_harness.nat_lease_campaign import accept_server_login, peer_advertisement, require_quiet_server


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
