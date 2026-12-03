import socket
from concurrent.futures import ThreadPoolExecutor

import pytest

from emule_test_harness import ed2k_wire
from emule_test_harness.nat_lease_campaign import peer_advertisement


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


def test_probe_rejects_hello_answer_without_a_udp_ports_tag():
    payload = ed2k_wire.peer_hello_payload(bytes(16), 0, 42000)
    frame = ed2k_wire.decode_frame_bytes(ed2k_wire.encode_frame(ed2k_wire.OP_HELLOANSWER, payload[1:]))
    with pytest.raises(ed2k_wire.Ed2kWireError, match="numeric peer UDP ports tag"):
        ed2k_wire.decode_hello_answer_ports(frame)
