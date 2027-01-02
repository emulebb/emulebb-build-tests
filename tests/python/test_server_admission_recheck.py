"""Offline joins for the managed LowID promotion and classic reader."""

import json
import socket
import struct
import time
from concurrent.futures import ThreadPoolExecutor
from ipaddress import IPv4Address

import pytest

from emule_test_harness import ed2k_wire as wire
from emule_test_harness import server_admission_recheck as check
from emule_test_harness.nat_pmp_gateway import NatPmpGateway, TCP_MAPPING
from emule_test_harness.native_server_login import receive_frame
from emule_test_harness.server_admission_campaign import Route, _relay


pytestmark = pytest.mark.unit
ROUTE = Route("172.16.2.5", 26661, "172.16.2.1", "192.0.2.241", 26662)
HASH = bytes(range(16))
LOW = 73
HIGH = int.from_bytes(IPv4Address(ROUTE.forward).packed, "little")
MAPPED = 52124


def _events():
    common = {"generation": 3, "listener_generation": 7, "recheck_count": 1}

    def assigned(value, high):
        return {"target": check.HANDLER, "fields": {
            "message": f"ED2K server assigned client_id={value} high_id={high} "
                       f"server_flags=0x00800599 [compression,firewall_recheck] reported_client_ip={ROUTE.forward}",
        }}

    return [
        assigned(LOW, "false"),
        {"target": check.DRIVER, "fields": {"message": check.REQUEST, **common, "low_id": True}},
        {"target": check.HANDLER, "fields": {"message": check.UPDATE, **common, "was_low_id": True,
                                            "low_id": False, "listener_updated": True}},
        assigned(HIGH, "true"),
    ]


def _session(tmp_path, rows):
    (tmp_path / "emulebb-rust.jsonl").write_text("\n".join(map(json.dumps, rows)), encoding="utf-8")
    return check._session(tmp_path, ROUTE, LOW, HIGH)


def test_selected_session_requires_one_request_and_two_numeric_assignments(tmp_path):
    result = _session(tmp_path, _events())
    assert result["request"]["recheck_count"] == 1
    assert result["update"]["listener_generation"] == 7
    for index in range(4):
        rows = _events()
        with pytest.raises(RuntimeError):
            _session(tmp_path, rows[:index] + rows[index + 1:])
        with pytest.raises(RuntimeError):
            _session(tmp_path, rows[:index] + rows[index:] + [rows[index]])


@pytest.mark.parametrize("key,value", [
    ("generation", 4), ("listener_generation", 8), ("recheck_count", 2), ("recheck_count", True),
    ("was_low_id", False), ("low_id", True), ("listener_updated", False),
])
def test_recheck_cannot_claim_a_stale_listener_or_unmatched_reply(tmp_path, key, value):
    rows = _events()
    rows[2]["fields"][key] = value
    with pytest.raises(RuntimeError):
        _session(tmp_path, rows)


@pytest.mark.parametrize("index,prior,replacement", [
    (0, "0x00800599", "0x00000599"), (0, "client_id=73", "client_id=74"),
    (3, str(HIGH), str(HIGH + 1)), (3, ROUTE.forward, "192.0.2.244"),
])
def test_login_needs_the_actual_capability_and_both_assignments(tmp_path, index, prior, replacement):
    rows = _events()
    event = rows[index]["fields"]
    event["message"] = event["message"].replace(prior, replacement)
    with pytest.raises(RuntimeError, match="assignment"):
        _session(tmp_path, rows)


def _probe():
    answer = wire.peer_hello_payload(HASH, LOW, MAPPED, ((wire.CT_EMULE_UDPPORTS, 0),))[1:-6]
    answer += IPv4Address(ROUTE.server).packed + struct.pack("<H", ROUTE.port)
    endpoint = f"addr={ROUTE.forward}:{MAPPED}"
    peer = f"{ROUTE.server}:59001"
    return {
        "attempts": [{"serverPeer": peer, "transport": "plain", "helloHex": "e3",
                      "helloAnswerHex": wire.encode_frame(wire.OP_HELLOANSWER, answer).hex()}],
        "serverEvents": [
            f"probe_identity: connected {endpoint} local=Some({peer})",
            f"probe_identity: frame {endpoint} proto=0xE3 opcode=0x4C",
        ],
    }


def test_probe_joins_the_original_lowid_to_the_new_port_and_real_server():
    trial = _probe()
    check._verify_forward(ROUTE, MAPPED, LOW, HASH, trial)
    assert trial["identity"]["advertisedTcpPort"] == MAPPED
    assert trial["identity"]["clientId"] == LOW
    for low, expected_hash in ((HIGH, HASH), (LOW, bytes(16))):
        with pytest.raises(wire.Ed2kWireError, match="selected login"):
            check._verify_forward(ROUTE, MAPPED, low, expected_hash, trial)
    trial["serverEvents"].append("client logged in")
    with pytest.raises(RuntimeError, match="without another login"):
        check._verify_forward(ROUTE, MAPPED, LOW, HASH, trial)


@pytest.mark.parametrize("prior,replacement", [
    ("opcode=0x4C", "opcode=0x01"), (str(MAPPED), str(ROUTE.tcp)), ("local=Some", "local=None"),
    ("connected", "connect failed"), (ROUTE.forward, "192.0.2.249"),
])
def test_misdirected_or_incomplete_probe_is_rejected(prior, replacement):
    trial = _probe()
    trial["serverEvents"] = [line.replace(prior, replacement) for line in trial["serverEvents"]]
    with pytest.raises(RuntimeError):
        check._verify_forward(ROUTE, MAPPED, LOW, HASH, trial)


def test_observer_only_dials_the_exact_forward_returned_by_classic_getsources():
    result = wire.decode_found_sources(HASH + struct.pack("<BIH", 1, HIGH, MAPPED), obfuscated=False)
    source = check._source(result, ROUTE, MAPPED)
    assert (source["host"], source["port"]) == (ROUTE.forward, MAPPED)
    for key, wrong in (("port", ROUTE.tcp), ("host", "192.0.2.244"), ("client_id", LOW), ("kind", "low-id")):
        with pytest.raises(RuntimeError, match="Classic source"):
            check._source({"sources": [{**source, key: wrong}]}, ROUTE, MAPPED)
    for rows in ([], [source, source]):
        with pytest.raises(RuntimeError, match="Classic source"):
            check._source({"sources": rows}, ROUTE, MAPPED)


def test_matched_server_status_waits_for_a_live_grant_and_current_callback():
    gateway = NatPmpGateway(ROUTE.forward, {(TCP_MAPPING, ROUTE.tcp): MAPPED})
    row = {"role": "ed2k_peer_tcp", "localAddress": f"{ROUTE.bridge}:{ROUTE.tcp}", "advertisedPort": MAPPED,
           "gatewayGrant": {"externalAddress": f"{ROUTE.forward}:{MAPPED}"}}
    selected = {"current": True, "address": ROUTE.server, "port": ROUTE.port}
    diagnostics = {"ed2kServerVerdict": "high_id", "ed2kCallbackRefreshPending": True, "endpoints": [row]}
    status = {"servers": {"currentServer": selected, "connected": True, "ed2kIdState": "high"},
              "stats": {"ed2kConnected": True, "ed2kHighId": True}, "network": {"diagnostics": diagnostics}}
    clients = [{"high_id": True, "ip": ROUTE.forward, "shared_files": 1}]

    def observe():
        return check._snapshot(status, clients, ROUTE, gateway, MAPPED, True)

    assert observe() is None
    gateway.reply(struct.pack("!BBHHHI", 0, TCP_MAPPING, 0, ROUTE.tcp, ROUTE.tcp, 12))
    assert observe() is None
    diagnostics["ed2kCallbackRefreshPending"] = False
    assert observe()["listener"] == row
    clients[0]["shared_files"] = 0
    assert observe() is None
    clients[0]["shared_files"] = 1
    row["gatewayGrant"]["externalAddress"] = ROUTE.destination
    assert observe() is None


@pytest.mark.parametrize("corrupt", [False, True])
def test_classic_reader_follows_getsources_through_the_forward_and_requires_exact_bytes(corrupt):
    host = "127.0.0.1"
    high = int.from_bytes(socket.inet_aton(host), "little")
    payload = b"Sample file"
    with (socket.create_server((host, 0)) as server, socket.create_server((host, 0)) as mapped,
          socket.create_server((host, 0)) as target, ThreadPoolExecutor(max_workers=1) as pool):
        server.settimeout(3)
        target.settimeout(3)
        route = Route(host, server.getsockname()[1], host, host, target.getsockname()[1])
        port = mapped.getsockname()[1]

        def upstream_and_peer():
            deadline = time.monotonic() + 4
            client, _ = server.accept()
            with client:
                _, login = receive_frame(client, deadline)
                assert login.opcode == wire.OP_LOGINREQUEST
                client.sendall(wire.encode_frame(wire.OP_IDCHANGE, struct.pack("<II", LOW, 0)))
                client.sendall(wire.encode_frame(wire.OP_SERVERSTATUS, struct.pack("<II", 2, 1)))
                _, lookup = receive_frame(client, deadline)
                assert lookup.opcode == wire.OP_GETSOURCES and lookup.payload[:16] == HASH
                client.sendall(wire.encode_frame(wire.OP_FOUNDSOURCES, HASH + struct.pack("<BIH", 1, high, port)))
                active, _ = target.accept()
                with active:
                    def reply(expected, opcode, body):
                        _, request = receive_frame(active, deadline)
                        assert request.opcode == expected
                        active.sendall(wire.encode_frame(opcode, body))

                    hello = wire.peer_hello_payload(HASH, high, port, ((wire.CT_EMULE_UDPPORTS, 0),))[1:-6]
                    hello += socket.inet_aton(host) + struct.pack("<H", route.port)
                    reply(wire.OP_HELLO, wire.OP_HELLOANSWER, hello)
                    reply(wire.OP_REQUESTFILENAME, wire.OP_REQFILENAMEANSWER, HASH + b"\x01\0a")
                    reply(0x54, 0x55, b"")
                    data = bytes(len(payload)) if corrupt else payload
                    reply(wire.OP_REQUESTPARTS, wire.OP_SENDINGPART, HASH + struct.pack("<II", 0, len(data)) + data)

        worker = pool.submit(upstream_and_peer)
        result = {}

        def read():
            check._read_block(listener=mapped, route=route, reader=host, timeout=4, user_hash=HASH,
                              digest=HASH.hex(), payload=payload, result=result)

        if corrupt:
            with pytest.raises(RuntimeError, match="different file bytes"):
                read()
            assert "transfer" not in result
        else:
            read()
            assert result["transfer"]["verifiedBytes"] == len(payload)
            assert result["readerForward"]["fromDaemon"] > len(payload)
        worker.result(timeout=4)
        assert result["readerIdentity"]["clientId"] == high
        assert result["readerIdentity"]["advertisedTcpPort"] == port


def test_relay_limits_combined_bytes_in_both_directions():
    client, forward = socket.socketpair()
    daemon, peer = socket.socketpair()
    with client, forward, daemon, peer:
        client.sendall(b"first")
        record = {"toDaemon": 5, "fromDaemon": 65527}
        with pytest.raises(RuntimeError, match="Oversized"):
            _relay(forward, peer, time.monotonic() + 1, record)
        assert record == {"toDaemon": 5, "fromDaemon": 65527}
