"""Offline joins for managed LowID promotion, HighID rotation and the classic reader."""

import json
import socket
import struct
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import nullcontext
from ipaddress import IPv4Address
from types import SimpleNamespace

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


def _events(*, same=False):
    common = {"generation": 3, "listener_generation": 7, "recheck_count": 1, "independently_verified": False}

    def assigned(value, high):
        return {"target": check.HANDLER, "fields": {
            "message": f"ED2K server assigned client_id={value} high_id={high} "
                       f"server_flags=0x00800599 [compression,firewall_recheck] reported_client_ip={ROUTE.forward}",
        }}

    return [
        assigned(HIGH, "true") if same else assigned(LOW, "false"),
        {"target": check.DRIVER, "fields": {"message": check.REQUEST, **common, "low_id": not same}},
        {"target": check.HANDLER, "fields": {"message": check.UPDATE, **common, "was_low_id": not same,
                                            "low_id": False, "listener_updated": not same}},
        assigned(HIGH, "true"),
    ]


def _session(tmp_path, rows, initial=LOW):
    (tmp_path / "emulebb-rust.jsonl").write_text("\n".join(map(json.dumps, rows)), encoding="utf-8")
    return check._session(tmp_path, ROUTE, initial, HIGH)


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


def test_repeated_high_id_does_not_authorize_the_daemons_new_callback(tmp_path):
    rows = _events(same=True)
    result = _session(tmp_path, rows, HIGH)
    assert result["repeated"] == result["login"]
    assert result["update"]["listener_updated"] is False
    for index, key, value in (
        (1, "independently_verified", True), (2, "independently_verified", None),
        (1, "low_id", True), (2, "was_low_id", True), (2, "listener_updated", True),
        (2, "listener_generation", 8), (2, "generation", 2),
    ):
        mismatched = _events(same=True)
        mismatched[index]["fields"][key] = value
        with pytest.raises(RuntimeError):
            _session(tmp_path, mismatched, HIGH)
    with pytest.raises(RuntimeError, match="two assignments"):
        _session(tmp_path, rows[:2] + [rows[0]] + rows[2:], HIGH)
    with pytest.raises(RuntimeError, match="numeric assignment"):
        _session(tmp_path, rows, HIGH + 1)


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


def _probe(client_id=LOW):
    answer = wire.peer_hello_payload(HASH, client_id, MAPPED, ((wire.CT_EMULE_UDPPORTS, 0),))[1:-6]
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


def test_refusal_and_verified_move_require_distinct_server_evidence(tmp_path):
    path = tmp_path / "server.log"
    path.write_text(
        f"probe_identity: connect failed addr={ROUTE.forward}:{MAPPED}\n"
        f'firewall recheck: identity probe did not verify ip={ROUTE.forward} port={MAPPED} reason="connect refused"\n',
        encoding="utf-8",
    )
    refused = {"serverEvents": check._probe_lines(path, 0), "attempts": []}
    check._verify_refusal(ROUTE, MAPPED, refused)
    changed = _probe(HIGH)
    check._verify_forward(ROUTE, MAPPED, HIGH, HASH, changed)
    assert changed["identity"]["clientId"] == HIGH
    with pytest.raises(RuntimeError):
        check._verify_forward(ROUTE, MAPPED, HIGH, HASH, refused)
    for events in ([], changed["serverEvents"], refused["serverEvents"] + ["client logged in"],
                   [line.replace("connect refused", "connect timeout") for line in refused["serverEvents"]],
                   [line.replace(str(MAPPED), str(ROUTE.tcp)) for line in refused["serverEvents"]]):
        with pytest.raises(RuntimeError, match="upstream refusal"):
            check._verify_refusal(ROUTE, MAPPED, {**refused, "serverEvents": events})


def test_recheck_uses_the_delta_of_the_real_server_outcome_counters(monkeypatch):
    key = "firewall_recheck_port_changed"
    rows = [{"reason": key, "count": 1}, {"reason": "unrelated", "count": 8}]

    def counters(base, path):
        assert base == "local" and path == "/api/block_stats"
        return rows

    monkeypatch.setattr(check.rust_ed2k, "admin_request", counters)
    before = check._recheck_counts(SimpleNamespace(admin_base_url="local"))
    assert before == {key: 1}
    refused = {**before, "firewall_recheck_port_refused": 1}
    check._verify_outcome(before, {key: 2}, "port_changed")
    check._verify_outcome(before, refused, "port_refused")
    for after in (before, refused, {key: 3}, {key: 2, "firewall_recheck_throttled": 1}):
        with pytest.raises(RuntimeError, match="one upstream"):
            check._verify_outcome(before, after, "port_changed")
    rows.append(rows[0])
    with pytest.raises(RuntimeError, match="counters"):
        check._recheck_counts(SimpleNamespace(admin_base_url="local"))


def test_reader_window_does_not_mask_a_second_daemon_login():
    lines = [f"probe_identity: connect failed addr={ROUTE.destination}",
             'hairpin: no verified answer reason="connect refused"',
             f"client logged in ip={ROUTE.bridge} nick=admission-reader id={LOW} high_id=false"]
    login = {"assigned_id": LOW}
    assert check._reader_events(ROUTE, login, lines)["assignedId"] == LOW
    for changed in (lines + [lines[-1]], lines[:-1] + [lines[-1].replace("admission-reader", "daemon")],
                    lines[:-1] + [lines[-1].replace(str(LOW), "87")]):
        with pytest.raises(RuntimeError):
            check._reader_events(ROUTE, login, changed)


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


@pytest.mark.parametrize("first_hit", [False, True])
def test_cache_hit_needs_both_exact_wire_replies_and_matching_upstream_statistics(first_hit):
    def lookups(ports=(MAPPED, MAPPED), hits=(first_hit, True), expired=0):
        state = {"get_sources_total": 8, "get_sources_cache_hits": 5, "gs_cache_expired": 0, "gs_cache_ttl": 120}
        replies = iter(zip(ports, hits))

        def query(*, file_hash, size, obfuscated):
            assert file_hash == HASH and size == 1024 and obfuscated is False
            port, hit = next(replies)
            state["get_sources_total"] += 1
            state["get_sources_cache_hits"] += hit
            state["gs_cache_expired"] += expired
            return wire.decode_found_sources(HASH + struct.pack("<BIH", 1, HIGH, port), obfuscated=False)

        trial = {}
        check._lookups(SimpleNamespace(get_sources=query), SimpleNamespace(stats=lambda: {"data": state}),
                       ROUTE, MAPPED, HASH.hex(), 1024, trial, cached_first=first_hit)
        return trial

    result = lookups()
    assert result["source"] == result["cachedSource"]
    assert result["sourceCache"][-1]["get_sources_cache_hits"] == 6 + int(first_hit)
    for ports in ((MAPPED - 1, MAPPED), (MAPPED, MAPPED - 1)):
        with pytest.raises(RuntimeError, match="Classic source"):
            lookups(ports)
    for hits in ((not first_hit, True), (first_hit, False)):
        with pytest.raises(RuntimeError, match="cache"):
            lookups(hits=hits)
    with pytest.raises(RuntimeError, match="expiry"):
        lookups(expired=1)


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
    assert check._snapshot(status, clients, ROUTE, gateway, MAPPED, True, pending=True)["callbackRefreshPending"]
    diagnostics["ed2kCallbackRefreshPending"] = False
    assert observe()["listener"] == row
    clients[0]["shared_files"] = 0
    assert observe() is None
    clients[0]["shared_files"] = 1
    row["gatewayGrant"]["externalAddress"] = ROUTE.destination
    assert observe() is None


@pytest.mark.parametrize("accept", [True, False])
def test_rotation_warms_the_original_source_and_reads_only_the_returned_port(monkeypatch, tmp_path, accept):
    """Drive both managed branches offline through their grant, log and cache boundaries."""
    original = MAPPED - 1
    logs = tmp_path / "profile" / "logs"
    logs.mkdir(parents=True)
    server_log = tmp_path / "server.log"
    server_log.touch()
    outcome = "port_changed" if accept else "port_refused"
    selected = MAPPED if accept else original
    actions = []
    clients = [{"client_name": "publisher", "ip": ROUTE.forward, "high_id": True, "shared_files": 1}]
    counters = {}
    stats = {"get_sources_total": 0, "get_sources_cache_hits": 0, "gs_cache_expired": 0, "gs_cache_ttl": 120}
    control = SimpleNamespace(list_clients=lambda: clients, stats=lambda: {"data": stats})

    def record(*lines):
        with server_log.open("a", encoding="utf-8") as log:
            print(*lines, sep="\n", file=log)

    def rotate():
        actions.append("rotate")
        counters["firewall_recheck_" + outcome] = 1
        (logs / "emulebb-rust.jsonl").write_text("\n".join(map(json.dumps, _events(same=True))), encoding="utf-8")
        if not accept:
            record(f"probe_identity: connect failed addr={ROUTE.forward}:{MAPPED}",
                   f'firewall recheck: identity probe did not verify ip={ROUTE.forward} port={MAPPED} reason="connect refused"')

    def forward(listener, route, user_hash, deadline, attempts):
        actions.append(("probe", listener.port))
        probe = _probe(HIGH)
        attempts.append({**probe["attempts"][0], "fromDaemon": 80})
        record(*(line.replace(str(MAPPED), str(listener.port)) for line in probe["serverEvents"]))
        if listener.port == original:
            record("hairpin: client verified", f"client logged in ip={ROUTE.bridge} id={HIGH} high_id=true")

    def get_sources(**kwargs):
        port = selected if counters else original
        actions.append(("lookup", port))
        index = stats["get_sources_total"]
        stats["get_sources_total"] += 1
        stats["get_sources_cache_hits"] += int(index in (1, 3) or (index == 2 and not accept))
        return wire.decode_found_sources(HASH + struct.pack("<BIH", 1, HIGH, port), obfuscated=False)

    def reader(route, timeout, result):
        record(f"probe_identity: connect failed addr={ROUTE.destination}",
               'hairpin: no verified answer reason="connect refused"',
               f"client logged in ip={ROUTE.bridge} nick=admission-reader id={LOW} high_id=false")
        clients.append({"client_name": check.READER, "ip": ROUTE.bridge, "high_id": False, "shared_files": 0})
        result["readerLogin"] = {"assigned_id": LOW}
        return nullcontext(SimpleNamespace(get_sources=get_sources))

    def read(**kw):
        assert kw["result"]["source"]["port"] == kw["listener"].port
        actions.append(("read", kw["listener"].port, kw["advertised"]))

    def snapshot(status, publishers, route, gateway, port, high, *, pending=False):
        assert publishers == clients[:1] and high and pending is bool(counters)
        assert port == (MAPPED if pending else original)
        return {"highId": True}

    old = SimpleNamespace(port=original, settimeout=lambda *_: None)
    new = SimpleNamespace(port=MAPPED, bind=lambda *_: None, listen=lambda: None, settimeout=lambda *_: None)
    sockets = SimpleNamespace(create_server=lambda *_: nullcontext(old), socket=lambda: nullcontext(new))
    daemon = (lambda *_: {}, HASH, HASH.hex(), bytes(1024), object(), MAPPED, rotate)
    monkeypatch.setattr(check, "socket", sockets)
    monkeypatch.setattr(check, "free_lan_port", lambda *_: original)
    monkeypatch.setattr(check, "_mapped_daemon", lambda **kw: nullcontext(daemon))
    monkeypatch.setattr(check, "_recheck_counts", lambda *_: counters.copy())
    monkeypatch.setattr(check, "_forward", forward)
    monkeypatch.setattr(check, "_snapshot", snapshot)
    monkeypatch.setattr(check, "_classic_reader", reader)
    monkeypatch.setattr(check, "_transfer", read)
    result = {}
    check.run_rotation(directory=tmp_path, rust_repo=tmp_path, runtime={}, used=set(), route=ROUTE,
                       reader="192.0.2.242", control=control, server_log=server_log, timeout=1,
                       result=result, accept=accept)
    expected = [("probe", original), ("lookup", original), ("lookup", original), "rotate"]
    if accept:
        expected.append(("probe", MAPPED))
    assert actions == expected + [("lookup", selected), ("lookup", selected), ("read", selected, MAPPED)]
    assert result["initial"]["assignedId"] == result["repeated"]["assignedId"] == HIGH
    assert result["serverOutcome"] == outcome


@pytest.mark.parametrize("corrupt,refused", [(False, False), (True, False), (False, True), (True, True)])
def test_classic_reader_follows_getsources_through_the_forward_and_requires_exact_bytes(corrupt, refused):
    host = "127.0.0.1"
    high = int.from_bytes(socket.inet_aton(host), "little")
    payload = b"Sample file"
    with (socket.create_server((host, 0)) as server, socket.create_server((host, 0)) as mapped,
          socket.create_server((host, 0)) as target, ThreadPoolExecutor(max_workers=1) as pool):
        server.settimeout(3)
        target.settimeout(3)
        route = Route(host, server.getsockname()[1], host, host, target.getsockname()[1])
        port = mapped.getsockname()[1]
        advertised = (1 if port == 65535 else port + 1) if refused else port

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

                    hello = wire.peer_hello_payload(HASH, high, advertised, ((wire.CT_EMULE_UDPPORTS, 0),))[1:-6]
                    hello += socket.inet_aton(host) + struct.pack("<H", route.port)
                    reply(wire.OP_HELLO, wire.OP_HELLOANSWER, hello)
                    reply(wire.OP_REQUESTFILENAME, wire.OP_REQFILENAMEANSWER, HASH + b"\x01\0a")
                    reply(0x54, 0x55, b"")
                    data = bytes(len(payload)) if corrupt else payload
                    reply(wire.OP_REQUESTPARTS, wire.OP_SENDINGPART, HASH + struct.pack("<II", 0, len(data)) + data)

        worker = pool.submit(upstream_and_peer)
        result = {}

        def read():
            if refused:
                with check._classic_reader(route, 4, result) as observer:
                    lookup = observer.get_sources(file_hash=HASH, size=len(payload), obfuscated=False)
                    result["source"] = check._source(lookup, route, port)
                    check._transfer(listener=mapped, route=route, reader=host, timeout=4, user_hash=HASH,
                                    digest=HASH.hex(), payload=payload, result=result, advertised=advertised)
                return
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
            assert result["readerForward"]["port"] == result["source"]["port"] == port
        worker.result(timeout=4)
        assert result["readerIdentity"]["clientId"] == high
        assert result["readerIdentity"]["advertisedTcpPort"] == advertised


def test_relay_limits_combined_bytes_in_both_directions():
    client, forward = socket.socketpair()
    daemon, peer = socket.socketpair()
    with client, forward, daemon, peer:
        client.sendall(b"first")
        record = {"toDaemon": 5, "fromDaemon": 65527}
        with pytest.raises(RuntimeError, match="Oversized"):
            _relay(forward, peer, time.monotonic() + 1, record)
        assert record == {"toDaemon": 5, "fromDaemon": 65527}
