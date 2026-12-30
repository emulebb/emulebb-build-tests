"""Packet boundaries for the controlled, opt-in four-slot Buddy case."""

import socket
import struct

import pytest

from emule_test_harness import native_kad_serving as serving


def peer(serial=0):
    return serving.Peer(
        serial, "192.0.2.18", serving.TRANSPORTS[serial], bytes(range(16)), b"c" * 16, 4567,
    )


class Requester:
    def getsockname(self):
        return ("198.51.100.124", 0x1234)


def packet(opcode, payload):
    return struct.pack("<BIB", 0xC5, 1 + len(payload), opcode) + payload


@pytest.mark.parametrize("serial, options", [(0, 64), (1, 128), (2, 192), (3, 0)])
def test_relay_rebuilds_introduction_and_classic_callback_independently(serial, options):
    source = b"\xc6\x33\x64\x7c"
    (request, classic), expected = peer(serial).packets(Requester(), 3, True)
    assert len(request) == 74
    assert request[:6] == b"\xc5\x94\x03\x02\x01\x00"
    assert request[18:35] == bytes(16) + b"\xa0"
    assert request[51] == options
    assert request[68:] == source + b"\x34\x12"
    assert expected[0x9A] == source + b"\x34\x12" + request[18:68]
    assert expected[0x99] == classic[2:34] + source[::-1] + b"\x34\x12"
    (control, alias), check = peer(serial).packets(Requester(), 4, True)
    assert alias[2:18] == control[2:18] != classic[2:18]
    assert check[0x99][:16] == bytes(range(16))
    assert check[0x99][16:32] == alias[18:34]
    first, second = socket.socketpair()
    with first, second:
        data = packet(0x99, expected[0x99]) + packet(0x9A, expected[0x9A])
        second.sendall(packet(0x01, b"") + data)
        assert serving.receive(first, expected) == len(data)


@pytest.mark.parametrize("wrong", ["target", "file", "sender", "duplicate", "early-pong"])
def test_receiver_rejects_other_session_or_duplicate(wrong):
    _, expected = peer().packets(Requester(), 3, True)
    _, other = peer(1).packets(Requester(), 3, True)
    _, later = peer().packets(Requester(), 4, True)
    bad = {
        "target": packet(0x9A, other[0x9A]),
        "file": packet(0x9A, later[0x9A]),
        "sender": packet(0x9A, bytes(6) + expected[0x9A][6:]),
        "duplicate": packet(0x99, expected[0x99]),
        "early-pong": packet(0xA0, b""),
    }
    first, second = socket.socketpair()
    with first, second:
        second.sendall(packet(0x99, expected[0x99]) + bad[wrong])
        with pytest.raises(ValueError, match="Wrong or repeated"):
            serving.receive(first, expected)


def test_account_for_every_delivery_and_refusal_without_counting_a_transfer():
    observations = dict(
        callbacks=4, introductions=12, octets=920, replaced=1, duplicates=4, incompatible=1, malformed=1,
    )
    inner = dict(
        hints=0, punches=0, failures=0, refused=0, expired=0,
        queued=12, written=12, unknown=1, limited=4, incompatible=1, malformed=1, received=19,
    )
    state = dict(
        capacity=4, admitted=5, available=0, dropped=0, limited=0, expired=0, callbacks=4, reasks=0,
        written=16, forwardedBytes=920, rendezvous=inner,
    )
    assert serving.coherent(state, **observations) is state
    assert serving.coherent({**state, "written": 15}, **observations) is None
    for change in (
        {"admitted": 6}, {"available": 1}, {"forwardedBytes": 921}, {"written": 17},
        {"rendezvous": {**inner, "limited": 5}}, {"rendezvous": {**inner, "failures": 1}},
    ):
        with pytest.raises(ValueError):
            serving.coherent({**state, **change}, **observations)


def test_one_cpu_request_is_fixed_before_launch_and_preserves_operator_limits():
    child = {"RUST_LOG": "info"}
    serving.constrain_child(child)
    assert child["TOKIO_WORKER_THREADS"] == "1"
    assert child["RUST_LOG"].startswith("info,")
    conflict = {"RUST_LOG": "info", "TOKIO_WORKER_THREADS": "4"}
    with pytest.raises(ValueError, match="one Tokio worker"):
        serving.constrain_child(conflict)
    assert conflict == {"RUST_LOG": "info", "TOKIO_WORKER_THREADS": "4"}


def test_schedule_includes_two_real_keepalives_under_per_ip_budgets():
    total = serving.LIMITS["network.connections.maxConnections"]
    assert serving.CAPACITY == total // 10 == len(serving.TRANSPORTS)
    assert 0 < serving.LIMITS["network.connections.maxHalfOpenConnections"] <= total
    assert serving.ADDRESS_INTERVAL > 30
    assert 4 < serving.RETRY_INTERVAL < serving.ADDRESS_INTERVAL / 3
    assert 600 <= serving.PING_ROUND * serving.ADDRESS_INTERVAL < 780
    assert (serving.ROUNDS - 1) * serving.ADDRESS_INTERVAL >= 1200
    assert (serving.ROUNDS - 1 - 14) * serving.ADDRESS_INTERVAL > 780


def test_late_first_batch_cannot_borrow_the_next_address_window():
    # A 45 second discovery can consume the entire nominal first round.
    starts = [45 + serving.ADDRESS_INTERVAL * n for n in range(serving.ROUNDS)]
    assert serving._round_spacing(starts) == serving.ADDRESS_INTERVAL
    with pytest.raises(ValueError, match="Missing"):
        serving._round_spacing(starts[1:])
    starts[1] = starts[0] + 2 * serving.RETRY_INTERVAL
    with pytest.raises(ValueError, match="quota"):
        serving._round_spacing(starts)


@pytest.mark.parametrize("failure, expected", [(None, "204"), (TimeoutError, "TimeoutError")])
def test_network_timeout_is_fatal_and_distinct_from_wire_timeouts(monkeypatch, failure, expected):
    visits = []

    def read(base, key, count):
        visits.append("network")
        if len(visits) == 1:
            return {"active": count}
        raise TimeoutError("timed out")

    def health(base, method, path, key, *, timeout_seconds, expected_status):
        visits.append(path)
        assert method == "GET" and key == "" and timeout_seconds == 2 and expected_status == 204
        if failure:
            raise failure

    monkeypatch.setattr(serving.relay_case, "serving", read)
    monkeypatch.setattr(serving.rest, "request_json", health)
    reads = {"count": 0, "maxSeconds": 0.0}
    assert serving._serving_status("local", "private", 0, reads) == {"active": 0}
    with pytest.raises(TimeoutError, match=rf"/network timed out .*1 prior reads, healthz={expected}"):
        serving._serving_status("local", "private", 0, reads)
    assert visits == ["network", "network", "/healthz"] and reads["count"] == 1


@pytest.mark.parametrize("accepted", [True, False])
def test_search_timeout_only_reads_independent_witnesses(accepted, monkeypatch):
    calls = []

    def request(base, method, path, key, *args, **kwargs):
        calls.append((method, path))
        if method == "POST" and accepted:
            return {"id": "sample"}
        if method == "POST" or path.endswith("network"):
            raise TimeoutError("private payload")
        assert key == ("" if path == "/healthz" else "private") and not args
        assert kwargs["timeout_seconds"] == 2
        return {}

    def no_response(*args):
        raise TimeoutError("private payload")

    monkeypatch.setattr(serving.rest, "request_json", request)
    monkeypatch.setattr(serving, "_serve_search", no_response)
    with pytest.raises(TimeoutError) as caught:
        serving._search("local", "private", None, 3, None)
    message = str(caught.value)
    assert ("server search packet" if accepted else "POST /api/v1/searches") in message
    assert "healthz=204, network=TimeoutError, headers=200" in message
    assert "private" not in message
    assert calls == [("POST", "/api/v1/searches"), ("GET", "/healthz"),
                     ("GET", "/api/v1/network"), ("GET", "/api/v1/searches?limit=1")]


def test_pressure_batch_sits_between_the_exact_server_query_and_reply():
    wire = serving.ed2k_wire
    digest = serving.identity("search", 4)
    term = "homelabcheck4"
    progress = []
    client, listener = socket.socketpair()
    with client, listener:
        client.settimeout(2)
        client.sendall(
            wire.encode_frame(wire.OP_GETSOURCES, bytes(20))
            + wire.encode_frame(wire.OP_SEARCHREQUEST, wire.encode_search_request(term))
        )

        def batch():
            assert not serving.select.select([client], [], [], 0)[0]
            progress.append("overlap")

        serving._serve_search(listener, term, digest, batch)
        frame = serving.wire._recv_frame(client)
        assert frame.opcode == wire.OP_SEARCHRESULT
        result, = wire.decode_search_results(frame.payload)
        assert (result["hash"].lower(), result["name"]) == (digest.hex(), term + ".bin")
        assert progress == ["overlap"]
        client.sendall(wire.encode_frame(wire.OP_SEARCHREQUEST, wire.encode_search_request("oldterm")))
        with pytest.raises(ValueError, match="Unexpected server request"):
            serving._serve_search(listener, term, digest, batch)
        assert progress == ["overlap"]


def test_comparison_requires_independent_downloads_and_searches_and_verified_suffix():
    rows = [
        {"job": str(i), "search": {"session": str(6 + i)}, "sha256": serving.recycle.fixture_identity(i)[1],
         "verifiedBytes": 32768, "regrantedRange": [10240, 32768]}
        for i in range(1, 7)
    ]
    serving._check_pairs(rows[:3], rows[3:])
    for field in ("job", "search", "sha256"):
        with pytest.raises(ValueError, match="Reused"):
            serving._check_pairs(rows[:3], [*rows[3:5], {**rows[-1], field: rows[0][field]}])
    for change in ({"verifiedBytes": 10240}, {"regrantedRange": [0, 32768]}):
        with pytest.raises(ValueError, match="original suffix"):
            serving._check_pairs(rows[:3], [*rows[3:5], {**rows[-1], **change}])


def test_ordinary_file_and_real_search_run_while_queued(monkeypatch, tmp_path):
    from types import SimpleNamespace

    order = []
    expected, digest = serving.recycle.fixture_identity(1)

    def download(base, key, link, file_hash):
        assert link == "link" and file_hash == expected
        order.append("job")
        return {"jobId": "11"}

    def observe(host, variant, submit, *, file_name, before_accept, between_grants):
        assert file_name == "serving-1.bin"
        submit("link", expected)
        before_accept(SimpleNamespace(gettimeout=lambda: 55), bytes.fromhex(expected))
        order.append("rank")
        between_grants(4567, b"c" * 16)
        order.append("suffix")
        return {"fileHash": expected, "sha256": digest, "regrantedRange": [10240, 32768]}

    def verify(base, key, job, **proof):
        assert job == "11" and proof["expected_sha256"] == digest
        assert proof["expected_delivery_path"] == tmp_path / "incoming" / "serving-1.bin"
        order.append("verified")
        return {"sizeBytes": proof["expected_size"]}

    def search(base, key, stream, serial, concurrent):
        assert serial == 1
        order.append("search")
        concurrent()
        order.append("reply")
        return {"session": "7"}

    monkeypatch.setattr(serving.recycle, "observe", observe)
    monkeypatch.setattr(serving, "_search", search)
    monkeypatch.setattr(serving, "_wait_for_source", lambda listener, stream, digest, *, wait_seconds: 1)
    monkeypatch.setattr(serving.rest, "wait_for_download_completed", verify)
    data = serving._traffic(dtt=SimpleNamespace(add_download=download), profile=tmp_path, base="", key="",
                            stream=None, source="192.0.2.2", serial=1, concurrent=lambda: order.append("relay"),
                            while_queued=lambda port, owner: order.append((port, owner)))
    assert order == ["job", "rank", (4567, b"c" * 16), "search", "relay", "reply", "suffix", "verified"]
    assert data["sha256"] == digest and data["verifiedBytes"] == 32768
    assert data["search"] == {"session": "7"} and data["sourceReplies"] == 1


def test_busy_or_capacity_refusal_cannot_consume_owner_or_slot():
    for n in (0, serving.CAPACITY):
        before = dict(refused=1, admitted=n, active=n, available=serving.CAPACITY - n, pending=0,
                      capacity=serving.CAPACITY)
        after = {**before, "refused": 2}
        assert serving._refused(before, None) is None
        assert serving._refused(before, before) is None
        assert serving._refused(before, after) == after
        for field in after:
            with pytest.raises(ValueError, match="no other Buddy"):
                serving._refused(before, {**after, field: after[field] + 1})


def test_file_link_and_server_supply_only_the_same_original_source(monkeypatch):
    wire = serving.ed2k_wire
    digest = b"b" * 16
    request = wire.encode_frame(wire.OP_GETSOURCES, wire.encode_source_request(digest, len(serving.recycle.PAYLOAD)))
    client, login = socket.socketpair()
    listener = Requester()
    progress = []

    def ready(sockets, write, error, timeout):
        assert sockets == [login, listener] and timeout > 0
        progress.append("wait")
        return ([login] if len(progress) == 1 else [listener]), [], []

    monkeypatch.setattr(serving.select, "select", ready)
    with client, login:
        client.settimeout(2)
        client.sendall(request)
        assert serving._wait_for_source(listener, login, digest, wait_seconds=2) == 1
        response = serving.wire._recv_frame(client)
        assert response.opcode == wire.OP_FOUNDSOURCES
        decoded = wire.decode_found_sources(response.payload, obfuscated=False)
        assert decoded["hash"].lower() == digest.hex() and decoded["source_count"] == 1
        row, = decoded["sources"]
        assert (row["host"], row["port"]) == listener.getsockname() and row["kind"] == "high-id"
        assert serving._wait_for_source(listener, login, digest, wait_seconds=2) == 0
        progress.clear()
        client.sendall(request)
        with pytest.raises(ValueError, match="Unexpected source request"):
            serving._wait_for_source(listener, login, b"c" * 16, wait_seconds=2)


@pytest.mark.parametrize("name", ["baseline", "retainedFour", "adaptiveLow", "adaptiveFast", "fixedFast", "connectionBound"])
def test_capacity_controls_require_exact_live_ownership(name):
    from emule_test_harness import native_kad_capacity as capacity

    budget = capacity.WINDOWS[name]
    state = dict(eligible=True, active=budget.owners, pending=0, capacity=budget.capacity,
                 limitingFactor=budget.factor, available=0)
    assert capacity._matches(state, budget, budget.owners) is state
    for change in ({"active": budget.owners - 1}, {"pending": 1}, {"capacity": budget.capacity + 1},
                   {"limitingFactor": "disabled"}, {"available": 1}, {"eligible": False}):
        assert capacity._matches({**state, **change}, budget, budget.owners) is None
    if name == "retainedFour":
        constrained = capacity.WINDOWS["adaptiveLow"]
        assert constrained.settings() == budget.settings() and (budget.owners, constrained.owners) == (4, 1)
    if name == "fixedFast":
        adaptive = capacity.WINDOWS["adaptiveFast"]
        assert adaptive.connections == budget.connections == 80 and adaptive.rate == budget.rate
        assert (budget.operator, adaptive.operator) == (4, 8)


def test_capacity_settings_are_revision_fenced_and_checked_before_measurement(monkeypatch):
    from emule_test_harness import native_kad_capacity as capacity

    budget = capacity.DISABLED
    desired = budget.settings()
    applied = budget.settings()
    applied["transfers"]["upload"] = {"baseSlots": 1, "elasticPercent": 0}
    calls = []

    def read(base, path, api_key, method="GET", body=None):
        assert (base, path, api_key) == ("base", "/api/v1/settings", "key")
        calls.append((method, body))
        return {"meta": {"settingsRevision": "97"}, "data": {"effective": applied}}

    monkeypatch.setattr(capacity, "http_json", read)
    capacity._configure("base", "key", budget, write=True)
    assert calls == [("GET", None), ("PATCH", {"expectedRevision": "97", "set": desired})]
    assert desired["sharing"]["kadBuddyMaxSlots"] == 0
    applied["sharing"]["kadBuddyMaxSlots"] = 1
    with pytest.raises(ValueError, match="applied Buddy budget"):
        capacity._configure("base", "key", budget, write=False)
    assert len(calls) == 3 and calls[-1] == ("GET", None)


def test_capacity_queue_requires_one_connected_waiter_for_the_exact_socket_and_file():
    from types import SimpleNamespace
    from emule_test_harness import native_kad_capacity as capacity

    waiter = SimpleNamespace(user_hash=serving.identity("wait", 1), tcp_port=5103)
    host = "198.51.100.240"
    digest = serving.identity("upload", 1).hex()
    row = dict(id="8", userHash=waiter.user_hash.hex(), address=host, port=waiter.tcp_port, connected=True,
               requestedFileHash=digest, uploadState="queued", queueRank=1, sessionUploadedBytes=0)

    def check(*rows):
        return capacity._queue_entry({"data": rows, "meta": {"hasMore": False}}, waiter, host, digest)

    assert check() is None and check(row) is row
    for change in ({"port": 5102}, {"userHash": digest}, {"connected": False}, {"uploadState": "uploading"},
                   {"address": "198.51.100.241"}, {"requestedFileHash": "aa" * 16}, {"queueRank": 2},
                   {"sessionUploadedBytes": 1}):
        with pytest.raises(ValueError):
            check({**row, **change})
    with pytest.raises(ValueError):
        check(row, row)


def test_capacity_comparison_uses_measured_time_and_peak_during_queue():
    from emule_test_harness import native_kad_capacity as capacity

    samples = [dict(cpuSeconds=1, tcpSockets=1), dict(cpuSeconds=2, tcpSockets=4), dict(cpuSeconds=3, tcpSockets=2)]
    uploads = [dict(verifiedBytes=100, seconds=elapsed, queueSeconds=elapsed + 1, promotionSeconds=elapsed / 2)
               for elapsed in (1, 2, 3)]

    def summarize(rows):
        return capacity._window(capacity.WINDOWS["adaptiveFast"], samples, [{}] * 3, rows, [1] * 12, {})

    evidence = summarize(uploads)
    assert evidence["cpuSeconds"] == 2 and evidence["peakSampled"]["tcpSockets"] == 4
    assert evidence["uploadBytesPerSecond"] == 50
    assert evidence["maxQueueSeconds"] == 4 and evidence["maxPromotionSeconds"] == 1.5
    with pytest.raises(RuntimeError, match="Incomplete"):
        summarize(uploads[:-1])
