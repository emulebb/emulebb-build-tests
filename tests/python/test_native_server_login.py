import struct

import pytest

from emule_test_harness import ed2k_wire as wire
from emule_test_harness import native_server_login as fixture

USER_HASH = bytes(range(16))
SHARED_HASH = bytes(range(16, 32))
LOGIN = wire.encode_frame(wire.OP_LOGINREQUEST, wire.encode_login_request(
    user_hash=USER_HASH, tcp_port=4662, nickname="native-fixture",
))
OFFER = wire.encode_frame(wire.OP_OFFERFILES, struct.pack("<I16sIHI", 1, SHARED_HASH, 2, 4662, 0))


class ScriptedStream:
    def __init__(self, data):
        self.data = data
        self.sent = []

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return None

    def settimeout(self, timeout):
        assert timeout > 0

    def recv(self, size):
        size = min(size, 3)
        chunk, self.data = self.data[:size], self.data[size:]
        return chunk

    def getpeername(self):
        return ("127.0.0.1", 31000)

    def sendall(self, data):
        self.sent.append(data)


class ScriptedListener:
    def __init__(self, index, data, host="127.0.0.1"):
        self.endpoint = (host, 42000 + index)
        self.stream = ScriptedStream(data)
        self.closed = False

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        self.close()

    def getsockname(self):
        return self.endpoint

    def settimeout(self, timeout):
        assert timeout > 0

    def accept(self):
        assert not self.closed
        return self.stream, self.stream.getpeername()

    def close(self):
        self.closed = True


@pytest.fixture(autouse=True)
def ready_listener(monkeypatch):
    monkeypatch.setattr(fixture, "select", lambda listeners, *_args: ([listeners[0]], [], []))


def observe(identity, listeners, *, user_hash=USER_HASH, follow_native_order=False):
    return fixture.observe_smart_id_assignments(
        listeners, identity=identity, expected_user_hash=user_hash,
        expected_shared_hash=SHARED_HASH, timeout_seconds=1, follow_native_order=follow_native_order,
    )


@pytest.mark.parametrize(("identity", "low_ids"), [("stock_emule", [1, 2]), ("amule", [1, 2, 3])])
def test_smart_id_requires_seed_offer_zero_retries_and_final_offer(identity, low_ids):
    expected = [0x0100007F, 0, *low_ids]
    listeners = [
        ScriptedListener(index, LOGIN + (OFFER if index in (0, len(expected) - 1) else b""))
        for index in range(len(expected))
    ]

    report = observe(identity, listeners)

    assert [row["assignedId"] for row in report] == expected
    assert [row["socketClosedWithoutOffer"] for row in report] == [False, *([True] * len(low_ids)), False]
    assert [row["offerFrameHex"] for row in report] == [OFFER.hex(), *([None] * len(low_ids)), OFFER.hex()]
    assert report[0]["assignmentOffsetSeconds"] >= 0
    for previous, following in zip(report[:-1], report[1:], strict=True):
        end = previous["assignmentOffsetSeconds"] + previous["observationSeconds"]
        assert following["assignmentOffsetSeconds"] >= end
    for listener, assigned_id, row in zip(listeners, expected, report, strict=True):
        assert listener.closed
        assert row["serverEndpoint"] == f"{listener.endpoint[0]}:{listener.endpoint[1]}"
        assert listener.stream.sent == [bytes.fromhex(row["assignmentFrameHex"])]
        assignment = wire.decode_frame_bytes(listener.stream.sent[0])
        assert assignment.opcode == wire.OP_IDCHANGE
        assert wire.decode_id_change(assignment.payload)["assigned_id"] == assigned_id
        assert row["observationSeconds"] >= 0


@pytest.mark.parametrize(("index", "data"), [(0, LOGIN), (1, LOGIN + OFFER), (3, LOGIN)])
def test_smart_id_requires_offer_only_on_the_two_accepted_sockets(index, data):
    inputs = [LOGIN + OFFER, LOGIN, LOGIN, LOGIN + OFFER]
    inputs[index] = data
    listeners = [ScriptedListener(port, incoming) for port, incoming in enumerate(inputs)]
    with pytest.raises(wire.Ed2kWireError, match=f"Unexpected acceptance at Smart ID server attempt {index + 1}"):
        observe("stock_emule", listeners)


def test_smart_id_does_not_treat_truncation_as_a_closed_login():
    inputs = [LOGIN + OFFER, LOGIN + OFFER[:7], LOGIN, LOGIN + OFFER]
    listeners = [ScriptedListener(port, incoming) for port, incoming in enumerate(inputs)]
    with pytest.raises(wire.Ed2kWireError, match="disconnected during the TCP witness"):
        observe("stock_emule", listeners)


def test_smart_id_never_assigns_to_another_client_or_uses_wildcard_endpoints():
    listeners = [ScriptedListener(index, LOGIN) for index in range(4)]
    with pytest.raises(wire.Ed2kWireError, match="did not match the selected client"):
        observe("stock_emule", listeners, user_hash=b"?" * 16)
    assert listeners[0].stream.sent == []

    listeners = [ScriptedListener(index, LOGIN, "0.0.0.0") for index in range(4)]
    with pytest.raises(ValueError, match="private IPv4 address"):
        observe("stock_emule", listeners)
    assert all(not listener.closed and not listener.stream.sent for listener in listeners)


@pytest.mark.parametrize("change", ["none", "ip", "port", "login", "hash", "id", "opcode", "tags"])
def test_established_zero_requires_a_matching_callback_on_the_original_identity(monkeypatch, change):
    host = "127.0.0.1"
    server = ("127.0.0.1", 42101)
    expected_hash = USER_HASH if change != "hash" else SHARED_HASH
    hello = wire.peer_hello_payload(expected_hash, 0 if change == "id" else 2, 4663 if change == "port" else 4662)
    tail = b"\x7f\x00\x00\x01" + struct.pack("<H", 42102 if change == "login" else server[1])
    if change == "tags":
        hello = hello[:23] + struct.pack("<I", 256) + hello[27:]
    frame = wire.encode_frame(wire.OP_HELLOANSWER if change == "opcode" else wire.OP_HELLO, hello[:-6] + tail)
    listener = ScriptedListener(9, frame)
    monkeypatch.setattr(fixture.socket, "create_server", lambda _: listener)
    stream = ScriptedStream(b"")
    args = dict(
        identity="stock_emule", login_ip=host if change != "ip" else "127.0.0.2", endpoint=server,
        expected_user_hash=USER_HASH, accepted_id=2, tcp_port=4662, deadline=fixture.time.monotonic() + 2,
    )
    if change != "none":
        with pytest.raises(wire.Ed2kWireError, match="Tag vector" if change == "tags" else "post-zero HELLO"):
            fixture.observe_established_zero(stream, **args)
        return
    response = fixture.observe_established_zero(stream, **args)
    assert listener.closed and response["acceptedId"] == 2 and not response["closedByClient"]
    zero = wire.encode_frame(wire.OP_IDCHANGE, bytes(8))
    callback = wire.encode_frame(wire.OP_CALLBACKREQUESTED, b"\x7f\x00\x00\x01" + struct.pack("<H", 42009))
    assert stream.sent == [zero + callback]
    assert response["helloFrameHex"] == frame.hex()


def test_established_zero_requires_a_clean_disconnect_from_amule():
    args = dict(
        identity="amule", login_ip="127.0.0.1", endpoint=("127.0.0.1", 42101),
        expected_user_hash=USER_HASH, accepted_id=3, tcp_port=4662, deadline=fixture.time.monotonic() + 2,
    )
    stream = ScriptedStream(OFFER)
    response = fixture.observe_established_zero(stream, **args)
    assert response["closedByClient"] is True
    assert stream.sent == [wire.encode_frame(wire.OP_IDCHANGE, bytes(8))]
    with pytest.raises(wire.Ed2kWireError):
        fixture.observe_established_zero(ScriptedStream(OFFER[:-1]), **args)


def test_smart_id_can_isolate_the_ordinary_amule_retry_budget():
    listeners = [ScriptedListener(i, LOGIN + (OFFER if i in (0, 4) else b"")) for i in range(5)]
    report = fixture.observe_smart_id_assignments(
        listeners, identity="amule", expected_user_hash=USER_HASH, expected_shared_hash=SHARED_HASH,
        timeout_seconds=1, pending_zero=False,
    )
    assert [row["assignedId"] for row in report] == [0x0100007F, 1, 2, 3, 4]
    assert [row["socketClosedWithoutOffer"] for row in report] == [False, True, True, True, False]
    assert all("established" not in row for row in report)


class ResetStream(ScriptedStream):
    def recv(self, size):
        if self.data:
            return super().recv(size)
        raise ConnectionResetError


def test_smart_id_requires_correlated_evidence_for_each_amule_reset(tmp_path):
    listeners = [ScriptedListener(i, LOGIN) for i in range(5)]
    for index, listener in enumerate(listeners):
        listener.stream = ResetStream(LOGIN + (OFFER if index in (0, 4) else b""))
    resets = []
    report = fixture.observe_smart_id_assignments(
        listeners, identity="amule", expected_user_hash=USER_HASH, expected_shared_hash=SHARED_HASH,
        timeout_seconds=1, amule_resets=resets, check_established=True,
    )
    assert report[-1]["established"]["closedByClient"]
    assert resets == [(f"127.0.0.1:4200{i}", assigned) for i, assigned in enumerate((0, 1, 2, 0), start=1)]
    log = tmp_path / "logfile"
    rejected = "rejected our login (no client ID assigned). Disconnecting."
    lines = [f"Server ({endpoint}) {rejected if assigned == 0 else 'timed out.'}" for endpoint, assigned in resets]
    log.write_text("\n".join(lines), encoding="utf-8")
    fixture.confirm_amule_resets(log, resets)
    for invalid in (lines[:-1], lines + [lines[0]], [line.replace(rejected, "timed out.") for line in lines]):
        log.write_text("\n".join(invalid), encoding="utf-8")
        with pytest.raises(wire.Ed2kWireError, match="Unconfirmed"):
            fixture.confirm_amule_resets(log, resets)


@pytest.mark.parametrize("prefix", [b"", OFFER[:2], OFFER[:-1]])
def test_reset_cannot_hide_truncation_or_replace_clean_eof_by_default(prefix):
    resets = []
    with pytest.raises(ConnectionResetError):
        fixture.receive_frame(
            ResetStream(prefix), fixture.time.monotonic() + 1, allow_eof=True,
            on_reset=(lambda: resets.append(True)) if prefix else None,
        )
    assert not resets


def test_smart_id_follows_serial_logins_after_native_shuffle(monkeypatch):
    order = [2, 0, 3, 1]
    listeners = [ScriptedListener(i, LOGIN + (OFFER if i in (2, 1) else b"")) for i in range(4)]
    selected = iter(order)

    def ready(pending, *_args):
        assert all(not listener.closed for listener in pending)
        return [listeners[next(selected)]], [], []

    monkeypatch.setattr(fixture, "select", ready)
    report = observe("stock_emule", listeners, follow_native_order=True)
    assert [row["assignedId"] for row in report] == [0x0100007F, 0, 1, 2]
    assert [row["serverEndpoint"] for row in report] == [f"127.0.0.1:{42000 + i}" for i in order]
    assert all(listener.closed for listener in listeners)


def test_smart_id_rejects_simultaneous_native_logins(monkeypatch):
    listeners = [ScriptedListener(i, LOGIN) for i in range(4)]
    monkeypatch.setattr(fixture, "select", lambda *_args: (listeners[:2], [], []))
    with pytest.raises(wire.Ed2kWireError, match="Unexpected server connection order at Smart ID attempt 1"):
        observe("stock_emule", listeners, follow_native_order=True)
    assert all(not listener.closed and not listener.stream.sent for listener in listeners)



def test_smart_id_rejects_out_of_order_ready_listener(monkeypatch):
    listeners = [ScriptedListener(index, LOGIN) for index in range(4)]
    monkeypatch.setattr(fixture, "select", lambda *_args: ([listeners[1]], [], []))
    with pytest.raises(wire.Ed2kWireError, match="Unexpected server connection order at Smart ID attempt 1"):
        observe("stock_emule", listeners)
    assert all(not listener.closed and not listener.stream.sent for listener in listeners)
