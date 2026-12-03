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


def observe(identity, listeners, *, user_hash=USER_HASH):
    return fixture.observe_smart_id_assignments(
        listeners, identity=identity, expected_user_hash=user_hash,
        expected_shared_hash=SHARED_HASH, timeout_seconds=1,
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


def test_smart_id_rejects_out_of_order_ready_listener(monkeypatch):
    listeners = [ScriptedListener(index, LOGIN) for index in range(4)]
    monkeypatch.setattr(fixture, "select", lambda *_args: ([listeners[1]], [], []))
    with pytest.raises(wire.Ed2kWireError, match="Unexpected server connection order at Smart ID attempt 1"):
        observe("stock_emule", listeners)
    assert all(not listener.closed and not listener.stream.sent for listener in listeners)
