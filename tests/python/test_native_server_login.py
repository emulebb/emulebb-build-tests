import socket
import struct
import time
import zlib
from concurrent.futures import ThreadPoolExecutor
from select import select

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

    def getsockname(self):
        return ("127.0.0.1", 4661)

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


def test_firewall_login_requires_the_selected_hash_port_and_loopback_socket():
    stream = ScriptedStream(LOGIN)
    session = fixture.firewall_login(stream, time.monotonic() + 1, user_hash=USER_HASH, port=4662)
    assert session["loginFrameHex"] == LOGIN.hex() and session["loginPort"] == 4662
    assigned = fixture.firewall_assignment(stream, client_id=73, flags=fixture.TCP_FIREWALL_RECHECK,
                                          public_ip="203.0.113.9")
    assert stream.sent == [bytes.fromhex(assigned)]
    assert bytes.fromhex(assigned) == wire.encode_frame(
        0x40, struct.pack("<III4B", 73, 0x00800000, 0, 203, 0, 113, 9),
    )
    for identity, port in [(SHARED_HASH, 4662), (USER_HASH, 4663)]:
        with pytest.raises(wire.Ed2kWireError):
            fixture.firewall_login(ScriptedStream(LOGIN), time.monotonic() + 1, user_hash=identity, port=port)
    stream.getpeername = lambda: ("192.0.2.7", 31000)
    with pytest.raises(ValueError, match="loopback"):
        fixture.firewall_login(stream, time.monotonic() + 1, user_hash=USER_HASH, port=4662)


@pytest.mark.parametrize("fault", ["none", "bound", "udp", "endian", "extra", "packed", "duplicate", "login", "eof"])
def test_firewall_recheck_requires_one_exact_plain_mapped_tcp_port(fault):
    port = 41001
    expected = b"\xe3\x03\0\0\0\x27\x29\xa0"
    payload = struct.pack(">H" if fault == "endian" else "<H", {"bound": 4662, "udp": 4672}.get(fault, port))
    raw = wire.encode_frame(0x27, payload + (b"\0" if fault == "extra" else b""))
    if fault == "packed":
        raw = bytes([wire.PROTO_PACKED]) + wire.encode_frame(0x27, zlib.compress(payload))[1:]
    raw = {"duplicate": raw * 2, "login": LOGIN, "eof": b""}.get(fault, raw)
    stream = ScriptedStream(OFFER + raw)
    session = {"recheckFrames": []}

    def observe():
        fixture.observe_firewall_frames(stream, time.monotonic() + 1, session, expected_port=port)
        if fault == "duplicate":
            fixture.observe_firewall_frames(stream, time.monotonic() + 1, session)

    if fault == "none":
        observe()
        assert session["recheckFrames"] == [expected.hex()]
    else:
        with pytest.raises(wire.Ed2kWireError):
            observe()


@pytest.mark.parametrize("tail", [b"", wire.encode_frame(0x27, b"\x36\x12"), OFFER[:7]])
def test_firewall_legacy_requires_clean_eof_without_extension(tail):
    session = {"recheckFrames": []}
    stream = ScriptedStream(OFFER + tail)
    if tail:
        with pytest.raises(wire.Ed2kWireError):
            fixture.observe_firewall_frames(stream, time.monotonic() + 1, session, expect_eof=True)
    else:
        fixture.observe_firewall_frames(stream, time.monotonic() + 1, session, expect_eof=True)
        assert session == {"closedByClient": True, "recheckFrames": []}


def _callback_answer(tcp_port):
    hello = wire.peer_hello_payload(USER_HASH, 73, tcp_port, ((wire.CT_EMULE_UDPPORTS, 4672 << 16),))
    return hello[1:-6] + socket.inet_aton("127.0.0.1") + struct.pack("<H", 4661)


@pytest.mark.parametrize("offset", [0, 16, 20, 22, -6, -1])
def test_firewall_callback_cannot_borrow_a_different_login_or_port(offset):
    answer = bytearray(_callback_answer(41001))
    answer[offset] ^= 1
    frame = wire.Ed2kFrame(wire.PROTO_EDONKEY, wire.OP_HELLOANSWER, bytes(answer))
    with pytest.raises(wire.Ed2kWireError):
        fixture.verify_callback_identity([frame.evidence("recv")], user_hash=USER_HASH, client_id=73,
                                         tcp_port=41001, server=("127.0.0.1", 4661))


@pytest.mark.parametrize("corrupt", [False, True])
def test_firewall_callback_and_verified_file_are_distinct_evidence(monkeypatch, corrupt):
    monkeypatch.setattr(fixture, "select", select)
    session = {"serverEndpoint": ("127.0.0.1", 4661)}
    payload = b"sample bytes"
    with (socket.create_server(("127.0.0.1", 0)) as target,
          socket.create_server(("127.0.0.1", 0)) as mapped, ThreadPoolExecutor(max_workers=1) as pool):
        target.settimeout(3)

        def daemon():
            peer, _ = target.accept()
            with peer:
                def answer(opcode, response, body):
                    _, request = fixture.receive_frame(peer, time.monotonic() + 3)
                    assert request.opcode == opcode
                    peer.sendall(wire.encode_frame(response, body))

                answer(wire.OP_HELLO, wire.OP_HELLOANSWER, _callback_answer(mapped.getsockname()[1]))
                answer(wire.OP_REQUESTFILENAME, wire.OP_REQFILENAMEANSWER, SHARED_HASH + b"\x01\0a")
                answer(0x54, 0x55, b"")
                data = bytes(len(payload)) if corrupt else payload
                answer(wire.OP_REQUESTPARTS, wire.OP_SENDINGPART, SHARED_HASH + struct.pack("<II", 0, len(data)) + data)

        def promote():
            assert session["callback"]["clientId"] == 73 and "transfer" not in session
            session["promoted"] = True

        def exercise():
            fixture.observe_translated_callback(
                mapped, bound_port=target.getsockname()[1], user_hash=USER_HASH, client_id=73, session=session,
                file_hash=SHARED_HASH.hex(), payload=payload, promote=promote, timeout_seconds=5,
            )

        worker = pool.submit(daemon)
        if corrupt:
            with pytest.raises(wire.Ed2kWireError, match="file bytes"):
                exercise()
            assert "transfer" not in session
        else:
            exercise()
            assert session["transfer"]["verifiedBytes"] == len(payload)
        worker.result(timeout=3)
        assert session["promoted"] and session["callback"]["advertisedTcpPort"] == mapped.getsockname()[1]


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


def _u32(name, value):
    return struct.pack("<BHBI", wire.TAGTYPE_UINT32, 1, name, value)


def _preference_input():
    network = {
        "server": "10.0.0.2:24444", "bridge": "10.0.0.1",
        "subject": "192.0.2.241", "observer": "192.0.2.242",
    }
    trailer = bytes([10, 0, 0, 2]) + struct.pack("<H", 24444)
    subject = (bytes([0x51]) * 16, 0xF10200C0, 41101)
    observer = (bytes([0x52]) * 16, 0xF20200C0, 41102)
    callback = (bytes([0x53]) * 16, 72, 41103)

    def login(peer, options, transport, current):
        flags = 0x119 | (options << 9)
        raw = wire.encode_login_request(user_hash=peer[0], tcp_port=peer[2],
                                        nickname="Sample Login", server_flags=flags)
        flags_offset = len(raw) - 6
        raw = (raw[:22] + struct.pack("<I", 4) + raw[26:flags_offset]
               + _u32(0x11, 60) + raw[flags_offset:] + _u32(0xFB, 0x4800))
        return {"server": network["server"], "transport": transport, "assignedId": peer[1],
                "matchesProduction": current, "login": raw.hex()}

    def hello(sender, receiver, mode):
        if mode == "clear-suppressed-by-fixture":
            return {"mode": mode}

        def packet(identity):
            tags = ((0xFE, (1 if identity == observer else 3) << 7),)
            return wire.peer_hello_payload(*identity, numeric_tags=tags)[:-6] + trailer
        return {"mode": mode, "hello": packet(sender).hex(), "answer": packet(receiver)[1:].hex()}

    def source(peer, options, file):
        return struct.pack("<16sBIHB16s", bytes([file]) * 16, 1, peer[1], peer[2], options | 0x80, peer[0]).hex()

    controls = {
        "observer": login(observer, 1, "obfuscated", True),
        "callback": login(callback, 3, "obfuscated", True),
    }
    cases = [("known", 3), ("endpoint-only", 3), ("plaintext-control", 3), ("known", 7), ("endpoint-only", 7)]
    trials = []
    for entry, options in cases:
        transport = "plaintext" if entry == "plaintext-control" else "obfuscated"
        for masked in (True, False):
            advertised = 1 if masked else options
            incoming = "obfuscated"
            if masked:
                incoming = "plaintext" if options == 3 else "clear-suppressed-by-fixture"
            trials.append({
                "entry": entry, "options": options, "masked": masked,
                "subject": login(subject, advertised, transport, not masked),
                "outgoing": {"reply": source(observer, 1, 0x71), "peer": hello(subject, observer, "obfuscated")},
                "incoming": {"reply": source(subject, advertised, 0x31 + len(trials)),
                             "peer": hello(observer, subject, incoming)},
                "callback": {"lowId": 72, "peer": hello(callback, subject, "obfuscated"),
                             "reply": struct.pack("<IHB16s", subject[1], subject[2], advertised, subject[0]).hex()},
            })
    return network, controls, trials


def test_login_preferences_separate_server_transport_from_peer_directions():
    proof = fixture.verify_login_preferences(*_preference_input())
    assert [row["matchesProduction"] for row in proof] == [False, True] * 5
    assert [row["loginFlags"] for row in proof] == [0x319, 0x719] * 3 + [0x319, 0xF19] * 2
    assert [row["sourceOptionsWithHash"] for row in proof] == [0x81, 0x83] * 3 + [0x81, 0x87] * 2
    assert [row["callbackOptions"] for row in proof] == [1, 3] * 3 + [1, 7] * 2
    assert {row["fromSubject"] for row in proof} == {"obfuscated"}
    assert {row["fromRequestingCallbackPeer"] for row in proof} == {"obfuscated"}
    assert [row["fromSupportOnlyPeer"] for row in proof[:2]] == ["plaintext", "obfuscated"]
    assert proof[6]["fromSupportOnlyPeer"] == "clear-suppressed-by-fixture"


@pytest.mark.parametrize("field", [
    "omission", "duplicate", "wrong_transport", "changed_identity", "other_tag", "wrong_production", "wrong_control", "unmasked_not_production",
    "source_options", "missing_hash_bit", "wrong_file", "short_callback", "callback_hash", "wrong_low_id",
    "wrong_hello", "wrong_endpoint", "required_downgrade", "false_suppression", "swapped_directions",
])
def test_login_preferences_reject_unpaired_or_misattributed_wire_evidence(field):
    network, controls, trials = _preference_input()
    first = trials[0]
    if field == "omission":
        trials.pop()
    elif field == "duplicate":
        trials[1] = first
    elif field == "wrong_transport":
        first["subject"]["transport"] = "plaintext"
    elif field == "changed_identity":
        first["subject"]["assignedId"] = controls["observer"]["assignedId"]
    elif field == "other_tag":
        first["subject"]["login"] = first["subject"]["login"][:-2] + "01"
    elif field == "wrong_production":
        first["subject"]["matchesProduction"] = True
    elif field == "wrong_control":
        controls["callback"]["matchesProduction"] = False
    elif field == "unmasked_not_production":
        trials[1]["subject"]["matchesProduction"] = False
    elif field == "source_options":
        reply = first["incoming"]["reply"]
        first["incoming"]["reply"] = reply[:46] + "83" + reply[48:]
    elif field == "missing_hash_bit":
        first["incoming"]["reply"] = first["incoming"]["reply"][:46] + "01"
    elif field == "wrong_file":
        first["incoming"]["reply"] = trials[1]["incoming"]["reply"]
    elif field == "short_callback":
        first["callback"]["reply"] = first["callback"]["reply"][:12]
    elif field == "callback_hash":
        first["callback"]["reply"] = first["callback"]["reply"][:-2] + "ab"
    elif field == "wrong_low_id":
        first["callback"]["lowId"] = 73
    elif field == "wrong_hello":
        first["incoming"]["peer"]["hello"] = first["callback"]["peer"]["hello"]
    elif field == "wrong_endpoint":
        first["outgoing"]["peer"]["answer"] = first["outgoing"]["peer"]["answer"][:-2] + "aa"
    elif field == "required_downgrade":
        trials[6]["incoming"]["peer"] = first["incoming"]["peer"]
    elif field == "false_suppression":
        trials[6]["incoming"]["peer"]["hello"] = "10"
    elif field == "swapped_directions":
        first["outgoing"], first["incoming"] = first["incoming"], first["outgoing"]
    with pytest.raises(wire.Ed2kWireError):
        fixture.verify_login_preferences(network, controls, trials)
