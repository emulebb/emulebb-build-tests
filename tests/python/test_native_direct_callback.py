"""Require distinct causal evidence for direct callback policy, UDP delivery and the returning peer."""

from __future__ import annotations

from copy import deepcopy

import pytest

from emule_test_harness import native_direct_callback as callback
from emule_test_harness.native_kad_interop import NativeKadPeer

pytestmark = pytest.mark.unit

PEER = NativeKadPeer("198.51.100.7", 4651, 4664, b"K" * 16, bytes(range(16)))
EXPECTED = callback.direct_callback_probe.encode_direct_callback_request(
    tcp_port=4662, user_hash=b"A" * 16, connect_options=3,
)


@pytest.mark.parametrize("after", ["same", "different", "absent"])
def test_detached_queue_uses_normalized_reask_identity(tmp_path, monkeypatch, after):
    from types import SimpleNamespace
    from unittest.mock import MagicMock

    import psutil
    from emule_test_harness import converged_live_wire, ed2k_file_observer, script_modules

    # Keep the real reask adapter between the Rust page and the promotion proof.
    file_hash = "34" * 16
    payload = bytes(range(256))
    page = {"data": [{
        "id": "original", "uploadState": "queued", "connected": False,
        "requestedFileHash": file_hash, "address": PEER.bind_ip, "port": PEER.tcp_port,
    }], "meta": {"nextCursor": None, "hasMore": False}}

    def withdraw():
        if after == "different":
            page["data"][0]["id"] = "new"
        elif after == "absent":
            page["data"].clear()

    monkeypatch.setattr(callback.rest, "request_json", lambda *_: page)
    monkeypatch.setattr(callback.rest, "publish_shared_tree", lambda *a, **k: {
        "sharedFiles": {"matched": {"ed2kLink": file_hash}},
    })
    monkeypatch.setattr(callback, "start_waiter", lambda **kwargs: 0x19)
    monkeypatch.setattr(callback, "queued_exchange", lambda *a, **k: {"transportPeer": PEER.tcp, "rank": 1})
    monkeypatch.setattr(converged_live_wire, "load_current_diag_records", lambda *a, **k: [])
    monkeypatch.setattr(psutil, "Process", lambda pid: SimpleNamespace(net_connections=lambda **_: []))
    observer = MagicMock()
    holder = observer.return_value.__enter__.return_value
    holder.request_range.side_effect = lambda digest, start, end: payload[start:end]
    monkeypatch.setattr(ed2k_file_observer, "Ed2kFilePeerObserver", observer)
    inputs = dict(
        dtt=script_modules, base="fixture", args=SimpleNamespace(api_key="test", swarm_ready_timeout_seconds=5),
        waiter=None, peer=PEER, bind="192.0.2.20", tcp=3870, user_hash=b"B" * 16, enabled=True, crypt=1,
        directory=tmp_path, process=SimpleNamespace(pid=123), diagnostic=tmp_path, file_hash=file_hash,
        payload=payload, retire_server=withdraw,
    )
    if after != "same":
        with pytest.raises(ValueError, match="displaced"):
            callback.queue_until_detached(**inputs)
        return
    evidence, row, read = callback.queue_until_detached(**inputs)
    assert row == read() and row["clientId"] == evidence["id"] == "original"
    assert evidence["detached"] and evidence["addressLostWhileDetached"] and evidence["rank"] == 1



def test_independent_capture_requires_both_controls_and_one_source_port():
    controls = "192.0.2.1"
    start = f"{controls}\t12\t{b'callback-start'.hex()}\n"
    end = f"{controls}\t12\t{b'callback-end'.hex()}\n"
    packet = f"{PEER.bind_ip}\t1025\t{EXPECTED.hex()}\n"
    kwargs = dict(peer=PEER.bind_ip, control=controls, source_port=1025)
    assert callback.capture_frames(start + packet + end, **kwargs) == [EXPECTED]
    assert callback.capture_frames(start + end, **kwargs) == []
    for invalid in (
        "", start, end, packet, start + packet, start + end + packet, packet + start + end,
        start + start + end, start + packet.replace("1025", "1026") + end,
    ):
        with pytest.raises(ValueError):
            callback.capture_frames(invalid, **kwargs)


def test_self_dial_capture_rejects_a_syn_even_without_a_tcp_handshake(monkeypatch, tmp_path):
    sender, control = "198.51.100.5", "192.0.2.1"
    rows = [f"{control}\t12\t{b'callback-start'.hex()}", f"{PEER.bind_ip}\t1025\t{EXPECTED.hex()}",
            f"{control}\t12\t{b'callback-end'.hex()}"]

    def observe(owned, directory, source, witness, selection, fields):
        assert source == sender and witness == control
        assert f"udp and src host {sender} and dst host {PEER.bind_ip} and dst port {PEER.udp_port}" in selection
        assert f"tcp and src host {sender} and dst host {sender} and dst port 4662" in selection
        assert "tcp[tcpflags] & tcp-syn" in selection and fields[0] == "ip.dst"
        return lambda: "\n".join(rows)

    monkeypatch.setattr(callback, "observe_lan_frames", observe)
    finish = callback.start_capture(None, tmp_path, sender, PEER.bind_ip, control, PEER.udp_port, self_tcp_port=4662)
    assert finish(1025) == [EXPECTED]
    rows.insert(2, f"{sender}\t\t")
    with pytest.raises(ValueError, match="TCP self-dial"):
        finish(1025)


def test_source_index_bootstrap_uses_the_advertised_file_range():
    from urllib.request import ProxyHandler, build_opener

    servers = []
    contact = callback.kad_nodes.BootstrapContact
    index = callback.SourceIndex(
        "127.0.0.1", {"127.0.0.1"}, nodes_ids=lambda: [p.node_id for p in servers],
        nodes_contacts=lambda: [contact(p.bind_ip, p.udp_port, p.tcp_port) for p in servers],
    )
    servers.append(index)
    try:
        index.prepare(PEER, b"F" * 16, 123, 1)
        index.start()
        with build_opener(ProxyHandler({})).open(index.nodes_url, timeout=5) as response:
            assert response.read()[12:28] == index.node_id
    finally:
        index.close()


@pytest.mark.parametrize("advertised", [None, "198.51.100.22"])
def test_callback_requires_real_address_state(monkeypatch, advertised):
    evidence = {
        "stun": None, "ed2kServer": {"source": "ed2k_server", "publicIp": advertised} if advertised else None,
    }
    monkeypatch.setattr(callback.rest, "request_json", lambda *_: {"diagnostics": {"egress": evidence}})
    assert callback.address_evidence("", "", advertised) == advertised
    with pytest.raises(ValueError):
        callback.address_evidence("", "", None if advertised else "192.0.2.7")
    evidence["stun"] = {"source": "stun", "publicIp": "192.0.2.1"}
    with pytest.raises(ValueError):
        callback.address_evidence("", "", advertised)


def _pair() -> list[dict]:
    operation = "direct_callback_request"
    row = {
        "seq": 10, "family": "ed2k_client_udp", "event": "packet",
        "keys": {"peer": PEER.udp, "sendAttemptId": 12, "protocolMarker": 0xc5, "opcode": 0x95},
        "body": {
            "direction": "send", "outcome": "attempted", "opcodeName": "OP_DIRECTCALLBACKREQ",
            "role": operation, "phase": operation, "sendAttemptId": 12, "payloadHexTruncated": False,
            "payloadLen": 19, "payloadHex": EXPECTED[2:].hex(), "rawHex": EXPECTED.hex(), "rawLen": 21,
            "transportMode": "plaintext", "obfuscated": False,
        },
    }
    sent = deepcopy(row)
    sent.update(seq=11, event="send_outcome")
    sent["body"].update(deliveryKnown=True, outcome="send_succeeded")
    return [row, sent]


def test_match_exact_datagram_outcome_and_expected_options() -> None:
    args = dict(captured=[EXPECTED], endpoint=PEER.udp, expected=EXPECTED, mode="plaintext")
    assert callback.originated_udp(_pair(), **args)["sent"] == 11
    for change in [
        {"captured": []}, {"captured": [EXPECTED, EXPECTED]}, {"captured": [EXPECTED[:-1]]},
        {"endpoint": PEER.tcp}, {"expected": EXPECTED[:-1]}, {"mode": "obfuscated"}, {"mode": "refused"},
    ]:
        with pytest.raises(ValueError):
            callback.originated_udp(_pair(), **{**args, **change})
    for key, value in [("deliveryKnown", False), ("outcome", "send_failed"), ("sendAttemptId", 13)]:
        rows = _pair()
        rows[1]["body"][key] = value
        with pytest.raises(ValueError):
            callback.originated_udp(rows, **args)
    refused = {**args, "mode": "refused", "captured": []}
    assert callback.originated_udp([], **refused)["datagrams"] == 0
    with pytest.raises(ValueError):
        callback.originated_udp(_pair()[:1], **refused)
    with pytest.raises(ValueError):
        callback.originated_udp([], **{**refused, "captured": [EXPECTED]})


def test_source_selects_only_the_native_low_id_endpoint() -> None:
    from emule_test_harness import ed2k_wire

    entry = callback.type_six_source(b"X" * 16, 134, PEER, 7)
    assert entry[:16] == b"X" * 16
    assert entry[16:32] == callback.wire_id(PEER.user_hash, "user")
    values = ed2k_wire.decode_tag_sequence(entry[33:], entry[32])
    assert len(values) == 5
    assert {tag: value for tag, value, _ in values} == {
        0xff: 6, 0xfd: PEER.tcp_port, 0xfc: PEER.udp_port, 0xf3: 15, 2: 134,
    }


def test_callback_requires_new_hello_and_matching_file_request() -> None:
    def packet(seq, operation, data, send=False):
        return {
            "seq": seq, "family": "ed2k_tcp", "event": "packet", "keys": {"peer": PEER.tcp},
            "body": {"opcodeName": operation, "payloadHex": data.hex(), "flow": "listener",
                     "direction": "send" if send else "recv", "outcome": "send_succeeded" if send else "accepted",
                     "obfuscated": False},
        }

    hello = packet(20, "OP_HELLO", b"\x10" + PEER.user_hash)
    response = packet(21, "OP_HELLOANSWER", b"R" * 16, True)
    request = packet(22, "OP_REQUESTPARTS", b"F" * 16, True)
    args = dict(peer=PEER, after=10, file_hash=b"F" * 16)
    assert callback.connected_back([hello, response, request], **args)["incomingHello"] == 20
    with pytest.raises(ValueError, match="transport violates"):
        callback.connected_back([hello, response, request], expected_obfuscation=True, **args)
    assert callback.connected_back(
        [hello, response, request], expected_obfuscation=False, **args,
    )["tcpObfuscated"] is False
    with pytest.raises(ValueError):
        callback.connected_back([hello, request], **args)
    inconsistent = dict(response, body={**response["body"], "obfuscated": True})
    with pytest.raises(ValueError):
        callback.connected_back([hello, inconsistent, request], **args)
    for change in [{"after": 20}, {"upload": True}, {"file_hash": b"N" * 16}]:
        with pytest.raises(ValueError):
            callback.connected_back([hello, response, request], **{**args, **change})
    grant = packet(23, "OP_ACCEPTUPLOADREQ", b"", True)
    parts = packet(24, "OP_REQUESTPARTS", b"F" * 16)
    assert callback.connected_back([hello, response, grant, parts], upload=True, **args)["promotedGrant"] == 23
    for extra in ([], [packet(22, "OP_STARTUPLOADREQ", b"F" * 16), grant]):
        with pytest.raises(ValueError):
            callback.connected_back([hello, response, *extra, parts], upload=True, **args)
    hello["body"]["payloadHex"] = "10" + "00" * 16
    with pytest.raises(ValueError):
        callback.connected_back([hello, response, request], **args)


def waiter_hello(*, client=7, crypt=1, direct=True, user=PEER.user_hash, udp=PEER.udp_port):
    wire = callback.wire
    bits = (int(direct) << 12) | (crypt << 7) | 9
    return wire.peer_hello_payload(
        user, client, PEER.tcp_port,
        ((wire.CT_EMULE_MISCOPTIONS2, bits), (wire.CT_EMULE_UDPPORTS, (1234 << 16) | udp)),
    )


@pytest.mark.parametrize("change", [
    {"client": 0}, {"client": 0x02030405}, {"crypt": 7}, {"direct": False},
    {"user": b"X" * 16}, {"udp": 1234},
])
def test_queued_callback_requires_a_real_low_id_and_direct_udp_advertisement(change):
    with pytest.raises(ValueError):
        callback.check_waiter_hello(waiter_hello(**change), PEER, 1)


def test_queue_rank_matches_the_incoming_file_request_before_detaching():
    def sent(seq, opcode, payload):
        return {
            "seq": seq, "event": "packet", "family": "ed2k_tcp", "keys": {"peer": PEER.tcp},
            "body": {
                "flow": "listener", "direction": "send" if seq in (2, 4) else "recv",
                "outcome": "send_succeeded" if seq in (2, 4) else "accepted",
                "opcodeName": opcode, "payloadHex": payload.hex(),
            },
        }

    hello = sent(1, "OP_HELLO", waiter_hello())
    source = b"R" * 16 + b"\xc6\x33\x64\x0d\x36\x12"
    answer = sent(2, "OP_HELLOANSWER", source + bytes(10))
    request = sent(3, "OP_STARTUPLOADREQ", b"F" * 16)
    rank = sent(4, "OP_QUEUERANKING", b"\1" + bytes(11))

    def exchange(rows, digest=b"F" * 16):
        return callback.queued_exchange(rows, PEER, 1, digest, expected_source=source)

    rows = [hello, answer, request, rank]
    result = exchange(rows)
    assert result["advertised"]["clientUdp"] == PEER.udp_port
    assert result["highIdAnswer"] == 2
    assert result["rankSequence"] == 4
    with pytest.raises(ValueError):
        exchange(rows, b"X" * 16)
    with pytest.raises(ValueError):
        exchange([hello, answer, rank])
    with pytest.raises(ValueError):
        exchange([hello, request, rank])
    low = sent(2, "OP_HELLOANSWER", source[:16] + b"\1\0\0\0" + source[20:])
    with pytest.raises(ValueError, match="HighID"):
        exchange([hello, low, request, rank])
    assert not exchange([hello, answer, request])
    rank["keys"]["peer"] = PEER.udp
    assert not exchange(rows)
