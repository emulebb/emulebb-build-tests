"""Synthetic capture bounds for the native cross-client promotion check."""

import pytest

from emule_test_harness import ed2k_wire as wire
from emule_test_harness import native_queued_grant as grant


FILE = bytes(range(16))
PEER = bytes(range(16, 32))
PORTS = {"client1_tcp": 1111, "client2_tcp": 2222, "client1_udp": 1112, "client2_udp": 2223}


def scenario(*, repeat=False, malformed=False, port=2222, grant_payload=b"", ack_rank=1, duplicate=False):
    rows = []

    def tcp(stream, src, dst, bits="0x018", seq=1, data=b""):
        rows.append(f"{len(rows) + 1}\t{stream}\t{src}\t{dst}\t{bits}\t{seq}\t{data.hex()}\t\t\t")

    def udp(src, dst, data):
        rows.append(f"{len(rows) + 1}\t\t\t\t\t\t\t{src}\t{dst}\t{data.hex()}")

    header = PEER + b"\xc6\x33\x64\x44" + (2222).to_bytes(2, "little") + bytes(10)
    welcome = wire.encode_frame(0x4C, header)
    tcp(0, 4567, 2222, "0x002", 0)
    tcp(0, 2222, 4567, data=welcome)
    tcp(0, 4567, 2222, data=wire.encode_frame(0x54, FILE))
    rank = b"\xc5" + wire.encode_frame(0x60, b"\x01" + bytes(11))[1:]
    tcp(0, 2222, 4567, seq=len(welcome) + 1, data=rank)
    tcp(0, 4567, 2222, bits="0x011")
    udp(1112, 2223, b"\xc5\x90" + FILE + bytes(4))
    udp(2223, 1112, b"\xc5\x91\x00\x00" + ack_rank.to_bytes(2, "little"))
    tcp(1, 4568, 1111, "0x002", 0)
    intro = wire.encode_frame(1, b"\x10" + header[:20] + port.to_bytes(2, "little") + bytes(10))
    tcp(1, 4568, 1111, data=intro[:8])
    tcp(1, 4568, 1111, seq=10 if malformed else 9, data=intro[8:] + wire.encode_frame(0x55, grant_payload))
    start = wire.encode_frame(0x54, FILE) if repeat else b""
    tcp(1, 1111, 4568, data=start + wire.encode_frame(0x47, FILE + bytes(24)))
    if duplicate:
        tcp(2, 4569, 2222, "0x002", 0)
    return rows


def receipt(rows):
    return grant.check_wire(rows, ports=PORTS, file_hash=FILE.hex(), user_hash=PEER.hex(), ack_rank=1)


def test_grant_after_ack_includes_paired_exact_streams_and_split_greeting():
    proof = receipt(scenario())
    assert proof["initialRank"] == proof["queueRank"] == 1
    assert proof["detached"] < proof["ping"] < proof["ack"] < proof["nativeSyn"]
    assert proof["hello"] == proof["grant"] < proof["parts"]


@pytest.mark.parametrize("changes", [
    {"repeat": True}, {"grant_payload": b"\0"}, {"port": 4567},
    {"duplicate": True}, {"ack_rank": 2}, {"malformed": True},
])
def test_bad_native_grants_are_not_receipts(changes):
    with pytest.raises(RuntimeError):
        receipt(scenario(**changes))


@pytest.mark.parametrize("missing", [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10])
def test_every_transition_is_required(missing):
    rows = scenario()
    del rows[missing]
    with pytest.raises((RuntimeError, ValueError, wire.Ed2kWireError)):
        receipt(rows)


def test_queue_holders_each_serve_a_prefix_before_the_bulk_requests(tmp_path, monkeypatch):
    from unittest.mock import MagicMock

    fixture = tmp_path / "file.bin"
    fixture.write_bytes(b"x" * 262144)
    calls = []
    observers = [MagicMock(), MagicMock()]
    for index, observer in enumerate(observers):
        observer.__enter__.return_value = observer
        observer.request_range.side_effect = lambda *args, i=index: calls.append(("prefix", i)) or b"x" * 1024
        observer.send_range_request.side_effect = lambda *args, i=index: calls.append(("bulk", i))
    iterator = iter(observers)
    monkeypatch.setattr(grant, "Ed2kFilePeerObserver", lambda *args, **kwargs: next(iterator))
    monkeypatch.setattr(grant.time, "sleep", lambda _: None)
    reask = MagicMock()
    monkeypatch.setattr(grant, "load_script_module", lambda *args: reask)
    reask.wait_for_udp_reask_registration.return_value = {"sourceUserHash": PEER.hex()}
    reask.trigger_queued_source_reask.return_value = {"response": {"status": 200}}
    reask.wait_for_udp_reask_applied.return_value = ({"seq": 7, "body": {
        "queueRank": 1, "queueRankApplied": True, "remoteQueueFullAfter": False,
        "sourceUdpEndpoint": "192.0.2.1:2223",
    }}, [])
    result = {}
    grant.queue_and_reask(
        result, holder_ips=["192.0.2.2", "192.0.2.3"], host="192.0.2.1", ports=PORTS, file_hash=FILE.hex(),
        fixture=fixture, add=lambda: calls.append(("add", None)), log_dir=tmp_path, process=None,
        base_url="http://127.0.0.1", api_key="local",
    )
    assert calls == [("prefix", 0), ("prefix", 1), ("bulk", 0), ("bulk", 1), ("add", None)]
    assert all(h["verifiedBytes"] == 1024 for h in result["holders"])
    assert reask.wait_for_udp_reask_registration.call_args.kwargs["timeout"] > 75
    assert reask.trigger_queued_source_reask.call_count == 1
    for observer in observers:
        observer.__exit__.assert_called_once()
