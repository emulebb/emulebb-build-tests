from __future__ import annotations

import json
import socket
from collections import deque
from itertools import repeat
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from emule_test_harness import ed2k_wire, inbound_kad_publish
from emule_test_harness.inbound_kad_publish import (
    KadPublication,
    KadPublishFamily,
    run_loopback_kad_publications,
)
from emule_test_harness.local_kad_peer import LocalKadPeer


pytestmark = pytest.mark.unit
ENDPOINT = ("127.0.0.1", 10000)
TARGET = bytes(range(16))
WIRE_TARGET = bytes.fromhex("03020100070605040b0a09080f0e0d0c")
IDENTITY = bytes(range(16, 32))
WIRE_IDENTITY = bytes.fromhex("13121110171615141b1a19181f1e1d1c")


class PublicationSocket:
    def __init__(self) -> None:
        self.now = 100.0
        self.timeout = 0.0
        self.sent: list[bytes] = []
        self.responses: deque[tuple[bytes, tuple[str, int]]] = deque()

    def __enter__(self) -> PublicationSocket:
        return self

    def __exit__(self, *exc_info: object) -> None:
        pass

    def bind(self, endpoint: tuple[str, int]) -> None:
        assert endpoint == ("127.0.0.1", 0)

    def settimeout(self, seconds: float) -> None:
        self.timeout = seconds

    def sendto(self, packet: bytes, endpoint: tuple[str, int]) -> None:
        assert endpoint == ENDPOINT
        self.sent.append(packet)

    def recvfrom(self, size: int) -> tuple[bytes, tuple[str, int]]:
        assert size == 65535
        if not self.responses or self.timeout < 0.01:
            self.now += self.timeout
            raise TimeoutError
        self.now += 0.01
        return self.responses.popleft()


def use_fixture_socket(monkeypatch: pytest.MonkeyPatch, udp: PublicationSocket) -> None:
    factory = Mock(return_value=udp)
    monkeypatch.setattr(
        inbound_kad_publish,
        "socket",
        SimpleNamespace(socket=factory, AF_INET=socket.AF_INET, SOCK_DGRAM=socket.SOCK_DGRAM),
    )
    monkeypatch.setattr(inbound_kad_publish, "time", SimpleNamespace(monotonic=lambda: udp.now))


@pytest.mark.parametrize(
    ("expected", "encoded"),
    [
        (
            1,
            "e44322222222222222222222222222222222010007070707070707070707070707070707"
            "040201000111005562756e74752053616d706c652e69736f080100020010090100150102"
            "010003030050726f",
        ),
        (
            2,
            "e44322222222222222222222222222222222010007070707070707070707070707070707"
            "040201000111005562756e74752053616d706c652e69736f080100020010090100150202"
            "010003030050726f",
        ),
        (
            4,
            "e44322222222222222222222222222222222010007070707070707070707070707070707"
            "040201000111005562756e74752053616d706c652e69736f080100020010090100150402"
            "010003030050726f",
        ),
        (
            65500,
            "e44322222222222222222222222222222222010007070707070707070707070707070707"
            "040201000111005562756e74752053616d706c652e69736f08010002001008010015dcff"
            "02010003030050726f",
        ),
    ],
)
def test_read_kad_keyword_complete_sources(expected: int, encoded: str) -> None:
    """Read the actual single-result Rust keyword packets with the independent tag codec."""
    packet = bytes.fromhex(encoded)
    assert packet[:2] == b"\xe4\x43"
    assert packet[2:18] == bytes([0x22]) * 16
    assert int.from_bytes(packet[18:20], "little") == 1
    assert packet[20:36] == bytes([7]) * 16
    tags = ed2k_wire.decode_tag_sequence(packet[37:], packet[36])
    assert all(raw[0] & 0x80 == 0 for _name, _value, raw in tags)
    assert [count for name, count, _raw in tags if name == ed2k_wire.FT_SOURCES] == [expected]
    values = {name: value for name, value, _raw in tags}
    assert values[ed2k_wire.FT_FILENAME] == "Ubuntu Sample.iso"
    assert values[ed2k_wire.FT_FILESIZE] == 4096


def test_publish_layouts_and_ack_correlation(monkeypatch: pytest.MonkeyPatch) -> None:
    udp = PublicationSocket()
    use_fixture_socket(monkeypatch, udp)
    ack = b"\xe4\x4b" + WIRE_TARGET + b"\x01"
    udp.responses.extend(
        [
            (ack, ("127.0.0.1", 10001)),
            (ack, ("127.0.0.2", 10000)),
            (b"\x00" + ack[1:], ENDPOINT),
            (ack[:1] + b"\x4c" + ack[2:], ENDPOINT),
            (ack[:2] + IDENTITY + ack[18:], ENDPOINT),
            (ack[:-1], ENDPOINT),
            (ack + b"\x00\x00", ENDPOINT),
            (ack, ENDPOINT),
        ]
    )
    target2 = b"\x22" * 16
    target3 = b"\x33" * 16
    udp.responses.append((b"\xe4\x4b" + target2 + b"\x02\x01", ENDPOINT))
    reports = run_loopback_kad_publications(
        ENDPOINT,
        [
            KadPublication(KadPublishFamily.KEYWORD, TARGET, IDENTITY),
            KadPublication(KadPublishFamily.SOURCE, target2, IDENTITY),
            KadPublication(KadPublishFamily.NOTE, target3, IDENTITY),
        ],
    )
    assert [(row.family, row.planned, row.attempted, row.acked) for row in reports] == [
        (KadPublishFamily.KEYWORD, 1, 1, 1),
        (KadPublishFamily.SOURCE, 1, 1, 1),
        (KadPublishFamily.NOTE, 1, 1, 0),
    ]
    assert reports[0].ack_latency_ms == pytest.approx((80.0,))
    assert reports[1].ack_latency_ms == pytest.approx((10.0,))

    key, source, note = udp.sent
    assert key[:37] == b"\xe4\x43" + WIRE_TARGET + b"\x01\x00" + WIRE_IDENTITY + b"\x02"
    assert source[:35] == b"\xe4\x44" + target2 + WIRE_IDENTITY + b"\x03"
    assert note[:35] == b"\xe4\x45" + target3 + WIRE_IDENTITY + b"\x03"
    assert [(name, value) for name, value, _ in ed2k_wire.decode_tag_sequence(key[37:], 2)] == [
        (0x01, "Kad cache fixture.bin"), (0x02, 4096),
    ]
    assert [(name, value) for name, value, _ in ed2k_wire.decode_tag_sequence(source[35:], 3)] == [
        (0x02, 4096), (0xFF, 1), (0xFD, 4662),
    ]
    assert [(name, value) for name, value, _ in ed2k_wire.decode_tag_sequence(note[35:], 3)] == [
        (0x01, "Kad cache fixture.bin"), (0x02, 4096), (0x0B, "Kad cache fixture note"),
    ]


def test_unmatched_packets_do_not_extend_run_deadline(monkeypatch: pytest.MonkeyPatch) -> None:
    udp = PublicationSocket()
    use_fixture_socket(monkeypatch, udp)
    udp.responses.extend(repeat((b"\xe4\x4b" + IDENTITY + b"\x00", ENDPOINT), 100))
    reports = run_loopback_kad_publications(
        ENDPOINT,
        [
            KadPublication(KadPublishFamily.KEYWORD, TARGET, IDENTITY),
            KadPublication(KadPublishFamily.SOURCE, b"\x22" * 16, IDENTITY),
        ],
        run_timeout_seconds=0.1,
    )
    assert [(row.planned, row.attempted, row.acked) for row in reports] == [
        (1, 1, 0), (1, 0, 0), (0, 0, 0),
    ]
    assert udp.now == pytest.approx(100.1)
    assert udp.responses


@pytest.mark.parametrize("endpoint", [("8.8.8.8", 4665), ("localhost", 4665), ("::1", 4665), ("127.0.0.1", 0)])
def test_endpoint_is_validated_before_opening_socket(
    monkeypatch: pytest.MonkeyPatch, endpoint: tuple[str, int]
) -> None:
    factory = Mock()
    monkeypatch.setattr(inbound_kad_publish, "socket", SimpleNamespace(socket=factory))
    with pytest.raises(ValueError):
        run_loopback_kad_publications(endpoint, [KadPublication(KadPublishFamily.NOTE, TARGET, IDENTITY)])
    factory.assert_not_called()


def test_duplicate_targets_and_oversized_input_are_rejected_before_sending(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    factory = Mock()
    monkeypatch.setattr(inbound_kad_publish, "socket", SimpleNamespace(socket=factory))
    publication = KadPublication(KadPublishFamily.NOTE, TARGET, IDENTITY)
    with pytest.raises(ValueError, match="distinct"):
        run_loopback_kad_publications(ENDPOINT, [publication, publication])
    monkeypatch.setattr(inbound_kad_publish, "MAX_PUBLICATIONS", 2)
    with pytest.raises(ValueError, match="at most 2"):
        run_loopback_kad_publications(
            ENDPOINT,
            (KadPublication(KadPublishFamily.NOTE, bytes([value]) * 16, IDENTITY) for value in range(256)),
        )
    factory.assert_not_called()


def test_source_matches_canonical_local_peer() -> None:
    peer = LocalKadPeer("127.0.0.1", {"127.0.0.1"})
    peer.start()
    try:
        _, source, _ = run_loopback_kad_publications(
            ("127.0.0.1", peer.udp_port),
            [KadPublication(KadPublishFamily.SOURCE, TARGET, IDENTITY)],
            ack_timeout_seconds=2.0,
        )
        assert source.attempted == source.acked == 1
    finally:
        peer.close()


@pytest.mark.parametrize(
    "argv, message",
    [
        ([], "--port"),
        (["--port", "0"], "endpoint port"),
        (["--port", "10000", "--address", "192.0.2.1"], "literal IPv4 loopback"),
        (["--port", "10000", "--count-per-family", "4096"], "--count-per-family"),
        (["--port", "10000", "--min-acks-per-family", "2"], "--min-acks-per-family"),
    ],
)
def test_pilot_rejects_invalid_arguments_before_opening_socket(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], argv: list[str], message: str
) -> None:
    factory = Mock()
    monkeypatch.setattr(inbound_kad_publish, "socket", SimpleNamespace(socket=factory))
    with pytest.raises(SystemExit) as exit_info:
        inbound_kad_publish.main(argv)
    assert exit_info.value.code == 2
    assert message in capsys.readouterr().err
    factory.assert_not_called()


@pytest.mark.parametrize("note_ack_count", [1, 2])
def test_pilot_reports_latency_and_requires_baseline_in_each_family(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], note_ack_count: int
) -> None:
    def run(endpoint, publications, **options):
        assert endpoint == ENDPOINT
        workload = list(publications)
        assert len({publication.target for publication in workload}) == len(workload) == 6
        assert workload == list(inbound_kad_publish._pilot_publications(2))
        assert options == {"ack_timeout_seconds": 0.5, "run_timeout_seconds": 30.0}
        return tuple(
            inbound_kad_publish.KadPublishMeasurements(
                family, 2, 2, (1.0,) * (note_ack_count if family is KadPublishFamily.NOTE else 2)
            )
            for family in KadPublishFamily
        )

    monkeypatch.setattr(inbound_kad_publish, "run_loopback_kad_publications", run)
    exit_code = inbound_kad_publish.main(
        ["--port", "10000", "--count-per-family", "2", "--min-acks-per-family", "2"]
    )
    report = json.loads(capsys.readouterr().out)
    assert exit_code == (0 if note_ack_count == 2 else 1)
    assert report["status"] == ("passed" if note_ack_count == 2 else "insufficientAcks")
    assert report["families"]["note"] == {
        "planned": 2,
        "attempted": 2,
        "acked": note_ack_count,
        "ackLatencyMs": [1.0] * note_ack_count,
    }
