"""Bounded plaintext Kad publication traffic for an IPv4 loopback campaign."""

from __future__ import annotations

import argparse
import ipaddress
import json
import socket
import struct
import time
from collections.abc import Iterable
from dataclasses import dataclass
from enum import Enum
from itertools import islice

from . import ed2k_wire
from .buddy_callback_probe import _kad_uint128_wire_bytes, _port
from .local_kad_peer import KAD_HEADER


MAX_PUBLICATIONS = 4096
MAX_RUN_SECONDS = 300.0
MAX_ACK_SECONDS = 5.0
PUBLISH_RESPONSE = bytes([KAD_HEADER, 0x4B])
MAX_UDP_DATAGRAM_BYTES = 65535


class KadPublishFamily(Enum):
    KEYWORD = 0x43
    SOURCE = 0x44
    NOTE = 0x45


@dataclass(frozen=True)
class KadPublication:
    """One synthetic entry with a canonical 16-byte target and entry identity.

    The identity is the file hash for keywords and publisher ID for sources
    and notes. Source TCP port 4662 and the observed UDP port describe the
    synthetic source. Each family uses fixed, small fixture tags.
    """

    family: KadPublishFamily
    target: bytes
    identity: bytes


@dataclass(frozen=True)
class KadPublishMeasurements:
    family: KadPublishFamily
    planned: int
    attempted: int
    ack_latency_ms: tuple[float, ...]

    @property
    def acked(self) -> int:
        return len(self.ack_latency_ms)


def _kad_tag(tag_type: int, name: int, value: bytes) -> bytes:
    # Kad uses a length-prefixed one-byte name, as in the LocalKadPeer codec.
    return struct.pack("<BHB", tag_type, 1, name) + value


def _kad_text(name: int, value: bytes) -> bytes:
    return _kad_tag(ed2k_wire.TAGTYPE_STRING, name, struct.pack("<H", len(value)) + value)


_NAME_TAG = _kad_text(ed2k_wire.FT_FILENAME, b"Kad cache fixture.bin")
_SIZE_TAG = _kad_tag(ed2k_wire.TAGTYPE_UINT32, ed2k_wire.FT_FILESIZE, struct.pack("<I", 4096))
_FAMILY_TAGS = {
    KadPublishFamily.KEYWORD: (_NAME_TAG, _SIZE_TAG),
    KadPublishFamily.SOURCE: (
        _SIZE_TAG,
        _kad_tag(ed2k_wire.TAGTYPE_UINT8, 0xFF, b"\x01"),  # direct source type
        _kad_tag(ed2k_wire.TAGTYPE_UINT16, 0xFD, struct.pack("<H", 4662)),
    ),
    KadPublishFamily.NOTE: (
        _NAME_TAG,
        _SIZE_TAG,
        _kad_text(ed2k_wire.ST_DESCRIPTION, b"Kad cache fixture note"),
    ),
}


def _encode_publication(publication: KadPublication, target: bytes) -> bytes:
    identity = _kad_uint128_wire_bytes(publication.identity, "identity")
    tags = _FAMILY_TAGS[publication.family]
    header = bytes([KAD_HEADER, publication.family.value]) + target
    if publication.family is KadPublishFamily.KEYWORD:
        header += b"\x01\x00"  # One keyword result entry.
    return header + identity + bytes([len(tags)]) + b"".join(tags)


def _await_ack(
    udp: socket.socket, endpoint: tuple[str, int], target: bytes, deadline: float
) -> float | None:
    prefix = PUBLISH_RESPONSE + target
    while (remaining := deadline - time.monotonic()) > 0:
        udp.settimeout(remaining)
        try:
            packet, sender = udp.recvfrom(MAX_UDP_DATAGRAM_BYTES)
        except TimeoutError:
            return None
        except ConnectionResetError:
            # Windows can report an unanswered datagram as an ICMP port error.
            continue
        observed_at = time.monotonic()
        if observed_at > deadline:
            return None
        if sender == endpoint and len(packet) in (19, 20) and packet.startswith(prefix):
            return observed_at
    return None


def run_loopback_kad_publications(
    endpoint: tuple[str, int],
    publications: Iterable[KadPublication],
    *,
    ack_timeout_seconds: float = 0.5,
    run_timeout_seconds: float = 30.0,
) -> tuple[KadPublishMeasurements, ...]:
    """Send one request at a time to an already ready loopback Kad receiver.

    All targets must be distinct within a run since the response carries the
    target alone. Measurements cover sent datagrams and matching protocol
    responses. The receiver's persistence telemetry measures database work.
    """
    address, port = endpoint
    if not isinstance(address, str) or not ipaddress.IPv4Address(address).is_loopback:
        raise ValueError("Kad publication endpoint must be a literal IPv4 loopback address")
    endpoint = (address, _port(port, "endpoint port"))
    if not 0 < ack_timeout_seconds <= MAX_ACK_SECONDS:
        raise ValueError(f"ACK timeout must be positive and at most {MAX_ACK_SECONDS:g}s")
    if not 0 < run_timeout_seconds <= MAX_RUN_SECONDS:
        raise ValueError(f"run timeout must be positive and at most {MAX_RUN_SECONDS:g}s")

    planned = dict.fromkeys(KadPublishFamily, 0)
    attempted = dict.fromkeys(KadPublishFamily, 0)
    ack_latency_ms: dict[KadPublishFamily, list[float]] = {family: [] for family in KadPublishFamily}
    datagrams = []
    targets: set[bytes] = set()
    for index, publication in enumerate(islice(publications, MAX_PUBLICATIONS + 1)):
        if index == MAX_PUBLICATIONS:
            raise ValueError(f"at most {MAX_PUBLICATIONS} Kad publications are permitted")
        if not isinstance(publication.family, KadPublishFamily):
            raise ValueError("unknown Kad publication family")
        if type(publication.target) is not bytes or type(publication.identity) is not bytes:
            raise ValueError("publication target and identity must be bytes")
        target = _kad_uint128_wire_bytes(publication.target, "target")
        if target in targets:
            raise ValueError("Kad publication targets must be distinct within a run")
        targets.add(target)
        datagrams.append((publication.family, target, _encode_publication(publication, target)))
        planned[publication.family] += 1

    if datagrams:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
            udp.bind(("127.0.0.1", 0))
            run_deadline = time.monotonic() + run_timeout_seconds
            for family, target, packet in datagrams:
                started_at = time.monotonic()
                deadline = min(run_deadline, started_at + ack_timeout_seconds)
                if deadline <= started_at:
                    break
                udp.settimeout(deadline - started_at)
                udp.sendto(packet, endpoint)
                attempted[family] += 1
                ack_at = _await_ack(udp, endpoint, target, deadline)
                if ack_at is not None:
                    ack_latency_ms[family].append((ack_at - started_at) * 1000)

    return tuple(
        KadPublishMeasurements(family, planned[family], attempted[family], tuple(ack_latency_ms[family]))
        for family in KadPublishFamily
    )


def _pilot_publications(count_per_family: int) -> Iterable[KadPublication]:
    identity = b"kad-pilot-sender"
    for index in range(count_per_family):
        for family in KadPublishFamily:
            target = b"kad-pilot-v1" + struct.pack("<BHB", family.value, index, 0)
            yield KadPublication(family, target, identity)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Measure plaintext Kad publication ACKs from an already running loopback receiver."
    )
    parser.add_argument("--address", default="127.0.0.1", help="Literal IPv4 loopback address")
    parser.add_argument("--port", type=int, required=True, help="Receiver's Kad UDP port")
    max_per_family = MAX_PUBLICATIONS // len(KadPublishFamily)
    parser.add_argument(
        "--count-per-family", type=int, default=1, help=f"Requests per family (1 to {max_per_family})"
    )
    parser.add_argument("--min-acks-per-family", type=int, default=1, help="Minimum matched ACKs per family")
    parser.add_argument("--ack-timeout-seconds", type=float, default=0.5)
    parser.add_argument("--run-timeout-seconds", type=float, default=30.0)
    args = parser.parse_args(argv)
    if not 1 <= args.count_per_family <= max_per_family:
        parser.error(f"--count-per-family must be between 1 and {max_per_family}")
    if not 1 <= args.min_acks_per_family <= args.count_per_family:
        parser.error("--min-acks-per-family must be between 1 and --count-per-family")

    endpoint = (args.address, args.port)
    try:
        measurements = run_loopback_kad_publications(
            endpoint,
            _pilot_publications(args.count_per_family),
            ack_timeout_seconds=args.ack_timeout_seconds,
            run_timeout_seconds=args.run_timeout_seconds,
        )
    except ValueError as error:
        parser.error(str(error))

    passed = all(row.acked >= args.min_acks_per_family for row in measurements)
    print(
        json.dumps(
            {
                "status": "passed" if passed else "insufficientAcks",
                "endpoint": {"address": args.address, "port": args.port},
                "minimumAcksPerFamily": args.min_acks_per_family,
                "families": {
                    row.family.name.lower(): {
                        "planned": row.planned,
                        "attempted": row.attempted,
                        "acked": row.acked,
                        "ackLatencyMs": row.ack_latency_ms,
                    }
                    for row in measurements
                },
            },
            indent=2,
        )
    )
    return 0 if passed else 1
