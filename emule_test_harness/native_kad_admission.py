"""Bounded Kad admission observations for the owning local mixed-client runner."""

from __future__ import annotations

import argparse
import ipaddress
import json
import socket
from contextlib import ExitStack
import struct
import time

from .kad_fixture_envelope import decode_fixture_packet, encode_node_id_packet

BENCHMARK_NETWORK = ipaddress.IPv4Network("192.0.2.0/24")
BOOTSTRAP_REQUEST = b"\xe4\x01"
BOOTSTRAP_RESPONSE = b"\xe4\x09"
PING = b"\xe4\x60"
PONG = b"\xe4\x61"
FIXTURE_VERIFY_KEY = 0x605B47A1
PING_SAMPLE_SIZE = 12


def accept_plain_server_login(
    owned: ExitStack, listener: socket.socket, *, expect_probe: bool | None,
) -> tuple[socket.socket, bool]:
    """Refuse at most one preferred transport probe on this plaintext-only fixture.

    A fresh Rust server gets a preferred attempt even when it has only
    plaintext UDP metadata. The MFC reference has its own selection policy.
    Keep both connections on the same listener and leave the login untouched
    for the caller's full frame and identity checks.
    """
    expected_ip = listener.getsockname()[0]
    for attempt in range(2):
        stream, peer = listener.accept()
        owned.enter_context(stream)
        if peer[0] != expected_ip:
            raise RuntimeError("Fixture server received a login outside its selected binding")
        stream.settimeout(10)
        prefix = stream.recv(1, socket.MSG_PEEK)
        if prefix == b"\xe3":
            if not attempt and expect_probe is True:
                raise RuntimeError("Fresh Rust server skipped its preferred transport probe")
            return stream, bool(attempt)
        if not prefix or prefix == b"\xc5" or attempt or expect_probe is False:
            raise RuntimeError("Expected a plaintext login on the selected fixture transport")
        stream.close()
    raise AssertionError("Unreachable server transport state")


def _socket(source: str, port: int = 0) -> socket.socket:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.bind((source, port))
    except OSError:
        sock.close()
        raise
    return sock


def _receive(sock: socket.socket, prefix: bytes, timeout: float, *, keyed: bool = False) -> bytes | None:
    deadline = time.monotonic() + timeout
    while (remaining := deadline - time.monotonic()) > 0:
        sock.settimeout(remaining)
        try:
            wire = sock.recv(4096)
        except TimeoutError:
            return None
        if keyed:
            wire, _ = decode_fixture_packet(wire, bytes(16), FIXTURE_VERIFY_KEY)
        if wire.startswith(prefix):
            return wire
    return None


def _pong(sock: socket.socket, timeout: float, *, keyed: bool = False) -> bool:
    port = sock.getsockname()[1]
    return _receive(sock, PONG + struct.pack("<H", port), timeout, keyed=keyed) is not None


def _measure_ping(peer: socket.socket) -> int:
    """Time one connected, port-matched control exchange, including OS scheduling."""
    started = time.monotonic_ns()
    peer.send(PING)
    if not _pong(peer, 2):
        raise RuntimeError("The client did not return a matching Kad fixture PONG")
    return time.monotonic_ns() - started


def observe_endpoint_ping(source: str, address: str, port: int) -> int:
    """Require a PONG to the exact witness port from the selected listener."""
    with _socket(source) as peer:
        peer.connect((address, port))
        _measure_ping(peer)
        return peer.getsockname()[1]


def observe_loopback_ping(port: int) -> int:
    return observe_endpoint_ping("127.0.0.1", "127.0.0.1", port)


def observe_tracking(destination: tuple[str, int], tracked_source: str, control_source: str) -> dict:
    """Exercise admission from one alias and preserve a second alias as a control."""
    if tracked_source == control_source or any(
        ipaddress.IPv4Address(address) not in BENCHMARK_NETWORK
        for address in (tracked_source, control_source)
    ):
        raise ValueError("Kad tracker observations require distinct reserved fixture aliases")
    with _socket(tracked_source) as tracked, _socket(control_source) as control:
        for peer in (tracked, control):
            peer.connect(destination)
        before = _measure_ping(tracked)
        control_before = _measure_ping(control)
        for _ in range(PING_SAMPLE_SIZE):
            tracked.send(PING)
        replies = 0
        deadline = time.monotonic() + 1
        while (remaining := deadline - time.monotonic()) > 0 and _pong(tracked, remaining):
            replies += 1
        control_after = _measure_ping(control)
        if replies >= PING_SAMPLE_SIZE:
            raise RuntimeError("Kad tracking did not limit the fixture peer")
        # An unverified burst exhausts only its family budget on Rust.
        # Observe the same independent request on the comparison client.
        tracked.send(BOOTSTRAP_REQUEST)
        other = _receive(tracked, BOOTSTRAP_RESPONSE, 2)
    return {
        "trackedPings": PING_SAMPLE_SIZE, "trackedReplies": replies, "controlStillAccepted": True,
        "bootstrapAfterBurst": other is not None and len(other) >= 23,
        "pingRoundTripNs": {"tracked": before, "controlBefore": control_before, "controlAfter": control_after},
    }


def observe_port_admission(destination: tuple[str, int], source: str) -> dict:
    """Compare the ordinary port control with keyed and unkeyed port-53 admission."""
    if not all(ipaddress.IPv4Address(address).is_private for address in (destination[0], source)):
        raise ValueError("Kad port fixture must stay on the private WSL bridge")
    with _socket(source) as ordinary, _socket(source, 53) as reserved:
        ordinary.connect(destination)
        reserved.connect(destination)
        ordinary.send(BOOTSTRAP_REQUEST)
        bootstrap = _receive(ordinary, BOOTSTRAP_RESPONSE, 2)
        if bootstrap is None or len(bootstrap) < 23:
            raise RuntimeError("The client did not identify itself to the local Kad bootstrap fixture")
        node_id = bootstrap[2:18]
        ordinary.send(PING)
        if not _pong(ordinary, 2):
            raise RuntimeError("The ordinary source port control did not receive a Kad pong")

        reserved.send(PING)
        if _pong(reserved, 0.4):
            raise RuntimeError("The Kad client accepted a plaintext ping from the reserved port")
        reserved.send(encode_node_id_packet(PING, node_id, 91, sender_key=0))
        if _pong(reserved, 0.4):
            raise RuntimeError("The Kad client accepted a zero-key ping from the reserved port")
        reserved.send(encode_node_id_packet(PING, node_id, 92, sender_key=FIXTURE_VERIFY_KEY))
        if not _pong(reserved, 2, keyed=True):
            raise RuntimeError("The Kad client did not answer the keyed reserved-port control")
    return {"ordinaryAccepted": True, "plaintextRejected": True, "zeroKeyRejected": True, "keyedAccepted": True}


def main() -> None:
    """Run the source-port witness from the private WSL side of the fixture."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", required=True)
    parser.add_argument("--host", required=True)
    parser.add_argument("--port", type=int, required=True)
    args = parser.parse_args()
    print(json.dumps(observe_port_admission((args.host, args.port), args.source)))


if __name__ == "__main__":
    main()
