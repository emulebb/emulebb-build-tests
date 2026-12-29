"""Harness-owned eD2K file and source observations over the stock wire protocol."""

from __future__ import annotations

import time
import struct
from dataclasses import dataclass
from typing import Any, Callable

from . import ed2k_wire


OBSERVER_HASH = bytes.fromhex("5A6B7C8D9EAF0E81A2B3C4D5E6F7182F")
OBSERVER_NICK = "emulebb-harness-file-observer"
OBSERVER_PORT = 1


def wait_for(
    description: str,
    timeout_seconds: float,
    probe: Callable[[], Any | None],
) -> Any:
    """Polls one bounded local wire state transition."""

    deadline = time.monotonic() + timeout_seconds
    while True:
        value = probe()
        if value is not None:
            return value
        if time.monotonic() >= deadline:
            raise TimeoutError(f"Timed out waiting for {description}.")
        time.sleep(0.5)


def parse_file_hash(value: str) -> bytes:
    """Parses one exact 16-byte eD2K hash."""

    normalized = value.strip()
    if len(normalized) != 32:
        raise ValueError("file_hash must contain exactly 32 hexadecimal characters")
    try:
        return bytes.fromhex(normalized)
    except ValueError as exc:
        raise ValueError(
            "file_hash must contain exactly 32 hexadecimal characters"
        ) from exc


def exact_search_row(
    rows: list[dict[str, object]], file_hash: bytes
) -> dict[str, object] | None:
    """Returns the exact hash row from one server search page."""

    expected = file_hash.hex().upper()
    return next((row for row in rows if row.get("hash") == expected), None)


def find_source_reference(
    observation: dict[str, object],
    *,
    host: str,
    port: int,
) -> dict[str, object] | None:
    """Finds one direct endpoint or server-assigned LowID search reference."""

    endpoints = observation.get("endpoints")
    rows = endpoints if isinstance(endpoints, list) else []
    for endpoint in rows:
        if (
            isinstance(endpoint, dict)
            and endpoint.get("host") == host
            and int(endpoint.get("port") or 0) == port
        ):
            return {"kind": "direct-endpoint", **endpoint}

    search_source = observation.get("search_source")
    if isinstance(search_source, dict) and int(search_source.get("port") or 0) == port:
        return dict(search_source)
    return None


@dataclass(frozen=True)
class Ed2kFileObserver:
    """Observes indexed-file and source state without a server-private API."""

    host: str
    port: int
    request_timeout_seconds: float = 5.0

    def observe(self, file_hash: str, file_size: int) -> dict[str, object]:
        """Returns one causally complete search and source observation."""

        if file_size < 0 or file_size > 0xFFFF_FFFF_FFFF_FFFF:
            raise ValueError("file_size must fit in u64")
        hash_bytes = parse_file_hash(file_hash)
        client = ed2k_wire.Ed2kWireClient(
            self.host,
            self.port,
            self.request_timeout_seconds,
        )
        client.connect()
        try:
            login = client.login(
                user_hash=OBSERVER_HASH,
                tcp_port=OBSERVER_PORT,
                nickname=OBSERVER_NICK,
            )
            search_rows = client.search_hash(hash_bytes)
            search_row = exact_search_row(search_rows, hash_bytes)
            if search_row is not None and int(search_row.get("size") or 0) != file_size:
                raise ed2k_wire.Ed2kWireError(
                    "Exact-hash search returned an unexpected file size: "
                    f"expected={file_size} result={search_row!r}"
                )
            source_reply = client.get_sources(
                file_hash=hash_bytes,
                size=file_size,
                obfuscated=True,
            )
        finally:
            client.close()

        raw_sources = source_reply.get("sources")
        source_rows = raw_sources if isinstance(raw_sources, list) else []
        endpoints = [dict(row) for row in source_rows if isinstance(row, dict)]
        indexed = search_row is not None
        search_source = None
        if indexed:
            source_id = int(search_row.get("result_source_id") or 0)
            source_port = int(search_row.get("result_source_port") or 0)
            if source_id > 0 and source_port > 0:
                search_source = {
                    "kind": (
                        "low-id-search-reference"
                        if source_id < 0x0100_0000
                        else "high-id-search-reference"
                    ),
                    "id": source_id,
                    "port": source_port,
                }
        return {
            "hash": hash_bytes.hex().upper(),
            "requested_size": file_size,
            "indexed": indexed,
            "name": str(search_row.get("name") or "") if indexed else "",
            "size": int(search_row.get("size") or 0) if indexed else file_size,
            "sources": int(source_reply.get("source_count") or 0),
            "search_sources": int(search_row.get("sources") or 0) if indexed else 0,
            "complete_sources": (
                int(search_row.get("complete_sources") or 0) if indexed else 0
            ),
            "endpoints": endpoints,
            "search_source": search_source,
            "search_result": search_row,
            "source_reply": source_reply,
            "observer_login": login,
            "transcript": client.transcript,
        }

    def wait_for_file(
        self,
        file_hash: str,
        file_size: int,
        timeout_seconds: float,
    ) -> dict[str, Any]:
        """Waits until exact-hash search returns the expected file."""

        observations: list[dict[str, object]] = []

        def resolve() -> dict[str, object] | None:
            observation = self.observe(file_hash, file_size)
            observations.append(observation)
            if observation["indexed"] is not True:
                return None
            return {**observation, "observations": observations}

        return wait_for(
            "ED2K wire file publication",
            timeout_seconds,
            resolve,
        )

    def wait_for_source(
        self,
        file_hash: str,
        file_size: int,
        host: str,
        port: int,
        timeout_seconds: float,
        description: str = "ED2K wire source publication",
    ) -> dict[str, Any]:
        """Waits for one direct endpoint or server-assigned search reference."""

        observations: list[dict[str, object]] = []

        def resolve() -> dict[str, object] | None:
            observation = self.observe(file_hash, file_size)
            observations.append(observation)
            source = find_source_reference(observation, host=host, port=port)
            if source is None:
                return None
            return {**observation, "matched_source": source, "observations": observations}

        return wait_for(
            description,
            timeout_seconds,
            resolve,
        )

    def wait_for_source_absent(
        self,
        file_hash: str,
        file_size: int,
        host: str,
        port: int,
        timeout_seconds: float,
        description: str = "ED2K wire source withdrawal",
    ) -> dict[str, Any]:
        """Waits until wire search and source replies both drop one source."""

        observations: list[dict[str, object]] = []

        def resolve() -> dict[str, object] | None:
            observation = self.observe(file_hash, file_size)
            observations.append(observation)
            if find_source_reference(observation, host=host, port=port) is not None:
                return None
            return {
                "absent": True,
                "observation": observation,
                "observations": observations,
            }

        return wait_for(
            description,
            timeout_seconds,
            resolve,
        )


def observe_filename_before_status(
    peer: ed2k_wire.Ed2kWireClient, file_hash: bytes,
) -> tuple[ed2k_wire.Ed2kFrame | None, ed2k_wire.Ed2kFrame]:
    """Use an ordered file-status reply to observe a possibly silent filename request."""
    peer.send(0x58, file_hash)
    peer.send(0x4F, file_hash)
    first = peer.receive_until({0x48, 0x50, 0x59})
    filename = first if first.opcode != 0x50 else None
    status = first if filename is None else peer.receive_until({0x50})
    for frame in (first, status):
        if frame.marker != ed2k_wire.PROTO_EDONKEY or frame.payload[:16] != file_hash:
            raise ValueError("Peer metadata response has a different protocol or hash")
    return filename, status


class Ed2kFilePeerObserver:
    """Observe sharing on one persistent peer connection using the wire client."""

    def __init__(
        self, host: str, port: int, timeout_seconds: float = 5.0, *,
        source_host: str | None = None, user_hash: bytes = OBSERVER_HASH, tcp_port: int = OBSERVER_PORT,
    ):
        from ipaddress import IPv4Address

        self.client = ed2k_wire.Ed2kWireClient(
            host, port, timeout_seconds, peer_protocol=True,
            source_address=(source_host, 0) if source_host else None,
        )
        self.user_hash = user_hash
        self.tcp_port = tcp_port
        self.client_id = int.from_bytes(IPv4Address(source_host or "127.0.0.1").packed, "little")

    def __enter__(self):
        from .buddy_callback_probe import encode_hello_request
        try:
            self.client.connect()
            hello = ed2k_wire.decode_frame_bytes(encode_hello_request(
                user_hash=self.user_hash, client_id=self.client_id, tcp_port=self.tcp_port))
            self.client.send(hello.opcode, hello.payload)
            answer = self.client.receive_until({0x4C})
            if answer.marker != ed2k_wire.PROTO_EDONKEY or len(answer.payload) < 32:
                raise ValueError("Invalid peer HELLOANSWER")
            return self
        except BaseException:
            self.client.close()
            raise

    def __exit__(self, _kind, _value, _traceback):
        self.client.close()

    @property
    def transcript(self):
        return self.client.transcript

    def _reply(self, file_hash: bytes, opcodes: set[int]):
        reply = self.client.receive_until(opcodes)
        if reply.marker != ed2k_wire.PROTO_EDONKEY or reply.payload[:16] != file_hash:
            raise ValueError("Peer file response has a different protocol or hash")
        return reply

    def filename_available(self, file_hash: str) -> bool:
        """Request a filename; false requires an explicit OP_FILEREQANSNOFIL."""
        value = parse_file_hash(file_hash)
        self.client.send(0x58, value)
        reply = self._reply(value, {0x59, 0x48})
        if reply.opcode == 0x59 and (len(reply.payload) < 18 or len(reply.payload) != 18 + struct.unpack_from("<H", reply.payload, 16)[0]):
            raise ValueError("Peer returned an invalid filename answer")
        return reply.opcode == 0x59

    def file_status_available(self, file_hash: str) -> bool:
        """Use the stock status request to get an explicit no-file response."""
        value = parse_file_hash(file_hash)
        self.client.send(0x4F, value)
        reply = self._reply(value, {0x50, 0x48})
        if reply.opcode == 0x50 and len(reply.payload) < 18:
            raise ValueError("Peer returned a truncated file status")
        return reply.opcode == 0x50

    def start_upload(self, file_hash: str) -> bool:
        """Require an upload grant or an explicit file refusal on this connection."""
        value = parse_file_hash(file_hash)
        self.client.send(0x54, value)
        reply = self.client.receive_until({0x55, 0x48})
        if reply.marker != ed2k_wire.PROTO_EDONKEY:
            raise ValueError("Upload grant has a different protocol")
        if reply.opcode == 0x48 and reply.payload != value:
            raise ValueError("Upload refusal has a different hash")
        return reply.opcode == 0x55

    def request_range(self, file_hash: str, start: int, end: int) -> bytes | None:
        """Request one small stock block; refusal requires an explicit no-file reply."""
        self.send_range_request(file_hash, [(start, end)])
        return self.receive_range(file_hash, start, end)

    def send_range_request(self, file_hash: str, ranges: list[tuple[int, int]]) -> None:
        """Send one stock request containing up to three bounded 32-bit blocks."""
        if not 1 <= len(ranges) <= 3:
            raise ValueError("Peer observation requires one to three blocks")
        if any(not 0 <= start < end <= 0xFFFFFFFF or end - start > 184_320 for start, end in ranges):
            raise ValueError("Peer observation requires one bounded 32-bit block")
        padded = ranges + [(0, 0)] * (3 - len(ranges))
        starts, ends = zip(*padded)
        self.client.send(0x47, parse_file_hash(file_hash) + struct.pack("<6I", *starts, *ends))

    def receive_range(self, file_hash: str, start: int, end: int) -> bytes | None:
        """Read the next exact uncompressed block on an admitted upload."""
        value = parse_file_hash(file_hash)
        reply = self._reply(value, {0x46, 0x48})
        if reply.opcode == 0x48:
            return None
        if len(reply.payload) < 24 or struct.unpack_from("<II", reply.payload, 16) != (start, end):
            raise ValueError("Peer returned a different upload range")
        data = reply.payload[24:]
        if len(data) != end - start:
            raise ValueError("Peer returned an incomplete upload range")
        return data
