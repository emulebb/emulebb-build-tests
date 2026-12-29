"""Exercise a downloader's upload-slot recycle over a single native socket."""

from __future__ import annotations

import hashlib
import socket
import struct
import time
from collections.abc import Callable
from contextlib import ExitStack
from pathlib import Path

from . import ed2k_wire as wire
from .docker_ed2k_source_publisher import encode_hello_answer
from .native_partial_publisher import (
    OP_ACCEPTUPLOADREQ,
    OP_FILESTATUS,
    OP_HASHSETANSWER,
    OP_HASHSETREQUEST,
    OP_HELLO,
    OP_PUBLICIP_ANSWER,
    OP_PUBLICIP_REQ,
    OP_REQFILENAMEANSWER,
    OP_REQUESTFILENAME,
    OP_SETREQFILEID,
    OP_STARTUPLOADREQ,
    PART_SIZE,
    TAIL_SIZE,
    _fixture_hashes,
)
from .scripted_actions import _md4_digest

FILE_NAME = "native-slot-recycle.bin"
PAYLOAD = bytes(range(256)) * 128
PREFIX_LENGTH = 10_240
OP_OUTOFPARTREQS = 0x57
OP_QUEUERANK = 0x5C
PRESSURE_PAYLOAD_BYTES = 128 * 1024
OVERLAP_PAYLOAD_BYTES = PART_SIZE + TAIL_SIZE
_LOOPBACK = "127.0.0.1"


def _receive(stream: socket.socket, deadline: float) -> wire.Ed2kFrame:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError("Native fixture peer exceeded its observation window")
    stream.settimeout(remaining)
    header = wire._recv_exact(stream, 6)
    size = int.from_bytes(header[1:5], "little")
    if not 1 <= size <= 65_536:
        raise wire.Ed2kWireError(f"Invalid native fixture frame length {size}")
    return wire.decode_frame_bytes(header + wire._recv_exact(stream, size - 1), peer_protocol=True)


def _fixture_user_hash(host: str) -> bytes:
    return b"recycle-peer" + socket.inet_aton(host)


def _greet(stream: socket.socket, hello: wire.Ed2kFrame, bind_address: str, port: int) -> None:
    if (hello.marker, hello.opcode) != (wire.PROTO_EDONKEY, OP_HELLO) or hello.payload[:1] != b"\x10":
        raise wire.Ed2kWireError("Native fixture peer expected HELLO")
    address = socket.inet_aton(bind_address)
    stream.sendall(encode_hello_answer(
        user_hash=_fixture_user_hash(bind_address),
        client_id=int.from_bytes(address, "little"), tcp_port=port,
    ))


def _answer_public_ip(stream: socket.socket, frame: wire.Ed2kFrame) -> bool:
    if (frame.marker, frame.opcode) != (wire.PROTO_EMULE, OP_PUBLICIP_REQ) or frame.payload:
        return False
    stream.sendall(struct.pack("<BIB", wire.PROTO_EMULE, 5, OP_PUBLICIP_ANSWER)
                   + socket.inet_aton(stream.getpeername()[0]))
    return True


class HeldHashsetPeer(ExitStack):
    """Serve one bounded multipart fixture after a real post-hydration MD4 request."""

    def __init__(self):
        super().__init__()
        self.listener: socket.socket | None = None
        self.stream: socket.socket | None = None
        self.ready = False
        self.released = False

    def stage(self, path: Path) -> tuple[str, int]:
        if self.listener is not None:
            raise ValueError("Stage the multipart peer fixture once")
        self.name = path.name.encode("ascii")
        if not self.name or len(self.name) > 255 or b"|" in self.name:
            raise ValueError("Invalid fixture filename")
        path.parent.mkdir()
        with path.open("xb") as output:
            for byte, length in ((b"A", PART_SIZE), (b"B", TAIL_SIZE)):
                block = byte * (64 * 1024)
                for offset in range(0, length, len(block)):
                    output.write(block[:min(len(block), length - offset)])
        self.path = path
        self.file_hash, self.hashset = _fixture_hashes()
        self.part_hashes = [self.hashset[:16].hex(), self.hashset[16:].hex()]
        with path.open("rb") as payload:
            self.sha256 = hashlib.file_digest(payload, "sha256").hexdigest()
        self.listener = self.enter_context(socket.create_server((_LOOPBACK, 0)))
        self.port = self.listener.getsockname()[1]
        return self.file_hash.hex(), self.port

    def wait_for_hashset_request(self, deadline: float) -> None:
        if self.listener is None or self.stream is not None:
            raise RuntimeError("The controlled peer accepts a single socket")
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("No time remains to admit the loopback peer")
        self.listener.settimeout(remaining)
        stream, _ = self.listener.accept()
        self.stream = self.enter_context(stream)
        self.listener.close()
        _greet(stream, _receive(stream, deadline), _LOOPBACK, self.port)
        metadata = {
            OP_REQUESTFILENAME: (OP_REQFILENAMEANSWER, struct.pack("<H", len(self.name)) + self.name),
            OP_SETREQFILEID: (OP_FILESTATUS, struct.pack("<HB", 2, 0b11)),
        }
        while True:
            frame = _receive(stream, deadline)
            if _answer_public_ip(stream, frame):
                continue
            if frame.marker != wire.PROTO_EDONKEY or frame.payload[:16] != self.file_hash:
                raise wire.Ed2kWireError("Expected metadata for the exact multipart fixture")
            if frame.opcode == OP_HASHSETREQUEST and not metadata and frame.payload == self.file_hash:
                self.ready = True
                return
            reply = metadata.pop(frame.opcode, None)
            if reply is None:
                raise wire.Ed2kWireError("Expected filename and status before the held MD4 request")
            opcode, value = reply
            stream.sendall(wire.encode_frame(opcode, self.file_hash + value))

    def release_hashset(self, deadline: float) -> None:
        if self.stream is None or not self.ready or self.released:
            raise RuntimeError("Release requires one ready, unreleased fixture MD4 request")
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("No time remains to send the fixture filename")
        self.released = True
        self.stream.settimeout(remaining)
        self.stream.sendall(wire.encode_frame(
            OP_HASHSETANSWER, self.file_hash + struct.pack("<H", 2) + self.hashset,
        ))

    def serve_payload(self, idle_seconds: float) -> int:
        stream = self.stream
        if stream is None or not self.released:
            raise RuntimeError("The MD4 hashset must be released before granting upload")
        deadline = time.monotonic() + idle_seconds
        while True:
            frame = _receive(stream, deadline)
            if _answer_public_ip(stream, frame):
                continue
            if (frame.marker, frame.opcode, frame.payload[:16]) != (wire.PROTO_EDONKEY, OP_STARTUPLOADREQ, self.file_hash):
                raise wire.Ed2kWireError("Expected an upload request for the exact controlled file")
            stream.sendall(wire.encode_frame(OP_ACCEPTUPLOADREQ, b""))
            break
        sent = covered = 0
        ranges: list[tuple[int, int]] = []
        with self.path.open("rb") as payload:
            while covered < OVERLAP_PAYLOAD_BYTES:
                frame = _receive(stream, deadline)
                if _answer_public_ip(stream, frame):
                    continue
                slots = wire.decode_requested_parts(frame, file_hash=self.file_hash, file_size=OVERLAP_PAYLOAD_BYTES)
                if not slots:
                    raise wire.Ed2kWireError("Multipart fixture received an empty request")
                for slot in slots:
                    sent += slot.end - slot.start
                    if sent > 2 * OVERLAP_PAYLOAD_BYTES or len(ranges) >= 256:
                        raise wire.Ed2kWireError("Multipart fixture exceeded its bounded request allowance")
                    payload.seek(slot.start)
                    for offset in range(slot.start, slot.end, TAIL_SIZE):
                        count = min(TAIL_SIZE, slot.end - offset)
                        block = payload.read(count)
                        if len(block) != count:
                            raise wire.Ed2kWireError("Multipart fixture file changed size")
                        stream.sendall(slot.sending_part(offset, block))
                    ranges.append((slot.start, slot.end))
                first_hole = 0
                for start, end in sorted(ranges):
                    if start > first_hole:
                        break
                    first_hole = max(first_hole, end)
                if first_hole > covered:
                    covered = first_hole
                    deadline = time.monotonic() + idle_seconds
        stream.shutdown(socket.SHUT_WR)
        stream.close()
        return covered


def observe(
    bind_address: str, variant: int, submit_link: Callable[[str, str], None], *,
    file_name: str = FILE_NAME,
    before_accept: Callable[[socket.socket, bytes], None] | None = None,
    between_grants: Callable[[int, bytes], None] | None = None,
) -> dict[str, object]:
    """Grant, recycle, and regrant a partial transfer after an ordered socket barrier."""
    payload = bytes([variant]) + PAYLOAD[1:]
    file_hash = _md4_digest(payload)
    with socket.create_server((bind_address, 0)) as listener:
        listener.settimeout(55)
        port = listener.getsockname()[1]
        link = f"ed2k://|file|{file_name}|{len(payload)}|{file_hash.hex()}|/|sources,{bind_address}:{port}|/"
        submit_link(link, file_hash.hex())
        if before_accept is not None:
            before_accept(listener, file_hash)
        stream, _ = listener.accept()
        with stream:
            witness = _exchange(stream, bind_address, port, payload, file_hash, file_name, between_grants)
    return {**witness, "sha256": hashlib.sha256(payload).hexdigest()}


def fixture_identity(variant: int) -> tuple[str, str]:
    """Return the eD2K and SHA-256 digests independently from the wire witness."""
    payload = bytes([variant]) + PAYLOAD[1:]
    return _md4_digest(payload).hex(), hashlib.sha256(payload).hexdigest()


def first_payload_request(*, stream: socket.socket, receive, send, trace: list, file_hash: bytes,
                          file_name: str, part_hashes: bytes = b"") -> wire.Ed2kFrame:
    """Serve a complete scripted file's metadata and wait for the first request after the grant."""
    if len(part_hashes) % 16:
        raise ValueError("Expected whole part hashes")
    granted = False
    name = file_name.encode("ascii")
    while True:
        frame = receive()
        if _answer_public_ip(stream, frame):
            continue
        if frame.marker != wire.PROTO_EDONKEY or frame.payload[:16] != file_hash:
            raise wire.Ed2kWireError(f"Unexpected startup frame 0x{frame.opcode:02x}")
        if frame.opcode == OP_REQUESTFILENAME:
            send(OP_REQFILENAMEANSWER, file_hash + struct.pack("<H", len(name)) + name)
        elif frame.opcode == OP_SETREQFILEID:
            send(OP_FILESTATUS, file_hash + struct.pack("<H", 0))
        elif frame.opcode == OP_HASHSETREQUEST:
            send(OP_HASHSETANSWER, file_hash + struct.pack("<H", len(part_hashes) // 16) + part_hashes)
        elif frame.opcode == OP_STARTUPLOADREQ and not granted:
            send(OP_ACCEPTUPLOADREQ)
            trace.append({"direction": "to-downloader", "opcode": OP_ACCEPTUPLOADREQ})
            granted = True
        elif frame.opcode == wire.OP_REQUESTPARTS and granted:
            return frame
        else:
            raise wire.Ed2kWireError(f"Unexpected startup opcode 0x{frame.opcode:02x}")


def first_grant(*, stream: socket.socket, receive, send, trace: list, file_hash: bytes, file_size: int, file_name: str):
    """Complete the classic one-part startup and require one exact grant."""
    frame = first_payload_request(stream=stream, receive=receive, send=send, trace=trace,
                                  file_hash=file_hash, file_name=file_name)
    first = wire.decode_requested_parts(frame, file_hash=file_hash, file_size=file_size)
    if len(first) != 1 or (first[0].start, first[0].end) != (0, file_size):
        raise wire.Ed2kWireError("Initial grant did not reserve the complete fixture range")
    return first


def _exchange(
    stream: socket.socket, bind_address: str, port: int, payload: bytes, file_hash: bytes,
    file_name: str, between_grants: Callable[[int, bytes], None] | None,
) -> dict[str, object]:
    deadline = time.monotonic() + 30
    trace: list[dict[str, object]] = []

    def send(opcode: int, payload: bytes = b"") -> None:
        stream.sendall(wire.encode_frame(opcode, payload))

    def receive() -> wire.Ed2kFrame:
        frame = _receive(stream, deadline)
        trace.append({"direction": "from-downloader", "marker": frame.marker, "opcode": frame.opcode})
        return frame

    _greet(stream, receive(), bind_address, port)

    first = first_grant(
        stream=stream, receive=receive, send=send, trace=trace, file_hash=file_hash, file_size=len(payload), file_name=file_name,
    )
    stream.sendall(first[0].sending_part(0, payload[:PREFIX_LENGTH]))
    trace.append({"direction": "to-downloader", "sentRange": [0, PREFIX_LENGTH]})
    send(OP_OUTOFPARTREQS)
    trace.append({"direction": "to-downloader", "opcode": OP_OUTOFPARTREQS})
    send(OP_QUEUERANK, struct.pack("<I", 7))
    trace.append({"direction": "to-downloader", "opcode": OP_QUEUERANK, "rank": 7})
    stream.sendall(struct.pack("<BIB", wire.PROTO_EMULE, 1, OP_PUBLICIP_REQ))
    trace.append({"direction": "to-downloader", "marker": wire.PROTO_EMULE, "opcode": OP_PUBLICIP_REQ})
    barrier = receive()
    if (barrier.marker, barrier.opcode, len(barrier.payload)) != (wire.PROTO_EMULE, OP_PUBLICIP_ANSWER, 4):
        raise wire.Ed2kWireError(f"Recycle barrier expected public IP reply, got 0x{barrier.opcode:02x}")
    if between_grants is not None:
        between_grants(port, _fixture_user_hash(bind_address))

    send(OP_ACCEPTUPLOADREQ)
    trace.append({"direction": "to-downloader", "opcode": OP_ACCEPTUPLOADREQ})
    fresh = wire.decode_requested_parts(receive(), file_hash=file_hash, file_size=len(payload))
    if len(fresh) != 1 or (fresh[0].start, fresh[0].end) != (PREFIX_LENGTH, len(payload)):
        raise wire.Ed2kWireError("Regrant did not reserve the remaining bytes")
    stream.sendall(fresh[0].sending_part(PREFIX_LENGTH, payload[PREFIX_LENGTH:]))
    trace.append({"direction": "to-downloader", "sentRange": [PREFIX_LENGTH, len(payload)]})
    stream.shutdown(socket.SHUT_WR)
    return {
        "fileHash": file_hash.hex(),
        "firstRange": [first[0].start, first[0].end],
        "regrantedRange": [fresh[0].start, fresh[0].end],
        "trace": trace,
    }
