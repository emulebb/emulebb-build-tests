"""Exercise a downloader's upload-slot recycle over a single native socket."""

from __future__ import annotations

import hashlib
import socket
import struct
import time
from collections.abc import Callable
from contextlib import ExitStack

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
)
from .scripted_actions import _md4_digest

FILE_NAME = "native-slot-recycle.bin"
PAYLOAD = bytes(range(256)) * 128
PREFIX_LENGTH = 10_240
OP_OUTOFPARTREQS = 0x57
OP_QUEUERANK = 0x5C
PRESSURE_PAYLOAD_BYTES = 128 * 1024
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


def _greet(stream: socket.socket, hello: wire.Ed2kFrame, bind_address: str, port: int) -> None:
    if (hello.marker, hello.opcode) != (wire.PROTO_EDONKEY, OP_HELLO) or hello.payload[:1] != b"\x10":
        raise wire.Ed2kWireError("Native fixture peer expected HELLO")
    address = socket.inet_aton(bind_address)
    stream.sendall(encode_hello_answer(
        user_hash=b"recycle-peer" + address,
        client_id=int.from_bytes(address, "little"), tcp_port=port,
    ))


def _answer_public_ip(stream: socket.socket, frame: wire.Ed2kFrame) -> bool:
    if (frame.marker, frame.opcode) != (wire.PROTO_EMULE, OP_PUBLICIP_REQ) or frame.payload:
        return False
    stream.sendall(struct.pack("<BIB", wire.PROTO_EMULE, 5, OP_PUBLICIP_ANSWER)
                   + socket.inet_aton(stream.getpeername()[0]))
    return True


class HeldFilenamePeer(ExitStack):
    """Serve one exact 128 KiB loopback fixture after the caller releases its filename reply."""

    def __init__(self):
        super().__init__()
        self.listener: socket.socket | None = None
        self.stream: socket.socket | None = None
        self.ready = False
        self.released = False

    def stage(self, payload: bytes, filename: str) -> tuple[str, int]:
        if self.listener is not None or len(payload) != PRESSURE_PAYLOAD_BYTES:
            raise ValueError("Stage the exact single-use low-disk peer fixture")
        self.name = filename.encode("ascii")
        if not self.name or len(self.name) > 255 or b"|" in self.name:
            raise ValueError("Invalid fixture filename")
        self.payload = payload
        self.file_hash = _md4_digest(payload)
        self.listener = self.enter_context(socket.create_server((_LOOPBACK, 0)))
        self.port = self.listener.getsockname()[1]
        return self.file_hash.hex(), self.port

    def wait_for_filename_request(self, deadline: float) -> None:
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
        while True:
            frame = _receive(stream, deadline)
            if _answer_public_ip(stream, frame):
                continue
            if (frame.marker, frame.opcode, frame.payload[:16]) != (wire.PROTO_EDONKEY, OP_REQUESTFILENAME, self.file_hash):
                raise wire.Ed2kWireError("Expected the exact held filename request")
            self.ready = True
            return

    def release_filename(self, deadline: float) -> None:
        if self.stream is None or not self.ready or self.released:
            raise RuntimeError("Release requires one ready, unreleased fixture filename request")
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("No time remains to send the fixture filename")
        self.released = True
        self.stream.settimeout(remaining)
        self.stream.sendall(wire.encode_frame(
            OP_REQFILENAMEANSWER, self.file_hash + struct.pack("<H", len(self.name)) + self.name,
        ))

    def serve_payload(self, deadline: float) -> int:
        stream = self.stream
        if stream is None or not self.released:
            raise RuntimeError("The filename reply must be released before serving bytes")
        while True:
            frame = _receive(stream, deadline)
            if _answer_public_ip(stream, frame):
                continue
            if (frame.marker, frame.opcode, frame.payload[:16]) != (wire.PROTO_EDONKEY, OP_STARTUPLOADREQ, self.file_hash):
                raise wire.Ed2kWireError("Expected an upload request for the exact controlled file")
            stream.sendall(wire.encode_frame(OP_ACCEPTUPLOADREQ, b""))
            break
        frame = _receive(stream, deadline)
        slots = wire.decode_requested_parts(frame, file_hash=self.file_hash, file_size=len(self.payload))
        if len(slots) != 1 or (slots[0].start, slots[0].end) != (0, len(self.payload)):
            raise wire.Ed2kWireError("The controlled peer must reserve the exact complete fixture")
        stream.sendall(slots[0].sending_part(0, self.payload))
        stream.shutdown(socket.SHUT_WR)
        stream.close()
        return len(self.payload)


def observe(bind_address: str, variant: int, submit_link: Callable[[str, str], None]) -> dict[str, object]:
    """Grant, recycle, and regrant a partial transfer after an ordered socket barrier."""
    payload = bytes([variant]) + PAYLOAD[1:]
    file_hash = _md4_digest(payload)
    with socket.create_server((bind_address, 0)) as listener:
        listener.settimeout(55)
        port = listener.getsockname()[1]
        link = f"ed2k://|file|{FILE_NAME}|{len(payload)}|{file_hash.hex()}|/|sources,{bind_address}:{port}|/"
        submit_link(link, file_hash.hex())
        stream, _ = listener.accept()
        with stream:
            witness = _exchange(stream, bind_address, port, payload, file_hash)
    return {**witness, "sha256": hashlib.sha256(payload).hexdigest()}


def fixture_identity(variant: int) -> tuple[str, str]:
    """Return the eD2K and SHA-256 digests independently from the wire witness."""
    payload = bytes([variant]) + PAYLOAD[1:]
    return _md4_digest(payload).hex(), hashlib.sha256(payload).hexdigest()


def _exchange(
    stream: socket.socket, bind_address: str, port: int, payload: bytes, file_hash: bytes,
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

    granted = False
    name = FILE_NAME.encode("ascii")
    while True:
        frame = receive()
        if _answer_public_ip(stream, frame):
            continue
        if frame.marker != wire.PROTO_EDONKEY or frame.payload[:16] != file_hash:
            raise wire.Ed2kWireError(f"Unexpected slot recycle startup frame 0x{frame.opcode:02x}")
        if frame.opcode == OP_REQUESTFILENAME:
            send(OP_REQFILENAMEANSWER, file_hash + struct.pack("<H", len(name)) + name)
        elif frame.opcode == OP_SETREQFILEID:
            send(OP_FILESTATUS, file_hash + struct.pack("<H", 0))
        elif frame.opcode == OP_HASHSETREQUEST:
            send(OP_HASHSETANSWER, file_hash + struct.pack("<H", 0))
        elif frame.opcode == OP_STARTUPLOADREQ and not granted:
            send(OP_ACCEPTUPLOADREQ)
            trace.append({"direction": "to-downloader", "opcode": OP_ACCEPTUPLOADREQ})
            granted = True
        elif frame.opcode == wire.OP_REQUESTPARTS and granted:
            break
        else:
            raise wire.Ed2kWireError(f"Unexpected slot recycle startup opcode 0x{frame.opcode:02x}")

    first = wire.decode_requested_parts(frame, file_hash=file_hash, file_size=len(payload))
    if len(first) != 1 or (first[0].start, first[0].end) != (0, len(payload)):
        raise wire.Ed2kWireError("Initial grant did not reserve the complete fixture range")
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
