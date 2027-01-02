"""Observe how a native uploader retains a queued requester's changed client ID.

In the deterministic queued-grant setup, after native publication and before
any real download, call observe(receipt, host=p2p_address, port=ports["client2_tcp"],
native_hash=native_network_user_hash(config_dir, args.client2_identity),
server=(server_address, ports["ed2k_tcp"]), fixture=fixture_file, file_hash=transfer_hash,
aliases=test_high_id_pool.acquire(6, probe_lan=False), notify=enabled).
Use a fresh profile for each arm. The requester simulates the assignment. This
isolates the reader and cannot qualify a daemon's decision to send the packet.
"""

from __future__ import annotations

import hashlib
import socket
import struct
from collections.abc import Callable
from contextlib import ExitStack
from dataclasses import dataclass
from ipaddress import IPv4Address, IPv4Network
from pathlib import Path
from select import select

from . import ed2k_wire as wire, native_queued_grant
from .ed2k_file_observer import observe_filename_before_status, parse_file_hash
from .inbound_kad_publish import _kad_text
from .live_profiles import deterministic_user_hash
from .local_kad_peer import receive_frame
from .native_partial_publisher import OP_ACCEPTUPLOADREQ, OP_PUBLICIP_ANSWER, OP_PUBLICIP_REQ, OP_STARTUPLOADREQ
from .scripted_actions import _md4_digest

OP_CHANGE_CLIENT_ID = 0x4D
OP_QUEUERANKING = 0x60
LOW_ID = 73
REQUESTER = deterministic_user_hash("client-id-queued-requester")
SX_ROW = struct.Struct("<IH4sH16sB")
BLOCK_START = 8192
BLOCK_SIZE = 1024
RETURN_SECONDS = 20

STOCK_VERSION = 0x00012000
AMULE_VERSION = 0x03060800


def _reader_layout(hello: bytes, version: int) -> None:
    """Qualify the HELLO shapes that the integrated sender will actually accept."""
    count, = struct.unpack_from("<I", hello, 23)
    tags = wire.decode_tag_sequence(hello[27:-6], count)
    names = [name for name, _, _ in tags]
    expected = [wire.CT_NAME, 0x11, wire.CT_EMULE_UDPPORTS]
    if names[3:5] == [0xFC, 0xFD]:
        expected += [0xFC, 0xFD]
    if version == STOCK_VERSION:
        expected += [0xFA, wire.CT_EMULE_MISCOPTIONS2, wire.CT_EMULE_VERSION]
    elif version == AMULE_VERSION:
        expected += [wire.CT_EMULE_VERSION, 0xFA, wire.CT_EMULE_MISCOPTIONS2, 0xEF, 0xAA, 0x55]
    else:
        raise ValueError(f"Unsupported native reader version {version:#x}")
    if names != expected:
        raise ValueError(f"Unrecognized native HELLO layout {names}")
    for name, value, encoded in tags:
        kind = wire.TAGTYPE_STRING if name in (wire.CT_NAME, 0x55) else wire.TAGTYPE_UINT32
        if (encoded[0] & ~wire.TAG_SHORT_NAME != kind or (name == 0x11 and value != 0x3C)
                or (name == 0x55 and value != "aMule GIT")):
            raise ValueError(f"Unexpected native HELLO tag {name:#x}")


def _reader_greeting(index: int, version: int, listener: int) -> bytes:
    """Exercise identity and layout, with compression and optional transports disabled."""
    options = ((0xFA, 0), (wire.CT_EMULE_MISCOPTIONS2, 0))
    tags = ((0x11, 0x3C), (wire.CT_EMULE_UDPPORTS, 0))
    if version == AMULE_VERSION:
        tags += ((wire.CT_EMULE_VERSION, version),) + options + ((0xEF, 1), (0xAA, 0))
        tail = _kad_text(0x55, b"aMule GIT")
    else:
        tags += options + ((wire.CT_EMULE_VERSION, version),)
        tail = b""
    identity = deterministic_user_hash(f"client-id-reader-{index}")
    header = wire.peer_hello_payload(identity, 0x0100007F, listener, tags)
    return (header[:23] + struct.pack("<I", len(tags) + 1 + bool(tail))
            + _kad_text(wire.CT_NAME, b"reader") + header[27:-6] + tail + bytes(6))


def _verify_sender_trace(trace: list[dict], *, expect_query: bool, expected: bytes | None) -> None:
    """File replies are barriers. Count controls even when interleaved with other frames."""
    frames = [(row["protocolMarker"], row["opcode"], bytes.fromhex(row["payloadHex"]))
              for row in trace if row["direction"] == "recv" and row["opcode"] in (OP_PUBLICIP_REQ, OP_CHANGE_CLIENT_ID)]
    wanted = [(wire.PROTO_EMULE, OP_PUBLICIP_REQ, b"")] if expect_query else []
    if expected is not None:
        wanted.append((wire.PROTO_EDONKEY, OP_CHANGE_CLIENT_ID, expected))
    if frames != wanted:
        raise ValueError("Unexpected, repeated or missing address check or client ID change")


def observe_sender(
    report: dict, *, tcp: int, low_id: int, public_ip: str, server: tuple[str, int],
    user_hash: bytes, file_hash: str, content: bytes, promote: Callable[[], None], timeout: float,
) -> None:
    """Cross a selected login on four established loopback connections to the real Rust daemon."""
    from .ed2k_file_observer import Ed2kFilePeerObserver
    from .native_server_login import verify_callback_identity

    if server[0] != "127.0.0.1" or len(content) != 1024 or _md4_digest(content).hex() != file_hash:
        raise ValueError("Sender observation requires the private server and the shared 1 KiB fixture")
    seen = IPv4Address(public_ip).packed
    expected = seen + IPv4Address(server[0]).packed
    different = bytes((*seen[:3], seen[-1] ^ 1))
    roles = {"stock": STOCK_VERSION, "amule": AMULE_VERSION, "different": STOCK_VERSION, "unknown": STOCK_VERSION + 1}
    with ExitStack() as stack:
        sessions = {}
        listeners = []
        for index, (name, version) in enumerate(roles.items()):
            listener = stack.enter_context(socket.create_server(("127.0.0.1", 0)))
            listeners.append(listener)
            hello = _reader_greeting(index, version, listener.getsockname()[1])
            observer = sessions[name] = Ed2kFilePeerObserver("127.0.0.1", tcp, min(timeout, 12))
            peer = stack.enter_context(observer.client)
            record = report[name] = {"version": version, "frames": peer.transcript}
            peer.send(wire.OP_HELLO, hello)
            peer.receive_until({wire.OP_HELLOANSWER})
            record["identity"] = verify_callback_identity(
                peer.transcript, user_hash=user_hash, client_id=low_id, tcp_port=tcp, server=server,
            )
            if not observer.filename_available(file_hash):
                raise ValueError("File unavailable before promotion")
            _verify_sender_trace(peer.transcript, expect_query=False, expected=None)

        active = sessions["stock"]
        if not active.start_upload(file_hash) or active.request_range(file_hash, 0, 512) != content[:512]:
            raise ValueError("First half of the upload failed before promotion")
        report["stock"]["beforeBytes"] = 512
        promote()
        for name, observer in sessions.items():
            peer = observer.client
            wanted = expected if name in ("stock", "amule") else None
            if name != "unknown":
                query = peer.receive()
                if query != wire.Ed2kFrame(wire.PROTO_EMULE, OP_PUBLICIP_REQ, b""):
                    raise ValueError("Expected one address check after assignment")
                peer.send(OP_PUBLICIP_ANSWER, different if name == "different" else seen, marker=wire.PROTO_EMULE)
                if wanted is not None:
                    update = peer.receive()
                    if update != wire.Ed2kFrame(wire.PROTO_EDONKEY, OP_CHANGE_CLIENT_ID, wanted):
                        raise ValueError("Sender changed the ID, server, order or framing")
                    report[name]["notificationFrameHex"] = wire.encode_frame(update.opcode, update.payload).hex()
            if name == "stock":
                if active.request_range(file_hash, 512, 1024) != content[512:]:
                    raise ValueError("Second half of the upload failed after promotion")
                report[name].update(afterBytes=512, verifiedSha256=hashlib.sha256(content).hexdigest())
            elif not observer.file_status_available(file_hash):
                raise ValueError("File unavailable after promotion")
            _verify_sender_trace(peer.transcript, expect_query=name != "unknown", expected=wanted)
        if select(listeners, [], [], 0)[0]:
            raise ValueError("Promotion opened an additional connection")


def _validate_addresses(host: str, aliases: list[str], server: tuple[str, int]) -> None:
    addresses = [IPv4Address(ip) for ip in [host, *aliases]]
    network = IPv4Network("198.51.100.0/24")
    if (len(aliases) != 6 or len(set(addresses)) != 7
            or any(ip not in network or ip in (network.network_address, network.broadcast_address) for ip in addresses)):
        raise ValueError("Expected seven distinct native queued-grant TEST-NET-2 addresses")
    address = IPv4Address(server[0])
    if (not address.is_private or address.is_unspecified or address.is_multicast or address.is_reserved
            or server[0] in aliases or not 1 <= server[1] <= 65535):
        raise ValueError("Expected an isolated server endpoint distinct from the fixture peers")


def _greeting(user_hash: bytes, client_id: int, port: int, server: bytes) -> bytes:
    # WHY: Both readers filter peers reporting no useful parts. A classic request
    # without extended part status lets independent SX2 probes see the queue.
    tags = ((0x11, 0x3C), (wire.CT_EMULE_VERSION, 72 << 10), (wire.CT_EMULE_MISCOPTIONS2, 1 << 10))
    base = wire.peer_hello_payload(user_hash, client_id, port, tags)
    name = _kad_text(wire.CT_NAME, b"isolated-queue-peer")
    return base[:23] + struct.pack("<I", len(tags) + 1) + name + base[27:-6] + server


@dataclass(frozen=True)
class _Reader:
    host: str
    port: int
    user_hash: bytes
    server: bytes
    digest: bytes

    def check_greeting(self, hello: bytes) -> int:
        identity, port, version = wire.decode_browse_requester(hello)
        if ((identity, port, hello[-6:]) != (self.user_hash, self.port, self.server)
                or hello[17:21] != IPv4Address(self.host).packed):
            raise ValueError("Native peer differs from the selected HighID uploader or server")
        _reader_layout(hello, version)
        return version

    def open_file(self, peer: wire.Ed2kWireClient, greeting: bytes) -> int:
        peer.send(wire.OP_HELLO, greeting)
        answer = peer.receive_until({wire.OP_HELLOANSWER})
        if answer.marker != wire.PROTO_EDONKEY:
            raise ValueError("Missing native HELLOANSWER")
        version = self.check_greeting(b"\x10" + answer.payload)
        filename, status = observe_filename_before_status(peer, self.digest)
        if (filename is None or filename.opcode != wire.OP_REQFILENAMEANSWER
                or status.payload != self.digest + bytes(2)):
            raise ValueError("Native uploader did not confirm the complete file")
        return version


def _check_routes(frame: wire.Ed2kFrame, reader: _Reader, holders: list[str],
                  requester: tuple[str, int], *, high: bool) -> None:
    """Require both known holders as positive controls, plus only the expected route."""
    expected = {
        (int(IPv4Address(ip)), 5101 + slot, bytes(4), 0, hashlib.sha256(ip.encode("ascii")).digest()[:16], 0)
        for slot, ip in enumerate(holders)
    }
    if high:
        # SX2 v4 uses the hybrid integer. The ID change itself uses IPv4 octets.
        expected.add((int(IPv4Address(requester[0])), requester[1], reader.server[:4],
                      int.from_bytes(reader.server[4:], "little"), REQUESTER, 0))
    if ((frame.marker, frame.opcode) != (wire.PROTO_EMULE, wire.OP_ANSWERSOURCES2)
            or frame.payload[:19] != struct.pack("<B16sH", 4, reader.digest, len(expected))
            or len(frame.payload) != 19 + len(expected) * SX_ROW.size
            or set(SX_ROW.iter_unpack(frame.payload[19:])) != expected):
        raise ValueError("Native SX2 did not expose the expected queue identities and routes")


def _probe(receipt: dict, stage: str, reader: _Reader, address: str, holders: list[str],
           requester: tuple[str, int], *, high: bool) -> None:
    """Use a new observer per sample because both readers pace repeat SX requests."""
    probe = receipt[stage] = {"observer": address}
    greeting = _greeting(deterministic_user_hash("sx-" + address),
                         int.from_bytes(IPv4Address(address).packed, "little"), 5200, bytes(6))
    with wire.Ed2kWireClient(reader.host, reader.port, peer_protocol=True, source_address=(address, 0)) as peer:
        probe["transcript"] = peer.transcript
        if reader.open_file(peer, greeting) != receipt["nativeVersion"]:
            raise ValueError("Native version changed during the queue observation")
        peer.send(wire.OP_REQUESTSOURCES2, b"\x04\x00\x00" + reader.digest, marker=wire.PROTO_EMULE)
        _check_routes(peer.receive(), reader, holders, requester, high=high)
        probe["requesterHighIdVisible"] = high


def _seen_address(peer: wire.Ed2kWireClient, requester: tuple[str, int]) -> bytes:
    """An ordered response establishes the uploader's view, never a server assignment."""
    peer.send(OP_PUBLICIP_REQ, marker=wire.PROTO_EMULE)
    reply = peer.receive()
    if reply != wire.Ed2kFrame(wire.PROTO_EMULE, OP_PUBLICIP_ANSWER, IPv4Address(requester[0]).packed):
        raise ValueError("Native uploader did not observe the selected requester address")
    return reply.payload


def _queue(receipt: dict, reader: _Reader, aliases: list[str], requester: tuple[str, int], notify: bool) -> bytes:
    with wire.Ed2kWireClient(reader.host, reader.port, peer_protocol=True, source_address=(requester[0], 0)) as peer:
        receipt["initialStream"] = peer.transcript
        receipt["nativeVersion"] = reader.open_file(peer, _greeting(REQUESTER, LOW_ID, requester[1], reader.server))
        peer.send(OP_STARTUPLOADREQ, reader.digest)
        rank = peer.receive()
        if rank != wire.Ed2kFrame(wire.PROTO_EMULE, OP_QUEUERANKING, b"\x01" + bytes(11)):
            raise ValueError("Expected one waiting requester and no grant on the initial socket")
        high_id = _seen_address(peer, requester)
        _probe(receipt, "before", reader, aliases[3], aliases[:2], requester, high=False)
        if notify:
            payload = high_id + reader.server[:4]
            peer.send(OP_CHANGE_CLIENT_ID, payload)
            receipt["notificationFrameHex"] = wire.encode_frame(OP_CHANGE_CLIENT_ID, payload).hex()
        _seen_address(peer, requester)
        _probe(receipt, "established", reader, aliases[4], aliases[:2], requester, high=notify)
        receipt["acceptedHighId"] = notify
    return high_id


def _transfer(stream: socket.socket, receipt: dict, reader: _Reader, answer: bytes, expected: bytes) -> None:
    """The native uploader must grant the original queue entry without another STARTUPLOADREQ."""
    trace = receipt["returnStream"] = []

    def receive(opcode: int) -> bytes:
        frame = wire.Ed2kFrame(*receive_frame(stream))
        trace.append(frame.evidence("recv"))
        if (frame.marker, frame.opcode) != (wire.PROTO_EDONKEY, opcode):
            raise ValueError(f"Unexpected return frame, wanted 0xe3/{opcode:#x}")
        return frame.payload

    def send(opcode: int, payload: bytes) -> None:
        stream.sendall(wire.encode_frame(opcode, payload))
        trace.append(wire.Ed2kFrame(wire.PROTO_EDONKEY, opcode, payload).evidence("send"))

    if reader.check_greeting(receive(wire.OP_HELLO)) != receipt["nativeVersion"]:
        raise ValueError("Returning uploader changed software identity")
    send(wire.OP_HELLOANSWER, answer)
    if receive(OP_ACCEPTUPLOADREQ):
        raise ValueError("Malformed native grant")
    receipt["directGrant"] = True
    end = BLOCK_START + BLOCK_SIZE
    send(wire.OP_REQUESTPARTS, reader.digest + struct.pack("<6I", BLOCK_START, 0, 0, end, 0, 0))
    part = receive(wire.OP_SENDINGPART)
    if len(expected) != BLOCK_SIZE or part != reader.digest + struct.pack("<II", BLOCK_START, end) + expected:
        raise ValueError("Native block differs from the original file, requested range or bytes")
    receipt.update(verifiedBytes=len(expected), blockSha256=hashlib.sha256(expected).hexdigest())


def observe(
    receipt: dict, *, host: str, port: int, native_hash: bytes, server: tuple[str, int],
    fixture: Path, file_hash: str, aliases: list[str], notify: bool,
) -> None:
    """Measure acceptance, post-close retention, native direct recontact and block delivery separately."""
    _validate_addresses(host, aliases, server)
    if (not 1 <= port <= 65535 or len(native_hash) != 16 or native_hash in (REQUESTER, bytes(16))
            or fixture.stat().st_size != 256 * 1024 or type(notify) is not bool):
        raise ValueError("Expected one native peer and the 256 KiB queued-grant fixture")
    content = fixture.read_bytes()
    digest = parse_file_hash(file_hash)
    if _md4_digest(content) != digest:
        raise ValueError("Queue fixture does not match its eD2K hash")
    endpoint = IPv4Address(server[0]).packed + struct.pack("<H", server[1])
    reader = _Reader(host, port, native_hash, endpoint, digest)
    receipt.update(
        notify=notify, nativeUploader=(host, port), nativeHash=native_hash.hex(), server=server,
        fileHash=digest.hex(), scriptedRequesterHash=REQUESTER.hex(), initialLowId=LOW_ID,
        returnWindowSeconds=RETURN_SECONDS, verifiedBytes=0,
    )
    with socket.create_server((aliases[2], 0)) as listener:
        requester = receipt["requesterListener"] = listener.getsockname()
        with ExitStack() as active:
            native_queued_grant.occupy_slots(
                active, receipt, holder_ips=aliases[:2], host=host, ports={"client2_tcp": port},
                file_hash=file_hash, fixture=fixture,
            )
            high_id = _queue(receipt, reader, aliases, requester, notify)
            _probe(receipt, "afterClose", reader, aliases[5], aliases[:2], requester, high=notify)
            receipt["retainedHighId"] = notify
            if select([listener], [], [], 0)[0]:
                raise ValueError("Premature dial before releasing the native upload slots")
        # The scripted requester never redials. Its one socket stays bound to
        # the original HELLO port across the update and the holder teardown.
        ready = bool(select([listener], [], [], RETURN_SECONDS)[0])
        receipt["nativeDirectConnection"] = ready
        if not notify:
            if ready:
                raise ValueError("Unchanged LowID unexpectedly received a direct connection")
            return
        if not ready:
            raise TimeoutError("Native uploader did not reconnect to the retained HighID")
        listener.settimeout(5)
        stream, remote = listener.accept()
        with stream:
            stream.settimeout(12)
            receipt["returnPeer"] = remote
            if remote[0] != host or stream.getsockname() != requester:
                raise ValueError("Unexpected direct return endpoints")
            hello = _greeting(REQUESTER, int.from_bytes(high_id, "little"), requester[1], endpoint)
            _transfer(stream, receipt, reader, hello[1:], content[BLOCK_START:BLOCK_START + BLOCK_SIZE])
        if select([listener], [], [], 1)[0]:
            raise ValueError("Repeated native direct connection")
