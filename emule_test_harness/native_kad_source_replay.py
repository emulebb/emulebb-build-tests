"""Replay Kad source and keyword votes across clean shutdown, then verify a native download."""

from __future__ import annotations

import hashlib
import ipaddress
import select
import socket
import sqlite3
import struct
import time
from contextlib import ExitStack, closing, contextmanager
from dataclasses import asdict, dataclass
from pathlib import Path

from . import (
    buddy_callback_probe, diag_event_runs, direct_callback_probe, ed2k_wire as wire, kad_nodes, native_kad_network,
    native_kad_rotation, native_slot_recycle as slots,
    rust_client, rust_local_ed2k as rest,
)
from .buddy_callback_probe import _kad_uint128_wire_bytes as wire_id
from .docker_ed2k_source_publisher import encode_hello_answer
from .inbound_kad_publish import _await_ack, _kad_tag, _kad_text
from .live_profiles import deterministic_user_hash
from .local_kad_peer import LocalKadPeer, receive_frame

FILE_NAME = "source-restart.bin"
BUDDY_ID = bytes.fromhex("4b12d8108bf14023a241f025c0b7df62")
PUBLISHER = deterministic_user_hash("source-restart-publisher")


@dataclass(frozen=True)
class Source:
    """Addresses of the only publisher, selected relay and unrelated decoy."""

    route: int
    host: str
    tcp: int
    udp: int
    relay_ip: str
    relay_port: int
    decoy_ip: str
    decoy_port: int

    def __post_init__(self) -> None:
        if self.route not in (1, 3, 6) or self.relay_port == self.decoy_port:
            raise ValueError("Distinct direct, Buddy or UDP callback controls required")
        if len({self.host, self.relay_ip, self.decoy_ip}) != 3:
            raise ValueError("Distinct publisher, Buddy and decoy hosts required")

    @property
    def file_hash(self) -> bytes:
        return bytes.fromhex(slots.fixture_identity(self.route)[0])

    @property
    def target(self) -> bytes:
        return wire_id(self.file_hash, "file")

    @property
    def node_id(self) -> bytes:
        # Keep the real storer inside the ordinary aMule FILE search tolerance.
        return self.target[:4] + hashlib.sha256(self.target).digest()[:12]

    @property
    def payload(self) -> bytes:
        return bytes([self.route]) + slots.PAYLOAD[1:]

    def tags(self) -> list[bytes]:
        """Type six advertises a callback but no bound port. Other cases stress legacy relay tags."""
        if self.route == 6:
            return [
                _kad_tag(wire.TAGTYPE_UINT8, 0xFF, b"\x06"),
                _kad_tag(wire.TAGTYPE_UINT16, 0xFD, struct.pack("<H", self.tcp)),
                _kad_tag(wire.TAGTYPE_UINT32, wire.FT_FILESIZE, struct.pack("<I", len(self.payload))),
                _kad_tag(wire.TAGTYPE_UINT8, 0xF3, b"\x08"),
            ]
        tags = [
            _kad_tag(wire.TAGTYPE_UINT8, 0xFF, bytes([self.route])),
            _kad_tag(wire.TAGTYPE_UINT32, 0xFE, socket.inet_aton(self.decoy_ip)[::-1]),
            _kad_tag(wire.TAGTYPE_UINT16, 0xFD, struct.pack("<H", self.tcp)),
            _kad_tag(wire.TAGTYPE_UINT32, wire.FT_FILESIZE, struct.pack("<I", len(self.payload))),
            _kad_text(0xFB, b"bad"),
            _kad_tag(wire.TAGTYPE_UINT64, 0xFB, struct.pack("<Q", 1 << 40)),
            _kad_tag(wire.TAGTYPE_UINT32, 0xFB, socket.inet_aton(self.relay_ip)),
            _kad_tag(wire.TAGTYPE_UINT32, 0xFB, socket.inet_aton(self.decoy_ip)),
            _kad_tag(wire.TAGTYPE_UINT32, 0xFA, struct.pack("<I", 65537)),
            _kad_tag(wire.TAGTYPE_UINT64, 0xFA, struct.pack("<Q", self.relay_port)),
            _kad_tag(wire.TAGTYPE_UINT16, 0xFA, struct.pack("<H", self.decoy_port)),
            _kad_tag(wire.TAGTYPE_UINT32, 0xF3, struct.pack("<I", 256)),
            _kad_tag(wire.TAGTYPE_UINT64, 0xF3, bytes(8)),
            _kad_tag(wire.TAGTYPE_UINT8, 0xF3, b"\x07"),
        ]
        if self.route == 3:
            tags.append(_kad_text(0xF8, BUDDY_ID.hex().upper().encode("ascii")))
        return tags

    def publication(self) -> bytes:
        tags = self.tags()
        return b"\xe4\x44" + self.target + wire_id(PUBLISHER, "publisher") + bytes([len(tags)]) + b"".join(tags)

    def validate(self, raw: bytes, *, saved: bool) -> None:
        count_bytes = 2 if saved else 1
        if len(raw) < count_bytes:
            raise ValueError("Source tags missing")
        parsed = wire.decode_tag_sequence(raw[count_bytes:], int.from_bytes(raw[:count_bytes], "little"))
        expected = {
            0xFF: self.route, 0xFD: self.tcp, wire.FT_FILESIZE: len(self.payload),
            0xF3: 8 if self.route == 6 else 0,
        }
        if self.route != 6:
            expected.update({0xFB: int.from_bytes(socket.inet_aton(self.relay_ip), "little"), 0xFA: self.relay_port})
        if self.route == 3:
            expected[0xF8] = BUDDY_ID.hex().upper()
        if not saved:
            expected.update({0xFE: int(ipaddress.IPv4Address(self.host)), 0xFC: self.udp})
        required_widths = {
            0xFB: wire.TAGTYPE_UINT32, 0xFA: wire.TAGTYPE_UINT16, 0xF3: wire.TAGTYPE_UINT8,
            0xFE: wire.TAGTYPE_UINT32,
        }
        if any(key in required_widths and encoded[0] != required_widths[key] for key, _, encoded in parsed):
            raise ValueError("Noncanonical relay or observed-address integer width")
        actual = {key: value for key, value, _ in parsed}
        if len(parsed) != len(actual) or actual != expected:
            raise ValueError(f"Expected exactly one usable value per source field, got {parsed!r}")

    def verify_reply(self, packet: bytes) -> str:
        header = b"\xe4\x3b" + self.node_id + self.target + b"\x01\x00" + wire_id(PUBLISHER, "publisher")
        if not packet.startswith(header):
            raise ValueError("Source reply has a different storer, file, count or publisher")
        self.validate(packet[len(header):], saved=False)
        return hashlib.sha256(packet).hexdigest()


@dataclass(frozen=True)
class Keyword:
    """Two votes on the same keyword, eD2K hash, size and name."""

    source: Source

    @property
    def target(self) -> bytes:
        # Synthetic key in the local index's tolerance, distinct from the source lookup.
        return self.source.node_id[:-1] + bytes([self.source.node_id[-1] ^ 1])

    @property
    def root(self) -> bytes:
        # This fixture fits in one AICH leaf.
        payload = self.source.payload
        if not 255 < len(payload) <= 65535:
            raise ValueError("Expected a single AICH leaf with a compact 16-bit file size")
        return hashlib.sha1(payload).digest()

    @property
    def other_root(self) -> bytes:
        return hashlib.sha1(b"conflicting publisher").digest()

    @property
    def identity_tags(self) -> bytes:
        return (
            _kad_text(wire.FT_FILENAME, FILE_NAME.encode("ascii"))
            + _kad_tag(wire.TAGTYPE_UINT16, wire.FT_FILESIZE, struct.pack("<H", len(self.source.payload)))
        )

    def publication(self, root: bytes) -> bytes:
        return (
            b"\xe4\x43" + self.target + b"\x01\x00" + self.source.target + b"\x03"
            + self.identity_tags + _kad_tag(0x0A, 0x36, b"\x14" + root)
        )

    @property
    def query(self) -> bytes:
        return b"\xe4\x33" + self.target + b"\x00\x00"

    def reply(self, *, replaced: bool) -> bytes:
        # Same /24 shares a trust budget of 10, distinct /24s each contribute 10.
        subnets = {socket.inet_aton(ip)[:3] for ip in (self.source.host, self.source.relay_ip)}
        info = struct.pack("<HBB", 1000 * len(subnets), 2, 1)
        roots = b"\x01\x02" + self.root if replaced else (
            b"\x02" + b"".join(b"\x01" + root for root in sorted([self.root, self.other_root]))
        )
        return (
            b"\xe4\x3b" + self.source.node_id + self.target + b"\x01\x00" + self.source.target
            + b"\x04" + self.identity_tags + _kad_tag(wire.TAGTYPE_UINT32, 0x33, info)
            + _kad_tag(0x0A, 0x37, bytes([len(roots)]) + roots)
        )

    def publish(self, udp: socket.socket, endpoint: tuple[str, int], root: bytes) -> None:
        udp.sendto(self.publication(root), endpoint)
        if _await_ack(udp, endpoint, self.target, time.monotonic() + 10) is None:
            raise TimeoutError("No acknowledgement for a keyword publisher")

    def lookup(self, udp: socket.socket, endpoint: tuple[str, int], *, replaced: bool = False) -> str:
        udp.sendto(self.query, endpoint)
        expected = self.reply(replaced=replaced)
        deadline = time.monotonic() + 10
        while (remaining := deadline - time.monotonic()) > 0:
            udp.settimeout(remaining)
            packet, sender = udp.recvfrom(65536)
            if sender == endpoint and packet[:2] == b"\xe4\x3b":
                if packet != expected:
                    raise ValueError(f"Expected keyword votes {expected.hex()}, received {packet.hex()}")
                return hashlib.sha256(packet).hexdigest()
        raise TimeoutError("No independent keyword reply from the Rust Kad index")


def keyword_history(rows, keyword: Keyword, endpoints: tuple[str, str, str], *, restarted: bool) -> list[int]:
    """Count every matching packet. The restored lookup must precede any new vote."""
    first, second, reader = endpoints
    if len({address.split(":")[0] for address in endpoints}) != 3:
        raise ValueError("Expected two publishers and a separate keyword reader")
    ack = b"\xe4\x4b" + keyword.target

    def publish(peer, root):
        return [(peer, "recv", keyword.publication(root)), (peer, "send", ack)]

    def read(replaced=False):
        return [(reader, "recv", keyword.query), (reader, "send", keyword.reply(replaced=replaced))]

    expected = (
        read() + publish(second, keyword.root) + read(True) if restarted else
        publish(first, keyword.root) + publish(second, keyword.other_root) + read()
    )
    seen, sequences = [], []
    for row in rows:
        if row["family"] != "kad_udp" or row["event"] != "packet":
            continue
        body = row["body"]
        frame = bytes.fromhex(body.get("decodedHex", ""))
        if frame.startswith(ack) and len(frame) in (19, 20):
            frame = ack
        elif not frame.startswith((
            b"\xe4\x43" + keyword.target, b"\xe4\x33" + keyword.target, ack,
            b"\xe4\x3b" + keyword.source.node_id + keyword.target,
        )):
            continue
        direction = body["direction"]
        if body["outcome"] != ("accepted" if direction == "recv" else "send_succeeded"):
            raise ValueError("Failed keyword evidence packet")
        seen.append((row["keys"].get("peer"), direction, frame))
        sequences.append(row["seq"])
    if seen != expected or sequences != sorted(set(sequences)):
        raise ValueError("Expected exact, ordered AICH votes, acknowledgements and independent reads")
    return sequences


def seed_id(db: Path, source: Source | Index) -> None:
    """Only seed an unstarted fixture, never overwrite an existing identity."""
    now = int(time.time())
    with closing(sqlite3.connect(db.resolve().as_uri() + "?mode=rw", uri=True)) as conn, conn:
        conn.execute(
            "INSERT INTO local_identities(identity_kind, public_identity, created_at_s, updated_at_s) "
            "VALUES ('kad-node-id', ?, ?, ?)", (source.node_id, now, now),
        )


def verify_checkpoint(db: Path, source: Source, *, before_restart: bool) -> str:
    """Require a single canonical row in a stopped, owned test profile.

    Recreate the historical duplicate tags only after backing up the first
    checkpoint. The remaining fields, including the observed IP, stay untouched.
    """
    mode = "rw" if before_restart else "ro"
    with closing(sqlite3.connect(f"{db.resolve().as_uri()}?mode={mode}", uri=True)) as conn:
        rows = conn.execute(
            "SELECT target_node_id, publisher_id, ed2k_hash, source_ip, source_tcp_port, "
            "source_udp_port, valid, raw_tags FROM kad_source_publishes LIMIT 2"
        ).fetchall()
        expected = (source.file_hash, PUBLISHER, source.file_hash, source.host, source.tcp, source.udp, 1)
        if len(rows) != 1 or rows[0][:-1] != expected:
            raise ValueError("Stopped fixture does not hold the one expected observed source")
        raw = rows[0][-1]
        source.validate(raw, saved=True)
        if before_restart:
            backup = db.with_name("before-source-replay.db")
            # Refuse to write over any previous run or to alter an arbitrary database.
            if db.parent.name != "rust-source-index" or db.name != rust_client.RUST_PROFILE_METADATA_FILE:
                raise ValueError("Expected an isolated Rust source-index profile")
            backup.touch(exist_ok=False)
            with closing(sqlite3.connect(backup)) as copy:
                conn.backup(copy)
            tags = source.tags()
            legacy = struct.pack("<H", len(tags)) + b"".join(tags)
            with conn:
                changed = conn.execute(
                    "UPDATE kad_source_publishes SET raw_tags=? "
                    "WHERE target_node_id=? AND publisher_id=? AND raw_tags=? AND valid=1",
                    (legacy, source.file_hash, PUBLISHER, raw),
                ).rowcount
                if changed != 1 or conn.execute("SELECT raw_tags FROM kad_source_publishes").fetchone() != (legacy,):
                    raise RuntimeError("Historical replay did not preserve the original source row")
        return hashlib.sha256(raw).hexdigest()


@contextmanager
def running_index(*, dtt, paths, args, executable, profile, rest_port, server, phase):
    """Keep the small local login and Kad listener alive until durable shutdown."""
    with ExitStack() as owned:
        process = rust_client.start_rust_client_executable(
            executable, profile, paths.source_artifacts_dir / f"rust-index-{phase}.out",
            env=dtt.rust_diagnostics_child_env(paths.source_artifacts_dir / "diagnostics" / phase),
        )
        owned.callback(rust_client.stop_process_tree, process)
        base = f"http://127.0.0.1:{rest_port}"
        dtt.rest_smoke.wait_for_rest_ready(base, args.api_key, args.rest_ready_timeout_seconds)
        rest.request_json(base, "POST", "/api/v1/servers/operations/connect", args.api_key, {})
        stream, addr = server.accept()
        owned.enter_context(stream)
        if addr[0] != server.getsockname()[0]:
            raise RuntimeError("Unexpected eD2K fixture client")
        stream.settimeout(10)
        marker, opcode, payload = receive_frame(stream)
        if (marker, opcode) != (wire.PROTO_EDONKEY, wire.OP_LOGINREQUEST):
            raise RuntimeError("Expected a local server login from the index")
        wire.decode_login_request(payload)
        stream.sendall(wire.encode_frame(wire.OP_IDCHANGE, struct.pack("<II", 7, 0)))
        rest.wait_for_ed2k_connected(base, args.api_key, 15)
        rest.request_json(base, "POST", "/api/v1/kad/operations/start", args.api_key, {})
        dtt.rest_smoke.wait_for_kad_running(base, args.api_key, args.kad_running_timeout_seconds)
        yield process.pid
        rest.request_json(base, "POST", "/api/v1/app/shutdown", args.api_key, {"confirmShutdown": True})
        if process.wait(timeout=60) != 0:
            raise RuntimeError(f"Rust Kad index failed its {phase} shutdown")


def probe(udp: socket.socket, endpoint: tuple[str, int], source: Source, *, publish: bool) -> str:
    """Verify exactly what Rust serves, with no republish after restart."""
    if publish:
        udp.sendto(source.publication(), endpoint)
        if _await_ack(udp, endpoint, source.target, time.monotonic() + 10) is None:
            raise TimeoutError("The isolated index did not acknowledge the source")
    request = b"\xe4\x34" + source.target + struct.pack("<HQ", 0, len(source.payload))
    udp.sendto(request, endpoint)
    deadline = time.monotonic() + 10
    while (remaining := deadline - time.monotonic()) > 0:
        udp.settimeout(remaining)
        packet, addr = udp.recvfrom(65536)
        if addr == endpoint and packet[:2] == b"\xe4\x3b":
            return source.verify_reply(packet)
    raise TimeoutError("No matched source response from the Rust Kad index")

def matched_reader_lookup(rows, reader: str, source: Source, digest: str) -> dict:
    """Join the real reader's exact target and size to the restored index's response."""
    pending = None
    for row in rows:
        if row["family"] != "kad_udp" or row["event"] != "packet" or row["keys"].get("peer") != reader:
            continue
        body = row["body"]
        frame = bytes.fromhex(body.get("decodedHex", ""))
        if frame.startswith(b"\xe4\x34" + source.target):
            pending = None
            if body.get("direction") != "recv" or body.get("outcome") != "accepted" or len(frame) != 28:
                continue
            start, size = struct.unpack_from("<HQ", frame, 18)
            if start & 0x7fff == 0 and size == len(source.payload):
                pending = row["seq"]
        elif (
            pending is not None and row["seq"] > pending
            and body.get("direction") == "send" and body.get("outcome") == "send_succeeded"
            and frame.startswith(b"\xe4\x3b" + source.node_id + source.target)
        ):
            if source.verify_reply(frame) != digest:
                raise ValueError("The reader did not receive the canonical post-restart reply")
            return {"request": pending, "reply": row["seq"], "replySha256": digest}
    raise ValueError("Missing a matched source lookup by the independent reader")



def direct_request(packet: bytes, source: Source, tcp: int, reader_hash: bytes) -> dict:
    """Check the complete OP_DIRECTCALLBACKREQ without exporting the reader's identity."""
    if len(packet) != direct_callback_probe.DIRECT_CALLBACK_REQUEST_BYTES or packet != (
        direct_callback_probe.encode_direct_callback_request(
            tcp_port=tcp, user_hash=reader_hash, connect_options=packet[-1],
        )
    ):
        raise ValueError("Wrong direct UDP callback length, opcode, reader identity or TCP port")
    return {
        "udpCallbackEndpoint": [source.host, source.udp], "callbackTcpPort": tcp,
        "callbackBytes": len(packet), "callbackSha256": hashlib.sha256(packet).hexdigest(),
    }


def verify_transfer(proof: dict, source: Source) -> None:
    """Check path-specific startup, queue grant, complete range and native file result."""
    if (
        proof.get("route") != source.route or proof.get("fileHash") != source.file_hash.hex()
        or proof.get("sourceFreeLink") is not True or proof.get("decoyContacts") != 0
        or proof.get("auxiliarySourceResults") != 0 or proof.get("receivedBytes") != len(source.payload)
        or proof.get("receivedSha256") != hashlib.sha256(source.payload).hexdigest()
    ):
        raise ValueError("Missing independent transfer of the exact source payload")
    if source.route != 6 and "udpCallbackEndpoint" in proof:
        raise ValueError("Unexpected UDP callback")
    if source.route == 1:
        if proof.get("directEndpoint") != [source.host, source.tcp] or "relayEndpoint" in proof:
            raise ValueError("Unexpected direct source endpoint")
    elif source.route == 6:
        if (
            proof.get("udpCallbackEndpoint") != [source.host, source.udp]
            or "directEndpoint" in proof or "relayEndpoint" in proof
            or proof.get("callbackBytes") != direct_callback_probe.DIRECT_CALLBACK_REQUEST_BYTES
            or proof.get("callbackTcpPort") != proof["readerTcpPort"]
            or len(proof.get("callbackSha256", "")) != 64
        ):
            raise ValueError("Wrong direct UDP callback endpoint or reader port")
    else:
        expected = buddy_callback_probe.encode_callback_request(
            buddy_id=BUDDY_ID, file_hash=source.file_hash, requester_tcp_port=proof["readerTcpPort"],
        )
        prefix = hashlib.sha256(expected).hexdigest()
        if (
            proof.get("relayEndpoint") != [source.relay_ip, source.relay_port] or "directEndpoint" in proof
            or proof.get("callbackPrefixSha256") != prefix
            or proof.get("callbackBytes") not in {len(expected), len(expected) + 21}
            or (proof["callbackBytes"] == len(expected) and proof.get("callbackSha256") != prefix)
        ):
            raise ValueError("Wrong Buddy endpoint, callback identity, file or reader port")
    frames = proof.get("trace")
    if not isinstance(frames, list) or not all(isinstance(f, dict) for f in frames):
        raise ValueError("Missing startup trace")
    inbound = [(f.get("marker"), f.get("opcode")) for f in frames if f.get("direction") == "from-downloader"]
    if source.route != 1 and inbound[:1] == [(wire.PROTO_EMULE, wire.OP_EMULEINFO)]:
        inbound = inbound[1:]
    greeting = wire.OP_HELLO if source.route == 1 else wire.OP_HELLOANSWER
    grants = [i for i, f in enumerate(frames)
              if f.get("direction") == "to-downloader" and f.get("opcode") == slots.OP_ACCEPTUPLOADREQ]
    if (
        len(inbound) < 3 or inbound[0] != (wire.PROTO_EDONKEY, greeting)
        or inbound[-1] != (wire.PROTO_EDONKEY, wire.OP_REQUESTPARTS) or len(grants) != 1
        or grants[0] <= 1 or grants[0] >= len(frames) - 1
        or frames[grants[0] - 1].get("opcode") != slots.OP_STARTUPLOADREQ
        or frames[grants[0] - 1].get("direction") != "from-downloader"
    ):
        raise ValueError("Expected HELLO, upload request, grant and part request in order")


def source_history(first, restored, reader: str, source: Source, digest: str) -> dict:
    """Require a single acknowledged publication and independent lookups across shutdown."""
    endpoint = f"{source.host}:{source.udp}"
    if reader.split(":")[0] == source.host:
        raise ValueError("The publisher cannot be its own independent reader")
    publications, acknowledgements = [], []
    for rows, restarted in ((first, False), (restored, True)):
        for row in rows:
            if row["event"] != "packet" or row["family"] != "kad_udp":
                continue
            body = row["body"]
            frame = bytes.fromhex(body.get("decodedHex", ""))
            if frame.startswith(b"\xe4\x44" + source.target) and body["direction"] == "recv":
                if (restarted or row["keys"].get("peer") != endpoint or frame != source.publication()
                        or body["outcome"] != "accepted"):
                    raise ValueError("Unexpected source publication")
                publications.append(row["seq"])
            if (not restarted and frame.startswith(b"\xe4\x4b" + source.target)
                    and row["keys"].get("peer") == endpoint and body["direction"] == "send"
                    and body["outcome"] == "send_succeeded"):
                acknowledgements.append(row["seq"])
    before = matched_reader_lookup(first, endpoint, source, digest)
    after = matched_reader_lookup(restored, endpoint, source, digest)
    transfer = matched_reader_lookup(restored, reader, source, digest)
    if (
        len(publications) != 1 or len(acknowledgements) != 1
        or not publications[0] < acknowledgements[0] < before["request"]
        or after["reply"] >= transfer["request"]
    ):
        raise ValueError("Missing ordered source publication, acknowledgement and independent lookup")
    return {
        "publish": publications[0], "ack": acknowledgements[0], "original": before,
        "recovered": after, "reader": transfer,
    }


def read_index_trace(directory: Path, pid: int):
    """Use the complete trace from the matching fixture process, including its first record."""
    paths = sorted(directory.glob("*.jsonl"))
    identities = [diag_event_runs.diag_segment_identity(path, client="rust") for path in paths]
    if (
        not identities or any(i is None or i[0] != pid for i in identities)
        or len({i[1] for i in identities}) != 1
        or [i[2] for i in identities] != list(range(len(paths)))
        or not all(path.resolve().parent == directory.resolve() for path in paths)
    ):
        raise ValueError("Expected exactly one complete Rust index process per phase")
    trace = diag_event_runs.load_exact_diag_run_snapshot(
        paths, client="rust", process_id=pid, run_id=identities[0][1],
    )
    if not trace.records or trace.records[0]["seq"] != 1:
        raise ValueError("Missing the start of the index trace")
    return trace.records


@dataclass(frozen=True)
class Index:
    bind_ip: str
    udp_port: int
    tcp_port: int
    node_id: bytes


def udp_socket(owned: ExitStack, address: str, port: int = 0) -> socket.socket:
    udp = owned.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
    udp.bind((address, port))
    return udp


def deliver(stream: socket.socket, source: Source, reader_hash: bytes) -> list[dict]:
    """Verify the native reader, then deliver only the requested file and range."""
    trace = []
    deadline = time.monotonic() + 30

    def receive():
        packet = slots._receive(stream, deadline)
        trace.append({"direction": "from-downloader", "marker": packet.marker, "opcode": packet.opcode})
        return packet

    def send(opcode: int, payload: bytes = b"") -> None:
        stream.sendall(wire.encode_frame(opcode, payload))

    if source.route == 1:
        hello = receive()
        if (hello.marker, hello.opcode, hello.payload[:17]) != (wire.PROTO_EDONKEY, slots.OP_HELLO, b"\x10" + reader_hash):
            raise ValueError("Direct HELLO did not come from the assigned native reader")
        stream.sendall(encode_hello_answer(
            user_hash=PUBLISHER, client_id=int.from_bytes(socket.inet_aton(source.host), "little"), tcp_port=source.tcp,
        ))
    else:
        stream.sendall(buddy_callback_probe.encode_hello_request(user_hash=PUBLISHER, client_id=1, tcp_port=source.tcp))
        hello = receive()
        # A classic greeting without eMule tags may elicit one EMULEINFO first.
        if (hello.marker, hello.opcode) == (wire.PROTO_EMULE, wire.OP_EMULEINFO):
            hello = receive()
        if (hello.marker, hello.opcode, hello.payload[:16]) != (wire.PROTO_EDONKEY, wire.OP_HELLOANSWER, reader_hash):
            raise ValueError(
                f"Expected native HELLOANSWER, got {hello.marker:#04x}/{hello.opcode:#04x}, "
                f"identity_match={hello.payload[:16] == reader_hash}"
            )
    grant = slots.first_grant(
        stream=stream, receive=receive, send=send, trace=trace, file_hash=source.file_hash, file_size=len(source.payload),
        file_name=FILE_NAME,
    )[0]
    stream.sendall(grant.sending_part(0, source.payload))
    return trace


def native_download(
    *, dtt, paths, args, stock_seed: Path | None, source: Source, index: Index, reader: str, seed_ips: list[str],
    listener: socket.socket, relay: socket.socket, publisher: socket.socket, decoys: list[socket.socket],
) -> dict:
    """Only Rust can return the source. The supporting indexes supply empty routing replies."""
    report = {}
    with ExitStack() as owned:
        seeds = []
        for address in seed_ips:
            seed = LocalKadPeer(address, {reader}, route_referrals=lambda _: (index,))
            owned.callback(seed.close)
            seed.node_id = index.node_id[:4] + seed.node_id[4:]
            seed.start()
            seeds.append(seed)
        ports, reader_hash, incoming, status = native_kad_rotation.start_reader(
            owned, dtt=dtt, paths=paths, args=args, reader=reader, indexes=[*seeds, index],
            file_name=FILE_NAME, file_size=len(source.payload), target_hash=source.file_hash.hex(), report=report,
            stock_seed=stock_seed,
        )
        watched = [listener, relay, *decoys]
        if source.route == 6:
            watched.append(publisher)
        expected = {1: listener, 3: relay, 6: publisher}[source.route]
        ready = select.select(watched, [], [], args.swarm_ready_timeout_seconds)[0]
        if not ready:
            raise TimeoutError(f"The native reader did not select a source. Status {status()!r}. Seeds {[s.evidence() for s in seeds]!r}")
        if ready != [expected]:
            raise ValueError("The native reader selected a decoy or an unrelated callback route")
        if source.route == 1:
            stream, peer = listener.accept()
            owned.enter_context(stream)
            if peer[0] != reader:
                raise ValueError("Direct transfer did not originate on the reader alias")
            report["directEndpoint"] = list(listener.getsockname())
        else:
            packet, peer = expected.recvfrom(65536)
            if peer != (reader, ports["client2_udp"]):
                raise ValueError("Callback did not originate on the reader UDP endpoint")
            if source.route == 6:
                if publisher.getsockname() != (source.host, source.udp):
                    raise ValueError("Expected the observed publication port")
                report.update(direct_request(packet, source, ports["client2_tcp"], reader_hash))
            else:
                expected_request = buddy_callback_probe.encode_callback_request(
                    buddy_id=BUDDY_ID, file_hash=source.file_hash, requester_tcp_port=ports["client2_tcp"],
                )
                native_kad_rotation.validate_callback(packet, expected_request, reader_hash)
                report.update(relayEndpoint=list(relay.getsockname()), callbackBytes=len(packet))
            stream = owned.enter_context(socket.create_connection(
                (reader, ports["client2_tcp"]), timeout=20, source_address=(source.host, 0),
            ))
        trace = deliver(stream, source, reader_hash)
        if source.route == 3:
            report["callbackSha256"] = hashlib.sha256(packet).hexdigest()
            report["callbackPrefixSha256"] = hashlib.sha256(expected_request).hexdigest()
        digest = hashlib.sha256(source.payload).hexdigest()
        delivery = dtt.wait_for_completed_file(
            incoming / FILE_NAME, expected_size=len(source.payload), expected_sha256=digest,
            timeout_seconds=args.swarm_ready_timeout_seconds,
        )
        if select.select(watched, [], [], 0)[0] or any(s.evidence().get("sourceResults") for s in seeds):
            raise RuntimeError("An unrelated endpoint participated in the source transfer")
        report.update(
            readerKadEndpoint=f"{reader}:{ports['client2_udp']}", readerTcpPort=ports["client2_tcp"],
            receivedBytes=delivery["size"], receivedSha256=delivery["sha256"], fileHash=source.file_hash.hex(),
            route=source.route, trace=trace, decoyContacts=0, auxiliarySourceResults=0,
        )
    verify_transfer(report, source)
    return report


def observe(*, dtt, paths, args, rust_repo: Path, runner_revision: str, route: int, stock_seed: Path | None) -> dict:
    """Publish once. Reuse the exact daemon profile and ports for the native read."""
    runtime = rust_client.verified_runtime_stage(rust_repo, dtt.get_workspace_output_root(), diagnostics=True)
    executable = Path(runtime["executable"])
    profile = paths.source_artifacts_dir / "rust-source-index"
    if profile.exists():
        raise ValueError("The Kad source proof requires a fresh run directory")
    with ExitStack() as owned:
        lab = native_kad_network.acquire(owned, dtt.AMULE_BROWSE_HIGH_ID_NETWORK, reader_seeds=True)
        reader, host, relay_ip, decoy_ip = lab.reader_hosts
        publisher = udp_socket(owned, host)
        listener = owned.enter_context(socket.create_server((host, 0)))
        relay = udp_socket(owned, relay_ip)
        wrong_port = udp_socket(owned, relay_ip)
        source = Source(
            route, host, listener.getsockname()[1], publisher.getsockname()[1],
            relay_ip, relay.getsockname()[1], decoy_ip, wrong_port.getsockname()[1],
        )
        decoys = [
            owned.enter_context(socket.create_server((decoy_ip, source.tcp))),
            wrong_port,
            udp_socket(owned, decoy_ip, source.decoy_port),
            udp_socket(owned, decoy_ip, source.relay_port),
        ]
        keyword = Keyword(source)
        other = udp_socket(owned, relay_ip)
        observer = udp_socket(owned, decoy_ip)
        peers = (publisher.getsockname(), other.getsockname(), observer.getsockname())
        endpoints = tuple(f"{ip}:{port}" for ip, port in peers)
        seed = LocalKadPeer(lab.reporters[0], {lab.daemon})
        owned.callback(seed.close)
        seed.start()
        server = owned.enter_context(socket.create_server((lab.daemon, 0)))
        server.settimeout(20)
        port = server.getsockname()[1]
        with socket.create_server(("127.0.0.1", 0)) as http, socket.create_server((lab.daemon, 0)) as tcp:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
                udp.bind((lab.daemon, 0))
                index = Index(lab.daemon, udp.getsockname()[1], tcp.getsockname()[1], source.node_id)
                rest_port = http.getsockname()[1]
        rust_client.write_rust_profile(
            profile, rust_repo=rust_repo, rest_addr="127.0.0.1", rest_port=rest_port, api_key=args.api_key,
            server_endpoint=f"{lab.daemon}:{port}",
            server_entry=dtt.ed2k_protocol_cases.rust_server_entry(
                dtt.ed2k_protocol_cases.PROTOCOL_CASE_MAP["plain-server-plain-clients"], lab.daemon, port,
            ),
            replace_servers=True, local_only_discovery=True,
            local_kad_seed=kad_nodes.BootstrapContact(seed.bind_ip, seed.udp_port, seed.tcp_port),
            settings={
                "network.ed2kEnabled": True, "network.kadEnabled": True,
                "network.p2p.bindIp": lab.daemon, "network.p2p.tcpPort": index.tcp_port,
                "network.p2p.udpPort": index.udp_port, "security.obfuscationEnabled": False,
            },
        )
        db = profile / rust_client.RUST_PROFILE_METADATA_FILE
        seed_id(db, source)
        settings = dict(
            dtt=dtt, paths=paths, args=args, executable=executable, profile=profile, rest_port=rest_port, server=server,
        )
        endpoint = (lab.daemon, index.udp_port)
        with running_index(**settings, phase="publication") as initial_pid:
            initial = probe(publisher, endpoint, source, publish=True)
            keyword.publish(publisher, endpoint, keyword.root)
            keyword.publish(other, endpoint, keyword.other_root)
            votes = keyword.lookup(observer, endpoint)
        # Keep the modern translated record untouched on disk. The legacy tag
        # substitution remains confined to the original direct and relay cases.
        original_row = verify_checkpoint(db, source, before_restart=route != 6)
        with running_index(**settings, phase="recovery") as next_pid:
            recovered = probe(publisher, endpoint, source, publish=False)
            if initial != recovered:
                raise RuntimeError("A clean restart changed the served Kad result")
            # No new vote until a different IP has read both restored roots.
            restored_votes = keyword.lookup(observer, endpoint)
            if votes != restored_votes:
                raise RuntimeError("A clean restart changed the served keyword votes")
            keyword.publish(other, endpoint, keyword.root)
            agreed_votes = keyword.lookup(observer, endpoint, replaced=True)
            transfer = native_download(
                dtt=dtt, paths=paths, args=args, source=source, index=index, reader=reader, stock_seed=stock_seed,
                seed_ips=lab.helpers, listener=listener, relay=relay, publisher=publisher, decoys=decoys,
            )
        diagnostics = paths.source_artifacts_dir / "diagnostics"
        before = read_index_trace(diagnostics / "publication", initial_pid)
        after = read_index_trace(diagnostics / "recovery", next_pid)
        history = source_history(before, after, transfer["readerKadEndpoint"], source, recovered)
        keywords = {
            "targetWireHex": keyword.target.hex(), "fileHash": source.file_hash.hex(),
            "publishers": endpoints[:2], "reader": endpoints[2],
            "aichRoot": keyword.root.hex(), "alternateRoot": keyword.other_root.hex(),
            "beforeRestartSha256": votes, "afterRestartSha256": restored_votes,
            "afterReplacementSha256": agreed_votes,
            "initialSeq": keyword_history(before, keyword, endpoints, restarted=False),
            "recoverySeq": keyword_history(after, keyword, endpoints, restarted=True),
        }
        reconciled_row = verify_checkpoint(db, source, before_restart=False)
        if original_row != reconciled_row:
            raise RuntimeError("Restored checkpoint does not contain the original canonical source fields")
        return {
            "sourceRevision": runtime["source"]["revision"], "rustExecutableSha256": dtt.file_sha256(executable),
            "runnerRevision": runner_revision, "cleanShutdownPids": [initial_pid, next_pid],
            "fixture": asdict(source), "history": history,
            "keywordVotes": keywords,
            "sourceReplySha256": recovered, "beforeRestartSha256": initial,
            "canonicalSavedTagsSha256": reconciled_row, "publisherEndpoint": listener.getsockname(),
            "publishedOnce": True, "historicalTagsReplayed": route != 6, "transfer": transfer,
        }
