"""Private eD2K and NAT-PMP witnesses in the controlled OpenVPN namespace."""

from __future__ import annotations

import argparse
from contextlib import ExitStack, nullcontext
from dataclasses import dataclass
from ipaddress import IPv4Address
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import secrets
import socketserver
import struct
from threading import Lock, Thread
import time

from . import ed2k_wire
from .kad_nodes import BootstrapContact, encode_nodes_dat, write_nodes_dat
from .local_kad_peer import LocalKadPeer
from .native_kad_admission import observe_endpoint_ping
from .nat_pmp_gateway import NatPmpGateway, SERVICE_PORT, TCP_MAPPING, UDP_MAPPING

SERVER_NAME = "server.gluetun.test"
NODES_PORT = 8089
SERVER_QUESTION = b"\x06server\x07gluetun\x04test\x00\x00\x01\x00\x01"
LEASE_PORTS = (45678, 45679, 45680)
# Fixed, private listener. Only the isolated gateway knows these three
# TEST-NET translations. The last two tunnels reuse the public port.
GATEWAY_TARGETS = {
    "10.77.0.240": ("198.51.100.7", 45679),
    "10.77.0.241": ("198.51.100.8", 45680),
    "10.77.0.242": ("198.51.100.9", 45680),
    "10.77.0.243": ("198.51.100.10", 45680),
}
GATEWAY_LOCAL_PORT = 45678
KAD_ADDRESSES = tuple(f"10.77.0.{suffix}" for suffix in range(2, 12))
TRANSFER_NAME = "vpn-recovery.bin"
TRANSFER_PORT = 4680
TRANSFER_HOSTS = {"10.77.0.240": LEASE_PORTS[1], "10.77.0.241": LEASE_PORTS[2]}

# Only the disposable OpenVPN gateway owns these addresses. The reader
# receives public hints only. Each translated destination has a private socket.
SHARED_READER = "10.77.0.240"
SHARED_IP, READER_PORT = GATEWAY_TARGETS[SHARED_READER]
SHARED_WITNESS = "10.77.0.12"


@dataclass(frozen=True)
class SharedSource:
    """One listener, the identity it must prove and a distinct single-block file."""

    role: str
    host: str
    port: int
    private_port: int
    user_hash: bytes
    variant: int

    @property
    def hint(self) -> str:
        # aMule bit 7 declares the following hash. The fixture offers clear TCP.
        return f"{self.host}:{self.port}:128:{self.user_hash.hex()}"

    @property
    def name(self) -> str:
        return f"shared-{self.role}.bin"


HAIRPIN = SharedSource("hairpin", SHARED_IP, GATEWAY_LOCAL_PORT, 4680, b"shared-exit-peer", 1)
OFF_EXIT = SharedSource("off-exit", "203.0.113.20", GATEWAY_LOCAL_PORT, 4681, HAIRPIN.user_hash, 2)
SIBLING = SharedSource("sibling", SHARED_IP, 45681, 4682, b"other-exit-peer!", 3)
SHARED_SOURCES = (HAIRPIN, OFF_EXIT, SIBLING)


def _empty_source_replies(incoming, outgoing) -> None:
    """Keep discovery responsive without introducing alternatives to the link hints."""
    replies = {ed2k_wire.OP_GETSOURCES: ed2k_wire.OP_FOUNDSOURCES,
               ed2k_wire.OP_GETSOURCES_OBFU: ed2k_wire.OP_FOUNDSOURCES_OBFU}
    while header := incoming.read(5):
        length = int.from_bytes(header[1:], "little")
        if len(header) != 5 or not 1 <= length <= ed2k_wire.MAX_FRAME_BYTES:
            raise ed2k_wire.Ed2kWireError("Invalid shared server frame length")
        frame = ed2k_wire.decode_frame_bytes(header + incoming.read(length))
        if frame.opcode in replies:
            if len(frame.payload) < 16:
                raise ed2k_wire.Ed2kWireError("Missing shared source request hash")
            outgoing.write(ed2k_wire.encode_frame(replies[frame.opcode], frame.payload[:16] + b"\0"))


def _serve_shared(stream, target: SharedSource, downloader: bytes | None, record, release: Path) -> None:
    """Require a translated reader, its login identity and a whole, requested block."""
    from . import native_slot_recycle as slots
    from .docker_ed2k_source_publisher import encode_hello_answer

    if stream.getpeername()[0] != SHARED_IP or stream.getsockname() != (SHARED_WITNESS, target.private_port):
        raise ed2k_wire.Ed2kWireError("Shared listener reached outside its translation")
    deadline = time.monotonic() + 45

    def receive():
        return slots._receive(stream, deadline)

    def send(opcode, data=b""):
        stream.sendall(ed2k_wire.encode_frame(opcode, data))

    hello = receive()
    if ((hello.marker, hello.opcode) != (ed2k_wire.PROTO_EDONKEY, slots.OP_HELLO)
            or len(hello.payload) < 23 or hello.payload[0] != 16 or not downloader or downloader == bytes(16)
            or hello.payload[1:17] != downloader or int.from_bytes(hello.payload[21:23], "little") != READER_PORT):
        raise ed2k_wire.Ed2kWireError("Shared reader did not preserve its login identity and translated port")
    stream.sendall(encode_hello_answer(
        user_hash=target.user_hash, client_id=int.from_bytes(IPv4Address(target.host).packed, "little"),
        tcp_port=target.port,
    ))
    file_hash, _ = slots.fixture_identity(target.variant)
    payload = bytes([target.variant]) + slots.PAYLOAD[1:]
    part, = slots.first_grant(stream=stream, receive=receive, send=send, trace=[], file_hash=bytes.fromhex(file_hash),
                              file_size=len(payload), file_name=target.name)
    event = {"role": target.role, "hash": file_hash, "reader": SHARED_IP, "readerPort": READER_PORT,
             "target": f"{target.host}:{target.port}", "privatePort": target.private_port}
    record(dict(event, kind="sharedRequest"))
    if target == OFF_EXIT:
        # Keep this job live until the controller observes the rejected attempt
        # and checks for a repeat. A quick completion would hide a retry loop.
        while not release.exists():
            if time.monotonic() >= deadline:
                raise TimeoutError("Off-exit block was never released")
            time.sleep(0.1)
    stream.sendall(part.sending_part(0, payload))
    record(dict(event, kind="sharedBlock", sentBytes=len(payload)))


class SharedTransfer:
    """Correlate one link admission with the expected listener and delivered bytes."""

    def __init__(self, target: SharedSource, request, events, digest, report):
        from . import native_slot_recycle as slots

        self.target, self.request, self.events, self.digest = target, request, events, digest
        self.size = len(slots.PAYLOAD)
        self.file_hash, self.sha256 = slots.fixture_identity(target.variant)
        # The second job already has its independent alternative when the first
        # endpoint fails. Never add another source or restart a waiting job.
        hints = f"{HAIRPIN.hint},{target.hint}" if target == OFF_EXIT else target.hint
        link = f"ed2k://|file|{target.name}|{self.size}|{self.file_hash}|/|sources,{hints}|/"
        job = request("/downloads", {"source": {"type": "ed2k-link", "link": link}, "intent": "started"})
        self.job = job["id"]
        if not (isinstance(self.job, str) and self.job.isascii() and self.job.isdecimal()
                and len(self.job) <= 19 and 0 < int(self.job) < 2**63):
            raise RuntimeError("Expected a durable shared transfer job")
        self.proof = report[target.role] = {"jobId": self.job, "fileHash": self.file_hash, "fileBytes": self.size}
        self._validate(job)

    def _validate(self, job):
        if job["id"] != self.job or job["hash"].lower() != self.file_hash or job["sizeBytes"] != self.size:
            raise RuntimeError("Shared transfer changed job identity")
        self.proof["state"] = job["state"]

    def observed(self, *, held: bool = False) -> bool:
        """A held block and verified delivery require different, ordered wire evidence."""
        job = self.request("/downloads/" + self.job)
        self._validate(job)
        target = self.target
        rows = self.events()
        if any(row["kind"] == "sharedError" for row in rows):
            raise RuntimeError("Unexpected shared listener activity or server disconnect")
        legs = [row for row in rows if row.get("role") == target.role]
        self.proof["wire"] = legs
        kinds = [row["kind"] for row in legs]
        if kinds != ["sharedRequest", "sharedBlock"][:len(legs)] or any(
            row["hash"] != self.file_hash or row["reader"] != SHARED_IP or row["readerPort"] != READER_PORT
            or row["target"] != f"{target.host}:{target.port}" or row["privatePort"] != target.private_port
            for row in legs
        ):
            raise RuntimeError("Unexpected request order or translated endpoint")
        if held:
            if len(legs) > 1 or job["state"] == "completed" or job["payloadVerified"] is not False:
                raise RuntimeError("Off-exit data reached the job before release")
            return len(legs) == 1
        if len(legs) != 2 or job["state"] != "completed":
            return False
        delivery = job.get("delivery") or {}
        if (legs[1]["sentBytes"] != self.size or job["payloadVerified"] is not True
                or delivery.get("state") != "delivered" or delivery.get("path") != "/data/incoming/" + target.name):
            raise RuntimeError("Missing verified shared transfer delivery")
        actual = self.digest(delivery["path"])
        if actual != self.sha256:
            raise RuntimeError("Shared transfer delivered different bytes")
        self.proof["deliveredSha256"] = actual
        return True


def _bootstrap_reply(sender: LocalKadPeer, witnesses: list[LocalKadPeer]) -> bytes:
    """Answer from this witness's live neighbors, never a second seed import."""
    neighbors = [target for target in witnesses if target is not sender]
    # Stock BOOTSTRAP_RES uses the same 25-byte contacts as nodes.dat v1.
    contacts = [BootstrapContact(peer.bind_ip, peer.udp_port, peer.tcp_port) for peer in neighbors]
    records = encode_nodes_dat(contacts, node_ids=[peer.node_id for peer in neighbors])[12:]
    return b"\xe4\x09" + sender.node_id + struct.pack("<HBH", sender.tcp_port, 9, len(contacts)) + records


def _serve_download(stream, address: str, source: str, accept_identity, record) -> None:
    """Serve one head, hold a live tail request, then serve only the tail over the replacement tunnel."""
    from . import native_slot_recycle as slots

    deadline = time.monotonic() + 120
    fixture, parts = slots._fixture_hashes()

    def receive():
        return slots._receive(stream, deadline)

    def send(opcode, data=b""):
        stream.sendall(ed2k_wire.encode_frame(opcode, data))

    hello = receive()
    port = TRANSFER_HOSTS[source]
    if (len(hello.payload) < 23 or int.from_bytes(hello.payload[21:23], "little") != port
            or not accept_identity(hello.payload[1:17])):
        raise ed2k_wire.Ed2kWireError("Downloader identity or advertised port changed unexpectedly")
    slots._greet(stream, hello, address, TRANSFER_PORT)
    frame = slots.first_payload_request(stream=stream, receive=receive, send=send, trace=[],
                                        file_hash=fixture, file_name=TRANSFER_NAME, part_hashes=parts)
    resumed = source == "10.77.0.241"
    cursor = slots.PART_SIZE if resumed else 0
    end = slots.OVERLAP_PAYLOAD_BYTES if resumed else slots.PART_SIZE
    pending = False
    for _ in range(128):
        reservations = ed2k_wire.decode_requested_parts(frame, file_hash=fixture, file_size=slots.OVERLAP_PAYLOAD_BYTES)
        if not reservations:
            raise ed2k_wire.Ed2kWireError("No usable range on the controlled transfer")
        for part in reservations:
            if not resumed and part.start >= slots.PART_SIZE:
                pending = True
                continue
            if part.start != cursor or part.end > end:
                raise ed2k_wire.Ed2kWireError("Unexpected range across tunnel reassignment")
            stream.sendall(part.sending_part(cursor, (b"B" if resumed else b"A") * (part.end - cursor)))
            cursor = part.end
        if cursor == end and (resumed or pending):
            record({"kind": "transferTail" if resumed else "heldTail", "source": source, "port": port,
                    "sentBytes": slots.TAIL_SIZE if resumed else slots.PART_SIZE})
            if not resumed:
                # The tunnel may disappear without a FIN. Never deliver any tail bytes on the old route.
                try:
                    stream.recv(1)
                except OSError:
                    pass
            return
        frame = receive()
    raise ed2k_wire.Ed2kWireError("Too many request frames for the controlled transfer")


class TransferTrial:
    """One source-bearing enqueue. No re-add, manual start or reannouncement after reconnection."""

    def __init__(self, request, events, digest, report):
        from . import native_slot_recycle as slots

        self.request, self.events, self.digest = request, events, digest
        self.size = slots.OVERLAP_PAYLOAD_BYTES
        self.head = slots.PART_SIZE
        self.file_hash = slots._fixture_hashes()[0].hex()
        self.proof = report["transfer"] = {"fileHash": self.file_hash, "fileBytes": self.size}
        link = (f"ed2k://|file|{TRANSFER_NAME}|{self.size}|{self.file_hash}|/"
                f"|sources,10.77.0.1:{TRANSFER_PORT}|/")
        self.started = time.monotonic()
        created = request("/downloads", {"source": {"type": "ed2k-link", "link": link}, "intent": "started"})
        self.job = created.get("id")
        if (not isinstance(self.job, str) or not self.job.isascii() or not self.job.isdigit()
                or not 1 <= len(self.job) <= 19 or not 0 < int(self.job) < 2**63):
            raise RuntimeError("The controlled transfer needs a durable download ID")
        self.proof["jobId"] = self.job
        self.path = "/downloads/" + self.job
        self._validate(created)

    def _validate(self, job):
        if (job.get("hash", "").lower() != self.file_hash or job.get("id") != self.job
                or job.get("sizeBytes") != self.size):
            raise RuntimeError("The controlled transfer lost its original job identity")
        self.proof["lastState"] = job["state"]
        self.proof["lastReason"] = job.get("waitingReason")

    def _legs(self):
        events = [e for e in self.events() if e.get("kind") in {"transferError", "heldTail", "transferTail"}]
        self.proof["legs"] = events
        if any(e["kind"] == "transferError" for e in events):
            raise RuntimeError("The controlled source failed during tunnel recovery")
        return events

    def progress(self):
        """Record the same job independently of the Kad bootstrap verdict."""
        events = self._legs()
        job = self.request(self.path)
        self._validate(job)
        return job, events

    def held(self, *, offline=False):
        job, events = self.progress()
        if not events:
            return False
        if (len(events) != 1 or events[0]["kind"] != "heldTail" or events[0]["sentBytes"] != self.head
                or job["state"] == "completed" or job.get("payloadVerified") is not False):
            raise RuntimeError("Expected a live tail reservation with no completed delivery")
        parts = self.request(self.path + "/parts?limit=2")
        if (len(parts) != 2 or [p["index"] for p in parts] != [0, 1]
                or parts[0]["presentBytes"] != self.head or parts[0]["complete"] is not True
                or parts[1]["presentBytes"] != 0 or parts[1]["complete"] is not False):
            return False
        self.proof.setdefault("firstPartSeconds", round(time.monotonic() - self.started, 2))
        self.proof["offlineVerifiedBytes" if offline else "initialVerifiedBytes"] = self.head
        return True

    def finished(self, *, cold=False):
        job, events = self.progress()
        if [e["kind"] for e in events] != ["heldTail", "transferTail"] or job["state"] != "completed":
            return False
        delivery = job.get("delivery") or {}
        if (job.get("payloadVerified") is not True or delivery.get("state") != "delivered"
                or delivery.get("path") != "/data/incoming/" + TRANSFER_NAME):
            return False
        self.proof.setdefault("deliverySeconds", round(time.monotonic() - self.started, 2))
        checksum = self.digest(delivery["path"])
        if checksum != "7dc3b40b760e472c7c318322356cb81c19ce0f7e263ad22bb4a3b3569fbfbc9e":
            raise RuntimeError("Controlled download bytes differ after tunnel recovery")
        self.proof["coldSha256" if cold else "deliveredSha256"] = checksum
        return True



def _translated_gateway(address: str) -> NatPmpGateway:
    public_ip, public_port = GATEWAY_TARGETS[address]
    ports = {(opcode, GATEWAY_LOCAL_PORT): public_port for opcode in (TCP_MAPPING, UDP_MAPPING)}
    return NatPmpGateway(public_ip, ports, lease_seconds=30)


def serve(address: str, evidence: Path, stop: Path, *, external: bool = False, translated: bool = False,
          shared_ipv4: bool = False, shared_kad_index: bool = False) -> None:
    """Record authenticated fixture logins and finite grants for each tunnel IP."""
    if shared_ipv4 and (not translated or external):
        raise ValueError("Shared IPv4 requires the controlled NAT-PMP gateway")
    if shared_kad_index and (shared_ipv4 or not translated or external):
        raise ValueError("The Kad index requires its own controlled NAT-PMP gateway")
    clients = {f"10.77.0.{suffix}" for suffix in range(240, 244)}
    ports = {(TCP_MAPPING, 20019): 20019, (UDP_MAPPING, 20020): 20020}
    gateways = {
        client: (_translated_gateway(client) if translated else NatPmpGateway("198.51.100.7", ports, lease_seconds=30))
        for client in clients
    }
    lock = Lock()
    downloader = None

    def record(event: dict) -> None:
        with lock, evidence.open("a", encoding="ascii") as stream:
            stream.write(json.dumps(event) + "\n")

    class Login(socketserver.StreamRequestHandler):
        def handle(self) -> None:
            nonlocal downloader
            source = self.client_address[0]
            if source not in clients:
                return
            self.request.settimeout(30)
            header = self.rfile.read(5)
            if len(header) != 5 or header[0] != ed2k_wire.PROTO_EDONKEY:
                return
            length = int.from_bytes(header[1:], "little")
            if not 1 < length <= 8192:
                return
            payload = self.rfile.read(length)
            if len(payload) != length or payload[0] != ed2k_wire.OP_LOGINREQUEST:
                return
            login = ed2k_wire.decode_login_request(payload[1:])
            port = login["tcp_port"]
            target = GATEWAY_TARGETS[source] if translated else (source, port)
            if external or translated:
                # Only probe explicitly assigned fixture endpoints, never a caller-selected destination.
                if port not in LEASE_PORTS or port != target[1]:
                    record({"source": source, "kind": "unexpectedPort", "port": port})
                    return
                tcp, udp = ed2k_wire.peer_advertisement(target, secrets.token_bytes(16))
                record({"source": source, "kind": "helloAnswer", "port": tcp, "udp": udp})
                if tcp != port or udp != port:
                    return
                witness = observe_endpoint_ping(address, *target)
                record({"source": source, "kind": "inboundPong", "port": port, "witness": witness})
            high_id = int.from_bytes(IPv4Address(target[0]).packed, "little")
            if shared_ipv4:
                with lock:
                    first = downloader is None and source == SHARED_READER
                    if first:
                        downloader = bytes.fromhex(login["user_hash"])
                if not first:
                    record({"kind": "sharedError", "reason": "Unexpected server login"})
                    return
            self.wfile.write(ed2k_wire.encode_frame(ed2k_wire.OP_IDCHANGE, struct.pack("<II", high_id, 0)))
            record({"source": source, "kind": "ed2kLogin", "port": port})
            try:
                if shared_ipv4:
                    self.request.settimeout(120)
                    return _empty_source_replies(self.rfile, self.wfile)
                while not stop.exists():
                    try:
                        if not self.request.recv(4096):
                            return
                    except TimeoutError:
                        continue
            finally:
                if shared_ipv4 and not stop.exists():
                    record({"kind": "sharedError", "reason": "Reader lost the original server session"})

    class Gateway(socketserver.BaseRequestHandler):
        def handle(self) -> None:
            source = self.client_address[0]
            gateway = gateways.get(source)
            if gateway is None:
                return
            datagram, listener = self.request
            if external:
                record({"kind": "competingMapping", "source": source})
                return
            reply = gateway.reply(datagram)
            if reply is None:
                return
            listener.sendto(reply, self.client_address)
            if len(reply) == 16 and any(reply[12:]) and reply[1] in (128 + TCP_MAPPING, 128 + UDP_MAPPING):
                event = {"source": source, "kind": "tcpGrant" if reply[1] == 128 + TCP_MAPPING else "udpGrant"}
                if translated:
                    internal, assigned, lifetime = struct.unpack_from("!HHI", reply, 8)
                    _, operations = gateway.snapshot()
                    event.update(internal=internal, port=assigned, lifetime=lifetime, action=operations[-1].action)
                record(event)

    class Dns(socketserver.BaseRequestHandler):
        def handle(self) -> None:
            source = self.client_address[0]
            packet, listener = self.request
            if source not in clients or len(packet) < 12 or packet[4:6] != b"\x00\x01":
                return
            question = packet[12:12 + len(SERVER_QUESTION)]
            if question.lower() != SERVER_QUESTION:
                return
            response = (packet[:2] + bytes.fromhex("81800001000100000000") + question
                        + bytes.fromhex("c00c00010001000000000004") + IPv4Address(address).packed)
            listener.sendto(response, self.client_address)
            record({"source": source, "kind": "discoveryDns"})

    class Ed2kFixture(socketserver.ThreadingTCPServer):
        daemon_threads = True

    # Keep the reader's user hash in memory only.
    remaining = dict(TRANSFER_HOSTS)

    class SharedFile(socketserver.StreamRequestHandler):
        def handle(self) -> None:
            target = shared_listeners[self.server.server_address]
            try:
                _serve_shared(self.request, target, downloader, record, evidence.with_name("release-off-exit"))
            except (OSError, ed2k_wire.Ed2kWireError, ValueError) as error:
                record({"kind": "sharedError", "role": target.role, "reason": str(error)[:120]})

    class Source(socketserver.StreamRequestHandler):
        def handle(self) -> None:
            source = self.client_address[0]

            def accept_identity(identity):
                nonlocal downloader
                with lock:
                    if source == "10.77.0.240" and identity != bytes(16):
                        downloader = identity
                    return identity == downloader

            try:
                _serve_download(self.request, address, source, accept_identity, record)
            except (OSError, ed2k_wire.Ed2kWireError) as error:
                record({"kind": "transferError", "source": source, "reason": str(error)[:120]})

    class PrivateFile(Ed2kFixture):
        def verify_request(self, request, client_address):
            source = client_address[0]
            if remaining.pop(source, None) is None:
                record({"kind": "transferError", "source": source, "reason": "unexpected connection"})
                return False
            return True

    witnesses = []

    class KadWitness(LocalKadPeer):
        def _kad_reply(self, packet: bytes, peer: tuple[str, int]) -> bytes | None:
            if (external or translated) and packet == b"\xe4\x01":
                reply = _bootstrap_reply(self, witnesses)
            else:
                reply = super()._kad_reply(packet, peer)
            if reply is not None and reply[1] in (0x09, 0x29):
                record({"source": peer[0], "kind": "kadExchange", "port": peer[1],
                        "responder": self.bind_ip, "reply": reply[1]})
            return reply

    class Nodes(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            if self.path != "/nodes.dat" or self.client_address[0] not in clients:
                self.send_error(404)
                return
            try:
                payload = evidence.with_name("nodes.dat").read_bytes()
            except FileNotFoundError:
                self.send_error(404)
                return
            self.send_response(200)
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
            record({"source": self.client_address[0], "kind": "nodesDownload"})

    with (ExitStack() as kad, ExitStack() as shared,
          (nullcontext() if shared_kad_index else Ed2kFixture((address, 4661), Login)) as ed2k,
          socketserver.UDPServer((address, SERVICE_PORT), Gateway) as nat,
          socketserver.UDPServer((address, 53), Dns) as dns,
          ThreadingHTTPServer((address, NODES_PORT), Nodes) as nodes,
          (PrivateFile((address, TRANSFER_PORT), Source) if external else nullcontext()) as payload):
        peers = []
        for bind_ip in KAD_ADDRESSES:
            peer = KadWitness(bind_ip, clients)
            kad.callback(peer.close)
            witnesses.append(peer)
            peers.append(BootstrapContact(bind_ip, peer.udp_port, peer.tcp_port))
        for peer in witnesses:
            peer.start()
        write_nodes_dat(evidence.with_name("nodes.dat"), peers)
        servers = (nat, dns, nodes) if shared_kad_index else (ed2k, nat, dns, nodes)
        index_phases = []
        if shared_kad_index:
            from .gluetun_kad_index import PHASES, run_phase

            index_phases = list(PHASES)
        if external:
            servers += (payload,)
        if shared_ipv4:
            shared_listeners = {(SHARED_WITNESS, source.private_port): source for source in SHARED_SOURCES}
            servers += tuple(shared.enter_context(Ed2kFixture(endpoint, SharedFile)) for endpoint in shared_listeners)
        threads = [Thread(target=server.serve_forever, kwargs={"poll_interval": 0.2}) for server in servers]
        for thread in threads:
            thread.start()
        try:
            record({"kind": "ready"})
            kad_running = True
            while not stop.exists():
                if index_phases and evidence.with_name("index-" + index_phases[0]).exists():
                    run_phase(index_phases.pop(0), (SHARED_IP, READER_PORT), record)
                if kad_running and evidence.with_name("stop-kad").exists():
                    kad.close()
                    kad_running = False
                    record({"kind": "kadStopped"})
                time.sleep(0.2)
        finally:
            for server in servers:
                server.shutdown()
            for thread in threads:
                thread.join()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--address", choices=("10.77.0.1",), required=True)
    parser.add_argument("--evidence", type=Path, required=True)
    parser.add_argument("--stop", type=Path, required=True)
    owner = parser.add_mutually_exclusive_group()
    owner.add_argument("--external", action="store_true")
    owner.add_argument("--translated", action="store_true")
    control = parser.add_mutually_exclusive_group()
    control.add_argument("--shared-ipv4", action="store_true")
    control.add_argument("--shared-kad-index", action="store_true")
    args = parser.parse_args()
    serve(args.address, args.evidence, args.stop, external=args.external, translated=args.translated,
          shared_ipv4=args.shared_ipv4, shared_kad_index=args.shared_kad_index)


if __name__ == "__main__":
    main()
