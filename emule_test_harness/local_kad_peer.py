"""Bounded local Kad index peer and initially unbiased firewall witness.

A client learns this contact through the stock nodes.dat import facility. A positive UDP
probe is allowed only if this witness has received no prior UDP from that IP;
otherwise it reports the stock biased-test error. Its small in-memory source
index is a rendezvous for the real clients' publish and search packets. It has
no payload bytes and never initiates a download or peer transfer.
Kad UDP accepts clear and keyed requests independently of eD2K transport
obfuscation. This fixture is product workflow evidence and makes no cross-client
parity claim.
"""

from __future__ import annotations

import ipaddress
import hashlib
import select
import secrets
import socket
import struct
import threading
from collections import Counter
from collections.abc import Callable
from http.server import BaseHTTPRequestHandler, HTTPServer
from socketserver import TCPServer
from typing import Literal, NamedTuple

from .docker_ed2k_source_publisher import encode_hello_answer
from .kad_nodes import BootstrapContact, encode_nodes_dat
from .kad_fixture_envelope import decode_fixture_packet, encode_receiver_key_packet
from . import ed2k_wire

KAD_HEADER = 0xE4
FIREWALL_UDP = 0x62
USER_HASH = bytes.fromhex("b6120eb263ab40d09def36531b168590")


class _FixtureHttpServer(HTTPServer):
    def server_bind(self) -> None:
        # The fixture already owns a numeric bind address. HTTPServer's normal
        # reverse DNS lookup is unnecessary and can reach the host resolver.
        TCPServer.server_bind(self)
        self.server_name, self.server_port = self.server_address[:2]


def receive_frame(stream: socket.socket) -> tuple[int, int, bytes]:
    """Read one bounded plaintext eD2K/eMule client frame."""

    def exact(count: int) -> bytes:
        data = bytearray()
        while len(data) < count:
            chunk = stream.recv(count - len(data))
            if not chunk:
                raise EOFError("client closed its helper session")
            data.extend(chunk)
        return bytes(data)

    header = exact(6)
    length = struct.unpack_from("<I", header, 1)[0]
    if header[0] not in (0xE3, 0xC5) or not 1 <= length <= 65536:
        raise ValueError("invalid firewall-helper client frame")
    return header[0], header[5], exact(length - 1)


class StoreReferral(NamedTuple):
    """Bound endpoint and wire identity of a live private Kad index."""

    bind_ip: str
    udp_port: int
    tcp_port: int
    node_id: bytes


class LocalKadPeer:
    """Own one local TCP listener and UDP socket until explicit cleanup."""

    def __init__(
        self,
        bind_ip: str,
        allowed_peers: set[str],
        *,
        route_referrals: Callable[[bytes], tuple[LocalKadPeer, ...]] | None = None,
        node_only_referrals: bool = False,
        referral_peer: tuple[str, int] | None = None,
        firewall_reply: Literal["probe", "keyed-probe", "disconnect", "silent", "reject-hello"] = "probe",
        reported_udp_port: int | None = None,
        advertise_verify_key: bool = True,
        nodes_contacts: Callable[[], list[BootstrapContact]] | None = None,
        nodes_ids: Callable[[], list[bytes]] | None = None,
    ) -> None:
        self.bind_ip = str(ipaddress.IPv4Address(bind_ip))
        self.allowed_peers = {str(ipaddress.IPv4Address(ip)) for ip in allowed_peers}
        self._route_referrals = route_referrals
        self._node_only_referrals = node_only_referrals
        self._referral_peer = referral_peer
        self.reported_referral_port = False
        self.store_referral: StoreReferral | None = None
        self.store_referrals_sent = 0
        self._firewall_reply = firewall_reply
        self._reported_udp_port = reported_udp_port
        self._firewall_requests: list[dict[str, object]] = []
        self._udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            self._udp.bind((self.bind_ip, 0))
            self._tcp.bind((self.bind_ip, 0))
            self._tcp.listen(4)
        except Exception:
            self._udp.close()
            self._tcp.close()
            raise
        self.udp_port = self._udp.getsockname()[1]
        self.tcp_port = self._tcp.getsockname()[1]
        self.node_id = hashlib.sha256(
            f"{self.bind_ip}:{self.udp_port}".encode("ascii")
        ).digest()[:16]
        self._receiver_key = secrets.randbelow(0xFFFFFFFF) + 1
        self._advertise_verify_key = advertise_verify_key
        self._sources: dict[bytes, dict[bytes, tuple[int, bytes]]] = {}
        self._last_source_reply: bytes | None = None
        self._known_udp_ips: set[str] = set()
        self._counts: Counter[str] = Counter()
        fixture = self

        class NodesHandler(BaseHTTPRequestHandler):
            def setup(self) -> None:
                self.request.settimeout(5)
                super().setup()

            def do_GET(self) -> None:
                # The HTTP control-plane import is independent of the P2P
                # peer address selected by the seeder's bound TCP socket.
                if self.path != "/nodes.dat":
                    self.send_error(404)
                    return
                contacts = nodes_contacts() if nodes_contacts else (
                    [
                        BootstrapContact(
                            fixture.bind_ip,
                            fixture.udp_port,
                            fixture.tcp_port,
                        )
                    ]
                )
                body = encode_nodes_dat(contacts, node_ids=nodes_ids() if nodes_ids else None)
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                fixture._counts["contactImports"] += 1

            def log_message(self, _format: str, *args: object) -> None:
                pass

        try:
            self._http = _FixtureHttpServer((self.bind_ip, 0), NodesHandler)
        except Exception:
            self._udp.close()
            self._tcp.close()
            raise
        self.nodes_url = f"http://{self.bind_ip}:{self._http.server_port}/nodes.dat"
        self._stop = threading.Event()
        self._thread = threading.Thread(
            target=self._serve, daemon=True, name="kad-firewall-witness"
        )

    def start(self) -> None:
        """Start the bounded local witness thread."""

        self._thread.start()

    def send_hello(self, remote: tuple[str, int]) -> None:
        """Refresh only this native test contact's original Kad endpoint."""
        if remote[0] not in self.allowed_peers:
            raise ValueError("Kad refresh requires the selected daemon")
        message = b"\xe4\x11" + self.node_id + self.tcp_port.to_bytes(2, "little") + b"\x09\x00"
        self._udp.sendto(message, remote)

    def evidence(self) -> dict[str, object]:
        """Return counters without peer addresses or UDP verification keys."""

        shapes = []
        for target, sources in self._sources.items():
            for size, record in sources.values():
                tags = {
                    name: value
                    for name, value, _raw in ed2k_wire.decode_tag_sequence(
                        record[17:], record[16]
                    )
                }
                shapes.append(
                    {
                        "target": target.hex(),
                        "sizeBytes": size,
                        "sourceType": tags.get(0xFF),
                        "tcpPortPresent": bool(tags.get(0xFD)),
                        "udpPortPresent": bool(tags.get(0xFC)),
                        "connectOptions": tags.get(0xF3),
                        "buddyHashPresent": bool(tags.get(0xF8)),
                    }
                )
        return {
            "role": "local-kad-index-and-firewall-witness",
            "transport": "plaintext-local-fixture",
            "sourceShapes": shapes,
            "lastSourceReplyHex": self._last_source_reply.hex()
            if self._last_source_reply
            else None,
            "firewallRequestDetails": list(self._firewall_requests),
            **dict(self._counts),
        }

    def close(self) -> None:
        """Stop the thread before releasing its owned sockets."""

        self._stop.set()
        if self._thread.is_alive():
            self._thread.join(timeout=6)
        self._tcp.close()
        self._udp.close()
        self._http.server_close()
        if self._thread.is_alive():
            raise RuntimeError("Kad firewall witness did not stop")

    def _serve(self) -> None:
        while not self._stop.is_set():
            readable, _, _ = select.select(
                [self._udp, self._tcp, self._http.socket], [], [], 0.2
            )
            # Drain pre-existing UDP before accepting TCP: prior outbound UDP
            # could have opened a NAT path and must disqualify a positive probe.
            if self._udp in readable:
                self._handle_udp()
            if self._http.socket in readable:
                self._http.handle_request()
            if self._tcp in readable:
                stream, peer = self._tcp.accept()
                with stream:
                    self._counts["tcpConnections"] += 1
                    if peer[0] not in self.allowed_peers:
                        self._counts["disallowedTcpConnections"] += 1
                        continue
                    stream.settimeout(5)
                    try:
                        self._handle_tcp(stream, peer[0])
                    except (OSError, EOFError, ValueError):
                        self._counts["sessionErrors"] += 1

    def _handle_udp(self) -> None:
        try:
            packet, peer = self._udp.recvfrom(65536)
        except ConnectionResetError:
            # WHY: Windows can report a closed destination on the next UDP
            # read. Count it without killing the independent fixture thread.
            self._counts["udpResets"] += 1
            return
        if peer[0] not in self.allowed_peers:
            return
        self._known_udp_ips.add(peer[0])
        self._counts["priorUdpPackets"] += 1
        try:
            plaintext, sender_key = decode_fixture_packet(packet, self.node_id, self._receiver_key)
            if sender_key:
                self._counts["keyedRequests"] += 1
            reply = self._kad_reply(plaintext, peer)
            if reply is not None:
                if sender_key:
                    reply = encode_receiver_key_packet(
                        reply, sender_key, secrets.randbits(16),
                        sender_key=self._receiver_key if self._advertise_verify_key else 0,
                    )
                self._reply_socket(plaintext).sendto(reply, peer)
        except (ValueError, ed2k_wire.Ed2kWireError, struct.error):
            self._counts["malformedKadPackets"] += 1

    def _reply_socket(self, _request: bytes) -> socket.socket:
        """Keep replies on this contact unless a fixture explicitly rebinds."""
        return self._udp

    def _kad_reply(self, packet: bytes, peer: tuple[str, int]) -> bytes | None:
        """Handle the bounded stock Kad2 variants used by the local proof.

        Layout authority: KademliaUDPListener.cpp bootstrap/REQ/source publish/
        source search handlers, mirrored by emulebb-kad-proto packet types.
        Source result IP is always the observed publisher IP, never a supplied tag.
        """

        if len(packet) < 2 or packet[0] != KAD_HEADER:
            return None
        opcode, body = packet[1], packet[2:]
        if opcode == 0x01 and not body:
            return b"\xe4\x09" + self.node_id + struct.pack("<HBH", self.tcp_port, 9, 0)
        if opcode == 0x11 and len(body) >= 20:
            return b"\xe4\x19" + self.node_id + struct.pack("<HBB", self.tcp_port, 9, 0)
        if opcode == 0x60 and not body:
            self._counts["pongReplies"] += 1
            if peer == self._referral_peer:
                self.reported_referral_port = True
            return b"\xe4\x61" + struct.pack("<H", self._reported_udp_port or peer[1])
        if opcode == 0x21 and len(body) == 33 and body[17:] == self.node_id:
            self._counts["routingReplies"] += 1
            # WHY: A concurrent STORE lookup (0x04) must not consume the
            # one-use fresh referral reserved for the NODE lookup (0x0B).
            eligible = (
                (not self._node_only_referrals or body[0] == 0x0B)
                and (self._referral_peer is None or peer == self._referral_peer)
            )
            referrals = self._route_referrals(body[1:17]) if eligible and self._route_referrals else ()
            # A warm route may have expired by the time hashing admits the
            # first batch. Only refer the configured publisher to the index.
            index = self.store_referral
            if body[0] == 0x04 and peer == self._referral_peer and index is not None:
                referrals = (index,)
                self.store_referrals_sent += 1
            self._counts["routingReferrals"] += len(referrals)
            return b"\xe4\x29" + body[1:17] + bytes([len(referrals)]) + b"".join(
                target.node_id + struct.pack(
                    "<IHHB", int(ipaddress.IPv4Address(target.bind_ip)), target.udp_port, target.tcp_port, 9
                )
                for target in referrals
            )
        if opcode == 0x44:
            return self._store_source(body, peer[0])
        if opcode == 0x34:
            return self._search_sources(body)
        return None

    def _store_source(self, body: bytes, publisher_ip: str) -> bytes | None:
        if len(body) < 33 or len(body) > 4096 or body[32] > 63:
            raise ValueError("source publish exceeds fixture bounds")
        tags = ed2k_wire.decode_tag_sequence(body[33:], body[32])
        if any(raw[0] & 0x80 for _name, _value, raw in tags):
            raise ValueError("Kad tags require the length-prefixed name form")
        values = {name: value for name, value, _raw in tags}
        port = values.get(0xFD)
        if (
            not isinstance(values.get(0xFF), int)
            or not isinstance(port, int)
            or not 0 < port <= 65535
        ):
            raise ValueError("source publish has no type or TCP port")
        size = values.get(0x02, 0)
        if not isinstance(size, int) or not 0 <= size < 2**64:
            raise ValueError("invalid source size")
        raw_tags = [raw for name, _value, raw in tags if name != 0xFE]
        raw_tags.insert(
            0,
            b"\x03\x01\x00\xfe"
            + struct.pack("<I", int(ipaddress.IPv4Address(publisher_ip))),
        )
        target, publisher = body[:16], body[16:32]
        record = publisher + bytes([len(raw_tags)]) + b"".join(raw_tags)
        total_bytes = sum(
            len(record)
            for sources in self._sources.values()
            for _size, record in sources.values()
        )
        sources = self._sources.get(target, {})
        old_bytes = len(sources[publisher][1]) if publisher in sources else 0
        if (
            target not in self._sources
            and len(self._sources) >= 64
            or publisher not in sources
            and len(sources) >= 32
            or total_bytes - old_bytes + len(record) > 65536
        ):
            self._counts["capacityRejects"] += 1
            return None
        self._sources.setdefault(target, {})[publisher] = (size, record)
        self._counts["sourcePublishes"] += 1
        return b"\xe4\x4b" + target + b"\x01"

    def _search_sources(self, body: bytes) -> bytes:
        if len(body) == 26:
            start, size = struct.unpack_from("<HQ", body, 16)
            start &= 0x7FFF
        elif len(body) in (20, 24):
            start = 0
            size = int.from_bytes(body[16:], "little")
        else:
            raise ValueError("invalid source search")
        records = [
            record
            for stored_size, record in self._sources.get(body[:16], {}).values()
            if size == 0 or stored_size == 0 or size == stored_size
        ][start:]
        selected = []
        payload_bytes = 36
        for record in records:
            if payload_bytes + len(record) > 60000:
                break
            selected.append(record)
            payload_bytes += len(record)
        self._counts["sourceSearches"] += 1
        self._counts["sourceResults"] += len(selected)
        self._last_source_reply = (
            b"\xe4\x3b"
            + self.node_id
            + body[:16]
            + struct.pack("<H", len(selected))
            + b"".join(selected)
        )
        return self._last_source_reply

    def _keyed_probe_ports(self, internal: int, external: int) -> tuple[int, ...]:
        return tuple(dict.fromkeys(filter(None, (external, internal))))

    def _send_keyed_probe(self, packet: bytes, host: str, internal: int, port: int) -> None:
        """Deliver the encoded probe to the bound port unless using a forwarding fixture."""
        self._udp.sendto(packet, (host, internal))

    def _handle_tcp(self, stream: socket.socket, peer_ip: str) -> None:
        marker, opcode, payload = receive_frame(stream)
        if marker != 0xE3 or opcode != 0x01 or len(payload) < 23 or payload[0] != 16:
            raise ValueError("firewall helper requires a complete HELLO")
        if self._firewall_reply == "reject-hello":
            self._counts["closedBeforeRequest"] += 1
            return
        stream.sendall(
            encode_hello_answer(
                user_hash=USER_HASH,
                client_id=int.from_bytes(
                    ipaddress.IPv4Address(self.bind_ip).packed, "little"
                ),
                tcp_port=self.tcp_port,
                kad_udp_port=self.udp_port,
            )
        )
        for _ in range(16):
            marker, opcode, payload = receive_frame(stream)
            if (marker, opcode) != (0xC5, 0xA7):
                continue
            if len(payload) < 8:
                raise ValueError("truncated OP_FWCHECKUDPREQ")
            internal_port, external_port, sender_key = struct.unpack_from(
                "<HHI", payload
            )
            self._counts["firewallRequests"] += 1
            if internal_port == 0:
                self._counts["invalidRequests"] += 1
                return
            while select.select([self._udp], [], [], 0)[0]:
                self._handle_udp()
            error = int(peer_ip in self._known_udp_ips)
            self._counts["biasedRequests" if error else "unbiasedRequests"] += 1
            self._firewall_requests.append({
                "internalPort": internal_port,
                "externalPort": external_port,
                "senderKeyPresent": sender_key != 0,
                "priorUdp": bool(error),
            })
            if self._firewall_reply == "disconnect":
                self._counts["closedAfterRequest"] += 1
                stream.shutdown(socket.SHUT_WR)
                return
            if self._firewall_reply == "silent":
                self._counts["silentRequests"] += 1
                self._stop.wait(35)
                return
            if self._firewall_reply == "keyed-probe":
                if not sender_key:
                    raise ValueError("keyed fixture requires the request's sender verify key")
                for port in self._keyed_probe_ports(internal_port, external_port):
                    packet = encode_receiver_key_packet(
                        bytes([KAD_HEADER, FIREWALL_UDP, error]) + struct.pack("<H", port),
                        sender_key, secrets.randbits(16),
                    )
                    self._send_keyed_probe(packet, peer_ip, internal_port, port)
                    self._counts["keyedUdpProbeReplies"] += 1
                return
            for port in {internal_port, external_port} - {0}:
                self._udp.sendto(
                    bytes([KAD_HEADER, FIREWALL_UDP, error]) + struct.pack("<H", port),
                    (peer_ip, port),
                )
                self._counts["udpProbeReplies"] += 1
            return
        raise ValueError("helper session exceeded its packet budget")
