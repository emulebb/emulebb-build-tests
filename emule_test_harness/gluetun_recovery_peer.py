"""Private eD2K and NAT-PMP witnesses in the controlled OpenVPN namespace."""

from __future__ import annotations

import argparse
from contextlib import ExitStack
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
from .kad_nodes import BootstrapContact, write_nodes_dat
from .local_kad_peer import LocalKadPeer
from .native_kad_admission import observe_endpoint_ping
from .nat_pmp_gateway import NatPmpGateway, SERVICE_PORT, TCP_MAPPING, UDP_MAPPING

SERVER_NAME = "server.gluetun.test"
NODES_PORT = 8089
SERVER_QUESTION = b"\x06server\x07gluetun\x04test\x00\x00\x01\x00\x01"
LEASE_PORTS = (45678, 45679, 45680)
KAD_ADDRESSES = tuple(f"10.77.0.{suffix}" for suffix in range(2, 12))


def serve(address: str, evidence: Path, stop: Path, *, external: bool = False) -> None:
    """Record authenticated fixture logins and finite grants for each tunnel IP."""
    clients = {f"10.77.0.{suffix}" for suffix in range(240, 244)}
    ports = {(TCP_MAPPING, 20019): 20019, (UDP_MAPPING, 20020): 20020}
    gateways = {client: NatPmpGateway("198.51.100.7", ports, lease_seconds=30) for client in clients}
    lock = Lock()

    def record(event: dict) -> None:
        with lock, evidence.open("a", encoding="ascii") as stream:
            stream.write(json.dumps(event) + "\n")

    class Login(socketserver.StreamRequestHandler):
        def handle(self) -> None:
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
            port = ed2k_wire.decode_login_request(payload[1:])["tcp_port"]
            if external:
                # Only probe explicitly assigned fixture endpoints, never a caller-selected destination.
                if port not in LEASE_PORTS:
                    record({"source": source, "kind": "unexpectedPort", "port": port})
                    return
                tcp, udp = ed2k_wire.peer_advertisement((source, port), secrets.token_bytes(16))
                record({"source": source, "kind": "helloAnswer", "port": tcp, "udp": udp})
                if tcp != port or udp != port:
                    return
                witness = observe_endpoint_ping(address, source, port)
                record({"source": source, "kind": "inboundPong", "port": port, "witness": witness})
            high_id = int.from_bytes(IPv4Address(source).packed, "little")
            self.wfile.write(ed2k_wire.encode_frame(ed2k_wire.OP_IDCHANGE, struct.pack("<II", high_id, 0)))
            record({"source": source, "kind": "ed2kLogin", "port": port})
            while not stop.exists():
                try:
                    if not self.request.recv(4096):
                        return
                except TimeoutError:
                    continue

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
                record({"source": source, "kind": "tcpGrant" if reply[1] == 128 + TCP_MAPPING else "udpGrant"})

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

    class KadWitness(LocalKadPeer):
        def _kad_reply(self, packet: bytes, peer: tuple[str, int]) -> bytes | None:
            reply = super()._kad_reply(packet, peer)
            if reply is not None and reply[1] in (0x09, 0x29):
                record({"source": peer[0], "kind": "kadExchange", "port": peer[1]})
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

    with (ExitStack() as kad,
          Ed2kFixture((address, 4661), Login) as ed2k,
          socketserver.UDPServer((address, SERVICE_PORT), Gateway) as nat,
          socketserver.UDPServer((address, 53), Dns) as dns,
          ThreadingHTTPServer((address, NODES_PORT), Nodes) as nodes):
        peers = []
        for bind_ip in KAD_ADDRESSES:
            peer = KadWitness(bind_ip, clients)
            kad.callback(peer.close)
            peer.start()
            peers.append(BootstrapContact(bind_ip, peer.udp_port, peer.tcp_port))
        write_nodes_dat(evidence.with_name("nodes.dat"), peers)
        servers = (ed2k, nat, dns, nodes)
        threads = [Thread(target=server.serve_forever, kwargs={"poll_interval": 0.2}) for server in servers]
        for thread in threads:
            thread.start()
        try:
            record({"kind": "ready"})
            kad_running = True
            while not stop.exists():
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
    parser.add_argument("--external", action="store_true")
    args = parser.parse_args()
    serve(args.address, args.evidence, args.stop, external=args.external)


if __name__ == "__main__":
    main()
