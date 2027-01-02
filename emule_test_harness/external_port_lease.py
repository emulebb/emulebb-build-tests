"""Shared provider-owned assignment fixture for host and isolated tunnel runs."""

from __future__ import annotations

import json
import secrets
import socket
import threading
import time
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from socketserver import TCPServer


class GluetunControl:
    """One read-only, loopback control route. The profile and key belong to the test."""

    PORT = 8000

    def __init__(self, resources, directory: Path, *, port: int = PORT):
        self._key = secrets.token_hex(32)
        self._lock = threading.Lock()
        self._response = 200, {"port": 0, "ports": None}
        self._last_good = None
        self._unmatched = 0
        self._polls = 0

        class Server(TCPServer):
            def server_bind(server):
                # Never share the fixed port with a real control service.
                if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
                    server.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
                super().server_bind()

        class Handler(BaseHTTPRequestHandler):
            timeout = 3

            def log_message(handler, *args):
                pass

            def do_GET(handler):
                status, reply = self._read(handler.path, handler.headers.get_all("X-API-Key"))
                data = json.dumps(reply).encode("ascii")
                handler.send_response(status)
                handler.send_header("Content-Type", "application/json")
                handler.send_header("Content-Length", str(len(data)))
                handler.end_headers()
                handler.wfile.write(data)

        server = resources.enter_context(Server(("127.0.0.1", port), Handler))
        self.port = server.server_address[1]
        key_file = directory / "gluetun-api-key"
        with key_file.open("x", encoding="ascii") as output:
            key_file.chmod(0o600)
            output.write(self._key + "\n")
        worker = threading.Thread(target=server.serve_forever, args=(0.1,), daemon=True)
        worker.start()
        resources.callback(worker.join)
        resources.callback(server.shutdown)

    def _read(self, route, keys):
        with self._lock:
            if route != "/v1/portforward" or keys != [self._key]:
                self._unmatched += 1
                return 403, {}
            self._polls += 1
            status, body = self._response
            if status == 200 and body.get("port") and body.get("ports") == [body["port"]]:
                self._last_good = time.monotonic()
            return status, body

    def reply(self, status: int, body: dict):
        with self._lock:
            self._response = status, body
            return self._last_good

    def assign(self, port: int):
        self.reply(200, {"port": port, "ports": [port]})

    def verified_polls(self, directory: Path):
        with self._lock:
            if not self._polls or self._unmatched:
                raise AssertionError("Unexpected Gluetun request or missing dedicated credential")
            for log in directory.glob("*.log"):
                if self._key.encode("ascii") in log.read_bytes():
                    raise AssertionError("Control credential reached the daemon log")
            return self._polls


def _fresh_issue_ms() -> int:
    # A route refresh retires grants through the entire sample millisecond.
    # Wait for the owner's clock instead of inventing a future issue time.
    cutoff = time.time_ns() // 1_000_000
    for _ in range(32):
        time.sleep(0.001)
        now = time.time_ns() // 1_000_000
        if now > cutoff:
            return now
    raise TimeoutError("Forwarded lease clock did not advance")


def write_assignment(directory: Path, port: int, *, validity_ms: int = 120_000, readable_in_container: bool = False) -> dict:
    """Simulate one atomic update by the external owner."""
    now = _fresh_issue_ms()
    lease = {"port": port, "issuedAtUnixMs": now, "expiresAtUnixMs": now + validity_ms}
    temporary = directory / "owner.tmp"
    temporary.write_text(json.dumps(lease), encoding="ascii")
    temporary.chmod(0o644 if readable_in_container else 0o600)
    temporary.replace(directory / "lease.json")
    return lease


def admitted_assignment(network: dict, port: int, identity: str, address: str, *, source: str = "leaseFile") -> bool:
    """Validate the grant and route before demanding any P2P service."""
    grant = network["diagnostics"]["forwardedPort"]
    binding = network["binding"]
    return (grant["source"] == source and grant["status"] == "assigned" and grant["port"] == port
            and not grant["bindConflict"] and binding["resolveResult"] == "resolved"
            and binding["activeInterfaceId"] == identity and binding["activeConfiguredAddress"] == address)


def observed_external_port(network: dict, port: int, identity: str, address: str = "127.0.0.1",
                           *, source: str = "leaseFile") -> bool:
    """Match the guarded binding and both transports with no gateway claim."""
    if not admitted_assignment(network, port, identity, address, source=source):
        return False
    diagnostics = network["diagnostics"]
    if len(diagnostics["endpoints"]) != 2:
        return False
    rows = {row["role"]: row for row in diagnostics["endpoints"]}
    return set(rows) == {"ed2k_peer_tcp", "kad_udp"} and all(
        row["localAddress"] == f"{address}:{port}" and row["advertisedPort"] == port
        and row["gatewayGrant"] is None for row in rows.values()
    )
