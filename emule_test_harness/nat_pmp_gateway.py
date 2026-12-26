"""A controllable NAT-PMP router fixture for isolated daemon qualification."""

from __future__ import annotations

import ipaddress
import socket
import struct
import threading
import time
from dataclasses import dataclass
from typing import Callable

UDP_MAPPING = 1
TCP_MAPPING = 2
SERVICE_PORT = 5351
OUT_OF_RESOURCES = 4
UNSUPPORTED_VERSION = 1
_MAPPING_REQUEST = struct.Struct("!BBHHHI")
_RESPONSE_HEADER = struct.Struct("!BBHI")
_MAPPING_REPLY = struct.Struct("!HHI")


@dataclass(frozen=True)
class Grant:
    external_port: int
    expires_at: float


@dataclass(frozen=True)
class MappingOperation:
    opcode: int
    internal_port: int
    action: str
    elapsed_seconds: float


class NatPmpGateway:
    """Serve short, translated grants to one isolated client and record all mutations."""

    def __init__(
        self,
        external_ipv4: str,
        translations: dict[tuple[int, int], int],
        *,
        lease_seconds: int = 6,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.external_ipv4 = ipaddress.IPv4Address(external_ipv4)
        self.translations = dict(translations)
        if not 1 <= lease_seconds <= 60 or any(
            opcode not in (TCP_MAPPING, UDP_MAPPING)
            or not 1 <= internal <= 65535 or not 1 <= external <= 65535
            for (opcode, internal), external in translations.items()
        ):
            raise ValueError("NAT-PMP fixture requires valid translation ports and short finite grants")
        self.lease_seconds = lease_seconds
        self.clock = clock
        self._started = clock()
        self._lock = threading.Lock()
        self._refused: set[int] = set()
        self._grants: dict[tuple[int, int], Grant] = {}
        self._events: list[MappingOperation] = []

    def seed_unrelated(self, opcode: int, internal: int, external: int) -> None:
        """Retain a separate grant for the same client and transport."""
        key = (opcode, internal)
        with self._lock:
            if key in self.translations or key in self._grants:
                raise ValueError("Unrelated fixture grant must use a distinct internal port")
            self._grants[key] = Grant(external, self.clock() + 300)

    def refuse_nonzero_requests(self, refuse: bool, *, opcode: int | None = None) -> None:
        """Refuse new grants for one or both protocols, leaving live leases intact."""
        if opcode not in (None, TCP_MAPPING, UDP_MAPPING):
            raise ValueError("Only TCP or UDP mapping requests can be refused")
        protocols = (TCP_MAPPING, UDP_MAPPING) if opcode is None else (opcode,)
        with self._lock:
            if refuse:
                self._refused.update(protocols)
            else:
                self._refused.difference_update(protocols)

    def replace_assignment(self, address: str, translations: dict[tuple[int, int], int]) -> None:
        """Change the next grant on the same gateway without extending a lease."""
        ip = ipaddress.IPv4Address(address)
        with self._lock:
            if translations.keys() != self.translations.keys() or not all(
                1 <= port <= 65535 for port in translations.values()
            ):
                raise ValueError("Replacement must keep both transport identities and valid ports")
            self.translations = dict(translations)
            self.external_ipv4 = ip

    def snapshot(self) -> tuple[dict[tuple[int, int], Grant], tuple[MappingOperation, ...]]:
        with self._lock:
            self._expire(self.clock())
            return self._grants.copy(), tuple(self._events)

    def _expire(self, now: float) -> None:
        expired = [key for key, grant in self._grants.items() if grant.expires_at <= now]
        for opcode, internal in expired:
            del self._grants[opcode, internal]
            self._events.append(MappingOperation(opcode, internal, "expire", now - self._started))

    def reply(self, request: bytes) -> bytes | None:
        """Apply one request and return the exact NAT-PMP response to send."""
        now = self.clock()
        epoch = int(now - self._started)
        if request == b"\x00\x00":
            with self._lock:
                return _RESPONSE_HEADER.pack(0, 128, 0, epoch) + self.external_ipv4.packed
        if not request or len(request) < 2 or request[1] & 128:
            return None
        if request[0] != 0:
            return _RESPONSE_HEADER.pack(0, request[1] | 128, UNSUPPORTED_VERSION, epoch)
        if len(request) != _MAPPING_REQUEST.size or request[1] not in (UDP_MAPPING, TCP_MAPPING):
            return None
        _, opcode, reserved, internal, _, lifetime = _MAPPING_REQUEST.unpack(request)
        if reserved:
            return None
        key = (opcode, internal)
        status = 0
        external = 0
        granted = 0
        with self._lock:
            self._expire(now)
            if lifetime == 0:
                if internal == 0:
                    self._grants = {pair: grant for pair, grant in self._grants.items() if pair[0] != opcode}
                else:
                    self._grants.pop(key, None)
                action = "delete"
            elif opcode in self._refused or key not in self.translations:
                status = OUT_OF_RESOURCES
                action = "refuse"
            else:
                external = self.translations[key]
                granted = min(lifetime, self.lease_seconds)
                action = "renew" if key in self._grants else "grant"
                self._grants[key] = Grant(external, now + granted)
            self._events.append(MappingOperation(opcode, internal, action, now - self._started))
        return _RESPONSE_HEADER.pack(0, opcode | 128, status, epoch) + _MAPPING_REPLY.pack(
            internal, external, granted,
        )

    def serve(self, endpoint: tuple[str, int], *, client: str) -> GatewayServer:
        """Bind a UDP service, admitting only the isolated fixture client IP."""
        return GatewayServer(self, endpoint, str(ipaddress.IPv4Address(client)))


class GatewayServer:
    """Own a fixture socket and surface receive-thread failures at teardown."""

    def __init__(self, gateway: NatPmpGateway, endpoint: tuple[str, int], client: str) -> None:
        self._gateway = gateway
        self._bind_address = endpoint
        self._client = client
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._error: Exception | None = None
        self.endpoint: tuple[str, int] = endpoint

    def __enter__(self) -> GatewayServer:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as listener:
            listener.bind(self._bind_address)
            listener.settimeout(0.1)
            self.endpoint = listener.getsockname()
            worker_socket = listener.dup()
        self._thread = threading.Thread(target=self._run, args=(worker_socket,), daemon=True)
        self._thread.start()
        return self

    def __exit__(self, exc_type, exc, traceback) -> None:
        self._stop.set()
        self._thread.join(timeout=2)
        error = self._error
        if self._thread.is_alive():
            error = RuntimeError("NAT-PMP fixture did not stop")
        if error is not None:
            if exc is not None:
                exc.add_note(f"NAT-PMP fixture teardown failed: {error}")
            else:
                raise error

    def _run(self, listener: socket.socket) -> None:
        with listener:
            try:
                while not self._stop.is_set():
                    try:
                        request, sender = listener.recvfrom(1024)
                    except TimeoutError:
                        continue
                    except ConnectionResetError as error:
                        # Winsock reports the ICMP reply from a closed UDP peer
                        # to the subsequent recvfrom. The gateway socket stays live.
                        if getattr(error, "winerror", None) != 10054:
                            raise
                        continue
                    if sender[0] != self._client:
                        continue
                    response = self._gateway.reply(request)
                    if response is not None:
                        listener.sendto(response, sender)
            except Exception as error:
                self._error = error
