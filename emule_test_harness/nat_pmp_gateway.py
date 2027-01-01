"""A controllable NAT-PMP or PCP v2 router for isolated daemon qualification."""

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
NAT_PMP = "nat_pmp_v0"
PCP_V2 = "pcp_v2"
_NOT_AUTHORIZED = 2
_MAPPING_REQUEST = struct.Struct("!BBHHHI")
_RESPONSE_HEADER = struct.Struct("!BBHI")
_MAPPING_REPLY = struct.Struct("!HHI")
_PCP_HEADER = struct.Struct("!BBxBII12x")
_PCP_MAP = struct.Struct("!12sB3xHH16s")


@dataclass(frozen=True)
class Grant:
    external_port: int
    expires_at: float
    nonce: bytes | None = None


@dataclass(frozen=True)
class MappingOperation:
    opcode: int
    internal_port: int
    action: str
    elapsed_seconds: float
    epoch: int
    external_port: int = 0
    lifetime: int = 0
    result_code: int = 0


class NatPmpGateway:
    """Serve short, translated grants to one isolated client and record all mutations."""

    def __init__(
        self,
        external_ipv4: str,
        translations: dict[tuple[int, int], int],
        *,
        lease_seconds: int = 6,
        udp_lease_seconds: int | None = None,
        protocol: str = NAT_PMP,
        initial_epoch: int = 0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.external_ipv4 = ipaddress.IPv4Address(external_ipv4)
        self.translations = dict(translations)
        if protocol not in (NAT_PMP, PCP_V2) or not 0 <= initial_epoch <= 0xFFFF_FFFF:
            raise ValueError("Expected a supported gateway protocol and initial epoch")
        self.protocol = protocol
        self.lease_seconds = lease_seconds
        self.udp_lease_seconds = lease_seconds if udp_lease_seconds is None else udp_lease_seconds
        if not (1 <= lease_seconds <= 60 and 1 <= self.udp_lease_seconds <= 60) or any(
            opcode not in (TCP_MAPPING, UDP_MAPPING)
            or not 1 <= internal <= 65535 or not 1 <= external <= 65535
            for (opcode, internal), external in translations.items()
        ):
            raise ValueError("Gateway fixture requires valid translation ports and short finite grants")
        self.clock = clock
        self._started = clock()
        self._booted = self._started - initial_epoch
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
            self._replace_ports(translations)
            self.external_ipv4 = ip

    def _replace_ports(self, translations: dict[tuple[int, int], int]) -> None:
        if translations.keys() != self.translations.keys() or not all(
            1 <= port <= 65535 for port in translations.values()
        ):
            raise ValueError("Replacement must keep both transport identities and valid ports")
        self.translations = dict(translations)

    def restart(self, translations: dict[tuple[int, int], int], *, refuse: int) -> None:
        """Lose all mappings and reset uptime atomically, preserving both router addresses."""
        if refuse not in (TCP_MAPPING, UDP_MAPPING):
            raise ValueError("Select the transport refused after restart")
        with self._lock:
            self._replace_ports(translations)
            self._grants.clear()
            self._refused = {refuse}
            self._booted = self.clock()
            self._events.append(MappingOperation(0, 0, "restart", self._booted - self._started, 0))

    def snapshot(self) -> tuple[dict[tuple[int, int], Grant], tuple[MappingOperation, ...]]:
        with self._lock:
            self._expire(self.clock())
            return self._grants.copy(), tuple(self._events)

    def _epoch(self, now: float) -> int:
        return int(now - self._booted) & 0xFFFF_FFFF

    def _expire(self, now: float) -> None:
        expired = [key for key, grant in self._grants.items() if grant.expires_at <= now]
        for opcode, internal in expired:
            grant = self._grants.pop((opcode, internal))
            self._events.append(MappingOperation(opcode, internal, "expire", now - self._started,
                                                 self._epoch(now), grant.external_port))

    def reply(self, request: bytes) -> bytes | None:
        """Build a response using one consistent snapshot of assignments and uptime."""
        if len(request) < 2 or request[1] & 128:
            return None
        with self._lock:
            now = self.clock()
            epoch = self._epoch(now)
            self._expire(now)
            if self.protocol == PCP_V2:
                return self._pcp_reply(request, now, epoch)
            if request == b"\x00\x00":
                self._events.append(MappingOperation(0, 0, "address", now - self._started, epoch))
                return _RESPONSE_HEADER.pack(0, 128, 0, epoch) + self.external_ipv4.packed
            if request[0] != 0:
                return _RESPONSE_HEADER.pack(0, request[1] | 128, UNSUPPORTED_VERSION, epoch)
            if len(request) != _MAPPING_REQUEST.size or request[1] not in (UDP_MAPPING, TCP_MAPPING):
                return None
            _, opcode, reserved, internal, _, lifetime = _MAPPING_REQUEST.unpack(request)
            if reserved:
                return None
            status, external, granted = self._map(opcode, internal, lifetime, now, epoch)
            return _RESPONSE_HEADER.pack(0, opcode | 128, status, epoch) + _MAPPING_REPLY.pack(
                internal, external, granted,
            )

    def _pcp_reply(self, request: bytes, now: float, epoch: int) -> bytes | None:
        # RFC 6887 MAP uses IP protocol numbers and a 96-bit mapping nonce.
        if request[:2] != b"\x02\x01" or len(request) != _PCP_HEADER.size + _PCP_MAP.size:
            return None
        nonce, transport, internal, suggested, _ = _PCP_MAP.unpack_from(request, _PCP_HEADER.size)
        opcode = {socket.IPPROTO_TCP: TCP_MAPPING, socket.IPPROTO_UDP: UDP_MAPPING}.get(transport)
        if opcode is None or not internal:
            return None
        lifetime = int.from_bytes(request[4:8], "big")
        status, external, granted = self._map(opcode, internal, lifetime, now, epoch, nonce)
        if status:
            return _PCP_HEADER.pack(2, 129, status, 1800, epoch) + request[_PCP_HEADER.size:]
        address = ipaddress.IPv6Address(f"::ffff:{self.external_ipv4}").packed
        return _PCP_HEADER.pack(2, 129, 0, granted, epoch) + _PCP_MAP.pack(
            nonce, transport, internal, external or suggested, address,
        )

    def _map(self, opcode: int, internal: int, lifetime: int, now: float, epoch: int,
             nonce: bytes | None = None) -> tuple[int, int, int]:
        key = (opcode, internal)
        status = 0
        external = 0
        granted = 0
        if nonce is not None and key in self._grants and self._grants[key].nonce != nonce:
            status = _NOT_AUTHORIZED
            action = "refuse"
        elif lifetime == 0:
            if internal == 0:
                self._grants = {pair: grant for pair, grant in self._grants.items() if pair[0] != opcode}
            else:
                self._grants.pop(key, None)
            action = "delete"
        elif opcode in self._refused or key not in self.translations:
            status = _NOT_AUTHORIZED if nonce is not None else OUT_OF_RESOURCES
            action = "refuse"
        else:
            external = self.translations[key]
            granted = min(lifetime, self.udp_lease_seconds if opcode == UDP_MAPPING else self.lease_seconds)
            action = "renew" if key in self._grants else "grant"
            self._grants[key] = Grant(external, now + granted, nonce)
        self._events.append(MappingOperation(opcode, internal, action, now - self._started,
                                             epoch, external, granted, status))
        return status, external, granted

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
