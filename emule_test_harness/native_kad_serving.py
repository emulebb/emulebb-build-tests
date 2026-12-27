"""Real TCP and UDP counters across two native Buddy keepalive intervals."""

from __future__ import annotations

import hashlib
import select
import socket
import struct
import time
from contextlib import ExitStack
from dataclasses import dataclass, replace

from . import buddy_callback_probe as wire, ed2k_wire, native_kad_rendezvous as relay_case, rust_local_ed2k as rest

CONNECTIONS = 40
LIMITS = {
    "network.connections.maxConnections": CONNECTIONS,
    "network.connections.maxHalfOpenConnections": 8,
}
CAPACITY = CONNECTIONS // 10
PING_ROUND = 20
ROUNDS = 2 * PING_ROUND + 1
ADDRESS_INTERVAL = 31.0
RETRY_INTERVAL = 5.0
PING = 0x9F
PONG = 0xA0
REASK_TCP = 0x9A
TRANSPORTS = (0x40, 0x80, 0xC0, None)


def identity(role: str, number: int) -> bytes:
    return hashlib.sha256(f"serving-{role}-{number}".encode()).digest()[:16]


def udp(owned, host: str):
    sock = owned.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
    sock.bind((host, 0))
    sock.settimeout(10)
    return sock


def send(transport, relay, payload: bytes):
    if transport.sendto(payload, (relay.bind_ip, relay.udp_port)) != len(payload):
        raise RuntimeError("Incomplete native Buddy datagram")


def frame(stream, opcode: int, marker: int = ed2k_wire.PROTO_EMULE):
    """Ignore only the initial optional capability exchange, never another relay."""
    for _ in range(3):
        packet = wire._recv_frame(stream)
        if (packet.marker, packet.opcode) == (marker, opcode):
            return packet
        if packet.marker != ed2k_wire.PROTO_EMULE or packet.opcode not in (
            ed2k_wire.OP_EMULEINFO, ed2k_wire.OP_EMULEINFOANSWER,
        ):
            raise ValueError(f"Unexpected Buddy frame {packet.marker:#x}/{packet.opcode:#x}, expected {opcode:#x}")
    raise ValueError("Only capability frames received")


@dataclass(frozen=True)
class Peer:
    serial: int
    address: str
    options: int | None
    buddy: bytes
    owner: bytes
    tcp: int

    @classmethod
    def create(cls, dtt, host: str, serial: int):
        return cls(serial, host, TRANSPORTS[serial % CAPACITY], identity("buddy", serial),
                   identity("owner", serial), dtt.choose_distinct_ports(host)["client2_tcp"])

    def offer(self, datagram, relay):
        request = wire.encode_find_buddy_request(buddy_id=self.buddy, client_hash=self.owner, tcp_port=self.tcp)
        send(datagram, relay, request if self.options is None else request + bytes([self.options]))

    def attach(self, owned, relay, *, datagram=None):
        if datagram is None:
            datagram = udp(owned, self.address)
        self.offer(datagram, relay)
        payload, origin = datagram.recvfrom(512)
        reply = wire.decode_find_buddy_response(payload)
        if (origin != (relay.bind_ip, relay.udp_port) or reply["tcpPort"] != relay.tcp_port
                or reply["clientHash"] != relay.user_hash.hex().upper() or reply["buddyId"] != self.buddy.hex().upper()
                or (reply["connectOptions"] or 0) & 0xC0):
            raise ValueError("Wrong FINDBUDDY owner or implied Rust transport")
        link = owned.enter_context(socket.create_connection(
            (relay.bind_ip, relay.tcp_port), source_address=(self.address, 0), timeout=10,
        ))
        link.sendall(wire.encode_hello_request(user_hash=self.owner, client_id=7 + self.serial, tcp_port=self.tcp))
        answer = wire.decode_hello_answer(frame(link, wire.OP_HELLOANSWER, ed2k_wire.PROTO_EDONKEY))
        if (answer["userHash"] != reply["clientHash"] or answer["tcpPort"] != relay.tcp_port
                or answer["clientId"] != int.from_bytes(socket.inet_aton(relay.bind_ip), "little")):
            raise ValueError("Held TCP session differs from its HighID offer")
        return link

    def packets(self, sender, step: int, classic: bool):
        """Build one native introduction and optionally the corresponding classic request."""
        address, port = sender.getsockname()
        file_hash = identity("file", step * 100 + self.serial)
        user = identity("requester", self.serial)
        body = bytes(16) + b"\xa0" + user + bytes([self.options or 0]) + file_hash
        candidate = wire._kad_uint128_wire_bytes(self.buddy, "buddy")
        # A non-public hint must not survive the intermediary.
        request = b"\xc5\x94" + candidate + body + socket.inet_aton(address) + struct.pack("<H", port)
        expected = {REASK_TCP: socket.inet_aton(address) + struct.pack("<H", port) + body}
        datagrams = [request]
        if classic:
            callback = wire.encode_callback_request(
                buddy_id=candidate if step % 4 == 0 else self.buddy, file_hash=file_hash, requester_tcp_port=port,
            )
            datagrams.append(callback)
            # Both aMule source tags and original search IDs resolve to the enrolled TCP check.
            expected[wire.OP_CALLBACK] = self.buddy + callback[18:34] + socket.inet_aton(address)[::-1] + callback[34:]
        return datagrams, expected


def receive(link, expected):
    """Both writes may race. Admit each once, on this session only."""
    due = dict(expected)
    total = 0
    for _ in range(len(due) + 2):
        packet = wire._recv_frame(link)
        if packet.marker != wire.OP_EMULEPROT:
            raise ValueError("Unexpected protocol on the held Buddy socket")
        if packet.opcode in (ed2k_wire.OP_EMULEINFO, ed2k_wire.OP_EMULEINFOANSWER):
            continue
        if due.pop(packet.opcode, None) != packet.payload:
            raise ValueError(f"Wrong or repeated relay for opcode {packet.opcode:#x}")
        total += len(packet.raw)
        if not due:
            return total
    raise ValueError("Incomplete Buddy delivery")


def keepalive(links, *, expect_pong):
    packet = bytes([wire.OP_EMULEPROT]) + ed2k_wire.encode_frame(PING)[1:]
    for link in links:
        link.sendall(packet)
    # Stock seeds the ping-pong timestamp on association and gates replies
    # for thirteen minutes. A premature reply would fail the next receive().
    if not expect_pong:
        return
    for link in links:
        if frame(link, PONG).payload:
            raise ValueError("Unexpected Buddy keepalive body")


def coherent(state, *, callbacks, introductions, octets, replaced, duplicates, incompatible, malformed):
    """Require the wire and REST totals to converge without silently losing a slot."""
    if not state:
        return None
    counts = state["rendezvous"]
    if state["capacity"] != CAPACITY or state["available"] or state["admitted"] != CAPACITY + replaced:
        raise ValueError("Capacity or ownership changed without the expected replacement")
    for name in ("hints", "punches", "failures", "expired"):
        if counts[name]:
            raise ValueError(f"Unexpected {name} on the local test addresses")
    if any(state[field] for field in ("expired", "dropped", "limited", "reasks")) or counts["refused"]:
        raise ValueError(f"Unexpected drops or cross-accounting {state}")
    expected = {
        "received": introductions + replaced + duplicates + incompatible + malformed,
        "queued": introductions, "written": introductions, "unknown": replaced,
        "limited": duplicates, "incompatible": incompatible, "malformed": malformed,
    }
    for name, value in expected.items():
        if counts[name] > value:
            raise ValueError(f"Unexpected {name} count {counts[name]}, expected {value}")
        if counts[name] < value:
            return None
    delivered = (state["callbacks"], state["written"], state["forwardedBytes"])
    if delivered != (callbacks, callbacks + introductions, octets):
        if delivered[1] < callbacks + introductions:
            return None
        raise ValueError(f"Wrong write or byte totals {delivered}")
    return state


def run(*, dtt, lab, relay, base, key, process):
    """Observe two upstream ten-minute keepalive intervals on a constrained daemon."""
    import psutil

    measured = psutil.Process(process.pid)
    cpu = measured.cpu_affinity()[0]
    measured.cpu_affinity([cpu])

    def snapshot():
        usage = measured.cpu_times()
        return {"cpuSeconds": round(usage.user + usage.system, 3), "rssBytes": measured.memory_info().rss,
                "handles": measured.num_handles(), "threads": measured.num_threads()}

    def wait_for(check, why):
        return rest.wait_for(check, timeout_seconds=15, interval_seconds=0.2, description=why, retry_exceptions=())

    def status(count=CAPACITY):
        return relay_case.serving(base, key, count)

    def shared_endpoint():
        return rest.shared_port_evidence(
            rest.request_json(base, "GET", "/api/v1/status", key), relay.bind_ip, relay.tcp_port,
        )

    with ExitStack() as owned:
        shared = shared_endpoint()
        peers = [Peer.create(dtt, address, i) for i, address in enumerate(lab.reader_hosts[:CAPACITY])]
        links = [peer.attach(owned, relay) for peer in peers]
        first = wait_for(status, "four active native Buddy sockets")
        if first["capacity"] != CAPACITY:
            raise RuntimeError(f"Wrong effective serving budget {first}")
        # Make the same daemon sustain all four roles, exceeding capacity on the fifth.
        extra = Peer.create(dtt, lab.reader_hosts[CAPACITY], CAPACITY)
        overflow = udp(owned, extra.address)
        extra.offer(overflow, relay)

        def refused():
            data = status()
            if data and data["refused"] > first["refused"]:
                return data
            return None

        wait_for(refused, "capacity refusal retaining four owners")
        if select.select([overflow], [], [], 0)[0]:
            raise ValueError("Excess FINDBUDDY received a reply")
        requesters = [udp(owned, address) for address in lab.helpers[1:CAPACITY + 1]]
        stale = udp(owned, lab.helpers[0])
        start = time.monotonic()
        observations = [snapshot()]
        total = {"callbacks": 0, "introductions": 0, "octets": 0, "replaced": 0,
                 "duplicates": 0, "incompatible": 0, "malformed": 0}
        timings = []
        for step in range(ROUNDS):
            if step:
                time.sleep(max(0, next_round - time.monotonic()))
            next_round = time.monotonic() + ADDRESS_INTERVAL
            if step == PING_ROUND:
                keepalive(links, expect_pong=False)
            if step == 2:
                # A QUIC-only association cannot serve an explicit uTP-only request.
                opposite = replace(peers[0], options=0x80)
                send(stale, relay, opposite.packets(stale, step, False)[0][0])
                total["incompatible"] += 1
            if step == 4:
                # Keep the zero file marker and rendezvous opcode, truncate the requester.
                send(stale, relay, peers[0].packets(stale, step, False)[0][0][:36])
                total["malformed"] += 1
            if step in (7, 14):
                old = peers[-1]
                links[-1].close()
                wait_for(lambda: status(CAPACITY - 1), "retirement of just one Buddy")
                total["replaced"] += 1
                new = Peer.create(dtt, old.address, old.serial + CAPACITY)
                peers[-1] = new
                links[-1] = new.attach(owned, relay)
                wait_for(status, "new owner on the same address")
                # The revoked ID must no longer address the replacement.
                send(stale, relay, old.packets(stale, step, False)[0][0])
            for attempt in range(3):
                if attempt:
                    time.sleep(RETRY_INTERVAL)
                need = []
                began = time.monotonic()
                for peer, sender in zip(peers, requesters, strict=True):
                    packets, expected = peer.packets(sender, step, attempt == 0 and step % 2 == 0)
                    for packet in packets:
                        send(sender, relay, packet)
                    if attempt == 0:
                        send(sender, relay, packets[0])
                        total["duplicates"] += 1
                    total["callbacks"] += wire.OP_CALLBACK in expected
                    total["introductions"] += 1
                    need.append(expected)
                for link, expected in zip(links, need, strict=True):
                    total["octets"] += receive(link, expected)
                timings.append(round(time.monotonic() - began, 4))
            last = wait_for(lambda: coherent(status(), **total), "matching Buddy byte and delivery counts")
            if select.select([*links, *requesters, overflow, stale], [], [], 0)[0]:
                raise ValueError("Unsolicited packet or closed socket outside the selected round")
            observations.append(snapshot())
        keepalive(links, expect_pong=True)
        elapsed = time.monotonic() - start
        if elapsed < 1200 or measured.cpu_affinity() != [cpu]:
            raise RuntimeError("Missing two keepalive intervals under one logical CPU")
        if shared_endpoint() != shared:
            raise ValueError("Listener changed during shared-port service")
        rest.request_json(base, "POST", "/api/v1/app/shutdown", key, {"confirmShutdown": True})
        if process.wait(timeout=60) != 0:
            raise RuntimeError("Unclean shutdown with active Buddy sessions")
        for link in links:
            if link.recv(1):
                raise ValueError("Unexpected trailing payload during shutdown")
    return {"sharedEndpoint": shared, "rounds": ROUNDS, "seconds": round(elapsed, 3), "logicalCpus": 1,
            "connectionLimit": CONNECTIONS, "halfOpenLimit": LIMITS["network.connections.maxHalfOpenConnections"],
            "capacityRefused": True, "totals": total, "last": last, "keepaliveRounds": 2, "pongs": CAPACITY, "cleanShutdown": True,
            "maxBatchSeconds": max(timings), "initial": observations[0], "final": observations[-1],
            "peakSampled": {field: max(row[field] for row in observations) for field in observations[0]}}
