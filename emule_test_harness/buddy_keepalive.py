"""#740 transport experiment for lowid.buddy-callback and peer.buddy.receive-liveness.

The two ends of every association are scripted. Linux owns each TCP connection,
translation, timeout, probe and ACK. A separate HighID requester proves a return
connection and one block. These results cannot establish product parity, actual
daemon slot retirement, application wakeups or VPN behavior.
"""

from __future__ import annotations

import errno
import os
import select
import signal
import socket
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from dataclasses import dataclass, replace
from pathlib import Path

from . import (
    buddy_callback_probe as wire, ed2k_wire, native_kad_nat as nat, native_kad_serving as serving,
    native_slot_recycle as transfer,
)
from .docker_ed2k_source_publisher import encode_hello_answer
from .ed2k_file_observer import Ed2kFilePeerObserver
from .native_kad_capacity import BLOCK, CEILING
from .native_kad_interop import NativeKadPeer
from .native_kad_reask import callback
from .scripted_actions import _md4_digest

# Match buddy_liveness.rs and the served link's initial 13-minute pong gate.
PING_SECONDS = 600
RECEIVE_SECONDS = 1500
CALLBACK_SECONDS = 690
TIMEOUT_SECONDS = 1800
# The first comparison (15 s x 5) disconnected both ends during a
# recoverable three-minute outage. Preserve the 45 s and 180 s cases and
# also compare loss beyond this second retry budget in the same run.
RETRY_SECONDS = 30
RETRIES = 8
OUTAGE_START = 220
OUTAGES = {"transient": 45, "extended": 180, "prolonged": 330}
REQUESTER = "192.0.2.91"
PAYLOAD = transfer.PAYLOAD[:BLOCK]
IDLES = (0, 120, 240)
SCENARIOS = {
    "control": None, "below": 180, "near": 570, "above": 660, "ignore-acks": 180,
    **dict.fromkeys(OUTAGES), "vanished": None, "stalled": None,
}


@dataclass(frozen=True)
class Case:
    role: str
    idle: int
    scenario: str
    port: int

    @property
    def expiry(self):
        return SCENARIOS[self.scenario]

    @property
    def slots(self):
        return CEILING if self.role == "served" and self.scenario == "control" else 1


def _cases(role: str) -> list[Case]:
    base = {"acquired": 24000, "served": 25000}[role]
    return [Case(role, idle, name, base + i * len(SCENARIOS) + j)
            for i, idle in enumerate(IDLES) for j, name in enumerate(SCENARIOS)]


def _join_client(namespace: nat.Namespace) -> None:
    """Place only this dedicated socket factory thread behind its own translator."""
    namespace.prefix()  # Verify that the private holder is still alive.
    with open(f"/proc/{namespace.holder.pid}/ns/net", "rb") as target:
        if hasattr(os, "setns"):
            os.setns(target.fileno(), os.CLONE_NEWNET)
        else:
            # Python 3.10 and 3.11 guests expose setns only via the Linux C library.
            import ctypes

            if ctypes.CDLL(None, use_errno=True).setns(target.fileno(), 0):
                raise OSError(ctypes.get_errno(), "Could not enter the private LowID namespace")
    if os.readlink("/proc/thread-self/ns/net") != namespace.identity:
        raise RuntimeError("The LowID worker did not enter the private client namespace")


def _configure(modern, legacy, idle: int) -> None:
    """Apply the treatment after both identities commit, leaving the other end alone."""
    if idle not in IDLES or any(s.getsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE) for s in (legacy, modern)):
        raise ValueError("Expected an untreated Buddy socket pair and a known idle interval")
    if idle:
        options = ((socket.TCP_KEEPIDLE, idle), (socket.TCP_KEEPINTVL, RETRY_SECONDS), (socket.TCP_KEEPCNT, RETRIES))
        for option, value in options:
            modern.setsockopt(socket.IPPROTO_TCP, option, value)
        modern.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
        if (any(modern.getsockopt(socket.IPPROTO_TCP, k) != v for k, v in options)
                or modern.getsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE) != 1
                or legacy.getsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE)):
            raise RuntimeError("The kernel did not apply the requested per-socket treatment")


def _timeouts(connection, cases) -> bool:
    """Install per-flow established timeouts on the original SYN, when supported."""
    rules = ["table ip held {"]
    for ttl in sorted({c.expiry for c in cases if c.expiry}):
        rules.append(f"ct timeout idle{ttl} {{ protocol tcp; l3proto ip; policy = {{ established : {ttl} }}; }}")
    rules.append("chain assign { type filter hook prerouting priority -150; policy accept;")
    for case in cases:
        if case.expiry and case.scenario != "ignore-acks":
            rules.append(f'iifname "lan" ip saddr {connection.peer.private} ip daddr {nat.RELAY} '
                         f'tcp dport {case.port} tcp flags & syn == syn ct timeout set "idle{case.expiry}"')
    rules.extend(("}", "}"))
    try:
        connection.router.run("nft", "--file", "-", source="\n".join(rules) + "\n")
    except RuntimeError as error:
        # Some WSL kernels support NAT but omit NF_CONNTRACK_TIMEOUT. The
        # alternative is an expiring forwarding rule, identified in the report.
        if not any(s in str(error).lower() for s in ("not supported", "no such file or directory")):
            raise
        return False
    return True


def _rules(peer: nat.Endpoint, cases: list[Case], native: bool) -> str:
    """Count original links only and reject stale ACKs before loose flow pickup."""
    if peer is not nat.TARGET and peer is not nat.READER:
        raise ValueError("Expected a private translator")
    rules = [
        "add chain ip buddy observe { type filter hook prerouting priority raw; policy accept; }",
        "add chain ip buddy expired { type filter hook prerouting priority -150; policy accept; }",
        "add set ip buddy paused { type inet_service; flags timeout; size 32; }",
        "add set ip buddy lease { type inet_service; flags dynamic,timeout; timeout 660s; size 32; }",
    ]
    for case in cases:
        port = case.port
        gate = case.scenario == "ignore-acks" or (case.expiry and not native)
        if gate:
            rules.append(f"add element ip buddy lease {{ {port} timeout {case.expiry}s }}")
        if case.scenario == "vanished":
            rules.append(f"add element ip buddy paused {{ {port} timeout {TIMEOUT_SECONDS}s }}")
        for name in ("inside", "outside", "lost", "stale"):
            rules.append(f"add counter ip buddy {name}{port}")
        for interface, source, dest, key, name in (
            ("lan", peer.private, nat.RELAY, "dport", "inside"),
            ("wan", nat.RELAY, peer.outside, "sport", "outside"),
        ):
            match = f'iifname "{interface}" ip saddr {source} ip daddr {dest} tcp {key} {port}'
            prefix = f"add rule ip buddy observe {match}"
            rules.append(f"{prefix} counter name {name}{port}")
            rules.append(f"{prefix} tcp {key} @paused counter name lost{port} drop")
            if gate:
                rules.append(f"{prefix} tcp {key} != @lease counter name stale{port} drop")
                # No application data is scheduled before 600 s. The strict
                # control ignores *all* probes and pure ACKs until its 180 s expiry.
                if case.scenario != "ignore-acks":
                    rules.append(f"{prefix} update @lease {{ tcp {key} timeout {case.expiry}s }}")
            # WHY: A non-SYN packet after expiry can otherwise create a new
            # conntrack entry. Never let it masquerade as the original mapping.
            rules.append(f"add rule ip buddy expired {match} ct state != established counter name stale{port} drop")
    return "\n".join(rules) + "\n"


def _counters(connection, cases):
    counters = connection.counters()
    result = {}
    for case in cases:
        row = {}
        for name in ("inside", "outside", "lost", "stale"):
            values = counters[name + str(case.port)]
            packets, octets = values["packets"], values["bytes"]
            if (type(packets) is not int or type(octets) is not int or packets < 0
                    or octets < 40 * packets or bool(packets) != bool(octets)):
                raise ValueError("Incomplete IPv4 TCP packet counters")
            row[name] = values
        if any(row["lost"][k] + row["stale"][k] > row["inside"][k] + row["outside"][k]
               for k in ("packets", "bytes")):
            raise ValueError("Drops exceed measured IPv4 TCP traffic")
        result[case.port] = row
    return result


def _listener(owned, host, port=0):
    listener = owned.enter_context(socket.socket(socket.AF_INET, socket.SOCK_STREAM))
    listener.bind((host, port))
    listener.listen(CEILING)
    listener.settimeout(5)
    return listener


@dataclass
class Link:
    case: Case
    peer: serving.Peer
    worker: ThreadPoolExecutor
    outside: str
    udp: socket.socket
    low: socket.socket
    high: socket.socket
    sent: int = 0
    received: int = 0
    last_received: float = 0
    pong_at: float = 0
    requested: bool = False
    relayed: bool = False
    delivered: bool = False
    callback_at: float | None = None
    verified: int = 0
    failure: str | None = None
    detected: float | None = None
    passive_closed: bool = False
    private_port: int = 0
    translated_port: int = 0

    @property
    def modern(self):
        return self.low if self.case.role == "acquired" else self.high

    def close(self):
        self.low.close()
        self.high.close()


def _hello(peer):
    return wire.encode_hello_request(user_hash=peer.owner, client_id=7 + peer.serial, tcp_port=peer.tcp)


def _enroll(owned, connection, worker, case, *, replacement=None):
    """Use the normal scripted LowID enrollment and verify its translated identity."""
    listener = _listener(owned, nat.RELAY, case.port)
    udp = serving.udp(owned, nat.RELAY)
    relay = NativeKadPeer(nat.RELAY, case.port, udp.getsockname()[1], bytes(16), serving.identity("relay", case.port))
    links = []
    for index in range(case.slots):
        serial = case.port * CEILING + index
        peer = replacement or serving.Peer(
            serial, connection.peer.private, None, serving.identity("buddy", serial),
            serving.identity("owner", serial), 41000 + index,
        )
        pending = worker.submit(peer.attach, owned, relay)
        offer, origin = udp.recvfrom(512)
        if origin[0] != connection.peer.outside or offer != wire.encode_find_buddy_request(
                buddy_id=peer.buddy, client_hash=peer.owner, tcp_port=peer.tcp):
            raise ValueError("Missing the translated LowID offer")
        reply = wire.encode_find_buddy_request(buddy_id=peer.buddy, client_hash=relay.user_hash, tcp_port=case.port)
        udp.sendto(bytes([wire.OP_KADEMLIAHEADER, wire.KADEMLIA_FINDBUDDY_RES]) + reply[2:], origin)
        high, remote = listener.accept()
        owned.enter_context(high)
        high.settimeout(5)
        if remote[0] != origin[0] or wire._recv_frame(high).raw != _hello(peer):
            raise ValueError("Held HELLO and LowID offer differ")
        high.sendall(encode_hello_answer(user_hash=relay.user_hash,
                                         client_id=int.from_bytes(socket.inet_aton(nat.RELAY), "little"),
                                         tcp_port=case.port))
        low = pending.result(timeout=10)
        low.settimeout(5)
        if low.getsockname()[0] != peer.address or low.getpeername() != listener.getsockname():
            raise ValueError("The association bypassed its private translator")
        links.append(Link(case, peer, worker, remote[0], udp, low, high,
                          private_port=low.getsockname()[1], translated_port=remote[1]))
    listener.close()
    return links


def _publish(peer, address, digest):
    """Connect back from the enrolled LowID address and honor one exact grant."""
    with socket.create_connection(address, timeout=5, source_address=(peer.address, 0)) as stream:
        if stream.getsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE):
            raise ValueError("A Buddy treatment reached an ordinary transfer")
        stream.sendall(_hello(peer))
        answer = wire.decode_hello_answer(wire._recv_frame(stream))
        if (answer["tcpPort"] != address[1]
                or answer["userHash"] != transfer._fixture_user_hash(address[0]).hex().upper()
                or answer["clientId"] != int.from_bytes(socket.inet_aton(address[0]), "little")):
            raise ValueError("Unexpected return connection identity")
        deadline = time.monotonic() + 5
        part, = transfer.first_grant(
            stream=stream, receive=lambda: transfer._receive(stream, deadline),
            send=lambda op, body=b"": stream.sendall(ed2k_wire.encode_frame(op, body)), trace=[],
            file_hash=digest, file_size=len(PAYLOAD), file_name=transfer.FILE_NAME,
        )
        stream.sendall(part.sending_part(0, PAYLOAD))


@dataclass
class Requester:
    udp: socket.socket
    listener: socket.socket
    digest: bytes

    def request(self, link):
        """Deliver a third peer's Kad request independently of the held TCP path."""
        reader = NativeKadPeer(REQUESTER, self.listener.getsockname()[1], self.udp.getsockname()[1], bytes(16))
        request, payload = callback(reader, link.peer.buddy, self.digest)
        self.udp.sendto(request, link.udp.getsockname())
        if link.udp.recvfrom(512) != (request, self.udp.getsockname()):
            raise ValueError("The independent requester did not reach the enrolled relay")
        link.requested = True
        if link.failure or (link.modern is link.low and (link.case.scenario == "stalled" or link.passive_closed)):
            return
        link.high.sendall(bytes([wire.OP_EMULEPROT]) + ed2k_wire.encode_frame(wire.OP_CALLBACK, payload)[1:])
        link.relayed = True

    def receive(self, link, raw):
        """Require the original held socket, return HELLO and exact downloaded block."""
        relay = wire.decode_callback_relay(raw)
        address = relay["requesterHost"], relay["requesterTcpPort"]
        if (not link.relayed or link.delivered or relay["buddyId"] != link.peer.buddy.hex().upper()
                or relay["fileHash"] != self.digest.hex().upper() or address != self.listener.getsockname()):
            raise ValueError("Unexpected, duplicate or misdirected Buddy callback")
        link.delivered = True
        pending = link.worker.submit(_publish, link.peer, address, self.digest)
        stream, origin = self.listener.accept()
        with stream:
            stream.settimeout(5)
            hello = wire._recv_frame(stream)
            if origin[0] != link.outside or hello.raw != _hello(link.peer):
                raise ValueError("The return HELLO did not identify the enrolled LowID peer")
            transfer._greet(stream, hello, *address)
            reader = Ed2kFilePeerObserver(*origin)
            # The LowID source connected back. Use this accepted socket for
            # both requests instead of opening an independent download.
            reader.client._socket = stream
            digest = self.digest.hex()
            if not reader.start_upload(digest) or reader.request_range(digest, 0, len(PAYLOAD)) != PAYLOAD:
                raise ValueError("The callback did not deliver the exact file block")
        pending.result(timeout=5)
        link.verified = len(PAYLOAD)


def _watch(links):
    """An unresponsive application still owns an open, ACK-capable socket."""
    return {
        stream: link for link in links if not link.failure and not link.verified
        for stream in (link.low, link.high)
        if stream is link.modern or (not link.passive_closed and link.case.scenario != "stalled")
    }


def _read(link, stream, requester, elapsed):
    try:
        if not stream.recv(1, socket.MSG_PEEK):
            reason = "eof"
        else:
            frame = wire._recv_frame(stream)
            reason = None
    except OSError as error:
        if error.errno not in (errno.ETIMEDOUT, errno.ECONNRESET, errno.EPIPE):
            raise
        reason = errno.errorcode[error.errno]
    if reason:
        if stream is link.modern:
            link.failure, link.detected = reason, elapsed
            link.close()
        else:
            link.passive_closed = True
        return

    if frame.marker != wire.OP_EMULEPROT:
        raise ValueError("Unexpected protocol on the committed link")
    if stream is link.high and frame.opcode == serving.PING and not frame.payload and link.received < link.sent:
        link.received += 1
        if elapsed - link.pong_at >= 780:
            stream.sendall(bytes([wire.OP_EMULEPROT]) + ed2k_wire.encode_frame(serving.PONG)[1:])
            link.pong_at = elapsed
    elif stream is link.low and frame.opcode == serving.PONG and not frame.payload and link.pong_at:
        pass
    elif stream is link.low and frame.opcode == wire.OP_CALLBACK:
        if not CALLBACK_SECONDS <= elapsed <= CALLBACK_SECONDS + 15:
            raise ValueError("The original callback arrived outside its observation window")
        requester.receive(link, frame.raw)
        link.callback_at = elapsed
    else:
        raise ValueError("Unexpected application frame on the committed link")
    if stream is link.modern:
        link.last_received = elapsed


def _wait(links, requester, start, seconds):
    """Observe socket errors at readiness, without touching idle connections."""
    while (remaining := start + seconds - time.monotonic()) > 0:
        watched = _watch(links)
        if not watched:
            raise RuntimeError("No links left to witness the receive deadline")
        ready, _, _ = select.select(list(watched), [], [], remaining)
        for stream in ready:
            link = watched[stream]
            if not link.failure and not link.verified:
                _read(link, stream, requester, time.monotonic() - start)
    if time.monotonic() - start > seconds + 5:
        raise TimeoutError(f"Missed the {seconds} s observation boundary")


def _ping(links):
    for link in links:
        if link.failure or link.verified:
            continue
        if link.modern is link.high and (link.case.scenario == "stalled" or link.passive_closed):
            continue
        serving.keepalive([link.low], expect_pong=False)
        link.sent += 1


def _expire(links, elapsed):
    for link in links:
        if link.failure or link.verified:
            continue
        if elapsed < link.last_received + RECEIVE_SECONDS:
            raise ValueError("An active association lacks an attributable callback or failure")
        link.failure, link.detected = "receive-deadline", elapsed
        link.close()


def _evidence(case, members, idle, total):
    """Separate observed traffic, original callback, verified payload and modeled lease."""
    if len(members) != case.slots or not all(link.requested for link in members):
        raise ValueError("Missing a committed slot or third-party request")
    for name, values in idle.items():
        if any(total[name][key] < value for key, value in values.items()):
            raise ValueError("TCP observation counters moved backwards")
    quiet = [idle[name]["packets"] for name in ("inside", "outside")]
    if not case.idle and any(quiet):
        raise ValueError("Unexpected traffic during the untreated idle window")
    if case.idle and quiet[int(case.role == "served")] < case.slots:
        raise ValueError("The selected end produced no idle probe traffic")
    if case.idle and case.scenario in ("control", "above", "stalled") and min(quiet) < case.slots:
        raise ValueError("Missing bidirectional traffic during the keepalive window")
    if case.idle and case.scenario in (*OUTAGES, "vanished") and not idle["lost"]["packets"]:
        raise ValueError("No probe encountered the scheduled loss")
    expired = case.scenario == "ignore-acks" or (
        case.expiry is not None and case.expiry < PING_SECONDS and (not case.idle or case.idle > case.expiry)
    )
    if (expired or (case.expiry and any(m.failure for m in members))) and not total["stale"]["packets"]:
        raise ValueError("No rejection on the expired flow")
    results = []
    for link in members:
        if (link.delivered != bool(link.verified) or link.verified not in (0, len(PAYLOAD))
                or (link.delivered and (not link.relayed or link.failure))
                or (not link.delivered and (not link.failure or link.detected is None))):
            raise ValueError("Incomplete original connection outcome")
        if (expired or case.scenario in ("vanished", "stalled")) and link.delivered:
            raise ValueError("A dead or unresponsive route produced an original callback")
        if link.delivered and total["stale"]["packets"]:
            raise ValueError("A rejected original mapping was reused")
        if case.scenario == "stalled" and (link.failure != "receive-deadline" or link.last_received):
            raise ValueError("A kernel ACK changed the application lease")
        if case.scenario in ("control", "above") and (not link.verified or link.received != 1):
            raise ValueError("No heartbeat and verified block on a positive control")
        if case.scenario in OUTAGES and not case.idle and not link.verified:
            raise ValueError("The untreated link did not recover before its first ping")
        if case.scenario == "vanished" and case.idle and link.detected >= PING_SECONDS:
            raise ValueError("No kernel failure before the first application frame")
        start = OUTAGE_START if case.scenario in OUTAGES else 0 if case.scenario == "vanished" else None
        latency = link.detected - start if start is not None and link.detected is not None else None
        if latency is not None and latency < 0:
            raise ValueError("Socket loss preceded its controlled fault")
        results.append({
            "slot": link.peer.serial, "privatePort": link.private_port, "translatedPort": link.translated_port,
            "pingSent": link.sent, "pingReceived": link.received,
            "callbackRequested": link.requested, "relayWritten": link.relayed, "originalCallback": link.delivered,
            "originalCallbackAtSeconds": link.callback_at, "originalVerifiedBytes": link.verified,
            "failure": link.failure, "detectedAtSeconds": link.detected,
            "failureSecondsAfterLoss": latency,
            "secondsAfterNominalExpiry": link.detected - case.expiry if expired else None,
            "prematureDisconnect": bool(link.failure and case.scenario in OUTAGES),
        })
    return {
        "role": case.role, "idleSeconds": case.idle, "scenario": case.scenario, "expirySeconds": case.expiry,
        "relayPort": case.port,
        "slots": results, "idleTraffic": idle, "throughCallbackTraffic": total,
    }


def _replacement(owned, connection, old, requester):
    """A fresh scripted enrollment on a different relay port is separate evidence."""
    case = replace(old.case, port=old.case.port + 100)
    fresh, = _enroll(owned, connection, old.worker, case, replacement=old.peer)
    other = fresh.high if fresh.modern is fresh.low else fresh.low
    _configure(fresh.modern, other, case.idle)
    requester.request(fresh)
    requester.receive(fresh, wire._recv_frame(fresh.low).raw)
    fresh.close()
    return {"role": case.role, "idleSeconds": case.idle, "slot": old.peer.serial,
            "newRelayPort": case.port, "verifiedBytes": fresh.verified}


def _measure(owned, endpoints):
    requester = Requester(serving.udp(owned, REQUESTER), _listener(owned, REQUESTER), _md4_digest(PAYLOAD))
    groups, links, modes = [], [], {}
    began = time.monotonic()
    for role, connection in zip(("acquired", "served"), endpoints, strict=True):
        worker = owned.enter_context(ThreadPoolExecutor(
            max_workers=1, initializer=_join_client, initargs=(connection.client,),
        ))
        cases = _cases(role)
        modes[role] = _timeouts(connection, cases)
        for case in cases:
            links.extend(_enroll(owned, connection, worker, case))
        groups.append((connection, cases))

    def snapshot():
        return {k: v for connection, cases in groups for k, v in _counters(connection, cases).items()}

    # Let delayed ACKs from the final HELLO finish before starting idle counters.
    time.sleep(0.5)
    for connection, cases in groups:
        connection.router.run("nft", "--file", "-", source=_rules(connection.peer, cases, modes[cases[0].role]))
    start = time.monotonic()
    if start - began > 15:
        raise TimeoutError("Associations were too far apart to compare their established expiry")
    for link in links:
        _configure(link.modern, link.high if link.modern is link.low else link.low, link.case.idle)
    _wait(links, requester, start, OUTAGE_START)
    for connection, cases in groups:
        durations = ", ".join(f"{c.port} timeout {OUTAGES[c.scenario]}s" for c in cases if c.scenario in OUTAGES)
        connection.router.run("nft", "--file", "-", source=f"add element ip buddy paused {{ {durations} }}\n")

    _wait(links, requester, start, PING_SECONDS - 10)
    idle = snapshot()
    _wait(links, requester, start, PING_SECONDS)
    _ping(links)
    _wait(links, requester, start, CALLBACK_SECONDS)
    for link in links:
        requester.request(link)
    _wait(links, requester, start, CALLBACK_SECONDS + 15)
    total = snapshot()
    for link in links:
        if link.verified:
            link.close()
    _wait(links, requester, start, 2 * PING_SECONDS)
    _ping(links)
    _wait(links, requester, start, RECEIVE_SECONDS)
    _expire(links, time.monotonic() - start)
    cases = [_evidence(case, [s for s in links if s.case == case], idle[case.port], total[case.port])
             for _, group in groups for case in group]
    replacements = [_replacement(owned, connection, link, requester)
                    for connection, group in groups for link in links
                    if link.case in group and link.case.scenario == "vanished"]
    return {
        "schema": "emulebb.buddy-keepalive/1", "platform": sys.platform, "kernel": os.uname().release,
        "participants": "scripted IPv4 peers", "productDefaultChanged": False, "setupSeconds": start - began,
        "nativeConntrackTimeout": modes, "ignoreAcksControl": "fixed forwarding lease",
        "idleWindowSeconds": PING_SECONDS - 10, "pingSeconds": PING_SECONDS, "receiveSeconds": RECEIVE_SECONDS,
        "callbackAtSeconds": CALLBACK_SECONDS, "outageAtSeconds": OUTAGE_START, "outageDurations": OUTAGES,
        "retrySeconds": RETRY_SECONDS, "retryCount": RETRIES, "servedCapacity": CEILING,
        "cases": cases, "scriptedReplacements": replacements,
    }


def observe(parent: tuple[str, ...], *, profiles: Path) -> dict:
    """Run once inside the fresh, isolated Linux guest used by native_kad_nat."""
    required = ("TCP_KEEPIDLE", "TCP_KEEPINTVL", "TCP_KEEPCNT")
    if sys.platform != "linux" or not all(hasattr(socket, name) for name in required):
        raise RuntimeError("This experiment needs Linux network namespaces and per-socket TCP keepalive support")
    if signal.getitimer(signal.ITIMER_REAL) != (0, 0):
        raise RuntimeError("The private guest already owns a real-time alarm")

    def timeout(*_):
        raise TimeoutError("The private Buddy comparison exceeded its budget")

    started = time.monotonic()
    previous = signal.signal(signal.SIGALRM, timeout)
    try:
        signal.alarm(TIMEOUT_SECONDS)
        with ExitStack() as owned:
            endpoints = nat.open_lab(owned, parent, (nat.RELAY, REQUESTER), profiles=profiles, restricted=False)
            report = _measure(owned, endpoints)
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGALRM, previous)
    report["elapsedSeconds"] = time.monotonic() - started
    if report["elapsedSeconds"] > TIMEOUT_SECONDS:
        timeout()
    return report
