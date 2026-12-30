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
from . import native_server_login, native_slot_recycle as recycle

CONNECTIONS = 40
LIMITS = {
    "network.connections.maxConnections": CONNECTIONS,
    "network.connections.maxHalfOpenConnections": 8,
    # Only one source exists for each synthetic file in both measured windows.
    "transfers.maxSourcesPerFile": 1,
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


def constrain_child(env):
    """Request one runtime worker for the one-CPU case without replacing an operator setting."""
    if env.setdefault("TOKIO_WORKER_THREADS", "1") != "1":
        raise ValueError("The one-CPU Buddy comparison needs one Tokio worker")
    env["RUST_LOG"] += ",emulebb_core::persistence_owner=debug,axum::serve=trace"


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


def coherent(state, *, callbacks, introductions, octets, replaced, duplicates, incompatible, malformed,
             capacity=CAPACITY, admitted=None):
    """Require the wire and REST totals to converge without silently losing a slot."""
    if not state:
        return None
    counts = state["rendezvous"]
    expected_admitted = capacity + replaced if admitted is None else admitted
    if state["capacity"] != capacity or state["available"] or state["admitted"] != expected_admitted:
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


def _wait_for_source(listener, stream, digest: bytes, *, wait_seconds: float) -> int:
    """Answer the private server if the scheduler asks before using the file-link hint."""
    host, port = listener.getsockname()
    replies = 0
    deadline = time.monotonic() + wait_seconds
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("The downloader never connected to its serving fixture")
        ready, _, _ = select.select([stream, listener], [], [], remaining)
        if stream not in ready:
            if listener in ready:
                return replies
            continue
        _, request = native_server_login.receive_frame(stream, deadline)
        if request.opcode in (0x14, ed2k_wire.OP_OFFERFILES):
            continue
        if (request.opcode != ed2k_wire.OP_GETSOURCES
                or request.payload != ed2k_wire.encode_source_request(digest, len(recycle.PAYLOAD)) or replies):
            raise ValueError("Unexpected source request during single-source qualification")
        # Only the original listener may serve this file. The link and
        # server advertise the very same HighID and TCP port.
        body = digest + b"\x01" + socket.inet_aton(host) + struct.pack("<H", port)
        stream.sendall(ed2k_wire.encode_frame(ed2k_wire.OP_FOUNDSOURCES, body))
        replies += 1


def _serve_search(stream, term: str, digest: bytes, concurrent) -> None:
    """Run a measured round while a particular live server query awaits its reply."""
    deadline = time.monotonic() + 10
    while True:
        _, request = native_server_login.receive_frame(stream, deadline)
        if request.opcode in (0x14, ed2k_wire.OP_OFFERFILES, ed2k_wire.OP_GETSOURCES, ed2k_wire.OP_GETSOURCES_OBFU):
            # The same private login also carries list, sharing and source requests.
            continue
        if (request.opcode, request.payload) != (ed2k_wire.OP_SEARCHREQUEST, ed2k_wire.encode_search_request(term)):
            raise ValueError(f"Unexpected server request during serving comparison: {request.opcode:#x}")
        break
    offer = ed2k_wire.encode_offer_file(file_hash=digest, name=term + ".bin", size=4096)
    # Return a neutral result without another peer or a continuation page.
    page = offer[:20] + bytes(6) + offer[26:] + b"\x00"
    concurrent()
    stream.sendall(ed2k_wire.encode_frame(ed2k_wire.OP_SEARCHRESULT, page))


def _timeout_evidence(base, key):
    """Separate listener, network state and durable search reads without a second mutation."""
    result = []
    for label, path, status in (("healthz", "/healthz", 204), ("network", "/api/v1/network", 200),
                                ("headers", "/api/v1/searches?limit=1", 200)):
        try:
            rest.request_json(base, "GET", path, key if status == 200 else "",
                              timeout_seconds=2, expected_status=status)
            outcome = str(status)
        except (OSError, RuntimeError, ValueError) as error:
            outcome = type(error).__name__
        result.append(f"{label}={outcome}")
    return ", ".join(result)


def _search(base, key, stream, serial, concurrent):
    term = f"homelabcheck{serial}"
    digest = identity("search", serial)
    start = time.monotonic()
    stage = "POST /api/v1/searches"
    try:
        created = rest.request_json(base, "POST", "/api/v1/searches", key,
                                    {"query": term, "method": "server"}, expected_status=201)
        session = created["id"]
        stage = "server search packet and concurrent Buddy batch"
        _serve_search(stream, term, digest, concurrent)
    except TimeoutError as failure:
        elapsed = time.monotonic() - start
        raise TimeoutError(
            f"Queued fixture {serial}, {stage} timed out after {elapsed:.3f}s, {_timeout_evidence(base, key)}"
        ) from failure

    def completed():
        result = rest.read_search_snapshot(base, key, session)
        if result["status"] in ("queued", "running"):
            return None
        if (result["status"] != "completed" or result["resultCount"] != 1
                or [item["hash"].lower() for item in result["items"]] != [digest.hex()]):
            raise ValueError("The active server search did not receive exactly its own file")
        return result

    rest.wait_for(completed, timeout_seconds=10, interval_seconds=0.05,
                  description="exact server result while queued", retry_exceptions=())
    return {"session": session, "resultHash": digest.hex(), "seconds": round(time.monotonic() - start, 4)}


def _traffic(*, dtt, base, key, stream, profile, source, serial, concurrent, while_queued=None):
    """Keep a real download queued across an independent search and optional relay batch."""
    name = f"serving-{serial}.bin"
    expected, sha = recycle.fixture_identity(serial)
    result = {}

    def submit(link, file_hash):
        if file_hash != expected:
            raise ValueError("Wrong serving control fixture")
        try:
            result["job"] = dtt.add_download(base, key, link, expected)["jobId"]
        except TimeoutError as failure:
            raise TimeoutError(
                f"Fixture {serial} admission timed out, {_timeout_evidence(base, key)}"
            ) from failure

    def before_accept(listener, digest):
        result["sourceReplies"] = _wait_for_source(listener, stream, digest, wait_seconds=listener.gettimeout())

    def between_grants(port, owner):
        if while_queued:
            while_queued(port, owner)
        result["search"] = _search(base, key, stream, serial, concurrent)

    start = time.monotonic()
    wire_result = recycle.observe(
        source, serial, submit, file_name=name, before_accept=before_accept, between_grants=between_grants,
    )
    if wire_result["fileHash"] != expected or wire_result["sha256"] != sha or "search" not in result:
        raise ValueError("Serving control lost the queue or file identity")
    delivery = rest.wait_for_download_completed(
        base, key, result["job"], expected_hash=expected, expected_size=len(recycle.PAYLOAD),
        expected_sha256=sha, expected_delivery_path=profile / "incoming" / name, timeout_seconds=45,
    )
    return {**result, "fileHash": expected, "sha256": sha, "verifiedBytes": delivery["sizeBytes"],
            "regrantedRange": wire_result["regrantedRange"], "seconds": round(time.monotonic() - start, 4)}


def _window(start, observations, traffic):
    seconds = time.monotonic() - start
    if seconds < 1200 or len(observations) != ROUNDS + 1 or len(traffic) != 3:
        raise RuntimeError("Incomplete constrained comparison window")
    return {"seconds": round(seconds, 3), "initial": observations[0], "final": observations[-1],
            "peakSampled": {field: max(row[field] for row in observations) for field in observations[0]},
            "traffic": traffic}


def _check_pairs(controls, loaded):
    pairs = [*controls, *loaded]
    for get in (lambda row: row["job"], lambda row: row["search"]["session"], lambda row: row["sha256"]):
        if len({get(row) for row in pairs}) != 6:
            raise ValueError("Reused a file, download or search in the comparison")
    for row in pairs:
        if (row["regrantedRange"] != [recycle.PREFIX_LENGTH, len(recycle.PAYLOAD)]
                or row["verifiedBytes"] != len(recycle.PAYLOAD)):
            raise ValueError("Expected one verified file with exactly the original suffix")


def _serving_status(base, key, count, reads):
    """Keep a network timeout distinct from a slow wire peer or a failed process."""
    start = time.monotonic()
    try:
        current = relay_case.serving(base, key, count)
    except TimeoutError as failure:
        elapsed = time.monotonic() - start
        # A separate liveness observation cannot redeem the failed request.
        try:
            rest.request_json(base, "GET", "/healthz", "", timeout_seconds=2, expected_status=204)
            health = "204"
        except (OSError, RuntimeError, ValueError) as error:
            health = type(error).__name__
        raise TimeoutError(
            f"GET /api/v1/network timed out after {elapsed:.3f}s with {count} expected Buddies, "
            f"{reads['count']} prior reads, healthz={health}"
        ) from failure
    reads["count"] += 1
    reads["maxSeconds"] = max(reads["maxSeconds"], round(time.monotonic() - start, 4))
    return current


def _refused(previous, current):
    if not current or current["refused"] == previous["refused"]:
        return None
    if (current["refused"] != previous["refused"] + 1
            or any(current[k] != previous[k] for k in ("admitted", "capacity", "available", "active", "pending"))):
        raise ValueError("Expected one refusal and no other Buddy ownership change")
    return current


def _round_spacing(sent):
    """Only real first sends count towards the per-address introduction budget."""
    if len(sent) != ROUNDS:
        raise ValueError("Missing a measured introduction round")
    gaps = [current - previous for previous, current in zip(sent, sent[1:])]
    if min(gaps) <= 30:
        raise ValueError("Introductions crossed the per-address quota")
    return round(min(gaps), 4)


def snapshot_process(measured):
    import psutil

    usage = measured.cpu_times()
    sockets = measured.net_connections(kind="inet4")
    tcp = [item for item in sockets if item.type == socket.SOCK_STREAM]
    return {"cpuSeconds": round(usage.user + usage.system, 3), "rssBytes": measured.memory_info().rss,
            "handles": measured.num_handles(), "threads": measured.num_threads(),
            "tcpSockets": len(tcp), "udpSockets": len(sockets) - len(tcp),
            "established": sum(item.status == psutil.CONN_ESTABLISHED for item in tcp)}


def run(*, dtt, lab, relay, base, key, process, stream, profile):
    """Compare idle serving capacity and four active slots on one CPU across two keepalives each."""
    import psutil

    measured = psutil.Process(process.pid)
    cpu = measured.cpu_affinity()[0]
    measured.cpu_affinity([cpu])

    def snapshot():
        return snapshot_process(measured)

    def wait_for(check, why):
        return rest.wait_for(check, timeout_seconds=15, interval_seconds=0.2, description=why, retry_exceptions=())

    reads = {"count": 0, "maxSeconds": 0.0}

    def status(count=CAPACITY):
        return _serving_status(base, key, count, reads)

    def shared_endpoint():
        return rest.shared_port_evidence(
            rest.request_json(base, "GET", "/api/v1/status", key), relay.bind_ip, relay.tcp_port,
        )

    def work(step, count, batch):
        # Fit three independent payloads per window around both real keepalives.
        return _traffic(
            dtt=dtt, base=base, key=key, stream=stream, profile=profile, source=lab.reader_hosts[CAPACITY + 1],
            serial=1 + step // PING_ROUND + (3 if count else 0), concurrent=batch,
        )

    def require(count):
        current = status(count)
        if not current or current["capacity"] != CAPACITY:
            raise RuntimeError(f"Expected eligible service with {count} active clients")
        return current

    with ExitStack() as owned:
        shared = shared_endpoint()
        if len(lab.reader_hosts) < CAPACITY + 2 or len(set(lab.reader_hosts)) != len(lab.reader_hosts):
            raise RuntimeError("The download needs one reserved address distinct from every Buddy")
        require(0)
        start = time.monotonic()
        observations = [snapshot()]
        controls = []
        for step in range(ROUNDS):
            if step:
                time.sleep(max(0, next_round - time.monotonic()))
            next_round = time.monotonic() + ADDRESS_INTERVAL
            sample_at = time.monotonic() + 2 * RETRY_INTERVAL
            if step % PING_ROUND == 0:
                controls.append(work(step, 0, lambda: None))
            # Match the idle sample time to the third batch of the loaded round.
            time.sleep(max(0, sample_at - time.monotonic()))
            if require(0)["admitted"]:
                raise RuntimeError("The no-Buddy control admitted a client")
            observations.append(snapshot())
        baseline = _window(start, observations, controls)
        if measured.cpu_affinity() != [cpu] or shared_endpoint() != shared:
            raise RuntimeError("Control changed CPU affinity or listener")
        peers = [Peer.create(dtt, address, i) for i, address in enumerate(lab.reader_hosts[:CAPACITY])]
        # Outside the measured windows, hold a real transfer while capacity
        # is available. Send the identical offer from the same UDP socket
        # before and after the download has released its peer endpoint.
        free = require(0)
        probe = udp(owned, peers[0].address)

        def occupied(port, owner):
            peers[0] = replace(peers[0], tcp=port, owner=owner)
            peers[0].offer(probe, relay)
            wait_for(lambda: _refused(free, status(0)), "conflict with the active download")
            if select.select([probe], [], [], 0)[0]:
                raise ValueError("Active download also received a FINDBUDDY response")

        transition = _traffic(
            dtt=dtt, base=base, key=key, stream=stream, profile=profile, source=peers[0].address,
            serial=7, concurrent=lambda: None, while_queued=occupied,
        )
        if (transition["regrantedRange"] != [recycle.PREFIX_LENGTH, len(recycle.PAYLOAD)]
                or transition["verifiedBytes"] != len(recycle.PAYLOAD) or not _refused(free, require(0))):
            raise ValueError("Busy Buddy admission lost the original transfer or changed ownership")
        links = [peers[0].attach(owned, relay, datagram=probe)]
        links.extend(peer.attach(owned, relay) for peer in peers[1:])
        first = wait_for(status, "four active native Buddy sockets")
        if first["capacity"] != CAPACITY:
            raise RuntimeError(f"Wrong effective serving budget {first}")
        # Make the same daemon sustain all four roles, exceeding capacity on the fifth.
        extra = Peer.create(dtt, lab.reader_hosts[CAPACITY], CAPACITY)
        overflow = udp(owned, extra.address)
        extra.offer(overflow, relay)

        wait_for(lambda: _refused(first, status()), "capacity refusal retaining four owners")
        if select.select([overflow], [], [], 0)[0]:
            raise ValueError("Excess FINDBUDDY received a reply")
        requesters = [udp(owned, address) for address in lab.helpers[1:CAPACITY + 1]]
        stale = udp(owned, lab.helpers[0])
        start = time.monotonic()
        observations = [snapshot()]
        total = {"callbacks": 0, "introductions": 0, "octets": 0, "replaced": 0,
                 "duplicates": 0, "incompatible": 0, "malformed": 0}
        timings = []
        loaded = []
        sent = []

        def batch(step, attempt):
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
            if attempt == 0:
                # Source preparation can take longer than an address window.
                # Start the next window from actual traffic, after the last send.
                sent.append(time.monotonic())
            for link, expected in zip(links, need, strict=True):
                total["octets"] += receive(link, expected)
            timings.append(round(time.monotonic() - began, 4))

        for step in range(ROUNDS):
            if step:
                time.sleep(max(0, sent[-1] + ADDRESS_INTERVAL - time.monotonic()))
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
                if attempt == 0 and step % PING_ROUND == 0:
                    loaded.append(work(step, CAPACITY, lambda: batch(step, attempt)))
                else:
                    batch(step, attempt)
            last = wait_for(lambda: coherent(status(), **total), "matching Buddy byte and delivery counts")
            if select.select([*links, *requesters, overflow, stale], [], [], 0)[0]:
                raise ValueError("Unsolicited packet or closed socket outside the selected round")
            observations.append(snapshot())
        keepalive(links, expect_pong=True)
        comparison = _window(start, observations, loaded)
        _check_pairs(controls, loaded)
        spacing = _round_spacing(sent)
        if measured.cpu_affinity() != [cpu]:
            raise RuntimeError("Missing two keepalive intervals under one logical CPU")
        if shared_endpoint() != shared:
            raise ValueError("Listener changed during shared-port service")
        rest.request_json(base, "POST", "/api/v1/app/shutdown", key, {"confirmShutdown": True})
        if process.wait(timeout=60) != 0:
            raise RuntimeError("Unclean shutdown with active Buddy sessions")
        for link in links:
            if link.recv(1):
                raise ValueError("Unexpected trailing payload during shutdown")
    return {**comparison, "sourceLimit": LIMITS["transfers.maxSourcesPerFile"], "networkReads": reads,
            "withoutServing": baseline, "busyDownload": transition,
            "sharedEndpoint": shared, "rounds": ROUNDS, "logicalCpus": 1,
            "connectionLimit": CONNECTIONS, "halfOpenLimit": LIMITS["network.connections.maxHalfOpenConnections"],
            "capacityRefused": True, "totals": total, "last": last, "keepaliveRounds": 2, "pongs": CAPACITY, "cleanShutdown": True,
            "minimumRoundSeconds": spacing, "maxBatchSeconds": max(timings)}
