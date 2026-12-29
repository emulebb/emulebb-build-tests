"""Exercise one translated Kad socket with exact PONGs and independent inbound probes."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import hashlib
from pathlib import Path
import secrets
import socket
import struct
import threading
import time

from . import buddy_callback_probe, ed2k_wire
from .direct_callback_probe import DirectCallbackProbe, encode_direct_callback_request
from .local_kad_peer import LocalKadPeer
from .native_kad_buddy import sample_callback_route
from .rust_local_ed2k import publish_shared_tree, request_json, wait_for


class TranslationReporter(LocalKadPeer):
    """Keep all routing and STORE replies available when only PONGs go silent."""

    witness: Translation

    def _kad_reply(self, packet: bytes, peer: tuple[str, int]) -> bytes | None:
        if packet == b"\xe4\x60":
            port = self.witness.observe_ping(self.bind_ip, peer)
            if port is None:
                return None
            self._counts["pongReplies"] += 1
            return b"\xe4\x61" + struct.pack("<H", port)
        return super()._kad_reply(packet, peer)

    def _store_source(self, body: bytes, publisher_ip: str) -> bytes | None:
        reply = super()._store_source(body, publisher_ip)
        if reply is not None:
            size, record = self._sources[body[:16]][body[16:32]]
            self.witness.observe_store(self, body[:16], size, record)
        return reply


class ExternalTester(LocalKadPeer):
    """Use the exact forwarded ciphertext and the original tester endpoint."""

    def __init__(self, host: str, round_: InboundRound) -> None:
        super().__init__(host, {round_.bind}, firewall_reply="keyed-probe")
        self.round = round_

    def _keyed_probe_ports(self, internal: int, external: int) -> tuple[int, ...]:
        if (internal, external) != (self.round.internal, self.round.port):
            raise ValueError("Incorrect internal or external port in firewall request")
        with self.round.lock:
            if not self.round.first:
                self.round.first = self
                return (external, external) if self.round.recovery else (external,)
            if self.round.first is self or self.round.second:
                raise ValueError("Reused tester or unexpected third request")
            self.round.second = self
        if self.round.recovery and not self.round.release.wait(25):
            raise ValueError("Provisional route was not checked before the independent reply")
        return (external,)

    def _send_keyed_probe(self, packet: bytes, host: str, internal: int, port: int) -> None:
        with self.round.lock:
            self._udp.sendto(packet, (host, port))
            forwarded, sender = self.round.listener.recvfrom(2048)
            if sender != self._udp.getsockname() or forwarded != packet:
                raise ValueError("External listener received the wrong tester or ciphertext")
            super()._send_keyed_probe(forwarded, host, internal, port)
            self.round.forwarded.append((self.bind_ip, port, internal))


class InboundRound:
    """Each tester is fresh on its own /24. Neither address is a PONG witness."""

    def __init__(self, owned: ExitStack, listener: socket.socket, internal: int, *, recovery: bool) -> None:
        self.bind, self.port = listener.getsockname()
        self.internal, self.recovery = internal, recovery
        self.listener = listener
        self.listener.settimeout(3)
        self.lock, self.release = threading.Lock(), threading.Event()
        self.first = self.second = None
        self.forwarded = []
        self.testers = []
        for network in ((3, 4) if recovery else (1, 2)):
            tester = ExternalTester(f"127.0.{network}.21", self)
            owned.callback(tester.close)
            self.testers.append(tester)
            tester.start()
        owned.callback(self.release.set)

    def evidence(self) -> dict:
        with self.lock:
            hosts = [ip for ip, _, _ in self.forwarded]
            if self.recovery and (
                not self.first or not self.second
                or hosts != [self.first.bind_ip, self.first.bind_ip, self.second.bind_ip]
            ):
                raise ValueError("Recovery did not require a duplicate and an independent tester")
            if not hosts or any(t.evidence().get("priorUdpPackets") for t in self.testers if t.bind_ip in hosts):
                raise ValueError("Expected an unbiased inbound probe through the external listener")
            return {"forwarded": list(self.forwarded), "testers": [t.evidence() for t in self.testers]}


def check_source(record: bytes, tcp: int) -> None:
    tags = {key: value for key, value, _ in ed2k_wire.decode_tag_sequence(record[17:], record[16])}
    if (tags.get(0xFF) != 6 or tags.get(0xFD) != tcp or not tags.get(0xF3, 0) & 8
            or {0xFC, 0xFA, 0xFB, 0xF8}.intersection(tags)):
        raise ValueError("Translated source must be type six without a bound UDP port or relay tags")


def verify_search(bind: str, reporter: LocalKadPeer, target: bytes, size: int, record: bytes) -> None:
    """A new search on the original index must return exactly the same publisher."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as query:
        query.bind((bind, 0))
        query.settimeout(4)
        remote = (reporter.bind_ip, reporter.udp_port)
        query.sendto(b"\xe4\x34" + target + struct.pack("<HQ", 0, size), remote)
        packet, sender = query.recvfrom(65535)
    if sender != remote or packet != b"\xe4\x3b" + reporter.node_id + target + b"\x01\x00" + record:
        raise ValueError("Independent reader did not recover the current translated source")


def verified_stores(bind, stores, target, size, tcp, *, earlier=None, earliest=0.0):
    """Read each actual STORE back before comparing the two independent lookups."""
    if not stores:
        raise ValueError("No source STORE observed")
    publisher = next(iter(earlier.values()))[:16] if earlier else stores[0][4][:16]
    records = {}
    for at, reporter, stored, stored_size, record in stores:
        if at < earliest or stored != target or stored_size != size or record[:16] != publisher:
            raise ValueError("Source time, target, size or publisher changed across the remap")
        check_source(record, tcp)
        if records.setdefault(reporter, record) != record:
            raise ValueError("Conflicting source records at one index")
    for reporter, record in records.items():
        verify_search(bind, reporter, target, size, record)
    # Contact order and membership can change between the two traversals.
    # Byte-identical cached entries without a new STORE do not qualify.
    if earlier is not None and records.keys().isdisjoint(earlier):
        raise ValueError("No original index received a replacement STORE")
    return records


def callback_through(listener: socket.socket, internal: int, expected_hash: str, tcp: int, client: str) -> dict:
    """Forward an actual callback datagram and verify the resulting TCP HELLO."""
    bind, external = listener.getsockname()
    with socket.create_server((client, 0)) as reserved:
        port = reserved.getsockname()[1]
    identity = secrets.token_bytes(16)
    with DirectCallbackProbe(client, port, identity, connect_options=0) as probe, ThreadPoolExecutor(1) as pool:
        result = pool.submit(
            probe.request, target_host=bind, target_udp_port=external,
            target_label="translated Kad route", timeout_seconds=8,
        )
        packet, sender = listener.recvfrom(2048)
        if sender[0] != client or packet != encode_direct_callback_request(
            tcp_port=port, user_hash=identity, connect_options=0,
        ):
            raise ValueError("Wrong callback datagram on the external listener")
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as forward:
            forward.bind((client, 0))
            forward.sendto(packet, (bind, internal))
        seen = result.result()["callbackConnection"]
    if seen["userHash"] != expected_hash.upper() or seen["tcpPort"] != tcp:
        raise ValueError("Callback did not reach the expected daemon")
    return {"external": external, "local": internal, "callbackTcp": tcp, "identityMatched": True}


def check_endpoint(row: dict, bind: str, local: int, translated: int | None) -> None:
    if row["localAddress"] != f"{bind}:{local}" or row["gatewayGrant"] is not None:
        raise ValueError("Unexpected listener or gateway evidence")
    inbound = row["inbound"]
    if translated is None:
        if inbound["status"] != "unknown" or row["advertisedPort"] != local:
            raise ValueError("Expected a provisional verdict and the bound port")
    elif (inbound["status"] != "peer_verified" or row["advertisedPort"] != translated
          or inbound.get("externalAddress") != f"{bind}:{translated}"):
        raise ValueError("The translated listener is not independently verified")


class Translation:
    """Keep the same public IPv4, daemon and bound UDP socket throughout the test."""

    def __init__(self, owned: ExitStack, first: socket.socket, internal: int) -> None:
        self.bind, self.initial = first.getsockname()
        self.internal = internal
        second = owned.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
        second.bind((self.bind, 0))
        self.alternate = second.getsockname()[1]
        if len({self.initial, self.alternate, internal}) != 3:
            raise ValueError("Translated listeners must be distinct from the bound UDP port")
        self.old = InboundRound(owned, first, internal, recovery=False)
        self.new = InboundRound(owned, second, internal, recovery=True)
        self.port = self.initial
        self.started = time.monotonic()
        self.lock = threading.Lock()
        self.pings = []
        self.stores = []

    def elapsed(self) -> float:
        return round(time.monotonic() - self.started, 3)

    def observe_ping(self, host: str, peer: tuple[str, int]) -> int | None:
        with self.lock:
            self.pings.append({
                "elapsed": self.elapsed(), "reporter": host, "observedSource": peer, "reportedPort": self.port,
            })
            return self.port

    def observe_store(self, reporter: LocalKadPeer, target: bytes, size: int, record: bytes) -> None:
        # The two translated records can be byte-identical: neither contains
        # SOURCEUPORT. Count STORE arrivals instead of inferring a refresh.
        with self.lock:
            self.stores.append((self.elapsed(), reporter, target, size, record))

    def _wire_snapshot(self, tcp: int, expected: int | None, endpoint: dict) -> dict:
        from .nat_lease_campaign import peer_advertisement

        check_endpoint(endpoint, self.bind, self.internal, expected)
        ports = peer_advertisement(tcp, secrets.token_bytes(16))
        buddy, direct = sample_callback_route(self.bind, tcp)
        if ports != (tcp, expected or self.internal) or direct != (expected is not None) or buddy is not None:
            raise ValueError(f"HELLO ports {ports} or callback state {direct}/{buddy} disagree with {endpoint}")
        return {"elapsed": self.elapsed(), "helloPorts": ports, "directCallback": direct, "endpoint": endpoint}

    def run(self, *, process, artifacts: Path, output: Path, arm, base: str, key: str, tcp: int, user_hash: str) -> dict:
        from . import rust_upload_soak

        sampler = rust_upload_soak.open_process_metrics(process, "kad-translation", artifacts, 10)
        try:
            def tick():
                if process.poll() is not None:
                    raise RuntimeError("Original daemon exited during the translation test")
                rust_upload_soak.sample_process_metrics(sampler, 10)

            def until(description, test, seconds, interval=0.4):
                def advance():
                    tick()
                    return test()
                return wait_for(
                    advance, timeout_seconds=seconds, interval_seconds=interval,
                    description=description, retry_exceptions=(),
                )

            def endpoint():
                rows = request_json(base, "GET", "/api/v1/network", key)["diagnostics"]["endpoints"]
                return next(row for row in rows if row["role"] == "kad_udp")

            def seen(port):
                row = endpoint()
                return row if row["advertisedPort"] == port else None

            def publication(number):
                facts = request_json(base, "GET", "/api/v1/status", key)["runtimeDiagnostics"]["kadPublish"]
                if facts["sourcePublishedTotal"] > number:
                    raise ValueError("Unexpected additional source publication")
                if facts["sourcePublishedTotal"] == number and facts["activeSourcePublishes"] == 0:
                    return {k: facts[k] for k in ("itemCount", "sourcePublishedTotal", "sourceAckedContactsTotal")}
                return None

            a = until("first translated proof", lambda: seen(self.initial), 50)
            initial = self._wire_snapshot(tcp, self.initial, a)
            initial["inbound"] = self.old.evidence()
            initial["callback"] = callback_through(self.old.listener, self.internal, user_hash, tcp, "127.0.5.21")
            start = len(self.pings)
            if len({ping["reporter"] for ping in self.pings[:start]}) < 2:
                raise ValueError("Initial port lacked independent discovery")
            root = artifacts / "translation-source"
            root.mkdir()
            path = root / "translation-source.bin"
            path.write_bytes(b"translated-source\x00" * 2048)
            shared = publish_shared_tree(base, key, root=root, file_name=path.name, timeout_seconds=20)
            file_hash = shared["sharedFiles"]["matched"]["hash"]
            target = buddy_callback_probe._kad_uint128_wire_bytes(bytes.fromhex(file_hash), "source target")
            initial["source"] = until("acknowledged original type-6 source", lambda: publication(1), 75)
            before = tuple(self.stores)
            if not before or not initial["source"]["sourceAckedContactsTotal"]:
                raise ValueError("Initial translation did not produce an acknowledged source")
            size = path.stat().st_size
            original = verified_stores(self.bind, before, target, size, tcp)
            until("maintenance confirmation without a full round", lambda: len(self.pings) > start or None, 140, 1)
            stable = self._wire_snapshot(tcp, self.initial, endpoint())
            if stable["endpoint"]["inbound"] != initial["endpoint"]["inbound"] or len(self.stores) != len(before):
                raise ValueError("A stable outbound PONG renewed inbound proof or triggered a new STORE")

            arm(tuple(self.new.testers))
            offset = output.stat().st_size
            with self.lock:
                pivot = len(self.pings)
                change = self.elapsed()
                self.port = self.alternate

            def provisional():
                first = self.new.first
                if not first or not self.new.second:
                    return None
                with output.open("rb") as stream:
                    stream.seek(offset)
                    log = stream.read().decode("utf-8", errors="replace")
                peer = f"{first.bind_ip}:{first.udp_port}"
                if "Kad UDP firewall check completed from" in log:
                    raise ValueError("One reporter or one tester incorrectly confirmed the replacement")
                if (f"recorded Kad UDP firewall packet from {peer} " in log
                        and f"ignored unrelated Kad UDP firewall packet from {peer} " in log):
                    return endpoint()
                return None

            pending = until("new observations and repeated first helper, no second vote yet", provisional, 175, 0.2)
            held = self._wire_snapshot(tcp, None, pending)
            if len(self.stores) != len(before):
                raise ValueError("Re-published a provisional direct callback route")
            with self.lock:
                changed = self.pings[pivot:]
            if len({ping["reporter"] for ping in changed if ping["reportedPort"] == self.alternate}) < 2:
                raise ValueError("A single observation displaced the old route")
            released_at = self.elapsed()
            self.new.release.set()
            b = until("second tester confirms new mapping", lambda: seen(self.alternate), 12, 0.1)
            replacement = self._wire_snapshot(tcp, self.alternate, b)
            replacement["inbound"] = self.new.evidence()
            replacement["callback"] = callback_through(
                self.new.listener, self.internal, user_hash, tcp, "127.0.6.21",
            )
            # No more referrals and no PONGs. All other traffic, including
            # acknowledgement of the new STORE, stays available.
            arm(())
            with self.lock:
                silent = len(self.pings)
                self.port = None
            replacement["source"] = until("paced replacement type-6 source", lambda: publication(2), 85)
            if replacement["source"]["sourceAckedContactsTotal"] <= initial["source"]["sourceAckedContactsTotal"]:
                raise ValueError("Replacement did not receive a new acknowledgement")
            after = tuple(self.stores[len(before):])
            current = verified_stores(
                self.bind, after, target, size, tcp, earlier=original, earliest=released_at,
            )
            common = [reporter for reporter in original if reporter in current]
            index = common[0]
            record = original[index]

            def withdrawn():
                if self.elapsed() - replacement["elapsed"] < 285:
                    return None
                return seen(self.internal)

            fallback = until("withdrawn translated port after missing confirmations", withdrawn, 320, 1)
            expired = self._wire_snapshot(tcp, None, fallback)
            retirement = round(expired["elapsed"] - replacement["elapsed"], 3)
            attempts = self.pings[silent:]
            if not 297 <= retirement <= 315 or not 3 <= len(attempts) <= 4:
                raise ValueError(f"Unexpected quiet expiry at {retirement}s after {len(attempts)} PINGs")
            if any(row["observedSource"] != (self.bind, self.internal) for row in self.pings):
                raise ValueError("The daemon changed its bound address or UDP listener")
            if len({row["reporter"] for row in attempts}) != len(attempts):
                raise ValueError("The maintenance check did not rotate available contacts")
            if len(self.stores) != len(before) + len(after):
                raise ValueError("Unchanged or expired proof caused an extra direct STORE")
            tick()
        finally:
            metrics = rust_upload_soak.close_process_metrics(sampler)

        return {
            "pid": process.pid, "local": [self.bind, self.internal], "initial": initial,
            "stable": stable, "provisional": held, "replacement": replacement, "expired": expired,
            "stablePings": pivot - start, "remapPings": silent - pivot, "silentPings": len(attempts),
            "withdrawalSeconds": retirement, "remapSeconds": round(held["elapsed"] - change, 3),
            "pings": self.pings, "source": {
                "target": target.hex(), "oldStores": len(before), "newStores": len(after),
                "index": [index.bind_ip, index.udp_port], "publisher": record[:16].hex(),
                "oldSha256": hashlib.sha256(record).hexdigest(), "newSha256": hashlib.sha256(current[index]).hexdigest(),
                "initialReaders": len(original), "replacementReaders": len(current), "commonReaders": len(common),
                "rediscovered": True,
            },
            "resourceSamples": metrics,
        }
