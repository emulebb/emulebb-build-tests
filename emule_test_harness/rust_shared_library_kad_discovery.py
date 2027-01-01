"""Independent direct Kad client for the existing isolated LAN startup campaign.

An index hit requires a correlated SEARCH_RES from the seed. Database rows
select probes, never certify success. A single destination cannot measure
a distributed Kad network's capacity or validate a full refresh cycle.
"""

from __future__ import annotations

import hashlib
import ipaddress
import random
import re
import socket
import sqlite3
import struct
import threading
import time
import zlib
from contextlib import ExitStack, closing
from dataclasses import dataclass, field
from pathlib import Path

from . import diagnostic_logs
from . import ed2k_wire as wire
from . import native_kad_network
from . import rust_shared_library_fixture as fixture
from . import rust_shared_library_storage as storage
from .buddy_callback_probe import _kad_uint128_wire_bytes as wire_id
from .local_kad_peer import LocalKadPeer, StoreReferral
from .scripted_actions import _md4_digest


# Leave headroom below three requests of each family per rolling minute per IP.
MIN_GAP = 21
MAX_ROUNDS = 36
INDEX_CONTROL_ROWS = 256
REPLY_TIMEOUT = 1.0
KINDS = ("source", "keyword")
NUMERIC_NAME = re.compile(r"file-([0-9]{6})\.bin")
COVERAGE_INTS = (
    "eligibleFiles", "firstSourceDue", "overdueSources", "firstKeywordDue", "overdueKeywords",
    "attemptedFiles", "acknowledgedFiles", "attemptedKeywordFiles", "acknowledgedKeywordFiles",
    "maxSourceOverdueMillis", "maxKeywordOverdueMillis", "windowSeconds",
    "operatorMaxPacketsPerSecond", "effectiveMaxPacketsPerSecond",
    "sourceSlots", "keywordSlots", "publishPacketsPerSecond", "lookupDatagrams",
    "storeDatagrams", "destinationDeferrals",
)
COVERAGE_FLAGS = ("capacityLimited", "indexComplete", "countsTruncated")
LIMITS = {"none", "host", "operator", "upload", "contacts", "destinationWindow", "slots", "pressure"}
ACKS = ("sourceAckedContactsTotal", "keywordAckedContactsTotal", "notesAckedContactsTotal")


GATE_FLAGS = ("running", "bootstrapped", "gateAllowed")
GATE_COUNTERS = ("updatedAt", "inspectedCount", "inFlightCount")
GATE_PHASES = {"waitingBootstrap", "scanning", "publishing", "idle", "dhtSearchBusy", "blocked", "stopped"}
GATE_REASONS = {
    "", "kadNotBootstrapped", "kadNotConnected", "firewalledWithoutBuddyOrUdp", "dhtSearchBusy", "blocked",
}
PROOF_SECONDS = 126 * 60
PUBLICATION_WINDOW = 5 * 3600
IDENTITY_LIMIT = 131_072
MAX_OBSERVATION_SECONDS = 7 * 86400


@dataclass
class PublicationWitnesses:
    """Offer one unbiased tester at startup and at each natural hourly recheck."""

    port: int
    tester: LocalKadPeer
    reporters: list[LocalKadPeer]
    seed_ip: str
    reader_ip: str
    armed: threading.Event = field(default_factory=threading.Event)
    renewals: tuple[LocalKadPeer, ...] = ()
    _lock: threading.Lock = field(default_factory=threading.Lock, init=False)
    _active: LocalKadPeer | None = field(default=None, init=False)
    _offered: dict[str, float] = field(default_factory=dict, init=False)
    _last_reply: float | None = field(default=None, init=False)
    _max_gap: float = field(default=0.0, init=False)
    _verified: int = field(default=0, init=False)
    _distinct: set[str] = field(default_factory=set, init=False)
    _rejected: int = field(default=0, init=False)
    _exhausted: bool = field(default=False, init=False)

    # Ordinary NODE walks can expose a tester before the hourly firewall walk.
    # Retain a referral for the walk, then allow another IP if no probe arrived.
    _RENEW_AFTER = 3600 - 5
    _OFFER_SECONDS = 120
    _REUSE_AFTER = 360

    def stopped_source_summary(self) -> dict[str, int]:
        """Count reporter-local stores after their threads stop, separately from the queried seed."""
        accepted = rejects = active = 0
        targets = set()
        for reporter in self.reporters:
            snapshot = reporter.evidence()
            accepted += snapshot.get("sourcePublishes", 0)
            rejects += snapshot.get("capacityRejects", 0)
            shapes = snapshot["sourceShapes"]
            active += bool(shapes)
            targets.update(row["target"] for row in shapes)
        return {
            "reporters": len(self.reporters), "reportersWithSources": active,
            "sourcePublishes": accepted, "capacityRejects": rejects, "distinctTargets": len(targets),
        }

    def advertise_index(self, database: Path, udp_port: int, tcp_port: int) -> None:
        """Refer STORE lookups to the real peer, never to the reader or fresh tester."""
        contact = StoreReferral(self.seed_ip, udp_port, tcp_port, _identity(database, "kad-node-id"))
        for reporter in self.reporters:
            reporter.store_referral = contact

    def referrals(self, _target: bytes) -> tuple[LocalKadPeer, ...]:
        if not self.armed.is_set():
            return ()
        # All ten reporters can receive the same walk concurrently.
        with self._lock:
            now = time.monotonic()
            if self._last_reply is None:
                self._active = self.tester
                return (self.tester,)
            if not self.renewals or now - self._last_reply < self._RENEW_AFTER:
                return ()
            # WHY: An inbound UDP packet permanently biases this IP. Only
            # reuse a previously clean tester after exhausting unused IPs and
            # waiting well beyond the daemon's 180-second recent-use guard.
            eligible = [peer for peer in self.renewals if not peer.evidence().get("priorUdpPackets")]
            if self._active is not None and self._active in eligible and (
                now - self._offered[self._active.bind_ip] < self._OFFER_SECONDS
            ):
                return (self._active,)

            def last_offer(peer: LocalKadPeer) -> float:
                return self._offered.get(peer.bind_ip, float("-inf"))

            available = (peer for peer in eligible if now - last_offer(peer) >= self._REUSE_AFTER)
            self._active = min(available, key=last_offer, default=None)
            if self._active is None:
                self._exhausted = True
                return ()
            self._offered[self._active.bind_ip] = now
            return (self._active,)

    def _valid_probe(self, request: dict) -> bool:
        return (
            request["internalPort"] == self.port and request["externalPort"] == 0
            and request["priorUdp"] is False and request["senderKeyPresent"] is True
        )

    def _record_reply(self, tester: LocalKadPeer, request: dict) -> None:
        """Anchor the next window to a completed send, independent of REST polling."""
        with self._lock:
            now = time.monotonic()
            if (
                tester is not self._active or not self._valid_probe(request)
                or (tester is not self.tester and now - self._offered[tester.bind_ip] >= self._OFFER_SECONDS)
            ):
                self._rejected += 1
                return
            self._verified += 1
            self._distinct.add(tester.bind_ip)
            if self._last_reply is not None:
                self._max_gap = max(self._max_gap, now - self._last_reply)
            self._last_reply = now
            self._active = None

    def renewal_evidence(self) -> dict:
        """Count sent keyed probes separately from daemon acceptance and publication."""
        with self._lock:
            reporters = sum(peer.reported_referral_port for peer in self.reporters)
            biased = sum(peer.evidence().get("biasedRequests", 0) for peer in (self.tester, *self.renewals))
            return {
                "ok": self.armed.is_set() and reporters >= 2 and self._verified > 0
                and not (biased or self._rejected or self._exhausted),
                "verifiedReplies": self._verified, "distinctTesters": len(self._distinct),
                "maximumGapSeconds": round(self._max_gap, 3),
                "lastReplyAgeSeconds": (
                    round(time.monotonic() - self._last_reply, 3) if self._last_reply is not None else None
                ),
                "biasedRequests": biased, "distinctPortReporters": reporters,
                "rejectedReplies": self._rejected, "poolExhausted": self._exhausted,
            }

    @property
    def endpoints(self) -> frozenset[str]:
        return frozenset(f"{peer.bind_ip}:{peer.udp_port}" for peer in self.reporters)

    def evidence(self) -> dict:
        proof = self.tester.evidence()
        details = proof["firewallRequestDetails"]
        reporters = sum(peer.reported_referral_port for peer in self.reporters)
        keyed = proof.get("keyedUdpProbeReplies", 0)
        valid = (
            self.armed.is_set() and reporters >= 2 and keyed == 1
            and proof.get("unbiasedRequests") == 1 and len(details) == 1
            and self._valid_probe(details[0])
        )
        return {
            "ok": valid, "armed": self.armed.is_set(), "distinctPortReporters": reporters,
            "keyedUdpProbeReplies": keyed, "requests": details[:2],
        }


def start_publication_witnesses(
    owned: ExitStack, address: str, port: int, *, observe_seconds: int = 0,
) -> PublicationWitnesses:
    """Reserve a bounded pool of private firewall testers separate from routing and STORE."""
    class FirewallTester(LocalKadPeer):
        def _kad_reply(self, packet: bytes, peer: tuple[str, int]) -> None:
            # The base receiver still records prior UDP. Never act as a Kad index.
            return None

        def _send_keyed_probe(self, packet: bytes, host: str, internal: int, port: int) -> None:
            super()._send_keyed_probe(packet, host, internal, port)
            proof._record_reply(self, self._firewall_requests[-1])

    # The managed eD2K server assigns private addresses LowID. A real callback
    # path is therefore required even when all listeners are on this host.
    # Kad routing excludes the local IP even on another port. Keep the
    # querying socket independent of both publisher and index identities.
    # One startup tester, then one per hour plus two spare IPs for ordinary
    # NODE traffic. Even a seven-day observation uses at most ten testers.
    count = 1 if observe_seconds < 3600 else min(10, 3 + observe_seconds // 3600)
    hosts = native_kad_network.acquire_private_peers(owned, 12 + count)
    if len(set(hosts)) != 12 + count or address in hosts:
        raise ValueError("Private Kad witnesses must have distinct addresses")
    # Retain the original seed, reader and reporter slots in longer runs.
    testers = []
    for host in (hosts[0], *hosts[13:]):
        tester = FirewallTester(host, {address}, firewall_reply="keyed-probe")
        owned.callback(tester.close)
        testers.append(tester)
    proof = PublicationWitnesses(port, testers[0], [], hosts[1], hosts[2], renewals=tuple(testers[1:]))
    for tester in testers:
        tester.start()
    for host in hosts[3:13]:
        reporter = LocalKadPeer(
            host, {address, proof.seed_ip}, route_referrals=proof.referrals,
            referral_peer=(address, port), node_only_referrals=True,
        )
        owned.callback(reporter.close)
        reporter.start()
        proof.reporters.append(reporter)
    return proof


def validate_options(seconds: int, seed: int) -> None:
    if seconds != 0 and not 300 <= seconds <= MAX_OBSERVATION_SECONDS:
        raise ValueError("Kad observation requires 300 seconds to seven days, or 0 to disable")
    if not 0 <= seed < 1 << 32:
        raise ValueError("Kad observation seed must be an unsigned 32-bit integer")


@dataclass(frozen=True)
class Peer:
    address: str
    seed_ip: str
    reader_ip: str
    seed_port: int
    seed_id: bytes
    publisher: bytes
    tcp_port: int
    udp_port: int

    def __post_init__(self) -> None:
        addresses = {ipaddress.IPv4Address(value) for value in (self.address, self.seed_ip, self.reader_ip)}
        if len(addresses) != 3:
            raise ValueError("Kad publisher, seed and reader must have distinct addresses")
        for address in addresses:
            if not any(address in ipaddress.IPv4Network(network) for network in (
                "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8",
            )):
                raise ValueError("Independent Kad queries require the private test bind address")
        if (self.seed_port == self.udp_port
                or not all(0 < port < 65536 for port in (self.seed_port, self.tcp_port, self.udp_port))
                or len(self.seed_id) != 16 or len(self.publisher) != 16):
            raise ValueError("Kad observation requires distinct fixture UDP ports and identities")


@dataclass(frozen=True)
class Probe:
    file_hash: bytes
    size: int
    name: str
    keyword: str = ""

    @property
    def target(self) -> bytes:
        digest = _md4_digest(self.keyword.encode("ascii")) if self.keyword else self.file_hash
        return wire_id(digest, "search target")

    def request(self) -> bytes:
        if not self.keyword:
            return b"\xe4\x34" + self.target + struct.pack("<HQ", 0, self.size)
        if self.keyword == "file":
            # Bound the common-key response to the unique numeric token, as
            # in the stock restrictive search expression for "file 000123".
            token = self.name[5:11].encode("ascii")
            return b"\xe4\x33" + self.target + struct.pack("<HBH", 0x8000, 1, len(token)) + token
        return b"\xe4\x33" + self.target + b"\x00\x00"


def _reader(database: Path):
    return closing(sqlite3.connect(database.resolve().as_uri() + "?mode=ro", uri=True, timeout=2))


def _identity(database: Path, kind: str) -> bytes:
    with _reader(database) as connection:
        row = connection.execute(
            "SELECT public_identity FROM local_identities WHERE identity_kind=?", (kind,)
        ).fetchone()
    if row is None or not isinstance(row[0], bytes) or len(row[0]) != 16:
        raise ValueError("Missing test profile public identity")
    return row[0]


def _fixture_draws(root: Path, seed: int, count: int):
    """Sample the numeric-name cohort independently of indexing and publication."""
    rng = random.Random(seed)
    selected = set()
    while len(selected) < count:
        index = rng.randrange(fixture.PRODUCTION_SPEC.file_count)
        relative = fixture.relative_file_for_index(index)
        match = NUMERIC_NAME.fullmatch(relative.name)
        if index in selected or match is None:
            continue
        selected.add(index)
        size = fixture.file_size_for_index(index)
        with storage.open_binary(root / relative, "rb") as stream:
            payload = stream.read(size + 1)
        if len(payload) != size:
            raise RuntimeError("Kad sample does not match the validated library fixture")
        digest = _md4_digest(payload)  # All fixture files fit in one ED2K part.
        yield Probe(digest, size, relative.name), Probe(digest, size, relative.name, match[1])


def _conditioned_draws(
    target_db: Path, seed_db: Path, peer: Peer, cohort: str, seed: int,
) -> tuple[Probe | None, Probe | None]:
    """Separate sender schedule samples from receiver-selected positive controls."""
    with _reader(target_db) as sender, _reader(seed_db) as index:
        if cohort == "scheduled":
            # A timer marks a start, even when no STORE was acknowledged.
            rows = sender.execute(
                "SELECT ed2k_hash, publish_kind, keyword FROM kad_outbound_publish_schedule "
                "ORDER BY ed2k_hash, publish_kind, keyword LIMIT 256"
            ).fetchall()
            candidates = {
                kind: [(digest, term) for digest, lane, term in rows if lane == kind] for kind in KINDS
            }
        else:
            candidates = {
                "source": index.execute(
                    "SELECT ed2k_hash, '' FROM kad_source_publishes WHERE valid=1 AND publisher_id=? "
                    "AND source_ip=? AND source_tcp_port=? AND source_udp_port=? ORDER BY id DESC LIMIT ?",
                    (peer.publisher, peer.address, peer.tcp_port, peer.udp_port, INDEX_CONTROL_ROWS),
                ).fetchall(),
                "keyword": index.execute(
                    "SELECT ed2k_hash, target_node_id FROM kad_keyword_publishes "
                    "WHERE valid=1 ORDER BY id DESC LIMIT ?", (INDEX_CONTROL_ROWS,),
                ).fetchall(),
            }
        # Source and keyword inserts can be hundreds of rows apart. Bound the
        # catalog read to one query with at most 512 index or 256 scheduled hashes.
        hashes = tuple(dict.fromkeys(digest for rows in candidates.values() for digest, _ in rows))
        if not hashes:
            return None, None
        placeholders = ",".join("?" for _ in hashes)
        known = {digest: (name, size) for digest, name, size in sender.execute(
            f"SELECT ed2k_hash, display_name, size_bytes FROM known_files WHERE ed2k_hash IN ({placeholders})",
            hashes,
        )}

    rng = random.Random(seed)
    eligible: dict[str, dict[bytes, Probe]] = {kind: {} for kind in KINDS}
    for kind in KINDS:
        choices = candidates[kind]
        rng.shuffle(choices)
        for digest, term in choices:
            row = known.get(digest)
            if not row or not (match := NUMERIC_NAME.fullmatch(row[0])):
                continue
            if kind == "keyword":
                terms = ("file", match[1])
                if isinstance(term, bytes):
                    term = next((key for key in terms if _md4_digest(key.encode("ascii")) == term), None)
                if term not in terms:
                    continue
            eligible[kind].setdefault(digest, Probe(digest, row[1], row[0], term))
            if cohort == "scheduled":
                break

    sources, keywords = eligible["source"], eligible["keyword"]
    if cohort == "indexControl":
        # Use the seeded source order, and only pair after validating the keyword target.
        for digest in sources:
            if digest in keywords:
                return sources[digest], keywords[digest]
    return next(iter(sources.values()), None), next(iter(keywords.values()), None)


def _decode(packet: bytes, peer: Peer, probe: Probe) -> tuple[int, bool] | None:
    """Require the exact returning index, search key and result including tags."""
    if packet[:2] == b"\xe5\x3b":
        decoder = zlib.decompressobj()
        packet = b"\xe4\x3b" + decoder.decompress(packet[2:], 4096)
        if not decoder.eof or decoder.unused_data:
            raise ValueError("Invalid or oversized packed Kad reply")
    if packet[:34] != b"\xe4\x3b" + peer.seed_id + probe.target:
        return None
    reader = wire._Reader(packet[34:])
    count = reader.u16()
    if count > 200:
        raise ValueError("Unexpected Kad result count")
    matched = False
    for _ in range(count):
        identity = reader.take(16)
        tags = [wire._decode_tag(reader) for _ in range(reader.u8())]
        expected = {wire.FT_FILESIZE: probe.size}
        if probe.keyword:
            required_id = wire_id(probe.file_hash, "result hash")
            expected[wire.FT_FILENAME] = probe.name
        else:
            required_id = wire_id(peer.publisher, "publisher")
            expected.update({0xFE: int(ipaddress.IPv4Address(peer.address)), 0xFD: peer.tcp_port, 0xFC: peer.udp_port})
            types = [value for tag, value in tags if tag == 0xFF]
            if types != [1] and not (types == [6] and any(
                    tag == 0xF3 and type(value) is int and value & 8 for tag, value in tags)):
                continue
        if identity == required_id and all(
            [value for tag, value in tags if tag == name] == [wanted] for name, wanted in expected.items()
        ):
            matched = True
    if reader.remaining:
        raise ValueError("Trailing Kad result data")
    return count, matched


def _exchange(udp, peer: Peer, probes: tuple[Probe | None, Probe | None], *, negative: bool) -> dict:
    endpoint = peer.seed_ip, peer.seed_port
    rows = {}
    sent = time.monotonic()
    for kind, probe in zip(KINDS, probes):
        if probe is None:
            rows[kind] = {"result": "noCandidate"}
            continue
        udp.sendto(probe.request(), endpoint)
        rows[kind] = {
            "fileHash": probe.file_hash.hex(), "keyword": probe.keyword or None,
            "result": "noAnswer", "resultCount": 0,
        }
    for _ in range(64):
        remaining = sent + REPLY_TIMEOUT - time.monotonic()
        if remaining <= 0 or all(row["result"] in ("matched", "noCandidate") for row in rows.values()):
            break
        udp.settimeout(remaining)
        try:
            packet, sender = udp.recvfrom(65536)
        except socket.timeout:
            break
        if sender != endpoint:
            continue
        for kind, probe in zip(KINDS, probes):
            if probe is None or (decoded := _decode(packet, peer, probe)) is None:
                continue
            count, matched = decoded
            row = rows[kind]
            row["resultCount"] += count
            if negative and count:
                row["result"] = "unexpected"
            elif matched:
                row.update(result="matched", replySha256=hashlib.sha256(packet).hexdigest(),
                           latencyMillis=round((time.monotonic() - sent) * 1000, 3))
            elif row["result"] not in ("matched", "unexpected"):
                row["result"] = "otherResults" if row["resultCount"] else "empty"
    return rows


def _snapshot(publish: dict, elapsed: float) -> dict:
    coverage = publish.get("coverage")
    if not isinstance(coverage, dict) or any(
        type(coverage.get(key)) is not int or coverage[key] < 0 for key in COVERAGE_INTS
    ) or any(type(coverage.get(key)) is not bool for key in COVERAGE_FLAGS):
        raise ValueError("Missing or invalid Kad publication coverage metrics")
    if not isinstance(coverage.get("limitingFactor"), str) or coverage["limitingFactor"] not in LIMITS:
        raise ValueError("Missing or invalid Kad publication coverage limit")
    if any(type(publish.get(key)) is not int or publish[key] < 0 for key in ACKS):
        raise ValueError("Missing Kad acknowledgement counters")
    if (
        any(type(publish.get(key)) is not bool for key in GATE_FLAGS)
        or any(type(publish.get(key)) is not int or publish[key] < 0 for key in GATE_COUNTERS)
        or publish.get("phase") not in GATE_PHASES
        or publish.get("gateBlockReason") not in GATE_REASONS
    ):
        raise ValueError("Missing or invalid Kad gate diagnostics")
    return {
        "elapsedSeconds": round(elapsed, 3),
        **{key: publish[key] for key in (*GATE_FLAGS, *GATE_COUNTERS, "phase", "gateBlockReason")},
        **{key: coverage[key] for key in (*COVERAGE_INTS, *COVERAGE_FLAGS, "limitingFactor")},
        **{key: publish[key] for key in ACKS},
    }


def _status_sample(status: dict, elapsed: float) -> dict:
    # The gate may open via HighID, TCP or a Buddy. Check UDP independently.
    row = _snapshot(status["runtimeDiagnostics"]["kadPublish"], elapsed)
    identity = status["servers"]["ed2kIdState"]
    udp = status["kad"]["firewallState"]
    if identity not in ("unknown", "low", "high") or udp not in ("unknown", "open", "firewalled"):
        raise ValueError("Invalid status reachability")
    return {**row, "ed2kIdState": identity, "firewallState": udp}


def _publication_window(fields: dict) -> dict:
    def count(key: str, limit: int = IDENTITY_LIMIT) -> int:
        value = fields.get(key)
        if type(value) is not int or not 0 <= value <= limit:
            raise ValueError(key)
        return value

    index = count("window_index", 2**64 - 1)
    skipped = count("skipped_windows", 2**64 - 1)
    truncated = fields.get("counts_truncated")
    if (not index or index + skipped >= 2**64 - 1
            or count("window_seconds") != PUBLICATION_WINDOW or type(truncated) is not bool):
        raise ValueError("Invalid publication window")
    window = {
        "windowIndex": index, "windowSeconds": PUBLICATION_WINDOW,
        "skippedWindows": skipped, "countsTruncated": truncated,
    }
    for kind in KINDS:
        total = {key: count(f"{kind}_{key}") for key in ("attempted", "acknowledged")}
        refresh = {key: count(f"{kind}_refresh_{key}", total[key]) for key in total}
        initial = {key: total[key] - refresh[key] for key in total}
        if any(group["acknowledged"] > group["attempted"] for group in (refresh, initial)):
            raise ValueError("Invalid acknowledgement cohort")
        window[kind] = {**total, "initial": initial, "refresh": refresh}
    if truncated and sum(window[kind]["attempted"] for kind in KINDS) < IDENTITY_LIMIT:
        raise ValueError("Truncation before reaching the file limit")
    return window


def _first_window_peaks(samples: list[dict]) -> tuple[dict | None, bool]:
    # WHY: The daemon starts its clock after target launch. Elapsed time alone
    # cannot assign a sample at or beyond five hours to either side of a reset.
    if not isinstance(samples, list):
        raise ValueError("Invalid publication samples")
    peaks = {}
    previous = previous_age = 0
    truncated = False
    for row in samples:
        if not isinstance(row, dict):
            raise ValueError("Invalid publication sample")
        elapsed = row.get("elapsedSeconds")
        if type(elapsed) not in (int, float) or not previous <= elapsed < float("inf"):
            raise ValueError("Invalid publication sample time")
        previous = elapsed
        if elapsed >= PUBLICATION_WINDOW:
            continue
        # Status reports the current age. Only a completed event carries
        # the duration. An age reset can mean a new publisher lifetime.
        age = row.get("windowSeconds")
        if (type(age) is not int or not previous_age <= age <= elapsed
                or type(row.get("countsTruncated")) is not bool or (truncated and not row["countsTruncated"])):
            raise ValueError("Invalid publication clock or truncation flag")
        previous_age = age
        truncated = row["countsTruncated"]
        for kind, suffix in (("source", "Files"), ("keyword", "KeywordFiles")):
            lane = peaks.setdefault(kind, {})
            for key in ("attempted", "acknowledged"):
                value = row.get(key + suffix)
                if type(value) is not int or not lane.get(key, 0) <= value <= IDENTITY_LIMIT:
                    raise ValueError("Invalid or regressing publication sample")
                lane[key] = value
            if lane["acknowledged"] > lane["attempted"]:
                raise ValueError("Invalid sampled acknowledgement count")
    return peaks or None, truncated


def completed_publication_windows(logs_dir: Path, report: dict) -> dict:
    """Read retained aggregates after stopping one fresh target, independently of lookup proof."""
    windows = []
    try:
        for fields in diagnostic_logs.rust_log_fields(
            logs_dir, {}, target="emulebb_core::kad_publish_capacity",
            messages=("Kad publication window completed",),
        ):
            if len(windows) >= MAX_OBSERVATION_SECONDS // PUBLICATION_WINDOW + 1:
                return {"status": "overflow", "windows": []}
            windows.append(_publication_window(fields))
    except OSError:
        return {"status": "unreadable", "windows": []}
    except (ValueError, RecursionError):
        return {"status": "invalid", "windows": []}
    if not windows:
        return {"status": "missing", "windows": []}
    windows.sort(key=lambda window: window["windowIndex"])
    expected = 1
    for window in windows:
        if window["windowIndex"] != expected:
            return {"status": "inconsistent", "windows": []}
        expected += 1 + window["skippedWindows"]
    try:
        peaks, truncated = _first_window_peaks(report.get("samples", []))
    except ValueError:
        return {"status": "invalidSamples", "windows": windows}
    windows[0]["sampledPeaks"] = peaks
    status = "truncated" if any(window["countsTruncated"] for window in windows) else "observed"
    if (truncated and not windows[0]["countsTruncated"]) or (peaks and any(
        value > windows[0][kind][key] for kind in KINDS for key, value in peaks[kind].items()
    )):
        status = "inconsistent"
    return {"status": status, "windows": windows}


def _open_low_id(row: dict) -> bool:
    return (
        row["running"] and row["bootstrapped"] and row["gateAllowed"]
        and row["ed2kIdState"] == "low" and row["firewallState"] == "open"
    )


def publication_continuity(samples: list[dict], proof: dict) -> dict:
    """Do not accept old index hits as evidence of an active LowID publisher."""
    first, last = samples[0], samples[-1]
    duration = last["elapsedSeconds"] - first["elapsedSeconds"]
    reasons = sorted({row["gateBlockReason"] for row in samples if row["gateBlockReason"]})
    # Split at the first sample after each reachability and coverage boundary.
    # Coalesce only intervals too short to include two further observations.
    interval = max(5, duration / 600)
    boundaries = {offset for period in (PROOF_SECONDS, PUBLICATION_WINDOW)
                  for offset in range(period, int(duration) + 1, period)}
    cuts = [(0, 0)]
    for offset in sorted(boundaries):
        if min(offset - cuts[-1][0], duration - offset) < max(300, 3 * interval):
            continue
        pos = next(i for i, row in enumerate(samples) if row["elapsedSeconds"] >= first["elapsedSeconds"] + offset)
        cuts.append((offset, pos))
    cuts.append((duration, len(samples) - 1))
    checks = []
    for (offset, start), (_, end) in zip(cuts, cuts[1:]):
        rows = samples[start:end + 1]
        due = any(row[key] for row in rows[:-1]
                  for key in ("firstSourceDue", "firstKeywordDue", "overdueSources", "overdueKeywords"))
        open_rows = sum(_open_low_id(row) for row in rows[1:])
        stores = rows[-1]["storeDatagrams"] - rows[0]["storeDatagrams"]
        lookups = rows[-1]["lookupDatagrams"] - rows[0]["lookupDatagrams"]
        ticked = rows[-1]["updatedAt"] > rows[0]["updatedAt"]
        checks.append({
            "afterSeconds": offset, "due": due, "openSamples": open_rows, "tickAdvanced": ticked,
            "lookupDatagrams": lookups, "storeDatagrams": stores,
            "ok": open_rows > 0 and ticked and (not due or stores > 0),
        })
    required = max(1, 1 + int((duration - interval) // PROOF_SECONDS))
    age = proof["lastReplyAgeSeconds"]
    fresh = age is not None and max(proof["maximumGapSeconds"], age) < PROOF_SECONDS
    active = _open_low_id(last)
    return {
        "ok": proof["ok"] and proof["verifiedReplies"] >= required and fresh
        and proof["distinctTesters"] >= min(required, 2) and active and all(row["ok"] for row in checks),
        "gateBlockReasons": reasons, "requiredReplies": required, "tailOpen": active, "checks": checks,
    }


def _paired_index_match(query: dict) -> bool:
    """Require both wire matches in one index control, including their packet digests."""
    if query["cohort"] != "indexControl":
        return False
    digest = query["source"].get("fileHash")
    if not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{32}", digest):
        return False
    for kind in KINDS:
        row = query[kind]
        reply = row.get("replySha256")
        if (row["result"] != "matched" or row.get("fileHash") != digest
                or not isinstance(reply, str) or not re.fullmatch(r"[0-9a-f]{64}", reply)):
            return False
    return query["source"]["replySha256"] != query["keyword"]["replySha256"]


def _summarize(report: dict) -> None:
    samples = report["samples"]
    first, last = samples[0], samples[-1]
    counters = (*ACKS, "lookupDatagrams", "storeDatagrams")
    if any(a[key] > b[key] for a, b in zip(samples, samples[1:]) for key in counters):
        raise ValueError("Kad process counters regressed during observation")
    delta = {key: last[key] - first[key] for key in counters}
    accepted = sum(delta[key] for key in ACKS)
    report["window"] = {
        **delta, "ackedStores": accepted,
        "datagramsPerAckedStore": (
            round((delta["lookupDatagrams"] + delta["storeDatagrams"]) / accepted, 3)
            if accepted else None
        ),
        "capacityLimitedObserved": any(row["capacityLimited"] for row in samples),
        "countsTruncatedObserved": any(row["countsTruncated"] for row in samples),
        "limitingFactors": sorted({row["limitingFactor"] for row in samples if row["capacityLimited"]}),
        "maxSourceOverdueMillis": max(row["maxSourceOverdueMillis"] for row in samples),
        "maxKeywordOverdueMillis": max(row["maxKeywordOverdueMillis"] for row in samples),
    }
    report["firstAckUpperBoundSecondsFromTargetLaunch"] = {
        key: next((row["elapsedSeconds"] for row in samples if row[key]), None)
        for key in ACKS
    }
    observed = {}
    for kind in KINDS:
        results = [row[kind] for row in report["queries"]]
        observed[kind] = {
            "distinctFilesMatched": len({row["fileHash"] for row in results if row["result"] == "matched"}),
            "byCohort": {},
        }
        for cohort in ("randomFixture", "scheduled", "indexControl", "negative"):
            rows = [row[kind] for row in report["queries"] if row["cohort"] == cohort]
            observed[kind]["byCohort"][cohort] = {
                result: sum(row["result"] == result for row in rows)
                for result in ("matched", "noAnswer", "empty", "otherResults", "unexpected", "noCandidate")
            }
            observed[kind]["byCohort"][cohort]["distinctFilesMatched"] = len({
                row["fileHash"] for row in rows if row["result"] == "matched"
            })
    report["independentResults"] = observed
    report["pairedIndexControlMatches"] = sum(_paired_index_match(row) for row in report["queries"])
    report["witnessed"] = all(
        value["distinctFilesMatched"] > 0 and not value["byCohort"]["negative"]["unexpected"]
        for value in observed.values()
    )
    # Index-based controls can demonstrate protocol success even when no
    # unconditional sample was found. Never label such an outcome random.
    report["randomFixtureWitnessed"] = report["witnessed"] and all(
        value["byCohort"]["randomFixture"]["matched"] > 0 for value in observed.values()
    )


def observe(
    *, seconds: int, seed: int, root: Path, target_db: Path, seed_db: Path,
    address: str, seed_ip: str, reader_ip: str, target_spec, seed_spec, launched: float, report: dict,
    fetch_status, checkpoint,
) -> None:
    """Run only after the unchanged startup overlap assertion has passed."""
    validate_options(seconds, seed)
    if not seconds:
        return
    peer = Peer(
        address, seed_ip, reader_ip, seed_spec.udp_port, _identity(seed_db, "kad-node-id"),
        _identity(target_db, "ed2k-user-hash"), target_spec.tcp_port, target_spec.udp_port,
    )
    report.update(
        schema="emulebb.lan-kad-discovery.v1", durationSeconds=seconds, seed=seed,
        scope="one LAN index, cold startup, no distributed capacity or steady-state claim",
        selection={
            "randomFixture": "numeric-name files sampled without replacement before checking publication",
            "scheduled": "publisher schedule prefix, including unacknowledged attempts",
            "indexControl": "conditioned on recent index records, preferring one file for both queries when eligible",
            "negative": "absent synthetic hash and keyword, silence alone proves nothing",
        },
        samples=[], queries=[],
    )
    draws = _fixture_draws(root, seed, MAX_ROUNDS)
    absent = hashlib.sha256(f"absent:{seed}".encode("ascii")).digest()[:16]
    negative = (Probe(absent, 1, "absent"), Probe(absent, 1, "absent", "absent" + absent.hex()))
    interval = max(5.0, seconds / 600)
    gap = max(float(MIN_GAP), seconds / MAX_ROUNDS)
    start = next_poll = next_query = time.monotonic()
    # The first status request can finish after the query clock has started.
    report["scheduleStartSeconds"] = round(start - launched, 3)
    end = start + seconds
    while True:
        now = time.monotonic()
        if now >= next_poll or now >= end:
            status = fetch_status()
            now = time.monotonic()
            report["samples"].append(_status_sample(status, now - launched))
            next_poll = now + interval
        if now >= end:
            break
        turn = len(report["queries"])
        if now >= next_query:
            if turn >= MAX_ROUNDS or now + REPLY_TIMEOUT >= end:
                next_query = end
                continue
            cohort = "negative" if not turn else ("randomFixture", "scheduled", "indexControl")[(turn - 1) % 3]
            if cohort == "negative":
                probes = negative
            elif cohort == "randomFixture":
                probes = next(draws)
            else:
                probes = _conditioned_draws(target_db, seed_db, peer, cohort, seed + turn)
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
                udp.bind((peer.reader_ip, 0))
                sent = time.monotonic()
                rows = _exchange(udp, peer, probes, negative=cohort == "negative")
            report["queries"].append({"elapsedSeconds": round(sent - launched, 3), "cohort": cohort, **rows})
            _summarize(report)
            checkpoint()
            next_query = max(sent + MIN_GAP, start + (turn + 1) * gap)
            if any(row["result"] == "unexpected" for row in rows.values()):
                raise RuntimeError("The controlled Kad index answered an absent fixture key with results")
        time.sleep(max(0.0, min(next_poll, next_query, end) - time.monotonic()))
    _summarize(report)
    if not report["witnessed"]:
        raise RuntimeError("Independent source and keyword Kad discovery were not both observed")
