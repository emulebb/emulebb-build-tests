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


@dataclass
class PublicationWitnesses:
    """Keep the firewall tester outside routing until a fresh NODE referral."""

    port: int
    tester: LocalKadPeer
    reporters: list[LocalKadPeer]
    seed_ip: str
    reader_ip: str
    armed: threading.Event = field(default_factory=threading.Event)

    def advertise_index(self, database: Path, udp_port: int, tcp_port: int) -> None:
        """Refer STORE lookups to the real peer, never to the reader or fresh tester."""
        contact = StoreReferral(self.seed_ip, udp_port, tcp_port, _identity(database, "kad-node-id"))
        for reporter in self.reporters:
            reporter.store_referral = contact

    def referrals(self, _target: bytes) -> tuple[LocalKadPeer, ...]:
        return (self.tester,) if self.armed.is_set() else ()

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
            and details[0]["internalPort"] == self.port and details[0]["externalPort"] == 0
            and details[0]["priorUdp"] is False and details[0]["senderKeyPresent"] is True
        )
        return {
            "ok": valid, "armed": self.armed.is_set(), "distinctPortReporters": reporters,
            "keyedUdpProbeReplies": keyed, "requests": details[:2],
        }


def start_publication_witnesses(owned: ExitStack, address: str, port: int) -> PublicationWitnesses:
    """Use private peers for routing and one fresh IP for the unsolicited UDP reply."""
    # The managed eD2K server assigns private addresses LowID. A real callback
    # path is therefore required even when all listeners are on this host.
    # Kad routing excludes the local IP even on another port. Keep the
    # querying socket independent of both publisher and index identities.
    hosts = native_kad_network.acquire_private_peers(owned, 13)
    if len(set(hosts)) != 13 or address in hosts:
        raise ValueError("Private Kad witnesses must have distinct addresses")
    tester = LocalKadPeer(hosts[0], {address}, firewall_reply="keyed-probe")
    owned.callback(tester.close)
    tester.start()
    proof = PublicationWitnesses(port, tester, [], hosts[1], hosts[2])
    for host in hosts[3:]:
        reporter = LocalKadPeer(
            host, {address, proof.seed_ip}, route_referrals=proof.referrals,
            referral_peer=(address, port), node_only_referrals=True,
        )
        owned.callback(reporter.close)
        reporter.start()
        proof.reporters.append(reporter)
    return proof


def validate_options(seconds: int, seed: int) -> None:
    if seconds != 0 and not 300 <= seconds <= 7 * 86400:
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
    draws: list[Probe | None] = []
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
                    "AND source_ip=? AND source_tcp_port=? AND source_udp_port=? ORDER BY id DESC LIMIT 64",
                    (peer.publisher, peer.address, peer.tcp_port, peer.udp_port),
                ).fetchall(),
                "keyword": index.execute(
                    "SELECT ed2k_hash, target_node_id FROM kad_keyword_publishes "
                    "WHERE valid=1 ORDER BY id DESC LIMIT 64"
                ).fetchall(),
            }
        rng = random.Random(seed)
        for kind in KINDS:
            choices = candidates[kind]
            rng.shuffle(choices)
            for digest, term in choices:
                row = sender.execute(
                    "SELECT display_name, size_bytes FROM known_files WHERE ed2k_hash=?", (digest,)
                ).fetchone()
                if not row or not (match := NUMERIC_NAME.fullmatch(row[0])):
                    continue
                if kind == "keyword":
                    terms = ("file", match[1])
                    if isinstance(term, bytes):
                        term = next((key for key in terms if _md4_digest(key.encode("ascii")) == term), None)
                    if term not in terms:
                        continue
                draws.append(Probe(digest, row[1], row[0], term))
                break
            else:
                draws.append(None)
    return draws[0], draws[1]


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
    return {
        "elapsedSeconds": round(elapsed, 3),
        **{key: coverage[key] for key in (*COVERAGE_INTS, *COVERAGE_FLAGS, "limitingFactor")},
        **{key: publish[key] for key in ACKS},
    }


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
    fetch_diagnostics, checkpoint,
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
            "indexControl": "positive controls drawn from recent index records",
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
    end = start + seconds
    while True:
        now = time.monotonic()
        if now >= next_poll or now >= end:
            diagnostics = fetch_diagnostics()
            now = time.monotonic()
            report["samples"].append(_snapshot(diagnostics["kadPublish"], now - launched))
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
