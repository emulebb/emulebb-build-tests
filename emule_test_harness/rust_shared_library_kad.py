"""Couple bounded loopback Kad publications to the shared-library load action."""

from __future__ import annotations

import ipaddress
import re
import selectors
import socket
import sqlite3
import time
from contextlib import ExitStack, closing
from dataclasses import dataclass, field
from pathlib import Path

from . import inbound_kad_publish as wire
from .buddy_callback_probe import _kad_uint128_wire_bytes, _port


_SAMPLE_INTERVAL_SECONDS = 1.0
_SAMPLE_TIMEOUT_SECONDS = 0.75
_MAX_SAMPLES = 180
_HIGH_OCCUPANCY_PER_FAMILY = 64
_PUBLICATIONS_PER_FAMILY = 8
_FIRST_PUBLISHER_ADDRESS = int(ipaddress.IPv4Address("127.1.0.1"))
_TABLES = {
    wire.KadPublishFamily.KEYWORD: "kad_keyword_publishes",
    wire.KadPublishFamily.SOURCE: "kad_source_publishes",
    wire.KadPublishFamily.NOTE: "kad_note_publishes",
}
_DATABASE_EVENT = b"Kad publish cache database work"
_OPERATIONS = (
    "delta", "begin_reconciliation", "mark_page", "prune_page", "finish_reconciliation",
)
_DATABASE_FIELDS = re.compile(
    rb'\boperation="?([a-z_]+)"?\s+changes=(\d+)\s+charged_bytes=(\d+)'
    rb'\s+database_elapsed_us=(\d+)\s+succeeded=(true|false)\b'
)


@dataclass
class _PublicationStats:
    planned: int = 0
    attempted: int = 0
    latencies_ms: list[float] = field(default_factory=list)

    def add(self, sample: _PublicationStats) -> None:
        self.planned += sample.planned
        self.attempted += sample.attempted
        self.latencies_ms.extend(sample.latencies_ms)

    def evidence(self) -> dict[str, object]:
        latencies = sorted(self.latencies_ms)
        return {
            "planned": self.planned,
            "attempted": self.attempted,
            "acked": len(latencies),
            "ackLatencyMs": {
                "p95": round(latencies[(95 * len(latencies) - 1) // 100], 3) if latencies else None,
                "max": round(latencies[-1], 3) if latencies else None,
            },
        }


class CoupledKadPublications:
    """Track exact ACKs for paced, deterministic publications on one isolated profile."""

    def __init__(self, endpoint: tuple[str, int]) -> None:
        address, port = endpoint
        if not isinstance(address, str) or not ipaddress.IPv4Address(address).is_loopback:
            raise ValueError("Kad publication endpoint must be a literal IPv4 loopback address")
        self._endpoint = (address, _port(port, "endpoint port"))
        self._publisher_count = 0
        self._sequence = 0
        self._last_sample_at = float("-inf")
        self._acknowledged = {family: set() for family in _TABLES}
        self._tiers = {
            tier: {family: _PublicationStats() for family in _TABLES}
            for tier in ("ready", "low", "high")
        }
        self._samples = {"ready": 0, "low": 0, "high": 0}
        self._minimum_family_occupancy: dict[str, tuple[int, int]] = {}

    def prove_ready(self) -> dict[str, object]:
        """Require a correlated ACK for one publication in each family before load."""
        if not self._samples["ready"]:
            self._publish("ready", 1)
        ready = self._tiers["ready"]
        missing = [family.name.lower() for family, row in ready.items() if not row.latencies_ms]
        if missing:
            raise RuntimeError(f"Kad readiness lacked ACKs for {', '.join(missing)}")
        return self._tier_evidence("ready")

    def sample(self) -> dict[str, object]:
        """Send a paced burst and wait at most one sample deadline for its ACKs."""
        now = time.monotonic()
        count = self._samples["low"] + self._samples["high"]
        if count >= _MAX_SAMPLES or now - self._last_sample_at < _SAMPLE_INTERVAL_SECONDS:
            return {}
        self._last_sample_at = now
        occupancy = min(len(targets) for targets in self._acknowledged.values())
        tier = "low" if occupancy < _HIGH_OCCUPANCY_PER_FAMILY else "high"
        first, _ = self._minimum_family_occupancy.get(tier, (occupancy, occupancy))
        self._minimum_family_occupancy[tier] = (first, occupancy)
        return self._publish(tier, _PUBLICATIONS_PER_FAMILY)

    def _publish(self, tier: str, per_family: int) -> dict[str, object]:
        rows = {family: _PublicationStats(planned=per_family) for family in _TABLES}
        with ExitStack() as stack:
            selector = stack.enter_context(selectors.DefaultSelector())
            deadline = time.monotonic() + _SAMPLE_TIMEOUT_SECONDS
            # Model independent publishers. Each sends one request per family,
            # within the daemon's ordinary per-address admission limits.
            for _ in range(per_family):
                if time.monotonic() >= deadline:
                    break
                address = str(ipaddress.IPv4Address(_FIRST_PUBLISHER_ADDRESS + self._publisher_count))
                self._publisher_count += 1
                identity = b"kad-peer" + self._publisher_count.to_bytes(8, "big")
                udp = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
                udp.bind((address, 0))
                pending: dict[bytes, tuple[wire.KadPublishFamily, bytes, float]] = {}
                for family, row in rows.items():
                    self._sequence += 1
                    target = b"kad-mix-" + self._sequence.to_bytes(8, "big")
                    publication = wire.KadPublication(family, target, identity)
                    encoded_target = _kad_uint128_wire_bytes(target, "target")
                    packet = wire._encode_publication(publication, encoded_target)
                    sent_at = time.monotonic()
                    if sent_at >= deadline:
                        break
                    udp.settimeout(deadline - sent_at)
                    try:
                        udp.sendto(packet, self._endpoint)
                    except TimeoutError:
                        break
                    row.attempted += 1
                    pending[encoded_target] = (family, target, sent_at)
                if pending:
                    udp.setblocking(False)
                    selector.register(udp, selectors.EVENT_READ, pending)
            while selector.get_map() and (remaining := deadline - time.monotonic()) > 0:
                for key, _ in selector.select(remaining):
                    try:
                        packet, sender = key.fileobj.recvfrom(wire.MAX_UDP_DATAGRAM_BYTES)
                    except (BlockingIOError, ConnectionResetError):
                        continue
                    received_at = time.monotonic()
                    if received_at > deadline:
                        break
                    if sender != self._endpoint or len(packet) not in (19, 20):
                        continue
                    if not packet.startswith(wire.PUBLISH_RESPONSE):
                        continue
                    reply = key.data.pop(packet[2:18], None)
                    if reply is not None:
                        family, target, sent_at = reply
                        rows[family].latencies_ms.append((received_at - sent_at) * 1000)
                        self._acknowledged[family].add(target)
                    if not key.data:
                        selector.unregister(key.fileobj)
        for family, row in rows.items():
            self._tiers[tier][family].add(row)
        self._samples[tier] += 1
        return {
            "tier": tier,
            "families": {family.name.lower(): row.evidence() for family, row in rows.items()},
        }

    def _tier_evidence(self, tier: str) -> dict[str, object]:
        occupancy = self._minimum_family_occupancy.get(tier)
        return {
            "samples": self._samples[tier],
            "minimumFamilyAckedTargetsBeforeFirstAndLastSample": occupancy,
            "families": {
                family.name.lower(): row.evidence() for family, row in self._tiers[tier].items()
            },
        }

    def evidence(self) -> dict[str, object]:
        """Report fixed-size counts and ACK latency summaries without target IDs."""
        return {tier: self._tier_evidence(tier) for tier in self._tiers}

    def verify_persisted(self, profile_db: Path) -> dict[str, object]:
        """After shutdown, confirm every exact ACKed target in its physical table."""
        unproven = [
            f"{tier}/{family.name.lower()}"
            for tier, rows in self._tiers.items()
            for family, row in rows.items()
            if not row.latencies_ms
        ]
        if unproven:
            raise RuntimeError(f"Kad publication ACKs missing for {', '.join(unproven)}")
        result = {}
        with closing(sqlite3.connect(profile_db.resolve().as_uri() + "?mode=ro", uri=True)) as conn:
            for family, table in _TABLES.items():
                targets = self._acknowledged[family]
                select = f"SELECT 1 FROM {table} WHERE target_node_id = ? AND valid = 1 LIMIT 1"
                persisted = sum(
                    conn.execute(select, (target,)).fetchone() is not None for target in targets
                )
                result[family.name.lower()] = {"acked": len(targets), "persisted": persisted}
        if missing := [
            family for family, row in result.items() if row["acked"] != row["persisted"]
        ]:
            raise RuntimeError(f"ACKed Kad publications missing after shutdown for {', '.join(missing)}")
        return {"ok": True, "families": result}


def summarize_database_work(log_path: Path, shutdown_offset: int) -> dict[str, object]:
    """Aggregate the daemon's console events on either side of the shutdown offset."""
    def new_phase() -> dict[str, object]:
        return {"operations": {}, "parseFailures": 0}

    phases = {"steadyState": new_phase(), "shutdownDrain": new_phase()}
    offset = 0
    with log_path.open("rb") as log:
        for line in log:
            phase = phases["steadyState" if offset < shutdown_offset else "shutdownDrain"]
            offset += len(line)
            if _DATABASE_EVENT not in line:
                continue
            fields = _DATABASE_FIELDS.search(line)
            if fields is None or (operation := fields[1].decode("ascii")) not in _OPERATIONS:
                phase["parseFailures"] += 1
                continue
            work = phase["operations"].setdefault(operation, {
                "succeeded": 0, "failed": 0, "changes": 0, "chargedBytes": 0,
                "elapsedUs": 0, "maxElapsedUs": 0,
            })
            work["succeeded" if fields[5] == b"true" else "failed"] += 1
            changes, charged_bytes, elapsed = map(int, fields.group(2, 3, 4))
            work["changes"] += changes
            work["chargedBytes"] += charged_bytes
            work["elapsedUs"] += elapsed
            work["maxElapsedUs"] = max(work["maxElapsedUs"], elapsed)
    return phases
