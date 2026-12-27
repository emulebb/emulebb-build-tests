"""Shared provider-owned assignment fixture for host and isolated tunnel runs."""

from __future__ import annotations

import json
import time
from pathlib import Path


def write_assignment(directory: Path, port: int, *, validity_ms: int = 120_000, readable_in_container: bool = False) -> dict:
    """Simulate one atomic update by the external owner."""
    now = time.time_ns() // 1_000_000
    lease = {"port": port, "issuedAtUnixMs": now, "expiresAtUnixMs": now + validity_ms}
    temporary = directory / "owner.tmp"
    temporary.write_text(json.dumps(lease), encoding="ascii")
    temporary.chmod(0o644 if readable_in_container else 0o600)
    temporary.replace(directory / "lease.json")
    return lease


def admitted_assignment(network: dict, port: int, identity: str, address: str) -> bool:
    """Validate the grant and route before demanding any P2P service."""
    grant = network["diagnostics"]["forwardedPort"]
    binding = network["binding"]
    return (grant["source"] == "leaseFile" and grant["status"] == "assigned" and grant["port"] == port
            and not grant["bindConflict"] and binding["resolveResult"] == "resolved"
            and binding["activeInterfaceId"] == identity and binding["activeConfiguredAddress"] == address)


def observed_external_port(network: dict, port: int, identity: str, address: str = "127.0.0.1") -> bool:
    """Match the guarded binding and both transports with no gateway claim."""
    if not admitted_assignment(network, port, identity, address):
        return False
    diagnostics = network["diagnostics"]
    if len(diagnostics["endpoints"]) != 2:
        return False
    rows = {row["role"]: row for row in diagnostics["endpoints"]}
    return set(rows) == {"ed2k_peer_tcp", "kad_udp"} and all(
        row["localAddress"] == f"{address}:{port}" and row["advertisedPort"] == port
        and row["gatewayGrant"] is None for row in rows.values()
    )
