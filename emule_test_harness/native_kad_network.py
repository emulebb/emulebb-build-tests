"""Owned addresses for the isolated native Kad clients and supporting witnesses."""

from __future__ import annotations

import ipaddress
from contextlib import ExitStack
from dataclasses import dataclass

from . import ed2k_server
from .lan_ip_pool import LanIpPool


@dataclass(frozen=True)
class NativeKadNetwork:
    daemon: str
    reporters: list[str]
    reader_hosts: list[str]
    helpers: list[str]


def _private_bridge() -> str:
    _, bridge = ed2k_server.resolve_managed_server_windows_route()
    address = ipaddress.IPv4Address(bridge)
    if not any(address in ipaddress.IPv4Network(cidr) for cidr in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")):
        raise RuntimeError("Local Kad requires the private Windows/WSL bridge")
    return bridge


def _private_pool(owned: ExitStack, bridge: str) -> LanIpPool:
    # Windows will not send to loopback from a TEST-NET source. Keep the
    # private bridge's normal address checks and release all aliases together.
    return owned.enter_context(LanIpPool(
        bridge, prefix_length=32, candidate_network=str(ipaddress.ip_network(f"{bridge}/24", strict=False)),
    ))


def acquire_private_peers(owned: ExitStack, count: int) -> list[str]:
    """Allocate only the local witnesses when both clients already own addresses."""
    return _private_pool(owned, _private_bridge()).acquire(count)


def acquire(
    owned: ExitStack, network: str, *, reader_seeds: bool = False, callback_waiter: bool = False,
    rendezvous: bool = False,
) -> NativeKadNetwork:
    """Keep both clients, indexes and all relay candidates on the same host."""
    if rendezvous and (reader_seeds or callback_waiter):
        raise ValueError("Choose one native alias layout")
    bridge = _private_bridge()
    # aMule rejects loopback Kad routes. Keep the observed source and
    # Buddy addresses intact all the way through the independent read.
    aliases = owned.enter_context(LanIpPool(bridge, prefix_length=32, candidate_network=network))
    hosts = aliases.acquire(9 if rendezvous else 7 if reader_seeds else 5, probe_lan=False)
    private = _private_pool(owned, bridge)
    if reader_seeds:
        # The reader's nodes URL and both supporting indexes must be TEST-NET-2.
        return NativeKadNetwork(hosts[0], private.acquire(1), hosts[1:5], hosts[5:])
    # Use ten distinct private peers for FINDBUDDY. Public contacts
    # outside the search tolerance only participate in the routing walk.
    local = private.acquire(11)
    other = owned.enter_context(LanIpPool(bridge, prefix_length=32, candidate_network="192.0.2.0/24"))
    # The first TEST-NET-1 host is the capture control. Give concurrent
    # native bootstrap and firewall lookups disjoint referral addresses.
    controls = 5 if callback_waiter else 3 if rendezvous else 1
    helpers = [local[0], *other.acquire(controls, probe_lan=False)]
    return NativeKadNetwork(hosts[0], local[1:], hosts[1:], helpers)
