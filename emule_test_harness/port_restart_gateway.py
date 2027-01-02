"""Real, isolated Linux IPv4 translation for the #744 IGD restart scenario."""

from __future__ import annotations

import threading
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from ipaddress import IPv4Address, IPv4Network
from pathlib import Path

from . import native_kad_nat as nat, port_restart_igd as igd

READER = "192.0.2.91"
_COUNTERS = (
    *(f"{protocol}_{edge}_{direction}" for protocol in ("tcp", "udp")
      for edge in ("lan", "wan") for direction in ("in", "out")),
    *(f"tcp_{reader}wan_{direction}_{port}" for reader in ("", "native_")
      for direction in ("in", "out") for port in igd.TCP_PORTS),
    "tcp_native_lan_in", "tcp_native_lan_out",
)


def _rules(aliases: tuple[str, ...], native_reader: str | None = None) -> str:
    """Replace the private Buddy rules before launching the first daemon."""
    if not {nat.RELAY, READER}.issubset(aliases) or any(
        not any(IPv4Address(alias) in IPv4Network(net) for net in nat.NETWORKS) for alias in aliases
    ):
        raise ValueError("Expected only the private server and witnesses")
    incoming = f'iifname "wan" ip saddr @witnesses ip daddr {igd.WAN}'
    outgoing = f'oifname "wan" ip saddr {igd.WAN} ip daddr @witnesses'
    to_client = f'iifname "wan" oifname "lan" ip saddr @witnesses ip daddr {igd.CLIENT}'
    source = f'oifname "wan" ip saddr {igd.CLIENT} ip daddr @witnesses'
    from_client = f'iifname "lan" {source}'
    control = f'iifname "lan" ip saddr {igd.CLIENT}'
    tcp_in = f"{to_client} tcp dport 4662 ct status dnat ct original proto-dst @tcp_grants"
    tcp_out = f"{from_client} tcp sport 4662 ct status dnat ct original proto-dst @tcp_grants"
    counters = "\n    ".join(f"counter {name} {{ }}" for name in _COUNTERS)
    readers = {READER: ""}
    if native_reader is not None:
        if aliases.count(native_reader) != 1 or native_reader in (READER, nat.RELAY):
            raise ValueError("The native file reader needs a separate private address")
        readers[native_reader] = "native_"
    # An earlier scripted connection can still be draining. Only credit packets
    # from the selected reader on both sides of the translation.
    by_port_in = "\n        ".join(
        f"{incoming} ip saddr {ip} tcp dport {port} counter name tcp_{prefix}wan_in_{port}"
        for ip, prefix in readers.items() for port in igd.TCP_PORTS
    )
    by_port_out = "\n        ".join(
        f"{outgoing} ip daddr {ip} tcp sport {port} ct status dnat counter name tcp_{prefix}wan_out_{port}"
        for ip, prefix in readers.items() for port in igd.TCP_PORTS
    )
    by_reader = "\n        ".join(
        f"{tcp_in} ip saddr {ip} counter name tcp_{prefix}lan_in\n        "
        f"{tcp_out} ip daddr {ip} counter name tcp_{prefix}lan_out"
        for ip, prefix in readers.items()
    )
    # WHY: Conntrack can retain translations after a delete. Require a current grant
    # on the forwarding path as well as when creating each new DNAT association.
    return f"""delete table ip buddy
table ip buddy {{
    set witnesses {{ type ipv4_addr; elements = {{ {", ".join(aliases)} }}; }}
    set tcp_grants {{ type inet_service; size {len(igd.TCP_PORTS)}; }}
    set udp_grants {{ type inet_service; size 1; }}
    {counters}
    chain control {{
        type filter hook input priority filter; policy drop;
        {control} ip daddr {igd.GROUP} udp dport 1900 accept
        {control} ip daddr {igd.LAN} tcp dport {igd.HTTP_PORT} accept
    }}
    chain arrival {{
        type filter hook prerouting priority -150; policy accept;
        {incoming} tcp dport @tcp_grants counter name tcp_wan_in
        {incoming} udp dport @udp_grants counter name udp_wan_in
        {by_port_in}
    }}
    chain destination {{
        type nat hook prerouting priority dstnat; policy accept;
        {incoming} tcp dport @tcp_grants dnat to {igd.CLIENT}:4662
        {incoming} udp dport @udp_grants dnat to {igd.CLIENT}:4672
    }}
    chain route {{
        type filter hook forward priority filter; policy drop;
        ct state invalid drop
        {by_reader}
        {tcp_in} accept
        {tcp_out} accept
        {to_client} udp dport @udp_grants counter name udp_lan_in accept
        {from_client} udp sport @udp_grants counter name udp_lan_out accept
        {from_client} ct direction original meta l4proto {{ tcp, udp }} accept
        {to_client} ct direction reply ct status snat ct state established meta l4proto {{ tcp, udp }} accept
    }}
    chain source {{
        type nat hook postrouting priority srcnat; policy accept;
        {source} udp sport 4672 snat to {igd.WAN}:4672
        {source} meta l4proto {{ tcp, udp }} snat to {igd.WAN}
    }}
    chain departure {{
        type filter hook postrouting priority 110; policy accept;
        {outgoing} tcp sport @tcp_grants ct status dnat counter name tcp_wan_out
        {outgoing} udp sport @udp_grants counter name udp_wan_out
        {by_port_out}
    }}
}}
"""


class Gateway(igd.IGD):
    """Keep the fixture ledger and the router's two forwarding sets in sync."""

    def __init__(self, connection: nat.Connection):
        self.connection = connection
        super().__init__(self._set_forward)

    def _set_forward(self, protocol: str, port: int, active: bool) -> None:
        if (protocol, port) != ("UDP", 4672) and not (protocol == "TCP" and port in igd.TCP_PORTS):
            raise ValueError("Port outside the private restart fixture")
        self.connection.router.run(
            "nft", "add" if active else "delete", "element", "ip", "buddy",
            protocol.lower() + "_grants", "{", str(port), "}",
        )

    def counters(self) -> dict[str, int]:
        """Count IPv4 bytes. TCP LAN and port-specific WAN samples isolate the file reader."""
        snapshot = self.connection.counters()
        values = {}
        for name in _COUNTERS:
            counter = snapshot[name]
            packets, octets = counter["packets"], counter["bytes"]
            minimum = 40 if name.startswith("tcp") else 28
            if (type(packets) is not int or type(octets) is not int or packets < 0
                    or octets < minimum * packets or bool(packets) != bool(octets)):
                raise ValueError("Incomplete IPv4 translation counters")
            values[name] = octets
        return values


def open_gateway(
    owned: ExitStack, parent: tuple[str, ...], *, profiles: Path, aliases: tuple[str, ...],
    native_reader: str | None = None,
) -> Gateway:
    """Create an IGD only inside the verified private unshare guest, with no default route."""
    rules = _rules(aliases, native_reader)
    nat._open_private_bridge(parent, aliases, profiles=profiles)
    connection = nat._connect(owned, nat.TARGET, False)
    router, client = connection.router, connection.client
    if router.identity == client.identity:
        raise RuntimeError("The IGD and daemon need separate network namespaces")
    router.run("nft", "--file", "-", source=rules)
    router.ip("addr", "add", igd.WAN + "/32", "dev", "wan")
    for network in nat.NETWORKS:
        router.ip("route", "replace", network, "dev", "wan", "src", igd.WAN)
    router.ip("addr", "del", nat.TARGET.outside + "/32", "dev", "wan")
    nat._command("ip", "route", "add", igd.WAN + "/32", "dev", "lab", "src", nat.RELAY)
    client.ip("route", "add", igd.GROUP + "/32", "dev", "client", "src", igd.CLIENT)
    for scope in (router, client, None):
        nat._check_routes(scope)

    gateway = Gateway(connection)
    worker = owned.enter_context(ThreadPoolExecutor(max_workers=1, thread_name_prefix="private-igd"))
    http, ssdp = worker.submit(igd.bind, owned, router, gateway).result()
    stop = threading.Event()
    service = worker.submit(igd.serve, http, ssdp, stop)
    owned.callback(service.result, timeout=15)
    owned.callback(stop.set)
    return gateway
