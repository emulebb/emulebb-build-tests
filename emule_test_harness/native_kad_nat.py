"""Private Linux namespaces for the optional two-translator Kad Buddy qualification.

Only the already isolated test runner creates links. Its bridge has no
physical member, external route or public uplink. All rules belong to the
two disposable router namespaces. The clients run with no capabilities.
"""

from __future__ import annotations

import ipaddress
import json
import os
import subprocess
import time
from contextlib import ExitStack
from dataclasses import dataclass
from pathlib import Path

# The three documentation ranges and the ten private Kad reporters are
# present on the parent bridge. Clients have no default or host-facing route.
NETWORKS = ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "10.66.0.0/24")
RELAY = "198.51.100.41"
CLIENT_COMMAND = ("setpriv", "--no-new-privs", "--bounding-set=-all", "--ambient-caps=-all", "--inh-caps=-all", "--")


@dataclass(frozen=True)
class Endpoint:
    index: int
    private: str
    outside: str
    tcp: int
    udp: int
    control: int
    symmetric: int


TARGET = Endpoint(1, "10.64.1.2", "198.51.100.221", 41001, 41102, 41203, 43211)
READER = Endpoint(2, "10.64.2.2", "203.0.113.222", 42001, 42102, 42203, 44212)


def _rules(endpoint: Endpoint, restricted: bool) -> str:
    """Use the real kernel conntrack and NAT paths in a fresh, owned router."""
    if type(restricted) is not bool or (endpoint is not TARGET and endpoint is not READER):
        raise ValueError("Expected a closed test topology")
    peer = READER if endpoint is TARGET else TARGET
    local, outer, other, udp = endpoint.private, endpoint.outside, peer.outside, endpoint.udp
    # On the positive path only an observed outbound UDP datagram can open
    # the peer's port. An untouched listener gets no inbound translation.
    # For the restrictive control the peer gets a different source port
    # from the one seen by the intermediary and no independent filtering.
    pinhole = "" if restricted else (
        f'iifname "wan" ip saddr {other} ip daddr {outer} udp dport @active dnat to {local}'
    )
    # With only an address in the fallback SNAT rule, conntrack can
    # reuse the peer-facing port for the subsequent Buddy request.
    remap = (
        f'oifname "wan" ip saddr {local} ip daddr {other} udp sport {udp} '
        f'snat to {outer}:{endpoint.symmetric}\n'
        f'        oifname "wan" ip saddr {local} udp sport {udp} snat to {outer}:{udp}'
    ) if restricted else ""
    remapped = (
        f'iifname "wan" ip saddr {other} ip daddr {outer} udp sport {peer.symmetric} counter name remapped'
    ) if restricted else ""
    return f"""table ip buddy {{
    set active {{
        type inet_service
        flags dynamic,timeout
        timeout 6m
        size 1
    }}
    counter attempted {{ }}
    {"counter remapped { }" if restricted else ""}
    counter peer_in {{ }}
    counter peer_out {{ }}
    counter peer_tcp {{ }}
    counter signal_in {{ }}
    counter signal_out {{ }}
    counter observed {{ }}
    chain arrival {{
        type filter hook prerouting priority -150; policy accept;
        iifname "wan" ip saddr {other} ip daddr {outer} meta l4proto udp counter name attempted
        {remapped}
        iifname "wan" ip saddr {other} ip daddr {outer} meta l4proto tcp counter name peer_tcp
    }}
    chain destination {{
        type nat hook prerouting priority dstnat; policy accept;
        {pinhole}
    }}
    chain route {{
        type filter hook forward priority filter; policy drop;
        iifname "lan" oifname "wan" ip saddr {local} udp sport {udp} update @active {{ udp sport timeout 6m }} counter name observed
        iifname "wan" ip saddr {other} ip daddr {local} udp dport {udp} counter name peer_in
        iifname "lan" ip saddr {local} ip daddr {other} udp sport {udp} counter name peer_out
        iifname "lan" ip saddr {local} ip daddr {RELAY} counter name signal_out
        iifname "wan" ip saddr {RELAY} ip daddr {local} counter name signal_in
        iifname "lan" oifname "wan" ip saddr {local} ip daddr {{ {", ".join(NETWORKS)} }} meta l4proto {{ tcp, udp }} accept
        iifname "wan" oifname "lan" ip daddr {local} ip saddr {{ {", ".join(NETWORKS)} }} meta l4proto {{ tcp, udp }} accept
    }}
    chain source {{
        type nat hook postrouting priority srcnat; policy accept;
        {remap}
        oifname "wan" ip saddr {local} snat to {outer}
    }}
}}
"""


def _command(*args: str, source: str | None = None) -> str:
    result = subprocess.run(args, input=source, capture_output=True, text=True, check=False, timeout=10)
    if result.returncode:
        raise RuntimeError(f"Fixture setup failed for {args[0]}: {result.stderr.strip()[-500:]}")
    return result.stdout


def isolation_parent() -> tuple[str, ...]:
    return tuple(os.readlink(f"/proc/self/ns/{family}") for family in ("uts", "net", "user", "mnt"))


def _check_isolation(parent: tuple[str, ...]) -> None:
    # Never configure a caller's host interfaces, even on standalone invocation.
    uid_map = Path("/proc/self/uid_map").read_text(encoding="ascii").split()
    links = json.loads(_command("ip", "-j", "link", "show"))
    routes = json.loads(_command("ip", "-j", "route", "show", "table", "all"))
    if (
        len(uid_map) != 3 or uid_map[0] != "0" or int(uid_map[1]) <= 0 or uid_map[2] != "1"
        or len(links) != 1 or links[0].get("ifname") != "lo" or "UP" in links[0].get("flags", [])
        or routes
    ):
        raise RuntimeError("A fresh unprivileged user and network namespace is required")
    for before, after in zip(parent, isolation_parent(), strict=True):
        if before == after:
            raise RuntimeError("Child namespace isolation missing")


def _private_profiles(directory: Path) -> None:
    """Keep guest credentials off DrvFS, which can report 0777 even after chmod."""
    directory.mkdir(mode=0o700)
    _command("mount", "--no-mtab", "-t", "tmpfs", "-o",
             "mode=0700,size=96m,nr_inodes=8192,nodev,nosuid,noexec", "tmpfs", str(directory))
    info = directory.stat()
    if (info.st_uid != 0 or info.st_mode & 0o777 != 0o700
            or info.st_dev == directory.parent.stat().st_dev):
        raise RuntimeError("A separate owner-only guest filesystem is required")



@dataclass
class Namespace:
    holder: subprocess.Popen
    identity: str

    def prefix(self) -> list[str]:
        if self.holder.poll() is not None or os.readlink(f"/proc/{self.holder.pid}/ns/net") != self.identity:
            raise RuntimeError("A fixture namespace stopped")
        return ["nsenter", f"--net=/proc/{self.holder.pid}/ns/net", "--"]

    def run(self, *args: str, source: str | None = None) -> str:
        return _command(*self.prefix(), *args, source=source)

    def ip(self, *args: str) -> None:
        self.run("ip", *args)

    def client_prefix(self) -> list[str]:
        return [*self.prefix(), *CLIENT_COMMAND]


def _new_namespace(owned: ExitStack) -> Namespace:
    process = owned.enter_context(subprocess.Popen(
        ["unshare", "--net", "--", "cat"], stdin=subprocess.PIPE, stdout=subprocess.DEVNULL,
    ))
    current = os.readlink("/proc/self/ns/net")
    end = time.monotonic() + 5
    while process.poll() is None and time.monotonic() < end:
        child = os.readlink(f"/proc/{process.pid}/ns/net")
        if child != current:
            namespace = Namespace(process, child)
            links = json.loads(namespace.run("ip", "-j", "link", "show"))
            if [link["ifname"] for link in links] != ["lo"]:
                raise RuntimeError("An isolated namespace contains an unrelated interface")
            namespace.ip("link", "set", "lo", "up")
            return namespace
        time.sleep(0.01)
    raise RuntimeError("Could not establish the private router or client namespace")


def _check_routes(scope: Namespace | None) -> None:
    run = scope.run if scope else _command
    if json.loads(run("ip", "-j", "route", "show", "default")):
        raise RuntimeError("The private fixture acquired an unexpected default route")


@dataclass
class Connection:
    peer: Endpoint
    router: Namespace
    client: Namespace

    def configure(self, native, config, ports, report):
        from .amule_client import NamespaceControl

        ports.update(client2_tcp=self.peer.tcp, client2_udp=self.peer.udp, client2_ec=self.peer.control)
        report["nat"] = {"inside": self.peer.private, "outside": self.peer.outside, "tcp": self.peer.tcp, "udp": self.peer.udp}
        def client_prefix():
            return [*self.client.client_prefix(), "env", f"HOME={config}", f"TMPDIR={config}"]

        return NamespaceControl(native.control_executable, config, client_prefix)

    def counters(self) -> dict[str, dict[str, int]]:
        table = json.loads(self.router.run("nft", "-j", "list", "table", "ip", "buddy"))
        values = (row["counter"] for row in table["nftables"] if "counter" in row)
        return {
            counter["name"]: {k: counter[k] for k in ("bytes", "packets")}
            for counter in values
        }


def _connect(owned: ExitStack, endpoint: Endpoint, restricted: bool) -> Connection:
    rules = _rules(endpoint, restricted)
    router = _new_namespace(owned)
    client = _new_namespace(owned)
    inside = f"10.64.{endpoint.index}.1"
    outer = f"translator{endpoint.index}"
    _command("ip", "link", "add", outer, "type", "veth", "peer", "name", "wan", "netns", str(router.holder.pid))
    _command("ip", "link", "set", outer, "master", "lab")
    _command("ip", "link", "set", outer, "up")
    router.ip("link", "add", "lan", "type", "veth", "peer", "name", "client", "netns", str(client.holder.pid))
    router.ip("addr", "add", endpoint.outside + "/32", "dev", "wan")
    router.ip("addr", "add", inside + "/30", "dev", "lan")
    router.ip("link", "set", "lan", "up")
    router.ip("link", "set", "wan", "up")
    client.ip("addr", "add", endpoint.private + "/30", "dev", "client")
    client.ip("link", "set", "client", "up")
    for network in NETWORKS:
        router.ip("route", "add", network, "dev", "wan", "src", endpoint.outside)
        client.ip("route", "add", network, "via", inside)
    _check_routes(router)
    _check_routes(client)
    router.run("nft", "--file", "-", source=rules)
    router.run("sysctl", "-q", "-w", "net.ipv4.ip_forward=1")
    return Connection(endpoint, router, client)


def _open_private_bridge(parent: tuple[str, ...], aliases: tuple[str, ...], *, profiles: Path) -> None:
    """Confine local peers to disposable Linux addresses and a private profile mount."""
    _check_isolation(parent)
    _private_profiles(profiles)
    _command("hostname", "localhost")
    _command("ip", "link", "set", "lo", "up")
    _command("ip", "link", "add", "lab", "type", "bridge")
    _command("ip", "link", "set", "lab", "up")
    for name in aliases:
        address = ipaddress.IPv4Address(name)
        if not any(address in ipaddress.IPv4Network(net) for net in NETWORKS) or name in (TARGET.outside, READER.outside):
            raise ValueError("Witness outside the private fixture")
        _command("ip", "addr", "add", name + "/32", "dev", "lab")
    for net in NETWORKS:
        _command("ip", "route", "add", net, "dev", "lab", "src", RELAY)
    _check_routes(None)


def open_peer_lab(owned: ExitStack, parent: tuple[str, ...], *, profiles: Path, publisher: str) -> Namespace:
    """Link a publisher directly to the isolated bridge, without NAT or a default route."""
    if (ipaddress.IPv4Address(publisher) not in ipaddress.IPv4Network("198.51.100.0/24")
            or publisher == RELAY):
        raise ValueError("The publisher needs a distinct TEST-NET-2 address")
    _open_private_bridge(parent, (RELAY,), profiles=profiles)
    peer = _new_namespace(owned)
    _command("ip", "link", "add", "publisher", "type", "veth", "peer", "name", "client", "netns", str(peer.holder.pid))
    _command("ip", "link", "set", "publisher", "master", "lab")
    _command("ip", "link", "set", "publisher", "up")
    peer.ip("addr", "add", publisher + "/24", "dev", "client")
    peer.ip("link", "set", "client", "up")
    _check_routes(peer)
    _check_routes(None)
    return peer


def open_lab(
    owned: ExitStack, parent: tuple[str, ...], aliases: tuple[str, ...], *, profiles: Path, restricted: bool,
) -> tuple[Connection, Connection]:
    _open_private_bridge(parent, aliases, profiles=profiles)
    first = _connect(owned, TARGET, restricted)
    second = _connect(owned, READER, restricted)
    if len({host.identity for pair in (first, second) for host in (pair.router, pair.client)}) != 4:
        raise RuntimeError("The peers and NATs must be independent")
    return first, second


def evidence(
    *, before: list[dict], after: list[dict], restricted: bool, size: int, delivered: bool,
) -> dict:
    """Count translated traffic separately from the application-side receipt."""
    if len(before) != 2 or len(after) != 2 or size <= 0 or type(restricted) is not bool:
        raise ValueError("Need two disjoint NAT observations")
    result = []
    for previous, latest in zip(before, after, strict=True):
        row = {}
        names = ("attempted", "peer_in", "peer_out", "peer_tcp", "signal_in", "signal_out", "observed")
        for name in (*names, "remapped") if restricted else names:
            fields = {}
            for field in ("bytes", "packets"):
                lo, hi = previous[name][field], latest[name][field]
                if type(lo) is not int or type(hi) is not int or not 0 <= lo <= hi:
                    raise ValueError("Missing monotonic counters in a router namespace")
                fields[field] = hi - lo
            if bool(fields["bytes"]) != bool(fields["packets"]):
                raise ValueError("Partial counters in a router namespace")
            row[name] = fields
        if latest["observed"]["packets"] < 1:
            raise ValueError("No observed native outbound UDP mapping")
        if row["peer_tcp"]["packets"]:
            raise ValueError("A TCP session was attempted between the peers")
        result.append(row)
    target, reader = result
    # An attempt must actually reach the other translator even on the failure path.
    if not (target["attempted"]["packets"] or reader["attempted"]["packets"]):
        raise ValueError("No peer rendezvous crossed the wire")
    if not target["signal_in"]["packets"] or not reader["signal_out"]["packets"]:
        raise ValueError("Both legs of the Rust introduction must be observed")
    signalling = sum(row[name]["bytes"] for row in result for name in ("signal_in", "signal_out"))
    if signalling >= size // 2:
        raise ValueError("Unexpected traffic volume on the intermediary links")
    if restricted:
        if delivered or any(row["peer_in"]["packets"] for row in result):
            raise ValueError("An incompatible mapping delivered application traffic")
        if any(row["attempted"] != row["remapped"] for row in result):
            raise ValueError("Peer traffic did not use the destination-specific UDP source port")
    elif not delivered or min(target["peer_out"]["bytes"], reader["peer_in"]["bytes"]) < size or not (
        target["peer_in"]["packets"] and reader["peer_out"]["packets"]
    ):
        raise ValueError("The two translations did not carry a complete bidirectional transfer")
    return {"routers": result, "restricted": restricted, "intermediaryIpBytes": signalling}
