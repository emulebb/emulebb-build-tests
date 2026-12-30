"""Owned addresses for the isolated native Kad clients and supporting witnesses."""

from __future__ import annotations

import ipaddress
import json
import random
import socket
import subprocess
from contextlib import ExitStack
from dataclasses import dataclass
from pathlib import Path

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
    rendezvous: bool = False, capacity: bool = False,
) -> NativeKadNetwork:
    """Keep both clients, indexes and all relay candidates on the same host."""
    if (capacity and not rendezvous) or (rendezvous and (reader_seeds or callback_waiter)):
        raise ValueError("Choose one native alias layout")
    bridge = _private_bridge()
    # aMule rejects loopback Kad routes. Keep the observed source and
    # Buddy addresses intact all the way through the independent read.
    aliases = owned.enter_context(LanIpPool(bridge, prefix_length=32, candidate_network=network))
    # Capacity uses eight owners, eight independent refusals, one download and two upload peers.
    hosts = aliases.acquire(20 if capacity else 7 if rendezvous or reader_seeds else 5, probe_lan=False)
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
    # Reserve the first two helpers for the firewall witnesses, then one sender per owner.
    controls = 9 if capacity else 5 if callback_waiter else 4 if rendezvous else 1
    helpers = [local[0], *other.acquire(controls, probe_lan=False)]
    return NativeKadNetwork(hosts[0], local[1:], hosts[1:], helpers)


READER_DISTRO = "Ubuntu"


def _test_endpoint(address: str, port: int) -> tuple[str, int]:
    if not (1024 <= port <= 65535 and any(
        ipaddress.IPv4Address(address) in ipaddress.IPv4Network(net)
        for net in ("198.51.100.0/24", "192.0.2.0/24")
    )):
        raise ValueError("Reader controls must stay on the owned TEST-NET aliases")
    return address, port


def _linux_ports(reader: str, avoid: tuple[int, ...]) -> dict[str, int]:
    """Keep aMule's auxiliary UDP socket and both punch windows disjoint."""
    # Windows can reserve a whole band of UDP ports alongside ephemeral
    # TCP ports. Probe independent candidates in the local fixture range.
    for candidate in random.sample(range(20_000, 40_000), 32):
        with ExitStack() as held:
            def reserve(kind, host, port=0):
                listener = held.enter_context(socket.socket(socket.AF_INET, kind))
                listener.bind((host, port))
                return listener.getsockname()[1]

            try:
                tcp = reserve(socket.SOCK_STREAM, reader, candidate)
                reserve(socket.SOCK_DGRAM, reader, tcp + 3)
                udp = reserve(socket.SOCK_DGRAM, reader)
                ec = reserve(socket.SOCK_STREAM, "127.0.0.1")
            except OSError:
                continue
            if (len({tcp, tcp + 3, udp, ec}) == 4 and 1056 <= udp <= 65503
                    and all(abs(port - udp) > 32 for port in (*avoid, tcp + 3))):
                return {"client2_tcp": tcp, "client2_udp": udp, "client2_ec": ec}
    raise RuntimeError("Cannot isolate aMule's Linux reader ports")


def _guest_check(reader: str, host: str, udp: int, mode: str, extra: list[int]) -> dict:
    """Runs inside the selected WSL guest. Never take an external address or payload."""
    endpoint = _test_endpoint(host, udp)
    if mode not in ("probe", "callback-start", "callback-end"):
        raise ValueError("Unsupported native reader control")
    payload = mode.encode("ascii")
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
        sender.bind((reader, 0))
        sender.settimeout(8)
        sender.sendto(payload, endpoint)
        if mode != "probe":
            return {"port": sender.getsockname()[1]}
        if sender.recvfrom(256) != (payload, endpoint):
            raise ValueError("Wrong Windows return path")
        tcp, *avoid = extra
        with socket.create_connection(_test_endpoint(host, tcp), source_address=(reader, 0), timeout=8) as stream:
            stream.sendall(payload)
        return _linux_ports(reader, tuple(avoid))


@dataclass(frozen=True)
class ReaderBridge:
    """One real Ubuntu endpoint, distinct from the Windows server and relay."""
    reader: str
    server: str
    adapter: str

    def command(self, dest: tuple[str, int], mode: str, *extra: int) -> list[str]:
        from .rust_ed2k import _wsl_command

        host, port = _test_endpoint(*dest)
        return _wsl_command(
            READER_DISTRO, "python3", "-B", "-m", __name__,
            self.reader, host, str(port), mode, *map(str, extra),
        )

    def send_beacon(self, dest: tuple[str, int], msg: bytes) -> tuple[str, int]:
        result = subprocess.run(
            self.command(dest, msg.decode("ascii")), cwd=Path(__file__).resolve().parents[1],
            text=True, capture_output=True, check=True, timeout=15,
        )
        return self.reader, json.loads(result.stdout)["port"]

    def probe(self, *avoid: int) -> dict[str, int]:
        """Require both directions over the actual bridge before paying for the five-minute search."""
        with socket.create_server((self.server, 0)) as tcp, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
            udp.bind((self.server, 0))
            tcp.settimeout(10)
            udp.settimeout(10)
            command = self.command(udp.getsockname(), "probe", tcp.getsockname()[1], *avoid)
            with subprocess.Popen(
                command, cwd=Path(__file__).resolve().parents[1], text=True,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            ) as guest:
                try:
                    packet, peer = udp.recvfrom(256)
                    if packet != b"probe" or peer[0] != self.reader:
                        raise ValueError("Unexpected UDP reader origin")
                    udp.sendto(packet, peer)
                    stream, peer = tcp.accept()
                    with stream, stream.makefile("rb") as control:
                        stream.settimeout(5)
                        if peer[0] != self.reader or control.read(5) != packet:
                            raise ValueError("Unexpected TCP reader origin")
                    stdout, stderr = guest.communicate(timeout=12)
                except (OSError, subprocess.TimeoutExpired) as exc:
                    if guest.poll() is None:
                        guest.kill()
                    _, stderr = guest.communicate()
                    raise RuntimeError(f"Linux reader bridge preflight failed: {exc} {stderr[-400:]}") from exc
                if guest.returncode:
                    raise RuntimeError(f"Linux reader unavailable on this route: {stderr[-400:]}")
                return json.loads(stdout)


def reader_bridge(server: str) -> ReaderBridge:
    from .rust_ed2k import wsl_ipv4_address

    reader = wsl_ipv4_address(READER_DISTRO)
    adapter = _private_bridge()
    if (reader == adapter or adapter != ed2k_server.resolve_route_bind_ip(reader, 1)
            or not any(ipaddress.IPv4Address(reader) in ipaddress.IPv4Network(net)
                       for net in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))):
        raise ValueError("Linux reader is not on the owned Windows/WSL bridge")
    bridge = ReaderBridge(reader, server, adapter)
    bridge.probe()
    return bridge


if __name__ == "__main__":
    import sys

    _, local, target, port, action, *options = sys.argv
    print(json.dumps(_guest_check(local, target, int(port), action, list(map(int, options)))))
