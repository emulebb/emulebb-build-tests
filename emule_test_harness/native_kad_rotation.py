"""Independent, isolated aMule reader for a native same-IP Buddy port change."""

from __future__ import annotations

import hashlib
import ipaddress
import select
import socket
import threading
import time
from contextlib import ExitStack
from dataclasses import dataclass
from urllib.parse import urlsplit

from . import amule_client, buddy_callback_probe, ed2k_server, ed2k_wire, kad_nodes, native_server_login
from .lan_ip_pool import LanIpPool
from .live_profiles import deterministic_user_hash
from .local_kad_peer import LocalKadPeer
from .native_kad_buddy import BuddyCandidate, OutboundBuddyOffers, sample_buddy_tags
from .rust_local_ed2k import wait_for


class RotationOffers(OutboundBuddyOffers):
    """Only the established reserve can answer a fresh search after link loss."""

    def __init__(self) -> None:
        super().__init__()
        self.detached = threading.Event()
        self.reoffered = threading.Event()
        self.replacement: socket.socket | None = None
        self.reporters: list[str] = []
        self.reader_hosts: list[str] = []
        self.helpers: list[str] = []

    def prepare_network(self, owned: ExitStack, network: str) -> str:
        """Keep both clients, indexes and all relay candidates on the same host."""
        _, bridge = ed2k_server.resolve_managed_server_windows_route()
        address = ipaddress.IPv4Address(bridge)
        if not any(address in ipaddress.IPv4Network(cidr) for cidr in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")):
            raise RuntimeError("The Kad reader requires the private Windows/WSL bridge")
        # aMule rejects loopback Kad routes. Keep the observed source and
        # Buddy addresses intact all the way through the independent read.
        aliases = owned.enter_context(LanIpPool(bridge, prefix_length=32, candidate_network=network))
        hosts = aliases.acquire(5, probe_lan=False)
        # Windows will not send to loopback from a TEST-NET source. Use
        # the managed private bridge with the normal LAN address checks.
        private = owned.enter_context(LanIpPool(
            bridge, prefix_length=32, candidate_network=str(ipaddress.ip_network(f"{bridge}/24", strict=False)),
        ))
        # Use ten distinct private peers for FINDBUDDY. Public contacts
        # outside the search tolerance only participate in the routing walk.
        local = private.acquire(11)
        other = owned.enter_context(LanIpPool(bridge, prefix_length=32, candidate_network="192.0.2.0/24"))
        self.helpers = [local[0], other.acquire(1, probe_lan=False)[0]]
        self.reporters = local[1:]
        self.reader_hosts = hosts[1:]
        return hosts[0]

    def claim(self, peer: BuddyCandidate, target: bytes) -> bool:
        if not self.detached.is_set():
            return super().claim(peer, target)
        if peer is not self.reserve or target != self.buddy_id or self.reoffered.is_set():
            return False
        self.reoffered.set()
        return True


class RotationPeer(BuddyCandidate):
    """Keep the old UDP contact and TCP identity, vary only the offer's UDP port."""

    offers: RotationOffers

    def send_hello(self, remote: tuple[str, int]) -> None:
        """Refresh only this native test contact's original Kad endpoint."""
        if remote[0] not in self.allowed_peers:
            raise ValueError("Kad rotation requires the selected daemon")
        message = b"\xe4\x11" + self.node_id + self.tcp_port.to_bytes(2, "little") + b"\x09\x00"
        self._udp.sendto(message, remote)

    def _reply_socket(self, request: bytes) -> socket.socket:
        if (request[:2] == b"\xe4\x51" and self is self.offers.reserve
                and self.offers.reoffered.is_set() and self.offers.replacement is not None):
            return self.offers.replacement
        return self._udp

    def _advertised_port(self) -> int:
        return self._reply_socket(b"\xe4\x51").getsockname()[1]

    def _handle_tcp(self, stream: socket.socket, peer_ip: str) -> None:
        original = self is self.offers.reserve and not self.offers.detached.is_set()
        try:
            super()._handle_tcp(stream, peer_ip)
        finally:
            if original and self.offers.replacement is not None:
                self.offers.ready_socket.clear()
                self.offers.close_reserve.clear()
                self.offers.detached.set()

    def await_callback(
        self, expected: bytes, source: tuple[str, int], reader_hash: bytes, *, timeout_seconds: float,
    ) -> int:
        """The held HELLO occupies this peer's normal UDP worker throughout the read."""
        replacement = self.offers.replacement
        if replacement is None:
            raise RuntimeError("No replacement Buddy socket")
        deadline = time.monotonic() + timeout_seconds
        while (remaining := deadline - time.monotonic()) > 0:
            with self.offers._lock:
                attached = self.offers._reserved_socket is not None
            if not attached:
                raise RuntimeError("Replacement Buddy disconnected before the native request")
            for channel in select.select([self._udp, replacement], [], [], min(remaining, 1))[0]:
                packet, sender = channel.recvfrom(65536)
                if sender != source or packet[:2] != b"\xe4\x52":
                    continue
                if channel is self._udp:
                    raise RuntimeError("The native reader used the retired Buddy port")
                validate_callback(packet, expected, reader_hash)
                return len(packet)
        raise TimeoutError("No matching aMule callback arrived on either Buddy UDP port")


def validate_callback(packet: bytes, expected: bytes, reader_hash: bytes) -> None:
    """Compare the stock prefix and the upstream aMule optional crypt fields."""
    tail = packet[len(expected):]
    if not packet.startswith(expected) or len(tail) not in {0, 21}:
        raise ValueError("Wrong Buddy, file, TCP port or callback length")
    if tail and (tail[:4] != bytes(4) or tail[5:] != reader_hash):
        raise ValueError("Callback crypt fields did not match the native reader")


@dataclass(frozen=True)
class RelayPublication:
    """Exact SEARCH_RES entry stored by the witness, including observed publisher IP."""

    target: bytes
    size: int
    record: bytes
    buddy_ip: int
    buddy_port: int
    buddy_id: str

    def digest(self) -> str:
        return hashlib.sha256(self.record).hexdigest()


def publication(
    reporter: LocalKadPeer, target: bytes, buddy: tuple[int, int], *, previous: RelayPublication | None = None,
) -> RelayPublication | None:
    """Require the same storing index, file, publisher and Buddy ID on both observations."""
    for size, record in tuple(reporter._sources.get(target, {}).values()):
        tags = {k: v for k, v, _ in ed2k_wire.decode_tag_sequence(record[17:], record[16])}
        if (tags.get(0xFF) not in {3, 5} or not tags.get(0xF8)
                or (tags.get(0xFB), tags.get(0xFA)) != buddy):
            continue
        result = RelayPublication(target, size, record, *buddy, str(tags[0xF8]))
        if previous is None or (
            result.target == previous.target and result.size == previous.size
            and result.record[:16] == previous.record[:16] and result.buddy_id == previous.buddy_id
            and result.buddy_ip == previous.buddy_ip and result.buddy_port != previous.buddy_port
        ):
            return result
    return None


class ReaderIndex(LocalKadPeer):
    """Read-only local index seeded with one unmodified, independently observed record."""

    def __init__(self, bind: str, reader: str, entry: RelayPublication) -> None:
        super().__init__(bind, {reader})
        # Native aMule's FILE search admits non-LAN contacts only within
        # SEARCHTOLERANCE (Search.cpp). Place a small index set near the file.
        self.node_id = entry.target[:4] + self.node_id[4:]
        self._entry = entry
        self._sources[entry.target] = {entry.record[:16]: (entry.size, entry.record)}
        self.returned = threading.Event()

    def _kad_reply(self, packet: bytes, peer: tuple[str, int]) -> bytes | None:
        if packet[:2] == b"\xe4\x44":
            return None
        reply = super()._kad_reply(packet, peer)
        if (reply and packet[:2] == b"\xe4\x34" and packet[2:18] == self._entry.target
                and reply[:2] == b"\xe4\x3b" and reply[36:] == self._entry.record):
            self.returned.set()
        return reply


def independent_reader(
    *, dtt, paths, args, reserve: RotationPeer, entry: RelayPublication, target_hash: str, file_size: int,
) -> dict[str, object]:
    """Use the official reader, a source-free link, and only private test services."""
    native = dtt.resolve_client2_availability(paths.workspace_root, args.configuration, None, "amule")
    if not native.available or not native.executable or not native.control_executable or not native.build_receipt:
        raise RuntimeError(f"Current official aMule binaries required for the Kad reader: {native.reason}")
    if entry.size not in {0, file_size} or not reserve.offers.buddy_id:
        raise RuntimeError("The daemon's publication has the wrong size or no Buddy identifier")
    root = paths.source_artifacts_dir / "native-kad-reader"
    profile_id = "native-amule-reader"
    profile = dtt.prepare_amule_profile(root, profile_id)
    config = profile["config_dir"]
    dtt.live_common.write_preferences_dat(
        config / "preferences.dat", user_hash=deterministic_user_hash(profile_id),
    )
    reader_hash = dtt.native_network_user_hash(config, "amule")
    cleanup: dict[str, object] = {}
    report = {
        "identity": native.as_report(),
        "executableSha256": dtt.file_sha256(native.executable),
        "controlSha256": dtt.file_sha256(native.control_executable),
        "sourceRecordSha256": entry.digest(),
        "cleanup": cleanup,
    }
    with ExitStack() as owned:
        reader, *addresses = reserve.offers.reader_hosts
        indexes = []
        for address in addresses:
            index = ReaderIndex(address, reader, entry)
            owned.callback(index.close)
            indexes.append(index)
            index.start()
        contacts = [kad_nodes.BootstrapContact(i.bind_ip, i.udp_port, i.tcp_port) for i in indexes]
        (config / "nodes.dat").write_bytes(kad_nodes.encode_nodes_dat(
            contacts, node_ids=[i.node_id for i in indexes],
        ))
        ports = dtt.choose_distinct_ports(reader)
        server = owned.enter_context(socket.create_server((reader, ports["ed2k_tcp"])))
        server.settimeout(30)
        dtt.write_server_met(config / "server.met", address=reader, port=ports["ed2k_tcp"], name="isolated-high-id")
        holder = ExitStack()
        owned.callback(holder.close)
        dtt.launch_native_server_fixture(
            owned, native, profile, args, ports, reader, root / "empty-share", cleanup=cleanup,
            local_kad_seed=(indexes[0].bind_ip, urlsplit(indexes[0].nodes_url).port),
        )
        stream, peer = server.accept()
        holder.enter_context(stream)
        if peer[0] != reader:
            raise RuntimeError("Native reader did not bind its owned test address")
        login, _ = native_server_login.send_assignment(
            stream, time.monotonic() + 15, expected_user_hash=reader_hash, flags=0,
        )
        if login["tcp_port"] != ports["client2_tcp"]:
            raise RuntimeError("Unexpected native reader TCP identity")
        control = {"ec_port": ports["client2_ec"], "ec_password": args.api_key}
        amule_client.wait_for_control(native.control_executable, **control, timeout_seconds=30)
        link = amule_client.file_link("buddy-callback-payload.bin", file_size, target_hash)
        amule_client.run_command(native.control_executable, **control, command=f"add {link}")
        callback = buddy_callback_probe.encode_callback_request(
            buddy_id=reserve.offers.buddy_id, file_hash=bytes.fromhex(target_hash),
            requester_tcp_port=ports["client2_tcp"],
        )
        try:
            length = reserve.await_callback(
                callback, (reader, ports["client2_udp"]), reader_hash, timeout_seconds=args.swarm_ready_timeout_seconds,
            )
        except (ValueError, RuntimeError, TimeoutError) as exc:
            observations = [i.evidence() for i in indexes]
            status = amule_client.run_command(native.control_executable, **control, command="status")
            raise RuntimeError(f"{exc}. aMule status {status!r}. Local indexes {observations!r}") from exc
        replies = sum(i.returned.is_set() for i in indexes)
        if not replies:
            raise RuntimeError("No reader request recovered the independently captured source record")
        report.update(
            sourceFreeLink=True, matchedSourceIndexes=replies, callbackBytes=length,
            matchedBuddyID=True, matchedFileHash=True, matchedReaderTcpPort=True,
            destinationUdpPort=entry.buddy_port, retiredPortUsed=False,
        )
    return report


def observe_rotation(
    *, dtt, paths, args, reserve: RotationPeer, reporters: list[LocalKadPeer], target_hash: str,
    bind: str, tcp_port: int, previous: tuple[int, int],
) -> dict[str, object]:
    """Keep the same file shared. No reload or second share event may make it due."""
    target = buddy_callback_probe._kad_uint128_wire_bytes(bytes.fromhex(target_hash), "source target")
    originals = [
        (reporter, entry) for reporter in reporters
        if (entry := publication(reporter, target, previous))
    ]
    if not originals:
        raise RuntimeError("The published source did not name the initial reserve's address")
    file_size = (paths.source_artifacts_dir / "buddy-callback-payload" / "buddy-callback-payload.bin").stat().st_size
    offers = reserve.offers
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as replacement:
        replacement.bind((reserve.bind_ip, 0))
        expected = (previous[0], replacement.getsockname()[1])
        offers.replacement = replacement
        start = time.monotonic()
        offers.close_reserve.set()
        if not offers.detached.wait(6) or not offers.reoffered.wait(90) or not offers.ready_socket.wait(10):
            raise RuntimeError("Native controller did not rediscover the same Buddy after a clean close")
        wait_for(
            lambda: sample_buddy_tags(bind, tcp_port) == expected or None,
            timeout_seconds=10, interval_seconds=0.25, description="verified replacement UDP port on HELLO",
        )

        def changed():
            return next((
                (old, new) for reporter, old in originals
                if (new := publication(reporter, target, expected, previous=old))
            ), None)

        old, new = wait_for(
            changed, timeout_seconds=120, interval_seconds=0.5,
            description="same publisher's fresh source record at the original index",
        )
        elapsed = round(time.monotonic() - start, 3)
        result = independent_reader(
            dtt=dtt, paths=paths, args=args, reserve=reserve, entry=new,
            target_hash=target_hash, file_size=file_size,
        )
        offers.close_reserve.set()
        return {
            "fileHash": target_hash, "sameIp": True, "samePublisher": True, "sameBuddy": True,
            "oldPort": old.buddy_port, "newPort": new.buddy_port, "refreshSeconds": elapsed,
            "oldRecordSha256": old.digest(), "newRecordSha256": new.digest(), "reader": result,
        }
