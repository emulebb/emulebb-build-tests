"""Isolated stock and aMule readers for a native same-IP Buddy port change."""

from __future__ import annotations

import hashlib
import select
import socket
import threading
import time
from contextlib import ExitStack
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

from . import amule_client, buddy_callback_probe, ed2k_wire, kad_nodes, native_kad_interop, native_server_login
from .native_kad_network import READER_DISTRO, ReaderBridge
from .live_profiles import deterministic_user_hash, write_preferences_dat
from .local_kad_peer import LocalKadPeer
from .native_kad_buddy import BuddyCandidate, OutboundBuddyOffers, sample_buddy_tags
from .rust_local_ed2k import wait_for
from .transfer_diagnostic_evidence import (
    COMPRESSED_PAYLOAD_OPCODES, UNCOMPRESSED_PAYLOAD_OPCODES, record_file_hash,
)


class RotationOffers(OutboundBuddyOffers):
    """Only the established reserve can answer a fresh search after link loss."""

    def __init__(self) -> None:
        super().__init__()
        self.detached = threading.Event()
        self.reoffered = threading.Event()
        self.replacement: socket.socket | None = None
        self.reader_hosts: list[str] = []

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
    ) -> bytes:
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
                return packet
        raise TimeoutError("No matching reader callback arrived on either Buddy UDP port")


def validate_callback(packet: bytes, expected: bytes, reader_hash: bytes) -> None:
    """Compare the stock prefix and the upstream aMule optional crypt fields."""
    tail = packet[len(expected):]
    if not packet.startswith(expected) or len(tail) not in {0, 21}:
        raise ValueError("Wrong Buddy, file, TCP port or callback length")
    if tail and (tail[:4] != bytes(4) or tail[5:] != reader_hash):
        raise ValueError("Callback crypt fields did not match the native reader")


def callback_transfer(
    events: list[dict], *, relay: str, forwarded: bytes, reader: str, reader_hash: bytes,
    publisher_hash: bytes, target_hash: str, obfuscated: bool,
) -> dict:
    """Bind the forwarded request to the first upload with the expected transport and identities."""
    received = []
    peer_frames = []
    for row in events:
        if row.get("family") != "ed2k_tcp" or row.get("event") != "packet":
            continue
        body = row["body"]
        endpoint = row["keys"].get("peer")
        if (
            endpoint == relay and body.get("flow") == "kad_buddy"
            and body.get("opcodeName") == "OP_CALLBACK" and body.get("direction") == "recv"
            and body.get("outcome") == "accepted"
            and bytes.fromhex(body.get("payloadHex", "")) == forwarded
        ):
            received.append(row["seq"])
        if endpoint == reader:
            peer_frames.append(row)
    if len(received) != 1:
        raise ValueError("Expected one exact OP_CALLBACK on the replacement Buddy connection")
    mode = "obfuscated" if obfuscated else "plaintext"
    exchanges = (
        ("hello", {"OP_HELLO"}, "send"),
        ("answer", {"OP_HELLOANSWER"}, "recv"),
        ("request", {"OP_REQUESTPARTS", "OP_REQUESTPARTS_I64"}, "recv"),
        ("payload", COMPRESSED_PAYLOAD_OPCODES | UNCOMPRESSED_PAYLOAD_OPCODES, "send"),
    )
    proof = {"relay": received[0]}
    for row in peer_frames:
        body = row["body"]
        opcode = body.get("opcodeName")
        step, names, direction = exchanges[len(proof) - 1]
        if opcode in {"OP_HELLO", "OP_HELLOANSWER"} and opcode not in names:
            raise ValueError("Unexpected second session on the callback endpoint")
        if opcode not in names:
            continue
        if (
            row["seq"] <= max(proof.values())
            or body.get("flow") != "listener" or body.get("direction") != direction
            or body.get("obfuscated") is not obfuscated or body.get("transportMode") != mode
            or body.get("outcome") != ("send_succeeded" if direction == "send" else "accepted")
        ):
            raise ValueError(f"Invalid {step} direction, order or TCP obfuscation")
        data = bytes.fromhex(body.get("payloadHex", ""))
        if step == "hello" and data[:17] != b"\x10" + publisher_hash:
            raise ValueError("Wrong callback publisher")
        if step == "answer" and data[:16] != reader_hash:
            raise ValueError("Wrong requester HELLOANSWER")
        if step in {"request", "payload"} and (record_file_hash(row) or data[:16].hex()) != target_hash:
            raise ValueError("Callback transferred a different file")
        proof[step] = row["seq"]
        if step == "payload":
            return {"orderedSequences": proof, "tcpObfuscated": obfuscated, "matchedReaderHello": True}
    raise ValueError("No complete callback transfer on the expected endpoint")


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

    def __init__(
        self, bind: str, reader: str, entry: RelayPublication, *, once=False, nodes_contacts=None, nodes_ids=None,
    ) -> None:
        super().__init__(bind, {reader}, nodes_contacts=nodes_contacts, nodes_ids=nodes_ids)
        self._once = once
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
            if self._once:
                self._sources.pop(self._entry.target, None)
        return reply


def start_reader(
    owned: ExitStack, *, dtt, paths, args, reader: str, indexes, file_name: str, file_size: int,
    target_hash: str, report: dict, stock_seed: Path | None = None,
    low_id: int | None = None, avoid_udp: tuple[int, ...] = (),
    bridge: ReaderBridge | None = None,
    pair=None, on_stock_link=None,
):
    """Start an isolated source-free reader, HighID unless testing the LowID intermediary."""
    identity = "amule" if stock_seed is None else "stock_emule"
    if pair:
        if reader != pair.reader.peer.outside or bridge or low_id is None or stock_seed is not None:
            raise ValueError("The translated reader requires the isolated LowID aMule")
        native = pair.native
    elif bridge:
        if reader != bridge.reader or low_id is None or stock_seed is not None:
            raise ValueError("The isolated Linux reader requires a LowID aMule profile")
        native = dtt.resolve_amule_client(
            paths.workspace_root, expected_revision=args.amule_revision, linux_reader=True,
        )
    else:
        native = dtt.resolve_client2_availability(
            paths.workspace_root, args.configuration, None, identity, amule_revision=args.amule_revision,
        )
    if not native.available or not native.executable:
        raise RuntimeError(f"Missing {identity} Kad reader: {native.reason}")
    root = (pair.profiles if pair else paths.source_artifacts_dir) / "native-kad-reader"
    if stock_seed is None:
        if not native.build_receipt or not native.control_executable:
            raise RuntimeError("Need the official aMule build and its matched control executable")
        profile_id = "native-amule-reader"
        profile = dtt.prepare_amule_profile(root, profile_id)
        write_preferences_dat(
            profile["config_dir"] / "preferences.dat", user_hash=deterministic_user_hash(profile_id),
        )
        report["controlSha256"] = dtt.file_sha256(native.control_executable)
    else:
        profile = dtt.live_common.prepare_scenario_profile(stock_seed, root, [], "native-stock-reader")
    config = Path(profile["config_dir"])
    reader_hash = dtt.native_network_user_hash(config, identity)
    cleanup: dict[str, object] = {}
    report.update({
        "identity": native.as_report(),
        "executableSha256": dtt.file_sha256(native.executable),
        "cleanup": cleanup,
    })
    contacts = [kad_nodes.BootstrapContact(i.bind_ip, i.udp_port, i.tcp_port) for i in indexes]
    (config / "nodes.dat").write_bytes(kad_nodes.encode_nodes_dat(
        contacts, node_ids=[i.node_id for i in indexes],
    ))
    if low_id is not None and not (bridge or pair):
        raise ValueError("The isolated rendezvous reader requires the independent Linux endpoint")
    control_exe = native.control_executable
    server_ip = reader
    if pair:
        server_ip = pair.lab.reader_hosts[2]
        ports = dtt.choose_distinct_ports(server_ip)
        control_exe = pair.reader.configure(native, config, ports, report)
    elif bridge:
        server_ip = bridge.server
        ports = dtt.choose_distinct_ports(server_ip)
        ports.update(bridge.probe(*avoid_udp))
        control_exe = amule_client.WslControl(native.control_executable, config, READER_DISTRO)
        report["adapter"] = {"reader": reader, "bridge": bridge.adapter, "server": server_ip}
    else:
        ports = dtt.choose_distinct_ports(reader)
    server = owned.enter_context(socket.create_server((server_ip, ports["ed2k_tcp"])))
    server.settimeout(30)
    dtt.write_server_met(
        config / "server.met", address=server_ip, port=ports["ed2k_tcp"], name="isolated-reader",
    )
    holder = ExitStack()
    owned.callback(holder.close)
    app = dtt.launch_native_server_fixture(
        owned, native, profile, args, ports, pair.reader.peer.private if pair else reader,
        root / "empty-share", cleanup=cleanup,
        local_kad_seed=(indexes[0].bind_ip, urlsplit(indexes[0].nodes_url).port),
        scoped_control=control_exe if (pair or bridge) else None,
    )
    stream, peer = server.accept()
    holder.enter_context(stream)
    if peer[0] != reader:
        raise RuntimeError("Native reader did not bind its owned test address")
    login, _ = native_server_login.send_assignment(
        stream, time.monotonic() + 15, expected_user_hash=reader_hash, flags=0, assigned_id=low_id,
    )
    if login["tcp_port"] != ports["client2_tcp"]:
        raise RuntimeError("Unexpected native reader TCP identity")
    link = amule_client.file_link(file_name, file_size, target_hash)
    report["sourceFreeLink"] = True
    if stock_seed is not None:
        dtt.submit_stock_download_link(app, link)
        if on_stock_link is not None:
            on_stock_link(app)
        return ports, reader_hash, Path(profile["incoming_dir"]), lambda: "stock link submitted"
    control = {"ec_port": ports["client2_ec"], "ec_password": args.api_key}
    amule_client.wait_for_control(control_exe, **control, timeout_seconds=30)

    def query(command="status"):
        return amule_client.run_command(control_exe, **control, command=command)

    if low_id is not None:
        report.update(lowId=low_id, serverFlags=0)
        wait_for(
            lambda: True if "Kad: Connected (firewalled)" in query() else None,
            timeout_seconds=60, interval_seconds=2, description="native reader Kad firewall state",
        )
    query(f"add {link}")
    return ports, reader_hash, Path(profile["incoming_dir"]), query


def requester_options(packet: bytes, *, stock: bool) -> int | None:
    """Require the selected peer's exact callback form after validate_callback."""
    if stock:
        if len(packet) != 36:
            raise ValueError("A stock requester must use the classic 34-byte Kad callback body")
        return None
    if len(packet) != 57 or not packet[40] & 1:
        raise ValueError("Missing crypt support on current aMule callback request")
    return packet[40]



def independent_reader(
    *, dtt, paths, args, reserve: RotationPeer, entry: RelayPublication, target_hash: str, file_size: int,
    pid: int, publisher_hash: bytes, stock_seed: Path | None,
) -> dict[str, object]:
    """Use the selected native reader, a source-free link, and only private test services."""
    if entry.size not in {0, file_size} or not reserve.offers.buddy_id:
        raise RuntimeError("The daemon's publication has the wrong size or no Buddy identifier")
    report = {"sourceRecordSha256": entry.digest()}
    with ExitStack() as owned:
        reader, *addresses = reserve.offers.reader_hosts
        indexes = []
        for address in addresses:
            index = ReaderIndex(address, reader, entry)
            owned.callback(index.close)
            indexes.append(index)
            index.start()
        ports, reader_hash, incoming, status = start_reader(
            owned, dtt=dtt, paths=paths, args=args, reader=reader, indexes=indexes,
            file_name="buddy-callback-payload.bin", file_size=file_size, target_hash=target_hash, report=report,
            stock_seed=stock_seed,
        )
        callback = buddy_callback_probe.encode_callback_request(
            buddy_id=reserve.offers.buddy_id, file_hash=bytes.fromhex(target_hash),
            requester_tcp_port=ports["client2_tcp"],
        )
        try:
            packet = reserve.await_callback(
                callback, (reader, ports["client2_udp"]), reader_hash, timeout_seconds=args.swarm_ready_timeout_seconds,
            )
        except (ValueError, RuntimeError, TimeoutError) as exc:
            observations = [i.evidence() for i in indexes]
            raise RuntimeError(f"{exc}. Reader status {status()!r}. Local indexes {observations!r}") from exc
        replies = sum(i.returned.is_set() for i in indexes)
        if not replies:
            raise RuntimeError("No reader request recovered the independently captured source record")
        options = requester_options(packet, stock=stock_seed is not None)
        endpoint = (reader, ports["client2_tcp"])
        credentials = b"" if options is None else packet[40:]
        forwarded = reserve.offers.relay(bytes.fromhex(target_hash), endpoint, credentials=credentials)
        if len(forwarded) != 38 + len(credentials):
            raise ValueError("The relay changed the callback layout")
        filename = "buddy-callback-payload.bin"
        original = paths.source_artifacts_dir / "buddy-callback-payload" / filename
        delivery = dtt.wait_for_completed_file(
            incoming / filename, expected_size=file_size, expected_sha256=dtt.file_sha256(original),
            timeout_seconds=args.swarm_ready_timeout_seconds,
        )
        events = native_kad_interop.load_events(paths.source_artifacts_dir / "diagnostics" / "rust", pid)
        trace = callback_transfer(
            events, relay=f"{reserve.bind_ip}:{reserve.tcp_port}", forwarded=forwarded,
            reader=f"{reader}:{endpoint[1]}", reader_hash=reader_hash,
            publisher_hash=publisher_hash, target_hash=target_hash, obfuscated=options is not None,
        )
        report.update(
            matchedSourceIndexes=replies, callbackBytes=len(packet),
            receivedBytes=delivery["size"], receivedSha256=delivery["sha256"], callbackTrace=trace,
            requestOptions=options, relayPayloadBytes=len(forwarded),
            matchedBuddyID=True, matchedFileHash=True, matchedReaderTcpPort=True,
            destinationUdpPort=entry.buddy_port, retiredPortUsed=False,
        )
    return report


def observe_rotation(
    *, dtt, paths, args, reserve: RotationPeer, reporters: list[LocalKadPeer], target_hash: str,
    bind: str, tcp_port: int, previous: tuple[int, int],
    pid: int, publisher_hash: bytes, stock_seed: Path | None,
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
            pid=pid, publisher_hash=publisher_hash, stock_seed=stock_seed,
        )
        offers.close_reserve.set()
        return {
            "fileHash": target_hash, "sameIp": True, "samePublisher": True, "sameBuddy": True,
            "oldPort": old.buddy_port, "newPort": new.buddy_port, "refreshSeconds": elapsed,
            "oldRecordSha256": old.digest(), "newRecordSha256": new.digest(), "reader": result,
        }
