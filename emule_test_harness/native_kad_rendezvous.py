"""Two independent LowID aMules, one Rust Kad Buddy and one direct IPv4 transfer."""

from __future__ import annotations

import hashlib
import re
import socket
import struct
import time
from contextlib import ExitStack

from . import (
    amule_client, buddy_callback_probe, converged_live_wire, ed2k_wire as wire,
    native_kad_interop, native_kad_network, native_kad_rotation, native_server_login, rust_local_ed2k as rest,
)
from .buddy_callback_probe import _kad_uint128_wire_bytes as wire_id
from .inbound_kad_publish import _kad_tag, _kad_text
from .local_kad_peer import LocalKadPeer, receive_frame
from .native_direct_callback import observe_lan_frames
from .native_kad_interop import BuddyWaiter, NativeKadPeer
from .scripted_actions import _md4_digest
from .transfer_diagnostic_evidence import COMPRESSED_PAYLOAD_OPCODES, UNCOMPRESSED_PAYLOAD_OPCODES

FILE_NAME = "buddy-rendezvous.bin"
# Larger than all rendezvous signalling combined, with no compression shortcut.
PAYLOAD = hashlib.shake_256(b"emulebb native rendezvous").digest(256 * 1024)


class ReachabilityReporter(LocalKadPeer):
    """Answer only the selected intermediary's Kad TCP recheck with an actual inbound session."""

    relay: NativeKadPeer | None = None
    confirmed = False

    def _kad_reply(self, packet, peer):
        if packet[:2] != b"\xe4\x53":
            return super()._kad_reply(packet, peer)
        relay = self.relay
        if (not relay or peer != (relay.bind_ip, relay.udp_port) or len(packet) != 21
                or packet[2:4] != struct.pack("<H", relay.tcp_port)
                or packet[4:20] != wire_id(relay.user_hash, "firewall requester")):
            return None
        if not self.confirmed:
            try:
                self.check_tcp(relay)
            except (OSError, EOFError, ValueError) as exc:
                raise ValueError("Failed intermediary TCP check") from exc
            self.confirmed = True
        return b"\xe4\x58" + socket.inet_aton(peer[0])[::-1]

    def check_tcp(self, relay: NativeKadPeer) -> None:
        with socket.create_connection(
            (relay.bind_ip, relay.tcp_port), timeout=4, source_address=(self.bind_ip, 0),
        ) as stream:
            hello = wire.peer_hello_payload(self.node_id, int.from_bytes(socket.inet_aton(self.bind_ip), "little"), self.tcp_port)
            stream.sendall(wire.encode_frame(wire.OP_HELLO, hello))
            for _ in range(3):
                marker, op, payload = receive_frame(stream)
                if marker == wire.PROTO_EMULE and op in (wire.OP_EMULEINFO, wire.OP_EMULEINFOANSWER):
                    continue
                if (marker == wire.PROTO_EDONKEY and op == wire.OP_HELLOANSWER
                        and payload[:16] == relay.user_hash and payload[20:22] == struct.pack("<H", relay.tcp_port)):
                    stream.sendall(b"\xc5\x01\x00\x00\x00\xa8")
                    return
                break
            raise ValueError("No matching HELLOANSWER on the selected TCP listener")


def require_eligible(reporters, base: str, key: str) -> list[str]:
    """Wait out the independent Kad TCP verdict before starting the slow native lookup."""
    def verified():
        addresses = sorted({helper.bind_ip for helper in reporters if helper.confirmed})
        return addresses if len(addresses) >= 2 and serving(base, key, 0) else None

    return rest.wait_for(verified, timeout_seconds=55, interval_seconds=1,
                         description="independent Kad TCP callbacks and free serving capacity", retry_exceptions=())


def buddy_id(peer: NativeKadPeer) -> bytes:
    """The earlier aMule source tag used the canonical Buddy ID."""
    return wire_id(bytes(255 ^ b for b in peer.node_id), "own Buddy ID")


def relay_node_id(*, stock: bool = False) -> bytes:
    """Choose the initial isolated identity close to the native FINDBUDDY target."""
    target = native_kad_interop.helper_node_id("stock_emule" if stock else "amule")  # on-disk Kad word order
    return bytes(255 ^ b for b in target[:4]) + hashlib.sha256(b"local Buddy").digest()[:12]


def source_entry(peer: NativeKadPeer, relay: NativeKadPeer, digest: bytes, size: int, *,
                 stock_layout: bool = False, crypt: int = 1, source_type: int = 3):
    """Offer a Buddy-only source, preserving the legacy aMule layout for existing controls."""
    if source_type not in (3, 5):
        raise ValueError("A Buddy offer requires Kad source type 3 or 5")
    identity = buddy_id(peer)
    if stock_layout:
        # Current AddKadBuddyRouteTags follows stock. The source tag
        # and FINDBUDDY use the same words after this conversion.
        identity = wire_id(identity, "stock source Buddy ID")
    identity = identity.hex()
    tags = [
        _kad_tag(wire.TAGTYPE_UINT8, 0xFF, bytes([source_type])),
        _kad_tag(wire.TAGTYPE_UINT32, 0xFE, socket.inet_aton(peer.bind_ip)[::-1]),
        _kad_tag(wire.TAGTYPE_UINT16, 0xFD, struct.pack("<H", peer.tcp_port)),
        _kad_tag(wire.TAGTYPE_UINT16, 0xFC, struct.pack("<H", peer.udp_port)),
        _kad_tag(wire.TAGTYPE_UINT32, wire.FT_FILESIZE, struct.pack("<I", size)),
        _kad_tag(wire.TAGTYPE_UINT8, 0xF3, bytes([crypt])),
        _kad_text(0xF8, identity.encode("ascii")),
        _kad_tag(wire.TAGTYPE_UINT32, 0xFB, socket.inet_aton(relay.bind_ip)),
        _kad_tag(wire.TAGTYPE_UINT16, 0xFA, struct.pack("<H", relay.udp_port)),
    ]
    record = wire_id(peer.user_hash, "publisher") + bytes([len(tags)]) + b"".join(tags)
    return native_kad_rotation.RelayPublication(
        wire_id(digest, "file"), size, record, int.from_bytes(socket.inet_aton(relay.bind_ip), "little"),
        relay.udp_port, identity,
    )


def low_id_status(output: str) -> dict | None:
    """A positive login alone is insufficient to establish the test posture."""
    if "with HighID" in output or "Kad: Connected (ok)" in output:
        raise ValueError("The native endpoint is not firewalled")
    if "with LowID" in output and "Kad: Connected (firewalled)" in output:
        return {"lowId": True, "kadFirewalled": True}
    return None


def kad_only_status(output: str) -> dict | None:
    """The required aMule target must stay independent of a server route."""
    if "with HighID" in output or "with LowID" in output or "Kad: Connected (ok)" in output:
        raise ValueError("Expected a firewalled Kad-only target")
    if "eD2k: Not connected" in output and "Kad: Connected (firewalled)" in output:
        return {"serverConnected": False, "kadFirewalled": True}
    return None



def counter(output: str, name: str) -> int:
    """Use aMule's own statistics via its matching authenticated amulecmd."""
    rows = re.findall(r"(?m)^[ \t>]*" + re.escape(name) + r":[ \t]*(\d+)[ \t]*$", output)
    if len(rows) != 1:
        raise ValueError(f"Expected one native statistic {name}, found {len(rows)}")
    return int(rows[0])


def endpoint_proof(served: str, requesting: str) -> dict:
    received = counter(served, "Rendezvous Received")
    accepted = counter(served, "Rendezvous Accepted")
    connected = counter(served, "Rendezvous Connected")
    sent = counter(requesting, "Requested Rendezvous Sent")
    returned = counter(requesting, "Requested Rendezvous Connected")
    if not (1 == returned == connected <= accepted <= received <= sent):
        raise ValueError(f"Conflicting rendezvous outcomes: {sent}, {received}, {accepted}, {connected}, {returned}")
    return {
        "sent": sent, "received": received, "accepted": accepted, "targetConnected": connected,
        "readerConnected": returned, "fallbackDials": counter(requesting, "Requested Rendezvous Fallback Dials"),
    }


def attachment_proof(rows, *, target: NativeKadPeer, relay: NativeKadPeer, before: int, stock: bool = False) -> dict:
    """Require a real FINDBUDDY exchange for the selected native identities before their TCP link."""
    identity = wire_id(buddy_id(target), "Buddy search ID")
    expected = {
        "KADEMLIA_FINDBUDDY_REQ": (b"\xe4\x51", target, "recv", "accepted"),
        "KADEMLIA_FINDBUDDY_RES": (b"\xe4\x5a", relay, "send", "send_succeeded"),
    }
    offer = {}
    for row in rows:
        if (row["seq"] >= before or row["family"] != "kad_udp" or row["event"] != "packet"
                or row["keys"].get("peer") != target.udp):
            continue
        data = row["body"]
        op = data.get("opcodeName")
        if op not in expected:
            continue
        prefix, client, direction, result = expected[op]
        payload = bytes.fromhex(data["decodedHex"])
        exact = prefix + identity + wire_id(client.user_hash, "Kad user") + struct.pack("<H", client.tcp_port)
        if data["outcome"] != result or data["direction"] != direction or not payload.startswith(exact):
            raise ValueError(f"Wrong endpoint or identity in {op}")
        if client is target:
            if stock:
                if payload != exact:
                    raise ValueError("Expected classic FINDBUDDY without transport declarations")
            elif len(payload) != 37 or not payload[-1] & 0xC0:
                raise ValueError("Native client did not declare its transports")
            offer = {"request": row["seq"], "servedOptions": None if stock else payload[-1]}
        else:
            if len(payload) not in (36, 37) or (len(payload) == 37 and payload[-1] & 0xC0):
                raise ValueError("Invalid Rust response or local transport declaration")
            if not offer or offer["request"] >= row["seq"]:
                raise ValueError("Unsolicited FINDBUDDY reply")
            return {**offer, "reply": row["seq"]}
    raise ValueError("Missing FINDBUDDY exchange on the native route")


def signal_proof(rows, *, target: NativeKadPeer, reader: NativeKadPeer, digest: bytes) -> dict:
    """Match the accepted UDP identity and file to the actual TCP writer, without payload relay."""
    requests = []
    writes = []
    # aMule converts the text source tag back to the FINDBUDDY wire ID
    # for rendezvous, unlike the source-tag alias in a classic Kad callback.
    identity = wire_id(buddy_id(target), "Buddy search ID")
    udp_modes = []
    hello = None
    held = None
    for row in rows:
        if row.get("event") != "packet":
            continue
        body = row["body"]
        op = body.get("opcodeName")
        remote = row["keys"].get("peer", "")
        if row["family"] == "ed2k_tcp":
            if op in COMPRESSED_PAYLOAD_OPCODES | UNCOMPRESSED_PAYLOAD_OPCODES | {
                "OP_REQUESTPARTS", "OP_REQUESTPARTS_I64", "OP_STARTUPLOADREQ", "OP_ACCEPTUPLOADREQ",
            }:
                raise ValueError(f"Unexpected Rust file session: {op}")
            if (op == "OP_HELLO" and body["direction"] == "recv" and body["outcome"] == "accepted"
                    and remote.startswith(target.bind_ip + ":")):
                raw = bytes.fromhex(body["payloadHex"])
                if raw[:17] == b"\x10" + target.user_hash and raw[21:23] == struct.pack("<H", target.tcp_port):
                    if hello:
                        raise ValueError("Additional HELLO from the target")
                    if body.get("obfuscated") is not True:
                        raise ValueError("Expected obfuscated HELLO on the held Buddy link")
                    hello, held = row["seq"], remote
            if op != "OP_REASKCALLBACKTCP":
                continue
            raw = bytes.fromhex(body["payloadHex"])
            if raw[6:23] != bytes(16) + b"\xa0":
                continue
            if (not hello or held != remote or body["direction"] != "send" or body["outcome"] != "send_succeeded"
                    or body.get("obfuscated") is not True
                    or raw[:6] != socket.inet_aton(reader.bind_ip) + struct.pack("<H", reader.udp_port)
                    or len(raw) < 56 or raw[23:39] != reader.user_hash or raw[40:56] != digest):
                raise ValueError("Rendezvous on an unverified link or with a mismatched endpoint, identity or file")
            writes.append((row["seq"], raw[6:56]))
        if (row["family"] == "ed2k_client_udp" and remote == reader.udp
                and op == "OP_REASKCALLBACKUDP" and body["direction"] == "recv"):
            raw = bytes.fromhex(body["payloadHex"])
            if raw[16:33] != bytes(16) + b"\xa0":
                continue
            if (body["outcome"] != "accepted" or raw[:16] != identity
                    or len(raw) < 66 or raw[33:49] != reader.user_hash or raw[50:66] != digest):
                raise ValueError("Mismatched rendezvous request")
            udp_modes.append(body["obfuscated"])
            requests.append((row["seq"], raw[16:66]))
    if len({raw[33] & 0xC0 for _, raw in requests}) > 1:
        raise ValueError("Native transport declaration changed across requests")
    if not writes or len(requests) != len(writes) or any(
        not hello < recv < send or before != after
        for (recv, before), (send, after) in zip(requests, writes)
    ):
        raise ValueError(f"Missing or reordered rendezvous evidence: HELLO {hello}, {len(requests)} requests, {len(writes)} writes")
    return {"targetHello": hello, "requests": [r[0] for r in requests], "writes": [r[0] for r in writes],
            "requesterOptions": requests[0][1][33], "rustFilePackets": 0,
            "obfuscatedLink": True, "obfuscatedRequests": udp_modes}


def traffic_proof(bridge_lines: str, host_lines: str, *, target: NativeKadPeer, reader: NativeKadPeer,
                  relay: NativeKadPeer, control: str) -> dict:
    """Account for disjoint interfaces. Each capture needs both of its own controls."""
    delivered = replies = signalling = local = 0
    for lines, is_host in ((bridge_lines, False), (host_lines, True)):
        beacons = []
        for line in lines.splitlines():
            source, dest, sport, dport, length, tcp_len, value = line.split("\t")
            if dest == control:
                if source != (target.bind_ip if is_host else reader.bind_ip):
                    raise ValueError("Unexpected capture control origin")
                beacons.append(bytes.fromhex(value.replace(":", "")))
                continue
            if beacons != [b"callback-start"]:
                raise ValueError("Traffic outside the captured interval")
            pair = {source, dest}
            if is_host:
                if pair != {relay.bind_ip, target.bind_ip}:
                    raise ValueError("Unexpected pair on the local capture")
                local += int(tcp_len) if tcp_len else int(length) - 8
            elif pair == {reader.bind_ip, relay.bind_ip}:
                signalling += int(tcp_len) if tcp_len else int(length) - 8
            elif tcp_len or pair != {target.bind_ip, reader.bind_ip}:
                raise ValueError("Unexpected traffic between native endpoints")
            elif (source, int(sport), int(dport)) == (target.bind_ip, target.udp_port, reader.udp_port):
                delivered += int(length) - 8
            elif (source, int(sport), int(dport)) == (reader.bind_ip, reader.udp_port, target.udp_port):
                replies += int(length) - 8
        if beacons != [b"callback-start", b"callback-end"]:
            raise ValueError("Incomplete capture on the host or the reader bridge")
    if delivered < len(PAYLOAD) or not replies or min(local, signalling) <= 0 or local + signalling >= len(PAYLOAD) // 2:
        raise ValueError(f"Expected bilateral direct UDP and bounded signalling: {delivered}, {replies}, {local}, {signalling}")
    return {"nativeUploadUdpBytes": delivered, "reverseUdpBytes": replies, "rustTransportBytes": local + signalling,
            "rustReaderBytes": signalling, "rustServedBytes": local, "nativeTcp": 0}


def serving(base: str, key: str, count: int) -> dict | None:
    status = rest.request_json(base, "GET", "/api/v1/network", key)["diagnostics"]["buddyServing"]
    if (status["eligible"] and status["active"] == count and status["pending"] == 0
            and status["available"] + count == status["capacity"]):
        return status
    return None


def connected_buddy(waiter: BuddyWaiter, base: str, key: str) -> dict | None:
    """The Rust HELLO can precede aMule recording its accepted Buddy."""
    expected = 2 if waiter.mixed else 1
    if not serving(base, key, expected):
        return None
    count = counter(waiter.command(key, "statistics"), "Buddies Connected")
    if count > 1:
        raise ValueError("The native target changed Buddy during attachment")
    return serving(base, key, expected) if count == 1 else None


def wait_for_stock_target(waiter, base, api_key: str, report):
    """Prove the callback file on this LowID login before accepting a Buddy link."""
    if waiter.process is None or waiter.stream is None or waiter.incoming is None:
        raise ValueError("Missing stock Buddy session")
    digest = _md4_digest(PAYLOAD).hex()
    deadline = time.monotonic() + 75
    while True:
        _, frame = native_server_login.receive_frame(waiter.stream, deadline)
        if frame.opcode == wire.OP_OFFERFILES and any(
            offer["fileHash"] == digest and offer["sizeLow"] == len(PAYLOAD) and offer["sizeHigh"] is None
            for offer in wire.decode_offer_files(frame.payload)
        ):
            report["offeredFile"] = digest
            break

    def attached():
        if not waiter.process.is_process_running():
            raise ValueError("Stock client stopped before acquiring a Buddy")
        return serving(base, api_key, 1) if waiter.referred.is_set() else None

    # ClientList.cpp polls FindBuddy after five minutes and the UDP tester
    # allows its inconclusive fallback after six minutes on a connected Kad.
    try:
        report["first"] = rest.wait_for(
            attached, timeout_seconds=480, interval_seconds=3,
            description="stock taking the first Buddy slot", retry_exceptions=(),
        )
    except rest.WaitDeadlineExceeded as exc:
        raise RuntimeError(f"Stock Buddy unavailable, referred={waiter.referred.is_set()}") from exc
    report["referredOnLookup"] = True
    return native_kad_interop.NativeWaiter(
        [], process=waiter.process, stream=waiter.stream, incoming=waiter.incoming,
    )


def acquire_target(*, dtt, paths, args, owned, lab, relay, base, report, pair=None, stock_seed=None,
                   required_bridge=None, mixed=False):
    """Wait through the native search timer, with no direct callback or same-server route."""
    stock = stock_seed is not None
    if mixed and (pair or required_bridge or not base):
        raise ValueError("A mixed pair needs two native LowIDs on the local Rust intermediary")
    # Leave a free spot for the daemon's /24 in aMule's routing bin.
    if mixed and stock:
        # Keep reader_hosts[2] free for the independent queued uploader.
        hosts = [lab.reader_hosts[3], lab.reader_hosts[4], lab.helpers[3]]
        share = paths.source_artifacts_dir / "buddy-stock-share"
    else:
        hosts = [lab.reader_hosts[0], lab.reader_hosts[1], lab.helpers[4]]
        share = paths.source_artifacts_dir / "buddy-target-share"
    share.mkdir()
    (share / FILE_NAME).write_bytes(PAYLOAD)
    if pair and stock_seed is not None:
        raise ValueError("The translated target must use the paired aMule build")
    if required_bridge is not None and (pair or stock_seed is not None or base is not None):
        raise ValueError("A required Kad-only target uses an independent native Buddy")
    waiter = BuddyWaiter(relay, mixed=mixed)
    peer = native_kad_interop.start_native_helper(
        owned, dtt=dtt, paths=paths, args=args, identity="stock_emule" if stock else "amule",
        seed_dir=stock_seed, hosts=hosts, crypt_options=7 if required_bridge else 1 if stock else 0,
        required_bridge=required_bridge,
        callback_share=share, buddy=waiter, report=report, pair=pair,
    )
    if stock:
        return peer, wait_for_stock_target(waiter, base, args.api_key, report)
    if waiter.control is None or waiter.ec_port is None:
        raise ValueError("Missing target client")
    meta = amule_client.wait_for_shared_file_hash(
        waiter.control, ec_port=waiter.ec_port, ec_password=args.api_key, file_name=FILE_NAME, timeout_seconds=45,
    )
    if bytes.fromhex(meta["hash"]) != _md4_digest(PAYLOAD):
        raise ValueError("Target did not share the rendezvous fixture")
    posture = kad_only_status if required_bridge else low_id_status
    report["status"] = rest.wait_for(
        lambda: posture(waiter.command(args.api_key, "status")), timeout_seconds=60,
        interval_seconds=2, description="connected but firewalled native target", retry_exceptions=(),
    )

    def attached():
        if required_bridge is None:
            return connected_buddy(waiter, base, args.api_key)
        if not waiter.referred.is_set():
            return None
        count = counter(waiter.command(args.api_key, "statistics"), "Buddies Connected")
        if count > 1:
            raise ValueError("Target changed its native Buddy")
        return {"connected": count} if count else None

    # A production aMule waits five minutes after Kad startup before searching.
    try:
        report["first"] = rest.wait_for(
            attached, timeout_seconds=390,
            interval_seconds=3, description="aMule taking the first Buddy slot", retry_exceptions=(),
        )
    except rest.WaitDeadlineExceeded as exc:
        counters = waiter.command(args.api_key, "statistics")
        details = {key: counter(counters, key) for key in (
            "Buddy Searches", "Buddy Requests Sent", "Buddy Offers Received", "Failed Buddy Connections", "Buddies Connected",
        )}
        raise RuntimeError(f"Native Buddy unavailable: {details}, referred={waiter.referred.is_set()}") from exc
    if not waiter.referred.is_set():
        raise ValueError("No observed Kad Buddy lookup for the target")
    report["referredOnLookup"] = True
    return peer, waiter


def concurrent_classic(dtt, host: str, relay: NativeKadPeer, base: str, key: str) -> dict:
    """Exercise the classic wire peer while the independent native target stays attached."""
    ports = dtt.choose_distinct_ports(host, include_buddy_callback_probe=True, include_callback_requester=True)
    simultaneous = {}

    def ready():
        simultaneous.update(rest.wait_for(
            lambda: serving(base, key, 2), timeout_seconds=10, interval_seconds=0.2,
            description="two live served Buddies", retry_exceptions=(),
        ))
        return {"ok": True}

    with buddy_callback_probe.BuddyCallbackProbe(
        bind_host=host, buddy_tcp_port=ports["buddy_callback_buddy_tcp"],
        buddy_udp_port=ports["buddy_callback_buddy_udp"],
        buddy_user_hash=dtt.BUDDY_CALLBACK_BUDDY_USER_HASH,
        buddy_id=dtt.BUDDY_CALLBACK_BUDDY_ID,
        file_hash=dtt.BUDDY_CALLBACK_FILE_HASH,
        requester_tcp_port=ports["callback_requester_tcp"],
        requester_user_hash=dtt.BUDDY_CALLBACK_REQUESTER_USER_HASH,
    ) as probe:
        receipt = probe.request(
            target_label="rust", target_host=relay.bind_ip, target_tcp_port=relay.tcp_port,
            target_udp_port=relay.udp_port, target_user_hash=relay.user_hash,
            target_server_client_id=int.from_bytes(socket.inet_aton(relay.bind_ip), "little"),
            target_peer_hello_client_id=int.from_bytes(socket.inet_aton(relay.bind_ip), "little"),
            wait_for_relay_ready=ready, timeout_seconds=15,
        )
    remaining = rest.wait_for(
        lambda: serving(base, key, 1), timeout_seconds=15, interval_seconds=0.2,
        description="isolated second-slot release", retry_exceptions=(),
    )
    if remaining["callbacks"] != 1 or remaining["written"] != 1 or remaining["admitted"] != 2:
        raise ValueError("Classic callback failed or the other Buddy was replaced")
    return {"simultaneous": simultaneous, "remaining": remaining, "classic": receipt}


def observe(*, dtt, paths, args, lab, relay: NativeKadPeer, base: str, pid: int, pair=None) -> dict:
    """Use separate local servers, an unmodified Buddy link and a source-free reader."""
    reader_and_indexes = lab.reader_hosts[2:]
    if len(reader_and_indexes) != 4:
        raise ValueError("Need separate local target and reader routes")
    server, *witnesses = reader_and_indexes
    bridge = None if pair else native_kad_network.reader_bridge(server)
    read_ip = pair.reader.peer.outside if pair else bridge.reader
    report = {"target": {}, "reader": {}}
    key = args.api_key
    digest = _md4_digest(PAYLOAD)
    with ExitStack() as both:
        target, waiter = acquire_target(
            dtt=dtt, paths=paths, args=args, owned=both, lab=lab, relay=relay,
            base=base, report=report["target"], pair=pair,
        )
        report["classic"] = concurrent_classic(dtt, lab.helpers[2], relay, base, key)
        entry = source_entry(target, relay, digest, len(PAYLOAD))
        indexes = [native_kad_rotation.ReaderIndex(host, read_ip, entry) for host in witnesses]
        for index in indexes:
            both.callback(index.close)
            index.start()
        directory = paths.source_artifacts_dir
        if pair:
            before = pair.counters()
        else:
            control = lab.helpers[3]
            fields = ("ip.src", "ip.dst", "udp.srcport", "udp.dstport", "udp.length", "tcp.len", "udp.payload")
            host_capture = observe_lan_frames(
                both, directory, target.bind_ip, control,
                f"(tcp or udp) and host {relay.bind_ip} and host {target.bind_ip}", fields,
            )
            bridge_capture = observe_lan_frames(
                both, directory, read_ip, control,
                f"(tcp or udp) and host {read_ip} and (host {relay.bind_ip} or host {target.bind_ip})",
                fields, maximum_size_kib=4096, bridge=bridge,
            )
        ports, identity, incoming, query = native_kad_rotation.start_reader(
            both, dtt=dtt, paths=paths, args=args, reader=read_ip, indexes=indexes,
            file_name=FILE_NAME, file_size=len(PAYLOAD), target_hash=digest.hex(), report=report["reader"],
            low_id=8, avoid_udp=(target.udp_port, relay.udp_port), bridge=bridge, pair=pair,
        )
        reader = NativeKadPeer(read_ip, ports["client2_tcp"], ports["client2_udp"], b"", identity)
        if identity == target.user_hash:
            raise ValueError("Both endpoints have the same identity")

        def target_stats():
            return waiter.command(key, "statistics")

        if pair and pair.restricted:
            report["external"] = pair.check_failure(
                target_stats, query, incoming / FILE_NAME, args.swarm_ready_timeout_seconds,
            )
            delivery = None
        else:
            try:
                delivery = dtt.wait_for_completed_file(
                    incoming / FILE_NAME, expected_size=len(PAYLOAD), expected_sha256=hashlib.sha256(PAYLOAD).hexdigest(),
                    timeout_seconds=args.swarm_ready_timeout_seconds,
                )
            except RuntimeError as exc:
                raise RuntimeError(
                    f"No direct download. Kad replies {sum(i.returned.is_set() for i in indexes)}, "
                    f"reader sent {counter(query('statistics'), 'Requested Rendezvous Sent')}, "
                    f"target received {counter(target_stats(), 'Rendezvous Received')}, "
                    f"intermediary {serving(base, key, 1)}"
                ) from exc
        if pair:
            report["traffic"] = pair.report(before, len(PAYLOAD), delivered=delivery is not None)
            if delivery is not None:
                with (incoming / FILE_NAME).open("rb") as source:
                    payload = source.read(len(PAYLOAD) + 1)
                if payload != PAYLOAD:
                    raise ValueError("The delivered file changed before retention")
                with (directory / "received-rendezvous.bin").open("xb") as retained:
                    retained.write(payload)
        else:
            report["traffic"] = traffic_proof(
                bridge_capture(), host_capture(), target=target, reader=reader, relay=relay, control=control,
            )
        report["reader"]["status"] = low_id_status(query())
        if not report["reader"]["status"] or not low_id_status(waiter.command(key, "status")):
            raise ValueError("Missing final LowID or Kad firewall verdict")
        if delivery is not None:
            report["external"] = endpoint_proof(target_stats(), query("statistics"))
        rows = converged_live_wire.load_current_diag_records(
            directory / "diagnostics" / "rust", side="rust", process_id=pid, allow_incomplete_active_tail=True,
        )
        report["signal"] = signal_proof(rows, target=target, reader=reader, digest=digest)
        report["offer"] = attachment_proof(
            rows, target=target, relay=relay, before=report["signal"]["targetHello"],
        )
        if not report["signal"]["requesterOptions"] & report["offer"]["servedOptions"] & 0xC0:
            raise ValueError("No common external transport declaration")
        if pair:
            report["singleTransport"] = pair.transport(
                report["signal"]["requesterOptions"], report["offer"]["servedOptions"],
            )
        report["matchedIndexes"] = sum(i.returned.is_set() for i in indexes)
        last = serving(base, key, 1)
        if not last or not report["matchedIndexes"] or last["admitted"] != 2:
            raise ValueError("Missing Kad read or the original attachment")
        counts = last["rendezvous"]
        # TEST-NET addresses are intentionally not eligible for public endpoint hints.
        if (counts["written"] != len(report["signal"]["writes"]) or counts["hints"]
                or counts["punches"] or counts["failures"]):
            raise ValueError(f"Unexpected TEST-NET response or write count: {counts}")
        if delivery is None and (incoming / FILE_NAME).exists():
            raise ValueError("A late file appeared under the incompatible policy")
        report.update(bytes=delivery["size"] if delivery else 0, fileHash=digest.hex(),
                      sha256=delivery["sha256"] if delivery else None, final=last)
    report["released"] = rest.wait_for(
        lambda: serving(base, key, 0), timeout_seconds=20, interval_seconds=0.25,
        description="native Buddy slot release", retry_exceptions=(),
    )
    return report
