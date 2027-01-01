"""Rust-originated direct UDP callback, native recipient and an independent local packet witness."""

from __future__ import annotations

import socket
import struct
import subprocess
from contextlib import ExitStack
from dataclasses import dataclass
from pathlib import Path

from . import (
    client_udp_diagnostic_evidence, diag_event_runs, direct_callback_probe, ed2k_wire as wire, kad_nodes,
    native_kad_interop, native_kad_network, native_slot_recycle as slots, native_windows_network,
    rust_client, rust_local_ed2k as rest,
)
from .buddy_callback_probe import _kad_uint128_wire_bytes as wire_id
from .inbound_kad_publish import _kad_tag
from .local_kad_peer import LocalKadPeer, receive_frame
from .native_kad_admission import accept_plain_server_login

# The optional case requests crypt locally. Only the required cases may
# refuse to send when Rust cannot form an encrypted datagram.
CASES = {
    "disabled": (False, 1, True, "plaintext"),
    "optional": (True, 1, True, "obfuscated"),
    "required": (True, 7, True, "obfuscated"),
    "disabled-required": (False, 7, True, "refused"),
    "missing-address": (True, 1, False, "plaintext"),
    "required-missing-address": (True, 7, False, "refused"),
    "disabled-missing-address": (False, 1, False, "plaintext"),
    "disabled-required-missing-address": (False, 7, False, "refused"),
    "peer-disabled": (True, 0, True, "plaintext"),
    "peer-disabled-missing-address": (True, 0, False, "plaintext"),
}
# A stock peer requiring obfuscation cannot enter a disabled listener's queue.
QUEUED_CASES = tuple(name for name in CASES if not name.startswith("disabled-required"))
FILE_NAME = "direct-callback.bin"
VARIANT = 6


def type_six_source(file_hash: bytes, size: int, peer: native_kad_interop.NativeKadPeer, crypt: int) -> bytes:
    """Supply one direct-only contact. No Buddy or server callback can satisfy this request."""
    tags = [
        _kad_tag(wire.TAGTYPE_UINT8, 0xff, b"\x06"),
        _kad_tag(wire.TAGTYPE_UINT16, 0xfd, struct.pack("<H", peer.tcp_port)),
        _kad_tag(wire.TAGTYPE_UINT16, 0xfc, struct.pack("<H", peer.udp_port)),
        _kad_tag(wire.TAGTYPE_UINT32, wire.FT_FILESIZE, struct.pack("<I", size)),
        _kad_tag(wire.TAGTYPE_UINT8, 0xf3, bytes([crypt | 0x08])),
    ]
    return wire_id(file_hash, "file") + wire_id(peer.user_hash, "user") + bytes([len(tags)]) + b"".join(tags)


class SourceIndex(LocalKadPeer):
    """Serve a deterministic, solicited Kad result for one native source."""

    def prepare(self, peer, file_hash: bytes, file_size: int, crypt: int):
        body = type_six_source(file_hash, file_size, peer, crypt)
        if self._store_source(body, peer.bind_ip) != b"\xe4\x4b" + body[:16] + b"\1":
            raise ValueError("Unable to prepare the exact direct callback contact")
        self.node_id = body[:4] + self.node_id[4:]


def _server(owned: ExitStack, host: str):
    listener = owned.enter_context(socket.create_server((host, 0)))
    listener.settimeout(30)
    return listener


def _events(directory: Path, pid: int):
    return [
        row
        for part in diag_event_runs.select_latest_diag_run(directory.glob("*.jsonl"), client="rust", process_id=pid)
        for row in diag_event_runs.load_diag_event_segment(part)
    ]


def originated_udp(
    records: list[dict], *, captured: list[bytes], endpoint: str, expected: bytes, mode: str,
    buddy: bool = False,
) -> dict:
    """Join one emitted callback to its send outcome and an exact address-filtered LAN trace."""
    name = "OP_REASKCALLBACKUDP" if buddy else "OP_DIRECTCALLBACKREQ"
    role = "buddy_relay_request" if buddy else "direct_callback_request"
    sends = [
        row for row in records if row.get("family") == "ed2k_client_udp"
        and row["keys"].get("peer") == endpoint and row["body"].get("direction") == "send"
        and row["body"].get("opcodeName") == name
    ]
    if mode == "refused":
        if sends or captured:
            raise ValueError("UDP activity on a refused callback")
        return {"transport": mode, "datagrams": 0}
    if mode not in {"plaintext", "obfuscated"} or len(sends) != 2 or len(captured) != 1:
        raise ValueError("Expected one callback send pair and one independent UDP datagram")
    packet, outcome = sends
    folded = client_udp_diagnostic_evidence._packet_transport_evidence(packet, expected_transport_mode=mode)
    attempt = packet["keys"].get("sendAttemptId")
    if (
        packet["event"] != "packet" or outcome["event"] != "send_outcome" or packet["seq"] >= outcome["seq"]
        or packet["body"].get("outcome") != "attempted" or packet["body"].get("payloadHexTruncated") is not False
        or type(attempt) is not int or attempt < 1
        or any(
            r["body"].get("phase") != role or r["body"].get("role") != role
            or r["keys"].get("sendAttemptId") != attempt or r["body"].get("sendAttemptId") != attempt
            for r in sends
        )
        or outcome["body"].get("deliveryKnown") is not True or outcome["body"].get("outcome") != "send_succeeded"
        or not folded["ok"] or folded["clearFrameHex"] != expected.hex() or folded["rawHex"] != captured[0].hex()
    ):
        raise ValueError("Uncorrelated or incomplete outgoing UDP callback")
    return {
        "transport": mode, "packet": packet["seq"], "sent": outcome["seq"], "sendAttemptId": attempt,
        "datagrams": 1, "datagramBytes": len(captured[0]), "matchedPayload": True,
    }


def capture_frames(lines: str, *, peer: str, control: str, source_port: int) -> list[bytes]:
    """Refuse incomplete observation intervals even when no request is expected."""
    frames = []
    beacons = []
    for line in lines.splitlines():
        address, origin, payload = line.split("\t")
        packet = bytes.fromhex(payload.replace(":", ""))
        if address == control:
            beacons.append(packet)
        elif address == peer and int(origin) == source_port and beacons == [b"callback-start"]:
            frames.append(packet)
        else:
            raise ValueError("Unexpected UDP origin, destination or observation order")
    if beacons != [b"callback-start", b"callback-end"]:
        raise ValueError("Capture does not cover the callback decision")
    return frames


def observe_lan_frames(owned: ExitStack, directory: Path, sender: str, control: str, selection: str,
                       fields: tuple[str, ...], maximum_size_kib: int = 1024, *,
                       bridge: native_kad_network.ReaderBridge | None = None):
    """Capture an exact local exchange bracketed by two independently received controls."""
    adapter = native_windows_network.resolve_capture_interface(
        native_windows_network.discover_capture_interfaces(),
        native_windows_network.resolve_windows_adapter_hints(bridge.adapter) if bridge else
        native_windows_network.CaptureInterfaceHints(device=r"\Device\NPF_Loopback"),
    )
    check = owned.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
    check.bind((control, 0))
    check.settimeout(5)
    if bridge is None:
        test = owned.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
        test.bind((sender, 0))
        source = f" and src port {test.getsockname()[1]}"
    else:
        if bridge.reader != sender:
            raise ValueError("Capture sender differs from the Linux reader")
        source = ""
    output = directory / ("reader-bridge.pcapng" if bridge else "callback.pcapng")
    cap = native_windows_network.ManagedDumpcapCapture(
        output_path=output, maximum_size_kib=maximum_size_kib, interface=adapter,
        capture_filter=(
            f"({selection}) or (udp and src host {sender} and dst host {control} and "
            f"dst port {check.getsockname()[1]}{source})"
        ),
    ).start()
    owned.callback(lambda: cap.stop() if cap.is_running else None)

    def beacon(msg: bytes):
        if bridge is None:
            test.sendto(msg, check.getsockname())
            origin = test.getsockname()
        else:
            origin = bridge.send_beacon(check.getsockname(), msg)
        if check.recvfrom(256) != (msg, origin):
            raise ValueError("LAN capture control mismatch")

    beacon(b"callback-start")

    def finish():
        beacon(b"callback-end")
        # Npcap can still have the tail buffered after the control socket
        # received the end marker. Wait for the bounded capture to contain it.
        rest.wait_for(
            lambda: True if b"callback-end" in cap.output_path.read_bytes() else None,
            timeout_seconds=10, interval_seconds=0.05, description="callback capture end marker",
        )
        trace = cap.stop()
        native_windows_network.require_clean_capture_statistics(trace.output_path)
        result = native_windows_network.run_checked((
            "tshark", "-n", "-r", str(trace.output_path), "-T", "fields",
            *(part for field in fields for part in ("-e", field)),
        ))
        return result.stdout

    return finish


def start_capture(owned: ExitStack, directory: Path, sender: str, peer: str, control: str, port: int,
                  *, self_tcp_port: int | None = None):
    """Witness the callback datagrams and optionally reject even a failed self-connect."""
    selection = f"udp and src host {sender} and dst host {peer} and dst port {port}"
    if self_tcp_port is not None:
        if sender in (peer, control) or not 0 < self_tcp_port <= 65535:
            raise ValueError("Expected an independent self-dial witness")
        # A SYN is observable before a TCP handshake, HELLO or obfuscation can fail.
        selection = (f"({selection}) or (tcp and src host {sender} and dst host {sender} "
                     f"and dst port {self_tcp_port} and tcp[tcpflags] & tcp-syn != 0)")
    observe = observe_lan_frames(
        owned, directory, sender, control, selection,
        ("ip.dst", "udp.srcport", "udp.payload"),
    )

    def finish(source_port: int):
        lines = observe()
        if self_tcp_port is not None and any(line.startswith(sender + "\t") for line in lines.splitlines()):
            raise ValueError("Captured a TCP self-dial at the reader's listening port")
        return capture_frames(lines, peer=peer, control=control, source_port=source_port)

    return finish


def connected_back(
    events: list[dict], *, peer, after: int, file_hash: bytes, upload: bool = False,
    expected_obfuscation: bool | None = None,
) -> dict:
    """Reject a successful callback attributed only by address or by transfer progress."""
    for hello in events:
        if hello["seq"] <= after or hello["family"] != "ed2k_tcp" or hello["event"] != "packet":
            continue
        body = hello["body"]
        remote = hello["keys"].get("peer", "")
        if (
            body.get("opcodeName") != "OP_HELLO" or body.get("direction") != "recv"
            or body.get("flow") != "listener" or body.get("outcome") != "accepted"
            or remote.split(":")[0] != peer.bind_ip
            or bytes.fromhex(body.get("payloadHex", ""))[:17] != b"\x10" + peer.user_hash
        ):
            continue
        transport = body.get("obfuscated")
        if not isinstance(transport, bool):
            raise ValueError("Missing inbound TCP transport identity")
        if expected_obfuscation is not None and transport is not expected_obfuscation:
            raise ValueError("Return TCP transport violates the peer or listener policy")
        answer = None
        grant = None
        for row in events:
            if row["seq"] <= hello["seq"] or row["keys"].get("peer") != remote or row["family"] != "ed2k_tcp":
                continue
            if row["event"] not in {"packet", "connection_state"}:
                continue
            data = row["body"]
            if data.get("opcodeName") == "OP_HELLO" or data.get("state") == "connection_closed":
                break
            if data.get("opcodeName") == "OP_HELLOANSWER" and data.get("direction") == "send":
                if answer or data.get("obfuscated") is not transport or data.get("outcome") != "send_succeeded":
                    raise ValueError("Conflicting TCP greeting on the return connection")
                answer = row["seq"]
            if upload and data.get("opcodeName") == "OP_STARTUPLOADREQ" and grant is None:
                raise ValueError("A new upload request preceded the promoted slot")
            if upload and data.get("opcodeName") == "OP_ACCEPTUPLOADREQ":
                if (
                    grant or not answer or data.get("direction") != "send"
                    or data.get("obfuscated") is not transport or data.get("outcome") != "send_succeeded"
                ):
                    raise ValueError("Unexpected grant on the queued callback")
                grant = row["seq"]
            if (
                data.get("opcodeName") == "OP_REQUESTPARTS" and answer is not None
                and (not upload or grant is not None)
                and data.get("obfuscated") is transport
                and data.get("direction") == ("recv" if upload else "send")
                and data.get("outcome") == ("accepted" if upload else "send_succeeded")
                and bytes.fromhex(data.get("payloadHex", ""))[:16] == file_hash
            ):
                return {
                    "incomingHello": hello["seq"], "helloResponse": answer, "matchedNativeHash": True, "requestedParts": row["seq"],
                    "tcpObfuscated": transport,
                    **({"promotedGrant": grant} if upload else {}),
                }
    raise ValueError("Missing the native return connection and matching file request")


def address_evidence(base: str, api_key: str, expected: str | None) -> str | None:
    network = rest.request_json(base, "GET", "/api/v1/network", api_key)
    egress = network["diagnostics"]["egress"]
    authority = egress["ed2kServer"]
    if egress["stun"] is not None or (
        expected is None and authority is not None
        or expected is not None and (
            not authority or authority["publicIp"] != expected or authority["source"] != "ed2k_server"
        )
    ):
        raise ValueError("Unexpected address evidence for the callback")
    return expected


def start_kad_download(*, dtt, args, base, stream, has_address, file_name, size, file_hash):
    """Start one real download with an empty server source set."""
    link = dtt.amule_client.file_link(file_name, size, file_hash)
    job = dtt.add_download(base, args.api_key, link, file_hash)
    if has_address:
        # The independent Kad result must be the only source.
        stream.settimeout(30)
        for _ in range(16):
            _, operation, data = receive_frame(stream)
            if operation in {wire.OP_GETSOURCES, wire.OP_GETSOURCES_OBFU}:
                if data[:16] != bytes.fromhex(file_hash):
                    raise ValueError("Unexpected server file request")
                reply = wire.OP_FOUNDSOURCES_OBFU if operation == wire.OP_GETSOURCES_OBFU else wire.OP_FOUNDSOURCES
                stream.sendall(wire.encode_frame(reply, data[:16] + b"\0"))
                break
        else:
            raise ValueError("Missing server source request")
    return job


def discovery_offer(
    *, dtt, args, base, stream, peer, has_address, mode, reporters, output, finish, udp,
    payload, file_hash, incoming, digest,
):
    job = start_kad_download(
        dtt=dtt, args=args, base=base, stream=stream, has_address=has_address,
        file_name=FILE_NAME, size=len(payload), file_hash=file_hash,
    )

    def decision():
        lines = [
            line for line in output.read_text(encoding="utf-8").splitlines()
            if "OP_DIRECTCALLBACKREQ" in line and f"source={peer.udp}" in line and file_hash.lower() in line.lower()
        ]
        if len(lines) > 1:
            raise ValueError("Multiple direct callback decisions")
        return lines[0] if lines else None

    line = rest.wait_for(
        decision, timeout_seconds=args.swarm_ready_timeout_seconds, interval_seconds=0.25,
        retry_exceptions=(), description="Rust direct callback decision",
    )
    if mode == "refused":
        if not all(piece in line for piece in (
            "not sent", "ticket_cancelled=true", "cooldown_cancelled=true", "requires usable UDP obfuscation",
        )):
            raise ValueError("Missing required-mode refusal with both reservations released")
    elif "sent OP_DIRECTCALLBACKREQ" not in line or "cooldown_committed=true" not in line:
        raise ValueError("Missing committed direct callback cooldown")
    captured = finish(udp)
    sent_results = sum(index.evidence().get("sourceResults", 0) for index in reporters)
    if sent_results == 0:
        raise ValueError("No index sent a source")
    transfer = {}
    if mode != "refused":
        rest.wait_for_download_completed(
            base, args.api_key, job["jobId"], expected_hash=file_hash, expected_size=len(payload),
            expected_sha256=digest, expected_delivery_path=incoming / FILE_NAME,
            timeout_seconds=args.swarm_ready_timeout_seconds,
        )
        transfer = {"downloadBytes": len(payload), "sha256": digest}
    return sent_results, captured, transfer


def check_waiter_hello(
    raw: bytes, peer: native_kad_interop.NativeKadPeer, crypt: int,
    *, buddy: native_kad_interop.NativeKadPeer | None = None, expected_id: int = 7,
) -> dict:
    """Match the native LowID and advertised callback route independently of its transfer."""
    if len(raw) < 33 or raw[:17] != b"\x10" + peer.user_hash:
        raise ValueError("Unexpected queued native identity")
    client_id, tcp, count = struct.unpack_from("<IHI", raw, 17)
    tags = wire.decode_tag_sequence(raw[27:-6], count)
    options = [v for k, v, _ in tags if k == wire.CT_EMULE_MISCOPTIONS2]
    ports = [v for k, v, _ in tags if k == wire.CT_EMULE_UDPPORTS]
    if (
        client_id != expected_id or tcp != peer.tcp_port
        or len(options) != 1 or type(options[0]) is not int or bool(options[0] & (1 << 12)) != (buddy is None)
        or (options[0] >> 7) & 7 != crypt
        or len(ports) != 1 or type(ports[0]) is not int or (ports[0] & 0xffff) != peer.udp_port
    ):
        raise ValueError(f"Missing queued LowID callback route: {client_id} {options} {ports}")
    result = {"lowId": client_id, "direct": buddy is None, "clientUdp": ports[0] & 0xffff, "crypt": crypt}
    if buddy is not None:
        hosts = [v for k, v, _ in tags if k == 0xFC]
        relays = [v for k, v, _ in tags if k == 0xFD]
        if hosts != [int.from_bytes(socket.inet_aton(buddy.bind_ip), "little")] or relays != [buddy.udp_port]:
            raise ValueError("The native waiter advertised a different Buddy route")
        result["buddy"] = buddy.udp
    return result


def queued_exchange(records, peer, crypt, file_hash, *, expected_source, buddy=None):
    """One HELLO and queue rank before any promotion, tied to the requested file."""
    selected = [
        r for r in records
        if r["family"] == "ed2k_tcp" and r["event"] == "packet"
        and r["keys"].get("peer", "").startswith(peer.bind_ip + ":")
    ]
    hello = answer = start = None
    for row in selected:
        body = row["body"]
        opcode = body.get("opcodeName")
        if opcode == "OP_HELLO" and body.get("flow") == "listener" and body.get("direction") == "recv" and body["outcome"] == "accepted":
            if hello:
                raise ValueError("Multiple connections before queue rank")
            options = check_waiter_hello(bytes.fromhex(body["payloadHex"]), peer, crypt, buddy=buddy)
            hello = row
        elif hello and row["keys"]["peer"] == hello["keys"]["peer"]:
            if opcode == "OP_ACCEPTUPLOADREQ":
                raise ValueError("Native received a premature grant")
            if opcode == "OP_HELLOANSWER" and body["direction"] == "send" and body["outcome"] == "send_succeeded":
                # Stock caches the source ID. A first greeting with two LowIDs
                # cannot result in a TCP callback, even with a correct UDP frame.
                if answer or not bytes.fromhex(body["payloadHex"]).startswith(expected_source):
                    raise ValueError("Expected one HighID greeting from the queued source")
                answer = row["seq"]
            if opcode == "OP_STARTUPLOADREQ" and body["direction"] == "recv" and body["outcome"] == "accepted":
                if not answer or start or bytes.fromhex(body["payloadHex"])[:16] != file_hash:
                    raise ValueError("Conflicting queued upload requests")
                start = row["seq"]
            if opcode == "OP_QUEUERANKING" and body["direction"] == "send" and body["outcome"] == "send_succeeded":
                rank = int.from_bytes(bytes.fromhex(body["payloadHex"])[:2], "little")
                if not start or not hello["seq"] < start < row["seq"] or rank != 1:
                    raise ValueError("Missing a unique first-rank waiter before promotion")
                return {
                    "hello": hello["seq"], "request": start, "rank": rank, "rankSequence": row["seq"],
                    "transportPeer": hello["keys"]["peer"], "advertised": options,
                    "highIdAnswer": answer,
                }
    return None


def start_waiter(*, dtt, waiter, peer, file_hash, bind, tcp, user_hash, enabled, size, key=None):
    """Answer the native server lookup for the single controlled Rust share."""
    if waiter.process is None or waiter.stream is None or waiter.incoming is None:
        raise ValueError("Missing native waiter session")
    link = dtt.amule_client.file_link(FILE_NAME, size, file_hash)
    if isinstance(waiter, native_kad_interop.BuddyWaiter):
        if key is None:
            raise ValueError("Missing authenticated native controller")
        waiter.command(key, f"add {link}")
    else:
        dtt.submit_stock_download_link(waiter.process, link)
    waiter.stream.settimeout(60)
    digest = bytes.fromhex(file_hash)
    for _ in range(32):
        marker, opcode, body = receive_frame(waiter.stream)
        if marker != wire.PROTO_EDONKEY or opcode not in (wire.OP_GETSOURCES, wire.OP_GETSOURCES_OBFU):
            continue
        if body[:16] != digest or len(body) < 20 or int.from_bytes(body[16:20], "little") != size:
            raise ValueError("Unexpected file in the native source request")
        address = socket.inet_aton(bind) + struct.pack("<H", tcp)
        if opcode == wire.OP_GETSOURCES_OBFU:
            options = b"\x83" + user_hash if enabled else b"\0"
            response = wire.encode_frame(wire.OP_FOUNDSOURCES_OBFU, digest + b"\1" + address + options)
        else:
            response = wire.encode_frame(wire.OP_FOUNDSOURCES, digest + b"\1" + address)
        waiter.stream.sendall(response)
        return opcode
    raise RuntimeError("The native client did not request the queued file")


def queue_until_detached(
    *, dtt, base, args, waiter, peer, bind, tcp, user_hash, enabled, crypt,
    directory, process, diagnostic, file_hash, payload, retire_server=None, buddy=None,
):
    """Hold one real upload slot until a ranked native waiter leaves its original socket."""
    import psutil

    from . import converged_live_wire
    from .ed2k_file_observer import Ed2kFilePeerObserver

    share = directory / "rust-queue-share"
    share.mkdir()
    (share / FILE_NAME).write_bytes(payload)
    entry = rest.publish_shared_tree(base, args.api_key, root=share, file_name=FILE_NAME, timeout_seconds=60)
    if file_hash.lower() not in entry["sharedFiles"]["matched"]["ed2kLink"].lower():
        raise ValueError("The queued file was not in the serving catalog")
    observer = dtt.load_script_module("queue_stock_request", "emulebb-rust-reask-cross-client.py")
    owner = psutil.Process(process.pid)

    def find_waiter():
        return observer.find_upload_waiter(
            rest.request_json(base, "GET", "/api/v1/upload-queue", args.api_key),
            file_hash=file_hash, requester_tcp_endpoint=peer.tcp,
        )

    with Ed2kFilePeerObserver(bind, tcp) as blocker:
        if not blocker.start_upload(file_hash):
            raise RuntimeError("The slot holder did not receive a grant")
        op = start_waiter(
            dtt=dtt, waiter=waiter, peer=peer, file_hash=file_hash, bind=bind, tcp=tcp,
            user_hash=user_hash, enabled=enabled, size=len(payload), key=args.api_key,
        )
        position = 0
        evidence = {}

        def detached():
            nonlocal position
            # Keep the initial slot active until the original native TCP socket
            # has gone away. Progress is checked against the exact fixture.
            if position >= len(payload) or blocker.request_range(file_hash, position, position + 128) != payload[position:position + 128]:
                raise ValueError("The occupied upload slot stopped delivering the fixture")
            position += 128
            row = find_waiter()
            if not row:
                return None
            if not evidence:
                records = converged_live_wire.load_current_diag_records(
                    diagnostic, side="rust", process_id=process.pid, allow_incomplete_active_tail=True,
                )
                pending = queued_exchange(
                    records, peer, crypt, bytes.fromhex(file_hash),
                    expected_source=user_hash + socket.inet_aton(bind) + struct.pack("<H", tcp), buddy=buddy,
                )
                if not pending:
                    return None
                # find_upload_waiter normalizes both REST formats to clientId.
                evidence.update(pending, id=row["clientId"], serverRequest=op)
            if evidence["id"] != row["clientId"]:
                raise ValueError("The original queue entry changed")
            # Query only this owned process and require the original socket to be gone.
            if any(
                item.laddr == (bind, tcp) and item.raddr
                and f"{item.raddr.ip}:{item.raddr.port}" == evidence["transportPeer"]
                for item in owner.net_connections(kind="tcp4")
            ):
                return None
            return row

        row = rest.wait_for(
            detached, timeout_seconds=args.swarm_ready_timeout_seconds,
            interval_seconds=2, retry_exceptions=(), description="detached native LowID waiter",
        )
        evidence.update(detached=True, holderBytes=position)
        if retire_server is not None:
            # Invalidate the server address after detachment, before releasing
            # the slot. Promotion must use current evidence, not the greeting.
            retire_server()
            if (find_waiter() or {}).get("clientId") != evidence["id"]:
                raise ValueError("Address loss displaced the original waiter")
            evidence["addressLostWhileDetached"] = True
        if buddy is not None:
            rows = converged_live_wire.load_current_diag_records(
                diagnostic, side="rust", process_id=process.pid, allow_incomplete_active_tail=True,
            )
            evidence["beforeRelease"] = max(r["seq"] for r in rows)
            if any(r["body"].get("opcodeName") == "KADEMLIA_CALLBACK_REQ" and r["body"].get("direction") == "send"
                   for r in rows if r["event"] == "packet"):
                raise ValueError("Unexpected callback before slot release")
    return evidence, row, find_waiter


def queued_native_offer(
    *, dtt, base, args, waiter, peer, bind, tcp, user_hash, enabled, crypt, mode,
    directory, process, diagnostic, file_hash, payload, finish, udp, output, retire_server,
):
    evidence, row, find_waiter = queue_until_detached(
        dtt=dtt, base=base, args=args, waiter=waiter, peer=peer, bind=bind, tcp=tcp, user_hash=user_hash,
        enabled=enabled, crypt=crypt, directory=directory, process=process, diagnostic=diagnostic,
        file_hash=file_hash, payload=payload, retire_server=retire_server,
    )

    def decision():
        lines = output.read_text(encoding="utf-8").splitlines()
        sent = [line for line in lines if "OP_DIRECTCALLBACKREQ" in line and peer.udp in line]
        retained = [line for line in lines if f"retaining LowID upload waiter {peer.tcp} without a usable callback route" in line]
        if len(sent) > 1 or sent and retained:
            raise ValueError("Conflicting queue dispositions")
        if sent:
            if mode == "refused" or "sent OP_DIRECTCALLBACKREQ to promote LowID waiter" not in sent[0]:
                raise ValueError("Unexpected callback from the queue")
            return "sent"
        if retained:
            if mode != "refused":
                raise ValueError("No callback route for the queued waiter")
            if find_waiter() != row:
                raise ValueError("The refusal lost the original native waiter")
            return "retained"
        return None

    evidence["disposition"] = rest.wait_for(
        decision, timeout_seconds=args.swarm_ready_timeout_seconds, interval_seconds=0.25,
        retry_exceptions=(), description="promotion decision for the original waiter",
    )
    captured = finish(udp)
    transfer = {}
    if mode != "refused":
        digest = slots.fixture_identity(VARIANT)[1]
        dtt.wait_for_completed_file(
            waiter.incoming / FILE_NAME, expected_size=len(payload), expected_sha256=digest,
            timeout_seconds=args.swarm_ready_timeout_seconds,
        )
        transfer = {"uploadBytes": len(payload), "sha256": digest}
    return evidence, captured, transfer


def callback_indexes_ready(base, args, reporters):
    state = rest.request_json(base, "GET", "/api/v1/kad", args.api_key)
    if state.get("connected") is True and state.get("contactCount", 0) >= len(reporters):
        return state
    return None


@dataclass(frozen=True)
class CallbackClient:
    peer: native_kad_interop.NativeKadPeer
    base: str
    server: socket.socket
    process: subprocess.Popen
    output: Path
    diagnostic: Path
    incoming: Path


def start_callback_client(
    owned, *, dtt, args, rust_repo, exe, bind, reporters, directory, enabled, queued, low_id=None,
    download_limit=None, ports=None, callback_timeout=None,
) -> CallbackClient:
    """Start the registered Rust peer on its own server and local Kad routes."""
    if len(reporters) != 10:
        raise ValueError("Need ten independent Kad reporters")
    profile = directory / "rust-direct-callback"
    incoming = profile / "incoming"
    incoming.mkdir(parents=True)
    diagnostic = directory / "diagnostics" / "rust"
    output = directory / "rust-direct-callback.out"
    server = _server(owned, bind)
    server_port = server.getsockname()[1]
    if ports is None:
        ports = dtt.choose_distinct_ports(bind)
    tcp, udp = ports["client1_tcp"], ports["client1_udp"]
    with socket.create_server(("127.0.0.1", 0)) as http:
        rest_port = http.getsockname()[1]
    rust_client.write_rust_profile(
        profile, rust_repo=rust_repo, rest_addr="127.0.0.1", rest_port=rest_port, api_key=args.api_key,
        server_endpoint=f"{bind}:{server_port}",
        server_entry=dtt.ed2k_protocol_cases.rust_server_entry(
            dtt.ed2k_protocol_cases.PROTOCOL_CASE_MAP["plain-server-plain-clients"], bind, server_port,
        ),
        replace_servers=True, local_only_discovery=True, local_kad_seed=kad_nodes.BootstrapContact(reporters[0].bind_ip, reporters[0].udp_port, reporters[0].tcp_port),
        settings={
            "network.ed2kEnabled": True, "network.kadEnabled": True, "network.p2p.bindIp": bind,
            "network.p2p.tcpPort": tcp, "network.p2p.udpPort": udp,
            "security.obfuscationEnabled": enabled, "storage.incomingDirectory": str(incoming),
            "network.servers.acceptServerListUpdates": False,
            **({"network.connections.connectTimeoutSeconds": callback_timeout,
                "network.connections.callbackTimeoutSeconds": callback_timeout} if callback_timeout else {}),
            **({"transfers.downloadLimitBytesPerSecond": download_limit} if download_limit else {}),
            **({"transfers.upload.baseSlots": 1, "transfers.upload.elasticPercent": 0} if queued else {}),
        },
    )
    env = dtt.rust_diagnostics_child_env(diagnostic)
    env["RUST_LOG"] = "info,emulebb_core=debug,emulebb_ed2k::ed2k_tcp::upload_promote=debug"
    process = rust_client.start_rust_client_executable(exe, profile, output, env=env)
    owned.callback(rust_client.stop_process_tree, process)
    base = f"http://127.0.0.1:{rest_port}"
    dtt.rest_smoke.wait_for_rest_ready(base, args.api_key, args.rest_ready_timeout_seconds)
    rest.request_json(base, "POST", "/api/v1/servers/operations/connect", args.api_key, {})
    stream, _ = accept_plain_server_login(owned, server, expect_probe=enabled)
    marker, opcode, data = receive_frame(stream)
    if (marker, opcode) != (wire.PROTO_EDONKEY, wire.OP_LOGINREQUEST):
        raise ValueError("Expected a local Rust login")
    login = wire.decode_login_request(data)
    if login["tcp_port"] != tcp:
        raise ValueError("Rust advertised a different TCP port")
    assignment = direct_callback_probe.high_id_for_ipv4(bind) if low_id is None else low_id
    stream.sendall(wire.encode_frame(wire.OP_IDCHANGE, struct.pack("<II", assignment, 0)))
    rest.wait_for_ed2k_connected(base, args.api_key, 15)
    rest.request_json(base, "POST", "/api/v1/kad/operations/start", args.api_key, {})
    rest.request_json(
        base, "POST", "/api/v1/kad/operations/import-nodes-url", args.api_key, {"url": reporters[0].nodes_url},
    )

    rest.wait_for(lambda: callback_indexes_ready(base, args, reporters), timeout_seconds=args.kad_running_timeout_seconds, interval_seconds=1, description="local indexes")
    rest.wait_for(
        lambda: any(i.evidence().get("keyedRequests", 0) for i in reporters) or None,
        timeout_seconds=args.kad_running_timeout_seconds, interval_seconds=0.25, description="addressable Kad indexes",
    )
    if "isolated diagnostics disabled optional public STUN probes" not in output.read_text(encoding="utf-8"):
        raise RuntimeError("Missing isolated public address fixture")
    local = native_kad_interop.NativeKadPeer(bind, tcp, udp, b"", bytes.fromhex(login["user_hash"]))
    return CallbackClient(local, base, stream, process, output, diagnostic, incoming)



def observe_callback(
    *, dtt, paths, args, seed_dir: Path, rust_repo: Path, runner_revision: str, case: str, role: str,
) -> dict:
    """Verify one UDP decision and any return transfer for the requested initiator."""
    if role not in {"discovery", "queued"} or role == "queued" and case not in QUEUED_CASES:
        raise ValueError("Unknown direct callback role or unsupported stock queue policy")
    enabled, crypt, has_address, mode = CASES[case]
    runtime = rust_client.verified_runtime_stage(rust_repo, dtt.get_workspace_output_root(), diagnostics=True)
    exe = Path(runtime["executable"])
    directory = paths.source_artifacts_dir
    shared = directory / "native-callback-share"
    shared.mkdir()
    file_hash, digest = slots.fixture_identity(VARIANT)
    payload = bytes([VARIANT]) + slots.PAYLOAD[1:]
    if role == "discovery":
        (shared / FILE_NAME).write_bytes(payload)
    native = {}
    with ExitStack() as owned:
        # Rust requires ten live routing contacts before reporting Kad connected.
        lab = native_kad_network.acquire(
            owned, dtt.AMULE_BROWSE_HIGH_ID_NETWORK, callback_waiter=role == "queued",
        )
        bind = lab.daemon
        waiter = native_kad_interop.NativeWaiter(lab.helpers[2:]) if role == "queued" else None
        peer = native_kad_interop.start_native_helper(
            owned, dtt=dtt, paths=paths, args=args, identity="stock_emule", seed_dir=seed_dir,
            hosts=lab.reader_hosts, report=native, callback_share=shared, crypt_options=crypt, waiter=waiter,
        )

        reporters = []

        def contacts():
            return [kad_nodes.BootstrapContact(p.bind_ip, p.udp_port, p.tcp_port) for p in reporters]

        for ip in lab.reporters:
            index = SourceIndex(
                ip, {bind}, nodes_contacts=contacts, nodes_ids=lambda: [p.node_id for p in reporters],
            )
            owned.callback(index.close)
            if waiter is None:
                index.prepare(peer, bytes.fromhex(file_hash), len(payload), crypt)
            reporters.append(index)
        for index in reporters:
            index.start()
        client = start_callback_client(
            owned, dtt=dtt, args=args, rust_repo=rust_repo, exe=exe, bind=bind, reporters=reporters,
            directory=directory, enabled=enabled, queued=waiter is not None,
        )
        base, process, output = client.base, client.process, client.output
        tcp, udp = client.peer.tcp_port, client.peer.udp_port

        def retire_server():
            rest.request_json(base, "POST", "/api/v1/servers/operations/disconnect", args.api_key, {})
            status = rest.request_json(base, "GET", "/api/v1/status", args.api_key)
            if status["stats"]["ed2kConnected"] is not False or not callback_indexes_ready(base, args, reporters):
                raise RuntimeError("Server-only retirement did not retain active Kad")
            return address_evidence(base, args.api_key, None)

        if not has_address and waiter is None:
            address = retire_server()
        else:
            address = address_evidence(base, args.api_key, bind)
        finish = start_capture(owned, directory, bind, peer.bind_ip, lab.helpers[1], peer.udp_port)
        if waiter is None:
            sent_results, captured, transfer = discovery_offer(
                dtt=dtt, args=args, base=base, stream=client.server, peer=peer, has_address=has_address, mode=mode,
                reporters=reporters, output=output, finish=finish, udp=udp, payload=payload, file_hash=file_hash,
                incoming=client.incoming, digest=digest,
            )
            route = {"typeSixResults": sent_results}
        else:
            evidence, captured, transfer = queued_native_offer(
                dtt=dtt, base=base, args=args, waiter=waiter, peer=peer, bind=bind, tcp=tcp,
                user_hash=client.peer.user_hash, enabled=enabled, crypt=crypt, mode=mode,
                directory=directory, process=process, diagnostic=client.diagnostic, file_hash=file_hash, payload=payload,
                finish=finish, udp=udp, output=output, retire_server=None if has_address else retire_server,
            )
            route = {"queued": evidence}
            address = address_evidence(base, args.api_key, bind if has_address else None)
        rest.request_json(base, "POST", "/api/v1/app/shutdown", args.api_key, {"confirmShutdown": True})
        if process.wait(timeout=60) != 0:
            raise RuntimeError("Unclean callback process shutdown")
        records = _events(client.diagnostic, process.pid)
        proof = originated_udp(
            records, captured=captured, endpoint=peer.udp, mode=mode,
            expected=direct_callback_probe.encode_direct_callback_request(
                tcp_port=tcp, user_hash=client.peer.user_hash, connect_options=3 if enabled else 0,
            ),
        )
        proof.update(
            captureSha256=dtt.file_sha256(directory / "callback.pcapng"), startAndEndObserved=True,
            callbackDisposition=(
                evidence["disposition"] if waiter else
                "reservations_released" if mode == "refused" else "cooldown_committed"
            ),
        )
        if mode != "refused":
            if waiter and evidence["rankSequence"] >= proof["packet"]:
                raise ValueError("The direct callback preceded the waiting entitlement")
            # A plaintext UDP fallback can still lead to obfuscated TCP.
            # Check only the hard constraints from each end of this connection.
            expected_tcp = False if not enabled or not crypt else None
            if crypt == 7:
                expected_tcp = True
            transfer.update(connected_back(
                records, peer=peer, after=proof["packet"], file_hash=bytes.fromhex(file_hash), upload=bool(waiter),
                expected_obfuscation=expected_tcp,
            ))
        return {
            "case": case, "role": role, "native": native, "rust": runtime["source"]["revision"],
            "rustExecutableSha256": dtt.file_sha256(exe), "runnerRevision": runner_revision,
            **route, "serverRetained": has_address, "localEnabled": enabled,
            "serverAddress": address, "stunAddress": None,
            "nativeOptions": crypt, "udp": proof, "transfer": transfer, "fileHash": file_hash,
        }
