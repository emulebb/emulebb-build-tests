"""Real file reasks through an enrolled Buddy with an isolated, scripted LowID publisher."""

from __future__ import annotations

import select
import socket
import struct
import time
from contextlib import ExitStack
from pathlib import Path

from . import (
    buddy_callback_probe as wire, converged_live_wire, ed2k_wire, inbound_kad_publish,
    native_direct_callback as queue, native_kad_crypt, native_kad_network as network,
    native_kad_rendezvous as rendezvous, native_kad_rotation as rotation,
    native_kad_serving as serving, native_kad_tcp_check, native_slot_recycle as slots,
    relayed_reask_diagnostic_evidence,
    relayed_reask_probe as probe, rust_local_ed2k as rest,
)
from .buddy_callback_probe import _kad_uint128_wire_bytes as wire_id
from .local_kad_peer import LocalKadPeer
from .native_kad_interop import NativeKadPeer
from .scripted_actions import _md4_digest

RANK = 37
UDP_VERSION = 4
ACK = probe.encode_reask_ack(queue_rank=RANK, requester_udp_version=UDP_VERSION)


def register_source(owned, dtt, lab, relay, digest):
    """Offer and hold a real association. Publish via that source's own UDP endpoint."""
    peer = serving.Peer.create(dtt, lab.reader_hosts[4], 3)
    if peer.buddy == wire_id(peer.buddy, "buddy"):
        raise ValueError("Buddy ID must distinguish Kad from eD2K word order")
    udp = serving.udp(owned, peer.address)
    link = peer.attach(owned, relay, datagram=udp)
    source = NativeKadPeer(
        peer.address, peer.tcp, udp.getsockname()[1], bytes(255 ^ b for b in peer.buddy), peer.owner,
    )
    offer = rendezvous.source_entry(source, relay, digest, len(rendezvous.PAYLOAD), stock_layout=True, crypt=0)
    index = LocalKadPeer(network.acquire_private_peers(owned, 1)[0], {peer.address})
    owned.callback(index.close)
    index.start()
    serving.send(udp, index, b"\xe4\x44" + offer.target + offer.record)
    address = (index.bind_ip, index.udp_port)
    if inbound_kad_publish._await_ack(udp, address, offer.target, time.monotonic() + 10) is None:
        raise ValueError("Missing Kad source publication acknowledgement")
    entry = rotation.publication(index, offer.target, (offer.buddy_ip, offer.buddy_port))
    if (entry is None or entry.buddy_id != peer.buddy.hex() or entry.size != offer.size
            or entry.record[:16] != offer.record[:16]):
        raise ValueError("Stored source does not match the enrolled publisher and Buddy")
    return source, link, udp, entry


def callback(reader, buddy, digest):
    """Stock's independent 0x52 request and corresponding OP_CALLBACK on the held link."""
    request = wire.encode_callback_request(buddy_id=buddy, file_hash=digest, requester_tcp_port=reader.tcp_port)
    return request, request[2:34] + socket.inet_aton(reader.bind_ip)[::-1] + request[34:]


def expected_request(reader, buddy, digest, held_payload):
    """The intermediary replaces the first 16 bytes with the observed requester endpoint."""
    endpoint = socket.inet_aton(reader.bind_ip) + struct.pack("<H", reader.udp_port)
    if not any(digest) or not held_payload.startswith(endpoint + digest):
        raise ValueError("Wrong requester or file in OP_REASKCALLBACKTCP")
    packet = b"\xc5\x94" + wire_id(buddy, "reask") + held_payload[6:]
    probe.decode_reask_callback_udp(packet, source_udp_version=UDP_VERSION)
    return packet


def receive(owned, link, source, udp, reader, buddy, digest):
    """The callback and reask run on independent clocks. Acknowledge only an exact file reask."""
    _, expected = callback(reader, buddy, digest)
    held = {}
    deadline = None
    for _ in range(4):
        if deadline is not None:
            link.settimeout(remaining(deadline))
        frame = wire._recv_frame(link)
        if frame.marker != wire.OP_EMULEPROT:
            raise ValueError("Unexpected held Buddy protocol")
        if frame.opcode in (ed2k_wire.OP_EMULEINFO, ed2k_wire.OP_EMULEINFOANSWER):
            continue
        if frame.opcode in held:
            raise ValueError("Duplicate Buddy relay")
        if frame.opcode == serving.REASK_TCP:
            expected_request(reader, buddy, digest, frame.payload)
        elif frame.opcode != wire.OP_CALLBACK or frame.payload != expected:
            raise ValueError("Wrong Kad callback on the held Buddy association")
        # A callback can precede the next UDP tick by 30 s. Bound each
        # leg from its own arrival inside the 45 s ticket and 30 s ACK window.
        limit = time.monotonic() + (20 if frame.opcode == serving.REASK_TCP else 40)
        deadline = limit if deadline is None else min(deadline, limit)
        held[frame.opcode] = frame.payload
        if len(held) == 2:
            # WHY: a metadata-only job cannot apply rank. Keep the admitted
            # callback alive until the requester records the UDP application.
            stream = owned.enter_context(socket.create_connection(
                (reader.bind_ip, reader.tcp_port), timeout=remaining(deadline),
                source_address=(source.bind_ip, 0),
            ))
            queue_request(stream, source, reader, digest, deadline=deadline)
            remaining(deadline)
            serving.send(udp, reader, ACK)
            return held[serving.REASK_TCP]
    raise ValueError("Missing callback or reask on the enrolled TCP link")


def evidence(rows, *, source, reader, relay, digest, entry, indexes, held_payload):
    """Require the accepted index response before registration, both sends, and an applied ACK."""
    buddy = bytes.fromhex(entry.buddy_id)
    prefix = wire_id(buddy, "reask")
    if prefix == buddy or entry.target != wire_id(digest, "file"):
        raise ValueError("Invalid Buddy or file in Kad source publication")
    request = expected_request(reader, buddy, digest, held_payload)
    proof = relayed_reask_diagnostic_evidence.reask_events(
        rows, file_hash=digest.hex(), source_tcp_endpoint=source.tcp, source_udp_endpoint=source.udp,
        source_user_hash=source.user_hash.hex(), source_udp_version=UDP_VERSION, buddy_endpoint=relay.udp,
        buddy_id=prefix.hex(), request_raw_hex=request.hex(), response_raw_hex=ACK.hex(), queue_rank=RANK,
        require_rank_application=True,
    )
    attempt = proof["sendAttemptId"]
    if not proof["ok"] or type(attempt) is not int or attempt <= 0:
        raise ValueError(f"Missing ordered reask and applied rank: {proof}")
    # A live transfer can record rank even if the scheduler discarded
    # the waiter. Check the same correlated event for both owners.
    replies = [row["body"] for row in rows if row["seq"] == proof["sequences"]["applied"]]
    if len(replies) != 1:
        raise ValueError("Ambiguous scheduler event for the queue reply")
    state = replies[0]
    if (state.get("buddyRankAfter") != RANK or state.get("sourceRetainedAfter") is not True
            or state.get("nextReaskScheduled") is not True
            or type(state.get("udpTotalAfter")) is not int or state["udpTotalAfter"] != 1
            or type(state.get("udpFailedAfter")) is not int or state["udpFailedAfter"] != 0):
        raise ValueError("Missing retained Buddy waiter or renewed UDP clock")
    proof["waiter"] = {key: state[key] for key in (
        "buddyRankAfter", "sourceRetainedAfter", "nextReaskScheduled", "udpTotalAfter", "udpFailedAfter",
    )}
    expected = {
        f"{idx.bind_ip}:{idx.udp_port}": b"\xe4\x3b" + idx.node_id + entry.target + b"\x01\x00" + entry.record
        for idx in indexes if idx.returned.is_set()
    }
    search, sends = [], []
    for row in rows:
        if row["family"] != "kad_udp" or row["event"] != "packet":
            continue
        peer, body = row["keys"].get("peer"), row["body"]
        packet = bytes.fromhex(body.get("decodedHex", ""))
        if (body.get("direction") == "recv" and body.get("outcome") == "accepted"
                and expected.get(peer) == packet):
            search.append(row["seq"])
        if body.get("direction") == "send" and packet.startswith(b"\xe4\x52"):
            sends.append((row["seq"], peer, packet, body.get("outcome")))
    if not search or min(search) >= proof["sequences"]["registration"]:
        raise ValueError("Missing exact solicited Kad source before registration")
    if (len(sends) != 1 or sends[0][0] <= min(search)
            or sends[0][1:] != (relay.udp, callback(reader, buddy, digest)[0], "send_succeeded")):
        raise ValueError("Wrong or missing independent Kad callback")
    return {**proof, "searchResult": min(search), "kadCallback": sends[0][0],
            "kadBuddyId": buddy.hex(), "sourceRecordSha256": entry.digest(), "heldReaskHex": held_payload.hex()}


def finished_rows(base, key, process, directory):
    """Drain the diagnostic writer before correlating packet and scheduler records."""
    rest.request_json(base, "POST", "/api/v1/app/shutdown", key, {"confirmShutdown": True})
    if process.wait(timeout=60) != 0:
        raise RuntimeError("Rust did not shut down cleanly")
    return queue._events(directory, process.pid)


def observe(*, dtt, paths, args, runtime, runner, rust_repo, stock_seed):
    """Rust requests a real file through a reachable stock or current official aMule relay."""
    exe = Path(runtime["executable"])
    root = paths.source_artifacts_dir
    digest = _md4_digest(rendezvous.PAYLOAD)
    report = {"sourceRevision": runtime["source"]["revision"], "runnerRevision": runner,
              "executableSha256": dtt.file_sha256(exe), "requester": "rust", "provider": "scripted-lowid",
              "relay": {"client": "stock_emule" if stock_seed is not None else "amule"}}
    with ExitStack() as owned:
        lab = network.acquire(owned, dtt.AMULE_BROWSE_HIGH_ID_NETWORK, rendezvous=True)
        relay = native_kad_tcp_check.start_reachable(
            owned, dtt=dtt, paths=paths, args=args, lab=lab, stock_seed=stock_seed, report=report["relay"],
        )
        source, link, udp, entry = register_source(owned, dtt, lab, relay, digest)
        reader, indexes = native_kad_crypt._reader(
            owned, dtt=dtt, args=args, rust_repo=rust_repo, exe=exe, root=root, address=lab.reader_hosts[3],
            entry=entry, enabled=False,
        )
        if len({reader.peer.user_hash, source.user_hash, relay.user_hash}) != 3:
            raise ValueError("Publisher, requester and relay must be independent")
        queue.start_kad_download(
            dtt=dtt, args=args, base=reader.base, stream=reader.server, has_address=True,
            file_name=rendezvous.FILE_NAME, size=entry.size, file_hash=digest.hex(),
        )
        link.settimeout(args.swarm_ready_timeout_seconds)
        payload = receive(owned, link, source, udp, reader.peer, bytes.fromhex(entry.buddy_id), digest)

        def applied():
            records = converged_live_wire.load_current_diag_records(
                reader.diagnostic, side="rust", process_id=reader.process.pid, allow_incomplete_active_tail=True,
            )
            return any(row["event"] == "udp_reask_reply_applied" for row in records) or None

        rest.wait_for(applied, timeout_seconds=20, interval_seconds=0.5, description="applied UDP queue reply")
        rows = finished_rows(reader.base, args.api_key, reader.process, reader.diagnostic)
        report["proof"] = evidence(
            rows, source=source, reader=reader.peer, relay=relay, digest=digest, entry=entry,
            indexes=indexes, held_payload=payload,
        )
    return report


# Stock's natural DS_ONQUEUE clock fires just under two minutes before FILEREASKTIME (29 min).
# The peer advertises UDP v4, but no extended requests, multipacket or source exchange.
NICK = "isolated-lowid-source"
INITIAL_RANK = 7


def source_hello(source):
    """Announce the same LowID identity and UDP endpoint as in the stored source record."""
    tags = ((0xF9, source.udp_port | (source.udp_port << 16)), (0xFA, UDP_VERSION << 24))
    header = ed2k_wire.peer_hello_payload(source.user_hash, 1, source.tcp_port, tags)
    # CT_NAME uses the same length-prefixed text tag as Kad. Retain the empty server endpoint.
    name = inbound_kad_publish._kad_text(0x01, NICK.encode("ascii"))
    payload = header[:23] + struct.pack("<I", len(tags) + 1) + name + header[27:]
    return ed2k_wire.encode_frame(ed2k_wire.OP_HELLO, payload)


def remaining(deadline):
    """Fail closed if the next relay or callback operation would start too late."""
    seconds = deadline - time.monotonic()
    if seconds <= 0:
        raise TimeoutError("Buddy callback exceeded the reask reply window")
    return seconds


def queue_request(stream, source, reader, digest, *, deadline=None):
    """For this one-part file the filename answer alone proves availability."""
    def request(opcode):
        if deadline is not None:
            stream.settimeout(remaining(deadline))
        return serving.frame(stream, opcode, ed2k_wire.PROTO_EDONKEY)

    stream.sendall(source_hello(source))
    hello = wire.decode_hello_answer(request(wire.OP_HELLOANSWER))
    if (hello["userHash"] != reader.user_hash.hex().upper() or hello["tcpPort"] != reader.tcp_port
            or hello["clientId"] != int.from_bytes(socket.inet_aton(reader.bind_ip), "little")):
        raise ValueError("Callback reached a different requester")
    name = rendezvous.FILE_NAME.encode("ascii")
    if request(slots.OP_REQUESTFILENAME).payload != digest:
        raise ValueError("Peer requested a different file")
    stream.sendall(ed2k_wire.encode_frame(slots.OP_REQFILENAMEANSWER, digest + struct.pack("<H", len(name)) + name))
    if request(slots.OP_STARTUPLOADREQ).payload != digest:
        raise ValueError("Peer queued a different file")


def queue_stock(source, reader, digest):
    """Answer the sole one-part request, set a known TCP rank, then disconnect while queued."""
    with socket.create_connection((reader.bind_ip, reader.tcp_port), timeout=15,
                                  source_address=(source.bind_ip, 0)) as stream:
        queue_request(stream, source, reader, digest)
        stream.sendall(ed2k_wire.encode_frame(slots.OP_QUEUERANK, struct.pack("<I", INITIAL_RANK)))
        stream.shutdown(socket.SHUT_WR)


def stock_rank(dtt, app, rank):
    """Read just this stock process's only file and named source (DownloadListCtrl.cpp column 7)."""
    import win32con
    import win32gui

    main, pid = dtt.stock_process_main_window(app)
    ui = dtt.load_script_module("stock_reask_search_ui", "search-ui-live.py")
    win32gui.SendMessage(main.handle, win32con.WM_COMMAND, 10211, 0)  # MP_HM_TRANSFER
    control = ui.find_control(main.handle, 2048, "SysListView32")
    handle = ui.open_process(pid)
    try:
        def exact():
            count = ui.get_list_count(control)
            if count not in (1, 2) or ui.get_list_item_text(handle, control, 0, 0) != rendezvous.FILE_NAME:
                return None
            if count == 1:
                ui.select_list_row(handle, control, 0)
                win32gui.SendMessage(control, win32con.WM_KEYDOWN, win32con.VK_ADD, 0)
                return None
            if (ui.get_list_item_text(handle, control, 1, 0) == NICK
                    and ui.get_list_item_text(handle, control, 1, 7) == f"QR: {rank}"):
                return rank
            return None

        return dtt.live_common.wait_for(exact, 20, 0.5, f"stock source queue rank {rank}")
    finally:
        ui.close_process(handle)


def relay_events(rows, *, source, reader, relay, held, entry, digest, payload, negative):
    """Join registration, the exact classic Kad request, the unrelated drop and both TCP writes."""
    buddy = bytes.fromhex(entry.buddy_id)
    prefix = wire_id(buddy, "reask")
    if (prefix == buddy or negative[1][2:18] in (prefix, buddy) or negative[1][18:34] != digest
            or entry.target != wire_id(digest, "file")):
        raise ValueError("The control must use an unrelated Buddy ID for the same file")
    classic, forwarded = callback(reader, buddy, digest)
    request = expected_request(reader, buddy, digest, payload)
    events = {}
    for row in rows:
        if row["event"] != "packet":
            continue
        body, peer, family = row["body"], row["keys"].get("peer"), row["family"]
        op = body.get("opcodeName")
        if family == "kad_udp" and peer == reader.udp and op == "KADEMLIA_CALLBACK_REQ":
            key = "kadRequest"
            valid = (body["direction"] == "recv" and body["outcome"] == "accepted"
                     and bytes.fromhex(body["decodedHex"]) == classic)
        elif family == "ed2k_client_udp" and op == "OP_REASKCALLBACKUDP":
            wrong = peer == negative[0]
            key = "unrelated" if wrong else "reask"
            valid = (body["direction"] == "recv" and body["obfuscated"] is False
                     and body["outcome"] == ("dropped" if wrong else "accepted")
                     and body["note"] == ("buddy_not_registered" if wrong else "buddy_relayed")
                     and bytes.fromhex(body["rawHex"]) == (negative[1] if wrong else request)
                     and (wrong or peer == reader.udp))
        elif family == "ed2k_tcp" and peer == held and op in {"OP_HELLO", "OP_CALLBACK", "OP_REASKCALLBACKTCP"}:
            raw = bytes.fromhex(body["payloadHex"])
            if op == "OP_HELLO":
                key = "hello"
                valid = (body["direction"] == "recv" and body["outcome"] == "accepted"
                         and raw[:17] == b"\x10" + source.user_hash and raw[21:23] == struct.pack("<H", source.tcp_port))
            else:
                key = "callback" if op == "OP_CALLBACK" else "relayed"
                valid = (body["direction"] == "send" and body["outcome"] == "send_succeeded"
                         and raw == (forwarded if key == "callback" else payload))
        else:
            continue
        if not valid or key in events:
            raise ValueError(f"Incorrect or duplicate Rust Buddy event: {key}")
        events[key] = row["seq"]
    order = ("hello", "kadRequest", "callback", "unrelated", "reask", "relayed")
    if set(events) != set(order) or [events[k] for k in order] != sorted(set(events.values())):
        raise ValueError(f"Incomplete or reordered Rust Buddy observations: {events}")
    offer = rendezvous.attachment_proof(rows, target=source, relay=relay, before=events["hello"], stock=True)
    return {"association": offer, "events": events, "kadBuddyId": buddy.hex(), "requestRawHex": request.hex(),
            "heldReaskHex": payload.hex(), "sourceRecordSha256": entry.digest(), "responseRawHex": ACK.hex()}


def stock_requester(*, dtt, paths, args, lab, relay, base, process, stock_seed):
    """Stock requests through Rust on its natural clock. Only the registered file source is scripted."""
    report = {"requester": {}, "relay": "rust", "provider": "scripted-lowid"}
    digest = _md4_digest(rendezvous.PAYLOAD)
    with ExitStack() as owned:
        source, link, udp, entry = register_source(owned, dtt, lab, relay, digest)
        host, *addresses = lab.reader_hosts[:4]
        indexes = []
        for address in addresses:
            index = rotation.ReaderIndex(address, host, entry)
            owned.callback(index.close)
            indexes.append(index)
            index.start()
        apps = []
        ports, user_hash, _, _ = rotation.start_reader(
            owned, dtt=dtt, paths=paths, args=args, reader=host, indexes=indexes,
            file_name=rendezvous.FILE_NAME, file_size=entry.size, target_hash=digest.hex(),
            report=report["requester"], stock_seed=stock_seed, on_stock_link=apps.append,
        )
        (app,) = apps
        reader = NativeKadPeer(host, ports["client2_tcp"], ports["client2_udp"], b"", user_hash)
        if len({source.user_hash, reader.user_hash, relay.user_hash}) != 3:
            raise ValueError("Publisher, requester and relay must be independent")
        link.settimeout(args.swarm_ready_timeout_seconds)
        buddy = bytes.fromhex(entry.buddy_id)
        if (serving.frame(link, wire.OP_CALLBACK).payload != callback(reader, buddy, digest)[1]
                or not any(idx.returned.is_set() for idx in indexes)):
            raise ValueError("Stock did not recover the published file and request its exact Kad callback")
        queue_stock(source, reader, digest)
        report["tcpQueueRank"] = stock_rank(dtt, app, INITIAL_RANK)
        other = serving.udp(owned, lab.reader_hosts[5])
        unrelated = b"\xc5\x94" + serving.identity("unrelated", 1) + digest + b"\x01\x00\x00\x00\x00"
        serving.send(other, relay, unrelated)
        # Stay within the 25 min receive deadline and respect the relay's 13 min pong cooldown.
        if select.select([link], [], [], 14 * 60)[0]:
            raise ValueError("Closed Buddy link or unsolicited relay during the unrelated ID control")
        link.settimeout(10)
        serving.keepalive([link], expect_pong=True)
        link.settimeout(17 * 60)
        payload = serving.frame(link, serving.REASK_TCP).payload
        expected_request(reader, buddy, digest, payload)
        serving.send(udp, reader, ACK)
        report["udpQueueRank"] = stock_rank(dtt, app, RANK)
        held = "{}:{}".format(*link.getsockname())
        rows = finished_rows(base, args.api_key, process, paths.source_artifacts_dir / "diagnostics" / "rust")
        report["proof"] = relay_events(
            rows, source=source, reader=reader, relay=relay, held=held,
            entry=entry, digest=digest, payload=payload, negative=("{}:{}".format(*other.getsockname()), unrelated),
        )
    return report
