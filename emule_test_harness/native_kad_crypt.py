"""First-contact obfuscation through unmodified stock and current aMule Buddies."""

from __future__ import annotations

import hashlib
import socket
import struct
import time
from contextlib import ExitStack
from dataclasses import replace
from pathlib import Path

from . import (
    buddy_callback_probe as wire, diag_event_runs, diagnostic_logs, kad_nodes,
    native_direct_callback as queue, native_kad_interop as native,
    native_kad_network as network, native_kad_rendezvous as relay_case, native_kad_rotation,
    native_kad_serving as serving, native_kad_tcp_check, rust_local_ed2k as rest, rust_metadata, secident_audit,
)
from .buddy_callback_probe import _kad_uint128_wire_bytes as wire_id
from .scripted_actions import _md4_digest
from .transfer_diagnostic_evidence import COMPRESSED_PAYLOAD_OPCODES, UNCOMPRESSED_PAYLOAD_OPCODES

# Use the normal preparation floor only on the blocked collision. It expires
# before the independent UDP reask and the 45-second callback cooldown.
BLOCKED_SECONDS = 10


def callback_fields(reader, target, digest):
    """Current source tags use FINDBUDDY order. Only the client UDP reask changes the ID layout."""
    search_id = bytes(255 ^ octet for octet in target.node_id)
    port = struct.pack("<H", reader.tcp_port)
    control = (bytes(16) + b"\xad" + reader.user_hash + b"\x03" + digest + bytes(4) + port)
    reask = b"\xc5\x94" + wire_id(search_id, "reask") + control
    request = wire.encode_callback_request(buddy_id=search_id, file_hash=digest, requester_tcp_port=reader.tcp_port)
    return reask, request + bytes(4) + b"\x03" + reader.user_hash


def expected_held(reader, target, digest, stock):
    """Stock drops the optional 0x52 suffix. Both clients must preserve 0xAD verbatim."""
    reask, request = callback_fields(reader, target, digest)
    address = socket.inet_aton(reader.bind_ip)
    return {
        serving.REASK_TCP: address + struct.pack("<H", reader.udp_port) + reask[18:],
        wire.OP_CALLBACK: request[2:34] + address[::-1] + request[34:36] + (b"" if stock else request[40:]),
    }


def evidence(rows, captured, *, relay, reader, target, digest, held):
    """Match the two LAN datagrams to successful sends and the sole permitted return."""
    def sent(name):
        return [r for r in rows if r["event"] == "packet" and r["body"].get("opcodeName") == name
                and r["body"].get("direction") == "send"]

    for forbidden in ("OP_CALLBACKREQUEST", "OP_GLOBCALLBACKREQ", "OP_DIRECTCALLBACKREQ"):
        if sent(forbidden):
            raise ValueError(f"Unexpected alternate route: {forbidden}")
    if len(sent("KADEMLIA_CALLBACK_REQ")) != 1 or len(sent("OP_REASKCALLBACKUDP")) != 1:
        raise ValueError("Expected exactly one callback and one companion")
    reask, request = callback_fields(reader, target, digest)
    if captured != [reask, request]:
        raise ValueError("Wrong or repeated captured Buddy datagrams")
    companion = queue.originated_udp(
        rows, captured=captured[:1], endpoint=relay.udp, expected=reask, mode="plaintext", buddy=True,
    )
    event = sent("KADEMLIA_CALLBACK_REQ")[0]
    if (event["keys"].get("peer") != relay.udp or event["body"].get("outcome") != "send_succeeded"
            or bytes.fromhex(event["body"]["decodedHex"]) != request or event["seq"] <= companion["sent"]):
        raise ValueError("Wrong Kad request route, identity or send order")
    result = {"companion": companion, "request": event["seq"], "frameBytes": [len(reask), len(request)]}
    greetings = [
        r for r in rows if r["event"] == "packet" and r["body"].get("opcodeName") == "OP_HELLO"
        and r["keys"].get("peer", "").startswith(target.bind_ip + ":")
    ]
    if held:
        if greetings or sent("OP_REQUESTPARTS"):
            raise ValueError("Unexpected transfer from the held-socket control")
        return result
    returned = queue.connected_back(
        rows, peer=target, after=event["seq"], file_hash=digest, expected_obfuscation=True,
    )
    if [r["seq"] for r in greetings] != [returned["incomingHello"]]:
        raise ValueError("Expected a single first return from the native target")
    # CamuleApp::GetID returns one for a Kad-only firewalled client.
    posture = queue.check_waiter_hello(
        bytes.fromhex(greetings[0]["body"]["payloadHex"]), target, 7, buddy=relay, expected_id=1,
    )
    return {**result, **returned, "hello": posture}


def collision_evidence(rows, *, proof, reader, relay, target, digest, job_id, source_type, indexes, held):
    """Join the accepted collision record to the Buddy dispatch and the authenticated return."""
    if (reader.bind_ip == target.bind_ip or len({reader.user_hash, relay.user_hash, target.user_hash}) != 3
            or len(target.user_hash) != 16 or rust_metadata._user_hash_is_bad(target.user_hash)):
        raise ValueError("The reported endpoint must belong to a distinct, identified source")
    offered = replace(target, bind_ip=reader.bind_ip, tcp_port=reader.tcp_port)
    entry = relay_case.source_entry(
        offered, relay, digest, len(relay_case.PAYLOAD), stock_layout=True, crypt=7, source_type=source_type,
    )
    replies = {
        f"{idx.bind_ip}:{idx.udp_port}": b"\xe4\x3b" + idx.node_id + entry.target + b"\x01\x00" + entry.record
        for idx in indexes if idx.returned.is_set()
    }
    firewall_helpers = {f"{idx.bind_ip}:{idx.tcp_port}" for idx in indexes}
    accepted = []
    callbacks = []
    payload = []
    blocks = []
    for row in rows:
        peer, body = row["keys"].get("peer"), row["body"]
        if row["family"] == "kad_udp" and row["event"] == "packet":
            if (peer in replies and body.get("direction") == "recv" and body.get("outcome") == "accepted"
                    and replies[peer] == bytes.fromhex(body.get("decodedHex", ""))):
                accepted.append(row["seq"])
        elif row["family"] == "kad_event" and row["event"] == "callback":
            if (peer != relay.udp or body.get("source") != reader.tcp or body.get("outcome") != "sent"
                    or body.get("fileHash", "").lower() != digest.hex()):
                raise ValueError("Callback did not use the colliding source and its Buddy")
            callbacks.append(row["seq"])
        elif row["family"] == "sched" and row["event"] == "download_payload_accepted":
            blocks.append(row)
        elif row["family"] == "ed2k_tcp":
            # The local Kad indexes also answer independent UDP firewall checks
            # over TCP. Only those exact endpoints may see the helper HELLO.
            if (peer in firewall_helpers and body.get("flow") == "udp_firewall_check"
                    and body.get("opcodeName") == "OP_HELLO" and body.get("direction") == "send"):
                continue
            if peer == reader.tcp or (body.get("opcodeName") == "OP_HELLO" and body.get("direction") == "send"):
                raise ValueError("Unexpected direct TCP connection from the callback reader")
            if row["event"] == "packet" and body.get("opcodeName") in (
                UNCOMPRESSED_PAYLOAD_OPCODES | COMPRESSED_PAYLOAD_OPCODES
            ):
                payload.append(row)
            if held and body.get("opcodeName") in ("OP_HELLO", "OP_REQUESTPARTS", "OP_REQUESTPARTS_I64"):
                raise ValueError("Unexpected connection on the blocked callback")
    if (not accepted or min(accepted) >= proof["companion"]["packet"]
            or len(callbacks) != 1 or callbacks[0] <= proof["request"]):
        raise ValueError("Missing ordered Kad collision result and callback settlement")
    result = {"sourceType": source_type, "searchResult": min(accepted), "callbackSent": callbacks[0]}
    if held:
        if payload or blocks:
            raise ValueError("Unexpected payload on the blocked callback")
        return result

    identity = secident_audit.verified_native_transfer(
        rows, peer_hash=target.user_hash, peer_port=target.tcp_port, file_hash=digest.hex(),
        upload=False, expected_ip=target.bind_ip, callback=True,
    )
    if (identity["hello"] != proof["incomingHello"] or identity["helloAnswer"] != proof["helloResponse"]
            or identity["partRequest"] != proof["requestedParts"] or not payload):
        raise ValueError("Missing authenticated callback and payload on the selected session")
    remote = next(row["keys"]["peer"] for row in rows if row["seq"] == identity["hello"])
    for row in payload:
        body = row["body"]
        if (row["seq"] <= identity["partRequest"] or row["keys"].get("peer") != remote
                or body.get("direction") != "recv" or body.get("outcome") != "accepted"
                or body.get("obfuscated") is not True or row["keys"].get("fileHash", "").lower() != digest.hex()
                or not bytes.fromhex(body.get("payloadHex", "")).startswith(digest)):
            raise ValueError("Payload was not received from the authenticated returning source")
    total = 0
    for block in blocks:
        size = block["body"].get("bytes")
        if (block["seq"] <= payload[0]["seq"] or block["keys"].get("peer") != remote
                or block["keys"].get("jobId") != job_id or type(size) is not int or size <= 0):
            raise ValueError("Accepted block does not belong to the callback job and connection")
        total += size
    if total != len(relay_case.PAYLOAD):
        raise ValueError("Callback blocks do not account for the complete verified file")
    return {**result, "secureIdent": identity, "firstPayload": payload[0]["seq"],
            "acceptedBytes": total, "acceptedBlocks": len(blocks)}


def _source_route(reader, key, job_id, target, route, timeout, *, existing=None):
    """Require the same LowID and no dialable endpoint in both authenticated source views."""
    def observe():
        source = rest.callback_source(reader.base, key, job_id, target.user_hash, existing=existing)
        return source if source and source["connectionRoute"] == route else None

    return rest.wait_for(
        observe, timeout_seconds=timeout, interval_seconds=0.25, retry_exceptions=(),
        description=f"one retained Kad source with connection route {route}",
    )


def _blocked_return(reader, key, job_id, target, digest):
    """Keep the held Buddy socket open until this exact preparation has expired."""
    started = time.monotonic()
    source = rest.callback_source(reader.base, key, job_id, target.user_hash)
    if not source or source["connectionRoute"] != "idle":
        raise ValueError("Missing retained Kad source before the blocked return")

    def expired():
        records = list(diagnostic_logs.rust_log_fields(
            reader.incoming.parent / "logs", {}, target="emulebb_core::download_callback",
            messages=("callback source preparation deferred",),
        ))
        if not records:
            return None
        if (len(records) != 1 or str(records[0].get("job_id")) != job_id
                or records[0].get("error") != "callback availability expired"):
            raise ValueError("Expected one callback availability timeout for the held job")
        return time.monotonic() - started

    elapsed = rest.wait_for(
        expired, timeout_seconds=BLOCKED_SECONDS + 5, interval_seconds=0.25,
        description="blocked Buddy return expiry", retry_exceptions=(),
    )
    # The timer starts just before sending, slightly before the relay reaches our held socket.
    if not BLOCKED_SECONDS - 1 <= elapsed <= BLOCKED_SECONDS + 5:
        raise ValueError("Callback preparation ended outside its admission window")
    row = rest.download_detail(reader.base, key, job_id, expected_hash=digest.hex())
    parts = rest.download_part_totals(reader.base, key, job_id)
    if (row.get("payloadVerified") is not False or row.get("completedAt") is not None
            or row.get("state") != "queued" or row.get("failure") is not None
            or parts != {"partCount": 1, "presentBytes": 0, "verifiedBytes": 0}
            or rest.callback_source(reader.base, key, job_id, target.user_hash, existing=source["id"]) != source):
        raise ValueError("Blocked callback did not leave one idle, untransferred source")
    return {"source": source, "timeoutSeconds": BLOCKED_SECONDS, "elapsedSeconds": round(elapsed, 3), **parts}


def _reader(owned, *, dtt, args, rust_repo, exe, root, address, entry, enabled=True, ports=None,
            callback_timeout=None, download_limit=None):
    indexes = []

    def contacts():
        return [kad_nodes.BootstrapContact(p.bind_ip, p.udp_port, p.tcp_port) for p in indexes]

    for host in network.acquire_private_peers(owned, 10):
        index = native_kad_rotation.ReaderIndex(
            host, address, entry, nodes_contacts=contacts, nodes_ids=lambda: [p.node_id for p in indexes],
        )
        owned.callback(index.close)
        indexes.append(index)
    for index in indexes:
        index.start()
    reader = queue.start_callback_client(
        owned, dtt=dtt, args=args, rust_repo=rust_repo, exe=exe, bind=address,
        reporters=indexes, directory=root, enabled=enabled, queued=False, ports=ports,
        callback_timeout=callback_timeout, download_limit=download_limit,
    )
    queue.address_evidence(reader.base, args.api_key, address)
    return reader, indexes


def _exercise(*, dtt, args, rust_repo, exe, lab, root, relay, target, stock, link=None, collision_type=None):
    """A fresh Rust profile discovers only one Buddy source and gets no server sources."""
    control = link is not None
    collision = collision_type is not None
    payload = relay_case.PAYLOAD
    digest = _md4_digest(payload)
    name = relay_case.FILE_NAME
    key = args.api_key
    address = lab.reader_hosts[3 if control else 2]
    ports = None
    offered = target
    if collision:
        # The bridge probe has finished before the held case. Reuse the old
        # control address for the live reader only after aMule's Buddy search.
        address = lab.reader_hosts[0 if control else 3]
        ports = dtt.choose_distinct_ports(address)
        offered = replace(target, bind_ip=address, tcp_port=ports["client1_tcp"])
    entry = relay_case.source_entry(
        offered, relay, digest, len(payload), stock_layout=True, crypt=7,
        source_type=collision_type if collision else 3,
    )
    root.mkdir()
    with ExitStack() as owned:
        reader, indexes = _reader(
            owned, dtt=dtt, args=args, rust_repo=rust_repo, exe=exe, root=root, address=address, entry=entry,
            ports=ports, callback_timeout=BLOCKED_SECONDS if collision and control else None,
            # Give the authenticated source list and detail reads a full transfer window.
            download_limit=32768 if collision and not control else None,
        )
        if len({reader.peer.user_hash, target.user_hash, relay.user_hash}) != 3:
            raise ValueError("Identities must differ before the first callback")
        if collision and (offered.tcp != reader.peer.tcp or target.bind_ip == address):
            raise ValueError("Expected only the offered TCP endpoint to coincide with the reader")
        capture = queue.start_capture(
            owned, root, address, relay.bind_ip, lab.helpers[1], relay.udp_port,
            self_tcp_port=reader.peer.tcp_port if collision else None,
        )
        job = queue.start_kad_download(
            dtt=dtt, args=args, base=reader.base, stream=reader.server, has_address=True,
            file_name=name, size=len(payload), file_hash=digest.hex(),
        )
        report = {"sourceRecordSha256": entry.digest()}
        if control:
            expected = expected_held(reader.peer, target, digest, stock)
            link.settimeout(args.swarm_ready_timeout_seconds)
            report["heldBytes"] = serving.receive(link, expected)
            report["callbackSize"] = len(expected[wire.OP_CALLBACK])
            report["companionSize"] = len(expected[serving.REASK_TCP])
            if collision:
                report["blocked"] = _blocked_return(reader, key, job["jobId"], target, digest)
        else:
            if collision:
                report["source"] = _source_route(
                    reader, key, job["jobId"], target, "kadBuddyCallback", args.swarm_ready_timeout_seconds,
                )
            sha256 = hashlib.sha256(payload).hexdigest()
            completed = rest.wait_for_download_completed(
                reader.base, key, job["jobId"], expected_hash=digest.hex(), expected_size=len(payload),
                expected_sha256=sha256, expected_delivery_path=reader.incoming / name,
                timeout_seconds=args.swarm_ready_timeout_seconds,
            )
            report["transfer"] = {"downloadBytes": len(payload), "sha256": sha256}
            if collision:
                report["transfer"]["payloadVerified"] = completed["payloadVerified"]
                report["released"] = _source_route(
                    reader, key, job["jobId"], target, "idle", 15, existing=report["source"]["id"],
                )
        if not any(i.returned.is_set() for i in indexes):
            raise ValueError("No solicited Kad source record")
        if collision:
            health = rest.request_json(reader.base, "GET", "/api/v1/diagnostics", key)["diagnosticWriter"]
            if diag_event_runs.diagnostic_writer_health_violations(health) or health["processId"] != reader.process.pid:
                raise ValueError("Missing lossless collision diagnostics")
        else:
            captured = capture(reader.peer.udp_port)
        rest.request_json(reader.base, "POST", "/api/v1/app/shutdown", key, {"confirmShutdown": True})
        if reader.process.wait(timeout=60) != 0:
            raise RuntimeError("Reader did not shut down cleanly")
        if collision:
            # Bracket the entire job, including any retry attempted during settlement.
            captured = capture(reader.peer.udp_port)
            report["capture"] = {"sha256": dtt.file_sha256(root / "callback.pcapng"), "selfTcpSyns": 0}
            rows = diag_event_runs.load_exact_diag_run_snapshot(
                reader.diagnostic.glob("*.jsonl"), client="rust", process_id=reader.process.pid, run_id=health["runId"],
            ).records
            if not rows or rows[0]["seq"] != 1:
                raise ValueError("Missing the beginning of the collision trace")
        else:
            rows = queue._events(reader.diagnostic, reader.process.pid)
        report["proof"] = evidence(
            rows, captured, relay=relay, reader=reader.peer, target=target, digest=digest, held=control,
        )
        if collision:
            report["collision"] = collision_evidence(
                rows, proof=report["proof"], reader=reader.peer, relay=relay, target=target, digest=digest,
                job_id=job["jobId"], source_type=collision_type, indexes=indexes, held=control,
            )
        return report


def observe(*, dtt, paths, args, runtime, runner, rust_repo, stock_seed):
    """First measure the intermediary output, then replace the controlled peer with aMule."""
    exe = Path(runtime["executable"])
    root = paths.source_artifacts_dir
    report = {"sourceRevision": runtime["source"]["revision"], "runnerRevision": runner,
              "executableSha256": dtt.file_sha256(exe), "relay": {}, "target": {}}
    with ExitStack() as owned:
        lab = network.acquire(owned, dtt.AMULE_BROWSE_HIGH_ID_NETWORK, rendezvous=True)
        bridge = network.reader_bridge(lab.reader_hosts[0])
        relay = native_kad_tcp_check.start_reachable(
            owned, dtt=dtt, paths=paths, args=args, lab=lab, stock_seed=stock_seed, report=report["relay"],
        )
        common = dict(dtt=dtt, args=args, rust_repo=rust_repo, exe=exe, lab=lab, relay=relay,
                      stock=stock_seed is not None)
        collision_type = 3 if stock_seed is not None else 5
        with ExitStack() as held:
            peer = serving.Peer.create(dtt, lab.reader_hosts[4], 3)
            datagram = serving.udp(held, peer.address)
            link = peer.attach(held, relay, datagram=datagram)
            control = native.NativeKadPeer(
                peer.address, peer.tcp, datagram.getsockname()[1], bytes(255 ^ b for b in peer.buddy), peer.owner,
            )
            report["held"] = _exercise(**common, root=root / "held", target=control, link=link)
            report["collisionHeld"] = _exercise(
                **common, root=root / "collision-held", target=control, link=link, collision_type=collision_type,
            )
        target, waiter = relay_case.acquire_target(
            dtt=dtt, paths=paths, args=args, owned=owned, lab=lab, relay=relay,
            base=None, report=report["target"], required_bridge=bridge,
        )
        report["live"] = _exercise(**common, root=root / "returned", target=target)
        counters = waiter.command(args.api_key, "statistics")
        if (relay_case.counter(counters, "Callbacks Received") != 1
                or not relay_case.kad_only_status(waiter.command(args.api_key, "status"))):
            raise ValueError("Expected exactly one callback through the native Kad-only Buddy")
        report["target"]["callbacksReceived"] = 1
        report["collisionLive"] = _exercise(
            **common, root=root / "collision-returned", target=target, collision_type=collision_type,
        )
        counters = waiter.command(args.api_key, "statistics")
        if (relay_case.counter(counters, "Callbacks Received") != 2
                or not relay_case.kad_only_status(waiter.command(args.api_key, "status"))):
            raise ValueError("Expected exactly one additional callback from the collision reader")
        report["collisionLive"]["callbacksReceivedTotal"] = 2
    return report
