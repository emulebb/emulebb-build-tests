"""First-contact obfuscation through unmodified stock and current aMule Buddies."""

from __future__ import annotations

import hashlib
import socket
import struct
from contextlib import ExitStack
from pathlib import Path

from . import (
    buddy_callback_probe as wire, kad_nodes, native_direct_callback as queue, native_kad_interop as native,
    native_kad_network as network, native_kad_rendezvous as relay_case, native_kad_rotation,
    native_kad_serving as serving, native_kad_tcp_check, rust_local_ed2k as rest,
)
from .buddy_callback_probe import _kad_uint128_wire_bytes as wire_id
from .scripted_actions import _md4_digest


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


def _reader(owned, *, dtt, args, rust_repo, exe, root, address, entry, enabled=True):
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
        reporters=indexes, directory=root, enabled=enabled, queued=False,
    )
    queue.address_evidence(reader.base, args.api_key, address)
    return reader, indexes


def _exercise(*, dtt, args, rust_repo, exe, lab, root, relay, target, stock, link=None):
    """A fresh Rust profile discovers only one type 3 source and gets no server sources."""
    control = link is not None
    payload = relay_case.PAYLOAD
    digest = _md4_digest(payload)
    entry = relay_case.source_entry(target, relay, digest, len(payload), stock_layout=True, crypt=7)
    name = relay_case.FILE_NAME
    key = args.api_key
    address = lab.reader_hosts[3 if control else 2]
    root.mkdir()
    with ExitStack() as owned:
        reader, indexes = _reader(
            owned, dtt=dtt, args=args, rust_repo=rust_repo, exe=exe, root=root, address=address, entry=entry,
        )
        if len({reader.peer.user_hash, target.user_hash, relay.user_hash}) != 3:
            raise ValueError("Identities must differ before the first callback")
        capture = queue.start_capture(owned, root, address, relay.bind_ip, lab.helpers[1], relay.udp_port)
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
        else:
            sha256 = hashlib.sha256(payload).hexdigest()
            rest.wait_for_download_completed(
                reader.base, key, job["jobId"], expected_hash=digest.hex(), expected_size=len(payload),
                expected_sha256=sha256, expected_delivery_path=reader.incoming / name,
                timeout_seconds=args.swarm_ready_timeout_seconds,
            )
            report["transfer"] = {"downloadBytes": len(payload), "sha256": sha256}
        captured = capture(reader.peer.udp_port)
        if not any(i.returned.is_set() for i in indexes):
            raise ValueError("No solicited Kad source record")
        rest.request_json(reader.base, "POST", "/api/v1/app/shutdown", key, {"confirmShutdown": True})
        if reader.process.wait(timeout=60) != 0:
            raise RuntimeError("Reader did not shut down cleanly")
        report["proof"] = evidence(
            queue._events(reader.diagnostic, reader.process.pid), captured, relay=relay, reader=reader.peer,
            target=target, digest=digest, held=control,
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
        with ExitStack() as held:
            peer = serving.Peer.create(dtt, lab.reader_hosts[4], 3)
            datagram = serving.udp(held, peer.address)
            link = peer.attach(held, relay, datagram=datagram)
            control = native.NativeKadPeer(
                peer.address, peer.tcp, datagram.getsockname()[1], bytes(255 ^ b for b in peer.buddy), peer.owner,
            )
            report["held"] = _exercise(**common, root=root / "held", target=control, link=link)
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
    return report
