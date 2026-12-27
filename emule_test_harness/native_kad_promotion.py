"""Prove a detached stock or aMule waiter's promotion through a second Rust daemon."""

from __future__ import annotations

import socket
import struct
from contextlib import ExitStack

from . import (
    amule_client, converged_live_wire, diagnostic_logs, ed2k_wire as wire, kad_nodes, native_direct_callback as queue,
    native_kad_network, native_kad_rendezvous as relay_case, native_kad_rotation,
    native_slot_recycle as slots, rust_local_ed2k as rest,
)
from .buddy_callback_probe import _kad_uint128_wire_bytes as wire_id
from .local_kad_peer import receive_frame
from .scripted_actions import _md4_digest


def witnessed_promotion(
    uploader_rows, relay_rows, *, target, relay, uploader, evidence, upload_hash: bytes, source_hash: bytes,
    stock: bool = False,
) -> dict:
    """Compare exact packets across daemons. Sequence numbers are local to each process."""
    if source_hash == upload_hash or not evidence["detached"] or evidence["rank"] != 1:
        raise ValueError("The queued share and independent callback source must be distinct")

    def packets(rows, op, direction):
        return [row for row in rows if row["event"] == "packet" and row["body"].get("opcodeName") == op
                and row["body"].get("direction") == direction]

    def single(rows, op, direction, endpoint=None):
        matching = packets(rows, op, direction)
        if len(matching) != 1:
            raise ValueError(f"Expected one {direction} {op} packet, got {len(matching)}")
        frame = matching[0]
        result = "send_succeeded" if direction == "send" else "accepted"
        if frame["body"]["outcome"] != result or endpoint and frame["keys"]["peer"] != endpoint:
            raise ValueError(f"Unexpected route or outcome for {op}")
        return frame

    for other in ("OP_DIRECTCALLBACKREQ", "OP_CALLBACKREQUEST", "OP_GLOBCALLBACKREQ"):
        if packets(uploader_rows, other, "send"):
            raise ValueError(f"Unexpected alternative callback {other}")
    request = single(uploader_rows, "KADEMLIA_CALLBACK_REQ", "send", relay.udp)
    received = single(relay_rows, "KADEMLIA_CALLBACK_REQ", "recv", uploader.udp)
    written = single(relay_rows, "OP_CALLBACK", "send")
    # The source tag carries a printable ID. The held TCP check
    # instead uses the original FINDBUDDY bytes, as in attachment_proof.
    published = relay_case.buddy_id(target)
    enrolled = wire_id(published, "Buddy ID")
    source = wire_id(source_hash, "source")
    port = struct.pack("<H", uploader.tcp_port)
    crypt = b"\x03" + uploader.user_hash
    expected = b"\xe4\x52" + published + source + port + bytes(4) + crypt
    if any(bytes.fromhex(row["body"]["decodedHex"]) != expected for row in (request, received)):
        raise ValueError("The two observations did not match the expected extended 0x52")
    endpoint = written["keys"]["peer"]
    if not endpoint.startswith(target.bind_ip + ":") or bytes.fromhex(written["body"]["payloadHex"]) != (
        enrolled + source + socket.inet_aton(uploader.bind_ip)[::-1] + port + crypt
    ):
        raise ValueError("The 0x99 did not match the served Buddy and uploader")

    greetings = [r for r in packets(relay_rows, "OP_HELLO", "recv") if r["keys"]["peer"] == endpoint]
    if len(greetings) != 1 or not bytes.fromhex(greetings[0]["body"]["payloadHex"]).startswith(b"\x10" + target.user_hash):
        raise ValueError("The callback did not use the registered Buddy socket")
    held = greetings[0]["seq"]
    offer = relay_case.attachment_proof(relay_rows, target=target, relay=relay, before=held, stock=stock)
    if not (held < received["seq"] < written["seq"]
            and evidence["rankSequence"] <= evidence["beforeRelease"] < request["seq"]):
        raise ValueError("The callback did not follow the rank and original socket retirement")
    returned = queue.connected_back(
        uploader_rows, peer=target, after=request["seq"], file_hash=upload_hash,
        upload=True, expected_obfuscation=True,
    )
    return {
        "callbackFile": source_hash.hex(), "uploadFile": upload_hash.hex(),
        "relay": {"offer": offer, "hello": held, "received": received["seq"], "written": written["seq"]},
        "uploader": {"request": request["seq"], **returned},
    }


def retired_source_search(logs, job_id):
    """A new admission for the same generation proves the acquisition guard retired."""
    events = diagnostic_logs.summarize_download_preparation(logs, job_id)["probeEvents"]
    result = None
    for event in events:
        if event["message"] == "Kad source supplement finished":
            result = event if event.get("source_count") == 1 else None
        elif (result and event["message"] == "download preparation admitted"
              and event["generation"] == result["generation"]):
            return {"generation": result["generation"], "sourceCount": result["source_count"], "readmitted": True}
    return None


def learn_source(*, dtt, args, client, indexes, digest):
    """Start a real download as LowID. Its source cannot initiate a callback at this point."""
    key = args.api_key
    name = relay_case.FILE_NAME
    length = len(relay_case.PAYLOAD)
    link = amule_client.file_link(name, length, digest.hex())
    job = dtt.add_download(client.base, key, link, digest.hex())
    client.server.settimeout(30)
    for _ in range(32):
        _, op, body = receive_frame(client.server)
        if op in (wire.OP_GETSOURCES, wire.OP_GETSOURCES_OBFU):
            if body[:16] != digest:
                raise ValueError("Unexpected server source request")
            reply = wire.OP_FOUNDSOURCES_OBFU if op == wire.OP_GETSOURCES_OBFU else wire.OP_FOUNDSOURCES
            client.server.sendall(wire.encode_frame(reply, digest + b"\0"))
            break
    else:
        raise ValueError("Missing server source lookup")

    def discovered():
        if not any(index.returned.is_set() for index in indexes):
            return None
        job_info = rest.request_json(client.base, "GET", "/api/v1/downloads/" + job["jobId"], key)
        if job_info["hash"] != digest.hex() or job_info["progress"] != 0:
            raise ValueError("The source lookup started a separate transfer")
        # Awaiting sources has no deadline. Only a storage wait promises nextEligibleAt.
        if job_info.get("waitingReason") == "sources":
            return retired_source_search(client.incoming.parent / "logs", job["jobId"])
        return None

    acquisition = rest.wait_for(
        discovered, timeout_seconds=args.swarm_ready_timeout_seconds, interval_seconds=0.5,
        description="a type-three LowID result with the initial search retired", retry_exceptions=(),
    )
    queue.address_evidence(client.base, key, None)
    client.server.sendall(wire.encode_frame(wire.OP_IDCHANGE, socket.inet_aton(client.peer.bind_ip) + bytes(4)))
    rest.wait_for(
        lambda: queue.address_evidence(client.base, key, client.peer.bind_ip),
        timeout_seconds=15, interval_seconds=0.2, description="HighID before rank",
    )
    return {**acquisition, "job": job["jobId"], "indexes": sum(index.returned.is_set() for index in indexes)}


def observe(*, dtt, paths, args, lab, relay, base, pid, rust_repo, exe, stock_seed=None):
    """Keep the uploader, relay, waiter and their local server addresses separate."""
    report = {"target": {}}
    key = args.api_key
    digest = _md4_digest(relay_case.PAYLOAD)
    directory = paths.source_artifacts_dir / "uploader"
    directory.mkdir()
    with ExitStack() as both:
        target, waiter = relay_case.acquire_target(
            dtt=dtt, paths=paths, args=args, owned=both, lab=lab,
            relay=relay, base=base, report=report["target"], stock_seed=stock_seed,
        )
        address = lab.reader_hosts[2]
        entry = relay_case.source_entry(target, relay, digest, len(relay_case.PAYLOAD))
        indexes = []

        def contacts():
            return [kad_nodes.BootstrapContact(p.bind_ip, p.udp_port, p.tcp_port) for p in indexes]

        for host in native_kad_network.acquire_private_peers(both, 10):
            index = native_kad_rotation.ReaderIndex(
                host, address, entry, once=True, nodes_contacts=contacts, nodes_ids=lambda: [p.node_id for p in indexes],
            )
            both.callback(index.close)
            indexes.append(index)
        for index in indexes:
            index.start()
        client = queue.start_callback_client(
            both, dtt=dtt, args=args, rust_repo=rust_repo, exe=exe, bind=address,
            reporters=indexes, directory=directory, enabled=True, queued=True, low_id=8,
        )
        uploader = client.peer
        if len({uploader.user_hash, target.user_hash, relay.user_hash}) != 3:
            raise ValueError("Each role requires a distinct user identity")
        report["discovery"] = learn_source(dtt=dtt, args=args, client=client, indexes=indexes, digest=digest)
        upload_hash, sha256 = slots.fixture_identity(queue.VARIANT)
        payload = bytes([queue.VARIANT]) + slots.PAYLOAD[1:]
        evidence, _, _ = queue.queue_until_detached(
            dtt=dtt, base=client.base, args=args, waiter=waiter, peer=target, bind=address, tcp=uploader.tcp_port,
            user_hash=uploader.user_hash, enabled=True, crypt=1, directory=directory, process=client.process,
            diagnostic=client.diagnostic, file_hash=upload_hash, payload=payload, buddy=relay,
        )
        report["waiting"] = evidence
        delivery = dtt.wait_for_completed_file(
            waiter.incoming / queue.FILE_NAME, expected_size=len(payload), expected_sha256=sha256,
            timeout_seconds=args.swarm_ready_timeout_seconds,
        )
        if stock_seed is not None:
            if not report['target'].get('offeredFile') or not waiter.process.is_process_running():
                raise ValueError("The stock waiter left before delivery")
        elif not relay_case.low_id_status(waiter.command(key, "status")):
            raise ValueError("The native waiter lost its LowID posture")
        report["active"] = relay_case.serving(base, key, 1)
        if not report["active"] or report["active"]["written"] != 1 or report["active"]["admitted"] != 1:
            raise ValueError("Stale or conflicting callback owner")
        rest.request_json(client.base, "POST", "/api/v1/app/shutdown", key, {"confirmShutdown": True})
        if client.process.wait(timeout=60) != 0:
            raise RuntimeError("Unclean uploader shutdown")
        local = queue._events(client.diagnostic, client.process.pid)
        relay_rows = converged_live_wire.load_current_diag_records(
            paths.source_artifacts_dir / "diagnostics" / "rust", side="rust",
            process_id=pid, allow_incomplete_active_tail=True,
        )
        report["proof"] = witnessed_promotion(
            local, relay_rows, target=target, relay=relay, uploader=uploader,
            evidence=evidence, upload_hash=bytes.fromhex(upload_hash), source_hash=digest, stock=stock_seed is not None,
        )
        report.update(bytes=delivery["size"], sha256=delivery["sha256"])
    report["released"] = rest.wait_for(
        lambda: relay_case.serving(base, key, 0), timeout_seconds=20,
        interval_seconds=0.25, description="release of the promotion target", retry_exceptions=(),
    )
    return report
