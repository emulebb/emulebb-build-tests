"""Verify a served LowID peer on queued upload promotion or download route fallback."""

from __future__ import annotations

import hashlib
import socket
import struct
import threading
from contextlib import ExitStack
from dataclasses import replace
from datetime import datetime

from . import (
    amule_client, converged_live_wire, diagnostic_logs, ed2k_wire as wire, kad_nodes, native_direct_callback as queue,
    native_kad_network, native_kad_reask, native_kad_rendezvous as relay_case, native_kad_rotation,
    native_slot_recycle as slots, rust_local_ed2k as rest,
)
from .buddy_callback_diagnostic_evidence import buddy_socket_readiness
from .buddy_callback_probe import _kad_uint128_wire_bytes as wire_id
from .local_kad_peer import receive_frame
from .scripted_actions import _md4_digest


def witnessed_relay(
    requester_rows, relay_rows, *, target, relay, requester, source_hash: bytes, stock: bool, active, promotion=False,
    companion=None,
) -> tuple[int, dict]:
    """Bind a single extended 0x52 to a previously admitted 0x99 socket."""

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

    for other in ("OP_CALLBACKREQUEST", "OP_GLOBCALLBACKREQ"):
        if packets(requester_rows, other, "send"):
            raise ValueError(f"Unexpected alternative callback {other}")
    request = single(requester_rows, "KADEMLIA_CALLBACK_REQ", "send", relay.udp)
    received = single(relay_rows, "KADEMLIA_CALLBACK_REQ", "recv", requester.udp)
    written = single(relay_rows, "OP_CALLBACK", "send")
    # The source tag carries a printable ID. The held TCP check
    # instead uses the original FINDBUDDY bytes, as in attachment_proof.
    published = relay_case.buddy_id(target)
    enrolled = wire_id(published, "Buddy ID")
    source = wire_id(source_hash, "source")
    port = struct.pack("<H", requester.tcp_port)
    crypt = b"\x03" + requester.user_hash
    expected = b"\xe4\x52" + published + source + port + bytes(4) + crypt
    if any(bytes.fromhex(row["body"]["decodedHex"]) != expected for row in (request, received)):
        raise ValueError("The two observations did not match the expected extended 0x52")
    endpoint = written["keys"]["peer"]
    if not endpoint.startswith(target.bind_ip + ":") or bytes.fromhex(written["body"]["payloadHex"]) != (
        enrolled + source + socket.inet_aton(requester.bind_ip)[::-1] + port + crypt
    ):
        raise ValueError("The 0x99 did not match the served Buddy and requester")

    greetings = [r for r in packets(relay_rows, "OP_HELLO", "recv") if r["keys"]["peer"] == endpoint]
    if len(greetings) != 1 or not bytes.fromhex(greetings[0]["body"]["payloadHex"]).startswith(b"\x10" + target.user_hash):
        raise ValueError("The callback did not use the registered Buddy socket")
    held = greetings[0]["seq"]
    offer = relay_case.attachment_proof(relay_rows, target=target, relay=relay, before=held, stock=stock)
    if not held < received["seq"] < written["seq"]:
        raise ValueError("The relay did not forward on the original held connection")
    proof = {
        "offer": offer, "hello": held, "received": received["seq"], "written": written["seq"],
    }
    # Only promotion has an independent LowID download that can reask before the slot opens.
    udp, tcp = "OP_REASKCALLBACKUDP", "OP_REASKCALLBACKTCP"
    sends = [row for row in requester_rows if row["body"].get("opcodeName") == udp
             and row["body"].get("direction") == "send"]
    if sends or packets(relay_rows, udp, "recv") or packets(relay_rows, tcp, "send"):
        if not promotion or len(sends) != 2:
            raise ValueError("Unexpected or incomplete Buddy reask")
        incoming = single(relay_rows, udp, "recv", requester.udp)
        forwarded = single(relay_rows, tcp, "send", endpoint)
        if (incoming["family"] != "ed2k_client_udp" or incoming["body"].get("note") != "buddy_relayed"
                or forwarded["family"] != "ed2k_tcp" or forwarded["body"].get("payloadHexTruncated") is not False
                or not held < incoming["seq"] < forwarded["seq"] < received["seq"]):
            raise ValueError("Reask did not use the held Buddy before promotion")
        expected = native_kad_reask.expected_request(
            requester, published, source_hash, bytes.fromhex(forwarded["body"]["payloadHex"]),
        )
        sent = queue.originated_udp(
            sends, captured=[bytes.fromhex(incoming["body"]["rawHex"])], endpoint=relay.udp,
            expected=expected, mode="plaintext", buddy=True,
        )
        if sent["sent"] >= request["seq"]:
            raise ValueError("Late promotion reask")
        proof["reask"] = {"received": incoming["seq"], "written": forwarded["seq"], "sent": sent["sent"]}
    if companion is not None:
        if stock or not promotion:
            raise ValueError("Only aMule promotion can accompany the stock LowID")
        peers = (companion, target, requester, relay)
        if (len({p.user_hash for p in peers}) != 4 or len({p.bind_ip for p in peers}) != 4
                or target.node_id == companion.node_id):
            raise ValueError("The mixed roles need independent identities and addresses")
        boundary = proof.get("reask", proof)["received"]
        attached = _mixed_attachment(relay_rows, relay, target, stock=False, before=boundary)
        if attached["hello"] != held:
            raise ValueError("The promoted peer did not use its original Buddy connection")
        proof["pair"] = {
            "amule": attached,
            "stock": _mixed_attachment(relay_rows, relay, companion, stock=True, before=offer["request"]),
        }
        # The registry charges the complete TCP frames, including each header.
        octets = len(wire.encode_frame(0x99, bytes.fromhex(written["body"]["payloadHex"])))
        if "reask" in proof:
            octets += len(wire.encode_frame(0x9A, bytes.fromhex(forwarded["body"]["payloadHex"])))
        if not active or active.get("forwardedBytes") != octets:
            raise ValueError("The two owners' write total differs from the captured callback traffic")
    check_owner(active, reasks=int("reask" in proof), admitted=2 if companion is not None else 1)
    return request["seq"], proof


def _mixed_attachment(rows, relay, peer, *, stock, before):
    """Join one native FINDBUDDY to the full HELLO exchange on that peer's held socket."""
    greetings = [
        r for r in rows if r["family"] == "ed2k_tcp" and r["event"] == "packet"
        and r["keys"].get("peer", "").startswith(peer.bind_ip + ":")
        and r["body"].get("opcodeName") in {"OP_HELLO", "OP_HELLOANSWER"}
    ]
    if len(greetings) != 2:
        raise ValueError("Missing or repeated native Buddy greeting")
    hello, answer = greetings
    endpoint = hello["keys"]["peer"]
    request, response = hello["body"], answer["body"]
    if (not hello["seq"] < answer["seq"] < before or answer["keys"]["peer"] != endpoint
            or request["opcodeName"] != "OP_HELLO" or response["opcodeName"] != "OP_HELLOANSWER"
            or request["direction"] != "recv" or request["outcome"] != "accepted"
            or response["direction"] != "send" or response["outcome"] != "send_succeeded"
            or not isinstance(request.get("obfuscated"), bool)
            or response.get("obfuscated") is not request["obfuscated"]
            or not bytes.fromhex(request["payloadHex"]).startswith(
                b"\x10" + peer.user_hash + struct.pack("<IH", 7, peer.tcp_port))
            or not bytes.fromhex(response["payloadHex"]).startswith(
                relay.user_hash + socket.inet_aton(relay.bind_ip) + struct.pack("<H", relay.tcp_port))):
        raise ValueError("The original Buddy socket, transport or identity changed")
    proof = relay_case.attachment_proof(rows, target=peer, relay=relay, before=hello["seq"], stock=stock)
    assignments = [
        r for r in rows if r["family"] == "kad_event" and r["event"] == "buddy_socket"
        and r["keys"].get("peer") == endpoint
    ]
    slot = buddy_socket_readiness(
        assignments, client="rust", buddy_host=peer.bind_ip, buddy_user_hash=peer.user_hash,
        buddy_id=wire_id(relay_case.buddy_id(peer), "Buddy search ID"), buddy_tcp_port=peer.tcp_port,
    )
    if len(assignments) != 1 or not slot or not hello["seq"] < slot["sequence"] < answer["seq"]:
        raise ValueError("The listener did not attach the enrolled Buddy on its HELLO connection")
    offers = [
        r["seq"] for r in rows if r["family"] == "kad_udp" and r["event"] == "packet"
        and r["keys"].get("peer") == peer.udp
        and r["body"].get("opcodeName") in {"KADEMLIA_FINDBUDDY_REQ", "KADEMLIA_FINDBUDDY_RES"}
    ]
    if offers != [proof["request"], proof["reply"]]:
        raise ValueError("The mixed client repeated or replaced its Buddy offer")
    return {**proof, "hello": hello["seq"], "attached": slot["sequence"],
            "answer": answer["seq"], "transportPeer": endpoint}


def check_owner(active, *, reasks: int, admitted: int = 1):
    """The serving registry counts both file reasks and callbacks as completed writes."""
    expected = {"admitted": admitted, "callbacks": 1, "reasks": reasks, "written": 1 + reasks}
    if not active or any(type(active.get(k)) is not int or active[k] != v for k, v in expected.items()):
        raise ValueError("Stale or conflicting callback owner or unaccounted relay write")


def witnessed_promotion(
    uploader_rows, relay_rows, *, target, relay, uploader, evidence, upload_hash: bytes, source_hash: bytes,
    active, stock: bool = False, companion=None,
) -> dict:
    """Compare exact packets across daemons. Sequence numbers are local to each process."""
    if source_hash == upload_hash or not evidence["detached"] or evidence["rank"] != 1:
        raise ValueError("The queued share and independent callback source must be distinct")
    if any(row["event"] == "packet" and row["body"].get("direction") == "send"
           and row["body"].get("opcodeName") == "OP_DIRECTCALLBACKREQ" for row in uploader_rows):
        raise ValueError("Unexpected direct callback in a Buddy-only promotion")
    request, held = witnessed_relay(
        uploader_rows, relay_rows, target=target, relay=relay, requester=uploader, promotion=True,
        source_hash=source_hash, stock=stock, active=active, companion=companion,
    )
    if not evidence["rankSequence"] <= evidence["beforeRelease"] < request:
        raise ValueError("The callback did not follow the rank and original socket retirement")
    returned = queue.connected_back(
        uploader_rows, peer=target, after=request, file_hash=upload_hash,
        upload=True, expected_obfuscation=True,
    )
    return {
        "callbackFile": source_hash.hex(), "uploadFile": upload_hash.hex(),
        "relay": held, "uploader": {"request": request, **returned},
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


def observe(*, dtt, paths, args, lab, relay, base, pid, rust_repo, exe, stock_seed=None, companion=None):
    """Keep the uploader, relay, waiter and their local server addresses separate."""
    report = {"target": {}}
    key = args.api_key
    mixed = companion is not None
    digest = _md4_digest(relay_case.PAYLOAD)
    directory = paths.source_artifacts_dir / "uploader"
    directory.mkdir()
    with ExitStack() as both:
        target, waiter = relay_case.acquire_target(
            dtt=dtt, paths=paths, args=args, owned=both, lab=lab,
            relay=relay, base=base, report=report["target"], stock_seed=stock_seed,
            mixed=mixed,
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
        report["active"] = relay_case.serving(base, key, 2 if mixed else 1)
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
            evidence=evidence, active=report["active"], upload_hash=bytes.fromhex(upload_hash),
            source_hash=digest, stock=stock_seed is not None, companion=companion,
        )
        if mixed:
            _check_live_pair(pid, relay, report["proof"]["relay"]["pair"], {"stock", "amule"})
        report.update(bytes=delivery["size"], sha256=delivery["sha256"])
    report["released"] = rest.wait_for(
        lambda: relay_case.serving(base, key, 1 if mixed else 0), timeout_seconds=20,
        interval_seconds=0.25, description="release of the promotion target", retry_exceptions=(),
    )
    return report


def _check_live_pair(pid, relay, pair, expected):
    """Aggregate counts cannot prove which native connection survived its sibling."""
    import psutil

    observed = [
        f"{conn.raddr.ip}:{conn.raddr.port}"
        for conn in psutil.Process(pid).net_connections(kind="tcp4")
        if conn.laddr == (relay.bind_ip, relay.tcp_port) and conn.status == psutil.CONN_ESTABLISHED
        and conn.raddr and any(item["transportPeer"].startswith(conn.raddr.ip + ":") for item in pair.values())
    ]
    if sorted(observed) != sorted(pair[name]["transportPeer"] for name in expected):
        raise ValueError("The relay did not retain exactly the expected native Buddy sockets")


def _check_mixed_lifecycle(report):
    """Reject replacement, background relays or losses between the five exact service states."""
    active = report["active"]
    steps = (
        (report["stock"]["first"], 1, 1, False),
        (report["target"]["first"], 2, 2, False),
        (active, 2, 2, True),
        (report["retained"], 1, 2, True),
        (report["released"], 0, 2, True),
    )
    for status, count, admissions, delivered in steps:
        if (status["active"] != count or status["admitted"] != admissions
                or any(status[key] for key in ("pending", "refused", "expired", "dropped", "limited"))
                or any(status[key] != (active[key] if delivered else 0)
                       for key in ("callbacks", "reasks", "written", "forwardedBytes"))):
            raise ValueError("Unexpected mixed Buddy admission, release or traffic")
    if not all(report[role]["cleanup"].get("ok") is True for role in ("target", "stock")):
        raise ValueError("Incomplete native Buddy cleanup")


def observe_mixed(*, dtt, paths, args, lab, relay, base, pid, rust_repo, exe, stock_seed):
    """Keep the stock LowID attached throughout aMule's independent queued promotion and exit."""
    if stock_seed is None or not args.amule_revision:
        raise ValueError("Mixed Buddy promotion needs both native references")
    key = args.api_key
    stock = {}
    with ExitStack() as owned:
        companion, waiter = relay_case.acquire_target(
            dtt=dtt, paths=paths, args=args, owned=owned, lab=lab, relay=relay, base=base,
            report=stock, stock_seed=stock_seed, mixed=True,
        )
        report = observe(
            dtt=dtt, paths=paths, args=args, lab=lab, relay=relay, base=base, pid=pid,
            rust_repo=rust_repo, exe=exe, companion=companion,
        )
        if not waiter.process.is_process_running():
            raise ValueError("Stock exited before the promoted aMule disconnected")
        report["stock"] = stock
        report["retained"] = report.pop("released")
        pair = report["proof"]["relay"]["pair"]
        _check_live_pair(pid, relay, pair, {"stock"})
    report["released"] = rest.wait_for(
        lambda: relay_case.serving(base, key, 0), timeout_seconds=20,
        interval_seconds=0.25, description="release of the stock Buddy", retry_exceptions=(),
    )
    _check_live_pair(pid, relay, pair, set())
    _check_mixed_lifecycle(report)
    return report


class _PairedReply:
    """Release solicited file results only once both kinds have been queried."""

    def __init__(self, *args, requested, counterpart, **kwargs):
        super().__init__(*args, **kwargs)
        self.requested = requested
        self.counterpart = counterpart
        self.pair_timeout = False

    def _search_sources(self, body):
        reply = super()._search_sources(body)
        # Production walks one contact per second and can stop after 750 ms
        # of silence following a useful hit. Hold the first nonempty answer
        # for the other index. Do not synthesize or replay unsolicited rows.
        if len(reply) > 36:
            self.requested.set()
            if not self.counterpart.wait(8):
                self.pair_timeout = True
                raise ValueError("No simultaneous query for the other Kad route")
        return reply


class _DirectReply(_PairedReply, queue.SourceIndex):
    pass


class _BuddyReply(_PairedReply, native_kad_rotation.ReaderIndex):
    pass


def qualified_pair(logs, job_id, direct_indexes, buddy_indexes):
    """Require two routes in one production lookup and two distinct local index sets."""
    observations = diagnostic_logs.summarize_download_preparation(logs, job_id)["probeEvents"]
    lookup = next((row for row in observations if row["message"] == "Kad source supplement finished"), None)
    if lookup is None:
        return None
    if any(index.pair_timeout for index in (*direct_indexes, *buddy_indexes)):
        raise ValueError("The two Kad queries did not overlap")
    direct = {p.bind_ip for p in direct_indexes if p.evidence().get("sourceResults", 0) > 0}
    buddy = {p.bind_ip for p in buddy_indexes if p.returned.is_set()}
    if not direct or not buddy or direct & buddy:
        raise ValueError("Missing independent direct and Buddy source observations")
    if lookup.get("source_count") != 2:
        raise ValueError(
            f"Both indexes answered but the first acquisition retained {lookup.get('source_count')} routes"
        )
    return {
        "directIndexes": len(direct), "buddyIndexes": len(buddy),
        "generation": lookup["generation"], "sourceCount": lookup["source_count"],
    }


def witnessed_fallback(
    rows, relay_rows, *, target, relay, reader, silent, captured, source_hash, active, stock=False,
) -> dict:
    """Bind each independent offer to its own transport, deadline and return identity."""
    if silent.user_hash != target.user_hash or silent.udp == target.udp:
        raise ValueError("Expected an independent UDP route to the same peer")
    direct = queue.originated_udp(
        rows, captured=captured, endpoint=silent.udp, mode="plaintext",
        expected=queue.direct_callback_probe.encode_direct_callback_request(
            tcp_port=reader.tcp_port, user_hash=reader.user_hash, connect_options=3,
        ),
    )
    request, held = witnessed_relay(
        rows, relay_rows, target=target, relay=relay, requester=reader,
        source_hash=source_hash, stock=stock, active=active,
    )
    sent = [
        row for row in rows if row["event"] == "packet" and row["body"].get("direction") == "send"
        and row["body"].get("opcodeName") in {"OP_DIRECTCALLBACKREQ", "OP_REASKCALLBACKUDP"}
    ]
    if [row["seq"] for row in sent] != [direct["packet"]] or direct["sent"] >= request:
        raise ValueError("A second contact overlapped the live direct callback")
    timestamps = {
        row["seq"]: datetime.fromisoformat(row["ts"]) for row in rows
        if row["seq"] in (direct["packet"], request)
    }
    wait = (timestamps[request] - timestamps[direct["packet"]]).total_seconds()
    # Use the normal 45 s callback setting. Preparation starts just before
    # the datagram. A capture or admission pause cannot justify an early relay.
    if wait < 44:
        raise ValueError("Buddy dispatch did not wait for the direct route to expire")
    # Stock ListenSocket.cpp OP_CALLBACK stops after the TCP port. Unlike
    # queued promotion, this first contact has no previously learned hash.
    # aMule's AnswerKadCallback uses the validated suffix for the return.
    returned = queue.connected_back(
        rows, peer=target, after=request, file_hash=source_hash, expected_obfuscation=not stock,
    )
    arrivals = [
        row["seq"] for row in rows if row["event"] == "packet"
        and row["body"].get("opcodeName") == "OP_HELLO" and row["body"].get("direction") == "recv"
        and row["keys"].get("peer", "").startswith(target.bind_ip + ":")
    ]
    if arrivals != [returned["incomingHello"]]:
        raise ValueError("Unexpected additional return from the target")
    return {
        "direct": direct, "waitSeconds": wait, "request": request, "relay": held,
        "callbackFile": source_hash.hex(), **returned,
    }


def _fallback_source(client, key, job_id, target, *, existing=None):
    return rest.callback_source(client.base, key, job_id, target.user_hash, existing=existing)


def observe_fallback(*, dtt, paths, args, lab, relay, base, pid, rust_repo, exe, stock_seed=None):
    """Give one real LowID source a stale direct address and a live independent Buddy."""
    report = {"target": {}}
    key = args.api_key
    payload = relay_case.PAYLOAD
    digest = _md4_digest(payload)
    directory = paths.source_artifacts_dir / "reader"
    directory.mkdir()
    with ExitStack() as owned:
        target, waiter = relay_case.acquire_target(
            dtt=dtt, paths=paths, args=args, owned=owned, lab=lab, relay=relay,
            base=base, report=report["target"], stock_seed=stock_seed,
        )
        sink = owned.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
        sink.bind((target.bind_ip, 0))
        silent = replace(target, udp_port=sink.getsockname()[1])
        address = lab.reader_hosts[2]
        entry = relay_case.source_entry(target, relay, digest, len(payload))
        direct_indexes, buddy_indexes = [], []
        indexes = []
        direct_query, buddy_query = threading.Event(), threading.Event()

        def contacts():
            return [kad_nodes.BootstrapContact(p.bind_ip, p.udp_port, p.tcp_port) for p in indexes]

        def read_silent_port(source_port):
            sink.settimeout(10)
            frame, origin = sink.recvfrom(512)
            if origin != (address, source_port):
                raise ValueError("The direct callback did not use the bound reader socket")
            return [frame]

        for ordinal, host in enumerate(native_kad_network.acquire_private_peers(owned, 10)):
            routing = {"nodes_contacts": contacts, "nodes_ids": lambda: [p.node_id for p in indexes]}
            if ordinal % 2:
                index = _DirectReply(
                    host, {address}, requested=direct_query, counterpart=buddy_query, **routing,
                )
                owned.callback(index.close)
                # This older observation carries no crypt bit. It must not
                # overwrite the Buddy's separately learned return policy.
                index.prepare(silent, digest, len(payload), 0)
                direct_indexes.append(index)
            else:
                index = _BuddyReply(
                    host, address, entry, requested=buddy_query, counterpart=direct_query, **routing,
                )
                owned.callback(index.close)
                buddy_indexes.append(index)
            if ordinal < 2:
                # Make one direct and one Buddy contact the nearest responders.
                index.node_id = entry.target[:8] + index.node_id[8:]
            indexes.append(index)
        for index in indexes:
            index.start()
        client = queue.start_callback_client(
            owned, dtt=dtt, args=args, rust_repo=rust_repo, exe=exe, bind=address,
            reporters=indexes, directory=directory, enabled=True, queued=False,
            # Keep the short, single-part job active for multiple REST reads.
            download_limit=32768,
        )
        if len({client.peer.user_hash, target.user_hash, relay.user_hash}) != 3:
            raise ValueError("A reader, relay and target require independent identities")
        queue.address_evidence(client.base, key, address)
        name = relay_case.FILE_NAME
        job = queue.start_kad_download(
            dtt=dtt, args=args, base=client.base, stream=client.server, has_address=True,
            file_name=name, size=len(payload), file_hash=digest.hex(),
        )
        report["discovery"] = rest.wait_for(
            lambda: qualified_pair(
                client.incoming.parent / "logs", job["jobId"], direct_indexes, buddy_indexes,
            ),
            timeout_seconds=args.swarm_ready_timeout_seconds, interval_seconds=0.5,
            description="first independent Kad route pair", retry_exceptions=(),
        )
        frames = read_silent_port(client.peer.udp_port)
        sha256 = hashlib.sha256(payload).hexdigest()
        source = {"reads": 0, "withRow": 0}
        report["downloads"] = source

        mismatch = None

        def observe_download():
            nonlocal mismatch
            row = rest.download_detail(client.base, key, job["jobId"], expected_hash=digest.hex())
            source["reads"] += 1
            if mismatch is not None:
                return row
            try:
                current = _fallback_source(client, key, job["jobId"], target, existing=source.get("sourceId"))
            except rest.CallbackSourceMismatch as error:
                mismatch = error
                return row
            if current is not None:
                source["sourceId"] = current["id"]
                source["withRow"] += 1
                if current["connectionRoute"] == "kadBuddyCallback" and row["state"] != "completed":
                    source["active"] = current
            return row

        rest.wait_for_download_completed(
            client.base, key, job["jobId"], expected_hash=digest.hex(), expected_size=len(payload),
            expected_sha256=sha256, expected_delivery_path=client.incoming / name,
            timeout_seconds=args.swarm_ready_timeout_seconds,
            request_detail=observe_download,
        )
        report["transfer"] = {"downloadBytes": len(payload), "sha256": sha256}
        if mismatch is None and "active" not in source:
            mismatch = rest.CallbackSourceMismatch(
                f"No active Downloads route ({source['withRow']} source observations in {source['reads']} reads)"
            )

        def retired():
            current = _fallback_source(client, key, job["jobId"], target, existing=source["sourceId"])
            return current if current is not None and current["connectionRoute"] == "idle" else None

        if mismatch is None:
            source["released"] = rest.wait_for(
                retired, timeout_seconds=15, interval_seconds=0.25, retry_exceptions=(),
                description="same discovered Kad source without a current connection",
            )
        if stock_seed is not None:
            if not report["target"].get("offeredFile") or not waiter.process.is_process_running():
                raise ValueError("The stock target left before the file was delivered")
        elif not relay_case.low_id_status(waiter.command(key, "status")):
            raise ValueError("The aMule target lost its LowID assignment")
        report["active"] = relay_case.serving(base, key, 1)
        rest.request_json(client.base, "POST", "/api/v1/app/shutdown", key, {"confirmShutdown": True})
        if client.process.wait(timeout=60) != 0:
            raise RuntimeError("Unclean fallback reader shutdown")
        sink.setblocking(False)
        try:
            sink.recvfrom(512)
        except BlockingIOError:
            pass
        else:
            raise ValueError("The stale address received another datagram")
        local = queue._events(client.diagnostic, client.process.pid)
        relay_rows = converged_live_wire.load_current_diag_records(
            paths.source_artifacts_dir / "diagnostics" / "rust", side="rust",
            process_id=pid, allow_incomplete_active_tail=True,
        )
        report["proof"] = witnessed_fallback(
            local, relay_rows, target=target, relay=relay, reader=client.peer, silent=silent,
            captured=frames, source_hash=digest, active=report["active"], stock=stock_seed is not None,
        )
    report["released"] = rest.wait_for(
        lambda: relay_case.serving(base, key, 0), timeout_seconds=20,
        interval_seconds=0.25, description="release of the served source", retry_exceptions=(),
    )
    if mismatch is not None:
        returned = next(
            row["keys"]["peer"] for row in local if row["seq"] == report["proof"]["incomingHello"]
        )
        raise ValueError(
            f"Verified Buddy delivery of {len(payload)} bytes, but {mismatch}. "
            f"Returned TCP socket listed as direct source: {returned == mismatch.endpoint}"
        ) from mismatch
    return report
