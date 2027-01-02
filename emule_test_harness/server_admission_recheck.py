"""Prove a late TCP forward on one selected session of the managed upstream server."""

from __future__ import annotations

import hashlib
import re
import socket
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict
from ipaddress import IPv4Address
from itertools import chain
from pathlib import Path

from . import ed2k_wire as wire
from .ed2k_file_observer import Ed2kFilePeerObserver
from .ed2k_server_state_campaign import wait_for
from .live_profiles import deterministic_user_hash
from .nat_live_matrix import PCP_BACKEND
from .nat_pmp_gateway import SERVICE_PORT, TCP_MAPPING, UDP_MAPPING, NatPmpGateway
from .native_server_login import TCP_FIREWALL_RECHECK, verify_callback_identity
from .protocol_parity import load_jsonl
from .rust_upload_soak import free_lan_port, free_lan_udp_port
from .server_admission_campaign import (
    Route, _admission_daemon, _forward, _join_assignment, _probe_lines, _relay, _verify_probe,
)


REQUEST = "ED2K requesting selected server TCP recheck"
UPDATE = "ED2K selected server assignment"
ASSIGNED = "ED2K server assigned client_id="
DRIVER = "emulebb_ed2k::ed2k_server::session_driver"
HANDLER = "emulebb_ed2k::ed2k_server::packet_handler"


def _session(logs: Path, route: Route, low_id: int, high_id: int) -> dict:
    """Require the negotiated login, one request and a matched listener update in order."""
    files = sorted(logs.glob("emulebb-rust*.jsonl"))
    if not files or sum(path.stat().st_size for path in files) > 2_000_000:
        raise RuntimeError("Expected bounded daemon logs for the promotion profile")
    events = []
    for row in chain.from_iterable(map(load_jsonl, files)):
        fields = row.get("fields", {})
        message = fields.get("message", "")
        if ((row.get("target") == HANDLER and (message == UPDATE or message.startswith(ASSIGNED)))
                or (row.get("target") == DRIVER and message == REQUEST)):
            events.append(fields)
    if len(events) != 4 or events[1]["message"] != REQUEST or events[2]["message"] != UPDATE:
        raise RuntimeError("Expected exactly two assignments around one selected-session recheck")
    login, request, update, promoted = events
    for event, assigned, high in ((login, low_id, "false"), (promoted, high_id, "true")):
        match = re.fullmatch(
            rf"{ASSIGNED}{assigned} high_id={high} server_flags=(0x[0-9A-Fa-f]+).*"
            rf" reported_client_ip={re.escape(route.forward)}", event["message"],
        )
        if not match or not (int(match[1], 16) & TCP_FIREWALL_RECHECK):
            raise RuntimeError("Daemon assignment lacks the negotiated TCP flag, expected ID or exit")
    for key in ("generation", "listener_generation", "recheck_count"):
        if (type(request.get(key)) is not int or type(update.get(key)) is not int
                or request[key] != update[key] or request[key] <= 0):
            raise RuntimeError("Recheck crossed a server or listener generation")
    if (request["recheck_count"] != 1 or request["low_id"] is not True or update["was_low_id"] is not True
            or update["low_id"] is not False or update["listener_updated"] is not True):
        raise RuntimeError("Recheck did not promote the selected listener exactly once")
    return {"login": login, "request": request, "update": update, "promoted": promoted}


def _snapshot(status, clients, route: Route, gateway, port: int, high: bool) -> dict | None:
    """Join the gateway and both live views before moving on to the next stimulus."""
    assignment = _join_assignment(status, clients, route)
    if not assignment or assignment["highId"] is not high or clients[0]["shared_files"] != 1:
        return None
    network = status["network"]["diagnostics"]
    active = gateway.snapshot()[0].get((TCP_MAPPING, route.tcp))
    if not active or active.external_port != port or network["ed2kCallbackRefreshPending"] is not False:
        return None
    rows = [row for row in network["endpoints"] if row["role"] == "ed2k_peer_tcp"]
    if len(rows) != 1:
        return None
    row = rows[0]
    if (row["localAddress"] != f"{route.bridge}:{route.tcp}" or row["advertisedPort"] != port
            or not row["gatewayGrant"] or row["gatewayGrant"]["externalAddress"] != f"{route.forward}:{port}"):
        return None
    return {**assignment, "listener": row, "publishedFiles": clients[0]["shared_files"]}


def _verify_forward(route: Route, mapped: int, low_id: int, user_hash: bytes, trial: dict) -> None:
    """Only an in-session identity check at the new grant can explain the promotion."""
    events = trial["serverEvents"]
    probes = [line for line in events if "probe_identity:" in line]
    connections = [line for line in probes if "probe_identity: connected" in line]
    answers = [line for line in probes if "probe_identity: frame" in line and "opcode=0x4C" in line]
    destination = f"addr={route.forward}:{mapped}"
    if (mapped == route.tcp or any("client logged in" in line for line in events)
            or len(connections) != 1 or len(answers) != 1 or len(trial["attempts"]) != 1
            or any(destination not in line.split() for line in probes)):
        raise RuntimeError("Expected one new-port identity check without another login")
    attempt = trial["attempts"][0]
    if (attempt["transport"] != "plain" or not attempt.get("helloHex") or not attempt.get("helloAnswerHex")
            or f"local=Some({attempt['serverPeer']})" not in connections[0]):
        raise RuntimeError("Missing the upstream HELLO exchange on the forwarded socket")
    answer = wire.decode_frame_bytes(bytes.fromhex(attempt["helloAnswerHex"]), peer_protocol=True)
    trial["identity"] = verify_callback_identity(
        [answer.evidence("recv")], user_hash=user_hash, client_id=low_id, tcp_port=mapped,
        server=(route.server, route.port),
    )


def _source(result: dict, route: Route, mapped: int) -> dict:
    """Never dial a source until it matches the one private, owned translation."""
    rows = result["sources"]
    expected = int.from_bytes(IPv4Address(route.forward).packed, "little")
    if (len(rows) != 1 or rows[0]["kind"] != "high-id" or rows[0]["client_id"] != expected
            or rows[0]["host"] != route.forward or rows[0]["port"] != mapped or mapped == route.tcp):
        raise RuntimeError("Classic source lookup did not return the promoted forward")
    return rows[0]


def _forward_reader(listener, route: Route, reader: str, deadline: float) -> dict:
    listener.settimeout(max(0.001, deadline - time.monotonic()))
    stream, source = listener.accept()
    with stream:
        if source[0] != reader:
            raise RuntimeError("Unexpected reader at the promoted forward")
        record = {"toDaemon": 0, "fromDaemon": 0}
        with socket.create_connection((route.bridge, route.tcp), source_address=(reader, 0),
                                      timeout=max(0.001, deadline - time.monotonic())) as peer:
            _relay(stream, peer, deadline, record)
        return record


def _read_block(*, listener, route, reader, timeout, user_hash, digest, payload, result):
    """Use a separate classic GETSOURCES reader after the single-client promotion proof."""
    reader_hash = deterministic_user_hash("admission-classic-reader")
    mapped = listener.getsockname()[1]
    with wire.Ed2kWireClient(route.server, route.port, timeout, source_address=(route.bridge, 0)) as observer:
        login = observer.login(
            user_hash=reader_hash, nickname="admission-reader", tcp_port=route.tcp,
            server_flags=wire.SRVCAP_NEWTAGS | wire.SRVCAP_UNICODE | wire.SRVCAP_LARGEFILES,
        )
        lookup = observer.get_sources(file_hash=bytes.fromhex(digest), size=len(payload), obfuscated=False)
        source = result["source"] = _source(lookup, route, mapped)
        result["lookupFrames"] = observer.transcript
        with ThreadPoolExecutor(max_workers=1) as worker:
            forward = worker.submit(_forward_reader, listener, route, reader, time.monotonic() + timeout)
            peer = Ed2kFilePeerObserver(
                source["host"], source["port"], min(5, timeout), source_host=reader,
                user_hash=reader_hash, tcp_port=route.tcp,
            )
            peer.client_id = login["assigned_id"]
            with peer:
                result["readerIdentity"] = verify_callback_identity(
                    peer.transcript, user_hash=user_hash, client_id=source["client_id"], tcp_port=mapped,
                    server=(route.server, route.port),
                )
                if not peer.filename_available(digest) or not peer.start_upload(digest):
                    raise RuntimeError("Promoted reader could not start the fixture upload")
                received = peer.request_range(digest, 0, len(payload))
                if received != payload:
                    raise RuntimeError("Promoted forward returned different file bytes")
                result["transfer"] = {"verifiedBytes": len(received), "md4": digest,
                                      "sha256": hashlib.sha256(received).hexdigest(), "frames": peer.transcript}
            result["readerForward"] = forward.result()


def run_promotion(*, directory, rust_repo, runtime, used, route, reader, control, server_log, timeout, result):
    """Rotate a closed grant only after LowID and publication, without reconnecting."""
    udp = free_lan_udp_port(route.bridge, used)
    mapped = free_lan_port(route.forward, used)
    tcp_key = (TCP_MAPPING, route.tcp)
    grants = {tcp_key: route.tcp, (UDP_MAPPING, udp): udp}
    gateway = NatPmpGateway(route.forward, grants, lease_seconds=12)
    nat = {"network.nat.enabled": True, "network.nat.requireInitialMapping": True,
           "network.nat.backendOrder": [PCP_BACKEND], "network.nat.pcpServerIp": route.bridge}
    initial = result["initial"] = {"case": "closed", "attempts": []}
    promoted = result["promoted"] = {"attempts": []}
    result.update(boundTcp=route.tcp, mappedTcp=mapped, gateway=route.bridge)
    with gateway.serve((route.bridge, SERVICE_PORT), client=route.bridge), _admission_daemon(
        directory=directory, rust_repo=rust_repo, runtime=runtime, route=route, used=used,
        udp=udp, obfuscated=False, timeout=timeout, nat=nat,
    ) as (api, user_hash, digest, payload):
        def snapshot(port, high):
            return _snapshot(api("GET", "/status"), control.list_clients(), route, gateway, port, high)

        start = server_log.stat().st_size
        api("POST", "/servers/operations/connect", {})
        initial.update(wait_for("published LowID at the closed grant", timeout, lambda: snapshot(route.tcp, False)))
        initial["serverEvents"] = _probe_lines(server_log, start)
        _verify_probe(route, initial, False)
        with socket.create_server((route.forward, mapped)) as listener:
            listener.settimeout(timeout)
            gateway.replace_assignment(route.forward, {**grants, tcp_key: mapped})
            _forward(listener, route, user_hash, time.monotonic() + timeout, promoted["attempts"])
            promoted.update(wait_for("matched HighID on the new grant", timeout, lambda: snapshot(mapped, True)))
            # Keep the original log boundary so a relogin between observations cannot disappear.
            promoted["serverEvents"] = _probe_lines(server_log, start)[len(initial["serverEvents"]):]
            result["tcpGrants"] = [asdict(op) for op in gateway.snapshot()[1]
                                   if (op.opcode, op.internal_port) == tcp_key]
            _verify_forward(route, mapped, initial["assignedId"], user_hash, promoted)
            _read_block(listener=listener, route=route, reader=reader, timeout=timeout,
                        user_hash=user_hash, digest=digest, payload=payload, result=result)
        api("POST", "/servers/operations/disconnect")
        wait_for("promotion session retirement", timeout, lambda: True if (
            not api("GET", "/status")["stats"]["ed2kConnected"] and not control.list_clients()) else None)
    promoted["assignedId"] = result["source"]["client_id"]
    result["session"] = _session(directory / "profile" / "logs", route, initial["assignedId"], promoted["assignedId"])
