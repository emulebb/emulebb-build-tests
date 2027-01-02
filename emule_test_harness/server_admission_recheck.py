"""Prove LowID promotion and HighID port changes on the managed upstream server."""

from __future__ import annotations

import hashlib
import re
import socket
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from dataclasses import asdict
from ipaddress import IPv4Address
from itertools import chain
from pathlib import Path

from . import ed2k_wire as wire, rust_ed2k
from .diagnostic_logs import rust_log_fields
from .ed2k_file_observer import Ed2kFilePeerObserver
from .ed2k_server_state_campaign import wait_for
from .live_profiles import deterministic_user_hash
from .nat_live_matrix import PCP_BACKEND
from .nat_pmp_gateway import SERVICE_PORT, TCP_MAPPING, UDP_MAPPING, NatPmpGateway
from .native_server_login import TCP_FIREWALL_RECHECK, verify_callback_identity
from .protocol_parity import load_jsonl
from .rust_upload_soak import free_lan_port, free_lan_udp_port
from .server_admission_campaign import (
    SOURCE_CACHE_SECONDS, Route, _admission_daemon, _forward, _join_assignment, _probe_lines, _relay, _verify_probe,
)


REQUEST = "ED2K requesting selected server TCP recheck"
UPDATE = "ED2K selected server assignment"
ASSIGNED = "ED2K server assigned client_id="
DRIVER = "emulebb_ed2k::ed2k_server::session_driver"
HANDLER = "emulebb_ed2k::ed2k_server::packet_handler"
READER = "admission-reader"
READER_HASH = deterministic_user_hash("admission-classic-reader")


def _session(logs: Path, route: Route, initial_id: int, high_id: int) -> dict:
    """Join the two numeric assignments to one request on the same listener generation."""
    was_low = 0 < initial_id < wire.LOW_ID_CEILING
    if high_id != int.from_bytes(IPv4Address(route.forward).packed, "little") or (
            not was_low and initial_id != high_id):
        raise RuntimeError("Unexpected numeric assignment for the selected exit")
    files = sorted(logs.glob("emulebb-rust*.jsonl"))
    if not files or sum(path.stat().st_size for path in files) > 2_000_000:
        raise RuntimeError("Expected bounded daemon logs for the recheck profile")
    events = []
    for row in chain.from_iterable(map(load_jsonl, files)):
        fields = row.get("fields", {})
        message = fields.get("message", "")
        if ((row.get("target") == HANDLER and (message == UPDATE or message.startswith(ASSIGNED)))
                or (row.get("target") == DRIVER and message == REQUEST)):
            events.append(fields)
    if len(events) != 4 or events[1]["message"] != REQUEST or events[2]["message"] != UPDATE:
        raise RuntimeError("Expected exactly two assignments around one selected-session recheck")
    login, request, update, reply = events
    for event, assigned, high in ((login, initial_id, str(not was_low).lower()), (reply, high_id, "true")):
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
    # A repeated HighID alone cannot confirm a new callback endpoint. Neither
    # HighID case provides the daemon with an independent Kad helper verdict.
    if (request["recheck_count"] != 1 or request["low_id"] is not was_low or update["was_low_id"] is not was_low
            or update["low_id"] is not False or update["listener_updated"] is not was_low
            or (not was_low and any(event.get("independently_verified") is not False for event in (request, update)))):
        raise RuntimeError("Recheck assignment did not preserve the selected listener evidence")
    return {"login": login, "request": request, "update": update, "promoted" if was_low else "repeated": reply}


def _snapshot(status, clients, route: Route, gateway, port: int, high: bool, *, pending=False) -> dict | None:
    """Join the gateway and both live views before moving on to the next stimulus."""
    assignment = _join_assignment(status, clients, route)
    if not assignment or assignment["highId"] is not high or clients[0]["shared_files"] != 1:
        return None
    network = status["network"]["diagnostics"]
    active = gateway.snapshot()[0].get((TCP_MAPPING, route.tcp))
    if not active or active.external_port != port or network["ed2kCallbackRefreshPending"] is not pending:
        return None
    rows = [row for row in network["endpoints"] if row["role"] == "ed2k_peer_tcp"]
    if len(rows) != 1:
        return None
    row = rows[0]
    if (row["localAddress"] != f"{route.bridge}:{route.tcp}" or row["advertisedPort"] != port
            or not row["gatewayGrant"] or row["gatewayGrant"]["externalAddress"] != f"{route.forward}:{port}"):
        return None
    return {**assignment, "listener": row, "publishedFiles": clients[0]["shared_files"],
            "callbackRefreshPending": network["ed2kCallbackRefreshPending"]}


def _verify_forward(route: Route, mapped: int, initial_id: int, user_hash: bytes, trial: dict) -> None:
    """Bind the upstream identity check at the new grant to the established daemon."""
    events = trial["serverEvents"]
    probes = [line for line in events if "probe_identity:" in line]
    connections = [line for line in probes if "probe_identity: connected" in line]
    answers = [line for line in probes if "probe_identity: frame" in line and "opcode=0x4C" in line]
    destination = f"addr={route.forward}:{mapped}"
    if (mapped == route.tcp or any("client logged in" in line or "firewall recheck:" in line for line in events)
            or len(connections) != 1 or len(answers) != 1 or len(trial["attempts"]) != 1
            or any(destination not in line.split() for line in probes)):
        raise RuntimeError("Expected one new-port identity check without another login")
    attempt = trial["attempts"][0]
    if (attempt["transport"] != "plain" or not attempt.get("helloHex") or not attempt.get("helloAnswerHex")
            or f"local=Some({attempt['serverPeer']})" not in connections[0]):
        raise RuntimeError("Missing the upstream HELLO exchange on the forwarded socket")
    answer = wire.decode_frame_bytes(bytes.fromhex(attempt["helloAnswerHex"]), peer_protocol=True)
    trial["identity"] = verify_callback_identity(
        [answer.evidence("recv")], user_hash=user_hash, client_id=initial_id, tcp_port=mapped,
        server=(route.server, route.port),
    )


def _verify_refusal(route: Route, mapped: int, trial: dict) -> None:
    """Require an actual refused probe at B, distinct from silence or a failed login."""
    events = trial["serverEvents"]
    if (trial["attempts"] or len(events) != 2 or "probe_identity: connect failed" not in events[0]
            or f"addr={route.forward}:{mapped}" not in events[0].split()
            or "firewall recheck: identity probe did not verify" not in events[1]
            or f"ip={route.forward}" not in events[1].split() or f"port={mapped}" not in events[1].split()
            or 'reason="connect refused"' not in events[1]):
        raise RuntimeError("Missing the upstream refusal at the new TCP grant")


def _recheck_counts(control) -> dict:
    """Read only upstream's in-session outcomes, including throttles and no-ops."""
    rows = rust_ed2k.admin_request(control.admin_base_url, "/api/block_stats")
    counts = {}
    for row in rows:
        reason = row["reason"]
        if reason.startswith("firewall_recheck_"):
            if reason in counts or type(row["count"]) is not int or row["count"] < 0:
                raise RuntimeError("Invalid upstream recheck counters")
            counts[reason] = row["count"]
    return counts


def _verify_outcome(before: dict, after: dict, outcome: str) -> None:
    key = "firewall_recheck_" + outcome
    if after != {**before, key: before.get(key, 0) + 1}:
        raise RuntimeError(f"Expected exactly one upstream recheck outcome of {outcome}")


def _source(result: dict, route: Route, mapped: int) -> dict:
    """Never dial a source until it matches the one private, owned translation."""
    rows = result["sources"]
    expected = int.from_bytes(IPv4Address(route.forward).packed, "little")
    if (len(rows) != 1 or rows[0]["kind"] != "high-id" or rows[0]["client_id"] != expected
            or rows[0]["host"] != route.forward or rows[0]["port"] != mapped or mapped == route.tcp):
        raise RuntimeError("Classic source lookup did not return the expected forward")
    return rows[0]


def _cache_state(control) -> dict:
    data = control.stats()["data"]
    keys = ("get_sources_total", "get_sources_cache_hits", "gs_cache_expired", "gs_cache_ttl")
    if any(type(data.get(key)) is not int or data[key] < 0 for key in keys):
        raise RuntimeError("Missing upstream source cache counters")
    return {key: data[key] for key in keys}


def _lookups(observer, control, route, port, digest, size, trial, *, cached_first):
    """Prove how the server served each reply instead of inferring cache hits from equal bytes."""
    samples = trial["sourceCache"] = [_cache_state(control)]
    for label, hit in (("source", cached_first), ("cachedSource", True)):
        lookup = observer.get_sources(file_hash=bytes.fromhex(digest), size=size, obfuscated=False)
        trial[label] = _source(lookup, route, port)
        previous = samples[-1]
        current = _cache_state(control)
        samples.append(current)
        if (current["get_sources_total"] != previous["get_sources_total"] + 1
                or current["get_sources_cache_hits"] != previous["get_sources_cache_hits"] + int(hit)
                or current["gs_cache_expired"] != previous["gs_cache_expired"]
                or current["gs_cache_ttl"] != SOURCE_CACHE_SECONDS):
            raise RuntimeError("Unexpected source cache hit, expiry or unrelated lookup")


def _reader_events(route, login, events):
    """Only the classic reader may log in between the daemon's original assignment and recheck."""
    reader = {"case": "closed", "attempts": [], "highId": False, "serverEvents": events}
    _verify_probe(route, reader, False)
    if (reader["assignedId"] != login["assigned_id"]
            or not any("client logged in" in line and f"nick={READER}" in line.split() for line in events)):
        raise RuntimeError("Upstream reader login does not match the independent observer")
    return reader


def _forward_reader(listener, route: Route, reader: str, deadline: float) -> dict:
    listener.settimeout(max(0.001, deadline - time.monotonic()))
    stream, source = listener.accept()
    with stream:
        if source[0] != reader:
            raise RuntimeError("Unexpected reader at the selected forward")
        record = {"toDaemon": 0, "fromDaemon": 0, "port": stream.getsockname()[1]}
        with socket.create_connection((route.bridge, route.tcp), source_address=(reader, 0),
                                      timeout=max(0.001, deadline - time.monotonic())) as peer:
            _relay(stream, peer, deadline, record)
        return record


@contextmanager
def _classic_reader(route, timeout, result):
    """Use the observer's actual login assignment for its subsequent peer HELLO."""
    with wire.Ed2kWireClient(route.server, route.port, timeout, source_address=(route.bridge, 0)) as observer:
        result["lookupFrames"] = observer.transcript
        result["readerLogin"] = observer.login(
            user_hash=READER_HASH, nickname=READER, tcp_port=route.tcp,
            server_flags=wire.SRVCAP_NEWTAGS | wire.SRVCAP_UNICODE | wire.SRVCAP_LARGEFILES,
        )
        yield observer


def _transfer(*, listener, route, reader, timeout, user_hash, digest, payload, result, advertised):
    """Dial the returned source, verifying the daemon's current HELLO grant separately."""
    source = result["source"]
    if listener.getsockname() != (source["host"], source["port"]):
        raise RuntimeError("Reader forward does not match the returned source")
    with ThreadPoolExecutor(max_workers=1) as worker:
        forward = worker.submit(_forward_reader, listener, route, reader, time.monotonic() + timeout)
        peer = Ed2kFilePeerObserver(
            source["host"], source["port"], min(5, timeout), source_host=reader,
            user_hash=READER_HASH, tcp_port=route.tcp,
        )
        peer.client_id = result["readerLogin"]["assigned_id"]
        with peer:
            result["readerIdentity"] = verify_callback_identity(
                peer.transcript, user_hash=user_hash, client_id=source["client_id"], tcp_port=advertised,
                server=(route.server, route.port),
            )
            if not peer.filename_available(digest) or not peer.start_upload(digest):
                raise RuntimeError("Classic reader could not start the fixture upload")
            received = peer.request_range(digest, 0, len(payload))
            if received != payload:
                raise RuntimeError("Selected forward returned different file bytes")
            result["transfer"] = {"verifiedBytes": len(received), "md4": digest,
                                  "sha256": hashlib.sha256(received).hexdigest(), "frames": peer.transcript}
        result["readerForward"] = forward.result()


def _read_block(*, listener, route, reader, timeout, user_hash, digest, payload, result):
    """Use a separate classic GETSOURCES reader after the single-client promotion proof."""
    mapped = listener.getsockname()[1]
    with _classic_reader(route, timeout, result) as observer:
        lookup = observer.get_sources(file_hash=bytes.fromhex(digest), size=len(payload), obfuscated=False)
        result["source"] = _source(lookup, route, mapped)
        _transfer(listener=listener, route=route, reader=reader, timeout=timeout, user_hash=user_hash,
                  digest=digest, payload=payload, result=result, advertised=mapped)


@contextmanager
def _mapped_daemon(*, directory, rust_repo, runtime, used, route, control, timeout, result, initial_port):
    """Own a short renewable mapping and retain its TCP history until the session retires."""
    udp = free_lan_udp_port(route.bridge, used)
    mapped = free_lan_port(route.forward, used)
    tcp_key = (TCP_MAPPING, route.tcp)
    grants = {tcp_key: initial_port, (UDP_MAPPING, udp): udp}
    gateway = NatPmpGateway(route.forward, grants, lease_seconds=12)
    nat = {"network.nat.enabled": True, "network.nat.requireInitialMapping": True,
           "network.nat.backendOrder": [PCP_BACKEND], "network.nat.pcpServerIp": route.bridge}
    result.update(boundTcp=route.tcp, initialTcp=initial_port, mappedTcp=mapped, gateway=route.bridge)
    with gateway.serve((route.bridge, SERVICE_PORT), client=route.bridge), _admission_daemon(
        directory=directory, rust_repo=rust_repo, runtime=runtime, route=route, used=used,
        udp=udp, obfuscated=False, timeout=timeout, nat=nat,
    ) as (api, user_hash, digest, payload):
        def rotate():
            gateway.replace_assignment(route.forward, {**grants, tcp_key: mapped})

        try:
            yield api, user_hash, digest, payload, gateway, mapped, rotate
        finally:
            result["tcpGrants"] = [asdict(op) for op in gateway.snapshot()[1]
                                   if (op.opcode, op.internal_port) == tcp_key]
        api("POST", "/servers/operations/disconnect")
        wait_for("recheck session retirement", timeout, lambda: True if (
            not api("GET", "/status")["stats"]["ed2kConnected"] and not control.list_clients()) else None)


def run_promotion(*, directory, rust_repo, runtime, used, route, reader, control, server_log, timeout, result):
    """Rotate a closed grant only after LowID and publication, without reconnecting."""
    initial = result["initial"] = {"case": "closed", "attempts": []}
    promoted = result["promoted"] = {"attempts": []}
    with _mapped_daemon(
        directory=directory, rust_repo=rust_repo, runtime=runtime, used=used, route=route,
        control=control, timeout=timeout, result=result, initial_port=route.tcp,
    ) as (api, user_hash, digest, payload, gateway, mapped, rotate):
        def snapshot(port, high):
            return _snapshot(api("GET", "/status"), control.list_clients(), route, gateway, port, high)

        start = server_log.stat().st_size
        api("POST", "/servers/operations/connect", {})
        initial.update(wait_for("published LowID at the closed grant", timeout, lambda: snapshot(route.tcp, False)))
        initial["serverEvents"] = _probe_lines(server_log, start)
        _verify_probe(route, initial, False)
        with socket.create_server((route.forward, mapped)) as listener:
            listener.settimeout(timeout)
            rotate()
            _forward(listener, route, user_hash, time.monotonic() + timeout, promoted["attempts"])
            promoted.update(wait_for("matched HighID on the new grant", timeout, lambda: snapshot(mapped, True)))
            # Keep the original log boundary so a relogin between observations cannot disappear.
            promoted["serverEvents"] = _probe_lines(server_log, start)[len(initial["serverEvents"]):]
            _verify_forward(route, mapped, initial["assignedId"], user_hash, promoted)
            _read_block(listener=listener, route=route, reader=reader, timeout=timeout,
                        user_hash=user_hash, digest=digest, payload=payload, result=result)
    promoted["assignedId"] = result["source"]["client_id"]
    result["session"] = _session(directory / "profile" / "logs", route, initial["assignedId"], promoted["assignedId"])


def run_rotation(*, directory, rust_repo, runtime, used, route, reader, control, server_log, timeout, result, accept):
    """Keep one HighID and one classic reader while upstream verifies or refuses a new port."""
    logs = directory / "profile" / "logs"
    original = free_lan_port(route.forward, used)
    initial = result["initial"] = {"case": "open", "attempts": []}
    repeated = result["repeated"] = {"attempts": []}
    outcome = "port_changed" if accept else "port_refused"
    with (
        _mapped_daemon(
            directory=directory, rust_repo=rust_repo, runtime=runtime, used=used, route=route,
            control=control, timeout=timeout, result=result, initial_port=original,
        ) as (api, user_hash, digest, payload, gateway, mapped, rotate),
        socket.create_server((route.forward, original)) as old,
        socket.socket() as new,
    ):
        # Keep A reachable in both cases. Reserving B without listening makes
        # the negative control a real refusal, not an answer from a substitute.
        old.settimeout(timeout)
        new.bind((route.forward, mapped))
        if accept:
            new.listen()
            new.settimeout(timeout)
        start = server_log.stat().st_size
        result["countersBefore"] = _recheck_counts(control)
        api("POST", "/servers/operations/connect", {})
        _forward(old, route, user_hash, time.monotonic() + timeout, initial["attempts"])
        initial.update(wait_for("published HighID at the original grant", timeout, lambda: _snapshot(
            api("GET", "/status"), control.list_clients(), route, gateway, original, True,
        )))
        initial["serverEvents"] = _probe_lines(server_log, start)
        _verify_probe(route, initial, False, advertised_port=original)

        def repeated_assignment():
            # A live grant and HighID alone are already visible before IDCHANGE.
            if not any(rust_log_fields(logs, {}, target=HANDLER, messages=(UPDATE,))):
                return None
            clients = control.list_clients()
            readers = [row for row in clients if row["client_name"] == READER]
            if (len(clients) != 2 or len(readers) != 1 or readers[0]["high_id"] is not False
                    or readers[0]["ip"] != route.bridge or readers[0]["shared_files"] != 0):
                raise RuntimeError("Unexpected server clients during the selected-session recheck")
            publisher = [row for row in clients if row["client_name"] != READER]
            return _snapshot(api("GET", "/status"), publisher, route, gateway, mapped, True, pending=True)

        with _classic_reader(route, timeout, result) as observer:
            started = time.monotonic()
            _lookups(observer, control, route, original, digest, len(payload), initial, cached_first=False)
            prefix = _probe_lines(server_log, start)
            if prefix[:len(initial["serverEvents"])] != initial["serverEvents"]:
                raise RuntimeError("The upstream reader log lost the daemon's original login")
            result["reader"] = _reader_events(route, result["readerLogin"], prefix[len(initial["serverEvents"]):])
            rotate()
            if accept:
                _forward(new, route, user_hash, time.monotonic() + timeout, repeated["attempts"])
            repeated.update(wait_for("same-session HighID reply after rotation", timeout, repeated_assignment))
            _lookups(observer, control, route, mapped if accept else original, digest, len(payload), repeated,
                     cached_first=not accept)
            if (time.monotonic() - started >= SOURCE_CACHE_SECONDS
                    or initial["sourceCache"][-1] != repeated["sourceCache"][0]):
                raise RuntimeError("Lost the warm source cache boundary during recheck")
            # On refusal, GETSOURCES still points to A while the daemon's
            # peer HELLO advertises the gateway grant B. Test both observations.
            result["source"] = repeated["cachedSource"]
            _transfer(listener=new if accept else old, route=route, reader=reader, timeout=timeout,
                      user_hash=user_hash, digest=digest, payload=payload, result=result, advertised=mapped)

    events = _probe_lines(server_log, start)
    if events[:len(prefix)] != prefix:
        raise RuntimeError("The upstream recheck log lost its original login boundary")
    repeated["serverEvents"] = events[len(prefix):]
    if accept:
        _verify_forward(route, mapped, initial["assignedId"], user_hash, repeated)
    else:
        _verify_refusal(route, mapped, repeated)
    result["countersAfter"] = _recheck_counts(control)
    _verify_outcome(result["countersBefore"], result["countersAfter"], outcome)
    repeated["assignedId"] = result["source"]["client_id"]
    result["session"] = _session(logs, route, initial["assignedId"], repeated["assignedId"])
    result["serverOutcome"] = outcome
