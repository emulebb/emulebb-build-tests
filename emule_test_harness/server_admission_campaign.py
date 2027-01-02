"""Compare upstream hairpin identity probes against one isolated Rust peer listener."""

from __future__ import annotations

import hashlib
import os
import re
import secrets
import socket
import time
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
from ipaddress import IPv4Address
from pathlib import Path
from select import select

from . import ed2k_server, ed2k_wire as wire, rust_client, rust_ed2k, rust_local_ed2k as rest
from .diagnostic_logs import rust_log_fields
from .ed2k_file_observer import Ed2kFilePeerObserver
from .ed2k_server_state_campaign import (
    FILE_NAME, StateCampaignFailure, _managed_bridge, choose_server_ports, wait_for,
)
from .lan_ip_pool import LanIpPool
from .live_profiles import deterministic_user_hash
from .native_server_login import receive_frame
from .paths import get_workspace_output_root
from .rust_metadata import seed_local_user_hash
from .rust_upload_soak import free_lan_port, free_lan_port_with_udp_offset, free_lan_udp_port
from .scripted_actions import _md4_digest


CAP = 2
# The daemon validates all three dependent limits against maxConnections.
# Pin them even when a current default already happens to fit the fixture.
LIMITS = {
    "network.connections.maxConnections": CAP,
    "network.connections.maxHalfOpenConnections": CAP,
    "transfers.maxParallelDownloadPeers": CAP,
    "transfers.upload.baseSlots": 1,
    "transfers.upload.elasticPercent": 0,
}
LISTENER = "emulebb_ed2k::ed2k_tcp::listener"
LOOPBACK = "127.0.0.1"
SOURCE_CACHE_SECONDS = 120


@dataclass(frozen=True)
class Route:
    server: str
    port: int
    bridge: str
    forward: str
    tcp: int

    @property
    def destination(self) -> str:
        return f"{self.forward}:{self.tcp}"


def _opening(stream, route: Route, deadline: float, record: dict) -> bytes:
    """Read the actual opening before a saturated daemon can reset its side."""
    stream.settimeout(max(0.001, deadline - time.monotonic()))
    if stream.recv(1, socket.MSG_PEEK) == bytes([wire.PROTO_EDONKEY]):
        raw, hello = receive_frame(stream, deadline)
        _, port, _ = wire.decode_browse_requester(hello.payload)
        if (hello.opcode != wire.OP_HELLO or port != route.port
                or hello.payload[17:21] != IPv4Address(route.forward).packed
                or b"ed2k-server-probe" not in hello.payload):
            raise RuntimeError("Unexpected upstream identity HELLO")
        record.update(transport="plain", helloHex=raw.hex())
        return raw
    # The pinned server sends a fixed 12-byte opener and waits for the peer.
    # Only upstream can attest the encrypted HELLO and answer.
    with stream.makefile("rb") as reader:
        opening = reader.read(12)
    if len(opening) != 12:
        raise RuntimeError("Truncated upstream obfuscation opener")
    record.update(transport="obfuscated", openingBytes=12)
    return opening


def _plain_answer(raw: bytes, user_hash: bytes, tcp: int) -> str:
    """Allow eMule info ahead of HELLOANSWER and verify the returned identity."""
    while len(raw) >= 6:
        size = 5 + int.from_bytes(raw[1:5], "little")
        frame = wire.decode_frame_bytes(raw[:size], peer_protocol=True)
        if (frame.marker, frame.opcode) == (wire.PROTO_EDONKEY, wire.OP_HELLOANSWER):
            if frame.payload[:16] != user_hash or wire.decode_hello_answer_ports(frame)[0] != tcp:
                raise RuntimeError("Forward reached the wrong Rust peer")
            return raw[:size].hex()
        raw = raw[size:]
    raise RuntimeError("Peer replied without a complete identity answer")


RELIEF_SECONDS = 0.3


def _release_one(peer, holders: list, record: dict) -> None:
    """The original forward must stay open until one real holder leaves."""
    started = time.monotonic()
    if len(holders) != CAP or select([peer], [], [], RELIEF_SECONDS)[0]:
        raise RuntimeError("Probe replied or closed before one slot was released")
    holders.pop().client.close()
    record["heldBeforeReleaseMs"] = round(1000 * (time.monotonic() - started))
    record["remainingOrdinaryPeers"] = len(holders)


def _relay(probe, peer, deadline: float, record: dict, *, reply: bytearray | None = None) -> None:
    """Relay only the accepted socket pair under one time and byte budget."""
    while True:
        ready, _, _ = select([peer, probe], [], [], max(0, deadline - time.monotonic()))
        if not ready or time.monotonic() >= deadline:
            raise TimeoutError("Forwarded exchange did not finish")
        sender = ready[0]
        chunk = sender.recv(4096)
        if not chunk:
            return
        if record["fromDaemon"] + record["toDaemon"] + len(chunk) > 65536:
            raise RuntimeError("Oversized forwarded exchange")
        receiver = probe if sender is peer else peer
        receiver.settimeout(max(0.001, deadline - time.monotonic()))
        if sender is peer:
            if reply is not None:
                reply.extend(chunk)
            record["fromDaemon"] += len(chunk)
        else:
            record["toDaemon"] += len(chunk)
        receiver.sendall(chunk)


def _forward(listener, route: Route, user_hash: bytes, deadline: float, attempts: list, *, release=None) -> None:
    """Forward one upstream callback only to the profile's private bridge endpoint."""
    probe, source = listener.accept()
    with probe:
        if source[0] != route.server or len(attempts) >= 2:
            raise RuntimeError("Unexpected probe origin or excess identity attempts")
        record = {"serverPeer": f"{source[0]}:{source[1]}", "toDaemon": 0, "fromDaemon": 0}
        attempts.append(record)
        opening = _opening(probe, route, deadline, record)
        reply = bytearray()
        with socket.create_connection((route.bridge, route.tcp), source_address=(route.bridge, 0),
                                      timeout=max(0.001, deadline - time.monotonic())) as peer:
            record["daemonPeer"] = f"{route.bridge}:{peer.getsockname()[1]}"
            try:
                peer.sendall(opening)
                record["toDaemon"] = len(opening)
                if release is not None:
                    _release_one(peer, release, record)
                _relay(probe, peer, deadline, record, reply=reply)
            except (ConnectionResetError, ConnectionAbortedError, BrokenPipeError) as exc:
                record["streamError"] = type(exc).__name__
        if reply and record["transport"] == "plain":
            record["helloAnswerHex"] = _plain_answer(bytes(reply), user_hash, listener.getsockname()[1])


def _probe_lines(path: Path, offset: int) -> list[str]:
    with path.open("rb") as stream:
        stream.seek(offset)
        chunk = stream.read(262145)
    if len(chunk) > 262144:
        raise RuntimeError("Unexpected upstream log volume for one isolated login")
    lines = re.sub(r"\x1b\[[0-9;]*m", "", chunk.decode("utf-8", "replace")).splitlines()
    return [line for line in lines if any(text in line for text in
            ("probe_identity:", "hairpin:", "client logged in", "firewall recheck:"))]


def _verify_probe(route: Route, trial: dict, obfuscated: bool, *, advertised_port: int | None = None) -> None:
    """Join this login's private endpoint, identity handshake and actual ID verdict."""
    lines = trial["serverEvents"]
    attempts = trial["attempts"]
    high = trial["highId"]
    logins = [line for line in lines if "client logged in" in line]
    match = re.search(r"\bid=(\d+)\b", logins[0]) if len(logins) == 1 else None
    if (not match or f"ip={route.bridge} " not in logins[0]
            or f"high_id={str(high).lower()}" not in logins[0]):
        raise RuntimeError("Missing or inconsistent upstream login assignment")
    assigned = trial["assignedId"] = int(match.group(1))
    expected = int.from_bytes(IPv4Address(route.forward).packed, "little")
    if (high and assigned != expected) or (not high and not 0 < assigned < wire.LOW_ID_CEILING):
        raise RuntimeError("Wrong numeric ID for the upstream assignment")
    probes = [line for line in lines if "probe_identity:" in line]
    destination = f"addr={route.forward}:{advertised_port or route.tcp}"
    if not probes or any(destination not in line.split() for line in probes):
        raise RuntimeError("Missing or misdirected upstream identity probe")
    connected = [line for line in probes if "probe_identity: connected" in line]
    if len(connected) != len(attempts) or any(
            f"local=Some({attempt['serverPeer']})" not in event for attempt, event in zip(attempts, connected)):
        raise RuntimeError("Forwarded streams do not match the upstream probes")
    trial["helloCompleted"] = any("probe_identity: frame" in line and "opcode=0x4C" in line for line in probes)
    if trial["case"] == "closed":
        if (attempts or high or not any("connect failed" in line for line in probes)
                or not any("connect refused" in line for line in lines)):
            raise RuntimeError("Expected a refused connection and LowID at the closed forward")
        return
    transports = [attempt["transport"] for attempt in attempts]
    wanted = ["obfuscated" if obfuscated else "plain"]
    if obfuscated and any("retrying in the clear" in line for line in lines):
        wanted.append("plain")
    if transports != wanted or obfuscated != any("sent obfuscated handshake" in line for line in probes):
        raise RuntimeError("Unexpected probe transport or unobserved fallback")
    if trial["case"] == "transient" and (
        not high or len(attempts) != 1 or attempts[0].get("remainingOrdinaryPeers") != CAP - 1
        or attempts[0].get("heldBeforeReleaseMs", 0) < int(1000 * RELIEF_SECONDS) - 1
    ):
        raise RuntimeError("Slot release did not recover the original probe")
    verified = any("hairpin: client verified" in line for line in lines)
    if high:
        if (not verified or not trial["helloCompleted"] or not attempts[-1]["fromDaemon"]
                or (transports[-1] == "plain" and not attempts[-1].get("helloAnswerHex"))
                or (transports[-1] == "obfuscated" and not any("handshake accepted" in line for line in probes))):
            raise RuntimeError("HighID lacks a completed upstream identity check")
    elif (trial["case"] != "saturated" or verified or trial["helloCompleted"]
          or any(attempt["fromDaemon"] for attempt in attempts)
          or not any("hairpin: no verified answer" in line for line in lines)):
        raise RuntimeError("Unexpected LowID without a rejected probe at the peer cap")


def _join_assignment(status: dict, clients: list, route: Route) -> dict | None:
    if len(clients) > 1:
        raise RuntimeError("Unexpected additional client on the isolated server")
    selected = status["servers"]["currentServer"]
    if not clients or not selected or not status["stats"]["ed2kConnected"]:
        return None
    high = clients[0]["high_id"]
    if (type(high) is not bool or clients[0]["ip"] != (route.forward if high else route.bridge)
            or (selected["address"], selected["port"]) != (route.server, route.port)):
        raise RuntimeError("Unexpected peer or selected server")
    state = "high" if high else "low"
    network = status["network"]["diagnostics"]
    if (selected["current"] is not True or status["servers"]["connected"] is not True
            or status["stats"]["ed2kHighId"] is not high or status["servers"]["ed2kIdState"] != state
            or network["ed2kServerVerdict"] != state + "_id"):
        return None
    return {"highId": high, "adminIp": clients[0]["ip"], "daemonIdState": state}


def _check_rejections(profile: Path, trial: dict) -> None:
    """An EOF alone does not prove the daemon accepted the socket and hit its cap."""
    for attempt in trial["attempts"]:
        message = f"refusing inbound eD2k connection from {attempt['daemonPeer']}: at concurrent-connection cap"
        records = list(rust_log_fields(profile / "logs", {}, target=LISTENER, messages=(message,)))
        attempt["capRefused"] = len(records) == 1
        if not trial["highId"] and not attempt["capRefused"]:
            raise RuntimeError("LowID lacks a daemon cap rejection for this forwarded socket")
        if attempt["capRefused"] and attempt["fromDaemon"]:
            raise RuntimeError("A refused socket also answered the identity probe")


def _trial(*, name, route, listener, user_hash, control, server_log, api, timeout, mode, holders, digest, payload):
    trial = {"case": name, "attempts": [], "ordinaryPeers": len(holders)}
    mode["trials"].append(trial)
    if len(holders) != (CAP if name in {"saturated", "transient"} else 0):
        raise RuntimeError("Wrong number of admitted ordinary peers")
    if not all(peer.filename_available(digest) for peer in holders):
        raise RuntimeError("Ordinary peer did not complete its pre-login exchange")
    start = server_log.stat().st_size
    deadline = time.monotonic() + timeout
    api("POST", "/servers/operations/connect", {})

    def observe():
        if listener and select([listener], [], [], 0.05)[0]:
            _forward(listener, route, user_hash, deadline, trial["attempts"],
                     release=holders if name == "transient" else None)
            return None
        result = _join_assignment(api("GET", "/status"), control.list_clients(), route)
        if result:
            trial["serverEvents"] = _probe_lines(server_log, start)
            if any("client logged in" in line for line in trial["serverEvents"]):
                return result
        return None

    trial.update(wait_for("upstream assignment and selected Rust server", deadline - time.monotonic(), observe))
    _verify_probe(route, trial, mode["obfuscation"])
    if holders:
        if not all(peer.filename_available(digest) for peer in holders):
            raise RuntimeError("Server login displaced an ordinary peer")
        # A block on this existing ordinary session proves continued service.
        # The identity probe itself never requests any file data.
        if not holders[0].start_upload(digest) or holders[0].request_range(digest, 0, len(payload)) != payload:
            raise RuntimeError("The original ordinary peer did not receive the fixture")
        trial["ordinaryTransfer"] = {"verifiedBytes": len(payload), "md4": digest}
    api("POST", "/servers/operations/disconnect")
    wait_for("server session retirement", timeout, lambda: True if (
        not api("GET", "/status")["stats"]["ed2kConnected"] and not control.list_clients()) else None)


@contextmanager
def _admission_daemon(*, directory, rust_repo, runtime, route, used, udp, obfuscated, timeout, nat=None):
    """Own one isolated listener, authenticated controller and published fixture."""
    directory.mkdir()
    management = free_lan_port(LOOPBACK, used)
    base = f"http://{LOOPBACK}:{management}"
    key = secrets.token_hex(32)
    profile = directory / "profile"
    user_hash = deterministic_user_hash(f"server-admission-{directory.name}")
    required = {**LIMITS, "security.obfuscationEnabled": obfuscated, **(nat or {})}
    rust_client.write_rust_profile(
        profile, rust_repo=rust_repo, rest_addr=LOOPBACK, rest_port=management, api_key=key,
        server_endpoint=f"{route.server}:{route.port}", replace_servers=True, local_only_discovery=True,
        settings={
            "network.ed2kEnabled": True, "network.servers.autoReconnect": False,
            "network.p2p.bindIp": route.bridge, "network.p2p.tcpPort": route.tcp,
            "network.p2p.udpPort": udp, **required,
            "security.vpnGuard.mode": "off", "sharing.scanOnStartup": False,
        },
    )
    seed_local_user_hash(profile / rust_client.RUST_PROFILE_METADATA_FILE, user_hash)

    def api(method, path, body=None):
        return rest.request_json(base, method, "/api/v1" + path, key, body, timeout_seconds=min(timeout, 10))

    with ExitStack() as resources:
        log_path = directory / "daemon.log"
        log = resources.enter_context(log_path.open("x", encoding="utf-8"))
        filters = f"info,{LISTENER}=debug"
        if nat:
            filters += ",emulebb_ed2k::ed2k_server::packet_handler=debug"
        process = rust_client.spawn_rust_daemon(
            Path(runtime["executable"]), profile, output_handle=log,
            env=dict(os.environ, RUST_LOG=filters),
        )
        resources.callback(rust_client.stop_process_tree, process)
        rest.wait_for_rest_ready(base, process, log_path, key, timeout)
        settings = api("GET", "/settings")["effective"]
        for path, expected in required.items():
            actual = settings
            for part in path.split("."):
                actual = actual[part]
            if type(actual) is not type(expected) or actual != expected:
                raise RuntimeError(f"The daemon did not apply the admission fixture setting {path}")
        share = directory / "share"
        share.mkdir()
        # Each mapped session needs its own source list and cold cache on the shared server.
        seed = f"admission {directory.name}".encode() if nat else b"admission ordinary peer"
        payload = hashlib.shake_256(seed).digest(1024)
        (share / FILE_NAME).write_bytes(payload)
        digest = _md4_digest(payload).hex()
        shared = rest.publish_shared_tree(base, key, root=share, file_name=FILE_NAME, timeout_seconds=timeout)
        if shared["sharedFiles"]["matched"]["hash"].lower() != digest:
            raise RuntimeError("Unexpected shared fixture identity")

        yield api, user_hash, digest, payload
        api("POST", "/app/shutdown", {"confirmShutdown": True})
        if process.wait(timeout=timeout) != 0:
            raise RuntimeError("Admission daemon did not shut down cleanly")


def _run_mode(*, directory, rust_repo, runtime, route, sources, used, control, server_log, mode, timeout):
    mode.update(listener=f"{route.bridge}:{route.tcp}", forward=route.destination, maxConnections=CAP)
    with _admission_daemon(
        directory=directory, rust_repo=rust_repo, runtime=runtime, route=route, used=used,
        udp=free_lan_udp_port(route.bridge, used), obfuscated=mode["obfuscation"], timeout=timeout,
    ) as (api, user_hash, digest, payload):
        def login(name, listener=None, holders=()):
            _trial(name=name, route=route, listener=listener, user_hash=user_hash, control=control,
                   server_log=server_log, api=api, timeout=timeout, mode=mode, holders=holders,
                   digest=digest, payload=payload)

        with socket.create_server((route.forward, route.tcp)) as listener:
            login("below-cap", listener)
            # Server-only disconnect leaves the same Rust peer listener running.
            with ExitStack() as peers:
                holders = [peers.enter_context(Ed2kFilePeerObserver(
                    route.bridge, route.tcp, timeout_seconds=min(timeout, 10), source_host=source,
                    user_hash=deterministic_user_hash(f"ordinary-peer-{index}"), tcp_port=4700 + index,
                )) for index, source in enumerate(sources)]
                login("saturated", listener, holders)
                # Keep the second ordinary peer across the next login. Release
                # the first (already served) peer only after forwarding HELLO.
                login("transient", listener, holders[::-1])
            login("released", listener)
        login("closed")
    for trial in mode["trials"]:
        _check_rejections(directory / "profile", trial)
    mode["falseLowIdObserved"] = not mode["trials"][1]["highId"]
    mode["transientPressureRecovered"] = mode["trials"][2]["highId"]


def execute_server_admission(rust_repo: Path, directory: Path, timeout: float, revision: str) -> dict:
    """Run entirely from verified local stages without fetching, building or discovering peers."""
    report = {"catalogClaims": [], "modes": []}
    try:
        if os.name != "nt":
            raise RuntimeError("Admission control requires the managed Windows/WSL bridge")
        runtime = report["runtime"] = rust_client.verified_runtime_stage(rust_repo, get_workspace_output_root())
        exe = rust_ed2k.resolve_server_exe(None)
        receipt = rust_ed2k.verify_server_stage(exe, exe.parent.parent / "build-receipt.json")
        if not rust_ed2k.is_current_server_source(receipt) or receipt["sourceRevision"] != revision:
            raise RuntimeError("The staged server does not match the requested managed upstream tip")
        report["serverBuild"] = receipt
        directory.mkdir(parents=True)
        port, admin = choose_server_ports()
        host, _ = ed2k_server.resolve_managed_server_windows_route()
        bridge = _managed_bridge(host, port)
        report.update(selectedServer=f"{host}:{port}", reverseSource=bridge, sameSourceAsServer=False)
        admin_base = f"http://{LOOPBACK}:{admin}"
        log = directory / "server.log"
        config = directory / "server.toml"
        distribution = os.environ.get(rust_ed2k.RUST_ED2K_WSL_DISTRIBUTION_ENV, "").strip() or None
        used = {port, port + 4, admin}
        with ExitStack() as resources:
            pool = resources.enter_context(LanIpPool(
                bridge, prefix_length=32, candidate_network="192.0.2.0/24", first_octet4=241, last_octet4=250,
            ))
            alias, *sources = pool.acquire(1 + CAP, probe_lan=False)
            # The ordinary upstream public-client check is only a bare TCP connect.
            # Its private-client hairpin path requires a matching HELLO identity.
            rust_ed2k.build_server_config(
                config, ed2k_port=port, admin_port=admin, listen_address=host,
                advertised_address=alias, hairpin_lan_clients=True, protocol_obfuscation=True,
                get_sources_cache_seconds=SOURCE_CACHE_SECONDS,
            )
            process = rust_ed2k.start_wsl_managed_executable(
                exe, ["--config", rust_ed2k.wsl_path(config, distribution)], log, directory / "server.pid",
                distribution=distribution, rust_log=(
                    "info,ed2k_server::server::highid_probe=debug,ed2k_server::server::login=debug,"
                    "ed2k_server::server::firewall_recheck=debug"
                ),
            )
            resources.callback(rust_ed2k.stop_process, process)
            rust_ed2k.wait_for_admin_health(admin_base, process, timeout)
            control = ed2k_server.ed2k_server_control(admin_base, "unused")
            for name, obfuscated in (("plain", False), ("obfuscated", True)):
                route = Route(host, port, bridge, alias, free_lan_port_with_udp_offset(bridge, used))
                mode = {"obfuscation": obfuscated, "trials": []}
                report["modes"].append(mode)
                _run_mode(directory=directory / name, rust_repo=rust_repo, runtime=runtime,
                          route=route, sources=sources, used=used, control=control, server_log=log,
                          mode=mode, timeout=timeout)
            from .server_admission_recheck import run_promotion, run_rotation

            for case, run, options in (
                ("promotion", run_promotion, {}),
                ("highIdPortChanged", run_rotation, {"accept": True}),
                ("highIdPortRefused", run_rotation, {"accept": False}),
            ):
                report[case] = {}
                run(
                    directory=directory / case, rust_repo=rust_repo, runtime=runtime, used=used,
                    route=Route(host, port, bridge, alias, free_lan_port_with_udp_offset(bridge, used)),
                    reader=sources[0], control=control, server_log=log, timeout=timeout, result=report[case],
                    **options,
                )
        return report
    except Exception as exc:
        raise StateCampaignFailure(exc, report) from exc
