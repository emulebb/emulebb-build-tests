"""Qualify an automatically selected UPnP TCP port across isolated Linux daemon restarts.

The reader retains the first login endpoint. The router owns all translations.
The scripted server reports the source address on its socket and independent
Kad reporters must reach the listener again on every boot.
"""

from __future__ import annotations

import hashlib
import secrets
import signal
import socket
import sqlite3
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, closing
from dataclasses import dataclass
from itertools import pairwise
from pathlib import Path

from . import (
    diag_event_runs, ed2k_wire as wire, kad_nodes, native_kad_interop as native, native_kad_nat as nat,
    native_server_login, rust_client, rust_local_ed2k as rest, rust_metadata,
)
from .buddy_callback_probe import _kad_uint128_wire_bytes as wire_id
from .ed2k_file_observer import Ed2kFilePeerObserver
from .live_profiles import deterministic_user_hash
from .native_kad_rendezvous import ReachabilityReporter
from .port_restart_gateway import READER, Gateway, open_gateway
from .scripted_actions import _md4_digest

TCP, UDP, FIRST = 4662, 4672, 41327
REPORTERS = tuple(f"10.66.0.{i}" for i in range(2, 12))
REST_PORT = 20117
BASE = f"http://127.0.0.1:{REST_PORT}"
NAME = "port-restart.bin"
PAYLOAD = hashlib.shake_256(b"emulebb UPnP restart").digest(4096)
LOOKUP = "GetSpecificPortMappingEntry"
ADD, RESERVE, DELETE = "AddPortMapping", "AddAnyPortMapping", "DeletePortMapping"


@dataclass(frozen=True)
class Boot:
    name: str
    port: int
    kill: bool = False


BOOTS = (
    Boot("cold", FIRST), Boot("clean", FIRST, kill=True), Boot("abrupt", FIRST),
    Boot("changed-router", FIRST + 1, kill=True), Boot("occupied", FIRST + 2),
)


def _grants(boot: Boot, events: list[dict], previous: list[dict]) -> dict:
    """Prove the initial SOAP choice, matching readback and ownership on release."""
    methods = {event["method"] for event in events}
    if not {"M-SEARCH", "GetStatusInfo", "GetExternalIPAddress"} <= methods:
        raise ValueError("Missing automatic IGD discovery or connected WAN observations")
    identities = {row["uuid"] for row in events}
    if len(identities) != 1 or not all(identities):
        raise ValueError("Expected one stable router identity per boot")
    router = identities.pop()
    if previous and (router != previous[-1]["router"]) != (boot.name == "changed-router"):
        raise ValueError("Unexpected IGD identity transition")
    tcp = [row for row in events if row["protocol"] == "TCP"]
    expected = [(LOOKUP, TCP, 0), (RESERVE, boot.port, 0)]
    if boot.name in ("clean", "abrupt"):
        expected = [(LOOKUP, FIRST, 714), (ADD, FIRST, 0)]
    elif boot.name == "occupied":
        expected.insert(0, (LOOKUP, FIRST + 1, 0))
        if not tcp or tcp[0]["marker"] != previous[-1]["marker"]:
            raise ValueError("Expected the original abandoned mapping at the cached port")
    expected.append((LOOKUP, boot.port, 0))
    operations = [(row["method"], row["external"], row["result"]) for row in tcp]
    if operations[:len(expected)] != expected:
        raise ValueError(f"{boot.name} selected the wrong TCP mapping sequence: {operations}")
    marker = tcp[len(expected) - 2]["marker"]
    if not marker or any(grant["marker"] == marker for grant in previous):
        raise ValueError("Missing fresh UPnP ownership marker")
    for protocol, bound, external in (("TCP", TCP, boot.port), ("UDP", UDP, UDP)):
        rows = [row for row in events if row["protocol"] == protocol]
        writes = [row for row in rows if row["method"] in (ADD, RESERVE, DELETE)]
        if not writes or writes[0]["method"] not in (ADD, RESERVE) or any(
            (row["external"], row["internal"], row["marker"], row["result"]) != (external, bound, marker, 0)
            for row in writes
        ):
            raise ValueError(f"Unexpected {protocol} write or change to a foreign grant")
        deletes = [row for row in writes if row["method"] == DELETE]
        if len(deletes) != int(not boot.kill) or (deletes and rows[-1] != deletes[0]):
            raise ValueError(f"Wrong {protocol} cleanup after {boot.name}")
        for i, row in enumerate(rows):
            if row["method"] in (ADD, RESERVE, DELETE):
                index = i - 1 if row["method"] == DELETE else i + 1
                if not 0 <= index < len(rows):
                    raise ValueError("Missing grant readback")
                check = rows[index]
                if (check["method"], check["external"], check["internal"], check["marker"], check["result"]) != (
                    LOOKUP, external, bound, marker, 0,
                ):
                    raise ValueError("Gateway readback does not match the new grant")
    return {"router": router, "marker": marker, "events": events}


def _hint(database: Path) -> dict | None:
    """Read a committed TCP preference, including WAL commits before SIGKILL."""
    with closing(sqlite3.connect(database.resolve().as_uri() + "?mode=ro", uri=True)) as db:
        row = db.execute(
            "SELECT scope_sha256, external_port, verified_at_s FROM nat_port_hints WHERE transport='tcp'"
        ).fetchone()
    if row is None:
        return None
    scope, port, verified = row
    if not isinstance(scope, bytes) or len(scope) != 32 or not 0 <= int(time.time()) - verified <= 86400:
        raise ValueError("Invalid or stale automatic port preference")
    return {"scope": scope.hex(), "port": port, "verifiedAt": verified}


def _publication(nat_status: dict, diagnostics: dict, local: str, wan: str, port: int) -> None:
    """Reject a cached advertisement that lacks the current gateway and server observations."""
    gateway = nat_status["gateway"]
    egress = diagnostics["egress"]
    authority = egress["ed2kServer"]
    if (nat_status["backend"] != "upnp" or nat_status["protocol"] != "upnp_igd" or nat_status["igdIp"] is not None
            or not gateway or gateway["localIp"] != local or gateway["externalIp"] != wan
            or diagnostics["ed2kServerVerdict"] != "high_id" or egress["stun"] is not None
            or not authority or authority["source"] != "ed2k_server" or authority["publicIp"] != wan):
        raise ValueError("UPnP and independently observed login address must agree")
    by_role = {row["role"]: row for row in diagnostics["endpoints"]}
    if len(diagnostics["endpoints"]) != 2 or len(nat_status["mappings"]) != 2:
        raise ValueError("Expected both local listeners and two UPnP grants")
    for role, protocol, bound, external in (("ed2k_peer_tcp", "tcp", TCP, port), ("kad_udp", "udp", UDP, UDP)):
        listener = by_role[role]
        grant = listener["gatewayGrant"]
        address, remote = f"{local}:{bound}", f"{wan}:{external}"
        if (listener["localAddress"] != address or listener["advertisedPort"] != external or not grant
                or grant["backend"] != "upnp" or grant["externalAddress"] != remote or not any(
                    row["protocol"] == protocol and row["backend"] == "upnp" and row["localAddr"] == address
                    and row["externalAddr"] == remote for row in nat_status["mappings"]
                )):
            raise ValueError(f"Missing current {protocol} translation {remote} to {address}")


def _callbacks(records, witnesses, daemon: native.NativeKadPeer) -> list[dict] | None:
    """Join the listener's accepted ACKs to the keyed request and HELLO on this exact run."""
    verified = {}
    expected = (b"\xe4\x53" + daemon.tcp_port.to_bytes(2, "little")
                + wire_id(daemon.user_hash, "requester") + b"\x00")
    for state in records:
        body = state["body"]
        if (state["family"] != "ed2k_tcp" or state["event"] != "state" or body.get("flow") != "listener"
                or body.get("phase") != "kad_firewall_tcp_ack" or body.get("note") != "received=true accepted=true"):
            continue
        endpoint = state["keys"]["peer"]
        ip = endpoint.rsplit(":", 1)[0]
        helper = witnesses.get(ip)
        if not helper or not helper.confirmed or ip in verified:
            raise ValueError("Unexpected or repeated Kad TCP witness")
        udp = f"{ip}:{helper.udp_port}"

        def packet(family, peer, name, direction):
            hits = [r for r in records if r["seq"] < state["seq"] and r["event"] == "packet"
                    and native._packet(r, family, peer, name, direction)]
            if len(hits) != 1:
                raise ValueError(f"Missing or ambiguous {name} for a confirmed TCP check")
            return hits[0]

        request = packet("kad_udp", udp, "KADEMLIA2_FIREWALLED2_REQ", "send")
        replies = [r for r in records if r["event"] == "packet"
                   and native._packet(r, "kad_udp", udp, "KADEMLIA2_FIREWALLED_RES", "recv")]
        if not replies:
            return None
        reply, = replies
        hello = packet("ed2k_tcp", endpoint, "OP_HELLO", "recv")
        answer = packet("ed2k_tcp", endpoint, "OP_HELLOANSWER", "send")
        ack = packet("ed2k_tcp", endpoint, "OP_KAD_FWTCPCHECK_ACK", "recv")
        response = bytes.fromhex(answer["body"]["payloadHex"])
        if (not request["seq"] < hello["seq"] < answer["seq"] < ack["seq"]
                or request["seq"] >= reply["seq"]
                or request["body"].get("transportMode") != "receiver_verify_key"
                or request["body"].get("rawObfuscated") is not True
                or bytes.fromhex(request["body"]["decodedHex"]) != expected
                or reply["body"].get("receiverVerifyKeyValid") is not True
                or bytes.fromhex(reply["body"]["decodedHex"]) != b"\xe4\x58" + socket.inet_aton(daemon.bind_ip)[::-1]
                or bytes.fromhex(hello["body"]["payloadHex"])[:17] != b"\x10" + helper.node_id
                or response[:16] != daemon.user_hash or response[20:22] != expected[2:4]
                or ack["body"]["clearFrameHex"].lower() != "c501000000a8"):
            raise ValueError("Wrong order, listener, identity or proof on a Kad TCP callback")
        verified[ip] = {"peer": endpoint, "request": request["seq"], "reply": reply["seq"], "hello": hello["seq"],
                        "answer": answer["seq"], "ack": ack["seq"], "accepted": state["seq"]}
    return list(verified.values()) if len(verified) >= 2 else None


def _payload_proof(data: bytes | None, digest: str) -> dict:
    if data != PAYLOAD or not data or _md4_digest(data).hex() != digest:
        raise ValueError("The outside reader did not recover the entire original file")
    return {"fileHash": digest, "verifiedBytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}


def _download(gateway, destination: tuple[str, int], identity: bytes, digest: str) -> dict:
    """Use one outside peer connection for the advertisement and the whole nonempty file."""
    host, port = destination
    before = gateway.counters()
    with Ed2kFilePeerObserver(host, port, source_host=READER, tcp_port=5101, timeout_seconds=10) as peer:
        hello, = [row for row in peer.transcript if row["direction"] == "recv" and row["opcode"] == wire.OP_HELLOANSWER]
        frame = wire.Ed2kFrame(hello["protocolMarker"], hello["opcode"], bytes.fromhex(hello["payloadHex"]))
        advertised = wire.decode_hello_answer_ports(frame)
        if frame.payload[:16] != identity or advertised != (port, UDP):
            raise ValueError("The cached endpoint answered with a different peer or port")
        if not peer.start_upload(digest):
            raise ValueError("The restarted daemon refused the shared file")
        result = _payload_proof(peer.request_range(digest, 0, len(PAYLOAD)), digest)
    after = gateway.counters()
    names = ("tcp_lan_in", "tcp_lan_out", f"tcp_wan_in_{port}", f"tcp_wan_out_{port}")
    delta = {name: after[name] - before[name] for name in names}
    if any(value < (len(PAYLOAD) if "_out" in name else 1) for name, value in delta.items()):
        raise ValueError("The router did not translate the observed file transfer")
    return {**result, "destination": [host, port], "helloPorts": list(advertised), "ipBytes": delta}


def _native_block(reader, gateway: Gateway, boot: Boot, cached: tuple[str, int]) -> dict:
    """The official reader knows only the first endpoint. Measure its own translated traffic."""
    if boot not in BOOTS[:3] or cached != (gateway.wan, FIRST) or boot.port != FIRST:
        raise ValueError("Only the cold grant and its two verified renewals are eligible")
    before = gateway.counters()
    start = time.monotonic()
    row = reader.transfer(boot.name, cached)
    elapsed = time.monotonic() - start
    after = gateway.counters()
    if (row["destination"] != list(cached) or row["sourceReplies"] != 0
            or row["verifiedBytes"] != 4096 or row["queuedBeforeBoot"] is not (boot.name != "cold")):
        raise ValueError("The native reader must use the cached endpoint without rediscovery")
    delta = {key: after[key] - value for key, value in before.items() if key.startswith("tcp_native_")}
    for edge in ("lan", "wan"):
        suffix = f"_{FIRST}" if edge == "wan" else ""
        if (delta[f"tcp_native_{edge}_in{suffix}"] <= 0
                or delta[f"tcp_native_{edge}_out{suffix}"] < row["verifiedBytes"]):
            raise ValueError("Missing native reader traffic across the confirmed translation")
    if any(value for name, value in delta.items() if "_wan_" in name and not name.endswith(f"_{FIRST}")):
        raise ValueError("The native reader also contacted a different external port")
    return {**row, "boot": boot.name, "elapsedSeconds": elapsed,
            "ipBytes": {name: value for name, value in delta.items() if value}}


def _reader_history(rows: list[dict]) -> None:
    """Reject a new reader or a previously completed job after a restart."""
    if ([row["boot"] for row in rows] != [boot.name for boot in BOOTS[:3]]
            or len({row["readerHash"] for row in rows}) != 1
            or len({row["fileHash"] for row in rows}) != len(rows)
            or len({row["sha256"] for row in rows}) != len(rows)
            or any(prev["nextLinkSha256"] != row["linkSha256"] for prev, row in pairwise(rows))
            or "nextLinkSha256" in rows[-1]):
        raise ValueError("Expected the same reader and three distinct completed files")


def _profile(config, profile, private, seed, key, identity):
    (profile / "incoming").mkdir(parents=True)
    rust_client.write_rust_profile(
        profile, rust_repo=Path(config["rust"]), openapi_contract=Path(config["openapi"]),
        rest_addr="127.0.0.1", rest_port=REST_PORT, api_key=key,
        server_endpoint=f"{nat.RELAY}:4661", replace_servers=True, local_only_discovery=True,
        local_kad_seed=seed, settings={
            "network.ed2kEnabled": True, "network.kadEnabled": True,
            "network.autoConnect": False, "network.autoSeedDiscovery": False, "network.publicStun": False,
            "network.servers.autoReconnect": False, "network.servers.acceptServerListUpdates": False,
            "network.p2p.bindIp": private, "network.p2p.tcpPort": TCP, "network.p2p.udpPort": UDP,
            "network.nat.enabled": True, "network.nat.backendOrder": ["upnp"], "network.nat.requireInitialMapping": True,
            "security.obfuscationEnabled": False, "security.vpnGuard.mode": "off", "sharing.scanOnStartup": False,
            "storage.incomingDirectory": str(profile / "incoming"),
        },
    )
    database = profile / rust_client.RUST_PROFILE_METADATA_FILE
    rust_metadata.seed_local_user_hash(database, identity)
    if _hint(database) is not None:
        raise ValueError("The cold profile already contains a TCP hint")


def _reporters(owned, wan):
    peers = {}

    def contacts():
        return [kad_nodes.BootstrapContact(p.bind_ip, p.udp_port, p.tcp_port) for p in peers.values()]

    for ip in REPORTERS:
        peer = ReachabilityReporter(
            ip, {wan}, nodes_contacts=contacts, nodes_ids=lambda: [p.node_id for p in peers.values()],
        )
        owned.callback(peer.close)
        peers[ip] = peer
    for peer in peers.values():
        peer.start()
    return peers, contacts()[0]


@dataclass
class _Campaign:
    directory: Path
    executable: Path
    profile: Path
    worker: ThreadPoolExecutor
    key: str
    identity: bytes
    digest: str
    server: socket.socket
    gateway: Gateway
    reporters: dict[str, ReachabilityReporter]
    cached: tuple[str, int] | None = None

    def client(self, function, *args, **kwargs):
        """Only the dedicated worker may access the client's loopback REST listener."""
        return self.worker.submit(function, *args, **kwargs).result()

    def api(self, path: str, body=None):
        return self.client(rest.request_json, BASE, "GET" if body is None else "POST",
                           "/api/v1/" + path, self.key, body, timeout_seconds=30)

    def login(self, resources: ExitStack, boot: Boot):
        self.api("servers/operations/connect", {})
        stream, outside = self.server.accept()
        resources.enter_context(stream)
        if outside[0] != self.gateway.wan:
            raise ValueError("The server connection did not cross the selected router")
        login, _ = native_server_login.send_assignment(
            stream, time.monotonic() + 10, expected_user_hash=self.identity, flags=0,
        )
        endpoint = (outside[0], login["tcp_port"])
        if endpoint[1] != boot.port:
            raise ValueError(f"Wrong callback port in {boot.name} server login: {endpoint[1]}")
        if boot.name == "cold":
            self.cached = endpoint
        self.client(rest.wait_for_ed2k_connected, BASE, self.key, 15)
        diagnostics = self.api("network")["diagnostics"]
        _publication(self.api("nat"), diagnostics, self.gateway.connection.peer.private, outside[0], boot.port)
        if diagnostics["kadTcpVerdict"] != "unknown":
            raise ValueError("A new server session inherited Kad TCP evidence")
        hint = _hint(self.profile / rust_client.RUST_PROFILE_METADATA_FILE)
        if (hint is not None and hint["port"] == boot.port) != (boot.name in ("clean", "abrupt")):
            raise ValueError("Unexpected TCP preference before the new Kad checks")
        return endpoint

    def verify(self, boot: Boot, daemon, diagnostics: Path, pid: int) -> dict:
        before = self.gateway.counters()
        self.api("kad/operations/start", {})
        self.api("kad/operations/import-nodes-url", {"url": self.reporters[REPORTERS[0]].nodes_url})

        def ready():
            state = self.api("kad")
            return True if state["connected"] and state["contactCount"] >= len(self.reporters) else None

        rest.wait_for(ready, timeout_seconds=60, interval_seconds=0.5,
                      description="the isolated Kad routing table", retry_exceptions=())
        if not any(p.confirmed for p in self.reporters.values()):
            self.api("kad/operations/recheck-firewall", {})

        def verified():
            if sum(p.confirmed for p in self.reporters.values()) < 2:
                return None
            network = self.api("network")["diagnostics"]
            if network["kadTcpVerdict"] != "open":
                return None
            _publication(self.api("nat"), network, self.gateway.connection.peer.private, daemon.bind_ip, boot.port)
            hint = _hint(self.profile / rust_client.RUST_PROFILE_METADATA_FILE)
            if hint and hint["port"] == boot.port:
                return hint, network
            return None

        hint, network = rest.wait_for(
            verified, timeout_seconds=90, interval_seconds=0.5, retry_exceptions=(),
            description=f"two fresh Kad callbacks and a committed {boot.port} preference after {boot.name}",
        )
        health = self.api("diagnostics")["diagnosticWriter"]
        faults = diag_event_runs.diagnostic_writer_health_violations(health)
        if faults or health["processId"] != pid:
            raise ValueError(f"Missing lossless diagnostics on the selected process: {faults}")

        def flushed():
            snapshot = diag_event_runs.load_exact_diag_run_snapshot(
                diagnostics.glob("*.jsonl"), client="rust", process_id=pid, run_id=health["runId"],
                allow_incomplete_active_tail=True,
            )
            return _callbacks(snapshot.records, self.reporters, daemon)

        callbacks = rest.wait_for(flushed, timeout_seconds=10, interval_seconds=0.25, retry_exceptions=(),
                                  description="two accepted callback traces before shutdown")
        after = self.gateway.counters()
        routed = {key: after[key] - before[key] for key in ("tcp_wan_in", "tcp_wan_out", "udp_wan_in", "udp_wan_out")}
        if min(routed.values()) <= 0:
            raise ValueError("The router did not carry both directions of the TCP and UDP checks")
        return {"processId": pid, "runId": health["runId"], "callbacks": callbacks, "hint": hint,
                "probeIpBytes": routed, "endpoints": network["endpoints"], "kadTcpVerdict": network["kadTcpVerdict"],
                "serverVerdict": network["ed2kServerVerdict"]}

    def run(self, boot: Boot, reader=None) -> dict:
        directory = self.directory / boot.name
        directory.mkdir()
        diagnostics = directory / "diagnostics"
        env = rust_client.local_packet_diagnostics_env(diagnostics)
        env.update(HOME=str(self.profile), TMPDIR=str(self.profile))
        daemon = native.NativeKadPeer(self.gateway.wan, boot.port, UDP, b"", self.identity)
        for reporter in self.reporters.values():
            reporter.relay = daemon
            reporter.confirmed = False
        with ExitStack() as resources:
            output = directory / "daemon.log"
            started = time.monotonic()
            process = rust_client.spawn_rust_daemon(
                self.executable, self.profile, output_handle=resources.enter_context(output.open("x", encoding="utf-8")),
                env=env, command_prefix=tuple(self.gateway.connection.client.client_prefix()),
            )
            resources.callback(rust_client.stop_process_tree, process)
            self.client(rest.wait_for_rest_ready, BASE, process, output, self.key, 60)
            if boot.name == "cold":
                shared = self.client(rest.publish_shared_tree, BASE, self.key, root=self.profile.parent / "share",
                                     file_name=NAME, timeout_seconds=20)
                if shared["sharedFiles"]["matched"]["hash"].lower() != self.digest:
                    raise ValueError("The daemon shared a different test file")
            login = self.login(resources, boot)
            login_elapsed = time.monotonic() - started
            # The two same-router restarts dial only the endpoint learned on the first login.
            cached = boot.name in ("clean", "abrupt")
            if cached and login != self.cached:
                raise ValueError("The cached endpoint was not recovered")
            external = {}
            if reader is not None and (cached or boot.name == "cold"):
                # Run before starting Kad or opening the scripted peer. Neither
                # the Rust login nor its latest port is an input to this reader.
                external["reader"] = _native_block(reader, self.gateway, boot, self.cached)
            proof = self.verify(boot, daemon, diagnostics, process.pid)
            transfer = _download(self.gateway, self.cached if cached else login, self.identity, self.digest)
            if boot.kill:
                process.kill()
                code = process.wait(timeout=15)
                if code != -signal.SIGKILL:
                    raise ValueError("Missing abrupt termination of the selected daemon")
            else:
                _, code = self.client(
                    rust_client.shutdown_via_rest, process, BASE, self.key, request_json=rest.request_json,
                )
        return {**proof, **external, "boot": boot.name, "exitCode": code, "login": list(login),
                "startupToLoginSeconds": login_elapsed,
                "usedCachedEndpoint": cached, "transfer": transfer}


def observe(owned: ExitStack, config: dict, parent: tuple[str, ...], *, reader=None) -> dict:
    """Exercise one real profile, including clean release, crash, new router and occupied hint."""
    from .buddy_keepalive import _join_client

    directory = Path(config["directory"])
    profiles = directory / "private-profiles"
    aliases = (nat.RELAY, *REPORTERS, READER)
    address = None
    if reader is not None:
        from .port_restart_reader import ADDRESS, CachedReader

        address = ADDRESS
        aliases += (address,)
    gateway = open_gateway(owned, parent, profiles=profiles, aliases=aliases, native_reader=address)
    worker = owned.enter_context(ThreadPoolExecutor(1, initializer=_join_client, initargs=(gateway.connection.client,)))
    server = owned.enter_context(socket.create_server((nat.RELAY, 4661)))
    server.settimeout(20)
    status = owned.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
    status.bind((nat.RELAY, 4665))
    peers, seed = _reporters(owned, gateway.wan)
    share = profiles / "share"
    share.mkdir()
    (share / NAME).write_bytes(PAYLOAD)
    run = _Campaign(directory, Path(config["executable"]), profiles / "rust", worker, secrets.token_hex(32),
                    deterministic_user_hash("upnp-restart"), _md4_digest(PAYLOAD).hex(), server, gateway, peers)
    _profile(config, run.profile, gateway.connection.peer.private, seed, run.key, run.identity)
    cached_reader = CachedReader(reader, profiles, share) if reader is not None else None
    results, grants, reads = [], [], []
    for boot in BOOTS:
        if boot.name == "abrupt":
            gateway.expire()
        elif boot.name == "changed-router":
            gateway.change_router()
        elif boot.name == "occupied":
            gateway.expire(udp_only=True)
        index = len(gateway.events)
        result = run.run(boot, cached_reader)
        if "reader" in result:
            reads.append(result.pop("reader"))
        grant = _grants(boot, gateway.events[index:], grants)
        if results and (result["hint"]["scope"] != results[-1]["hint"]["scope"]) != (boot.name == "changed-router"):
            raise ValueError("TCP preference scope did not follow the IGD identity")
        grants.append(grant)
        results.append({**result, "gateway": grant})
    gateway.expire()
    if len({row["runId"] for row in results}) != len(BOOTS):
        raise ValueError("Duplicate diagnostic run identity across restarts")
    report = {"boots": results, "catalogClaims": [], "boundTcp": TCP, "boundUdp": UDP,
              "cachedEndpoint": list(run.cached), "userHash": run.identity.hex()}
    if reader is not None:
        _reader_history(reads)
        report["nativeReader"] = reads
    return report
