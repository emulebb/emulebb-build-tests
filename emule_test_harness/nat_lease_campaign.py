"""Qualify owned NAT-PMP leases and external port assignments on a registered Rust daemon."""

from __future__ import annotations

import json
import secrets
import select
import socket
import time
from contextlib import ExitStack
from dataclasses import asdict
from pathlib import Path
from uuid import uuid4

from . import ed2k_wire, rust_client
from .external_port_lease import GluetunControl, observed_external_port, write_assignment
from .live_profiles import deterministic_user_hash
from .nat_live_matrix import PCP_BACKEND
from .native_kad_admission import observe_loopback_ping
from .nat_pmp_gateway import SERVICE_PORT, TCP_MAPPING, UDP_MAPPING, NatPmpGateway
from .paths import get_workspace_output_root
from .native_server_login import send_assignment
from .rust_metadata import initialize_local_discovery, seed_local_user_hash
from .rust_upload_soak import free_lan_port, free_lan_port_with_udp_offset, free_lan_udp_port
from .vm_guest_profiles import http_json, wait_until

LOOPBACK = "127.0.0.1"
# The second native client can use source port 5351. Keep the router
# distinct from the daemon so replies cannot land on the router itself.
GATEWAY = "127.0.0.2"
EXTERNAL_ADDRESS = "203.0.113.9"


def peer_advertisement(tcp_port: int, peer_hash: bytes) -> tuple[int, int]:
    return ed2k_wire.peer_advertisement((LOOPBACK, tcp_port), peer_hash)


def accept_server_login(server: socket.socket, expected_port: int, user_hash: bytes) -> socket.socket:
    """Match this exact client and its callback port on a bounded local server."""
    if server.getsockname()[0] != LOOPBACK:
        raise ValueError("The NAT witness requires an isolated loopback server")
    server.settimeout(10)
    stream, peer = server.accept()
    try:
        if peer[0] != LOOPBACK:
            raise ValueError("Unexpected source address for the local eD2K login")
        login, _ = send_assignment(
            stream, time.monotonic() + 5, expected_user_hash=user_hash, flags=0,
        )
        if login["tcp_port"] != expected_port:
            raise AssertionError(f"Server received callback port {login['tcp_port']}, expected {expected_port}")
        return stream
    except BaseException:
        stream.close()
        raise


def require_quiet_server(server: socket.socket) -> None:
    # Leave the listener up throughout each observed lease transition. Even a
    # connection already dropped by its sender stays in the accept queue.
    if select.select([server], [], [], 0)[0]:
        raise AssertionError("Unsolicited eD2K server connection during lease observation")


def lease_ports(layout: str, used: set[int]) -> tuple[tuple[int, int], tuple[int, int]]:
    """Use a real simultaneous bind, including the same-number case."""
    if layout not in ("separate", "shared", "shared-translated"):
        raise ValueError(f"Unsupported lease layout {layout!r}")
    tcp = free_lan_port_with_udp_offset(LOOPBACK, used, udp_offset=4 if layout == "separate" else 0)
    udp = free_lan_udp_port(LOOPBACK, used) if layout == "separate" else tcp
    return (tcp, udp), (tcp + 20_000, udp + (21_000 if layout == "shared-translated" else 20_000))


def qualify(rust_repo: Path, *, layout: str = "separate") -> Path:
    """Check gateway state, REST diagnostics, and the peer advertisement across a lease lifecycle."""
    output = get_workspace_output_root()
    runtime = rust_client.verified_runtime_stage(rust_repo, output)
    directory = output / "reports" / "rust-nat-lease" / uuid4().hex
    directory.mkdir(parents=True)
    profile = directory / "profile"
    report = directory / "result.json"
    result = {"passed": False, "runtime": runtime}
    api_key = secrets.token_hex(32)
    peer_hash = secrets.token_bytes(16)
    used = set()
    user_hash = deterministic_user_hash(f"nat-lease-{directory.name}")
    server_port = free_lan_port_with_udp_offset(LOOPBACK, used)
    rest_port = free_lan_port(LOOPBACK, used)
    local, mapped = lease_ports(layout, used)
    tcp_port, udp_port = local
    result.update(layout=layout, boundPorts=local, gatewayPorts=mapped)
    public_ip = EXTERNAL_ADDRESS
    translations = {(TCP_MAPPING, tcp_port): mapped[0], (UDP_MAPPING, udp_port): mapped[1]}
    unrelated = {(TCP_MAPPING, 41000), (UDP_MAPPING, 41001)}
    # Leave enough time after a half-life renewal to observe an unexpired
    # UDP grant in both REST and an independent peer session.
    gateway = NatPmpGateway(EXTERNAL_ADDRESS, translations, lease_seconds=12)
    for opcode, port in unrelated:
        gateway.seed_unrelated(opcode, port, port + 1000)

    def api(path, *, body=None):
        return http_json(f"http://{LOOPBACK}:{rest_port}", f"/api/v1{path}", api_key=api_key,
                         method="GET" if body is None else "POST", body=body, timeout_seconds=15)["data"]

    def advertised(expected):
        endpoints = {row["role"]: row for row in api("/network")["diagnostics"]["endpoints"]}
        if not {"ed2k_peer_tcp", "kad_udp"}.issubset(endpoints):
            return False
        for role, port, internal in zip(("ed2k_peer_tcp", "kad_udp"), expected, local, strict=True):
            endpoint = endpoints[role]
            if endpoint["localAddress"] != f"{LOOPBACK}:{internal}":
                return False
            grant = endpoint["gatewayGrant"]
            if endpoint["advertisedPort"] != port:
                return False
            if port != internal:
                if not grant or grant["externalAddress"] != f"{public_ip}:{port}" or grant["leaseKind"] != "finite":
                    return False
            elif grant is not None:
                return False
        return True

    def expect_peer(name, expected):
        observed = peer_advertisement(tcp_port, peer_hash)
        result[name] = observed
        if observed != expected:
            raise AssertionError(f"{name}: peer advertises {observed}, expected {expected}")

    try:
        with ExitStack() as resources:
            daemon_log = resources.enter_context((directory / "daemon.log").open("w", encoding="utf-8"))
            resources.enter_context(gateway.serve((GATEWAY, SERVICE_PORT), client=LOOPBACK))
            server = resources.enter_context(socket.create_server((LOOPBACK, server_port)))
            status = resources.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
            status.bind((LOOPBACK, server_port + 4))
            rust_client.write_rust_profile(
                profile, rust_repo=rust_repo, rest_addr=LOOPBACK, rest_port=rest_port, api_key=api_key,
                server_endpoint=f"{LOOPBACK}:{server.getsockname()[1]}", replace_servers=True,
                settings={
                    "network.ed2kEnabled": True,
                    "network.kadEnabled": True,
                    "network.servers.autoReconnect": False,
                    "network.p2p.bindIp": LOOPBACK,
                    "network.p2p.tcpPort": tcp_port,
                    "network.p2p.udpPort": udp_port,
                    "network.nat.enabled": True,
                    "network.nat.requireInitialMapping": True,
                    "network.nat.backendOrder": [PCP_BACKEND],
                    "network.nat.pcpServerIp": GATEWAY,
                    "security.obfuscationEnabled": False,
                    "security.vpnGuard.mode": "off",
                    "sharing.scanOnStartup": False,
                },
            )
            initialize_local_discovery(rust_repo, profile / rust_client.RUST_PROFILE_METADATA_FILE)
            seed_local_user_hash(profile / rust_client.RUST_PROFILE_METADATA_FILE, user_hash)
            process = rust_client.spawn_rust_daemon(Path(runtime["executable"]), profile, output_handle=daemon_log)
            resources.callback(rust_client.stop_process_tree, process)
            wait_until("registered daemon REST", 15, lambda: api("/network"))
            api("/servers/operations/connect", body={})
            wait_until("initial translated gateway and REST grants", 15, lambda: advertised(mapped))
            def connected():
                return api("/status")["stats"]["ed2kConnected"]

            def accept(expected_port):
                stream = resources.enter_context(accept_server_login(server, expected_port, user_hash))
                wait_until("accepted eD2K server assignment", 10, lambda: connected() is True)
                result["serverLoginPorts"].append(expected_port)
                return stream

            result["serverLoginPorts"] = []
            initial_server = accept(mapped[0])
            initial, _ = gateway.snapshot()
            if any(initial.get(key) is None or initial[key].external_port != port for key, port in translations.items()):
                raise AssertionError("Gateway did not record both translated initial grants")
            expect_peer("initialHelloPorts", mapped)
            initial_expiry = max(initial[key].expires_at for key in translations)

            def renewed():
                grants, _ = gateway.snapshot()
                return all(key in grants and grants[key].expires_at > initial[key].expires_at for key in translations)

            wait_until("gateway renewal of both protocols", 15, renewed)
            wait_until("elapsed original lease deadline", 12, lambda: time.monotonic() >= initial_expiry)
            if not advertised(mapped):
                raise AssertionError("Rust stopped advertising a gateway grant that had already renewed")
            expect_peer("renewedHelloPorts", mapped)
            require_quiet_server(server)
            initial_server.close()
            wait_until("explicit retry required after server loss", 10, lambda: connected() is False)
            gateway.refuse_nonzero_requests(True)

            def expired():
                grants, events = gateway.snapshot()
                return not set(translations).intersection(grants) and all(
                    any(event.action == "expire" and (event.opcode, event.internal_port) == key for event in events)
                    for key in translations
                ) and not api("/nat")["mappings"] and advertised(local)

            wait_until("expired grants withdrawn from REST", 30, expired)
            expect_peer("expiredHelloPorts", local)
            gateway.refuse_nonzero_requests(False)
            wait_until("recovered translated grants", 40, lambda: advertised(mapped))
            expect_peer("recoveredHelloPorts", mapped)
            require_quiet_server(server)
            if connected() is not False:
                raise AssertionError("An idle server lane reconnected after a grant change")
            result["idleUntilExplicitRetry"] = True
            api("/servers/operations/connect", body={})
            accept(mapped[0])

            tcp_key, udp_key = (TCP_MAPPING, tcp_port), (UDP_MAPPING, udp_port)
            before, prior_events = gateway.snapshot()
            gateway.refuse_nonzero_requests(True, opcode=UDP_MAPPING)

            def saw_udp(events, action):
                return any(
                    event.action == action and (event.opcode, event.internal_port) == udp_key
                    for event in events[len(prior_events):]
                )

            def partial_renewal():
                grants, events = gateway.snapshot()
                return (
                    saw_udp(events, "refuse") and tcp_key in grants
                    and grants[tcp_key].expires_at > before[tcp_key].expires_at
                    and api("/nat")["lastError"]
                )

            wait_until("daemon processed a UDP-only renewal failure", 20, partial_renewal)
            if (gateway.snapshot()[0].get(udp_key) != before[udp_key]
                    or len(api("/nat")["mappings"]) != 2 or not advertised(mapped)):
                raise AssertionError("A failed renewal changed the existing UDP grant before expiry")
            expect_peer("partialRenewalHelloPorts", mapped)
            tcp_only = (mapped[0], udp_port)

            def udp_expired():
                grants, events = gateway.snapshot()
                return (
                    saw_udp(events, "expire") and tcp_key in grants and udp_key not in grants
                    and len(api("/nat")["mappings"]) == 1 and advertised(tcp_only)
                )

            wait_until("only expired UDP withdrawn", 20, udp_expired)
            expect_peer("udpExpiredHelloPorts", tcp_only)
            gateway.refuse_nonzero_requests(False)
            wait_until("UDP recovered alongside TCP", 40, lambda: advertised(mapped))
            expect_peer("udpRecoveredHelloPorts", mapped)
            _, events = gateway.snapshot()
            udp_events = [
                event for event in events[len(prior_events):]
                if (event.opcode, event.internal_port) == udp_key
            ]
            if [event.action for event in udp_events[:3]] != ["refuse", "expire", "grant"]:
                raise AssertionError("TCP refresh triggered unexpected UDP traffic during cooldown")
            retry = udp_events[2].elapsed_seconds - udp_events[0].elapsed_seconds
            result["udpRetrySeconds"] = retry
            if retry < 30:
                raise AssertionError(f"Previously working UDP retried early after {retry:.3f} seconds")

            # The second connection is active. Now let the TCP mapping expire
            # and require exactly one replacement advertising the bound port.
            require_quiet_server(server)
            if not connected():
                raise AssertionError("A UDP-only change disturbed the active server")
            if layout == "shared":
                before, prior_events = gateway.snapshot()
                gateway.refuse_nonzero_requests(True, opcode=TCP_MAPPING)
                udp_only = (tcp_port, mapped[1])

                def tcp_expired():
                    grants, events = gateway.snapshot()
                    return (tcp_key not in grants and udp_key in grants
                            and grants[udp_key].expires_at > before[udp_key].expires_at
                            and not saw_udp(events, "expire")
                            and len(api("/nat")["mappings"]) == 1 and advertised(udp_only))

                wait_until("UDP kept renewing while TCP expired", 30, tcp_expired)
                expect_peer("udpOnlyHelloPorts", udp_only)
            else:
                gateway.refuse_nonzero_requests(True)
                wait_until("active login lost its gateway grants", 30, expired)
            accept(tcp_port)
            gateway.refuse_nonzero_requests(False)
            wait_until("translated grants returned on the new login", 40, lambda: advertised(mapped))
            expect_peer("finalHelloPorts", mapped)
            require_quiet_server(server)
            if not connected():
                raise AssertionError("Recovery interrupted the refreshed login during cooldown")
            result["activeRemapCoalesced"] = True

            if layout != "separate":
                # Keep the interface and local listeners unchanged. A gateway
                # may rotate the public IP and port independently of the tunnel.
                rotated = (mapped[0] - 1, mapped[1] - 1)
                public_ip = "203.0.113.19"
                gateway.replace_assignment(public_ip, {tcp_key: rotated[0], udp_key: rotated[1]})
                wait_until("both rotated grants advertised", 30, lambda: advertised(rotated))
                expect_peer("rotatedHelloPorts", rotated)
                result.update(rotatedGatewayPorts=rotated, rotatedAddress=public_ip)
                grants, _ = gateway.snapshot()
                if (grants[tcp_key].external_port, grants[udp_key].external_port) != rotated:
                    raise AssertionError("New peer advertisement disagrees with gateway leases")
                require_quiet_server(server)
                if not connected():
                    raise AssertionError("Gateway rotation bypassed active server refresh cooldown")

            api("/app/shutdown", body={"confirmShutdown": True})
            if process.wait(timeout=20) != 0:
                raise RuntimeError("Rust daemon exited unsuccessfully")
            active, events = gateway.snapshot()
            deletes = [(event.opcode, event.internal_port) for event in events if event.action == "delete"]
            if sorted(deletes) != sorted(translations) or set(active) != unrelated:
                raise AssertionError("Gateway cleanup did not delete only the two daemon-owned mappings")
        result["passed"] = True
    except Exception as error:
        result["error"] = str(error)
        raise
    finally:
        active, events = gateway.snapshot()
        result["activeGatewayGrants"] = [
            {"opcode": opcode, "internalPort": port, "externalPort": grant.external_port}
            for (opcode, port), grant in sorted(active.items())
        ]
        result["gatewayOperations"] = [asdict(event) for event in events]
        with report.open("x", encoding="utf-8") as stream:
            json.dump(result, stream, indent=2)
        print(report, flush=True)
    return report


def _exercise_control(control, network, server, witness, inactive, result, first, second):
    """Rotate a live assignment, retain one delayed refresh and then require expiry."""
    def status():
        return network()["diagnostics"]["forwardedPort"]

    def withdrawn(reason):
        wait_until(f"control assignment withdrawn: {reason}", 75, lambda: inactive(reason))
        require_quiet_server(server)
        result["withdrawals"].append(reason)

    result["withdrawals"] = []
    withdrawn("missing")
    control.assign(first)
    witness(first)
    initial = status()
    wait_until("second control poll", 30, lambda:
               status()["lastConfirmedAtUnixSecs"] > initial["lastConfirmedAtUnixSecs"])
    if initial["lastChangedAtUnixSecs"] != status()["lastChangedAtUnixSecs"]:
        raise AssertionError("A same-port control response rotated listeners")
    require_quiet_server(server)

    control.assign(second)
    witness(second)
    last_good = control.reply(503, {})

    def retained():
        diagnostics = network()["diagnostics"]
        grant = diagnostics["forwardedPort"]
        return (grant["status"] == "refresh_delayed" and grant["port"] == second
                and len(diagnostics["endpoints"]) == 2)

    wait_until("temporary control failure with current endpoints", 25, retained)
    require_quiet_server(server)
    wait_until("control freshness exhausted", 35, lambda: inactive("expired") or inactive("refresh_delayed"))
    elapsed = time.monotonic() - last_good
    if not 29 <= elapsed <= 37:
        raise AssertionError(f"Unexpected expiry time since acceptance: {elapsed:.2f}s")
    result["controlExpirySeconds"] = round(elapsed, 3)
    require_quiet_server(server)

    control.assign(first)
    witness(first)
    control.reply(200, {"port": first, "ports": [first, second]})
    withdrawn("invalid")
    control.assign(second)
    witness(second)
    control.reply(403, {})
    withdrawn("unauthorized")
    control.assign(first)
    witness(first)
    control.reply(200, {"port": 0, "ports": []})
    withdrawn("missing")
    control.assign(control.port)
    withdrawn("management_conflict")
    control.assign(second)
    witness(second)


def qualify_external(rust_repo: Path, *, gluetun: bool = False) -> Path:
    """Exercise provider-owned listener replacement on the same daemon and interface."""
    output = get_workspace_output_root()
    runtime = rust_client.verified_runtime_stage(rust_repo, output)
    directory = output / "reports" / "rust-nat-lease" / uuid4().hex
    directory.mkdir(parents=True)
    profile = directory / "profile"
    report = directory / "result.json"
    assignment_source = "gluetun" if gluetun else "leaseFile"
    result = {"passed": False, "runtime": runtime, "layout": "gluetun" if gluetun else "external", "witnesses": []}
    api_key = secrets.token_hex(32)
    user_hash = deterministic_user_hash(f"nat-external-{directory.name}")
    used = {GluetunControl.PORT} if gluetun else set()
    server_port = free_lan_port_with_udp_offset(LOOPBACK, used)
    rest = free_lan_port(LOOPBACK, used)
    configured = free_lan_port_with_udp_offset(LOOPBACK, used, udp_offset=0)
    first, second = (free_lan_port_with_udp_offset(LOOPBACK, used, udp_offset=0) for _ in range(2))

    def api(path, method="GET", body=None):
        return http_json(f"http://{LOOPBACK}:{rest}", f"/api/v1{path}", api_key=api_key,
                         method=method, body=body, timeout_seconds=10)

    def network():
        return api("/network")["data"]

    def start(label):
        log = resources.enter_context((directory / f"{label}.log").open("w", encoding="utf-8"))
        child = rust_client.spawn_rust_daemon(Path(runtime["executable"]), profile, output_handle=log)
        resources.callback(rust_client.stop_process_tree, child)
        wait_until("registered REST listener", 20, network)
        return child

    def stop(child):
        api("/app/shutdown", "POST", {"confirmShutdown": True})
        if child.wait(timeout=20) != 0:
            raise RuntimeError("Unsuccessful daemon exit in external assignment fixture")

    def inactive(reason):
        diagnostics = network()["diagnostics"]
        grant = diagnostics["forwardedPort"]
        return (grant["source"] == assignment_source and grant["status"] == reason
                and grant["port"] is None and not diagnostics["endpoints"])

    try:
        with ExitStack() as resources:
            server = resources.enter_context(socket.create_server((LOOPBACK, server_port)))
            server_udp = resources.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
            server_udp.bind((LOOPBACK, server_port + 4))
            decoy = resources.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
            decoy.bind((GATEWAY, SERVICE_PORT))
            rust_client.write_rust_profile(
                profile, rust_repo=rust_repo, rest_addr=LOOPBACK, rest_port=rest, api_key=api_key,
                server_endpoint=f"{LOOPBACK}:{server_port}", replace_servers=True,
                settings={
                    "network.ed2kEnabled": True, "network.kadEnabled": True,
                    "network.p2p.bindIp": LOOPBACK, "network.p2p.tcpPort": configured,
                    "network.p2p.udpPort": configured, "network.nat.enabled": False,
                    "network.nat.requireInitialMapping": False,
                    "network.nat.backendOrder": [PCP_BACKEND], "network.nat.pcpServerIp": GATEWAY,
                    "security.obfuscationEnabled": False, "security.vpnGuard.mode": "off",
                    "sharing.scanOnStartup": False,
                },
            )
            database = profile / rust_client.RUST_PROFILE_METADATA_FILE
            initialize_local_discovery(rust_repo, database)
            seed_local_user_hash(database, user_hash)

            # Let the actual runtime identify the loopback interface. This
            # one restart applies the operator's settings, before any grants.
            initial = start("settings")
            identity = network()["binding"]["activeInterfaceId"]
            if not identity:
                raise RuntimeError("No selectable loopback interface")
            revision = api("/settings")["meta"]["settingsRevision"]
            api("/settings", "PATCH", {
                "expectedRevision": revision,
                "set": {"network": {"autoConnect": True, "p2p": {"bindInterface": identity,
                                                                 "forwardedPortSource": assignment_source}},
                        "security": {"vpnGuard": {"mode": "block"}}},
            })
            stop(initial)
            owner = profile / "forwarding"
            owner.mkdir()
            if gluetun:
                control = GluetunControl(resources, owner)
            else:
                write_assignment(owner, first)
            child = start("daemon")

            def witness(port):
                wait_until("coherent assigned endpoints", 75 if gluetun else 45,
                           lambda: observed_external_port(network(), port, identity, source=assignment_source))
                resources.enter_context(accept_server_login(server, port, user_hash))
                wait_until("reactivated HighID", 15, lambda: api("/status")["data"]["stats"]["ed2kHighId"])
                ports = peer_advertisement(port, secrets.token_bytes(16))
                if ports != (port, port):
                    raise AssertionError("HELLOANSWER advertised obsolete listener ports")
                source = observe_loopback_ping(port)
                result["witnesses"].append({"advertised": ports, "loginPort": port, "pongTo": source})

            if gluetun:
                _exercise_control(control, network, server, witness, inactive, result, first, second)
            else:
                wait_until("pre-start lease rejected", 20, lambda: inactive("expired"))
                require_quiet_server(server)
                result["startupReplayRejected"] = True
                write_assignment(owner, first)
                witness(first)
                original_change = network()["diagnostics"]["forwardedPort"]["lastChangedAtUnixSecs"]
                newer = write_assignment(owner, first)
                wait_until("renewal without another login", 25, lambda:
                           network()["diagnostics"]["forwardedPort"]["lastConfirmedAtUnixSecs"] > original_change)
                require_quiet_server(server)
                if network()["diagnostics"]["forwardedPort"]["lastChangedAtUnixSecs"] != original_change:
                    raise AssertionError("A renewal should not rotate listeners")
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as conflict:
                    conflict.bind((LOOPBACK, second))
                    write_assignment(owner, second)

                    def blocked():
                        diagnostics = network()["diagnostics"]
                        return diagnostics["forwardedPort"]["bindConflict"] and not diagnostics["endpoints"]

                    wait_until("second socket unavailable", 30, blocked)
                    require_quiet_server(server)
                witness(second)
                # Replay a still-unexpired older grant after rotation.
                stale = owner / "old.tmp"
                stale.write_text(json.dumps(newer), encoding="ascii")
                stale.chmod(0o600)
                stale.replace(owner / "lease.json")
                wait_until("obsolete port rejected", 30, lambda: inactive("expired"))
                require_quiet_server(server)
                write_assignment(owner, first)
                witness(first)
                result["staleReplayRejected"] = True
            settings = api("/settings")["data"]["effective"]["network"]["p2p"]
            if (settings["tcpPort"], settings["udpPort"]) != (configured, configured):
                raise AssertionError("A temporary grant replaced persisted configuration")
            if child.poll() is not None:
                raise RuntimeError("Daemon exited during externally owned replacement")
            require_quiet_server(server)
            stop(child)
            if select.select([decoy], [], [], 0)[0]:
                raise AssertionError("Competing gateway traffic while forwarding is externally owned")
            result.update(savedPort=configured, gatewayDatagrams=0, sameProcess=True)
            if gluetun:
                result["authenticatedPolls"] = control.verified_polls(directory)
        result["passed"] = True
    except Exception as error:
        result["error"] = str(error)
        raise
    finally:
        with report.open("x", encoding="utf-8") as stream:
            json.dump(result, stream, indent=2)
        print(report, flush=True)
    return report
