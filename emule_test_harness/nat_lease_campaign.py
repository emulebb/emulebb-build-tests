"""Qualify owned PCP/NAT-PMP leases and external port assignments on a registered Rust daemon."""

from __future__ import annotations

import hashlib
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
from .ed2k_file_observer import Ed2kFilePeerObserver
from .external_port_lease import GluetunControl, observed_external_port, write_assignment
from .live_profiles import deterministic_user_hash
from .nat_live_matrix import PCP_BACKEND
from .nat_pmp_gateway import NAT_PMP, PCP_V2, SERVICE_PORT, TCP_MAPPING, UDP_MAPPING, NatPmpGateway
from .native_kad_admission import observe_loopback_ping
from .native_server_login import send_assignment
from .paths import get_workspace_output_root
from .rust_local_ed2k import publish_shared_tree
from .rust_metadata import initialize_local_discovery, seed_local_user_hash
from .rust_upload_soak import free_lan_port, free_lan_port_with_udp_offset, free_lan_udp_port
from .vm_guest_profiles import http_json, wait_until

LOOPBACK = "127.0.0.1"
# The second native client can use source port 5351. Keep the router
# distinct from the daemon so replies cannot land on the router itself.
GATEWAY = "127.0.0.2"
EXTERNAL_ADDRESS = "203.0.113.9"
RESTART_LEASE_SECONDS = {"tcp": 48, "udp": 12}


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


def _write_lease_profile(profile, rust_repo, *, rest_port, api_key, server_port, local):
    """Keep both native listeners active with only the selected loopback server and gateway."""
    rust_client.write_rust_profile(
        profile, rust_repo=rust_repo, rest_addr=LOOPBACK, rest_port=rest_port, api_key=api_key,
        server_endpoint=f"{LOOPBACK}:{server_port}", replace_servers=True, kad_bootstrap_nodes=[],
        settings={
            "network.ed2kEnabled": True,
            "network.kadEnabled": True,
            # WHY: initialized empty discovery lists alone do not suppress public address probes.
            "network.publicStun": False,
            "network.autoSeedDiscovery": False,
            "network.servers.autoReconnect": False,
            "network.p2p.bindIp": LOOPBACK,
            "network.p2p.tcpPort": local[0],
            "network.p2p.udpPort": local[1],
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


def check_publication(nat: dict, network: dict, protocol: str, local: tuple[int, int],
                      expected: tuple[int, int]) -> None:
    """Require exact, independent listener, grant and advertisement tuples after a refresh."""
    router = nat["gateway"]
    # A failed MAP can prove the old epoch ended without confirming a new external address.
    external_ip = None if expected == local else EXTERNAL_ADDRESS
    observations = [] if external_ip is None else [external_ip]
    if (nat["backend"] != PCP_BACKEND or nat["protocol"] != protocol or nat["pcpServerIp"] != GATEWAY
            or not router or router["gatewayIp"] != GATEWAY or router["localIp"] != LOOPBACK
            or router["externalIp"] != external_ip or nat["observedExternalAddresses"] != observations):
        raise AssertionError("The selected gateway, route or negotiated protocol changed")
    rows = nat["mappings"]
    endpoints = network["diagnostics"]["endpoints"]
    roles = (("ed2k_tcp", "tcp", "ed2k_peer_tcp"), ("kad_udp", "udp", "kad_udp"))
    if len(rows) != sum(a != b for a, b in zip(local, expected, strict=True)) or len(endpoints) != 2:
        raise AssertionError("Unexpected or missing grant or listener")
    for (name, transport, role), internal, port in zip(roles, local, expected, strict=True):
        listener = f"{LOOPBACK}:{internal}"
        matches = [endpoint for endpoint in endpoints if endpoint["role"] == role]
        if (len(matches) != 1 or matches[0]["localAddress"] != listener or matches[0]["advertisedPort"] != port):
            raise AssertionError(f"Expected {role} on {listener} advertising {port}")
        grant = matches[0]["gatewayGrant"]
        mappings = [row for row in rows if row["name"] == name]
        if internal == port:
            if grant is not None or mappings:
                raise AssertionError(f"Stale {transport} grant after withdrawal")
            continue
        external = f"{EXTERNAL_ADDRESS}:{port}"
        if (len(mappings) != 1 or mappings[0]["protocol"] != transport or mappings[0]["localAddr"] != listener
                or mappings[0]["externalAddr"] != external or not grant or grant["externalAddress"] != external
                or any(item["backend"] != PCP_BACKEND or item["leaseKind"] != "finite"
                       or type(item["leaseExpiresInSecs"]) is not int
                       or not 0 <= item["leaseExpiresInSecs"] <= RESTART_LEASE_SECONDS[transport]
                       for item in (mappings[0], grant))):
            raise AssertionError(f"Expected only the current {transport} grant for {listener} at {external}")


def _exercise_restart(gateway, local, mapped, api, result, *, directory, base, api_key, unrelated):
    """Contrast ordinary expiry with an epoch reset while an upload remains connected."""
    tcp, udp = local
    tcp_key, udp_key = (TCP_MAPPING, tcp), (UDP_MAPPING, udp)
    result["restartWitnesses"] = []
    binding = api("/network")["binding"]
    peer_hash = secrets.token_bytes(16)

    def witness(phase, expected, *, refresh=True):
        nat = api("/nat/operations/refresh", body={}) if refresh else api("/nat")
        network = api("/network")
        active, events = gateway.snapshot()
        record = {"phase": phase, "gatewayOperationCount": len(events), "gateway": nat["gateway"],
                  "protocol": nat["protocol"], "lastError": nat["lastError"], "mappings": nat["mappings"],
                  "endpoints": network["diagnostics"]["endpoints"]}
        result["restartWitnesses"].append(record)
        if network["binding"] != binding:
            raise AssertionError("The selected interface changed during gateway qualification")
        check_publication(nat, network, gateway.protocol, local, expected)
        for key, port in zip((tcp_key, udp_key), expected, strict=True):
            actual = active[key].external_port if key in active else key[1]
            if actual != port:
                raise AssertionError(f"{phase} disagrees with gateway assignment for {key}")
        record["helloPorts"] = peer_advertisement(tcp, peer_hash)
        if record["helloPorts"] != expected:
            raise AssertionError(f"{phase} HELLOANSWER advertised obsolete listener ports")
        record["pongTo"] = observe_loopback_ping(udp)
        return active

    share = directory / "share"
    share.mkdir()
    file = share / "sample.bin"
    block = 4096
    payload = hashlib.shake_256(b"gateway restart").digest(3 * block)
    file.write_bytes(payload)
    shared = publish_shared_tree(base, api_key, root=share, file_name=file.name, timeout_seconds=15)
    digest = shared["sharedFiles"]["matched"]["hash"]

    initial = witness("confirmed", mapped)
    before = len(gateway.snapshot()[1])
    gateway.refuse_nonzero_requests(True, opcode=UDP_MAPPING)
    retained = witness("refusedRenewal", mapped)
    if retained[udp_key] != initial[udp_key] or retained[tcp_key].expires_at <= initial[tcp_key].expires_at:
        raise AssertionError("Same-epoch refusal must preserve UDP expiry while TCP renews")
    wait_until("short UDP grant expired", 20, lambda: udp_key not in gateway.snapshot()[0])
    udp_events = [event.action for event in gateway.snapshot()[1][before:]
                  if (event.opcode, event.internal_port) == udp_key]
    if udp_events != ["refuse", "expire"]:
        raise AssertionError(f"Expected a refused UDP renewal and natural expiry, observed {udp_events}")
    witness("udpExpired", (mapped[0], udp), refresh=False)
    gateway.refuse_nonzero_requests(False)

    with Ed2kFilePeerObserver(LOOPBACK, tcp, tcp_port=5101, timeout_seconds=8) as peer:
        if not peer.start_upload(digest):
            raise AssertionError("Unable to start the loopback control upload")

        def verify_block(index):
            start = index * block
            if peer.request_range(digest, start, start + block) != payload[start:start + block]:
                raise AssertionError(f"Wrong control bytes on the original connection at {start}")
            result["verifiedBytes"] = start + block

        verify_block(0)
        prior = witness("recovered", mapped)
        deadline = min(prior[key].expires_at for key in (tcp_key, udp_key))
        rotated = (mapped[0] - 1, mapped[1] - 1)
        gateway.restart({tcp_key: rotated[0], udp_key: rotated[1]}, refuse=TCP_MAPPING)
        for opcode, port in unrelated:
            gateway.seed_unrelated(opcode, port, port + 1000)
        # A failed TCP refresh carries the reset (NAT-PMP address reply or
        # PCP MAP denial). Only the new UDP grant can survive reconciliation.
        witness("withdrawn", local)
        result["withdrawalBeforeExpirySeconds"] = deadline - time.monotonic()
        if result["withdrawalBeforeExpirySeconds"] <= 0:
            raise AssertionError("Prior grants expired before the epoch withdrawal could be proved")

        def udp_recovered():
            grants, _ = gateway.snapshot()
            if udp_key not in grants or grants[udp_key].external_port != rotated[1]:
                return False
            # A fresh MAP and publication to listeners are separate events.
            endpoints = api("/network")["diagnostics"]["endpoints"]
            return any(row["role"] == "kad_udp" and row["advertisedPort"] == rotated[1] for row in endpoints)

        wait_until("paced UDP acquisition after gateway reset", 12, udp_recovered)
        witness("restarted", (tcp, rotated[1]), refresh=False)
        events = gateway.snapshot()[1]
        restart = next(i for i, event in enumerate(events) if event.action == "restart")
        trigger = events[restart + 1]
        expected = ("refuse", TCP_MAPPING) if gateway.protocol == PCP_V2 else ("address", 0)
        if ((trigger.action, trigger.opcode) != expected or trigger.epoch >= events[restart - 1].epoch
                or not any(event.opcode == UDP_MAPPING and event.action == "grant"
                           and event.external_port == rotated[1] for event in events[restart + 1:])):
            raise AssertionError("Missing gateway epoch rollback or fresh UDP grant")
        grant = next(event for event in events[restart + 1:]
                     if event.opcode == UDP_MAPPING and event.action == "grant")
        result["udpRecreationDelaySeconds"] = grant.elapsed_seconds - trigger.elapsed_seconds
        if result["udpRecreationDelaySeconds"] < (4 if gateway.protocol == PCP_V2 else 0.25):
            raise AssertionError("Sibling recreation raced the gateway restart")
        verify_block(1)
        gateway.refuse_nonzero_requests(False)
        witness("replaced", rotated)
        verify_block(2)
        result.update(rotatedGatewayPorts=rotated, fileHash=digest, sha256=hashlib.sha256(payload).hexdigest())
    return rotated


def qualify(rust_repo: Path, *, layout: str = "separate", restart_protocol: str | None = None) -> Path:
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
    gateway = NatPmpGateway(
        EXTERNAL_ADDRESS, translations, lease_seconds=RESTART_LEASE_SECONDS["tcp"] if restart_protocol else 12,
        udp_lease_seconds=RESTART_LEASE_SECONDS["udp"] if restart_protocol else None,
        protocol=restart_protocol or NAT_PMP, initial_epoch=900 if restart_protocol else 0,
    )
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
            _write_lease_profile(profile, rust_repo, rest_port=rest_port, api_key=api_key,
                                 server_port=server.getsockname()[1], local=local)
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

            def finish():
                api("/app/shutdown", body={"confirmShutdown": True})
                if process.wait(timeout=20) != 0:
                    raise RuntimeError("Rust daemon exited unsuccessfully")
                active, events = gateway.snapshot()
                deletes = [(event.opcode, event.internal_port) for event in events if event.action == "delete"]
                if sorted(deletes) != sorted(translations) or set(active) != unrelated:
                    raise AssertionError("Gateway cleanup did not delete only the two daemon-owned mappings")
                result["passed"] = True

            if restart_protocol:
                result.update(restartProtocol=restart_protocol, gateway=GATEWAY, externalAddress=EXTERNAL_ADDRESS)
                initial_server.close()
                wait_until("idle server before gateway restart", 10, lambda: connected() is False)
                rotated = _exercise_restart(
                    gateway, local, mapped, api, result, directory=directory,
                    base=f"http://{LOOPBACK}:{rest_port}", api_key=api_key, unrelated=unrelated,
                )
                require_quiet_server(server)
                api("/servers/operations/connect", body={})
                accept(rotated[0])
                require_quiet_server(server)
                finish()
                return report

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

            finish()
    except Exception as error:
        result.update(passed=False, error=str(error))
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
