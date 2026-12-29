"""Stock and aMule listener policy checks on isolated Windows TCP endpoints."""

from __future__ import annotations

import ipaddress
import socket
import struct
import time
from contextlib import ExitStack
from pathlib import Path

from . import amule_client, converged_live_wire, ed2k_protocol_cases, ed2k_wire as wire
from . import native_server_login, native_windows_network as network, rust_client, rust_local_ed2k as rest
from .lan_ip_pool import LanIpPool
from .live_profiles import deterministic_user_hash
from .local_kad_peer import receive_frame
from .native_kad_admission import accept_plain_server_login

REFUSAL = "inbound eD2K peer obfuscation disabled"


def listener_stream(trace: str, bind: str, port: int, peer: str, *, refused: bool) -> dict:
    """Require a complete handshake and a single dial before interpreting absence of payload."""
    stream = endpoint = None
    started = acknowledged = closed_by_rust = False
    incoming = outgoing = 0
    for line in trace.splitlines():
        number, src, sport, dst, dport, bits, length = line.split("\t")
        if peer not in (src, dst):
            continue
        from_rust = src == bind
        local, remote = ((src, int(sport)), (dst, int(dport)))
        if not from_rust:
            local, remote = remote, local
        if local != (bind, port) or remote[0] != peer:
            raise ValueError("Unexpected listener capture endpoint")
        if stream is None:
            stream, endpoint = int(number), remote
        if (int(number), remote) != (stream, endpoint):
            raise ValueError("A second connection cannot establish a single native listener outcome")
        flags, size = int(bits, 0), int(length)
        if flags & 2:
            if from_rust:
                if not started or not flags & 16:
                    raise ValueError("Unexpected passive TCP open")
                acknowledged = True
            elif not flags & 16:
                started = True
        if size and not acknowledged:
            raise ValueError("Incomplete TCP capture before the peer payload")
        if from_rust:
            outgoing += size
            if flags & 5 and incoming:
                closed_by_rust = True
        else:
            incoming += size
    if not started or not acknowledged or not incoming or not endpoint:
        raise ValueError("Missing native dial or initial payload")
    if refused and (outgoing or not closed_by_rust):
        raise ValueError("Expected an explicit close without Rust negotiation data")
    if not refused and not outgoing:
        raise ValueError("Expected a listener response")
    return {
        "stream": stream, "endpoint": f"{peer}:{endpoint[1]}", "nativePayloadBytes": incoming,
        "rustPayloadBytes": outgoing, "rustCloseObserved": closed_by_rust,
    }


def verify_greeting(events, log, endpoint, user_hash, *, expected: bool | None) -> dict:
    """Join the independent TCP stream to the exact Rust listener decision."""
    frames = [
        e for e in events if e["family"] == "ed2k_tcp" and e["event"] == "packet"
        and e["keys"].get("peer") == endpoint
        and e["body"].get("opcodeName") in {"OP_HELLO", "OP_HELLOANSWER"}
    ]
    denied = [
        line for line in log.splitlines()
        if f"handling failed from {endpoint}:" in line and REFUSAL in line
    ]
    if expected is None:
        if len(denied) != 1 or frames:
            raise ValueError("The observed close did not match one listener policy refusal")
        return {"decision": "rejected", "reason": REFUSAL}
    if len(frames) != 2 or denied or frames[0]["seq"] >= frames[1]["seq"]:
        raise ValueError("Expected one complete native greeting with no refusal")
    for frame, name, direction, outcome in (
        (frames[0], "OP_HELLO", "recv", "accepted"),
        (frames[1], "OP_HELLOANSWER", "send", "send_succeeded"),
    ):
        body = frame["body"]
        if (
            body.get("flow") != "listener" or body.get("opcodeName") != name
            or body.get("direction") != direction or body.get("outcome") != outcome
            or body.get("obfuscated") is not expected
        ):
            raise ValueError("Unexpected listener HELLO direction, outcome or transport")
    if bytes.fromhex(frames[0]["body"].get("payloadHex", ""))[:17] != b"\x10" + user_hash:
        raise ValueError("Inbound HELLO did not match the native server login")
    return {
        "decision": "accepted", "obfuscated": expected, "matchedNativeIdentity": True,
        "hello": frames[0]["seq"], "answer": frames[1]["seq"],
    }


def _dial(dtt, native, args, seed, root, host, payload, ready):
    identity = native.identity.key
    profile_id = f"{native.identity.profile_id}-{root.parent.name}-{root.name}"
    if identity == "amule":
        profile = dtt.prepare_amule_profile(root, profile_id)
        dtt.live_common.write_preferences_dat(
            profile["config_dir"] / "preferences.dat", user_hash=deterministic_user_hash(profile_id),
        )
    else:
        profile = dtt.live_common.prepare_scenario_profile(seed, root, [], profile_id)
    config = Path(profile["config_dir"])
    expected = dtt.native_network_user_hash(config, identity)
    ports = dtt.choose_distinct_ports(host)
    cleanup = {}
    with ExitStack() as owned:
        listener = owned.enter_context(socket.create_server((host, ports["ed2k_tcp"])))
        listener.settimeout(args.server_connect_timeout_seconds)
        dtt.write_server_met(config / "server.met", address=host, port=ports["ed2k_tcp"], name="listener-test")
        session = owned.enter_context(ExitStack())
        dtt.launch_native_server_fixture(
            owned, native, profile, args, ports, host, root / "empty-share", cleanup=cleanup, crypt_options=3,
        )
        stream, first_probe = accept_plain_server_login(session, listener, expect_probe=None)
        login, _ = native_server_login.send_assignment(
            stream, time.monotonic() + 15, expected_user_hash=expected, flags=0,
        )
        if login["tcp_port"] != ports["client2_tcp"]:
            raise ValueError("Native listener fixture used an unexpected TCP identity")
        if identity == "amule":
            amule_client.wait_for_control(
                native.control_executable, ec_port=ports["client2_ec"], ec_password=args.api_key, timeout_seconds=30,
            )
        stream.sendall(wire.encode_frame(wire.OP_CALLBACKREQUESTED, payload))
        rest.wait_for(ready, timeout_seconds=30, interval_seconds=0.2, description="native TCP listener decision")
    return expected, {"nativeLoginVerified": True, "serverProbe": first_probe, "cleanup": cleanup}


def _listener_case(dtt, native, args, seed, exe, repo, root, addresses, enabled):
    bind, requested, plain = addresses
    profile, diagnostics = root / "rust", root / "diagnostics"
    output = root / "rust-listener.out"
    profile.mkdir(parents=True)
    ports = dtt.choose_distinct_ports(bind)
    tcp, udp = ports["client1_tcp"], ports["client1_udp"]
    with ExitStack() as owned:
        server = owned.enter_context(socket.create_server((bind, ports["ed2k_tcp"])))
        server.settimeout(args.server_connect_timeout_seconds)
        with socket.create_server(("127.0.0.1", 0)) as local:
            http = local.getsockname()[1]
        rust_client.write_rust_profile(
            profile, rust_repo=repo, rest_addr="127.0.0.1", rest_port=http, api_key=args.api_key,
            server_endpoint=f"{bind}:{ports['ed2k_tcp']}",
            server_entry=ed2k_protocol_cases.rust_server_entry(
                ed2k_protocol_cases.PROTOCOL_CASE_MAP["plain-server-plain-clients"], bind, ports["ed2k_tcp"],
            ),
            replace_servers=True, local_only_discovery=True,
            settings={
                "network.ed2kEnabled": True, "network.kadEnabled": False,
                "network.p2p.bindIp": bind, "network.p2p.tcpPort": tcp, "network.p2p.udpPort": udp,
                "security.obfuscationEnabled": enabled, "network.servers.acceptServerListUpdates": False,
            },
        )
        env = dtt.rust_diagnostics_child_env(diagnostics)
        env["RUST_LOG"] = "info,emulebb_ed2k::ed2k_tcp::listener=debug"
        process = rust_client.start_rust_client_executable(exe, profile, output, env=env)
        owned.callback(rust_client.stop_process_tree, process)
        base = f"http://127.0.0.1:{http}"
        dtt.rest_smoke.wait_for_rest_ready(base, args.api_key, args.rest_ready_timeout_seconds)
        rest.request_json(base, "POST", "/api/v1/servers/operations/connect", args.api_key, {})
        stream, _ = accept_plain_server_login(owned, server, expect_probe=enabled)
        marker, opcode, raw = receive_frame(stream)
        if (marker, opcode) != (wire.PROTO_EDONKEY, wire.OP_LOGINREQUEST):
            raise ValueError("Missing Rust login")
        login = wire.decode_login_request(raw)
        if login["tcp_port"] != tcp:
            raise ValueError("Unexpected Rust listener port")
        stream.sendall(wire.encode_frame(wire.OP_IDCHANGE, socket.inet_aton(bind) + bytes(4)))
        rest.wait_for_ed2k_connected(base, args.api_key, 15)
        if "isolated diagnostics disabled optional public STUN probes" not in output.read_text(encoding="utf-8"):
            raise ValueError("Missing isolated diagnostics control")

        def records():
            return converged_live_wire.load_current_diag_records(
                diagnostics, side="rust", process_id=process.pid, allow_incomplete_active_tail=True,
            )

        interface = network.resolve_capture_interface(
            network.discover_capture_interfaces(), network.CaptureInterfaceHints(device=r"\Device\NPF_Loopback"),
        )
        cap = network.ManagedDumpcapCapture(
            output_path=root / "listener.pcapng", maximum_size_kib=1024, interface=interface,
            capture_filter=f"tcp and host {bind} and port {tcp} and (host {requested} or host {plain})",
        ).start()
        owned.callback(lambda: cap.stop() if cap.is_running else None)
        outcomes = {}
        peers = []
        for mode, host, expected in (("requested", requested, True if enabled else None), ("plain", plain, False)):
            # Keep the advertised remote capability constant, including when
            # the listener no longer accepts a cached obfuscated attempt.
            payload = socket.inet_aton(bind) + struct.pack("<H", tcp)
            if mode == "requested":
                payload += b"\x03" + bytes.fromhex(login["user_hash"])

            def ready():
                if expected is None:
                    return any(
                        f"handling failed from {host}:" in line and REFUSAL in line
                        for line in output.read_text(encoding="utf-8").splitlines()
                    ) or None
                return any(
                    row["family"] == "ed2k_tcp" and row["keys"].get("peer", "").startswith(host + ":")
                    and row["body"].get("opcodeName") == "OP_HELLOANSWER" for row in records()
                ) or None

            identity, receipt = _dial(dtt, native, args, seed, root / mode, host, payload, ready)
            peers.append((mode, host, expected, identity))
            outcomes[mode] = {**receipt, "callbackBytes": len(payload)}
        rest.request_json(base, "POST", "/api/v1/app/shutdown", args.api_key, {"confirmShutdown": True})
        if process.wait(timeout=60) != 0:
            raise RuntimeError("Rust listener did not stop cleanly")
        path = cap.stop().output_path
        network.require_clean_capture_statistics(path)
        fields = ("tcp.stream", "ip.src", "tcp.srcport", "ip.dst", "tcp.dstport", "tcp.flags", "tcp.len")
        trace = network.run_checked((
            "tshark", "-n", "-r", str(path), "-T", "fields", *(item for key in fields for item in ("-e", key)),
        )).stdout
        events = records()
        log = output.read_text(encoding="utf-8")
        for mode, host, expected, identity in peers:
            channel = listener_stream(trace, bind, tcp, host, refused=expected is None)
            outcomes[mode].update(channel, **verify_greeting(
                events, log, channel["endpoint"], identity, expected=expected,
            ))
        return {"enabled": enabled, "captureSha256": dtt.file_sha256(path), "attempts": outcomes}


def observe(dtt, paths, args, seed, checks):
    native = dtt.resolve_client2_availability(
        paths.workspace_root, args.configuration, args.client2_app_exe, args.client2_identity,
        args.client2_control_exe, amule_revision=args.amule_revision,
    )
    if not native.available or not native.executable:
        raise RuntimeError(f"Missing native listener client: {native.reason}")
    if args.client2_identity == "amule" and (not native.build_receipt or not native.control_executable):
        raise ValueError("The current aMule build and control client must be verified")
    repo = dtt.resolve_selected_workspace_repo(dtt.REPO_ROOT, "emulebb-rust")
    runtime = rust_client.verified_runtime_stage(repo, dtt.get_workspace_output_root(), diagnostics=True)
    exe = Path(runtime["executable"])
    proof = checks["nativeListener"] = {
        "native": native.as_report(), "nativeExecutableSha256": dtt.file_sha256(native.executable),
        "sourceBuildReceiptVerified": bool(native.build_receipt), "rust": runtime["source"]["revision"],
        "rustExecutableSha256": dtt.file_sha256(exe), "cases": {},
    }
    _, bridge = dtt.ed2k_server.resolve_managed_server_windows_route()
    if not any(ipaddress.ip_address(bridge) in ipaddress.ip_network(net)
               for net in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")):
        raise ValueError("The isolated peer listener requires the private Windows/WSL bridge")
    with LanIpPool(bridge, prefix_length=32, candidate_network=dtt.AMULE_BROWSE_HIGH_ID_NETWORK) as pool:
        addresses = pool.acquire(3, probe_lan=False)
        for setting in ("disabled", "enabled"):
            proof["cases"][setting] = _listener_case(
                dtt, native, args, seed, exe, repo, paths.source_artifacts_dir / setting, addresses, setting == "enabled",
            )
