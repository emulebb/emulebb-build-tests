"""Qualify Rust's physical-interface egress during a native hide.me interruption."""

from __future__ import annotations

import ipaddress
import json
import os
import secrets
import socket
import time
from contextlib import ExitStack
from dataclasses import dataclass
from pathlib import Path
from urllib.error import HTTPError
from uuid import uuid4

from . import hideme_vpn, native_windows_network as capture, rust_client
from .live_wire_inputs import load_live_wire_inputs_payload
from .paths import get_workspace_output_root
from .rust_metadata import initialize_local_discovery
from .rust_upload_soak import free_lan_port, free_lan_port_with_udp_offset, free_lan_udp_port
from .vm_guest_profiles import http_json, wait_until


@dataclass(frozen=True)
class WireTarget:
    """One operator-owned destination with separate product and sensor ports."""

    address: str
    ed2k_port: int
    kad_port: int
    control_tcp_port: int
    control_udp_port: int

    @classmethod
    def load(cls, path: Path) -> WireTarget:
        values = load_live_wire_inputs_payload(path).get("rust_windows_vpn")
        keys = ("address", "ed2k_port", "kad_port", "control_tcp_port", "control_udp_port")
        if not isinstance(values, dict) or set(values) != set(keys):
            raise ValueError("Expected an operator-owned rust_windows_vpn destination")
        if not isinstance(values["address"], str):
            raise ValueError("The Windows VPN wire destination requires an IPv4 string")
        address = ipaddress.IPv4Address(values["address"])
        ports = tuple(values[key] for key in keys[1:])
        if not address.is_global or address.is_multicast:
            raise ValueError("The Windows VPN wire destination must be globally routed unicast IPv4")
        if any(type(port) is not int or not 1 <= port <= 65535 for port in ports) or len(set(ports)) != 4:
            raise ValueError("The Windows VPN wire destination requires four distinct valid ports")
        return cls(str(address), *ports)

    @property
    def capture_filter(self) -> str:
        return (
            f"dst host {self.address} and (tcp dst port {self.ed2k_port} "
            f"or udp dst port {self.kad_port} or tcp dst port {self.control_tcp_port} "
            f"or udp dst port {self.control_udp_port})"
        )


def wire_counts(path: Path, target: WireTarget) -> dict[str, int]:
    """Count only outbound product and control tuples on one verified capture."""
    counts = {}
    for name, protocol, port in (
        ("ed2k", "tcp", target.ed2k_port), ("kad", "udp", target.kad_port),
        ("controlTcp", "tcp", target.control_tcp_port), ("controlUdp", "udp", target.control_udp_port),
    ):
        display_filter = f"ip.dst == {target.address} && {protocol}.dstport == {port}"
        output = capture.run_checked(
            ("tshark", "-n", "-r", str(path), "-Y", display_filter, "-T", "fields", "-e", "frame.number")
        ).stdout
        counts[name] = len(output.splitlines())
    return counts


def require_wire_evidence(tunnel_before: dict[str, int], physical: dict[str, int],
                          tunnel_after: dict[str, int]) -> None:
    """Require both protocols before and after, with a working physical sensor during denial."""
    if any(physical[protocol] for protocol in ("ed2k", "kad")):
        raise AssertionError("Physical interface carried Rust P2P traffic")
    if not all(physical[protocol] for protocol in ("controlTcp", "controlUdp")):
        raise RuntimeError("Physical sensor did not see both control probes during tunnel withdrawal")
    if not all(counts[protocol] for counts in (tunnel_before, tunnel_after) for protocol in ("ed2k", "kad")):
        raise RuntimeError("Tunnel sensor did not see both Rust protocols before withdrawal and after readmission")


def send_controls(source: str, target: WireTarget) -> None:
    """Send a bounded TCP and UDP sensor probe from the selected physical source."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as tcp:
        tcp.bind((source, 0))
        tcp.settimeout(2)
        # A TCP SYN is sufficient for the sensor. The receiver need not accept a session.
        tcp.connect_ex((target.address, target.control_tcp_port))
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
        udp.bind((source, 0))
        udp.settimeout(2)
        udp.sendto(b"emulebb-vpn-capture-control", (target.address, target.control_udp_port))


def qualify(rust_repo: Path, inputs: Path, transition_timeout: float) -> Path:
    """Run a bounded operator-controlled tunnel withdrawal without changing provider configuration."""
    if os.name != "nt":
        raise RuntimeError("The hide.me physical-interface scenario requires native Windows")
    if not 5 <= transition_timeout <= 180:
        raise ValueError("Provider transition timeout must be between 5 and 180 seconds")
    target = WireTarget.load(inputs)
    output = get_workspace_output_root()
    runtime = rust_client.verified_runtime_stage(rust_repo, output)
    tunnel_address = str(hideme_vpn.require_full_tunnel_ready()["bindIp"])
    tunnel_hints = capture.resolve_windows_adapter_hints(tunnel_address)
    physical_address = str(ipaddress.IPv4Address(os.environ["X_LOCAL_IP"]))
    physical_hints = capture.resolve_windows_adapter_hints(physical_address)
    physical_interface = capture.resolve_capture_interface(capture.discover_capture_interfaces(), physical_hints)
    if physical_hints.guid.casefold() == tunnel_hints.guid.casefold():
        raise RuntimeError("X_LOCAL_IP must select the physical interface independently of hide.me")

    directory = output / "reports" / "rust-windows-vpn" / uuid4().hex
    directory.mkdir(parents=True)
    report = directory / "result.json"
    timeline = {"startedUnixNs": time.time_ns()}
    result = {"passed": False, "runtime": runtime, "timeline": timeline}
    profile = directory / "profile"
    api_key = secrets.token_hex(32)
    port = free_lan_port("127.0.0.1")
    url = f"http://127.0.0.1:{port}"

    def api(path, *, body=None, expect_guard=False, allow_silent_kad=False):
        try:
            response = http_json(url, f"/api/v1{path}", api_key=api_key, timeout_seconds=8,
                                 method="POST" if body is not None else "GET", body=body)
        except HTTPError as error:
            with error:
                payload = json.load(error).get("error", {})
            if error.code == 400 and payload.get("code") == "INVALID_ARGUMENT":
                message = payload.get("message", "")
                if expect_guard and "blocked by VPN guard" in message:
                    return None
                if allow_silent_kad and message == "bootstrap failed - no node responded":
                    return None
            raise
        if expect_guard:
            raise AssertionError(f"{path} accepted work after tunnel withdrawal")
        return response["data"]

    def admitted():
        network = api("/network")
        if not network["vpnGuard"]["startupBlocked"] and network["binding"]["activeInterfaceName"] == tunnel_hints.alias:
            return network
        return None

    def denied():
        network = api("/network")
        return network["vpnGuard"]["startupBlocked"] and network["diagnostics"]["readiness"] == "waiting_for_binding"

    def request_traffic(server_id, *, expect_guard=False):
        api(f"/servers/{server_id}/operations/connect", body={}, expect_guard=expect_guard)
        api("/kad/operations/bootstrap", body={"address": target.address, "port": target.kad_port},
            expect_guard=expect_guard, allow_silent_kad=not expect_guard)

    def sensor(name, interface):
        return capture.ManagedDumpcapCapture(output_path=directory / f"{name}.pcapng",
                                             capture_filter=target.capture_filter, interface=interface,
                                             maximum_size_kib=1024, require_zero_drops=True)

    def tunnel_probe(name, tunnel_ip, server_id):
        hints = capture.resolve_windows_adapter_hints(tunnel_ip)
        interface = capture.resolve_capture_interface(capture.discover_capture_interfaces(), hints)
        if interface.device == physical_interface.device:
            raise RuntimeError("Tunnel capture resolved to the physical interface")
        with sensor(name, interface) as observer:
            request_traffic(server_id)
            # Observe queued TCP sends too. Decode only after dumpcap finishes the file.
            time.sleep(2)
        return wire_counts(observer.output_path, target)

    try:
        used = {port}
        rust_client.write_rust_profile(profile, rust_repo=rust_repo, rest_addr="127.0.0.1",
                                       rest_port=port, api_key=api_key, settings={
            "network.ed2kEnabled": True,
            "network.kadEnabled": True,
            "network.servers.autoReconnect": False,
            "network.p2p.bindInterface": tunnel_hints.alias,
            "network.p2p.tcpPort": free_lan_port_with_udp_offset(tunnel_address, used),
            "network.p2p.udpPort": free_lan_udp_port(tunnel_address, used),
            "security.vpnGuard.mode": "block",
            "sharing.scanOnStartup": False,
        })
        initialize_local_discovery(rust_repo, profile / rust_client.RUST_PROFILE_METADATA_FILE)
        with ExitStack() as resources:
            daemon_log = resources.enter_context((directory / "daemon.log").open("w", encoding="utf-8"))
            process = rust_client.spawn_rust_daemon(Path(runtime["executable"]), profile, output_handle=daemon_log)
            resources.callback(rust_client.stop_process_tree, process)
            wait_until("initial Rust tunnel binding", 30, admitted)
            server_id = api("/servers", body={"address": target.address, "port": target.ed2k_port})["id"]
            with sensor("physical", physical_interface) as physical:
                result["before"] = tunnel_probe("tunnel-before", tunnel_address, server_id)
                if not all(result["before"][kind] for kind in ("ed2k", "kad")):
                    raise RuntimeError("Initial tunnel capture did not see both Rust protocols")
                timeline["initialTunnelProofUnixNs"] = time.time_ns()
                print("Disconnect hide.me now. Leave its settings unchanged.", flush=True)
                try:
                    wait_until("hide.me withdrawal", transition_timeout, lambda: not hideme_vpn.hideme_adapter_up())
                    wait_until("Rust binding retirement", 30, denied)
                    timeline["bindingRetiredUnixNs"] = time.time_ns()
                    send_controls(physical_address, target)
                    request_traffic(server_id, expect_guard=True)
                    result["restDenied"] = True
                    timeline["restDeniedUnixNs"] = time.time_ns()
                finally:
                    print("Reconnect hide.me now to restore its starting state.", flush=True)
                    restored = wait_until("hide.me restoration", transition_timeout, hideme_vpn.require_full_tunnel_ready)
                wait_until("Rust tunnel readmission", 30, admitted)
                timeline["bindingReadmittedUnixNs"] = time.time_ns()
                result["after"] = tunnel_probe("tunnel-after", str(restored["bindIp"]), server_id)
            result["physical"] = wire_counts(physical.output_path, target)
            require_wire_evidence(result["before"], result["physical"], result["after"])
            api("/app/shutdown", body={"confirmShutdown": True})
            if process.wait(timeout=15) != 0:
                raise RuntimeError("Rust daemon exited unsuccessfully")
        result["passed"] = True
    except Exception as error:
        result["errorType"] = type(error).__name__
        raise
    finally:
        timeline["finishedUnixNs"] = time.time_ns()
        with report.open("x", encoding="utf-8") as stream:
            json.dump(result, stream, indent=2)
        print(report, flush=True)
    return report
