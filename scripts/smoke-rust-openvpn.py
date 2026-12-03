#!/usr/bin/env python3
"""Exercise Rust eD2K/Kad searches in a plain OpenVPN Docker namespace.

Run from Linux/WSL with Docker. The Compose project is unique and ephemeral;
the operator's existing projects, containers, networks, and volumes are never
addressed. VPN credentials are consumed as Docker secrets and are not reported.
"""

from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import os
import re
import subprocess
import sys
import time
import tomllib
import urllib.error
import urllib.request
from pathlib import Path


SCRIPT_PATH = Path(__file__).resolve()
REPO_ROOT = SCRIPT_PATH.parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from emule_test_harness.rust_rest_contract import settings_patch
from emule_test_harness import (
    nat_live_matrix,
    rust_client,
    server_failure_accounting,
    vpn_transfer_completion,
)


REQUIRED_PRIVATE_FILES = (
    "custom.conf",
    "ca.pem",
    "StaticKey.pem",
    "openvpn_user",
    "openvpn_password",
)


def command(
    *argv: str,
    timeout: int = 60,
    check: bool = True,
    env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        argv,
        text=True,
        capture_output=True,
        timeout=timeout,
        check=check,
        env=env,
    )


def docker(*argv: str, **kwargs: object) -> subprocess.CompletedProcess[str]:
    return command("docker", *argv, **kwargs)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()



def container_logs(container: str) -> str:
    result = docker("logs", container)
    return result.stdout + result.stderr


def project_states() -> dict[str, str]:
    result = docker("compose", "ls", "--all", "--format", "json")
    return {row["Name"]: row["Status"] for row in json.loads(result.stdout)}


def request_json(
    url: str,
    key: str,
    *,
    method: str = "GET",
    payload: dict[str, object] | None = None,
    timeout: float = 10,
) -> dict[str, object]:
    body = None
    headers = {"X-API-Key": key}
    if payload is not None:
        body = json.dumps(payload).encode("utf-8")
        headers["Content-Type"] = "application/json"
    request = urllib.request.Request(url, headers=headers, data=body, method=method)
    with urllib.request.urlopen(request, timeout=timeout) as response:
        value = json.load(response)
    if not isinstance(value, dict):
        raise RuntimeError(f"REST response from {url} was not an object")
    return value


def container_request_json(
    container: str,
    url: str,
    key: str,
    *,
    method: str = "GET",
    payload: dict[str, object] | None = None,
    expected_status: int | None = None,
) -> dict[str, object]:
    argv = [
        "exec",
        container,
        "curl",
        "--silent",
        "--show-error",
        "--write-out",
        r"\n%{http_code}",
        "--max-time",
        "20",
        "--header",
        f"X-API-Key: {key}",
        "--request",
        method,
    ]
    if payload is not None or method == "POST":
        argv.extend(
            (
                "--header",
                "Content-Type: application/json",
                "--data",
                json.dumps(payload or {}),
            )
        )
    argv.append(url)
    document, _, status = docker(*argv).stdout.rpartition("\n")
    code = int(status.strip())
    if (expected_status is None and not 200 <= code < 300) or (
        expected_status is not None and code != expected_status
    ):
        raise RuntimeError(f"unexpected HTTP {code} from container REST {method} {url}")
    decoded = json.loads(document)
    if not isinstance(decoded, dict):
        raise RuntimeError("container REST response was not an object")
    return decoded


def url_is_reachable(url: str, key: str) -> bool:
    request = urllib.request.Request(url, headers={"X-API-Key": key})
    try:
        with urllib.request.urlopen(request, timeout=3):
            return True
    except urllib.error.HTTPError:
        return True
    except (urllib.error.URLError, TimeoutError, OSError):
        return False


def response_data(payload: dict[str, object]) -> dict[str, object]:
    data = payload.get("data", payload)
    if not isinstance(data, dict):
        raise RuntimeError("REST response data was not an object")
    return data


def public_network_state(payload: dict[str, object]) -> tuple[bool, int]:
    data = response_data(payload)
    stats = data.get("stats", {})
    kad = data.get("kad", {})
    if not isinstance(stats, dict) or not isinstance(kad, dict):
        return False, 0
    return bool(stats.get("ed2kConnected")), int(kad.get("contactCount") or 0)


def redact_logs(text: str) -> str:
    text = re.sub(r"(?<![A-Za-z0-9])(?:\d{1,3}\.){3}\d{1,3}(?![A-Za-z0-9])", "[IP_REDACTED]", text)
    return re.sub(
        r"(?i)(username|password)(\s*[=:]\s*)\S+",
        r"\1\2[REDACTED]",
        text,
    )[-4000:]


def search_log_signals(text: str) -> list[str]:
    patterns = (
        "sent ED2K background keyword search",
        "completed ED2K background keyword search",
        "ED2K background keyword search returned no results",
        "ED2K background keyword search failed",
        "ED2K UDP keyword search attempt",
        "failed to send ED2K UDP keyword search",
        "discarding malformed ED2K UDP keyword-search response",
        "traversal phase1 done",
        "traversal phase2:",
        "traversal phase2 done",
        "kad keyword search stream summary",
        "kad recv decode-failed",
        "kad recv opcode=KADEMLIA2_SEARCH_RES",
        "kad recv dropping-unrequested-response",
        "tracker-dropping",
    )
    return [
        redact_logs(line)
        for line in text.splitlines()
        if any(pattern in line for pattern in patterns)
    ][-200:]


def start_packet_capture(
    *,
    namespace_container: str,
    capture_name: str,
    capture_image: str,
    capture_mount: str,
    pcap_name: str,
) -> None:
    docker(
        "run",
        "--detach",
        "--name",
        capture_name,
        "--network",
        f"container:{namespace_container}",
        "--cap-add",
        "NET_RAW",
        "--volume",
        capture_mount,
        capture_image,
        "tcpdump",
        "-U",
        "-n",
        "-i",
        "tun0",
        "-w",
        f"/proof/{pcap_name}",
        "ip and (tcp or udp)",
    )
    time.sleep(1)


def stop_packet_capture(capture_name: str) -> None:
    docker("kill", "--signal", "SIGINT", capture_name, check=False)
    docker("wait", capture_name, check=False)
    docker("rm", capture_name, check=False)


def decoded_packet_count(
    *,
    capture_image: str,
    capture_mount: str,
    pcap_name: str,
    packet_filter: str,
) -> int:
    decoded = docker(
        "run",
        "--rm",
        "--volume",
        capture_mount,
        capture_image,
        "tcpdump",
        "-nn",
        "-r",
        f"/proof/{pcap_name}",
        packet_filter,
        check=False,
    )
    if decoded.returncode:
        raise RuntimeError("could not decode search packet capture")
    return len([line for line in decoded.stdout.splitlines() if line.strip()])


def packet_capture_summary(
    *,
    capture_image: str,
    capture_mount: str,
    pcap: Path,
    tun_ip: str,
) -> dict[str, object]:
    if not pcap.is_file() or pcap.stat().st_size < 24:
        raise RuntimeError("search packet capture was not saved as a readable PCAP")
    common = {
        "capture_image": capture_image,
        "capture_mount": capture_mount,
        "pcap_name": pcap.name,
    }
    return {
        "pcap": str(pcap),
        "pcapBytes": pcap.stat().st_size,
        "packetCount": decoded_packet_count(packet_filter="ip and (tcp or udp)", **common),
        "outboundPacketCount": decoded_packet_count(
            packet_filter=f"src host {tun_ip}", **common
        ),
        "inboundPacketCount": decoded_packet_count(
            packet_filter=f"dst host {tun_ip}", **common
        ),
        "outboundUdpPacketCount": decoded_packet_count(
            packet_filter=f"udp and src host {tun_ip}", **common
        ),
        "inboundUdpPacketCount": decoded_packet_count(
            packet_filter=f"udp and dst host {tun_ip}", **common
        ),
        "outboundTcpPacketCount": decoded_packet_count(
            packet_filter=f"tcp and src host {tun_ip}", **common
        ),
        "inboundTcpPacketCount": decoded_packet_count(
            packet_filter=f"tcp and dst host {tun_ip}", **common
        ),
    }


def run_search(
    api: str,
    api_key: str,
    *,
    method: str,
    query: str,
    timeout_seconds: int,
) -> dict[str, object]:
    started = response_data(
        request_json(
            api + "/searches",
            api_key,
            method="POST",
            payload={"query": query, "method": method, "type": ""},
        )
    )
    search_id = str(started.get("id") or "").strip()
    if not search_id:
        raise RuntimeError(f"{method} search did not return an id")
    deadline = time.monotonic() + timeout_seconds
    maximum_count = 0
    final_status = "unknown"
    samples: list[dict[str, object]] = []
    try:
        while True:
            current = response_data(
                request_json(api + f"/searches/{search_id}", api_key)
            )
            results = current.get("items", current.get("results", []))
            if not isinstance(results, list):
                raise RuntimeError(f"{method} search results were not a list")
            total = current.get("total", len(results))
            result_count = int(total) if isinstance(total, int) else len(results)
            maximum_count = max(maximum_count, result_count)
            final_status = str(current.get("status") or "unknown")
            samples.append(
                {
                    "elapsedSeconds": timeout_seconds - max(0, int(deadline - time.monotonic())),
                    "resultCount": result_count,
                    "pageItemCount": len(results),
                    "status": final_status,
                }
            )
            if final_status == "complete" or time.monotonic() >= deadline:
                break
            time.sleep(5)
    finally:
        try:
            request_json(api + f"/searches/{search_id}", api_key, method="DELETE")
        except Exception:
            pass
    return {
        "method": method,
        "query": query,
        "maximumResultCount": maximum_count,
        "finalStatus": final_status,
        "timedOut": time.monotonic() >= deadline and final_status != "complete",
        "samples": samples,
    }


def require_tunnel_guard_denial(container: str, api: str, key: str) -> None:
    """Wait for route retirement, then check the live control plane rejects connect."""
    deadline = time.monotonic() + 30
    while True:
        network = response_data(container_request_json(container, api + "/network", key))
        if (network["diagnostics"]["readiness"] == "waiting_for_binding"
                and network["vpnGuard"]["startupBlocked"]):
            break
        if time.monotonic() >= deadline:
            raise RuntimeError("Rust did not retire the lost tunnel route")
        time.sleep(1)
    denied = container_request_json(
        container, api + "/servers/operations/connect", key, method="POST", expected_status=400,
    )
    error = denied.get("error", {})
    if error.get("code") != "INVALID_ARGUMENT" or "blocked by VPN guard" not in error.get("message", ""):
        raise RuntimeError("Rust did not reject connect through VPN Guard")


def dns_endpoint(raw: str) -> str:
    """Parse one IPv4 resolver endpoint for the selected tunnel."""
    address, separator, port = raw.partition(":")
    try:
        ip = ipaddress.IPv4Address(address)
        number = int(port) if separator and port.isascii() and port.isdecimal() else 0
    except ValueError as error:
        raise argparse.ArgumentTypeError("DNS server must be a non-loopback IPv4:port") from error
    if (not 1 <= number <= 65535 or ip.is_loopback or ip.is_unspecified
            or ip.is_multicast or ip == ipaddress.IPv4Address("255.255.255.255")):
        raise argparse.ArgumentTypeError("DNS server must be a non-loopback unicast IPv4:port")
    return f"{ip}:{number}"


def openvpn_profile_settings(binding_mode: str, dns_servers: list[str]) -> dict[str, str]:
    """Return offline settings applied before the daemon starts."""
    if binding_mode == "none":
        return {}
    return {
        "network.p2p.bindInterface": "tun0",
        "security.vpnGuard.mode": "block",
        "network.hostnameLookup.dnsServers": json.dumps(dns_servers),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive", type=Path, required=True)
    parser.add_argument("--compose", type=Path, required=True)
    parser.add_argument("--private-root", type=Path, required=True)
    parser.add_argument("--report", type=Path, required=True)
    parser.add_argument(
        "--inputs", type=Path, default=REPO_ROOT / "live-wire-inputs.local.json"
    )
    parser.add_argument(
        "--complete-transfer",
        action="store_true",
        help="Complete and SHA-256 verify the single exact allowlisted transfer.",
    )
    parser.add_argument("--transfer-timeout-seconds", type=float, default=3600.0)
    parser.add_argument("--image", default="ghcr.io/emulebb/emulebb-rust:0.1.0-beta.1")
    parser.add_argument(
        "--openvpn-image",
        default="local/emulebb-test-openvpn-client:alpine-3.22",
    )
    parser.add_argument("--capture-image", default="nicolaka/netshoot:v0.13")
    parser.add_argument("--expected-executable-sha256")
    parser.add_argument("--query", default="ubuntu")
    parser.add_argument(
        "--binding-mode",
        choices=("none", "interface", "interface-ip"),
        default="interface",
        help="Reproduce no P2P binding, tun0 interface binding, or tun0 interface+IP binding",
    )
    parser.add_argument(
        "--methods",
        choices=("server", "global", "kad"),
        nargs="+",
        default=("server", "global", "kad"),
    )
    parser.add_argument(
        "--dns-server", action="append", type=dns_endpoint, default=[],
        help="Non-loopback IPv4:port resolver reachable over tun0. Repeat for up to eight servers.",
    )
    parser.add_argument("--repeat-searches", type=int, default=1)
    parser.add_argument("--rust-log", default="info")
    parser.add_argument(
        "--tunnel-egress-delay-ms",
        type=int,
        metavar="MILLISECONDS",
        help="Add controlled tun0 egress latency after network readiness",
    )
    parser.add_argument(
        "--drop-inbound-packets-over",
        type=int,
        metavar="BYTES",
        help="Drop inbound tun0 IP packets at or above this size after readiness",
    )
    parser.add_argument("--disable-protocol-obfuscation", action="store_true")
    parser.add_argument(
        "--nat-matrix",
        action="store_true",
        help="Run the capability-aware PCP/NAT-PMP and MiniUPnPc matrix.",
    )
    parser.add_argument(
        "--allow-unsupported-nat",
        action="store_true",
        help="Record unsupported live NAT backends without aborting later smoke phases.",
    )
    parser.add_argument(
        "--vpn-gateway",
        help="Explicit tun0 PCP/NAT-PMP gateway; otherwise discover it from the tun0 route table.",
    )
    parser.add_argument(
        "--igd-url",
        default=os.environ.get("HIDE_IGD_URL"),
        help="Explicit VPN IGD URL or IPv4 address used for strict MiniUPnPc cases.",
    )
    args = parser.parse_args()
    if args.binding_mode != "none" and not args.dns_server:
        parser.error("--dns-server is required for selected tunnel bindings")
    if len(args.dns_server) > 8 or len(set(args.dns_server)) != len(args.dns_server):
        parser.error("supply up to eight distinct --dns-server endpoints")
    if args.binding_mode == "none" and args.dns_server:
        parser.error("--dns-server requires a selected tunnel binding")

    if not args.archive.is_file() or not args.compose.is_file():
        raise RuntimeError("the OCI archive and Compose file must exist")
    for name in REQUIRED_PRIVATE_FILES:
        if not (args.private_root / name).is_file():
            raise RuntimeError(f"VPN private root lacks {name}")
    if args.report.exists():
        raise RuntimeError("refusing to overwrite an existing report")
    off_tunnel_pcap = args.report.with_suffix(".off-tunnel.pcap")
    if off_tunnel_pcap.exists():
        raise RuntimeError("refusing to overwrite an existing off-tunnel capture")
    expected_sha256 = (args.expected_executable_sha256 or "").lower()
    if expected_sha256 and not re.fullmatch(r"[0-9a-f]{64}", expected_sha256):
        raise RuntimeError("--expected-executable-sha256 must be a lowercase SHA-256 digest")
    if args.drop_inbound_packets_over is not None and not 68 <= args.drop_inbound_packets_over <= 65_535:
        raise RuntimeError("--drop-inbound-packets-over must be between 68 and 65535")
    if args.tunnel_egress_delay_ms is not None and not 1 <= args.tunnel_egress_delay_ms <= 5_000:
        raise RuntimeError("--tunnel-egress-delay-ms must be between 1 and 5000")
    if not 1 <= args.repeat_searches <= 5:
        raise RuntimeError("--repeat-searches must be between 1 and 5")
    if args.nat_matrix and not args.igd_url:
        raise RuntimeError("--nat-matrix requires --igd-url (or HIDE_IGD_URL)")
    if args.complete_transfer and not args.inputs.is_file():
        raise RuntimeError("--complete-transfer requires an existing --inputs allowlist")
    if args.transfer_timeout_seconds <= 0:
        raise RuntimeError("--transfer-timeout-seconds must be positive")
    args.report.parent.mkdir(parents=True, exist_ok=True)

    project = f"emulebb-rust-openvpn-proof-{os.getpid()}"
    before = project_states()
    if project in before:
        raise RuntimeError("refusing to reuse an existing Compose project")
    env = {
        **os.environ,
        "EMULEBB_TEST_VPN_PRIVATE_ROOT": str(args.private_root.resolve()),
        "EMULEBB_TEST_RUST_LOG": args.rust_log,
        "EMULEBB_TEST_RUST_IMAGE": args.image,
    }
    compose = (
        "docker",
        "compose",
        "--project-name",
        project,
        "--file",
        str(args.compose.resolve()),
    )
    report: dict[str, object] = {
        "schema": "emulebb.rust.openvpn-search-proof/1",
        "status": "failed",
        "project": project,
        "archive": str(args.archive.resolve()),
        "archiveSha256": sha256_file(args.archive),
        "compose": str(args.compose.resolve()),
        "composeSha256": sha256_file(args.compose),
        "image": args.image,
        "openvpnImage": args.openvpn_image,
        "captureImage": args.capture_image,
        "query": args.query,
        "bindingMode": args.binding_mode,
        "searchMethods": args.methods,
        "searchRepeatCount": args.repeat_searches,
        "protocolObfuscationRequested": not (
            args.disable_protocol_obfuscation or args.nat_matrix
        ),
    }
    if args.drop_inbound_packets_over is not None:
        report["inboundPacketDropThresholdBytes"] = args.drop_inbound_packets_over
    if args.tunnel_egress_delay_ms is not None:
        report["tunnelEgressDelayMs"] = args.tunnel_egress_delay_ms
    started = False
    completed = False
    capture_names: list[str] = []
    try:
        command(*compose, "config", "--quiet", env=env)
        docker("load", "--input", str(args.archive.resolve()), timeout=300)
        docker("image", "inspect", args.image)
        docker(
            "build",
            "--tag",
            args.openvpn_image,
            str(args.compose.resolve().parent),
            timeout=300,
        )
        report["openvpnImageId"] = docker(
            "image", "inspect", args.openvpn_image, "--format", "{{.Id}}"
        ).stdout.strip()
        if docker("image", "inspect", args.capture_image, check=False).returncode:
            docker("pull", args.capture_image, timeout=300)
        report["captureImageId"] = docker(
            "image", "inspect", args.capture_image, "--format", "{{.Id}}"
        ).stdout.strip()
        started = True
        command(*compose, "up", "--detach", "--no-build", "--pull", "never", "openvpn",
                env=env, timeout=180)
        rust_client.prepare_container_profile(
            command, compose, env=env,
            settings=openvpn_profile_settings(args.binding_mode, args.dns_server),
        )
        command(
            *compose,
            "up",
            "--detach",
            "--no-build",
            "--pull",
            "never",
            "emulebb-rust",
            env=env,
            timeout=180,
        )
        openvpn = command(*compose, "ps", "--quiet", "openvpn", env=env).stdout.strip()
        rust = command(*compose, "ps", "--quiet", "emulebb-rust", env=env).stdout.strip()
        if not openvpn or not rust:
            raise RuntimeError("isolated OpenVPN/Rust containers were not created")
        bridge_ip = docker(
            "inspect",
            "--format",
            "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}",
            openvpn,
        ).stdout.strip()
        ipaddress.IPv4Address(bridge_ip)
        report["testBridgeIp"] = bridge_ip
        vpn_executable = docker("exec", openvpn, "readlink", "/proc/1/exe").stdout.strip()
        if vpn_executable != "/usr/sbin/openvpn":
            raise RuntimeError("VPN namespace is not owned by a plain OpenVPN process")
        report["plainOpenvpnProcess"] = True
        report["vpnPidOneExecutable"] = vpn_executable

        executable_sha256 = docker(
            "exec", rust, "sha256sum", "/usr/lib/emulebb-rust/emulebb-rust"
        ).stdout.split()[0].lower()
        report["rustExecutableSha256"] = executable_sha256
        if expected_sha256 and executable_sha256 != expected_sha256:
            raise RuntimeError("Rust executable SHA-256 does not match the certified binary")
        report["rustExecutableMatchesExpected"] = bool(expected_sha256)

        tun = docker("exec", openvpn, "ip", "-4", "-o", "addr", "show", "dev", "tun0")
        if not tun.stdout.strip():
            raise RuntimeError("plain OpenVPN did not create an IPv4 tun0")
        tun_ip = nat_live_matrix.tunnel_ipv4(tun.stdout)
        route = docker("exec", openvpn, "ip", "-4", "route", "get", "1.1.1.1")
        if not re.search(r"\bdev tun0\b", route.stdout):
            raise RuntimeError("public IPv4 routing is not directed through tun0")
        route_table = docker("exec", openvpn, "ip", "-4", "route", "show").stdout
        tun_route_table = docker(
            "exec", openvpn, "ip", "-4", "route", "show", "dev", "tun0"
        ).stdout
        vpn_gateway = nat_live_matrix.tunnel_gateway(
            tun_route_table, args.vpn_gateway
        )
        igd_ip = nat_live_matrix.igd_ipv4(args.igd_url) if args.igd_url else None
        report["literalDefaultRouteUsesTun0"] = bool(
            re.search(r"^default(?:\s+.*)?\s+dev tun0(?:\s|$)", route_table, re.MULTILINE)
        )
        report["tun0HasSplitDefaultRoutes"] = all(
            re.search(rf"^{re.escape(prefix)}(?:\s+.*)?\s+dev tun0(?:\s|$)", route_table, re.MULTILINE)
            for prefix in ("0.0.0.0/1", "128.0.0.0/1")
        )
        report["tun0Present"] = True
        report["publicRouteUsesTun0"] = True

        deadline = time.monotonic() + 120
        while True:
            page = docker(
                "exec",
                rust,
                "curl",
                "--fail",
                "--silent",
                "--max-time",
                "3",
                "http://127.0.0.1:20017/",
                check=False,
            )
            if page.returncode == 0 and "eMuleBB WebUI" in page.stdout:
                break
            if time.monotonic() >= deadline:
                raise RuntimeError("Rust WebUI did not start in the OpenVPN namespace")
            time.sleep(2)
        settings = docker(
            "exec",
            rust,
            "cat",
            "/config/emulebb-rust/emulebb-rust-settings.toml",
        ).stdout
        api_key = tomllib.loads(settings)["rest"]["api_key"]
        api = "http://127.0.0.1:14712/api/v1"
        effective = response_data(request_json(api + "/settings", api_key))["effective"]
        wanted_interface = None if args.binding_mode == "none" else "tun0"
        if effective["network"]["p2p"]["bindInterface"] != wanted_interface:
            raise RuntimeError("Rust effective interface does not match the requested binding mode")
        if wanted_interface and effective["security"]["vpnGuard"]["mode"] != "block":
            raise RuntimeError("Rust effective VPN guard is not blocking")
        if wanted_interface:
            if effective["network"]["hostnameLookup"]["dnsServers"] != args.dns_server:
                raise RuntimeError("Rust effective DNS servers do not match the requested tunnel resolvers")
            for endpoint in args.dns_server:
                address = endpoint.split(":", 1)[0]
                dns_route = docker("exec", openvpn, "ip", "-4", "route", "get", address)
                if not re.search(r"\bdev tun0\b", dns_route.stdout):
                    raise RuntimeError("a configured DNS resolver is not routed through tun0")
            report["tunnelDnsServerCount"] = len(args.dns_server)
        report["p2pInterfacePinned"] = wanted_interface is not None
        settings_values: dict[str, object] = {}
        if args.disable_protocol_obfuscation or args.nat_matrix:
            settings_values["security"] = {"obfuscationEnabled": False}
        if args.binding_mode == "interface-ip":
            settings_values["network"] = {"p2p": {"bindInterface": "tun0", "bindIp": tun_ip}}
        if settings_values:
            snapshot = request_json(api + "/settings", api_key, timeout=90)
            updated = response_data(request_json(
                api + "/settings", api_key, method="PATCH",
                payload=settings_patch(snapshot, set_values=settings_values), timeout=90))
            saved = updated["saved"]
            if args.disable_protocol_obfuscation or args.nat_matrix:
                if saved["security"]["obfuscationEnabled"]["value"] is not False:
                    raise RuntimeError("REST settings PATCH did not disable protocol obfuscation")
            if args.binding_mode == "interface-ip":
                if saved["network"]["p2p"]["bindIp"]["value"] != tun_ip:
                    raise RuntimeError("REST settings PATCH did not set the tun0 P2P bind IP")
            command(*compose, "restart", "emulebb-rust", env=env, timeout=90)
            deadline = time.monotonic() + 120
            while True:
                page = docker(
                    "exec",
                    rust,
                    "curl",
                    "--fail",
                    "--silent",
                    "--max-time",
                    "3",
                    "http://127.0.0.1:20017/",
                    check=False,
                )
                if page.returncode == 0 and "eMuleBB WebUI" in page.stdout:
                    break
                if time.monotonic() >= deadline:
                    raise RuntimeError("Rust WebUI did not restart after settings update")
                time.sleep(2)
            persisted = response_data(request_json(api + "/settings", api_key, timeout=90))
            if persisted["application"]["pendingRestart"] or persisted["application"]["failed"]:
                raise RuntimeError("Saved VPN settings were not applied after restart")
            effective = persisted["effective"]
            if args.disable_protocol_obfuscation or args.nat_matrix:
                if effective["security"]["obfuscationEnabled"] is not False:
                    raise RuntimeError("protocol-obfuscation setting did not persist across restart")
            if args.binding_mode == "interface-ip":
                if effective["network"]["p2p"]["bindIp"] != tun_ip:
                    raise RuntimeError("P2P bind IP did not persist across restart")
                report["p2pBindIpMatchesTun0"] = True
        report["protocolObfuscationEnabled"] = not (
            args.disable_protocol_obfuscation or args.nat_matrix
        )

        if args.nat_matrix:
            def apply_nat_settings(payload: dict[str, object]) -> dict[str, object]:
                return request_json(
                    api + "/settings",
                    api_key,
                    method="PATCH",
                    payload=payload,
                    timeout=90,
                )

            def restart_for_nat() -> None:
                command(*compose, "restart", "emulebb-rust", env=env, timeout=90)
                restart_deadline = time.monotonic() + 120
                while True:
                    page = docker(
                        "exec",
                        rust,
                        "curl",
                        "--fail",
                        "--silent",
                        "--max-time",
                        "3",
                        "http://127.0.0.1:20017/",
                        check=False,
                    )
                    if page.returncode == 0 and "eMuleBB WebUI" in page.stdout:
                        return
                    if time.monotonic() >= restart_deadline:
                        raise RuntimeError("Rust WebUI did not restart for NAT matrix case")
                    time.sleep(2)

            report["natMatrix"] = nat_live_matrix.run_matrix(
                read_settings=lambda: request_json(api + "/settings", api_key, timeout=90),
                apply_settings=apply_nat_settings,
                restart_daemon=restart_for_nat,
                read_nat_status=lambda: request_json(
                    api + "/nat", api_key, timeout=90
                ),
                read_network=lambda: request_json(api + "/network", api_key, timeout=90),
                daemon_alive=lambda: docker(
                    "inspect", "--format", "{{.State.Running}}", rust, check=False
                ).stdout.strip()
                == "true",
                bind_ip=tun_ip,
                pcp_server_ip=vpn_gateway,
                igd_ip=igd_ip,
                require_supported=not args.allow_unsupported_nat,
            )
            if not report["natMatrix"]["passed"]:
                raise RuntimeError("one or more capability-aware NAT matrix cases failed")

        network = response_data(request_json(api + "/network", api_key))
        binding = network.get("binding", {})
        if not isinstance(binding, dict):
            raise RuntimeError("network binding response was not an object")
        configured_address = binding.get("configuredAddress")
        report["resolvedP2pBindMatchesTun0"] = configured_address == tun_ip
        eth0 = docker("exec", openvpn, "ip", "-4", "-o", "addr", "show", "dev", "eth0")
        eth0_match = re.search(r"\binet (\d{1,3}(?:\.\d{1,3}){3})/", eth0.stdout)
        report["resolvedP2pBindMatchesEth0"] = bool(
            eth0_match and configured_address == eth0_match.group(1)
        )

        deadline = time.monotonic() + 240
        connected = False
        kad_contacts = 0
        while time.monotonic() < deadline:
            status = request_json(api + "/status", api_key)
            connected, kad_contacts = public_network_state(status)
            if connected and kad_contacts > 0:
                break
            time.sleep(3)
        report["ed2kConnected"] = connected
        report["kadContactCount"] = kad_contacts
        if args.binding_mode == "none":
            ready = kad_contacts > 0
        else:
            ready = connected and kad_contacts > 0
        if not ready:
            raise RuntimeError("eD2K and Kad did not become ready through plain OpenVPN")

        if args.complete_transfer:
            transfer = vpn_transfer_completion.load_exact_transfer(args.inputs)
            report["transferCompletion"] = vpn_transfer_completion.wait_for_completion(
                row=transfer,
                create_download=lambda payload: response_data(request_json(
                    api + "/downloads",
                    api_key,
                    method="POST",
                    payload=payload,
                )),
                read_download=lambda download_id: response_data(
                    request_json(api + f"/downloads/{download_id}", api_key)
                ),
                verify_delivered_sha256=lambda path, size, digest: vpn_transfer_completion.container_delivery_matches(
                    docker, rust, path, size, digest
                ),
                read_daemon_logs=lambda: container_logs(rust),
                timeout_seconds=args.transfer_timeout_seconds,
            )

        if args.tunnel_egress_delay_ms is not None:
            docker(
                "exec",
                openvpn,
                "tc",
                "qdisc",
                "replace",
                "dev",
                "tun0",
                "root",
                "netem",
                "delay",
                f"{args.tunnel_egress_delay_ms}ms",
            )
            report["tunnelEgressDelayInstalled"] = True

        if args.drop_inbound_packets_over is not None:
            docker(
                "exec",
                openvpn,
                "iptables",
                "--insert",
                "INPUT",
                "1",
                "--in-interface",
                "tun0",
                "--match",
                "length",
                "--length",
                f"{args.drop_inbound_packets_over}:65535",
                "--jump",
                "DROP",
            )
            report["inboundPacketDropInstalled"] = True

        observations = []
        capture_mount = f"{args.report.parent.resolve()}:/proof"
        search_timeouts = {"server": 60, "global": 90, "kad": 120}
        for iteration in range(1, args.repeat_searches + 1):
            for method in args.methods:
                if method in {"server", "global"} and not connected:
                    observations.append(
                        {
                            "iteration": iteration,
                            "method": method,
                            "query": args.query,
                            "skipped": True,
                            "reason": "ed2k-not-connected",
                            "maximumResultCount": 0,
                        }
                    )
                    continue
                timeout_seconds = search_timeouts[method]
                label = method if args.repeat_searches == 1 else f"{iteration:02d}.{method}"
                capture_name = f"{project}-{iteration}-{method}-capture"
                pcap = args.report.with_name(f"{args.report.stem}.{label}.pcap")
                if pcap.exists():
                    raise RuntimeError(f"refusing to overwrite search capture {pcap.name}")
                capture_names.append(capture_name)
                start_packet_capture(
                    namespace_container=openvpn,
                    capture_name=capture_name,
                    capture_image=args.capture_image,
                    capture_mount=capture_mount,
                    pcap_name=pcap.name,
                )
                try:
                    observation = run_search(
                        api,
                        api_key,
                        method=method,
                        query=args.query,
                        timeout_seconds=timeout_seconds,
                    )
                finally:
                    stop_packet_capture(capture_name)
                    capture_names.remove(capture_name)
                observation["iteration"] = iteration
                observation["capture"] = packet_capture_summary(
                    capture_image=args.capture_image,
                    capture_mount=capture_mount,
                    pcap=pcap,
                    tun_ip=tun_ip,
                )
                observations.append(observation)
        report["searches"] = observations
        report["ed2kSearchHasResults"] = any(
            item["method"] in {"server", "global"} and item["maximumResultCount"] > 0
            for item in observations
        )
        report["kadSearchHasResults"] = any(
            item["method"] == "kad" and item["maximumResultCount"] > 0
            for item in observations
        )
        rust_logs = docker("logs", rust, check=False)
        report["searchLogSignals"] = search_log_signals(rust_logs.stdout + rust_logs.stderr)
        before_tunnel_failure = request_json(api + "/servers", api_key)
        report["serverBeforeTunnelFailure"] = (
            server_failure_accounting.connected_server_snapshot(before_tunnel_failure)
        )
        logs_before_failure = container_logs(rust)
        packet_filter = f"src host {bridge_ip} and ip and (tcp or udp)"
        positive = docker(
            "run",
            "--rm",
            "--network",
            "host",
            "--cap-add",
            "NET_RAW",
            args.capture_image,
            "timeout",
            "30",
            "tcpdump",
            "-n",
            "-q",
            "-e",
            "-i",
            "any",
            "-c",
            "1",
            packet_filter,
            timeout=50,
            check=False,
        )
        if not [line for line in positive.stdout.splitlines() if line.strip()]:
            raise RuntimeError(
                "host packet sensor did not see plain-OpenVPN test egress: "
                + positive.stderr[-500:]
            )
        report["captureSensorPositive"] = True

        command(*compose, "stop", "--timeout", "10", "openvpn", env=env, timeout=45)
        still_running = (
            docker(
                "inspect", "--format", "{{.State.Running}}", rust, check=False
            ).stdout.strip()
            == "true"
        )
        report["rustRunningAfterTunnelDown"] = still_running
        if not still_running:
            raise RuntimeError("Rust daemon stopped instead of remaining isolated")
        interfaces = docker(
            "run",
            "--rm",
            "--network",
            f"container:{rust}",
            args.capture_image,
            "ip",
            "-o",
            "link",
            "show",
        )
        remaining_interfaces = re.findall(r"\d+: ([^:]+):", interfaces.stdout)
        report["remainingInterfaces"] = remaining_interfaces
        if set(remaining_interfaces) - {"lo"}:
            raise RuntimeError(
                f"non-loopback interface remained after OpenVPN shutdown: {remaining_interfaces}"
            )
        if url_is_reachable("http://127.0.0.1:14712/api/v1/status", api_key):
            raise RuntimeError("host-published REST remained reachable after OpenVPN shutdown")
        report["hostRestIsolatedAfterTunnelDown"] = True
        namespace_api = "http://127.0.0.1:20017/api/v1"
        container_request_json(
            rust,
            namespace_api + "/servers/operations/disconnect",
            api_key,
            method="POST",
            payload={},
        )
        if wanted_interface:
            require_tunnel_guard_denial(rust, namespace_api, api_key)
            report["vpnGuardDeniedConnectAfterTunnelDown"] = True
        else:
            container_request_json(
                rust,
                namespace_api + "/servers/operations/connect",
                api_key,
                method="POST",
                payload={},
            )
            accounting_deadline = time.monotonic() + 45
            evidence: dict[str, object] = {"passed": False}
            while time.monotonic() < accounting_deadline:
                fresh_logs = container_logs(rust)[len(logs_before_failure):]
                evidence = server_failure_accounting.ignored_failure_log_evidence(
                    fresh_logs
                )
                if evidence["passed"]:
                    break
                time.sleep(2)
            report["classifiedFailureLogEvidence"] = evidence
            if not evidence["passed"]:
                raise RuntimeError(
                    "OpenVPN-down retry did not emit classified ignored-failure diagnostics"
                )
        after_tunnel_failure = container_request_json(
            rust, namespace_api + "/servers", api_key
        )
        report["tunnelFailureAccounting"] = (
            server_failure_accounting.compare_after_local_failure(
                before_tunnel_failure,
                after_tunnel_failure,
            )
        )
        if not report["tunnelFailureAccounting"]["passed"]:
            raise RuntimeError("OpenVPN tunnel failure changed ED2K server health")

        off_tunnel_capture = docker(
            "run",
            "--rm",
            "--network",
            "host",
            "--cap-add",
            "NET_RAW",
            "--volume",
            capture_mount,
            args.capture_image,
            "timeout",
            "45",
            "tcpdump",
            "-U",
            "-n",
            "-i",
            "any",
            "-c",
            "1",
            "-w",
            f"/proof/{off_tunnel_pcap.name}",
            packet_filter,
            timeout=65,
            check=False,
        )
        if off_tunnel_capture.returncode not in (0, 124):
            raise RuntimeError("OpenVPN off-tunnel capture failed")
        if not off_tunnel_pcap.is_file() or off_tunnel_pcap.stat().st_size < 24:
            raise RuntimeError("OpenVPN off-tunnel capture was not a readable PCAP")
        off_tunnel_count = decoded_packet_count(
            capture_image=args.capture_image,
            capture_mount=capture_mount,
            pcap_name=off_tunnel_pcap.name,
            packet_filter=packet_filter,
        )
        report["offTunnelPacketCount"] = off_tunnel_count
        report["offTunnelPcap"] = str(off_tunnel_pcap)
        report["offTunnelPcapBytes"] = off_tunnel_pcap.stat().st_size
        if off_tunnel_count:
            raise RuntimeError("off-tunnel IPv4 packet observed after OpenVPN shutdown")

        command(*compose, "start", "openvpn", env=env, timeout=120)
        recovery_deadline = time.monotonic() + 180
        while time.monotonic() < recovery_deadline:
            health = docker(
                "inspect",
                "--format",
                "{{.State.Health.Status}}",
                openvpn,
                check=False,
            ).stdout.strip()
            if health == "healthy":
                break
            time.sleep(2)
        else:
            raise RuntimeError("plain OpenVPN tunnel did not recover")
        # A service using network_mode: service:openvpn stays alive in the old
        # loopback-only namespace when its owner is stopped.  Restart it after
        # the owner is healthy so Docker joins the owner's new namespace while
        # retaining the profile volume and durable server health.
        command(*compose, "restart", "emulebb-rust", env=env, timeout=120)
        report["rustRestartedForNamespaceRecovery"] = True
        recovery_deadline = time.monotonic() + 120
        while time.monotonic() < recovery_deadline:
            if url_is_reachable(
                "http://127.0.0.1:14712/api/v1/status", api_key
            ):
                break
            time.sleep(2)
        else:
            raise RuntimeError("host REST did not recover in the restored OpenVPN namespace")
        connect_deadline = time.monotonic() + 60
        while time.monotonic() < connect_deadline:
            try:
                request_json(
                    api + "/servers/operations/connect",
                    api_key,
                    method="POST",
                    payload={},
                    timeout=10,
                )
                break
            except (urllib.error.URLError, TimeoutError, OSError):
                time.sleep(2)
        else:
            raise RuntimeError("REST connect request did not recover with OpenVPN")
        recovery_deadline = time.monotonic() + 240
        while time.monotonic() < recovery_deadline:
            try:
                recovered_status = request_json(api + "/status", api_key)
            except (urllib.error.URLError, TimeoutError, OSError):
                time.sleep(3)
                continue
            recovered_connected, recovered_contacts = public_network_state(
                recovered_status
            )
            if recovered_connected and recovered_contacts > 0:
                break
            time.sleep(3)
        else:
            raise RuntimeError("ED2K/Kad did not recover after OpenVPN restart")
        report["tunnelRecovered"] = True
        report["recoveryAccounting"] = (
            server_failure_accounting.compare_after_local_failure(
                before_tunnel_failure,
                request_json(api + "/servers", api_key),
            )
        )
        if not report["recoveryAccounting"]["passed"]:
            raise RuntimeError("server health changed after OpenVPN recovery")
        completed = True
    except Exception as error:
        report["error"] = str(error)
        if started:
            logs = command(*compose, "logs", "--tail", "80", env=env, check=False)
            report["containerLogTailRedacted"] = redact_logs(logs.stdout + logs.stderr)
    finally:
        for capture_name in capture_names:
            docker("rm", "--force", capture_name, check=False)
        down_returncode = None
        if started:
            down = command(
                *compose,
                "down",
                "--volumes",
                "--remove-orphans",
                env=env,
                timeout=90,
                check=False,
            )
            down_returncode = down.returncode
            if down.returncode:
                report["teardownError"] = redact_logs(down.stdout + down.stderr)
        try:
            after = project_states()
            preserved = all(after.get(name) == status for name, status in before.items())
            removed = project not in after
            remaining_containers = docker(
                "ps", "--all", "--quiet", "--filter", f"label=com.docker.compose.project={project}"
            ).stdout.split()
            remaining_networks = docker(
                "network", "ls", "--quiet", "--filter", f"label=com.docker.compose.project={project}"
            ).stdout.split()
            remaining_volumes = docker(
                "volume", "ls", "--quiet", "--filter", f"label=com.docker.compose.project={project}"
            ).stdout.split()
        except Exception as error:
            preserved = False
            removed = False
            remaining_containers = ["inspection-failed"]
            remaining_networks = ["inspection-failed"]
            remaining_volumes = ["inspection-failed"]
            report["teardownInspectionError"] = str(error)
        clean_teardown = (
            (not started or down_returncode == 0)
            and preserved
            and removed
            and not remaining_containers
            and not remaining_networks
            and not remaining_volumes
        )
        report["preExistingProjectsPreserved"] = preserved
        report["testProjectRemoved"] = removed
        report["remainingTestContainers"] = remaining_containers
        report["remainingTestNetworks"] = remaining_networks
        report["remainingTestVolumes"] = remaining_volumes
        report["cleanTeardown"] = clean_teardown
        if completed and clean_teardown:
            report["status"] = "passed"
        elif completed and "error" not in report:
            report["error"] = "isolated Compose teardown was not clean"
        args.report.write_text(
            json.dumps(report, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        printable = {
            key: value
            for key, value in report.items()
            if key != "containerLogTailRedacted"
        }
        print(json.dumps(printable, sort_keys=True))
    return 0 if report["status"] == "passed" else 1


if __name__ == "__main__":
    raise SystemExit(main())
