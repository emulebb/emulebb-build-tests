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
import secrets
import subprocess
import sys
import time
import tomllib
import urllib.error
import urllib.request
from collections import deque
from pathlib import Path, PurePosixPath


SCRIPT_PATH = Path(__file__).resolve()
REPO_ROOT = SCRIPT_PATH.parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from emule_test_harness.gluetun_provider_recovery import RELEASE_CAPTURE_IMAGE
from emule_test_harness.rust_rest_contract import settings_patch
from emule_test_harness.direct_safe_corpus import LINUX_PDF_TERMS, MAX_PDF_BYTES
from emule_test_harness import (
    live_wire_inputs,
    nat_live_matrix,
    rust_client,
    server_failure_accounting,
    vpn_guard_live,
    vpn_transfer_completion,
)


SEARCH_CAPTURE_PACKETS = 32_768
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
    stdin_text: str | None = None,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        argv,
        text=True,
        input=stdin_text,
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


class _NoControlRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


# This fixture controls one published loopback port. Never forward its
# credentials through an inherited proxy or to a redirect destination.
_CONTROL = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoControlRedirect())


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
    with _CONTROL.open(request, timeout=timeout) as response:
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
        "-i",
        container,
        "curl",
        "--disable", "--noproxy", "*",
        "--silent",
        "--show-error",
        "--write-out",
        r"\n%{http_code}",
        "--max-time",
        "20",
        "--header",
        "@-",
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
    # Keep the ephemeral control key out of process lists and subprocess errors.
    result = docker(*argv, stdin_text=f"X-API-Key: {key}\n")
    document, _, status = result.stdout.rpartition("\n")
    code = int(status.strip())
    if (expected_status is None and not 200 <= code < 300) or (
        expected_status is not None and code != expected_status
    ):
        raise RuntimeError(f"unexpected HTTP {code} from container REST {method} {url}")
    decoded = json.loads(document)
    if not isinstance(decoded, dict):
        raise RuntimeError("container REST response was not an object")
    return decoded


def url_is_reachable(url: str) -> bool:
    # Any HTTP status establishes reachability. Probes need no credentials.
    try:
        with _CONTROL.open(url, timeout=3):
            return True
    except urllib.error.HTTPError as error:
        error.close()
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
    contacts = kad.get("contactCount")
    if kad.get("connected") is not True or type(contacts) is not int or contacts < 0:
        contacts = 0
    return stats.get("ed2kConnected") is True, contacts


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
        "-c",
        str(SEARCH_CAPTURE_PACKETS),
        "-s",
        "2048",
        "-w",
        f"/proof/{pcap_name}",
        "ip and (tcp or udp)",
    )
    time.sleep(1)


def stop_packet_capture(capture_name: str) -> None:
    docker("kill", "--signal", "SIGINT", capture_name, check=False)
    docker("wait", capture_name, check=False)
    docker("rm", capture_name, check=False)


def carrier_filter(openvpn: str, bridge_ip: str) -> tuple[str, str]:
    """Use PID 1's selected IPv4 transport, including DNS-backed profiles."""
    address = ipaddress.IPv4Address(bridge_ip)
    # Resolve the host-side peer index while the owned veth still exists.
    # A packet with a stale tunnel source is still visible on this interface.
    link = docker("exec", openvpn, "ip", "-o", "link", "show", "dev", "eth0")
    peer = re.match(r"^\d+: eth0@if([1-9]\d*):", link.stdout)
    remotes = re.findall(
        r"\b(UDP|TCP)(?:v4)?(?:_CLIENT)? link remote: \[AF_INET\]([0-9.]+):([0-9]+)\b",
        container_logs(openvpn),
    )
    if not peer or not remotes:
        raise RuntimeError("could not identify the active OpenVPN carrier and test bridge")
    protocol, remote, port = remotes[-1]
    target = ipaddress.IPv4Address(remote)
    if not target.is_global or target.is_multicast or not 0 < int(port) <= 65535:
        raise RuntimeError("invalid OpenVPN carrier endpoint")
    scope = f"ifindex {peer[1]} and inbound and ip and (tcp or udp)"
    encrypted = f"{protocol.lower()} and src host {address} and dst host {target} and dst port {int(port)}"
    return scope, encrypted


def transition_filter(scope: str, encrypted: str, bridge_ip: str, positive: str) -> str:
    """Exclude exactly the observed outer flow. Retain every other IPv4 TCP/UDP packet."""
    source = re.search(r"\bIP " + re.escape(bridge_ip) + r"\.(\d{1,5}) > ", positive)
    if not source or not 0 < int(source[1]) <= 65535:
        raise RuntimeError("the positive OpenVPN packet did not identify one source port")
    return f"{scope} and not ({encrypted} and src port {int(source[1])})"


def arm_transition_capture(image: str, mount: str, pcap: str, packet_filter: str) -> str:
    # Capture on the host. The namespace and its veth disappear during stop.
    # Keep only one short header on failure. Do not inspect other interfaces.
    launched = docker(
        "run", "--detach", "--network", "host", "--cap-drop", "ALL", "--cap-add", "NET_RAW",
        "--volume", mount, image, "tcpdump", "-p", "-U", "-n", "-i", "any", "-y", "LINUX_SLL2",
        "-c", "1", "-s", "80", "-w", f"/proof/{pcap}", packet_filter,
    )
    sensor = launched.stdout.strip()
    try:
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            if "listening on any" in docker("logs", sensor).stderr:
                return sensor
            time.sleep(0.25)
        raise RuntimeError("transition capture did not become ready")
    except BaseException:
        docker("rm", "--force", sensor, check=False)
        raise


def finish_transition_capture(sensor: str) -> None:
    # Preserve the original quiet observation after the denied reconnect too.
    time.sleep(45)
    if docker("inspect", "--format", "{{.State.Running}}", sensor).stdout.strip() != "true":
        raise RuntimeError("off-tunnel traffic detected or transition capture exited")
    docker("kill", "--signal", "SIGINT", sensor)
    result = docker("wait", sensor, timeout=15)
    summary = docker("logs", sensor).stderr
    if (result.stdout.strip() != "0" or not re.search(r"^0 packets captured$", summary, re.M)
            or not re.search(r"^0 packets dropped by kernel$", summary, re.M)):
        raise RuntimeError("off-tunnel traffic or incomplete transition capture")
    docker("rm", sensor)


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
    packets = decoded_packet_count(packet_filter="ip and (tcp or udp)", **common)
    return {
        "pcap": str(pcap),
        "pcapBytes": pcap.stat().st_size,
        "packetCount": packets,
        "packetLimitReached": packets >= SEARCH_CAPTURE_PACKETS,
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


def public_exit_prefixes(path: Path) -> list[str]:
    """Take the operator's exit policy only. Docker owns the interface and tunnel lifecycle."""
    try:
        config = vpn_guard_live.load_config(path)
        raw = config["allowedPublicIpCidrs"]
        if not isinstance(raw, str):
            raise TypeError
        cidrs = vpn_guard_live.normalize_public_cidrs(raw)
    except (KeyError, TypeError, ValueError, OSError):
        raise RuntimeError("invalid operator VPN Guard policy") from None
    if not cidrs:
        raise RuntimeError("VPN Guard needs approved exit prefixes")
    return list(cidrs)


def document_inputs(path: Path) -> tuple[str, int]:
    """Choose one approved Linux document term and respect the shared upload limit."""
    values = live_wire_inputs.load_live_wire_inputs_payload(path)
    if values.get("schema") != live_wire_inputs.SCHEMA:
        raise RuntimeError("unrecognized live input schema")
    terms = live_wire_inputs.require_object(values, "search_terms")
    approved = {item.casefold() for category in ("generic_open", "documents")
                for item in live_wire_inputs.read_terms(terms, category)}
    term = next((word for word in LINUX_PDF_TERMS if word in approved), None)
    if not term:
        raise RuntimeError("no approved Linux document term")
    bandwidth = live_wire_inputs.require_object(values, "bandwidth")
    return term, live_wire_inputs.read_positive_integer(bandwidth, "upload_limit_kibps") * 1024


def download_document(
    api: str, key: str, container: str, candidate: dict, incoming: str, timeout_seconds: float,
) -> dict[str, object]:
    """Download one size-limited PDF into the disposable volume. Never render it."""
    # Keep peer file names out of paths and process arguments.
    row = {**candidate, "name": "network-sample.pdf"}
    job, state = vpn_transfer_completion.wait_for_delivery(
        row=row,
        create_download=lambda payload: response_data(request_json(
            api + "/downloads", key, method="POST", payload=payload,
        )),
        read_download=lambda job_id: response_data(request_json(api + "/downloads/" + job_id, key)),
        timeout_seconds=timeout_seconds,
    )
    output = PurePosixPath(state["delivery"]["path"])
    if not output.is_absolute() or output.parent != PurePosixPath(incoming) or output.name != row["name"]:
        raise RuntimeError("unexpected document delivery path")
    digest = vpn_transfer_completion.container_delivery_digest(docker, container, str(output), row["size"])
    if not digest:
        raise RuntimeError("document delivery size or digest could not be confirmed")
    return {
        "status": "passed", "downloadId": job, "verifiedBytes": state["sizeBytes"],
        "payloadVerified": True, "observedSha256": digest,
    }


def completed_global_servers(current: dict) -> int:
    """Only the global sweep reports a measurable number of servers visited."""
    progress = current.get("progress")
    if (
        current["requestedMethod"] != "global"
        or not isinstance(progress, dict)
        or progress.get("phase") != "global-server-sweep"
        or progress.get("unit") != "servers"
    ):
        return 0
    done, total = progress.get("completedUnits"), progress.get("totalUnits")
    return done if type(done) is int and type(total) is int and 0 <= done <= total else 0


def run_search(
    api: str,
    api_key: str,
    *,
    method: str,
    query: str,
    timeout_seconds: int,
    document_candidates: list[dict] | None = None,
) -> dict[str, object]:
    criteria = {"query": query, "method": method, "type": ""}
    if document_candidates is not None:
        criteria.update(type="doc", extension="pdf", maxSizeBytes=str(MAX_PDF_BYTES), minAvailability=1)
    started = response_data(
        request_json(
            api + "/searches",
            api_key,
            method="POST",
            payload=criteria,
        )
    )
    search_id = str(started.get("id") or "").strip()
    if not search_id:
        raise RuntimeError(f"{method} search did not return an id")
    started_at = time.monotonic()
    deadline = started_at + timeout_seconds
    seen_running = False
    maximum_servers = 0
    maximum_count = 0
    final_status = "unknown"
    samples: deque[dict[str, object]] = deque(maxlen=128)
    sample_count = 0
    try:
        while True:
            current = response_data(
                request_json(api + f"/searches/{search_id}", api_key)
            )
            if str(current["id"]) != search_id or current["requestedMethod"] != method:
                raise RuntimeError(f"{method} search did not return the requested session")
            final_status = current["status"]
            result_count = current["resultCount"]
            if type(result_count) is not int or result_count < 0:
                raise RuntimeError(f"{method} search returned an invalid result count")
            now = time.monotonic()
            servers = completed_global_servers(current)
            # Repeated or regressing counts cannot keep a stalled session alive.
            first_run = final_status == "running" and not seen_running
            if first_run or result_count > maximum_count or servers > maximum_servers:
                deadline = now + timeout_seconds
            seen_running = seen_running or first_run
            maximum_servers = max(maximum_servers, servers)
            maximum_count = max(maximum_count, result_count)
            sample_count += 1
            sample = {
                "elapsedSeconds": int(now - started_at),
                "resultCount": result_count,
                "status": final_status,
            }
            samples.append(sample)
            if final_status == "completed":
                limit = 100 if document_candidates is not None else 2
                page = request_json(api + f"/searches/{search_id}/results?limit={limit}", api_key)
                rows = page.get("data")
                if not isinstance(rows, list) or len(rows) != min(result_count, limit):
                    raise RuntimeError(f"{method} completed results disagree with the session count")
                if document_candidates is not None:
                    from emule_test_harness.rust_consumer_discovery import select_pdf_candidate

                    matching = [row for row in rows if isinstance(row, dict)
                                and query.casefold() in str(row.get("displayName") or "").casefold()]
                    candidate = select_pdf_candidate(matching, MAX_PDF_BYTES)
                    if candidate:
                        document_candidates.append(candidate)
                sample["pageItemCount"] = len(rows)
                break
            if final_status not in ("queued", "running"):
                raise RuntimeError(f"{method} search did not complete successfully")
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            time.sleep(min(5, remaining))
    finally:
        try:
            request_json(api + f"/searches/{search_id}", api_key, method="DELETE")
        except Exception:
            pass
    return {
        "method": method,
        "maximumResultCount": maximum_count,
        "finalStatus": final_status,
        "timedOut": final_status != "completed",
        "sampleCount": sample_count,
        "samples": list(samples),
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


def shared_listener_port(raw: str) -> int:
    """The private management port cannot double as a public P2P listener."""
    if not re.fullmatch(r"[0-9]{1,5}", raw) or not 1 <= int(raw) <= 65535 or int(raw) == 20017:
        raise argparse.ArgumentTypeError("expected a P2P port between 1 and 65535 other than 20017")
    return int(raw)


def openvpn_profile_settings(
    binding_mode: str, dns_servers: list[str], shared_port: int | None = None,
) -> dict[str, str]:
    """Return offline settings applied before the daemon starts."""
    if shared_port is not None and (binding_mode != "interface" or not dns_servers):
        raise ValueError("shared listeners require tun0 and a tunnel resolver")
    if binding_mode == "none":
        return {}
    settings = {
        # The offline CLI validates each edit, including resolver prerequisites.
        "network.hostnameLookup.dnsServers": json.dumps(dns_servers),
        "network.hostnameLookup.enabled": "true",
        "network.p2p.bindInterface": "tun0",
        "security.vpnGuard.mode": "block",
    }
    if shared_port is not None:
        settings.update({
            "network.p2p.tcpPort": str(shared_port),
            "network.p2p.udpPort": str(shared_port),
            "network.nat.backendOrder": json.dumps([nat_live_matrix.PCP_BACKEND]),
            "network.nat.enabled": "true",
        })
    return settings


def require_management_block(container: str) -> None:
    """Only the test namespace owns this ingress rule."""
    docker("exec", container, "iptables", "-C", "INPUT", "-i", "tun+", "-p", "tcp",
           "--dport", "20017", "-j", "DROP")


def require_tunnel_routes(container: str, resolvers: list[str]) -> bool:
    """Check selection without sending packets and report only whether the public route has a next hop."""
    public_via_gateway = False
    addresses = ("1.1.1.1", *(endpoint.split(":", 1)[0] for endpoint in resolvers))
    for index, address in enumerate(addresses):
        route = docker("exec", container, "ip", "-4", "route", "get", address)
        if not re.search(r"\bdev tun0\b", route.stdout):
            raise RuntimeError("the public or resolver route did not use tun0")
        if index == 0:
            public_via_gateway = bool(re.search(r"\bvia\s+\S+\s+dev tun0\b", route.stdout))
    return public_via_gateway


def forwarding_failure_reason(error: str | None) -> str | None:
    """The raw REST error can contain provider and local addresses. Only retain fixed labels."""
    if not error:
        return None
    for marker, reason in (
        ("no route-matching PCP/NAT-PMP server was discovered", "no_matching_gateway"),
        ("pin native PCP/NAT-PMP control socket", "binding_failed"),
        ("libpcpnatpmp failed to initialize a client context", "client_init_failed"),
        ("PCP/NAT-PMP mapping timed out", "mapping_timeout"),
        ("PCP/NAT-PMP mapping failed", "mapping_failed"),
        ("automatic retry deferred", "deferred"),
        ("all mappings deferred", "deferred"),
    ):
        if marker in error:
            return reason
    return "other"


def forwarding_observation(snapshot: dict, nat_payload: dict) -> dict:
    """Record settled grants without treating them as inbound peer evidence."""
    nat = response_data(nat_payload)
    if nat.get("enabled") is not True or nat.get("backend") not in (None, nat_live_matrix.PCP_BACKEND):
        raise RuntimeError("unexpected tunnel mapping owner")
    protocol = nat.get("protocol")
    if protocol is not None and protocol not in nat_live_matrix.PCP_PROTOCOLS:
        raise RuntimeError("unexpected tunnel mapping protocol")
    current = {}
    for transport in ("tcp", "udp"):
        grant = snapshot[transport]["grant"]
        expires = grant.get("leaseExpiresInSecs") if grant else None
        current[transport] = bool(
            grant and grant["backend"] == nat_live_matrix.PCP_BACKEND
            and grant["leaseKind"] == "finite" and type(expires) is int and expires > 0
        )
    return {
        "gatewayDiscovered": nat.get("gatewayDiscovered") is True,
        "protocol": protocol, "reportedError": bool(nat.get("lastError")),
        "failureReason": forwarding_failure_reason(nat.get("lastError")),
        "activeGrants": current, "bothGranted": all(current.values()),
    }


def forwarding_verified(report: dict) -> bool:
    """Require independent current grants after both walks and any later transfer."""
    phases = ["beforeOutage", "afterRecovery"]
    if "sharedPortAfterTransfer" in report:
        phases.append("afterTransfer")
    return all(report["forwarding"][phase]["bothGranted"] is True for phase in phases)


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
    parser.add_argument("--capture-image", default=RELEASE_CAPTURE_IMAGE)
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
        "--shared-port", type=shared_listener_port,
        help="Pin TCP and UDP to one local number with tunnel-only PCP/NAT-PMP discovery.",
    )
    parser.add_argument("--vpn-guard-config", type=Path, help="Operator VPN Guard exit allowlist")
    parser.add_argument(
        "--hideme-forwarding", action="store_true", help="Request hide.me forwarding for this guarded test only",
    )
    parser.add_argument("--document-sample", action="store_true", help="Request one small Linux PDF on the guarded route")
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
        help="Explicit VPN IGD URL or IPv4 address used for strict MiniUPnPc cases.",
    )
    args = parser.parse_args()
    if args.binding_mode != "none" and not args.dns_server:
        parser.error("--dns-server is required for selected tunnel bindings")
    if len(args.dns_server) > 8 or len(set(args.dns_server)) != len(args.dns_server):
        parser.error("supply up to eight distinct --dns-server endpoints")
    if args.binding_mode == "none" and args.dns_server:
        parser.error("--dns-server requires a selected tunnel binding")
    if args.shared_port is not None:
        if (args.nat_matrix or args.allow_unsupported_nat or args.vpn_gateway or args.igd_url
                or args.binding_mode != "interface" or args.disable_protocol_obfuscation):
            parser.error("--shared-port requires the guarded interface and automatic PCP/NAT-PMP only")
        if not args.expected_executable_sha256:
            parser.error("--shared-port requires --expected-executable-sha256")
    if args.nat_matrix:
        args.igd_url = args.igd_url or os.environ.get("HIDE_IGD_URL")

    if args.vpn_guard_config and args.shared_port is None:
        parser.error("--vpn-guard-config requires --shared-port")
    if args.hideme_forwarding and not args.vpn_guard_config:
        parser.error("--hideme-forwarding requires --shared-port and --vpn-guard-config")
    if args.document_sample and (not args.vpn_guard_config or args.complete_transfer or not args.inputs.is_file()):
        parser.error("an isolated document sample requires --inputs and --vpn-guard-config without --complete-transfer")
    profile_settings = openvpn_profile_settings(args.binding_mode, args.dns_server, args.shared_port)
    prefixes = public_exit_prefixes(args.vpn_guard_config) if args.vpn_guard_config else []
    if prefixes:
        profile_settings["security.vpnGuard.allowedPublicIpCidrs"] = json.dumps(prefixes)
    documents = [] if args.document_sample else None
    if args.document_sample:
        args.query, rate = document_inputs(args.inputs)
        profile_settings["transfers.uploadLimitBytesPerSecond"] = str(rate)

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

    project = f"emulebb-rust-openvpn-proof-{os.getpid()}-{secrets.token_hex(5)}"
    before = project_states()
    if project in before:
        raise RuntimeError("refusing to reuse an existing Compose project")
    env = {
        **os.environ,
        "EMULEBB_TEST_VPN_PRIVATE_ROOT": str(args.private_root.resolve()),
        "EMULEBB_TEST_HIDEME_FORWARDING": "1" if args.hideme_forwarding else "0",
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
        "bindingMode": args.binding_mode,
        "searchMethods": args.methods,
        "searchRepeatCount": args.repeat_searches,
        "protocolObfuscationRequested": not (
            args.disable_protocol_obfuscation or args.nat_matrix
        ),
    }
    if args.hideme_forwarding:
        report["forwarding"] = {"requested": True}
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
        command(*compose, "up", "--detach", "--wait", "--no-build", "--pull", "never", "openvpn",
                env=env, timeout=180)
        openvpn = command(*compose, "ps", "--quiet", "openvpn", env=env).stdout.strip()
        if not openvpn:
            raise RuntimeError("test tunnel owner did not start")
        require_management_block(openvpn)
        require_tunnel_routes(openvpn, args.dns_server)
        report["tunnelManagementBlocked"] = True
        rust_client.prepare_container_profile(
            command, compose, env=env,
            settings=profile_settings,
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
        rust = command(*compose, "ps", "--quiet", "emulebb-rust", env=env).stdout.strip()
        if not rust or command(*compose, "ps", "--quiet", "openvpn", env=env).stdout.strip() != openvpn:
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
        public_via_gateway = require_tunnel_routes(openvpn, args.dns_server)
        if args.hideme_forwarding:
            report["forwarding"]["publicRouteViaGateway"] = public_via_gateway
        route_table = docker("exec", openvpn, "ip", "-4", "route", "show").stdout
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
                "--disable", "--noproxy", "*", "--silent",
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
        if prefixes and set(effective["security"]["vpnGuard"]["allowedPublicIpCidrs"]) != set(prefixes):
            raise RuntimeError("the VPN exit policy was not applied")
        if args.document_sample and effective["transfers"]["uploadLimitBytesPerSecond"] != rate:
            raise RuntimeError("the operator upload limit was not applied")
        if wanted_interface:
            lookup = effective["network"]["hostnameLookup"]
            if lookup["enabled"] is not True or lookup["dnsServers"] != args.dns_server:
                raise RuntimeError("Rust effective DNS does not match the requested tunnel resolvers")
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
                    "--disable", "--noproxy", "*", "--silent",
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
        report["protocolObfuscationEnabled"] = effective["security"]["obfuscationEnabled"]
        if args.shared_port is not None:
            nat = effective["network"]["nat"]
            if (report["protocolObfuscationEnabled"] is not True or nat["enabled"] is not True
                    or nat["backendOrder"] != [nat_live_matrix.PCP_BACKEND] or nat.get("pcpServerIp")):
                raise RuntimeError("shared tunnel mapping or obfuscation policy was not applied")

        if args.nat_matrix:
            routes = docker("exec", openvpn, "ip", "-4", "route", "show", "dev", "tun0")
            vpn_gateway = nat_live_matrix.tunnel_gateway(routes.stdout, args.vpn_gateway)
            igd_ip = nat_live_matrix.igd_ipv4(args.igd_url)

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
                        "--disable", "--noproxy", "*", "--silent",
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
        configured_address = binding.get("activeConfiguredAddress")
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
        if args.shared_port is not None:
            report["sharedPortBefore"] = nat_live_matrix.shared_port_evidence(status, tun_ip, args.shared_port, exit_policy=prefixes)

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
                start_packet_capture(
                    namespace_container=openvpn,
                    capture_name=capture_name,
                    capture_image=args.capture_image,
                    capture_mount=capture_mount,
                    pcap_name=pcap.name,
                )
                capture_names.append(capture_name)
                try:
                    observation = run_search(
                        api,
                        api_key,
                        method=method,
                        query=args.query,
                        timeout_seconds=timeout_seconds,
                        document_candidates=documents,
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
        if args.shared_port is not None:
            report["sharedPortAfter"] = nat_live_matrix.shared_port_evidence(
                request_json(api + "/status", api_key), tun_ip, args.shared_port, exit_policy=prefixes,
            )
            if args.hideme_forwarding:
                report["forwarding"]["beforeOutage"] = forwarding_observation(
                    report["sharedPortAfter"], request_json(api + "/nat", api_key),
                )
            if any(item.get("finalStatus") != "completed" for item in observations):
                raise RuntimeError("a guarded search did not complete")
        rust_logs = docker("logs", rust, check=False)
        report["searchLogSignals"] = search_log_signals(rust_logs.stdout + rust_logs.stderr)
        before_tunnel_failure = request_json(api + "/servers", api_key)
        report["serverBeforeTunnelFailure"] = (
            server_failure_accounting.connected_server_snapshot(before_tunnel_failure)
        )
        logs_before_failure = container_logs(rust)
        packet_filter = f"src host {bridge_ip} and ip and (tcp or udp)"
        positive_filter = packet_filter
        sensor = None
        if args.shared_port is not None:
            scope, encrypted = carrier_filter(openvpn, bridge_ip)
            positive_filter = f"{scope} and ({encrypted})"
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
            "-nn", "-p",
            "-q",
            "-i",
            "any",
            "-y", "LINUX_SLL2",
            "-c",
            "1",
            positive_filter,
            timeout=50,
            check=False,
        )
        if positive.returncode or not positive.stdout.strip():
            raise RuntimeError("host sensor did not observe the test tunnel egress")
        report["captureSensorPositive"] = True
        if args.shared_port is not None:
            packet_filter = transition_filter(scope, encrypted, bridge_ip, positive.stdout)
            sensor = arm_transition_capture(
                args.capture_image, capture_mount, off_tunnel_pcap.name, packet_filter,
            )
            capture_names.append(sensor)
            report["captureArmedBeforeStop"] = True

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
        if url_is_reachable("http://127.0.0.1:14712/api/v1/status"):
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

        if sensor is not None:
            finish_transition_capture(sensor)
            capture_names.remove(sensor)
            report["captureCoveredDenial"] = True
        else:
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
        require_management_block(openvpn)
        require_tunnel_routes(openvpn, args.dns_server)
        report["restoredManagementBlocked"] = True
        command(*compose, "restart", "emulebb-rust", env=env, timeout=120)
        report["rustRestartedForNamespaceRecovery"] = True
        recovery_deadline = time.monotonic() + 120
        while time.monotonic() < recovery_deadline:
            if url_is_reachable("http://127.0.0.1:14712/api/v1/status"):
                break
            time.sleep(2)
        else:
            raise RuntimeError("host REST did not recover in the restored OpenVPN namespace")
        if args.shared_port is not None:
            restored = docker("exec", openvpn, "ip", "-4", "-o", "addr", "show", "dev", "tun0")
            recovered_ip = nat_live_matrix.tunnel_ipv4(restored.stdout)
            report["tunnelAddressChanged"] = recovered_ip != tun_ip
            restored_via_gateway = require_tunnel_routes(openvpn, args.dns_server)
            if args.hideme_forwarding:
                report["forwarding"]["restoredPublicRouteViaGateway"] = restored_via_gateway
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
        if args.shared_port is not None:
            report["sharedPortRestored"] = nat_live_matrix.shared_port_evidence(
                recovered_status, recovered_ip, args.shared_port, exit_policy=prefixes,
            )
            method = args.methods[-1]
            report["restoredSearch"] = run_search(
                api, api_key, method=method, query=args.query, timeout_seconds=search_timeouts[method],
                document_candidates=documents,
            )
            if report["restoredSearch"]["timedOut"]:
                raise RuntimeError("fresh search did not complete after tunnel restoration")
            report["sharedPortFinal"] = nat_live_matrix.shared_port_evidence(
                request_json(api + "/status", api_key), recovered_ip, args.shared_port, exit_policy=prefixes,
            )
            if args.hideme_forwarding:
                report["forwarding"]["afterRecovery"] = forwarding_observation(
                    report["sharedPortFinal"], request_json(api + "/nat", api_key),
                )
        report["tunnelRecovered"] = True
        report["recoveryAccounting"] = (
            server_failure_accounting.compare_after_local_failure(
                before_tunnel_failure,
                request_json(api + "/servers", api_key),
            )
        )
        if not report["recoveryAccounting"]["passed"]:
            raise RuntimeError("server health changed after OpenVPN recovery")
        if documents is not None:
            if documents:
                selected = min(documents, key=lambda item: (-item["sources"], item["size"]))
                report["documentSample"] = download_document(
                    api, api_key, rust, selected, effective["storage"]["incomingDirectory"],
                    args.transfer_timeout_seconds,
                )
                report["sharedPortAfterTransfer"] = nat_live_matrix.shared_port_evidence(
                    request_json(api + "/status", api_key), recovered_ip, args.shared_port, exit_policy=prefixes,
                )
                if args.hideme_forwarding:
                    report["forwarding"]["afterTransfer"] = forwarding_observation(
                        report["sharedPortAfterTransfer"], request_json(api + "/nat", api_key),
                    )
            else:
                report["documentSample"] = {"status": "no_eligible_result"}
        completed = True
    except Exception as error:
        report["error"] = (type(error).__name__ if isinstance(error, subprocess.SubprocessError)
                           else redact_logs(str(error)))
        if started and args.shared_port is None:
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
            missing_grants = args.hideme_forwarding and not forwarding_verified(report)
            report["status"] = "inconclusive" if documents == [] or missing_grants else "passed"
        elif completed and "error" not in report:
            report["error"] = "isolated Compose teardown was not clean"
        args.report.write_text(
            json.dumps(report, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        print(json.dumps({
            "status": report["status"], "cleanTeardown": clean_teardown,
            "ed2kSearchHasResults": report.get("ed2kSearchHasResults"),
            "kadSearchHasResults": report.get("kadSearchHasResults"),
            "tunnelRecovered": report.get("tunnelRecovered"),
        }, sort_keys=True))
    return 0 if report["status"] == "passed" else 1


if __name__ == "__main__":
    raise SystemExit(main())
