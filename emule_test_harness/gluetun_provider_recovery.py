"""Verify a real OpenVPN reset inside a single owned Gluetun namespace.

The provider profile for this bounded proof names one numeric IPv4 remote.
That exact transport, IP, and port must appear on the physical interface
before the sensor excludes only those carrier packets from its leak check.
"""

from contextlib import contextmanager
from copy import deepcopy
import ipaddress
import json
from pathlib import Path
import re
import secrets
import shlex
from threading import Event, Thread
import time

from . import nat_live_matrix, server_failure_accounting


CONTROL_ADDRESS = "127.0.0.1:8000"
CONTROL_MOUNT = "/gluetun/auth/config.toml"
RELEASE_CAPTURE_IMAGE = "nicolaka/netshoot:v0.13@sha256:a20c2531bf35436ed3766cd6cfe89d352b050ccc4d7005ce6400adf97503da1b"
CONTROL_SETTINGS = {
    "HTTP_CONTROL_SERVER_ADDRESS": CONTROL_ADDRESS,
    "HTTP_CONTROL_SERVER_LOG": "off",
    "HTTP_CONTROL_SERVER_AUTH_CONFIG_FILEPATH": CONTROL_MOUNT,
}


def control_overlay(root: Path) -> tuple[Path, Path, str]:
    """Create the campaign's only authorized Compose delta and scoped access key."""
    auth = root / "auth.toml"
    key = secrets.token_hex(32)
    with auth.open("x", encoding="ascii") as output:
        output.write('[[roles]]\nname = "provider-recovery"\n'
                     'routes = ["GET /v1/vpn/status", "PUT /v1/vpn/status"]\n'
                     f'auth = "apikey"\napikey = "{key}"\n')
    auth.chmod(0o600)
    override = root / "control.json"
    override.write_text(json.dumps({"services": {"gluetun": {"environment": CONTROL_SETTINGS, "volumes": [
        {"type": "bind", "source": str(auth), "target": CONTROL_MOUNT, "read_only": True},
    ]}}}), encoding="utf-8")
    return override, auth, key


def admit_control_overlay(base: dict, resolved: dict, auth: Path) -> None:
    """Reject any change beyond the read-only loopback control fixture."""
    services = base["services"]
    client = services["gluetun"]
    ports = client.get("ports", [])
    if (set(services) != {"gluetun", "emulebb-rust"} or services["emulebb-rust"]["network_mode"] != "service:gluetun"
            or client["environment"].get("VPN_TYPE") != "openvpn" or client.get("privileged", False)
            or client["environment"].get("VPN_PORT_FORWARDING", "off") != "off"
            or client["environment"].get("FIREWALL", "on") != "on"
            or any(key.startswith("HTTP_CONTROL_SERVER_") for key in client["environment"])
            or len(ports) != 1
            or (ports[0].get("host_ip"), str(ports[0].get("published")), ports[0].get("target"), ports[0].get("protocol"))
                != ("127.0.0.1", "20017", 20017, "tcp")
            or any(volume["target"] == CONTROL_MOUNT for volume in client.get("volumes", []))):
        raise ValueError("Provider control requires the exact protected shared-namespace Compose topology")
    expected = deepcopy(base)
    fixture = expected["services"]["gluetun"]
    fixture["environment"].update(CONTROL_SETTINGS)
    observed = deepcopy(resolved)
    volumes = observed["services"]["gluetun"]["volumes"]
    mounts = [volume for volume in volumes if volume["target"] == CONTROL_MOUNT]
    if (len(mounts) != 1 or mounts[0].get("type") != "bind" or mounts[0].get("source") != str(auth)
            or mounts[0].get("read_only") is not True or set(mounts[0]) - {
                "type", "source", "target", "read_only", "bind"}
            or set(mounts[0].get("bind", {})) - {"create_host_path"}):
        raise ValueError("Provider control did not mount the exact read-only auth fixture")
    volumes.remove(mounts[0])
    if observed != expected:
        raise ValueError("Provider control overlay changed the release Compose topology")


def carrier_endpoint(configuration: Path) -> tuple[str, str, int]:
    """Read a single numeric IPv4 carrier, with no DNS or fallback exceptions."""
    directives: dict[str, list[list[str]]] = {}
    with configuration.open(encoding="utf-8") as source:
        for line in source:
            fields = line.split(maxsplit=1)
            if fields and fields[0] in {"remote", "proto", "port", "rport"}:
                tokens = shlex.split(line, comments=True)
                directives.setdefault(tokens[0], []).append(tokens[1:])
    try:
        if any(len(values) != 1 for values in directives.values()):
            raise ValueError
        remote = directives["remote"][0]
        if not 1 <= len(remote) <= 3:
            raise ValueError
        address = str(ipaddress.IPv4Address(remote[0]))
        port = int(remote[1] if len(remote) >= 2 else directives.get("rport", directives.get("port", [["1194"]]))[0][0])
        mode = remote[2] if len(remote) == 3 else directives.get("proto", [["udp"]])[0][0]
        protocol = {"udp": "udp", "udp4": "udp", "tcp": "tcp", "tcp-client": "tcp",
                    "tcp4": "tcp", "tcp4-client": "tcp"}[mode]
        if not 1 <= port <= 65535:
            raise ValueError
    except (IndexError, KeyError, ValueError):
        raise ValueError("Provider proof requires a single explicit IPv4 OpenVPN carrier") from None
    return protocol, address, port


def _wait(probe, seconds: int, description: str):
    deadline = time.monotonic() + seconds
    while True:
        if result := probe():
            return result
        if time.monotonic() >= deadline:
            raise RuntimeError(description)
        time.sleep(1)


def tunnel_identity(docker, container: str) -> tuple[int, str] | None:
    rows = docker("exec", container, "ip", "-4", "-o", "addr", "show", "dev", "tun0", check=False).stdout.splitlines()
    match = re.match(r"^(\d+):\s+tun0\s+inet\s+(\S+)/\d+", rows[0]) if len(rows) == 1 else None
    return (int(match[1]), str(ipaddress.IPv4Address(match[2]))) if match else None


def process_identity(docker, app: str, client: str) -> tuple:
    state = tuple(
        docker("inspect", "--format", "{{.Id}} {{.State.Pid}} {{.State.StartedAt}}", container).stdout.strip()
        for container in (app, client)
    )
    if (state[0] == state[1] or any(
            re.fullmatch(r"[0-9a-f]{64} [1-9][0-9]* \S+", identity) is None for identity in state)):
        raise RuntimeError("The owned provider container processes are unavailable")
    namespaces = [docker("exec", container, "readlink", "/proc/self/ns/net").stdout.strip()
                  for container in (app, client)]
    if len(set(namespaces)) != 1 or re.fullmatch(r"net:\[\d+\]", namespaces[0]) is None:
        raise RuntimeError("Provider containers do not share the original network namespace")
    app_daemons = re.findall(r"^\s*(\d+)\s+emulebb-rust\s*$",
                             docker("top", app, "-eo", "pid,comm").stdout, re.M)
    if len(app_daemons) != 1:
        raise RuntimeError("Expected a single release daemon in the owned app container")
    return (*state, namespaces[0], int(app_daemons[0]))


def _control(docker, app: str, key: str, status: str | None = None) -> str:
    put = () if status is None else ("--request", "PUT", "--header", "Content-Type: application/json",
                                    "--data", json.dumps({"status": status}))
    result = docker("exec", "--interactive", app, "curl", "--fail", "--silent", "--max-time", "15",
                    "--header", "@-", *put, f"http://{CONTROL_ADDRESS}/v1/vpn/status",
                    input_text=f"X-API-Key: {key}\n", check=False)
    if result.returncode:
        raise RuntimeError("Authenticated loopback Gluetun control request failed")
    return json.loads(result.stdout)["status"] if status is None else status


def _ready(status: dict) -> bool:
    stats, kad = status["stats"], status["kad"]
    return (stats["ed2kConnected"] is True and stats["ed2kHighId"] is True
            and kad["running"] is True and kad["connected"] is True and kad["firewallState"] == "open")


def _leases(status: dict, nat: dict, address: str, *, newer_than: int | None = None) -> bool:
    if (nat["enabled"] is not True or nat["backend"] != "pcp-natpmp" or nat["protocol"] != "nat_pmp_v0"
            or type(nat["lastRefreshUnixSecs"]) is not int
            or (newer_than is not None and nat["lastRefreshUnixSecs"] <= newer_than)):
        return False
    mappings = nat["mappings"]
    if len(mappings) != 2 or {(row["name"], row["protocol"]) for row in mappings} != {("ed2k_tcp", "tcp"), ("kad_udp", "udp")}:
        return False
    if any(row["backend"] != "pcp-natpmp" or row["leaseKind"] != "finite"
           or type(row["leaseExpiresInSecs"]) is not int or row["leaseExpiresInSecs"] <= 0
           or nat_live_matrix._ipv4_socket(row["localAddr"])[0] != address for row in mappings):
        return False
    ports, errors = nat_live_matrix._advertised_ports({"data": nat}, {"data": status["network"]})
    return len(ports) == 2 and not errors


@contextmanager
def _observe_rest(read_status):
    stop = Event()
    failures = []
    read_status()

    def monitor():
        while not stop.wait(0.5):
            try:
                read_status()
            except Exception:
                failures.append(True)
                return

    worker = Thread(target=monitor, daemon=True)
    worker.start()
    try:
        yield
        read_status()
    finally:
        stop.set()
        worker.join(timeout=8)
    if worker.is_alive() or failures:
        raise RuntimeError("Authenticated REST did not stay available across the provider reset")


@contextmanager
def _packet_sensor(docker, client: str, project: str, image: str, carrier: tuple[str, str, int]):
    protocol, address, port = carrier
    name = project + "-egress-proof"
    launch = ("run", "--network", f"container:{client}", "--cap-drop", "ALL", "--cap-add", "NET_RAW")
    capture = ("tcpdump", "-p", "-nn", "-Q", "out", "-i", "eth0", "-c", "1")
    carrier_filter = f"ip and {protocol} and dst host {address} and dst port {port}"
    positive = docker(*launch, "--rm", image, "timeout", "30", *capture, carrier_filter, timeout=40, check=False)
    if positive.returncode or not positive.stdout.strip():
        raise RuntimeError("The egress sensor did not observe the approved OpenVPN carrier")
    off_tunnel = f"(ip or ip6) and (tcp or udp) and not ({carrier_filter})"
    docker(*launch, "--detach", "--name", name, "--label", f"com.docker.compose.project={project}",
           image, *capture, off_tunnel)
    try:
        _wait(lambda: "listening on eth0" in docker("logs", name).stderr, 15, "Egress sensor did not become ready")
        yield
        if docker("inspect", "--format", "{{.State.Running}}", name).stdout.strip() != "true":
            raise RuntimeError("Off-tunnel traffic observed or the provider egress sensor stopped")
        docker("kill", "--signal", "SIGINT", name)
        _wait(lambda: docker("inspect", "--format", "{{.State.Running}}", name).stdout.strip() == "false",
              10, "Provider egress sensor did not stop cleanly")
        result = docker("logs", name)
        if not re.search(r"^0 packets captured$", result.stderr, re.M) or not re.search(
                r"^0 packets dropped by kernel$", result.stderr, re.M):
            raise RuntimeError("Provider egress sensor captured traffic or could not account for every packet")
    finally:
        docker("rm", "--force", name, check=False)


def prove_provider_reset(docker, *, client: str, app: str, project: str, capture_image: str,
                         carrier: tuple[str, str, int], control_key: str, read):
    """Return closed replay facts after an actual in-place OpenVPN stop and start."""
    initial = process_identity(docker, app, client)
    original = tunnel_identity(docker, client)
    if original is None or _control(docker, app, control_key) != "running":
        raise RuntimeError("Provider reset requires an already running OpenVPN tunnel")

    def ready_sample():
        status, nat = read("/status")["data"], read("/nat")["data"]
        if _ready(status) and _leases(status, nat, original[1]):
            return nat["lastRefreshUnixSecs"]
        return None

    baseline_refresh = _wait(ready_sample, 180, "Provider did not establish eD2K High ID, open Kad and both NAT-PMP leases")
    before = read("/servers")
    with _packet_sensor(docker, client, project, capture_image, carrier), _observe_rest(lambda: read("/status")):
        _control(docker, app, control_key, "stopped")

        def outage():
            global_status = read("/status")["data"]
            return (_control(docker, app, control_key) == "stopped"
                    and tunnel_identity(docker, client) is None
                    and global_status["network"]["binding"]["resolveResult"] == "waiting"
                    and global_status["stats"]["ed2kConnected"] is False
                    and global_status["kad"]["connected"] is False and read("/nat")["data"]["mappings"] == [])

        _wait(outage, 60, "Provider stop did not withdraw the selected tunnel, peer networks and leases")
        if "-P OUTPUT DROP" not in docker("exec", client, "iptables", "-S", "OUTPUT").stdout:
            raise RuntimeError("Gluetun firewall did not retain its deny-by-default egress policy")
        outage_accounting = server_failure_accounting.compare_after_local_failure(before, read("/servers"))
        if not outage_accounting["passed"]:
            raise RuntimeError("The local provider outage changed eD2K server health")
        _control(docker, app, control_key, "running")

        def recovered():
            status, nat = read("/status")["data"], read("/nat")["data"]
            binding, observed = status["network"]["binding"], tunnel_identity(docker, client)
            if (observed is not None and observed[0] != original[0]
                    and binding["resolveResult"] == "resolved" and binding["activeInterfaceIndex"] == observed[0]
                    and binding["activeConfiguredAddress"] == observed[1] and _ready(status)
                    and _leases(status, nat, observed[1], newer_than=baseline_refresh)
                    and _control(docker, app, control_key) == "running"
                    and docker("inspect", "--format", "{{.State.Health.Status}}", client).stdout.strip() == "healthy"):
                return observed
            return None

        restored = _wait(recovered, 240, "Same-daemon provider recovery did not restore the new tunnel, eD2K, Kad and leases")
        if process_identity(docker, app, client) != initial:
            raise RuntimeError("The provider reset replaced a container, namespace or daemon")
        final_accounting = server_failure_accounting.compare_after_local_failure(before, read("/servers"))
        if not final_accounting["passed"]:
            raise RuntimeError("Automatic provider recovery changed eD2K server health")
    return {
        "tunnelRecovered": True, "sameDaemon": True, "tunnelInterfaceRecreated": True,
        "authenticatedRestContinuous": True, "ed2kHighId": True, "kadOpen": True,
        "tcpNatPmp": True, "udpNatPmp": True, "captureSensorPositive": True, "offTunnelPacketCount": 0,
        "tunnelIpv4Changed": restored[1] != original[1], "tunnelFailureAccounting": outage_accounting,
        "recoveryAccounting": final_accounting,
    }
