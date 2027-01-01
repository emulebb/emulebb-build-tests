#!/usr/bin/env python3
"""Qualify the pinned Gluetun bundle with a disposable, closed OpenVPN fixture."""

from __future__ import annotations

import argparse
from contextlib import ExitStack, closing, contextmanager, nullcontext
import hashlib
from ipaddress import IPv4Address
import json
import os
from pathlib import Path
import platform
import re
import secrets
import sqlite3
import subprocess
import sys
import tempfile
import time
from uuid import uuid4
from zipfile import ZipFile


ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from emule_test_harness.rust_local_ed2k import wait_for
from emule_test_harness.rust_client import container_profile_setup_script
from emule_test_harness.gluetun_recovery_peer import (
    GATEWAY_LOCAL_PORT, GATEWAY_TARGETS, KAD_ADDRESSES, LEASE_PORTS, NODES_PORT, SERVER_NAME,
    HAIRPIN, OFF_EXIT, READER_PORT, SHARED_IP, SHARED_READER, SHARED_SOURCES, SHARED_WITNESS, SharedTransfer,
)
from emule_test_harness.preloaded_compose_helpers import GLUETUN, read_preloaded_helpers, verify_preloaded_helpers
from emule_test_harness.rust_metadata import RUST_PROFILE_METADATA_FILE
from emule_test_harness.script_modules import load_script_module


image_smoke = load_script_module("controlled_image_smoke", "smoke-rust-container.py")
docker = image_smoke.docker
TEMPLATE = "compose.gluetun.example.yaml"
VPN_IP = "10.77.0.1"
DNS_ENDPOINT = f"{VPN_IP}:53"
TLS_PORT = 8443
RUST = "emulebb-rust"
SERVER = "openvpn-fixture"
TLS = "tls-fixture"
API = "http://127.0.0.1:20017/api/v1"
CAPTURE_IMAGE = "nicolaka/netshoot:v0.13"


def request_app(container: str, key: str, path: str, body: dict | None = None) -> dict | list:
    command = ["exec", "--interactive", container, "curl", "--fail-with-body", "--silent",
               "--max-time", "15", "--write-out", "\n%{http_code}", "--header", "@-"]
    if body is not None:
        command += ["--header", "Content-Type: application/json", "--data", json.dumps(body)]
    result = docker(*command, API + path, input=f"X-API-Key: {key}\n", check=False)
    payload, _, status = result.stdout.rpartition("\n")
    if result.returncode != 0:
        detail = ""
        if status.isdecimal() and int(status) >= 400:
            try:
                message = json.loads(payload)["error"]["message"]
                if isinstance(message, str) and re.fullmatch(r"[A-Za-z0-9 .,_:()-]{1,160}", message):
                    detail = f" ({message})"
            except (json.JSONDecodeError, KeyError, TypeError):
                pass
        raise RuntimeError(f"Authenticated controlled daemon request failed at {path} "
                           f"(HTTP {status or 'unavailable'}, curl exit {result.returncode}){detail}")
    return json.loads(payload)["data"]


def check_snapshot(path: Path, *, clear: bool = False) -> None:
    """Read a stopped fixture's SQLite copy or blank its Kad contacts for the clear scenario."""
    with closing(sqlite3.connect(path.resolve().as_uri() + "?mode=rw", uri=True)) as connection, connection:
        if connection.execute("SELECT status FROM discovery_initialization WHERE domain='kad'").fetchone() != ("initialized",):
            raise RuntimeError("The fixture never completed initial Kad discovery")
        if not connection.execute("SELECT 1 FROM kad_routing_contacts LIMIT 1").fetchone():
            raise RuntimeError("The initialized fixture has no saved Kad routing contacts")
        if clear:
            connection.execute("DELETE FROM kad_routing_contacts")
            connection.execute("DELETE FROM kad_bootstrap_endpoints")
            connection.execute("UPDATE kad_routing_revision SET revision = revision + 1 WHERE id = 1")


def copy_stopped_snapshot(container: str, database: str, snapshot: Path) -> None:
    """Copy committed WAL pages too, then make the fixture snapshot a standalone file."""
    with tempfile.TemporaryDirectory(dir=snapshot.parent) as directory:
        source = Path(directory) / snapshot.name
        docker("cp", f"{container}:{database}", str(source))
        wal = docker("cp", f"{container}:{database}-wal", str(source.with_name(source.name + "-wal")),
                     check=False)
        if wal.returncode and "Could not find the file" not in wal.stderr:
            wal.check_returncode()
        snapshot.unlink(missing_ok=True)
        with closing(sqlite3.connect(source)) as connection, closing(sqlite3.connect(snapshot)) as backup:
            connection.backup(backup)
            backup.execute("PRAGMA journal_mode=DELETE")


def wait_until(probe, seconds: int, description: str) -> None:
    wait_for(lambda: probe() or None, timeout_seconds=seconds, interval_seconds=0.5,
             description=description, retry_exceptions=())


def materialize(bundle: Path, root: Path, image: str, report: dict) -> None:
    """Bind the test to the exact bundle and reject any untrusted member paths."""
    with bundle.open("rb") as stream:
        report["bundleSha256"] = hashlib.file_digest(stream, "sha256").hexdigest()
        stream.seek(0)
        with ZipFile(stream) as archive:
            entries = archive.infolist()
            if (len(entries) != 3 or {entry.filename for entry in entries} != {TEMPLATE, ".env", "SETUP.md"}
                    or any(not 0 < entry.file_size <= 32 * 1024 for entry in entries)):
                raise RuntimeError("Gluetun bundle requires exactly its YAML, .env and setup guide")
            files = {entry.filename: archive.read(entry) for entry in entries}
    if files[".env"] != f"EMULEBB_IMAGE={image}\n".encode("ascii"):
        raise RuntimeError("The bundled .env does not pin the selected Debian index")
    report["composeSha256"] = {name: hashlib.sha256(data).hexdigest() for name, data in files.items()}
    for name, data in files.items():
        (root / name).write_bytes(data)


def setup_pki(private: Path, helper_options: tuple[str, ...] = ()) -> None:
    """Create a unique CA and peers on the runner and save secrets with private permissions."""
    def openssl(*args: str) -> None:
        subprocess.run(("openssl", *args), cwd=private, capture_output=True, check=True, timeout=30)

    openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=Compose Fixture CA",
            "-keyout", "ca.key", "-out", "ca.pem")
    for role in ("server", "client"):
        openssl("req", "-newkey", "rsa:2048", "-nodes", "-subj", f"/CN=Compose-Fixture-{role}",
                "-keyout", f"{role}.key", "-out", f"{role}.csr")
        extensions = f"keyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage={role}Auth\n"
        if role == "server":
            extensions += f"subjectAltName=IP:{VPN_IP}\n"
        (private / "extensions").write_text(extensions, encoding="ascii")
        openssl("x509", "-req", "-in", f"{role}.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial",
                "-days", "1", "-extfile", "extensions", "-out", f"{role}.pem")

    for path in private.glob("*.key"):
        path.chmod(0o600)
    for name in ("openvpn_user", "openvpn_password"):
        path = private / name
        path.touch(mode=0o600, exist_ok=False)
        path.write_text(secrets.token_hex(24) + "\n", encoding="ascii")
    docker("run", *helper_options, "--rm", "--network", "none", "--volume", f"{private}:/fixture",
           "--user", f"{os.getuid()}:{os.getgid()}", "--entrypoint", "/usr/sbin/openvpn2.6", GLUETUN,
           "--genkey", "secret", "/fixture/StaticKey.pem")
    (private / "StaticKey.pem").chmod(0o600)
    (private / "custom.conf").touch(mode=0o600)
    (private / "clients").mkdir()
    set_fixture_tunnel_address(private, 240)
    (private / "server.conf").write_text(
        "port 1194\nproto udp4\ndev tun\ntopology subnet\nserver 10.77.0.0 255.255.255.0\n"
        "client-config-dir /fixture/clients\n"
        "ca /fixture/ca.pem\ncert /fixture/server.pem\nkey /fixture/server.key\ndh none\n"
        "tls-auth /fixture/StaticKey.pem 0\nkeepalive 2 8\nverb 2\n", encoding="ascii",
    )


def set_fixture_tunnel_address(private: Path, suffix: int) -> str:
    """Choose the address OpenVPN assigns the next authenticated client session."""
    address = f"10.77.0.{suffix}"
    path = private / "clients" / "Compose-Fixture-client"
    staged = path.with_suffix(".pending")
    staged.write_text(f"ifconfig-push {address} 255.255.255.0\n", encoding="ascii")
    staged.replace(path)
    return address


def tunnel_identity(container: str) -> tuple[int, str] | None:
    result = docker("exec", container, "ip", "-4", "-o", "addr", "show", "dev", "tun0", check=False)
    entries = [re.match(r"^(\d+):\s+tun0\s+inet\s+(\S+)/\d+", line) for line in result.stdout.splitlines()]
    if len(entries) != 1 or entries[0] is None:
        return None
    return int(entries[0][1]), str(IPv4Address(entries[0][2]))


def daemon_pid(container: str) -> int:
    processes = docker("top", container, "-eo", "pid,comm").stdout
    matches = re.findall(r"^\s*(\d+)\s+emulebb-rust\s*$", processes, re.MULTILINE)
    if len(matches) != 1:
        raise RuntimeError("Expected one eMuleBB daemon process in the application container")
    return int(matches[0])


@contextmanager
def peer_observer(server: str, root: Path, *, image: str | None = None, translated: bool = False,
                  shared_ipv4: bool = False, shared_kad_index: bool = False):
    """Run the same peer fixture in the server namespace, isolated from all client secrets."""
    evidence = root / "peer-events.jsonl"
    evidence.touch(mode=0o600)
    stopped = root / "peer-stop"
    if image is None:
        pid = int(docker("inspect", "--format", "{{.State.Pid}}", server).stdout.strip())
        if pid <= 1:
            raise RuntimeError("The private OpenVPN server namespace is unavailable")
        command = ["sudo", "-n", "nsenter", "--target", str(pid), "--net", "--", sys.executable]
        work = root
    else:
        if os.getuid() == 0:
            raise RuntimeError("The local controlled peer expects an unprivileged Linux user")
        work = Path("/witness")
        name = "emulebb-gluetun-witness-" + uuid4().hex
        command = ["docker", "run", "--rm", "--pull", "never", "--name", name,
                   "--network", f"container:{server}", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
                   "--user", f"{os.getuid()}:{os.getgid()}", "--read-only", "--workdir", "/src",
                   "--volume", f"{ROOT / 'emule_test_harness'}:/src/emule_test_harness:ro",
                   "--volume", f"{root}:{work}", image, "python3"]
    command.extend(["-B", "-m", "emule_test_harness.gluetun_recovery_peer", "--address", VPN_IP,
                    "--evidence", str(work / evidence.name), "--stop", str(work / stopped.name)])
    if image:
        command.append("--translated" if translated else "--external")
    if shared_ipv4:
        if not image or not translated:
            raise ValueError("Shared IPv4 requires a pinned translated peer")
        command.append("--shared-ipv4")
    if shared_kad_index:
        if not image or not translated or shared_ipv4:
            raise ValueError("The Kad index requires a separate pinned translated peer")
        command.append("--shared-kad-index")
    with (root / "peer-fixture.log").open("wb") as log:
        process = subprocess.Popen(command, cwd=ROOT, stdout=log, stderr=subprocess.STDOUT)

        def events() -> list[dict]:
            if process.poll() is not None:
                tail = (root / "peer-fixture.log").read_text(encoding="utf-8", errors="replace")[-350:]
                raise RuntimeError(f"The controlled eD2K/NAT-PMP fixture stopped: {tail}")
            lines = evidence.read_text(encoding="ascii").splitlines(keepends=True)
            return [json.loads(line) for line in lines if line.endswith("\n")]

        try:
            wait_until(lambda: any(event["kind"] == "ready" for event in events()), 20,
                       "the private eD2K and NAT-PMP witnesses")
            yield events
        finally:
            stopped.touch()
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                if image:
                    docker("stop", "--time", "2", name, check=False)
                process.terminate()
                process.wait(timeout=10)


@contextmanager
def capture_off_tunnel(
    client: str, project: str, carrier: str, cycle: int, *,
    capture_image: str = CAPTURE_IMAGE, helper_options: tuple[str, ...] = (), require_clean_sensor: bool = False,
):
    """Observe outbound TCP/UDP with only the controlled OpenVPN carrier exempted."""
    name = f"{project}-capture-{cycle}"
    packet_filter = f"ip and (tcp or udp) and not (udp and dst host {carrier} and dst port 1194)"
    if require_clean_sensor:
        # Linux may count matching ingress packets before tcpdump applies -Q out.
        packet_filter += f" and not (udp and src host {carrier} and src port 1194)"
    docker("run", *helper_options, "--detach", "--name", name, "--label", f"com.docker.compose.project={project}",
           "--network", f"container:{client}", "--cap-drop", "ALL", "--cap-add", "NET_RAW",
           capture_image, "tcpdump", "-p", "-nn", "-Q", "out", "-i", "eth0", "-c", "1", packet_filter)
    try:
        def capture_ready() -> bool:
            result = docker("logs", name)
            return "listening on eth0" in result.stderr

        wait_until(capture_ready, 15, "the physical egress packet sensor")
        yield
        if docker("inspect", "--format", "{{.State.Running}}", name).stdout.strip() != "true":
            raise RuntimeError("The physical egress sensor stopped during the tunnel reset")
        docker("kill", "--signal", "SIGINT", name)
        wait_until(lambda: docker("inspect", "--format", "{{.State.Running}}", name).stdout.strip() == "false",
                   10, "packet sensor shutdown")
        result = docker("logs", name)
        if not re.search(r"^0 packets captured$", result.stderr, re.MULTILINE):
            raise RuntimeError("Peer or discovery traffic was observed on the physical interface")
        if require_clean_sensor and not {"0 packets received by filter", "0 packets dropped by kernel"} <= set(
            result.stderr.splitlines()
        ):
            raise RuntimeError("Cannot exclude missed packets on the physical interface")
    finally:
        docker("rm", "--force", name, check=False)


def configure_client(private: Path, endpoint: str, *, shared_ipv4: bool = False,
                     shared_kad_index: bool = False) -> None:
    lines = ("client\nproto udp4\ndev tun\n", f"remote {endpoint} 1194\n", "nobind\nremote-cert-tls server\n",
             "ca /gluetun/ca.pem\ntls-auth /gluetun/StaticKey.pem 1\nping 2\nping-restart 8\n")
    with (private / "custom.conf").open("w", encoding="ascii") as stream:
        stream.writelines(lines)
        if shared_ipv4:
            # The private server pushes no default route. Put just these
            # simulated public addresses behind its existing tunnel gateway.
            for host in (SHARED_IP, OFF_EXIT.host):
                stream.write(f"route {host} 255.255.255.255 {VPN_IP}\n")
        if shared_kad_index:
            from emule_test_harness.gluetun_kad_index import PUBLISHER, READER

            for host in (PUBLISHER, READER):
                stream.write(f"route {host} 255.255.255.255 {VPN_IP}\n")
        for tag, name in (("cert", "client.pem"), ("key", "client.key")):
            stream.write(f"<{tag}>\n{(private / name).read_text(encoding='ascii')}</{tag}>\n")


def fixture_config(config: dict, image: str, test_image: str, private: Path) -> dict:
    services = config["services"]
    client = services["gluetun"]
    app = services[RUST]
    ports = client.get("ports", [])
    if (set(services) != {"gluetun", RUST} or set(config["networks"]) != {"default"}
            or client["image"] != GLUETUN or client.get("cap_add") != ["NET_ADMIN"] or client.get("privileged")
            or len(ports) != 1 or ports[0].get("host_ip") != "127.0.0.1"
            or int(ports[0]["published"]) != 20017 or ports[0]["target"] != 20017 or ports[0]["protocol"] != "tcp"
            or app["image"] != image or app.get("network_mode") != "service:gluetun"
            or app.get("depends_on", {}).get("gluetun", {}).get("condition") != "service_healthy"
            or any(app.get(key) for key in ("ports", "cap_add", "devices", "privileged", "entrypoint", "command"))
            or app["environment"].get("EMULEBB_GLUETUN_DNS") != "1.1.1.1:53"):
        raise RuntimeError("Bundle does not use the pinned and health-gated Gluetun topology")
    config["networks"]["default"]["internal"] = True
    client.pop("ports")
    client["environment"].update({
        "HEALTH_TARGET_ADDRESSES": f"{VPN_IP}:{TLS_PORT}", "HEALTH_ICMP_TARGET_IPS": VPN_IP,
        "SSL_CERT_FILE": "/gluetun/ca.pem", "DNS_SERVER": "off",
    })
    app["image"] = test_image
    app["environment"].update({"PUID": "1000", "PGID": "1000"})
    app["environment"]["EMULEBB_GLUETUN_DNS"] = DNS_ENDPOINT
    app["volumes"].append({"type": "bind", "source": str(private / "ca.pem"), "target": "/fixture-ca.pem",
                           "read_only": True})
    mount = {"type": "bind", "source": str(private), "target": "/fixture", "read_only": True}
    services[SERVER] = {"image": GLUETUN, "cap_add": ["NET_ADMIN"], "devices": ["/dev/net/tun:/dev/net/tun"],
                        "entrypoint": ["/usr/sbin/openvpn2.6", "--config", "/fixture/server.conf"],
                        "volumes": [mount], "healthcheck": {"disable": True}}
    services[TLS] = {"image": test_image, "network_mode": f"service:{SERVER}", "volumes": [mount],
                     "entrypoint": ["openssl", "s_server", "-quiet", "-www", "-accept", str(TLS_PORT),
                                    "-key", "/fixture/server.key", "-cert", "/fixture/server.pem"],
                     "healthcheck": {"disable": True}}
    return config


def require_private_gateway(server: str, project: str) -> None:
    """Never install gateway rules outside the disposable Compose network."""
    instance, = json.loads(docker("inspect", server).stdout)
    if (instance["Config"]["Labels"].get("com.docker.compose.service") != SERVER
            or instance["Config"]["Labels"].get("com.docker.compose.project") != project
            or instance["HostConfig"]["NetworkMode"] != project + "_default"):
        raise RuntimeError("Cannot establish private gateway ownership")


def configure_translations(server: str, project: str) -> None:
    """Translate only packets from our witness to fixed TEST-NET targets in the disposable server."""
    require_private_gateway(server, project)
    for client, (public, port) in GATEWAY_TARGETS.items():
        docker("exec", server, "ip", "-4", "route", "add", public + "/32", "dev", "tun0", "src", VPN_IP)
        for protocol in ("tcp", "udp"):
            docker("exec", server, "iptables", "-t", "nat", "-A", "OUTPUT", "-o", "tun0",
                   "-s", VPN_IP, "-d", public, "-p", protocol, "--dport", str(port),
                   "-j", "DNAT", "--to-destination", f"{client}:{GATEWAY_LOCAL_PORT}")


SHARED_CHAIN = "EMULEBB_SHARED"
INDEX_CHAIN = "EMULEBB_KAD_INDEX"
INDEX_DATABASE = f"/config/emulebb-rust/{RUST_PROFILE_METADATA_FILE}"


def configure_kad_index(server: str, project: str) -> None:
    """Only the two TEST-NET aliases in the owned gateway can reach this translation."""
    from emule_test_harness.gluetun_kad_index import PUBLISHER, READER

    require_private_gateway(server, project)
    command = ("exec", server, "iptables")
    for alias in (PUBLISHER, READER):
        docker("exec", server, "ip", "-4", "address", "add", alias + "/32", "dev", "tun0")
        docker(*command, "-t", "nat", "-A", "OUTPUT", "-o", "tun0", "-s", alias, "-d", SHARED_IP,
               "-p", "udp", "--dport", str(READER_PORT), "-j", "DNAT",
               "--to-destination", f"{SHARED_READER}:{GATEWAY_LOCAL_PORT}")
    # Reject publisher hairpin and indexer dial-back independently. The reader
    # connects from its own off-exit alias and never goes through either rule.
    docker(*command, "-N", INDEX_CHAIN)
    for source, chain in ((PUBLISHER, "OUTPUT"), (SHARED_READER, "INPUT")):
        docker(*command, "-A", INDEX_CHAIN, "-s", source, "-p", "tcp", "-j", "REJECT", "--reject-with", "tcp-reset")
        docker(*command, "-I", chain, "-s", source, "-d", PUBLISHER, "-p", "tcp", "--syn", "-j", INDEX_CHAIN)


def check_kad_gateway(server: str) -> None:
    """Require one rejected same-exit probe and zero TCP attempts from the index."""
    output = docker("exec", server, "iptables", "-n", "-v", "-x", "-L", INDEX_CHAIN, "--line-numbers").stdout
    rows = [fields for fields in map(str.split, output.splitlines()) if fields and fields[0].isdecimal()]
    if len(rows) != 2 or any(len(row) < 4 or (row[0], row[1], row[3]) != expected
                             for row, expected in zip(rows, [("1", "1", "REJECT"), ("2", "0", "REJECT")])):
        raise RuntimeError("Unexpected Kad publisher hairpin or index dial-back count")


@contextmanager
def capture_refusal(client, project, capture_image, helper_options):
    """Require the exact unacknowledged third claim on the index's inbound tunnel."""
    from emule_test_harness.gluetun_kad_index import CHURN, PUBLISHER

    packet = CHURN.publication(False)
    # tcpdump supports byte, half-word and word loads. Match the complete
    # datagram so silence on a lost request can never qualify as refusal.
    predicate = (f"ip and udp and src host {PUBLISHER} and src port {CHURN.sender} and dst host {SHARED_READER}"
                 f" and dst port {GATEWAY_LOCAL_PORT} and udp[4:2] = {8 + len(packet)}")
    for offset in range(0, len(packet), 2):
        value = packet[offset:offset + 2]
        predicate += f" and udp[{8 + offset}:{len(value)}] = 0x{value.hex()}"
    name = project + "-index-refusal"
    docker("run", *helper_options, "--detach", "--name", name, "--label", f"com.docker.compose.project={project}",
           "--network", f"container:{client}", "--cap-drop", "ALL", "--cap-add", "NET_RAW",
           capture_image, "tcpdump", "-p", "-nn", "-Q", "in", "-i", "tun0", "-c", "1", predicate)
    try:
        wait_until(lambda: "listening on tun0" in docker("logs", name).stderr, 15, "the inbound Kad claim sensor")
        yield
        wait_until(lambda: docker("inspect", "--format", "{{.State.Running}}", name).stdout.strip() == "false",
                   5, "the unacknowledged claim on the index tunnel")
        if not {"1 packet captured", "0 packets dropped by kernel"} <= set(docker("logs", name).stderr.splitlines()):
            raise RuntimeError("Missing or incomplete inbound Kad claim capture")
    finally:
        docker("rm", "--force", name, check=False)


def install_index_copy(compose, app, snapshot):
    """Install only a standalone copy while the disposable daemon is stopped."""
    if docker("inspect", "--format", "{{.State.Running}}", app).stdout.strip() != "false":
        raise RuntimeError("Refusing to change a running index profile")
    docker("cp", str(snapshot), f"{app}:{INDEX_DATABASE}")
    compose("run", "--rm", "--no-deps", "--pull", "never", "--entrypoint", "/bin/sh", RUST, "-ec",
            f"rm -f {INDEX_DATABASE}-wal {INDEX_DATABASE}-shm; chown 1000:1000 {INDEX_DATABASE}; chmod 600 {INDEX_DATABASE}")


def prepare_kad_index(compose, app, root):
    """Seed a fresh offline identity near the file using the existing native replay helper."""
    from emule_test_harness.gluetun_kad_index import NODE_ID
    from emule_test_harness.native_kad_source_replay import Index, seed_id

    snapshot = root / "initial-index.db"
    copy_stopped_snapshot(app, INDEX_DATABASE, snapshot)
    seed_id(snapshot, Index(SHARED_READER, GATEWAY_LOCAL_PORT, GATEWAY_LOCAL_PORT, NODE_ID))
    install_index_copy(compose, app, snapshot)


def index_ready(status, index, events):
    """Require a Kad-only fixture with unchanged guard, listeners and translated services."""
    network = status["network"]
    binding = network["binding"]
    guard = network["vpnGuard"]
    if (status["stats"]["ed2kConnected"] is not False or guard["mode"] != "block"
            or guard["enabled"] is not True or guard["startupBlocked"] is not False
            or binding["activeConfiguredAddress"] != SHARED_READER or binding["activeInterfaceId"] != "tun0"
            or binding["activeInterfaceIndex"] != index or binding["resolveResult"] != "resolved"
            or any(row["kind"] in ("ed2kLogin", "unexpectedPort", "competingMapping") for row in events)):
        raise RuntimeError("Kad control lost its isolated binding or contacted an eD2K server")
    endpoints = {row["role"]: row for row in network["diagnostics"]["endpoints"]}
    return (status["kad"]["connected"] is True and status["kad"]["running"] is True
            and set(endpoints) == {"ed2k_peer_tcp", "kad_udp"} and all(
                row["localAddress"] == f"{SHARED_READER}:{GATEWAY_LOCAL_PORT}" and row["advertisedPort"] == READER_PORT
                and (row.get("gatewayGrant") or {}).get("externalAddress") == f"{SHARED_IP}:{READER_PORT}"
                and row["gatewayGrant"]["leaseKind"] == "finite" for row in endpoints.values()))


def exercise_kad_index(compose, app, client, server, project, root, events, webui_ready, verify_runtime, request,
                       report, *, capture_image, helper_options):
    """Check live rows, exact cold replay, independent expiry and reversed type-4 admission."""
    from emule_test_harness.gluetun_kad_index import PHASES, check_phase, check_rows

    tunnel = tunnel_identity(client)
    if not tunnel or tunnel[1] != SHARED_READER:
        raise RuntimeError("Expected the isolated index tunnel")
    proof = report["sharedKadIndex"] = {
        "readerKind": "scripted", "phases": [], "interfaceIndex": tunnel[0],
        "acceptedIncludesRefresh": True, "refusalEvidence": "inbound datagram, no ACK and unchanged lookup",
    }
    pids = set()
    for phase in PHASES:
        if pids:
            compose("start", RUST)
            wait_until(webui_ready, 75, "REST after the Kad checkpoint")
            verify_runtime()
        pid = daemon_pid(app)
        if pid in pids or tunnel_identity(client) != tunnel:
            raise RuntimeError("Expected a new index process on the original tunnel")
        pids.add(pid)
        # WHY: The package creates its shared TCP/UDP runtime through a server
        # connect plan. Use an unbound fixture port and retire the plan before
        # any publication. No eD2K service is present in this mode.
        if phase == "publish":
            request("/servers", {"address": VPN_IP, "port": 4661})
        request("/servers/operations/connect", {})
        request("/kad/operations/start", {})
        request("/servers/operations/disconnect", {})
        if phase == "publish":
            request("/kad/operations/import-nodes-url", {"url": f"http://{VPN_IP}:{NODES_PORT}/nodes.dat"})
        wait_until(lambda: index_ready(request("/status"), tunnel[0], events()), 90, "the isolated translated Kad index")
        sensor = (capture_refusal(client, project, capture_image, helper_options) if phase == "replay"
                  else nullcontext())
        with sensor:
            (root / ("index-" + phase)).touch(exist_ok=False)

            def completed():
                return [row for row in events() if row["kind"] == "indexPhase" and row["phase"] == phase]

            wait_until(completed, 60, "the bounded Kad " + phase + " control")
            observation, = completed()
        proof["phases"].append(observation)
        check_phase(observation, phase)
        if observation["index"] != [SHARED_IP, READER_PORT]:
            raise RuntimeError("Kad publication reached an unexpected translation")
        if (daemon_pid(app) != pid or tunnel_identity(client) != tunnel
                or "-P OUTPUT DROP" not in docker("exec", client, "iptables", "-S", "OUTPUT").stdout
                or not index_ready(request("/status"), tunnel[0], events()) or request("/bans?limit=1") != []):
            raise RuntimeError("Kad control changed process, guard, tunnel, assignments or bans")
        compose("stop", "--timeout", "25", RUST)
        snapshot = root.parent / f"index-{phase}.db"
        copy_stopped_snapshot(app, INDEX_DATABASE, snapshot)
        aged = root.parent / "index-aged.db" if phase == "replay" else None
        observation["savedRows"] = check_rows(snapshot, phase, aged_copy=aged)
        if aged:
            install_index_copy(compose, app, aged)
            proof["agedPublisher"] = "A"
    check_kad_gateway(server)
    proof.update(hairpinSynRejected=1, indexerDialBackSyn=0, thirdClaimCaptured=True)


def shared_syn_rule(target, *, refuse: bool = False) -> tuple[str, ...]:
    """Match the actual post-DNAT socket and its original public destination."""
    action = ("REJECT", "--reject-with", "tcp-reset") if refuse else ("RETURN",)
    return ("-p", "tcp", "--dport", str(target.private_port), "-m", "conntrack", "--ctproto", "tcp",
            "--ctorigdst", target.host, "--ctorigdstport", str(target.port), "-j", *action)


def configure_shared_exit(server: str, project: str) -> None:
    """Reflect reader TCP into fixed private listeners through real kernel conntrack."""
    require_private_gateway(server, project)
    docker("exec", server, "ip", "-4", "address", "add", SHARED_WITNESS + "/32", "dev", "tun0")
    command = ("exec", server, "iptables")
    incoming = ("-i", "tun0", "-s", SHARED_READER, "-p", "tcp")
    docker(*command, "-N", SHARED_CHAIN)
    for target in SHARED_SOURCES:
        docker(*command, "-t", "nat", "-A", "PREROUTING", *incoming, "-d", target.host,
               "--dport", str(target.port), "-j", "DNAT", "--to-destination", f"{SHARED_WITNESS}:{target.private_port}")
        # These listeners are local to the router namespace. INPUT is the
        # source NAT hook for local delivery. The reader must appear as its
        # assigned exit address even to the off-exit control.
        docker(*command, "-t", "nat", "-A", "INPUT", *incoming, "-d", SHARED_WITNESS,
               "--dport", str(target.private_port), "-j", "SNAT", "--to-source", SHARED_IP)
        docker(*command, "-A", SHARED_CHAIN, *shared_syn_rule(target))
    # A direct connection to the private address has no matching public
    # destination. Count it separately and never let it deliver a block.
    docker(*command, "-A", SHARED_CHAIN, "-p", "tcp", "-j", "REJECT", "--reject-with", "tcp-reset")
    docker(*command, "-I", "INPUT", *incoming, "-d", SHARED_WITNESS, "--syn", "-j", SHARED_CHAIN)


def shared_syn_counts(server: str, *, refused: bool) -> list[int]:
    """Read one SYN count per public listener, followed by the direct-address trap."""
    output = docker("exec", server, "iptables", "-n", "-v", "-x", "-L", SHARED_CHAIN, "--line-numbers").stdout
    rows = [fields for fields in map(str.split, output.splitlines()) if fields and fields[0].isdecimal()]
    actions = ["REJECT" if refused else "RETURN", "RETURN", "RETURN", "REJECT"]
    if len(rows) != len(actions) or any(
        len(row) < 4 or row[0] != str(index) or not row[1].isdecimal() or row[3] != action
        for index, (row, action) in enumerate(zip(rows, actions), 1)
    ):
        raise RuntimeError("Missing or inconsistent shared gateway SYN counters")
    return [int(row[1]) for row in rows]


def gateway_ready(address: str, status: dict, events: list[dict], report: dict) -> bool:
    """Require independent finite grants and renewals plus TCP and UDP through actual port translation."""
    public, port = GATEWAY_TARGETS[address]
    if any(row["kind"] == "unexpectedPort" for row in events):
        raise RuntimeError("The server saw an obsolete or internal port")
    current = [row for row in events if row.get("source") == address]
    network = status["network"]
    endpoints = {row["role"]: row for row in network["diagnostics"]["endpoints"]}
    grants = []
    for kind in ("tcpGrant", "udpGrant"):
        grants.append([row["action"] for row in current if row["kind"] == kind and row["port"] == port
                       and row["internal"] == GATEWAY_LOCAL_PORT and 0 < row["lifetime"] <= 30])
    bound = (network["binding"]["activeConfiguredAddress"] == address
             and network["binding"]["activeInterfaceId"] == "tun0"
             and set(endpoints) == {"ed2k_peer_tcp", "kad_udp"} and all(
                 row["localAddress"] == f"{address}:{GATEWAY_LOCAL_PORT}" and row["advertisedPort"] == port
                 and (row.get("gatewayGrant") or {}).get("externalAddress") == f"{public}:{port}"
                 and row["gatewayGrant"]["leaseKind"] == "finite"
                 for row in endpoints.values()))
    matched = {row["kind"] for row in current if row.get("port") == port
               and (row["kind"] != "helloAnswer" or row.get("udp") == port)
               and (row["kind"] != "inboundPong" or row.get("witness", 0) > 0)}
    if {row["reply"] for row in current if row["kind"] == "kadExchange"
            and row["port"] == GATEWAY_LOCAL_PORT} == {0x09, 0x29}:
        matched.add("kadExchange")
    observation = report["latestPeerServices"] = {
        "address": address, "public": public, "port": port, "listener": GATEWAY_LOCAL_PORT, "matchingListeners": bound,
        "matchedPort": sorted(matched), "ed2kHighId": status["stats"]["ed2kHighId"],
        "kadConnected": status["kad"]["connected"], "kadContacts": status["kad"]["contactCount"],
        "tcpRenewals": grants[0].count("renew"), "udpRenewals": grants[1].count("renew"),
    }
    if not (bound and {"ed2kLogin", "helloAnswer", "inboundPong", "kadExchange"} <= matched
            and all(actions[:1] == ["grant"] and "renew" in actions for actions in grants)
            and observation["ed2kHighId"] is True and observation["kadConnected"] is True
            and observation["kadContacts"] >= len(KAD_ADDRESSES)):
        return False
    report["assignments"].append(observation)
    return True


def shared_reader(request, events, index: int) -> tuple[str, int]:
    """Check the original server assignment, tunnel, translations and ban store together."""
    rows = events()
    status = request("/status")
    network = status["network"]
    server = status["servers"].get("currentServer") or {}
    observed = network["diagnostics"]["egress"]["ed2kServer"] or {}
    guard = network["vpnGuard"]
    if (not gateway_ready(SHARED_READER, status, rows, {"assignments": []})
            or network["binding"]["activeInterfaceIndex"] != index
            or network["binding"]["resolveResult"] != "resolved"
            or guard["mode"] != "block" or guard["enabled"] is not True or guard["startupBlocked"] is not False
            or status["servers"]["ed2kIdState"] != "high" or server.get("address") not in (SERVER_NAME, VPN_IP)
            or server.get("port") != 4661 or observed.get("source") != "ed2k_server"
            or observed.get("publicIp") != SHARED_IP or READER_PORT == GATEWAY_LOCAL_PORT
            or sum(row["kind"] == "ed2kLogin" for row in rows) != 1
            or any(row["kind"] == "sharedError" for row in rows)):
        raise RuntimeError("Shared reader lost its gateway, VPN binding or original server identity")
    if request("/bans?limit=1") != []:
        raise RuntimeError("Shared reader banned a fixture peer or IPv4 address")
    return server["address"], server["port"]


def exercise_shared_exit(server, project, root, index, request, events, digest, report):
    """Read through a hairpin, reject only that route, then prove two independent paths."""
    identity = shared_reader(request, events, index)
    proof = report["sharedIpv4"] = {"server": identity, "publicIp": SHARED_IP, "boundTcp": GATEWAY_LOCAL_PORT,
                                     "advertisedTcp": READER_PORT, "interfaceIndex": index}

    def check(phase, expected, *, refused):
        counts = shared_syn_counts(server, refused=refused)
        proof[phase] = dict(zip(("hairpinSyn", "offExitSyn", "siblingSyn", "directPrivateSyn"), counts))
        if counts != expected:
            raise RuntimeError(f"Unexpected TCP attempts in shared IPv4 phase {phase}")
        if shared_reader(request, events, index) != identity:
            raise RuntimeError("Shared transfer changed server")

    check("before", [0, 0, 0, 0], refused=False)
    for target in SHARED_SOURCES:
        if target == OFF_EXIT:
            # Replacing just the first rule resets its packet counter.
            require_private_gateway(server, project)
            docker("exec", server, "iptables", "-R", SHARED_CHAIN, "1", *shared_syn_rule(HAIRPIN, refuse=True))
            check("refusalArmed", [0, 0, 0, 0], refused=True)
        download = SharedTransfer(target, request, events, digest, proof)
        if target == OFF_EXIT:
            wait_until(lambda: download.observed(held=True), 90, "the pre-existing off-exit alternative")
            check("refused", [1, 1, 0, 0], refused=True)
            # The gateway returns an immediate TCP reset, so a second SYN
            # during this measured interval is a new attempt, not a timeout.
            start = time.monotonic()
            time.sleep(5)
            if not download.observed(held=True):
                raise RuntimeError("The held off-exit request disappeared")
            check("held", [1, 1, 0, 0], refused=True)
            proof["noRepeatObservationSeconds"] = round(time.monotonic() - start, 3)
            (root / "release-off-exit").touch(exist_ok=False)
        wait_until(download.observed, 90, f"verified {target.role} block delivery")
        if target == HAIRPIN:
            check("allowed", [1, 0, 0, 0], refused=False)
        elif target == OFF_EXIT:
            check("recovered", [1, 1, 0, 0], refused=True)
        else:
            check("sameIpControl", [1, 1, 1, 0], refused=True)


class LeaseTrial:
    """Own external assignments and require fresh evidence for each route and port."""

    def __init__(self, root: Path, request, events, report):
        self.root, self.request, self.events, self.report = root, request, events, report
        self.cursor = 0
        self.port = None

    def inactive(self, expected: str) -> bool:
        network = self.request()
        state = network["diagnostics"]
        grant = state["forwardedPort"]
        self.report["lastGrant"] = grant
        return (grant["source"] == "leaseFile" and grant["status"] == expected and grant["port"] is None
                and not state["endpoints"] and network["binding"]["resolveResult"] == "waiting")

    def withdrawn(self) -> bool:
        return self.inactive("route_unavailable")

    def assign(self, address: str, port: int, *, prior: str | None = None):
        from emule_test_harness.external_port_lease import admitted_assignment

        if prior:
            wait_until(lambda: self.inactive(prior), 30, "withheld P2P before a fresh assignment")
        self.cursor, self.port = len(self.events()), port
        self.renew()

        def active():
            network = self.request()
            self.report["lastGrant"] = network["diagnostics"]["forwardedPort"]
            binding = network["binding"]
            self.report["lastBinding"] = {
                "result": binding["resolveResult"], "index": binding["activeInterfaceIndex"],
                "readiness": network["diagnostics"]["readiness"],
            }
            return admitted_assignment(network, port, "tun0", address)

        # The empty fresh profile needs a server before listeners start. A
        # manual disconnect must likewise allow admission without reconnecting.
        wait_until(active, 45, f"admission of port {port} on the current tunnel")

    def renew(self):
        from emule_test_harness.external_port_lease import write_assignment

        write_assignment(self.root, self.port, validity_ms=300_000, readable_in_container=True)
        self.renew_at = time.monotonic() + 150

    def await_delivery(self, address, download):
        from emule_test_harness.external_port_lease import observed_external_port

        # A direct source we have really asked keeps its 20-minute per-file
        # cooldown across disconnect. Observe real elapsed time and maintain
        # the external lease without touching the job or the daemon clock.
        changed = self.report["lastGrant"]["lastChangedAtUnixSecs"]
        self.report["samePortRenewals"] = 0

        def delivered():
            network = self.request()
            grant = network["diagnostics"]["forwardedPort"]
            if (not observed_external_port(network, self.port, "tun0", address)
                    or grant["lastChangedAtUnixSecs"] != changed):
                raise RuntimeError("The replacement assignment changed during an identical renewal")
            if time.monotonic() >= self.renew_at:
                self.renew()
                self.report["samePortRenewals"] += 1
            return download.finished() or None

        wait_for(delivered, timeout_seconds=20 * 60 + 155, interval_seconds=8,
                 description="automatic tail after the direct peer cooldown", retry_exceptions=())

    def verified(self, address, status):
        from emule_test_harness.external_port_lease import observed_external_port

        rows = self.events()
        if any(event["kind"] in ("competingMapping", "unexpectedPort") for event in rows):
            raise RuntimeError("External port ownership violated")
        current = [row for row in rows[self.cursor:] if row.get("source") == address]
        by_kind = {row["kind"]: row for row in current if row.get("port") == self.port}
        listeners = observed_external_port(status["network"], self.port, "tun0", address)
        exchanges = [row for row in current if row["kind"] == "kadExchange" and row.get("port") == self.port]
        self.report["latestPeerServices"] = {
            "matchingListeners": listeners, "readiness": status["network"]["diagnostics"]["readiness"],
            "address": address, "port": self.port, "witnesses": sorted({row["kind"] for row in current}),
            "matchedPort": sorted(by_kind), "ed2kHighId": status["stats"]["ed2kHighId"],
            "kadConnected": status["kad"]["connected"], "kadRunning": status["kad"]["running"],
            "kadContacts": status["kad"]["contactCount"],
            "bootstrapResponders": len({e["responder"] for e in exchanges if e["reply"] == 0x09}),
            "lookupResponders": len({e["responder"] for e in exchanges if e["reply"] == 0x29}),
        }
        if not (listeners and {"ed2kLogin", "helloAnswer", "inboundPong", "kadExchange"} <= by_kind.keys()
                and by_kind["helloAnswer"]["udp"] == self.port and by_kind["inboundPong"]["witness"] > 0
                and status["stats"]["ed2kHighId"] is True and status["kad"]["connected"] is True
                and self.report["latestPeerServices"]["kadContacts"] >= len(KAD_ADDRESSES)
                and self.report["latestPeerServices"]["bootstrapResponders"]
                and self.report["latestPeerServices"]["lookupResponders"]):
            return False
        self.report["assignments"].append(self.report["latestPeerServices"])
        return True


def local_lease_identity(args) -> dict:
    """Resolve only the tested local archive. This path never produces distribution evidence."""
    archive, witness = args.local_lease or args.local_nat_pmp
    if (args.vpn_guard_mode != "block" or args.expected_channel != "development" or args.preloaded_helpers
            or args.compat_prior_nightly or args.image != args.test_image
            or args.image != f"local/emulebb-rust:{args.release_version}-debian"
            or not re.fullmatch(r"docker.io/library/python:[0-9.]+-slim-[a-z]+@sha256:[0-9a-f]{64}", witness)):
        raise ValueError("A local assignment fixture needs a local development image, Block and a pinned peer")
    with Path(archive).open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    identity = image_smoke.oci_platform_identities(Path(archive))[args.platform]
    # containerd identifies the selected platform by its manifest, not its config.
    # Use the same verified OCI descriptor as the in-namespace runtime check.
    descriptor = json.loads(docker("image", "inspect", "--platform", args.platform, "--format",
                                   "{{json .Descriptor}}", args.test_image).stdout)
    if not isinstance(descriptor, dict) or descriptor.get("digest") != identity["manifestDigest"]:
        raise RuntimeError("The loaded local image differs from the verified archive")
    schema = "emulebb.rust.local-gluetun-lease/2" if args.local_lease else "emulebb.rust.local-gluetun-nat-pmp/1"
    if args.shared_ipv4:
        schema = "emulebb.rust.local-gluetun-shared-ipv4/1"
    elif args.shared_kad_index:
        schema = "emulebb.rust.local-gluetun-shared-kad-index/1"
    else:
        docker("pull", "--platform", args.platform, witness)
    return {"schema": schema, "publicationEligible": False,
            "imageManifestDigest": identity["manifestDigest"], "imageConfigDigest": identity["configDigest"],
            "archiveSha256": digest, "peerImage": witness, "assignments": []}


def prepare_helpers(args: argparse.Namespace, report: dict) -> tuple[str, tuple[str, ...]]:
    if args.shared_ipv4 or args.shared_kad_index:
        # Reuse only the lab's local helpers. Compose and the witness already use --pull never.
        return CAPTURE_IMAGE, ("--pull", "never", "--platform", args.platform)
    if not args.preloaded_helpers:
        image_smoke._pull_nas_image(GLUETUN, args.platform)
        docker("pull", "--platform", args.platform, CAPTURE_IMAGE, timeout=180)
        return CAPTURE_IMAGE, ()
    if args.platform != "linux/arm64":
        raise ValueError("Preloaded Compose helpers require a Linux ARM64 guest")
    path, digest = args.preloaded_helpers
    helpers = read_preloaded_helpers(Path(path), digest)
    verify_preloaded_helpers(helpers, lambda reference: docker(
        "image", "inspect", "--platform", args.platform, reference, timeout=30,
    ).stdout)
    report["preloadedHelpers"] = helpers
    report["preloadedHelpersSha256"] = digest
    return helpers["capture"]["reference"], ("--pull", "never", "--platform", args.platform)


def smoke(args: argparse.Namespace, report: dict) -> None:
    arch = {"x86_64": "amd64", "aarch64": "arm64"}.get(platform.machine())
    if (platform.system() != "Linux" or args.platform != f"linux/{arch}"
            or docker("version", "--format", "{{.Server.Os}}/{{.Server.Arch}}").stdout.strip() != args.platform):
        raise RuntimeError("Controlled Gluetun requires native Linux Docker")
    if not Path("/dev/net/tun").is_char_device():
        raise RuntimeError("Controlled Gluetun requires an existing /dev/net/tun character device")
    if args.local_lease or args.local_nat_pmp:
        report.update(local_lease_identity(args))
    else:
        report.update(image_smoke._nas_image_identity(args.image, args.platform, mirror=args.test_image))
        image_smoke._pull_nas_image(args.test_image, args.platform)
    capture_image, helper_options = prepare_helpers(args, report)
    with tempfile.TemporaryDirectory(prefix="controlled-gluetun-", dir=args.scratch_root.resolve(strict=True)) as tmp:
        root = Path(tmp)
        materialize(args.bundle, root, args.image, report)
        private = root / "private"
        private.mkdir(mode=0o700)
        setup_pki(private, helper_options)
        project = "emulebb-gluetun-controlled-" + uuid4().hex
        prefix = ("compose", "--project-name", project, "--project-directory", str(root))
        env = dict(os.environ)
        for key in ("EMULEBB_IMAGE", "EMULEBB_GLUETUN_DNS", "EMULEBB_GLUETUN_VPN_GUARD", "EMULEBB_WEBUI_BIND"):
            env.pop(key, None)
        env["EMULEBB_TEST_VPN_PRIVATE_ROOT"] = str(private)
        config = json.loads(docker(*prefix, "--env-file", str(root / ".env"), "-f", str(root / TEMPLATE),
                                   "config", "--format", "json", env=env).stdout)
        path = root / "controlled.json"
        fixture = fixture_config(config, args.image, args.test_image, private)
        fixture["services"][RUST]["environment"]["EMULEBB_GLUETUN_VPN_GUARD"] = args.vpn_guard_mode
        if args.local_lease:
            fixture["services"]["gluetun"]["environment"]["FIREWALL_VPN_INPUT_PORTS"] = ",".join(map(str, LEASE_PORTS))
        if args.local_nat_pmp:
            fixture["services"]["gluetun"]["environment"]["FIREWALL_VPN_INPUT_PORTS"] = str(GATEWAY_LOCAL_PORT)
        path.write_text(json.dumps(fixture), encoding="utf-8")

        def compose(*command: str, timeout: int = 60) -> str:
            try:
                return docker(*prefix, "--env-file", "/dev/null", "-f", str(path), *command, timeout=timeout).stdout.strip()
            except subprocess.CalledProcessError as error:
                detail = re.sub(r"https?://\S+", "[URL]", error.stderr or "")[-600:].strip()
                raise RuntimeError(f"Controlled Compose {command[0]} failed: {detail or error.returncode}") from None

        def container(service: str) -> str:
            value = compose("ps", "--all", "--quiet", service)
            if re.fullmatch(r"[0-9a-f]{64}", value) is None:
                raise RuntimeError(f"One owned container is required for {service}")
            return value

        target = f"https://{VPN_IP}:{TLS_PORT}/"
        witnesses = ExitStack()
        try:
            compose("up", "--detach", "--pull", "never", SERVER, TLS)
            server = container(SERVER)
            endpoint = docker("inspect", "--format", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", server).stdout.strip()
            if not IPv4Address(endpoint).is_private:
                raise RuntimeError("Controlled OpenVPN endpoint did not receive a private bridge IPv4 address")
            wait_until(lambda: VPN_IP in docker("exec", server, "ip", "-4", "addr", "show", "dev", "tun0", check=False).stdout,
                       20, "private OpenVPN server-side tun0")
            for address in KAD_ADDRESSES:
                docker("exec", server, "ip", "-4", "address", "add", f"{address}/32", "dev", "tun0")
            peer_root = root / "witness"
            peer_root.mkdir()
            if args.local_nat_pmp:
                configure_translations(server, project)
            if args.shared_ipv4:
                configure_shared_exit(server, project)
            if args.shared_kad_index:
                configure_kad_index(server, project)
            events = witnesses.enter_context(peer_observer(server, peer_root, image=report.get("peerImage"),
                                                          translated=bool(args.local_nat_pmp), shared_ipv4=args.shared_ipv4,
                                                          shared_kad_index=args.shared_kad_index))
            configure_client(private, endpoint, shared_ipv4=args.shared_ipv4, shared_kad_index=args.shared_kad_index)
            # Gluetun requires a default gateway to initialize its firewall.
            # This gateway stays inside the isolated bridge with no upstream route.
            fixture["services"]["gluetun"]["entrypoint"] = [
                "/bin/sh", "-ec", f"ip -4 route replace default via {endpoint}; exec /gluetun-entrypoint",
            ]
            path.write_text(json.dumps(fixture), encoding="utf-8")
            compose("up", "--detach", "--pull", "never", "gluetun", timeout=110)
            settings = {"security.vpnGuard.mode": args.vpn_guard_mode, "security.obfuscationEnabled": "false"}
            if args.local_lease:
                settings.update({"network.nat.enabled": "false", "network.nat.requireInitialMapping": "false",
                                 "network.p2p.forwardedPortSource": "leaseFile"})
            else:
                settings.update({"network.nat.enabled": "true", "network.nat.requireInitialMapping": "true",
                                 "network.nat.backendOrder": '["pcp-natpmp"]', "network.nat.pcpServerIp": VPN_IP})
                if args.local_nat_pmp:
                    settings.update({"network.p2p.tcpPort": str(GATEWAY_LOCAL_PORT),
                                     "network.p2p.udpPort": str(GATEWAY_LOCAL_PORT)})
            if args.shared_kad_index:
                settings.update({"network.autoConnect": "false", "network.ed2kEnabled": "true",
                                 "network.kadEnabled": "true", "network.autoSeedDiscovery": "false",
                                 "network.publicStun": "false"})
            compose("run", "--rm", "--no-deps", "--entrypoint", "/bin/sh", RUST, "-ec",
                    container_profile_setup_script(settings))
            if args.shared_kad_index:
                compose("up", "--no-start", "--no-deps", "--pull", "never", RUST)
                prepare_kad_index(compose, container(RUST), root)
            if args.local_lease:
                # The initializer deliberately refuses a pre-existing profile. Mount the assignment after init.
                owner = root / "forwarding"
                owner.mkdir()
                owner.chmod(0o755)
                fixture["services"][RUST]["volumes"].append({
                    "type": "bind", "source": str(owner), "target": "/config/emulebb-rust/forwarding", "read_only": True,
                })
                path.write_text(json.dumps(fixture), encoding="utf-8")
            try:
                compose("up", "--detach", "--pull", "never", RUST, timeout=110)
            except (RuntimeError, subprocess.TimeoutExpired):
                logs = docker("logs", "--tail", "32", container("gluetun"), check=False)
                report["startupDiagnostics"] = [line for line in (logs.stdout + logs.stderr).splitlines()
                                                if re.search(r"\b(?:ERROR|WARN|TLS Error|key usage)\b", line)][-6:]
                raise
            client = container("gluetun")
            app = container(RUST)
            initial_state, = json.loads(docker("inspect", app).stdout)
            if (initial_state["HostConfig"]["NetworkMode"] != f"container:{client}"
                    or initial_state["Config"]["Image"] != args.test_image
                    or initial_state["Config"]["Labels"].get("io.emulebb.image.variant") != "debian"
                    or initial_state.get("ImageManifestDescriptor", {}).get("digest") != report["imageManifestDigest"]):
                raise RuntimeError("Controlled app runtime does not match the pinned Debian manifest and Gluetun namespace")

            def probe() -> bool:
                result = docker("exec", app, "curl", "--fail", "--silent", "--max-time", "3", "--cacert",
                                "/fixture-ca.pem", target, check=False)
                return result.returncode == 0 and "s_server" in result.stdout

            def tunnel_ready() -> bool:
                status = docker("inspect", "--format", "{{.State.Health.Status}}", client).stdout.strip()
                route = docker("exec", client, "ip", "-4", "route", "get", VPN_IP, check=False)
                return status == "healthy" and " dev tun0 " in route.stdout and probe()

            def webui_ready() -> bool:
                page = docker("exec", app, "curl", "--fail", "--silent", "--max-time", "2", "http://127.0.0.1:20017/", check=False)
                return page.returncode == 0 and "eMuleBB WebUI" in page.stdout

            def verify_runtime() -> dict:
                return image_smoke.authenticated_app(
                    app, arch, expected_source=args.expected_source_sha,
                    expected_channel=args.expected_channel, expected_version=args.release_version,
                )

            wait_until(webui_ready, 75, "controlled Gluetun WebUI")
            initial_pid = daemon_pid(app)
            report.update(verify_runtime(), webui=True, serviceHealthGate=True)
            secret = image_smoke._configured_api_key(app)
            request_header = f"X-API-Key: {secret}\n"

            def binding_status() -> dict:
                result = docker("exec", "--interactive", app, "curl", "--fail", "--silent", "--max-time", "3",
                                "--header", "@-", "http://127.0.0.1:20017/api/v1/status",
                                input=request_header, check=False)
                if result.returncode != 0:
                    raise RuntimeError("Authenticated REST failed during the controlled tunnel reset")
                return json.loads(result.stdout)["data"]["network"]["binding"]

            if not args.compat_prior_nightly:
                result = docker("exec", "--interactive", app, "curl", "--fail", "--silent", "--header", "@-",
                                "http://127.0.0.1:20017/api/v1/settings", input=request_header)
                settings = json.loads(result.stdout)["data"]["effective"]
                lookup = settings["network"]["hostnameLookup"]
                if (settings["network"]["p2p"]["bindInterface"] != "tun0" or settings["security"]["vpnGuard"]["mode"] != args.vpn_guard_mode
                        or lookup["enabled"] is not True or lookup["dnsServers"] != [DNS_ENDPOINT]):
                    raise RuntimeError("The fresh packaged profile did not configure its tunnel binding, guard, and DNS")
                report["freshProfileSettings"] = True
            wait_until(tunnel_ready, 30, "authenticated TLS through tun0")
            report["tunnelTraffic"] = True
            if args.shared_kad_index:
                with capture_off_tunnel(client, project, endpoint, 732, capture_image=capture_image,
                                        helper_options=helper_options, require_clean_sensor=True):
                    exercise_kad_index(
                        compose, app, client, server, project, peer_root, events, webui_ready, verify_runtime,
                        lambda path, body=None: request_app(app, secret, path, body), report,
                        capture_image=capture_image, helper_options=helper_options,
                    )
                report["sharedKadIndex"]["offTunnelPeerDnsPackets"] = 0
                return
            trial = None
            if args.local_lease:
                trial = LeaseTrial(owner, lambda: request_app(app, secret, "/network"), events, report)
                trial.assign("10.77.0.240", LEASE_PORTS[0], prior="missing")
            request_app(app, secret, "/servers", {"address": SERVER_NAME, "port": 4661})
            request_app(app, secret, "/servers/operations/connect", {})
            request_app(app, secret, "/kad/operations/start", {})
            node_source = f"http://{VPN_IP}:{NODES_PORT}/nodes.dat"
            request_app(app, secret, "/kad/operations/import-nodes-url", {"url": node_source})

            def peer_services(address: str) -> bool:
                status = request_app(app, secret, "/status")
                if trial:
                    return trial.verified(address, status)
                if args.local_nat_pmp:
                    return gateway_ready(address, status, events(), report)
                kinds = {event["kind"] for event in events() if event.get("source") == address}
                endpoints = {row["role"]: row for row in status["network"]["diagnostics"]["endpoints"]}
                grants = all((endpoints.get(role, {}).get("gatewayGrant") or {}).get("leaseKind") == "finite"
                             for role in ("ed2k_peer_tcp", "kad_udp"))
                report["latestPeerServices"] = {
                    "address": address, "witnesses": sorted(kinds), "finiteLeases": grants,
                    "ed2kHighId": status["stats"]["ed2kHighId"],
                    "kadRunning": status["kad"]["running"], "kadConnected": status["kad"]["connected"],
                    "kadContacts": status["kad"]["contactCount"],
                }
                return (grants and {"ed2kLogin", "discoveryDns", "tcpGrant", "udpGrant", "kadExchange"} <= kinds
                        and status["stats"]["ed2kHighId"] is True and status["kad"]["connected"] is True)

            wait_until(lambda: peer_services("10.77.0.240"), 90, "initial eD2K, Kad and TCP/UDP evidence")
            if trial:
                trial.assign("10.77.0.240", LEASE_PORTS[1])
                wait_until(lambda: peer_services("10.77.0.240"), 120, "new TCP and UDP on the same tunnel")
                from emule_test_harness.gluetun_recovery_peer import TransferTrial

                download = TransferTrial(
                    lambda path, body=None: request_app(app, secret, path, body), events,
                    lambda path: docker("exec", app, "sha256sum", path).stdout.split()[0], report,
                )
                wait_until(download.held, 105, "one verified part with an outstanding tail request")
            nodes_path = peer_root / "nodes.dat"
            initial_tunnel = tunnel_identity(client)
            if initial_tunnel is None or initial_tunnel[1] != "10.77.0.240":
                raise RuntimeError("The controlled tunnel did not start with the assigned IPv4")
            if args.shared_ipv4:
                with capture_off_tunnel(client, project, endpoint, 240, capture_image=capture_image,
                                        helper_options=helper_options, require_clean_sensor=True):
                    exercise_shared_exit(
                        server, project, peer_root, initial_tunnel[0],
                        lambda path, body=None: request_app(app, secret, path, body), events,
                        lambda path: docker("exec", app, "sha256sum", path).stdout.split()[0], report,
                    )
                    if (tunnel_identity(client) != initial_tunnel or daemon_pid(app) != initial_pid
                            or "-P OUTPUT DROP" not in docker("exec", client, "iptables", "-S", "OUTPUT").stdout):
                        raise RuntimeError("Shared transfer lost the original daemon, tunnel or firewall")
                report["sharedIpv4"].update(offTunnelPeerDnsPackets=0, sameDaemon=True, sameServerSession=True)
                return
            prior = initial_tunnel
            resets = []
            report["tunnelResets"] = resets
            for suffix in (241, 242, 243):
                expected_ip = set_fixture_tunnel_address(private, suffix)
                with capture_off_tunnel(client, project, endpoint, suffix, capture_image=capture_image,
                                        helper_options=helper_options):
                    docker("pause", server)
                    try:
                        docker("exec", client, "killall", "-TERM", "openvpn2.6")

                        def outage() -> bool:
                            return (binding_status()["resolveResult"] == "waiting"
                                    and tunnel_identity(client) is None and not probe())

                        wait_until(outage, 30, "loss of the controlled tun0 address")
                        if args.local_nat_pmp:
                            network = request_app(app, secret, "/network")
                            if network["diagnostics"]["endpoints"]:
                                raise RuntimeError("Retired listener or gateway grant on a lost tunnel")
                            report.setdefault("withdrawals", []).append({"index": prior[0], "address": prior[1]})
                        if trial:
                            wait_until(trial.withdrawn, 20, "assignment withdrawal with the tunnel")
                            report.setdefault("withdrawals", []).append({
                                "index": prior[0], "port": trial.port, "status": report["lastGrant"]["status"],
                            })
                            if suffix == 241 and not download.held(offline=True):
                                raise RuntimeError("The outage lost the verified part")
                        if "-P OUTPUT DROP" not in docker("exec", client, "iptables", "-S", "OUTPUT").stdout:
                            raise RuntimeError("The namespace lost its deny-by-default egress firewall")
                        if suffix == 243:
                            request_app(app, secret, "/servers/operations/disconnect", {})
                            request_app(app, secret, "/kad/operations/stop", {})
                    finally:
                        docker("unpause", server)

                    def recovered() -> bool:
                        binding = binding_status()
                        observed = tunnel_identity(client)
                        return (observed is not None and observed[1] == expected_ip and observed[0] != prior[0]
                                and binding["resolveResult"] == "resolved"
                                and binding["activeConfiguredAddress"] == expected_ip
                                and binding["activeInterfaceIndex"] == observed[0] and tunnel_ready())

                    if trial:
                        def replacement_ready():
                            current = tunnel_identity(client)
                            return (current is not None and current[1] == expected_ip and current[0] != prior[0]
                                    and tunnel_ready())

                        wait_until(replacement_ready, 90, "new TLS path with the obsolete lease withheld")
                        # Exercise both a changed port and the same number on a different tun0.
                        trial.assign(expected_ip, LEASE_PORTS[2], prior="expired")
                    wait_until(recovered, 90, "recreated controlled tun0 with a new address and index")
                    if suffix != 243:
                        def recovered_services():
                            ready = peer_services(expected_ip)
                            if trial and suffix == 241:
                                download.progress()
                            return ready

                        wait_until(recovered_services, 120, "same-daemon eD2K, Kad and TCP/UDP recovery")
                        if trial and suffix == 241:
                            trial.await_delivery(expected_ip, download)
                    else:
                        deadline = time.monotonic() + 25
                        while time.monotonic() < deadline:
                            status = request_app(app, secret, "/status")
                            if (status["stats"]["ed2kConnected"] or status["kad"]["running"]
                                    or any(event.get("source") == expected_ip for event in events())):
                                raise RuntimeError("The daemon resumed a manually disconnected peer network")
                            time.sleep(0.5)
                current = tunnel_identity(client)
                if current is None or current[0] == prior[0] or current[1] != expected_ip:
                    raise RuntimeError("Recovered tun0 identity did not remain stable")
                final, = json.loads(docker("inspect", app).stdout)
                if (daemon_pid(app) != initial_pid
                        or any(final["State"][key] != initial_state["State"][key] for key in ("Pid", "StartedAt"))):
                    raise RuntimeError("The application process restarted during a tunnel reset")
                if suffix != 243:
                    resets.append({"beforeIfindex": prior[0], "afterIfindex": current[0],
                                   "beforeIpv4": prior[1], "afterIpv4": current[1], "ipv4Changed": True,
                                   "authenticatedRestContinuous": True, "sameDaemon": True, "ed2kHighId": True,
                                   "kadExchange": True, "tcpNatPmp": not trial, "udpNatPmp": not trial,
                                   "offTunnelPeerDnsPackets": 0})
                prior = current
            report["tunnelIsolation"] = True
            report["tunnelRecovery"] = True
            report["manualDisconnectPreserved"] = True

            nodes_path.unlink()
            if docker("exec", app, "curl", "--fail", "--silent", "--max-time", "3", node_source, check=False).returncode == 0:
                raise RuntimeError("The nodes.dat fixture remained available during cold restore")
            db = f"/config/emulebb-rust/{RUST_PROFILE_METADATA_FILE}"
            snapshot = root / RUST_PROFILE_METADATA_FILE
            compose("stop", "--timeout", "25", RUST)
            copy_stopped_snapshot(app, db, snapshot)
            check_snapshot(snapshot)
            compose("start", RUST)
            wait_until(webui_ready, 75, "REST after the initialized cold restart")
            if trial:
                trial.assign("10.77.0.243", LEASE_PORTS[2], prior="expired")
            restored_pid = daemon_pid(app)
            if restored_pid == initial_pid:
                raise RuntimeError("Cold restore did not restart the daemon")
            if args.expected_channel is not None:
                report["coldRestartApp"] = verify_runtime()
            wait_until(lambda: request_app(app, secret, "/kad")["connected"] is True
                       and any(event.get("source") == "10.77.0.243" and event["kind"] == "kadExchange"
                               for event in events()), 120,
                       "Kad cold restore from SQLite with nodes.dat unavailable")
            report["kadColdRestoreFromSqlite"] = True
            if trial and not download.finished(cold=True):
                raise RuntimeError("The completed transfer did not survive the cold restart")

            compose("stop", "--timeout", "25", RUST)
            (peer_root / "stop-kad").touch()
            wait_until(lambda: any(event["kind"] == "kadStopped" for event in events()), 15,
                       "the Kad witnesses to close")
            copy_stopped_snapshot(app, db, snapshot)
            check_snapshot(snapshot, clear=True)
            docker("cp", str(snapshot), f"{app}:{db}")
            compose("run", "--rm", "--no-deps", "--entrypoint", "/bin/sh", RUST, "-ec",
                    f"rm -f {db}-wal {db}-shm; chown 1000:1000 {db}; chmod 600 {db}")
            compose("start", RUST)
            wait_until(webui_ready, 75, "REST after the cleared Kad cold restart")
            if trial:
                trial.assign("10.77.0.243", LEASE_PORTS[2], prior="expired")
            if args.expected_channel is not None:
                report["clearedRestartApp"] = verify_runtime()
            deadline = time.monotonic() + 25
            while time.monotonic() < deadline:
                kad = request_app(app, secret, "/kad")
                if kad["connected"] or kad["contactCount"] != 0:
                    raise RuntimeError("The cleared Kad profile reloaded an old routing contact")
                time.sleep(0.5)
            report["kadClearedContactsPreserved"] = True
            if trial and any(row["kind"] in ("competingMapping", "unexpectedPort", "transferError") for row in events()):
                raise RuntimeError("Unexpected wire activity for the external assignment")
        finally:
            original_error = sys.exception()
            try:
                witnesses.close()
            finally:
                cleanup_fixture(compose, project, report, original_error)


def cleanup_fixture(compose, project, report, original_error) -> None:
    try:
        compose("down", "--volumes", "--remove-orphans", "--timeout", "20")
        label = f"label=com.docker.compose.project={project}"
        for operation in (("ps", "--all"), ("network", "ls"), ("volume", "ls")):
            if docker(*operation, "--quiet", "--filter", label).stdout.strip():
                raise RuntimeError("Controlled fixture left owned resources")
        report["cleanup"] = "passed"
    except Exception as error:
        if original_error is None:
            raise
        original_error.add_note(str(error))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bundle", type=Path, required=True)
    parser.add_argument("--image", required=True)
    parser.add_argument("--test-image", required=True)
    parser.add_argument("--expected-source-sha", required=True)
    parser.add_argument("--expected-channel", choices=image_smoke.RELEASE_CHANNELS,
                        help="Expected channel on initial startup and both cold restarts.")
    parser.add_argument("--platform", choices=("linux/amd64", "linux/arm64"), required=True)
    parser.add_argument("--release-version", required=True)
    parser.add_argument("--scratch-root", type=Path, required=True)
    parser.add_argument("--report-path", type=Path, required=True)
    parser.add_argument("--compat-prior-nightly", action="store_true", help="Local compatibility only, with an older packaged initializer.")
    parser.add_argument("--vpn-guard-mode", choices=("off", "block"), default="off")
    parser.add_argument("--preloaded-helpers", nargs=2, metavar=("PATH", "SHA256"),
                        help="Use separately pinned local ARM64 helper images for a guest replay.")
    local = parser.add_mutually_exclusive_group()
    local.add_argument("--local-lease", nargs=2, metavar=("ARCHIVE", "PEER_IMAGE"),
                       help="Use the local development smoke's exact image to test external port changes only.")
    local.add_argument("--local-nat-pmp", nargs=2, metavar=("ARCHIVE", "PEER_IMAGE"),
                       help="Use a private NAT-PMP gateway with shared listeners and translated ports.")
    control = parser.add_mutually_exclusive_group()
    control.add_argument("--shared-ipv4", action="store_true",
                         help="With --local-nat-pmp and locally available helpers, run only shared-exit TCP transfers.")
    control.add_argument("--shared-kad-index", action="store_true",
                         help="With --local-nat-pmp, test only a private Kad index and two shared-IPv4 publishers.")
    args = parser.parse_args()
    if args.shared_ipv4 and not args.local_nat_pmp:
        parser.error("--shared-ipv4 requires --local-nat-pmp")
    if args.shared_kad_index and not args.local_nat_pmp:
        parser.error("--shared-kad-index requires --local-nat-pmp")
    if re.fullmatch(r"[0-9a-f]{40}", args.expected_source_sha) is None:
        parser.error("--expected-source-sha requires a full source revision")
    if args.compat_prior_nightly and args.expected_channel not in {None, "nightly"}:
        parser.error("--compat-prior-nightly requires the Nightly channel")
    report = {"schema": "emulebb.rust.gluetun-controlled-smoke/2", "status": "failed", "platform": args.platform,
              "image": args.image, "gluetunImage": GLUETUN, "releaseVersion": args.release_version,
              "runtimeImage": args.test_image, "runtimeExecution": "native", "freshProfileSettings": False,
              "vpnGuardMode": args.vpn_guard_mode,
              "compatibilityOnly": args.compat_prior_nightly}
    try:
        smoke(args, report)
        report["status"] = "passed"
    except Exception as error:
        report["error"] = str(error)
        raise
    finally:
        args.report_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
