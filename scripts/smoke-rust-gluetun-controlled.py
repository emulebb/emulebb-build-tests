#!/usr/bin/env python3
"""Qualify the pinned Gluetun bundle with a disposable, closed OpenVPN fixture."""

from __future__ import annotations

import argparse
import hashlib
from ipaddress import IPv4Address
import json
import os
from pathlib import Path
import platform
import re
import secrets
import subprocess
import sys
import tempfile
from uuid import uuid4
from zipfile import ZipFile


ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from emule_test_harness.rust_local_ed2k import wait_for
from emule_test_harness.script_modules import load_script_module


image_smoke = load_script_module("controlled_image_smoke", "smoke-rust-container.py")
docker = image_smoke.docker
GLUETUN = "qmcgaw/gluetun:v3.41.3@sha256:fa19cc76b2af13d57a8d3dc3066f2ada061b1c761b8aecf989b3877c0486e027"
TEMPLATE = "compose.gluetun.example.yaml"
VPN_IP = "10.77.0.1"
DNS_ENDPOINT = f"{VPN_IP}:53"
TLS_PORT = 8443
RUST = "emulebb-rust"
SERVER = "openvpn-fixture"
TLS = "tls-fixture"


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


def setup_pki(private: Path) -> None:
    """Create a unique CA and peers on the runner and save secrets with private permissions."""
    def openssl(*args: str) -> None:
        subprocess.run(("openssl", *args), cwd=private, capture_output=True, check=True, timeout=30)

    openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=Compose Fixture CA",
            "-keyout", "ca.key", "-out", "ca.pem")
    for role in ("server", "client"):
        openssl("req", "-newkey", "rsa:2048", "-nodes", "-subj", f"/CN=Compose Fixture {role}",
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
    docker("run", "--rm", "--network", "none", "--volume", f"{private}:/fixture",
           "--user", f"{os.getuid()}:{os.getgid()}", "--entrypoint", "/usr/sbin/openvpn2.6", GLUETUN,
           "--genkey", "secret", "/fixture/StaticKey.pem")
    (private / "StaticKey.pem").chmod(0o600)
    (private / "custom.conf").touch(mode=0o600)
    (private / "server.conf").write_text(
        "port 1194\nproto udp4\ndev tun\ntopology subnet\nserver 10.77.0.0 255.255.255.0\n"
        "ca /fixture/ca.pem\ncert /fixture/server.pem\nkey /fixture/server.key\ndh none\n"
        "tls-auth /fixture/StaticKey.pem 0\nkeepalive 2 8\nverb 2\n", encoding="ascii",
    )


def configure_client(private: Path, endpoint: str) -> None:
    lines = ("client\nproto udp4\ndev tun\n", f"remote {endpoint} 1194\n", "nobind\nremote-cert-tls server\n",
             "ca /gluetun/ca.pem\ntls-auth /gluetun/StaticKey.pem 1\nping 2\nping-restart 8\n")
    with (private / "custom.conf").open("w", encoding="ascii") as stream:
        stream.writelines(lines)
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


def smoke(args: argparse.Namespace, report: dict) -> None:
    arch = {"x86_64": "amd64", "aarch64": "arm64"}.get(platform.machine())
    if (platform.system() != "Linux" or args.platform != f"linux/{arch}"
            or docker("version", "--format", "{{.Server.Os}}/{{.Server.Arch}}").stdout.strip() != args.platform):
        raise RuntimeError("Controlled Gluetun requires native Linux Docker")
    if not Path("/dev/net/tun").is_char_device():
        raise RuntimeError("Controlled Gluetun requires an existing /dev/net/tun character device")
    report.update(image_smoke._nas_image_identity(args.image, args.platform, mirror=args.test_image))
    image_smoke._pull_nas_image(args.test_image, args.platform)
    image_smoke._pull_nas_image(GLUETUN, args.platform)
    with tempfile.TemporaryDirectory(prefix="controlled-gluetun-", dir=args.scratch_root.resolve(strict=True)) as tmp:
        root = Path(tmp)
        materialize(args.bundle, root, args.image, report)
        private = root / "private"
        private.mkdir(mode=0o700)
        setup_pki(private)
        project = "emulebb-gluetun-controlled-" + uuid4().hex
        prefix = ("compose", "--project-name", project, "--project-directory", str(root))
        env = dict(os.environ)
        for key in ("EMULEBB_IMAGE", "EMULEBB_GLUETUN_DNS", "EMULEBB_WEBUI_BIND"):
            env.pop(key, None)
        env["EMULEBB_TEST_VPN_PRIVATE_ROOT"] = str(private)
        config = json.loads(docker(*prefix, "--env-file", str(root / ".env"), "-f", str(root / TEMPLATE),
                                   "config", "--format", "json", env=env).stdout)
        path = root / "controlled.json"
        fixture = fixture_config(config, args.image, args.test_image, private)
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
        try:
            compose("up", "--detach", "--pull", "never", SERVER, TLS)
            server = container(SERVER)
            endpoint = docker("inspect", "--format", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", server).stdout.strip()
            if not IPv4Address(endpoint).is_private:
                raise RuntimeError("Controlled OpenVPN endpoint did not receive a private bridge IPv4 address")
            configure_client(private, endpoint)
            # Gluetun requires a default gateway to initialize its firewall.
            # This gateway stays inside the isolated bridge with no upstream route.
            fixture["services"]["gluetun"]["entrypoint"] = [
                "/bin/sh", "-ec", f"ip -4 route replace default via {endpoint}; exec /gluetun-entrypoint",
            ]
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

            wait_until(webui_ready, 75, "controlled Gluetun WebUI")
            proof = image_smoke.authenticated_app(app, arch, expected_source=args.expected_source_sha)
            if proof["appVersion"] != args.release_version:
                raise RuntimeError("Controlled app version differs from the selected release")
            report.update(proof, webui=True, serviceHealthGate=True)
            if not args.compat_prior_nightly:
                secret = image_smoke._configured_api_key(app)
                result = docker("exec", "--interactive", app, "curl", "--fail", "--silent", "--header", "@-",
                                "http://127.0.0.1:20017/api/v1/settings", input=f"X-API-Key: {secret}\n")
                settings = json.loads(result.stdout)["data"]["effective"]
                lookup = settings["network"]["hostnameLookup"]
                if (settings["network"]["p2p"]["bindInterface"] != "tun0" or settings["security"]["vpnGuard"]["mode"] != "block"
                        or lookup["enabled"] is not True or lookup["dnsServers"] != [DNS_ENDPOINT]):
                    raise RuntimeError("The fresh packaged profile did not configure its tunnel binding, guard, and DNS")
                report["freshProfileSettings"] = True
            wait_until(tunnel_ready, 30, "authenticated TLS through tun0")
            report["tunnelTraffic"] = True
            docker("pause", server)
            try:
                docker("exec", client, "killall", "-TERM", "openvpn2.6")
                wait_until(lambda: not probe(), 20, "controlled tunnel failure")
                if not webui_ready() or "-P OUTPUT DROP" not in docker("exec", client, "iptables", "-S", "OUTPUT").stdout:
                    raise RuntimeError("The owned namespace did not retain local REST and a deny-by-default egress firewall")
                report["tunnelIsolation"] = True
            finally:
                docker("unpause", server)
            wait_until(tunnel_ready, 90, "recovered controlled tunnel")
            final = docker("inspect", "--format", "{{.State.StartedAt}}", app).stdout.strip()
            if final != initial_state["State"]["StartedAt"] or not webui_ready():
                raise RuntimeError("The application did not remain running in place through recovery")
            report["tunnelRecovery"] = True
        finally:
            original_error = sys.exception()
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
    parser.add_argument("--platform", choices=("linux/amd64", "linux/arm64"), required=True)
    parser.add_argument("--release-version", required=True)
    parser.add_argument("--scratch-root", type=Path, required=True)
    parser.add_argument("--report-path", type=Path, required=True)
    parser.add_argument("--compat-prior-nightly", action="store_true", help="Local compatibility only, with an older packaged initializer.")
    args = parser.parse_args()
    if re.fullmatch(r"[0-9a-f]{40}", args.expected_source_sha) is None:
        parser.error("--expected-source-sha requires a full source revision")
    report = {"schema": "emulebb.rust.gluetun-controlled-smoke/1", "status": "failed", "platform": args.platform,
              "image": args.image, "gluetunImage": GLUETUN, "releaseVersion": args.release_version,
              "runtimeImage": args.test_image, "runtimeExecution": "native", "freshProfileSettings": False,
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
