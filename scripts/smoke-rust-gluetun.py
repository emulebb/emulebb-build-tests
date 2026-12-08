#!/usr/bin/env python3
"""Prove an isolated Rust image uses Gluetun and emits no off-tunnel packets.

Run from Linux/WSL with Docker. The compose project is unique and ephemeral; the
existing P2P project, its containers, networks, and volumes are never addressed.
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
import tempfile
import time
import tomllib
import urllib.error
import urllib.request
from pathlib import Path


SCRIPT_PATH = Path(__file__).resolve()
REPO_ROOT = SCRIPT_PATH.parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from emule_test_harness import (
    gluetun_provider_recovery,
    gluetun_release_evidence,
    nat_live_matrix,
    rust_client,
    server_failure_accounting,
    vpn_transfer_completion,
)


def command(*argv: str, timeout: int = 60, check: bool = True,
            env: dict[str, str] | None = None, input_text: str | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(argv, text=True, capture_output=True, timeout=timeout,
                          check=check, env=env, input=input_text)


def docker(*argv: str, **kwargs: object) -> subprocess.CompletedProcess[str]:
    return command("docker", *argv, **kwargs)


def prepare_images(archive: Path, image: str, authority: dict | None) -> None:
    """Make the selected daemon digest available before starting Compose."""
    if authority is None:
        docker("load", "--input", str(archive), timeout=300)
        docker("image", "inspect", image)
        return

    # WHY: Docker load does not preserve a lookup by the reviewed OCI index.
    # The release image comes from the digest-preserving staged registry.
    platform = authority["platform"]
    docker("pull", "--platform", platform, image, timeout=300)
    # The image store can report the index ID unless inspection selects a CPU.
    config = docker("image", "inspect", "--platform", platform, "--format", "{{.Id}}", image).stdout.strip()
    if config != authority["imageConfigDigest"]:
        raise RuntimeError("The pulled daemon does not match the reviewed release OCI config")
    docker("pull", "--platform", platform, authority["gluetunImage"], timeout=300)


def request_json(
    url: str,
    key: str,
    *,
    method: str = "GET",
    payload: dict[str, object] | None = None,
    timeout: float = 10,
) -> dict[str, object]:
    headers = {"X-API-Key": key}
    body = None
    if payload is not None:
        headers["Content-Type"] = "application/json"
        body = json.dumps(payload).encode("utf-8")
    elif method == "POST":
        headers["Content-Type"] = "application/json"
        body = b"{}"
    request = urllib.request.Request(url, headers=headers, data=body, method=method)
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return json.load(response)


def container_request_json(
    container: str,
    url: str,
    key: str,
    *,
    method: str = "GET",
    payload: dict[str, object] | None = None,
) -> dict[str, object]:
    argv = [
        "exec",
        "--interactive",
        container,
        "curl",
        "--fail",
        "--silent",
        "--show-error",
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
    result = docker(*argv, input_text=f"X-API-Key: {key}\n")
    decoded = json.loads(result.stdout)
    if not isinstance(decoded, dict):
        raise RuntimeError("container REST response was not an object")
    return decoded


def response_data(payload: dict[str, object]) -> dict[str, object]:
    data = payload.get("data", payload)
    if not isinstance(data, dict):
        raise RuntimeError("REST response data was not an object")
    return data


def project_states() -> dict[str, str]:
    result = docker("compose", "ls", "--all", "--format", "json")
    return {row["Name"]: row["Status"] for row in json.loads(result.stdout)}


def captured_packet_count(result: subprocess.CompletedProcess[str]) -> int:
    if result.returncode not in (0, 124):
        raise RuntimeError("host packet capture failed: " + result.stderr[-500:])
    packet_lines = [line for line in result.stdout.splitlines() if line.strip()]
    if not packet_lines and "0 packets captured" not in result.stderr:
        raise RuntimeError("host packet sensor produced no capture summary: "
                           + result.stderr[-500:])
    return len(packet_lines)


def public_network_ready(payload: dict[str, object]) -> bool:
    data = payload.get("data", payload)
    if not isinstance(data, dict):
        return False
    stats = data.get("stats", {})
    kad = data.get("kad", {})
    if not isinstance(stats, dict) or not isinstance(kad, dict):
        return False
    return bool(stats.get("ed2kConnected")) and int(kad.get("contactCount") or 0) > 0


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()



def container_logs(container: str) -> str:
    result = docker("logs", container)
    return result.stdout + result.stderr


def url_is_reachable(url: str, key: str) -> bool:
    request = urllib.request.Request(url, headers={"X-API-Key": key})
    try:
        with urllib.request.urlopen(request, timeout=3):
            return True
    except urllib.error.HTTPError:
        return True
    except (urllib.error.URLError, TimeoutError, OSError):
        return False


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive", type=Path, required=True)
    parser.add_argument("--compose", type=Path, required=True)
    parser.add_argument("--compose-override", type=Path)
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
    parser.add_argument("--capture-image", help="Packet sensor image for a private diagnostic. Release proof uses the pinned image.")
    parser.add_argument("--expected-executable-sha256")
    parser.add_argument("--expected-gluetun-image")
    parser.add_argument(
        "--compose-dns",
        help="DNS endpoint to seed through the packaged Compose fresh-profile initializer.",
    )
    parser.add_argument("--vpn-guard-mode", choices=("off", "block"), default="off")
    parser.add_argument("--release-proof-authority", type=Path,
                        help="Exact Nightly and Compose identities. Use one numeric IPv4 OpenVPN remote for the carrier witness.")
    parser.add_argument("--public-proof", type=Path,
                        help="Write an allowlisted receipt after the private provider test passes.")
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
    if (args.release_proof_authority is None) != (args.public_proof is None):
        parser.error("--release-proof-authority and --public-proof must be provided together")
    if args.release_proof_authority and (args.nat_matrix or args.vpn_guard_mode != "off"):
        parser.error("Release provider recovery requires Gluetun firewall with VPN Guard off and no restart-based NAT matrix")
    if args.release_proof_authority:
        if args.capture_image not in (None, gluetun_provider_recovery.RELEASE_CAPTURE_IMAGE):
            parser.error("Release provider recovery requires the pinned capture image")
        args.capture_image = gluetun_provider_recovery.RELEASE_CAPTURE_IMAGE
    else:
        args.capture_image = args.capture_image or "nicolaka/netshoot:v0.13"
    if not args.archive.is_file() or not args.compose.is_file():
        raise RuntimeError("the OCI archive and Compose file must exist")
    if args.compose_override and not args.compose_override.is_file():
        raise RuntimeError("the Compose override file must exist")
    for name in ("custom.conf", "ca.pem", "StaticKey.pem", "openvpn_user", "openvpn_password"):
        if not (args.private_root / name).is_file():
            raise RuntimeError(f"VPN private root lacks {name}")
    pcap = args.report.with_suffix(".off-tunnel.pcap")
    if args.report.exists() or pcap.exists():
        raise RuntimeError("refusing to overwrite an existing proof report or packet capture")
    if args.public_proof and (args.public_proof.exists() or args.public_proof.is_symlink()
                             or args.public_proof.resolve() in {args.report.resolve(), pcap.resolve()}):
        raise RuntimeError("the public receipt requires a new path separate from the private evidence")
    expected_executable_sha256 = (args.expected_executable_sha256 or "").lower()
    if expected_executable_sha256 and not re.fullmatch(r"[0-9a-f]{64}", expected_executable_sha256):
        raise RuntimeError("--expected-executable-sha256 must be a lowercase SHA-256 digest")
    if args.nat_matrix and not args.igd_url:
        raise RuntimeError("--nat-matrix requires --igd-url (or HIDE_IGD_URL)")
    if args.complete_transfer and not args.inputs.is_file():
        raise RuntimeError("--complete-transfer requires an existing --inputs allowlist")
    if args.transfer_timeout_seconds <= 0:
        raise RuntimeError("--transfer-timeout-seconds must be positive")
    args.report.parent.mkdir(parents=True, exist_ok=True)

    project = f"emulebb-rust-beta-proof-{os.getpid()}"
    if not project.startswith("emulebb-rust-beta-proof-") or project in project_states():
        raise RuntimeError("unsafe or existing test Compose project")
    before = project_states()
    env = {**os.environ, "EMULEBB_TEST_VPN_PRIVATE_ROOT": str(args.private_root.resolve())}
    env["EMULEBB_IMAGE"] = args.image
    if args.compose_dns:
        env["EMULEBB_GLUETUN_DNS"] = args.compose_dns
        env["EMULEBB_GLUETUN_VPN_GUARD"] = args.vpn_guard_mode
    compose_args = ["docker", "compose", "--project-name", project, "--file", str(args.compose)]
    if args.compose_override:
        compose_args.extend(("--file", str(args.compose_override)))
    compose = tuple(compose_args)
    report: dict[str, object] = {
        "schema": "emulebb.rust.gluetun-proof/2", "status": "failed",
        "project": project, "image": args.image, "captureImage": args.capture_image,
        "archive": str(args.archive.resolve()),
        "archiveSha256": sha256_file(args.archive),
        "compose": str(args.compose.resolve()),
        "composeSha256": sha256_file(args.compose),
    }
    if args.compose_override:
        report["composeOverride"] = str(args.compose_override.resolve())
        report["composeOverrideSha256"] = sha256_file(args.compose_override)
    release_authority = None
    if args.release_proof_authority:
        release_authority = gluetun_release_evidence.check_authority(
            json.loads(args.release_proof_authority.read_text(encoding="utf-8")))
        gluetun_release_evidence.verify_inputs(
            release_authority, archive_sha256=report["archiveSha256"], compose_sha256=report["composeSha256"],
            image=args.image, gluetun_image=args.expected_gluetun_image,
            dns=args.compose_dns, has_override=args.compose_override is not None,
        )
    started = False
    evidence_checks_passed = False
    control_workspace = None
    report["recoveryMode"] = "automatic-in-place" if release_authority else "manual-namespace-diagnostic"
    try:
        command(*compose, "config", "--quiet", env=env)
        if release_authority:
            carrier = gluetun_provider_recovery.carrier_endpoint(args.private_root / "custom.conf")
            base = json.loads(command(*compose, "config", "--format", "json", env=env).stdout)
            control_workspace = tempfile.TemporaryDirectory(prefix="provider-control-", dir=args.report.parent.resolve())
            override, auth, control_key = gluetun_provider_recovery.control_overlay(Path(control_workspace.name))
            instrumented_compose = (*compose, "--file", str(override))
            resolved = json.loads(command(*instrumented_compose, "config", "--format", "json", env=env).stdout)
            gluetun_provider_recovery.admit_control_overlay(base, resolved, auth)
            compose = instrumented_compose
        prepare_images(args.archive, args.image, release_authority)
        capture_platform = ("--platform", release_authority["platform"]) if release_authority else ()
        if docker("image", "inspect", *capture_platform, args.capture_image, check=False).returncode:
            docker("pull", *capture_platform, args.capture_image, timeout=300)
        report["captureImageId"] = docker("image", "inspect", *capture_platform, args.capture_image,
                                           "--format", "{{.Id}}").stdout.strip()
        if release_authority and re.fullmatch(r"sha256:[a-f0-9]{64}", report["captureImageId"]) is None:
            raise RuntimeError("The provider egress sensor image has no immutable local identity")
        started = True
        command(*compose, "up", "--detach", "--no-build", "--pull", "never", "gluetun",
                env=env, timeout=300)
        if not args.compose_dns:
            rust_client.prepare_container_profile(command, compose, env=env, settings={
                "network.p2p.bindInterface": "tun0", "security.vpnGuard.mode": args.vpn_guard_mode,
            })
        command(*compose, "up", "--detach", "--no-build", "--pull", "never",
                "emulebb-rust", env=env, timeout=300)
        gluetun = command(*compose, "ps", "--quiet", "gluetun", env=env).stdout.strip()
        rust = command(*compose, "ps", "--quiet", "emulebb-rust", env=env).stdout.strip()
        if not gluetun or not rust:
            raise RuntimeError("isolated Gluetun/Rust containers were not created")
        gluetun_image = docker("inspect", "--format", "{{.Config.Image}}", gluetun).stdout.strip()
        report["gluetunImage"] = gluetun_image
        report["gluetunImageId"] = docker(
            "inspect", "--format", "{{.Image}}", gluetun
        ).stdout.strip()
        if args.expected_gluetun_image and gluetun_image != args.expected_gluetun_image:
            raise RuntimeError(
                f"Gluetun image does not match expectation: {gluetun_image} "
                f"!= {args.expected_gluetun_image}"
            )
        executable_sha256 = docker(
            "exec", rust, "sha256sum", "/usr/lib/emulebb-rust/emulebb-rust"
        ).stdout.split()[0].lower()
        if not re.fullmatch(r"[0-9a-f]{64}", executable_sha256):
            raise RuntimeError("could not read the Rust executable SHA-256 from the image")
        report["rustExecutableSha256"] = executable_sha256
        if expected_executable_sha256 and executable_sha256 != expected_executable_sha256:
            raise RuntimeError(
                "Rust executable SHA-256 does not match the certified staged binary: "
                f"{executable_sha256} != {expected_executable_sha256}"
            )
        report["rustExecutableMatchesExpected"] = bool(expected_executable_sha256)
        bridge_ip = docker("inspect", "--format",
                           "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}",
                           gluetun).stdout.strip()
        ipaddress.IPv4Address(bridge_ip)
        report["testBridgeIp"] = bridge_ip

        deadline = time.monotonic() + 120
        while True:
            page = docker("exec", rust, "curl", "--fail", "--silent", "--max-time", "3",
                          "http://127.0.0.1:20017/", check=False)
            if page.returncode == 0 and "eMuleBB WebUI" in page.stdout:
                break
            if time.monotonic() >= deadline:
                raise RuntimeError("Rust WebUI did not start behind Gluetun")
            time.sleep(2)
        health = docker("inspect", "--format", "{{.State.Health.Status}}", gluetun).stdout.strip()
        tun = docker("exec", gluetun, "ip", "-4", "-o", "addr", "show", "dev", "tun0")
        if health != "healthy" or not tun.stdout.strip():
            raise RuntimeError("Gluetun is not healthy with an IPv4 tun0")
        tun_ip = nat_live_matrix.tunnel_ipv4(tun.stdout)
        tun_route_table = docker(
            "exec", gluetun, "ip", "-4", "route", "show", "dev", "tun0"
        ).stdout
        vpn_gateway = nat_live_matrix.tunnel_gateway(
            tun_route_table, args.vpn_gateway
        )
        igd_ip = nat_live_matrix.igd_ipv4(args.igd_url) if args.igd_url else None
        settings = docker("exec", rust, "cat",
                          "/config/emulebb-rust/emulebb-rust-settings.toml").stdout
        api_key = tomllib.loads(settings)["rest"]["api_key"]
        effective = response_data(request_json("http://127.0.0.1:20017/api/v1/settings", api_key))["effective"]
        if (effective["network"]["p2p"]["bindInterface"] != "tun0"
                or effective["security"]["vpnGuard"]["mode"] != args.vpn_guard_mode):
            raise RuntimeError("Rust effective settings do not select tun0 and the requested VPN Guard mode")
        if release_authority and effective["network"]["p2p"]["bindIp"] is not None:
            raise RuntimeError("Provider recovery requires an interface selector without an explicit P2P IP")
        report["vpnGuardMode"] = args.vpn_guard_mode
        if args.compose_dns:
            lookup = effective["network"]["hostnameLookup"]
            if lookup["enabled"] is not True or lookup["dnsServers"] != [args.compose_dns]:
                raise RuntimeError("The packaged Compose initializer did not seed the expected DNS")
            report["freshComposeProfileDns"] = args.compose_dns
        status = request_json("http://127.0.0.1:20017/api/v1/status", api_key)
        if release_authority:
            image_id = docker("inspect", "--format", "{{.Image}}", rust).stdout.strip()
            platform = docker("image", "inspect", "--format", "{{.Os}}/{{.Architecture}}", image_id).stdout.strip()
            app = response_data(request_json("http://127.0.0.1:20017/api/v1/app", api_key))
            gluetun_release_evidence.verify_app(release_authority, image_id=image_id, platform=platform, app=app)
            report["releaseIdentityVerified"] = True
        report["tunnelHealthy"] = True
        report["p2pInterfacePinned"] = True
        report["webuiAndRest"] = True
        api = "http://127.0.0.1:20017/api/v1"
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
            report["protocolObfuscationEnabled"] = False
            if not report["natMatrix"]["passed"]:
                raise RuntimeError("one or more capability-aware NAT matrix cases failed")
        report["networkStartupMode"] = "consumer-default-auto-connect"
        deadline = time.monotonic() + 180
        while True:
            status = request_json(api + "/status", api_key)
            data = status.get("data", status)
            if public_network_ready(status):
                break
            if time.monotonic() >= deadline:
                raise RuntimeError("P2P did not connect through the healthy tunnel")
            time.sleep(3)
        report["preFailureStatus"] = data
        report["p2pConnectedThroughTunnel"] = True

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

        if release_authority:
            report.update(gluetun_provider_recovery.prove_provider_reset(
                docker, client=gluetun, app=rust, project=project, capture_image=report["captureImageId"],
                carrier=carrier, control_key=control_key,
                read=lambda path: request_json(api + path, api_key, timeout=5),
            ))
        else:
            before_tunnel_failure = request_json(api + "/servers", api_key)
            report["serverBeforeTunnelFailure"] = (
                server_failure_accounting.connected_server_snapshot(before_tunnel_failure)
            )
            logs_before_failure = container_logs(rust)

            packet_filter = f"src host {bridge_ip} and ip and (tcp or udp)"
            positive = docker(
                "run", "--rm", "--network", "host", "--cap-add", "NET_RAW",
                args.capture_image, "timeout", "30", "tcpdump", "-n", "-q",
                "-e", "-i", "any", "-c", "1", packet_filter, timeout=50, check=False,
            )
            if captured_packet_count(positive) < 1:
                raise RuntimeError("host packet sensor did not see test-tunnel egress: "
                                   + positive.stderr[-500:])
            report["captureSensorPositive"] = True
            report["positivePacketSample"] = positive.stdout.strip()[-500:]

            # Gluetun is manually stopped, never the operator's existing P2P stack.
            # Capture on the host so a removed eth0 cannot hide a packet in transit.
            command(*compose, "stop", "--timeout", "10", "gluetun", env=env, timeout=45)
            still_running = docker("inspect", "--format", "{{.State.Running}}", rust,
                                   check=False).stdout.strip() == "true"
            report["rustRunningAfterTunnelDown"] = still_running
            if not still_running:
                raise RuntimeError("Rust daemon stopped instead of remaining alive and isolated")
            interfaces = docker("run", "--rm", "--network", f"container:{rust}",
                                args.capture_image, "ip", "-o", "link", "show")
            remaining_interfaces = re.findall(r"\d+: ([^:]+):", interfaces.stdout)
            report["remainingInterfaces"] = remaining_interfaces
            if set(remaining_interfaces) - {"lo"}:
                raise RuntimeError(f"non-loopback interface remained after tunnel shutdown: {remaining_interfaces}")
            namespace_rest = docker(
                "exec", "--interactive", rust, "curl", "--fail", "--silent", "--max-time", "3",
                "--header", "@-", "http://127.0.0.1:20017/api/v1/status",
                input_text=f"X-API-Key: {api_key}\n", check=False,
            )
            if namespace_rest.returncode:
                raise RuntimeError("Rust loopback REST stopped responding after tunnel shutdown")
            report["restReachableAfterTunnelDownInNamespace"] = True
            if url_is_reachable("http://127.0.0.1:20017/api/v1/status", api_key):
                raise RuntimeError("host-published REST remained reachable after Gluetun shutdown")
            report["hostRestIsolatedAfterTunnelDown"] = True
            namespace_api = "http://127.0.0.1:20017/api/v1"
            container_request_json(
                rust,
                namespace_api + "/servers/operations/disconnect",
                api_key,
                method="POST",
                payload={},
            )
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
                accounting_logs = container_logs(rust)[len(logs_before_failure):]
                evidence = server_failure_accounting.ignored_failure_log_evidence(
                    accounting_logs
                )
                if evidence["passed"]:
                    break
                time.sleep(2)
            report["classifiedFailureLogEvidence"] = evidence
            if not evidence["passed"]:
                raise RuntimeError(
                    "tunnel-down retry did not emit classified ignored-failure diagnostics"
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
                raise RuntimeError("Gluetun tunnel failure changed ED2K server health")
            capture_mount = f"{args.report.parent.resolve()}:/proof"
            capture = docker(
                "run", "--rm", "--network", "host", "--cap-add", "NET_RAW",
                "--volume", capture_mount, args.capture_image,
                "timeout", "45", "tcpdump", "-U", "-n", "-i", "any",
                "-c", "1", "-w", f"/proof/{pcap.name}", packet_filter,
                timeout=65, check=False,
            )
            if capture.returncode not in (0, 124):
                raise RuntimeError("host packet capture failed: " + capture.stderr[-500:])
            if not pcap.is_file() or pcap.stat().st_size < 24:
                raise RuntimeError("host packet capture did not save a readable PCAP")
            decoded = docker(
                "run", "--rm", "--volume", capture_mount, args.capture_image,
                "tcpdump", "-nn", "-r", f"/proof/{pcap.name}", check=False,
            )
            if decoded.returncode:
                raise RuntimeError("saved packet capture could not be decoded: "
                                   + decoded.stderr[-500:])
            report["offTunnelPacketCount"] = len(
                [line for line in decoded.stdout.splitlines() if line.strip()]
            )
            report["offTunnelPacketSample"] = decoded.stdout.strip()[-500:]
            report["offTunnelCaptureSummary"] = capture.stderr.strip()[-500:]
            report["offTunnelPcapBytes"] = pcap.stat().st_size
            report["offTunnelPcap"] = str(pcap)
            if report["offTunnelPacketCount"] != 0:
                raise RuntimeError("off-tunnel IPv4 packet observed after tunnel shutdown")
            command(*compose, "start", "gluetun", env=env, timeout=120)
            recovery_deadline = time.monotonic() + 180
            while time.monotonic() < recovery_deadline:
                health = docker(
                    "inspect",
                    "--format",
                    "{{.State.Health.Status}}",
                    gluetun,
                    check=False,
                ).stdout.strip()
                if health == "healthy":
                    break
                time.sleep(2)
            else:
                raise RuntimeError("Gluetun tunnel did not recover")
            # The Rust service deliberately survived in the old loopback-only
            # namespace.  Restart only this project service so it rejoins the
            # recovered Gluetun namespace with its persisted profile intact.
            command(*compose, "restart", "emulebb-rust", env=env, timeout=120)
            report["rustRestartedForNamespaceRecovery"] = True
            recovery_deadline = time.monotonic() + 120
            while time.monotonic() < recovery_deadline:
                if url_is_reachable(
                    "http://127.0.0.1:20017/api/v1/status", api_key
                ):
                    break
                time.sleep(2)
            else:
                raise RuntimeError("host REST did not recover in the restored Gluetun namespace")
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
                raise RuntimeError("REST connect request did not recover with Gluetun")
            recovery_deadline = time.monotonic() + 240
            while time.monotonic() < recovery_deadline:
                try:
                    recovered_status = request_json(api + "/status", api_key)
                except (urllib.error.URLError, TimeoutError, OSError):
                    time.sleep(3)
                    continue
                if public_network_ready(recovered_status):
                    break
                time.sleep(3)
            else:
                raise RuntimeError("ED2K/Kad did not recover after Gluetun restart")
            report["tunnelRecovered"] = True
            report["recoveryAccounting"] = (
                server_failure_accounting.compare_after_local_failure(
                    before_tunnel_failure,
                    request_json(api + "/servers", api_key),
                )
            )
            if not report["recoveryAccounting"]["passed"]:
                raise RuntimeError("server health changed after Gluetun recovery")
        evidence_checks_passed = True
    except Exception as error:
        report["error"] = str(error)
        if started:
            logs = command(*compose, "logs", "--tail", "40", env=env, check=False)
            report["containerLogTail"] = (logs.stdout + logs.stderr)[-4000:]
    finally:
        teardown_error = ""
        down_returncode = None
        if started:
            # Only the just-created, uniquely named test project and volumes.
            down = command(*compose, "down", "--volumes", env=env, timeout=90, check=False)
            down_returncode = down.returncode
            if down.returncode:
                teardown_error = (down.stdout + down.stderr)[-1000:]
        try:
            after = project_states()
            pre_existing_preserved = all(after.get(name) == status for name, status in before.items())
            project_removed = project not in after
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
            pre_existing_preserved = False
            project_removed = False
            remaining_containers = ["inspection-failed"]
            remaining_networks = ["inspection-failed"]
            remaining_volumes = ["inspection-failed"]
            teardown_error = str(error)
        report["preExistingProjectsPreserved"] = pre_existing_preserved
        report["testProjectRemoved"] = project_removed
        report["remainingTestContainers"] = remaining_containers
        report["remainingTestNetworks"] = remaining_networks
        report["remainingTestVolumes"] = remaining_volumes
        clean_teardown = (
            (not started or down_returncode == 0)
            and pre_existing_preserved
            and project_removed
            and not remaining_containers
            and not remaining_networks
            and not remaining_volumes
        )
        if control_workspace is not None:
            try:
                control_workspace.cleanup()
            except OSError:
                clean_teardown = False
                teardown_error = "Provider control fixture could not be removed"
        report["cleanTeardown"] = clean_teardown
        if teardown_error:
            report["teardownError"] = teardown_error
        if evidence_checks_passed and clean_teardown:
            report["status"] = "passed"
        elif evidence_checks_passed and "error" not in report:
            report["error"] = "isolated Compose teardown was not clean"
        args.report.parent.mkdir(parents=True, exist_ok=True)
        with os.fdopen(os.open(args.report, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600),
                       "w", encoding="utf-8") as output:
            json.dump(report, output, indent=2, sort_keys=True)
            output.write("\n")
        if release_authority:
            if report["status"] == "passed":
                proof = gluetun_release_evidence.public_receipt(release_authority, report)
                args.public_proof.parent.mkdir(parents=True, exist_ok=True)
                with args.public_proof.open("x", encoding="utf-8", newline="\n") as target:
                    json.dump(proof, target, indent=2, sort_keys=True)
                    target.write("\n")
                print(json.dumps(proof, sort_keys=True))
            else:
                print(json.dumps({"schema": gluetun_release_evidence.PROOF_SCHEMA, "status": "failed"}))
        else:
            print(json.dumps({key: value for key, value in report.items()
                              if key not in ("preFailureStatus", "containerLogTail")}, sort_keys=True))
    return 0 if report["status"] == "passed" else 1


if __name__ == "__main__":
    raise SystemExit(main())
