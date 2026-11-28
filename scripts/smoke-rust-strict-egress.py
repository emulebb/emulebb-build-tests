#!/usr/bin/env python3
"""Observe eD2K TCP and Kad UDP on competing routes in a disposable Linux namespace."""

from __future__ import annotations

import argparse
from contextlib import ExitStack, contextmanager
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
import tempfile
import time
from uuid import uuid4

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from emule_test_harness.live_dependencies import sha256_file
from emule_test_harness.paths import get_workspace_output_root
from emule_test_harness.rust_client import RUST_PROFILE_METADATA_FILE, write_rust_profile
from emule_test_harness.rust_ed2k import wsl_path
from emule_test_harness.rust_metadata import initialize_local_discovery


SOURCE = "192.0.2.10"
DESTINATION = "198.51.100.70"
TCP_PORT = 41662
UDP_PORT = 41672
LAYOUT = "emulebb-strict-egress"


def run(argv, *, check=True, input_text=None):
    return subprocess.run(argv, input=input_text, text=True, capture_output=True, timeout=45, check=check)


def validate_packets(packets, expected, *, tcp_port, udp_port):
    for interface, lines in packets.items():
        tcp_seen = any(f" IP {SOURCE}." in line and f" > {DESTINATION}.{tcp_port}: Flags [S]" in line
                       for line in lines)
        udp_seen = any(f" IP {SOURCE}." in line and f" > {DESTINATION}.{udp_port}: UDP," in line
                       for line in lines)
        if interface == expected and not (tcp_seen and udp_seen):
            raise AssertionError(f"{interface} did not carry both protocols: {lines}")
        if interface != expected and lines:
            raise AssertionError(f"{interface} unexpectedly transmitted: {lines}")


def qualify(args, result, fixture_root):
    prefix = ["wsl.exe", "-d", args.distribution, "--"] if os.name == "nt" else []
    docker = [*prefix, "docker"]
    namespace = f"{LAYOUT}-{uuid4().hex[:12]}"
    app = namespace + "-app"
    program_root = "/usr/lib/emulebb-rust"
    profile = "/profile"
    api_key = secrets.token_hex(24)

    def path_in_linux(path):
        return wsl_path(path, args.distribution) if prefix else str(path.resolve())

    def sensor(*argv):
        return run([*docker, "exec", namespace, *argv]).stdout

    def settings_api(path, payload=None, *, allow_error=False, expect_rejection=False):
        argv = [*docker, "exec", "-i", namespace, "curl", "-fsS", "--max-time", "4", "--config", "-"]
        if payload is not None:
            argv.extend(("-H", "Content-Type: application/json", "-d", json.dumps(payload)))
        response = run([*argv, f"http://127.0.0.1:20017/api/v1{path}"],
                       check=not (allow_error or expect_rejection),
                       input_text=f'header = "X-API-Key: {api_key}"\n')
        if expect_rejection and response.returncode != 22:
            raise AssertionError(f"{path} did not return an HTTP failure after the adapter vanished")
        return json.loads(response.stdout) if response.returncode == 0 else None

    @contextmanager
    def daemon(settings, expect_ambiguous=False):
        fixture = Path(tempfile.mkdtemp(dir=fixture_root))
        write_rust_profile(fixture, rust_repo=args.rust_repo, rest_addr="127.0.0.1", rest_port=20017,
                           api_key=api_key, settings={"network.servers.autoReconnect": False,
                                                     "sharing.scanOnStartup": False, **settings})
        initialize_local_discovery(args.rust_repo, fixture / RUST_PROFILE_METADATA_FILE)
        launcher = ("cp -R /fixture/. /profile/\n"
                    "chmod 600 /profile/emulebb-rust-settings.toml\n"
                    "chown -R 1000:1000 /profile\n"
                    f"exec setpriv --reuid=1000 --regid=1000 --clear-groups "
                    f"{program_root}/emulebb-rust --profile {profile}")
        run([*docker, "run", "-d", "--pull", "never", "--name", app,
             "--network", f"container:{namespace}", "--no-healthcheck",
             "--tmpfs", profile, *mounts,
             "--mount", f"type=bind,src={path_in_linux(fixture)},dst=/fixture,readonly",
             "--entrypoint", "/bin/sh", args.runtime_image, "-ec", launcher])
        try:
            if expect_ambiguous:
                deadline = time.monotonic() + 10
                while run([*docker, "inspect", "-f", "{{.State.Running}}", app]).stdout.strip() == "true":
                    if settings_api("/status", allow_error=True) or time.monotonic() >= deadline:
                        raise AssertionError("daemon started with an ambiguous IP-only bind")
                    time.sleep(0.25)
                exit_code = run([*docker, "inspect", "-f", "{{.State.ExitCode}}", app]).stdout.strip()
                log = run([*docker, "logs", app])
                result["ambiguousStartupExit"] = exit_code
                if exit_code == "0" or "assigned to more than one interface" not in (log.stdout + log.stderr):
                    raise AssertionError(f"ambiguous IP startup was not rejected: {log.stdout + log.stderr}")
                yield
                return
            deadline = time.monotonic() + 25
            while time.monotonic() < deadline:
                if settings_api("/status", allow_error=True):
                    break
                time.sleep(0.25)
            else:
                log = run([*docker, "logs", app])
                raise RuntimeError("daemon REST failed to start: " + (log.stdout + log.stderr)[-3000:])
            yield
        finally:
            run([*docker, "rm", "-f", app], check=False)

    def transmit(mode, interfaces, *, delta=0, expect_rejection=False, remove_tunnel=False):
        tcp_port = TCP_PORT + delta
        udp_port = UDP_PORT + delta
        with ExitStack() as clean:
            observers = {}
            for interface in interfaces:
                filters = f"dst host {DESTINATION} and (tcp or udp)"
                observer = clean.enter_context(subprocess.Popen(
                    [*docker, "exec", namespace, "timeout", "-s", "INT", "9",
                     "tcpdump", "-nn", "-l", "-Q", "out", "-i", interface, filters],
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                ))
                observers[interface] = observer
                startup = []
                for line in observer.stderr:
                    if "listening on " in line:
                        break
                    startup.append(line)
                else:
                    raise RuntimeError(f"packet capture failed for {interface}: {''.join(startup)}")
            if remove_tunnel:
                sensor("ip", "link", "del", "tun0")
            server = settings_api("/servers", {"address": DESTINATION, "port": tcp_port})
            server_id = server["data"]["id"]
            settings_api(f"/servers/{server_id}/operations/connect", {}, expect_rejection=expect_rejection)
            # The isolated wire sink receives packets but never answers the Kad request.
            settings_api("/kad/operations/bootstrap", {"address": DESTINATION, "port": udp_port},
                         allow_error=True, expect_rejection=expect_rejection)
            packets = {}
            for interface, observer in observers.items():
                stdout, stderr = observer.communicate(timeout=14)
                lines = [line for line in stdout.splitlines() if line.strip()]
                captured = re.search(r"(?m)^(\d+) packets? captured", stderr)
                if (observer.returncode not in (0, 124) or captured is None
                        or int(captured[1]) != len(lines)
                        or re.search(r"(?m)^0 packets? dropped by kernel", stderr) is None):
                    raise RuntimeError(f"packet capture failed for {interface}: {stderr}")
                packets[interface] = lines
            result[mode] = packets
            return packets

    def link(interface, peer, metric):
        sensor("ip", "link", "add", interface, "type", "veth", "peer", "name", peer)
        for veth in (interface, peer):
            sensor("ip", "link", "set", veth, "up")
        sensor("ip", "addr", "add", SOURCE + "/32", "dev", interface)
        sensor("ip", "route", "add", "default", "dev", interface, "src", SOURCE, "metric", metric)
        mac = sensor("cat", f"/sys/class/net/{peer}/address").strip()
        sensor("ip", "neigh", "replace", DESTINATION, "lladdr", mac, "nud", "permanent", "dev", interface)
        return int(sensor("cat", f"/sys/class/net/{interface}/ifindex"))

    mounts = ["--mount", f"type=bind,src={path_in_linux(args.binary)},dst={program_root}/emulebb-rust,readonly"]
    run([*docker, "run", "-d", "--pull", "never", "--network", "none",
         "--name", namespace, "--cap-add", "NET_ADMIN", "--entrypoint", "sleep", args.capture_image, "180"])
    try:
        result["lanIndex"] = link("lan0", "lanpeer", "10")
        original_tunnel = link("tun0", "tunpeer", "20")
        result["originalTunnelIndex"] = original_tunnel
        route = sensor("ip", "route", "get", DESTINATION)
        result["unboundRoute"] = route.strip()
        result["tunnelRoute"] = sensor("ip", "route", "get", DESTINATION, "oif", "tun0").strip()
        if "dev lan0 " not in route:
            raise AssertionError(f"LAN must be preferred by normal routing: {route}")

        with daemon({"network.p2p.bindIp": SOURCE}, expect_ambiguous=True):
            pass
        selected_interface = {"network.p2p.bindInterface": "tun0", "network.p2p.bindIp": SOURCE}
        with daemon(selected_interface):
            validate_packets(transmit("strict", ["lan0", "tun0"]), "tun0", tcp_port=TCP_PORT, udp_port=UDP_PORT)
            validate_packets(transmit("removed", ["lan0"], delta=1, expect_rejection=True, remove_tunnel=True), None,
                             tcp_port=TCP_PORT + 1, udp_port=UDP_PORT + 1)
            replacement = link("tun0", "tunpeer", "20")
            result["replacementTunnelIndex"] = replacement
            if replacement == original_tunnel:
                raise AssertionError("replacement tunnel must have a new index")
            validate_packets(transmit("replacement", ["lan0", "tun0"], delta=2, expect_rejection=True), None,
                             tcp_port=TCP_PORT + 2, udp_port=UDP_PORT + 2)
        with daemon(selected_interface):
            validate_packets(transmit("readmitted", ["lan0", "tun0"], delta=2), "tun0",
                             tcp_port=TCP_PORT + 2, udp_port=UDP_PORT + 2)
        sensor("ip", "link", "del", "tun0")
        with daemon({}):
            validate_packets(transmit("direct", ["lan0"], delta=1), "lan0",
                             tcp_port=TCP_PORT + 1, udp_port=UDP_PORT + 1)
    finally:
        run([*docker, "rm", "-f", namespace], check=False)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, required=True)
    parser.add_argument("--rust-repo", type=Path, required=True)
    parser.add_argument("--runtime-image", required=True)
    parser.add_argument("--capture-image", default="nicolaka/netshoot:v0.13")
    parser.add_argument("--distribution", default="Ubuntu")
    args = parser.parse_args()
    output_root = get_workspace_output_root()
    report = output_root / "reports" / f"{LAYOUT}-{uuid4().hex[:12]}.json"
    result = {"schema": "emulebb.strict-egress/1", "binarySha256": sha256_file(args.binary), "passed": False}
    try:
        with tempfile.TemporaryDirectory(prefix=LAYOUT + "-", dir=output_root / "tmp") as fixture_root:
            qualify(args, result, fixture_root)
        result["passed"] = True
    except Exception as error:
        result["error"] = str(error)
        raise
    finally:
        with report.open("x", encoding="utf-8") as output:
            json.dump(result, output, indent=2)
        print(report)


if __name__ == "__main__":
    main()
