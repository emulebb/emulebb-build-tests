"""Qualify an OpenWrt x86/64 or armsr/armv8 APK in the matching, isolated QEMU firmware guest."""

from __future__ import annotations

import argparse
from collections.abc import Callable
from dataclasses import dataclass
import gzip
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import platform
import re
import selectors
import shlex
import shutil
import socket
import subprocess
import tarfile
import time
import urllib.error
import urllib.request
import uuid

from . import ed2k_wire
from .native_kad_admission import PING, PONG


FIRMWARE = "openwrt-25.12.6-x86-64-generic-ext4-combined.img.gz"
FIRMWARE_SHA256 = "f8538784d0288b4133a99ac2a68443e4922ffde6343e80df56a5882364b9d499"
SDK_SHA256 = "1864152619092e781fa36a401960c8e9ae42d6a364c44ee5f0b197ca5f3c0fcc"
@dataclass(frozen=True)
class Target:
    """Firmware, SDK and ELF identity for one OpenWrt guest."""
    cpu: str
    release: str
    firmware: str
    firmware_sha256: str
    sdk_sha256: str
    elf_machine: str
    boot_tcg_seconds: int


TARGETS = {
    "x86_64": Target("x86_64", "25.12.6 x86/64 x86_64", FIRMWARE, FIRMWARE_SHA256, SDK_SHA256,
                     "Advanced Micro Devices X86-64", 120),
    "aarch64": Target(
        "aarch64", "25.12.6 armsr/armv8 aarch64", "openwrt-25.12.6-armsr-armv8-generic-ext4-combined-efi.img.gz",
        "77a3802b583a6964ccb868c80f83a6ea0eb5847d3835350b5f0bcbf6f141d1d3",
        "cbf3343bc3d6dc6180fc84077b966c13596a79904adaadbfe68409d563b0b596", "AArch64", 300,
    ),
}
DEFAULT_TARGET = TARGETS["x86_64"]
ADDRESS = "192.0.2.15"
REST, TCP, UDP = 4711, 4662, 4672
MEMORY_MIB = 512
PROFILE = "/mnt/smoke/profile"
FIXTURE_NICKNAME = "OpenWrt smoke"
APP = f"emulebb-rust --profile {PROFILE}"
LOOPBACK = "127.0.0.1"
ROOT_PROMPT = rb"(?m:^root@[^:\r\n]+:[^\r\n]*# )"
BOOT_PROMPT = rb"(?P<activate>Please press Enter to activate this console\.)|" + ROOT_PROMPT


def _digest(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def _host_ports() -> tuple[int, int, int]:
    with (socket.socket() as rest, socket.socket() as ed2k,
          socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as kad):
        for listener in (rest, ed2k, kad):
            listener.bind((LOOPBACK, 0))
        return rest.getsockname()[1], ed2k.getsockname()[1], kad.getsockname()[1]


def _require_isolated_host_network() -> None:
    """Require an unprivileged network namespace with only loopback routes."""
    if [name for _, name in socket.if_nameindex()] != ["lo"]:
        raise RuntimeError("OpenWrt smoke requires a host network namespace with only loopback")
    status = dict(line.split(":", 1) for line in Path("/proc/self/status").read_text().splitlines() if ":" in line)
    caps = ("CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb")
    if (os.geteuid() == 0 or status.get("NoNewPrivs", "").strip() != "1"
            or any(int(status.get(name, "1"), 16) for name in caps)):
        raise RuntimeError("OpenWrt smoke requires an unprivileged host process with no_new_privs")
    for family, allowed in (("-4", "127.0.0.0/8"), ("-6", "::1/128")):
        routes = json.loads(subprocess.check_output(
            ["ip", "-j", family, "route", "show", "table", "all"], text=True, timeout=10,
        ))
        for route in routes:
            destination = route.get("dst", "default")
            if (route.get("dev") != "lo" or "gateway" in route or "via" in route or "nexthops" in route
                    or destination == "default" or not ipaddress.ip_network(destination).subnet_of(ipaddress.ip_network(allowed))):
                raise RuntimeError("OpenWrt smoke host network namespace has a non-loopback route")


def _qemu_command(accel: str, ports: tuple[int, int, int], target: Target = DEFAULT_TARGET,
                  uefi: Path | None = None) -> list[str]:
    forwards = ",".join(
        f"hostfwd={protocol}:{LOOPBACK}:{host}-{ADDRESS}:{guest}"
        for protocol, host, guest in zip(("tcp", "tcp", "udp"), ports, (REST, TCP, UDP), strict=True)
    )
    if target.cpu == "aarch64":
        if uefi is None:
            raise ValueError("OpenWrt ARM64 requires an AArch64 UEFI ROM")
        # Disk boot needs no iPXE option ROM. Ubuntu ARM QEMU only recommends it.
        nic = "virtio-net-pci,netdev=lan,romfile="
        machine = ["-machine", "virt", "-cpu", "host" if accel == "kvm" else "cortex-a57", "-bios", str(uefi)]
        drives = [
            "-drive", "if=none,id=firmware,format=raw,file=firmware.img",
            "-device", "virtio-blk-pci,drive=firmware,bootindex=0",
            "-drive", "if=none,id=storage,format=raw,file=storage.img",
            "-device", "virtio-blk-pci,drive=storage",
        ]
    else:
        nic = "virtio-net-pci,netdev=lan"
        machine = ["-machine", "pc-i440fx-8.2", "-cpu", "qemu64"]
        drives = ["-drive", "if=virtio,format=raw,file=firmware.img",
                  "-drive", "if=virtio,format=raw,file=storage.img"]
    return [
        f"qemu-system-{target.cpu}", *machine, "-accel", accel,
        "-smp", "2", "-m", str(MEMORY_MIB), "-no-reboot",
        "-display", "none", "-vga", "none", "-monitor", "none", "-serial", "stdio", *drives,
        "-device", nic,
        "-netdev", f"user,id=lan,restrict=off,ipv6=off,net=192.0.2.0/24,host=192.0.2.2,{forwards}",
    ]


class Guest:
    """Bound serial console transactions and always reclaim the guest process."""

    def __init__(self, directory: Path, log: Path, accel: str, ports: tuple[int, int, int],
                 target: Target = DEFAULT_TARGET, uefi: Path | None = None):
        self.directory, self.log_path = directory, log
        self.target = target
        self.boot_timeout = target.boot_tcg_seconds if accel == "tcg" else 120
        self.command = _qemu_command(accel, ports, target, uefi)

    def __enter__(self):
        self.log = self.log_path.open("wb")
        try:
            self.process = subprocess.Popen(
                self.command, cwd=self.directory, stdin=subprocess.PIPE,
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            )
        except BaseException:
            self.log.close()
            raise
        return self

    def __exit__(self, *_):
        if self.process.poll() is None:
            self.process.terminate()
            try:
                self.process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait(timeout=10)
        self.process.stdin.close()
        self.process.stdout.close()
        self.log.close()

    def _write(self, data: bytes) -> None:
        self.process.stdin.write(data)
        self.process.stdin.flush()

    def _read(self, marker: bytes, timeout: float) -> tuple[bytes, re.Match[bytes]]:
        data = bytearray()
        deadline = time.monotonic() + timeout
        with selectors.DefaultSelector() as selector:
            selector.register(self.process.stdout, selectors.EVENT_READ)
            while (remaining := deadline - time.monotonic()) > 0 and selector.select(remaining):
                chunk = os.read(self.process.stdout.fileno(), 65536)
                if not chunk:
                    message = "QEMU exited before completing a serial transaction"
                    if marker == BOOT_PROMPT:
                        try:
                            message += f" (exit status {self.process.wait(timeout=1)})"
                        except subprocess.TimeoutExpired:
                            pass
                        # Retain only an engine diagnostic, never guest console output or host paths.
                        lines = data[-8192:].decode("utf-8", errors="replace").splitlines()
                        prefixes = (f"{self.command[0]}:", "qemu:")
                        for line in reversed(lines):
                            if line.startswith(prefixes):
                                line = re.sub(r'''https?://[^\s"'(),]+|/[^\s"'(),]+''', "[location]", line)
                                message += ": " + "".join(char for char in line if char.isprintable())[:512]
                                break
                    raise RuntimeError(message)
                self.log.write(chunk)
                self.log.flush()
                data.extend(chunk)
                match = re.search(marker, bytes(data))
                if match:
                    return bytes(data), match
                if len(data) > 2 * 1024 * 1024:
                    raise RuntimeError("Guest serial transaction exceeded 2 MiB")
        raise TimeoutError(f"Guest serial transaction timed out after {timeout:g}s")

    def boot(self) -> dict:
        _, prompt = self._read(BOOT_PROMPT, self.boot_timeout)
        if prompt["activate"] is not None:
            self._write(b"\n")
            # WHY: procd can echo but discard input while login hands the TTY to ash.
            self._read(ROOT_PROMPT, 45)
        release = self.run(". /etc/openwrt_release; printf '%s %s %s\\n' "
                           '"$DISTRIB_RELEASE" "$DISTRIB_TARGET" "$(uname -m)"')
        if release != self.target.release:
            raise RuntimeError(f"Unexpected guest release: {release!r}")
        # WHY: the console can become interactive before netifd configures br-lan.
        self.run("attempts=0; until [ \"$(ubus -t 1 call network.interface.lan status 2>/dev/null | "
                 "jsonfilter -e '@.up')\" = true ]; do attempts=$((attempts + 1)); "
                 "[ \"$attempts\" -lt 30 ] || break; sleep 1; done; "
                 f"[ \"$attempts\" -lt 30 ] && ip addr add {ADDRESS}/24 dev br-lan && "
                 "mkdir -p /mnt/smoke && mount -t ext4 -o rw /dev/vdb /mnt/smoke", 100)
        report = {"release": release}
        if self.target.cpu == "aarch64":
            # APK prints its compiled CPU default. Its database gets the
            # vendor package architecture from /etc/apk/arch.
            # Compare each exact value inside the guest so asynchronous
            # kernel messages on the serial console cannot affect it.
            self.run('apk_cpu=$(apk --print-arch) && test "$apk_cpu" = aarch64')
            self.run('package_arch=$(cat /etc/apk/arch) && test "$package_arch" = aarch64_generic')
            report.update(apkDefaultArchitecture="aarch64", apkPackageArchitecture="aarch64_generic")
        report.update(kernel=self.run("uname -r"), apk=self.run("apk --version"),
                      storage=self.run("df -k /mnt/smoke"))
        return report

    def run(self, command: str, timeout: float = 30) -> str:
        # WHY: actual delimiters distinguish results from the serial TTY's echoed command.
        marker = uuid.uuid4().hex
        self._write((f"printf '\\036%s\\037\\n' {marker}; "
                     f"{{ {command}; }}; printf '\\036%s:%s\\037\\n' {marker} \"$?\"\n").encode())
        data, result = self._read(rb"\x1e" + marker.encode() + rb":([0-9]+)\x1f", timeout)
        if result[1] != b"0":
            raise RuntimeError(f"Guest command failed with exit {result[1].decode()}: {command}")
        output = data[:result.start()].split(b"\x1e" + marker.encode() + b"\x1f", 1)[1]
        return output.decode(errors="replace").strip().replace("\r\n", "\n")

    def shutdown(self) -> None:
        self.run("sync && umount /mnt/smoke")
        self._write(b"poweroff\n")
        if self.process.wait(timeout=45):
            raise RuntimeError("QEMU failed during guest poweroff")


def _payload_files(payload: Path, staging: Path, version: str, target: Target = DEFAULT_TARGET) -> dict:
    manifest = json.loads(payload.with_name(payload.name + ".manifest.json").read_text(encoding="utf-8"))
    if (manifest["asset"] != payload.name or manifest["version"] != version
            or manifest["sha256"] != _digest(payload) or manifest["libc"] != "musl"
            or manifest["target"] != f"{target.cpu}-unknown-linux-musl"
            or not re.fullmatch(r"[0-9a-f]{40}", manifest["source"]["emulebbRust"]["commit"])):
        raise ValueError(f"Source manifest does not bind this {target.cpu} musl payload")
    hashes = {}
    with tarfile.open(payload, "r:zst") as archive:
        for entry in archive:
            name = entry.name.removeprefix("./").removeprefix("emulebb-rust/")
            if not entry.isfile() or (name != "emulebb-rust" and not name.startswith("webui/")):
                continue
            if not re.fullmatch(r"[A-Za-z0-9_.@/-]+", name) or ".." in name.split("/") or name in hashes:
                raise ValueError(f"Unexpected or duplicate payload file: {entry.name}")
            with archive.extractfile(entry) as stream:
                if name == "emulebb-rust":
                    with (staging.parent / "source-daemon").open("wb") as binary:
                        shutil.copyfileobj(stream, binary)
                    hashes[name] = _digest(staging.parent / "source-daemon")
                else:
                    hashes[name] = hashlib.file_digest(stream, "sha256").hexdigest()
    if "emulebb-rust" not in hashes or "webui/index.html" not in hashes:
        raise ValueError("Payload must contain the executable and complete WebUI")
    elf = subprocess.check_output(
        ["readelf", "-hlWd", staging.parent / "source-daemon"], text=True, timeout=15,
        env={**os.environ, "LC_ALL": "C"},
    )
    _require_static_elf(elf, target)
    (staging / "source.sha256").write_text(
        "".join(f"{digest}  {name}\n" for name, digest in sorted(hashes.items())), encoding="ascii",
    )
    return {"source": manifest["source"], "payloadSha256": manifest["sha256"],
            "executableSha256": hashes["emulebb-rust"], "webuiFiles": len(hashes) - 1}


def _require_static_elf(elf: str, target: Target) -> None:
    """Verify the exact native ELF class, endianness, machine and dependency closure."""
    if (not re.search(r"(?m)^\s*Class:\s+ELF64\s*$", elf)
            or not re.search(r"(?m)^\s*Data:\s+2's complement, little endian\s*$", elf)
            or not re.search(rf"(?m)^\s*Machine:\s+{re.escape(target.elf_machine)}\s*$", elf)
            or re.search(r"\b(?:INTERP|NEEDED)\b", elf)):
        raise ValueError(f"Source daemon must be a static little-endian ELF64 for {target.cpu}")


def _prepare_profile(staging: Path, api_key: str) -> None:
    for directory in ("profile", "incoming", "temp"):
        (staging / directory).mkdir()
    settings = staging / "profile/emulebb-rust-settings.toml"
    settings.write_text(f'[rest]\nbind_addr = "{ADDRESS}:{REST}"\napi_key = "{api_key}"\n', encoding="ascii")
    settings.chmod(0o600)


def _configure_daemon(guest: Guest) -> None:
    values = {
        "network.nickname": FIXTURE_NICKNAME,
        "network.autoConnect": "false", "network.ed2kEnabled": "true", "network.kadEnabled": "true",
        "network.nat.enabled": "false", "network.p2p.bindIp": ADDRESS,
        "network.p2p.tcpPort": str(TCP), "network.p2p.udpPort": str(UDP),
        "storage.incomingDirectory": "/mnt/smoke/incoming", "storage.tempDirectory": "/mnt/smoke/temp",
    }
    for key, value in values.items():
        guest.run(f"{APP} settings set {key} {shlex.quote(value)}")


def _require_saved_nickname(guest: Guest) -> None:
    # Kernel messages can arrive in the serial transaction independently of
    # the getter. Compare its actual stdout inside the guest.
    guest.run(f'saved_nickname=$({APP} settings get network.nickname) && '
              f'test "$saved_nickname" = {shlex.quote(FIXTURE_NICKNAME)}')


def _request_status(port: int, path: str, key: str, body: dict | None, *, timeout: int = 3) -> tuple[int, bytes]:
    request = urllib.request.Request(f"http://{LOOPBACK}:{port}{path}",
                                     data=json.dumps(body).encode() if body is not None else None,
                                     headers={"X-API-Key": key, "Content-Type": "application/json"})
    with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(request, timeout=timeout) as response:
        return response.status, response.read(8 * 1024 * 1024)


def _request(port: int, path: str, key: str = "", body: dict | None = None) -> bytes:
    return _request_status(port, path, key, body)[1]


def _require_service(port: int, api_key: str, *, expected_identity: dict[str, str] | None = None) -> dict:
    deadline = time.monotonic() + 60
    while True:
        try:
            status = json.loads(_request(port, "/api/v1/app", api_key))
            break
        # WHY: SLIRP can reset the forwarded socket while the guest listener is starting.
        except (urllib.error.URLError, ConnectionResetError):
            if time.monotonic() >= deadline:
                raise
            time.sleep(0.5)
    if status.get("meta", {}).get("apiVersion") != "v1" or not isinstance(status.get("data"), dict):
        raise RuntimeError("Unexpected REST application response")
    runtime = {}
    if expected_identity is not None:
        app = status["data"]
        runtime = {
            "appVersion": app.get("version"), "appChannel": app.get("channel"),
            "appSourceRevision": app.get("sourceRevision"), "appBuild": app.get("build"),
            "appPlatform": app.get("platform"),
        }
        lifecycle = app.get("lifecycle")
        if (app.get("name") != "eMuleBB" or not isinstance(lifecycle, dict) or lifecycle.get("state") != "running"
                or runtime != expected_identity):
            raise RuntimeError("OpenWrt guest runtime does not match the selected release identity")
    try:
        _request(port, "/api/v1/app")
    except urllib.error.HTTPError as error:
        if error.code not in (401, 403):
            raise
    else:
        raise RuntimeError("Unauthenticated REST unexpectedly succeeded")
    index = _request(port, "/", api_key).decode()
    assets = re.findall(r'(?:src|href)="(?:\./|/)?(assets/[^"?#]+)"', index)
    if "eMuleBB WebUI" not in index or not assets:
        raise RuntimeError("Packaged WebUI entrypoint or assets are missing")
    webui = {asset: hashlib.sha256(_request(port, "/" + asset, api_key)).hexdigest() for asset in assets}
    return {"authenticatedRest": True, "unauthenticatedRestRejected": True, "webuiAssets": webui, **runtime}


def _startup_diagnostics(guest: Guest) -> dict:
    """Collect bounded guest state without exposing logs, profile bytes or keys."""
    port = f"{REST:04X}"
    flags = guest.run(
        "if kill -0 \"$daemon\" 2>/dev/null; then echo running; "
        "else wait \"$daemon\"; printf 'exit=%s\\n' \"$?\"; fi; "
        f"if ip -4 addr show br-lan | grep -Fq '{ADDRESS}/24'; then echo lan; fi; "
        f"if awk '$2 ~ /:{port}$/ && $4 == \"0A\" {{found=1}} END {{exit !found}}' /proc/net/tcp; "
        "then echo listener; fi; "
        "if test -s /tmp/emulebb-smoke.log; then echo log; fi",
        15,
    ).splitlines()
    exit_code = next((int(line[5:]) for line in flags if re.fullmatch(r"exit=[0-9]{1,3}", line)), None)
    return {"daemonRunning": "running" in flags, "daemonExitCode": exit_code, "lanAddressPresent": "lan" in flags,
            "restIpv4SocketListening": "listener" in flags, "daemonLogPresent": "log" in flags}


def _start_isolated_lan_peer(
        request: Callable[[str, dict], tuple[int, bytes | str]], fixture_server_id: str | None = None,
        *, evidence: dict | None = None,
) -> str:
    def post(operation: str, path: str, body: dict) -> tuple[int, bytes | str]:
        try:
            status, response = request(path, body)
        except urllib.error.HTTPError as error:
            with error:
                status, response = error.code, error.read(4096)
        if evidence is not None:
            evidence.update(operation=operation, httpStatus=status)
            if status >= 400:
                try:
                    code = json.loads(response)["error"]["code"]
                except (ValueError, TypeError, KeyError):
                    code = None
                evidence["errorCode"] = code if code in (
                    "SERVICE_BUSY", "EMULE_UNAVAILABLE", "EMULE_ERROR", "PERSISTENCE_BUSY",
                    "PERSISTENCE_CLOSING", "PERSISTENCE_UNAVAILABLE", "PERSISTENCE_COMMITTED",
                    "INVALID_STATE", "INVALID_ARGUMENT", "NOT_FOUND",
                ) else "unrecognized"
        return status, response

    # The retained daemon needs a configured eD2K server before it opens either
    # P2P listener. Its public discovery sources are unreachable in these fixtures.
    # A fixture-local endpoint satisfies admission without claiming a server login.
    if fixture_server_id is None:
        status, body = post("create-server", "/api/v1/servers", {"address": "127.0.0.1", "port": 4761})
        if status != 201:
            raise RuntimeError(f"Could not create the isolated eD2K endpoint (HTTP {status})")
        try:
            fixture_server_id = json.loads(body)["data"]["id"]
        except (ValueError, KeyError, TypeError):
            raise RuntimeError("Isolated eD2K endpoint creation returned no server ID") from None
    if not isinstance(fixture_server_id, str) or not re.fullmatch(r"[1-9][0-9]{0,18}", fixture_server_id):
        raise RuntimeError("Isolated eD2K endpoint returned an invalid server ID")
    for path, name in (
        ("/api/v1/kad/operations/start", "start-kad"),
        (f"/api/v1/servers/{fixture_server_id}/operations/connect", "connect-ed2k"),
    ):
        status, _ = post(name, path, {})
        if status != 200:
            raise RuntimeError(f"Could not perform {name} (HTTP {status})")
    return fixture_server_id


def _read_lan_peer_frame(wire) -> ed2k_wire.Ed2kFrame:
    header = wire.read(5)
    length = int.from_bytes(header[1:], "little")
    if len(header) != 5 or not 1 <= length <= 65536:
        raise RuntimeError("Invalid guest eD2K response length")
    return ed2k_wire.decode_frame_bytes(header + wire.read(length), peer_protocol=True)


def _lan_probe(tcp_port: int, udp_port: int) -> dict:
    with socket.create_connection((LOOPBACK, tcp_port), timeout=5) as peer, peer.makefile("rb") as wire:
        hello = ed2k_wire.peer_hello_payload(bytes.fromhex("aabbccddeeff00112233445566778899"), 0, 4663)
        peer.sendall(ed2k_wire.encode_frame(ed2k_wire.OP_HELLO, hello))
        response = _read_lan_peer_frame(wire)
        # A classic HELLO without eMule tags elicits EMULEINFO before HELLOANSWER.
        if (response.marker, response.opcode) == (ed2k_wire.PROTO_EMULE, ed2k_wire.OP_EMULEINFO):
            response = _read_lan_peer_frame(wire)
        if (response.marker, response.opcode) != (ed2k_wire.PROTO_EDONKEY, ed2k_wire.OP_HELLOANSWER):
            raise RuntimeError(f"Guest did not answer the eD2K LAN peer hello (marker=0x{response.marker:02x}, "
                               f"opcode=0x{response.opcode:02x})")
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as peer:
        peer.settimeout(5)
        peer.connect((LOOPBACK, udp_port))
        peer.send(PING)
        if not peer.recv(512).startswith(PONG):
            raise RuntimeError("Guest did not return a Kad pong to the LAN peer")
    return {"tcpEd2kHelloAnswer": True, "udpKadPong": True}


def _require_lan_peer(tcp_port: int, udp_port: int) -> dict:
    # The daemon can report REST readiness before it opens both P2P listeners.
    deadline = time.monotonic() + 30
    while True:
        try:
            return _lan_probe(tcp_port, udp_port)
        except (ConnectionError, TimeoutError) as error:
            if time.monotonic() >= deadline:
                raise RuntimeError("OpenWrt eD2K and Kad did not become ready on the forwarded ports") from error
            time.sleep(0.5)


def _smoke(args, receipt: dict) -> None:
    target = TARGETS[args.target]
    expected_identity = None
    if args.expected_channel is not None:
        expected_identity = {
            "appVersion": args.version, "appChannel": args.expected_channel, "appSourceRevision": args.expected_source_sha,
            "appBuild": "release", "appPlatform": {"x86_64": "x64", "aarch64": "arm64"}[target.cpu],
        }
    if platform.system() != "Linux" or platform.machine() != target.cpu:
        raise RuntimeError(f"OpenWrt smoke requires a native Linux {target.cpu} host")
    # Restricted SLIRP drops the guest's forwarded UDP reply. The isolated host namespace
    # denies egress for QEMU itself while preserving real TCP and UDP host forwards.
    _require_isolated_host_network()
    receipt["hostNetworkIsolation"] = "loopback-only-network-namespace-no-new-privs"
    qemu = f"qemu-system-{target.cpu}"
    uefi = args.uefi.resolve(strict=True) if args.uefi else None
    if target.cpu == "aarch64":
        if uefi is None or not uefi.is_file():
            raise ValueError("OpenWrt ARM64 requires the host package's AArch64 UEFI ROM")
        receipt["uefiSha256"] = _digest(uefi)
    elif uefi is not None:
        raise ValueError("The x86/64 OpenWrt image does not use a UEFI ROM")
    for tool in (qemu, "mke2fs", "readelf"):
        if not shutil.which(tool):
            raise RuntimeError(f"Missing required OpenWrt host tool: {tool}")
    if args.accel == "kvm" and not os.access("/dev/kvm", os.R_OK | os.W_OK):
        raise RuntimeError("OpenWrt smoke selected KVM but /dev/kvm is unavailable or inaccessible")
    if args.firmware.name != target.firmware or _digest(args.firmware) != target.firmware_sha256:
        raise ValueError("OpenWrt firmware name or SHA-256 differs from the pinned image")
    if _digest(args.sdk) != target.sdk_sha256:
        raise ValueError("OpenWrt SDK SHA-256 differs from the firmware-matched pin")
    if not re.fullmatch(r"[0-9a-f]{40}", args.builder_sha) or not re.fullmatch(r"[0-9a-f]{40}", args.harness_sha):
        raise ValueError("Exact Builder and Harness revisions are required")
    receipt["qemu"] = subprocess.check_output([qemu, "--version"], text=True, timeout=15).splitlines()[0]
    receipt.update({"acceleration": args.accel, "hostArchitecture": platform.machine(), "guestArchitecture": target.cpu,
                    "bootTimeoutSeconds": target.boot_tcg_seconds if args.accel == "tcg" else 120,
                    "guestMemoryMiB": MEMORY_MIB, "firmwareSha256": target.firmware_sha256,
                    "sdkSha256": target.sdk_sha256, "package": args.apk.name, "packageSha256": _digest(args.apk),
                    "packageBytes": args.apk.stat().st_size, "builderSha": args.builder_sha, "harnessSha": args.harness_sha})
    work = args.work_directory.resolve()
    work.mkdir(parents=True)
    if shutil.disk_usage(work).free < 2 * 1024**3:
        raise RuntimeError("OpenWrt smoke needs 2 GiB free for the disposable guest")
    staging = work / "storage-input"
    staging.mkdir()
    receipt.update(_payload_files(args.payload, staging, args.version, target))
    api_key = uuid.uuid4().hex
    _prepare_profile(staging, api_key)
    shutil.copyfile(args.apk, staging / "candidate.apk")
    with gzip.open(args.firmware, "rb") as source, (work / "firmware.img").open("wb") as firmware_image:
        shutil.copyfileobj(source, firmware_image)
    subprocess.run(["mke2fs", "-q", "-F", "-t", "ext4", "-d", str(staging), "storage.img", "512M"],
                   cwd=work, check=True, timeout=30)
    ports = _host_ports()
    fixture_server_id = None
    for boot in (1, 2):
        with Guest(work, args.receipt.with_name(f"openwrt-console-{boot}.log"), args.accel, ports, target, uefi) as guest:
            receipt["firmware"] = guest.boot()
            if boot == 1:
                # The candidate is locally built and unsigned. Keep trust changes confined to this install.
                receipt["apkInstall"] = guest.run("apk --no-network --allow-untrusted add /mnt/smoke/candidate.apk", 90)
                receipt["packageDependencies"] = guest.run("apk info --depends emulebb-rust")
                guest.run(f"test \"$(sha256sum /mnt/smoke/candidate.apk | cut -d ' ' -f 1)\" = {receipt['packageSha256']} && "
                          "cd /usr/lib/emulebb-rust && sha256sum -c /mnt/smoke/source.sha256 && "
                          "test -s /etc/ssl/certs/ca-certificates.crt", 60)
                if guest.run("emulebb-rust --version").split()[:2] != ["emulebb-rust", args.version]:
                    raise RuntimeError("APK executable version differs from the payload release")
                _configure_daemon(guest)
                guest.run("echo retained > /mnt/smoke/incoming/proof && echo retained > /mnt/smoke/temp/proof")
            else:
                guest.run(f"test -s {PROFILE}/emulebb-rust-metadata.db && "
                          "test \"$(cat /mnt/smoke/incoming/proof)\" = retained && "
                          "test \"$(cat /mnt/smoke/temp/proof)\" = retained")
                _require_saved_nickname(guest)
                receipt["profileNicknameRetained"] = True
            guest.run(f"{APP} >/tmp/emulebb-smoke.log 2>&1 & daemon=$!")
            stage = {"startup": "awaiting-rest"}
            receipt[f"boot{boot}"] = stage
            try:
                stage.update(_require_service(ports[0], api_key, expected_identity=expected_identity))
            except (OSError, RuntimeError, ValueError) as error:
                stage.update({"startup": "failed", "startupErrorType": type(error).__name__})
                try:
                    stage["startupDiagnostics"] = _startup_diagnostics(guest)
                except (OSError, RuntimeError, subprocess.SubprocessError):
                    stage["startupDiagnostics"] = {"available": False}
                raise
            stage["startup"] = "rest-ready"
            stage["fixtureRest"] = {}
            fixture_server_id = _start_isolated_lan_peer(
                lambda path, body: _request_status(ports[0], path, api_key, body, timeout=15), fixture_server_id,
                evidence=stage["fixtureRest"],
            )
            stage["fixtureServerId"] = fixture_server_id
            stage.update(_require_lan_peer(ports[1], ports[2]))
            stage["processMemoryKiB"] = guest.run("grep -E '^Vm(RSS|HWM):' /proc/$daemon/status")
            _request(ports[0], "/api/v1/app/shutdown", api_key, {"confirmShutdown": True})
            guest.run("wait \"$daemon\"", 35)
            if boot == 2:
                guest.run(f"apk --no-network del emulebb-rust && test ! -e /usr/bin/emulebb-rust && "
                          f"test -s {PROFILE}/emulebb-rust-metadata.db && test -s /mnt/smoke/incoming/proof && "
                          "test -s /mnt/smoke/temp/proof")
                receipt["removalRetainedProfileAndData"] = True
            guest.shutdown()
            stage["gracefulShutdown"] = True


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ("firmware", "sdk", "apk", "payload", "work-directory", "receipt"):
        parser.add_argument("--" + arg, type=Path, required=True)
    for arg in ("version", "builder-sha", "harness-sha"):
        parser.add_argument("--" + arg, required=True)
    parser.add_argument("--expected-channel", choices=("stable", "nightly"),
                        help="Expected release channel in the running daemon on both boots.")
    parser.add_argument("--expected-source-sha", help="Exact source revision in the running daemon on both boots.")
    parser.add_argument("--accel", choices=("kvm", "tcg"), default="kvm")
    parser.add_argument("--target", choices=TARGETS, default=DEFAULT_TARGET.cpu)
    parser.add_argument("--uefi", type=Path, help="AArch64 UEFI ROM from the recorded host package")
    args = parser.parse_args()
    if (args.expected_channel is not None or args.expected_source_sha is not None) and (
        args.expected_channel is None or not re.fullmatch(r"[0-9a-f]{40}", args.expected_source_sha or "")
    ):
        parser.error("OpenWrt release identity requires --expected-channel and a full lowercase --expected-source-sha")
    receipt = {"schemaVersion": 1, "version": args.version,
               "firmwareImage": TARGETS[args.target].firmware, "verdict": "failed"}
    try:
        _smoke(args, receipt)
        receipt["verdict"] = "guest-basic-smoke"
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError, tarfile.TarError) as error:
        receipt["error"] = str(error)
        raise
    finally:
        args.receipt.write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
