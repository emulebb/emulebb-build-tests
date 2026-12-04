"""Qualify an OpenWrt x86/64 APK in the matching, isolated QEMU firmware guest."""

from __future__ import annotations

import argparse
import gzip
import hashlib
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
ADDRESS = "192.0.2.15"
REST, TCP, UDP = 4711, 4662, 4672
MEMORY_MIB = 512
PROFILE = "/mnt/smoke/profile"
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


def _qemu_command(accel: str, ports: tuple[int, int, int]) -> list[str]:
    forwards = ",".join(
        f"hostfwd={protocol}:{LOOPBACK}:{host}-{ADDRESS}:{guest}"
        for protocol, host, guest in zip(("tcp", "tcp", "udp"), ports, (REST, TCP, UDP), strict=True)
    )
    return [
        "qemu-system-x86_64", "-machine", "pc-i440fx-8.2", "-accel", accel,
        "-cpu", "qemu64", "-smp", "2", "-m", str(MEMORY_MIB), "-no-reboot",
        "-display", "none", "-monitor", "none", "-serial", "stdio",
        "-drive", "if=virtio,format=raw,file=firmware.img",
        "-drive", "if=virtio,format=raw,file=storage.img",
        "-device", "virtio-net-pci,netdev=lan",
        "-netdev", f"user,id=lan,restrict=on,net=192.0.2.0/24,host=192.0.2.2,{forwards}",
    ]


class Guest:
    """Bound serial console transactions and always reclaim the guest process."""

    def __init__(self, directory: Path, log: Path, accel: str, ports: tuple[int, int, int]):
        self.directory, self.log_path = directory, log
        self.command = _qemu_command(accel, ports)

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
                    raise RuntimeError("QEMU exited before completing a serial transaction")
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
        _, prompt = self._read(BOOT_PROMPT, 120)
        if prompt["activate"] is not None:
            self._write(b"\n")
            # WHY: procd can echo but discard input while login hands the TTY to ash.
            self._read(ROOT_PROMPT, 45)
        release = self.run(". /etc/openwrt_release; printf '%s %s %s\\n' "
                           '"$DISTRIB_RELEASE" "$DISTRIB_TARGET" "$(uname -m)"')
        if release != "25.12.6 x86/64 x86_64":
            raise RuntimeError(f"Unexpected guest release: {release!r}")
        # WHY: the console can become interactive before netifd configures br-lan.
        self.run("attempts=0; until [ \"$(ubus -t 1 call network.interface.lan status 2>/dev/null | "
                 "jsonfilter -e '@.up')\" = true ]; do attempts=$((attempts + 1)); "
                 "[ \"$attempts\" -lt 30 ] || break; sleep 1; done; "
                 f"[ \"$attempts\" -lt 30 ] && ip addr add {ADDRESS}/24 dev br-lan && "
                 "mkdir -p /mnt/smoke && mount -t ext4 -o rw /dev/vdb /mnt/smoke", 100)
        return {"release": release, "kernel": self.run("uname -r"),
                "apk": self.run("apk --version"), "storage": self.run("df -k /mnt/smoke")}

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


def _payload_files(payload: Path, staging: Path, version: str) -> dict:
    manifest = json.loads(payload.with_name(payload.name + ".manifest.json").read_text(encoding="utf-8"))
    if (manifest["asset"] != payload.name or manifest["version"] != version
            or manifest["sha256"] != _digest(payload) or manifest["libc"] != "musl"
            or manifest["target"] != "x86_64-unknown-linux-musl"
            or not re.fullmatch(r"[0-9a-f]{40}", manifest["source"]["emulebbRust"]["commit"])):
        raise ValueError("Source manifest does not bind this x86_64 musl payload")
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
    if "ELF64" not in elf or "Advanced Micro Devices X86-64" not in elf or re.search(r"\b(?:INTERP|NEEDED)\b", elf):
        raise ValueError("Source daemon must be a static x86-64 ELF")
    (staging / "source.sha256").write_text(
        "".join(f"{digest}  {name}\n" for name, digest in sorted(hashes.items())), encoding="ascii",
    )
    return {"source": manifest["source"], "payloadSha256": manifest["sha256"],
            "executableSha256": hashes["emulebb-rust"], "webuiFiles": len(hashes) - 1}


def _prepare_profile(staging: Path, api_key: str) -> None:
    for directory in ("profile", "incoming", "temp"):
        (staging / directory).mkdir()
    settings = staging / "profile/emulebb-rust-settings.toml"
    settings.write_text(f'[rest]\nbind_addr = "{ADDRESS}:{REST}"\napi_key = "{api_key}"\n', encoding="ascii")
    settings.chmod(0o600)


def _configure_daemon(guest: Guest) -> None:
    values = {
        "network.nickname": "OpenWrt smoke",
        "network.autoConnect": "false", "network.ed2kEnabled": "true", "network.kadEnabled": "true",
        "network.nat.enabled": "false", "network.p2p.bindIp": ADDRESS,
        "network.p2p.tcpPort": str(TCP), "network.p2p.udpPort": str(UDP),
        "storage.incomingDirectory": "/mnt/smoke/incoming", "storage.tempDirectory": "/mnt/smoke/temp",
    }
    for key, value in values.items():
        guest.run(f"{APP} settings set {key} {shlex.quote(value)}")


def _request(port: int, path: str, key: str = "", body: dict | None = None) -> bytes:
    request = urllib.request.Request(f"http://{LOOPBACK}:{port}{path}",
                                     data=json.dumps(body).encode() if body else None,
                                     headers={"X-API-Key": key, "Content-Type": "application/json"})
    with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(request, timeout=3) as response:
        return response.read(8 * 1024 * 1024)


def _require_service(port: int, api_key: str) -> dict:
    deadline = time.monotonic() + 60
    while True:
        try:
            status = json.loads(_request(port, "/api/v1/app", api_key))
            break
        except urllib.error.URLError:
            if time.monotonic() >= deadline:
                raise
            time.sleep(0.5)
    if status.get("meta", {}).get("apiVersion") != "v1" or not isinstance(status.get("data"), dict):
        raise RuntimeError("Unexpected REST application response")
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
    return {"authenticatedRest": True, "unauthenticatedRestRejected": True, "webuiAssets": webui}


def _lan_probe(tcp_port: int, udp_port: int) -> dict:
    with socket.create_connection((LOOPBACK, tcp_port), timeout=5) as peer, peer.makefile("rb") as wire:
        hello = ed2k_wire.peer_hello_payload(bytes.fromhex("aabbccddeeff00112233445566778899"), 0, 4663)
        peer.sendall(ed2k_wire.encode_frame(ed2k_wire.OP_HELLO, hello))
        header = wire.read(5)
        length = int.from_bytes(header[1:], "little")
        if not 1 <= length <= 65536:
            raise RuntimeError("Invalid guest eD2K response length")
        response = ed2k_wire.decode_frame_bytes(header + wire.read(length), peer_protocol=True)
        if response.opcode != ed2k_wire.OP_HELLOANSWER:
            raise RuntimeError("Guest did not answer the eD2K LAN peer hello")
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as peer:
        peer.settimeout(5)
        peer.connect((LOOPBACK, udp_port))
        peer.send(PING)
        if not peer.recv(512).startswith(PONG):
            raise RuntimeError("Guest did not return a Kad pong to the LAN peer")
    return {"tcpEd2kHelloAnswer": True, "udpKadPong": True}


def _smoke(args, receipt: dict) -> None:
    if platform.system() != "Linux" or platform.machine() != "x86_64":
        raise RuntimeError("OpenWrt smoke requires a Linux x86_64 host")
    for tool in ("qemu-system-x86_64", "mke2fs", "readelf"):
        if not shutil.which(tool):
            raise RuntimeError(f"Missing required OpenWrt host tool: {tool}")
    if args.accel == "kvm" and not os.access("/dev/kvm", os.R_OK | os.W_OK):
        raise RuntimeError("OpenWrt smoke selected KVM but /dev/kvm is unavailable or inaccessible")
    if args.firmware.name != FIRMWARE or _digest(args.firmware) != FIRMWARE_SHA256:
        raise ValueError("OpenWrt firmware name or SHA-256 differs from the pinned image")
    if _digest(args.sdk) != SDK_SHA256:
        raise ValueError("OpenWrt SDK SHA-256 differs from the firmware-matched pin")
    if not re.fullmatch(r"[0-9a-f]{40}", args.builder_sha) or not re.fullmatch(r"[0-9a-f]{40}", args.harness_sha):
        raise ValueError("Exact Builder and Harness revisions are required")
    receipt["qemu"] = subprocess.check_output(["qemu-system-x86_64", "--version"], text=True, timeout=15).splitlines()[0]
    receipt.update({"acceleration": args.accel, "guestMemoryMiB": MEMORY_MIB, "firmwareSha256": FIRMWARE_SHA256,
                    "sdkSha256": SDK_SHA256, "package": args.apk.name, "packageSha256": _digest(args.apk),
                    "packageBytes": args.apk.stat().st_size, "builderSha": args.builder_sha, "harnessSha": args.harness_sha})
    work = args.work_directory.resolve()
    work.mkdir(parents=True)
    if shutil.disk_usage(work).free < 2 * 1024**3:
        raise RuntimeError("OpenWrt smoke needs 2 GiB free for the disposable guest")
    staging = work / "storage-input"
    staging.mkdir()
    receipt.update(_payload_files(args.payload, staging, args.version))
    api_key = uuid.uuid4().hex
    _prepare_profile(staging, api_key)
    shutil.copyfile(args.apk, staging / "candidate.apk")
    with gzip.open(args.firmware, "rb") as source, (work / "firmware.img").open("wb") as target:
        shutil.copyfileobj(source, target)
    subprocess.run(["mke2fs", "-q", "-F", "-t", "ext4", "-d", str(staging), "storage.img", "512M"],
                   cwd=work, check=True, timeout=30)
    ports = _host_ports()
    for boot in (1, 2):
        with Guest(work, args.receipt.with_name(f"openwrt-console-{boot}.log"), args.accel, ports) as guest:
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
                if guest.run(f"{APP} settings get network.nickname") != "OpenWrt smoke":
                    raise RuntimeError("The saved profile setting did not survive the guest restart")
            guest.run(f"{APP} >/tmp/emulebb-smoke.log 2>&1 & daemon=$!")
            stage = _require_service(ports[0], api_key)
            stage.update(_lan_probe(ports[1], ports[2]))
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
            receipt[f"boot{boot}"] = stage


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ("firmware", "sdk", "apk", "payload", "work-directory", "receipt"):
        parser.add_argument("--" + arg, type=Path, required=True)
    for arg in ("version", "builder-sha", "harness-sha"):
        parser.add_argument("--" + arg, required=True)
    parser.add_argument("--accel", choices=("kvm", "tcg"), default="kvm")
    args = parser.parse_args()
    receipt = {"schemaVersion": 1, "version": args.version, "firmwareImage": FIRMWARE, "verdict": "failed"}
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
