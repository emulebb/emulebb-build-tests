"""Return to the first IGD endpoint using one native Linux aMule profile."""

from __future__ import annotations

import hashlib
import secrets
import socket
import sys
import time
from contextlib import ExitStack
from pathlib import Path
from types import SimpleNamespace

from . import amule_client, ed2k_wire as wire, native_kad_nat as nat, native_server_login, port_restart_igd as igd
from .live_profiles import deterministic_user_hash, write_preferences_dat
from .script_modules import load_script_module
from .scripted_actions import _md4_digest

ADDRESS = "192.0.2.92"
_SERVER = (nat.RELAY, 4761)
_BOOTS = ("cold", "clean", "abrupt")


def _require_guest(profiles: Path) -> None:
    """Only launch on the isolated bridge with the private profile mount still present."""
    info = profiles.stat()
    if (sys.platform != "linux" or info.st_uid != 0 or info.st_mode & 0o777 != 0o700
            or info.st_dev == profiles.parent.stat().st_dev):
        raise RuntimeError("The native reader requires the private Linux guest profile mount")
    nat._check_routes(None)


def _login(server, sockets: ExitStack, identity: bytes) -> dict:
    """aMule schedules downloads while connected. Send exactly one ID and no sources."""
    server.settimeout(30)
    stream, peer = server.accept()
    sockets.enter_context(stream)
    server.close()
    if peer[0] != ADDRESS:
        raise ValueError("Unexpected native reader address")
    login, reply = native_server_login.send_assignment(
        stream, time.monotonic() + 10, expected_user_hash=identity, flags=0,
    )
    frame = wire.decode_frame_bytes(reply)
    if (login["tcp_port"] != nat.READER.tcp or frame.opcode != wire.OP_IDCHANGE
            or frame.payload != socket.inet_aton(ADDRESS) + bytes(4)):
        raise ValueError("Expected only the native reader's HighID assignment")
    return {"readerHash": login["user_hash"].lower(), "readerTcp": login["tcp_port"],
            "serverEndpoint": list(_SERVER), "assignmentFrameHex": reply.hex(), "sourceReplies": 0}


class CachedReader:
    """Stage three different blocks and seal each returning reader's sole link before the next boot."""

    def __init__(self, native, profiles: Path, share: Path):
        if (native.identity.key != "amule" or not native.available or not native.build_receipt
                or not native.executable or not native.control_executable):
            raise ValueError("The verified aMule pair is required")
        self.native = native
        self.dtt = load_script_module("port_restart_transfer", "deterministic-two-client-transfer.py")
        self.root = profiles / "cached-reader"
        self.root.mkdir()
        self.profile = self.dtt.prepare_amule_profile(self.root, "amule")
        self.config = self.profile["config_dir"]
        self.queue = self.config / "ED2KLinks"
        self.identity = deterministic_user_hash("port-restart-reader")
        write_preferences_dat(self.config / "preferences.dat", user_hash=self.identity)
        self.args = SimpleNamespace(api_key=secrets.token_hex(24))
        self.endpoint: tuple[str, int] | None = None
        self.index = 0
        self.blocks = {}
        for boot in _BOOTS:
            path = share / f"return-{boot}.bin"
            data = hashlib.shake_256(path.name.encode("ascii")).digest(4096)
            with path.open("xb") as output:
                output.write(data)
            self.blocks[boot] = (path.name, data, _md4_digest(data).hex())

    def _enqueue(self) -> None:
        name, data, digest = self.blocks[_BOOTS[self.index]]
        host, port = self.endpoint
        base = amule_client.file_link(name, len(data), digest)
        self.link = f"{base}|sources,{host}:{port}|/\n".encode("ascii")
        with self.queue.open("xb") as output:
            output.write(self.link)
        self.staged = self._queue_stamp()

    def _queue_stamp(self) -> tuple[int, ...]:
        info = self.queue.lstat()
        return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns

    def _download(self, destination: Path, data: bytes) -> dict:
        _require_guest(self.root.parent)
        ports = dict(client2_tcp=nat.READER.tcp, client2_udp=nat.READER.udp, client2_ec=nat.READER.control)

        def prefix():
            return [*nat.CLIENT_COMMAND, "env", f"HOME={self.config}", f"TMPDIR={self.config}"]

        control = amule_client.NamespaceControl(self.native.control_executable, self.config, prefix)
        cleanup = {}
        with ExitStack() as owned:
            # Keep the login alive through the daemon's EC shutdown.
            sockets = owned.enter_context(ExitStack())
            server = sockets.enter_context(socket.create_server(_SERVER))
            status = sockets.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
            status.bind((_SERVER[0], _SERVER[1] + 4))
            self.dtt.write_server_met(self.config / "server.met", address=_SERVER[0], port=_SERVER[1],
                                      name="reader-login")
            self.dtt.launch_native_server_fixture(
                owned, self.native, self.profile, self.args, ports, ADDRESS, self.root / "empty-share",
                cleanup=cleanup, scoped_control=control,
            )
            login = _login(server, sockets, self.identity)
            amule_client.wait_for_control(control, ec_port=nat.READER.control, ec_password=self.args.api_key,
                                          timeout_seconds=30)
            self.dtt.wait_for_completed_file(destination, expected_size=len(data),
                                             expected_sha256=hashlib.sha256(data).hexdigest(), timeout_seconds=60)
        if cleanup.get("ok") is not True:
            raise RuntimeError("Expected a clean native reader shutdown")
        return {**login, "exitCode": cleanup["return_code"]}

    def transfer(self, boot: str, cold_endpoint: tuple[str, int]) -> dict:
        """Consume the previously staged native link, then queue the following boot while offline."""
        if self.index >= len(_BOOTS) or boot != _BOOTS[self.index]:
            raise ValueError("Unexpected native reader boot order")
        if self.index == 0:
            if cold_endpoint != (igd.WAN, igd.TCP_PORTS.start):
                raise ValueError("Expected the isolated IGD's cold endpoint")
            self.endpoint = cold_endpoint
            self._enqueue()
        elif cold_endpoint != self.endpoint:
            raise ValueError("The native reader cannot take a replacement endpoint")
        # WHY: Regenerating a missing queue after restart would let a fresh source masquerade as a cached one.
        if (not self.queue.is_file() or self.staged != self._queue_stamp()
                or self.queue.read_bytes() != self.link):
            raise ValueError("Missing or changed cached native link")
        name, data, digest = self.blocks[boot]
        destination = self.profile["incoming_dir"] / name
        if destination.exists() or any(self.profile["temp_dir"].iterdir()):
            raise ValueError("Expected a fresh native download without partial data")
        result = self._download(destination, data)
        if self.queue.exists() or not destination.is_file() or destination.stat().st_size != len(data):
            raise ValueError("Native reader did not consume exactly one cached link and complete the file")
        received = destination.read_bytes()
        if received != data or _md4_digest(received).hex() != digest:
            raise ValueError("Native reader received a different block")
        result.update(verifiedBytes=len(received), fileHash=digest, sha256=hashlib.sha256(received).hexdigest(),
                      destination=list(self.endpoint), queuedBeforeBoot=self.index > 0,
                      linkSha256=hashlib.sha256(self.link).hexdigest())
        self.index += 1
        if self.index < len(_BOOTS):
            self._enqueue()
            result["nextLinkSha256"] = hashlib.sha256(self.link).hexdigest()
        return result
