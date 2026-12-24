"""Independent stock and aMule witnesses for the daemon's Kad UDP route policy."""

from __future__ import annotations

import hashlib
import socket
import struct
import time
from contextlib import ExitStack
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

from . import amule_client, diag_event_runs, kad_nodes, native_server_login
from .live_profiles import deterministic_user_hash
from .local_kad_peer import LocalKadPeer
from .rust_local_ed2k import wait_for


@dataclass(frozen=True)
class NativeKadPeer:
    bind_ip: str
    tcp_port: int
    udp_port: int
    node_id: bytes

    @property
    def udp(self) -> str:
        return f"{self.bind_ip}:{self.udp_port}"

    @property
    def tcp(self) -> str:
        return f"{self.bind_ip}:{self.tcp_port}"


def load_events(directory: Path, pid: int) -> list[dict]:
    segments = diag_event_runs.select_latest_diag_run(directory.glob("*.jsonl"), client="rust", process_id=pid)
    return [
        event for segment in segments
        for event in diag_event_runs.load_diag_event_segment(segment, allow_incomplete_tail=True)
        if (event.get("event") == "packet" and event.get("family") in {"ed2k_tcp", "kad_udp"})
        or (event.get("event") == "firewall" and event.get("family") == "kad_event")
    ]


def _packet(row: dict, family: str, endpoint: str, name: str, direction: str) -> bool:
    body = row["body"]
    return (
        row["family"] == family and row["keys"].get("peer") == endpoint
        and body.get("direction") == direction and body.get("opcodeName") == name
        and body.get("outcome") == ("send_succeeded" if direction == "send" else "accepted")
    )


def firewall_evidence(events: list[dict], peer: NativeKadPeer, local_port: int) -> dict | None:
    """Tie a real transmitted request to one unbiased reply on a previously unused route."""
    request = next((
        row for row in events if _packet(row, "ed2k_tcp", peer.tcp, "OP_FWCHECKUDPREQ", "send")
    ), None)
    if request is None:
        return None
    payload = bytes.fromhex(request["body"]["payloadHex"])
    internal, external, sender_key = struct.unpack("<HHI", payload)
    if internal != local_port or external not in {0, local_port} or not sender_key:
        raise ValueError("Invalid single-port native firewall request")
    for row in events:
        if row["family"] != "kad_udp" or row["keys"].get("peer", "").split(":")[0] != peer.bind_ip:
            continue
        if row["seq"] < request["seq"] or row["body"].get("direction") == "send":
            raise ValueError("Prior UDP traffic biased the fresh firewall helper")
        if not _packet(row, "kad_udp", peer.udp, "KADEMLIA2_FIREWALLUDP", "recv"):
            continue
        body = row["body"]
        if (
            body.get("receiverVerifyKeyValid") is not True
            or body.get("rawObfuscated") is not True
            or body.get("transportMode") != "receiver_verify_key"
            or bytes.fromhex(body["decodedHex"]) != b"\xe4\x62\x00" + struct.pack("<H", local_port)
        ):
            raise ValueError("Invalid native UDP envelope, status, proof or port")
        verdict = next((
            item for item in events if item["seq"] > row["seq"]
            and item["family"] == "kad_event" and item["event"] == "firewall"
        ), None)
        if verdict is None:
            return None
        if verdict["body"].get("firewalled") is not False or verdict["body"].get("milestone") != "open":
            raise ValueError("The keyed firewall proof did not lead to an open verdict")
        return {
            "tcpRequest": request["seq"], "udpProof": row["seq"], "singlePort": True,
            "openVerdict": verdict["seq"],
            "freshTester": True, "receiverKeyVerified": True,
        }
    return None


def hello_evidence(events: list[dict], peer: NativeKadPeer, after: int) -> dict | None:
    """Confirm the two sides of one HELLO exchange against the known native ID."""
    packets = [row for row in events if row["seq"] > after and row["family"] == "kad_udp"
               and row["keys"].get("peer") == peer.udp]
    for index, row in enumerate(packets):
        for direction, other in (("send", "recv"), ("recv", "send")):
            if not _packet(row, "kad_udp", peer.udp, "KADEMLIA2_HELLO_REQ", direction):
                continue
            reply = next((
                item for item in packets[index + 1:]
                if _packet(item, "kad_udp", peer.udp, "KADEMLIA2_HELLO_RES", other)
            ), None)
            if reply is None:
                continue
            inbound, outbound = (row, reply) if direction == "recv" else (reply, row)
            received = inbound["body"]
            sent = outbound["body"]
            decoded = bytes.fromhex(received["decodedHex"])
            if (
                received.get("rawObfuscated") is not True or sent.get("rawObfuscated") is not True
                or received.get("receiverVerifyKeyValid") is not True
                or received.get("transportMode") not in {"node_id", "receiver_verify_key"}
                or sent.get("transportMode") not in {"node_id", "receiver_verify_key"}
                or len(decoded) < 22 or decoded[20] < 8 or decoded[2:18] != peer.node_id
                or int.from_bytes(decoded[18:20], "little") != peer.tcp_port
            ):
                continue
            return {
                "request": row["seq"], "reply": reply["seq"], "origin": direction,
                "inbound": received["transportMode"], "outbound": sent["transportMode"],
                "receiverKeyVerified": True, "peerVersion": decoded[20],
            }
    return None


def start_native_helper(
    owned: ExitStack, *, dtt, paths, args, identity: str, seed_dir: Path, hosts: list[str], report: dict,
) -> NativeKadPeer:
    """Launch an isolated HighID counterpart that has no route to the requester in its Kad table."""
    native = dtt.resolve_client2_availability(
        paths.workspace_root, args.configuration, None, identity, amule_revision=args.amule_revision,
    )
    if not native.available or not native.executable:
        raise RuntimeError(f"Missing {identity} interoperability input: {native.reason}")
    if identity == "amule" and (not native.build_receipt or not native.control_executable):
        raise RuntimeError("Current aMule requires a recorded build and its matching control client")
    helper, *addresses = hosts
    profile_id = f"{native.identity.profile_id}-kad-helper"
    root = paths.source_artifacts_dir / profile_id
    if identity == "amule":
        profile = dtt.prepare_amule_profile(root, profile_id)
        dtt.live_common.write_preferences_dat(
            profile["config_dir"] / "preferences.dat", user_hash=deterministic_user_hash(profile_id),
        )
    else:
        profile = dtt.live_common.prepare_scenario_profile(seed_dir, root, [], profile_id)
    config = Path(profile["config_dir"])
    peer_hash = dtt.native_network_user_hash(config, identity)
    ports = dtt.choose_distinct_ports(helper)
    peer = NativeKadPeer(
        helper, ports["client2_tcp"], ports["client2_udp"], hashlib.sha256(profile_id.encode()).digest()[:16],
    )
    # CPrefs::ReadFile consumes the last address, a reserved port and the
    # native UInt128. Both oracles use this same on-disk word order.
    (config / "preferencesKad.dat").write_bytes(bytes(6) + peer.node_id + bytes(1))
    witnesses = []
    for ip in addresses:
        witness = LocalKadPeer(ip, {helper})
        owned.callback(witness.close)
        witnesses.append(witness)
        witness.start()
    contacts = [kad_nodes.BootstrapContact(w.bind_ip, w.udp_port, w.tcp_port) for w in witnesses]
    (config / "nodes.dat").write_bytes(kad_nodes.encode_nodes_dat(
        contacts, node_ids=[w.node_id for w in witnesses],
    ))
    server = owned.enter_context(socket.create_server((helper, ports["ed2k_tcp"])))
    server.settimeout(45)
    dtt.write_server_met(
        config / "server.met", address=helper, port=ports["ed2k_tcp"], name="isolated-kad-helper",
    )
    cleanup = {}
    report.update(
        oracle=native.as_report(), executableSha256=dtt.file_sha256(native.executable), cleanup=cleanup,
    )
    session = ExitStack()
    owned.callback(session.close)
    dtt.launch_native_server_fixture(
        owned, native, profile, args, ports, helper, root / "empty-share", cleanup=cleanup,
        local_kad_seed=(witnesses[0].bind_ip, urlsplit(witnesses[0].nodes_url).port),
    )
    stream, remote = server.accept()
    session.enter_context(stream)
    if remote[0] != helper:
        raise RuntimeError("Native login came from an unrelated host")
    login, _ = native_server_login.send_assignment(
        stream, time.monotonic() + 15, expected_user_hash=peer_hash, flags=0,
    )
    if login["tcp_port"] != peer.tcp_port:
        raise RuntimeError("Native login named a different TCP port")
    if identity == "amule":
        amule_client.wait_for_control(
            native.control_executable, ec_port=ports["client2_ec"], ec_password=args.api_key, timeout_seconds=30,
        )
    wait_for(
        lambda: any(w.evidence().get("priorUdpPackets") for w in witnesses),
        interval_seconds=0.25, timeout_seconds=60, description="native helper using its own isolated Kad network",
    )
    return peer


class LegacyContact(LocalKadPeer):
    """Unfamiliar clear bootstrap followed by stock v5 routing requests."""

    referral: NativeKadPeer | None = None

    def _kad_reply(self, packet: bytes, peer: tuple[str, int]) -> bytes | None:
        if packet == b"\xe4\x01":
            target = self.referral
            address = b"" if target is None else (
                target.node_id + socket.inet_aton(target.bind_ip)[::-1]
                + struct.pack("<HHB", target.udp_port, target.tcp_port, 9)
            )
            return b"\xe4\x09" + self.node_id + struct.pack("<HBH", self.tcp_port, 5, bool(address)) + address
        if packet.startswith(b"\xe4\x11"):
            return b"\xe4\x19" + self.node_id + struct.pack("<HBB", self.tcp_port, 5, 0)
        return super()._kad_reply(packet, peer)


def clear_evidence(events: list[dict], endpoint: str) -> dict | None:
    """Require the v5 advertisement, request naming that ID and matching empty reply."""
    bootstrap = advertisement = lookup = None
    for row in events:
        body = row["body"]
        if row["family"] != "kad_udp" or row["keys"].get("peer") != endpoint:
            continue
        if body.get("rawObfuscated") is not False or body.get("transportMode") != "plaintext":
            raise ValueError("The fresh endpoint or the v5 route sent an obfuscated envelope")
        packet = bytes.fromhex(body.get("decodedHex", ""))
        if _packet(row, "kad_udp", endpoint, "KADEMLIA2_BOOTSTRAP_REQ", "send") and packet == b"\xe4\x01":
            bootstrap = row["seq"]
        elif bootstrap and _packet(row, "kad_udp", endpoint, "KADEMLIA2_BOOTSTRAP_RES", "recv"):
            if len(packet) != 23 or packet[20:] != b"\x05\0\0":
                raise ValueError("Legacy control did not advertise a solitary v5 contact")
            advertisement = row["seq"], packet[2:18]
        elif advertisement and _packet(row, "kad_udp", endpoint, "KADEMLIA2_REQ", "send"):
            if len(packet) == 35 and packet[19:] == advertisement[1]:
                lookup = row["seq"], packet[3:19]
        elif lookup and _packet(row, "kad_udp", endpoint, "KADEMLIA2_RES", "recv"):
            if packet == b"\xe4\x29" + lookup[1] + b"\0":
                return {"bootstrap": bootstrap, "v5Contact": advertisement[0],
                        "v5Lookup": lookup[0], "v5Reply": row["seq"]}
    return None


def legacy_exchange(
    owned: ExitStack, bind: str, legacy_ip: str, *, directory: Path, pid: int, bootstrap,
) -> tuple[LegacyContact, dict]:
    """Use the v5 hint before the verified table takes priority in self lookups."""
    legacy = LegacyContact(legacy_ip, {bind})
    owned.callback(legacy.close)
    legacy.start()
    bootstrap(legacy.bind_ip, legacy.udp_port)
    return legacy, wait_for(
        lambda: clear_evidence(load_events(directory, pid), f"{legacy.bind_ip}:{legacy.udp_port}"),
        timeout_seconds=15, interval_seconds=0.5, description="clear bootstrap and legacy request",
    )


def verify_exchange(
    helper: NativeKadPeer, legacy: LegacyContact, proof: dict, *,
    directory: Path, pid: int, local_port: int, bootstrap,
) -> dict:
    def events():
        return load_events(directory, pid)

    proof["firewall"] = wait_for(
        lambda: firewall_evidence(events(), helper, local_port),
        timeout_seconds=15, interval_seconds=0.5, description="the native receiver-key firewall proof",
    )
    # Introduce just this contact after its unsolicited proof. Bootstrapping
    # from the native client itself would import unrelated contacts and
    # preferentially probe those incomplete routes on the one-minute sweep.
    legacy.referral = helper
    bootstrap(legacy.bind_ip, legacy.udp_port)
    proof["hello"] = wait_for(
        lambda: hello_evidence(events(), helper, proof["firewall"]["udpProof"]),
        timeout_seconds=150, interval_seconds=1, description="a verified bidirectional native Kad HELLO",
    )
    return proof
