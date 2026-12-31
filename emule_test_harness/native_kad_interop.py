"""Independent stock and aMule witnesses for the daemon's Kad UDP route policy."""

from __future__ import annotations

import hashlib
import socket
import struct
import threading
import time
from contextlib import ExitStack
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

from . import amule_client, diag_event_runs, kad_nodes, multi_client, native_kad_network, native_server_login
from .live_profiles import deterministic_user_hash, write_preferences_dat
from .local_kad_peer import LocalKadPeer
from .rust_local_ed2k import wait_for


@dataclass(frozen=True)
class NativeKadPeer:
    bind_ip: str
    tcp_port: int
    udp_port: int
    node_id: bytes
    user_hash: bytes = b""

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


def helper_node_id(identity: str, *, shared_relay: NativeKadPeer | None = None) -> bytes:
    """Keep distinct native identities within the same FINDBUDDY search tolerance when paired."""
    profile_id = multi_client.CLIENT_IDENTITIES[identity].profile_id + "-kad-helper"
    node_id = hashlib.sha256(profile_id.encode()).digest()[:16]
    if shared_relay is None:
        return node_id
    # WHY: both native searches target the complement of their own ID. The
    # common first word permits one relay while the other three identify each peer.
    return bytes(255 ^ b for b in shared_relay.node_id[:4]) + node_id[4:]


@dataclass
class BuddyWaiter:
    """A firewalled client with one share and one possible Kad Buddy."""

    relay: NativeKadPeer
    control: Path | amule_client.ScopedControl | None = None
    ec_port: int | None = None
    stream: socket.socket | None = None
    incoming: Path | None = None
    process: object | None = None
    referred: threading.Event = field(default_factory=threading.Event)
    mixed: bool = False

    def referral(self, peer: NativeKadPeer, target: bytes) -> tuple[NativeKadPeer, ...]:
        """Only the first native FINDBUDDY target gets a route to the Rust intermediary."""
        if target != bytes(255 ^ byte for byte in peer.node_id):
            return ()
        self.referred.set()
        return (self.relay,)

    def command(self, password: str, cmd: str) -> str:
        if self.control is None or self.ec_port is None:
            raise ValueError("Missing native Buddy waiter control")
        return amule_client.run_command(self.control, ec_port=self.ec_port, ec_password=password, command=cmd)


@dataclass
class NativeWaiter:
    """Optional stock process and its local login for a queued callback test."""

    tester_ips: list[str]
    process: object | None = None
    incoming: Path | None = None
    stream: socket.socket | None = None

    def ready(self, testers: list[LocalKadPeer], witnesses: list[LocalKadPeer], peer: NativeKadPeer) -> dict | None:
        observed = [t.evidence() for t in testers]
        trial = next((t for t in observed if t.get("keyedUdpProbeReplies")), None)
        if not trial:
            return None
        requests = trial["firewallRequestDetails"]
        if (
            len(requests) != 1 or requests[0]["internalPort"] != peer.udp_port
            or requests[0]["priorUdp"] or not requests[0]["senderKeyPresent"]
            or sum(bool(w.evidence().get("pongReplies")) for w in witnesses + testers) < 2
        ):
            raise ValueError("Expected an unbiased stock firewall probe after independent PONGs")
        return trial


def require_stock_obfuscation(dtt, process) -> None:
    """Require obfuscation after stock logs in to the isolated plaintext server."""
    import win32con
    import win32gui

    # A required profile tries an obfuscated server login. ClientList.cpp
    # also cannot dial unknown UDP testers in required mode. Apply the
    # native setting after these steps, before any callback or file request.
    ui = dtt.load_script_module("stock_waiter_settings", "preference-ui-e2e.py")
    main, pid = dtt.stock_process_main_window(process)
    dialog = ui.open_preferences(main.handle, pid)
    try:
        # PreferencesDlg.cpp registers Security at index 11. The controls
        # below are IDC_ENABLEOBFUSCATION and IDC_ONLYOBFUSCATED.
        win32gui.SendMessage(dialog, win32con.WM_USER + 101, 11, 0)  # PSM_SETCURSEL
        for control in (2136, 2137):
            button = ui.find_control(dialog, control, "Button")
            ui.assert_control_enabled(button, True, "stock obfuscation control")
            ui.ensure_checkbox(button, True)
            if win32gui.SendMessage(button, ui.BM_GETCHECK, 0, 0) != ui.BST_CHECKED:
                raise ValueError("Native obfuscation requirement not selected")
        ui.click_button(ui.find_control(dialog, ui.IDOK, "Button"))
        ui.wait_for(
            lambda: True if not win32gui.IsWindow(dialog) else None,
            timeout=20, interval=0.2, description="stock preferences applied",
        )
    finally:
        if win32gui.IsWindow(dialog):
            ui.click_button(ui.find_control(dialog, ui.IDCANCEL, "Button"))


def start_native_helper(
    owned: ExitStack, *, dtt, paths, args, identity: str, seed_dir: Path | None, hosts: list[str], report: dict,
    callback_share: Path | None = None, crypt_options: int = 0,
    waiter: NativeWaiter | None = None,
    buddy: BuddyWaiter | None = None,
    pair=None,
    reachable=None,
    required_bridge: native_kad_network.ReaderBridge | None = None,
    phrase_probe=None,
) -> NativeKadPeer:
    """Use independent Kad witnesses and a dedicated native profile for each role."""
    if phrase_probe is not None and (
        any(role is not None for role in (buddy, waiter, required_bridge, pair, reachable, callback_share))
        or identity not in {"amule", "stock_emule"} or len(hosts) != 4 or crypt_options
    ):
        raise ValueError("A keyword probe requires a dedicated native Kad profile and three witnesses")
    kad_only = required_bridge is not None or phrase_probe is not None
    if buddy is not None and (waiter is not None or identity not in {"amule", "stock_emule"} or callback_share is None):
        raise ValueError("A Buddy waiter requires a dedicated LowID and a share")
    if pair and buddy is None:
        raise ValueError("A translated target requires the isolated Buddy case")
    if reachable is not None and (len(hosts) != 1 or waiter or buddy or pair or callback_share):
        raise ValueError("A reachable native client needs a separate login and dedicated private witnesses")
    if required_bridge is not None:
        # The Windows client owns the global muleLock mutex. Keep this second
        # official client on the existing private Linux bridge, on the same SHA.
        if (identity != "amule" or not buddy or pair or crypt_options != 7
                or hosts[0] != required_bridge.server or not args.amule_revision):
            raise ValueError("Expected one required-mode Linux callback target")
        native = dtt.resolve_amule_client(
            paths.workspace_root, expected_revision=args.amule_revision, linux_reader=True,
        )
    elif pair:
        native = pair.native
    else:
        native = dtt.resolve_client2_availability(
            paths.workspace_root, args.configuration, None, identity, amule_revision=args.amule_revision,
        )
    if not native.available or not native.executable:
        raise RuntimeError(f"Missing {identity} interoperability input: {native.reason}")
    if identity == "amule" and (not native.build_receipt or not native.control_executable):
        raise RuntimeError("Current aMule requires a recorded build and its matching control client")
    server_ip, *addresses = hosts
    helper = pair.target.peer.outside if pair else server_ip
    profile_id = f"{native.identity.profile_id}-kad-helper"
    if phrase_probe is not None:
        profile_id = f"{native.identity.profile_id}-kad-phrases-{phrase_probe.case}"
    if reachable is not None:
        profile_id = f"{native.identity.profile_id}-kad-reachable"
    root = (pair.profiles if pair else paths.source_artifacts_dir) / profile_id
    if identity == "amule":
        profile = dtt.prepare_amule_profile(root, profile_id)
        write_preferences_dat(
            profile["config_dir"] / "preferences.dat", user_hash=deterministic_user_hash(profile_id),
        )
    else:
        if seed_dir is None:
            raise ValueError("Missing stock profile seed")
        profile = dtt.live_common.prepare_scenario_profile(seed_dir, root, [], profile_id)
    config = Path(profile["config_dir"])
    peer_hash = dtt.native_network_user_hash(config, identity)
    ports = dtt.choose_distinct_ports(server_ip)
    control = pair.target.configure(native, config, ports, report) if pair else None
    if required_bridge is not None:
        helper = required_bridge.reader
        ports.update(required_bridge.probe(buddy.relay.udp_port))
        control = amule_client.WslControl(native.control_executable, config, native_kad_network.READER_DISTRO)
    shared_relay = buddy.relay if buddy and buddy.mixed else None
    peer = NativeKadPeer(
        helper, ports["client2_tcp"], ports["client2_udp"],
        reachable.node_id if reachable is not None else helper_node_id(identity, shared_relay=shared_relay), peer_hash,
    )
    # CPrefs::ReadFile consumes the last address, a reserved port and the
    # native UInt128. Both oracles use this same on-disk word order.
    (config / "preferencesKad.dat").write_bytes(bytes(6) + peer.node_id + bytes(1))
    if phrase_probe is not None:
        phrase_probe.seed(config, peer)
    testers = []
    referrals = {}
    assign_referral = threading.Lock()
    if waiter is not None:
        if identity != "stock_emule" or callback_share is None:
            raise ValueError("A queued waiter must use a dedicated stock LowID")
        for ip in waiter.tester_ips:
            tester = LocalKadPeer(ip, {helper}, firewall_reply="keyed-probe")
            owned.callback(tester.close)
            tester.start()
            testers.append(tester)

    def refer_tester(target):
        if buddy is not None:
            return buddy.referral(peer, target)
        # Stock starts random maintenance lookups around the same time
        # as the firewall query. Only the latter never enters the normal
        # routing table. Allocate by target so no other lookup warms its IP.
        if not testers or target == peer.node_id:
            return ()
        with assign_referral:
            if target not in referrals and len(referrals) < len(testers):
                referrals[target] = (testers[len(referrals)],)
            return referrals.get(target, ())

    witnesses = []
    for ip in addresses:
        witness = phrase_probe.witness(ip, peer) if phrase_probe is not None else LocalKadPeer(
            ip, {helper}, route_referrals=refer_tester,
            firewall_reply="disconnect" if buddy is not None else "probe",
        )
        owned.callback(witness.close)
        witnesses.append(witness)
        witness.start()
    if reachable is not None:
        for witness in reachable.witnesses:
            witness.relay = peer
            witnesses.append(witness)
    seed = reachable.seed if reachable is not None else witnesses[0]
    # Keep the relay out of the bootstrap set. Official aMule keeps only
    # two non-LAN contacts per /24 in a bin. Refer it on the real search so
    # initial maintenance cannot probe it as a TCP firewall tester.
    contacts = [kad_nodes.BootstrapContact(w.bind_ip, w.udp_port, w.tcp_port) for w in witnesses]
    (config / "nodes.dat").write_bytes(kad_nodes.encode_nodes_dat(
        contacts, node_ids=[w.node_id for w in witnesses],
    ))
    if not kad_only:
        server = owned.enter_context(socket.create_server((server_ip, ports["ed2k_tcp"])))
        server.settimeout(45)
    dtt.write_server_met(
        config / "server.met", address=server_ip, port=ports["ed2k_tcp"], name="isolated-kad-helper",
    )
    cleanup = {}
    report.update(
        oracle=native.as_report(), executableSha256=dtt.file_sha256(native.executable), cleanup=cleanup,
    )
    session = ExitStack()
    owned.callback(session.close)
    shared_dir = callback_share if callback_share is not None else root / "empty-share"
    if callback_share is not None and identity == "stock_emule":
        dtt.live_common.write_shared_directories_file(
            config / "shareddir.dat", [dtt.live_common.win_path(shared_dir, trailing_slash=True)],
        )
    app = dtt.launch_native_server_fixture(
        owned, native, profile, args, ports, pair.target.peer.private if pair else helper,
        shared_dir, cleanup=cleanup,
        crypt_options=1 if identity == "stock_emule" and crypt_options == 7 else crypt_options,
        local_kad_seed=(seed.bind_ip, urlsplit(seed.nodes_url).port),
        scoped_control=control, required_kad_only=kad_only,
    )
    stream = None
    if not kad_only:
        stream, remote = server.accept()
        session.enter_context(stream)
        if remote[0] != helper:
            raise RuntimeError("Native login came from an unrelated host")
        login, _ = native_server_login.send_assignment(
            stream, time.monotonic() + 15, expected_user_hash=peer_hash, flags=0x400 if waiter is not None else 0,
            assigned_id=7 if callback_share is not None else None,
        )
        if login["tcp_port"] != peer.tcp_port:
            raise RuntimeError("Native login named a different TCP port")
    if identity == "amule":
        amule_client.wait_for_control(
            control or native.control_executable, ec_port=ports["client2_ec"], ec_password=args.api_key, timeout_seconds=30,
        )
        if reachable is not None:
            def read_statistics():
                return amule_client.run_command(
                    control or Path(native.control_executable), ec_port=ports["client2_ec"], ec_password=args.api_key, command="statistics",
                )
            reachable.read_statistics = read_statistics
        if buddy is not None:
            buddy.control = control or Path(native.control_executable)
            buddy.ec_port = ports["client2_ec"]
            report["controlSha256"] = dtt.file_sha256(native.control_executable)
    if phrase_probe is not None:
        phrase_probe.app = app
        report.update(kadOnly=True)
        if identity == "amule":
            phrase_probe.control = Path(native.control_executable)
            phrase_probe.ec_port = ports["client2_ec"]
            report["controlSha256"] = dtt.file_sha256(native.control_executable)
    if buddy is not None:
        buddy.stream = stream
        buddy.incoming = Path(profile["incoming_dir"])
        buddy.process = app
        if required_bridge is None:
            report.update(lowId=7, serverFlags=0)
        else:
            report.update(kadOnly=True, required=True)
    wait_for(
        lambda: any(w.evidence().get("priorUdpPackets") for w in witnesses) or None,
        interval_seconds=0.25, timeout_seconds=60, description="native helper using its own isolated Kad network",
    )
    if waiter is not None:
        try:
            report["firewallProbe"] = wait_for(
                lambda: waiter.ready(testers, witnesses, peer),
                interval_seconds=0.25, timeout_seconds=args.kad_running_timeout_seconds, retry_exceptions=(),
                description="stock checking its own UDP port with a fresh tester",
            )
        except Exception as error:
            stats = [{key: val for key, val in t.evidence().items()
                      if key not in {"role", "transport", "sourceShapes", "lastSourceReplyHex"}}
                     for t in testers + witnesses]
            raise ValueError(f"Stock probe failed: {error}. Distinct referrals {len(referrals)}: {stats}") from error
        waiter.process = app
        waiter.incoming = Path(profile["incoming_dir"])
        waiter.stream = stream
    if identity == "stock_emule" and crypt_options == 7:
        require_stock_obfuscation(dtt, app)
        report["requiredAfterLogin"] = True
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
