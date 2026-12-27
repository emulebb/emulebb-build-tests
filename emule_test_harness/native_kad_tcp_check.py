"""Native Kad TCP firewall checks on a private, keyed IPv4 route."""

from __future__ import annotations

import socket
import struct
from contextlib import ExitStack
from dataclasses import dataclass, replace
from pathlib import Path

from . import (
    kad_nodes, native_direct_callback as client_fixture, native_kad_interop as native,
    native_kad_network as network, native_kad_rendezvous as buddy, rust_local_ed2k as rest,
)
from .buddy_callback_probe import _kad_uint128_wire_bytes as wire_id
from .local_kad_peer import LocalKadPeer


@dataclass(frozen=True)
class Reachable:
    """Native startup contacts. Only private peers go into the LAN-mode routing table."""

    node_id: bytes
    witnesses: list[buddy.ReachabilityReporter]
    seed: LocalKadPeer


def _start(owned, peer):
    owned.callback(peer.close)
    peer.start()
    return peer


def _contacts(peers):
    return [kad_nodes.BootstrapContact(p.bind_ip, p.udp_port, p.tcp_port) for p in peers]


class _SingleWitness(buddy.ReachabilityReporter):
    """Reserve one native TCP confirmation for the actual Rust responder."""

    armed = False

    def _kad_reply(self, packet, peer):
        if packet[:2] == b"\xe4\x53" and (not self.armed or self.confirmed):
            return None
        return super()._kad_reply(packet, peer)


def start_reachable(owned, *, dtt, paths, args, lab, stock_seed, report):
    """Bring up the unmodified native client on a HighID login and two real TCP checks."""
    return _start_native(owned, dtt=dtt, paths=paths, args=args, lab=lab, stock_seed=stock_seed,
                         report=report, reserve=False)


def _start_native(owned, *, dtt, paths, args, lab, stock_seed, report, reserve):
    if reserve:
        witnesses = [_start(owned, _SingleWitness(ip, {lab.daemon})) for ip in lab.reporters]
        witnesses[0].armed = True
        required = 1
    else:
        witnesses = [_start(owned, buddy.ReachabilityReporter(ip, {lab.daemon})) for ip in lab.reporters]
        required = 2
    # The HTTP seed remains in TEST-NET-2. It serves only the very same private
    # contacts as the on-disk nodes.dat, even if the native daemon asks again.
    seed = _start(owned, LocalKadPeer(
        lab.reader_hosts[5], {lab.daemon}, nodes_contacts=lambda: _contacts(witnesses),
        nodes_ids=lambda: [w.node_id for w in witnesses],
    ))
    helper = native.start_native_helper(
        owned, dtt=dtt, paths=paths, args=args, identity="stock_emule" if stock_seed is not None else "amule",
        seed_dir=stock_seed, hosts=[lab.daemon], report=report, crypt_options=1,
        reachable=Reachable(buddy.relay_node_id(), witnesses, seed),
    )
    for witness in witnesses[:required]:
        if not witness.confirmed:
            witness.send_hello((helper.bind_ip, helper.udp_port))

    def checks():
        count = len({p.bind_ip for p in witnesses if p.confirmed})
        return count if count >= required else None

    try:
        report["tcpChecks"] = rest.wait_for(
            checks, timeout_seconds=65, interval_seconds=0.5, retry_exceptions=(),
            description=f"{required} independent scripted native checks with the configured hash",
        )
    except rest.WaitDeadlineExceeded as exc:
        counters = [(p.confirmed, p.evidence().get("priorUdpPackets", 0),
                     p.evidence().get("malformedKadPackets", 0)) for p in witnesses]
        raise RuntimeError(f"Native TCP reachability did not settle: {counters}") from exc
    report["highId"] = int.from_bytes(socket.inet_aton(helper.bind_ip), "little")
    return helper


def _start_reporters(owned, bind, addresses, *, keyed=True):
    """Keep the first round pending until the native helper has answered HELLO."""
    # The requester selects up to four keyed helpers before attempting any callback.
    # Limiting ACKs after selection cannot reserve a slot. Keep the
    # other routing contacts usable, but do not offer a verify key for probes.
    first, *routing = addresses
    peers = []
    witness = _start(owned, buddy.ReachabilityReporter(
        first, {bind}, advertise_verify_key=keyed, nodes_contacts=lambda: _contacts(peers),
        nodes_ids=lambda: [p.node_id for p in peers],
    ))
    peers.append(witness)
    for ip in routing:
        peers.append(_start(owned, LocalKadPeer(ip, {bind}, advertise_verify_key=False)))
    return witness, peers


def request_evidence(rows, requester, helper, *, rust_helper=False):
    """Require both keyed UDP messages and the returned encrypted TCP session, in order."""
    def single(family, endpoint, name, direction):
        hits = [r for r in rows if native._packet(r, family, endpoint, name, direction)]
        if len(hits) > 1:
            raise ValueError(f"Repeated {name} on the selected route")
        return hits[0] if hits else None

    remote = requester if rust_helper else helper
    request, response = ("recv", "send") if rust_helper else ("send", "recv")
    sent = single("kad_udp", remote.udp, "KADEMLIA2_FIREWALLED2_REQ", request)
    reply = single("kad_udp", remote.udp, "KADEMLIA2_FIREWALLED_RES", response)
    if not sent or not reply:
        return None
    if wire_id(requester.user_hash, "requester") == requester.user_hash:
        raise ValueError("Indistinguishable requester wire order")
    options = b"\x01" if rust_helper else b"\x03"
    expected = (b"\xe4\x53" + struct.pack("<H", requester.tcp_port)
                + wire_id(requester.user_hash, "requester") + options)
    for event, packet in ((sent, expected), (reply, b"\xe4\x58" + socket.inet_aton(requester.bind_ip)[::-1])):
        body = event["body"]
        if (bytes.fromhex(body["decodedHex"]) != packet or body.get("rawObfuscated") is not True
                or body.get("transportMode") != "receiver_verify_key"):
            raise ValueError("Wrong Kad firewall identity, port or transport")
    inbound = sent if rust_helper else reply
    if sent["seq"] >= reply["seq"] or inbound["body"].get("receiverVerifyKeyValid") is not True:
        raise ValueError("Missing or unsolicited receiver proof")
    if rust_helper:
        endpoint = requester.tcp
        # The outgoing diagnostic uses separate write and read labels.
        write_flow, read_flow = "kad_firewall_tcp_ack", "kad_tcp_firewall_ack"
    else:
        greetings = [
            r for r in rows if r["family"] == "ed2k_tcp" and r["body"].get("flow") == "listener"
            and r["keys"].get("peer", "").startswith(helper.bind_ip + ":")
            and r["body"].get("opcodeName") == "OP_HELLO" and r["body"].get("direction") == "recv"
        ]
        if not greetings:
            return None
        if len(greetings) != 1:
            raise ValueError("More than one inbound session from this helper")
        endpoint = greetings[0]["keys"]["peer"]
        write_flow = read_flow = "listener"
    hello = single("ed2k_tcp", endpoint, "OP_HELLO", response)
    answer = single("ed2k_tcp", endpoint, "OP_HELLOANSWER", request)
    ack = single("ed2k_tcp", endpoint, "OP_KAD_FWTCPCHECK_ACK", response)
    if not (hello and answer and ack):
        return None
    if (not sent["seq"] < hello["seq"] < answer["seq"] < ack["seq"]
            or any(r["body"].get("obfuscated") is not True or r["body"].get("flow") != flow
                   for r, flow in ((hello, write_flow), (answer, read_flow), (ack, write_flow)))
            or bytes.fromhex(hello["body"]["payloadHex"])[:17] != b"\x10" + helper.user_hash
            or bytes.fromhex(answer["body"]["payloadHex"])[:16] != requester.user_hash
            or not _empty_ack(ack["body"], rust_helper)):
        raise ValueError("Wrong order, identity or transport on the TCP callback")
    return {"request": sent["seq"], "reply": reply["seq"], "hello": hello["seq"],
            "answer": answer["seq"], "ack": ack["seq"], "obfuscated": True, "verifiedKey": True}


def _empty_ack(body, sent):
    # Zero-body sends omit the optional payload fields. Require the actual
    # six-byte clear frame in both directions and a complete send or receive.
    if (body.get("clearFrameHex", "").lower() != "c501000000a8"
            or body.get("clearFrameLen") != 6 or body.get("rawLen") != 6
            or body.get("payloadHex", "") != "" or body.get("payloadLen", 0) != 0):
        return False
    if sent:
        return body.get("writtenLen") == body.get("attemptedLen") == 6
    return body.get("payloadHex") == "" and body.get("payloadLen") == 0


def _tcp_firewalled(packet, peer):
    """Check SendMyDetails' v8+ TCP bit independently of the eD2K HighID."""
    identity = b"\xe4\x19" + peer.node_id + struct.pack("<H", peer.tcp_port)
    if len(packet) < 22 or not packet.startswith(identity) or packet[20] < 8:
        raise ValueError("Missing native firewall status on a matched HELLO")
    # Both native clients send only SOURCEUPORT and KADMISCOPTIONS here.
    # Neither is mandatory. Omission by a v8+ client means no firewall flags.
    remaining = packet[22:]
    seen = {}
    for _ in range(packet[21]):
        if len(remaining) < 5 or remaining[1:3] != b"\x01\x00":
            raise ValueError("Short native Kad HELLO tag")
        width = {9: 1, 8: 2, 3: 4}.get(remaining[0])
        key = remaining[3]
        if not width or len(remaining) < 4 + width or key in seen or key not in (0xFC, 0xF2):
            raise ValueError("Unexpected native Kad HELLO tag")
        seen[key] = int.from_bytes(remaining[4:4 + width], "little")
        remaining = remaining[4 + width:]
    if remaining or seen.get(0xF2, 0) > 7:
        raise ValueError("Unexpected native Kad HELLO data")
    return bool(seen.get(0xF2, 0) & 2)


class _Observer(LocalKadPeer):
    """Ask once on a fresh address. Never answer a firewall probe."""

    received = None

    def _kad_reply(self, packet, peer):
        if packet[:2] == b"\xe4\x19":
            self.received = (peer, packet)
        return None


def _check_transition(owned, lab, peer, rows, introduction, proof):
    if introduction["origin"] != "send" or introduction["reply"] >= proof["hello"]:
        raise ValueError("Missing native status before the TCP connection")
    first = next(r for r in rows if r["seq"] == introduction["reply"])
    if not _tcp_firewalled(bytes.fromhex(first["body"]["decodedHex"]), peer):
        raise ValueError("The native client was already open before Rust called back")
    observer = _start(owned, _Observer(lab.reader_hosts[4], {peer.bind_ip}))
    dest = (peer.bind_ip, peer.udp_port)
    observer.send_hello(dest)
    source, answer = rest.wait_for(
        lambda: observer.received, timeout_seconds=15, interval_seconds=0.25, retry_exceptions=(),
        description="the native verdict after Rust confirmed reachability",
    )
    if source != dest or _tcp_firewalled(answer, peer):
        raise ValueError("Missing open TCP verdict from the native requester")
    return {"beforeTcpFirewalled": True, "afterTcpFirewalled": False}


def _run_role(owned, *, dtt, paths, args, lab, addresses, exe, rust_repo, stock_seed, report, rust_helper):
    peer = _start_native(
        owned, dtt=dtt, paths=paths, args=args, lab=lab, stock_seed=stock_seed,
        report=report, reserve=rust_helper,
    )
    bind = lab.reader_hosts[1 if rust_helper else 2]
    witness, reporters = _start_reporters(owned, bind, addresses, keyed=not rust_helper)
    client = client_fixture.start_callback_client(
        owned, dtt=dtt, args=args, rust_repo=rust_repo, exe=exe, bind=bind,
        reporters=reporters, directory=paths.source_artifacts_dir, enabled=True, queued=False,
    )
    client_fixture.address_evidence(client.base, args.api_key, bind)
    if not rust_helper:
        witness.relay = client.peer
    legacy = _start(owned, native.LegacyContact(lab.helpers[0], {bind}))
    legacy.referral = peer
    rest.request_json(client.base, "POST", "/api/v1/kad/operations/bootstrap", args.api_key,
                      {"address": legacy.bind_ip, "port": legacy.udp_port})

    def events():
        return native.load_events(client.diagnostic, client.process.pid)

    def completed():
        rows = events()
        if rust_helper:
            return request_evidence(rows, peer, client.peer, rust_helper=True)
        proof = request_evidence(rows, client.peer, peer)
        if not proof or not witness.confirmed:
            return None
        if "Kad TCP firewall recheck: open" not in client.output.read_text(encoding="utf-8"):
            return None
        return proof

    try:
        # Contact maintenance and the pending TCP recheck have independent
        # one-minute schedules. Start the second wait only after a keyed HELLO.
        report["introduction"] = rest.wait_for(
            lambda: native.hello_evidence(events(), peer, 0),
            timeout_seconds=150, interval_seconds=1, retry_exceptions=(),
            description="a verified native HELLO on the new route",
        )
        proof = rest.wait_for(
            completed, timeout_seconds=105, interval_seconds=1, retry_exceptions=(),
            description="a verified native firewall exchange and obfuscated TCP callback",
        )
        if rust_helper:
            proof.update(_check_transition(owned, lab, peer, events(), report["introduction"], proof))
    except rest.WaitDeadlineExceeded as exc:
        facts = [(r["seq"], r["body"].get("opcodeName"), r["body"].get("outcome"))
                 for r in events() if r["keys"].get("peer", "").startswith(peer.bind_ip + ":")]
        raise RuntimeError(f"Missing native check, rust_helper={rust_helper}, scripted={witness.confirmed}, "
                           f"native={facts[-24:]}") from exc
    rest.request_json(client.base, "POST", "/api/v1/app/shutdown", args.api_key, {"confirmShutdown": True})
    if client.process.wait(timeout=60) != 0:
        raise RuntimeError("Unclean TCP firewall client shutdown")
    return proof


def observe(*, dtt, paths, args, runtime, runner, rust_repo, stock_seed):
    """Require fresh native and Rust profiles for each direction of the check."""
    exe = Path(runtime["executable"])
    report = {"sourceRevision": runtime["source"]["revision"], "runnerRevision": runner,
              "executableSha256": dtt.file_sha256(exe), "helper": {}, "requester": {}}
    with ExitStack() as aliases:
        lab = network.acquire(aliases, dtt.AMULE_BROWSE_HIGH_ID_NETWORK, rendezvous=True)
        addresses = network.acquire_private_peers(aliases, 10)
        reverse = paths.source_artifacts_dir / "native-requester"
        reverse.mkdir()
        # Only one native application may own the desktop at a time.
        with ExitStack() as owned:
            report["tcpResponder"] = _run_role(
                owned, dtt=dtt, paths=replace(paths, source_artifacts_dir=reverse), args=args,
                lab=lab, addresses=addresses, exe=exe, rust_repo=rust_repo,
                stock_seed=stock_seed, report=report["requester"], rust_helper=True,
            )
        with ExitStack() as owned:
            report["tcpFirewall"] = _run_role(
                owned, dtt=dtt, paths=paths, args=args, lab=lab, addresses=addresses,
                exe=exe, rust_repo=rust_repo, stock_seed=stock_seed, report=report["helper"], rust_helper=False,
            )
    return report
