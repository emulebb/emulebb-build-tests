"""Native Kad TCP firewall checks on a private, keyed IPv4 route."""

from __future__ import annotations

import socket
import struct
import threading
from contextlib import ExitStack
from dataclasses import dataclass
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


def start_reachable(owned, *, dtt, paths, args, lab, stock_seed, report):
    """Bring up the unmodified native client on a HighID login and two real TCP checks."""
    witnesses = [_start(owned, buddy.ReachabilityReporter(ip, {lab.daemon})) for ip in lab.reporters]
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
    for witness in witnesses[:2]:
        if not witness.confirmed:
            witness.send_hello((helper.bind_ip, helper.udp_port))

    def checks():
        count = len({p.bind_ip for p in witnesses if p.confirmed})
        return count if count >= 2 else None

    try:
        report["tcpChecks"] = rest.wait_for(
            checks, timeout_seconds=65, interval_seconds=0.5, retry_exceptions=(),
            description="two different native 0x53 requests with the configured hash and a TCP answer",
        )
    except rest.WaitDeadlineExceeded as exc:
        counters = [(p.confirmed, p.evidence().get("priorUdpPackets", 0),
                     p.evidence().get("malformedKadPackets", 0)) for p in witnesses]
        raise RuntimeError(f"Native TCP reachability did not settle: {counters}") from exc
    report["highId"] = int.from_bytes(socket.inet_aton(helper.bind_ip), "little")
    return helper


class _SingleCheck(buddy.ReachabilityReporter):
    """Supply at most one of the two required callback IPs across all scripted contacts."""

    def __init__(self, *args, quota, **kwargs):
        super().__init__(*args, **kwargs)
        self._quota = quota

    def _kad_reply(self, packet, peer):
        if packet[:2] == b"\xe4\x53" and not self._quota.acquire(blocking=False):
            return None
        return super()._kad_reply(packet, peer)


def request_evidence(rows, requester, helper):
    """Require both keyed UDP messages and the returned encrypted TCP session, in order."""
    def single(family, endpoint, name, direction):
        hits = [r for r in rows if native._packet(r, family, endpoint, name, direction)]
        if len(hits) > 1:
            raise ValueError(f"Repeated {name} on the selected route")
        return hits[0] if hits else None

    sent = single("kad_udp", helper.udp, "KADEMLIA2_FIREWALLED2_REQ", "send")
    reply = single("kad_udp", helper.udp, "KADEMLIA2_FIREWALLED_RES", "recv")
    if not sent or not reply:
        return None
    if wire_id(requester.user_hash, "requester") == requester.user_hash:
        raise ValueError("Indistinguishable requester wire order")
    expected = (b"\xe4\x53" + struct.pack("<H", requester.tcp_port)
                + wire_id(requester.user_hash, "requester") + b"\x03")
    for event, packet in ((sent, expected), (reply, b"\xe4\x58" + socket.inet_aton(requester.bind_ip)[::-1])):
        body = event["body"]
        if (bytes.fromhex(body["decodedHex"]) != packet or body.get("rawObfuscated") is not True
                or body.get("transportMode") != "receiver_verify_key"):
            raise ValueError("Wrong Kad firewall identity, port or transport")
    if sent["seq"] >= reply["seq"] or reply["body"].get("receiverVerifyKeyValid") is not True:
        raise ValueError("Missing or unsolicited receiver proof")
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
    hello = single("ed2k_tcp", endpoint, "OP_HELLO", "recv")
    answer = single("ed2k_tcp", endpoint, "OP_HELLOANSWER", "send")
    ack = single("ed2k_tcp", endpoint, "OP_KAD_FWTCPCHECK_ACK", "recv")
    if not (hello and answer and ack):
        return None
    if (not sent["seq"] < hello["seq"] < answer["seq"] < ack["seq"]
            or any(r["body"].get("obfuscated") is not True or r["body"].get("flow") != "listener"
                   for r in (hello, answer, ack))
            or bytes.fromhex(hello["body"]["payloadHex"])[:17] != b"\x10" + helper.user_hash
            or bytes.fromhex(answer["body"]["payloadHex"])[:16] != requester.user_hash
            or ack["body"]["payloadHex"]):
        raise ValueError("Wrong order, identity or transport on the TCP callback")
    return {"request": sent["seq"], "reply": reply["seq"], "hello": hello["seq"],
            "answer": answer["seq"], "ack": ack["seq"], "obfuscated": True, "verifiedKey": True}


def observe(*, dtt, paths, args, runtime, runner, rust_repo, stock_seed):
    """Introduce the native helper after the initial import to use a fresh keyed route."""
    exe = Path(runtime["executable"])
    report = {"sourceRevision": runtime["source"]["revision"], "runnerRevision": runner,
              "executableSha256": dtt.file_sha256(exe), "helper": {}}
    with ExitStack() as owned:
        lab = network.acquire(owned, dtt.AMULE_BROWSE_HIGH_ID_NETWORK, rendezvous=True)
        helper = start_reachable(
            owned, dtt=dtt, paths=paths, args=args, lab=lab, stock_seed=stock_seed, report=report["helper"],
        )
        bind = lab.reader_hosts[2]
        reporters = []
        quota = threading.BoundedSemaphore(1)
        for ip in network.acquire_private_peers(owned, 10):
            reporters.append(_start(owned, _SingleCheck(
                ip, {bind}, quota=quota, nodes_contacts=lambda: _contacts(reporters),
                nodes_ids=lambda: [p.node_id for p in reporters],
            )))
        client = client_fixture.start_callback_client(
            owned, dtt=dtt, args=args, rust_repo=rust_repo, exe=exe, bind=bind,
            reporters=reporters, directory=paths.source_artifacts_dir, enabled=True, queued=False,
        )
        client_fixture.address_evidence(client.base, args.api_key, bind)
        for contact in reporters:
            contact.relay = client.peer
        legacy = _start(owned, native.LegacyContact(lab.helpers[0], {bind}))
        legacy.referral = helper
        rest.request_json(client.base, "POST", "/api/v1/kad/operations/bootstrap", args.api_key,
                          {"address": legacy.bind_ip, "port": legacy.udp_port})

        def completed():
            rows = native.load_events(client.diagnostic, client.process.pid)
            proof = request_evidence(rows, client.peer, helper)
            if not proof or sum(p.confirmed for p in reporters) != 1:
                return None
            if "Kad TCP firewall recheck: open" not in client.output.read_text(encoding="utf-8"):
                return None
            return proof

        try:
            report["tcpFirewall"] = rest.wait_for(
                completed, timeout_seconds=105, interval_seconds=1, retry_exceptions=(),
                description="a verified native firewall response and obfuscated TCP callback",
            )
        except rest.WaitDeadlineExceeded as exc:
            rows = native.load_events(client.diagnostic, client.process.pid)
            facts = [(r["seq"], r["body"].get("opcodeName"), r["body"].get("outcome"))
                     for r in rows if r["keys"].get("peer", "").startswith(helper.bind_ip + ":")]
            raise RuntimeError(f"Missing native check, scripted={sum(p.confirmed for p in reporters)}, "
                               f"native={facts[-24:]}") from exc
        rest.request_json(client.base, "POST", "/api/v1/app/shutdown", args.api_key, {"confirmShutdown": True})
        if client.process.wait(timeout=60) != 0:
            raise RuntimeError("Unclean TCP firewall requester shutdown")
    return report
