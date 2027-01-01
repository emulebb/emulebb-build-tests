"""Require independent proof of the held link, signalling, transfer and release."""

import socket
import struct

import pytest

from emule_test_harness import ed2k_wire, native_kad_network as network, native_kad_rendezvous as proof
from emule_test_harness.native_kad_interop import NativeKadPeer

TARGET = NativeKadPeer("198.51.100.2", 5002, 6002, bytes(range(16)), bytes(range(32, 48)))
READER = NativeKadPeer("198.51.100.3", 5203, 6203, bytes(range(16, 32)), bytes(range(64, 80)))
RELAY = NativeKadPeer("198.51.100.4", 5404, 6404, proof.relay_node_id(), bytes(range(96, 112)))
CONTROL = "192.0.2.5"
DIGEST = bytes(range(128, 144))


def test_reachability_reporter_refuses_another_route_or_stale_identity(monkeypatch):
    helper = object.__new__(proof.ReachabilityReporter)
    helper.relay = RELAY
    calls = []
    monkeypatch.setattr(helper, "check_tcp", calls.append)
    source = RELAY.bind_ip, RELAY.udp_port
    # The profile stores 60..6f. Native Kad writes each UInt32 little-endian.
    request = bytes.fromhex("e453 1c15 63626160 67666564 6b6a6968 6f6e6d6c 03")
    assert helper._kad_reply(request, (READER.bind_ip, RELAY.udp_port)) is None
    assert helper._kad_reply(request, (RELAY.bind_ip, TARGET.udp_port)) is None
    for bad in (request[:-1], request + b"\0", request[:4] + READER.user_hash + request[-1:],
                request[:4] + RELAY.user_hash + request[-1:],
                request[:2] + struct.pack("<H", READER.tcp_port) + request[4:]):
        assert helper._kad_reply(bad, source) is None
    assert not calls and not helper.confirmed
    reply = b"\xe4\x58" + socket.inet_aton(RELAY.bind_ip)[::-1]
    assert helper._kad_reply(request, source) == helper._kad_reply(request, source) == reply
    assert calls == [RELAY] and helper.confirmed


def test_only_the_native_buddy_lookup_refers_the_relay():
    link = proof.BuddyWaiter(RELAY)
    assert not link.referral(TARGET, TARGET.node_id)
    assert not link.referral(TARGET, DIGEST)
    assert not link.referred.is_set()
    assert link.referral(TARGET, bytes(255 ^ byte for byte in TARGET.node_id)) == (RELAY,)
    assert link.referred.is_set()


def test_mixed_targets_refer_one_relay_from_separate_native_profiles(tmp_path, monkeypatch):
    from types import SimpleNamespace

    hosts = [f"198.51.100.{i}" for i in range(10, 16)]
    helpers = [f"192.0.2.{i}" for i in range(10, 15)]
    lab = network.NativeKadNetwork(RELAY.bind_ip, [], hosts, helpers)
    profiles = {}
    seen = []

    def start(owned, *, identity, buddy, callback_share, hosts, **options):
        assert buddy.mixed and buddy.relay == RELAY
        assert (callback_share / proof.FILE_NAME).read_bytes() == proof.PAYLOAD
        profiles[identity] = (set(hosts), callback_share)
        buddy.referred.set()
        buddy.control, buddy.ec_port = "local", 4210
        return proof.native_kad_interop.helper_node_id(identity, shared_relay=buddy.relay)

    monkeypatch.setattr(proof.native_kad_interop, "start_native_helper", start)
    monkeypatch.setattr(proof, "wait_for_stock_target", lambda waiter, *_: waiter)
    monkeypatch.setattr(proof.amule_client, "wait_for_shared_file_hash",
                        lambda *a, **kw: {"hash": proof._md4_digest(proof.PAYLOAD).hex()})
    monkeypatch.setattr(proof.rest, "wait_for", lambda check, **kw: check())
    monkeypatch.setattr(proof, "serving", lambda base, key, count: seen.append(count) or {"active": count})
    monkeypatch.setattr(proof.BuddyWaiter, "command", lambda _, key, command:
                        "Buddies Connected: 1" if command == "statistics" else "with LowID\nKad: Connected (firewalled)")
    args = dict(dtt=None, owned=None, paths=SimpleNamespace(source_artifacts_dir=tmp_path), lab=lab,
                relay=RELAY, base="base", args=SimpleNamespace(api_key="key"), mixed=True)
    stock, _ = proof.acquire_target(**args, report={}, stock_seed=tmp_path)
    target, _ = proof.acquire_target(**args, report={})
    assert seen == [2, 2]
    assert stock[4:] != target[4:] and stock[:4] == target[:4] == bytes(255 ^ b for b in RELAY.node_id[:4])
    assert target == proof.native_kad_interop.helper_node_id("amule")
    stock_hosts, stock_share = profiles["stock_emule"]
    amule_hosts, amule_share = profiles["amule"]
    assert stock_share != amule_share and stock_hosts.isdisjoint(amule_hosts)
    assert {hosts[2], RELAY.bind_ip, *helpers[:2]}.isdisjoint(stock_hosts | amule_hosts)


def test_legacy_source_has_no_direct_or_transport_hint_and_uses_two_address_orders():
    entry = proof.source_entry(TARGET, RELAY, DIGEST, len(proof.PAYLOAD))
    tags = {name: value for name, value, _ in ed2k_wire.decode_tag_sequence(entry.record[17:], entry.record[16])}
    assert len(tags) == 9
    assert (tags[0xFF], tags[0xFD], tags[0xFC], tags[0xF3]) == (3, TARGET.tcp_port, TARGET.udp_port, 1)
    assert int(tags[0xFE]).to_bytes(4, "big") == socket.inet_aton(TARGET.bind_ip)
    assert int(tags[0xFB]).to_bytes(4, "little") == socket.inet_aton(RELAY.bind_ip)
    assert tags[0xFA] == RELAY.udp_port
    assert tags[0xF8] == "fcfdfefff8f9fafbf4f5f6f7f0f1f2f3"
    assert entry.record[:4] == TARGET.user_hash[:4][::-1]
    assert entry.target[:4] == DIGEST[:4][::-1]


def test_wait_for_both_ends_of_the_same_buddy_attachment(monkeypatch):
    from types import SimpleNamespace

    polls = iter([None, {"active": 1}, {"active": 1}, None, {"active": 1}, {"active": 1}, {"active": 1}])
    counts = iter([0, 1, 1, 2])
    waiter = SimpleNamespace(mixed=False, command=lambda *_: f"Buddies Connected: {next(counts)}")
    monkeypatch.setattr(proof, "serving", lambda *_: next(polls))
    assert proof.connected_buddy(waiter, "base", "key") is None
    assert proof.connected_buddy(waiter, "base", "key") is None
    assert proof.connected_buddy(waiter, "base", "key") is None
    assert proof.connected_buddy(waiter, "base", "key") == {"active": 1}
    with pytest.raises(ValueError, match="changed Buddy"):
        proof.connected_buddy(waiter, "base", "key")


def test_native_offer_proves_both_identities_and_only_external_transports():
    def frame(seq, opcode, host, options):
        data = b"\xe4" + bytes([opcode]) + bytes(x ^ 255 for x in TARGET.node_id)
        data += proof.wire_id(host.user_hash, "peer") + struct.pack("<HB", host.tcp_port, options)
        return {
            "family": "kad_udp", "event": "packet", "seq": seq, "keys": {"peer": TARGET.udp},
            "body": {
                "opcodeName": "KADEMLIA_FINDBUDDY_" + ("REQ" if opcode == 0x51 else "RES"),
                "direction": "recv" if opcode == 0x51 else "send",
                "outcome": "accepted" if opcode == 0x51 else "send_succeeded", "decodedHex": data.hex(),
            },
        }

    def check(rows):
        return proof.attachment_proof(rows, target=TARGET, relay=RELAY, before=3)

    request, reply = frame(1, 0x51, TARGET, 0xC1), frame(2, 0x5A, RELAY, 1)
    assert check([request, reply])["servedOptions"] == 0xC1
    for rows in (
        [reply], [request], [request, frame(3, 0x5A, RELAY, 1)], [request, frame(2, 0x5A, RELAY, 0xC1)],
        [frame(1, 0x51, READER, 0x81), reply], [frame(1, 0x51, TARGET, 1), reply],
    ):
        with pytest.raises(ValueError):
            check(rows)


def test_both_native_clients_must_confirm_the_rendezvous():
    served = "Rendezvous Received: 2\nRendezvous Accepted: 1\nRendezvous Connected: 1\n"
    sender = "Requested Rendezvous Sent: 2\nRequested Rendezvous Connected: 1\nRequested Rendezvous Fallback Dials: 0"
    assert proof.endpoint_proof(served, sender)["targetConnected"] == 1
    for invalid in [served + served, served.replace("Connected: 1", "Connected: 0"), served.replace("Received: 2", "Received: 3")]:
        with pytest.raises(ValueError):
            proof.endpoint_proof(invalid, sender)
    with pytest.raises(ValueError):
        proof.endpoint_proof(served, sender.replace("Connected: 1", "Connected: 0"))
    assert proof.low_id_status("with LowID\nKad: Connected (firewalled)")["kadFirewalled"]
    assert proof.low_id_status("with LowID") is None
    with pytest.raises(ValueError):
        proof.low_id_status("with HighID\nKad: Connected (firewalled)")


def signal():
    def row(seq, opcode, payload, ip, kind="ed2k_tcp"):
        return {
            "family": kind, "event": "packet", "keys": {"peer": ip}, "seq": seq,
            "body": {"opcodeName": opcode, "direction": "send" if seq == 3 else "recv",
                     "outcome": "send_succeeded" if seq == 3 else "accepted", "obfuscated": kind == "ed2k_tcp",
                     "payloadHex": payload.hex()},
        }
    hello = b"\x10" + TARGET.user_hash + struct.pack("<IH", 7, TARGET.tcp_port)
    shared = bytes(16) + b"\xa0" + READER.user_hash + b"\xc1" + DIGEST
    request = bytes(x ^ 255 for x in TARGET.node_id) + shared + bytes(6) + b"\x02"
    forwarded = socket.inet_aton(READER.bind_ip) + struct.pack("<H", READER.udp_port) + shared + bytes(6) + b"\x02"
    socket_id = f"{TARGET.bind_ip}:47056"
    return [
        row(1, "OP_HELLO", hello, socket_id),
        row(2, "OP_REASKCALLBACKUDP", request, READER.udp, "ed2k_client_udp"),
        row(3, "OP_REASKCALLBACKTCP", forwarded, socket_id),
    ]


def test_relay_matches_the_live_owner_and_excludes_file_traffic():
    def check(rows):
        return proof.signal_proof(rows, target=TARGET, reader=READER, digest=DIGEST)

    assert check(signal())["writes"] == [3]
    assert check(signal())["obfuscatedLink"] is True
    assert check(signal())["obfuscatedRequests"] == [False]
    rows = signal()
    request = rows[1]["body"]
    request["payloadHex"] = proof.buddy_id(TARGET).hex() + request["payloadHex"][32:]
    with pytest.raises(ValueError, match="Mismatched rendezvous request"):
        check(rows)
    for i in (0, 2):
        rows = signal()
        rows[i]["body"]["obfuscated"] = False
        with pytest.raises(ValueError):
            check(rows)
    for i in range(3):
        rows = signal()
        rows[i]["keys"]["peer"] = "198.51.100.7:64333"
        with pytest.raises(ValueError):
            check(rows)
        rows = signal()
        rows[i]["body"]["payloadHex"] = rows[i]["body"]["payloadHex"][2:]
        with pytest.raises(ValueError):
            check(rows)
    for op in ["OP_REQUESTPARTS", "OP_COMPRESSEDPART", "OP_SENDINGPART_I64"]:
        with pytest.raises(ValueError):
            check([*signal(), {"family": "ed2k_tcp", "event": "packet", "body": {"opcodeName": op}, "keys": {}}])


def test_only_independent_bidirectional_peer_udp_has_the_payload_budget():
    def beacons(peer):
        return [f"{peer.bind_ip}\t{CONTROL}\t1000\t1001\t22\t\t{x.hex()}" for x in (b"callback-start", b"callback-end")]

    start, end = beacons(READER)
    start_host, end_host = beacons(TARGET)
    host = [start_host, f"{RELAY.bind_ip}\t{TARGET.bind_ip}\t\t\t\t90\t", end_host]
    request = f"{READER.bind_ip}\t{RELAY.bind_ip}\t6203\t6404\t82\t\t00"
    upload = f"{TARGET.bind_ip}\t{READER.bind_ip}\t6002\t6203\t1032\t\t00"
    reply = f"{READER.bind_ip}\t{TARGET.bind_ip}\t6203\t6002\t12\t\t00"
    rows = [start, request, reply, *([upload] * 256), end]

    def check(lines, local=host):
        return proof.traffic_proof("\n".join(lines), "\n".join(local), target=TARGET, reader=READER,
                                   relay=RELAY, control=CONTROL)

    assert check(rows)["nativeUploadUdpBytes"] == len(proof.PAYLOAD)
    assert check(rows)["rustTransportBytes"] == 164
    for i in (0, 1, 2, 3, len(rows) - 1):
        with pytest.raises(ValueError):
            check(rows[:i] + rows[i + 1:])
    for bad in (host[1:], host[:-1], [start, *host[1:]], [start_host, end_host],
                [start_host, request, end_host], [start_host, host[1].replace("90", "140000"), end_host]):
        with pytest.raises(ValueError):
            check(rows, bad)
    for bad in [host[1], host[1].replace(RELAY.bind_ip, READER.bind_ip)]:
        with pytest.raises(ValueError):
            check([*rows[:-1], bad, end])


def test_reader_bridge_is_limited_to_its_exact_linux_host_and_test_aliases(monkeypatch):
    from emule_test_harness import rust_ed2k

    monkeypatch.setattr(rust_ed2k, "wsl_ipv4_address", lambda distro: "172.16.0.2")
    monkeypatch.setattr(network, "_private_bridge", lambda: "172.16.0.1")
    monkeypatch.setattr(network.ed2k_server, "resolve_route_bind_ip", lambda *_: "172.16.0.1")
    checks = []
    monkeypatch.setattr(network.ReaderBridge, "probe", lambda self: checks.append(self.reader))
    bridge = network.reader_bridge("198.51.100.16")
    assert checks == ["172.16.0.2"]
    for address, port in (("127.0.0.1", 1234), ("8.8.8.8", 2000), ("192.0.2.3", 999), ("198.51.100.3", 65536)):
        with pytest.raises(ValueError):
            bridge.command((address, port), "probe")
    with pytest.raises(ValueError):
        network._guest_check(bridge.reader, CONTROL, 5000, "unknown", [])
    assert "emule_test_harness.native_kad_network" in bridge.command((CONTROL, 2000), "callback-end")
    monkeypatch.setattr(network.ed2k_server, "resolve_route_bind_ip", lambda *_: "172.16.0.3")
    with pytest.raises(ValueError):
        network.reader_bridge("198.51.100.16")


def test_linux_reader_ports_reserve_server_udp_and_avoid_overlap():
    ports = network._linux_ports("127.0.0.1", (5001, 5050))
    assert len({*ports.values(), ports["client2_tcp"] + 3}) == 4
    assert 20_000 <= ports["client2_tcp"] < 40_000
    assert all(abs(ports["client2_udp"] - value) > 32 for value in (5001, 5050, ports["client2_tcp"] + 3))


def test_auxiliary_port_conflict_never_accepts_the_tcp_candidate(monkeypatch):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as held:
        held.bind(("127.0.0.1", 0))
        candidate = held.getsockname()[1] - 3
        monkeypatch.setattr(network.random, "sample", lambda ports, count: [candidate])
        with pytest.raises(RuntimeError, match="Cannot isolate"):
            network._linux_ports("127.0.0.1", ())
