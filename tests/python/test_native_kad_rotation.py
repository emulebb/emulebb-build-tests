"""Exact source bytes and endpoint ownership for the isolated Kad reader."""

from __future__ import annotations

import socket
import struct
from contextlib import ExitStack

import pytest

from emule_test_harness import amule_client, buddy_callback_probe, kad_nodes, lan_ip_pool
from emule_test_harness.local_kad_peer import LocalKadPeer
from emule_test_harness.native_kad_rotation import (
    ReaderIndex, RotationOffers, RotationPeer, callback_transfer, publication, requester_options, validate_callback,
)

pytestmark = pytest.mark.unit


def _publish(port: int, buddy: bytes = b"1" * 32, publisher: bytes = b"P" * 16) -> bytes:
    def tag(key: int, value: int) -> bytes:
        return struct.pack("<BHBI", 3, 1, key, value)

    return (
        b"T" * 16 + publisher + bytes([6]) + tag(0xFF, 3) + tag(0xFD, 4662)
        + tag(0x02, 4096) + tag(0xFB, 0x0200007F) + tag(0xFA, port)
        + struct.pack("<BHBH", 2, 1, 0xF8, len(buddy)) + buddy
    )


def test_rotation_requires_the_same_source_and_moves_only_observed_bytes() -> None:
    target, ip = b"T" * 16, 0x0200007F
    with ExitStack() as owned:
        peer = LocalKadPeer("127.0.0.1", {"127.0.0.2"})
        owned.callback(peer.close)
        peer._store_source(_publish(4672), "127.0.0.2")
        old = publication(peer, target, (ip, 4672))
        assert old
        assert publication(peer, target, (ip, 4672), previous=old) is None
        peer._store_source(_publish(4673, publisher=b"Q" * 16), "127.0.0.2")
        assert publication(peer, target, (ip, 4673), previous=old) is None
        peer._store_source(_publish(4673, buddy=b"2" * 32), "127.0.0.2")
        assert publication(peer, target, (ip, 4673), previous=old) is None
        peer._store_source(_publish(4673), "127.0.0.2")
        new = publication(peer, target, (ip, 4673), previous=old)
        assert new and new.digest() != old.digest()
        reader = ReaderIndex("127.0.0.1", "127.0.0.2", new)
        owned.callback(reader.close)
        origin = ("127.0.0.2", 4665)
        assert reader._kad_reply(b"\xe4\x44" + _publish(4672), origin) is None
        search = b"\xe4\x34" + target
        assert reader._kad_reply(search + struct.pack("<HQ", 0, 1), origin)[36:] == b""
        assert not reader.returned.is_set()
        assert reader._kad_reply(search + struct.pack("<HQ", 0, 4096), origin)[36:] == new.record
        assert reader.returned.is_set()


@pytest.mark.parametrize("node_only", [False, True])
def test_firewall_referral_cannot_leak_to_a_concurrent_publication_walk(node_only):
    seen = []

    def refer(target):
        seen.append(target)
        return ()

    peer = LocalKadPeer("127.0.0.1", {"127.0.0.1"}, route_referrals=refer, node_only_referrals=node_only)
    try:
        for count, target in ((4, b"S" * 16), (11, b"F" * 16)):
            packet = b"\xe4\x21" + bytes([count]) + target + peer.node_id
            assert peer._kad_reply(packet, ("127.0.0.1", 4672)) == b"\xe4\x29" + target + b"\x00"
        assert seen == ([b"F" * 16] if node_only else [b"S" * 16, b"F" * 16])
    finally:
        peer.close()


def test_recovery_source_requires_the_original_index_entry_and_only_the_confirmed_route() -> None:
    from emule_test_harness.native_kad_recovery import refreshed_source, verify_index_answer

    def direct(*, publisher=b"P" * 16, kind=6, port=4672, options=8, size=4096, stale=False):
        fields = {0xFF: kind, 0xFD: 4662, 0xFC: port, 0x02: size, 0xF3: options}
        if stale:
            fields[0xFA] = 4673
        return b"T" * 16 + publisher + bytes([len(fields)]) + b"".join(
            struct.pack("<BHBI", 3, 1, key, value) for key, value in fields.items()
        )

    with ExitStack() as owned:
        peer = LocalKadPeer("127.0.0.1", {"127.0.0.1"})
        owned.callback(peer.close)
        peer._store_source(_publish(4673), "127.0.0.1")
        old = publication(peer, b"T" * 16, (0x0200007F, 4673))
        assert old is not None
        peer._store_source(direct(publisher=b"Q" * 16, size=1024), "127.0.0.1")
        assert refreshed_source(peer, old, 4662, 4672) is None
        for invalid in (direct(kind=1), direct(port=4673), direct(options=1), direct(size=8192), direct(stale=True)):
            peer._store_source(invalid, "127.0.0.1")
            with pytest.raises(ValueError, match="type-six"):
                refreshed_source(peer, old, 4662, 4672)
        peer._store_source(direct(), "127.0.0.1")
        new = refreshed_source(peer, old, 4662, 4672)
        assert new and new != old.record
        peer.start()
        verify_index_answer("127.0.0.1", peer, old, new)
        with pytest.raises(ValueError, match="search"):
            verify_index_answer("127.0.0.1", peer, old, old.record)


def test_kad_recovery_starts_only_after_a_completed_acknowledged_relay_store():
    from emule_test_harness.native_kad_recovery import confirmed_source

    snapshot = {"itemCount": 1, "activeSourcePublishes": 0, "sourcePublishedTotal": 1, "sourceAckedContactsTotal": 2}

    def observe(**changes):
        return confirmed_source({"runtimeDiagnostics": {"kadPublish": {**snapshot, **changes}}})

    assert observe() == snapshot
    assert observe(activeSourcePublishes=1) is None
    assert observe(itemCount=2) is None
    assert observe(sourcePublishedTotal=0) is None
    assert observe(sourceAckedContactsTotal=0) is None
    with pytest.raises(ValueError, match="counters"):
        observe(sourceAckedContactsTotal=True)


def test_recovery_requires_distinct_helper_confirmation() -> None:
    from emule_test_harness.native_kad_recovery import provisional

    peer = "127.0.3.21:39393"
    recorded = f"recorded Kad UDP firewall packet from {peer} error_code=0 udp_port="
    duplicate = f"ignored unrelated Kad UDP firewall packet from {peer} error_code=0 udp_port=4672"
    trace = [recorded + "14672", recorded + "4672", duplicate]
    assert provisional(trace, None, 4672, 14672) is None
    assert provisional(trace, peer, 4672, 14672)
    assert provisional(trace[:-1], peer, 4672, 14672) is None
    assert provisional(trace, peer + "0", 4672, 14672) is None
    with pytest.raises(ValueError, match="packet order"):
        provisional([*trace[:-1], duplicate + "0"], peer, 4672, 14672)
    with pytest.raises(ValueError, match="One tester"):
        provisional([*trace, f"Kad UDP firewall check completed from {peer}"], peer, 4672, 14672)


def test_rotation_hello_refreshes_only_the_original_owned_kad_endpoint() -> None:
    with ExitStack() as owned:
        sink = owned.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
        sink.bind(("127.0.0.1", 0))
        sink.settimeout(2)
        peer = RotationPeer("127.0.0.1", {"127.0.0.1"}, offers=RotationOffers())
        owned.callback(peer.close)
        with pytest.raises(ValueError):
            peer.send_hello(("192.0.2.1", sink.getsockname()[1]))
        peer.send_hello(sink.getsockname())
        data, source = sink.recvfrom(128)
        assert source == (peer.bind_ip, peer.udp_port)
        assert data == b"\xe4\x11" + peer.node_id + struct.pack("<HBB", peer.tcp_port, 9, 0)


def test_reserve_changes_only_the_buddy_response_port_for_the_same_identity() -> None:
    with ExitStack() as owned:
        offers = RotationOffers()
        peer = RotationPeer("127.0.0.1", {"127.0.0.1"}, offers=offers)
        owned.callback(peer.close)
        offers.first = object()
        offers.first_hello.set()
        offers.buddy_id = b"A" * 16
        assert offers.claim(peer, offers.buddy_id)
        offers.replacement = owned.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
        offers.replacement.bind(("127.0.0.1", 0))
        assert not offers.claim(peer, offers.buddy_id)
        assert peer._advertised_port() == peer.udp_port
        offers.detached.set()
        assert not offers.claim(peer, b"B" * 16)
        assert offers.claim(peer, offers.buddy_id)
        assert peer._advertised_port() == offers.replacement.getsockname()[1] != peer.udp_port
        assert peer._reply_socket(b"\xe4\x34") is peer._udp
        assert not offers.claim(peer, offers.buddy_id)


def test_callback_requires_the_file_buddy_requested_port_and_native_hash() -> None:
    client = b"C" * 16
    packet = buddy_callback_probe.encode_callback_request(
        buddy_id=b"A" * 16, file_hash=b"B" * 16, requester_tcp_port=4662,
    )
    validate_callback(packet, packet, client)
    extended = packet + bytes(4) + b"\x01" + client
    validate_callback(extended, packet, client)
    assert requester_options(packet, stock=True) is None
    assert requester_options(extended, stock=False) == extended[40]
    for message, stock in ((packet, False), (extended, True), (extended[:40] + b"\x00" + client, False)):
        with pytest.raises(ValueError):
            requester_options(message, stock=stock)
    for index in (2, 18, 34, 36, 41):
        changed = bytearray(extended)
        changed[index] ^= 1
        with pytest.raises(ValueError):
            validate_callback(bytes(changed), packet, client)
    with pytest.raises(ValueError):
        validate_callback(packet + bytes(1), packet, client)


@pytest.mark.parametrize("obfuscated", [False, True])
def test_rotation_requires_the_expected_transport_after_the_exact_held_callback(obfuscated):
    from emule_test_harness.native_kad_buddy import OutboundBuddyOffers

    offers = OutboundBuddyOffers()
    offers.buddy_id = b"A" * 16
    file, reader_hash, publisher = b"ABCDEFGHIJKLMNOP", b"0123456789ABCDEF", b"P" * 16
    target = ("198.51.100.7", 45678)
    outgoing, incoming = socket.socketpair()
    with outgoing, incoming:
        incoming.settimeout(2)
        offers._reserved_socket = outgoing
        credentials = b"\x01" + reader_hash if obfuscated else b""
        relay = offers.relay(file, target, credentials=credentials)
        size = 55 if obfuscated else 38
        assert len(relay) == size
        data = b""
        while len(data) < size + 6:
            part = incoming.recv(size + 6 - len(data))
            assert part
            data += part
        assert data == b"\xc5" + struct.pack("<IB", size + 1, 0x99) + relay
        assert relay == (
            offers.buddy_id + b"DCBAHGFELKJIPONM" + socket.inet_aton(target[0])[::-1]
            + struct.pack("<H", target[1]) + credentials
        )
        with pytest.raises(ValueError):
            offers.relay(file, target, credentials=bytes(16))
    endpoint = "198.51.100.7:45678"
    buddy = "198.51.100.2:5000"

    def packet(seq, name, direction, data):
        return {
            "seq": seq, "family": "ed2k_tcp", "event": "packet", "keys": {"peer": buddy if seq == 1 else endpoint},
            "body": {
                "flow": "kad_buddy" if seq == 1 else "listener", "direction": direction,
                "opcodeName": "OP_" + name, "payloadHex": data.hex(),
                "outcome": "accepted" if direction == "recv" else "send_succeeded",
                "obfuscated": obfuscated and seq > 1,
                "transportMode": "obfuscated" if obfuscated and seq > 1 else "plaintext",
            },
        }

    events = [
        packet(1, "CALLBACK", "recv", relay), packet(2, "HELLO", "send", b"\x10" + publisher),
        packet(3, "HELLOANSWER", "recv", reader_hash), packet(4, "REQUESTPARTS", "recv", file),
        packet(5, "COMPRESSEDPART", "send", file),
    ]

    def proof(trace):
        return callback_transfer(
            trace, relay=buddy, forwarded=relay, reader=endpoint, reader_hash=reader_hash,
            publisher_hash=publisher, target_hash=file.hex(), obfuscated=obfuscated,
        )

    assert proof(events)["orderedSequences"] == {"relay": 1, "hello": 2, "answer": 3, "request": 4, "payload": 5}
    assert proof(events)["tcpObfuscated"] is obfuscated
    for step in range(5):
        with pytest.raises(ValueError):
            proof(events[:step] + events[step + 1:])
    for index, key, value in (
        (0, "payloadHex", relay[:-1].hex()), (1, "obfuscated", not obfuscated), (2, "payloadHex", publisher.hex()),
        (3, "direction", "send"), (4, "payloadHex", reader_hash.hex()),
        (4, "transportMode", "plaintext" if obfuscated else "obfuscated"),
    ):
        changed = events.copy()
        changed[index] = {**events[index], "body": {**events[index]["body"], key: value}}
        with pytest.raises(ValueError):
            proof(changed)


def test_reader_has_one_local_bootstrap_and_no_source_link_hint(tmp_path) -> None:
    seed = kad_nodes.BootstrapContact("198.51.100.230", 4672, 4662)
    config = tmp_path / "config"
    config.mkdir()
    options = dict(
        config_dir=config, incoming_dir=tmp_path / "incoming", temp_dir=tmp_path / "tmp",
        shared_dir=tmp_path / "share", nick="local", tcp_port=4662, udp_port=4672,
        ec_port=4712, ec_password="fixture", local_kad_seed=(seed.ip, 8080),
    )
    with pytest.raises(ValueError):
        amule_client.configure_profile(**options)
    for invalid in ([], [b"A"], [bytes(16), bytes(16)]):
        with pytest.raises(ValueError):
            kad_nodes.encode_nodes_dat([seed], node_ids=invalid)
    nodes = kad_nodes.encode_nodes_dat([seed], node_ids=[b"A" * 16])
    assert nodes[12:28] == b"A" * 16
    (config / "nodes.dat").write_bytes(nodes)
    amule_client.configure_profile(**options)
    text = (config / "amule.conf").read_text(encoding="utf-8")
    assert "ConnectToKad=1\nKadNodesUrl=http://198.51.100.230:8080/nodes.dat" in text
    assert "sources" not in amule_client.file_link("file", 4096, "A" * 32)


def test_reader_aliases_remain_local_host_routes(monkeypatch) -> None:
    monkeypatch.setattr(lan_ip_pool, "resolve_interface_index", lambda _address: 28)
    monkeypatch.setattr(lan_ip_pool, "_assigned_ips", lambda _interface: set())
    commands = []
    monkeypatch.setattr(lan_ip_pool, "_powershell", lambda command: commands.append(command) or "1")
    checked = []
    monkeypatch.setattr(lan_ip_pool, "_is_free", lambda ip: checked.append(ip) or True)
    from emule_test_harness import ed2k_server, native_kad_network

    monkeypatch.setattr(ed2k_server, "resolve_managed_server_windows_route", lambda: ("172.17.128.9", "172.17.128.1"))
    with ExitStack() as owned:
        offers = native_kad_network.acquire(owned, "198.51.100.0/24")
        publisher = offers.daemon
        assert len(offers.reporters) == 10
        assert all(host.startswith("172.17.128.") for host in offers.reporters)
        assert offers.helpers == ["172.17.128.211", "192.0.2.211"]
        assert checked == [offers.helpers[0], *offers.reporters]
        assert len(offers.reader_hosts) == 4
        assert len({publisher, *offers.reporters, *offers.reader_hosts, *offers.helpers}) == 17
    checked.clear()
    with ExitStack() as owned:
        helpers = native_kad_network.acquire_private_peers(owned, 10)
        assert len(set(helpers)) == 10
        assert helpers == checked
        assert all(host.startswith("172.17.128.") for host in helpers)
    monkeypatch.setattr(ed2k_server, "resolve_managed_server_windows_route", lambda: ("192.0.2.2", "192.0.2.1"))
    with ExitStack() as owned, pytest.raises(RuntimeError, match="private Windows/WSL bridge"):
        native_kad_network.acquire_private_peers(owned, 10)
    with lan_ip_pool.LanIpPool("172.17.128.1", prefix_length=32, candidate_network="198.51.100.0/24") as pool:
        assert pool.acquire(2, probe_lan=False) == ["198.51.100.211", "198.51.100.212"]
    assert all("Test-Connection" not in command for command in commands)
    for prefix, network in [(24, "198.51.100.0/24"), (32, "10.0.0.0/24")]:
        invalid = lan_ip_pool.LanIpPool("172.17.128.1", prefix_length=prefix, candidate_network=network)
        with pytest.raises(ValueError):
            invalid.acquire(1, probe_lan=False)
