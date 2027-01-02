"""Reject incomplete automatic-port restart observations without starting a network."""

import socket
import sqlite3
import time
from contextlib import closing, nullcontext
from types import SimpleNamespace

import pytest

from emule_test_harness import port_restart as restart


def _events(boot, marker, router="original"):
    rows = []

    def record(method, protocol="", external=0, internal=0, owner="", result=0):
        rows.append({"method": method, "protocol": protocol, "external": external, "internal": internal,
                     "marker": owner, "result": result, "uuid": router})

    for method in ("M-SEARCH", "GetStatusInfo", "GetExternalIPAddress"):
        record(method)
    if boot.name == "occupied":
        record(restart.LOOKUP, "TCP", 41328, 4662, "changed-router")
    for protocol, external, internal in (("TCP", boot.port, 4662), ("UDP", 4672, 4672)):
        if protocol == "TCP" and boot.name not in ("clean", "abrupt"):
            record(restart.LOOKUP, protocol, 4662, 4662, "foreign")
            record(restart.RESERVE, protocol, external, internal, marker)
        else:
            record(restart.LOOKUP, protocol, external, result=714)
            record(restart.ADD, protocol, external, internal, marker)
        record(restart.LOOKUP, protocol, external, internal, marker)
    if not boot.kill:
        for protocol, external, internal in (("TCP", boot.port, 4662), ("UDP", 4672, 4672)):
            record(restart.LOOKUP, protocol, external, internal, marker)
            record(restart.DELETE, protocol, external, internal, marker)
    return rows


def test_each_restart_has_a_fresh_grant_and_the_right_fallback():
    grants = []
    for boot in restart.BOOTS:
        router = "changed" if boot.name in ("changed-router", "occupied") else "original"
        grant = restart._grants(boot, _events(boot, boot.name, router), grants)
        grants.append(grant)
    assert [b.port for b in restart.BOOTS] == [41327, 41327, 41327, 41328, 41329]
    assert [b.name for b in restart.BOOTS if b.kill] == ["clean", "changed-router"]


@pytest.mark.parametrize("mutation", [
    "discovery", "same-owner", "ordinary-selection", "wrong-listener", "stale-readback", "new-router", "delete",
])
def test_cached_port_requires_discovery_inspection_and_readback(mutation):
    boot = restart.BOOTS[1]
    rows = _events(boot, "new")
    if mutation == "discovery":
        rows.pop(0)
    elif mutation == "same-owner":
        rows = _events(boot, "previous")
    elif mutation == "ordinary-selection":
        rows[3]["external"] = 4662
    elif mutation == "wrong-listener":
        rows[4]["internal"] = 41327
    elif mutation == "stale-readback":
        rows[5]["marker"] = "previous"
    elif mutation == "new-router":
        rows = _events(boot, "new", "different")
    else:
        rows.append({**rows[4], "method": restart.DELETE})
    with pytest.raises(ValueError):
        restart._grants(boot, rows, [{"router": "original", "marker": "previous"}])


def test_occupied_preference_does_not_authorize_an_old_grant():
    boot = restart.BOOTS[-1]
    previous = [{"router": "original", "marker": "changed-router"}]
    rows = _events(boot, "new")
    rows[-3].update(external=41328, marker="changed-router")
    with pytest.raises(ValueError):
        restart._grants(boot, rows, previous)
    rows = _events(boot, "new")
    rows.pop(3)
    with pytest.raises(ValueError):
        restart._grants(boot, rows, previous)


def _trace():
    daemon = restart.native.NativeKadPeer("192.0.2.90", 41327, 4672, b"", bytes(range(16)))
    helpers, records = {}, []

    def event(peer, family, name, direction, **fields):
        body = {"flow": "listener", "opcodeName": name, "direction": direction,
                "outcome": "accepted" if direction == "recv" else "send_succeeded", **fields}
        records.append({"family": family, "event": "state" if direction == "meta" else "packet",
                        "seq": len(records) + 1, "keys": {"peer": peer}, "body": body})

    for i in range(2):
        host = restart.REPORTERS[i]
        peer = f"{host}:54001"
        helper = SimpleNamespace(udp_port=50211, node_id=bytes([i + 1]) * 16, confirmed=True)
        helpers[host] = helper
        request = b"\xe4\x53" + (41327).to_bytes(2, "little") + restart.wire_id(daemon.user_hash, "test") + b"\x00"
        event(f"{host}:50211", "kad_udp", "KADEMLIA2_FIREWALLED2_REQ", "send",
              transportMode="receiver_verify_key", rawObfuscated=True, decodedHex=request.hex())
        event(peer, "ed2k_tcp", "OP_HELLO", "recv", payloadHex="10" + helper.node_id.hex())
        event(peer, "ed2k_tcp", "OP_HELLOANSWER", "send",
              payloadHex=(daemon.user_hash + socket.inet_aton(daemon.bind_ip) + request[2:4]).hex())
        event(peer, "ed2k_tcp", "OP_KAD_FWTCPCHECK_ACK", "recv", clearFrameHex="c501000000a8")
        event(peer, "ed2k_tcp", None, "meta", phase="kad_firewall_tcp_ack", note="received=true accepted=true")
        event(f"{host}:50211", "kad_udp", "KADEMLIA2_FIREWALLED_RES", "recv", receiverVerifyKeyValid=True,
              decodedHex=(b"\xe4\x58" + socket.inet_aton(daemon.bind_ip)[::-1]).hex())
    return records, helpers, daemon


def test_two_accepted_callbacks_are_required_on_each_new_run():
    rows, helpers, daemon = _trace()
    assert restart._callbacks(rows[:6], helpers, daemon) is None
    assert [proof["accepted"] for proof in restart._callbacks(rows, helpers, daemon)] == [5, 11]
    rows[-2]["body"]["note"] = "received=true accepted=false"
    assert restart._callbacks(rows, helpers, daemon) is None


@pytest.mark.parametrize("index, key, value", [
    (0, "transportMode", "plaintext"), (0, "rawObfuscated", False), (0, "decodedHex", "e453"),
    (1, "payloadHex", "10"), (2, "payloadHex", "00"), (3, "clearFrameHex", "c502000000a800"),
    (5, "receiverVerifyKeyValid", False), (5, "decodedHex", "e45800000000"),
])
def test_tcp_confirmation_is_bound_to_the_authenticated_request_and_listener(index, key, value):
    rows, helpers, daemon = _trace()
    rows[index]["body"][key] = value
    with pytest.raises(ValueError):
        restart._callbacks(rows, helpers, daemon)


def test_replay_or_wrong_ack_session_cannot_confirm_the_port():
    rows, helpers, daemon = _trace()
    with pytest.raises(ValueError):
        restart._callbacks(rows[:6] * 2, helpers, daemon)
    rows[3]["keys"]["peer"] = "192.0.2.99:61000"
    with pytest.raises(ValueError):
        restart._callbacks(rows, helpers, daemon)


def test_reader_requires_the_complete_exact_shared_file():
    data = restart.PAYLOAD
    digest = restart._md4_digest(data).hex()
    assert restart._payload_proof(data, digest)["verifiedBytes"] == len(data) > 0
    for invalid in (None, b"", data[:-1], bytes(len(data))):
        with pytest.raises(ValueError):
            restart._payload_proof(invalid, digest)
    with pytest.raises(ValueError):
        restart._payload_proof(data, "00" * 16)


def test_reader_dials_the_cached_port_and_requires_both_translation_legs(monkeypatch):
    identity = bytes(range(16))
    digest = restart._md4_digest(restart.PAYLOAD).hex()
    endpoint = ("192.0.2.12", 41327)
    wire = restart.wire
    hello = wire.peer_hello_payload(identity, 42, 41327, ((wire.CT_EMULE_UDPPORTS, (4672 << 16) | 4672),))

    def connect(host, port, *, source_host, **options):
        assert (host, port) == endpoint and source_host == restart.READER
        return nullcontext(SimpleNamespace(
            transcript=[wire.Ed2kFrame(wire.PROTO_EDONKEY, wire.OP_HELLOANSWER, hello[1:]).evidence("recv")],
            start_upload=lambda file_hash: file_hash == digest,
            request_range=lambda file_hash, start, end: restart.PAYLOAD[start:end],
        ))

    monkeypatch.setattr(restart, "Ed2kFilePeerObserver", connect)
    measured = {"tcp_lan_in": 101, "tcp_lan_out": 4200, "tcp_wan_in_41327": 101, "tcp_wan_out_41327": 4200}
    for missing in (None, *measured):
        before = dict.fromkeys(measured, 0)
        if missing:
            before[missing] = measured[missing]
        router = SimpleNamespace(counters=iter([before, measured]).__next__)
        if missing:
            with pytest.raises(ValueError):
                restart._download(router, endpoint, identity, digest)
        else:
            assert restart._download(router, endpoint, identity, digest)["destination"] == list(endpoint)


def _reader_row(i):
    return {"readerHash": "a" * 32, "boot": restart.BOOTS[i].name, "destination": ["93.184.216.34", 41327],
            "queuedBeforeBoot": i != 0, "sourceReplies": 0, "verifiedBytes": 4096,
            "fileHash": str(i) * 32, "sha256": str(i) * 64, "linkSha256": str(i + 3) * 64,
            **({"nextLinkSha256": str(i + 4) * 64} if i < 2 else {})}


@pytest.mark.parametrize("key,value", [
    ("destination", ["93.184.216.34", 41328]), ("sourceReplies", 1),
    ("verifiedBytes", 4095), ("queuedBeforeBoot", False),
])
def test_restart_needs_original_endpoint_and_no_rediscovery(key, value):
    row = _reader_row(1)
    row[key] = value
    reader = SimpleNamespace(transfer=lambda *_: row)
    gateway = SimpleNamespace(wan="93.184.216.34", counters=lambda: {})
    with pytest.raises(ValueError, match="without rediscovery"):
        restart._native_block(reader, gateway, restart.BOOTS[1], (gateway.wan, 41327))
    with pytest.raises(ValueError, match="eligible"):
        restart._native_block(reader, gateway, restart.BOOTS[3], (gateway.wan, 41328))


def test_same_reader_must_finish_distinct_work_across_both_restarts():
    rows = [_reader_row(i) for i in range(3)]
    restart._reader_history(rows)
    for changed in (rows[:2], rows[::-1], [*rows[:2], dict(rows[2], readerHash="b" * 32)],
                    [*rows[:2], dict(rows[2], fileHash=rows[0]["fileHash"])],
                    [*rows[:2], dict(rows[2], linkSha256="0" * 64)],
                    [*rows[:2], dict(rows[2], nextLinkSha256="3" * 64)],
                    [*rows[:2], dict(rows[2], sha256=rows[0]["sha256"])]):
        with pytest.raises(ValueError, match="same reader"):
            restart._reader_history(changed)


def test_native_reader_requires_its_own_wire_bytes_on_only_the_original_port():
    def read(boot, cached):
        assert boot == "abrupt" and cached == ("93.184.216.34", 41327)
        return _reader_row(2)

    reader = SimpleNamespace(transfer=read)
    counters = {"tcp_native_lan_in": 60, "tcp_native_lan_out": 4200, "tcp_native_wan_in_41327": 60,
                "tcp_native_wan_out_41327": 4200, "tcp_native_wan_in_41328": 0}
    for key in (None, *counters):
        before = dict.fromkeys(counters, 60)
        after = {name: before[name] + value for name, value in counters.items()}
        if key:
            after[key] = before[key] + (40 if key.endswith("41328") else 0)
        # Scripted traffic, even a complete block, cannot replace the selected reader's packets.
        before["tcp_lan_out"] = 0
        after["tcp_lan_out"] = 8192
        router = SimpleNamespace(wan="93.184.216.34", counters=iter([before, after]).__next__)
        if key:
            with pytest.raises(ValueError, match="traffic|different"):
                restart._native_block(reader, router, restart.BOOTS[2], (router.wan, 41327))
        else:
            row = restart._native_block(reader, router, restart.BOOTS[2], (router.wan, 41327))
            assert row["ipBytes"] == {k: v for k, v in counters.items() if v}
            assert row["boot"] == "abrupt" and row["elapsedSeconds"] >= 0


def test_publication_needs_matching_server_and_router_observations():
    local, wan = "192.0.2.19", "198.51.100.27"
    nat = {"backend": "upnp", "protocol": "upnp_igd", "igdIp": None, "mappings": [],
           "gateway": {"localIp": local, "externalIp": wan}}
    authority = {"publicIp": wan, "source": "ed2k_server"}
    network = {"egress": {"ed2kServer": authority, "stun": None}, "ed2kServerVerdict": "high_id", "endpoints": []}
    for role, transport, port, public in (("ed2k_peer_tcp", "tcp", 4662, 41327), ("kad_udp", "udp", 4672, 4672)):
        internal, external = f"{local}:{port}", f"{wan}:{public}"
        nat["mappings"].append({"backend": "upnp", "protocol": transport,
                                "localAddr": internal, "externalAddr": external})
        network["endpoints"].append({"role": role, "localAddress": internal, "advertisedPort": public,
                                     "gatewayGrant": {"backend": "upnp", "externalAddress": external}})
    restart._publication(nat, network, local, wan, 41327)
    for target, key, value in (
        (authority, "publicIp", local), (nat, "igdIp", local), (network["egress"], "stun", authority),
        (network["endpoints"][0], "advertisedPort", 4662), (network["endpoints"][0], "gatewayGrant", None),
        (nat["mappings"][0], "externalAddr", f"{wan}:4662"), (nat["gateway"], "localIp", wan),
    ):
        old, target[key] = target[key], value
        with pytest.raises(ValueError):
            restart._publication(nat, network, local, wan, 41327)
        target[key] = old


def test_only_a_committed_tcp_hint_can_authorize_the_crash_boundary(tmp_path):
    path = tmp_path / "fixture.db"
    with closing(sqlite3.connect(path)) as db:
        db.execute("PRAGMA journal_mode=WAL")
        db.execute("CREATE TABLE nat_port_hints(transport,scope_sha256,external_port,verified_at_s)")
        now = int(time.time())
        db.execute("INSERT INTO nat_port_hints VALUES ('udp',?,4672,?)", (bytes(32), now))
        db.commit()
        db.execute("INSERT INTO nat_port_hints VALUES ('tcp',?,41327,?)", (bytes(32), now))
        assert restart._hint(path) is None
        db.commit()
        assert restart._hint(path) == {"scope": bytes(32).hex(), "port": 41327, "verifiedAt": now}
        db.execute("UPDATE nat_port_hints SET verified_at_s = ?", (now - 86401,))
        db.commit()
        with pytest.raises(ValueError):
            restart._hint(path)


def test_profile_keeps_the_seed_and_uses_only_automatic_upnp(monkeypatch, tmp_path):
    values = {}
    seed = restart.kad_nodes.BootstrapContact(restart.REPORTERS[0], 51000, 51001)
    monkeypatch.setattr(restart.rust_client, "write_rust_profile", lambda path, **kw: values.update(kw))
    monkeypatch.setattr(restart.rust_metadata, "seed_local_user_hash", lambda *args: None)
    monkeypatch.setattr(restart, "_hint", lambda db: None)
    restart._profile({"rust": tmp_path, "openapi": tmp_path}, tmp_path, "192.0.2.23", seed, "test", bytes(16))
    assert values["rest_addr"] == "127.0.0.1" and values["local_only_discovery"] and values["local_kad_seed"] == seed
    settings = values["settings"]
    assert settings["network.kadEnabled"] and settings["network.ed2kEnabled"]
    assert not settings["network.publicStun"] and not settings["network.autoSeedDiscovery"]
    assert settings["network.nat.backendOrder"] == ["upnp"] and settings["network.nat.requireInitialMapping"]
    assert settings["network.p2p.tcpPort"] == 4662 and settings["network.p2p.udpPort"] == 4672
    assert "network.nat.igdIp" not in settings and "network.nat.externalIpOverride" not in settings
