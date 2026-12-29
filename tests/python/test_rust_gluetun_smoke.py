from __future__ import annotations

import hashlib
import importlib.util
import json
import shutil
import sqlite3
import subprocess
import sys
import urllib.request
from pathlib import Path
from types import SimpleNamespace

import pytest

from emule_test_harness import preloaded_compose_helpers as local_helpers


def load_module(name: str = "smoke-rust-gluetun"):
    script = Path(__file__).resolve().parents[2] / "scripts" / f"{name}.py"
    spec = importlib.util.spec_from_file_location(name.replace("-", "_") + "_under_test", script)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


@pytest.mark.parametrize("wrong_owner", [False, True])
def test_translation_is_scoped_to_exclusive_compose_fixture(monkeypatch, wrong_owner):
    fixture = load_module("smoke-rust-gluetun-controlled")
    calls = []
    project = "emulebb-gluetun-controlled-owned"
    labels = {"com.docker.compose.service": fixture.SERVER, "com.docker.compose.project": project}
    record = {"Config": {"Labels": labels},
              "HostConfig": {"NetworkMode": "host" if wrong_owner else project + "_default"}}

    def docker(*command):
        if command == ("inspect", "private"):
            return SimpleNamespace(stdout=json.dumps([record]))
        calls.append(command)

    monkeypatch.setattr(fixture, "docker", docker)
    if wrong_owner:
        with pytest.raises(RuntimeError, match="gateway ownership"):
            fixture.configure_translations("private", project)
        assert not calls
        return
    fixture.configure_translations("private", project)
    assert len(calls) == 12 and all(c[:2] == ("exec", "private") for c in calls)
    for client, (public, port) in fixture.GATEWAY_TARGETS.items():
        assert ("exec", "private", "ip", "-4", "route", "add", public + "/32",
                "dev", "tun0", "src", fixture.VPN_IP) in calls
        for transport in ("tcp", "udp"):
            assert ("exec", "private", "iptables", "-t", "nat", "-A", "OUTPUT", "-o", "tun0",
                    "-s", fixture.VPN_IP, "-d", public, "-p", transport, "--dport", str(port),
                    "-j", "DNAT", "--to-destination", f"{client}:45678") in calls


def test_gateway_requires_both_mappings_renewals_and_translated_witnesses():
    import struct
    from emule_test_harness import gluetun_recovery_peer as peer

    fixture = load_module("smoke-rust-gluetun-controlled")
    address, public, port = "10.77.0.241", "198.51.100.8", 45680
    gateway = peer._translated_gateway(address)
    rows = [
        dict(kind="ed2kLogin", port=port), dict(kind="helloAnswer", port=port, udp=port),
        dict(kind="inboundPong", port=port, witness=40000),
        dict(kind="kadExchange", port=45678, reply=0x09), dict(kind="kadExchange", port=45678, reply=0x29),
    ]
    rows = [dict(row, source=address) for row in rows]
    endpoints = [dict(role=role, localAddress=f"{address}:45678", advertisedPort=port,
                      gatewayGrant=dict(externalAddress=f"{public}:{port}", leaseKind="finite"))
                 for role in ("kad_udp", "ed2k_peer_tcp")]
    status = {"network": {"binding": {"activeInterfaceId": "tun0", "activeConfiguredAddress": address},
                          "diagnostics": {"endpoints": endpoints}},
              "stats": {"ed2kHighId": True}, "kad": {"connected": True, "contactCount": 10}}
    report = {"assignments": []}

    def ready():
        return fixture.gateway_ready(address, status, rows, report)

    for i in range(2):
        for protocol, kind in [(peer.TCP_MAPPING, "tcpGrant"), (peer.UDP_MAPPING, "udpGrant")]:
            assert not ready()
            answer = gateway.reply(struct.pack("!BBHHHI", 0, protocol, 0, 45678, 45678, 120))
            assert struct.unpack_from("!HHI", answer, 8) == (45678, port, 30)
            action = gateway.snapshot()[1][-1].action
            assert action == ("grant" if i == 0 else "renew")
            rows.append(dict(source=address, kind=kind, action=action, internal=45678, port=port, lifetime=30))
    rows[-1]["source"] = "10.77.0.240"
    assert not ready()
    rows[-1]["source"] = address
    rows[1]["udp"] = 45678
    assert not ready()
    rows[1]["udp"] = port
    for endpoint in endpoints:
        endpoint["gatewayGrant"]["externalAddress"] = "198.51.100.7:45679"
        assert not ready()
        endpoint["gatewayGrant"]["externalAddress"] = f"{public}:{port}"
    assert not report["assignments"]
    assert ready()
    assert report["assignments"][0]["udpRenewals"] == report["assignments"][0]["tcpRenewals"] == 1
    rows.append(dict(kind="unexpectedPort", source=address))
    with pytest.raises(RuntimeError, match="internal port"):
        ready()


def test_tunnel_bootstrap_refers_only_other_live_witnesses():
    import struct
    from emule_test_harness import gluetun_recovery_peer as peer

    nodes = [SimpleNamespace(node_id=bytes([i]) * 16, bind_ip=ip, udp_port=31000 + i, tcp_port=32000 + i)
             for i, ip in enumerate(peer.KAD_ADDRESSES, 1)]
    for sender in nodes:
        reply = peer._bootstrap_reply(sender, nodes)
        assert reply[:18] == b"\xe4\x09" + sender.node_id
        assert struct.unpack_from("<HBH", reply, 18) == (sender.tcp_port, 9, len(nodes) - 1)
        assert list(struct.iter_unpack("<16sIHHB", reply[23:])) == [
            (node.node_id, int(peer.IPv4Address(node.bind_ip)), node.udp_port, node.tcp_port, 9)
            for node in nodes if node is not sender
        ]


def test_tunnel_source_reserves_complete_metadata_and_splits_delivery(monkeypatch):
    import struct
    from emule_test_harness import gluetun_recovery_peer as peer
    from emule_test_harness import native_slot_recycle as slots

    wire = peer.ed2k_wire
    file_hash, parts = b"x" * 16, b"s" * 32
    monkeypatch.setattr(slots, "_fixture_hashes", lambda: (file_hash, parts))
    events = []
    source_a, source_b = peer.TRANSFER_HOSTS

    def replay(address, ranges, *, same=True):
        payload = b"\x10" + b"u" * 16 + struct.pack("<IH", 8, peer.TRANSFER_HOSTS[address])
        frames = [wire.Ed2kFrame(wire.PROTO_EDONKEY, slots.OP_HELLO, payload)]
        for code in (slots.OP_REQUESTFILENAME, slots.OP_SETREQFILEID, slots.OP_HASHSETREQUEST, slots.OP_STARTUPLOADREQ):
            frames.append(wire.Ed2kFrame(wire.PROTO_EDONKEY, code, file_hash))
        for start, end in ranges:
            data = file_hash + struct.pack("<6I", start, 0, 0, end, 0, 0)
            frames.append(wire.Ed2kFrame(wire.PROTO_EDONKEY, wire.OP_REQUESTPARTS, data))
        monkeypatch.setattr(slots, "_receive", lambda *_: frames.pop(0))

        def send(data):
            frame = wire.decode_frame_bytes(data)
            if frame.opcode == slots.OP_HASHSETANSWER:
                assert frame.payload == file_hash + b"\x02\x00" + parts
            if frame.opcode == wire.OP_SENDINGPART:
                start, end = struct.unpack_from("<II", frame.payload, 16)
                assert frame.payload[24:] == (b"A" if address == source_a else b"B") * (end - start)

        sock = SimpleNamespace(sendall=send, recv=lambda _: b"")
        peer._serve_download(sock, "10.77.0.1", address, lambda value: same and value == b"u" * 16, events.append)
        assert not frames

    head = [(i, min(i + slots.TAIL_SIZE, slots.PART_SIZE)) for i in range(0, slots.PART_SIZE, slots.TAIL_SIZE)]
    tail = [(slots.PART_SIZE, slots.OVERLAP_PAYLOAD_BYTES)]
    replay(source_a, head + tail)
    replay(source_b, tail)
    assert [row["sentBytes"] for row in events] == [slots.PART_SIZE, slots.TAIL_SIZE]
    assert [row["kind"] for row in events] == ["heldTail", "transferTail"]
    with pytest.raises(wire.Ed2kWireError, match="range"):
        replay(source_b, head)
    with pytest.raises(wire.Ed2kWireError, match="identity"):
        replay(source_b, tail, same=False)


def test_tunnel_download_requires_identical_job_verified_prefix_and_cold_digest(monkeypatch):
    from emule_test_harness import gluetun_recovery_peer as peer
    from emule_test_harness import native_slot_recycle as slots

    monkeypatch.setattr(slots, "_fixture_hashes", lambda: (b"x" * 16, b"s" * 32))
    first = {"index": 0, "presentBytes": slots.PART_SIZE, "complete": False}
    parts = [first, {"index": 1, "presentBytes": 0, "complete": False}]
    row = {"id": "7", "hash": (b"x" * 16).hex(), "sizeBytes": slots.OVERLAP_PAYLOAD_BYTES,
           "state": "downloading", "payloadVerified": False}
    events, posts, report = [], [], {}

    def request(path, body=None):
        if body:
            assert path == "/downloads" and body["intent"] == "started"
            posts.append(body["source"]["link"])
        elif "parts?" in path:
            return parts
        else:
            assert path == "/downloads/7"
        return row

    digest = "7dc3b40b760e472c7c318322356cb81c19ce0f7e263ad22bb4a3b3569fbfbc9e"
    trial = peer.TransferTrial(request, lambda: list(events), lambda _: digest, report)
    assert not trial.held()
    events.append({"kind": "heldTail", "sentBytes": slots.PART_SIZE})
    assert not trial.held()
    first["complete"] = True
    assert trial.held()
    row["id"] = "8"
    with pytest.raises(RuntimeError, match="identity"):
        trial.held(offline=True)
    row["id"] = "7"
    assert trial.held(offline=True)
    row.update(state="completed", payloadVerified=True,
               delivery={"state": "delivered", "path": "/data/incoming/" + peer.TRANSFER_NAME})
    assert not trial.finished()
    events.append({"kind": "transferTail", "sentBytes": slots.TAIL_SIZE})
    assert trial.finished() and trial.finished(cold=True)
    assert len(posts) == 1 and posts[0].endswith(f"|/|sources,10.77.0.1:{peer.TRANSFER_PORT}|/")
    assert report["transfer"]["coldSha256"] == digest
    digest = "0" * 64
    with pytest.raises(RuntimeError, match="bytes differ"):
        trial.finished(cold=True)
    events.append({"kind": "transferError"})
    with pytest.raises(RuntimeError, match="source failed"):
        trial.finished(cold=True)


def test_lease_trial_requires_fresh_independent_evidence(tmp_path, monkeypatch):
    # Linux guests cannot import the Windows host process monitor.
    monkeypatch.setitem(sys.modules, "emule_test_harness.nat_lease_campaign", None)
    module = load_module("smoke-rust-gluetun-controlled")
    address = "10.77.0.241"
    port = module.LEASE_PORTS[1]
    current = [{"source": address, "kind": kind, "port": port} for kind in ("ed2kLogin", "kadExchange")]
    current[1].update(responder="10.77.0.4", reply=0x09)
    current.extend([{"source": address, "kind": "inboundPong", "port": port, "witness": 32001},
                    {"source": address, "kind": "helloAnswer", "port": port, "udp": port}])
    rows = current.copy()
    endpoints = [{"localAddress": f"{address}:{port}", "advertisedPort": port, "gatewayGrant": None, "role": role}
                 for role in ("ed2k_peer_tcp", "kad_udp")]
    network = {"diagnostics": {"forwardedPort": {"source": "leaseFile", "status": "assigned", "port": port,
                                                  "lastChangedAtUnixSecs": 7, "bindConflict": False},
                               "endpoints": [], "readiness": "stopped"},
               "binding": {"resolveResult": "resolved", "activeConfiguredAddress": address,
                           "activeInterfaceId": "tun0", "activeInterfaceIndex": 12}}
    report = {"assignments": []}
    trial = module.LeaseTrial(tmp_path, lambda: network, lambda: rows, report)
    monkeypatch.setattr(module, "wait_until", lambda test, *_: test() or pytest.fail("unexpected incomplete binding"))
    status = {"network": network, "stats": {"ed2kHighId": True},
              "kad": {"connected": True, "running": True, "contactCount": 10}}
    trial.assign(address, port)
    assert json.loads((tmp_path / "lease.json").read_text())["port"] == port
    assert report["lastBinding"]["readiness"] == "stopped"
    network["diagnostics"].update(endpoints=endpoints, readiness="ready")
    assert not trial.verified(address, status)
    rows.extend(dict(row, source="10.77.0.240") for row in current)
    rows.extend(dict(row, port=port - 1) for row in current)
    assert not trial.verified(address, status)
    rows.extend(current[:2])
    assert not trial.verified(address, status)
    rows.append(current[2])
    rows.append(dict(current[3], udp=port - 1))
    assert not trial.verified(address, status)
    rows.append(current[3])
    network["diagnostics"]["endpoints"] = endpoints[:1]
    assert not trial.verified(address, status)
    assert not report["latestPeerServices"]["matchingListeners"]
    network["diagnostics"]["endpoints"] = endpoints
    assert not trial.verified(address, status)  # No independent lookup yet.
    status["kad"].update(connected=False, contactCount=9)
    rows.extend([current[1], dict(current[1], reply=0x29), dict(current[1], port=port + 1, responder="10.77.0.5")])
    assert not trial.verified(address, status)
    pending = report["latestPeerServices"]
    assert pending["kadRunning"] and pending["kadContacts"] == 9
    assert pending["bootstrapResponders"] == 1 and pending["lookupResponders"] == 1
    status["kad"].update(connected=True)
    assert not trial.verified(address, status)  # The full set must be recovered.
    status["kad"].update(contactCount=10)
    assert trial.verified(address, status)
    assert len(report["assignments"]) == 1
    clock = [0]
    monkeypatch.setattr(module, "time", SimpleNamespace(monotonic=lambda: clock[0]))
    trial.renew()

    def wait_for_tail(probe, **options):
        assert options["timeout_seconds"] > 20 * 60
        for moment in range(0, 1200, 150):
            clock[0] = moment
            assert not probe()
        clock[0] = 1200
        assert probe()

    monkeypatch.setattr(module, "wait_for", wait_for_tail)
    transfer = SimpleNamespace(finished=lambda: clock[0] >= 1200)
    trial.await_delivery(address, transfer)
    assert report["samePortRenewals"] == 8
    assert len(report["assignments"]) == 1 and trial.port == port
    network["diagnostics"]["forwardedPort"] = dict(network["diagnostics"]["forwardedPort"], lastChangedAtUnixSecs=9)
    with pytest.raises(RuntimeError, match="assignment changed"):
        trial.await_delivery(address, transfer)
    rows.append({"kind": "competingMapping", "source": "10.77.0.240"})
    with pytest.raises(RuntimeError, match="ownership"):
        trial.verified(address, status)


def test_tunnel_withdrawal_requires_route_loss_and_no_retained_listener(tmp_path):
    module = load_module("smoke-rust-gluetun-controlled")
    grant = {"source": "leaseFile", "port": None, "status": "route_unavailable"}
    state = {"forwardedPort": grant, "endpoints": []}
    network = {"diagnostics": state, "binding": {"resolveResult": "waiting"}}
    trial = module.LeaseTrial(tmp_path, lambda: network, lambda: [], {})
    assert trial.withdrawn()
    grant["status"] = "expired"
    assert not trial.withdrawn()
    grant["status"] = "route_unavailable"
    grant["port"] = module.LEASE_PORTS[0]
    assert not trial.withdrawn()
    grant["port"] = None
    state["endpoints"] = [{"role": "kad_udp"}]
    assert not trial.withdrawn()
    state["endpoints"] = []
    network["binding"]["resolveResult"] = "resolved"
    assert not trial.withdrawn()


@pytest.mark.parametrize("fault", ["hosted", "mode", "helper", "peer", "identity", "config", "absent", None])
def test_local_lease_never_substitutes_for_release_evidence(tmp_path, monkeypatch, fault):
    module = load_module("smoke-rust-gluetun-controlled")
    archive = tmp_path / "image.oci.tar"
    archive.write_bytes(b"local")
    peer = "docker.io/library/python:3.15.3-slim-bookworm@sha256:" + "a" * 64
    platform = "linux/amd64"
    identity = {"configDigest": "sha256:" + "b" * 64, "manifestDigest": "sha256:" + "c" * 64}
    image = "local/emulebb-rust:0.1.2-debian"
    args = SimpleNamespace(local_lease=(archive, peer if fault != "peer" else "latest"), compat_prior_nightly=False,
                           preloaded_helpers=fault == "helper", expected_channel="stable" if fault == "hosted" else "development",
                           vpn_guard_mode="off" if fault == "mode" else "block", platform=platform, image=image,
                           test_image=image, release_version="0.1.2")
    monkeypatch.setattr(module.image_smoke, "oci_platform_identities", lambda path: {platform: identity})
    commands = []

    def docker(*args):
        commands.append(args)
        if args[:2] == ("image", "inspect"):
            assert args[2:] == ("--platform", platform, "--format", "{{json .Descriptor}}", image)
            digest = {"identity": "other", "config": identity["configDigest"]}.get(fault, identity["manifestDigest"])
            return SimpleNamespace(stdout=json.dumps(None if fault == "absent" else {"digest": digest}))
        return SimpleNamespace(stdout="")

    monkeypatch.setattr(module, "docker", docker)
    if fault:
        with pytest.raises((ValueError, RuntimeError)):
            module.local_lease_identity(args)
        assert not any(call[0] == "pull" for call in commands)
    else:
        receipt = module.local_lease_identity(args)
        assert receipt["schema"] == "emulebb.rust.local-gluetun-lease/2"
        assert receipt["publicationEligible"] is False and receipt["imageConfigDigest"] == identity["configDigest"]
        assert commands[-1] == ("pull", "--platform", platform, peer)
        args.local_nat_pmp = args.local_lease
        args.local_lease = None
        assert module.local_lease_identity(args)["schema"] == "emulebb.rust.local-gluetun-nat-pmp/1"


def test_controlled_tunnel_identity_requires_one_ipv4(monkeypatch) -> None:
    module = load_module("smoke-rust-gluetun-controlled")
    row = "41: tun0 inet 10.77.0.241/24 scope global tun0\n"
    replies = iter((row, row * 2, ""))
    monkeypatch.setattr(module, "docker", lambda *args, **kwargs: subprocess.CompletedProcess(args, 0, next(replies), ""))
    assert module.tunnel_identity("owned") == (41, "10.77.0.241")
    assert module.tunnel_identity("owned") is None
    assert module.tunnel_identity("owned") is None


@pytest.mark.parametrize("guard", ["off", "block"])
@pytest.mark.parametrize("expected_channel", [None, "stable"])
def test_controlled_cli_selects_channel_with_source_for_both_guard_modes(tmp_path, monkeypatch, guard, expected_channel):
    module = load_module("smoke-rust-gluetun-controlled")
    report = tmp_path / "controlled.json"
    args = ["smoke-rust-gluetun-controlled.py", "--bundle", "bundle.zip", "--image", "public", "--test-image", "mirror",
            "--platform", "linux/amd64", "--release-version", "1.0.0", "--expected-source-sha", "c" * 40,
            "--scratch-root", str(tmp_path), "--report-path", str(report), "--vpn-guard-mode", guard]
    if expected_channel is not None:
        args.extend(["--expected-channel", expected_channel])
    monkeypatch.setattr(sys, "argv", args)

    def smoke(args, evidence):
        assert (args.expected_channel, args.expected_source_sha, args.vpn_guard_mode) == (
            expected_channel, "c" * 40, guard,
        )

    monkeypatch.setattr(module, "smoke", smoke)
    assert module.main() == 0
    evidence = json.loads(report.read_text(encoding="utf-8"))
    assert (evidence["status"], evidence["vpnGuardMode"]) == ("passed", guard)


@pytest.mark.parametrize("mode", ["default", "preloaded", "wrong-cpu", "wrong-config", "mutable-tag"])
def test_controlled_helper_acquisition_distinguishes_validated_local_and_default_pulls(tmp_path, monkeypatch, mode):
    module = load_module("smoke-rust-gluetun-controlled")
    capture = module.CAPTURE_IMAGE if mode == "mutable-tag" else module.CAPTURE_IMAGE + "@sha256:" + "d" * 64
    images = {name: {"reference": reference, "configDigest": "sha256:" + digit * 64}
              for name, reference, digit in (
                  ("registry", local_helpers.REGISTRY, "a"), ("gluetun", local_helpers.GLUETUN, "b"),
                  ("capture", capture, "c"),
              )}
    data = json.dumps({"schema": local_helpers.SCHEMA, "platform": "linux/arm64", "images": images}).encode()
    path = tmp_path / "helpers.json"
    path.write_bytes(data)
    digest = hashlib.sha256(data).hexdigest()
    report = {}
    calls = []
    refs = {image["reference"]: image["configDigest"] for image in images.values()}

    def docker(*args, **_kwargs):
        calls.append(args)
        if args[0] == "image":
            arch = "amd64" if mode == "wrong-cpu" else "arm64"
            config = "sha256:" + "0" * 64 if mode == "wrong-config" else refs[args[-1]]
            return subprocess.CompletedProcess(args, 0, json.dumps([{"Os": "linux", "Architecture": arch, "Id": config}]))

    monkeypatch.setattr(module, "docker", docker)
    monkeypatch.setattr(module.image_smoke, "_pull_nas_image", lambda *args: calls.append(("pull", *args)))
    args = SimpleNamespace(platform="linux/arm64", preloaded_helpers=None if mode == "default" else [str(path), digest])
    if mode == "default":
        assert module.prepare_helpers(args, report) == (module.CAPTURE_IMAGE, ())
        assert calls == [("pull", local_helpers.GLUETUN, "linux/arm64"),
                         ("pull", "--platform", "linux/arm64", module.CAPTURE_IMAGE)]
        return
    if mode == "preloaded":
        assert module.prepare_helpers(args, report) == (capture, ("--pull", "never", "--platform", "linux/arm64"))
        assert report == {"preloadedHelpers": images, "preloadedHelpersSha256": digest}
        assert [call[-1] for call in calls] == list(refs)
    else:
        with pytest.raises(ValueError, match="ARM64 config|digest-pinned netshoot"):
            module.prepare_helpers(args, report)
    assert all(call[:4] == ("image", "inspect", "--platform", "linux/arm64") for call in calls)


def test_clearing_the_controlled_snapshot_preserves_initialization(tmp_path: Path) -> None:
    module = load_module("smoke-rust-gluetun-controlled")
    database = tmp_path / "fixture.db"
    with sqlite3.connect(database) as connection:
        connection.executescript("""
            CREATE TABLE discovery_initialization(domain, status);
            INSERT INTO discovery_initialization VALUES ('kad', 'initialized');
            CREATE TABLE kad_routing_contacts(node_id);
            INSERT INTO kad_routing_contacts VALUES ('fixture');
            CREATE TABLE kad_bootstrap_endpoints(endpoint);
            INSERT INTO kad_bootstrap_endpoints VALUES ('fixture');
            CREATE TABLE kad_routing_revision(id, revision);
            INSERT INTO kad_routing_revision VALUES (1, 7);
        """)
    module.check_snapshot(database)
    module.check_snapshot(database, clear=True)
    with sqlite3.connect(database) as connection:
        assert connection.execute("SELECT status FROM discovery_initialization WHERE domain='kad'").fetchone() == ("initialized",)
        assert connection.execute("SELECT revision FROM kad_routing_revision").fetchone() == (8,)
        assert not connection.execute("SELECT * FROM kad_routing_contacts").fetchall()
        assert not connection.execute("SELECT * FROM kad_bootstrap_endpoints").fetchall()


def test_controlled_snapshot_includes_uncheckpointed_kad_commit(tmp_path: Path, monkeypatch) -> None:
    module = load_module("smoke-rust-gluetun-controlled")
    database = tmp_path / "fixture.db"
    snapshot = tmp_path / "snapshot.db"

    def copy(command, source, destination, **kwargs):
        assert command == "cp"
        shutil.copyfile(tmp_path / source.rsplit("/", 1)[1], destination)
        return subprocess.CompletedProcess([], 0)

    monkeypatch.setattr(module, "docker", copy)
    with sqlite3.connect(database) as connection:
        connection.execute("PRAGMA journal_mode=WAL")
        connection.execute("CREATE TABLE discovery_initialization (domain, status)")
        connection.execute("INSERT INTO discovery_initialization VALUES ('kad', 'pending')")
        connection.commit()
        connection.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        connection.execute("UPDATE discovery_initialization SET status = 'initialized'")
        connection.commit()
        module.copy_stopped_snapshot("fixture", "/config/fixture.db", snapshot)
    with sqlite3.connect(snapshot) as backup:
        assert backup.execute("SELECT status FROM discovery_initialization").fetchone() == ("initialized",)
        assert backup.execute("PRAGMA journal_mode").fetchone() == ("delete",)
    assert not snapshot.with_name(snapshot.name + "-wal").exists()


def test_zero_packets_are_not_inferred_from_timeout_exit_code() -> None:
    module = load_module()
    result = subprocess.CompletedProcess(
        args=["tcpdump"], returncode=0, stdout="",
        stderr="0 packets captured\n0 packets received by filter\n",
    )
    assert module.captured_packet_count(result) == 0


def test_positive_packet_is_counted_from_capture_output() -> None:
    module = load_module()
    result = subprocess.CompletedProcess(
        args=["tcpdump"], returncode=0,
        stdout="16:24:20 veth0 P 192.0.2.2 > 198.51.100.1: UDP, length 58\n",
        stderr="1 packet captured\n",
    )
    assert module.captured_packet_count(result) == 1


def test_empty_capture_without_summary_is_not_a_pass() -> None:
    module = load_module()
    result = subprocess.CompletedProcess(
        args=["tcpdump"], returncode=0, stdout="", stderr="",
    )
    with pytest.raises(RuntimeError, match="no capture summary"):
        module.captured_packet_count(result)


def test_public_network_ready_requires_ed2k_and_kad_contacts() -> None:
    module = load_module()
    assert module.public_network_ready({
        "data": {"stats": {"ed2kConnected": True}, "kad": {"contactCount": 12}}
    })
    assert not module.public_network_ready({
        "data": {"stats": {"ed2kConnected": False}, "kad": {"contactCount": 12}}
    })
    assert not module.public_network_ready({
        "data": {"stats": {"ed2kConnected": True}, "kad": {"contactCount": 0}}
    })


def test_sha256_file(tmp_path: Path) -> None:
    module = load_module()
    payload = tmp_path / "payload.bin"
    payload.write_bytes(b"same-image-input")

    assert module.sha256_file(payload) == hashlib.sha256(b"same-image-input").hexdigest()


def test_legacy_provider_smoke_loads_the_archive(monkeypatch):
    module = load_module()
    calls = []
    monkeypatch.setattr(module, "docker", lambda *args, **_: calls.append(args))
    archive = Path("historical.oci.tar")
    module.prepare_images(archive, "example/daemon:historical", None)
    assert calls == [("load", "--input", str(archive)), ("image", "inspect", "example/daemon:historical")]


@pytest.fixture
def provider_authority():
    module = load_module().gluetun_release_evidence
    authority = {
        "schema": module.AUTHORITY_SCHEMA, "provider": "hide.me", "transport": "openvpn",
        "releaseVersion": "0.1.0-beta.2.nightly.20261206.g1881bf51", "sourceSha": "a" * 40,
        "platform": "linux/amd64", "image": module.PUBLIC_IMAGE + "sha256:" + "b" * 64,
        "imageConfigDigest": "sha256:" + "c" * 64,
        "gluetunImage": local_helpers.GLUETUN, "dnsEndpoint": "9.9.9.9:53",
        **{name: str(index) * 64 for index, name in enumerate(module.AUTHORITY_DIGESTS, 1)},
    }
    return module, module.check_authority(authority)


@pytest.mark.parametrize("matches_config", [True, False])
def test_release_provider_pulls_the_exact_platform_before_compose(monkeypatch, provider_authority, matches_config):
    module = load_module()
    _, authority = provider_authority
    image = authority["image"].replace("ghcr.io", "127.0.0.1:32779")
    calls = []

    def docker(*args, **_):
        calls.append(args)
        config = authority["imageConfigDigest"] if matches_config else "sha256:" + "0" * 64
        return subprocess.CompletedProcess(args, 0, stdout=config + "\n")

    monkeypatch.setattr(module, "docker", docker)
    if matches_config:
        module.prepare_images(Path("exact.oci.tar"), image, authority)
    else:
        with pytest.raises(RuntimeError, match="reviewed release OCI config"):
            module.prepare_images(Path("exact.oci.tar"), image, authority)
    expected = [
        ("pull", "--platform", "linux/amd64", image),
        ("image", "inspect", "--platform", "linux/amd64", "--format", "{{.Id}}", image),
    ]
    if matches_config:
        expected.append(("pull", "--platform", "linux/amd64", authority["gluetunImage"]))
    assert calls == expected


@pytest.mark.parametrize("change", [None, {"archive_sha256": "a" * 64}, {"compose_sha256": "a" * 64},
                                    {"image": "ghcr.io/emulebb/emulebb-rust:nightly"},
                                    {"image": "127.0.0.1:99999/emulebb/emulebb-rust@" + "sha256:" + "b" * 64},
                                    {"gluetun_image": "qmcgaw/gluetun:latest"},
                                    {"dns": "1.1.1.1:53"}, {"has_override": True}])
def test_provider_release_inputs_require_exact_bundle_image_and_dns(provider_authority, change):
    module, authority = provider_authority
    values = {
        "archive_sha256": authority["archiveSha256"], "compose_sha256": authority["composeSha256"],
        "image": authority["image"].replace("ghcr.io", "127.0.0.1:32779"),
        "gluetun_image": authority["gluetunImage"], "dns": authority["dnsEndpoint"], "has_override": False,
    }
    if change is None:
        module.verify_inputs(authority, **values)
    else:
        with pytest.raises(ValueError, match="exact release archive"):
            module.verify_inputs(authority, **{**values, **change})


@pytest.mark.parametrize("field,value", [(None, None), ("sourceRevision", "e" * 40),
                                         ("platform", "arm64"), ("build", "debug")])
def test_provider_release_depends_on_running_app_identity(provider_authority, field, value):
    module, authority = provider_authority
    app = {"name": "eMuleBB", "apiVersion": "v1", "version": authority["releaseVersion"], "build": "release",
           "sourceRevision": authority["sourceSha"], "platform": "x64", "lifecycle": {"state": "running"}}
    args = {"image_id": authority["imageConfigDigest"], "platform": "linux/amd64"}
    if field is None:
        module.verify_app(authority, **args, app=app)
        with pytest.raises(RuntimeError, match="OCI config"):
            module.verify_app(authority, **{**args, "image_id": "sha256:" + "0" * 64}, app=app)
    else:
        with pytest.raises(RuntimeError, match="exact release daemon"):
            module.verify_app(authority, **args, app={**app, field: value})


@pytest.mark.parametrize("fault", [None, {"offTunnelPacketCount": 1}, {"offTunnelPacketCount": False},
                                    {"releaseIdentityVerified": False}, {"cleanTeardown": False},
                                    {"captureSensorPositive": False}, {"recoveryAccounting": {"passed": False}},
                                    {"recoveryMode": "manual-namespace-diagnostic"},
                                    {"rustRestartedForNamespaceRecovery": True}, {"sameDaemon": False},
                                    {"authenticatedRestContinuous": False}, {"udpNatPmp": False}])
def test_public_provider_receipt_checks_live_results_and_allowlists_output(provider_authority, fault):
    module, authority = provider_authority
    private = {
        **dict.fromkeys(module.PRIVATE_CHECKS, True), "status": "passed", "offTunnelPacketCount": 0,
        "recoveryMode": "automatic-in-place",
        "gluetunImage": authority["gluetunImage"], "freshComposeProfileDns": authority["dnsEndpoint"],
        "releaseIdentityVerified": True, "tunnelFailureAccounting": {"passed": True},
        "recoveryAccounting": {"passed": True, "endpoint": "private-must-not-leak"},
        "preFailureStatus": {"host": "private-must-not-leak"},
        "compose": "/private/private-must-not-leak", "offTunnelPcap": "private-must-not-leak.pcap",
    }
    if fault:
        with pytest.raises(RuntimeError, match="routed traffic, isolation, recovery and clean teardown"):
            module.public_receipt(authority, {**private, **fault})
    else:
        proof = module.public_receipt(authority, private)
        assert "private-must-not-leak" not in json.dumps(proof)
        assert set(proof) == set(authority) | {"status", "checks", "offTunnelPacketCount"}
        assert proof["schema"] == module.PROOF_SCHEMA
        assert proof["checks"] == dict.fromkeys(module.PUBLIC_CHECKS, True)
        assert proof["offTunnelPacketCount"] == 0


def test_isolated_gluetun_compose_is_pinned_and_secret_safe() -> None:
    compose = (
        Path(__file__).resolve().parents[2]
        / "scripts"
        / "rust-gluetun"
        / "compose.yaml"
    ).read_text(encoding="utf-8")

    assert f"    image: {local_helpers.GLUETUN}" in compose.splitlines()
    launcher = Path(__file__).resolve().parents[2] / "scripts" / "run-rust-vpn-smoke-from-windows.py"
    assert f'"--expected-gluetun-image", default="{local_helpers.GLUETUN}"' in launcher.read_text(encoding="utf-8")
    assert "network_mode: service:gluetun" in compose
    assert '"127.0.0.1:20017:20017/tcp"' in compose
    assert "EMULEBB_TEST_VPN_PRIVATE_ROOT" in compose
    assert "openvpn_user" in compose and "openvpn_password" in compose
    assert "services:" in compose and compose.count("  emulebb-rust:") == 1


def test_gluetun_smoke_rejoins_recovered_network_namespace() -> None:
    script = (
        Path(__file__).resolve().parents[2] / "scripts" / "smoke-rust-gluetun.py"
    ).read_text(encoding="utf-8")

    assert '"start", "gluetun"' in script
    assert '"restart", "emulebb-rust"' in script
    assert "rustRestartedForNamespaceRecovery" in script
    assert "gluetun_provider_recovery.prove_provider_reset" in script


def test_reachability_treats_connection_reset_as_not_ready(monkeypatch) -> None:
    module = load_module()

    def reset(*_args, **_kwargs):
        raise ConnectionResetError(104, "reset")

    monkeypatch.setattr(urllib.request, "urlopen", reset)

    assert module.url_is_reachable("http://127.0.0.1:14711/status", "key") is False
