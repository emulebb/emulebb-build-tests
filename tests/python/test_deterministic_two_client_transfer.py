from __future__ import annotations

import importlib.util
import json
import os
import re
import struct
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from emule_test_harness import ed2k_server as ed2k_harness
from emule_test_harness import ed2k_wire
from emule_test_harness import rust_ed2k


@pytest.mark.parametrize("mode", ["emulebbRust", "stockEmule072a"])
def test_rust_wire_identity_checks_stock_exchange_and_distinct_login(mode: str) -> None:
    module = load_suite_module()
    version = "0.1.0-beta.2.nightly.20261129.gabcdef12"
    mod = f"emulebb-rust-{version}" if mode == "emulebbRust" else None
    server, peer = "192.0.2.2:4661", "192.0.2.2:4663"
    nickname = "https://emulebb.org"
    tag_bytes = module.build_old_ed2k_string_tag(0x01, nickname)
    tag_bytes += module.build_old_ed2k_u32_tag(0xFB, 0x00012000)
    prefix = bytes(range(16)) + struct.pack("<IH", 0, 4662)
    login = prefix + struct.pack("<I", 2) + tag_bytes
    hello = b"\x10" + prefix + struct.pack("<I", 2 + (mod is not None)) + tag_bytes
    if mod is not None:
        hello += module.build_old_ed2k_string_tag(0x55, mod)
    hello += bytes(6)
    packets = [
        {"protocol_marker": 0xE3, "opcode": 0x01, "direction": "send", "flow": "server",
         "remote_addr": server, "payload_hex": login.hex()},
        {"protocol_marker": 0xE3, "opcode": 0x01, "direction": "send", "flow": "download",
         "remote_addr": peer, "payload_hex": hello.hex()},
        {"protocol_marker": 0xE3, "opcode": 0x4C, "direction": "recv", "flow": "download",
         "remote_addr": peer},
    ]
    evidence = module.require_wire_identity(packets, peer=peer, server=server, mode=mode, build_version=version)
    assert evidence["peerModVersion"] == mod
    assert evidence["nickname"] == nickname
    wrong_mode = "stockEmule072a" if mode == "emulebbRust" else "emulebbRust"
    with pytest.raises(RuntimeError, match="HELLO mod tag"):
        module.require_wire_identity(packets, peer=peer, server=server, mode=wrong_mode, build_version=version)
    with pytest.raises(RuntimeError, match="HELLO exchange with stock"):
        module.require_wire_identity(packets[:-1], peer=peer, server=server, mode=mode, build_version=version)


@pytest.mark.parametrize("startup_endpoint", ["192.0.2.7:61001", "192.0.2.8:61002"])
def test_native_sx2_callback_receipt_requires_original_file_on_native_connection(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, startup_endpoint: str,
) -> None:
    module = load_suite_module()
    target_hash, file_hash = bytes(range(16)), b"f" * 16
    server = "192.0.2.5:4661"
    callback = {
        "flow": "server", "remote_addr": server, "direction": "send", "protocol_marker": 0xE3,
        "opcode": 0x1C, "payload_hex": "34120000", "trace_key": "server:01", "event_seq": 11, "send_attempt_id": 3,
    }
    hello = {
        "flow": "listener", "direction": "recv", "protocol_marker": 0xE3, "opcode": 0x01,
        "payload_hex": "10" + target_hash.hex(), "remote_addr": "192.0.2.7:61001",
        "trace_key": "listener:target", "event_seq": 12,
    }
    startup = {
        "flow": "source_probe", "direction": "send", "remote_addr": startup_endpoint, "event_seq": 13,
        "file_hash": file_hash.hex(), "peer_hash": target_hash.hex(), "phase": "file_request", "trace_key": "probe:target",
    }
    source_reply = {
        "flow": "server", "direction": "recv", "trace_key": "server:01", "opcode": 0x42,
        "payload_hex": file_hash.hex() + "00", "event_seq": 0, "remote_addr": server,
    }
    send_outcome = {
        "family": "ed2k_tcp", "event": "send_outcome",
        "body": {"traceKey": "server:01", "sendAttemptId": 3, "outcome": "send_succeeded"},
    }
    capture = SimpleNamespace(records=[send_outcome], selected_segments=[tmp_path / "rust.ndjson"])
    monkeypatch.setattr(module.converged_live_wire, "load_current_diag_capture", lambda *args, **kwargs: capture)
    seed = "192.0.2.1:4662"
    context = {"flow": "native_download", "trace_key": f"native_download:{seed}"}
    request = {**context, "outcome": "send_succeeded", "direction": "send", "remote_addr": seed,
               "event_seq": 8, "protocol_marker": 0xC5,
               "opcode": 0x83, "payload_hex": "040000" + file_hash.hex()}
    reply = {**context, "outcome": "accepted", "direction": "recv", "remote_addr": seed,
              "event_seq": 9, "protocol_marker": 0xC5,
             "opcode": 0x84, "payload_hex": "04" + file_hash.hex() + "0100341200003612c00002053512" + target_hash.hex() + "00"}
    wire = [source_reply, request, reply, callback, hello, startup]
    monkeypatch.setattr(module, "ed2k_tcp_packet_views", lambda records: wire)
    options = dict(process_id=7, server=server, seed=seed, target_port=4662,
                   target_id=0x1234, target_hash=target_hash, file_hash=file_hash)
    if startup_endpoint == hello["remote_addr"]:
        evidence = module.require_native_sx2_callback_transfer(tmp_path, **options)
        assert evidence["originalFileStartup"] == startup
        assert evidence["solicitedSource"]["lowId"] == 0x1234
    else:
        with pytest.raises(RuntimeError, match="original download"):
            module.require_native_sx2_callback_transfer(tmp_path, **options)


def test_low_id_from_source_exchange_preserves_server_and_separate_file_link(monkeypatch):
    rest = load_suite_module().rust_local_ed2k
    peer = bytes(range(16))
    seed = ("192.0.2.4", 5555)
    server = ("192.0.2.5", 4661)
    direct = {"id": "8", "lowId": False, "discoverySource": "fileLink", "address": seed[0], "port": seed[1]}
    row = {
        "id": "9", "userHash": peer.hex(), "discoverySource": "sourceExchange", "connectionRoute": "serverCallback",
        "lowId": True, "address": "", "port": 0, "serverIp": server[0], "serverPort": server[1], "viewSharedFiles": False,
    }
    page = {"meta": {"hasMore": False}, "data": [direct]}
    detail = dict(row)

    def request(base, method, path, key):
        assert (base, method, key) == ("base", "GET", "key")
        if path == "/api/v1/downloads/4/sources?limit=3":
            return page
        assert path == "/api/v1/downloads/4/sources/9"
        return detail

    monkeypatch.setattr(rest, "request_json", request)

    def read(existing=None):
        return rest.callback_source("base", "key", "4", peer, existing=existing, seed=seed, server=server)

    assert read() is None
    page["data"].insert(0, row)
    assert read() == {"id": "9", "discoverySource": "sourceExchange", "connectionRoute": "serverCallback"}
    for change in (
        {"discoverySource": "serverTcp"}, {"serverIp": "192.0.2.9"}, {"serverPort": 4663}, {"address": seed[0]},
        {"connectionRoute": "directTcp"}, {"connectionRoute": "kadBuddyCallback"}, {"id": "11"}, {"port": 48123},
    ):
        detail = {**row, **change}
        with pytest.raises(rest.CallbackSourceMismatch):
            read("9")
    detail = {**row, "connectionRoute": "idle"}
    assert read("9") is None
    row["connectionRoute"] = "idle"
    assert read("9")["connectionRoute"] == "idle"
    page["data"].append({**direct, "id": "10", "port": 51111})
    with pytest.raises(rest.CallbackSourceMismatch):
        read("9")
    page["data"] = [row]
    with pytest.raises(rest.CallbackSourceMismatch):
        read("9")


@pytest.mark.parametrize("fault", [
    "reply", "request", "route", "peer", "lowid", "late", "duplicate", "truncated", "trace", "unsent", "rejected",
])
def test_sx2_independent_wire_decode_rejects_unrelated_or_partial_rows(fault):
    module = load_suite_module()
    target, digest, seed = bytes(range(16)), b"f" * 16, "192.0.2.1:4662"
    context = {"flow": "native_download", "trace_key": f"native_download:{seed}"}
    request = {**context, "outcome": "send_succeeded", "direction": "send", "remote_addr": seed,
               "event_seq": 8, "protocol_marker": 0xC5,
               "opcode": 0x83, "payload_hex": "040000" + digest.hex()}
    expected = "04" + digest.hex() + "0100341200003612c00002053512" + target.hex() + "00"
    answer = {**context, "outcome": "accepted", "direction": "recv", "remote_addr": seed,
              "event_seq": 9, "protocol_marker": 0xC5,
              "opcode": 0x84, "payload_hex": expected}
    peers = [request, answer]
    options = dict(seed=seed, server="192.0.2.5:4661", target_id=0x1234, target_port=4662, target_hash=target,
                   file_hash=digest, callback_seq=10)
    assert module.decode_native_sx2_receipt(peers, **options)["reply"] == 9
    if fault == "reply":
        answer["remote_addr"] = "192.0.2.1:4711"
    elif fault == "trace":
        answer["trace_key"] = "another"
    elif fault == "unsent":
        request["outcome"] = "attempted"
    elif fault == "rejected":
        answer["outcome"] = "rejected"
    elif fault == "request":
        request["payload_hex"] = "040000" + target.hex()
    elif fault == "route":
        options["server"] = "192.0.2.5:4711"
    elif fault == "peer":
        options["target_hash"] = digest
    elif fault == "lowid":
        options["target_id"] = 0x3412
    elif fault == "late":
        answer["event_seq"] = 11
    elif fault == "duplicate":
        peers.append(answer)
    else:
        answer["payload_hex"] = expected[:-2]
    with pytest.raises(RuntimeError):
        module.decode_native_sx2_receipt(peers, **options)



@pytest.mark.parametrize("notification_port", [4663, 4664])
def test_native_sx2_callback_notification_matches_exact_login_and_endpoint(notification_port: int) -> None:
    module = load_suite_module()
    target = bytes(range(16))
    login = ed2k_wire.encode_frame(
        0x01, ed2k_wire.encode_login_request(user_hash=target, tcp_port=4665, nickname="native"),
    )
    assignment = ed2k_wire.encode_frame(0x40, struct.pack("<II", 2, 0x100))
    expected = bytes.fromhex("c63364f1") + struct.pack("<H", 4663)
    reply = ed2k_wire.encode_frame(0x35, expected[:4] + struct.pack("<H", notification_port))
    follow = (
        "Follow: tcp,raw\nFilter: tcp.stream eq 1\n"
        "Node 0: 192.0.2.8:61222\nNode 1: 192.0.2.9:4661\n"
        f"{login[:9].hex()}\n{login[9:].hex()}\n\t{assignment.hex()}\n\t{reply.hex()}\n"
    )
    options = dict(server="192.0.2.9:4661", target_hash=target, target_id=2, expected_callback=expected)
    rejected_obfuscation_attempt = (
        "Node 0: 192.0.2.8:61221\nNode 1: 192.0.2.9:4661\n" + "a351b65d15eb5ab6" * 8
    )
    assert module.native_sx2_callback_notification(rejected_obfuscation_attempt, **options) is None
    if notification_port == 4663:
        receipt = module.native_sx2_callback_notification(follow, **options)
        assert receipt["notification"]["payloadHex"] == expected.hex()
    else:
        with pytest.raises(RuntimeError, match="expected server callback notification"):
            module.native_sx2_callback_notification(follow, **options)


def test_native_large_file_status_boundary() -> None:
    from emule_test_harness import native_large_file_status as probe

    digest = bytes(range(16))
    nofile = ed2k_wire.Ed2kFrame(0xE3, 0x48, digest)
    # Both sizes declare 442 parts. The exact multiple permits a virtual EOF bit.
    bitmap = struct.pack("<H", 442) + bytes(56)
    status = ed2k_wire.Ed2kFrame(0xE3, 0x50, digest + bitmap)
    eof = ed2k_wire.Ed2kFrame(0xE3, 0x50, digest + bitmap[:-1] + b"\x02")
    for identity in ("stock_emule", "amule"):
        for capable in (False, True):
            assert probe.classify_status(eof, digest, probe.LEGACY_MAX,
                                         identity=identity, capable=capable) == "empty-part-map"
            missing = identity == "stock_emule" and not capable
            assert probe.classify_status(nofile if missing else status, digest, probe.LEGACY_MAX + 1,
                                         identity=identity, capable=capable) == (
                "no-file" if missing else "empty-part-map"
            )
    for payload in (bytes(16) + bitmap, digest + bitmap[:-1], digest + b"\x00\x00", eof.payload):
        with pytest.raises(ValueError):
            probe.classify_status(ed2k_wire.Ed2kFrame(0xE3, 0x50, payload), digest,
                                  probe.LEGACY_MAX + 1, identity="amule", capable=False)
    with pytest.raises(ValueError):
        probe.classify_status(status, digest, probe.LEGACY_MAX + 1, identity="stock_emule", capable=False)


def load_suite_module():
    """Loads the hyphenated deterministic transfer script for unit tests."""

    repo_root = Path(__file__).resolve().parents[2]
    module_path = repo_root / "scripts" / "deterministic-two-client-transfer.py"
    spec = importlib.util.spec_from_file_location(
        "deterministic_two_client_transfer_test_module", module_path
    )
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


@pytest.mark.parametrize(("identity", "attempt_count"), [("stock_emule", 4), ("amule", 5)])
def test_native_smart_id_prepares_owned_profile_listeners_and_receipt(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, identity: str, attempt_count: int,
) -> None:
    from emule_test_harness import native_server_login
    from emule_test_harness.scripted_actions import file_digests

    module = load_suite_module()
    executable = tmp_path / "native.exe"
    executable.write_bytes(b"native exe identity")
    control = tmp_path / "control.exe" if identity == "amule" else None
    native = module.ClientAvailability(
        module.CLIENT_IDENTITIES[identity], True, executable, "available",
        control_executable=control,
        source_revision="a" * 40,
        build_receipt={"revision": "a" * 40} if identity == "amule" else None,
    )
    args = module.parse_args([
        "--lan-bind-addr", "127.0.0.1", "--client2-identity", identity,
        "--transfer-scenario", module.NATIVE_SMART_ID,
    ])
    module.validate_args(args)
    monkeypatch.setattr(module, "resolve_client2_availability", lambda *args, **kwargs: native)
    bind = "198.51.100.241"
    ports = {"client2_tcp": 32000, "client2_udp": 32001, "client2_ec": 32002}
    monkeypatch.setattr(module, "choose_distinct_ports", lambda address: ports if address == bind else {})
    next_port = iter(range(42000, 42000 + attempt_count))
    monkeypatch.setattr(module, "choose_server_port_block", lambda address, used: next(next_port))
    config = module.prepare_amule_profile(tmp_path, "profile")
    calls = []
    listeners = []

    class Listener:
        def __init__(self, endpoint):
            self.endpoint = endpoint
            self.closed = False
            listeners.append(self)

        def __enter__(self):
            return self

        def __exit__(self, *args):
            self.closed = True

    def stock_profile(seed, root, shares, profile_id):
        share, = shares
        assert Path(share).parent == root
        module.live_common.write_preferences_dat(config["config_dir"] / "preferences.dat")
        module.live_common.write_utf16_ini_text(config["config_dir"] / "preferences.ini", "[eMule]\n")
        return config

    monkeypatch.setattr(module.socket, "create_server", Listener)
    monkeypatch.setattr(module, "prepare_amule_profile", lambda *args: config)
    monkeypatch.setattr(module.live_common, "prepare_scenario_profile", stock_profile)
    monkeypatch.setattr(module.live_common, "launch_app", lambda *args, **kwargs: calls.append("launch stock"))
    monkeypatch.setattr(module.live_common, "close_app_cleanly", lambda app: calls.append("stop stock"))
    monkeypatch.setattr(module.amule_client, "launch_daemon", lambda *args: calls.append("launch amule"))

    def stop_amule(app, command, **kwargs):
        assert command == control
        (config["config_dir"] / "logfile").write_text(
            f"Server smart-id-2 ({bind}:42001) rejected our login (no client ID assigned). Disconnecting.\n",
            encoding="utf-8",
        )
        calls.append("stop amule")
        return {"already_exited": False, "return_code": 0}

    monkeypatch.setattr(module.amule_client, "shutdown_daemon", stop_amule)

    def observe(owned, **inputs):
        assert owned == listeners
        assert [listener.endpoint for listener in owned] == [(bind, 42000 + i) for i in range(attempt_count)]
        assert inputs["identity"] == identity
        assert inputs["expected_user_hash"] == module.native_network_user_hash(config["config_dir"], identity)
        assert inputs["pending_zero"] is True
        assert inputs["check_established"] is True
        assert inputs["follow_native_order"] is True
        assert inputs["expected_shared_size"] == 4097
        _, digest, _ = file_digests(tmp_path / module.NATIVE_SMART_ID / "share" / "smart-id-offer.bin")
        assert inputs["expected_shared_hash"].hex() == digest
        if identity == "amule":
            inputs["amule_resets"].append((f"{bind}:42001", 0))
        else:
            assert inputs["amule_resets"] is None
        inputs["transcript"].append({"assignedId": 0})

    monkeypatch.setattr(native_server_login, "observe_smart_id_assignments", observe)
    results = {}
    module.observe_native_smart_id(
        SimpleNamespace(workspace_root=tmp_path, source_artifacts_dir=tmp_path), args, tmp_path, bind, results,
    )
    product = "amule" if identity == "amule" else "stock"
    assert calls == [f"launch {product}", f"stop {product}"]
    assert all(listener.closed for listener in listeners)
    evidence = results["nativeSmartId"]
    assert evidence["sourceBuildReceiptVerified"] == (identity == "amule")
    assert evidence["executableSha256"] == module.file_sha256(executable)
    assert evidence["cleanup"]["ok"] is True
    assert evidence["attempts"] == [{"assignedId": 0}]
    assert evidence["pendingZero"] is True
    assert evidence["establishedZero"] is True
    if identity == "amule":
        assert evidence["confirmedResets"] == [{"serverEndpoint": f"{bind}:42001", "assignedId": 0}]
    server_met = config["config_dir"] / "server.met"
    assert evidence["serverMetSha256"] == module.file_sha256(server_met)
    actual_entries = module.mfc_profile_import.parse_server_met(server_met)
    assert [row["port"] for row in actual_entries] == list(range(42000, 42000 + attempt_count))
    preferences_file = config["config_dir"] / ("amule.conf" if identity == "amule" else "preferences.ini")
    preferences = module.read_ini_text(preferences_file)
    assert all(setting in preferences.splitlines() for setting in (
        "SmartIdCheck=1", "SafeServerConnect=1", "Reconnect=1", "Scoresystem=0", "Serverlist=0",
    ))


@pytest.mark.parametrize("scenario", ["native-smart-id", "native-peer-listener"])
def test_native_peer_cases_reject_managed_server_and_manual_bind_options(scenario: str) -> None:
    module = load_suite_module()
    base = ["--lan-bind-addr", "127.0.0.1", "--transfer-scenario", scenario]
    with pytest.raises(ValueError, match="separate stock eMule or aMule"):
        module.validate_args(module.parse_args(base))
    for override in ("--p2p-bind-interface-address", "--ed2k-server-connect-address", "--ed2k-server-exe"):
        with pytest.raises(ValueError, match="owns the isolated test address and scripted server endpoints"):
            module.validate_args(module.parse_args([*base, "--client2-identity", "stock_emule", override, "x"]))


@pytest.mark.native
@pytest.mark.skipif(sys.platform != "win32", reason="Requires the staged Windows aMule package")
def test_native_amule_browse_helper_reads_the_published_mp3(tmp_path):
    """Isolate a helper startup failure from a missing wire tag or Rust decoder error."""
    import subprocess

    from emule_test_harness.multi_client import resolve_amule_client
    from emule_test_harness.paths import get_required_emule_workspace_root

    module = load_suite_module()
    publisher = resolve_amule_client(get_required_emule_workspace_root())
    assert publisher.available, publisher.reason
    helper = publisher.executable.with_name("amule-media-probe.exe")
    assert helper.is_file() and not helper.is_symlink()
    fixture = tmp_path / module.NATIVE_BROWSE_MEDIA
    fixture.write_bytes(module.native_browse_silent_mp3())
    with fixture.open("rb") as media:
        result = subprocess.run(
            [str(helper), "--json"], cwd=helper.parent, stdin=media, capture_output=True, timeout=30,
        )
    assert result.returncode == 0, (result.returncode, result.stderr[:1024])
    tags = json.loads(result.stdout)
    assert tags.items() >= {
        "artist": "Example Artist", "album": "Example Album", "title": "Example Title",
        "length_seconds": 3, "bitrate_kbps": 128, "codec": "mp3",
    }.items()


def test_reverse_browse_rejects_a_lost_request_even_after_peer_recovery(tmp_path, monkeypatch):
    from emule_test_harness import diag_event_runs

    module = load_suite_module()
    digest = "ab" * 16

    def packet(seq, opcode, outcome="send_succeeded"):
        return {"seq": seq, "ts": f"2026-01-01T00:00:0{seq}+00:00", "event": "packet",
                "keys": {"peer": "192.0.2.1:1234", "fileHash": digest},
                "body": {"flow": "listener", "opcodeName": opcode, "outcome": outcome, "payloadLen": 424}}

    records = [
        packet(1, "OP_ASKSHAREDDIRS", "accepted"),
        packet(2, "OP_SENDINGPART"),
        packet(3, "OP_ASKSHAREDFILESDIRANS"),
        {"event": "upload_request_outcome", "keys": {"fileHash": "cd" * 16},
         "body": {"outcome": "requestWindowFull", "requestedBytes": 552960}},
    ]
    monkeypatch.setattr(diag_event_runs, "select_latest_diag_run", lambda *args, **kwargs: [tmp_path / "segment"])
    monkeypatch.setattr(diag_event_runs, "load_diag_event_segment", lambda *args, **kwargs: records)
    options = dict(process_id=1, peer=None, file_hash=digest, upload=True)
    result = module.require_native_browse_transfer_progress(tmp_path, **options)
    assert result["payloadBytesDuringBrowse"] == 400
    records[-1]["keys"]["fileHash"] = digest.upper()
    with pytest.raises(RuntimeError, match="requestWindowFull.*552960"):
        module.require_native_browse_transfer_progress(tmp_path, **options)


@pytest.mark.parametrize("identity", ["stock_emule", "amule"])
def test_native_browse_rated_fixture_uses_the_generated_publisher_profile(tmp_path, monkeypatch, identity):
    from emule_test_harness.scripted_actions import file_digests

    module = load_suite_module()
    monkeypatch.setattr(module, "get_workspace_output_root", lambda: tmp_path)
    monkeypatch.setattr(module, "NATIVE_BROWSE_FILES_PER_BUCKET", 2)
    leaves, expected = module.native_browse_catalog(tmp_path / "catalog", 1)
    assert len(leaves) == 1 and len(expected) == 2
    assert sorted(expected) == ["00000_000_browse alpha.mp3", "00000_001_browse_beta_[set].bin"]
    media = leaves[0] / module.NATIVE_BROWSE_MEDIA
    size, digest, _ = file_digests(media)
    assert expected[media.name] == (size, digest, leaves[0].name)
    data = media.read_bytes()
    assert data[:6] == b"ID3\x03\0\0"
    start = 10 + int.from_bytes(data[6:10], "big")  # the three tiny tags occupy <128 bytes
    assert b"TPE1" in data[:start] and b"TIT2" in data[:start] and b"TALB" in data[:start]
    assert data[start:] == (b"\xff\xfb\x94\x00" + bytes(380)) * 130

    profile = tmp_path / "profiles" / module.CLIENT_IDENTITIES[identity].profile_id
    config = profile / "profile-base" / "config" if identity == "stock_emule" else profile / "config"
    config.mkdir(parents=True)
    prefs = config / ("preferences.ini" if identity == "stock_emule" else "amule.conf")
    prefs.write_text("[eMule]\nNick=fixture\n", encoding="utf-8")
    executable = tmp_path / "client.exe"
    with pytest.raises(RuntimeError, match="outside the native browse run"):
        module.configure_native_browse_metadata(tmp_path, identity, profile, executable, digest)
    probe = module.configure_native_browse_metadata(tmp_path, identity, config, executable, digest)
    assert "Nick=fixture" in module.read_ini_text(prefs)
    if identity == "stock_emule":
        assert probe == "stock-id3"
        assert "ExtractMetaData=1" in module.read_ini_text(prefs)
        ratings = config / "fileinfo.ini"
    else:
        assert probe == "amule-helper-missing"
        executable.with_name("amule-media-probe.exe").touch()
        assert module.configure_native_browse_metadata(
            tmp_path, identity, config, executable, digest,
        ) == "amule-helper-present"
        ratings = prefs
    text = module.read_ini_text(ratings).replace("\r\n", "\n")
    assert text.count(f"[{digest.upper()}]\nRate=4\n") == 1


@pytest.mark.parametrize("probe", ["stock-id3", "amule-helper-present", "amule-helper-missing"])
def test_native_browse_exact_metadata_and_saved_controls(monkeypatch, probe):
    module = load_suite_module()
    source = {"address": "192.0.2.10", "port": 4662, "viewSharedFiles": True, "id": "9", "userHash": "ab" * 16}
    sparse = {"fileHash": "22" * 16, "displayName": "fixture.bin", "sizeBytes": 10, "directory": "root"}
    tags = {"rating": 4}
    if probe != "amule-helper-missing":
        tags.update(artist="Example Artist", album="Example Album", title="Example Title",
                    lengthSeconds=3, bitrateKbps=128)
    if probe == "amule-helper-present":
        tags["codec"] = "mp3"
    rated = {"fileHash": "33" * 16, "displayName": module.NATIVE_BROWSE_MEDIA,
             "sizeBytes": len(module.native_browse_silent_mp3()),
             "directory": "bucket_00000", "peerMetadata": tags}
    catalog = {row["displayName"]: (row["sizeBytes"], row["fileHash"], row["directory"])
               for row in (sparse, rated)}
    page = {"browseId": "7", "status": "complete", "total": 2, "offset": 0, "files": [sparse]}
    roster = [{"id": "42", "userHash": source["userHash"], "endpoint": "192.0.2.10:4662", "lastSuccessfulAt": 123}]
    saved = {"savedAt": 123, "offset": 0, "total": 1}
    replies = iter([[source], {"browseId": "7"}, page, {**page, "offset": 1, "files": [rated]},
                    roster, {**saved, "files": [sparse]}, roster, {**saved, "files": [rated]}])
    calls = []

    def request(_base_url, path, **_kwargs):
        calls.append(path)
        return {"status": 200, "raw_json": {"data": next(replies), "meta": {}}}

    monkeypatch.setattr(module.rest_smoke, "http_request", request)
    report = module.observe_native_peer_browse(
        "http://test", "fixture", "1", host="192.0.2.10", port=4662,
        file_hash=sparse["fileHash"], name=sparse["displayName"], size=10,
        expected_catalog=catalog, media_probe=probe,
    )
    assert calls[3].endswith("/7?limit=200&offset=1")
    assert calls[5].endswith("/42/browse-snapshot?filter=fixture.bin&limit=10")
    assert calls[7].endswith("/42/browse-snapshot?filter=00000_000_browse+alpha.mp3&limit=10")
    assert report["metadataControls"] == {"sparse": sparse, "rated": rated}
    assert report["savedMetadataControls"]["savedAt"] == 123
    assert report["mediaProbe"] == probe
    for bad_tags in (None, {}, {**tags, "rating": 204}, {**tags, "artist": "different"}):
        with pytest.raises(RuntimeError, match="metadata mismatch"):
            module.require_native_browse_metadata({**rated, "peerMetadata": bad_tags}, probe)
    with pytest.raises(RuntimeError, match="Sparse native browse"):
        module.verify_native_browse_catalog(
            None, {**page, "files": [{**sparse, "peerMetadata": None}, rated]},
            catalog, sparse_name=sparse["displayName"], probe=probe,
        )
    for stale in ({**sparse, "peerMetadata": {}}, {**rated, "peerMetadata": {"rating": 1}}):
        replies = iter([roster, {**saved, "files": [stale]}])
        monkeypatch.setattr(module.live_common, "wait_for", lambda read, *_: read())
        with pytest.raises(RuntimeError, match="Saved peer browse differs"):
            module.verify_saved_peer_browse(
                "http://test", "fixture", "192.0.2.10:4662", sparse if stale["sizeBytes"] == 10 else rated,
                exact=True, user_hash=source["userHash"],
            )


@pytest.mark.parametrize("disconnected", [False, True])
def test_observe_native_peer_browse_matches_endpoint_and_fixture(
    monkeypatch: pytest.MonkeyPatch, disconnected: bool,
) -> None:
    module = load_suite_module()
    endpoint = {"address": "192.0.2.10", "port": 4662,
                "viewSharedFiles": not disconnected, "id": "9007199254740993"}
    fixture = {"fileHash": "22" * 16, "displayName": "fixture.bin", "sizeBytes": 10, "directory": None}
    replies = iter([
        [{**endpoint, "port": 4663, "id": "2"},
         {**endpoint, "viewSharedFiles": disconnected, "id": "3"}, endpoint],
        {"browseId": "7"},
        {"browseId": "7", "status": "complete", "total": 1, "files": [fixture]},
    ])
    calls = []

    def request(_base_url, path, *, method="GET", **_kwargs):
        calls.append((method, path))
        return {"status": 200, "raw_json": {"data": next(replies), "meta": {}}}

    monkeypatch.setattr(module.rest_smoke, "http_request", request)
    report = module.observe_native_peer_browse(
        "http://test", "fixture", "1", host="192.0.2.10", port=4662,
        file_hash=fixture["fileHash"], name=fixture["displayName"], size=10, disconnected=disconnected,
    )
    path = "/api/v1/downloads/1/sources"
    assert calls == [
        ("GET", path),
        ("POST", f"{path}/9007199254740993/operations/browse"),
        ("GET", f"{path}/9007199254740993/operations/browse/7?limit=200"),
    ]
    assert report["file"] == fixture
    assert report.get("disconnectedAtStart", False) == disconnected


@pytest.mark.parametrize("job_id, item_status, item_http_status, accepted", [
    ("1", "accepted", 202, True),
    ("2", "accepted", 202, False),
    ("1", "unchanged", 200, False),
])
def test_start_stopped_download_requires_the_accepted_batch_item(
    monkeypatch, job_id, item_status, item_http_status, accepted,
) -> None:
    module = load_suite_module()
    item = {"id": job_id, "status": item_status, "httpStatus": item_http_status}

    def request(_base_url, path, *, method, api_key, json_body):
        assert (path, method, api_key, json_body) == (
            "/api/v1/downloads/start", "POST", "fixture", {"ids": ["1"]},
        )
        return {"status": 207, "raw_json": {"data": [item], "meta": {}}}

    monkeypatch.setattr(module.rest_smoke, "http_request", request)
    if accepted:
        assert module.start_stopped_download("http://test", "fixture", "1") == item
    else:
        with pytest.raises(RuntimeError):
            module.start_stopped_download("http://test", "fixture", "1")


def test_reverse_browse_without_scale_leaves_identity_fixture_unrated(tmp_path, monkeypatch, reverse_browse_suite):
    from emule_test_harness import rust_rest_contract

    module = reverse_browse_suite
    canary = {"displayName": "RustBrowseCanary.bin", "sizeBytes": 4096, "hash": "13" * 16}

    def write(path, size, *, seed):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(b"x")
        return "00" * 32

    monkeypatch.setattr(module, "write_fixture_file", write)
    monkeypatch.setattr(module.rust_local_ed2k, "request_json", lambda *_a, **_kw: pytest.fail("unexpected REST edit"))
    monkeypatch.setattr(module.rust_local_ed2k, "publish_shared_tree", lambda *_a, **_kw: {
        "directories": {"id": "test"}, "sharedFiles": {"matched": {"hash": "12" * 16, "ed2kLink": "test"}},
    })
    monkeypatch.setattr(rust_rest_contract, "iter_library_files", lambda *_a, **_kw: iter([canary]))
    fixture = module.publish_reverse_browse_fixture("http://test", "key", tmp_path, host="192.0.2.10", port=4662)
    assert fixture.canary == canary and fixture.rated is None and fixture.expected_count is None
    assert not list(tmp_path.rglob("*.mp3"))


@pytest.mark.parametrize("before", [0, 1])
def test_reverse_browse_catalog_includes_the_already_shared_transfer(tmp_path: Path, monkeypatch, before) -> None:
    from emule_test_harness import rust_rest_contract
    from emule_test_harness.scripted_actions import file_digests

    module = load_suite_module()
    share = tmp_path / "reverse-share"
    counts = iter([before, 370, 370, 370])
    edits = []
    media = share / "Canary" / "000001RustBrowseMedia.mp3"
    idle = {"phase": "idle", "running": False, "pending": False}
    scans = iter([
        {**idle, "running": True},
        {**idle, "pending": True},
        idle,
    ])

    def request(_url, method, route, _key, body=None, *, expected_status=None):
        if route.startswith("/api/v1/library/files/"):
            size, digest, _ = file_digests(media)
            assert route == f"/api/v1/library/files/{digest}"
            if method == "PATCH":
                assert body == {"comment": "", "rating": 4} and expected_status == 204
                edits.append(digest)
                return {}
            assert method == "GET" and edits == [digest]
            return {"hash": digest, "rating": 4, "displayName": media.name, "sizeBytes": size,
                    "sharingEnabled": True, "present": True}
        assert method == "GET"
        if route == "/api/v1/library/scan":
            return {"hashingCount": 0, "reloadProgress": next(scans)}
        assert route == "/api/v1/library/files?view=shared&limit=1&countTotal=true"
        return {"meta": {"total": next(counts)}}

    def wait(predicate, _timeout, _interval, _description):
        assert predicate() is False
        assert predicate() is False
        assert predicate() is True

    monkeypatch.setattr(module.rust_local_ed2k, "request_json", request)
    monkeypatch.setattr(module.live_common, "wait_for", wait)
    monkeypatch.setattr(module.rust_local_ed2k, "publish_shared_tree", lambda *_args, **_kwargs: {
        "directories": {"id": "test"},
        "sharedFiles": {"matched": {"hash": "12" * 16, "ed2kLink": "ed2k://|file|anchor|10|" + "12" * 16 + "|/"}},
    })
    canary_name = "000000RustBrowseCanary.bin"
    monkeypatch.setattr(rust_rest_contract, "iter_library_files", lambda *_args, **_kwargs: iter([
        {"displayName": canary_name, "sizeBytes": 4096, "hash": file_digests(share / "Canary" / canary_name)[1]},
    ]))

    fixture = module.publish_reverse_browse_fixture("http://test", "fixture", share, host="192.0.2.10", port=4662, buckets=1)

    assert fixture.expected_count == 370
    assert len(list(share.rglob("*.bin"))) == 369 - before
    assert fixture.rated["hash"] == edits[0] == file_digests(media)[1]
    assert media.read_bytes() == module.native_browse_silent_mp3(reverse=True) != module.native_browse_silent_mp3()
    assert (share / "Canary" / canary_name).stat().st_size == 4096
    assert fixture.anchor_sha256 == module.file_sha256(share / fixture.anchor_name)


def test_reverse_browse_reads_active_anchor_session_bytes(monkeypatch: pytest.MonkeyPatch) -> None:
    module = load_suite_module()
    anchor_hash = "12" * 16
    ready_row = {"requestedFileHash": anchor_hash, "uploadState": "uploading", "sessionUploadedBytes": 4096}
    responses = iter([
        [{**ready_row, "uploadState": "queued"}, {**ready_row, "requestedFileHash": "13" * 16}],
        [ready_row],
    ])

    def request(_url, route, **_kwargs):
        assert route == "/api/v1/uploads"
        return {"status": 200, "raw_json": {"data": next(responses), "meta": {"apiVersion": "v1"}}}

    def wait(predicate, _timeout, _interval, _description):
        assert predicate() is False
        assert predicate() is True

    monkeypatch.setattr(module.rest_smoke, "http_request", request)
    monkeypatch.setattr(module.live_common, "wait_for", wait)
    module.wait_for_reverse_browse_upload("http://test", "fixture", anchor_hash)


def _reverse_browse_trace(module, identity, *, fault=None):
    """Offer the two controls in different, pipelined virtual directories."""
    native_hash = b"n" * 16
    anchor, sparse, media = b"a" * 16, b"s" * 16, b"m" * 16
    size = 137 if identity == "amule" else 4096
    audio_size = len(module.native_browse_silent_mp3(reverse=True))
    controls = [
        {"hash": sparse.hex(), "displayName": "000000RustBrowseCanary.bin", "sizeBytes": size},
        {"hash": media.hex(), "displayName": "000001RustBrowseMedia.mp3", "sizeBytes": audio_size},
    ]
    total = 9964 if fault is None else 3
    fixture = module.ReverseBrowseFixture(
        "anchor.bin", anchor.hex(), "00" * 32, 1024, "", controls[0], total, controls[1],
    )
    evidence = module.ReverseBrowseEvidence(
        fixture, identity=identity, host="192.0.2.7", port=4662, user_hash=native_hash,
    )
    records = []

    def emit(name, payload, *, received=False):
        seq = len(records) + 1
        opcode = getattr(ed2k_wire, name)
        frame = ed2k_wire.encode_frame(opcode, payload)
        body = {
            "direction": "recv" if received else "send", "outcome": "accepted" if received else "send_succeeded",
            "flow": "listener", "transportMode": "obfuscated", "obfuscated": True,
            "protocolMarker": 0xE3, "protocolName": "ed2k", "opcode": opcode, "opcodeName": name,
            "clearFrameLen": len(frame), "clearFrameHex": frame.hex(),
            "payloadLen": len(payload), "payloadHex": payload.hex(), "payloadHexTruncated": False,
        }
        keys = {"peer": "192.0.2.7:51515", "protocolMarker": 0xE3, "opcode": opcode}
        if name != "OP_HELLO":
            keys["peerHash"] = native_hash.hex()
        if name == "OP_SENDINGPART":
            keys["fileHash"] = anchor.hex()
        records.append({"schema": "diag_event_v2", "processId": 37, "client": "rust", "family": "ed2k_tcp",
                        "event": "packet", "ts": "2026-01-01T00:00:01+00:00", "seq": seq,
                        "body": body, "keys": keys})

    def control(row, rated):
        tags = [ed2k_wire._short_string_tag(1, row["displayName"])]
        tags.append(b"\x89\x02" + bytes([size]) if row["sizeBytes"] < 256
                    else struct.pack("<BBH", 0x88, 2, row["sizeBytes"]))
        if rated or fault == "sparse":
            tags.append(b"\x89\xf7" + bytes([4 if fault == "rating" else 204]))
        if rated and fault != "rating-only":
            tags.append(b"\x95\x03Audio")
            numeric = (identity == "amule") != (fault == "branch")
            for index, (key, value) in enumerate((
                (b"Artist", b"Example Artist"), (b"Album", b"Example Album"), (b"Title", b"Example Title"),
                (b"length", 3), (b"bitrate", 128),
            )):
                tag_type = 9 if isinstance(value, int) else 0x10 + len(value)
                prefix = (bytes([0x80 | tag_type, 0xD0 + index]) if numeric
                          else struct.pack("<BH", tag_type, len(key)) + key)
                tags.append(prefix + (bytes([value]) if isinstance(value, int) else value))
        return bytes.fromhex(row["hash"]) + bytes(6) + struct.pack("<I", len(tags)) + b"".join(tags)

    version = 0x03060080 if identity == "amule" else 0x00012000
    if fault == "software":
        version ^= 3 << 24
    hello = ed2k_wire.peer_hello_payload(
        native_hash if fault != "hash" else b"x" * 16, 0, 4663 if fault == "port" else 4662, ((0xFB, version),),
    )
    emit("OP_HELLO", hello, received=True)
    emit("OP_ASKSHAREDDIRS", b"", received=True)
    # Exercise the full 27-bucket count without putting fixture paths on the wire.
    others = [ed2k_wire.encode_offer_file(file_hash=n.to_bytes(16, "little"), name=f"file{n}.bin", size=10)[4:]
              for n in range(total - 3)]
    if fault != "count":
        others.append(ed2k_wire.encode_offer_file(file_hash=anchor, name=fixture.anchor_name, size=1024)[4:])
    entries = [control(controls[0], False), *others, control(controls[1], True)]
    width = 512 if fault is None else 1
    pages = [entries[i:i + width] for i in range(0, len(entries), width)]
    labels = [b"\x0b\0" + f"Shared {index + 1:04}".encode() for index in range(len(pages))]
    emit("OP_ASKSHAREDDIRSANS", struct.pack("<I", len(labels)) + b"".join(labels))
    for index, label in enumerate(labels):
        if fault != "request" or index:
            emit("OP_ASKSHAREDFILESDIR", label, received=True)
    data_hash = anchor if fault != "anchor" else sparse
    emit("OP_SENDINGPART", data_hash + struct.pack("<II", 0, 50) + bytes(50))
    for label, page in reversed(list(zip(labels, pages, strict=True))):
        emit("OP_ASKSHAREDFILESDIRANS", label + struct.pack("<I", len(page)) + b"".join(page))
    last = records[-1]
    if fault == "source-port":
        last["keys"]["peer"] = "192.0.2.7:55555"
    elif fault == "peer-hash":
        last["keys"]["peerHash"] = "ab" * 16
    elif fault == "process":
        last["processId"] = 50
    elif fault == "wrong-opcode":
        last["keys"]["opcode"] = last["body"]["opcode"] = 0x5F
    elif fault == "truncated":
        last["body"]["payloadHexTruncated"] = True
    elif fault == "failed-send":
        last["body"]["outcome"] = "send_failed"
    elif fault == "frame":
        last["body"]["clearFrameHex"] = "c5" + last["body"]["clearFrameHex"][2:]
    return records, dict(process_id=37, file_hash=anchor.hex(), upload=True, peer=None, reverse=evidence)


@pytest.fixture(scope="module")
def reverse_browse_suite():
    return load_suite_module()


@pytest.mark.parametrize("identity", ["stock_emule", "amule"])
@pytest.mark.parametrize("fault", [None, "hash", "port", "software", "sparse", "rating", "rating-only", "branch",
                                  "source-port", "peer-hash", "process", "wrong-opcode", "truncated", "failed-send",
                                  "frame", "count", "request", "anchor"])
def test_reverse_browse_proves_native_wire_metadata_in_one_transfer_scan(
    tmp_path, monkeypatch, identity, fault, reverse_browse_suite,
):
    from emule_test_harness import diag_event_runs

    module = reverse_browse_suite
    records, options = _reverse_browse_trace(module, identity, fault=fault)
    selected = [tmp_path / "first", tmp_path / "second"]
    loads = []

    def load(path, *, allow_incomplete_tail):
        loads.append(path)
        return records[:3] if path == selected[0] else records[3:]

    monkeypatch.setattr(diag_event_runs, "select_latest_diag_run", lambda *a, **kw: selected)
    monkeypatch.setattr(diag_event_runs, "load_diag_event_segment", load)
    if fault:
        with pytest.raises(RuntimeError):
            module.require_native_browse_transfer_progress(tmp_path, **options)
        return
    result = module.require_native_browse_transfer_progress(tmp_path, **options)
    assert loads == selected and result["payloadBytesDuringBrowse"] == 50
    proof = result["reverseMetadata"]
    assert (proof["identity"], proof["total"], proof["directoryReplies"]) == (identity, 9964, 20)
    assert proof["controls"]["sparse"]["wireMetadata"] == {}
    assert proof["controls"]["rated"]["directory"] == "Shared 0020"
    tags = proof["controls"]["rated"]["wireMetadata"]
    assert tags["0xf7"] == 204
    assert tags["0xd0" if identity == "amule" else "Artist"] == "Example Artist"
    assert tags["0xd4" if identity == "amule" else "bitrate"] == 128


def test_stock_login_wait_ignores_pre_reconnect_id_and_handles_rotation(tmp_path: Path) -> None:
    module = load_suite_module()
    log = tmp_path / "stock-fixture.log"
    log.write_text("26/11/2026 10:47:01: New client ID is 4\n", encoding="utf-16")
    previous = log.stat()
    assert module.stock_client_id_after(log, previous) is None

    with log.open("ab") as stream:
        stream.write("26/11/2026 10:48:59: New client ID is 6\r\n".encode("utf-16-le"))
    assert module.stock_client_id_after(log, previous) == 6

    log.rename(tmp_path / "rotated.log")
    log.write_text("26/11/2026 10:48:59: New client ID is 7\n", encoding="utf-16")
    assert module.stock_client_id_after(log, previous) == 7


def test_transfer_diagnostics_preserves_retired_hashset_provenance(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    module = load_suite_module()
    verified = {"known_file_id": 5, "md4_hashset": ["22" * 16]}
    manifest = {
        "job_id": "17", "file_hash": "11" * 16, "file_size": 9_728_001,
        "internal_storage_retired": True, "md4_hashset": [],
        "verified_local_content": verified,
    }
    captured: dict[str, object] = {}
    monkeypatch.setattr(module.rust_metadata, "read_download_job_manifest",
                        lambda path, job_id: manifest if job_id == "17" else None)
    monkeypatch.setattr(module.converged_live_wire, "load_current_diag_capture",
                        lambda *args, **kwargs: SimpleNamespace(records=[], selected_segments=[]))

    def build(**kwargs):
        captured.update(kwargs)
        return {"ok": True}

    monkeypatch.setattr(module.transfer_diagnostic_evidence,
                        "build_transfer_diagnostic_evidence", build)
    result = module.collect_transfer_diagnostics(
        download_id="17", file_hash="11" * 16, expected_file_name="fixture.bin",
        expected_file_size=9_728_001, expected_transport_mode="plaintext",
        expected_payload_encoding="uncompressed", rust_metadata_path=tmp_path / "metadata.db",
        metadata_recovery_required=False, expected_source_host="192.0.2.44",
        expected_source_port=4662, expected_source_user_hash="33" * 16,
        buddy_callback_evidence=None, direct_callback_evidence=None,
        relayed_reask_evidence=None, server_callback_evidence=None,
        server_login_evidence=None, server_search_evidence=None,
        server_source_evidence=None, server_tcp_metadata_evidence=None,
        server_udp_metadata_evidence=None, rust_diagnostics_dir=tmp_path / "rust",
        rust_process_id=101, mfc_diagnostics_dir=tmp_path / "mfc", mfc_process_id=202,
    )
    assert captured["rust_manifest"] is manifest
    assert captured["rust_verified_content"] is verified
    assert manifest["md4_hashset"] == []
    assert result["captures"]["rust"]["processId"] == 101


def load_script_module(filename: str, module_name: str):
    """Loads one hyphenated script by filename for unit tests."""

    repo_root = Path(__file__).resolve().parents[2]
    module_path = repo_root / "scripts" / filename
    spec = importlib.util.spec_from_file_location(module_name, module_path)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def test_resolve_manifest_repo_uses_workspace_deps(tmp_path: Path) -> None:
    module = load_suite_module()
    workspace = tmp_path / "workspaces" / "workspace"
    repo = tmp_path / "repos" / "ed2k-server"
    workspace.mkdir(parents=True)
    repo.mkdir(parents=True)
    (repo / "Cargo.toml").write_text(
        "[package]\nname = 'ed2k-server'\n", encoding="utf-8"
    )
    (workspace / "deps.json").write_text(
        json.dumps(
            {"workspace": {"repos": {"ed2k_server": "..\\..\\repos\\ed2k-server"}}}
        ),
        encoding="utf-8",
    )

    assert module.resolve_manifest_repo(workspace, "ed2k_server") == repo.resolve()


def test_source_lifecycle_arguments_are_opt_in() -> None:
    module = load_suite_module()

    defaults = module.parse_args(["--lan-bind-addr", "192.0.2.10"])
    enabled = module.parse_args(
        [
            "--lan-bind-addr",
            "192.0.2.10",
            "--verify-source-lifecycle",
            "--source-withdraw-timeout-seconds",
            "45",
        ]
    )

    assert defaults.verify_source_lifecycle is False
    assert defaults.verify_offerfiles_v1_stock_fallback is False
    assert defaults.verify_unlimited_offers is False
    assert defaults.verify_delayed_offers is False
    assert defaults.verify_search_phrases is False
    assert defaults.source_withdraw_timeout_seconds == 30.0
    assert defaults.protocol_case is None
    assert defaults.transfer_scenario == module.FULL_METADATA_LINK
    assert enabled.verify_source_lifecycle is True
    assert enabled.source_withdraw_timeout_seconds == 45.0


def test_phrase_searches_need_separate_stock_login() -> None:
    module = load_suite_module()
    args = ["--lan-bind-addr", "192.0.2.10", "--client2-identity", "stock_emule", "--verify-search-phrases"]
    module.validate_args(module.parse_args(args))
    for other in ("--verify-legacy-offer-budget", "--verify-unlimited-offers", "--verify-offerfiles-v1-stock-fallback"):
        with pytest.raises(ValueError, match="Phrase searches"):
            module.validate_args(module.parse_args([*args, other]))


def test_phrase_searches_require_exact_order_and_document_and_audio_families(monkeypatch) -> None:
    module = load_suite_module()
    packets = []
    wire = SimpleNamespace(send=lambda opcode, data: packets.append((opcode, data)))
    names = iter(module.PHRASE_SEARCH_FILES)
    observer = SimpleNamespace(wait_for_file=lambda *_: {"indexed": True, "name": next(names)})
    entries = module.publish_phrase_search_files(wire, observer, 5.0)
    assert len(packets) == 1 and packets[0][0] == module.ed2k_wire.OP_OFFERFILES
    decoded = module.ed2k_wire.decode_offer_files(packets[0][1])
    assert [row["fileHash"] for row in decoded] == [entry["hash"] for entry in entries]
    assert [row["sizeLow"] for row in decoded] == [entry["size"] for entry in entries]
    monkeypatch.setattr(module.rust_local_ed2k, "request_json", lambda *_: {"id": "test"})

    def run(quoted, *, stale_type=False, unclassified="Unknown"):
        results = iter([
            (0, 1, 2, 3), quoted, (0,), (3,),
            range(4, 16), (4,), (5,), (6,), (7, 8), (9,), (10, 11), (12,), (13,),
        ])
        families = [
            "Doc", "Doc", "Doc", "Audio", "Audio", "Video", "Image", "Pro", "Pro", "Doc",
            "Arc", "Arc", "Iso", "EmuleCollection", unclassified, unclassified,
        ]
        if stale_type:
            families[4] = "Video"

        def read(*_):
            items = [dict(entries[i], fileType=families[i]) for i in next(results)]
            return {"status": "complete", "items": items, "total": len(items)}

        monkeypatch.setattr(module.rust_local_ed2k, "read_search_snapshot", read)
        evidence = []
        module.observe_phrase_searches("local", "test", entries, 5.0, evidence)
        return [(row["request"]["query"], row["request"]["type"]) for row in evidence]

    assert run((3, 0)) == [
        ("Alpha Beta", ""), ('"Alpha Beta"', ""), ('"Alpha Beta"', "doc"), ('"Alpha Beta"', "audio"),
        ("Orchid", ""), ("Orchid", "audio"), ("Orchid", "video"), ("Orchid", "image"),
        ("Orchid", "pro"), ("Orchid", "doc"), ("Orchid", "arc"), ("Orchid", "iso"),
        ("Orchid", "emulecollection"),
    ]
    with pytest.raises(RuntimeError, match="Wrong local search families"):
        run((0, 3), stale_type=True)
    with pytest.raises(RuntimeError, match="Wrong local search families"):
        run((0, 3), unclassified="Pro")
    for wrong in [(0, 1, 2, 3), (0,), (0, 3, 3)]:
        with pytest.raises(RuntimeError, match="wrong rows"):
            run(wrong)


def test_delayed_ident_requires_its_own_session_and_current_server() -> None:
    module = load_suite_module()
    args = ["--lan-bind-addr", "192.0.2.10", "--client2-identity", "stock_emule", "--verify-delayed-offers"]
    for extra in (["--ed2k-server-repo", "alternate"], ["--ed2k-server-connect-address", "192.0.2.1"]):
        with pytest.raises(ValueError, match="Delayed offers"):
            module.validate_args(module.parse_args([*args, *extra]))
    accepted = module.parse_args(args)
    module.validate_args(accepted)
    assert not module.historical_server_allowed(accepted)
    for flag in ("--verify-unlimited-offers", "--verify-legacy-offer-budget", "--verify-offerfiles-v1-stock-fallback",
                 "--verify-search-phrases", "--verify-source-lifecycle"):
        with pytest.raises(ValueError, match="Delayed offers"):
            module.validate_args(module.parse_args([*args, flag]))


def test_unlimited_offers_excludes_other_offer_policies() -> None:
    module = load_suite_module()
    args = ["--lan-bind-addr", "192.0.2.10", "--client2-identity", "stock_emule", "--verify-unlimited-offers"]
    module.validate_args(module.parse_args(args))
    for other in ("--verify-legacy-offer-budget", "--verify-offerfiles-v1-stock-fallback"):
        with pytest.raises(ValueError, match="Unlimited offers"):
            module.validate_args(module.parse_args([*args, other]))


def test_unlimited_offers_requires_one_epoch_and_the_missing_hash() -> None:
    module = load_suite_module()
    hashes = [index.to_bytes(16, "little") for index in range(1, 202)]
    catalog = {digest.hex() for digest in hashes}

    def packet(values, minute):
        payload = struct.pack("<I", len(values)) + b"".join(
            ed2k_wire.encode_offer_file(file_hash=digest, name="sample.bin", size=4)[4:] for digest in values
        )
        return {"opcode": ed2k_wire.OP_OFFERFILES, "payload_hex": payload.hex(),
                "ts_utc": f"2026-01-01T00:0{minute}:00Z"}

    login = {"opcode": ed2k_wire.OP_LOGINREQUEST}
    first = packet(hashes[1:], 0)
    last = packet(hashes[:1], 1)
    evidence = {}
    check = module.require_unlimited_offer_packets
    assert check([login, first, last], catalog, evidence) == hashes[0].hex()
    assert evidence == {"loginCount": 1, "packetCounts": [200, 1], "intervalSeconds": 60.0}
    for packets in ([login, first], [login, first, login, last], [login, first, last, last],
                    [login, first, packet(hashes[-1:], 1)], [login, first, packet(hashes[:1], 0)]):
        with pytest.raises(RuntimeError):
            check(packets, catalog, {})


def test_unlimited_offers_retains_stalled_progress(monkeypatch, tmp_path: Path) -> None:
    module = load_suite_module()
    control = SimpleNamespace(
        stats=lambda: {"data": {"soft_limit_files": 0, "offerfiles_v1": False}},
        wait_for_client_shared_files=lambda *_: {"shared_files": 200},
    )
    current = {"offerFilesPublishedEntries": 200, "offerFilesPendingEntries": 0, "offerFilesMode": "legacy"}
    monkeypatch.setattr(module.rust_local_ed2k, "request_json", lambda *_: {
        "servers": {"currentServer": current}, "ed2kPublish": {"publishedEntries": 200},
    })
    monkeypatch.setattr(module.converged_live_wire, "load_current_diag_capture",
                        lambda *args, **kwargs: SimpleNamespace(records=[]))
    monkeypatch.setattr(module, "legacy_offer_packet_counts", lambda *_: [200])
    monkeypatch.setattr(module, "time", SimpleNamespace(monotonic=lambda: 0))
    evidence = {}
    with pytest.raises(RuntimeError, match=r"indexed 200 of 201.*batches=\[200\]"):
        module.observe_unlimited_offers(
            evidence=evidence, catalog={f"{i:032x}" for i in range(201)}, base_url="http://127.0.0.1",
            api_key="test", server_control=control, file_observer=SimpleNamespace(host="192.0.2.1", port=4661),
            diagnostics_dir=tmp_path, process_id=1, timeout_seconds=0,
        )
    assert evidence["nextTick"]["diagnostics"]["publishedEntries"] == 200
    assert "afterQuietTick" not in evidence


def test_ed2k_server_connect_address_defaults_to_p2p_and_accepts_override() -> None:
    module = load_suite_module()

    defaults = module.parse_args(["--lan-bind-addr", "192.0.2.10"])
    overridden = module.parse_args(
        [
            "--lan-bind-addr",
            "192.0.2.10",
            "--ed2k-server-connect-address",
            "172.20.32.2",
        ]
    )

    assert defaults.ed2k_server_connect_address is None
    assert (
        module.resolve_ed2k_server_connect_address(defaults.ed2k_server_connect_address)
        is None
    )
    assert (
        module.resolve_ed2k_server_connect_address(
            overridden.ed2k_server_connect_address
        )
        == "172.20.32.2"
    )


def test_server_login_collection_returns_failed_snapshot_with_capture_provenance(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    module = load_suite_module()
    rust_segment = tmp_path / "rust.jsonl"
    mfc_segment = tmp_path / "mfc.jsonl"
    failed_evidence = {
        "schema": "emulebb-build-tests.deterministic-server-login-diagnostics",
        "ok": False,
        "failures": ["client.rust"],
    }

    def load_capture(
        _directory: Path, *, side: str, **_kwargs: object
    ) -> SimpleNamespace:
        segment = rust_segment if side == "rust" else mfc_segment
        return SimpleNamespace(records=[], selected_segments=[segment])

    monkeypatch.setattr(
        module.converged_live_wire, "load_current_diag_capture", load_capture
    )
    monkeypatch.setattr(
        module.server_login_diagnostic_evidence,
        "build_server_login_diagnostic_evidence",
        lambda **_kwargs: dict(failed_evidence),
    )

    result = module.collect_server_login_diagnostics(
        server_endpoint="127.0.0.1:4661",
        rust_nickname="rust",
        rust_tcp_port=4662,
        mfc_nickname="mfc",
        mfc_tcp_port=4663,
        expected_transport_plan=("obfuscated", "plaintext"),
        rust_diagnostics_dir=tmp_path / "rust",
        rust_process_id=101,
        mfc_diagnostics_dir=tmp_path / "mfc",
        mfc_process_id=202,
    )

    assert result["ok"] is False
    assert result["captures"] == {
        "rust": {
            "processId": 101,
            "diagnosticsDir": str(tmp_path / "rust"),
            "selectedSegments": [str(rust_segment)],
        },
        "mfc": {
            "processId": 202,
            "diagnosticsDir": str(tmp_path / "mfc"),
            "selectedSegments": [str(mfc_segment)],
        },
    }


def test_server_callback_collection_preserves_capture_provenance(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    module = load_suite_module()
    rust_segment = tmp_path / "rust.jsonl"
    mfc_segment = tmp_path / "mfc.jsonl"
    callback_evidence = {
        "schema": "emulebb-build-tests.deterministic-server-callback-diagnostics.v1",
        "ok": True,
    }

    def load_capture(
        _directory: Path, *, side: str, **_kwargs: object
    ) -> SimpleNamespace:
        segment = rust_segment if side == "rust" else mfc_segment
        return SimpleNamespace(records=[], selected_segments=[segment])

    monkeypatch.setattr(
        module.converged_live_wire, "load_current_diag_capture", load_capture
    )
    monkeypatch.setattr(
        module.server_callback_diagnostic_evidence,
        "build_server_callback_diagnostic_evidence",
        lambda **_kwargs: dict(callback_evidence),
    )

    result = module.collect_server_callback_diagnostics(
        server_endpoint="127.0.0.1:4661",
        requester_port=4662,
        targets={"rust": {}, "mfc": {}},
        requester_results={"rust": {}, "mfc": {}},
        rust_diagnostics_dir=tmp_path / "rust",
        rust_process_id=101,
        mfc_diagnostics_dir=tmp_path / "mfc",
        mfc_process_id=202,
    )

    assert result["captures"] == {
        "rust": {
            "processId": 101,
            "diagnosticsDir": str(tmp_path / "rust"),
            "selectedSegments": [str(rust_segment)],
        },
        "mfc": {
            "processId": 202,
            "diagnosticsDir": str(tmp_path / "mfc"),
            "selectedSegments": [str(mfc_segment)],
        },
    }


def test_callback_targets_come_from_accepted_lowid_logins(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    module = load_suite_module()
    monkeypatch.setattr(
        module.server_login_diagnostic_evidence,
        "require_server_login_diagnostic_evidence",
        lambda _report: None,
    )
    login = {
        "clients": {
            "rust": {
                "decodedLogin": {"user_hash": "11" * 16},
                "decodedIdChange": {"assigned_id": 7, "id_kind": "low-id"},
            },
            "mfc": {
                "decodedLogin": {"user_hash": "22" * 16},
                "decodedIdChange": {"assigned_id": 9, "id_kind": "low-id"},
            },
        },
        "expectedClients": {
            "rust": {"tcpPort": 4662},
            "mfc": {"tcpPort": 4663},
        },
    }

    assert module.callback_targets_from_login_evidence(login) == {
        "rust": {
            "clientId": 7,
            "idKind": "low-id",
            "tcpPort": 4662,
            "userHash": "11" * 16,
        },
        "mfc": {
            "clientId": 9,
            "idKind": "low-id",
            "tcpPort": 4663,
            "userHash": "22" * 16,
        },
    }


def test_server_tcp_metadata_collection_preserves_capture_provenance(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    module = load_suite_module()
    rust_segment = tmp_path / "rust.jsonl"
    mfc_segment = tmp_path / "mfc.jsonl"
    built = {
        "schema": module.server_tcp_metadata_diagnostic_evidence.SCHEMA,
        "ok": False,
        "failures": ["client.rust"],
    }
    calls: list[dict[str, object]] = []

    def load_capture(
        _directory: Path, *, side: str, **_kwargs: object
    ) -> SimpleNamespace:
        segment = rust_segment if side == "rust" else mfc_segment
        return SimpleNamespace(records=[{"side": side}], selected_segments=[segment])

    def build(**kwargs: object) -> dict[str, object]:
        calls.append(kwargs)
        return dict(built)

    monkeypatch.setattr(
        module.converged_live_wire, "load_current_diag_capture", load_capture
    )
    monkeypatch.setattr(
        module.server_tcp_metadata_diagnostic_evidence,
        "build_server_tcp_metadata_diagnostic_evidence",
        build,
    )
    snapshots = {"rust": {"connected": True}, "mfc": {"connected": True}}

    result = module.collect_server_tcp_metadata_diagnostics(
        server_endpoint="127.0.0.1:4661",
        rest_snapshots=snapshots,
        rust_diagnostics_dir=tmp_path / "rust",
        rust_process_id=101,
        mfc_diagnostics_dir=tmp_path / "mfc",
        mfc_process_id=202,
    )

    assert calls == [
        {
            "server_endpoint": "127.0.0.1:4661",
            "seed_name": module.SERVER_METADATA_SEED_NAME,
            "expected_name": module.SERVER_IDENT_NAME,
            "expected_description": module.SERVER_IDENT_DESCRIPTION,
            "rust_records": [{"side": "rust"}],
            "mfc_records": [{"side": "emule"}],
            "rest_snapshots": snapshots,
        }
    ]
    assert result["captures"] == {
        "rust": {
            "processId": 101,
            "diagnosticsDir": str(tmp_path / "rust"),
            "selectedSegments": [str(rust_segment)],
        },
        "mfc": {
            "processId": 202,
            "diagnosticsDir": str(tmp_path / "mfc"),
            "selectedSegments": [str(mfc_segment)],
        },
    }


def test_server_udp_metadata_collection_preserves_capture_provenance(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    module = load_suite_module()
    rust_segment = tmp_path / "rust.jsonl"
    mfc_segment = tmp_path / "mfc.jsonl"
    built = {
        "schema": module.server_udp_metadata_diagnostic_evidence.SCHEMA,
        "passed": False,
        "failures": ["client.rust"],
    }
    calls: list[dict[str, object]] = []

    def load_capture(
        _directory: Path, *, side: str, **_kwargs: object
    ) -> SimpleNamespace:
        segment = rust_segment if side == "rust" else mfc_segment
        return SimpleNamespace(records=[{"side": side}], selected_segments=[segment])

    def build(**kwargs: object) -> dict[str, object]:
        calls.append(kwargs)
        return dict(built)

    monkeypatch.setattr(
        module.converged_live_wire, "load_current_diag_capture", load_capture
    )
    monkeypatch.setattr(
        module.server_udp_metadata_diagnostic_evidence,
        "build_server_udp_metadata_diagnostic_evidence",
        build,
    )
    snapshots = {"rust": {"connected": True}, "mfc": {"connected": True}}

    result = module.collect_server_udp_metadata_diagnostics(
        anchor_server_endpoint="127.0.0.1:4661",
        target_server_endpoint="127.0.0.1:4761",
        target_udp_endpoint="127.0.0.1:4765",
        rest_snapshots=snapshots,
        rust_diagnostics_dir=tmp_path / "rust",
        rust_process_id=101,
        mfc_diagnostics_dir=tmp_path / "mfc",
        mfc_process_id=202,
    )

    assert calls == [
        {
            "anchor_server_endpoint": "127.0.0.1:4661",
            "target_server_endpoint": "127.0.0.1:4761",
            "target_udp_endpoint": "127.0.0.1:4765",
            "seed_name": module.SERVER_METADATA_SEED_NAME,
            "seed_description": module.SERVER_METADATA_SEED_DESCRIPTION,
            "expected_name": module.SERVER_IDENT_NAME,
            "expected_description": module.SERVER_IDENT_DESCRIPTION,
            "expected_users": 1,
            "expected_files": 1,
            "rust_records": [{"side": "rust"}],
            "mfc_records": [{"side": "emule"}],
            "rest_snapshots": snapshots,
        }
    ]
    assert result["captures"] == {
        "rust": {
            "processId": 101,
            "diagnosticsDir": str(tmp_path / "rust"),
            "selectedSegments": [str(rust_segment)],
        },
        "mfc": {
            "processId": 202,
            "diagnosticsDir": str(tmp_path / "mfc"),
            "selectedSegments": [str(mfc_segment)],
        },
    }


@pytest.mark.parametrize("address", ["0.0.0.0", "ff02::1", "not-an-address"])
def test_ed2k_server_connect_address_rejects_non_unicast_ipv4(address: str) -> None:
    module = load_suite_module()

    with pytest.raises(ValueError, match="--ed2k-server-connect-address"):
        module.resolve_ed2k_server_connect_address(address)


def test_offerfiles_v1_fallback_requires_stock_family_lifecycle() -> None:
    module = load_suite_module()
    wrong_client = module.parse_args(
        [
            "--lan-bind-addr",
            "192.0.2.10",
            "--verify-source-lifecycle",
            "--verify-offerfiles-v1-stock-fallback",
        ]
    )
    missing_lifecycle = module.parse_args(
        [
            "--lan-bind-addr",
            "192.0.2.10",
            "--client2-identity",
            "stock_emule",
            "--verify-offerfiles-v1-stock-fallback",
        ]
    )

    with pytest.raises(ValueError, match="stock_emule or amule"):
        module.validate_args(wrong_client)
    with pytest.raises(ValueError, match="requires --verify-source-lifecycle"):
        module.validate_args(missing_lifecycle)


def test_mfc_oracle_requires_explicit_protocol_case() -> None:
    module = load_suite_module()
    missing = module.parse_args(["--lan-bind-addr", "192.0.2.10"])
    selected = module.parse_args(
        [
            "--lan-bind-addr",
            "192.0.2.10",
            "--protocol-case",
            "obfuscated-required-compressible",
        ]
    )

    with pytest.raises(ValueError, match="explicit --protocol-case"):
        module.validate_args(missing)
    module.validate_args(selected)
    assert selected.protocol_case == "obfuscated-required-compressible"


def test_mfc_oracle_requires_fixture_large_enough_for_startup_hashsets() -> None:
    module = load_suite_module()
    args = module.parse_args(
        [
            "--lan-bind-addr",
            "192.0.2.10",
            "--protocol-case",
            "plain-server-plain-clients",
            "--fixture-size-bytes",
            str(module.rust_metadata.ED2K_PART_SIZE),
        ]
    )

    with pytest.raises(ValueError, match="larger than one eD2K part"):
        module.validate_args(args)


def test_hash_only_metadata_recovery_uses_one_canonical_transport_case() -> None:
    module = load_suite_module()
    wrong_case = module.parse_args(
        [
            "--lan-bind-addr",
            "192.0.2.10",
            "--protocol-case",
            "obfuscated-preferred",
            "--transfer-scenario",
            module.HASH_ONLY_METADATA_RECOVERY,
        ]
    )
    canonical = module.parse_args(
        [
            "--lan-bind-addr",
            "192.0.2.10",
            "--protocol-case",
            "obfuscated-required",
            "--transfer-scenario",
            module.HASH_ONLY_METADATA_RECOVERY,
        ]
    )

    with pytest.raises(ValueError, match="single canonical obfuscated-required"):
        module.validate_args(wrong_case)
    module.validate_args(canonical)


@pytest.mark.parametrize(
    "scenario_name",
    ["SERVER_KEYWORD_SEARCH", "SERVER_ADVANCED_SEARCH"],
)
def test_server_search_variants_use_one_canonical_oracle_case(
    scenario_name: str,
) -> None:
    module = load_suite_module()
    scenario = getattr(module, scenario_name)
    wrong_client = module.parse_args(
        [
            "--lan-bind-addr",
            "192.0.2.10",
            "--client2-identity",
            "stock_emule",
            "--transfer-scenario",
            scenario,
        ]
    )
    wrong_case = module.parse_args(
        [
            "--lan-bind-addr",
            "192.0.2.10",
            "--protocol-case",
            "obfuscated-preferred",
            "--transfer-scenario",
            scenario,
        ]
    )
    canonical = module.parse_args(
        [
            "--lan-bind-addr",
            "192.0.2.10",
            "--protocol-case",
            "obfuscated-required",
            "--transfer-scenario",
            scenario,
        ]
    )

    with pytest.raises(ValueError, match="MFC diagnostics oracle"):
        module.validate_args(wrong_client)
    with pytest.raises(ValueError, match="single canonical obfuscated-required"):
        module.validate_args(wrong_case)
    module.validate_args(canonical)
    assert (
        canonical.fixture_size_bytes
        == module.DEFAULT_SERVER_PROTOCOL_FIXTURE_SIZE_BYTES
    )


def test_server_tcp_source_accepts_canonical_plaintext_and_obfuscated_cases() -> None:
    module = load_suite_module()
    wrong_client = module.parse_args(
        [
            "--lan-bind-addr",
            "192.0.2.10",
            "--client2-identity",
            "stock_emule",
            "--transfer-scenario",
            module.SERVER_TCP_SOURCE,
        ]
    )
    wrong_case = module.parse_args(
        [
            "--lan-bind-addr",
            "192.0.2.10",
            "--protocol-case",
            "obfuscated-preferred",
            "--transfer-scenario",
            module.SERVER_TCP_SOURCE,
        ]
    )
    canonical = module.parse_args(
        [
            "--lan-bind-addr",
            "192.0.2.10",
            "--protocol-case",
            "plain-server-plain-clients",
            "--transfer-scenario",
            module.SERVER_TCP_SOURCE,
        ]
    )
    obfuscated = module.parse_args(
        [
            "--lan-bind-addr",
            "192.0.2.10",
            "--protocol-case",
            "obfuscated-required",
            "--transfer-scenario",
            module.SERVER_TCP_SOURCE,
        ]
    )

    with pytest.raises(ValueError, match="MFC diagnostics oracle"):
        module.validate_args(wrong_client)
    with pytest.raises(ValueError, match="canonical plaintext or obfuscated-required"):
        module.validate_args(wrong_case)
    module.validate_args(canonical)
    module.validate_args(obfuscated)
    assert (
        canonical.fixture_size_bytes
        == module.DEFAULT_SERVER_PROTOCOL_FIXTURE_SIZE_BYTES
    )


def test_server_tcp_metadata_uses_one_canonical_oracle_case() -> None:
    module = load_suite_module()
    wrong_client = module.parse_args(
        [
            "--lan-bind-addr",
            "192.0.2.10",
            "--client2-identity",
            "stock_emule",
            "--transfer-scenario",
            module.SERVER_TCP_METADATA,
        ]
    )
    wrong_case = module.parse_args(
        [
            "--lan-bind-addr",
            "192.0.2.10",
            "--protocol-case",
            "obfuscated-preferred",
            "--transfer-scenario",
            module.SERVER_TCP_METADATA,
        ]
    )
    canonical = module.parse_args(
        [
            "--lan-bind-addr",
            "192.0.2.10",
            "--protocol-case",
            "obfuscated-required",
            "--transfer-scenario",
            module.SERVER_TCP_METADATA,
        ]
    )

    with pytest.raises(ValueError, match="MFC diagnostics oracle"):
        module.validate_args(wrong_client)
    with pytest.raises(ValueError, match="single canonical obfuscated-required"):
        module.validate_args(wrong_case)
    module.validate_args(canonical)
    assert (
        canonical.fixture_size_bytes
        == module.DEFAULT_SERVER_PROTOCOL_FIXTURE_SIZE_BYTES
    )


def test_server_udp_metadata_uses_one_canonical_plaintext_oracle_case() -> None:
    module = load_suite_module()
    wrong_client = module.parse_args(
        [
            "--lan-bind-addr",
            "192.0.2.10",
            "--client2-identity",
            "stock_emule",
            "--transfer-scenario",
            module.SERVER_UDP_METADATA,
        ]
    )
    wrong_case = module.parse_args(
        [
            "--lan-bind-addr",
            "192.0.2.10",
            "--protocol-case",
            "obfuscated-required",
            "--transfer-scenario",
            module.SERVER_UDP_METADATA,
        ]
    )
    canonical = module.parse_args(
        [
            "--lan-bind-addr",
            "192.0.2.10",
            "--protocol-case",
            "plain-server-plain-clients",
            "--transfer-scenario",
            module.SERVER_UDP_METADATA,
        ]
    )

    with pytest.raises(ValueError, match="MFC diagnostics oracle"):
        module.validate_args(wrong_client)
    with pytest.raises(ValueError, match="single canonical plaintext"):
        module.validate_args(wrong_case)
    module.validate_args(canonical)
    assert (
        canonical.fixture_size_bytes
        == module.DEFAULT_SERVER_PROTOCOL_FIXTURE_SIZE_BYTES
    )


@pytest.mark.parametrize(
    "scenario_constant", ["SERVER_UDP_SOURCE_V1", "SERVER_UDP_SOURCE_V2"]
)
def test_server_udp_source_uses_one_canonical_plaintext_oracle_case(
    scenario_constant: str,
) -> None:
    module = load_suite_module()
    scenario = getattr(module, scenario_constant)
    wrong_client = module.parse_args(
        [
            "--lan-bind-addr",
            "192.0.2.10",
            "--client2-identity",
            "stock_emule",
            "--transfer-scenario",
            scenario,
        ]
    )
    wrong_case = module.parse_args(
        [
            "--lan-bind-addr",
            "192.0.2.10",
            "--protocol-case",
            "obfuscated-required",
            "--transfer-scenario",
            scenario,
        ]
    )
    canonical = module.parse_args(
        [
            "--lan-bind-addr",
            "192.0.2.10",
            "--protocol-case",
            "plain-server-plain-clients",
            "--transfer-scenario",
            scenario,
        ]
    )

    with pytest.raises(ValueError, match="MFC diagnostics oracle"):
        module.validate_args(wrong_client)
    with pytest.raises(ValueError, match="single canonical plaintext"):
        module.validate_args(wrong_case)
    module.validate_args(canonical)
    assert (
        canonical.fixture_size_bytes
        == module.DEFAULT_SERVER_PROTOCOL_FIXTURE_SIZE_BYTES
    )


def test_server_login_accepts_only_canonical_bilateral_transport_plans() -> None:
    module = load_suite_module()
    wrong_client = module.parse_args(
        [
            "--lan-bind-addr",
            "192.0.2.10",
            "--client2-identity",
            "stock_emule",
            "--transfer-scenario",
            module.SERVER_LOGIN_REQUEST,
        ]
    )
    wrong_case = module.parse_args(
        [
            "--lan-bind-addr",
            "192.0.2.10",
            "--protocol-case",
            "obfuscated-required-compressible",
            "--transfer-scenario",
            module.SERVER_LOGIN_REQUEST,
        ]
    )
    canonical = module.parse_args(
        [
            "--lan-bind-addr",
            "192.0.2.10",
            "--protocol-case",
            "plain-server-plain-clients",
            "--transfer-scenario",
            module.SERVER_LOGIN_REQUEST,
        ]
    )
    obfuscated = module.parse_args(
        [
            "--lan-bind-addr",
            "192.0.2.10",
            "--protocol-case",
            "obfuscated-required",
            "--transfer-scenario",
            module.SERVER_LOGIN_REQUEST,
        ]
    )
    fallback = module.parse_args(
        [
            "--lan-bind-addr",
            "192.0.2.10",
            "--protocol-case",
            "obfuscated-preferred-fallback",
            "--transfer-scenario",
            module.SERVER_LOGIN_REQUEST,
        ]
    )

    with pytest.raises(ValueError, match="MFC diagnostics oracle"):
        module.validate_args(wrong_client)
    with pytest.raises(
        ValueError, match="canonical plaintext, obfuscated, or fallback"
    ):
        module.validate_args(wrong_case)
    module.validate_args(canonical)
    module.validate_args(obfuscated)
    module.validate_args(fallback)
    assert (
        canonical.fixture_size_bytes
        == module.DEFAULT_SERVER_PROTOCOL_FIXTURE_SIZE_BYTES
    )


def test_callback_scenarios_accept_only_plaintext_mfc_oracle_lane() -> None:
    module = load_suite_module()
    for scenario in (
        module.SERVER_CALLBACK_REPLY,
        module.DIRECT_CALLBACK,
        module.BUDDY_CALLBACK,
        module.RELAYED_REASK,
    ):
        wrong_client = module.parse_args(
            [
                "--lan-bind-addr",
                "192.0.2.10",
                "--client2-identity",
                "stock_emule",
                "--transfer-scenario",
                scenario,
            ]
        )
        wrong_case = module.parse_args(
            [
                "--lan-bind-addr",
                "192.0.2.10",
                "--protocol-case",
                "obfuscated-required",
                "--transfer-scenario",
                scenario,
            ]
        )
        canonical = module.parse_args(
            [
                "--lan-bind-addr",
                "192.0.2.10",
                "--protocol-case",
                "plain-server-plain-clients",
                "--transfer-scenario",
                scenario,
            ]
        )

        with pytest.raises(ValueError, match="MFC diagnostics oracle"):
            module.validate_args(wrong_client)
        with pytest.raises(ValueError, match="single canonical plaintext"):
            module.validate_args(wrong_case)
        module.validate_args(canonical)
        assert (
            canonical.fixture_size_bytes
            == module.DEFAULT_SERVER_PROTOCOL_FIXTURE_SIZE_BYTES
        )


def test_non_search_scenarios_keep_the_multi_part_fixture_default() -> None:
    module = load_suite_module()
    args = module.parse_args(
        [
            "--lan-bind-addr",
            "192.0.2.10",
            "--protocol-case",
            "obfuscated-required",
        ]
    )

    assert args.fixture_size_bytes == module.DEFAULT_FIXTURE_SIZE_BYTES


def test_duplicate_blocks_need_the_mfc_oracle_and_the_same_completed_part():
    module = load_suite_module()
    base = [
        "--lan-bind-addr", "192.0.2.5", "--verify-duplicate-blocks",
        "--protocol-case", "plain-server-plain-clients", "--fixture-size-bytes", "12582912",
    ]
    module.validate_args(module.parse_args(base))
    for extra in (
        ["--client2-identity", "stock_emule"], ["--verify-source-lifecycle"],
        ["--protocol-case", "obfuscated-preferred"], ["--fixture-size-bytes", "9728001"],
        ["--p2p-bind-interface-address", "192.0.2.5"], ["--p2p-bind-interface-name", "Ethernet"],
        ["--ed2k-server-connect-address", "192.0.2.6"],
    ):
        with pytest.raises(ValueError, match="Duplicate blocks"):
            module.validate_args(module.parse_args([*base, *extra]))


def test_shared_identity_port_only_changes_the_rust_pair(monkeypatch) -> None:
    module = load_suite_module()
    ports = {
        "ed2k_tcp": 23000, "ed2k_udp": 23004, "client1_tcp": 24572, "client1_udp": 32261,
        "client2_tcp": 29565, "client2_udp": 33349, "client1_rest": 29878,
    }
    original = ports.copy()

    def choose(host, used, *, udp_offset):
        assert host == "192.0.2.37" and udp_offset == 0
        assert used == set(original.values()) | {23008, 23012, 23014}
        return 23346

    monkeypatch.setattr(module.rust_upload_soak, "free_lan_port_with_udp_offset", choose)
    module.select_shared_identity_port(ports, "192.0.2.37")
    assert ports == {**original, "client1_tcp": 23346, "client1_udp": 23346}


@pytest.mark.parametrize("peer", ["stock_emule", "amule"])
def test_native_identity_requires_an_independent_fresh_peer(peer) -> None:
    module = load_suite_module()
    base = [
        "--lan-bind-addr", "192.0.2.5", "--verify-native-identity", "--client2-identity", peer,
        "--fixture-size-bytes", "2097152",
    ]
    args = module.parse_args(base)
    module.validate_args(args)
    assert not module.historical_server_allowed(args)
    for extra in (
        ["--client2-identity", "mfc_oracle"], ["--verify-peer-browse"], ["--verify-native-large-file-status"],
        ["--verify-legacy-offer-budget"], ["--fixture-size-bytes", "16"],
    ):
        with pytest.raises(ValueError, match="Native identity"):
            module.validate_args(module.parse_args([*base, *extra]))


@pytest.mark.parametrize("peer", ["stock_emule", "amule"])
@pytest.mark.parametrize("case", ["control", "high"])
def test_native_id_change_requires_a_dedicated_current_reader(peer, case) -> None:
    module = load_suite_module()
    argv = ["--lan-bind-addr", "192.0.2.5", "--verify-native-id-change", case,
            "--client2-identity", peer, "--fixture-size-bytes", "262144"]
    args = module.parse_args(argv)
    module.validate_args(args)
    assert not module.historical_server_allowed(args)
    for extra in (
        ["--client2-identity", "mfc_oracle"], ["--verify-queued-grant"], ["--verify-native-identity"],
        ["--fixture-size-bytes", "16"], ["--ed2k-server-repo", "archive"],
        ["--ed2k-server-connect-address", "192.0.2.9"], ["--verify-peer-browse"],
    ):
        with pytest.raises(ValueError, match="ID change"):
            module.validate_args(module.parse_args([*argv, *extra]))


@pytest.mark.parametrize("peer", ["stock_emule", "amule"])
def test_native_queued_grant_requires_an_independent_fresh_peer(peer) -> None:
    module = load_suite_module()
    base = [
        "--lan-bind-addr", "192.0.2.5", "--verify-queued-grant", "--client2-identity", peer,
        "--fixture-size-bytes", "262144",
    ]
    args = module.parse_args(base)
    module.validate_args(args)
    assert not module.historical_server_allowed(args)
    for extra in (
        ["--client2-identity", "mfc_oracle"], ["--verify-peer-browse"], ["--verify-native-identity"], ["--verify-native-large-file-status"],
        ["--verify-legacy-offer-budget"], ["--fixture-size-bytes", "16"],
    ):
        with pytest.raises(ValueError, match="Queued grant"):
            module.validate_args(module.parse_args([*base, *extra]))


def test_native_sx2_clock_requires_one_isolated_stock_profile() -> None:
    module = load_suite_module()
    base = [
        "--lan-bind-addr", "192.0.2.5", "--verify-native-sx2-clock", "--client2-identity", "stock_emule",
        "--fixture-size-bytes", "262144",
    ]
    args = module.parse_args(base)
    module.validate_args(args)
    assert not module.historical_server_allowed(args)
    for extra in (
        ["--client2-identity", "amule"], ["--verify-queued-grant"], ["--verify-peer-browse"],
        ["--transfer-scenario", "native-sx2-callback"], ["--fixture-size-bytes", "16"],
        ["--ed2k-server-repo", "other"], ["--ed2k-server-connect-address", "192.0.2.1"],
        ["--p2p-bind-interface-address", "192.0.2.1"],
    ):
        with pytest.raises(ValueError, match="SX2 clock"):
            module.validate_args(module.parse_args([*base, *extra]))


@pytest.mark.parametrize("identity", ("stock_emule", "amule"))
def test_late_file_requires_current_isolated_pair(identity):
    module = load_suite_module()
    base = [
        "--lan-bind-addr", "192.0.2.5", "--verify-native-late-file", "--client2-identity", identity,
        "--fixture-size-bytes", "2097152",
    ]
    args = module.parse_args(base)
    module.validate_args(args)
    assert not module.historical_server_allowed(args)
    for extra in (
        ["--verify-native-sx2-clock"], ["--verify-queued-grant"], ["--verify-peer-browse"],
        ["--transfer-scenario", "native-sx2-callback"], ["--fixture-size-bytes", "16"],
        ["--ed2k-server-repo", "other"], ["--ed2k-server-connect-address", "192.0.2.1"],
        ["--p2p-bind-interface-address", "192.0.2.1"],
    ):
        with pytest.raises(ValueError):
            module.validate_args(module.parse_args([*base, *extra]))


@pytest.mark.parametrize("after", (100, 200, 0, 99))
def test_late_file_brackets_admission_with_primary_progress(monkeypatch, after):
    module = load_suite_module()
    progress = iter([0, 100, after])
    fixture = {"alternateTransferLink": "direct"}
    observed = []

    def details(base, key, job, *, expected_hash):
        assert (job, expected_hash) == ("1", "a")
        return {"state": "downloading"}

    def parts(base, key, job):
        value = next(progress)
        observed.append(value)
        return {"presentBytes": value}

    def admit(base, key, link, file_hash):
        assert (link, file_hash) == ("direct", "b")
        observed.append("second")
        return {"jobId": "2"}

    monkeypatch.setattr(module.rust_local_ed2k, "download_detail", details)
    monkeypatch.setattr(module.rust_local_ed2k, "download_part_totals", parts)
    monkeypatch.setattr(module, "add_download", admit)
    args = ("base", "key", "1", "a", 200, fixture, "b")
    if after == 100:
        assert module.admit_late_file(*args, timeout=1) == {"jobId": "2"}
    else:
        with pytest.raises(RuntimeError, match="Lost primary"):
            module.admit_late_file(*args, timeout=1)
    assert observed == [0, 100, "second", after]


def test_reference_clients_reject_mfc_protocol_case() -> None:
    module = load_suite_module()
    args = module.parse_args(
        [
            "--lan-bind-addr",
            "192.0.2.10",
            "--client2-identity",
            "stock_emule",
            "--protocol-case",
            "plain-server-plain-clients",
        ]
    )

    with pytest.raises(ValueError, match="valid only"):
        module.validate_args(args)


def test_offerfiles_v1_fallback_accepts_zero_negotiation_counters() -> None:
    module = load_suite_module()
    stats = {
        "ok": True,
        "data": {
            "offerfiles_v1": True,
            "offerfiles_v1_error": None,
            "offerfiles_v1_policy": "max 200 records every 500 ms",
            "offer_v1": {
                "requested": 0,
                "sessions": 0,
                "batches": 0,
                "records": 0,
                "oversized": 0,
            },
        },
    }

    evidence = module.require_offerfiles_v1_stock_fallback(
        stats,
        client_identity="stock_emule",
    )

    assert evidence["serverExtensionEnabled"] is True
    assert evidence["customCapabilityRequested"] is False
    assert evidence["customAdvertisementSent"] is False


def test_offerfiles_v1_fallback_rejects_negotiated_session() -> None:
    module = load_suite_module()
    stats = {
        "data": {
            "offerfiles_v1": True,
            "offerfiles_v1_error": None,
            "offerfiles_v1_policy": "valid",
            "offer_v1": {"requested": 1, "sessions": 1},
        }
    }

    with pytest.raises(RuntimeError, match="leaked into OFFERFILES v1 negotiation"):
        module.require_offerfiles_v1_stock_fallback(stats, client_identity="amule")


def test_known_met_fixture_builds_stock_ed2k_link(monkeypatch, tmp_path: Path) -> None:
    module = load_suite_module()
    known_met = tmp_path / "known.met"
    expected = SimpleNamespace(
        name="fixture with spaces.bin",
        size_bytes=123,
        ed2k_hash="ab" * 16,
    )
    monkeypatch.setattr(
        module.mfc_known_met,
        "parse_known_met",
        lambda path: (
            [SimpleNamespace(name="other.bin", size_bytes=1), expected]
            if path == known_met
            else []
        ),
    )

    entry = module.require_known_met_fixture(
        known_met,
        file_name="fixture with spaces.bin",
        file_size=123,
    )

    assert entry is expected
    assert module.known_met_entry_link(entry) == (
        "ed2k://|file|fixture%20with%20spaces.bin|123|ABABABABABABABABABABABABABABABAB|/"
    )


def test_require_known_met_fixture_rejects_missing_row(
    monkeypatch, tmp_path: Path
) -> None:
    module = load_suite_module()
    monkeypatch.setattr(module.mfc_known_met, "parse_known_met", lambda _path: [])

    with pytest.raises(RuntimeError, match="found 0"):
        module.require_known_met_fixture(
            tmp_path / "known.met",
            file_name="fixture.bin",
            file_size=123,
        )


def test_env_ed2k_server_exe_override_uses_shared_harness_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(ed2k_harness.ED2K_SERVER_EXE_ENV, "C:/tools/inherited-ed2k-server")
    assert ed2k_harness.env_ed2k_server_exe_override() == "C:/tools/inherited-ed2k-server"
    assert ed2k_harness.env_ed2k_server_exe_override({}) is None
    assert (
        ed2k_harness.env_ed2k_server_exe_override(
            {ed2k_harness.ED2K_SERVER_EXE_ENV: "  "}
        )
        is None
    )
    assert (
        ed2k_harness.env_ed2k_server_exe_override(
            {ed2k_harness.ED2K_SERVER_EXE_ENV: "C:/tools/ed2k-server"}
        )
        == "C:/tools/ed2k-server"
    )


def test_with_ed2k_server_exe_env_returns_child_env_copy(tmp_path: Path) -> None:
    base_env = {"KEEP": "1"}
    server_exe = tmp_path / "tools" / "ed2k-server"

    child_env = ed2k_harness.with_ed2k_server_exe_env(base_env, server_exe)

    assert child_env["KEEP"] == "1"
    assert child_env[ed2k_harness.ED2K_SERVER_EXE_ENV] == str(server_exe.resolve())
    assert ed2k_harness.ED2K_SERVER_EXE_ENV not in base_env


def test_stop_server_processes_delegates_to_rust_runtime(monkeypatch) -> None:
    calls: list[str] = []
    monkeypatch.setattr(
        rust_ed2k, "stop_server_processes", lambda: calls.append("stop")
    )

    ed2k_harness.stop_server_processes()

    assert calls == ["stop"]


def test_prepare_ed2k_server_binary_centralizes_resolution_and_build(
    monkeypatch, tmp_path: Path
) -> None:
    workspace = tmp_path / "workspace"
    server_exe = tmp_path / "tools" / "ed2k-server"
    calls: dict[str, object] = {}

    def prepare_binary(workspace_root: Path, **kwargs: object) -> SimpleNamespace:
        calls["workspace_root"] = workspace_root
        calls.update(kwargs)
        return SimpleNamespace(
            server_exe=server_exe.resolve(), build={"implementation": "rust"}
        )

    monkeypatch.setattr(rust_ed2k, "prepare_server_binary", prepare_binary)

    prepared = ed2k_harness.prepare_ed2k_server_binary(
        workspace,
        repo_override="repo-override",
        exe_override=str(server_exe),
    )

    assert prepared.server_exe == server_exe.resolve()
    assert prepared.build == {"implementation": "rust"}
    assert calls == {
        "workspace_root": workspace,
        "repo_override": "repo-override",
        "exe_override": str(server_exe),
        "allow_historical": False,
    }


def test_resolve_client2_app_exe_uses_canonical_external_build(
    tmp_path: Path,
    monkeypatch,
) -> None:
    module = load_suite_module()
    workspace = tmp_path / "workspaces" / "workspace"
    output_root = tmp_path / "output"
    client2_exe = (
        output_root
        / "builds"
        / "app"
        / "main"
        / "x64"
        / "Release"
        / "diagnostics"
        / "bin"
        / "emulebb-diagnostics.exe"
    )
    client2_exe.parent.mkdir(parents=True)
    client2_exe.write_bytes(b"")
    monkeypatch.setenv("EMULEBB_WORKSPACE_OUTPUT_ROOT", str(output_root))

    assert (
        module.resolve_client2_app_exe(workspace, "Release", None)
        == client2_exe.resolve()
    )


def test_resolve_client2_app_exe_honors_override(tmp_path: Path) -> None:
    module = load_suite_module()
    override = tmp_path / "custom" / "harness.exe"
    override.parent.mkdir()
    override.write_bytes(b"")

    assert (
        module.resolve_client2_app_exe(tmp_path / "workspace", "Release", str(override))
        == override.resolve()
    )


def test_resolve_client2_app_exe_uses_stock_baseline_identity(
    tmp_path: Path, monkeypatch
) -> None:
    module = load_suite_module()
    monkeypatch.setenv("EMULEBB_WORKSPACE_OUTPUT_ROOT", str(tmp_path / "output"))
    workspace = tmp_path / "workspaces" / "workspace"
    stock_exe = (
        workspace
        / "app"
        / "emulebb-community-baseline"
        / "srchybrid"
        / "x64"
        / "Release"
        / "emule.exe"
    )
    stock_exe.parent.mkdir(parents=True)
    stock_exe.write_bytes(b"")

    assert (
        module.resolve_client2_app_exe(workspace, "Release", None, "stock_emule")
        == stock_exe.resolve()
    )


def test_is_port_available_accepts_explicit_loopback() -> None:
    module = load_suite_module()

    assert module.is_port_available(0, host="127.0.0.1")


def test_is_port_available_rejects_wildcard_bind() -> None:
    module = load_suite_module()

    with pytest.raises(ValueError, match="all network interfaces"):
        module.is_port_available(0, host="0.0.0.0")


@pytest.mark.parametrize("host", ["", "localhost", "::1"])
def test_is_port_available_rejects_non_ipv4_address(host: str) -> None:
    module = load_suite_module()

    with pytest.raises(ValueError, match="explicit IPv4"):
        module.is_port_available(0, host=host)


@pytest.mark.parametrize("host", ["127.0.0.1", "198.51.100.41", "10.66.0.1"])
def test_explicit_control_ports_do_not_require_the_desktop_rest_helper(host, monkeypatch) -> None:
    module = load_suite_module()
    monkeypatch.setattr(module, "rest_smoke", None)
    probes = {}

    def available(port, *, host, udp=False):
        probes[port] = host
        return True

    monkeypatch.setattr(module, "is_port_available", available)
    assert module.require_local_control_bind_addr(host) == host
    ports = module.choose_distinct_ports(host, include_buddy_callback_probe=True, include_callback_requester=True)
    assert len(ports) == len(set(ports.values()))
    assert probes[ports["client2_ec"]] == "127.0.0.1"
    assert all(probes[port] == host for name, port in ports.items() if name != "client2_ec")


@pytest.mark.parametrize("host", ["", "0.0.0.0", "localhost", "::1", "2001:db8::1", "239.0.0.1", "bad.host"])
def test_require_local_control_bind_addr_rejects_non_ipv4_unicast(
    host: str, monkeypatch
) -> None:
    module = load_suite_module()
    monkeypatch.delenv("EMULEBB_LAN_BIND_ADDR", raising=False)
    monkeypatch.delenv("EMULEBB_LIVE_BIND_ADDR", raising=False)
    monkeypatch.delenv("X_LOCAL_IP", raising=False)

    with pytest.raises(ValueError, match="explicit LAN address"):
        module.require_local_control_bind_addr(host)


def test_choose_distinct_ports_probes_explicit_loopback(monkeypatch) -> None:
    module = load_suite_module()
    observed_hosts: list[str] = []

    def fake_is_port_available(
        _port: int,
        *,
        host: str,
        udp: bool = False,
    ) -> bool:
        del udp
        observed_hosts.append(host)
        return True

    monkeypatch.setattr(module, "is_port_available", fake_is_port_available)
    monkeypatch.setattr(module, "ED2K_LOCAL_PORT_MIN", 6200)
    monkeypatch.setattr(module, "ED2K_LOCAL_PORT_MAX", 6209)
    monkeypatch.setattr(module.random, "randrange", lambda _start, _stop: 6200)

    module.choose_distinct_ports("127.0.0.1")

    assert observed_hosts
    assert set(observed_hosts) == {"127.0.0.1"}


def test_choose_distinct_ports_probes_explicit_lan_bind_addr(monkeypatch) -> None:
    module = load_suite_module()
    availability_checks: list[tuple[int, str | None, bool]] = []

    def fake_is_port_available(
        port: int,
        *,
        host: str,
        udp: bool = False,
    ) -> bool:
        availability_checks.append((port, host, udp))
        return True

    monkeypatch.setattr(module, "is_port_available", fake_is_port_available)
    monkeypatch.setattr(module, "ED2K_LOCAL_PORT_MIN", 6200)
    monkeypatch.setattr(module, "ED2K_LOCAL_PORT_MAX", 6209)
    monkeypatch.setattr(module.random, "randrange", lambda _start, _stop: 6200)

    ports = module.choose_distinct_ports("172.24.112.1")

    assert ports["ed2k_tcp"] == 6200
    assert ports["ed2k_udp"] == 6204
    assert ports["ed2k_admin"] == 6201
    assert ports["client1_rest"] == 6202
    assert ports["client2_rest"] == 6203
    assert ports["client1_tcp"] == 6205
    assert ports["client1_udp"] == 6206
    assert ports["client2_tcp"] == 6207
    assert ports["client2_udp"] == 6208
    assert ports["client2_ec"] == 6209
    assert all(
        host == ("127.0.0.1" if port == ports["client2_ec"] else "172.24.112.1")
        for port, host, _udp in availability_checks
    )
    assert availability_checks[:2] == [
        (6200, "172.24.112.1", False),
        (6204, "172.24.112.1", True),
    ]
    assert (6206, "172.24.112.1", True) in availability_checks
    assert (6208, "172.24.112.1", True) in availability_checks
    assert (6209, "127.0.0.1", False) in availability_checks


def test_choose_distinct_ports_adds_dedicated_search_publisher(monkeypatch) -> None:
    module = load_suite_module()

    monkeypatch.setattr(module, "is_port_available", lambda *_args, **_kwargs: True)
    monkeypatch.setattr(module, "ED2K_LOCAL_PORT_MIN", 6200)
    monkeypatch.setattr(module, "ED2K_LOCAL_PORT_MAX", 6210)
    monkeypatch.setattr(module.random, "randrange", lambda _start, _stop: 6200)

    ports = module.choose_distinct_ports(
        "172.24.112.1",
        include_search_publisher=True,
    )

    assert ports["search_publisher_tcp"] == 6210
    assert len(ports) == len(set(ports.values()))


def test_choose_distinct_ports_adds_dedicated_source_publisher(monkeypatch) -> None:
    module = load_suite_module()

    monkeypatch.setattr(module, "is_port_available", lambda *_args, **_kwargs: True)
    monkeypatch.setattr(module, "ED2K_LOCAL_PORT_MIN", 6200)
    monkeypatch.setattr(module, "ED2K_LOCAL_PORT_MAX", 6210)
    monkeypatch.setattr(module.random, "randrange", lambda _start, _stop: 6200)

    ports = module.choose_distinct_ports(
        "172.24.112.1",
        include_source_publisher=True,
    )

    assert ports["source_publisher_tcp"] == 6210
    assert len(ports) == len(set(ports.values()))


def test_choose_distinct_ports_adds_dedicated_callback_requester(monkeypatch) -> None:
    module = load_suite_module()

    monkeypatch.setattr(module, "is_port_available", lambda *_args, **_kwargs: True)
    monkeypatch.setattr(module, "ED2K_LOCAL_PORT_MIN", 6200)
    monkeypatch.setattr(module, "ED2K_LOCAL_PORT_MAX", 6210)
    monkeypatch.setattr(module.random, "randrange", lambda _start, _stop: 6200)

    ports = module.choose_distinct_ports(
        "172.24.112.1",
        include_callback_requester=True,
    )

    assert ports["callback_requester_tcp"] == 6210
    assert len(ports) == len(set(ports.values()))


def test_choose_distinct_ports_adds_buddy_callback_endpoints(monkeypatch) -> None:
    module = load_suite_module()

    monkeypatch.setattr(module, "is_port_available", lambda *_args, **_kwargs: True)
    monkeypatch.setattr(module, "ED2K_LOCAL_PORT_MIN", 6200)
    monkeypatch.setattr(module, "ED2K_LOCAL_PORT_MAX", 6212)
    monkeypatch.setattr(module.random, "randrange", lambda _start, _stop: 6200)

    ports = module.choose_distinct_ports(
        "172.24.112.1",
        include_callback_requester=True,
        include_buddy_callback_probe=True,
    )

    assert ports["callback_requester_tcp"] == 6210
    assert ports["buddy_callback_buddy_tcp"] == 6211
    assert ports["buddy_callback_buddy_udp"] == 6212
    assert len(ports) == len(set(ports.values()))


def test_choose_distinct_ports_adds_relayed_reask_probe_endpoints(monkeypatch) -> None:
    module = load_suite_module()

    monkeypatch.setattr(module, "is_port_available", lambda *_args, **_kwargs: True)
    monkeypatch.setattr(module, "ED2K_LOCAL_PORT_MIN", 6200)
    monkeypatch.setattr(module, "ED2K_LOCAL_PORT_MAX", 6212)
    monkeypatch.setattr(module.random, "randrange", lambda _start, _stop: 6200)

    ports = module.choose_distinct_ports(
        "172.24.112.1",
        include_relayed_reask_probe=True,
    )

    assert ports["relayed_reask_source_tcp"] == 6210
    assert ports["relayed_reask_source_udp"] == 6211
    assert ports["relayed_reask_buddy_udp"] == 6212
    assert len(ports) == len(set(ports.values()))


def test_choose_distinct_ports_reserves_second_complete_server_block(
    monkeypatch,
) -> None:
    module = load_suite_module()
    checks: list[tuple[int, bool]] = []

    def available(port: int, *, host: str, udp: bool = False) -> bool:
        assert host in {"172.24.112.1", "127.0.0.1"}
        checks.append((port, udp))
        return True

    monkeypatch.setattr(module, "is_port_available", available)
    monkeypatch.setattr(module, "ED2K_LOCAL_PORT_MIN", 6200)
    monkeypatch.setattr(module, "ED2K_LOCAL_PORT_MAX", 6240)
    monkeypatch.setattr(module.random, "randrange", lambda _start, _stop: 6200)

    ports = module.choose_distinct_ports(
        "172.24.112.1",
        include_metadata_target=True,
    )

    target = ports["metadata_ed2k_tcp"]
    assert target not in {6200, 6204, 6208, 6212, 6214}
    assert ports["metadata_ed2k_udp"] == target + 4
    assert "metadata_publisher_tcp" in ports
    assert all((target + offset, True) in checks for offset in (4, 8, 12, 14))
    assert len(ports) == len(set(ports.values()))


def test_choose_distinct_ports_reserves_scripted_udp_source_target(monkeypatch) -> None:
    module = load_suite_module()

    monkeypatch.setattr(module, "is_port_available", lambda *_args, **_kwargs: True)
    monkeypatch.setattr(module, "ED2K_LOCAL_PORT_MIN", 6200)
    monkeypatch.setattr(module, "ED2K_LOCAL_PORT_MAX", 6240)
    monkeypatch.setattr(module.random, "randrange", lambda _start, _stop: 6200)

    ports = module.choose_distinct_ports(
        "172.24.112.1",
        include_udp_source_target=True,
    )

    target = ports["udp_source_target_tcp"]
    assert target not in {6200, 6204, 6208, 6212, 6214}
    assert ports["udp_source_target_udp"] == target + 4
    assert "udp_source_peer_tcp" in ports
    assert len(ports) == len(set(ports.values()))


def test_godzilla_choose_ports_probes_explicit_lan_bind_addr(monkeypatch) -> None:
    godzilla = load_script_module(
        "godzilla-local-swarm.py", "godzilla_for_port_bind_test"
    )
    observed: dict[str, str | None] = {}
    availability_checks: list[tuple[int, str | None, bool]] = []
    next_port = iter(range(6300, 6310))

    def fake_choose_distinct_ports(host: str | None = None) -> dict[str, int]:
        observed["dtt_host"] = host
        return {
            "ed2k_tcp": 4662,
            "ed2k_udp": 4672,
            "client1_tcp": 4663,
            "client1_udp": 4673,
            "client1_rest": 4711,
        }

    def fake_choose_listen_port(host: str | None = None) -> int:
        observed["extra_host"] = host
        return next(next_port)

    def fake_is_port_available(
        port: int, *, host: str | None = None, udp: bool = False
    ) -> bool:
        availability_checks.append((port, host, udp))
        return True

    monkeypatch.setattr(
        godzilla.dtt, "choose_distinct_ports", fake_choose_distinct_ports
    )
    monkeypatch.setattr(
        godzilla.rest_smoke, "choose_listen_port", fake_choose_listen_port
    )
    monkeypatch.setattr(godzilla.dtt, "is_port_available", fake_is_port_available)

    ports = godzilla.choose_ports(extra_emulebb_clients=1, lan_bind_addr="172.24.112.3")

    assert ports["extra_emulebb_0_rest"] == 6302
    assert observed == {"dtt_host": "172.24.112.3", "extra_host": "172.24.112.3"}
    assert all(host == "172.24.112.3" for _port, host, _udp in availability_checks)


def test_discover_interface_ipv4_falls_back_to_hostname_when_windows_adapter_query_fails(
    monkeypatch,
) -> None:
    module = load_suite_module()
    monkeypatch.setattr(module.os, "name", "nt")
    monkeypatch.setattr(
        module.windows_processes,
        "collect_adapter_ipv4_addresses",
        lambda _interface_name="": (_ for _ in ()).throw(
            RuntimeError("wmi unavailable")
        ),
    )
    monkeypatch.setattr(module.socket, "gethostname", lambda: "host")
    monkeypatch.setattr(module.socket, "getfqdn", lambda: "host.local")
    monkeypatch.setattr(
        module.socket,
        "getaddrinfo",
        lambda *_args, **_kwargs: [
            (module.socket.AF_INET, None, None, None, ("192.0.2.10", 0))
        ],
    )

    assert module.discover_interface_ipv4("") == "192.0.2.10"


def test_discover_interface_ipv4_reports_named_interface_adapter_query_failure(
    monkeypatch,
) -> None:
    module = load_suite_module()
    monkeypatch.setattr(module.os, "name", "nt")
    monkeypatch.setattr(
        module.windows_processes,
        "collect_adapter_ipv4_addresses",
        lambda _interface_name="": (_ for _ in ()).throw(
            RuntimeError("wmi unavailable")
        ),
    )

    with pytest.raises(RuntimeError, match="Ethernet"):
        module.discover_interface_ipv4("Ethernet")


def test_resolve_local_p2p_bind_address_defaults_to_loopback(monkeypatch) -> None:
    module = load_suite_module()
    monkeypatch.setattr(module, "discover_interface_ipv4", lambda _name: "192.0.2.99")

    assert module.resolve_local_p2p_bind_address() == "127.0.0.1"


def test_resolve_lan_p2p_bind_address_defaults_to_lan_bind() -> None:
    module = load_suite_module()

    assert (
        module.resolve_lan_p2p_bind_address(lan_bind_addr="192.0.2.10") == "192.0.2.10"
    )


def test_resolve_local_p2p_bind_address_honors_explicit_interface(monkeypatch) -> None:
    module = load_suite_module()
    monkeypatch.setattr(
        module, "discover_interface_ipv4", lambda name: f"192.0.2.{len(name)}"
    )

    assert (
        module.resolve_local_p2p_bind_address(
            p2p_bind_interface_name="Ethernet",
        )
        == "192.0.2.8"
    )


def test_resolve_local_p2p_bind_address_honors_explicit_address(monkeypatch) -> None:
    module = load_suite_module()
    monkeypatch.setattr(module, "discover_interface_ipv4", lambda _name: "192.0.2.99")

    assert (
        module.resolve_local_p2p_bind_address(
            p2p_bind_interface_name="Ethernet",
            p2p_bind_interface_address="192.0.2.44",
        )
        == "192.0.2.44"
    )


def test_resolve_local_p2p_bind_address_accepts_explicit_loopback() -> None:
    module = load_suite_module()

    assert (
        module.resolve_local_p2p_bind_address(p2p_bind_interface_address="127.0.0.1")
        == "127.0.0.1"
    )


def test_resolve_managed_server_p2p_bind_address_uses_non_loopback_route(
    monkeypatch,
) -> None:
    module = load_suite_module()
    calls: list[tuple[str, int]] = []

    def resolve_route(host: str, port: int) -> str:
        calls.append((host, port))
        return "172.20.16.1"

    monkeypatch.setattr(module.ed2k_server, "resolve_route_bind_ip", resolve_route)

    assert (
        module.resolve_managed_server_p2p_bind_address(
            current_address="127.0.0.1",
            server_address="172.20.32.2",
            server_port=4661,
        )
        == "172.20.16.1"
    )
    assert calls == [("172.20.32.2", 4661)]


@pytest.mark.parametrize(
    ("server_address", "interface_name", "interface_address"),
    [
        ("127.0.0.1", "", None),
        ("172.20.32.2", "Ethernet", None),
        ("172.20.32.2", "", "192.0.2.10"),
    ],
)
def test_resolve_managed_server_p2p_bind_address_preserves_local_or_explicit_bind(
    monkeypatch,
    server_address: str,
    interface_name: str,
    interface_address: str | None,
) -> None:
    module = load_suite_module()
    monkeypatch.setattr(
        module.ed2k_server,
        "resolve_route_bind_ip",
        lambda *_args: pytest.fail(
            "explicit and loopback binds must not resolve a route"
        ),
    )

    assert (
        module.resolve_managed_server_p2p_bind_address(
            current_address="192.0.2.10",
            server_address=server_address,
            server_port=4661,
            p2p_bind_interface_name=interface_name,
            p2p_bind_interface_address=interface_address,
        )
        == "192.0.2.10"
    )


@pytest.mark.parametrize(("amule_source_link", "network", "expected_alias"), [
    (False, "192.0.2.0/24", "192.0.2.241"),
    (True, "198.51.100.0/24", "198.51.100.241"),
])
def test_provision_windows_high_id_address_uses_wsl_route_alias(
    monkeypatch, amule_source_link, network, expected_alias,
) -> None:
    module = load_suite_module()
    constructed: list[dict[str, object]] = []

    class FakePool:
        def __init__(self, address: str, **kwargs) -> None:
            constructed.append({"address": address, **kwargs})

        def acquire(self, count: int, *, probe_lan: bool) -> list[str]:
            assert count == 1 and not probe_lan
            return [expected_alias]

    monkeypatch.setattr(
        module.ed2k_server,
        "resolve_managed_server_windows_route",
        lambda: ("172.20.32.2", "172.20.16.1"),
    )
    monkeypatch.setattr(module, "LanIpPool", FakePool)

    pool, address, route = module.provision_windows_high_id_address(amule_source_link=amule_source_link)

    assert isinstance(pool, FakePool)
    assert address == expected_alias
    assert route == "172.20.16.1"
    assert constructed == [
        {
            "address": "172.20.16.1",
            "prefix_length": 32,
            "candidate_network": network,
            "first_octet4": 241,
            "last_octet4": 250,
        }
    ]


def test_high_id_pool_released_on_interrupted_alias_setup(monkeypatch):
    module = load_suite_module()
    released = []

    class FailingPool:
        def acquire(self, count, *, probe_lan):
            raise OSError("failed to add address")

        def release(self):
            released.append(self)

    pool = FailingPool()
    monkeypatch.setattr(module, "LanIpPool", lambda *args, **kwargs: pool)
    monkeypatch.setattr(module.ed2k_server, "resolve_managed_server_windows_route", lambda: ("172.20.32.2", "172.20.16.1"))
    with pytest.raises(OSError, match="failed to add address"):
        module.provision_windows_high_id_address()
    assert released == [pool]


def test_write_server_met_keeps_numeric_server_as_numeric_ip(tmp_path: Path) -> None:
    module = load_suite_module()
    server_met = tmp_path / "profile" / "config" / "server.met"

    module.write_server_met(
        server_met, address="10.44.55.66", port=4711, name="local-ed2k"
    )

    data = server_met.read_bytes()
    assert data[:5] == struct.pack("<BI", module.SERVER_MET_HEADER, 1)
    assert data[5:9] == bytes([10, 44, 55, 66])
    port, tag_count = struct.unpack("<HI", data[9:15])
    assert port == 4711
    assert tag_count == 3
    assert b"local-ed2k" in data
    assert b"10.44.55.66" not in data


def test_write_server_met_entries_preserves_anchor_then_low_priority_target(
    tmp_path: Path,
) -> None:
    module = load_suite_module()
    server_met = tmp_path / "server.met"

    module.write_server_met_entries(
        server_met,
        [
            {
                "address": "10.44.55.66",
                "port": 4711,
                "name": "anchor",
                "priority": module.SERVER_PRIORITY_HIGH,
            },
            {
                "address": "10.44.55.66",
                "port": 4811,
                "name": "stale-target",
                "description": "stale-before-udp-metadata",
                "priority": module.SERVER_PRIORITY_LOW,
                "udp_flags": 0x0121,
            },
        ],
    )

    data = server_met.read_bytes()
    assert data[:5] == struct.pack("<BI", module.SERVER_MET_HEADER, 2)
    assert data.find(struct.pack("<H", 4711)) < data.find(struct.pack("<H", 4811))
    assert b"anchor" in data
    assert b"stale-target" in data
    assert b"stale-before-udp-metadata" in data
    assert data.endswith(bytes.fromhex("03 01 00 92 21 01 00 00"))


def test_deterministic_transfer_uses_canonical_server_facade() -> None:
    module = load_suite_module()
    script_text = Path(module.__file__).read_text(encoding="utf-8")

    assert "ed2k_server.launch_ed2k_server(" in script_text
    assert "ed2k_server.ed2k_server_control(" in script_text
    assert "ed2k_file_observer.Ed2kFileObserver(" in script_text
    assert "ed2k_server.stop_process(server_process)" in script_text
    assert "server_control.wait_for_file" not in script_text
    assert "server_control.get_file" not in script_text
    assert "server_provider" not in script_text
    assert "token=args.api_key" in script_text
    assert "admin_secret=args.api_key" not in script_text
    assert "windows_client_address=server_connect_address" in script_text
    assert "ed2k_address=p2p_address" in script_text
    assert "address=server_address" in script_text
    assert script_text.count("p2p_bind_addr=native_target_bind_address or p2p_address") == 1
    assert "'network.p2p.bindIp': p2p_address" in script_text
    assert "rust_client.start_rust_client_executable(" in script_text
    assert "rust_client.resolve_diagnostics_executable(rust_repo," in script_text
    assert "converged_live_wire.resolve_rust_regular_exe(" not in script_text
    assert (
        "transfer_diagnostic_evidence.require_transfer_diagnostic_evidence("
        in script_text
    )
    assert (
        script_text.count(
            "client2_process_id = live_common.resolve_app_process_id(client2_app)"
        )
        == 2
    )
    assert 'current_phase = "stop_mfc_for_diagnostics"' in script_text
    assert "rust_local_ed2k.wait_for_download_completed(" in script_text


def test_server_search_variants_share_one_bilateral_neutral_fixture_lane() -> None:
    module = load_suite_module()
    script_text = Path(module.__file__).read_text(encoding="utf-8")

    assert module.SERVER_SEARCH_VARIANTS == {
        module.SERVER_KEYWORD_SEARCH: "keyword",
        module.SERVER_ADVANCED_SEARCH: "advanced",
    }
    assert module.SERVER_SEARCH_CRITERIA[module.SERVER_KEYWORD_SEARCH] == (
        ed2k_wire.ServerSearchCriteria()
    )
    assert module.SERVER_SEARCH_CRITERIA[module.SERVER_ADVANCED_SEARCH] == (
        ed2k_wire.ServerSearchCriteria(
            min_size_bytes=module.SERVER_SEARCH_FILE_SIZE,
            max_size_bytes=module.SERVER_SEARCH_FILE_SIZE,
        )
    )
    assert module.SERVER_SEARCH_QUERY in module.SERVER_SEARCH_FILE_NAME
    assert module.SERVER_SEARCH_FILE_NAME != "deterministicserversearch-transfer.bin"
    assert module.SERVER_SEARCH_QUERY not in "deterministicserversearch-transfer.bin"
    assert script_text.count("rust_local_ed2k.run_single_server_search(") == 2
    assert 'report["checks"]["client_server_searches"] = driven_searches' in script_text
    assert '"client1_server_search"' not in script_text
    assert "ed2k_wire.Ed2kWireClient(" in script_text
    assert "server_search_publisher.offer_file(" in script_text
    assert "file_observer.wait_for_file(" in script_text
    assert "server_control.wait_for_file(" not in script_text
    assert script_text.count("except rust_local_ed2k.ServerSearchFailure as exc:") == 2
    assert (
        'report["checks"]["client_server_search_failures"] = search_failures'
        in script_text
    )
    assert (
        "server_search_diagnostic_evidence.require_server_search_diagnostic_evidence("
        in script_text
    )


def test_server_tcp_source_uses_isolated_high_id_fixture_and_causal_bilateral_gate() -> (
    None
):
    module = load_suite_module()
    script_text = Path(module.__file__).read_text(encoding="utf-8")

    assert module.SERVER_SOURCE_FILE_NAME != "deterministicserversource-transfer.bin"
    assert (
        "include_source_publisher=args.transfer_scenario == SERVER_TCP_SOURCE"
        in script_text
    )
    assert (
        "docker_ed2k_source_publisher.start_docker_ed2k_source_publisher("
        in script_text
    )
    assert "docker_ed2k_source_publisher.OBFUSCATED_SOURCE_SERVER_FLAGS" in script_text
    assert "docker_ed2k_source_publisher.PLAIN_SERVER_FLAGS" in script_text
    assert 'source_publisher_login.get("id_kind") != "high-id"' in script_text
    assert "!= docker_ed2k_source_publisher.PUBLISHER_HIGH_ID" in script_text
    assert "publisher_host=docker_ed2k_source_publisher.PUBLISHER_IP" in script_text
    assert "if len(source_transport_plan) != 1:" in script_text
    assert "expected_transport_mode=source_server_transport_mode" in script_text
    assert '"mode": "source-free-ed2k-link"' in script_text
    assert script_text.count("wait_for_transfer_sources(") == 3
    assert script_text.count("wait_for_download_sources(") == 3
    assert "collect_server_source_diagnostics(" in script_text
    assert (
        "server_source_diagnostic_evidence.require_server_source_diagnostic_evidence("
        in script_text
    )


def test_server_callback_reuses_bilateral_runner_and_controlled_highid_peer() -> None:
    module = load_suite_module()
    script_text = Path(module.__file__).read_text(encoding="utf-8")

    assert module.SERVER_CALLBACK_REPLY in module.TRANSFER_SCENARIOS
    assert "include_callback_requester=args.transfer_scenario" in script_text
    assert "in {SERVER_CALLBACK_REPLY, DIRECT_CALLBACK, BUDDY_CALLBACK}" in script_text
    assert "server_callback_requester.request_callback(" in script_text
    assert 'for client in ("mfc", "rust"):' in script_text
    assert "callback_targets_from_login_evidence(" in script_text
    assert "collect_server_callback_diagnostics(" in script_text
    assert (
        "server_callback_diagnostic_evidence.require_server_callback_diagnostic_evidence("
        in script_text
    )
    assert "server_callback_evidence=server_callback_evidence" in script_text


def test_direct_callback_reuses_lowid_runner_with_isolated_kad_and_exact_probe() -> (
    None
):
    module = load_suite_module()
    script_text = Path(module.__file__).read_text(encoding="utf-8")

    assert module.DIRECT_CALLBACK in module.TRANSFER_SCENARIOS
    assert "local_kad_seed=rust_isolated_kad_seed" in script_text
    assert '"directCallbackKadIsolation"' in script_text
    assert '"mfcBootstrapSeeds": []' in script_text
    assert (
        'Path(client2["config_dir"]) / "nodes.dat",\n                    [],'
        in script_text
    )
    assert 'direct_callback_kad_isolation["launchInputs"]' in script_text
    assert 'launch_inputs / "rust-nodes.dat"' in script_text
    assert 'launch_inputs / "mfc-nodes.dat"' in script_text
    assert '"client1_direct_callback_kad_start"' in script_text
    assert '"/api/v1/kad/operations/start"' in script_text
    assert '"client_direct_callback_kad_running"' in script_text
    assert "direct_callback_probe.DirectCallbackProbe(" in script_text
    assert "for client, udp_port in (" in script_text
    assert "callback_targets_from_login_evidence(" in script_text
    assert "collect_direct_callback_diagnostics(" in script_text
    assert (
        "direct_callback_diagnostic_evidence.require_direct_callback_diagnostic_evidence("
        in script_text
    )
    assert "direct_callback_evidence=direct_callback_evidence" in script_text


def test_buddy_callback_reuses_canonical_runner_with_real_relay_chain() -> None:
    module = load_suite_module()
    script_text = Path(module.__file__).read_text(encoding="utf-8")

    assert module.BUDDY_CALLBACK in module.TRANSFER_SCENARIOS
    assert '"buddyCallbackKadIsolation"' in script_text
    assert 'buddy_callback_kad_isolation["launchInputs"]' in script_text
    assert '"client1_buddy_callback_kad_start"' in script_text
    assert '"client_buddy_callback_kad_running"' in script_text
    assert "buddy_callback_probe.BuddyCallbackProbe(" in script_text
    assert "prepare_buddy_relay_eligibility(" in script_text
    assert "collect_buddy_callback_diagnostics(" in script_text
    assert (
        "buddy_callback_diagnostic_evidence.require_buddy_callback_diagnostic_evidence("
        in script_text
    )
    assert "buddy_callback_evidence=buddy_callback_evidence" in script_text


def test_retain_launch_input_copies_exact_bytes_and_receipts(tmp_path: Path) -> None:
    module = load_suite_module()
    source = tmp_path / "profile" / "nodes.dat"
    destination = tmp_path / "launch-inputs" / "nodes.dat"
    payload = b"deterministic-launch-input"
    source.parent.mkdir(parents=True)
    source.write_bytes(payload)

    receipt = module.retain_launch_input(source, destination)

    assert destination.read_bytes() == payload
    assert receipt == {
        "path": str(destination),
        "sizeBytes": len(payload),
        "sha256": module.file_sha256(destination),
    }


def test_server_tcp_metadata_is_bilateral_and_snapshotted_before_transfer() -> None:
    module = load_suite_module()
    script_text = Path(module.__file__).read_text(encoding="utf-8")

    assert module.SERVER_METADATA_SEED_NAME != module.SERVER_IDENT_NAME
    assert (
        script_text.count(
            "add_servers_from_server=(args.transfer_scenario == SERVER_TCP_METADATA)"
        )
        == 1
    )
    assert (
        "'network.servers.acceptServerListUpdates': args.transfer_scenario == SERVER_TCP_METADATA"
        in script_text
    )
    assert script_text.count("rust_local_ed2k.wait_for_server_list_metadata(") == 4
    assert (
        'report["checks"]["client_server_tcp_metadata_rest"] = rest_snapshots'
        in script_text
    )
    assert (
        'report["checks"]["client_server_tcp_metadata_diagnostics"] = (' in script_text
    )
    assert "collect_server_tcp_metadata_diagnostics(" in script_text
    assert (
        "server_tcp_metadata_diagnostic_evidence.require_server_tcp_metadata_diagnostic_evidence("
        in script_text
    )


def test_server_udp_metadata_uses_two_servers_and_causal_bilateral_gate() -> None:
    module = load_suite_module()
    script_text = Path(module.__file__).read_text(encoding="utf-8")

    assert module.SERVER_METADATA_SEED_NAME != module.SERVER_IDENT_NAME
    assert module.SERVER_METADATA_SEED_DESCRIPTION != module.SERVER_IDENT_DESCRIPTION
    assert (
        "include_metadata_target=args.transfer_scenario == SERVER_UDP_METADATA"
        in script_text
    )
    assert script_text.count("ed2k_server.launch_ed2k_server(") == 2
    assert "metadata_server_publisher.offer_file(" in script_text
    assert '"serverPriority": "high"' in script_text
    assert '"serverPriority": "low"' in script_text
    assert '"priority": SERVER_PRIORITY_HIGH' in script_text
    assert '"priority": SERVER_PRIORITY_LOW' in script_text
    assert 'report["checks"]["client_server_udp_metadata_rest"]' in script_text
    assert "collect_server_udp_metadata_diagnostics(" in script_text
    assert (
        "server_udp_metadata_diagnostic_evidence.require_server_udp_metadata_diagnostic_evidence("
        in script_text
    )
    assert "ed2k_server.stop_process(metadata_server_process)" in script_text


def test_server_udp_source_variants_use_one_scripted_causal_bilateral_path() -> None:
    module = load_suite_module()
    script_text = Path(module.__file__).read_text(encoding="utf-8")

    assert (
        "include_udp_source_target=udp_source_request_version is not None"
        in script_text
    )
    assert "scripted_ed2k_udp_source.ScriptedEd2kUdpSourceServer(" in script_text
    assert "udp_source_fixture.wait_for_status_clients(" in script_text
    assert '"udpFlags": udp_source_fixture.udp_flags' in script_text
    assert '"priority": SERVER_PRIORITY_LOW' in script_text
    assert '"mode": "source-free-ed2k-link"' in script_text
    assert "collect_server_udp_source_diagnostics(" in script_text
    assert (
        "server_udp_source_diagnostic_evidence.require_server_udp_source_diagnostic_evidence("
        in script_text
    )


def test_full_transfer_keeps_startup_packets_without_overriding_operator_limits(tmp_path: Path, monkeypatch):
    module = load_suite_module()
    retained = "EMULEBB_RUST_DIAG_RETAINED_SEGMENTS"
    segment = "EMULEBB_RUST_DIAG_SEGMENT_BYTES"
    monkeypatch.delenv(retained, raising=False)
    monkeypatch.delenv(segment, raising=False)

    child = module.rust_diagnostics_child_env(tmp_path, full_transfer=True)
    assert int(child[retained]) * 64 * 1024 * 1024 >= module.DEFAULT_FIXTURE_SIZE_BYTES * 8
    assert retained not in os.environ
    assert retained not in module.rust_diagnostics_child_env(tmp_path)
    monkeypatch.setenv(segment, "67108864")
    assert retained not in module.rust_diagnostics_child_env(tmp_path, full_transfer=True)
    monkeypatch.setenv(retained, "7")
    monkeypatch.delenv(segment)
    assert module.rust_diagnostics_child_env(tmp_path, full_transfer=True)[retained] == "7"


def test_rust_diagnostics_child_env_does_not_mutate_parent(
    monkeypatch,
    tmp_path: Path,
) -> None:
    module = load_suite_module()
    parent_value = "operator-owned"
    monkeypatch.setenv("EMULEBB_RUST_LOG_DIR", parent_value)
    isolated = "EMULEBB_RUST_DIAGNOSTIC_DISABLE_PUBLIC_STUN"
    monkeypatch.delenv(isolated, raising=False)

    child_env = module.rust_diagnostics_child_env(tmp_path / "diagnostics")

    assert os.environ["EMULEBB_RUST_LOG_DIR"] == parent_value
    assert child_env["EMULEBB_RUST_LOG_DIR"] == str(
        (tmp_path / "diagnostics").resolve()
    )
    assert child_env[isolated] == "1"
    assert isolated not in os.environ
    monkeypatch.setenv(isolated, "0")
    with pytest.raises(ValueError, match="STUN"):
        module.rust_diagnostics_child_env(tmp_path / "conflict")
    assert os.environ[isolated] == "0"


def test_parse_exported_ed2k_file_link() -> None:
    module = load_suite_module()

    parsed = module.parse_ed2k_file_link(
        "ed2k://|file|fixture.bin|123|0123456789ABCDEF0123456789ABCDEF|/|sources,10.1.2.3:4662|/"
    )

    assert parsed == {
        "name": "fixture.bin",
        "size": 123,
        "hash": "0123456789abcdef0123456789abcdef",
    }


def test_wait_for_mfc_mutation_ready_records_startup_transition(monkeypatch) -> None:
    module = load_suite_module()
    responses = iter(
        (
            {
                "status": 200,
                "json": {
                    "lifecycle": {
                        "state": "starting",
                        "startupComplete": False,
                        "acceptingMutations": False,
                    }
                },
            },
            {
                "status": 200,
                "json": {
                    "lifecycle": {
                        "state": "running",
                        "startupComplete": True,
                        "acceptingMutations": True,
                    }
                },
            },
        )
    )

    monkeypatch.setattr(
        module.rest_smoke, "http_request", lambda *_args, **_kwargs: next(responses)
    )
    monkeypatch.setattr(
        module.rest_smoke,
        "compact_http_result",
        lambda result: {"status": result["status"]},
    )
    monkeypatch.setattr(
        module.live_common,
        "wait_for",
        lambda resolve, *_args: resolve() or resolve(),
    )

    result = module.wait_for_mfc_mutation_ready("http://127.0.0.1:4711", "secret", 1.0)

    assert result["lifecycle"]["state"] == "running"
    assert [row["lifecycle"]["state"] for row in result["observations"]] == [
        "starting",
        "running",
    ]


def test_wait_for_mfc_mutation_ready_rejects_incomplete_lifecycle(monkeypatch) -> None:
    module = load_suite_module()

    monkeypatch.setattr(
        module.rest_smoke,
        "http_request",
        lambda *_args, **_kwargs: {
            "status": 200,
            "json": {
                "lifecycle": {
                    "state": "running",
                    "startupComplete": True,
                    "acceptingMutations": False,
                }
            },
        },
    )
    monkeypatch.setattr(
        module.rest_smoke,
        "compact_http_result",
        lambda result: {"status": result["status"]},
    )
    monkeypatch.setattr(
        module.live_common,
        "wait_for",
        lambda resolve, *_args: (
            resolve(),
            (_ for _ in ()).throw(RuntimeError("timeout")),
        )[1],
    )

    with pytest.raises(RuntimeError, match="accept mutations") as exc_info:
        module.wait_for_mfc_mutation_ready("http://127.0.0.1:4711", "secret", 1.0)

    assert "'acceptingMutations': False" in str(exc_info.value)


def test_wait_for_emule_shared_file_link_uses_explicit_pagination(monkeypatch) -> None:
    module = load_suite_module()
    calls: list[str] = []
    fixture_hash = "0123456789abcdef0123456789abcdef"

    def fake_http_request(_base_url, path, **_kwargs):
        calls.append(path)
        if path == "/api/v1/shared-files?offset=0&limit=100":
            return {
                "status": 200,
                "json": {
                    "items": [{"name": "fixture.bin", "hash": fixture_hash.upper()}]
                },
            }
        return {
            "status": 200,
            "json": {"link": f"ed2k://|file|fixture.bin|123|{fixture_hash}|/"},
        }

    monkeypatch.setattr(module.rest_smoke, "http_request", fake_http_request)

    def fake_wait_for(resolve, *_args):
        return resolve() or resolve()

    monkeypatch.setattr(module.live_common, "wait_for", fake_wait_for)

    result = module.wait_for_emule_shared_file_link(
        "http://127.0.0.1:4711",
        "secret",
        file_name="fixture.bin",
        timeout_seconds=1.0,
    )

    assert calls[0] == "/api/v1/shared-files?offset=0&limit=100"
    assert calls[1] == f"/api/v1/shared-files/{fixture_hash}/ed2k-link"
    assert result["hash"] == fixture_hash


def test_wait_for_emule_shared_file_link_accepts_link_variants(monkeypatch) -> None:
    module = load_suite_module()
    fixture_hash = "0123456789abcdef0123456789abcdef"

    def fake_http_request(_base_url, path, **_kwargs):
        if path == "/api/v1/shared-files?offset=0&limit=100":
            return {
                "status": 200,
                "json": [{"name": "fixture.bin", "hash": fixture_hash}],
            }
        return {
            "status": 200,
            "json": {"ed2kLinks": [f"ed2k://|file|fixture.bin|123|{fixture_hash}|/"]},
        }

    monkeypatch.setattr(module.rest_smoke, "http_request", fake_http_request)

    def fake_wait_for(resolve, *_args):
        return resolve() or resolve()

    monkeypatch.setattr(module.live_common, "wait_for", fake_wait_for)

    result = module.wait_for_emule_shared_file_link(
        "http://127.0.0.1:4711",
        "secret",
        file_name="fixture.bin",
        timeout_seconds=1.0,
    )

    assert result["link"] == f"ed2k://|file|fixture.bin|123|{fixture_hash}|/"


def test_wait_for_emule_shared_file_link_falls_back_to_published_row(
    monkeypatch,
) -> None:
    module = load_suite_module()
    fixture_hash = "0123456789abcdef0123456789abcdef"

    def fake_http_request(_base_url, path, **_kwargs):
        if path == "/api/v1/shared-files?offset=0&limit=100":
            return {
                "status": 200,
                "raw_json": {
                    "data": {
                        "items": [
                            {
                                "name": "fixture.bin",
                                "hash": fixture_hash.upper(),
                                "publishedEd2k": True,
                                "sizeBytes": 123,
                            }
                        ]
                    },
                    "meta": {"apiVersion": "v1"},
                },
            }
        return {"status": 404, "body_text": "missing"}

    monkeypatch.setattr(module.rest_smoke, "http_request", fake_http_request)
    monkeypatch.setattr(
        module.rest_smoke,
        "compact_http_result",
        lambda result: {"status": result["status"]},
    )
    monkeypatch.setattr(
        module.live_common, "wait_for", lambda resolve, *_args: resolve()
    )

    result = module.wait_for_emule_shared_file_link(
        "http://127.0.0.1:4711",
        "secret",
        file_name="fixture.bin",
        timeout_seconds=1.0,
    )

    assert result["link"] == f"ed2k://|file|fixture.bin|123|{fixture_hash}|/"
    assert result["observations"][-1]["link_source"] == "shared_file_row"


def test_wait_for_emule_shared_file_link_reports_list_failures(monkeypatch) -> None:
    module = load_suite_module()

    monkeypatch.setattr(
        module.rest_smoke,
        "http_request",
        lambda *_args, **_kwargs: {"status": 503, "body_text": "not ready"},
    )
    monkeypatch.setattr(
        module.rest_smoke,
        "require_json_array",
        lambda _result, _status: (_ for _ in ()).throw(AssertionError("not an array")),
    )
    monkeypatch.setattr(
        module.rest_smoke,
        "compact_http_result",
        lambda result: {"status": result["status"]},
    )
    monkeypatch.setattr(
        module.live_common, "wait_for", lambda resolve, *_args: resolve()
    )

    with pytest.raises(RuntimeError) as exc_info:
        module.wait_for_emule_shared_file_link(
            "http://127.0.0.1:4711",
            "secret",
            file_name="fixture.bin",
            timeout_seconds=1.0,
        )

    message = str(exc_info.value)
    assert "Timed out waiting for eMuleBB shared link" in message
    assert "'status': 503" in message


def test_write_fixture_file_is_deterministic(tmp_path: Path) -> None:
    module = load_suite_module()
    first = tmp_path / "first.bin"
    second = tmp_path / "second.bin"

    first_hash = module.write_fixture_file(first, 4097)
    second_hash = module.write_fixture_file(second, 4097)

    assert first.read_bytes() == second.read_bytes()
    assert first_hash == second_hash == module.file_sha256(first)


def test_write_fixture_file_seed_changes_bytes(tmp_path: Path) -> None:
    module = load_suite_module()
    first = tmp_path / "first.bin"
    second = tmp_path / "second.bin"

    first_hash = module.write_fixture_file(first, 4097)
    second_hash = module.write_fixture_file(second, 4097, seed=0xE1BB2026)

    assert first.read_bytes() != second.read_bytes()
    assert first_hash != second_hash
    assert second_hash == module.file_sha256(second)


def test_configure_client_profile_disables_private_server_filter(
    tmp_path: Path,
) -> None:
    module = load_suite_module()
    config_dir = tmp_path / "profile" / "config"
    config_dir.mkdir(parents=True)
    module.live_common.write_utf16_ini_text(
        config_dir / "preferences.ini",
        "[eMule]\nFilterBadIPs=1\nIPFilterEnabled=1\n[WebServer]\nEnabled=0\n",
    )

    module.configure_client_profile(
        config_dir=config_dir,
        app_exe=tmp_path / "app" / "emulebb.exe",
        nick=module.CLIENT01.nick,
        tcp_port=4662,
        udp_port=4672,
        ed2k_enabled=True,
        autoconnect=False,
    )

    text = module.live_common.read_ini_text(config_dir / "preferences.ini")
    emule_section = text.split("[WebServer]", 1)[0]
    assert "FilterBadIPs=0" in emule_section
    assert "IPFilterEnabled=0" in emule_section
    assert (
        f"DownloadCapacity={module.DETERMINISTIC_BANDWIDTH_CAPACITY_KIB}"
        in emule_section
    )
    assert (
        f"UploadCapacity={module.DETERMINISTIC_BANDWIDTH_CAPACITY_KIB}" in emule_section
    )
    assert (
        f"UploadCapacityNew={module.DETERMINISTIC_BANDWIDTH_CAPACITY_KIB}"
        in emule_section
    )
    assert f"MaxUpload={module.DETERMINISTIC_BANDWIDTH_LIMIT_KIB}" in emule_section
    assert f"MaxDownload={module.DETERMINISTIC_BANDWIDTH_LIMIT_KIB}" in emule_section
    assert "MaxUploadClientsAllowed=32" in text
    assert module.read_preferences_snapshot(config_dir)["CryptLayerSupported"] is None
    assert "SaveLogToDisk=1" in emule_section
    assert "SaveDebugToDisk=1" in emule_section
    assert "VerboseOptions=1" in emule_section
    assert "Verbose=1" in emule_section
    assert "FullVerbose=1" in emule_section
    assert "MaxLogFileSize=10485760" in emule_section
    assert "MaxLogBuff=256" in emule_section
    assert "CommitFiles=2" in emule_section
    assert "FileBufferSize=16384" in emule_section
    assert "FileBufferTimeLimit=1" in emule_section
    assert "AllocateFullFile=0" in emule_section
    assert "SparsePartFiles=0" in emule_section
    assert f"Nick={module.CLIENT01.nick}" in emule_section
    assert "EnableUPnP=0" in text


def test_configure_client_profile_accepts_loopback_for_rest_control(
    tmp_path: Path, monkeypatch
) -> None:
    module = load_suite_module()
    config_dir = tmp_path / "profile" / "config"
    config_dir.mkdir(parents=True)
    module.live_common.write_utf16_ini_text(
        config_dir / "preferences.ini", "[eMule]\n[WebServer]\n"
    )
    observed: list[object] = []
    monkeypatch.setattr(
        module.live_common,
        "apply_webserver_profile",
        lambda _config, spec: observed.append(spec),
    )

    module.configure_client_profile(
        config_dir=config_dir,
        app_exe=tmp_path / "app" / "emulebb.exe",
        nick=module.CLIENT01.nick,
        tcp_port=4662,
        udp_port=4672,
        ed2k_enabled=True,
        autoconnect=False,
        rest_api_key="key",
        rest_port=4711,
        lan_bind_addr="127.0.0.1",
        enable_diagnostic_rest_endpoints=True,
    )

    assert len(observed) == 1
    assert observed[0].lan_bind_addr == "127.0.0.1"
    assert observed[0].enable_crash_test_endpoint is True


def test_configure_client_profile_can_apply_protocol_obfuscation_preferences(
    tmp_path: Path,
) -> None:
    module = load_suite_module()
    config_dir = tmp_path / "profile" / "config"
    config_dir.mkdir(parents=True)
    module.live_common.write_utf16_ini_text(
        config_dir / "preferences.ini", "[eMule]\n[WebServer]\n"
    )

    module.configure_client_profile(
        config_dir=config_dir,
        app_exe=tmp_path / "app" / "emulebb.exe",
        nick=module.CLIENT01.nick,
        tcp_port=4662,
        udp_port=4672,
        ed2k_enabled=True,
        autoconnect=True,
        p2p_bind_addr="192.0.2.10",
        crypt_layer_supported=True,
        crypt_layer_requested=True,
        crypt_layer_required=True,
        crypt_tcp_padding_length=128,
    )

    text = module.live_common.read_ini_text(config_dir / "preferences.ini")
    emule_section = text.split("[WebServer]", 1)[0]
    assert "BindAddr=192.0.2.10" in emule_section
    assert "CryptLayerSupported=1" in emule_section
    assert "CryptLayerRequested=1" in emule_section
    assert "CryptLayerRequired=1" in emule_section
    assert "CryptTCPPaddingLength=128" in emule_section


def test_configure_client_profiles_use_resolved_p2p_bind_address(
    tmp_path: Path,
) -> None:
    module = load_suite_module()
    resolved_address = module.resolve_local_p2p_bind_address()

    for profile_name in ("client1", "client2"):
        config_dir = tmp_path / profile_name / "config"
        config_dir.mkdir(parents=True)
        module.live_common.write_utf16_ini_text(
            config_dir / "preferences.ini", "[eMule]\n[WebServer]\n"
        )
        module.configure_client_profile(
            config_dir=config_dir,
            app_exe=tmp_path / "app" / "emulebb.exe",
            nick=profile_name,
            tcp_port=4662,
            udp_port=4672,
            ed2k_enabled=True,
            autoconnect=True,
            p2p_bind_addr=resolved_address,
        )

        text = module.live_common.read_ini_text(config_dir / "preferences.ini")
        emule_section = text.split("[WebServer]", 1)[0]
        assert f"BindAddr={resolved_address}" in emule_section


def test_configure_client_profile_prefers_p2p_interface_over_bind_address(
    tmp_path: Path,
) -> None:
    module = load_suite_module()
    config_dir = tmp_path / "profile" / "config"
    config_dir.mkdir(parents=True)
    module.live_common.write_utf16_ini_text(
        config_dir / "preferences.ini", "[eMule]\n[WebServer]\n"
    )

    module.configure_client_profile(
        config_dir=config_dir,
        app_exe=tmp_path / "app" / "emulebb.exe",
        nick=module.CLIENT01.nick,
        tcp_port=4662,
        udp_port=4672,
        ed2k_enabled=True,
        autoconnect=True,
        p2p_bind_interface_name="hide.me",
        p2p_bind_addr="10.54.210.222",
    )

    text = module.live_common.read_ini_text(config_dir / "preferences.ini")
    emule_section = text.split("[WebServer]", 1)[0]
    assert "BindInterface=hide.me" in emule_section
    assert re.search(r"BindAddr=\r?\n", emule_section)
    assert "BindAddr=10.54.210.222" not in emule_section
    assert "BlockNetworkWhenBindUnavailableAtStartup=1" in emule_section


def test_configure_client_profile_preserves_recursive_shared_directory_contract(
    tmp_path: Path,
) -> None:
    godzilla = load_script_module(
        "godzilla-local-swarm.py", "godzilla_for_recursive_share_test"
    )
    root = tmp_path / "library"
    (root / "000").mkdir(parents=True)
    (root / "001").mkdir()
    (root / "000" / "a.bin").write_bytes(b"a")
    (root / "001" / "b.bin").write_bytes(b"b")

    shared_dirs = godzilla.generated_library_shared_dirs(root)

    assert shared_dirs == [
        godzilla.live_common.win_path(root, trailing_slash=True),
        godzilla.live_common.win_path(root / "000", trailing_slash=True),
        godzilla.live_common.win_path(root / "001", trailing_slash=True),
    ]


def test_godzilla_runtime_root_is_drive_letter_only() -> None:
    godzilla = load_script_module(
        "godzilla-local-swarm.py", "godzilla_for_runtime_root_test"
    )

    assert (
        godzilla.parse_args(["--lan-bind-addr", "192.0.2.10"]).vhd_runtime_root
        == "drive-letter"
    )
    with pytest.raises(SystemExit):
        godzilla.parse_args(
            ["--lan-bind-addr", "192.0.2.10", "--vhd-runtime-root", "folder-mount"]
        )


def test_godzilla_stage_defaults_to_full_and_accepts_launch_scale() -> None:
    godzilla = load_script_module("godzilla-local-swarm.py", "godzilla_for_stage_test")

    assert godzilla.parse_args(["--lan-bind-addr", "192.0.2.10"]).stage == "full"
    assert (
        godzilla.parse_args(
            ["--lan-bind-addr", "192.0.2.10", "--stage", "launch-scale"]
        ).stage
        == "launch-scale"
    )
    with pytest.raises(SystemExit):
        godzilla.parse_args(["--lan-bind-addr", "192.0.2.10", "--stage", "unknown"])


def test_godzilla_lan_mode_uses_x_local_ip(monkeypatch) -> None:
    godzilla = load_script_module(
        "godzilla-local-swarm.py", "godzilla_for_lan_env_test"
    )
    monkeypatch.setenv("X_LOCAL_IP", "192.0.2.10")

    args = godzilla.parse_args(["--lan-bind-addr", "192.0.2.10"])
    godzilla.validate_args(args)

    assert args.total_client_count == 30
    assert args.extra_emulebb_clients == 27
    assert godzilla.resolve_local_p2p_address(args) == "192.0.2.10"
    assert godzilla.resolve_lan_bind_addr(args, "192.0.2.10") == "192.0.2.10"


def test_godzilla_generate_library_reports_failed_path(
    monkeypatch, tmp_path: Path
) -> None:
    godzilla = load_script_module(
        "godzilla-local-swarm.py", "godzilla_for_generate_library_error_test"
    )
    args = godzilla.parse_args(
        [
            "--total-client-count",
            "3",
            "--lan-bind-addr",
            "192.0.2.10",
            "--emulebb-files",
            "1",
            "--harness-files",
            "1",
            "--vhd-size-mb",
            "4103",
        ]
    )
    godzilla.validate_args(args)

    def fail_write(_path: Path, *, size_bytes: int, seed: int) -> str:
        raise PermissionError("denied")

    monkeypatch.setattr(godzilla, "write_generated_file", fail_write)

    with pytest.raises(RuntimeError) as exc_info:
        godzilla.generate_library(
            tmp_path / "library", owner_key="emulebb", count=1, args=args
        )

    message = str(exc_info.value)
    assert "owner='emulebb'" in message
    assert "index=0" in message
    assert "emulebb-godzilla-00000" in message


def test_godzilla_spiral_hammer_runs_rest_actions_without_optional_clients(
    monkeypatch,
) -> None:
    godzilla = load_script_module(
        "godzilla-local-swarm.py", "godzilla_for_rest_spiral_test"
    )

    monkeypatch.setattr(
        godzilla, "server_telemetry_snapshot", lambda *_args: {"stats": {"clients": 2}}
    )
    monkeypatch.setattr(godzilla.time, "sleep", lambda *_args: None)
    monkeypatch.setattr(
        godzilla.rest_smoke,
        "http_request",
        lambda *_args, **_kwargs: {"status": 200, "json": []},
    )
    monkeypatch.setattr(
        godzilla.rest_smoke,
        "compact_http_result",
        lambda result: {"status": result["status"]},
    )

    report = godzilla.run_spiral_hammer(
        base_url="http://127.0.0.1:1",
        api_key="secret",
        admin_base_url="http://127.0.0.1:2",
        links=["ed2k://|file|a.bin|1|0123456789ABCDEF0123456789ABCDEF|/"],
        queries=["emulebb-godzilla-"],
        waves=1,
        sleep_seconds=0.0,
    )

    assert {action["kind"] for action in report["waves"][0]["actions"]} == {
        "rest-search",
        "rest-add",
        "rest-churn",
    }


def test_godzilla_mixed_client_evidence_reports_mfc_peer_swarm() -> None:
    godzilla = load_script_module(
        "godzilla-local-swarm.py", "godzilla_for_mfc_peer_evidence_test"
    )

    evidence = godzilla.classify_godzilla_mixed_client_evidence(
        queued_transfer_counts={"mfc_oracle": 7}
    )

    assert evidence["classification"] == "emulebb-mfc-peer-swarm"
    assert evidence["evidence_strength"] == "full"
    assert evidence["optional_clients"] == []
    assert evidence["mfc_peer"]["queued_transfer_count"] == 7


def test_godzilla_transfer_row_hashes_use_live_rest_identifiers() -> None:
    godzilla = load_script_module(
        "godzilla-local-swarm.py", "godzilla_for_transfer_row_hash_test"
    )

    rows = [
        {"hash": "aaa"},
        {"fileHash": "bbb"},
        {"id": 123},
        {"name": "missing-hash"},
    ]

    assert godzilla.transfer_row_hashes(rows) == ["aaa", "bbb", "123"]


def test_godzilla_app_process_id_uses_live_common_resolver(monkeypatch) -> None:
    godzilla = load_script_module(
        "godzilla-local-swarm.py", "godzilla_for_app_process_id_test"
    )

    class AppWithBrokenProcessMethod:
        def process(self):
            raise TypeError("'int' object is not callable")

    monkeypatch.setattr(
        godzilla.live_common, "resolve_app_process_id", lambda _app: 4242
    )

    assert godzilla.app_process_id(AppWithBrokenProcessMethod()) == 4242


def test_godzilla_queue_downloads_uses_retry_rest_request(monkeypatch) -> None:
    godzilla = load_script_module(
        "godzilla-local-swarm.py", "godzilla_for_retry_queue_test"
    )
    calls: list[tuple[str, str]] = []

    def fake_retry(_base_url, path, *, method="GET", **_kwargs):
        calls.append((method, path))
        return {
            "status": 200,
            "json": {"queued": True},
            "transient_errors": [{"type": "ConnectionResetError"}],
        }

    monkeypatch.setattr(godzilla.dtt, "retry_rest_request", fake_retry)
    monkeypatch.setattr(
        godzilla.rest_smoke,
        "compact_http_result",
        lambda result: {"status": result["status"]},
    )

    rows = godzilla.queue_emulebb_downloads(
        "http://127.0.0.1:4711", "key", ["ed2k://|file|a|1|0|/"]
    )

    assert rows == [{"status": 200}]
    assert calls == [("POST", "/api/v1/transfers")]


def test_godzilla_spiral_hammer_searches_use_retry_rest_request(monkeypatch) -> None:
    godzilla = load_script_module(
        "godzilla-local-swarm.py", "godzilla_for_retry_spiral_test"
    )
    calls: list[tuple[str, str, dict[str, object]]] = []

    def fake_retry(_base_url, path, *, method="GET", json_body=None, **_kwargs):
        calls.append((method, path, dict(json_body or {})))
        return {
            "status": 200,
            "json": {"id": "search-1"},
            "transient_errors": [{"type": "ConnectionAbortedError"}],
        }

    monkeypatch.setattr(godzilla.dtt, "retry_rest_request", fake_retry)
    monkeypatch.setattr(
        godzilla, "server_telemetry_snapshot", lambda *_args, **_kwargs: {"ok": True}
    )
    monkeypatch.setattr(
        godzilla.rest_smoke,
        "compact_http_result",
        lambda result: {"status": result["status"]},
    )

    result = godzilla.run_spiral_hammer(
        base_url="http://127.0.0.1:4711",
        api_key="key",
        admin_base_url="http://127.0.0.1:8080",
        links=[],
        queries=["alpha", "beta", "gamma"],
        waves=1,
        sleep_seconds=0.0,
    )

    assert result["waves"][0]["actions"][:3] == [
        {"kind": "rest-search", "query": "beta", "response": {"status": 200}},
        {"kind": "rest-search", "query": "gamma", "response": {"status": 200}},
        {"kind": "rest-search", "query": "alpha", "response": {"status": 200}},
    ]
    assert calls == [
        ("POST", "/api/v1/searches", {"query": "beta", "method": "server", "type": ""}),
        (
            "POST",
            "/api/v1/searches",
            {"query": "gamma", "method": "server", "type": ""},
        ),
        (
            "POST",
            "/api/v1/searches",
            {"query": "alpha", "method": "server", "type": ""},
        ),
    ]


def test_godzilla_control_plane_search_hammer_uses_retry_rest_request(
    monkeypatch,
) -> None:
    godzilla = load_script_module(
        "godzilla-local-swarm.py", "godzilla_for_retry_control_search_test"
    )
    calls: list[tuple[str, str, dict[str, object]]] = []

    def fake_retry(_base_url, path, *, method="GET", json_body=None, **_kwargs):
        calls.append((method, path, dict(json_body or {})))
        return {
            "status": 200,
            "json": {"id": "search-1"},
            "transient_errors": [{"type": "ConnectionAbortedError"}],
        }

    monkeypatch.setattr(godzilla.dtt, "retry_rest_request", fake_retry)
    monkeypatch.setattr(
        godzilla.rest_smoke,
        "compact_http_result",
        lambda result: {"status": result["status"]},
    )
    monkeypatch.setattr(
        godzilla.rest_smoke,
        "wait_for_search_observation",
        lambda *_args, **_kwargs: {"observed": True},
    )
    monkeypatch.setattr(
        godzilla.rest_smoke,
        "delete_all_searches",
        lambda *_args, **_kwargs: {"status": 200},
    )

    result = godzilla.run_emulebb_search_hammer(
        "http://127.0.0.1:4711",
        "key",
        queries=["alpha", "beta"],
        rounds=2,
    )

    assert [row["start"] for row in result["rounds"]] == [
        {"status": 200},
        {"status": 200},
    ]
    assert [row["observation"] for row in result["rounds"]] == [
        {"observed": True},
        {"observed": True},
    ]
    assert result["cleanup"] == {"status": 200}
    assert calls == [
        (
            "POST",
            "/api/v1/searches",
            {"query": "alpha", "method": "server", "type": ""},
        ),
        ("POST", "/api/v1/searches", {"query": "beta", "method": "server", "type": ""}),
    ]


def test_godzilla_log_marker_scan_counts_and_samples(tmp_path: Path) -> None:
    godzilla = load_script_module(
        "godzilla-local-swarm.py", "godzilla_for_log_marker_scan_test"
    )
    log_path = tmp_path / "emulebb-verbose.log"
    log_path.write_text(
        "\n".join(
            [
                "normal line",
                "Banned: Aggressive behaviour",
                "Clients: peer, Ban reason: Userhash changed (Found in TrackedClientsList)",
                "Removing client from upload list: Remote client cancelled transfer. In buffer: 16777216.00 TB",
            ]
        ),
        encoding="utf-8",
    )

    report = godzilla.scan_log_markers(
        {"primary": log_path},
        [
            "Banned:",
            "Ban reason:",
            "Userhash changed",
            "Remote client cancelled transfer",
            "In buffer: 16777216.00 TB",
        ],
    )

    assert report["primary"]["counts"] == {
        "Banned:": 1,
        "Ban reason:": 1,
        "Userhash changed": 1,
        "Remote client cancelled transfer": 1,
        "In buffer: 16777216.00 TB": 1,
    }
    assert len(report["primary"]["samples"]) == 5


def test_godzilla_rejects_loopback_lan_bind(monkeypatch) -> None:
    godzilla = load_script_module(
        "godzilla-local-swarm.py", "godzilla_for_lan_loopback_test"
    )
    args = godzilla.parse_args(
        [
            "--total-client-count",
            "3",
            "--lan-bind-addr",
            "127.0.0.1",
            "--emulebb-files",
            "1",
            "--harness-files",
            "1",
            "--vhd-size-mb",
            "4103",
        ]
    )
    godzilla.validate_args(args)

    with pytest.raises(RuntimeError):
        godzilla.resolve_local_p2p_address(args)


def test_godzilla_local_swarm_reuses_shared_ed2k_harness_launcher() -> None:
    godzilla = load_script_module(
        "godzilla-local-swarm.py", "godzilla_for_ed2k_harness_launcher_test"
    )
    script_text = Path(godzilla.__file__).read_text(encoding="utf-8")

    assert "ed2k_harness.launch_ed2k_server(" in script_text
    assert "ed2k_harness.start_ed2k_server(" not in script_text
    assert "ed2k_harness.build_server_config(" not in script_text


def test_default_fixture_size_is_132_mib() -> None:
    module = load_suite_module()
    args = module.parse_args(["--lan-bind-addr", "192.0.2.10"])

    assert module.DEFAULT_FIXTURE_SIZE_BYTES == 132 * 1024 * 1024
    assert args.fixture_size_bytes == module.DEFAULT_FIXTURE_SIZE_BYTES
    assert args.transfer_completion_timeout_seconds == 900.0
    assert args.client2_identity == "mfc_oracle"
    assert args.protocol_case is None


def test_client2_identity_accepts_stock_baseline() -> None:
    module = load_suite_module()
    args = module.parse_args(
        ["--lan-bind-addr", "192.0.2.10", "--client2-identity", "stock_emule"]
    )

    assert args.client2_identity == "stock_emule"


def test_client2_identity_accepts_amule_control() -> None:
    module = load_suite_module()
    args = module.parse_args(
        [
            "--lan-bind-addr",
            "192.0.2.10",
            "--client2-identity",
            "amule",
            "--client2-control-exe",
            "amulecmd.exe",
        ]
    )

    assert args.client2_identity == "amule"
    assert args.client2_control_exe == "amulecmd.exe"


def test_observe_amule_publisher_uses_ec_and_server_observations(
    monkeypatch, tmp_path: Path
) -> None:
    module = load_suite_module()
    fixture = tmp_path / "fixture.bin"
    fixture.write_bytes(b"fixture")
    calls: list[tuple[object, ...]] = []

    class FakeControl:
        def wait_for_client_shared_files(self, nick, minimum, timeout):
            calls.append(("shared_files", nick, minimum, timeout))
            return {"client_name": nick, "ip": "172.17.128.1", "shared_files": 1}

    class FakeFileObserver:
        def wait_for_file(self, file_hash, file_size, timeout):
            calls.append(("file", file_hash, file_size, timeout))
            return {"hash": file_hash, "sources": 1}

        def wait_for_source(
            self, file_hash, file_size, host, port, timeout, description
        ):
            calls.append(
                ("source", file_hash, file_size, host, port, timeout, description)
            )
            return {"hash": file_hash, "endpoints": [{"host": host, "port": port}]}

    monkeypatch.setattr(
        module.amule_client,
        "wait_for_control",
        lambda control, **kwargs: (
            calls.append(("control", control, kwargs)) or {"ready": True}
        ),
    )
    monkeypatch.setattr(
        module.amule_client,
        "wait_for_shared_file_hash",
        lambda control, **kwargs: (
            calls.append(("shared", control, kwargs)) or {"hash": "ab" * 16}
        ),
    )

    link, observation = module.observe_amule_publisher(
        control_exe=tmp_path / "amulecmd.exe",
        ec_port=4712,
        ec_password="secret",
        client_nick="cl-amule-007",
        fixture_file=fixture,
        source_port=4662,
        server_control=FakeControl(),
        file_observer=FakeFileObserver(),
        publish_timeout_seconds=30.0,
    )

    assert link == "ed2k://|file|fixture.bin|7|ABABABABABABABABABABABABABABABAB|/"
    assert observation["observed_host"] == "172.17.128.1"
    assert observation["published"]["sources"] == 1
    assert [call[0] for call in calls] == [
        "control",
        "shared",
        "shared_files",
        "file",
        "source",
    ]


def test_recycle_amule_publisher_proves_withdrawal_and_republication(
    monkeypatch, tmp_path: Path
) -> None:
    module = load_suite_module()
    old_app = object()
    new_app = object()
    fixture = tmp_path / "fixture.bin"
    fixture.write_bytes(b"fixture")
    calls: list[tuple[object, ...]] = []
    file_hash = "ab" * 16
    initial = {"shared": {"hash": file_hash}, "observed_host": "172.17.128.1"}

    class FakeControl:
        def wait_for_client_absent(self, nick, timeout):
            calls.append(("client_absent", nick, timeout))
            return {"absent": True}

        def wait_for_client_shared_files(self, nick, minimum, timeout):
            calls.append(("shared_files", nick, minimum, timeout))
            return {"client_name": nick, "shared_files": 1}

    class FakeFileObserver:
        def wait_for_source_absent(self, hash_value, file_size, host, port, timeout):
            calls.append(("source_absent", hash_value, file_size, host, port, timeout))
            return {"absent": True}

        def wait_for_file(self, hash_value, file_size, timeout):
            calls.append(("file", hash_value, file_size, timeout))
            return {"hash": hash_value, "sources": 1}

        def wait_for_source(
            self, hash_value, file_size, host, port, timeout, description
        ):
            calls.append(
                ("source", hash_value, file_size, host, port, timeout, description)
            )
            return {"hash": hash_value, "endpoints": [{"host": host, "port": port}]}

    monkeypatch.setattr(
        module,
        "observe_amule_publisher",
        lambda **kwargs: (
            calls.append(("observe", kwargs))
            or (
                "ed2k://|file|fixture.bin|7|ABABABABABABABABABABABABABABABAB|/",
                initial,
            )
        ),
    )
    monkeypatch.setattr(
        module.amule_client,
        "shutdown_daemon",
        lambda app, control, **kwargs: (
            calls.append(("shutdown", app, control, kwargs)) or {"return_code": 0}
        ),
    )
    monkeypatch.setattr(
        module.amule_client,
        "launch_daemon",
        lambda daemon, config: calls.append(("launch", daemon, config)) or new_app,
    )
    monkeypatch.setattr(
        module.amule_client,
        "wait_for_control",
        lambda control, **kwargs: (
            calls.append(("control", control, kwargs)) or {"ready": True}
        ),
    )

    relaunched, link, report = module.recycle_amule_publisher(
        app=old_app,
        daemon_exe=tmp_path / "amuled.exe",
        control_exe=tmp_path / "amulecmd.exe",
        config_dir=tmp_path / "config",
        ec_port=4712,
        ec_password="secret",
        client_nick="cl-amule-007",
        fixture_file=fixture,
        source_port=4662,
        server_control=FakeControl(),
        file_observer=FakeFileObserver(),
        withdraw_timeout_seconds=20.0,
        publish_timeout_seconds=30.0,
    )

    assert relaunched is new_app
    assert link.endswith("|ABABABABABABABABABABABABABABABAB|/")
    assert report["required_by_adapter"] is False
    assert report["withdrawn"]["client"]["absent"] is True
    assert report["republished"]["file"]["sources"] == 1
    assert [call[0] for call in calls] == [
        "observe",
        "shutdown",
        "client_absent",
        "source_absent",
        "launch",
        "control",
        "shared_files",
        "file",
        "source",
    ]


def test_recycle_publisher_proves_withdrawal_and_republication(
    monkeypatch, tmp_path: Path
) -> None:
    module = load_suite_module()
    old_app = object()
    new_app = object()
    calls: list[tuple[object, ...]] = []

    class FakeControl:
        def wait_for_client_absent(self, nick, timeout):
            calls.append(("client_absent", nick, timeout))
            return {"absent": True}

        def wait_for_client(self, nick, timeout):
            calls.append(("client_present", nick, timeout))
            return {"client_name": nick}

    class FakeFileObserver:
        def wait_for_source_absent(self, file_hash, file_size, host, port, timeout):
            calls.append(("source_absent", file_hash, file_size, host, port, timeout))
            return {"absent": True}

        def wait_for_source(
            self, file_hash, file_size, host, port, timeout, description
        ):
            calls.append(
                (
                    "source_present",
                    file_hash,
                    file_size,
                    host,
                    port,
                    timeout,
                    description,
                )
            )
            return {"hash": file_hash, "endpoints": [{"host": host, "port": port}]}

    monkeypatch.setattr(
        module.live_common,
        "close_app_cleanly",
        lambda app: calls.append(("close", app)),
    )
    monkeypatch.setattr(
        module.live_common,
        "launch_app",
        lambda exe, profile, **kwargs: (
            calls.append(("launch", exe, profile, kwargs)) or new_app
        ),
    )
    monkeypatch.setattr(
        module.rest_smoke,
        "wait_for_rest_ready",
        lambda base_url, api_key, timeout: {
            "status": 200,
            "base_url": base_url,
            "api_key": api_key,
            "timeout": timeout,
        },
    )
    monkeypatch.setattr(module.rest_smoke, "compact_http_result", lambda result: result)
    monkeypatch.setattr(
        module,
        "reload_emule_shared_files",
        lambda base_url, api_key: {"base_url": base_url, "api_key": api_key},
    )

    relaunched, report = module.recycle_publisher(
        app=old_app,
        app_exe=tmp_path / "emule.exe",
        profile_base=tmp_path / "profile",
        base_url="http://192.0.2.10:4711",
        api_key="key",
        client_nick="publisher",
        transfer_hash="aa" * 16,
        file_size=7,
        source_host="192.0.2.10",
        source_port=4662,
        server_control=FakeControl(),
        file_observer=FakeFileObserver(),
        rest_ready_timeout_seconds=10.0,
        withdraw_timeout_seconds=20.0,
        publish_timeout_seconds=30.0,
    )

    assert relaunched is new_app
    assert report["withdrawn"]["client"]["absent"] is True
    assert report["republished"]["source"]["hash"] == "aa" * 16
    assert calls == [
        ("close", old_app),
        ("client_absent", "publisher", 20.0),
        ("source_absent", "aa" * 16, 7, "192.0.2.10", 4662, 20.0),
        (
            "launch",
            tmp_path / "emule.exe",
            tmp_path / "profile",
            {"minimized_to_tray": True},
        ),
        ("client_present", "publisher", 30.0),
        (
            "source_present",
            "aa" * 16,
            7,
            "192.0.2.10",
            4662,
            30.0,
            "ED2K publisher source republication",
        ),
    ]


def test_recycle_stock_publisher_uses_known_met_without_rest(
    monkeypatch, tmp_path: Path
) -> None:
    module = load_suite_module()
    old_app = object()
    new_app = object()
    fixture = tmp_path / "fixture.bin"
    fixture.write_bytes(b"fixture")
    known_entry = SimpleNamespace(
        name=fixture.name,
        size_bytes=fixture.stat().st_size,
        ed2k_hash="cd" * 16,
    )
    calls: list[tuple[object, ...]] = []

    class FakeControl:
        def wait_for_client_shared_files(self, nick, minimum, timeout):
            calls.append(("shared_files", nick, minimum, timeout))
            return {"client_name": nick, "ip": "172.17.128.1", "shared_files": 1}

        def wait_for_client_absent(self, nick, timeout):
            calls.append(("client_absent", nick, timeout))
            return {"absent": True}

    class FakeFileObserver:
        def wait_for_source_absent(self, file_hash, file_size, host, port, timeout):
            calls.append(("source_absent", file_hash, file_size, host, port, timeout))
            return {"absent": True}

        def wait_for_file(self, file_hash, file_size, timeout):
            calls.append(("file", file_hash, file_size, timeout))
            return {"hash": file_hash, "sources": 1}

        def wait_for_source(
            self, file_hash, file_size, host, port, timeout, description
        ):
            calls.append(
                (
                    "source_present",
                    file_hash,
                    file_size,
                    host,
                    port,
                    timeout,
                    description,
                )
            )
            return {"hash": file_hash, "endpoints": [{"host": host, "port": port}]}

    monkeypatch.setattr(
        module.live_common,
        "close_app_cleanly",
        lambda app: calls.append(("close", app)),
    )
    monkeypatch.setattr(
        module.live_common,
        "launch_app",
        lambda exe, profile, **kwargs: (
            calls.append(("launch", exe, profile, kwargs)) or new_app
        ),
    )
    monkeypatch.setattr(
        module, "require_known_met_fixture", lambda *_args, **_kwargs: known_entry
    )

    relaunched, link, report = module.recycle_stock_publisher(
        app=old_app,
        app_exe=tmp_path / "emule.exe",
        profile_base=tmp_path / "profile",
        config_dir=tmp_path / "profile" / "config",
        client_nick="stock publisher",
        fixture_file=fixture,
        source_port=4662,
        server_control=FakeControl(),
        file_observer=FakeFileObserver(),
        withdraw_timeout_seconds=20.0,
        publish_timeout_seconds=30.0,
    )

    assert relaunched is new_app
    assert link == "ed2k://|file|fixture.bin|7|CDCDCDCDCDCDCDCDCDCDCDCDCDCDCDCD|/"
    assert report["required_by_adapter"] is True
    assert report["known_met"]["hash"] == "cd" * 16
    assert calls == [
        ("shared_files", "stock publisher", 1, 30.0),
        ("close", old_app),
        ("client_absent", "stock publisher", 20.0),
        ("source_absent", "cd" * 16, 7, "172.17.128.1", 4662, 20.0),
        (
            "launch",
            tmp_path / "emule.exe",
            tmp_path / "profile",
            {"minimized_to_tray": True},
        ),
        ("shared_files", "stock publisher", 1, 30.0),
        ("file", "cd" * 16, 7, 30.0),
        (
            "source_present",
            "cd" * 16,
            7,
            "172.17.128.1",
            4662,
            30.0,
            "stock ED2K publisher source republication",
        ),
    ]


def test_add_and_connect_server_reuses_preloaded_server(monkeypatch) -> None:
    module = load_suite_module()
    calls: list[tuple[str, str]] = []

    def fake_http_request(_base_url, path, *, method="GET", **_kwargs):
        calls.append((method, path))
        if path == "/api/v1/servers":
            return {
                "status": 200,
                "json": {
                    "items": [{"address": "10.1.2.3", "port": 4661, "name": "local"}]
                },
            }
        if path == "/api/v1/status":
            return {
                "status": 200,
                "json": {
                    "connected": True,
                    "currentServer": {
                        "address": "10.1.2.3",
                        "port": 4661,
                        "name": "local",
                    },
                },
            }
        return {"status": 200, "json": {"connected": True}}

    monkeypatch.setattr(module.rest_smoke, "http_request", fake_http_request)
    monkeypatch.setattr(
        module.rest_smoke,
        "require_json_object",
        lambda result, _status: dict(result["json"]),
    )
    monkeypatch.setattr(
        module.rest_smoke,
        "compact_http_result",
        lambda result: {"status": result["status"]},
    )
    monkeypatch.setattr(
        module.live_common, "wait_for", lambda resolve, *_args: resolve()
    )

    result = module.add_and_connect_server(
        "http://127.0.0.1:4711",
        "key",
        address="10.1.2.3",
        port=4661,
        timeout_seconds=1.0,
    )

    assert result["add"]["preloaded"] is True
    assert ("POST", "/api/v1/servers") not in calls
    assert ("POST", "/api/v1/servers/10.1.2.3:4661/operations/connect") in calls


def test_add_and_connect_server_retries_transient_rest_socket_abort(
    monkeypatch,
) -> None:
    module = load_suite_module()
    calls: list[tuple[str, str]] = []
    first_call = True

    def fake_http_request(_base_url, path, *, method="GET", **_kwargs):
        nonlocal first_call
        calls.append((method, path))
        if first_call:
            first_call = False
            raise ConnectionAbortedError(10053, "socket aborted")
        if path == "/api/v1/servers":
            return {
                "status": 200,
                "json": [{"address": "10.1.2.3", "port": 4661, "name": "local"}],
            }
        if path == "/api/v1/status":
            return {
                "status": 200,
                "json": {
                    "connected": True,
                    "currentServer": {
                        "address": "10.1.2.3",
                        "port": 4661,
                        "name": "local",
                    },
                },
            }
        return {"status": 200, "json": {"connected": True}}

    monkeypatch.setattr(module.rest_smoke, "http_request", fake_http_request)
    monkeypatch.setattr(
        module.rest_smoke,
        "require_json_object",
        lambda result, _status: dict(result["json"]),
    )
    monkeypatch.setattr(
        module.rest_smoke,
        "compact_http_result",
        lambda result: {"status": result["status"]},
    )

    def fake_wait_for(resolve, *_args):
        return resolve() or resolve()

    monkeypatch.setattr(module.live_common, "wait_for", fake_wait_for)

    result = module.add_and_connect_server(
        "http://127.0.0.1:4711",
        "key",
        address="10.1.2.3",
        port=4661,
        timeout_seconds=2.0,
    )

    assert result["add"]["preloaded"] is True
    assert calls.count(("GET", "/api/v1/servers")) == 2
    assert ("POST", "/api/v1/servers/10.1.2.3:4661/operations/connect") in calls


def test_add_and_connect_server_waits_past_transitional_connect_response(
    monkeypatch,
) -> None:
    module = load_suite_module()
    calls: list[tuple[str, str]] = []
    status_payloads = [
        {
            "connected": False,
            "connecting": True,
            "currentServer": None,
            "serverCount": 1,
        },
        {
            "connected": True,
            "connecting": False,
            "currentServer": {"address": "10.1.2.3", "port": 4661, "name": "local"},
            "serverCount": 1,
        },
    ]

    def fake_http_request(_base_url, path, *, method="GET", **_kwargs):
        calls.append((method, path))
        if path == "/api/v1/servers":
            return {
                "status": 200,
                "json": [{"address": "10.1.2.3", "port": 4661, "name": "local"}],
            }
        if path == "/api/v1/servers/10.1.2.3:4661/operations/connect":
            payload = {
                "connected": False,
                "connecting": True,
                "currentServer": None,
                "serverCount": 1,
            }
            return {
                "status": 200,
                "content_type": "application/json; charset=utf-8",
                "json": payload,
                "raw_json": {"data": payload, "meta": {"apiVersion": "v1"}},
            }
        if path == "/api/v1/status":
            payload = status_payloads.pop(0)
            return {
                "status": 200,
                "content_type": "application/json; charset=utf-8",
                "json": payload,
                "raw_json": {"data": payload, "meta": {"apiVersion": "v1"}},
            }
        raise AssertionError(path)

    def fake_wait_for(resolve, *_args):
        return resolve() or resolve()

    monkeypatch.setattr(module.rest_smoke, "http_request", fake_http_request)
    monkeypatch.setattr(
        module.rest_smoke,
        "compact_http_result",
        lambda result: {"status": result["status"], "json": result["json"]},
    )
    monkeypatch.setattr(module.live_common, "wait_for", fake_wait_for)

    result = module.add_and_connect_server(
        "http://127.0.0.1:4711",
        "key",
        address="10.1.2.3",
        port=4661,
        timeout_seconds=2.0,
    )

    assert result["connect"]["json"]["connecting"] is True
    assert result["connected"]["observations"][-1]["connected"] is True
    assert calls.count(("GET", "/api/v1/status")) == 2


def test_add_transfer_accepts_bulk_items_response_without_contract_gate(
    monkeypatch,
) -> None:
    module = load_suite_module()
    expected_hash = "9eced47df2edfbd72f29f93447d60b7b"
    item = {
        "hash": expected_hash.upper(),
        "name": "deterministic-two-client-transfer.bin",
        "ok": True,
    }
    response = {
        "status": 200,
        "content_type": "application/json; charset=utf-8",
        "json": {"items": [item]},
        "raw_json": {"data": {"items": [item]}, "meta": {"apiVersion": "v1"}},
    }
    calls: list[tuple[str, str, dict[str, object]]] = []

    def fake_http_request(_base_url, path, *, method="GET", json_body=None, **_kwargs):
        calls.append((method, path, dict(json_body or {})))
        return response

    monkeypatch.setattr(module.rest_smoke, "http_request", fake_http_request)
    monkeypatch.setattr(
        module.rest_smoke,
        "compact_http_result",
        lambda result: {"status": result["status"], "json": result["json"]},
    )

    result = module.add_transfer(
        "http://127.0.0.1:4711",
        "key",
        "ed2k://|file|a|1|9ECED47DF2EDFBD72F29F93447D60B7B|/",
        expected_hash,
    )

    assert result["item"] == item
    assert calls == [
        (
            "POST",
            "/api/v1/transfers",
            {
                "link": "ed2k://|file|a|1|9ECED47DF2EDFBD72F29F93447D60B7B|/",
                "paused": False,
                "categoryId": 0,
            },
        )
    ]


@pytest.mark.parametrize("status", [200, 201])
def test_add_download_captures_allocated_job_id_from_current_response(monkeypatch, status):
    module = load_suite_module()
    file_hash = "9eced47df2edfbd72f29f93447d60b7b"
    calls = []
    def request(_base, path, **kwargs):
        calls.append((path, kwargs["json_body"]))
        return {"status": status, "raw_json": {"data": {"id": "17", "hash": file_hash},
                                                "meta": {"apiVersion": "v1"}}}
    monkeypatch.setattr(module.rest_smoke, "http_request", request)
    monkeypatch.setattr(module.rest_smoke, "compact_http_result", lambda result: {"status": result["status"]})
    receipt = module.add_download("http://127.0.0.1:4711", "key", "ed2k://|file|a|1|" + file_hash + "|/",
                                  file_hash)
    assert receipt["jobId"] == "17"
    assert calls == [("/api/v1/downloads", {"source": {"type": "ed2k-link",
                    "link": "ed2k://|file|a|1|" + file_hash + "|/"}, "intent": "started"})]


@pytest.mark.parametrize("saturate", [False, True])
def test_add_download_records_bounded_retries_for_uncommitted_capacity_refusal(monkeypatch, saturate):
    module = load_suite_module()
    file_hash = "a1" * 16
    calls, sleeps = [], []

    def request(_base, path, **kwargs):
        calls.append((path, kwargs["json_body"]))
        if saturate or len(calls) <= 2:
            return {"status": 503, "raw_json": {"error": {"code": "PERSISTENCE_BUSY", "details": {}}}}
        return {"status": 201, "raw_json": {"data": {"id": "42", "hash": file_hash}, "meta": {"apiVersion": "v1"}}}

    monkeypatch.setattr(module.rest_smoke, "http_request", request)
    monkeypatch.setattr(module.time, "sleep", sleeps.append)

    def submit():
        return module.add_download("http://127.0.0.1:4711", "key", "ed2k://|file|a|1|" + file_hash + "|/",
                                   file_hash, intent="stopped")

    if saturate:
        with pytest.raises(AssertionError, match="PERSISTENCE_BUSY"):
            submit()
        assert len(calls) == 5 and sleeps == [0.25, 0.5, 1.0, 2.0]
    else:
        result = submit()
        assert len(calls) == 3 and sleeps == [0.25, 0.5]
        assert result["jobId"] == "42"
        assert result["busyRetries"] == [
            {"status": 503, "code": "PERSISTENCE_BUSY", "retryAfterSeconds": delay} for delay in sleeps
        ]
    assert calls == [calls[0]] * len(calls)
    assert calls[0][1]["intent"] == "stopped"


@pytest.mark.parametrize("response", [
    {"status": 503, "raw_json": {"error": {"code": "PERSISTENCE_BUSY", "details": {"committed": True}}}},
    {"status": 503, "raw_json": {"error": {"code": "PERSISTENCE_BUSY"}}},
    {"status": 503, "raw_json": {"error": {"code": "PERSISTENCE_CLOSING", "details": {}}}},
    {"status": 503, "raw_json": {"error": {"code": "PERSISTENCE_UNAVAILABLE", "details": {}}}},
    {"status": 500, "raw_json": {"error": {"code": "PERSISTENCE_BUSY", "details": {}}}},
    TimeoutError("lost response"),
])
def test_add_download_never_replays_an_ambiguous_or_terminal_result(monkeypatch, response):
    module = load_suite_module()
    calls = []

    def request(*args, **kwargs):
        calls.append(args)
        if isinstance(response, TimeoutError):
            raise response
        return response

    monkeypatch.setattr(module.rest_smoke, "http_request", request)
    monkeypatch.setattr(module.time, "sleep", lambda _: pytest.fail("unexpected retry"))
    with pytest.raises(TimeoutError if isinstance(response, TimeoutError) else AssertionError):
        module.add_download("http://127.0.0.1:4711", "key", "link", "a1" * 16)
    assert len(calls) == 1


def test_rust_source_wait_uses_captured_job_id_and_paged_source_rows(monkeypatch):
    module = load_suite_module()
    file_hash = module.SERVER_SOURCE_FILE_HASH.hex()
    paths = []
    source_pages = [[], [{"id": "1"}]]
    def request(_base, path, **_kwargs):
        paths.append(path)
        if path.endswith("/sources"):
            rows = source_pages.pop(0)
            return {"status": 200, "raw_json": {"data": rows,
                    "meta": {"apiVersion": "v1", "nextCursor": None, "hasMore": False}}}
        return {"status": 200, "raw_json": {"data": {"id": "17", "hash": file_hash,
                "name": module.SERVER_SOURCE_FILE_NAME, "sizeBytes": module.SERVER_SOURCE_FILE_SIZE},
                "meta": {"apiVersion": "v1"}}}
    def wait(probe, *_args):
        assert probe() is None
        return probe()
    monkeypatch.setattr(module.rest_smoke, "http_request", request)
    monkeypatch.setattr(module.live_common, "wait_for", wait)
    result = module.wait_for_download_sources(
        "http://127.0.0.1:4711", "key", download_id="17", expected_hash=file_hash,
        expected_name=module.SERVER_SOURCE_FILE_NAME, expected_size=module.SERVER_SOURCE_FILE_SIZE,
        timeout_seconds=2.0,
    )
    assert result["sources"] == 1
    assert paths == ["/api/v1/downloads/17", "/api/v1/downloads/17/sources"] * 2


def test_install_queued_lowid_source_requires_exact_normalized_receipt(
    monkeypatch,
) -> None:
    module = load_suite_module()
    expected = {
        "accepted": True,
        "fileHash": module.RELAYED_REASK_FILE_HASH.hex(),
        "sourceEndpoint": "127.0.0.1:31002",
        "sourceTcpPort": 31001,
        "sourceUserHash": module.RELAYED_REASK_SOURCE_USER_HASH.hex(),
        "sourceUdpVersion": 4,
        "buddyEndpoint": "127.0.0.1:31003",
        "buddyId": module.RELAYED_REASK_BUDDY_ID.hex(),
        "state": "queued-lowid-source",
    }
    calls: list[tuple[str, str, dict[str, object]]] = []

    def fake_http_request(_base_url, path, *, method="GET", json_body=None, **_kwargs):
        calls.append((method, path, dict(json_body or {})))
        return {
            "status": 200,
            "json": expected,
            "raw_json": {"data": expected, "meta": {"apiVersion": "v1"}},
        }

    monkeypatch.setattr(module.rest_smoke, "http_request", fake_http_request)
    monkeypatch.setattr(
        module.rest_smoke,
        "compact_http_result",
        lambda result: {"status": result["status"], "json": result["json"]},
    )

    receipt = module.install_queued_lowid_source(
        "http://127.0.0.1:4711",
        "key",
        file_hash=module.RELAYED_REASK_FILE_HASH,
        source_host="127.0.0.1",
        source_tcp_port=31001,
        source_udp_port=31002,
        source_user_hash=module.RELAYED_REASK_SOURCE_USER_HASH,
        source_udp_version=4,
        buddy_host="127.0.0.1",
        buddy_udp_port=31003,
        buddy_id=module.RELAYED_REASK_BUDDY_ID,
    )

    assert receipt["response"] == {"status": 200, "json": expected}
    assert calls == [
        (
            "POST",
            "/api/v1/diagnostics/protocol-fixtures/queued-lowid-sources",
            receipt["request"],
        )
    ]


def test_prepare_buddy_relay_eligibility_requires_exact_receipt(monkeypatch) -> None:
    module = load_suite_module()
    expected = {
        "prepared": True,
        "tcpFirewalled": False,
        "udpVerified": True,
        "udpOpen": True,
        "state": "buddy-relay-eligible",
    }
    calls: list[tuple[str, str]] = []

    def fake_http_request(_base_url, path, *, method="GET", **_kwargs):
        calls.append((method, path))
        return {
            "status": 200,
            "json": expected,
            "raw_json": {"data": expected, "meta": {"apiVersion": "v1"}},
        }

    monkeypatch.setattr(module.rest_smoke, "http_request", fake_http_request)
    monkeypatch.setattr(
        module.rest_smoke,
        "compact_http_result",
        lambda result: {"status": result["status"], "json": result["json"]},
    )

    receipt = module.prepare_buddy_relay_eligibility(
        "http://127.0.0.1:4711",
        "key",
    )

    assert receipt == {
        "request": {
            "method": "POST",
            "path": module.buddy_callback_diagnostic_evidence.CONTROL_PATH,
        },
        "response": {"status": 200, "json": expected},
    }
    assert calls == [("POST", module.buddy_callback_diagnostic_evidence.CONTROL_PATH)]


def test_prepare_buddy_relay_eligibility_rejects_extra_fields(monkeypatch) -> None:
    module = load_suite_module()

    monkeypatch.setattr(
        module.rest_smoke,
        "http_request",
        lambda *_args, **_kwargs: {
            "status": 200,
            "json": {
                "prepared": True,
                "tcpFirewalled": False,
                "udpVerified": True,
                "udpOpen": True,
                "state": "buddy-relay-eligible",
                "legacy": True,
            },
        },
    )

    with pytest.raises(RuntimeError, match="non-canonical receipt"):
        module.prepare_buddy_relay_eligibility(
            "http://127.0.0.1:4711",
            "key",
        )


def test_install_queued_lowid_source_rejects_extra_response_fields(monkeypatch) -> None:
    module = load_suite_module()

    def fake_http_request(*_args, **_kwargs):
        payload = {
            "accepted": True,
            "fileHash": module.RELAYED_REASK_FILE_HASH.hex(),
            "sourceEndpoint": "127.0.0.1:31002",
            "sourceTcpPort": 31001,
            "sourceUserHash": module.RELAYED_REASK_SOURCE_USER_HASH.hex(),
            "sourceUdpVersion": 4,
            "buddyEndpoint": "127.0.0.1:31003",
            "buddyId": module.RELAYED_REASK_BUDDY_ID.hex(),
            "state": "queued-lowid-source",
            "legacy": True,
        }
        return {"status": 200, "json": payload}

    monkeypatch.setattr(module.rest_smoke, "http_request", fake_http_request)

    with pytest.raises(RuntimeError, match="non-canonical receipt"):
        module.install_queued_lowid_source(
            "http://127.0.0.1:4711",
            "key",
            file_hash=module.RELAYED_REASK_FILE_HASH,
            source_host="127.0.0.1",
            source_tcp_port=31001,
            source_udp_port=31002,
            source_user_hash=module.RELAYED_REASK_SOURCE_USER_HASH,
            source_udp_version=4,
            buddy_host="127.0.0.1",
            buddy_udp_port=31003,
            buddy_id=module.RELAYED_REASK_BUDDY_ID,
        )


def test_wait_for_transfer_sources_requires_exact_metadata_and_positive_count(
    monkeypatch,
) -> None:
    module = load_suite_module()
    transfer_hash = module.SERVER_SOURCE_FILE_HASH.hex()
    payloads = [
        {
            "hash": transfer_hash,
            "displayName": module.SERVER_SOURCE_FILE_NAME,
            "sizeBytes": module.SERVER_SOURCE_FILE_SIZE,
            "sources": 0,
        },
        {
            "hash": transfer_hash.upper(),
            "displayName": module.SERVER_SOURCE_FILE_NAME,
            "sizeBytes": module.SERVER_SOURCE_FILE_SIZE,
            "sources": 1,
        },
    ]

    def fake_http_request(*_args, **_kwargs):
        payload = payloads.pop(0)
        return {
            "status": 200,
            "json": payload,
            "raw_json": {"data": payload, "meta": {"apiVersion": "v1"}},
        }

    def fake_wait_for(resolve, *_args):
        assert resolve() is None
        return resolve()

    monkeypatch.setattr(module.rest_smoke, "http_request", fake_http_request)
    monkeypatch.setattr(module.live_common, "wait_for", fake_wait_for)

    result = module.wait_for_transfer_sources(
        "http://127.0.0.1:4711",
        "key",
        transfer_hash=transfer_hash,
        expected_name=module.SERVER_SOURCE_FILE_NAME,
        expected_size=module.SERVER_SOURCE_FILE_SIZE,
        timeout_seconds=2.0,
    )

    assert result["sources"] == 1
    assert len(result["observations"]) == 2


def test_observe_client_id_classes_records_high_id_clients() -> None:
    module = load_suite_module()

    class FakeControl:
        def stats(self):
            return {"ok": True, "data": {}}

    result = module.observe_client_id_classes(
        FakeControl(),
        client1={"client_name": "client-one", "ip": "192.0.2.10", "high_id": True},
        client1_port=4662,
        client2={"client_name": "client-two", "ip": "192.0.2.11", "high_id": True},
        client2_port=4663,
    )

    assert result == {
        "high_id_required_for_transfer": False,
        "all_high_id": True,
        "clients": {
            "client1": {
                "name": "client-one",
                "ip": "192.0.2.10",
                "port": 4662,
                "high_id": True,
            },
            "client2": {
                "name": "client-two",
                "ip": "192.0.2.11",
                "port": 4663,
                "high_id": True,
            },
        },
        "server_highid_verification": {"available": False},
    }


def test_observe_client_id_classes_records_low_id_server_evidence_without_gating() -> (
    None
):
    module = load_suite_module()

    class FakeControl:
        def stats(self):
            return {
                "ok": True,
                "data": {
                    "bytes_in": 999,
                    "highid_observe_verified": 1,
                    "highid_observe_verified_marker": 0,
                    "highid_observe_mismatch": 2,
                    "highid_observe_no_answer": 3,
                    "highid_observe_skipped": 4,
                    "highid_observe_reasons": "connect failed: 3",
                },
            }

    result = module.observe_client_id_classes(
        FakeControl(),
        client1={"client_name": "client-one", "ip": "192.0.2.10", "high_id": False},
        client1_port=4662,
        client2={"client_name": "client-two", "ip": "192.0.2.11", "high_id": True},
        client2_port=4663,
    )

    assert result == {
        "high_id_required_for_transfer": False,
        "all_high_id": False,
        "clients": {
            "client1": {
                "name": "client-one",
                "ip": "192.0.2.10",
                "port": 4662,
                "high_id": False,
            },
            "client2": {
                "name": "client-two",
                "ip": "192.0.2.11",
                "port": 4663,
                "high_id": True,
            },
        },
        "server_highid_verification": {
            "available": True,
            "highid_observe_verified": 1,
            "highid_observe_verified_marker": 0,
            "highid_observe_mismatch": 2,
            "highid_observe_no_answer": 3,
            "highid_observe_skipped": 4,
            "highid_observe_reasons": "connect failed: 3",
        },
    }


def test_wait_for_completed_file_timeout_carries_diagnostic_observations(
    tmp_path: Path,
) -> None:
    module = load_suite_module()
    snapshots = [{"transfer": {"status": 200, "json": {"state": "downloading"}}}]

    try:
        module.wait_for_completed_file(
            tmp_path / "incoming" / "fixture.bin",
            expected_size=10,
            expected_sha256="0" * 64,
            timeout_seconds=0.0,
            snapshot_callback=lambda: snapshots[0],
        )
    except module.TransferCompletionTimeout as exc:
        assert exc.observations[-1]["snapshot"] == snapshots[0]
    else:
        raise AssertionError("Expected TransferCompletionTimeout")


@pytest.mark.parametrize("mfc", [True, False])
def test_collect_client1_download_snapshot_records_rest_and_workspace_files(
    monkeypatch, tmp_path: Path, mfc: bool
) -> None:
    module = load_suite_module()
    incoming_dir = tmp_path / "incoming"
    temp_dir = tmp_path / "temp"
    incoming_dir.mkdir()
    temp_dir.mkdir()
    part_file = temp_dir / "001.part"
    part_file.write_bytes(b"abc")
    requested_paths: list[str] = []

    def fake_http_request(_base_url, path, **_kwargs):
        requested_paths.append(path)
        return {
            "status": 200,
            "content_type": "application/json",
            "json": {"path": path},
        }

    monkeypatch.setattr(module.rest_smoke, "http_request", fake_http_request)

    identity = {"transfer_hash": "ab" * 16} if mfc else {"download_id": "7"}
    route = "/api/v1/transfers/" + "ab" * 16 if mfc else "/api/v1/downloads/7"
    collect = module.collect_client1_transfer_snapshot if mfc else module.collect_client1_download_snapshot
    snapshot = collect(
        base_url="http://127.0.0.1:4711",
        api_key="key",
        **identity,
        incoming_path=incoming_dir / "fixture.bin",
        temp_dir=temp_dir,
        hash_limit_bytes=10,
    )

    assert requested_paths == [route, route + "/details", route + "/sources"]
    assert ("transfer" if mfc else "download") in snapshot
    assert snapshot["incoming_file"]["exists"] is False
    assert snapshot["temp_dir"][0]["sha256"] == module.file_sha256(part_file)
