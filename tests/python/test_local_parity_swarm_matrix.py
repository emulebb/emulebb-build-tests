"""Regression tests for the local mixed-client parity harness."""
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from emule_test_harness.script_modules import load_script_module


@pytest.fixture()
def swarm():
    return load_script_module("parity_swarm_test", "local-parity-swarm-matrix.py")


def peer(swarm, suffix, kind="rust"):
    return swarm.SwarmClient(kind, suffix, f"192.0.2.{suffix}", 4200 + suffix,
                             4300 + suffix, 4400 + suffix, "key")


def test_each_run_provisions_a_fresh_daemon_key_before_startup(swarm):
    base = ["--lan-bind-addr", "192.0.2.1", "--app-exe", "client.exe"]
    first = swarm.parse_args(base).api_key
    second = swarm.parse_args(base).api_key
    assert len(bytes.fromhex(first)) == len(bytes.fromhex(second)) == 32
    assert first != second
    with pytest.raises(SystemExit):
        swarm.parse_args(base + ["--api-key", "short"])
    assert swarm.parse_args(base + ["--api-key", "q" * 32]).api_key == "q" * 32


def test_runtime_is_owned_by_the_selected_rust_tree(swarm, tmp_path, monkeypatch):
    source = tmp_path / "next-development" / "emulebb-rust"
    binary = tmp_path / "diagnostics.exe"
    binary.write_bytes(b"fixture")
    selected = Mock(return_value=source)
    stage = Mock(return_value=(binary, {"source": {"revision": "a" * 40}, "receipt": "receipt.json"}))
    monkeypatch.setattr(swarm, "resolve_selected_workspace_repo", selected)
    monkeypatch.setattr(swarm, "get_workspace_output_root", lambda: tmp_path)
    monkeypatch.setattr(swarm.rust_client, "resolve_diagnostics_executable", stage)
    repo, executable, identity = swarm.selected_rust_runtime(None)
    selected.assert_called_once_with(swarm.REPO_ROOT, "emulebb-rust")
    stage.assert_called_once_with(source, tmp_path)
    assert (repo, executable) == (source, binary)
    assert identity["sourceRevision"] == "a" * 40
    assert identity["receipt"] == "receipt.json"
    with pytest.raises(RuntimeError, match="selected diagnostics"):
        swarm.selected_rust_runtime(str(tmp_path / "other.exe"))


def test_rust_launch_passes_local_discovery_and_packet_environment_only_to_child(swarm, tmp_path, monkeypatch):
    import os

    client = peer(swarm, 4)
    profile = Mock()
    start = Mock(return_value=object())
    ready = Mock()
    connect = Mock(return_value={"stats": {"ed2kConnected": True, "ed2kHighId": True}})
    monkeypatch.setattr(swarm.rust_client, "write_rust_profile", profile)
    monkeypatch.setattr(swarm.rust_client, "start_rust_client_executable", start)
    monkeypatch.setattr(swarm.rust_local_ed2k, "wait_for_rest_ready", ready)
    monkeypatch.setattr(swarm.rust_local_ed2k, "wait_for_ed2k_connected", connect)
    monkeypatch.setattr(swarm.cross_client, "request_json", Mock())
    before = os.environ.get("EMULEBB_RUST_LOG_DIR")
    swarm.launch_rust(client, rust_exe=tmp_path / "app", rust_repo=tmp_path, artifacts=tmp_path,
                      server_ip="192.0.2.55", ed2k_port=4661, timeout=5, base_upload_slots=1)
    assert profile.call_args.kwargs["server_endpoint"] == "192.0.2.55:4661"
    assert profile.call_args.kwargs["local_only_discovery"] is True
    settings = profile.call_args.kwargs["settings"]
    assert settings["network.p2p.udpPort"] == client.udp_port
    assert settings["network.kadEnabled"] is False
    assert settings["transfers.upload.elasticPercent"] == 0
    env = start.call_args.kwargs["env"]
    assert env["EMULEBB_RUST_DIAGNOSTIC_DISABLE_PUBLIC_STUN"] == "1"
    assert env["EMULEBB_RUST_LOG_DIR"] == str(client.log_dir.resolve())
    assert os.environ.get("EMULEBB_RUST_LOG_DIR") == before
    assert ready.call_args.args[1] is client.process
    assert client.connected and client.high_id


def test_hash_only_admission_requires_index_and_matching_source_on_wire(swarm, monkeypatch):
    uploader = peer(swarm, 3, "mfc")
    endpoint = {"host": uploader.ip, "port": uploader.tcp_port}
    server = SimpleNamespace(ed2k_host="192.0.2.100", ed2k_port=4601)
    observe = Mock(side_effect=[
        {"indexed": False, "endpoints": [endpoint]},
        {"indexed": True, "endpoints": [], "search_source": endpoint},
        {"indexed": True, "endpoints": [{**endpoint, "port": 4204}, {**endpoint, "host": "192.0.2.4"}]},
        {"indexed": True, "endpoints": [endpoint]},
    ])
    monkeypatch.setattr(swarm.ed2k_harness, "wait_for_server_file", observe)

    def wait(probe, **kwargs):
        assert kwargs["timeout_seconds"] == 90
        assert [probe() for _ in range(4)] == [None, None, None, True]

    monkeypatch.setattr(swarm.rust_local_ed2k, "wait_for", wait)
    swarm.wait_for_published_uploader(server, uploader, "e" * 32, 42, 90)
    assert observe.call_args.args == (server, "e" * 32)
    assert observe.call_args.kwargs["file_size"] == 42
    assert 0 < observe.call_args.kwargs["timeout_seconds"] <= 90



def test_rust_download_uses_the_created_job_and_verified_delivery(swarm, tmp_path, monkeypatch):
    client = peer(swarm, 6)
    share = {"name": "sample.bin", "size": 42, "hash": "e" * 32, "sha256": "f" * 64, "link": "link"}
    destination = str(tmp_path / "incoming" / "sample (2).bin")
    admission = Mock(return_value={"jobId": "42"})
    wait = Mock(return_value={"delivery": {"path": destination}})
    mfc = Mock(side_effect=AssertionError("unexpected MFC admission"))
    monkeypatch.setattr(swarm.dtt, "add_download", admission)
    monkeypatch.setattr(swarm.dtt, "add_transfer", mfc)
    monkeypatch.setattr(swarm.cross_client, "wait_for_rust_download_completed", wait)
    result = swarm.download_and_verify(client, share, api_key="key", timeout=90)
    admission.assert_called_once_with(client.base_url, "key", "link", "e" * 32)
    wait.assert_called_once_with(client.base_url, "key", "42", "e" * 32,
                                 expected_size=42, expected_sha256="f" * 64, timeout_seconds=90)
    assert result["downloadId"] == "42"
    assert result["path"] == destination


def packet(seq, peer, op, payload, incoming=False):
    return {
        "family": "ed2k_tcp", "event": "packet", "seq": seq, "keys": {"peer": peer},
        "body": {"flow": "listener", "opcodeName": op, "payloadHex": payload,
                 "direction": "recv" if incoming else "send",
                 "outcome": "accepted" if incoming else "send_succeeded"},
    }


def queue_rows():
    return [
        packet(5, "192.0.2.1:1001", "OP_STARTUPLOADREQ", "af" * 16, True),
        packet(6, "192.0.2.1:1001", "OP_ACCEPTUPLOADREQ", ""),
        packet(7, "192.0.2.2:1002", "OP_STARTUPLOADREQ", "af" * 16, True),
        {"family": "sched", "event": "capacity_snapshot", "seq": 8,
         "body": {"effectiveSlotCap": 1, "activeSlots": 1, "waitingSessions": 1}},
        packet(9, "192.0.2.2:1002", "OP_QUEUERANKING", "0100" + "00" * 10),
    ]


@pytest.mark.parametrize("variant", ["ok", "earlier", "no-grant", "wrong-file", "missing-request", "other-session",
                                     "failed", "no-wait", "wrong-cap", "no-rank", "granted", "short", "zero"])
def test_queue_cell_needs_correlated_requests_contention_and_rank(swarm, variant):
    rows = queue_rows()
    if variant == "no-grant":
        rows.pop(1)
    if variant == "wrong-file":
        rows[2]["body"]["payloadHex"] = "ff" * 16
    if variant == "other-session":
        rows[-1]["keys"]["peer"] = "192.0.2.2:1010"
    if variant == "failed":
        rows[-1]["body"]["outcome"] = "send_failed"
    if variant == "no-wait":
        rows[3]["body"]["waitingSessions"] = 0
    if variant == "wrong-cap":
        rows[3]["body"]["effectiveSlotCap"] = 3
    if variant == "short":
        rows[-1]["body"]["payloadHex"] = "0100"
    if variant == "zero":
        rows[-1]["body"]["payloadHex"] = "00" * 12
    if variant == "missing-request":
        rows.pop(0)
    if variant == "no-rank":
        rows.pop()
    if variant == "granted":
        rows[-1]["seq"] = 10
        rows.insert(-1, packet(9, "192.0.2.2:1002", "OP_ACCEPTUPLOADREQ", ""))
    result = swarm.queue_evidence(rows, after=5 if variant == "earlier" else 4,
                                  peers={"192.0.2.1", "192.0.2.2"}, file_hash="AF" * 16, slot_cap=1)
    assert result["ok"] is (variant == "ok")
    if variant == "ok":
        assert result["grants"] == {"192.0.2.1": 6}
        assert result["rankedPeers"] == {"192.0.2.2:1002": {"requestSeq": 7, "rankSeq": 9, "rank": 1}}
        assert result["capacitySeq"] == 8


@pytest.mark.parametrize("ranked", [False, True])
def test_observation_deadline_cannot_turn_admissions_into_a_pass(swarm, tmp_path, monkeypatch, ranked):
    share = {"hash": "af" * 16, "link": f"ed2k://|file|test.bin|1024|{'af' * 16}|/"}
    rows = queue_rows()
    records = iter([[{"seq": 4}], rows[:2], rows if ranked else rows[:2]])
    monkeypatch.setattr(swarm.cross_client, "request_json", Mock())
    monkeypatch.setattr(swarm, "current_diagnostics", lambda _: next(records))
    monkeypatch.setattr(swarm, "share_fixture", Mock(return_value=share))
    monkeypatch.setattr(swarm.rust_upload_soak, "patch_upload_limit", Mock())
    monkeypatch.setattr(swarm.dtt, "add_download", Mock(return_value={"jobId": "7"}))
    monkeypatch.setattr(swarm.dtt, "add_transfer", Mock(return_value={}))

    def one_observation(probe, **_):
        assert not swarm.dtt.add_download.called
        assert swarm.dtt.add_transfer.called
        assert probe() is None
        assert swarm.dtt.add_download.called
        if probe() is None:
            raise swarm.rust_local_ed2k.WaitDeadlineExceeded("no proof")

    monkeypatch.setattr(swarm.rust_local_ed2k, "wait_for", one_observation)
    result = swarm.cell_queuing(peer(swarm, 3), [peer(swarm, 2), peer(swarm, 1, "mfc")],
                                 api_key="key", server=object(), artifacts=tmp_path, size=1024,
                                 slot_cap=1, timeout=10, cell_id="queue")
    assert result["sourceHint"] == "192.0.2.3:4203"
    swarm.rust_upload_soak.patch_upload_limit.assert_called_once_with("http://192.0.2.3:4403", "key", 64)
    for submit in (swarm.dtt.add_download, swarm.dtt.add_transfer):
        assert submit.call_args.args[2] == share["link"][:-2] + "|sources,192.0.2.3:4203|/"
    assert result["admissions"] == {"rust-2": "7", "mfc-1": None}
    assert swarm.cross_client.request_json.call_count == 2
    swarm.cross_client.request_json.assert_called_with("http://192.0.2.3:4403", "GET", "/api/v1/stats", "key")
    assert result["results"] == [{"uploader": "rust-3", "ok": ranked}]


@pytest.mark.parametrize("failure", [False, True])
def test_connected_rust_requires_a_clean_shutdown(swarm, monkeypatch, failure):
    client = peer(swarm, 111)
    client.process, client.connected = object(), True
    stopped, evidence = [], {}

    def stop(process, base, key, *, request_json):
        assert (process, base, key) == (client.process, client.base_url, client.api_key)
        assert request_json is swarm.rust_local_ed2k.request_json
        if failure:
            raise RuntimeError("shutdown refused")
        return {}, 0

    monkeypatch.setattr(swarm.rust_client, "shutdown_via_rest", stop)
    monkeypatch.setattr(swarm.rust_client, "stop_process_tree", stopped.append)
    if failure:
        with pytest.raises(RuntimeError, match="shutdown refused"):
            swarm.stop_client(client, evidence)
        assert stopped == [client.process] and not evidence
    else:
        swarm.stop_client(client, evidence)
        assert not stopped and evidence == {client.name: {"method": "rest", "returnCode": 0}}


def test_failed_startup_closes_every_owned_process_and_alias(swarm, tmp_path, monkeypatch):
    import json

    calls = []
    pool = SimpleNamespace(
        acquire=lambda count, *, probe_lan: ["192.0.2.241", "192.0.2.242"],
        release=lambda: calls.append("pool"),
    )
    paths = SimpleNamespace(workspace_root=tmp_path, seed_config_dir=tmp_path, source_artifacts_dir=tmp_path)
    monkeypatch.setattr(swarm.harness_cli_common, "prepare_run_paths", lambda **kwargs: paths)
    monkeypatch.setattr(swarm, "selected_rust_runtime", lambda _: (tmp_path, tmp_path / "daemon", {}))
    monkeypatch.setattr(swarm, "LanIpPool", lambda *a, **k: pool)
    monkeypatch.setattr(swarm, "next_free_port", lambda *a, **k: 4661)
    monkeypatch.setattr(swarm, "pick_ports", lambda *a, **k: [4500])
    monkeypatch.setattr(swarm.ed2k_harness, "resolve_managed_server_windows_route",
                        lambda: ("192.0.2.44", "192.0.2.45"))
    server = SimpleNamespace(ed2k_host="192.0.2.44", ed2k_port=4980, process="server", admin_base_url="local", build={})
    monkeypatch.setattr(swarm.ed2k_harness, "launch_ed2k_server", lambda **kw: server)
    monkeypatch.setattr(swarm.ed2k_harness, "stop_process", calls.append)
    monkeypatch.setattr(swarm.rust_client, "stop_process_tree", calls.append)
    monkeypatch.setattr(swarm.live_common, "close_app_cleanly", calls.append)

    def launch(client, **args):
        assert args["server_ip"] == server.ed2k_host and args["ed2k_port"] == server.ed2k_port
        client.process = client.name
        if client.kind == "rust":
            raise RuntimeError("client readiness failed")

    monkeypatch.setattr(swarm, "launch_rust", launch)
    monkeypatch.setattr(swarm, "launch_mfc", launch)
    mfc = tmp_path / "mfc.exe"
    mfc.write_bytes(b"diagnostics")
    monkeypatch.setattr(swarm.dtt, "git_head_revision", lambda path: "a" * 40)
    with pytest.raises(RuntimeError, match="client readiness"):
        swarm.main(["--app-exe", str(mfc), "--lan-bind-addr", "192.0.2.8", "--mfc-count", "1",
                    "--rust-count", "1", "--keep-up"])
    assert calls == ["rust-0", "mfc-0", "server", "pool"]
    report = json.loads((tmp_path / "swarm-report.json").read_text(encoding="utf-8"))
    assert report["status"] == "failed"
    assert report["runner_revision"] == report["mfcRuntime"]["sourceRevision"] == "a" * 40
    assert report["mfcRuntime"]["sha256"] == swarm.dtt.file_sha256(mfc)


def test_roster_cannot_succeed_without_requested_work(swarm):
    base = ["--app-exe", "mfc.exe", "--lan-bind-addr", "192.0.2.8", "--mfc-count", "0", "--rust-count"]
    for invalid in (["0"], ["1", "--cell", "transfer"], ["3", "--cell", "queuing", "--queue-slot-cap", "2"]):
        with pytest.raises(SystemExit):
            swarm.parse_args(base + invalid)
