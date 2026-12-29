from __future__ import annotations

import ast
import importlib.util
import inspect
import json
import os
import sys
from contextlib import ExitStack
from pathlib import Path

from emule_test_harness.workspace_layout import resolve_selected_workspace_repo
from types import SimpleNamespace

import pytest

from tests.python.diagnostic_fixtures import (
    current_diagnostic_writer_health,
    ed2k_tcp_clear_frame,
)

from emule_test_harness.diag_event_runs import DiagnosticTraceError

from emule_test_harness import rust_metadata


def _rust_repo() -> Path:
    return resolve_selected_workspace_repo(Path(__file__).parents[2], "emulebb-rust")


def load_suite_module():
    """Loads the hyphenated Rust/eMuleBB cross-client script for unit tests."""

    repo_root = Path(__file__).resolve().parents[2]
    module_path = repo_root / "scripts" / "emulebb-rust-emulebb-cross-client.py"
    spec = importlib.util.spec_from_file_location("emulebb_rust_emulebb_cross_client_test_module", module_path)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def test_shared_endpoint_requires_both_sockets_and_high_id() -> None:
    module = load_suite_module()
    ports = [{"role": role, "localAddress": "192.0.2.10:45678", "advertisedPort": 45678, "gatewayGrant": None}
             for role in ("ed2k_peer_tcp", "kad_udp")]
    network = {"ed2kServerVerdict": "high_id", "readiness": "ready", "endpoints": ports}
    status = {"stats": {"ed2kHighId": True}, "network": {"diagnostics": network}}
    assert module.rust_local_ed2k.shared_port_evidence(status, "192.0.2.10", 45678) == {
        "tcp": "192.0.2.10:45678", "udp": "192.0.2.10:45678", "ed2kHighId": True,
    }
    for obj, key, wrong in (
        (network, "ed2kServerVerdict", "low_id"), (status["stats"], "ed2kHighId", False),
        (network, "endpoints", ports[:1]), (network, "endpoints", ports + ports),
        (ports[0], "localAddress", "192.0.2.10:45679"), (ports[1], "advertisedPort", 45679),
        (ports[0], "gatewayGrant", {"leaseKind": "finite"}),
    ):
        old, obj[key] = obj[key], wrong
        with pytest.raises(RuntimeError):
            module.rust_local_ed2k.shared_port_evidence(status, "192.0.2.10", 45678)
        obj[key] = old


def test_wait_for_rust_ed2k_connected_reads_canonical_status_stats(monkeypatch) -> None:
    module = load_suite_module()

    monkeypatch.setattr(
        module,
        "request_json",
        lambda *_args, **_kwargs: {"stats": {"ed2kConnected": True}},
    )
    monkeypatch.setattr(module.live_common, "wait_for", lambda resolve, *_args: resolve())

    status = module.wait_for_rust_ed2k_connected("http://192.0.2.10:4711", "key", 1.0)

    assert status["stats"]["ed2kConnected"] is True


def test_disconnect_mfc_servers_accepts_successful_rest_response(monkeypatch) -> None:
    module = load_suite_module()
    calls: list[tuple[str, str, dict[str, object]]] = []

    def fake_http_request(_base_url, path, *, method, json_body, **_kwargs):
        calls.append((method, path, json_body))
        return {
            "status": 200,
            "content_type": "application/json",
            "json": {"serverCount": 1},
            "raw_json": {"data": {"serverCount": 1}, "meta": {"apiVersion": "v1"}},
        }

    monkeypatch.setattr(module.dtt.rest_smoke, "http_request", fake_http_request)
    monkeypatch.setattr(
        module.dtt.rest_smoke,
        "compact_http_result",
        lambda result: {"status": result["status"]},
    )

    result = module.disconnect_mfc_servers(
        "http://192.0.2.10:4711",
        "key",
    )

    assert result["status"] == 200
    assert calls == [
        (
            "POST",
            "/api/v1/servers/operations/disconnect",
            {},
        )
    ]


def test_cross_client_script_uses_shared_ed2k_harness_launcher_boundary() -> None:
    module = load_suite_module()
    script_text = Path(module.__file__).read_text(encoding="utf-8")

    assert "ed2k_harness.launch_ed2k_server(" in script_text
    assert "ed2k_harness.resolve_ed2k_server_exe(" not in script_text
    assert "ed2k_harness.build_or_skip_ed2k_server_binary(" not in script_text
    assert "ed2k_harness.build_server_config(" not in script_text
    assert "ed2k_harness.start_ed2k_server(" not in script_text


def test_transfer_helpers_accept_all_cross_client_call_sites() -> None:
    """Include optional reuse and failure snapshots without launching the clients."""
    module = load_suite_module()
    tree = ast.parse(inspect.getsource(module.main))
    checked = set()
    for call in ast.walk(tree):
        if not isinstance(call, ast.Call):
            continue
        if isinstance(call.func, ast.Name) and call.func.id == "download_emulebb_fixture_to_rust":
            helper = module.download_emulebb_fixture_to_rust
        elif (isinstance(call.func, ast.Attribute) and isinstance(call.func.value, ast.Name)
              and call.func.value.id == "dtt"):
            helper = getattr(module.dtt, call.func.attr)
        else:
            continue
        inspect.signature(helper).bind(*call.args, **{item.arg: item.value for item in call.keywords})
        checked.add(helper.__name__)
    assert {"download_emulebb_fixture_to_rust", "collect_client1_transfer_snapshot"} <= checked



def test_cross_client_disables_rust_kad_by_default() -> None:
    module = load_suite_module()

    args = module.parse_args(["--lan-bind-addr", "192.0.2.10"])

    assert args.rust_kad_enabled is False


def test_cross_client_requires_source_identity_diagnostics_before_launch() -> None:
    module = load_suite_module()
    args = module.parse_args(["--lan-bind-addr", "192.0.2.10"])
    with pytest.raises(ValueError, match="source identity proof requires --diagnostics"):
        module.validate_optional_soak_args(args)


def test_cross_client_source_lifecycle_arguments_are_opt_in() -> None:
    module = load_suite_module()

    defaults = module.parse_args(["--lan-bind-addr", "192.0.2.10"])
    enabled = module.parse_args(
        [
            "--lan-bind-addr",
            "192.0.2.10",
            "--verify-source-lifecycle",
            "--verify-same-session-republish",
            "--verify-reflected-self-source",
            "--diagnostics",
            "--fixture-size-bytes",
            "19456000",
            "--rust-upload-limit-kibps",
            "512",
            "--source-withdraw-timeout-seconds",
            "45",
        ]
    )

    assert defaults.verify_source_lifecycle is False
    assert defaults.verify_same_session_republish is False
    assert defaults.verify_reflected_self_source is False
    assert defaults.verify_completed_download_release is False
    assert defaults.source_withdraw_timeout_seconds == 30.0
    assert enabled.verify_source_lifecycle is True
    assert enabled.verify_same_session_republish is True
    assert enabled.verify_reflected_self_source is True
    assert enabled.source_withdraw_timeout_seconds == 45.0


def test_completed_download_release_requires_diagnostics() -> None:
    module = load_suite_module()
    args = module.parse_args(
        ["--lan-bind-addr", "192.0.2.10", "--verify-completed-download-release"]
    )

    with pytest.raises(ValueError, match="requires --diagnostics"):
        module.validate_optional_soak_args(args)


def test_reflected_self_source_requires_diagnostics() -> None:
    module = load_suite_module()
    args = module.parse_args(
        ["--lan-bind-addr", "192.0.2.10", "--verify-reflected-self-source"]
    )

    with pytest.raises(ValueError, match="requires --diagnostics"):
        module.validate_optional_soak_args(args)


def test_reflected_self_source_requires_partial_transfer_window() -> None:
    module = load_suite_module()
    too_small = module.parse_args(
        [
            "--lan-bind-addr",
            "192.0.2.10",
            "--diagnostics",
            "--verify-reflected-self-source",
            "--rust-upload-limit-kibps",
            "512",
        ]
    )
    unbounded = module.parse_args(
        [
            "--lan-bind-addr",
            "192.0.2.10",
            "--diagnostics",
            "--verify-reflected-self-source",
            "--fixture-size-bytes",
            "19456000",
        ]
    )

    with pytest.raises(ValueError, match="above one ED2K part"):
        module.validate_optional_soak_args(too_small)
    with pytest.raises(ValueError, match="requires --rust-upload-limit-kibps"):
        module.validate_optional_soak_args(unbounded)


def test_wait_for_reflected_self_source_uses_only_post_cursor_packets(monkeypatch, tmp_path: Path) -> None:
    module = load_suite_module()
    old_record = {"runId": "run-a", "event_seq": 10}
    new_records = [
        {"runId": "run-a", "event_seq": 11},
        {"runId": "run-a", "event_seq": 12},
    ]
    loads = iter([[old_record], [old_record, *new_records]])
    observed: list[list[dict[str, object]]] = []

    monkeypatch.setattr(
        module,
        "current_mfc_peer_packets",
        lambda *_args, **_kwargs: ("run-a", next(loads)),
    )
    monkeypatch.setattr(module.live_common, "wait_for", lambda resolve, *_args: resolve())
    monkeypatch.setattr(
        module.packet_trace_diff,
        "reflected_self_source_evidence",
        lambda records, **_kwargs: observed.append(records)
        or {
            "requester_offer_seen": True,
            "request_seen": True,
            "reply_seen": True,
            "matching_reply_count": 1,
            "returned_source_count": 1,
            "expected_publisher_present": True,
            "requester_present": False,
        },
    )

    cursor = module.capture_mfc_packet_cursor(
        tmp_path,
        process_id=42,
        timeout_seconds=1.0,
    )
    evidence = module.wait_for_reflected_self_source_evidence(
        tmp_path,
        cursor,
        process_id=42,
        transfer_hash="AA" * 16,
        requester_port=4662,
        expected_publisher_port=5662,
        timeout_seconds=1.0,
    )

    assert observed == [new_records]
    assert evidence == {
        "requester_offer_seen": True,
        "request_seen": True,
        "reply_seen": True,
        "matching_reply_count": 1,
        "returned_source_count": 1,
        "expected_publisher_present": True,
        "requester_present": False,
    }


def test_recycle_rust_publisher_proves_withdrawal_and_republication(monkeypatch, tmp_path: Path) -> None:
    module = load_suite_module()
    calls: list[tuple[object, ...]] = []
    old_process = SimpleNamespace(wait=lambda timeout: calls.append(("wait", timeout)) or 0)
    new_process = object()
    transfer_hash = "ab" * 16

    class FakeControl:
        shared_file_calls = 0

        def wait_for_client_shared_files(self, nick, minimum, timeout):
            self.shared_file_calls += 1
            calls.append(("shared_files", self.shared_file_calls, nick, minimum, timeout))
            return {
                "client_name": nick,
                "ip": "172.17.128.1",
                "shared_files": 1,
            }

        def wait_for_client_absent(self, nick, timeout):
            calls.append(("client_absent", nick, timeout))
            return {"absent": True}

    class Wire:
        def wait_for_file(self, file_hash, size, timeout):
            assert (file_hash, size) == (transfer_hash, 42)
            calls.append(("file", file_hash, timeout))
            return {"hash": file_hash, "sources": 1}

        def wait_for_source(self, file_hash, size, host, port, timeout, description):
            assert (file_hash, size) == (transfer_hash, 42)
            calls.append(("endpoint", file_hash, host, port, timeout, description))
            return {"hash": file_hash, "endpoints": [{"host": host, "port": port}]}

        def wait_for_source_absent(self, file_hash, size, host, port, timeout):
            assert (file_hash, size) == (transfer_hash, 42)
            calls.append(("endpoint_absent", file_hash, host, port, timeout))
            return {"absent": True}

    monkeypatch.setattr(
        module,
        "request_json",
        lambda base_url, method, path, api_key, body=None: calls.append(
            ("request", base_url, method, path, api_key, body)
        )
        or {"accepted": True},
    )
    monkeypatch.setattr(
        module.rust_client,
        "start_rust_client_executable_append",
        lambda executable, profile, output, *, env: calls.append(("launch", executable, profile, output, env)) or new_process,
    )
    monkeypatch.setattr(
        module,
        "wait_for_rust_rest",
        lambda base_url, process, output, api_key, timeout: calls.append(("rest", process, timeout))
        or {"ready": True},
    )
    monkeypatch.setattr(
        module,
        "wait_for_rust_ed2k_connected",
        lambda base_url, api_key, timeout: calls.append(("connected", timeout))
        or {"stats": {"ed2kConnected": True}},
    )

    env = module.rust_client.local_packet_diagnostics_env(tmp_path / "diagnostics")
    relaunched, report = module.recycle_rust_publisher(
        process=old_process,
        executable=tmp_path / "emulebb-rust.exe",
        env=env,
        profile_dir=tmp_path / "profile",
        output_path=tmp_path / "rust.out",
        base_url="http://192.0.2.10:4711",
        api_key="key",
        client_nick="cl-emulebb-rust-005",
        transfer_hash=transfer_hash,
        endpoint_port=4662,
        server_control=FakeControl(),
        file_observer=Wire(), file_size=42,
        rest_ready_timeout_seconds=10.0,
        connect_timeout_seconds=20.0,
        withdraw_timeout_seconds=30.0,
        publish_timeout_seconds=40.0,
    )

    assert calls[7][-1] == env
    assert relaunched is new_process
    assert report["required_by_adapter"] is False
    assert report["withdrawn"]["client"]["absent"] is True
    assert report["republished"]["file"]["sources"] == 1
    assert [call[0] for call in calls] == [
        "shared_files",
        "file",
        "endpoint",
        "request",
        "wait",
        "client_absent",
        "endpoint_absent",
        "launch",
        "rest",
        "request",
        "connected",
        "shared_files",
        "file",
        "endpoint",
    ]


def test_rust_offer_batch_evidence_counts_only_nonempty_catalog_offers(tmp_path: Path) -> None:
    module = load_suite_module()
    logs = tmp_path / "logs"
    logs.mkdir()
    rows = [
        {
            "timestamp": "2026-10-20T12:00:00Z",
            "fields": {
                "message": "refreshed ED2K shared catalog advertisement",
                "entries_sent": 1,
                "total_entries": 1,
                "published_entries": 1,
                "pending_entries": 0,
                "wrapped": True,
                "skipped_duplicate_batch": False,
            },
        },
        {
            "timestamp": "2026-10-20T12:01:00Z",
            "fields": {
                "message": "refreshed ED2K shared catalog advertisement",
                "entries_sent": 0,
                "total_entries": 1,
            },
        },
    ]
    (logs / "emulebb-rust.test.jsonl").write_text(
        "\n".join(json.dumps(row) for row in rows) + "\nnot-json\n",
        encoding="utf-8",
    )

    evidence = module.rust_offer_batch_evidence(tmp_path)

    assert evidence["count"] == 1
    assert evidence["latest"]["entries_sent"] == 1
    assert evidence["latest"]["skipped_duplicate_batch"] is False


def test_wait_for_rust_published_entry_count_reads_current_session(monkeypatch) -> None:
    module = load_suite_module()
    monkeypatch.setattr(
        module,
        "request_json",
        lambda *_args, **_kwargs: {
            "servers": {
                "currentServer": {
                    "offerFilesPublishedEntries": 1,
                    "offerFilesPendingEntries": 0,
                    "offerFilesMode": "legacy",
                }
            }
        },
    )

    result = module.wait_for_rust_published_entry_count(
        "http://192.0.2.10:4711",
        "key",
        1,
        1.0,
    )

    assert result == {"published_entries": 1, "pending_entries": 0, "mode": "legacy"}


def test_same_session_republish_reoffers_without_duplicate_source(monkeypatch, tmp_path: Path) -> None:
    module = load_suite_module()
    calls: list[tuple[object, ...]] = []
    clients = iter(
        [
            {"client_name": "cl-emulebb-rust-005", "ip": "172.17.128.1", "connected_seconds": 10},
            {"client_name": "cl-emulebb-rust-005", "ip": "172.17.128.1", "connected_seconds": 12},
        ]
    )
    transfer_hash = "ab" * 16

    class FakeControl:
        def wait_for_client_shared_files(self, nick, minimum, timeout):
            calls.append(("client", nick, minimum, timeout))
            return next(clients)

    class Wire:
        def observe(self, file_hash, size):
            assert (file_hash, size) == (transfer_hash, 42)
            calls.append(("file", file_hash))
            return {
                "hash": file_hash,
                "sources": 1,
                "complete_sources": 1,
                "endpoints": [{"host": "172.17.128.1", "port": 4662, "complete": True}],
            }

    monkeypatch.setattr(
        module,
        "request_json",
        lambda _base_url, method, path, _api_key, body=None, *, expected_status:
            calls.append(("request", method, path, body, expected_status)) or {"ok": True},
    )
    monkeypatch.setattr(
        module.rust_local_ed2k, "clear_explicit_library_roots",
        lambda *_args: calls.append(("request", "DELETE", "/api/v1/library/roots/1", None)) or {"removed": ["1"]},
    )
    monkeypatch.setattr(
        module,
        "wait_for_rust_shared_file_absent",
        lambda *_args, **_kwargs: {"absent": True},
    )
    monkeypatch.setattr(
        module,
        "wait_for_rust_shared_file",
        lambda *_args, **_kwargs: {"count": 1, "matched": {"name": "fixture.bin"}},
    )
    offers = iter([{"count": 1, "latest": {"entries_sent": 1}}, {"count": 2, "latest": {"entries_sent": 1}}])
    monkeypatch.setattr(module, "wait_for_rust_offer_batch", lambda *_args, **_kwargs: next(offers))
    publish_states = iter(
        [
            {"published_entries": 1},
            {"published_entries": 0},
            {"published_entries": 1},
        ]
    )
    monkeypatch.setattr(
        module,
        "wait_for_rust_published_entry_count",
        lambda *_args, **_kwargs: next(publish_states),
    )

    result = module.verify_rust_same_session_republish(
        profile_dir=tmp_path / "profile",
        base_url="http://192.0.2.10:4711",
        api_key="key",
        shared_root=tmp_path / "shared",
        file_name="fixture.bin",
        transfer_hash=transfer_hash,
        client_nick="cl-emulebb-rust-005",
        endpoint_port=4662,
        server_control=FakeControl(),
        file_observer=Wire(), file_size=42,
        timeout_seconds=30.0,
    )

    assert result["same_session"] is True
    assert result["source_count"] == 1
    assert result["republished"]["offer"]["count"] == 2
    assert [row[4] for row in calls if row[:2] == ("request", "POST")] == [202, 201, 202]
    assert [call[0] for call in calls] == [
        "client",
        "file",
        "request",
        "request",
        "file",
        "request",
        "request",
        "file",
        "client",
    ]


def test_choose_extra_port_uses_bounded_harness_range_allocator(monkeypatch) -> None:
    module = load_suite_module()
    used_ports = {21000, 21001}
    observed: dict[str, object] = {}

    def fake_choose(lan_bind_addr: str, used: set[int], *, udp: bool = False) -> int:
        observed.update(lan_bind_addr=lan_bind_addr, used=set(used), udp=udp)
        return 21002

    monkeypatch.setattr(module.dtt, "choose_available_local_port", fake_choose)

    assert module.choose_extra_port("192.0.2.10", used_ports, udp=True) == 21002
    assert observed == {
        "lan_bind_addr": "192.0.2.10",
        "used": {21000, 21001},
        "udp": True,
    }
    assert used_ports == {21000, 21001, 21002}


def test_local_kad_diagnostics_audit_rejects_nonlocal_contacts(tmp_path: Path) -> None:
    module = load_suite_module()
    rust_dir = tmp_path / "rust"
    mfc_dir = tmp_path / "mfc"
    rust_dir.mkdir()
    mfc_dir.mkdir()
    peers = {"rust": "10.1.2.3:4000", "emule": "10.1.2.4:4001"}

    def current_packets(_directory, *, side, process_id):
        assert process_id in {41, 42}
        return [{"keys": {"peer": peers[side]}}]

    module.current_kad_packet_records = current_packets
    assert module.audit_local_kad_diagnostics(
        rust_dir,
        mfc_dir,
        rust_endpoint="10.1.2.4:4001", mfc_endpoint="10.1.2.3:4000",
        rust_process_id=41,
        mfc_process_id=42,
    ) == {
        "rustPackets": 1, "mfcPackets": 1,
    }

    args = dict(
        rust_endpoint="10.1.2.4:4001", mfc_endpoint="10.1.2.3:4000",
        rust_process_id=41, mfc_process_id=42, witness_endpoints=frozenset({"10.1.2.5:4500"}),
    )
    peers["rust"] = "10.1.2.5:4500"
    assert module.audit_local_kad_diagnostics(rust_dir, mfc_dir, **args)["rustPackets"] == 1
    for unexpected in ("10.1.2.4:4001", "10.1.2.5:4501", ""):
        peers["rust"] = unexpected
        with pytest.raises(RuntimeError, match="nonlocal peer"):
            module.audit_local_kad_diagnostics(rust_dir, mfc_dir, **args)

    peers["rust"] = "8.8.8.8:4000"
    with pytest.raises(RuntimeError, match="nonlocal peer"):
        module.audit_local_kad_diagnostics(
            rust_dir,
            mfc_dir,
            rust_endpoint="10.1.2.4:4001", mfc_endpoint="10.1.2.3:4000",
            rust_process_id=41,
            mfc_process_id=42,
        )
    peers["rust"] = "10.1.2.3:4000"
    peers["emule"] = "10.1.2.4:4000"
    with pytest.raises(RuntimeError, match="nonlocal peer"):
        module.audit_local_kad_diagnostics(
            rust_dir,
            mfc_dir,
            rust_endpoint="10.1.2.4:4001", mfc_endpoint="10.1.2.3:4000",
            rust_process_id=41,
            mfc_process_id=42,
        )


def test_local_kad_exchange_requires_decoded_two_way_bootstrap(tmp_path: Path) -> None:
    module = load_suite_module()
    pairs = [
        ("send", "KADEMLIA2_BOOTSTRAP_REQ"),
        ("recv", "KADEMLIA2_BOOTSTRAP_REQ"),
        ("send", "KADEMLIA2_BOOTSTRAP_RES"),
    ]
    mfc = "10.1.2.3:4000"
    records = [
        {"keys": {"peer": mfc}, "body": {
            "direction": direction, "opcodeName": opcode,
            "outcome": "send_succeeded" if direction == "send" else "accepted",
        }}
        for direction, opcode in pairs
    ]
    module.current_kad_packet_records = lambda *_args, **_kwargs: list(records)
    options = {"process_id": 41, "mfc_endpoint": mfc}
    assert module.local_kad_exchange_evidence(tmp_path, **options) is None
    response = {"direction": "recv", "opcodeName": "KADEMLIA2_BOOTSTRAP_RES", "outcome": "accepted"}
    records.extend([
        {"keys": {"peer": "10.1.2.5:4500"}, "body": response},
        {"keys": {"peer": mfc}, "body": {**response, "outcome": "rejected"}},
    ])
    assert module.local_kad_exchange_evidence(tmp_path, **options) is None
    records.append({"keys": {"peer": mfc}, "body": response})
    assert module.local_kad_exchange_evidence(tmp_path, **options) == {
        f"{direction}:{opcode}": 1 for direction, opcode in pairs + [("recv", "KADEMLIA2_BOOTSTRAP_RES")]
    }


def test_local_kad_witnesses_release_partial_setup(monkeypatch) -> None:
    module = load_suite_module()
    closed = []

    class Witness:
        def __init__(self, host, clients, *, nodes_contacts):
            self.bind_ip = host
            self.udp_port, self.tcp_port = 4000, 4001
            self.contacts = nodes_contacts
            assert clients == {"192.0.2.241", "192.0.2.242"}

        def start(self):
            if len(self.contacts()) == 3:
                raise RuntimeError("third witness failed")

        def close(self):
            closed.append(self.bind_ip)

    monkeypatch.setattr(module, "LocalKadPeer", Witness)
    monkeypatch.setattr(
        module.native_kad_network, "acquire_private_peers",
        lambda _owned, count: [f"10.0.0.{i + 1}" for i in range(count)],
    )
    with pytest.raises(RuntimeError, match="third witness failed"), ExitStack() as owned:
        module.start_local_kad_witnesses(owned, {"192.0.2.241", "192.0.2.242"})
    assert closed == ["10.0.0.3", "10.0.0.2", "10.0.0.1"]


def test_cross_client_shared_root_uses_current_object_contract(monkeypatch, tmp_path: Path) -> None:
    module = load_suite_module()
    calls = []
    monkeypatch.setattr(module, "request_json", lambda *args, **kwargs: calls.append((args, kwargs)) or {"id": "1"})
    monkeypatch.setattr(module, "wait_for_rust_shared_file", lambda *_args, **_kwargs: {"name": "fixture.bin"})

    module.publish_rust_shared_tree(
        "http://192.0.2.10:4711", "key", root=tmp_path, file_name="fixture.bin", timeout_seconds=1.0,
    )

    assert calls[0][0][1:3] == ("POST", "/api/v1/library/roots")
    assert calls[0][0][4] == {"path": str(tmp_path), "watchEnabled": False}
    assert calls[0][1] == {"expected_status": 201}
    assert calls[1][0][1:3] == ("POST", "/api/v1/library/scan")
    assert calls[1][1] == {"expected_status": 202}


@pytest.mark.parametrize("root_status,scan_status", [(200, 202), (201, 200)])
def test_publish_rejects_wrong_creation_or_scan_status(monkeypatch, tmp_path, root_status, scan_status):
    module = load_suite_module()
    statuses = iter([root_status, scan_status])
    monkeypatch.setattr(module.dtt, "retry_rest_request", lambda *a, **kw: {"status": next(statuses)})
    monkeypatch.setattr(module.dtt.rest_smoke, "require_json_object", lambda *_args: {"id": "1"})
    with pytest.raises(RuntimeError, match="REST request failed: POST /api/v1/library/"):
        module.publish_rust_shared_tree(
            "http://rust.test", "key", root=tmp_path, file_name="fixture.bin", timeout_seconds=1.0,
        )



@pytest.mark.parametrize("reply", [b"\xc5\x92", b"\xc5\x92\x00", b"\xc5\x93", b""])
def test_local_missing_file_requires_exact_client_udp_reply(monkeypatch, reply) -> None:
    module = load_suite_module()
    calls = []

    class Peer:
        def __enter__(self):
            return self

        def __exit__(self, *_args):
            calls.append("closed")

        def bind(self, endpoint):
            calls.append(("bind", endpoint))

        def connect(self, endpoint):
            calls.append(("connect", endpoint))

        def settimeout(self, timeout):
            assert timeout > 0

        def send(self, packet):
            calls.append(("send", packet))

        def recv(self, size):
            assert size > len(reply)
            return reply

    monkeypatch.setattr(module.socket, "socket", lambda *_args: Peer())
    if reply == b"\xc5\x92":
        assert module.exercise_local_missing_file("192.0.2.241", 4672)["reply"] == "OP_FILENOTFOUND"
    else:
        with pytest.raises(RuntimeError, match="OP_FILENOTFOUND"):
            module.exercise_local_missing_file("192.0.2.241", 4672)
    assert calls == [
        ("bind", ("192.0.2.241", 0)), ("connect", ("192.0.2.241", 4672)),
        ("send", b"\xc5\x90" + bytes(range(16))), "closed",
    ]


def test_diagnostics_reject_unclean_daemon_shutdown(monkeypatch) -> None:
    module = load_suite_module()
    monkeypatch.setattr(module, "request_json", lambda *_args: {"ok": True})
    process = SimpleNamespace(wait=lambda timeout: 1)
    with pytest.raises(RuntimeError, match="exited 1"):
        module.shutdown_rust_client(process, "http://127.0.0.1:4711", "key")


def test_cross_client_diagnostics_require_both_unified_peer_streams(tmp_path: Path) -> None:
    module = load_suite_module()
    rust = tmp_path / "rust"
    mfc = tmp_path / "mfc"
    rust.mkdir()
    mfc.mkdir()

    with pytest.raises(DiagnosticTraceError, match="rust diagnostics"):
        module.require_diagnostics(rust, mfc, kad_required=False, rust_process_id=41, mfc_process_id=42)


def test_cross_client_diagnostics_require_client_udp_family_on_both_sides(
    monkeypatch,
    tmp_path: Path,
) -> None:
    module = load_suite_module()
    clear_frame = ed2k_tcp_clear_frame(0xE3, 0x01, b"")
    def diag_records(_directory, *, side, process_id):
        assert process_id == (41 if side == "rust" else 42)
        family = "ed2k_client_udp" if side == "rust" else "sched"
        return [
            {
                "schema": "diag_event_v2",
                "client": side,
                "ts": "2026-10-24T00:00:00.000Z",
                "family": "ed2k_tcp",
                "event": "packet",
                "keys": {
                    "peer": "192.0.2.1:4662",
                    "protocolMarker": 0xE3,
                    "opcode": 0x01,
                },
                "body": {
                    "direction": "recv",
                    "flow": "listener",
                    "transportMode": "plaintext",
                    "obfuscated": False,
                    "protocolMarker": 0xE3,
                    "protocolName": "ed2k",
                    "opcode": 0x01,
                    "opcodeName": "OP_HELLO",
                    "rawLen": len(clear_frame),
                    "rawHex": clear_frame.hex(),
                    "clearFrameLen": len(clear_frame),
                    "clearFrameHex": clear_frame.hex(),
                    "payloadLen": 0,
                    "payloadHex": "",
                    "payloadHexTruncated": False,
                },
            },
            {
                "schema": "diag_event_v2",
                "family": family,
                "event": "packet" if family == "ed2k_client_udp" else "source_count",
                "keys": {},
                "body": {
                    "direction": "recv",
                    "outcome": "accepted",
                    "rawHex": "c590",
                }
                if family == "ed2k_client_udp"
                else {"sourceCount": 1},
            }
        ]

    monkeypatch.setattr(
        module.converged_live_wire,
        "load_current_diag_records",
        diag_records,
    )

    with pytest.raises(RuntimeError, match="required-family"):
        module.require_diagnostics(tmp_path / "rust", tmp_path / "mfc", kad_required=False, rust_process_id=41, mfc_process_id=42)


def test_cross_client_diagnostics_load_all_segments_and_mfc_health(tmp_path: Path) -> None:
    module = load_suite_module()
    rust = tmp_path / "rust"
    mfc = tmp_path / "mfc"
    rust.mkdir()
    mfc.mkdir()
    clear_frame = ed2k_tcp_clear_frame(0xE3, 0x01, b"")
    for client, directory, process_id, run_id in (
        ("rust", rust, 41, "rust-run"),
        ("mfc", mfc, 42, "mfc-run"),
    ):
        for segment_id in (0, 1):
            path = directory / (
                f"emulebb-{client}-diag-{process_id}-{run_id}-{segment_id:06}.jsonl"
            )
            attempt_id = 11 if client == "rust" else 21
            body = {
                "direction": "send",
                "sendAttemptId": attempt_id,
                "role": "reask_request",
                "protocolMarker": 0xC5,
                "opcode": 0x90,
            }
            event = "packet" if segment_id == 0 else "send_outcome"
            if event == "packet":
                body.update({"outcome": "attempted", "rawHex": "c590", "rawLen": 2})
            else:
                body.update({"outcome": "send_succeeded", "deliveryKnown": True})
            records = [
                {
                        "schema": "diag_event_v2",
                        "client": client,
                        "processId": process_id,
                        "runId": run_id,
                        "segmentId": segment_id,
                        "seq": segment_id + 1,
                        "streamSeq": segment_id + 1,
                        "family": "ed2k_client_udp",
                        "event": event,
                        "keys": {
                            "peer": "192.0.2.1:4672",
                            "protocolMarker": 0xC5,
                            "opcode": 0x90,
                            "sendAttemptId": attempt_id,
                        },
                        "body": body,
                }
            ]
            if segment_id == 0:
                records.append(
                    {
                        "schema": "diag_event_v2",
                        "client": client,
                        "processId": process_id,
                        "runId": run_id,
                        "segmentId": segment_id,
                        "seq": 2,
                        "streamSeq": 1,
                        "family": "ed2k_tcp",
                        "event": "packet",
                        "ts": "2026-10-24T00:00:00.000Z",
                        "keys": {
                            "peer": "192.0.2.1:4662",
                            "protocolMarker": 0xE3,
                            "opcode": 0x01,
                        },
                        "body": {
                            "direction": "recv",
                            "flow": "listener",
                            "transportMode": "plaintext",
                            "obfuscated": False,
                            "protocolMarker": 0xE3,
                            "protocolName": "ed2k",
                            "opcode": 0x01,
                            "opcodeName": "OP_HELLO",
                            "rawLen": len(clear_frame),
                            "rawHex": clear_frame.hex(),
                            "clearFrameLen": len(clear_frame),
                            "clearFrameHex": clear_frame.hex(),
                            "payloadLen": 0,
                            "payloadHex": "",
                            "payloadHexTruncated": False,
                        },
                    }
                )
                peer = "192.0.2.1:4661"
                for seq, previous_state, state, outcome in (
                    (3, "not_connected", "connecting", "attempt_started"),
                    (4, "connecting", "awaiting_idchange", "transport_connected"),
                    (5, "awaiting_idchange", "connected", "login_accepted"),
                ):
                    records.append(
                        {
                            "schema": "diag_event_v2",
                            "client": client,
                            "processId": process_id,
                            "runId": run_id,
                            "segmentId": segment_id,
                            "seq": seq,
                            "streamSeq": seq - 1,
                            "family": "ed2k_tcp",
                            "event": "connection_state",
                            "severity": "info",
                            "ts": "2026-10-24T00:00:00.000Z",
                            "keys": {"peer": peer, "flow": "server", "traceId": 1},
                            "body": {
                                "flow": "server",
                                "phase": "connection",
                                "traceKey": f"server:tcp:{peer}",
                                "traceId": 1,
                                "previousState": previous_state,
                                "state": state,
                                "outcome": outcome,
                                "transportMode": "plaintext",
                                "obfuscated": False,
                                "error": None,
                            },
                        }
                    )
            if segment_id == 1:
                records[0]["seq"] = 6
            path.write_text(
                "".join(json.dumps(record) + "\n" for record in records),
                encoding="utf-8",
            )

    active_mfc = mfc / "emulebb-mfc-diag-42-mfc-run-000001.jsonl"
    (mfc / "emulebb-mfc-diag-health.json").write_text(
        json.dumps(
            current_diagnostic_writer_health(
                client="mfc",
                run_id="mfc-run",
                segment_id=1,
                active_file_name=active_mfc.name,
            )
        ),
        encoding="utf-8",
    )
    (mfc / "emulebb-verbose.log").write_text("Connected\n", encoding="utf-8")

    with pytest.raises(DiagnosticTraceError, match="mfc|emule"):
        module.require_diagnostics(rust, mfc, kad_required=False, rust_process_id=41, mfc_process_id=43)
    health = mfc / "emulebb-mfc-diag-health.json"
    saved = health.read_text(encoding="utf-8")
    stale = json.loads(saved)
    stale["activeSegmentId"] = 0
    stale["activeFileName"] = "emulebb-mfc-diag-42-mfc-run-000000.jsonl"
    health.write_text(json.dumps(stale), encoding="utf-8")
    with pytest.raises(DiagnosticTraceError, match="identity mismatch"):
        module.require_diagnostics(rust, mfc, kad_required=False, rust_process_id=41, mfc_process_id=42)
    health.write_text(saved, encoding="utf-8")
    assert module.require_diagnostics(rust, mfc, kad_required=False, rust_process_id=41, mfc_process_id=42) == {
        "rust": {
            "packetRecords": 1,
            "eventRecords": 6,
            "clientUdp": {
                "records": 2,
                "packets": 1,
                "sendAttempts": 1,
                "sendTerminals": 1,
                "outcomes": {"send_succeeded": 1},
            },
            "serverConnection": {
                "attempts": 1,
                "events": 3,
                "outcomes": {
                    "attempt_started": 1,
                    "login_accepted": 1,
                    "transport_connected": 1,
                },
            },
        },
        "emule": {
            "packetRecords": 1,
            "eventRecords": 6,
            "clientUdp": {
                "records": 2,
                "packets": 1,
                "sendAttempts": 1,
                "sendTerminals": 1,
                "outcomes": {"send_succeeded": 1},
            },
            "serverConnection": {
                "attempts": 1,
                "events": 3,
                "outcomes": {
                    "attempt_started": 1,
                    "login_accepted": 1,
                    "transport_connected": 1,
                },
            },
        },
        "mfcSecureIdent": {"failureLines": 0},
    }


def _download_lifecycle_events(
    transfer_hash: str,
    peer: str,
    *,
    first_seq: int,
) -> list[dict[str, object]]:
    def event(seq: int, name: str, body: dict[str, object]) -> dict[str, object]:
        return {
            "schema": "diag_event_v2",
            "family": "sched",
            "seq": seq,
            "event": name,
            "keys": {"fileHash": transfer_hash, "peer": peer},
            "body": body,
        }

    return [
        event(first_seq, "source_engaged", {"outcome": "engaged"}),
        event(
            first_seq + 1,
            "source_conn_budget",
            {"outcome": "admit", "activeConnections": 1, "connectionCap": 1},
        ),
        event(first_seq + 2, "source_dropped", {"outcome": "dropped"}),
        event(
            first_seq + 3,
            "download_task_settled",
            {"state": "completed", "willReask": False},
        ),
    ]


def test_download_connection_reuse_requires_second_admission_after_settlement() -> None:
    module = load_suite_module()
    first_hash = "00112233445566778899aabbccddeeff"
    second_hash = "ffeeddccbbaa99887766554433221100"
    peer = "192.0.2.20:4662"
    records = [
        *_download_lifecycle_events(first_hash, peer, first_seq=10),
        *_download_lifecycle_events(second_hash, peer, first_seq=20),
    ]

    evidence = module.download_connection_reuse_evidence(records, first_hash, second_hash)

    assert evidence is not None
    assert evidence["connectionCap"] == 1
    assert evidence["samePeer"] is True
    assert evidence["first"]["taskSettled"]["seq"] == 13
    assert evidence["second"]["connectionAdmitted"]["seq"] == 21


def test_download_connection_reuse_rejects_pre_settlement_second_admission() -> None:
    module = load_suite_module()
    first_hash = "00112233445566778899aabbccddeeff"
    second_hash = "ffeeddccbbaa99887766554433221100"
    peer = "192.0.2.20:4662"
    records = [
        *_download_lifecycle_events(second_hash, peer, first_seq=10),
        *_download_lifecycle_events(first_hash, peer, first_seq=20),
    ]

    assert module.download_connection_reuse_evidence(records, first_hash, second_hash) is None


def test_load_rust_diag_records_rejects_legacy_unsegmented_input(tmp_path: Path) -> None:
    module = load_suite_module()
    trace = tmp_path / "emulebb-rust-diag-123.jsonl"
    trace.write_text(
        "not-json\n"
        + json.dumps({"schema": "diag_event_v1", "seq": 2, "family": "sched"})
        + "\n"
        + json.dumps({"schema": "other", "seq": 1})
        + "\n"
        + json.dumps({"schema": "diag_event_v1", "seq": 1, "family": "sched"})
        + "\n",
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match="no diag_event_v2"):
        module.load_rust_diag_records(tmp_path)


def test_load_rust_diag_records_uses_only_the_latest_v2_run(tmp_path: Path) -> None:
    module = load_suite_module()
    stale = tmp_path / "emulebb-rust-diag-41-stale-000000.jsonl"
    stale.write_text(
        json.dumps(
            {
                "schema": "diag_event_v2",
                "client": "rust",
                "runId": "stale",
                "processId": 41,
                "segmentId": 0,
                "seq": 99,
                "streamSeq": 99,
            }
        )
        + "\n",
        encoding="utf-8",
    )
    active = tmp_path / "emulebb-rust-diag-42-active-000000.jsonl"
    active.write_text(
        json.dumps(
            {
                "schema": "diag_event_v2",
                "client": "rust",
                "runId": "active",
                "processId": 42,
                "segmentId": 0,
                "seq": 1,
                "streamSeq": 1,
            }
        )
        + "\n",
        encoding="utf-8",
    )
    os.utime(stale, ns=(1, 1))
    os.utime(active, ns=(2, 2))

    records = module.load_rust_diag_records(tmp_path)
    assert [(record["runId"], record["seq"]) for record in records] == [("active", 1)]


def test_cross_client_rejects_mfc_secure_ident_failure(tmp_path: Path) -> None:
    module = load_suite_module()
    log = tmp_path / "emulebb-verbose.log"
    log.write_text("Connected to local peer\n", encoding="utf-8")
    assert module.require_mfc_secure_ident_clean(log) == {"failureLines": 0}
    log.write_text("Error: Unknown exception in CClientCreditsList::VerifyIdent\n", encoding="utf-8")
    with pytest.raises(RuntimeError, match="rejected Rust secure identification"):
        module.require_mfc_secure_ident_clean(log)


def test_cross_client_fixture_names_are_unicode() -> None:
    module = load_suite_module()

    assert "Unicode-\u00e9-\u6f22" in module.rust_to_emulebb_fixture_name()
    assert "Unicode-\u00e9-\u6f22" in module.rust_shared_tree_fixture_name()
    assert "Unicode-\u00e9-\u6f22" in module.emulebb_to_rust_fixture_name()
    assert "Unicode-\u00e9-\u6f22" in module.emulebb_to_rust_reuse_fixture_name()
    assert not module.rust_to_emulebb_fixture_name().isascii()
    assert not module.rust_shared_tree_fixture_name().isascii()
    assert not module.emulebb_to_rust_fixture_name().isascii()
    assert not module.emulebb_to_rust_reuse_fixture_name().isascii()


def test_cross_client_validate_optional_soak_args_accepts_upload_limits() -> None:
    module = load_suite_module()
    args = SimpleNamespace(
        rust_upload_limit_kibps=64,
        emulebb_upload_limit_kibps=64,
        diagnostics=True,
    )

    module.validate_optional_soak_args(args)


def test_cross_client_validate_optional_soak_args_rejects_bad_upload_limit() -> None:
    module = load_suite_module()
    args = SimpleNamespace(
        rust_upload_limit_kibps=0,
        emulebb_upload_limit_kibps=None,
    )

    with pytest.raises(ValueError, match="rust-upload-limit-kibps"):
        module.validate_optional_soak_args(args)


def test_decoded_ed2k_link_name_handles_url_escaped_unicode() -> None:
    module = load_suite_module()

    name = module.decoded_ed2k_link_name({"name": "emulebb-to-emulebb-rust-Unicode-%C3%A9-%E6%BC%A2.bin"})

    assert name == "emulebb-to-emulebb-rust-Unicode-\u00e9-\u6f22.bin"


def test_completed_incoming_path_uses_decoded_unicode_name(tmp_path: Path) -> None:
    module = load_suite_module()

    path = module.completed_incoming_path(
        tmp_path, {"name": "emulebb-rust-shared-tree-Unicode-%C3%A9-%E6%BC%A2.bin"}
    )

    assert path == tmp_path / "emulebb-rust-shared-tree-Unicode-\u00e9-\u6f22.bin"
    with pytest.raises(ValueError, match="safe local filename"):
        module.completed_incoming_path(tmp_path, {"name": "..%2Fescape.bin"})


def test_cross_client_requirements_accept_unicode_and_manifest_metadata() -> None:
    module = load_suite_module()
    shared_tree_name = "emulebb-rust-shared-tree-Unicode-\u00e9-\u6f22.bin"

    requirements = module.require_cross_client_requirements(
        {
            "fixture": {"name": "emulebb-rust-to-emulebb-Unicode-\u00e9-\u6f22.bin"},
            "emulebb_fixture": {"name": "emulebb-to-emulebb-rust-Unicode-\u00e9-\u6f22.bin"},
            "rust_shared_tree": {"name": shared_tree_name, "recursive": True},
            "checks": {
                "rust_shared_tree_publish": {
                    "sharedFiles": {
                        "matched": {
                                "displayName": shared_tree_name,
                            "ed2kLink": "ed2k://|file|fixture.bin|1|00112233445566778899aabbccddeeff|/",
                        }
                    }
                },
                "rust_emulebb_manifest_metadata": {
                    "canonicalName": "emulebb-to-emulebb-rust-Unicode-\u00e9-\u6f22.bin",
                    "sourceUserHashCount": 1,
                    "expectedHashsetCount": 2,
                    "md4HashsetAcquired": True,
                    "md4HashsetCount": 2,
                    "aichHashsetAcquired": True,
                    "aichHashsetCount": 2,
                }
            },
        }
    )

    assert requirements["bidirectionalTransfers"] is True
    assert requirements["unicodeFixtureNames"] is True
    assert requirements["recursiveSharedTreeUpload"] is True
    assert requirements["rustPersistedSourceUserHash"] is True
    assert requirements["rustPersistedMd4Hashset"] is True
    assert requirements["rustPersistedAichHashset"] is True


def test_cross_client_requirements_accept_single_part_empty_hashsets() -> None:
    module = load_suite_module()
    shared_tree_name = "emulebb-rust-shared-tree-Unicode-\u00e9-\u6f22.bin"

    requirements = module.require_cross_client_requirements(
        {
            "fixture": {"name": "emulebb-rust-to-emulebb-Unicode-\u00e9-\u6f22.bin"},
            "emulebb_fixture": {"name": "emulebb-to-emulebb-rust-Unicode-\u00e9-\u6f22.bin"},
            "rust_shared_tree": {"name": shared_tree_name, "recursive": True},
            "checks": {
                "rust_shared_tree_publish": {"sharedFiles": {"matched": {"displayName": shared_tree_name}}},
                "rust_emulebb_manifest_metadata": {
                    "canonicalName": "emulebb-to-emulebb-rust-Unicode-\u00e9-\u6f22.bin",
                    "sourceUserHashCount": 1,
                    "expectedHashsetCount": 0,
                    "md4HashsetAcquired": True,
                    "md4HashsetCount": 0,
                    "aichHashsetAcquired": True,
                    "aichHashsetCount": 0,
                },
            },
        }
    )

    assert requirements["rustPersistedMd4Hashset"] is True
    assert requirements["rustPersistedAichHashset"] is True


def test_cross_client_requirements_reject_ascii_fixture_names() -> None:
    module = load_suite_module()

    try:
        module.require_cross_client_requirements(
            {
                "fixture": {"name": "emulebb-rust-to-emulebb.bin"},
                "emulebb_fixture": {"name": "emulebb-to-emulebb-rust.bin"},
                "rust_shared_tree": {"name": "emulebb-rust-shared-tree.bin", "recursive": True},
                "checks": {
                    "rust_shared_tree_publish": {
                        "sharedFiles": {
                            "matched": {
                                "name": "emulebb-rust-shared-tree.bin",
                                "ed2kLink": "ed2k://|file|fixture.bin|1|00112233445566778899aabbccddeeff|/",
                            }
                        }
                    },
                    "rust_emulebb_manifest_metadata": {
                        "canonicalName": "emulebb-to-emulebb-rust.bin",
                        "sourceUserHashCount": 1,
                        "expectedHashsetCount": 2,
                        "md4HashsetAcquired": True,
                        "md4HashsetCount": 2,
                        "aichHashsetAcquired": True,
                        "aichHashsetCount": 2,
                    }
                },
            }
        )
    except RuntimeError as exc:
        assert "Unicode" in str(exc)
    else:
        raise AssertionError("ASCII cross-client fixture names were accepted")


def test_write_rust_shared_tree_fixture_uses_nested_recursive_fixture(tmp_path: Path) -> None:
    module = load_suite_module()

    fixture = module.write_rust_shared_tree_fixture(tmp_path / "shared-tree", 4097)

    assert fixture["recursive"] is True
    assert fixture["unicode_name"] is True
    assert Path(fixture["path"]).is_file()
    assert Path(fixture["path"]).parent == tmp_path / "shared-tree" / "alpha" / "beta"
    assert fixture["name"] == module.rust_shared_tree_fixture_name()
    assert fixture["size"] == 4097
    assert len(str(fixture["sha256"])) == 64


def test_materialize_local_profile_seed_adds_run_server_met(tmp_path: Path) -> None:
    module = load_suite_module()
    seed = tmp_path / "seed"
    seed.mkdir()
    for name in module.MFC_PROFILE_SEED_FILES:
        (seed / name).write_bytes(name.encode("ascii"))

    output = module.materialize_local_profile_seed(
        seed,
        tmp_path / "generated-seed",
        server_address="192.0.2.44",
        server_port=4711,
        server_name="local-cross-client",
    )

    for name in module.MFC_PROFILE_SEED_FILES:
        assert (output / name).read_bytes() == name.encode("ascii")
    server_met = output / "server.met"
    assert server_met.is_file()
    assert b"local-cross-client" in server_met.read_bytes()


def test_publish_rust_shared_tree_configures_current_root_and_returns_link(monkeypatch, tmp_path: Path) -> None:
    module = load_suite_module()
    calls: list[tuple[str, str, object]] = []

    def fake_request_json(_base_url, method, path, _api_key, body=None, **kwargs):
        calls.append((method, path, body))
        if path == "/api/v1/library/roots":
            return {"id": "1", **body}
        if path == "/api/v1/library/scan":
            return {"ok": True}
        if path.startswith("/api/v1/library/files?"):
            assert kwargs == {"include_meta": True}
            return {
                "data": [
                    {
                        "displayName": "Nested.bin",
                        "hash": "00112233445566778899aabbccddeeff",
                    }
                ],
                "meta": {"nextCursor": None, "hasMore": False},
            }
        if path == "/api/v1/library/files/00112233445566778899aabbccddeeff":
            return {"displayName": "Nested.bin", "hash": "00112233445566778899aabbccddeeff",
                    "ed2kLink": "ed2k://|file|Nested.bin|1|00112233445566778899aabbccddeeff|/"}
        if path == "/api/v1/status":
            return {"stats": {"sharedHashingCount": 0}}
        raise AssertionError(path)

    monkeypatch.setattr(module, "request_json", fake_request_json)

    result = module.publish_rust_shared_tree(
        "http://192.0.2.10:4711",
        "key",
        root=tmp_path / "shared-tree",
        file_name="Nested.bin",
        timeout_seconds=1.0,
    )

    assert calls[0] == (
        "POST",
        "/api/v1/library/roots",
        {"path": str(tmp_path / "shared-tree"), "watchEnabled": False},
    )
    assert calls[1] == ("POST", "/api/v1/library/scan", None)
    assert calls[2] == ("GET", "/api/v1/library/files?view=shared&limit=200&q=Nested.bin&rootId=1", None)
    assert calls[3] == ("GET", "/api/v1/status", None)
    assert calls[4] == ("GET", "/api/v1/library/files/00112233445566778899aabbccddeeff", None)
    assert result["sharedFiles"]["matched"]["displayName"] == "Nested.bin"


def test_rust_emulebb_manifest_metadata_requires_md4_aich_and_source_identity(tmp_path: Path) -> None:
    module = load_suite_module()
    transfer_hash = "00112233445566778899aabbccddeeff"
    metadata_db = tmp_path / "emulebb-rust-metadata.db"
    rust_metadata.create_metadata_db(_rust_repo(), metadata_db)
    job_id = rust_metadata.seed_download_job(
        metadata_db,
        ed2k_hash=transfer_hash,
        name="emulebb-to-emulebb-rust.bin",
        completed=True,
        size_bytes=module.ED2K_PART_SIZE_BYTES + 1,
        piece_size=module.ED2K_PART_SIZE_BYTES,
        md4_hashset_acquired=True,
        md4_hashset=[
            "0123456789abcdef0123456789abcdef",
            "fedcba9876543210fedcba9876543210",
        ],
        aich_hashset_acquired=True,
        aich_root="59ba286e4c4b8f0019c9fd89806d7212b37c82d6",
        aich_root_origin="operator_link",
        aich_hashset=[
            "044c4a5f2af419cc2b6b06f69f5e3bd655ec6edb",
            "06fd075b8705ae9189470c69a70e2d5d5593ca09",
        ],
        sources=[{"ip": "192.0.2.44", "tcp_port": 4662, "user_hash": "31719b50f40e503c1d533d9af3ef6fb8"}],
    )

    metadata = module.require_rust_download_manifest_metadata(
        tmp_path,
        download_id=job_id,
        transfer_hash=transfer_hash,
        expected_name="emulebb-to-emulebb-rust.bin",
        expected_size=module.ED2K_PART_SIZE_BYTES + 1,
        require_aich_hashset=True,
        expected_source_endpoint="192.0.2.44:4662",
        expected_source_user_hash="31719b50f40e503c1d533d9af3ef6fb8",
        rust_diagnostics_dir=tmp_path,
        rust_process_id=123,
    )

    assert metadata["expectedPartCount"] == 2
    assert metadata["expectedHashsetCount"] == 2
    assert metadata["md4HashsetCount"] == 2
    assert metadata["aichHashsetAcquired"] is True
    assert metadata["aichHashsetCount"] == 2
    assert metadata["sourceUserHashCount"] == 1
    assert metadata["downloadId"] == job_id
    assert metadata["hashsetEvidence"] == "job_manifest"


def test_rust_download_completion_uses_captured_job_and_delivered_bytes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    module = load_suite_module()
    delivered = tmp_path / "delivered.bin"
    delivered.write_bytes(b"verified payload")
    expected_sha256 = module.dtt.file_sha256(delivered)
    calls: list[str] = []

    def fake_request_json(_base_url, method, path, _api_key, body=None, **kwargs):
        assert method == "GET" and body is None and kwargs == {}
        calls.append(path)
        return {
            "id": "17", "hash": "11" * 16, "state": "completed",
            "completedAt": 123, "payloadVerified": True,
            "sizeBytes": delivered.stat().st_size,
            "delivery": {"path": str(delivered), "state": "delivered", "ownership": "unowned"},
        }

    monkeypatch.setattr(module, "request_json", fake_request_json)
    result = module.wait_for_rust_download_completed(
        "http://127.0.0.1:4711", "key", "17", "11" * 16,
        expected_size=delivered.stat().st_size, expected_sha256=expected_sha256,
        timeout_seconds=1.0,
    )
    assert calls == ["/api/v1/downloads/17"]
    assert result["deliveryOwnership"] == "unowned"


def test_retired_cross_client_metadata_uses_content_identity_across_different_labels(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    module = load_suite_module()
    file_hash = "11" * 16
    root = "22" * 20
    manifest = {
        "job_id": "17", "known_file_id": 5, "file_hash": file_hash,
        "canonical_name": "chosen-job.bin", "file_size": module.ED2K_PART_SIZE_BYTES,
        "completed": True, "internal_storage_retired": True,
        "terminal_completed_at_s": 101, "piece_size": module.ED2K_PART_SIZE_BYTES,
        "md4_hashset_acquired": True, "aich_hashset_acquired": True,
        "aich_root": root, "md4_hashset": [], "aich_hashset": [],
        "completion_history": {
            "size_bytes": module.ED2K_PART_SIZE_BYTES, "aich_root": root,
            "first_completed_at_s": 100, "last_completed_at_s": 101,
        },
        "verified_local_content": {
            "known_file_id": 5, "display_name": "independent-copy.bin",
            "part_size_bytes": module.ED2K_PART_SIZE_BYTES, "part_count": 1,
            "aich_root": root, "md4_hashset": [], "aich_hashset": [],
        },
        "sources": [],
    }
    monkeypatch.setattr(module.rust_metadata, "read_download_job_manifest",
                        lambda _path, job_id: manifest if job_id == "17" else None)
    monkeypatch.setattr(module.converged_live_wire, "load_current_diag_capture",
                        lambda *_args, **_kwargs: SimpleNamespace(
                            selected_segments=[tmp_path / "emulebb-rust-diag-123-run-a-000001.jsonl"],
                            records=[{
                                "schema": "diag_event_v2", "processId": 123, "runId": "run-a",
                                "seq": 12, "family": "sched", "event": "source_identity",
                                "keys": {"downloadId": "17", "fileHash": file_hash,
                                         "peer": "192.0.2.44:4662",
                                         "peerHash": "31719b50f40e503c1d533d9af3ef6fb8"},
                                "body": {"outcome": "observed"},
                            }],
                        ))
    result = module.require_rust_download_manifest_metadata(
        tmp_path, download_id="17", transfer_hash=file_hash,
        expected_name="chosen-job.bin", expected_size=module.ED2K_PART_SIZE_BYTES,
        require_aich_hashset=True,
        expected_source_endpoint="192.0.2.44:4662",
        expected_source_user_hash="31719b50f40e503c1d533d9af3ef6fb8",
        rust_diagnostics_dir=tmp_path,
        rust_process_id=123,
    )
    assert result["hashsetEvidence"] == "verified_local_content"
    assert result["downloadId"] == "17"
    assert result["sourceEvidence"]["provenance"] == "current_run_source_identity"


@pytest.mark.parametrize(
    "wrong_field",
    ["downloadId", "fileHash", "peer", "peerHash", "runId", "missing-peerHash", "no-event"],
)
def test_retired_source_identity_requires_exact_current_run_observation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, wrong_field: str,
) -> None:
    module = load_suite_module()
    keys = {
        "downloadId": "17", "fileHash": "11" * 16,
        "peer": "192.0.2.44:4662", "peerHash": "33" * 16,
    }
    record = {
        "schema": "diag_event_v2", "processId": 123, "runId": "run-a",
        "seq": 12, "family": "sched", "event": "source_identity",
        "keys": keys, "body": {"outcome": "observed"},
    }
    if wrong_field == "runId":
        record["runId"] = "another-run"
    elif wrong_field == "missing-peerHash":
        del keys["peerHash"]
    elif wrong_field == "no-event":
        record["event"] = "source_engaged"
    else:
        keys[wrong_field] = "wrong"
    monkeypatch.setattr(module.converged_live_wire, "load_current_diag_capture",
                        lambda *_args, **_kwargs: SimpleNamespace(
                            selected_segments=[tmp_path / "emulebb-rust-diag-123-run-a-000001.jsonl"],
                            records=[record],
                        ))
    with pytest.raises(RuntimeError, match="source identity diagnostics"):
        module.require_rust_observed_source_identity(
            tmp_path, process_id=123, download_id="17", transfer_hash="11" * 16,
            source_endpoint="192.0.2.44:4662", source_user_hash="33" * 16,
        )


@pytest.mark.parametrize(
    ("process_id", "run_id"),
    [(0, "run-a"), (False, "run-a"), (-1, "run-a"), ("123", "run-a"), (123, "   ")],
)
def test_retired_source_identity_rejects_invalid_process_or_blank_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, process_id: object, run_id: str,
) -> None:
    module = load_suite_module()
    record = {
        "schema": "diag_event_v2", "processId": process_id, "runId": run_id,
        "seq": 12, "family": "sched", "event": "source_identity",
        "keys": {"downloadId": "17", "fileHash": "11" * 16,
                 "peer": "192.0.2.44:4662", "peerHash": "33" * 16},
        "body": {"outcome": "observed"},
    }
    monkeypatch.setattr(module.converged_live_wire, "load_current_diag_capture",
                        lambda *_args, **_kwargs: SimpleNamespace(
                            selected_segments=[tmp_path / f"emulebb-rust-diag-123-{run_id}-000001.jsonl"],
                            records=[record],
                        ))
    with pytest.raises(RuntimeError, match="source identity diagnostics"):
        module.require_rust_observed_source_identity(
            tmp_path, process_id=process_id, download_id="17", transfer_hash="11" * 16,
            source_endpoint="192.0.2.44:4662", source_user_hash="33" * 16,
        )


@pytest.mark.parametrize(
    ("intent", "batch_item", "accepted"),
    [
        ("started", None, True),
        ("stopped", {"id": "29", "status": "accepted", "httpStatus": 202}, True),
        ("stopped", {"id": "29", "status": "accepted", "httpStatus": 200}, True),
        ("stopped", {"id": "29", "status": "unchanged", "httpStatus": 200}, True),
        ("stopped", {"id": "29", "status": "unchanged", "httpStatus": 202}, False),
        ("stopped", {"id": "29", "status": "accepted", "httpStatus": 202, "error": {}}, False),
    ],
)
def test_cross_client_rust_download_captures_search_job_id(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, intent: str,
    batch_item: dict[str, object] | None, accepted: bool,
) -> None:
    module = load_suite_module()
    fixture = tmp_path / "fixture.bin"
    fixture.write_bytes(b"payload")
    file_hash = "11" * 16
    monkeypatch.setattr(module.dtt, "add_emule_shared_file", lambda *args: {})
    monkeypatch.setattr(module.dtt, "reload_emule_shared_files", lambda *args: {})
    monkeypatch.setattr(module.dtt, "wait_for_emule_shared_file_link", lambda *args, **kwargs: {
        "link": "ed2k://|file|fixture.bin|7|" + file_hash + "|/",
    })
    monkeypatch.setattr(module.dtt, "parse_ed2k_file_link", lambda link: {
        "hash": file_hash, "size": 7, "name": "fixture.bin",
    })
    def wait_for_file(expected, size, timeout):
        assert expected == file_hash and size == 7
        return {"hash": expected}
    monkeypatch.setattr(module.rust_local_ed2k, "wait_for_server_search_result",
                        lambda *args, **kwargs: {"search": {"id": "1", "items": [{"id": "13", "hash": file_hash}]}})
    monkeypatch.setattr(module, "decoded_ed2k_link_name", lambda info: "fixture.bin")
    calls: list[tuple[str, int]] = []

    def fake_request(_base, method, path, _key, body=None, *, expected_status=200):
        calls.append((path, expected_status))
        assert method == "POST"
        if path == "/api/v1/downloads/start":
            assert body == {"ids": ["29"]} and expected_status == 207
            return {"data": [batch_item]}
        assert body == {"intent": "started"} and expected_status == 201
        return {"id": "29", "hash": file_hash, "sizeBytes": 7, "intent": intent}

    monkeypatch.setattr(module, "request_json", fake_request)
    monkeypatch.setattr(module, "wait_for_rust_download_completed",
                        lambda _base, _key, job_id, hash_value, **kwargs: {"id": job_id, "hash": hash_value})
    monkeypatch.setattr(module, "require_rust_download_manifest_metadata",
                        lambda _profile, **kwargs: {"downloadId": kwargs["download_id"]})
    def run():
        return module.download_emulebb_fixture_to_rust(
            emulebb_base_url="http://127.0.0.1:4711", rust_base_url="http://127.0.0.1:4712",
            file_observer=SimpleNamespace(wait_for_file=wait_for_file), api_key="key", fixture_path=fixture,
            fixture_sha256="sha256", rust_profile=tmp_path,
            rust_diagnostics_dir=tmp_path, rust_process_id=123,
            expected_source_endpoint="192.0.2.44:4662",
            expected_source_user_hash="31719b50f40e503c1d533d9af3ef6fb8",
            link_export_timeout_seconds=1.0,
            server_publish_timeout_seconds=1.0, transfer_completion_timeout_seconds=1.0,
        )
    if accepted:
        result = run()
    else:
        with pytest.raises(RuntimeError, match="did not accept the captured job"):
            run()
    expected_calls = [("/api/v1/searches/1/results/13/download", 201)]
    if intent == "stopped":
        expected_calls.append(("/api/v1/downloads/start", 207))
    assert calls == expected_calls
    if not accepted:
        return
    assert result["downloadId"] == "29"
    assert result["manifestMetadata"] == {"downloadId": "29"}
    assert (result["start"] is None) == (intent == "started")


def test_rust_emulebb_manifest_metadata_rejects_missing_required_aich(tmp_path: Path) -> None:
    module = load_suite_module()
    transfer_hash = "00112233445566778899aabbccddeeff"
    metadata_db = tmp_path / "emulebb-rust-metadata.db"
    rust_metadata.create_metadata_db(_rust_repo(), metadata_db)
    job_id = rust_metadata.seed_download_job(
        metadata_db,
        ed2k_hash=transfer_hash,
        name="emulebb-to-emulebb-rust.bin",
        completed=True,
        size_bytes=module.ED2K_PART_SIZE_BYTES,
        piece_size=module.ED2K_PART_SIZE_BYTES,
        md4_hashset_acquired=True,
        md4_hashset=[],
        aich_hashset_acquired=False,
        aich_hashset=[],
        sources=[{"ip": "192.0.2.44", "tcp_port": 4662, "user_hash": "31719b50f40e503c1d533d9af3ef6fb8"}],
    )

    with pytest.raises(RuntimeError, match="AICH hashset"):
        module.require_rust_download_manifest_metadata(
            tmp_path,
            download_id=job_id,
            transfer_hash=transfer_hash,
            expected_name="emulebb-to-emulebb-rust.bin",
            expected_size=module.ED2K_PART_SIZE_BYTES,
            require_aich_hashset=True,
            expected_source_endpoint="192.0.2.44:4662",
            expected_source_user_hash="31719b50f40e503c1d533d9af3ef6fb8",
            rust_diagnostics_dir=tmp_path,
            rust_process_id=123,
        )


def test_rust_emulebb_manifest_metadata_accepts_empty_single_part_hashsets(tmp_path: Path) -> None:
    module = load_suite_module()
    transfer_hash = "00112233445566778899aabbccddeeff"
    metadata_db = tmp_path / "emulebb-rust-metadata.db"
    rust_metadata.create_metadata_db(_rust_repo(), metadata_db)
    job_id = rust_metadata.seed_download_job(
        metadata_db,
        ed2k_hash=transfer_hash,
        name="emulebb-to-emulebb-rust.bin",
        completed=True,
        size_bytes=module.ED2K_PART_SIZE_BYTES,
        piece_size=module.ED2K_PART_SIZE_BYTES,
        md4_hashset_acquired=True,
        md4_hashset=[],
        aich_hashset_acquired=True,
        aich_root="59ba286e4c4b8f0019c9fd89806d7212b37c82d6",
        aich_root_origin="operator_link",
        aich_hashset=[],
        sources=[{"ip": "192.0.2.44", "tcp_port": 4662, "user_hash": "31719b50f40e503c1d533d9af3ef6fb8"}],
    )

    metadata = module.require_rust_download_manifest_metadata(
        tmp_path,
        download_id=job_id,
        transfer_hash=transfer_hash,
        expected_name="emulebb-to-emulebb-rust.bin",
        expected_size=module.ED2K_PART_SIZE_BYTES,
        require_aich_hashset=True,
        expected_source_endpoint="192.0.2.44:4662",
        expected_source_user_hash="31719b50f40e503c1d533d9af3ef6fb8",
        rust_diagnostics_dir=tmp_path,
        rust_process_id=123,
    )

    assert metadata["expectedPartCount"] == 1
    assert metadata["expectedHashsetCount"] == 0
    assert metadata["md4HashsetAcquired"] is True
    assert metadata["md4HashsetCount"] == 0
    assert metadata["aichHashsetAcquired"] is True
    assert metadata["aichHashsetCount"] == 0


@pytest.mark.parametrize("stale,explicit", [(False, False), (False, True), (True, False)])
def test_cross_client_uses_shared_ed2k_harness_launcher_and_stops_it_on_failure(
    monkeypatch, tmp_path: Path, stale: bool, explicit: bool
) -> None:
    module = load_suite_module()
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    rust_repo = tmp_path / "emulebb-rust"
    rust_repo.mkdir()
    (rust_repo / "Cargo.toml").write_text("[workspace]\n", encoding="utf-8")
    server_process = object()
    calls: dict[str, object] = {"stopped": []}

    paths = SimpleNamespace(
        workspace_root=workspace,
        source_artifacts_dir=tmp_path / "artifacts",
        seed_config_dir=tmp_path / "seed",
        app_exe=tmp_path / "emulebb.exe",
    )
    paths.source_artifacts_dir.mkdir()
    monkeypatch.setattr(module.harness_cli_common, "prepare_run_paths", lambda **_kwargs: paths)
    monkeypatch.setattr(module.harness_cli_common, "write_json_file", lambda path, payload: calls.setdefault("report", payload))
    monkeypatch.setattr(module.harness_cli_common, "publish_run_artifacts", lambda _paths: None)
    monkeypatch.setattr(module.harness_cli_common, "publish_latest_report", lambda _paths: None)
    monkeypatch.setattr(module.harness_cli_common, "cleanup_source_artifacts", lambda _paths: None)
    executable = tmp_path / "selected.exe"
    executable.write_bytes(b"current")

    def select(repo, output):
        assert repo == rust_repo and output == tmp_path
        if stale:
            raise RuntimeError("stale stage")
        return executable, {"source": {"revision": "3" * 40}, "receipt": "selected receipt"}

    monkeypatch.setattr(module, "resolve_selected_workspace_repo", lambda caller, name: rust_repo)
    monkeypatch.setattr(module, "get_workspace_output_root", lambda: tmp_path)
    monkeypatch.setattr(module.rust_client, "resolve_diagnostics_executable", select)
    monkeypatch.setattr(
        module.dtt,
        "choose_distinct_ports",
        lambda lan_bind_addr: {
            "ed2k_tcp": 4661,
            "ed2k_udp": 4665,
            "ed2k_admin": 8080,
            "client1_rest": 4711,
            "client1_tcp": 4662,
            "client1_udp": 4672,
            "client2_tcp": 5662,
            "client2_udp": 5672,
        },
    )
    monkeypatch.setattr(module, "choose_extra_port", lambda _lan_bind_addr, used_ports, *, udp=False: max(used_ports) + 1)

    def provision():
        calls["aliases"] = True
        pool = SimpleNamespace(
            acquire=lambda count: ["192.0.2.12"] if count == 1 else [],
            release=lambda: calls["stopped"].append("released"),
        )
        return pool, "192.0.2.11", "172.17.128.1"

    monkeypatch.setattr(module.dtt, "provision_windows_high_id_address", provision)

    def fake_launch_ed2k_server(**kwargs):
        calls["ed2k_launch"] = kwargs
        return SimpleNamespace(
            process=server_process,
            admin_base_url="http://192.0.2.10:8080",
            ed2k_host="172.17.142.32",
            ed2k_port=4661,
            build={"skipped": True},
            health={"ok": True},
            config={"listen_address": f"{kwargs['ed2k_address']}:{kwargs['ed2k_port']}"},
        )

    monkeypatch.setattr(module.ed2k_harness, "launch_ed2k_server", fake_launch_ed2k_server)
    monkeypatch.setattr(module.ed2k_harness, "stop_process", lambda process: calls["stopped"].append(process))
    monkeypatch.setattr(module.rust_client, "stop_process_tree", lambda process: calls.setdefault("rust_stop", process))
    monkeypatch.setattr(module.dtt, "discover_interface_ipv4", lambda _name: "192.0.2.10")

    def fail_after_ed2k_server_started(*_args, **kwargs):
        calls["rust_profile"] = kwargs
        raise RuntimeError("stop after shared ED2K harness launch")

    monkeypatch.setattr(module.rust_client, "write_rust_profile", fail_after_ed2k_server_started)

    exit_code = module.main(
        [
            "--lan-bind-addr",
            "192.0.2.10",
            "--diagnostics",
            *(["--p2p-bind-interface-address", "198.51.100.20"] if explicit else []),
        ]
    )

    assert exit_code == 1
    if stale:
        assert calls["report"]["current_phase"] == "verify_rust_runtime"
        assert calls["report"]["error"]["message"] == "stale stage"
        assert "ed2k_launch" not in calls and "rust_profile" not in calls and "aliases" not in calls
        return
    runtime = calls["report"]["checks"]["rust_runtime"]
    assert runtime["sourceRevision"] == "3" * 40
    assert runtime["path"] == str(executable)
    assert calls["rust_profile"]["rust_repo"] == rust_repo
    assert calls["ed2k_launch"]["admin_address"] == "192.0.2.10"
    expected_bind = "198.51.100.20" if explicit else "192.0.2.11"
    assert calls["ed2k_launch"]["ed2k_address"] == expected_bind
    assert calls["ed2k_launch"]["advertised_address_override"] == (None if explicit else expected_bind)
    assert calls["ed2k_launch"]["hairpin_lan_clients"] is (not explicit)
    assert calls["stopped"] == ([server_process] if explicit else [server_process, "released"])
    assert calls["report"]["current_phase"] == "start_ed2k_server"
    assert calls["report"]["network"]["lan_bind_addr"] == "192.0.2.10"
    assert calls["report"]["network"]["p2p_bind_interface_address"] == expected_bind
    assert calls["report"]["network"]["server_endpoint"] == "172.17.142.32:4661"
    assert calls["rust_profile"]["settings"]["network.p2p.bindIp"] == (expected_bind if explicit else "192.0.2.12")
    assert calls["rust_profile"]["settings"]["network.nickname"] == module.CLIENT_RUST.nick
