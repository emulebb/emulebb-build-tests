from __future__ import annotations

import io
import json
from pathlib import Path
import socket
import subprocess

import pytest

from emule_test_harness import soak_launch, soak_storage, vpn_guard_live


def rust_diagnostic_writer_policy() -> soak_storage.RustDiagnosticWriterPolicy:
    return soak_storage.RustDiagnosticWriterPolicy(
        max_segment_bytes=1_048_576,
        max_segment_seconds=60,
        retained_segments=2,
        max_total_bytes=2_097_152,
        max_retained_seconds=3_600,
        minimum_free_bytes=500,
    )


def rust_diagnostic_writer_health(
    policy: soak_storage.RustDiagnosticWriterPolicy,
) -> dict[str, object]:
    return {
        "schema": "diag_event_v2",
        "enabled": True,
        "configured": True,
        "initialized": True,
        "maxSegmentBytes": policy.max_segment_bytes,
        "maxSegmentSeconds": policy.max_segment_seconds,
        "retainedSegments": policy.retained_segments,
        "maxTotalBytes": policy.max_total_bytes,
        "maxRetainedSeconds": policy.max_retained_seconds,
        "minimumFreeBytes": policy.minimum_free_bytes,
        "storageAuthorityFaulted": False,
        "writerIoFaulted": False,
        "storageBlockReason": None,
        "storagePolicySatisfied": True,
        "initializationFailure": None,
        "droppedEvents": 0,
        "encodeErrors": 0,
        "writeErrors": 0,
        "retentionDeleteErrors": 0,
        "retentionScanErrors": 0,
        "freeSpaceProbeErrors": 0,
        "retentionPolicyErrors": 0,
        "storagePolicyDrops": 0,
        "storageFaultDrops": 0,
        "retentionLimitDrops": 0,
        "aggregateLimitDrops": 0,
        "minimumFreeSpaceDrops": 0,
        "writerFaultDrops": 0,
        "maximumGrowthBytes": policy.max_segment_bytes,
        "processId": 42,
        "runId": "run-a",
        "activeSegmentId": 0,
        "activeFileName": "emulebb-rust-diag-42-run-a-000000.jsonl",
        "activeSegmentBytes": 0,
        "recordsWritten": 0,
        "bytesWritten": 0,
        "rotations": 0,
        "retentionDeletes": 0,
        "retainedSegmentCount": 1,
        "retainedBytes": 0,
        "availableBytes": policy.minimum_free_bytes + policy.max_segment_bytes,
    }


def test_rust_process_environment_is_explicit_and_does_not_mutate_parent(
    tmp_path: Path,
) -> None:
    policy = rust_diagnostic_writer_policy()
    base = {"KEEP": "yes", **{name: "stale" for name in soak_launch.RUST_DIAGNOSTIC_ENV_KEYS}}
    original = dict(base)

    environment = soak_launch.rust_process_environment(
        diagnostics_dir=tmp_path / "diagnostics",
        diagnostic_writer_policy=policy,
        base_environment=base,
    )
    disabled = soak_launch.rust_process_environment(
        diagnostics_dir=None,
        diagnostic_writer_policy=None,
        base_environment=base,
    )

    assert base == original
    assert environment["KEEP"] == "yes"
    assert environment["EMULEBB_RUST_LOG_DIR"] == str(
        (tmp_path / "diagnostics").resolve()
    )
    assert environment["EMULEBB_RUST_DIAG_SEGMENT_BYTES"] == "1048576"
    assert environment["EMULEBB_RUST_DIAG_SEGMENT_SECONDS"] == "60"
    assert environment["EMULEBB_RUST_DIAG_RETAINED_SEGMENTS"] == "2"
    assert environment["EMULEBB_RUST_DIAG_MAX_TOTAL_BYTES"] == "2097152"
    assert environment["EMULEBB_RUST_DIAG_MAX_RETAINED_SECONDS"] == "3600"
    assert environment["EMULEBB_RUST_DIAG_MIN_FREE_BYTES"] == "500"
    assert all(name not in disabled for name in soak_launch.RUST_DIAGNOSTIC_ENV_KEYS)


def test_require_rust_diagnostic_writer_ready_requires_full_segment_growth(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    policy = rust_diagnostic_writer_policy()
    health = rust_diagnostic_writer_health(policy)
    monkeypatch.setattr(
        soak_launch,
        "retry_http_json",
        lambda *_args, **_kwargs: {"data": {"diagnosticWriter": health}},
    )

    assert soak_launch.require_rust_diagnostic_writer_ready(
        "http://127.0.0.1:4731",
        policy,
    ) == health

    health["maximumGrowthBytes"] = policy.max_segment_bytes - 1
    with pytest.raises(RuntimeError, match="maximumGrowthBytes"):
        soak_launch.require_rust_diagnostic_writer_ready(
            "http://127.0.0.1:4731",
            policy,
        )


def write_diag_segment(path: Path, records: list[dict[str, object]]) -> None:
    path.write_text(
        "".join(f"{json.dumps(record, separators=(',', ':'))}\n" for record in records),
        encoding="utf-8",
    )


def diag_record(
    *,
    sequence: int,
    stream_sequence: int,
    family: str,
    flow: str,
) -> dict[str, object]:
    return {
        "schema": "diag_event_v2",
        "client": "rust",
        "ts": "2026-10-24T00:00:00.000Z",
        "runId": "run-a",
        "processId": 42,
        "segmentId": 1,
        "seq": sequence,
        "streamSeq": stream_sequence,
        "family": family,
        "event": "packet",
        "severity": "info",
        "keys": {"peer": "198.51.100.1:4661"},
        "body": {"flow": flow},
    }


def test_latest_server_diagnostic_uses_unified_current_run(tmp_path: Path) -> None:
    write_diag_segment(
        tmp_path / "emulebb-rust-diag-42-run-a-000001.jsonl",
        [
            diag_record(sequence=1, stream_sequence=1, family="ed2k_tcp", flow="client"),
            diag_record(sequence=2, stream_sequence=1, family="ed2k_server_udp", flow="server"),
            diag_record(sequence=3, stream_sequence=2, family="ed2k_tcp", flow="server"),
        ],
    )

    latest = soak_launch.latest_diag_event_record(
        tmp_path,
        client="rust",
        families={"ed2k_tcp", "ed2k_server_udp"},
        flow="server",
    )

    assert latest is not None
    assert latest["seq"] == 3
    assert latest["family"] == "ed2k_tcp"


def test_latest_peer_packet_ignores_newer_unified_state_event(tmp_path: Path) -> None:
    packet = diag_record(sequence=1, stream_sequence=1, family="ed2k_tcp", flow="client")
    state = diag_record(sequence=2, stream_sequence=2, family="ed2k_tcp", flow="client")
    state["event"] = "state"
    write_diag_segment(
        tmp_path / "emulebb-rust-diag-42-run-a-000001.jsonl",
        [packet, state],
    )

    latest = soak_launch.latest_diag_event_record(
        tmp_path,
        client="rust",
        families={"ed2k_tcp"},
        event="packet",
        flow="client",
    )

    assert latest is not None
    assert latest["seq"] == 1
    assert latest["event"] == "packet"


def test_soak_api_keys_meet_current_rust_secret_length() -> None:
    assert len(soak_launch.RUST_API_KEY.encode("utf-8")) >= 32
    assert len(soak_launch.MFC_API_KEY.encode("utf-8")) >= 32


def test_blocking_vpn_guard_config_requires_hideme_and_cidrs(tmp_path: Path) -> None:
    config_path = tmp_path / "vpn-guard-live.local.json"
    vpn_guard_live.write_config(
        config_path,
        {
            "schema": vpn_guard_live.SCHEMA,
            "p2pBindInterfaceName": "hide.me",
            "allowedPublicIpCidrs": ",".join(vpn_guard_live.REQUIRED_HIDEME_PUBLIC_CIDRS),
            "commands": {},
        },
    )

    result = soak_launch.require_blocking_vpn_guard_config(config_path)

    assert result == {
        "mode": "block",
        "allowed_public_ip_cidrs": ",".join(vpn_guard_live.REQUIRED_HIDEME_PUBLIC_CIDRS),
        "config_path": str(config_path.resolve()),
    }


def test_rust_stats_connected_requires_ed2k() -> None:
    assert soak_launch.rust_stats_connected({"ed2kConnected": True}, require_kad=False) is True
    assert soak_launch.rust_stats_connected({"ed2kConnected": False}, require_kad=False) is False
    assert soak_launch.rust_stats_connected({}, require_kad=False) is False


def test_api_items_tolerates_envelope_shapes() -> None:
    assert soak_launch.api_items([{"a": 1}]) == [{"a": 1}]
    assert soak_launch.api_items({"items": [1, 2]}) == [1, 2]
    assert soak_launch.api_items({"data": {"items": [3]}}) == [3]
    assert soak_launch.api_items({"data": [4, 5]}) == [4, 5]
    # data container is tried before the top-level payload.
    assert soak_launch.api_items({"data": {"servers": [9]}, "servers": [1]}, "servers") == [9]
    # named key at the top level when there is no data wrapper.
    assert soak_launch.api_items({"transfers": [7]}, "transfers") == [7]
    assert soak_launch.api_items({"nope": []}, "servers") == []


def test_api_items_require_dict_filters_non_objects() -> None:
    assert soak_launch.api_items({"items": [{"x": 1}, "junk", 3]}, require_dict=True) == [{"x": 1}]
    assert soak_launch.api_items([{"x": 1}, 2], require_dict=True) == [{"x": 1}]
    assert soak_launch.api_items({"items": [{"x": 1}, "junk"]}) == [{"x": 1}, "junk"]


def test_rust_stats_connected_kad_gate_only_when_required() -> None:
    ed2k_only = {"ed2kConnected": True, "kadConnected": False}
    # Bring-up gate is ED2K-only, so Kad-not-connected still counts as connected.
    assert soak_launch.rust_stats_connected(ed2k_only, require_kad=False) is True
    # Restart controller gate additionally requires Kad.
    assert soak_launch.rust_stats_connected(ed2k_only, require_kad=True) is False
    assert soak_launch.rust_stats_connected(
        {"ed2kConnected": True, "kadConnected": True}, require_kad=True
    ) is True


def test_live_server_endpoint_validation_accepts_explicit_fallback() -> None:
    assert soak_launch.require_live_server_endpoint("176.123.5.89:4725") == "176.123.5.89:4725"
    with pytest.raises(ValueError, match="host:port"):
        soak_launch.require_live_server_endpoint("176.123.5.89")
    with pytest.raises(ValueError, match="range"):
        soak_launch.require_live_server_endpoint("176.123.5.89:70000")


def test_soak_peer_numbers_may_match_only_across_transports() -> None:
    ports = dict(rust_ed2k_port=45678, rust_kad_port=45678, mfc_ed2k_port=4662,
                 mfc_kad_port=4672, mfc_server_udp_port=4673)
    configured = soak_launch.require_distinct_endpoint_ports(**ports)
    assert configured["rust"] == {"ed2kTcpPort": 45678, "kadUdpPort": 45678}
    for key, protocol in (("mfc_ed2k_port", "TCP"), ("mfc_kad_port", "UDP"), ("mfc_server_udp_port", "UDP")):
        with pytest.raises(ValueError, match=f"{protocol} 45678"):
            soak_launch.require_distinct_endpoint_ports(**{**ports, key: 45678})
    for invalid in (0, 65536):
        with pytest.raises(ValueError, match="1..65535"):
            soak_launch.require_distinct_endpoint_ports(**{**ports, "rust_kad_port": invalid})


def test_require_bindable_ports_rejects_occupied_rest_port() -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as occupied:
        if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            occupied.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        occupied.bind(("127.0.0.1", 0))
        occupied.listen()
        port = int(occupied.getsockname()[1])

        with pytest.raises(RuntimeError, match=rf"Rust REST control cannot bind TCP 127\.0\.0\.1:{port}"):
            soak_launch.require_bindable_ports(
                "127.0.0.1",
                (("Rust REST control", "tcp", port),),
            )


@pytest.mark.parametrize(
    ("label", "protocol"),
    (("Rust eD2K", "tcp"), ("MFC Kad", "udp")),
)
def test_require_bindable_ports_rejects_unavailable_client_bind(
    label: str,
    protocol: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class UnavailableBindSocket:
        def __enter__(self):
            return self

        def __exit__(self, *_args) -> None:
            return None

        def setsockopt(self, *_args) -> None:
            return None

        def bind(self, _address) -> None:
            raise OSError("address is not available")

        def close(self) -> None:
            return None

    monkeypatch.setattr(
        soak_launch.socket,
        "socket",
        lambda *_args, **_kwargs: UnavailableBindSocket(),
    )

    with pytest.raises(RuntimeError, match=rf"{label} cannot bind {protocol.upper()}"):
        soak_launch.require_bindable_ports(
            "192.0.2.10",
            ((label, protocol, 42662),),
        )


def test_persisted_soak_bindability_uses_owned_control_and_p2p_ports(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    probes: list[tuple[str, tuple[tuple[str, str, int], ...]]] = []

    def record_probes(
        bind_address: str,
        requested: tuple[tuple[str, str, int], ...],
    ) -> dict[str, object]:
        probes.append((bind_address, requested))
        return {"bindAddress": bind_address, "ports": []}

    monkeypatch.setattr(soak_launch, "require_bindable_ports", record_probes)

    result = soak_launch.require_persisted_soak_port_bindability(
        rest_bind_address="127.0.0.1",
        p2p_bind_address="192.0.2.10",
    )

    assert probes == [
        (
            "127.0.0.1",
            (
                ("Rust REST control", "tcp", soak_launch.RUST_REST_PORT),
                ("MFC REST control", "tcp", soak_launch.MFC_REST_PORT),
            ),
        ),
        (
            "192.0.2.10",
            (
                ("Rust eD2K", "tcp", soak_launch.RUST_ED2K_PORT),
                ("Rust Kad", "udp", soak_launch.RUST_KAD_PORT),
                ("MFC eD2K", "tcp", soak_launch.MFC_ED2K_PORT),
                ("MFC Kad", "udp", soak_launch.MFC_KAD_PORT),
                ("MFC server UDP", "udp", soak_launch.MFC_SERVER_UDP_PORT),
            ),
        ),
    ]
    assert result == {
        "control": {"bindAddress": "127.0.0.1", "ports": []},
        "p2p": {"bindAddress": "192.0.2.10", "ports": []},
    }


def test_rust_bringup_does_not_force_second_server_connect() -> None:
    source = Path(soak_launch.__file__).read_text(encoding="utf-8")

    assert "rust server reconnect after share import" not in source


def test_bring_up_rust_cleans_process_on_connection_timeout(tmp_path: Path, monkeypatch) -> None:
    class FakeRustMod:
        @staticmethod
        def get_stats(_base_url: str) -> dict[str, object]:
            return {"ed2kConnected": False}

        @staticmethod
        def import_server_met(_base_url: str, _server_met_url: str) -> None:
            return None

        @staticmethod
        def share_directories(_base_url: str, _shared_roots: list[object]) -> None:
            return None

    class FakeProcess:
        pid = 4242

    fake_process = FakeProcess()
    launched: dict[str, object] = {}
    stopped: list[object] = []

    def fake_start(
        _exe_path: Path, _profile_dir: Path, handle, **_kwargs
    ) -> FakeProcess:
        launched["handle"] = handle
        return fake_process

    def fake_wait_until(description: str, *_args):
        if description == "rust ED2K connected":
            raise RuntimeError("Timed out waiting for rust ED2K connected")
        return {"ready": True}

    monkeypatch.setattr(soak_launch, "write_rust_profile", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(soak_launch, "start_rust_client_executable_with_output", fake_start)
    monkeypatch.setattr(soak_launch, "wait_until", fake_wait_until)
    monkeypatch.setattr(soak_launch, "patch_rust_upload_limit", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(soak_launch, "retry_http_json", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(soak_launch, "connect_operator_server", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(soak_launch, "stop_process_tree", lambda process: stopped.append(process))

    with pytest.raises(RuntimeError, match="rust ED2K connected"):
        soak_launch.bring_up_rust(
            rust_mod=FakeRustMod(),
            exe_path=tmp_path / "emulebb-rust-diagnostics.exe",
            bind_ip="10.0.0.2",
            rest_addr="192.0.2.10",
            rest_port=4731,
            profile_dir=tmp_path / "profile",
            packet_dump_dir=tmp_path / "profile" / "packet-dump",
            incoming_dir=tmp_path / "profile" / "incoming",
            bootstrap_nodes=[],
            shared_roots=[],
            server_met_url="",
            server_endpoint=soak_launch.OPERATOR_SERVER,
            obfuscation=True,
            timeouts={"rest": 1.0, "connect": 1.0},
        )

    assert stopped == [fake_process]
    assert launched["handle"].closed is True


def test_bring_up_rust_passes_direct_bind_and_nat_policy(tmp_path: Path, monkeypatch) -> None:
    class FakeRustMod:
        @staticmethod
        def get_stats(_base_url: str) -> dict[str, object]:
            return {"ed2kConnected": True, "ed2kHighId": True}

        @staticmethod
        def import_server_met(_base_url: str, _server_met_url: str) -> None:
            return None

        @staticmethod
        def share_directories(_base_url: str, _shared_roots: list[object]) -> None:
            return None

    captured: dict[str, object] = {}

    def fake_write(*_args, **kwargs) -> None:
        captured.update(kwargs)

    monkeypatch.setattr(soak_launch, "write_rust_profile", fake_write)
    monkeypatch.setattr(
        soak_launch,
        "start_rust_client_executable_with_output",
        lambda *_args, **_kwargs: type("FakeProcess", (), {"pid": 5151})(),
    )
    monkeypatch.setattr(soak_launch, "wait_until", lambda _description, _timeout, predicate: predicate() or {})
    monkeypatch.setattr(soak_launch, "patch_rust_upload_limit", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(soak_launch, "retry_http_json", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(soak_launch, "connect_operator_server", lambda *_args, **_kwargs: {})

    result = soak_launch.bring_up_rust(
        rust_mod=FakeRustMod(),
        exe_path=tmp_path / "emulebb-rust-diagnostics.exe",
        bind_ip="192.0.2.10",
        rest_addr="192.0.2.10",
        rest_port=4731,
        profile_dir=tmp_path / "profile",
        packet_dump_dir=tmp_path / "profile" / "packet-dump",
        incoming_dir=tmp_path / "profile" / "incoming",
        bootstrap_nodes=[],
        shared_roots=[],
        server_met_url="",
        server_endpoint=soak_launch.OPERATOR_SERVER,
        obfuscation=True,
        timeouts={"rest": 1.0, "connect": 1.0},
        p2p_bind_ip="192.0.2.10",
        p2p_bind_interface=None,
        nat_enabled=False,
    )

    assert captured["settings"]["network.p2p.bindIp"] == "192.0.2.10"
    assert captured["settings"]["network.p2p.bindInterface"] is None
    assert captured["settings"]["network.nat.enabled"] is False
    assert (
        captured["settings"]["network.servers.keepaliveMinutes"]
        == soak_launch.STOCK_SERVER_KEEPALIVE_MINUTES
        == 20
    )
    result["logHandle"].close()


def test_bring_up_rust_preserves_daemon_identity_with_bounded_binary_output(
    tmp_path: Path,
    monkeypatch,
) -> None:
    class FakeRustMod:
        @staticmethod
        def get_stats(_base_url: str) -> dict[str, object]:
            return {"ed2kConnected": True, "ed2kHighId": True}

        @staticmethod
        def import_server_met(_base_url: str, _server_met_url: str) -> None:
            return None

        @staticmethod
        def share_directories(_base_url: str, _shared_roots: list[object]) -> None:
            return None

    class FakeProcess:
        pid = 5252
        stdout = io.BytesIO(b"daemon-out\x00\xff")

    fake_process = FakeProcess()
    launched: dict[str, object] = {}
    actions: list[str] = []
    writer_policy = rust_diagnostic_writer_policy()
    writer_health = rust_diagnostic_writer_health(writer_policy)

    def fake_start(_exe_path, _profile_dir, output_handle, **kwargs):
        launched["outputHandle"] = output_handle
        environment = kwargs.pop("env")
        launched["diagnosticEnvironment"] = {
            name: environment[name] for name in soak_launch.RUST_DIAGNOSTIC_ENV_KEYS
        }
        launched.update(kwargs)
        return fake_process

    def fake_retry(_description, _attempts, _base_url, path, **_kwargs):
        actions.append(path)
        if path == "/api/v1/diagnostics":
            return {"data": {"diagnosticWriter": writer_health}}
        return {}

    monkeypatch.setattr(soak_launch, "write_rust_profile", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(soak_launch, "start_rust_client_executable_with_output", fake_start)
    monkeypatch.setattr(soak_launch, "wait_until", lambda _description, _timeout, predicate: predicate() or {})
    monkeypatch.setattr(
        soak_launch,
        "patch_rust_upload_limit",
        lambda *_args, **_kwargs: actions.append("upload-limit"),
    )
    monkeypatch.setattr(soak_launch, "retry_http_json", fake_retry)
    monkeypatch.setattr(
        soak_launch,
        "connect_operator_server",
        lambda *_args, **_kwargs: actions.append("server-connect") or {},
    )

    daemon_output = tmp_path / "campaign" / "daemon-output" / "rust-daemon.out"
    result = soak_launch.bring_up_rust(
        rust_mod=FakeRustMod(),
        exe_path=tmp_path / "emulebb-rust-diagnostics.exe",
        bind_ip="192.0.2.10",
        rest_addr="192.0.2.10",
        rest_port=4731,
        profile_dir=tmp_path / "profile",
        packet_dump_dir=tmp_path / "profile" / "packet-dump",
        incoming_dir=tmp_path / "profile" / "incoming",
        bootstrap_nodes=[],
        shared_roots=[],
        server_met_url="",
        server_endpoint=soak_launch.OPERATOR_SERVER,
        obfuscation=True,
        timeouts={"rest": 1.0, "connect": 1.0},
        daemon_output_path=daemon_output,
        daemon_output_policy=soak_storage.ArtifactStreamPolicy(
            max_segment_bytes=64,
            retained_segments=2,
        ),
        diagnostic_writer_policy=writer_policy,
    )
    result["outputCapture"].close()
    result["outputCapture"].raise_if_failed()

    assert result["process"] is fake_process
    assert result["logHandle"] is None
    assert launched == {
        "outputHandle": subprocess.PIPE,
        "diagnosticEnvironment": {
            "EMULEBB_RUST_LOG_DIR": str(
                (tmp_path / "profile" / "packet-dump").resolve()
            ),
            "EMULEBB_RUST_DIAG_SEGMENT_BYTES": "1048576",
            "EMULEBB_RUST_DIAG_SEGMENT_SECONDS": "60",
            "EMULEBB_RUST_DIAG_RETAINED_SEGMENTS": "2",
            "EMULEBB_RUST_DIAG_MAX_TOTAL_BYTES": "2097152",
            "EMULEBB_RUST_DIAG_MAX_RETAINED_SECONDS": "3600",
            "EMULEBB_RUST_DIAG_MIN_FREE_BYTES": "500",
        },
        "new_process_group": False,
        "text": False,
    }
    assert actions == [
        "/api/v1/diagnostics",
        "upload-limit",
        "/api/v1/kad/operations/start",
        "server-connect",
    ]
    assert result["diagnosticWriterHealth"] == writer_health
    assert daemon_output.read_bytes() == b"daemon-out\x00\xff"
    assert not (tmp_path / "profile" / "daemon.out").exists()


def test_bring_up_rust_stops_daemon_when_bounded_output_fails(
    tmp_path: Path,
    monkeypatch,
) -> None:
    class FakeRustMod:
        @staticmethod
        def get_stats(_base_url: str) -> dict[str, object]:
            return {"ed2kConnected": True, "ed2kHighId": True}

    class FakeProcess:
        pid = 5353
        stdout = io.BytesIO(b"failure")

    class FailingCapture:
        closed = False

        def __init__(self, *_args, **_kwargs) -> None:
            return None

        def start(self, _source, *, stop_process) -> None:
            self.stop_process = stop_process

        def raise_if_failed(self) -> None:
            raise RuntimeError("bounded daemon output failed")

        def close(self) -> None:
            self.closed = True

    fake_process = FakeProcess()
    stopped: list[object] = []
    capture = FailingCapture()
    monkeypatch.setattr(soak_launch, "write_rust_profile", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(
        soak_launch,
        "start_rust_client_executable_with_output",
        lambda *_args, **_kwargs: fake_process,
    )
    monkeypatch.setattr(soak_launch.bounded_process_output, "AsyncBinaryCapture", lambda *_args, **_kwargs: capture)
    monkeypatch.setattr(soak_launch, "wait_until", lambda _description, _timeout, predicate: predicate())
    monkeypatch.setattr(soak_launch, "stop_process_tree", lambda process: stopped.append(process))

    with pytest.raises(RuntimeError, match="bounded daemon output failed"):
        soak_launch.bring_up_rust(
            rust_mod=FakeRustMod(),
            exe_path=tmp_path / "emulebb-rust-diagnostics.exe",
            bind_ip="192.0.2.10",
            rest_addr="192.0.2.10",
            rest_port=4731,
            profile_dir=tmp_path / "profile",
            packet_dump_dir=tmp_path / "profile" / "packet-dump",
            incoming_dir=tmp_path / "profile" / "incoming",
            bootstrap_nodes=[],
            shared_roots=[],
            server_met_url="",
            server_endpoint=soak_launch.OPERATOR_SERVER,
            obfuscation=True,
            timeouts={"rest": 1.0, "connect": 1.0},
            daemon_output_path=tmp_path / "daemon.out",
            daemon_output_policy=soak_storage.ArtifactStreamPolicy(64, 2),
        )

    assert stopped == [fake_process]
    assert capture.closed is True


def test_bring_up_rust_can_reuse_existing_shared_profile(tmp_path: Path, monkeypatch) -> None:
    class FakeRustMod:
        share_calls = 0

        @staticmethod
        def get_stats(_base_url: str) -> dict[str, object]:
            return {"ed2kConnected": True, "ed2kHighId": True}

        @classmethod
        def import_server_met(cls, _base_url: str, _server_met_url: str) -> None:
            return None

        @classmethod
        def share_directories(cls, _base_url: str, _shared_roots: list[object]) -> None:
            cls.share_calls += 1

    class FakeProcess:
        pid = 4343

    fake_process = FakeProcess()

    monkeypatch.setattr(soak_launch, "write_rust_profile", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(
        soak_launch,
        "start_rust_client_executable_with_output",
        lambda _exe_path, _profile_dir, _handle, **_kwargs: fake_process,
    )
    monkeypatch.setattr(soak_launch, "wait_until", lambda _description, _timeout, predicate: predicate() or {})
    monkeypatch.setattr(soak_launch, "patch_rust_upload_limit", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(soak_launch, "retry_http_json", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(soak_launch, "connect_operator_server", lambda *_args, **_kwargs: None)

    result = soak_launch.bring_up_rust(
        rust_mod=FakeRustMod(),
        exe_path=tmp_path / "emulebb-rust-diagnostics.exe",
        bind_ip="10.0.0.2",
        rest_addr="192.0.2.10",
        rest_port=4731,
        profile_dir=tmp_path / "profile",
        packet_dump_dir=tmp_path / "profile" / "packet-dump",
        incoming_dir=tmp_path / "profile" / "incoming",
        bootstrap_nodes=[],
        shared_roots=[object()],
        server_met_url="",
        server_endpoint=soak_launch.OPERATOR_SERVER,
        obfuscation=True,
        timeouts={"rest": 1.0, "connect": 1.0},
        apply_shared_directories=False,
    )

    assert FakeRustMod.share_calls == 0
    assert result["sharedDirectoriesApplied"] is False
    result["logHandle"].close()


def test_bring_up_rust_tries_explicit_fallback_server_after_primary_timeout(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class FakeRustMod:
        connected = False

        @classmethod
        def get_stats(cls, _base_url: str) -> dict[str, object]:
            return {"ed2kConnected": cls.connected, "ed2kHighId": cls.connected}

        @staticmethod
        def import_server_met(_base_url: str, _server_met_url: str) -> None:
            return None

        @staticmethod
        def share_directories(_base_url: str, _shared_roots: list[object]) -> None:
            return None

    class FakeProcess:
        pid = 4444

    connected_endpoints: list[str] = []

    def fake_connect(_base_url: str, _api_key: str, *, description: str, endpoint: str, name: str = ""):
        connected_endpoints.append(endpoint)
        if "fallback" in description:
            FakeRustMod.connected = True
        return {"endpoint": endpoint, "name": name}

    def fake_wait_until(description: str, _timeout: float, predicate):
        result = predicate()
        if result:
            return result
        raise RuntimeError(f"Timed out waiting for {description}")

    monkeypatch.setattr(soak_launch, "write_rust_profile", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(
        soak_launch,
        "start_rust_client_executable_with_output",
        lambda _exe_path, _profile_dir, _handle, **_kwargs: FakeProcess(),
    )
    monkeypatch.setattr(soak_launch, "wait_until", fake_wait_until)
    monkeypatch.setattr(soak_launch, "patch_rust_upload_limit", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(soak_launch, "retry_http_json", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(soak_launch, "connect_operator_server", fake_connect)

    result = soak_launch.bring_up_rust(
        rust_mod=FakeRustMod(),
        exe_path=tmp_path / "emulebb-rust-diagnostics.exe",
        bind_ip="10.0.0.2",
        rest_addr="192.0.2.10",
        rest_port=4731,
        profile_dir=tmp_path / "profile",
        packet_dump_dir=tmp_path / "profile" / "packet-dump",
        incoming_dir=tmp_path / "profile" / "incoming",
        bootstrap_nodes=[],
        shared_roots=[],
        server_met_url="",
        server_endpoint=soak_launch.OPERATOR_SERVER,
        obfuscation=True,
        timeouts={"rest": 1.0, "connect": 1.0},
        fallback_server_endpoints=["176.123.5.89:4725"],
    )

    assert connected_endpoints == [soak_launch.OPERATOR_SERVER, "176.123.5.89:4725"]
    result["logHandle"].close()
