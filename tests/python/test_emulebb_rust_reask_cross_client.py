from __future__ import annotations

import importlib.util
import inspect
import json
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from tests.python.diagnostic_fixtures import current_diagnostic_writer_health


REPO_ROOT = Path(__file__).resolve().parent.parent.parent
SCRIPT = REPO_ROOT / "scripts" / "emulebb-rust-reask-cross-client.py"
FILE_HASH = "44556677889900112233aabbccddeeff"
SOURCE_TCP_ENDPOINT = "127.0.0.10:4662"
SOURCE_UDP_ENDPOINT = "127.0.0.10:4672"
SOURCE_USER_HASH = "11223344556677889900aabbccddeeff"


def _load_module():
    spec = importlib.util.spec_from_file_location(
        "emulebb_rust_reask_cross_client_test", SCRIPT
    )
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def _write_mfc_run(log_dir: Path) -> None:
    for segment_id, waiting_sessions in ((0, 1), (1, 3)):
        segment = log_dir / f"emulebb-mfc-diag-42-active-{segment_id:06}.jsonl"
        segment.write_text(
            json.dumps(
                {
                    "schema": "diag_event_v2",
                    "client": "mfc",
                    "processId": 42,
                    "runId": "active",
                    "segmentId": segment_id,
                    "seq": segment_id + 1,
                    "streamSeq": segment_id + 1,
                    "event": "capacity_snapshot",
                    "body": {
                        "effectiveSlotCap": 2,
                        "activeSlots": 2,
                        "waitingSessions": waiting_sessions,
                    },
                }
            )
            + "\n",
            encoding="utf-8",
        )
    active = log_dir / "emulebb-mfc-diag-42-active-000001.jsonl"
    (log_dir / "emulebb-mfc-diag-health.json").write_text(
        json.dumps(
            current_diagnostic_writer_health(
                client="mfc",
                run_id="active",
                segment_id=1,
                active_file_name=active.name,
            )
        ),
        encoding="utf-8",
    )


def _registration_record(*, udp_version: int = 4) -> dict[str, object]:
    return {
        "schema": "diag_event_v2",
        "family": "sched",
        "event": "udp_reask_source_registered",
        "keys": {
            "fileHash": FILE_HASH,
            "peer": SOURCE_TCP_ENDPOINT,
            "peerHash": SOURCE_USER_HASH,
        },
        "body": {
            "outcome": "accepted",
            "sourceUdpEndpoint": SOURCE_UDP_ENDPOINT,
            "sourceUdpVersion": udp_version,
            "lowId": False,
            "buddyEndpoint": None,
            "buddyId": None,
        },
    }


def _applied_record(*, udp_version: int = 4) -> dict[str, object]:
    return {
        "schema": "diag_event_v2",
        "family": "sched",
        "event": "udp_reask_reply_applied",
        "keys": {
            "fileHash": FILE_HASH,
            "peer": SOURCE_TCP_ENDPOINT,
            "peerHash": SOURCE_USER_HASH,
        },
        "body": {
            "outcome": "applied",
            "replyOpcode": 0x91,
            "sourceUdpVersion": udp_version,
            "requestPendingAfter": False,
        },
    }


def test_runner_requires_one_explicit_supported_scenario() -> None:
    module = _load_module()

    with pytest.raises(SystemExit):
        module.parse_args(["--lan-bind-addr", "127.0.0.1"])

    args = module.parse_args(
        [
            "--scenario",
            "queue-full",
            "--lan-bind-addr",
            "127.0.0.1",
        ]
    )
    assert args.scenario == "queue-full"

    v1 = module.parse_args(
        [
            "--scenario",
            "v1",
            "--lan-bind-addr",
            "127.0.0.1",
        ]
    )
    assert module.SCENARIO_COVERAGE_IDS[v1.scenario] == "client-udp.v1"
    assert module.SCENARIO_CLIENT_UDP_VERSIONS[v1.scenario] == 1
    assert module.SCENARIO_CAMPAIGN_SCHEMAS[v1.scenario] == (
        "emulebb-build-tests.client-udp-v1-campaign.v1"
    )
    assert module.SCENARIO_EVIDENCE_BUILDERS[v1.scenario] is (
        module.udp_evidence.build_client_udp_v1_diagnostic_evidence
    )
    assert module.SCENARIO_EVIDENCE_REQUIREMENTS[v1.scenario] is (
        module.udp_evidence.require_client_udp_v1_diagnostic_evidence
    )

    v2 = module.parse_args(
        [
            "--scenario",
            "v2",
            "--lan-bind-addr",
            "127.0.0.1",
        ]
    )
    assert module.SCENARIO_COVERAGE_IDS[v2.scenario] == "client-udp.v2"
    assert module.SCENARIO_CLIENT_UDP_VERSIONS[v2.scenario] == 2
    assert module.SCENARIO_CAMPAIGN_SCHEMAS[v2.scenario] == (
        "emulebb-build-tests.client-udp-v2-campaign.v1"
    )
    assert module.SCENARIO_EVIDENCE_BUILDERS[v2.scenario] is (
        module.udp_evidence.build_client_udp_v2_diagnostic_evidence
    )
    assert module.SCENARIO_EVIDENCE_REQUIREMENTS[v2.scenario] is (
        module.udp_evidence.require_client_udp_v2_diagnostic_evidence
    )

    v3 = module.parse_args(
        [
            "--scenario",
            "v3",
            "--lan-bind-addr",
            "127.0.0.1",
        ]
    )
    assert module.SCENARIO_COVERAGE_IDS[v3.scenario] == "client-udp.v3"
    assert module.SCENARIO_CLIENT_UDP_VERSIONS[v3.scenario] == 3
    assert module.SCENARIO_CAMPAIGN_SCHEMAS[v3.scenario] == (
        "emulebb-build-tests.client-udp-v3-campaign.v1"
    )
    assert module.SCENARIO_EVIDENCE_BUILDERS[v3.scenario] is (
        module.udp_evidence.build_client_udp_v3_diagnostic_evidence
    )
    assert module.SCENARIO_EVIDENCE_REQUIREMENTS[v3.scenario] is (
        module.udp_evidence.require_client_udp_v3_diagnostic_evidence
    )

    file_not_found = module.parse_args(
        [
            "--scenario",
            "file-not-found",
            "--lan-bind-addr",
            "127.0.0.1",
        ]
    )
    assert file_not_found.scenario == "file-not-found"
    assert module.SCENARIO_COVERAGE_IDS[file_not_found.scenario] == (
        "client-udp.file-not-found"
    )
    assert module.SCENARIO_REPLY_OPCODES[file_not_found.scenario] == 0x92

    clear = module.parse_args(
        [
            "--scenario",
            "clear",
            "--lan-bind-addr",
            "127.0.0.1",
        ]
    )
    assert clear.scenario == "clear"
    assert module.SCENARIO_COVERAGE_IDS[clear.scenario] == "client-udp.clear"
    assert module.SCENARIO_CAMPAIGN_SCHEMAS[clear.scenario] == (
        "emulebb-build-tests.client-udp-clear-campaign.v1"
    )
    assert module.SCENARIO_REPLY_OPCODES[clear.scenario] == 0x91
    assert module.SCENARIO_EVIDENCE_BUILDERS[clear.scenario] is (
        module.udp_evidence.build_client_udp_clear_diagnostic_evidence
    )
    assert module.SCENARIO_EVIDENCE_REQUIREMENTS[clear.scenario] is (
        module.udp_evidence.require_client_udp_clear_diagnostic_evidence
    )

    encrypted = module.parse_args(
        [
            "--scenario",
            "encrypted",
            "--lan-bind-addr",
            "127.0.0.1",
        ]
    )
    assert module.SCENARIO_COVERAGE_IDS[encrypted.scenario] == ("client-udp.encrypted")
    assert module.SCENARIO_CAMPAIGN_SCHEMAS[encrypted.scenario] == (
        "emulebb-build-tests.client-udp-encrypted-campaign.v1"
    )
    assert module.SCENARIO_OBFUSCATION[encrypted.scenario] is True
    assert module.SCENARIO_EVIDENCE_BUILDERS[encrypted.scenario] is (
        module.udp_evidence.build_client_udp_encrypted_diagnostic_evidence
    )
    assert module.SCENARIO_EVIDENCE_REQUIREMENTS[encrypted.scenario] is (
        module.udp_evidence.require_client_udp_encrypted_diagnostic_evidence
    )


def test_authoritative_builds_clean_build_and_hash_every_campaign_binary(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    module = _load_module()
    workspace_root = tmp_path / "workspace"
    output_root = tmp_path / "output"
    repos = {
        "build": workspace_root / "repos" / "emulebb-build",
        "emulebb_rust": workspace_root / "repos" / "emulebb-rust",
        "ed2k_server": workspace_root / "repos" / "ed2k-server",
    }
    mfc_repo = workspace_root / "workspaces" / "workspace" / "app" / "emulebb-main"
    for repo in (*repos.values(), mfc_repo):
        repo.mkdir(parents=True)
    rust_exe = output_root / "rust-diagnostics.exe"
    mfc_exe = output_root / "mfc-diagnostics.exe"
    server_exe = output_root / "ed2k-server"
    for executable, payload in (
        (rust_exe, b"rust"),
        (mfc_exe, b"mfc"),
        (server_exe, b"server"),
    ):
        executable.parent.mkdir(parents=True, exist_ok=True)
        executable.write_bytes(payload)

    calls: list[dict[str, object]] = []

    def build(command, **kwargs):
        calls.append({"command": command, **kwargs})
        return {
            "schema": module.build_provenance.BUILD_RECEIPT_SCHEMA,
            "command": command,
            "returnCode": 0,
            "sourceRevision": str(len(calls)) * 40,
            "sourceCleanBefore": True,
            "sourceCleanAfter": True,
            "orchestratorRevision": "4" * 40,
            "orchestratorCleanBefore": True,
            "orchestratorCleanAfter": True,
        }

    monkeypatch.setattr(
        module,
        "resolve_manifest_repo",
        lambda _root, key: repos[key],
    )
    monkeypatch.setattr(
        module,
        "resolve_selected_workspace_repo",
        lambda _root, name: {"emulebb-build": repos["build"], "emulebb-rust": repos["emulebb_rust"]}[name],
    )
    monkeypatch.setattr(
        module.build_provenance,
        "require_clean_git_source",
        lambda *_args, **_kwargs: SimpleNamespace(revision="5" * 40, clean=True),
    )
    monkeypatch.setattr(
        module.build_provenance,
        "run_canonical_source_build",
        build,
    )
    monkeypatch.setattr(module, "get_workspace_output_root", lambda: output_root)
    runtime = {"source": {"revision": "1" * 40}, "receipt": "verified stage"}
    monkeypatch.setattr(module.rust_client, "resolve_diagnostics_executable", lambda repo, root: (rust_exe, runtime))
    monkeypatch.setattr(
        module.rust_ed2k, "resolve_server_exe", lambda _override: server_exe
    )
    server_receipt = {
        "schema": module.rust_ed2k.MANAGED_SERVER_BUILD_SCHEMA,
        "sourceUrl": module.rust_ed2k.SERVER_UPSTREAM_URL,
        "upstreamUrl": module.rust_ed2k.SERVER_UPSTREAM_URL,
        "sourceRevision": "6" * 40,
        "upstreamTip": "6" * 40,
        "builderRevision": "4" * 40,
        "sha256": module.dtt.file_sha256(server_exe),
    }
    monkeypatch.setattr(module.rust_ed2k, "verify_server_stage", lambda *_args: server_receipt)

    paths = SimpleNamespace(
        workspace_root=workspace_root,
        app_root=mfc_repo,
        app_exe=mfc_exe,
    )
    result = module.prepare_authoritative_builds(paths)

    assert len(calls) == 3
    assert [call["command"][-1] for call in calls] == ["--clean", "--clean", "--clean"]
    assert [call["source_repo"] for call in calls] == [
        repos["emulebb_rust"],
        mfc_repo,
        repos["ed2k_server"],
    ]
    assert "timeout_seconds" not in calls[2]
    assert result.rust_repo == repos["emulebb_rust"]
    assert result.server_exe == server_exe
    assert result.report["runner"] == {
        "sourceRevision": "5" * 40,
        "sourceClean": True,
    }
    assert result.report["rustDiagnostics"]["build"]["sourceRevision"] == "1" * 40
    assert result.report["rustDiagnostics"]["receipt"] == runtime["receipt"]
    assert result.report["mfcDiagnostics"]["build"]["sourceRevision"] == "2" * 40
    assert result.report["ed2kServer"]["build"]["sourceRevision"] == "3" * 40
    assert result.report["ed2kServer"]["sourceBuild"] == server_receipt

    calls.clear()
    runtime["source"]["revision"] = "2" * 40
    with pytest.raises(RuntimeError, match="must match the campaign build"):
        module.prepare_authoritative_builds(paths)
    calls.clear()
    runtime["source"]["revision"] = "1" * 40
    server_receipt["sourceRevision"] = "7" * 40
    with pytest.raises(RuntimeError, match="official upstream tip and campaign Builder"):
        module.prepare_authoritative_builds(paths)


def test_reask_launch_uses_the_shared_windows_high_id_allocator():
    module = _load_module()
    assert callable(module.dtt.provision_windows_high_id_address)
    assert "dtt.provision_windows_high_id_address()" in inspect.getsource(module.main)


@pytest.mark.parametrize("limit", [None, 4])
def test_reask_rust_profile_limits_only_the_responder(tmp_path, monkeypatch, limit):
    module = _load_module()
    profiles = []

    class ProfileCaptured(Exception):
        pass

    def capture(_path, **values):
        profiles.append(values)
        raise ProfileCaptured

    monkeypatch.setattr(module.cc, "choose_extra_port", lambda *a, **kw: 41023)
    monkeypatch.setattr(module.rust_client, "write_rust_profile", capture)
    options = {} if limit is None else {
        "upload_limit_kibps": limit, "base_upload_slots": 1, "upload_slot_elastic_percent": 0,
    }
    with pytest.raises(ProfileCaptured):
        module.start_rust(
            repo=tmp_path, paths=SimpleNamespace(source_artifacts_dir=tmp_path),
            lan_bind_addr="192.0.2.5", p2p_address="192.0.2.6", api_key="test",
            server_endpoint="192.0.2.7:4661", used_ports=set(), label="reask",
            client_udp_version=4, obfuscation_enabled=False, **options,
        )
    [profile] = profiles
    assert profile["local_only_discovery"] is True
    assert profile["settings"]["network.p2p.bindIp"] == "192.0.2.6"
    assert {k: v for k, v in profile["settings"].items() if k.startswith("transfers.")} == (
        {} if limit is None else {
            "transfers.uploadLimitBytesPerSecond": 4096,
            "transfers.upload.baseSlots": 1, "transfers.upload.elasticPercent": 0,
        }
    )


def test_reask_stops_the_first_occupier_if_the_second_cannot_start(tmp_path, monkeypatch):
    module = _load_module()
    stopped = []
    first = SimpleNamespace(process=object())
    attempts = iter([first, None])

    def start(**kwargs):
        if (client := next(attempts)) is None:
            raise RuntimeError("second occupier failed")
        return client

    monkeypatch.setattr(module, "start_mfc", lambda **kwargs: {"baseUrl": "local"})
    monkeypatch.setattr(module, "stop_mfc", lambda _: None)
    monkeypatch.setattr(module, "start_rust", start)
    monkeypatch.setattr(module.rust_client, "stop_process_tree", stopped.append)
    monkeypatch.setattr(module.dtt, "add_emule_shared_file", lambda *a: None)
    monkeypatch.setattr(module.dtt, "reload_emule_shared_files", lambda *a: None)
    monkeypatch.setattr(module.dtt, "wait_for_emule_shared_file_link", lambda *a, **kw: {"link": "local"})
    monkeypatch.setattr(module.dtt, "parse_ed2k_file_link", lambda _: {"hash": FILE_HASH})
    monkeypatch.setattr(module, "wait_for_server_client_publication", lambda *a: {})
    args = SimpleNamespace(lan_bind_addr="192.0.2.5", api_key="test",
                           link_export_timeout_seconds=1, server_publish_timeout_seconds=1)
    with pytest.raises(RuntimeError, match="second occupier"):
        module.run_rust_requester_phase(
            args=args, scenario="v4", paths=None, profile_seed_dir=tmp_path, rust_repo=tmp_path,
            mfc_responder_ip="192.0.2.6", server_address="192.0.2.7",
            peer_ips=["192.0.2.8", "192.0.2.9"], ports={}, used_ports=set(),
            server_endpoint="192.0.2.7:4661", admin_base_url="local", fixture_path=tmp_path / "sample",
        )
    assert stopped == [first.process]


def test_every_campaign_rust_process_uses_the_authoritative_diagnostics_binary() -> (
    None
):
    module = _load_module()
    source = inspect.getsource(module.start_rust)

    assert "rust_client.resolve_diagnostics_executable(repo," in source
    assert "resolve_rust_regular_exe" not in source
    assert "rust_client.local_packet_diagnostics_env(packet_dir)" in source
    assert "env=env" in source
    assert "os.environ" not in source
    assert "DIAGNOSTIC_CLIENT_UDP_VERSION_ENV" in source


def test_every_campaign_mfc_process_selects_the_exact_client_udp_version() -> None:
    module = _load_module()
    source = inspect.getsource(module.start_mfc)

    assert "--diagnostic-client-udp-version=" in source
    assert "selected_udp_version" in source


def test_authoritative_runner_defers_mfc_executable_validation_until_clean_build() -> (
    None
):
    module = _load_module()
    source = inspect.getsource(module.main)

    assert "require_exists=False" in source
    assert "require_app_exe=False" in source
    assert source.index("prepare_authoritative_builds(paths)") > source.index(
        "prepare_run_paths("
    )


@pytest.mark.parametrize(
    "override",
    ("--app-root", "--app-exe", "--ed2k-server-repo", "--ed2k-server-exe"),
)
def test_authoritative_runner_has_no_binary_or_source_overrides(override: str) -> None:
    module = _load_module()

    with pytest.raises(SystemExit):
        module.parse_args(
            [
                "--scenario",
                "encrypted",
                "--lan-bind-addr",
                "127.0.0.1",
                override,
                "ignored",
            ]
        )


@pytest.mark.parametrize(
    ("scenario", "schema", "udp_version"),
    [
        ("v1", "V1_RAW_EVIDENCE_SCHEMA", 1),
        ("v2", "V2_RAW_EVIDENCE_SCHEMA", 2),
        ("v3", "V3_RAW_EVIDENCE_SCHEMA", 3),
        ("clear", "CLEAR_RAW_EVIDENCE_SCHEMA", 4),
        ("encrypted", "ENCRYPTED_RAW_EVIDENCE_SCHEMA", 4),
    ],
)
def test_ack_raw_evidence_serializes_complete_reducer_inputs(
    scenario: str,
    schema: str,
    udp_version: int,
) -> None:
    module = _load_module()
    transition = module.udp_evidence.ClientUdpAckTransition(
        requester="rust",
        responder="mfc",
        source_tcp_endpoint=SOURCE_TCP_ENDPOINT,
        source_udp_endpoint=SOURCE_UDP_ENDPOINT,
        source_user_hash=bytes.fromhex(SOURCE_USER_HASH),
        requester_udp_endpoint="127.0.0.20:4772",
        control_receipt={"request": {}, "response": {}},
        requester_records=[{"seq": 1}],
        responder_records=[{"seq": 2}],
    )

    payload = module.build_ack_raw_evidence(
        scenario=scenario,
        client_udp_version=udp_version,
        file_hash=FILE_HASH,
        part_count=1,
        transitions=[transition],
    )

    assert payload == {
        "schema": getattr(module.udp_evidence, schema),
        "scenario": scenario,
        "clientUdpVersion": udp_version,
        "fileHash": FILE_HASH,
        "partCount": 1,
        "transitions": [
            {
                "requester": "rust",
                "responder": "mfc",
                "sourceTcpEndpoint": SOURCE_TCP_ENDPOINT,
                "sourceUdpEndpoint": SOURCE_UDP_ENDPOINT,
                "sourceUserHash": SOURCE_USER_HASH,
                "requesterUdpEndpoint": "127.0.0.20:4772",
                "controlReceipt": {"request": {}, "response": {}},
                "requesterRecords": [{"seq": 1}],
                "responderRecords": [{"seq": 2}],
            }
        ],
    }


def test_capacity_precondition_reads_health_validated_segments(tmp_path: Path) -> None:
    module = _load_module()
    _write_mfc_run(tmp_path)

    assert (
        module.wait_for_upload_capacity(tmp_path, active_slots=2, timeout=0.1)[
            "waitingSessions"
        ]
        == 3
    )


def test_capacity_records_reject_missing_writer_health(tmp_path: Path) -> None:
    module = _load_module()
    _write_mfc_run(tmp_path)
    (tmp_path / "emulebb-mfc-diag-health.json").unlink()

    with pytest.raises(ValueError, match="missing MFC diagnostic writer health"):
        module._mfc_capacity_snapshots(tmp_path)


def test_rust_capacity_requires_one_exact_opened_production_slot(monkeypatch) -> None:
    module = _load_module()
    monkeypatch.setattr(
        module,
        "current_diag_records",
        lambda *_args, **_kwargs: [
            {
                "schema": "diag_event_v2",
                "family": "sched",
                "event": "capacity_snapshot",
                "seq": 1,
                "body": {
                    "baseSlots": 1,
                    "elasticSlots": 0,
                    "effectiveSlotCap": 1,
                    "activeSlots": 1,
                    "waitingSessions": 0,
                },
            },
            {
                "schema": "diag_event_v2",
                "family": "sched",
                "event": "upload_slot_opened",
                "seq": 2,
                "keys": {
                    "fileHash": FILE_HASH,
                    "peer": SOURCE_TCP_ENDPOINT,
                },
                "body": {"outcome": "opened"},
            },
        ],
    )

    assert (
        module.wait_for_rust_occupied_upload_slot(
            Path("unused"),
            file_hash=FILE_HASH,
            peer_endpoint=SOURCE_TCP_ENDPOINT,
            timeout=0.1,
        )["slotOpenedSequence"]
        == 2
    )


def test_server_publication_uses_exact_named_client(monkeypatch) -> None:
    module = _load_module()

    class FakeControl:
        def wait_for_client_shared_files(self, nickname, minimum, timeout):
            assert (nickname, minimum, timeout) == ("rust-responder", 1, 1.0)
            return {
                "client_name": nickname,
                "ip": "192.0.2.241",
                "high_id": True,
                "shared_files": 1,
            }

    monkeypatch.setattr(
        module.ed2k_harness,
        "ed2k_server_control",
        lambda base_url, secret: FakeControl(),
    )

    assert module.wait_for_server_client_publication(
        "http://server.test",
        "secret",
        "rust-responder",
        1.0,
    ) == {
        "clientName": "rust-responder",
        "address": "192.0.2.241",
        "highId": True,
        "sharedFiles": 1,
    }


def test_server_publication_rejects_fragment_match(monkeypatch) -> None:
    module = _load_module()

    class FakeControl:
        def wait_for_client_shared_files(self, *_args):
            return {"client_name": "rust-responder-other", "shared_files": 1}

    monkeypatch.setattr(
        module.ed2k_harness,
        "ed2k_server_control",
        lambda base_url, secret: FakeControl(),
    )

    with pytest.raises(RuntimeError, match="expected 'rust-responder'"):
        module.wait_for_server_client_publication(
            "http://server.test",
            "secret",
            "rust-responder",
            1.0,
        )


def test_server_client_precondition_rejects_low_id() -> None:
    module = _load_module()

    with pytest.raises(RuntimeError, match="observed 'rust-requester' as LowID"):
        module.require_server_high_id_client(
            {
                "client_name": "rust-requester",
                "ip": "172.17.128.213",
                "high_id": False,
                "shared_files": 0,
            },
            nickname="rust-requester",
        )


def test_exact_direct_v4_registration_builds_control_identity() -> None:
    module = _load_module()

    identity = module.find_udp_reask_registration(
        [_registration_record()],
        file_hash=FILE_HASH.upper(),
        source_tcp_endpoint=SOURCE_TCP_ENDPOINT,
        source_udp_endpoint=SOURCE_UDP_ENDPOINT,
        source_udp_version=4,
    )

    assert identity == {
        "fileHash": FILE_HASH,
        "sourceTcpEndpoint": SOURCE_TCP_ENDPOINT,
        "sourceUdpEndpoint": SOURCE_UDP_ENDPOINT,
        "sourceUserHash": SOURCE_USER_HASH,
        "sourceUdpVersion": 4,
    }
    assert module.queued_source_reask_request(
        file_hash=FILE_HASH,
        source_tcp_endpoint=SOURCE_TCP_ENDPOINT,
        source_udp_endpoint=SOURCE_UDP_ENDPOINT,
        source_user_hash=SOURCE_USER_HASH,
        source_udp_version=4,
    ) == {
        "fileHash": FILE_HASH,
        "sourceIp": "127.0.0.10",
        "sourceTcpPort": 4662,
        "sourceUdpPort": 4672,
        "sourceUserHash": SOURCE_USER_HASH,
        "sourceUdpVersion": 4,
    }


def test_exact_direct_v3_registration_builds_control_identity() -> None:
    module = _load_module()

    identity = module.find_udp_reask_registration(
        [_registration_record(udp_version=3)],
        file_hash=FILE_HASH,
        source_tcp_endpoint=SOURCE_TCP_ENDPOINT,
        source_udp_endpoint=SOURCE_UDP_ENDPOINT,
        source_udp_version=3,
    )

    assert identity is not None
    assert identity["sourceUdpVersion"] == 3
    assert (
        module.queued_source_reask_request(
            file_hash=FILE_HASH,
            source_tcp_endpoint=SOURCE_TCP_ENDPOINT,
            source_udp_endpoint=SOURCE_UDP_ENDPOINT,
            source_user_hash=SOURCE_USER_HASH,
            source_udp_version=3,
        )["sourceUdpVersion"]
        == 3
    )


def test_registration_rejects_duplicate_exact_identity() -> None:
    module = _load_module()

    with pytest.raises(RuntimeError, match="multiple exact direct client-UDP"):
        module.find_udp_reask_registration(
            [_registration_record(), _registration_record()],
            file_hash=FILE_HASH,
            source_tcp_endpoint=SOURCE_TCP_ENDPOINT,
            source_udp_endpoint=SOURCE_UDP_ENDPOINT,
            source_udp_version=4,
        )


def test_mfc_queue_identity_requires_exact_onqueue_highid_source() -> None:
    module = _load_module()
    rows = {
        "data": {
            "items": [
                {
                    "address": "127.0.0.11",
                    "port": 4662,
                    "userHash": "ffeeddccbbaa00998877665544332211",
                    "downloadState": "onqueue",
                    "tcpConnected": False,
                    "lowId": False,
                    "queueRank": 1,
                },
                {
                    "address": "127.0.0.10",
                    "port": 4662,
                    "userHash": SOURCE_USER_HASH,
                    "downloadState": "onqueue",
                    "tcpConnected": False,
                    "lowId": False,
                    "queueRank": 1,
                },
            ]
        }
    }

    assert module.find_mfc_queued_source(
        rows, source_ip="127.0.0.10", source_tcp_port=4662
    ) == {
        "sourceIp": "127.0.0.10",
        "sourceTcpPort": 4662,
        "sourceUserHash": SOURCE_USER_HASH,
        "queueRank": 1,
    }

    rows["data"]["items"][1]["downloadState"] = "connected"
    assert (
        module.find_mfc_queued_source(
            rows, source_ip="127.0.0.10", source_tcp_port=4662
        )
        is None
    )

    rows["data"]["items"][1]["downloadState"] = "onqueue"
    rows["data"]["items"][1]["tcpConnected"] = True
    assert (
        module.find_mfc_queued_source(
            rows, source_ip="127.0.0.10", source_tcp_port=4662
        )
        is None
    )


@pytest.mark.parametrize("mfc", [False, True])
def test_upload_waiter_absence_checks_later_pages(monkeypatch, mfc):
    module = _load_module()
    calls = []
    exact = {("clientId" if mfc else "id"): "waiter", "requestedFileHash": FILE_HASH, "address": "127.0.0.20", "port": 4662}
    unrelated = dict(exact, port=4663)
    if mfc:
        exact["waitingQueue"] = True
        pages = iter([
            {"data": {"items": [unrelated], "offset": 0, "total": 2}},
            {"data": {"items": [exact], "offset": 1, "total": 2}},
            {"data": {"items": [], "offset": 0, "total": 0}},
        ])
    else:
        exact["uploadState"] = "queued"
        pages = iter([
            {"data": [unrelated], "meta": {"hasMore": True, "nextCursor": "x+/="}},
            {"data": [exact], "meta": {"hasMore": False, "nextCursor": None}},
            {"data": [], "meta": {"hasMore": False, "nextCursor": None}},
        ])

    def request(_base, method, path, _key, *, include_meta):
        assert method == "GET" and include_meta
        calls.append(path)
        return next(pages)

    monkeypatch.setattr(module.cc, "request_json", request)
    monkeypatch.setattr(module.time, "sleep", lambda _seconds: None)
    module.wait_for_upload_waiter_absent(
        "http://responder.test", "key", file_hash=FILE_HASH,
        requester_tcp_endpoint="127.0.0.20:4662", timeout=1,
    )
    path = "/api/v1/upload-queue?limit=200"
    assert calls == [path, path + ("&offset=1" if mfc else "&cursor=x%2B%2F%3D"), path]



def test_upload_waiter_identity_requires_exact_requester_and_file() -> None:
    module = _load_module()
    rows = {
        "data": [
                {
                    "clientId": "wrong-port",
                    "address": "127.0.0.20",
                    "port": 4663,
                    "requestedFileHash": FILE_HASH,
                    "waitingQueue": True,
                },
                {
                    "clientId": "exact-waiter",
                    "address": "127.0.0.20",
                    "port": 4662,
                    "requestedFileHash": FILE_HASH.upper(),
                    "waitingQueue": True,
                },
        ]
    }

    assert module.find_upload_waiter(
        rows,
        file_hash=FILE_HASH,
        requester_tcp_endpoint="127.0.0.20:4662",
    ) == {
        "clientId": "exact-waiter",
        "address": "127.0.0.20",
        "requestedFileHash": FILE_HASH,
        "waitingQueue": True,
    }


@pytest.mark.parametrize("state", ["queued", "connecting", "uploading", None])
def test_upload_waiter_recognizes_the_current_rust_page_contract(state) -> None:
    module = _load_module()
    row = {
        "id": "exact-waiter", "address": "198.51.100.20", "port": 4662,
        "requestedFileHash": FILE_HASH, "uploadState": state, "connected": False,
    }
    args = dict(file_hash=FILE_HASH, requester_tcp_endpoint="198.51.100.20:4662")
    page = {"data": [row], "meta": {"nextCursor": None, "hasMore": False}}
    result = module.find_upload_waiter(page, **args)
    if state == "queued":
        assert result is not None and result["clientId"] == row["id"]
    else:
        assert result is None
    row["waitingQueue"] = False
    assert not module.find_upload_waiter(page, **args)


@pytest.mark.parametrize("mfc", [True, False])
def test_upload_waiter_missing_contract_identity_is_not_absence(mfc) -> None:
    module = _load_module()
    row = {"address": "198.51.100.20", "port": 4662, "requestedFileHash": FILE_HASH}
    if mfc:
        row.update(waitingQueue=True, id="wrong-resource")
    else:
        row.update(uploadState="queued", clientId="wrong-resource")
    with pytest.raises(RuntimeError, match="waiter identity"):
        module.find_upload_waiter(
            [row], file_hash=FILE_HASH, requester_tcp_endpoint="198.51.100.20:4662"
        )



def test_upload_waiter_removal_requires_confirmed_absence(monkeypatch) -> None:
    module = _load_module()
    calls: list[str] = []

    def retry(_base_url, path, **_kwargs):
        calls.append(path)
        return {
            "status": 200,
            "raw_json": {"data": {"ok": True, "removed": "queue"}},
        }

    monkeypatch.setattr(module.dtt, "retry_rest_request", retry)
    monkeypatch.setattr(
        module.cc,
        "request_json",
        lambda *_args, **_kwargs: {"data": {"items": [], "total": 0, "offset": 0}},
    )
    waiter = {
        "clientId": "12345678-1234-4234-8234-123456789abc",
        "address": "127.0.0.20",
        "requestedFileHash": FILE_HASH,
        "waitingQueue": True,
    }

    assert module.remove_upload_waiter(
        "http://responder.test",
        "secret",
        waiter=waiter,
        file_hash=FILE_HASH,
        requester_tcp_endpoint="127.0.0.20:4662",
        timeout=0.1,
    ) == {
        "waiter": waiter,
        "response": {
            "status": 200,
            "json": {"ok": True, "removed": "queue"},
        },
        "verifiedAbsent": True,
    }
    assert calls == ["/api/v1/upload-queue/12345678-1234-4234-8234-123456789abc/operations/remove"]


def test_queue_pressure_receipt_uses_exact_requester_udp_endpoint(monkeypatch) -> None:
    module = _load_module()
    request = module.queue_pressure_request(
        file_hash=FILE_HASH.upper(),
        requester_udp_endpoint="127.0.0.20:4672",
    )
    payload = {
        "accepted": True,
        "fixtureId": 7,
        "fileHash": FILE_HASH,
        "sourceEndpoint": "127.0.0.20:4672",
        "actualWaitingUserCount": 0,
        "effectiveWaitingUserCount": 1951,
        "queueSize": 2000,
        "expiresAfterMillis": 30000,
        "state": "client-udp-queue-pressure-armed",
    }
    monkeypatch.setattr(
        module.dtt,
        "retry_rest_request",
        lambda *_args, **_kwargs: {
            "status": 200,
            "raw_json": {"data": payload},
        },
    )

    assert request == {
        "fileHash": FILE_HASH,
        "sourceIp": "127.0.0.20",
        "sourceUdpPort": 4672,
    }
    assert module.arm_queue_pressure(
        "http://responder.test",
        "secret",
        request,
    ) == {
        "request": request,
        "response": {"status": 200, "json": payload},
    }


def test_shared_catalog_identity_and_fixture_withdrawal(
    monkeypatch,
    tmp_path: Path,
) -> None:
    module = _load_module()
    fixture = tmp_path / "fixture" / "client-udp-file-not-found.bin"
    fixture.parent.mkdir()
    fixture.write_bytes(b"fixture")
    row = {"name": fixture.name, "hash": FILE_HASH.upper()}

    assert (
        module.find_shared_file_by_hash(
            {"data": {"items": [row]}},
            file_hash=FILE_HASH,
        )
        == row
    )

    observed_states: list[tuple[bool, str]] = []
    monkeypatch.setattr(
        module,
        "wait_for_shared_file_presence",
        lambda *_args, present, shared_files_path, **_kwargs: observed_states.append(
            (present, shared_files_path)
        ),
    )
    monkeypatch.setattr(
        module,
        "reload_shared_catalog",
        lambda *_args, **_kwargs: {"status": 200, "json": {"ok": True}},
    )

    receipt, withdrawn = module.withdraw_shared_fixture(
        "http://responder.test",
        "secret",
        fixture_path=fixture,
        file_hash=FILE_HASH,
        reload_path=module.MFC_SHARED_RELOAD_PATH,
        shared_files_path=module.MFC_SHARED_FILES_PATH,
        timeout=0.1,
    )

    assert observed_states == [
        (True, module.MFC_SHARED_FILES_PATH),
        (False, module.MFC_SHARED_FILES_PATH),
    ]
    assert not fixture.exists()
    assert withdrawn.read_bytes() == b"fixture"
    assert receipt == {
        "fileHash": FILE_HASH,
        "method": "file-move",
        "fixturePath": str(fixture.resolve()),
        "movedToPath": str(withdrawn),
        "presentBefore": True,
        "reloadResponse": {"status": 200, "json": {"ok": True}},
        "absentAfter": True,
    }

    module.restore_shared_fixture(fixture.resolve(), withdrawn)
    assert fixture.read_bytes() == b"fixture"
    assert not withdrawn.exists()


def test_mfc_shared_catalog_presence_uses_mfc_route(
    monkeypatch,
) -> None:
    module = _load_module()
    shared_files_path = module.MFC_SHARED_FILES_PATH
    calls: list[str] = []

    def request_json(_base_url, _method, path, _api_key):
        calls.append(path)
        return {"items": [{"hash": FILE_HASH.upper()}]}

    monkeypatch.setattr(module.cc, "request_json", request_json)

    assert module.wait_for_shared_file_presence(
        "http://responder.test",
        "secret",
        file_hash=FILE_HASH,
        present=True,
        shared_files_path=shared_files_path,
        timeout=0.1,
    ) == {"hash": FILE_HASH.upper()}
    assert calls == [shared_files_path]


def test_rust_shared_root_withdrawal_uses_production_configuration(
    monkeypatch,
    tmp_path: Path,
) -> None:
    module = _load_module()
    fixture = tmp_path / "fixture" / "client-udp-file-not-found.bin"
    fixture.parent.mkdir()
    fixture.write_bytes(b"fixture")
    observed_states: list[bool] = []

    monkeypatch.setattr(
        module,
        "wait_for_rust_library_presence",
        lambda *_args, present, **_kwargs: observed_states.append(present),
    )
    monkeypatch.setattr(
        module.cc.rust_local_ed2k,
        "clear_explicit_library_roots",
        lambda *_args, **_kwargs: {"removed": ["1"]},
    )
    monkeypatch.setattr(module.cc, "request_rust_scan", lambda *_args: {"ok": True})

    assert module.withdraw_rust_shared_root(
        "http://responder.test",
        "secret",
        fixture_path=fixture,
        file_hash=FILE_HASH,
        timeout=0.1,
    ) == {
        "fileHash": FILE_HASH,
        "method": "shared-roots-cleared",
        "fixturePath": str(fixture.resolve()),
        "libraryRoots": {"removed": ["1"]},
        "presentBefore": True,
        "reloadResponse": {"status": 202, "json": {"ok": True}},
        "absentAfter": True,
    }
    assert fixture.read_bytes() == b"fixture"
    assert observed_states == [True, False]


@pytest.mark.parametrize("detail,present", [
    ({"hash": FILE_HASH, "present": True, "sharingEnabled": True}, True),
    ({"hash": FILE_HASH, "present": False, "sharingEnabled": True}, False),
    ({"hash": FILE_HASH, "present": True, "sharingEnabled": False}, False),
    (None, False),
])
def test_rust_presence_checks_hash_detail_without_scanning_catalog(monkeypatch, detail, present):
    module = _load_module()
    calls = []
    monkeypatch.setattr(module.cc.rust_upload_soak, "find_library_file",
                        lambda *args: calls.append(args) or detail)
    result = module.wait_for_rust_library_presence(
        "http://responder.test", "secret", file_hash=FILE_HASH, present=present, timeout=0.1
    )
    assert result == (detail if present else None)
    assert calls == [("http://responder.test", "secret", FILE_HASH)]


def test_file_not_found_completion_requires_ordered_dead_list_and_drop() -> None:
    module = _load_module()
    applied = _applied_record()
    applied["seq"] = 7
    applied["body"]["replyOpcode"] = 0x92
    dead_listed = {
        "schema": "diag_event_v2",
        "seq": 8,
        "family": "sched",
        "event": "source_dead_listed",
        "keys": {
            "fileHash": FILE_HASH,
            "peer": SOURCE_TCP_ENDPOINT,
            "peerHash": SOURCE_USER_HASH,
        },
        "body": {
            "outcome": "dead_listed",
            "reason": "udp_fnf",
            "blockSecs": 2700,
        },
    }
    dropped = {
        "schema": "diag_event_v2",
        "seq": 9,
        "family": "sched",
        "event": "source_dropped",
        "keys": {
            "fileHash": FILE_HASH,
            "peer": SOURCE_TCP_ENDPOINT,
            "peerHash": SOURCE_USER_HASH,
        },
        "body": {"outcome": "dropped"},
    }

    completion = module.find_file_not_found_completion(
        [applied, dead_listed, dropped],
        file_hash=FILE_HASH,
        source_tcp_endpoint=SOURCE_TCP_ENDPOINT,
        source_user_hash=SOURCE_USER_HASH,
        source_udp_version=4,
    )

    assert completion == {
        "applied": applied,
        "deadListed": dead_listed,
        "dropped": dropped,
    }

    swapped = {
        **dropped,
        "event": "source_swapped",
        "body": {"outcome": "swapped"},
    }
    with pytest.raises(RuntimeError, match="swapped instead of dropped"):
        module.find_file_not_found_completion(
            [applied, dead_listed, dropped, swapped],
            file_hash=FILE_HASH,
            source_tcp_endpoint=SOURCE_TCP_ENDPOINT,
            source_user_hash=SOURCE_USER_HASH,
            source_udp_version=4,
        )


def test_transfer_source_absence_uses_exact_endpoint_and_hash(monkeypatch) -> None:
    module = _load_module()
    exact = {
        "address": "127.0.0.10",
        "port": 4662,
        "userHash": SOURCE_USER_HASH.upper(),
    }
    assert (
        module.find_transfer_source(
            {"data": {"items": [exact]}},
            source_tcp_endpoint=SOURCE_TCP_ENDPOINT,
            source_user_hash=SOURCE_USER_HASH,
        )
        == exact
    )

    monkeypatch.setattr(
        module.cc,
        "request_json",
        lambda *_args, **_kwargs: {"data": {"items": []}},
    )
    assert module.wait_for_transfer_source_absent(
        "http://requester.test",
        "secret",
        file_hash=FILE_HASH,
        source_tcp_endpoint=SOURCE_TCP_ENDPOINT,
        source_user_hash=SOURCE_USER_HASH,
        timeout=0.1,
    ) == {
        "fileHash": FILE_HASH,
        "sourceTcpEndpoint": SOURCE_TCP_ENDPOINT,
        "sourceUserHash": SOURCE_USER_HASH,
        "verifiedAbsent": True,
    }


def test_control_receipt_unwraps_only_the_api_data_envelope() -> None:
    module = _load_module()
    request = module.queued_source_reask_request(
        file_hash=FILE_HASH,
        source_tcp_endpoint=SOURCE_TCP_ENDPOINT,
        source_udp_endpoint=SOURCE_UDP_ENDPOINT,
        source_user_hash=SOURCE_USER_HASH,
        source_udp_version=4,
    )
    response_payload = {
        "accepted": True,
        "fileHash": FILE_HASH,
        "sourceEndpoint": SOURCE_UDP_ENDPOINT,
        "sourceTcpPort": 4662,
        "sourceUserHash": SOURCE_USER_HASH,
        "sourceUdpVersion": 4,
        "state": "queued-source-reask-pending",
    }

    assert module.queued_source_reask_receipt(
        request,
        {"status": 200, "raw_json": {"data": response_payload, "meta": {}}},
    ) == {
        "request": request,
        "response": {"status": 200, "json": response_payload},
    }


def test_exact_v4_application_is_required_once() -> None:
    module = _load_module()

    assert (
        module.find_udp_reask_applied(
            [_applied_record()],
            file_hash=FILE_HASH,
            source_tcp_endpoint=SOURCE_TCP_ENDPOINT,
            source_user_hash=SOURCE_USER_HASH,
            source_udp_version=4,
            reply_opcode=0x91,
        )
        == _applied_record()
    )

    assert (
        module.find_udp_reask_applied(
            [_applied_record()],
            file_hash=FILE_HASH,
            source_tcp_endpoint=SOURCE_TCP_ENDPOINT,
            source_user_hash=SOURCE_USER_HASH,
            source_udp_version=4,
            reply_opcode=0x93,
        )
        is None
    )

    with pytest.raises(RuntimeError, match="multiple exact client-UDP"):
        module.find_udp_reask_applied(
            [_applied_record(), _applied_record()],
            file_hash=FILE_HASH,
            source_tcp_endpoint=SOURCE_TCP_ENDPOINT,
            source_user_hash=SOURCE_USER_HASH,
            source_udp_version=4,
            reply_opcode=0x91,
        )


def test_runner_loads_the_accepted_stock_client_udp_record() -> None:
    module = _load_module()

    record = module.load_stock_client_udp_record()

    assert record["recordId"] == "stock.client-udp.corpus"
    assert record["payloadDigest"] == (
        "sha256:89468db8e028268f21598216f5949ae11c2b1c3e1370b151d3d7136e8fda812b"
    )


def test_rust_download_creation_retries_refused_admission_and_captures_native_id(monkeypatch):
    module = _load_module()
    calls, delays = [], []
    smoke = module.dtt.rest_smoke

    def request(_base, path, **kwargs):
        calls.append((path, kwargs["method"], kwargs["json_body"]))
        if len(calls) == 1:
            return {"status": 503, "raw_json": {"error": {"code": "PERSISTENCE_BUSY", "details": {}}}}
        item = {"id": "7", "hash": FILE_HASH}
        return {
            "status": 201, "json": item,
            "headers": {smoke.REST_CONTRACT_VERSION_HEADER: smoke.REST_CONTRACT_VERSION},
            "raw_json": {"data": item, "meta": {"apiVersion": "v1"}},
        }

    monkeypatch.setattr(smoke, "http_request", request)
    monkeypatch.setattr(module.dtt.time, "sleep", delays.append)
    assert module.create_rust_download("http://requester.test", "secret", "fixture-link", FILE_HASH) == "7"
    assert delays == [0.25]
    assert calls == [("/api/v1/downloads", "POST", {
        "source": {"type": "ed2k-link", "link": "fixture-link"}, "intent": "started",
    })] * 2


@pytest.mark.parametrize("case", ["duplicate", "lost", "ambiguous", "wrong-hash", "missing-meta"])
def test_rust_download_creation_never_replays_ambiguous_post(monkeypatch, case):
    module = _load_module()
    calls = []

    def request(_base, path, **kwargs):
        calls.append(path)
        if case == "lost":
            if len(calls) == 1:
                raise TimeoutError("response lost")
            pytest.fail("a lost response is not a refusal")
        if case == "ambiguous":
            error = {"code": "PERSISTENCE_BUSY", "details": {"committed": True}}
            return {"status": 503, "raw_json": {"error": error}}
        item = {"id": "7", "hash": "0" * 32 if case == "wrong-hash" else FILE_HASH}
        raw = {"data": item}
        if case != "missing-meta":
            raw["meta"] = {"apiVersion": "v1"}
        return {"status": 200 if case == "duplicate" else 201, "json": item, "raw_json": raw}

    monkeypatch.setattr(module.dtt.rest_smoke, "http_request", request)
    with pytest.raises((AssertionError, RuntimeError, TimeoutError)):
        module.create_rust_download("http://requester.test", "secret", "fixture-link", FILE_HASH)
    assert calls == ["/api/v1/downloads"]


def test_download_creation_does_not_retry_reset_in_http_transport(monkeypatch):
    module = _load_module()
    attempts, sleeps = [], []

    def reset(request, **_kwargs):
        attempts.append((request.get_method(), request.selector))
        error = ConnectionResetError("response lost")
        error.winerror = 10054  # The transport retries this error on safe reads.
        raise error

    monkeypatch.setattr(module.dtt.rest_smoke.urllib.request, "urlopen", reset)
    monkeypatch.setattr(module.dtt.time, "sleep", sleeps.append)
    with pytest.raises(ConnectionResetError):
        module.create_rust_download("http://requester.test", "secret", "fixture-link", FILE_HASH)
    assert attempts == [("POST", "/api/v1/downloads")]
    assert sleeps == []



def test_rust_source_absence_requires_all_pages(monkeypatch):
    module = _load_module()
    calls = []
    details = []
    monkeypatch.setattr(module, "download_detail", lambda *args, **kwargs: details.append((args, kwargs)))
    exact = {"address": "127.0.0.10", "port": 4662, "userHash": SOURCE_USER_HASH}
    pages = iter([
        {"data": [{"address": "127.0.0.11"}], "meta": {"hasMore": True, "nextCursor": "page2"}},
        {"data": [exact], "meta": {"hasMore": False, "nextCursor": None}},
        {"data": [], "meta": {"hasMore": False, "nextCursor": None}},
    ])
    def request(*args, include_meta):
        assert include_meta
        calls.append(args[2])
        return next(pages)
    monkeypatch.setattr(module.cc, "request_json", request)
    monkeypatch.setattr(module.time, "sleep", lambda _seconds: None)
    result = module.wait_for_rust_source_absent("http://requester.test", "secret", download_id="7",
        file_hash=FILE_HASH, source_tcp_endpoint=SOURCE_TCP_ENDPOINT, source_user_hash=SOURCE_USER_HASH, timeout=1)
    assert result["verifiedAbsent"] is True and result["downloadId"] == "7"
    assert calls == ["/api/v1/downloads/7/sources?limit=200",
                     "/api/v1/downloads/7/sources?limit=200&cursor=page2",
                     "/api/v1/downloads/7/sources?limit=200"]
    assert len(details) == 2


def test_rust_source_absence_refuses_nonadvancing_cursor(monkeypatch):
    module = _load_module()
    monkeypatch.setattr(module, "download_detail", lambda *_args, **_kwargs: {})
    monkeypatch.setattr(module.cc, "request_json", lambda *_args, **_kwargs: {
        "data": [{"address": "127.0.0.11"}], "meta": {"hasMore": True, "nextCursor": "same"}})
    with pytest.raises(RuntimeError, match="did not advance"):
        module.wait_for_rust_source_absent("http://requester.test", "secret", download_id="7",
            file_hash=FILE_HASH, source_tcp_endpoint=SOURCE_TCP_ENDPOINT, source_user_hash=SOURCE_USER_HASH, timeout=1)
