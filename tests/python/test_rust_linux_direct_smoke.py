from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from tests.python.diagnostic_fixtures import ed2k_tcp_clear_frame


REPO_ROOT = Path(__file__).resolve().parents[2]


def load_module():
    script_path = REPO_ROOT / "scripts" / "rust-linux-direct-smoke.py"
    spec = importlib.util.spec_from_file_location("rust_linux_direct_smoke_under_test", script_path)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def write_inputs(path: Path, rows: list[dict[str, object]]) -> None:
    path.write_text(json.dumps({"auto_browse": {"direct_bootstrap_transfers": rows}}), encoding="utf-8")


def transfer(name: str, file_hash: str) -> dict[str, object]:
    return {
        "name": name,
        "hash": file_hash,
        "size": 123,
        "sha256": "a" * 64,
    }


def diagnostic_event(
    sequence: int,
    *,
    family: str,
    event: str,
    body: dict[str, object],
    keys: dict[str, object] | None = None,
    process_id: int = 123,
) -> dict[str, object]:
    return {
        "schema": "diag_event_v2",
        "client": "rust",
        "processId": process_id,
        "runId": "test-run",
        "segmentId": 1,
        "seq": sequence,
        "streamSeq": sequence,
        "ts": "2026-10-24T12:00:00.000Z",
        "severity": "info",
        "family": family,
        "event": event,
        "keys": keys or {},
        "body": body,
    }


def ed2k_tcp_packet(sequence: int = 1) -> dict[str, object]:
    clear_frame = ed2k_tcp_clear_frame(227, 1, b"")
    return diagnostic_event(
        sequence,
        family="ed2k_tcp",
        event="packet",
        keys={"peer": "192.0.2.1:4662", "protocolMarker": 227, "opcode": 1},
        body={
            "direction": "recv",
            "flow": "client",
            "transportMode": "plaintext",
            "protocolMarker": 227,
            "protocolName": "ed2k",
            "opcode": 1,
            "opcodeName": "OP_HELLO",
            "rawLen": len(clear_frame),
            "rawHex": clear_frame.hex(),
            "clearFrameLen": len(clear_frame),
            "clearFrameHex": clear_frame.hex(),
            "payloadLen": 0,
            "payloadHex": "",
            "payloadHexTruncated": False,
            "obfuscated": False,
        },
    )


def kad_udp_packet(sequence: int = 2) -> dict[str, object]:
    return diagnostic_event(
        sequence,
        family="kad_udp",
        event="packet",
        keys={"peer": "192.0.2.2:4672", "protocolMarker": 228, "opcode": 17},
        body={
            "direction": "recv",
            "protocolMarker": 228,
            "opcode": 17,
            "opcodeName": "KADEMLIA_RES",
            "payloadLen": 2,
            "decodedHex": "e411",
            "wireHex": "e411",
        },
    )


def test_disposable_iso_selects_one_exact_row_without_relaxing_existing_validation(tmp_path) -> None:
    module = load_module()
    inputs = tmp_path / "inputs.json"
    write_inputs(inputs, [
        {"name": "incomplete.iso"}, transfer("distribution.iso", "2" * 32),
        transfer("linux-manual.pdf", "3" * 32),
    ])
    rows = module.load_safe_transfers(inputs, iso_entry=2)
    assert rows == [transfer("distribution.iso", "2" * 32) | {"suffix": ".iso"}]
    for entry in (None, -1, 0, 1, 3, 4):
        with pytest.raises(RuntimeError):
            module.load_safe_transfers(inputs, iso_entry=entry)


def test_disposable_iso_removes_only_its_run_payload(tmp_path) -> None:
    module = load_module()
    run_id = "20261201T010203Z"
    profile = tmp_path / "profiles" / "rust-windows-direct-smoke" / run_id
    payload = profile / "payload"
    for sub in ("incoming", "temp"):
        (payload / sub).mkdir(parents=True)
        (payload / sub / "example").write_bytes(b"fixture")
    sibling = profile / "proof"
    sibling.write_text("retained", encoding="utf-8")
    with pytest.raises(RuntimeError):
        module.remove_test_payload(tmp_path, run_id, profile)
    with pytest.raises(RuntimeError):
        module.remove_test_payload(tmp_path, "20261201T010204Z", payload)
    module.remove_test_payload(tmp_path, run_id, payload)
    assert not payload.exists() and sibling.read_text(encoding="utf-8") == "retained"


@pytest.mark.parametrize("extra", [
    [], ["--complete-transfers", "--require-diagnostics"], ["--complete-transfers", "--nat-matrix"],
    ["--complete-transfers", "--probe-count", "1"], ["--complete-transfers", "--require-stock-bytes"],
])
def test_disposable_iso_cannot_mix_with_other_modes(extra):
    with pytest.raises(RuntimeError, match="disposable ISO requires"):
        load_module().main(["--native-windows", "--disposable-iso-entry", "1", *extra])


def test_iso_wait_extends_only_for_new_bytes(monkeypatch, tmp_path) -> None:
    module = load_module()
    row = transfer("distribution.iso", "a" * 32) | {"suffix": ".iso"}
    clock = [0]
    parts = iter([(0, 0), (2, 0), (3, 0), (3, 1), (2, 1), (3, 1)])
    monkeypatch.setattr(module, "time", SimpleNamespace(
        monotonic=lambda: clock[0], sleep=lambda dt: clock.__setitem__(0, clock[0] + dt),
    ))
    monkeypatch.setattr(module, "add_allowlisted_transfer", lambda *_: "only")

    def snapshot(*args):
        present, verified = next(parts)
        return {"state": "active", "presentBytes": present, "verifiedBytes": verified}

    monkeypatch.setattr(module, "transfer_snapshot", snapshot)
    result = module.completed_transfer_evidence("unused", row, tmp_path, 11, progress=True)
    assert clock[0] == 26 and result["reason"] == "stalled"
    assert result["verifiedBytes"] == 1 and result["presentBytes"] == 3


def test_native_windows_runtime_does_not_substitute_diagnostic_build(monkeypatch, tmp_path):
    from emule_test_harness import workspace_layout

    module = load_module()
    source = tmp_path / "selected"
    binary = tmp_path / "emulebb-rust.exe"
    proof = {"executable": str(binary)}
    monkeypatch.setattr(workspace_layout, "resolve_selected_workspace_repo", lambda *_: source)
    monkeypatch.setattr(module.rust_client, "verified_runtime_stage", lambda root, output: (
        proof if (root, output) == (source, tmp_path) else None
    ))
    assert module.windows_runtime(tmp_path, disposable=True) == (source, binary, proof)
    diagnostic = tmp_path / "emulebb-rust-diagnostics.exe"
    monkeypatch.setattr(module.rust_client, "resolve_diagnostics_executable", lambda *_: (diagnostic, None))
    assert module.windows_runtime(tmp_path, disposable=False) == (source, diagnostic, None)


def test_safe_transfers_require_requested_types_and_put_pdf_first(tmp_path: Path) -> None:
    module = load_module()
    inputs = tmp_path / "inputs.json"
    write_inputs(
        inputs,
        [
            transfer("distribution.iso", "1" * 32),
            transfer("linux-manual.pdf", "2" * 32),
        ],
    )

    rows = module.load_safe_transfers(inputs, {"iso", "pdf"})

    assert [row["suffix"] for row in rows] == [".pdf", ".iso"]


def test_safe_transfers_fail_before_network_when_required_pdf_is_absent(tmp_path: Path) -> None:
    module = load_module()
    inputs = tmp_path / "inputs.json"
    write_inputs(inputs, [transfer("distribution.iso", "1" * 32)])

    with pytest.raises(RuntimeError, match=r"missing required transfer type\(s\): \.pdf"):
        module.load_safe_transfers(inputs, {"iso", "pdf"})


def test_safe_transfers_reject_paths_and_unapproved_extensions(tmp_path: Path) -> None:
    module = load_module()
    inputs = tmp_path / "inputs.json"
    write_inputs(inputs, [transfer("../payload.exe", "1" * 32)])

    with pytest.raises(RuntimeError, match="verified ISO/PDF"):
        module.load_safe_transfers(inputs)


def test_safe_transfers_reject_non_linux_pdf(tmp_path: Path) -> None:
    module = load_module()
    inputs = tmp_path / "inputs.json"
    write_inputs(inputs, [transfer("unrelated-manual.pdf", "1" * 32)])

    with pytest.raises(RuntimeError, match="verified ISO/PDF"):
        module.load_safe_transfers(inputs)


def test_safe_transfer_add_percent_encodes_stock_filename(monkeypatch) -> None:
    module = load_module()
    calls = []
    monkeypatch.setattr(module, "post_json", lambda *args: calls.append(args) or {"data": {"id": "7", "hash": "a" * 32}})

    assert module.add_allowlisted_transfer("http://192.0.2.1:4731", transfer("Linux Guide é.pdf", "a" * 32)) == "7"

    assert calls[0][1] == "/api/v1/downloads"
    assert calls[0][2] == {"source": {"type": "ed2k-link", "link": "ed2k://|file|Linux%20Guide%20%C3%A9.pdf|123|" + "A" * 32 + "|/"}, "intent": "started"}


def test_server_connect_request_outlives_initial_upnp_reconcile(monkeypatch) -> None:
    module = load_module()
    calls = []
    monkeypatch.setattr(module, "post_json", lambda *args, **kwargs: calls.append((args, kwargs)) or {})

    module.request_server_connect("http://192.0.2.1:4731")

    assert calls == [
        (
            ("http://192.0.2.1:4731", "/api/v1/servers/operations/connect", {}),
            {"timeout_seconds": module.SERVER_CONNECT_REQUEST_TIMEOUT_SECONDS},
        )
    ]
    assert module.SERVER_CONNECT_REQUEST_TIMEOUT_SECONDS > 20.0


def test_native_upnp_can_force_upnp_backend() -> None:
    module = load_module()
    args = module.build_parser().parse_args(
        ["--native-windows", "--enable-upnp", "--nat-backend", "upnp"]
    )

    assert args.native_windows
    assert args.enable_upnp
    assert args.nat_backend == "upnp"


def test_nat_matrix_uses_non_public_explicit_server(monkeypatch) -> None:
    module = load_module()
    retry_calls = []
    post_calls = []
    monkeypatch.setattr(
        module,
        "retry_http_json",
        lambda *args, **kwargs: retry_calls.append((args, kwargs)) or {},
    )
    monkeypatch.setattr(
        module,
        "post_json",
        lambda *args, **kwargs: post_calls.append((args, kwargs)) or {},
    )

    module.add_nat_matrix_trigger_server("http://192.0.2.2:4731")
    module.request_nat_matrix_trigger_connect("http://192.0.2.2:4731")
    module.remove_nat_matrix_trigger_server("http://192.0.2.2:4731")

    assert retry_calls[0][0][3] == "/api/v1/servers"
    assert retry_calls[0][1]["body"] == {
        "address": "192.0.2.1",
        "port": 9,
        "name": "NAT matrix trigger",
        "static": False,
        "connect": False,
    }
    assert post_calls == [
        (
            (
                "http://192.0.2.2:4731",
                "/api/v1/servers/192.0.2.1:9/operations/connect",
                {},
            ),
            {"timeout_seconds": module.SERVER_CONNECT_REQUEST_TIMEOUT_SECONDS},
        )
    ]
    assert retry_calls[1][0][3] == "/api/v1/servers/192.0.2.1:9"
    assert retry_calls[1][1]["method"] == "DELETE"


def test_sha256_file_hashes_completed_payload(tmp_path: Path) -> None:
    module = load_module()
    payload = tmp_path / "manual.pdf"
    payload.write_bytes(b"safe fixture\n")

    assert module.sha256_file(payload) == "aec7add6c399ba7576af4cf2a888838cf159bd90876b431f3de1ba3e032efd90"


def test_beta_probe_selection_reserves_required_iso_and_pdf() -> None:
    module = load_module()
    rows = [
        {"hash": str(index) * 32, "suffix": ".pdf"} for index in range(1, 5)
    ] + [{"hash": "a" * 32, "suffix": ".iso"}]

    selected = module.select_probe_rows(rows, 3, {"pdf", "iso"})

    assert {row["suffix"] for row in selected} == {".pdf", ".iso"}
    assert len(selected) == 3


def completed_download(row, delivered):
    return {"id": "7", "hash": row["hash"], "state": "completed",
            "sizeBytes": row["size"], "payloadVerified": True,
            "delivery": {"state": "delivered", "path": str(delivered)}}


def test_beta_completed_probe_requires_delivered_verified_bytes(tmp_path: Path) -> None:
    module = load_module()
    payload = b"safe fixture\n"
    delivered = tmp_path / "linux-manual.pdf"
    delivered.write_bytes(payload)
    row = {
        "name": delivered.name,
        "hash": "a" * 32,
        "suffix": ".pdf",
        "size": len(payload),
        "sha256": module.sha256_file(delivered),
    }
    probe = completed_download(row, delivered)

    assert module.verify_completed_probe_types([probe], [row], tmp_path, {"pdf"}) == {"pdf": True}
    delivered.write_bytes(b"bad  fixture\n")
    with pytest.raises(RuntimeError, match="SHA-256"):
        module.verify_completed_probe_types([probe], [row], tmp_path, {"pdf"})


def test_beta_completed_probe_accepts_sanitized_delivery_name(tmp_path: Path) -> None:
    module = load_module()
    delivered = tmp_path / "Linux Guide.pdf"
    delivered.write_bytes(b"safe fixture\n")
    row = {
        "name": "[Linux] Guide.pdf",
        "hash": "a" * 32,
        "suffix": ".pdf",
        "size": delivered.stat().st_size,
        "sha256": module.sha256_file(delivered),
    }
    probe = completed_download(row, delivered)

    assert module.verified_delivered_path(tmp_path, row, probe) == delivered
    assert module.verify_completed_probe_types([probe], [row], tmp_path, {"pdf"}) == {"pdf": True}


def test_delivery_audit_preserves_failed_campaign_report(tmp_path: Path) -> None:
    module = load_module()
    output_root = tmp_path / "output"
    run_id = "20260925T000000Z"
    lane = "rust-linux-direct-smoke"
    run_dir = output_root / "reports" / lane / run_id
    incoming = output_root / "profiles" / lane / run_id / "incoming"
    run_dir.mkdir(parents=True)
    incoming.mkdir(parents=True)
    delivered = incoming / "Linux Guide.pdf"
    delivered.write_bytes(b"safe fixture\n")
    source = transfer("[Linux] Guide.pdf", "a" * 32)
    source["size"] = delivered.stat().st_size
    source["sha256"] = module.sha256_file(delivered)
    inputs = tmp_path / "inputs.json"
    write_inputs(inputs, [source])
    campaign = {
        "runId": run_id,
        "status": "failed",
        "error": "RuntimeError: Completed allowlisted .pdf probe was not delivered intact.",
        "safeTransfers": [{**source, "suffix": ".pdf"}],
        "probes": [completed_download(source, delivered)],
    }
    del campaign["safeTransfers"][0]["name"]
    report_path = run_dir / "report.json"
    original = json.dumps(campaign)
    report_path.write_text(original, encoding="utf-8")

    audit = module.audit_existing_delivery(run_dir, inputs, {"pdf"}, output_root)

    assert audit["status"] == "passed"
    assert audit["sourceReportStatus"] == "failed"
    assert len(audit["verifiedCompleted"]) == 1
    assert report_path.read_text(encoding="utf-8") == original
    assert json.loads((run_dir / "delivery-audit.json").read_text(encoding="utf-8"))["status"] == "passed"


def test_delivery_audit_requires_an_explicit_type(tmp_path: Path) -> None:
    module = load_module()
    with pytest.raises(RuntimeError, match="at least one"):
        module.audit_existing_delivery(tmp_path, tmp_path / "inputs.json", set(), tmp_path)


def test_diagnostic_run_monitor_requires_current_peer_and_kad_packets(tmp_path: Path) -> None:
    module = load_module()
    process = SimpleNamespace(pid=123, poll=lambda: None)
    monitor = module.DiagnosticRunMonitor(tmp_path, process)
    dump = tmp_path / "emulebb-rust-diag-123-test-run-000001.jsonl"
    incomplete_kad = json.dumps(kad_udp_packet())[:-1]
    dump.write_text(json.dumps(ed2k_tcp_packet()) + "\n" + incomplete_kad, encoding="utf-8")

    first = monitor.sample()
    assert first["schema"] == "diag_event_v2"
    assert first["selectedSegments"] == [dump.name]
    assert first["requiredEvidence"] == {"ed2k_tcp/packet": 1, "kad_udp/packet": 0}
    assert first["requiredEvidenceComplete"] is False
    assert monitor.has_required_evidence() is False

    with dump.open("a", encoding="utf-8", newline="\n") as handle:
        handle.write("}\n")
    complete = monitor.sample()
    assert complete["familyEvents"] == {
        "ed2k_tcp": {"packet": 1},
        "kad_udp": {"packet": 1},
    }
    assert complete["requiredEvidence"] == {"ed2k_tcp/packet": 1, "kad_udp/packet": 1}
    assert complete["requiredEvidenceComplete"] is True
    assert complete["records"] == 2
    assert monitor.has_required_evidence() is True


def test_diagnostic_run_monitor_rejects_malformed_current_segment(tmp_path: Path) -> None:
    module = load_module()
    monitor = module.DiagnosticRunMonitor(tmp_path, SimpleNamespace(pid=123, poll=lambda: None))
    (tmp_path / "emulebb-rust-diag-123-test-run-000001.jsonl").write_bytes(b"not-json\n")

    with pytest.raises(module.diag_event_runs.DiagnosticTraceError, match="malformed JSON"):
        monitor.sample()


def test_diagnostic_run_monitor_attributes_only_accepted_payload(tmp_path: Path) -> None:
    module = load_module()
    monitor = module.DiagnosticRunMonitor(tmp_path, SimpleNamespace(pid=123, poll=lambda: None))
    rows = [
        diagnostic_event(1, family="transfer", event="source_count", body={"sourceCount": 4}),
        diagnostic_event(
            2,
            family="transfer",
            event="download_payload_accepted",
            keys={"fileHash": "a" * 32, "peer": "192.0.2.1:4662"},
            body={"bytes": 128},
        ),
        diagnostic_event(
            3,
            family="transfer",
            event="download_source_software",
            keys={"fileHash": "a" * 32, "peer": "192.0.2.1:4662"},
            body={"clientSoftware": "eMule v0.50a"},
        ),
    ]
    dump = tmp_path / "emulebb-rust-diag-123-test-run-000001.jsonl"
    dump.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")

    summary = monitor.sample()

    assert summary["acceptedPayloadBytes"] == 128
    assert summary["stockIdentifiedAcceptedBytes"] == 128
    assert summary["acceptedSourceCount"] == 1
    assert summary["peakSourceCount"] == 4


def test_piece_presence_does_not_prove_completed_delivery():
    module = load_module()
    row = {"size": 123}
    snapshot = {"state": "verifying", "sizeBytes": 123, "presentBytes": 123,
                "payloadVerified": False, "delivery": {"state": "pending"}}
    assert not module.download_completed(snapshot, row)
    assert not module.download_completed({**snapshot, "state": "completed", "payloadVerified": True}, row)


def test_recorded_missing_output_cannot_be_replaced_by_another_copy(tmp_path):
    module = load_module()
    copy = tmp_path / "another.pdf"
    copy.write_bytes(b"safe fixture\n")
    row = {"hash": "a" * 32, "size": copy.stat().st_size, "sha256": module.sha256_file(copy)}
    snapshot = completed_download(row, tmp_path / "missing.pdf")
    assert module.verified_delivered_path(tmp_path, row, snapshot) is None


def test_completion_reads_only_the_created_job(monkeypatch, tmp_path):
    module = load_module()
    delivered = tmp_path / "fixture.pdf"
    delivered.write_bytes(b"safe fixture\n")
    row = {"hash": "a" * 32, "suffix": ".pdf", "size": delivered.stat().st_size,
           "sha256": module.sha256_file(delivered)}
    calls = []
    monkeypatch.setattr(module, "add_allowlisted_transfer", lambda _base, _row: "7")
    def snapshot(base, job_id, expected_hash):
        calls.append((job_id, expected_hash))
        return completed_download(row, delivered)
    monkeypatch.setattr(module, "transfer_snapshot", snapshot)
    result = module.completed_transfer_evidence("http://localhost", row, tmp_path, 1)
    assert calls == [("7", row["hash"])]
    assert result["id"] == "7" and result["verifiedBytes"] == row["size"]


def test_failed_download_stops_before_reading_parts(monkeypatch):
    module = load_module()
    monkeypatch.setattr(module, "download_detail", lambda *_args, **_kwargs: {"state": "failed"})
    monkeypatch.setattr(module, "download_part_totals", lambda *_args: pytest.fail("failed download"))
    with pytest.raises(RuntimeError, match="explicit operator action"):
        module.transfer_snapshot("http://localhost", "7", "a" * 32)
