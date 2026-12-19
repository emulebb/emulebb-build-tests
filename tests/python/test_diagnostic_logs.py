from __future__ import annotations

import json
from pathlib import Path

import pytest

from emule_test_harness import diagnostic_logs


def test_catalog_overlap_uses_only_current_receiver_window_and_exact_job(tmp_path: Path):
    log = tmp_path / "emulebb-rust-receiver.jsonl"
    catalog, job = diagnostic_logs.CATALOG_ROOT_TARGET, diagnostic_logs.MD4_PUBLICATION_TARGET
    file_hash = "3" * 32

    def event(target, name, text, **fields):
        return json.dumps({"target": target, "fields": {"event": name, "message": text, **fields}}) + "\n"

    start = "catalog root publication fence acquired"
    closed = "catalog root publication fence settled"
    wait = "MD4 activation waiting for catalog root publication"
    published = "MD4 activation publication completed after root overlap"
    log.write_text(event(catalog, "catalog_root_publication_started", start, root_epoch=9), encoding="utf-8")
    offsets = {log: log.stat().st_size}
    with log.open("a", encoding="utf-8") as stream:
        stream.write(event(catalog, "catalog_root_publication_started", start, root_epoch=11))
        stream.write(event(job, "md4_activation_catalog_overlap", wait, root_epoch=11,
                           job_id=777, file_hash=file_hash, generation=0))
        stream.write(event(job, "md4_activation_catalog_overlap", wait, root_epoch=11,
                           job_id=1002, file_hash=file_hash, generation=2))
        stream.write(event(catalog, "catalog_root_publication_settled", closed, root_epoch=11, settled_root_epoch=12))
        stream.write(event(job, "md4_activation_publication_completed", published, overlap_root_epoch=11,
                           published_root_epoch=12, job_id=1002, file_hash=file_hash, generation=2))
    assert diagnostic_logs.catalog_root_fences(tmp_path, offsets) == {11: {"acquired": True, "settledRootEpoch": 12}}
    assert diagnostic_logs.md4_catalog_publication(tmp_path, offsets, job_id="1002", file_hash=file_hash, epoch=11) == {
        "wait": {"jobId": "1002", "fileHash": file_hash, "generation": 2, "rootEpoch": 11},
        "publication": {"jobId": "1002", "fileHash": file_hash, "generation": 2, "rootEpoch": 11,
                        "publishedRootEpoch": 12},
    }
    assert diagnostic_logs.md4_catalog_publication(tmp_path, offsets, job_id="1002", file_hash=file_hash, epoch=9) == {}


def test_rust_delivery_io_uses_only_complete_records_in_the_observation_window(tmp_path: Path) -> None:
    def event(message: str, **fields) -> bytes:
        return json.dumps({
            "target": diagnostic_logs.DELIVERY_IO_TARGET,
            "fields": {"message": message, "path": "private-test-path", **fields},
        }).encode()

    copy = event(diagnostic_logs.DELIVERY_COPY_MESSAGE, phase="source-to-staging",
                 outcome="copied", elapsed_us="40", logical_read_bytes=100)
    verify = event(diagnostic_logs.DELIVERY_VERIFY_MESSAGE, phase="published-target",
                   outcome="verified", elapsed_us=55, priming_read_bytes=1,
                   completed_md4_passes=2, completed_md4_bytes=200)
    in_flight = len(copy) // 2
    first = tmp_path / "emulebb-rust-first.jsonl"
    first.write_bytes(copy + b"\n" + copy[:in_flight])
    offsets = {first: first.stat().st_size}
    with first.open("ab") as log:
        log.write(copy[in_flight:] + b"\n" + copy + b"\n")
    (tmp_path / "emulebb-rust-rotated.jsonl").write_bytes(verify + b"\n" + copy)

    report = diagnostic_logs.summarize_rust_delivery_io(tmp_path, offsets)

    assert report == {
        "observed": True,
        "scope": "receiver-log-window",
        "phases": {
            "source-to-staging": {"operations": 1, "outcomes": {"copied": 1},
                                  "elapsedMicroseconds": 40, "logicalCopyReadBytes": 100},
            "published-target": {"operations": 1, "outcomes": {"verified": 1},
                                 "elapsedMicroseconds": 55, "primingReadBytes": 1,
                                 "completedMd4Passes": 2, "completedMd4ReadBytes": 200},
        },
    }


@pytest.mark.parametrize(("duration", "read_bytes"), [(True, 100), (" 40", 100), ("4" * 27, 100), ("40", "100")])
def test_rust_delivery_io_rejects_malformed_counters(tmp_path: Path, duration, read_bytes) -> None:
    event = {
        "target": diagnostic_logs.DELIVERY_IO_TARGET,
        "fields": {
            "message": diagnostic_logs.DELIVERY_COPY_MESSAGE,
            "phase": "source-to-staging",
            "outcome": "copied",
            "elapsed_us": duration,
            "logical_read_bytes": read_bytes,
        },
    }
    (tmp_path / "emulebb-rust-test.jsonl").write_text(json.dumps(event) + "\n", encoding="utf-8")
    with pytest.raises(RuntimeError, match="invalid counters"):
        diagnostic_logs.summarize_rust_delivery_io(tmp_path, {})


def test_download_preparation_keeps_the_probe_outside_bounded_log_windows(tmp_path: Path) -> None:
    admitted = "download preparation admitted"
    kad = "Kad source supplement finished"
    records = [
        {"target": diagnostic_logs.DOWNLOAD_PREPARATION_TARGET,
         "fields": {"message": admitted, "job_id": job, "generation": 1, "remembered": job == 80,
                    "peer": "private-fixture-value"}}
        for job in range(1, 161)
    ]
    records.insert(80, {
        "target": diagnostic_logs.DOWNLOAD_PREPARATION_TARGET,
        "fields": {"message": kad, "job_id": 80, "generation": 1, "elapsed_seconds": 45.25,
                   "source_count": 0},
    })
    records.append({"target": diagnostic_logs.DOWNLOAD_PREPARATION_TARGET,
                    "fields": {"message": admitted, "job_id": True, "generation": 1}})
    write_json_lines(tmp_path / "emulebb-rust-preflight.jsonl", records)

    report = diagnostic_logs.summarize_download_preparation(tmp_path, "80")

    assert report["eventCounts"] == {admitted: 160, kad: 1}
    assert [event["jobId"] for event in report["firstEvents"]] == list(range(1, 65))
    assert [event["jobId"] for event in report["lastEvents"]] == list(range(97, 161))
    assert report["probeEvents"] == [
        {"message": admitted, "jobId": 80, "generation": 1, "remembered": True},
        {"message": kad, "jobId": 80, "generation": 1, "elapsed_seconds": 45.25, "source_count": 0},
    ]
    assert "private-fixture-value" not in json.dumps(report)


def test_analyze_diagnostic_logs_summarizes_bad_peers_and_slot_summaries(tmp_path: Path) -> None:
    logs_dir = tmp_path / "logs"
    logs_dir.mkdir()
    write_json_lines(
        logs_dir / "emulebb-diagnostics-bad-peer-20260608-090000.log",
        [
            bad_peer_event(
                ts="2026-06-08T09:09:30.000Z",
                event="upload_failed_admission_cooldown",
                reason="Failed upload admission",
                action="cooldown",
                user_hash="hash-old",
                address="192.0.2.40",
                strikes=None,
                productive=False,
            ),
        ],
    )
    write_json_lines(
        logs_dir / diagnostic_logs.BAD_PEER_LOG_NAME,
        [
            bad_peer_event(
                ts="2026-06-08T09:10:00.000Z",
                event="upload_no_request_repeat_cooldown",
                reason="Repeated zero-request upload slot abuse",
                action="cooldown",
                user_hash="hash-a",
                address="192.0.2.10",
                strikes=3,
                productive=False,
            ),
            bad_peer_event(
                ts="2026-06-08T09:10:30.000Z",
                event="upload_queued_request_rejected",
                reason="Queued block request could not reopen upload slot",
                action="reject_block_request",
                user_hash="hash-a",
                address="192.0.2.10",
                strikes=None,
                productive=False,
            ),
            bad_peer_event(
                ts="2026-06-08T09:11:00.000Z",
                event="upload_no_request_repeat_ban",
                reason="Repeated zero-request upload slot abuse",
                action="ban",
                user_hash="hash-a",
                address="192.0.2.10",
                strikes=8,
                productive=False,
                scope="hash",
            ),
            bad_peer_event(
                ts="2026-06-08T09:12:00.000Z",
                event="upload_no_request_recycle",
                reason="Broadband productive no-request recycle",
                action="cooldown",
                user_hash="hash-b",
                address="192.0.2.20",
                strikes=None,
                productive=True,
            ),
            bad_peer_event(
                ts="2026-06-08T09:12:15.000Z",
                event="client_ban",
                reason="Repeated zero-request upload slot abuse with rotating hashes",
                action="ban",
                user_hash="hash-c",
                address="192.0.2.30",
                strikes=None,
                productive=False,
                scope="ip",
            ),
            bad_peer_event(
                ts="2026-06-08T09:12:20.000Z",
                event="upload_repeat_block_request_observed",
                reason="Repeated same upload block request",
                action="observe",
                user_hash="hash-a",
                address="192.0.2.10",
                strikes=None,
                productive=False,
            ),
            bad_peer_event(
                ts="2026-06-08T09:12:25.000Z",
                event="upload_repeat_file_request_observed",
                reason="Repeated same-file no-request upload churn",
                action="observe",
                user_hash="hash-a",
                address="192.0.2.10",
                strikes=None,
                productive=False,
            ),
            {
                "schema": "bad_peer_event_v1",
                "ts_utc": "2026-06-08T09:12:30.000Z",
                "event": "fake_file_search_detected",
                "reason": "Fake-file detector flagged search result",
                "action": "flag",
                "peer": None,
                "evidence": {},
            },
        ],
    )
    (logs_dir / diagnostic_logs.UPLOAD_SLOT_LOG_NAME).write_text(
        "UploadSlotDiagnostics: summary uploadSlots=12 activeSlots=11 waitingCooldown=5 "
        "activeZeroRate=3 activeNoRequest=11 toNetworkBytesPerSec=3770439\n",
        encoding="utf-8",
    )
    (logs_dir / diagnostic_logs.DOWNLOAD_SLOT_LOG_NAME).write_text(
        "DownloadSlotDiagnostics: summary files=25 readyFiles=25 activeFiles=6 "
        "downloadingSources=10 duplicateZeroWritePackets=12 bufferedReadyBytes=3337590\n",
        encoding="utf-8",
    )

    analysis = diagnostic_logs.analyze_diagnostic_logs(logs_dir, window_minutes=15, top_count=5)

    assert analysis["bad_peer"]["total_events"] == 9
    assert analysis["bad_peer"]["log_files"] == 2
    assert analysis["bad_peer"]["recent_events"] == 9
    assert analysis["bad_peer"]["cooldowns"] == 3
    assert analysis["bad_peer"]["bans"] == 2
    assert analysis["bad_peer"]["ban_events"] == 2
    assert analysis["bad_peer"]["ban_decisions"] == 2
    assert analysis["bad_peer"]["hash_bans"] == 1
    assert analysis["bad_peer"]["ip_bans"] == 1
    assert analysis["bad_peer"]["productive_no_request"] == 1
    assert analysis["bad_peer"]["unproductive_no_request"] == 2
    assert analysis["bad_peer"]["repeat_block_requests"] == 1
    assert analysis["bad_peer"]["repeat_file_churn"] == 1
    assert analysis["bad_peer"]["top_peers"][0]["name"].startswith("hash-a 192.0.2.10")
    assert analysis["bad_peer"]["top_cooldown_rejections"][0]["count"] == 1
    assert analysis["bad_peer"]["top_repeat_block_peers"][0]["name"].startswith("hash-a 192.0.2.10")
    assert analysis["bad_peer"]["top_repeat_file_peers"][0]["name"].startswith("hash-a 192.0.2.10")
    assert analysis["bad_peer"]["top_unproductive_no_request_peers"][0]["name"].startswith("hash-a 192.0.2.10")
    assert analysis["bad_peer"]["top_productive_no_request_peers"][0]["name"].startswith("hash-b 192.0.2.20")
    assert analysis["bad_peer"]["top_banned_peers"][0]["files_touched"] == 1
    assert analysis["bad_peer"]["top_banned_peers"][0]["ever_uploaded_payload"] is False
    assert analysis["bad_peer"]["max_strikes"][0]["strikes"] == 8
    assert analysis["upload_slot"]["last_summary"]["waitingCooldown"] == 5
    assert analysis["download_slot"]["last_summary"]["duplicateZeroWritePackets"] == 12

    formatted = diagnostic_logs.format_diagnostic_log_analysis(analysis)
    assert "Bad peer window: 9 events" in formatted
    assert "ban_events=2, ban_decisions=2" in formatted
    assert "hash_bans=1, ip_bans=1" in formatted
    assert "repeat_block_requests=1, repeat_file_churn=1" in formatted
    assert "Cooldown re-entry rejections:" in formatted
    assert "Top repeated upload block requests:" in formatted
    assert "Top repeated same-file upload churn:" in formatted
    assert "Top banned peers:" in formatted
    assert "Latest upload summary:" in formatted


def test_upload_bandwidth_analysis_reports_98_percent_gap(tmp_path: Path) -> None:
    logs_dir = tmp_path / "logs"
    logs_dir.mkdir()
    (logs_dir / diagnostic_logs.UPLOAD_SLOT_LOG_NAME).write_text(
        "\n".join(
            [
                "UploadSlotDiagnostics: summary configuredBudgetBytesPerSec=1000000 "
                "toNetworkBytesPerSec=910000 activeSlots=10 effectiveSlotCap=12 waiting=0 "
                "waitingEligible=0 underfilled=1 slowTracking=0 ed2kPublishedFiles=100 ed2kPendingFiles=0 "
                "kadPublishReady=0",
                "UploadSlotDiagnostics: summary configuredBudgetBytesPerSec=1000000 "
                "toNetworkBytesPerSec=970000 activeSlots=11 effectiveSlotCap=12 waiting=0 "
                "waitingEligible=0 underfilled=1 slowTracking=0 ed2kPublishedFiles=100 ed2kPendingFiles=0 "
                "kadPublishReady=0",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    analysis = diagnostic_logs.analyze_upload_bandwidth(logs_dir, target_utilization=0.98, tail=2)

    assert analysis["target_utilization"] == 0.98
    assert analysis["target_rate_bytes_per_sec"] == 980000
    assert analysis["target_gap_bytes_per_sec"] == 10000
    assert analysis["verdict"] == "near-target"
    assert analysis["series"][0]["rateKiBps"] == 888
    assert analysis["series"][1]["rateKiBps"] == 947

    formatted = diagnostic_logs.format_upload_bandwidth(analysis)

    assert "97.0% of cap" in formatted
    assert "target=957 KiB/s gap=9 KiB/s" in formatted
    assert "verdict: near-target" in formatted


def test_upload_bandwidth_analysis_marks_target_met(tmp_path: Path) -> None:
    logs_dir = tmp_path / "logs"
    logs_dir.mkdir()
    (logs_dir / diagnostic_logs.UPLOAD_SLOT_LOG_NAME).write_text(
        "UploadSlotDiagnostics: summary configuredBudgetBytesPerSec=1000000 "
        "toNetworkBytesPerSec=981000 activeSlots=12 effectiveSlotCap=12 waiting=0 "
        "waitingEligible=0 underfilled=0 slowTracking=0 ed2kPublishedFiles=100 ed2kPendingFiles=0 "
        "kadPublishReady=0\n",
        encoding="utf-8",
    )

    analysis = diagnostic_logs.analyze_upload_bandwidth(logs_dir, target_utilization=0.98)

    assert analysis["verdict"] == "target-met"
    assert analysis["target_gap_bytes_per_sec"] == -1000


def test_upload_bandwidth_watch_rollup_summarizes_samples() -> None:
    samples = [
        {
            "exists": True,
            "budget_bytes_per_sec": 1000000,
            "target_utilization": 0.98,
            "target_rate_bytes_per_sec": 980000,
            "rate_bytes_per_sec": 200000,
            "utilization": 0.2,
            "waiting": 0,
            "waiting_eligible": 0,
            "active_slots": 2,
            "effective_slot_cap": 12,
            "verdict": "demand-empty",
        },
        {
            "exists": True,
            "budget_bytes_per_sec": 1000000,
            "target_utilization": 0.98,
            "target_rate_bytes_per_sec": 980000,
            "rate_bytes_per_sec": 400000,
            "utilization": 0.4,
            "waiting": 1,
            "waiting_eligible": 0,
            "active_slots": 3,
            "effective_slot_cap": 12,
            "verdict": "demand-eligibility-limited",
        },
    ]

    summary = diagnostic_logs.summarize_upload_bandwidth_watch(samples)

    assert summary["avg_rate_bytes_per_sec"] == 300000
    assert summary["max_rate_bytes_per_sec"] == 400000
    assert summary["avg_utilization"] == 0.30000000000000004
    assert summary["max_waiting"] == 1
    assert summary["max_waiting_eligible"] == 0
    assert summary["verdict_counts"] == {"demand-empty": 1, "demand-eligibility-limited": 1}

    formatted = diagnostic_logs.format_upload_bandwidth_watch(summary)

    assert "Upload monitor rollup:" in formatted
    assert "avg=292 KiB/s" in formatted
    assert "eligibleMax=0" in formatted


def write_json_lines(path: Path, rows: list[dict[str, object]]) -> None:
    path.write_text("\n".join(json.dumps(row) for row in rows) + "\n", encoding="utf-8")


def bad_peer_event(
    *,
    ts: str,
    event: str,
    reason: str,
    action: str,
    user_hash: str,
    address: str,
    strikes: int | None,
    productive: bool,
    scope: str | None = None,
) -> dict[str, object]:
    evidence: dict[str, object] = {"productive": productive}
    if strikes is not None:
        evidence.update({"strikes": strikes, "threshold": 8, "cooldown_seconds": 15})
    if scope is not None:
        evidence["scope"] = scope
    return {
        "schema": "bad_peer_event_v1",
        "ts_utc": ts,
        "event": event,
        "reason": reason,
        "action": action,
        "peer": {
            "user_hash": user_hash,
            "address": address,
            "client_software": "eMule v0.70b",
            "user_name": "test",
        },
        "file": {"hash": "file-hash-1", "name": "fixture.bin"},
        "evidence": evidence,
    }
