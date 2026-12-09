from __future__ import annotations

import socket
import sqlite3
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing

import pytest

from emule_test_harness import rust_shared_library_kad as subject
from emule_test_harness.buddy_callback_probe import _kad_uint128_wire_bytes
from emule_test_harness.inbound_kad_publish import PUBLISH_RESPONSE, KadPublishFamily


pytestmark = pytest.mark.unit


def test_coupled_publications_correlate_and_verify_both_tiers(monkeypatch, tmp_path) -> None:
    monkeypatch.setattr(subject, "_HIGH_OCCUPANCY_PER_FAMILY", 3)
    monkeypatch.setattr(subject, "_PUBLICATIONS_PER_FAMILY", 2)
    monkeypatch.setattr(subject, "_MAX_SAMPLES", 2)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as server, ThreadPoolExecutor() as pool:
        server.bind(("127.0.0.1", 0))
        server.settimeout(1.0)

        def echo_publications() -> dict[KadPublishFamily, set[bytes]]:
            observed = {family: set() for family in KadPublishFamily}
            publishers: dict[str, set[KadPublishFamily]] = {}
            for _ in range(15):
                packet, sender = server.recvfrom(256)
                family = KadPublishFamily(packet[1])
                publisher_families = publishers.setdefault(sender[0], set())
                assert family not in publisher_families
                publisher_families.add(family)
                encoded_target = packet[2:18]
                observed[family].add(_kad_uint128_wire_bytes(encoded_target, "target"))
                ack = PUBLISH_RESPONSE + encoded_target + b"\x01"
                # Duplicate the first reply while the publisher has other requests open.
                if len(publisher_families) == 1:
                    server.sendto(ack, sender)
                server.sendto(ack, sender)
            assert len(publishers) == 5
            assert all(families == set(KadPublishFamily) for families in publishers.values())
            return observed

        future = pool.submit(echo_publications)
        publications = subject.CoupledKadPublications(server.getsockname())
        assert publications.prove_ready()["samples"] == 1
        assert publications.sample()["tier"] == "low"
        assert publications.sample() == {}
        monkeypatch.setattr(subject, "_SAMPLE_INTERVAL_SECONDS", 0)
        assert publications.sample()["tier"] == "high"
        assert publications.sample() == {}
        observed = future.result(timeout=2.0)

    assert len(set.union(*observed.values())) == 15
    evidence = publications.evidence()
    assert evidence["low"]["minimumFamilyAckedTargetsBeforeFirstAndLastSample"] == (1, 1)
    assert evidence["high"]["minimumFamilyAckedTargetsBeforeFirstAndLastSample"] == (3, 3)
    for tier, count in {"ready": 1, "low": 2, "high": 2}.items():
        for row in publications.evidence()[tier]["families"].values():
            assert row["planned"] == row["attempted"] == row["acked"] == count
            assert 0 <= row["ackLatencyMs"]["p95"] <= row["ackLatencyMs"]["max"]

    database = tmp_path / "metadata.sqlite"
    with closing(sqlite3.connect(database)) as conn:
        for family, targets in observed.items():
            table = f"kad_{family.name.lower()}_publishes"
            conn.execute(f"CREATE TABLE {table}(target_node_id BLOB PRIMARY KEY, valid INTEGER)")
            conn.executemany(f"INSERT INTO {table} VALUES (?, 1)", ((target,) for target in targets))
        conn.commit()
    assert publications.verify_persisted(database) == {
        "ok": True, "families": {
            family.name.lower(): {"acked": 5, "persisted": 5} for family in KadPublishFamily
        },
    }

    with closing(sqlite3.connect(database)) as conn:
        actual = next(iter(observed[KadPublishFamily.NOTE]))
        conn.execute("DELETE FROM kad_note_publishes WHERE target_node_id = ?", (actual,))
        conn.execute("INSERT INTO kad_note_publishes VALUES (?, 1)", (b"unrelated-target",))
        conn.commit()
    with pytest.raises(RuntimeError, match="missing after shutdown for note"):
        publications.verify_persisted(database)


def test_coupled_publications_rejects_an_unmeasured_tier(tmp_path) -> None:
    publications = subject.CoupledKadPublications(("127.0.0.1", 1234))
    with pytest.raises(RuntimeError, match="ACKs missing.*high/keyword"):
        publications.verify_persisted(tmp_path / "metadata.sqlite")


def test_database_work_summaries_are_separated_at_shutdown(tmp_path) -> None:
    log = tmp_path / "daemon.log"
    steady = (
        b"unrelated event\r\n"
        b'DEBUG Kad publish cache database work operation="delta" changes=3 charged_bytes=90 '
        b"database_elapsed_us=140 succeeded=true\r\n"
        b"DEBUG Kad publish cache database work operation=delta changes=1 charged_bytes=20 "
        b"database_elapsed_us=60 succeeded=false\r\n"
    )
    log.write_bytes(
        steady
        + b'DEBUG Kad publish cache database work operation="finish_reconciliation" changes=0 '
        b"charged_bytes=0 database_elapsed_us=800 succeeded=true\r\n"
        + b"DEBUG Kad publish cache database work incomplete event\r\n"
    )
    assert subject.summarize_database_work(log, len(steady)) == {
        "steadyState": {"parseFailures": 0, "operations": {
            "delta": {"succeeded": 1, "failed": 1, "changes": 4, "chargedBytes": 110,
                      "elapsedUs": 200, "maxElapsedUs": 140},
        }},
        "shutdownDrain": {"parseFailures": 1, "operations": {
            "finish_reconciliation": {
                "succeeded": 1, "failed": 0, "changes": 0, "chargedBytes": 0,
                "elapsedUs": 800, "maxElapsedUs": 800,
            },
        }},
    }
