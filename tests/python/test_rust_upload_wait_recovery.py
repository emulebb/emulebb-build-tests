from __future__ import annotations

import hashlib
import os
import signal
import sqlite3
from contextlib import ExitStack, closing
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from emule_test_harness import rust_upload_wait_recovery as proof

USER = bytes(range(16))
FILE = "ab" * 16
SAVED = {"age": 15, "lastAsk": 100, "keySha256": hashlib.sha256(b"pin").hexdigest()}


@pytest.mark.parametrize("mismatch", ["companion", "digest", "revision"])
def test_mismatched_runtime_rejected_before_any_launch(tmp_path, monkeypatch, mismatch):
    repo = tmp_path / "emulebb-rust"
    repo.mkdir()
    exe = tmp_path / "daemon"
    exe.write_bytes(b"sample")
    digest = hashlib.sha256(b"sample").hexdigest()
    stage = Mock(return_value={
        "executable": str(exe), "source": {"revision": "old"},
        "files": [{"path": "bin/daemon", "sha256": "other" if mismatch == "digest" else digest}],
    })
    launch = Mock()
    monkeypatch.setattr(proof, "get_required_emule_workspace_root", lambda: tmp_path)
    monkeypatch.setattr(proof, "get_workspace_output_root", lambda: tmp_path)
    monkeypatch.setattr(proof, "contract_repository", lambda *args: repo)
    monkeypatch.setattr(proof.rust_client, "verified_runtime_stage", stage)
    monkeypatch.setattr(proof, "git_source_state", Mock(return_value=SimpleNamespace(revision="new")))
    monkeypatch.setattr(proof, "exercise", launch)
    error = {"companion": "Rust companion", "digest": "verified stage", "revision": "revision differ"}
    with pytest.raises(RuntimeError, match=error[mismatch]):
        proof.main(["--rust-repo", str(tmp_path if mismatch == "companion" else repo)])
    if mismatch == "companion":
        stage.assert_not_called()
    else:
        stage.assert_called_once_with(repo, tmp_path)
    launch.assert_not_called()


@pytest.fixture
def database(tmp_path):
    path = tmp_path / "fixture.db"
    with closing(sqlite3.connect(path)) as db:
        db.executescript("""
            CREATE TABLE peer_credits(user_hash, secure_ident_pubkey);
            CREATE TABLE known_files(id, ed2k_hash, sharing_enabled);
            CREATE TABLE upload_wait_observations(
                user_hash, known_file_id, secure_ident_public_key, elapsed_wait_s, last_tcp_reask_at_s);
        """)
        db.execute("INSERT INTO peer_credits VALUES(?, ?)", (USER, b"pin"))
        db.execute("INSERT INTO known_files VALUES(1, ?, 1)", (bytes.fromhex(FILE),))
        db.execute("INSERT INTO upload_wait_observations VALUES(?, 1, ?, 15, 100)", (USER, b"pin"))
        assert proof.checkpoint(path, USER, FILE) is None
        db.commit()
        assert proof.checkpoint(path, USER, FILE) == SAVED
    return path


def test_waiter_and_file_must_both_match(database):
    for user, content in [(bytes(reversed(USER)), FILE), (USER, "cd" * 16)]:
        with pytest.raises(RuntimeError, match="verified waiter"):
            proof.checkpoint(database, user, content)


@pytest.mark.parametrize("change", [
    "UPDATE known_files SET sharing_enabled=0",
    "DELETE FROM peer_credits",
    "UPDATE peer_credits SET secure_ident_pubkey=x'01'",
    "INSERT INTO upload_wait_observations SELECT * FROM upload_wait_observations",
])
def test_checkpoint_rejects_ambiguous_or_unverified_rows(database, change):
    with closing(sqlite3.connect(database)) as db:
        db.execute(change)
        db.commit()
    with pytest.raises(RuntimeError):
        proof.checkpoint(database, USER, FILE)


def test_shutdown_must_advance_but_kill_after_grant_must_retain_exact_snapshot():
    live = {"waitTimeSeconds": 18}
    later = {**SAVED, "age": 18}
    proof.require_saved("kill", SAVED, live, SAVED)
    proof.require_saved("graceful", SAVED, live, later)
    for mode, invalid in (("kill", None), ("kill", later), ("graceful", SAVED),
                          ("graceful", {**later, "lastAsk": 101}), ("graceful", {**later, "keySha256": ""})):
        with pytest.raises(RuntimeError, match="Offline checkpoint"):
            proof.require_saved(mode, SAVED, live, invalid)


def test_restoration_requires_new_session_and_exact_saved_age_plus_local_wait():
    original = {"id": "old"}
    proof.require_restored(original, {"id": "new", "waitTimeSeconds": 16}, SAVED, 1.2)
    for session, age, elapsed in (("old", 15, 0.5), ("new", 1, 1.2), ("new", 15, 15.1), ("new", 30, 1.2)):
        with pytest.raises(RuntimeError, match="committed wait"):
            proof.require_restored(original, {"id": session, "waitTimeSeconds": age}, SAVED, elapsed)


def test_hard_kill_must_observe_the_owned_child_exit():
    child = Mock()
    child.poll.return_value = None
    child.wait.return_value = 1 if os.name == "nt" else -signal.SIGKILL
    assert proof.kill_after_grant(child) == child.wait.return_value
    child.kill.assert_called_once_with()
    child.wait.assert_called_once_with(timeout=10)
    child.wait.return_value = 0
    with pytest.raises(RuntimeError, match="forced process kill"):
        proof.kill_after_grant(child)


def test_startup_failure_reaps_the_child_and_closes_its_log(tmp_path, monkeypatch):
    process, log = Mock(), Mock()
    cleanup = Mock()
    monkeypatch.setattr(proof.package, "_start_daemon", Mock(return_value=(process, log)))
    monkeypatch.setattr(proof.package, "_stop_process", cleanup)
    monkeypatch.setattr(proof.rust_local_ed2k, "wait_for_rest_ready", Mock(side_effect=RuntimeError("not ready")))
    with pytest.raises(RuntimeError, match="not ready"), ExitStack() as stack:
        proof.launch(stack, tmp_path / "binary", proof.Profile(tmp_path, "unused", 1), {})
    cleanup.assert_called_once_with(process)
    log.close.assert_called_once_with()
