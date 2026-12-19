"""Exercise admission and version-scoped bootstrap readback for APK upgrades."""

import copy
from contextlib import closing
from pathlib import Path
import shutil
import sqlite3

import pytest

from emule_test_harness.android_adb_failure import AdbOperationFailure
from emule_test_harness.android_apk_lifecycle import _lifecycle_failure

from emule_test_harness.android_apk_upgrade import (
    APPLICATION_ID,
    BOOTSTRAP,
    DATABASE,
    PRIVATE,
    _bootstrap,
    _capture_profile,
    _verify_migration_bootstrap,
    require_upgrade_pair,
)


def test_migration_snapshot_readback_preserves_the_standalone_restore_files(tmp_path):
    guest_backup = tmp_path / "guest-backup"
    guest_backup.mkdir()
    with closing(sqlite3.connect(tmp_path / "profile.db")) as source:
        source.execute("PRAGMA journal_mode=WAL")
        source.executescript(
            "CREATE TABLE metadata_schema (schema_version INTEGER); INSERT INTO metadata_schema VALUES (147);"
            "CREATE TABLE profile (uuid TEXT); INSERT INTO profile VALUES ('profile-fixture');"
            "CREATE TABLE app_settings (overrides_json TEXT); INSERT INTO app_settings VALUES ('{}');"
        )
        with closing(sqlite3.connect(guest_backup / DATABASE)) as target:
            source.backup(target)
            assert target.execute("PRAGMA journal_mode").fetchone() == ("wal",)
    (guest_backup / BOOTSTRAP).write_bytes(b"[rest]\n")
    assert {file.name for file in guest_backup.iterdir()} == {DATABASE, BOOTSTRAP}

    class Guest:
        @staticmethod
        def command(*arguments, **kwargs):
            if "stat" in arguments:
                source = guest_backup / Path(arguments[-1]).name
                return str(source.stat().st_size) if source.exists() else ""
            assert "pull" in arguments
            shutil.copyfile(guest_backup / Path(arguments[-2]).name, arguments[-1])

    captured = tmp_path / "captured"
    assert _capture_profile(Guest(), "/guest/backup", captured) == (147, "profile-fixture", {})
    assert {file.name for file in captured.iterdir()} == {DATABASE, BOOTSTRAP}
    assert (captured / DATABASE).read_bytes() == (guest_backup / DATABASE).read_bytes()


def test_upgrade_install_failure_keeps_only_the_fixed_package_manager_reason():
    error = AdbOperationFailure(("install", "-r"), exit_code=1,
                                stderr="adb: failed to install private.apk: Failure [INSTALL_FAILED_UPDATE_INCOMPATIBLE: private detail]",
                                message="Owned Android ADB command failed")
    assert _lifecycle_failure(error, "signed-upgrade", {}) == {
        "stage": "signed-upgrade", "code": "adb-command-failed",
        "adb": {"operation": "install", "reason": "apk-update-incompatible", "exitCategory": "nonzero"},
    }


def packages():
    baseline = {"applicationId": APPLICATION_ID, "debug": False, "versionCode": 100, "minSdk": 28,
                "signerSha256": "f" * 64, "buildIdentity": {"sourceRevision": "a" * 40, "channel": "nightly"},
                "apk": {"sha256": "1" * 64}}
    candidate = copy.deepcopy(baseline)
    candidate.update(versionCode=101, apk={"sha256": "2" * 64},
                     buildIdentity={"sourceRevision": "b" * 40, "channel": "stable"})
    return baseline, candidate


def test_upgrade_accepts_an_older_signed_stable_package():
    baseline, candidate = packages()
    baseline["buildIdentity"]["channel"] = "stable"
    require_upgrade_pair(baseline, candidate)


@pytest.mark.parametrize("changes", [
    {"signerSha256": "e" * 64}, {"versionCode": 100}, {"debug": True},
    {"buildIdentity": {"sourceRevision": "a" * 40, "channel": "stable"}}, {"apk": {"sha256": "1" * 64}},
])
def test_upgrade_rejects_unrelated_or_nonmonotonic_candidates(changes):
    baseline, candidate = packages()
    require_upgrade_pair(baseline, candidate)
    candidate.update(changes)
    with pytest.raises(RuntimeError, match="production-signed APK"):
        require_upgrade_pair(baseline, candidate)


def test_bootstrap_requires_the_installed_webui_and_preserves_the_other_settings(tmp_path):
    path = tmp_path / BOOTSTRAP
    path.write_text(f'[rest]\napi_key = "sample"\nbind_addr = "127.0.0.1:20017"\n'
                    f'web_root_dir = "{PRIVATE}/webui-101"\n', encoding="utf-8")
    assert _bootstrap(tmp_path, 101) == {"rest": {"api_key": "sample", "bind_addr": "127.0.0.1:20017"}}
    with pytest.raises(RuntimeError, match="installed APK WebUI"):
        _bootstrap(tmp_path, 100)


def test_migration_keeps_original_bootstrap_bytes_and_updates_only_the_live_webui(tmp_path):
    baseline, backup, installed = (tmp_path / name for name in ("baseline", "backup", "installed"))
    for directory in (baseline, backup, installed):
        directory.mkdir()
    original = f'[rest]\napi_key = "sample"\nweb_root_dir = "{PRIVATE}/webui-100"\n'.encode()
    candidate = original.replace(b"webui-100", b"webui-101")
    (baseline / BOOTSTRAP).write_bytes(original)
    (backup / BOOTSTRAP).write_bytes(original)
    (installed / BOOTSTRAP).write_bytes(candidate)
    settings = _bootstrap(baseline, 100)

    _verify_migration_bootstrap(baseline, backup, installed, settings, 101)

    (backup / BOOTSTRAP).write_bytes(original + b"\n")
    with pytest.raises(RuntimeError, match="original bootstrap bytes"):
        _verify_migration_bootstrap(baseline, backup, installed, settings, 101)

    (backup / BOOTSTRAP).write_bytes(original)
    (installed / BOOTSTRAP).write_bytes(candidate.replace(b"sample", b"changed"))
    with pytest.raises(RuntimeError, match="outside its bundled WebUI path"):
        _verify_migration_bootstrap(baseline, backup, installed, settings, 101)
