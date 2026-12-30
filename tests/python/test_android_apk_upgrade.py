"""Exercise admission and version-scoped bootstrap readback for APK upgrades."""

import copy
from contextlib import closing
from pathlib import Path
import shutil
import sqlite3
from unittest.mock import Mock
from zipfile import ZipFile

import pytest

from emule_test_harness import android_apk_upgrade as upgrade, rust_local_ed2k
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
        prefix = upgrade.PREFIX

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
    local = tmp_path / "without-bootstrap"
    assert upgrade.capture_stopped_profile(Guest.command, ("-s", "emulator-5580"), "/guest/backup", local) == (
        147, "profile-fixture", {})
    assert {file.name for file in local.iterdir()} == {DATABASE}


def test_upgrade_install_failure_keeps_only_the_fixed_package_manager_reason():
    error = AdbOperationFailure(("install", "-r"), exit_code=1,
                                stderr="adb: failed to install private.apk: Failure [INSTALL_FAILED_UPDATE_INCOMPATIBLE: private detail]",
                                message="Owned Android ADB command failed")
    assert _lifecycle_failure(error, "signed-upgrade", {}) == {
        "stage": "signed-upgrade", "code": "adb-command-failed",
        "adb": {"operation": "install", "reason": "apk-update-incompatible", "exitCategory": "nonzero"},
    }


@pytest.fixture
def delivery(monkeypatch):
    clock = Mock()
    clock.monotonic.side_effect = [0, 0, 120, 121]
    monkeypatch.setattr(rust_local_ed2k, "time", clock)
    monkeypatch.setattr(upgrade, "guest_sha256", lambda command, leaf, *, prefix: "b" * 64)
    row = {"id": "7", "hash": "a" * 32, "sizeBytes": 42, "state": "completed", "payloadVerified": True,
           "delivery": {"state": "delivered", "path": "/incoming/sample"}}
    request = Mock()

    def deliver():
        return upgrade._deliver(request, None, "/incoming", "7", "a" * 32, 42, "b" * 64)

    return deliver, request, row


@pytest.mark.parametrize("last, expected", [
    ("missing", "missing"), ("wrong-size", "metadata-mismatch"), ("pending", "unavailable"),
    ("failed", "unavailable"),
])
def test_delivery_deadline_reports_only_last_lookup(delivery, last, expected):
    deliver, request, row = delivery
    missing = upgrade.RustRestFailure("private", status=404, detail="")
    final = {"missing": [row, missing], "wrong-size": [row, {"present": True, "sizeBytes": 41}],
             "pending": [dict(row, state="pending")], "failed": [row, OSError("private")]}[last]
    request.side_effect = [row, missing, *final, row]
    with pytest.raises(upgrade.CampaignFailure) as failure:
        deliver()
    completion = failure.value.failure["completion"]
    assert completion["reason"] == "deadline-exhausted"
    sample, = completion["samples"]
    assert sample["sharedLookup"] == expected
    assert sample["transferPresence"] == "present"
    assert "private" not in str(sample) and "/incoming/sample" not in str(sample)


@pytest.mark.parametrize("transient", [
    upgrade.RustRestFailure("missing", status=404, detail=""),
    upgrade.RustRestFailure("temporary error", status=503, detail=""),
    ConnectionResetError("transport"),
])
def test_delivery_accepts_verified_bytes_after_catalog_catches_up(delivery, transient):
    deliver, request, row = delivery
    request.side_effect = [row, transient,
                           row, {"present": True, "sizeBytes": 42},
                           {"data": [{"present": True, "path": "/incoming/sample"}],
                            "meta": {"hasMore": False, "nextCursor": None}}]
    assert deliver() == {"id": "7", "sha256": "b" * 64, "sizeBytes": 42, "state": "completed"}


@pytest.mark.parametrize("change, message", [
    ({"id": "8"}, "Android upgraded delivery substituted another download"),
    ({"sizeBytes": 43}, "Android upgraded delivery substituted another download"),
    ({"hash": "c" * 32}, "Rust download admission returned an invalid job identity"),
    ({}, "Android upgraded delivery does not match the seeded bytes"),
])
def test_delivery_rejects_proven_substitution_immediately(delivery, monkeypatch, change, message):
    deliver, request, row = delivery
    monkeypatch.setattr(upgrade, "guest_sha256", lambda command, leaf, *, prefix: "c" * 64)
    request.side_effect = [dict(row, **change), {"present": True, "sizeBytes": 42},
                           {"data": [{"present": True, "path": "/incoming/sample"}],
                            "meta": {"hasMore": False, "nextCursor": None}}]
    with pytest.raises(RuntimeError, match=message):
        deliver()
    assert request.call_count == (1 if change else 3)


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


@pytest.mark.parametrize("changed", ["/", "/assets/app.js", "/assets/app.css", "missing"])
def test_candidate_webui_requires_live_apk_bytes(tmp_path, monkeypatch, changed):
    apk = tmp_path / "candidate.apk"
    assets = {"/": b"<html>", "/assets/app.js": b"app()", "/assets/app.css": b"body{}"}
    with ZipFile(apk, "w") as bundle:
        for route, body in assets.items():
            bundle.writestr("assets/webui" + ("/index.html" if route == "/" else route), body)
    responses = {route: (200, body) for route, body in assets.items()}
    monkeypatch.setattr(upgrade, "_request", lambda port, path: responses[path])
    upgrade._verify_candidate_webui(1234, apk)
    if changed == "missing":
        responses["/assets/app.js"] = (404, assets["/assets/app.js"])
    else:
        responses[changed] = (200, b"x" * len(assets[changed]))
    with pytest.raises(RuntimeError, match="served WebUI"):
        upgrade._verify_candidate_webui(1234, apk)


@pytest.mark.parametrize("custom", [
    {}, {"autoSeedDiscovery": True}, {"publicStun": True},
    {"autoSeedDiscovery": True, "publicStun": False}, {"autoSeedDiscovery": False, "publicStun": True},
])
@pytest.mark.parametrize("setting", ["autoSeedDiscovery", "publicStun"])
@pytest.mark.parametrize("change", ["mode", "saved", "effective", "type", "other-setting", "override-type"])
def test_candidate_uses_independent_android_network_defaults(custom, setting, change):
    defaults = {"network": {name: {"mode": "default", "value": True}
                            for name in ("autoSeedDiscovery", "publicStun", "autoConnect")}}
    overrides = {"network": custom.copy()} if custom else {}
    saved = copy.deepcopy(defaults)
    for name in ("autoSeedDiscovery", "publicStun"):
        saved["network"][name].update(mode="custom" if name in custom else "default", value=custom.get(name, False))
    effective = {"network": {"autoSeedDiscovery": False, "publicStun": False, "autoConnect": True, **custom}}
    data = {"saved": saved, "effective": effective, "application": {"pendingRestart": [], "failed": []}}
    upgrade._verify_candidate_settings(data, defaults, overrides)
    assert defaults["network"][setting]["value"] is True

    leaf = saved["network"][setting]
    value = custom.get(setting, False)
    if change == "mode":
        leaf["mode"] = "default" if setting in custom else "custom"
    elif change == "saved":
        leaf["value"] = not value
    elif change == "effective":
        effective["network"][setting] = not value
    elif change == "type":
        effective["network"][setting] = int(value)
    elif change == "override-type":
        overrides.setdefault("network", {})[setting] = int(value)
        leaf.update(mode="custom", value=int(value))
        effective["network"][setting] = int(value)
    else:
        saved["network"]["autoConnect"]["value"] = effective["network"]["autoConnect"] = False
    with pytest.raises(RuntimeError, match="candidate settings"):
        upgrade._verify_candidate_settings(data, defaults, overrides)


@pytest.mark.parametrize("setting", ["autoSeedDiscovery", "publicStun"])
@pytest.mark.parametrize("value", [False, 1, None])
def test_candidate_rejects_wrong_desktop_default(setting, value):
    network = {name: {"mode": "default", "value": True} for name in ("autoSeedDiscovery", "publicStun")}
    network[setting]["value"] = value
    with pytest.raises(RuntimeError, match=f"Unexpected desktop default for network.{setting}"):
        upgrade._verify_candidate_settings({}, {"network": network}, {})


@pytest.mark.parametrize("change", ["missing", "mode", "effective", "type", "null", "extra", "pending", "failed"])
def test_candidate_requires_complete_applied_settings(change):
    defaults = {"group": {"added": {"mode": "default", "value": True},
                          "nullable": {"mode": "default", "value": "default"}}}
    defaults["network"] = {name: {"mode": "default", "value": True} for name in ("autoSeedDiscovery", "publicStun")}
    overrides = {"group": {"nullable": None}}
    saved = copy.deepcopy(defaults)
    for leaf in saved["network"].values():
        leaf["value"] = False
    saved["group"]["nullable"] = {"mode": "custom", "value": None}
    effective = {"group": {"added": True, "nullable": None},
                 "network": {"autoSeedDiscovery": False, "publicStun": False}}
    data = {"saved": saved, "effective": effective, "application": {"pendingRestart": [], "failed": []}}
    upgrade._verify_candidate_settings(data, defaults, overrides)
    if change == "missing":
        del saved["group"]["added"]
    elif change == "mode":
        saved["group"]["added"]["mode"] = "custom"
    elif change == "effective":
        effective["group"]["added"] = False
    elif change == "type":
        saved["group"]["added"]["value"] = 1
    elif change == "null":
        saved["group"]["nullable"]["mode"] = "default"
    elif change == "extra":
        effective["group"]["unexpected"] = True
    else:
        data["application"]["pendingRestart" if change == "pending" else "failed"] = ["group.added"]
    with pytest.raises(RuntimeError, match="candidate settings"):
        upgrade._verify_candidate_settings(data, defaults, overrides)
