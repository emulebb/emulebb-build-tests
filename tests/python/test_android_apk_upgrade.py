"""Exercise admission and version-scoped bootstrap readback for APK upgrades."""

import copy

import pytest

from emule_test_harness.android_adb_failure import AdbOperationFailure
from emule_test_harness.android_apk_lifecycle import _lifecycle_failure

from emule_test_harness.android_apk_upgrade import (
    APPLICATION_ID,
    BOOTSTRAP,
    PRIVATE,
    _bootstrap,
    _verify_migration_bootstrap,
    require_upgrade_pair,
)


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
