import hashlib
from zipfile import ZipFile

import pytest

from emule_test_harness.windows_x86_replay_media import _verify_executable, _verify_package_origin


def test_replay_media_verifies_pe32_without_executing_the_package(tmp_path):
    package = tmp_path / "package.zip"
    pe = b"MZ" + bytes(58) + (64).to_bytes(4, "little") + b"PE\0\0\x4c\x01" + bytes(18) + b"\x0b\x01"
    with ZipFile(package, "w") as archive:
        archive.writestr("package/emulebb-rust.exe", pe)
    _verify_executable(package, {"executableSha256": hashlib.sha256(pe).hexdigest()})
    with pytest.raises(ValueError, match="differs from its manifest"):
        _verify_executable(package, {"executableSha256": "a" * 64})


def test_package_media_requires_the_exact_hosted_producer():
    workflow = {"repository": "emulebb/emulebb-rust", "runId": "42", "runAttempt": "2", "workflowSha": "a" * 40}
    hosted = {"origin": "github-actions", "workflow": workflow}
    local = {"origin": "local-development", "workflow": None}

    _verify_package_origin(local, None)
    _verify_package_origin(hosted, workflow)
    with pytest.raises(ValueError, match="manifest producer differs"):
        _verify_package_origin(hosted, None)
    with pytest.raises(ValueError, match="manifest producer differs"):
        _verify_package_origin(hosted, {**workflow, "runId": "43"})
    with pytest.raises(ValueError, match="manifest producer differs"):
        _verify_package_origin(hosted, {**workflow, "runAttempt": "1"})
    with pytest.raises(ValueError, match="Select the exact repository"):
        _verify_package_origin(hosted, {**workflow, "runAttempt": "0"})
