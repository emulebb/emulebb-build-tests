import hashlib
from pathlib import Path
import runpy
from types import SimpleNamespace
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


@pytest.mark.parametrize(("ref", "event", "workflow", "accepted"), [
    ("refs/tags/rust-v0.1.0", "push", "release.yml", True),
    ("refs/heads/main", "workflow_dispatch", "release.yml", True),
    ("refs/heads/main", "push", "release.yml", False),
    ("refs/heads/feature", "workflow_dispatch", "release.yml", False),
    ("refs/tags/rust-v0.1.1", "push", "release.yml", False),
    ("refs/tags/rust-v0.1.0", "push", "nightly.yml", False),
])
def test_stable_qualification_requires_the_exact_release_caller(ref, event, workflow, accepted, monkeypatch, tmp_path):
    script = Path(__file__).resolve().parents[2] / "scripts/qualify-windows-x86-nightly.py"
    verify = runpy.run_path(str(script))["verify_release_ref"]
    source = "a" * 40
    env = {
        "GITHUB_ACTIONS": "true", "GITHUB_REF": ref, "GITHUB_EVENT_NAME": event,
        "GITHUB_REPOSITORY": "emulebb/emulebb-rust",
        "GITHUB_WORKFLOW_REF": f"emulebb/emulebb-rust/.github/workflows/{workflow}@{ref}",
        "GITHUB_SHA": source, "GITHUB_WORKFLOW_SHA": source,
    }
    calls = []
    monkeypatch.setitem(verify.__globals__, "os", SimpleNamespace(name="nt", environ=env))
    monkeypatch.setitem(verify.__globals__, "subprocess",
                        SimpleNamespace(run=lambda cmd, **kwargs: calls.append(cmd[3:])))
    args = ("stable", tmp_path / "emulebb-rust-v0.1.0-windows-x86.zip", source, tmp_path)
    if accepted:
        verify(*args)
        if ref.startswith("refs/tags/"):
            assert calls == [
                ["fetch", "--no-tags", "origin", "refs/heads/main"],
                ["merge-base", "--is-ancestor", source, "FETCH_HEAD"],
            ]
        else:
            assert calls == []
    else:
        with pytest.raises(ValueError, match="exact release tag or a rehearsal on main"):
            verify(*args)
        assert calls == []
