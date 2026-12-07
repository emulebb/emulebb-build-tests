import pytest

from emule_test_harness.windows_x86_replay_media import _verify_package_origin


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
