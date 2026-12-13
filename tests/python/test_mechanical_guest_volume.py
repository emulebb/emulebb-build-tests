import pytest

from emule_test_harness.mechanical_guest_volume import LEASE_NAME, VOLUME_ROOT_ENV, configured_volume
from emule_test_harness.mechanical_guest_volume import local_or_hosted_disk_lease, mechanical_volume_lease


def test_requires_an_explicit_existing_volume_when_requested(monkeypatch, tmp_path):
    monkeypatch.delenv(VOLUME_ROOT_ENV, raising=False)
    assert configured_volume() is None
    for bad_path in ("relative", str(tmp_path / "absent")):
        monkeypatch.setenv(VOLUME_ROOT_ENV, bad_path)
        with pytest.raises(ValueError, match=VOLUME_ROOT_ENV):
            configured_volume(required=True)
    monkeypatch.setenv(VOLUME_ROOT_ENV, str(tmp_path))
    assert configured_volume(required=True) == tmp_path.resolve()


def test_volume_lease_excludes_other_callers_and_can_be_reused(tmp_path):
    lock_path = tmp_path / LEASE_NAME
    for _ in range(2):
        with mechanical_volume_lease(tmp_path) as lease:
            assert lease == lock_path
            assert lease.is_dir()
            with pytest.raises(RuntimeError, match="already leased"):
                with mechanical_volume_lease(tmp_path):
                    pytest.fail("Second caller became a lease holder")
        assert not lock_path.exists()


def test_volume_lease_survives_an_interrupted_holder(tmp_path):
    with pytest.raises(KeyboardInterrupt):
        with mechanical_volume_lease(tmp_path):
            raise KeyboardInterrupt()
    assert (tmp_path / LEASE_NAME).is_dir()
    with pytest.raises(RuntimeError, match="awaiting recovery"):
        with mechanical_volume_lease(tmp_path):
            pytest.fail("An interrupted lease was reclaimed")


def test_local_loongarch_contends_with_windows_across_output_roots(monkeypatch, tmp_path):
    volume, workspace, output = (tmp_path / name for name in ("volume", "workspace", "output"))
    for directory in (volume, workspace, output):
        directory.mkdir()
    monkeypatch.setenv(VOLUME_ROOT_ENV, str(volume))
    with mechanical_volume_lease(volume):
        with pytest.raises(RuntimeError, match="already leased"):
            with local_or_hosted_disk_lease(output, workspace, volume / "vm"):
                pytest.fail("Linux guest used the Windows guest's volume")
    with local_or_hosted_disk_lease(output, workspace, volume / "vm") as local:
        assert local and (volume / LEASE_NAME).exists()
    assert not (volume / LEASE_NAME).exists()
    with pytest.raises(ValueError, match="selected mechanical volume"):
        with local_or_hosted_disk_lease(output, workspace, output / "vm"):
            pytest.fail("Local guest bypassed the mechanical volume")
