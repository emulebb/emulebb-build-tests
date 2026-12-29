from contextlib import nullcontext
import json
import os
import sys
from types import SimpleNamespace

import pytest

from emule_test_harness import mechanical_guest_volume as guest_volume
from emule_test_harness import vm_lab_inventory as lab
from emule_test_harness.mechanical_guest_volume import LEASE_NAME, VOLUME_ROOT_ENV, configured_volume
from emule_test_harness.mechanical_guest_volume import local_or_hosted_disk_lease, mechanical_volume_lease


def test_named_bsd_workload_requires_inventory_identity(tmp_path, monkeypatch):
    from emule_test_harness.vm_lab_inventory import INVENTORY, SCHEMA
    workspace = tmp_path / "source"
    destination = tmp_path / "disk"
    destination.mkdir()
    inventory = workspace / INVENTORY
    inventory.parent.mkdir(parents=True)
    inventory.write_text(json.dumps({
        "schema": SCHEMA, "volumes": {"a": {"root": str(destination), "owner": "test"}},
        "workloads": {"openbsd": "a"},
        "storage": {"identities": {"a": {"mount": "test", "volumeId": "uid"}}, "reservePercent": 10},
    }))
    monkeypatch.setenv("EMULEBB_WORKSPACE_ROOT", str(workspace))
    monkeypatch.setenv(VOLUME_ROOT_ENV, str(tmp_path))
    monkeypatch.setattr(lab, "_windows_volume_identity", lambda *a, **kw: ("test", "uid", 1))
    monkeypatch.setattr(lab.shutil, "disk_usage", lambda _: SimpleNamespace(total=100, free=25))
    assert configured_volume(required=True, workload="openbsd") == destination
    assert configured_volume(required=True) == tmp_path
    with pytest.raises(ValueError, match="Assign"):
        configured_volume(required=True, workload="netbsd")
    monkeypatch.setattr(lab.shutil, "disk_usage", lambda _: SimpleNamespace(total=100, free=9))
    with pytest.raises(ValueError, match="reserve"):
        configured_volume(required=True, workload="openbsd")
    monkeypatch.setattr(lab, "_windows_volume_identity", lambda *a, **kw: ("test", "other", 2))
    with pytest.raises(ValueError, match="physical disk"):
        configured_volume(required=True, workload="openbsd")


@pytest.mark.parametrize("workload", ["windows-x86", "linux-package"])
def test_direct_lab_consumer_checks_reserve_and_mount(tmp_path, monkeypatch, workload):
    disk = tmp_path / "disk"
    disk.mkdir()
    doc = {"volumes": {"a": {"root": str(disk), "owner": "lab"}}, "workloads": {workload: "a"},
           "storage": {"identities": {"a": {"mount": "test", "volumeId": "uid"}}, "reservePercent": 10}}
    monkeypatch.setattr(lab, "_windows_volume_identity", lambda *a, **kw: ("test", "uid", 1))
    monkeypatch.setattr(lab.shutil, "disk_usage", lambda _: SimpleNamespace(total=100, free=10))
    with pytest.raises(ValueError, match="reserve"):
        lab.workload_volume(tmp_path / "source", doc, workload)
    monkeypatch.setattr(lab, "_windows_volume_identity", lambda *a, **kw: ("wrong", "uid", 1))
    with pytest.raises(ValueError, match="physical disk"):
        lab.workload_volume(tmp_path / "source", doc, workload)
    assert not list(disk.iterdir())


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


@pytest.mark.parametrize("fault", (None, "foreign-root", "foreign-disk", "unknown-process"))
def test_qemu_custody_requires_live_attribution_and_complete_same_disk_media(monkeypatch, tmp_path, fault):
    volume = tmp_path / "disk-a"
    volume.mkdir()
    overlay = volume / "overlay.qcow2"
    backing = (tmp_path if fault == "foreign-root" else volume) / "base.qcow2"
    overlay.touch()
    backing.touch()
    monkeypatch.setattr(guest_volume, "os", SimpleNamespace(name="nt", getpid=lambda: 100,
                                                           fsync=os.fsync, link=os.link))
    monkeypatch.setattr(guest_volume, "_windows_volume_identity", lambda path, **options: (
        "", "volume-a", 3 if fault == "foreign-disk" and path == backing else 2,
    ))
    command = [str(tmp_path / "qemu-system-arm.exe"), "-drive", str(overlay)]
    monkeypatch.setattr(guest_volume, "_windows_qemu_identity",
                        lambda pid, argv: None if fault == "unknown-process" else (2.0, 1.0))
    with mechanical_volume_lease(volume) as lease:
        path = guest_volume.record_windows_qemu_custody(lease, 200, command, [overlay, backing])
        if fault:
            assert path is None and list(lease.iterdir()) == []
        else:
            assert path == lease / guest_volume.QEMU_CUSTODY_NAME
            saved = path.read_bytes()
            receipt = json.loads(saved)
            assert receipt["processCreatedAt"] == 2.0 and receipt["ownerCreatedAt"] == 1.0
            assert receipt["pid"] == 200 and receipt["ownerPid"] == 100
            assert receipt["diskNumber"] == 2 and receipt["volumeId"] == "volume-a"
            assert receipt["mediaPaths"] == list(map(str, sorted([overlay, backing])))
            with pytest.raises(FileExistsError):
                guest_volume.record_windows_qemu_custody(lease, 201, command, [overlay])
            assert path.read_bytes() == saved
            path.unlink()
    assert not lease.exists()


@pytest.mark.parametrize("fault", (None, "executable", "argv", "parent", "reused"))
def test_qemu_custody_authenticates_only_the_exact_live_child(monkeypatch, tmp_path, fault):
    qemu = tmp_path / "qemu-system-arm.exe"
    other = tmp_path / "qemu-system-i386.exe"
    qemu.touch()
    other.touch()
    parent = os.getpid()
    command = [str(qemu), "-nic", "none"]
    child = SimpleNamespace(
        oneshot=nullcontext, create_time=lambda: 2.0, ppid=lambda: parent - int(fault == "parent"),
        exe=lambda: str(other if fault == "executable" else qemu),
        cmdline=lambda: [str(qemu), "-nic", "user" if fault == "argv" else "none"],
        is_running=lambda: fault != "reused",
    )
    monkeypatch.setitem(sys.modules, "psutil", SimpleNamespace(
        Process=lambda pid: SimpleNamespace(create_time=lambda: 1.0) if pid == parent else child,
        Error=RuntimeError,
    ))
    assert guest_volume._windows_qemu_identity(parent + 1, command) == (None if fault else (2.0, 1.0))
