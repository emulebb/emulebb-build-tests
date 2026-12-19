from contextlib import nullcontext
import json
import os
import stat
import sys
from types import SimpleNamespace

import pytest

from emule_test_harness import mechanical_guest_custody as custody
from emule_test_harness.mechanical_guest_volume import LEASE_NAME, QEMU_CUSTODY_NAME, QEMU_CUSTODY_SCHEMA, qemu_command_sha256
from emule_test_harness.portable_guest_replay import Input, _qemu_command


@pytest.mark.parametrize(("fault", "error"), [
    (None, None),
    ("same-physical-disk", "separate physical disks"),
    ("wrong-protected-root", "exact protected"),
    ("protected-lease", "unresolved lease"),
    ("selected-lease", "unresolved lease"),
    ("foreign-media", "same-disk media"),
    ("missing-base", "same-disk media"),
    ("writable-base", "sealed immutable"),
    ("stale", "stale or its process is unknown"),
    ("reused", "live process, command"),
    ("owner-reused", "live process, command"),
    ("changed-argv", "live process, command"),
    ("undeclared-argv", "maintained portable"),
    ("unknown", "are unknown"),
    ("race", "changed or are unknown"),
])
def test_custody_readback_rejects_unproven_disk_or_process(monkeypatch, tmp_path, request, capsys, fault, error):
    selected, protected, peer, output = (tmp_path / name for name in ("selected", "protected", "peer", "output"))
    for root in (selected, protected, peer, output):
        root.mkdir()
    identity = {selected: ("volume-a", 1), protected: ("volume-b", 2), peer: ("volume-c", 3), output: ("ssd", 4)}
    if fault == "same-physical-disk":
        identity[peer] = ("volume-c", 1)
    monkeypatch.setattr(custody, "_physical_volume",
                        lambda path: next(value for root, value in identity.items() if path.is_relative_to(root)))
    inventory = tmp_path / "inventory.json"
    inventory.write_text(json.dumps({
        "schema": "emulebb.vm-io-volume-inventory/1", "crossDiskCopiesReserveBoth": True,
        "maxIoHeavyOperationsPerPhysicalDisk": 1,
        "volumes": [{"root": str(root), "preferredWorkload":
                     "Windows x86, including local-storage Actions jobs" if root == (
                         selected if fault == "wrong-protected-root" else protected
                     ) else "Guest"} for root in (selected, protected, peer)],
    }), encoding="utf-8")
    if fault in {"protected-lease", "selected-lease"}:
        ((protected if fault == "protected-lease" else selected) / LEASE_NAME).mkdir()
    lease = peer / LEASE_NAME
    lease.mkdir()
    overlay, base, kernel, initrd = (peer / name for name in ("guest.qcow2", "base.qcow2", "linux", "media.cpio"))
    console, qemu = output / "console.log", tmp_path / "qemu-system-arm.exe"
    for path in (overlay, base, kernel, initrd, console, qemu):
        path.touch()
    if fault != "writable-base":
        base.chmod(stat.S_IREAD)
        # The fixture is cleaned by pytest on Windows, which requires write access.
        request.addfinalizer(lambda: base.chmod(stat.S_IREAD | stat.S_IWRITE))
    command = _qemu_command("armv7", {key: Input(path, "") for key, path in {
        "qemu": qemu, "kernel": kernel, "initrd": initrd,
    }.items()}, overlay, console)
    media = [overlay, kernel, initrd]
    if fault != "missing-base":
        media.append(qemu if fault == "foreign-media" else base)
    if fault == "undeclared-argv":
        command.extend(["-drive", r"file=C:\unrecorded.qcow2,format=qcow2"])
    receipt = lease / QEMU_CUSTODY_NAME
    receipt.write_text(json.dumps({
        "schema": QEMU_CUSTODY_SCHEMA, "pid": 200, "ownerPid": 100, "processCreatedAt": 2.0, "ownerCreatedAt": 1.0,
        "volumeRoot": str(peer), "executable": str(qemu), "commandSha256": qemu_command_sha256(command),
        "volumeId": identity[peer][0], "diskNumber": identity[peer][1], "mediaPaths": list(map(str, media)),
    }), encoding="utf-8")
    running = set() if fault == "stale" else {200, 250} if fault == "unknown" else {200}
    snapshots = iter((running, {200, 250} if fault == "race" else running))
    monkeypatch.setattr(custody, "_qemu_pids", lambda: next(snapshots))
    monkeypatch.setattr(custody, "_live_command", lambda pid, owner: (
        3.0 if fault == "reused" else 2.0, 1.5 if fault == "owner-reused" else 1.0,
        [*command, "-changed"] if fault == "changed-argv" else command,
    ))
    before = receipt.read_bytes()
    if error:
        with pytest.raises(ValueError, match=error):
            custody.observe_disjoint_custody(inventory, selected, protected, [peer], output)
    else:
        monkeypatch.setattr(custody, "os", SimpleNamespace(name="nt", environ={}, path=os.path))
        monkeypatch.setattr(custody, "get_workspace_output_root", lambda: output)
        monkeypatch.setattr(sys, "argv", ["custody", "--inventory", str(inventory), "--selected-volume", str(selected),
                                         "--protected-volume", str(protected), "--peer-volume", str(peer)])
        custody.main()
        result = json.loads(capsys.readouterr().out)
        assert result == {"schema": "emulebb.windows-qemu-disjoint-custody/1", "status": "observed",
                          "launchAuthorized": False, "selectedDisk": 1, "protectedDisk": 2,
                          "peers": [{"pid": 200, "diskNumber": 3, "commandSha256": qemu_command_sha256(command),
                                     "declaredMediaFiles": 4}]}
    assert receipt.read_bytes() == before and lease.is_dir()


@pytest.mark.parametrize("fault", [None, "wrong-parent", "wrong-owner", "owner-exited", "guest-exited", "access-denied"])
def test_live_command_checks_parent_and_process_liveness(monkeypatch, tmp_path, fault):
    qemu = tmp_path / "qemu-system-arm.exe"
    qemu.touch()
    command = [str(qemu), "-nic", "none"]

    def process(pid):
        if fault == "access-denied":
            raise OSError("cannot inspect process")
        if pid == 100:
            return SimpleNamespace(create_time=lambda: 1.0, is_running=lambda: fault != "owner-exited",
                                   cmdline=lambda: ["python", "-m", "wrong" if fault == "wrong-owner" else
                                                    "emule_test_harness.portable_guest_replay", "armv7"])
        return SimpleNamespace(
            oneshot=nullcontext, create_time=lambda: 2.0, ppid=lambda: 99 if fault == "wrong-parent" else 100,
            exe=lambda: str(qemu), cmdline=lambda: command, is_running=lambda: fault != "guest-exited",
        )

    monkeypatch.setitem(sys.modules, "psutil", SimpleNamespace(Process=process, Error=RuntimeError))
    if fault:
        with pytest.raises(ValueError, match="same live process"):
            custody._live_command(200, 100)
    else:
        assert custody._live_command(200, 100) == (2.0, 1.0, command)
