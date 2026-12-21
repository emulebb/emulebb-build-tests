from argparse import Namespace
import hashlib
import json
from pathlib import Path
import subprocess

import pytest

from emule_test_harness import loongarch_install_guest as guest
from emule_test_harness import portable_guest_replay
from emule_test_harness.portable_guest_replay import Input


def _pin(path):
    return Input(path, hashlib.sha256(path.read_bytes()).hexdigest())


@pytest.fixture
def staged(tmp_path):
    (tmp_path / "installer.iso").write_bytes(b"installer")
    (tmp_path / "vmlinuz").write_bytes(b"kernel")
    (tmp_path / "installer-initrd.gz").write_bytes(b"initrd")
    receipt = tmp_path / "media.json"
    media = {
        "schema": "emulebb.rust.loongarch-installer-media/1",
        "status": "verified-offline-installer-media", "installerFilename": guest.INSTALLER,
        "installerSha256": _pin(tmp_path / "installer.iso").digest,
        "signer": guest.SIGNER,
        "signedManifestSha256": "1" * 64,
        "signatureSha256": "2" * 64,
        "keyringSha256": "3" * 64,
        "originalInitrdSha256": "4" * 64,
        "configurationSha256": "5" * 64,
        "configurationFiles": {name: digest for name, (_mode, digest) in guest.INPUTS.items()},
        "kernel": {"file": "vmlinuz", "sha256": _pin(tmp_path / "vmlinuz").digest},
        "initrd": {"file": "installer-initrd.gz", "sha256": _pin(tmp_path / "installer-initrd.gz").digest},
        "targetDisk": "/dev/vda", "mediaNetwork": "none", "kernelAppend": guest.KERNEL_APPEND,
        "runtimeExecuted": False, "publicationEligible": False,
    }
    receipt.write_text(json.dumps(media), encoding="utf-8")
    return media, receipt


def test_admit_media_checks_exact_staged_bytes_and_command_modes(tmp_path, staged):
    _, receipt = staged
    iso = tmp_path / "installer.iso"
    media = guest._admit_media(tmp_path, iso, _pin(receipt))
    tools = {"qemu": Path("/usr/bin/qemu-system-loongarch64"), "firmware": tmp_path / "loong,firmware.fd"}
    disk, nvram, serial = (tmp_path / name for name in ("guest.qcow2", "vars.fd", "guest.log"))
    install = guest._command(tools, disk, nvram, serial, media)
    first_boot = guest._command(tools, disk, nvram, serial)
    for command in (install, first_boot):
        assert command[command.index("-nic") + 1] == "none"
        assert command[command.index("-m") + 1] == ("1536" if command is install else "1024")
        assert any("loong,,firmware.fd" in arg for arg in command)
        assert any(f"file={disk}" in arg for arg in command)
        assert any(f"file={nvram}" in arg for arg in command)
    for flag in ("-kernel", "-initrd", "-append"):
        assert flag in install
        assert flag not in first_boot
    assert any(f"file={iso}" in arg and "readonly=on" in arg for arg in install)
    assert all("cdrom" not in arg for arg in first_boot)
    (tmp_path / "installer-initrd.gz").write_bytes(b"changed")
    with pytest.raises(ValueError, match="expected SHA-256"):
        guest._admit_media(tmp_path, iso, _pin(receipt))


@pytest.mark.parametrize("change", [
    {"installerFilename": "unverified.iso"},
    {"signer": "C" * 40},
    {"configurationFiles": {}},
    {"signedManifestSha256": None},
    {"mediaNetwork": "user"},
    {"runtimeExecuted": True},
    {"kernelAppend": "init=/bin/sh"},
    {"kernel": {"file": "../vmlinuz", "sha256": "0" * 64}},
])
def test_media_receipt_rejects_unapproved_roles(tmp_path, staged, change):
    media, receipt = staged
    receipt.write_text(json.dumps({**media, **change}), encoding="utf-8")
    with pytest.raises(ValueError):
        guest._admit_media(tmp_path, tmp_path / "installer.iso", _pin(receipt))


@pytest.mark.parametrize("stop", ["power-down", "interrupt", "unresponsive-monitor", "host-error"])
def test_boot_waits_without_a_clock_and_cleans_up_on_interrupt(tmp_path, monkeypatch, stop):
    calls = []

    class Process:
        pid = 123
        returncode = None

        def __enter__(self):
            return self

        def __exit__(self, *args):
            pass

        def wait(self, *, timeout):
            calls.append(("wait", timeout))
            assert timeout == 15 and self.returncode == -1

        def communicate(self, command, *, timeout):
            assert command == b"quit\n" and timeout == 15
            calls.append(("quit", timeout))
            if stop == "unresponsive-monitor":
                raise subprocess.TimeoutExpired("qemu", timeout)
            self.returncode = 0

        def kill(self):
            calls.append(("kill", None))
            self.returncode = -1

        def poll(self):
            return self.returncode

    process = Process()

    def pause(seconds):
        calls.append(("poll", seconds))
        if stop == "host-error":
            raise OSError("host interrupted")
        if stop != "power-down":
            raise KeyboardInterrupt()
        if len(calls) == 2:
            (tmp_path / "install-serial.log").write_bytes(b"Finishing the installation\n[  80.00] reboot: Power down\n")
            process.returncode = 0

    monkeypatch.setattr(portable_guest_replay, "sleep", pause)
    monkeypatch.setattr(guest.subprocess, "Popen", lambda *args, **kwargs: process)
    tools = {"qemu": tmp_path / "qemu", "firmware": tmp_path / "firmware.fd"}
    args = ("install", tools, tmp_path / "disk", tmp_path / "vars", tmp_path)
    if stop == "power-down":
        _, exit_record = guest._boot(*args)
        evidence = json.loads(exit_record)
        assert evidence["monitorStop"] is False and evidence["qemuExit"] == 0 and evidence["guestPowerDown"]
        assert calls == [("poll", 1), ("poll", 1)]
    else:
        with pytest.raises(OSError if stop == "host-error" else KeyboardInterrupt):
            guest._boot(*args)
        expected = [("poll", 1), ("quit", 15)]
        if stop == "unresponsive-monitor":
            expected.extend([("kill", None), ("wait", 15)])
        assert calls == expected
        assert not (tmp_path / "install-exit.json").exists()
    assert json.loads((tmp_path / "install-process.json").read_bytes())["deadlineSeconds"] is None


def test_run_requires_clean_install_before_boot_and_binds_disk_proof(tmp_path, monkeypatch, staged):
    _, receipt_path = staged
    media_receipt = _pin(receipt_path)
    media = guest._admit_media(tmp_path, tmp_path / "installer.iso", media_receipt)
    vars_template = tmp_path / "template.fd"
    vars_template.write_bytes(b"uefi template")
    host = {"tools": {
        "qemu_img": {"path": str(tmp_path / "qemu-img"), "sha256": "0" * 64},
        "firmware_vars": {"path": str(vars_template), "sha256": _pin(vars_template).digest},
    }}
    install = b"Finishing the installation\n[   80.0123] reboot: Power down\n"
    first_boot = (
        b'BdsDxe: starting Boot0042 "debian" from HD(1,GPT,86788FAD-E6B4-4937-AC08-3DADCC9C72B3,0x800,0x125000)'
        b'/\\EFI\\debian\\grubloongarch64.efi\n'
        b"EMULEBB_LOONG64_INSTALLED_BEGIN\nloongarch64\nloong64\nglibc 2.43\n/dev/vda2 ext4\n"
        b"EMULEBB_LOONG64_INSTALLED_END\nEMULEBB_LOONG64_FIXTURE_EXIT=0\n[   35.138] reboot: Power down\n"
    )
    phases = []
    failed_install = True

    def boot(phase, tools, disk, nvram, output, pinned_media=None):
        phases.append(phase)
        assert (pinned_media == media) if phase == "install" else (pinned_media is None)
        console = install if phase == "install" else first_boot
        return console, json.dumps({
            "serialSha256": hashlib.sha256(console).hexdigest(), "guestPowerDown": True,
            "qemuExit": int(failed_install), "monitorStop": False,
        }).encode()

    def create_disk(command, **kwargs):
        assert kwargs["check"] and command[-1] == str(guest.DISK_BYTES)
        Path(command[-2]).write_bytes(b"qcow2 image")

    monkeypatch.setattr(guest, "_boot", boot)
    monkeypatch.setattr(guest.subprocess, "run", create_disk)
    monkeypatch.setattr(guest, "_disk_check", lambda _tool, _disk: {"check-errors": 0})
    monkeypatch.setattr(guest, "_checked_chain", lambda _tool, _pins, roots: {roots[0]: guest.DISK_BYTES})
    args = Namespace(work_dir=tmp_path / "failed-work", output_dir=tmp_path / "failed-output")
    with pytest.raises(ValueError, match="installer log lacks a matching clean QEMU exit"):
        guest._run(args, media, media_receipt, host)
    assert phases == ["install"]
    assert not (args.output_dir / "installed-proof.json").exists()

    failed_install = False
    args = Namespace(work_dir=tmp_path / "work", output_dir=tmp_path / "output")
    guest._run(args, media, media_receipt, host)
    proof = json.loads((args.output_dir / "installed-proof.json").read_bytes())
    assert phases == ["install", "install", "first-boot"]
    assert proof["bootSource"] == "uefi-gpt-disk" and proof["status"] == "installed-os-serial-proof"
    assert proof["baseDiskSha256"] == _pin(args.work_dir / "guest.qcow2").digest
    assert proof["baseVarsSha256"] == _pin(args.work_dir / "vars.fd").digest
    assert proof["mediaReceiptSha256"] == media_receipt.digest
    assert proof["packageExecuted"] is False and proof["publicationEligible"] is False
