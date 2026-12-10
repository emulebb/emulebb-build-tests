import hashlib
import json

import pytest

from emule_test_harness.loongarch_install_proof import _pinned_bytes, prove_installed_guest


INSTALL = b"\x1b[10;3H Finishing the installation \x1b[0m\r\n[   80.0123] reboot: Power down\r\n"
DISK_BOOT = (
    rb'BdsDxe: starting Boot0042 "debian" from HD(1,GPT,86788FAD-E6B4-4937-AC08-3DADCC9C72B3,0x800,0x125000)'
    rb'/\EFI\debian\grubloongarch64.efi' + b"\r\n"
)
BOOT_LINES = (
    b"EMULEBB_LOONG64_INSTALLED_BEGIN", b"loongarch64", b"loong64", b"glibc 2.43",
    b"/dev/vda2 ext4", b"EMULEBB_LOONG64_INSTALLED_END", b"EMULEBB_LOONG64_FIXTURE_EXIT=0",
)


def _exit(serial, **changes):
    return json.dumps({
        "serialSha256": hashlib.sha256(serial).hexdigest(), "qemuExit": 0, "monitorStop": False,
        "guestPowerDown": True, **changes,
    }).encode()


def _boot(prefix=b""):
    return (
        DISK_BOOT + b"".join(prefix + line + b"\r\n" for line in BOOT_LINES)
        + b"\x1b7\x1b8\x1b]3008;end=partial\x1b]3008;end=complete\x1b\\"
        + b"[   35.138] reboot: Power down\r\n"
    )


@pytest.mark.parametrize("prefix", [b"", b"[   24.581259] loong64-proof[319]: "])
def test_loongarch_install_proof_binds_raw_serial_and_native_first_boot(prefix):
    boot = b"\x1bP+q6E616D65\x1b\\\x1b7\x1b8" + _boot(prefix)
    install_exit = _exit(INSTALL)
    boot_exit = _exit(boot)
    proof = prove_installed_guest(INSTALL, install_exit, boot, boot_exit)
    assert proof["status"] == "installed-os-serial-proof"
    assert proof["machine"] == "loongarch64" and proof["dpkgArchitecture"] == "loong64"
    assert proof["glibc"] == "glibc 2.43" and proof["rootFilesystem"] == "/dev/vda2 ext4"
    assert proof["bootSource"] == "uefi-gpt-disk"
    assert proof["installerSerialSha256"] == hashlib.sha256(INSTALL).hexdigest()
    assert proof["serialSha256"] == hashlib.sha256(boot).hexdigest()
    assert proof["installerExitSha256"] == hashlib.sha256(install_exit).hexdigest()
    assert proof["firstBootExitSha256"] == hashlib.sha256(boot_exit).hexdigest()
    assert proof["guestPowerDown"] is True and proof["qemuExit"] == 0
    assert proof["packageExecuted"] is False and proof["publicationEligible"] is False


@pytest.mark.parametrize("bad_exit", [
    {"serialSha256": "0" * 64}, {"monitorStop": True}, {"qemuExit": 1}, {"qemuExit": False}, {"guestPowerDown": False},
])
def test_loongarch_install_proof_rejects_unbound_or_unclean_host_exit(bad_exit):
    boot = _boot()
    with pytest.raises(ValueError, match="installer log lacks a matching clean QEMU exit"):
        prove_installed_guest(INSTALL, _exit(INSTALL, **bad_exit), boot, _exit(boot))
    with pytest.raises(ValueError, match="first boot log lacks a matching clean QEMU exit"):
        prove_installed_guest(INSTALL, _exit(INSTALL), boot, _exit(boot, **bad_exit))


@pytest.mark.parametrize(("old", "new"), [
    (b"loongarch64", b"aarch64"),
    (b"glibc 2.43", b"musl 1.2"),
    (b"/dev/vda2 ext4", b"/dev/vda2 xfs"),
    (b"EMULEBB_LOONG64_INSTALLED_END", b"EMULEBB_LOONG64_INSTALLED_END\nEMULEBB_LOONG64_INSTALLED_END"),
    (b"EMULEBB_LOONG64_FIXTURE_EXIT=0", b"EMULEBB_LOONG64_FIXTURE_EXIT=2"),
])
def test_loongarch_install_proof_requires_one_exact_native_root_and_guest_exit(old, new):
    boot = _boot().replace(old, new)
    with pytest.raises(ValueError, match="one exact native LoongArch GNU/ext4 proof"):
        prove_installed_guest(INSTALL, _exit(INSTALL), boot, _exit(boot))


def test_guest_poweroff_and_distinct_installer_completion_are_required():
    boot = _boot()
    incomplete = INSTALL.replace(b"Finishing the installation", b"Partitioning")
    with pytest.raises(ValueError, match="distinct completed installer"):
        prove_installed_guest(incomplete, _exit(incomplete), boot, _exit(boot))
    boot = boot.replace(b"Power down", b"Kernel panic")
    with pytest.raises(ValueError, match="guest power-off"):
        prove_installed_guest(INSTALL, _exit(INSTALL), boot, _exit(boot))


def test_first_boot_rejects_raw_kernel_and_requires_uefi_disk_selection():
    boot = _boot()
    for malformed in (boot.removeprefix(DISK_BOOT), b"QemuLoadKernelImage: command line: initrd=initrd\n" + boot):
        with pytest.raises(ValueError, match="UEFI boot from the installed GPT disk"):
            prove_installed_guest(INSTALL, _exit(INSTALL), malformed, _exit(malformed))


def test_loongarch_install_proof_checks_input_pins_and_size(tmp_path):
    path = tmp_path / "serial.log"
    path.write_bytes(INSTALL)
    sha = hashlib.sha256(INSTALL).hexdigest()
    assert _pinned_bytes([str(path), sha], len(INSTALL)) == INSTALL
    with pytest.raises(ValueError, match="expected SHA-256"):
        _pinned_bytes([str(path), "0" * 64], len(INSTALL))
    with pytest.raises(ValueError, match="exceeds its size limit"):
        _pinned_bytes([str(path), sha], len(INSTALL) - 1)
