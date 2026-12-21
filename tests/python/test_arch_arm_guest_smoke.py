"""Check official rootfs custody and fail-closed ARM direct-boot assumptions."""

import gzip
import json
from pathlib import Path
import subprocess
from types import SimpleNamespace

import pytest

from emule_test_harness import arch_arm_guest_smoke as arm
from emule_test_harness import arch_guest_smoke as arch
from emule_test_harness.script_modules import load_script_module


@pytest.mark.parametrize("fault", [None, "magic", "missing-config", "loadable-driver"])
def test_stock_kernel_requires_embedded_built_in_virt_drivers(tmp_path, fault):
    image = tmp_path / "Image"
    config = set(arm.KERNEL_CONFIG)
    if fault == "loadable-driver":
        config.remove("CONFIG_VIRTIO_BLK=y")
        config.add("CONFIG_VIRTIO_BLK=m")
    header = bytearray(64)
    header[56:60] = b"ARMd" if fault != "magic" else b"AMDd"
    blob = b"IKCFG_ST" + gzip.compress("\n".join(sorted(config)).encode()) + b"IKCFG_ED"
    image.write_bytes(header + (b"" if fault == "missing-config" else blob))
    if fault:
        with pytest.raises(RuntimeError, match="Stock ARM64"):
            arm._verify_stock_kernel(image)
    else:
        arm._verify_stock_kernel(image)


@pytest.mark.parametrize("fault", [None, "signature", "keyring", "signer", "changed"])
def test_rootfs_verification_binds_independent_trust_and_exact_bytes(tmp_path, monkeypatch, fault):
    root = tmp_path / arm.ROOTFS
    root.write_bytes(b"original archive")
    signature = tmp_path / "signature"
    signature.write_bytes(b"detached signature")
    ring = tmp_path / "keyring"
    ring.write_bytes(b"publisher keyring")
    monkeypatch.setattr(arm, "ROOTFS_BYTES", root.stat().st_size)
    monkeypatch.setattr(arm, "SIGNATURE_SHA256", arm.file_sha256(signature))
    monkeypatch.setattr(arm, "KEYRING_SHA256", arm.file_sha256(ring))
    calls = []

    def dearmor(command, *, check, timeout):
        calls.append(command[0])
        assert check and timeout == 30
        home = Path(command[command.index("--homedir") + 1])
        assert home.parent == tmp_path
        assert command == ["gpg", "--batch", "--no-options", "--homedir", str(home), "--dearmor",
                           "--output", str(home / "archlinuxarm.gpg"), str(ring.resolve())]
        (home / "archlinuxarm.gpg").write_bytes(b"dearmored publisher keyring")

    def gpgv(command, **_):
        calls.append(command[0])
        binary_ring = Path(command[command.index("--keyring") + 1])
        assert binary_ring.read_bytes() == b"dearmored publisher keyring"
        if fault == "changed":
            root.write_bytes(b"changed archive ")
        signer = "F" * 40 if fault == "signer" else arm.SIGNER
        return f"[GNUPG:] VALIDSIG {signer} 2026-08-05 0\n"

    monkeypatch.setattr(arm.subprocess, "run", dearmor)
    monkeypatch.setattr(arm.subprocess, "check_output", gpgv)
    if fault == "signature":
        signature.write_bytes(b"untrusted")
    elif fault == "keyring":
        ring.write_bytes(b"untrusted")
    if fault:
        with pytest.raises((ValueError, RuntimeError), match="publisher verification|official keyring"):
            arm._verify_rootfs(root, signature, ring, tmp_path)
        assert calls == (["gpg", "gpgv"] if fault in {"signer", "changed"} else [])
    else:
        receipt = arm._verify_rootfs(root, signature, ring, tmp_path)
        assert calls == ["gpg", "gpgv"]
        assert receipt["sha256"] == arm.file_sha256(root)
        assert receipt["signer"] == arm.SIGNER


@pytest.mark.parametrize("accel", ["kvm", "tcg"])
def test_arm_qemu_isolated_virt_with_original_kernel_and_separate_evidence(accel):
    command = arm._qemu_command(accel)
    guard = "host" if accel == "kvm" else "3"
    assert f"virt,accel={accel},gic-version={guard}" in command
    assert command[command.index("-nic") + 1] == "none"
    assert command[command.index("-kernel") + 1] == "Image"
    assert "-initrd" not in command
    assert f"systemd.run={arm.GUEST_ENTRY}" in command[command.index("-append") + 1]
    assert "systemd.show_status=error" in command[command.index("-append") + 1]
    assert "if=none,id=handoff,format=raw,file=handoff.ext4" in command
    overlay = next(argument for argument in command if "file=overlay.qcow2" in argument)
    assert ("cache=unsafe" in overlay) is (accel == "tcg")


def test_arm_qemu_local_handoff_uses_qcow2():
    command = arm._qemu_command("tcg", handoff="handoff.qcow2", handoff_format="qcow2")
    assert "if=none,id=handoff,format=qcow2,file=handoff.qcow2" in command
    assert command[command.index("-nic") + 1] == "none"


@pytest.mark.parametrize("host_cpus,guest_cpus", [(2, 2), (4, 4), (8, 4)])
def test_hosted_tcg_guest_cpus_follow_host_affinity(monkeypatch, host_cpus, guest_cpus):
    monkeypatch.setattr(arm.os, "sched_getaffinity", lambda _: set(range(host_cpus)), raising=False)
    cpus = arm._guest_cpu_count(accel="tcg", local=False)
    assert cpus == guest_cpus
    command = arm._qemu_command("tcg", cpus=cpus)
    assert command[command.index("-smp") + 1] == str(guest_cpus)
    assert arm._guest_cpu_count(accel="tcg", local=True) == 2
    assert arm._guest_cpu_count(accel="kvm", local=False) == 2


@pytest.mark.parametrize("mode", ["raw", "qcow2", "failed"])
def test_guest_filesystem_retains_raw_until_checked_conversion(tmp_path, monkeypatch, mode):
    work = tmp_path / "work"
    work.mkdir()
    staging = work if mode == "raw" else tmp_path
    raw = staging / "handoff.ext4"
    image = work / "handoff.qcow2"
    calls = []

    def run(command, *, check, cwd=None):
        assert check
        calls.append(command[0])
        if command[0] == "mke2fs":
            assert cwd == staging and command[-2:] == [raw.name, "2G"]
            raw.touch()
        else:
            assert command[:2] == ["qemu-img", "convert"]
            assert command[-2:] == [str(raw), str(image)] and raw.is_file()
            if mode == "failed":
                raise subprocess.CalledProcessError(1, command)
            image.touch()

    monkeypatch.setattr(arm.subprocess, "run", run)

    def create():
        return arm._create_guest_filesystem(["mke2fs"], work=work, staging=staging, filename=raw.name, size="2G")

    if mode == "failed":
        with pytest.raises(subprocess.CalledProcessError):
            create()
    else:
        assert create() == (raw if mode == "raw" else image, mode)
    assert raw.exists() == (mode != "qcow2")
    assert calls == (["mke2fs"] if mode == "raw" else ["mke2fs", "qemu-img"])


@pytest.mark.parametrize(("error", "timeout"), [
    (subprocess.CalledProcessError(1, "qemu-system-aarch64"), None),
    (subprocess.TimeoutExpired("debugfs", 30), 30),
])
def test_arm_failure_evidence_records_only_bounded_stage_markers(tmp_path, error, timeout):
    console = tmp_path / "arch-arm-console.log"
    console.write_bytes(
        b"arch-arm-stage: handoff\n"
        + b"." * arm.CONSOLE_TAIL_BYTES
        + b"\narch-arm-stage: lifecycle\r\n"
        + b"packageLifecycle: 16/16 parallel sources ready\r\n"
        + b"arch-arm-stage: raw guest text\r\n"
    )
    arm._record_guest_failure(tmp_path, console=console, error=error, cpus=4, accel="tcg")
    assert json.loads((tmp_path / "arch-arm-guest-failure.json").read_text()) == {
        "status": "failed", "failureType": type(error).__name__, "timeoutSeconds": timeout,
        "guestCpus": 4, "acceleration": "tcg",
        "lastStage": "lifecycle", "lastLifecycleProgress": "16/16 parallel sources ready",
    }


def test_arm_guest_uses_actual_distro_and_vendor_pacman_keyring():
    package_smoke = load_script_module("smoke_rust_release_package", "smoke-rust-release-package.py")
    assert package_smoke._musl_guest_id("arch", "x86_64") == "arch"
    assert package_smoke._musl_guest_id("arch", "aarch64") == "archarm"
    assert package_smoke._musl_guest_id("alpine", "aarch64") == "alpine"
    script = arch._guest_userdata("0.1.0-beta.2", "a" * 40, "beta", machine="aarch64")
    assert "--platform ARM64 --linux-install arch" in script
    assert "pacman-key --populate archlinuxarm" in script
    assert "SigLevel = Required DatabaseOptional" in script
    assert "IgnorePkg = linux-aarch64 linux-firmware linux-firmware-*" in script
    assert 'ln -s /dev/null "$hooks/90-mkinitcpio-install.hook"' in script
    assert 'test "$(boot_packages)" = "$(cat /tmp/arch-smoke-boot-packages)"' in script
    assert "file://$data/dependencies" in script
    assert "-Syu --needed --noconfirm --noprogressbar python git binutils ca-certificates" in script
    assert "pacman -Q linux-aarch64" in script
    assert "stage dependencies" in script and "stage lifecycle" in script
    assert 'stage "exit=$status"' in script
    assert "90-mkinitcpio-install.hook" not in arch._guest_userdata("0.1.0-beta.2", "a" * 40, "beta")


def test_full_arm_guest_supplies_exact_rust_and_an_isolated_peer_route():
    contract_sha = "b" * 64
    script = arch._guest_userdata("0.1.0-beta.2", "a" * 40, "beta", machine="aarch64", openapi_sha256=contract_sha)
    assert 'EMULEBB_REST_OPENAPI_CONTRACT_PATH="$data/openapi.yaml"' in script
    assert f"{contract_sha} " in script and "sha256sum --check --strict" in script
    assert "--full-installed-musl --rust-repo /mnt/EMULEBBPROOF/rust" in script
    assert 'GIT_CONFIG_VALUE_1="$data/rust"' in script
    assert "ip addr add 192.0.2.2/24 dev qa0" in script
    assert 'test -z "$(ip route show default)"' in script
    assert "python-psutil python-yaml python-jsonschema" in script


def test_local_tcg_is_explicit_and_stays_outside_hosted_qualification(tmp_path, monkeypatch):
    monkeypatch.setattr(arm.platform, "system", lambda: "Linux")
    monkeypatch.setattr(arm.platform, "machine", lambda: "x86_64")
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)
    args = SimpleNamespace(accel="tcg", local_tcg_work_dir=None)
    with pytest.raises(RuntimeError, match="matching AArch64"):
        arm._guest_work_directory(args, tmp_path)
    args.local_tcg_work_dir = tmp_path
    assert arm._guest_work_directory(args, tmp_path) == tmp_path
    args.accel = "kvm"
    with pytest.raises(RuntimeError, match="software emulation"):
        arm._guest_work_directory(args, tmp_path)
    args.accel = "tcg"
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    with pytest.raises(RuntimeError, match="outside GitHub Actions"):
        arm._guest_work_directory(args, tmp_path)
