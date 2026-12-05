"""Qualify the signed generic Arch Linux ARM rootfs in QEMU virt."""

from __future__ import annotations

import argparse
import gzip
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import tempfile

from .arch_guest_smoke import (
    DISK_LABEL, REPO_ROOT, _guest_userdata, _read_guest_file, _stage_dependencies,
    _stage_harness, _verify_guest_smoke, _verify_package_artifacts,
)
from .build_provenance import require_clean_git_source
from .paths import get_workspace_output_root
from .rust_local_ed2k import file_sha256


ROOTFS = "ArchLinuxARM-aarch64-latest.tar.gz"
ROOTFS_BYTES = 829367415
ROOTFS_URL = f"https://ca.us.mirror.archlinuxarm.org/os/{ROOTFS}"
SIGNATURE_SHA256 = "0157d8cd6261c85205931c766b754d6d56112b28800666fb64add1de192ebe11"
KEYRING_REVISION = "91e6b11698f8df66042d56aaa56fbe9c9263847d"
KEYRING_SHA256 = "50a08f82ce3cd524a552da4bfa37f3e04b2c9da468e2fce5783474b58a34c518"
SIGNER = "68B3537F39A313B3E574D06777193F152BDBE6A6"
GUEST_ENTRY = "/usr/local/libexec/emulebb-arch-arm-smoke"
KERNEL_CONFIG = {
    "CONFIG_PCI_HOST_GENERIC=y", "CONFIG_VIRTIO_BLK=y", "CONFIG_VIRTIO_PCI=y",
    "CONFIG_EXT4_FS=y", "CONFIG_SERIAL_AMBA_PL011_CONSOLE=y",
    "CONFIG_DEVTMPFS_MOUNT=y", "CONFIG_ARM_GIC_V3=y", "CONFIG_ARM_PSCI_FW=y",
}
GUEST_TIMEOUT_SECONDS = {"kvm": 720, "tcg": 2400}


def _verify_rootfs(rootfs: Path, signature: Path, keyring: Path, output: Path) -> dict:
    """Require the specific publisher signature independently of the rolling URL."""
    for path, digest in ((signature, SIGNATURE_SHA256), (keyring, KEYRING_SHA256)):
        if path.is_symlink() or not path.is_file() or file_sha256(path) != digest:
            raise ValueError("Arch Linux ARM signature or official keyring differs from its pin.")
    if rootfs.is_symlink() or not rootfs.is_file() or rootfs.stat().st_size != ROOTFS_BYTES:
        raise ValueError("Arch Linux ARM generic rootfs differs from the observed publisher snapshot.")
    digest = file_sha256(rootfs)
    with tempfile.TemporaryDirectory(prefix="alarm-gpg-", dir=output) as home:
        # The pinned publisher keyring is ASCII armored despite its filename.
        binary_keyring = Path(home) / "archlinuxarm.gpg"
        subprocess.run([
            "gpg", "--batch", "--no-options", "--homedir", home, "--dearmor",
            "--output", str(binary_keyring), str(keyring.resolve()),
        ], check=True, timeout=30)
        status = subprocess.check_output([
            "gpgv", "--homedir", home, "--keyring", str(binary_keyring), "--status-fd", "1",
            str(signature.resolve()), str(rootfs.resolve()),
        ], text=True, timeout=120)
    signers = [line.split()[2] for line in status.splitlines() if line.startswith("[GNUPG:] VALIDSIG ")]
    if signers != [SIGNER] or file_sha256(rootfs) != digest:
        raise RuntimeError("Arch Linux ARM publisher verification did not bind the retained rootfs.")
    return {"url": ROOTFS_URL, "sha256": digest, "signer": SIGNER, "keyringRevision": KEYRING_REVISION,
            "keyringSha256": KEYRING_SHA256, "signatureSha256": SIGNATURE_SHA256, "sizeBytes": ROOTFS_BYTES}


def _verify_stock_kernel(image: Path) -> None:
    # WHY: direct boot without initramfs is valid only when the signed stock
    # Image demonstrably contains its own PCI, VirtIO, ext4 and serial drivers.
    if image.is_symlink() or not image.is_file() or image.stat().st_size > 128 * 1024**2:
        raise RuntimeError("Generic Arch Linux ARM requires a regular stock /boot/Image.")
    raw = image.read_bytes()
    start = raw.find(b"IKCFG_ST\x1f\x8b")
    end = raw.find(b"IKCFG_ED", start + 8)
    if raw[56:60] != b"ARMd" or start < 0 or end < 0:
        raise RuntimeError("Stock ARM64 Image does not expose a verifiable direct-boot kernel config.")
    try:
        kernel_config = gzip.decompress(raw[start + 8:end]).decode("ascii")
    except (ValueError, OSError, EOFError) as error:
        raise RuntimeError("Stock ARM64 kernel configuration could not be decoded.") from error
    if not KERNEL_CONFIG.issubset(kernel_config.splitlines()):
        raise RuntimeError("Stock ARM64 Image does not have the built-in drivers required for direct virt boot.")


def _qemu_command(accel: str) -> list[str]:
    gic, cpu = ("host", "host") if accel == "kvm" else ("3", "max")
    append = (f"root=/dev/vda rootfstype=ext4 rw rootwait console=ttyAMA0,115200 systemd.run={GUEST_ENTRY} "
              "systemd.run_success_action=poweroff systemd.run_failure_action=poweroff")
    root_drive = "if=none,id=root,format=qcow2,file=overlay.qcow2"
    if accel == "tcg":
        # The signed backing disk is read-only and this overlay is discarded.
        # Synchronous mirror-upgrade writes on TCG can otherwise dominate the test.
        root_drive += ",cache=unsafe"
    return [
        "qemu-system-aarch64", "-machine", f"virt,accel={accel},gic-version={gic}", "-cpu", cpu,
        "-smp", "2", "-m", "2048", "-nic", "none", "-no-reboot", "-display", "none", "-monitor", "none",
        "-serial", "file:../arch-arm-console.log", "-kernel", "Image", "-append", append,
        "-drive", root_drive, "-device", "virtio-blk-pci,drive=root",
        "-drive", "if=none,id=handoff,format=raw,file=handoff.ext4", "-device", "virtio-blk-pci,drive=handoff",
    ]


def _prepare_boot(args, work: Path) -> str:
    rootfs = work / "rootfs"
    rootfs.mkdir()
    guest_script = work / "guest-entry"
    guest_script.write_text(_guest_userdata(args.release_version, args.expected_source_sha,
                                          args.expected_channel, machine="aarch64"), encoding="utf-8")
    try:
        subprocess.run(["sudo", "bsdtar", "-xpf", str(args.rootfs.resolve()), "-C", str(rootfs)],
                       check=True, timeout=180)
        release = rootfs / "usr/lib/os-release"
        generator = rootfs / "usr/lib/systemd/system-generators/systemd-run-generator"
        if (not release.is_file() or "ID=archarm" not in release.read_text(encoding="utf-8").splitlines()
                or not generator.is_file()):
            raise RuntimeError("Generic rootfs does not supply the expected Arch Linux ARM systemd boot contract.")
        kernel = rootfs / "boot/Image"
        _verify_stock_kernel(kernel)
        shutil.copyfile(kernel, work / "Image")
        subprocess.run(["sudo", "install", "-D", "-m", "0755", str(guest_script),
                        str(rootfs / GUEST_ENTRY.lstrip("/"))], check=True, timeout=30)
        subprocess.run(["sudo", "mke2fs", "-q", "-t", "ext4", "-d", str(rootfs), "base.ext4", "8G"],
                       cwd=work, check=True, timeout=180)
        subprocess.run(["sudo", "chmod", "a-w", str(work / "base.ext4")], check=True, timeout=30)
        subprocess.run(["qemu-img", "create", "-f", "qcow2", "-F", "raw",
                        "-b", str(work / "base.ext4"), "overlay.qcow2"], cwd=work, check=True, timeout=30)
    finally:
        subprocess.run(["sudo", "chown", "-hR", f"{os.getuid()}:{os.getgid()}", str(rootfs)],
                       check=True, timeout=180)
    return file_sha256(work / "Image")


def _smoke(args, rootfs_receipt: dict, output_root: Path) -> None:
    if platform.system() != "Linux" or platform.machine() != "aarch64":
        raise RuntimeError("Arch Linux ARM package qualification requires a matching AArch64 Linux host.")
    if args.accel == "kvm" and not os.access("/dev/kvm", os.R_OK | os.W_OK):
        raise RuntimeError("Arch Linux ARM KVM requires access to /dev/kvm.")
    for tool in ("qemu-system-aarch64", "qemu-img", "mke2fs", "debugfs", "bsdtar", "git", "sudo"):
        if shutil.which(tool) is None:
            raise RuntimeError(f"Missing Arch Linux ARM guest host tool: {tool}")
    output = args.output_directory.resolve()
    if output == output_root or not output.is_relative_to(output_root) or args.output_directory.is_symlink():
        raise ValueError("Arch Linux ARM evidence must be a fresh folder below the output root.")
    if shutil.disk_usage(output_root).free < 8 * 1024**3:
        raise RuntimeError("Arch Linux ARM guest requires at least 8 GiB free.")
    package = args.release_dir / f"emulebb-rust-v{args.release_version}-linux-aarch64-arch.pkg.tar.zst"
    sbom = _verify_package_artifacts(package, args.package_sha256)
    harness = require_clean_git_source(REPO_ROOT, label="Arch Linux ARM smoke harness")
    qemu = subprocess.check_output(["qemu-system-aarch64", "--version"], text=True, timeout=15).splitlines()[0]
    output.mkdir(parents=True)
    with tempfile.TemporaryDirectory(prefix="arch-arm-vm-", dir=output) as scratch:
        work = Path(scratch)
        seed = work / "handoff"
        candidate = seed / "candidate"
        candidate.mkdir(parents=True)
        for path in (package, package.with_name(package.name + ".manifest.json"), sbom):
            shutil.copyfile(path, candidate / path.name)
        _verify_package_artifacts(candidate / package.name, args.package_sha256)
        dependencies = _stage_dependencies(args.dependency_cache, seed / "dependencies",
                                           extensions=(".pkg.tar.xz", ".pkg.tar.zst"))
        index = args.dependency_cache / "emulebb-smoke.db.tar.gz"
        if index.is_symlink() or not index.is_file() or not index.stat().st_size:
            raise ValueError("Arch Linux ARM needs the frozen offline upgrade repository index.")
        shutil.copyfile(index, seed / "dependencies/emulebb-smoke.db")
        dependencies["emulebb-smoke.db"] = file_sha256(seed / "dependencies/emulebb-smoke.db")
        _stage_harness(REPO_ROOT, seed / "harness", harness.revision)
        kernel_sha256 = _prepare_boot(args, work)
        if file_sha256(args.rootfs) != rootfs_receipt["sha256"]:
            raise RuntimeError("Arch Linux ARM rootfs changed during guest preparation.")
        subprocess.run(["mke2fs", "-q", "-t", "ext4", "-L", DISK_LABEL, "-d", "handoff", "handoff.ext4", "2G"],
                       cwd=work, check=True, timeout=120)
        subprocess.run(_qemu_command(args.accel), cwd=work, check=True,
                       timeout=GUEST_TIMEOUT_SECONDS[args.accel], stdin=subprocess.DEVNULL)
        if _read_guest_file(work, "guest.exit").strip() != "0":
            raise RuntimeError("Arch Linux ARM package smoke failed; see arch-arm-console.log.")
        guest = json.loads(_read_guest_file(work, "package-smoke.json"))
        tool_versions = _read_guest_file(work, "tool-versions").splitlines()
        kernel_package = _read_guest_file(work, "kernel-package").strip()
        _verify_guest_smoke(guest, asset=package.name, digest=args.package_sha256, source=args.expected_source_sha,
                            harness=harness.revision, version=args.release_version, channel=args.expected_channel,
                            machine="aarch64")
    if require_clean_git_source(REPO_ROOT, label="Arch Linux ARM smoke harness") != harness:
        raise RuntimeError("Arch Linux ARM smoke harness changed during qualification.")
    receipt = {
        "schema": "emulebb.rust.arch-arm-guest-smoke/1", "status": "passed", "environment": "full-system-guest",
        "rootfs": rootfs_receipt, "stockKernelSha256": kernel_sha256, "stockKernelPackage": kernel_package,
        "guestCpu": "aarch64", "hostCpu": platform.machine(), "acceleration": args.accel, "network": "none",
        "qemu": qemu, "guestToolVersions": tool_versions, "stagedDependencySha256": dependencies,
        "packageSmoke": guest,
    }
    (output / "arch-arm-guest-smoke.json").write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n",
                                                     encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rootfs", type=Path, required=True)
    parser.add_argument("--signature", type=Path, required=True)
    parser.add_argument("--keyring", type=Path, required=True)
    actions = parser.add_subparsers(dest="action", required=True)
    actions.add_parser("verify-rootfs", help="Print verification and digest before keeping or importing the rootfs.")
    smoke = actions.add_parser("smoke", help="Run native ARM64 package qualification.")
    smoke.add_argument("--release-dir", type=Path, required=True)
    smoke.add_argument("--release-version", required=True)
    smoke.add_argument("--expected-source-sha", required=True)
    smoke.add_argument("--expected-channel", choices=("candidate", "beta", "nightly"), required=True)
    smoke.add_argument("--package-sha256", required=True)
    smoke.add_argument("--dependency-cache", type=Path, required=True)
    smoke.add_argument("--output-directory", type=Path, required=True)
    smoke.add_argument("--accel", choices=("kvm", "tcg"), required=True)
    args = parser.parse_args()
    if args.action == "smoke" and (
        re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+(?:[.-][A-Za-z0-9]+)*", args.release_version) is None
        or re.fullmatch(r"[0-9a-f]{40}", args.expected_source_sha) is None
        or re.fullmatch(r"[0-9a-f]{64}", args.package_sha256) is None
    ):
        parser.error("Select a release version, full source revision, and independent package digest")
    output_root = get_workspace_output_root().resolve(strict=True)
    rootfs_receipt = _verify_rootfs(args.rootfs, args.signature, args.keyring, output_root)
    if args.action == "verify-rootfs":
        print(json.dumps(rootfs_receipt, sort_keys=True))
    else:
        _smoke(args, rootfs_receipt, output_root)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
