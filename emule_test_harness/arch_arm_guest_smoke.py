"""Qualify the signed generic Arch Linux ARM rootfs in QEMU virt."""

from __future__ import annotations

import argparse
from contextlib import ExitStack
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
FULL_GUEST_TIMEOUT_SECONDS = {"kvm": 2100, "tcg": 3600}
FULL_LOCAL_TIMEOUT_SECONDS = 5400
CONSOLE_TAIL_BYTES = 256 * 1024
STAGE_MARKER = re.compile(
    rb"(?m)^arch-arm-stage: (handoff|keyring|dependencies|lifecycle|exit=[0-9]{1,3})\r?$"
)
LIFECYCLE_MARKER = re.compile(
    rb"(?m)^packageLifecycle: (authenticated REST and WebUI verified, starting direct transfer"
    rb"|retained direct transfer verified, starting parallel sources"
    rb"|[0-9]{1,2}/16 parallel (?:sources ready|fixtures published and jobs created|jobs started))\r?$"
)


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


def _qemu_command(accel: str, *, handoff: str = "handoff.ext4", handoff_format: str = "raw",
                  cpus: int = 2) -> list[str]:
    gic, cpu = ("host", "host") if accel == "kvm" else ("3", "max")
    append = (f"root=/dev/vda rootfstype=ext4 rw rootwait console=ttyAMA0,115200 systemd.show_status=error "
              f"systemd.run={GUEST_ENTRY} "
              "systemd.run_success_action=poweroff systemd.run_failure_action=poweroff")
    root_drive = "if=none,id=root,format=qcow2,file=overlay.qcow2"
    if accel == "tcg":
        # The signed backing disk is read-only and this overlay is discarded.
        # Synchronous mirror-upgrade writes on TCG can otherwise dominate the test.
        root_drive += ",cache=unsafe"
    return [
        "qemu-system-aarch64", "-machine", f"virt,accel={accel},gic-version={gic}", "-cpu", cpu,
        "-smp", str(cpus), "-m", "2048", "-nic", "none", "-no-reboot",
        "-display", "none", "-vga", "none", "-monitor", "none",
        "-serial", "file:../arch-arm-console.log", "-kernel", "Image", "-append", append,
        "-drive", root_drive, "-device", "virtio-blk-pci,drive=root",
        "-drive", f"if=none,id=handoff,format={handoff_format},file={handoff}", "-device", "virtio-blk-pci,drive=handoff",
    ]


def _guest_cpu_count(*, accel: str, local: bool) -> int:
    # WHY: match the hosted runner's available cores for the 17-process
    # transfer fixture without raising the local VM's resource allocation.
    return min(4, len(os.sched_getaffinity(0))) if accel == "tcg" and not local else 2


def _console_progress(console: Path) -> dict[str, str | None]:
    """Summarize recognized markers without retaining arbitrary console text."""
    try:
        with console.open("rb") as stream:
            end = stream.seek(0, os.SEEK_END)
            stream.seek(max(0, end - CONSOLE_TAIL_BYTES))
            tail = stream.read(CONSOLE_TAIL_BYTES)
    except FileNotFoundError:
        tail = b""
    stages = STAGE_MARKER.findall(tail)
    lifecycle = LIFECYCLE_MARKER.findall(tail)
    return {
        "lastStage": stages[-1].decode("ascii") if stages else None,
        "lastLifecycleProgress": lifecycle[-1].decode("ascii") if lifecycle else None,
    }


def _record_guest_failure(output: Path, *, console: Path, error: Exception,
                          timeout: int, cpus: int, accel: str) -> None:
    try:
        progress = _console_progress(console)
        report = {
            "status": "failed", "failureType": type(error).__name__,
            "timeoutSeconds": timeout, "guestCpus": cpus, "acceleration": accel, **progress,
        }
        (output / "arch-arm-guest-failure.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        error.add_note(f"Arch ARM guest progress: {progress}")
    except OSError as report_error:
        error.add_note(f"Arch ARM guest progress unavailable: {type(report_error).__name__}")


def _create_guest_filesystem(command: list[str], *, work: Path, staging: Path,
                             filename: str, size: str, timeout: int) -> tuple[Path, str]:
    raw = staging / filename
    subprocess.run([*command, raw.name, size], cwd=staging, check=True, timeout=timeout)
    if staging == work:
        return raw, "raw"
    # WSL's Windows drive mounts allocate raw sparse copies at logical size.
    # Build ext4 in tmpfs and write compact QCOW2 images to the VM volume.
    image = (work / filename).with_suffix(".qcow2")
    subprocess.run(["qemu-img", "convert", "-f", "raw", "-O", "qcow2", "-S", "4096",
                    str(raw), str(image)], check=True, timeout=600)
    raw.unlink()
    return image, "qcow2"


def _prepare_boot(args, work: Path, *, rootfs_parent: Path | None = None) -> str:
    rootfs = (rootfs_parent or work) / "rootfs"
    rootfs.mkdir()
    guest_script = work / "guest-entry"
    guest_script.write_text(_guest_userdata(args.release_version, args.expected_source_sha,
                                           args.expected_channel, machine="aarch64", openapi_sha256=args.openapi_sha256),
                            encoding="utf-8")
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
        base, base_format = _create_guest_filesystem(
            ["sudo", "mke2fs", "-q", "-t", "ext4", "-d", str(rootfs)],
            work=work, staging=rootfs.parent, filename="base.ext4", size="8G", timeout=180,
        )
        subprocess.run(["sudo", "chmod", "a-w", str(base)], check=True, timeout=30)
        subprocess.run(["qemu-img", "create", "-f", "qcow2", "-F", base_format,
                        "-b", str(base), "overlay.qcow2"], cwd=work, check=True, timeout=30)
    finally:
        subprocess.run(["sudo", "chown", "-hR", f"{os.getuid()}:{os.getgid()}", str(rootfs)],
                       check=True, timeout=180)
    return file_sha256(work / "Image")


def _guest_work_directory(args, output: Path) -> Path:
    if platform.system() != "Linux":
        raise RuntimeError("Arch Linux ARM guest tooling requires a Linux host.")
    local_work = args.local_tcg_work_dir
    if local_work is not None:
        if args.accel != "tcg" or os.environ.get("GITHUB_ACTIONS") == "true":
            raise RuntimeError("Local Arch rehearsals require software emulation outside GitHub Actions.")
        if local_work.is_symlink() or not local_work.is_dir():
            raise ValueError("Select an existing local VM directory.")
        return local_work.resolve(strict=True)
    if platform.machine() != "aarch64":
        raise RuntimeError("Arch Linux ARM package qualification requires a matching AArch64 Linux host.")
    return output


def _smoke(args, rootfs_receipt: dict, output_root: Path) -> None:
    if args.accel == "kvm" and not os.access("/dev/kvm", os.R_OK | os.W_OK):
        raise RuntimeError("Arch Linux ARM KVM requires access to /dev/kvm.")
    for tool in ("qemu-system-aarch64", "qemu-img", "mke2fs", "debugfs", "bsdtar", "git", "sudo"):
        if shutil.which(tool) is None:
            raise RuntimeError(f"Missing Arch Linux ARM guest host tool: {tool}")
    output = args.output_directory.resolve()
    if output == output_root or not output.is_relative_to(output_root) or args.output_directory.is_symlink():
        raise ValueError("Arch Linux ARM evidence must be a fresh folder below the output root.")
    work_dir = _guest_work_directory(args, output)
    if shutil.disk_usage(work_dir if args.local_tcg_work_dir else output_root).free < 8 * 1024**3:
        raise RuntimeError("Arch Linux ARM guest requires at least 8 GiB free.")
    package = args.release_dir / f"emulebb-rust-v{args.release_version}-linux-aarch64-arch.pkg.tar.zst"
    sbom = _verify_package_artifacts(package, args.package_sha256)
    harness = require_clean_git_source(REPO_ROOT, label="Arch Linux ARM smoke harness")
    if args.rust_repo is not None:
        rust_source = require_clean_git_source(args.rust_repo, label="Arch Linux ARM fixture source")
        if rust_source.revision != args.expected_source_sha:
            raise RuntimeError("Arch Linux ARM fixture checkout differs from the selected Rust source.")
    qemu = subprocess.check_output(["qemu-system-aarch64", "--version"], text=True, timeout=15).splitlines()[0]
    output.mkdir(parents=True)
    with tempfile.TemporaryDirectory(prefix="arch-arm-vm-", dir=work_dir) as scratch, ExitStack() as staging:
        work = Path(scratch)
        staging_root = work
        if args.local_tcg_work_dir is not None:
            # Windows filesystems hold the disk images. Linux staging preserves
            # package epoch colons, rootfs ownership, and Unix file modes.
            staging_root = Path(staging.enter_context(
                tempfile.TemporaryDirectory(prefix="arch-arm-staging-", dir="/dev/shm")
            ))
        seed = staging_root / "handoff"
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
        if args.rust_repo is not None:
            _stage_harness(args.rust_repo, seed / "rust", args.expected_source_sha, label="Staged Arch Rust fixture")
            if args.openapi_contract.is_symlink() or not args.openapi_contract.is_file():
                raise ValueError("Select an exact regular OpenAPI contract for the Arch ARM fixture.")
            contract = seed / "openapi.yaml"
            shutil.copyfile(args.openapi_contract, contract)
            if file_sha256(contract) != args.openapi_sha256:
                raise RuntimeError("Arch Linux ARM OpenAPI contract differs from the selected digest.")
        kernel_sha256 = _prepare_boot(args, work, rootfs_parent=staging_root)
        if file_sha256(args.rootfs) != rootfs_receipt["sha256"]:
            raise RuntimeError("Arch Linux ARM rootfs changed during guest preparation.")
        handoff, handoff_format = _create_guest_filesystem(
            ["mke2fs", "-q", "-t", "ext4", "-L", DISK_LABEL, "-d", str(seed)],
            work=work, staging=staging_root, filename="handoff.ext4", size="2G", timeout=120,
        )
        cpus = _guest_cpu_count(accel=args.accel, local=args.local_tcg_work_dir is not None)
        command = _qemu_command(args.accel, handoff=handoff.name, handoff_format=handoff_format, cpus=cpus)
        # Serial evidence stays below the workspace output root even when the
        # local VM disks use another filesystem.
        console = output / "arch-arm-console.log"
        command[command.index("-serial") + 1] = f"file:{console}"
        timeout = GUEST_TIMEOUT_SECONDS[args.accel]
        if args.rust_repo is not None:
            timeout = (FULL_LOCAL_TIMEOUT_SECONDS if args.local_tcg_work_dir is not None
                       else FULL_GUEST_TIMEOUT_SECONDS[args.accel])
        try:
            subprocess.run(command, cwd=work, check=True,
                           timeout=timeout, stdin=subprocess.DEVNULL)
            if handoff_format == "qcow2":
                subprocess.run(["qemu-img", "convert", "-f", "qcow2", "-O", "raw", str(handoff),
                                str(staging_root / "handoff.ext4")], check=True, timeout=600)
            if _read_guest_file(staging_root, "guest.exit").strip() != "0":
                raise RuntimeError("Arch Linux ARM package smoke failed; see arch-arm-console.log.")
            guest = json.loads(_read_guest_file(staging_root, "package-smoke.json"))
            tool_versions = _read_guest_file(staging_root, "tool-versions").splitlines()
            kernel_package = _read_guest_file(staging_root, "kernel-package").strip()
            _verify_guest_smoke(guest, asset=package.name, digest=args.package_sha256, source=args.expected_source_sha,
                                harness=harness.revision, version=args.release_version, channel=args.expected_channel,
                                machine="aarch64", full_musl=args.rust_repo is not None)
        except (OSError, subprocess.SubprocessError, RuntimeError, ValueError) as error:
            _record_guest_failure(output, console=console, error=error, timeout=timeout, cpus=cpus, accel=args.accel)
            raise
    if require_clean_git_source(REPO_ROOT, label="Arch Linux ARM smoke harness") != harness:
        raise RuntimeError("Arch Linux ARM smoke harness changed during qualification.")
    receipt = {
        "schema": "emulebb.rust.arch-arm-guest-smoke/1", "status": "passed", "environment": "full-system-guest",
        "rootfs": rootfs_receipt, "stockKernelSha256": kernel_sha256, "stockKernelPackage": kernel_package,
        "guestCpu": "aarch64", "guestCpus": cpus, "hostCpu": platform.machine(),
        "acceleration": args.accel, "network": "none",
        "qemu": qemu, "guestToolVersions": tool_versions, "stagedDependencySha256": dependencies,
        "packageSmoke": guest,
    }
    if args.local_tcg_work_dir is not None:
        receipt.update(schema="emulebb.rust.arch-arm-local-rehearsal/1", origin="local-development",
                       publicationEligible=False)
    if args.openapi_sha256 is not None:
        receipt["openapiSha256"] = args.openapi_sha256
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
    smoke.add_argument("--expected-channel", choices=("development", "candidate", "beta", "nightly", "stable"), required=True)
    smoke.add_argument("--package-sha256", required=True)
    smoke.add_argument("--dependency-cache", type=Path, required=True)
    smoke.add_argument("--rust-repo", type=Path, help="Supply the exact clean Rust checkout to exercise full transfers.")
    smoke.add_argument("--openapi-contract", type=Path, help="Pinned Tooling contract used by the full transfer fixture.")
    smoke.add_argument("--openapi-sha256", help="Independently selected SHA-256 of the fixture contract.")
    smoke.add_argument("--output-directory", type=Path, required=True)
    smoke.add_argument("--accel", choices=("kvm", "tcg"), required=True)
    smoke.add_argument("--local-tcg-work-dir", type=Path, help="Place a local software-emulated guest's disks here.")
    args = parser.parse_args()
    if args.action == "smoke" and (
        re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+(?:[.-][A-Za-z0-9]+)*", args.release_version) is None
        or re.fullmatch(r"[0-9a-f]{40}", args.expected_source_sha) is None
        or re.fullmatch(r"[0-9a-f]{64}", args.package_sha256) is None
    ):
        parser.error("Select a release version, full source revision, and independent package digest")
    if args.action == "smoke" and args.expected_channel == "development" and args.local_tcg_work_dir is None:
        parser.error("Development packages require an explicit local TCG work directory")
    if args.action == "smoke":
        if args.rust_repo is not None and (args.openapi_contract is None or args.openapi_sha256 is None
                                          or re.fullmatch(r"[0-9a-f]{64}", args.openapi_sha256) is None):
            parser.error("Full Arch ARM transfers require the pinned OpenAPI contract and digest")
        if args.rust_repo is None and (args.openapi_contract is not None or args.openapi_sha256 is not None):
            parser.error("The OpenAPI contract is used only with the full transfer fixture")
    output_root = get_workspace_output_root().resolve(strict=True)
    rootfs_receipt = _verify_rootfs(args.rootfs, args.signature, args.keyring, output_root)
    if args.action == "verify-rootfs":
        print(json.dumps(rootfs_receipt, sort_keys=True))
    else:
        _smoke(args, rootfs_receipt, output_root)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
