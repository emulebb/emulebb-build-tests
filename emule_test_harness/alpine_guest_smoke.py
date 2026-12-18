"""Run the installed Alpine APK smoke in an exact offline full-system guest."""

from __future__ import annotations

import argparse
import io
import json
import os
from pathlib import Path
import platform
import re
import shlex
import shutil
import subprocess
import tarfile
import tempfile

from .arch_guest_smoke import DISK_LABEL, _read_guest_file, _stage_harness
from .build_provenance import require_clean_git_source
from .paths import get_workspace_output_root
from .rust_local_ed2k import file_sha256


ALPINE_RELEASE = "3.24.4"
IMAGE_SHA256 = {
    "x86_64": "157d353f8e54252cad2d9812a0d56bb7fa2231fc154a110e1d180d7480ef8b4f",
    "aarch64": "cf88d8ba67389d20d9ed307366b52e487c15d7d3ee3233b62b95f709daa1d430",
}
REPO_ROOT = Path(__file__).resolve().parent.parent
REPOSITORIES = ("main", "community")
OVERLAY_NAME = "proof.apkovl.tar.gz"


def _image_name(machine: str) -> str:
    return f"alpine-virt-{ALPINE_RELEASE}-{machine}.iso"


def _qemu_command(machine: str, accel: str) -> list[str]:
    board, terminal = ("q35", "ttyS0") if machine == "x86_64" else ("virt", "ttyAMA0")
    if machine == "aarch64":
        gic = "host" if accel == "kvm" else "3"
        board += f",gic-version={gic}"
    cmdline = (
        f"console={terminal},115200 apkovl=/dev/vda:ext4:{OVERLAY_NAME} "
        "modules=loop,squashfs,sd-mod,sr_mod,virtio_pci,virtio_blk,virtio_scsi,ext4 "
        "modloop=/boot/modloop-virt"
    )
    return [
        f"qemu-system-{machine}", "-machine", f"{board},accel={accel}",
        "-cpu", "host" if accel == "kvm" else "max", "-smp", "2", "-m", "2048",
        "-nic", "none", "-no-reboot", "-display", "none", "-vga", "none", "-monitor", "none",
        "-serial", "file:../alpine-console.log", "-kernel", "vmlinuz-virt",
        "-initrd", "initramfs-virt", "-append", cmdline,
        "-device", "virtio-scsi-pci,id=boot-scsi",
        "-drive", "if=none,id=media,format=raw,media=cdrom,file=boot.iso,readonly=on",
        "-device", "scsi-cd,drive=media,bus=boot-scsi.0",
        "-drive", "if=virtio,format=raw,file=handoff.ext4",
    ]


def _verify_file(path: Path, digest: str, label: str) -> None:
    if path.is_symlink() or not path.is_file() or file_sha256(path) != digest:
        raise ValueError(f"{label} differs from the expected SHA-256.")


def _candidate_sidecars(package: Path, package_digest: str, key: Path, key_digest: str) -> tuple[Path, Path]:
    _verify_file(package, package_digest, "Alpine APK")
    if re.fullmatch(r"[A-Za-z0-9_.@-]+\.rsa\.pub", key.name) is None:
        raise ValueError("Alpine requires the candidate public signing key filename.")
    _verify_file(key, key_digest, "Alpine signing key")
    manifest = package.with_name(package.name + ".manifest.json")
    if manifest.is_symlink() or not manifest.is_file():
        raise ValueError("Alpine package requires its manifest sidecar.")
    data = json.loads(manifest.read_text(encoding="utf-8"))
    sbom_name = data.get("sbom")
    if (data.get("asset") != package.name or data.get("sha256") != package_digest
            or not isinstance(sbom_name, str) or re.fullmatch(r"[A-Za-z0-9._-]+\.spdx\.json", sbom_name) is None):
        raise ValueError("Alpine package manifest does not bind the selected APK and SBOM.")
    sbom = package.parent / sbom_name
    _verify_file(sbom, data.get("sbomSha256"), "Alpine package SBOM")
    return manifest, sbom


def _stage_repositories(cache: Path, destination: Path, machine: str) -> dict[str, str]:
    """Copy only the selected CPU's repository indexes and APKs into the handoff."""
    inventory = {}
    for repository in REPOSITORIES:
        relative = Path(repository) / machine
        directory = cache / relative
        index = directory / "APKINDEX.tar.gz"
        selected = [index, *sorted(directory.glob("*.apk"))]
        target = destination / relative
        target.mkdir(parents=True)
        for source in selected:
            if source.is_symlink() or not source.is_file():
                raise ValueError(f"Missing regular Alpine offline repository file: {relative / source.name}")
            copied = target / source.name
            shutil.copyfile(source, copied)
            inventory[(relative / source.name).as_posix()] = file_sha256(copied)
    if not any(path.endswith(".apk") for path in inventory):
        raise ValueError("Alpine offline repository cache contains no APKs for the selected CPU.")
    return inventory


def _guest_script(machine: str, version: str, source: str, channel: str, key_name: str) -> str:
    data = f"/mnt/{DISK_LABEL}"
    terminal, arch = ("ttyS0", "x64") if machine == "x86_64" else ("ttyAMA0", "ARM64")
    command = shlex.join([
        "python3", "-B", f"{data}/harness/scripts/smoke-rust-release-package.py",
        "--release-dir", f"{data}/candidate", "--release-version", version,
        "--target-os", "linux", "--platform", arch, "--linux-install", "alpine",
        "--expected-source-sha", source, "--expected-channel", channel,
        "--report-path", f"{data}/package-smoke.json",
    ])
    repositories = shlex.join([f"{data}/repositories/{repo}" for repo in REPOSITORIES])
    return f"""#!/bin/sh
set -eu
exec >/dev/{terminal} 2>&1
data={data}
key={shlex.quote(key_name)}
finish() {{
    status=$?
    trap - EXIT
    if mountpoint -q "$data"; then
        printf '%s\\n' "$status" > "$data/guest.exit"
        sync
        umount "$data"
    fi
    poweroff
    exit "$status"
}}
trap finish EXIT
mkdir -p "$data"
mount -t ext4 -o rw /dev/vda "$data"
test "$(cat /etc/alpine-release)" = {ALPINE_RELEASE}
test "$(uname -m)" = {machine}
ip link set lo up
printf '%s\\n' {repositories} > /etc/apk/repositories
apk --no-network update
apk --no-network add python3 git binutils
apk list --installed python3 git binutils > "$data/tool-versions"
test ! -e "/etc/apk/keys/$key"
cp "$data/candidate/$key" "/etc/apk/keys/$key"
export GIT_CONFIG_COUNT=1
export GIT_CONFIG_KEY_0=safe.directory GIT_CONFIG_VALUE_0="$data/harness"
{command}
"""


def _write_overlay(path: Path, guest_script: str) -> None:
    """Let stock mkinitfs add normal boot services and run one OpenRC local task."""
    with tarfile.open(path, "w:gz") as archive:
        script = guest_script.encode("utf-8")
        for name, content, mode in (
            ("etc/.default_boot_services", b"", 0o644),
            ("etc/local.d/emulebb-smoke.start", script, 0o755),
        ):
            member = tarfile.TarInfo(name)
            member.mode = mode
            member.size = len(content)
            archive.addfile(member, io.BytesIO(content))
        member = tarfile.TarInfo("etc/runlevels/default/local")
        member.type = tarfile.SYMTYPE
        member.linkname = "/etc/init.d/local"
        archive.addfile(member)


def _verify_guest_smoke(report: dict, *, machine: str, asset: str, digest: str, source: str, harness: str,
                        version: str, channel: str) -> None:
    arch = {"x86_64": "x64", "aarch64": "arm64"}[machine]
    expected = {"schema": "emulebb.rust.package-smoke/3", "status": "passed",
                "sourceSha": source, "harnessSha": harness, "platform": f"linux-{arch}", "runtimeExecution": "native"}
    results = report.get("results")
    if (any(report.get(key) != value for key, value in expected.items())
            or not isinstance(results, list) or len(results) != 1 or not isinstance(results[0], dict)):
        raise RuntimeError("Alpine guest returned an unrelated package smoke receipt.")
    result = results[0]
    audit = result.get("installedPackageAudit", {})
    package_checks = {
        "asset": asset, "assetSha256": digest, "sourceSha": source, "status": "passed",
        "appVersion": version, "appChannel": channel, "appSourceRevision": source,
        "appBuild": "release", "appPlatform": arch, "packageManager": "apk",
        "unauthenticatedStatus": 401, "restStatus": True, "gracefulShutdown": True,
        "uninstallPreservedProfiles": 1,
    }
    if (any(result.get(key) != value for key, value in package_checks.items())
            or audit.get("distribution") != "alpine" or audit.get("distributionVersion") != ALPINE_RELEASE
            or audit.get("cpu") != machine or not audit.get("kernel") or not audit.get("trustedCACertificates")
            or not result.get("webuiAssets")):
        raise RuntimeError("Alpine guest receipt lacks the required exact release and package lifecycle evidence.")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", type=Path, required=True, help="Verified official Alpine 3.24.4 virt ISO.")
    parser.add_argument("--arch", choices=tuple(IMAGE_SHA256), required=True)
    parser.add_argument("--accel", choices=("kvm", "tcg"), required=True)
    parser.add_argument("--release-dir", type=Path, required=True, help="Directory with the Alpine APK and sidecars.")
    parser.add_argument("--release-version", required=True)
    parser.add_argument("--expected-source-sha", required=True)
    parser.add_argument("--expected-channel", choices=("candidate", "beta", "nightly", "stable"), required=True)
    parser.add_argument("--package-sha256", required=True)
    parser.add_argument("--signing-key", type=Path, required=True)
    parser.add_argument("--signing-key-sha256", required=True)
    parser.add_argument("--dependency-cache", type=Path, required=True,
                        help="Local main/<arch> and community/<arch> signed index and APK mirrors.")
    parser.add_argument("--output-directory", type=Path, required=True)
    args = parser.parse_args()
    if (re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+(?:[.-][A-Za-z0-9]+)*", args.release_version) is None
            or re.fullmatch(r"[0-9a-f]{40}", args.expected_source_sha) is None
            or any(re.fullmatch(r"[0-9a-f]{64}", digest) is None
                   for digest in (args.package_sha256, args.signing_key_sha256))):
        parser.error("Select an exact release version, source SHA, APK SHA-256, and signing key SHA-256")
    machine = args.arch
    host_cpu = platform.machine()
    if platform.system() != "Linux":
        raise RuntimeError("Alpine guest smoke requires a Linux QEMU host.")
    if args.accel == "kvm" and (host_cpu != machine or not os.access("/dev/kvm", os.R_OK | os.W_OK)):
        raise RuntimeError("Alpine KVM needs a matching host CPU and read/write access to /dev/kvm.")
    qemu = f"qemu-system-{machine}"
    for tool in (qemu, "xorriso", "mke2fs", "debugfs", "git"):
        if shutil.which(tool) is None:
            raise RuntimeError(f"Missing Alpine guest host tool: {tool}")
    root = get_workspace_output_root().resolve(strict=True)
    output = args.output_directory.resolve()
    if output == root or not output.is_relative_to(root) or args.output_directory.is_symlink():
        raise ValueError("Alpine guest output must be a fresh folder below the workspace output root.")
    if shutil.disk_usage(root).free < 4 * 1024**3:
        raise RuntimeError("Alpine guest smoke requires 4 GiB free in the workspace output.")
    image_name = _image_name(machine)
    if args.image.name != image_name:
        raise ValueError("Alpine guest requires the official ISO for the selected CPU and version.")
    image_digest = IMAGE_SHA256[machine]
    _verify_file(args.image, image_digest, "Alpine ISO")
    package = args.release_dir / f"emulebb-rust-v{args.release_version}-linux-{machine}-alpine.apk"
    manifest, sbom = _candidate_sidecars(package, args.package_sha256, args.signing_key, args.signing_key_sha256)
    harness = require_clean_git_source(REPO_ROOT, label="Alpine smoke harness")
    qemu_version = subprocess.check_output([qemu, "--version"], text=True, timeout=15).splitlines()[0]
    output.mkdir(parents=True)
    with tempfile.TemporaryDirectory(prefix="alpine-vm-", dir=output) as scratch:
        work = Path(scratch)
        seed = work / "handoff"
        candidate = seed / "candidate"
        candidate.mkdir(parents=True)
        for path in (package, manifest, sbom, args.signing_key):
            shutil.copyfile(path, candidate / path.name)
        _verify_file(candidate / package.name, args.package_sha256, "Staged Alpine APK")
        _verify_file(candidate / args.signing_key.name, args.signing_key_sha256, "Staged Alpine signing key")
        repository_hashes = _stage_repositories(args.dependency_cache, seed / "repositories", machine)
        _stage_harness(REPO_ROOT, seed / "harness", harness.revision)
        _write_overlay(seed / OVERLAY_NAME, _guest_script(machine, args.release_version, args.expected_source_sha,
                                                         args.expected_channel, args.signing_key.name))
        boot_iso = work / "boot.iso"
        shutil.copyfile(args.image, boot_iso)
        _verify_file(boot_iso, image_digest, "Staged Alpine ISO")
        subprocess.run(["xorriso", "-osirrox", "on", "-indev", "boot.iso", "-extract", "/boot/vmlinuz-virt",
                        "vmlinuz-virt", "-extract", "/boot/initramfs-virt", "initramfs-virt"],
                       cwd=work, check=True, timeout=90)
        subprocess.run(["mke2fs", "-q", "-t", "ext4", "-L", DISK_LABEL, "-d", "handoff", "handoff.ext4", "1G"],
                       cwd=work, check=True, timeout=120)
        subprocess.run(_qemu_command(machine, args.accel), cwd=work, check=True, timeout=720,
                       stdin=subprocess.DEVNULL)
        if _read_guest_file(work, "guest.exit").strip() != "0":
            raise RuntimeError("Alpine guest package smoke failed or did not complete; see alpine-console.log.")
        guest = json.loads(_read_guest_file(work, "package-smoke.json"))
        tool_versions = _read_guest_file(work, "tool-versions").splitlines()
        _verify_guest_smoke(guest, machine=machine, asset=package.name, digest=args.package_sha256,
                            source=args.expected_source_sha, harness=harness.revision,
                            version=args.release_version, channel=args.expected_channel)
    if require_clean_git_source(REPO_ROOT, label="Alpine smoke harness") != harness:
        raise RuntimeError("Alpine smoke harness changed during the guest run.")
    receipt = {
        "schema": "emulebb.rust.alpine-guest-smoke/1", "status": "passed", "environment": "full-system-guest",
        "image": f"https://dl-cdn.alpinelinux.org/alpine/v3.24/releases/{machine}/{image_name}",
        "imageSha256": image_digest, "acceleration": args.accel, "network": "none", "guestCpu": machine,
        "hostCpu": host_cpu, "qemu": qemu_version, "guestToolVersions": tool_versions,
        "stagedRepositorySha256": repository_hashes, "candidateSigningKeySha256": args.signing_key_sha256,
        "packageSmoke": guest,
    }
    (output / "alpine-guest-smoke.json").write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n",
                                                   encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
