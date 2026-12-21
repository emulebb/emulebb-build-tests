"""Run the installed Arch package smoke in a pinned, offline QEMU/KVM guest."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import platform
import re
import shlex
import shutil
import subprocess
import tempfile

from .build_provenance import require_clean_git_source
from .paths import get_workspace_output_root
from .rust_local_ed2k import file_sha256


IMAGE = "Arch-Linux-x86_64-cloudimg-20261201.633489.qcow2"
IMAGE_URL = f"https://geo.mirror.pkgbuild.com/images/v20261201.633489/{IMAGE}"
IMAGE_SHA256 = "5f4797b16fa8a3eb8a0fcb1bb14ba779e5f229122a23c605715ad43a4d57f361"
REPO_ROOT = Path(__file__).resolve().parent.parent
DISK_LABEL = "EMULEBBPROOF"
PACKAGE_SUFFIX = "-linux-x86_64-arch.pkg.tar.zst"


def _qemu_command() -> list[str]:
    return [
        "qemu-system-x86_64", "-machine", "q35,accel=kvm", "-cpu", "host",
        "-smp", "2", "-m", "2048", "-nic", "none", "-no-reboot",
        "-display", "none", "-vga", "none", "-monitor", "none", "-serial", "file:../arch-console.log",
        "-drive", "if=virtio,format=qcow2,file=overlay.qcow2",
        "-drive", "if=virtio,format=raw,file=handoff.ext4",
        "-drive", "if=virtio,format=raw,file=cidata.img,readonly=on",
    ]


def _verify_artifacts(image: Path, package: Path, package_sha256: str) -> Path:
    if image.name != IMAGE or image.is_symlink() or not image.is_file() or file_sha256(image) != IMAGE_SHA256:
        raise ValueError("Arch KVM smoke requires the pinned official cloud image.")
    return _verify_package_artifacts(package, package_sha256)


def _verify_package_artifacts(package: Path, package_sha256: str) -> Path:
    if package.is_symlink() or not package.is_file() or file_sha256(package) != package_sha256:
        raise ValueError("Arch package differs from the independently selected SHA-256.")
    manifest_path = package.with_name(package.name + ".manifest.json")
    if manifest_path.is_symlink() or not manifest_path.is_file():
        raise ValueError("Arch package requires its regular manifest sidecar.")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    sbom_name = manifest.get("sbom")
    if not isinstance(sbom_name, str) or re.fullmatch(r"[A-Za-z0-9._-]+\.spdx\.json", sbom_name) is None:
        raise ValueError("Arch package manifest has no valid SBOM filename.")
    sbom = package.parent / sbom_name
    if sbom.is_symlink() or not sbom.is_file() or file_sha256(sbom) != manifest.get("sbomSha256"):
        raise ValueError("Arch package SBOM differs from its manifest.")
    return sbom


def _stage_dependencies(cache: Path, destination: Path, *, extensions=(".pkg.tar.zst",)) -> dict[str, str]:
    """Only admit named packages with their detached signature into the guest."""
    packages = sorted(path for extension in extensions for path in cache.glob("*" + extension))
    if not packages:
        raise ValueError("Provide the signed offline Arch guest dependency cache.")
    destination.mkdir()
    inventory = {}
    for package in packages:
        signature = package.with_name(package.name + ".sig")
        for source in (package, signature):
            if source.is_symlink() or not source.is_file():
                raise ValueError(f"Offline dependency needs a regular signed package pair: {package.name}")
            staged = destination / source.name
            shutil.copyfile(source, staged)
            inventory[staged.name] = file_sha256(staged)
    return inventory


def _stage_harness(source: Path, destination: Path, revision: str, *, label: str = "Staged Arch smoke harness") -> None:
    # WHY: actions/checkout is often shallow. Fetch the selected commit over a
    # local file transport to give the guest its own portable, clean Git data.
    subprocess.run(["git", "init", "--quiet", str(destination)], check=True, timeout=30)
    git = ["git", "-C", str(destination)]
    subprocess.run([*git, "fetch", "--quiet", "--depth", "1", "--no-tags", source.resolve().as_uri(), revision],
                   check=True)
    subprocess.run([*git, "checkout", "--quiet", "--detach", revision], check=True)
    if require_clean_git_source(destination, label=label).revision != revision:
        raise RuntimeError(f"{label} revision differs from its source.")


def _guest_exit_trap(*, alpine: bool = False, arm_stage: bool = False) -> str:
    """Keep cleanup failures visible to the offline reader without skipping guest shutdown."""
    shutdown_stage = '    stage "exit=$status"\n' if arm_stage else ""
    shutdown = "poweroff" if alpine else "systemctl --no-block poweroff"
    # WHY: A failed sync or unmount can leave a successful guest.exit on the disk.
    # Replace it while still mounted and attempt poweroff even if the retry fails.
    return f"""handoff_failed() {{
    printf 'Guest handoff failed: %s\\n' "$1" >&2
    [ "$status" -ne 0 ] || status=1
    if mountpoint -q "$data"; then
        printf '%s\\n' "$status" > "$data/guest.exit" && sync
    fi
}}
finish() {{
    status=$?
    trap - EXIT
    set +e
    if mountpoint -q "$data"; then
        printf '%s\\n' "$status" > "$data/guest.exit" || handoff_failed write
        sync || handoff_failed sync
        umount "$data" || handoff_failed unmount
    else
        [ "$status" -ne 0 ] || status=1
    fi
{shutdown_stage}    {shutdown}
    exit "$status"
}}
trap finish EXIT"""


def _guest_userdata(version: str, source: str, channel: str, *, machine: str = "x86_64",
                    openapi_sha256: str | None = None) -> str:
    full_musl = openapi_sha256 is not None
    arm = machine == "aarch64"
    console, arch, keyring = ("ttyAMA0", "ARM64", "archlinuxarm") if arm else ("ttyS0", "x64", "archlinux")
    handoff = f"LABEL={DISK_LABEL}" if arm else f"/dev/disk/by-label/{DISK_LABEL}"
    guest_prepare = ""
    stage = ""
    keyring_stage = ""
    dependency_stage = ""
    lifecycle_stage = ""
    config = """printf '%s\\n' '[options]' 'Architecture = auto' 'LocalFileSigLevel = Required' > /tmp/arch-smoke-pacman.conf
pacman --config /tmp/arch-smoke-pacman.conf -U --needed --noconfirm "$data"/dependencies/*.pkg.tar.zst"""
    if arm:
        stage = """stage() { printf 'arch-arm-stage: %s\\n' "$1"; }
stage handoff
"""
        keyring_stage = "stage keyring\n"
        dependency_stage = "stage dependencies\n"
        lifecycle_stage = "stage lifecycle\n"
        guest_prepare = """test "$(uname -m)" = aarch64
ip link set lo up
pacman -Q linux-aarch64 > "$data/kernel-package"
boot_packages() {
    pacman -Q | awk '$1 == "linux-aarch64" || $1 ~ /^linux-firmware(-|$)/'
}
boot_packages > /tmp/arch-smoke-boot-packages
"""
        if full_musl:
            # The dummy route gives same-guest peers an IPv4 interface to bind.
            # QEMU still has no network adapter.
            guest_prepare += """ip link add name qa0 type dummy
ip addr add 192.0.2.2/24 dev qa0
ip link set qa0 up
test -z "$(ip route show default)"
"""
        # WHY: a partial install can introduce a new owner for libraries that
        # the stock rootfs still owns. Use one offline upgrade transaction from
        # the resolved mirror snapshot and require package signatures. The
        # direct-boot virt guest uses the pinned kernel's built-in drivers and
        # no physical-device firmware or initramfs. Keep that boot stack
        # frozen and skip building an initramfs that QEMU will never load.
        full_dependencies = " python-psutil python-yaml python-jsonschema" if full_musl else ""
        config = f"""test -s "$data/dependencies/emulebb-smoke.db"
hooks=$(mktemp -d)
ln -s /dev/null "$hooks/90-mkinitcpio-install.hook"
printf '%s\\n' '[options]' 'Architecture = auto' 'SigLevel = Required DatabaseOptional' \\
    'IgnorePkg = linux-aarch64 linux-firmware linux-firmware-*' \\
    'HookDir = /etc/pacman.d/hooks' "HookDir = $hooks" \\
    '[emulebb-smoke]' "Server = file://$data/dependencies" > /tmp/arch-smoke-pacman.conf
pacman --config /tmp/arch-smoke-pacman.conf -Syu --needed --noconfirm --noprogressbar python git binutils ca-certificates{full_dependencies}
test "$(boot_packages)" = "$(cat /tmp/arch-smoke-boot-packages)"
"""
    command = shlex.join([
        "python", "-B", f"/mnt/{DISK_LABEL}/harness/scripts/smoke-rust-release-package.py",
        "--release-dir", f"/mnt/{DISK_LABEL}/candidate", "--release-version", version,
        "--target-os", "linux", "--platform", arch, "--linux-install", "arch",
        "--expected-source-sha", source, "--expected-channel", channel,
        "--report-path", f"/mnt/{DISK_LABEL}/package-smoke.json",
        *(["--full-installed-musl", "--rust-repo", f"/mnt/{DISK_LABEL}/rust"] if full_musl else []),
    ])
    git_sources = 'export GIT_CONFIG_COUNT=1\nexport GIT_CONFIG_KEY_0=safe.directory GIT_CONFIG_VALUE_0="$data/harness"\n'
    if openapi_sha256 is not None:
        git_sources += 'export GIT_CONFIG_COUNT=2\nexport GIT_CONFIG_KEY_1=safe.directory GIT_CONFIG_VALUE_1="$data/rust"\n'
        git_sources += (
            'export EMULEBB_REST_OPENAPI_CONTRACT_PATH="$data/openapi.yaml"\n'
            f'printf \'%s  %s\\n\' {shlex.quote(openapi_sha256)} "$EMULEBB_REST_OPENAPI_CONTRACT_PATH"'
            ' | sha256sum --check --strict\n'
        )
    return f"""#!/bin/bash
set -euo pipefail
exec >/dev/{console} 2>&1
data=/mnt/{DISK_LABEL}
{stage}{_guest_exit_trap(arm_stage=arm)}
mkdir -p "$data"
mount -o rw {handoff} "$data"
{guest_prepare}{keyring_stage}pacman-key --init
pacman-key --populate {keyring}
{dependency_stage}{config}
pacman -Q python git binutils > "$data/tool-versions"
{git_sources}{lifecycle_stage}{command}
"""


def _x64_guest_userdata(version: str, source: str, channel: str) -> str:
    # The offline image's cloud-final waits for time synchronization. The
    # NoCloud queues the smoke during initialization without waiting for NTP.
    _, _, script = _guest_userdata(version, source, channel).partition("\n")
    return """#cloud-boothook
#!/bin/bash
if [[ "${1:-}" != --run-in-service ]]; then
    exec systemd-run --no-block --unit=emulebb-arch-smoke /bin/bash "$0" --run-in-service
fi
""" + script


def _run_package_guest(command: list[str], work: Path) -> None:
    """Wait for QEMU to exit before reading the offline package and shutdown evidence."""
    # WHY: Installation and transfer checks share this process. Each check
    # owns its limits so a slow guest can finish the entire lifecycle.
    subprocess.run(command, cwd=work, check=True, stdin=subprocess.DEVNULL)


def _read_guest_file(work: Path, name: str) -> str:
    return subprocess.check_output(["debugfs", "-R", f"cat /{name}", "handoff.ext4"], cwd=work,
                                   timeout=30, text=True, stderr=subprocess.DEVNULL)


def _verify_guest_smoke(report: dict, *, asset: str, digest: str, source: str, harness: str,
                        version: str, channel: str, machine: str = "x86_64", full_musl: bool = False) -> None:
    arch, os_id = ("arm64", "archarm") if machine == "aarch64" else ("x64", "arch")
    expected = {"schema": "emulebb.rust.package-smoke/3", "status": "passed",
                "sourceSha": source, "harnessSha": harness, "platform": f"linux-{arch}", "runtimeExecution": "native"}
    results = report.get("results")
    if (any(report.get(key) != value for key, value in expected.items())
            or not isinstance(results, list) or len(results) != 1 or not isinstance(results[0], dict)):
        raise RuntimeError("Arch guest returned an unrelated package smoke receipt.")
    result = results[0]
    audit = result.get("installedPackageAudit", {})
    package_checks = {
        "asset": asset, "assetSha256": digest, "sourceSha": source, "status": "passed",
        "appVersion": version, "appChannel": channel, "appSourceRevision": source,
        "appBuild": "release", "appPlatform": arch, "packageManager": "pacman",
        "unauthenticatedStatus": 401, "restStatus": True, "gracefulShutdown": True,
    }
    profiles = result.get("uninstallPreservedProfiles")
    if full_musl:
        parallel = result.get("parallelDownloads", {})
        direct = result.get("localDownload", {})
        if (type(profiles) is not int or profiles < 17 or not isinstance(direct, dict)
                or direct.get("gracefulShutdowns") != 3 or not isinstance(parallel, dict)
                or parallel.get("status") != "passed" or not isinstance(parallel.get("deliveries"), list)
                or len(parallel["deliveries"]) != 16):
            raise RuntimeError("Arch guest is missing its full transfer, restart, or uninstall evidence.")
    else:
        package_checks["uninstallPreservedProfiles"] = 1
    if (any(result.get(key) != value for key, value in package_checks.items())
            or audit.get("distribution") != os_id or audit.get("cpu") != machine
            or not audit.get("kernel") or not audit.get("trustedCACertificates")
            or not result.get("webuiAssets")):
        raise RuntimeError("Arch guest receipt lacks the required native package lifecycle evidence.")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", type=Path, required=True, help=IMAGE_URL)
    parser.add_argument("--release-dir", type=Path, required=True, help="Directory with the Arch candidate and sidecars.")
    parser.add_argument("--release-version", required=True)
    parser.add_argument("--expected-source-sha", required=True)
    parser.add_argument("--expected-channel", choices=("candidate", "beta", "nightly", "stable"), required=True)
    parser.add_argument("--package-sha256", required=True, help="Independent digest of the built Arch candidate.")
    parser.add_argument("--dependency-cache", type=Path, required=True, help="Offline Arch package and detached signature pairs.")
    parser.add_argument("--output-directory", type=Path, required=True, help="Fresh directory below the workspace output root.")
    args = parser.parse_args()
    if (re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+(?:[.-][A-Za-z0-9]+)*", args.release_version) is None
            or re.fullmatch(r"[0-9a-f]{40}", args.expected_source_sha) is None
            or re.fullmatch(r"[0-9a-f]{64}", args.package_sha256) is None):
        parser.error("Select an exact release version, source SHA, and package SHA-256")
    if platform.system() != "Linux" or platform.machine() != "x86_64" or not os.access("/dev/kvm", os.R_OK | os.W_OK):
        raise RuntimeError("Arch guest smoke requires a Linux x86_64 host with readable and writable /dev/kvm.")
    for tool in ("qemu-system-x86_64", "qemu-img", "cloud-localds", "mke2fs", "debugfs", "git"):
        if shutil.which(tool) is None:
            raise RuntimeError(f"Missing Arch guest host tool: {tool}")
    allowed_output = get_workspace_output_root().resolve(strict=True)
    output = args.output_directory.resolve()
    if output == allowed_output or not output.is_relative_to(allowed_output) or args.output_directory.is_symlink():
        raise ValueError("Arch guest output must be a fresh folder below the workspace output root.")
    if shutil.disk_usage(allowed_output).free < 6 * 1024**3:
        raise RuntimeError("Arch guest smoke requires 6 GiB free in the workspace output.")
    package = args.release_dir / f"emulebb-rust-v{args.release_version}{PACKAGE_SUFFIX}"
    sbom = _verify_artifacts(args.image, package, args.package_sha256)
    source = require_clean_git_source(REPO_ROOT, label="Arch smoke harness")
    qemu_version = subprocess.check_output(["qemu-system-x86_64", "--version"], text=True, timeout=15).splitlines()[0]
    output.mkdir(parents=True)
    with tempfile.TemporaryDirectory(prefix="arch-vm-", dir=output) as scratch:
        work = Path(scratch)
        seed = work / "handoff"
        candidate = seed / "candidate"
        candidate.mkdir(parents=True)
        for path in (package, package.with_name(package.name + ".manifest.json"), sbom):
            shutil.copyfile(path, candidate / path.name)
        dependency_hashes = _stage_dependencies(args.dependency_cache, seed / "dependencies")
        _stage_harness(REPO_ROOT, seed / "harness", source.revision)
        (work / "user-data").write_text(_x64_guest_userdata(args.release_version, args.expected_source_sha,
                                                           args.expected_channel), encoding="utf-8")
        (work / "meta-data").write_text("instance-id: emulebb-arch-smoke\nlocal-hostname: arch-smoke\n"
                                       "dsmode: local\n", encoding="utf-8")
        (work / "network-config").write_text("version: 2\nethernets: {}\n", encoding="utf-8")
        setup_commands = [
            ["qemu-img", "create", "-f", "qcow2", "-F", "qcow2", "-b", str(args.image.resolve()), "overlay.qcow2"],
            ["mke2fs", "-q", "-t", "ext4", "-L", DISK_LABEL, "-d", "handoff", "handoff.ext4", "2G"],
            ["cloud-localds", "--network-config=network-config", "cidata.img", "user-data", "meta-data"],
        ]
        for command in setup_commands:
            subprocess.run(command, cwd=work, check=True)
        _run_package_guest(_qemu_command(), work)
        if _read_guest_file(work, "guest.exit").strip() != "0":
            raise RuntimeError("Arch guest package smoke failed or did not complete; see arch-console.log.")
        guest = json.loads(_read_guest_file(work, "package-smoke.json"))
        tool_versions = _read_guest_file(work, "tool-versions").splitlines()
        _verify_guest_smoke(guest, asset=package.name, digest=args.package_sha256, source=args.expected_source_sha,
                            harness=source.revision, version=args.release_version, channel=args.expected_channel)
    if require_clean_git_source(REPO_ROOT, label="Arch smoke harness") != source:
        raise RuntimeError("Arch smoke harness changed during the guest run.")
    receipt = {
        "schema": "emulebb.rust.arch-guest-smoke/1", "status": "passed", "environment": "full-system-guest",
        "image": IMAGE_URL, "imageSha256": IMAGE_SHA256, "acceleration": "kvm", "network": "none",
        "qemu": qemu_version, "guestToolVersions": tool_versions, "stagedDependencySha256": dependency_hashes,
        "packageSmoke": guest,
    }
    (output / "arch-guest-smoke.json").write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
