"""Check the offline Arch guest contract without booting a VM."""

import json
from pathlib import Path
import shutil
import subprocess
import sys

import pytest

from emule_test_harness import arch_guest_smoke as smoke


def test_qemu_uses_kvm_and_no_network_with_a_readonly_seed():
    command = smoke._qemu_command()
    assert command[0] == "qemu-system-x86_64"
    assert command[command.index("-machine") + 1] == "q35,accel=kvm"
    assert command[command.index("-cpu") + 1] == "host"
    assert command[command.index("-nic") + 1] == "none"
    assert "if=virtio,format=qcow2,file=overlay.qcow2" in command
    assert "if=virtio,format=raw,file=handoff.ext4" in command
    assert "if=virtio,format=raw,file=cidata.img,readonly=on" in command
    assert all(smoke.IMAGE not in part for part in command)


@pytest.mark.parametrize("error", [None, subprocess.CalledProcessError(1, "qemu"), KeyboardInterrupt()])
def test_package_guest_waits_for_shutdown_and_propagates_failure(tmp_path, monkeypatch, error):
    command = smoke._qemu_command()
    calls = []

    def run(argv, *, cwd, check, stdin):
        assert cwd == tmp_path and check and stdin == subprocess.DEVNULL
        calls.append(argv)
        if error:
            raise error

    monkeypatch.setattr(smoke.subprocess, "run", run)
    if error:
        with pytest.raises(type(error)):
            smoke._run_package_guest(command, tmp_path)
    else:
        smoke._run_package_guest(command, tmp_path)
    assert calls == [command]


@pytest.mark.parametrize("guest", ["arch", "archarm", "alpine"])
@pytest.mark.parametrize(("fault", "initial", "expected"), [
    ("none", 0, 0), ("none", 17, 17), ("write", 0, 1), ("unwritable", 0, 1),
    ("sync", 0, 1), ("unmount", 0, 1), ("unmount", 17, 17),
])
def test_guest_exit_always_requests_shutdown(tmp_path, guest, fault, initial, expected):
    from emule_test_harness import alpine_guest_smoke

    shell = shutil.which("sh")
    if shell is None and sys.platform == "win32" and (git := shutil.which("git")):
        bundled = Path(git).resolve().parents[1] / "usr/bin/sh.exe"
        if bundled.is_file():
            shell = str(bundled)
    if shell is None:
        pytest.skip("requires a POSIX shell")

    args = ("0.1.0", "a" * 40, "stable")
    if guest == "alpine":
        script = alpine_guest_smoke._guest_script("x86_64", *args, "candidate.rsa.pub")
    elif guest == "archarm":
        script = smoke._guest_userdata(*args, machine="aarch64")
    else:
        script = smoke._x64_guest_userdata(*args)
    trap = script[script.index("handoff_failed()"):script.index("trap finish EXIT") + len("trap finish EXIT")]
    # Only the EXIT handler runs. All system operations are shell functions,
    # and the empty search directory prevents any external command fallback.
    mocks = r"""
set -eu
PATH=./no-programs
data=.
fault=$1
writes=0
printf() {
    if [ "$1" = '%s\n' ]; then
        writes=$((writes + 1))
        if [ "$fault" = write ] && [ "$writes" -eq 1 ]; then return 1; fi
    fi
    command printf "$@"
}
mountpoint() { return 0; }
sync() { echo sync; [ "$fault" != sync ]; }
umount() { echo unmount; [ "$fault" != unmount ]; }
stage() { echo "$1"; }
systemctl() { echo "systemctl $*"; }
poweroff() { echo poweroff; }
"""
    receipt = tmp_path / "guest.exit"
    if fault == "unwritable":
        receipt.mkdir()
    result = subprocess.run([shell, "-c", mocks + trap + '\nexit "$2"\n', "trap-test", fault, str(initial)],
                            cwd=tmp_path, text=True, capture_output=True, timeout=10)
    assert result.returncode == expected, result.stderr
    events = result.stdout.splitlines()
    assert "sync" in events and "unmount" in events
    assert events[-1] == ("poweroff" if guest == "alpine" else "systemctl --no-block poweroff")
    if guest == "archarm":
        assert events[-2] == f"exit={expected}"
    if fault != "none":
        assert "Guest handoff failed" in result.stderr
    if fault != "unwritable":
        assert receipt.read_text() == f"{expected}\n"


def test_candidate_bytes_and_sbom_are_bound(tmp_path, monkeypatch):
    image = tmp_path / smoke.IMAGE
    image.write_bytes(b"arch image")
    monkeypatch.setattr(smoke, "IMAGE_SHA256", smoke.file_sha256(image))
    package = tmp_path / ("emulebb-rust-v0.1.0" + smoke.PACKAGE_SUFFIX)
    package.write_bytes(b"native package")
    package_digest = smoke.file_sha256(package)
    sbom = tmp_path / "package.spdx.json"
    sbom.write_bytes(b"sbom")
    manifest = package.with_name(package.name + ".manifest.json")
    manifest.write_text(json.dumps({"sbom": sbom.name, "sbomSha256": smoke.file_sha256(sbom)}), encoding="utf-8")
    assert smoke._verify_artifacts(image, package, package_digest) == sbom

    with pytest.raises(ValueError, match="independently selected"):
        smoke._verify_artifacts(image, package, "a" * 64)
    sbom.write_bytes(b"changed")
    with pytest.raises(ValueError, match="SBOM differs"):
        smoke._verify_artifacts(image, package, package_digest)
    image.write_bytes(b"changed")
    with pytest.raises(ValueError, match="pinned official"):
        smoke._verify_artifacts(image, package, package_digest)


def test_offline_stage_preserves_package_and_signature_and_requires_both(tmp_path):
    cache = tmp_path / "cache"
    cache.mkdir()
    package = cache / "git-2.56.1-1-x86_64.pkg.tar.zst"
    package.write_bytes(b"package")
    with pytest.raises(ValueError, match="signed package pair"):
        smoke._stage_dependencies(cache, tmp_path / "invalid")
    signature = package.with_name(package.name + ".sig")
    signature.write_bytes(b"signature")
    stage = tmp_path / "dependencies"
    inventory = smoke._stage_dependencies(cache, stage)
    assert inventory == {file.name: smoke.file_sha256(file) for file in (package, signature)}
    assert {file.name for file in stage.iterdir()} == set(inventory)
    userdata = smoke._guest_userdata("0.1.0-beta.2", "a" * 40, "beta")
    assert "LocalFileSigLevel = Required" in userdata
    assert "pacman --config /tmp/arch-smoke-pacman.conf -U " in userdata
    assert 'export GIT_CONFIG_COUNT=1\n' in userdata
    assert 'export GIT_CONFIG_KEY_0=safe.directory GIT_CONFIG_VALUE_0="$data/harness"\n' in userdata
    assert "/scripts/smoke-rust-release-package.py " in userdata
    assert "--target-os linux --platform x64 --linux-install arch" in userdata
    assert "trap finish EXIT" in userdata


def test_x64_nocloud_boothook_queues_the_unchanged_package_smoke():
    args = ("0.1.0-beta.2", "a" * 40, "beta")
    userdata = smoke._x64_guest_userdata(*args)
    assert userdata.startswith("#cloud-boothook\n#!/bin/bash\n")
    assert 'if [[ "${1:-}" != --run-in-service ]]; then\n' in userdata
    assert 'exec systemd-run --no-block --unit=emulebb-arch-smoke /bin/bash "$0" --run-in-service' in userdata
    assert userdata.partition("\nfi\n")[2] == smoke._guest_userdata(*args).partition("\n")[2]


def test_stage_harness_preserves_shallow_detached_checkout(tmp_path):
    origin = tmp_path / "origin"
    shallow = tmp_path / "shallow"
    staged = tmp_path / "staged"
    subprocess.run(["git", "init", "--quiet", str(origin)], check=True)
    (origin / "source.txt").write_text("fixture\n", encoding="utf-8")
    git = ["git", "-C", str(origin)]
    subprocess.run([*git, "add", "source.txt"], check=True)
    for _ in range(2):
        subprocess.run([*git, "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
                        "commit", "--quiet", "--allow-empty", "--no-gpg-sign", "-m", "Fixture"], check=True)
    revision = subprocess.check_output([*git, "rev-parse", "HEAD"], text=True).strip()
    subprocess.run(["git", "clone", "--quiet", "--depth", "1", origin.as_uri(), str(shallow)], check=True)
    subprocess.run(["git", "-C", str(shallow), "checkout", "--quiet", "--detach", revision], check=True)
    smoke._stage_harness(shallow, staged, revision)
    assert (staged / "source.txt").read_text(encoding="utf-8") == "fixture\n"
    assert subprocess.check_output(["git", "-C", str(staged), "rev-list", "--count", "HEAD"], text=True).strip() == "1"


@pytest.mark.parametrize("fault", ["none", "source", "harness", "digest", "cpu", "profile", "shutdown"])
@pytest.mark.parametrize("full", [False, True])
def test_only_exact_native_lifecycle_receipt_is_admitted(fault, full):
    source, harness, digest = "a" * 40, "b" * 40, "c" * 64
    asset = "emulebb-rust-v0.1.0-linux-x86_64-arch.pkg.tar.zst"
    report = {
        "schema": "emulebb.rust.package-smoke/3", "status": "passed", "platform": "linux-x64",
        "runtimeExecution": "native", "sourceSha": source, "harnessSha": harness,
    }
    result = {
        "asset": asset, "assetSha256": digest, "status": "passed", "sourceSha": source,
        "appVersion": "0.1.0", "appChannel": "beta", "appSourceRevision": source, "appBuild": "release",
        "appPlatform": "x64", "packageManager": "pacman", "unauthenticatedStatus": 401, "restStatus": True,
        "gracefulShutdown": True, "uninstallPreservedProfiles": 1, "webuiAssets": 2,
        "installedPackageAudit": {"distribution": "arch", "cpu": "x86_64", "kernel": "7.1.0", "trustedCACertificates": 118},
    }
    report["results"] = [result]
    if full:
        result.update(uninstallPreservedProfiles=17, localDownload={"gracefulShutdowns": 3},
                      parallelDownloads={"status": "passed", "deliveries": [{}] * 16})
    changes = {
        "source": (report, "sourceSha", "d" * 40), "harness": (report, "harnessSha", "d" * 40),
        "digest": (result, "assetSha256", "d" * 64), "cpu": (result["installedPackageAudit"], "cpu", "aarch64"),
        "profile": (result, "uninstallPreservedProfiles", 0), "shutdown": (result, "gracefulShutdown", False),
    }
    options = dict(asset=asset, digest=digest, source=source, harness=harness, version="0.1.0", channel="beta",
                   full_musl=full)
    if fault == "none":
        smoke._verify_guest_smoke(report, **options)
        if full:
            result["parallelDownloads"]["deliveries"].pop()
            with pytest.raises(RuntimeError, match="full transfer"):
                smoke._verify_guest_smoke(report, **options)
    else:
        data, key, value = changes[fault]
        data[key] = value
        with pytest.raises(RuntimeError, match="Arch guest"):
            smoke._verify_guest_smoke(report, **options)
