"""Validate the isolated Alpine ISO, package, and receipt contract."""

import json
import tarfile

import pytest

from emule_test_harness import alpine_guest_smoke as smoke


@pytest.mark.parametrize(("machine", "accel", "board", "console", "cpu"), [
    ("x86_64", "kvm", "q35", "ttyS0", "host"),
    ("x86_64", "tcg", "q35", "ttyS0", "max"),
    ("aarch64", "kvm", "virt,gic-version=host", "ttyAMA0", "host"),
    ("aarch64", "tcg", "virt,gic-version=3", "ttyAMA0", "max"),
])
def test_qemu_boots_the_selected_official_media_without_a_nic(machine, accel, board, console, cpu):
    command = smoke._qemu_command(machine, accel)
    assert command[0] == f"qemu-system-{machine}"
    assert command[command.index("-machine") + 1] == f"{board},accel={accel}"
    assert command[command.index("-cpu") + 1] == cpu
    assert command[command.index("-nic") + 1] == "none"
    assert command[command.index("-kernel") + 1] == "vmlinuz-virt"
    assert command[command.index("-initrd") + 1] == "initramfs-virt"
    assert "if=none,id=media,format=raw,media=cdrom,file=boot.iso,readonly=on" in command
    assert "if=virtio,format=raw,file=handoff.ext4" in command
    kernel = command[command.index("-append") + 1]
    assert f"console={console},115200" in kernel
    assert f"apkovl=/dev/vda:ext4:{smoke.OVERLAY_NAME}" in kernel
    assert "modloop=/boot/modloop-virt" in kernel


def test_stock_boot_services_dispatch_the_existing_smoke_from_the_overlay(tmp_path):
    overlay = tmp_path / smoke.OVERLAY_NAME
    script = smoke._guest_script("aarch64", "0.1.0-beta.2", "a" * 40, "beta", "candidate.rsa.pub")
    smoke._write_overlay(overlay, script)
    with tarfile.open(overlay, "r:gz") as archive:
        assert set(archive.getnames()) == {"etc/.default_boot_services", "etc/local.d/emulebb-smoke.start",
                                           "etc/runlevels/default/local"}
        assert archive.getmember("etc/runlevels/default/local").linkname == "/etc/init.d/local"
        member = archive.getmember("etc/local.d/emulebb-smoke.start")
        assert member.mode == 0o755
        with archive.extractfile(member) as file:
            assert file.read().decode("utf-8") == script
    assert "apk --no-network add python3 git binutils" in script
    assert "apk --no-network update" in script
    assert "export GIT_CONFIG_COUNT=1" in script
    assert 'GIT_CONFIG_KEY_0=safe.directory GIT_CONFIG_VALUE_0="$data/harness"' in script
    assert "--target-os linux --platform ARM64 --linux-install alpine" in script
    assert "test \"$(cat /etc/alpine-release)\" = 3.24.4" in script
    assert "test \"$(uname -m)\" = aarch64" in script
    assert "test ! -e \"/etc/apk/keys/$key\"" in script


def test_cache_admits_only_the_selected_cpu_and_requires_both_indexes(tmp_path):
    cache = tmp_path / "cache"
    for repository, machine in (("main", "aarch64"), ("main", "x86_64"), ("community", "aarch64")):
        folder = cache / repository / machine
        folder.mkdir(parents=True)
        (folder / "APKINDEX.tar.gz").write_bytes(f"signed {repository} {machine}".encode())
    package = cache / "main/aarch64/git-2.54.1-r0.apk"
    package.write_bytes(b"package")
    destination = tmp_path / "staged"
    inventory = smoke._stage_repositories(cache, destination, "aarch64")
    assert inventory == {
        "main/aarch64/APKINDEX.tar.gz": smoke.file_sha256(cache / "main/aarch64/APKINDEX.tar.gz"),
        "main/aarch64/git-2.54.1-r0.apk": smoke.file_sha256(package),
        "community/aarch64/APKINDEX.tar.gz": smoke.file_sha256(cache / "community/aarch64/APKINDEX.tar.gz"),
    }
    assert not (destination / "main/x86_64").exists()
    with pytest.raises(ValueError, match="community"):
        smoke._stage_repositories(cache, tmp_path / "incomplete", "x86_64")


def test_apk_manifest_sbom_and_independent_signing_key_digest(tmp_path):
    package = tmp_path / "emulebb-rust-v0.1.0-linux-x86_64-alpine.apk"
    package.write_bytes(b"apk")
    digest = smoke.file_sha256(package)
    key = tmp_path / "candidate.rsa.pub"
    key.write_bytes(b"key")
    key_digest = smoke.file_sha256(key)
    sbom = tmp_path / "candidate.spdx.json"
    sbom.write_bytes(b"sbom")
    manifest = package.with_name(package.name + ".manifest.json")
    manifest.write_text(json.dumps({"asset": package.name, "sha256": digest, "sbom": sbom.name,
                                    "sbomSha256": smoke.file_sha256(sbom)}), encoding="utf-8")
    assert smoke._candidate_sidecars(package, digest, key, key_digest) == (manifest, sbom)
    with pytest.raises(ValueError, match="Alpine APK"):
        smoke._candidate_sidecars(package, "a" * 64, key, key_digest)
    with pytest.raises(ValueError, match="signing key"):
        smoke._candidate_sidecars(package, digest, key, "a" * 64)
    sbom.write_bytes(b"changed")
    with pytest.raises(ValueError, match="SBOM"):
        smoke._candidate_sidecars(package, digest, key, key_digest)


@pytest.mark.parametrize(("machine", "platform", "fault"), [
    ("x86_64", "x64", None), ("aarch64", "arm64", None),
    ("aarch64", "arm64", "cpu"), ("x86_64", "x64", "distributionVersion"),
    ("x86_64", "x64", "assetSha256"), ("aarch64", "arm64", "uninstallPreservedProfiles"),
])
def test_only_a_matching_alpine_guest_lifecycle_qualifies(machine, platform, fault):
    source, harness, digest = "a" * 40, "b" * 40, "c" * 64
    asset = f"emulebb-rust-v0.1.0-linux-{machine}-alpine.apk"
    audit = {"distribution": "alpine", "distributionVersion": "3.24.4", "cpu": machine,
             "kernel": "7.1.0", "trustedCACertificates": 118}
    result = {"asset": asset, "assetSha256": digest, "status": "passed", "sourceSha": source,
              "appVersion": "0.1.0", "appChannel": "beta", "appSourceRevision": source,
              "appBuild": "release", "appPlatform": platform, "packageManager": "apk",
              "unauthenticatedStatus": 401, "restStatus": True, "gracefulShutdown": True,
              "uninstallPreservedProfiles": 1, "webuiAssets": 2, "installedPackageAudit": audit}
    report = {"schema": "emulebb.rust.package-smoke/3", "status": "passed", "platform": f"linux-{platform}",
              "runtimeExecution": "native", "sourceSha": source, "harnessSha": harness, "results": [result]}
    options = dict(machine=machine, asset=asset, digest=digest, source=source, harness=harness,
                   version="0.1.0", channel="beta")
    if fault is None:
        smoke._verify_guest_smoke(report, **options)
    else:
        target = audit if fault in audit else result
        target.pop(fault)
        with pytest.raises(RuntimeError, match="Alpine guest"):
            smoke._verify_guest_smoke(report, **options)
