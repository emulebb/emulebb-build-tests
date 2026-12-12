import base64
import gzip
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from zipfile import ZipFile

import pytest

from emule_test_harness.loongarch_guest_verification import verify_guest_archive
from emule_test_harness.loongarch_install_proof import prove_installed_guest
from emule_test_harness.paths import WORKSPACE_ROOT_ENV, get_workspace_output_root


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def encode(value):
    return json.dumps(value).encode()


@pytest.fixture
def evidence(request):
    channel = getattr(request, "param", "nightly")
    version = "0.1.0" if channel == "stable" else "0.1.0-beta.2.nightly.20261208.gaaaaaaa"
    asset = f"emulebb-rust-v{version}-linux-loong64-gnu.tar.zst"
    source, harness, base = "a" * 40, "b" * 40, "c" * 64
    package, manifest, sbom = "d" * 64, "e" * 64, "f" * 64
    workflow = {"repository": "emulebb/emulebb-rust", "runId": "1234", "runAttempt": "2", "workflowSha": "6" * 40}
    if channel == "stable":
        workflow["workflowSha"] = source
    pins = {"sourceSha": source, "harnessSha": harness, "packageSha256": package,
            "manifestSha256": manifest, "sbomSha256": sbom}
    arguments = {"asset": asset, "source_sha": source, "harness_sha": harness, "package_sha256": package,
                 "manifest_sha256": manifest, "sbom_sha256": sbom, "base_sha256": base, "workflow": workflow,
                 "channel": channel}
    cold = {"format": "qcow2", "check-errors": 0}
    boot_device = (
        rb'BdsDxe: starting Boot0042 "debian" from HD(1,GPT,86788FAD-E6B4-4937-AC08-3DADCC9C72B3,0x800,0x125000)'
        rb'/\EFI\debian\grubloongarch64.efi' + b"\n"
    )
    poweroff = b"[ 48.019] reboot: Power down\n"
    terminal = b"EMULEBB_LOONG64_FIXTURE_EXIT=0\n"
    # Retained guest output can interrupt an OSC status record with a new one.
    terminal_restore = b"\x1b7\x1b8\x1b]3008;end=partial\x1b]3008;end=complete\x1b\\"
    install = b"Finishing the installation\n" + poweroff
    boot = boot_device + b"\n".join((
        b"EMULEBB_LOONG64_INSTALLED_BEGIN", b"loongarch64", b"loong64", b"glibc 2.43",
        b"/dev/vda2 ext4", b"EMULEBB_LOONG64_INSTALLED_END", terminal,
    )) + terminal_restore + poweroff

    def exit_document(console):
        return encode({"qemuExit": 0, "serialSha256": sha(console), "monitorStop": False, "guestPowerDown": True})

    media = encode({"schema": "emulebb.rust.loongarch-installer-media/1", "status": "verified-offline-installer-media",
                    "installerSha256": "1" * 64, "kernel": {"sha256": "2" * 64}, "initrd": {"sha256": "3" * 64},
                    "signedManifestSha256": "7" * 64,
                    "runtimeExecuted": False, "mediaNetwork": "none", "publicationEligible": False})
    tools = {"qemu": "2" * 64, "qemu_img": "3" * 64, "firmware": "4" * 64}
    proof = prove_installed_guest(install, exit_document(install), boot, exit_document(boot)) | {
        "baseDiskSha256": base, "coldDiskCheck": cold, "launchToolSha256": tools,
        "installerSha256": "1" * 64, "kernelSha256": "2" * 64, "initrdSha256": "3" * 64,
        "mediaReceiptSha256": sha(media),
    }
    package_report = encode({
        "status": "passed", "platform": "linux-loong64-gnu", "runtimeExecution": "native",
        "sourceSha": source, "harnessSha": harness, "results": [{
            "asset": asset, "assetSha256": package, "packageManifestSha256": manifest, "sbomSha256": sbom,
            "appBuild": "release", "appPlatform": "loongarch64", "appVersion": version,
            "appSourceRevision": source, "appChannel": channel, "restStatus": True,
            "gracefulShutdown": True, "unauthenticatedStatus": 401,
            "portableAbi": {"guestMachine": "loongarch64", "guestOS": "Linux", "target": "loongarch64-unknown-linux-gnu"},
            "parallelDownloads": {"status": "passed", "jobs": 16, "deliveries": [{}] * 16, "payloadBytesEach": 4194304},
        }],
    })
    chunks = base64.b64encode(gzip.compress(package_report))
    receipt = f"EMULEBB_LOONG64_RECEIPT_BEGIN 1 {sha(package_report)}\n".encode()
    runtime = boot_device + receipt + b"EMULEBB_LOONG64_RECEIPT_CHUNK 0 " + chunks
    runtime += b"\nEMULEBB_LOONG64_RECEIPT_END\n" + terminal + terminal_restore + poweroff
    shared = {**pins, "runtimeExecuted": False, "publicationEligible": False, "toolMediaSha256": "4" * 64}
    members = {
        "installer-media.json": media,
        "install/install-serial.log": install, "install/first-boot-serial.log": boot,
        "install/install-exit.json": exit_document(install), "install/first-boot-exit.json": exit_document(boot),
        "install/installed-proof.json": encode(proof),
        "runtime-fixture.json": encode({
            **shared, "workflow": workflow, "schema": "emulebb.rust.loongarch-runtime-fixture/1",
            "status": "verified-guest-inputs", "version": version, "channel": channel, "runtimePlatform": "loong64",
        }),
        "runtime-media.json": encode({**shared, "status": "verified-offline-media", "artifact": asset, "isoSha256": "5" * 64}),
        "replay/process.json": encode({"network": "none", "baseSha256": base, "baseColdCheck": cold,
                                       "inputIsoSha256": "5" * 64, "launchToolSha256": tools}),
        "replay/guest.log": runtime, "replay/package-smoke.json": package_report,
        "replay/runtime-exit.json": encode({"serialSha256": sha(runtime), "qemuExit": 0, "guestExit": 0,
                                             "poweredDown": True, "timeout": False, "baseUnchanged": True,
                                             "publicationEligible": False, "coldCheck": cold}),
    }
    for phase in ("install", "first-boot"):
        members[f"install/{phase}-process.json"] = encode({"phase": phase, "network": "none", "machine": "virt", "cpu": "la464"})
    return members, arguments


def archive_pin(tmp_path, members):
    archive = tmp_path / "guest.zip"
    with ZipFile(archive, "w") as bundle:
        for name, data in members.items():
            bundle.writestr(name, data)
    return archive, sha(archive.read_bytes())


@pytest.mark.parametrize("evidence", ["nightly", "stable"], indirect=True)
def test_hosted_loongarch_cli_reads_back_raw_guest_evidence(evidence):
    members, arguments = evidence
    checkout = Path(__file__).resolve().parents[2]
    with TemporaryDirectory(prefix="loongarch-verifier-", dir=get_workspace_output_root()) as temporary:
        directory = Path(temporary)
        archive, digest = archive_pin(directory, members)
        receipt = directory / "verified-guest.json"
        workflow = arguments["workflow"]
        command = [
            sys.executable, "-B", "scripts/verify-loongarch-guest.py",
            "--guest-archive", str(archive), digest,
            "--workflow", workflow["repository"], workflow["runId"], workflow["runAttempt"], workflow["workflowSha"],
            "--installer-sha256", "1" * 64, "--installer-checksums-sha256", "7" * 64,
            "--receipt", str(receipt),
        ]
        for flag, value in arguments.items():
            if flag != "workflow":
                command.extend((f"--{flag.replace('_', '-')}", value))

        # Reproduce the missing variable on the independent hosted readback runner.
        env_without_workspace = dict(os.environ)
        env_without_workspace.pop(WORKSPACE_ROOT_ENV)
        failed = subprocess.run(
            command, cwd=checkout, env=env_without_workspace, capture_output=True, text=True, timeout=10,
        )
        assert failed.returncode != 0 and f"{WORKSPACE_ROOT_ENV} must be set." in failed.stderr
        assert not receipt.exists()

        passed = subprocess.run(command, cwd=checkout, capture_output=True, text=True, timeout=10)
        assert passed.returncode == 0, passed.stderr
        report = json.loads(receipt.read_text(encoding="utf-8"))
        assert report["status"] == "passed" and report["publicationEligible"] is False
        assert report["workflow"] == workflow and report["guestArchiveSha256"] == digest
        assert report["firstBootSerialSha256"] == sha(members["install/first-boot-serial.log"])
        assert report["serialSha256"] == sha(members["replay/guest.log"])


def test_hosted_loongarch_receipt_crosschecks_the_raw_phases_and_exact_package(tmp_path, evidence):
    members, arguments = evidence
    archive, digest = archive_pin(tmp_path, members)
    report = verify_guest_archive(
        archive, guest_archive_sha256=digest, installer_sha256="1" * 64, installer_checksums_sha256="7" * 64, **arguments,
    )
    assert report["status"] == "passed" and report["publicationEligible"] is False
    assert report["workflow"] == arguments["workflow"]
    assert report["baseSha256"] == arguments["base_sha256"] and report["guestArchiveSha256"] == digest
    assert report["serialSha256"] == sha(members["replay/guest.log"])
    assert report["installerSerialSha256"] == sha(members["install/install-serial.log"])
    assert report["firstBootSerialSha256"] == sha(members["install/first-boot-serial.log"])
    assert report["installerChecksumsSha256"] == "7" * 64
    with pytest.raises(ValueError, match="installer media"):
        verify_guest_archive(
            archive, guest_archive_sha256=digest, installer_sha256="1" * 64, installer_checksums_sha256="8" * 64, **arguments,
        )


@pytest.mark.parametrize(("member", "field", "value", "error"), [
    ("install/installed-proof.json", "baseDiskSha256", "0" * 64, "installed disk proof"),
    ("runtime-fixture.json", "workflow", {}, "runtime fixture"),
    ("runtime-media.json", "sbomSha256", "0" * 64, "runtime media"),
    ("replay/process.json", "network", "user", "runtime launch"),
    ("replay/package-smoke.json", "status", "failed", "serial and package receipt disagree"),
    ("replay/runtime-exit.json", "serialSha256", "0" * 64, "runtime exit"),
])
def test_rejects_inconsistent_evidence_even_with_new_archive_pin(tmp_path, evidence, member, field, value, error):
    members, arguments = evidence
    members[member] = encode(json.loads(members[member]) | {field: value})
    archive, digest = archive_pin(tmp_path, members)
    with pytest.raises(ValueError, match=error):
        verify_guest_archive(archive, guest_archive_sha256=digest, **arguments)


def test_rejects_runtime_boot_of_a_different_partition(tmp_path, evidence):
    members, arguments = evidence
    serial = members["replay/guest.log"].replace(b"86788FAD", b"aaaa0000")
    members["replay/guest.log"] = serial
    members["replay/runtime-exit.json"] = encode(json.loads(members["replay/runtime-exit.json"]) | {"serialSha256": sha(serial)})
    archive, digest = archive_pin(tmp_path, members)
    with pytest.raises(ValueError, match="different GPT partitions"):
        verify_guest_archive(archive, guest_archive_sha256=digest, **arguments)
