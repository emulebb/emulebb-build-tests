"""Read back a pinned hosted LoongArch installer and package evidence archive."""
from __future__ import annotations

import argparse
import hashlib
from pathlib import Path
import re
from zipfile import BadZipFile, ZipFile

from .loongarch_guest_smoke import _verify_guest_package
from .loongarch_install_proof import MAX_EXIT_BYTES, UEFI_CONSOLE_CODES, UEFI_DISK_BOOT, prove_installed_guest
from .loongarch_replay_media import FIXTURE_SCHEMA
from .paths import get_workspace_output_root
from .portable_cidata_media import hosted_release_version
from .portable_guest_receipt import MAX_CONSOLE_BYTES, MAX_RECEIPT_BYTES, _clean_console, _object, read_serial_evidence
from .portable_guest_replay import _write_json

SCHEMA = "emulebb.rust.loongarch-guest-verification/1"


def _digest(value: object) -> bool:
    return isinstance(value, str) and re.fullmatch(r"[a-f0-9]{64}", value) is not None


def _require_fields(record: dict, expected: dict, role: str) -> None:
    if any(type(record.get(key)) is not type(value) or record[key] != value for key, value in expected.items()):
        raise ValueError(f"LoongArch {role} differs from the selected input or recorded outcome")


def _cold(record: object) -> bool:
    return (isinstance(record, dict) and record.get("format") == "qcow2"
            and type(record.get("check-errors")) is int and record["check-errors"] == 0)


def _bounded(archive: ZipFile, name: str, maximum: int) -> bytes:
    try:
        size = archive.getinfo(name).file_size
    except KeyError as error:
        raise ValueError(f"LoongArch evidence archive is missing {name}") from error
    if not 0 < size <= maximum:
        raise ValueError(f"LoongArch evidence member exceeds its limit: {name}")
    return archive.read(name)


def _boot_partition(console: bytes) -> bytes:
    clean = UEFI_CONSOLE_CODES.sub(b"", _clean_console(console))
    boot = UEFI_DISK_BOOT.search(clean)
    if boot is None or b"QemuLoadKernelImage: command line:" in clean:
        raise ValueError("LoongArch serial lacks a firmware boot from its installed GPT partition")
    return boot[0].lower().split(b" from ", 1)[1].split(b")/", 1)[0]


def verify_runtime_serial(console: bytes, status: dict, report: dict, pins: dict, *,
                          version: str, channel: str, boot_console: bytes) -> str:
    """Read the native serial and compare it to both retained runtime receipts."""
    runtime = read_serial_evidence("loong64", console)
    _require_fields(status, {
        "serialSha256": runtime["serialSha256"], "qemuExit": 0, "guestExit": 0, "poweredDown": True,
        "timeout": False, "baseUnchanged": True, "publicationEligible": False,
    }, "runtime exit")
    if runtime["guestExit"] != 0 or not runtime["shutdownMarker"] or runtime["guestReport"] != report:
        raise ValueError("LoongArch runtime serial and package receipt disagree")
    if _boot_partition(console) != _boot_partition(boot_console):
        raise ValueError("LoongArch runtime and first boot selected different GPT partitions")
    if not _cold(status.get("coldCheck")):
        raise ValueError("LoongArch runtime overlay failed the cold disk check")
    _verify_guest_package(report, pins)
    result = report["results"][0]
    _require_fields(result, {
        "appBuild": "release", "appChannel": channel, "appPlatform": "loongarch64",
        "appVersion": version, "unauthenticatedStatus": 401,
    }, "native package lifecycle")
    _require_fields(_object_value(result, "portableAbi"), {
        "guestMachine": "loongarch64", "guestOS": "Linux", "target": "loongarch64-unknown-linux-gnu",
    }, "guest ABI")
    _require_fields(_object_value(result, "parallelDownloads"), {"payloadBytesEach": 4 * 1024 * 1024}, "parallel transfer")
    return runtime["serialSha256"]


def _object_value(record: dict, key: str) -> dict:
    value = record.get(key)
    if not isinstance(value, dict):
        raise ValueError(f"LoongArch evidence requires an object for {key}")
    return value


def verify_guest_archive(
    path: Path, *, guest_archive_sha256: str, asset: str, source_sha: str, harness_sha: str,
    package_sha256: str, manifest_sha256: str, sbom_sha256: str, base_sha256: str, workflow: dict,
    installer_sha256: str | None = None, installer_checksums_sha256: str | None = None,
    channel: str = "nightly",
) -> dict:
    """Verify one completed same-run guest by rereading its raw serial and receipts."""
    pins = {
        "sourceSha": source_sha, "harnessSha": harness_sha, "packageSha256": package_sha256,
        "manifestSha256": manifest_sha256, "sbomSha256": sbom_sha256,
    }
    if (not all(_digest(pin) for pin in (guest_archive_sha256, package_sha256, manifest_sha256, sbom_sha256, base_sha256))
            or not all(re.fullmatch(r"[a-f0-9]{40}", pin) for pin in (source_sha, harness_sha))):
        raise ValueError("LoongArch verification requires independent full source and digest pins")
    installer_pins = {}
    if installer_sha256 is not None or installer_checksums_sha256 is not None:
        if not (_digest(installer_sha256) and _digest(installer_checksums_sha256)):
            raise ValueError("Select both independent LoongArch installer and signed checksum pins")
        installer_pins = {"installerSha256": installer_sha256, "signedManifestSha256": installer_checksums_sha256}
    match = re.fullmatch(r"emulebb-rust-v(.+)-linux-loong64-gnu\.tar\.zst", asset)
    if match is None or not hosted_release_version(match[1], channel, source_sha, workflow):
        raise ValueError("LoongArch verification requires the source-bound release package name")
    version = match[1]
    if (set(workflow) != {"repository", "runId", "runAttempt", "workflowSha"}
            or workflow["repository"] not in {"emulebb/emulebb-build", "emulebb/emulebb-rust"}
            or not all(re.fullmatch(r"[1-9][0-9]*", workflow[key]) for key in ("runId", "runAttempt"))
            or not re.fullmatch(r"[a-f0-9]{40}", workflow["workflowSha"])):
        raise ValueError("LoongArch verification requires the exact hosted workflow identity")
    if path.is_symlink() or not path.is_file() or not 0 < path.stat().st_size <= 4 * MAX_CONSOLE_BYTES:
        raise ValueError("Select a regular bounded LoongArch guest evidence ZIP")
    with path.open("rb") as stream:
        if hashlib.file_digest(stream, "sha256").hexdigest() != guest_archive_sha256:
            raise ValueError("LoongArch guest archive differs from its independently selected SHA-256")
        stream.seek(0)
        with ZipFile(stream) as archive:
            names = archive.namelist()
            if len(names) != len(set(names)):
                raise ValueError("LoongArch guest archive contains duplicate members")
            return _verify_members(
                archive, pins, base_sha256, workflow, asset, version, channel, guest_archive_sha256, installer_pins,
            )


def _verify_members(
    archive: ZipFile, pins: dict, base: str, workflow: dict, asset: str, version: str,
    channel: str, digest: str, installer_pins: dict,
) -> dict:
    def doc(name):
        return _object(_bounded(archive, name, MAX_RECEIPT_BYTES))

    boot_console = _bounded(archive, "install/first-boot-serial.log", MAX_CONSOLE_BYTES)
    install = prove_installed_guest(
        _bounded(archive, "install/install-serial.log", MAX_CONSOLE_BYTES),
        _bounded(archive, "install/install-exit.json", MAX_EXIT_BYTES),
        boot_console,
        _bounded(archive, "install/first-boot-exit.json", MAX_EXIT_BYTES),
    )
    saved = doc("install/installed-proof.json")
    _require_fields(saved, {**install, "baseDiskSha256": base}, "installed disk proof")
    if not _cold(saved.get("coldDiskCheck")):
        raise ValueError("LoongArch installed base failed the cold disk check")
    for phase in ("install", "first-boot"):
        _require_fields(doc(f"install/{phase}-process.json"),
                        {"phase": phase, "network": "none", "machine": "virt", "cpu": "la464"}, phase)
    media_bytes = _bounded(archive, "installer-media.json", MAX_RECEIPT_BYTES)
    install_media = _object(media_bytes)
    _require_fields(install_media, {
        **installer_pins,
        "schema": "emulebb.rust.loongarch-installer-media/1", "status": "verified-offline-installer-media",
        "mediaNetwork": "none", "runtimeExecuted": False, "publicationEligible": False,
    }, "installer media")
    installer_digest = install_media.get("installerSha256")
    installer_checksums = install_media.get("signedManifestSha256")
    kernel = _object_value(install_media, "kernel").get("sha256")
    initrd = _object_value(install_media, "initrd").get("sha256")
    if not all(_digest(value) for value in (installer_digest, installer_checksums, kernel, initrd)):
        raise ValueError("LoongArch installer media requires the ISO, signed checksums, kernel, and initrd digests")
    _require_fields(saved, {
        "installerSha256": installer_digest, "mediaReceiptSha256": hashlib.sha256(media_bytes).hexdigest(),
        "kernelSha256": kernel, "initrdSha256": initrd,
    }, "installer media used by the installed disk")
    fixture = doc("runtime-fixture.json")
    _require_fields(fixture, {
        **pins, "schema": FIXTURE_SCHEMA, "status": "verified-guest-inputs", "version": version,
        "channel": channel, "runtimePlatform": "loong64", "workflow": workflow,
        "runtimeExecuted": False, "publicationEligible": False,
    }, "runtime fixture")
    if "replayScope" in fixture:
        raise ValueError("LoongArch hosted verification requires a same-run runtime fixture")
    tools_digest = fixture.get("toolMediaSha256")
    runtime_media = doc("runtime-media.json")
    _require_fields(runtime_media, {
        **pins, "artifact": asset, "status": "verified-offline-media", "toolMediaSha256": tools_digest,
        "runtimeExecuted": False, "publicationEligible": False,
    }, "runtime media")
    iso_digest = runtime_media.get("isoSha256")
    if not _digest(iso_digest) or not _digest(tools_digest):
        raise ValueError("LoongArch runtime evidence requires pinned runtime and tools media")
    process = doc("replay/process.json")
    _require_fields(process, {"baseSha256": base, "inputIsoSha256": iso_digest, "network": "none"}, "runtime launch")
    if not _cold(process.get("baseColdCheck")):
        raise ValueError("LoongArch replay did not confirm the installed base cold check")
    installed_tools, replay_tools = (_object_value(row, "launchToolSha256") for row in (saved, process))
    for role in ("qemu", "qemu_img", "firmware"):
        if not _digest(installed_tools.get(role)) or replay_tools.get(role) != installed_tools[role]:
            raise ValueError("LoongArch install and runtime used different QEMU or firmware")
    serial = verify_runtime_serial(
        _bounded(archive, "replay/guest.log", MAX_CONSOLE_BYTES),
        doc("replay/runtime-exit.json"), doc("replay/package-smoke.json"),
        {**pins, "artifact": asset}, version=version, channel=channel, boot_console=boot_console,
    )
    return {
        "schema": SCHEMA, "status": "passed", "target": "loong64", "workflow": workflow, "asset": asset, **pins,
        "guestArchiveSha256": digest, "serialSha256": serial, "baseSha256": base,
        "installerSerialSha256": install["installerSerialSha256"], "firstBootSerialSha256": install["serialSha256"],
        "installerExitSha256": install["installerExitSha256"], "firstBootExitSha256": install["firstBootExitSha256"],
        "installerSha256": installer_digest, "installerChecksumsSha256": installer_checksums, "publicationEligible": False,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--guest-archive", nargs=2, metavar=("PATH", "SHA256"), required=True)
    parser.add_argument("--workflow", nargs=4, metavar=("REPOSITORY", "RUN_ID", "ATTEMPT", "WORKFLOW_SHA"), required=True)
    parser.add_argument("--receipt", type=Path, required=True)
    parser.add_argument("--channel", choices=("nightly", "stable"), default="nightly")
    parser.add_argument("--installer-sha256")
    parser.add_argument("--installer-checksums-sha256")
    for name in ("asset", "source-sha", "harness-sha", "package-sha256", "manifest-sha256", "sbom-sha256", "base-sha256"):
        parser.add_argument(f"--{name}", required=True)
    args = vars(parser.parse_args())
    archive, digest = args.pop("guest_archive")
    workflow = dict(zip(("repository", "runId", "runAttempt", "workflowSha"), args.pop("workflow"), strict=True))
    output = get_workspace_output_root().resolve(strict=True)
    receipt = args.pop("receipt")
    if receipt.is_symlink() or not receipt.resolve().is_relative_to(output) or receipt.exists() or not receipt.parent.is_dir():
        parser.error("Select a fresh receipt under the workspace output root")
    try:
        result = verify_guest_archive(Path(archive), guest_archive_sha256=digest, workflow=workflow, **args)
        _write_json(receipt, result)
    except (BadZipFile, KeyError, OSError, TypeError, ValueError) as error:
        parser.error(str(error))
    print(receipt)
