"""Rebind a pinned ARMv7 or RISC-V GNU guest initramfs to an exact local package."""

from __future__ import annotations

import argparse
import hashlib
from io import BytesIO
import json
import os
from pathlib import Path
import re
import stat
import subprocess
from tempfile import TemporaryDirectory
from typing import BinaryIO
from zipfile import ZipFile, ZipInfo

from . import armv7_resource_admission, rust_cgroup_budget
from .mechanical_guest_volume import local_media_volume, mechanical_volume_lease
from .paths import get_required_emule_workspace_root, get_workspace_output_root
from .portable_cidata_media import _archive, local_single_transfer_runner
from .portable_guest_replay import Input, _cold_check, _pinned_document
from .rust_local_ed2k import file_sha256

TARGETS = ("armv7", "riscv64")
PREFIX = "qualification-inputs/"
GUEST_INPUTS = PREFIX + "inputs.json"
MAGIC = b"070701"
TRAILER = "TRAILER!!!"
HEADER_BYTES = 110
MAX_NAME_BYTES = 4096
MAX_ENTRIES = 65_536
MAX_ARCHIVE_BYTES = 512 * 1024**2
MAX_INPUTS_BYTES = 1024**2
BLOCK = 1024**2
SHA256 = r"[a-f0-9]{64}"
GIT_SHA = r"[a-f0-9]{40}"
REVISION_FIELDS = ("sourceSha", "harnessSha", "toolingSha", "builderSha")
STABLE_FIELDS = (*REVISION_FIELDS, "version", "packageSha256", "manifestSha256")


def _take(stream: BinaryIO, count: int) -> bytes:
    data = stream.read(count)
    if len(data) != count:
        raise ValueError("Truncated newc initramfs")
    return data


def _pad(length: int) -> int:
    return -length % 4


def _entry(source: BinaryIO) -> tuple[str, list[int], bytes]:
    header = _take(source, HEADER_BYTES)
    if not header.startswith(MAGIC) or re.fullmatch(rb"[0-9a-fA-F]{104}", header[6:]) is None:
        raise ValueError("Expected an uncompressed newc initramfs")
    fields = [int(header[i:i + 8], 16) for i in range(6, HEADER_BYTES, 8)]
    name_size = fields[11]
    if not 2 <= name_size <= MAX_NAME_BYTES or fields[12] != 0:
        raise ValueError("Unsupported newc header fields")
    raw_name = _take(source, name_size)
    padding = _take(source, _pad(HEADER_BYTES + name_size))
    name = raw_name[:-1].decode("utf-8")
    if raw_name[-1:] != b"\0" or "\0" in name or any(padding) or "\\" in name or (
        name != "." and any(part in {"", ".", ".."} for part in name.split("/"))
    ):
        raise ValueError("Invalid newc member name or alignment")
    return name, fields, header + raw_name + padding


def _transfer(
    source: BinaryIO, size: int, *, output: BinaryIO | None = None, digest=None, member_digest=None,
) -> None:
    while size:
        data = _take(source, min(size, BLOCK))
        size -= len(data)
        if output is not None:
            output.write(data)
        if digest is not None:
            digest.update(data)
        if member_digest is not None:
            member_digest.update(data)


def _new_header(output: BinaryIO, inode: int, name: str, size: int, mode: int, *,
                links: int = 1, device: tuple[int, int] = (0, 0)) -> None:
    raw_name = name.encode("utf-8") + b"\0"
    if inode >= 2**32 or output.tell() + HEADER_BYTES + len(raw_name) + size + 6 > MAX_ARCHIVE_BYTES:
        raise ValueError("Generated newc initramfs exceeds the supported size")
    fields = (inode, mode, 0, 0, links, 0, size, 0, 0, *device, len(raw_name), 0)
    header = MAGIC + b"".join(f"{field:08x}".encode("ascii") for field in fields)
    output.write(header + raw_name + b"\0" * _pad(len(header) + len(raw_name)))


def _armv7_admission_entrypoint(output: Path) -> Input:
    """Bundle the maintained ARMv7 guest entrypoint and its two runtime modules."""
    entrypoint = Path(__file__).resolve().parents[1] / "scripts" / "armv7-resource-admission-init.py"
    with output.open("xb") as stream:
        # WHY: The signed Debian guest closure pins Python 3.13. A zipapp keeps
        # the capability probe in one executable member of the verified CPIO.
        stream.write(b"#!/usr/bin/python3.13\n")
        with ZipFile(stream, "w") as app:
            app.writestr(ZipInfo("__main__.py"), entrypoint.read_bytes())
            app.writestr(ZipInfo("emule_test_harness/__init__.py"), b"")
            for module in (armv7_resource_admission, rust_cgroup_budget):
                source = Path(module.__file__)
                app.writestr(ZipInfo("emule_test_harness/" + source.name), source.read_bytes())
    return Input(output, file_sha256(output))


def _layout(target: str, fixture: dict) -> set[str]:
    if (
        fixture["schema"] != f"emulebb.{target}-native-fixture/1"
        or fixture.get("publicationEligible") is not False or fixture.get("status") != "staged"
        or any(re.fullmatch(GIT_SHA, fixture[field]) is None for field in REVISION_FIELDS)
        or re.fullmatch(SHA256, fixture["bootImageSha256"]) is None
        or re.fullmatch(r"[0-9][a-zA-Z0-9.+-]*", fixture["version"]) is None
    ):
        raise ValueError("Expected an exact staged local native guest fixture receipt")
    stem = f'emulebb-rust-v{fixture["version"]}-linux-{target}-gnu'
    release = {f"release/{stem}{suffix}" for suffix in (".tar.zst", ".tar.zst.manifest.json", ".sbom.spdx.json")}
    names = {"contract.yaml", "rust-git.tar.gz", "harness-git.tar.gz", f"run-{target}-portable-guest.py"} | release
    hashes = fixture["files"]
    if (hashes.keys() != names or any(re.fullmatch(SHA256, digest) is None for digest in hashes.values())
            or hashes[f"release/{stem}.tar.zst"] != fixture["packageSha256"]
            or hashes[f"release/{stem}.tar.zst.manifest.json"] != fixture["manifestSha256"]):
        raise ValueError("Incorrect guest fixture package or input inventory")
    return release | {"rust-git.tar.gz", "harness-git.tar.gz"}


def _copy_template(
    source: BinaryIO, output: BinaryIO, template: Input, target: str, fixture: dict, replaced: set[str],
    *, runner: BytesIO | None = None,
) -> tuple[dict, int]:
    expected = {PREFIX + name: digest for name, digest in fixture["files"].items()}
    removed = {PREFIX + name for name in replaced} | {GUEST_INPUTS}
    dirs = {PREFIX.rstrip("/"), PREFIX + "release"}
    seen = set()
    init_inputs = None
    inode = 0
    digest = hashlib.sha256()
    for _ in range(MAX_ENTRIES):
        name, fields, header = _entry(source)
        digest.update(header)
        record_inode, mode, uid, gid, links, _, size, *_ = fields
        if source.tell() + size + _pad(size) > MAX_ARCHIVE_BYTES:
            raise ValueError("Template newc initramfs exceeds the supported size")
        if name == TRAILER:
            if size:
                raise ValueError("Unexpected newc trailer contents")
            tail = source.read(BLOCK + 1)
            if len(tail) > MAX_NAME_BYTES or any(tail):
                raise ValueError("Unexpected data after the newc trailer")
            digest.update(tail)
            break
        if name in seen or uid or gid:
            raise ValueError("Unexpected duplicate or ownership in the native guest initramfs")
        seen.add(name)
        inode = max(inode, record_inode)
        if name in dirs and not stat.S_ISDIR(mode):
            raise ValueError("Guest qualification directory has the wrong newc mode")
        member = name in expected or name == GUEST_INPUTS
        if member and (not stat.S_ISREG(mode) or links != 1):
            raise ValueError("Guest qualification files must be regular newc members")
        if name.startswith(PREFIX) and name not in dirs and not member:
            raise ValueError("Unexpected guest qualification member")
        if name == GUEST_INPUTS:
            if size > MAX_INPUTS_BYTES:
                raise ValueError("Guest inputs record is too large")
            data = _take(source, size)
            digest.update(data)
            init_inputs = json.loads(data)
        else:
            destination = None if name in removed else output
            if destination is not None:
                destination.write(header)
            member_digest = hashlib.sha256() if member else None
            if runner is not None and name == PREFIX + f"run-{target}-portable-guest.py":
                if size > MAX_INPUTS_BYTES:
                    raise ValueError("Guest runner is too large")
                destination = runner
            _transfer(source, size, output=destination, digest=digest, member_digest=member_digest)
            if member_digest is not None and member_digest.hexdigest() != expected[name]:
                raise ValueError(f"Template guest member differs from its exact pin: {name}")
        padding = _take(source, _pad(size))
        digest.update(padding)
        if any(padding):
            raise ValueError("Invalid newc member padding")
        if name not in removed:
            output.write(padding)
    else:
        raise ValueError("Missing newc trailer within the entry limit")
    if digest.hexdigest() != template.digest:
        raise ValueError("Template initramfs SHA-256 differs")
    required = dirs | expected.keys() | {GUEST_INPUTS}
    if (required - seen or not isinstance(init_inputs, dict)
            or init_inputs.get("schema") != f"emulebb.{target}-native-fixture-inputs/1"
            or init_inputs.get("files") != fixture["files"]
            or any(init_inputs.get(field) != fixture[field] for field in STABLE_FIELDS)):
        raise ValueError("Embedded guest inputs differ from the pinned fixture receipt")
    return init_inputs, inode


def seal_initramfs(
    target: str, template: Input, fixture_pin: Input, package: Input, manifest_sha: str, rust_git: Input,
    harness_git: Input, *, source_sha: str, harness_sha: str, output: Path, local_contract: Input | None = None,
    armv7_admission: bool = False,
) -> dict:
    """Replace the archive payload without rebuilding or extracting the native guest closure."""
    if output.exists():
        raise FileExistsError(output)
    if armv7_admission and (target != "armv7" or local_contract is not None
                            or os.environ.get("GITHUB_ACTIONS") == "true"):
        raise ValueError("Resource admission requires a local ARMv7 boot with no single-transfer override")
    if any(re.fullmatch(GIT_SHA, sha) is None for sha in (source_sha, harness_sha)):
        raise ValueError("Provide the exact Rust and Harness source commits")
    if fixture_pin.path.stat().st_size > MAX_INPUTS_BYTES:
        raise ValueError("Template fixture receipt is too large")
    fixture_pin.verify()
    fixture = json.loads(fixture_pin.path.read_bytes())
    replaced = _layout(target, fixture)
    if template.digest != fixture["initramfsSha256"] or template.path.stat().st_size != fixture["initramfsBytes"]:
        raise ValueError("Template initramfs differs from the fixture receipt")
    if not 0 < fixture["initramfsBytes"] <= MAX_ARCHIVE_BYTES:
        raise ValueError("Template initramfs exceeds the supported size")
    stem = package.path.name.removesuffix(".tar.zst")
    input_sizes = {
        package.path: MAX_ARCHIVE_BYTES, rust_git.path: MAX_ARCHIVE_BYTES, harness_git.path: MAX_ARCHIVE_BYTES,
        package.path.with_name(package.path.name + ".manifest.json"): MAX_INPUTS_BYTES,
        package.path.with_name(stem + ".sbom.spdx.json"): MAX_ARCHIVE_BYTES,
    }
    if any(path.stat().st_size > limit for path, limit in input_sizes.items()):
        raise ValueError("Replacement guest payload exceeds the supported size")
    package.verify()
    archive, manifest, sbom = _archive(target, package, manifest_sha, source_sha)
    new_files = {"rust-git.tar.gz": rust_git, "harness-git.tar.gz": harness_git,
                 **{f"release/{item.path.name}": item for item in (package, manifest, sbom)}}
    runner_name = f"run-{target}-portable-guest.py"
    runner = None
    if local_contract is not None:
        runner = BytesIO()
        replaced.update({"contract.yaml", runner_name})
        new_files["contract.yaml"] = local_contract
    with TemporaryDirectory(dir=output.parent, prefix="portable-initramfs-") as scratch:
        entrypoint = armv7_resource_admission.GUEST_ENTRYPOINT
        if armv7_admission:
            new_files[entrypoint] = _armv7_admission_entrypoint(Path(scratch) / entrypoint)
        staged = Path(scratch) / "fixture.cpio"
        with template.path.open("rb") as prior, staged.open("xb") as result:
            pins, inode = _copy_template(prior, result, template, target, fixture, replaced, runner=runner)
            if runner is not None:
                launcher = Path(scratch) / runner_name
                launcher.write_bytes(local_single_transfer_runner(runner.getvalue()))
                new_files[runner_name] = Input(launcher, file_sha256(launcher))
            pins.update(
                sourceSha=source_sha, harnessSha=harness_sha, version=archive["version"],
                toolingSha=archive["source"]["emulebbTooling"]["commit"],
                builderSha=archive["source"]["emulebbBuild"]["commit"],
                packageSha256=package.digest, manifestSha256=manifest.digest,
                files={**{name: sha for name, sha in pins["files"].items() if name not in replaced},
                       **{name: item.digest for name, item in new_files.items()}},
            )
            for name, item in sorted(new_files.items()):
                inode += 1
                size = item.path.stat().st_size
                mode = 0o755 if armv7_admission and name == entrypoint else 0o644
                _new_header(result, inode, PREFIX + name, size, stat.S_IFREG | mode)
                digest = hashlib.sha256()
                with item.path.open("rb") as member:
                    _transfer(member, size, output=result, digest=digest)
                    if member.read(1) or digest.hexdigest() != item.digest:
                        raise ValueError(f"Replacement guest payload differs from its pin: {name}")
                result.write(b"\0" * _pad(size))
            data = json.dumps(pins, indent=2, sort_keys=True).encode("utf-8") + b"\n"
            _new_header(result, inode + 1, GUEST_INPUTS, len(data), stat.S_IFREG | 0o644)
            result.write(data + b"\0" * _pad(len(data)))
            _new_header(result, inode + 2, TRAILER, 0, 0)
        initrd_sha = file_sha256(staged)
        os.link(staged, output)
    return {
        "schema": "emulebb.rust.portable-replay-media/1", "target": target, "status": "verified",
        "sourceSha": source_sha, "harnessSha": harness_sha, "packageSha256": package.digest,
        "manifestSha256": manifest.digest, "bootImageSha256": fixture["bootImageSha256"],
        "templateSha256": template.digest, "templateFixtureSha256": fixture_pin.digest,
        "initramfsSha256": initrd_sha, "members": pins["files"], "runtimeExecuted": False, "publicationEligible": False,
        **({"smokeScope": "single-transfer", "openApiSha256": local_contract.digest} if local_contract else {}),
        **({"smokeScope": armv7_resource_admission.MEDIA_SCOPE} if armv7_admission else {}),
    }


def _seal_local_media(
    target: str, pins: list[Input], manifest_sha: str, source_sha: str, harness_sha: str,
    output: Path, profile: Path, contract: Input | None, image: Input, signed_boot: Input,
    workspace: Path, reports: Path, *, armv7_admission: bool = False,
) -> dict:
    package = pins[2].path
    sidecars = [package.with_name(package.name + ".manifest.json"),
                package.with_name(package.name.removesuffix(".tar.zst") + ".sbom.spdx.json")]
    volume = local_media_volume(output, workspace, reports, [
        *(pin.path for pin in (*pins, contract, image, signed_boot) if pin is not None), *sidecars,
    ])
    if not profile.is_relative_to(volume) or profile.suffix != ".qcow2" or not profile.parent.is_dir():
        raise ValueError("Put the fresh .qcow2 profile disk on the selected mechanical volume")
    if image.path.stem.lower() != "qemu-img":
        raise ValueError("The local profile disk requires a pinned qemu-img")
    with mechanical_volume_lease(volume) as lease:
        if output.exists() or profile.exists():
            raise FileExistsError("Use fresh initramfs and profile disk paths")
        fixture = _pinned_document(pins[1])
        _layout(target, fixture)
        profile_sha, profile_size = fixture.get("profileDiskSha256"), fixture.get("profileDiskBytes")
        if re.fullmatch(SHA256, str(profile_sha)) is None or type(profile_size) is not int or profile_size <= 0:
            raise ValueError("The historical fixture must independently pin the pristine profile disk bytes")
        boot = _pinned_document(signed_boot)
        if (boot.get("schema") != f"emulebb.{target}.media-preflight/1" or boot.get("status") != "passed"
                or boot.get("origin") != "github-actions" or boot.get("runtimeExecuted") is not False
                or boot.get("publicationEligible") is not False
                or boot.get("kernelSha256") != fixture["bootImageSha256"]):
            raise ValueError("Signed media preflight must confirm the exact fixture kernel")
        firmware_sha = boot.get("firmwareSha256")
        if target == "riscv64" and re.fullmatch(SHA256, str(firmware_sha)) is None:
            raise ValueError("RISC-V signed media preflight must pin the exact OpenSBI firmware")
        image.verify()
        with TemporaryDirectory(prefix="initramfs-local-media-", dir=lease) as scratch:
            staged_profile = Path(scratch) / "profile.qcow2"
            staged_initrd = Path(scratch) / "guest.cpio"
            subprocess.run(
                [str(image.path), "create", "-q", "-f", "qcow2", str(staged_profile), "8G"],
                capture_output=True, timeout=90, check=True,
            )
            disk_check = _cold_check(image.path, staged_profile)
            if disk_check.get("commandExit") != 0 or disk_check.get("check-errors") != 0:
                raise ValueError("Cold check of the fresh profile disk failed")
            if staged_profile.stat().st_size != profile_size or file_sha256(staged_profile) != profile_sha:
                raise ValueError("Generated profile disk differs from the independently pinned pristine disk")
            media = seal_initramfs(
                target, *pins[:3], manifest_sha, *pins[3:], source_sha=source_sha, harness_sha=harness_sha,
                output=staged_initrd, local_contract=contract, armv7_admission=armv7_admission,
            )
            os.link(staged_profile, profile)
            staged_profile.unlink()
            profile.chmod(stat.S_IREAD if os.name == "nt" else 0o444)
            os.link(staged_initrd, output)
    return {**media, "profileDiskSha256": profile_sha, "profileDiskBytes": profile_size,
            "signedBootReceiptSha256": signed_boot.digest,
            **({"firmwareSha256": firmware_sha} if target == "riscv64" else {})}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("target", choices=TARGETS)
    for flag in ("template", "template-fixture", "package", "rust-git", "harness-git"):
        parser.add_argument(f"--{flag}", nargs=2, metavar=("PATH", "SHA256"), required=True)
    for flag in ("manifest-sha256", "source-sha", "harness-sha"):
        parser.add_argument(f"--{flag}", required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--receipt", type=Path, required=True)
    scope = parser.add_mutually_exclusive_group()
    scope.add_argument("--local-single-transfer-contract", nargs=2, metavar=("PATH", "SHA256"),
                       help="Select a nonpublishing single-transfer replay with this exact OpenAPI contract")
    scope.add_argument("--local-armv7-resource-admission", action="store_true",
                       help="Seal a short local capability probe without running the mixed workload")
    parser.add_argument("--local-qemu-img", nargs=2, metavar=("PATH", "SHA256"))
    parser.add_argument("--local-profile-disk", type=Path)
    parser.add_argument("--local-signed-boot-receipt", nargs=2, metavar=("PATH", "SHA256"))
    args = parser.parse_args()
    output, receipt = args.output.resolve(), args.receipt.resolve()
    workspace = get_required_emule_workspace_root().resolve(strict=True)
    reports = get_workspace_output_root().resolve(strict=True)
    if (output.suffix != ".cpio" or output.is_relative_to(workspace) or not receipt.is_relative_to(reports)
            or output == receipt or any(path.exists() or not path.parent.is_dir() for path in (output, receipt))):
        parser.error("Use a fresh .cpio outside sources and a fresh receipt under the workspace output root")
    local_fields = (args.local_single_transfer_contract or args.local_armv7_resource_admission,
                    args.local_qemu_img, args.local_profile_disk, args.local_signed_boot_receipt)
    if any(local_fields) and not all(local_fields):
        parser.error("Local replay requires the replay scope, qemu-img, profile disk path, and signed boot receipt")
    if (args.local_armv7_resource_admission and args.target != "armv7"
            or any(local_fields) and os.environ.get("GITHUB_ACTIONS") == "true"):
        parser.error("Local replay requires a local guest and resource admission requires ARMv7")
    profile = args.local_profile_disk.resolve() if args.local_profile_disk else None
    if profile in {output, receipt}:
        parser.error("Use distinct paths for the initramfs, profile disk, and receipt")
    try:
        pins = [Input(Path(path).resolve(strict=True), digest) for path, digest in (
            args.template, args.template_fixture, args.package, args.rust_git, args.harness_git,
        )]
        if all(local_fields):
            image, signed_boot = (
                Input(Path(path).resolve(strict=True), digest)
                for path, digest in (args.local_qemu_img, args.local_signed_boot_receipt)
            )
            contract = None
            if args.local_single_transfer_contract:
                path, digest = args.local_single_transfer_contract
                contract = Input(Path(path).resolve(strict=True), digest)
            result = _seal_local_media(
                args.target, pins, args.manifest_sha256, args.source_sha, args.harness_sha, output,
                profile, contract, image, signed_boot, workspace, reports, armv7_admission=args.local_armv7_resource_admission,
            )
        else:
            result = seal_initramfs(
                args.target, *pins[:3], args.manifest_sha256, *pins[3:],
                source_sha=args.source_sha, harness_sha=args.harness_sha, output=output,
            )
        with receipt.open("x", encoding="utf-8", newline="\n") as stream:
            json.dump(result, stream, indent=2, sort_keys=True)
            stream.write("\n")
    except (OSError, KeyError, TypeError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        parser.error(str(error))
    print(receipt)


if __name__ == "__main__":
    main()
