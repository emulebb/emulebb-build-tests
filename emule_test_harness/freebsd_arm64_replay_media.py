"""Seal pinned archive-based FreeBSD ARM64 replay inputs as a read-only CIDATA ISO."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
from tempfile import TemporaryDirectory

from .paths import get_required_emule_workspace_root, get_workspace_output_root
from .portable_cidata_media import _assemble
from .portable_guest_replay import Input
from .rust_local_ed2k import file_sha256

TARGET = "freebsd-arm64"
INPUT_DIGESTS = {
    "contract.yaml": "openApiSha256", "closure.json": "nativePackageClosureSha256",
    "harness.tar": "harnessArchiveSha256", "rust.tar": "rustArchiveSha256",
    "portable.tar.zst": "archiveSha256", "portable-manifest.json": "archiveManifestSha256",
    "portable-sbom.json": "archiveSbomSha256",
}
CORE_MEMBERS = INPUT_DIGESTS.keys() | {
    "meta-data", "user-data", "bootstrap.sh", "runner.py", "inputs.json", "install-order.txt", "native-test.gz",
}
# FreeBSD package epochs appear after a comma in the package filename.
PACKAGE_NAME = r"[a-zA-Z0-9][a-zA-Z0-9_.+,~-]*\.pkg"
SHA256 = r"[a-f0-9]{64}"


def _member_hashes(authority: Path) -> dict[str, str]:
    hashes = {}
    seen_names = set()
    for line in authority.read_text(encoding="ascii").splitlines():
        match = re.fullmatch(rf"({SHA256})[ \t]+([^\r\n]+)", line)
        if match is None:
            raise ValueError("Expected a SHA-256 and relative member path on every checksum line")
        digest, name = match.groups()
        if name not in CORE_MEMBERS and re.fullmatch(rf"packages/{PACKAGE_NAME}", name) is None:
            raise ValueError(f"Unexpected FreeBSD CIDATA member: {name}")
        if name.casefold() in seen_names:
            raise ValueError(f"Duplicate FreeBSD CIDATA member: {name}")
        seen_names.add(name.casefold())
        hashes[name] = digest
    if CORE_MEMBERS - hashes.keys():
        raise ValueError("FreeBSD CIDATA checksum record is missing required members")
    return hashes


def _validate_inputs(directory: Path, checksum_pin: Input, runtime_inputs_sha256: str) -> tuple[dict, dict, dict]:
    checksum_pin.verify()
    hashes = _member_hashes(checksum_pin.path)
    if hashes["inputs.json"] != runtime_inputs_sha256:
        raise ValueError("Runtime inputs SHA-256 differs from the CIDATA checksum record")
    files = {}
    for name, digest in hashes.items():
        path = (directory / name).resolve(strict=True)
        if not path.is_relative_to(directory):
            raise ValueError(f"FreeBSD CIDATA input resolves outside the staging directory: {name}")
        Input(path, digest).verify()
        files[name] = path

    inputs = json.loads(files["inputs.json"].read_bytes())
    if inputs["schema"] != "emulebb.freebsd-arm64-runtime-inputs/1" or any(
        re.fullmatch(r"[a-f0-9]{40}", inputs[field]) is None for field in ("sourceSha", "toolingSha", "harnessSha")
    ) or re.fullmatch(SHA256, inputs["bootImageSha256"]) is None:
        raise ValueError("Expected exact archive-based FreeBSD ARM64 runtime inputs")
    for name, field in INPUT_DIGESTS.items():
        if inputs[field] != hashes[name]:
            raise ValueError(f"Runtime inputs pin differs for {name}")

    manifest = json.loads(files["portable-manifest.json"].read_bytes())
    if (manifest["schema"], manifest["channel"], manifest["platform"], manifest["target"]) != (
        "emulebb.rust.package/2", "development", TARGET, "aarch64-unknown-freebsd"
    ) or manifest["sourceDirty"] is not False or (
        manifest["source"]["emulebbRust"]["commit"], manifest["sha256"], manifest["sbomSha256"],
        manifest["nativeDaemonSha256"], len(manifest["files"])
    ) != (
        inputs["sourceSha"], inputs["archiveSha256"], inputs["archiveSbomSha256"],
        inputs["daemonSha256"], inputs["archiveFileCount"],
    ):
        raise ValueError("Portable archive manifest differs from the exact native runtime inputs")

    closure = json.loads(files["closure.json"].read_bytes())
    if (closure["schema"], closure["status"], closure["abi"]) != (
        "emulebb.freebsd-arm64-pkg-closure/1", "passed", "FreeBSD:15:aarch64"
    ):
        raise ValueError("Expected a verified FreeBSD 15 ARM64 native package closure")
    order = []
    for item in closure["installationOrder"]:
        name = f"packages/{item['file']}"
        if name not in hashes or item["sha256"] != hashes[name] or item["sizeBytes"] != files[name].stat().st_size:
            raise ValueError(f"CIDATA package differs from its native closure entry: {name}")
        order.append(item["file"])
    if not order or len(order) != len(set(order)) or set(order) != {
        name.removeprefix("packages/") for name in hashes if name.startswith("packages/")
    } or files["install-order.txt"].read_text(encoding="ascii").splitlines() != order:
        raise ValueError("CIDATA package inventory or install order differs from the native closure")
    return files, hashes, inputs


def seal_replay_media(directory: Path, checksum_pin: Input, runtime_inputs_sha256: str, output: Path) -> dict:
    """Verify, assemble and read back one local installation fixture."""
    files, hashes, inputs = _validate_inputs(directory.resolve(strict=True), checksum_pin, runtime_inputs_sha256)
    with TemporaryDirectory(dir=output.parent, prefix="freebsd-cidata-") as scratch:
        staged = Path(scratch)
        guest_checksums = staged / "sha256.txt"
        guest_checksums.write_text(
            "".join(f"{digest}  {name}\n" for name, digest in sorted(hashes.items())),
            encoding="ascii", newline="\n",
        )
        files["sha256.txt"] = guest_checksums
        hashes["sha256.txt"] = file_sha256(guest_checksums)
        iso = staged / "fixture.iso"
        _assemble(iso, TARGET, files, hashes)
        iso_sha = file_sha256(iso)
        os.link(iso, output)
    return {
        "schema": "emulebb.rust.portable-replay-media/1", "target": TARGET, "status": "verified",
        "sourceSha": inputs["sourceSha"], "harnessSha": inputs["harnessSha"],
        "bootImageSha256": inputs["bootImageSha256"], "packageSha256": inputs["archiveSha256"],
        "manifestSha256": inputs["archiveManifestSha256"], "runtimeInputsSha256": runtime_inputs_sha256,
        "sourceChecksumsSha256": checksum_pin.digest, "isoSha256": iso_sha, "members": hashes,
        "runtimeExecuted": False, "publicationEligible": False,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--directory", required=True, type=Path, help="Staged CIDATA members including inputs.json")
    parser.add_argument("--checksums", required=True, nargs=2, metavar=("PATH", "SHA256"),
                        help="Pinned checksum list covering every staged member")
    parser.add_argument("--runtime-inputs-sha256", required=True, help="Pin for the staged inputs.json")
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--receipt", required=True, type=Path)
    args = parser.parse_args()
    output, receipt = args.output.resolve(), args.receipt.resolve()
    workspace = get_required_emule_workspace_root().resolve(strict=True)
    reports = get_workspace_output_root().resolve(strict=True)
    if (output.suffix != ".iso" or output.is_relative_to(workspace) or not receipt.is_relative_to(reports)
            or output == receipt or any(path.exists() or not path.parent.is_dir() for path in (output, receipt))):
        parser.error("Use a fresh ISO outside sources and a fresh receipt under the workspace output root")
    try:
        checksums = Input(Path(args.checksums[0]).resolve(strict=True), args.checksums[1])
        result = seal_replay_media(args.directory, checksums, args.runtime_inputs_sha256, output)
        with receipt.open("x", encoding="utf-8", newline="\n") as stream:
            json.dump(result, stream, indent=2, sort_keys=True)
            stream.write("\n")
    except (OSError, KeyError, TypeError, ValueError) as error:
        parser.error(str(error))
    print(receipt)


if __name__ == "__main__":
    main()
