"""Assemble the exact read-only LoongArch package smoke disc."""

from __future__ import annotations

import argparse
import hashlib
from io import BytesIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory

from .paths import get_required_emule_workspace_root, get_workspace_output_root
from .rust_local_ed2k import file_sha256


GUEST_FILES = {"run-package.py", "run-in-guest.sh", "contract.yaml", "rust-git.tar.gz", "harness-git.tar.gz"}
FIXTURE_SCHEMA = "emulebb.rust.loongarch-runtime-fixture/1"


def _write_disc(path: Path, files: dict[str, Path], hashes: dict[str, str]) -> None:
    from pycdlib import PyCdlib

    image = PyCdlib()
    image.new(rock_ridge="1.09", vol_ident="EMULELOONGTEST")
    try:
        image.add_directory(iso_path="/RELEASE", rr_name="release")
        for index, (name, source) in enumerate(files.items()):
            parent, _, filename = name.rpartition("/")
            iso_parent = f"/{parent.upper()}" if parent else ""
            image.add_file(str(source), iso_path=f"{iso_parent}/F{index:07d}.BIN;1", rr_name=filename)
        with path.open("xb") as stream:
            image.write_fp(stream)
    finally:
        image.close()

    image.open(str(path))
    try:
        for name, expected in hashes.items():
            readback = BytesIO()
            image.get_file_from_iso_fp(readback, rr_path="/" + name)
            if hashlib.sha256(readback.getbuffer()).hexdigest() != expected:
                raise ValueError(f"LoongArch replay disc readback differs for {name}")
    finally:
        image.close()


def _prepare_payload(package: Path, fixture: Path, pins: dict) -> tuple[dict[str, Path], dict[str, str]]:
    if pins["status"] != "verified-guest-inputs" or set(pins["files"]) != GUEST_FILES:
        raise ValueError("Expected a verified LoongArch fixture with the fixed guest input inventory")
    target = "loongarch64-unknown-linux-gnu"
    expected = f"emulebb-rust-v{pins['version']}-linux-loong64-gnu.tar.zst"
    if package.name != expected or pins["runtimePlatform"] != "loong64":
        raise ValueError("The package name or fixture does not match the exact LoongArch run")
    manifest = package.with_name(package.name + ".manifest.json")
    sbom = package.with_name(package.name.removesuffix(".tar.zst") + ".sbom.spdx.json")
    files = {name: fixture / name for name in sorted(GUEST_FILES)}
    files.update({f"release/{path.name}": path for path in (package, manifest, sbom)})
    hashes = {name: file_sha256(path) for name, path in files.items()}
    if any(hashes[name] != pins["files"][name] for name in GUEST_FILES):
        raise ValueError("LoongArch fixture bytes differ from the retained input receipt")
    archive = json.loads(manifest.read_bytes())
    if (archive["target"], archive["version"], archive["channel"], archive["source"]["emulebbRust"]["commit"],
            archive["asset"], archive["sha256"], archive["sbom"], archive["sbomSha256"]) != (
            target, pins["version"], pins["channel"], pins["sourceSha"], package.name,
            hashes[f"release/{package.name}"], sbom.name, hashes[f"release/{sbom.name}"]):
        raise ValueError("LoongArch archive or manifest differs from the selected run")
    if pins.get("schema") is not None or archive["channel"] in {"nightly", "stable"}:
        identities = (pins.get("packageSha256"), pins.get("manifestSha256"), pins.get("sbomSha256"))
        if (pins.get("schema") != FIXTURE_SCHEMA or pins.get("runtimeExecuted") is not False
                or pins.get("publicationEligible") is not False
                or identities != tuple(hashes[f"release/{path.name}"] for path in (package, manifest, sbom))
                or pins.get("workflow") != archive.get("workflow")):
            raise ValueError("LoongArch runtime inputs differ from the staged package and provenance receipt")
    return files, hashes


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    for flag in ("package", "guest-inputs", "guest-inputs-receipt", "tools-iso", "output", "receipt"):
        parser.add_argument(f"--{flag}", type=lambda value: Path(value).resolve(), required=True)
    args = parser.parse_args()
    root = get_workspace_output_root().resolve(strict=True)
    workspace = get_required_emule_workspace_root().resolve(strict=True)
    staging = args.output.with_suffix(".partial.iso")
    if (not all(path.is_relative_to(root) for path in
                (args.package, args.guest_inputs, args.guest_inputs_receipt, args.receipt))
            or args.output.is_relative_to(workspace) or args.output.suffix != ".iso"
            or any(path.exists() for path in (args.output, args.receipt, staging))):
        parser.error("Select workspace output inputs, a fresh receipt, and a fresh ISO outside the source workspace")
    pins = json.loads(args.guest_inputs_receipt.read_bytes())
    if file_sha256(args.tools_iso) != pins["toolMediaSha256"]:
        raise ValueError("LoongArch offline tools disc differs from the selected guest inputs")
    files, hashes = _prepare_payload(args.package, args.guest_inputs, pins)
    package_hash = hashes[f"release/{args.package.name}"]
    guest_pins = {key: pins[key] for key in ("sourceSha", "harnessSha", "runtimePlatform", "channel", "version",
                                          "guestVcpus", "harnessDeadlineSeconds", "httpTimeoutSeconds")}
    guest_pins.update(files=hashes.copy(), packageSha256=package_hash, toolsIsoSha256=pins["toolMediaSha256"])
    with TemporaryDirectory(dir=args.guest_inputs, prefix="loong64-iso-") as temporary:
        files["inputs.json"] = Path(temporary) / "inputs.json"
        files["inputs.json"].write_text(json.dumps(guest_pins, indent=2) + "\n", encoding="utf-8")
        hashes["inputs.json"] = file_sha256(files["inputs.json"])
        _write_disc(staging, files, hashes)
    staging.rename(args.output)
    result = {
        "status": "verified-offline-media", "artifact": args.package.name, "packageSha256": package_hash,
        "manifestSha256": hashes[f"release/{args.package.name}.manifest.json"],
        "sbomSha256": hashes[f"release/{args.package.name.removesuffix('.tar.zst')}.sbom.spdx.json"],
        "sourceSha": pins["sourceSha"], "harnessSha": pins["harnessSha"], "members": len(files),
        "isoSha256": file_sha256(args.output), "inputsSha256": hashes["inputs.json"],
        "toolMediaSha256": pins["toolMediaSha256"], "runtimeExecuted": False,
        "publicationEligible": False,
    }
    with args.receipt.open("x", encoding="utf-8") as stream:
        json.dump(result, stream, indent=2)
        stream.write("\n")
    print(args.receipt)
