"""Seal pinned Debian ARM64 Compose replay material into the retained two-disc layout."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import tarfile
from tempfile import TemporaryDirectory
from zipfile import ZipFile

from .arm64_compose_receipt import MAC, PLATFORM, _pins
from .paths import get_required_emule_workspace_root, get_workspace_output_root
from .portable_cidata_media import _assemble
from .portable_guest_replay import Input
from .preloaded_compose_helpers import read_preloaded_helpers
from .rust_local_ed2k import file_sha256

GUEST_MEDIA = "reports/distribution-phase-2/arm64-compose"
RUNTIME_LABEL = "EMULEBB_ARM64_RUNTIME"
SHA256 = r"[0-9a-f]{64}"
MAX_METADATA_BYTES = 1024**2
GUEST_SCRIPT = Path(__file__).resolve().parents[1] / "scripts/arm64-compose-replay-guest.sh"


def _read_record(pin: Input) -> dict:
    if not 0 < pin.path.stat().st_size <= MAX_METADATA_BYTES:
        raise ValueError("Compose replay metadata exceeds its size limit")
    pin.verify()
    value = json.loads(pin.path.read_bytes())
    if not isinstance(value, dict):
        raise ValueError("Compose replay metadata must be a JSON object")
    return value


def _same(value: dict, expected: dict, subject: str) -> None:
    for key, pin in expected.items():
        if key not in value or type(value[key]) is not type(pin) or value[key] != pin:
            raise ValueError(f"{subject} {key} differs from the pinned replay inputs")


def _check_tar(pin: Input, *, limit: int, allowed: set[str] | None = None) -> set[str]:
    if not 0 < pin.path.stat().st_size <= limit:
        raise ValueError(f"{pin.path.name} exceeds its replay media size limit")
    pin.verify()
    names = set()
    with tarfile.open(pin.path, "r:") as archive:
        for member in archive:
            name = member.name
            if (len(names) >= 4096 or not name or name in names or "\\" in name
                    or any(part in {"", ".", ".."} for part in name.split("/"))
                    or not (member.isfile() or member.isdir())
                    or member.offset_data + member.size > pin.path.stat().st_size):
                raise ValueError(f"Unsafe or excessive archive inventory in {pin.path.name}")
            if allowed is not None and (name not in allowed or not member.isfile()):
                raise ValueError(f"Unexpected runtime archive member: {name}")
            if allowed is None and not (
                name in {"builder", "builder/uv.lock"} or PurePosixPath(name).is_relative_to("builder/emule_workspace")
            ):
                raise ValueError(f"Unexpected Builder archive member: {name}")
            names.add(name)
    return names


def _check_runtime(runtime: Input, inputs: dict, authority: dict) -> None:
    fixture, materials = inputs["fixture"], inputs["artifactInputs"]
    _pins(authority)
    _same(inputs, {"status": "verified-read-only-media"}, "Runtime receipt")
    _same(inputs["isoMembers"], {"runtime.tar": runtime.digest}, "Runtime tar")
    _same(authority, {
        "origin": "local-development", "publicationEligible": False, "platform": PLATFORM,
        **{key: fixture[key] for key in ("harnessSha", "sourceSha", "version")},
    }, "Builder authority")
    _same(fixture, {"platform": PLATFORM}, "Runtime fixture")
    artifact = f"artifacts/emulebb-rust-v{authority['version']}-debian-multiarch.oci.tar"
    _same(materials, {
        artifact: authority["archiveSha256"],
        f"{GUEST_MEDIA}/compose.tar": fixture["composeTarSha256"],
        f"{GUEST_MEDIA}/harness.tar": fixture["harnessTarSha256"],
    }, "Artifact inventory")
    # These exact source pins were checked by the Builder adapter. The tar pin
    # preserves all candidate bytes without a second package extraction/repack.
    valid = re.compile(r"[a-zA-Z0-9_.+-]+(?:/[a-zA-Z0-9_.+-]+)*")
    if any(valid.fullmatch(name) is None or re.fullmatch(SHA256, sha) is None for name, sha in materials.items()):
        raise ValueError("Malformed pinned runtime artifact inventory")
    old_adapter = {f"{GUEST_MEDIA}/{name}" for name in ("fixture-inputs.json", "rehearse-compose.py")}
    names = _check_tar(runtime, limit=1024**3, allowed=materials.keys() | old_adapter)
    if materials.keys() - names:
        raise ValueError("Runtime archive omits a pinned Builder input")


def _builder_revision(pin: Input, wheels: dict) -> str:
    names = _check_tar(pin, limit=64 * 1024**2)
    required = {"builder/emule_workspace/arm64_compose_replay.py", "builder/uv.lock"}
    if required - names:
        raise ValueError("Builder archive must contain the maintained replay entry point and uv.lock")
    with tarfile.open(pin.path, "r:") as archive:
        lock = archive.getmember("builder/uv.lock")
        if not lock.isfile() or not 0 < lock.size <= 16 * MAX_METADATA_BYTES:
            raise ValueError("Builder archive lock exceeds its size limit")
        with archive.extractfile(lock) as stream:
            lock_hash = hashlib.sha256(stream.read()).hexdigest()
        revision = archive.pax_headers.get("comment", "")
    if re.fullmatch(r"[a-f0-9]{40}", revision) is None or lock_hash != wheels["lockSha256"]:
        raise ValueError("Expected a Git Builder archive with the wheel closure's exact uv.lock")
    return revision


def _wheel_inputs(pin: Input, closure: dict) -> dict[str, Input]:
    _same(closure, {"platform": PLATFORM, "abi": "cp313"}, "Wheel closure")
    records = closure["wheels"]
    if not {"click", "pydantic", "pyyaml"} <= records.keys() or len(records) > 32:
        raise ValueError("Incomplete or oversized offline Builder wheel closure")
    pins = {}
    for item in records.values():
        name = item["file"]
        if (name in pins or re.fullmatch(r"[a-zA-Z0-9_.+-]+\.whl", name) is None
                or not (name.endswith("-py3-none-any.whl")
                        or ("-cp313-" in name and name.endswith("_aarch64.whl")))):
            raise ValueError("Expected distinct pure Python or native CPython 3.13 ARM64 wheels")
        path = pin.path.with_name(name)
        if not 0 < path.stat().st_size <= 16 * MAX_METADATA_BYTES:
            raise ValueError("Offline Builder wheel exceeds its size limit")
        wheel = Input.read([str(path), item["sha256"]])
        with ZipFile(wheel.path) as archive:
            entries = archive.infolist()
            if (len(entries) > 8192 or sum(entry.file_size for entry in entries) > 128 * MAX_METADATA_BYTES
                    or any(part in {".", ".."} or part.endswith(".data")
                           for entry in entries for part in PurePosixPath(entry.filename).parts)):
                raise ValueError("Wheel requires an unsupported offline installation layout")
        pins[name] = wheel
    return pins


def _seed_files(directory: Path, pins: dict[str, Input], arguments: list[str]) -> None:
    user = {"users": [], "disable_root": True, "ssh_pwauth": False, "write_files": [{
        "path": "/usr/local/sbin/emulebb-arm64-compose", "permissions": "0700",
        "content": GUEST_SCRIPT.read_text(encoding="utf-8"),
    }], "runcmd": [["/usr/local/sbin/emulebb-arm64-compose", *arguments]]}
    network = {"version": 2, "ethernets": {"qemu": {
        "match": {"macaddress": MAC}, "dhcp4": True, "dhcp6": False, "accept-ra": False,
    }}}
    instance = f"emulebb-arm64-compose-{arguments[2][:16]}-{arguments[1][:12]}"
    if len(arguments) == 5:
        instance += f"-{arguments[4][:12]}"
    outputs = {
        "meta-data": json.dumps({"instance-id": instance,
                                 "local-hostname": "emulebb-arm64-test"}) + "\n",
        "user-data": "#cloud-config\n" + json.dumps(user) + "\n",
        "network-config": json.dumps(network) + "\n",
        "WHEELS.SHA256": "".join(f"{pin.digest}  {name}\n" for name, pin in sorted(pins.items())),
    }
    for name, content in outputs.items():
        path = directory / name
        path.write_text(content, encoding="utf-8", newline="\n")
        pins[name] = Input(path, file_sha256(path))


def seal_arm64_compose_media(
    runtime: Input, inputs: Input, authority: Input, builder: Input, wheel_receipt: Input, output: Path,
    *, preloaded_helpers: Input | None = None,
) -> dict:
    """Produce the read-only discs without running Docker, QEMU, or a network fetch."""
    if output.exists():
        raise FileExistsError(output)
    _check_runtime(runtime, _read_record(inputs), _read_record(authority))
    wheel_data = _read_record(wheel_receipt)
    builder_revision = _builder_revision(builder, wheel_data)
    runtime_files = {"runtime.tar": runtime, "builder.tar": builder, "runtime-inputs.json": inputs,
                     "arm64-compose-authority.json": authority}
    if preloaded_helpers:
        read_preloaded_helpers(preloaded_helpers.path, preloaded_helpers.digest)
        runtime_files["preloaded-helpers.json"] = preloaded_helpers
    seed_files = _wheel_inputs(wheel_receipt, wheel_data)
    with TemporaryDirectory(dir=output.parent, prefix="arm64-compose-media-") as scratch:
        directory = Path(scratch)
        media = directory / "discs"
        media.mkdir()
        _seed_files(directory, seed_files, [pin.digest for pin in runtime_files.values()])
        hashes = {}
        for name, files, label in (("runtime.iso", runtime_files, RUNTIME_LABEL), ("cidata.iso", seed_files, "CIDATA")):
            iso = media / name
            members = {name: pin.digest for name, pin in files.items()}
            _assemble(iso, "arm64-compose", {name: pin.path for name, pin in files.items()}, members, volume=label)
            hashes[name] = {"sha256": file_sha256(iso), "members": members}
        media.rename(output)
    return {
        "schema": "emulebb.rust.arm64-compose-replay-media/1", "status": "verified", "platform": PLATFORM,
        "publicationEligible": False, "runtimeExecuted": False, "builderReplaySha": builder_revision,
        "builderLockSha256": wheel_data["lockSha256"], "wheelReceiptSha256": wheel_receipt.digest, "discs": hashes,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    for flag in ("runtime", "inputs", "authority", "builder", "wheel-receipt"):
        parser.add_argument(f"--{flag}", nargs=2, required=True, metavar=("PATH", "SHA256"))
    parser.add_argument("--preloaded-helpers", nargs=2, metavar=("PATH", "SHA256"),
                        help="Seal the independently pinned local ARM64 helper receipt.")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--receipt", type=Path, required=True)
    args = parser.parse_args()
    output, receipt = args.output.resolve(), args.receipt.resolve()
    workspace = get_required_emule_workspace_root().resolve(strict=True)
    reports = get_workspace_output_root().resolve(strict=True)
    if (output.is_relative_to(workspace) or not receipt.is_relative_to(reports) or receipt.is_relative_to(output)
            or any(path.exists() or not path.parent.is_dir() for path in (output, receipt))):
        parser.error("Use a fresh disc directory outside sources and a fresh receipt under the workspace output root")
    try:
        pins = [Input(Path(path).resolve(strict=True), sha) for path, sha in (
            args.runtime, args.inputs, args.authority, args.builder, args.wheel_receipt,
        )]
        helpers = Input(Path(args.preloaded_helpers[0]).resolve(strict=True), args.preloaded_helpers[1]) \
            if args.preloaded_helpers else None
        result = seal_arm64_compose_media(*pins, output, preloaded_helpers=helpers)
        with receipt.open("x", encoding="utf-8", newline="\n") as stream:
            json.dump(result, stream, indent=2, sort_keys=True)
            stream.write("\n")
    except (OSError, KeyError, TypeError, ValueError) as error:
        parser.error(str(error))
    print(receipt)


if __name__ == "__main__":
    main()
