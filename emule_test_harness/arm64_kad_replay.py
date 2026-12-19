"""Run the sealed Kad overlap fixture locally in a headless Debian ARM64 guest."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tarfile
from pathlib import Path
from urllib.request import urlopen

from .mechanical_guest_volume import local_media_volume, mechanical_volume_lease
from .paths import get_required_emule_workspace_root, get_workspace_output_root
from .portable_cidata_media import _assemble
from .portable_guest_replay import (
    GUESTS, Input, _checked_chain, _cold_check, _confirmed_tools, _disk, _pinned_document,
    _qemu_path, _readonly_image, _require_idle_windows_qemu, _write_json,
)
from .rust_local_ed2k import file_sha256


BASE_NAME = "debian-13-generic-arm64-20261130-2678.qcow2"
BASE_URL = f"https://cloud.debian.org/images/cloud/trixie/20261130-2678/{BASE_NAME}"
BASE_BYTES = 432_865_280
BASE_SHA512 = (
    "cb7b8eeebba4ba932fbae212e4753d01ea6df1886d896ce8aee90200744bae7ef9b737de117ac9c3fd89b65a1c282f0fbaf314"
    "3769d00c619390c9c3117c052f"
)
CAPSULE_SCHEMA = "emulebb.arm64-kad-capsule.v1"
MEDIA_SCHEMA = "emulebb.arm64-kad-media.v1"
TEST = "diagnose_overlapping_kad_downloads_from_one_seeder"
TARGET = "aarch64-unknown-linux-gnu"
RETURN_BYTES = 128 * 1024**2
RETURN_SERIAL = "emulebb-kad-return"
DIRECT_FILES = {"result.json", "stdout.log", "loader.log"}
GUEST_SCRIPT = Path(__file__).resolve().parents[1] / "scripts/arm64-kad-replay-guest.sh"
ISO_REQUIREMENTS = GUEST_SCRIPT.parent / "windows-x86-replay/host-requirements.txt"


def _workspace_output(path: Path, root: Path) -> Path:
    path = path.resolve()
    if path == root or not path.is_relative_to(root) or not path.parent.is_dir() or path.exists():
        raise ValueError("Select a fresh report directory under managed output")
    return path


def intake_base(report: Path) -> Path:
    """Reacquire the exact signed Debian cloud image into managed output."""
    report.mkdir()
    staged = report / (BASE_NAME + ".partial")
    digest = hashlib.sha512()
    received = 0
    with urlopen(BASE_URL, timeout=90) as response, staged.open("xb") as stream:
        if not response.geturl().startswith("https://"):
            raise ValueError("Debian ARM64 intake requires HTTPS through redirects")
        while block := response.read(min(1024**2, BASE_BYTES - received + 1)):
            received += len(block)
            if received > BASE_BYTES:
                raise ValueError("Debian ARM64 base exceeds the pinned size")
            stream.write(block)
            digest.update(block)
    if received != BASE_BYTES or digest.hexdigest() != BASE_SHA512:
        raise ValueError("Debian ARM64 base differs from its pinned size or signed SHA-512")
    with staged.open("rb") as stream:
        if hashlib.file_digest(stream, "sha512").hexdigest() != BASE_SHA512:
            raise ValueError("The staged Debian ARM64 file differs on readback")
    asset = report / BASE_NAME
    staged.rename(asset)
    asset.chmod(stat.S_IREAD if os.name == "nt" else 0o444)
    receipt = report / "base.json"
    _write_json(receipt, {"file": asset.name, "url": BASE_URL, "sha512": BASE_SHA512,
                          "sha256": file_sha256(asset), "size": received})
    return receipt


def _validate_capsule(pin: Input) -> tuple[dict, Input]:
    data = _pinned_document(pin)
    if (data.get("schema") != CAPSULE_SCHEMA or data.get("binary") != "kad_swarm"
            or data.get("target") != TARGET or data.get("fixture") != TEST
            or not re.fullmatch(r"[a-f0-9]{40}", str(data.get("source")))
            or not re.fullmatch(r"sha256:[a-f0-9]{64}", str(data.get("image")))):
        raise ValueError("Select the exact Builder ARM64 Kad fixture capsule")
    asset = Input(pin.path.with_name("kad_swarm").resolve(strict=True), data["sha256"])
    if asset.path.parent != pin.path.parent or asset.path.stat().st_size != data.get("size"):
        raise ValueError("The capsule executable is outside its directory or differs in size")
    asset.verify()
    return data, asset


def seal_media(capsule: Input, report: Path) -> Path:
    """Build and read back CIDATA from the pinned private fixture."""
    data, asset = _validate_capsule(capsule)
    report.mkdir()
    user_config = {
        "users": [], "disable_root": True, "ssh_pwauth": False,
        "write_files": [{"path": "/usr/local/sbin/emulebb-arm64-kad", "permissions": "0700",
                         "content": GUEST_SCRIPT.read_text(encoding="utf-8")}],
        "runcmd": [["/usr/local/sbin/emulebb-arm64-kad", data["source"], asset.digest]],
    }
    seed = {
        "user-data": "#cloud-config\n" + json.dumps(user_config) + "\n",
        "meta-data": json.dumps({"instance-id": "emulebb-arm64-kad-" + asset.digest[:20],
                                 "local-hostname": "emulebb-arm64-kad"}) + "\n",
        "network-config": '{"version": 2, "ethernets": {}}\n',
    }
    files = {"kad_swarm": asset.path}
    for name, content in seed.items():
        path = report / name
        path.write_text(content, encoding="utf-8", newline="\n")
        files[name] = path
    iso = report / "seed.iso"
    hashes = {name: file_sha256(path) for name, path in files.items()}
    if hashes["kad_swarm"] != asset.digest:
        raise ValueError("The fixture was modified while sealing the guest seed")
    _assemble(iso, "arm64-kad", files, hashes)
    receipt = report / "media.json"
    _write_json(receipt, {
        "schema": MEDIA_SCHEMA, "source": data["source"], "target": TARGET, "fixture": TEST,
        "capsuleSha256": capsule.digest, "binarySha256": asset.digest, "isoSha256": file_sha256(iso),
        "guestScriptSha256": file_sha256(GUEST_SCRIPT), "runtimeExecuted": False,
    })
    return receipt


def _select_iso_wheel(path: Path) -> None:
    # Reuse the portable replay ISO producer's reviewed single-wheel host pin.
    lock = ISO_REQUIREMENTS.read_text(encoding="utf-8")
    match = re.fullmatch(r"pycdlib==([.0-9]+) --hash=sha256:([a-f0-9]{64})\s*", lock)
    if not match or path.name != f"pycdlib-{match[1]}-py2.py3-none-any.whl":
        raise ValueError("Use the exact pycdlib wheel pinned by the portable replay host requirements")
    Input(path.resolve(strict=True), match[2]).verify()
    sys.path.insert(0, str(path.resolve()))


def _command(pins: dict[str, Input], work: Path, console: Path) -> list[str]:
    return [
        str(pins["qemu"].path), "-machine", "virt,gic-version=3", "-cpu", "cortex-a72",
        "-accel", "tcg,thread=multi", "-smp", "2", "-m", "2048",
        "-display", "none", "-vga", "none", "-monitor", "none",
        "-serial", f"file:{console}", "-no-reboot", "-nic", "none",
        "-drive", f"if=pflash,format=raw,unit=0,readonly=on,file={_qemu_path(pins['firmware'].path)}",
        "-drive", f"if=pflash,format=raw,unit=1,file={_qemu_path(work / 'vars.fd')}",
        *_disk(work / "guest.qcow2", "guest", "pci", boot=True),
        "-drive", f"if=none,id=seed,format=raw,media=cdrom,readonly=on,file={_qemu_path(pins['iso'].path)}",
        "-device", "virtio-scsi-pci,id=seed-scsi", "-device", "scsi-cd,drive=seed,bus=seed-scsi.0",
        *_disk(work / "return.raw", "fixture-return", "pci", boot=False, format_name="raw", serial=RETURN_SERIAL),
    ]


def _unpack_evidence(disk: Path, evidence: Path) -> dict:
    """Copy only the fixture's bounded regular files from its private return disk."""
    allowed_log = r"logs/emulebb-rust-diag-[A-Za-z0-9-]+\.jsonl"
    seen = set()
    total = 0
    with tarfile.open(disk, "r:") as archive:
        for member in archive:
            if member.name == "logs" and member.isdir():
                continue
            if (not member.isfile() or member.name in seen or len(seen) >= 64
                    or (member.name not in DIRECT_FILES and not re.fullmatch(allowed_log, member.name))):
                raise ValueError("The return disk contains an unexpected evidence member")
            total += member.size
            if total > RETURN_BYTES or (member.name == "result.json" and member.size > 4096):
                raise ValueError("The return disk exceeds the evidence budget")
            destination = evidence / member.name
            destination.parent.mkdir(exist_ok=True)
            source = archive.extractfile(member)
            assert source is not None
            with source, destination.open("xb") as sink:
                shutil.copyfileobj(source, sink)
            seen.add(member.name)
    if not DIRECT_FILES <= seen or not any(path.startswith("logs/") for path in seen):
        raise ValueError("The return disk is missing fixture results or diagnostic events")
    return json.loads((evidence / "result.json").read_text(encoding="utf-8"))


def _fixture_result(disk: Path, console: Path, report: Path, media: dict, cold: dict) -> bool:
    serial = console.read_bytes() if console.stat().st_size <= 16 * 1024**2 else b""
    if not (b"EMULEBB_ARM64_KAD_EVIDENCE=written" in serial and b"EMULEBB_ARM64_KAD_SHUTDOWN=0" in serial):
        raise RuntimeError(f"Guest stopped without a complete fixture receipt; inspect {console}")
    private = report / "private"
    private.mkdir()
    result = _unpack_evidence(disk, private)
    expected = {"architecture": "aarch64", "source": media["source"],
                "fixture": TEST, "sha256": media["binarySha256"]}
    if any(result.get(key) != value for key, value in expected.items()) or type(result.get("fixtureExit")) is not int:
        raise ValueError("The returned fixture result does not match the sealed runtime")
    passed = result["fixtureExit"] == 0
    if passed:
        stdout = (private / "stdout.log").read_text(encoding="utf-8", errors="replace")
        if f"test {TEST} ... ok" not in stdout or "test result: ok. 1 passed; 0 failed" not in stdout:
            raise ValueError("A successful libtest exit must include the exact single fixture pass")
    _write_json(report / "result.json", {
        **result, "status": "passed" if passed else "fixture-failed",
        "headless": True, "network": "guest-loopback-only", "overlayCheck": cold,
        "guestExecution": "qemu-system-aarch64", "releaseEvidence": False,
    })
    return passed


def replay(args: argparse.Namespace, output: Path, workspace: Path) -> Path | None:
    work = args.work_dir.resolve()
    report = _workspace_output(args.output_dir, output)
    if not work.parent.is_dir() or work.exists():
        raise ValueError("Use a fresh directory on the selected guest volume")
    # Resolve placement before reading any guest-volume inputs or changing disk state.
    media_path = Path(args.media[0]).resolve(strict=True)
    input_paths = [Path(getattr(args, name)[0]) for name in ("qemu", "qemu_img", "base", "firmware", "firmware_vars")]
    volume = local_media_volume(work, workspace, output, [*input_paths, media_path])
    passed = False
    with mechanical_volume_lease(volume, read_only=args.preflight):
        try:
            pins = {name: Input.read(getattr(args, name))
                    for name in ("qemu", "qemu_img", "base", "firmware", "firmware_vars")}
            media = _pinned_document(Input(media_path, args.media[1]))
            iso = Input(media_path.with_name("seed.iso").resolve(strict=True), media["isoSha256"])
            if (media.get("schema") != MEDIA_SCHEMA or media.get("runtimeExecuted") is not False
                    or media.get("fixture") != TEST or media.get("target") != TARGET
                    or iso.path.parent != media_path.parent):
                raise ValueError("Select a sealed unexecuted ARM64 Kad CIDATA receipt")
            iso.verify()
            pins["iso"] = iso
            _confirmed_tools(pins["qemu"], pins["qemu_img"], GUESTS["arm64-compose"])
            if any(pins[key].path.stat().st_size != 64 * 1024**2 for key in ("firmware", "firmware_vars")):
                raise ValueError("The ARM64 UEFI code and vars must be the retained 64 MiB pair")
            base = pins["base"].path
            if not _readonly_image(base) or base.stat().st_size != BASE_BYTES:
                raise ValueError("Replay requires the exact read-only Debian ARM64 cloud base")
            with base.open("rb") as stream:
                if hashlib.file_digest(stream, "sha512").hexdigest() != BASE_SHA512:
                    raise ValueError("Replay base differs from the official Debian ARM64 SHA-512 pin")
            image = pins["qemu_img"].path
            _checked_chain(image, [pins["base"]], [base])
            if args.preflight:
                return None
            _require_idle_windows_qemu()
        except (OSError, RuntimeError, ValueError, KeyError, subprocess.CalledProcessError) as error:
            # No mutable guest media exists, so the exclusive lease can be released cleanly.
            rejected = error
        else:
            rejected = None
            work.mkdir()
            report.mkdir()
            overlay = work / "guest.qcow2"
            subprocess.run([str(image), "create", "-q", "-f", "qcow2", "-F", "qcow2", "-b", str(base), str(overlay)],
                           check=True, timeout=90)
            shutil.copyfile(pins["firmware_vars"].path, work / "vars.fd")
            disk = work / "return.raw"
            with disk.open("xb") as stream:
                stream.truncate(RETURN_BYTES)
            console = report / "guest-console.log"
            command = _command(pins, work, console)
            _write_json(report / "inputs.json", {
                "media": media, "mediaReceiptSha256": args.media[1],
                "inputs": {name: pin.digest for name, pin in pins.items()},
                "network": "none", "display": "none", "guestExecution": "qemu-system-aarch64",
            })
            flags = subprocess.CREATE_NO_WINDOW | subprocess.BELOW_NORMAL_PRIORITY_CLASS if os.name == "nt" else 0
            with (report / "qemu.log").open("xb") as log:
                process = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=log,
                                           stderr=subprocess.STDOUT, creationflags=flags)
                print(f"ARM64 Kad QEMU PID {process.pid}; progress: {console}", flush=True)
                process.wait()
            cold = _cold_check(image, overlay)
            if process.returncode or cold["commandExit"] or cold.get("check-errors") != 0:
                raise RuntimeError("The QEMU session or guest overlay requires recovery")
            pins["base"].verify()
            try:
                passed = _fixture_result(disk, console, report, media, cold)
            except (OSError, RuntimeError, ValueError, tarfile.TarError) as error:
                # An evidence failure after proved shutdown and a clean disk can release the lease.
                _write_json(report / "result.json", {"status": "evidence-failed", "overlayCheck": cold})
                rejected = error
    if rejected is not None:
        raise rejected
    if not passed:
        raise RuntimeError(f"The exact ARM64 Kad fixture failed; result and private traces: {report}")
    return report / "result.json"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    intake = commands.add_parser("intake-base")
    seal = commands.add_parser("seal")
    run = commands.add_parser("replay")
    for command in (intake, seal, run):
        command.add_argument("--output-dir", required=True, type=Path)
    seal.add_argument("--capsule", nargs=2, required=True, metavar=("PATH", "SHA256"))
    seal.add_argument("--pycdlib-wheel", type=Path, help="Use the existing hash-pinned portable-replay host wheel")
    for name in ("qemu", "qemu-img", "base", "firmware", "firmware-vars", "media"):
        run.add_argument("--" + name, nargs=2, required=True, metavar=("PATH", "SHA256"))
    run.add_argument("--work-dir", required=True, type=Path)
    run.add_argument("--preflight", action="store_true")
    args = parser.parse_args()
    if os.environ.get("GITHUB_ACTIONS") == "true":
        parser.error("The private Kad fixture is local-only")
    output = get_workspace_output_root().resolve(strict=True)
    workspace = get_required_emule_workspace_root().resolve(strict=True)
    if args.command == "intake-base":
        print(intake_base(_workspace_output(args.output_dir, output)))
    elif args.command == "seal":
        if args.pycdlib_wheel is not None:
            _select_iso_wheel(args.pycdlib_wheel)
        capsule = Input(Path(args.capsule[0]).resolve(strict=True), args.capsule[1])
        if not capsule.path.is_relative_to(output):
            parser.error("Keep the private Builder fixture capsule under managed output")
        print(seal_media(capsule, _workspace_output(args.output_dir, output)))
    else:
        print(replay(args, output, workspace) or "ARM64 Kad replay inputs verified")


if __name__ == "__main__":
    main()
