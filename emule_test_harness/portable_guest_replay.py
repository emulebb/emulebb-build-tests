"""Replay a pinned portable-package fixture in a disposable offline QEMU guest."""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
import shutil
import subprocess

from .paths import get_required_emule_workspace_root, get_workspace_output_root
from .portable_guest_receipt import MAX_CONSOLE_BYTES, read_serial_evidence
from .rust_local_ed2k import file_sha256


@dataclass(frozen=True)
class Guest:
    qemu_arch: str
    machine: str
    cpu: str | None
    bus: str
    boot: str
    memory: int
    deadline: int
    platform: str


GUESTS = {
    "armv7": Guest("arm", "virt", "cortex-a15", "device", "kernel", 1024, 3600, "linux-armv7-gnu"),
    "riscv64": Guest("riscv64", "virt", None, "device", "kernel", 1536, 4200, "linux-riscv64-gnu"),
    "ppc64le": Guest("ppc64", "pseries", "power9", "pci", "iso", 1024, 4200, "linux-ppc64le-gnu"),
    "s390x": Guest("s390x", "s390-ccw-virtio", "max", "ccw", "iso", 1024, 4200, "linux-s390x-gnu"),
    "i686": Guest("i386", "q35", "max", "pci", "iso", 1536, 3200, "linux-i686-gnu"),
    "freebsd-arm64": Guest("aarch64", "virt,gic-version=3", "cortex-a72", "pci", "uefi", 3072, 1800, "arm64"),
}


@dataclass(frozen=True)
class Input:
    path: Path
    digest: str

    @classmethod
    def read(cls, fields: list[str]) -> Input:
        """Resolve one local file and verify its operator-supplied SHA-256."""
        path, digest = fields
        pin = cls(Path(path).resolve(strict=True), digest)
        pin.verify()
        return pin

    def verify(self) -> None:
        if (
            not self.path.is_file()
            or re.fullmatch(r"[a-f0-9]{64}", self.digest) is None
            or file_sha256(self.path) != self.digest
        ):
            raise ValueError(f"Replay input does not match the expected SHA-256: {self.path.name}")


def _confirmed_tools(qemu: Input, image: Input, guest: Guest) -> None:
    if (qemu.path.stem.lower() != f"qemu-system-{guest.qemu_arch}"
            or image.path.stem.lower() != "qemu-img"):
        raise ValueError(f"Replay requires a pinned qemu-system-{guest.qemu_arch} and qemu-img")


def _checked_chain(image: Path, bases: list[Input], roots: list[Path]) -> None:
    expected = {pin.path for pin in bases}
    observed = set()
    for root in roots:
        path = root
        chain = set()
        while path not in observed:
            if path in chain or path not in expected:
                raise ValueError("Replay disk has an unpinned or cyclic backing image")
            chain.add(path)
            raw = subprocess.check_output(
                [str(image), "info", "-f", "qcow2", "--output=json", str(path)], timeout=90,
            )
            item = json.loads(raw)
            if item.get("format") != "qcow2":
                raise ValueError("Replay disk has a non-qcow2 backing image")
            backing = item.get("full-backing-filename")
            if not backing:
                if item.get("backing-filename"):
                    raise ValueError("Replay disk backing filename could not be resolved")
                break
            # WHY: check each backing path before opening it. The QEMU chain option
            # follows the image's references automatically, including remote paths.
            if "://" in backing:
                raise ValueError("Replay disk backing images must be local")
            path = Path(backing).resolve()
        observed.update(chain)
    if observed != expected:
        raise ValueError("A pinned backing image is absent from the selected replay disk chains")


def _qemu_path(path: Path) -> str:
    # WHY: QEMU uses a doubled comma for a literal comma in a key-value option.
    return str(path).replace(",", ",,")


def _disk(path: Path, key: str, bus: str, *, boot: bool) -> list[str]:
    suffix = ",bootindex=1" if boot else ""
    return [
        "-drive", f"if=none,id={key},format=qcow2,file={_qemu_path(path)}",
        "-device", f"virtio-blk-{bus},drive={key}{suffix}",
    ]


def _qemu_command(target: str, pins: dict[str, Input], overlay: Path, console: Path,
                  profile_overlay: Path | None = None) -> list[str]:
    guest = GUESTS[target]
    accelerator = {"armv7": "tcg", "freebsd-arm64": "tcg,thread=single"}.get(target, "tcg,thread=multi")
    command = [
        str(pins["qemu"].path), "-machine", guest.machine, "-accel", accelerator,
        "-smp", "1" if target == "freebsd-arm64" else "2", "-m", str(guest.memory),
        "-display", "none", "-monitor", "none", "-serial", f"file:{console}", "-no-reboot",
    ]
    if guest.cpu:
        command.extend(["-cpu", guest.cpu])
    command.extend(_disk(overlay, "guest", guest.bus, boot=guest.boot != "kernel"))
    if guest.boot == "kernel":
        console_device = "ttyAMA0" if target == "armv7" else "ttyS0"
        command.extend([
            "-nic", "none", "-kernel", str(pins["kernel"].path), "-initrd", str(pins["initrd"].path),
            "-append", f"console={console_device} rdinit=/guest-proof panic=-1",
        ])
        if target == "riscv64":
            command.extend(["-bios", str(pins["firmware"].path)])
    else:
        command.extend([
            "-drive", f"if=none,id=fixture,format=raw,media=cdrom,readonly=on,file={_qemu_path(pins['iso'].path)}",
            "-device", f"virtio-scsi-{guest.bus},id=fixture-scsi",
            "-device", "scsi-cd,drive=fixture,bus=fixture-scsi.0",
        ])
        if guest.boot == "uefi":
            assert profile_overlay is not None
            command.extend([
                "-drive", f"if=pflash,format=raw,unit=0,readonly=on,file={_qemu_path(pins['firmware'].path)}",
                "-drive", f"if=pflash,format=raw,unit=1,file={_qemu_path(overlay.with_name('vars.fd'))}",
            ])
            command.extend(_disk(profile_overlay, "profile", guest.bus, boot=False))
            # The retained BSD fixture exercises a guest default route using QEMU's isolated NIC.
            command.extend(["-nic", "user,restrict=on,model=virtio-net-pci"])
        else:
            command.extend(["-nic", "none"])
    return command


def _write_json(path: Path, result: dict) -> None:
    with path.open("x", encoding="utf-8", newline="\n") as stream:
        json.dump(result, stream, indent=2, sort_keys=True)
        stream.write("\n")


def _require_package_identity(
    target: str, result: dict | None, source: str, harness: str, package: str, manifest: str,
) -> None:
    if (not result or result.get("sourceSha") != source or result.get("harnessSha") != harness
            or result.get("status") != "passed"):
        raise ValueError("Guest did not prove the selected source and Harness revisions")
    if target == "freebsd-arm64":
        asset = result.get("lifecycle", {})
        received = (result.get("archiveSha256"), result.get("archiveManifestSha256"), asset.get("appPlatform"))
    else:
        assets = result.get("results", [])
        if result.get("runtimeExecution") != "native" or len(assets) != 1:
            raise ValueError("Replay requires one native package result")
        asset = assets[0]
        received = (asset.get("assetSha256"), asset.get("packageManifestSha256"), result.get("platform"))
    parallel = asset.get("parallelDownloads", {})
    if (received != (package, manifest, GUESTS[target].platform)
            or asset.get("appSourceRevision") != source or asset.get("restStatus") is not True
            or asset.get("gracefulShutdown") is not True or parallel.get("status") != "passed"
            or parallel.get("jobs") != 16 or len(parallel.get("deliveries", [])) != 16):
        raise ValueError("Guest result does not match the exact package and required lifecycle checks")


def _cold_check(image: Path, overlay: Path) -> dict:
    check = subprocess.run(
        [str(image), "check", "-f", "qcow2", "--output=json", str(overlay)],
        capture_output=True, timeout=90, check=False,
    )
    return {"commandExit": check.returncode, **json.loads(check.stdout or b"{}")}


def _run(args: argparse.Namespace, pins: dict[str, Input], backing: list[Input]) -> None:
    guest = GUESTS[args.target]
    image = pins["qemu_img"].path
    bases = [pins["base"]]
    _checked_chain(image, [*bases, *backing], [pin.path for pin in bases])
    if args.preflight:
        print(f"{args.target} replay inputs verified")
        return
    if os.name == "nt":
        running = subprocess.check_output(["tasklist.exe", "/fo", "csv", "/nh"], text=True, timeout=20)
        if re.search(r'^"qemu-system-', running, re.I | re.M):
            raise RuntimeError("Wait for the running QEMU guest to release the disk")
    args.work_dir.mkdir()
    args.output_dir.mkdir()
    overlays = [args.work_dir / "guest.qcow2"]
    create = [str(image), "create", "-q", "-f", "qcow2"]
    subprocess.run([*create, "-F", "qcow2", "-b", str(pins["base"].path), str(overlays[0])],
                   check=True, timeout=90)
    if guest.boot == "uefi":
        overlays.append(args.work_dir / "profile.qcow2")
        subprocess.run([*create, str(overlays[1]), "12G"], check=True, timeout=90)
        shutil.copyfile(pins["firmware_vars"].path, args.work_dir / "vars.fd")
    if args.target == "s390x":
        subprocess.run([str(image), "resize", "-q", "-f", "qcow2", str(overlays[0]), "5G"],
                       check=True, timeout=90)
    console = args.output_dir / "guest-console.log"
    command = _qemu_command(args.target, pins, overlays[0], console, overlays[1] if len(overlays) == 2 else None)
    _write_json(args.output_dir / "runtime-inputs.json", {
        "target": args.target, "sourceSha": args.source, "harnessSha": args.harness,
        "packageSha256": args.package, "manifestSha256": args.manifest,
        "mediaSha256": {key: pin.digest for key, pin in pins.items()},
        "backingSha256": [pin.digest for pin in backing],
    })
    flags = subprocess.CREATE_NO_WINDOW | subprocess.BELOW_NORMAL_PRIORITY_CLASS if os.name == "nt" else 0
    timed_out = False
    with (args.output_dir / "qemu.log").open("xb") as log, subprocess.Popen(
        command, stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT, creationflags=flags,
    ) as process:
        print(f"{args.target} replay guest PID {process.pid}", flush=True)
        try:
            process.wait(timeout=guest.deadline)
        except subprocess.TimeoutExpired:
            timed_out = True
        finally:
            if process.poll() is None:
                process.kill()
                process.wait(timeout=20)
    evidence = {"guestExit": None, "shutdownMarker": False, "serialSha256": None, "guestReport": None}
    evidence_error = None
    if console.is_file():
        try:
            with console.open("rb") as stream:
                evidence = read_serial_evidence(args.target, stream.read(MAX_CONSOLE_BYTES + 1))
        except ValueError as error:
            evidence_error = str(error)
    report = evidence.pop("guestReport")
    if report is not None:
        _write_json(args.output_dir / "package-smoke.json", report)
    cold = [_cold_check(image, overlay) for overlay in overlays]
    base_unchanged = all(file_sha256(pin.path) == pin.digest for pin in [*bases, *backing])
    _write_json(args.output_dir / "runtime-exit.json", {
        **evidence, "qemuExit": process.returncode, "timeout": timed_out, "coldChecks": cold,
        "baseUnchanged": base_unchanged, "evidenceError": evidence_error, "publicationEligible": False,
    })
    if (timed_out or process.returncode != 0 or evidence["guestExit"] != 0 or not evidence["shutdownMarker"]
            or not base_unchanged or any(row["commandExit"] != 0 or row.get("check-errors") != 0 for row in cold)):
        raise RuntimeError("Replay did not complete guest shutdown and cold overlay checks")
    _require_package_identity(args.target, report, args.source, args.harness, args.package, args.manifest)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("target", choices=GUESTS)
    for key in ("qemu", "qemu-img", "base", "kernel", "initrd", "iso", "firmware", "firmware-vars"):
        parser.add_argument(f"--{key}", nargs=2, metavar=("PATH", "SHA256"), required=key in {"qemu", "qemu-img", "base"})
    parser.add_argument("--backing-file", nargs=2, action="append", default=[], metavar=("PATH", "SHA256"))
    for key in ("source", "harness", "package", "manifest"):
        parser.add_argument(f"--{key}", required=True)
    parser.add_argument("--work-dir", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--preflight", action="store_true")
    args = parser.parse_args()
    git_sha, sha256 = r"[a-f0-9]{40}", r"[a-f0-9]{64}"
    if (not re.fullmatch(git_sha, args.source) or not re.fullmatch(git_sha, args.harness)
            or not re.fullmatch(sha256, args.package) or not re.fullmatch(sha256, args.manifest)):
        parser.error("Provide exact source and Harness commits and package and manifest SHA-256 digests")
    good = {"armv7": {"kernel", "initrd"}, "riscv64": {"kernel", "initrd", "firmware"},
            "freebsd-arm64": {"iso", "firmware", "firmware_vars"}}
    boot_keys = {key for key in ("kernel", "initrd", "iso", "firmware", "firmware_vars") if getattr(args, key)}
    if boot_keys != good.get(args.target, {"iso"}):
        parser.error(f"Select these boot inputs for {args.target}: {', '.join(sorted(good.get(args.target, {'iso'})))}")
    args.work_dir = args.work_dir.resolve()
    args.output_dir = args.output_dir.resolve()
    workspace = get_required_emule_workspace_root().resolve(strict=True)
    output = get_workspace_output_root().resolve(strict=True)
    if (args.work_dir.is_relative_to(workspace) or not args.output_dir.is_relative_to(output)
            or any(path.exists() or not path.parent.is_dir() for path in (args.work_dir, args.output_dir))
            or args.work_dir.is_relative_to(args.output_dir) or args.output_dir.is_relative_to(args.work_dir)):
        parser.error("Use distinct fresh directories outside sources, with reports under the workspace output root")
    pins = {key: Input.read(getattr(args, key)) for key in ("qemu", "qemu_img", "base", *sorted(boot_keys))}
    backing = [Input.read(pair) for pair in args.backing_file]
    _confirmed_tools(pins["qemu"], pins["qemu_img"], GUESTS[args.target])
    _run(args, pins, backing)


if __name__ == "__main__":
    main()
