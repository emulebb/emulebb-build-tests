"""Verify serial boot of the official offline DragonFly release image."""

import argparse
import hashlib
from importlib.util import find_spec
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tarfile
from tempfile import TemporaryDirectory
from time import monotonic

from .bsd_source_media import SOURCE_MEDIA_NAMES, admit_bsd_source, admit_bsd_upgrade, archive_bsd_runtime_harness
from .mechanical_guest_volume import configured_volume, mechanical_volume_lease
from .vm_lab_inventory import BSD_MEDIA
from .openbsd_installer import (
    InstallerCleanupError, InstallerConsole, _BUILD_DIAGNOSTIC, _BUILD_STAGE, _RETURN_BYTES, _read_native_return,
    _last_upgrade_failure, _last_upgrade_stage, _start_guest,
)
from .paths import get_required_emule_workspace_root, get_workspace_output_root
from .portable_cidata_media import _assemble
from .portable_guest_replay import Input, _pinned_document
from .portable_guest_receipt import _clean_console
from .rust_local_ed2k import file_sha256


_ASSET = "dfly-x86_64-6.4.2_REL.iso"
_SHA256 = "972edc4ce9421cba501fbeb2f41dbc7236526441beb113d6204aa62ef0a5d63c"
_MD5 = "fdab09ac37cf427b8c01de5d54bfd1d7"
_MENU = re.compile(rb"Escape to loader prompt", re.I)
_PROMPT = re.compile(rb"^\r?(?:OK|loader>|dloader>)\s*$", re.M)
_KERNEL = re.compile(rb"\bDragonFly(?:BSD)?\s+v?6\.4\.2-RELEASE\b", re.I)
_LOGIN = re.compile(rb"^\r?(?:[a-zA-Z0-9.-]+ )?login:\s*$", re.M)
_LOGIN_OR_PANIC = re.compile(_LOGIN.pattern + rb"|^\r?panic:", re.M)
_ROOT_LOGIN = re.compile(rb"^\r?(?:[^\r\n]{0,64}# ?|Password:)\r?$", re.M)
_NATIVE_BASE = re.compile(rb"^\r?EMULEBB_DFLY_BASE_OK x86_64((?: [01]){5})\r?\n", re.M)
_BASE_TOOLS = ("cc", "ar", "pkg", "diskinfo", "newfs")
_SCRATCH_BYTES = 16 * 1024**3
_BUILD_BYTES = 32 * 1024**3
_SCRATCH_RESULT = re.compile(rb"^\r?EMULEBB_DFLY_DISK_(?:OK ([0-9]{1,12})|FAILED)\r?\n", re.M)
_MEDIA_RESULT = re.compile(rb"^\r?EMULEBB_DFLY_CD_(OK|FAILED)\r?\n", re.M)
_TOOLCHAIN_RESULT = re.compile(rb"^\r?EMULEBB_DFLY_RUST_(?:OK (x86_64-unknown-dragonfly)|FAILED ([a-z]+))\r?\n", re.M)
_PACKAGE_RESULT = re.compile(
    rb"^\r?EMULEBB_DFLY_BUILD_OK ([a-f0-9]{64}) ([a-f0-9]{64}) ([0-9]{1,9}) ([a-f0-9]{64})\r?\n", re.M,
)
_PKG_NAME = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.+,-]{0,90}")
_PKG_STATIC_SHA = "7eba10755745cf90878e189c6df6e3c0e89fa3ffca804cf643b7a282da56001e"
_CATALOGUE_ORIGIN = "https://mirror-master.dragonflybsd.org/dports/dragonfly:6.4:x86:64/LATEST/packagesite.pkg"


def _toolchain_disc(authority: Input, scratch: Path, source_inputs: dict[str, Input] | None = None) -> tuple[Input, str]:
    receipt = _pinned_document(authority)
    if (receipt.get("abi"), receipt.get("catalogueOrigin")) != ("dragonfly:6.4:x86:64", _CATALOGUE_ORIGIN):
        raise ValueError("Select the admitted DragonFly 6.4 x86-64 DPorts closure")
    rows = receipt.get("packages")
    if not isinstance(rows, list) or len(rows) not in {23, 33}:
        raise ValueError("Select the complete reviewed DragonFly DPorts closure")
    root = authority.path.parent / "All"
    pins = {}
    for row in rows:
        if not isinstance(row, dict):
            raise ValueError("DragonFly package catalogue entry is invalid")
        package, version = row.get("package"), row.get("version")
        if any(not isinstance(item, str) or _PKG_NAME.fullmatch(item) is None for item in (package, version)):
            raise ValueError("DragonFly package name or version is invalid")
        name = f"{package}-{version}.pkg"
        member, location = f"packages/{name}", root / name
        if (member in pins or location.resolve(strict=True) != location or not location.is_file()
                or type(row.get("bytes")) is not int or not 0 < location.stat().st_size == row["bytes"] <= 512 * 1024**2):
            raise ValueError("DragonFly package differs from its reviewed inventory")
        pins[member] = Input.read([str(location), row.get("sha256", "")])
    if not {"packages/pkg-2.9.2.pkg", "packages/rust-1.98.1.pkg", "packages/python314-3.14.8.pkg",
            "packages/py314-sqlite3-3.14.8_10.pkg"} <= pins.keys():
        raise ValueError("DragonFly toolchain requires the pinned pkg, Rust and Python versions")
    if source_inputs and "upgrade-baseline.json" in source_inputs and not {
        "packages/python312-3.12.15.pkg", "packages/py312-sqlite3-3.12.15_10.pkg",
        "packages/py312-jsonschema-4.26.0.pkg", "packages/py312-pyyaml-6.0.3_1.pkg",
    } <= pins.keys():
        raise ValueError("DragonFly upgrade requires the pinned Python schema-validation packages")
    script = Path(__file__).resolve().parents[1] / "scripts/dragonfly-toolchain-guest.sh"
    with TemporaryDirectory(prefix=".dragonfly-input-", dir=scratch) as temporary:
        stage = Path(temporary)
        package_tool = stage / "pkg-static"
        with tarfile.open(pins["packages/pkg-2.9.2.pkg"].path) as archive:
            entry = archive.getmember("/usr/local/sbin/pkg-static")
            if not entry.isfile() or not 0 < entry.size <= 16 * 1024**2:
                raise ValueError("DragonFly package manager seed must be a regular bounded file")
            with archive.extractfile(entry) as stream:
                package_tool.write_bytes(stream.read())
        pins.update({"guest.sh": Input(script, file_sha256(script)), "toolchain.json": authority,
                     "pkg-static": Input.read([str(package_tool), _PKG_STATIC_SHA])})
        if source_inputs is not None:
            build = script.with_name("dragonfly-build-guest.sh")
            pins.update(source_inputs)
            pins["build.sh"] = Input(build, file_sha256(build))
            runtime = archive_bsd_runtime_harness(stage / "runtime-harness.tar")
            pins[runtime.path.name] = runtime
        manifest = stage / "checksums.txt"
        manifest.write_text("".join(f"{pin.digest} {name}\n" for name, pin in pins.items()),
                            encoding="ascii", newline="\n")
        checksum = file_sha256(manifest)
        pins["checksums.txt"] = Input(manifest, checksum)
        output = scratch / "dragonfly-toolchain.iso"
        _assemble(output, "dragonfly-x64", {name: pin.path for name, pin in pins.items()},
                  {name: pin.digest for name, pin in pins.items()}, volume="EMULEDFLY")
        return Input(output, file_sha256(output)), checksum


def _probe_scratch(console: InstallerConsole, deadline: float, *, keep_mounted: bool = False,
                   capacity: int = _SCRATCH_BYTES) -> dict:
    """Format only the single blank disk attached to this read-only CD boot."""
    after = len(console.raw)
    unmount = "" if keep_mounted else "umount /mnt && "
    console.serial.sendall(
        ("sh -c 'diskinfo /dev/da0 | grep -Eq "
         f"\"^/dev/da0 +blksize=512 +offset=0x0{{12}} size=0x{capacity:012x} \" && "
         "gpt create da0 && gpt add -i 1 -t dfly da0 && "
         "newfs /dev/da0s1 && mount -t ufs /dev/da0s1 /mnt && "
         "echo emulebb > /mnt/probe && grep -qx emulebb /mnt/probe && "
         "space=$(df -Pk /mnt | tail -1 | tr -s \" \" | cut -d \" \" -f 4) && "
         f"{unmount}echo EMULEBB_DFLY_DISK_OK \"$space\" || echo EMULEBB_DFLY_DISK_FAILED'\r").encode("ascii")
    )
    result = _SCRATCH_RESULT.search(console.wait_for_serial(_SCRATCH_RESULT, deadline, after=after))
    if result[1] is None or int(result[1]) < 8 * 1024**2:
        raise RuntimeError("DragonFly did not verify a writable scratch filesystem and clean unmount")
    return {"capacityBytes": capacity, "availableKiB": int(result[1]), "filesystem": "ufs",
            "unmounted": not keep_mounted}


def _boot(qemu: Input, iso: Input, directory: Path, seconds: int, *, probe_native_base: bool = False,
          disk: Path | None = None, toolchain: tuple[Input, str] | None = None, accelerator: str = "tcg",
          source_identity: dict | None = None, return_disk: Path | None = None) -> dict:
    deadline = monotonic() + seconds
    input_cd, checksums = toolchain or (None, None)
    # The stock kernel boots cd0. Keep both discs on one bus in attachment order.
    with _start_guest(qemu, directory, iso=iso, disk=disk, accelerator=accelerator,
                      memory_mib=8192 if source_identity else 2048, cpu_count=2 if source_identity else 1,
                      input_cd=input_cd, scsi_boot_cd=input_cd is not None, return_disk=return_disk,
                      isolated_ethernet=bool(source_identity and source_identity.get("upgradeBaseline"))) as console:
        console.wait_for_loader(deadline, _MENU)
        console.loader_keyboard("9")
        console.loader_keyboard("set console=comconsole\n")
        console.wait_for_serial(_PROMPT, deadline)
        after = len(console.raw)
        console.serial.sendall(b"menu\r")
        console.wait_for_serial(_MENU, deadline, after=after)
        console.serial.sendall(b"1")
        trace = console.wait_for_serial(_LOGIN_OR_PANIC, deadline, after=after)
        if _KERNEL.search(trace) is None or _LOGIN.search(trace) is None:
            raise RuntimeError("DragonFly did not reach login on the selected native kernel")
        base = None
        capacity = rust = package = None
        if probe_native_base or disk is not None:
            after = len(console.raw)
            console.serial.sendall(b"root\r")
            shell = console.wait_for_serial(_ROOT_LOGIN, deadline, after=after)
            if _ROOT_LOGIN.search(shell)[0].rstrip().endswith(b"Password:"):
                raise RuntimeError("DragonFly installer requested a password at the root prompt")
            after = len(console.raw)
            tools = " ".join(_BASE_TOOLS)
            console.serial.sendall(
                ("sh -c 'test \"$(id -u)\" = 0 || exit 1; "
                 "printf \"EMULEBB_DFLY_BASE_OK %s\" \"$(uname -m)\"; "
                 f"for tool in {tools}; do "
                 "if command -v \"$tool\" >/dev/null 2>&1; then printf \" 1\"; else printf \" 0\"; fi; "
                 "done; printf \"\\n\"'\r").encode("ascii")
            )
            match = _NATIVE_BASE.search(console.wait_for_serial(_NATIVE_BASE, deadline, after=after))
            base = dict(zip(_BASE_TOOLS, (value == b"1" for value in match[1].split()), strict=True))
            if disk is not None:
                capacity = _probe_scratch(console, deadline, keep_mounted=toolchain is not None,
                                          capacity=_BUILD_BYTES if source_identity else _SCRATCH_BYTES)
        if toolchain is not None:
            after = len(console.raw)
            console.serial.sendall(
                ("sh -c 'mkdir /mnt/input && mount -rt cd9660 /dev/cd1 /mnt/input && "
                 f"test \"$(sha256 -q /mnt/input/checksums.txt)\" = {checksums} && "
                 "echo EMULEBB_DFLY_CD_OK || echo EMULEBB_DFLY_CD_FAILED'\r").encode("ascii")
            )
            mounted = _MEDIA_RESULT.search(console.wait_for_serial(_MEDIA_RESULT, deadline, after=after))
            if mounted[1] != b"OK":
                raise RuntimeError("DragonFly did not mount its admitted tools CD on cd1")
            after = len(console.raw)
            console.serial.sendall(
                ("sh -c 'cd /mnt/input && test \"$(sha256 -q guest.sh)\" = "
                 "\"$(grep \" guest.sh$\" checksums.txt | cut -d \" \" -f 1)\" && "
                 "cp guest.sh /tmp/dftools.sh && cd / && "
                 f"exec /bin/sh /tmp/dftools.sh {checksums}; echo EMULEBB_DFLY_RUST_FAILED media'\r").encode("ascii")
            )
            # With a source bundle the guest returns this marker only after packaging.
            trace = console.wait_for_serial(_TOOLCHAIN_RESULT, None if source_identity else deadline, after=after)
            outcome = _TOOLCHAIN_RESULT.search(trace)
            if outcome[1] is None:
                raise RuntimeError(f"DragonFly native toolchain stopped at {outcome[2].decode('ascii')}")
            capacity["unmounted"] = True
            input_cd.verify()
            rust = {"version": "1.98.1", "host": outcome[1].decode("ascii"), "pythonVersion": "3.14.8",
                    "isoSha256": input_cd.digest, "checksumsSha256": checksums, "nativeLinkAndExecution": True}
            if source_identity is not None:
                package = _PACKAGE_RESULT.search(trace)
                if package is None:
                    raise RuntimeError("DragonFly guest did not return a native package")
        console.qmp("quit")
        if console.process.wait(timeout=10) != 0:
            raise RuntimeError("DragonFly boot probe did not end cleanly")
    iso.verify()
    result = {"schema": "emulebb.dragonfly.installer-boot/1", "status": "passed", "osVersion": "6.4.2",
              "architecture": "x86_64", "installerSha256": iso.digest, "qemuSha256": qemu.digest,
              "serialSha256": hashlib.sha256(console.raw).hexdigest(), "serialLogin": True,
              "accelerator": accelerator, "publicationEligible": False}
    if base is not None:
        result["nativeBase"] = {"rootShell": True, "toolsOnPath": base}
    if capacity is not None:
        result["scratch"] = capacity
    if rust is not None:
        result["rustToolchain"] = rust
    if package is not None:
        built = {**source_identity, "nativeBuildReceiptSha256": package[1].decode("ascii"),
                 "daemonSha256": package[2].decode("ascii")}
        result["nativePackage"] = {**built, **_read_native_return(
            return_disk, directory, {**source_identity, "sourceSha": source_identity["sourceRevision"],
                                     "platform": "dragonfly-x64"},
            built, int(package[3]), package[4].decode("ascii"), family="dragonfly",
        )}
    return result


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qemu", required=True, nargs=2, metavar=("PATH", "SHA256"))
    parser.add_argument("--media", required=True, nargs=2, metavar=("PATH", "SHA256"))
    parser.add_argument("--report-dir", required=True, type=Path)
    parser.add_argument("--deadline-seconds", type=int, default=180,
                        help="Bound the boot and media probes. Full source builds wait for a result.")
    parser.add_argument("--accelerator", choices=("tcg", "kvm"), default="tcg")
    parser.add_argument("--probe-native-base", action="store_true")
    parser.add_argument("--scratch-qemu-img", nargs=2, metavar=("PATH", "SHA256"))
    parser.add_argument("--toolchain", nargs=2, metavar=("PATH", "SHA256"))
    for option in ("builder", "source-bundle", "source-manifest"):
        parser.add_argument(f"--{option}", nargs=2, metavar=("PATH", "SHA256"))
    parser.add_argument("--upgrade-inputs", nargs=2, metavar=("PATH", "SHA256"))
    args = parser.parse_args()
    try:
        selected_source = (args.builder, args.source_bundle, args.source_manifest)
        source_inputs = source_identity = None
        if any(selected_source):
            if not all(selected_source) or args.toolchain is None:
                raise ValueError("Select all three exact DragonFly source inputs and the admitted toolchain")
            source_inputs = {name: Input.read(pin) for name, pin in zip(SOURCE_MEDIA_NAMES, selected_source, strict=True)}
            source_identity = admit_bsd_source(source_inputs)
        upper_deadline = 900 if source_inputs or os.environ.get("GITHUB_ACTIONS") == "true" else 240
        if not 30 <= args.deadline_seconds <= upper_deadline:
            raise ValueError(f"Choose a serial probe deadline between 30 and {upper_deadline} seconds")
        if args.accelerator == "kvm" and (sys.platform != "linux" or not os.access("/dev/kvm", os.R_OK | os.W_OK)):
            raise ValueError("KVM requires an accessible Linux x86-64 runner")
        qemu = Input.read(args.qemu)
        if qemu.path.stem != "qemu-system-x86_64":
            raise ValueError("Select the pinned x86-64 QEMU")
        image_tool = Input.read(args.scratch_qemu_img) if args.scratch_qemu_img else None
        if image_tool is not None and image_tool.path.stem != "qemu-img":
            raise ValueError("Select the pinned qemu-img for the DragonFly scratch disk")
        if args.toolchain and (image_tool is None or find_spec("pycdlib") is None):
            raise ValueError("DragonFly toolchain replay requires the scratch disk and pinned pycdlib")
        authority = Input.read(args.toolchain) if args.toolchain else None
        media = _pinned_document(Input.read(args.media))
        if (media.get("target"), media.get("asset"), media.get("sha256"), media.get("checksum"), media.get("status")) != (
            "dragonfly-x64", _ASSET, _SHA256, _MD5, "verified",
        ):
            raise ValueError("Select the admitted DragonFly 6.4.2 image")
        volume = configured_volume(required=True, workload="dragonfly-bsd")
        output = get_workspace_output_root().resolve(strict=True)
        if args.upgrade_inputs:
            if source_inputs is None:
                raise ValueError("Native BSD upgrade requires the selected candidate sources")
            files, baseline = admit_bsd_upgrade(Input.read(args.upgrade_inputs), "dragonfly-x64", output)
            source_inputs.update(files)
            source_identity["upgradeBaseline"] = baseline
        if authority is not None and not authority.path.is_relative_to(output):
            raise ValueError("Select the reviewed DPorts closure below workspace output")
        if source_inputs is not None and any(not pin.path.is_relative_to(output) for pin in source_inputs.values()):
            raise ValueError("Select DragonFly source inputs below workspace output")
        workspace = get_required_emule_workspace_root().resolve(strict=True)
        directory = args.report_dir.resolve()
        if (directory == output or not directory.is_relative_to(output) or volume.is_relative_to(workspace)
                or workspace.is_relative_to(volume)):
            raise ValueError("Place the report below workspace output and the guest volume outside sources")
        path = volume / BSD_MEDIA / "dragonfly-x64" / _ASSET
        if path.resolve() != path:
            raise ValueError("DragonFly media escaped its admitted path")
        directory.mkdir(parents=True, exist_ok=False)
        failure = None
        with mechanical_volume_lease(volume) as scratch:
            disk = None
            returned = None
            unsafe = False
            try:
                if image_tool is not None:
                    fresh = volume / "dragonfly-scratch.qcow2"
                    if fresh.exists() or fresh.is_symlink():
                        raise ValueError("DragonFly scratch path must be fresh")
                    disk = fresh
                    capacity = _BUILD_BYTES if source_inputs else _SCRATCH_BYTES
                    subprocess.run([str(image_tool.path), "create", "-f", "qcow2", str(disk), str(capacity)],
                                   check=True, timeout=20, capture_output=True)
                if source_inputs:
                    returned = scratch / "dragonfly-package-return.raw"
                    with returned.open("xb") as stream:
                        stream.truncate(_RETURN_BYTES)
                toolchain = _toolchain_disc(authority, scratch, source_inputs) if authority is not None else None
                result = _boot(qemu, Input.read([str(path), _SHA256]), directory, args.deadline_seconds,
                               probe_native_base=args.probe_native_base, disk=disk, toolchain=toolchain,
                               accelerator=args.accelerator, source_identity=source_identity, return_disk=returned)
                if image_tool is not None:
                    cold = subprocess.check_output([str(image_tool.path), "check", "-f", "qcow2", "--output=json", str(disk)],
                                                   timeout=40)
                    if json.loads(cold).get("check-errors") != 0:
                        raise RuntimeError("DragonFly scratch disk did not pass its cold image check")
                    result["scratch"]["coldQcow2Verified"] = True
            except InstallerCleanupError:
                unsafe = True
                raise
            except (OSError, ValueError, RuntimeError, KeyError, tarfile.TarError, subprocess.SubprocessError) as error:
                failure = error
            finally:
                if not unsafe:
                    if disk is not None:
                        disk.unlink(missing_ok=True)
                    if returned is not None:
                        returned.unlink(missing_ok=True)
                    (scratch / "dragonfly-toolchain.iso").unlink(missing_ok=True)
        if failure is not None:
            trace = directory / "serial.log"
            if trace.is_file():
                raw = trace.read_bytes()
                clean = _clean_console(raw)
                stages = re.findall(rb"^\r?EMULEBB_DFLY_RUST_STAGE (mount|integrity|packages|rustversion|"
                                    rb"cargoversion|python|link|source|package|lifecycle|runtime|upgrade|remove|return)\r?\n",
                                    clean, re.M)
                packages = re.findall(rb"^\r?EMULEBB_DFLY_RUST_PKG ([a-zA-Z0-9_.+,-]{1,120}\.pkg)\r?\n", clean, re.M)
                outcome = _TOOLCHAIN_RESULT.search(clean)
                stage = _BUILD_STAGE.findall(clean)
                diagnostic = _BUILD_DIAGNOSTIC.search(clean)
                (directory / "failure.json").write_text(json.dumps({
                    "schema": "emulebb.dragonfly.toolchain-failure/1", "status": "failed",
                    "serialSha256": hashlib.sha256(raw).hexdigest(),
                    "toolchainStage": stages[-1].decode("ascii") if stages else None,
                    "installingPackage": packages[-1].decode("ascii") if packages else None,
                    "failureStage": outcome[2].decode("ascii") if outcome is not None and outcome[2] else None,
                    "buildStage": stage[-1].decode("ascii") if stage else None,
                    "buildDiagnostic": diagnostic[1].decode("ascii") if diagnostic else None,
                    "nativeUpgradeStage": _last_upgrade_stage(clean),
                    "nativeUpgradeFailure": _last_upgrade_failure(clean),
                    "kernelReportedOutOfSwap": re.search(rb"^\r?EMULEBB_DFLY_OUT_OF_SWAP\r?$", clean, re.M) is not None,
                }, indent=2) + "\n", encoding="utf-8")
            raise failure
        (directory / "validation.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    except (OSError, ValueError, RuntimeError, KeyError, tarfile.TarError, subprocess.SubprocessError) as error:
        parser.error(str(error))


if __name__ == "__main__":
    main()
