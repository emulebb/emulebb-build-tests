"""Prove that an official NetBSD image reaches its native serial login."""

from __future__ import annotations

import argparse
from collections.abc import Callable
import gzip
import hashlib
from importlib.util import find_spec
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tarfile
from tempfile import TemporaryDirectory
from time import monotonic

from .bsd_source_media import SOURCE_MEDIA_NAMES, admit_bsd_source, admit_bsd_upgrade, archive_bsd_runtime_harness
from .mechanical_guest_volume import configured_volume, mechanical_volume_lease
from .vm_lab_inventory import BSD_MEDIA
from .openbsd_installer import (
    InstallerCleanupError, _BUILD_DIAGNOSTIC, _BUILD_STAGE, _RETURN_BYTES, _cargo_progress, _clean_console, _read_native_return,
    _last_upgrade_failure, _last_upgrade_stage, _native_stage_observer, _start_guest,
)
from .paths import get_required_emule_workspace_root, get_workspace_output_root
from .portable_cidata_media import _assemble
from .portable_guest_replay import Input, _pinned_document
from .rust_local_ed2k import file_sha256


_IMAGES = {
    "arm64": ("arm64.img.gz", 3573760, "aarch64", "GENERIC64",
              "c5f05c5997c351d2eb30916e17248202851d1a649cbff068348620a1c62c59837a9fa"
              "6cce5ae734221a9c24743ab88d3cb7e30506cd648b26a3d3e8ee518e379"),
    "x64": ("NetBSD-11.1-amd64-live.img.gz", 3905536, "x86_64", "GENERIC",
            "7a65863f0d14cfcc5cc7d1e18f56a4b997d2a813cecdce5c766c169d906e4a692"
            "857b7922d5a7c222ca3977de44e56186893157225270bd15587bb640de70ee9"),
}
_LOGIN = re.compile(rb"^\r?(?:[a-zA-Z0-9.-]+ )?login:\s*$", re.M)
_CONSOLE_PREFIX = rb"^\r?(?:\[ *\d+\.\d+\] )?"
_ROOT = re.compile(_CONSOLE_PREFIX + rb"root on (?:dk\d+|(?:ld|sd|wd)\d+[a-z])\b", re.M)
_BIOS_MENU = re.compile(rb"(?:Boot normally|Press return to boot now|seconds remaining)", re.I)
_BIOS_CHOICE = re.compile(rb"^\r?Option: \[1\]:\s*$", re.M)
_BIOS_PROMPT = re.compile(rb"^\r?>\s*$", re.M)
# Serial chunks can end at the kernel banner's "#". Wait for the shell's actual prompt.
_ROOT_LOGIN = re.compile(rb"^\r?(?:(?:[a-zA-Z0-9][a-zA-Z0-9.-]{0,62})?# |Password: ?)\r?$", re.M)
_ROOT_PROMPT = rb"^\r?(?:[a-zA-Z0-9][a-zA-Z0-9.-]{0,62})?# \r?$"
_PROMPT_AFTER_REPLY = rb"(?s:.*?)" + _ROOT_PROMPT
_SCRATCH_PROMPT_AFTER_REPLY = rb"(?s:.*?)^\r?NBSD-SCRATCH# \r?$"
_SCRATCH_READY_MARKER = rb"^\r?NBSD_READY\r?\n"
_SCRATCH_READY = re.compile(_SCRATCH_READY_MARKER + _SCRATCH_PROMPT_AFTER_REPLY, re.M)
_SHELL_READY = re.compile(rb"^\r?EMULEBB_NETBSD_SHELL_READY\r?\n", re.M)
_MEDIA_STATUS = re.compile(rb"^\r?(?:(EMULEBB_NETBSD_MEDIA_OK)|EMULEBB_NETBSD_RUST_FAILED media)\r?\n", re.M)
_BASE_STATUS = re.compile(
    rb"^\r?EMULEBB_NETBSD_BASE_(?:OK (aarch64|x86_64) (-?[0-9]{1,12}|unavailable)|MISSING)\r?\n", re.M,
)
_BASE_RESPONSE = re.compile(_BASE_STATUS.pattern + _PROMPT_AFTER_REPLY, re.M)
_SCRATCH_STAGES = frozenset({"partition", "wedge", "format", "mount", "readback", "capacity"})
_SCRATCH_OK = re.compile(rb"^\r?EMULEBB_NETBSD_SCRATCH_(?:OK ([0-9]{1,12})|FAILED ([a-z]+))\r?\n", re.M)
_SCRATCH_BYTES = 16 * 1024**3
_BUILD_BYTES = 32 * 1024**3
_KVM_SERIAL_READINESS_SECONDS = 180
_BUILD_RESULT = re.compile(
    rb"^\r?EMULEBB_NETBSD_BUILD_OK ([a-f0-9]{64}) ([a-f0-9]{64}) ([0-9]{1,9}) ([a-f0-9]{64})\r?\n", re.M,
)
_RUST_INPUTS = {
    ("x64", "1.101.0"): (
        ("rust-1.101.0-x86_64-unknown-netbsd.tar.xz", "sha256",
         "07e1a5eae1b2a59f9d2a3b918e966df21644a956d02797b2d8bd3822f115ccbd"),
    ),
    ("x64", "1.98.1"): (
        ("rust-1.98.1-x86_64-unknown-netbsd.tar.xz", "sha256",
         "d74092cb1b47805088569c4255d8efc475930a7d200aba2639ad404b7aeea34b"),
    ),
    ("arm64", "1.98.1"): (
        ("rust-1.98.1-aarch64-unknown-netbsd.tar.xz", "sha512",
         "5e9ebe633a2d2273e5344873acfb6a98427bcb05c3fcab29e89d724b8a8d3cb243"
         "e0f5a28ae37d74895078ac7f7d26307464b23a66630d61518d249273baac23"),
        ("rust-std-1.98.1-aarch64-unknown-netbsd.tar.xz", "sha512",
         "649c3c2668f18cbbc410aa43c283cd0ef5aee06bc01a66b3a77f314e6d2d531732"
         "b7e77e77bf3817bd44d2d7a521b9ecc0b24ad67e6a8ca8f42c8821ffcdf0d2"),
    ),
}
_RUST_RESULT = re.compile(
    rb"^\r?EMULEBB_NETBSD_RUST_(?:OK ((?:x86_64|aarch64)-unknown-netbsd)|FAILED ([a-z]+))\r?\n", re.M)


_RUST_RESPONSE = re.compile(_RUST_RESULT.pattern + _SCRATCH_PROMPT_AFTER_REPLY, re.M)


def _pkgsrc_files(authority: Input, architecture: str) -> dict[str, Path]:
    receipt = _pinned_document(authority)
    if (receipt.get("schema"), receipt.get("status"), receipt.get("packageArchitecture"),
            receipt.get("guestOsVersion"), receipt.get("packageSeries"), receipt.get("pythonVersion")) != (
                "emulebb.netbsd.pkgsrc-build-inputs/1", "verified", _IMAGES[architecture][2], "11.1",
                "11.0_2026Q3", "3.14.7",
            ):
        raise ValueError("Select the reviewed NetBSD 11.1 pkgsrc closure for this CPU")
    packages = receipt.get("packagesInInstallOrder")
    if not isinstance(packages, list) or not 1 <= len(packages) <= 48:
        raise ValueError("NetBSD pkgsrc inventory exceeds its allowed size")
    files = {}
    for package in packages:
        name = package.get("file") if isinstance(package, dict) else None
        if not isinstance(name, str) or re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.+-]{0,100}\.tgz", name) is None:
            raise ValueError("NetBSD pkgsrc package name is invalid")
        path = authority.path.parent / "All" / name
        member = f"packages/{name}"
        if (member in files or path.resolve(strict=True) != path or not path.is_file()
                or type(package.get("sizeBytes")) is not int
                or not 0 < path.stat().st_size == package["sizeBytes"] <= 128 * 1024**2):
            raise ValueError("NetBSD pkgsrc package differs from the reviewed inventory")
        with path.open("rb") as stream:
            if hashlib.file_digest(stream, "sha512").hexdigest() != package.get("sha512"):
                raise ValueError("NetBSD pkgsrc package differs from its published SHA-512")
        files[member] = path
    if "packages/python314-3.14.7.tgz" not in files:
        raise ValueError("NetBSD pkgsrc media must include the pinned Python interpreter")
    return files


def _rust_version(architecture: str, source_revision: str) -> str:
    """Keep pkgsrc ARM64 and the archived schema-147 source on their admitted compiler."""
    if architecture == "arm64" or source_revision == "1279550349faca5fbad70d7273a91a7de556f700":
        return "1.98.1"
    return "1.101.0"


def _rust_disc(source: Path, scratch: Path, architecture: str, rust_version: str, pkgsrc: Input | None = None,
               source_inputs: dict[str, Input] | None = None) -> tuple[Input, str]:
    files = {}
    for name, algorithm, expected in _RUST_INPUTS[architecture, rust_version]:
        path = source / name
        if path.resolve(strict=True) != path or not path.is_file() or not 0 < path.stat().st_size <= 400 * 1024**2:
            raise ValueError("NetBSD toolchain expects regular pinned Rust packages")
        with path.open("rb") as stream:
            if hashlib.file_digest(stream, algorithm).hexdigest() != expected:
                raise ValueError(f"NetBSD Rust input does not match its published digest: {name}")
        files[name] = path
    checksums = scratch / "checksums.txt"
    script = Path(__file__).resolve().parents[1] / "scripts/netbsd-toolchain-guest.sh"
    iso = scratch / "netbsd-rust.iso"
    with TemporaryDirectory(prefix=".netbsd-rust-", dir=scratch) as temporary:
        staged = {}
        for name, path in files.items():
            output = Path(temporary) / name.removesuffix(".xz")
            standard_library = f"rust-std-{_IMAGES[architecture][2]}-unknown-netbsd"
            if name.startswith("rust-std-"):
                components = {standard_library}
            else:
                components = {"rustc", "cargo"}
                if architecture == "x64":
                    components.add(standard_library)
            _stage_rust_archive(path, output, components)
            staged[output.name] = output
        files = staged
        if pkgsrc is not None:
            files.update(_pkgsrc_files(pkgsrc, architecture))
            files["pkgsrc-inputs.json"] = pkgsrc.path
        if source_inputs is not None:
            files.update({name: pin.path for name, pin in source_inputs.items()})
            files["build.sh"] = script.with_name("netbsd-build-guest.sh")
            runtime = archive_bsd_runtime_harness(Path(temporary) / "runtime-harness.tar")
            files[runtime.path.name] = runtime.path
        hashes = {name: file_sha256(path) for name, path in files.items()}
        if source_inputs is not None and any(hashes[name] != pin.digest for name, pin in source_inputs.items()):
            raise ValueError("NetBSD source bundle inputs changed during media staging")
        if pkgsrc is not None and hashes["pkgsrc-inputs.json"] != pkgsrc.digest:
            raise ValueError("NetBSD pkgsrc receipt changed during media staging")
        checksums.write_text("".join(f"{digest} {name}\n" for name, digest in hashes.items()), encoding="ascii", newline="\n")
        files.update({"checksums.txt": checksums, "guest.sh": script})
        hashes.update({"checksums.txt": file_sha256(checksums), "guest.sh": file_sha256(script)})
        _assemble(iso, f"netbsd-{architecture}", files, hashes, volume="EMULENETBSD")
        return Input(iso, file_sha256(iso)), hashes["checksums.txt"]


def _stage_rust_archive(source: Path, output: Path, components: set[str]) -> None:
    """Keep the installer metadata and required components of a verified upstream tar."""
    root = source.name.removesuffix(".tar.xz")
    with tarfile.open(source, "r|xz") as original, tarfile.open(output, "x:") as selected:
        for member in original:
            top, _, rest = member.name.partition("/")
            if top != root:
                raise ValueError("NetBSD toolchain archive has an unexpected installer root")
            part, _, file = rest.partition("/")
            if rest and part not in components and (file or member.isdir()):
                continue
            if member.isfile():
                with original.extractfile(member) as stream:
                    selected.addfile(member, stream)
            else:
                selected.addfile(member)


def _scratch_device(trace: bytes, capacity: int = _SCRATCH_BYTES) -> str:
    sectors = str(capacity // 512).encode("ascii")
    size_mib = str(capacity // 1024**2).encode("ascii")
    devices = re.findall(_CONSOLE_PREFIX + rb"((?:ld|sd)[0-9]{1,2}): " + size_mib + rb" MB,[^\r\n]+"
                         rb"512 bytes/sect x " + sectors + rb" sectors\r?\n", trace, re.M)
    if len(devices) != 1:
        raise RuntimeError("NetBSD did not report exactly one disk matching the scratch capacity")
    return devices[0].decode("ascii")


def _wait_for_guest_stage(console, pattern, deadline: float | None, stage: str, *, after: int = 0,
                          observe: Callable[[bytes], None] | None = None) -> bytes:
    try:
        if observe is not None:
            return console.wait_for_serial(pattern, deadline, after=after, observe=observe)
        return console.wait_for_serial(pattern, deadline, after=after)
    except (RuntimeError, TimeoutError) as error:
        raise RuntimeError(f"NetBSD guest did not reach the {stage} stage") from error


def _wait_for_arm64_kvm_login(console, deadline: float) -> bytes:
    """Give the hosted fallback time to run only if KVM stays entirely silent."""
    startup = min(deadline, monotonic() + _KVM_SERIAL_READINESS_SECONDS)
    try:
        return _wait_for_guest_stage(console, _LOGIN, startup, "kvm-serial-start")
    except RuntimeError as error:
        if not isinstance(error.__cause__, TimeoutError) or not console.raw:
            raise
    return _wait_for_guest_stage(console, _LOGIN, deadline, "serial-login")


def _probe_native_base(console, deadline: float, machine: str, progress: dict | None = None) -> dict:
    progress = {} if progress is None else progress
    # Keep one reply for these facts and stay within NetBSD's 255-byte canonical input limit.
    command = (
        b'(for t in cc ar pkg_add pkg_create;do command -v "$t"||exit 1;done)>/dev/null&&'
        b'printf "\\nEMULEBB_NETBSD_BASE_OK %s %s\\n" "$(uname -p)" '
        b'"$(df -Pk /|awk \'END{print $4~/^-?[0-9]+$/?$4:"unavailable"}\')"||'
        b'printf "\\nEMULEBB_NETBSD_BASE_MISSING\\n"\r'
    )
    after = len(console.raw)
    console.serial.sendall(command)
    try:
        _wait_for_guest_stage(console, _BASE_STATUS, min(deadline, monotonic() + 30), "base-readback", after=after)
    except RuntimeError as error:
        if not isinstance(error.__cause__, TimeoutError) or monotonic() >= deadline:
            raise
        after = len(console.raw)
        console.serial.sendall(b"\x03")
        _wait_for_guest_stage(console, re.compile(_ROOT_PROMPT, re.M), min(deadline, monotonic() + 10),
                              "base-retry-shell", after=after)
        after = len(console.raw)
        console.serial.sendall(command)
        _wait_for_guest_stage(console, _BASE_STATUS, deadline, "base-readback", after=after)
    progress["baseResultSeen"] = True
    # A status line can arrive in a different serial chunk from the next shell prompt.
    # Never send a scratch mutation following the old prompt or an unfinished command.
    trace = _wait_for_guest_stage(console, _BASE_RESPONSE, min(deadline, monotonic() + 10),
                                  "base-return-prompt", after=after)
    progress["basePromptSeen"] = True
    found = list(_BASE_RESPONSE.finditer(trace))[-1]
    if found[1] is None:
        raise RuntimeError("NetBSD stock image lacks a compiler, archiver or package tool")
    if found[1].decode("ascii") != machine:
        raise RuntimeError("NetBSD reported the wrong native toolchain architecture")
    return {"compilerAndArchiverOnPath": True, "packageToolsOnPath": True,
            "rootAvailableKiB": None if found[2] == b"unavailable" else int(found[2])}


def _handoff_x64_console(console, deadline: float) -> None:
    # Space stops the countdown and changes the loader to line-based input.
    for pattern, stage, keys in (
        (_BIOS_MENU, "bios-menu", " "),
        (_BIOS_CHOICE, "bios-choice", "3\n"),
        (_BIOS_PROMPT, "bios-prompt", "consdev com0\n"),
    ):
        try:
            console.wait_for_loader(deadline, pattern)
        except RuntimeError as error:
            raise RuntimeError(f"NetBSD guest did not reach the {stage} stage") from error
        console.loader_keyboard(keys)
    _wait_for_guest_stage(console, _BIOS_PROMPT, deadline, "bios-serial")
    console.serial.sendall(b"boot\r")


def _scratch_command(console, command: str, deadline: float, stage: str) -> bytes:
    # Accept only the prompt after this command's marker.
    marker = f"BEGIN {stage}"
    # Place the marker on its own line and keep it distinct from the echoed command.
    line = f"printf '\\nNBSD_%s\\n' '{marker}';{command}\r".encode("ascii")
    if len(line) > 255:
        raise ValueError("NetBSD scratch command exceeds the canonical console input limit")
    response = re.compile(rb"^\r?NBSD_" + marker.encode("ascii") + rb"\r?\n" + _SCRATCH_PROMPT_AFTER_REPLY, re.M)
    after = len(console.raw)
    print(f"NetBSD guest scratch: {stage}", flush=True)
    console.serial.sendall(line)
    trace = _wait_for_guest_stage(console, response, deadline, f"scratch-{stage}", after=after)
    return list(response.finditer(trace))[-1][0]


def _prepare_guest_scratch(console, device: str, deadline: float, capacity: int, progress: dict | None = None) -> dict:
    if not re.fullmatch(r"(?:ld|sd)[0-9]{1,2}", device):
        raise ValueError("NetBSD scratch setup requires the admitted guest disk")
    # The stock root shell starts with libedit enabled. Switch to canonical input and
    # require a harmless round trip with an owned prompt before touching the disk.
    after = len(console.raw)
    console.serial.sendall(b"set +o emacs && PS1='NBSD-SCRATCH# ' && printf '\\nNBSD_%s\\n' READY\r")
    _wait_for_guest_stage(console, _SCRATCH_READY, min(deadline, monotonic() + 30), "scratch-shell-ready", after=after)
    if progress is not None:
        progress.update(scratchReadySeen=True, scratchReadyPromptSeen=True)

    # gpt create refuses a disk carrying an existing partition table without -f.
    trace = _scratch_command(console,
        f"gpt create {device} && gpt add -a 1m -l emulebb-scratch {device} && echo BSD_GPT_OK "
        "|| echo NBSD_FAILED partition", min(deadline, monotonic() + 120), "partition")
    if re.search(rb"^\r?BSD_GPT_OK\r?$", trace, re.M) is None:
        raise RuntimeError("NetBSD could not partition its fresh scratch disk")

    trace = _scratch_command(console,
        f"(i=0;while [ $i -lt 30 ];do w=$(dkctl {device} listwedges|"
        "awk '$2==\"emulebb-scratch,\" {sub(/:$/,\"\",$1);print $1}');"
        'case "$w" in dk[0-9]|dk[0-9][0-9]) echo BSD_WEDGE_OK "$w";exit;;esac;'
        "i=$((i+1));sleep 1;done;echo NBSD_NO)", min(deadline, monotonic() + 90), "wedge")
    wedges = re.findall(rb"^\r?BSD_WEDGE_OK (dk[0-9]{1,2})\r?$", trace, re.M)
    if len(wedges) != 1:
        raise RuntimeError("NetBSD scratch partition did not register its owned disk wedge")
    partition = wedges[0].decode("ascii")

    for stage, command in (
        ("format", f"newfs -O 2 /dev/r{partition}"),
        ("mount", f"mount /dev/{partition} /mnt"),
        ("readback", 'echo emulebb >/mnt/scratch-probe && test "$(cat /mnt/scratch-probe)" = emulebb'),
    ):
        # Formatting can be doing active I/O. It has the enclosing guest deadline.
        stage_deadline = deadline if stage == "format" else min(deadline, monotonic() + 90)
        trace = _scratch_command(console, f"{command} && echo NBSD_OK {stage} || echo NBSD_FAILED {stage}",
                                 stage_deadline, stage)
        if re.search(rb"^\r?NBSD_OK " + stage.encode("ascii") + rb"\r?$", trace, re.M) is None:
            raise RuntimeError(f"NetBSD guest did not reach the scratch-{stage} stage")

    trace = _scratch_command(console,
        'd=$(df -Pk /mnt) && printf "%s\\n" "$d" | '
        """awk 'NR==2&&$4~/^[0-9]+$/{print "EMULEBB_NETBSD_SCRATCH_OK",$4;ok=1} END{exit !ok}' """
        "|| echo EMULEBB_NETBSD_SCRATCH_FAILED capacity", min(deadline, monotonic() + 90), "capacity")
    result = _SCRATCH_OK.search(trace)
    if result is None or result[1] is None or int(result[1]) < 8 * 1024**2:
        raise RuntimeError("NetBSD scratch filesystem lacks the required writable capacity")
    return {"capacityBytes": capacity, "availableKiB": int(result[1]), "filesystem": "ffs"}


def _unmount_guest_scratch(console, deadline: float, native_after: int | None, progress: dict) -> None:
    teardown = progress["scratchTeardown"] = {}
    mounts = (("unmount-scratch", "/mnt"),)
    if native_after is not None:
        teardown["nativePromptSeen"] = False
        # The native script prints its result before its parent shell is ready for input.
        _wait_for_guest_stage(console, _RUST_RESPONSE, deadline, "native-return-prompt", after=native_after)
        teardown["nativePromptSeen"] = True
        mounts = (("unmount-media", "/mnt/input"), *mounts)

    for stage, mount in mounts:
        teardown[stage] = "pending"
        if monotonic() >= deadline:
            raise RuntimeError(f"NetBSD guest did not reach the scratch-{stage} stage")
        trace = _scratch_command(console, f"if umount {mount}; then echo NBSD_OK {stage}; "
                                 f"else echo NBSD_FAILED {stage}; fi", deadline, stage)
        status = re.findall(rb"^\r?NBSD_(OK|FAILED) " + stage.encode("ascii") + rb"\r?\n", trace, re.M)
        if status != [b"OK"]:
            teardown[stage] = "failed" if status == [b"FAILED"] else "invalid-result"
            raise RuntimeError(f"NetBSD guest did not reach the scratch-{stage} stage")
        teardown[stage] = "passed"


def _boot(args, volume: Path, scratch: Path, directory: Path, media: dict, progress: dict | None = None) -> dict:
    progress = {} if progress is None else progress
    name, sectors, machine, kernel, sha512 = _IMAGES[args.architecture]
    image_bytes = sectors * 512
    image = volume / BSD_MEDIA / f"netbsd-{args.architecture}-boot" / name
    if image.resolve() != image:
        raise ValueError("NetBSD image escaped the managed media path")
    selected = Input.read([str(image), media["sha256"]])
    with image.open("rb") as stream:
        if hashlib.file_digest(stream, "sha512").hexdigest() != sha512:
            raise ValueError("NetBSD image differs from its published SHA-512")
    raw, disk, variables = (scratch / name for name in ("netbsd.raw", "netbsd.qcow2", "netbsd-vars.fd"))
    with gzip.open(image, "rb") as source, raw.open("xb") as destination:
        for block in iter(lambda: source.read(1024 * 1024), b""):
            if destination.tell() + len(block) > image_bytes:
                raise ValueError("NetBSD raw disk exceeds the official GPT image size")
            destination.write(block)
        if destination.tell() != image_bytes:
            raise ValueError("NetBSD raw disk is truncated")
    subprocess.run([str(args.qemu_img.path), "create", "-f", "qcow2", "-F", "raw", "-b", str(raw), str(disk)],
                   check=True, capture_output=True, timeout=20)
    data = return_disk = None
    build_scratch = args.probe_build_scratch_only or args.probe_build_scratch_with_toolchain
    scratch_bytes = _BUILD_BYTES if args.source_inputs or build_scratch else _SCRATCH_BYTES
    if args.probe_scratch or args.probe_build_scratch_only or args.rust_input_dir:
        data = scratch / "netbsd-data.qcow2"
        subprocess.run([str(args.qemu_img.path), "create", "-f", "qcow2", str(data), str(scratch_bytes)],
                       check=True, capture_output=True, timeout=20)
    if args.source_inputs:
        return_disk = scratch / "netbsd-package-return.raw"
        with return_disk.open("xb") as stream:
            stream.truncate(_RETURN_BYTES)
    revision = args.source_identity["sourceRevision"] if args.source_inputs else ""
    rust_version = _rust_version(args.architecture, revision)
    media_input, checksums = (
        _rust_disc(args.rust_input_dir, scratch, args.architecture, rust_version, args.pkgsrc, args.source_inputs)
        if args.rust_input_dir else (None, None)
    )
    firmware = None
    if args.architecture == "arm64":
        shutil.copyfile(args.firmware_vars.path, variables)
        firmware = (args.firmware_code, variables)
    deadline = monotonic() + args.deadline_seconds
    arm_build_resources = args.architecture == "arm64" and scratch_bytes == _BUILD_BYTES
    cpu_count = 3 if arm_build_resources else 2 if args.source_inputs else 1
    with _start_guest(args.qemu, directory, iso=None, disk=disk, accelerator=args.accelerator,
                      firmware=firmware, virtio_block=firmware is not None, memory_mib=8192 if arm_build_resources else 4096,
                      data_disk=data, input_cd=media_input, cpu_count=cpu_count, return_disk=return_disk,
                      isolated_ethernet=bool(args.source_inputs and args.source_identity.get("upgradeBaseline"))) as console:
        if firmware is None:
            _handoff_x64_console(console, min(deadline, monotonic() + 180))
        if (args.source_inputs and args.architecture == "arm64" and args.accelerator == "kvm"
                and os.environ.get("GITHUB_ACTIONS") == "true"):
            trace = _wait_for_arm64_kvm_login(console, deadline)
        else:
            trace = _wait_for_guest_stage(console, _LOGIN, deadline, "serial-login")
        progress["serialLogin"] = True
        kernel_pattern = _CONSOLE_PREFIX + rb"NetBSD 11\.1 \(" + kernel.encode("ascii") + rb"\)"
        if re.search(kernel_pattern, trace, re.M) is None or _ROOT.search(trace) is None:
            raise RuntimeError("NetBSD serial login lacked the expected native kernel and disk root")
        base = None
        capacity = None
        rust = native = None
        if args.probe_native_base or data is not None:
            after = len(console.raw)
            console.serial.sendall(b"root\r")
            shell = _wait_for_guest_stage(console, _ROOT_LOGIN, deadline, "root-shell", after=after)
            if shell.rstrip().endswith(b"Password:"):
                raise RuntimeError("NetBSD stock image requested a password for root login")
            # The stock FFS image can use its reserved blocks. Build capacity is checked on the separate scratch disk.
            base = _probe_native_base(console, min(deadline, monotonic() + 90), machine, progress)
        if data is not None:
            capacity = _prepare_guest_scratch(console, _scratch_device(trace, scratch_bytes), deadline, scratch_bytes, progress)
            native_after = None
            if media_input is not None:
                media_deadline = min(deadline, monotonic() + 90)
                after = len(console.raw)
                console.serial.sendall(b"echo EMULEBB_NETBSD_SHELL_READY\r")
                _wait_for_guest_stage(console, _SHELL_READY, media_deadline, "scratch-ready", after=after)
                after = len(console.raw)
                console.serial.sendall(
                    b"mkdir /mnt/input && mount -rt cd9660 /dev/cd0a /mnt/input && "
                    b"echo EMULEBB_NETBSD_MEDIA_OK || echo EMULEBB_NETBSD_RUST_FAILED media\r"
                )
                media_status = _MEDIA_STATUS.search(
                    _wait_for_guest_stage(console, _MEDIA_STATUS, media_deadline, "media-mount", after=after))
                if media_status[1] is None:
                    raise RuntimeError("NetBSD did not mount the selected toolchain media")
                native_after = len(console.raw)
                return_arg = " " + _scratch_device(trace, _RETURN_BYTES) if return_disk is not None else ""
                command = f"/bin/sh /mnt/input/guest.sh {checksums} {rust_version}{return_arg}\r"
                console.serial.sendall(command.encode("ascii"))
                _wait_for_guest_stage(
                    console, _RUST_RESULT, None if args.source_inputs else deadline, "native-result", after=native_after,
                    observe=_native_stage_observer(
                        "NetBSD", console, netbsd_cargo=machine == "aarch64" and bool(args.source_inputs),
                    ),
                )
                trace = _clean_console(bytes(console.raw[native_after:]))
                result = _RUST_RESULT.search(trace)
                if result[1] != f"{machine}-unknown-netbsd".encode("ascii"):
                    raise RuntimeError(f"NetBSD Rust toolchain did not pass: {(result[2] or b'identity').decode('ascii')}")
                rust = {"version": rust_version, "host": result[1].decode("ascii"), "nativeLinkAndExecution": True,
                        "isoSha256": media_input.digest, "checksumsSha256": checksums}
                if args.pkgsrc is not None:
                    rust["pkgsrc"] = {"inputsSha256": args.pkgsrc.digest, "pythonVersion": "3.14.7",
                                      "dependencyImportsVerified": True}
                if args.source_inputs:
                    result = _BUILD_RESULT.search(trace)
                    if result is None:
                        raise RuntimeError("NetBSD native source build did not return package digests")
                    native = {**args.source_identity, "nativeBuildReceiptSha256": result[1].decode("ascii"),
                              "daemonSha256": result[2].decode("ascii")}
                    byte_count, return_digest = int(result[3]), result[4].decode("ascii")
                    # The scratch teardown starts after the native result, however long Cargo ran.
                    deadline = monotonic() + 90
            _unmount_guest_scratch(console, deadline, native_after, progress)
            capacity["unmounted"] = True
        console.qmp("quit")
        if console.process.wait(timeout=10) != 0:
            raise RuntimeError("NetBSD boot probe did not end cleanly")
    selected.verify()
    if media_input is not None:
        media_input.verify()
    if data is not None:
        subprocess.run([str(args.qemu_img.path), "check", "-f", "qcow2", str(data)],
                       check=True, capture_output=True, timeout=30)
    if native is not None:
        try:
            native.update(_read_native_return(return_disk, directory, {
                **args.source_identity, "sourceSha": args.source_identity["sourceRevision"],
                "platform": f"netbsd-{args.architecture}",
            }, native, byte_count, return_digest, family="netbsd"))
        except (tarfile.TarError, EOFError, KeyError, TypeError, AttributeError) as error:
            raise ValueError("NetBSD package return contains invalid archive or receipt data") from error
    return {
        "schema": "emulebb.netbsd.bootable-image/1", "status": "passed", "osVersion": "11.1",
        "architecture": args.architecture, "imageSha256": selected.digest, "imageSha512": sha512,
        "qemuSha256": args.qemu.digest, "qemuImgSha256": args.qemu_img.digest,
        "serialSha256": hashlib.sha256(console.raw).hexdigest(),
        "accelerator": args.accelerator, "nativeDiskRoot": True, "serialLogin": True, "publicationEligible": False,
        **({"nativeBase": base} if base is not None else {}),
        **({"scratch": capacity} if capacity is not None else {}),
        **({"nativeRust": rust} if rust is not None else {}),
        **({"nativePackage": native} if native is not None else {}),
        **({"firmwareCodeSha256": args.firmware_code.digest, "firmwareVarsSha256": args.firmware_vars.digest}
           if firmware is not None else {}),
    }


def _scratch_serial_evidence(trace: bytes, stage: str) -> dict:
    marker = f"NBSD_BEGIN {stage}".encode("ascii")
    echo = re.escape(fr"printf '\nNBSD_%s\n' 'BEGIN {stage}';".encode("ascii")) + rb"[^\r\n]*\r?\n"
    begin = rb"^\r?" + marker + rb"\r?\n"
    after_command = rb"(?:" + echo + rb"|" + begin + rb")" + _SCRATCH_PROMPT_AFTER_REPLY
    return {
        "stage": stage,
        "commandEchoSeen": re.search(echo, trace) is not None,
        "commandBeginSeen": re.search(begin, trace, re.M) is not None,
        "returnedPromptSeen": re.search(after_command, trace, re.M) is not None,
    }


def _record_failure(directory: Path, failure: Exception, progress: dict | None = None) -> None:
    progress = {} if progress is None else progress
    path = directory / "serial.log"
    if not path.is_file():
        return
    with path.open("rb") as stream:
        raw = stream.read(1024**2)
    trace = _clean_console(raw)
    stages = re.findall(rb"^\r?EMULEBB_NETBSD_RUST_STAGE (identity|install|tools|link|pkgsrc|source|compile|package)\r?\n", trace, re.M)
    packages = re.findall(rb"^\r?EMULEBB_NETBSD_PKG ([a-zA-Z0-9_.+-]{1,110}\.tgz)\r?\n", trace, re.M)
    result = _RUST_RESULT.search(trace)
    scratch = _SCRATCH_OK.search(trace)
    scratch_stages = re.findall(rb"^\r?NBSD_BEGIN (partition|wedge|format|mount|readback|capacity)\r?$", trace, re.M)
    build = _BUILD_DIAGNOSTIC.search(trace)
    build_stages = _BUILD_STAGE.findall(trace)
    failed_stage = re.fullmatch(r"NetBSD guest did not reach the ([a-z-]+) stage", str(failure))
    scratch_stage = scratch_stages[-1].decode("ascii") if scratch_stages else None
    failed_scratch_stage = failed_stage[1].removeprefix("scratch-") if failed_stage else None
    receipt = {
        "schema": "emulebb.netbsd.bootable-image-failure/1",
        "status": "failed",
        "errorType": type(failure).__name__,
        "serialSha256": hashlib.sha256(raw).hexdigest(),
        "nativeRoot": _ROOT.search(trace) is not None,
        "serialLogin": progress.get("serialLogin", _LOGIN.search(trace) is not None),
        "baseResultSeen": progress.get("baseResultSeen", _BASE_STATUS.search(trace) is not None),
        "basePromptSeen": progress.get("basePromptSeen", _BASE_RESPONSE.search(trace) is not None),
        "scratchReadySeen": progress.get("scratchReadySeen", re.search(_SCRATCH_READY_MARKER, trace, re.M) is not None),
        "scratchReadyPromptSeen": progress.get("scratchReadyPromptSeen", _SCRATCH_READY.search(trace) is not None),
        "scratchFormatted": (re.search(rb"^\r?NBSD_OK format\r?$", trace, re.M) is not None
                             or scratch is not None and scratch[1] is not None),
        "scratchStage": scratch_stage,
        "scratchUnmounted": progress.get("scratchTeardown", {}).get("unmount-scratch") == "passed",
        "rustStage": stages[-1].decode("ascii") if stages else None,
        "pkgsrcPackage": packages[-1].decode("ascii") if packages else None,
        "rustResult": (result[2] or b"passed").decode("ascii") if result is not None else None,
        "buildDiagnostic": build[1].decode("ascii") if build is not None else None,
        "cargoTimeoutProgress": _cargo_progress(trace),
        "nativeBuildStage": build_stages[-1].decode("ascii") if build_stages else None,
        "nativeUpgradeStage": _last_upgrade_stage(trace),
        "nativeUpgradeFailure": _last_upgrade_failure(trace),
        "failedGuestStage": failed_stage[1] if failed_stage is not None else None,
    }
    evidence_stage = failed_scratch_stage if failed_scratch_stage in _SCRATCH_STAGES else scratch_stage
    if evidence_stage is not None:
        receipt["scratchCommand"] = _scratch_serial_evidence(trace, evidence_stage)
    if "scratchTeardown" in progress:
        receipt["scratchTeardown"] = progress["scratchTeardown"]
    (directory / "failure.json").write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")


def _probe_deadline_limit(*, with_scratch: bool) -> int:
    """Allow time for the login and scratch handshake, independent of native compilation."""
    return 900 if with_scratch or os.environ.get("GITHUB_ACTIONS") == "true" else 240


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--architecture", choices=_IMAGES, default="arm64")
    for name in ("qemu", "qemu-img", "media"):
        parser.add_argument(f"--{name}", required=True, nargs=2, metavar=("PATH", "SHA256"))
    for name in ("firmware-code", "firmware-vars"):
        parser.add_argument(f"--{name}", nargs=2, metavar=("PATH", "SHA256"))
    parser.add_argument("--report-dir", required=True, type=Path)
    parser.add_argument("--deadline-seconds", type=int, default=140,
                        help="Bound the boot and media probes. Full source builds wait for a result.")
    parser.add_argument("--accelerator", choices=("tcg", "kvm"), default="tcg")
    parser.add_argument("--probe-native-base", action="store_true", help="Verify the stock compiler and package tools.")
    scratch = parser.add_mutually_exclusive_group()
    scratch.add_argument("--probe-scratch", action="store_true", help="Verify a fresh writable guest scratch disk.")
    scratch.add_argument("--probe-build-scratch-only", action="store_true",
                         help="Verify the 32 GiB ARM64 build scratch disk in TCG without compiler or source inputs.")
    scratch.add_argument("--probe-build-scratch-with-toolchain", action="store_true",
                         help="Verify the 32 GiB ARM64 build scratch disk and pinned toolchain media in TCG.")
    parser.add_argument("--rust-input-dir", type=lambda path: Path(path).resolve(strict=True),
                        help="Install and verify the pinned native Rust archives in this output directory.")
    parser.add_argument("--pkgsrc", nargs=2, metavar=("PATH", "SHA256"),
                        help="Install and verify the pinned native Python build prerequisites.")
    for option in ("builder", "source-bundle", "source-manifest"):
        parser.add_argument(f"--{option}", nargs=2, metavar=("PATH", "SHA256"))
    parser.add_argument("--upgrade-inputs", nargs=2, metavar=("PATH", "SHA256"))
    args = parser.parse_args()
    try:
        selected_source = (args.builder, args.source_bundle, args.source_manifest)
        if args.probe_build_scratch_only and (args.architecture != "arm64" or args.accelerator != "tcg"
                or any((*selected_source, args.pkgsrc, args.rust_input_dir, args.upgrade_inputs))):
            raise ValueError("The build scratch-only probe requires NetBSD ARM64 TCG without compiler or source inputs")
        if args.probe_build_scratch_with_toolchain and (args.architecture != "arm64" or args.accelerator != "tcg"
                or not (args.rust_input_dir and args.pkgsrc) or any((*selected_source, args.upgrade_inputs))):
            raise ValueError("The build scratch toolchain probe requires NetBSD ARM64 TCG and pinned Rust and pkgsrc "
                             "media without source or upgrade inputs")
        args.source_inputs = None
        if any(selected_source):
            if not all(selected_source) or args.pkgsrc is None:
                raise ValueError("Select all three exact NetBSD source inputs and the Python prerequisites")
            args.source_inputs = {name: Input.read(pin) for name, pin in zip(SOURCE_MEDIA_NAMES, selected_source, strict=True)}
            args.source_identity = admit_bsd_source(args.source_inputs)
        build_scratch = args.probe_build_scratch_only or args.probe_build_scratch_with_toolchain
        upper_deadline = _probe_deadline_limit(with_scratch=bool(build_scratch or args.source_inputs))
        if not 30 <= args.deadline_seconds <= upper_deadline:
            raise ValueError(f"Choose a serial probe deadline between 30 and {upper_deadline} seconds")
        if args.accelerator == "kvm" and (os.name != "posix" or not os.access("/dev/kvm", os.R_OK | os.W_OK)):
            raise ValueError("KVM requires an accessible Linux runner on the guest CPU")
        if (bool(args.firmware_code), bool(args.firmware_vars)) != (args.architecture == "arm64",) * 2:
            raise ValueError("ARM64 requires pinned UEFI code and variable templates. x64 uses BIOS.")
        for name in ("qemu", "qemu_img", *(("firmware_code", "firmware_vars") if args.firmware_code else ())):
            setattr(args, name, Input.read(getattr(args, name)))
        asset, _, machine, _, checksum = _IMAGES[args.architecture]
        if (args.qemu.path.stem, args.qemu_img.path.stem) != (f"qemu-system-{machine}", "qemu-img"):
            raise ValueError("Select the requested architecture QEMU executable and QEMU disk tool")
        media = _pinned_document(Input.read(args.media))
        if (media.get("status"), media.get("target"), media.get("asset"), media.get("checksum")) != (
            "verified", f"netbsd-{args.architecture}-boot", asset, checksum,
        ):
            raise ValueError("Select the verified official NetBSD boot image for the requested architecture")
        output = get_workspace_output_root().resolve(strict=True)
        if args.upgrade_inputs:
            if args.source_inputs is None:
                raise ValueError("Native BSD upgrade requires the selected candidate sources")
            files, baseline = admit_bsd_upgrade(Input.read(args.upgrade_inputs), f"netbsd-{args.architecture}", output)
            args.source_inputs.update(files)
            args.source_identity["upgradeBaseline"] = baseline
        workspace = get_required_emule_workspace_root().resolve(strict=True)
        if args.source_inputs is not None and any(not pin.path.is_relative_to(output) for pin in args.source_inputs.values()):
            raise ValueError("Select NetBSD source inputs below workspace output")
        if args.rust_input_dir is not None:
            if not args.rust_input_dir.is_relative_to(output):
                raise ValueError("Select retained Rust inputs below workspace output")
            if find_spec("pycdlib") is None:
                raise ValueError("NetBSD Rust media requires the pinned pycdlib dependency")
        if args.pkgsrc is not None:
            args.pkgsrc = Input.read(args.pkgsrc)
            if args.rust_input_dir is None or not args.pkgsrc.path.is_relative_to(output):
                raise ValueError("Select NetBSD Rust inputs and the pkgsrc manifest below workspace output")
        volume = configured_volume(required=True, workload="netbsd")
        directory = args.report_dir.resolve()
        if (directory == output or not directory.is_relative_to(output)
                or volume.is_relative_to(workspace) or workspace.is_relative_to(volume)):
            raise ValueError("Place the report below workspace output and the guest volume outside sources")
        directory.mkdir(parents=True, exist_ok=False)
        failure = None
        progress: dict = {}
        with mechanical_volume_lease(volume) as scratch:
            safe_to_cleanup = True
            try:
                result = _boot(args, volume, scratch, directory, media, progress)
            except InstallerCleanupError:
                safe_to_cleanup = False
                raise
            except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
                failure = error
            finally:
                if safe_to_cleanup:
                    for name in ("netbsd.qcow2", "netbsd.raw", "netbsd-vars.fd", "netbsd-data.qcow2", "netbsd-package-return.raw",
                                 "netbsd-rust.iso", "checksums.txt"):
                        (scratch / name).unlink(missing_ok=True)
        if failure is not None:
            _record_failure(directory, failure, progress)
            raise failure
        (directory / "validation.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        parser.error(str(error))


if __name__ == "__main__":
    main()
