"""Boot the signed Debian ARMv7 userspace and optionally prove writable storage."""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import hashlib
from io import BytesIO
import lzma
import os
from pathlib import Path, PurePosixPath
import posixpath
import re
import stat
import subprocess
import tarfile

from .mechanical_guest_volume import configured_volume, mechanical_volume_lease
from .paths import get_required_emule_workspace_root, get_workspace_output_root
from .portable_guest_receipt import MAX_CONSOLE_BYTES, _object, read_serial_evidence
from .portable_guest_replay import GUESTS, Input, _disk, _pinned_document, _qemu_command, _require_idle_windows_qemu, _write_json
from .portable_initramfs_media import MAX_ENTRIES, MAX_NAME_BYTES, TRAILER, _new_header, _pad
from .rust_local_ed2k import file_sha256


LOCK_SHA256 = "3a5a99c3c1accf44d851ae64359f0557ea27c58040047ae0d4fa44e9e7f5e132"
KERNEL_SHA256 = "1a5b58e752f586291644154ac97cfab4b9aa8236721b68c7fc675d15f746a66d"
_KERNEL_RELEASE = "6.12.117+deb13-armmp"
_STORAGE_PACKAGE_SHA256 = "5eaa6e3941a84c91e9327fa28c63ce39b18834481d1247295e2715ad60fe70ea"
_SMOKE_DEPENDENCY_LOCK_SHA256 = "3267df061d8460775971f1ec8405323e9709a3f97d98bb280e7666eb44c4f1c1"
_STORAGE_MODULES = (
    ("virtio_mmio", "drivers/virtio"),
    ("virtio_blk", "drivers/block"),
    ("dummy", "drivers/net"),
    ("crc32c_generic", "crypto"),
    ("crc16", "lib"),
    ("mbcache", "fs"),
    ("jbd2", "fs/jbd2"),
    ("ext4", "fs/ext4"),
)
_GUEST_INIT = Path(__file__).resolve().parents[1] / "scripts" / "armv7-userspace-boot-init.py"


def _package_pins(receipt: Input, lock: Input, signed_boot: Input, kernel: Input) -> list[tuple[Path, str, int]]:
    if lock.digest != LOCK_SHA256 or kernel.digest != KERNEL_SHA256:
        raise ValueError("Select the reviewed ARMv7 closure and signed boot kernel")
    staged, authority, boot = (_pinned_document(item) for item in (receipt, lock, signed_boot))
    if (staged.get("schema") != "emulebb.armv7.rootfs-packages/1" or staged.get("scope") != "signed-deb-inputs"
            or staged.get("status") != "passed" or staged.get("runtimeExecuted") is not False
            or staged.get("rootfsAssembled") is not False or staged.get("publicationEligible") is not False
            or staged.get("packageLockSha256") != lock.digest or staged.get("packageCount") != 74
            or staged.get("roleCounts") != {"base": 29, "native-tools": 49}):
        raise ValueError("Select the verified ARMv7 Debian package staging receipt")
    if (boot.get("schema") != "emulebb.armv7.media-preflight/1" or boot.get("origin") != "github-actions"
            or boot.get("guestArchitecture") != "armhf" or boot.get("status") != "passed"
            or boot.get("runtimeExecuted") is not False or boot.get("publicationEligible") is not False
            or boot.get("kernelSha256") != kernel.digest or boot.get("kernelBytes") != kernel.path.stat().st_size
            or any(staged.get(key) != authority[key] or boot.get(key) != authority[key]
                   for key in ("snapshot", "inReleaseSha256"))
            or staged.get("packageIndexSha256") != authority["indexSha256"]):
        raise ValueError("The package stage and kernel must share the signed Debian snapshot")
    return _staged_package_files(receipt, staged, authority)


def _staged_package_files(receipt: Input, staged: dict, authority: dict) -> list[tuple[Path, str, int]]:
    rows = staged.get("packages")
    if not isinstance(rows, list) or len(rows) != len(authority["packages"]):
        raise ValueError("The staged ARMv7 package inventory is incomplete")
    packages = []
    root = receipt.path.parent / "debs"
    if root.is_symlink() or root.resolve(strict=True) != root:
        raise ValueError("Keep the staged ARMv7 package directory local to its receipt")
    expected = set()
    for row, reviewed in zip(rows, authority["packages"], strict=True):
        name = PurePosixPath(reviewed["filename"]).name
        if row != {**reviewed, "localFile": f"debs/{name}"}:
            raise ValueError("A staged ARMv7 package differs from the reviewed lock")
        expected.add(name)
        packages.append((root / name, reviewed["sha256"], reviewed["bytes"]))
    if {path.name for path in root.iterdir()} != expected:
        raise ValueError("The ARMv7 package directory differs from its receipt inventory")
    return packages


def _smoke_dependency_pins(receipt: Input, lock: Input, base_lock: Input) -> list[tuple[Path, str, int]]:
    staged, authority, base = (_pinned_document(item) for item in (receipt, lock, base_lock))
    keys = {"snapshot": base["snapshot"], "inReleaseSha256": base["inReleaseSha256"]}
    if (lock.digest != _SMOKE_DEPENDENCY_LOCK_SHA256
            or staged.get("packageLockSha256") != lock.digest or staged.get("basePackageLockSha256") != base_lock.digest
            or any(authority.get(key) != value or staged.get(key) != value for key, value in keys.items())
            or authority.get("indexSha256") != base["indexSha256"]
            or staged.get("packageIndexSha256") != base["indexSha256"]
            or staged.get("schema") != "emulebb.armv7.smoke-dependencies/1"
            or staged.get("scope") != "signed-smoke-dependencies" or staged.get("status") != "passed"
            or staged.get("runtimeExecuted") is not False or staged.get("publicationEligible") is not False
            or staged.get("packageCount") != 9 or len(authority["packages"]) != 9):
        raise ValueError("Select the reviewed ARMv7 smoke dependencies from the same signed index")
    return _staged_package_files(receipt, staged, authority)


def _package_tar(path: Path) -> bytes:
    if os.name != "nt":
        return subprocess.check_output(["dpkg-deb", "--fsys-tarfile", str(path)], timeout=90)
    names = subprocess.check_output(["tar.exe", "-tf", str(path)], text=True, timeout=30).splitlines()
    member, = [name for name in names if re.fullmatch(r"data\.tar\.(?:xz|zst|gz)", name)]
    return subprocess.check_output(["tar.exe", "-xOf", str(path), member], timeout=90)


def _member_name(value: str) -> str:
    name = value.removeprefix("./").rstrip("/")
    if (not name or name == "." or len(name.encode()) >= MAX_NAME_BYTES or "\\" in name
            or any(ord(char) < 32 for char in name)
            or any(part in {"", ".", ".."} for part in name.split("/"))):
        raise ValueError(f"Unsafe Debian package member: {value!r}")
    return name


def _storage_modules(receipt: Input, lock: Input, kernel: Input) -> dict[str, bytes]:
    staged, authority = (_pinned_document(item) for item in (receipt, lock))
    package = staged.get("kernelPackage")
    expected = {
        "schema": "emulebb.armv7.storage-kernel/1", "scope": "signed-storage-kernel",
        "status": "passed", "runtimeExecuted": False, "publicationEligible": False,
        "kernelRelease": _KERNEL_RELEASE, "kernelSha256": kernel.digest,
        "kernelBytes": kernel.path.stat().st_size, "packageIndexSha256": authority["indexSha256"],
        "snapshot": authority["snapshot"], "inReleaseSha256": authority["inReleaseSha256"],
    }
    filename = f"debs/linux-image-{_KERNEL_RELEASE}_6.12.117-1_armhf.deb"
    if (any(staged.get(key) != value for key, value in expected.items()) or not isinstance(package, dict)
            or package.get("sha256") != _STORAGE_PACKAGE_SHA256
            or package.get("bytes") != 56_780_732 or package.get("localFile") != filename):
        raise ValueError("Select the matching signed ARMv7 storage kernel receipt")
    deb = receipt.path.parent / filename
    if deb.resolve(strict=True) != deb or deb.stat().st_size != package["bytes"] or file_sha256(deb) != package["sha256"]:
        raise ValueError("Storage kernel package differs from the signed ARMv7 pin")
    return _extract_storage_modules(deb, _KERNEL_RELEASE, _STORAGE_MODULES,
                                    elf_class=1, machine=40, max_bytes=4 * 1024 * 1024)


def _extract_storage_modules(deb: Path, release: str, wanted: tuple[tuple[str, str], ...],
                             *, elf_class: int, machine: int, max_bytes: int,
                             module_root: str = "usr/lib/modules", compressed: bool = True) -> dict[str, bytes]:
    modules = {}
    prefix = f"{module_root}/{release}/kernel"
    suffix = ".ko.xz" if compressed else ".ko"
    paths = {f"{prefix}/{directory}/{name}{suffix}": name for name, directory in wanted}
    with tarfile.open(fileobj=BytesIO(_package_tar(deb)), mode="r|*") as archive:
        for member in archive:
            name = paths.get(member.name.removeprefix("./"))
            if name is None:
                continue
            if name in modules or not member.isfile() or member.size > (1024 * 1024 if compressed else max_bytes):
                raise ValueError(f"Expected one regular signed module: {name}")
            with archive.extractfile(member) as stream:
                elf = stream.read()
            if compressed:
                # Spool the bounded member because LZMAFile may seek while decoding it.
                with lzma.LZMAFile(BytesIO(elf)) as decoded:
                    elf = decoded.read(max_bytes + 1)
            if (not (52 if elf_class == 1 else 64) <= len(elf) <= max_bytes
                    or elf[:7] != b"\x7fELF" + bytes((elf_class, 1, 1))
                    or elf[16:20] != b"\x01\x00" + machine.to_bytes(2, "little")):
                raise ValueError(f"Signed kernel module has the wrong ELF identity or size: {name}")
            modules[name] = elf
    if len(modules) != len(wanted):
        raise ValueError(f"Signed kernel package is missing modules: {sorted(set(paths.values()) - modules.keys())}")
    return {name: modules[name] for name, _ in wanted}


INITRAMFS_PAGE_BYTES = 4096


@dataclass(frozen=True, slots=True)
class InitramfsFootprint:
    """Archive length and conservative extraction cost for the signed 4 KiB-page kernel."""

    archive_bytes: int
    payload_pages: int
    members: int


def _assemble(output: Path, packages: list[tuple[Path, str, int]], init: bytes,
              storage_modules: dict[str, bytes] | None = None, *, smoke_dependencies: bool = False,
              qualification_files: dict[str, bytes] | None = None,
              omit_package_directory: tuple[str, str, int, int, int] | None = None) -> InitramfsFootprint:
    with output.open("xb") as archive:
        modes: dict[str, int] = {}
        payload_pages = 0
        omitted = False

        def write(name, mode, payload=b"", *, device=(0, 0)) -> None:
            nonlocal payload_pages
            for parent in reversed(PurePosixPath(name).parents):
                prefix = str(parent)
                if prefix == ".":
                    continue
                if prefix not in modes:
                    write(prefix, stat.S_IFDIR | 0o755)
                if not stat.S_ISDIR(modes[prefix]):
                    raise ValueError(f"Debian package entry has a non-directory parent: {name}")
            if name in modes:
                if stat.S_ISDIR(mode) and mode == modes[name]:
                    return
                raise ValueError(f"Conflicting Debian package entry: {name}")
            if len(modes) >= MAX_ENTRIES - 1:
                raise ValueError("ARMv7 initramfs exceeds the member limit")
            modes[name] = mode
            payload_pages += (len(payload) + INITRAMFS_PAGE_BYTES - 1) // INITRAMFS_PAGE_BYTES
            _new_header(archive, len(modes), name, len(payload), mode,
                        links=2 if stat.S_ISDIR(mode) else 1, device=device)
            archive.write(payload + b"\0" * _pad(len(payload)))

        for path, digest, size in packages:
            if path.is_symlink() or not path.is_file() or path.stat().st_size != size or file_sha256(path) != digest:
                raise ValueError(f"Staged Debian package differs from the signed pin: {path.name}")
            with tarfile.open(fileobj=BytesIO(_package_tar(path)), mode="r:*") as deb:
                for member in deb:
                    if member.name in {".", "./"} and member.isdir():
                        continue
                    name = _member_name(member.name)
                    if (digest, name, member.uid, member.gid, member.mode) == omit_package_directory:
                        if not member.isdir() or omitted:
                            raise ValueError("Expected exactly one reviewed unused Debian directory")
                        omitted = True
                        continue
                    if member.uid != 0 or member.gid != 0 or member.mode & 0o6000:
                        raise ValueError(f"Unexpected Debian package ownership or privilege: {name}")
                    if member.isdir():
                        write(name, stat.S_IFDIR | member.mode)
                    elif member.issym():
                        link = member.linkname
                        confined = posixpath.normpath(posixpath.join(posixpath.dirname(name), link))
                        if (not link or "\\" in link or link.startswith("//") or any(ord(char) < 32 for char in link)
                                or confined == ".." or confined.startswith("../")):
                            raise ValueError(f"Unsafe Debian package symlink: {name}")
                        write(name, stat.S_IFLNK | 0o777, link.encode())
                    elif member.isfile() or member.islnk():
                        source = member
                        if member.islnk():
                            _member_name(member.linkname)
                            source = deb.getmember(member.linkname)
                            if not source.isfile():
                                raise ValueError(f"Debian package hardlink does not refer to a regular file: {name}")
                        with deb.extractfile(source) as stream:
                            write(name, stat.S_IFREG | member.mode, stream.read())
                    else:
                        raise ValueError(f"Unsupported Debian package member type: {name}")
        if omit_package_directory is not None and not omitted:
            raise ValueError("The Debian package did not contain the reviewed unused directory")
        for directory in ("proc", "sys", "dev", "run"):
            if directory not in modes:
                write(directory, stat.S_IFDIR | 0o755)
        write("dev/console", stat.S_IFCHR | 0o600, device=(5, 1))
        write("dev/null", stat.S_IFCHR | 0o666, device=(1, 3))
        for order, (name, module) in enumerate((storage_modules or {}).items()):
            write(f"emulebb-storage/{order:02d}-{name}.ko", stat.S_IFREG | 0o400, module)
        if smoke_dependencies:
            write("emulebb-storage/smoke-dependencies", stat.S_IFREG | 0o400)
        for name, data in sorted((qualification_files or {}).items()):
            if name != _member_name(name):
                raise ValueError("Expected a canonical ARMv7 qualification member name")
            write(f"qualification-inputs/{name}", stat.S_IFREG | 0o444, data)
        write("guest-proof", stat.S_IFREG | 0o755, init)
        _new_header(archive, len(modes) + 1, TRAILER, 0, 0)
        return InitramfsFootprint(archive.tell(), payload_pages, len(modes))


def _boot_evidence(console: bytes, *, storage: bool = False, smoke_dependencies: bool = False) -> dict:
    lifecycle = read_serial_evidence("armv7", console)
    found = re.findall(rb"^EMULEBB_ARMV7_USERSPACE ([^\r\n]{1,2048})\r?$", console, re.M)
    if lifecycle["guestExit"] != 0 or not lifecycle["shutdownMarker"] or len(found) != 1:
        raise RuntimeError("ARMv7 boot did not produce one runtime record and clean shutdown")
    observation = _object(found[0])
    if (observation.get("machine") != "armv7l" or observation.get("pointerBits") != 32
            or observation.get("byteOrder") != "little" or observation.get("interfaces") != ["lo"]
            or observation.get("kernel") != _KERNEL_RELEASE
            or not re.fullmatch(r"glibc 2\.41", str(observation.get("libc")))
            or not re.fullmatch(r"3\.13\.\d+", str(observation.get("python")))
            or not str(observation.get("git", "")).startswith("git version ")
            or not str(observation.get("readelf", "")).startswith("GNU readelf ")
            or "Zstandard CLI (32-bit)" not in str(observation.get("zstd", ""))):
        raise RuntimeError("ARMv7 boot did not prove the expected native Debian userspace")
    expected_storage = {"modules": [name for name, _ in _STORAGE_MODULES], "filesystem": "ext4",
                        "persistedAcrossRemount": True}
    if (storage and observation.get("storage") != expected_storage) or (not storage and "storage" in observation):
        raise RuntimeError("ARMv7 boot did not prove its requested storage mode")
    expected_smoke = {"uid": 1234, "gid": 1235, "sourceIpv4": "192.0.2.2", "loopbackBinding": True,
                      "jsonSchema": True, "nativeProcessStats": True, "sqlite": True}
    if ((smoke_dependencies and observation.get("smokeDependencies") != expected_smoke)
            or (not smoke_dependencies and "smokeDependencies" in observation)):
        raise RuntimeError("ARMv7 boot did not prove its requested smoke prerequisites")
    return {"serialSha256": lifecycle["serialSha256"], "guestShutdown": True, "userspace": observation}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("staged-packages", "lock", "signed-boot", "kernel", "qemu"):
        parser.add_argument(f"--{key}", nargs=2, required=True, metavar=("PATH", "SHA256"))
    for key in ("storage-kernel", "mke2fs", "smoke-dependencies", "smoke-dependency-lock"):
        parser.add_argument(f"--{key}", nargs=2, metavar=("PATH", "SHA256"))
    parser.add_argument("--work-dir", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args()
    if (args.storage_kernel is None) != (args.mke2fs is None):
        parser.error("Supply both the signed storage-kernel receipt and the pinned mke2fs formatter")
    if ((args.smoke_dependencies is None) != (args.smoke_dependency_lock is None)
            or args.smoke_dependencies and not args.storage_kernel):
        parser.error("Smoke prerequisite proof requires its signed packages, lock, and writable storage mode")
    work, output = args.work_dir.resolve(), args.output_dir.resolve()
    workspace = get_required_emule_workspace_root().resolve(strict=True)
    managed = get_workspace_output_root().resolve(strict=True)
    volume = configured_volume(required=True)
    assert volume is not None
    if (os.environ.get("GITHUB_ACTIONS") == "true" or volume.is_relative_to(workspace)
            or workspace.is_relative_to(volume) or not work.is_relative_to(volume)
            or not output.is_relative_to(managed) or any(path.exists() or not path.parent.is_dir() for path in (work, output))
            or work.is_relative_to(output) or output.is_relative_to(work)):
        parser.error("Use a fresh local ARMv7 work directory on the leased disk and managed reports")

    receipt, lock, signed_boot = [Input.read(getattr(args, key)) for key in ("staged_packages", "lock", "signed_boot")]
    if not receipt.path.is_relative_to(managed) or not signed_boot.path.is_relative_to(managed):
        parser.error("Staged package and signed boot receipts must be in managed output")
    qemu = Input.read(args.qemu)
    if qemu.path.stem != "qemu-system-arm":
        parser.error("Select the pinned ARM QEMU executable")
    storage = Input.read(args.storage_kernel) if args.storage_kernel else None
    formatter = Input.read(args.mke2fs) if args.mke2fs else None
    if storage and (not storage.path.is_relative_to(managed) or formatter.path.stem != "mke2fs"):
        parser.error("Select a managed storage receipt and the pinned mke2fs executable")
    smoke = Input.read(args.smoke_dependencies) if args.smoke_dependencies else None
    smoke_lock = Input.read(args.smoke_dependency_lock) if args.smoke_dependency_lock else None
    if smoke and not smoke.path.is_relative_to(managed):
        parser.error("Select a staged smoke dependency receipt in managed output")
    admission_error = None
    with mechanical_volume_lease(volume):
        try:
            if not Path(args.kernel[0]).resolve(strict=True).is_relative_to(volume):
                raise ValueError("Place the ARMv7 kernel on the selected guest disk")
            kernel = Input.read(args.kernel)
            packages = _package_pins(receipt, lock, signed_boot, kernel)
            modules = _storage_modules(storage, lock, kernel) if storage else None
            if smoke:
                packages.extend(_smoke_dependency_pins(smoke, smoke_lock, lock))
            _require_idle_windows_qemu()
        except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as error:
            admission_error = error
        else:
            work.mkdir()
            output.mkdir()
            initrd_path = work / "userspace.cpio"
            init = _GUEST_INIT.read_bytes()
            _assemble(initrd_path, packages, init, modules, smoke_dependencies=smoke is not None)
            initrd = Input(initrd_path, file_sha256(initrd_path))
            console = output / "guest-console.log"
            pins = {"qemu": qemu, "kernel": kernel, "initrd": initrd}
            command = _qemu_command("armv7", pins, None, console)
            if formatter:
                profile = work / "profile.raw"
                with profile.open("xb") as disk:
                    disk.truncate(64 * 1024 * 1024)
                with (output / "mke2fs.log").open("xb") as log:
                    subprocess.run([str(formatter.path), "-q", "-t", "ext4", "-F", "-L", "emulebb-armv7", str(profile)],
                                   check=True, stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT)
                command.extend(_disk(profile, "profile", GUESTS["armv7"].bus, boot=False, format_name="raw"))
            with (output / "qemu.log").open("xb") as log:
                subprocess.run(command, check=True, stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT)
            with console.open("rb") as stream:
                proof = _boot_evidence(stream.read(MAX_CONSOLE_BYTES + 1), storage=storage is not None,
                                       smoke_dependencies=smoke is not None)
            kernel.verify()
            initrd.verify()
            _write_json(output / "armv7-userspace-boot.json", {
                "schema": "emulebb.armv7-userspace-boot/1", "status": "passed", "scope": "userspace-boot",
                "publicationEligible": False, "runtimeExecuted": True, "packageSmokeExecuted": False,
                "guestDiskAttached": storage is not None, "kernelModulesLoaded": storage is not None,
                **({"storageKernelReceiptSha256": storage.digest, "storageFormatterSha256": formatter.digest}
                   if storage else {}),
                **({"smokeDependenciesReceiptSha256": smoke.digest, "smokeDependencyLockSha256": smoke_lock.digest}
                   if smoke else {}),
                "qemuSha256": qemu.digest,
                "kernelSha256": kernel.digest, "initramfsSha256": initrd.digest,
                "guestInitSha256": hashlib.sha256(init).hexdigest(),
                "packageLockSha256": lock.digest, "stagedPackagesReceiptSha256": receipt.digest,
                "signedBootReceiptSha256": signed_boot.digest, "packageCount": len(packages), **proof,
            })
    if admission_error is not None:
        raise admission_error


if __name__ == "__main__":
    main()
