"""Assemble and boot the signed Debian ARMv7 userspace without a disk or app."""

from __future__ import annotations

import argparse
import hashlib
from io import BytesIO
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
from .portable_guest_replay import GUESTS, Input, _pinned_document, _qemu_command, _require_idle_windows_qemu, _write_json
from .portable_initramfs_media import MAX_ENTRIES, MAX_NAME_BYTES, TRAILER, _new_header, _pad
from .rust_local_ed2k import file_sha256


LOCK_SHA256 = "3a5a99c3c1accf44d851ae64359f0557ea27c58040047ae0d4fa44e9e7f5e132"
KERNEL_SHA256 = "1a5b58e752f586291644154ac97cfab4b9aa8236721b68c7fc675d15f746a66d"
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


def _assemble(output: Path, packages: list[tuple[Path, str, int]], init: bytes) -> None:
    with output.open("xb") as archive:
        modes: dict[str, int] = {}

        def write(name, mode, payload=b"", *, device=(0, 0)) -> None:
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
        for directory in ("proc", "sys", "dev", "run"):
            if directory not in modes:
                write(directory, stat.S_IFDIR | 0o755)
        write("dev/console", stat.S_IFCHR | 0o600, device=(5, 1))
        write("dev/null", stat.S_IFCHR | 0o666, device=(1, 3))
        write("guest-proof", stat.S_IFREG | 0o755, init)
        _new_header(archive, len(modes) + 1, TRAILER, 0, 0)


def _boot_evidence(console: bytes) -> dict:
    lifecycle = read_serial_evidence("armv7", console)
    found = re.findall(rb"^EMULEBB_ARMV7_USERSPACE ([^\r\n]{1,2048})\r?$", console, re.M)
    if lifecycle["guestExit"] != 0 or not lifecycle["shutdownMarker"] or len(found) != 1:
        raise RuntimeError("ARMv7 boot did not produce one runtime record and clean shutdown")
    observation = _object(found[0])
    if (observation.get("machine") != "armv7l" or observation.get("pointerBits") != 32
            or observation.get("byteOrder") != "little" or observation.get("interfaces") != ["lo"]
            or not re.fullmatch(r"6\.12\.117\+deb13-armmp", str(observation.get("kernel")))
            or not re.fullmatch(r"glibc 2\.41", str(observation.get("libc")))
            or not re.fullmatch(r"3\.13\.\d+", str(observation.get("python")))
            or not str(observation.get("git", "")).startswith("git version ")
            or not str(observation.get("readelf", "")).startswith("GNU readelf ")
            or "Zstandard CLI (32-bit)" not in str(observation.get("zstd", ""))):
        raise RuntimeError("ARMv7 boot did not prove the expected native Debian userspace")
    return {"serialSha256": lifecycle["serialSha256"], "guestShutdown": True, "userspace": observation}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("staged-packages", "lock", "signed-boot", "kernel", "qemu"):
        parser.add_argument(f"--{key}", nargs=2, required=True, metavar=("PATH", "SHA256"))
    parser.add_argument("--work-dir", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args()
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
    admission_error = None
    with mechanical_volume_lease(volume):
        try:
            if not Path(args.kernel[0]).resolve(strict=True).is_relative_to(volume):
                raise ValueError("Place the ARMv7 kernel on the selected guest disk")
            kernel = Input.read(args.kernel)
            packages = _package_pins(receipt, lock, signed_boot, kernel)
            _require_idle_windows_qemu()
        except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as error:
            admission_error = error
        else:
            work.mkdir()
            output.mkdir()
            initrd_path = work / "userspace.cpio"
            init = _GUEST_INIT.read_bytes()
            _assemble(initrd_path, packages, init)
            initrd = Input(initrd_path, file_sha256(initrd_path))
            console = output / "guest-console.log"
            pins = {"qemu": qemu, "kernel": kernel, "initrd": initrd}
            with (output / "qemu.log").open("xb") as log:
                subprocess.run(_qemu_command("armv7", pins, None, console), check=True, stdin=subprocess.DEVNULL,
                               stdout=log, stderr=subprocess.STDOUT, timeout=GUESTS["armv7"].deadline)
            with console.open("rb") as stream:
                proof = _boot_evidence(stream.read(MAX_CONSOLE_BYTES + 1))
            kernel.verify()
            initrd.verify()
            _write_json(output / "armv7-userspace-boot.json", {
                "schema": "emulebb.armv7-userspace-boot/1", "status": "passed", "scope": "userspace-boot",
                "publicationEligible": False, "runtimeExecuted": True, "packageSmokeExecuted": False,
                "guestDiskAttached": False, "kernelModulesLoaded": False, "qemuSha256": qemu.digest,
                "kernelSha256": kernel.digest, "initramfsSha256": initrd.digest,
                "guestInitSha256": hashlib.sha256(init).hexdigest(),
                "packageLockSha256": lock.digest, "stagedPackagesReceiptSha256": receipt.digest,
                "signedBootReceiptSha256": signed_boot.digest, "packageCount": len(packages), **proof,
            })
    if admission_error is not None:
        raise admission_error


if __name__ == "__main__":
    main()
