"""Stage the signed Debian LoongArch installer for an offline preseeded boot."""

from __future__ import annotations

import argparse
import gzip
import hashlib
from io import BytesIO
import json
from pathlib import Path
import re
import shutil
import stat
import subprocess
from tempfile import TemporaryDirectory

from .paths import get_required_emule_workspace_root, get_workspace_output_root
from .portable_guest_replay import Input
from .portable_initramfs_media import MAX_ARCHIVE_BYTES, MAX_ENTRIES, TRAILER, _entry, _new_header, _pad
from .rust_local_ed2k import file_sha256


SOURCE = Path(__file__).resolve().parents[1] / "manifests/loongarch-install"
INSTALLER = "debian-testing-loong64-netinst.iso"
SIGNER = "F41D30342F3546695F65C66942468F4009EA8AC3"
KERNEL = "vmlinuz"
INITRD = "installer-initrd.gz"
KERNEL_APPEND = "console=ttyS0,115200n8 auto=true priority=critical preseed/file=/preseed.cfg"
INPUTS = {
    "preseed.cfg": (0o644, "8429838799f41b824974771fc7a987722c18c840a2aeed94fdd221d2706b8fad"),
    "fixture/loong64-proof": (0o755, "b460a5795ee3fda65e1d7c303da15700f19b9ddcaaba9159b9c69588a4dc7a3d"),
    "fixture/loong64-proof.service": (0o644, "6a270666963ebe596571d96284641d814ac3de709c82aa134b975cd7bdb315cd"),
}


def _signed_installer(iso: Input, checksums: Input, signature: Input, keyring: Input, home: Path, gpgv: str) -> None:
    home.mkdir()
    files = {"SHA256SUMS": checksums, "SHA256SUMS.sign": signature, "debian-installer.gpg": keyring}
    for name, pin in files.items():
        if not 0 < pin.path.stat().st_size <= 1024**2:
            raise ValueError(f"Unexpected Debian signature input size: {pin.path.name}")
        copied = home / name
        shutil.copyfile(pin.path, copied)
        Input(copied, pin.digest).verify()
    status = subprocess.check_output([
        gpgv, "--homedir", ".", "--keyring", "debian-installer.gpg", "--status-fd", "1",
        "SHA256SUMS.sign", "SHA256SUMS",
    ], cwd=home, text=True, timeout=30)
    signers = re.findall(r"^\[GNUPG:\] VALIDSIG ([0-9A-F]+) ", status, re.M)
    if signers != [SIGNER]:
        raise ValueError("The detached signature does not identify the pinned Debian installer signer")
    signed = re.findall(rb"^([a-f0-9]{64}) [ *]" + re.escape(INSTALLER.encode("ascii")) + rb"\r?$",
                        (home / "SHA256SUMS").read_bytes(), re.M)
    if signed != [iso.digest.encode("ascii")]:
        raise ValueError("The selected LoongArch ISO digest differs from the signed Debian checksum list")
    if not 0 < iso.path.stat().st_size <= 2 * 1024**3:
        raise ValueError("The selected Debian LoongArch installer has an unexpected size")
    iso.verify()


def _configuration() -> bytes:
    names = {Path(name).name for name in INPUTS}
    if {path.name for path in SOURCE.iterdir()} != names:
        raise ValueError("Unexpected files in the tracked LoongArch preseed closure")
    output = BytesIO()
    _new_header(output, 1, "fixture", 0, stat.S_IFDIR | 0o755, links=2)
    for inode, (name, (mode, digest)) in enumerate(INPUTS.items(), start=2):
        path = SOURCE / Path(name).name
        if path.is_symlink() or not 0 < path.stat().st_size <= 16 * 1024:
            raise ValueError(f"Unexpected LoongArch preseed input: {name}")
        pin = Input.read([str(path), digest])
        content = pin.path.read_bytes()
        _new_header(output, inode, name, len(content), stat.S_IFREG | mode)
        output.write(content + b"\0" * _pad(len(content)))
    _new_header(output, len(INPUTS) + 2, TRAILER, 0, 0)
    return output.getvalue()


def _read_stock_media(iso: Path, kernel: Path, initrd: Path) -> set[str]:
    from pycdlib import PyCdlib
    from pycdlib.pycdlibexception import PyCdlibException

    disc = PyCdlib()
    try:
        disc.open(str(iso))
        for name, destination in (("/install/vmlinuz", kernel), ("/install/initrd.gz", initrd)):
            record = disc.get_record(rr_path=name)
            if record.is_dir() or not 0 < record.data_length <= 128 * 1024**2:
                raise ValueError(f"Unexpected size or type in the signed installer: {name}")
            with destination.open("xb") as output:
                disc.get_file_from_iso_fp(output, rr_path=name)
        indexes = [
            directory + "/Packages.gz"
            for directory, _, files in disc.walk(rr_path="/dists")
            if re.fullmatch(r"/dists/[^/]+/main/debian-installer/binary-loong64", directory) and "Packages.gz" in files
        ]
        if len(indexes) != 1 or not 0 < disc.get_record(rr_path=indexes[0]).data_length <= 2 * 1024**2:
            raise ValueError("Signed installer requires one bounded native Debian installer package index")
        compressed = BytesIO()
        disc.get_file_from_iso_fp(compressed, rr_path=indexes[0])
        compressed.seek(0)
        with gzip.GzipFile(fileobj=compressed) as index:
            index_bytes = index.read(16 * 1024**2 + 1)
        if len(index_bytes) > 16 * 1024**2:
            raise ValueError("Signed installer package index exceeds its decoded size limit")
    except PyCdlibException as error:
        raise ValueError("Signed installer does not expose the stock LoongArch kernel and initrd") from error
    finally:
        disc.close()
    with kernel.open("rb") as stream:
        header = stream.read(64)
        offset = int.from_bytes(header[60:64], "little")
        if not header.startswith(b"MZ") or not 64 <= offset <= kernel.stat().st_size - 6:
            raise ValueError("Stock Debian installer kernel lacks an EFI image header")
        stream.seek(offset)
        if stream.read(6) != b"PE\0\0\x64\x62":
            raise ValueError("Stock Debian installer kernel is not a LoongArch64 EFI image")
    return {
        release.decode("ascii")
        for release in re.findall(rb"^Package: [a-z0-9+.-]+-modules-([a-z0-9+.-]+)-di\r?$", index_bytes, re.M)
    }


def _require_clean_stock_initrd(path: Path) -> str:
    module_releases = set()
    with gzip.open(path, "rb") as stream:
        for _ in range(MAX_ENTRIES):
            name, fields, _header = _entry(stream)
            size = fields[6]
            end = stream.tell() + size + _pad(size)
            if end > MAX_ARCHIVE_BYTES:
                raise ValueError("Stock Debian installer initrd exceeds the supported size")
            if name == TRAILER:
                tail = stream.read(4097)
                if size or len(tail) > 4096 or any(tail):
                    raise ValueError("Stock Debian installer initrd has an unexpected trailer")
                if len(module_releases) != 1:
                    raise ValueError("Stock Debian installer initrd requires one native kernel module release")
                return module_releases.pop()
            if name in {"preseed.cfg", "fixture"} or name.startswith("fixture/"):
                raise ValueError(f"Stock Debian installer initrd already contains fixture member {name}")
            module = re.fullmatch(r"(?:usr/)?lib/modules/([a-z0-9+.-]+-loong64)/.+\.ko(?:\.[a-z0-9]+)?", name)
            if module:
                module_releases.add(module[1])
            stream.seek(end)
    raise ValueError("Stock Debian installer initrd lacks a newc trailer")


def stage_installer_media(
    iso: Input, checksums: Input, signature: Input, keyring: Input, output: Path, *, gpgv: str = "gpgv",
) -> dict:
    """Produce exact kernel and preseeded initrd files without starting QEMU."""
    if output.exists():
        raise FileExistsError(output)
    with TemporaryDirectory(prefix="loongarch-installer-", dir=output.parent) as directory:
        stage = Path(directory)
        _signed_installer(iso, checksums, signature, keyring, stage / "keys", gpgv)
        configuration = _configuration()
        media = stage / "media"
        media.mkdir()
        kernel, original, initrd = media / KERNEL, stage / "stock-initrd.gz", media / INITRD
        available_releases = _read_stock_media(iso.path, kernel, original)
        initrd_release = _require_clean_stock_initrd(original)
        # Debian weekly images can combine an older installer with newer udebs.
        # The offline installer waits for input indefinitely when the ABI differs.
        if initrd_release not in available_releases:
            available = ", ".join(sorted(available_releases)) or "none"
            raise ValueError(f"Signed LoongArch installer initrd uses {initrd_release}; media module releases: {available}")
        compressed = gzip.compress(configuration, compresslevel=9, mtime=0)
        with original.open("rb") as prior, initrd.open("xb") as combined:
            shutil.copyfileobj(prior, combined)
            combined.write(compressed)
        with initrd.open("rb") as combined:
            combined.seek(original.stat().st_size)
            if gzip.decompress(combined.read()) != configuration:
                raise ValueError("Preseed initrd member did not survive readback")
        result = {
            "schema": "emulebb.rust.loongarch-installer-media/1",
            "status": "verified-offline-installer-media", "installerFilename": INSTALLER, "installerSha256": iso.digest,
            "signedManifestSha256": checksums.digest, "signatureSha256": signature.digest, "keyringSha256": keyring.digest,
            "signer": SIGNER, "kernel": {"file": KERNEL, "sha256": file_sha256(kernel)},
            "initrd": {"file": INITRD, "sha256": file_sha256(initrd)}, "originalInitrdSha256": file_sha256(original),
            "configurationSha256": hashlib.sha256(configuration).hexdigest(),
            "configurationFiles": {name: digest for name, (_mode, digest) in INPUTS.items()},
            "installerKernelRelease": initrd_release,
            "targetDisk": "/dev/vda", "mediaNetwork": "none", "kernelAppend": KERNEL_APPEND,
            "runtimeExecuted": False, "publicationEligible": False,
        }
        media.rename(output)
    return result


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    for flag in ("iso", "checksums", "signature", "keyring"):
        parser.add_argument(f"--{flag}", nargs=2, metavar=("PATH", "SHA256"), required=True)
    parser.add_argument("--gpgv", default="gpgv")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--receipt", type=Path, required=True)
    args = parser.parse_args()
    workspace = get_required_emule_workspace_root().resolve(strict=True)
    reports = get_workspace_output_root().resolve(strict=True)
    output, receipt = args.output.resolve(), args.receipt.resolve()
    if (output.is_relative_to(workspace) or not receipt.is_relative_to(reports) or receipt.is_relative_to(output)
            or any(path.exists() or not path.parent.is_dir() for path in (output, receipt))):
        parser.error("Select a fresh installer directory outside sources and a fresh workspace receipt")
    try:
        pins = [Input(Path(path).resolve(strict=True), digest) for path, digest in (
            args.iso, args.checksums, args.signature, args.keyring,
        )]
        result = stage_installer_media(*pins, output, gpgv=args.gpgv)
    except (OSError, EOFError, ValueError, subprocess.SubprocessError) as error:
        parser.error(str(error))
    with receipt.open("x", encoding="utf-8", newline="\n") as stream:
        json.dump(result, stream, indent=2, sort_keys=True)
        stream.write("\n")
    print(receipt)
