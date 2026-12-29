"""Admit the selected official BSD boot media under the shared host disk lease."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
from tempfile import TemporaryDirectory
from urllib.request import urlopen

from .mechanical_guest_volume import configured_volume, mechanical_volume_lease
from .vm_lab_inventory import BSD_MEDIA
from .paths import get_required_emule_workspace_root, get_workspace_output_root


_FREEBSD = "https://download.freebsd.org/releases/VM-IMAGES/15.1-RELEASE"
_OPENBSD = "https://cdn.openbsd.org/pub/OpenBSD/8.0"
_NETBSD = "https://cdn.netbsd.org/pub/NetBSD/NetBSD-11.1"
_DRAGONFLY = "https://mirror-master.dragonflybsd.org/iso-images"
_MEDIA = {
    "freebsd-x64": (_FREEBSD + "/amd64/Latest", "FreeBSD-15.1-RELEASE-amd64-BASIC-CLOUDINIT-ufs.qcow2.xz",
                    "CHECKSUM.SHA256", "sha256"),
    "freebsd-arm64": (_FREEBSD + "/aarch64/Latest", "FreeBSD-15.1-RELEASE-arm64-aarch64-BASIC-CLOUDINIT-ufs.qcow2.xz",
                      "CHECKSUM.SHA256", "sha256"),
    "openbsd-x64": (_OPENBSD + "/amd64", "install80.iso", "SHA256", "sha256"),
    "openbsd-arm64": (_OPENBSD + "/arm64", "install80.iso", "SHA256", "sha256"),
    "netbsd-x64": (_NETBSD + "/images", "NetBSD-11.1-amd64.iso", "SHA512", "sha512"),
    "netbsd-arm64": (_NETBSD + "/images", "NetBSD-11.1-evbarm-aarch64.iso", "SHA512", "sha512"),
    "netbsd-x64-boot": (_NETBSD + "/images", "NetBSD-11.1-amd64-live.img.gz", "SHA512", "sha512"),
    "netbsd-arm64-boot": (_NETBSD + "/evbarm-aarch64/binary/gzimg", "arm64.img.gz", "SHA512", "sha512"),
    "dragonfly-x64": (_DRAGONFLY, "dfly-x86_64-6.4.2_REL.iso", "md5.txt", "md5"),
}
_DIGEST_LENGTH = {"md5": 32, "sha256": 64, "sha512": 128}


def _open_https(url: str):
    response = urlopen(url, timeout=90)
    if not response.geturl().startswith("https://"):
        response.close()
        raise RuntimeError("BSD media acquisition requires HTTPS through any redirect")
    return response


def _expected_digest(document: bytes, asset: str, algorithm: str) -> str:
    """Accept the exact basename in the official BSD or GNU digest format."""
    digest = rf"([0-9a-fA-F]{{{_DIGEST_LENGTH[algorithm]}}})"
    name = re.escape(asset)
    patterns = (re.compile(rf"{algorithm.upper()}\s+\({name}\)\s*=\s*{digest}"),
                re.compile(rf"{digest}\s+\*?{name}"))
    matches = [match[1].lower() for line in document.decode("ascii").splitlines()
               for pattern in patterns if (match := pattern.fullmatch(line.strip()))]
    if len(matches) != 1:
        raise RuntimeError(f"The official checksum list must contain one exact record for {asset}")
    return matches[0]


def _file_digest(path: Path, algorithm: str) -> str:
    with path.open("rb") as stream:
        digest = (lambda: hashlib.md5(usedforsecurity=False)) if algorithm == "md5" else algorithm
        return hashlib.file_digest(stream, digest).hexdigest()


def admit_media(target: str, volume: Path, *, retained: Path | None = None) -> dict:
    """Verify and place one immutable input on the selected volume."""
    base, name, index, algorithm = _MEDIA[target]
    media_url, checksum_url = f"{base}/{name}", f"{base}/{index}"
    with _open_https(checksum_url) as response:
        checksums = response.read(2 * 1024**2 + 1)
    if len(checksums) > 2 * 1024**2:
        raise RuntimeError("The official checksum list exceeded its size bound")
    expected = _expected_digest(checksums, name, algorithm)
    dest = volume / BSD_MEDIA / target / name
    error = None
    with mechanical_volume_lease(volume) as lease:
        if dest.resolve() != dest:
            raise RuntimeError("The BSD media destination escapes the leased volume")
        dest.parent.mkdir(parents=True, exist_ok=True)
        if dest.exists():
            if not dest.is_file() or _file_digest(dest, algorithm) != expected:
                error = RuntimeError("Existing BSD media differs from the official checksum")
        else:
            with TemporaryDirectory(prefix="intake-", dir=lease) as temporary:
                scratch = Path(temporary) / "media.partial"
                try:
                    with scratch.open("xb") as output:
                        if retained is not None:
                            with retained.open("rb") as source:
                                shutil.copyfileobj(source, output, 1024**2)
                        else:
                            with _open_https(media_url) as source:
                                shutil.copyfileobj(source, output, 1024**2)
                    if _file_digest(scratch, algorithm) != expected:
                        raise RuntimeError("BSD media download or retained copy failed the official checksum")
                    scratch.rename(dest)
                except (OSError, RuntimeError, ValueError) as failure:
                    error = failure
        if error is None:
            dest.chmod(stat.S_IREAD if os.name == "nt" else 0o444)
            result = {
                "target": target, "status": "verified", "asset": name, "bytes": dest.stat().st_size,
                "source": media_url, "checksumSource": checksum_url, "checksumAlgorithm": algorithm,
                "checksum": expected, "sha256": _file_digest(dest, "sha256"),
            }
    if error is not None:
        raise error
    return result


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("target", choices=_MEDIA)
    parser.add_argument("--retained", type=Path, help="Reuse bytes from a retained media file after checking its digest.")
    parser.add_argument("--report", type=Path, required=True, help="Fresh report under the normal workspace output root.")
    args = parser.parse_args()
    try:
        volume = configured_volume(required=True, workload="dragonfly-bsd" if args.target.startswith("dragonfly-") else args.target.split("-")[0])
        sources = get_required_emule_workspace_root().resolve(strict=True)
        output = get_workspace_output_root().resolve(strict=True)
        report = args.report.resolve()
        if volume.is_relative_to(sources) or sources.is_relative_to(volume):
            raise RuntimeError("Select the mechanical guest volume outside the source workspace")
        if report == output or not report.is_relative_to(output) or report.exists():
            raise RuntimeError("Select a fresh BSD media receipt below the workspace output root")
        result = admit_media(args.target, volume, retained=args.retained)
        report.parent.mkdir(parents=True, exist_ok=True)
        with report.open("x", encoding="utf-8", newline="\n") as receipt:
            json.dump(result, receipt, indent=2)
            receipt.write("\n")
    except (OSError, RuntimeError, ValueError) as error:
        parser.error(str(error))


if __name__ == "__main__":
    main()
