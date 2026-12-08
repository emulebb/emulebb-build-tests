"""Seal the signed Debian Forky LoongArch tool closure into an offline APT disc."""

from __future__ import annotations

import argparse
from itertools import chain
import json
import lzma
from pathlib import Path, PurePosixPath
import re
import shlex
import shutil
import subprocess
from tempfile import TemporaryDirectory

from .paths import get_required_emule_workspace_root, get_workspace_output_root
from .portable_cidata_media import _assemble
from .portable_guest_replay import Input
from .rust_local_ed2k import file_sha256


MANIFEST = Path(__file__).resolve().parents[1] / "manifests/loongarch-offline-tools.json"
INDEX = "main/binary-loong64/Packages.xz"
MEDIA_INDEX = f"dists/forky/{INDEX}"
VOLUME = "EMULELOONGTOOLS"
INDEX_FIELDS = {"Package", "Version", "Architecture", "Filename", "Size", "SHA256"}


def _verified_release(release: Input, index: Input, keyring: Input, manifest: dict, home: Path, gpgv: str) -> dict[str, Path]:
    if ((release.digest, index.digest, keyring.digest, index.path.stat().st_size)
            != (manifest["inReleaseSha256"], manifest["indexSha256"], manifest["keyringSha256"], manifest["indexBytes"])):
        raise ValueError("Select the pinned Debian Forky release, LoongArch index and archive keyring")
    home.mkdir()
    for name, pin in {"InRelease": release, "debian-archive-keyring.pgp": keyring}.items():
        if not 0 < pin.path.stat().st_size <= 1024**2:
            raise ValueError(f"Unexpected Debian signature input size: {name}")
        local = home / name
        shutil.copyfile(pin.path, local)
        Input(local, pin.digest).verify()
    selected_index = home / "Packages.xz"
    shutil.copyfile(index.path, selected_index)
    Input(selected_index, index.digest).verify()
    status = subprocess.check_output([
        gpgv, "--homedir", ".", "--keyring", "debian-archive-keyring.pgp", "--status-fd", "1", "InRelease",
    ], cwd=home, text=True, timeout=30)
    signers = sorted(re.findall(r"^\[GNUPG:\] VALIDSIG ([0-9A-F]+) ", status, re.M))
    if signers != sorted(manifest["signers"]):
        raise ValueError("Signed Debian Forky release lacks the pinned archive signers")
    raw = (home / "InRelease").read_bytes()
    section = re.search(rb"^SHA256:\r?\n((?: [^\r\n]+\r?\n)+)", raw, re.M)
    records = re.findall(rb"^ ([a-f0-9]{64})[ \t]+([0-9]+)[ \t]+" + re.escape(INDEX.encode()) + rb"\r?$",
                         section[1] if section else b"", re.M)
    if (re.search(rb"^Codename: forky\r?$", raw, re.M) is None
            or records != [(index.digest.encode(), str(manifest["indexBytes"]).encode())]):
        raise ValueError("Signed Debian SHA256 section does not bind the exact LoongArch package index")
    return {
        "dists/forky/InRelease": home / "InRelease",
        MEDIA_INDEX: selected_index,
        "debian-archive-keyring.pgp": home / "debian-archive-keyring.pgp",
    }


def _selected_index_entries(index: Path, selection: dict) -> dict:
    found = {}
    fields = {}
    with lzma.open(index, "rt", encoding="utf-8") as stream:
        for line in chain(stream, ("\n",)):
            if line == "\n":
                name = fields.get("Package")
                if name in selection and [fields.get("Version"), fields.get("Architecture")] == selection[name]:
                    if name in found or fields.keys() != INDEX_FIELDS:
                        raise ValueError(f"Incomplete or duplicate signed package record: {name}")
                    found[name] = fields
                fields = {}
            else:
                key, separator, value = line.rstrip("\n").partition(": ")
                if separator and key in INDEX_FIELDS:
                    fields[key] = value
    if found.keys() != selection.keys():
        raise ValueError("Signed LoongArch index lacks the exact selected package inventory")
    return found


def _selected_packages(index: Path, manifest: dict) -> list[dict]:
    packages, seen = [], set()
    for name, record in sorted(_selected_index_entries(index, manifest["debs"]).items()):
        archive = record["Filename"]
        relative = PurePosixPath(archive)
        size, digest = record["Size"], record["SHA256"]
        if (re.fullmatch(r"pool/main/(?:[a-zA-Z0-9_.+-]+/)+[a-zA-Z0-9_.+~%-]+\.deb", archive) is None
                or ".." in relative.parts or "." in archive.split("/") or relative.name in seen
                or not relative.name.endswith(f"_{record['Architecture']}.deb")
                or re.fullmatch(r"[1-9][0-9]*", size) is None or re.fullmatch(r"[a-f0-9]{64}", digest) is None):
            raise ValueError(f"Unexpected archive path, size or digest in the signed package record: {name}")
        seen.add(relative.name)
        packages.append({"name": name, "version": record["Version"], "architecture": record["Architecture"],
                         "filename": relative.name, "archivePath": archive, "url": manifest["snapshot"] + archive,
                         "sha256": digest, "bytes": int(size)})
    return packages


def _verified_debs(debs: Path, packages: list[dict]) -> tuple[dict[str, Path], dict[str, str]]:
    files, hashes = {}, {}
    actual = {path.name for path in debs.glob("*.deb")}
    if actual != {record["filename"] for record in packages}:
        raise ValueError("The local Debian package directory differs from the selected closure")
    for record in packages:
        package = debs / record["filename"]
        if package.is_symlink() or package.stat().st_size != record["bytes"]:
            raise ValueError(f"Unexpected package size or file type: {record['name']}")
        files[record["archivePath"]] = Input.read([str(package), record["sha256"]]).path
        hashes[record["archivePath"]] = record["sha256"]
    return files, hashes


def _install_script(selection: dict, install: list[str]) -> str:
    tools = " ".join(shlex.quote(f"{name}={selection[name][0]}") for name in sorted(install))
    return f"""\
#!/bin/sh
set -eu
test "$(dpkg --print-architecture)" = loong64
. /etc/os-release
test "$ID" = debian
test "$VERSION_CODENAME" = forky
cd -- "$(dirname -- "$0")"
/usr/bin/sha256sum -c SHA256SUMS
media=$(pwd -P)
work=$(mktemp -d /tmp/emulebb-loong-apt.XXXXXX)
trap 'rm -f "$work/sources.list"' EXIT
mkdir -p -m 0700 "$work/parts" "$work/lists/partial" "$work/cache/archives/partial"
printf 'deb [arch=loong64 signed-by=%s/debian-archive-keyring.pgp check-valid-until=no] file:%s forky main\\n' "$media" "$media" > "$work/sources.list"
apt_offline() {{
    apt-get -o "Dir::Etc::sourcelist=$work/sources.list" -o "Dir::Etc::sourceparts=$work/parts" \\
        -o "Dir::State::lists=$work/lists" -o "Dir::Cache=$work/cache" \\
        -o 'Acquire::By-Hash=false' -o 'Acquire::Languages=none' "$@"
}}
apt_offline update
DEBIAN_FRONTEND=noninteractive apt_offline --assume-yes --no-remove --no-install-recommends install {tools}
python3 -c 'import psutil, jsonschema, yaml; print(psutil.__version__)'
git --version
readelf --version | sed -n '1p'
"""


def seal_tools_media(
    release: Input, index: Input, keyring: Input, debs: Path, output: Path, *, gpgv: str = "gpgv",
) -> dict:
    """Verify the selected Debian snapshot and every ISO member before sealing."""
    if output.exists():
        raise FileExistsError(output)
    manifest = json.loads(MANIFEST.read_bytes())
    with TemporaryDirectory(prefix="loongarch-tools-", dir=output.parent) as scratch:
        directory = Path(scratch)
        files = _verified_release(release, index, keyring, manifest, directory / "keys", gpgv)
        hashes = {"dists/forky/InRelease": release.digest, MEDIA_INDEX: index.digest,
                  "debian-archive-keyring.pgp": keyring.digest}
        packages, package_hashes = _verified_debs(debs, _selected_packages(files[MEDIA_INDEX], manifest))
        files.update(packages)
        hashes.update(package_hashes)
        generated = {
            "install-tools.sh": _install_script(manifest["debs"], manifest["install"]),
            "SHA256SUMS": "".join(f"{digest}  {name}\n" for name, digest in sorted(hashes.items())),
        }
        for name, content in generated.items():
            path = directory / name
            path.write_text(content, encoding="utf-8", newline="\n")
            files[name], hashes[name] = path, file_sha256(path)
        staging = directory / "tools.iso"
        _assemble(staging, "loong64-tools", files, hashes, volume=VOLUME)
        result = {
            "schema": "emulebb.rust.loongarch-tools-media/1",
            "status": "verified-offline-media", "snapshot": manifest["snapshot"],
            "isoSha256": file_sha256(staging), "bytes": staging.stat().st_size,
            "packageCount": len(packages), "verifiedMembers": len(files),
            "signedIndex": index.digest, "signedReleaseSha256": release.digest,
            "keyringSha256": keyring.digest, "signers": manifest["signers"],
            "guestExecution": False, "publicationEligible": False,
        }
        staging.rename(output)
    return result


def plan_tools_media(release: Input, index: Input, keyring: Input, directory: Path, *, gpgv: str = "gpgv") -> dict:
    """List exact package URLs from the verified index without downloading any."""
    manifest = json.loads(MANIFEST.read_bytes())
    with TemporaryDirectory(prefix="loongarch-tools-plan-", dir=directory) as scratch:
        files = _verified_release(release, index, keyring, manifest, Path(scratch) / "keys", gpgv)
        packages = _selected_packages(files[MEDIA_INDEX], manifest)
    return {
        "schema": "emulebb.rust.loongarch-tools-plan/1", "status": "verified",
        "snapshot": manifest["snapshot"], "packageCount": len(packages), "packages": packages,
        "signedIndex": index.digest, "signedReleaseSha256": release.digest,
        "keyringSha256": keyring.digest, "signers": manifest["signers"],
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    for flag in ("inrelease", "index", "keyring"):
        parser.add_argument(f"--{flag}", nargs=2, metavar=("PATH", "SHA256"), required=True)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--output", type=Path)
    mode.add_argument("--plan", type=Path, help="Write the exact package URL and checksum plan without downloading")
    parser.add_argument("--debs", type=Path)
    parser.add_argument("--receipt", type=Path)
    parser.add_argument("--gpgv", default="gpgv")
    args = parser.parse_args()
    workspace = get_required_emule_workspace_root().resolve(strict=True)
    reports = get_workspace_output_root().resolve(strict=True)
    if args.plan:
        if args.debs or args.receipt:
            parser.error("The package plan does not take a DEB directory or a seal receipt")
        receipt = args.plan.resolve()
    else:
        if not args.debs or not args.receipt:
            parser.error("Sealing the tools ISO requires a DEB directory and a seal receipt")
        output, receipt = args.output.resolve(), args.receipt.resolve()
        if (output.is_relative_to(workspace) or output.suffix != ".iso" or output == receipt
                or output.exists() or not output.parent.is_dir()):
            parser.error("Select a fresh tools ISO outside sources")
    if not receipt.is_relative_to(reports) or receipt.exists() or not receipt.parent.is_dir():
        parser.error("Select a fresh workspace receipt")
    try:
        pins = [Input(Path(path).resolve(strict=True), digest) for path, digest in (args.inrelease, args.index, args.keyring)]
        if args.plan:
            result = plan_tools_media(*pins, receipt.parent, gpgv=args.gpgv)
        else:
            result = seal_tools_media(*pins, args.debs.resolve(strict=True), output, gpgv=args.gpgv)
    except (OSError, EOFError, ValueError, lzma.LZMAError, subprocess.SubprocessError) as error:
        parser.error(str(error))
    with receipt.open("x", encoding="utf-8", newline="\n") as stream:
        json.dump(result, stream, indent=2, sort_keys=True)
        stream.write("\n")
    print(receipt)
