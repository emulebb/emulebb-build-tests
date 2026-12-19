"""Verify the retained Bookworm i386 tools and provision only the disposable guest."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import platform
import re
import struct
import subprocess
import sys


def verified_debs(pins: dict, archives: Path, supplement: Path | None = None) -> dict[str, Path]:
    """Resolve every regular, exact package listed in the retained signed closure."""
    rows = pins.get("nativeTools")
    if not isinstance(rows, list) or len(rows) != 33:
        raise ValueError("The retained i686 tool closure requires its exact 33-package inventory")
    roots = (archives,) if supplement is None else (archives, supplement)
    if any(root.is_symlink() or not root.is_dir() for root in roots):
        raise ValueError("Use real directories for the retained i686 tool archives")
    packages = {}
    names = set()
    for row in rows:
        if not isinstance(row, dict) or set(row) != {"package", "version", "architecture", "file", "sha256"}:
            raise ValueError("Invalid retained i686 tool package identity")
        package, version, arch, name, digest = (row[key] for key in
                                               ("package", "version", "architecture", "file", "sha256"))
        if (not all(isinstance(value, str) for value in row.values()) or arch not in {"i386", "all"}
                or re.fullmatch(r"[a-z0-9][a-z0-9+.-]{0,79}", package) is None or package in packages
                or re.fullmatch(r"[0-9][a-zA-Z0-9.+:~%-]{0,79}", version) is None
                or re.fullmatch(r"[a-z0-9][a-zA-Z0-9_.+~%-]{0,127}\.deb", name) is None or name in names
                or re.fullmatch(r"[a-f0-9]{64}", digest) is None):
            raise ValueError("Invalid or duplicate retained i686 tool package identity")
        root = supplement if package == "perl-base" and supplement is not None else archives
        path = root / name
        if path.is_symlink() or not path.is_file() or path.resolve().parent != root.resolve():
            raise ValueError(f"Missing or redirected retained i686 tool package: {name}")
        if not 0 < path.stat().st_size <= 32 * 1024**2:
            raise ValueError(f"Retained i686 tool package is outside its size limit: {name}")
        with path.open("rb") as stream:
            if hashlib.file_digest(stream, "sha256").hexdigest() != digest:
                raise ValueError(f"Retained i686 tool package differs from its pin: {name}")
        packages[package] = path
        names.add(name)
    if not {"git", "binutils", "perl-base"} <= packages.keys():
        raise ValueError("Incomplete retained Git, binutils or Perl dependency closure")
    for root in roots:
        if {path for path in root.iterdir() if path.suffix.lower() == ".deb"} != {
            path for path in packages.values() if path.parent == root
        }:
            raise ValueError("Unexpected retained i686 tool package")
    return packages


def prepare_offline_tools(media: Path, pins: dict) -> None:
    """Install pinned local DEBs and check the native launcher prerequisites."""
    if (platform.machine() != "i686" or struct.calcsize("P") != 4
            or platform.freedesktop_os_release().get("VERSION_CODENAME") != "bookworm"
            or subprocess.check_output(["dpkg", "--print-architecture"], text=True, timeout=20).strip() != "i386"):
        raise RuntimeError("Offline i686 tools require the native Debian Bookworm i386 guest")
    packages = verified_debs(pins, media / "debs")
    pending = []
    for row in pins["nativeTools"]:
        package, required = row["package"], row["version"]
        current = subprocess.run(["dpkg-query", "--show", "--showformat=${db:Status-Abbrev} ${Version}", package],
                                 capture_output=True, text=True, timeout=20, check=False)
        if current.returncode == 0 and current.stdout.startswith("ii "):
            version = current.stdout.split()[-1]
            comparison = subprocess.run(["dpkg", "--compare-versions", version, "ge", required], check=False)
            if comparison.returncode == 0:
                continue
        pending.append(str(packages[package]))
    if pending:
        subprocess.run(["dpkg", "-i", *pending], env={**os.environ, "DEBIAN_FRONTEND": "noninteractive"}, check=True)
    if subprocess.check_output(["dpkg", "--audit"], text=True, timeout=20).strip():
        raise RuntimeError("Offline i686 tool setup left unconfigured packages")
    versions = {name: subprocess.check_output([name, "--version"], text=True, timeout=20).splitlines()[0]
                for name in ("git", "readelf", "zstd")}
    subprocess.run([sys.executable, "-B", "-c",
                    "import jsonschema, psutil, sqlite3, yaml; assert psutil.Process().memory_info().rss > 0"],
                   check=True, timeout=20)
    print("EMULEBB_I686_OFFLINE_TOOLS_READY=" + json.dumps({**versions, "installed": len(pending)}), flush=True)
