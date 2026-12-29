"""Inspect packaged daemon dependencies before the native startup smoke."""

from __future__ import annotations

import mmap
import re
import struct
import subprocess
import xml.etree.ElementTree as ET
from pathlib import Path, PurePosixPath


def _check_long_paths(image: mmap.mmap | bytes, start: int, rva: int, size: int) -> None:
    """Resolve RT_MANIFEST / CREATEPROCESS_MANIFEST_RESOURCE_ID in the PE resource tree."""
    def read(offset: int, fmt: str) -> tuple[int, ...]:
        if not 0 <= offset <= size - struct.calcsize(fmt):
            raise RuntimeError("Truncated Windows PE resource table")
        return struct.unpack_from(fmt, image, start + offset)

    # WHY: a text match can see an unused manifest. Follow type 24 and ID 1
    # to the single language emitted by both LINK and embed-manifest.
    directory = 0
    for wanted in (24, 1, None):
        named, ids = read(directory + 12, "<HH")
        table = directory + 16 + named * 8
        if table + ids * 8 > size or (wanted is None and (named or ids != 1)):
            raise RuntimeError("Invalid Windows PE manifest resource table")
        target = None
        for index in range(ids):
            key, value = read(table + index * 8, "<II")
            if wanted is not None and key != wanted:
                continue
            if target is not None or key > 0xFFFF or bool(value & 0x80000000) != (wanted is not None):
                raise RuntimeError("Invalid Windows PE manifest resource entry")
            target = value & 0x7FFFFFFF
        if target is None:
            raise RuntimeError("Missing Windows PE application manifest")
        directory = target

    # Only the data entry uses an RVA. Table offsets above are relative to the resource root.
    address, length, _, _ = read(directory, "<IIII")
    offset = address - rva
    if not 0 < length <= 65536 or not 0 <= offset <= size - length:
        raise RuntimeError("Invalid Windows PE manifest length or address")
    try:
        xml = image[start + offset:start + offset + length].decode("utf-8-sig")
        if "<!DOCTYPE" in xml:
            raise RuntimeError("Unexpected Windows PE manifest document type")
        root = ET.fromstring(xml)
    except (UnicodeDecodeError, ET.ParseError) as exc:
        raise RuntimeError("Malformed Windows PE application manifest") from exc
    apps = "{urn:schemas-microsoft-com:asm.v3}"
    setting = "{http://schemas.microsoft.com/SMI/2016/WindowsSettings}longPathAware"
    flags = root.findall(f"{apps}application/{apps}windowsSettings/{setting}")
    if (root.tag != "{urn:schemas-microsoft-com:asm.v1}assembly" or root.get("manifestVersion") != "1.0"
            or len(flags) != 1 or len(flags[0]) or (flags[0].text or "").strip() != "true"):
        raise RuntimeError("Windows PE application manifest must declare longPathAware=true")


def _pe_imports(image: mmap.mmap | bytes, *, require_long_paths: bool = False) -> set[str]:
    """Inspect regular and delay-load DLLs and the daemon manifest without loading the image."""
    pe = struct.unpack_from("<I", image, 0x3C)[0]
    signature, _, count, optional_size = struct.unpack_from("<4sHH12xH", image, pe)
    optional = pe + 24
    magic = struct.unpack_from("<H", image, optional)[0]
    directory_offset = {0x10B: 96, 0x20B: 112}.get(magic)
    if (image[:2] != b"MZ" or signature != b"PE\0\0" or not directory_offset
            or not 1 <= count <= 96 or optional_size < directory_offset):
        raise RuntimeError("Invalid Windows PE headers for runtime import inspection")
    directories = optional + directory_offset
    entries = struct.unpack_from("<I", image, directories - 4)[0]
    if entries < 2 or directory_offset + entries * 8 > optional_size:
        raise RuntimeError("Invalid Windows PE data directory count")
    sections = [struct.unpack_from("<III", image, optional + optional_size + i * 40 + 12)
                for i in range(count)]

    def locate(rva: int, size: int) -> tuple[int, int]:
        # An RVA references a mapped section. Never read its zero-filled tail as file data.
        for address, length, raw in sections:
            if 0 <= rva - address <= length - size and raw + length <= len(image):
                return raw + rva - address, raw + length
        raise RuntimeError("Windows PE directory points outside the packaged sections")

    names = set()
    for index, stride, name_offset in ((1, 20, 12), (13, 32, 4)):
        if index >= entries:
            continue
        rva, size = struct.unpack_from("<II", image, directories + index * 8)
        if index == 13 and not rva and not size:
            continue
        if not rva or size < stride:
            raise RuntimeError("Missing or truncated Windows PE import directory")
        start, _ = locate(rva, size)
        for pos in range(start, start + size - stride + 1, stride):
            if not any(image[pos:pos + stride]):
                break
            if index == 13 and struct.unpack_from("<I", image, pos)[0] != 1:
                raise RuntimeError("Windows PE delay imports must use relative addresses")
            name_rva = struct.unpack_from("<I", image, pos + name_offset)[0]
            offset, end = locate(name_rva, 1)
            raw, nul, _ = image[offset:min(end, offset + 261)].partition(b"\0")
            if not nul or not re.fullmatch(rb"[\w.-]+\.dll", raw, re.IGNORECASE):
                raise RuntimeError("Invalid DLL name in Windows PE import directory")
            names.add(raw.decode("ascii").lower())
        else:
            raise RuntimeError("Unterminated Windows PE import directory")
    if not names:
        raise RuntimeError("Windows daemon has no runtime imports")
    if require_long_paths:
        if entries < 3:
            raise RuntimeError("Missing Windows PE resource directory")
        rva, size = struct.unpack_from("<II", image, directories + 2 * 8)
        start, _ = locate(rva, size)
        _check_long_paths(image, start, rva, size)
    return names


# Windows 10 ships msvcrt.dll, msvcp_win.dll and ucrtbase.dll. A developer host
# can also have the separate Visual C++ redistributable installed system-wide.
_VC_RUNTIME = re.compile(
    r"(?:(?:vcruntime|msvcp|msvcr|concrt|vccorlib|vcomp|vcamp|mfcm?|atl)\d[\w-]*|ucrtbased)\.dll"
)


def windows_runtime_imports(binary: Path) -> list[str]:
    """Require a long-path manifest and a self-contained Windows runtime before launch."""
    try:
        with binary.open("rb") as stream, mmap.mmap(stream.fileno(), 0, access=mmap.ACCESS_READ) as image:
            names = sorted(_pe_imports(image, require_long_paths=True))
    except (struct.error, ValueError) as exc:
        raise RuntimeError("Truncated Windows daemon PE headers") from exc
    missing = [name for name in names if _VC_RUNTIME.fullmatch(name) and not (binary.parent / name).is_file()]
    if missing:
        raise RuntimeError(f"Windows ZIP requires unshipped Visual C++ runtime {', '.join(missing)}. Check crt-static.")
    return names


def macos_runtime_imports(binary: Path, slices: list[str]) -> dict[str, list[str]]:
    """Each current DMG ships a standalone daemon and no private frameworks or dylibs."""
    imports = {}
    for cpu in slices:
        listing = subprocess.check_output(["otool", "-arch", cpu, "-L", str(binary)], text=True, timeout=30)
        lines = listing.splitlines()
        if len(lines) < 2 or not lines[0].endswith(":"):
            raise RuntimeError(f"Missing Mach-O dependency list for {cpu}")
        names = set()
        for line in lines[1:]:
            name, marker, _ = line.strip().partition(" (compatibility version ")
            path = PurePosixPath(name)
            if not marker or not name:
                raise RuntimeError(f"Invalid Mach-O dependency list for {cpu}")
            if ".." in path.parts or not (path.is_relative_to("/usr/lib") or path.is_relative_to("/System/Library")):
                raise RuntimeError(f"Unshipped non-system Mach-O dependency for {cpu} {path.name}")
            names.add(name)
        imports[cpu] = sorted(names)
    return imports
