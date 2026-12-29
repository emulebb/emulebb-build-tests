"""Runtime dependency gates for the packaged daemon. No package is executed."""

from __future__ import annotations

import struct
import sys
from pathlib import Path

import pytest

from emule_test_harness import release_imports


_MANIFEST = (
    b'<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">'
    b'<application xmlns="urn:schemas-microsoft-com:asm.v3"><windowsSettings>'
    b'<longPathAware xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">true</longPathAware>'
    b'</windowsSettings></application></assembly>'
)


def _pe(magic=0x20B, dll=b"KERNEL32.DLL", delayed=None, manifest=_MANIFEST):
    """One file-backed section with separate import descriptors, DLL names and a resource tree."""
    image = bytearray(0x600)
    image[:2] = b"MZ"
    struct.pack_into("<I", image, 0x3C, 0x40)
    offset = 96 if magic == 0x10B else 112
    struct.pack_into("<4sHH12xH", image, 0x40, b"PE\0\0", 0x14C if magic == 0x10B else 0x8664, 1, offset + 128)
    struct.pack_into("<H", image, 0x58, magic)
    directories = 0x58 + offset
    struct.pack_into("<I", image, directories - 4, 16)
    struct.pack_into("<III", image, directories + 128 + 12, 0x1000, 0x400, 0x200)
    struct.pack_into("<II", image, directories + 8, 0x1000, 40)
    struct.pack_into("<I", image, 0x20C, 0x1100)
    image[0x300:0x300 + len(dll)] = dll
    if delayed:
        struct.pack_into("<II", image, directories + 13 * 8, 0x1040, 64)
        struct.pack_into("<II", image, 0x240, 1, 0x1140)
        image[0x340:0x340 + len(delayed)] = delayed
    struct.pack_into("<II", image, directories + 2 * 8, 0x1200, 88 + len(manifest))
    for offset, key, target in [(0, 24, 0x80000018), (24, 1, 0x80000030), (48, 1033, 72)]:
        struct.pack_into("<HHII", image, 0x400 + offset + 12, 0, 1, key, target)
    struct.pack_into("<II", image, 0x448, 0x1258, len(manifest))
    image[0x458:0x458 + len(manifest)] = manifest
    return image


@pytest.mark.parametrize(("offset", "value"), [
    (0x58 + 112 + 16, 0), (0x410, 16), (0x414, 24), (0x428, 2),
    (0x42C, 0x80001000), (0x444, 0x80000048), (0x448, 0x1000), (0x44C, 0x10001),
])
def test_windows_requires_application_manifest_at_the_correct_resource(tmp_path, offset, value):
    binary = tmp_path / "daemon.exe"
    image = _pe()
    struct.pack_into("<I", image, offset, value)
    binary.write_bytes(image)
    with pytest.raises(RuntimeError, match="Windows PE"):
        release_imports.windows_runtime_imports(binary)


@pytest.mark.parametrize("manifest", [
    _MANIFEST.replace(b"true", b"false"), _MANIFEST.replace(b"2016", b"2019"),
    _MANIFEST.replace(b"windowsSettings", b"other"), _MANIFEST[:-1], b"<!DOCTYPE assembly>" + _MANIFEST,
])
def test_windows_requires_enabled_long_paths_in_the_manifest(tmp_path, manifest):
    binary = tmp_path / "daemon.exe"
    binary.write_bytes(_pe(manifest=manifest))
    with pytest.raises(RuntimeError, match="Windows PE"):
        release_imports.windows_runtime_imports(binary)


@pytest.mark.parametrize("magic", [0x10B, 0x20B])
def test_windows_imports_include_delay_loads_and_allow_os_crt(tmp_path, magic):
    binary = tmp_path / "daemon.exe"
    binary.write_bytes(_pe(magic, b"msvcrt.dll", b"UCRTBASE.dll"))
    assert release_imports.windows_runtime_imports(binary) == ["msvcrt.dll", "ucrtbase.dll"]


@pytest.mark.parametrize(("dll", "delayed"), [(b"VCRUNTIME140_1.DLL", None), (b"KERNEL32.dll", b"MSVCP140.dll"),
                                              (b"concrt140.dll", None), (b"ucrtbased.dll", None)])
def test_windows_rejects_unshipped_runtime_even_if_host_can_start(tmp_path, dll, delayed):
    binary = tmp_path / "daemon.exe"
    binary.write_bytes(_pe(dll=dll, delayed=delayed))
    dependency = (delayed or dll).decode().lower()
    with pytest.raises(RuntimeError, match="unshipped Visual C") as failure:
        release_imports.windows_runtime_imports(binary)
    assert dependency in str(failure.value)
    (tmp_path / dependency).touch()
    assert dependency in release_imports.windows_runtime_imports(binary)


@pytest.mark.parametrize(("offset", "value"), [(0x20C, 0x5000), (0x220, 0x1100), (0x240, 0), (0x244, 0x1500)])
def test_windows_malformed_imports_fail_closed(tmp_path, offset, value):
    binary = tmp_path / "daemon.exe"
    image = _pe(delayed=b"OTHER.DLL")
    struct.pack_into("<I", image, offset, value)
    binary.write_bytes(image)
    with pytest.raises(RuntimeError, match="Windows PE"):
        release_imports.windows_runtime_imports(binary)


@pytest.mark.skipif(sys.platform != "win32", reason="A real PE executable is needed")
def test_windows_read_real_imports_without_loading_daemon():
    with Path(sys.executable).open("rb") as stream:
        assert "kernel32.dll" in release_imports._pe_imports(stream.read())


@pytest.mark.parametrize("dependency", [
    "@rpath/libMissing.dylib", "@executable_path/../libFoo.dylib", "/usr/local/lib/libFoo.dylib",
    "/opt/homebrew/lib/libFoo.dylib", "/usr/lib/../local/lib/libFoo.dylib", "/usr/library/libFoo.dylib", "",
])
def test_macos_checks_non_native_slice_and_rejects_unshipped_or_missing_imports(monkeypatch, dependency):
    def inspect(command, **kwargs):
        assert command[:2] == ["otool", "-arch"] and command[3:] == ["-L", "daemon"]
        name = "/System/Library/Frameworks/Security.framework/Versions/A/Security" if command[2] == "arm64" else dependency
        return f"daemon:\n\t{name} (compatibility version 1.0.0, current version 1.0.0)\n" if name else "daemon:\n"

    monkeypatch.setattr(release_imports.subprocess, "check_output", inspect)
    with pytest.raises(RuntimeError, match="x86_64"):
        release_imports.macos_runtime_imports(Path("daemon"), ["arm64", "x86_64"])
