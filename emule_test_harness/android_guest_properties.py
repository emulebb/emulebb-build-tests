"""Kernel facts read from the owned Android emulator."""
from __future__ import annotations

import struct


def page_size_from_auxv(data: bytes) -> int:
    """Read AT_PAGESZ from the selected guest's little-endian ELF64 auxiliary vector."""
    if not isinstance(data, bytes) or not 16 <= len(data) <= 65536 or len(data) % 16:
        raise RuntimeError("Android guest auxiliary vector must be bounded ELF64 data")
    entries = list(struct.iter_unpack("<QQ", data))
    pages = [value for kind, value in entries if kind == 6]  # ELF AT_PAGESZ
    if (entries[-1] != (0, 0) or any(kind == 0 for kind, _ in entries[:-1])
            or len(pages) != 1 or pages[0] not in {4096, 16384}):
        raise RuntimeError("Android guest auxiliary vector has no unambiguous supported page size")
    return pages[0]
