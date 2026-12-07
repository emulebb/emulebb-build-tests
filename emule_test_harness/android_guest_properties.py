"""Kernel facts read from the owned Android emulator."""
from __future__ import annotations

import struct


def page_size_from_auxv(data: bytes, *, word_bytes: int = 8) -> int:
    """Read AT_PAGESZ from a guest's little-endian ELF auxiliary vector."""
    layout = {4: "<II", 8: "<QQ"}.get(word_bytes)
    if layout is None:
        raise ValueError("Android guest auxiliary vector word size must be 4 or 8 bytes")
    entry_size = struct.calcsize(layout)
    if not isinstance(data, bytes) or not entry_size <= len(data) <= 65536 or len(data) % entry_size:
        raise RuntimeError(f"Android guest auxiliary vector must be bounded ELF{word_bytes * 8} data")
    entries = list(struct.iter_unpack(layout, data))
    # Older kernels can export the zero-filled remainder of their saved vector.
    end = next((index for index, (kind, _) in enumerate(entries) if kind == 0), len(entries))
    pages = [value for kind, value in entries[:end] if kind == 6]  # ELF AT_PAGESZ
    if (end == len(entries) or any(entry != (0, 0) for entry in entries[end:])
            or len(pages) != 1 or pages[0] not in {4096, 16384}):
        raise RuntimeError("Android guest auxiliary vector has no unambiguous supported page size")
    return pages[0]
