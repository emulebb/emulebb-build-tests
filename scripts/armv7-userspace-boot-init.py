#!/usr/bin/python3.13
"""Minimal PID 1 witness for ARMv7 signed Debian userspace media."""

import ctypes
import json
import os
import platform
import socket
import struct
import subprocess
import sys


def checked(operation, *arguments):
    if operation(*arguments) != 0:
        code = ctypes.get_errno()
        raise OSError(code, os.strerror(code), operation.__name__)


def main():
    if os.getpid() != 1 or os.getuid() != 0 or platform.machine() != "armv7l":
        raise RuntimeError("ARMv7 witness must boot as Linux ARMv7 init")
    libc = ctypes.CDLL(None, use_errno=True)
    result = 1
    try:
        for filesystem, target in ((b"proc", b"/proc"), (b"sysfs", b"/sys"), (b"devtmpfs", b"/dev")):
            checked(libc.mount, filesystem, target, filesystem, ctypes.c_ulong(0), None)
        observations = {
            "machine": platform.machine(), "kernel": platform.release(), "pointerBits": struct.calcsize("P") * 8,
            "byteOrder": sys.byteorder, "libc": os.confstr("CS_GNU_LIBC_VERSION"), "python": platform.python_version(),
            "interfaces": sorted(name for _, name in socket.if_nameindex()),
            "git": subprocess.check_output(["/usr/bin/git", "--version"], text=True).splitlines()[0],
            "readelf": subprocess.check_output(["/usr/bin/readelf", "--version"], text=True).splitlines()[0],
            "zstd": subprocess.check_output(["/usr/bin/zstd", "--version"], text=True).splitlines()[0],
        }
        print("EMULEBB_ARMV7_USERSPACE " + json.dumps(observations, sort_keys=True), flush=True)
        result = 0
    except (OSError, RuntimeError, subprocess.SubprocessError, ValueError, IndexError) as error:
        print(f"ARMv7 userspace witness: {error}", file=sys.stderr, flush=True)
    finally:
        print(f"EMULEBB_GUEST_TEST_EXIT={result}", flush=True)
        os.sync()
        checked(libc.reboot, 0x4321FEDC)


if __name__ == "__main__":
    main()
