#!/usr/bin/python3.13
"""Minimal PID 1 witness for ARMv7 signed Debian userspace media."""

import ctypes
import json
import os
from pathlib import Path
import platform
import socket
import sqlite3
import struct
import subprocess
import sys


def checked(operation, *arguments):
    if operation(*arguments) != 0:
        code = ctypes.get_errno()
        raise OSError(code, os.strerror(code), operation.__name__)


def storage_proof(libc, modules):
    loaded = []
    for module in sorted(modules.glob("*.ko")):
        name = module.stem.split("-", 1)[1]
        parameters = b"numdummies=0" if name == "dummy" else b""
        with module.open("rb") as stream:
            # Linux ARM EABI uses syscall 379 for finit_module.
            checked(libc.syscall, ctypes.c_long(379), stream.fileno(), parameters, 0)
        loaded.append(name)
    mountpoint = Path("/run/emulebb-profile")
    mountpoint.mkdir()
    target = os.fsencode(mountpoint)
    flags = 2 | 4 | 8  # nosuid, nodev, noexec
    marker = mountpoint / "storage-probe"
    payload = b"eMuleBB ARMv7 profile write proof\n"
    checked(libc.mount, b"/dev/vda", target, b"ext4", ctypes.c_ulong(flags), None)
    try:
        with marker.open("xb") as stream:
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
    finally:
        checked(libc.umount, target)
    checked(libc.mount, b"/dev/vda", target, b"ext4", ctypes.c_ulong(flags | 1), None)
    try:
        if marker.read_bytes() != payload:
            raise RuntimeError("ARMv7 storage write did not survive remount")
    finally:
        checked(libc.umount, target)
    return {"modules": loaded, "filesystem": "ext4", "persistedAcrossRemount": True}


def smoke_dependencies():
    from jsonschema import Draft202012Validator
    import psutil
    import yaml

    if os.getuid() != 1234 or os.getgid() != 1235 or os.getgroups():
        raise RuntimeError("Smoke dependency probe must run as the unprivileged guest user")
    Draft202012Validator({"type": "object", "required": ["local"]}).validate(yaml.safe_load("local: true"))
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        probe.connect(("192.0.2.1", 9))
        address = probe.getsockname()[0]
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        probe.bind(("127.0.0.1", 0))
        probe.setsockopt(socket.SOL_SOCKET, getattr(socket, "SO_BINDTOIFINDEX", 62), socket.if_nametoindex("lo"))
    database = sqlite3.connect(":memory:")
    try:
        with database:
            database.execute("CREATE TABLE proof (value INTEGER)")
            database.execute("INSERT INTO proof VALUES (1)")
        written = database.execute("SELECT value FROM proof").fetchone() == (1,)
    finally:
        database.close()
    print(json.dumps({"uid": os.getuid(), "gid": os.getgid(), "sourceIpv4": address, "loopbackBinding": True,
                      "jsonSchema": True, "nativeProcessStats": psutil.Process().memory_info().rss > 0,
                      "sqlite": written}))


def main():
    if os.getpid() != 1 or os.getuid() != 0 or platform.machine() != "armv7l":
        raise RuntimeError("ARMv7 witness must boot as Linux ARMv7 init")
    libc = ctypes.CDLL(None, use_errno=True)
    result = 1
    try:
        for filesystem, target in ((b"proc", b"/proc"), (b"sysfs", b"/sys"), (b"devtmpfs", b"/dev")):
            checked(libc.mount, filesystem, target, filesystem, ctypes.c_ulong(0), None)
        modules = Path("/emulebb-storage")
        storage = storage_proof(libc, modules) if modules.is_dir() else None
        observations = {
            "machine": platform.machine(), "kernel": platform.release(), "pointerBits": struct.calcsize("P") * 8,
            "byteOrder": sys.byteorder, "libc": os.confstr("CS_GNU_LIBC_VERSION"), "python": platform.python_version(),
            "interfaces": sorted(name for _, name in socket.if_nameindex()),
            "git": subprocess.check_output(["/usr/bin/git", "--version"], text=True).splitlines()[0],
            "readelf": subprocess.check_output(["/usr/bin/readelf", "--version"], text=True).splitlines()[0],
            "zstd": subprocess.check_output(["/usr/bin/zstd", "--version"], text=True).splitlines()[0],
        }
        if storage:
            observations["storage"] = storage
        if (modules / "smoke-dependencies").is_file():
            commands = (("link", "set", "lo", "up"), ("address", "add", "192.0.2.2/24", "dev", "lo"))
            for command in commands:
                subprocess.run(["/usr/bin/busybox", "ip", *command], check=True)
            observations["smokeDependencies"] = json.loads(subprocess.check_output(
                [sys.executable, "-B", __file__, "--smoke-dependencies"], user=1234, group=1235, extra_groups=[],
            ))
        print("EMULEBB_ARMV7_USERSPACE " + json.dumps(observations, sort_keys=True), flush=True)
        result = 0
    except (OSError, RuntimeError, subprocess.SubprocessError, ValueError, IndexError) as error:
        print(f"ARMv7 userspace witness: {error}", file=sys.stderr, flush=True)
    finally:
        print(f"EMULEBB_GUEST_TEST_EXIT={result}", flush=True)
        os.sync()
        checked(libc.reboot, 0x4321FEDC)


if __name__ == "__main__":
    if sys.argv[1:] == ["--smoke-dependencies"]:
        smoke_dependencies()
    else:
        main()
