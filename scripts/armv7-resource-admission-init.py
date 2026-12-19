"""Boot entrypoint bundled into the sealed ARMv7 capability probe."""

import base64
import ctypes
import gzip
import hashlib
import json
import os
from pathlib import Path
import platform
import stat
import sys

from emule_test_harness.armv7_resource_admission import _checked, _mount, run_admission


_INPUTS = Path("/qualification-inputs")
_RB_POWER_OFF = 0x4321FEDC


def _checked_package() -> dict:
    pins = json.loads((_INPUTS / "inputs.json").read_bytes())
    release = _INPUTS / "release"
    archive, = release.glob("*.tar.zst")
    manifest, = release.glob("*.tar.zst.manifest.json")
    if manifest.name != archive.name + ".manifest.json":
        raise ValueError("Unexpected ARMv7 manifest name")
    for path, key in ((archive, "packageSha256"), (manifest, "manifestSha256")):
        if not stat.S_ISREG(path.lstat().st_mode):
            raise ValueError("ARMv7 package inputs must be ordinary files")
        with path.open("rb") as stream:
            digest = hashlib.file_digest(stream, "sha256").hexdigest()
        if digest != pins[key] or digest != pins["files"]["release/" + path.name]:
            raise ValueError("ARMv7 package input differs from the sealed digest")
    return {key: pins[key] for key in ("sourceSha", "harnessSha", "packageSha256", "manifestSha256")}


def _emit(report: dict) -> None:
    raw = json.dumps(report, sort_keys=True).encode("ascii")
    encoded = base64.b64encode(gzip.compress(raw, mtime=0)).decode("ascii")
    chunks = [encoded[i:i + 192] for i in range(0, len(encoded), 192)]
    print(f"EMULEBB_ARMV7_RECEIPT_BEGIN {len(chunks)} {hashlib.sha256(raw).hexdigest()}")
    for index, chunk in enumerate(chunks):
        print(f"EMULEBB_ARMV7_RECEIPT_CHUNK {index} {chunk}")
    print("EMULEBB_ARMV7_RECEIPT_END", flush=True)


def main() -> None:
    if sys.platform != "linux" or platform.machine() != "armv7l" or os.getpid() != 1 or os.getuid() != 0:
        raise RuntimeError("ARMv7 capability boot must be the disposable guest init")
    libc = ctypes.CDLL(None, use_errno=True)
    result = 1
    try:
        _mount(libc, b"proc", Path("/proc"))
        _mount(libc, b"sysfs", Path("/sys"))
        _emit({**_checked_package(), **run_admission()})
        result = 0
    except (OSError, RuntimeError, ValueError, KeyError, TypeError) as error:
        print(f"ARMv7 capability boot: {error}", file=sys.stderr, flush=True)
    finally:
        print(f"EMULEBB_GUEST_TEST_EXIT={result}", flush=True)
        os.sync()
        _checked(libc.reboot, _RB_POWER_OFF)


if __name__ == "__main__":
    main()
