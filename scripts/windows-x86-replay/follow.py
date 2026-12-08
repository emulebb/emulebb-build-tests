"""Run an exact package smoke inside the disposable Windows 10 x86 guest."""

import base64
import gzip
import hashlib
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
from pathlib import Path


def verify_file(path: Path, expected: str) -> None:
    with path.open("rb") as stream:
        actual = hashlib.file_digest(stream, "sha256").hexdigest()
    if actual != expected:
        raise RuntimeError(f"Unexpected SHA-256: {path.name}")


def serial_record(label: str, data: bytes) -> None:
    digest = hashlib.sha256(data).hexdigest()
    encoded = base64.b64encode(gzip.compress(data, mtime=0))
    record = f"\r\nEMULEBB-X86-FOLLOW-{label} {digest} ".encode("ascii") + encoded + b"\r\n"
    subprocess.run(["mode.com", "COM1:", "BAUD=115200", "PARITY=n", "DATA=8", "STOP=1"], check=True, timeout=20)
    with open(r"\\.\COM1", "wb", buffering=0) as port:
        for offset in range(0, len(record), 16384):
            remaining = memoryview(record)[offset:offset + 16384]
            while remaining:
                count = port.write(remaining)
                if not count:
                    raise OSError("Serial export stalled")
                remaining = remaining[count:]


def validate_guest() -> None:
    if sys.platform != "win32" or sys.maxsize != 2**31 - 1:
        raise RuntimeError("Use the retained 32-bit Windows Python")
    if any(Path(tempfile.gettempdir()).glob("emulebb-rust-package-smoke-*")):
        raise RuntimeError("An earlier package smoke temporary profile still exists")
    # The unroutable fixture address must select QEMU's default isolated adapter.
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        probe.connect(("192.0.2.1", 53))
        if probe.getsockname()[0] != "10.0.2.15":
            raise RuntimeError("The isolated guest route selected an unexpected interface")
    import jsonschema
    import psutil
    import yaml
    if psutil.__version__ != "7.2.2" or not (jsonschema.Draft202012Validator and yaml.SafeLoader):
        raise RuntimeError("The retained native Harness dependency inventory changed")


def run() -> int:
    media, tools = (Path(value).resolve() for value in sys.argv[1:])
    validate_guest()
    spec = json.loads((media / "input.json").read_text(encoding="utf-8"))
    root = tools / ("replay-" + spec["packageSha256"][:16])
    package = root / "package"
    stem = f"emulebb-rust-v{spec['version']}-windows-x86"
    package_files = (
        ("package.zip", stem + ".zip", "packageSha256"),
        ("manifest.json", stem + ".zip.manifest.json", "manifestSha256"),
        ("sbom.json", stem + ".sbom.spdx.json", "sbomSha256"),
    )
    for source_name, _, key in package_files:
        verify_file(media / source_name, spec[key])
    for path, key in (
        (media / "contract.yaml", "contractSha256"),
        (media / "rust.bundle", "rustBundleSha256"),
        (media / "harness.bundle", "harnessBundleSha256"),
    ):
        verify_file(path, spec[key])
    print("Guest preflight passed: exact ZIP, manifest, SBOM, OpenAPI and Git bundles", flush=True)
    git = tools / "git/cmd/git.exe"
    os.environ["PATH"] = str(git.parent) + os.pathsep + os.environ["PATH"]
    os.environ["EMULEBB_REST_OPENAPI_CONTRACT_PATH"] = str(media / "contract.yaml")
    root.mkdir()
    package.mkdir()
    for source_name, dest_name, key in package_files:
        dest = package / dest_name
        shutil.copyfile(media / source_name, dest)
        verify_file(dest, spec[key])
    harness = root / "harness"
    rust = root / "rust"
    report = root / "package-smoke.json"
    capture = root / "package-smoke.log"
    for name, checkout, key in (("rust", rust, "sourceSha"), ("harness", harness, "harnessSha")):
        subprocess.run([git, "clone", "--quiet", "--no-checkout", media / f"{name}.bundle", checkout],
                       check=True, timeout=180)
        subprocess.run([git, "-C", checkout, "checkout", "--quiet", "--detach", spec[key]],
                       check=True, timeout=180)
    command = [
        sys.executable, "-B", "-u", harness / "scripts/smoke-rust-release-package.py",
        "--release-dir", package, "--release-version", spec["version"], "--rust-repo", rust,
        "--target-os", "windows", "--platform", "x86", "--expected-source-sha", spec["sourceSha"],
        "--expected-harness-sha", spec["harnessSha"], "--expected-channel", spec["channel"],
        "--retained-package-sha256", spec["packageSha256"], "--report-path", report,
        "--windows-x86-http-timeout-seconds", "30", "--windows-x86-use-package-peer-timeout",
    ]
    print("Starting the verified PE32 ZIP with a fresh profile and the package's default peer timeout", flush=True)
    with capture.open("xb") as log:
        try:
            status = subprocess.run(command, stdout=log, stderr=subprocess.STDOUT, timeout=4_200).returncode
        except subprocess.TimeoutExpired:
            log.write(b"Package smoke reached the guest deadline.\n")
            status = 124
    raw = capture.read_bytes()
    if not raw or len(raw) > 4 * 1024 * 1024:
        raise RuntimeError("Lifecycle output is empty or exceeds the diagnostic bound")
    serial_record("LOG", raw)
    if status == 0:
        serial_record("RECEIPT", report.read_bytes())
    else:
        serial_record("EXIT", json.dumps({"exitCode": status, "harnessSha": spec["harnessSha"]}).encode("utf-8"))
    print(f"Retained lifecycle output with exit {status} and SHA-256 {hashlib.sha256(raw).hexdigest()}", flush=True)
    return status


if __name__ == "__main__":
    try:
        raise SystemExit(run())
    except Exception as error:
        print(f"Replay preparation or export failed: {type(error).__name__}: {error}", file=sys.stderr, flush=True)
        serial_record("WRAPPER-ERROR", f"{type(error).__name__}: {error}".encode("utf-8"))
        raise
