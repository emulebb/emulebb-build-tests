"""Run the shared native package smoke from sealed IBM Z CIDATA media."""

import base64
import gzip
import hashlib
import json
import os
from pathlib import Path
import platform
import struct
import subprocess
import sys
import tarfile


MEDIA = Path(__file__).resolve().parent
WORK = Path("/var/tmp/emulebb-portable-proof")


def sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def git(repo, *args):
    return subprocess.check_output(["git", "-C", str(repo), *args], text=True, timeout=90).strip()


def checkout(label, revision):
    repo = WORK / label
    git_dir = repo / ".git"
    git_dir.mkdir(parents=True)
    with tarfile.open(MEDIA / f"{label}-git.tar.gz") as archive:
        archive.extractall(git_dir, filter="data")
    git(repo, "config", "--local", "core.bare", "false")
    git(repo, "config", "--local", "core.filemode", "true")
    git(repo, "checkout", "--quiet", "--detach", revision)
    if git(repo, "rev-parse", "HEAD") != revision or git(repo, "status", "--porcelain"):
        raise RuntimeError(f"Unexpected {label} fixture checkout")
    return repo


def emit_report(report):
    raw = report.read_bytes()
    encoded = base64.b64encode(gzip.compress(raw, mtime=0)).decode()
    chunks = [encoded[offset:offset + 192] for offset in range(0, len(encoded), 192)]
    print(f"EMULEBB_S390X_RECEIPT_BEGIN {len(chunks)} {hashlib.sha256(raw).hexdigest()}", flush=True)
    for index, chunk in enumerate(chunks):
        print(f"EMULEBB_S390X_RECEIPT_CHUNK {index} {chunk}", flush=True)
    print("EMULEBB_S390X_RECEIPT_END", flush=True)


def main():
    pins = json.loads((MEDIA / "inputs.json").read_bytes())
    os_release = set(Path("/etc/os-release").read_text().splitlines())
    if ((platform.system(), platform.machine(), sys.byteorder, struct.calcsize("P"), os.cpu_count())
            != ("Linux", "s390x", "big", 8, 2)
            or not {"VERSION_CODENAME=noble", "ID=ubuntu"} <= os_release):
        raise RuntimeError("Expected native Ubuntu Noble IBM Z userspace with two guest CPUs")
    for name, digest in pins["files"].items():
        if sha(MEDIA / name) != digest:
            raise RuntimeError(f"Fixture input changed: {name}")
    packages = sorted((MEDIA / "debs").glob("*.deb"))
    if {item.relative_to(MEDIA).as_posix() for item in packages} != {
        name for name in pins["files"] if name.startswith("debs/")
    }:
        raise RuntimeError("Unexpected native tool package inventory")
    subprocess.run(["dpkg", "--force-confold", "--install", *map(str, packages)], check=True, timeout=180)
    subprocess.run([sys.executable, "-B", "-c",
                    "import jsonschema, psutil, sqlite3, yaml; assert psutil.Process().memory_info().rss > 0"],
                   check=True, timeout=30)
    subprocess.run(["ip", "address", "add", "192.0.2.2/24", "dev", "lo"], check=True, timeout=10)
    WORK.mkdir(mode=0o700)
    os.chown(WORK, 1234, 1235)
    os.setgroups([])
    os.setgid(1235)
    os.setuid(1234)
    rust = checkout("rust", pins["sourceSha"])
    harness = checkout("harness", pins["harnessSha"])
    scratch = WORK / "scratch"
    scratch.mkdir()
    report = WORK / "smoke.json"
    command = [sys.executable, "-B", str(harness / "scripts/smoke-rust-release-package.py"),
               "--target-os", "linux", "--platform", "s390x", "--linux-libc", "gnu",
               "--release-dir", str(MEDIA / "release"), "--release-version", pins["version"],
               "--rust-repo", str(rust), "--report-path", str(report),
               "--expected-source-sha", pins["sourceSha"], "--expected-harness-sha", pins["harnessSha"],
               "--expected-channel", pins["channel"], "--retained-package-sha256", pins["packageSha256"],
               "--portable-http-timeout-seconds", "20"]
    env = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "NO_PROXY": "*", "LC_ALL": "C.UTF-8",
           "HOME": str(WORK), "TMPDIR": str(scratch), "PYTHONDONTWRITEBYTECODE": "1",
           "EMULEBB_REST_OPENAPI_CONTRACT_PATH": str(MEDIA / "contract.yaml")}
    try:
        subprocess.run(command, env=env, check=True, timeout=3600)
    finally:
        if report.is_file():
            emit_report(report)


if __name__ == "__main__":
    main()
