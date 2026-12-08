"""Bootstrap Chocolatey and run the pinned release smoke inside a fresh guest."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
from zipfile import ZipFile

from .build_provenance import require_clean_git_source
from .rust_local_ed2k import file_sha256
from .script_modules import load_script_module


ROOT = Path(__file__).resolve().parents[1]
ROUTE = "published-release-https"
ARCHITECTURES = {"x64": 0x8664, "arm64": 0xAA64}
RELEASE_URL = "https://github.com/emulebb/emulebb-rust/releases/download"
INPUT_SCHEMA = "emulebb.rust.chocolatey-guest-input/1"
SHA256 = re.compile(r"[0-9a-f]{64}")
REVISION = re.compile(r"[0-9a-f]{40}")


def _read_input(path: Path, digest: str) -> dict:
    if path.is_symlink() or not path.is_file() or not SHA256.fullmatch(digest):
        raise ValueError("Use an exact guest input receipt and lowercase SHA-256")
    with path.open("rb") as stream:
        raw = stream.read(16385)
    if len(raw) > 16384 or hashlib.sha256(raw).hexdigest() != digest:
        raise ValueError("Chocolatey guest input receipt size or SHA-256 differs")
    data = json.loads(raw)
    fields = {"schema", "route", "version", "platform", "sourceSha", "harnessSha", "packageSha256",
              "payloads", "msiSha256", "pythonSha256", "harnessLockSha256", "contractSha256"}
    if not isinstance(data, dict) or set(data) != fields:
        raise ValueError("Chocolatey guest input receipt has unexpected fields")
    payloads = data["payloads"]
    if (not isinstance(payloads, dict) or set(payloads) != ARCHITECTURES.keys()
            or any(not isinstance(value, str) or SHA256.fullmatch(value) is None for value in payloads.values())):
        raise ValueError("Chocolatey guest receipt must lock both published Windows ZIPs")
    for field in fields - {"payloads"}:
        if not isinstance(data[field], str):
            raise ValueError(f"Chocolatey guest receipt requires a string for {field}")
        if field.endswith("Sha256") and SHA256.fullmatch(data[field]) is None:
            raise ValueError(f"Chocolatey guest receipt requires a full SHA-256 for {field}")
        if field.endswith("Sha") and REVISION.fullmatch(data[field]) is None:
            raise ValueError(f"Chocolatey guest receipt requires a full revision for {field}")
    if (data["schema"] != INPUT_SCHEMA or data["route"] != ROUTE or data["platform"] not in ARCHITECTURES
            or re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+(?:-[A-Za-z0-9][A-Za-z0-9.-]*)?", data["version"]) is None):
        raise ValueError("Chocolatey guest receipt has an invalid schema, route, platform, or version")
    return data


def _verify_file(path: Path, digest: str) -> None:
    if path.is_symlink() or not path.is_file() or file_sha256(path) != digest:
        raise ValueError(f"Chocolatey guest input bytes differ from the receipt: {path.name}")


def _verify_release_urls(package: Path, version: str, payloads: dict[str, str]) -> None:
    with ZipFile(package) as archive:
        recipes = [entry for entry in archive.infolist()
                   if entry.filename.lower() == "tools/chocolateyinstall.ps1"]
        if len(recipes) != 1 or recipes[0].file_size > 16384:
            raise ValueError("The Chocolatey candidate needs one bounded install recipe")
        recipe = archive.read(recipes[0]).decode("utf-8-sig")
    expected = {
        (arch, f"{RELEASE_URL}/rust-v{version}/emulebb-rust-v{version}-windows-{arch}.zip", digest)
        for arch, digest in payloads.items()
    }
    rows = re.findall(r"(?m)^\s*'(x64|arm64)'\s*=\s*@\{\s*Url\s*=\s*'([^']+)';\s*"
                      r"Checksum\s*=\s*'([a-f0-9]{64})'\s*\}\s*$", recipe)
    urls = re.findall(r"[a-zA-Z][a-zA-Z0-9+.-]*://[^'\s]+", recipe)
    if len(rows) != len(expected) or set(rows) != expected or sorted(urls) != sorted(row[1] for row in expected):
        raise ValueError("Chocolatey install recipe differs from the authorized published HTTPS payloads")


def _registry_value(key: str, name: str) -> str | None:
    import winreg

    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key) as registry:
            value, kind = winreg.QueryValueEx(registry, name)
    except FileNotFoundError:
        return None
    if not isinstance(value, str) or kind not in {winreg.REG_SZ, winreg.REG_EXPAND_SZ}:
        raise RuntimeError(f"Guest machine registry value is invalid: {name}")
    return winreg.ExpandEnvironmentStrings(value) if kind == winreg.REG_EXPAND_SZ else value


def _chocolatey_root() -> str | None:
    return _registry_value(r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment", "ChocolateyInstall")


def _install_chocolatey(msi: Path, digest: str) -> Path:
    if _chocolatey_root() is not None or "ChocolateyInstall" in os.environ or shutil.which("choco") is not None:
        raise RuntimeError("Chocolatey bootstrap requires a clean disposable guest")
    value = _registry_value(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion", "SystemRoot")
    system = Path(value or "")
    if not system.is_absolute():
        raise RuntimeError("Windows machine registry did not identify an absolute SystemRoot")
    installer = system / "System32" / "msiexec.exe"
    if not installer.is_file():
        raise RuntimeError("Windows System32 MSI installer is unavailable")
    _verify_file(msi, digest)
    with TemporaryDirectory(prefix="emulebb-chocolatey-msi-") as log:
        result = subprocess.run(
            [installer, "/i", msi.resolve(strict=True), "/qn", "/norestart", "/L*v", Path(log) / "install.log"],
            timeout=300, check=False,
        )
    if result.returncode != 0:
        raise RuntimeError(f"Chocolatey MSI install did not finish without a restart (exit {result.returncode})")
    value = _chocolatey_root()
    root = Path(value or "")
    if not root.is_absolute() or not (root / "bin" / "choco.exe").is_file():
        raise RuntimeError("Chocolatey MSI did not register its installed guest executable")
    return root.resolve(strict=True)


def qualify(args: argparse.Namespace) -> None:
    data = _read_input(args.input_receipt, args.input_receipt_sha256)
    if args.route != data["route"]:
        raise ValueError("Explicit guest route does not match the pinned Chocolatey route")
    media = args.input_receipt.resolve(strict=True).parent
    version, arch = data["version"], data["platform"]
    package = media / f"emulebb-rust.{version}.nupkg"
    release_dir = media / "release"
    msi = media / "chocolatey.msi"
    contract = media / "openapi.yaml"
    for path, field in ((package, "packageSha256"), (msi, "msiSha256"),
                        (contract, "contractSha256"), (ROOT / "uv.lock", "harnessLockSha256"),
                        (Path(sys.executable), "pythonSha256")):
        _verify_file(path, data[field])
    _verify_release_urls(package, version, data["payloads"])
    if (require_clean_git_source(ROOT, label="Chocolatey guest Harness").revision != data["harnessSha"]
            or require_clean_git_source(args.rust_repo, label="Chocolatey guest Rust").revision != data["sourceSha"]):
        raise ValueError("Chocolatey guest checkouts differ from the exact receipt revisions")
    if args.report_path.exists() or args.report_path.is_symlink() or not args.report_path.parent.is_dir():
        raise ValueError("Select a fresh smoke report path in an existing guest directory")

    smoke = load_script_module("chocolatey_guest_smoke", "smoke-rust-chocolatey.py")
    windows = smoke.PACKAGE_SMOKE._windows_host_identity()
    if windows["nativeMachine"] != ARCHITECTURES[arch] or windows["validatorProcessMachine"] != 0:
        raise RuntimeError(f"Chocolatey guest requires a native Windows {arch} Python process")
    payload_sha = data["payloads"][arch]
    smoke._admit_candidate(argparse.Namespace(package=package, expected_package_sha256=data["packageSha256"],
        release_version=version, expected_source_sha=data["sourceSha"], expected_payload_sha256=payload_sha,
        release_dir=release_dir, platform=arch))

    home = _install_chocolatey(msi, data["msiSha256"])
    env = {**os.environ, "ChocolateyInstall": str(home),
           "PATH": str(home / "bin") + os.pathsep + os.environ.get("PATH", ""),
           "EMULEBB_REST_OPENAPI_CONTRACT_PATH": str(contract)}
    subprocess.run(
        [sys.executable, "-B", ROOT / "scripts/smoke-rust-chocolatey.py", "--disposable-guest",
         "--package", package, "--expected-package-sha256", data["packageSha256"],
         "--expected-payload-sha256", payload_sha, "--expected-source-sha", data["sourceSha"],
         "--platform", arch, "--release-dir", release_dir, "--release-version", version,
         "--rust-repo", args.rust_repo.resolve(strict=True), "--report-path", args.report_path],
        env=env, timeout=3600, check=True,
    )
    report = json.loads(args.report_path.read_bytes())
    expected = {"schema": "emulebb.rust.chocolatey-smoke/1", "status": "passed", "phase": "complete",
                "harnessSha": data["harnessSha"], "sourceSha": data["sourceSha"], "releaseVersion": version,
                "platform": arch, "packageSha256": data["packageSha256"], "payloadSha256": payload_sha}
    if any(report.get(field) != value for field, value in expected.items()):
        raise RuntimeError("Chocolatey smoke report differs from the exact guest input or lifecycle")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--disposable-guest", required=True, action="store_true")
    parser.add_argument("--route", required=True, choices=(ROUTE,),
                        help="Authorize the exact candidate to fetch its published release assets over HTTPS.")
    parser.add_argument("--input-receipt", required=True, type=Path,
                        help="Pinned JSON beside chocolatey.msi, openapi.yaml, the nupkg, and release/.")
    parser.add_argument("--input-receipt-sha256", required=True)
    parser.add_argument("--rust-repo", required=True, type=Path)
    parser.add_argument("--report-path", required=True, type=Path)
    args = parser.parse_args()
    if sys.platform != "win32":
        parser.error("Chocolatey bootstrap requires a disposable Windows guest")
    qualify(args)
