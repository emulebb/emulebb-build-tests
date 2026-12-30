"""Verify the same Stable DEB in independent Debian and Ubuntu package databases."""

from __future__ import annotations

import json
import os
from pathlib import Path
import re
import shutil
import subprocess
from tempfile import TemporaryDirectory
from uuid import uuid4

from .arch_guest_smoke import _stage_harness
from .portable_cidata_media import _hosted_workflow, hosted_release_version
from .profile_import_job import remove_container
from .rust_local_ed2k import file_sha256


IMAGES = {
    "debian": "debian@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0",
    "ubuntu": "ubuntu@sha256:562111b88caa79c71391c0c4d3c2114a7d5c35915c20561fd893cb1e07929e6b",
}
_CPUS = {"x64": ("amd64", "x86_64"), "arm64": ("arm64", "aarch64")}
_GUEST = r"""
apt-get -qq -o Acquire::Retries=3 -o APT::Update::Error-Mode=any update
apt-get -qy -o Acquire::Retries=3 install --no-install-recommends python3 git
# The minimal images exclude documentation. Install the complete payload for the byte comparison.
printf '%s\n' 'path-include=/usr/share/doc/emulebb-rust' 'path-include=/usr/share/doc/emulebb-rust/*' \
    > /etc/dpkg/dpkg.cfg.d/zz-emulebb-smoke
git config --global --add safe.directory /harness
exec python3 -B /harness/scripts/smoke-rust-release-package.py "$@"
"""


def require_ca_dependency(dependencies: object) -> None:
    """Require the Builder's direct Depends entry, even when a guest already has CA roots."""
    if (not isinstance(dependencies, str) or dependencies.splitlines() != [dependencies]
            or "ca-certificates" not in (entry.strip() for entry in dependencies.split(","))):
        raise RuntimeError("Installed DEB requires a direct ca-certificates dependency")


def _require(record: object, expected: dict, label: str) -> None:
    if not isinstance(record, dict) or any(
        type(record.get(key)) is not type(value) or record[key] != value for key, value in expected.items()
    ):
        raise RuntimeError(f"Installed DEB {label} differs from the selected package or runtime")


def _child_result(path: Path, *, distro: str, manifest: dict, manifest_sha: str, source: str,
                  harness_sha: str, version: str, arch: str) -> dict:
    """Bind a fresh child receipt to all three artifact files and the selected execution."""
    if path.is_symlink() or not path.is_file() or not 0 < path.stat().st_size <= 65536:
        raise RuntimeError(f"Missing or invalid {distro} installed DEB receipt")
    report = json.loads(path.read_bytes())
    _require(report, {"schema": "emulebb.rust.package-smoke/3", "status": "passed", "sourceSha": source,
                      "harnessSha": harness_sha, "runtimeExecution": "native", "platform": f"linux-{arch}"}, "receipt")
    results = report.get("results")
    if not isinstance(results, list) or len(results) != 1:
        raise RuntimeError("Installed DEB receipt requires one package result")
    result = results[0]
    _require(result, {
        "asset": manifest["asset"], "assetSha256": manifest["sha256"], "packageManifestSha256": manifest_sha,
        "sbomSha256": manifest["sbomSha256"], "sourceSha": source, "status": "passed", "appVersion": version,
        "appBuild": "release", "appChannel": "stable", "appSourceRevision": source, "appPlatform": arch,
        "packageManager": "apt-get", "profile": "fresh-local-only", "unauthenticatedStatus": 401,
        "restStatus": True, "gracefulShutdown": True, "uninstallPreservedProfiles": 1,
    }, "lifecycle")
    package_arch, machine = _CPUS[arch]
    audit = result.get("installedPackageAudit")
    _require(audit, {"distribution": distro, "cpu": machine, "packageArchitecture": package_arch,
                     "runtimeDependencies": manifest["runtimeDependencies"]}, "package audit")
    counts = (result.get("webuiAssets"), audit.get("installedFileCount"), audit.get("trustedCACertificates"))
    if (any(type(value) is not int or value < 1 for value in counts)
            or any(not isinstance(audit.get(key), str) or not audit[key].strip()
                   for key in ("distributionVersion", "kernel"))):
        raise RuntimeError("Installed DEB audit requires the guest OS, file inventory, trusted CAs and served WebUI")
    return result


def _run_guest(work: Path, distro: str, *, arch: str, source: str, version: str, digest: str) -> Path:
    """Install only inside a disposable native container with its own empty output directory."""
    output = work / distro
    output.mkdir()
    name = f"emulebb-deb-{distro}-{uuid4().hex}"
    docker = ["docker", "--config", str(work / "docker")]
    command = [
        *docker, "run", "--rm", "--init", "--name", name, "--platform", f"linux/{_CPUS[arch][0]}",
        "--env", "DEBIAN_FRONTEND=noninteractive", "--env", "GIT_OPTIONAL_LOCKS=0",
        "--mount", f"type=bind,src={work / 'harness'},dst=/harness,readonly",
        "--mount", f"type=bind,src={work / 'inputs'},dst=/candidates,readonly",
        "--mount", f"type=bind,src={output},dst=/reports",
        IMAGES[distro], "sh", "-eu", "-c", _GUEST, "installed-deb",
        "--release-dir", "/candidates", "--release-version", version, "--target-os", "linux",
        "--platform", "ARM64" if arch == "arm64" else "x64", "--linux-install", "deb", "--basic-deb-sha256", digest,
        "--expected-source-sha", source, "--expected-channel", "stable", "--report-path", "/reports/result.json",
    ]
    try:
        subprocess.run(command, check=True, timeout=900, stdin=subprocess.DEVNULL)
    except BaseException:
        # WHY: timing out the Docker CLI can leave the container using our mounts.
        remove_container(docker, name, 30)
        raise
    return output / "result.json"


def verify_deb_install(asset: Path, manifest: dict, scratch: Path, *, source: str, version: str, arch: str,
                       harness: Path, harness_sha: str) -> dict:
    """Qualify the already verified release input, accepting retries in the same GitHub run."""
    workflow = _hosted_workflow()
    producer = manifest.get("workflow")
    package_arch, machine = _CPUS[arch]
    if (not hosted_release_version(version, "stable", source, workflow)
            or harness_sha != os.environ.get("EMULEBB_BUILD_TESTS_REF")
            or manifest.get("origin") != "github-actions" or not isinstance(producer, dict)
            or not isinstance(producer.get("runAttempt"), str)
            or not re.fullmatch(r"[1-9][0-9]*", producer["runAttempt"])
            or int(producer["runAttempt"]) > int(workflow["runAttempt"])
            or producer != {**workflow, "runAttempt": producer["runAttempt"]}):
        raise RuntimeError("Installed DEB verification requires the exact Stable GitHub run and Harness")
    require_ca_dependency(manifest.get("runtimeDependencies"))
    if (manifest.get("platform") != f"linux-{machine}"
            or asset.name != f"emulebb-rust-v{version}-linux-{package_arch}.deb"
            or manifest.get("sbom") != asset.name + ".sbom.spdx.json"):
        raise RuntimeError("Installed DEB verification requires matching CPU and SBOM")
    with TemporaryDirectory(prefix="installed-deb-", dir=scratch) as temporary:
        work = Path(temporary).resolve()
        if "," in str(work):
            raise RuntimeError("Docker bind paths cannot contain commas")
        # WHY: a private Docker configuration and clean local Git fetch keep runner credentials,
        # ignored files and unrelated artifacts outside both guests.
        config = work / "docker"
        config.mkdir()
        engine = subprocess.check_output(
            ["docker", "--config", str(config), "version", "--format", "{{.Server.Os}}/{{.Server.Arch}}"],
            text=True, timeout=30,
        ).strip()
        if engine != f"linux/{package_arch}":
            raise RuntimeError("Installed DEB verification requires a native Linux Docker engine")
        _stage_harness(harness, work / "harness", harness_sha, label="Installed DEB smoke Harness")
        inputs = work / "inputs"
        inputs.mkdir()
        sidecar = asset.with_name(asset.name + ".manifest.json")
        for member in (asset, sidecar, asset.parent / manifest["sbom"]):
            if member.is_symlink() or not member.is_file():
                raise RuntimeError("Installed DEB requires regular release inputs")
            shutil.copyfile(member, inputs / member.name)
        digest = file_sha256(sidecar)
        if (file_sha256(inputs / sidecar.name) != digest or json.loads(sidecar.read_bytes()) != manifest
                or file_sha256(inputs / asset.name) != manifest["sha256"]
                or file_sha256(inputs / manifest["sbom"]) != manifest["sbomSha256"]):
            raise RuntimeError("Installed DEB inputs changed during staging")
        evidence = {}
        for distro, image in IMAGES.items():
            report = _run_guest(work, distro, arch=arch, source=source, version=version, digest=manifest["sha256"])
            result = _child_result(report, distro=distro, manifest=manifest, manifest_sha=digest,
                                   source=source, harness_sha=harness_sha, version=version, arch=arch)
            evidence[distro] = {"image": image, "result": result}
        return evidence
