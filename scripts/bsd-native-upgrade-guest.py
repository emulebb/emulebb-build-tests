"""Adapt the native upgrade smoke to the selected BSD package manager."""

import hashlib
import json
import os
from pathlib import Path
import pwd
import re
import subprocess
import sys
import tarfile


_PREFIX = {"openbsd": "/usr/local", "netbsd": "/usr/pkg", "dragonfly": "/usr/local"}
_FIXTURE_INTERFACE = {"openbsd": "em0", "netbsd": "wm0", "dragonfly": "em0"}
_FIXTURE_ADDRESS = "192.0.2.2"


def _digest(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def _invoke(arguments: list[str], *, timeout: int | None = 120) -> None:
    subprocess.run(arguments, check=True, timeout=timeout, stdout=sys.stderr)


def _stage(name: str) -> None:
    print(f"EMULEBB_BSD_RUNTIME_UPGRADE_STEP {name}", file=sys.stderr, flush=True)


def prove_upgrade(media: Path, work: Path, candidate: Path, family: str) -> dict:
    _stage("upgrade-inputs")
    sys.path.insert(0, str(work / "harness"))
    from emule_test_harness.bsd_native_upgrade import NativeUpgrade, prove_native_upgrade

    package = json.loads(candidate.with_name(candidate.name + ".manifest.json").read_bytes())
    baseline = json.loads((media / "upgrade-baseline.json").read_bytes())
    lane = f"{family}-x64"
    if package["platform"] != lane or baseline["platform"] != lane:
        raise RuntimeError("Native BSD profile upgrade requires a matching x86-64 package pair")
    filename = baseline["file"]
    if re.fullmatch(r"emulebb-rust-[0-9][0-9A-Za-z.]*\.(?:pkg|tgz)", filename) is None:
        raise RuntimeError("Native BSD upgrade baseline has an invalid package name")
    previous = media / filename
    source = media / "upgrade-rust.tar"
    candidate_source = work / "rust"
    previous_source = work / "upgrade-source"
    if _digest(source) != baseline["sourceArchiveSha256"] or _digest(candidate) != package["sha256"]:
        raise RuntimeError("Native BSD upgrade input differs from its sealed digest")
    _stage("baseline-source")
    with tarfile.open(source, "r:") as archive:
        if archive.pax_headers.get("comment") != baseline["sourceSha"]:
            raise RuntimeError("Native BSD baseline source archive identifies a different commit")
        archive.extractall(previous_source, filter="data")
    _stage("candidate-source")
    contract = work / "upgrade-openapi.yaml"
    with tarfile.open(media / "source-bundle.tar.gz", "r:gz") as bundle:
        with tarfile.open(fileobj=bundle.extractfile("sources/emulebbRust.tar"), mode="r|") as archive:
            archive.extractall(candidate_source, filter="data")
        _stage("openapi-contract")
        with tarfile.open(fileobj=bundle.extractfile("sources/emulebbTooling.tar"), mode="r|") as archive:
            if archive.pax_headers.get("comment") != package["source"]["emulebbTooling"]["commit"]:
                raise RuntimeError("Native BSD OpenAPI contract archive identifies a different commit")
            for member in archive:
                if member.name == "docs/products/emulebb-rust/api/REST-API-OPENAPI.yaml":
                    if not member.isfile() or not 0 < member.size <= 16 * 1024**2:
                        raise RuntimeError("Native BSD OpenAPI contract is not a bounded regular file")
                    contract.write_bytes(archive.extractfile(member).read())
                    break
            else:
                raise RuntimeError("Native BSD source bundle has no OpenAPI contract")
    contract.chmod(0o644)
    os.environ["EMULEBB_REST_OPENAPI_CONTRACT_PATH"] = str(contract)
    _stage("p2p-route")
    _invoke(["/sbin/ifconfig", _FIXTURE_INTERFACE[family], "inet", _FIXTURE_ADDRESS,
             "netmask", "255.255.255.0", "up"])
    _invoke(["/sbin/route", "-n", "add", "-inet", "default", "192.0.2.1"])
    owner = pwd.getpwnam("nobody")
    package_name = f"emulebb-rust-{package['pkgVersion']}"
    install_name = candidate.name if family == "dragonfly" else f"{package_name}.tgz"
    inputs = NativeUpgrade(
        installed=Path(_PREFIX[family]) / "libexec/emulebb-rust",
        candidate=candidate, previous=previous, baseline=baseline,
        candidate_daemon_sha256=package["files"]["libexec/emulebb-rust/emulebb-rust"],
        identity={"version": package["version"], "build": "release", "platform": "x64",
                  "channel": package["channel"], "sourceRevision": package["source"]["emulebbRust"]["commit"]},
        fixture=work / "native-package-upgrade",
        harness_script=work / "harness/scripts/smoke-rust-release-package.py",
        rust_source=candidate_source, previous_source=previous_source,
        uid=owner.pw_uid, gid=owner.pw_gid, p2p_ip=_FIXTURE_ADDRESS,
        candidate_install_name=install_name,
    )
    current = package_name
    names = {previous.name: f"emulebb-rust-{baseline['pkgVersion']}", install_name: current}

    def install(asset: Path) -> None:
        nonlocal current
        next_package = names[asset.name]
        if family == "dragonfly":
            manager = ["/mnt/pkg-static", "-C", "/mnt/offline-pkg.conf"]
            _stage("package-manager-add")
            _invoke(["env", "ASSUME_ALWAYS_YES=yes", *manager, "add", "-fq", str(asset)], timeout=None)
            _stage("package-manager-check")
            _invoke([*manager, "check", "-s", "emulebb-rust"])
        elif family == "openbsd":
            _stage("package-manager-delete")
            _invoke(["/usr/sbin/pkg_delete", current])
            _stage("package-manager-add")
            _invoke(["/usr/sbin/pkg_add", "-D", "unsigned", str(asset)], timeout=None)
            _stage("package-manager-check")
            _invoke(["/usr/sbin/pkg_info", "-e", next_package])
        else:
            _stage("package-manager-delete")
            _invoke(["/usr/sbin/pkg_delete", "-K", "/mnt/pkgdb", current])
            _stage("package-manager-add")
            _invoke(["/usr/sbin/pkg_add", "-K", "/mnt/pkgdb", str(asset)], timeout=None)
            _stage("package-manager-check")
            _invoke(["/usr/sbin/pkg_info", "-K", "/mnt/pkgdb", "-e", next_package])
        current = next_package

    report = prove_native_upgrade(inputs, install, stage=_stage)
    return {"schema": "emulebb.rust.bsd-native-profile-upgrade/1",
            "platform": lane, "sourceSha": inputs.identity["sourceRevision"],
            "packageManager": "pkg" if family == "dragonfly" else "pkg_add", **report}


if __name__ == "__main__":
    media, work, candidate = (Path(item) for item in sys.argv[1:4])
    result = prove_upgrade(media, work, candidate, sys.argv[4])
    with (work / "package/native-upgrade.json").open("x", encoding="utf-8") as output:
        json.dump(result, output, sort_keys=True)
