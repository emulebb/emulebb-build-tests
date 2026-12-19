"""Seal pinned FreeBSD replay inputs as a read-only CIDATA ISO."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import tarfile
from tempfile import TemporaryDirectory

from .paths import get_required_emule_workspace_root, get_workspace_output_root
from .portable_cidata_media import _assemble
from .portable_guest_receipt import FREEBSD_NATIVE_TARGETS, FREEBSD_UPGRADE_BASELINE_SOURCE, FREEBSD_UPGRADE_BASELINE_VERSION
from .portable_guest_replay import Input, _pinned_document
from .rust_local_ed2k import file_sha256

TARGET = "freebsd-arm64"
NATIVE_CPUS = dict(FREEBSD_NATIVE_TARGETS.values())
INPUT_DIGESTS = {
    "contract.yaml": "openApiSha256", "closure.json": "nativePackageClosureSha256",
    "harness.tar": "harnessArchiveSha256", "rust.tar": "rustArchiveSha256",
    "portable.tar.zst": "archiveSha256", "portable-manifest.json": "archiveManifestSha256",
    "portable-sbom.json": "archiveSbomSha256",
}
CORE_MEMBERS = INPUT_DIGESTS.keys() | {
    "meta-data", "user-data", "bootstrap.sh", "runner.py", "inputs.json", "install-order.txt", "native-test.gz",
}
NATIVE_DIGESTS = {
    "contract.yaml": "openApiSha256", "closure.json": "nativePackageClosureSha256",
    "harness.tar": "harnessArchiveSha256", "rust.tar": "rustArchiveSha256", "stage.json": "stageSha256",
    "native-stage.tar": "nativeStageSha256", "pkg-static": "pkgToolSha256",
}
NATIVE_MEMBERS = NATIVE_DIGESTS.keys() | {"inputs.json", "install-order.txt"}
NATIVE_ROOTS = {"pkg", "indexinfo", "python312", "py312-pyyaml", "py312-jsonschema", "py312-sqlite3", "py312-psutil"}
TRUSTED_SIGNER = "b0170035af3acc5f3f3ae1859dc717101b4e6c1d0a794ad554928ca0cbb2f438"
_GUEST_SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"
# FreeBSD package epochs appear after a comma in the package filename.
PACKAGE_NAME = r"[a-zA-Z0-9][a-zA-Z0-9_.+,~-]*\.pkg"
SHA256 = r"[a-f0-9]{64}"


def _member_hashes(authority: Path, core_members: set[str] = CORE_MEMBERS) -> dict[str, str]:
    hashes = {}
    seen_names = set()
    for line in authority.read_text(encoding="ascii").splitlines():
        match = re.fullmatch(rf"({SHA256})[ \t]+([^\r\n]+)", line)
        if match is None:
            raise ValueError("Expected a SHA-256 and relative member path on every checksum line")
        digest, name = match.groups()
        if name not in core_members and re.fullmatch(rf"packages/{PACKAGE_NAME}", name) is None:
            raise ValueError(f"Unexpected FreeBSD CIDATA member: {name}")
        if name.casefold() in seen_names:
            raise ValueError(f"Duplicate FreeBSD CIDATA member: {name}")
        seen_names.add(name.casefold())
        hashes[name] = digest
    if core_members - hashes.keys():
        raise ValueError("FreeBSD CIDATA checksum record is missing required members")
    return hashes


def _verified_files(directory: Path, checksum_pin: Input, runtime_inputs_sha256: str,
                    core_members: set[str]) -> tuple[dict, dict]:
    checksum_pin.verify()
    hashes = _member_hashes(checksum_pin.path, core_members)
    if hashes["inputs.json"] != runtime_inputs_sha256:
        raise ValueError("Runtime inputs SHA-256 differs from the CIDATA checksum record")
    files = {}
    for name, digest in hashes.items():
        path = (directory / name).resolve(strict=True)
        if not path.is_relative_to(directory):
            raise ValueError(f"FreeBSD CIDATA input resolves outside the staging directory: {name}")
        Input(path, digest).verify()
        files[name] = path
    return files, hashes


def _validate_inputs(directory: Path, checksum_pin: Input, runtime_inputs_sha256: str) -> tuple[dict, dict, dict]:
    files, hashes = _verified_files(directory, checksum_pin, runtime_inputs_sha256, CORE_MEMBERS)
    inputs = json.loads(files["inputs.json"].read_bytes())
    if inputs["schema"] != "emulebb.freebsd-arm64-runtime-inputs/1" or any(
        re.fullmatch(r"[a-f0-9]{40}", inputs[field]) is None for field in ("sourceSha", "toolingSha", "harnessSha")
    ) or re.fullmatch(SHA256, inputs["bootImageSha256"]) is None:
        raise ValueError("Expected exact archive-based FreeBSD ARM64 runtime inputs")
    for name, field in INPUT_DIGESTS.items():
        if inputs[field] != hashes[name]:
            raise ValueError(f"Runtime inputs pin differs for {name}")

    manifest = json.loads(files["portable-manifest.json"].read_bytes())
    if (manifest["schema"], manifest["channel"], manifest["platform"], manifest["target"]) != (
        "emulebb.rust.package/2", "development", TARGET, "aarch64-unknown-freebsd"
    ) or manifest["sourceDirty"] is not False or (
        manifest["source"]["emulebbRust"]["commit"], manifest["sha256"], manifest["sbomSha256"],
        manifest["nativeDaemonSha256"], len(manifest["files"])
    ) != (
        inputs["sourceSha"], inputs["archiveSha256"], inputs["archiveSbomSha256"],
        inputs["daemonSha256"], inputs["archiveFileCount"],
    ):
        raise ValueError("Portable archive manifest differs from the exact native runtime inputs")

    _verify_closure(files, hashes)
    return files, hashes, inputs


def _verify_closure(files: dict, hashes: dict, architecture: str = "arm64") -> dict:
    closure = json.loads(files["closure.json"].read_bytes())
    if (closure["schema"], closure["status"], closure["abi"]) != (
        f"emulebb.freebsd-{architecture}-pkg-closure/1", "passed", f"FreeBSD:15:{NATIVE_CPUS[architecture]}"
    ):
        raise ValueError("Expected a verified native package closure for the selected FreeBSD CPU")
    order = []
    for item in closure["installationOrder"]:
        name = f"packages/{item['file']}"
        if name not in hashes or item["sha256"] != hashes[name] or item["sizeBytes"] != files[name].stat().st_size:
            raise ValueError(f"CIDATA package differs from its native closure entry: {name}")
        order.append(item["file"])
    if not order or len(order) != len(set(order)) or set(order) != {
        name.removeprefix("packages/") for name in hashes if name.startswith("packages/")
    } or files["install-order.txt"].read_text(encoding="ascii").splitlines() != order:
        raise ValueError("CIDATA package inventory or install order differs from the native closure")
    return closure


def _verify_native_stage(path: Path, stage: dict) -> None:
    approved = {"+MANIFEST": stage["pkgManifestSha256"]}
    for name, record in stage["files"].items():
        if re.fullmatch(r"/usr/local/(?:[A-Za-z0-9_.-]+/)*[A-Za-z0-9_.-]+", name) is None or any(
            part in {".", ".."} for part in name.split("/")
        ):
            raise ValueError("Builder stage contains an unsafe FreeBSD install path")
        approved[f"stage{name}"] = record["sha256"]
    if approved.get("stage/usr/local/libexec/emulebb-rust/emulebb-rust") != stage["daemonSha256"]:
        raise ValueError("Builder stage does not bind the FreeBSD daemon bytes")
    directories = {str(parent) for name in approved for parent in PurePosixPath(name).parents if str(parent) != "."}
    seen = set()
    with tarfile.open(path, "r|") as bundle:
        for member in bundle:
            name = member.name
            if name in seen or (not member.isdir() and member.type not in {tarfile.REGTYPE, tarfile.AREGTYPE}):
                raise ValueError("Native FreeBSD stage archive contains a duplicate or non-regular member")
            seen.add(name)
            if member.isdir() and name in directories:
                continue
            if name not in approved:
                raise ValueError("Native FreeBSD stage archive contains an unexpected member")
            with bundle.extractfile(member) as stream:
                if hashlib.file_digest(stream, "sha256").hexdigest() != approved[name]:
                    raise ValueError("Native FreeBSD stage archive differs from the approved Builder stage")
    if approved.keys() - seen:
        raise ValueError("Native FreeBSD stage archive is incomplete")


def _validate_native_inputs(directory: Path, checksum_pin: Input, runtime_inputs_sha256: str,
                            architecture: str = "arm64") -> tuple[dict, dict, dict]:
    files, hashes = _verified_files(directory, checksum_pin, runtime_inputs_sha256, NATIVE_MEMBERS)
    inputs = json.loads(files["inputs.json"].read_bytes())
    if (inputs["schema"] != f"emulebb.freebsd-{architecture}-native-runtime-inputs/1"
            or any(re.fullmatch(r"[a-f0-9]{40}", inputs[field]) is None for field in (
                "sourceSha", "toolingSha", "harnessSha", "builderSha",
            )) or re.fullmatch(SHA256, inputs["bootImageSha256"]) is None
            or any(inputs[field] != hashes[name] for name, field in NATIVE_DIGESTS.items())):
        raise ValueError("Expected exact native FreeBSD runtime inputs for the selected CPU")
    stage = json.loads(files["stage.json"].read_bytes())
    source = stage["source"]
    cpu = NATIVE_CPUS[architecture]
    machine = "x86_64" if cpu == "amd64" else cpu
    if (stage["schema"] != "emulebb.rust.freebsd-native-stage/1" or stage["sourceDirty"] is not False
            or (stage["platform"], stage["target"], stage["cpu"]) != (
                f"freebsd-{architecture}", f"{machine}-unknown-freebsd", cpu,
            )
            or any(source[repo]["commit"] != inputs[key] for repo, key in (
                ("emulebbRust", "sourceSha"), ("emulebbBuild", "builderSha"), ("emulebbTooling", "toolingSha"),
            )) or any(stage[key] != inputs[key] for key in ("channel", "version", "daemonSha256", "nativeFilename"))
            or stage["channel"] not in {"development", "nightly", "stable"}
            or re.fullmatch(r"[0-9][a-zA-Z0-9.-]{1,95}", stage["version"]) is None
            or re.fullmatch(r"emulebb-rust-[0-9][a-zA-Z0-9.]*\.pkg", stage["nativeFilename"]) is None
            or re.fullmatch(SHA256, stage["pkgManifestSha256"]) is None):
        raise ValueError("Native FreeBSD Builder stage differs from the selected runtime identities")
    _verify_native_stage(files["native-stage.tar"], stage)

    closure = _verify_closure(files, hashes, architecture)
    if (closure.get("trustedSignerFingerprint") != TRUSTED_SIGNER
            or closure.get("source") != f"https://pkg.FreeBSD.org/FreeBSD:15:{cpu}/quarterly/"
            or set(closure.get("rootPackages", ())) != NATIVE_ROOTS
            or re.fullmatch(SHA256, closure["catalogArchiveSha256"]) is None
            or re.fullmatch(SHA256, closure["catalogPayloadSha256"]) is None):
        raise ValueError("Native FreeBSD replay requires the signed quarterly package closure")
    tools = [item["file"] for item in closure["installationOrder"] if item.get("name") == "pkg"]
    if (len(tools) != 1 or tools[0] != closure["installationOrder"][0]["file"]
            or NATIVE_ROOTS - {item.get("name") for item in closure["installationOrder"]}):
        raise ValueError("The signed pkg package must lead the FreeBSD installation order")
    with tarfile.open(files[f"packages/{tools[0]}"], "r:*") as package, package.extractfile("/usr/local/sbin/pkg-static") as stream:
        if hashlib.file_digest(stream, "sha256").hexdigest() != inputs["pkgToolSha256"]:
            raise ValueError("Native FreeBSD pkg-static differs from the signed package closure")
    return files, hashes, {**inputs, "pkgManifestSha256": stage["pkgManifestSha256"]}


def _stage_native_guest_files(staged: Path, inputs: dict, architecture: str) -> dict[str, Path]:
    metadata = staged / "meta-data"
    metadata.write_text(f"instance-id: emulebb-native-{inputs['stageSha256'][:24]}\nlocal-hostname: freebsd-{architecture}-runtime\n",
                        encoding="ascii", newline="\n")
    userdata = staged / "user-data"
    userdata.write_text(
        "#cloud-config\ndisable_root: true\nssh_pwauth: false\nruncmd:\n  - |\n"
        # The x86 UEFI image selects graphics for userspace /dev/console.
        f"    exec >{'/dev/ttyu0' if architecture == 'x64' else '/dev/console'} 2>&1\n"
        "    set -eu\n"
        f"    echo EMULEBB_FREEBSD_{architecture.upper()}_RUNTIME_PROGRESS cidata\n"
        "    mkdir -p /mnt/emulebb-fixture\n"
        "    mount -t cd9660 -o ro /dev/cd0 /mnt/emulebb-fixture\n"
        "    cp /mnt/emulebb-fixture/bootstrap.sh /tmp/emulebb-native-bootstrap.sh\n"
        "    exec /bin/sh /tmp/emulebb-native-bootstrap.sh\n", encoding="ascii", newline="\n",
    )
    arguments = staged / "native-args.txt"
    arguments.write_text("\n".join(inputs[key] for key in (
        "nativeFilename", "stageSha256", "pkgManifestSha256", "pkgToolSha256",
        "sourceSha", "harnessSha", "daemonSha256",
    )) + f"\n{architecture}\n", encoding="ascii", newline="\n")
    return {"meta-data": metadata, "user-data": userdata, "native-args.txt": arguments,
            "bootstrap.sh": _GUEST_SCRIPTS / "freebsd-arm64-native-guest.sh",
            "runner.py": _GUEST_SCRIPTS / "freebsd-arm64-native-guest.py"}


def _stage_upgrade_baseline(package: Input, manifest: Input, source: Input, staged: Path) -> tuple[dict[str, Path], dict]:
    """Bind the earlier official source and exact native package to the upgrade fixture."""
    package.verify()
    source.verify()
    receipt = _pinned_document(manifest)
    origin = receipt.get("workflow", {})
    attempt = origin.get("runAttempt", "")
    caller_attempt = os.environ.get("GITHUB_RUN_ATTEMPT", "")
    same_release_run = (
        os.environ.get("GITHUB_ACTIONS") == "true"
        and origin.get("repository") == os.environ.get("GITHUB_REPOSITORY") == "emulebb/emulebb-rust"
        and origin.get("runId") == os.environ.get("GITHUB_RUN_ID")
        and re.fullmatch(r"[1-9][0-9]{0,8}", attempt) is not None
        and re.fullmatch(r"[1-9][0-9]{0,8}", caller_attempt) is not None
        and int(attempt) <= int(caller_attempt)
        and origin.get("workflowSha") == os.environ.get("GITHUB_WORKFLOW_SHA")
        and re.fullmatch(r"[0-9a-f]{40}", origin.get("workflowSha", "")) is not None
    )
    if (receipt.get("schema") != "emulebb.rust.freebsd-native-package/1" or receipt.get("sourceDirty") is not False
            or receipt.get("origin") != "github-actions"
            or (origin.get("repository") != "emulebb/emulebb-build" and not same_release_run)
            or re.fullmatch(r"[1-9][0-9]*", origin.get("runId", "")) is None
            or (receipt.get("platform"), receipt.get("target"), receipt.get("version"), receipt.get("channel")) != (
                "freebsd-x64", "x86_64-unknown-freebsd", FREEBSD_UPGRADE_BASELINE_VERSION, "nightly")
            or receipt["source"]["emulebbRust"]["commit"] != FREEBSD_UPGRADE_BASELINE_SOURCE
            or receipt.get("sha256") != package.digest or receipt.get("asset") != package.path.name
            or re.fullmatch(SHA256, receipt.get("daemonSha256", "")) is None):
        raise ValueError("FreeBSD upgrade requires the exact earlier native x64 package and manifest")
    if not 0 < source.path.stat().st_size <= 512 * 1024**2 or not 0 < package.path.stat().st_size <= 128 * 1024**2:
        raise ValueError("FreeBSD upgrade input size exceeds its bound")
    with tarfile.open(source.path, "r:") as archive:
        if archive.pax_headers.get("comment") != FREEBSD_UPGRADE_BASELINE_SOURCE:
            raise ValueError("FreeBSD upgrade source archive has a different Git revision")
        names = set()
        for item in archive:
            path = PurePosixPath(item.name)
            if (item.name in names or len(names) >= 100_000 or path.is_absolute() or ".." in path.parts
                    or not (item.isfile() or item.isdir())):
                raise ValueError("FreeBSD upgrade source archive has a duplicate, unsafe or unsupported source member")
            names.add(item.name)
        if not {"Cargo.toml", "Cargo.lock"} <= names:
            raise ValueError("FreeBSD upgrade Git archive is missing its root workspace")
    data = {"sourceSha": FREEBSD_UPGRADE_BASELINE_SOURCE, "version": FREEBSD_UPGRADE_BASELINE_VERSION,
            "packageSha256": package.digest, "manifestSha256": manifest.digest, "sourceArchiveSha256": source.digest,
            "daemonSha256": receipt["daemonSha256"], "producerWorkflow": origin}
    identity = staged / "upgrade-baseline.json"
    identity.write_text(json.dumps(data, sort_keys=True) + "\n", encoding="ascii")
    return {"upgrade-baseline.pkg": package.path, "upgrade-baseline.json": identity,
            "upgrade-source.tar": source.path, "upgrade-runner.py": _GUEST_SCRIPTS / "freebsd-native-upgrade-guest.py"}, data


def seal_replay_media(directory: Path, checksum_pin: Input, runtime_inputs_sha256: str, output: Path, *,
                      native: bool = False, architecture: str = "arm64",
                      upgrade: tuple[Input, Input, Input] | None = None) -> dict:
    """Verify, assemble and read back one local installation fixture."""
    directory = directory.resolve(strict=True)
    if upgrade is not None and (not native or architecture != "x64"):
        raise ValueError("The selected schema baseline applies to native FreeBSD x64 only")
    if native:
        files, hashes, inputs = _validate_native_inputs(directory, checksum_pin, runtime_inputs_sha256, architecture)
    else:
        files, hashes, inputs = _validate_inputs(directory, checksum_pin, runtime_inputs_sha256)
    with TemporaryDirectory(dir=output.parent, prefix="freebsd-cidata-") as scratch:
        staged = Path(scratch)
        upgrade_baseline = None
        if native:
            guest_files = _stage_native_guest_files(staged, inputs, architecture)
            if upgrade is not None:
                upgrade_files, upgrade_baseline = _stage_upgrade_baseline(*upgrade, staged)
                guest_files.update(upgrade_files)
            files.update(guest_files)
            hashes.update({name: file_sha256(path) for name, path in guest_files.items()})
        guest_checksums = staged / "sha256.txt"
        guest_checksums.write_text(
            "".join(f"{digest}  {name}\n" for name, digest in sorted(hashes.items())),
            encoding="ascii", newline="\n",
        )
        files["sha256.txt"] = guest_checksums
        hashes["sha256.txt"] = file_sha256(guest_checksums)
        iso = staged / "fixture.iso"
        # Both packages use the same FreeBSD NoCloud CIDATA disc layout.
        _assemble(iso, TARGET, files, hashes)
        iso_sha = file_sha256(iso)
        os.link(iso, output)
    if native:
        return {
            "schema": f"emulebb.rust.freebsd-{architecture}-native-replay-media/1", "target": f"freebsd-{architecture}-native",
            "status": "verified", "runtimeExecuted": False, "publicationEligible": False,
            "isoSha256": iso_sha, "runtimeInputsSha256": runtime_inputs_sha256,
            "sourceChecksumsSha256": checksum_pin.digest, "members": hashes,
            **({"upgradeBaseline": upgrade_baseline} if upgrade_baseline is not None else {}),
            **{key: inputs[key] for key in (
                "sourceSha", "harnessSha", "builderSha", "toolingSha", "bootImageSha256", "stageSha256",
                "pkgManifestSha256", "pkgToolSha256", "daemonSha256", "nativeFilename", "version", "channel",
            )},
        }
    return {
        "schema": "emulebb.rust.portable-replay-media/1", "target": TARGET, "status": "verified",
        "sourceSha": inputs["sourceSha"], "harnessSha": inputs["harnessSha"],
        "bootImageSha256": inputs["bootImageSha256"], "packageSha256": inputs["archiveSha256"],
        "manifestSha256": inputs["archiveManifestSha256"], "runtimeInputsSha256": runtime_inputs_sha256,
        "sourceChecksumsSha256": checksum_pin.digest, "isoSha256": iso_sha, "members": hashes,
        "runtimeExecuted": False, "publicationEligible": False,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--directory", required=True, type=Path, help="Staged CIDATA members including inputs.json")
    parser.add_argument("--checksums", required=True, nargs=2, metavar=("PATH", "SHA256"),
                        help="Pinned checksum list covering every staged member")
    parser.add_argument("--runtime-inputs-sha256", required=True, help="Pin for the staged inputs.json")
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--receipt", required=True, type=Path)
    parser.add_argument("--native", action="store_true", help="Seal the Builder native stage and signed package inputs")
    parser.add_argument("--architecture", choices=NATIVE_CPUS, default="arm64")
    for name in ("package", "manifest", "source"):
        parser.add_argument(f"--upgrade-baseline-{name}", nargs=2, metavar=("PATH", "SHA256"))
    args = parser.parse_args()
    output, receipt = args.output.resolve(), args.receipt.resolve()
    workspace = get_required_emule_workspace_root().resolve(strict=True)
    reports = get_workspace_output_root().resolve(strict=True)
    if (output.suffix != ".iso" or output.is_relative_to(workspace) or not receipt.is_relative_to(reports)
            or output == receipt or any(path.exists() or not path.parent.is_dir() for path in (output, receipt))):
        parser.error("Use a fresh ISO outside sources and a fresh receipt under the workspace output root")
    try:
        checksums = Input(Path(args.checksums[0]).resolve(strict=True), args.checksums[1])
        if not args.native and args.architecture != "arm64":
            parser.error("The FreeBSD portable fixture supports ARM64 only")
        upgrade_inputs = (args.upgrade_baseline_package, args.upgrade_baseline_manifest, args.upgrade_baseline_source)
        if any(upgrade_inputs) and not all(upgrade_inputs):
            parser.error("Select the exact FreeBSD baseline package, manifest and source together")
        upgrade = tuple(Input(Path(path).resolve(strict=True), digest) for path, digest in upgrade_inputs) if all(upgrade_inputs) else None
        result = seal_replay_media(args.directory, checksums, args.runtime_inputs_sha256, output,
                                   native=args.native, architecture=args.architecture, upgrade=upgrade)
        with receipt.open("x", encoding="utf-8", newline="\n") as stream:
            json.dump(result, stream, indent=2, sort_keys=True)
            stream.write("\n")
    except (OSError, KeyError, TypeError, ValueError) as error:
        parser.error(str(error))
    print(receipt)


if __name__ == "__main__":
    main()
