"""Assemble a source-bound GNU Linux replay disc from verified inputs."""

from __future__ import annotations

import argparse
from contextlib import nullcontext
import hashlib
from importlib.util import find_spec
from io import BytesIO
import json
import os
from pathlib import Path, PurePosixPath
import re
from tempfile import TemporaryDirectory

from .mechanical_guest_volume import local_media_volume, mechanical_volume_lease
from .paths import get_required_emule_workspace_root, get_workspace_output_root
from .portable_guest_replay import Input
from . import portable_i686_tools
from .rust_local_ed2k import file_sha256


GNU_TARGETS = {
    "armv7": "armv7-unknown-linux-gnueabihf",
    "riscv64": "riscv64gc-unknown-linux-gnu",
    "ppc64le": "powerpc64le-unknown-linux-gnu",
    "s390x": "s390x-unknown-linux-gnu",
    "i686": "i686-unknown-linux-gnu",
    "loong64": "loongarch64-unknown-linux-gnu",
}
_SIGNED_GNU_GUESTS = {"armv7", "riscv64", "i686", "ppc64le"}
CIDATA_TARGETS = ("ppc64le", "s390x", "i686")
CLOUD_MEMBERS = {"meta-data", "network-config", "user-data"}
REPO_ROOT = Path(__file__).resolve().parents[1]


def local_single_transfer_runner(script: bytes) -> bytes:
    """Select the local diagnostic in an already verified guest runner."""
    anchor = b'"--retained-package-sha256"'
    flag = b'"--local-portable-single-transfer"'
    if script.count(anchor) != 1 or flag in script:
        raise ValueError("Guest runner does not have one unmodified portable package smoke invocation")
    return script.replace(anchor, flag + b", " + anchor, 1)


S390X_USER_DATA = """\
#cloud-config
users: []
disable_root: true
ssh_pwauth: false
runcmd:
  - |
    printf '\\nEMULEBB_S390X_TEST_START\\n' > /dev/console
    systemctl stop serial-getty@hvc0.service serial-getty@ttysclp0.service || true
    log=/var/log/emulebb-qualification.log
    : > "$log"
    (
      set -eu
      disk=$(blkid -L CIDATA || blkid -L cidata)
      mkdir /run/emulebb-media
      mount -o ro,nodev,nosuid,noexec "$disk" /run/emulebb-media
      /usr/bin/python3 -B /run/emulebb-media/run-package.py
    ) > "$log" 2>&1 &
    runner=$!
    tail -n +1 --pid="$runner" -F "$log" > /dev/console &
    monitor=$!
    rc=0
    wait "$runner" || rc=$?
    if ! wait "$monitor"; then cat "$log" > /dev/console; fi
    printf '\\nEMULEBB_S390X_TEST_EXIT=%s\\n' "$rc" > /dev/console
    sync
    systemctl poweroff --no-block
"""
I686_IDS = {
    "rust-git.tar": "RUSTGIT.TAR", "harness-git.tar": "HARNGIT.TAR", "contract.yaml": "CONTRACT.YML",
    "package.zst": "PACKAGE.ZST", "package.json": "PACKAGE.JSN", "sbom.json": "SBOM.JSN",
    "runner.py": "RUNNER.PY", "tarfile-module.txt": "TARFILE.TXT", "posixpath-module.txt": "POSIX.TXT",
    "genericpath-module.txt": "GENERIC.TXT", "filter-proof.py": "FILTER.PY",
    "python-license.txt": "PYTHON.LIC", "inputs.json": "INPUTS.JSN",
}
I686_TOOL_TEMPLATE = "b11c32d6771392edcb7a011402d5ab503fc74560055191fe1b7a354642a3e1a9"
I686_TOOL_INPUTS = "25c2630fb036c50542897f664c722c8a5bf26f77f8eb9ccf0090bbecd1cfe42a"


def _i686_offline_tools(files: dict[str, Path], pins: dict, roots: list[Path]) -> None:
    deps = portable_i686_tools.verified_debs(pins, *roots)
    runner = files["runner.py"]
    original = runner.read_bytes()
    anchor = b"    prepare_guest(pins, work)\n"
    preflight = (b"    from runpy import run_path\n"
                 b'    require(sha(MEDIA / "offline-tools.py") == pins["mediaFiles"]["offline-tools.py"], "Offline tool setup changed")\n'
                 b'    run_path(str(MEDIA / "offline-tools.py"))["prepare_offline_tools"](MEDIA, pins)\n')
    if original.count(anchor) != 1 or preflight in original:
        raise ValueError("The retained i686 launcher needs one unmodified tool setup call")
    runner.write_bytes(original.replace(anchor, preflight + anchor, 1))
    files.update({f"debs/{path.name}": path for path in deps.values()})
    files["offline-tools.py"] = Path(portable_i686_tools.__file__)


class _HashWriter:
    """Hash an ISO member without loading a package into memory."""

    def __init__(self) -> None:
        self.digest = hashlib.sha256()

    def write(self, data: bytes) -> int:
        self.digest.update(data)
        return len(data)


def _members(target: str, pins: dict) -> dict[str, str]:
    if target == "i686":
        files = pins["mediaFiles"]
        if set(files) != I686_IDS.keys() - {"inputs.json"} or pins.get("publicationEligible") is not False:
            raise ValueError("Expected the retained nonpublishing i686 media contract")
    else:
        files = pins["files"]
        if pins.get("runtimePlatform") != target or not {
            "contract.yaml", "run-package.py", "rust-git.tar.gz", "harness-git.tar.gz",
        } <= files.keys():
            raise ValueError("Expected the retained architecture and NoCloud replay media contract")
        for name in files:
            if (re.fullmatch(r"(?:(?:release|debs)/)?[a-zA-Z0-9_.+~-]+", name) is None
                    or name.rsplit("/", 1)[-1] in {".", "..", "inputs.json", *CLOUD_MEMBERS}):
                raise ValueError("Unsupported member in the NoCloud replay media contract")
    if any(re.fullmatch(r"[a-f0-9]{64}", digest) is None for digest in files.values()):
        raise ValueError("Invalid media member SHA-256")
    return files


def _hosted_workflow() -> dict[str, str]:
    keys = {"repository": "GITHUB_REPOSITORY", "runId": "GITHUB_RUN_ID",
            "runAttempt": "GITHUB_RUN_ATTEMPT", "workflowSha": "GITHUB_WORKFLOW_SHA"}
    context = {key: os.environ.get(name, "") for key, name in keys.items()}
    if (os.environ.get("GITHUB_ACTIONS") != "true"
            or re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", context["repository"]) is None
            or any(re.fullmatch(r"[1-9][0-9]*", context[key]) is None for key in ("runId", "runAttempt"))
            or re.fullmatch(r"[0-9a-f]{40}", context["workflowSha"]) is None):
        raise ValueError("Hosted portable media requires the current GitHub Actions run context")
    return context


def _gnu_guest_workflow(target: str, source: str) -> tuple[dict[str, str], str]:
    """Select the hosted caller and channel independently of the downloaded package."""
    workflow = _hosted_workflow()
    branch = os.environ.get("GITHUB_REF_NAME")
    event_path = os.environ.get("GITHUB_EVENT_PATH")
    if (target not in _SIGNED_GNU_GUESTS or not event_path or not branch
            or os.environ.get("GITHUB_EVENT_NAME") != "workflow_dispatch" or os.environ.get("GITHUB_REF_TYPE") != "branch"
            or os.environ.get("GITHUB_REF") != f"refs/heads/{branch}" or os.environ.get("GITHUB_SHA") != workflow["workflowSha"]):
        raise ValueError("Hosted GNU replay requires an exact branch workflow dispatch")
    event = json.loads(Path(event_path).read_bytes())
    inputs = event.get("inputs")
    if not isinstance(inputs, dict):
        raise ValueError("Hosted GNU replay requires the caller's dispatch inputs")
    repository = workflow["repository"]
    ref = os.environ.get("GITHUB_WORKFLOW_REF")
    if repository == "emulebb/emulebb-build":
        default_branch = event.get("repository", {}).get("default_branch")
        if (not default_branch or branch in {"main", default_branch} or inputs.get("gnu_port_preflight") != f"{target}-runtime"
                or ref != f"{repository}/.github/workflows/rust-distribution-candidates.yml@refs/heads/{branch}"):
            raise ValueError("Hosted GNU scratch requires the exact noncanonical Builder diagnostic")
        return workflow, "nightly"
    version = os.environ.get("RELEASE_VERSION", "")
    rehearsal = inputs.get("stable_rehearsal") == "true"
    tag = inputs.get("publish_stable", "")
    if (repository != "emulebb/emulebb-rust" or ref != f"{repository}/.github/workflows/release.yml@refs/heads/{branch}"
            or not hosted_release_version(version, "stable", source, workflow) or inputs.get("ref") != source
            or inputs.get("platform_profile") != "full" or inputs.get(f"gnu_{target}") != "true"
            or os.environ.get("GNU_RUNTIME_PORT") != target or os.environ.get("GNU_RUNTIME_TARGET") != GNU_TARGETS[target]
            or (rehearsal and tag) or (not rehearsal and (branch != "main" or tag != f"rust-v{version}"))):
        raise ValueError("Hosted GNU replay requires this target on the exact full Rust Stable dispatch")
    return workflow, "stable"


def _archive(target: str, package: Input, manifest_sha: str, source: str,
             hosted_workflow: dict[str, str] | None = None, channel: str = "nightly",
             *, signed_gnu_guest: bool = False) -> tuple[dict, Input, Input]:
    manifest = Input.read([str(package.path) + ".manifest.json", manifest_sha])
    data = json.loads(manifest.path.read_bytes())
    version = data["version"]
    name = f"emulebb-rust-v{version}-linux-{target}-gnu.tar.zst"
    sbom_name = name.removesuffix(".tar.zst") + ".sbom.spdx.json"
    if (
        re.fullmatch(r"[0-9][a-zA-Z0-9.+-]*", version) is None
        or (package.path.name, data["asset"], data["target"], data["platform"], data["source"]["emulebbRust"]["commit"],
            data["sha256"], data["sbom"])
        != (name, name, GNU_TARGETS[target], f"linux-{target}-gnu", source, package.digest, sbom_name)
        or data.get("schema") != "emulebb.rust.package/2" or data.get("sourceDirty") is not False
    ):
        raise ValueError("Replay package differs from the exact clean archive identity")
    if hosted_workflow is None:
        if (data.get("origin"), data.get("channel")) != ("local-development", "development"):
            raise ValueError("Replay package must have a local development origin and channel")
    else:
        allowed = target in {"s390x", "loong64"}
        if signed_gnu_guest and target in _SIGNED_GNU_GUESTS:
            # WHY: Local replay can inspect a retained Builder diagnostic. Stable
            # must use the archive produced by this exact Rust workflow attempt.
            if channel == "stable":
                allowed = (version == os.environ.get("RELEASE_VERSION")
                           and _gnu_guest_workflow(target, source) == (hosted_workflow, channel))
            else:
                allowed = (channel == "nightly" and hosted_workflow.get("repository") == "emulebb/emulebb-build"
                           and (os.environ.get("GITHUB_ACTIONS") != "true" or hosted_workflow == _hosted_workflow()))
        if (not allowed
                or data.get("origin") != "github-actions" or data.get("channel") != channel
                or data.get("workflow") != hosted_workflow
                or not hosted_release_version(version, channel, source, hosted_workflow)):
            raise ValueError("Hosted replay requires the exact release archive from this workflow run and attempt")
    return data, manifest, Input.read([str(package.path.with_name(sbom_name)), data["sbomSha256"]])


def hosted_release_version(version: str, channel: str, source: str, workflow: dict[str, str]) -> bool:
    """Bind portable guest inputs to the independently selected release channel."""
    if channel == "stable":
        return (re.fullmatch(r"(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*)){2}", version) is not None
                and workflow.get("repository") == "emulebb/emulebb-rust" and workflow.get("workflowSha") == source)
    match = re.fullmatch(r"\d+\.\d+\.\d+(?:-(?:beta|rc)\.\d+)?[.-]nightly\.\d{8}\.g([0-9a-f]{7,40})", version)
    return channel == "nightly" and match is not None and source.startswith(match[1])


def _s390x_template(debs: Path, contract: Input, directory: Path) -> dict[str, Path]:
    """Generate IBM Z NoCloud metadata and verify the native Ubuntu tool closure."""
    manifest = json.loads((REPO_ROOT / "manifests/portable-s390x-tools.json").read_bytes())
    expected = {name: data["sha256"] for name, data in manifest["debs"].items()}
    if {path.name for path in debs.glob("*.deb")} != expected.keys():
        raise ValueError("IBM Z media requires the exact native Ubuntu tool closure")
    files = {f"debs/{name}": Input.read([str(debs / name), digest]).path for name, digest in expected.items()}
    files.update({"contract.yaml": contract.path, "run-package.py": REPO_ROOT / "scripts/portable-s390x-guest.py"})
    for name, content in {"user-data": S390X_USER_DATA, "network-config": "version: 2\nethernets: {}\n",
                          "meta-data": "instance-id: emulebb-s390x\nlocal-hostname: isolated-port-proof\n"}.items():
        path = directory / name
        path.write_text(content, encoding="utf-8", newline="\n")
        files[name] = path
    return files


def _extract_template(
    image_path: Path, target: str, pins: dict, inputs: bytes, directory: Path,
) -> dict[str, Path]:
    from pycdlib import PyCdlib

    hashes = _members(target, pins)
    disc = PyCdlib()
    disc.open(str(image_path))
    files = {}
    try:
        prior_inputs = BytesIO()
        disc.get_file_from_iso_fp(prior_inputs, rr_path="/inputs.json")
        if prior_inputs.getvalue() != inputs:
            raise ValueError("Template disc and retained inputs receipt differ")
        names = hashes.keys() | (CLOUD_MEMBERS if target != "i686" else set())
        for name in sorted(names):
            path = directory / name
            path.parent.mkdir(exist_ok=True)
            with path.open("xb") as output:
                disc.get_file_from_iso_fp(output, rr_path="/" + name)
            if name in hashes and file_sha256(path) != hashes[name]:
                raise ValueError(f"Template disc member does not match its receipt: {name}")
            files[name] = path
    finally:
        disc.close()
    return files


def _rebind(
    target: str, files: dict[str, Path], pins: dict, package: Input, manifest: Input, sbom: Input,
    rust_git: Input, harness_git: Input, *, source: str, harness: str, archive: dict, directory: Path,
) -> dict[str, str]:
    updated = {**pins, "sourceSha": source, "harnessSha": harness, "version": archive["version"],
               "channel": archive["channel"], "packageSha256": package.digest}
    if target == "i686":
        files.update({"package.zst": package.path, "package.json": manifest.path, "sbom.json": sbom.path,
                      "rust-git.tar": rust_git.path, "harness-git.tar": harness_git.path})
        updated.update(manifestSha256=manifest.digest, sbomSha256=sbom.digest,
                       toolingSha=archive["source"]["emulebbTooling"]["commit"],
                       releaseFiles={"package.zst": package.path.name, "package.json": manifest.path.name,
                                     "sbom.json": sbom.path.name})
        inventory = "mediaFiles"
    else:
        for name in list(files):
            if name.startswith("release/"):
                del files[name]
        files.update({f"release/{item.path.name}": item.path for item in (package, manifest, sbom)})
        files.update({"rust-git.tar.gz": rust_git.path, "harness-git.tar.gz": harness_git.path})
        updated["packageManifestSha256"] = manifest.digest
        # Cloud-init must distinguish the refreshed package and source from an earlier replay.
        meta = files["meta-data"]
        contents = meta.read_bytes()
        instance_id = f"instance-id: emulebb-{target}-{source[:12]}-{package.digest[:12]}".encode("ascii")
        contents, replaced = re.subn(rb"(?m)^instance-id:[^\r\n]*", instance_id, contents)
        if replaced != 1:
            raise ValueError("Template NoCloud metadata must contain one instance identifier")
        meta.write_bytes(contents)
        inventory = "files"
    hashes = {name: file_sha256(path) for name, path in files.items()}
    if target == "i686" and "offline-tools.py" in files and any(
        hashes[f"debs/{row['file']}"] != row["sha256"] for row in pins["nativeTools"]
    ):
        raise ValueError("A retained i686 tool package changed during media staging")
    updated[inventory] = {name: digest for name, digest in hashes.items() if name not in CLOUD_MEMBERS}
    inputs_file = directory / "inputs.json"
    inputs_file.write_text(json.dumps(updated, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    files["inputs.json"] = inputs_file
    hashes["inputs.json"] = file_sha256(inputs_file)
    return hashes


def _assemble(
    path: Path, target: str, files: dict[str, Path], hashes: dict[str, str], *, volume: str | None = None,
) -> None:
    from pycdlib import PyCdlib

    disc = PyCdlib()
    use_joliet = target in {"i686", "freebsd-arm64"}
    joliet = {"joliet": 3} if use_joliet else {}
    label = volume or ("EMULEI686" if target == "i686" else "CIDATA")
    disc.new(rock_ridge="1.09", vol_ident=label, **joliet)
    try:
        root = PurePosixPath(".")
        directories = {parent for name in files for parent in PurePosixPath(name).parents if parent != root}
        iso_directories = {root: ""}
        for index, directory in enumerate(sorted(directories)):
            primary = directory.name.upper() if directory.parent == root else f"D{index:07d}"
            iso_path = f"{iso_directories[directory.parent]}/{primary}"
            options = {"joliet_path": "/" + directory.as_posix()} if use_joliet else {}
            disc.add_directory(iso_path=iso_path, rr_name=directory.name, **options)
            iso_directories[directory] = iso_path
        for index, (name, source) in enumerate(sorted(files.items())):
            relative = PurePosixPath(name)
            if target == "i686":
                if name == "offline-tools.py":
                    primary = "OFFLINE.PY"
                elif relative.parent == PurePosixPath("debs"):
                    primary = f"D{index:07d}.DEB"
                else:
                    primary = I686_IDS[name]
            else:
                primary = f"F{index:07d}.BIN"
            iso_path = f"{iso_directories[relative.parent]}/{primary};1"
            options = {"joliet_path": "/" + name} if use_joliet else {}
            disc.add_file(str(source), iso_path=iso_path, rr_name=relative.name, **options)
        with path.open("xb") as stream:
            disc.write_fp(stream)
    finally:
        disc.close()
    disc.open(str(path))
    try:
        for name, expected in hashes.items():
            readback = _HashWriter()
            disc.get_file_from_iso_fp(readback, rr_path="/" + name)
            if readback.digest.hexdigest() != expected:
                raise ValueError(f"Generated disc member does not match the sealed input: {name}")
    finally:
        disc.close()


def _local_cidata_volume(args: argparse.Namespace, output: Path, workspace: Path, reports: Path) -> Path:
    """Keep a local diagnostic ISO and its staging on the selected leased disk."""
    if find_spec("pycdlib") is None:
        raise ValueError("Local CIDATA media requires the workspace's pinned pycdlib package")
    package = Path(args.package[0]).resolve(strict=True)
    sidecars = [package.with_name(package.name + ".manifest.json"),
                package.with_name(package.name.removesuffix(".tar.zst") + ".sbom.spdx.json")]
    inputs = [Path(item[0]) for item in (
        args.package, args.rust_git, args.harness_git, args.template, args.template_inputs, args.contract,
    )]
    return local_media_volume(output, workspace, reports, [*inputs, *sidecars, *(args.i686_native_tools or ())])


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("target", choices=CIDATA_TARGETS)
    for flag in ("package", "rust-git", "harness-git"):
        parser.add_argument(f"--{flag}", nargs=2, metavar=("PATH", "SHA256"), required=True)
    for flag in ("template", "template-inputs", "contract"):
        parser.add_argument(f"--{flag}", nargs=2, metavar=("PATH", "SHA256"))
    parser.add_argument("--native-debs", type=Path, help="Pinned Ubuntu tool closure for the checked-in IBM Z template")
    parser.add_argument("--i686-native-tools", type=Path, nargs=2, metavar=("ARCHIVES", "PERL_SUPPLEMENT"),
                        help="Retained signed Bookworm i386 archives for a local single-transfer replay")
    parser.add_argument("--hosted-run", action="store_true", help="Require provenance from this exact GitHub Actions attempt")
    parser.add_argument("--local-single-transfer", action="store_true",
                        help="Select the nonpublishing restart diagnostic on PPC64LE or i686")
    parser.add_argument("--channel", choices=("nightly", "stable"), default="nightly", help="Expected hosted release channel")
    parser.add_argument("--manifest-sha256", required=True)
    parser.add_argument("--source-sha", required=True)
    parser.add_argument("--harness-sha", required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--receipt", type=Path, required=True)
    args = parser.parse_args()
    if any(re.fullmatch(r"[a-f0-9]{40}", revision) is None for revision in (args.source_sha, args.harness_sha)):
        parser.error("Provide the exact Rust and Harness commits")
    if args.local_single_transfer and (
        args.target not in {"ppc64le", "i686"} or args.hosted_run or not args.contract
        or os.environ.get("GITHUB_ACTIONS") == "true"
    ):
        parser.error("The single-transfer diagnostic requires local PPC64LE or i686 and the exact contract")
    if args.i686_native_tools and (args.target != "i686" or not args.local_single_transfer or not args.template
            or not args.template_inputs or args.template[1] != I686_TOOL_TEMPLATE or args.template_inputs[1] != I686_TOOL_INPUTS):
        parser.error("Offline i686 tools require the local single-transfer replay and its exact retained tool template")
    fresh_s390x = args.target == "s390x" and args.native_debs is not None and args.contract is not None
    retained = args.template is not None and args.template_inputs is not None
    if fresh_s390x:
        if args.template or args.template_inputs:
            parser.error("Use either the checked-in IBM Z fixture or a retained template")
    elif not retained or args.native_debs or (args.contract and not args.local_single_transfer) or args.hosted_run:
        parser.error("Provide the pinned retained template and its inputs, or the IBM Z native DEBs and pinned contract")
    output, receipt = args.output.resolve(), args.receipt.resolve()
    workspace = get_required_emule_workspace_root().resolve(strict=True)
    reports = get_workspace_output_root().resolve(strict=True)
    if (output.suffix != ".iso" or output.is_relative_to(workspace) or not receipt.is_relative_to(reports)
            or output == receipt or any(path.exists() or not path.parent.is_dir() for path in (output, receipt))):
        parser.error("Use a fresh ISO outside sources and a fresh receipt under the workspace output root")
    if args.channel == "stable" and not args.hosted_run:
        parser.error("Stable portable replay requires the exact hosted release workflow")
    try:
        volume = _local_cidata_volume(args, output, workspace, reports) if args.local_single_transfer else None
        with mechanical_volume_lease(volume) if volume is not None else nullcontext():
            _prepare_media(args, output, receipt, fresh_s390x)
    except (OSError, RuntimeError, ValueError) as error:
        if not args.local_single_transfer:
            raise
        parser.error(str(error))
    print(receipt)


def _prepare_media(args: argparse.Namespace, output: Path, receipt: Path, fresh_s390x: bool) -> None:
    package, rust_git, harness_git = Input.read(args.package), Input.read(args.rust_git), Input.read(args.harness_git)
    workflow = _hosted_workflow() if args.hosted_run else None
    archive, manifest, sbom = _archive(args.target, package, args.manifest_sha256, args.source_sha, workflow, args.channel)
    with TemporaryDirectory(dir=output.parent, prefix="portable-replay-") as scratch:
        directory = Path(scratch)
        if fresh_s390x:
            files = _s390x_template(args.native_debs, Input.read(args.contract), directory)
            pins = {"runtimePlatform": "s390x"}
            template_identity = {"template": "tracked-s390x", "packageOrigin": archive["origin"],
                                 "packageWorkflow": archive.get("workflow")}
        else:
            template, template_inputs = Input.read(args.template), Input.read(args.template_inputs)
            inputs = template_inputs.path.read_bytes()
            pins = json.loads(inputs)
            files = _extract_template(template.path, args.target, pins, inputs, directory)
            template_identity = {"templateSha256": template.digest}
        if args.local_single_transfer:
            launcher = files["runner.py" if args.target == "i686" else "run-package.py"]
            launcher.write_bytes(local_single_transfer_runner(launcher.read_bytes()))
            contract = Input.read(args.contract)
            files["contract.yaml"] = contract.path
            pins.update(toolingSha=archive["source"]["emulebbTooling"]["commit"], openApiSha256=contract.digest)
            template_identity.update(smokeScope="single-transfer", openApiSha256=contract.digest)
        if args.i686_native_tools:
            _i686_offline_tools(files, pins, args.i686_native_tools)
            template_identity["offlineTools"] = "debian-bookworm-i386"
        hashes = _rebind(args.target, files, pins, package, manifest, sbom, rust_git, harness_git,
                         source=args.source_sha, harness=args.harness_sha, archive=archive, directory=directory)
        staged = directory / "fixture.iso"
        _assemble(staged, args.target, files, hashes)
        iso_sha = file_sha256(staged)
        os.link(staged, output)
    with receipt.open("x", encoding="utf-8", newline="\n") as stream:
        json.dump({"schema": "emulebb.rust.portable-replay-media/1", "target": args.target, "status": "verified",
                   "sourceSha": args.source_sha, "harnessSha": args.harness_sha, "packageSha256": package.digest,
                   "manifestSha256": manifest.digest, **template_identity, "isoSha256": iso_sha,
                   "members": hashes, "runtimeExecuted": False, "publicationEligible": False},
                  stream, indent=2, sort_keys=True)
        stream.write("\n")


if __name__ == "__main__":
    main()
