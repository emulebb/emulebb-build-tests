"""Admit exact application inputs for offline BSD builds."""

import hashlib
import json
from pathlib import Path
import re
import subprocess

from .portable_guest_replay import Input, _pinned_document


SOURCE_MEDIA_NAMES = ("builder.tar", "source-bundle.tar.gz", "source-bundle.json")


def admit_bsd_upgrade(pin: Input, platform: str, output: Path) -> tuple[dict[str, Input], dict]:
    """Select the exact earlier native package and checkout from owned workspace output."""
    baseline = _pinned_document(pin)
    filename = baseline.get("file")
    if (platform not in {"openbsd-x64", "netbsd-x64", "dragonfly-x64"}
            or baseline.get("schema") != "emulebb.rust.bsd-native-upgrade-baseline/1"
            or baseline.get("platform") != platform or baseline.get("profileSchema") != 147
            or not isinstance(filename, str)
            or re.fullmatch(r"emulebb-rust-[0-9][0-9A-Za-z.]*\.(?:pkg|tgz)", filename) is None
            or re.fullmatch(r"[a-f0-9]{40}", str(baseline.get("sourceSha"))) is None
            or re.fullmatch(r"[a-f0-9]{64}", str(baseline.get("daemonSha256"))) is None):
        raise ValueError("Native BSD upgrade requires the selected earlier exact x64 schema-147 package")
    files = {"upgrade-baseline.json": pin}
    for name, field, limit in ((filename, "packageSha256", 128 * 1024**2),
                               ("upgrade-rust.tar", "sourceArchiveSha256", 512 * 1024**2)):
        path = pin.path.with_name(name)
        if (not path.is_file() or path.is_symlink() or not 0 < path.stat().st_size <= limit
                or re.fullmatch(r"[a-f0-9]{64}", str(baseline.get(field))) is None):
            raise ValueError("Native BSD baseline file is missing or exceeds its size or digest limits")
        files[name] = Input.read([str(path), baseline[field]])
    if any(not item.path.is_relative_to(output) for item in files.values()):
        raise ValueError("Native BSD upgrade inputs must be stored in workspace output")
    return files, {"sourceSha": baseline["sourceSha"], "packageSha256": baseline["packageSha256"]}


def archive_bsd_runtime_harness(output: Path) -> Input:
    """Freeze the exact selected Harness without its Git metadata or local reports."""
    root = Path(__file__).resolve().parents[1]
    subprocess.run(
        ["git", "-C", str(root), "archive", "--format=tar", f"--output={output}", "HEAD",
         "emule_test_harness", "scripts/bsd-native-package-guest.py", "scripts/bsd-native-upgrade-guest.py",
         "scripts/smoke-rust-release-package.py"],
        check=True, timeout=60,
    )
    with output.open("rb") as stream:
        return Input(output, hashlib.file_digest(stream, "sha256").hexdigest())


def admit_bsd_source(pins: dict[str, Input]) -> dict:
    manifest = pins["source-bundle.json"]
    limit = 32 * 1024**2
    with manifest.path.open("rb") as stream:
        raw = stream.read(limit + 1)
    if len(raw) > limit or hashlib.sha256(raw).hexdigest() != manifest.digest:
        raise ValueError("BSD source manifest differs from its pin or exceeds its size limit")
    selection = json.loads(raw)
    try:
        digest = selection["bundle"]["sha256"]
        revision = selection["source"]["emulebbRust"]["commit"]
        version = selection["version"]
    except (KeyError, TypeError) as error:
        raise ValueError("BSD source manifest is missing its exact source identity") from error
    if (selection.get("schema") != "emulebb.rust.bsd-source-bundle/1" or selection.get("status") != "passed"
            or selection.get("sourceDirty") is not False or digest != pins["source-bundle.tar.gz"].digest
            or not isinstance(revision, str) or re.fullmatch(r"[a-f0-9]{40}", revision) is None
            or not isinstance(version, str) or re.fullmatch(r"[0-9][a-zA-Z0-9.-]{1,95}", version) is None):
        raise ValueError("BSD source bundle differs from the admitted exact-source manifest")
    return {"sourceRevision": revision, "version": version, "sourceBundleSha256": digest,
            "builderArchiveSha256": pins["builder.tar"].digest}
