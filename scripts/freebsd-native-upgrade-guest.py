"""Exercise native pkg replacement while the upgrade fixture runs unprivileged."""

from __future__ import annotations

from contextlib import redirect_stdout
import hashlib
import json
import os
from pathlib import Path
from runpy import run_path
import shutil
import signal
import socket
import subprocess
import sys


_INSTALLED = Path("/usr/local/libexec/emulebb-rust")
_PROGRAM = "emulebb-rust"
_UID, _GID = 1234, 1235
_MARKER = "EMULEBB_FREEBSD_X64_RUNTIME_UPGRADE_STEP"


def _stage(name: str) -> None:
    print(f"{_MARKER} {name}", file=sys.stderr, flush=True)


def _sha256(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def _worker(channel: socket.socket, media: Path, work: Path, installed_inputs: dict, baseline: dict,
            candidate: Path, fixture: Path) -> None:
    os.setgroups([])
    os.setgid(_GID)
    os.setuid(_UID)
    os.environ["EMULEBB_REST_OPENAPI_CONTRACT_PATH"] = str(media / "contract.yaml")
    previous = media / "upgrade-baseline.pkg"
    def replace_program(package: Path, root: Path) -> Path:
        if root == fixture / "seeder" and package == candidate and not root.exists():
            root.mkdir()
            shutil.copy2(_INSTALLED / _PROGRAM, root / _PROGRAM)
            shutil.copytree(_INSTALLED / "webui", root / "webui")
            return root / _PROGRAM
        if root != fixture / "receiver" or package not in {previous, candidate}:
            raise RuntimeError("Unexpected native FreeBSD upgrade fixture transition")
        root.mkdir(exist_ok=True)
        channel.sendall(b"O" if package == previous else b"N")
        if channel.recv(1) != b"K":
            raise RuntimeError("FreeBSD package manager did not complete the requested replacement")
        return _INSTALLED / _PROGRAM

    with redirect_stdout(sys.stderr):
        harness = run_path(str(work / "harness/scripts/smoke-rust-release-package.py"))
        result = harness["_smoke_portable_upgrade"](
            candidate, fixture, rust_repo=work / "rust", expected_identity={
                "version": installed_inputs["version"], "build": "release", "platform": "x64",
                "channel": installed_inputs["channel"], "sourceRevision": installed_inputs["sourceSha"],
            }, old_package=previous, old_sha256=baseline["packageSha256"], old_source=work / "upgrade-source",
            old_revision=baseline["sourceSha"], replace_program=replace_program, record_stage=_stage,
        )
    with (fixture / "upgrade.json").open("x", encoding="utf-8") as stream:
        json.dump(result, stream, separators=(",", ":"))


def prove_upgrade(media: Path, work: Path, candidate: Path) -> dict:
    """Allow the unprivileged fixture to request only the four expected package replacements."""
    _stage("package-authority")
    installed_inputs = json.loads((media / "inputs.json").read_bytes())
    baseline = json.loads((media / "upgrade-baseline.json").read_bytes())
    previous = media / "upgrade-baseline.pkg"
    if (_sha256(previous) != baseline["packageSha256"] or not candidate.is_file()
            or _sha256(_INSTALLED / _PROGRAM) != installed_inputs["daemonSha256"]):
        raise RuntimeError("FreeBSD upgrade does not have the independently selected package pair")
    fixture = work / "profiles" / "native-package-upgrade"
    fixture.mkdir(mode=0o700)
    os.chown(fixture, _UID, _GID)
    parent, child = socket.socketpair()
    with parent, child:
        worker = os.fork()
        if worker == 0:
            parent.close()
            status = 1
            try:
                _worker(child, media, work, installed_inputs, baseline, candidate, fixture)
                status = 0
            except Exception as error:
                print(f"FreeBSD unprivileged upgrade: {type(error).__name__}: {error}", file=sys.stderr, flush=True)
            finally:
                child.close()
                os._exit(status)
        child.close()
        parent.settimeout(300)
        pkg = [str(work / "pkg-static"), "-C", str(work / "offline-pkg.conf")]
        env = {**os.environ, "ASSUME_ALWAYS_YES": "yes"}
        replacements = (
            (b"O", previous, baseline["daemonSha256"]), (b"N", candidate, installed_inputs["daemonSha256"]),
            (b"O", previous, baseline["daemonSha256"]), (b"N", candidate, installed_inputs["daemonSha256"]),
        )
        try:
            for number, (phase, asset, daemon_hash) in enumerate(replacements):
                if parent.recv(1) != phase:
                    raise RuntimeError("FreeBSD upgrade package transition arrived out of order")
                if number == 2:
                    _stage("rollback-pkg-add")
                subprocess.run([*pkg, "add", "-fq", str(asset)], env=env, check=True, timeout=120,
                               stdout=sys.stderr)
                if number == 2:
                    _stage("rollback-pkg-check")
                subprocess.run([*pkg, "check", "-s", _PROGRAM], env=env, check=True, timeout=60, stdout=sys.stderr)
                if _sha256(_INSTALLED / _PROGRAM) != daemon_hash:
                    raise RuntimeError("FreeBSD pkg did not install the exact requested executable")
                parent.sendall(b"K")
            if parent.recv(1):
                raise RuntimeError("FreeBSD upgrade requested an extra package change")
        except BaseException:
            try:
                os.kill(worker, signal.SIGKILL)
            except ProcessLookupError:
                pass
            os.waitpid(worker, 0)
            raise
        if os.waitstatus_to_exitcode(os.waitpid(worker, 0)[1]) != 0:
            raise RuntimeError("FreeBSD native upgrade fixture failed")
    report = json.loads((fixture / "upgrade.json").read_bytes())
    if (report.get("status") != "passed" or report["upgrade"]["baseline"]["sourceRevision"] != baseline["sourceSha"]
            or report["upgrade"]["baseline"]["version"] != baseline["version"]):
        raise RuntimeError("FreeBSD native package replacement did not prove the pinned baseline")
    return {"schema": "emulebb.freebsd.native-profile-upgrade/1", "status": "passed", "packageManager": "pkg",
            "packageReplaceCount": len(replacements), "candidatePackageSha256": _sha256(candidate), **report}


if __name__ == "__main__":
    print(json.dumps(prove_upgrade(*(Path(arg) for arg in sys.argv[1:])), separators=(",", ":")))
