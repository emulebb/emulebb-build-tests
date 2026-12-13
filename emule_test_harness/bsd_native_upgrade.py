"""Exercise native package replacement with the existing unprivileged upgrade smoke."""

from __future__ import annotations

from collections.abc import Callable
from contextlib import redirect_stdout
from dataclasses import dataclass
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
from tempfile import TemporaryDirectory


@dataclass(frozen=True)
class NativeUpgrade:
    installed: Path
    candidate: Path
    previous: Path
    candidate_daemon_sha256: str
    baseline: dict
    identity: dict
    fixture: Path
    harness_script: Path
    rust_source: Path
    previous_source: Path
    uid: int
    gid: int
    p2p_ip: str | None = None
    candidate_install_name: str | None = None


def _sha256(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def _failure_reason(error: Exception) -> str:
    from .rust_local_ed2k import RustRestFailure, WaitDeadlineExceeded

    if isinstance(error, RustRestFailure) and 400 <= error.status <= 599:
        context = error.safe_failure["coreContext"]
        return f"http-{error.status}-{context}" if context != "unrecognized" else f"http-{error.status}"
    if isinstance(error, (TimeoutError, WaitDeadlineExceeded, subprocess.TimeoutExpired)):
        return "deadline"
    if isinstance(error, subprocess.CalledProcessError):
        return "command"
    if isinstance(error, OSError):
        return "os"
    if str(error).startswith("packaged daemon exited "):
        return "daemon-exit"
    if str(error).startswith(("Packaged REST", "Packaged CLI")):
        return "app-identity"
    return "fixture"


def _smoke(channel: socket.socket, inputs: NativeUpgrade, previous: Path, candidate: Path,
           stage: Callable[[str], None]) -> None:
    os.setgroups([])
    os.setgid(inputs.gid)
    os.setuid(inputs.uid)
    daemon = inputs.installed / "emulebb-rust"

    def replace_program(package: Path, root: Path) -> Path:
        if root == inputs.fixture / "seeder" and package == candidate and not root.exists():
            root.mkdir()
            shutil.copy2(daemon, root / daemon.name)
            shutil.copytree(inputs.installed / "webui", root / "webui")
            return root / daemon.name
        if root != inputs.fixture / "receiver" or package not in {previous, candidate}:
            raise RuntimeError("Unexpected native BSD upgrade fixture transition")
        root.mkdir(exist_ok=True)
        channel.sendall(b"O" if package == previous else b"N")
        if channel.recv(1) != b"K":
            raise RuntimeError("The package manager did not complete the requested replacement")
        return daemon

    with redirect_stdout(sys.stderr):
        smoke = run_path(str(inputs.harness_script))
        result = smoke["_smoke_portable_upgrade"](
            candidate, inputs.fixture, rust_repo=inputs.rust_source, expected_identity=inputs.identity,
            old_package=previous, old_sha256=inputs.baseline["packageSha256"],
            old_source=inputs.previous_source, old_revision=inputs.baseline["sourceSha"],
            replace_program=replace_program, record_stage=stage, p2p_ip=inputs.p2p_ip,
        )
    with (inputs.fixture / "upgrade.json").open("x", encoding="utf-8") as output:
        json.dump(result, output, separators=(",", ":"))


def prove_native_upgrade(inputs: NativeUpgrade, install: Callable[[Path], None], *,
                         stage: Callable[[str], None]) -> dict:
    """Permit the smoke process to request the four exact, ordered package replacements."""
    stage("package-authority")
    daemon = inputs.installed / "emulebb-rust"
    candidate_hash = _sha256(inputs.candidate)
    previous_hash = inputs.baseline["packageSha256"]
    if _sha256(inputs.previous) != previous_hash or _sha256(daemon) != inputs.candidate_daemon_sha256:
        raise RuntimeError("Native BSD upgrade did not receive the selected installed daemon and baseline package")
    inputs.fixture.mkdir(mode=0o700)
    os.chown(inputs.fixture, inputs.uid, inputs.gid)
    with TemporaryDirectory(prefix="emulebb-bsd-upgrade-") as temporary:
        # Keep both exact package paths outside the test user's writable profile and scratch directories.
        owned = Path(temporary)
        owned.chmod(0o755)
        previous = owned / inputs.previous.name
        candidate = owned / (inputs.candidate_install_name or inputs.candidate.name)
        if candidate.parent != owned:
            raise RuntimeError("Native BSD package install name must be a basename")
        for original, target, digest in ((inputs.previous, previous, previous_hash),
                                         (inputs.candidate, candidate, candidate_hash)):
            with target.open("xb") as output, original.open("rb") as source:
                shutil.copyfileobj(source, output)
            target.chmod(0o444)
            if _sha256(target) != digest:
                raise RuntimeError("Native BSD package changed during upgrade staging")

        parent, child = socket.socketpair()
        with parent, child:
            worker = os.fork()
            if worker == 0:
                parent.close()
                status = 1
                try:
                    _smoke(child, inputs, previous, candidate, stage)
                    status = 0
                except Exception as error:
                    print(f"EMULEBB_BSD_RUNTIME_UPGRADE_FAILURE {_failure_reason(error)}", file=sys.stderr, flush=True)
                    print(f"BSD unprivileged upgrade: {type(error).__name__}: {error}", file=sys.stderr, flush=True)
                finally:
                    child.close()
                    os._exit(status)
            child.close()
            parent.settimeout(300)
            replacements = (
                (b"O", previous, inputs.baseline["daemonSha256"]), (b"N", candidate, inputs.candidate_daemon_sha256),
                (b"O", previous, inputs.baseline["daemonSha256"]), (b"N", candidate, inputs.candidate_daemon_sha256),
            )
            try:
                for number, (phase, package, daemon_hash) in enumerate(replacements):
                    if parent.recv(1) != phase:
                        raise RuntimeError("Native BSD upgrade package transition arrived out of order")
                    if number == 2:
                        stage("rollback-pkg-add")
                    install(package)
                    if number == 2:
                        stage("rollback-pkg-check")
                    else:
                        stage("installed-daemon-identity")
                    if _sha256(daemon) != daemon_hash:
                        raise RuntimeError("The package manager did not install the exact requested daemon")
                    parent.sendall(b"K")
                if parent.recv(1):
                    raise RuntimeError("Native BSD upgrade requested an extra package change")
            except BaseException:
                try:
                    os.kill(worker, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                os.waitpid(worker, 0)
                raise
            if os.waitstatus_to_exitcode(os.waitpid(worker, 0)[1]) != 0:
                raise RuntimeError("Native BSD upgrade fixture failed")

    report = json.loads((inputs.fixture / "upgrade.json").read_bytes())
    if (report.get("status") != "passed" or report["upgrade"]["baseline"]["sourceRevision"] != inputs.baseline["sourceSha"]
            or report["upgrade"]["baseline"]["version"] != inputs.baseline["version"]):
        raise RuntimeError("Native package replacement did not prove the pinned baseline")
    return {**report, "packageReplaceCount": len(replacements), "candidatePackageSha256": candidate_hash}
