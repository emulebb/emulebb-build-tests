"""Run the maintained package smoke against an installed FreeBSD daemon."""

from __future__ import annotations

from contextlib import redirect_stdout
import json
import os
from pathlib import Path
from runpy import run_path
import subprocess
import sys
from urllib.error import URLError


def _transfer_failure(error: Exception, harness: dict) -> str:
    """Summarize the last observed reads without exposing peer URLs, file names or notes."""
    info = getattr(error, "package_smoke_diagnostics", {})
    last = info.get("lastRead") or {}
    endpoint = {"/status": "status", "/downloads?view=all&limit=100": "downloads"}.get(last.get("path"), "none")
    jobs = info.get("latestJobs") or []
    completed = str(sum(row.get("state") == "completed" for row in jobs)) if len(jobs) == 16 else "-"
    probe = (info.get("appProbe") or {}).get("status")
    if info.get("phase") == "parallel-source-shutdown":
        reason = "source-shutdown"
    elif info.get("failedDownload"):
        reason = "job-failed"
    elif isinstance(error, harness["WaitDeadlineExceeded"]):
        reason = "idle" if info.get("phase") == "parallel-transfer-completion" else "wait"
    elif isinstance(error, harness["RustRestFailure"]):
        reason = "http-status"
    elif isinstance(error, TimeoutError) or (isinstance(error, URLError) and isinstance(error.reason, TimeoutError)):
        reason = "socket-timeout"
    elif isinstance(error, URLError):
        reason = "http-transport"
    elif isinstance(error, subprocess.TimeoutExpired):
        reason = "process-timeout"
    else:
        reason = "check"
    return f"{reason} {endpoint} {completed} {probe if probe in ('responded', 'failed') else 'none'}"


def _smoke(harness: dict, installed: Path, work: Path, platform: str, inputs: dict) -> dict:
    # WHY: 17 daemons share one virtual CPU on the ARM64 TCG profile. Use the portable
    # socket allowance there only. Peer timeouts, idle progress and all proofs stay unchanged.
    timeout = 20 if platform == "arm64" and os.cpu_count() == 1 else None
    with harness["_smoke_timeouts"](timeout):
        try:
            result = harness["_smoke_binary"](
                installed / "emulebb-rust", installed / "webui", work / "profiles", rust_repo=work / "rust",
                render_webui=False, expected_identity={
                    "version": inputs["version"], "build": "release", "platform": platform,
                    "channel": inputs["channel"], "sourceRevision": inputs["sourceSha"],
                },
            )
        except Exception as error:
            details = _transfer_failure(error, harness)
            print(f"EMULEBB_FREEBSD_{platform.upper()}_RUNTIME_TRANSFER_FAILURE {details}",
                  file=sys.stderr, flush=True)
            raise
        result["httpSocketTimeoutSeconds"] = harness["HTTP_TIMEOUT_SECONDS"].get()
        return result


def main() -> None:
    media, work = (Path(argument) for argument in sys.argv[1:])
    inputs = json.loads((media / "inputs.json").read_bytes())
    platform = {"aarch64": "arm64", "arm64": "arm64", "amd64": "x64"}[os.uname().machine]
    installed = Path("/usr/local/libexec/emulebb-rust")
    os.environ["EMULEBB_REST_OPENAPI_CONTRACT_PATH"] = str(media / "contract.yaml")
    os.setgroups([])
    os.setgid(1235)
    os.setuid(1234)
    with redirect_stdout(sys.stderr):
        harness = run_path(str(work / "harness/scripts/smoke-rust-release-package.py"))
        result = _smoke(harness, installed, work, platform, inputs)
    print(json.dumps(result, separators=(",", ":")))


if __name__ == "__main__":
    main()
