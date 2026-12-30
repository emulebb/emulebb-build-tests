"""Advisory LLVM coverage pilot for the standard-library-only Kad publication tracker.

Compile the actual module and embedded tests. Keep this opt-in and separate
from Cargo qualification. No dependency, network or platform lane is covered.
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import shutil
import sys
import tempfile
import time
try:
    import tomllib
except ModuleNotFoundError:
    import tomli as tomllib


MODULE = Path("crates/emulebb-core/src/shared_file_publication.rs")
CASE = "tests::renamed_keyword_ack_preserves_the_rest_of_the_batch"


def production_regions(document: dict, test_line: int) -> dict:
    """Count distinct executable Rust regions before the embedded test module."""
    hits = {}
    for unit in document["data"]:
        for function in unit["functions"]:
            for start, column, end, end_column, count, file_id, _, kind in function["regions"]:
                if kind != 0 or end >= test_line or Path(function["filenames"][file_id]).name != MODULE.name:
                    continue
                key = (start, column, end, end_column)
                hits[key] = max(count, hits.get(key, 0))
    if not hits:
        raise ValueError("No production regions matched the selected module")
    return {"covered": sum(n > 0 for n in hits.values()), "regions": len(hits),
            "missedLines": sorted({region[0] for region, n in hits.items() if n == 0})}


def measure(repo: Path, scratch: Path) -> dict:
    source = repo / MODULE
    text = source.read_text(encoding="utf-8")
    test_line = text[:text.index("#[cfg(test)]")].count("\n") + 1
    environment = {**os.environ, "TEMP": str(scratch), "TMP": str(scratch), "TMPDIR": str(scratch)}

    def invoke(*args, expect_failure=False, profile=None):
        env = {**environment}
        if profile:
            env["LLVM_PROFILE_FILE"] = str(profile)
        start = time.perf_counter()
        result = subprocess.run(args, cwd=repo, env=env, capture_output=True, timeout=90)
        elapsed = round(time.perf_counter() - start, 4)
        if expect_failure:
            output = result.stdout + result.stderr
            if result.returncode != 101 or b"retired keyword recovered" not in output:
                raise RuntimeError("The omitted-retirement control did not fail at the expected assertion")
        elif result.returncode:
            raise RuntimeError(result.stderr[-1500:].decode(errors="replace") + result.stdout[-1500:].decode(errors="replace"))
        return result.stdout, elapsed

    compiler = invoke("rustc", "-vV")[0].decode()
    channel = tomllib.loads((repo / "rust-toolchain.toml").read_text())["toolchain"]["channel"]
    if f"release: {channel}\n" not in compiler:
        raise RuntimeError("Use the Rust repository's pinned compiler")
    versions = {"rustc": compiler.strip()}
    for tool in ("llvm-cov", "llvm-profdata"):
        version = invoke(tool, "--version")[0].decode()
        llvm = re.search(r"LLVM version:? (\d+)", version)
        if not llvm or f"LLVM version: {llvm.group(1)}." not in compiler:
            raise RuntimeError(f"Use {tool} with the same LLVM major as rustc")
        versions[tool] = version.strip()
    evidence = {"module": MODULE.as_posix(), "sha256": hashlib.sha256(source.read_bytes()).hexdigest(),
                "rustSha": invoke("git", "rev-parse", "HEAD")[0].decode().strip(),
                "tools": versions, "case": CASE, "builds": []}
    suffix = ".exe" if os.name == "nt" else ""
    for repetition in range(2):
        for instrumented in (False, True):
            binary = scratch / f"tracker-{repetition}-{int(instrumented)}{suffix}"
            flags = ["-C", "instrument-coverage"] if instrumented else []
            _, build_time = invoke("rustc", "--edition=2024", "--test", source, *flags, "-o", binary)
            build = {"instrumented": instrumented, "buildSeconds": build_time,
                     "binaryBytes": binary.stat().st_size, "runs": []}
            for included in (False, True):
                profile = binary.with_suffix(f".{int(included)}.profraw") if instrumented else None
                args = [] if included else ["--skip", CASE]
                out, duration = invoke(binary, "--test-threads=1", *args, profile=profile)
                if b"test result: ok." not in out or (f"test {CASE} ... ok".encode() in out) != included:
                    raise RuntimeError("Unexpected coverage test selection")
                run = {"newCase": included, "testSeconds": duration}
                if profile:
                    merged = profile.with_suffix(".profdata")
                    _, merge = invoke("llvm-profdata", "merge", "-sparse", profile, "-o", merged)
                    data, export = invoke("llvm-cov", "export", binary, "-instr-profile", merged)
                    run.update(rawBytes=profile.stat().st_size, mergedBytes=merged.stat().st_size,
                               reportBytes=len(data), reportSeconds=round(merge + export, 4),
                               production=production_regions(json.loads(data), test_line))
                build["runs"].append(run)
            evidence["builds"].append(build)

    # Omit the test's retirement event only in an isolated copy. Check
    # that the rest of the scenario and the production code are unchanged.
    event = 'publication.retain_keywords(&hashes[0], &["retained".into()]);'
    if text.count(event) != 1 or text.index(event) < text.index("#[cfg(test)]"):
        raise RuntimeError("Review the control after a test change")
    control = scratch / "omitted.rs"
    control.write_text(text.replace(event, ""), encoding="utf-8")
    binary = scratch / ("control" + suffix)
    invoke("rustc", "--edition=2024", "--test", control, "-o", binary)
    invoke(binary, "--exact", CASE, expect_failure=True)
    evidence["control"] = "omitted-retirement-failed-as-expected"
    return evidence


def main() -> None:
    repo = Path(__file__).resolve().parents[2] / "emulebb-rust"
    root = Path(os.environ["EMULEBB_WORKSPACE_OUTPUT_ROOT"])
    if not root.is_absolute() or root.resolve(strict=True) != root:
        raise RuntimeError("Expected a direct absolute workspace output directory")
    tmp = root / "tmp" / "emulebb-rust-tests"
    tmp.mkdir(parents=True, exist_ok=True)
    if tmp.resolve(strict=True) != tmp:
        raise RuntimeError("Redirected scratch directory")
    scratch = Path(tempfile.mkdtemp(prefix="coverage-", dir=tmp))
    identity = scratch.stat()
    try:
        result = measure(repo, scratch)
        print(json.dumps(result, sort_keys=True))
    except BaseException:
        print(f"Retained failed coverage fixture at {scratch}", file=sys.stderr)
        raise
    if (scratch.resolve(strict=True) != scratch or not os.path.samestat(identity, scratch.stat())
            or any(os.path.lexists(p / ".retain") for p in (root, root / "tmp", tmp, scratch))
            or any(p.is_dir() or p.is_symlink() or p.stat().st_nlink != 1 for p in scratch.iterdir())):
        raise RuntimeError(f"Retaining changed or held scratch at {scratch}")
    shutil.rmtree(scratch)


if __name__ == "__main__":
    main()
