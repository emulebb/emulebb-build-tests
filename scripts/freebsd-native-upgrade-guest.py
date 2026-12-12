"""Exercise FreeBSD pkg replacement while the upgrade fixture runs unprivileged."""

import json
import os
from pathlib import Path
import subprocess
import sys


def _stage(name: str) -> None:
    print(f"EMULEBB_FREEBSD_X64_RUNTIME_UPGRADE_STEP {name}", file=sys.stderr, flush=True)


def prove_upgrade(media: Path, work: Path, candidate: Path) -> dict:
    sys.path.insert(0, str(work / "harness"))
    from emule_test_harness.bsd_native_upgrade import NativeUpgrade, prove_native_upgrade

    installed = json.loads((media / "inputs.json").read_bytes())
    baseline = json.loads((media / "upgrade-baseline.json").read_bytes())
    os.environ["EMULEBB_REST_OPENAPI_CONTRACT_PATH"] = str(media / "contract.yaml")
    inputs = NativeUpgrade(
        installed=Path("/usr/local/libexec/emulebb-rust"),
        candidate=candidate, previous=media / "upgrade-baseline.pkg",
        candidate_daemon_sha256=installed["daemonSha256"], baseline=baseline,
        identity={"version": installed["version"], "build": "release", "platform": "x64",
                  "channel": installed["channel"], "sourceRevision": installed["sourceSha"]},
        fixture=work / "profiles/native-package-upgrade",
        harness_script=work / "harness/scripts/smoke-rust-release-package.py",
        rust_source=work / "rust", previous_source=work / "upgrade-source", uid=1234, gid=1235,
    )
    pkg = [str(work / "pkg-static"), "-C", str(work / "offline-pkg.conf")]
    env = {**os.environ, "ASSUME_ALWAYS_YES": "yes"}

    def install(package: Path) -> None:
        subprocess.run([*pkg, "add", "-fq", str(package)], env=env, check=True, timeout=120, stdout=sys.stderr)
        subprocess.run([*pkg, "check", "-s", "emulebb-rust"], env=env, check=True, timeout=60, stdout=sys.stderr)

    result = prove_native_upgrade(inputs, install, stage=_stage)
    return {"schema": "emulebb.freebsd.native-profile-upgrade/1", "status": "passed", "packageManager": "pkg",
            **result}


if __name__ == "__main__":
    print(json.dumps(prove_upgrade(*(Path(arg) for arg in sys.argv[1:])), separators=(",", ":")))
