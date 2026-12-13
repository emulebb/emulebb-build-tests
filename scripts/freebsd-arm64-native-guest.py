"""Run the maintained package smoke against an installed FreeBSD daemon."""

from __future__ import annotations

from contextlib import redirect_stdout
import json
import os
from pathlib import Path
from runpy import run_path
import sys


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
        result = harness["_smoke_binary"](
            installed / "emulebb-rust", installed / "webui", work / "profiles", rust_repo=work / "rust",
            render_webui=False, expected_identity={"version": inputs["version"], "build": "release", "platform": platform,
                                                     "channel": inputs["channel"], "sourceRevision": inputs["sourceSha"]},
        )
    print(json.dumps(result, separators=(",", ":")))


if __name__ == "__main__":
    main()
