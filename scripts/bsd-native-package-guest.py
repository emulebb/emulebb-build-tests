"""Exercise an installed BSD daemon through the existing local package smoke."""

import json
from pathlib import Path
from runpy import run_path
import sys


def main() -> None:
    installed, work, build = (Path(argument) for argument in sys.argv[1:])
    record = json.loads(build.read_bytes())
    smoke = run_path(str(Path(__file__).with_name("smoke-rust-release-package.py")))
    result = smoke["_smoke_basic_startup"](
        installed / "emulebb-rust", installed / "webui", work,
        expected_identity={
            "version": record["version"],
            "build": "release",
            "platform": record["platform"].rsplit("-", 1)[1],
            "channel": record["channel"],
            "sourceRevision": record["source"]["emulebbRust"]["commit"],
        },
    )
    (work / "report.json").write_text(json.dumps(result, sort_keys=True) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
