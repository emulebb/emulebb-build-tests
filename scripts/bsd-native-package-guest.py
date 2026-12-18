"""Exercise an installed BSD daemon through the existing local package smoke."""

import json
import os
from pathlib import Path
from runpy import run_path
import sys
import tarfile


def _source_fixtures(bundle: Path, work: Path, record: dict) -> Path:
    """Copy the versioned metadata and OpenAPI fixtures used by the common smoke."""
    source = work / "source"
    rust_files = (
        "crates/emulebb-metadata/src/schema.rs",
        "crates/emulebb-metadata/src/schema.sql",
        "crates/emulebb-settings/tests/fixtures/default-settings.json",
    )
    openapi = "docs/products/emulebb-rust/api/REST-API-OPENAPI.yaml"
    with tarfile.open(bundle, "r:gz") as outer:
        for repo, files in (("emulebbRust", rust_files), ("emulebbTooling", (openapi,))):
            with tarfile.open(fileobj=outer.extractfile(f"sources/{repo}.tar"), mode="r|") as inner:
                pending = set(files)
                for member in inner:
                    if member.name not in pending:
                        continue
                    if (inner.pax_headers.get("comment") != record["source"][repo]["commit"]
                            or not member.isfile() or not 0 < member.size <= 16 * 1024**2):
                        raise RuntimeError("OpenBSD replay source fixture differs from the exact built source")
                    destination = source / member.name
                    destination.parent.mkdir(parents=True, exist_ok=True)
                    with destination.open("xb") as output:
                        output.write(inner.extractfile(member).read())
                    pending.remove(member.name)
                    if not pending:
                        break
                if pending:
                    raise RuntimeError("OpenBSD replay bundle is missing required source fixtures")
    os.environ["EMULEBB_REST_OPENAPI_CONTRACT_PATH"] = str(source / openapi)
    return source


def main() -> None:
    installed, work, build = (Path(argument) for argument in sys.argv[1:4])
    record = json.loads(build.read_bytes())
    smoke = run_path(str(Path(__file__).with_name("smoke-rust-release-package.py")))
    identity = {"version": record["version"], "build": "release", "platform": record["platform"].rsplit("-", 1)[1],
                "channel": record["channel"], "sourceRevision": record["source"]["emulebbRust"]["commit"]}
    if len(sys.argv) == 5:
        if (sys.platform.startswith("openbsd"), record["platform"], record["channel"]) != (
                True, "openbsd-arm64", "development"):
            raise RuntimeError("The retained package transfer requires local OpenBSD ARM64 development inputs")
        source = _source_fixtures(Path(sys.argv[4]), work, record)
        result = smoke["_smoke_binary"](installed / "emulebb-rust", installed / "webui", work, rust_repo=source,
                                        render_webui=False, expected_identity=identity, local_single_transfer=True)
    else:
        if len(sys.argv) != 4:
            raise ValueError("Select installed daemon, work directory and build receipt")
        result = smoke["_smoke_basic_startup"](installed / "emulebb-rust", installed / "webui", work,
                                               expected_identity=identity)
    (work / "report.json").write_text(json.dumps(result, sort_keys=True) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
