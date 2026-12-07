#!/usr/bin/env python3
"""Test a retained disposable Ubuntu image profile with the Debian replacement."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import runpy
import subprocess
import sys
import time
from uuid import uuid4

CONTAINER = runpy.run_path(str(Path(__file__).with_name("smoke-rust-container.py")))
docker = CONTAINER["docker"]
PROFILE_SETTINGS = "/config/emulebb-rust/emulebb-rust-settings.toml"
DATA_MARKER = "/data/incoming/profile-migration-fixture.txt"
MARKER = "eMuleBB Ubuntu to Debian profile migration"
ED2K_HASH = "097d2b9044bc449eaac0fba50a847233"


def request(container: str, path: str, *, payload: dict | None = None) -> dict:
    key = CONTAINER["_configured_api_key"](container)
    body = [] if payload is None else ["--header", "Content-Type: application/json",
                                       "--data-binary", json.dumps(payload)]
    response = docker("exec", "--interactive", container, "curl", "--fail", "--silent", "--max-time", "5",
                      "--header", "@-", "--write-out", "\n%{http_code}", *body, "http://127.0.0.1:20017" + path,
                      check=False, input=f"X-API-Key: {key}\n")
    document, separator, status = response.stdout.rpartition("\n")
    if response.returncode or not separator or status != ("200" if payload is None else "201") or len(document) > 65536:
        raise RuntimeError("Migration fixture REST did not return the expected authenticated status")
    try:
        response_body = json.loads(document)
    except ValueError:
        raise RuntimeError("Migration fixture REST did not return a valid JSON document") from None
    if not isinstance(response_body, dict):
        raise RuntimeError("Migration fixture REST did not return an object")
    data = response_body.get("data")
    return data if isinstance(data, dict) else response_body


def profile_state(container: str, download_id: str) -> dict:
    data = request(container, "/api/v1/downloads/" + download_id)
    if (CONTAINER["require_download_id"](data, expected_hash=ED2K_HASH) != download_id
            or (data.get("intent"), data.get("state")) != ("stopped", "stopped")):
        raise RuntimeError("Migration fixture stopped download is absent or changed")
    settings = docker("exec", container, "sha256sum", PROFILE_SETTINGS).stdout.split()
    if len(settings) != 2 or settings[1] != PROFILE_SETTINGS or re.fullmatch(r"[0-9a-f]{64}", settings[0]) is None:
        raise RuntimeError("Migration fixture could not identify the retained settings bytes")
    owner = docker("exec", container, "stat", "-c", "%u:%g", DATA_MARKER).stdout.strip()
    marker = docker("exec", container, "cat", DATA_MARKER).stdout
    if owner != "1234:1235" or marker != MARKER + "\n":
        raise RuntimeError("Migration fixture persisted data or its owner changed")
    return {"settingsSha256": settings[0], "markerSha256": hashlib.sha256(marker.encode()).hexdigest(),
            "dataOwner": owner, "stoppedDownloadId": download_id}


def smoke_migration(report: dict, *, ubuntu: str, debian: str, platform: str, previous_version: str,
                    version: str, previous_sha: str, expected_sha: str, mirror: str | None) -> None:
    native = docker("version", "--format", "{{.Server.Os}}/{{.Server.Arch}}").stdout.strip()
    if native != platform:
        raise RuntimeError("Migration requires native Docker execution on the selected platform")
    if ubuntu == debian:
        raise RuntimeError("Migration requires distinct Ubuntu and Debian image digests")
    baseline = CONTAINER["_nas_image_identity"](ubuntu, platform)
    replacement = CONTAINER["_nas_image_identity"](debian, platform, mirror=mirror)
    CONTAINER["_pull_nas_image"](ubuntu, platform)
    CONTAINER["_pull_nas_image"](mirror or debian, platform)
    report.update(ubuntu={"image": ubuntu, "version": previous_version, "sourceSha": previous_sha, **baseline},
                  debian={"image": debian, "version": version, "sourceSha": expected_sha, **replacement})

    run_id = uuid4().hex
    network = f"emulebb-profile-migration-{run_id}"
    owner = f"io.emulebb.ci.profile-migration-owner={run_id}"
    mounts = {f"{network}-config": "/config", f"{network}-data": "/data"}
    architecture = platform.removeprefix("linux/")
    try:
        docker("network", "create", "--internal", "--label", owner, network)
        if docker("network", "inspect", "--format", "{{.Internal}}", network).stdout.strip() != "true":
            raise RuntimeError("Migration requires a Docker internal network")
        for name in mounts:
            docker("volume", "create", "--label", owner, name)

        def launch(variant: str, image: str, identity: dict, version: str, source: str, setup: str = "") -> str:
            name = f"{network}-{variant}"
            options = [arg for volume, target in mounts.items()
                       for arg in ("--mount", f"type=volume,src={volume},dst={target}")]
            proxies = [arg for key in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy")
                       for arg in ("--env", f"{key}=")]
            started = docker("run", "--detach", "--pull", "never", "--name", name, "--label", owner,
                             "--platform", platform, "--network", network, "--dns", "127.0.0.1",
                             "--env", "PUID=1234", "--env", "PGID=1235", *proxies, *options,
                             "--entrypoint", "/bin/sh", image, "-ec", setup + "\nexec /init").stdout.strip()
            manifest = json.loads(docker("inspect", "--format", "{{json .ImageManifestDescriptor}}", name).stdout)
            if (not isinstance(manifest, dict) or manifest.get("digest") != identity["imageManifestDigest"]
                    or docker("port", name).stdout.strip()):
                raise RuntimeError("Migration requires the pinned native image with no host ports")
            label = '{{index .Config.Labels "io.emulebb.image.variant"}}'
            if docker("inspect", "--format", label, name).stdout.strip() != variant:
                raise RuntimeError("Migration image variant differs from the selected stage")
            deadline = time.monotonic() + 90
            while time.monotonic() < deadline:
                if docker("inspect", "--format", "{{.State.Running}}", name).stdout.strip() != "true":
                    raise RuntimeError(f"{variant} failed to start with the disposable migration profile")
                ready = docker("exec", name, "curl", "--fail", "--silent", "--max-time", "2",
                               "http://127.0.0.1:20017/", check=False)
                if ready.returncode == 0 and "eMuleBB WebUI" in ready.stdout:
                    break
                time.sleep(1)
            else:
                raise RuntimeError(f"{variant} migration WebUI readiness timed out")
            app = CONTAINER["authenticated_app"](name, architecture, expected_source=source)
            if app["appVersion"] != version:
                raise RuntimeError(f"{variant} migration runtime version differs from the selected release")
            report[variant].update(app, containerId=started)
            return name

        def stop(variant: str, container: str) -> None:
            docker("stop", "--time", "30", container)
            if docker("inspect", "--format", "{{.State.ExitCode}}", container).stdout.strip() != "0":
                raise RuntimeError(f"{variant} migration container did not shut down gracefully")
            report[variant]["gracefulShutdown"] = True
            docker("rm", container)

        setup = CONTAINER["container_profile_setup_script"](
            {"network.p2p.bindInterface": "eth0", "network.autoConnect": "false", "network.nat.enabled": "false"},
            uid=1234, gid=1235,
        )
        old = launch("ubuntu", ubuntu, baseline, previous_version, previous_sha, setup)
        docker("exec", "--user", "1234:1235", old, "sh", "-ec", 'printf "%s\\n" "$1" > "$2"', "sh", MARKER, DATA_MARKER)
        link = f"ed2k://|file|migration-fixture.bin|1048576|{ED2K_HASH}|/"
        download = request(old, "/api/v1/downloads",
                           payload={"source": {"type": "ed2k-link", "link": link}, "intent": "stopped"})
        download_id = CONTAINER["require_download_id"](download, expected_hash=ED2K_HASH)
        saved = profile_state(old, download_id)
        stop("ubuntu", old)
        new = launch("debian", mirror or debian, replacement, version, expected_sha)
        if profile_state(new, download_id) != saved:
            raise RuntimeError("The Debian replacement changed the retained Ubuntu profile")
        stop("debian", new)
        report.update(retainedProfile=saved, compatibilityVerified=True)
    finally:
        original_error = sys.exception()
        cleanup = []
        for lookup, remove in ((("ps", "--all"), ("rm", "--force")),
                               (("volume", "ls"), ("volume", "rm")),
                               (("network", "ls"), ("network", "rm"))):
            try:
                listing = docker(*lookup, "--quiet", "--filter", f"label={owner}").stdout.split()
                if any(re.fullmatch(r"[A-Za-z0-9_-]+", name) is None for name in listing):
                    raise RuntimeError("Docker returned an invalid owned resource identifier")
                if listing:
                    docker(*remove, *listing)
            except (OSError, RuntimeError, subprocess.SubprocessError) as error:
                cleanup.append(str(error))
        report["cleanup"] = "passed" if not cleanup else "failed"
        if cleanup:
            message = "Could not remove owned migration resources " + ", ".join(cleanup)
            if original_error is None:
                raise RuntimeError(message)
            original_error.add_note(message)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("ubuntu", "debian", "previous-version", "version", "previous-sha", "expected-sha"):
        parser.add_argument("--" + name, required=True)
    parser.add_argument("--platform", choices=("linux/amd64", "linux/arm64"), required=True)
    parser.add_argument("--mirror")
    parser.add_argument("--report", type=Path, required=True)
    args = parser.parse_args()
    if any(re.fullmatch(r"[0-9a-f]{40}", sha) is None for sha in (args.previous_sha, args.expected_sha)):
        parser.error("Both source identities must be full lowercase Git revisions")
    if args.report.exists():
        parser.error("Select a fresh report path")
    report = {"schema": "emulebb.rust.container-profile-migration/1", "platform": args.platform,
              "status": "failed", "publicationEligible": False}
    try:
        smoke_migration(report, ubuntu=args.ubuntu, debian=args.debian, platform=args.platform,
                        previous_version=args.previous_version, version=args.version, previous_sha=args.previous_sha,
                        expected_sha=args.expected_sha, mirror=args.mirror)
        report["status"] = "passed"
    except Exception as error:
        report["error"] = str(error)
        raise
    finally:
        args.report.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
