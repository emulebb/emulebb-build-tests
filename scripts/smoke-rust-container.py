#!/usr/bin/env python3
"""Smoke an OCI release image's first-run s6, PUID/PGID, /config, /data, and WebUI."""

from __future__ import annotations

import argparse
from copy import deepcopy
import hashlib
import http.client
from ipaddress import IPv4Address
import json
import os
import platform as host_platform
import re
import subprocess
import sys
import tarfile
import tempfile
import time
import tomllib
from urllib.request import getproxies, proxy_bypass
from pathlib import Path
from uuid import uuid4
from zipfile import ZipFile

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from emule_test_harness.openwrt_smoke import _lan_probe, _start_isolated_lan_peer
from emule_test_harness.rust_client import (
    RUST_PROFILE_METADATA_FILE, RUST_PROFILE_SETTINGS_FILE, container_profile_setup_script,
)
from emule_test_harness.rust_local_ed2k import (
    download_detail, download_part_totals, ed2k_link_with_source, publish_shared_tree,
    request_json, require_download_batch, require_download_id, wait_for,
)

RELEASE_CHANNELS = ("development", "candidate", "beta", "nightly", "stable")
NAS_SERVICE = "emulebb-rust"
NAS_SEEDER = "fixture-seeder"
NAS_FILE = "eMuleBB.NAS.Transfer.bin"
NAS_TRANSFER_SIZE = 12 * 1024 * 1024
NAS_PORTS = {(20017, "tcp"): ("127.0.0.1", 20017), (20019, "tcp"): ("", 20019), (20020, "udp"): ("", 20020)}
NAS_IDENTITY = {"PUID": "1234", "PGID": "1235"}
NAS_PUBLIC_IMAGE = re.compile(r"ghcr\.io/emulebb/emulebb-rust@sha256:[0-9a-f]{64}")
NAS_MIRROR_IMAGE = re.compile(r"127\.0\.0\.1:([1-9][0-9]{0,4})/emulebb/emulebb-rust@sha256:[0-9a-f]{64}")
PLAIN_FILES = {"compose.example.yaml", ".env", "SETUP.md"}
PLAIN_VOLUMES = {"/config": "emulebb-rust-config", "/data": "emulebb-rust-data"}
PLAIN_IDENTITY = {"PUID": "1000", "PGID": "1000", "TZ": "UTC"}
PLAIN_PORTS = {key: (host or "0.0.0.0", port) for key, (host, port) in NAS_PORTS.items()}


def docker(*arguments: str, check: bool = True, input: str | None = None, env: dict[str, str] | None = None,
           timeout: int = 60) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["docker", *arguments], text=True, capture_output=True, check=check, timeout=timeout, input=input, env=env
    )


def verify_daemon_shutdown(container: str, *, require_completion: bool) -> dict[str, object]:
    """Check daemon tracing after the s6 wrapper has stopped."""
    exit_code = docker("inspect", "--format", "{{.State.ExitCode}}", container).stdout.strip()
    if exit_code != "0":
        raise RuntimeError(f"Image did not stop gracefully: exit {exit_code}")
    logs = docker("logs", "--tail", "256", container)
    lines = (logs.stdout + "\n" + logs.stderr).splitlines()
    if any(message in line for line in lines for message in (
        "graceful network teardown timed out", "graceful network teardown failed", "daemon terminated with an error",
    )):
        raise RuntimeError("The daemon reported a shutdown failure before the container stopped")
    start = next((index for index, line in enumerate(lines) if line.endswith("running graceful network teardown")), None)
    if start is None:
        raise RuntimeError("The stopped container has no daemon teardown start marker")
    completed = any(line.endswith("daemon shutdown completed") for line in lines[start + 1:])
    sigterm = any(
        line.endswith("shutdown requested via SIGTERM")
        or ("shutdown requested via process signal" in line and re.search(r'\bsignal="?SIGTERM"?(?:\s|$)', line))
        for line in lines[:start]
    )
    if require_completion and not (sigterm and completed):
        raise RuntimeError("The stopped container must prove daemon SIGTERM handling and completed teardown")
    return {"containerExit": 0, "teardownStarted": True, "teardownCompleted": completed, "sigtermObserved": sigterm}


def verify_listener_health(container: str) -> dict[str, bool]:
    """Exercise the image's real health helper against missing and stale receipts."""
    helper = "/usr/local/bin/emulebb-rust-healthcheck"
    receipt_file = ".emulebb-rest-listener.json"
    current = docker("exec", container, "cat", "/config/emulebb-rust/" + receipt_file).stdout
    if len(current) > 4096:
        raise RuntimeError("Image listener receipt exceeds the runtime bound")
    receipt = json.loads(current)
    if (not isinstance(receipt, dict) or not isinstance(receipt.get("instanceId"), str)
            or re.fullmatch(r"[0-9a-f]{32}", receipt["instanceId"]) is None):
        raise RuntimeError("Image listener receipt has no valid instance identity")
    docker("exec", container, helper)
    proof = "/tmp/emulebb-health-" + uuid4().hex
    docker("exec", container, "mkdir", "-m", "700", proof)
    for fault in ("missing", "malformed", "stale"):
        if fault != "missing":
            stale = {**receipt, "instanceId": "0" * 32 if receipt["instanceId"] != "0" * 32 else "1" * 32}
            value = "{" if fault == "malformed" else json.dumps(stale)
            docker("exec", "--interactive", container, "tee", proof + "/" + receipt_file, input=value)
        if docker("exec", container, helper, proof, check=False).returncode == 0:
            raise RuntimeError(f"Image health helper accepted a {fault} listener receipt")
    docker("exec", container, helper)
    return {"missingRejected": True, "malformedRejected": True, "staleRejected": True}


def _host_http(port: int, path: str, key: str = "", *, body: dict | None = None, timeout: int = 2) -> tuple[int, str]:
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    headers = {"X-API-Key": key} if key else {}
    try:
        if body is None:
            connection.request("GET", path, headers=headers)
        else:
            headers["Content-Type"] = "application/json"
            connection.request("POST", path, body=json.dumps(body), headers=headers)
        response = connection.getresponse()
        return response.status, response.read(64 * 1024 + 1).decode()
    finally:
        connection.close()


def _configured_api_key(container: str) -> str:
    try:
        settings = docker("exec", container, "cat", "/config/emulebb-rust/emulebb-rust-settings.toml", check=False)
        if settings.returncode or len(settings.stdout) > 64 * 1024:
            raise ValueError("invalid settings")
        rest = tomllib.loads(settings.stdout).get("rest")
        key = rest.get("api_key") if isinstance(rest, dict) else None
        if not isinstance(key, str) or len(key) < 32 or not all(33 <= ord(char) <= 126 for char in key):
            raise ValueError("invalid key")
    except (OSError, subprocess.SubprocessError, ValueError):
        # WHY: parser diagnostics can include the private TOML input. Keep the
        # configured credential out of failure reports as well as successful ones.
        raise RuntimeError("Cannot read a valid configured image REST credential") from None
    return key


def authenticated_app(container: str, architecture: str, *, host_port: int | None = None,
                      expected_source: str | None = None, expected_channel: str | None = None,
                      expected_version: str | None = None) -> dict[str, object]:
    """Prove the configured key works without placing it in argv or evidence."""
    key = _configured_api_key(container)
    try:
        if host_port is None:
            response = docker("exec", "--interactive", container, "curl", "--fail", "--silent", "--max-time", "2",
                              "--header", "@-", "--write-out", "\n%{http_code}", "http://127.0.0.1:20017/api/v1/app",
                              check=False, input=f"X-API-Key: {key}\n")
            body, separator, status = response.stdout.rpartition("\n")
            if response.returncode or not separator or status != "200":
                raise ValueError("invalid HTTP response")
        else:
            status, body = _host_http(host_port, "/api/v1/app", key)
            if status != 200:
                raise ValueError("invalid HTTP response")
        if len(body) > 64 * 1024:
            raise ValueError("invalid HTTP response")
        document = json.loads(body)
        app = document.get("data") if isinstance(document, dict) else None
        expected_cpu = "x64" if architecture == "amd64" else "arm64"
        if (not isinstance(app, dict) or app.get("name") != "eMuleBB" or app.get("apiVersion") != "v1"
                or not isinstance(app.get("version"), str) or not app["version"].strip()
                or app.get("build") != "release" or app.get("platform") != expected_cpu
                or not isinstance(app.get("lifecycle"), dict) or app["lifecycle"].get("state") != "running"
                or expected_source is not None and app.get("sourceRevision") != expected_source
                or expected_channel is not None and app.get("channel") != expected_channel
                or expected_version is not None and app["version"] != expected_version):
            raise ValueError("invalid app identity")
    except (OSError, subprocess.SubprocessError, ValueError, http.client.HTTPException):
        raise RuntimeError(
            "Authenticated image REST must return HTTP 200 and the running release app for the selected CPU "
            "and expected version, channel and source revision"
        ) from None
    result = {"authenticatedStatus": 200, "appVersion": app["version"],
              "appBuild": app["build"], "appPlatform": app["platform"]}
    if expected_source is not None:
        result["appSourceRevision"] = app["sourceRevision"]
    if expected_channel is not None:
        result["appChannel"] = app["channel"]
    return result


def oci_platform_identities(path: Path) -> dict[str, dict[str, str]]:
    """Verify OCI metadata blobs and identify the manifest/config for each CPU."""
    identities: dict[str, dict[str, str]] = {}
    with tarfile.open(path, "r:*") as archive:
        members = archive.getmembers()
        def read_json(name: str, expected_digest: str | None = None) -> dict:
            matches = [member for member in members if member.name == name]
            if len(matches) != 1 or not matches[0].isfile() or matches[0].size > 1024 * 1024:
                raise RuntimeError(f"OCI metadata must contain one bounded regular file: {name}")
            stream = archive.extractfile(matches[0])
            if stream is None:
                raise RuntimeError(f"Cannot read OCI metadata: {name}")
            data = stream.read()
            if expected_digest and "sha256:" + hashlib.sha256(data).hexdigest() != expected_digest:
                raise RuntimeError(f"OCI metadata digest mismatch: {name}")
            result = json.loads(data)
            if not isinstance(result, dict):
                raise RuntimeError(f"OCI metadata must be an object: {name}")
            return result

        def blob(descriptor: dict) -> dict:
            digest = descriptor.get("digest")
            if not isinstance(digest, str) or re.fullmatch(r"sha256:[0-9a-f]{64}", digest) is None:
                raise RuntimeError("OCI descriptor requires a SHA-256 digest")
            return read_json("blobs/sha256/" + digest.removeprefix("sha256:"), digest)

        def visit(document: dict, depth: int = 0) -> None:
            if depth > 4 or document.get("schemaVersion") != 2:
                raise RuntimeError("OCI index nesting or schema is invalid")
            manifests = document.get("manifests")
            if not isinstance(manifests, list):
                raise RuntimeError("OCI index requires manifests")
            for descriptor in manifests:
                if not isinstance(descriptor, dict):
                    raise RuntimeError("OCI manifest descriptor must be an object")
                if descriptor.get("platform", {}).get("os") == "unknown":
                    continue  # BuildKit attestations are not runnable platforms.
                child = blob(descriptor)
                if "manifests" in child:
                    visit(child, depth + 1)
                    continue
                config = child.get("config")
                if child.get("schemaVersion") != 2 or not isinstance(config, dict):
                    raise RuntimeError("OCI image manifest requires a config descriptor")
                identity = blob(config)
                platform = f"{identity.get('os')}/{identity.get('architecture')}"
                if platform not in {"linux/amd64", "linux/arm64"}:
                    continue
                if platform in identities:
                    raise RuntimeError(f"OCI archive repeats a runnable platform: {platform}")
                identities[platform] = {"manifestDigest": descriptor["digest"], "configDigest": config["digest"]}
        visit(read_json("index.json"))
    return identities


def debian_runtime(container: str, architecture: str) -> dict:
    """Inspect the running image's actual GNU executables and runtime trust store."""
    release = dict(line.split("=", 1) for line in
                   docker("exec", container, "cat", "/etc/os-release").stdout.splitlines() if "=" in line)
    if (release.get("ID", "").strip('"'), release.get("VERSION_ID", "").strip('"')) != ("debian", "13"):
        raise RuntimeError("The Debian variant must run Debian 13")
    libc = re.fullmatch(r"glibc (2\.\d+(?:\.\d+)?)", docker("exec", container, "getconf", "GNU_LIBC_VERSION").stdout.strip())
    if libc is None:
        raise RuntimeError("The Debian variant must run glibc")
    def version(value: str) -> tuple[int, ...]:
        return tuple(map(int, value.split(".")))
    machine = {"amd64": "Advanced Micro Devices X86-64", "arm64": "AArch64"}[architecture]
    binaries = {}
    with tempfile.TemporaryDirectory(prefix="emulebb-image-elf-") as scratch:
        for name in ("emulebb-rust", "emulebb-profile-init"):
            packaged = f"/usr/lib/emulebb-rust/{name}"
            target = str(Path(scratch) / name)
            docker("cp", f"{container}:{packaged}", target)
            elf = subprocess.check_output(["readelf", "--wide", "--file-header", "--version-info", target],
                                          text=True, encoding="utf-8", env={**os.environ, "LC_ALL": "C"}, timeout=30)
            if (re.search(r"(?m)^\s*Class:\s+ELF64\s*$", elf) is None
                    or re.search(rf"(?m)^\s*Machine:\s+{re.escape(machine)}\s*$", elf) is None):
                raise RuntimeError(f"{name} ELF machine does not match {architecture}")
            required = re.findall(r"\bName: GLIBC_(\d+\.\d+(?:\.\d+)?)\b", elf)
            if not required or "Name: GLIBC_PRIVATE" in elf:
                raise RuntimeError(f"{name} must declare its public glibc requirements")
            minimum = max(required, key=version)
            if version(minimum) > version(libc[1]):
                raise RuntimeError(f"{name} needs glibc {minimum}, image has {libc[1]}")
            linked = docker("exec", container, "ldd", packaged).stdout
            libraries = sorted(set(re.findall(r"(?m)^\s*(\S+) => /\S+ \(", linked)))
            if "not found" in linked or "libc.so.6" not in libraries:
                raise RuntimeError(f"{name} has unresolved Debian runtime libraries")
            binaries[name] = {"elfMachine": machine, "minimumGlibc": minimum, "linkedLibraries": libraries}
    trust_store = "/etc/ssl/certs/ca-certificates.crt"
    certificates = docker("exec", container, "openssl", "storeutl", "-noout", "-certs", trust_store).stdout
    count = re.search(r"(?m)^Total found: ([1-9]\d*)$", certificates)
    digest = docker("exec", container, "sha256sum", trust_store).stdout.split()
    if count is None or not digest or re.fullmatch(r"[0-9a-f]{64}", digest[0]) is None:
        raise RuntimeError("Debian CA trust store must contain loadable certificates")
    return {"distribution": "debian", "versionId": 13, "glibc": libc[1], "binaries": binaries,
            "caCertificates": int(count[1]), "caCertificatesSha256": digest[0]}


_PROFILE = "/config/emulebb-rust"
_BOOTSTRAP = f"{_PROFILE}/{RUST_PROFILE_SETTINGS_FILE}"
_SAVED_BOOTSTRAP = f"{_BOOTSTRAP}.startup-control"
# Only the archive smoke creates these private tmpfs volumes. Preserve the
# initialized file's original ownership and never include its key in logs.
_INVALID_START = f"""
test -f {_BOOTSTRAP}
test ! -e {_SAVED_BOOTSTRAP}
mv {_BOOTSTRAP} {_SAVED_BOOTSTRAP}
(umask 077; printf '%s\\n' '[rest' > {_BOOTSTRAP})
chown 1234:1235 {_BOOTSTRAP}
"""


def _verify_archive_profile(container: str, pid: str) -> dict[str, object]:
    """Tie the running Debian daemon to the one private profile in this disposable image."""
    binary = "/usr/lib/emulebb-rust/emulebb-rust"
    lease = ".emulebb-profile.lock"
    owner = ("exec", "--user", "1234:1235", container)
    proc = f"/proc/{pid}"
    arguments = docker(*owner, "cat", f"{proc}/cmdline").stdout
    if arguments != f"{binary}\0--profile\0{_PROFILE}\0":
        raise RuntimeError("The image daemon did not select the expected profile")

    # Match device and inode, including the live executable. A path from
    # readlink alone would also accept a database replaced after startup.
    handles = docker(*owner, "sh", "-ec", """
        test "$1/exe" -ef "$2" || exit 0
        for fd in "$1"/fd/*; do
            if test "$fd" -ef "$3"; then echo database; fi
            if test "$fd" -ef "$4"; then echo lease; fi
        done
    """, "check-profile", proc, binary, f"{_PROFILE}/{RUST_PROFILE_METADATA_FILE}", f"{_PROFILE}/{lease}")
    if set(handles.stdout.splitlines()) != {"database", "lease"}:
        raise RuntimeError("Expected the running image to own its profile database and lease")
    other = docker(*owner, binary, "--profile", _PROFILE, "settings", "get", "network.nickname", check=False)
    if not other.returncode or "profile is already in use:" not in other.stderr:
        raise RuntimeError("The image profile did not reject the second owner")

    # Stay off virtual filesystems. Inspect the overlay and the separate
    # fixture mounts explicitly. Do not follow symlinks or retain path lists.
    files = (RUST_PROFILE_SETTINGS_FILE, RUST_PROFILE_METADATA_FILE, lease)
    matches = docker("exec", container, "find", "/", "/config", "/data", "/tmp", "/run",
                     "-xdev", "-ignore_readdir_race", "(", "-name", files[0], "-o", "-name", files[1],
                     "-o", "-name", files[2], ")", "-printf", r"%y:%p\0").stdout
    # The DEB also installs a bootstrap for direct CLI users. The running
    # profile's database and lease must stay under the /config mount.
    template = f"/usr/lib/emulebb-rust/{RUST_PROFILE_SETTINGS_FILE}"
    expected = {f"f:{_PROFILE}/{name}" for name in files}
    expected.add(f"f:{template}")
    if set(matches.removesuffix("\0").split("\0")) != expected:
        raise RuntimeError("Unexpected or missing profile files in the image")
    owner_mode = docker("exec", container, "stat", "-c", "%u:%g:%a:%h", template).stdout.strip()
    if owner_mode != "0:0:600:1":
        raise RuntimeError("Unexpected profile template owner, permissions or link count")
    digest = docker("exec", container, "sha256sum", template).stdout.split()
    if len(digest) != 2 or digest[1] != template or not re.fullmatch(r"[a-f0-9]{64}", digest[0]):
        raise RuntimeError("Missing or invalid profile template digest")
    return {"observedRoot": _PROFILE, "databaseOpen": True, "leaseOpen": True, "profileBusy": True,
            "outsideProfileFiles": False, "packagedTemplateSha256": digest[0]}


def _running_owner(container: str, run_id: str) -> str:
    state = docker("inspect", "--format",
                   '{{.Id}} {{.State.Running}} {{.RestartCount}} {{index .Config.Labels "io.emulebb.ci.image-smoke-owner"}}',
                   container, timeout=10).stdout.split()
    if len(state) != 4 or not re.fullmatch("[a-f0-9]{64}", state[0]) or state[1:] != ["true", "0", run_id]:
        raise RuntimeError("Expected the same running image-smoke owner without Docker restarts")
    return state[0]


def _restore_after_retries(container: str, run_id: str) -> tuple[str, int]:
    """Require at least one failed s6 retry before restoring a valid bootstrap."""
    owner = _running_owner(container, run_id)

    def rejected():
        logs = docker("logs", "--tail", "256", owner, timeout=10)
        failures = sum(line.startswith(f"Error: failed to parse settings {_BOOTSTRAP}:")
                       for line in (logs.stdout + "\n" + logs.stderr).splitlines())
        return failures if failures >= 2 else None

    count = wait_for(rejected, timeout_seconds=45, interval_seconds=0.5, description="repeated s6 startup rejection",
                     retry_exceptions=())
    if _running_owner(container, run_id) != owner:
        raise RuntimeError("Image-smoke container changed before restoring its bootstrap")
    docker("exec", owner, "mv", _SAVED_BOOTSTRAP, _BOOTSTRAP, timeout=10)
    return owner, count


def smoke_platform(image: str, platform: str, expected_identity: dict[str, str], *, run_id: str | None = None,
                   expected_source: str | None = None, expected_channel: str | None = None,
                   expected_version: str | None = None, require_shutdown_completion: bool = False,
                   verify_startup_retry: bool = False, verify_profile_ownership: bool = False) -> dict[str, object]:
    architecture = platform.removeprefix("linux/")
    run_id = run_id or uuid4().hex
    container = f"emulebb-rust-image-smoke-{architecture}-{run_id}"
    network = f"emulebb-rust-image-smoke-net-{architecture}-{run_id}"
    if docker("container", "inspect", container, check=False).returncode == 0:
        raise RuntimeError(f"refusing to replace existing container {container}")
    if docker("network", "inspect", network, check=False).returncode == 0:
        raise RuntimeError(f"refusing to replace existing network {network}")
    try:
        docker("network", "create", "--internal", "--label", f"io.emulebb.ci.image-smoke-owner={run_id}", network)
        if docker("network", "inspect", "--format", "{{.Internal}}", network).stdout.strip() != "true":
            raise RuntimeError("Image smoke requires an internal Docker network")
        docker(
            "run", "--detach", "--pull", "never", "--name", container, "--platform", platform,
            "--label", f"io.emulebb.ci.image-smoke-owner={run_id}",
            "--network", network, "--dns", "127.0.0.1", "--dns-option", "attempts:1", "--dns-option", "timeout:1",
            "--tmpfs", "/config", "--tmpfs", "/data",
            "--env", "PUID=1234", "--env", "PGID=1235", "--env", "TZ=UTC",
            "--entrypoint", "/bin/sh",
            # Explicitly contain first-run HTTP discovery, including client proxy defaults.
            "--env", "HTTP_PROXY=", "--env", "HTTPS_PROXY=", "--env", "ALL_PROXY=",
            "--env", "http_proxy=", "--env", "https_proxy=", "--env", "all_proxy=", image,
            "-ec", container_profile_setup_script(
                {"network.p2p.bindInterface": "eth0"}, uid=1234, gid=1235
            ) + (_INVALID_START if verify_startup_retry else "") + "\nexec /init",
        )
        # The containerd image store's .Image is an index ID, not a config ID.
        # Its platform descriptor binds the running container to exact CPU bytes.
        descriptor = json.loads(docker("inspect", "--format", "{{json .ImageManifestDescriptor}}", container).stdout)
        actual_manifest = descriptor.get("digest") if isinstance(descriptor, dict) else None
        if actual_manifest != expected_identity["manifestDigest"]:
            raise RuntimeError(f"Running platform manifest does not match the OCI archive: {actual_manifest} != {expected_identity['manifestDigest']}")
        if verify_startup_retry:
            owner, rejected = _restore_after_retries(container, run_id)
        deadline = time.monotonic() + 90
        while True:
            running = docker("inspect", "--format", "{{.State.Running}}", container,
                             check=False).stdout.strip() == "true"
            if not running:
                logs = docker("logs", "--tail", "30", container, check=False)
                raise RuntimeError("image exited before serving REST/WebUI: "
                                   + logs.stdout[-3000:] + logs.stderr[-3000:])
            response = docker(
                "exec", container, "curl", "--fail", "--silent", "--max-time", "2",
                "http://127.0.0.1:20017/", check=False,
            )
            if response.returncode == 0 and "eMuleBB WebUI" in response.stdout:
                break
            if time.monotonic() >= deadline:
                logs = docker("logs", "--tail", "30", container, check=False)
                raise RuntimeError(
                    "image first-run daemon/WebUI did not start: " + logs.stdout[-3000:] + logs.stderr[-3000:]
                )
            time.sleep(1)
        uid = docker("exec", container, "id", "-u", "abc").stdout.strip()
        gid = docker("exec", container, "id", "-g", "abc").stdout.strip()
        owners = docker("exec", container, "stat", "-c", "%u:%g", "/config", "/data/incoming", "/data/temp").stdout.splitlines()
        docker("exec", container, "test", "-f", "/config/emulebb-rust/emulebb-rust-settings.toml")
        daemon = docker("exec", container, "pgrep", "-f", "/usr/lib/emulebb-rust/emulebb-rust")
        pid = daemon.stdout.strip()
        if re.fullmatch(r"[1-9][0-9]{0,9}", pid) is None:
            raise RuntimeError("Image smoke requires exactly one daemon PID")
        daemon_owner = docker("exec", container, "ps", "-o", "uid=,gid=", "-p", pid).stdout.split()
        ports = docker("port", container).stdout.strip()
        variant = docker("inspect", "--format", '{{index .Config.Labels "io.emulebb.image.variant"}}', container).stdout.strip()
        runtime = {}
        if variant in {"debian", "ubuntu"}:
            actual_architecture = docker("exec", container, "dpkg", "--print-architecture").stdout.strip()
            expected_architecture = architecture
        elif variant == "alpine":
            actual_architecture = docker("exec", container, "apk", "--print-arch").stdout.strip()
            expected_architecture = {"amd64": "x86_64", "arm64": "aarch64"}[architecture]
        else:
            raise RuntimeError("Image smoke requires an explicit Debian, Alpine or historical Ubuntu variant label")
        listener_health = verify_listener_health(container)
        auth_status = docker("exec", container, "curl", "--silent", "--max-time", "2", "--output", "/dev/null",
                             "--write-out", "%{http_code}", "http://127.0.0.1:20017/api/v1/status").stdout.strip()
        if ((uid, gid) != ("1234", "1235") or owners != ["1234:1235"] * 3
                or daemon_owner != ["1234", "1235"] or ports or actual_architecture != expected_architecture):
            raise RuntimeError(f"image PUID/PGID or volume contract failed: uid={uid}, gid={gid}, daemonOwner={daemon_owner}, owners={owners}")
        if auth_status != "401":
            raise RuntimeError(f"Image REST API must reject unauthenticated access, got {auth_status}")
        if variant == "debian":
            exposed = json.loads(docker("inspect", "--format", "{{json .Config.ExposedPorts}}", container).stdout)
            if not isinstance(exposed, dict) or set(exposed) != {"20017/tcp", "20019/tcp", "20020/udp"}:
                raise RuntimeError("Debian image exposed ports differ from the WebUI and peer contract")
            runtime = {"debianRuntime": debian_runtime(container, architecture), "exposedPorts": sorted(exposed)}
        app = authenticated_app(container, architecture, expected_source=expected_source,
                                expected_channel=expected_channel, expected_version=expected_version)
        if verify_startup_retry:
            if _running_owner(container, run_id) != owner:
                raise RuntimeError("Image-smoke container changed during startup recovery")
            runtime["startupRetry"] = {
                "supervisor": "s6", "cause": "invalid-settings", "rejectionsBeforeCorrection": rejected,
                "failedRetriesBeforeCorrection": rejected - 1, "dockerRestarts": 0,
                "sameContainer": True, "oneAuthenticatedDaemonAfterCorrection": True,
            }
        if verify_profile_ownership:
            if variant != "debian":
                raise RuntimeError("Archive profile verification requires the Debian image")
            runtime["profileSelection"] = _verify_archive_profile(container, pid)
        docker("stop", "--time", "30", container)
        shutdown = verify_daemon_shutdown(container, require_completion=require_shutdown_completion)
        return {
            "platform": platform,
            "imageVariant": variant, "osPackageArchitecture": actual_architecture,
            "firstRunProfile": True, "webui": True, "uid": int(uid), "gid": int(gid),
            "daemonUid": int(daemon_owner[0]), "daemonGid": int(daemon_owner[1]),
            "configOwner": owners[0], "incomingOwner": owners[1], "tempOwner": owners[2], "publishedPorts": 0,
            "networkFixture": "saved-eth0-interface-before-s6",
            "imageManifestDigest": actual_manifest, "imageConfigDigest": expected_identity["configDigest"],
            "unauthenticatedStatus": 401, **app, "restAuthentication": True, "gracefulShutdown": True,
            "daemonShutdown": shutdown,
            "networkIsolation": "internal-bridge", "dns": "loopback-only",
            "listenerReceiptHealth": listener_health, **runtime,
        }
    finally:
        original_error = sys.exception()
        cleanup_errors = []
        for arguments in (("rm", "--force", container), ("network", "rm", network)):
            try:
                cleanup = docker(*arguments, check=False)
                if cleanup.returncode:
                    raise RuntimeError(f"Could not remove owned image-smoke resource: {arguments[-1]}")
            except Exception as cleanup_error:
                cleanup_errors.append(str(cleanup_error))
        if cleanup_errors:
            detail = "Owned image-smoke cleanup failed: " + "; ".join(cleanup_errors)
            if original_error is None:
                raise RuntimeError(detail)
            original_error.add_note(detail)


def _nas_config(config: dict, image: str, mounts: dict[str, Path]) -> dict:
    """Check the exact producer topology before adapting it to a local fixture."""
    services = config.get("services", {})
    networks = config.get("networks", {})
    if set(config) - {"name", "services", "networks"} or set(services) != {NAS_SERVICE} or set(networks) != {"default"}:
        raise RuntimeError("NAS template requires one service and its project-owned default bridge")
    service = services[NAS_SERVICE]
    default_network = networks["default"]
    # WHY: Compose JSON serializes inherited command/entrypoint as null and default IPAM as an empty object.
    # Explicit command, entrypoint, and IPAM settings can change the producer topology.
    if (set(service) - {"image", "environment", "networks", "ports", "volumes", "command", "entrypoint"}
            or service.get("command") is not None or service.get("entrypoint") is not None
            or service.get("image") != image or service.get("environment") != NAS_IDENTITY
            or set(service.get("networks", {})) != {"default"}
            or set(default_network) - {"name", "ipam"} or default_network.get("ipam", {}) != {}
            or default_network.get("name") != config["name"] + "_default"):
        raise RuntimeError("NAS template changed the digest, identity, service isolation, or default bridge")
    ports = service.get("ports", [])
    bindings = {(port["target"], port["protocol"]): (port.get("host_ip", ""), int(port["published"])) for port in ports}
    if len(ports) != len(NAS_PORTS) or bindings != NAS_PORTS:
        raise RuntimeError("NAS template does not publish the documented REST, eD2K, and Kad ports")
    volumes = service.get("volumes", [])
    actual = {volume["target"]: (volume["type"], Path(volume["source"]), volume.get("read_only", False)) for volume in volumes}
    expected = {target: ("bind", path, target == "/shared") for target, path in mounts.items()}
    if len(volumes) != len(expected) or actual != expected:
        raise RuntimeError("NAS template requires writable config/data bind mounts and an optional read-only share")
    return service


def _plain_bundle(bundle: Path, root: Path, image: str, report: dict) -> list[str]:
    """Read and hash the exact producer entries without extracting member paths."""
    with bundle.open("rb") as stream:
        report["bundleSha256"] = hashlib.file_digest(stream, "sha256").hexdigest()
        stream.seek(0)
        with ZipFile(stream) as archive:
            entries = archive.infolist()
            if ({entry.filename for entry in entries} != PLAIN_FILES or len(entries) != len(PLAIN_FILES)
                    or any(not 0 < entry.file_size <= 128 * 1024 for entry in entries)):
                raise RuntimeError("Direct Compose bundle must contain exactly its YAML, .env, and setup guide")
            materials = {entry.filename: archive.read(entry) for entry in entries}
    lines = [line.strip() for line in materials[".env"].decode("utf-8").splitlines()
             if line.strip() and not line.lstrip().startswith("#")]
    if lines != [f"EMULEBB_IMAGE={image}"]:
        raise RuntimeError("Direct Compose .env must pin the selected Debian OCI index")
    report["composeSha256"] = {name: hashlib.sha256(data).hexdigest() for name, data in materials.items()}
    for name, data in materials.items():
        (root / name).write_bytes(data)
    return ["--env-file", str(root / ".env"), "-f", str(root / "compose.example.yaml")]


def _plain_config(config: dict, image: str) -> dict:
    """Require the distributed direct service before applying fixture-only changes."""
    networks = config.get("networks", {})
    services = config.get("services", {})
    volumes = config.get("volumes", {})
    project = config["name"]
    if (set(config) != {"name", "services", "networks", "volumes"} or set(services) != {NAS_SERVICE}
            or set(networks) != {"default"} or networks["default"].get("name") != project + "_default"
            or set(networks["default"]) - {"name", "ipam"} or networks["default"].get("ipam", {}) != {}
            or volumes != {name: {"name": f"{project}_{name}"} for name in PLAIN_VOLUMES.values()}):
        raise RuntimeError("Direct Compose template requires one daemon, a project bridge, and two owned volumes")
    service = services[NAS_SERVICE]
    if (set(service) - {"image", "environment", "networks", "ports", "volumes", "command", "entrypoint", "restart"}
            or service.get("command") is not None or service.get("entrypoint") is not None
            or service.get("image") != image or service.get("environment") != PLAIN_IDENTITY
            or set(service.get("networks", {})) != {"default"} or service.get("restart") != "unless-stopped"):
        raise RuntimeError("Direct Compose changed its digest, identity, or service defaults")
    ports = service.get("ports", [])
    bindings = {(port["target"], port["protocol"]): (port.get("host_ip", ""), int(port["published"])) for port in ports}
    if len(ports) != len(PLAIN_PORTS) or bindings != PLAIN_PORTS:
        raise RuntimeError("Direct Compose does not publish loopback WebUI and the documented peer ports")
    mounts = service.get("volumes", [])
    actual = {mount["target"]: (mount["type"], mount.get("source"), mount.get("read_only", False)) for mount in mounts}
    if len(mounts) != len(PLAIN_VOLUMES) or actual != {target: ("volume", name, False) for target, name in PLAIN_VOLUMES.items()}:
        raise RuntimeError("Direct Compose requires writable named profile and data volumes")
    return service


def _nas_loopback_mirror(image: str, mirror: str) -> int:
    match = NAS_MIRROR_IMAGE.fullmatch(mirror)
    if (NAS_PUBLIC_IMAGE.fullmatch(image) is None or match is None or int(match[1]) > 65535
            or image.rpartition("@")[2] != mirror.rpartition("@")[2]):
        raise ValueError("NAS mirror must use a loopback registry and the public OCI index digest")
    return int(match[1])


def _nas_image_identity(image: str, platform: str, *, mirror: str | None = None) -> dict[str, str]:
    mirror_port = _nas_loopback_mirror(image, mirror) if mirror is not None else None

    def manifest(reference: str) -> dict:
        digest = reference.rpartition("@")[2]
        if mirror_port is None:
            raw = docker("buildx", "imagetools", "inspect", "--raw", reference).stdout.encode()
            variants = (raw, raw.removesuffix(b"\n"))
        else:
            connection = http.client.HTTPConnection("127.0.0.1", mirror_port, timeout=15)
            try:
                connection.request("GET", "/v2/emulebb/emulebb-rust/manifests/" + digest, headers={
                    "Accept": "application/vnd.oci.image.index.v1+json, application/vnd.oci.image.manifest.v1+json",
                })
                response = connection.getresponse()
                if response.status != 200 or response.getheader("Docker-Content-Digest") != digest:
                    raise RuntimeError("Loopback registry did not return the expected OCI manifest")
                raw = response.read(1024 * 1024 + 1)
                variants = (raw,)
            finally:
                connection.close()
        if len(raw) > 1024 * 1024 or all("sha256:" + hashlib.sha256(data).hexdigest() != digest for data in variants):
            raise RuntimeError("Registry returned bytes that differ from the requested OCI digest")
        return json.loads(raw)

    if NAS_PUBLIC_IMAGE.fullmatch(image) is None:
        raise ValueError("NAS Compose smoke requires the immutable eMuleBB registry index")
    runtime_image = mirror or image
    matches = [entry["digest"] for entry in manifest(runtime_image)["manifests"]
               if f"{entry['platform']['os']}/{entry['platform']['architecture']}" == platform]
    if len(matches) != 1 or not re.fullmatch(r"sha256:[0-9a-f]{64}", matches[0]):
        raise RuntimeError("NAS image index must name exactly one native platform manifest")
    config = manifest(runtime_image.rpartition("@")[0] + "@" + matches[0])["config"]["digest"]
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", config):
        raise RuntimeError("NAS platform manifest has no valid OCI configuration digest")
    return {"imageManifestDigest": matches[0], "imageConfigDigest": config}


def _nas_lan_probe(tcp_port: int, udp_port: int) -> dict:
    # REST is bound before background eD2K/Kad startup begins.
    deadline = time.monotonic() + 30
    while True:
        try:
            return _lan_probe(tcp_port, udp_port)
        except (ConnectionError, TimeoutError) as error:
            if time.monotonic() >= deadline:
                raise RuntimeError("NAS eD2K and Kad did not become ready on the published ports") from error
            time.sleep(0.5)


def _nas_runtime(container: str, platform: str, version: str, project: str,
                 mounts: dict[str, Path], image_identity: dict[str, str], fixture_server_id: str | None,
                 *, expected_source: str | None = None, expected_channel: str | None = None,
                 named_volumes: dict[str, str] | None = None) -> dict:
    state, = json.loads(docker("container", "inspect", container).stdout)
    bridge = project + "_default"
    networks = state["NetworkSettings"]["Networks"]
    # Docker's containerd store reports the index in .Image. The verified
    # platform manifest already binds its OCI config digest.
    if (state.get("ImageManifestDescriptor", {}).get("digest") != image_identity["imageManifestDigest"]
            or state["Config"].get("Image") != image_identity.get("runtimeImage", image_identity["image"])
            or state["Config"]["Labels"].get("com.docker.compose.project") != project
            or not state["State"]["Running"] or state["HostConfig"]["NetworkMode"] != bridge
            or set(networks) != {bridge}):
        raise RuntimeError("NAS container does not match the pinned platform and owned Compose project")
    bridge_address = IPv4Address(networks[bridge]["IPAddress"])
    if not bridge_address.is_private or bridge_address.is_loopback or bridge_address.is_unspecified:
        raise RuntimeError("NAS peer address is not on the private fixture bridge")
    expected = {target: ("bind", str(path), target not in {"/shared", "/shares/media"})
                for target, path in mounts.items()}
    if named_volumes is not None:
        expected.update({target: ("volume", name, True) for target, name in named_volumes.items()})
        if state["Config"]["Labels"].get("io.emulebb.image.variant") != "debian":
            raise RuntimeError("Direct Compose must run the qualified Debian image")
    observed = {mount["Destination"]: (mount["Type"], mount.get("Name", mount["Source"]), mount["RW"])
                for mount in state["Mounts"]}
    if observed != expected:
        raise RuntimeError("Running NAS mounts differ from the verified Compose contract")
    ports = state["NetworkSettings"]["Ports"]
    published = {}
    for target, protocol in NAS_PORTS:
        address, = ports[f"{target}/{protocol}"] or [{}]
        if address.get("HostIp") != "127.0.0.1" or not 1 <= int(address["HostPort"]) <= 65535:
            raise RuntimeError("NAS fixture requires real loopback-only TCP and UDP port bindings")
        published[target] = int(address["HostPort"])
    deadline = time.monotonic() + 75
    while True:
        try:
            status, html = _host_http(published[20017], "/")
            if status == 200 and "eMuleBB WebUI" in html:
                break
        except (OSError, http.client.HTTPException):
            pass
        if time.monotonic() >= deadline:
            raise RuntimeError("NAS daemon did not serve the WebUI on the published REST port")
        time.sleep(0.5)
    if state["HostConfig"]["Dns"] != ["127.0.0.1"] or docker(
        "exec", container, "sh", "-ec", 'test -z "$(ip -4 route show default)"; test -z "$(ip -6 route show default)"',
        check=False,
    ).returncode:
        raise RuntimeError("NAS fixture unexpectedly has a public route or resolver")
    if _host_http(published[20017], "/api/v1/app")[0] != 401:
        raise RuntimeError("NAS REST accepted an unauthenticated request")
    app = authenticated_app(container, platform.removeprefix("linux/"), host_port=published[20017],
                            expected_source=expected_source, expected_channel=expected_channel, expected_version=version)
    pid = docker("exec", container, "pgrep", "-f", "/usr/lib/emulebb-rust/emulebb-rust").stdout.strip()
    if (not re.fullmatch(r"[1-9][0-9]{0,9}", pid)
            or docker("exec", container, "ps", "-o", "uid=,gid=", "-p", pid).stdout.split() != ["1234", "1235"]
            or docker("exec", container, "stat", "-c", "%u:%g", "/config", "/data/incoming", "/data/temp").stdout.splitlines()
            != ["1234:1235"] * 3):
        raise RuntimeError("NAS daemon or its mounted directories do not use the configured PUID/PGID")
    key = _configured_api_key(container)
    fixture_server_id = _start_isolated_lan_peer(
        lambda path, body: _host_http(published[20017], path, key, body=body, timeout=15), fixture_server_id,
    )
    return {"containerId": state["Id"], "startedAt": state["State"]["StartedAt"], "loopbackPorts": published,
            "bridgeIPv4": str(bridge_address), "fixtureServerId": fixture_server_id,
            **app, **_nas_lan_probe(published[20019], published[20020]), "webui": True, "unauthenticatedStatus": 401}


def _pull_nas_image(image: str, platform: str) -> None:
    try:
        docker("pull", "--platform", platform, image, timeout=180)
    except subprocess.CalledProcessError as error:
        raise RuntimeError(f"NAS image pull failed for {platform}: {_docker_diagnostic(error)}") from None


def _docker_diagnostic(error: subprocess.CalledProcessError) -> str:
    # Registry errors can include short-lived signed layer URLs.
    stderr = re.sub(r"https?://\S+", "[registry URL]", error.stderr or "")
    text = " ".join("".join(char if char.isprintable() else " " for char in stderr).split())
    return text[:600] or f"exit {error.returncode}, no Docker diagnostic"


def _nas_rest(runtime: dict) -> tuple[str, str]:
    return f"http://127.0.0.1:{runtime['loopbackPorts'][20017]}", _configured_api_key(runtime["containerId"])


def _nas_transfer_state(runtime: dict, download_id: str, ed2k_hash: str) -> tuple[dict, dict]:
    base, key = _nas_rest(runtime)
    detail = download_detail(base, key, download_id, expected_hash=ed2k_hash)
    if detail.get("sizeBytes") != NAS_TRANSFER_SIZE:
        raise RuntimeError("NAS fixture transfer size changed")
    return detail, download_part_totals(base, key, download_id)


def _nas_transfer_action(runtime: dict, operation: str, download_id: str) -> None:
    base, key = _nas_rest(runtime)
    receipt = request_json(base, "POST", f"/api/v1/downloads/{operation}", key,
                           {"ids": [download_id]}, expected_status=207)
    require_download_batch(receipt, download_id)


def _nas_begin_transfer(seeder: dict, receiver: dict) -> tuple[str, str, dict]:
    seed_base, seed_key = _nas_rest(seeder)
    shared = publish_shared_tree(seed_base, seed_key, root="/shared", file_name=NAS_FILE)
    file = shared["sharedFiles"]["matched"]
    ed2k_hash = file.get("hash", "")
    if (not re.fullmatch(r"[0-9a-f]{32}", ed2k_hash) or file.get("sizeBytes") != NAS_TRANSFER_SIZE
            or seeder["bridgeIPv4"] == receiver["bridgeIPv4"]):
        raise RuntimeError("NAS seeder did not publish the deterministic fixture on its own bridge address")
    link = ed2k_link_with_source(file["ed2kLink"], seeder["bridgeIPv4"], 20019)
    base, key = _nas_rest(receiver)
    job = request_json(base, "POST", "/api/v1/downloads", key,
                       {"source": {"type": "ed2k-link", "link": link}, "intent": "started"}, expected_status=201)
    download_id = require_download_id(job, expected_hash=ed2k_hash)

    def partial(*, stopped=False):
        detail, parts = _nas_transfer_state(receiver, download_id, ed2k_hash)
        if (parts["partCount"] == 2 and 0 < parts["verifiedBytes"] <= parts["presentBytes"] < NAS_TRANSFER_SIZE
                and detail.get("completedAt") is None and detail.get("payloadVerified") is False
                and (not stopped or (detail.get("intent"), detail.get("state")) == ("stopped", "stopped"))):
            return parts
        return None

    wait_for(partial, timeout_seconds=90, interval_seconds=0.25,
             description="NAS previously verified partial download", retry_exceptions=())
    _nas_transfer_action(receiver, "stop", download_id)
    checkpoint = wait_for(lambda: partial(stopped=True), timeout_seconds=30, interval_seconds=0.25,
                          description="NAS stopped partial download", retry_exceptions=())
    return download_id, ed2k_hash, checkpoint


def _nas_require_checkpoint(runtime: dict, download_id: str, ed2k_hash: str, checkpoint: dict) -> None:
    detail, parts = _nas_transfer_state(runtime, download_id, ed2k_hash)
    if ((detail.get("intent"), detail.get("state")) != ("stopped", "stopped")
            or detail.get("completedAt") is not None or detail.get("payloadVerified") is not False
            or parts["partCount"] != checkpoint["partCount"]
            or parts["verifiedBytes"] != checkpoint["verifiedBytes"]
            or not parts["verifiedBytes"] <= parts["presentBytes"] < NAS_TRANSFER_SIZE):
        raise RuntimeError("NAS lifecycle transition changed the stopped verified transfer checkpoint")


def _nas_finish_transfer(runtime: dict, download_id: str, ed2k_hash: str, digest: str) -> None:
    base, key = _nas_rest(runtime)
    destination = f"/data/incoming/{NAS_FILE}"
    _nas_transfer_action(runtime, "start", download_id)

    def completed():
        detail = download_detail(base, key, download_id, expected_hash=ed2k_hash)
        delivery = detail.get("delivery") or {}
        return (detail.get("state") == "completed" and detail.get("payloadVerified") is True
                and detail.get("sizeBytes") == NAS_TRANSFER_SIZE and delivery.get("state") == "delivered"
                and delivery.get("ownership") == "owned" and delivery.get("path") == destination) or None

    wait_for(completed, timeout_seconds=120, interval_seconds=1, description="NAS resumed file delivery",
             retry_exceptions=())
    owner = f"{NAS_IDENTITY['PUID']}:{NAS_IDENTITY['PGID']}"
    container = runtime["containerId"]
    size = docker("exec", "--user", owner, container, "stat", "-c", "%s", destination).stdout.strip()
    checksum = docker("exec", "--user", owner, container, "sha256sum", destination).stdout.split()
    if (size != str(NAS_TRANSFER_SIZE) or checksum != [digest, destination]
            or docker("exec", "--user", owner, container, "test", "-L", destination, check=False).returncode != 1):
        raise RuntimeError("NAS resumed payload differs from the exact fixture size or SHA-256")


def _require_native_linux(platform: str, check: str) -> None:
    architecture = {"x86_64": "amd64", "aarch64": "arm64"}.get(host_platform.machine())
    if (host_platform.system() != "Linux" or platform != f"linux/{architecture}"
            or docker("version", "--format", "{{.Server.Os}}/{{.Server.Arch}}").stdout.strip() != platform):
        raise RuntimeError(f"{check} requires Docker and Linux on the selected native CPU")


def smoke_compose(compose_file: Path, share_file: Path | None, image: str, platform: str,
                  version: str, scratch_root: Path, report: dict, *, plain: bool = False,
                  test_image: str | None = None, expected_source: str | None = None,
                  expected_channel: str | None = None, require_shutdown_completion: bool = False) -> None:
    """Run the direct or NAS bundle through the same native Compose lifecycle fixture."""
    _require_native_linux(platform, "Compose smoke")
    if getproxies().get("http") and not proxy_bypass("127.0.0.1"):
        raise RuntimeError("Compose transfer REST requires a direct loopback connection")
    if test_image is not None:
        _nas_loopback_mirror(image, test_image)
        if not (plain or share_file) or not re.fullmatch(r"[0-9a-f]{40}", expected_source or ""):
            raise ValueError("Prerelease Compose needs a read-only share fixture and exact source")
        report.update({"runtimeImage": test_image, "runtimeExecution": "native"})
    report.update(_nas_image_identity(image, platform, mirror=test_image))
    report["composeVersion"] = docker("compose", "version", "--short").stdout.strip()
    _pull_nas_image(test_image or image, platform)
    variant = "plain" if plain else "nas"
    share_target = "/shares/media" if plain else "/shared"
    with tempfile.TemporaryDirectory(prefix=f"{variant}-compose-smoke-", dir=scratch_root.resolve(strict=True)) as temporary:
        root = Path(temporary)
        project = f"emulebb-{variant}-smoke-" + uuid4().hex
        mounts = {} if plain else {"/config": root / "config", "/data": root / "data"}
        if plain or share_file:
            mounts[share_target] = root / "shared"
        for path in mounts.values():
            path.mkdir()
        if share_target in mounts:
            (mounts[share_target] / "read-probe").write_text("nas-shared-fixture\n", encoding="ascii")
        seed_targets = ("/shared",) if plain else ("/config", "/data", "/shared")
        seed_mounts = {target: root / ("seed-" + target[1:]) for target in seed_targets}
        for path in seed_mounts.values():
            path.mkdir()
        payload = hashlib.shake_256(b"emulebb NAS Compose transfer").digest(NAS_TRANSFER_SIZE)
        seed_digest = hashlib.sha256(payload).hexdigest()
        (seed_mounts["/shared"] / NAS_FILE).write_bytes(payload)
        del payload
        prefix = ("compose", "--project-name", project, "--project-directory", str(root))
        environment = dict(os.environ)
        if plain:
            for key in (*PLAIN_IDENTITY, "EMULEBB_IMAGE", "EMULEBB_WEBUI_BIND", "EMULEBB_PEER_BIND"):
                environment.pop(key, None)
            inputs = _plain_bundle(compose_file, root, image, report)
        else:
            environment.update({"EMULEBB_PUID": NAS_IDENTITY["PUID"], "EMULEBB_PGID": NAS_IDENTITY["PGID"],
                                "EMULEBB_CONFIG_DIR": str(mounts["/config"]), "EMULEBB_DATA_DIR": str(mounts["/data"]),
                                "EMULEBB_SHARED_DIR": str(mounts.get("/shared", ""))})
            inputs = ["--env-file", "/dev/null"]
            for name, source in (("compose.yaml", compose_file), ("compose.read-only-share.yaml", share_file)):
                if source is not None:
                    data = source.read_bytes()
                    (root / name).write_bytes(data)
                    inputs.extend(("-f", str(root / name)))
                    report.setdefault("composeSha256", {})[name] = hashlib.sha256(data).hexdigest()
        config = json.loads(docker(*prefix, *inputs, "config", "--format", "json", env=environment).stdout)
        if config["name"] != project:
            raise RuntimeError("Template escaped its disposable Compose project")
        service = _plain_config(config, image) if plain else _nas_config(config, image, mounts)
        report["templatePorts"] = service["ports"]
        if test_image is not None:
            override = root / "registry-override.json"
            override.write_text(json.dumps({"services": {NAS_SERVICE: {"image": test_image}}}), encoding="utf-8")
            adapted = json.loads(docker(*prefix, *inputs, "-f", str(override), "config", "--format", "json",
                                        env=environment).stdout)
            service["image"] = test_image
            if adapted != config:
                raise RuntimeError("Compose registry override changed fields other than the image reference")
            report["registryOverride"] = "loopback-image-only"
        named_volumes = None
        if plain:
            named_volumes = {target: config["volumes"][name]["name"] for target, name in PLAIN_VOLUMES.items()}
            service["environment"].update(NAS_IDENTITY)
            service["volumes"].append({"type": "bind", "source": str(mounts[share_target]),
                                       "target": share_target, "read_only": True})
        # WHY: Docker drops publications on an internal bridge. Only the owned
        # service gets NET_ADMIN to remove its own default route before /init.
        isolate = 'ip -4 route del default; test -z "$(ip -6 route show default)"'
        service.update({"platform": platform, "dns": ["127.0.0.1"], "cap_add": ["NET_ADMIN"],
                        "entrypoint": ["/bin/sh", "-ec", isolate + "; exec /init"],
                        "stop_grace_period": "30s",
                        "ports": [{"target": port, "protocol": proto, "host_ip": "127.0.0.1", "published": "0"}
                                  for port, proto in NAS_PORTS]})
        service["environment"].update({key: "" for key in (
            "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy",
        )})
        seed_service = deepcopy(service)
        seed_service["volumes"] = [
            {"type": "bind", "source": str(path), "target": target, "read_only": target == "/shared"}
            for target, path in seed_mounts.items()
        ]
        seed_named_volumes = None
        if plain:
            # The seeder needs the same owner-only profile modes as the main
            # service, even when the fixture checkout is on a WSL Windows mount.
            seed_named_volumes = {}
            for target, name in PLAIN_VOLUMES.items():
                key = f"{NAS_SEEDER}-{name}"
                owned_name = f"{project}_{key}"
                config["volumes"][key] = {"name": owned_name}
                seed_service["volumes"].append({"type": "volume", "source": key, "target": target})
                seed_named_volumes[target] = owned_name
        config["services"][NAS_SEEDER] = seed_service
        config["networks"]["default"].update({"driver": "bridge", "enable_ipv6": False})
        isolated = root / "isolated-compose.json"
        isolated.write_text(json.dumps(config), encoding="utf-8")

        def compose(*arguments: str, timeout: int = 60):
            try:
                return docker(*prefix, "--env-file", "/dev/null", "-f", str(isolated), *arguments,
                              env=environment, timeout=timeout)
            except subprocess.CalledProcessError as error:
                raise RuntimeError(f"Compose {arguments[0]} failed: {_docker_diagnostic(error)}") from None

        def container_id(service_name: str = NAS_SERVICE) -> str:
            container = compose("ps", "--all", "--quiet", service_name).stdout.strip()
            if not re.fullmatch(r"[0-9a-f]{64}", container):
                raise RuntimeError("NAS fixture requires exactly one owned container ID")
            return container

        def one_shot(command: str, service_name: str = NAS_SERVICE) -> None:
            compose("run", "--rm", "--no-deps", "--pull", "never", "--entrypoint", "/bin/sh", service_name,
                    "-ec", isolate + "; " + command, timeout=120)

        def capture(fixture_server_id: str | None = None) -> dict:
            return _nas_runtime(container_id(), platform, version, project, mounts, report, fixture_server_id,
                                expected_source=expected_source, expected_channel=expected_channel,
                                named_volumes=named_volumes)

        report["networkFixture"] = "ipv4-disposable-bridge-without-service-default-route; ephemeral-loopback-publications"
        marker_paths = ("/config/nas-smoke-proof", "/data/incoming/nas-smoke-proof", "/data/temp/nas-smoke-proof")
        try:
            settings = {"network.p2p.bindInterface": "eth0", "network.autoConnect": "false",
                        "network.kadEnabled": "true", "network.nat.enabled": "false"}
            one_shot(container_profile_setup_script(settings, uid=1234, gid=1235), NAS_SEEDER)
            # Bound the receiver below line rate so a verified partial is observable.
            one_shot(container_profile_setup_script(
                {**settings, "transfers.downloadLimitBytesPerSecond": str(512 * 1024)}, uid=1234, gid=1235))
            compose("up", "--detach", "--pull", "never", NAS_SERVICE, NAS_SEEDER)
            seeder = _nas_runtime(container_id(NAS_SEEDER), platform, version, project, seed_mounts, report, None,
                                  expected_source=expected_source, expected_channel=expected_channel,
                                  named_volumes=seed_named_volumes)
            first = capture()
            report["seeder"] = seeder
            identity = docker("exec", first["containerId"], "sha256sum",
                              "/config/emulebb-rust/emulebb-rust-settings.toml").stdout
            docker("exec", "--user", "1234:1235", first["containerId"], "sh", "-ec",
                   "for path; do echo nas-smoke-proof > \"$path\"; done", "sh", *marker_paths)
            if share_target in mounts:
                docker("exec", "--user", "1234:1235", first["containerId"], "grep", "-Fx", "nas-shared-fixture",
                       share_target + "/read-probe")
                if not docker("exec", first["containerId"], "touch", share_target + "/write-probe", check=False).returncode:
                    raise RuntimeError("The running Compose container can write to the read-only share")
            report["readOnlyShare"] = "passed" if share_target in mounts else "not-selected"

            def require_persistence(container: str) -> None:
                saved = docker("exec", container, "sha256sum", "/config/emulebb-rust/emulebb-rust-settings.toml").stdout
                if saved != identity:
                    raise RuntimeError("The NAS profile credential changed after the lifecycle transition")
                docker("exec", "--user", "1234:1235", container, "sh", "-ec",
                       "for path; do grep -Fx nas-smoke-proof \"$path\" || exit; done", "sh", *marker_paths)

            download_id, ed2k_hash, checkpoint = _nas_begin_transfer(seeder, first)
            report["transferResume"] = {"downloadId": download_id, "ed2kHash": ed2k_hash,
                                        "sizeBytes": NAS_TRANSFER_SIZE, "sha256": seed_digest,
                                        "verifiedPartialBytes": checkpoint["verifiedBytes"]}
            compose("restart", "--timeout", "30", NAS_SERVICE)
            restarted = capture(first["fixtureServerId"])
            if restarted["containerId"] != first["containerId"] or restarted["startedAt"] == first["startedAt"]:
                raise RuntimeError("NAS restart did not restart the same container")
            require_persistence(restarted["containerId"])
            _nas_require_checkpoint(restarted, download_id, ed2k_hash, checkpoint)
            report["transferResume"]["checkpointAfterRestart"] = True
            compose("up", "--detach", "--force-recreate", "--pull", "never", NAS_SERVICE)
            replaced = capture(first["fixtureServerId"])
            if replaced["containerId"] == first["containerId"]:
                raise RuntimeError("NAS replacement did not create a new container")
            require_persistence(replaced["containerId"])
            _nas_require_checkpoint(replaced, download_id, ed2k_hash, checkpoint)
            report["transferResume"]["checkpointAfterReplacement"] = True
            _nas_finish_transfer(replaced, download_id, ed2k_hash, seed_digest)
            report["transferResume"]["exactDeliveryVerified"] = True
            compose("stop", "--timeout", "30", NAS_SERVICE, NAS_SEEDER)
            shutdown = verify_daemon_shutdown(replaced["containerId"], require_completion=require_shutdown_completion)
            report.update({"started": first, "restarted": restarted, "replaced": replaced, "mountOwnership": NAS_IDENTITY,
                           "persistentProfileAndData": True, "gracefulShutdown": True, "daemonShutdown": shutdown})
            if plain:
                report["persistentNamedVolumes"] = True
        finally:
            original_error = sys.exception()
            cleanup_errors = []
            for service_name in (() if plain else (NAS_SERVICE, NAS_SEEDER)):
                try:
                    one_shot(f"chown -R {os.getuid()}:{os.getgid()} /config /data", service_name)
                except Exception as error:
                    cleanup_errors.append(str(error))
            try:
                down = ("down", "--remove-orphans", "--timeout", "30")
                compose(*down, *("--volumes",) if plain else ())
                ownership = f"label=com.docker.compose.project={project}"
                if (docker("ps", "--all", "--quiet", "--filter", ownership).stdout.strip()
                        or docker("network", "ls", "--quiet", "--filter", ownership).stdout.strip()):
                    raise RuntimeError("Fixture left owned Compose containers or networks after teardown")
                if plain and docker("volume", "ls", "--quiet", "--filter", ownership).stdout.strip():
                    raise RuntimeError("Fixture left owned Compose volumes after teardown")
            except Exception as error:
                cleanup_errors.append(str(error))
            if cleanup_errors:
                detail = "Compose fixture cleanup failed: " + "; ".join(cleanup_errors)
                report["cleanupError"] = detail
                if original_error is None:
                    raise RuntimeError(detail)
                original_error.add_note(detail)
            else:
                report["cleanup"] = "passed"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--archive", type=Path)
    mode.add_argument("--nas-compose", type=Path)
    mode.add_argument("--plain-compose", type=Path, help="Exact direct Compose bundle ZIP.")
    parser.add_argument("--nas-share", type=Path)
    parser.add_argument("--nas-test-image", help="Same OCI index at a disposable loopback registry.")
    parser.add_argument("--nas-expected-source-sha")
    parser.add_argument("--plain-test-image", help="Same Debian OCI index at a disposable loopback registry.")
    parser.add_argument("--plain-expected-source-sha")
    parser.add_argument("--scratch-root", type=Path)
    parser.add_argument("--release-version", help="Release version reported by the running daemon.")
    parser.add_argument("--expected-channel", choices=RELEASE_CHANNELS,
                        help="Expected channel reported by the running daemon.")
    parser.add_argument("--expected-source-sha", help="Full expected live daemon source SHA for an OCI archive.")
    parser.add_argument("--image", required=True)
    parser.add_argument("--platform", choices=("linux/amd64", "linux/arm64"), action="append")
    parser.add_argument("--report-path", type=Path)
    parser.add_argument("--verify-profile-ownership", action="store_true",
                        help="Check the Debian profile, database and lease on one native Linux --platform.")
    parser.add_argument("--verify-startup-retry", action="store_true",
                        help="Require repeated supervised startup errors and recovery on the same archive container.")
    parser.add_argument("--require-daemon-shutdown-completion", action="store_true",
                        help="Require exact-candidate SIGTERM and a successful daemon teardown marker")
    parser.add_argument("--run-id", default=uuid4().hex, help="Owner token for orchestration cleanup.")
    args = parser.parse_args()
    if args.verify_profile_ownership and not args.archive:
        parser.error("--verify-profile-ownership requires an isolated --archive smoke")
    if args.verify_startup_retry and not args.archive:
        parser.error("--verify-startup-retry requires an isolated --archive smoke")
    if not args.nas_compose and (args.nas_share or args.nas_test_image or args.nas_expected_source_sha):
        parser.error("NAS qualification options require --nas-compose")
    if not args.plain_compose and (args.plain_test_image or args.plain_expected_source_sha):
        parser.error("Direct Compose qualification options require --plain-compose")
    if args.nas_compose or args.plain_compose:
        if args.expected_source_sha is not None:
            parser.error("--expected-source-sha requires --archive")
        if not args.platform or len(args.platform) != 1 or not args.scratch_root or not args.release_version:
            parser.error("Compose requires one --platform, --scratch-root, and --release-version")
        plain = args.plain_compose is not None
        test_image = args.plain_test_image if plain else args.nas_test_image
        expected_source = args.plain_expected_source_sha if plain else args.nas_expected_source_sha
        if bool(test_image) != bool(expected_source):
            parser.error("Compose local mirror and trusted source inputs are required together")
        if args.expected_channel is not None and not re.fullmatch(r"[0-9a-f]{40}", expected_source or ""):
            parser.error("Compose channel verification requires the local mirror and its full trusted source SHA")
        variant = "plain" if plain else "nas"
        report = {"schema": f"emulebb.rust.{variant}-compose-smoke/1", "status": "failed", "image": args.image,
                  "platform": args.platform[0], "releaseVersion": args.release_version}
        try:
            smoke_compose(args.plain_compose or args.nas_compose, args.nas_share, args.image, args.platform[0],
                          args.release_version, args.scratch_root, report, plain=plain, test_image=test_image,
                          expected_source=expected_source, expected_channel=args.expected_channel,
                          require_shutdown_completion=args.require_daemon_shutdown_completion)
            report["status"] = "passed"
        except Exception as error:
            report["error"] = str(error)
            raise
        finally:
            if args.report_path:
                args.report_path.parent.mkdir(parents=True, exist_ok=True)
                args.report_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        print(json.dumps(report, sort_keys=True))
        return 0
    if args.scratch_root:
        parser.error("--scratch-root requires --nas-compose or --plain-compose")
    archive_identity = (args.release_version, args.expected_channel, args.expected_source_sha)
    if any(value is not None for value in archive_identity):
        if not all(archive_identity) or not args.release_version.strip():
            parser.error("OCI runtime identity requires --release-version, --expected-channel and --expected-source-sha")
        if re.fullmatch(r"[0-9a-f]{40}", args.expected_source_sha) is None:
            parser.error("--expected-source-sha must be a full lowercase commit SHA")
    if re.fullmatch(r"[0-9a-f]{32}", args.run_id) is None:
        parser.error("--run-id must be a lowercase UUID hex owner token")
    if not args.archive.is_file():
        raise RuntimeError(f"OCI archive is missing: {args.archive}")

    identities = oci_platform_identities(args.archive)
    selected = args.platform or ["linux/amd64", "linux/arm64"]
    if not selected or len(set(selected)) != len(selected) or set(selected) - identities.keys():
        raise RuntimeError("OCI archive does not contain exactly one image for every requested platform")
    if args.verify_profile_ownership:
        # Under user-space emulation /proc can identify the interpreter.
        # Require the native executable before inspecting descriptors.
        if len(selected) != 1:
            raise RuntimeError("Profile ownership requires one native platform per invocation")
        _require_native_linux(selected[0], "Profile ownership")
    with args.archive.open("rb") as stream:
        archive_sha256 = hashlib.file_digest(stream, "sha256").hexdigest()
    report = {"schema": "emulebb.rust.image-smoke/5", "status": "failed", "image": args.image,
              "archiveSha256": archive_sha256, "platforms": []}
    try:
        loaded = docker("load", "--input", str(args.archive), check=False)
        if loaded.returncode:
            raise RuntimeError("Docker could not load the OCI candidate: "
                               + loaded.stderr[-2000:] + loaded.stdout[-2000:])
        for platform in selected:
            report["platforms"].append(smoke_platform(
                args.image, platform, identities[platform], run_id=args.run_id, expected_version=args.release_version,
                expected_channel=args.expected_channel, expected_source=args.expected_source_sha,
                require_shutdown_completion=args.require_daemon_shutdown_completion,
                **({"verify_startup_retry": True} if args.verify_startup_retry else {}),
                **({"verify_profile_ownership": True} if args.verify_profile_ownership else {}),
            ))
        report["status"] = "passed"
    except Exception as error:
        report["error"] = str(error)
        raise
    finally:
        if args.report_path:
            args.report_path.parent.mkdir(parents=True, exist_ok=True)
            args.report_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
