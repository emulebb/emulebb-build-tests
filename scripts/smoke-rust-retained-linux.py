#!/usr/bin/env python3
"""Qualify the retained 66932609 AppImage FUSE and musl platform TLS paths."""
from __future__ import annotations

import argparse
from contextlib import contextmanager, suppress
import hashlib
import http.server
import json
import os
from pathlib import Path
import platform
import re
import runpy
import shutil
import signal
import socket
import ssl
import stat
import struct
import subprocess
import sys
import threading
import time
from zipfile import ZipFile


SOURCE = "66932609fbe75b4f4cfb78c3f9e0d6ef8d60e06e"
VERSION = "0.1.0-beta.2.nightly.20261204.g66932609"
REPO = "emulebb/emulebb-rust"
RUN_ID = 47302877981
RUN_ATTEMPT = "1"
SYSTEM_BUNDLE = Path("/etc/ssl/certs/ca-certificates.crt")
TOOLING = "6a5bc2e484f4faab08d0bd32d7b5949d534f5868"
PROFILE_BIND = "127.0.0.1"
MODES = ("appimage", "musl")
# Artifact ID, artifact ZIP digest, asset suffix, asset digest, manifest digest.
ASSETS = {
    ("x86_64", "appimage"): (
        15825807827, "c978d19d316a830fe2ae05224d2221e0cda21d6c8ab1e57b92c5dc2c76e6478d", "linux-x86_64.AppImage",
        "8cf304012df66f533c508177ea06fcdf16325c29ddccad74664b5734940acf12",
        "526c22a55b56f6972bd5d8e5090e47779bd368603c9ac0bbd2d698699361ff3f"),
    ("aarch64", "appimage"): (
        15826205006, "1fe2a36b3bcb14d0472c3d4c8573991b61cdd9d7ec89827ce1e99df72b391e11", "linux-aarch64.AppImage",
        "811edbe123ca2e1427bb52b3c9532a1fd28cac7a9e4d74d12b43bfa2aa527073",
        "73c43c2a04ee23b74ff6a6f64195de470678a4e2afc77be0de1b81ff59d57e0e"),
    ("x86_64", "musl"): (
        15827751041, "c34407d621bc3bdd29fe1ca94f0ed5076938e389435be4ee3b26bcb4ebc0c8d4", "linux-amd64-musl.tar.zst",
        "7581fed85eda80a59c19d495c816a437561519f71f8fd557d3d410b12de8a375",
        "195296065310553b1a05b02b8a1ea164629aa70d87a0cf76732f7de38ac5b1ca"),
    ("aarch64", "musl"): (
        15826973602, "a406f25506b8deef628413f47cb2a995c9e8a7f596a24a85bd84a0ddeaf2976a", "linux-arm64-musl.tar.zst",
        "b655beeb67d6a704e7e47e59aa37e58f92362d9a3f7a52bf6c96cd7adf42745d",
        "d2d8b76d17e64346ef6f5786956799f82e4b5741318795362cc1f4b3e1993f7f"),
}


def fail(message: str) -> None:
    raise RuntimeError(message)


def digest(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def output(*command) -> str:
    return subprocess.check_output(command, text=True, timeout=30).strip()


def target(args) -> tuple:
    if platform.system() != "Linux" or platform.machine() != args.machine:
        fail("The retained package must run on its matching native Linux CPU")
    return ASSETS[args.machine, args.mode]


def asset_name(suffix: str) -> str:
    return f"emulebb-rust-v{VERSION}-{suffix}"


def verify_manifest(asset: Path, asset_sha: str, manifest_sha: str, *, mode: str, machine: str) -> dict:
    manifest_file = asset.with_name(asset.name + ".manifest.json")
    if (asset.is_symlink() or not asset.is_file() or not 0 < asset.stat().st_size < 256 * 1024**2
            or manifest_file.is_symlink() or not manifest_file.is_file() or manifest_file.stat().st_size > 256 * 1024
            or digest(manifest_file) != manifest_sha or digest(asset) != asset_sha):
        fail("Retained package or manifest differs from the independently pinned bytes")
    manifest = json.loads(manifest_file.read_bytes())
    workflow = {"repository": REPO, "runId": str(RUN_ID), "runAttempt": RUN_ATTEMPT, "workflowSha": SOURCE}
    if (manifest.get("schema") != "emulebb.rust.package/2" or manifest.get("asset") != asset.name
            or manifest.get("version") != VERSION or manifest.get("sha256") != asset_sha
            or manifest.get("workflow") != workflow or manifest.get("sourceDirty") is not False
            or mode == "musl" and manifest.get("target") != f"{machine}-unknown-linux-musl"
            or manifest.get("source", {}).get("emulebbRust", {}).get("commit") != SOURCE):
        fail("Retained producer manifest does not bind the expected source, run and target")
    return manifest


def fetch(args) -> None:
    artifact, zip_sha, suffix, asset_sha, manifest_sha = target(args)
    run = json.loads(output("gh", "api", f"repos/{REPO}/actions/runs/{RUN_ID}"))
    metadata = json.loads(output("gh", "api", f"repos/{REPO}/actions/artifacts/{artifact}"))
    if (run.get("head_sha") != SOURCE or run.get("run_attempt") != int(RUN_ATTEMPT)
            or run.get("conclusion") != "success" or metadata.get("id") != artifact
            or metadata.get("expired") is not False or metadata.get("digest") != "sha256:" + zip_sha
            or metadata.get("workflow_run", {}).get("id") != RUN_ID
            or metadata.get("workflow_run", {}).get("head_sha") != SOURCE
            or not 0 < metadata.get("size_in_bytes", 0) <= 128 * 1024**2):
        fail("Retained artifact does not match the successful original producer run")
    args.work.mkdir(parents=True, exist_ok=False)
    envelope = args.work / "producer.zip"
    with envelope.open("xb") as stream:
        subprocess.run(["gh", "api", f"repos/{REPO}/actions/artifacts/{artifact}/zip"],
                       stdout=stream, stderr=subprocess.PIPE, check=True, timeout=120)
    if envelope.stat().st_size != metadata["size_in_bytes"] or digest(envelope) != zip_sha:
        fail("Retained producer artifact ZIP differs from its independently pinned digest")
    asset = args.work / asset_name(suffix)
    with ZipFile(envelope) as archive:
        entries = archive.infolist()
        if len(entries) > 30 or len({entry.filename for entry in entries}) != len(entries):
            fail("Retained producer ZIP has an unexpected or ambiguous inventory")

        def stage(name: str, limit: int):
            entry = archive.getinfo(name)
            if (Path(name).name != name or "/" in name or "\\" in name or entry.is_dir()
                    or stat.S_ISLNK(entry.external_attr >> 16) or not 0 < entry.file_size <= limit):
                fail("Retained producer ZIP member must be a bounded flat regular file")
            with archive.open(entry) as source, (args.work / name).open("xb") as destination:
                shutil.copyfileobj(source, destination)

        stage(asset.name, 256 * 1024**2)
        stage(asset.name + ".manifest.json", 256 * 1024)
        manifest = verify_manifest(asset, asset_sha, manifest_sha, mode=args.mode, machine=args.machine)
        sbom = manifest["sbom"]
        stage(sbom, 8 * 1024**2)
        if digest(args.work / sbom) != manifest["sbomSha256"]:
            fail("Retained producer SBOM differs from the pinned manifest")
    print(f"{args.mode} original artifact {artifact} verified")


def clean_checkout(path: Path, sha: str) -> None:
    def git(*parts):
        return output("git", "--no-replace-objects", "-C", str(path), *parts)
    if (re.fullmatch(r"[0-9a-f]{40}", sha) is None or git("rev-parse", "HEAD") != sha
            or Path(git("rev-parse", "--show-toplevel")).resolve() != path.resolve()
            or git("status", "--porcelain", "--untracked-files=all")):
        fail("Retained qualification requires the exact clean selected source checkout")


def actual_mount(process: subprocess.Popen) -> str | None:
    for proc in Path("/proc").iterdir():
        if not proc.name.isdecimal():
            continue
        try:
            fields = (proc / "stat").read_text().rsplit(")", 1)[1].split()
            if int(fields[2]) != process.pid:
                continue
            executable = (proc / "exe").resolve(strict=True)
        except (OSError, IndexError, ValueError):
            continue
        if not executable.is_file() or executable.name != "emulebb-rust":
            continue
        mounts = json.loads(output("findmnt", "--json", "-T", str(executable), "-o", "TARGET,FSTYPE"))
        fs, = mounts["filesystems"]
        root = Path(fs["target"])
        if fs["fstype"].startswith("fuse") and executable.is_relative_to(root):
            return str(root)
    return None


@contextmanager
def daemon(args, helpers, binary: Path, run: str, *, source_required: bool):
    from emule_test_harness import rust_client
    profile = args.work / run
    port = helpers["_available_port"]()
    key = helpers["API_KEY"]
    rust_client.write_rust_profile(profile, rust_repo=args.rust, rest_addr=PROFILE_BIND, rest_port=port,
                                  api_key=key, replace_servers=True, local_only_discovery=True, historical_schema=136,
                                  settings={"network.ed2kEnabled": False, "sharing.scanOnStartup": False,
                                            "storage.incomingDirectory": str(profile / "incoming"),
                                            "storage.tempDirectory": str(profile / "temp")})
    base_url = f"http://{PROFILE_BIND}:{port}"
    log_path = profile / "daemon.log"
    with log_path.open("x", encoding="utf-8") as log:
        process = subprocess.Popen([str(binary), "--profile", str(profile)], stdout=log, stderr=subprocess.STDOUT,
                                   start_new_session=True)
        try:
            app = helpers["_wait_for_rest"](base_url, process, log_path)
            cpu = {"x86_64": "x64", "aarch64": "arm64"}[args.machine]
            expected = {"sourceRevision": SOURCE, "version": VERSION, "channel": "nightly"} if source_required else None
            runtime = helpers["_app_metadata"](app, expected)
            try:
                helpers["_request"](base_url + "/api/v1/app")
            except RuntimeError as error:
                if getattr(error, "status", None) != 401:
                    raise
            else:
                fail("The packaged daemon accepted an unauthenticated REST request")
            if app["version"] != VERSION or app["platform"] != cpu:
                fail("The live daemon did not identify the retained version and CPU")
            if app.get("sourceRevision") not in (None, "unknown", SOURCE):
                fail("The live daemon reported a different source revision")
            if not source_required:
                runtime["reportedSourceRevision"] = app.get("sourceRevision")
            yield base_url, process, runtime
            helpers["_graceful_shutdown"](base_url, process)
        finally:
            # The group was created exclusively for this invocation, including its AppImage mount helper.
            if process.poll() is None:
                os.killpg(process.pid, signal.SIGTERM)
                try:
                    process.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    os.killpg(process.pid, signal.SIGKILL)
                    process.wait(timeout=10)


def appimage(args, asset: Path, helpers, receipt: dict) -> None:
    device = Path("/dev/fuse")
    if not device.exists() or not stat.S_ISCHR(device.stat().st_mode) or not os.access(device, os.R_OK | os.W_OK):
        fail("The native runner has no accessible /dev/fuse")
    receipt["fuseTool"] = output("fusermount3", "--version")
    asset.chmod(0o700)
    mounted = None
    with daemon(args, helpers, asset, "fuse-profile", source_required=True) as (base, process, runtime):
        mounted = actual_mount(process)
        if mounted is None:
            fail("The actual AppImage daemon does not execute from a FUSE filesystem")
        request = helpers["_request"]
        index = request(base + "/").decode()
        assets = helpers["_webui_asset_paths"](index)
        if "eMuleBB WebUI" not in index or not assets or not request(base + assets[0]):
            fail("The mounted AppImage did not serve its bundled WebUI")
        receipt.update(runtime, kernelFuseMount=True, webui=True, authenticatedRest=True)
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        if subprocess.run(["findmnt", "-n", "-M", mounted], capture_output=True, timeout=10).returncode == 1:
            receipt.update(gracefulShutdown=True, fuseUnmounted=True)
            return
        time.sleep(0.2)
    fail("The owned AppImage mount remained after the daemon shut down")


class TlsFixture(http.server.HTTPServer):
    def __init__(self, pem: Path, key: Path):
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        # Keep certificate alerts within the observed handshake rather than a later TLS 1.3 read.
        self.context.maximum_version = self.context.minimum_version = ssl.TLSVersion.TLSv1_2
        self.context.load_cert_chain(pem, key)
        self.alert = None
        self.http_seen = False
        super().__init__((PROFILE_BIND, 0), FixtureHandler)

    def get_request(self):
        stream, address = super().get_request()
        stream.settimeout(5)
        try:
            return self.context.wrap_socket(stream, server_side=True), address
        except ssl.SSLError as error:
            self.alert = error.reason
            stream.close()
            raise


class FixtureHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.server.http_seen = True
        # One tag-free, synthetic server.met row on a reserved documentation address.
        body = b"\x0e" + struct.pack("<I", 1) + b"\xcb\x00\x71\x08" + struct.pack("<HI", 4661, 0)
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_):
        pass


def tls_import(pem: Path, key: Path, base: str, request, api_key: str, *, accept: bool) -> str:
    with TlsFixture(pem, key) as server:
        server.timeout = 6
        task = threading.Thread(target=server.handle_request, daemon=True)
        task.start()
        url = f"https://{PROFILE_BIND}:{server.server_port}/server.met"
        try:
            result = request(base, "POST", "/api/v1/servers/operations/import-met-url", api_key, {"url": url})
        except Exception as error:
            if accept or getattr(error, "status", None) != 500:
                raise
            result = {}
        finally:
            task.join(timeout=8)
        if task.is_alive():
            fail("The bounded TLS fixture did not finish")
        if accept:
            if result != {"ok": True, "imported": True} or not server.http_seen or server.alert:
                fail("The packaged musl client did not import the trusted TLS document")
            return "imported"
        if result or server.http_seen or server.alert not in {
            "TLSV1_ALERT_UNKNOWN_CA", "SSLV3_ALERT_BAD_CERTIFICATE", "SSLV3_ALERT_CERTIFICATE_EXPIRED",
            "SSLV3_ALERT_CERTIFICATE_UNKNOWN", "TLSV1_ALERT_CERTIFICATE_UNKNOWN",
        }:
            fail(f"TLS negative control did not observe an expected certificate alert: {server.alert!r}")
        return server.alert


def musl(args, asset: Path, helpers, receipt: dict) -> None:
    bundle = args.work / "private-system-ca.pem"
    if not os.path.samefile(bundle, SYSTEM_BUNDLE):
        fail("Native TLS smoke requires the isolated distro trust bundle at its ordinary system path")
    extraction = args.work / "unpacked"
    extraction.mkdir()
    with subprocess.Popen(["zstd", "--decompress", "--stdout", str(asset)], stdout=subprocess.PIPE) as process:
        helpers["_extract_portable_stream"](process.stdout, extraction)
        if process.wait(timeout=30):
            fail("The retained musl archive could not be decompressed")
    binary = extraction / "emulebb-rust/emulebb-rust"
    audit = output("readelf", "-h", "-l", "-W", "-d", str(binary))
    machine = {"x86_64": "Advanced Micro Devices X86-64", "aarch64": "AArch64"}[args.machine]
    if "ELF64" not in audit or machine not in audit or re.search(r"\b(?:INTERP|NEEDED)\b", audit):
        fail("The retained musl executable does not match the selected static ELF target")
    receipt["staticElf"] = True
    fixtures = args.rust / "crates/emulebb-core/tests/tls-fixtures"
    for role in ("root", "valid", "expired"):
        output("openssl", "x509", "-inform", "DER", "-in", str(fixtures / f"{role}.der"),
               "-out", str(args.work / f"{role}.pem"))
    key = args.work / "fixture-key.pem"
    output("openssl", "pkey", "-inform", "DER", "-in", str(fixtures / "leaf-key.der"), "-out", str(key))
    request = helpers["request_json"]
    api_key = helpers["API_KEY"]
    catalog = lambda base: helpers["request_document"](base, "GET", "/api/v1/servers?limit=10", api_key)["data"]
    with daemon(args, helpers, binary, "untrusted-profile", source_required=False) as (base, _, runtime):
        before = catalog(base)
        receipt["untrustedLeaf"] = tls_import(args.work / "valid.pem", key, base, request, api_key, accept=False)
        if catalog(base) != before:
            fail("The rejected TLS request changed the fresh server catalog")
    with bundle.open("ab") as stream:
        stream.write(b"\n" + (args.work / "root.pem").read_bytes())
    with daemon(args, helpers, binary, "trusted-profile", source_required=False) as (base, _, runtime):
        receipt["trustedLeaf"] = tls_import(args.work / "valid.pem", key, base, request, api_key, accept=True)
        imported = catalog(base)
        if len(imported) != 1 or imported[0].get("address") != "203.0.113.8" or imported[0].get("port") != 4661:
            fail("The successful TLS import did not publish its exact synthetic server")
        receipt["expiredLeaf"] = tls_import(args.work / "expired.pem", key, base, request, api_key, accept=False)
        if catalog(base) != imported:
            fail("The expired certificate request changed the server catalog")
    receipt.update(runtime, authenticatedRest=True, gracefulShutdown=True,
                   trust="private-default-system-ca-bundle", tlsFixtureVersion="TLSv1.2")


def isolated_probe(args) -> None:
    if os.getuid() == 0 or {name for _, name in socket.if_nameindex()} != {"lo"}:
        fail("Execution requires a non-root loopback-only private network namespace")
    for key in tuple(os.environ):
        if key.lower().endswith("_proxy") or key in {"SSL_CERT_FILE", "SSL_CERT_DIR", "APPIMAGE_EXTRACT_AND_RUN", "APPIMAGE_EXTRACT"}:
            os.environ.pop(key)
    clean_checkout(args.rust, SOURCE)
    clean_checkout(args.harness, args.harness_sha)
    clean_checkout(args.tooling, TOOLING)
    contract = args.tooling / "docs/products/emulebb-rust/api/REST-API-OPENAPI.yaml"
    if Path(os.environ["EMULEBB_REST_OPENAPI_CONTRACT_PATH"]).resolve() != contract.resolve():
        fail("The selected exact Tooling REST contract must be inherited before launch")
    helpers = runpy.run_path(str(args.harness / "scripts/smoke-rust-release-package.py"))
    artifact, artifact_sha, suffix, asset_sha, manifest_sha = target(args)
    asset = args.work / asset_name(suffix)
    manifest = verify_manifest(asset, asset_sha, manifest_sha, mode=args.mode, machine=args.machine)
    helpers["_verify_package_manifest"](asset, SOURCE, VERSION, manifest.get("target"))
    receipt = {"schema": "emulebb.rust.retained-linux-smoke/1", "status": "failed", "mode": args.mode,
               "sourceSha": SOURCE, "producerRunId": RUN_ID, "producerArtifactId": artifact,
               "producerArtifactSha256": artifact_sha, "asset": asset.name, "assetSha256": asset_sha,
               "packageManifestSha256": manifest_sha, "sbomSha256": manifest["sbomSha256"],
               "harnessSha": args.harness_sha, "machine": args.machine, "kernel": platform.release(),
               "os": platform.freedesktop_os_release()["PRETTY_NAME"], "publishable": False}
    try:
        (appimage if args.mode == "appimage" else musl)(args, asset, helpers, receipt)
        receipt["status"] = "passed"
    except Exception as error:
        receipt["error"] = str(error)
        raise
    finally:
        (args.work / "retained-linux-smoke.json").write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")


def run_namespace(args) -> None:
    # Called only by this CLI inside new mount and network namespaces. Do not mutate the host CA store.
    if (os.geteuid() != 0 or not isinstance(args.uid, int) or args.uid <= 0
            or not isinstance(args.gid, int) or args.gid < 0
            or {name for _, name in socket.if_nameindex()} != {"lo"}
            or os.path.samefile("/proc/self/ns/mnt", "/proc/1/ns/mnt")
            or os.path.samefile("/proc/self/ns/net", "/proc/1/ns/net")):
        fail("Retained smoke preparation requires an owned isolated namespace and an unprivileged worker")
    subprocess.run(["ip", "link", "set", "lo", "up"], check=True, timeout=10)
    if args.mode == "musl":
        bundle = args.work / "private-system-ca.pem"
        with SYSTEM_BUNDLE.open("rb") as source, bundle.open("xb") as destination:
            shutil.copyfileobj(source, destination)
        os.chown(bundle, args.uid, args.gid)
        subprocess.run(["mount", "--bind", str(bundle), str(SYSTEM_BUNDLE)], check=True, timeout=10)
    os.execvp("setpriv", ["setpriv", "--reuid", str(args.uid), "--regid", str(args.gid), "--init-groups",
                        sys.executable, "-B", __file__, "inside", *sys.argv[2:]])


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("fetch", "probe", "namespace", "inside"))
    parser.add_argument("--mode", choices=MODES, required=True)
    parser.add_argument("--machine", choices=("x86_64", "aarch64"), required=True)
    parser.add_argument("--work", type=Path, required=True)
    for name in ("rust", "harness", "tooling"):
        parser.add_argument("--" + name, type=Path)
    parser.add_argument("--harness-sha")
    parser.add_argument("--uid", type=int)
    parser.add_argument("--gid", type=int)
    args = parser.parse_args()
    target(args)
    root = Path(os.environ["EMULEBB_WORKSPACE_OUTPUT_ROOT"]).resolve(strict=True)
    args.work = args.work.resolve()
    if not args.work.is_relative_to(root) or args.work == root:
        fail("Retained runtime storage must remain below the inherited output root")
    if args.action == "fetch":
        fetch(args)
        return
    if not all((args.rust, args.harness, args.tooling, args.harness_sha)) or not args.work.is_dir():
        parser.error("Probe requires the verified download, Rust, Harness and Tooling checkouts")
    if args.action == "probe":
        if os.getuid() == 0:
            fail("Run the retained smoke manager as the native runner user")
        subprocess.run(["sudo", "--preserve-env=EMULEBB_WORKSPACE_ROOT,EMULEBB_WORKSPACE_OUTPUT_ROOT,EMULEBB_REST_OPENAPI_CONTRACT_PATH",
                        "unshare", "--net", "--mount", "--propagation", "private", sys.executable, "-B", __file__,
                        "namespace", *sys.argv[2:], "--uid", str(os.getuid()), "--gid", str(os.getgid())],
                       check=True, timeout=250)
    elif args.action == "namespace":
        run_namespace(args)
    else:
        isolated_probe(args)


if __name__ == "__main__":
    main()
