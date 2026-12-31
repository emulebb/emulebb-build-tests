"""Boot and qualify one owned, isolated Android emulator guest."""
from __future__ import annotations

from functools import partial
import json
import hashlib
import http.client
from ipaddress import IPv4Address
import os
from pathlib import Path, PurePosixPath
import platform
import shutil
import signal
import socket
import subprocess
import re
import shlex
import time
import tomllib
from uuid import uuid4

from .android_guest_properties import page_size_from_auxv
from .bounded_process_output import AsyncBinaryCapture, rotated_path


TLS_CASES = {
    "core": (
        "http_client::tests::packaged_android_roots_are_nonempty_and_build_without_platform_initialization",
        "http_client::tests::missing_or_malformed_roots_fail_without_platform_fallback",
        "http_client::tests::controlled_ca_accepts_valid_tls_but_rejects_wrong_hostname_and_expiry",
        "http_client::tests::packaged_android_roots_do_not_trust_private_fixture_ca",
        "ed2k_net_drivers::http_client_tests::url_import_builder_rejects_private_fixture_ca",
    ),
    "daemon": ("discovery_bootstrap::tests::discovery_https_uses_verified_client_and_rejects_private_ca",),
}


def _tls_payload(root: Path, *, source_sha: str, manifest_sha256: str) -> dict:
    """Admit only the fixed source-bound Android TLS library test payloads."""
    if re.fullmatch(r"[0-9a-f]{40}", source_sha) is None or re.fullmatch(r"[0-9a-f]{64}", manifest_sha256) is None:
        raise ValueError("Android TLS proof requires immutable source and manifest identities")
    manifest = root / "manifest.json"
    if (root.is_symlink() or not root.is_dir() or manifest.is_symlink() or not manifest.is_file()
            or manifest.stat().st_size > 65536):
        raise RuntimeError("Android TLS proof requires its regular bounded payload manifest")
    raw = manifest.read_bytes()
    if hashlib.sha256(raw).hexdigest() != manifest_sha256:
        raise RuntimeError("Android TLS payload manifest identity differs")
    value = json.loads(raw)
    if (not isinstance(value, dict) or value.get("schema") != "emulebb.android.tls-payload/2"
            or value.get("status") != "passed" or value.get("abi") != "x86_64"
            or value.get("sourceDirty") is not False
            or value.get("source", {}).get("emulebbRust", {}).get("commit") != source_sha
            or not isinstance(value.get("files"), dict)
            or not {"core-tests", "daemon-tests", "emulebb-rust"} <= set(value["files"])
            or set(value["files"]) - {"core-tests", "daemon-tests", "emulebb-rust", "libc++_shared.so"}
            or not isinstance(value.get("buildIdentity"), dict)
            or value["buildIdentity"].get("sourceRevision") != source_sha
            or value["buildIdentity"].get("platform") != "x64"
            or value["buildIdentity"].get("build") != "release"
            or not isinstance(value["buildIdentity"].get("version"), str)
            or not value["buildIdentity"]["version"]
            or value["buildIdentity"].get("channel") not in {"development", "nightly", "stable"}):
        raise RuntimeError("Android TLS payload has inconsistent source, ABI or fixed files")
    for name, identity in value["files"].items():
        path = root / name
        if (not isinstance(identity, dict) or type(identity.get("sizeBytes")) is not int
                or not 0 < identity["sizeBytes"] <= 1024**3
                or re.fullmatch(r"[0-9a-f]{64}", identity.get("sha256", "")) is None
                or path.is_symlink() or not path.is_file() or not path.resolve().is_relative_to(root.resolve())
                or path.stat().st_size != identity["sizeBytes"]):
            raise RuntimeError("Android TLS payload file is missing, redirected or unbounded")
        with path.open("rb") as stream:
            digest = hashlib.file_digest(stream, "sha256").hexdigest()
        if digest != identity["sha256"]:
            raise RuntimeError("Android TLS payload file hash differs")
    return value


def _tls_case_result(text: str, case: str) -> dict:
    """Reject ignored, empty, extra or failed libtest runs, even with exit status zero."""
    summaries = re.findall(r"^test result: (.*)$", text, re.MULTILINE)
    results = re.findall(r"^test (\S+) \.\.\. (\S+)\s*$", text, re.MULTILINE)
    if (results != [(case, "ok")] or len(summaries) != 1
            or re.fullmatch(r"ok\. 1 passed; 0 failed; 0 ignored; 0 measured; [0-9]+ filtered out; finished in [0-9.]+s", summaries[0]) is None
            or "running 1 test\n" not in text or "panicked at" in text):
        raise RuntimeError("Android TLS proof did not execute exactly one successful required test")
    return {"name": case, "passed": 1, "failed": 0, "ignored": 0}


def _upload_tls_files(command, prefix: tuple[str, ...], directory: str, files: dict, progress: dict) -> None:
    # WHY: First boot and hashing a large libtest binary on an emulated CPU
    # can exceed the 10 s property-read timeout. Bound the entire upload too.
    deadline = time.monotonic() + 300

    def run(step: str, *args: str, limit: int = 30) -> str:
        progress["uploadStep"] = step
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("Android TLS file preparation exceeded its deadline")
        return command(*prefix, *args, timeout=min(limit, remaining))

    run("mkdir", "shell", "mkdir", "-m", "700", directory)
    for name, identity in files.items():
        progress["uploadFile"] = name
        target = directory + "/" + name
        run("push", "push", str(Path("/tls-payload") / name), target, limit=120)
        digest = run("sha256sum", "shell", "sha256sum", target, limit=120).split()
        if digest != [identity["sha256"], target]:
            raise RuntimeError("Android guest TLS payload hash differs from its source-bound bytes")
        run("chmod", "shell", "chmod", "500", target)
    progress.pop("uploadFile", None)
    progress.pop("uploadStep")


def _run_tls_payload(command, payload: dict, *, adb: str, child: dict, report_dir: Path, progress: dict) -> dict:
    """Run only the six owned TLS cases on the already-owned Android guest."""
    directory = "/data/local/tmp/emulebb-tls-" + uuid4().hex
    prefix = ("-s", "emulator-5554")
    results = []
    progress.update(stage="payload-upload", completedCases=[])
    try:
        _upload_tls_files(command, prefix, directory, payload["files"], progress)
        for role, cases in TLS_CASES.items():
            for case in cases:
                progress.update(stage="tls-test", activeCase=case)
                text = command(*prefix, "shell", "env", "LD_LIBRARY_PATH=" + directory,
                               directory + "/" + role + "-tests", "--exact", case,
                               "--test-threads=1", "--color", "never", timeout=30)
                # Only synthetic test names/results enter the public receipt.
                results.append(_tls_case_result(text + "\n", case))
                progress["completedCases"].append(case)
        progress.pop("activeCase", None)
        startup = _fresh_profile_startup(command, payload, directory, adb=adb, child=child, report_dir=report_dir, progress=progress)
        return {"schema": "emulebb.android.tls-execution/2", "status": "passed",
                "source": payload["source"], "files": payload["files"], "cases": results,
                "freshProfileRestReadiness": "passed", "startup": startup, "apkQualification": "not-run"}
    except BaseException as error:
        progress.setdefault("failureStage", progress["stage"])
        progress.setdefault("failureMessage", str(error))
        progress.setdefault("errorType", type(error).__name__)
        raise
    finally:
        # Fixed generated guest directory only; the fresh emulator is also
        # terminated by the existing outer owner after any failure or timeout.
        command(*prefix, "shell", "rm", "-rf", directory)


def _bootstrap_api_key(text: str) -> str:
    """Validate the actual generated bootstrap without logging or returning it in proof."""
    if len(text.encode("utf-8")) > 65536:
        raise RuntimeError("Android generated bootstrap exceeds its bound")
    try:
        value = tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        raise RuntimeError("Android generated bootstrap is not valid TOML") from None
    rest = value.get("rest")
    if (set(value) != {"rest"} or not isinstance(rest, dict)
            or not {"bind_addr", "api_key"} <= set(rest)
            or set(rest) - {"bind_addr", "api_key", "web_root_dir"}
            or rest["bind_addr"] != "0.0.0.0:20017"):
        raise RuntimeError("Android generated bootstrap must use the current snake_case bootstrap contract")
    key = rest["api_key"]
    if not isinstance(key, str) or len(key) < 32 or not all(33 <= ord(char) <= 126 for char in key):
        raise RuntimeError("Android generated bootstrap must provide a valid private API key")
    return key


def _rest_app(port: int, api_key: str | None = None) -> tuple[int, dict]:
    """Use only the owned loopback ADB forward, without inheriting HTTP proxies."""
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=2)
    try:
        connection.request("GET", "/api/v1/app", headers={} if api_key is None else {"X-API-Key": api_key})
        response = connection.getresponse()
        body = response.read(65537)
        if len(body) > 65536:
            raise RuntimeError("Android REST app response exceeds its bound")
        return response.status, json.loads(body) if response.status == 200 else {}
    finally:
        connection.close()


def _app_identity(document: dict, expected: dict) -> dict:
    """Require the current REST envelope and the actual running production build."""
    if not isinstance(document, dict):
        raise RuntimeError("Android REST app must return the current object envelope")
    app = document.get("data")
    if (not isinstance(document.get("meta"), dict) or document["meta"].get("apiVersion") != "v1"
            or not isinstance(app, dict) or app.get("name") != "eMuleBB" or app.get("apiVersion") != "v1"
            or not isinstance(app.get("lifecycle"), dict) or app["lifecycle"].get("state") != "running"
            or any(app.get(key) != value for key, value in expected.items())):
        raise RuntimeError("Android authenticated REST does not identify the requested running production daemon")
    return {**expected, "name": "eMuleBB", "apiVersion": "v1", "lifecycleState": "running"}


def _daemon_identity(command, pid: str, executable: str, sha256: str, cwd: str, *,
                     prefix=("-s", "emulator-5554")) -> tuple[str, str]:
    """Bind a guest PID to its executable bytes, invocation and kernel start time."""
    if re.fullmatch(r"[1-9][0-9]*", pid) is None:
        raise RuntimeError("Android daemon PID is invalid")
    proc = "/proc/" + pid
    if command(*prefix, "shell", "readlink", proc + "/exe") != executable:
        raise RuntimeError("Android daemon executable path differs; refusing to signal it")
    if command(*prefix, "shell", "readlink", proc + "/cwd") != cwd:
        raise RuntimeError("Android daemon working directory differs; refusing to signal it")
    if command(*prefix, "shell", "sha256sum", proc + "/exe").split() != [sha256, proc + "/exe"]:
        raise RuntimeError("Android daemon executable hash differs; refusing to signal it")
    if command(*prefix, "exec-out", "cat", proc + "/cmdline", binary=True) != executable.encode() + b"\0":
        raise RuntimeError("Android daemon invocation differs; refusing to signal it")
    stat = command(*prefix, "shell", "cat", proc + "/stat")
    leader, separator, fields = stat.rpartition(") ")
    values = fields.split()
    if (not separator or not leader.startswith(pid + " (") or len(values) < 20
            or re.fullmatch(r"[0-9]+", values[19]) is None):
        raise RuntimeError("Android daemon has no verifiable kernel process identity")
    return pid, values[19]


def _start_production_daemon(adb: str, child: dict, executable: str, cwd: str,
                             library_dir: str, report_dir: Path):
    """Own one foreground ADB exec; neither its key nor its private log is published."""
    pid_file = str(PurePosixPath(executable).parent / "owned-daemon.pid")
    script = ("cd " + shlex.quote(cwd) + " && printf '%s\\n' \"$$\" > " + shlex.quote(pid_file)
              + " && exec env LD_LIBRARY_PATH=" + shlex.quote(library_dir) + " " + shlex.quote(executable))
    process = subprocess.Popen([adb, "-P", "5037", "-s", "emulator-5554", "shell", "sh", "-c", shlex.quote(script)],
                               env=child, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                               stderr=subprocess.STDOUT, start_new_session=True)
    capture = AsyncBinaryCapture(report_dir / "daemon-startup.log", max_segment_bytes=65536, retained_segments=2)
    try:
        capture.start(process.stdout, stop_process=lambda: _stop_group(process))
    except BaseException:
        _stop_group(process)
        capture.close()
        raise
    return process, capture


def _classify_startup_error(text: bytes) -> dict:
    """Translate only source-owned failure families into fixed public codes."""
    text = text.lower()
    contexts = (
        (b"cannot link executable", "dynamic-linker"),
        (b"/system/bin/sh:", "shell-launch"),
        (b"env: exec", "shell-launch"),
        (b"expect rustls-platform-verifier to be initialized", "platform-verifier-uninitialized"),
        (b"failed to enumerate local interfaces", "interface-enumeration"),
        (b"p2pbindip or p2pbindinterface is required because no default-route ipv4 interface was detected", "p2p-default-route-missing"),
        (b"p2pbindip or p2pbindinterface is required because multiple default-route ipv4 interfaces were detected", "p2p-default-route-ambiguous"),
        (b"p2pbindip or p2pbindinterface is required when vpn guard blocks public p2p", "p2p-vpn-binding-required"),
        (b"failed to bind rest/webui tcp listener at", "rest-listener-bind"),
        (b"kad.listenport is required", "kad-listener-required"),
        (b"ed2k.listenport is required", "ed2k-listener-required"),
        (b"failed to generate ed2k secure-ident rsa keypair", "secure-ident-generation"),
        (b"invalid pkcs#8 ed2k secure-ident private key", "secure-ident-decode"),
        (b"failed to encode ed2k secure-ident private key", "secure-ident-encode"),
        (b"failed to encode ed2k secure-ident public key", "secure-ident-encode"),
        (b"exceeds stock maxpubkeysize", "secure-ident-size"),
        (b"failed to read ipfilter.dat at", "ip-filter-read"),
        (b"failed to create ed2k transfer root", "transfer-root-create"),
        (b"core settings snapshot is missing", "core-settings-missing"),
        (b"settings snapshot is missing", "settings-snapshot-missing"),
        (b"ed2k managed transfer path scan task panicked", "transfer-root-scan-task"),
        (b"failed to inventory ed2k transfer root", "transfer-root-inventory"),
        (b"ed2k managed transfer path recheck task panicked", "transfer-root-recheck-task"),
        (b"rest.web_root_dir must be an existing directory", "web-root-invalid"),
        (b"rest.web_root_dir must contain index.html", "web-root-invalid"),
        (b"failed to acquire exclusive ownership of profile", "profile-lock"),
        (b"profile is already in use", "profile-in-use"),
        (b"failed to open ownership lock for profile", "profile-lock-open"),
        (b"failed to resolve writable profile", "profile-resolution"),
        (b"failed to create default profile", "profile-directory"),
        (b"cannot locate the executable for its default profile", "executable-location"),
        (b"failed to resolve current executable path", "executable-location"),
        (b"failed to open metadata store under", "metadata-open"),
        (b"failed to parse settings", "bootstrap-parse"),
        (b"requires owner-only permissions", "bootstrap-permissions"),
        (b"rest.api_key", "bootstrap-key-validation"),
        (b"invalid canonical bootstrap template", "bootstrap-template"),
        (b"canonical rest bind_addr is missing", "bootstrap-template"),
        (b"failed to read settings", "bootstrap-read"),
        (b"failed to inspect settings", "bootstrap-read"),
        (b"failed to create log directory", "logging-initialization"),
        (b"failed to open retained logs under", "logging-initialization"),
        (b"failed to install the process logging subscriber", "logging-initialization"),
        (b"invalid nat config in metadata store", "nat-settings"),
        (b"failed to load daemon settings", "settings-load"),
        (b"failed to load kad settings", "settings-load"),
        (b"failed to load ed2k settings", "settings-load"),
        (b"failed to load nat settings", "settings-load"),
        (b"stored ed2k user hash identity", "secure-ident-state"),
        (b"stored ed2k secure-ident identity", "secure-ident-state"),
        (b"failed to create incoming dir", "incoming-directory"),
        (b"failed to create first-run discovery http client", "bootstrap-http-client"),
        # Bare SQLite errors identify a backend family, never an invented
        # recovery-function stage. Dynamic object names are not returned.
        (b"no such module: fts5", "sqlite-fts-unavailable"),
        (b"no such table:", "sqlite-schema-table"),
        (b"no such column:", "sqlite-schema-column"),
        (b"database is locked", "sqlite-busy"),
        (b"database disk image is malformed", "sqlite-corrupt"),
        (b"unable to open database file", "sqlite-open"),
        (b"attempt to write a readonly database", "sqlite-read-only"),
        (b"constraint failed", "sqlite-constraint"),
        (b"emulebb-rust-settings.toml", "bootstrap-file-error"),
        (b"daemon terminated with an error", "daemon-run-error"),
    )
    conditions = (
        (b"permission denied (os error 13)", "permission-denied"),
        (b"operation not permitted (os error 1)", "operation-not-permitted"),
        (b"operation not supported (os error 95)", "operation-not-supported"),
        (b"function not implemented (os error 38)", "not-implemented"),
        (b"read-only file system (os error 30)", "read-only-filesystem"),
        (b"address already in use (os error 98)", "address-in-use"),
        (b"no such file or directory (os error 2)", "missing-file"),
        (b"out of memory (os error 12)", "out-of-memory"),
        (b"no space left on device (os error 28)", "no-space"),
        (b"too many open files (os error 24)", "file-limit"),
        (b"invalid argument (os error 22)", "invalid-argument"),
        (b"resource temporarily unavailable (os error 11)", "temporarily-unavailable"),
        (b"no such device (os error 19)", "missing-device"),
        (b"network is unreachable (os error 101)", "network-unreachable"),
        (b"cannot assign requested address (os error 99)", "address-unavailable"),
    )
    return {"context": next((code for marker, code in contexts if marker in text), "unknown"),
            "systemCondition": next((code for marker, code in conditions if marker in text), "unknown")}


def _startup_failure_context(path: Path) -> dict:
    """Read only the existing bounded private console segments, never publish them."""
    chunks = []
    for candidate in (rotated_path(path, 1), path):
        if candidate.is_symlink() or not candidate.is_file() or candidate.stat().st_size > 65536:
            continue
        chunks.append(candidate.read_bytes())
    text = b"\n".join(chunks).lower()
    return {**_classify_startup_error(text), "errorSource": "private-console", "privateOutputAvailable": any(chunks),
            "bootstrapCreated": b"created emulebb profile" in text,
            "runtimeEntered": b"starting emulebb-rust" in text,
            "daemonRunErrorReported": b"daemon terminated with an error" in text}


def _retained_fatal_context(command, directory: str) -> dict:
    """Read only one exact fatal record from the producer's private daily JSONL files."""
    unknown = {"context": "unknown", "systemCondition": "unknown", "errorSource": "retained-jsonl"}
    prefix = ("-s", "emulator-5554")
    logs = directory + "/logs/"
    try:
        listing = command(*prefix, "shell", "ls", "-1", logs, check=False)
        names = listing.splitlines()
        if not names:
            return {**unknown, "fatalRecordStatus": "missing"}
        if len(names) > 2 or len(set(names)) != len(names) or any(
                re.fullmatch(r"emulebb-rust\.[0-9]{4}-[0-9]{2}-[0-9]{2}\.jsonl", name) is None for name in names):
            return {**unknown, "fatalRecordStatus": "unbounded"}
        fatal = []
        for name in sorted(names):
            path = logs + name
            command(*prefix, "shell", "test", "!", "-L", path)
            size = command(*prefix, "shell", "stat", "-c", "%s", path)
            if re.fullmatch(r"[0-9]+", size) is None or int(size) > 65536:
                return {**unknown, "fatalRecordStatus": "unbounded"}
            data = command(*prefix, "exec-out", "head", "-c", "65537", path, binary=True)
            if isinstance(data, bytes) and len(data) > 65536:
                return {**unknown, "fatalRecordStatus": "unbounded"}
            if not isinstance(data, bytes) or len(data) != int(size):
                return {**unknown, "fatalRecordStatus": "changed"}
            lines = data.splitlines()
            if len(lines) > 512 or any(len(line) > 32768 for line in lines):
                return {**unknown, "fatalRecordStatus": "unbounded"}
            for line in lines:
                if not line.strip():
                    continue
                record = json.loads(line.decode("utf-8"))
                if not isinstance(record, dict):
                    return {**unknown, "fatalRecordStatus": "malformed"}
                fields = record.get("fields")
                if (record.get("level") == "ERROR" and record.get("target") == "emulebb_rust"
                        and isinstance(fields, dict) and fields.get("message") == "daemon terminated with an error"):
                    error = fields.get("error")
                    if not isinstance(error, str) or not error or len(error.encode("utf-8")) > 32768:
                        return {**unknown, "fatalRecordStatus": "malformed"}
                    fatal.append(error)
        if len(fatal) != 1:
            return {**unknown, "fatalRecordStatus": "missing" if not fatal else "ambiguous"}
        return {**_classify_startup_error(fatal[0].encode("utf-8")), "errorSource": "retained-jsonl", "fatalRecordStatus": "matched"}
    except (ValueError, UnicodeError, RecursionError):
        return {**unknown, "fatalRecordStatus": "malformed"}
    except (RuntimeError, subprocess.TimeoutExpired):
        return {**unknown, "fatalRecordStatus": "unavailable"}


def _startup_file_flags(command, directory: str) -> dict:
    """Inspect only fixed fresh-profile file presence, without reading their data."""
    result = {}
    for key, name in (("bootstrapExists", "emulebb-rust-settings.toml"),
                      ("leaseExists", ".emulebb-profile.lock"), ("metadataExists", "emulebb-rust-metadata.db")):
        script = "if test -f " + shlex.quote(directory + "/" + name) + "; then printf present; else printf absent; fi"
        try:
            value = command("-s", "emulator-5554", "shell", "sh", "-c", shlex.quote(script))
        except (RuntimeError, subprocess.TimeoutExpired):
            continue
        if value in {"present", "absent"}:
            result[key] = value == "present"
    return result


def _fresh_profile_startup(command, payload: dict, directory: str, *, adb: str, child: dict, report_dir: Path, progress: dict) -> dict:
    """Prove an EXE-relative fresh profile, authenticated REST and owned graceful shutdown."""
    from .android_apk_lifecycle import require_fresh_seed_discovery_disabled

    prefix = ("-s", "emulator-5554")
    executable_dir, cwd = directory + "/startup-exe", directory + "/caller-cwd"
    executable = executable_dir + "/emulebb-rust"
    settings = executable_dir + "/emulebb-rust-settings.toml"
    sha256 = payload["files"]["emulebb-rust"]["sha256"]
    process = capture = None
    capture_closed = False
    port = pid = identity = None
    result = None
    try:
        progress["stage"] = "daemon-prepare"
        command(*prefix, "shell", "mkdir", "-m", "700", executable_dir, cwd)
        command(*prefix, "shell", "mv", directory + "/emulebb-rust", executable)
        progress["stage"] = "daemon-launch"
        process, capture = _start_production_daemon(adb, child, executable, cwd, directory, report_dir)
        progress["stage"] = "rest-forward"
        forward = command(*prefix, "forward", "--no-rebind", "tcp:0", "tcp:20017")
        if re.fullmatch(r"[1-9][0-9]*", forward) is None or int(forward) > 65535:
            raise RuntimeError("Android REST forward did not allocate a private loopback port")
        port = int(forward)
        progress["stage"] = "rest-wait-unauthenticated"
        deadline = time.monotonic() + 90
        while True:
            capture.raise_if_failed()
            exit_code = process.poll()
            if exit_code is not None:
                progress["daemonExitCode"] = exit_code
                # The foreground process is known to have exited. Drain the
                # existing bounded sink before classifying its final bytes.
                capture.close()
                capture_closed = True
                capture.raise_if_failed()
                progress["startupFailure"] = {
                    **_startup_failure_context(report_dir / "daemon-startup.log"),
                    **_startup_file_flags(command, executable_dir),
                }
                fatal = _retained_fatal_context(command, executable_dir)
                if (fatal["fatalRecordStatus"] == "matched" or progress["startupFailure"]["runtimeEntered"]
                        or progress["startupFailure"]["daemonRunErrorReported"]):
                    # Once normal runtime logging exists, only its exact fatal
                    # error field may choose a cause. Warnings are not evidence.
                    progress["startupFailure"].update(fatal)
                raise RuntimeError("Android production daemon exited before fresh-profile REST readiness")
            try:
                status, _document = _rest_app(port)
            except (OSError, TimeoutError, http.client.HTTPException):
                status = None
            if status == 401:
                break
            if status is not None:
                raise RuntimeError("Android unauthenticated REST must reject access with HTTP 401")
            if time.monotonic() >= deadline:
                raise RuntimeError("Android fresh-profile REST did not become ready within its bound")
            time.sleep(0.25)
        # Bind the process before reading its bootstrap or authenticating, then
        # compare again before signalling: two adjacent post-proof reads would
        # not establish that the same owned process served the whole proof.
        progress["stage"] = "daemon-admission"
        pid = command(*prefix, "shell", "cat", executable_dir + "/owned-daemon.pid")
        identity = _daemon_identity(command, pid, executable, sha256, cwd)
        progress["stage"] = "bootstrap-check"
        command(*prefix, "shell", "test", "!", "-e", cwd + "/emulebb-rust-settings.toml")
        command(*prefix, "shell", "test", "!", "-L", settings)
        if command(*prefix, "shell", "stat", "-c", "%a", settings) != "600":
            raise RuntimeError("Android generated bootstrap is not owner-only")
        key = _bootstrap_api_key(command(*prefix, "shell", "head", "-c", "65537", settings))
        progress["stage"] = "rest-authenticated"
        status, document = _rest_app(port, key)
        if status != 200:
            raise RuntimeError("Android authenticated REST must accept the generated API key")
        progress["stage"] = "app-identity"
        app = _app_identity(document, payload["buildIdentity"])
        progress["stage"] = "fresh-seed-discovery"
        require_fresh_seed_discovery_disabled(port, key)
        progress["stage"] = "shutdown-identity"
        if _daemon_identity(command, pid, executable, sha256, cwd) != identity:
            raise RuntimeError("Android daemon PID was reused before graceful shutdown")
        progress["stage"] = "shutdown-term"
        command(*prefix, "shell", "kill", "-TERM", pid)
        progress["stage"] = "shutdown-wait"
        if process.wait(timeout=30) != 0:
            raise RuntimeError("Android production daemon did not exit gracefully after SIGTERM")
        result = {"schema": "emulebb.android.first-launch/1", "status": "passed", "app": app,
                  "profilePlacement": "executable-directory", "callerCwdDifferent": True,
                  "bootstrapSnakeCase": True, "bootstrapOwnerOnly": True,
                  "unauthenticatedStatus": 401, "authenticatedStatus": 200,
                  "shutdown": {"signal": "SIGTERM", "identityVerified": True, "exitCode": 0, "graceful": True},
                  "webuiReadiness": "not-run", "apkQualification": "not-run", "physicalDeviceQualification": "not-run"}
    except BaseException as error:
        progress.setdefault("failureStage", progress["stage"])
        progress.setdefault("failureMessage", str(error))
        progress.setdefault("errorType", type(error).__name__)
        raise
    finally:
        try:
            if process is not None and process.poll() is None:
                # On a failed proof, signal only an identity already admitted by
                # this owner. Otherwise the outer owned emulator teardown is the
                # fail-safe; never guess or kill a possibly reused guest PID.
                try:
                    if identity is not None and _daemon_identity(command, pid, executable, sha256, cwd) == identity:
                        command(*prefix, "shell", "kill", "-KILL", pid)
                finally:
                    _stop_group(process)
        finally:
            try:
                if capture is not None:
                    if not capture_closed:
                        capture.close()
                    capture.raise_if_failed()
            finally:
                if port is not None:
                    progress["stage"] = "cleanup-forward"
                    command(*prefix, "forward", "--remove", "tcp:" + str(port))
    result["shutdown"]["forwardRemoved"] = True
    return result


def validate_guest(properties: dict[str, str], *, api: int, page_size: int) -> dict:
    """Require a stable x86_64 emulator and the requested actual guest page size."""
    if (properties.get("sdk") != str(api) or properties.get("codename") != "REL"
            or properties.get("machine") != "x86_64" or properties.get("pageSize") != str(page_size)
            or "x86_64" not in properties.get("abis64", "").split(",")
            or properties.get("qemu") != "1"):
        raise RuntimeError("Booted Android guest SDK/ABI/page size/stability does not match the selected image")
    return {"sdk": api, "codename": "REL", "machine": "x86_64", "pageSize": page_size,
            "supported64BitAbis": properties["abis64"].split(","), "emulator": True}


def _stop_group(process: subprocess.Popen | None) -> None:
    if process is None or process.poll() is not None:
        return
    try:
        group = os.getpgid(process.pid)
    except ProcessLookupError:
        process.wait(timeout=5)
        return
    if group != process.pid:
        raise RuntimeError("Refusing to stop an emulator process outside its owned process group")
    try:
        os.killpg(process.pid, signal.SIGTERM)
    except ProcessLookupError:
        process.wait(timeout=5)
        return
    try:
        process.wait(timeout=10)
    except subprocess.TimeoutExpired:
        os.killpg(process.pid, signal.SIGKILL)
        process.wait(timeout=5)


def _ini(path: Path, values: dict[str, str]) -> None:
    # AVD files have no sections. Fixed keys and validated owned paths avoid
    # invoking a launcher that could select or download a different image.
    if any("\n" in value or "\r" in value for value in values.values()):
        raise ValueError("Android AVD values cannot contain line separators")
    path.write_text("".join(f"{key}={value}\n" for key, value in values.items()), encoding="utf-8")


def _disable_portal_checks(shell):
    shell("settings", "put", "global", "captive_portal_mode", "0")
    if shell("settings", "get", "global", "captive_portal_mode") != "0":
        raise RuntimeError("Could not disable captive portal checks in the disposable guest")


def _guest_addresses(shell):
    """Match the active address without recording an interface name or IP."""
    addresses = shell("ip", "-o", "-4", "address", "show")
    rows = re.findall(r"(?m)^\d+:\s+([^\s@]+)(?:@\S+)?\s+inet\s+([0-9.]+)/", addresses)
    networks = {}
    for name, address in rows:
        kind = "other"
        if re.fullmatch(r"wlan\d+", name):
            kind = "wifi"
        elif name.startswith(("rmnet", "ccmni")):
            kind = "cellular"
        elif re.fullmatch(r"eth\d+", name):
            kind = "ethernet"
        networks[address] = kind if address not in networks else "ambiguous"
    return {ip for ip, kind in networks.items() if kind == "wifi"}, networks


def _airplane_mode(shell, enabled):
    shell("cmd", "connectivity", "airplane-mode", "enable" if enabled else "disable")
    if shell("settings", "get", "global", "airplane_mode_on") != ("1" if enabled else "0"):
        raise RuntimeError("Could not switch the disposable guest radio")


def _switch_wifi(shell, api, connected):
    # Wi-Fi may stay suppressed if enabled during airplane mode. Cycle
    # both together while mobile data and off-guest traffic remain blocked.
    _airplane_mode(shell, not connected)
    if api == 37:
        shell("cmd", "wifi", "set-wifi-enabled", "enabled" if connected else "disabled")
    else:
        shell("svc", "wifi", "enable" if connected else "disable")


# These hosted images have stalled at the initial network wait in
# isolation. App readiness still requires a working per-UID route.
_HOSTED_NETWORK_APIS = frozenset({31, 32, 34})


def _prepare_hosted_apk_network(command, api: int) -> None:
    """Settle the simulated route before installing the signed APK."""
    from .android_apk_lifecycle import APPLICATION_ID, PREFIX, _startup_routes

    def shell(*args):
        return command(*PREFIX, "shell", *args)

    if (api not in _HOSTED_NETWORK_APIS or shell("getprop", "ro.kernel.qemu") != "1"
            or shell("getprop", "ro.debuggable") != "1" or shell("getprop", "sys.boot_completed") != "1"
            or shell("getprop", "ro.build.version.sdk") != str(api) or shell("id", "-u") != "2000"
            or shell("am", "get-current-user") != "0" or shell("pm", "list", "packages", "-u", APPLICATION_ID)):
        raise RuntimeError("Hosted Android network preparation requires a fresh debuggable guest")

    def settled(connected: bool, seconds: int) -> bool:
        deadline = time.monotonic() + seconds
        previous = stable_since = None
        while time.monotonic() < deadline:
            wifi, networks = _guest_addresses(shell)
            now = time.monotonic()
            if now >= deadline:
                return False
            if wifi != previous:
                previous, stable_since = wifi, now
            if now - stable_since >= 2 and "ambiguous" not in networks.values():
                if not connected and not wifi:
                    return True
                if connected and len(wifi) == 1:
                    try:
                        address = IPv4Address(next(iter(wifi)))
                    except ValueError:
                        return False
                    if (not (address.is_unspecified or address.is_loopback or address.is_link_local
                             or address.is_multicast or address == IPv4Address("255.255.255.255"))
                            and _startup_routes(shell)["frameworkDefault"] == "present" and time.monotonic() < deadline):
                        return True
            time.sleep(0.5)
        return False

    # The guest cannot reach a captive portal in the loopback-only container.
    # Recreate the simulated route at most once, before app execution.
    # The daemon still has to establish its own per-UID route and authenticate.
    _disable_portal_checks(shell)
    if settled(True, 8):
        return
    shell("svc", "data", "disable")
    _switch_wifi(shell, api, False)
    if settled(False, 30):
        _switch_wifi(shell, api, True)
        if settled(True, 75):
            return
    raise RuntimeError("Hosted Android guest lacks stable IPv4 before APK installation")


def _set_interactive_power(command, *, enabled: bool) -> None:
    """Hold a disposable AVD awake on AC, USB or wireless power only during UI checks."""
    settings = ("-s", "emulator-5554", "shell", "settings")
    value = "7" if enabled else "0"
    # WHY: Cold boot can reset Settings. Repeat only this idempotent setting
    # on drift, never a service action or a failed lifecycle observation.
    for attempt in range(3):
        if attempt:
            time.sleep(1)
        command(*settings, "put", "global", "stay_on_while_plugged_in", value)
        if command(*settings, "get", "global", "stay_on_while_plugged_in") == value:
            return
    raise RuntimeError("Owned Android emulator did not retain the requested display power setting")


def probe_guest(*, sdk_root: Path, image_dir: Path, api: int, page_size: int,
                output_root: Path, report_dir: Path, boot_timeout: float = 300,
                tls_source_sha: str | None = None, tls_manifest_sha256: str | None = None,
                apk_source_sha: str | None = None, apk_manifest_sha256: str | None = None,
                apk_manifest_name: str | None = None, apk_soak_seconds: int = 0,
                apk_peer_manifest_sha256: str | None = None, apk_rust_source: Path | None = None,
                expected_cert_sha256: str | None = None, universal_api28: bool = False,
                exercise_apk36_recovery: bool = False, apk34_rollback_preflight: bool = False,
                upgrade_baseline_source_sha: str | None = None, upgrade_baseline_manifest_sha256: str | None = None,
                upgrade_baseline_manifest_name: str | None = None, upgrade_baseline_schema: int | None = None,
                upgrade_target_schema: int | None = None) -> Path:
    """Boot one fresh guest in an isolated container and stop only owned resources."""
    if (platform.system() != "Linux" or platform.machine() != "x86_64" or os.getuid() == 0
            or not Path("/.dockerenv").is_file() or {name for _, name in socket.if_nameindex()} != {"lo"}):
        raise RuntimeError("Android boot probes require non-root native x86_64 Docker with network isolation")
    if api < 28 or page_size not in {4096, 16384} or not 0 < boot_timeout <= 600:
        raise ValueError("Select a supported Android API/page size and bounded boot timeout")
    if (tls_source_sha is None) != (tls_manifest_sha256 is None):
        raise ValueError("Android TLS proof requires both source and payload manifest identities")
    payload = None if tls_source_sha is None else _tls_payload(
        Path("/tls-payload"), source_sha=tls_source_sha, manifest_sha256=tls_manifest_sha256)
    apk_values = (apk_source_sha, apk_manifest_sha256, apk_manifest_name, expected_cert_sha256)
    if any(value is not None for value in apk_values) and not all(value is not None for value in apk_values):
        raise ValueError("APK proof requires source, manifest hash, manifest filename and trusted expected certificate")
    if universal_api28 and apk_source_sha is None:
        raise ValueError("Universal API 28 qualification requires a selected signed APK")
    if type(apk_soak_seconds) is not int or not 0 <= apk_soak_seconds <= 7 * 86400:
        raise ValueError("APK observation must be bounded to at most seven days")
    if exercise_apk36_recovery and (api != 36 or not universal_api28 or apk_source_sha is None):
        raise ValueError("Recovery replay requires the API 36 guest and signed APK")
    if apk34_rollback_preflight and (api != 34 or page_size != 4096 or not universal_api28 or apk_source_sha is None):
        raise ValueError("Rollback snapshot preflight requires the API 34 guest and signed APK")
    upgrade_inputs = (upgrade_baseline_source_sha, upgrade_baseline_manifest_sha256, upgrade_baseline_manifest_name,
                      upgrade_baseline_schema, upgrade_target_schema)
    upgrade = any(item is not None for item in upgrade_inputs)
    if upgrade and (not all(upgrade_inputs) or not 0 < upgrade_baseline_schema <= upgrade_target_schema
                    or api != 34 or page_size != 4096 or not universal_api28
                    or apk_source_sha is None or apk34_rollback_preflight or exercise_apk36_recovery or apk_soak_seconds):
        raise ValueError("Signed profile upgrade requires two APKs and the dedicated API 34 guest")
    if apk_soak_seconds and apk_source_sha is None:
        raise ValueError("APK observation requires an admitted APK")
    apk_payload, peer_payload, upgrade_baseline = None, None, None
    older_apk = False
    if apk_source_sha is not None:
        from .android_apk_lifecycle import OLDER_ANDROID_APIS, SUPPORTED_ANDROID_APIS, admit_payload
        older_apk = universal_api28 and api in OLDER_ANDROID_APIS
        if payload is not None or (not older_apk and api not in SUPPORTED_ANDROID_APIS):
            allowed = "28–37" if universal_api28 else "31–37"
            raise ValueError(f"APK proof requires its own Android API {allowed} guest")
        if older_apk and (page_size != 4096 or apk_peer_manifest_sha256 is not None
                          or apk_rust_source is not None or apk_soak_seconds):
            raise ValueError("Android API 28–30 basic qualification requires a 4K guest without peer or endurance inputs")
        apk_payload = admit_payload(Path("/apk-payload"), apk_manifest_name,
                                    source_sha=apk_source_sha, manifest_sha256=apk_manifest_sha256,
                                    expected_cert_sha256=expected_cert_sha256, universal_api28=universal_api28)
        if upgrade:
            from .android_apk_lifecycle import admit_upgrade_baseline
            from .android_apk_upgrade import require_upgrade_pair

            upgrade_baseline = admit_upgrade_baseline(
                Path("/apk-baseline"), upgrade_baseline_manifest_name, source_sha=upgrade_baseline_source_sha,
                manifest_sha256=upgrade_baseline_manifest_sha256, expected_cert_sha256=expected_cert_sha256,
            )
            require_upgrade_pair(upgrade_baseline, apk_payload)
        if not older_apk:
            from .android_apk_peer import admit_peer

            if apk_peer_manifest_sha256 is None or apk_rust_source is None or not apk_rust_source.is_dir():
                raise ValueError("APK qualification requires its source-bound native peer and selected Rust source")
            peer_payload = admit_peer(Path("/apk-peer-payload"), manifest_sha256=apk_peer_manifest_sha256,
                                      identity=apk_payload["buildIdentity"], expected_abi="x86_64")
            if not upgrade:
                from .rust_webui_live_proof import require_file_link_browser
                require_file_link_browser()
    elif apk_peer_manifest_sha256 is not None or apk_rust_source is not None:
        raise ValueError("APK peer inputs require an admitted application payload")
    output_root, sdk_root, image_dir = output_root.resolve(), sdk_root.resolve(), image_dir.resolve()
    if (report_dir.is_symlink() or report_dir.exists() or not report_dir.resolve().is_relative_to(output_root)
            or report_dir.resolve() == output_root or not image_dir.is_relative_to(sdk_root / "system-images")
            or not (image_dir / "system.img").is_file() or not output_root.is_dir()):
        raise RuntimeError("Android boot requires a fresh output directory and installed SDK system image")
    # WHY: the supported container has only loopback and no published ports.
    # Refuse an existing ADB listener rather than adopting or stopping it.
    with socket.socket() as listener:
        if listener.connect_ex(("127.0.0.1", 5037)) == 0:
            raise RuntimeError("Android boot probe requires an unused private ADB server port")
    emulator, adb = str(sdk_root / "emulator/emulator"), str(sdk_root / "platform-tools/adb")
    acceleration = subprocess.run([emulator, "-no-window", "-accel-check"], stdin=subprocess.DEVNULL,
                                  capture_output=True, text=True, timeout=30, check=False)
    if acceleration.returncode != 0:
        raise RuntimeError("Android guest boot requires usable KVM; software emulation is not a qualification fallback")
    report_dir.mkdir(parents=True, exist_ok=False, mode=0o700)
    home, avds, temporary = (report_dir / name for name in ("home", "avd", "tmp"))
    for directory in (home, avds, temporary):
        directory.mkdir(mode=0o700)
    name = "emulebb-" + uuid4().hex
    avd = avds / (name + ".avd")
    avd.mkdir(mode=0o700)
    _ini(avds / (name + ".ini"), {"avd.ini.encoding": "UTF-8", "path": str(avd), "target": "android-" + str(api)})
    _ini(avd / "config.ini", {
        "AvdId": name, "avd.ini.encoding": "UTF-8", "abi.type": "x86_64", "hw.cpu.arch": "x86_64",
        "hw.cpu.ncore": "2", "hw.ramSize": "2048", "hw.lcd.width": "1080", "hw.lcd.height": "1920",
        "hw.lcd.density": "420", "hw.keyboard": "yes", "hw.gpu.enabled": "yes", "hw.gpu.mode": "swiftshader",
        "image.sysdir.1": str(image_dir) + "/", "disk.dataPartition.size": "12G", "fastboot.forceColdBoot": "yes",
    })
    if shutil.disk_usage(report_dir).free < 5 * 1024**3:
        raise RuntimeError("Android emulator requires at least 5 GiB free before boot")
    child = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": str(home), "TMPDIR": str(temporary),
             "ANDROID_AVD_HOME": str(avds), "ANDROID_EMULATOR_HOME": str(home / ".android"),
             "ANDROID_SDK_ROOT": str(sdk_root), "ANDROID_HOME": str(sdk_root), "LC_ALL": "C.UTF-8"}
    process = None
    capture = None
    adb_started = False
    value = {"schema": "emulebb.android.emulator-boot/1", "status": "failed", "scope": "guest-boot",
             "applicationQualification": "not-run", "kvm": True, "guest": None, "phase": "adb-start"}
    report = report_dir / "report.json"

    def close_capture() -> None:
        if capture is not None:
            capture.close()
            capture.raise_if_failed()

    def command(*arguments: str, check: bool = True, binary: bool = False, timeout: int = 10) -> str | bytes:
        from .android_adb_failure import AdbOperationFailure
        result = subprocess.run([adb, "-P", "5037", *arguments], env=child, stdin=subprocess.DEVNULL,
                                capture_output=True, text=not binary, timeout=timeout, check=False)
        if len(result.stdout) > 65536 or len(result.stderr) > 65536 or check and result.returncode:
            action = arguments[2:] if arguments[:1] == ("-s",) else arguments
            raise AdbOperationFailure(action, exit_code=result.returncode, stderr=result.stderr,
                output_bound=len(result.stdout) > 65536 or len(result.stderr) > 65536,
                message="Owned Android ADB command failed")
        if result.returncode:
            return b"" if binary else ""
        return result.stdout if binary else result.stdout.strip()

    try:
        adb_started = True
        command("start-server")
        value["phase"] = "emulator-start"
        snapshots = ["-no-snapshot-load", "-no-snapshot-save"] if apk34_rollback_preflight or upgrade else ["-no-snapshot"]
        process = subprocess.Popen([emulator, "-avd", name, "-port", "5554", "-no-window", "-no-audio",
                                    *snapshots, "-no-boot-anim", "-gpu", "swiftshader", "-accel", "on"],
                                   env=child, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                   stderr=subprocess.STDOUT, start_new_session=True)
        capture = AsyncBinaryCapture(report_dir / "emulator.log", max_segment_bytes=1024**2, retained_segments=4)
        capture.start(process.stdout, stop_process=lambda: _stop_group(process))
        value["phase"] = "guest-boot"
        deadline = time.monotonic() + boot_timeout
        while True:
            capture.raise_if_failed()
            returncode = process.poll()
            if returncode is not None:
                value["emulatorExitCode"] = returncode
                raise RuntimeError("Owned Android emulator exited before boot; inspect the private emulator log")
            try:
                booted = command("-s", "emulator-5554", "shell", "getprop", "sys.boot_completed", check=False)
            except subprocess.TimeoutExpired:
                # WHY: ADB can briefly block while Android starts its transport.
                # Retry within the overall boot bound; later property reads fail normally.
                booted = ""
            if booted == "1":
                break
            if time.monotonic() >= deadline:
                raise RuntimeError("Owned Android emulator did not complete boot within its bound")
            time.sleep(1)
        properties = {}
        value.update(phase="guest-properties", observedGuest=properties)
        for key, arguments in {
            "sdk": ("getprop", "ro.build.version.sdk"), "codename": ("getprop", "ro.build.version.codename"),
            "abis64": ("getprop", "ro.product.cpu.abilist64"), "qemu": ("getprop", "ro.kernel.qemu"),
            "machine": ("uname", "-m"),
        }.items():
            value["property"] = key
            properties[key] = command("-s", "emulator-5554", "shell", *arguments)
        value["property"] = "pageSize"
        # WHY: Android 9 lacks a usable getconf PAGE_SIZE command. The kernel
        # supplies AT_PAGESZ on both selected guests; exec-out preserves its
        # binary bytes. Never publish the auxiliary vector's process addresses.
        properties["pageSize"] = str(page_size_from_auxv(command(
            "-s", "emulator-5554", "exec-out", "cat", "/proc/self/auxv", binary=True)))
        value["phase"] = "guest-validation"
        value["guest"] = validate_guest(properties, api=api, page_size=page_size)
        if payload is not None:
            value["phase"] = "tls-execution"
            value["tlsProgress"] = {}
            value["tls"] = _run_tls_payload(command, payload, adb=adb, child=child, report_dir=report_dir, progress=value["tlsProgress"])
        if apk_payload is not None:
            from .android_apk_lifecycle import exercise
            release_display = None
            if universal_api28 and not older_apk and not upgrade and apk_payload.get("origin") == "github-actions":
                del value["property"]
                if api in _HOSTED_NETWORK_APIS and not apk34_rollback_preflight:
                    _prepare_hosted_apk_network(command, api)
                value["phase"] = "apk-display-setup"
                _set_interactive_power(command, enabled=True)
                release_display = partial(_set_interactive_power, command, enabled=False)
            if apk34_rollback_preflight:
                from .android_apk_rollback import probe_rollback_snapshot

                def rollback_stage(stage: str) -> None:
                    value["phase"] = "apk-rollback-" + stage

                value["rollbackPreflight"] = probe_rollback_snapshot(command, apk_payload, rollback_stage)
            scope = "apk-profile-upgrade" if upgrade else "apk-basic" if older_apk else "apk-lifecycle"
            value.update(phase=scope, scope=scope)
            baseline_kwargs = {}
            if upgrade_baseline is not None:
                from .android_apk_rollback import OwnedAndroidSnapshot

                def record_upgrade_stage(stage: str) -> None:
                    value["phase"] = "apk-upgrade-" + stage

                OwnedAndroidSnapshot(command).root(record_upgrade_stage)
                record_upgrade_stage("baseline")
                baseline_kwargs = {"upgrade_to": apk_payload, "upgrade_stage": record_upgrade_stage,
                                   "upgrade_schemas": (upgrade_baseline_schema, upgrade_target_schema)}
            value["apk"] = exercise(command, upgrade_baseline or apk_payload, report_dir=report_dir, soak_seconds=apk_soak_seconds,
                                    peer_payload=peer_payload, rust_source=apk_rust_source, adb=adb, child=child,
                                    qualify_file_links=not older_apk, universal_api28=universal_api28,
                                    expected_runtime_abi="x86_64", release_display=release_display,
                                    exercise_apk36_recovery=exercise_apk36_recovery, **baseline_kwargs)
            value["applicationQualification"] = scope
        value["status"] = "passed"
        value["phase"] = "complete"
    except BaseException as error:
        value["error"] = str(error)
        raise
    finally:
        cleanup_errors = []
        for action in (lambda: _stop_group(process), lambda: command("kill-server") if adb_started else None,
                       close_capture):
            try:
                action()
            except Exception as error:
                cleanup_errors.append(type(error).__name__)
        if cleanup_errors:
            value.update(status="failed", cleanupErrors=cleanup_errors)
        report.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        if cleanup_errors:
            raise RuntimeError("Owned Android emulator cleanup failed")
    return report
