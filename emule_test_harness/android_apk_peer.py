"""Same-guest, source-bound production CLI peer for APK transfer qualification."""
from __future__ import annotations

from contextlib import closing, contextmanager
import hashlib
import ipaddress
import json
import math
import os
from pathlib import Path, PurePosixPath
import re
import shlex
import sqlite3
import sys
from tempfile import TemporaryDirectory
import time
from uuid import uuid4

from .rust_local_ed2k import RustRestFailure, ed2k_link_with_source, publish_shared_tree, request_json
from .rust_shared_library_fixture import deterministic_payload
from .android_adb_failure import AdbOperationFailure
from .android_apk_cleanup import COLLISION_OCCUPANT, OwnedFixtureFailure, remove_owned_fixture
from .rust_rest_contract import iter_library_files, iter_library_locations, iter_library_roots, iter_servers, settings_patch, restore_settings_patch
from .rust_metadata import RUST_PROFILE_METADATA_FILE
from .vm_guest_profiles import http_json

PREFIX = ("-s", "emulator-5554")
PEER_KEY = "synthetic-apk-peer-only-0000000000000000"
DOWNLOAD_STATES = frozenset({"queued", "waiting-metadata", "downloading", "stopping", "stopped", "verifying", "delivering", "completed", "removing", "failed"})


def safe_completion_failure(value):
    """Project bounded completion evidence without content, paths or free-form errors."""
    if (not isinstance(value, dict) or not isinstance(value.get("reason"), str)
            or value["reason"] not in {"deadline-exhausted", "lookup-failed"}
            or not isinstance(value.get("samples"), list) or not 1 <= len(value["samples"]) <= 2):
        return None
    samples = []
    for sample in value["samples"]:
        if (not isinstance(sample, dict) or not isinstance(sample.get("sharedLookup"), str)
                or sample["sharedLookup"] not in {"missing", "metadata-mismatch", "unavailable"}
                or not isinstance(sample.get("transferPresence"), str)
                or sample["transferPresence"] not in {"present", "absent", "unavailable", "ambiguous"}):
            return None
        safe = {name: sample[name] for name in ("sharedLookup", "transferPresence")}
        if sample["transferPresence"] == "present":
            if isinstance(sample.get("state"), str) and sample["state"] in DOWNLOAD_STATES:
                safe["state"] = sample["state"]
            progress = sample.get("progress")
            if type(progress) in {int, float} and 0 <= progress <= 1 and math.isfinite(progress):
                safe["progress"] = progress
            for name, maximum in (("sizeBytes", 2**64 - 1),):
                if type(sample.get(name)) is int and 0 <= sample[name] <= maximum:
                    safe[name] = sample[name]
            if type(sample.get("payloadVerified")) is bool:
                safe["payloadVerified"] = sample["payloadVerified"]
            if isinstance(sample.get("deliveryState"), str) and sample["deliveryState"] in {"pending", "delivered"}:
                safe["deliveryState"] = sample["deliveryState"]
            if isinstance(sample.get("deliveryOwnership"), str) and sample["deliveryOwnership"] in {"none", "owned", "unowned"}:
                safe["deliveryOwnership"] = sample["deliveryOwnership"]
            if type(sample.get("deliveryPathPresent")) is bool:
                safe["deliveryPathPresent"] = sample["deliveryPathPresent"]
        samples.append(safe)
    return {"reason": value["reason"], "samples": samples}


def _completion_sample(request, download_id, file_hash, shared_lookup):
    """Read the captured job once; failed diagnostics remain explicitly unavailable."""
    sample = {"sharedLookup": shared_lookup, "transferPresence": "unavailable"}
    try:
        details = request("GET", "/api/v1/downloads/" + download_id)
    except RustRestFailure as error:
        if error.safe_failure["httpStatus"] == 404:
            sample["transferPresence"] = "absent"
        return sample
    except Exception:
        return sample
    transfer = details if isinstance(details, dict) else None
    if not isinstance(transfer, dict):
        return sample
    owned_hash = transfer.get("hash")
    if not isinstance(owned_hash, str) or re.fullmatch(r"[0-9a-fA-F]{32}", owned_hash) is None:
        return sample
    if owned_hash.lower() != file_hash or transfer.get("id") != download_id:
        sample["transferPresence"] = "ambiguous"
        return sample
    sample.update({"transferPresence": "present", **{name: transfer[name] for name in (
        "state", "progress", "sizeBytes", "payloadVerified") if name in transfer}})
    delivery = transfer.get("delivery")
    if isinstance(delivery, dict):
        sample["deliveryState"] = delivery.get("state")
        sample["deliveryOwnership"] = delivery.get("ownership")
        sample["deliveryPathPresent"] = isinstance(delivery.get("path"), str) and bool(delivery["path"])
    return safe_completion_failure({"reason": "lookup-failed", "samples": [sample]})["samples"][0]


class CampaignFailure(RuntimeError):
    """Expose only a fixed stage code and exception type, never native output."""
    def __init__(self, failure):
        self.failure = failure
        super().__init__("APK transfer campaign failed: " + failure["code"])


class ListenerCleanupFailure(RuntimeError):
    def __init__(self, code):
        self.code = code
        super().__init__("Owned listener cleanup failed: " + code)


class _Campaign:
    def __init__(self, path, peer, prefix):
        self.path = path
        self.value = {"schema": "emulebb.android.transfer-campaign/1", "status": "running",
                      "phase": "admit-original-settings", "peerSourceRevision": peer["sourceRevision"],
                      "deviceSerialSha256": hashlib.sha256(prefix[1].encode()).hexdigest(), "cleanup": []}
        self.save()

    def save(self):
        # No UI, exception text, operator paths, endpoints or credential values.
        temporary = self.path.with_name(self.path.name + ".tmp")
        with temporary.open("x", encoding="utf-8") as stream:
            stream.write(json.dumps(self.value, indent=2) + "\n")
            stream.flush()
            os.fsync(stream.fileno())
        temporary.replace(self.path)

    def mark(self, phase):
        self.value["phase"] = phase
        self.save()

    def fail(self, error):
        self.value["status"] = "failed"
        self.value.setdefault("failure", {"phase": self.value["phase"],
            "code": self.value["phase"] + "-failed", "errorType": type(error).__name__,
            **({"adb": error.safe_failure} if isinstance(error, AdbOperationFailure) else {}),
            **({"rest": error.safe_failure} if isinstance(error, RustRestFailure) else {}),
            **({"ownedFixture": {"code": error.code, "filesRemoved": error.files_removed}} if isinstance(error, OwnedFixtureFailure) else {}),
            **({"listenerCleanup": {"code": error.code}} if isinstance(error, ListenerCleanupFailure) else {})})
        self.save()

    def record(self, **values):
        self.value.update(values)
        self.save()

    def cleaned(self, action, error=None):
        self.value["cleanup"].append({"action": action, "status": "passed" if error is None else "failed",
            **({"errorType": type(error).__name__} if error is not None else {}),
            **({"adb": error.safe_failure} if isinstance(error, AdbOperationFailure) else {}),
            **({"ownedFixture": {"code": error.code, "filesRemoved": error.files_removed}} if isinstance(error, OwnedFixtureFailure) else {})})
        self.save()


def _complete_downloads(document):
    rows = document.get("data") if isinstance(document, dict) else None
    meta = document.get("meta") if isinstance(document, dict) else None
    if (not isinstance(rows, list) or any(not isinstance(row, dict) for row in rows)
            or not isinstance(meta, dict) or meta.get("hasMore") is not False
            or "nextCursor" not in meta or meta["nextCursor"] is not None
            or not isinstance(meta.get("apiVersion"), str)):
        raise RuntimeError("Qualification requires a complete bounded download page")
    return rows


def _server_configuration(base, key):
    rows = iter_servers(lambda path: request_json(base, "GET", "/api/v1" + path, key))
    fields = ("id", "address", "port", "name", "priority", "static", "enabled")
    configuration = []
    for row in rows:
        if (not isinstance(row.get("address"), str) or not row["address"]
                or type(row.get("port")) is not int or not 0 < row["port"] <= 65535
                or not isinstance(row.get("name"), str) or row.get("priority") not in ("normal", "low", "high")
                or type(row.get("static")) is not bool or type(row.get("enabled")) is not bool):
            raise RuntimeError("APK transfer peer returned an invalid server collection")
        configuration.append({field: row[field] for field in fields})
    return configuration


@contextmanager
def local_listener(base: str, key: str, *, role="app", campaign=None):
    """Direct listener startup to loopback without replacing operator servers."""
    if role not in {"peer", "app"}:
        raise ValueError("Local listener diagnostics require a known participant role")
    def stage(name):
        if campaign is not None:
            campaign.mark(role + "-listener-" + name)
    stage("server-inventory")
    before = _server_configuration(base, key)
    stage("allocate-owned-loopback-endpoint")
    for _attempt in range(32):
        nonce = uuid4().hex
        host = 1 + int(nonce[:6], 16) % (2**24 - 2)
        address = str(ipaddress.IPv4Address(int(ipaddress.IPv4Address("127.0.0.0")) + host))
        if not any(row["address"] == address and row["port"] == 20031 for row in before):
            break
    else:
        raise RuntimeError("Cannot allocate an absent owned loopback endpoint")
    if campaign is not None:
        ownership = dict(campaign.value.get("listenerOwnership", {}))
        ownership[role] = {"nonce": nonce, "port": 20031}
        campaign.record(listenerOwnership=ownership)
    server_id = None
    created_configuration = None
    try:
        stage("server-create")
        admission = request_json(base, "POST", "/api/v1/servers", key,
                                 {"address": address, "port": 20031}, expected_status=201)
        admitted_id = admission.get("id")
        if (not isinstance(admitted_id, str) or not re.fullmatch(r"[1-9][0-9]{0,18}", admitted_id)
                or int(admitted_id) > 9223372036854775807 or any(row["id"] == admitted_id for row in before)):
            raise ListenerCleanupFailure("created-configuration-invalid")
        server_id = admitted_id
        route = f"/api/v1/servers/{server_id}"
        stage("created-configuration-admission")
        rows = [row for row in _server_configuration(base, key) if row["id"] == server_id]
        if (len(rows) != 1 or rows[0]["address"] != address or rows[0]["port"] != 20031
                or rows[0]["priority"] != "normal" or rows[0]["static"] is not False or rows[0]["enabled"] is not True):
            raise ListenerCleanupFailure("created-configuration-invalid")
        created_configuration = rows[0]
        # Directed mode excludes fallback to the preserved public server rows.
        # A real byte transfer below, not this acknowledgement, proves P2P.
        stage("directed-connect")
        acknowledgement = request_json(base, "POST", route + "/operations/connect", key)
        if acknowledgement.get("operationQueued") is not True:
            stage("connect-acknowledgement")
            raise RuntimeError("APK transfer peer did not accept its eD2K start operation")
        stage("ready")
        yield
    except Exception as error:
        if campaign is not None:
            campaign.fail(error)
        raise
    finally:
        try:
            if server_id is not None:
                stage("owned-server-disable-precondition")
                current = _server_configuration(base, key)
                owned = [row for row in current if row["id"] == server_id]
                if (created_configuration is None or len(owned) != 1 or type(owned[0]["enabled"]) is not bool
                        or {**owned[0], "enabled": True} != created_configuration):
                    raise ListenerCleanupFailure("owned-configuration-mutated-or-missing")
                stage("owned-server-disable")
                # Keep the owned catalog row visible so we can prove only its
                # enabled bit changed. DELETE would retire its identity.
                request_json(base, "PATCH", route, key, {"enabled": False}, expected_status=204)
                stage("owned-disabled-row-verification")
                after = _server_configuration(base, key)
                retained = [row for row in after if row["id"] == server_id]
                if retained != [{**created_configuration, "enabled": False}]:
                    raise ListenerCleanupFailure("owned-disabled-row-missing-or-mutated")
                prior = [row for row in after if row["id"] != server_id]
            else:
                prior = _server_configuration(base, key)
            stage("preexisting-server-configuration-preservation")
            if prior != before:
                raise ListenerCleanupFailure("preexisting-configuration-changed")
            if campaign is not None and server_id is not None:
                dispositions = dict(campaign.value.get("listenerCleanup", {}))
                dispositions[role] = {"status": "passed", "disposition": "owned-endpoint-disabled",
                    "ownedRowRetained": True, "preExistingConfigurationPreserved": True}
                campaign.record(listenerCleanup=dispositions)
        except Exception as error:
            if campaign is not None:
                dispositions = dict(campaign.value.get("listenerCleanup", {}))
                dispositions[role] = {"status": "failed", "code": error.code if isinstance(error, ListenerCleanupFailure) else "cleanup-rpc-failed"}
                campaign.record(listenerCleanup=dispositions)
                campaign.fail(error)
            raise


def guest_sha256(command, path: str, *, prefix=PREFIX) -> str:
    """Preserve spaces/metacharacters through ADB shell's extra command parser."""
    result = command(*prefix, "shell", "sha256sum", shlex.quote(path)).split()
    if not result or re.fullmatch(r"[0-9a-f]{64}", result[0]) is None:
        raise RuntimeError("Owned guest file has no valid SHA-256 result")
    return result[0]


def admit_peer(root: Path, *, manifest_sha256: str, identity: dict, expected_abi: str) -> dict:
    """Admit only a producer-verified native archive's exact CLI/runtime subset."""
    if re.fullmatch(r"[0-9a-f]{64}", manifest_sha256) is None:
        raise ValueError("APK peer requires an immutable manifest hash")
    manifest = root / "manifest.json"
    if root.is_symlink() or manifest.is_symlink() or not manifest.is_file() or manifest.stat().st_size > 65536:
        raise RuntimeError("APK peer manifest must be a bounded regular file")
    raw = manifest.read_bytes()
    if hashlib.sha256(raw).hexdigest() != manifest_sha256:
        raise RuntimeError("APK peer manifest hash differs")
    value = json.loads(raw)
    targets = {"arm64-v8a": "aarch64-linux-android", "x86_64": "x86_64-linux-android"}
    if (not isinstance(value, dict) or value.get("schema") != "emulebb.android.apk-peer/1"
            or expected_abi not in targets or value.get("abi") != expected_abi or value.get("target") != targets[expected_abi]
            or value.get("sourceRevision") != identity["sourceRevision"] or value.get("buildIdentity") != identity
            or not isinstance(value.get("files"), dict) or "emulebb-rust" not in value["files"]
            or set(value["files"]) - {"emulebb-rust", "libc++_shared.so"}):
        raise RuntimeError("APK peer must match the application's exact source and distribution identity")
    for name, record in value["files"].items():
        path = root / name
        if (not isinstance(record, dict) or type(record.get("sizeBytes")) is not int
                or not 0 < record["sizeBytes"] <= 512 * 1024**2
                or not isinstance(record.get("sha256"), str) or re.fullmatch(r"[0-9a-f]{64}", record["sha256"]) is None
                or path.is_symlink() or not path.is_file() or path.stat().st_size != record["sizeBytes"]):
            raise RuntimeError("APK peer file is missing, redirected or inconsistent")
        with path.open("rb") as stream:
            if hashlib.file_digest(stream, "sha256").hexdigest() != record["sha256"]:
                raise RuntimeError("APK peer file hash differs")
    return {**value, "payloadRoot": str(root)}


def _uses_automatic_peer_route(prefix, effective: dict) -> bool:
    if prefix == PREFIX:
        return False
    p2p = effective["network"]["p2p"]
    guard = effective["security"]["vpnGuard"]
    return (
        p2p["bindIp"] is None and p2p["bindInterface"] is None
        and guard["mode"] == "off"
    )


class RetainedPeerIdentity:
    """Keep the synthetic seeder's network identity across upgrade phases."""

    def __init__(self):
        self._rows = []

    def capture(self, command, prefix, home):
        with TemporaryDirectory(prefix="emulebb-apk-peer-identity-") as directory:
            database = Path(directory) / RUST_PROFILE_METADATA_FILE
            for suffix in ("", "-wal", "-shm"):
                remote = f"{home}/{database.name}{suffix}"
                size = command(*prefix, "shell", "stat", "-c", "%s", remote, check=False)
                if suffix and not size:
                    continue
                if re.fullmatch(r"[0-9]{1,8}", size) is None or int(size) > 64 * 1024**2:
                    raise RuntimeError("Stopped APK peer database is missing or exceeds its test bound")
                local = database.with_name(database.name + suffix)
                command(*prefix, "pull", remote, str(local), timeout=60)
                if local.stat().st_size != int(size):
                    raise RuntimeError("Stopped APK peer database changed during readback")
            uri = database.as_uri() + "?mode=ro"
            if not database.with_name(database.name + "-wal").exists():
                uri += "&immutable=1"
            with closing(sqlite3.connect(uri, uri=True)) as db:
                rows = db.execute("""
                    SELECT identity_kind, public_identity, private_secret, created_at_s, updated_at_s
                    FROM local_identities WHERE identity_kind IN ('ed2k-user-hash', 'ed2k-secure-ident')
                    ORDER BY identity_kind
                    """).fetchall()
            if (len(rows) != 2 or rows[0][1] is not None or not isinstance(rows[0][2], bytes)
                    or not 0 < len(rows[0][2]) <= 4096 or not isinstance(rows[1][1], bytes)
                    or len(rows[1][1]) != 16 or rows[1][2] is not None):
                raise RuntimeError("Stopped APK peer did not persist its eD2k identities")
            self._rows = rows

    def seed(self, profile):
        if not self._rows:
            raise RuntimeError("The APK seeder identity was not captured before resume")
        with closing(sqlite3.connect(profile / RUST_PROFILE_METADATA_FILE)) as db:
            db.executemany("""
                INSERT INTO local_identities(identity_kind, public_identity, private_secret, created_at_s, updated_at_s)
                VALUES (?, ?, ?, ?, ?)
                """, self._rows)
            db.commit()


@contextmanager
def production_peer(command, peer: dict, *, adb: str, child: dict, report_dir: Path, rust_source: Path, bind_ip: str,
                    prefix=PREFIX, bind_interface: str | None = None, automatic_route: bool = False,
                    spawn_daemon=None, stop_client=None, campaign=None,
                    seed_identity: RetainedPeerIdentity | None = None, capture_identity: RetainedPeerIdentity | None = None):
    """Own a disjoint CLI profile and verify kernel process identity before signals."""
    from .android_emulator import _app_identity, _daemon_identity, _rest_app, _start_production_daemon, _stop_group
    from .rust_client import write_rust_profile

    if prefix != PREFIX and (spawn_daemon is None or stop_client is None):
        raise ValueError("Selected-device peer requires its explicit owned launcher and client cleanup")
    spawn = spawn_daemon or _start_production_daemon
    stop = stop_client or _stop_group

    home = "/data/local/tmp/emulebb-apk-peer-" + uuid4().hex
    profile = report_dir / "peer-profile"
    process = capture = None
    forward = pid = identity = None
    home_created = False
    executable = home + "/emulebb-rust"
    digest = peer["files"]["emulebb-rust"]["sha256"]
    def stage(name):
        if campaign is not None:
            campaign.mark(name)
    try:
        if campaign is not None:
            campaign.record(peerOwnership={"nonce": PurePosixPath(home).name.removeprefix("emulebb-apk-peer-"),
                                           "executableSha256": digest, "creationVerified": False})
        stage("peer-profile-seed")
        write_rust_profile(
            profile,
            rust_repo=rust_source,
            rest_addr='127.0.0.1',
            rest_port=20027,
            api_key=PEER_KEY,
            # The listener probe registers its own loopback endpoint. The
            # profile helper's seeded-server mode requires an explicit bind.
            server_endpoint=None if automatic_route else '127.0.0.1:20031',
            replace_servers=True,
            local_only_discovery=True,
            settings={
                'storage.incomingDirectory': str(PurePosixPath(home) / 'incoming'),
                'network.autoConnect': False,
                'network.kadEnabled': False,
                # Physical peers inherit the test app's automatic route. An explicit
                # bind would require interface pinning even on older Android kernels.
                'network.p2p.bindIp': bind_ip if bind_interface is None and not automatic_route else None,
                'network.p2p.bindInterface': None if automatic_route else bind_interface,
                'network.p2p.tcpPort': 20029,
                'network.p2p.udpPort': 20030,
                'network.nat.enabled': False,
                'sharing.scanOnStartup': False,
                'network.connections.connectTimeoutSeconds': 10,
                'network.servers.reconnectIntervalSeconds': 60,
            },
        )
        if seed_identity is not None:
            seed_identity.seed(profile)
        stage("peer-home-create")
        command(*prefix, "shell", "mkdir", "-m", "700", home)
        home_created = True
        if campaign is not None:
            campaign.value["peerOwnership"]["creationVerified"] = True
            campaign.save()
        stage("peer-profile-push")
        command(*prefix, "push", str(profile) + "/.", home, timeout=60)
        command(*prefix, "shell", "chmod", "600", home + "/emulebb-rust-settings.toml")
        for name, record in peer["files"].items():
            stage("peer-binary-push-and-hash")
            target = home + "/" + name
            command(*prefix, "push", str(Path(peer["payloadRoot"]) / name), target, timeout=120)
            if command(*prefix, "shell", "sha256sum", target).split() != [record["sha256"], target]:
                raise RuntimeError("Guest APK peer file differs from its source-bound bytes")
            command(*prefix, "shell", "chmod", "500", target)
        stage("peer-process-spawn")
        process, capture = spawn(adb, child, executable, home, home, report_dir)
        # Admit the real process immediately: a physical phone has no disposable
        # outer guest teardown to clean up an unverified long-running peer.
        deadline = time.monotonic() + 10
        stage("peer-process-admission")
        while True:
            if process.poll() is not None:
                if campaign is not None:
                    if capture is not None:
                        capture.close()
                    campaign.record(peerProcess={"returnCode": process.returncode,
                        **({"startup": capture.summary()} if callable(getattr(capture, "summary", None)) else {})})
                raise RuntimeError("APK peer exited before guest process admission")
            pid = command(*prefix, "shell", "cat", home + "/owned-daemon.pid", check=False)
            try:
                identity = _daemon_identity(command, pid, executable, digest, home, prefix=prefix)
                break
            except RuntimeError:
                if time.monotonic() >= deadline:
                    raise RuntimeError("APK peer guest process admission timed out") from None
                time.sleep(0.25)
        stage("peer-rest-forward")
        raw_forward = command(*prefix, "forward", "--no-rebind", "tcp:0", "tcp:20027")
        if re.fullmatch(r"[1-9][0-9]*", raw_forward) is None or int(raw_forward) > 65535:
            raise RuntimeError("APK peer must allocate a private REST forward")
        forward = int(raw_forward)
        deadline = time.monotonic() + 90
        stage("peer-source-bound-readiness")
        while True:
            if capture is not None:
                capture.raise_if_failed()
            if process.poll() is not None:
                if campaign is not None:
                    if capture is not None:
                        capture.close()
                    campaign.record(peerProcess={"returnCode": process.returncode,
                        **({"startup": capture.summary()} if callable(getattr(capture, "summary", None)) else {})})
                raise RuntimeError("APK peer exited before REST readiness")
            try:
                status, document = _rest_app(forward, PEER_KEY)
            except (OSError, TimeoutError):
                status = None
            if status == 200:
                _app_identity(document, peer["buildIdentity"])
                break
            if time.monotonic() >= deadline:
                raise RuntimeError("APK peer REST readiness timed out")
            time.sleep(0.5)
        if automatic_route:
            stage("peer-verify-automatic-route")
            network = request_json(f"http://127.0.0.1:{forward}", "GET", "/api/v1/network", PEER_KEY)
            if network["binding"]["activeConfiguredAddress"] != bind_ip:
                raise RuntimeError("APK peer automatic route differs from the selected app address")
        stage("peer-ready")
        yield home, forward
        stage("peer-graceful-shutdown")
        if _daemon_identity(command, pid, executable, digest, home, prefix=prefix) != identity:
            raise RuntimeError("APK peer process identity changed before graceful shutdown")
        request_json(f"http://127.0.0.1:{forward}", "POST", "/api/v1/app/shutdown", PEER_KEY, {"confirmShutdown": True})
        if process.wait(timeout=30) != 0:
            raise RuntimeError("APK qualification peer did not exit gracefully")
        if capture_identity is not None:
            capture_identity.capture(command, prefix, home)
    except Exception as error:
        if campaign is not None:
            campaign.fail(error)
        raise
    finally:
        active_failure = sys.exc_info()[0] is not None
        cleanup_errors = []
        try:
            if process is not None and process.poll() is None:
                if identity is None:
                    # No guest signal is safe before admission. Retain its files
                    # and emit failure evidence rather than claim cleanup.
                    raise RuntimeError("APK peer failed before guest process admission")
                if _daemon_identity(command, pid, executable, digest, home, prefix=prefix) != identity:
                    raise RuntimeError("APK peer process identity changed; refusing to signal it")
                command(*prefix, "shell", "kill", "-TERM", pid)
                process.wait(timeout=30)
        except Exception as error:
            cleanup_errors.append(type(error).__name__)
        finally:
            actions = [lambda: stop(process)] if process is not None else []
            if capture is not None:
                actions.extend([capture.close, capture.raise_if_failed])
            if forward is not None:
                def remove_forward():
                    rows = [row.split() for row in command(*prefix, "forward", "--list").splitlines()]
                    existing = [row for row in rows if len(row) == 3 and row[1] == f"tcp:{forward}"]
                    if existing and existing != [[prefix[1], f"tcp:{forward}", "tcp:20027"]]:
                        raise RuntimeError("APK peer forward ownership changed")
                    if existing:
                        command(*prefix, "forward", "--remove", "tcp:" + str(forward))
                actions.append(remove_forward)
            if not cleanup_errors and home_created:
                def remove_home():
                    if command(*prefix, "shell", "readlink", "-f", home) != home:
                        raise RuntimeError("APK peer home was redirected; refusing cleanup")
                    command(*prefix, "shell", "test", "!", "-L", home)
                    if guest_sha256(command, executable, prefix=prefix) != digest:
                        raise RuntimeError("APK peer bytes changed before owned cleanup")
                    command(*prefix, "shell", "rm", "-rf", home)
                actions.append(remove_home)
            for action in actions:
                try:
                    action()
                except Exception as error:
                    cleanup_errors.append(type(error).__name__)
            if cleanup_errors:
                (report_dir / "peer-cleanup.json").write_text(json.dumps({"status": "failed", "errorTypes": cleanup_errors}) + "\n", encoding="utf-8")
                if not active_failure:
                    raise RuntimeError("APK qualification peer cleanup failed")


def transfer_proof(command, peer: dict, *, apk_port: int, api_key: str, adb: str,
                   child: dict, report_dir: Path, rust_source: Path, restart_service,
                   prefix=PREFIX, spawn_daemon=None, stop_client=None) -> dict:
    campaign = _Campaign(report_dir / "transfer-campaign.json", peer, prefix)
    try:
        result = _transfer_proof(command, peer, apk_port=apk_port, api_key=api_key, adb=adb,
            child=child, report_dir=report_dir, rust_source=rust_source, restart_service=restart_service,
            prefix=prefix, spawn_daemon=spawn_daemon, stop_client=stop_client, campaign=campaign)
    except Exception as error:
        campaign.fail(error)
        campaign.record(phase=campaign.value["failure"]["phase"])
        raise CampaignFailure(campaign.value["failure"]) from None
    campaign.record(status="passed", phase="complete")
    return result


def probe_local_listeners(command, peer: dict, *, apk_port: int, api_key: str, adb: str,
                          child: dict, report_dir: Path, rust_source: Path, restart_service,
                          prefix=PREFIX, spawn_daemon=None, stop_client=None) -> dict:
    """Isolate real listener-control rejection without publishing or enqueueing bytes."""
    campaign = _Campaign(report_dir / "listener-probe.json", peer, prefix)
    base = f"http://127.0.0.1:{apk_port}"
    request = lambda method, route: request_json(base, method, route, api_key)
    app_attempted = False
    try:
        original = http_json(base, "/api/v1/settings", api_key=api_key)
        roots = {row["path"] for row in iter_library_roots(lambda path: request("GET", "/api/v1" + path))}
        campaign.mark("admit-prior-downloads")
        if _complete_downloads(request("GET", "/api/v1/downloads?view=unfinished&limit=200")):
            raise RuntimeError("Listener probe refuses to interrupt unfinished downloads")
        campaign.mark("admit-network-binding")
        binding = request("GET", "/api/v1/network")["binding"]
        address = ipaddress.ip_address(binding["activeConfiguredAddress"])
        if address.version != 4 or not address.is_private or address.is_loopback or address.is_unspecified:
            raise RuntimeError("Listener probe requires its actual private IPv4 binding")
        try:
            with production_peer(command, peer, adb=adb, child=child, report_dir=report_dir,
                    rust_source=rust_source, bind_ip=str(address), prefix=prefix,
                    bind_interface=binding.get("activeInterfaceId") or None,
                    automatic_route=_uses_automatic_peer_route(prefix, original["data"]["effective"]),
                    spawn_daemon=spawn_daemon, stop_client=stop_client, campaign=campaign) as (_home, peer_port):
                with local_listener(f"http://127.0.0.1:{peer_port}", PEER_KEY, role="peer", campaign=campaign):
                    app_attempted = True
                    with local_listener(base, api_key, campaign=campaign):
                        campaign.record(listenerControl={"peer": "acknowledged", "app": "acknowledged"})
        except Exception as error:
            campaign.fail(error)
            raise
        finally:
            active_failure = sys.exc_info()[0] is not None
            if app_attempted:
                campaign.mark("cleanup-restore-app-listener-state")
                try:
                    restart_service()
                    if (http_json(base, "/api/v1/settings", api_key=api_key) != original
                            or {row["path"] for row in iter_library_roots(lambda path: request("GET", "/api/v1" + path))} != roots):
                        raise RuntimeError("Listener probe changed prior configuration")
                    campaign.cleaned("restore-app-listener-state")
                except Exception as error:
                    campaign.fail(error)
                    campaign.cleaned("restore-app-listener-state", error)
                    if not active_failure:
                        raise
    except Exception as error:
        campaign.fail(error)
        campaign.record(phase=campaign.value["failure"]["phase"])
        raise CampaignFailure(campaign.value["failure"]) from None
    campaign.record(status="passed", phase="complete")
    return {"status": "passed", "scope": "listener-control-only", "transfer": "not-run"}


def _transfer_proof(command, peer: dict, *, apk_port: int, api_key: str, adb: str,
                    child: dict, report_dir: Path, rust_source: Path, restart_service,
                    prefix, spawn_daemon, stop_client, campaign) -> dict:
    """Own a real transfer, collision and restart campaign; restore operator state."""
    base = f"http://127.0.0.1:{apk_port}"
    def request(method, route, body=None, *, expected_status=None):
        options = {} if expected_status is None else {"expected_status": expected_status}
        for attempt in range(5):
            try:
                return request_json(base, method, route, api_key, body, **options)
            except RustRestFailure as error:
                # A typed busy response refused admission. Other 503 responses
                # can represent a committed mutation and must reach the caller.
                if (error.status != 503 or error.response_error.get("code") != "PERSISTENCE_BUSY"
                        or attempt == 4):
                    raise
            time.sleep(0.25 * (attempt + 1))

    def shell(*args):
        return command(*prefix, "shell", *args)

    def shared_roots():
        roots = list(iter_library_roots(lambda path: request("GET", "/api/v1" + path)))
        if not isinstance(roots, list) or any(not isinstance(row, dict) or not isinstance(row.get("path"), str) for row in roots):
            raise RuntimeError("APK transfer returned invalid sharing roots")
        return {row["path"] for row in roots}

    selection = ("storage.incomingDirectory", "network.autoConnect", "network.kadEnabled",
                 "network.ed2kEnabled", "network.servers.acceptServerListUpdates", "network.nat.enabled")
    settings = http_json(base, "/api/v1/settings", api_key=api_key)
    if settings["data"]["application"]["pendingRestart"] or settings["data"]["application"]["failed"]:
        raise RuntimeError("APK transfer requires its prepared settings to be effective")
    def selected(saved, key):
        for name in key.split("."):
            saved = saved[name]
        return saved
    original = {key: dict(selected(settings["data"]["saved"], key)) for key in selection}
    original_incoming = settings["data"]["effective"]["storage"]["incomingDirectory"]
    if not isinstance(original_incoming, str) or not original_incoming.startswith("/"):
        raise RuntimeError("APK transfer requires its explicit prepared incoming configuration")
    campaign.mark("admit-prior-downloads-and-roots")
    original_roots = shared_roots()
    rows = _complete_downloads(request("GET", "/api/v1/downloads?view=unfinished&limit=200"))
    if rows:
        raise RuntimeError("APK transfer refuses to interrupt preexisting unfinished downloads")
    rows = _complete_downloads(request("GET", "/api/v1/downloads?view=all&limit=200"))
    prior_hashes = {row.get("hash", "").lower() for row in rows}
    shared = iter_library_files(lambda path: request("GET", "/api/v1" + path), view="allKnown")
    prior_hashes.update(row.get("hash", "").lower() for row in shared)
    campaign.mark("admit-network-binding")
    network = request_json(base, "GET", "/api/v1/network", api_key)
    bind_ip = network.get("binding", {}).get("activeConfiguredAddress")
    address = ipaddress.ip_address(bind_ip)
    if address.version != 4 or not address.is_private or address.is_loopback or address.is_unspecified:
        raise RuntimeError("APK local transfer requires a private guest IPv4 binding")
    nonce = uuid4().hex
    incoming = "/sdcard/Download/emulebb-apk-proof-" + nonce
    name = "Android Sample.bin"
    occupant = COLLISION_OCCUPANT
    content = deterministic_payload(0, 256 * 1024, generation="android-apk-" + nonce)
    expected_sha = hashlib.sha256(content).hexdigest()
    campaign.record(fixtureOwnership={"nonce": nonce, "payloadSha256": expected_sha,
        "occupantSha256": hashlib.sha256(occupant).hexdigest(), "sizeBytes": len(content), "creationVerified": False},
        originalSettingsSha256=hashlib.sha256(json.dumps(original, sort_keys=True, separators=(",", ":")).encode()).hexdigest())
    fixture = report_dir / name
    fixture.write_bytes(content)
    foreign = report_dir / "foreign.bin"
    foreign.write_bytes(occupant)
    campaign.mark("fixture-directory-create")
    shell("mkdir", "-m", "700", incoming)
    campaign.value["fixtureOwnership"]["creationVerified"] = True
    campaign.save()
    canonical = shell("readlink", "-f", incoming)
    if canonical != "/storage/emulated/0/Download/" + PurePosixPath(incoming).name:
        raise RuntimeError("APK incoming fixture did not resolve to its owned directory")
    incoming = canonical
    file_hash = path = download_id = None
    enqueue_attempted = False
    changed = False
    fixture_revision = None
    cleanup_errors = []
    try:
        campaign.mark("fixture-occupant-push")
        command(*prefix, "push", str(foreign), incoming + "/" + name)
        changed = True
        campaign.mark("persist-fixture-settings")
        snapshot = http_json(base, "/api/v1/settings", api_key=api_key)
        update_document = http_json(base, "/api/v1/settings", api_key=api_key, method="PATCH",
                            body=settings_patch(snapshot, set_values={
                                "storage": {"incomingDirectory": incoming},
                                "network": {"autoConnect": False, "kadEnabled": False, "ed2kEnabled": True,
                                            "servers": {"acceptServerListUpdates": False}, "nat": {"enabled": False}}}))
        fixture_revision = update_document["meta"]["settingsRevision"]
        updated = update_document["data"]
        if updated["application"]["failed"]:
            raise RuntimeError("APK fixture settings could not be applied")
        campaign.mark("restart-fixture-destination")
        restart_service()
        campaign.mark("verify-fixture-destination")
        effective = http_json(base, "/api/v1/settings", api_key=api_key)["data"]
        if (effective["effective"]["storage"]["incomingDirectory"] != incoming
                or effective["application"]["pendingRestart"] or effective["application"]["failed"]):
            raise RuntimeError("APK qualification destination did not survive service restart")
        interface = network.get("binding", {}).get("activeInterfaceId") or None
        with production_peer(command, peer, adb=adb, child=child, report_dir=report_dir,
                rust_source=rust_source, bind_ip=bind_ip, prefix=prefix, bind_interface=interface,
                automatic_route=_uses_automatic_peer_route(prefix, effective["effective"]),
                spawn_daemon=spawn_daemon, stop_client=stop_client, campaign=campaign) as (home, port):
            campaign.mark("peer-shared-fixture-push")
            shared = home + "/shared"
            shell("mkdir", "-m", "700", shared)
            command(*prefix, "push", str(fixture), shared + "/" + name)
            peer_base = f"http://127.0.0.1:{port}"
            campaign.mark("peer-shared-file-hash")
            item = publish_shared_tree(peer_base, PEER_KEY, root=shared, file_name=name)["sharedFiles"]["matched"]
            file_hash = item["hash"].lower()
            if re.fullmatch(r"[0-9a-f]{32}", file_hash) is None or file_hash in prior_hashes:
                file_hash = None
                raise RuntimeError("APK qualification payload already belongs to the operator")
            source_link = ed2k_link_with_source(item["ed2kLink"], bind_ip, 20029)
            campaign.record(transferHash=file_hash)
            campaign.mark("directed-local-listener-start")
            with local_listener(peer_base, PEER_KEY, role="peer", campaign=campaign), local_listener(base, api_key, campaign=campaign):
                campaign.mark("enqueue-owned-transfer")
                enqueue_attempted = True
                created = request("POST", "/api/v1/downloads",
                    {"source": {"type": "ed2k-link", "link": source_link}, "intent": "started"},
                    expected_status=201)
                candidate_id = created.get("id") if isinstance(created, dict) else None
                if (not isinstance(candidate_id, str) or re.fullmatch(r"[1-9][0-9]{0,18}", candidate_id) is None
                        or int(candidate_id) > 9223372036854775807
                        or created.get("hash", "").lower() != file_hash or created.get("sizeBytes") != len(content)):
                    raise RuntimeError("APK download creation did not return its durable job identity")
                download_id = candidate_id
                campaign.record(downloadId=download_id)
                deadline = time.monotonic() + 120
                campaign.mark("await-completed-delivery")
                shared_lookup = "unavailable"
                deadline_exhausted = False
                try:
                    while True:
                        shared_lookup = "unavailable"
                        try:
                            result = request("GET", "/api/v1/library/files/" + file_hash)
                        except RustRestFailure as error:
                            if error.safe_failure["httpStatus"] != 404:
                                raise
                            result = None
                            shared_lookup = "missing"
                        if result is not None and (result.get("hash", "").lower() != file_hash
                                or result.get("present") is not True):
                            result = None
                            shared_lookup = "metadata-mismatch"
                        job = request("GET", "/api/v1/downloads/" + download_id)
                        delivery = job.get("delivery") if isinstance(job, dict) else None
                        verified = (isinstance(job, dict) and job.get("id") == download_id
                            and job.get("hash", "").lower() == file_hash and job.get("sizeBytes") == len(content)
                            and job.get("state") == "completed" and job.get("payloadVerified") is True
                            and type(job.get("completedAt")) is int and job["completedAt"] >= 0
                            and isinstance(delivery, dict) and delivery.get("state") == "delivered"
                            and delivery.get("ownership") in {"owned", "unowned"})
                        if result is not None and verified:
                            campaign.mark("verify-delivered-path-and-size")
                            delivered_value = delivery.get("path")
                            if not isinstance(delivered_value, str) or not delivered_value:
                                raise RuntimeError("APK delivered job has no exact native path")
                            locations = iter_library_locations(
                                lambda path: request("GET", "/api/v1" + path), file_hash
                            )
                            if not any(location["present"] and location["path"] == delivered_value for location in locations):
                                raise RuntimeError("APK delivered job has no matching verified library location")
                            path = PurePosixPath(delivered_value)
                            if path.parent != PurePosixPath(incoming) or path.name == name or result.get("sizeBytes") != len(content):
                                raise RuntimeError("APK delivered file has invalid size, location or collision handling")
                            campaign.mark("verify-delivered-bytes")
                            if guest_sha256(command, str(path), prefix=prefix) != expected_sha:
                                raise RuntimeError("APK delivered bytes differ from the deterministic peer payload")
                            campaign.mark("verify-collision-preserved")
                            if guest_sha256(command, incoming + "/" + name, prefix=prefix) != hashlib.sha256(occupant).hexdigest():
                                raise RuntimeError("APK delivery replaced the foreign destination occupant")
                            break
                        if time.monotonic() >= deadline:
                            deadline_exhausted = True
                            raise RuntimeError("APK local transfer did not register a completed delivery within its bound")
                        time.sleep(1)
                except Exception as error:
                    if campaign.value["phase"] == "await-completed-delivery":
                        # WHY: the catalog alone cannot distinguish downloading
                        # from failed delivery. Sample only after failure and
                        # before cleanup, preserving the success-path timing and
                        # original failure even if diagnostics cannot run.
                        try:
                            try:
                                sample = _completion_sample(request, download_id, file_hash, shared_lookup)
                            except Exception:
                                sample = {"sharedLookup": shared_lookup, "transferPresence": "unavailable"}
                            campaign.fail(error)
                            campaign.value["failure"]["completion"] = {
                                "reason": "deadline-exhausted" if deadline_exhausted else "lookup-failed", "samples": [sample]}
                            campaign.save()
                        except Exception:
                            pass
                    raise
        campaign.mark("restart-completed-delivery")
        restart_service()
        campaign.mark("verify-completed-delivery-metadata")
        # Delivery and the durable completed job must survive the service restart.
        shared_file = request("GET", "/api/v1/library/files/" + file_hash)
        locations = iter_library_locations(lambda route: request("GET", "/api/v1" + route), file_hash)
        if (shared_file.get("hash", "").lower() != file_hash
                or shared_file.get("sizeBytes") != len(content) or shared_file.get("present") is not True
                or not any(location["present"] and location["path"] == str(path) for location in locations)):
            raise RuntimeError("APK completed delivery metadata did not survive restart")
        retained = request("GET", "/api/v1/downloads/" + download_id)
        retained_delivery = retained.get("delivery") if isinstance(retained, dict) else None
        if (not isinstance(retained, dict) or retained.get("id") != download_id or retained.get("hash", "").lower() != file_hash
                or retained.get("state") != "completed" or retained.get("payloadVerified") is not True
                or type(retained.get("completedAt")) is not int or not isinstance(retained_delivery, dict)
                or retained_delivery.get("path") != str(path) or retained_delivery.get("state") != "delivered"
                or retained_delivery.get("ownership") not in {"owned", "unowned"}):
            raise RuntimeError("APK completed job did not survive restart")
        listed = _complete_downloads(request("GET", "/api/v1/downloads?view=all&limit=200"))
        if (len([row for row in listed if row.get("id") == download_id and row.get("hash", "").lower() == file_hash
                 and row.get("state") == "completed"]) != 1
                or _complete_downloads(request("GET", "/api/v1/downloads?view=unfinished&limit=200"))):
            raise RuntimeError("APK completed job page did not survive restart")
        campaign.mark("verify-completed-download-evidence")
        try:
            request("POST", "/api/v1/downloads", {"source": {"type": "ed2k-link", "link": source_link}, "intent": "stopped"})
        except RustRestFailure as error:
            details = error.response_error.get("details")
            if (error.status != 409 or error.response_error.get("code") != "LOCAL_CONTENT_CHOICE_REQUIRED"
                    or not isinstance(details, dict) or details.get("availability") != "present"):
                raise
        else:
            raise RuntimeError("APK completed download duplicate was not rejected")
        if _complete_downloads(request("GET", "/api/v1/downloads?view=unfinished&limit=200")):
            raise RuntimeError("APK duplicate preflight enqueued an active download")
        campaign.mark("verify-completed-delivery-bytes")
        if guest_sha256(command, str(path), prefix=prefix) != expected_sha:
            raise RuntimeError("APK delivered bytes changed across service restart")
        return {"status": "passed", "sizeBytes": len(content), "sha256": expected_sha,
                "collisionPreserved": True, "completedDeliverySurvivesRestart": True,
                "downloadId": download_id, "deliveryOwnership": retained_delivery["ownership"],
                "deliveredInSharedStorage": True, "peerSourceRevision": peer["sourceRevision"],
                "transport": "same-device-p2p", "wifiDataPlane": "not-claimed",
                "listenerCleanup": campaign.value["listenerCleanup"],
                "restartEvidence": {"sharedCatalog": True, "retainedJob": True, "duplicateRejected": True, "unfinishedDownloadAbsent": True}}
    except Exception as error:
        campaign.fail(error)
        raise
    finally:
        active_failure = sys.exc_info()[0] is not None
        def remove_transfer():
            if enqueue_attempted and download_id is None:
                raise RuntimeError("APK download enqueue lacks a captured creation receipt; cleanup authority is unknown")
            if download_id is not None:
                if path is not None and (path.parent != PurePosixPath(incoming)
                        or guest_sha256(command, str(path), prefix=prefix) != expected_sha):
                    raise RuntimeError("Owned delivery changed; refusing file deletion")
                result = request("POST", "/api/v1/downloads/remove", {"ids": [download_id], "deleteData": False},
                    expected_status=207)
                items = result.get("data") if isinstance(result, dict) else None
                if (not isinstance(items, list) or len(items) != 1 or items[0].get("id") != download_id
                        or items[0].get("status") not in {"accepted", "unchanged"}
                        or type(items[0].get("httpStatus")) is not int or not 200 <= items[0]["httpStatus"] < 300
                        or "error" in items[0]):
                    raise RuntimeError("APK download removal did not accept the captured job")
        def restore_settings():
            if changed:
                # WHY: an unconfirmed fixture write or intervening operator save
                # must not trigger compensating writes against unknown state.
                if fixture_revision is None:
                    raise RuntimeError("APK fixture settings outcome is unconfirmed; owned evidence retained")
                snapshot = http_json(base, "/api/v1/settings", api_key=api_key)
                if snapshot["meta"]["settingsRevision"] != fixture_revision:
                    raise RuntimeError("APK fixture settings changed; owned evidence retained")
                http_json(base, "/api/v1/settings", api_key=api_key, method="PATCH",
                          body=restore_settings_patch(snapshot, original))
                restart_service()
                restored = http_json(base, "/api/v1/settings", api_key=api_key)["data"]
                for key, prior in original.items():
                    leaf = selected(restored["saved"], key)
                    if leaf["mode"] != prior["mode"] or (prior["mode"] == "custom" and leaf["value"] != prior["value"]):
                        raise RuntimeError("APK transfer did not restore prior settings")
                if restored["application"]["pendingRestart"] or restored["application"]["failed"]:
                    raise RuntimeError("APK transfer settings restoration requires attention")
                if shared_roots() != original_roots:
                    raise RuntimeError("APK transfer changed prior sharing roots")
        def remove_fixture():
            if cleanup_errors:
                return
            removed = remove_owned_fixture(command, prefix=prefix, nonce=nonce,
                protected_roots=original_roots | {original_incoming}, payload_sha256=expected_sha)
            campaign.record(fixtureCleanup=removed)
        for action_name, action in (("remove-owned-transfer", remove_transfer), ("restore-original-settings", restore_settings),
                                    ("remove-owned-fixture", remove_fixture)):
            campaign.mark("cleanup-" + action_name)
            try:
                action()
                campaign.cleaned(action_name)
            except Exception as error:
                cleanup_errors.append(type(error).__name__)
                campaign.cleaned(action_name, error)
                campaign.fail(error)
        if cleanup_errors:
            (report_dir / "transfer-cleanup.json").write_text(json.dumps({"status": "failed", "errorTypes": cleanup_errors}) + "\n", encoding="utf-8")
            if not active_failure:
                raise RuntimeError("APK transfer cleanup failed; owned evidence retained")
