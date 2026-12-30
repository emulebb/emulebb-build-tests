"""Exercise a signed package upgrade on the owned Android emulator."""

from __future__ import annotations

from contextlib import closing, contextmanager
from functools import partial
import hashlib
from http.client import HTTPException
import ipaddress
import json
from pathlib import Path, PurePosixPath
import re
import shlex
import sqlite3
from subprocess import TimeoutExpired
import tomllib
from urllib.parse import quote
from uuid import uuid4
from zipfile import ZipFile

from .android_adb_failure import AdbOperationFailure
from .android_apk_lifecycle import ANDROID_DISABLED_BY_DEFAULT, APPLICATION_ID, PREFIX, _request
from .android_apk_peer import (PEER_KEY, CampaignFailure, RetainedPeerIdentity, _completion_sample, _uses_automatic_peer_route,
                               guest_sha256, local_listener, production_peer)
from .android_apk_rollback import OwnedAndroidInstall
from .rust_client import RUST_PROFILE_METADATA_FILE as DATABASE, RUST_PROFILE_SETTINGS_FILE as BOOTSTRAP
from .rust_local_ed2k import (RustRestFailure, ed2k_link_with_source, publish_shared_tree, request_json,
                             require_download_batch, require_download_id, WaitDeadlineExceeded, wait_for)
from .rust_metadata import saved_settings_defaults
from .rust_rest_contract import iter_library_locations, settings_patch, verified_partial_snapshot
from .rust_shared_library_fixture import deterministic_payload
from .vm_guest_profiles import http_json

PRIVATE = f"/data/user/0/{APPLICATION_ID}/files"
PROFILE = PRIVATE + "/profile"
TRANSFER_BYTES = 12 * 1024 * 1024
PARTIAL_LIMIT = 512 * 1024
NICKNAME = "Sample Upgrade Client"
DEFAULTS = ("maxConcurrentDownloads", "maxSourcesPerFile")


def require_upgrade_pair(baseline: dict, candidate: dict) -> None:
    """Require independently admitted production APKs in package-manager update order."""
    if (any(package.get("applicationId") != APPLICATION_ID or package.get("debug") is not False
            or type(package.get("versionCode")) is not int or package.get("minSdk") != 28
            for package in (baseline, candidate))
            or not baseline.get("signerSha256") or baseline["signerSha256"] != candidate.get("signerSha256")
            or baseline["versionCode"] >= candidate["versionCode"]
            or baseline["buildIdentity"]["sourceRevision"] == candidate["buildIdentity"]["sourceRevision"]
            or baseline["apk"]["sha256"] == candidate["apk"]["sha256"]
            or baseline["buildIdentity"]["channel"] not in {"nightly", "stable"}
            or candidate["buildIdentity"]["channel"] not in {"nightly", "stable"}):
        raise RuntimeError("Android upgrade requires one older and one newer production-signed APK")


def _capture_profile(guest: OwnedAndroidInstall, source: str, destination: Path) -> tuple[int, str, dict]:
    """Read one stopped profile or migration backup without exposing private bytes in ADB output."""
    return capture_stopped_profile(guest.command, guest.prefix, source, destination, include_bootstrap=True)


def capture_stopped_profile(command, prefix, source: str, destination: Path, *,
                            include_bootstrap: bool = False) -> tuple[int, str, dict]:
    """Inspect one owned guest's closed database with its sidecars, omitting the API key by default."""
    destination.mkdir(mode=0o700)
    sidecars = (DATABASE + "-wal", DATABASE + "-shm")
    selected = (DATABASE, BOOTSTRAP) if include_bootstrap else (DATABASE,)
    for name in (*selected, *sidecars):
        remote = f"{source}/{name}"
        size = command(*prefix, "shell", "stat", "-c", "%s", remote, check=False)
        if not size and name.endswith(("-wal", "-shm")):
            continue
        if re.fullmatch(r"[0-9]{1,8}", size) is None or int(size) > 64 * 1024**2:
            raise RuntimeError("Owned Android profile file is missing or exceeds its test bound")
        command(*prefix, "pull", remote, str(destination / name), timeout=60)
        if (destination / name).stat().st_size != int(size):
            raise RuntimeError("Stopped Android profile file changed during readback")
    database = (destination / DATABASE).as_uri() + "?mode=ro"
    # A standalone SQLite snapshot can retain a WAL-mode header. Inspect the
    # sealed local copy without creating sidecars that would change the restore.
    if not any((destination / name).exists() for name in sidecars):
        database += "&immutable=1"
    with closing(sqlite3.connect(database, uri=True)) as db:
        schema, = db.execute("SELECT schema_version FROM metadata_schema").fetchone()
        profile, = db.execute("SELECT uuid FROM profile").fetchone()
        settings, = db.execute("SELECT overrides_json FROM app_settings").fetchone()
        return schema, profile, json.loads(settings)


def _bootstrap(path: Path, version_code: int) -> dict:
    value = tomllib.loads((path / BOOTSTRAP).read_text(encoding="utf-8"))
    webui = value["rest"].pop("web_root_dir")
    if webui not in {f"{PRIVATE}/webui-{version_code}", f"/data/data/{APPLICATION_ID}/files/webui-{version_code}"}:
        raise RuntimeError("Android bootstrap does not select the installed APK WebUI")
    return value


def _verify_migration_bootstrap(
    baseline: Path, backup: Path, installed: Path, baseline_settings: dict, candidate_version_code: int
) -> None:
    if (backup / BOOTSTRAP).read_bytes() != (baseline / BOOTSTRAP).read_bytes():
        raise RuntimeError("Android migration backup did not preserve the original bootstrap bytes")
    if _bootstrap(installed, candidate_version_code) != baseline_settings:
        raise RuntimeError("Android candidate changed bootstrap settings outside its bundled WebUI path")


def _verify_candidate_webui(port: int, apk: Path) -> None:
    """Compare public responses with the installed candidate bundle, including the SPA entry point."""
    with ZipFile(apk) as archive:
        prefix = "assets/webui/"
        assets = [entry for entry in archive.infolist() if entry.filename.startswith(prefix) and not entry.is_dir()]
        names = {entry.filename.removeprefix(prefix) for entry in assets}
        if (len(names) != len(assets) or "index.html" not in names or not any(name.endswith(".js") for name in names)
                or not any(name.endswith(".css") for name in names)):
            raise RuntimeError("Android candidate WebUI bundle is incomplete or ambiguous")
        for entry in assets:
            name = entry.filename.removeprefix(prefix)
            route = "/" if name == "index.html" else "/" + quote(name)
            status, body = _request(port, route)
            if status != 200 or not body or len(body) != entry.file_size or body != archive.read(entry):
                raise RuntimeError("Android served WebUI differs from the candidate APK")


def _verify_candidate_settings(data: dict, defaults: dict, overrides: dict) -> None:
    """Resolve the selected Rust catalog against the stopped baseline, including explicit nulls."""
    def matches(catalog, custom, saved, effective):
        if (not all(isinstance(group, dict) for group in (custom, saved, effective))
                or not custom.keys() <= catalog.keys() or saved.keys() != catalog.keys()
                or effective.keys() != catalog.keys()):
            return False
        for key, item in catalog.items():
            if set(item) != {"mode", "value"}:
                if not matches(item, custom.get(key, {}), saved[key], effective[key]):
                    return False
                continue
            expected = {"mode": "custom", "value": custom[key]} if key in custom else item
            value = expected["value"]
            # Python equality alone accepts a JSON boolean in place of an integer.
            if (saved[key] != expected or type(saved[key]["value"]) is not type(value)
                    or effective[key] != value or type(effective[key]) is not type(value)):
                return False
        return True

    # Resolve platform defaults before overrides so an explicit false stays custom.
    android_network = defaults["network"].copy()
    custom = overrides.get("network", {})
    for name in ANDROID_DISABLED_BY_DEFAULT:
        leaf = android_network.get(name)
        if not isinstance(leaf, dict) or leaf.get("mode") != "default" or leaf.get("value") is not True:
            raise RuntimeError(f"Unexpected desktop default for network.{name}")
        if not isinstance(custom, dict) or type(custom.get(name, False)) is not bool:
            raise RuntimeError(f"Invalid Android candidate settings override for network.{name}")
        android_network[name] = {"mode": "default", "value": False}
    android_defaults = {**defaults, "network": android_network}
    if (data["application"]["pendingRestart"] or data["application"]["failed"]
            or not matches(android_defaults, overrides, data["saved"], data["effective"])):
        raise RuntimeError("Android candidate settings differ from retained overrides and target defaults")


def _backup_dir(guest: OwnedAndroidInstall) -> str | None:
    raw = guest.shell("find", PROFILE, "-mindepth", "2", "-maxdepth", "2", "-name", "backup", "-type", "d")
    paths = raw.splitlines()
    if not paths:
        return None
    if len(paths) != 1 or re.fullmatch(re.escape(PROFILE) + r"/\.emulebb-upgrade-[0-9a-f-]{36}/backup", paths[0]) is None:
        raise RuntimeError("Owned Android profile has an ambiguous migration backup")
    return paths[0]


def _piece_hashes(guest: OwnedAndroidInstall, directory: str, verified_bytes: int) -> dict[str, str]:
    root = PurePosixPath(directory)
    allowed = (PRIVATE, f"/data/data/{APPLICATION_ID}/files",
               f"/storage/emulated/0/Android/data/{APPLICATION_ID}/files")
    if root not in {PurePosixPath(path) / "transfers" for path in allowed}:
        raise RuntimeError("Android partial transfer is outside the owned profile")
    names = guest.shell("find", shlex.quote(str(root)), "-type", "f").splitlines()
    if not 0 < len(names) <= 32:
        raise RuntimeError("Android partial transfer did not produce a bounded file inventory")
    result, sizes = {}, []
    for name in names:
        path = PurePosixPath(name)
        if (not path.is_relative_to(root) or ".." in path.parts
                or re.fullmatch(r"/[A-Za-z0-9_./-]+", name) is None or name in result):
            raise RuntimeError("Android partial transfer returned an invalid owned path")
        result[name] = guest_sha256(guest.command, name, prefix=guest.prefix)
        sizes.append(int(guest.shell("stat", "-c", "%s", name)))
    if max(sizes) < verified_bytes:
        raise RuntimeError("Android transfer storage lacks the verified partial payload")
    return result


def _deliver(request, command, incoming: str, job: str, file_hash: str, expected_size: int, digest: str, *,
             prefix=PREFIX) -> dict:
    """Verify the captured upgrade job, delivered location and seeded bytes."""
    shared_lookup = "unavailable"

    def completed():
        nonlocal shared_lookup
        shared_lookup = "unavailable"
        row = request("GET", f"/downloads/{job}")
        if require_download_id(row, expected_hash=file_hash) != job or row.get("sizeBytes") != expected_size:
            raise RuntimeError("Android upgraded delivery substituted another download")
        delivery = row.get("delivery") or {}
        if row.get("state") != "completed" or row.get("payloadVerified") is not True or delivery.get("state") != "delivered":
            return None
        try:
            library = request("GET", f"/library/files/{file_hash}")
        except RustRestFailure as error:
            if error.status == 404:
                shared_lookup = "missing"
                return None
            raise
        leaf = delivery.get("path")
        if (not isinstance(leaf, str) or PurePosixPath(leaf).parent != PurePosixPath(incoming)
                or library.get("present") is not True or library.get("sizeBytes") != expected_size
                or not any(item.get("present") and item.get("path") == leaf for item in iter_library_locations(
                           lambda path: request("GET", path), file_hash))):
            shared_lookup = "metadata-mismatch"
            return None
        if guest_sha256(command, leaf, prefix=prefix) != digest:
            raise RuntimeError("Android upgraded delivery does not match the seeded bytes")
        return {"id": job, "sha256": digest, "sizeBytes": expected_size, "state": "completed"}

    try:
        # Retry transient reads without converting identity or digest failures
        # into a generic timeout or accepting a later replacement.
        return wait_for(completed, timeout_seconds=120, interval_seconds=0.5,
                        description="Android owned verified delivery",
                        retry_exceptions=(RustRestFailure, HTTPException, OSError, AdbOperationFailure, TimeoutExpired))
    except WaitDeadlineExceeded as error:
        sample = _completion_sample(
            lambda method, path: request(method, path.removeprefix("/api/v1")),
            job, file_hash, shared_lookup,
        )
        raise CampaignFailure({
            "phase": "await-completed-delivery",
            "code": "await-completed-delivery-failed",
            "completion": {"reason": "deadline-exhausted", "samples": [sample]},
        }) from error


def exercise_signed_upgrade(command, baseline: dict, candidate: dict, *, port: int, api_key: str,
                            report_dir: Path, peer: dict, adb: str, child: dict, rust_source: Path,
                            start_service, stop_service, set_stage, baseline_schema: int, target_schema: int,
                            prefix=PREFIX, spawn_daemon=None, stop_client=None) -> dict:
    """Replace the installed APK and resume a verified partial on the unchanged profile."""
    from .android_emulator import _app_identity

    require_upgrade_pair(baseline, candidate)
    guest = OwnedAndroidInstall(command, prefix)
    base = f"http://127.0.0.1:{port}"
    fixtures = report_dir / "upgrade"
    fixtures.mkdir(mode=0o700)

    def request(method, path, body=None, *, status=None):
        return request_json(base, method, "/api/v1" + path, api_key, body, expected_status=status)

    def settings():
        return http_json(base, "/api/v1/settings", api_key=api_key)

    def patch(values=None, *, reset=()):
        changed = request("PATCH", "/settings", settings_patch(settings(), set_values=values, reset=reset))
        if changed["application"]["failed"]:
            raise RuntimeError("Android upgrade fixture settings could not be applied")

    def identify(payload):
        status, raw = _request(port, "/api/v1/app", api_key)
        if status != 200:
            raise RuntimeError("Android upgrade changed the profile API authentication")
        _app_identity(json.loads(raw), payload["buildIdentity"])

    def download_status(job, expected_hash, size):
        page = request("GET", f"/downloads/{job}/parts?limit=200")
        if page["meta"].get("hasMore") is not False or page["meta"].get("nextCursor") is not None:
            raise RuntimeError("Android partial download exceeded its fixture geometry")
        return verified_partial_snapshot({"download": request("GET", f"/downloads/{job}"), "parts": page["data"]},
                                         download_id=job, expected_hash=expected_hash, expected_size=size)

    def action(job, operation):
        row = require_download_batch(request("POST", f"/downloads/{operation}", {"ids": [job]}, status=207), job)
        if row["status"] != "accepted":
            raise RuntimeError("Android upgrade stop or resume did not change the captured job")

    def enqueue(peer_url, shared, name, size):
        item = publish_shared_tree(peer_url, PEER_KEY, root=shared, file_name=name)["sharedFiles"]["matched"]
        file_hash = item["hash"].lower()
        link = ed2k_link_with_source(item["ed2kLink"], bind_ip, 20029)
        row = request("POST", "/downloads", {"source": {"type": "ed2k-link", "link": link}, "intent": "started"}, status=201)
        if row.get("sizeBytes") != size:
            raise RuntimeError("Android upgrade fixture has a different admitted size")
        return require_download_id(row, expected_hash=file_hash), file_hash

    @contextmanager
    def connected_peer(name, **identity_options):
        peer_report = fixtures / name
        peer_report.mkdir()
        with production_peer(command, peer, adb=adb, child=child, report_dir=peer_report, rust_source=rust_source,
                             bind_ip=bind_ip, bind_interface=interface, automatic_route=automatic_route,
                             prefix=prefix, spawn_daemon=spawn_daemon, stop_client=stop_client,
                             **identity_options) as (home, peer_port):
            # Library roots must be non-overlapping, and each enqueue registers its root.
            shares = {history_name: home + "/history", partial_name: home + "/partial"}
            for filename, root in shares.items():
                guest.shell("mkdir", "-m", "700", root)
                command(*prefix, "push", str(fixtures / filename), f"{root}/{filename}", timeout=60)
            peer_url = f"http://127.0.0.1:{peer_port}"
            with local_listener(peer_url, PEER_KEY, role="peer"), local_listener(base, api_key):
                yield peer_url, shares, home

    set_stage("profile")
    leaf = "emulebb-apk-upgrade-" + uuid4().hex
    external = "/sdcard/Download/" + leaf
    guest.shell("mkdir", "-m", "700", external)
    incoming = guest.shell("readlink", "-f", external)
    if incoming != "/storage/emulated/0/Download/" + leaf:
        raise RuntimeError("Android upgrade destination did not resolve to its owned directory")
    patch({"storage": {"incomingDirectory": incoming},
           "network": {"nickname": NICKNAME, "autoConnect": False, "kadEnabled": False, "ed2kEnabled": True,
                       "servers": {"acceptServerListUpdates": False}, "nat": {"enabled": False}}})
    stop_service()
    start_service()
    identify(baseline)
    configured = settings()["data"]
    effective = configured["effective"]
    if (effective["storage"]["incomingDirectory"] != incoming or configured["application"]["pendingRestart"]
            or configured["application"]["failed"]):
        raise RuntimeError("Android upgrade destination did not survive service restart")
    temporary = effective["storage"]["tempDirectory"]
    network = request("GET", "/network")["binding"]
    bind_ip, interface = network["activeConfiguredAddress"], network.get("activeInterfaceId") or None
    address = ipaddress.ip_address(bind_ip)
    if address.version != 4 or not address.is_private or address.is_loopback or address.is_unspecified:
        raise RuntimeError("Android upgrade fixture requires its private guest IPv4 binding")
    automatic_route = _uses_automatic_peer_route(prefix, effective)
    history_name, partial_name = "Android Upgrade History.bin", "Android Upgrade Partial.bin"
    history_size = 128 * 1024
    digests = {}
    for name, count in ((history_name, history_size), (partial_name, TRANSFER_BYTES)):
        content = deterministic_payload(0, count, generation=name)
        (fixtures / name).write_bytes(content)
        digests[name] = hashlib.sha256(content).hexdigest()
    set_stage("baseline-peer")
    deliver = partial(_deliver, request, command, incoming, prefix=prefix)
    seeder_identity = RetainedPeerIdentity()
    with connected_peer("baseline-peer", capture_identity=seeder_identity) as (peer_url, shares, _):
        set_stage("history-admission")
        history_job, history_hash = enqueue(peer_url, shares[history_name], history_name, history_size)
        set_stage("history-delivery")
        history = deliver(history_job, history_hash, history_size, digests[history_name])
        set_stage("partial-admission")
        patch({"transfers": {"downloadLimitBytesPerSecond": PARTIAL_LIMIT}})
        job, file_hash = enqueue(peer_url, shares[partial_name], partial_name, TRANSFER_BYTES)
        set_stage("partial-verification")
        wait_for(lambda: download_status(job, file_hash, TRANSFER_BYTES), timeout_seconds=90, interval_seconds=0.1,
                 description="Android partial verification")
        set_stage("partial-stop")
        action(job, "stop")

        def stopped():
            row = download_status(job, file_hash, TRANSFER_BYTES)
            return row if row and row["state"] == row["intent"] == "stopped" else None

        before = wait_for(stopped, timeout_seconds=90, interval_seconds=0.1, description="Android stopped partial transfer")
        set_stage("baseline-peer-shutdown")
    set_stage("baseline-profile-capture")
    stop_service()
    old_files = fixtures / "baseline"
    old_state = _capture_profile(guest, PROFILE, old_files)
    old_bootstrap = _bootstrap(old_files, baseline["versionCode"])
    pieces = _piece_hashes(guest, temporary, before["verifiedBytes"])
    if old_state[0] != baseline_schema or old_state[2]["network"]["nickname"] != NICKNAME or _backup_dir(guest) is not None:
        raise RuntimeError("Android baseline did not leave the selected pristine profile schema")

    defaults = saved_settings_defaults(rust_source)

    def retained():
        if (download_status(job, file_hash, TRANSFER_BYTES) != before
                or _piece_hashes(guest, temporary, before["verifiedBytes"]) != pieces):
            raise RuntimeError("Android update changed the stopped partial download or its bytes")
        if deliver(history_job, history_hash, history_size, digests[history_name]) != history:
            raise RuntimeError("Android update changed completed transfer history")

        _verify_candidate_webui(port, Path(candidate["payloadPath"]))
        current = settings()["data"]
        _verify_candidate_settings(current, defaults, old_state[2])
        return current

    set_stage("install")
    guest.install(candidate, replace=True)
    set_stage("candidate-start")
    start_service()
    set_stage("candidate-identity")
    identify(candidate)
    set_stage("candidate-profile")
    target_settings = retained()
    if any(target_settings["saved"]["transfers"][name]["mode"] != "default" for name in DEFAULTS):
        raise RuntimeError("Android migration changed the mode of an unset transfer setting")
    automatic = request("GET", "/status")["stats"]["downloadResources"]["concurrency"]
    if (automatic["mode"] != "automatic" or automatic["configuredLimit"] is not None
            or type(automatic["target"]) is not int or automatic["target"] <= 0):
        raise RuntimeError("Android migration did not preserve computed download concurrency")
    set_stage("candidate-owner-peer")
    with connected_peer("ownership-peer") as (peer_url, _, home):
        set_stage("candidate-defaults")
        peer_settings = http_json(peer_url, "/api/v1/settings", api_key=PEER_KEY)["data"]
        if any(target_settings["effective"]["transfers"][name] != peer_settings["effective"]["transfers"][name]
               for name in DEFAULTS):
            raise RuntimeError("Android migrated profile does not use the target defaults")
        set_stage("candidate-ownership")
        contender = shlex.join(("env", f"LD_LIBRARY_PATH={home}", home + "/emulebb-rust", "--profile", PROFILE,
                               "settings", "set", "network.nickname", "Second Test Owner"))
        script = f"output=$({contender} 2>&1); code=$?; " + (
            "test \"$code\" -ne 0 && printf '%s' \"$output\" | grep -q 'profile is already in use:' && printf busy"
        )
        if guest.shell("sh", "-c", shlex.quote(script)) != "busy":
            raise RuntimeError("Android settings writer did not prove exclusive live profile ownership")
    stop_service()
    set_stage("candidate-readback")
    current_files = fixtures / "candidate"
    target = _capture_profile(guest, PROFILE, current_files)
    if target[0] != target_schema or target[1:] != old_state[1:]:
        raise RuntimeError("Android candidate did not preserve the selected schema, identity and settings")
    backup = _backup_dir(guest)
    migrated = baseline_schema != target_schema
    if migrated:
        if backup is None:
            raise RuntimeError("Android update did not create a migration backup")
        backup_files = fixtures / "backup"
        if _capture_profile(guest, backup, backup_files) != old_state:
            raise RuntimeError("Android migration backup differs from the original profile")
        _verify_migration_bootstrap(old_files, backup_files, current_files, old_bootstrap, candidate["versionCode"])
    elif (backup is not None
          or guest.shell("find", PROFILE, "-maxdepth", "1", "-name", ".emulebb-profile-upgrade.json")
          or _bootstrap(current_files, candidate["versionCode"]) != old_bootstrap):
        raise RuntimeError("Same-schema Android update changed bootstrap settings or created migration state")

    set_stage("resume-start")
    start_service()
    set_stage("resume-identity")
    identify(candidate)
    set_stage("resume-retention")
    retained()
    set_stage("resume-settings")
    patch(reset=("transfers.downloadLimitBytesPerSecond",))
    set_stage("resume-peer")
    with connected_peer("resume-peer", seed_identity=seeder_identity) as (peer_url, shares, _):
        set_stage("resume-share")
        item = publish_shared_tree(peer_url, PEER_KEY, root=shares[partial_name], file_name=partial_name)["sharedFiles"]["matched"]
        if item["hash"].lower() != file_hash:
            raise RuntimeError("The resumed Android peer does not own the same payload")
        set_stage("resume-action")
        action(job, "start")
        set_stage("resume-delivery")
        delivered = deliver(job, file_hash, TRANSFER_BYTES, digests[partial_name])
        set_stage("resume-peer-shutdown")
    set_stage("resume-shutdown")
    stop_service()
    return {"schema": "emulebb.android.apk-profile-upgrade/2", "status": "passed", "baselineSchema": old_state[0],
            "targetSchema": target[0], "baselineApkSha256": baseline["apk"]["sha256"],
            "candidateApkSha256": candidate["apk"]["sha256"], "signerSha256": candidate["signerSha256"],
            "baselineVersionCode": baseline["versionCode"], "candidateVersionCode": candidate["versionCode"],
            **({"backupVerified": True} if migrated else {"migrationBackupAbsent": True}),
            "sameProfile": True, "bootstrapPreserved": True,
            "exclusiveProfileOwner": True, "verifiedPartialBytesPreserved": True, "targetDefaults": list(DEFAULTS),
            "completedHistory": history, "verifiedPartial": before, "delivered": delivered, "gracefulShutdown": True}
