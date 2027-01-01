"""Opt-in upload wait recovery with real, single-slot Rust peers on loopback."""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import platform
import signal
import socket
import sqlite3
import sys
import tempfile
import time
import uuid
from contextlib import ExitStack, closing
from pathlib import Path
from typing import NamedTuple

from . import rust_client, rust_local_ed2k, rust_metadata
from .build_provenance import git_source_state
from .paths import get_required_emule_workspace_root, get_workspace_output_root
from .script_modules import load_script_module
from .workspace_layout import contract_repository

ROOT = Path(__file__).resolve().parents[1]
HOST = "127.0.0.1"
MIN_WAIT = 10
package = load_script_module("upload_wait_package", "smoke-rust-release-package.py")


class Profile(NamedTuple):
    path: Path
    base: str
    tcp: int

    @property
    def database(self) -> Path:
        return self.path / rust_metadata.RUST_PROFILE_METADATA_FILE

    def user_hash(self) -> bytes:
        with closing(sqlite3.connect(self.database.as_uri() + "?mode=ro", uri=True)) as db:
            value, = db.execute(
                "SELECT public_identity FROM local_identities WHERE identity_kind='ed2k-user-hash'"
            ).fetchone()
        if not isinstance(value, bytes) or len(value) != 16 or not any(value):
            raise RuntimeError("Missing local eD2K identity")
        return value


def prepare(repo, path, ports, endpoint):
    rest = package._available_unique_port(ports)
    tcp = package._available_unique_port(ports)
    udp = package._available_unique_port(ports, socket_type=socket.SOCK_DGRAM)
    package._write_profile(path, rust_repo=repo, incoming=path / "incoming", rest_port=rest,
                           ed2k_port=tcp, kad_port=udp, runtime_server_endpoint=endpoint, p2p_ip=HOST)
    return Profile(path, f"http://{HOST}:{rest}", tcp)


def launch(stack, executable, peer, processes):
    log_path = peer.path / "daemon.log"
    process, log = package._start_daemon(executable, peer.path, log_path)
    stack.callback(log.close)
    stack.callback(package._stop_process, process)
    processes[peer.path.name] = process.pid
    rust_local_ed2k.wait_for_rest_ready(peer.base, process, log_path, package.API_KEY, 45)
    package.request_json(peer.base, "POST", "/api/v1/servers/operations/connect", package.API_KEY)
    return process


def wait(probe, description, timeout=45):
    return rust_local_ed2k.wait_for(probe, timeout_seconds=timeout, interval_seconds=0.2,
                                    retry_exceptions=(), description=description)


def checkpoint(database: Path, user_hash: bytes, file_hash: str) -> dict | None:
    """Read only committed, unambiguous observations bound to a still-pinned peer and shared file."""
    with closing(sqlite3.connect(database.as_uri() + "?mode=ro", uri=True, timeout=2)) as db:
        rows = db.execute("""
            SELECT o.user_hash, k.ed2k_hash, o.secure_ident_public_key, o.elapsed_wait_s, o.last_tcp_reask_at_s,
                   p.secure_ident_pubkey = o.secure_ident_public_key, k.sharing_enabled
            FROM upload_wait_observations o
            LEFT JOIN peer_credits p ON p.user_hash = o.user_hash
            LEFT JOIN known_files k ON k.id = o.known_file_id
            LIMIT 2
        """).fetchall()
    if not rows:
        return None
    if len(rows) != 1:
        raise RuntimeError("Unexpected second upload wait observation")
    user, content, key, age, asked, pinned, shared = rows[0]
    if (user != user_hash or content != bytes.fromhex(file_hash) or pinned != 1 or shared != 1
            or not isinstance(key, bytes) or not 1 <= len(key) <= 80
            or type(age) is not int or age < 0 or type(asked) is not int or not 0 < asked <= time.time()):
        raise RuntimeError("Upload checkpoint does not match the verified waiter and shared file")
    return {"age": age, "lastAsk": asked, "keySha256": hashlib.sha256(key).hexdigest()}


def page(source, queued):
    path = "/api/v1/upload-queue" if queued else "/api/v1/uploads"
    result = package.request_document(source.base, "GET", path, package.API_KEY)
    rows, meta = result["data"], result["meta"]
    if (not isinstance(rows, list) or len(rows) > 1 or meta.get("hasMore") is not False
            or meta.get("nextCursor") is not None):
        raise RuntimeError("Expected an unambiguous single-slot upload page")
    return rows


def session(source, peer, file_hash, *, queued=False, minimum=0, timeout=45, connected=True, expected_id=None):
    user = peer.user_hash().hex()

    def observe():
        rows = page(source, queued)
        if expected_id is not None and (not rows or rows[0]["id"] != expected_id or rows[0]["userHash"] != user):
            raise RuntimeError("Original upload session was lost or replaced")
        if not rows or rows[0].get("userHash") != user:
            return None
        row = rows[0]
        if (row["requestedFileHash"].lower() != file_hash or row["address"] != HOST or row["port"] != peer.tcp
                or not row["id"] or type(row["waitTimeSeconds"]) is not int):
            raise RuntimeError("Upload session has the wrong identity, endpoint, file or wait time")
        if row["connected"] is not connected:
            return None
        if queued:
            if (row["uploadState"] != "queued" or row["queueRank"] != 1 or row["sessionUploadedBytes"] != 0):
                raise RuntimeError("Waiting peer already received a grant or payload")
        elif row["uploadState"] != "uploading" or row["sessionUploadedBytes"] <= 0:
            return None
        return row if row["waitTimeSeconds"] >= minimum else None

    return wait(observe, f"{peer.path.name} {'queued' if queued else 'uploading'}", timeout)


def require_restored(previous, current, saved, elapsed):
    """A fresh local wait, duplicate restoration or a resurrected session cannot satisfy this proof."""
    age = current["waitTimeSeconds"]
    if (previous["id"] == current["id"] or age < saved["age"] or age <= elapsed
            or age > saved["age"] + math.ceil(elapsed)):
        raise RuntimeError("New queue session did not recover exactly the last committed wait")


def require_saved(mode, periodic, live, saved):
    """A grant must not replace the periodic snapshot. A clean exit must advance it."""
    if (not saved or saved["keySha256"] != periodic["keySha256"] or saved["lastAsk"] != periodic["lastAsk"]
            or (mode == "kill" and saved != periodic)
            or (mode == "graceful" and not periodic["age"] < live["waitTimeSeconds"] <= saved["age"])):
        raise RuntimeError("Offline checkpoint did not preserve the expected wait")


def require_renewed(previous, current, minimum, requested_at=0):
    """Attribute the durable wait to a newer verified TCP ask from the same peer."""
    if (not current or current["age"] < minimum or current["keySha256"] != previous["keySha256"]
            or current["lastAsk"] <= previous["lastAsk"] or current["lastAsk"] < requested_at):
        raise RuntimeError("Reopened profile did not commit the new verified TCP request")


def require_continuous_wait(before, detached, after, shortest, longest):
    # WHY: REST reports whole seconds. Bracket both reads so a reset, frozen
    # clock or second application of a saved wait cannot pass as continuity.
    if (not before <= detached <= after
            or not math.floor(shortest) <= after - before <= math.ceil(longest)):
        raise RuntimeError("Returning peer did not retain continuous queue time")


def reconnect_waiter(stack, executable, source, holder, waiter, requester, job, evidence):
    """Restart only the requester while the same seeder and slot holder remain online."""
    boot, saved, file_hash = evidence["boots"][-1], evidence["saved"], evidence["fileHash"]
    proof = evidence["reconnect"] = {"processes": {}}
    user = waiter.user_hash()
    evidence["stage"] = "checkpoint-before-reconnect"

    def committed():
        value = checkpoint(source.database, user, file_hash)
        if not value or value["lastAsk"] == saved["lastAsk"]:
            return None
        require_renewed(saved, value, boot["waitSeconds"])
        return value

    prior = proof["checkpoint"] = wait(committed, "restored waiter's verified request")

    def waiting(connected):
        return session(source, waiter, file_hash, queued=True, connected=connected, expected_id=boot["waiterSession"])

    started = time.monotonic()
    before = waiting(True)
    observed = time.monotonic()
    if before["waitTimeSeconds"] < prior["age"]:
        raise RuntimeError("Live wait fell behind the verified checkpoint")
    evidence["stage"] = "detach-waiter"
    if package._download_action(waiter.base, "stop", job) != "accepted":
        raise RuntimeError("Could not stop the queued requester")
    package._graceful_shutdown(waiter.base, requester)
    detached = waiting(False)
    session(source, holder, file_hash, expected_id=boot["holderSession"])
    evidence["stage"] = "reconnect-waiter"
    requester = launch(stack, executable, waiter, proof["processes"])
    if waiter.user_hash() != user:
        raise RuntimeError("Requester identity changed during reconnect")
    # The stored ask has one-second precision. Give the new ask a distinct
    # timestamp even when a local restart takes less than one second.
    def next_second():
        now = int(time.time())
        return now if now > prior["lastAsk"] and time.monotonic() - observed >= 1 else None

    proof["requestedAt"] = wait(next_second, "next TCP request and wait second")
    if package._download_action(waiter.base, "start", job) != "accepted":
        raise RuntimeError("Could not resume the queued requester")
    earliest = time.monotonic() - observed
    after = waiting(True)
    latest = time.monotonic() - started
    session(source, holder, file_hash, expected_id=boot["holderSession"])
    ages = [sample["waitTimeSeconds"] for sample in (before, detached, after)]
    require_continuous_wait(*ages, earliest, latest)
    proof.update(waitSeconds=ages, elapsedBounds=[earliest, latest], waiterSession=after["id"],
                 holderSession=boot["holderSession"])
    return requester


def kill_after_grant(process):
    # stop_process_tree can send a graceful SIGTERM on POSIX. Only kill this owned child.
    if process.poll() is not None:
        raise RuntimeError("Seeder exited before the forced stop")
    process.kill()
    code = process.wait(timeout=10)
    if code != (1 if os.name == "nt" else -signal.SIGKILL):
        raise RuntimeError("Seeder exit did not match a forced process kill")
    return code


def exercise(repo, executable, root, mode, evidence):
    ports = set()
    endpoint = package._reserve_runtime_server_endpoint(ports, HOST)
    source = prepare(repo, root / "seeder", ports, endpoint)
    waiter = prepare(repo, root / "waiter", ports, endpoint)
    rust_metadata.edit_app_settings(repo, source.database, {
        "transfers.upload.baseSlots": 1, "transfers.upload.elasticPercent": 0,
        "transfers.uploadLimitBytesPerSecond": 64 * 1024,
    })
    fixture = root / "shared" / "wait.bin"
    payload = package._write_transfer_payload(fixture, identity=root.name.encode("ascii"))
    evidence.update(profile=root.name, fixtureSha256=payload["sha256"], boots=[])
    for restart in (False, True):
        # A fresh occupier avoids retrying the previous holder's download on the new connection.
        holder = prepare(repo, root / ("holder-2" if restart else "holder-1"), ports, endpoint)
        boot = {"processes": {}}
        evidence["boots"].append(boot)
        with ExitStack() as stack:
            evidence["stage"] = "start-seeder"
            seeder = launch(stack, executable, source, boot["processes"])
            if page(source, True) or page(source, False):
                raise RuntimeError("An upload session survived process startup")
            boot["emptyOnStart"] = True
            if not restart:
                shared = rust_local_ed2k.publish_shared_tree(
                    source.base, package.API_KEY, root=fixture.parent, file_name=fixture.name,
                )["sharedFiles"]["matched"]
                file_hash = shared["hash"].lower()
                evidence["fileHash"] = file_hash
                link = rust_local_ed2k.ed2k_link_with_source(shared["ed2kLink"], HOST, source.tcp)
            else:
                package.request_json(source.base, "POST", "/api/v1/library/scan", package.API_KEY)

                def settled():
                    scan = package.request_json(source.base, "GET", "/api/v1/library/scan", package.API_KEY)
                    progress = scan["reloadProgress"]
                    if not progress["running"] and not progress["pending"] and scan["hashingCount"] == 0:
                        return True
                    return None

                wait(settled, "reopened shared root")
            evidence["stage"] = "occupy-slot"
            occupier = launch(stack, executable, holder, boot["processes"])
            holder_job = package._admit_direct_download(holder.base, link, file_hash)
            boot["holderSession"] = session(source, holder, file_hash)["id"]
            if page(source, True):
                raise RuntimeError("Dormant upload became visible before the requester returned")
            evidence["stage"] = "request-file"
            requester = launch(stack, executable, waiter, boot["processes"])
            user = waiter.user_hash()
            if user in (source.user_hash(), holder.user_hash()):
                raise RuntimeError("The fixture needs distinct peer identities")
            if not restart:
                evidence["waiterSha256"] = hashlib.sha256(user).hexdigest()
                job = package._admit_direct_download(waiter.base, link, file_hash)
            else:
                if (hashlib.sha256(user).hexdigest() != evidence["waiterSha256"] or page(source, True)
                        or checkpoint(source.database, user, file_hash) != saved):
                    raise RuntimeError("Dormant wait changed before the same peer asked again")
                requested = time.monotonic()
                if package._download_action(waiter.base, "start", job) != "accepted":
                    raise RuntimeError("Could not restart the stopped direct-source job")
            row = session(source, waiter, file_hash, queued=True, minimum=saved["age"] if restart else 0)
            boot.update(waiterSession=row["id"], waitSeconds=row["waitTimeSeconds"])
            if restart:
                elapsed = time.monotonic() - requested
                boot["requestSeconds"] = elapsed
                require_restored(original, row, saved, elapsed)
                if mode == "graceful":
                    requester = reconnect_waiter(stack, executable, source, holder, waiter, requester, job, evidence)
                evidence["stage"] = "confirm-new-authenticated-ask"
                package._graceful_shutdown(source.base, seeder)
                final = checkpoint(source.database, user, file_hash)
                require_renewed(saved, final, row["waitTimeSeconds"])
                if mode == "graceful":
                    proof = evidence["reconnect"]
                    require_renewed(proof["checkpoint"], final, proof["waitSeconds"][-1], proof["requestedAt"])
                evidence["renewed"] = final
            else:
                original = row
                evidence["stage"] = "periodic-checkpoint"

                def committed():
                    value = checkpoint(source.database, user, file_hash)
                    return value if value and value["age"] >= MIN_WAIT else None

                periodic = evidence["periodic"] = wait(committed, "authenticated periodic checkpoint")
                minimum = periodic["age"] + (2 if mode == "graceful" else 0)
                live = session(source, waiter, file_hash, queued=True, minimum=minimum, timeout=8)
                boot["waitSeconds"] = live["waitTimeSeconds"]
                if live["id"] != row["id"]:
                    raise RuntimeError("Original waiter changed before shutdown")
                if mode == "kill":
                    evidence["stage"] = "grant-before-kill"
                    if package._download_action(holder.base, "stop", holder_job) != "accepted":
                        raise RuntimeError("Holder did not release its slot")
                    grant = session(source, waiter, file_hash, timeout=10)
                    if grant["id"] != row["id"] or grant["waitTimeSeconds"] < periodic["age"]:
                        raise RuntimeError("Grant was not for the original waiter")
                    evidence["grant"] = {"id": grant["id"], "bytes": grant["sessionUploadedBytes"]}
                    evidence["exitCode"] = kill_after_grant(seeder)
                else:
                    evidence["stage"] = "graceful-shutdown"
                    package._graceful_shutdown(source.base, seeder)
                    evidence["exitCode"] = seeder.returncode
                saved = checkpoint(source.database, user, file_hash)
                require_saved(mode, periodic, live, saved)
                evidence["saved"] = saved
                if package._download_action(waiter.base, "stop", job) != "accepted":
                    raise RuntimeError("Could not stop requester before the controlled restart")
            evidence["stage"] = "shutdown-peers"
            package._graceful_shutdown(waiter.base, requester)
            package._graceful_shutdown(holder.base, occupier)
    evidence["stage"] = "complete"


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rust-repo", required=True, type=Path)
    args = parser.parse_args(argv)
    workspace, output = get_required_emule_workspace_root(), get_workspace_output_root()
    repo = contract_repository(workspace, ROOT, "emulebb-rust").resolve(strict=True)
    if args.rust_repo.resolve(strict=True) != repo:
        raise RuntimeError("Use the Rust companion of the selected Harness checkout")
    stage = rust_client.verified_runtime_stage(repo, output)
    executable = Path(stage["executable"])
    digest = rust_local_ed2k.file_sha256(executable)
    if [item["sha256"] for item in stage["files"] if item["path"] == f"bin/{executable.name}"] != [digest]:
        raise RuntimeError("Daemon executable differs from the verified stage")
    run_id = uuid.uuid4().hex
    report = {
        "schema": "emulebb.upload-wait-recovery.v1", "runId": run_id, "status": "failed",
        "networkMode": "loopback-direct-local-only", "platform": sys.platform, "machine": platform.machine(),
        "executableSha256": digest, "rust": vars(git_source_state(repo, label="Rust")),
        "harness": vars(git_source_state(ROOT, label="Harness")), "cases": {},
    }
    if stage["source"]["revision"] != report["rust"]["revision"]:
        raise RuntimeError("Selected daemon and Rust source revision differ")
    report.update(workstream=stage["workstream"], target=stage["target"], runtimeStageReceipt=stage["receipt"])
    directory = output / "reports" / "rust-upload-wait-recovery"
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / f"{run_id}.json"
    temp = output / "tmp"
    temp.mkdir(parents=True, exist_ok=True)
    try:
        with tempfile.TemporaryDirectory(prefix=f"wait-{run_id[:8]}-", dir=temp) as scratch:
            for mode in ("kill", "graceful"):
                case = report["cases"][mode] = {"stage": "prepare"}
                exercise(repo, executable, Path(scratch) / mode, mode, case)
        if rust_local_ed2k.file_sha256(executable) != digest:
            raise RuntimeError("Daemon executable changed during the proof")
        report["status"] = "passed"
    finally:
        path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print(json.dumps({"status": report["status"], "report": str(path)}))
