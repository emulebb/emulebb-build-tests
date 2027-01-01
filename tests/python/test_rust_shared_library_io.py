from __future__ import annotations

import errno
import io
import json
import socket
import sqlite3
import struct
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from types import SimpleNamespace
from urllib.error import HTTPError
from urllib.parse import parse_qs, urlsplit

import jsonschema
import pytest

from emule_test_harness import rust_shared_library_io as subject
from emule_test_harness import rust_cgroup_budget as cgroup_budget
from emule_test_harness import rust_shared_library_storage as storage
from emule_test_harness import workspace_layout


@pytest.mark.unit
@pytest.mark.parametrize("reverse_metadata", [False, True])
def test_controlled_peer_holds_exact_post_hydration_hashset_and_closes(tmp_path, reverse_metadata):
    import hashlib

    peer_module = subject.native_slot_recycle
    wire = peer_module.wire
    seed = tmp_path / "seed" / "Fixture.bin"
    with peer_module.HeldHashsetPeer() as peer:
        digest, port = peer.stage(seed)
        file_hash = bytes.fromhex(digest)
        with socket.create_connection(("127.0.0.1", port), timeout=5) as client:
            client.sendall(wire.encode_frame(peer_module.OP_HELLO, b"\x10" + bytes(32)))
            requests = (peer_module.OP_REQUESTFILENAME, peer_module.OP_SETREQFILEID)
            for opcode in reversed(requests) if reverse_metadata else requests:
                client.sendall(wire.encode_frame(opcode, file_hash))
            client.sendall(wire.encode_frame(peer_module.OP_HASHSETREQUEST, file_hash))
            with pytest.raises(RuntimeError, match="ready"):
                peer.release_hashset(time.monotonic() + 5)
            peer.wait_for_hashset_request(time.monotonic() + 5)
            peer_module._receive(client, time.monotonic() + 5)  # HELLO answer is immediate.
            replies = [peer_module._receive(client, time.monotonic() + 5) for _ in requests]
            assert {item.opcode for item in replies} == {peer_module.OP_REQFILENAMEANSWER, peer_module.OP_FILESTATUS}
            client.sendall(wire.encode_frame(peer_module.OP_STARTUPLOADREQ, file_hash))  # eD2K fallback may queue it.
            client.settimeout(0.02)
            with pytest.raises(TimeoutError):
                client.recv(1)
            peer.release_hashset(time.monotonic() + 5)
            with pytest.raises(RuntimeError, match="unreleased"):
                peer.release_hashset(time.monotonic() + 5)
            answer = peer_module._receive(client, time.monotonic() + 5)
            assert (answer.opcode, answer.payload) == (peer_module.OP_HASHSETANSWER,
                file_hash + struct.pack("<H", 2) + b"".join(bytes.fromhex(part) for part in peer.part_hashes))
            observed = hashlib.sha256()
            with ThreadPoolExecutor(max_workers=1) as pool:
                served = pool.submit(peer.serve_payload, 5)
                assert peer_module._receive(client, time.monotonic() + 5).opcode == peer_module.OP_ACCEPTUPLOADREQ
                for offset in range(0, peer_module.OVERLAP_PAYLOAD_BYTES, 184_320):
                    end = min(offset + 184_320, peer_module.OVERLAP_PAYLOAD_BYTES)
                    client.sendall(wire.encode_frame(wire.OP_REQUESTPARTS, file_hash + struct.pack("<6I", offset, 0, 0, end, 0, 0)))
                    header = wire._recv_exact(client, 6)
                    data = wire._recv_exact(client, int.from_bytes(header[1:5], "little") - 1)
                    assert data[:24] == file_hash + struct.pack("<II", offset, end)
                    observed.update(data[24:])
                assert served.result(timeout=5) == peer_module.OVERLAP_PAYLOAD_BYTES
                assert client.recv(1) == b""
            assert observed.hexdigest() == peer.sha256
    assert peer.listener.fileno() == peer.stream.fileno() == -1



@pytest.mark.unit
def test_catalog_overlap_copies_have_exact_source_bytes_and_keep_identity_on_move(tmp_path):
    spec = tiny_spec()
    originals = list(subject.iter_fixture_files(tmp_path, spec))
    for index, path, size in originals:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(bytes([index]) * size)
    old = subject._stage_catalog_overlap_copies(tmp_path, spec)
    observed = {path.relative_to(old): path.stat().st_ino for path in old.rglob("*") if path.is_file()}
    assert len(observed) == spec.file_count
    moved = old.with_name("_overlap-memberships-after")
    old.rename(moved)
    for _, original, _ in originals:
        alias = moved / original.relative_to(tmp_path)
        assert alias.read_bytes() == original.read_bytes()
        assert alias.stat().st_ino == observed[alias.relative_to(moved)]


@pytest.mark.unit
@pytest.mark.parametrize("phase", [0.0, 0.06, 0.25, 0.43])
@pytest.mark.parametrize("has_productive_fence", [True, False])
def test_catalog_fence_arming_skips_short_root_cuts(monkeypatch, tmp_path, phase, has_productive_fence):
    now = phase
    windows = [(27, 0.0, 0.114773), (29, 3.443324, 3.661145), (31, 3.665751, 3.995497)]
    if has_productive_fence:
        windows.append((33, 3.997141, 11.863406))

    def sleep(seconds):
        nonlocal now
        now += seconds

    def cuts(*_):
        return {epoch: {"acquired": True, **({"settledRootEpoch": epoch + 1} if now >= end else {})}
                for epoch, begin, end in windows if now >= begin}

    monkeypatch.setattr(subject.time, "monotonic", lambda: now)
    monkeypatch.setattr(subject.time, "sleep", sleep)
    monkeypatch.setattr(subject.diagnostic_logs, "catalog_root_fences", cuts)
    monkeypatch.setattr(subject, "completed_reload_from_logs", lambda *_: {} if now >= windows[-1][2] else None)
    evidence = {}
    arguments = (tmp_path, {}, 1000, SimpleNamespace(poll=lambda: None), evidence)
    if has_productive_fence:
        assert subject._wait_for_open_catalog_fence(*arguments) == 33
        assert evidence == {"settledFencesBeforeArming": 3, "armingOpenSeconds": 0.5}
        assert now < 5.1
    else:
        with pytest.raises(RuntimeError, match="completed before a sustained open fence"):
            subject._wait_for_open_catalog_fence(*arguments)
        assert evidence == {"settledFencesBeforeArming": 3}
        assert now < 4.6


@pytest.mark.unit
@pytest.mark.parametrize("mode", ["typed-recovery", "http-recovery", "permanent", "other-503", "forbidden"])
def test_persistence_read_records_recovery_and_never_treats_busy_as_a_result(monkeypatch, mode):
    now = 0.0
    timeouts = []

    def sleep(seconds):
        nonlocal now
        now += seconds

    def fetch(timeout):
        timeouts.append(timeout)
        if mode.endswith("recovery") and len(timeouts) == 3:
            return {"present": False}
        status = 403 if mode == "forbidden" else 503
        code = "DOWNLOAD_UNAVAILABLE" if mode == "other-503" else "PERSISTENCE_BUSY"
        detail = json.dumps({"error": {"code": code}})
        if mode == "http-recovery":
            raise HTTPError("http://loopback", status, "pressure", {}, io.BytesIO(detail.encode()))
        raise subject.rust_local_ed2k.RustRestFailure("pressure", status=status, detail=detail)

    monkeypatch.setattr(subject.time, "monotonic", lambda: now)
    monkeypatch.setattr(subject.time, "sleep", sleep)
    evidence = {}
    if mode.endswith("recovery"):
        assert subject._persistence_read(fetch, evidence, deadline=2) == {"present": False}
        assert evidence["busyResponses"] == 2 and evidence["recoveredReads"] == 1
        assert evidence["maxBusySeconds"] == 1
    elif mode == "permanent":
        with pytest.raises(TimeoutError, match="PERSISTENCE_BUSY did not clear"):
            subject._persistence_read(fetch, evidence, deadline=2)
        assert evidence["busyResponses"] == 4 and evidence["unrecoveredBusySeconds"] == 2
    else:
        with pytest.raises(subject.rust_local_ed2k.RustRestFailure):
            subject._persistence_read(fetch, evidence, deadline=2)
        assert len(timeouts) == 1 and not evidence
    assert all(timeout <= 2 for timeout in timeouts)


@pytest.mark.unit
@pytest.mark.parametrize("fault", [None, "mount-missing", "read-only", "wrong-filesystem", "wrong-device"])
def test_armv7_guest_fixture_resolves_its_kernel_mount_without_lsblk(monkeypatch, fault):
    mount = Path("/run/emulebb-package")
    native = SimpleNamespace(is_relative_to=lambda path: path == mount,
                             stat=lambda: SimpleNamespace(st_dev=99 if fault == "wrong-device" else 42))
    device = SimpleNamespace(stat=lambda: SimpleNamespace(st_rdev=42))

    class BlockDevice:
        def __str__(self):
            return "/dev/vda"

        def stat(self):
            return device.stat()

    partition = SimpleNamespace(mountpoint=str(mount), device="/dev/vda",
                                fstype="tmpfs" if fault == "wrong-filesystem" else "ext4",
                                opts="ro,nosuid,nodev" if fault == "read-only" else "rw,nosuid,nodev")
    monkeypatch.setattr(subject, "Path", lambda name: BlockDevice() if name == "/dev/vda" else Path(name))
    monkeypatch.setattr(subject, "_load_psutil", lambda: SimpleNamespace(
        disk_partitions=lambda *, all: [] if fault == "mount-missing" else [partition],
    ))
    monkeypatch.setattr(subject, "physical_disk_inventory", lambda: pytest.fail("Guest must not need lsblk"))

    if fault:
        with pytest.raises(RuntimeError, match="exact writable virtio ext4 profile mount"):
            subject._armv7_guest_fixture_target(native)
    else:
        assert subject._armv7_guest_fixture_target(native) == {
            "mountPath": str(mount), "counterKey": "vda", "busType": "virtio", "friendlyName": "Guest profile disk",
        }


@pytest.mark.unit
def test_upload_list_polling_reports_headers_separately_from_slow_body(monkeypatch):
    seconds = 0.0
    iteration = 0

    def request(request, *, timeout):
        nonlocal seconds, iteration
        iteration += 1
        if iteration == 2:
            seconds += 0.01
            raise HTTPError(request.full_url, 503, "busy", {}, None)
        seconds += 0.02
        return io.BytesIO(b'{"data":[{}]}')

    def wait(delay):
        nonlocal seconds
        seconds += delay

    def thread(*, target, args, daemon):
        def run():
            nonlocal iteration
            iteration = 0
            target(*args)

        return SimpleNamespace(start=run, join=lambda **_: None, is_alive=lambda: False)

    stop = SimpleNamespace(is_set=lambda: iteration >= 2, wait=wait, set=lambda: None)
    monkeypatch.setattr(subject, "threading", SimpleNamespace(Event=lambda: stop, Thread=thread))
    monkeypatch.setattr(subject, "time", SimpleNamespace(monotonic=lambda: seconds))
    monkeypatch.setattr(subject.urllib.request, "urlopen", request)
    peer = SimpleNamespace(base_url="http://localhost/api/v1", api_key="key")
    lanes = subject.UploadListPoller({"source": peer}).finish()

    assert set(lanes) == {"source/uploads", "source/upload-queue"}
    for sample in lanes.values():
        assert (sample["ok"], sample["unavailable"], sample["errors"]) == (1, 1, 0)
        assert sample["unavailableRate"] == 0.5
        assert sample["latencyMaxSeconds"] == pytest.approx(0.12)
        assert sample["successfulHeadersMeanSeconds"] == pytest.approx(0.02)
        assert sample["successfulHeadersMaxSeconds"] == pytest.approx(0.02)


@pytest.mark.unit
@pytest.mark.parametrize("fault", [None, "missing", "duplicate", "reversed", "filter", "cursor", "counter"])
def test_library_read_qualification_checks_late_pages_and_literal_filters(fault):
    spec = subject.FixtureSpec(
        top_directories=1, leaf_directories_per_top=1, files_per_leaf=3,
        small_count=1, small_size=16, medium_count=1, medium_size=32,
        large_count=1, large_size=64,
    )
    rows = [
        {"hash": f"{index + 1:032x}", "displayName": f"file-{index:06d}.bin",
         "present": True, "sharingEnabled": True,
         **{sort: (None if sort.startswith("last") and index < 2 else index)
            for sort in subject.LIBRARY_FILE_SORTS if sort != "displayName"}}
        for index in range(3)
    ]
    calls = []
    samples = []

    def fetch(path):
        query = parse_qs(urlsplit(path).query)
        calls.append(query)
        selected = rows if query["order"] == ["asc"] else rows[::-1]
        search = query.get("q", [None])[0]
        if search:
            assert len(search.strip()) >= 3, "query must meet the public substring minimum"
            selected = [row for row in selected if search.lower() in row["displayName"].lower()]
        if fault == "missing":
            selected = selected[:-1]
        elif fault == "duplicate" and selected:
            selected = [selected[0], selected[0], *selected[1:]]
        elif fault == "reversed":
            selected = selected[::-1]
        elif fault == "filter" and search and not selected:
            selected = rows
        offset = int(query.get("cursor", ["0"])[0])
        page = [dict(row) for row in selected[offset:offset + 1]]
        if fault == "counter" and page:
            page[0]["sessionUploadRequests"] = True
        more = offset + len(page) < len(selected)
        return {"data": page, "meta": {
            "hasMore": more, "nextCursor": (str(offset if fault == "cursor" else offset + 1) if more else None),
        }}

    if fault:
        with pytest.raises(RuntimeError):
            subject.prove_library_reads(fetch, spec=spec, sample=lambda: samples.append(1))
        return
    pair = subject.LibraryPagePair()
    report = subject.prove_library_reads(fetch, spec=spec, sample=lambda: samples.append(1), page_pair=pair)
    assert pair.depth == 2 and pair.boundary == ("file-000001.bin", f"{2:032x}")
    assert pair.deep == pair.first + "&cursor=2"
    assert "cursor=" not in json.dumps(report) and "cursor=" not in repr(pair)
    assert report["ok"] is True
    assert len(report["traversals"]) == 25
    for traversal in report["traversals"][:20]:
        assert traversal["rows"] == 3 and traversal["pages"] == 3
        ascending = traversal["order"] == "asc"
        assert traversal["firstPage"]["firstHash"] == f"{1 if ascending else 3:032x}"
        assert traversal["lastPage"]["lastHash"] == f"{3 if ascending else 1:032x}"
        assert 0 <= traversal["firstPage"]["latencySeconds"] <= traversal["maxPageLatencySeconds"]
        assert 0 <= traversal["lastPage"]["latencySeconds"] <= traversal["maxPageLatencySeconds"]
    assert [item["rows"] for item in report["traversals"][20:]] == [3, 0, 0, 0, 0]
    assert len(samples) == len(calls)
    assert all(query["limit"] == ["200"] and query["view"] == ["shared"] for query in calls)


@pytest.mark.unit
def test_library_read_qualification_keeps_nearest_full_page_to_ninety_percent(monkeypatch):
    monkeypatch.setattr(subject, "LIBRARY_FILE_SORTS", ("displayName",))
    monkeypatch.setattr(subject, "LIBRARY_SUBSTRING_PROBES", ())
    pair = subject.LibraryPagePair()
    paths = []

    def fetch(path):
        query = parse_qs(urlsplit(path).query)
        offset = int(query.get("cursor", ["0"])[0])
        if query["order"] == ["asc"]:
            paths.append(path)
        indices = range(4001) if query["order"] == ["asc"] else range(4000, -1, -1)
        rows = [{"displayName": f"{i:04d}", "hash": f"{i:032x}", "present": True, "sharingEnabled": True}
                for i in indices[offset:offset + 200]]
        more = offset + len(rows) < len(indices)
        return {"data": rows, "meta": {"hasMore": more, "nextCursor": str(offset + 200) if more else None}}

    subject.prove_library_reads(fetch, spec=SimpleNamespace(file_count=4001), sample=lambda: None, page_pair=pair)
    assert len(paths) == 21 and pair.first == paths[0] and pair.deep == paths[18]
    assert pair.depth == 3600 and pair.rows == 200
    assert pair.boundary == ("3599", f"{3599:032x}")


@pytest.mark.unit
@pytest.mark.parametrize(("fault", "low_resource"), [
    (fault, False) for fault in (None, "webui", "activation", "no-hashing", "no-byte-growth", "budget", "scan",
                                 "delivery", "cleanup", "library-presence", "library-shape", "baseline", "shutdown",
                                 "page-timeout", "page-overrun", "page-http-failure", "page-deadline",
                                 "deep-http", "deep-order", "deep-cursor", "deep-empty", "deep-ineligible",
                                 "deep-short", "deep-miss", "deep-unverified", "deep-late", "deep-static")
] + [(fault, True) for fault in (None, "disabled-after-restart", "restart-detail-timeout",
                                  "restart-detail-deadline", "restart-detail-rest-error", "restart-parts-timeout")])
def test_coupled_reload_requires_byte_growth_during_hashing_and_restores_the_cohort(
    monkeypatch, tmp_path, fault, low_resource,
):
    measure_webui = fault in {"webui", "delivery"}
    if fault == "webui":
        fault = None
    native_owner = subject._native_transfer_harness()
    state = {"parts": 0, "removed": False, "hashing": False}
    file_hash, job_id = "31" * 16, "100001"
    profile = tmp_path / "receiver"
    incoming = profile / "incoming" / "Foundation.Coupled.Payload.bin"
    started, stopped, scans, source_settings, mutations = [], [], [], [], []
    paging_cursors = []
    pair = subject.LibraryPagePair(
        first="/library/files?view=shared&limit=200&sort=displayName&order=asc",
        deep="/library/files?view=shared&limit=200&sort=displayName&order=asc&cursor=opaque%2Btoken",
        depth=1800, rows=200, boundary=("1799", f"{1799:032x}"),
    )
    comparison_reads = []
    page_timeouts = []
    clock = 100.0
    source_process = object()
    sample = SimpleNamespace(maybe_sample=lambda **kwargs: None, summary=lambda: {"sampleCount": 4})
    source_client = SimpleNamespace(base_url="http://source/api/v1")
    (tmp_path / "receiver.log").write_text(
        "initial shared-directory reload disabled by daemon settings\n", encoding="utf-8")
    receiver = SimpleNamespace(base_url="http://receiver/api/v1",
                               request=lambda method, path, body: scans.append((method, path, body)))
    monkeypatch.setattr(subject.rust_client, "write_rust_profile", lambda *args, **kwargs: source_settings.append(kwargs))
    monkeypatch.setattr(subject, "start_configured_daemon", lambda *args, **kwargs: (source_process, source_client, sample))
    monkeypatch.setattr(subject, "stop_daemon", lambda process, client: stopped.append(process) or {
        "exitCode": 9 if fault == "shutdown" else 0})
    monkeypatch.setattr(subject, "retained_download_observation", lambda client: {"ok": fault != "baseline"})
    monkeypatch.setattr(subject, "choose_loopback_port", lambda: 53002)
    ports = iter((53000, 53001, 53003))
    activated = set()
    connect_calls, server_reads = [], []
    resources = {"active": 1, "preparing": 0, "waiting": 100,
                 "concurrency": {"mode": "automatic", "configuredLimit": None, "target": 16, "burstActive": 0},
                 "residentMemory": {"usedBytes": 128 * 1024 * 1024 + 1 if fault == "budget" else 4096,
                                    "softTargetBytes": 64 * 1024 * 1024, "limitBytes": 128 * 1024 * 1024}}

    def request(url, method, path, key, body=None, **kwargs):
        nonlocal clock
        assert key == subject.API_KEY
        if method == "POST":
            if path == "/api/v1/servers":
                expected_settings = {"address": "127.0.0.1", "port": 53003}
                if low_resource:
                    expected_settings.update(static=True, enabled=True)
                assert body == expected_settings
                return {"id": "1"}
            if path == "/api/v1/servers/operations/connect":
                activated.add(url)
                connect_calls.append(url)
                return {"operationQueued": fault != "activation", "connected": False,
                        "connecting": True, "currentServer": None, "ed2kIdState": "unknown",
                        "serverCount": 1}
            assert path == "/api/v1/downloads" and body["intent"] == "stopped"
            assert url in activated
            return {"id": job_id, "hash": file_hash}
        if path == f"/api/v1/downloads/{job_id}":
            if state["removed"]:
                raise subject.rust_local_ed2k.RustRestFailure("removed", status=404,
                    detail=json.dumps({"error": {"code": "NOT_FOUND"}}))
            if state.get("restarted") and not state.get("firstCompletionRead"):
                state["firstCompletionRead"] = True
                if fault in {"restart-detail-timeout", "restart-detail-deadline"}:
                    timeout = native_owner.HTTP_TIMEOUT_SECONDS.get()
                    assert timeout == (0.25 if fault == "restart-detail-deadline" else 3)
                    clock += timeout
                    raise TimeoutError("observed socket timeout")
                if fault == "restart-detail-rest-error":
                    raise subject.rust_local_ed2k.RustRestFailure("typed error", status=409,
                        detail=json.dumps({"error": {"code": "CONFLICT"}}))
            return {"id": job_id, "hash": file_hash, "state": "completed" if state["parts"] >= 3 else "downloading"}
        if path == "/api/v1/library/scan":
            return {"reloadProgress": {"running": state["hashing"], "pending": False,
                                       "activeHashCount": int(state["hashing"])}, "hashingCount": 0}
        if path == "/api/v1/stats":
            return {"downloadResources": resources}
        assert path == f"/api/v1/library/files/{file_hash}"
        return {"present": None if fault == "library-shape" else fault == "library-presence"}

    def request_document(url, method, path, key, body=None, **kwargs):
        if method == "GET":
            assert url == "http://receiver" and key == subject.API_KEY
            if low_resource and path == "/api/v1/servers?limit=200":
                server_reads.append(path)
                return {"data": [{"id": "1", "address": "127.0.0.1", "port": 53003, "static": True,
                                  "enabled": fault != "disabled-after-restart" or len(server_reads) == 1}],
                        "meta": {"hasMore": False, "nextCursor": None}}
            return native_owner.request_document(url, method, path, key, body, **kwargs)
        assert method == "POST" and path == "/api/v1/downloads/remove"
        assert key == subject.API_KEY and body == {"ids": [job_id], "deleteData": True}
        state["removed"] = True
        if fault != "cleanup":
            incoming.unlink()
        return {"data": [{"id": job_id, "status": "accepted", "httpStatus": 202}]}

    def library_page(request, *, timeout):
        nonlocal clock
        parsed = urlsplit(request.full_url)
        assert parsed.path == "/api/v1/library/files"
        assert request.get_method() == "GET" and request.get_header("X-api-key") == subject.API_KEY
        query = parse_qs(parsed.query)
        assert query["view"] == ["shared"]
        cursor = query.get("cursor", [None])[0]
        if query["limit"] == ["200"]:
            assert timeout == 10
            comparison_reads.append(parsed.path.removeprefix("/api/v1") + "?" + parsed.query)
            assert cursor in (None, "opaque+token")
            if cursor and fault == "deep-http":
                raise HTTPError(request.full_url, 500, "error", {}, io.BytesIO(b'{"error":{"code":"INTERNAL"}}'))
            if cursor and fault == "deep-miss":
                state["hashing"] = False
            clock += 0.25 if cursor else 0.125
            offset = (0 if fault == "deep-order" else 1800) if cursor else 0
            rows = [{"hash": f"{i:032x}", "displayName": f"{i:04d}", "present": True,
                     "sharingEnabled": not (cursor and fault == "deep-ineligible")}
                    for i in range(offset, offset + 200)]
            if cursor and fault == "deep-short":
                rows.pop()
            document = {"data": [] if cursor and fault == "deep-empty" else rows,
                        "meta": {"apiVersion": "v1", "hasMore": not cursor or fault == "deep-cursor",
                                 "nextCursor": "another" if not cursor else cursor if fault == "deep-cursor" else None}}
            response = io.BytesIO(json.dumps(document).encode())
            response.status = 200
            return response
        assert query["limit"] == ["50"]
        assert cursor in (None, "next")
        paging_cursors.append(cursor)
        page_timeouts.append(timeout)
        if fault == "page-http-failure":
            raise HTTPError(request.full_url, 500, "error", {}, io.BytesIO(b'{"error":{"code":"INTERNAL"}}'))
        latency = 11 if fault in {"page-timeout", "page-overrun"} else 4 if cursor is None else 0.25
        if latency > timeout and fault != "page-overrun":
            clock += timeout
            raise TimeoutError("timed out")
        clock += latency
        values = range(50) if cursor is None else range(50, 51)
        document = {"data": [{"hash": f"{i:032x}", "displayName": str(i)} for i in values],
                    "meta": {"apiVersion": "v1", "hasMore": cursor is None,
                             "nextCursor": "next" if cursor is None else None}}
        response = io.BytesIO(json.dumps(document).encode())
        response.status = 200
        return response

    monkeypatch.setattr(native_owner.urllib.request, "urlopen", library_page)
    monkeypatch.setattr(subject, "time", SimpleNamespace(monotonic=lambda: clock))

    def start(url, identity, attempts, *, api_key):
        assert identity == job_id and api_key == subject.API_KEY
        started.append(identity)
        attempts.append({"id": identity, "status": "accepted", "httpStatus": 202})

    native = SimpleNamespace(
        _write_transfer_payload=lambda *args, **kwargs: {"sizeBytes": 10, "sha256": "a" * 64},
        _available_unique_port=lambda *args, **kwargs: next(ports),
        _parallel_read=native_owner._parallel_read, _start_parallel_job=start,
        HTTP_TIMEOUT_SECONDS=native_owner.HTTP_TIMEOUT_SECONDS,
        _attach_failure_diagnostics=lambda error, name, url, log, **kwargs: error.add_note(name),
        request_json=request, request_document=request_document,
    )
    monkeypatch.setattr(subject, "_native_transfer_harness", lambda: native)
    def publish(url, *args, **kwargs):
        assert url in activated
        return {"sharedFiles": {"matched": {"hash": file_hash, "ed2kLink": f"ed2k://|file|x.bin|10|{file_hash}|/"}}}
    monkeypatch.setattr(subject.rust_local_ed2k, "publish_shared_tree", publish)

    def parts(*args):
        if fault == "restart-parts-timeout" and state.get("restarted"):
            raise TimeoutError("adjacent route socket timeout")
        state["parts"] += 1
        count = state["parts"]
        if count in (3, 4, 5) and (fault is None or fault.startswith("deep-")) and not low_resource:
            current = min(count, 4) if fault == "deep-static" else count
            return {"partCount": 1, "presentBytes": 10 if fault == "deep-late" else current,
                    "verifiedBytes": 0 if fault == "deep-unverified" else current - 2}
        present = 1 if fault == "no-byte-growth" and count < 4 else (1, 3, 6, 10)[min(count - 1, 3)]
        return {"partCount": 1, "presentBytes": present, "verifiedBytes": 10 if present == 10 else 0}

    monkeypatch.setattr(subject.rust_local_ed2k, "download_part_totals", parts)
    def wait(probe, **kwargs):
        nonlocal clock
        assert kwargs["retry_exceptions"] == ()
        completion = kwargs["description"] == "coupled payload completion after scan"
        if completion and fault == "restart-detail-deadline":
            clock += kwargs["timeout_seconds"] - 0.25
        value = probe()
        if completion and fault == "restart-detail-timeout":
            assert value is None
            clock += kwargs["interval_seconds"]
            value = probe()
        if value is None:
            raise RuntimeError("synthetic fixture did not settle")
        return value
    monkeypatch.setattr(subject.rust_local_ed2k, "wait_for", wait)

    def reload(**kwargs):
        nonlocal clock
        assert mutations == ["after-payload-progress"]
        assert kwargs["poll_seconds"] == subject.COUPLED_SCAN_POLL_SECONDS
        if fault == "scan":
            raise RuntimeError("scan failure")
        clock += 2
        state["hashing"] = fault != "no-hashing"
        for _ in range(2):
            kwargs["observe"]({"activeHashCount": 0 if fault == "no-hashing" else 1})
        state["hashing"] = False
        return {"label": "onePercentMutation", "maxActiveHashCount": 1}
    monkeypatch.setattr(subject, "wait_for_reload", reload)
    monkeypatch.setattr(subject, "verify_coupled_watcher", lambda **kwargs: {"ok": True})

    def deliver(*args, **kwargs):
        if fault == "delivery":
            raise RuntimeError("delivery failure")
        assert kwargs["expected_hash"] == file_hash and kwargs["expected_sha256"] == "a" * 64
        assert kwargs["expected_delivery_path"] == incoming
        incoming.parent.mkdir(parents=True)
        incoming.write_bytes(b"delivered")
        return {"state": "completed", "deliveryOwnership": "owned"}
    monkeypatch.setattr(subject.rust_local_ed2k, "wait_for_download_completed", deliver)
    evidence = {}
    if measure_webui:
        from emule_test_harness import rust_webui_live_proof
        from unittest.mock import Mock

        browser = Mock()
        factory = Mock(return_value=browser)
        monkeypatch.setattr(rust_webui_live_proof, "MixedTransferWebUi", factory)

    def mutate():
        assert state["parts"] > 0 and started == [job_id]
        mutations.append("after-payload-progress")

    def restart(**arguments):
        assert arguments["job_id"] == job_id and arguments["file_hash"] == file_hash
        subject.reactivate_low_resource_receiver(native, "http://receiver", evidence)
        state["parts"] = 3
        state["restarted"] = True
        return receiver, sample

    def run():
        return subject.run_coupled_reload(
            paths=SimpleNamespace(rust_repo=tmp_path), run_root=tmp_path, profile_dir=profile,
            client=receiver, process=object(), sampler=sample, evidence=evidence,
            receiver_log_path=tmp_path / "receiver.log",
            before_scan=mutate,
            measure_webui=measure_webui,
            watch_root=tmp_path if not low_resource and (fault is None or fault.startswith(("page-", "deep-"))) else None,
            page_pair=pair,
            reload_args={"label": "onePercentMutation", "timeout_seconds": 2.0 if fault == "page-deadline" else 60.0,
                         "poll_seconds": 2.0},
            require_hashing_overlap=not low_resource, low_resource_restart=restart if low_resource else None,
        )
    if fault and fault not in ("restart-detail-timeout", "deep-miss", "deep-unverified", "deep-late", "deep-static"):
        expected_error = (subject.rust_local_ed2k.RustRestFailure if fault == "page-http-failure" else
                          TimeoutError if fault.startswith("page-") or fault == "restart-parts-timeout" else
                          jsonschema.ValidationError if fault == "activation" else
                          subject._MissingHashingOverlap if fault in {"no-hashing", "no-byte-growth"} else RuntimeError)
        with pytest.raises(expected_error) as failure:
            run()
        assert evidence["status"] == "failed"
        if fault.startswith("deep-"):
            assert comparison_reads == [pair.first, pair.deep]
            assert "opaque" not in json.dumps(evidence) and "opaque" not in str(failure.value)
            assert evidence["libraryPaging"]["comparison"]["pairsDuringHashing"] == 0
            assert "deep" in evidence["libraryPaging"]["comparison"]["samples"][0]
        if fault == "restart-detail-deadline":
            assert isinstance(failure.value, subject.rust_local_ed2k.WaitDeadlineExceeded)
            assert evidence["postRestartCompletionDetail"]["attemptCount"] == 1
            assert evidence["postRestartCompletionDetail"]["timeoutAttempts"] == [{"attempt": 1, "latencySeconds": 0.25}]
            assert not state["removed"] and "delivery" not in evidence
        if fault == "restart-detail-rest-error":
            assert isinstance(failure.value, subject.rust_local_ed2k.RustRestFailure)
            assert failure.value.status == 409 and failure.value.response_error["code"] == "CONFLICT"
            assert evidence["postRestartCompletionDetail"]["timeoutCount"] == 0
        if fault == "restart-parts-timeout":
            assert evidence["postRestartCompletionDetail"]["attemptCount"] == 1
            assert evidence["postRestartCompletionDetail"]["timeoutCount"] == 0
        if fault.startswith("page-"):
            assert paging_cursors == [None] and page_timeouts == [2 if fault == "page-deadline" else 10]
            paging = evidence["libraryPaging"]
            assert paging["completedTraversals"] == paging["duringHashing"] == 0
            assert paging["pageAttempts"] == 1
            assert paging["lastPageLatencySeconds"] == {
                "page-timeout": 10, "page-overrun": 11, "page-http-failure": 0, "page-deadline": 2,
            }[fault]
            attempt = evidence["readAttempts"][-1]
            if fault == "page-http-failure":
                assert attempt["httpStatus"] == 500 and attempt["errorCode"] == "INTERNAL"
            else:
                assert attempt["errorType"] == "TimeoutError"
        if fault == "disabled-after-restart":
            assert len(server_reads) == 2 and connect_calls == ["http://source", "http://receiver"]
            assert "networkActivationAfterRestart" not in evidence
        if fault in {"cleanup", "library-presence"}:
            assert evidence["retirement"] == {"jobAbsent": True, "libraryPresent": fault == "library-presence",
                                               "outputExists": fault == "cleanup"}
        if fault in {"no-hashing", "no-byte-growth"}:
            assert evidence["overlapObservations"] == 0
            assert evidence["activeHashObservations"] == (0 if fault == "no-hashing" else 2)
            assert evidence["baselineRestored"]["ok"] and evidence["sourceShutdown"]["exitCode"] == 0
            assert evidence["delivery"]["ownership"] == "owned"
    elif fault == "deep-late":
        assert run()["label"] == "onePercentMutation"
        comparison = evidence["libraryPaging"]["comparison"]
        assert comparison["status"] == "not-observed" and comparison["completedPairs"] == 0
        assert comparison["samples"][0]["before"]["presentBytes"] == 10
        assert not comparison_reads
    elif low_resource:
        assert run() == {}
        assert evidence["activationServer"] == evidence["activationServerAfterRestart"]
        assert len(server_reads) == 2 and connect_calls == ["http://source", "http://receiver", "http://receiver"]
        assert evidence["networkActivationAfterRestart"]["operationQueued"] is True
        assert evidence["delivery"]["verifiedSha256"] == "a" * 64 and evidence["baselineRestored"]["ok"]
        assert evidence["retirement"] == {"jobAbsent": True, "libraryPresent": False, "outputExists": False}
        detail = evidence["postRestartCompletionDetail"]
        assert detail["path"] == f"/api/v1/downloads/{job_id}"
        assert detail["attemptCount"] == (2 if fault else 1) and detail["timeoutCount"] == int(bool(fault))
        if fault == "restart-detail-timeout":
            assert detail["timeoutAttempts"] == [{"attempt": 1, "latencySeconds": 3.0}]
            assert detail["lastAttempt"] == {"attempt": 2, "latencySeconds": 0.0}
        assert native_owner.HTTP_TIMEOUT_SECONDS.get() == 3
    else:
        assert run()["label"] == "onePercentMutation"
        assert evidence["status"] == "passed" and evidence["ok"]
        assert evidence["overlapObservations"] == 1
        assert evidence["activeHashObservations"] == 2
        assert evidence["libraryPaging"]["completedTraversals"] == 2
        assert evidence["libraryPaging"]["duringHashing"] == 1
        comparison = evidence["libraryPaging"]["comparison"]
        assert comparison_reads == [pair.first, pair.deep]
        assert comparison["baselineRowsBeforeDeep"] == 1800
        assert comparison["status"] == ("not-observed" if fault == "deep-miss" else "hashing-observed")
        assert comparison["completedPairs"] == 1
        assert comparison["pairsWithVerifiedGrowthDuringHashing"] == int(fault in (None, "deep-static"))
        assert comparison["pairsDuringHashing"] == int(fault != "deep-miss")
        trial, = comparison["samples"]
        assert trial["first"]["elapsedSeconds"] == 0.125 and trial["deep"]["elapsedSeconds"] == 0.25
        assert trial["first"]["rows"] == trial["deep"]["rows"] == 200
        assert trial["before"]["activeHashCount"] == 1 and trial["after"]["activeHashCount"] == int(fault != "deep-miss")
        assert trial["first"]["duringHashing"] is True
        assert trial["deep"]["duringHashing"] is (fault != "deep-miss")
        growth = int(fault != "deep-static")
        assert trial["presentBytesDelta"] == 1 + growth
        assert trial["first"]["presentBytesDelta"] == 1
        assert trial["deep"]["presentBytesDelta"] == growth
        assert trial["first"]["verifiedBytesDelta"] == int(fault != "deep-unverified")
        assert trial["deep"]["verifiedBytesDelta"] == int(fault not in ("deep-static", "deep-unverified"))
        assert trial["verifiedBytesDelta"] == (0 if fault == "deep-unverified" else 1 + growth)
        assert "opaque" not in json.dumps(evidence)
        assert paging_cursors[:2] == [None, "next"]
        assert page_timeouts[:2] == [10, 10]
        assert evidence["libraryPaging"]["pageAttempts"] >= 2
        assert evidence["libraryPaging"]["maxPageLatencySeconds"] == 4
        assert evidence["delivery"]["verifiedSha256"] == "a" * 64
        assert evidence["retirement"] == {"jobAbsent": True, "libraryPresent": False, "outputExists": False}
        assert state["removed"] and not incoming.exists()
        assert scans == [("POST", "/library/scan", {})]
        assert started == [job_id]
    if measure_webui:
        assert factory.call_args.kwargs["evidence"] is evidence["webui"]
        browser.start.assert_called_once_with("http://receiver", subject.API_KEY, job_id)
        assert browser.observe.called and all(0 < call.args[0] < 10 for call in browser.observe.call_args_list)
        assert browser.finish.call_count == int(fault is None)
        browser.close.assert_called_once()
    else:
        assert "webui" not in evidence
    assert stopped == [source_process]
    assert evidence["sourceProcess"]["sampleCount"] > 0
    assert source_settings[0]["settings"]["network.kadEnabled"] is False
    assert source_settings[0]["settings"]["network.p2p.bindIp"] == "127.0.0.1"


@pytest.mark.parametrize("fault", [None, "activation", "delivery", "baseline", "source-shutdown", "unexpected-overlap", "receiver-shutdown"])
def test_coupled_preflight_accepts_only_completed_lifecycle_with_missing_overlap(tmp_path, monkeypatch, fault):
    process, client = object(), object()
    sampler = SimpleNamespace(summary=lambda: {"sampleCount": 2})
    starts, stops = [], []

    def start(*args, **kwargs):
        starts.append(kwargs)
        return process, client, sampler

    def coupled(**kwargs):
        assert kwargs["reload_args"]["expected_scanned"] == 0
        assert not kwargs["measure_webui"]
        assert kwargs["run_root"] == tmp_path / "preflight"
        if fault in {"activation", "delivery", "baseline", "source-shutdown"}:
            raise RuntimeError(fault)
        if fault == "unexpected-overlap":
            return {}
        raise subject._MissingHashingOverlap("expected negative control")

    monkeypatch.setattr(subject, "start_daemon", start)
    monkeypatch.setattr(subject, "choose_loopback_port", lambda: 53000)
    monkeypatch.setattr(subject, "run_coupled_reload", coupled)
    monkeypatch.setattr(subject, "stop_daemon", lambda *args: stops.append(args) or {
        "exitCode": 9 if fault == "receiver-shutdown" else 0})
    evidence = {}
    if fault:
        with pytest.raises(RuntimeError):
            subject.run_coupled_preflight(object(), tmp_path / "preflight", evidence)
        assert evidence["status"] == "failed"
    else:
        subject.run_coupled_preflight(object(), tmp_path / "preflight", evidence)
        assert evidence["status"] == "passed" and evidence["expectedOverlapRejection"] is True
    assert starts == [{"retained_downloads": 100_000, "p2p_bind_ip": "127.0.0.1"}]
    assert stops == [(process, client)]
    assert evidence["receiverProcess"]["sampleCount"] == 2


def test_measure_webui_is_host_mixed_transfer_only(monkeypatch, tmp_path):
    parser = subject.build_parser()
    assert not parser.parse_args(["mixed-transfer"]).measure_webui
    with pytest.raises(SystemExit):
        parser.parse_args(["run", "--measure-webui"])
    calls = []
    monkeypatch.setattr(subject, "resolve_paths", lambda **_: tmp_path)
    monkeypatch.setattr(subject, "run_mixed_transfer",
                        lambda paths, *, measure_webui: calls.append((paths, measure_webui)) or tmp_path / "proof.json")
    assert subject.main(["mixed-transfer", "--measure-webui"]) == 0
    assert calls == [(tmp_path, True)]


@pytest.mark.parametrize("fault", [None, "drain-only", "write", "malformed", "missing", "forced",
                                   "webui-missing", "webui-failed", "webui-passed"])
def test_mixed_host_requires_steady_kad_work_and_committed_targets(tmp_path, monkeypatch, fault):
    results = []
    measured = bool(fault and fault.startswith("webui-"))
    stopped = False
    paths = SimpleNamespace(runs_root=tmp_path, reports_root=tmp_path)
    delta = (
        b"Kad publish cache database work operation=delta changes=3 charged_bytes=900 "
        b"database_elapsed_us=125 succeeded=true\n"
    )

    def start(paths, profile, log, port, **kwargs):
        assert kwargs["coupled_kad"] and kwargs["p2p_bind_ip"] == "127.0.0.1"
        assert kwargs["retained_downloads"] == 100_000
        log.write_bytes(b"")
        return log, object(), SimpleNamespace(summary=lambda: {"sampleCount": 2})

    def run(**kwargs):
        assert kwargs["poll_upload_lists"] and not kwargs["require_hashing_overlap"]
        assert kwargs["measure_webui"] == measured
        if measured and fault != "webui-missing":
            kwargs["evidence"]["webui"] = {"status": fault.removeprefix("webui-")}
        assert isinstance(kwargs["kad_publications"], subject.CoupledKadPublications)
        kwargs["receiver_log_path"].write_bytes(b"" if fault == "drain-only" else delta)

    def stop(log, client):
        nonlocal stopped
        with log.open("ab") as stream:
            if fault == "write":
                stream.write(delta.replace(b"true", b"false"))
            elif fault == "malformed":
                stream.write(delta.split(b"changes")[0] + b"\n")
            else:
                stream.write(delta)
        stopped = True
        return {"exitCode": 0, "method": "forcedFallback" if fault == "forced" else "rest"}

    def persisted(self, database):
        assert stopped and database.name == subject.rust_metadata.RUST_PROFILE_METADATA_FILE
        if fault == "missing":
            raise RuntimeError("missing ACKed target")
        return {"ok": True}

    monkeypatch.setattr(subject, "start_daemon", start)
    monkeypatch.setattr(subject, "choose_loopback_port", lambda: 53000)
    monkeypatch.setattr(subject, "run_coupled_reload", run)
    monkeypatch.setattr(subject, "stop_daemon", stop)
    monkeypatch.setattr(subject.CoupledKadPublications, "verify_persisted", persisted)
    monkeypatch.setattr(subject.diagnostic_logs, "summarize_download_preparation", lambda *_: {})
    monkeypatch.setattr(subject, "write_json", lambda _, report: results.append(report))
    if fault in {"webui-missing", "webui-failed"}:
        with pytest.raises(RuntimeError, match="WebUI measurement incomplete"):
            subject.run_mixed_transfer(paths, measure_webui=True)
        assert stopped and results[0]["kadPersisted"]["ok"] and results[0]["status"] == "failed"
    elif fault and not measured:
        with pytest.raises(RuntimeError, match="database work|ACKed target|stop gracefully"):
            subject.run_mixed_transfer(paths)
        assert results[0]["status"] == "failed"
    else:
        subject.run_mixed_transfer(paths, measure_webui=measured)
        assert results[0]["status"] == "passed" and results[0]["kadPersisted"]["ok"]
        for phase in ("steadyState", "shutdownDrain"):
            assert results[0]["kadDatabaseWork"][phase]["operations"]["delta"]["changes"] == 3


@pytest.mark.parametrize("admission_fails", [False, True])
def test_coupled_watcher_requires_durable_admission_and_cleans_up(
    tmp_path, monkeypatch, admission_fails,
):
    watch_root = tmp_path / "watched"
    watch_root.mkdir()
    probe = watch_root / "_watcher-probe-v2" / "watch-probe-coupled.bin"
    assert not probe.exists()
    key = subject._normalized_path_key(probe)
    calls = []

    def rows(_profile):
        if probe.exists() and not admission_fails:
            return {key: {"completed": 1, "md4Acquired": 1, "aichAcquired": 1}}
        return {}

    def observe():
        calls.append(probe.exists())
        return {"verifiedBytes": 64 if probe.exists() else 0}

    def wait(check, **_options):
        value = check()
        if value is None:
            raise TimeoutError("fixture admission failed")
        return value

    monkeypatch.setattr(subject, "_watcher_database_rows", rows)
    monkeypatch.setattr(subject.rust_local_ed2k, "wait_for", wait)
    arguments = dict(run_root=tmp_path, watch_root=watch_root, profile_dir=tmp_path,
                     observe=observe, timeout_seconds=1)
    if admission_fails:
        with pytest.raises(TimeoutError):
            subject.verify_coupled_watcher(**arguments)
    else:
        evidence = subject.verify_coupled_watcher(**arguments)
        assert evidence == {"verifiedBytesBefore": 0, "verifiedBytesAfter": 64,
                            "watcherRemovalVerified": True}
    assert calls == [False, True]
    assert not probe.exists()


@pytest.mark.parametrize("mode", ["productive", "stalled", "invalid-bytes", "rest-error"])
def test_armv7_watcher_only_credits_admitted_payload_progress(tmp_path, monkeypatch, mode):
    now = 0.0
    watch = tmp_path / "watched"
    watch.mkdir()
    probe = watch / "_watcher-probe-v2" / "watch-probe-coupled.bin"
    key = subject._normalized_path_key(probe)

    def sleep(seconds):
        nonlocal now
        now += seconds

    def observe():
        if mode == "rest-error" and now >= 1:
            raise ConnectionError("REST unavailable")
        present = int(now * 10)
        if mode == "stalled":
            present = min(5, present)
        elif mode == "invalid-bytes":
            present += 1000
        return {"presentBytes": present, "verifiedBytes": 1 if now >= 4 else 0}

    def rows(_profile):
        return {key: {"completed": 1, "md4Acquired": 1, "aichAcquired": 1}} if probe.exists() and now >= 4 else {}

    monkeypatch.setattr(subject.time, "monotonic", lambda: now)
    monkeypatch.setattr(subject.time, "sleep", sleep)
    monkeypatch.setattr(subject, "_watcher_database_rows", rows)
    progress = subject.PayloadProgress(100)
    args = dict(run_root=tmp_path, watch_root=watch, profile_dir=tmp_path, observe=observe,
                timeout_seconds=2, payload_progress=progress)
    if mode == "productive":
        assert subject.verify_coupled_watcher(**args)["verifiedBytesAfter"] == 1
        assert now == 4
    elif mode == "rest-error":
        with pytest.raises(ConnectionError, match="REST unavailable"):
            subject.verify_coupled_watcher(**args)
    else:
        with pytest.raises(subject.rust_local_ed2k.WaitDeadlineExceeded, match="watched-file admission"):
            subject.verify_coupled_watcher(**args)
        assert now < 4
    assert not probe.exists()


def cgroup_files(tmp_path):
    import os

    root = tmp_path / "cgroup"
    root.mkdir()
    files = {"cgroup.procs": str(os.getpid()), "cpu.max": "100000 100000",
             "memory.max": str(512 * 1024 * 1024), "memory.swap.max": "0",
             "memory.peak": "450000000", "memory.events": "oom 0\noom_kill 0\noom_group_kill 0\n"}
    for name, value in files.items():
        (root / name).write_text(value, encoding="ascii")
    membership = tmp_path / "membership"
    membership.write_text("0::/\n", encoding="ascii")
    return root, membership


@pytest.mark.parametrize(("profile", "mib", "files", "unfinished", "seconds"), [
    ("regression-256", 256, 1000, 20, 1800),
    ("advisory-128", 128, 100, 2, 600),
])
def test_low_resource_profiles_pin_fixture_and_budget(profile, mib, files, unfinished, seconds):
    args = subject.build_parser().parse_args([
        "container-run", "--archive", "asset", "--source-sha", "a" * 40, "--version", "0.1.0",
        "--native-root", "native", "--report-root", "reports", "--resource-profile", profile,
    ])
    spec, capacity = subject.low_resource_capacity(args.resource_profile)
    spec.validate()
    assert args.target == "x86_64-unknown-linux-gnu"
    assert args.library_files is None and spec.file_count == files
    assert capacity == {"libraryFiles": files, "memoryBytes": mib * 1024 ** 2, "retainedJobs": files,
                        "incompleteJobs": unfinished, "observationSeconds": seconds}


@pytest.mark.parametrize(("phase", "fault", "status", "arm64"), [
    ("archive", RuntimeError, "failed", False),
    ("fixture", RuntimeError, "failed", False),
    ("startup", OSError, "failed", False),
    ("startup", RuntimeError, "advisoryFailed", False),
    ("sustained-rest", TimeoutError, "advisoryFailed", False),
    ("kernel-resource-accounting", None, "failed", False),
    (None, None, "passed", True),
])
def test_low_resource_admission_is_durable_and_infrastructure_stays_failed(
    tmp_path, monkeypatch, phase, fault, status, arm64,
):
    from emule_test_harness import build_provenance

    output = tmp_path / "output"
    native, reports, archive = (output / name for name in ("native", "reports", "archive"))
    (native / "tmp").mkdir(parents=True)
    archive.touch()
    args = SimpleNamespace(
        resource_profile="regression-256" if arm64 else "advisory-128",
        target="aarch64-unknown-linux-gnu" if arm64 else "x86_64-unknown-linux-gnu",
        larger_host=False, persistence_policy=None, hosted_disk_preflight=arm64,
        native_root=native, report_root=reports, archive=archive, rust_repo=tmp_path / "rust",
        source_sha="a" * 40, version="0.1.0",
    )
    root, membership = cgroup_files(tmp_path)
    (root / "memory.max").write_text(str((256 if arm64 else 128) * 1024 ** 2), encoding="ascii")
    (root / "cpu.stat").write_text("nr_periods 1\nnr_throttled 0\nthrottled_usec 0\n", encoding="ascii")
    probe = cgroup_budget.sample_budget
    monkeypatch.setattr(cgroup_budget, "sample_budget", lambda: probe(root=root, membership=membership))
    monkeypatch.setattr(subject.sys, "platform", "linux")
    monkeypatch.setattr(subject.platform, "machine", lambda: "aarch64" if arm64 else "x86_64")
    if arm64:
        monkeypatch.setattr(subject.shutil, "disk_usage", lambda _: SimpleNamespace(free=64 * 1024 ** 3))
    monkeypatch.setattr(subject, "get_workspace_output_root", lambda: output)
    monkeypatch.setattr(subject, "get_required_emule_workspace_root", lambda: tmp_path)
    monkeypatch.setattr(build_provenance, "require_clean_git_source", lambda *_, **__: SimpleNamespace(revision=args.source_sha))
    monkeypatch.setattr(subject, "extract_container_archive", lambda _archive, unpacked: unpacked / "emulebb-rust")
    checkpoint = reports / "container-admission.json"

    def verify(_archive, _source, _version, target, *, expected_schema):
        assert target == args.target and expected_schema == "release"
        if phase == "archive":
            raise fault("bad archive")
        return {"sha256": "b" * 64}

    def campaign(_paths, _spec, profile, capacity, result):
        admitted = json.loads(checkpoint.read_text())
        assert admitted == {"schema": "emulebb.rust-low-resource-admission.v1", "profile": profile,
                            "capacityTarget": capacity, "target": args.target, "sourceSha": args.source_sha,
                            "archiveSha256": "b" * 64,
                            "kernelBudget": probe(root=root, membership=membership)}
        if arm64:
            disk = json.loads((reports / "hosted-disk-admission.json").read_text())
            assert disk["target"] == args.target and disk["hostedDiskPreflight"]["admitted"] is True
            assert "fixtureWriteback" not in disk
        assert not (reports / "container-result.json").exists()
        if fault is not None:
            result["firstBlocker"] = phase
            raise fault("test phase failure")
        if phase == "kernel-resource-accounting":
            (root / "cpu.stat").unlink()
        result.update(status="passed", firstBlocker=None, acceptance={"ok": True})

    monkeypatch.setattr(subject, "load_script_module", lambda *args: SimpleNamespace(
        RELEASE_PACKAGE_SCHEMA="release", _verify_package_manifest=verify,
    ))
    monkeypatch.setattr(subject, "run_low_resource_campaign", campaign)
    if fault is not None and status == "failed":
        with pytest.raises(fault):
            subject.run_container_campaign(args)
    else:
        assert subject.run_container_campaign(args)["status"] == status
    assert checkpoint.exists() is (phase != "archive")
    result = json.loads((reports / "container-result.json").read_text())
    assert result["status"] == status and result["firstBlocker"] == phase


def test_arm64_resource_campaign_requires_the_native_regression_target(monkeypatch):
    monkeypatch.setattr(subject.sys, "platform", "linux")
    monkeypatch.setattr(subject.platform, "machine", lambda: "x86_64")
    args = SimpleNamespace(target="aarch64-unknown-linux-gnu", resource_profile="advisory-128",
                           larger_host=False, persistence_policy=None, hosted_disk_preflight=True)
    with pytest.raises(ValueError, match="require --resource-profile regression-256"):
        subject.run_container_campaign(args)
    args.resource_profile = "regression-256"
    with pytest.raises(RuntimeError, match="does not match the native Linux machine x86_64"):
        subject.run_container_campaign(args)


@pytest.mark.parametrize("fault", [None, "wrong-failure", "catalog", "automatic", "stale"])
def test_low_disk_delivery_retries_the_exact_verified_job(tmp_path, monkeypatch, fault):
    mount = tmp_path / "mount"
    mount.mkdir()
    original_touch = Path.touch
    sha256 = "a" * 64
    file_hash = "b" * 32
    fixture_name = "Foundation.Low.Disk.Payload.bin"
    attempts, catalog_checks = [], []
    states = {"removed": False, "reserve": 0}
    setting = "minFreeIncomingBytes"

    def capacity(_root):
        available = 3 - len(list((mount / "pressure").glob("*"))) if (mount / "pressure").is_dir() else 6
        return {"totalBytes": 4 * 1024 ** 2, "availableBytes": 4 * 1024 ** 2,
                "totalInodes": 64, "availableInodes": available}

    def touch(path, *args, **kwargs):
        if path.parent == mount / "pressure" and capacity(mount)["availableInodes"] <= 0:
            raise OSError(errno.ENOSPC, "no space")
        return original_touch(path, *args, **kwargs)

    def json_request(_url, method, path, _key, body=None, **kwargs):
        if path == "/api/v1/categories":
            assert method == "POST" and kwargs["expected_statuses"] == (200,)
            assert body == {"name": "Low-Resource-Disk-Probe", "destinationDir": str(mount / "incoming")}
            return {"name": body["name"], "destinationDir": body["destinationDir"]}
        if path == "/api/v1/downloads":
            assert catalog_checks == [3]
            assert method == "POST" and kwargs["expected_statuses"] == (201,)
            assert body == {"category": "Low-Resource-Disk-Probe", "intent": "stopped", "source": {
                "type": "ed2k-link", "link": subject.rust_local_ed2k.ed2k_link_with_source(
                    f"ed2k://|file|sample|131072|{file_hash}|/", subject.COUPLED_P2P_IP, 1012),
            }}
            return {"id": "1002", "hash": file_hash}
        assert method == "GET" and path == "/api/v1/downloads/1002"
        if states["removed"]:
            raise subject.rust_local_ed2k.RustRestFailure(
                "not found", status=404, detail='{"error":{"code":"NOT_FOUND","message":"download not found","details":{}}}',
            )
        return {"id": "1002", "hash": file_hash, "state": "failed", "payloadVerified": True,
                "deliveryRetry": {"mode": "automatic"} if fault == "automatic" else {
                    "mode": "manual", "generation": "9007199254740993",
                },
                "failure": {"code": "DELIVERY_FAILED", "failedAt": 1,
                            "message": "Some other I/O error" if fault == "wrong-failure" else "No space (os error 28)"}}

    def document_request(_url, method, path, _key, body=None, **_kwargs):
        if path == "/api/v1/downloads/start":
            assert method == "POST" and _kwargs["expected_statuses"] == (207,)
            assert body == {"retryDelivery": {"id": "1002", "generation": "9007199254740993"}}
            assert attempts == [0]
            attempts.append(capacity(mount)["availableInodes"])
            status, http = ("unchanged", 200) if fault == "stale" else ("accepted", 202)
            return {"data": [{"id": "1002", "status": status, "httpStatus": http}], "meta": {"apiVersion": "v1"}}
        if path == "/api/v1/downloads/remove":
            assert body == {"ids": ["1002"], "deleteData": True}
            assert method == "POST" and _kwargs["expected_statuses"] == (207,)
            states["removed"] = True
            return {"data": [{"id": "1002", "status": "accepted", "httpStatus": 202}], "meta": {"apiVersion": "v1"}}
        assert path == "/api/v1/settings"
        if method == "PATCH":
            assert body["expectedRevision"] == "1"
            if "reset" in body:
                assert body["reset"] == [f"storage.{setting}"]
                states["reserve"] = 0
            else:
                states["reserve"] = body["set"]["storage"][setting]
                assert states["reserve"] == 1024 ** 2
        value = states["reserve"]
        return {"meta": {"settingsRevision": "1"}, "data": {
            "saved": {"storage": {setting: {"mode": "custom" if value else "default", "value": value}}},
            "effective": {"storage": {setting: value}},
        }}

    def start(_url, job_id, start_attempts, *, api_key):
        assert api_key == subject.API_KEY and job_id == "1002"
        assert catalog_checks == [3] and not attempts
        attempts.append(capacity(mount)["availableInodes"])
        start_attempts.append({"id": job_id})

    def settle_catalog():
        assert "jobId" not in result and "admissionAttempts" not in result
        assert not attempts
        catalog_checks.append(capacity(mount)["availableInodes"])
        if fault == "catalog":
            raise RuntimeError("catalog did not quiesce")

    def write_payload(path, size, *, identity):
        assert path.name == fixture_name and identity == b"low-resource-disk"
        path.parent.mkdir()
        path.write_bytes(bytes(size))
        return {"sha256": sha256}

    def create(url, body, *, file_hash, attempts, require_new_stopped, api_key):
        assert require_new_stopped is True and api_key == subject.API_KEY
        row = json_request(url, "POST", "/api/v1/downloads", api_key, body, expected_statuses=(201,))
        assert row["hash"] == file_hash
        attempts.append({"httpStatus": 201, "id": row["id"]})
        return row["id"]

    def deliver(_url, _key, job_id, **proof):
        assert job_id == "1002" and proof["expected_hash"] == file_hash and proof["expected_sha256"] == sha256
        assert proof["expected_size"] == 128 * 1024 and proof["expected_delivery_path"].parent == mount / "incoming"
        assert attempts == [0, 3]
        return {"deliveryOwnership": "owned"}

    monkeypatch.setattr(Path, "is_mount", lambda path: path == mount)
    monkeypatch.setattr(Path, "touch", touch)
    monkeypatch.setattr(subject, "low_disk_capacity", capacity)
    monkeypatch.setattr(subject, "_native_transfer_harness", lambda: SimpleNamespace(
        request_document=document_request, request_json=json_request, _start_parallel_job=start,
        _write_transfer_payload=write_payload, _create_download_job=create,
    ))
    monkeypatch.setattr(subject.rust_local_ed2k, "publish_shared_tree", lambda *_args, **_kwargs: {
        "sharedFiles": {"matched": {"hash": file_hash, "ed2kLink": f"ed2k://|file|sample|131072|{file_hash}|/"}},
    })
    monkeypatch.setattr(subject.rust_local_ed2k, "wait_for_download_completed", deliver)
    result = {}
    openapi = subject.rust_openapi_responses.load_openapi_document()
    inputs = {"run_root": tmp_path, "receiver_url": "http://127.0.0.1:1010",
              "source_url": "http://127.0.0.1:1011", "source_port": 1012,
              "openapi": openapi, "requests": subject._low_disk_rest_requests(openapi, mount / "incoming"),
              "settle_receiver_catalog": settle_catalog}
    if fault == "wrong-failure":
        with pytest.raises(RuntimeError, match="did not prove ENOSPC"):
            subject.low_resource_disk_recovery(mount, result, **inputs)
        assert result["recovered"] is False and attempts == [0]
    elif fault in ("automatic", "stale"):
        message = "manual delivery retry" if fault == "automatic" else "did not accept the observed generation"
        with pytest.raises(RuntimeError, match=message):
            subject.low_resource_disk_recovery(mount, result, **inputs)
        assert result["recovered"] is False and attempts == ([0] if fault == "automatic" else [0, 3])
    elif fault == "catalog":
        with pytest.raises(RuntimeError, match="catalog did not quiesce"):
            subject.low_resource_disk_recovery(mount, result, **inputs)
        assert result["recovered"] is False and attempts == [] and "pressureErrno" not in result
    else:
        subject.low_resource_disk_recovery(mount, result, **inputs)
        assert result["daemonFailure"] == {"code": "DELIVERY_FAILED", "errno": errno.ENOSPC,
                                           "payloadVerified": True, "jobId": "1002", "hash": file_hash,
                                           "generation": "9007199254740993"}
        assert result["deliveryRetryRequest"] == {
            "retryDelivery": {"id": "1002", "generation": "9007199254740993"},
        }
        assert result["deliveryRetry"] == {"id": "1002", "status": "accepted", "httpStatus": 202}
        assert result["delivery"] == {"jobId": "1002", "hash": file_hash, "sha256": sha256, "reusedJob": True}
        assert result["recovered"] is True and states == {"removed": True, "reserve": 0}
    assert not list((mount / "pressure").iterdir())


@pytest.mark.parametrize(("route", "field", "wrong"), [
    ("/api/v1/categories", "name", "Low Resource Disk Probe"),
    ("/api/v1/downloads", "category", {"name": "Low-Resource-Disk-Probe"}),
    ("/api/v1/downloads/start", "retryDelivery", {"id": "1002", "generation": 1}),
    ("/api/v1/downloads/remove", "ids", [1002]),
    ("/api/v1/downloads/remove", "deleteData", "true"),
])
def test_low_disk_preflight_rejects_requests_outside_the_existing_openapi(route, field, wrong):
    openapi = subject.rust_openapi_responses.load_openapi_document()
    requests = subject._low_disk_rest_requests(openapi, Path("/emulebb-low-disk/incoming"))
    invalid = {**requests[route], field: wrong}
    with pytest.raises(jsonschema.ValidationError):
        subject._validate_low_disk_post(openapi, route, invalid)


@pytest.mark.parametrize("fault", ["source", "provider", "mode", "scope", None])
def test_workstream_contract_requires_both_pins_and_the_overlap_guest(tmp_path, monkeypatch, fault):
    original = tmp_path / "pinned.yaml"
    original.write_bytes(b"release baseline")
    tools = tmp_path / "tools"
    tools.mkdir()
    baseline = "0" * 64 if fault == "source" else subject.hashlib.sha256(original.read_bytes()).hexdigest()
    (tools / "ci-toolchain.json").write_text(json.dumps({"openapi_sha256": baseline}))
    current = subject.rust_openapi_responses.OPENAPI_CONTRACT_PATH
    provider = "0" * 64 if fault == "provider" else subject.hashlib.sha256(current.read_bytes()).hexdigest()
    monkeypatch.setattr(subject.rust_openapi_responses, "OPENAPI_CONTRACT_PATH", original)

    def request(method, path, *args, **kwargs):
        if path == "/settings":
            timeout = subject.armv7_resource_admission.OVERLAP_PEER_ALLOWANCE_SECONDS
            return {"effective": {"network": {"connections": {"connectTimeoutSeconds": timeout}}}}
        if path == "/snapshot":
            return {"downloads": {"completed": 980, "unfinished": 20}}
        if path == "/stats":
            return {"downloadCount": 1000}
        assert path == "/library/roots" and method == "POST"
        raise StopIteration("library reached")

    client = SimpleNamespace(request=request, samples=[], errors=[], startup_seconds=1)
    monkeypatch.setattr(subject, "prepare_fixture", lambda *args, **kwargs: {})
    monkeypatch.setattr(subject, "choose_loopback_port", lambda: 12345)
    monkeypatch.setattr(subject, "start_daemon", lambda *args, **kwargs: (None, client, None))
    monkeypatch.setattr(subject, "stop_daemon", lambda *_: {})
    result = {"gate": True}
    with pytest.raises(RuntimeError if fault else StopIteration,
                       match="OpenAPI pin" if fault else "library reached"):
        subject.run_low_resource_campaign(
            SimpleNamespace(rust_repo=tmp_path, runs_root=tmp_path, fixture_root=tmp_path), None, "regression-256",
            {"libraryFiles": 1000, "retainedJobs": 1000, "incompleteJobs": 20, "observationSeconds": 1800}, result,
            guest_fixture_target=None if fault == "scope" else {}, catalog_overlap=fault != "mode",
            workstream_contract=(current, provider),
        )
    if not fault:
        assert result["workstreamOpenApiSha256"] == provider
        assert result["retainedDownloadFixture"] == {
            "ok": True, "total": 1000, "completed": 980, "unfinished": 20, "started": 0,
        }


def test_low_disk_gate_refuses_unpinned_openapi_before_fixture(tmp_path, monkeypatch):
    tools = tmp_path / "tools"
    tools.mkdir()
    (tools / "ci-toolchain.json").write_text(json.dumps({"openapi_sha256": "0" * 64}), encoding="utf-8")
    monkeypatch.setattr(subject, "prepare_fixture", lambda *_args, **_kwargs: pytest.fail("fixture must not start"))
    result = {"gate": True}
    with pytest.raises(RuntimeError, match="exact Rust source OpenAPI pin"):
        subject.run_low_resource_campaign(SimpleNamespace(rust_repo=tmp_path), None, "regression-256",
                                          {"libraryFiles": 1, "retainedJobs": 1, "incompleteJobs": 1}, result)
    assert result["firstBlocker"] == "low-disk-contract"


def test_cgroup_budget_reports_cpu_throttle_delta(tmp_path, monkeypatch):
    root, membership = cgroup_files(tmp_path)
    statistics = root / "cpu.stat"
    statistics.write_text("usage_usec 44\nnr_periods 20\nnr_throttled 2\nthrottled_usec 410\n")
    before = cgroup_budget.sample_budget(root=root, membership=membership)
    statistics.write_text("usage_usec 102\nnr_periods 40\nnr_throttled 8\nthrottled_usec 1410\n")
    after = cgroup_budget.sample_budget(root=root, membership=membership)
    monkeypatch.setattr(cgroup_budget, "sample_budget", lambda: after)
    report = {"status": "passed", "qualificationScope": {}}
    cgroup_budget.finish_report(report, before, memory_bytes=512 * 1024 ** 2)
    assert report["kernelResourceBudget"]["cpuThrottlingDelta"] == {
        "nr_periods": 20, "nr_throttled": 6, "throttled_usec": 1000,
    }
    assert report["kernelResourceBudget"]["ok"] is True


def test_cgroup_memory_pressure_continues_without_optional_kernel_files(tmp_path):
    assert cgroup_budget.sample_memory_pressure(root=tmp_path) == {}
    (tmp_path / "memory.current").write_text("481000000\n", encoding="ascii")
    assert cgroup_budget.sample_memory_pressure(root=tmp_path) == {"memory.current": 481000000}


def test_cgroup_memory_pressure_keeps_only_bounded_allowlisted_counters(tmp_path):
    (tmp_path / "memory.current").write_text("-1\n", encoding="ascii")
    (tmp_path / "memory.peak").write_text("18446744073709551616\n", encoding="ascii")
    (tmp_path / "memory.stat").write_text(
        "anon 56\nfile 321\nkernel 28\nfile_dirty 67\nfile_writeback 3\nslab_reclaimable 10\n"
        "excluded 12\nslab number\n", encoding="ascii",
    )
    (tmp_path / "memory.events").write_text("max 3\noom 1\noom_kill 0\noom_group_kill 0\nexcluded 12\n", encoding="ascii")
    assert cgroup_budget.sample_memory_pressure(root=tmp_path) == {
        "memory.stat": {"anon": 56, "file": 321, "kernel": 28, "file_dirty": 67, "file_writeback": 3,
                        "slab_reclaimable": 10},
        "memory.events": {"max": 3, "oom": 1, "oom_kill": 0, "oom_group_kill": 0},
    }


def test_cgroup_memory_pressure_does_not_report_truncated_or_non_ascii_files(tmp_path):
    (tmp_path / "memory.stat").write_bytes(b"anon 12\n" + b"unknown 1\n" * 2000)
    (tmp_path / "memory.events").write_bytes(b"oom 0\n\xff")
    assert cgroup_budget.sample_memory_pressure(root=tmp_path) == {}


def test_cgroup_budget_requires_kernel_membership_and_reads_the_actual_limits(tmp_path):
    root, membership = cgroup_files(tmp_path)
    value = cgroup_budget.sample_budget(root=root, membership=membership)
    assert cgroup_budget.matches_target(value, 512 * 1024 * 1024)
    assert value["scope"] == "campaign-process-tree"
    assert value["memoryPeakBytes"] == 450000000
    (root / "cgroup.procs").write_text("", encoding="ascii")
    with pytest.raises(RuntimeError, match="does not cover"):
        cgroup_budget.sample_budget(root=root, membership=membership)


def test_cgroup_budget_does_not_claim_an_unobserved_namespace(tmp_path):
    root, membership = cgroup_files(tmp_path)
    membership.write_text("0::/other\n", encoding="ascii")
    assert cgroup_budget.sample_budget(root=root, membership=membership) is None
    assert cgroup_budget.sample_budget(root=root, membership=tmp_path / "absent") is None


@pytest.mark.parametrize("name,value", [("memory.max", "max"), ("memory.max", "1073741824"),
                                        ("memory.swap.max", "max"), ("memory.swap.max", "1"),
                                        ("cpu.max", "max 100000"), ("cpu.max", "200000 100000")])
def test_cgroup_budget_does_not_qualify_a_different_budget(tmp_path, name, value):
    root, membership = cgroup_files(tmp_path)
    (root / name).write_text(value, encoding="ascii")
    assert not cgroup_budget.matches_target(cgroup_budget.sample_budget(root=root, membership=membership), 512 * 1024 * 1024)


@pytest.mark.parametrize("name,value", [("memory.max", "-1"), ("cpu.max", "100000 0"),
                                        ("memory.events", "oom -1\noom_kill 0\noom_group_kill 0")])
def test_cgroup_budget_rejects_invalid_kernel_numbers(tmp_path, name, value):
    root, membership = cgroup_files(tmp_path)
    (root / name).write_text(value, encoding="ascii")
    with pytest.raises(ValueError):
        cgroup_budget.sample_budget(root=root, membership=membership)


@pytest.mark.parametrize("changed", [None, "scopeIdentity", "memoryMaxBytes", "oom", "oomKill", "oomGroupKill", "missing"])
def test_cgroup_budget_checks_gate_success_and_keep_failed_campaigns_failed(tmp_path, monkeypatch, changed):
    root, membership = cgroup_files(tmp_path)
    before = cgroup_budget.sample_budget(root=root, membership=membership)
    after = dict(before)
    if changed == "scopeIdentity":
        after[changed] = [0, 0]
    elif changed == "missing":
        after = None
    elif changed:
        after[changed] += 1
    monkeypatch.setattr(cgroup_budget, "sample_budget", lambda: after)
    report = {"status": "passed", "qualificationScope": {"containerLimitsEnforced": False},
              "acceptance": {"ok": True}}
    cgroup_budget.finish_report(report, before, memory_bytes=512 * 1024 * 1024)
    assert report["kernelResourceBudget"]["ok"] is (changed is None)
    assert report["acceptance"]["ok"] is (changed is None)
    assert report["status"] == ("passed" if changed is None else "failed")
    report["status"] = "failed"
    report["acceptance"]["ok"] = False
    cgroup_budget.finish_report(report, before, memory_bytes=512 * 1024 * 1024)
    assert report["status"] == "failed" and report["acceptance"]["ok"] is False


def test_cgroup_budget_measurement_failure_retains_a_failed_report(tmp_path, monkeypatch):
    root, membership = cgroup_files(tmp_path)
    before = cgroup_budget.sample_budget(root=root, membership=membership)
    def fail():
        raise OSError("kernel read failed")
    monkeypatch.setattr(cgroup_budget, "sample_budget", fail)
    report = {"status": "passed", "qualificationScope": {"containerLimitsEnforced": False},
              "acceptance": {"ok": True}}
    cgroup_budget.finish_report(report, before, memory_bytes=512 * 1024 * 1024)
    assert report["status"] == "failed"
    assert report["kernelResourceBudget"]["error"] == "OSError"
    assert report["qualificationScope"]["containerLimitsEnforced"] is False


def test_functional_success_does_not_qualify_an_unbounded_cgroup(tmp_path, monkeypatch):
    root, membership = cgroup_files(tmp_path)
    (root / "memory.max").write_text("max", encoding="ascii")
    before = cgroup_budget.sample_budget(root=root, membership=membership)
    monkeypatch.setattr(cgroup_budget, "sample_budget", lambda: dict(before))
    report = {"status": "passed", "qualificationScope": {"containerLimitsEnforced": False},
              "acceptance": {"ok": True}}
    cgroup_budget.finish_report(report, before, memory_bytes=512 * 1024 * 1024)
    assert report["status"] == "passed"
    assert report["kernelResourceBudget"]["ok"] is True
    assert report["qualificationScope"]["containerLimitsEnforced"] is False


def tiny_spec() -> subject.FixtureSpec:
    return subject.FixtureSpec(
        top_directories=2,
        leaf_directories_per_top=2,
        files_per_leaf=2,
        small_count=4,
        small_size=8,
        medium_count=2,
        medium_size=16,
        large_count=2,
        large_size=32,
    )


@pytest.mark.parametrize("trace_metadata", [False, True])
def test_initial_profile_seeds_retained_jobs_before_the_daemon_launches(tmp_path, monkeypatch, trace_metadata):
    rust_repo = workspace_layout.resolve_selected_workspace_repo(Path(__file__).parents[2], "emulebb-rust")
    profile = tmp_path / "profile"
    inherited = dict(subject.os.environ)
    def prepare(path, **kwargs):
        subject.rust_metadata.create_metadata_db(rust_repo, path / subject.rust_metadata.RUST_PROFILE_METADATA_FILE)
    def launch(paths, path, log, **kwargs):
        rows = subject.profile_storage_snapshot(path)["rowCounts"]
        assert rows["downloadJobs"] == 1000
        assert rows["unfinishedDownloads"] == 10
        assert rows["completedDownloads"] == 990
        if trace_metadata:
            env = kwargs["process_env"]
            assert "emulebb_metadata=debug" in env["RUST_LOG"]
            assert {key: value for key, value in env.items() if key != "RUST_LOG"} == {
                key: value for key, value in inherited.items() if key != "RUST_LOG"
            }
        else:
            assert kwargs["process_env"] is None
        return "launched"
    monkeypatch.setattr(subject.rust_client, "write_rust_profile", prepare)
    monkeypatch.setattr(subject, "start_configured_daemon", launch)
    assert subject.start_daemon(SimpleNamespace(rust_repo=rust_repo), profile, tmp_path / "log", 20017,
                                retained_downloads=1000, trace_metadata=trace_metadata) == "launched"
    assert dict(subject.os.environ) == inherited


def test_coupled_kad_profile_uses_seedless_plaintext_loopback(tmp_path, monkeypatch):
    profile = tmp_path / "receiver"
    paths = SimpleNamespace(rust_repo=tmp_path)
    written = {}
    saved = {}
    monkeypatch.setattr(subject.rust_client, "write_rust_profile",
                        lambda _path, **options: written.update(options))
    monkeypatch.setattr(subject.rust_metadata, "edit_app_settings",
                        lambda _repo, _db, values: saved.update(values))
    monkeypatch.setattr(subject, "start_configured_daemon",
                        lambda *args, **kwargs: kwargs["process_env"])
    env = subject.start_daemon(
        paths, profile, tmp_path / "receiver.log", 20017,
        p2p_bind_ip="127.0.0.1", coupled_kad=True,
    )
    assert saved["network.kadEnabled"] is True
    assert written["local_only_discovery"] is True and written["kad_bootstrap_nodes"] == []
    assert written["settings"]["network.p2p.udpPort"] == subject.COUPLED_KAD_PORT
    assert written["settings"]["security.obfuscationEnabled"] is False
    assert "emulebb_core::persistence_owner::kad=debug" in env["RUST_LOG"]
    with pytest.raises(ValueError, match="loopback"):
        subject.start_daemon(paths, profile, tmp_path / "receiver.log", 20017,
                             p2p_bind_ip="192.0.2.1", coupled_kad=True)


@pytest.fixture
def replay_baseline(tmp_path, monkeypatch):
    rust_repo = workspace_layout.resolve_selected_workspace_repo(Path(__file__).parents[2], "emulebb-rust")
    paths = SimpleNamespace(runs_root=tmp_path / "runs", reports_root=tmp_path / "reports",
                            fixture_root=tmp_path / "fixture", rust_repo=rust_repo)
    profile = paths.runs_root / "verified-run" / "profile"
    profile.mkdir(parents=True)
    paths.reports_root.mkdir()
    database = profile / subject.rust_metadata.RUST_PROFILE_METADATA_FILE
    subject.rust_metadata.create_metadata_db(rust_repo, database)
    subject.rust_metadata.seed_retained_download_scale(database, count=1000)
    monkeypatch.setattr(subject, "RETAINED_DOWNLOAD_EXPECTED", {
        "downloadJobs": 1000, "unfinishedDownloads": 10, "completedDownloads": 990,
        "startedDownloads": 1, "stoppedDownloads": 9,
    })
    report = {"schema": subject.REPORT_SCHEMA, "runId": "verified-run",
              "paths": {"fixtureFingerprint": subject.path_fingerprint(paths.fixture_root)},
              "phases": [{"acceptance": {"checks": {key: True for key in (
                  "databaseActiveBytes", "databaseActiveShares", "databaseHashIntegrity",
                  "databaseKnownFiles", "databaseLongPathShares", "databaseScanFailures",
              )}}}]}
    receipt = paths.reports_root / "rust-shared-library-io-verified-run.json"
    receipt.write_text(json.dumps(report), encoding="utf-8")
    return paths, database, receipt


def test_replay_copies_current_sqlite_snapshot_and_preserves_its_source(replay_baseline, tmp_path):
    paths, database, receipt = replay_baseline
    original = database.read_bytes()
    target = tmp_path / "replay"
    result = subject.copy_replay_database(paths, "verified-run", target)
    assert database.read_bytes() == original
    assert result["sourceRunId"] == "verified-run"
    assert result["sourceReportSha256"] == subject.hashlib.sha256(receipt.read_bytes()).hexdigest()
    assert subject.profile_storage_snapshot(target)["rowCounts"]["downloadJobs"] == 1000
    with pytest.raises(RuntimeError, match="already exists"):
        subject.copy_replay_database(paths, "verified-run", target)


def test_replay_refuses_an_unverified_baseline_before_copying(replay_baseline, tmp_path):
    paths, _, receipt = replay_baseline
    report = json.loads(receipt.read_text())
    report["phases"][0]["acceptance"]["checks"]["databaseHashIntegrity"] = False
    receipt.write_text(json.dumps(report), encoding="utf-8")
    target = tmp_path / "replay"
    with pytest.raises(RuntimeError, match="no verified complete library baseline"):
        subject.copy_replay_database(paths, "verified-run", target)
    assert not target.exists()


@pytest.mark.parametrize("run_id", ["..", "../outside", "", "one/two"])
def test_replay_refuses_paths_outside_owned_runs(tmp_path, run_id):
    with pytest.raises(RuntimeError, match="one path segment"):
        subject.copy_replay_database(SimpleNamespace(), run_id, tmp_path)


def test_retained_download_observation_requires_the_realistic_counts():
    class Client:
        def request(self, method, path):
            assert method == "GET"
            return {
                "/snapshot": {"downloads": {"unfinished": 1000, "completed": 99000}},
                "/stats": {"downloadCount": 100000, "downloadResources": {"active": 0, "preparing": 0, "waiting": 100}},
            }[path]
    assert subject.retained_download_observation(Client())["ok"] is True
    class IncompleteClient(Client):
        def request(self, method, path):
            value = super().request(method, path)
            if path == "/stats":
                value["downloadCount"] = 0
            return value
    assert subject.retained_download_observation(IncompleteClient())["ok"] is False


def test_process_summary_distinguishes_sampled_memory_from_lifetime_peak():
    sampler = object.__new__(subject.ProcessSampler)
    sampler.metric_errors = {}
    sampler.samples = [{"workingSetBytes": 100, "privateBytes": 90,
                        "lifetimePeakWorkingSetBytes": 500, "handleCount": 1,
                        "cpuSeconds": 1, "readBytes": 0, "writeBytes": 0,
                        "readCount": 0, "writeCount": 0}]
    value = sampler.summary()
    assert value["peakWorkingSetBytes"] == 100
    assert value["lifetimePeakWorkingSetBytes"] == 500
    assert value["lifetimeCpuSeconds"] == 1


@pytest.mark.parametrize("bad", [None, {"method": "forcedFallback", "exitCode": 0},
                                  {"method": "rest", "exitCode": 1},
                                  {"method": "rest", "exitCode": False}])
def test_every_process_lifetime_requires_graceful_zero_exit(bad):
    phases = ("initialShutdown", "preMutationShutdown", "mutationShutdown", "finalShutdown")
    report = {phase: {"method": "rest", "exitCode": 0} for phase in phases}
    assert subject.graceful_shutdowns(report, phases)
    for phase in phases:
        assert not subject.graceful_shutdowns(report | {phase: bad}, phases)


def completion_event(**overrides):
    fields = {field: 0 for field in subject.PROGRESS_FIELDS if field not in {
        "phase", "running", "pending", "readRateBytesPerSec",
    }}
    fields.update(scannedCount=100000, hashedCount=100000, startedAt=1, updatedAt=2)
    fields.update(overrides)
    return {"target": "emulebb_core::shared_directories",
            "fields": fields | {"message": "shared-directory reload completed"}}


def reload_evidence(**overrides):
    return dict(catalogReused=True, inventoryStaged=True, stagedPayloadBytes=12345678,
                inventoryPageRows=256, inventoryPageBytes=524288,
                rootCommitMillis=123, catalogPublishMillis=0) | overrides


@pytest.mark.parametrize("evidence", [
    {}, reload_evidence(), reload_evidence(catalogReused=False),
    reload_evidence(catalogReused=False, inventoryStaged=False, stagedPayloadBytes=0),
])
def test_reload_execution_only_uses_first_matching_current_completion(tmp_path, evidence):
    logs = tmp_path / "logs"
    logs.mkdir()
    path = logs / "emulebb-rust.test.jsonl"
    other = json.dumps(completion_event(**reload_evidence())) + "\n"
    path.write_text(other, encoding="utf-8")
    offsets = subject.reload_log_offsets(tmp_path)
    with path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(completion_event(scannedCount=0, **reload_evidence())) + "\n")
        handle.write(json.dumps(completion_event(hashedCount=0, privatePath="hidden", **evidence)) + "\n")
        handle.write(other)
    result = subject.completed_reload_from_logs(tmp_path, offsets, 100000)
    assert result["hashedCount"] == 0 and "privatePath" not in result
    if evidence:
        assert result["reloadExecution"] == evidence
    else:
        assert "reloadExecution" not in result


@pytest.mark.parametrize("evidence", [
    {"catalogReused": True}, reload_evidence(catalogReused=1), reload_evidence(inventoryStaged="yes"),
    reload_evidence(inventoryStaged=False), reload_evidence(stagedPayloadBytes=0),
    reload_evidence(inventoryPageRows=0), reload_evidence(inventoryPageBytes=-1),
    reload_evidence(rootCommitMillis=True), reload_evidence(catalogPublishMillis=None),
])
def test_reload_execution_rejects_incomplete_or_inconsistent_fields(evidence):
    with pytest.raises(RuntimeError, match="execution evidence"):
        subject.reload_execution(completion_event(**evidence)["fields"])


@pytest.mark.parametrize("count", [50_000, 100_000])
@pytest.mark.parametrize("fault", [
    None, "old-log", "rebuilt", "live", "inline", "over-budget", "pending", "settled",
    "wrong-count", "no-peak", "history",
])
def test_warm_reuse_requires_decision_bounded_inventory_and_overlapping_read(count, fault):
    active = {"running": True, "pending": False, "phase": "scanning"}
    requests = []

    def request(method, path, *, timeout_seconds):
        assert method == "GET" and timeout_seconds == subject.STATUS_LATENCY_LIMIT_SECONDS
        requests.append(path)
        if path == subject.LIBRARY_FILES_PROBE_PATH:
            return {"meta": {"total": count - int(fault == "wrong-count")}, "data": ["private"]}
        assert path == "/library/scan"
        return {"reloadProgress": active | {"running": fault != "settled", "pending": fault == "pending"}}

    probe = subject.WarmReloadProbe(SimpleNamespace(request=request), SimpleNamespace(maybe_sample=lambda **kw: None))
    probe(active | {"pending": True})
    probe(active | {"running": False})
    probe(active)
    probe(active)
    assert requests == [subject.LIBRARY_FILES_PROBE_PATH, "/library/scan"]
    assert set(probe.reads["scanning"]) == {"elapsedSeconds", "sharedFilesTotal", "activeBeforeAndAfter"}
    execution = reload_evidence(catalogReused=fault != "rebuilt", inventoryStaged=fault != "inline",
                                stagedPayloadBytes=0 if fault == "inline" else 12345678,
                                inventoryPageRows=257 if fault == "over-budget" else 256)
    phase = {
        "completionSource": "liveProgress" if fault == "live" else "structuredLog",
        "progress": completion_event()["fields"] | ({} if fault == "old-log" else {"reloadExecution": execution}),
        "foregroundReads": probe.reads,
        "process": {"sampleCount": 1, "peakWorkingSetBytes": None if fault == "no-peak" else 1024},
        "storage": {"rowCounts": {} if fault == "history" else subject.RETAINED_DOWNLOAD_EXPECTED},
    }
    assert all(subject.warm_reuse_checks(phase, count).values()) is (fault is None)


def test_warm_reuse_is_opt_in_and_excludes_diagnostic_campaigns():
    parser = subject.build_parser()
    assert not parser.parse_args(["run"]).verify_warm_reuse
    options = parser.parse_args(["run", "--verify-warm-reuse", "--watcher-replay-from", "old"])
    with pytest.raises(ValueError, match="full library"):
        subject.run_campaign(None, options)
    with pytest.raises(ValueError, match="full library"):
        subject.run_container_campaign(SimpleNamespace(resource_profile="regression-256", verify_warm_reuse=True))


@pytest.mark.parametrize("started,updated", [(1, 1), (5, 1), (0, 0)])
def test_completion_log_calendar_values_do_not_order_the_pass(tmp_path, started, updated):
    logs = tmp_path / "logs"
    logs.mkdir()
    (logs / "emulebb-rust.test.jsonl").write_text(
        json.dumps(completion_event(startedAt=started, updatedAt=updated)) + "\n", encoding="utf-8"
    )
    result = subject.completed_reload_from_logs(tmp_path, {}, 100000)
    assert result["hashedCount"] == 100000
    assert (result["startedAt"], result["updatedAt"]) == (started, updated)


@pytest.mark.parametrize("reconciled_count", [100000, 0])
def test_reload_keeps_completed_scan_evidence_until_queued_reconciliation_settles(
    monkeypatch, tmp_path, reconciled_count,
):
    logs = tmp_path / "logs"
    logs.mkdir()
    path = logs / "emulebb-rust.test.jsonl"
    path.write_text(json.dumps(completion_event(hashedCount=5)) + "\n", encoding="utf-8")
    offsets = subject.reload_log_offsets(tmp_path)
    with path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(completion_event()) + "\n")
        handle.write(json.dumps(completion_event(
            scannedCount=reconciled_count, hashedCount=0, reusedCount=reconciled_count,
        )) + "\n")
    def response(*, phase, running, pending, hashed, reused):
        return {"hashingCount": 0, "reloadProgress": {
            "phase": phase, "running": running, "pending": pending,
            "scannedCount": reconciled_count, "activeHashCount": 0,
            "hashedCount": hashed, "reusedCount": reused, "disks": [],
        }}
    responses = [
        response(phase="hashing", running=True, pending=False, hashed=0, reused=reconciled_count),
        response(phase="idle", running=False, pending=False, hashed=0, reused=reconciled_count),
    ]
    def request(method, path, **kwargs):
        assert method == "GET"
        if path == "/library/scan":
            return responses.pop(0)
        assert path == subject.LIBRARY_FILES_PROBE_PATH
        assert not responses, "catalog checked before the queued worker settled"
        return {"data": [], "meta": {"total": 100000}}
    monkeypatch.setattr(subject, "disk_io_snapshot", lambda _: {})
    monkeypatch.setattr(subject.time, "sleep", lambda _: None)
    observed = []
    result = subject.wait_for_reload(
        label="initial", client=SimpleNamespace(request=request),
        process=SimpleNamespace(poll=lambda: None),
        sampler=SimpleNamespace(samples=[], maybe_sample=lambda **kwargs: None,
                                summary=lambda _: {}),
        disk_counter_key=None, expected_scanned=100000, timeout_seconds=1,
        poll_seconds=0,
        completion_logs=(tmp_path, offsets),
        observe=observed.append,
    )
    assert result["progress"]["hashedCount"] == 100000
    assert result["progress"]["reusedCount"] == 0
    assert result["settledProgress"]["hashedCount"] == 0
    assert result["settledProgress"]["reusedCount"] == reconciled_count
    assert result["settledProgress"]["running"] is False
    assert result["completionSource"] == "structuredLog"
    assert result["sharedFilesRequestSeconds"] >= 0
    assert [row["running"] for row in observed] == [True, False]


@pytest.mark.parametrize("mode", ["productive", "fixed", "stalled", "unproved", "daemon-exit", "rest-timeout"])
def test_initial_scan_only_credits_bounded_counter_progress(monkeypatch, tmp_path, mode):
    now = 0.0
    requests = []

    def sleep(seconds):
        nonlocal now
        now += seconds

    def request(method, path, *, timeout_seconds):
        assert method == "GET" and timeout_seconds == subject.STATUS_LATENCY_LIMIT_SECONDS
        requests.append(path)
        if path == subject.LIBRARY_FILES_PROBE_PATH:
            return {"meta": {"total": 5}}
        if mode == "rest-timeout" and now >= 1:
            raise TimeoutError("REST unavailable")
        running = mode not in {"productive", "unproved"} or now < 7
        progress = {"running": running, "pending": False, "scannedCount": 5,
                    "hashedCount": 1, "completedReadBytes": 10}
        if mode in {"productive", "unproved"}:
            progress["completedReadBytes"] = min(100, int(now + 1) * 15)
        elif mode == "stalled" and now >= 1:
            progress.update(scannedCount=6, hashedCount=True, completedReadBytes=int(now) % 2)
        return {"hashingCount": int(running), "reloadProgress": progress}

    monkeypatch.setattr(subject.time, "monotonic", lambda: now)
    monkeypatch.setattr(subject.time, "sleep", sleep)
    monkeypatch.setattr(subject, "disk_io_snapshot", lambda _: {})
    monkeypatch.setattr(subject, "INITIAL_SCAN_NO_PROGRESS_SECONDS", 3)
    monkeypatch.setattr(subject, "completed_reload_from_logs",
                        lambda *_: None if mode == "unproved" else {"hashedCount": 5})
    budget = subject.InitialScanBudget(now, 5, 100)
    process = SimpleNamespace(poll=lambda: 1 if mode == "daemon-exit" and now >= 1 else None, returncode=1)
    sampler = SimpleNamespace(samples=[], maybe_sample=lambda **_: None, summary=lambda _: {})

    def wait():
        return subject.wait_for_reload(
            label="bestEffortInitial", client=SimpleNamespace(request=request), process=process,
            sampler=sampler, disk_counter_key=None, expected_scanned=5, timeout_seconds=2 if mode == "fixed" else 4,
            poll_seconds=1, completion_logs=(tmp_path, {}), initial_budget=None if mode == "fixed" else budget,
        )

    if mode == "productive":
        result = wait()
        assert result["elapsedSeconds"] == 7
        assert result["completionSource"] == "structuredLog"
        assert result["progress"]["hashedCount"] == 5
        assert budget.high_water == {"scannedCount": 5, "hashedCount": 1, "completedReadBytes": 100}
        assert budget.credited_seconds == 6
    elif mode in {"stalled", "unproved"}:
        with pytest.raises(subject.InitialScanStalled, match="stopped advancing"):
            wait()
        assert now == (3 if mode == "stalled" else 9)
        assert budget.credited_seconds == (0 if mode == "stalled" else 6)
        assert budget.high_water["completedReadBytes"] == (10 if mode == "stalled" else 100)
        assert subject.LIBRARY_FILES_PROBE_PATH not in requests
    else:
        error_type, match = {
            "fixed": (TimeoutError, "did not settle within 2s"),
            "daemon-exit": (RuntimeError, "exited during bestEffortInitial"),
            "rest-timeout": (TimeoutError, "REST unavailable"),
        }[mode]
        with pytest.raises(error_type, match=match):
            wait()
        assert now == (2 if mode == "fixed" else 1)
        assert len(requests) == (1 if mode == "daemon-exit" else 2)


@pytest.mark.parametrize("value", [True, -1, "100000", None])
def test_reload_completion_refuses_invalid_counters(tmp_path, value):
    logs = tmp_path / "logs"
    logs.mkdir()
    (logs / "emulebb-rust.test.jsonl").write_text(
        json.dumps(completion_event(hashedCount=value)) + "\n", encoding="utf-8")
    with pytest.raises(RuntimeError, match="invalid counters"):
        subject.completed_reload_from_logs(tmp_path, {}, 100000)


def test_reload_completion_waits_for_terminated_record_and_matches_its_target(tmp_path):
    logs = tmp_path / "logs"
    logs.mkdir()
    path = logs / "emulebb-rust.new.jsonl"
    wrong_target = completion_event()
    wrong_target["target"] = "unrelated"
    path.write_text(json.dumps(wrong_target) + "\n" + json.dumps(completion_event()), encoding="utf-8")
    assert subject.completed_reload_from_logs(tmp_path, {}, 100000) is None
    with path.open("a", encoding="utf-8") as handle:
        handle.write("\n")
    assert subject.completed_reload_from_logs(tmp_path, {}, 100000)["hashedCount"] == 100000


def test_reload_completion_skips_a_record_in_flight_before_the_phase(tmp_path):
    logs = tmp_path / "logs"
    logs.mkdir()
    path = logs / "emulebb-rust.test.jsonl"
    old = json.dumps(completion_event(hashedCount=5)) + "\n"
    path.write_text(old[:40], encoding="utf-8")
    offsets = subject.reload_log_offsets(tmp_path)
    with path.open("a", encoding="utf-8") as handle:
        handle.write(old[40:] + json.dumps(completion_event()) + "\n")
    assert subject.completed_reload_from_logs(tmp_path, offsets, 100000)["hashedCount"] == 100000


def test_startup_failure_cleans_up_the_child_before_ownership_transfers(tmp_path, monkeypatch):
    process = object()
    stopped = []
    monkeypatch.setattr(subject.rust_client, "start_rust_client_executable", lambda *args: process)
    def failed(*args):
        raise RuntimeError("readiness fixture failed")
    monkeypatch.setattr(subject, "wait_for_rest", failed)
    monkeypatch.setattr(subject, "stop_daemon", lambda child, client: stopped.append(child))
    with pytest.raises(RuntimeError, match="readiness fixture failed"):
        subject.start_configured_daemon(SimpleNamespace(staged_executable=tmp_path / "daemon"),
            tmp_path / "profile", tmp_path / "log", rest_address="127.0.0.1", rest_port=20017)
    assert stopped == [process]


def test_persistence_policy_environment_is_receiver_only(tmp_path, monkeypatch):
    monkeypatch.setenv(subject.PERSISTENCE_POLICY_ENV, "candidate-eight")
    launched = []
    process = object()
    monkeypatch.setattr(subject.rust_client, "start_rust_client_executable",
                        lambda *args, env: launched.append(env) or process)
    monkeypatch.setattr(subject, "wait_for_rest", lambda *args: None)
    monkeypatch.setattr(subject, "ProcessSampler", lambda *args, **kwargs: SimpleNamespace(maybe_sample=lambda **_: None))
    paths = SimpleNamespace(staged_executable=tmp_path / "daemon")
    for policy in (None, "scaled-bytes", None):
        subject.start_configured_daemon(
            paths, tmp_path / "profile", tmp_path / "log", rest_address="127.0.0.1", rest_port=20017,
            persistence_policy=policy,
        )
    assert subject.PERSISTENCE_POLICY_ENV not in launched[0]
    assert launched[1][subject.PERSISTENCE_POLICY_ENV] == "scaled-bytes"
    assert "transfer_persistence=info" in launched[1]["RUST_LOG"]
    assert subject.PERSISTENCE_POLICY_ENV not in launched[2]
    assert subject.os.environ[subject.PERSISTENCE_POLICY_ENV] == "candidate-eight"


def harness_paths(tmp_path: Path) -> subject.HarnessPaths:
    scenario = tmp_path / "output/profiles/emulebb-rust-shared-library-io"
    return subject.HarnessPaths(
        workspace_root=tmp_path / "workspace",
        output_root=tmp_path / "output",
        rust_repo=tmp_path / "workspace/repos/emulebb-rust",
        scenario_root=scenario,
        fixture_root=scenario / "fixture/library",
        manifest_path=scenario / "fixture-manifest.json",
        owner_path=scenario / ".emulebb-rust-shared-library-io-owner.json",
        runs_root=scenario / "runs",
        reports_root=tmp_path / "output/reports",
        staged_executable=tmp_path / "output/tools/emulebb-rust/bin/emulebb-rust.exe",
    )


def test_get_latency_summary_uses_nearest_rank_across_receivers():
    first = subject.RestClient("http://receiver", subject.API_KEY)
    second = subject.RestClient("http://receiver", subject.API_KEY)
    second.samples.append({"method": "POST", "latencySeconds": 100.0})
    assert subject._get_latency_summary([first, second]) == {"getCount": 0, "getP95Seconds": None}
    for client, values in ((first, range(20, 0, -2)), (second, range(1, 20, 2))):
        client.samples.extend({"method": "GET", "latencySeconds": value} for value in values)
    assert subject._get_latency_summary([first, second]) == {"getCount": 20, "getP95Seconds": 19.0}


def test_large_campaign_retains_measured_startup_and_get_latency_on_failure(tmp_path, monkeypatch):
    spec = tiny_spec()
    paths = harness_paths(tmp_path)
    paths.staged_executable.parent.mkdir(parents=True)
    paths.staged_executable.touch()
    monkeypatch.setattr(cgroup_budget, "sample_budget", lambda: None)
    monkeypatch.setattr(subject, "load_prepared_manifest", lambda _paths: {
        "fileCount": spec.file_count, "totalBytes": spec.total_bytes, "contentGeneration": "base-v2",
    })
    monkeypatch.setattr(subject, "validate_fixture", lambda *_args: {"ok": True})
    monkeypatch.setattr(subject, "physical_disk_inventory", lambda: [])
    monkeypatch.setattr(subject, "target_disk", lambda *_args: {"mediaType": "SSD"})
    monkeypatch.setattr(subject, "choose_loopback_port", lambda: 20017)
    client = subject.RestClient("http://receiver", subject.API_KEY)
    client.startup_seconds = 1.125
    sampler = SimpleNamespace(summary=lambda: {})
    monkeypatch.setattr(subject, "start_daemon", lambda *args, **kwargs: (object(), client, sampler))
    monkeypatch.setattr(subject, "stop_daemon", lambda *_args: {"method": "rest", "exitCode": 0})

    def failed_observation(receiver):
        assert receiver is client
        receiver.samples.append({"method": "GET", "path": "/downloads", "latencySeconds": 0.75})
        raise RuntimeError("observation failed")

    monkeypatch.setattr(subject, "retained_download_observation", failed_observation)
    args = subject.build_parser().parse_args(["run"])
    with pytest.raises(RuntimeError, match="observation failed"):
        subject.run_campaign(paths, args, spec=spec)
    report_path, = paths.reports_root.glob("rust-shared-library-io-*.json")
    report = json.loads(report_path.read_text(encoding="utf-8"))
    assert report["status"] == "failed"
    assert report["receiverStartupSeconds"] == {"initial": 1.125}
    assert report["rest"]["getCount"] == 1
    assert report["rest"]["getP95Seconds"] == 0.75


@pytest.mark.parametrize("runtime", [False, True])
def test_registered_paths_isolate_profiles_and_require_owned_runtime(tmp_path, monkeypatch, runtime):
    root, output = tmp_path / "workspace", tmp_path / "output"
    rust = root / "workspaces/agents/review/emulebb-rust"
    rust.mkdir(parents=True)
    monkeypatch.setattr(subject, "get_required_emule_workspace_root", lambda: root)
    monkeypatch.setattr(subject, "get_workspace_output_root", lambda: output)
    monkeypatch.setattr(workspace_layout, "resolve_selected_workspace_repo", lambda *args: rust)
    admitted = []
    executable = output / "tools/workstreams/review/emulebb-rust/host/bin/emulebb-rust.exe"

    def verify(source, destination):
        admitted.append((source, destination))
        return {"executable": str(executable)}

    monkeypatch.setattr(subject.rust_client, "verified_runtime_stage", verify)
    paths = subject.resolve_paths(rust_repo=rust, registered_stage=True, require_runtime=runtime)
    assert paths.rust_repo == rust
    assert paths.scenario_root == output / "profiles/workstreams/review/emulebb-rust-shared-library-io"
    assert paths.fixture_root == paths.scenario_root / "fixture/library"
    assert paths.runs_root == paths.scenario_root / "runs"
    assert paths.reports_root == output / "reports/workstreams/review/shared-library-io"
    assert paths.staged_executable == (executable if runtime else None)
    assert admitted == ([(rust, output)] if runtime else [])
    assert not output.exists()


def test_registered_runtime_failure_never_uses_operator_stage(tmp_path, monkeypatch):
    root, output = tmp_path / "workspace", tmp_path / "output"
    rust = root / "workspaces/agents/review/emulebb-rust"
    rust.mkdir(parents=True)
    operator = subject.rust_client.staged_executable(output)
    operator.parent.mkdir(parents=True)
    operator.write_bytes(b"operator runtime")
    monkeypatch.setattr(subject, "get_required_emule_workspace_root", lambda: root)
    monkeypatch.setattr(subject, "get_workspace_output_root", lambda: output)
    monkeypatch.setattr(workspace_layout, "resolve_selected_workspace_repo", lambda *args: rust)

    def reject(*args):
        raise RuntimeError("Registered runtime identity mismatch")

    monkeypatch.setattr(subject.rust_client, "verified_runtime_stage", reject)
    with pytest.raises(RuntimeError, match="identity mismatch"):
        subject.resolve_paths(rust_repo=rust, registered_stage=True, require_runtime=True)
    with pytest.raises(RuntimeError, match="--registered-stage"):
        subject.resolve_paths(rust_repo=rust, require_runtime=True)


def test_registered_paths_reject_another_workstreams_source(tmp_path, monkeypatch):
    root, output = tmp_path / "workspace", tmp_path / "output"
    rust = root / "workspaces/agents/other/emulebb-rust"
    monkeypatch.setattr(subject, "get_required_emule_workspace_root", lambda: root)
    monkeypatch.setattr(subject, "get_workspace_output_root", lambda: output)
    monkeypatch.setattr(workspace_layout, "resolve_selected_workspace_repo",
                        lambda *args: root / "workspaces/agents/selected/emulebb-rust")
    with pytest.raises(RuntimeError, match="registered companion"):
        subject.resolve_paths(rust_repo=rust, registered_stage=True)


def test_unselected_paths_preserve_operator_command_defaults(tmp_path, monkeypatch):
    root, output = tmp_path / "workspace", tmp_path / "output"
    (root / "repos/emulebb-rust").mkdir(parents=True)
    monkeypatch.setattr(subject, "get_required_emule_workspace_root", lambda: root)
    monkeypatch.setattr(subject, "get_workspace_output_root", lambda: output)
    paths = subject.resolve_paths()
    assert paths.scenario_root == output / "profiles/emulebb-rust-shared-library-io"
    assert paths.staged_executable == subject.rust_client.staged_executable(output)


def test_lan_startup_profile_seeds_only_local_sqlite_endpoints(tmp_path):
    from dataclasses import replace

    paths = replace(harness_paths(tmp_path), rust_repo=workspace_layout.resolve_selected_workspace_repo(
        Path(__file__).parents[2], "emulebb-rust"))
    own = SimpleNamespace(nick="rust-library-target", rest_port=24660, tcp_port=24662, udp_port=24672)
    peer = SimpleNamespace(tcp_port=24663, udp_port=24673)
    profile = tmp_path / "lan-profile"
    witnesses = frozenset(f"127.0.0.{n}:24674" for n in range(3, 13))
    expected = ["127.0.0.14:24673", *sorted(witnesses)]
    report = subject._configure_lan_startup_profile(
        paths=paths, profile_dir=profile, spec=own, peer_spec=peer, lan_bind_addr="127.0.0.1",
        p2p_bind_ip="127.0.0.2", peer_ip="127.0.0.14", witnesses=witnesses, server_endpoint="127.0.0.13:24661",
        initial_reload=True, shared_root=paths.fixture_root,
    )
    assert report["discovery"]["kad"] == {
        "status": "initialized", "revision": 0, "contactCount": 0,
        "bootstrapEndpointCount": len(expected), "bootstrapEndpoints": expected,
    }
    with sqlite3.connect(profile / subject.rust_metadata.RUST_PROFILE_METADATA_FILE) as connection:
        assert connection.execute(
            "SELECT endpoint FROM kad_bootstrap_endpoints ORDER BY position"
        ).fetchall() == [(endpoint,) for endpoint in expected]
        assert connection.execute(
            "SELECT p.display_path FROM shared_directory_roots r "
            "JOIN shared_directory_root_origins o ON o.root_id=r.id "
            "JOIN local_paths p ON p.id=r.path_id WHERE o.origin='explicit' AND r.enabled=1"
        ).fetchall() == [(str(paths.fixture_root) + subject.os.sep,)]
    _, settings = subject.rust_metadata.read_app_settings(profile / subject.rust_metadata.RUST_PROFILE_METADATA_FILE)
    assert settings["network"]["nickname"] == own.nick
    assert settings["network"]["p2p"]["bindIp"] == "127.0.0.2"
    assert settings["network"]["publicStun"] is False
    assert settings["network"]["autoSeedDiscovery"] is False
    assert "kadEnabled" not in settings.get("network", {})
    assert not (profile / "nodes.dat").exists()


@pytest.mark.parametrize("address", ["0.0.0.0", "192.0.2.1", "localhost", "224.0.0.1"])
def test_lan_startup_rejects_non_private_routes(address):
    with pytest.raises(ValueError):
        subject._require_private_lan_ip(address)


def test_prepare_low_space_fails_before_creating_any_fixture_state(tmp_path, monkeypatch):
    paths = harness_paths(tmp_path)
    monkeypatch.setattr(subject, "physical_disk_inventory", lambda: [])
    monkeypatch.setattr(subject, "target_disk", lambda *args: {"mediaType": "SSD", "mountPath": str(tmp_path)})
    monkeypatch.setattr(subject.shutil, "disk_usage", lambda *args: SimpleNamespace(free=0))
    with pytest.raises(RuntimeError, match="Insufficient fixture space"):
        subject.prepare_fixture(paths, spec=tiny_spec())
    assert not paths.scenario_root.exists()


def test_fixture_space_preflight_only_reserves_remaining_payloads(tmp_path, monkeypatch):
    paths, spec = harness_paths(tmp_path), tiny_spec()
    index, first, size = next(iter(subject.iter_fixture_files(paths.fixture_root, spec)))
    first.parent.mkdir(parents=True)
    first.write_bytes(subject.deterministic_payload(index, size))
    target = {"mountPath": str(tmp_path)}
    required = spec.total_bytes - size + spec.large_size
    monkeypatch.setattr(subject.shutil, "disk_usage", lambda *args: SimpleNamespace(free=required))
    result = subject.fixture_space_preflight(paths, spec, target)
    assert result["remainingPayloadBytes"] == spec.total_bytes - size
    assert result["requiredFreeBytes"] == required


def test_prepare_refuses_unowned_or_invalid_owner_before_writing(tmp_path, monkeypatch):
    paths = harness_paths(tmp_path)
    paths.scenario_root.mkdir(parents=True)
    sentinel = paths.scenario_root / "operator-file"
    sentinel.write_text("preserve", encoding="utf-8")
    monkeypatch.setattr(subject, "physical_disk_inventory", lambda: [])
    monkeypatch.setattr(subject, "target_disk", lambda *args: {"mediaType": "SSD"})
    with pytest.raises(RuntimeError, match="unowned"):
        subject.prepare_fixture(paths, spec=tiny_spec())
    paths.owner_path.write_text('{"schema":"invalid"}', encoding="utf-8")
    with pytest.raises(RuntimeError, match="ownership marker"):
        subject.prepare_fixture(paths, spec=tiny_spec())
    assert sentinel.read_text() == "preserve"
    assert not paths.manifest_path.exists()


@pytest.mark.unit
def test_production_fixture_is_exactly_100k_and_ten_gib_decimal() -> None:
    assert len(subject.API_KEY.encode("utf-8")) >= 32
    assert subject.LIBRARY_FILES_PROBE_PATH == "/library/files?view=shared&limit=1&countTotal=true"
    assert subject.PRODUCTION_SPEC.file_count == 100_000
    assert subject.PRODUCTION_SPEC.total_bytes == 10_485_760_000
    assert len(subject.mutation_indices()) == 1_000
    assert subject.expected_mutation_bytes() == 100 * subject.MIB


@pytest.mark.unit
def test_restart_accepts_validated_cohort_then_requires_full_hydration(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    assert not subject.startup_catalog_cohort_accepted(199, 100_000)
    assert subject.startup_catalog_cohort_accepted(200, 100_000)
    assert subject.startup_catalog_cohort_accepted(100_000, 100_000)
    assert not subject.startup_catalog_cohort_accepted(100_001, 100_000)

    totals = iter((200, 2_248, 100_000))
    client = SimpleNamespace(request=lambda *_args, **_kwargs: {"data": [], "meta": {"total": next(totals)}})
    process = SimpleNamespace(poll=lambda: None)
    monkeypatch.setattr(subject.time, "sleep", lambda _seconds: None)
    hydrated = subject.wait_for_shared_catalog_hydration(
        client=client,
        process=process,
        expected=100_000,
        timeout_seconds=1,
        poll_seconds=0,
    )
    assert hydrated["sharedFilesTotal"] == 100_000


@pytest.mark.unit
def test_production_fixture_reserves_exactly_one_long_path_group() -> None:
    first_long = subject.relative_file_for_index(99_000)
    assert len(str(subject.relative_file_for_index(98_999))) < 300
    assert len(str(first_long)) >= 300
    assert len(str(subject.relative_file_for_index(99_999))) >= 300
    assert max(len(part) for part in first_long.parts) <= 60
    assert (
        sum(
            len(str(subject.relative_file_for_index(index))) >= 300
            for index in range(subject.PRODUCTION_SPEC.file_count)
        )
        == 1_000
    )


@pytest.mark.unit
def test_fixture_manifest_describes_native_lengths_and_unicode_cohort() -> None:
    manifest = subject.fixture_manifest(
        subject.PRODUCTION_SPEC, status="planned", disk_number=4
    )

    assert manifest["fileCount"] == 100_000
    assert manifest["longPaths"]["nativeLengthUnit"] == storage.native_length_unit()
    assert manifest["unicodeCohort"]["fileCount"] == 16
    assert manifest["unicodeCohort"]["longUnicodePathCount"] == 4


@pytest.mark.unit
def test_lan_startup_acceptance_requires_publication_during_partial_scan() -> None:
    observation = {
        "progress": {
            "running": True,
            "scannedCount": 100_000,
            "plannedHashCount": 99_800,
            "hashedCount": 4_096,
        },
        "sharedFilesTotal": 200,
        "ed2kConnected": True,
        "ed2kPublish": {"publishedEntries": 200},
        "serverTargetPublicationCount": 200,
        "targetKad": {"connected": True, "contactCount": 1},
        "seedKad": {"connected": True, "contactCount": 1},
        "kadPublish": {
            "phase": "publishing",
            "running": True,
            "keywordAttempted": 1,
            "sourceAttempted": 1,
        },
    }

    accepted = subject.lan_startup_overlap_acceptance(
        observation, expected_file_count=100_000
    )

    assert accepted["ok"] is True
    observation["progress"]["running"] = False
    assert (
        subject.lan_startup_overlap_acceptance(
            observation, expected_file_count=100_000
        )["ok"]
        is False
    )


@pytest.mark.unit
def test_shared_library_lanes_leave_canonical_server_builds_to_workspace_tooling() -> None:
    source = Path(subject.__file__).read_text(encoding="utf-8")

    assert 'else paths.workspace_root / "repos" / "ed2k-server"' not in source
    assert source.count(
        "repo_override=str(server_repo) if server_repo is not None else None"
    ) == 2


@pytest.mark.unit
def test_offerfiles_scale_cancellation_requires_quiescent_clean_shutdown() -> None:
    before = {
        "requested": 0,
        "sessions": 0,
        "batches": 0,
        "records": 0,
        "oversized": 0,
        "conn_waits": 0,
        "conn_wait_ms": 0,
        "global_waits": 0,
        "global_wait_ms": 0,
        "global_wait_max_ms": 0,
        "global_waiting_now": 0,
    }
    stopped = before | {
        "requested": 1,
        "sessions": 1,
        "batches": 3,
        "records": 600,
    }

    accepted = subject.offerfiles_scale_cancellation_acceptance(
        before=before,
        after_shutdown=stopped,
        after_settle=dict(stopped),
        shutdown={"method": "rest", "exitCode": 0},
        client_absent=True,
    )

    assert accepted["ok"] is True
    assert accepted["delta"]["records"] == 600
    assert accepted["checks"]["oneAdvertisedSession"] is True
    assert accepted["checks"]["sessionCounterSettled"] is True
    moving = dict(stopped)
    moving["records"] = 800
    assert (
        subject.offerfiles_scale_cancellation_acceptance(
            before=before,
            after_shutdown=stopped,
            after_settle=moving,
            shutdown={"method": "rest", "exitCode": 0},
            client_absent=True,
        )["ok"]
        is False
    )


@pytest.mark.unit
def test_offerfiles_scale_observes_page_boundary_and_tail_with_bounded_reads(monkeypatch):
    views = []
    client = SimpleNamespace(request=lambda method, path: {"meta": {"total": 100_000}})

    def pages(fetch, **options):
        assert options["sort"] == "displayName" and options["count_total"]
        views.append(options["view"])
        fetch("/library/files")
        if options.get("order") == "desc":
            assert options["limit"] == 1
            yield {"hash": f"{99999:032X}", "sizeBytes": 100999}
            return
        assert options["limit"] == 200
        for i in range(201):
            yield {"hash": f"{i:032X}", "sizeBytes": 1000 + i}
        raise AssertionError("The independent samples should not traverse the whole library")

    monkeypatch.setattr(subject.rust_rest_contract, "iter_library_files", pages)
    samples = subject.offerfiles_scale_samples(client, 100_000)
    settled = subject.offerfiles_scale_samples(client, 100_000, settled=True)
    assert views == ["allKnown", "allKnown", "shared", "shared"]
    with pytest.raises(RuntimeError, match="total"):
        subject.offerfiles_scale_samples(SimpleNamespace(request=lambda *_: {"meta": {"total": 400}}), 100_000)
    assert [row["libraryPosition"] for row in samples] == [1, 200, 201, 100000]
    assert [row["sizeBytes"] for row in samples] == [1000, 1199, 1200, 100999]

    calls = []

    def observe(file_hash, size):
        assert (int(file_hash, 16) + 1000) == size
        calls.append(size)
        indexed = size == 1200 if len(calls) <= 4 else size != 1200
        return {"indexed": indexed, "sources": 1, "search_sources": int(indexed),
                "observer_login": {"id_kind": "low-id"}, "search_source": None}

    clock = iter([10.75, 13.0, 13.1, 13.2])
    monkeypatch.setattr(subject.time, "monotonic", lambda: next(clock))
    reader = SimpleNamespace(observe=observe)
    for published in (200, 10_000, 100_000):
        subject.observe_offerfiles_scale_samples(
            samples, reader, started=10.0, published=published, final=published == 100_000,
        )
    assert calls == [1000, 1199, 1200, 100999, 1000, 1199, 100999, 1000, 1199, 1200, 100999]
    assert samples[2]["firstIndexedSeconds"] == 0.75 and samples[2]["publishedAtPoll"] == 200
    assert samples[2]["indexed"] is False and samples[2]["searchSources"] == 0
    assert samples[-1]["firstIndexedSeconds"] == 3.2 and samples[-1]["publishedAtPoll"] == 10_000

    subject.verify_offerfiles_scale_positions(samples, settled)
    settled[-1]["hash"] = "f" * 32
    with pytest.raises(RuntimeError, match="positions"):
        subject.verify_offerfiles_scale_positions(samples, settled)


@pytest.mark.unit
@pytest.mark.parametrize("count", [0, 200, 201])
def test_offerfiles_scale_rejects_incomplete_and_duplicate_samples(monkeypatch, count):
    def pages(fetch, **options):
        for i in range(count):
            yield {"hash": f"{i:032X}", "sizeBytes": i}

    monkeypatch.setattr(subject.rust_rest_contract, "iter_library_files", pages)
    with pytest.raises(RuntimeError, match="samples"):
        subject.offerfiles_scale_samples(SimpleNamespace(), 100_000)


@pytest.mark.unit
def test_offerfiles_scale_completion_requires_full_paced_reconnect() -> None:
    before = {
        "requested": 1,
        "sessions": 0,
        "batches": 3,
        "records": 600,
        "oversized": 0,
        "conn_waits": 0,
        "conn_wait_ms": 0,
        "global_waits": 0,
        "global_wait_ms": 0,
        "global_wait_max_ms": 0,
        "global_waiting_now": 0,
    }
    after = before | {
        "requested": 2,
        "sessions": 1,
        "batches": 503,
        "records": 100_600,
    }
    client_evidence = {
        "mode": "negotiatedV1",
        "batchMax": 200,
        "minIntervalMs": 500,
        "publishedEntries": 100_000,
        "pendingEntries": 0,
        "sessionPumpActive": False,
        "serverSharedFiles": 100_000,
    }
    process_summary = {
        "peakWorkingSetBytes": 256 * 1024 * 1024,
        "peakPrivateBytes": 300 * 1024 * 1024,
    }

    accepted = subject.offerfiles_scale_completion_acceptance(
        before=before,
        after=after,
        elapsed_seconds=249.5,
        client_evidence=client_evidence,
        process_summary=process_summary,
    )

    assert accepted["ok"] is True
    assert accepted["expectedBatches"] == 500
    assert accepted["minimumElapsedSeconds"] == 249.5
    after["batches"] = 507
    assert (
        subject.offerfiles_scale_completion_acceptance(
            before=before,
            after=after,
            elapsed_seconds=253.0,
            client_evidence=client_evidence,
            process_summary=process_summary,
        )["ok"]
        is True
    )
    too_fast = subject.offerfiles_scale_completion_acceptance(
        before=before,
        after=after,
        elapsed_seconds=200.0,
        client_evidence=client_evidence,
        process_summary=process_summary,
    )
    assert too_fast["ok"] is False
    assert too_fast["checks"]["minimumPacingElapsed"] is False


@pytest.mark.unit
def test_offerfiles_client_evidence_uses_nested_server_status() -> None:
    evidence = subject.offerfiles_client_evidence(
        {
            "servers": {
                "currentServer": {
                    "offerFilesMode": "negotiatedV1",
                    "offerFilesBatchMax": 200,
                    "offerFilesMinIntervalMs": 500,
                    "offerFilesPublishedEntries": 100_000,
                    "offerFilesPendingEntries": 0,
                }
            }
        },
        {
            "ed2kPublish": {
                "publishedEntries": 92_888,
                "pendingEntries": 7_112,
                "sessionPumpActive": True,
            }
        },
        server_shared_files=100_000,
    )

    assert evidence == {
        "mode": "negotiatedV1",
        "batchMax": 200,
        "minIntervalMs": 500,
        "publishedEntries": 100_000,
        "pendingEntries": 0,
        "sessionPumpActive": False,
        "serverSharedFiles": 100_000,
    }


@pytest.mark.unit
def test_offer_v1_counters_reject_missing_server_shape() -> None:
    with pytest.raises(RuntimeError, match="offer_v1"):
        subject.offer_v1_counters({"data": {}})


@pytest.mark.unit
def test_offerfiles_server_stats_uses_policy_and_counter_endpoint(monkeypatch) -> None:
    calls = []

    def fake_admin_request(base_url, api_key, path, *, timeout_seconds):
        calls.append((base_url, api_key, path, timeout_seconds))
        return {"data": {"offer_v1": {}}}

    monkeypatch.setattr(subject.ed2k_harness, "admin_request", fake_admin_request)

    result = subject.read_offerfiles_server_stats("http://127.0.0.1:8080")

    assert result == {"data": {"offer_v1": {}}}
    assert calls == [
        ("http://127.0.0.1:8080", subject.API_KEY, "/api/stats", 5.0)
    ]


@pytest.mark.unit
def test_offerfiles_campaign_uses_launcher_selected_server_endpoint(monkeypatch) -> None:
    server = SimpleNamespace(ed2k_host="172.20.0.2", ed2k_port=4661)
    route_calls = []

    def fake_resolve_route_bind_ip(host, port):
        route_calls.append((host, port))
        return "172.20.0.1"

    monkeypatch.setattr(subject.ed2k_harness, "resolve_route_bind_ip", fake_resolve_route_bind_ip)

    assert subject.launched_server_endpoint(server) == "172.20.0.2:4661"
    assert subject.launched_client_bind_address(server) == "172.20.0.1"
    assert route_calls == [("172.20.0.2", 4661)]

    forwarded = SimpleNamespace(ed2k_host="127.0.0.1", ed2k_port=4661)
    assert subject.launched_client_bind_address(forwarded) == "127.0.0.1"
    assert route_calls == [("172.20.0.2", 4661)]


@pytest.mark.unit
def test_offerfiles_scale_parser_uses_retained_campaign_defaults() -> None:
    args = subject.build_parser().parse_args(
        ["offerfiles-scale", "--lan-bind-addr", "192.0.2.10"]
    )

    assert args.timeout_seconds == 3 * 60 * 60
    assert args.poll_seconds == 0.25
    assert args.cancel_after_batches == 3
    assert args.settle_seconds == 2.0
    assert args.resume_run_id is None


@pytest.mark.unit
def test_offerfiles_scale_resume_requires_accepted_cold_scan(tmp_path: Path) -> None:
    paths = harness_paths(tmp_path)
    run_id = "20261021T204449Z-15648"
    run_root = paths.runs_root / f"offerfiles-scale-{run_id}"
    profile_dir = run_root / "profile"
    profile_dir.mkdir(parents=True)
    (profile_dir / subject.rust_metadata.RUST_PROFILE_METADATA_FILE).write_bytes(b"db")
    paths.reports_root.mkdir(parents=True)
    report_path = paths.reports_root / f"rust-offerfiles-scale-{run_id}.json"
    report_path.write_text(
        json.dumps(
            {
                "schema": subject.OFFERFILES_SCALE_REPORT_SCHEMA,
                "runId": run_id,
                "status": "failed",
                "startedAtUtc": "2026-10-21T20:44:49Z",
                "finishedAtUtc": "2026-10-21T21:32:43Z",
                "error": {"type": "TimeoutError"},
                "offlineScan": {"acceptance": {"ok": True}},
                "offlineShutdown": {"method": "rest", "exitCode": 0},
            }
        ),
        encoding="utf-8",
    )

    resolved = subject.load_offerfiles_scale_resume(paths, run_id)

    assert resolved[0].parent == run_root
    assert resolved[1:3] == (profile_dir, report_path)
    previous = resolved[0] / "previous-report.json"
    assert json.loads(previous.read_text(encoding="utf-8")) == json.loads(report_path.read_text(encoding="utf-8"))
    resumed = resolved[3]
    assert resumed["attemptDirectory"] == resolved[0].name
    assert resumed["status"] == "running"
    assert resumed["resumeCount"] == 1
    assert resumed["attempts"][0]["status"] == "failed"
    assert "error" not in resumed

    report_path.write_text(
        json.dumps(
            {
                "schema": subject.OFFERFILES_SCALE_REPORT_SCHEMA,
                "runId": run_id,
                "offlineScan": {"acceptance": {"ok": False}},
                "offlineShutdown": {"method": "rest", "exitCode": 0},
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(RuntimeError, match="cold-scan checkpoint"):
        subject.load_offerfiles_scale_resume(paths, run_id)


@pytest.mark.unit
def test_offerfiles_scale_policy_requires_enabled_100k_envelope() -> None:
    accepted = subject._offerfiles_scale_policy_acceptance(
        {
            "data": {
                "offerfiles_v1": True,
                "offerfiles_v1_error": None,
                "offerfiles_v1_policy": "200 files per batch",
                "soft_limit_files": 100_000,
                "hard_limit_files": 200_000,
            }
        },
        expected_files=100_000,
    )

    assert accepted["ok"] is True
    rejected = subject._offerfiles_scale_policy_acceptance(
        {
            "data": {
                "offerfiles_v1": False,
                "offerfiles_v1_error": None,
                "soft_limit_files": 5_000,
                "hard_limit_files": 200_000,
            }
        },
        expected_files=100_000,
    )
    assert rejected["ok"] is False


@pytest.mark.unit
def test_watcher_cohort_is_exactly_one_percent_with_balanced_path_classes() -> None:
    summary = subject.fixture.watcher_cohort_summary()
    paths = [
        subject.fixture.watcher_relative_file(index)
        for index in range(subject.fixture.WATCHER_FILE_COUNT)
    ]
    sizes = [
        subject.fixture.watcher_size_for_index(index)
        for index in range(subject.fixture.WATCHER_FILE_COUNT)
    ]
    assert summary == {
        "fileCount": 1_000,
        "totalBytes": 100 * subject.MIB,
        "normalPathFileCount": 500,
        "longPathFileCount": 500,
    }
    assert sum(size == 16 * 1024 for size in sizes) == 800
    assert sum(size == 256 * 1024 for size in sizes) == 150
    assert sum(size == subject.MIB for size in sizes) == 50
    assert sum(len(str(path)) >= 300 for path in paths) == 500


@pytest.mark.unit
def test_index_mapping_is_stable_across_tree_and_size_tiers() -> None:
    spec = tiny_spec()
    assert subject.relative_file_for_index(0, spec) == Path(
        "group-000/leaf-000/file-000000.bin"
    )
    assert subject.relative_file_for_index(7, spec) == Path(
        "group-001/leaf-001/file-000007.bin"
    )
    assert [subject.file_size_for_index(index, spec) for index in range(8)] == [
        8,
        8,
        8,
        8,
        16,
        16,
        32,
        32,
    ]


@pytest.mark.unit
def test_prepare_fixture_is_resumable_and_validates_without_deleting(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    spec = tiny_spec()
    paths = harness_paths(tmp_path)
    monkeypatch.setattr(
        subject,
        "physical_disk_inventory",
        lambda: [{"diskNumber": 6, "mediaType": "SSD"}],
    )
    monkeypatch.setattr(
        subject,
        "target_disk",
        lambda _paths, _inventory: {
            "diskNumber": 6,
            "mediaType": "SSD",
            "busType": "NVMe",
            "friendlyName": "test",
        },
    )
    first = subject.prepare_fixture(paths, spec=spec)
    second = subject.prepare_fixture(paths, spec=spec)
    assert first["createdCount"] == 8
    assert second["createdCount"] == 0
    assert second["reusedCount"] == 8
    validation = subject.validate_fixture(paths.fixture_root, spec)
    assert validation["ok"] is True
    assert validation["pathLengthUnit"] == storage.native_length_unit()
    assert validation["unicodePathFileCount"] == 0
    assert validation["nameCapabilities"]["caseCollisionDisposition"] in {
        "supported",
        "skipped-native-alias",
    }
    assert str(tmp_path) not in json.dumps(validation, ensure_ascii=False)
    manifest = json.loads(paths.manifest_path.read_text(encoding="utf-8"))
    assert manifest["status"] == "prepared"

    subject.mutate_fixture(paths.fixture_root, spec)
    subject.update_fixture_generation(paths, "mutation-v2")
    resumed = subject.prepare_fixture(paths, spec=spec)
    assert resumed["contentGeneration"] == "mutation-v2"
    restored = subject.restore_fixture_baseline(paths.fixture_root, spec)
    subject.update_fixture_generation(paths, "base-v2")
    assert restored["totalBytes"] == spec.total_bytes
    assert (
        json.loads(paths.manifest_path.read_text(encoding="utf-8"))["contentGeneration"]
        == "base-v2"
    )


@pytest.mark.unit
def test_cleanup_requires_exact_owned_target(tmp_path: Path) -> None:
    paths = harness_paths(tmp_path)
    paths.scenario_root.mkdir(parents=True)
    subject.write_json(paths.owner_path, {"schema": subject.OWNER_SCHEMA})
    with pytest.raises(RuntimeError, match="confirm"):
        subject.cleanup(paths, confirmed=False)
    result = subject.cleanup(paths, confirmed=True)
    assert result["status"] == "removed"
    assert not paths.scenario_root.exists()


@pytest.mark.unit
def test_v1_fixture_manifest_requires_explicit_cleanup(tmp_path: Path) -> None:
    paths = harness_paths(tmp_path)
    paths.scenario_root.mkdir(parents=True)
    subject.write_json(paths.owner_path, {"schema": subject.OWNER_SCHEMA})
    subject.write_json(
        paths.manifest_path,
        {"schema": "emulebb.rust-shared-library-fixture.v1", "status": "prepared"},
    )
    with pytest.raises(RuntimeError, match="not v2"):
        subject.load_prepared_manifest(paths)


@pytest.mark.unit
def test_phase_acceptance_checks_serial_io_and_exact_counters() -> None:
    phase = {
        "sharedFilesTotal": 8,
        "maxPerDiskActiveCount": 1,
        "progress": {
            "scannedCount": 8,
            "plannedHashCount": 2,
            "hashedCount": 2,
            "failedHashCount": 0,
            "statFailedCount": 0,
            "skippedFailedCount": 0,
            "skippedIntakeCount": 0,
            "reusedCount": 6,
            "plannedReadBytes": 64,
            "completedReadBytes": 64,
            "diskCount": 1,
            "changedCount": 2,
        },
    }
    result = subject.phase_acceptance(
        phase,
        {
            "sharedFilesTotal": 8,
            "scannedCount": 8,
            "plannedHashCount": 2,
            "hashedCount": 2,
            "reusedCount": 6,
            "plannedReadBytes": 64,
            "diskCount": 1,
            "changedCount": 2,
        },
    )
    assert result["ok"] is True


@pytest.mark.unit
def test_windows_verbatim_path_handles_drive_unc_and_existing_prefix() -> None:
    assert storage.windows_verbatim_path(r"C:\fixture\library") == (
        r"\\?\C:\fixture\library"
    )
    assert storage.windows_verbatim_path(r"\\server\share\library") == (
        r"\\?\UNC\server\share\library"
    )
    assert storage.windows_verbatim_path(r"\\?\C:\fixture") == r"\\?\C:\fixture"


@pytest.mark.unit
def test_long_path_adapter_reads_walks_and_removes(tmp_path: Path) -> None:
    root = tmp_path / "owned"
    path = (
        root.joinpath(*(f"segment-{index}-" + "x" * 52 for index in range(5)))
        / "file.bin"
    )
    assert storage.absolute_path_length(path) > 260
    subject.fixture.write_payload(path, b"synthetic")
    assert storage.is_file(path)
    assert storage.stat(path).st_size == len(b"synthetic")
    walked = [
        directory / name for directory, _, files in storage.walk(root) for name in files
    ]
    assert walked == [path]
    storage.remove_tree(root)
    assert not storage.is_directory(root)


@pytest.mark.unit
def test_linux_lsblk_parser_maps_children_to_one_physical_disk() -> None:
    rows = storage.parse_linux_lsblk(
        {
            "blockdevices": [
                {
                    "name": "/dev/nvme0n1",
                    "kname": "nvme0n1",
                    "path": "/dev/nvme0n1",
                    "type": "disk",
                    "size": 2_000_000,
                    "model": "Synthetic SSD",
                    "rota": False,
                    "tran": "nvme",
                    "children": [
                        {
                            "name": "/dev/nvme0n1p1",
                            "kname": "nvme0n1p1",
                            "path": "/dev/nvme0n1p1",
                            "type": "part",
                        }
                    ],
                }
            ]
        }
    )
    assert len(rows) == 1
    assert rows[0]["mediaType"] == "SSD"
    assert rows[0]["counterKey"] == "nvme0n1"
    assert "/dev/nvme0n1p1" in rows[0]["devicePaths"]


@pytest.mark.unit
@pytest.mark.parametrize("mode", ["direct", "loss", "new-loss", "persistent-loss", "continuous-loss", "scan-failure"])
def test_watcher_recovery_requires_new_loss_before_another_acknowledgment(monkeypatch, tmp_path, mode):
    import itertools

    clock = itertools.count(step=0.01)
    monkeypatch.setattr(subject.time, "monotonic", lambda: next(clock))
    monkeypatch.setattr(subject.time, "sleep", lambda _: None)
    monkeypatch.setattr(subject, "disk_io_snapshot", lambda _: {})
    monkeypatch.setattr(subject, "profile_storage_snapshot", lambda _: {})
    monkeypatch.setattr(subject, "storage_acceptance", lambda *_args, **_kwargs: {})
    monkeypatch.setattr(subject, "_watcher_database_rows", lambda _: {})
    state = {"mutated": False, "scans": 0}
    monkeypatch.setattr(subject, "_watcher_loss_revision", lambda *_args:
                        100 + (state["scans"] if mode in ("new-loss", "continuous-loss") else 0))

    def request(method, path, payload=None, **_kwargs):
        if method == "POST":
            assert path == "/library/scan" and payload == {}
            state["scans"] += 1
            if mode == "scan-failure":
                raise RuntimeError("synthetic scan failure")
            return {}
        if path == "/library/roots/1":
            lost = state["mutated"] and mode != "direct"
            if state["scans"] and mode not in ("persistent-loss", "continuous-loss"):
                lost = mode == "new-loss" and state["scans"] == 1
            return {"watchEnabled": True, "scanRequired": lost}
        assert path == subject.LIBRARY_FILES_PROBE_PATH
        return {"data": [], "meta": {"total": 0}}

    def recover(**kwargs):
        kwargs["action"]()
        return {"progress": {"running": False, "pending": False}}

    monkeypatch.setattr(subject, "run_dynamic_reload_phase", recover)
    def mutate():
        state["mutated"] = True
        return {"fileCount": 0, "totalBytes": 0}

    def run():
        return subject.run_watcher_phase(
            label="watcherProbe", watch_root_id="1", action=mutate,
            expected_paths={}, expected_catalog_total=0,
            client=SimpleNamespace(request=request), process=SimpleNamespace(poll=lambda: None),
            sampler=SimpleNamespace(samples=[], maybe_sample=lambda **_kwargs: None, summary=lambda _: {}),
            profile_dir=tmp_path, disk_counter_key=None, timeout_seconds=0.3, poll_seconds=0,
        )

    if mode == "scan-failure":
        with pytest.raises(RuntimeError, match="synthetic scan failure"):
            run()
    elif mode in ("persistent-loss", "continuous-loss"):
        with pytest.raises(subject.WatcherConvergenceError) as failure:
            run()
        assert failure.value.phase_report["acceptance"]["checks"]["rootScanAcknowledged"] is False
        assert failure.value.phase_report["watchRecovery"]["failure"] == (
            "scanDidNotAcknowledgeObservedLoss" if mode == "persistent-loss"
            else "newLossAfterAcknowledgmentBudget"
        )
    else:
        report, hashes = run()
        assert report["acceptance"]["ok"] is True and hashes == {}
        assert report["watchRecovery"]["scanRequiredObserved"] is (mode != "direct")
        assert report["watchRecovery"]["scanRequiredAfter"] is False
        assert [row["observedLossRevision"] for row in report["watchRecovery"]["scans"]] == (
            [] if mode == "direct" else [100, 101] if mode == "new-loss" else [100]
        )
    assert state["scans"] == (2 if mode in ("new-loss", "continuous-loss") else int(mode != "direct"))


@pytest.mark.unit
def test_watcher_evidence_is_exact_and_does_not_publish_paths(tmp_path: Path) -> None:
    normal = subject._normalized_path_key(tmp_path / "watch-probe-0000.bin")
    long = subject._normalized_path_key(tmp_path / "watch-probe-0500.bin")
    expected = {
        normal: {"sizeBytes": 16, "pathClass": "normal"},
        long: {"sizeBytes": 32, "pathClass": "long"},
    }
    rows = {
        normal: {
            "hash": "a" * 32,
            "sizeBytes": 16,
            "completed": 1,
            "md4Acquired": 1,
            "aichAcquired": 1,
            "aichRootBytes": 20,
            "sourceFingerprintBytes": 47,
        },
        long: {
            "hash": "b" * 32,
            "sizeBytes": 32,
            "completed": 1,
            "md4Acquired": 1,
            "aichAcquired": 1,
            "aichRootBytes": 20,
            "sourceFingerprintBytes": 47,
        },
    }
    evidence, ok = subject._watcher_row_evidence(rows, expected)
    assert ok is True
    assert evidence["normalPathCount"] == 1
    assert evidence["longPathCount"] == 1
    assert str(tmp_path) not in json.dumps(evidence)


@pytest.mark.unit
def test_watcher_rest_sample_reads_separate_cached_locations(tmp_path: Path) -> None:
    path = tmp_path / "watch-probe-0000.bin"
    key = subject._normalized_path_key(path)
    rows = {key: {"hash": "a" * 32, "sizeBytes": 16}}
    expected = {key: {"sizeBytes": 16, "pathClass": "normal"}}

    class FakeClient:
        def request(
            self, method: str, route: str, **_kwargs: object
        ) -> dict[str, object]:
            assert method == "GET"
            if route == f"/library/files/{'a' * 32}":
                return {"hash": "a" * 32, "sizeBytes": 16}
            assert route == f"/library/files/{'a' * 32}/locations?limit=200"
            return {
                "data": [{"path": str(path), "present": True}],
                "meta": {"hasMore": False, "nextCursor": None},
            }

    sample = subject._sample_watcher_rest(FakeClient(), rows, expected)
    assert sample["sampleCount"] == 1
    assert sample["failureCount"] == 0


@pytest.mark.unit
def test_watcher_database_query_returns_only_active_probe_rows(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    profile = tmp_path / "profile"
    database = profile / subject.rust_metadata.RUST_PROFILE_METADATA_FILE
    rust_repo = workspace_layout.resolve_selected_workspace_repo(Path(__file__).parents[2], "emulebb-rust")
    subject.rust_metadata.create_metadata_db(rust_repo, database)
    for hash_value, name in (("11", "watch-probe-0000.bin"), ("33", "watch-probe-0001.bin")):
        subject.rust_metadata.seed_indexed_file(database, ed2k_hash=hash_value * 16,
            name=name, size_bytes=16, origin="local_share")
    with sqlite3.connect(database) as connection:
        connection.execute("PRAGMA foreign_keys=ON")
        root_path = subject.rust_metadata._upsert_local_path(connection, str(tmp_path), 0)
        root = connection.execute("INSERT INTO shared_directory_roots(path_id,created_at_s) VALUES(?,0)", (root_path,)).lastrowid
        connection.execute("INSERT INTO shared_directory_root_origins VALUES(?,'explicit',0,1,1)", (root,))
        for hash_value, name, removed in (("11", "watch-probe-0000.bin", None), ("33", "watch-probe-0001.bin", 123)):
            known = connection.execute("SELECT id FROM known_files WHERE ed2k_hash=?", (bytes.fromhex(hash_value * 16),)).fetchone()[0]
            path_id = subject.rust_metadata._upsert_local_path(connection, str(tmp_path / name), 0)
            connection.execute("UPDATE known_files SET aich_root=?,aich_root_origin='local_computed' WHERE id=?", (bytes.fromhex("22" * 20), known))
            connection.execute("INSERT INTO verified_local_content(known_file_id,display_name,part_size_bytes,part_count,aich_root_verified) VALUES(?,?,16,1,1)", (known, name))
            connection.execute("INSERT INTO verified_local_md4_hashes VALUES(?,0,?)", (known, bytes(16)))
            connection.execute("INSERT INTO verified_local_aich_hashes VALUES(?,0,?)", (known, bytes(20)))
            connection.execute("INSERT INTO local_file_instances(path_id,known_file_id,size_bytes,native_identity,verified_fingerprint,verified_at_s) VALUES(?,?,16,?,?,0)", (path_id, known, b"identity" + bytes([known]), bytes(47)))
            connection.execute("INSERT INTO shared_file_memberships(root_id,path_id,known_file_id,relative_path,first_seen_at_s,last_seen_at_s,removed_at_s) VALUES(?,?,?,?,0,0,?)", (root, path_id, known, name, removed))
        parent_path = subject.rust_metadata._upsert_local_path(connection, str(tmp_path.parent), 0)
        parent_root = connection.execute("INSERT INTO shared_directory_roots(path_id,created_at_s) VALUES(?,0)", (parent_path,)).lastrowid
        connection.execute("INSERT INTO shared_directory_root_origins VALUES(?,'explicit',0,1,1)", (parent_root,))
        path_id, known = connection.execute(
            "SELECT path_id,known_file_id FROM local_file_instances JOIN known_files ON known_files.id=known_file_id WHERE ed2k_hash=?",
            (bytes.fromhex("11" * 16),),
        ).fetchone()
        connection.execute("INSERT INTO shared_file_memberships(root_id,path_id,known_file_id,relative_path,first_seen_at_s,last_seen_at_s) VALUES(?,?,?,?,0,0)",
                           (parent_root, path_id, known, f"{tmp_path.name}/watch-probe-0000.bin"))
        plan = connection.execute("EXPLAIN QUERY PLAN " + subject.ACTIVE_LOCAL_SOURCES_SQL).fetchall()
        assert not any("TEMP B-TREE" in str(row[3]) for row in plan)
        connection.execute("UPDATE shared_directory_roots SET watch_loss_revision=9 WHERE id=?", (root,))
    connection.close()
    connect = sqlite3.connect
    readers = []

    def track_reader(*args, **kwargs):
        reader = connect(*args, **kwargs)
        readers.append(reader)
        return reader

    monkeypatch.setattr(subject.sqlite3, "connect", track_reader)
    assert subject._watcher_loss_revision(profile, str(root)) == 9
    with pytest.raises(RuntimeError, match="no longer exists"):
        subject._watcher_loss_revision(profile, str(parent_root + 1))
    rows = subject._watcher_database_rows(profile)
    assert len(rows) == 1
    assert next(iter(rows.values()))["hash"] == "11" * 16
    assert next(iter(rows.values()))["md4Acquired"] == 1
    assert next(iter(rows.values()))["aichAcquired"] == 1
    snapshot = subject.profile_storage_snapshot(profile)
    assert snapshot["rowCounts"]["activeShareSources"] == 1
    assert snapshot["rowCounts"]["activeShareBytes"] == 16
    assert snapshot["rowCounts"]["invalidActiveShareIntegrity"] == 0
    monkeypatch.setattr(subject, "ACTIVE_LOCAL_SOURCES_SQL", "SELECT * FROM missing_source")
    for read in (subject._watcher_database_rows, subject.profile_storage_snapshot):
        with pytest.raises(sqlite3.OperationalError):
            read(profile)
    assert len(readers) == 6
    for reader in readers:
        with pytest.raises(sqlite3.ProgrammingError, match="closed"):
            reader.execute("SELECT 1")


@pytest.mark.unit
def test_storage_snapshot_distinguishes_verified_shares_and_download_jobs(tmp_path: Path) -> None:
    profile = tmp_path / "profile"
    database = profile / subject.rust_metadata.RUST_PROFILE_METADATA_FILE
    rust_repo = workspace_layout.resolve_selected_workspace_repo(Path(__file__).parents[2], "emulebb-rust")
    subject.rust_metadata.create_metadata_db(rust_repo, database)
    subject.rust_metadata.seed_retained_download_scale(database, count=1000)
    subject.rust_metadata.seed_indexed_file(database, ed2k_hash="ff" * 16,
        name="unverified.bin", size_bytes=16, origin="local_share")
    snapshot = subject.profile_storage_snapshot(profile)
    counts = snapshot["rowCounts"]
    assert counts["knownFiles"] == 1001
    assert counts["verifiedContentRows"] == 0
    assert counts["activeShareSources"] == 0
    assert counts["activeShareBytes"] == 0
    assert {key: counts[key] for key in subject.RETAINED_DOWNLOAD_EXPECTED} == {
        "downloadJobs": 1000, "unfinishedDownloads": 10, "completedDownloads": 990,
        "startedDownloads": 1, "stoppedDownloads": 9,
    }
    assert all(subject.storage_acceptance(snapshot, expected_active=0, expected_bytes=0,
        expected_minimum_long=0, expected_known=1001).values())
    assert not subject.storage_acceptance(snapshot, expected_active=0, expected_bytes=0,
        expected_minimum_long=0, expected_known=1000)["databaseKnownFiles"]


@pytest.mark.unit
def test_watcher_log_summary_reports_empty_logs_without_faking_registration(
    tmp_path: Path,
) -> None:
    empty = tmp_path / "empty.log"
    empty.write_bytes(b"")
    summary = subject.watcher_log_summary([empty])
    assert summary["logByteCount"] == 0
    assert summary["nonEmptyLogCount"] == 0
    assert summary["watcherRegistrations"] == 0
    assert summary["reloadFinalization"]["lastEvent"] is None


@pytest.mark.unit
def test_log_summary_keeps_finalization_stage_without_exposing_log_text(tmp_path: Path) -> None:
    log = tmp_path / "initial.log"
    log.write_text("\n".join((
        "INFO watching shared directory for auto-pickup path=private-path",
        "INFO shared-directory reload committing root memberships",
        "INFO shared-directory reload committed root memberships",
        "INFO shared-directory reload rebuilding complete catalog",
        "unrelated private-path event",
    )), encoding="utf-8")
    summary = subject.watcher_log_summary([tmp_path / "absent.log", log])
    assert summary["watcherRegistrations"] == 1
    assert summary["reloadFinalization"] == {
        "rootCommitStarted": 1, "rootCommitFinished": 1,
        "catalogRebuildStarted": 1, "reloadFinished": 0,
        "lastEvent": "catalogRebuildStarted",
    }
    assert "private-path" not in json.dumps(summary)
    with log.open("a", encoding="utf-8") as stream:
        stream.write("\nINFO shared-directory reload completed\n")
    completed = subject.watcher_log_summary([log])["reloadFinalization"]
    assert completed["reloadFinished"] == 1
    assert completed["lastEvent"] == "reloadFinished"


@pytest.mark.unit
def test_storage_target_report_fingerprints_local_roots(tmp_path: Path) -> None:
    target = storage.StorageTarget(
        role="ssdBaseline",
        root=tmp_path / "private-library",
        disk_number=6,
        counter_key="physicaldrive6",
        media_type="SSD",
        bus_type="NVMe",
        friendly_name="Synthetic SSD",
        mount_path=tmp_path,
        expected_file_count=100_000,
        expected_bytes=10_485_760_000,
    )
    report = target.sanitized(subject.path_fingerprint)
    assert str(tmp_path) not in json.dumps(report)
    assert report["expectedFileCount"] == 100_000


@pytest.mark.unit
def test_parser_exposes_independent_watcher_timing() -> None:
    args = subject.build_parser().parse_args(["run"])
    assert args.watcher_timeout_seconds == 600
    assert args.watcher_poll_seconds == 0.5


@pytest.mark.unit
def test_media_roots_file_is_private_absolute_and_non_overlapping(
    tmp_path: Path,
) -> None:
    first = tmp_path / "disk-a" / "library"
    second = tmp_path / "disk-b" / "library"
    first.mkdir(parents=True)
    second.mkdir(parents=True)
    roots_file = tmp_path / "roots.local.txt"
    roots_file.write_text(f"# private roots\n{first}\n\n{second}\n", encoding="utf-8")

    assert subject.load_media_roots(roots_file) == [
        first.resolve(),
        second.resolve(),
    ]

    roots_file.write_text(f"{first}\n{first / 'nested'}\n", encoding="utf-8")
    (first / "nested").mkdir()
    with pytest.raises(RuntimeError, match="overlap or nest"):
        subject.load_media_roots(roots_file)


@pytest.mark.unit
def test_media_targets_deduplicate_physical_counters(tmp_path, monkeypatch):
    roots = [tmp_path / name for name in ("one", "two", "three")]
    for root in roots:
        root.mkdir()
    inventory = [
        {"diskNumber": i, "counterKey": f"physicaldrive{i}", "mediaType": "HDD",
         "volumeName": f"volume{i}", "mountPath": str(tmp_path)}
        for i in (1, 2)
    ]
    rows = dict(zip(roots, [inventory[0], inventory[0], inventory[1]]))
    monkeypatch.setattr(storage, "target_disk", lambda root, *_: rows[root])
    monkeypatch.setattr(storage, "_windows_volume_identity",
                        lambda root, *, require_single_disk: ("", rows[root]["volumeName"],
                                                             rows[root]["diskNumber"] if require_single_disk else None))
    monkeypatch.setattr(subject.fixture, "media_path_stat",
                        lambda path: SimpleNamespace(st_dev=rows[path]["diskNumber"]))
    targets = subject.media_storage_targets(roots, inventory, allow_non_hdd=False)
    assert subject.distinct_counter_keys(targets) == ["physicaldrive1", "physicaldrive2"]
    with pytest.raises(RuntimeError, match="ambiguous"):
        subject.media_storage_targets(roots, inventory + inventory, allow_non_hdd=False)
    monkeypatch.setattr(subject.fixture, "media_path_stat", lambda _: SimpleNamespace(st_dev=1))
    with pytest.raises(RuntimeError, match="multiple counters"):
        subject.media_storage_targets(roots, inventory, allow_non_hdd=False)


@pytest.fixture
def media_case(tmp_path, monkeypatch):
    """Two synthetic disk identities. All launches, topology and counters stay in-process."""
    paths = harness_paths(tmp_path)
    roots = [tmp_path / name for name in ("private-b", "private-a")]
    for root in roots:
        root.mkdir()
        (root / "private-file").write_bytes(b"secret")
    listing = tmp_path / "private-input"
    listing.write_text("\n".join(map(str, roots)), encoding="utf-8")
    args = subject.build_parser().parse_args(["media-run", "--roots-file", str(listing), "--stop-after-initial"])
    actions = []
    source = {"rustRevision": "a" * 40, "harnessRevision": "b" * 40, "executableSha256": "c" * 64}
    monkeypatch.setattr(subject, "_media_source", lambda _: source.copy())
    monkeypatch.setattr(subject, "disk_io_snapshot", lambda _: {
        "read_count": 0, "write_count": 0, "read_bytes": 0, "write_bytes": 0,
    })
    monkeypatch.setattr(subject, "physical_disk_inventory", lambda: [])
    monkeypatch.setattr(subject, "media_storage_targets", lambda roots, *_, **__: [
        SimpleNamespace(root=root, counter_key=f"disk{i}", friendly_name="private-disk")
        for i, root in enumerate(roots)
    ])

    def start(paths, profile, log, port):
        actions.append(log.name)
        if log.name == "initial.log":
            profile.mkdir(parents=True)
            (profile / subject.rust_metadata.RUST_PROFILE_METADATA_FILE).write_bytes(b"db")
            (profile / subject.rust_client.RUST_PROFILE_SETTINGS_FILE).write_bytes(b"settings")

        def request(method, path, body=None, **_):
            if method == "POST":
                actions.append(path)
                if path == "/library/roots":
                    assert Path(body["path"]) in roots and body["watchEnabled"] is False
            return {"meta": {"total": 2}, "hashingCount": 0}
        return object(), SimpleNamespace(samples=[], errors=[], request=request), object()

    def phase(*, label, action, counter_keys, checkpoint, **_):
        actions.append(label)
        action()
        cold = label == "multiHddInitial"
        result = {
            "label": label, "sharedFilesTotal": 2, "maxActiveHashCount": 2 if cold else 0,
            "maxPerDiskActiveCount": int(cold), "diskActivityConsistent": True,
            "progress": {"scannedCount": 2, "plannedHashCount": 2 if cold else 0,
                         "hashedCount": 2 if cold else 0, "diskCount": 2 if cold else 0,
                         "running": False, "pending": False, "reusedCount": 0 if cold else 2,
                         "failedHashCount": 0, "statFailedCount": 0, "skippedFailedCount": 0,
                         "skippedIntakeCount": 0, "completedReadBytes": 12 if cold else 0,
                         "plannedReadBytes": 12 if cold else 0},
            "physicalDiskIoDeltas": {key: {"read_count": 1, "read_bytes": 6, "write_count": 0, "write_bytes": 0}
                                     for key in counter_keys},
        }
        checkpoint(result)
        return result

    monkeypatch.setattr(subject, "choose_loopback_port", lambda: 0)
    monkeypatch.setattr(subject, "start_daemon", start)
    monkeypatch.setattr(subject, "stop_daemon", lambda *_: {"method": "rest", "exitCode": 0})
    monkeypatch.setattr(subject, "profile_storage_snapshot", lambda _: {"rowCounts": {
        "activeShareSources": 2, "activeShareBytes": 12, "invalidActiveShareIntegrity": 0,
        "scanFailures": 0, "downloadJobs": 0,
    }})
    monkeypatch.setattr(subject, "run_dynamic_reload_phase", phase)
    return paths, args, roots, actions, source


@pytest.mark.unit
@pytest.mark.parametrize("fault", [None, "id", "source", "executable", "profile", "settings", "cohort",
                                  "counters", "missing", "shutdown", "partial", "receipt", "serial"])
def test_media_checkpoint_only_continues_a_matching_accepted_run(media_case, fault, monkeypatch):
    paths, args, roots, actions, source = media_case
    description = subject.describe_media_roots(paths, args.roots_file, allow_non_hdd=False)
    report_path, report = subject.run_media_campaign(paths, args)
    assert "private" not in json.dumps([description, report])
    assert "secret" not in report_path.read_text(encoding="utf-8")
    assert report["status"] == "initialAccepted"
    assert actions == ["initial.log", "multiHddInitial", "/library/roots", "/library/roots"]
    actions.clear()
    args.stop_after_initial = False
    args.resume_run_id = report["runId"]
    profile = subject.media_campaign_paths(paths)[0] / "runs" / args.resume_run_id / "profile"
    if fault == "id":
        args.resume_run_id = "../bad"
    elif fault == "source":
        source["rustRevision"] = "e" * 40
    elif fault == "executable":
        source["executableSha256"] = "d" * 64
    elif fault == "profile":
        (profile / subject.rust_metadata.RUST_PROFILE_METADATA_FILE).write_bytes(b"xx")
    elif fault == "settings":
        (profile / subject.rust_client.RUST_PROFILE_SETTINGS_FILE).write_bytes(b"other")
    elif fault == "missing":
        monkeypatch.setattr(subject, "disk_io_snapshot", lambda _: None)
    elif fault == "cohort":
        (roots[0] / "private-file").rename(roots[0] / "different")
    elif fault == "shutdown":
        report["initialShutdown"]["method"] = "forcedFallback"
    elif fault == "partial":
        report["status"] = "running"
    elif fault == "receipt":
        report["phases"][0]["sharedFilesTotal"] = 1
    elif fault in ("counters", "serial"):
        if fault == "serial":
            report["phases"][0]["maxActiveHashCount"] = 1
        else:
            report["phases"][0]["physicalDiskIoDeltas"] = {"disk0": {"read_count": 1}, "other": {"read_count": 2}}
        # Recompute the checksum so the test also exercises phase revalidation.
        report["checkpoint"] = subject._media_checkpoint(profile, report)
    subject.write_json(report_path, report)
    if fault:
        with pytest.raises(RuntimeError, match="multi-HDD"):
            subject.run_media_campaign(paths, args)
        assert actions == []
        assert json.loads(report_path.read_text(encoding="utf-8")) == report
        return
    resumed_path, resumed = subject.run_media_campaign(paths, args)
    assert resumed_path == report_path and resumed["status"] == "passed"
    assert actions == ["restart.log", "multiHddNoChangeReload", "/library/scan"]
    assert resumed["phases"][0] == report["phases"][0]
    assert all((root / "private-file").read_bytes() == b"secret" for root in roots)


@pytest.mark.unit
@pytest.mark.parametrize("cold, fault", [
    (True, "lost-disk"), (True, "unattributed"), (True, "missing-progress"),
    (False, "missing-progress"), (False, "lost-disk"), (False, "observed-hash"), (False, "missing-db"),
])
def test_media_campaign_requires_complete_activity_and_durable_counts(media_case, monkeypatch, cold, fault):
    paths, args, _, actions, _ = media_case
    args.stop_after_initial = False
    phase = subject.run_dynamic_reload_phase

    def incomplete(**kwargs):
        row = phase(**kwargs)
        if (row["label"] == "multiHddInitial") == cold:
            if fault == "lost-disk":
                row["physicalDiskIoDeltas"]["disk1"] = None
            elif fault == "unattributed":
                row["diskActivityConsistent"] = False
            elif fault == "missing-progress":
                del row["progress"]["failedHashCount"]
            elif fault == "observed-hash":
                row["maxActiveHashCount"] = row["maxPerDiskActiveCount"] = 1
        return row

    def storage(profile):
        row = snapshot(profile)
        if "restart.log" in actions and fault == "missing-db":
            del row["rowCounts"]["activeShareBytes"]
        return row

    snapshot = subject.profile_storage_snapshot
    monkeypatch.setattr(subject, "run_dynamic_reload_phase", incomplete)
    monkeypatch.setattr(subject, "profile_storage_snapshot", storage)
    _, report = subject.run_media_campaign(paths, args)
    assert report["status"] == "failed"
    assert ("restart.log" in actions) != cold


@pytest.mark.unit
def test_media_cli_does_not_echo_private_topology_errors(monkeypatch, capsys):
    monkeypatch.setattr(subject, "resolve_paths", lambda **_: object())

    def denied(*args, **kwargs):
        raise PermissionError("private-directory/secret")

    monkeypatch.setattr(subject, "describe_media_roots", denied)
    assert subject.main(["media-describe"]) == 1
    assert capsys.readouterr().err.strip() == "ERROR: PermissionError"


@pytest.mark.unit
def test_media_refuses_oversized_parent_and_rechecks_before_any_root_submission(media_case, monkeypatch):
    paths, args, roots, actions, _ = media_case
    monkeypatch.setattr(subject.fixture, "MEDIA_MAX_BYTES_PER_DISK", 5)
    with pytest.raises(RuntimeError, match="per-disk"):
        subject.run_media_campaign(paths, args)
    assert not actions
    monkeypatch.setattr(subject.fixture, "MEDIA_MAX_BYTES_PER_DISK", 8)
    start = subject.start_daemon

    def changed(*args):
        (roots[0] / "private-file").rename(roots[0] / "different")
        return start(*args)

    monkeypatch.setattr(subject, "start_daemon", changed)
    with pytest.raises(RuntimeError, match="changed"):
        subject.run_media_campaign(paths, args)
    assert "/library/roots" not in actions


@pytest.mark.unit
def test_media_initial_acceptance_requires_cross_disk_serial_hashing() -> None:
    cohort = {"perDisk": {f"physicaldrive{i}": {"files": files, "bytes": files * 10}
                          for i, files in enumerate([30, 30, 40])}}
    phase = {
        "sharedFilesTotal": 90,
        "maxActiveHashCount": 3,
        "maxPerDiskActiveCount": 1, "diskActivityConsistent": True,
        "progress": {
            "scannedCount": 100, "running": False, "pending": False,
            "plannedHashCount": 100,
            "hashedCount": 100,
            "failedHashCount": 0,
            "statFailedCount": 0,
            "skippedFailedCount": 0,
            "skippedIntakeCount": 0,
            "diskCount": 3,
        },
        "physicalDiskIoDeltas": {
            f"physicaldrive{index}": {"read_count": 1, "read_bytes": 10, "write_count": 0, "write_bytes": 0} for index in range(3)
        },
        "storage": {
            "rowCounts": {
                "activeShareSources": 100, "activeShareBytes": 1000,
                "invalidActiveShareIntegrity": 0,
                "scanFailures": 0,
                "downloadJobs": 0,
            }
        },
    }

    assert subject.media_initial_acceptance(phase, cohort=cohort)["ok"]
    phase["maxPerDiskActiveCount"] = 0
    assert not subject.media_initial_acceptance(phase, cohort=cohort)["ok"]
    phase["maxPerDiskActiveCount"] = 1
    del phase["storage"]["rowCounts"]["downloadJobs"]
    assert not subject.media_initial_acceptance(phase, cohort=cohort)["ok"]
    phase["storage"]["rowCounts"]["downloadJobs"] = 0
    phase["maxPerDiskActiveCount"] = 2
    assert not subject.media_initial_acceptance(phase, cohort=cohort)["ok"]


@pytest.mark.unit
def test_media_no_change_acceptance_requires_zero_payload_reads() -> None:
    cohort = {"perDisk": {"disk0": {"files": 100, "bytes": 1000}}}
    initial = {
        "sharedFilesTotal": 90,
        "progress": {"scannedCount": 100},
    }
    phase = {
        "sharedFilesTotal": 90,
        "maxPerDiskActiveCount": 0, "maxActiveHashCount": 0, "diskActivityConsistent": True,
        "storage": {"rowCounts": {"activeShareSources": 100, "activeShareBytes": 1000, "scanFailures": 0,
                                  "invalidActiveShareIntegrity": 0, "downloadJobs": 0}},
        "physicalDiskIoDeltas": {"disk0": {"read_count": 1, "read_bytes": 7, "write_count": 1, "write_bytes": 1}},
        "progress": {
            "scannedCount": 100, "running": False, "pending": False,
            "plannedHashCount": 0,
            "hashedCount": 0,
            "plannedReadBytes": 0,
            "completedReadBytes": 0,
            "reusedCount": 100,
            "diskCount": 0,
            "failedHashCount": 0,
            "statFailedCount": 0,
            "skippedFailedCount": 0,
            "skippedIntakeCount": 0,
        },
    }

    assert subject.media_no_change_acceptance(phase, initial=initial, cohort=cohort)["ok"]
    phase["progress"]["completedReadBytes"] = 1
    assert not subject.media_no_change_acceptance(phase, initial=initial, cohort=cohort)["ok"]


@pytest.mark.unit
def test_partial_media_inspector_accepts_duplicate_source_paths(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    paths = harness_paths(tmp_path)
    run = (
        paths.output_root
        / "profiles/emulebb-rust-shared-library-media-io/runs/20261003T000000Z-1"
    )
    profile = run / "profile"
    profile.mkdir(parents=True)
    database = profile / subject.rust_metadata.RUST_PROFILE_METADATA_FILE
    rust_repo = workspace_layout.resolve_selected_workspace_repo(Path(__file__).parents[2], "emulebb-rust")
    subject.rust_metadata.create_metadata_db(rust_repo, database)
    with sqlite3.connect(database) as connection:
        connection.execute("PRAGMA foreign_keys=ON")
        for size in (10, 20):
            known = connection.execute(
                """INSERT INTO known_files(ed2k_hash,size_bytes,display_name,aich_root,aich_root_origin,
                   first_seen_at_s,last_seen_at_s,updated_at_s)
                   VALUES (?,?,'Sample.bin',zeroblob(20),'local_computed',0,0,0)""",
                (bytes([size]) * 16, size),
            ).lastrowid
            connection.execute(
                """INSERT INTO verified_local_content(known_file_id,display_name,part_size_bytes,part_count,aich_root_verified)
                   VALUES (?,'Sample.bin',32,1,1)""", (known,),
            )
            connection.execute("INSERT INTO verified_local_md4_hashes VALUES(?,0,zeroblob(16))", (known,))
            connection.execute("INSERT INTO verified_local_aich_hashes VALUES(?,0,zeroblob(20))", (known,))
    (run / "initial.log").write_text(
        "timestamp ERROR probe: reached probe limit of 1048576 bytes\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(
        subject,
        "profile_storage_snapshot",
        lambda _profile: {
            "rowCounts": {
                "knownFiles": 2,
                "activeShareSources": 3,
                "invalidActiveShareIntegrity": 0,
                "scanFailures": 0,
                "downloadJobs": 0,
            }
        },
    )
    _, reports_root = subject.media_campaign_paths(paths)
    subject.write_json(
        reports_root / f"rust-shared-library-media-io-{run.name}.json",
        {
            "schema": subject.MEDIA_REPORT_SCHEMA,
            "runId": run.name,
            "status": "interrupted",
            "inProgressPhase": {
                "progress": {"hashedCount": 2},
                "physicalDiskIoDeltas": {"physicaldrive1": {"read_bytes": 30}},
            },
        },
    )

    result = subject.inspect_partial_media_run(paths, run.name)

    assert result["status"] == "healthyPartial"
    assert result["committedHashes"] == {"fileCount": 2, "totalBytes": 30}
    assert result["checks"]["activeSourcesCoverHashes"] is True
    assert result["logs"]["unexpectedErrorCount"] == 0
    assert result["retainedProgress"]["progress"]["hashedCount"] == 2
    assert result["limitations"] == {
        "cleanCompletion": False,
        "liveProgressCountersRetained": True,
        "perDiskIoDeltasRetained": True,
    }


@pytest.mark.unit
@pytest.mark.parametrize("end", [None, {}, {"read_count": 4}, {"read_count": False}, {"read_count": "5"}])
def test_missing_or_reset_media_counters_are_not_zero_activity(end):
    assert subject.disk_io_deltas({"disk": {"read_count": 5}}, {"disk": end}) == {"disk": None}


@pytest.mark.unit
@pytest.mark.parametrize(("total", "counts", "valid"), [
    (2, [1, 1], True), (2, [1], False), (1, [1, 1], False), (0, [], True),
    (None, [], False), (1, [True], False), (0, [None], False), (1, [-1, 2], False),
])
def test_media_requires_observed_hash_workers_to_match_disk_counts(total, counts, valid):
    assert subject._disk_activity_consistent({"activeHashCount": total, "diskActiveCounts": counts}) is valid


@pytest.mark.unit
@pytest.mark.parametrize("observe_activity", [True, False])
def test_dynamic_reload_checkpoints_running_progress(
    monkeypatch: pytest.MonkeyPatch,
    observe_activity: bool,
) -> None:
    def response(*, running: bool, started: int, scanned: int) -> dict[str, object]:
        return {
            "hashingCount": int(running),
            "reloadProgress": {
                "running": running,
                "pending": False,
                "scannedCount": scanned,
                "startedAt": started,
                "activeHashCount": int(running),
                "disks": [{"activeCount": int(running)}],
            },
        }

    class FakeClient:
        def __init__(self) -> None:
            # Completion can occur before the first poll, or within the same
            # calendar second as the active observation.
            self.directories = ([response(running=True, started=1, scanned=4)] if observe_activity else [])
            self.directories.append(response(running=False, started=1, scanned=8))

        def request(self, _method: str, route: str, **_kwargs: object):
            if route == "/library/scan":
                return self.directories.pop(0)
            return {"data": [], "meta": {"total": 8}}

    class FakeProcess:
        returncode = None

        @staticmethod
        def poll():
            return None

    class FakeSampler:
        samples: list[dict[str, object]] = []

        @staticmethod
        def maybe_sample(*, force: bool = False) -> None:
            del force

        @staticmethod
        def summary(_start_index: int = 0) -> dict[str, object]:
            return {"sampleCount": 1}

    snapshots = iter(
        [
            {"physicaldrive1": {"read_count": 1}},
            {"physicaldrive1": {"read_count": 2}},
            {"physicaldrive1": {"read_count": 3}},
        ]
    )
    monkeypatch.setattr(subject, "disk_io_snapshots", lambda _keys: next(snapshots))
    checkpoints: list[dict[str, object]] = []

    phase = subject.run_dynamic_reload_phase(
        label="test",
        action=lambda: None,
        client=FakeClient(),
        process=FakeProcess(),
        sampler=FakeSampler(),
        counter_keys=["physicaldrive1"],
        timeout_seconds=1,
        poll_seconds=0.001,
        expected_scanned=8,
        checkpoint=checkpoints.append,
    )

    assert phase["progress"]["scannedCount"] == 8
    assert phase["diskActivityConsistent"] is True
    assert checkpoints[0]["status"] == "running"
    assert checkpoints[0]["progress"]["scannedCount"] == (4 if observe_activity else 8)
    assert checkpoints[0]["physicalDiskIoDeltas"]["physicaldrive1"] == {"read_count": 1}


@pytest.mark.parametrize("library_files,larger_host,persistence_policy,hosted", [
    (50_000, False, None, False), (100_000, False, None, False),
    (50_000, False, "adaptive", False), (100_000, False, "adaptive", False),
    (100_000, True, "candidate-eight", False), (100_000, False, "adaptive", True),
    (50_000, False, "fixed", True), (50_000, False, None, True),
])
@pytest.mark.parametrize("fault", ["none", "missing-budget", "wrong-budget", "wrong-cpu", "disk", "preflight",
                                   "preparation-oom", "campaign-failure"])
def test_container_campaign_measures_preparation_and_requires_campaign_acceptance(
    tmp_path, monkeypatch, capsys, fault, library_files, larger_host, persistence_policy, hosted,
):
    from emule_test_harness import build_provenance

    output = tmp_path / "output"
    native = output / "native"
    (native / "tmp").mkdir(parents=True)
    archive = output / "candidate.tar.zst"
    archive.write_bytes(b"synthetic archive")
    source = tmp_path / "source"
    source.mkdir()
    args = SimpleNamespace(native_root=native, report_root=output / "reports", archive=archive,
                           rust_repo=source, source_sha="a" * 40, version="0.1.0-beta.2", library_files=library_files,
                           larger_host=larger_host, persistence_policy=persistence_policy,
                           verify_warm_reuse=library_files == 50_000,
                           hosted_disk_preflight=hosted or fault == "disk")
    monkeypatch.setattr(subject.sys, "platform", "linux")
    monkeypatch.setattr(subject.platform, "machine", lambda: "x86_64")
    monkeypatch.setattr(subject, "get_workspace_output_root", lambda: output)
    monkeypatch.setattr(subject, "get_required_emule_workspace_root", lambda: tmp_path / "workspace")
    monkeypatch.setattr(build_provenance, "require_clean_git_source", lambda *a, **k: SimpleNamespace(revision="a" * 40))
    root, membership = cgroup_files(tmp_path)
    expected_spec, expected_memory = subject.fixture.capacity_tier(library_files)
    if larger_host:
        expected_memory = 4 * 1024 ** 3
        (root / "cpu.max").write_text("800000 100000", encoding="ascii")
    if fault == "wrong-cpu":
        (root / "cpu.max").write_text("200000 100000", encoding="ascii")
    (root / "memory.max").write_text(str(expected_memory * (2 if fault == "wrong-budget" else 1)), encoding="ascii")
    sample = cgroup_budget.sample_budget
    monkeypatch.setattr(cgroup_budget, "sample_budget", lambda: None if fault == "missing-budget" else sample(root=root, membership=membership))
    stages = []
    admission_path = args.report_root / "hosted-disk-admission.json"
    expected_writeback = storage.FixtureWriteback().evidence() if hosted and persistence_policy is not None else None
    release_schema = "emulebb.rust.package/2"
    qualification_schema = "emulebb.rust-persistence-qualification-package.v1"
    def verify(*arguments, expected_schema):
        if hosted:
            admission = json.loads(admission_path.read_text())
            assert admission["sourceSha"] == args.source_sha
            assert admission["hostedDiskPreflight"]["admitted"] is True
            assert admission["kernelBudget"]["memoryMaxBytes"] == expected_memory
            assert admission.get("fixtureWriteback") == expected_writeback
        stages.append("verify")
        assert arguments[1:] == ("a" * 40, "0.1.0-beta.2", "x86_64-unknown-linux-gnu")
        assert expected_schema == (qualification_schema if persistence_policy is not None else release_schema)
        return {"sha256": "b" * 64}
    def extract(_stream, destination):
        stages.append("extract")
        executable = destination / "emulebb-rust/emulebb-rust"
        executable.parent.mkdir()
        executable.write_bytes(b"ELF fixture")
    package = SimpleNamespace(_verify_package_manifest=verify, _extract_portable_stream=extract,
                              PERSISTENCE_QUALIFICATION_PACKAGE_SCHEMA=qualification_schema,
                              RELEASE_PACKAGE_SCHEMA=release_schema)
    monkeypatch.setattr(subject, "load_script_module", lambda *a: package)
    class Process:
        stdout = None
        returncode = 0
        def __enter__(self): return self
        def __exit__(self, *args): pass
        def communicate(self): return b"", b""
    monkeypatch.setattr(subject.subprocess, "Popen", lambda *a, **k: Process())
    monkeypatch.setattr(cgroup_budget, "sample_memory_pressure", lambda: {"memory.current": 200})
    def prepare(paths, *, allow_non_ssd, spec, observe_progress, writeback):
        assert spec == expected_spec
        assert (writeback.evidence() if writeback is not None else None) == expected_writeback
        stages.append("prepare")
        assert allow_non_ssd and paths.staged_executable.is_file()
        assert paths.scenario_root.is_relative_to(native)
        observe_progress(1000)
        if fault == "preparation-oom":
            (root / "memory.events").write_text("oom 1\noom_kill 1\noom_group_kill 0\n")
        return {"status": "prepared"}
    expected_cpus = 8 if larger_host else 1
    work_units = 8 if larger_host else 4
    transient_bytes = expected_memory // 64
    policy_source, policy_memory, policy_cpus = ("fixed", None, None) if persistence_policy == "fixed" else (
        "linux_cgroup_and_process", expected_memory, expected_cpus,
    )

    def campaign(paths, options, *, spec, memory_bytes, larger_host, persistence_policy_evidence,
                 productive_initial_scan):
        assert spec == expected_spec and memory_bytes == expected_memory
        assert larger_host == args.larger_host
        assert productive_initial_scan is (persistence_policy is not None and not larger_host and not hosted)
        if persistence_policy_evidence is not None:
            assert persistence_policy_evidence["requested"] == persistence_policy
            log = tmp_path / "receiver.log"
            log.write_text('INFO transfer_persistence: resolved transfer persistence limits '
                           f'policy="{persistence_policy}" source="{policy_source}" '
                           f'memory_bytes={policy_memory} effective_cpus={policy_cpus} '
                           f'transient_bytes={transient_bytes} work_units={work_units}\n',
                           encoding="utf-8")
            subject.verify_persistence_policy(log, persistence_policy_evidence, memory_bytes=memory_bytes, cpus=expected_cpus)
            offset = log.stat().st_size
            with log.open("ab") as stream:
                stream.write(b"INFO transfer_persistence: transfer persistence usage charged_bytes=0 "
                             b"occupied_workers=0 peak_charged_bytes=65536 peak_occupied_workers=2\n")
            persistence_policy_evidence["usage"] = subject.receiver_persistence_usage(
                log, offset, persistence_policy_evidence["observed"],
            )
        stages.append("campaign")
        assert options.command == "run" and options.allow_non_ssd and options.watcher_replay_from is None
        assert options.verify_warm_reuse is args.verify_warm_reuse
        ok = fault != "campaign-failure"
        return paths.reports_root / "full.json", {"status": "passed" if ok else "failed", "acceptance": {"ok": ok}}
    controller = SimpleNamespace(memory_info=lambda: SimpleNamespace(rss=35_000_000))
    monkeypatch.setattr(subject, "_load_psutil", lambda: SimpleNamespace(Process=lambda _pid: controller))
    def preflight(paths, run_root, evidence, *, prove_kad):
        assert prove_kad is True
        stages.append("preflight")
        assert run_root == native / "preflight" and not run_root.is_relative_to(paths.scenario_root)
        evidence["status"] = "failed" if fault == "preflight" else "passed"
        if fault == "preflight":
            raise RuntimeError("preflight failure")
    monkeypatch.setattr(subject, "run_coupled_preflight", preflight)
    monkeypatch.setattr(subject, "prepare_fixture", prepare)
    monkeypatch.setattr(subject, "run_campaign", campaign)
    if args.hosted_disk_preflight:
        free = expected_spec.total_bytes
        if fault != "disk":
            free += subject.HOSTED_LIBRARY_DISK_RESERVE_BYTES
        monkeypatch.setattr(subject.shutil, "disk_usage", lambda _path: SimpleNamespace(free=free))
    if fault in {"missing-budget", "wrong-budget", "wrong-cpu", "disk"}:
        match = "fixture and working data" if fault == "disk" else "kernel limits"
        with pytest.raises(RuntimeError, match=match):
            subject.run_container_campaign(args)
        assert stages == []
    elif fault == "preflight":
        with pytest.raises(RuntimeError, match="preflight failure"):
            subject.run_container_campaign(args)
        assert stages == ["verify", "extract", "preflight"]
    else:
        result = subject.run_container_campaign(args)
        assert result["status"] == ("passed" if fault == "none" else "failed")
        assert stages == ["verify", "extract", "preflight", "prepare", "campaign"]
    retained = json.loads((args.report_root / "container-result.json").read_text())
    memory_samples = [json.loads(line.removeprefix("fixtureMemory: "))
                      for line in capsys.readouterr().out.splitlines() if line.startswith("fixtureMemory: ")]
    if "prepare" in stages:
        assert memory_samples == [
            {"phase": "writing", "preparedFiles": 1000, "counters": {"memory.current": 200}},
            {"phase": "before-campaign", "preparedFiles": library_files, "counters": {"memory.current": 200}},
        ]
        assert retained["controllerMemory"]["cgroupBeforeCampaign"] == {"memory.current": 200}
    else:
        assert memory_samples == []
    assert retained["status"] == ("passed" if fault == "none" else "failed")
    assert retained["acceptance"]["ok"] is (fault == "none")
    assert retained["capacityTarget"] == {"libraryFiles": library_files, "memoryBytes": expected_memory, "retainedJobs": 100_000}
    if fault == "disk":
        assert retained["hostedDiskPreflight"]["admitted"] is False
        assert json.loads(admission_path.read_text())["hostedDiskPreflight"]["admitted"] is False
    elif fault in {"missing-budget", "wrong-budget", "wrong-cpu"} or not hosted:
        assert not admission_path.exists()
    else:
        assert retained.get("fixtureWriteback") == expected_writeback
    if persistence_policy is None:
        assert "persistencePolicy" not in retained
    else:
        observed = fault not in {"missing-budget", "wrong-budget", "wrong-cpu", "disk", "preflight"}
        policy = retained["persistencePolicy"]
        assert policy["requested"] == persistence_policy
        assert policy["verified"] is observed
        if observed:
            assert policy["observed"] == {"policy": persistence_policy, "source": policy_source,
                                          "memoryBytes": policy_memory, "effectiveCpus": policy_cpus,
                                          "transientBytes": transient_bytes, "workUnits": work_units}
            assert policy["usage"]["peakOccupiedWorkers"] == 2
            assert policy["usage"]["totalRefusals"] == 0
        else:
            assert policy["observed"] is None
            assert policy["usage"] is None


def test_container_run_parser_requires_explicit_policy_for_larger_host():
    argv = ["container-run", "--archive", "archive", "--source-sha", "revision", "--version", "0.1.0",
            "--native-root", "native", "--report-root", "reports", "--library-files", "100000"]
    parser = subject.build_parser()
    args = parser.parse_args(argv)
    assert args.persistence_policy is None and not args.larger_host
    args = parser.parse_args([*argv, "--larger-host", "--persistence-policy", "adaptive"])
    assert subject.container_capacity(args.library_files, larger_host=args.larger_host,
                                      persistence_policy=args.persistence_policy) == (
        subject.PRODUCTION_SPEC, 4 * 1024 ** 3, 8,
    )
    with pytest.raises(ValueError, match="explicit --persistence-policy"):
        subject.container_capacity(100_000, larger_host=True, persistence_policy=None)
    with pytest.raises(ValueError, match="100000 library files"):
        subject.container_capacity(50_000, larger_host=True, persistence_policy="fixed")
    with pytest.raises(SystemExit):
        parser.parse_args([*argv, "--persistence-policy", "unrecognized"])


@pytest.mark.parametrize("policy,source,resources,transient_bytes,work_units", [
    ("fixed", "fixed", "", 8 * 1024 ** 2, 4),
    ("adaptive", "linux_cgroup_and_process", "memory_bytes=4294967296 effective_cpus=8", 64 * 1024 ** 2, 11),
    ("scaled-bytes", "linux_cgroup_and_process", "memory_bytes=4294967296 effective_cpus=8", 64 * 1024 ** 2, 4),
    ("candidate-eight", "linux_cgroup_and_process", "memory_bytes=4294967296 effective_cpus=8", 64 * 1024 ** 2, 8),
])
def test_receiver_policy_requires_matching_startup_source_and_limits(
    tmp_path, policy, source, resources, transient_bytes, work_units,
):
    log = tmp_path / "receiver.log"
    line = (f'INFO transfer_persistence: resolved transfer persistence limits policy="{policy}" '
            f'source="{source}" {resources} transient_bytes={transient_bytes} work_units={work_units}\n')
    log.write_text(line, encoding="utf-8")
    proof = {"requested": policy}
    subject.verify_persistence_policy(log, proof, memory_bytes=4 * 1024 ** 3, cpus=8)
    assert proof["verified"] is True
    assert proof["observed"]["memoryBytes"] == (None if policy == "fixed" else 4 * 1024 ** 3)
    for bad_line in (line.replace(f'source="{source}"', 'source="fallback"'),
                     line.replace(f"work_units={work_units}", "work_units=99")):
        log.write_text(bad_line, encoding="utf-8")
        with pytest.raises(RuntimeError, match="differs"):
            subject.verify_persistence_policy(log, proof, memory_bytes=4 * 1024 ** 3, cpus=8)
        assert proof["verified"] is False


PERSISTENCE_USAGE_LINE = (
    b"INFO transfer_persistence: transfer persistence usage charged_bytes=32 occupied_workers=0 "
    b"peak_charged_bytes=65536 peak_occupied_workers=2\n"
)
PERSISTENCE_WORKER_REFUSAL = (
    b'INFO transfer_persistence: transfer persistence refusals stage="admission" cause="worker_limit" count=3\n'
)


def test_receiver_persistence_usage_keeps_only_final_bounded_evidence(tmp_path):
    log = tmp_path / "receiver.log"
    earlier = PERSISTENCE_USAGE_LINE + PERSISTENCE_WORKER_REFUSAL
    upload_refusal = (
        b'INFO transfer_persistence: transfer persistence refusals stage="upload_read" '
        b'cause="durable_work_waiting" count=2\n'
    )
    log.write_bytes(earlier + PERSISTENCE_USAGE_LINE + upload_refusal + PERSISTENCE_WORKER_REFUSAL)
    usage = subject.receiver_persistence_usage(log, len(earlier), {"transientBytes": 2 ** 23, "workUnits": 4})
    assert usage == {
        "chargedBytes": 32,
        "occupiedWorkers": 0,
        "peakChargedBytes": 65536,
        "peakOccupiedWorkers": 2,
        "refusals": [
            {"stage": "admission", "cause": "worker_limit", "count": 3},
            {"stage": "upload_read", "cause": "durable_work_waiting", "count": 2},
        ],
        "totalRefusals": 5,
    }


@pytest.mark.parametrize("content, error", [
    (b"", "missing"),
    (PERSISTENCE_USAGE_LINE * 2, "Invalid"),
    (PERSISTENCE_WORKER_REFUSAL, "Invalid"),
    (PERSISTENCE_USAGE_LINE + PERSISTENCE_WORKER_REFUSAL.rstrip(), "Invalid"),
    (PERSISTENCE_USAGE_LINE + PERSISTENCE_WORKER_REFUSAL.replace(b"worker_limit", b"C:/private"), "Invalid"),
    (PERSISTENCE_USAGE_LINE.replace(b"peak_occupied_workers=2", b"peak_occupied_workers=5"), "exceeds"),
])
def test_receiver_persistence_usage_does_not_infer_zero_after_bad_evidence(tmp_path, content, error):
    log = tmp_path / "receiver.log"
    log.write_bytes(content)
    with pytest.raises(RuntimeError, match=error) as failure:
        subject.receiver_persistence_usage(log, 0, {"transientBytes": 2 ** 23, "workUnits": 4})
    assert "C:/private" not in str(failure.value)


def test_receiver_persistence_usage_rejects_an_over_budget_shutdown_tail(tmp_path, monkeypatch):
    monkeypatch.setattr(subject, "PERSISTENCE_SHUTDOWN_LOG_MAX_BYTES", len(PERSISTENCE_USAGE_LINE))
    log = tmp_path / "receiver.log"
    log.write_bytes(PERSISTENCE_USAGE_LINE + b"extra\n")
    with pytest.raises(RuntimeError, match="read budget"):
        subject.receiver_persistence_usage(log, 0, {"transientBytes": 2 ** 23, "workUnits": 4})


@pytest.mark.parametrize("io_available", [True, False])
def test_process_sampler_preserves_rss_when_optional_metrics_are_unavailable(monkeypatch, io_available):
    class Process:
        def memory_info(self):
            return SimpleNamespace(rss=256_000_000, vms=900_000_000, peak_wset=None, private=None)
        def cpu_times(self): return SimpleNamespace(user=3.0, system=1.5)
        def io_counters(self):
            if not io_available: raise PermissionError("restricted process I/O")
            return SimpleNamespace(read_count=1, write_count=2, read_bytes=3, write_bytes=4)
        def num_handles(self): return 7
    controller = SimpleNamespace(memory_info=lambda: SimpleNamespace(rss=65_000_000))
    monkeypatch.setattr(subject, "_load_psutil", lambda: SimpleNamespace(
        Process=lambda pid: controller if pid == subject.os.getpid() else Process()))
    sampler = subject.ProcessSampler(SimpleNamespace(pid=subject.os.getpid() + 1), 1)
    sampler.maybe_sample(force=True)
    result = sampler.summary()
    assert result["sampleCount"] == 1
    assert result["peakWorkingSetBytes"] == 256_000_000
    assert result["peakControllerWorkingSetBytes"] == 65_000_000
    assert result["lifetimeCpuSeconds"] == 4.5
    assert result["lifetimePeakWorkingSetBytes"] is None
    assert result["peakPrivateBytes"] is None  # vms must never be labelled private.
    assert result["readBytesDelta"] == (0 if io_available else None)
    assert result["metricErrors"] == ({} if io_available else {"io": "PermissionError"})


@pytest.mark.parametrize("fault", ["missing", "unexpected", "misplaced", "wrong-size", "noncanonical-index", "duplicate-walk"])
def test_fixture_validation_keeps_exact_path_and_size_verdicts(tmp_path, monkeypatch, fault):
    fixture = subject.fixture
    spec = tiny_spec()
    root = tmp_path / "library"
    for index in range(spec.file_count):
        fixture.write_payload(root / fixture.relative_file_for_index(index, spec),
                              b"x" * fixture.file_size_for_index(index, spec))
    original = root / fixture.relative_file_for_index(0, spec)
    if fault == "missing": original.unlink()
    elif fault == "unexpected": fixture.write_payload(root / "unexpected.bin", b"x")
    elif fault == "misplaced":
        original.rename(original.with_name("file-000007.bin"))
    elif fault == "wrong-size": fixture.write_payload(original, b"wrong-size")
    elif fault == "noncanonical-index": original.rename(original.with_name("file-0.bin"))
    else:
        walk = storage.walk
        def duplicated(path):
            rows = iter(walk(path))
            for row in rows:
                yield row
                if row[2]:
                    yield row
        monkeypatch.setattr(storage, "walk", duplicated)
    result = fixture.validate_fixture(root, spec)
    assert result["ok"] is False
    expected_missing = 1 if fault in {"missing", "misplaced", "noncanonical-index"} else 0
    expected_unexpected = 1 if fault in {"unexpected", "misplaced", "noncanonical-index"} else 0
    assert result["missingCount"] == expected_missing
    assert result["unexpectedPathCount"] == expected_unexpected
    assert result["fileCount"] == spec.file_count - expected_missing + expected_unexpected
    assert result["unexpectedSizeCount"] == (0 if fault in {"missing", "duplicate-walk"} else 1)


@pytest.mark.parametrize("spec", [subject.fixture.LOW_MEMORY_SPEC, subject.fixture.PRODUCTION_SPEC])
def test_full_fixture_inventory_keeps_transient_allocations_below_sixteen_mebibytes(tmp_path, monkeypatch, spec):
    import itertools
    import tracemalloc

    fixture = subject.fixture
    root = tmp_path / "library"
    current_sizes = {}
    def walk(_root):
        entries = ((fixture.relative_file_for_index(index, spec), fixture.file_size_for_index(index, spec))
                   for index in range(spec.file_count))
        for parent, grouped in itertools.groupby(entries, key=lambda row: row[0].parent):
            rows = list(grouped)
            current_sizes.clear()
            current_sizes.update((root / relative, size) for relative, size in rows)
            yield root / parent, [], [relative.name for relative, _size in rows]
    monkeypatch.setattr(storage, "walk", walk)
    monkeypatch.setattr(storage, "stat", lambda path: SimpleNamespace(st_size=current_sizes[path]))
    monkeypatch.setattr(storage, "detect_name_capabilities", lambda _root: {})
    already_tracing = tracemalloc.is_tracing()
    if not already_tracing: tracemalloc.start()
    baseline = tracemalloc.get_traced_memory()[0]
    tracemalloc.reset_peak()
    try:
        result = fixture.validate_fixture(root, spec)
        transient_peak = tracemalloc.get_traced_memory()[1] - baseline
    finally:
        if not already_tracing: tracemalloc.stop()
    assert result["ok"] and result["fileCount"] == spec.file_count
    assert result["totalBytes"] == spec.total_bytes
    assert result["longPathFileCount"] == 1000 and result["unicodePathFileCount"] == 16
    assert transient_peak < 16 * 1024 * 1024, f"fixture inventory retained {transient_peak:,} traced bytes"


def test_low_memory_fixture_preserves_size_mix_and_path_coverage():
    fixture = subject.fixture
    spec = fixture.LOW_MEMORY_SPEC
    spec.validate()
    assert spec.file_count == 50_000
    assert spec.total_bytes == fixture.PRODUCTION_SPEC.total_bytes // 2
    assert len(fixture.mutation_indices(spec)) == 500
    assert fixture.expected_mutation_bytes(spec) == fixture.expected_mutation_bytes() // 2
    paths = [fixture.relative_file_for_index(index, spec) for index in range(spec.file_count)]
    assert len(set(paths)) == spec.file_count
    assert sum(len(str(path)) >= fixture.LONG_PATH_MIN_RELATIVE_CHARS for path in paths) == 1000
    unicode_paths = [path for path in paths if "unicode-cohort" in path.parts]
    assert len(unicode_paths) == 16
    assert {path.name for path in unicode_paths} == set(fixture.UNICODE_FILE_NAMES)
    assert sum(len(path.parts) == 6 for path in unicode_paths) == 4


def test_capacity_tier_preflight_rejects_mismatched_inputs_before_fixture_mutation(monkeypatch):
    with pytest.raises(RuntimeError, match="not an approved capacity tier"):
        subject.run_campaign(None, None, spec=subject.fixture.LOW_MEMORY_SPEC, memory_bytes=1024 * 1024 * 1024)
    monkeypatch.setattr(cgroup_budget, "sample_budget", lambda: None)
    monkeypatch.setattr(subject, "load_prepared_manifest", lambda _paths:
                        {"fileCount": 100_000, "totalBytes": subject.PRODUCTION_SPEC.total_bytes})
    with pytest.raises(RuntimeError, match="Prepared fixture differs"):
        subject.run_campaign(None, None, spec=subject.fixture.LOW_MEMORY_SPEC)


@pytest.mark.parametrize("memory_bytes", [512 * 1024 * 1024, 1024 * 1024 * 1024])
def test_cgroup_diagnostics_need_an_explicit_target_to_claim_enforced_limits(tmp_path, monkeypatch, memory_bytes):
    root, membership = cgroup_files(tmp_path)
    (root / "memory.max").write_text(str(memory_bytes), encoding="ascii")
    before = cgroup_budget.sample_budget(root=root, membership=membership)
    monkeypatch.setattr(cgroup_budget, "sample_budget", lambda: dict(before))
    report = {"status": "diagnosticComplete", "qualificationScope": {"containerLimitsEnforced": False}}
    cgroup_budget.finish_report(report, before)
    assert report["kernelResourceBudget"]["ok"] is True
    assert report["qualificationScope"]["containerLimitsEnforced"] is False
    cgroup_budget.finish_report(report, before, memory_bytes=memory_bytes)
    assert report["qualificationScope"]["containerLimitsEnforced"] is True
