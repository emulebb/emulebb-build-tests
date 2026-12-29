"""Local MFC/Rust parity on separate host-only peer addresses.

Use the managed upstream eD2K server and the diagnostics stage associated with
this checkout. Each client has its own profile, address and ports. Transfers
require delivered bytes, while the queue cell checks the uploader's current
process diagnostics. Run elevated for temporary Windows test addresses.
"""

from __future__ import annotations

import argparse
import json
import secrets
import sys
import time
import urllib.request
from contextlib import ExitStack
from dataclasses import dataclass
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from emule_test_harness import converged_live_wire  # noqa: E402
from emule_test_harness import ed2k_server as ed2k_harness  # noqa: E402
from emule_test_harness import rust_client  # noqa: E402
from emule_test_harness.lan_ip_pool import LanIpPool  # noqa: E402
from emule_test_harness import rust_local_ed2k, rust_upload_soak  # noqa: E402
from emule_test_harness.paths import get_workspace_output_root  # noqa: E402
from emule_test_harness.workspace_layout import resolve_selected_workspace_repo  # noqa: E402
from emule_test_harness.script_modules import load_script_module  # noqa: E402

harness_cli_common = load_script_module("harness_cli_common", "harness-cli-common.py")
live_common = load_script_module("emule_live_profile_common", "emule-live-profile-common.py")
dtt = load_script_module("deterministic_two_client_transfer", "deterministic-two-client-transfer.py")
cross_client = load_script_module("emulebb_rust_emulebb_cross_client", "emulebb-rust-emulebb-cross-client.py")

SUITE_NAME = "local-parity-swarm-matrix"


def request_json(base_url: str, method: str, path: str, api_key: str, body: dict | None = None) -> dict:
    """Minimal REST call returning parsed JSON ({} on empty body)."""

    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(base_url.rstrip("/") + path, data=data, method=method)
    req.add_header("X-API-Key", api_key)
    if data is not None:
        req.add_header("Content-Type", "application/json")
    with urllib.request.urlopen(req, timeout=30) as resp:
        raw = resp.read().decode().strip()
    return json.loads(raw) if raw else {}


# Allocate from a low band well BELOW the Windows/WinNAT reserved high-dynamic
# port ranges (Hyper-V excludes many 49669..65271 ranges; a UDP/TCP bind there
# fails with WSAEACCES -- which silently broke the ed2k_server server's UDP callback
# listener and left rust unable to get a HighID). Every port is verified free for
# BOTH TCP and UDP so eD2K TCP + Kad/eD2K UDP + the server UDP callback all bind.
_PORT_CURSOR = [32000]


def next_free_port(host: str, used: set[int], *, extra_udp_offset: int | None = None) -> int:
    """Returns the next port free (TCP+UDP) on ``host`` in the safe low band."""

    while True:
        port = _PORT_CURSOR[0]
        _PORT_CURSOR[0] += 1
        if port > 48000:
            raise RuntimeError("exhausted the safe swarm port band (32000..48000)")
        if port in used:
            continue
        if not dtt.is_port_available(port, host=host, udp=False):
            continue
        if not dtt.is_port_available(port, host=host, udp=True):
            continue
        if extra_udp_offset is not None and not dtt.is_port_available(port + extra_udp_offset, host=host, udp=True):
            continue
        used.add(port)
        return port


def pick_ports(host: str, used: set[int], count: int) -> list[int]:
    """Reserves ``count`` distinct free (TCP+UDP) ports on ``host``."""

    return [next_free_port(host, used) for _ in range(count)]


@dataclass
class SwarmClient:
    """One launched swarm client (MFC or rust) with its network identity."""

    kind: str  # "mfc" | "rust"
    index: int
    ip: str
    tcp_port: int
    udp_port: int
    rest_port: int
    api_key: str
    process: object = None
    config_dir: Path | None = None
    log_dir: Path | None = None
    incoming_dir: Path | None = None
    runtime_dir: Path | None = None
    profile_base: Path | None = None
    connected: bool | None = None
    high_id: bool | None = None

    def diag_files(self) -> list[Path]:
        """Converged diag_event_v2 segments for this client's current run."""

        if self.kind == "rust":
            return (
                converged_live_wire.find_diag_traces(self.log_dir, side="rust")
                if self.log_dir
                else []
            )
        if self.profile_base is None:
            return []
        log_dirs = list(self.profile_base.rglob("emulebb-mfc-diag-*.jsonl"))
        if not log_dirs:
            return []
        return converged_live_wire.find_diag_traces(log_dirs[0].parent, side="emule")

    @property
    def name(self) -> str:
        return f"{self.kind}-{self.index}"

    @property
    def base_url(self) -> str:
        return f"http://{self.ip}:{self.rest_port}"


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--app-root")
    parser.add_argument("--lan-bind-addr", required=True, help="X_LOCAL_IP for the managed server control endpoint.")
    parser.add_argument("--app-exe", required=True, help="Path to emulebb-diagnostics.exe (MFC diagnostics build).")
    parser.add_argument("--rust-exe", help="Assert the path of the selected Rust diagnostics stage.")
    parser.add_argument("--profile-seed-dir")
    parser.add_argument("--artifacts-dir")
    parser.add_argument("--keep-artifacts", action="store_true")
    parser.add_argument("--configuration", choices=["Debug", "Release"], default="Release")
    parser.add_argument("--api-key", default=secrets.token_hex(32))
    parser.add_argument("--mfc-count", type=int, default=4)
    parser.add_argument("--rust-count", type=int, default=4)
    parser.add_argument("--ip-first-octet4", type=int, default=211)
    parser.add_argument("--rest-ready-timeout-seconds", type=float, default=90.0)
    parser.add_argument("--server-connect-timeout-seconds", type=float, default=120.0)
    parser.add_argument("--cell", action="append", choices=["transfer", "queuing"], help="Matrix cell(s) to run after bring-up (repeatable). Omit for roster only.")
    parser.add_argument("--fixture-size-bytes", type=int, default=4 * 1024 * 1024)
    parser.add_argument("--compressible", action="store_true", help="Use a compressible fixture so the transfer cell exercises OP_COMPRESSEDPART.")
    parser.add_argument("--crypt", choices=["on", "off"], default="on", help="Protocol obfuscation for all clients at launch (on=RC4 obfuscated, off=clear).")
    parser.add_argument("--queue-slot-cap", type=int, default=2, help="Uploader upload-slot cap for the queuing cell.")
    parser.add_argument("--transfer-timeout-seconds", type=float, default=600.0)
    parser.add_argument("--keep-up", action="store_true", help="Keep the swarm running for manual checks until Ctrl-C.")
    parser.add_argument("--ed2k-server-repo")
    parser.add_argument("--ed2k-server-exe")
    args = parser.parse_args(argv)
    if args.rust_count and len(args.api_key.strip().encode("utf-8")) < 32:
        parser.error("The Rust daemon requires at least 32 bytes in the REST API key")
    total = args.mfc_count + args.rust_count
    if min(args.mfc_count, args.rust_count) < 0 or total < (2 if args.cell else 1):
        parser.error("Expected a nonempty roster and at least two clients for a matrix cell")
    if args.cell and "queuing" in args.cell and not 1 <= args.queue_slot_cap < total - 1:
        parser.error("Queuing requires a positive slot cap below the number of downloaders")
    if args.fixture_size_bytes <= 0 or args.transfer_timeout_seconds <= 0:
        parser.error("Expected a positive fixture size and transfer timeout")
    if not 1 <= args.ip_first_octet4 <= dtt.RELAYED_REASK_HIGH_ID_LAST_OCTET4 - total + 1:
        parser.error("Insufficient isolated test addresses for this roster")
    return args


def selected_rust_runtime(override: str | None) -> tuple[Path, Path, dict]:
    """Require the diagnostic binary belonging to this selected checkout."""
    source = resolve_selected_workspace_repo(REPO_ROOT, "emulebb-rust")
    executable, identity = rust_client.resolve_diagnostics_executable(source, get_workspace_output_root())
    if override and executable.resolve() != Path(override).resolve():
        raise RuntimeError("--rust-exe differs from the selected diagnostics stage")
    provenance = {
        "source": str(source), "path": str(executable), "sha256": dtt.file_sha256(executable),
    }
    if identity is not None:
        provenance.update(sourceRevision=identity["source"]["revision"], receipt=identity["receipt"])
    return source, executable, provenance


def stop_client(client: SwarmClient, shutdowns: dict[str, object]) -> None:
    if client.process is None:
        return
    if client.kind == "mfc":
        live_common.close_app_cleanly(client.process)
        shutdowns[client.name] = {"method": "close"}
    elif client.connected:
        try:
            _, code = rust_client.shutdown_via_rest(
                client.process, client.base_url, client.api_key, request_json=rust_local_ed2k.request_json,
            )
            shutdowns[client.name] = {"method": "rest", "returnCode": code}
        except BaseException:
            rust_client.stop_process_tree(client.process)
            raise
    else:
        rust_client.stop_process_tree(client.process)


def launch_mfc(client: SwarmClient, *, app_exe: Path, seed_dir: Path, artifacts: Path, server_ip: str, ed2k_port: int, timeout: float, crypt: bool = True) -> None:
    profile = live_common.prepare_scenario_profile(seed_dir, artifacts, [], client.name)
    config_dir = Path(profile["config_dir"])
    client.config_dir = config_dir
    client.profile_base = Path(profile["profile_base"])
    if profile.get("incoming_dir"):
        client.incoming_dir = Path(profile["incoming_dir"])
    dtt.configure_client_profile(
        config_dir=config_dir,
        app_exe=app_exe,
        nick=f"swarm-{client.name}",
        tcp_port=client.tcp_port,
        udp_port=client.udp_port,
        ed2k_enabled=True,
        autoconnect=False,
        rest_api_key=client.api_key,
        rest_port=client.rest_port,
        lan_bind_addr=client.ip,
        p2p_bind_addr=client.ip,
        crypt_layer_supported=crypt,
        crypt_layer_requested=crypt,
        crypt_layer_required=False,
    )
    dtt.write_server_met(config_dir / "server.met", address=server_ip, port=ed2k_port, name="swarm-local")
    client.process = live_common.launch_app(app_exe, Path(profile["profile_base"]), minimized_to_tray=True)
    dtt.rest_smoke.wait_for_rest_ready(client.base_url, client.api_key, timeout)
    dtt.add_and_connect_server(
        client.base_url, client.api_key, address=server_ip, port=ed2k_port,
        timeout_seconds=timeout,
    )
    client.connected = True  # add_and_connect_server blocks until connected


def launch_rust(client: SwarmClient, *, rust_exe: Path, rust_repo: Path, artifacts: Path, server_ip: str, ed2k_port: int, timeout: float, base_upload_slots: int | None = None, crypt: bool = True) -> None:
    profile_dir = artifacts / f"{client.name}-profile"
    log_dir = artifacts / f"{client.name}-packet-dump"
    log_dir.mkdir(parents=True, exist_ok=True)
    client.log_dir = log_dir
    client.runtime_dir = profile_dir
    rust_client.write_rust_profile(
        profile_dir,
        rust_repo=rust_repo,
        rest_addr=client.ip,
        rest_port=client.rest_port,
        api_key=client.api_key,
        server_endpoint=f'{server_ip}:{ed2k_port}',
        local_only_discovery=True,
        settings={
            'network.p2p.bindIp': client.ip,
            'network.kadEnabled': False,
            'network.nickname': f'swarm-{client.name}',
            'network.p2p.tcpPort': client.tcp_port,
            'network.p2p.udpPort': client.udp_port,
            'security.obfuscationEnabled': crypt,
            **({'transfers.upload.baseSlots': base_upload_slots, 'transfers.upload.elasticPercent': 0}
               if base_upload_slots is not None else {}),
            'network.connections.connectTimeoutSeconds': 10,
            'network.servers.reconnectIntervalSeconds': 60,
        },
    )
    out = artifacts / f"{client.name}.out"
    client.process = rust_client.start_rust_client_executable(
        rust_exe, profile_dir, out, env=rust_client.local_packet_diagnostics_env(log_dir)
    )
    rust_local_ed2k.wait_for_rest_ready(client.base_url, client.process, out, client.api_key, timeout)
    cross_client.request_json(client.base_url, "POST", "/api/v1/servers/operations/connect", client.api_key)
    status = rust_local_ed2k.wait_for_ed2k_connected(client.base_url, client.api_key, timeout)
    client.connected = True
    client.high_id = status["stats"].get("ed2kHighId")


def set_max_upload_slots(client: SwarmClient, slots: int) -> None:
    """Require the MFC preferences update before measuring contention."""
    request_json(client.base_url, "PATCH", "/api/v1/preferences", client.api_key, {"maxUploadSlots": slots})


def write_compressible(path: Path, size: int) -> str:
    """Writes a highly compressible fixture (repeating text) so the upload path
    exercises OP_COMPRESSEDPART; returns its SHA256. Random fixtures never compress
    below raw size (both clients decline compression), so this is the only way to
    exercise the compression combination on the wire."""

    import hashlib

    # Salt the repeating block with the file stem so each uploader's fixture has a
    # DISTINCT ed2k hash (identical content would collide, and a downloader that
    # already shared that hash would short-circuit the transfer) while staying
    # highly compressible.
    unit = f"emulebb-swarm-{path.stem}-compressible-block\n".encode()
    block = (unit * (8192 // max(1, len(unit)) + 1))[:8192]
    digest = hashlib.sha256()
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("wb") as handle:
        written = 0
        while written < size:
            chunk = block[: min(len(block), size - written)]
            handle.write(chunk)
            digest.update(chunk)
            written += len(chunk)
    return digest.hexdigest()


def wait_for_published_uploader(server, uploader, file_hash: str, size: int, timeout: float) -> None:
    """Require both the search result and a usable GETSOURCES reply."""
    deadline = time.monotonic() + timeout

    def observe():
        row = ed2k_harness.wait_for_server_file(
            server, file_hash, file_size=size, timeout_seconds=max(0, deadline - time.monotonic()),
        )
        # SmartSources can still serve a cached empty list after publication.
        # A search reference alone cannot seed a hash-only download.
        if row["indexed"] and any(endpoint.get("host") == uploader.ip
                                  and endpoint.get("port") == uploader.tcp_port
                                  for endpoint in row["endpoints"]):
            return True
        return None

    rust_local_ed2k.wait_for(observe, timeout_seconds=timeout, interval_seconds=2.0,
                             description=f"server publication of {file_hash} by {uploader.name}",
                             retry_exceptions=())



def share_fixture(uploader: SwarmClient, *, api_key: str, server: ed2k_harness.Ed2kServerLaunch, artifacts: Path, size: int, timeout: float, cell_id: str, compressible: bool = False) -> dict:
    """Publishes one fixture on the uploader and returns its ed2k link + hash + sha256."""

    # Distinct bytes prevent a previous cell's completed job satisfying the next one.
    name = f"swarm-{uploader.name}-{cell_id}.bin"
    share_root = artifacts / f"{uploader.name}-{cell_id}-share"
    fixture = share_root / name
    sha256 = (write_compressible(fixture, size) if compressible else
              dtt.write_fixture_file(fixture, size, seed=int.from_bytes(name.encode(), "little")))
    if uploader.kind == "rust":
        published = cross_client.publish_rust_shared_tree(
            uploader.base_url, api_key, root=share_root, file_name=name, timeout_seconds=timeout
        )
        link = str(published["sharedFiles"]["matched"]["ed2kLink"])
    else:
        dtt.add_emule_shared_file(uploader.base_url, api_key, fixture)
        dtt.reload_emule_shared_files(uploader.base_url, api_key)
        link = str(dtt.wait_for_emule_shared_file_link(uploader.base_url, api_key, file_name=name, timeout_seconds=timeout)["link"])
    link_info = dtt.parse_ed2k_file_link(link)
    file_hash = str(link_info["hash"])
    if int(link_info["size"]) != size:
        raise RuntimeError("Shared link size differs from the selected fixture")
    wait_for_published_uploader(server, uploader, file_hash, size, timeout)
    return {"link": link, "hash": file_hash, "size": int(link_info["size"]), "name": str(link_info["name"]), "sha256": sha256}


def admit_download(client: SwarmClient, share: dict, api_key: str) -> str | None:
    args = client.base_url, api_key, share["link"], share["hash"]
    if client.kind == "rust":
        return dtt.add_download(*args)["jobId"]
    dtt.add_transfer(*args)
    return None


def download_and_verify(downloader: SwarmClient, share: dict, *, api_key: str, timeout: float) -> dict:
    """Require the exact Rust job and delivered file, or the MFC incoming file."""
    job_id = admit_download(downloader, share, api_key)
    if downloader.kind == "rust":
        result = cross_client.wait_for_rust_download_completed(
            downloader.base_url, api_key, job_id, share["hash"],
            expected_size=share["size"], expected_sha256=share["sha256"], timeout_seconds=timeout,
        )
        completed = result["delivery"]["path"]
    else:
        completed = (downloader.incoming_dir or downloader.config_dir) / share["name"]
        dtt.wait_for_completed_file(completed, expected_size=share["size"], expected_sha256=share["sha256"], timeout_seconds=timeout)
    return {"downloader": downloader.name, "ok": True, "path": str(completed), "downloadId": job_id,
            "sha256": share["sha256"]}


def current_diagnostics(client: SwarmClient) -> list[dict]:
    if client.kind == "rust":
        directory, side, pid = client.log_dir, "rust", client.process.pid
    else:
        files = client.diag_files()
        directory = files[0].parent if files else None
        side, pid = "emule", live_common.resolve_app_process_id(client.process)
    if directory is None or not pid:
        raise RuntimeError(f"{client.name} lacks a process-bound diagnostics run")
    return converged_live_wire.load_current_diag_records(
        directory, side=side, process_id=int(pid), allow_incomplete_active_tail=True
    )


def serving_summary(client: SwarmClient) -> dict:
    """Count serving packets only in the selected uploader's current capture."""
    import collections
    opcodes: collections.Counter = collections.Counter()
    tmodes: collections.Counter = collections.Counter()
    for rec in current_diagnostics(client):
        if rec.get("family") != "ed2k_tcp":
            continue
        body = rec.get("body") or {}
        if body.get("flow") != "listener":
            continue
        if body.get("opcodeName"):
            opcodes[body["opcodeName"]] += 1
        if body.get("transportMode"):
            tmodes[body["transportMode"]] += 1
    return {"opcodes": dict(opcodes), "transportModes": dict(tmodes)}


def print_serving_diff(rust_up: SwarmClient | None, mfc_up: SwarmClient | None) -> dict:
    """Prints a side-by-side rust-vs-MFC serving diff and returns it. Feature keys
    that appear on one side only are the interesting divergences to investigate."""

    rs = serving_summary(rust_up) if rust_up else {"opcodes": {}, "transportModes": {}}
    ms = serving_summary(mfc_up) if mfc_up else {"opcodes": {}, "transportModes": {}}
    print("[diff] serving-side ed2k_tcp (rust uploader vs MFC uploader):", flush=True)
    keys = sorted(set(rs["opcodes"]) | set(ms["opcodes"]), key=lambda k: -(rs["opcodes"].get(k, 0) + ms["opcodes"].get(k, 0)))
    for k in keys:
        r, m = rs["opcodes"].get(k, 0), ms["opcodes"].get(k, 0)
        flag = "  <- only-one-side" if (r == 0) != (m == 0) else ""
        print(f"[diff]   {k:28s} rust={r:4d}  mfc={m:4d}{flag}", flush=True)
    print(f"[diff]   transportModes rust={rs['transportModes']} mfc={ms['transportModes']}", flush=True)
    return {"rustUploader": rust_up.name if rust_up else None, "mfcUploader": mfc_up.name if mfc_up else None,
            "rustServing": rs, "mfcServing": ms}


def cell_transfer(uploader: SwarmClient, downloaders: list[SwarmClient], *, api_key: str, server: ed2k_harness.Ed2kServerLaunch, artifacts: Path, size: int, timeout: float, cell_id: str, compressible: bool = False) -> dict:
    """One transfer cell: uploader shares a fixture, each downloader fetches + verifies."""

    print(f"[cell:transfer] uploader={uploader.name} downloaders={[d.name for d in downloaders]} size={size} compressible={compressible}", flush=True)
    share = share_fixture(uploader, api_key=api_key, server=server, artifacts=artifacts, size=size, timeout=timeout, cell_id=cell_id, compressible=compressible)
    results = []
    for d in downloaders:
        r = download_and_verify(d, share, api_key=api_key, timeout=timeout)
        print(f"[cell:transfer]   {d.name} <- {uploader.name}: SHA256 OK", flush=True)
        results.append(r)
    return {"cell": "transfer", "uploader": uploader.name, "hash": share["hash"], "results": results}


def queue_evidence(records: list[dict], *, after: int, peers: set[str], file_hash: str, slot_cap: int) -> dict:
    """Correlate a full queue with this cell's requests and a sent, positive rank."""
    requests: dict[str, int] = {}
    observed: set[str] = set()
    grants: dict[str, int] = {}
    ranked: dict[str, dict] = {}
    max_waiting = 0
    capacity_seq = None
    for rec in records:
        seq = rec["seq"]
        if seq <= after:
            continue
        body = rec.get("body") or {}
        kind = rec.get("family"), rec.get("event")
        if kind == ("sched", "capacity_snapshot"):
            waiting = body.get("waitingSessions")
            if (requests and len(grants) >= slot_cap and body.get("effectiveSlotCap") == slot_cap
                    and body.get("activeSlots") == slot_cap and type(waiting) is int and waiting > max_waiting):
                max_waiting, capacity_seq = waiting, seq
            continue
        if kind != ("ed2k_tcp", "packet") or body.get("flow") != "listener":
            continue
        endpoint = (rec.get("keys") or {}).get("peer") or ""
        address, _, port = endpoint.rpartition(":")
        if address not in peers or not port.isdecimal():
            continue
        op = body.get("opcodeName")
        if body.get("direction") == "recv" and body.get("outcome") == "accepted":
            if op in {"OP_HELLO", "OP_CANCELTRANSFER", "OP_STARTUPLOADREQ"}:
                requests.pop(endpoint, None)
            if op == "OP_STARTUPLOADREQ" and (body.get("payloadHex") or "")[:32].lower() == file_hash.lower():
                requests[endpoint] = seq
                observed.add(address)
        elif (endpoint in requests and body.get("direction") == "send"
              and body.get("outcome") == "send_succeeded"):
            if op == "OP_ACCEPTUPLOADREQ":
                grants[address] = seq
                requests.pop(endpoint)
            elif op in {"OP_QUEUERANKING", "OP_QUEUERANK"}:
                payload = bytes.fromhex(body.get("payloadHex") or "")
                size, width = (12, 2) if op == "OP_QUEUERANKING" else (4, 4)
                rank = int.from_bytes(payload[:width], "little")
                if rank and len(payload) == size and requests[endpoint] < seq:
                    ranked[endpoint] = {"requestSeq": requests[endpoint], "rankSeq": seq, "rank": rank}
    return {
        "ok": len(peers) > slot_cap and observed == peers and max_waiting > 0 and bool(ranked),
        "requesters": sorted(observed), "grants": grants, "rankedPeers": ranked,
        "maxWaitingSessions": max_waiting, "capacitySeq": capacity_seq,
    }


def cell_queuing(uploader: SwarmClient, downloaders: list[SwarmClient], *, api_key: str,
                 server: ed2k_harness.Ed2kServerLaunch, artifacts: Path, size: int,
                 slot_cap: int, timeout: float, cell_id: str) -> dict:
    """Verify contention and rank delivery independently from transfer completion."""
    peers = {d.ip for d in downloaders}
    if len(peers) != len(downloaders) or len(peers) <= slot_cap or slot_cap < 1:
        raise ValueError("Queuing needs more distinct downloaders than upload slots")
    if uploader.kind == "rust":
        # Keep the first downloads active long enough for the remaining requests.
        rust_upload_soak.patch_upload_limit(uploader.base_url, api_key, 64)
    else:
        set_max_upload_slots(uploader, slot_cap)
    share = share_fixture(uploader, api_key=api_key, server=server, artifacts=artifacts,
                          size=size, timeout=timeout, cell_id=cell_id)
    after = max(row["seq"] for row in current_diagnostics(uploader))
    # Source discovery is exercised by the separate transfer cells. Give
    # each contender the same real endpoint so discovery latency cannot
    # serialize both downloads behind the time to send a single small file.
    hinted = {**share, "link": rust_local_ed2k.ed2k_link_with_source(
        share["link"], uploader.ip, uploader.tcp_port,
    )}
    # A previously contacted MFC peer may wait several minutes before reasking.
    # Admit it first. Gate the challengers on a real grant for this fixture.
    order = sorted(downloaders, key=lambda peer: peer.kind != "mfc")
    holders = order[:slot_cap]
    jobs = {peer.name: admit_download(peer, hinted, api_key) for peer in holders}
    evidence = {}

    def observe():
        if uploader.kind == "rust":
            # Rust emits capacity_snapshot on inspection, without a periodic tick.
            cross_client.request_json(uploader.base_url, "GET", "/api/v1/stats", uploader.api_key)
        evidence.update(queue_evidence(current_diagnostics(uploader), after=after, peers=peers,
                                       file_hash=share["hash"], slot_cap=slot_cap))
        if len(jobs) == slot_cap and all(peer.ip in evidence["grants"] for peer in holders):
            for peer in order[slot_cap:]:
                jobs[peer.name] = admit_download(peer, hinted, api_key)
            return None
        return evidence if evidence["ok"] else None

    try:
        rust_local_ed2k.wait_for(observe, timeout_seconds=timeout, interval_seconds=1.0,
                                 description="matched upload queue and rank", retry_exceptions=())
    except rust_local_ed2k.WaitDeadlineExceeded:
        evidence.update(ok=False, reason="No complete queue and rank evidence before the deadline")
    print(f"[cell:queuing] {uploader.name} {evidence}", flush=True)
    return {"cell": "queuing", "uploader": uploader.name, "slotCap": slot_cap, "hash": share["hash"],
            "sourceHint": f"{uploader.ip}:{uploader.tcp_port}",
            "downloaders": len(downloaders), "admissions": jobs, "queueEvidence": evidence,
            "results": [{"uploader": uploader.name, "ok": evidence["ok"]}]}


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    paths = harness_cli_common.prepare_run_paths(
        script_file=__file__,
        suite_name=SUITE_NAME,
        configuration=args.configuration,
        workspace_root=None,
        app_root=args.app_root,
        app_exe=args.app_exe,
        artifacts_dir=args.artifacts_dir,
        keep_artifacts=args.keep_artifacts,
    )
    seed_dir = Path(args.profile_seed_dir).resolve() if args.profile_seed_dir else paths.seed_config_dir
    artifacts = paths.source_artifacts_dir
    server_ip = args.lan_bind_addr
    shutdowns: dict[str, object] = {}
    report: dict[str, object] = {"suite": SUITE_NAME, "status": "running", "clients": [], "shutdowns": shutdowns}
    report["runner_revision"] = dtt.git_head_revision(REPO_ROOT)
    if args.mfc_count:
        report["mfcRuntime"] = {
            "sourceRevision": dtt.git_head_revision(paths.workspace_root / "app" / "emulebb-main"),
            "path": str(Path(args.app_exe).resolve()),
            "sha256": dtt.file_sha256(Path(args.app_exe)),
        }
    if args.rust_count:
        rust_repo, rust_exe, report["rustRuntime"] = selected_rust_runtime(args.rust_exe)
    used_ports: set[int] = set()
    # ed2k_server derives its UDP callback port from ed2k_tcp + 4; reserve that too so
    # HighID assignment works (no UDP -> LowID -> rust session churn).
    server_ed2k = next_free_port(server_ip, used_ports, extra_udp_offset=4)
    used_ports.add(server_ed2k + 4)
    server_admin = next_free_port(server_ip, used_ports)

    # Upstream cannot call back into a private LAN address. Use the same
    # Windows host route and isolated HighID range as the two-client proof.
    _, interface = ed2k_harness.resolve_managed_server_windows_route()
    pool = LanIpPool(interface, prefix_length=32, candidate_network=dtt.RELAYED_REASK_HIGH_ID_NETWORK,
                     first_octet4=args.ip_first_octet4, last_octet4=dtt.RELAYED_REASK_HIGH_ID_LAST_OCTET4)
    clients: list[SwarmClient] = []
    owned = ExitStack()
    try:
        owned.callback(pool.release)
        client_ips = pool.acquire(args.mfc_count + args.rust_count, probe_lan=False)
        print(f"[swarm] provisioned client IPs: {', '.join(client_ips)}", flush=True)

        server_dir = artifacts / "ed2k-server"
        ed2k_server = ed2k_harness.launch_ed2k_server(
            workspace_root=paths.workspace_root,
            server_dir=server_dir,
            ed2k_port=server_ed2k,
            admin_port=server_admin,
            token=args.api_key,
            admin_address=server_ip,
            ed2k_address=client_ips[0],
            advertised_address_override=client_ips[0],
            hairpin_lan_clients=True,
            repo_override=args.ed2k_server_repo,
            exe_override=args.ed2k_server_exe,
        )
        owned.callback(ed2k_harness.stop_process, ed2k_server.process)
        report["serverBuild"] = ed2k_server.build
        print(f"[swarm] ed2k_server server on {ed2k_server.ed2k_host}:{ed2k_server.ed2k_port} (admin {ed2k_server.admin_base_url})", flush=True)

        ip_iter = iter(client_ips)
        for i in range(args.mfc_count):
            ip = next(ip_iter)
            tcp, udp, rest = (pick_ports(ip, used_ports, 1)[0] for _ in range(3))
            c = SwarmClient("mfc", i, ip, tcp, udp, rest, args.api_key)
            owned.callback(stop_client, c, shutdowns)
            print(f"[swarm] launching {c.name} on {ip} (tcp {tcp}/udp {udp}/rest {rest})", flush=True)
            launch_mfc(c, app_exe=Path(args.app_exe), seed_dir=seed_dir, artifacts=artifacts,
                       server_ip=ed2k_server.ed2k_host, ed2k_port=ed2k_server.ed2k_port, timeout=args.rest_ready_timeout_seconds,
                       crypt=args.crypt == "on")
            clients.append(c)
        # Prefer an uploader that has not already served the same MFC peer.
        queuing = bool(args.cell) and "queuing" in args.cell
        for j in range(args.rust_count):
            ip = next(ip_iter)
            tcp, udp, rest = (pick_ports(ip, used_ports, 1)[0] for _ in range(3))
            c = SwarmClient("rust", j, ip, tcp, udp, rest, args.api_key)
            owned.callback(stop_client, c, shutdowns)
            slots = args.queue_slot_cap if (queuing and j == args.rust_count - 1) else None
            print(f"[swarm] launching {c.name} on {ip} (ed2k {tcp}/kad {udp}/rest {rest})"
                  + (f" uploadSlots={slots}" if slots is not None else ""), flush=True)
            launch_rust(c, rust_exe=rust_exe, rust_repo=rust_repo, artifacts=artifacts,
                        server_ip=ed2k_server.ed2k_host, ed2k_port=ed2k_server.ed2k_port,
                        timeout=args.server_connect_timeout_seconds, base_upload_slots=slots,
                        crypt=args.crypt == "on")
            clients.append(c)

        for c in clients:
            report["clients"].append({
                "name": c.name, "ip": c.ip, "tcp": c.tcp_port, "udp": c.udp_port,
                "rest": c.rest_port, "connected": c.connected, "highId": c.high_id,
            })
            print(f"[swarm] {c.name:8s} {c.ip:15s} connected={c.connected} highId={c.high_id}", flush=True)

        connected = sum(1 for c in clients if c.connected)
        report["status"] = "connected" if connected == len(clients) else "partial"
        print(f"[swarm] roster: {connected}/{len(clients)} connected to the local server", flush=True)

        if args.cell and connected == len(clients):
            rusts = [c for c in clients if c.kind == "rust"]
            mfcs = [c for c in clients if c.kind == "mfc"]
            common = dict(api_key=args.api_key, server=ed2k_server, artifacts=artifacts,
                          size=args.fixture_size_bytes, timeout=args.transfer_timeout_seconds)
            cells_out: list[dict] = []
            report["cells"] = cells_out
            for number, cellname in enumerate(args.cell, start=1):
                common["cell_id"] = f"{number}-{cellname}"
                if cellname == "transfer":
                    # Exercise BOTH upload paths so rust-serving and MFC-serving diff:
                    # a rust uploader to mixed downloaders, then an MFC uploader.
                    if rusts:
                        up = rusts[0]
                        downs = [c for c in (mfcs[:1] + rusts[1:2]) if c is not up]
                        if downs:
                            cells_out.append(cell_transfer(up, downs, compressible=args.compressible, **common))
                    if mfcs:
                        up = mfcs[0]
                        downs = [c for c in (rusts[:1] + mfcs[1:2]) if c is not up]
                        if downs:
                            cells_out.append(cell_transfer(up, downs, compressible=args.compressible, **common))
                elif cellname == "queuing":
                    up = rusts[-1] if rusts else mfcs[0]
                    downs = [c for c in clients if c is not up]
                    cells_out.append(cell_queuing(up, downs, slot_cap=args.queue_slot_cap, **common))
            # Per-combination diff: rust-serving vs MFC-serving the same fixture.
            transfer_cells = [c for c in cells_out if c.get("cell") == "transfer"]
            if transfer_cells:
                by_name = {c.name: c for c in clients}
                rust_up = next((by_name[c["uploader"]] for c in transfer_cells
                                if by_name.get(c["uploader"]) and by_name[c["uploader"]].kind == "rust"), None)
                mfc_up = next((by_name[c["uploader"]] for c in transfer_cells
                               if by_name.get(c["uploader"]) and by_name[c["uploader"]].kind == "mfc"), None)
                if rust_up or mfc_up:
                    report["servingDiff"] = print_serving_diff(rust_up, mfc_up)
            failures = [r for cell in cells_out for r in cell.get("results", []) if not r.get("ok")]
            report["status"] = "cells_ok" if cells_out and not failures else "cells_failed"
            print(f"[swarm] cells: {len(cells_out)} run, {len(failures)} failed check(s)", flush=True)

        if args.keep_up and report["status"] in ("connected", "cells_ok"):
            print("[swarm] Ctrl-C to stop and release the temporary addresses", flush=True)
            try:
                while True:
                    time.sleep(5.0)
            except KeyboardInterrupt:
                pass
        return 0 if report["status"] in ("connected", "cells_ok") else 1
    except BaseException:
        report["status"] = "failed"
        raise
    finally:
        try:
            owned.close()
        except BaseException:
            report["status"] = "teardown_failed"
            raise
        finally:
            report_path = artifacts / "swarm-report.json"
            report_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    raise SystemExit(main())
