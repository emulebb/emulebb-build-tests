"""Native Linux aMule publisher for the isolated peer-browse matrix row.

The filename containing a backslash must be created on the private tmpfs.
A Windows path, or a list synthesized by the test, cannot prove that the
native publisher actually sent that filename.
"""

from __future__ import annotations

import re
import secrets
from contextlib import ExitStack
from operator import itemgetter
from pathlib import Path

from . import amule_client, diag_event_runs, ed2k_wire, native_kad_nat as lab, rust_client, rust_local_ed2k as rest
from .diag_event_diff import ed2k_tcp_packet_views
from .ini import upsert_ini_section_value
from .script_modules import load_script_module
from .scripted_actions import _md4_digest

PUBLISHER = "198.51.100.42"
ENDPOINT = f"{PUBLISHER}:{lab.READER.tcp}"
BASE = f"http://127.0.0.1:{lab.TARGET.control}"
SHARE = "shared"
SPARSE = "Sample.bin"
LITERAL = r"head\tail.bin"


def fixtures(dtt) -> dict[str, bytes]:
    return {SPARSE: b"a" * 2048, LITERAL: b"b" * 4096, dtt.NATIVE_BROWSE_MEDIA: dtt.native_browse_silent_mp3()}


def catalog(dtt) -> dict[str, tuple[int, str, str]]:
    # All three are single-part controls. Rust substitutes the lowercase
    # hash for an unsafe display name without discarding its siblings.
    result = {}
    for name, data in fixtures(dtt).items():
        digest = _md4_digest(data).hex()
        result[digest if name == LITERAL else name] = (len(data), digest, SHARE)
    return result


def _publisher(owned: ExitStack, dtt, profiles: Path, native, peer):
    config = profiles / "amule"
    share = profiles / SHARE
    share.mkdir()
    for name, data in fixtures(dtt).items():
        path = share / name
        if path.parent != share or path.name != name:
            raise ValueError("Literal Unix filenames require a native Linux filesystem")
        with path.open("xb") as stream:
            stream.write(data)

    ec = {"ec_port": lab.READER.control, "ec_password": secrets.token_hex(24)}
    amule_client.configure_profile(
        config_dir=config, incoming_dir=profiles / "incoming", temp_dir=profiles / "temp",
        shared_dir=share, nick="BrowseFixture", tcp_port=lab.READER.tcp, udp_port=lab.READER.udp,
        allow_peer_browse=True, bind_address=PUBLISHER, **ec,
    )
    conf = config / "amule.conf"
    settings = upsert_ini_section_value(conf.read_text(encoding="utf-8"), "eMule", "Autoconnect", "0")
    rated = catalog(dtt)[dtt.NATIVE_BROWSE_MEDIA][1]
    settings = upsert_ini_section_value(settings, rated.upper(), "Rate", "4")
    rust_client.write_private_text(conf, upsert_ini_section_value(settings, "MediaMetadata", "Enabled", "1"))

    def prefix():
        return [*peer.client_prefix(), "env", f"HOME={config}", f"TMPDIR={config}"]

    control = amule_client.NamespaceControl(native.control_executable, config, prefix)
    daemon = amule_client.launch_daemon(native.executable, config, command_prefix=tuple(prefix()))
    owned.callback(rust_client.stop_process_tree, daemon)
    amule_client.wait_for_control(control, timeout_seconds=60, **ec)
    amule_client.wait_for_shared_file_count(control, expected=3, timeout_seconds=60, **ec)
    return daemon, control, ec


def _browse(dtt, key: str) -> dict:
    """Browse a stopped source with no prior connection, identity or discovery."""
    size, digest, _ = catalog(dtt)[SPARSE]
    link = rest.ed2k_link_with_source(amule_client.file_link(SPARSE, size, digest), PUBLISHER, lab.READER.tcp)
    admission = rest.request_json(BASE, "POST", "/api/v1/downloads", key,
                                  {"source": {"type": "ed2k-link", "link": link}, "intent": "stopped"})
    job = rest.require_download_id(admission, expected_hash=digest)
    sources = f"/api/v1/downloads/{job}/sources"
    rows = rest.api_rows(rest.request_json(BASE, "GET", sources + "?limit=2", key))
    if (admission.get("state") != "stopped" or admission.get("intent") != "stopped"
            or len(rows) != 1 or rows[0].get("address") != PUBLISHER or rows[0].get("port") != lab.READER.tcp
            or rows[0].get("userHash") is not None or rows[0].get("viewSharedFiles") is not False):
        raise RuntimeError("Expected one disconnected, hashless native publisher on a stopped job")
    source_id = rest.canonical_download_id(rows[0].get("id"))
    # Start the peer runtime only after admission. The unused local endpoint
    # is the only server entry. No server, Kad node or source lookup is needed.
    rest.request_json(BASE, "POST", "/api/v1/servers/operations/connect", key, {})
    action = f"{sources}/{source_id}/operations/browse"
    browse_id = rest.request_json(BASE, "POST", action, key, expected_status=200).get("browseId")
    if not isinstance(browse_id, str) or not re.fullmatch("[0-9]+", browse_id):
        raise RuntimeError("Missing native peer browse identity")

    def completed():
        page = rest.request_json(BASE, "GET", f"{action}/{browse_id}?limit=10", key)
        if page.get("browseId") != browse_id:
            raise RuntimeError("Unexpected native peer browse identity")
        return None if page.get("status") == "pending" else page

    live = rest.wait_for(completed, timeout_seconds=30, interval_seconds=0.1,
                         description="native Linux peer browse", retry_exceptions=())
    if live.get("status") != "complete":
        raise RuntimeError(f"Native Linux peer browse ended with {live.get('status')!r}")

    def saved():
        peers = rest.api_rows(rest.request_json(BASE, "GET", "/api/v1/peers?limit=10", key))
        hits = [row for row in peers if row.get("endpoint") == ENDPOINT and row.get("lastSuccessfulAt") is not None]
        if not hits:
            return None
        if len(hits) != 1:
            raise RuntimeError("Ambiguous native publisher identity")
        peer = hits[0]
        path = f"/api/v1/peers/{peer['id']}/browse-snapshot?limit=10"
        snapshot = rest.request_json(BASE, "GET", path, key)
        return {"endpoint": ENDPOINT, "userHash": peer["userHash"], "peerId": peer["id"],
                "lastSuccessfulAt": peer["lastSuccessfulAt"], "snapshot": snapshot}

    result = rest.wait_for(saved, timeout_seconds=15, interval_seconds=0.1,
                           description="saved native Linux browse", retry_exceptions=())
    after = rest.download_detail(BASE, key, job, expected_hash=digest)
    if (after["intent"], after["state"], after["progress"]) != ("stopped", "stopped", admission["progress"]):
        raise RuntimeError("Peer browse changed the stopped download")
    return {**result, "listing": live, "jobId": job, "sourceId": source_id, "jobRemainedStopped": True}


def wire_evidence(records: tuple[dict, ...], user_hash: str) -> dict:
    """Pin one reply to its directory request and the saved peer's actual HELLO."""
    packets = [packet for packet in ed2k_tcp_packet_views(records)
               if packet["flow"] == "peer_browse" and packet["remote_addr"] == ENDPOINT]
    sequences = {}
    requested = {}
    for packet in packets:
        seq = packet["event_seq"]
        name = packet["opcode_name"]
        payload = bytes.fromhex(packet["payload_hex"])
        if packet["direction"] == "recv" and packet["outcome"] == "accepted":
            if name == "OP_HELLOANSWER" and payload[:16].hex() == user_hash.lower():
                sequences["hello"] = seq
            elif name == "OP_ASKSHAREDDIRSANS" and "hello" in sequences:
                sequences["directories"] = seq
            elif name == "OP_ASKSHAREDFILESDIRANS":
                end = 2 + int.from_bytes(payload[:2], "little")
                directory = payload[:end]
                if directory in requested and int.from_bytes(payload[end:end + 4], "little") == 3:
                    return {**sequences, "request": requested[directory], "answer": seq, "payloadHex": payload.hex()}
        elif (packet["direction"] == "send" and packet["outcome"] == "send_succeeded"
              and name == "OP_ASKSHAREDFILESDIR" and "directories" in sequences):
            requested[payload] = seq
    raise RuntimeError("Missing the native publisher's directory request and three-file reply")


def require_evidence(dtt, result: dict) -> None:
    """Recompute the three independent controls on the host and in the guest."""
    live, saved = result["listing"], result["snapshot"]
    if (result["endpoint"] != ENDPOINT or not re.fullmatch("[0-9a-fA-F]{32}", result["userHash"])
            or result["jobRemainedStopped"] is not True or result["exits"] != {"rust": 0, "amule": 0}
            or saved["savedAt"] is None or saved["savedAt"] != result["lastSuccessfulAt"]
            or saved.get("offset") != 0 or saved.get("total") != 3 or len(live["files"]) != 3
            or sorted(live["files"], key=itemgetter("fileHash")) != sorted(saved["files"], key=itemgetter("fileHash"))):
        raise RuntimeError("Native Linux browse snapshot, lifecycle or publisher mismatch")
    expected = catalog(dtt)
    dtt.verify_native_browse_catalog(None, live, expected, sparse_name=SPARSE, probe="amule-helper-present")
    wire = result["wire"]
    seq = [wire[key] for key in ("hello", "directories", "request", "answer")]
    if not all(type(value) is int and value >= 0 for value in seq) or seq != sorted(set(seq)):
        raise RuntimeError("Invalid native peer browse packet sequence")
    payload = bytes.fromhex(wire["payloadHex"])
    end = 2 + int.from_bytes(payload[:2], "little")
    if payload[end:end + 4] != b"\x03\0\0\0":
        raise RuntimeError("Native browse wire reply must contain exactly three offers")
    # The embedded file vector has the classic OFFERFILES shape. Decode
    # the actual filename tag so a substring elsewhere cannot pass.
    offers = ed2k_wire.decode_offer_files(payload[end:], include_types=True)
    actual = {(row["fileHash"], row["name"], row["sizeLow"], row["sizeHigh"] or 0) for row in offers}
    wanted = {(digest, LITERAL if display == digest else display, size, 0)
              for display, (size, digest, _) in expected.items()}
    if actual != wanted:
        raise RuntimeError("Native browse wire names, sizes or hashes differ from the Linux fixtures")


def observe(owned: ExitStack, config: dict, parent: tuple[str, ...], native) -> dict:
    dtt = load_script_module("native_browse_fixture", "deterministic-two-client-transfer.py")
    directory = Path(config["directory"])
    profiles = directory / "private-profiles"
    peer = lab.open_peer_lab(owned, parent, profiles=profiles, publisher=PUBLISHER)
    daemon, control, ec = _publisher(owned, dtt, profiles, native, peer)
    profile = profiles / "rust"
    key = secrets.token_hex(24)
    rust_client.write_rust_profile(
        profile, rust_repo=Path(config["rust"]), openapi_contract=Path(config["openapi"]),
        rest_addr="127.0.0.1", rest_port=lab.TARGET.control, api_key=key,
        server_endpoint=f"{lab.RELAY}:4661", replace_servers=True, local_only_discovery=True,
        settings={"network.ed2kEnabled": True, "network.servers.autoReconnect": False,
                  "network.p2p.bindIp": lab.RELAY, "network.p2p.tcpPort": lab.TARGET.tcp,
                  "network.p2p.udpPort": lab.TARGET.udp, "storage.incomingDirectory": str(profile / "incoming")},
    )
    diagnostics = directory / "diagnostics" / "rust"
    env = rust_client.local_packet_diagnostics_env(diagnostics)
    env.update(HOME=str(profile), TMPDIR=str(profile))
    output = directory / "rust.log"
    with output.open("x", encoding="utf-8") as log:
        rust = rust_client.spawn_rust_daemon(
            Path(config["executables"]["emulebb-rust-diagnostics"]), profile, output_handle=log,
            env=env, command_prefix=lab.CLIENT_COMMAND,
        )
    owned.callback(rust_client.stop_process_tree, rust)
    rest.wait_for_rest_ready(BASE, rust, output, key, 60)
    result = _browse(dtt, key)
    health = rest.request_json(BASE, "GET", "/api/v1/diagnostics", key)["diagnosticWriter"]
    faults = diag_event_runs.diagnostic_writer_health_violations(health)
    if faults or health["processId"] != rust.pid:
        raise RuntimeError(f"Missing lossless packet diagnostics for the native Linux run: {faults}")
    _, rust_exit = rust_client.shutdown_via_rest(rust, BASE, key, request_json=rest.request_json)
    shutdown = amule_client.shutdown_daemon(daemon, control, **ec)
    if shutdown["already_exited"]:
        raise RuntimeError("Native publisher exited before EC shutdown")
    trace = diag_event_runs.load_exact_diag_run_snapshot(
        diagnostics.glob("*.jsonl"), client="rust", process_id=rust.pid, run_id=health["runId"],
    )
    result.update(exits={"rust": rust_exit, "amule": shutdown["return_code"]},
                  wire=wire_evidence(trace.records, result["userHash"]), runId=health["runId"], processId=rust.pid)
    require_evidence(dtt, result)
    return result
