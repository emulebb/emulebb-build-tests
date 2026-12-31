"""Offline qualification of the isolated publisher, receipt and browse controls."""

from __future__ import annotations

import json
from contextlib import ExitStack
from copy import deepcopy
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from emule_test_harness import (
    multi_client, native_kad_nat as lab, native_kad_nat_guest as guest, native_peer_browse as browse,
    rust_client, rust_ed2k, workspace_layout,
)
from emule_test_harness.script_modules import load_script_module

PIN = "b" * 40
FLAGS = ["--configuration", "Release", "--verify-linux-peer-browse", "--amule-revision", PIN]
USER = "ab" * 16


@pytest.fixture(scope="module")
def matrix():
    return load_script_module("test_linux_browse_matrix", "multi-client-p2p-matrix.py")


@pytest.mark.parametrize("extra", [
    ["--lan-bind-addr", "198.51.100.1"], ["--verify-peer-browse"], ["--ed2k-server-exe", "server"],
    ["--configuration", "Debug"], ["--amule-revision", "short"], ["--amule-daemon-exe", "override"],
])
def test_linux_matrix_rejects_host_controls_and_unpinned_inputs(matrix, extra):
    assert matrix.parse_args(FLAGS).verify_linux_peer_browse
    with pytest.raises(SystemExit):
        matrix.parse_args(FLAGS + extra)
    with pytest.raises(SystemExit):
        matrix.parse_args(["--verify-linux-peer-browse"])
    with pytest.raises(SystemExit):
        matrix.parse_args(["--verify-peer-browse"])


@pytest.fixture
def pair(tmp_path):
    files = {name: tmp_path / name for name in ("emulebb-rust-diagnostics", "amuled", "amulecmd", "amule-media-probe")}
    for name, path in files.items():
        path.write_bytes(name.encode("ascii"))
    digests = {name: guest._sha256(path) for name, path in files.items()}
    receipt = {"schema": multi_client.AMULE_BUILD_SCHEMA, "target": multi_client.AMULE_LINUX_TARGET,
               "revision": PIN, "source_url": multi_client.AMULE_SOURCE_URL,
               "binaries": {name: digest for name, digest in digests.items() if name.startswith("amule")}}
    (tmp_path / "amule-build.json").write_text(json.dumps(receipt), encoding="utf-8")
    return {"case": guest.BROWSE, "amule": PIN, "sha256": digests,
            "executables": {name: str(path) for name, path in files.items()}}


@pytest.mark.parametrize("fault", ["missing", "stale", "moved", "receipt", "wrong-build", "extra"])
def test_guest_rechecks_the_exact_linux_probe(pair, tmp_path, fault):
    assert guest._verified_native(pair).source_revision == PIN
    probe = tmp_path / "amule-media-probe"
    if fault == "missing":
        del pair["executables"][probe.name]
    elif fault == "stale":
        probe.write_bytes(b"drift")
    elif fault == "moved":
        other = tmp_path / "unrelated"
        other.mkdir()
        (other / probe.name).write_bytes(probe.read_bytes())
        pair["executables"][probe.name] = str(other / probe.name)
    elif fault == "extra":
        pair["sha256"]["unrelated"] = "0" * 64
    else:
        path = tmp_path / "amule-build.json"
        receipt = json.loads(path.read_text(encoding="utf-8"))
        if fault == "receipt":
            receipt["binaries"][probe.name] = "a" * 64
        else:
            receipt["singleTransport"] = "utp"
        path.write_text(json.dumps(receipt), encoding="utf-8")
    with pytest.raises(ValueError):
        guest._verified_native(pair)


def test_peer_lab_confines_the_publisher_to_the_private_bridge(monkeypatch, tmp_path):
    bridge, command, check, peer = Mock(), Mock(), Mock(), Mock()
    monkeypatch.setattr(lab, "_open_private_bridge", bridge)
    monkeypatch.setattr(lab, "_command", command)
    monkeypatch.setattr(lab, "_new_namespace", lambda owned: peer)
    monkeypatch.setattr(lab, "_check_routes", check)
    with ExitStack() as owned:
        for address in (lab.RELAY, "127.0.0.1"):
            with pytest.raises(ValueError):
                lab.open_peer_lab(owned, (), profiles=tmp_path, publisher=address)
        assert lab.open_peer_lab(owned, (), profiles=tmp_path, publisher=browse.PUBLISHER) is peer
    bridge.assert_called_once_with((), (lab.RELAY,), profiles=tmp_path)
    assert [call.args for call in check.call_args_list] == [(peer,), (None,)]
    assert [call.args for call in peer.ip.call_args_list] == [
        ("addr", "add", browse.PUBLISHER + "/24", "dev", "client"), ("link", "set", "client", "up"),
    ]
    assert all(call.args[0] == "ip" and "default" not in call.args for call in command.call_args_list)


def _packet(seq, opcode, name, payload, *, sent=False):
    frame = b"\xe3" + (len(payload) + 1).to_bytes(4, "little") + bytes([opcode]) + payload
    body = {
        "direction": "send" if sent else "recv", "outcome": "send_succeeded" if sent else "accepted",
        "flow": "peer_browse", "transportMode": "plaintext", "obfuscated": False,
        "protocolMarker": 0xE3, "protocolName": "ed2k", "opcode": opcode, "opcodeName": name,
        "rawLen": len(frame), "rawHex": frame.hex(), "clearFrameLen": len(frame), "clearFrameHex": frame.hex(),
        "payloadLen": len(payload), "payloadHex": payload.hex(), "payloadHexTruncated": False,
    }
    return {"schema": "diag_event_v2", "family": "ed2k_tcp", "event": "packet", "client": "rust",
            "seq": seq, "ts": "2026-12-31T00:00:00Z", "body": body,
            "keys": {"peer": browse.ENDPOINT, "protocolMarker": 0xE3, "opcode": opcode}}


@pytest.fixture
def controls(matrix):
    dtt = matrix.dtt
    files = []
    data = b"\x06\0shared"
    payload = data + b"\x03\0\0\0"
    for name, (size, digest, leaf) in browse.catalog(dtt).items():
        literal = r"head\tail.bin" if name == digest else name
        payload += browse.ed2k_wire.encode_offer_file(file_hash=bytes.fromhex(digest), name=literal, size=size)[4:]
        row = {"fileHash": digest, "displayName": name, "sizeBytes": size, "directory": leaf}
        if name == dtt.NATIVE_BROWSE_MEDIA:
            row["peerMetadata"] = {"rating": 4, "artist": "Example Artist", "title": "Example Title",
                                   "album": "Example Album", "bitrateKbps": 128, "lengthSeconds": 3, "codec": "mp3"}
        files.append(row)
    records = (
        _packet(3, 0x4C, "OP_HELLOANSWER", bytes.fromhex(USER)),
        _packet(5, 0x5F, "OP_ASKSHAREDDIRSANS", b"\x01\0\0\0" + data),
        _packet(6, 0x5E, "OP_ASKSHAREDFILESDIR", data, sent=True),
        _packet(7, 0x60, "OP_ASKSHAREDFILESDIRANS", payload),
    )
    proof = {"endpoint": browse.ENDPOINT, "userHash": USER, "peerId": "1", "lastSuccessfulAt": 12,
             "jobId": "2", "sourceId": "3", "jobRemainedStopped": True, "exits": {"rust": 0, "amule": 0},
             "listing": {"browseId": "4", "status": "complete", "offset": 0, "total": 3, "files": files},
             "snapshot": {"savedAt": 12, "offset": 0, "total": 3, "files": deepcopy(files[::-1])},
             "wire": browse.wire_evidence(records, USER)}
    browse.require_evidence(dtt, proof)
    return proof, records


@pytest.mark.parametrize("fault", ["sanitized", "hash", "title", "rating-only", "sparse", "fallback", "snapshot",
                                  "sibling", "failed-shutdown", "progress", "order", "type"])
def test_native_listing_is_not_sufficient_without_exact_controls(matrix, controls, fault):
    proof, _ = controls
    sparse, fallback, media = proof["listing"]["files"]
    if fault == "sanitized":
        proof["wire"]["payloadHex"] = proof["wire"]["payloadHex"].replace(b"head\\".hex(), b"head-".hex())
    elif fault == "hash":
        proof["wire"]["payloadHex"] = proof["wire"]["payloadHex"].replace(fallback["fileHash"], "00" * 16)
    elif fault == "title":
        media["peerMetadata"]["title"] = "wrong"
    elif fault == "rating-only":
        media["peerMetadata"] = {"rating": 4}
    elif fault == "type":
        media["peerMetadata"]["lengthSeconds"] = 3.0
    elif fault == "sparse":
        sparse["peerMetadata"] = {}
    elif fault == "fallback":
        fallback["displayName"] = "tail.bin"
    elif fault == "sibling":
        sparse["fileHash"] = media["fileHash"]
    elif fault == "snapshot":
        proof["snapshot"]["files"][0]["peerMetadata"]["rating"] = 1
    elif fault == "failed-shutdown":
        proof["exits"]["rust"] = 1
    elif fault == "progress":
        proof["jobRemainedStopped"] = False
    else:
        proof["wire"]["request"] = proof["wire"]["answer"]
    if fault != "snapshot":
        proof["snapshot"]["files"] = deepcopy(proof["listing"]["files"])
    with pytest.raises(RuntimeError):
        browse.require_evidence(matrix.dtt, proof)


@pytest.mark.parametrize("fault", ["hello", "truncated", "directory", "endpoint", "flow", "send"])
def test_wire_requires_a_matching_native_exchange(controls, fault):
    _, records = controls
    if fault == "truncated":
        records[3]["body"]["payloadHexTruncated"] = True
    elif fault == "directory":
        records[2]["body"]["payloadHex"] = b"\x06\0other!".hex()
    elif fault == "endpoint":
        records[1]["keys"]["peer"] = lab.RELAY + ":123"
    elif fault == "flow":
        records[3]["body"]["flow"] = "native_download"
    elif fault == "send":
        records[2]["body"]["outcome"] = "send_failed"
    with pytest.raises(RuntimeError):
        browse.wire_evidence(records, "ff" * 16 if fault == "hello" else USER)


def test_linux_rest_browse_is_a_disconnected_stopped_job(matrix, controls, monkeypatch):
    proof, _ = controls
    size, digest, _ = browse.catalog(matrix.dtt)[browse.SPARSE]
    item = {"id": "2", "hash": digest, "state": "stopped", "intent": "stopped", "progress": 0}
    source = {"id": "3", "address": browse.PUBLISHER, "port": lab.READER.tcp, "viewSharedFiles": False}
    roster = {"id": "1", "endpoint": browse.ENDPOINT, "userHash": USER, "lastSuccessfulAt": 12}
    request = Mock(side_effect=[item, {"data": [source]}, {}, {"browseId": "4"}, proof["listing"],
                                {"data": [roster]}, proof["snapshot"], item])
    monkeypatch.setattr(browse.rest, "request_json", request)
    result = browse._browse(matrix.dtt, "private")
    assert result["jobRemainedStopped"] and result["snapshot"] == proof["snapshot"]
    calls = request.call_args_list
    assert calls[0].args[4] == {"intent": "stopped", "source": {
        "type": "ed2k-link", "link": f"ed2k://|file|Sample.bin|{size}|{digest.upper()}|sources,{browse.ENDPOINT}|/",
    }}
    assert calls[3].args[1:3] == ("POST", "/api/v1/downloads/2/sources/3/operations/browse")
    assert calls[4].args[2].endswith("/browse/4?limit=10")
    assert calls[6].args[2] == "/api/v1/peers/1/browse-snapshot?limit=10"
    assert "private" not in json.dumps(result)


@pytest.mark.parametrize("fault", [None, "receipt", "guest-failure"])
def test_linux_matrix_retains_an_exact_standalone_receipt(matrix, controls, pair, tmp_path, monkeypatch, fault):
    import io

    directory = tmp_path / "result"
    rust = tmp_path / "emulebb-rust"
    paths = pair["executables"]
    selected = guest._verified_native(pair)
    monkeypatch.setattr(guest, "os", SimpleNamespace(name="nt"))
    monkeypatch.setattr(matrix.harness_cli_common, "reject_windows_temp_path", Mock())
    monkeypatch.setattr(matrix.harness_cli_common, "prepare_run_paths", Mock(side_effect=AssertionError))
    monkeypatch.setattr(matrix, "resolve_windows_client_inventory", Mock(side_effect=AssertionError))
    monkeypatch.setattr(matrix.dtt, "get_workspace_output_root", lambda: tmp_path)
    monkeypatch.setattr(matrix.dtt, "resolve_selected_workspace_repo", lambda *args: rust)
    monkeypatch.setattr(matrix.dtt, "git_head_revision", lambda root: "a" * 40)
    monkeypatch.setattr(matrix.dtt, "resolve_amule_client", Mock(return_value=selected))
    monkeypatch.setattr(workspace_layout, "resolve_rust_openapi_contract", lambda: tmp_path / "contract")
    verified = Mock(return_value={"executable": paths["emulebb-rust-diagnostics"], "source": {"revision": "c" * 40}})
    monkeypatch.setattr(rust_client, "verified_runtime_stage", verified)
    monkeypatch.setattr(rust_ed2k, "wsl_path", lambda path, distro: str(path))
    process = Mock()
    process.proxy.stdin = io.BytesIO()
    process.wait.return_value = 1 if fault == "guest-failure" else 0
    stop = Mock()
    monkeypatch.setattr(rust_client, "stop_process_tree", stop)

    def run(*args, **kwargs):
        assert kwargs["python_script"] and args[2] == directory / "browse-guest.log"
        proof, _ = controls
        proof.update(runnerRevision="a" * 40, amuleRevision=PIN, sourceRevision="c" * 40,
                     executableSha256=pair["sha256"]["emulebb-rust-diagnostics"],
                     browseCase=guest.BROWSE, executables=pair["sha256"].copy())
        if fault == "receipt":
            del proof["executables"]["amule-media-probe"]
        (directory / guest.BROWSE_RECEIPT).write_text(json.dumps(proof), encoding="utf-8")
        return process

    monkeypatch.setattr(rust_ed2k, "start_wsl_managed_executable", run)
    args = [*FLAGS, "--artifacts-dir", str(directory)]
    assert matrix.main(args) == int(bool(fault))
    verified.assert_called_once_with(rust, tmp_path, diagnostics=True, target=guest.TARGET_TRIPLE)
    assert matrix.dtt.resolve_amule_client.call_args.kwargs["require_media_probe"] is True
    stop.assert_called_once_with(process)
    report = json.loads((directory / "multi-client-p2p-matrix-result.json").read_text(encoding="utf-8"))
    assert report["status"] == ("failed" if fault else "passed")
    assert report["scenarios"][0]["id"] == "rust-browses-linux-amule"
    with pytest.raises(FileExistsError):
        matrix.main(args)


@pytest.mark.parametrize("fault", [None, "loss", "wrong-pid", "early-exit"])
def test_guest_owns_private_runtime_and_requires_lossless_shutdown(matrix, controls, pair, tmp_path, monkeypatch, fault):
    proof, records = controls
    native = guest._verified_native(pair)
    pair.update(directory=str(tmp_path), rust=str(tmp_path / "rust"), openapi=str(tmp_path / "schema"))
    monkeypatch.setattr(browse, "load_script_module", Mock(return_value=matrix.dtt))
    monkeypatch.setattr(lab, "open_peer_lab", Mock())
    monkeypatch.setattr(browse, "_publisher", Mock(return_value=("publisher", "control", {})))
    monkeypatch.setattr(browse, "_browse", Mock(return_value=proof))
    monkeypatch.setattr(rust_client, "write_rust_profile", Mock())
    monkeypatch.setattr(rust_client, "local_packet_diagnostics_env", Mock(return_value={}))
    process = SimpleNamespace(pid=42)
    monkeypatch.setattr(rust_client, "spawn_rust_daemon", Mock(return_value=process))
    monkeypatch.setattr(rust_client, "stop_process_tree", Mock())
    monkeypatch.setattr(browse.rest, "wait_for_rest_ready", Mock())
    health = {"processId": 41 if fault == "wrong-pid" else 42, "runId": "selected"}
    monkeypatch.setattr(browse.rest, "request_json", Mock(return_value={"diagnosticWriter": health}))
    check = Mock(return_value=("droppedEvents=1",) if fault == "loss" else ())
    monkeypatch.setattr(browse.diag_event_runs, "diagnostic_writer_health_violations", check)
    load = Mock(return_value=SimpleNamespace(records=records))
    monkeypatch.setattr(browse.diag_event_runs, "load_exact_diag_run_snapshot", load)
    monkeypatch.setattr(rust_client, "shutdown_via_rest", Mock(return_value=({}, 0)))
    shutdown = Mock(return_value={"return_code": 0, "already_exited": fault == "early-exit"})
    monkeypatch.setattr(browse.amule_client, "shutdown_daemon", shutdown)
    with ExitStack() as owned:
        if fault:
            with pytest.raises(RuntimeError, match="lossless|before EC"):
                browse.observe(owned, pair, (), native)
            load.assert_not_called()
        else:
            result = browse.observe(owned, pair, (), native)
            assert result["runId"] == "selected"
            assert load.call_args.kwargs == {"client": "rust", "run_id": "selected", "process_id": 42}
            assert rust_client.write_rust_profile.call_args.kwargs["api_key"] not in json.dumps(result)
    check.assert_called_once_with(health)
    rust_client.stop_process_tree.assert_called_once_with(process)
    profile = rust_client.write_rust_profile.call_args.kwargs
    assert profile["local_only_discovery"] and profile["replace_servers"]
    assert profile["rest_addr"] == "127.0.0.1"
    assert profile["settings"]["network.p2p.bindIp"] == lab.RELAY
    assert profile["server_endpoint"].startswith(lab.RELAY + ":")
    assert rust_client.spawn_rust_daemon.call_args.kwargs["command_prefix"] == lab.CLIENT_COMMAND
