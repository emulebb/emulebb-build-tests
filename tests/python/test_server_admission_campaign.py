"""Offline evidence checks for the registered listener-admission control."""

import json
import socket
import struct
import time
from contextlib import nullcontext
from ipaddress import IPv4Address
from types import SimpleNamespace

import pytest

from emule_test_harness import ed2k_server_state_campaign as entry
from emule_test_harness import ed2k_wire as wire
from emule_test_harness import server_admission_campaign as campaign
from emule_test_harness import server_admission_recheck as promotion


pytestmark = pytest.mark.unit
ROUTE = campaign.Route("172.16.2.5", 26661, "172.16.2.1", "192.0.2.241", 26662)
HIGH = int.from_bytes(IPv4Address(ROUTE.forward).packed, "little")
HASH = bytes(range(16))
ARGS = ["--server-admission", "--rust-repo", "rust", "--server-revision", "d" * 40]


def test_saturated_listener_has_a_valid_independent_upload_limit():
    limits = campaign.LIMITS
    assert limits["network.connections.maxConnections"] == campaign.CAP == 2
    for field in ("network.connections.maxHalfOpenConnections", "transfers.maxParallelDownloadPeers",
                  "transfers.upload.baseSlots"):
        assert 0 < limits[field] <= campaign.CAP
    assert limits["transfers.upload.elasticPercent"] == 0


@pytest.mark.parametrize("argv", [
    ARGS[:-2], ARGS[1:], ARGS + ["--ed2k-server-exe", "unverified"],
    ARGS + ["--firewall-recheck"], ARGS + ["--ed2k-server-repo", "other"],
])
def test_admission_requires_one_pinned_stage(argv):
    with pytest.raises(SystemExit):
        entry.parse_args(argv)


def test_opt_in_does_not_fetch_or_run_scripted_server(monkeypatch, tmp_path):
    monkeypatch.setattr(entry, "get_required_emule_workspace_root", lambda: tmp_path)
    monkeypatch.setattr(entry, "get_workspace_output_root", lambda: tmp_path)
    monkeypatch.setattr(entry, "git_revision", lambda _path: "b" * 40)
    monkeypatch.setattr(entry.ed2k_server, "launch_ed2k_server", lambda **kw: pytest.fail("unexpected launch"))
    monkeypatch.setattr(entry, "execute_firewall_recheck", lambda *args: pytest.fail("unexpected scripted control"))

    def execute(repo, directory, timeout, revision):
        assert repo.name == "rust" and directory.is_relative_to(tmp_path)
        assert timeout == 30 and revision == "d" * 40
        return {"modes": []}

    monkeypatch.setattr(campaign, "execute_server_admission", execute)
    result, path = entry.run_campaign(entry.parse_args(ARGS))
    assert result == json.loads(path.read_text(encoding="utf-8"))
    assert result["scope"] == "isolated-rust-server-admission"


def test_rechecks_follow_both_modes_on_one_verified_upstream_stage(monkeypatch, tmp_path):
    calls = []
    revision = "d" * 40
    exe = tmp_path / "stage" / "bin" / "server"
    receipt = {"sourceRevision": revision}
    server = campaign.rust_ed2k
    monkeypatch.setattr(campaign, "os", SimpleNamespace(name="nt", environ={}))
    monkeypatch.setattr(campaign, "get_workspace_output_root", lambda: tmp_path)
    monkeypatch.setattr(campaign.rust_client, "verified_runtime_stage", lambda *_: {"executable": "daemon"})
    monkeypatch.setattr(server, "resolve_server_exe", lambda override: exe)
    monkeypatch.setattr(server, "verify_server_stage", lambda *_: receipt)
    monkeypatch.setattr(server, "is_current_server_source", lambda value: value is receipt)
    monkeypatch.setattr(campaign, "choose_server_ports", lambda: (ROUTE.port, 44101))
    monkeypatch.setattr(campaign.ed2k_server, "resolve_managed_server_windows_route",
                        lambda: (ROUTE.server, ROUTE.bridge))
    monkeypatch.setattr(campaign, "_managed_bridge", lambda *_: ROUTE.bridge)
    aliases = [ROUTE.forward, "192.0.2.242", "192.0.2.243"]
    pool = SimpleNamespace(acquire=lambda count, probe_lan: aliases[:count])
    monkeypatch.setattr(campaign, "LanIpPool", lambda *args, **kwargs: nullcontext(pool))
    def config(*args, **kw):
        assert kw["get_sources_cache_seconds"] == 120
        assert kw["hairpin_lan_clients"] is True and kw["advertised_address"] == ROUTE.forward

    monkeypatch.setattr(server, "build_server_config", config)
    monkeypatch.setattr(server, "wsl_path", lambda *_: "server.toml")
    monkeypatch.setattr(server, "start_wsl_managed_executable", lambda path, *args, **kw: calls.append(path))
    monkeypatch.setattr(server, "stop_process", lambda *_: calls.append("stop"))
    monkeypatch.setattr(server, "wait_for_admin_health", lambda *_: None)
    monkeypatch.setattr(campaign.ed2k_server, "ed2k_server_control", lambda *_: object())
    monkeypatch.setattr(campaign, "free_lan_port_with_udp_offset", lambda *_: ROUTE.tcp)
    monkeypatch.setattr(campaign, "_run_mode", lambda **kw: calls.append(kw["mode"]["obfuscation"]))

    def recheck(**kw):
        assert kw["route"] == ROUTE and kw["reader"] == aliases[1]
        calls.append((kw["directory"].name, kw.get("accept")))
        kw["result"]["verified"] = True

    monkeypatch.setattr(promotion, "run_promotion", recheck)
    monkeypatch.setattr(promotion, "run_rotation", recheck)
    with pytest.raises(entry.StateCampaignFailure, match="upstream tip"):
        campaign.execute_server_admission(tmp_path, tmp_path / "wrong", 30, "a" * 40)
    assert calls == []
    report = campaign.execute_server_admission(tmp_path, tmp_path / "run", 30, revision)
    assert calls == [exe, False, True, ("promotion", None), ("highIdPortChanged", True),
                     ("highIdPortRefused", False), "stop"]
    assert report["serverBuild"] == receipt and report["catalogClaims"] == []
    for case in ("promotion", "highIdPortChanged", "highIdPortRefused"):
        assert report[case]["verified"]


def test_plain_opening_and_answer_require_exact_advertised_identity():
    name = b"ed2k-server-probe"
    hello = wire.peer_hello_payload(HASH, HIGH, ROUTE.port, ((wire.CT_EMULE_VERSION, 42),))
    hello = hello[:23] + struct.pack("<IBHBH", 2, 2, 1, 1, len(name)) + name + hello[27:]
    raw = wire.encode_frame(wire.OP_HELLO, hello)
    sender, receiver = socket.socketpair()
    with sender, receiver:
        sender.sendall(raw)
        record = {}
        assert campaign._opening(receiver, ROUTE, time.monotonic() + 1, record) == raw
        assert record == {"transport": "plain", "helloHex": raw.hex()}
    answer = wire.peer_hello_payload(HASH, 0, ROUTE.tcp, ((wire.CT_EMULE_UDPPORTS, 0),))[1:]
    response = wire.encode_frame(wire.OP_HELLOANSWER, answer)
    assert campaign._plain_answer(response, HASH, ROUTE.tcp) == response.hex()
    for user_hash, port in ((HASH, ROUTE.port), (bytes(16), ROUTE.tcp)):
        with pytest.raises(RuntimeError, match="wrong Rust peer"):
            campaign._plain_answer(response, user_hash, port)


def _trial(case, high, obfuscated=False, fallback=False):
    events = []
    attempts = []
    address = f"addr={ROUTE.destination}"
    if case == "closed":
        events.extend((f"probe_identity: connect failed {address}", 'hairpin: no verified answer reason="connect refused"'))
    else:
        for index in range(2 if fallback else 1):
            peer = f"{ROUTE.server}:{59000 + index}"
            crypt = obfuscated and index == 0
            attempt = {"transport": "obfuscated" if crypt else "plain", "serverPeer": peer,
                       "daemonPeer": f"{ROUTE.bridge}:{58000 + index}", "fromDaemon": 0}
            attempts.append(attempt)
            events.append(f"probe_identity: connected {address} local=Some({peer})")
            if crypt:
                events.append(f"probe_identity: sent obfuscated handshake {address}")
            if crypt and fallback:
                events.append("hairpin: obfuscated probe refused, retrying in the clear")
            elif high:
                attempt["fromDaemon"] = 80
                if crypt:
                    events.append(f"probe_identity: obfuscated handshake accepted {address}")
                else:
                    attempt["helloAnswerHex"] = "e3"
                events.extend((f"probe_identity: frame {address} opcode=0x4C", "hairpin: client verified"))
            else:
                events.append("hairpin: no verified answer")
    events.append(f"client logged in ip={ROUTE.bridge} id={HIGH if high else 73} high_id={str(high).lower()}")
    return {"case": case, "highId": high, "attempts": attempts, "serverEvents": events}


@pytest.mark.parametrize("case,high,obfuscated,fallback", [
    ("below-cap", True, False, False), ("saturated", False, False, False),
    ("saturated", False, True, True), ("saturated", True, True, False),
    ("released", True, True, False), ("closed", False, True, False),
])
def test_control_classifies_real_assignment_across_transport_and_cap(case, high, obfuscated, fallback):
    trial = _trial(case, high, obfuscated, fallback)
    campaign._verify_probe(ROUTE, trial, obfuscated)
    assert trial["assignedId"] == (HIGH if high else 73)
    assert trial["helloCompleted"] is high


@pytest.mark.parametrize("prior,replacement", [
    ("opcode=0x4C", "opcode=0x01"), (f"id={HIGH}", "id=74"), ("client verified", "no verified answer"),
    ("local=Some", "local=None"), (ROUTE.destination, "192.0.2.241:26663"), ("handshake accepted", "handshake rejected"),
])
def test_high_id_requires_matching_identity_evidence(prior, replacement):
    trial = _trial("below-cap", True, True)
    trial["serverEvents"] = [line.replace(prior, replacement) for line in trial["serverEvents"]]
    with pytest.raises(RuntimeError):
        campaign._verify_probe(ROUTE, trial, True)


def test_initial_probe_of_a_translated_high_id_must_match_the_exact_grant():
    trial = _trial("below-cap", True)
    trial["serverEvents"] = [line.replace(ROUTE.destination, f"{ROUTE.forward}:51001")
                             for line in trial["serverEvents"]]
    campaign._verify_probe(ROUTE, trial, False, advertised_port=51001)
    for port in (ROUTE.tcp, 5100, 51002):
        with pytest.raises(RuntimeError, match="misdirected"):
            campaign._verify_probe(ROUTE, trial, False, advertised_port=port)


def test_transient_needs_the_original_probe_to_survive_one_real_slot_release():
    trial = _trial("transient", True)
    attempt = trial["attempts"][0]
    with pytest.raises(RuntimeError, match="Slot release"):
        campaign._verify_probe(ROUTE, trial, False)
    attempt.update(heldBeforeReleaseMs=300, remainingOrdinaryPeers=1)
    campaign._verify_probe(ROUTE, trial, False)
    attempt["remainingOrdinaryPeers"] = 0
    with pytest.raises(RuntimeError, match="Slot release"):
        campaign._verify_probe(ROUTE, trial, False)


def test_early_reply_or_close_is_not_a_successful_wait(monkeypatch):
    holders = [object(), object()]
    monkeypatch.setattr(campaign, "select", lambda *_: ([object()], [], []))
    with pytest.raises(RuntimeError, match="before one slot"):
        campaign._release_one(object(), holders, {})
    assert len(holders) == 2


def test_closed_requires_a_refusal_and_no_accepted_connection():
    trial = _trial("closed", False)
    trial["serverEvents"][1] = 'hairpin: no verified answer reason="connect timeout"'
    with pytest.raises(RuntimeError, match="refused"):
        campaign._verify_probe(ROUTE, trial, False)


def test_server_and_selected_daemon_must_agree():
    row = {"current": True, "address": ROUTE.server, "port": ROUTE.port}
    status = {"servers": {"connected": True, "ed2kIdState": "low", "currentServer": row},
              "stats": {"ed2kConnected": True, "ed2kHighId": True},
              "network": {"diagnostics": {"ed2kServerVerdict": "low_id"}}}
    clients = [{"ip": ROUTE.bridge, "high_id": False}]
    assert campaign._join_assignment(status, clients, ROUTE) is None
    status["stats"]["ed2kHighId"] = False
    assert campaign._join_assignment(status, clients, ROUTE)["daemonIdState"] == "low"
    row["port"] += 1
    with pytest.raises(RuntimeError, match="selected server"):
        campaign._join_assignment(status, clients, ROUTE)


def test_cap_evidence_must_cover_each_exact_forward_including_fallback(tmp_path):
    trial = _trial("saturated", False, True, True)
    directory = tmp_path / "logs"
    directory.mkdir()
    path = directory / "emulebb-rust.jsonl"
    for index, attempt in enumerate(trial["attempts"]):
        message = f"refusing inbound eD2k connection from {attempt['daemonPeer']}: at concurrent-connection cap"
        with path.open("a", encoding="utf-8") as output:
            print(json.dumps({"target": campaign.LISTENER, "fields": {"message": message}}), file=output)
        if index == 0:
            with pytest.raises(RuntimeError, match="cap rejection"):
                campaign._check_rejections(tmp_path, trial)
    campaign._check_rejections(tmp_path, trial)
    assert all(attempt["capRefused"] for attempt in trial["attempts"])
