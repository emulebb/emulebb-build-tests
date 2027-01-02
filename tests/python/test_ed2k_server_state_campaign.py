from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import pytest

from emule_test_harness import ed2k_server_state_campaign as campaign


@pytest.mark.unit
@pytest.mark.parametrize("fault", ["none", "stale-tcp", "udp-missing", "no-refusal", "no-reset", "too-close", "early-tcp"])
def test_same_port_restart_requires_the_gateway_and_daemon_to_agree(fault):
    import struct

    from emule_test_harness.nat_lease_campaign import EXTERNAL_ADDRESS, LOOPBACK
    from emule_test_harness.nat_pmp_gateway import TCP_MAPPING, UDP_MAPPING, NatPmpGateway

    tcp, udp = 4662, 4672
    ports = {(TCP_MAPPING, tcp): tcp, (UDP_MAPPING, udp): udp}
    gateway = NatPmpGateway(EXTERNAL_ADDRESS, ports, initial_epoch={"no-reset": 0, "too-close": 2}.get(fault, 900),
                            clock=lambda: 100.0)

    def request(opcode, port):
        gateway.reply(struct.pack("!BBHHHI", 0, opcode, 0, port, port, 12))

    request(TCP_MAPPING, tcp)
    request(UDP_MAPPING, udp)
    gateway.restart(ports, refuse=TCP_MAPPING)
    if fault != "no-refusal":
        request(TCP_MAPPING, tcp)
    if fault != "udp-missing":
        request(UDP_MAPPING, udp)
    if fault == "early-tcp":
        gateway.refuse_nonzero_requests(False)
        request(TCP_MAPPING, tcp)
    listener = {"role": "ed2k_peer_tcp", "localAddress": f"{LOOPBACK}:{tcp}", "advertisedPort": tcp,
                "gatewayGrant": {"externalAddress": f"{EXTERNAL_ADDRESS}:{tcp}"} if fault == "stale-tcp" else None}
    datagram = {"role": "kad_udp", "localAddress": f"{LOOPBACK}:{udp}", "advertisedPort": udp,
                "gatewayGrant": {"externalAddress": f"{EXTERNAL_ADDRESS}:{udp}"}}

    def observe():
        return campaign._udp_only_after_restart(
            gateway, tcp, udp, lambda: {"network": {"diagnostics": {"endpoints": [listener, datagram]}}},
        )

    if fault in ("early-tcp", "no-reset", "too-close"):
        with pytest.raises(RuntimeError, match="epoch rollback|UDP-only"):
            observe()
    elif fault == "none":
        assert observe() == {"tcp": listener, "udp": datagram}
    else:
        assert observe() is None


@pytest.mark.unit
def test_default_campaign_uses_builder_and_records_launched_archive(monkeypatch, tmp_path: Path) -> None:
    exe = tmp_path / "bin" / "ed2k-server"
    exe.parent.mkdir()
    exe.write_bytes(b"upstream server")
    source = {"sourceRevision": "1" * 40, "sha256": campaign.sha256_file(exe)}
    monkeypatch.setattr(campaign, "get_required_emule_workspace_root", lambda: tmp_path / "root")
    monkeypatch.setattr(campaign, "get_workspace_output_root", lambda: tmp_path / "output")
    monkeypatch.setattr(campaign, "choose_server_ports", lambda: (40001, 40002))
    monkeypatch.setattr(campaign, "git_revision", lambda _tests: "2" * 40)
    monkeypatch.setattr(campaign, "execute_state_machine", lambda **_kwargs: {})
    monkeypatch.setattr(campaign.ed2k_server, "stop_process", lambda _: None)

    def launch(**kwargs):
        assert kwargs["workspace_root"] == tmp_path / "root" / "workspaces" / "workspace"
        assert kwargs["repo_override"] is None and kwargs["exe_override"] is None
        return SimpleNamespace(
            server_exe=exe, build={"source_build": source}, health={},
            ed2k_host="127.0.0.1", ed2k_port=40001, process=SimpleNamespace(poll=lambda: 0),
        )

    monkeypatch.setattr(campaign.ed2k_server, "launch_ed2k_server", launch)
    report, _ = campaign.run_campaign(campaign.parse_args([]))
    assert report["serverUpstreamRevision"] == source["sourceRevision"]
    assert report["serverExecutableSha256"] == source["sha256"]
    assert "serverForkRevision" not in report


@pytest.mark.unit
@pytest.mark.parametrize("args", [
    ["--firewall-recheck"], ["--rust-repo", "rust"],
    ["--firewall-recheck", "--rust-repo", "rust", "--login-preferences"],
    ["--firewall-recheck", "--rust-repo", "rust", "--search-metadata"],
    ["--firewall-recheck", "--rust-repo", "rust", "--ed2k-server-exe", "other"],
    ["--firewall-recheck", "--rust-repo", "rust", "--ed2k-server-repo", "other"],
    ["--firewall-recheck", "--rust-repo", "rust", "--timeout-seconds", "nan"],
])
def test_firewall_control_requires_one_isolated_registered_target(args):
    with pytest.raises(SystemExit):
        campaign.parse_args(args)


@pytest.mark.unit
@pytest.mark.parametrize("fail", [False, True])
def test_firewall_control_skips_upstream_and_preserves_partial_results(tmp_path, monkeypatch, fail):
    assert not campaign.parse_args([]).firewall_recheck
    output = tmp_path / "output"
    monkeypatch.setattr(campaign, "get_required_emule_workspace_root", lambda: tmp_path / "root")
    monkeypatch.setattr(campaign, "get_workspace_output_root", lambda: output)
    monkeypatch.setattr(campaign, "git_revision", lambda _: "3" * 40)
    monkeypatch.setattr(campaign, "choose_server_ports", lambda: pytest.fail("Unexpected upstream ports"))
    monkeypatch.setattr(campaign.ed2k_server, "launch_ed2k_server", lambda **_: pytest.fail("Unexpected server"))
    state = {"sessions": [{"loginPort": 4662}], "catalogClaims": []}
    rust = tmp_path / "rust"

    def execute(repo, directory, timeout):
        assert repo == rust.resolve() and directory.is_relative_to(output) and timeout == 30
        if fail:
            raise campaign.StateCampaignFailure(ValueError("no reply"), state)
        return state

    monkeypatch.setattr(campaign, "execute_firewall_recheck", execute)
    args = campaign.parse_args(["--firewall-recheck", "--rust-repo", str(rust)])
    if fail:
        with pytest.raises(campaign.StateCampaignFailure):
            campaign.run_campaign(args)
    else:
        campaign.run_campaign(args)
    report_file, = (output / "reports").rglob("report.json")
    report = campaign.json.loads(report_file.read_text(encoding="utf-8"))
    assert report["scope"] == "isolated-rust-firewall-recheck"
    assert report["stateMachine"] == state
    assert report["status"] == ("failed" if fail else "passed")
    assert "serverUpstreamRevision" not in report


@pytest.mark.unit
@pytest.mark.parametrize("fault", ["none", "early", "stale", "server", "moved", "pending", "verdict"])
def test_firewall_barrier_joins_ordered_marker_to_selected_assignment(fault):
    frames = []
    stream = SimpleNamespace(sendall=frames.append, getsockname=lambda: ("127.0.0.1", 4661))
    selected = {"users": 101, "current": True, "address": "127.0.0.1", "port": 4661}
    state = {"servers": {"currentServer": selected, "connected": True, "ed2kIdState": "low"},
             "stats": {"ed2kHighId": False},
             "network": {"diagnostics": {"ed2kServerVerdict": "low_id", "ed2kCallbackRefreshPending": True}}}
    if fault == "early":
        state["stats"]["ed2kHighId"] = True
    elif fault == "stale":
        state["servers"]["ed2kIdState"] = "high"
    elif fault == "server":
        selected["port"] += 1
    elif fault == "moved":
        selected["current"] = False
    elif fault == "pending":
        state["network"]["diagnostics"]["ed2kCallbackRefreshPending"] = False
    elif fault == "verdict":
        state["network"]["diagnostics"]["ed2kServerVerdict"] = "high_id"
    # The first sample can straddle packet handling, so trust only the
    # sample taken after the ordered status marker was observed.
    samples = iter([{"servers": {"currentServer": selected}}, state])

    def barrier():
        return campaign._firewall_barrier(stream, lambda: next(samples), users=101,
                                           high=False, pending=True, timeout=1)

    if fault == "none":
        assert barrier()["idState"] == "low"
        marker = campaign.ed2k_wire.decode_frame_bytes(frames[0])
        assert marker.opcode == campaign.ed2k_wire.OP_SERVERSTATUS
        assert campaign.ed2k_wire.decode_server_status(marker.payload) == {"users": 101, "files": 1}
    else:
        with pytest.raises(RuntimeError, match="selected server assignment"):
            barrier()


@pytest.mark.unit
def test_published_row_requires_exact_hash_name_size_and_source_state() -> None:
    row = {
        "hash": campaign.FILE_HASH.hex().upper(),
        "name": campaign.FILE_NAME,
        "size": campaign.FILE_SIZE,
        "sources": 1,
        "complete_sources": 1,
    }

    assert campaign.assert_published_row(row) is row

    with pytest.raises(RuntimeError, match="differs"):
        campaign.assert_published_row({**row, "size": campaign.FILE_SIZE + 1})


@pytest.mark.unit
def test_source_assertion_requires_lowid_port_and_obfuscated_identity() -> None:
    result = {
        "sources": [
            {
                "kind": "low-id",
                "client_id": 7,
                "host": None,
                "port": 41662,
                "user_hash": campaign.PUBLISHER_HASH.hex().upper(),
            }
        ]
    }

    source = campaign.assert_single_lowid_source(
        result,
        publisher_port=41662,
        require_user_hash=True,
    )
    assert source["client_id"] == 7

    with pytest.raises(RuntimeError, match="omitted or changed"):
        campaign.assert_single_lowid_source(
            {"sources": [{**result["sources"][0], "user_hash": None}]},
            publisher_port=41662,
            require_user_hash=True,
        )


@pytest.mark.unit
def test_exact_search_row_ignores_unrelated_results() -> None:
    expected = {"hash": campaign.FILE_HASH.hex().upper()}
    rows = [{"hash": "00" * 16}, expected]

    assert campaign.exact_search_row(rows) is expected


@pytest.mark.unit
def test_state_machine_failure_keeps_partial_transcript(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class FailingClient:
        def __init__(self, _host: str, _port: int, _timeout: float) -> None:
            self.transcript: list[dict[str, object]] = []

        def connect(self) -> None:
            self.transcript.append({"direction": "connect"})

        def login(self, **_kwargs: object) -> dict[str, object]:
            self.transcript.append({"direction": "send", "opcode": "login"})
            raise RuntimeError("synthetic login failure")

        def close(self) -> None:
            return None

    monkeypatch.setattr(campaign.ed2k_wire, "Ed2kWireClient", FailingClient)

    with pytest.raises(campaign.StateCampaignFailure) as raised:
        campaign.execute_state_machine(host="127.0.0.1", port=4661, timeout_seconds=1)

    assert isinstance(raised.value.cause, RuntimeError)
    assert raised.value.evidence["states"] == ["disconnected"]
    assert raised.value.evidence["failure"] == {
        "type": "RuntimeError",
        "message": "synthetic login failure",
    }
    assert raised.value.evidence["transcripts"]["publisher"] == [
        {"direction": "connect"},
        {"direction": "send", "opcode": "login"},
    ]


@pytest.mark.unit
def test_metadata_check_is_separate_from_the_default_and_login_campaigns():
    assert not campaign.parse_args([]).search_metadata
    assert campaign.parse_args(["--search-metadata"]).search_metadata
    with pytest.raises(SystemExit):
        campaign.parse_args(["--search-metadata", "--login-preferences"])


@pytest.mark.unit
@pytest.mark.parametrize("fault", [
    "none", "tcp", "udp", "udp-hash", "udp-size",
    "media-tcp-echo", "media-udp-echo", "media-tcp-extra", "media-tcp-name",
    "media-udp-hash", "media-udp-size",
])
def test_search_comparison_checks_votes_and_keeps_mixed_query_evidence(fault):
    votes = [0x64CC, 0x64CC, 0x64CC, 0x64FF, 0x64FF, 0x6499, None]
    files = ["Sample.2.mkv", "Sample.3.mkv", "Sample.Delta.mkv"]

    class Peer:
        def __init__(self, pages, channel):
            self.ratings = iter([*votes[:2], None, *votes[3:]] if fault == channel else votes)
            self.pages = iter(pages)
            self.offers = []
            self.channel = channel
            self.media = []

        def offer_file(self, *, file_hash, name, size, rating=None):
            if file_hash == campaign.FILE_HASH:
                self.offers.append(rating)

        def search_encoded(self, payload, *, include_rating=False, include_media_text=False):
            if include_media_text:
                self.media.append(payload.hex())
                row = {"name": files[2], "hash": "03" * 16, "size": campaign.FILE_SIZE, "media_text": {}}
                if len(self.media) == 2 and fault.startswith(f"media-{self.channel}-"):
                    field = fault.split("-")[-1]
                    if field == "echo":
                        row["media_text"] = {"title": ""}
                    elif field == "extra":
                        return [row, row]
                    else:
                        row[field] = None
                return [row]
            if include_rating:
                assert payload == campaign.ed2k_wire.encode_hash_search(campaign.FILE_HASH)
                return [{
                    "hash": campaign.FILE_HASH.hex().upper(), "name": campaign.FILE_NAME,
                    "size": campaign.FILE_SIZE, "sources": 1, "complete_sources": 1,
                    "packed_rating": next(self.ratings),
                }]
            return [
                {"name": files[i], "hash": f"{i + 1:02X}" * 16, "size": campaign.FILE_SIZE}
                for i in next(self.pages)
            ]

    all_files = [2, 1, 0]
    publisher = Peer([all_files], "tcp")
    observer = Peer([all_files, [2], all_files, [0], [0], [2] if fault == "tcp" else [2, 0]], "tcp")
    udp = Peer([all_files, [2], all_files, [0], [0], [2, 1] if fault == "udp" else [2, 0]], "udp")
    requests = []

    def search_udp(tree, count, include_media_text=False):
        requests.append((tree.hex(), count))
        rows = udp.search_encoded(tree, include_rating=len(requests) <= 7, include_media_text=include_media_text)
        if len(requests) == 13 and fault.startswith("udp-"):
            rows[0][fault[4:]] = None
        assert len(rows) == count
        return rows

    checks = {}
    differences = campaign._search_metadata(publisher, observer, checks, search_udp)
    assert publisher.offers == [4, 4, 6, 5, 0, 3, None]
    expected = ["rating[3]"] if fault in ("tcp", "udp") else []
    if fault.startswith("media-"):
        expected.append("mediaText.album")
    elif fault != "none":
        expected.append("sample AND (delta OR 2)")
    assert differences == expected
    assert checks["repeatVotes"][-1]["observer"] is None
    assert checks["repeatVotes"][-1]["udpObserver"] is None
    queries = checks["mixedTerms"]
    assert len(requests) == 16
    assert requests[7:13] == [(q["payload"], len(q["expected"])) for q in queries.values()]
    expressions = [
        (b"\x00\x00\x01\x06\x00sample\x02\x05\x00delta\x01\x00" + bytes([tag])).hex()
        for tag in (0xD0, 0xD1, 0xD2)
    ]
    assert requests[13:] == [(tree, 1) for tree in expressions]
    assert observer.media == udp.media == expressions
    assert list(checks["mediaText"]) == ["artist", "album", "title"]
    target = {"name": files[2], "hash": "03" * 16, "size": campaign.FILE_SIZE, "media_text": {}}
    for tree, query in zip(expressions, checks["mediaText"].values()):
        assert query["payload"] == tree and query["expected"] == target
        if fault == "none":
            assert query["tcpRows"] == query["udpRows"] == [target]
    assert queries["sample"]["udpObserved"] == sorted(files)
    assert len(queries) == 6
    assert bytes.fromhex(queries['sample "2"']["payload"]) == b'\x01\x0a\x00sample "2"'
    assert bytes.fromhex(queries["sample AND (delta OR 2)"]["payload"]) == (
        b"\x00\x00\x01\x06\x00sample\x00\x01\x01\x05\x00delta\x01\x01\x002"
    )


@pytest.mark.unit
@pytest.mark.parametrize("fault", ["none", "silence", "extra"])
def test_udp_search_observations_keep_distinct_endpoints_until_the_last_reply(monkeypatch, fault):
    opened = []

    class Probe:
        closed = False

        def __enter__(self):
            self.local = ("127.0.0.1", 49000 + len(opened))
            opened.append(self)
            return self

        def __exit__(self, *_args):
            self.closed = True

        def bind(self, address):
            assert address == ("127.0.0.1", 0)

        def getsockname(self):
            return self.local

        def connect(self, address):
            assert address == ("127.0.0.1", 24571)

        def settimeout(self, timeout):
            assert 0 < timeout <= 10

        def send(self, packet):
            assert packet == bytes.fromhex("e3 90 01000000 89 0e 01 01 0100 32")
            return len(packet)

        def recv(self, size):
            assert not self.closed and size >= 28
            if fault == "silence":
                raise TimeoutError("no datagram")
            return b"\xe3\x99" + bytes(26)

    def compare(_publisher, _observer, _checks, ask):
        for count in (1, 2):
            assert len(ask(bytes.fromhex("01 0100 32"), count)) == count
        assert ask(bytes.fromhex("01 0100 32"), 1, include_media_text=True)[0]["media_text"] == {}
        return []

    def inspect(pending, _write, _error, _timeout):
        assert pending == opened and not any(s.closed for s in opened)
        return (pending[:1] if fault == "extra" else [], [], [])

    monkeypatch.setattr(campaign, "socket", SimpleNamespace(
        AF_INET=2, SOCK_DGRAM=2, socket=lambda *_args: Probe(),
    ))
    monkeypatch.setattr(campaign, "select", SimpleNamespace(select=inspect))
    monkeypatch.setattr(campaign, "_search_metadata", compare)
    observer = SimpleNamespace(host="127.0.0.1", port=24567, timeout_seconds=10)
    checks = {}
    if fault == "none":
        assert campaign._observe_search_metadata(None, observer, checks) == []
        assert [q["localPort"] for q in checks["udpSearches"]] == [49000, 49001, 49002]
        assert [len(q["rows"]) for q in checks["udpSearches"]] == [1, 2, 1]
        assert "media_text" not in checks["udpSearches"][0]["rows"][0]
    elif fault == "silence":
        with pytest.raises(TimeoutError):
            campaign._observe_search_metadata(None, observer, checks)
        assert checks["udpSearches"][0]["rows"] == []
    else:
        with pytest.raises(RuntimeError, match="additional UDP"):
            campaign._observe_search_metadata(None, observer, checks)
    assert opened and all(s.closed for s in opened)


@pytest.mark.unit
def test_udp_search_observation_refuses_an_unselected_server_before_opening_a_socket(monkeypatch):
    monkeypatch.setattr(campaign.ed2k_server, "resolve_managed_server_windows_route",
                        lambda: ("10.0.0.2", "10.0.0.1"))
    monkeypatch.setattr(campaign, "socket", SimpleNamespace())
    for host, port in [("127.0.0.1", 4661), ("192.0.2.8", 24567)]:
        with pytest.raises(RuntimeError, match="fixture"):
            campaign._observe_search_metadata(None, SimpleNamespace(host=host, port=port), {})


@pytest.mark.unit
def test_login_comparison_is_explicit_and_structured_records_are_bounded():
    assert not campaign.parse_args([]).login_preferences
    assert campaign.parse_args(["--login-preferences"]).login_preferences
    report = {}
    campaign._preference_records('build progress\nLOGIN_CONTROLS={}\nLOGIN_TRIAL={"marker": 1}\n', report)
    assert report == {"controls": {}, "trials": [{"marker": 1}]}
    with pytest.raises(RuntimeError, match="Multiple login controls"):
        campaign._preference_records("LOGIN_CONTROLS={}\nLOGIN_CONTROLS={}\n", {})
    with pytest.raises(RuntimeError, match="extra login trial"):
        campaign._preference_records("LOGIN_TRIAL={}\n" * 11, {})


@pytest.mark.unit
def test_login_comparison_retires_owned_aliases_and_preserves_failed_trial(monkeypatch):
    from emule_test_harness import lan_ip_pool

    class Aliases:
        released = False

        def __enter__(self):
            return self

        def __exit__(self, *_exc):
            self.released = True

        def acquire(self, count, *, probe_lan):
            assert count == 2 and not probe_lan
            return ["192.0.2.241", "192.0.2.242"]

    aliases = Aliases()
    monkeypatch.setattr(lan_ip_pool, "LanIpPool", lambda *_args, **_kwargs: aliases)
    monkeypatch.setattr(campaign, "_preference_command", lambda _: (["builder"], {"builder": Path("builder")}))
    monkeypatch.setattr(campaign, "_clean_revision", lambda _: "3" * 40)
    monkeypatch.setattr(campaign.ed2k_server, "resolve_managed_server_windows_route", lambda: ("10.0.0.2", "10.0.0.1"))

    def run(command, **kwargs):
        assert command == ["builder"]
        plan = campaign.json.loads(kwargs["env"]["EMULEBB_TEST_LOGIN_WITNESS"])
        assert plan["server"] == "10.0.0.2:24567"
        assert plan["observer"] != plan["subject"]
        return SimpleNamespace(returncode=1, stdout='LOGIN_TRIAL={"marker":1}\n')

    monkeypatch.setattr(campaign.subprocess, "run", run)
    with pytest.raises(campaign.StateCampaignFailure, match="Managed Rust login witness") as failure:
        campaign.execute_login_preferences("10.0.0.2", 24567)
    assert aliases.released
    assert failure.value.evidence["trials"] == [{"marker": 1}]
    assert failure.value.evidence["catalogClaims"] == []


@pytest.mark.unit
def test_login_comparison_rejects_invalid_bridge_before_leasing_addresses(monkeypatch):
    from emule_test_harness import lan_ip_pool

    monkeypatch.setattr(lan_ip_pool, "LanIpPool", lambda *_args, **_kwargs: pytest.fail("unexpected lease"))
    monkeypatch.setattr(campaign, "_preference_command", lambda _: (["builder"], {}))
    monkeypatch.setattr(campaign.ed2k_server, "resolve_managed_server_windows_route",
                        lambda: ("10.0.0.2", "192.0.2.1"))
    with pytest.raises(campaign.StateCampaignFailure, match="private fixture route"):
        campaign.execute_login_preferences("10.0.0.2", 24567)
