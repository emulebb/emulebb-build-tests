from __future__ import annotations

import importlib.util
import io
import sys
from pathlib import Path
from urllib.error import HTTPError, URLError

import pytest


def load_suite_module():
    """Loads the hyphenated mixed local Kad swarm script for unit tests."""

    repo_root = Path(__file__).resolve().parents[2]
    module_path = repo_root / "scripts" / "local-kad-mixed-client-swarm.py"
    spec = importlib.util.spec_from_file_location("local_kad_mixed_client_swarm_test_module", module_path)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


@pytest.mark.parametrize("probe", [False, True])
def test_kad_fixture_server_preserves_the_login_after_optional_probe(probe) -> None:
    from contextlib import ExitStack
    import socket
    from emule_test_harness.native_kad_admission import accept_plain_server_login

    with ExitStack() as owned:
        listener = owned.enter_context(socket.create_server(("127.0.0.1", 0)))
        listener.settimeout(2)
        if probe:
            preferred = owned.enter_context(socket.create_connection(listener.getsockname()))
            preferred.sendall(b"\x21\x01")
        retry = owned.enter_context(socket.create_connection(listener.getsockname()))
        retry.sendall(b"\xe3\x01\x00\x00\x00\x01")
        stream, refused = accept_plain_server_login(owned, listener, expect_probe=probe)
        assert refused is probe
        assert stream.recv(1) == b"\xe3"


@pytest.mark.parametrize("prefixes, expected", [([b"\x21"], False), ([b"\x21", b"\x24"], True), ([b"\xe3"], True)])
def test_kad_fixture_server_rejects_missing_or_extra_attempts(prefixes, expected) -> None:
    from contextlib import ExitStack
    import socket
    from emule_test_harness.native_kad_admission import accept_plain_server_login

    with ExitStack() as owned:
        listener = owned.enter_context(socket.create_server(("127.0.0.1", 0)))
        listener.settimeout(2)
        for prefix in prefixes:
            peer = owned.enter_context(socket.create_connection(listener.getsockname()))
            peer.sendall(prefix)
        with pytest.raises(RuntimeError):
            accept_plain_server_login(owned, listener, expect_probe=expected)


def test_kad_ingress_measures_only_a_port_matched_pong(monkeypatch) -> None:
    from unittest.mock import Mock
    from emule_test_harness import native_kad_admission as admission

    sock = Mock()
    sock.getsockname.return_value = ("192.0.2.5", 0x1234)
    sock.recv.side_effect = [b"\xe4\x61\x35\x12", b"\xe4\x61\x34\x12"]
    clock = Mock(wraps=admission.time)
    clock.monotonic_ns.side_effect = (4000, 5300, 6000)
    monkeypatch.setattr(admission, "time", clock)
    assert admission._measure_ping(sock) == 1300
    assert sock.recv.call_count == 2
    sock.send.assert_called_once_with(admission.PING)
    sock.recv.side_effect = TimeoutError
    with pytest.raises(RuntimeError, match="matching Kad fixture PONG"):
        admission._measure_ping(sock)


def test_mixed_kad_defaults_are_local_and_cross_client() -> None:
    module = load_suite_module()
    args = module.parse_args(["--lan-bind-addr", "192.0.2.10"])

    assert args.lan_bind_addr == "192.0.2.10"
    assert args.p2p_bind_interface_name == ""
    assert args.min_contacts_per_emule_client == 1
    assert args.bootstrap_throttle_seconds == module.DEFAULT_BOOTSTRAP_THROTTLE_SECONDS


def test_mixed_kad_validation_rejects_non_swarm_settings() -> None:
    module = load_suite_module()

    with pytest.raises(ValueError, match="at least 1"):
        module.validate_args(module.parse_args(["--lan-bind-addr", "192.0.2.10", "--min-contacts-per-emule-client", "0"]))
    with pytest.raises(ValueError, match="zero or greater"):
        module.validate_args(module.parse_args(["--lan-bind-addr", "192.0.2.10", "--bootstrap-throttle-seconds", "-1"]))


def test_native_ingress_admission_is_an_explicit_exclusive_case() -> None:
    module = load_suite_module()
    base = ["--lan-bind-addr", "192.0.2.10"]
    assert not module.parse_args(base).native_ingress_admission
    assert module.parse_args([*base, "--native-ingress-admission"]).native_ingress_admission
    with pytest.raises(SystemExit):
        module.parse_args([*base, "--native-ingress-admission", "--native-firewall-case", "buddy"])


@pytest.mark.parametrize("case", ["translation", "buddy-serving", "buddy-capacity", "buddy-mixed-promotion"])
def test_isolated_case_uses_the_native_firewall_lane_exclusively(case: str) -> None:
    module = load_suite_module()
    args = ["--lan-bind-addr", "192.0.2.10", "--native-firewall-case", case]
    assert module.parse_args(args).native_firewall_case == case
    with pytest.raises(SystemExit):
        module.parse_args([*args, "--native-ingress-admission"])


def test_mixed_buddy_promotion_requires_the_builder_revision() -> None:
    module = load_suite_module()
    args = ["--lan-bind-addr", "192.0.2.10", "--native-firewall-case", "buddy-mixed-promotion"]
    with pytest.raises(ValueError, match="aMule revision"):
        module.validate_args(module.parse_args(args))
    module.validate_args(module.parse_args([*args, "--amule-revision", "a" * 40]))


@pytest.mark.parametrize("client, operation", [("mfc", "eD2K connect"), ("rust", "Kad start")])
def test_ingress_transport_preserves_client_and_failure_without_request_data(client, operation):
    module = load_suite_module()
    with pytest.raises(RuntimeError, match=rf"^{client} {operation} transport failed \(OS error 10053\)\Z"):
        with module._ingress_transport(client, operation):
            raise URLError(OSError(10053, "private request details"))


def test_ingress_transport_keeps_http_status_separate_from_socket_errors() -> None:
    module = load_suite_module()
    with pytest.raises(RuntimeError, match=r"^mfc Kad start returned HTTP 503\Z"):
        with module._ingress_transport("mfc", "Kad start"):
            raise HTTPError("private", 503, "private response", {}, None)


def test_ingress_transport_does_not_replace_protocol_errors() -> None:
    module = load_suite_module()
    with pytest.raises(ValueError, match="wrong frame"):
        with module._ingress_transport("rust", "eD2K accept"):
            raise ValueError("wrong frame")


@pytest.mark.parametrize(("client", "failure", "expected"), [
    ("mfc", "busy", "success"),
    ("mfc", "still-busy", "returned HTTP 503"),
    ("mfc", "application", "returned HTTP 503"),
    ("mfc", "wrong-delay", "returned HTTP 503"),
    ("mfc", "wrong-body", "returned HTTP 503"),
    ("mfc", "reset", "transport failed"),
    ("rust", "busy", "returned HTTP 503"),
    ("rust", "reset", "transport failed"),
])
@pytest.mark.parametrize("kad", [False, True])
def test_ingress_retries_only_an_undispatched_mfc_request(monkeypatch, client, failure, expected, kad):
    module = load_suite_module()
    requests = []
    delays = []

    def urlopen(request, **_kwargs):
        requests.append((request.get_method(), request.selector))
        if failure == "reset":
            raise ConnectionResetError(10054, "private response")
        if len(requests) == 1 or failure == "still-busy":
            headers = {"Retry-After": "11" if failure == "wrong-delay" else "10",
                       "Content-Type": "text/plain; charset=utf-8"}
            body = b"eMuleBB web API is busy\n"
            if failure == "application":
                headers["Content-Type"] = "application/json"
                body = b'{"error":{"message":"eMuleBB web API is busy"}}'
            if failure == "wrong-body":
                body = b"private response\n"
            raise HTTPError("private", 503, "private", headers, io.BytesIO(body))
        response = io.BytesIO(b'{"data":{"ok":true}}')
        response.status = 200
        response.headers = {"Content-Type": "application/json"}
        return response

    monkeypatch.setattr(module.rest_smoke.urllib.request, "urlopen", urlopen)
    monkeypatch.setattr(module.time, "sleep", delays.append)
    args = (client, "http://192.0.2.10:4711", "private")
    operation = "Kad start" if kad else "eD2K connect"
    path = "/api/v1/kad/operations/start" if kad else "/api/v1/servers/operations/connect"
    if expected == "success":
        module._start_ingress_network(*args, kad=kad)
    else:
        with pytest.raises(RuntimeError, match=rf"^{client} {operation} {expected}(?: \(OS error \d+\))?\Z"):
            module._start_ingress_network(*args, kad=kad)
    retry = client == "mfc" and failure in {"busy", "still-busy"}
    assert delays == (([0.25] if client == "mfc" else []) + ([10] if retry else []))
    assert requests == [("POST", path)] * (2 if retry else 1)


def test_build_participant_specs_uses_stable_client_names() -> None:
    module = load_suite_module()

    specs = module.build_participant_specs(
        [(4701, 4801, 4901), (4702, 4802, 4902)],
    )

    assert specs["emulebb"].profile_id == "cl-emulebb-001"
    assert specs["mfc_oracle"].profile_id == "cl-mfc-oracle-002"
    assert set(specs) == {"emulebb", "mfc_oracle"}


def test_explicit_rest_bootstrap_plan_covers_available_targeted_paths() -> None:
    module = load_suite_module()
    specs = module.build_participant_specs(
        [(4701, 4801, 4901), (4702, 4802, 4902)],
    )

    plan = [(path_id, source.profile_id, target.profile_id) for path_id, source, _target_key, target in module.explicit_rest_bootstrap_plan(specs)]

    assert plan == [
        ("emulebb_to_mfc_oracle", "cl-emulebb-001", "cl-mfc-oracle-002"),
        ("mfc_oracle_to_emulebb", "cl-mfc-oracle-002", "cl-emulebb-001"),
    ]


def test_preseed_autoconnect_paths_are_empty_without_non_rest_clients() -> None:
    module = load_suite_module()
    specs = module.build_participant_specs(
        [(4701, 4801, 4901), (4702, 4802, 4902)],
    )

    rows = module.preseed_autoconnect_paths(specs)

    assert rows == []


def test_read_client_log_text_accepts_utf16_logs(tmp_path: Path) -> None:
    module = load_suite_module()
    log_path = tmp_path / "emulebb.log"
    log_path.write_text("Connecting\nRead 1 contacts from file.\n", encoding="utf-16")

    assert "Read 1 contacts" in module.read_client_log_text(log_path)
