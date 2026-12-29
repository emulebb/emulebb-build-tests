from __future__ import annotations

import ast
import inspect
from pathlib import Path
from types import SimpleNamespace

import pytest

from emule_test_harness import ed2k_server


@pytest.mark.unit
def test_wait_for_server_file_uses_the_launched_wire_endpoint(monkeypatch):
    server = SimpleNamespace(ed2k_host="192.0.2.4", ed2k_port=4661)
    digest = "ab" * 16
    expected = {"indexed": True, "hash": digest, "size": 42}

    def wait(observer, file_hash, size, timeout):
        assert (observer.host, observer.port) == (server.ed2k_host, server.ed2k_port)
        assert (file_hash, size, timeout) == (digest, 42, 10)
        return expected

    monkeypatch.setattr(ed2k_server.Ed2kFileObserver, "wait_for_file", wait)
    result = ed2k_server.wait_for_server_file(server, digest, file_size=42, timeout_seconds=10)
    assert result is expected


@pytest.mark.unit
@pytest.mark.parametrize("script", [
    "local-ed2k-chaos-mode.py", "local-ed2k-search-soak.py",
    "local-parity-swarm-matrix.py", "radarr-sonarr-emulebb-live.py",
])
def test_local_file_waits_use_the_current_observer_signature(script):
    path = Path(__file__).resolve().parents[2] / "scripts" / script
    calls = [
        item for item in ast.walk(ast.parse(path.read_text(encoding="utf-8")))
        if isinstance(item, ast.Call) and isinstance(item.func, ast.Attribute)
        and item.func.attr == "wait_for_server_file"
    ]
    assert len(calls) == 1
    call = calls[0]
    inspect.signature(ed2k_server.wait_for_server_file).bind(
        *call.args, **{kw.arg: kw.value for kw in call.keywords}
    )


@pytest.mark.unit
@pytest.mark.parametrize("script", [
    "local-ed2k-chaos-mode.py", "local-ed2k-search-soak.py",
    "local-parity-swarm-matrix.py", "radarr-sonarr-emulebb-live.py",
    "godzilla-local-swarm.py",
])
def test_local_clients_follow_the_launched_listener_even_on_a_different_wsl_host(script):
    path = Path(__file__).resolve().parents[2] / "scripts" / script
    tree = ast.parse(path.read_text(encoding="utf-8"))
    launch, = [
        node for node in ast.walk(tree) if isinstance(node, ast.Assign)
        and isinstance(node.value, ast.Call) and isinstance(node.value.func, ast.Attribute)
        and node.value.func.attr == "launch_ed2k_server"
    ]
    server = launch.targets[0].id
    calls = [
        call for call in ast.walk(tree) if isinstance(call, ast.Call) and call.lineno > launch.lineno
        and (isinstance(call.func, ast.Attribute) and call.func.attr in {"write_server_met", "add_and_connect_server"}
             or isinstance(call.func, ast.Name) and call.func.id in {"launch_rust", "launch_mfc"})
    ]
    assert calls
    for call in calls:
        fields = {kw.arg: ast.unparse(kw.value) for kw in call.keywords}
        assert fields.get("address", fields.get("server_ip")) == f"{server}.ed2k_host"
        assert fields.get("port", fields.get("ed2k_port")) == f"{server}.ed2k_port"


@pytest.mark.unit
def test_require_published_endpoint_uses_server_observed_host() -> None:
    endpoint = ed2k_server.require_published_endpoint(
        {
            "endpoints": [
                {
                    "host": "172.17.128.1",
                    "port": 4662,
                    "user_hash": "AA" * 16,
                }
            ]
        },
        port=4662,
    )

    assert endpoint["host"] == "172.17.128.1"
    assert endpoint["port"] == 4662


@pytest.mark.unit
def test_require_published_endpoint_rejects_missing_or_ambiguous_port() -> None:
    with pytest.raises(RuntimeError, match="found 0"):
        ed2k_server.require_published_endpoint({"endpoints": []}, port=4662)
    with pytest.raises(RuntimeError, match="found 2"):
        ed2k_server.require_published_endpoint(
            {
                "endpoints": [
                    {"host": "192.0.2.10", "port": 4662},
                    {"host": "192.0.2.11", "port": 4662},
                ]
            },
            port=4662,
        )


@pytest.mark.unit
def test_resolve_route_bind_ip_uses_managed_server_route(monkeypatch) -> None:
    calls: list[tuple[str, int]] = []

    class FakeSocket:
        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

        def connect(self, endpoint):
            calls.append(endpoint)

        def getsockname(self):
            return ("172.17.128.1", 50000)

    monkeypatch.setattr(ed2k_server.socket, "socket", lambda *_args: FakeSocket())

    assert ed2k_server.resolve_route_bind_ip("172.17.142.32", 4661) == "172.17.128.1"
    assert calls == [("172.17.142.32", 4661)]
