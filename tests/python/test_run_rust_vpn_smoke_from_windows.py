from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]


def load_module():
    script = REPO_ROOT / "scripts" / "run-rust-vpn-smoke-from-windows.py"
    spec = importlib.util.spec_from_file_location(
        "run_rust_vpn_smoke_from_windows_under_test", script
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


@pytest.mark.parametrize("topology, shared, document, forwarding", [
    ("gluetun", False, False, False), ("openvpn", False, False, False),
    ("openvpn", True, False, False), ("openvpn", True, True, False), ("openvpn", True, True, True),
])
def test_launcher_uses_selected_checkout_and_tunnel_policy(
    monkeypatch, tmp_path: Path, topology: str, shared: bool, document: bool, forwarding: bool,
) -> None:
    module = load_module()
    workspace = tmp_path / "workspace"
    output = tmp_path / "output"
    cargo = output / "builds" / "rust" / "target"
    build_tests = workspace / "workspaces" / "agents" / "test-run" / "emulebb-build-tests"
    monkeypatch.setattr(module, "__file__", str(build_tests / "scripts" / "launch.py"))
    monkeypatch.setattr(module, "os", SimpleNamespace(name="nt", environ=module.os.environ))
    private = tmp_path / "private"
    build_tests.mkdir(parents=True)
    cargo.mkdir(parents=True)
    private.mkdir()
    archive = output / "image.tar"
    compose = workspace / "compose.yaml"
    override = output / "override.yaml"
    inputs = workspace / "inputs.json"
    guard = workspace / "guard.json"
    for path in (archive, compose, override, inputs, guard):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("x", encoding="utf-8")
    report = output / "proofs" / (topology + ".json")
    monkeypatch.setenv("EMULEBB_WORKSPACE_ROOT", str(workspace))
    monkeypatch.setenv("EMULEBB_WORKSPACE_OUTPUT_ROOT", str(output))
    monkeypatch.setenv("CARGO_TARGET_DIR", str(cargo))
    monkeypatch.setattr(module, "wsl_path", lambda path, _dist: "/wsl/" + path.relative_to(tmp_path).as_posix())
    calls: list[list[str]] = []
    monkeypatch.setattr(
        module.subprocess,
        "run",
        lambda argv, **_kwargs: calls.append(argv) or SimpleNamespace(returncode=0),
    )

    result = module.main(
        [
            "--topology",
            topology,
            "--archive",
            str(archive),
            "--compose",
            str(compose),
            *(["--compose-override", str(override)] if topology == "gluetun" else [
                "--dns-server", "192.0.2.10:53", "--dns-server", "192.0.2.11:53",
            ]),
            "--private-root",
            str(private),
            "--report",
            str(report),
            *(["--inputs", str(inputs)] if not shared or document else []),
            *(["--vpn-guard-config", str(guard), "--document-sample"] if document else []),
            *(["--hideme-forwarding"] if forwarding else []),
            "--image",
            "local/emulebb-rust:test",
            "--expected-executable-sha256",
            "a" * 64,
            *(["--shared-port", "41662"] if shared else [
                "--igd-url", "http://10.0.0.1/root.xml", "--allow-unsupported-nat",
            ]),
            *(["--skip-complete-transfer"] if shared and not document else []),
        ]
    )

    assert result == 0
    command = calls[0]
    assert "EMULEBB_WORKSPACE_ROOT=/wsl/workspace" in command
    assert "EMULEBB_WORKSPACE_OUTPUT_ROOT=/wsl/output" in command
    assert "CARGO_TARGET_DIR=/wsl/output/builds/rust/target" in command
    assert command[command.index("--cd") + 1] == "/wsl/workspace/workspaces/agents/test-run/emulebb-build-tests"
    assert f"scripts/smoke-rust-{topology}.py" in command
    if topology == "openvpn":
        assert "--compose-override" not in command
        assert [command[i + 1] for i, arg in enumerate(command) if arg == "--dns-server"] == [
            "192.0.2.10:53", "192.0.2.11:53",
        ]
    else:
        assert command[command.index("--vpn-guard-mode") + 1] == "block"
        assert "--compose-override" in command
    for option in ("--nat-matrix", "--igd-url", "--allow-unsupported-nat", "--complete-transfer"):
        assert (option in command) is not shared
    if shared:
        assert command[command.index("--shared-port") + 1] == "41662"
    assert ("--inputs" in command) == (not shared or document)
    assert ("--document-sample" in command) == document
    assert ("--vpn-guard-config" in command) == document
    assert ("--hideme-forwarding" in command) == forwarding
    if document:
        assert command[command.index("--vpn-guard-config") + 1] == "/wsl/workspace/guard.json"
        assert command[command.index("--inputs") + 1] == "/wsl/workspace/inputs.json"
    evidence = list((output / "reports" / "rust-vpn-smoke-launch").glob("*/wsl-boundary.json"))
    assert len(evidence) == 1
    assert json.loads(evidence[0].read_text(encoding="utf-8"))["exitCode"] == 0
