from __future__ import annotations

import importlib.util
import os
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from emule_test_harness import multi_client


def load_suite_module():
    """Loads the hyphenated multi-client matrix script for unit tests."""

    repo_root = Path(__file__).resolve().parents[2]
    module_path = repo_root / "scripts" / "multi-client-p2p-matrix.py"
    spec = importlib.util.spec_from_file_location("multi_client_p2p_matrix_test_module", module_path)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def option_value(command: list[str], option: str) -> str | None:
    if option not in command:
        return None
    index = command.index(option)
    return command[index + 1] if index + 1 < len(command) else None


@pytest.mark.native
@pytest.mark.skipif(sys.platform != "win32", reason="The staged native clients require Windows")
@pytest.mark.parametrize("scenario", ["rust-downloads-from-stock-emule", "rust-downloads-from-amule"])
@pytest.mark.parametrize(
    "check",
    ["--verify-native-large-file-status", "--verify-native-partial-threshold"],
    ids=["standalone_large_file_status", "partial_metadata_threshold"],
)
def test_native_file_metadata(scenario: str, check: str) -> None:
    host = os.environ.get("X_LOCAL_IP")
    if not host:
        pytest.fail("X_LOCAL_IP is required for the selected native client matrix")
    assert load_suite_module().main([
        "--lan-bind-addr", host, "--require-scenario", scenario, check,
        "--fixture-size-bytes", str(10 * 1024 * 1024), "--transfer-completion-timeout-seconds", "300",
    ]) == 0


@pytest.mark.native
@pytest.mark.skipif(sys.platform != "win32", reason="The independent clients are staged Windows builds")
@pytest.mark.parametrize(
    ("browse_peer", "fixture_size"),
    [
        pytest.param(None, 10 * 1024 * 1024, id="transfer"),
        pytest.param("stock", 10 * 1024 * 1024, id="stock_browse"),
        pytest.param("amule", 10 * 1024 * 1024, id="amule_browse"),
        pytest.param(None, 8 * 9_728_000, id="exact_eight_parts"),
    ],
)
def test_native_stock_and_amule_transfers(browse_peer: str | None, fixture_size: int) -> None:
    """Run only the two independent native client rows under Builder."""
    lan_host = os.environ.get("X_LOCAL_IP")
    if not lan_host:
        pytest.fail("X_LOCAL_IP is required for the selected native client matrix")
    module = load_suite_module()
    arguments = [
        "--lan-bind-addr", lan_host,
        "--fixture-size-bytes", str(fixture_size),
        "--transfer-completion-timeout-seconds", "300",
    ]
    rows = {"stock": module.STOCK_EMULE_TRANSFER_SCENARIO_ID, "amule": module.AMULE_TRANSFER_SCENARIO_ID}
    for row in rows.values() if browse_peer is None else (rows[browse_peer],):
        arguments.extend(["--require-scenario", row])
    if browse_peer is not None:
        arguments.append("--verify-peer-browse")
    assert module.main(arguments) == 0


@pytest.mark.native
@pytest.mark.skipif(sys.platform != "win32", reason="The independent clients are staged Windows builds")
@pytest.mark.parametrize(
    ("peer", "buckets", "reverse"),
    [
        pytest.param("stock", 2, False, id="stock_paged_browse"),
        pytest.param("amule", 2, False, id="amule_paged_browse"),
        pytest.param("stock", 27, False, id="stock_10k_browse"),
        pytest.param("amule", 27, False, id="amule_10k_browse"),
        pytest.param("stock", 2, True, id="stock_reverse_paged_browse"),
        pytest.param("amule", 2, True, id="amule_reverse_paged_browse"),
        pytest.param("stock", 27, True, id="stock_reverse_10k_browse"),
        pytest.param("amule", 27, True, id="amule_reverse_10k_browse"),
    ],
)
def test_native_publisher_browse_catalog(peer: str, buckets: int, reverse: bool) -> None:
    lan_host = os.environ.get("X_LOCAL_IP")
    if not lan_host:
        pytest.fail("X_LOCAL_IP is required for the selected native client matrix")
    module = load_suite_module()
    scenario = module.STOCK_EMULE_TRANSFER_SCENARIO_ID if peer == "stock" else module.AMULE_TRANSFER_SCENARIO_ID
    assert module.main([
        "--lan-bind-addr", lan_host,
        "--fixture-size-bytes", str(32 * 1024 * 1024),
        "--transfer-completion-timeout-seconds", "300",
        "--require-scenario", scenario,
        "--verify-peer-browse",
        "--native-reverse-browse-buckets" if reverse else "--native-browse-buckets", str(buckets),
    ]) == 0


def test_optional_scenarios_are_skipped_when_optional_clients_missing() -> None:
    module = load_suite_module()
    inventory = {
        "emuleai": multi_client.ClientAvailability(
            identity=multi_client.CLIENT_IDENTITIES["emuleai"],
            available=False,
            executable=None,
            reason="missing",
        ),
        "stock_emule": multi_client.ClientAvailability(
            identity=multi_client.CLIENT_IDENTITIES["stock_emule"],
            available=False,
            executable=None,
            reason="missing",
        ),
        "emulebb_rust": multi_client.ClientAvailability(
            identity=multi_client.CLIENT_IDENTITIES["emulebb_rust"],
            available=False,
            executable=None,
            reason="missing",
        ),
        "emulebb_rust_peer": multi_client.ClientAvailability(
            identity=multi_client.CLIENT_IDENTITIES["emulebb_rust_peer"],
            available=False,
            executable=None,
            reason="missing",
        ),
        "amule": multi_client.ClientAvailability(
            identity=multi_client.CLIENT_IDENTITIES["amule"],
            available=False,
            executable=None,
            reason="missing",
        ),
    }

    rows = module.build_optional_scenario_rows(inventory, require_optional_clients=False)
    rows_by_id = {row["id"]: row for row in rows}

    assert {row["status"] for row in rows} == {"skipped"}
    assert rows_by_id[module.EMULEAI_TRANSFER_SCENARIO_ID]["missing_clients"] == ["cl-emuleai-003"]
    assert rows_by_id[module.STOCK_EMULE_TRANSFER_SCENARIO_ID]["missing_clients"] == ["cl-stock-emule-004"]
    assert rows_by_id[module.RUST_BIDIRECTIONAL_SCENARIO_ID]["missing_clients"] == [
        "cl-emulebb-rust-005",
        "cl-emulebb-rust-006",
    ]
    assert rows_by_id[module.RUST_EMULEBB_BIDIRECTIONAL_SCENARIO_ID]["missing_clients"] == ["cl-emulebb-rust-005"]
    assert rows_by_id[module.AMULE_TRANSFER_SCENARIO_ID]["missing_clients"] == ["cl-amule-007"]


def test_required_scenario_fails_only_targeted_optional_row_when_missing() -> None:
    module = load_suite_module()
    inventory = {
        "emuleai": multi_client.ClientAvailability(
            identity=multi_client.CLIENT_IDENTITIES["emuleai"],
            available=False,
            executable=None,
            reason="missing",
        ),
        "stock_emule": multi_client.ClientAvailability(
            identity=multi_client.CLIENT_IDENTITIES["stock_emule"],
            available=False,
            executable=None,
            reason="missing",
        ),
        "emulebb_rust": multi_client.ClientAvailability(
            identity=multi_client.CLIENT_IDENTITIES["emulebb_rust"],
            available=False,
            executable=None,
            reason="missing",
        ),
        "emulebb_rust_peer": multi_client.ClientAvailability(
            identity=multi_client.CLIENT_IDENTITIES["emulebb_rust_peer"],
            available=False,
            executable=None,
            reason="missing",
        ),
        "amule": multi_client.ClientAvailability(
            identity=multi_client.CLIENT_IDENTITIES["amule"],
            available=False,
            executable=None,
            reason="missing",
        ),
    }

    rows = module.build_optional_scenario_rows(
        inventory,
        require_optional_clients=False,
        required_scenario_ids={module.RUST_EMULEBB_BIDIRECTIONAL_SCENARIO_ID},
    )
    rows_by_id = {row["id"]: row for row in rows}

    assert rows_by_id[module.RUST_EMULEBB_BIDIRECTIONAL_SCENARIO_ID]["status"] == "failed"
    assert rows_by_id[module.RUST_EMULEBB_BIDIRECTIONAL_SCENARIO_ID]["missing_clients"] == ["cl-emulebb-rust-005"]
    assert rows_by_id[module.RUST_BIDIRECTIONAL_SCENARIO_ID]["status"] == "skipped"


def test_selected_required_scenario_marks_unselected_optional_rows_skipped() -> None:
    module = load_suite_module()
    inventory = {
        key: multi_client.ClientAvailability(
            identity=multi_client.CLIENT_IDENTITIES[key],
            available=True,
            executable=Path(f"{key}.exe"),
            reason="available",
        deterministic_transfer_adapter=True,
    )
        for key in ("emuleai", "stock_emule", "emulebb_rust", "emulebb_rust_peer", "amule")
    }

    rows = module.build_optional_scenario_rows(
        inventory,
        require_optional_clients=False,
        required_scenario_ids={module.RUST_EMULEBB_BIDIRECTIONAL_SCENARIO_ID},
        selected_scenario_ids={module.RUST_EMULEBB_BIDIRECTIONAL_SCENARIO_ID},
    )
    rows_by_id = {row["id"]: row for row in rows}

    assert rows_by_id[module.RUST_BIDIRECTIONAL_SCENARIO_ID]["status"] == "skipped"
    assert rows_by_id[module.RUST_BIDIRECTIONAL_SCENARIO_ID]["reason"] == "not selected by --require-scenario"
    assert rows_by_id[module.RUST_EMULEBB_BIDIRECTIONAL_SCENARIO_ID]["status"] == "failed"
    assert rows_by_id[module.RUST_EMULEBB_BIDIRECTIONAL_SCENARIO_ID]["reason"] == (
        "optional deterministic scenario runner is not implemented yet"
    )


def test_matrix_defaults_to_132_mib_fixture() -> None:
    module = load_suite_module()
    args = module.parse_args(["--lan-bind-addr", "192.0.2.10"])

    assert args.fixture_size_bytes == 132 * 1024 * 1024
    assert args.transfer_completion_timeout_seconds == 1800.0
    assert args.p2p_bind_interface_name == ""
    assert args.require_scenario == []


def test_matrix_accepts_external_parity_runtime_overrides() -> None:
    module = load_suite_module()
    args = module.parse_args(
        [
            "--lan-bind-addr",
            "192.0.2.10",
            "--stock-emule-exe",
            "stock-emule.exe",
            "--amule-daemon-exe",
            "amuled.exe",
            "--amule-control-exe",
            "amulecmd.exe",
        ]
    )

    assert args.stock_emule_exe == "stock-emule.exe"
    assert args.amule_daemon_exe == "amuled.exe"
    assert args.amule_control_exe == "amulecmd.exe"


def test_matrix_rejects_removed_amule_exe_alias() -> None:
    module = load_suite_module()

    with pytest.raises(SystemExit):
        module.parse_args(["--lan-bind-addr", "192.0.2.10", "--amule-exe", "amule.exe"])


def test_matrix_accepts_targeted_required_scenario() -> None:
    module = load_suite_module()
    args = module.parse_args(
        [
            "--lan-bind-addr",
            "192.0.2.10",
            "--require-scenario",
            module.RUST_EMULEBB_BIDIRECTIONAL_SCENARIO_ID,
        ]
    )

    assert args.require_scenario == [module.RUST_EMULEBB_BIDIRECTIONAL_SCENARIO_ID]


def test_optional_scenarios_fail_when_required_and_adapter_not_enabled(tmp_path: Path) -> None:
    module = load_suite_module()
    emuleai_exe = tmp_path / "eMuleAI.exe"
    rust_manifest = tmp_path / "emulebb-rust" / "Cargo.toml"
    rust_manifest.parent.mkdir()
    for executable in (emuleai_exe, rust_manifest):
        executable.write_bytes(b"")
    inventory = {
        "emuleai": multi_client.ClientAvailability(
            identity=multi_client.CLIENT_IDENTITIES["emuleai"],
            available=True,
            executable=emuleai_exe,
            reason="available",
        ),
        "emulebb_rust": multi_client.ClientAvailability(
            identity=multi_client.CLIENT_IDENTITIES["emulebb_rust"],
            available=True,
            executable=rust_manifest,
            reason="available",
        ),
        "emulebb_rust_peer": multi_client.ClientAvailability(
            identity=multi_client.CLIENT_IDENTITIES["emulebb_rust_peer"],
            available=True,
            executable=rust_manifest,
            reason="available",
        ),
        "amule": multi_client.ClientAvailability(
            identity=multi_client.CLIENT_IDENTITIES["amule"],
            available=True,
            executable=tmp_path / "amuled.exe",
            reason="available",
        ),
    }

    rows = module.build_optional_scenario_rows(
        inventory,
        require_optional_clients=True,
        completed_scenario_ids={module.STOCK_EMULE_TRANSFER_SCENARIO_ID},
    )

    assert {row["status"] for row in rows} == {"failed"}
    assert all("adapter" in str(row["reason"]) for row in rows)
    assert rows[0]["adapter_blocked_clients"] == ["cl-emuleai-003"]
    assert rows[1]["adapter_blocked_clients"] == ["cl-emulebb-rust-005", "cl-emulebb-rust-006"]
    assert rows[-1]["adapter_blocked_clients"] == ["cl-amule-007"]


def test_deterministic_transfer_scenario_uses_stable_client_ids(monkeypatch, tmp_path: Path) -> None:
    module = load_suite_module()
    captured: dict[str, object] = {}

    def fake_run(command, **_kwargs):
        captured["command"] = command
        return subprocess.CompletedProcess(command, 0, stdout="ok", stderr="")

    monkeypatch.setattr(module.subprocess, "run", fake_run)
    paths = SimpleNamespace(source_artifacts_dir=tmp_path / "matrix")
    args = module.parse_args(
        [
            "--app-exe",
            str(tmp_path / "emulebb.exe"),
            "--client2-app-exe",
            str(tmp_path / "mfc-oracle.exe"),
            "--profile-seed-dir",
            str(tmp_path / "seed"),
            "--lan-bind-addr",
            "192.0.2.10",
            "--p2p-bind-interface-address",
            "10.1.2.3",
            "--link-export-timeout-seconds",
            "45",
        ]
    )

    result = module.run_deterministic_transfer_scenario(paths, args)

    assert result["status"] == "passed"
    assert result["id"] == "rust-downloads-from-mfc-oracle"
    assert result["clients"] == ["cl-emulebb-rust-005", "cl-mfc-oracle-002"]
    assert result["report_path"].endswith("deterministic-two-client-transfer-result.json")
    command = captured["command"]
    assert command[command.index("--artifacts-dir") + 1].endswith("\\h2") or command[command.index("--artifacts-dir") + 1].endswith("/h2")
    assert "--p2p-bind-interface-name" not in command
    assert "--client2-app-exe" in command
    assert option_value(command, "--protocol-case") == "obfuscated-preferred"


def test_stock_transfer_scenario_uses_stock_identity(monkeypatch, tmp_path: Path) -> None:
    module = load_suite_module()
    captured: dict[str, object] = {}

    def fake_run(command, **_kwargs):
        captured["command"] = command
        return subprocess.CompletedProcess(command, 0, stdout="ok", stderr="")

    monkeypatch.setattr(module.subprocess, "run", fake_run)
    paths = SimpleNamespace(source_artifacts_dir=tmp_path / "matrix")
    args = module.parse_args(["--lan-bind-addr", "192.0.2.10"])
    stock_executable = tmp_path / "stock-emule.exe"

    result = module.run_stock_emule_transfer_scenario(paths, args, stock_executable)

    assert result["status"] == "passed"
    assert result["id"] == module.STOCK_EMULE_TRANSFER_SCENARIO_ID
    assert result["clients"] == ["cl-emulebb-rust-005", "cl-stock-emule-004"]
    command = captured["command"]
    assert option_value(command, "--client2-app-exe") == str(stock_executable.resolve())
    assert option_value(command, "--client2-identity") == "stock_emule"
    assert "--protocol-case" not in command


def test_amule_transfer_scenario_uses_daemon_and_control(monkeypatch, tmp_path: Path) -> None:
    module = load_suite_module()
    captured: dict[str, object] = {}

    def fake_run(command, **_kwargs):
        captured["command"] = command
        return subprocess.CompletedProcess(command, 0, stdout="ok", stderr="")

    monkeypatch.setattr(module.subprocess, "run", fake_run)
    paths = SimpleNamespace(source_artifacts_dir=tmp_path / "matrix")
    revision = "a" * 40
    args = module.parse_args(["--lan-bind-addr", "192.0.2.10", "--amule-revision", revision])
    daemon_executable = tmp_path / "amuled.exe"
    control_executable = tmp_path / "amulecmd.exe"

    result = module.run_amule_transfer_scenario(paths, args, daemon_executable, control_executable)

    assert result["status"] == "passed"
    assert result["id"] == module.AMULE_TRANSFER_SCENARIO_ID
    assert result["clients"] == ["cl-emulebb-rust-005", "cl-amule-007"]
    command = captured["command"]
    assert option_value(command, "--client2-app-exe") == str(daemon_executable.resolve())
    assert option_value(command, "--client2-control-exe") == str(control_executable.resolve())
    assert option_value(command, "--client2-identity") == "amule"
    assert option_value(command, "--amule-revision") == revision


def test_common_child_args_forward_lifecycle_and_explicit_p2p_interface(tmp_path: Path) -> None:
    module = load_suite_module()
    command: list[str] = []
    args = module.parse_args(
        [
            "--lan-bind-addr",
            "192.0.2.10",
            "--p2p-bind-interface-name",
            "Ethernet",
            "--verify-source-lifecycle",
            "--source-withdraw-timeout-seconds",
            "45",
        ]
    )

    module.add_common_child_args(command, args)

    assert option_value(command, "--p2p-bind-interface-name") == "Ethernet"
    assert option_value(command, "--source-withdraw-timeout-seconds") == "45.0"
    assert "--verify-source-lifecycle" in command


@pytest.mark.parametrize(
    ("schema", "require_managed", "accepted"),
    [
        ("emulebb.ed2k-server-managed-build/1", True, True),
        ("emulebb.ed2k-server-upstream-build/1", True, False),
        (None, True, False),
        (None, False, True),
    ],
)
def test_matrix_prepares_one_shared_ed2k_server_binary_for_child_scenarios(
    monkeypatch, tmp_path: Path, schema: str | None, require_managed: bool, accepted: bool,
) -> None:
    module = load_suite_module()
    workspace = tmp_path / "workspaces" / "workspace"
    server_exe = tmp_path / "tools" / "ed2k-server"
    calls: dict[str, object] = {}
    prepared_build = {"server_exe": str(server_exe), "return_code": 0}
    if schema is not None:
        prepared_build["source_build"] = {"schema": schema}

    def fake_prepare_ed2k_server_binary(workspace_root: Path, **kwargs):
        calls["workspace_root"] = workspace_root
        calls["kwargs"] = kwargs
        return SimpleNamespace(server_exe=server_exe, build=prepared_build)

    monkeypatch.setattr(module.ed2k_harness, "prepare_ed2k_server_binary", fake_prepare_ed2k_server_binary)
    paths = SimpleNamespace(workspace_root=workspace)
    args = module.parse_args(
        [
            "--lan-bind-addr",
            "192.0.2.10",
            "--ed2k-server-repo",
            str(tmp_path / "ed2k-server"),
        ]
    )

    if not accepted:
        with pytest.raises(RuntimeError, match="requires a verified managed"):
            module.prepare_shared_ed2k_server_binary(paths, args, require_managed=require_managed)
        return

    build = module.prepare_shared_ed2k_server_binary(paths, args, require_managed=require_managed)

    assert build == prepared_build
    assert args.ed2k_server_exe == str(server_exe)
    assert args.ed2k_server_repo is None
    assert calls == {
        "workspace_root": workspace,
        "kwargs": {
            "repo_override": str(tmp_path / "ed2k-server"),
            "exe_override": None,
        },
    }


def test_child_scenario_runner_normalizes_subprocess_and_report(monkeypatch, tmp_path: Path) -> None:
    module = load_suite_module()
    report_path = tmp_path / "child-report.json"
    report_path.write_text('{"status":"passed","detail":"child"}', encoding="utf-8")
    command = [sys.executable, "child.py"]
    calls: dict[str, object] = {}

    def fake_run(run_command, **kwargs):
        calls["command"] = run_command
        calls["kwargs"] = kwargs
        return subprocess.CompletedProcess(run_command, 0, stdout="stdout", stderr="stderr")

    monkeypatch.setattr(module.subprocess, "run", fake_run)

    row = module.run_child_scenario(
        scenario_id="scenario-1",
        clients=["cl-emulebb-001", "cl-emulebb-rust-005"],
        command=command,
        cwd=tmp_path,
        env={"X_LOCAL_IP": "192.0.2.10"},
        report_path=report_path,
        artifacts_dir=tmp_path / "artifacts",
    )

    assert row["id"] == "scenario-1"
    assert row["status"] == "passed"
    assert row["clients"] == ["cl-emulebb-001", "cl-emulebb-rust-005"]
    assert row["command"] == command
    assert row["report_path"] == str(report_path)
    assert row["report"] == {"status": "passed", "detail": "child"}
    assert row["artifacts_dir"] == str(tmp_path / "artifacts")
    assert calls["kwargs"]["cwd"] == tmp_path
    assert calls["kwargs"]["env"] == {"X_LOCAL_IP": "192.0.2.10"}


def test_emulebb_rust_exchange_scenario_uses_existing_local_client_campaign(monkeypatch, tmp_path: Path) -> None:
    module = load_suite_module()
    captured: dict[str, object] = {}

    def fake_run(command, **kwargs):
        captured["command"] = command
        captured["env"] = kwargs["env"]
        captured["cwd"] = kwargs["cwd"]
        return subprocess.CompletedProcess(command, 0, stdout="ok", stderr="")

    monkeypatch.setattr(module.subprocess, "run", fake_run)
    monkeypatch.setenv("EMULEBB_WORKSPACE_ROOT", str(tmp_path))
    workspace_root = tmp_path / "workspaces" / "workspace"
    paths = SimpleNamespace(source_artifacts_dir=tmp_path / "matrix", workspace_root=workspace_root)
    args = module.parse_args(["--lan-bind-addr", "192.0.2.10"])
    args.ed2k_server_exe = str(tmp_path / "tools" / "ed2k-server")

    result = module.run_emulebb_rust_exchange_scenario(paths, args)

    assert result["status"] == "passed"
    assert result["id"] == module.RUST_BIDIRECTIONAL_SCENARIO_ID
    assert result["clients"] == ["cl-emulebb-rust-005", "cl-emulebb-rust-006"]
    assert result["report_path"] == str(tmp_path / "matrix" / "r5" / "emulebb-rust-peer-exchange-result.json")
    assert captured["command"] == [
        sys.executable,
        "-m",
        "emule_workspace",
        "test",
        "python",
        "--path",
        "tests/python/test_emulebb_rust_local_client.py",
        "--quiet",
        "-k",
        "peers_exchange",
        "-m",
        "native",
    ]
    assert captured["env"]["X_LOCAL_IP"] == "192.0.2.10"
    assert captured["env"][module.ed2k_harness.ED2K_SERVER_EXE_ENV] == str(
        (tmp_path / "tools" / "ed2k-server").resolve()
    )
    assert captured["env"]["EMULEBB_RUST_PEER_EXCHANGE_REPORT"] == str(
        tmp_path / "matrix" / "r5" / "emulebb-rust-peer-exchange-result.json"
    )
    assert captured["cwd"] == tmp_path / "repos" / "emulebb-build"


def test_emulebb_rust_emulebb_bidirectional_scenario_uses_cross_client_script(monkeypatch, tmp_path: Path) -> None:
    module = load_suite_module()
    captured: dict[str, object] = {}

    def fake_run(command, **_kwargs):
        captured["command"] = command
        return subprocess.CompletedProcess(command, 0, stdout="ok", stderr="")

    monkeypatch.setattr(module.subprocess, "run", fake_run)
    paths = SimpleNamespace(source_artifacts_dir=tmp_path / "matrix")
    args = module.parse_args(
        [
            "--app-exe",
            str(tmp_path / "emulebb.exe"),
            "--profile-seed-dir",
            str(tmp_path / "seed"),
            "--lan-bind-addr",
            "192.0.2.10",
            "--p2p-bind-interface-address",
            "10.1.2.3",
            "--ed2k-server-repo",
            str(tmp_path / "ed2k-server"),
            "--ed2k-server-exe",
            str(tmp_path / "ed2k-server"),
            "--link-export-timeout-seconds",
            "45",
        ]
    )

    result = module.run_emulebb_rust_emulebb_bidirectional_scenario(paths, args)

    assert result["status"] == "passed"
    assert result["id"] == module.RUST_EMULEBB_BIDIRECTIONAL_SCENARIO_ID
    assert result["clients"] == ["cl-emulebb-001", "cl-emulebb-rust-005"]
    assert result["report_path"] == str(
        tmp_path / "matrix" / "r5-e1" / "emulebb-rust-emulebb-cross-client-result.json"
    )
    command = captured["command"]
    assert "emulebb-rust-emulebb-cross-client.py" in str(command[1])
    assert command[command.index("--artifacts-dir") + 1].endswith("\\r5-e1") or command[command.index("--artifacts-dir") + 1].endswith("/r5-e1")
    assert option_value(command, "--lan-bind-addr") == "192.0.2.10"
    assert option_value(command, "--p2p-bind-interface-address") == "10.1.2.3"
    assert option_value(command, "--ed2k-server-repo") == str((tmp_path / "ed2k-server").resolve())
    assert option_value(command, "--ed2k-server-exe") == str((tmp_path / "ed2k-server").resolve())
    assert option_value(command, "--link-export-timeout-seconds") == "45.0"


def test_emulebb_rust_emulebb_bidirectional_scenario_uses_prepared_ed2k_server_exe_only(
    monkeypatch, tmp_path: Path
) -> None:
    module = load_suite_module()
    captured: dict[str, object] = {}

    def fake_run(command, **_kwargs):
        captured["command"] = command
        return subprocess.CompletedProcess(command, 0, stdout="ok", stderr="")

    monkeypatch.setattr(module.subprocess, "run", fake_run)
    paths = SimpleNamespace(source_artifacts_dir=tmp_path / "matrix")
    args = module.parse_args(
        [
            "--app-exe",
            str(tmp_path / "emulebb.exe"),
            "--lan-bind-addr",
            "192.0.2.10",
            "--p2p-bind-interface-address",
            "10.1.2.3",
            "--ed2k-server-repo",
            str(tmp_path / "ed2k-server"),
        ]
    )
    args.ed2k_server_exe = str(tmp_path / "tools" / "ed2k-server")
    args.ed2k_server_repo = None

    result = module.run_emulebb_rust_emulebb_bidirectional_scenario(paths, args)

    assert result["status"] == "passed"
    command = captured["command"]
    assert option_value(command, "--ed2k-server-exe") == str((tmp_path / "tools" / "ed2k-server").resolve())
    assert "--ed2k-server-repo" not in command


@pytest.mark.parametrize("mfc_status", ["passed", "failed"])
def test_matrix_main_requires_amule_and_cleans_up(monkeypatch, tmp_path: Path, mfc_status: str) -> None:
    module = load_suite_module()
    calls: list[str] = []
    reports = []
    workspace_root = tmp_path / "workspaces" / "workspace"
    app_exe = tmp_path / "emulebb.exe"
    mfc_oracle_exe = tmp_path / "mfc-oracle.exe"
    app_exe.write_text("", encoding="utf-8")
    mfc_oracle_exe.write_text("", encoding="utf-8")
    paths = SimpleNamespace(
        workspace_root=workspace_root,
        app_exe=app_exe,
        source_artifacts_dir=tmp_path / "artifacts",
    )
    paths.source_artifacts_dir.mkdir()

    def available_client(key: str):
        identity = multi_client.CLIENT_IDENTITIES[key]
        return multi_client.ClientAvailability(
            identity=identity,
            available=True,
            executable=tmp_path / f"{identity.profile_id}.exe",
            reason="available",
            deterministic_transfer_adapter=True,
        )

    inventory = {
        "emulebb": available_client("emulebb"),
        "mfc_oracle": available_client("mfc_oracle"),
        "emuleai": multi_client.ClientAvailability(multi_client.CLIENT_IDENTITIES["emuleai"], False, None, "missing"),
        "stock_emule": multi_client.ClientAvailability(
            multi_client.CLIENT_IDENTITIES["stock_emule"], False, None, "missing"
        ),
        "emulebb_rust": multi_client.ClientAvailability(multi_client.CLIENT_IDENTITIES["emulebb_rust"], False, None, "missing"),
        "emulebb_rust_peer": multi_client.ClientAvailability(
            multi_client.CLIENT_IDENTITIES["emulebb_rust_peer"],
            False,
            None,
            "missing",
        ),
        "amule": multi_client.ClientAvailability(multi_client.CLIENT_IDENTITIES["amule"], False, None, "missing"),
    }

    monkeypatch.setattr(module.harness_cli_common, "prepare_run_paths", lambda **_kwargs: paths)
    monkeypatch.setattr(module, "resolve_windows_client_inventory", lambda **_kwargs: inventory)
    monkeypatch.setattr(module, "prepare_shared_ed2k_server_binary", lambda _paths, _args, **_kwargs: {"skipped": True})
    monkeypatch.setattr(
        module,
        "run_deterministic_transfer_scenario",
        lambda _paths, _args: {"id": module.MFC_ORACLE_TRANSFER_SCENARIO_ID, "status": mfc_status},
    )
    monkeypatch.setattr(module.ed2k_harness, "stop_server_processes", lambda: calls.append("stop_ed2k_server"))
    def record_report(_path, report):
        calls.append("write_report")
        reports.append(report)

    monkeypatch.setattr(module.harness_cli_common, "write_json_file", record_report)
    monkeypatch.setattr(module.harness_cli_common, "publish_run_artifacts", lambda _paths: calls.append("publish_run"))
    monkeypatch.setattr(module.harness_cli_common, "publish_latest_report", lambda _paths: calls.append("publish_latest"))
    monkeypatch.setattr(module.harness_cli_common, "cleanup_source_artifacts", lambda _paths: calls.append("cleanup_artifacts"))

    exit_code = module.main(
        [
            "--app-exe",
            str(app_exe),
            "--client2-app-exe",
            str(mfc_oracle_exe),
            "--lan-bind-addr",
            "192.0.2.10",
        ]
    )

    assert exit_code == 1
    assert calls == ["write_report", "stop_ed2k_server", "publish_run", "publish_latest", "cleanup_artifacts"]
    scenarios = {row["id"]: row["status"] for row in reports[0]["scenarios"]}
    assert scenarios[module.MFC_ORACLE_TRANSFER_SCENARIO_ID] == mfc_status
    assert scenarios[module.AMULE_TRANSFER_SCENARIO_ID] == "failed"


def test_matrix_main_runs_only_requested_optional_scenario(monkeypatch, tmp_path: Path) -> None:
    module = load_suite_module()
    calls: list[str] = []
    reports: list[dict[str, object]] = []
    workspace_root = tmp_path / "workspaces" / "workspace"
    app_exe = tmp_path / "emulebb.exe"
    mfc_oracle_exe = tmp_path / "mfc-oracle.exe"
    app_exe.write_text("", encoding="utf-8")
    mfc_oracle_exe.write_text("", encoding="utf-8")
    paths = SimpleNamespace(
        workspace_root=workspace_root,
        app_exe=app_exe,
        source_artifacts_dir=tmp_path / "artifacts",
    )
    paths.source_artifacts_dir.mkdir()

    def available_client(key: str):
        identity = multi_client.CLIENT_IDENTITIES[key]
        return multi_client.ClientAvailability(
            identity=identity,
            available=True,
            executable=tmp_path / f"{identity.profile_id}.exe",
            reason="available",
            deterministic_transfer_adapter=True,
        )

    inventory = {
        "emulebb": available_client("emulebb"),
        "mfc_oracle": available_client("mfc_oracle"),
        "emuleai": multi_client.ClientAvailability(multi_client.CLIENT_IDENTITIES["emuleai"], False, None, "missing"),
        "stock_emule": multi_client.ClientAvailability(
            multi_client.CLIENT_IDENTITIES["stock_emule"], False, None, "missing"
        ),
        "emulebb_rust": available_client("emulebb_rust"),
        "emulebb_rust_peer": available_client("emulebb_rust_peer"),
        "amule": multi_client.ClientAvailability(multi_client.CLIENT_IDENTITIES["amule"], False, None, "missing"),
    }

    monkeypatch.setattr(module.harness_cli_common, "prepare_run_paths", lambda **_kwargs: paths)
    monkeypatch.setattr(module, "resolve_windows_client_inventory", lambda **_kwargs: inventory)
    monkeypatch.setattr(module, "prepare_shared_ed2k_server_binary", lambda _paths, _args, **_kwargs: {"skipped": True})
    monkeypatch.setattr(
        module,
        "run_deterministic_transfer_scenario",
        lambda _paths, _args: calls.append("h2") or {"id": module.MFC_ORACLE_TRANSFER_SCENARIO_ID, "status": "passed"},
    )
    monkeypatch.setattr(
        module,
        "run_emulebb_rust_exchange_scenario",
        lambda _paths, _args: calls.append("rust-rust") or {"id": module.RUST_BIDIRECTIONAL_SCENARIO_ID, "status": "passed"},
    )
    monkeypatch.setattr(
        module,
        "run_emulebb_rust_emulebb_bidirectional_scenario",
        lambda _paths, _args: calls.append("rust-emulebb")
        or {"id": module.RUST_EMULEBB_BIDIRECTIONAL_SCENARIO_ID, "status": "passed"},
    )
    monkeypatch.setattr(module.ed2k_harness, "stop_server_processes", lambda: calls.append("stop_ed2k_server"))
    monkeypatch.setattr(
        module.harness_cli_common,
        "write_json_file",
        lambda _path, report: reports.append(report),
    )
    monkeypatch.setattr(module.harness_cli_common, "publish_run_artifacts", lambda _paths: calls.append("publish_run"))
    monkeypatch.setattr(module.harness_cli_common, "publish_latest_report", lambda _paths: calls.append("publish_latest"))
    monkeypatch.setattr(module.harness_cli_common, "cleanup_source_artifacts", lambda _paths: calls.append("cleanup_artifacts"))

    exit_code = module.main(
        [
            "--app-exe",
            str(app_exe),
            "--client2-app-exe",
            str(mfc_oracle_exe),
            "--lan-bind-addr",
            "192.0.2.10",
            "--require-scenario",
            module.RUST_EMULEBB_BIDIRECTIONAL_SCENARIO_ID,
        ]
    )

    assert exit_code == 0
    assert calls == ["rust-emulebb", "stop_ed2k_server", "publish_run", "publish_latest", "cleanup_artifacts"]
    assert reports[-1]["status"] == "passed"
