from __future__ import annotations

import importlib.util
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


@pytest.mark.parametrize("client, operation", [("mfc", "eD2K connect"), ("rust", "Kad start")])
def test_ingress_transport_preserves_client_and_failure_without_request_data(client, operation):
    module = load_suite_module()
    with pytest.raises(RuntimeError) as failure:
        with module._ingress_transport(client, operation):
            raise URLError(OSError(10053, "private request details"))
    assert str(failure.value) == f"{client} {operation} transport failed (OS error 10053)"


def test_ingress_transport_keeps_http_status_separate_from_socket_errors() -> None:
    module = load_suite_module()
    with pytest.raises(RuntimeError) as failure:
        with module._ingress_transport("mfc", "Kad start"):
            raise HTTPError("private", 503, "private response", {}, None)
    assert str(failure.value) == "mfc Kad start returned HTTP 503"


def test_ingress_transport_does_not_replace_protocol_errors() -> None:
    module = load_suite_module()
    with pytest.raises(ValueError, match="wrong frame"):
        with module._ingress_transport("rust", "eD2K accept"):
            raise ValueError("wrong frame")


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
