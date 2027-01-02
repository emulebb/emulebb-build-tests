from __future__ import annotations

import ast
from pathlib import Path

try:
    import tomllib
except ModuleNotFoundError:  # Python 3.10
    import tomli as tomllib

from emule_test_harness import live_e2e_suite, test_inventory


def _declared_owners() -> dict[str, list[str]]:
    with (test_inventory.repo_root() / "pyproject.toml").open("rb") as stream:
        return tomllib.load(stream)["tool"]["emulebb"]["local-check"]["python-owners"]


def _imported_modules(path: Path) -> set[str]:
    """Collect direct Harness imports without loading any test or live client."""
    source = path.read_bytes()
    modules = set()
    if b"emule_test_harness" not in source:
        return modules
    for node in ast.walk(ast.parse(source, filename=str(path))):
        if isinstance(node, ast.Import):
            modules.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and not node.level:
            if node.module == "emule_test_harness":
                modules.update(f"{node.module}.{alias.name}" for alias in node.names)
            elif node.module:
                modules.add(node.module)
    return modules


def test_fast_checks_cover_direct_imports_of_declared_modules() -> None:
    """Builder selects matching stems automatically. Shared modules also need their consumers."""
    root = test_inventory.repo_root()
    owners = _declared_owners()
    declared = {
        "emule_test_harness." + Path(path).stem: set(tests)
        for path, tests in owners.items() if path.startswith("emule_test_harness/")
    }
    assert declared
    missing = []
    for test in sorted((root / "tests/python").glob("test_*.py")):
        for module in sorted(_imported_modules(test) & declared.keys()):
            if test.stem != "test_" + module.rsplit(".", 1)[1] and test.name not in declared[module]:
                missing.append(f"{module} -> {test.name}")
    assert not missing, "Add these consumers to pyproject.toml python-owners:\n" + "\n".join(missing)


def test_fast_checks_cover_release_fixtures_used_through_other_modules() -> None:
    # These tests reach the helper through a script or another Harness
    # module. A scan of direct imports cannot see these dependencies.
    owners = _declared_owners()
    indirect = {
        "port_restart_gateway": {"test_port_restart.py"},
        "port_restart_reader": {"test_native_kad_nat.py", "test_port_restart.py"},
        "port_restart": {"test_native_kad_nat.py", "test_port_restart_reader.py"},
        "port_restart_igd": {"test_port_restart.py"},
        "native_kad_nat_guest": {"test_port_restart.py", "test_port_restart_gateway.py"},
        "rust_mobile_package": {"test_smoke_rust_release_package.py"},
        "rust_shared_library_fixture": {
            "test_rust_shared_library_io.py", "test_rust_shared_library_kad_discovery.py",
            "test_rust_shared_library_portability.py",
        },
        "rust_webui_live_proof": {"test_rust_mobile_package.py"},
    }
    missing = {name: tests.difference(owners.get(f"emule_test_harness/{name}.py", []))
               for name, tests in indirect.items()}
    assert not any(missing.values()), missing


def test_inventory_has_all_owned_layers() -> None:
    inv = test_inventory.build_test_inventory()

    assert inv["schema"] == test_inventory.SCHEMA
    assert set(inv["layers"]) == {"native", "pythonHarness", "liveE2e", "protocolParity"}


def test_native_layer_classifies_tier_and_dormant_suites() -> None:
    inv = test_inventory.build_test_inventory()
    suites = {s["suite"]: s for s in inv["layers"]["native"]["suites"]}

    # The three suites the tiers actually run are present and labeled test-all.
    for tag in test_inventory.TIER_NATIVE_SUITES:
        assert tag in suites
        assert suites[tag]["runBy"] == "test-all"

    # parity is the backbone; web_api carries the REST surface.
    assert suites["parity"]["fileCount"] > 50
    assert suites["web_api"]["caseCount"] > 50

    # A suite driven only by community-core coverage is not mislabeled dormant.
    assert suites["community-core-divergence"]["runBy"].startswith("orchestrated:")

    # There is real dormant surface (suites reached only by `test native`).
    dormant = [s for s in suites.values() if s["runBy"] == "targeted-only"]
    assert dormant
    assert inv["rollups"]["nativeDormantSuiteCount"] == len(dormant)


def test_live_layer_matches_suite_registry() -> None:
    inv = test_inventory.build_test_inventory()

    assert inv["layers"]["liveE2e"]["suiteCount"] == len(live_e2e_suite.SUITE_SPECS)
    # Each live suite carries a one-line purpose extracted from its script.
    verified = [s for s in inv["layers"]["liveE2e"]["suites"] if s["verifies"]]
    assert len(verified) >= inv["layers"]["liveE2e"]["suiteCount"] // 2


def test_python_layer_maps_self_tested_scripts() -> None:
    inv = test_inventory.build_test_inventory()
    modules = {m["module"]: m for m in inv["layers"]["pythonHarness"]["modules"]}

    assert inv["rollups"]["pythonModuleCount"] == len(modules)
    assert inv["rollups"]["pythonSelfTestCount"] > 0
    # A known 1:1 self-test maps back to its live script.
    kad = modules.get("tests/python/test_local_kad_swarm.py")
    assert kad is not None
    assert kad["selfTestsScript"] == "scripts/local-kad-swarm.py"


def test_protocol_live_suites_have_explicit_catalog_classification() -> None:
    inv = test_inventory.build_test_inventory()
    protocol = inv["layers"]["protocolParity"]
    by_path = {row["path"]: row for row in protocol["liveProtocolSuites"]}

    assert protocol["unclassifiedLiveProtocolSuites"] == []
    assert by_path["scripts/deterministic-two-client-transfer.py"]["classification"] == "canonical"
    assert by_path["scripts/local-kad-mixed-client-swarm.py"]["classification"] == "canonical"
    assert by_path["scripts/multi-client-p2p-matrix.py"]["classification"] == "support"
    assert by_path["scripts/godzilla-local-swarm.py"]["classification"] == "product-only"
    assert protocol["cleanupCandidates"] == [
        "scripts/local-ed2k-search-soak.py",
        "scripts/native-windows-parity-campaign.py",
    ]
