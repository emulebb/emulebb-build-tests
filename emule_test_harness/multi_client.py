"""Windows multi-client descriptors for deterministic P2P live tests."""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
from dataclasses import dataclass
from functools import cache
from pathlib import Path
from typing import Literal

from .paths import get_workspace_output_root

CLIENT01_EMULEBB = "cl-emulebb-001"
CLIENT02_MFC_ORACLE = "cl-mfc-oracle-002"
CLIENT03_EMULEAI = "cl-emuleai-003"
CLIENT04_STOCK_EMULE = "cl-stock-emule-004"
CLIENT05_EMULEBB_RUST_A = "cl-emulebb-rust-005"
CLIENT06_EMULEBB_RUST_B = "cl-emulebb-rust-006"
CLIENT07_AMULE = "cl-amule-007"

STOCK_EMULE_LOG_FILENAME = "eMule.log"
AMULE_SOURCE_URL = "https://github.com/amule-org/amule.git"
AMULE_BUILD_SCHEMA = "emulebb.amule-build/1"
AMULE_BUILD_TARGET = "x86_64-pc-windows-gnu"
AMULE_LINUX_TARGET = "x86_64-unknown-linux-musl"

NICK_CLIENT01_EMULEBB = "cl-emulebb-001"
NICK_CLIENT02_MFC_ORACLE = "cl-mfc-oracle-002"
NICK_CLIENT03_EMULEAI = "cl-emuleai-003"
NICK_CLIENT04_STOCK_EMULE = "cl-stock-emule-004"
NICK_CLIENT05_EMULEBB_RUST_A = "cl-emulebb-rust-005"
NICK_CLIENT06_EMULEBB_RUST_B = "cl-emulebb-rust-006"
NICK_CLIENT07_AMULE = "cl-amule-007"


@dataclass(frozen=True)
class ClientIdentity:
    """Stable identity used for profile directories, reports, and P2P-visible nicknames."""

    key: str
    profile_id: str
    nick: str
    product: str
    role: str
    supports_long_paths: bool


@dataclass(frozen=True)
class ClientAvailability:
    """Describes whether one optional client can be used by a live scenario."""

    identity: ClientIdentity
    available: bool
    executable: Path | None
    reason: str
    launch_adapter: str = ""
    deterministic_transfer_adapter: bool = False
    control_executable: Path | None = None
    source_repo: Path | None = None
    source_revision: str | None = None
    build_receipt: dict[str, object] | None = None
    gui_executable: Path | None = None

    def as_report(self) -> dict[str, object]:
        """Returns a JSON-serializable availability row."""

        row: dict[str, object] = {
            "key": self.identity.key,
            "profile_id": self.identity.profile_id,
            "nick": self.identity.nick,
            "product": self.identity.product,
            "role": self.identity.role,
            "supports_long_paths": self.identity.supports_long_paths,
            "available": self.available,
            "reason": self.reason,
            "executable": str(self.executable) if self.executable is not None else None,
            "launch_adapter": self.launch_adapter,
            "deterministic_transfer_adapter": self.deterministic_transfer_adapter,
        }
        if self.control_executable is not None:
            row["control_executable"] = str(self.control_executable)
        if self.source_repo is not None:
            row["source_repo"] = str(self.source_repo)
        if self.source_revision is not None:
            row["source_revision"] = self.source_revision
        if self.build_receipt is not None:
            row["build_receipt"] = self.build_receipt
        if self.gui_executable is not None:
            row["gui_executable"] = str(self.gui_executable)
        return row


CLIENT_IDENTITIES = {
    "emulebb": ClientIdentity(
        key="emulebb",
        profile_id=CLIENT01_EMULEBB,
        nick=NICK_CLIENT01_EMULEBB,
        product="eMuleBB",
        role="primary eMuleBB client",
        supports_long_paths=True,
    ),
    "mfc_oracle": ClientIdentity(
        key="mfc_oracle",
        profile_id=CLIENT02_MFC_ORACLE,
        nick=NICK_CLIENT02_MFC_ORACLE,
        product="eMuleBB MFC",
        role="MFC parity peer client",
        supports_long_paths=True,
    ),
    "emuleai": ClientIdentity(
        key="emuleai",
        profile_id=CLIENT03_EMULEAI,
        nick=NICK_CLIENT03_EMULEAI,
        product="eMuleAI",
        role="optional Windows eMule-family comparison client",
        supports_long_paths=False,
    ),
    "stock_emule": ClientIdentity(
        key="stock_emule",
        profile_id=CLIENT04_STOCK_EMULE,
        nick=NICK_CLIENT04_STOCK_EMULE,
        product="eMule Community 0.72a",
        role="fixed stock-compatible protocol baseline",
        supports_long_paths=False,
    ),
    "emulebb_rust": ClientIdentity(
        key="emulebb_rust",
        profile_id=CLIENT05_EMULEBB_RUST_A,
        nick=NICK_CLIENT05_EMULEBB_RUST_A,
        product="eMuleBB Rust",
        role="headless Rust eMuleBB-compatible client",
        # Long-path capable, scoped to operator content path classes only:
        # shared-directory trees, incoming downloads, and category paths
        # (longPathAware manifest + verbatim \\?\ helper). Config/logs/DB and
        # the internal hash-named piece store stay short-path by design.
        supports_long_paths=True,
    ),
    "emulebb_rust_peer": ClientIdentity(
        key="emulebb_rust_peer",
        profile_id=CLIENT06_EMULEBB_RUST_B,
        nick=NICK_CLIENT06_EMULEBB_RUST_B,
        product="eMuleBB Rust",
        role="second headless Rust eMuleBB-compatible client",
        # Long-path capable (scoped, see emulebb_rust above).
        supports_long_paths=True,
    ),
    "amule": ClientIdentity(
        key="amule",
        profile_id=CLIENT07_AMULE,
        nick=NICK_CLIENT07_AMULE,
        product="aMule",
        role="current upstream aMule interoperability reference",
        supports_long_paths=False,
    ),
}


def long_path_capability_report(client_keys: tuple[str, ...] | list[str]) -> dict[str, dict[str, object]]:
    """Returns long-path capability metadata for the selected deterministic clients."""

    report: dict[str, dict[str, object]] = {}
    for key in client_keys:
        identity = CLIENT_IDENTITIES[key]
        report[key] = {
            "profile_id": identity.profile_id,
            "product": identity.product,
            "supports_long_paths": identity.supports_long_paths,
        }
    return report


def workspace_parent_root(workspace_root: Path) -> Path:
    """Returns the root that owns `repos`, `workspaces`, and `analysis`."""

    override = os.environ.get("EMULEBB_WORKSPACE_ROOT")
    if override:
        return Path(override).resolve()
    resolved = workspace_root.resolve()
    if resolved.name.lower() == "workspace" and resolved.parent.name.lower() == "workspaces":
        return resolved.parent.parent
    return resolved


def workspace_manifest_path(workspace_root: Path) -> Path:
    """Returns the generated workspace manifest path."""

    return workspace_root.resolve() / "deps.json"


def resolve_manifest_repo(workspace_root: Path, repo_key: str) -> Path:
    """Resolves one repo path from the generated workspace manifest."""

    manifest_path = workspace_manifest_path(workspace_root)
    payload = json.loads(manifest_path.read_text(encoding="utf-8"))
    repos = payload.get("workspace", {}).get("repos", {})
    value = repos.get(repo_key)
    if not isinstance(value, str) or not value.strip():
        raise RuntimeError(f"Workspace manifest does not define workspace.repos.{repo_key}.")
    return (manifest_path.parent / value).resolve()


def unavailable_manifest_client(
    identity: ClientIdentity,
    repo_key: str,
    adapter: str,
    exc: Exception,
) -> ClientAvailability:
    """Builds an unavailable optional-client row when the workspace manifest cannot resolve it."""

    return ClientAvailability(
        identity=identity,
        available=False,
        executable=None,
        reason=f"workspace manifest repo '{repo_key}' is unavailable: {exc}",
        launch_adapter=adapter,
        deterministic_transfer_adapter=False,
    )


def first_existing_file(candidates: list[Path]) -> Path | None:
    """Returns the first existing candidate file in priority order."""

    for candidate in candidates:
        resolved = candidate.resolve()
        if resolved.is_file():
            return resolved
    return None


def git_head_revision(repo_root: Path) -> str | None:
    """Returns the full Git HEAD revision for report provenance when available."""

    revision = _git_repo_value(repo_root, "rev-parse", "HEAD")
    return revision if revision and re.fullmatch(r"[0-9a-f]{40}", revision) else None


@cache
def _official_amule_head(repo_root: Path) -> str:
    """Resolve official aMule once for the lifetime of this test process."""
    advertised = _git_repo_value(repo_root, "ls-remote", "--exit-code", AMULE_SOURCE_URL, "HEAD") or ""
    revision, separator, ref = advertised.partition("\t")
    if not separator or ref != "HEAD" or re.fullmatch(r"[0-9a-f]{40}", revision) is None:
        raise ValueError("Could not resolve official aMule upstream HEAD")
    return revision


def _git_repo_value(repo_root: Path, *args: str) -> str | None:
    try:
        completed = subprocess.run(
            ["git", "-C", str(repo_root.resolve()), *args],
            capture_output=True,
            text=True,
            check=False,
            timeout=10,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    return completed.stdout.strip() if completed.returncode == 0 else None


def resolve_emulebb_client(app_exe: Path) -> ClientAvailability:
    """Builds the mandatory eMuleBB client descriptor from the active app executable."""

    identity = CLIENT_IDENTITIES["emulebb"]
    resolved = app_exe.resolve()
    return ClientAvailability(
        identity=identity,
        available=resolved.is_file(),
        executable=resolved if resolved.is_file() else None,
        reason="available" if resolved.is_file() else f"missing executable: {resolved}",
        launch_adapter="emule-gui-profile",
        deterministic_transfer_adapter=True,
    )


def resolve_mfc_oracle_client(
    workspace_root: Path,
    configuration: str,
    override: str | None = None,
    output_root: Path | None = None,
    *,
    flavor: Literal["standard", "diagnostics"] = "standard",
) -> ClientAvailability:
    """Resolves one canonical maintained MFC oracle build flavor."""

    identity = CLIENT_IDENTITIES["mfc_oracle"]
    source_repo = (workspace_root / "app" / "emulebb-main").resolve()
    if flavor == "standard":
        executable_name = "emulebb.exe"
    elif flavor == "diagnostics":
        executable_name = "emulebb-diagnostics.exe"
    else:  # pragma: no cover - guarded by the type contract
        raise ValueError(f"Unsupported MFC oracle flavor: {flavor!r}.")
    base_dir = (
        output_root.resolve() if output_root is not None else get_workspace_output_root()
    ) / "builds" / "app" / "main" / "x64" / configuration / flavor / "bin"
    if override:
        executable = first_existing_file([Path(override)])
        expected_location = Path(override).resolve()
    else:
        executable = first_existing_file([base_dir / executable_name])
        expected_location = base_dir
    reason = "available" if executable is not None else f"missing eMuleBB main {flavor} executable"
    return ClientAvailability(
        identity=identity,
        available=executable is not None,
        executable=executable,
        reason=reason if executable is not None else f"{reason} under {expected_location}",
        launch_adapter=f"emulebb-main-{flavor}-rest-profile",
        deterministic_transfer_adapter=True,
        source_repo=source_repo,
        source_revision=git_head_revision(source_repo),
    )


def resolve_emuleai_client(workspace_root: Path, configuration: str, override: str | None = None) -> ClientAvailability:
    """Resolves an optional Windows eMuleAI executable if it has already been built."""

    identity = CLIENT_IDENTITIES["emuleai"]
    try:
        root = resolve_manifest_repo(workspace_root, "emuleai")
    except (OSError, json.JSONDecodeError, RuntimeError) as exc:
        return unavailable_manifest_client(identity, "emuleai", "emuleai-gui-profile", exc)
    candidates = [Path(override)] if override else [
        root / "_Build" / "eMuleAI" / configuration / "x64" / "eMuleAI.exe",
        root / "x64" / configuration / "eMuleAI.exe",
        root / "srchybrid" / "x64" / configuration / "eMuleAI.exe",
        root / "srchybrid" / "x64" / configuration / "emule.exe",
        root / configuration / "eMuleAI.exe",
    ]
    executable = first_existing_file(candidates)
    return ClientAvailability(
        identity=identity,
        available=executable is not None,
        executable=executable,
        reason="available" if executable is not None else f"no built eMuleAI executable found under {root}",
        launch_adapter="emuleai-gui-profile",
        deterministic_transfer_adapter=False,
    )


def resolve_stock_emule_client(
    workspace_root: Path,
    configuration: str,
    override: str | None = None,
    output_root: Path | None = None,
) -> ClientAvailability:
    """Resolves the fixed stock-compatible Community 0.72a baseline worktree."""

    identity = CLIENT_IDENTITIES["stock_emule"]
    root = (workspace_root / "app" / "emulebb-community-baseline").resolve()
    staged_bin = (
        output_root.resolve() if output_root is not None else get_workspace_output_root()
    ) / "builds" / "app" / "community" / "x64" / configuration / "standard" / "bin"
    candidates = [Path(override)] if override else [
        staged_bin / "emule.exe",
        root / "srchybrid" / "x64" / configuration / "emule.exe",
        root / "srchybrid" / "x64" / configuration / "emulebb.exe",
    ]
    executable = first_existing_file(candidates)
    return ClientAvailability(
        identity=identity,
        available=executable is not None,
        executable=executable,
        reason=(
            "available"
            if executable is not None
            else f"no staged stock baseline executable found under {staged_bin}"
        ),
        launch_adapter="emule-community-baseline-rest-profile",
        deterministic_transfer_adapter=executable is not None,
        source_repo=root,
        source_revision=git_head_revision(root),
    )


def resolve_amule_client(
    workspace_root: Path,
    executable_override: str | None = None,
    control_override: str | None = None,
    output_root: Path | None = None,
    *,
    expected_revision: str | None = None,
    require_gui: bool = False,
    require_media_probe: bool = False,
    linux_reader: bool = False,
    linux_only_transport: str | None = None,
) -> ClientAvailability:
    """Admits current aMule executables only when their build receipt verifies."""

    identity = CLIENT_IDENTITIES["amule"]
    root = workspace_parent_root(workspace_root) / "repos" / "amule"
    stage_root = output_root.resolve() if output_root is not None else get_workspace_output_root()
    if linux_reader and (require_gui or executable_override or control_override or not expected_revision):
        raise ValueError("The Linux reader requires an explicit official pin and both staged executables")
    target = AMULE_LINUX_TARGET if linux_reader else AMULE_BUILD_TARGET
    stage_dir = stage_root / "tools" / ("amule-linux" if linux_reader else "amule")
    if linux_only_transport is not None:
        if not linux_reader or linux_only_transport not in ("quic", "utp"):
            raise ValueError("Transport selection requires a supported Linux aMule build")
        stage_dir /= f"{linux_only_transport}-only"
    staged_bin = stage_dir / "bin"
    daemon_name, control_name = ("amuled", "amulecmd") if linux_reader else ("amuled.exe", "amulecmd.exe")
    receipt_path = staged_bin / "amule-build.json"
    executable = Path(executable_override).resolve() if executable_override else staged_bin / daemon_name
    control = Path(control_override).resolve() if control_override else staged_bin / control_name
    gui = staged_bin / "amule.exe" if require_gui else None
    try:
        receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
        if not isinstance(receipt, dict):
            raise ValueError("aMule build receipt must be a JSON object")
        if receipt.get("schema") != AMULE_BUILD_SCHEMA or receipt.get("target") != target:
            raise ValueError("aMule build receipt has an unsupported schema or target")
        if receipt.get("singleTransport") != linux_only_transport:
            raise ValueError("aMule transport selection disagrees with the staged build")
        if receipt.get("source_url") != AMULE_SOURCE_URL:
            raise ValueError("aMule build receipt must identify official amule-org/amule")
        if _git_repo_value(root, "config", "--local", "--get", "remote.origin.url") != AMULE_SOURCE_URL:
            raise ValueError("aMule source checkout must use official amule-org/amule as origin")
        selected_revision = _official_amule_head(root)
        if expected_revision is not None and expected_revision != selected_revision:
            raise ValueError(f"Requested aMule revision does not match current official upstream {selected_revision}")
        # WHY: A current checkout does not prove the staged binaries were built from it.
        if receipt.get("revision") != selected_revision:
            raise ValueError(f"aMule build receipt revision does not match selected upstream {selected_revision}")
        binaries = receipt.get("binaries")
        if not isinstance(binaries, dict):
            raise ValueError("aMule build receipt must record executable SHA-256 digests")
        required = {daemon_name: executable, control_name: control}
        # The daemon loads the parser next to its own executable, including for overrides.
        probe = executable.with_name("amule-media-probe" if linux_reader else "amule-media-probe.exe")
        if require_media_probe or probe.name in binaries or probe.exists():
            required[probe.name] = probe
        if gui is not None:
            required["amule.exe"] = gui
        for name, path in required.items():
            with path.open("rb") as stream:
                digest = hashlib.file_digest(stream, "sha256").hexdigest()
            if binaries.get(name) != digest:
                raise ValueError(f"aMule build receipt digest does not match {name}")
    except (OSError, ValueError) as exc:
        return ClientAvailability(
            identity=identity,
            available=False,
            executable=None,
            reason=f"cannot verify staged aMule build at {receipt_path}: {exc}",
            launch_adapter="amule-ec",
            source_repo=root,
        )
    return ClientAvailability(
        identity=identity,
        available=True,
        executable=executable,
        reason="available",
        launch_adapter="amule-ec",
        deterministic_transfer_adapter=True,
        control_executable=control,
        source_repo=root,
        source_revision=selected_revision,
        build_receipt=receipt,
        gui_executable=gui,
    )


def resolve_emulebb_rust_client(
    workspace_root: Path,
    repo_key: str = "emulebb_rust",
    identity_key: str = "emulebb_rust",
) -> ClientAvailability:
    """Resolves the Rust client repository used by the orchestrated local swarm adapter."""

    identity = CLIENT_IDENTITIES[identity_key]
    try:
        root = resolve_manifest_repo(workspace_root, repo_key)
    except (OSError, json.JSONDecodeError, RuntimeError) as exc:
        return unavailable_manifest_client(identity, repo_key, "emule-workspace-python-test", exc)
    manifest = root / "Cargo.toml"
    available = manifest.is_file()
    return ClientAvailability(
        identity=identity,
        available=available,
        executable=manifest if available else None,
        reason="available" if available else f"missing Cargo.toml under {root}",
        launch_adapter="emule-workspace-python-test",
        deterministic_transfer_adapter=available,
    )


def resolve_windows_client_inventory(
    *,
    workspace_root: Path,
    app_exe: Path,
    configuration: str,
    mfc_oracle_exe: str | None = None,
    emuleai_exe: str | None = None,
    stock_emule_exe: str | None = None,
    amule_exe: str | None = None,
    amule_control_exe: str | None = None,
    amule_revision: str | None = None,
) -> dict[str, ClientAvailability]:
    """Resolves the current Windows multi-client inventory for live E2E scenarios."""

    return {
        "emulebb": resolve_emulebb_client(app_exe),
        "mfc_oracle": resolve_mfc_oracle_client(
            workspace_root, configuration, mfc_oracle_exe, flavor="diagnostics",
        ),
        "emuleai": resolve_emuleai_client(workspace_root, configuration, emuleai_exe),
        "stock_emule": resolve_stock_emule_client(workspace_root, configuration, stock_emule_exe),
        "emulebb_rust": resolve_emulebb_rust_client(workspace_root),
        "emulebb_rust_peer": resolve_emulebb_rust_client(workspace_root, identity_key="emulebb_rust_peer"),
        "amule": resolve_amule_client(
            workspace_root, amule_exe, amule_control_exe, expected_revision=amule_revision,
        ),
    }
