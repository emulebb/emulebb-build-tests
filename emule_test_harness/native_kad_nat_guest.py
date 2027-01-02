"""Run the Buddy, port restart and peer browse fixtures in a closed WSL network namespace."""

from __future__ import annotations

import hashlib
import json
import os
import runpy
import subprocess
import sys
import time
from contextlib import ExitStack
from dataclasses import dataclass
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
TARGET_TRIPLE = "x86_64-unknown-linux-gnu"
CASES = ("buddy-nat", "buddy-nat-restricted", "buddy-nat-quic", "buddy-nat-utp")
ONLY = {"buddy-nat-quic": "quic", "buddy-nat-utp": "utp"}
RECEIPT = "nat-observations.json"
BROWSE = "peer-browse"
BROWSE_RECEIPT = "browse-observations.json"
KEEPALIVE = "buddy-keepalive"
KEEPALIVE_RECEIPT = "keepalive-observations.json"
PORT_RESTART = "port-restart"
PORT_RECEIPT = "port-restart-observations.json"


def _sha256(path: Path) -> str:
    with path.open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def observe(*, dtt, paths, args, rust_repo: Path) -> dict:
    if os.name != "nt" or args.native_firewall_case not in CASES or not args.amule_revision:
        raise ValueError("Two independent NATs require the registered WSL Linux pair")
    return _observe_pair(dtt, paths, args, rust_repo, args.native_firewall_case)


def observe_browse(*, dtt, paths, args, rust_repo: Path) -> dict:
    if os.name != "nt" or not args.amule_revision:
        raise ValueError("Native peer browse requires the registered WSL Linux pair")
    return _observe_pair(dtt, paths, args, rust_repo, BROWSE)


def _launch_guest(directory: Path, output: Path, label: str, distribution: str, config: dict) -> dict:
    from . import rust_client, rust_ed2k

    process = rust_ed2k.start_wsl_managed_executable(
        Path(__file__), [], directory / f"{label}-guest.log", directory / f"{label}-guest.pid",
        distribution=distribution, stdin=subprocess.PIPE, python_script=True,
    )
    try:
        with process.proxy.stdin as stream:
            stream.write(json.dumps(config).encode("ascii"))
        if process.wait() or not output.is_file():
            raise RuntimeError(f"Isolated {config['case']} fixture failed, see the retained {label}-guest.log")
    finally:
        rust_client.stop_process_tree(process)
    return json.loads(output.read_text(encoding="utf-8"))


def observe_keepalive(rust_repo: Path) -> Path:
    """Measure Linux TCP over private NATs with scripted peers and no product binaries."""
    from uuid import uuid4

    from . import native_kad_network, rust_ed2k
    from .build_provenance import require_clean_git_source
    from .paths import get_workspace_output_root

    if os.name != "nt" or rust_repo.resolve() != ROOT.parent / "emulebb-rust":
        raise ValueError("Keepalive comparison requires the registered companion and WSL guest")
    before = require_clean_git_source(ROOT, label="Harness")
    directory = get_workspace_output_root() / "reports" / KEEPALIVE / uuid4().hex
    directory.mkdir(parents=True)
    output = directory / KEEPALIVE_RECEIPT
    distribution = native_kad_network.READER_DISTRO
    config = {"runner": before.revision, "case": KEEPALIVE,
              "directory": rust_ed2k.wsl_path(directory, distribution)}
    result = _launch_guest(directory, output, KEEPALIVE, distribution, config)
    if (result.get("runnerRevision") != before.revision or result.get("case") != KEEPALIVE
            or result.get("scope") != "scripted-linux-ipv4" or not result.get("measurements")
            or require_clean_git_source(ROOT, label="Harness") != before):
        raise RuntimeError("Keepalive report did not match the selected Harness and isolated guest")
    print(output, flush=True)
    _require_keepalive_objectives(result["measurements"])
    return output


def _require_keepalive_objectives(measured: dict) -> None:
    """Retain the full comparison even when the proposed policy loses a healthy link."""
    if (not isinstance(measured, dict) or measured.get("schema") != "emulebb.buddy-keepalive/2"
            or measured.get("transportObjectives") != "met" or measured.get("objectiveFailures") != []
            or not measured.get("cases") or any(case.get("objectiveFailures") != [] for case in measured["cases"])):
        raise RuntimeError("Buddy keepalive comparison did not meet its transport objectives. See the report.")


def _linux_reader(resolve, workspace_root: Path, revision: str, case: str):
    """Select the staged Linux daemon and its matching control for this scenario."""
    oracle = resolve(
        workspace_root, expected_revision=revision, linux_reader=True,
        linux_only_transport=ONLY.get(case), require_media_probe=case == BROWSE,
    )
    if not oracle.available or not oracle.build_receipt or not oracle.control_executable or not oracle.executable:
        raise RuntimeError(f"Missing current Linux aMule and control: {oracle.reason}")
    return oracle


def _port_reader(revision: str):
    from . import multi_client
    from .build_provenance import GIT_REVISION_PATTERN
    from .paths import get_required_emule_workspace_root

    if not GIT_REVISION_PATTERN.fullmatch(revision):
        raise ValueError("Invalid aMule revision for port restart")
    native = _linux_reader(
        multi_client.resolve_amule_client, get_required_emule_workspace_root(), revision, PORT_RESTART,
    )
    if native.source_revision != revision:
        raise RuntimeError("Unexpected aMule revision for port restart")
    return native


def observe_port_restart(rust_repo: Path, *, amule_revision: str | None = None) -> Path:
    """Check cached endpoints after real client restarts behind an isolated IGD."""
    from uuid import uuid4

    from . import native_kad_network, rust_client, rust_ed2k
    from .build_provenance import require_clean_git_source
    from .paths import get_workspace_output_root
    from .workspace_layout import resolve_rust_openapi_contract

    if os.name != "nt" or rust_repo.resolve() != ROOT.parent / "emulebb-rust":
        raise ValueError("Port restart requires the registered Rust companion and WSL guest")
    before = require_clean_git_source(ROOT, label="Harness")
    rust = require_clean_git_source(rust_repo, label="Rust")
    root = get_workspace_output_root()
    runtime = rust_client.verified_runtime_stage(rust_repo, root, diagnostics=True, target=TARGET_TRIPLE)
    if runtime["source"]["revision"] != rust.revision:
        raise RuntimeError("Unexpected Rust revision for port restart")
    distribution = native_kad_network.READER_DISTRO
    directory = root / "reports" / PORT_RESTART / uuid4().hex
    output = directory / PORT_RECEIPT
    executable = Path(runtime["executable"])
    openapi = resolve_rust_openapi_contract()
    inputs = {"executable": executable, "openapi": openapi}
    digests = {name: _sha256(path) for name, path in inputs.items()}
    paths = {**inputs, "directory": directory, "rust": rust_repo}
    config = {name: rust_ed2k.wsl_path(path, distribution) for name, path in paths.items()}
    config.update(case=PORT_RESTART, runner=before.revision, revision=rust.revision, sha256=digests)
    native = _port_reader(amule_revision) if amule_revision is not None else None
    if native is not None:
        binaries = (native.executable, native.control_executable)
        config["reader"] = {
            "amule": amule_revision,
            "executables": {path.name: rust_ed2k.wsl_path(path, distribution) for path in binaries},
            "sha256": {path.name: native.build_receipt["binaries"][path.name] for path in binaries},
        }
    directory.mkdir(parents=True)
    result = _launch_guest(directory, output, PORT_RESTART, distribution, config)
    if (not isinstance(result, dict) or result != _port_report(config, result.get("measurements"))
            or any(_sha256(path) != digests[name] for name, path in inputs.items())
            or (amule_revision is not None and _port_reader(amule_revision) != native)
            or require_clean_git_source(ROOT, label="Harness") != before
            or require_clean_git_source(rust_repo, label="Rust") != rust):
        raise RuntimeError("Port restart report did not match the selected daemon and guest")
    print(output, flush=True)
    return output


def _verify_port_inputs(config: dict):
    if (config["case"] != PORT_RESTART or set(config["sha256"]) != {"executable", "openapi"}
            or Path(config["executable"]).name != "emulebb-rust-diagnostics"
            or Path(config["rust"]).name != "emulebb-rust"):
        raise ValueError("Unexpected port restart guest inputs")
    for name, digest in config["sha256"].items():
        path = Path(config[name])
        if not path.is_absolute() or _sha256(path) != digest:
            raise ValueError(f"Port restart input mismatch for {name}")
    if "reader" in config:
        reader = config["reader"]
        if not isinstance(reader, dict) or set(reader) != {"amule", "executables", "sha256"}:
            raise ValueError("Unexpected port restart reader inputs")
        return _verified_native(dict(reader, case=PORT_RESTART))
    return None


def _port_report(config: dict, measurements: dict) -> dict:
    """Bind guest evidence to the selected mode on both sides of the WSL boundary."""
    if not isinstance(measurements, dict) or not measurements:
        raise RuntimeError("Missing port restart measurements")
    result = {"case": PORT_RESTART, "runnerRevision": config["runner"], "sourceRevision": config["revision"],
              "sha256": config["sha256"], "measurements": measurements}
    if "reader" not in config:
        if "nativeReader" in measurements:
            raise RuntimeError("Unexpected native reader evidence for Rust-only port restart")
        return result
    rows = measurements.get("nativeReader")
    expected = (("cold", False), ("clean", True), ("abrupt", True))
    if not isinstance(rows, list) or len(rows) != len(expected):
        raise RuntimeError("Missing native reader evidence across port restarts")
    for row, (boot, queued) in zip(rows, expected, strict=True):
        if (not isinstance(row, dict) or row.get("boot") != boot or row.get("queuedBeforeBoot") is not queued
                or type(row.get("sourceReplies")) is not int or row["sourceReplies"] != 0
                or type(row.get("verifiedBytes")) is not int or row["verifiedBytes"] != 4096):
            raise RuntimeError(f"Invalid native reader evidence for {boot} boot")
    result.update(amuleRevision=config["reader"]["amule"], amuleExecutables=config["reader"]["sha256"])
    return result


def _observe_pair(dtt, paths, args, rust_repo: Path, case: str) -> dict:
    """Resolve every input through Builder on the host before starting the private run."""
    from . import native_kad_network, rust_client, rust_ed2k
    from .workspace_layout import resolve_rust_openapi_contract

    browse = case == BROWSE
    label = "browse" if browse else "nat"
    runtime = rust_client.verified_runtime_stage(
        rust_repo, dtt.get_workspace_output_root(), diagnostics=True, target=TARGET_TRIPLE,
    )
    oracle = _linux_reader(dtt.resolve_amule_client, paths.workspace_root, args.amule_revision, case)
    distribution = native_kad_network.READER_DISTRO
    directory = paths.source_artifacts_dir
    output = directory / (BROWSE_RECEIPT if browse else RECEIPT)
    if output.exists():
        raise RuntimeError("Require a new run directory")
    binaries = [Path(runtime["executable"]), oracle.executable, oracle.control_executable]
    if browse:
        binaries.append(oracle.executable.with_name("amule-media-probe"))
    digests = {binary.name: _sha256(binary) for binary in binaries}

    def guest_path(path: Path) -> str:
        return rust_ed2k.wsl_path(path, distribution)

    config = {
        "directory": guest_path(directory), "runner": dtt.git_head_revision(ROOT),
        "rust": guest_path(rust_repo), "revision": runtime["source"]["revision"],
        "openapi": guest_path(resolve_rust_openapi_contract()),
        "amule": args.amule_revision, "case": case,
        "executables": {binary.name: guest_path(binary) for binary in binaries}, "sha256": digests,
    }
    if not config["runner"]:
        raise ValueError("Missing Harness revision")
    if not browse:
        config.update(ready=args.rest_ready_timeout_seconds, kad=args.kad_running_timeout_seconds,
                      swarm=args.swarm_ready_timeout_seconds)
    result = _launch_guest(directory, output, label, distribution, config)
    if (result.get("runnerRevision") != config["runner"] or result.get("sourceRevision") != config["revision"]
            or result.get(label + "Case") != case or result.get("executables") != digests
            or result.get("executableSha256") != digests["emulebb-rust-diagnostics"]
            or result.get("amuleRevision") != config["amule"]):
        raise RuntimeError("Guest did not qualify the selected binary set")
    if browse:
        from .native_peer_browse import require_evidence

        require_evidence(dtt, result)
    return result


@dataclass
class Pair:
    config: dict
    native: object
    lab: object
    target: object
    reader: object

    @property
    def profiles(self) -> Path:
        return Path(self.config["directory"]) / "private-profiles"


    @property
    def restricted(self) -> bool:
        return self.config["case"] == CASES[1]

    def transport(self, requester: int, served: int) -> str | None:
        """Require the two wire declarations independently of the build receipt."""
        selected = ONLY.get(self.config["case"])
        mask = {"quic": 0x40, "utp": 0x80, None: 0xC0}[selected]
        if requester & 0xC0 != mask or served & 0xC0 != mask:
            raise ValueError("Unexpected native aMule transport declarations")
        return selected

    def counters(self) -> list[dict]:
        return [self.target.counters(), self.reader.counters()]

    def report(self, before, size: int, *, delivered: bool) -> dict:
        from emule_test_harness import native_kad_nat

        return native_kad_nat.evidence(
            before=before, after=self.counters(), restricted=self.restricted, size=size, delivered=delivered,
        )

    def start(self, rust_client, output, profile, child_env):
        from emule_test_harness.native_kad_nat import CLIENT_COMMAND

        with output.open("w", encoding="utf-8") as log:
            child_env.update(HOME=str(profile), TMPDIR=str(profile))
            return rust_client.spawn_rust_daemon(
                Path(self.config["executables"]["emulebb-rust-diagnostics"]), profile,
                output_handle=log, env=child_env, command_prefix=CLIENT_COMMAND,
            )

    def check_failure(self, target_stats, query, path: Path, timeout_seconds: float):
        from emule_test_harness.native_kad_rendezvous import counter, rest

        start = time.monotonic()

        def outcome():
            sender = query("statistics")
            timed_out = counter(sender, "Requested Rendezvous Timed Out")
            failed = counter(sender, "Requested Rendezvous Failed")
            if path.exists() or counter(sender, "Requested Rendezvous Connected"):
                raise ValueError("The restricted mapping unexpectedly produced a connection")
            if not timed_out and not failed:
                return None
            target = target_stats()
            sent = counter(sender, "Requested Rendezvous Sent")
            accepted = counter(target, "Rendezvous Accepted")
            if not 0 < accepted <= sent or counter(target, "Rendezvous Connected"):
                raise ValueError("No accepted introduction or an unexpected direct session")
            return {"sent": sent, "accepted": accepted, "timedOut": timed_out, "failed": failed,
                    "targetConnected": 0, "readerConnected": 0, "seconds": round(time.monotonic() - start, 2)}

        return rest.wait_for(
            outcome, timeout_seconds=timeout_seconds, interval_seconds=2, retry_exceptions=(),
            description="aMule reporting the unsuccessful direct rendezvous",
        )


def _verified_native(config: dict):
    from emule_test_harness import multi_client
    from emule_test_harness.build_provenance import GIT_REVISION_PATTERN

    oracle = {"amuled", "amulecmd"}
    if config["case"] == BROWSE:
        oracle.add("amule-media-probe")
    names = oracle if config["case"] == PORT_RESTART else {"emulebb-rust-diagnostics", *oracle}
    if (config["case"] not in (*CASES, BROWSE, PORT_RESTART)
            or not isinstance(config.get("executables"), dict) or set(config["executables"]) != names
            or not isinstance(config.get("sha256"), dict) or set(config["sha256"]) != names
            or not isinstance(config.get("amule"), str)
            or not GIT_REVISION_PATTERN.fullmatch(config["amule"])):
        raise ValueError("Unexpected guest inputs")
    binaries = {name: Path(path) for name, path in config["executables"].items()}
    for name, binary in binaries.items():
        if not binary.is_absolute() or binary.name != name or _sha256(binary) != config["sha256"][name]:
            raise ValueError(f"Binary mismatch for {name}")
    amule = binaries["amuled"].parent
    receipt = json.loads((amule / "amule-build.json").read_text(encoding="utf-8"))
    if (not isinstance(receipt, dict) or receipt.get("schema") != multi_client.AMULE_BUILD_SCHEMA
            or receipt.get("revision") != config["amule"] or receipt.get("target") != multi_client.AMULE_LINUX_TARGET
            or receipt.get("singleTransport") != ONLY.get(config["case"])
            or receipt.get("source_url") != multi_client.AMULE_SOURCE_URL
            or not isinstance(receipt.get("binaries"), dict)
            or any(binaries[name].parent != amule or receipt["binaries"].get(name) != config["sha256"][name]
                   for name in oracle)):
        raise ValueError("Linux profile and official build receipt disagree")
    return multi_client.ClientAvailability(
        identity=multi_client.CLIENT_IDENTITIES["amule"], available=True, executable=binaries["amuled"],
        reason="available", control_executable=binaries["amulecmd"], source_revision=config["amule"],
        build_receipt=receipt, launch_adapter="amule-ec", deterministic_transfer_adapter=True,
    )


def _clients(owned: ExitStack, config: dict, parent: tuple[str, ...]) -> Pair:
    from emule_test_harness import native_kad_nat, native_kad_network

    native = _verified_native(config)
    lab = native_kad_network.NativeKadNetwork(
        native_kad_nat.RELAY, [f"10.66.0.{n}" for n in range(2, 12)],
        [f"198.51.100.{n}" for n in range(42, 48)], ["10.66.0.1", *(f"192.0.2.{n}" for n in range(91, 95))],
    )
    endpoints = native_kad_nat.open_lab(
        owned, parent, (lab.daemon, *lab.reporters, *lab.reader_hosts, *lab.helpers),
        profiles=Path(config["directory"]) / "private-profiles", restricted=config["case"] == CASES[1],
    )
    return Pair(config, native, lab, *endpoints)


def _run() -> None:
    """Re-enter with private mounts and a new unprivileged user, UTS and network namespace."""
    if sys.platform != "linux":
        raise RuntimeError("The fixture needs the registered Linux guest")
    sys.path.insert(0, str(ROOT))
    from emule_test_harness import native_kad_nat

    if len(sys.argv) == 1:
        if os.getuid() == 0:
            raise RuntimeError("Refusing to create this fixture as host root")
        os.execvp("unshare", [
            "unshare", "--user", "--map-root-user", "--net", "--uts", "--mount",
            "--propagation", "private", "--", sys.executable,
            "-B", str(Path(__file__).resolve()), *native_kad_nat.isolation_parent(),
        ])
    if len(sys.argv) != 5:
        raise ValueError("Missing parent isolation evidence")
    config = json.load(sys.stdin)
    directory = Path(config["directory"])
    browse = config["case"] == BROWSE
    if config["case"] == PORT_RESTART:
        from emule_test_harness import port_restart

        output = directory / PORT_RECEIPT
        if not directory.is_dir() or output.exists():
            raise ValueError("Missing fresh port restart output")
        native = _verify_port_inputs(config)
        with ExitStack() as owned:
            parent = tuple(sys.argv[1:])
            if native is None:
                observations = port_restart.observe(owned, config, parent)
            else:
                observations = port_restart.observe(owned, config, parent, reader=native)
        if _verify_port_inputs(config) != native:
            raise RuntimeError("Port restart reader changed during the run")
        result = _port_report(config, observations)
        with output.open("x", encoding="utf-8") as stream:
            json.dump(result, stream, sort_keys=True)
        return
    if config["case"] == KEEPALIVE:
        from emule_test_harness import buddy_keepalive

        output = directory / KEEPALIVE_RECEIPT
        if not directory.is_dir() or output.exists():
            raise ValueError("Missing fresh keepalive test output")
        observations = buddy_keepalive.observe(tuple(sys.argv[1:]), profiles=directory / "profiles")
        with output.open("x", encoding="utf-8") as stream:
            json.dump({"case": KEEPALIVE, "runnerRevision": config["runner"], "scope": "scripted-linux-ipv4",
                       "measurements": observations}, stream, sort_keys=True)
        return
    output = directory / (BROWSE_RECEIPT if browse else RECEIPT)
    if not directory.is_dir() or output.exists():
        raise ValueError("Missing fresh test output")
    with ExitStack() as owned:
        parent = tuple(sys.argv[1:])
        if browse:
            from emule_test_harness import native_peer_browse

            result = native_peer_browse.observe(owned, config, parent, _verified_native(config))
            result.update(browseCase=BROWSE, runnerRevision=config["runner"], sourceRevision=config["revision"],
                          executableSha256=config["sha256"]["emulebb-rust-diagnostics"])
        else:
            pair = _clients(owned, config, parent)
            driver = runpy.run_path(str(ROOT / "scripts" / "local-kad-mixed-client-swarm.py"))
            args = driver["parse_args"]([
                "--lan-bind-addr", pair.lab.daemon, "--native-firewall-case", "buddy-rendezvous",
                "--amule-revision", config["amule"], "--rest-ready-timeout-seconds", str(config["ready"]),
                "--kad-running-timeout-seconds", str(config["kad"]), "--swarm-ready-timeout-seconds", str(config["swarm"]),
            ])
            paths = SimpleNamespace(source_artifacts_dir=directory)
            result = driver["observe_native_firewall"](paths, args, pair=pair)
            result.update(natCase=config["case"])
        result.update(executables=config["sha256"], amuleRevision=config["amule"])
    with output.open("x", encoding="utf-8") as stream:
        json.dump(result, stream, sort_keys=True)


if __name__ == "__main__":
    _run()
