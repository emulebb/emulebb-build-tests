"""Local Kad swarm matrix across eMuleBB MFC peers."""

from __future__ import annotations

import argparse
from contextlib import ExitStack, contextmanager
from dataclasses import asdict
import hashlib
import importlib.util
import ipaddress
import json
import os
import socket
import struct
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any
from urllib.error import HTTPError

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from emule_test_harness.multi_client import CLIENT_IDENTITIES, resolve_mfc_oracle_client  # noqa: E402
from emule_test_harness import diag_event_runs, ed2k_server, ed2k_wire, kad_nodes, rust_client, rust_ed2k  # noqa: E402
from emule_test_harness import native_kad_nat_guest  # noqa: E402
from emule_test_harness import native_kad_interop, native_kad_network, native_kad_promotion, native_kad_rendezvous  # noqa: E402
from emule_test_harness import native_kad_crypt, native_kad_reask, native_kad_tcp_check  # noqa: E402
from emule_test_harness import native_kad_capacity  # noqa: E402
from emule_test_harness import native_kad_serving  # noqa: E402
from emule_test_harness.buddy_callback_probe import _kad_uint128_wire_bytes  # noqa: E402
from emule_test_harness.lan_ip_pool import LanIpPool  # noqa: E402
from emule_test_harness.local_kad_peer import LocalKadPeer, receive_frame  # noqa: E402
from emule_test_harness.native_kad_admission import (  # noqa: E402
    BENCHMARK_NETWORK, accept_plain_server_login, observe_tracking,
)
from emule_test_harness import native_direct_callback, native_kad_source_replay, native_kad_translation  # noqa: E402
from emule_test_harness.native_kad_buddy import BuddyCandidate, OutboundBuddyOffers, sample_buddy_tags  # noqa: E402
from emule_test_harness.native_kad_correlation import CorrelationPeer, FILE_NAME, fixture_targets  # noqa: E402
from emule_test_harness.native_kad_recovery import RecoveryRound  # noqa: E402
from emule_test_harness.native_kad_rotation import RotationOffers, RotationPeer, observe_rotation  # noqa: E402
from emule_test_harness.rust_local_ed2k import (  # noqa: E402
    RustRestFailure, publish_shared_tree, request_json, wait_for, wait_for_ed2k_connected, wait_for_rest_ready,
)


def load_local_module(module_name: str, filename: str):
    """Loads one sibling helper module from a hyphenated script filename."""

    module_path = Path(__file__).resolve().with_name(filename)
    spec = importlib.util.spec_from_file_location(module_name, module_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load helper module from '{module_path}'.")
    module = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = module
    spec.loader.exec_module(module)
    return module


dtt = load_local_module("deterministic_two_client_transfer_mixed_kad", "deterministic-two-client-transfer.py")
local_kad = load_local_module("local_kad_swarm_mixed_clients", "local-kad-swarm.py")
harness_cli_common = dtt.harness_cli_common
live_common = dtt.live_common
rest_smoke = dtt.rest_smoke

SUITE_NAME = "local-kad-mixed-client-swarm"
API_KEY = "local-kad-mixed-client-swarm-key"
CLIENT01 = CLIENT_IDENTITIES["emulebb"]
CLIENT02 = CLIENT_IDENTITIES["mfc_oracle"]
DEFAULT_MIN_CONTACTS_PER_EMULE_CLIENT = 1
DEFAULT_BOOTSTRAP_THROTTLE_SECONDS = 11.0


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    """Parses standalone mixed-client local Kad swarm arguments."""

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--app-root")
    parser.add_argument("--app-exe")
    parser.add_argument("--profile-seed-dir")
    parser.add_argument("--artifacts-dir")
    parser.add_argument("--keep-artifacts", action="store_true")
    parser.add_argument("--configuration", choices=["Debug", "Release"], default="Release")
    parser.add_argument("--api-key", default=API_KEY)
    parser.add_argument("--lan-bind-addr", required=True)
    parser.add_argument("--p2p-bind-interface-name", default="")
    parser.add_argument("--p2p-bind-interface-address")
    parser.add_argument("--mfc-oracle-exe")
    parser.add_argument("--amule-revision", help="Official aMule revision selected by Builder.")
    parser.add_argument("--rest-ready-timeout-seconds", type=float, default=90.0)
    parser.add_argument("--kad-running-timeout-seconds", type=float, default=90.0)
    parser.add_argument("--swarm-ready-timeout-seconds", type=float, default=300.0)
    parser.add_argument("--bootstrap-throttle-seconds", type=float, default=DEFAULT_BOOTSTRAP_THROTTLE_SECONDS)
    parser.add_argument("--min-contacts-per-emule-client", type=int, default=DEFAULT_MIN_CONTACTS_PER_EMULE_CLIENT)
    native = parser.add_mutually_exclusive_group()
    native.add_argument("--native-firewall-case", choices=(
        "disconnect", "keyed-probe", "silent", "recovery", "translation", "buddy",
        "buddy-rotation", "buddy-rendezvous", "buddy-promotion", "buddy-serving", "buddy-capacity", "correlation",
        *native_kad_nat_guest.CASES,
        "stock-buddy-rotation", "stock-buddy-promotion", "buddy-mixed-promotion",
        "tcp-check-stock", "tcp-check-amule",
        "buddy-crypt-stock", "buddy-crypt-amule",
        "buddy-reask-relay-stock", "buddy-reask-relay-amule", "buddy-reask-requester-stock",
        "buddy-fallback", "stock-buddy-fallback",
        "verify-stock-disabled", "verify-stock-enabled", "verify-amule-disabled", "verify-amule-enabled",
    ))
    native.add_argument("--native-direct-callback", choices=tuple(native_direct_callback.CASES))
    native.add_argument("--native-queued-callback", choices=native_direct_callback.QUEUED_CASES)
    native.add_argument("--native-source-replay", choices=(
        "direct", "buddy", "translated", "stock-direct", "stock-buddy", "stock-translated",
    ))
    native.add_argument("--native-ingress-admission", action="store_true")
    native.add_argument("--native-keyword-phrases", choices=("stock", "amule"),
                        help="Isolated Kad keyword index and requester observations (RUST-BUG-641).")
    return parser.parse_args(argv)


@contextmanager
def _ingress_transport(client: str, operation: str):
    """Identify the failed control operation without logging its URL or replaying a POST."""

    try:
        yield
    except RustRestFailure as error:
        raise RuntimeError(f"{client} {operation} returned HTTP {error.status}") from None
    except HTTPError as error:
        raise RuntimeError(f"{client} {operation} returned HTTP {error.code}") from None
    except OSError as error:
        cause = getattr(error, "reason", error)
        code = getattr(cause, "winerror", None) or getattr(cause, "errno", None)
        detail = f" (OS error {code})" if isinstance(code, int) else ""
        raise RuntimeError(f"{client} {operation} transport failed{detail}") from None


def _start_ingress_network(client: str, base: str, api_key: str, *, kad: bool) -> None:
    """Retry only an MFC refusal before the request reached a handler."""

    path = "/api/v1/kad/operations/start" if kad else "/api/v1/servers/operations/connect"
    operation = "Kad start" if kad else "eD2K connect"
    with _ingress_transport(client, operation):
        if client == "rust":
            request_json(base, "POST", path, api_key, {})
            return
        if client != "mfc":
            raise ValueError("Unknown ingress client")
        # The single MFC worker can still be draining the readiness GET
        # after the response reaches us. Space out writes before dispatch.
        time.sleep(0.25)
        for attempt in range(2):
            result = rest_smoke.http_request(
                base, path, method="POST", api_key=api_key, json_body={},
                request_timeout_seconds=10, retry_transient=False,
            )
            status = result["status"]
            # The readiness GET can still own MFC's only worker. Its listener
            # sends this exact response before reading the request. Never
            # retry an ambiguous disconnect or an application-level 503.
            if (attempt == 0 and status == 503 and result["headers"].get("Retry-After") == "10"
                    and result["content_type"] == "text/plain; charset=utf-8"
                    and result["body_text"] == "eMuleBB web API is busy\n"):
                time.sleep(10)
                continue
            if not 200 <= status < 300:
                raise RuntimeError(f"mfc {operation} returned HTTP {status}")
            if not isinstance(result["raw_json"], dict):
                raise RuntimeError(f"mfc {operation} did not return a JSON object")
            return


def observe_native_ingress_admission(paths, args: argparse.Namespace) -> dict[str, object]:
    """Compare the same bounded admission observations on isolated Rust and MFC profiles."""
    wsl_address, bind = ed2k_server.resolve_managed_server_windows_route()
    bridge_addresses = tuple(ipaddress.IPv4Address(address) for address in (wsl_address, bind))
    if bridge_addresses[0] == bridge_addresses[1] or not all(
        address.is_private and not (address.is_loopback or address.is_link_local or address.is_unspecified)
        for address in bridge_addresses
    ):
        raise RuntimeError("The mixed Kad admission case requires a private Windows/WSL bridge")
    runner_root = rust_ed2k.wsl_path(REPO_ROOT)
    rust_repo = dtt.resolve_selected_workspace_repo(REPO_ROOT, "emulebb-rust")
    rust_runtime = rust_client.verified_runtime_stage(rust_repo, dtt.get_workspace_output_root(), diagnostics=True)
    mfc = resolve_required_mfc_oracle(paths, args, diagnostics=True)
    specs = build_participant_specs(local_kad.choose_local_kad_ports(2, bind))
    rust_spec = specs["emulebb"]
    mfc_spec = specs["mfc_oracle"]
    rust_profile = paths.source_artifacts_dir / "rust-ingress-admission"
    mfc_profile = live_common.prepare_scenario_profile(
        harness_cli_common.resolve_profile_seed_dir(paths, args.profile_seed_dir),
        paths.source_artifacts_dir,
        [],
        "mfc-ingress-admission",
    )
    local_kad.configure_kad_client_profile(
        config_dir=Path(mfc_profile["config_dir"]),
        app_exe=mfc.executable,
        spec=mfc_spec,
        api_key=args.api_key,
        lan_bind_addr=bind,
        p2p_bind_interface_name="",
        p2p_bind_addr=bind,
    )
    live_common.apply_emule_preferences(
        Path(mfc_profile["config_dir"]),
        (
            ("CryptLayerSupported", "1"),
            ("CryptLayerRequested", "0"),
            ("CryptLayerRequired", "0"),
            ("NetworkED2K", "1"),
        ),
    )
    rust_diagnostics = paths.source_artifacts_dir / "diagnostics" / "rust"
    mfc_diagnostics = Path(mfc_profile["log_dir"])
    with ExitStack() as owned:
        # Kad uses the common Rust P2P runtime, which a local eD2K login starts.
        server = owned.enter_context(socket.create_server((bind, 0)))
        server.settimeout(15)
        server_port = server.getsockname()[1]
        dtt.write_server_met(
            Path(mfc_profile["config_dir"]) / "server.met",
            address=bind,
            port=server_port,
            name="Local Kad admission",
        )
        rust_client.write_rust_profile(
            rust_profile,
            rust_repo=rust_repo,
            rest_addr=bind,
            rest_port=rust_spec.rest_port,
            api_key=args.api_key,
            server_endpoint=f"{bind}:{server_port}",
            server_entry=dtt.ed2k_protocol_cases.rust_server_entry(
                dtt.ed2k_protocol_cases.PROTOCOL_CASE_MAP["plain-server-plain-clients"], bind, server_port,
            ),
            replace_servers=True,
            local_only_discovery=True,
            local_kad_seed=kad_nodes.BootstrapContact(bind, mfc_spec.udp_port, mfc_spec.tcp_port),
            settings={
                "network.ed2kEnabled": True,
                "network.kadEnabled": True,
                "network.p2p.bindIp": bind,
                "network.p2p.tcpPort": rust_spec.tcp_port,
                "network.p2p.udpPort": rust_spec.udp_port,
                "security.obfuscationEnabled": True,
            },
        )
        aliases = owned.enter_context(LanIpPool(bind, prefix_length=32, candidate_network=str(BENCHMARK_NETWORK)))
        tracked_source, control_source = aliases.acquire(2, probe_lan=False)
        mfc_app = live_common.launch_app(mfc.executable, Path(mfc_profile["profile_base"]))
        owned.callback(live_common.close_app_cleanly, mfc_app)
        rust_process = rust_client.start_rust_client_executable(
            Path(rust_runtime["executable"]),
            rust_profile,
            paths.source_artifacts_dir / "rust-ingress-admission.out",
            env=dtt.rust_diagnostics_child_env(rust_diagnostics),
        )
        owned.callback(rust_client.stop_process_tree, rust_process)
        rejected_probes = {}
        for name, spec in (("rust", rust_spec), ("mfc", mfc_spec)):
            base = local_kad.base_url(bind, spec)
            if name == "mfc":
                dtt.wait_for_mfc_mutation_ready(base, args.api_key, args.rest_ready_timeout_seconds)
            else:
                rest_smoke.wait_for_rest_ready(base, args.api_key, args.rest_ready_timeout_seconds)
            _start_ingress_network(name, base, args.api_key, kad=False)
            with _ingress_transport(name, "eD2K accept"):
                stream, rejected_probes[name] = accept_plain_server_login(
                    owned, server, expect_probe=True if name == "rust" else None,
                )
            marker, opcode, payload = receive_frame(stream)
            if (marker, opcode) != (ed2k_wire.PROTO_EDONKEY, ed2k_wire.OP_LOGINREQUEST):
                raise RuntimeError(f"The local Kad fixture did not receive the {name} eD2K login")
            ed2k_wire.decode_login_request(payload)
            identity = struct.pack("<II", 7, 0)
            if name == "mfc":
                # Stock stores sender keys against its known external IP. The
                # fixture server reports an alias we own before testing a key.
                identity += struct.pack("<I", 0) + socket.inet_aton(control_source)
            stream.sendall(ed2k_wire.encode_frame(ed2k_wire.OP_IDCHANGE, identity))
            wait_for_ed2k_connected(base, args.api_key, 15)
            _start_ingress_network(name, base, args.api_key, kad=True)
            rest_smoke.wait_for_kad_running(base, args.api_key, args.kad_running_timeout_seconds)
        results: dict[str, object] = {}
        for name, spec, diagnostics_dir in (
            ("rust", rust_spec, rust_diagnostics),
            ("mfc", mfc_spec, mfc_diagnostics),
        ):
            try:
                tracking = observe_tracking((bind, spec.udp_port), tracked_source, control_source)
            except (OSError, RuntimeError) as error:
                raise RuntimeError(f"{name} tracking witness failed: {error}") from error
            if name == "rust" and (tracking["trackedReplies"] != 1 or not tracking["bootstrapAfterBurst"]):
                raise RuntimeError(f"Unexpected Rust Kad family admission after an unverified burst: {tracking}")
            port_check = subprocess.run(
                [
                    "wsl.exe", "--user", "root", "--cd", runner_root, "--",
                    "python3", "-B", "-m", "emule_test_harness.native_kad_admission",
                    "--source", wsl_address, "--host", bind, "--port", str(spec.udp_port),
                ],
                capture_output=True,
                text=True,
                timeout=20,
            )
            if port_check.returncode:
                raise RuntimeError(f"{name} reserved-port witness failed: {port_check.stderr.strip()}")
            def locate_tracker_verdict() -> str | None:
                records = diag_event_runs.load_latest_diag_records(
                    diagnostics_dir.glob(f"emulebb-{name}-diag-*.jsonl"),
                    client=name,
                    allow_incomplete_active_tail=True,
                )
                return next(
                    (
                        row["body"]["behavior"]
                        for row in records
                        if row.get("family") == "bad_peer"
                        and row.get("keys", {}).get("peer", "").partition(":")[0] == tracked_source
                        and row.get("body", {}).get("behavior") in {"anti_flood_drop", "anti_flood_ban"}
                    ),
                    None,
                )

            results[name] = {
                "tracking": tracking,
                "reservedPort": json.loads(port_check.stdout),
                "trackerVerdict": wait_for(
                    locate_tracker_verdict,
                    timeout_seconds=5,
                    interval_seconds=0.2,
                    description=f"{name} tracked admission verdict for the bounded local peer",
                ),
            }
            if name == "rust" and results[name]["trackerVerdict"] != "anti_flood_drop":
                raise RuntimeError("Unverified Kad requests must receive an ordinary quota drop")
    with mfc.executable.open("rb") as binary:
        oracle_digest = hashlib.file_digest(binary, "sha256").hexdigest()
    return {
        "witnesses": results,
        "refusedPreferredTransport": rejected_probes,
        "rustRuntime": rust_runtime,
        "runnerRevision": dtt.git_head_revision(REPO_ROOT),
        "rustExecutableSha256": dtt.file_sha256(Path(rust_runtime["executable"])),
        "oracleCheckoutRevision": mfc.source_revision,
        "oracleExecutableSha256": oracle_digest,
    }


def observe_native_firewall(paths, args: argparse.Namespace, *, pair=None) -> dict[str, object]:
    """Drive one fresh native Kad round through reachable, closed, or silent helpers."""
    profile = (pair.profiles if pair else paths.source_artifacts_dir) / "rust-native-firewall"
    if pair:
        rust_repo = Path(pair.config["rust"])
        runtime = {"source": {"revision": pair.config["revision"]},
                   "executable": pair.config["executables"]["emulebb-rust-diagnostics"]}
    else:
        rust_repo = dtt.resolve_selected_workspace_repo(REPO_ROOT, "emulebb-rust")
        if args.native_firewall_case in native_kad_nat_guest.CASES:
            return native_kad_nat_guest.observe(dtt=dtt, paths=paths, args=args, rust_repo=rust_repo)
        runtime = rust_client.verified_runtime_stage(rust_repo, dtt.get_workspace_output_root(), diagnostics=True)
        protocol = {
            "tcp-check-stock": native_kad_tcp_check, "tcp-check-amule": native_kad_tcp_check,
            "buddy-crypt-stock": native_kad_crypt, "buddy-crypt-amule": native_kad_crypt,
            "buddy-reask-relay-stock": native_kad_reask, "buddy-reask-relay-amule": native_kad_reask,
        }.get(args.native_firewall_case)
        if protocol:
            return protocol.observe(
                dtt=dtt, paths=paths, args=args, runtime=runtime,
                runner=dtt.git_head_revision(REPO_ROOT), rust_repo=rust_repo,
                stock_seed=harness_cli_common.resolve_profile_seed_dir(paths, args.profile_seed_dir)
                if args.native_firewall_case.endswith("-stock") else None,
            )
    executable = Path(runtime["executable"])
    bind = "127.0.0.1"
    rest_host = bind
    arm_referrals = threading.Event()
    referral_used = threading.Event()
    referral_lock = threading.Lock()
    offers = None
    recovery = args.native_firewall_case == "recovery"
    translated = args.native_firewall_case == "translation"
    stock_fallback = args.native_firewall_case == "stock-buddy-fallback"
    fallback = stock_fallback or args.native_firewall_case == "buddy-fallback"
    stock_promotion = args.native_firewall_case == "stock-buddy-promotion"
    mixed_promotion = args.native_firewall_case == "buddy-mixed-promotion"
    promotion = stock_promotion or mixed_promotion or args.native_firewall_case == "buddy-promotion"
    adaptive = args.native_firewall_case == "buddy-capacity"
    serving = adaptive or args.native_firewall_case == "buddy-serving"
    stock_requester = args.native_firewall_case == "buddy-reask-requester-stock"
    intermediary = stock_requester or fallback or promotion or serving or args.native_firewall_case == "buddy-rendezvous"
    if args.native_firewall_case in {"buddy-rotation", "stock-buddy-rotation"}:
        offers = RotationOffers()
    elif args.native_firewall_case == "buddy" or recovery:
        offers = OutboundBuddyOffers()
    correlation = fixture_targets() if args.native_firewall_case == "correlation" else None
    firewall_case = args.native_firewall_case
    if offers:
        firewall_case = "disconnect"
    if correlation or intermediary:
        firewall_case = "keyed-probe"

    verify = firewall_case.startswith("verify-")
    with ExitStack() as owned:
        lab = None
        if isinstance(offers, RotationOffers) or verify or intermediary:
            lab = pair.lab if pair else native_kad_network.acquire(
                owned, dtt.AMULE_BROWSE_HIGH_ID_NETWORK, rendezvous=intermediary, capacity=adaptive,
            )
            bind = lab.daemon
        if isinstance(offers, RotationOffers):
            offers.reader_hosts = lab.reader_hosts
        modes = ("reject-hello", "silent", "silent") if firewall_case == "silent" else (firewall_case,) * 2
        if translated:
            modes = ()
        candidates = []
        native_proof = {"ed2kObfuscation": intermediary or isinstance(offers, RotationOffers)}
        if verify:
            _, oracle, setting = firewall_case.split("-")
            native_proof["ed2kObfuscation"] = setting == "enabled"
            seed_dir = harness_cli_common.resolve_profile_seed_dir(paths, args.profile_seed_dir)
            native_helper = native_kad_interop.start_native_helper(
                owned, dtt=dtt, paths=paths, args=args, identity="stock_emule" if oracle == "stock" else oracle,
                seed_dir=seed_dir, hosts=lab.reader_hosts, report=native_proof,
            )
            candidates.append(native_helper)
            modes = ()
        # Each referral needs a separate /24 to exercise the production
        # response admission limit without introducing any external route.
        for index, mode in enumerate(modes, start=1):
            host = lab.helpers[index - 1] if lab else f"127.0.{index}.21"
            tester = LocalKadPeer(host, {bind}, firewall_reply=mode)
            owned.callback(tester.close)
            tester.start()
            candidates.append(tester)
        testers = tuple(candidates)

        def arm_recovery(fresh: tuple[LocalKadPeer, ...]) -> None:
            nonlocal testers
            with referral_lock:
                testers = fresh
                referral_used.clear()

        def referrals(_target: bytes) -> tuple[LocalKadPeer, ...]:
            with referral_lock:
                if not arm_referrals.is_set() or referral_used.is_set():
                    return ()
                # The UDP check now discovers fresh TCP helpers before asking
                # known contacts for the external port. Check PONGs at verdict.
                referral_used.set()
                return testers

        reporters: list[LocalKadPeer] = []
        def known_contacts() -> list[kad_nodes.BootstrapContact]:
            return [
                kad_nodes.BootstrapContact(peer.bind_ip, peer.udp_port, peer.tcp_port)
                for peer in reporters
            ]

        external_listener = owned.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
        external_listener.bind((bind, 0))
        external_port = external_listener.getsockname()[1]
        used_prefixes: set[int] = set()
        for suffix in range(2, 32):
            reporter_options = {
                "route_referrals": referrals, "node_only_referrals": True,
                "nodes_contacts": known_contacts, "reported_udp_port": None if verify or serving else external_port,
            }
            if correlation:
                reporter = CorrelationPeer(
                    f"127.0.0.{suffix}", {bind}, targets=correlation[1:], **reporter_options,
                )
                # Distinct high bytes give the two similarly prefixed targets
                # the same ordering of every imported reporter.
                prefix = reporter.node_id[3]
                if prefix in used_prefixes:
                    reporter.close()
                    continue
                used_prefixes.add(prefix)
            elif offers:
                participant = RotationPeer if isinstance(offers, RotationOffers) else BuddyCandidate
                host = lab.reporters[suffix - 2] if lab else f"127.0.0.{suffix}"
                reporter = participant(host, {bind}, offers=offers, **reporter_options)
            elif intermediary:
                reporter = native_kad_rendezvous.ReachabilityReporter(lab.reporters[suffix - 2], {bind}, **reporter_options)
            elif verify:
                reporter = LocalKadPeer(lab.reporters[suffix - 2], {bind}, **reporter_options)
            elif translated:
                reporter = native_kad_translation.TranslationReporter(f"127.0.0.{suffix}", {bind}, **reporter_options)
            else:
                reporter = LocalKadPeer(f"127.0.0.{suffix}", {bind}, **reporter_options)
            owned.callback(reporter.close)
            reporters.append(reporter)
            if len(reporters) == 10:
                break
        if len(reporters) != 10:
            raise RuntimeError("Unable to provision the ten known Kad reporters")
        for reporter in reporters:
            reporter.start()
        if offers:
            owned.callback(offers.stop)
        server = owned.enter_context(socket.create_server((bind, 0)))
        server.settimeout(15)
        server_port = server.getsockname()[1]
        # Probe both transport namespaces before reserving a shared static listener.
        proposed = dtt.rust_upload_soak.free_lan_port_with_udp_offset(
            bind, {external_port, server_port}, udp_offset=0,
        ) if serving else 0
        with (
            socket.create_server((rest_host, 0)) as rest_listener,
            socket.create_server((bind, proposed)) as tcp_listener,
            socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp_listener,
        ):
            udp_listener.bind((bind, proposed))
            rest_port = rest_listener.getsockname()[1]
            tcp_port = tcp_listener.getsockname()[1]
            udp_port = udp_listener.getsockname()[1]
            if translated:
                translation = native_kad_translation.Translation(owned, external_listener, udp_port)
                for reporter in reporters:
                    reporter.witness = translation
                arm_recovery(tuple(translation.old.testers))
        rust_client.write_rust_profile(
            profile,
            rust_repo=rust_repo,
            rest_addr=rest_host,
            rest_port=rest_port,
            api_key=args.api_key,
            server_endpoint=f"{bind}:{server_port}",
            server_entry=dtt.ed2k_protocol_cases.rust_server_entry(
                dtt.ed2k_protocol_cases.PROTOCOL_CASE_MAP["plain-server-plain-clients"], bind, server_port,
            ),
            replace_servers=True,
            local_only_discovery=True,
            local_kad_seed=known_contacts()[0],
            openapi_contract=Path(pair.config["openapi"]) if pair else None,
            settings={
                "network.ed2kEnabled": True,
                "network.kadEnabled": True,
                "network.p2p.bindIp": bind,
                "network.p2p.tcpPort": tcp_port,
                "network.p2p.udpPort": udp_port,
                **(native_kad_serving.LIMITS if serving else {}),
                **(native_kad_capacity.LIMITS if adaptive else {}),
                "security.obfuscationEnabled": correlation is not None or native_proof.get("ed2kObfuscation", False),
            },
        )
        if intermediary:
            relay = native_kad_source_replay.Index(
                bind, udp_port, tcp_port, native_kad_rendezvous.relay_node_id(stock=stock_promotion or stock_fallback),
            )
            native_kad_source_replay.seed_id(profile / rust_client.RUST_PROFILE_METADATA_FILE, relay)
        output = paths.source_artifacts_dir / "rust-native-firewall.out"
        child_env = dtt.rust_diagnostics_child_env(paths.source_artifacts_dir / "diagnostics" / "rust")
        child_env["RUST_LOG"] = "info,emulebb_core::kad_udp_firewall_check=debug"
        if recovery or translated:
            child_env["RUST_LOG"] = "info,emulebb_core=debug"
        if serving:
            # The physical affinity is applied once the daemon has started.
            # Choose the worker budget before Tokio builds its scheduler.
            native_kad_serving.constrain_child(child_env)
        if correlation:
            child_env["RUST_LOG"] += ",emulebb_kad_dht::publish=debug"
        if pair:
            process = pair.start(rust_client, output, profile, child_env)
        else:
            process = rust_client.start_rust_client_executable(
                executable,
                profile,
                output,
                env=child_env,
            )
        owned.callback(rust_client.stop_process_tree, process)
        base = f"http://{rest_host}:{rest_port}"
        if pair:
            wait_for_rest_ready(base, process, output, args.api_key, args.rest_ready_timeout_seconds)
        else:
            rest_smoke.wait_for_rest_ready(base, args.api_key, args.rest_ready_timeout_seconds)
        request_json(base, "POST", "/api/v1/servers/operations/connect", args.api_key, {})
        stream, refused_probe = accept_plain_server_login(
            owned, server, expect_probe=correlation is not None or native_proof.get("ed2kObfuscation", False),
        )
        if verify:
            native_proof["refusedPreferredTransport"] = refused_probe
        marker, opcode, payload = receive_frame(stream)
        if (marker, opcode) != (ed2k_wire.PROTO_EDONKEY, ed2k_wire.OP_LOGINREQUEST):
            raise RuntimeError("Local witness did not receive a plaintext eD2K login")
        login = ed2k_wire.decode_login_request(payload)
        if serving and (login["tcp_port"] != tcp_port or tcp_port != udp_port):
            raise RuntimeError("Shared Buddy listener and eD2K login ports differ")
        if intermediary:
            identity = native_kad_interop.NativeKadPeer(
                bind, tcp_port, udp_port, relay.node_id, bytes.fromhex(login["user_hash"]),
            )
            for reporter in reporters:
                reporter.relay = identity
        assigned_id = int.from_bytes(socket.inet_aton(bind), "little") if intermediary else 7
        assignment = struct.pack("<II", assigned_id, 0)
        if translated:
            # Keep LowID but establish the public IPv4 used by both Kad checks.
            assignment += struct.pack("<I", 0) + socket.inet_aton(bind)
        stream.sendall(ed2k_wire.encode_frame(ed2k_wire.OP_IDCHANGE, assignment))
        wait_for_ed2k_connected(base, args.api_key, 15)
        request_json(base, "POST", "/api/v1/kad/operations/start", args.api_key, {})
        if verify:
            keep = paths.source_artifacts_dir / "diagnostics" / "rust"

            def bootstrap(host: str, port: int) -> None:
                request_json(
                    base, "POST", "/api/v1/kad/operations/bootstrap", args.api_key, {"address": host, "port": port},
                )

            legacy, native_proof["clear"] = native_kad_interop.legacy_exchange(
                owned, bind, lab.helpers[0], directory=keep, pid=process.pid, bootstrap=bootstrap,
            )
        request_json(
            base, "POST", "/api/v1/kad/operations/import-nodes-url", args.api_key,
            {"url": reporters[0].nodes_url},
        )

        def get_ready() -> dict[str, object] | None:
            state = request_json(base, "GET", "/api/v1/kad", args.api_key)
            if state.get("connected") is True and int(state.get("contactCount", 0)) >= len(reporters):
                return state
            return None

        contacts = wait_for(
            get_ready,
            timeout_seconds=args.kad_running_timeout_seconds,
            interval_seconds=1,
            description="native Kad proof's ten known local reporters",
        )
        with output.open("rb") as log_file:
            log_offset = log_file.seek(0, os.SEEK_END)
        arm_referrals.set()
        request_json(base, "POST", "/api/v1/kad/operations/recheck-firewall", args.api_key, {})
        if translated:
            evidence = translation.run(
                process=process, artifacts=paths.source_artifacts_dir, output=output, arm=arm_recovery,
                base=base, key=args.api_key, tcp=tcp_port, user_hash=login["user_hash"],
            )
            return {
                "sourceRevision": runtime["source"]["revision"], "executableSha256": dtt.file_sha256(executable),
                "runnerRevision": dtt.git_head_revision(REPO_ROOT), "knownContacts": contacts["contactCount"],
                "ed2kServerLowId": assigned_id, "translation": evidence,
            }

        def round_summary() -> str | None:
            with output.open("rb") as log_file:
                log_file.seek(log_offset)
                log = log_file.read().decode("utf-8", errors="replace")
            # A positive UDP result is immediate. Wait for the associated
            # TCP exchange to finish as well so the helper's untouched UDP
            # path is released before the separate HELLO test.
            if (
                verify
                and f"Kad UDP firewall check completed from {native_helper.udp}" in log
                and f"sent OP_FWCHECKUDPREQ to firewall-check helper {native_helper.tcp}" in log
            ):
                return "independent-keyed"
            if serving and "Kad UDP firewall check completed from" in log and "external_udp_port=0" in log:
                return "open-shared"
            if firewall_case == "disconnect" and "Kad UDP firewall check: firewalled" in log:
                return "firewalled"
            if firewall_case == "keyed-probe" and log.count("Kad UDP firewall check completed from") >= 2:
                if f"external_udp_port={external_port}" in log and "external_udp_port=0" in log:
                    return "open-internal-preferred"
            if firewall_case == "silent" and "Kad UDP firewall check round produced no verdict" in log:
                if testers[0].evidence().get("closedBeforeRequest") == 1 and all(
                    tester.evidence().get("silentRequests") == 1 for tester in testers[1:]
                ):
                    return "inconclusive"
            return None

        verdict = wait_for(
            round_summary,
            timeout_seconds=55,
            interval_seconds=1,
            description=f"Kad native {firewall_case} round verdict",
        )
        pong_reporters = sum(bool(peer.evidence().get("pongReplies")) for peer in reporters)
        if pong_reporters < 2:
            raise RuntimeError("Firewall check lacked two independent UDP port reporters")
        if verify:
            proof = native_kad_interop.verify_exchange(
                native_helper, legacy, native_proof, directory=keep, pid=process.pid,
                local_port=udp_port, bootstrap=bootstrap,
            )
            return {
                "sourceRevision": runtime["source"]["revision"], "rustExecutableSha256": dtt.file_sha256(executable),
                "runnerRevision": dtt.git_head_revision(REPO_ROOT), "distinctPongReporters": pong_reporters,
                "verdict": verdict, "nativePeer": proof,
            }
        witnesses = [tester.evidence() for tester in testers]
        accepted = [row for row in witnesses if row.get("unbiasedRequests") == 1]
        if len(accepted) < (1 if firewall_case == "keyed-probe" else 2):
            raise RuntimeError("Native round has too few fresh helper requests")
        for row in accepted:
            if row.get("priorUdpPackets", 0) or row["firewallRequestDetails"] != [{
                "internalPort": udp_port,
                "externalPort": 0 if serving else external_port,
                "senderKeyPresent": True,
                "priorUdp": False,
            }]:
                raise RuntimeError("Native tester saw a biased request or unexpected UDP port or key")
            if firewall_case == "disconnect" and row.get("closedAfterRequest") != 1:
                raise RuntimeError("Closed verdict lacked a post-request helper disconnect")
            expected_probes = 1 if serving else 2
            if firewall_case == "keyed-probe" and row.get("keyedUdpProbeReplies") != expected_probes:
                raise RuntimeError("Open verdict lacked a keyed probe for each distinct port")
        report = {
            "sourceRevision": runtime["source"]["revision"],
            "executableSha256": dtt.file_sha256(executable),
            "runnerRevision": pair.config["runner"] if pair else dtt.git_head_revision(REPO_ROOT),
            "knownContacts": contacts["contactCount"],
            "distinctPongReporters": pong_reporters,
            ("ed2kServerHighId" if intermediary else "ed2kServerLowId"): assigned_id,
            "refusedPreferredTransport": refused_probe,
            "verdict": verdict,
            "testerWitnesses": witnesses,
        }
        if intermediary:
            if assigned_id < ed2k_wire.LOW_ID_CEILING:
                raise RuntimeError("A reachable intermediary needs a local HighID")
            report["tcpChecks"] = native_kad_rendezvous.require_eligible(reporters, base, args.api_key)
            if serving:
                scenario = native_kad_capacity.run if adaptive else native_kad_serving.run
                report["serving"] = scenario(
                    dtt=dtt, lab=lab, relay=identity, base=base, key=args.api_key, process=process,
                    stream=stream, profile=profile,
                )
                report["serving"]["requestedRuntimeWorkers"] = int(child_env["TOKIO_WORKER_THREADS"])
            elif stock_requester:
                report["reask"] = native_kad_reask.stock_requester(
                    dtt=dtt, paths=paths, args=args, lab=lab, relay=identity, base=base, process=process,
                    stock_seed=harness_cli_common.resolve_profile_seed_dir(paths, args.profile_seed_dir),
                )
            elif fallback:
                report["fallback"] = native_kad_promotion.observe_fallback(
                    dtt=dtt, paths=paths, args=args, lab=lab, relay=identity, base=base, pid=process.pid,
                    rust_repo=rust_repo, exe=executable,
                    stock_seed=harness_cli_common.resolve_profile_seed_dir(paths, args.profile_seed_dir)
                    if stock_fallback else None,
                )
            elif promotion:
                scenario = native_kad_promotion.observe_mixed if mixed_promotion else native_kad_promotion.observe
                report["promotion"] = scenario(
                    dtt=dtt, paths=paths, args=args, lab=lab, relay=identity, base=base, pid=process.pid,
                    rust_repo=rust_repo, exe=executable,
                    stock_seed=harness_cli_common.resolve_profile_seed_dir(paths, args.profile_seed_dir)
                    if stock_promotion or mixed_promotion else None,
                )
                if mixed_promotion:
                    request_json(base, "POST", "/api/v1/app/shutdown", args.api_key, {"confirmShutdown": True})
                    if process.wait(timeout=60) != 0:
                        raise RuntimeError("Unclean mixed Buddy relay shutdown")
                    report["promotion"]["relayShutdown"] = True
            else:
                report["rendezvous"] = native_kad_rendezvous.observe(
                    pair=pair,
                    dtt=dtt, paths=paths, args=args, lab=lab, relay=identity, base=base, pid=process.pid,
                )
        if offers:
            if isinstance(offers, RotationOffers) or recovery:
                # Hold the ten routes live across both Buddy searches. The
                # imported rows otherwise become due together and maintenance
                # refreshes just one unrelated contact per minute.
                for reporter in reporters:
                    assert isinstance(reporter, BuddyCandidate)
                    reporter.send_hello((bind, udp_port))
            round_two = None
            if recovery:
                round_two = RecoveryRound(
                    owned, bind=bind, tcp=tcp_port, internal=udp_port, external=external_port,
                    output=output, arm=arm_recovery,
                )
            report["buddy"] = observe_outbound_buddy(
                offers, reporters, paths.source_artifacts_dir, base, args.api_key, bind, tcp_port, login["user_hash"],
                paths=paths, args=args, recovery=round_two, pid=process.pid,
            )
        if correlation:
            report["targetCorrelation"] = observe_target_correlation(
                correlation, reporters, paths.source_artifacts_dir, output, base, args.api_key,
            )
        return report


def observe_target_correlation(
    fixture: tuple[bytes, bytes, bytes],
    reporters: list[LocalKadPeer],
    artifacts: Path,
    output: Path,
    base: str,
    api_key: str,
) -> dict[str, object]:
    """Drive the product's ordinary source and keyword publication at one peer."""
    content, file_target, keyword_target = fixture
    root = artifacts / "correlated-publish"
    root.mkdir()
    (root / FILE_NAME).write_bytes(content)
    publish_shared_tree(base, api_key, root=root, file_name=FILE_NAME, timeout_seconds=20)

    def witnessed_ack() -> tuple[CorrelationPeer, dict[str, object]] | None:
        for peer in reporters:
            if isinstance(peer, CorrelationPeer):
                witness = peer.witness()
                if witness is not None:
                    return peer, witness
        return None

    peer, witness = wait_for(
        witnessed_ack,
        timeout_seconds=55, interval_seconds=0.25, description="reordered Kad replies and the alternate-port ACK",
        retry_exceptions=(),
    )
    expected_acks = {
        ("source", _kad_uint128_wire_bytes(file_target, "file target").hex(), 17),
        ("keyword", _kad_uint128_wire_bytes(keyword_target, "keyword target").hex(), 63),
    }
    def consumed_replies() -> bool | None:
        lines = output.read_text(encoding="utf-8", errors="replace").splitlines()
        if all(
            any(
                f"family={family} step=ack" in line
                and f"contact_addr={peer.bind_ip}:{peer.udp_port} " in line
                and line.endswith(f"response_target={target} response_load={load}")
                for line in lines
            )
            for family, target, load in expected_acks
        ):
            return True
        return None

    # The ACK is sent at ingress, while publish collects its fan-out before
    # consuming each response. Wait for both operations to finish that batch.
    wait_for(
        consumed_replies, timeout_seconds=15, interval_seconds=0.25,
        description="the Rust source and keyword operations consuming their matched replies",
    )
    witness["matchedPublishOperations"] = sorted(family for family, _, _ in expected_acks)
    return witness


def observe_outbound_buddy(
    offers: OutboundBuddyOffers,
    reporters: list[LocalKadPeer],
    artifacts: Path,
    base: str,
    api_key: str,
    bind: str,
    tcp_port: int,
    user_hash: str,
    *, pid: int, paths=None, args=None, recovery: RecoveryRound | None = None,
) -> dict[str, object]:
    """Prove outgoing HELLO readiness, callback relay, and withdrawn publish eligibility."""
    if not offers.first_hello.wait(55) or not offers.reserve_offer.wait(3):
        raise RuntimeError("Native Buddy search did not produce two distinct offers")
    if sample_buddy_tags(bind, tcp_port) is not None:
        raise RuntimeError("An incomplete buddy handshake was advertised")

    offers.fail_first.set()
    if not offers.ready_socket.wait(6) or offers.reserve is None:
        raise RuntimeError("Reserve buddy did not receive the next TCP handshake")
    expected_tags = (
        int.from_bytes(socket.inet_aton(offers.reserve.bind_ip), "little"),
        offers.reserve.udp_port,
    )

    def published_tags() -> tuple[int, int] | None:
        tags = sample_buddy_tags(bind, tcp_port)
        return tags if tags == expected_tags else None

    wait_for(published_tags, timeout_seconds=6, interval_seconds=0.25, description="ready buddy HELLO tags")

    def share_fixture(name: str) -> str:
        root = artifacts / name
        root.mkdir()
        (root / f"{name}.bin").write_bytes((name.encode("ascii") + b"\x00") * 256)
        shared = publish_shared_tree(base, api_key, root=root, file_name=f"{name}.bin", timeout_seconds=20)
        return str(shared["sharedFiles"]["matched"]["hash"]).lower()

    def relay_publication(target: str) -> dict[str, object] | None:
        wire_target = _kad_uint128_wire_bytes(bytes.fromhex(target), "source target").hex()
        return next((
            row for reporter in reporters for row in reporter.evidence()["sourceShapes"]
            if row["target"] == wire_target and row["sourceType"] in {3, 5} and row["buddyHashPresent"]
        ), None)

    first_hash = share_fixture("buddy-callback-payload")
    publication = wait_for(
        lambda: relay_publication(first_hash),
        timeout_seconds=45, interval_seconds=0.5, description="source publication through the verified reserve",
    )
    if recovery is not None:
        recovery.start(base, api_key, reporters, first_hash, expected_tags)
    with socket.create_server((bind, 0)) as requester:
        requester.settimeout(6)
        offers.relay(bytes.fromhex(first_hash), requester.getsockname())
        callback, _ = requester.accept()
        with callback:
            callback.settimeout(2)
            marker, opcode, payload = receive_frame(callback)
            if (
                (marker, opcode) != (ed2k_wire.PROTO_EDONKEY, 0x01)
                or payload[:1] != b"\x10"
                or payload[1:17].hex().upper() != user_hash
            ):
                raise RuntimeError("Native requester did not receive the verified daemon's callback HELLO")

    if recovery is not None:
        return {
            "advertisedDuringInitialHandshake": False, "reserveHelloVerified": True,
            "sourcePublication": publication, "callbackHelloMatched": True,
            "recovery": recovery.finish(offers, user_hash),
        }

    if isinstance(offers, RotationOffers):
        assert isinstance(offers.reserve, RotationPeer)
        rotation = observe_rotation(
            dtt=dtt, paths=paths, args=args, reserve=offers.reserve, reporters=reporters,
            target_hash=first_hash, bind=bind, tcp_port=tcp_port, previous=expected_tags, pid=pid, publisher_hash=bytes.fromhex(user_hash),
            stock_seed=harness_cli_common.resolve_profile_seed_dir(paths, args.profile_seed_dir)
            if args.native_firewall_case == "stock-buddy-rotation" else None,
        )
        return {
            "advertisedDuringInitialHandshake": False, "reserveHelloVerified": True,
            "sourcePublication": publication, "callbackHelloMatched": True, "rotation": rotation,
        }

    offers.close_reserve.set()
    wait_for(
        lambda: True if sample_buddy_tags(bind, tcp_port) is None else None,
        timeout_seconds=6, interval_seconds=0.25, description="buddy HELLO withdrawal on TCP closure",
    )
    withdrawn_hash = share_fixture("after-buddy-disconnect")
    observation_end = time.monotonic() + 6
    while time.monotonic() < observation_end:
        if relay_publication(withdrawn_hash) is not None:
            raise RuntimeError("Advertised a new source through the closed buddy relay")
        time.sleep(0.25)
    return {
        "advertisedDuringInitialHandshake": False,
        "reserveHelloVerified": True,
        "sourcePublication": publication,
        "callbackHelloMatched": True,
        "advertisementWithdrawnAfterClosure": True,
        "noNewSourcePublicationAfterClosure": True,
    }


def validate_args(args: argparse.Namespace) -> None:
    """Rejects mixed swarm settings that would not validate cross-client Kad paths."""

    if args.native_firewall_case == "buddy-mixed-promotion" and not args.amule_revision:
        raise ValueError("Mixed Buddy promotion requires the current aMule revision from Builder.")
    if args.min_contacts_per_emule_client < 1:
        raise ValueError("minimum contacts per eMule-family client must be at least 1.")
    if args.bootstrap_throttle_seconds < 0:
        raise ValueError("bootstrap throttle must be zero or greater.")


def build_participant_specs(ports: list[tuple[int, int, int]]) -> dict[str, Any]:
    """Builds stable participant descriptors for the mixed Kad swarm."""

    if len(ports) != 2:
        raise ValueError("mixed Kad swarm requires exactly two REST-capable eMule-family clients.")
    emulebb_rest, emulebb_tcp, emulebb_udp = ports[0]
    mfc_oracle_rest, mfc_oracle_tcp, mfc_oracle_udp = ports[1]
    return {
        "emulebb": local_kad.KadClientSpec(
            index=1,
            profile_id=CLIENT01.profile_id,
            nick=CLIENT01.nick,
            tcp_port=emulebb_tcp,
            udp_port=emulebb_udp,
            rest_port=emulebb_rest,
        ),
        "mfc_oracle": local_kad.KadClientSpec(
            index=2,
            profile_id=CLIENT02.profile_id,
            nick=CLIENT02.nick,
            tcp_port=mfc_oracle_tcp,
            udp_port=mfc_oracle_udp,
            rest_port=mfc_oracle_rest,
        ),
    }


def explicit_rest_bootstrap_plan(specs: dict[str, Any]) -> list[tuple[str, Any, str, Any]]:
    """Returns every targeted REST bootstrap path available from eMuleBB."""

    emulebb = specs["emulebb"]
    mfc_oracle = specs["mfc_oracle"]
    return [
        ("emulebb_to_mfc_oracle", emulebb, "mfc_oracle", mfc_oracle),
        ("mfc_oracle_to_emulebb", mfc_oracle, "emulebb", emulebb),
    ]


def preseed_autoconnect_paths(specs: dict[str, Any]) -> list[dict[str, object]]:
    """Documents non-REST outbound paths driven by preseed plus network start."""

    return []


def resolve_required_mfc_oracle(paths, args: argparse.Namespace, *, diagnostics: bool = False):
    """Resolves the MFC peer executable or raises an actionable error."""

    availability = resolve_mfc_oracle_client(
        paths.workspace_root,
        args.configuration,
        args.mfc_oracle_exe,
        flavor="diagnostics" if diagnostics else "standard",
    )
    if not availability.available or availability.executable is None:
        raise RuntimeError(f"MFC peer is unavailable for mixed Kad E2E: {availability.reason}")
    return availability


def read_client_log_text(log_path: Path) -> str:
    """Reads eMule-family logs regardless of UTF-8 or UTF-16 encoding."""

    data = log_path.read_bytes()
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        return data.decode("utf-16", errors="replace")
    return data.decode("utf-8", errors="replace")


def wait_for_log_patterns(log_path: Path, patterns: tuple[str, ...], timeout_seconds: float, label: str) -> dict[str, object]:
    """Waits until all text patterns are present in a client log file."""

    deadline = time.monotonic() + timeout_seconds
    last_text = ""
    while time.monotonic() < deadline:
        if log_path.exists():
            last_text = read_client_log_text(log_path)
            if all(pattern in last_text for pattern in patterns):
                return {
                    "ready": True,
                    "path": str(log_path),
                    "patterns": list(patterns),
                    "tail": last_text[-4000:],
                }
        time.sleep(1.0)
    raise RuntimeError(f"Timed out waiting for {label}. Last log tail: {last_text[-4000:]!r}")


def main(argv: list[str] | None = None) -> int:
    """Runs the mixed-client deterministic local Kad swarm matrix."""

    args = parse_args(argv)
    validate_args(args)
    paths = harness_cli_common.prepare_run_paths(
        script_file=__file__,
        suite_name=SUITE_NAME,
        configuration=args.configuration,
        workspace_root=None,
        app_root=args.app_root,
        app_exe=args.app_exe,
        artifacts_dir=args.artifacts_dir,
        keep_artifacts=args.keep_artifacts,
        require_app_exe=not (
            args.native_firewall_case or args.native_ingress_admission or args.native_source_replay
            or args.native_direct_callback or args.native_queued_callback or args.native_keyword_phrases
        ),
    )
    report: dict[str, object] = {
        "suite": SUITE_NAME,
        "status": "running",
        "started_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "network_class": "local-live-stack",
        "checks": {},
    }
    apps: dict[str, object] = {}
    current_phase = "initializing"

    try:
        if args.native_keyword_phrases:
            from emule_test_harness import native_kad_keywords

            current_phase = f"native_keyword_phrases_{args.native_keyword_phrases}"
            evidence = report["checks"]["keywordPhrases"] = {"runnerRevision": dtt.git_head_revision(REPO_ROOT)}
            native_kad_keywords.observe(
                dtt=dtt, paths=paths, args=args, report=evidence,
                stock_seed=harness_cli_common.resolve_profile_seed_dir(paths, args.profile_seed_dir)
                if args.native_keyword_phrases == "stock" else None,
            )
            report["status"] = "passed"
            return 0
        if args.native_direct_callback or args.native_queued_callback:
            role = "queued" if args.native_queued_callback else "discovery"
            case = args.native_direct_callback or args.native_queued_callback
            current_phase = f"native_direct_callback_{role}_{case}"
            report["checks"]["directCallback"] = native_direct_callback.observe_callback(
                dtt=dtt, paths=paths, args=args, runner_revision=dtt.git_head_revision(REPO_ROOT),
                rust_repo=dtt.resolve_selected_workspace_repo(REPO_ROOT, "emulebb-rust"),
                case=case, role=role,
                seed_dir=harness_cli_common.resolve_profile_seed_dir(paths, args.profile_seed_dir),
            )
            report["status"] = "passed"
            return 0
        if args.native_source_replay:
            current_phase = f"native_source_replay_{args.native_source_replay}"
            report["checks"]["sourceReplay"] = native_kad_source_replay.observe(
                dtt=dtt, paths=paths, args=args, runner_revision=dtt.git_head_revision(REPO_ROOT),
                rust_repo=dtt.resolve_selected_workspace_repo(REPO_ROOT, "emulebb-rust"),
                route={"direct": 1, "buddy": 3, "translated": 6}[args.native_source_replay.removeprefix("stock-")],
                stock_seed=harness_cli_common.resolve_profile_seed_dir(paths, args.profile_seed_dir)
                if args.native_source_replay.startswith("stock-") else None,
            )
            report["status"] = "passed"
            return 0
        if args.native_ingress_admission:
            current_phase = "native_ingress_admission"
            report["checks"]["nativeIngressAdmission"] = observe_native_ingress_admission(paths, args)
            report["status"] = "passed"
            return 0
        if args.native_firewall_case:
            current_phase = f"native_firewall_{args.native_firewall_case}"
            report["checks"]["nativeFirewall"] = observe_native_firewall(paths, args)
            report["status"] = "passed"
            return 0

        current_phase = "resolve_clients"
        profile_seed_dir = harness_cli_common.resolve_profile_seed_dir(paths, args.profile_seed_dir)
        mfc_oracle_client = resolve_required_mfc_oracle(paths, args)

        current_phase = "allocate_ports"
        emule_ports = local_kad.choose_local_kad_ports(2, args.lan_bind_addr)
        specs = build_participant_specs(emule_ports)
        p2p_address = dtt.resolve_lan_p2p_bind_address(
            lan_bind_addr=args.lan_bind_addr,
            p2p_bind_interface_name=args.p2p_bind_interface_name,
            p2p_bind_interface_address=args.p2p_bind_interface_address,
        )
        all_specs = [specs["emulebb"], specs["mfc_oracle"]]
        report["network"] = {
            "p2p_bind_interface_name": args.p2p_bind_interface_name,
            "p2p_bind_interface_address": p2p_address,
            "lan_bind_addr": args.lan_bind_addr,
            "participants": {key: asdict(value) for key, value in specs.items()},
            "client_inventory": {
                "mfcOracle": mfc_oracle_client.as_report(),
            },
        }

        current_phase = "prepare_emule_profiles"
        profile_reports: dict[str, object] = {}
        emule_profiles = {
            "emulebb": live_common.prepare_scenario_profile(
                profile_seed_dir,
                paths.source_artifacts_dir,
                [],
                CLIENT01.profile_id,
            ),
            "mfc_oracle": live_common.prepare_scenario_profile(
                profile_seed_dir,
                paths.source_artifacts_dir,
                [],
                CLIENT02.profile_id,
            ),
        }
        for key, profile in emule_profiles.items():
            spec = specs[key]
            app_exe = paths.app_exe if key == "emulebb" else mfc_oracle_client.executable
            configured = local_kad.configure_kad_client_profile(
                config_dir=Path(profile["config_dir"]),
                app_exe=app_exe,
                spec=spec,
                api_key=args.api_key,
                lan_bind_addr=args.lan_bind_addr,
                p2p_bind_interface_name=args.p2p_bind_interface_name,
                p2p_bind_addr=p2p_address,
            )
            preseed = local_kad.write_nodes_dat(
                Path(profile["config_dir"]) / "nodes.dat",
                owner=spec,
                peers=all_specs,
                peer_address=p2p_address,
            )
            profile_reports[spec.profile_id] = {
                "profile_base": str(profile["profile_base"]),
                "config_dir": str(profile["config_dir"]),
                "incoming_dir": str(profile["incoming_dir"]),
                "temp_dir": str(profile["temp_dir"]),
                **configured,
                "nodes_dat_preseed": preseed,
            }

        report["profiles"] = profile_reports

        current_phase = "launch_emule_family_clients"
        apps[CLIENT01.profile_id] = live_common.launch_app(
            paths.app_exe,
            Path(emule_profiles["emulebb"]["profile_base"]),
            minimized_to_tray=True,
        )
        apps[CLIENT02.profile_id] = live_common.launch_app(
            mfc_oracle_client.executable,
            Path(emule_profiles["mfc_oracle"]["profile_base"]),
            minimized_to_tray=True,
        )
        report["checks"][f"{CLIENT01.profile_id}_rest_ready"] = rest_smoke.compact_http_result(
            rest_smoke.wait_for_rest_ready(
                local_kad.base_url(args.lan_bind_addr, specs["emulebb"]),
                args.api_key,
                args.rest_ready_timeout_seconds,
            )
        )
        report["checks"][f"{CLIENT02.profile_id}_rest_ready"] = rest_smoke.compact_http_result(
            rest_smoke.wait_for_rest_ready(
                local_kad.base_url(args.lan_bind_addr, specs["mfc_oracle"]),
                args.api_key,
                args.rest_ready_timeout_seconds,
            )
        )

        current_phase = "start_kad"
        report["checks"][f"{CLIENT01.profile_id}_kad_start"] = local_kad.start_kad(
            local_kad.base_url(args.lan_bind_addr, specs["emulebb"]),
            args.api_key,
        )
        report["checks"][f"{CLIENT01.profile_id}_kad_running"] = rest_smoke.wait_for_kad_running(
            local_kad.base_url(args.lan_bind_addr, specs["emulebb"]),
            args.api_key,
            args.kad_running_timeout_seconds,
        )
        report["checks"][f"{CLIENT02.profile_id}_kad_start"] = local_kad.start_kad(
            local_kad.base_url(args.lan_bind_addr, specs["mfc_oracle"]),
            args.api_key,
        )
        report["checks"][f"{CLIENT02.profile_id}_kad_running"] = rest_smoke.wait_for_kad_running(
            local_kad.base_url(args.lan_bind_addr, specs["mfc_oracle"]),
            args.api_key,
            args.kad_running_timeout_seconds,
        )
        current_phase = "bootstrap_all_rest_paths"
        bootstrap_rows: list[dict[str, object]] = []
        for path_id, source, target_key, target in explicit_rest_bootstrap_plan(specs):
            bootstrap_rows.append(
                {
                    "id": path_id,
                    "source": source.profile_id,
                    "target": target.profile_id,
                    "target_kind": target_key,
                    "target_udp_port": target.udp_port,
                    "result": local_kad.bootstrap_kad(
                        local_kad.base_url(args.lan_bind_addr, source),
                        args.api_key,
                        peer_address=p2p_address,
                        peer_udp_port=target.udp_port,
                    ),
                }
            )
            time.sleep(args.bootstrap_throttle_seconds)
        report["checks"]["explicit_rest_bootstrap_plan"] = bootstrap_rows
        report["checks"]["preseed_autoconnect_paths"] = preseed_autoconnect_paths(specs)

        current_phase = "wait_for_mixed_swarm"
        report["checks"]["swarm_readiness_policy"] = {
            "min_contacts_per_emule_client": args.min_contacts_per_emule_client,
            "require_connected": True,
            "single_lan_bind_address_limit": "Kad accepts one contact per IP in this local single-address matrix; multi-contact assertions require per-client local IP aliases or adapters.",
            "mfc_peer_policy": "Both MFC eMule-family clients expose REST and are explicitly bootstrapped through the API.",
        }
        report["checks"]["emule_family_swarm_ready"] = local_kad.wait_for_local_swarm(
            specs=[specs["emulebb"], specs["mfc_oracle"]],
            lan_bind_addr=args.lan_bind_addr,
            api_key=args.api_key,
            min_contacts_per_client=args.min_contacts_per_emule_client,
            require_connected=True,
            timeout_seconds=args.swarm_ready_timeout_seconds,
        )
        report["checks"]["final_kad_status"] = {
            CLIENT01.profile_id: local_kad.compact_local_kad_status(
                local_kad.get_kad_status(local_kad.base_url(args.lan_bind_addr, specs["emulebb"]), args.api_key)
            ),
            CLIENT02.profile_id: local_kad.compact_local_kad_status(
                local_kad.get_kad_status(local_kad.base_url(args.lan_bind_addr, specs["mfc_oracle"]), args.api_key)
            ),
        }
        report["status"] = "passed"
        return 0
    except Exception as exc:
        report["status"] = "failed"
        report["current_phase"] = current_phase
        report["error"] = {"type": type(exc).__name__, "message": str(exc) or repr(exc)}
        return 1
    finally:
        cleanup: dict[str, object] = {}
        for profile_id, app in apps.items():
            try:
                live_common.close_app_cleanly(app)
                cleanup[profile_id] = {"ok": True}
            except Exception as exc:
                cleanup[profile_id] = {"ok": False, "type": type(exc).__name__, "message": str(exc)}
        report["cleanup"] = cleanup
        report["finished_at"] = time.strftime("%Y-%m-%dT%H:%M:%S%z")
        harness_cli_common.write_json_file(paths.source_artifacts_dir / "local-kad-mixed-client-swarm-result.json", report)
        try:
            harness_cli_common.publish_run_artifacts(paths)
            harness_cli_common.publish_latest_report(paths)
        finally:
            harness_cli_common.cleanup_source_artifacts(paths)


if __name__ == "__main__":
    raise SystemExit(main())
