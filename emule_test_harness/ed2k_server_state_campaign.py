"""Deterministic upstream-server campaigns and isolated Rust listener controls."""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import random
import secrets
import select
import socket
import struct
import subprocess
import sys
import time
from contextlib import ExitStack
from datetime import datetime, timezone
from ipaddress import IPv4Address, IPv4Network
from pathlib import Path
from typing import Any, Callable, Protocol
from uuid import uuid4

from . import ed2k_server, ed2k_wire
from .paths import get_required_emule_workspace_root, get_workspace_output_root
from .workspace_layout import WORKSPACE_NAME


SCHEMA = "emulebb-build-tests.ed2k-server-state-campaign"
FILE_HASH = bytes.fromhex("9E4A68E9DFE56C2E7C2CBB9D62E0C04F")
FILE_NAME = "emulebb protocol parity fixture.bin"
FILE_SIZE = 12_345
PUBLISHER_HASH = bytes.fromhex("1021324354650E8798A9BACBDCED6F0F")
OBSERVER_HASH = bytes.fromhex("FFEEDDCCBBAA0E887766554433226F00")


class StateCampaignFailure(RuntimeError):
    """Carries partial causal evidence when the state machine fails."""

    def __init__(self, cause: Exception, evidence: dict[str, object]) -> None:
        super().__init__(str(cause))
        self.cause = cause
        self.evidence = evidence


def sha256_file(path: Path) -> str:
    """Returns a lowercase SHA-256 for one executable."""

    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def git_revision(repo: Path, revision: str = "HEAD") -> str:
    """Returns one exact Git revision or fails the campaign preflight."""

    completed = subprocess.run(
        ["git", "rev-parse", revision],
        cwd=repo,
        capture_output=True,
        text=True,
        check=False,
    )
    value = completed.stdout.strip()
    if completed.returncode != 0 or len(value) != 40:
        raise RuntimeError(
            f"Cannot resolve {revision!r} in {repo}: {completed.stderr.strip()}"
        )
    return value


def choose_server_ports() -> tuple[int, int]:
    """Chooses a TCP port whose upstream-derived UDP companions are free."""

    for _ in range(300):
        tcp_port = random.randrange(20_000, 44_000)
        admin_port = random.randrange(44_100, 59_000)
        sockets: list[socket.socket] = []
        try:
            for port in (tcp_port, admin_port):
                probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                probe.bind(("127.0.0.1", port))
                sockets.append(probe)
            for offset in (4, 8, 12, 14):
                probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                probe.bind(("127.0.0.1", tcp_port + offset))
                sockets.append(probe)
            return tcp_port, admin_port
        except OSError:
            pass
        finally:
            for probe in sockets:
                probe.close()
    raise RuntimeError(
        "Could not reserve an ED2K server port set for the deterministic campaign."
    )


def wait_for(
    description: str,
    timeout_seconds: float,
    probe: Callable[[], Any | None],
) -> Any:
    """Polls one bounded deterministic state transition."""

    deadline = time.monotonic() + timeout_seconds
    while True:
        value = probe()
        if value is not None:
            return value
        if time.monotonic() >= deadline:
            raise TimeoutError(f"Timed out waiting for {description}.")
        time.sleep(0.1)


def exact_search_row(rows: list[dict[str, object]]) -> dict[str, object] | None:
    """Returns the exact campaign fixture row from one search page."""

    expected_hash = FILE_HASH.hex().upper()
    return next((row for row in rows if row.get("hash") == expected_hash), None)


def assert_published_row(row: dict[str, object]) -> dict[str, object]:
    """Requires the exact indexed file and aggregate source state."""

    expected = {
        "hash": FILE_HASH.hex().upper(),
        "name": FILE_NAME,
        "size": FILE_SIZE,
        "sources": 1,
        "complete_sources": 1,
    }
    actual = {key: row.get(key) for key in expected}
    if actual != expected:
        raise RuntimeError(
            f"Indexed fixture differs from the published file: expected={expected!r} actual={actual!r}"
        )
    return row


def assert_single_lowid_source(
    result: dict[str, object],
    *,
    publisher_port: int,
    require_user_hash: bool,
) -> dict[str, object]:
    """Requires one callback-reachable LowID publisher without inventing an endpoint IP."""

    sources = result.get("sources")
    if (
        not isinstance(sources, list)
        or len(sources) != 1
        or not isinstance(sources[0], dict)
    ):
        raise RuntimeError(f"Expected one source record, got: {result!r}")
    source = dict(sources[0])
    if source.get("kind") != "low-id" or int(source.get("port") or 0) != publisher_port:
        raise RuntimeError(
            f"Expected the synthetic LowID publisher on port {publisher_port}: {source!r}"
        )
    if require_user_hash and source.get("user_hash") != PUBLISHER_HASH.hex().upper():
        raise RuntimeError(
            f"Obfuscated source reply omitted or changed the publisher hash: {source!r}"
        )
    return source


def _managed_bridge(host: str, port: int) -> str:
    """Require the current managed WSL route before using a non-loopback address."""
    server, bridge = ed2k_server.resolve_managed_server_windows_route()
    private = tuple(map(IPv4Network, ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")))
    if (host != server or host == bridge or not 20_000 <= port < 44_000
            or not all(any(IPv4Address(address) in subnet for subnet in private) for address in (host, bridge))):
        raise RuntimeError("Server is not on the selected private fixture route")
    return bridge


def _observe_search_metadata(
    publisher: ed2k_wire.Ed2kWireClient,
    observer: ed2k_wire.Ed2kWireClient,
    checks: dict[str, object],
) -> list[str]:
    """Observe each query on a separate connected UDP socket and the ordered TCP streams."""

    host, port = observer.host, observer.port
    if not 20_000 <= port < 44_000:
        raise RuntimeError("Unexpected server port for the local search fixture")
    if host == "127.0.0.1":
        local = host
    elif os.name == "nt":
        local = _managed_bridge(host, port)
    else:
        raise RuntimeError("Expected the local search fixture on loopback")

    # UDP results carry no request ID. Retain all sockets to prevent a
    # delayed result for an earlier vote from being credited to a later one.
    with ExitStack() as sockets:
        pending: list[socket.socket] = []
        observations: list[dict[str, object]] = []
        checks["udpSearches"] = observations

        def search_udp(tree: bytes, count: int, *, include_media_text: bool = False) -> list[dict[str, object]]:
            probe = sockets.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
            probe.bind((local, 0))
            probe.connect((host, port + 4))
            pending.append(probe)
            packet = ed2k_wire.encode_server_udp_search_request(tree)
            rows: list[dict[str, object]] = []
            observations.append({
                "request": packet.hex(), "expectedCount": count,
                "localPort": probe.getsockname()[1], "rows": rows,
            })
            deadline = time.monotonic() + observer.timeout_seconds
            probe.settimeout(observer.timeout_seconds)
            probe.send(packet)
            for _ in range(count):
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError("Missing local GLOBSEARCHRES datagrams")
                probe.settimeout(remaining)
                rows.append(ed2k_wire.decode_server_udp_search_result(
                    probe.recv(65_535), include_media_text=include_media_text,
                ))
            return rows

        failures = _search_metadata(publisher, observer, checks, search_udp)
        if select.select(pending, [], [], 0)[0]:
            raise RuntimeError("Unexpected additional UDP search reply")
        return failures


class _UdpSearch(Protocol):
    def __call__(
        self, tree: bytes, count: int, *, include_media_text: bool = False
    ) -> list[dict[str, object]]: ...


def _search_metadata(
    publisher: ed2k_wire.Ed2kWireClient,
    observer: ed2k_wire.Ed2kWireClient,
    checks: dict[str, object],
    search_udp: _UdpSearch,
) -> list[str]:
    """Check repeat votes, mixed terms and media text against the same server over TCP and UDP."""

    failures: list[str] = []
    votes: list[dict[str, object]] = []
    searches: dict[str, object] = {}
    checks["repeatVotes"] = votes
    checks["mixedTerms"] = searches
    checks["differences"] = failures
    exact = ed2k_wire.encode_hash_search(FILE_HASH)

    def read_rating(client: ed2k_wire.Ed2kWireClient) -> object:
        rows = client.search_encoded(exact, include_rating=True)
        if len(rows) != 1:
            raise RuntimeError("Expected a single file for the repeat vote check")
        return assert_published_row(rows[0])["packed_rating"]

    # One source and one vote: 100% participation, 51 points per star.
    # An absent tag retracts a vote. A present but invalid value should not.
    for rating, expected in (
        (4, 0x64CC), (4, 0x64CC), (6, 0x64CC),
        (5, 0x64FF), (0, 0x64FF), (3, 0x6499), (None, None),
    ):
        publisher.offer_file(file_hash=FILE_HASH, name=FILE_NAME, size=FILE_SIZE, rating=rating)
        # A reply on the offering TCP connection orders the independent read
        # after the server has handled this offer, even when a vote is unchanged.
        own = read_rating(publisher)
        other = read_rating(observer)
        udp = assert_published_row(search_udp(exact, 1)[0])["packed_rating"]
        votes.append({
            "offered": rating, "expected": expected,
            "publisher": own, "observer": other, "udpObserver": udp,
        })
        if own != expected or other != expected or udp != expected:
            failures.append(f"rating[{len(votes)}]")

    names = ("Sample.2.mkv", "Sample.3.mkv", "Sample.Delta.mkv")
    fixtures = {name: bytes([i]) * 16 for i, name in enumerate(names, 1)}
    for name, file_hash in fixtures.items():
        publisher.offer_file(file_hash=file_hash, name=name, size=FILE_SIZE)
    encode = ed2k_wire.encode_search_request
    sample = encode("sample")
    if sorted(row["name"] for row in publisher.search_encoded(sample)) != sorted(names):
        raise RuntimeError("The offering connection did not see the full sample catalog")

    def mixed_or(term: str) -> bytes:
        prefix = ed2k_wire.SEARCH_PARAM_BOOLEAN
        return (
            bytes((prefix, ed2k_wire.SEARCH_BOOL_AND)) + sample
            + bytes((prefix, ed2k_wire.SEARCH_BOOL_OR)) + encode("delta") + encode(term)
        )

    two, _, delta = names
    for label, payload, expected_names in (
        ("sample", sample, names),
        ('sample "delta"', encode('sample "delta"'), (delta,)),
        ("sample AND (delta OR sample)", mixed_or("sample"), names),
        ("sample 2", encode("sample 2"), (two,)),
        ('sample "2"', encode('sample "2"'), (two,)),
        ("sample AND (delta OR 2)", mixed_or("2"), (two, delta)),
    ):
        rows = observer.search_encoded(payload)
        udp_rows = search_udp(payload, len(expected_names))
        expected = sorted(expected_names)
        observed = sorted(str(row["name"]) for row in rows)
        udp_observed = sorted(str(row["name"]) for row in udp_rows)
        searches[label] = {
            "payload": payload.hex(), "expected": expected, "observed": observed,
            "udpObserved": udp_observed,
        }
        if observed != expected or udp_observed != expected or any(
            row["hash"] != fixtures[str(row["name"])].hex().upper() or row["size"] != FILE_SIZE
            for row in (*rows, *udp_rows)
        ):
            failures.append(label)

    # ed2k-server #31 matches media leaves against filename terms. No fixture
    # offered media tags, so even an empty echoed text tag is unexpected.
    media: dict[str, object] = {}
    checks["mediaText"] = media
    target = {"hash": fixtures[delta].hex().upper(), "name": delta, "size": FILE_SIZE, "media_text": {}}
    for field in ed2k_wire.MEDIA_TEXT_TAGS:
        payload = ed2k_wire.encode_media_text_search("sample", field, "delta")
        rows = observer.search_encoded(payload, include_media_text=True)
        udp_rows = search_udp(payload, 1, include_media_text=True)
        media[field] = {
            "payload": payload.hex(), "expected": target, "tcpRows": rows, "udpRows": udp_rows,
        }
        if len(rows) != 1 or len(udp_rows) != 1 or any(
            row.get(key) != value for row in (*rows, *udp_rows) for key, value in target.items()
        ):
            failures.append(f"mediaText.{field}")
    return failures


def execute_state_machine(
    *,
    host: str,
    port: int,
    timeout_seconds: float,
    search_metadata: bool = False,
) -> dict[str, object]:
    """Executes the isolated server lifecycle and returns causal wire evidence."""

    publisher_port = 41_662
    observer_port = 41_663
    publisher = ed2k_wire.Ed2kWireClient(host, port, timeout_seconds)
    observer = ed2k_wire.Ed2kWireClient(host, port, timeout_seconds)
    evidence: dict[str, object] = {
        "networkMode": "stock-lowid-with-nat-callback-capability",
        "states": ["disconnected"],
        "checks": {},
        "transcripts": {
            "publisher": publisher.transcript,
            "observer": observer.transcript,
        },
    }
    states = evidence["states"]
    checks = evidence["checks"]
    assert isinstance(states, list)
    assert isinstance(checks, dict)
    try:
        publisher.connect()
        observer.connect()
        publisher_login = publisher.login(
            user_hash=PUBLISHER_HASH,
            tcp_port=publisher_port,
            nickname="emulebb-harness-publisher",
        )
        observer_login = observer.login(
            user_hash=OBSERVER_HASH,
            tcp_port=observer_port,
            nickname="emulebb-harness-observer",
        )
        if (
            publisher_login["id_kind"] != "low-id"
            or observer_login["id_kind"] != "low-id"
        ):
            raise RuntimeError(
                "The local server campaign must exercise stock LowID behavior; "
                f"publisher={publisher_login!r} observer={observer_login!r}"
            )
        checks["publisherLogin"] = publisher_login
        checks["observerLogin"] = observer_login
        states.append("publisher-and-observer-authenticated-lowid")

        publisher.offer_file(file_hash=FILE_HASH, name=FILE_NAME, size=FILE_SIZE)
        published = wait_for(
            "exact file publication",
            timeout_seconds,
            lambda: (
                row
                if (row := exact_search_row(observer.search_hash(FILE_HASH)))
                is not None
                else None
            ),
        )
        published = assert_published_row(published)
        checks["published"] = published
        states.extend(["file-published", "hash-search-replied"])

        keyword_rows = observer.search_term("protocol parity fixture")
        keyword_row = exact_search_row(keyword_rows)
        if keyword_row is None:
            raise RuntimeError(
                f"Keyword search did not return the published fixture: {keyword_rows!r}"
            )
        assert_published_row(keyword_row)
        checks["keywordSearch"] = keyword_row
        states.append("keyword-search-replied")

        plain_sources = observer.get_sources(
            file_hash=FILE_HASH, size=FILE_SIZE, obfuscated=False
        )
        plain_source = assert_single_lowid_source(
            plain_sources,
            publisher_port=publisher_port,
            require_user_hash=False,
        )
        checks["plainSource"] = plain_source
        states.append("plain-source-replied")
        obfuscated_sources = observer.get_sources(
            file_hash=FILE_HASH, size=FILE_SIZE, obfuscated=True
        )
        obfuscated_source = assert_single_lowid_source(
            obfuscated_sources,
            publisher_port=publisher_port,
            require_user_hash=True,
        )
        checks["obfuscatedSource"] = obfuscated_source
        states.append("obfuscated-source-replied")

        differences = []
        if search_metadata:
            differences = _observe_search_metadata(publisher, observer, checks)
            states.append("search-metadata-observed")

        publisher.close()
        states.append("publisher-disconnected")
        withdrawn_search = wait_for(
            "file withdrawal after publisher disconnect",
            timeout_seconds,
            lambda: (
                {"absent": True}
                if exact_search_row(observer.search_hash(FILE_HASH)) is None
                else None
            ),
        )
        checks["withdrawnSearch"] = withdrawn_search
        withdrawn_sources = wait_for(
            "source withdrawal after publisher disconnect",
            timeout_seconds,
            lambda: (
                current
                if int(
                    (
                        current := observer.get_sources(
                            file_hash=FILE_HASH, size=FILE_SIZE
                        )
                    )["source_count"]
                )
                == 0
                else None
            ),
        )
        checks["withdrawnSources"] = withdrawn_sources
        states.append("file-and-source-withdrawn")
        if differences:
            raise RuntimeError("Server search differences: " + ", ".join(differences))
        return evidence
    except Exception as exc:
        evidence["failure"] = {
            "type": type(exc).__name__,
            "message": str(exc),
        }
        raise StateCampaignFailure(exc, evidence) from exc
    finally:
        publisher.close()
        observer.close()


PREFERENCE_TEST = "ed2k_server::tests::protocol::login_preferences::managed_peer_login_preferences"


def _clean_revision(repo: Path) -> str:
    """Keep the managed experiment tied to the exact selected sources."""
    if subprocess.check_output(["git", "status", "--porcelain"], cwd=repo):
        raise RuntimeError(f"Commit the selected {repo.name} inputs before the server comparison")
    return git_revision(repo)


def _preference_command(tests: Path) -> tuple[list[str], dict[str, Path]]:
    """Use the registered Builder for the ignored, test-only Rust witness."""
    from .workspace_layout import resolve_selected_workspace_repo

    builder = resolve_selected_workspace_repo(tests, "emulebb-build")
    rust = resolve_selected_workspace_repo(tests, "emulebb-rust")
    # The topology-owned Builder API is loaded by resolve_selected_workspace_repo.
    from emule_workspace import workstreams

    registration = workstreams.resolve_workstream(
        get_required_emule_workspace_root(), get_workspace_output_root(), repo=tests,
    )
    command = [sys.executable, "-B", "-m", "emule_workspace", "test", "rust-unit"]
    if registration:
        command.extend(["--workstream", registration["id"]])
    command.extend([
        "--package", "emulebb-ed2k", "--lib", "--ignored", "--nocapture", "--filter", PREFERENCE_TEST,
    ])
    return command, {"builder": builder, "rust": rust, "harness": tests}


def _preference_records(output: str, report: dict) -> None:
    """Keep only structured trial records from Builder, including completed trials on error."""
    trials = []
    report["trials"] = trials
    for line in output.splitlines():
        if line.startswith("LOGIN_TRIAL="):
            if len(trials) >= 10:
                raise RuntimeError("Unexpected extra login trial")
            trials.append(json.loads(line.removeprefix("LOGIN_TRIAL=")))
        elif line.startswith("LOGIN_CONTROLS="):
            if "controls" in report:
                raise RuntimeError("Multiple login controls in one witness")
            report["controls"] = json.loads(line.removeprefix("LOGIN_CONTROLS="))
        elif line.startswith("LOGIN_TEST_EXE="):
            target = Path(os.environ["CARGO_TARGET_DIR"]).resolve(strict=True)
            exe = Path(line.removeprefix("LOGIN_TEST_EXE=")).resolve(strict=True)
            if ("testExecutableSha256" in report or not exe.is_relative_to(target / "debug")
                    or not exe.name.startswith("emulebb_ed2k-") or exe.suffix != ".exe"):
                raise RuntimeError("Unexpected Rust login test executable")
            report["testExecutableSha256"] = sha256_file(exe)


def execute_login_preferences(host: str, port: int) -> dict:
    """Compare advertised peer bits on the same managed listener, using the Windows/WSL test bridge."""
    from .lan_ip_pool import LanIpPool
    from .native_server_login import verify_login_preferences

    report = {"catalogClaims": [], "test": PREFERENCE_TEST}
    try:
        command, repos = _preference_command(Path(__file__).resolve().parents[1])
        before = {name: _clean_revision(repo) for name, repo in repos.items()}
        report["revisions"] = before
        bridge = _managed_bridge(host, port)
        # A private socket is LowID on upstream. Two owned TEST-NET aliases
        # support its inbound reachability probe without a public-network peer.
        with LanIpPool(bridge, prefix_length=32, candidate_network="192.0.2.0/24",
                       first_octet4=241, last_octet4=250) as pool:
            subject, observer = pool.acquire(2, probe_lan=False)
            network = {"server": f"{host}:{port}", "bridge": bridge, "subject": subject, "observer": observer}
            report["network"] = network
            completed = subprocess.run(
                command, cwd=repos["builder"], stdout=subprocess.PIPE, text=True,
                env=dict(os.environ, EMULEBB_TEST_LOGIN_WITNESS=json.dumps(network)),
            )
        _preference_records(completed.stdout, report)
        if completed.returncode or "testExecutableSha256" not in report or "controls" not in report:
            raise RuntimeError(f"Managed Rust login witness failed or produced no identity (exit {completed.returncode})")
        if before != {name: _clean_revision(repo) for name, repo in repos.items()}:
            raise RuntimeError("The selected sources changed during login qualification")
        report["checks"] = verify_login_preferences(network, report["controls"], report["trials"])
        return report
    except Exception as exc:
        raise StateCampaignFailure(exc, report) from exc


def default_report_path(output_root: Path, run_id: str) -> Path:
    """Returns the canonical external report path."""

    return (
        output_root / "reports" / "ed2k-server-state-campaign" / run_id / "report.json"
    )


def _firewall_barrier(stream, status, *, users: int, high: bool, pending: bool, timeout: float) -> dict:
    """Join an ordered TCP status marker to the selected REST server and its listener verdict."""
    stream.sendall(ed2k_wire.encode_frame(ed2k_wire.OP_SERVERSTATUS, struct.pack("<II", users, 1)))
    expected = "high" if high else "low"

    def observed():
        snapshot = status()
        selected = snapshot["servers"]["currentServer"]
        if not selected or selected["users"] != users:
            return None
        # WHY: /status samples network and statistics before the server row.
        # A second snapshot starts after Rust consumed our marker.
        snapshot = status()
        selected = snapshot["servers"]["currentServer"]
        network = snapshot["network"]["diagnostics"]
        if (not selected or selected["users"] != users
                or (selected["address"], selected["port"]) != stream.getsockname()
                or selected["current"] is not True or snapshot["servers"]["connected"] is not True
                or snapshot["servers"]["ed2kIdState"] != expected or snapshot["stats"]["ed2kHighId"] is not high
                or network["ed2kServerVerdict"] != expected + "_id"
                or network["ed2kCallbackRefreshPending"] is not pending):
            raise RuntimeError(f"Unexpected selected server assignment at TCP status marker {users}")
        return {"statusUsers": users, "idState": expected, "callbackRefreshPending": pending}

    return wait_for("selected TCP status marker", timeout, observed)


def _udp_only_after_restart(gateway, tcp, udp, status):
    """Require a real epoch rollback and a published UDP grant while TCP is refused."""
    from .nat_lease_campaign import EXTERNAL_ADDRESS, LOOPBACK
    from .nat_pmp_gateway import TCP_MAPPING, UDP_MAPPING

    grants, events = gateway.snapshot()
    restart = max(i for i, op in enumerate(events) if op.action == "restart")
    after = events[restart + 1:]
    if not after:
        return None
    if not restart or after[0].epoch + 2 >= events[restart - 1].epoch:
        raise RuntimeError("Gateway did not report an epoch rollback")
    if (TCP_MAPPING, tcp) in grants:
        raise RuntimeError("TCP was granted during the UDP-only control")
    if ((UDP_MAPPING, udp) not in grants or not any(
            op.action == "refuse" and (op.opcode, op.internal_port) == (TCP_MAPPING, tcp) for op in after)):
        return None
    rows = status()["network"]["diagnostics"]["endpoints"]
    listeners = [row for row in rows if row["role"] == "ed2k_peer_tcp"]
    datagrams = [row for row in rows if row["role"] == "kad_udp"]
    if len(listeners) != 1 or len(datagrams) != 1:
        return None
    listener, datagram = listeners[0], datagrams[0]
    if (listener["localAddress"] != f"{LOOPBACK}:{tcp}" or listener["advertisedPort"] != tcp
            or listener["gatewayGrant"] is not None or datagram["localAddress"] != f"{LOOPBACK}:{udp}"
            or datagram["advertisedPort"] != udp or not datagram["gatewayGrant"]
            or datagram["gatewayGrant"]["externalAddress"] != f"{EXTERNAL_ADDRESS}:{udp}"):
        return None
    return {"tcp": listener, "udp": datagram}


def execute_firewall_recheck(rust_repo: Path, directory: Path, timeout: float) -> dict:
    """Run one registered daemon against a private scripted server, including a fresh legacy login."""
    from . import native_server_login as witness, rust_client, rust_local_ed2k as rest
    from .live_profiles import deterministic_user_hash
    from .nat_lease_campaign import EXTERNAL_ADDRESS, GATEWAY, LOOPBACK, require_quiet_server
    from .nat_live_matrix import PCP_BACKEND
    from .nat_pmp_gateway import SERVICE_PORT, TCP_MAPPING, UDP_MAPPING, NatPmpGateway
    from .rust_metadata import seed_local_user_hash
    from .rust_upload_soak import free_lan_port, free_lan_port_with_udp_offset, free_lan_udp_port
    from .scripted_actions import _md4_digest

    report = {"catalogClaims": [], "sessions": [], "publicIp": EXTERNAL_ADDRESS}
    try:
        runtime = rust_client.verified_runtime_stage(rust_repo, get_workspace_output_root())
        report["runtime"] = runtime
        directory.mkdir(parents=True)
        profile = directory / "profile"
        used = set()
        server_port = free_lan_port_with_udp_offset(LOOPBACK, used)
        tcp = free_lan_port_with_udp_offset(LOOPBACK, used)
        udp = free_lan_udp_port(LOOPBACK, used)
        management = free_lan_port(LOOPBACK, used)
        base = f"http://{LOOPBACK}:{management}"
        key = secrets.token_hex(32)
        user_hash = deterministic_user_hash(f"recheck-{directory.parent.name}")
        high_id = int.from_bytes(IPv4Address(EXTERNAL_ADDRESS).packed, "little")
        tcp_key = (TCP_MAPPING, tcp)
        translations = {tcp_key: tcp, (UDP_MAPPING, udp): udp}
        gateway = NatPmpGateway(EXTERNAL_ADDRESS, translations, lease_seconds=12, initial_epoch=900)

        def status():
            return rest.request_json(base, "GET", "/api/v1/status", key, timeout_seconds=min(5, timeout))

        def grant(port):
            active = gateway.snapshot()[0].get(tcp_key)
            if not active or active.external_port != port:
                return None
            endpoints = status()["network"]["diagnostics"]["endpoints"]
            for row in endpoints:
                if (row["role"] == "ed2k_peer_tcp" and row["localAddress"] == f"{LOOPBACK}:{tcp}"
                        and row["advertisedPort"] == port and row["gatewayGrant"]
                        and row["gatewayGrant"]["externalAddress"] == f"{EXTERNAL_ADDRESS}:{port}"):
                    return row
            return None

        def login(server, port, flags, low_id, *, prior_id):
            server.settimeout(timeout)
            stream, _ = server.accept()
            resources.enter_context(stream)
            session = witness.firewall_login(stream, time.monotonic() + timeout, user_hash=user_hash, port=port)
            report["sessions"].append(session)
            # The next LOGINREQUEST carries the exact previous assignment.
            # REST exposes only its class, so check the numeric ID on the wire.
            if session["priorId"] != prior_id:
                raise RuntimeError("The new login lost the previous selected server ID")
            session["lowAssignment"] = witness.firewall_assignment(
                stream, client_id=low_id, flags=flags, public_ip=EXTERNAL_ADDRESS,
            )
            session["initial"] = _firewall_barrier(stream, status, users=low_id, high=False,
                                                    pending=False, timeout=timeout)
            require_quiet_server(server)
            witness.observe_firewall_frames(stream, time.monotonic() + timeout, session)
            return stream, session

        def restart_mapping(stream, session, *, capable, marker):
            """Keep the selected LowID through a normal renewal, loss and same-port recovery."""
            from dataclasses import asdict

            def refresh():
                rest.request_json(base, "POST", "/api/v1/nat/operations/refresh", key, {}, timeout_seconds=timeout)

            start = len(gateway.snapshot()[1])
            recovery = session["samePortRestart"] = {}

            def renewal():
                for op in gateway.snapshot()[1][start:]:
                    # A second restart can follow the first quickly. Require an
                    # epoch outside RFC 6886's two-second tolerance.
                    if ((op.opcode, op.internal_port) == tcp_key and op.action == "renew"
                            and op.external_port == tcp and op.epoch >= 4):
                        return asdict(op)
                return None

            refresh()
            recovery["renewal"] = wait_for("unchanged TCP renewal", timeout, renewal)
            recovery["before"] = _firewall_barrier(
                stream, status, users=marker, high=False, pending=False, timeout=timeout,
            )
            witness.observe_firewall_frames(stream, time.monotonic() + timeout, session)
            require_quiet_server(server)
            expires = gateway.snapshot()[0][tcp_key].expires_at
            gateway.restart(translations, refuse=TCP_MAPPING)
            refresh()
            recovery["udpOnly"] = wait_for(
                "UDP-only restart", timeout, lambda: _udp_only_after_restart(gateway, tcp, udp, status),
            )
            recovery["withdrawalBeforeExpirySeconds"] = expires - time.monotonic()
            if recovery["withdrawalBeforeExpirySeconds"] <= 0:
                raise RuntimeError("Cannot distinguish gateway loss from TCP lease expiry")
            recovery["withdrawn"] = _firewall_barrier(
                stream, status, users=marker + 1, high=False, pending=True, timeout=timeout,
            )
            witness.observe_firewall_frames(stream, time.monotonic() + timeout, session)
            require_quiet_server(server)
            gateway.refuse_nonzero_requests(False, opcode=TCP_MAPPING)
            refresh()
            recovery["restored"] = wait_for("same TCP grant", timeout, lambda: grant(tcp))

            if capable:
                witness.observe_firewall_frames(stream, time.monotonic() + timeout, session, expected_port=tcp)
            recovery["beforeReply"] = _firewall_barrier(
                stream, status, users=marker + 2, high=False, pending=True, timeout=timeout,
            )
            if capable:
                session["highAssignment"] = witness.firewall_assignment(
                    stream, client_id=high_id, flags=flags, public_ip=EXTERNAL_ADDRESS,
                )
            recovery["after"] = _firewall_barrier(
                stream, status, users=marker + 3, high=capable, pending=not capable, timeout=timeout,
            )
            refresh()
            recovery["operations"] = [asdict(op) for op in gateway.snapshot()[1][start:]]
            witness.observe_firewall_frames(stream, time.monotonic() + timeout, session)
            require_quiet_server(server)

        with ExitStack() as resources:
            log_path = directory / "daemon.log"
            log = resources.enter_context(log_path.open("x", encoding="utf-8"))
            resources.enter_context(gateway.serve((GATEWAY, SERVICE_PORT), client=LOOPBACK))
            server = resources.enter_context(socket.create_server((LOOPBACK, server_port)))
            server_udp = resources.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
            server_udp.bind((LOOPBACK, server_port + 4))
            translated = resources.enter_context(socket.create_server((LOOPBACK, free_lan_port(LOOPBACK, used))))
            mapped = translated.getsockname()[1]
            report.update(boundTcp=tcp, boundUdp=udp, mappedTcp=mapped)
            rust_client.write_rust_profile(
                profile, rust_repo=rust_repo, rest_addr=LOOPBACK, rest_port=management, api_key=key,
                server_endpoint=f"{LOOPBACK}:{server_port}", replace_servers=True, local_only_discovery=True,
                settings={
                    "network.ed2kEnabled": True, "network.servers.autoReconnect": True,
                    "network.p2p.bindIp": LOOPBACK, "network.p2p.tcpPort": tcp, "network.p2p.udpPort": udp,
                    "network.nat.enabled": True, "network.nat.requireInitialMapping": True,
                    "network.nat.backendOrder": [PCP_BACKEND], "network.nat.pcpServerIp": GATEWAY,
                    "security.obfuscationEnabled": False, "security.vpnGuard.mode": "off",
                    "sharing.scanOnStartup": False,
                },
            )
            seed_local_user_hash(profile / rust_client.RUST_PROFILE_METADATA_FILE, user_hash)
            process = rust_client.spawn_rust_daemon(Path(runtime["executable"]), profile, output_handle=log)
            resources.callback(rust_client.stop_process_tree, process)
            rest.wait_for_rest_ready(base, process, log_path, key, timeout)
            share = directory / "share"
            share.mkdir()
            payload = hashlib.shake_256(b"server firewall recheck").digest(1024)
            (share / FILE_NAME).write_bytes(payload)
            digest = _md4_digest(payload).hex()
            shared = rest.publish_shared_tree(base, key, root=share, file_name=FILE_NAME, timeout_seconds=timeout)
            if shared["sharedFiles"]["matched"]["hash"].lower() != digest:
                raise RuntimeError("Unexpected shared fixture identity")
            rest.request_json(base, "POST", "/api/v1/servers/operations/connect", key, {})
            report["initialGrant"] = wait_for("initial TCP grant", timeout, lambda: grant(tcp))
            flags = witness.TCP_FIREWALL_RECHECK
            original, remapped = login(server, tcp, flags, 72, prior_id=0)
            restart_mapping(original, remapped, capable=True, marker=110)
            original.close()
            stream, negotiated = login(server, tcp, flags, 73, prior_id=high_id)
            gateway.replace_assignment(EXTERNAL_ADDRESS, {**translations, tcp_key: mapped})
            witness.observe_firewall_frames(stream, time.monotonic() + timeout, negotiated, expected_port=mapped)
            negotiated["grant"] = wait_for("translated TCP grant", timeout, lambda: grant(mapped))

            def promote():
                negotiated["zeroAssignment"] = witness.firewall_assignment(
                    stream, client_id=0, flags=flags, public_ip=EXTERNAL_ADDRESS,
                )
                negotiated["afterCallbackAndZero"] = _firewall_barrier(
                    stream, status, users=101, high=False, pending=True, timeout=timeout,
                )
                negotiated["highAssignment"] = witness.firewall_assignment(
                    stream, client_id=high_id, flags=flags, public_ip=EXTERNAL_ADDRESS,
                )
                negotiated["afterAssignment"] = _firewall_barrier(
                    stream, status, users=102, high=True, pending=False, timeout=timeout,
                )

            witness.observe_translated_callback(
                translated, bound_port=tcp, user_hash=user_hash, client_id=73, session=negotiated,
                file_hash=digest, payload=payload, promote=promote, timeout_seconds=timeout,
            )
            require_quiet_server(server)
            witness.observe_firewall_frames(stream, time.monotonic() + timeout, negotiated)
            stream.close()
            # The next accepted login lacks the TCP bit. Observe the entire
            # socket through EOF, then require a fresh login for the new port.
            legacy, unsupported = login(server, mapped, 0, 74, prior_id=high_id)
            gateway.replace_assignment(EXTERNAL_ADDRESS, translations)
            witness.observe_firewall_frames(legacy, time.monotonic() + timeout, unsupported, expect_eof=True)
            unsupported["grant"] = wait_for("restored TCP grant", timeout, lambda: grant(tcp))
            prior, promotion = login(server, tcp, 0, 75, prior_id=74)
            # The prior legacy recovery consumed the bounded relogin. During
            # cooldown this new, unnegotiated session must remain selected.
            restart_mapping(prior, promotion, capable=False, marker=120)
            from .native_id_change import observe_sender

            def reconnect():
                # The listener is unchanged. Lose only the selected server
                # stream and require a fresh login on that same endpoint.
                prior.close()
                stream, _ = server.accept()
                resources.enter_context(stream)
                deadline = time.monotonic() + timeout
                fresh = witness.firewall_login(stream, deadline, user_hash=user_hash, port=tcp)
                report["sessions"].append(fresh)
                if fresh["priorId"] != 75:
                    raise RuntimeError("The replacement login did not retain the verified prior ID")
                fresh["highAssignment"] = witness.firewall_assignment(
                    stream, client_id=high_id, flags=0, public_ip=EXTERNAL_ADDRESS,
                )
                fresh["afterAssignment"] = _firewall_barrier(
                    stream, status, users=103, high=True, pending=False, timeout=timeout,
                )
                witness.observe_firewall_frames(stream, time.monotonic() + timeout, fresh)
                require_quiet_server(server)

            promotion["establishedReaders"] = {}
            observe_sender(
                promotion["establishedReaders"], tcp=tcp, low_id=75, public_ip=EXTERNAL_ADDRESS,
                server=server.getsockname(), user_hash=user_hash, file_hash=digest, content=payload,
                promote=reconnect, timeout=timeout,
            )
            require_quiet_server(server)
            rest.request_json(base, "POST", "/api/v1/app/shutdown", key, {"confirmShutdown": True})
            if process.wait(timeout=timeout) != 0:
                raise RuntimeError("Unsuccessful daemon exit after firewall recheck")
        return report
    except Exception as exc:
        raise StateCampaignFailure(exc, report) from exc


def run_campaign(args: argparse.Namespace) -> tuple[dict[str, object], Path]:
    """Run the managed server by default, or the explicitly selected loopback fixture."""

    if args.login_preferences and sys.platform != "win32":
        raise RuntimeError("The login preference witness needs the managed Windows/WSL test bridge")
    workspace_root = get_required_emule_workspace_root() / "workspaces" / WORKSPACE_NAME
    output_root = get_workspace_output_root()
    tests_repo = Path(__file__).resolve().parents[1]
    run_id = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    if args.firewall_recheck or args.server_admission:
        run_id += "-" + uuid4().hex[:12]
    report_path = (
        Path(args.report).resolve()
        if args.report
        else default_report_path(output_root, run_id)
    )
    server_dir = (
        output_root / "artifacts" / "ed2k-server-state-campaign" / run_id / "server"
    )
    launch = None
    report: dict[str, object] = {
        "schema": SCHEMA,
        "runId": run_id,
        "status": "failed",
        "scope": "managed-rust-login-comparison" if args.login_preferences else "test-infrastructure-only",
        "runnerRevision": _clean_revision(tests_repo) if args.search_metadata else git_revision(tests_repo),
    }
    try:
        if args.server_admission:
            from .server_admission_campaign import execute_server_admission

            report["scope"] = "isolated-rust-server-admission"
            report["stateMachine"] = execute_server_admission(
                args.rust_repo.resolve(), server_dir, args.timeout_seconds, args.server_revision,
            )
            report["status"] = "passed"
            return report, report_path
        if args.firewall_recheck:
            report["scope"] = "isolated-rust-firewall-recheck"
            report["stateMachine"] = execute_firewall_recheck(args.rust_repo.resolve(), server_dir, args.timeout_seconds)
            report["status"] = "passed"
            return report, report_path
        tcp_port, admin_port = choose_server_ports()
        launch = ed2k_server.launch_ed2k_server(
            workspace_root=workspace_root,
            server_dir=server_dir,
            ed2k_port=tcp_port,
            admin_port=admin_port,
            token="unused-local-test-token",
            admin_address="127.0.0.1",
            ed2k_address="127.0.0.1",
            repo_override=args.ed2k_server_repo,
            exe_override=args.ed2k_server_exe,
            protocol_obfuscation=True,
            health_timeout_seconds=args.timeout_seconds,
        )
        report["serverExecutable"] = str(launch.server_exe)
        report["serverExecutableSha256"] = sha256_file(launch.server_exe)
        # WHY: Builder builds the fetched archive without moving local checkout refs.
        source = launch.build["source_build"]
        if not isinstance(source, dict) or report["serverExecutableSha256"] != source["sha256"]:
            raise RuntimeError("The staged eD2K server changed after launch.")
        report["serverUpstreamRevision"] = source["sourceRevision"]
        report["serverBuild"] = launch.build
        report["serverHealth"] = launch.health
        if args.login_preferences:
            report["stateMachine"] = execute_login_preferences(launch.ed2k_host, launch.ed2k_port)
        else:
            report["stateMachine"] = execute_state_machine(
                host=launch.ed2k_host,
                port=launch.ed2k_port,
                timeout_seconds=args.timeout_seconds,
                search_metadata=args.search_metadata,
            )
        report["status"] = "passed"
    except StateCampaignFailure as exc:
        report["stateMachine"] = exc.evidence
        report["error"] = {
            "type": type(exc.cause).__name__,
            "message": str(exc.cause),
        }
        raise
    except Exception as exc:
        report["error"] = {"type": type(exc).__name__, "message": str(exc)}
        raise
    finally:
        if launch is not None:
            ed2k_server.stop_process(launch.process)
            report["serverExitCode"] = launch.process.poll()
        report_path.parent.mkdir(parents=True, exist_ok=True)
        report_path.write_text(
            json.dumps(report, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
            newline="\n",
        )
    return report, report_path


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    """Parses the standalone campaign arguments."""

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ed2k-server-repo")
    parser.add_argument("--ed2k-server-exe")
    parser.add_argument("--report")
    scenario = parser.add_mutually_exclusive_group()
    scenario.add_argument("--search-metadata", action="store_true",
                          help="Check TCP and UDP votes, mixed terms and media text against the managed server.")
    scenario.add_argument("--login-preferences", action="store_true",
                        help="Compare peer preferences with two managed TEST-NET HighIDs on Windows/WSL.")
    scenario.add_argument("--firewall-recheck", action="store_true",
                          help="Exercise negotiated and legacy rechecks with a loopback server and NAT-PMP fixture.")
    scenario.add_argument("--server-admission", action="store_true",
                          help="Compare identity probes below and at the peer cap with staged binaries on Windows/WSL.")
    parser.add_argument("--server-revision", help="Full upstream commit of the staged admission server.")
    parser.add_argument("--rust-repo", type=Path, help="Registered Rust checkout for the selected listener control.")
    parser.add_argument("--timeout-seconds", type=float, default=30.0)
    args = parser.parse_args(argv)
    if not math.isfinite(args.timeout_seconds) or args.timeout_seconds <= 0:
        parser.error("--timeout-seconds must be finite and greater than zero")
    if (args.firewall_recheck or args.server_admission) != (args.rust_repo is not None):
        parser.error("--rust-repo requires either --firewall-recheck or --server-admission and vice versa")
    if args.server_admission != (args.server_revision is not None):
        parser.error("--server-admission requires --server-revision and vice versa")
    if args.server_admission and (args.ed2k_server_repo or args.ed2k_server_exe):
        parser.error("--server-admission requires the verified workspace server stage")
    if args.firewall_recheck and (args.ed2k_server_repo or args.ed2k_server_exe):
        parser.error("--firewall-recheck uses only the scripted loopback server")
    if (args.firewall_recheck or args.server_admission) and args.report and not Path(args.report).resolve().is_relative_to(
            get_workspace_output_root().resolve()):
        parser.error("The listener receipt must remain below the workspace output root")
    return args


def main(argv: list[str] | None = None) -> int:
    """Runs the campaign and prints its receipt path."""

    _report, report_path = run_campaign(parse_args(argv))
    print(report_path)
    return 0
