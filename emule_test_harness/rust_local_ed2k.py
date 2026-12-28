"""Shared helpers for LAN-bound eMuleBB Rust local ED2K harness clients."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
import re
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

from . import ed2k_wire, rust_client
from .vm_guest_profiles import api_rows


class ServerSearchFailure(RuntimeError):
    """Carries the terminal REST snapshot for a failed deterministic search."""

    def __init__(self, message: str, evidence: dict[str, object]) -> None:
        super().__init__(message)
        self.evidence = evidence


class RustRestFailure(RuntimeError):
    """Keep the existing error text plus a closed projection for public receipts."""
    def __init__(self, message: str, *, status: int, detail: str):
        super().__init__(message)
        self.status = status
        try:
            value = json.loads(detail).get("error", {})
        except (ValueError, AttributeError):
            value = {}
        # Structured response stays in memory for callers that verify canonical
        # conflict evidence. Public receipts must use only safe_failure.
        self.response_error = value if isinstance(value, dict) else {}
        code = value.get("code") if isinstance(value, dict) else None
        allowed = {"INVALID_ARGUMENT", "NOT_FOUND", "EMULE_ERROR", "INTERNAL_SERVER_ERROR", "UNAUTHORIZED", "FORBIDDEN", "DOWNLOAD_CONFLICT"}
        text = str(value.get("message", "")).lower() if isinstance(value, dict) else ""
        contexts = (("ed2k network is not configured", "ed2k-not-configured"),
            ("ed2k connect requires at least one configured server", "ed2k-no-server"),
            ("p2p has no admitted local route", "p2p-route-unavailable"),
            ("blocked by vpn guard", "vpn-guard-blocked"),
            ("failed to configure the local ed2k client-udp version", "client-udp-version"),
            ("failed to initialize kad runtime for ed2k listener", "kad-listener-initialization"),
            ("failed to bind ed2k tcp listener", "ed2k-listener-bind"),
            ("nat initial reconcile failed", "nat-initial-reconcile"),
            ("nat initial reconcile timed out", "nat-initial-timeout"),
            ("is not assigned to a local interface", "local-bind-interface-missing"),
            ("server not found", "server-not-found"))
        self.safe_failure = {"httpStatus": status, "apiCode": code if isinstance(code, str) and code in allowed else "unrecognized",
                             "coreContext": next((name for marker, name in contexts if marker in text), "unrecognized")}


def request_json(
    base_url: str,
    method: str,
    path: str,
    api_key: str,
    body: dict[str, object] | None = None,
    *,
    timeout_seconds: float = 10.0,
    expected_status: int | None = None,
) -> dict[str, object]:
    """Run one authenticated JSON request with an explicit, normally ten-second deadline."""

    payload = None if body is None else json.dumps(body).encode("utf-8")
    request = urllib.request.Request(
        f"{base_url}{path}",
        data=payload,
        method=method,
        headers={"X-API-Key": api_key, "Accept": "application/json"},
    )
    if payload is not None:
        request.add_header("Content-Type", "application/json; charset=utf-8")
    try:
        with urllib.request.urlopen(request, timeout=timeout_seconds) as response:
            if expected_status is not None and response.status != expected_status:
                raise RuntimeError(f"Rust REST {method} {path} returned HTTP {response.status}; expected {expected_status}")
            text = response.read().decode("utf-8")
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace").strip()
        raise RustRestFailure(f"Rust REST {method} {path} returned HTTP {exc.code}: {detail or exc.reason}",
                              status=exc.code, detail=detail) from exc
    data = json.loads(text) if text else {}
    if isinstance(data, dict) and isinstance(data.get("data"), dict):
        return data["data"]
    if isinstance(data, dict):
        return data
    raise RuntimeError(f"Rust REST returned a non-object payload for {method} {path}: {data!r}")


def clear_explicit_library_roots(base_url: str, api_key: str) -> dict[str, object]:
    """Remove each explicit resource by ID; required destinations remain owned."""
    from .rust_rest_contract import iter_library_roots
    roots = list(iter_library_roots(lambda path: request_json(base_url, "GET", "/api/v1" + path, api_key)))
    removed = []
    for root in roots:
        if not root["managed"]:
            request_json(base_url, "DELETE", f"/api/v1/library/roots/{root['id']}", api_key, expected_status=204)
            removed.append(root["id"])
    return {"removed": removed}


def canonical_download_id(job_id: object) -> str:
    """Validate the public positive decimal i64 job identity."""
    if (not isinstance(job_id, str) or not re.fullmatch(r"[1-9][0-9]{0,18}", job_id)
            or int(job_id) > 9223372036854775807):
        raise RuntimeError("Rust download admission returned an invalid job identity")
    return job_id


def require_download_id(admission: dict[str, object], *, expected_hash: str) -> str:
    """Retain the exact allocated job identity alongside its protocol hash."""
    job_id = canonical_download_id(admission.get("id"))
    if admission.get("hash") != expected_hash.lower():
        raise RuntimeError("Rust download admission returned an invalid job identity")
    return job_id


def download_detail(base_url: str, api_key: str, download_id: str, *, expected_hash: str) -> dict[str, object]:
    """Read and verify the captured job; a same-hash replacement is not interchangeable."""
    row = request_json(base_url, "GET", f"/api/v1/downloads/{download_id}", api_key)
    if require_download_id(row, expected_hash=expected_hash) != download_id:
        raise RuntimeError("Rust download detail substituted another job")
    return row


class CallbackSourceMismatch(ValueError):
    """Retain the unexpected endpoint for comparison with the matched inbound HELLO."""

    def __init__(self, reason, row=None):
        super().__init__(reason)
        self.endpoint = None if not row else f"{row.get('address')}:{row.get('port')}"


def callback_source(base: str, key: str, job_id: str, target_hash: bytes, *, existing=None,
                    server: tuple[str, int] | None = None, seed: tuple[str, int] | None = None):
    """Check both authenticated Downloads views during Kad fallback or a solicited LowID SX2 return."""
    if (server is None) != (seed is None):
        raise ValueError("The SX2 witness requires both the original seed and callback server")
    prefix = f"/api/v1/downloads/{job_id}/sources"
    page = request_json(base, "GET", prefix + ("?limit=3" if seed else "?limit=2"), key)
    rows = page["data"]
    if seed:
        direct = [row for row in rows if (row.get("address"), row.get("port")) == seed]
        if len(direct) != 1 or direct[0].get("discoverySource") != "fileLink" or direct[0].get("lowId") is not False:
            raise CallbackSourceMismatch("The direct file-link seed must remain independent")
        rows = [row for row in rows if row is not direct[0]]
    if not rows and existing is None and page["meta"]["hasMore"] is False:
        return None
    if len(rows) != 1 or page["meta"]["hasMore"] is not False:
        raise CallbackSourceMismatch("One source must own the LowID return")
    row = rows[0]
    source_id = canonical_download_id(row["id"])
    if seed and source_id == direct[0].get("id"):
        raise CallbackSourceMismatch("One identity cannot be the serving seed and the LowID")
    if existing is not None and source_id != existing:
        raise CallbackSourceMismatch("The returning peer changed source identity")
    method = "sourceExchange" if seed else "kad"
    route = "serverCallback" if seed else "kadBuddyCallback"
    host, port = server or ("", 0)
    expected = {
        "id": source_id, "userHash": target_hash.hex(), "discoverySource": method,
        "lowId": True, "address": "", "port": 0, "serverIp": host, "serverPort": port,
        "viewSharedFiles": False,
    }
    for value in (row, request_json(base, "GET", prefix + "/" + source_id, key)):
        mismatched = [field for field, wanted in expected.items() if value.get(field) != wanted]
        if mismatched:
            raise CallbackSourceMismatch(f"Unexpected LowID source fields {mismatched}", value)
        if value.get("connectionRoute") not in {"idle", route}:
            raise CallbackSourceMismatch("An unrelated route replaced the admitted connection")
        if value["connectionRoute"] != row["connectionRoute"]:
            # The two projections may straddle admission or teardown.
            return None
    return {"id": source_id, "discoverySource": method, "connectionRoute": row["connectionRoute"]}



def require_download_batch(document: dict[str, object], download_id: str) -> dict[str, object]:
    """A successful HTTP batch still needs a successful item for the captured job."""
    rows = document.get("data")
    if (not isinstance(rows, list) or len(rows) != 1 or not isinstance(rows[0], dict)
            or rows[0].get("id") != download_id or rows[0].get("status") not in {"accepted", "unchanged"}
            or rows[0].get("httpStatus") not in {200, 202} or "error" in rows[0]
            or (rows[0]["status"] == "unchanged" and rows[0]["httpStatus"] != 200)):
        raise RuntimeError(f"Rust download action did not accept captured job {download_id}")
    return rows[0]


def download_part_totals(base_url: str, api_key: str, download_id: str) -> dict[str, int]:
    """Stream part pages with constant retained memory; count presence and verification separately."""
    cursor = None
    previous_index = -1
    totals = {"partCount": 0, "presentBytes": 0, "verifiedBytes": 0}
    while True:
        query = {"limit": 200}
        if cursor is not None:
            query["cursor"] = cursor
        page = request_json(base_url, "GET", f"/api/v1/downloads/{download_id}/parts?{urllib.parse.urlencode(query)}", api_key)
        rows, meta = page.get("data"), page.get("meta")
        if (not isinstance(rows, list) or len(rows) > 200 or not isinstance(meta, dict)
                or type(meta.get("hasMore")) is not bool or "nextCursor" not in meta):
            raise RuntimeError("Rust download parts returned an invalid bounded page")
        for row in rows:
            if (not isinstance(row, dict) or type(row.get("index")) is not int or row["index"] <= previous_index
                    or type(row.get("sizeBytes")) is not int or row["sizeBytes"] < 0
                    or type(row.get("presentBytes")) is not int or not 0 <= row["presentBytes"] <= row["sizeBytes"]
                    or type(row.get("complete")) is not bool):
                raise RuntimeError("Rust download parts lost ordering or byte invariants")
            previous_index = row["index"]
            totals["partCount"] += 1
            totals["presentBytes"] += row["presentBytes"]
            if row["complete"]:
                totals["verifiedBytes"] += row["sizeBytes"]
        next_cursor = meta["nextCursor"]
        if not meta["hasMore"]:
            if next_cursor is not None:
                raise RuntimeError("Rust terminal part page retained a cursor")
            return totals
        if not rows or not isinstance(next_cursor, str) or not 0 < len(next_cursor) <= 512 or next_cursor == cursor:
            raise RuntimeError("Rust download part cursor did not advance")
        cursor = next_cursor


@dataclass
class PayloadProgress:
    """Credit only new present or verified bytes from the admitted payload."""

    size: int
    started: float = field(default_factory=lambda: time.monotonic())
    last_progress: float | None = None
    high_water: dict[str, int] = field(default_factory=dict)

    def observe(self, observed: dict[str, object]) -> None:
        for key in ("presentBytes", "verifiedBytes"):
            value = observed.get(key)
            if type(value) is int and self.high_water.get(key, 0) < value <= self.size:
                self.high_water[key] = value
                self.last_progress = time.monotonic()

    def credited_seconds(self) -> float:
        return 0.0 if self.last_progress is None else self.last_progress - self.started


class WaitDeadlineExceeded(RuntimeError):
    """A polling deadline expired without a successful probe."""


def wait_for(
    probe,
    *,
    timeout_seconds: float,
    interval_seconds: float,
    description: str,
    retry_exceptions: tuple[type[Exception], ...] = (Exception,),
    extend_seconds: Callable[[], float] | None = None,
):
    """Poll until non-None, optionally crediting observed work against the deadline."""

    deadline = time.monotonic() + timeout_seconds
    last_error = None
    while time.monotonic() <= deadline + (extend_seconds() if extend_seconds is not None else 0):
        try:
            result = probe()
            if result is not None:
                return result
        except Exception as exc:  # noqa: BLE001 - diagnostics preserve the last probe failure
            if not isinstance(exc, retry_exceptions):
                raise
            last_error = exc
        time.sleep(interval_seconds)
    if last_error is not None:
        raise WaitDeadlineExceeded(f"Timed out waiting for {description}: {last_error}") from last_error
    raise WaitDeadlineExceeded(f"Timed out waiting for {description}.")


def wait_for_rest_ready(
    base_url: str,
    process: subprocess.Popen[str],
    log_path: Path,
    api_key: str,
    timeout_seconds: float,
) -> dict[str, object]:
    """Waits until the Rust REST API is reachable and the process is still alive."""

    def probe() -> dict[str, object] | None:
        if process.poll() is not None:
            tail = log_path.read_text(encoding="utf-8", errors="replace")[-2000:] if log_path.exists() else ""
            raise RuntimeError(f"emulebb-rust exited early with code {process.returncode}: {tail}")
        try:
            return request_json(base_url, "GET", "/api/v1/app", api_key)
        except (OSError, urllib.error.URLError, RuntimeError):
            return None

    return wait_for(
        probe,
        timeout_seconds=timeout_seconds,
        interval_seconds=0.5,
        description="emulebb-rust REST ready",
        retry_exceptions=(),  # The probe handles connection errors. Process exit is terminal.
    )


def shared_port_evidence(status: dict, address: str, port: int) -> dict:
    """Require two real sockets and an independent HighID verdict in the isolated lane."""
    network = status["network"]["diagnostics"]
    expected = f"{address}:{port}"
    endpoints = {item["role"]: item for item in network["endpoints"]}
    if (status["stats"].get("ed2kHighId") is not True or network["ed2kServerVerdict"] != "high_id"
            or network["readiness"] != "ready" or set(endpoints) != {"ed2k_peer_tcp", "kad_udp"}
            or len(network["endpoints"]) != 2):
        raise RuntimeError("The isolated shared-port lane requires HighID and both listeners")
    if any(item["localAddress"] != expected or item["advertisedPort"] != port
           or item["gatewayGrant"] is not None for item in endpoints.values()):
        raise RuntimeError("Expected both direct peer transports at the selected shared endpoint")
    return {"tcp": expected, "udp": expected, "ed2kHighId": True}


def wait_for_ed2k_connected(base_url: str, api_key: str, timeout_seconds: float) -> dict[str, object]:
    """Waits until the Rust client reports an ED2K server connection."""

    def probe() -> dict[str, object] | None:
        data = request_json(base_url, "GET", "/api/v1/status", api_key)
        stats = data.get("stats") if isinstance(data, dict) else None
        if isinstance(stats, dict) and stats.get("ed2kConnected") is True:
            return data
        return None

    return wait_for(
        probe,
        timeout_seconds=timeout_seconds,
        interval_seconds=0.5,
        description="emulebb-rust ED2K connected",
    )


def wait_for_server_list_metadata(
    base_url: str,
    api_key: str,
    *,
    current_server_address: str,
    current_server_port: int,
    metadata_server_address: str,
    metadata_server_port: int,
    expected_name: str,
    expected_description: str,
    expected_users: int | None = None,
    expected_files: int | None = None,
    timeout_seconds: float,
) -> dict[str, object]:
    """Waits for one server-list entity while independently proving the active server."""

    last_status: dict[str, object] = {}

    def probe() -> dict[str, object] | None:
        status = request_json(base_url, "GET", "/api/v1/status", api_key)
        nested = status.get("servers")
        connection_status = nested if isinstance(nested, dict) else status
        # WHY: The fixture knows an endpoint, while REST entity routes use
        # each client's own server ID. These isolated profiles have one page.
        servers = api_rows(request_json(base_url, "GET", "/api/v1/servers", api_key), "servers")
        server_entity = next(
            (
                server for server in servers
                if str(server.get("address") or "").casefold() == metadata_server_address.casefold()
                and server.get("port") == metadata_server_port
            ),
            {},
        )
        last_status.clear()
        last_status.update(
            {
                "connectionStatus": connection_status,
                "serverEntity": server_entity,
            }
        )
        current = (
            connection_status.get("currentServer")
            if isinstance(connection_status.get("currentServer"), dict)
            else {}
        )
        users = server_entity.get("users")
        files = server_entity.get("files")
        counters_valid = all(
            isinstance(value, int) and not isinstance(value, bool) and value >= 0
            for value in (users, files)
        )
        counters_match = bool(
            counters_valid
            and (expected_users is None or users == expected_users)
            and (expected_files is None or files == expected_files)
        )
        if (
            connection_status.get("connected") is True
            and current.get("current") is True
            and str(current.get("address") or "").casefold()
            == current_server_address.casefold()
            and current.get("port") == current_server_port
            and server_entity.get("name") == expected_name
            and server_entity.get("description") == expected_description
            and counters_match
        ):
            return {
                "connectionStatus": connection_status,
                "serverEntity": server_entity,
            }
        return None

    try:
        return wait_for(
            probe,
            timeout_seconds=timeout_seconds,
            interval_seconds=0.25,
            description="applied ED2K server-list metadata",
        )
    except RuntimeError as exc:
        detail = json.dumps(last_status, sort_keys=True, separators=(",", ":"))
        raise RuntimeError(f"{exc} Last normalized server state: {detail}") from exc


def parse_search_size(value: object) -> int | None:
    """Read the native search byte-count contract without coercing JSON numbers."""
    if not isinstance(value, str) or not 1 <= len(value) <= 20 or not value.isascii() or not value.isdecimal():
        return None
    size = int(value)
    return size if str(size) == value and size <= 2**64 - 1 else None


def read_search_snapshot(base_url: str, api_key: str, search_id: str) -> dict[str, object]:
    path = f"/api/v1/searches/{search_id}"
    header = request_json(base_url, "GET", path, api_key)
    page = request_json(base_url, "GET", f"{path}/results?limit=200", api_key)
    return {**header, "items": page["data"], "total": header["resultCount"]}


def wait_for_server_search_result(
    base_url: str,
    api_key: str,
    *,
    query: str,
    transfer_hash: str,
    timeout_seconds: float,
) -> dict[str, object]:
    """Waits until a fresh Rust server search returns the exact file hash."""

    observations: list[dict[str, object]] = []
    normalized_hash = transfer_hash.lower()

    def probe() -> dict[str, object] | None:
        created = request_json(
            base_url,
            "POST",
            "/api/v1/searches",
            api_key,
            {"query": query, "method": "server", "type": ""},
        )
        search_id = str(created.get("id") or "")
        if not search_id:
            return None
        search = created
        result_count = 0
        deadline = time.time() + 35.0
        while True:
            search = read_search_snapshot(base_url, api_key, search_id)
            items = search.get("items")
            result_count = len(items) if isinstance(items, list) else 0
            if isinstance(items, list):
                for result in items:
                    if (
                        isinstance(result, dict)
                        and str(result.get("hash") or "").lower() == normalized_hash
                    ):
                        observations.append(
                            {
                                "result_count": result_count,
                                "observed_at": round(time.time(), 3),
                            }
                        )
                        return {
                            "search": search,
                            "result": result,
                            "observations": observations[-20:],
                        }
            status = str(search.get("status") or "")
            if status in {"complete", "completed", "error"} or time.time() >= deadline:
                break
            time.sleep(0.5)
        observations.append(
            {
                "result_count": result_count,
                "observed_at": round(time.time(), 3),
            }
        )
        return None

    return wait_for(
        probe,
        timeout_seconds=timeout_seconds,
        interval_seconds=1.0,
        description=f"emulebb-rust server search result {normalized_hash}",
    )


def run_single_server_search(
    base_url: str,
    api_key: str,
    *,
    query: str,
    criteria: ed2k_wire.ServerSearchCriteria,
    expected_hash: str,
    expected_name: str,
    expected_size: int,
    timeout_seconds: float,
    mfc: bool = False,
) -> dict[str, object]:
    """Runs exactly one server search and requires one exact result row."""

    search_request: dict[str, object] = {
        "query": query,
        "method": "server",
        "type": "",
    }
    if criteria.min_size_bytes is not None:
        search_request["minSizeBytes"] = criteria.min_size_bytes if mfc else str(criteria.min_size_bytes)
    if criteria.max_size_bytes is not None:
        search_request["maxSizeBytes"] = criteria.max_size_bytes if mfc else str(criteria.max_size_bytes)
    try:
        created = request_json(
            base_url,
            "POST",
            "/api/v1/searches",
            api_key,
            search_request,
        )
    except Exception as exc:  # noqa: BLE001 - preserve the failed REST stimulus
        raise ServerSearchFailure(
            f"Deterministic server search creation failed: {exc}",
            {
                "request": search_request,
                "searchId": None,
                "created": {},
                "search": {},
                "result": None,
                "observations": [],
            },
        ) from exc
    search_id = str(created.get("id") or "")
    if not search_id:
        raise ServerSearchFailure(
            "Deterministic server search creation returned no search ID.",
            {
                "request": search_request,
                "searchId": None,
                "created": created,
                "search": {},
                "result": None,
                "observations": [],
            },
        )
    normalized_hash = expected_hash.casefold()
    deadline = time.time() + timeout_seconds
    observations: list[dict[str, object]] = []

    def failure(
        message: str,
        search: dict[str, object],
        matches: list[dict[str, object]],
    ) -> ServerSearchFailure:
        return ServerSearchFailure(
            message,
            {
                "request": search_request,
                "searchId": search_id,
                "created": created,
                "search": search,
                "result": matches[0] if len(matches) == 1 else None,
                "observations": observations[-20:],
            },
        )

    while True:
        try:
            if mfc:
                search = request_json(
                    base_url, "GET", f"/api/v1/searches/{search_id}?limit=200&offset=0", api_key
                )
            else:
                search = read_search_snapshot(base_url, api_key, search_id)
        except Exception as exc:  # noqa: BLE001 - preserve the created search identity
            raise failure(
                f"Deterministic server search result request failed: {exc}",
                {},
                [],
            ) from exc
        items = search.get("items")
        rows = items if isinstance(items, list) else []
        observations.append(
            {
                "status": str(search.get("status") or ""),
                "resultCount": len(rows),
                "observedAt": round(time.time(), 3),
            }
        )
        matches = [
            row
            for row in rows
            if isinstance(row, dict)
            and str(row.get("hash") or "").casefold() == normalized_hash
            and row.get("displayName", row.get("name")) == expected_name
            and row.get("sizeBytes", row.get("size")) == (expected_size if mfc else str(expected_size))
        ]
        if len(matches) > 1:
            raise failure(
                "Deterministic server search returned duplicate exact result rows.",
                search,
                matches,
            )
        status = str(search.get("status") or "").casefold()
        if len(matches) == 1 and status in {"complete", "completed"}:
            return {
                "request": search_request,
                "searchId": search_id,
                "created": created,
                "search": search,
                "result": matches[0],
                "observations": observations[-20:],
            }
        if status in {"complete", "completed", "error"}:
            raise failure(
                "Deterministic server search completed without the exact published file.",
                search,
                matches,
            )
        if time.time() >= deadline:
            raise failure(
                "Deterministic server search timed out before an exact result.",
                search,
                matches,
            )
        time.sleep(0.25)


def file_sha256(path: Path) -> str:
    """Returns the SHA-256 digest of one file."""

    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def ed2k_link_with_source(
    link: str,
    source_ip: str,
    source_port: int,
    user_hash: str | None = None,
    connect_options: int | None = None,
) -> str:
    """Appends one stock-compatible direct source hint to an ED2K file link."""

    if not link.startswith("ed2k://|file|") or not link.endswith("|/"):
        raise RuntimeError(f"Cannot append source hint to malformed ED2K link: {link!r}")
    if connect_options is not None and user_hash is None:
        raise RuntimeError("ED2K source connect options require a peer user hash.")
    if connect_options is not None and not 0 <= connect_options <= 0xFF:
        raise RuntimeError(f"ED2K source connect options must fit in one byte, got {connect_options}.")
    source = f"{source_ip}:{source_port}"
    if user_hash:
        # aMule file links mark the following peer hash in the options byte.
        source = f"{source}:{(connect_options or 0) | 0x80}:{user_hash}"
    return f"{link[:-2]}|sources,{source}|/"


def wait_for_download_completed(
    base_url: str,
    api_key: str,
    download_id: str,
    *,
    expected_hash: str,
    expected_size: int,
    expected_sha256: str,
    expected_delivery_path: Path,
    timeout_seconds: float,
    request_detail: Callable[[], dict] | None = None,
) -> dict[str, object]:
    """Require retained terminal completion and exact delivered bytes for one job."""

    observations: list[dict[str, object]] = []

    def probe() -> dict[str, object] | None:
        data = (request_json(base_url, "GET", f"/api/v1/downloads/{download_id}", api_key)
                if request_detail is None else request_detail())
        row = dict(data)
        row["observed_at"] = round(time.time(), 3)
        delivery = data.get("delivery")
        delivered_path = (Path(delivery["path"]) if isinstance(delivery, dict)
                          and isinstance(delivery.get("path"), str) else None)
        row["delivered_file_exists"] = delivered_path.is_file() if delivered_path else False
        row["delivered_file_size"] = delivered_path.stat().st_size if delivered_path and delivered_path.is_file() else 0
        observations.append(row)
        if (
            data.get("id") == download_id
            and data.get("hash") == expected_hash.lower()
            and data.get("state") == "completed"
            and type(data.get("completedAt")) is int
            and data["completedAt"] >= 0
            and data.get("payloadVerified") is True
            and data.get("sizeBytes") == expected_size
            and isinstance(delivery, dict)
            and delivery.get("state") == "delivered"
            and delivery.get("ownership") in ("owned", "unowned")
            and delivered_path is not None
            and delivered_path.resolve() == expected_delivery_path.resolve()
            and delivered_path.is_file()
            and delivered_path.stat().st_size == expected_size
            and file_sha256(delivered_path) == expected_sha256
        ):
            return {**row, "deliveryOwnership": delivery["ownership"], "observations": observations[-20:]}
        return None

    return wait_for(
        probe,
        timeout_seconds=timeout_seconds,
        interval_seconds=1.0,
        description=f"emulebb-rust download {download_id} completion",
        **({"retry_exceptions": ()} if request_detail is not None else {}),
    )


def require_library_file(items: Iterable[dict[str, object]], file_name: str) -> dict[str, object]:
    """Find the exact accepted label in current thin library rows."""
    for item in items:
        if item.get("displayName") == file_name:
            return item
    raise RuntimeError(f"Rust library response did not include {file_name}.")


def publish_shared_tree(
    base_url: str,
    api_key: str,
    *,
    root: Path | str,
    file_name: str,
    timeout_seconds: float = 60.0,
    observe_pending: Callable[[], float] | None = None,
) -> dict[str, object]:
    """Configures one current Rust shared-directory root and returns the matched file row."""

    directories = request_json(
        base_url,
        "POST",
        "/api/v1/library/roots",
        api_key,
        {"path": str(root), "watchEnabled": False},
    )
    reload_result = request_json(
        base_url,
        "POST",
        "/api/v1/library/scan",
        api_key,
    )
    from collections import deque
    from .rust_rest_contract import iter_library_files
    observations: deque[dict[str, object]] = deque(maxlen=20)
    progress_credit = 0.0

    def resolve_shared_file() -> tuple[dict[str, object], dict[str, object]] | None:
        nonlocal progress_credit
        last_page: dict[str, object] = {}
        def fetch(path: str) -> dict[str, object]:
            nonlocal last_page
            last_page = request_json(base_url, "GET", "/api/v1" + path, api_key)
            rows, meta = last_page.get("data"), last_page.get("meta", {})
            observations.append({"count": len(rows) if isinstance(rows,list) else None,
                                 "total": meta.get("total"), "observedAt": round(time.time(),3)})
            return last_page
        rows = iter_library_files(fetch, view="shared", root_id=str(directories["id"]),
                                  search=file_name if len(file_name)>=3 else None, count_total=True)
        for row in rows:
            if row["displayName"] != file_name:
                continue
            detail = request_json(base_url, "GET", f"/api/v1/library/files/{row['hash']}", api_key)
            if not str(detail.get("ed2kLink") or "").startswith("ed2k://|file|"):
                raise RuntimeError(f"Rust library detail for {file_name} did not expose an ED2K link")
            return last_page, detail
        if observe_pending is not None:
            progress_credit = observe_pending()
        return None

    shared_files, shared_file = wait_for(
        resolve_shared_file,
        timeout_seconds=timeout_seconds,
        interval_seconds=1.0,
        description=f"Rust shared file {file_name}",
        **({"extend_seconds": lambda: progress_credit, "retry_exceptions": ()} if observe_pending is not None else {}),
    )
    return {
        "directories": directories,
        "reload": reload_result,
        "sharedFiles": {
            "count": len(shared_files["data"]),
            "matched": shared_file,
            "observations": list(observations),
        },
    }


def start_client(
    *,
    repo: Path,
    executable: Path | None,
    profile_dir: Path,
    log_path: Path,
) -> tuple[subprocess.Popen[str], str, Path]:
    """Starts Rust from a staged executable when present, otherwise through Cargo."""

    if executable is not None and executable.is_file():
        return rust_client.start_rust_client_executable(executable, profile_dir, log_path), "executable", executable
    return rust_client.start_rust_client(repo, profile_dir, log_path), "cargo", repo
