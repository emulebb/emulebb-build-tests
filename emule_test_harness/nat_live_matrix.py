"""Capability-aware live NAT backend matrix shared by Rust smoke lanes."""

from __future__ import annotations

import ipaddress
import re
import time
from collections.abc import Callable
from typing import Any
from urllib.parse import urlsplit

from .rust_rest_contract import settings_patch


PCP_BACKEND = "pcp-natpmp"
UPNP_BACKEND = "upnp"
PCP_PROTOCOLS = {"pcp_v2", "pcp_v1", "nat_pmp_v0"}
# Match the established hide.me live-wire lane.  The provider IGD rejects the
# classic eMule ports in some regions, while these fixed high ports remain below
# the Linux/Windows dynamic ranges and are accepted by both NAT-PMP and UPnP.
LIVE_ED2K_PORT = 41662
LIVE_KAD_PORT = 41672


def tunnel_ipv4(address_output: str) -> str:
    match = re.search(r"\binet\s+([0-9.]+)/", address_output)
    if not match:
        raise RuntimeError("tun0 did not expose a parseable IPv4 address")
    return str(ipaddress.IPv4Address(match.group(1)))


def tunnel_gateway(route_output: str, configured_gateway: str | None = None) -> str:
    if configured_gateway:
        return str(ipaddress.IPv4Address(configured_gateway))
    match = re.search(r"\bvia\s+([0-9.]+)", route_output)
    if not match:
        match = re.search(
            r"(?m)^(\d{1,3}(?:\.\d{1,3}){3})\s+dev\s+tun0\s+scope\s+link(?:\s|$)",
            route_output,
        )
    if not match:
        raise RuntimeError("tun0 route table did not expose a PCP/NAT-PMP gateway")
    return str(ipaddress.IPv4Address(match.group(1)))


def igd_ipv4(igd_url_or_ip: str) -> str:
    parsed = urlsplit(igd_url_or_ip)
    candidate = parsed.hostname if parsed.scheme else igd_url_or_ip
    if not candidate:
        raise RuntimeError("IGD URL did not contain a host")
    try:
        return str(ipaddress.IPv4Address(candidate))
    except ipaddress.AddressValueError as exc:
        raise RuntimeError("IGD host must be an explicit IPv4 address") from exc


def matrix_cases(
    forced_pcp_server_ip: str = "192.0.2.1",
    *,
    bind_ip: str | None = None,
    pcp_server_ip: str | None = None,
    igd_ip: str | None = None,
) -> tuple[dict[str, Any], ...]:
    """Returns the four required live NAT configurations in execution order."""

    return (
        {
            "name": "default-auto",
            "backendOrder": None,
            "bindIp": bind_ip,
            "pcpServerIp": pcp_server_ip,
            "igdIp": igd_ip,
            "expectedBackends": [PCP_BACKEND, UPNP_BACKEND],
            "attemptedBackends": [PCP_BACKEND, UPNP_BACKEND],
        },
        {
            "name": "pcp-only",
            "backendOrder": [PCP_BACKEND],
            "bindIp": bind_ip,
            "pcpServerIp": pcp_server_ip,
            "igdIp": igd_ip,
            "expectedBackends": [PCP_BACKEND],
            "attemptedBackends": [PCP_BACKEND],
        },
        {
            "name": "miniupnpc-only",
            "backendOrder": [UPNP_BACKEND],
            "bindIp": bind_ip,
            "pcpServerIp": None,
            "igdIp": igd_ip,
            "expectedBackends": [UPNP_BACKEND],
            "attemptedBackends": [UPNP_BACKEND],
        },
        {
            "name": "forced-pcp-failure-miniupnpc-fallback",
            "backendOrder": [PCP_BACKEND, UPNP_BACKEND],
            "bindIp": bind_ip,
            "pcpServerIp": forced_pcp_server_ip,
            "igdIp": igd_ip,
            "expectedBackends": [UPNP_BACKEND],
            "attemptedBackends": [PCP_BACKEND, UPNP_BACKEND],
        },
    )


def settings_values(case: dict[str, Any]) -> dict[str, Any]:
    """Return current product values for one restart-bound NAT case."""
    nat = {"enabled": True, "requireInitialMapping": False,
           "pcpServerIp": case["pcpServerIp"], "igdIp": case["igdIp"]}
    if case["backendOrder"] is not None:
        nat["backendOrder"] = list(case["backendOrder"])
    return {"security": {"obfuscationEnabled": False}, "network": {
        "p2p": {"bindIp": case["bindIp"], "tcpPort": LIVE_ED2K_PORT, "udpPort": LIVE_KAD_PORT},
        "nat": nat}}


def _response_data(payload: dict[str, Any]) -> dict[str, Any]:
    data = payload.get("data")
    if not isinstance(data, dict):
        raise RuntimeError("REST response requires an object data envelope")
    return data


def _verify_values(actual: dict[str, Any], expected: dict[str, Any], *, saved: bool) -> None:
    """Require each selected current value to be retained or effective."""
    for key, value in expected.items():
        if isinstance(value, dict):
            _verify_values(actual[key], value, saved=saved)
        elif (actual[key]["value"] if saved else actual[key]) != value:
            raise RuntimeError(f"NAT settings did not retain or apply the requested {key}")


def _ipv4_socket(value: object) -> tuple[str, int]:
    """Read the IPv4 endpoint used by a gateway grant."""
    if not isinstance(value, str):
        raise ValueError("missing IPv4 endpoint")
    address, _, port = value.rpartition(":")
    number = int(port)
    if not 1 <= number <= 65535:
        raise ValueError("mapping port is out of range")
    return str(ipaddress.IPv4Address(address)), number


def _grant_evidence(
    mappings: list[object], backend: str, bind_ip: str | None, failures: list[str],
) -> list[dict[str, object]]:
    """Require one current grant per listener and record any port translation."""
    evidence = []
    for name, protocol, port in (
        ("ed2k_tcp", "tcp", LIVE_ED2K_PORT),
        ("kad_udp", "udp", LIVE_KAD_PORT),
    ):
        matching = [row for row in mappings if isinstance(row, dict) and row.get("name") == name]
        if len(matching) != 1:
            failures.append(f"expected exactly one {name} grant")
            continue
        row = matching[0]
        if row.get("backend") != backend or row.get("protocol") != protocol:
            failures.append(f"{name} grant did not match the selected backend and transport")
            continue
        try:
            address, local_port = _ipv4_socket(row.get("localAddr"))
            _, external_port = _ipv4_socket(row.get("externalAddr"))
        except ValueError:
            failures.append(f"{name} grant reported an invalid local or external endpoint")
            continue
        if local_port != port or (bind_ip is not None and address != bind_ip):
            failures.append(f"{name} grant did not map the configured local listener")
            continue
        kind = row.get("leaseKind")
        expires = row.get("leaseExpiresInSecs")
        if kind == "finite":
            valid_lease = type(expires) is int and expires >= 0
        else:
            valid_lease = (
                kind in ("permanent", "unknown")
                and "leaseExpiresInSecs" in row and expires is None
            )
        if not valid_lease:
            failures.append(f"{name} grant reported an invalid lease lifetime")
            continue
        evidence.append({
            "name": name,
            "protocol": protocol,
            "localPort": local_port,
            "externalPort": external_port,
            "translated": local_port != external_port,
            "leaseKind": kind,
            "leaseExpiresInSecs": expires,
        })
    return evidence


def evaluate_case(
    case: dict[str, Any],
    status_payload: dict[str, Any],
    *,
    duration_seconds: float,
    daemon_alive: bool,
    maximum_seconds: float,
    require_supported: bool = False,
) -> dict[str, Any]:
    """Classifies supported and cleanly unsupported live-network outcomes."""

    status = _response_data(status_payload)
    mappings = status.get("mappings") or []
    if not isinstance(mappings, list):
        mappings = []
    backend = status.get("backend")
    protocol = status.get("protocol")
    error = str(status.get("lastError") or "")
    result: dict[str, Any] = {
        "name": case["name"],
        "backendOrder": case["backendOrder"],
        "bindIp": case["bindIp"],
        "pcpServerIp": case["pcpServerIp"],
        "igdIp": case["igdIp"],
        "durationSeconds": round(duration_seconds, 3),
        "daemonAlive": daemon_alive,
        "enabled": bool(status.get("enabled")),
        "gatewayDiscovered": bool(status.get("gatewayDiscovered")),
        "backend": backend,
        "protocol": protocol,
        "mappingCount": len(mappings),
        "lastError": error or None,
    }
    failures: list[str] = []
    if not daemon_alive:
        failures.append("daemon exited during NAT reconciliation")
    if duration_seconds > maximum_seconds:
        failures.append(
            f"case exceeded the {maximum_seconds:g}s bounded-execution limit"
        )
    if not result["enabled"]:
        failures.append("NAT status did not remain enabled")
    if status.get("pcpServerIp") != case["pcpServerIp"]:
        failures.append("status did not report the configured PCP server override")
    if status.get("bindIp") != case["bindIp"]:
        failures.append("status did not report the configured NAT bind address")
    if status.get("igdIp") != case["igdIp"]:
        failures.append("status did not report the configured IGD address")

    supported = (
        result["gatewayDiscovered"]
        and len(mappings) >= 2
        and backend in case["expectedBackends"]
    )
    if supported:
        if backend == PCP_BACKEND and protocol not in PCP_PROTOCOLS:
            failures.append(f"PCP backend reported unexpected protocol {protocol!r}")
        if backend == UPNP_BACKEND and protocol != "upnp_igd":
            failures.append(f"UPnP backend reported unexpected protocol {protocol!r}")
        result["grants"] = _grant_evidence(mappings, backend, case["bindIp"], failures)
        result["capability"] = "supported"
    else:
        expected_attempts = len(case["attemptedBackends"])
        attempts = re.match(r"NAT reconcile failed after (\d+) backends?:", error)
        if not error:
            failures.append("unsupported result did not retain a diagnostic error")
        elif attempts is None or int(attempts.group(1)) != expected_attempts:
            failures.append(f"diagnostic did not prove {expected_attempts} backend attempt(s)")
        if backend is not None or mappings:
            failures.append("partial mapping state remained after an unsupported result")
        if require_supported:
            failures.append("required live NAT capability was unsupported")
        result["capability"] = "unsupported"

    result["passed"] = not failures
    if failures:
        result["failures"] = failures
    return result


def _advertised_ports(
    nat_payload: dict[str, Any], network_payload: dict[str, Any],
) -> tuple[dict[str, int], list[str]]:
    """Correlate reported advertisements with the current grants by listener."""
    diagnostics = _response_data(network_payload)["diagnostics"]
    if diagnostics["readiness"] != "ready":
        return {}, ["P2P listeners are not ready"]
    endpoints = diagnostics["endpoints"]
    mappings = _response_data(nat_payload)["mappings"]
    ports = {}
    failures = []
    for name, role in (("ed2k_tcp", "ed2k_peer_tcp"), ("kad_udp", "kad_udp")):
        endpoint_matches = [row for row in endpoints if row["role"] == role]
        mapping_matches = [row for row in mappings if row["name"] == name]
        if len(endpoint_matches) != 1 or len(mapping_matches) != 1:
            failures.append(f"expected one {role} endpoint and one {name} grant")
            continue
        endpoint = endpoint_matches[0]
        mapping = mapping_matches[0]
        grant = endpoint["gatewayGrant"]
        external = mapping["externalAddr"]
        _, external_port = _ipv4_socket(external)
        if (endpoint["localAddress"] != mapping["localAddr"] or not grant
                or grant["backend"] != mapping["backend"]
                or grant["externalAddress"] != external
                or grant["leaseKind"] != mapping["leaseKind"]):
            failures.append(f"{role} endpoint did not report the current gateway grant")
            continue
        if endpoint["advertisedPort"] != external_port:
            failures.append(f"{role} advertised port did not match the gateway grant")
            continue
        ports[role] = external_port
    return ports, failures


def shared_listener_evidence(
    network: dict[str, Any], bind_ip: str, port: int, *, backends: tuple[str, ...],
) -> dict[str, Any]:
    """Check the live socket pair. Keep grant, advertisement and witness distinct."""
    diag = network["diagnostics"]
    if (network["binding"]["activeConfiguredAddress"] != bind_ip or diag["readiness"] != "ready"):
        raise RuntimeError("shared listeners are not ready on the selected address")
    results = {}
    for role, protocol in (("ed2k_peer_tcp", "tcp"), ("kad_udp", "udp")):
        matches = [row for row in diag["endpoints"] if row["role"] == role]
        if len(matches) != 1 or network["ports"][protocol] != port:
            raise RuntimeError(f"expected one configured {protocol} listener")
        endpoint = matches[0]
        if _ipv4_socket(endpoint["localAddress"]) != (bind_ip, port):
            raise RuntimeError(f"incorrect active {protocol} listener")
        advertised = endpoint["advertisedPort"]
        if type(advertised) is not int or not 1 <= advertised <= 65535:
            raise RuntimeError(f"invalid {protocol} advertisement")
        grant = endpoint["gatewayGrant"]
        evidence = {"localPort": port, "advertisedPort": advertised, "grant": None}
        expected_port = port
        if grant is not None:
            _, mapped = _ipv4_socket(grant["externalAddress"])
            if grant["backend"] not in backends:
                raise RuntimeError(f"unexpected {protocol} mapping owner")
            expected_port = mapped
            evidence["grant"] = {
                "backend": grant["backend"], "externalPort": mapped,
                "leaseKind": grant["leaseKind"], "leaseExpiresInSecs": grant["leaseExpiresInSecs"],
            }
        inbound = endpoint["inbound"]
        if inbound["status"] == "peer_verified" and protocol == "udp":
            _, observed = _ipv4_socket(inbound["externalAddress"])
            if observed != advertised:
                raise RuntimeError(f"stale {protocol} inbound evidence")
            # A peer-confirmed UDP route takes precedence over the gateway's suggestion.
            expected_port = observed
            evidence["verifiedPort"] = observed
        elif inbound["status"] != "unknown":
            raise RuntimeError(f"unknown {protocol} inbound verdict")
        if advertised != expected_port:
            raise RuntimeError(f"stale {protocol} advertisement")
        results[protocol] = evidence
    return results


def shared_port_evidence(
    status_payload: dict[str, Any], tunnel_ip: str, port: int, *, exit_policy: list[str] | None = None,
) -> dict[str, Any]:
    """Require both pinned listeners. Report grants and inbound evidence separately."""
    data = _response_data(status_payload)
    network = data["network"]
    guard = network["vpnGuard"]
    binding = network["binding"]
    diag = network["diagnostics"]
    if (guard["mode"] != "block" or guard["startupBlocked"] is not False
            or set(guard["allowedPublicIpCidrs"]) != set(exit_policy or ())
            or binding["activeInterfaceName"] != "tun0"
            or binding["activeConfiguredAddress"] != tunnel_ip):
        raise RuntimeError("shared listeners are not admitted on the guarded tunnel")
    if exit_policy:
        address = guard["publicIp"]
        if (guard["egressVerified"] is not True or not isinstance(address, str)
                or not any(ipaddress.IPv4Address(address) in ipaddress.IPv4Network(cidr) for cidr in exit_policy)):
            raise RuntimeError("guarded egress is not verified under the expected exit policy")
    if (data["stats"]["ed2kConnected"] is not True or data["kad"]["connected"] is not True
            or data["kad"]["contactCount"] <= 0):
        raise RuntimeError("live server and Kad sessions are required")
    verdicts = (diag["kadTcpVerdict"], diag["kadUdpVerdict"])
    if (any(value not in ("unknown", "open", "firewalled") for value in verdicts)
            or not isinstance(diag["ed2kCallbackRefreshPending"], bool)):
        raise RuntimeError("invalid callback or Kad listener evidence")
    return {
        "ed2kServerVerdict": diag["ed2kServerVerdict"],
        "ed2kCallbackRefreshPending": diag["ed2kCallbackRefreshPending"],
        "kadTcpVerdict": diag["kadTcpVerdict"],
        "kadUdpVerdict": diag["kadUdpVerdict"],
        "kadFirewallState": data["kad"]["firewallState"],
        "egressVerified": guard["egressVerified"],
        **shared_listener_evidence(network, tunnel_ip, port, backends=(PCP_BACKEND,)),
    }


def run_matrix(
    *,
    read_settings: Callable[[], dict[str, Any]],
    apply_settings: Callable[[dict[str, object]], dict[str, Any]],
    restart_daemon: Callable[[], None],
    read_nat_status: Callable[[], dict[str, Any]],
    read_network: Callable[[], dict[str, Any]],
    daemon_alive: Callable[[], bool],
    forced_pcp_server_ip: str = "192.0.2.1",
    bind_ip: str | None = None,
    pcp_server_ip: str | None = None,
    igd_ip: str | None = None,
    require_supported: bool = False,
    maximum_case_seconds: float = 60.0,
) -> dict[str, Any]:
    """Runs all four configurations, restarting between restart-required updates."""

    results = []
    for case in matrix_cases(
        forced_pcp_server_ip,
        bind_ip=bind_ip,
        pcp_server_ip=pcp_server_ip,
        igd_ip=igd_ip,
    ):
        started = time.monotonic()
        values = settings_values(case)
        reset = ("network.nat.backendOrder",) if case["backendOrder"] is None else ()
        updated = _response_data(apply_settings(settings_patch(
            read_settings(), set_values=values, reset=reset)))
        _verify_values(updated["saved"], values, saved=True)
        order = updated["saved"]["network"]["nat"]["backendOrder"]
        if reset and order["mode"] != "default":
            raise RuntimeError("Default NAT case did not reset the backend order")
        if updated["application"]["failed"]:
            raise RuntimeError("NAT settings application failed")
        restart_daemon()
        restarted = _response_data(read_settings())
        _verify_values(restarted["effective"], values, saved=False)
        if restarted["effective"]["network"]["nat"]["backendOrder"] != order["value"]:
            raise RuntimeError("NAT backend order did not apply after restart")
        if restarted["application"]["pendingRestart"] or restarted["application"]["failed"]:
            raise RuntimeError("NAT settings remain unapplied after restart")
        while True:
            status_payload = read_nat_status()
            alive = daemon_alive()
            elapsed = time.monotonic() - started
            if (_response_data(status_payload).get("lastRefreshUnixSecs") is None
                    and alive and elapsed < maximum_case_seconds):
                time.sleep(0.25)
                continue

            result = evaluate_case(
                case,
                status_payload,
                duration_seconds=elapsed,
                daemon_alive=alive,
                maximum_seconds=maximum_case_seconds,
                require_supported=require_supported,
            )
            if result["passed"] and result["capability"] == "supported":
                ports, failures = _advertised_ports(status_payload, read_network())
                if failures and time.monotonic() - started < maximum_case_seconds:
                    time.sleep(0.25)
                    continue
                result["advertisedPorts"] = ports
                if failures:
                    result["passed"] = False
                    result["failures"] = failures
            results.append(result)
            break

    return {
        "schema": "emulebb.rust-nat-live-matrix.v2",
        "protocolObfuscationEnabled": False,
        "caseCount": len(results),
        "supportedCount": sum(row["capability"] == "supported" for row in results),
        "unsupportedCount": sum(row["capability"] == "unsupported" for row in results),
        "passed": all(row["passed"] for row in results),
        "cases": results,
    }
