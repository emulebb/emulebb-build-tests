"""Select the public facts from a private, exact Gluetun provider test."""

import re


AUTHORITY_SCHEMA = "emulebb.rust.gluetun-provider-authority/1"
PROOF_SCHEMA = "emulebb.rust.gluetun-provider-smoke/2"
PUBLIC_IMAGE = "ghcr.io/emulebb/emulebb-rust@"
SHA256 = re.compile(r"[a-f0-9]{64}")
GIT_SHA = re.compile(r"[a-f0-9]{40}")
PLATFORMS = {"linux/amd64": "x64", "linux/arm64": "arm64"}
AUTHORITY_DIGESTS = ("baseCandidateManifestSha256", "bundleSha256", "archiveSha256", "composeSha256")
PRIVATE_CHECKS = (
    "tunnelHealthy", "p2pInterfacePinned", "webuiAndRest", "p2pConnectedThroughTunnel",
    "captureSensorPositive", "tunnelRecovered", "preExistingProjectsPreserved", "testProjectRemoved", "cleanTeardown",
    "sameDaemon", "tunnelInterfaceRecreated", "authenticatedRestContinuous",
    "ed2kHighId", "kadOpen", "tcpNatPmp", "udpNatPmp",
)
PUBLIC_CHECKS = (
    "authenticatedRestAndWebui", "freshProfileDns", "routedTraffic", "tunnelIsolation", "tunnelRecovery",
    "cleanTeardown", "sameDaemon", "tunnelInterfaceRecreated", "authenticatedRestContinuous",
    "ed2kHighId", "kadOpen", "tcpNatPmp", "udpNatPmp",
)


def check_authority(authority: dict) -> dict:
    expected_keys = {
        "schema", "provider", "transport", "releaseVersion", "sourceSha", "platform",
        "image", "imageConfigDigest", "gluetunImage", "dnsEndpoint", *AUTHORITY_DIGESTS,
    }
    if not isinstance(authority, dict) or set(authority) != expected_keys:
        raise ValueError("Expected the complete independently supplied Gluetun release authority")
    if (authority["schema"] != AUTHORITY_SCHEMA or authority["provider"] != "hide.me"
            or authority["transport"] != "openvpn" or authority["dnsEndpoint"] != "9.9.9.9:53"):
        raise ValueError("The selected provider proof is for the reviewed Hide.me OpenVPN DNS configuration")
    if (not isinstance(authority["releaseVersion"], str) or not re.fullmatch(
            r"[0-9]+\.[0-9]+\.[0-9]+[-+A-Za-z0-9.]*", authority["releaseVersion"])
            or not isinstance(authority["platform"], str) or authority["platform"] not in PLATFORMS
            or not isinstance(authority["sourceSha"], str) or GIT_SHA.fullmatch(authority["sourceSha"]) is None):
        raise ValueError("Gluetun release authority requires an exact release version, CPU, and source")
    if any(not isinstance(authority[key], str) or SHA256.fullmatch(authority[key]) is None
           for key in AUTHORITY_DIGESTS):
        raise ValueError("Gluetun release authority requires exact release inputs")
    for field, pattern in (
            ("image", re.escape(PUBLIC_IMAGE) + "sha256:[a-f0-9]{64}"),
            ("imageConfigDigest", r"sha256:[a-f0-9]{64}"),
            ("gluetunImage", r"qmcgaw/gluetun:[A-Za-z0-9.-]+@sha256:[a-f0-9]{64}"),
    ):
        if not isinstance(authority[field], str) or re.fullmatch(pattern, authority[field]) is None:
            raise ValueError(f"Gluetun release authority requires a pinned {field}")
    return authority


def verify_inputs(authority: dict, *, archive_sha256: str, compose_sha256: str, image: str,
                  gluetun_image: str | None, dns: str | None, has_override: bool) -> None:
    index = authority["image"].split("@", 1)[1]
    mirror = re.fullmatch(r"127\.0\.0\.1:([1-9][0-9]{0,4})/emulebb/emulebb-rust@" + re.escape(index), image)
    if (archive_sha256 != authority["archiveSha256"] or compose_sha256 != authority["composeSha256"]
            or (image != authority["image"] and (mirror is None or int(mirror[1]) > 65535))
            or gluetun_image != authority["gluetunImage"] or dns != authority["dnsEndpoint"] or has_override):
        raise ValueError("Provider proof requires the exact release archive, public Compose template and reviewed DNS")


def verify_app(authority: dict, *, image_id: str, platform: str, app: dict) -> None:
    if (image_id != authority["imageConfigDigest"] or platform != authority["platform"]
            or app.get("name") != "eMuleBB" or app.get("apiVersion") != "v1"
            or app.get("version") != authority["releaseVersion"] or app.get("build") != "release"
            or app.get("sourceRevision") != authority["sourceSha"]
            or app.get("platform") != PLATFORMS[platform]
            or not isinstance(app.get("lifecycle"), dict) or app["lifecycle"].get("state") != "running"):
        raise RuntimeError("The live provider run does not identify the exact release daemon and OCI config")


def public_receipt(authority: dict, private: dict) -> dict:
    authority = check_authority(authority)
    if (private.get("status") != "passed" or private.get("recoveryMode") != "automatic-in-place"
            or private.get("rustRestartedForNamespaceRecovery") is not None
            or any(private.get(key) is not True for key in PRIVATE_CHECKS)
            or type(private.get("offTunnelPacketCount")) is not int or private["offTunnelPacketCount"] != 0
            or private.get("gluetunImage") != authority["gluetunImage"]
            or private.get("freshComposeProfileDns") != authority["dnsEndpoint"]
            or private.get("releaseIdentityVerified") is not True
            or any(not isinstance(private.get(key), dict) or private[key].get("passed") is not True
                   for key in ("tunnelFailureAccounting", "recoveryAccounting"))):
        raise RuntimeError("Provider proof requires authenticated routed traffic, isolation, recovery and clean teardown")
    # Do not copy report strings or nested objects. The private report may contain addresses, paths,
    # packet samples, container IDs, connection logs, and provider-specific output.
    return {
        **{key: authority[key] for key in authority if key != "schema"},
        "schema": PROOF_SCHEMA, "status": "passed", "checks": dict.fromkeys(PUBLIC_CHECKS, True),
        "offTunnelPacketCount": 0,
    }
