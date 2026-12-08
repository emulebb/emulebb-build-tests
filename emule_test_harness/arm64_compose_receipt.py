"""Validate local ARM64 Compose guest reports recovered from a QEMU serial log."""

from __future__ import annotations

import argparse
import hashlib
from io import BytesIO
import json
from pathlib import Path
import re

from .portable_guest_receipt import (
    LINUX_POWEROFF,
    MAX_CONSOLE_BYTES,
    MAX_RECEIPT_BYTES,
    _clean_console,
    _decode_chunks,
    _object,
)

PLATFORM = "linux/arm64"
MAC = "52:54:00:86:42:01"
INDEX = "local-compose-index.json"
TEMPLATES = {"plain": "compose.example.yaml", "gluetun": "compose.gluetun.example.yaml"}
REPORTS = {lane: f"{lane}-smoke.json" for lane in TEMPLATES}
REQUIRED_FILES = {INDEX, *REPORTS.values()}
ALLOWED_FILES = REQUIRED_FILES | {"replay.log", "plain-smoke.log", "gluetun-smoke.log"}
MARKER = b"EMULEBB_ARM64_COMPOSE_"
BEGIN = re.compile(MARKER + rb"FILE_BEGIN ([a-z0-9.-]+) ([0-9a-f]{64})")
END = re.compile(MARKER + rb"FILE_END ([a-z0-9.-]+)")
EXIT = re.compile(MARKER + rb"EXIT=([0-9]{1,3})")
BASE64_LINE = re.compile(rb"[A-Za-z0-9+/=]+")


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _fields(value: object, expected: dict, subject: str) -> None:
    if not isinstance(value, dict):
        raise ValueError(f"{subject} must be a JSON object")
    for key, wanted in expected.items():
        if key not in value or type(value[key]) is not type(wanted) or value[key] != wanted:
            raise ValueError(f"{subject} {key} differs from expected evidence")


def _read_frames(console: bytes) -> dict[str, bytes]:
    files = {}
    current = None
    encoded = bytearray()
    guest_exit = None
    powered_down = False
    for raw_line in BytesIO(_clean_console(console).replace(b"\x00", b"")):
        line = raw_line.rstrip(b"\r\n")
        if match := BEGIN.fullmatch(line):
            name = match[1].decode("ascii")
            if current is not None or guest_exit is not None or name not in ALLOWED_FILES or name in files:
                raise ValueError("Unexpected ARM64 Compose file frame")
            current = name, match[2].decode("ascii")
            encoded.clear()
        elif match := END.fullmatch(line):
            if current is None or current[0].encode("ascii") != match[1]:
                raise ValueError("Mismatched ARM64 Compose frame end")
            if not encoded:
                raise ValueError("Empty ARM64 Compose frame")
            restored = _decode_chunks([bytes(encoded)])
            if _sha256(restored) != current[1]:
                raise ValueError("ARM64 Compose frame SHA-256 differs")
            files[current[0]] = restored
            current = None
        elif match := EXIT.fullmatch(line):
            if current is not None or guest_exit is not None:
                raise ValueError("Unexpected ARM64 Compose guest exit marker")
            guest_exit = int(match[1])
        elif line.startswith(MARKER):
            raise ValueError("Malformed ARM64 Compose guest marker")
        elif current is not None and line:
            if len(encoded) + len(line) > MAX_RECEIPT_BYTES * 2 or BASE64_LINE.fullmatch(line) is None:
                raise ValueError("Invalid ARM64 Compose frame content")
            encoded.extend(line)
        elif guest_exit is not None and LINUX_POWEROFF.fullmatch(line):
            powered_down = True
    if current is not None or guest_exit != 0 or not powered_down or REQUIRED_FILES - files.keys():
        raise ValueError("ARM64 Compose guest evidence is incomplete")
    return files


def _pins(authority: dict) -> dict:
    patterns = {
        "sourceSha": r"[0-9a-f]{40}",
        "harnessSha": r"[0-9a-f]{40}",
        "archiveSha256": r"[0-9a-f]{64}",
        "ociManifestDigest": r"sha256:[0-9a-f]{64}",
        "imageManifestDigest": r"sha256:[0-9a-f]{64}",
        "imageConfigDigest": r"sha256:[0-9a-f]{64}",
        "version": r"[0-9A-Za-z][0-9A-Za-z.+-]*",
    }
    for field, pattern in patterns.items():
        value = authority.get(field)
        if not isinstance(value, str) or re.fullmatch(pattern, value) is None:
            raise ValueError(f"ARM64 Compose authority requires a valid {field}")
    templates = authority.get("templateSha256")
    if not isinstance(templates, dict) or templates.keys() != set(TEMPLATES.values()) or any(
        not isinstance(digest, str) or re.fullmatch(r"[0-9a-f]{64}", digest) is None
        for digest in templates.values()
    ):
        raise ValueError("ARM64 Compose authority requires both exact template SHA-256 pins")
    return templates


def _validate_reports(files: dict[str, bytes], authority: dict) -> dict:
    templates = _pins(authority)
    index = _object(files[INDEX])
    _fields(index, {
        **{key: authority[key] for key in ("archiveSha256", "harnessSha", "ociManifestDigest", "sourceSha", "version")},
        "origin": "local-development", "publicationEligible": False, "registryCleanup": "passed", "platform": PLATFORM,
    }, INDEX)
    helpers = index.get("preloadedHelpersSha256")
    if "preloadedHelpersSha256" in authority:
        _fields(index, {"preloadedHelpersSha256": authority["preloadedHelpersSha256"]}, INDEX)
    if helpers is not None and (
        not isinstance(helpers, str) or re.fullmatch(r"[a-f0-9]{64}", helpers) is None
        or not isinstance(index.get("preloadedHelpers"), dict)
    ):
        raise ValueError("Invalid preloaded helper-image evidence")
    stages = index.get("stages")
    if not isinstance(stages, dict) or stages.keys() != REPORTS.keys():
        raise ValueError("ARM64 Compose index must contain both smoke stages")
    app = {
        "appVersion": authority["version"], "appBuild": "release",
        "appPlatform": "arm64", "appSourceRevision": authority["sourceSha"],
    }
    manifest = authority["ociManifestDigest"]
    runtime = {
        "status": "passed", "platform": PLATFORM, "releaseVersion": authority["version"],
        "runtimeExecution": "native", "cleanup": "passed",
        "image": f"ghcr.io/emulebb/emulebb-rust@{manifest}", "imageManifestDigest": authority["imageManifestDigest"],
        "imageConfigDigest": authority["imageConfigDigest"],
    }
    smoke_schemas = {}
    for lane, report_name in REPORTS.items():
        report = _object(files[report_name])
        _fields(stages[lane], {"exitCode": 0, "reportSha256": _sha256(files[report_name])}, lane)
        bundle = stages[lane].get("bundleSha256")
        if not isinstance(bundle, str) or re.fullmatch(r"[0-9a-f]{64}", bundle) is None:
            raise ValueError(f"{lane} bundle SHA-256 is invalid")
        expected = {**runtime, "bundleSha256": bundle}
        _fields(report, expected, report_name)
        runtime_image = report.get("runtimeImage")
        if not isinstance(runtime_image, str) or re.fullmatch(
            rf"127\.0\.0\.1:[0-9]+/emulebb/emulebb-rust@{re.escape(manifest)}", runtime_image
        ) is None:
            raise ValueError(f"{lane} smoke did not use the pinned local registry image")
        template = TEMPLATES[lane]
        _fields(report.get("composeSha256"), {template: templates[template]}, report_name)
        schema = report.get("schema")
        if lane == "gluetun" and helpers is not None:
            _fields(report, {"schema": "emulebb.rust.gluetun-controlled-smoke/2",
                            "preloadedHelpersSha256": helpers, "preloadedHelpers": index["preloadedHelpers"]}, lane)
        if lane == "plain" and schema == "emulebb.rust.plain-compose-smoke/1":
            for state in ("started", "restarted", "replaced"):
                _fields(report.get(state), app, f"{lane} {state}")
        elif lane == "gluetun" and schema == "emulebb.rust.gluetun-controlled-smoke/1":
            _fields(report, app, lane)
        elif lane == "gluetun" and schema == "emulebb.rust.gluetun-controlled-smoke/2":
            _fields(report, {**app, "vpnGuardMode": "off"}, lane)
        elif lane == "gluetun" and schema == "emulebb.rust.gluetun-controlled-matrix/1":
            modes = report.get("guardModes")
            if not isinstance(modes, dict) or modes.keys() != {"off", "block"}:
                raise ValueError("Gluetun matrix must contain both Guard modes")
            for mode, proof in modes.items():
                _fields(proof, {**expected, **app, "schema": "emulebb.rust.gluetun-controlled-smoke/2",
                                "composeSha256": report["composeSha256"], "runtimeImage": runtime_image, "vpnGuardMode": mode}, f"{lane} {mode}")
        else:
            raise ValueError(f"Unknown {lane} smoke schema")
        smoke_schemas[lane] = schema
    proof = {"smokeSchemas": smoke_schemas}
    if helpers is not None:
        proof["preloadedHelpersSha256"] = helpers
    return proof


def verify_arm64_compose_serial(console: bytes, authority: dict, host_report: dict | None = None) -> dict:
    """Verify local guest evidence against externally pinned artifacts and optional host lifecycle evidence."""
    files = _read_frames(console)
    proof = _validate_reports(files, authority)
    artifacts = {name: _sha256(data) for name, data in sorted(files.items())}
    serial_sha256 = _sha256(console)
    if host_report is not None:
        _fields(host_report, {
            "status": "passed", "origin": "local-development", "coldCheckExit": 0,
            "guestExit": 0, "guestSmokeExit": 0, "parentUnchanged": True, "powerOff": True,
            "serialSha256": serial_sha256, "artifacts": artifacts,
        }, "Host report")
    return {
        "origin": "local-development", "publicationEligible": False,
        "platform": PLATFORM, "status": "serial-evidence-verified",
        "serialSha256": serial_sha256, "artifacts": artifacts, "hostLifecycleVerified": host_report is not None,
        "sourceSha": authority["sourceSha"], "version": authority["version"], **proof,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--serial", required=True, type=Path)
    parser.add_argument("--authority", required=True, type=Path,
                        help="Artifact pins derived independently from the OCI archive and Compose input")
    parser.add_argument("--host-report", type=Path, help="Optional host QEMU and backing disk checks")
    args = parser.parse_args()
    try:
        with args.serial.open("rb") as stream:
            console = stream.read(MAX_CONSOLE_BYTES + 1)
        authority = _object(args.authority.read_bytes())
        host_report = _object(args.host_report.read_bytes()) if args.host_report else None
        print(json.dumps(verify_arm64_compose_serial(console, authority, host_report), indent=2))
    except (OSError, ValueError) as error:
        parser.error(str(error))


if __name__ == "__main__":
    main()
