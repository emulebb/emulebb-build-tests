"""Validate the independent helper-image receipt for local ARM64 Compose replays."""

from __future__ import annotations

from collections.abc import Callable
import hashlib
import json
from pathlib import Path
import re
import subprocess

SCHEMA = "emulebb.rust.arm64-compose-preloaded-helpers/1"
PLATFORM = "linux/arm64"
REGISTRY = "docker.io/library/registry@sha256:6c5666b861f3505b116bb9aa9b25175e71210414bd010d92035ff64018f9457e"
GLUETUN = "qmcgaw/gluetun:v3.41.3@sha256:fa19cc76b2af13d57a8d3dc3066f2ada061b1c761b8aecf989b3877c0486e027"
CONFIG = re.compile(r"sha256:[a-f0-9]{64}")
CAPTURE = re.compile(r"nicolaka/netshoot:v0\.13@sha256:[a-f0-9]{64}")
MAX_BYTES = 16 * 1024


def read_preloaded_helpers(path: Path, digest: str) -> dict[str, dict[str, str]]:
    """Read the exact operator-supplied receipt without consulting Docker."""
    with path.open("rb") as stream:
        raw = stream.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES or hashlib.sha256(raw).hexdigest() != digest:
        raise ValueError("Preloaded ARM64 helper receipt differs from its SHA-256 pin or exceeds the size limit")
    record = json.loads(raw)
    if not isinstance(record, dict) or record.keys() != {"schema", "platform", "images"} or (
        record["schema"], record["platform"]
    ) != (SCHEMA, PLATFORM):
        raise ValueError("Expected a local ARM64 Compose helper-image receipt")
    images = record["images"]
    if not isinstance(images, dict) or images.keys() != {"registry", "gluetun", "capture"}:
        raise ValueError("Preloaded ARM64 helpers must name the registry, Gluetun and capture images")
    for role, image in images.items():
        if (not isinstance(image, dict) or image.keys() != {"reference", "configDigest"}
                or any(not isinstance(value, str) for value in image.values())
                or CONFIG.fullmatch(image["configDigest"]) is None):
            raise ValueError(f"Preloaded {role} requires an exact reference and ARM64 config digest")
    if (images["registry"]["reference"] != REGISTRY or images["gluetun"]["reference"] != GLUETUN
            or CAPTURE.fullmatch(images["capture"]["reference"]) is None):
        raise ValueError("Preloaded helpers must use the exact registry and Gluetun digests and a digest-pinned netshoot v0.13")
    return images


def verify_preloaded_helpers(images: dict[str, dict[str, str]], inspect: Callable[[str], str]) -> None:
    """Resolve each immutable reference locally and confirm the selected ARM64 config."""
    for role, image in images.items():
        try:
            rows = json.loads(inspect(image["reference"]))
        except (OSError, subprocess.CalledProcessError, ValueError) as error:
            raise ValueError(f"Preloaded {role} could not be inspected by its exact local reference") from error
        if (not isinstance(rows, list) or len(rows) != 1 or not isinstance(rows[0], dict)
                or (rows[0].get("Os"), rows[0].get("Architecture"), rows[0].get("Id"))
                != ("linux", "arm64", image["configDigest"])):
            raise ValueError(f"Preloaded {role} image differs from the pinned Linux ARM64 config")
