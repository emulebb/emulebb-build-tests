"""Content-based OpenAPI loading for static and live Rust checks."""

from __future__ import annotations

from copy import deepcopy
from functools import lru_cache
from pathlib import Path

import yaml


@lru_cache(maxsize=4)
def _parse_openapi_yaml(contents: str) -> object:
    return yaml.safe_load(contents)


def read_openapi_yaml(path: Path) -> object:
    """Read current bytes while keeping each caller's parsed document private."""
    return deepcopy(_parse_openapi_yaml(path.read_text(encoding="utf-8")))
