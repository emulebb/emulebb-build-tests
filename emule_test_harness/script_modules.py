"""Helpers for loading operator-facing harness scripts as Python modules."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path


def load_script_module(module_name: str, filename: str, *, scripts_dir: Path | None = None,
                       initial_globals: dict | None = None, desktop_owner: str | None = None):
    """Loads one script from a hyphenated filename under the harness `scripts` directory."""

    root = Path(__file__).resolve().parent.parent
    module_path = (scripts_dir or root / "scripts") / filename
    # The Linux pair reuses the native client paths without a Windows UI
    # or the MFC REST contract. Leave desktop imports eager on Windows.
    defer = desktop_owner is not None and sys.platform != "win32"
    if defer:
        # Each swarm imports its own transfer helper. LazyLoader must find
        # its own module, even after the next helper has registered.
        module_name = f"{desktop_owner}_{module_name}"
    spec = importlib.util.spec_from_file_location(module_name, module_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load helper module from '{module_path}'.")
    if defer:
        spec.loader = importlib.util.LazyLoader(spec.loader)
    module = importlib.util.module_from_spec(spec)
    if initial_globals:
        module.__dict__.update(initial_globals)
    sys.modules[module_name] = module
    spec.loader.exec_module(module)
    return module
