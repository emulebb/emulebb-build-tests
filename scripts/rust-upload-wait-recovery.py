#!/usr/bin/env python3
"""Run via Builder with test rust-upload-wait-recovery --workstream <id>."""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from emule_test_harness.rust_upload_wait_recovery import main  # noqa: E402


if __name__ == "__main__":
    raise SystemExit(main())
