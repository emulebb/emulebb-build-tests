#!/usr/bin/env python3
"""Measure inbound Kad publication ACKs from an existing loopback receiver."""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from emule_test_harness.inbound_kad_publish import main  # noqa: E402


if __name__ == "__main__":
    raise SystemExit(main())
