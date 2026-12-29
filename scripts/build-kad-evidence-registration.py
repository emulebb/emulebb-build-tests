#!/usr/bin/env python3
"""Build catalog registration rows from one complete native Kad comparison."""

from __future__ import annotations

import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from emule_test_harness.protocol_evidence_registration import (  # noqa: E402
    run_kad_registration_cli,
)


if __name__ == "__main__":
    raise SystemExit(run_kad_registration_cli())
