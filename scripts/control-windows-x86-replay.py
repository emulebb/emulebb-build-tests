"""Operate the local Windows x86 package replay guest."""

import sys
from pathlib import Path


sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from emule_test_harness.windows_x86_replay_guest import control_main  # noqa: E402


if __name__ == "__main__":
    raise SystemExit(control_main())
