"""Recover checksum-verified Windows x86 guest evidence."""

import sys
from pathlib import Path


sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from emule_test_harness.windows_x86_replay_receipt import main  # noqa: E402


if __name__ == "__main__":
    raise SystemExit(main())
