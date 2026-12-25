#!/usr/bin/env python3
"""Exercise signed APKs only on Builder's disposable private emulator."""

from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from emule_test_harness.android_signed_smoke import main


if __name__ == "__main__":
    main()
