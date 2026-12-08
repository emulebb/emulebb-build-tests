"""Verify a retained LoongArch installer and native guest replay archive."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from emule_test_harness.loongarch_guest_verification import main  # noqa: E402


if __name__ == "__main__":
    main()
