"""Verify the Debian x64 LoongArch QEMU tools and firmware without booting a guest."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from emule_test_harness.loongarch_host_tools import main  # noqa: E402


if __name__ == "__main__":
    main()
