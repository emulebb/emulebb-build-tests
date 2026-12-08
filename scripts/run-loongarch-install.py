"""Install and prove an offline Debian LoongArch guest on Linux x64 QEMU."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from emule_test_harness.loongarch_install_guest import main  # noqa: E402


if __name__ == "__main__":
    main()
