"""Verify the serial evidence from an offline LoongArch guest installation."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from emule_test_harness.loongarch_install_proof import main  # noqa: E402


if __name__ == "__main__":
    main()
