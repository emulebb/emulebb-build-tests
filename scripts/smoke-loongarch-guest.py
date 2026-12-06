"""Run the package smoke in a disposable LoongArch overlay."""

import sys
from pathlib import Path


sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from emule_test_harness.loongarch_guest_smoke import main  # noqa: E402


if __name__ == "__main__":
    main()
