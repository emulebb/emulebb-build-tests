"""Prepare the sealed native LoongArch lifecycle kit."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from emule_test_harness.loongarch_runtime_fixture import main  # noqa: E402


if __name__ == "__main__":
    main()
