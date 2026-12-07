"""Build the LoongArch guest's verified read-only fixture disc."""

import sys
from pathlib import Path


sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from emule_test_harness.loongarch_replay_media import main  # noqa: E402


if __name__ == "__main__":
    main()
