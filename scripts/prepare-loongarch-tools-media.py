"""Build and verify the LoongArch guest's offline Debian tools disc."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from emule_test_harness.loongarch_tools_media import main  # noqa: E402


if __name__ == "__main__":
    main()
