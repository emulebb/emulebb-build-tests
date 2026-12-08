"""Stage the kernel and unattended initrd from signed Debian LoongArch media."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from emule_test_harness.loongarch_installer_media import main  # noqa: E402


if __name__ == "__main__":
    main()
