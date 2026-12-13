"""Admit a checksum-selected BSD boot image on the mechanical guest volume."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from emule_test_harness.bsd_install_media import main  # noqa: E402


if __name__ == "__main__":
    main()
