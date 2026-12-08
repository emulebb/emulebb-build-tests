#!/usr/bin/env python3
"""Run the Chocolatey bootstrap and fresh package smoke in a disposable guest."""

from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from emule_test_harness.chocolatey_guest import main


if __name__ == "__main__":
    main()
