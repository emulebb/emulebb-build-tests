#!/usr/bin/env python3
"""Run the registered native Windows Rust VPN withdrawal campaign."""

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from emule_test_harness.rust_windows_vpn import qualify


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rust-repo", type=Path, required=True)
    parser.add_argument("--inputs", type=Path, required=True)
    parser.add_argument("--transition-timeout", type=float, default=90)
    args = parser.parse_args()
    qualify(args.rust_repo, args.inputs, args.transition_timeout)


if __name__ == "__main__":
    main()
