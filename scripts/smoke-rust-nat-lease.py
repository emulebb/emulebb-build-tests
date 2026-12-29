#!/usr/bin/env python3
"""Qualify independent NAT-PMP and external forwarding ownership on the registered runtime."""

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from emule_test_harness.nat_lease_campaign import qualify, qualify_external


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rust-repo", type=Path, required=True)
    parser.add_argument("--gluetun-control", action="store_true")
    options = parser.parse_args()
    repo = options.rust_repo
    if options.gluetun_control:
        qualify_external(repo, gluetun=True)
        return
    for layout in ("separate", "shared", "shared-translated"):
        qualify(repo, layout=layout)
    qualify_external(repo)


if __name__ == "__main__":
    main()
