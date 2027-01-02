#!/usr/bin/env python3
"""Qualify PCP/NAT-PMP and external forwarding ownership on the registered runtime."""

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from emule_test_harness.build_provenance import GIT_REVISION_PATTERN
from emule_test_harness.nat_lease_campaign import qualify, qualify_external
from emule_test_harness.nat_pmp_gateway import NAT_PMP, PCP_V2


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rust-repo", type=Path, required=True)
    parser.add_argument("--amule-revision", help="Pin the official Linux reader for --port-restart")
    scenario = parser.add_mutually_exclusive_group()
    scenario.add_argument("--gluetun-control", action="store_true")
    scenario.add_argument("--port-restart", action="store_true",
                          help="Test UPnP restart and cached endpoints inside a private Linux guest")
    scenario.add_argument("--buddy-keepalive", action="store_true",
                          help="Compare kernel probes with scripted Buddy links in the private Linux guest")
    scenario.add_argument("--partial-source-exchange", action="store_true",
                          help="Run only the loopback SX2 and independent file block checks")
    scenario.add_argument("--gateway-restart", nargs="?", const="both", choices=("both", PCP_V2, NAT_PMP),
                          help="Run only isolated restart and partial lease checks, using both protocols by default")
    options = parser.parse_args()
    repo = options.rust_repo
    if options.amule_revision is not None:
        if not options.port_restart:
            parser.error("--amule-revision requires --port-restart")
        if not GIT_REVISION_PATTERN.fullmatch(options.amule_revision):
            parser.error("--amule-revision requires 40 lowercase hexadecimal characters")
    if options.port_restart:
        from emule_test_harness.native_kad_nat_guest import observe_port_restart

        if options.amule_revision is None:
            observe_port_restart(repo)
        else:
            observe_port_restart(repo, amule_revision=options.amule_revision)
        return
    if options.buddy_keepalive:
        from emule_test_harness.native_kad_nat_guest import observe_keepalive

        observe_keepalive(repo)
        return
    if options.partial_source_exchange:
        from emule_test_harness.partial_source_exchange import qualify_partial_source_exchange

        qualify_partial_source_exchange(repo)
        return
    if options.gateway_restart:
        protocols = (PCP_V2, NAT_PMP) if options.gateway_restart == "both" else (options.gateway_restart,)
        for protocol in protocols:
            qualify(repo, layout="shared-translated", restart_protocol=protocol)
        return
    if options.gluetun_control:
        qualify_external(repo, gluetun=True)
        return
    for layout in ("separate", "shared", "shared-translated"):
        qualify(repo, layout=layout)
    qualify_external(repo)


if __name__ == "__main__":
    main()
