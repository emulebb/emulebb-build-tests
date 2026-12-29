#!/usr/bin/env python3
"""Launch an isolated Rust VPN smoke through the Windows-to-WSL boundary."""

from __future__ import annotations

import argparse
import json
import os
import subprocess
from datetime import datetime, timezone
from pathlib import Path


def require_operator_path(name: str) -> Path:
    value = os.environ.get(name, "").strip()
    if not value:
        raise RuntimeError(f"{name} must already be set")
    return Path(value).resolve()


def wsl_path(path: Path, distribution: str | None) -> str:
    argv = ["wsl.exe"]
    if distribution:
        argv.extend(("--distribution", distribution))
    argv.extend(("--", "wslpath", "-a", "-u", path.as_posix()))
    result = subprocess.run(argv, check=True, capture_output=True, text=True)
    translated = result.stdout.strip()
    if not translated.startswith("/"):
        raise RuntimeError(f"WSL path translation returned an invalid path for {path}")
    return translated


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--topology", choices=("openvpn", "gluetun"), required=True)
    parser.add_argument("--archive", type=Path, required=True)
    parser.add_argument("--compose", type=Path, required=True)
    parser.add_argument("--compose-override", type=Path)
    parser.add_argument("--private-root", type=Path, required=True)
    parser.add_argument("--report", type=Path, required=True)
    parser.add_argument("--inputs", type=Path)
    parser.add_argument("--image", required=True)
    parser.add_argument("--expected-executable-sha256", required=True)
    parser.add_argument("--expected-gluetun-image", default="qmcgaw/gluetun:v3.41.4@sha256:b395fc6795b153dbbbee49e30a44b3684dc111e924d4ccdf0b48d9c42a40a3f6")
    backend = parser.add_mutually_exclusive_group(required=True)
    backend.add_argument("--igd-url", help="Run the existing NAT backend matrix")
    backend.add_argument("--shared-port", help="Use PCP/NAT-PMP on both OpenVPN listeners")
    parser.add_argument("--dns-server", action="append", default=[], help="OpenVPN IPv4:port resolver")
    parser.add_argument("--vpn-guard-config", type=Path, help="OpenVPN exit CIDR policy")
    parser.add_argument("--hideme-forwarding", action="store_true", help="Request hide.me forwarding on this test login")
    parser.add_argument("--document-sample", action="store_true")
    parser.add_argument("--vpn-gateway")
    parser.add_argument("--allow-unsupported-nat", action="store_true")
    parser.add_argument("--skip-complete-transfer", action="store_true")
    parser.add_argument("--transfer-timeout-seconds", type=float, default=3600.0)
    parser.add_argument("--wsl-distribution")
    args = parser.parse_args(argv)

    if args.topology == "openvpn":
        if not args.dns_server:
            parser.error("supply --dns-server for the selected OpenVPN tunnel")
        if args.compose_override:
            parser.error("--compose-override requires Gluetun")
    elif args.dns_server or args.shared_port is not None:
        parser.error("--dns-server and --shared-port require OpenVPN")
    if args.shared_port is not None and (args.vpn_gateway or args.allow_unsupported_nat):
        parser.error("--shared-port cannot override matrix options")
    if args.vpn_guard_config and args.shared_port is None:
        parser.error("--vpn-guard-config requires --shared-port")
    if args.hideme_forwarding and not args.vpn_guard_config:
        parser.error("--hideme-forwarding requires --shared-port and --vpn-guard-config")
    if args.document_sample and (not args.vpn_guard_config or args.skip_complete_transfer):
        parser.error("--document-sample requires the VPN exit policy and transfer checks")

    if os.name != "nt":
        raise RuntimeError("this boundary launcher must run on Windows")
    workspace_root = require_operator_path("EMULEBB_WORKSPACE_ROOT")
    output_root = require_operator_path("EMULEBB_WORKSPACE_OUTPUT_ROOT")
    cargo_target = require_operator_path("CARGO_TARGET_DIR")
    if not workspace_root.is_dir():
        raise RuntimeError(f"EMULEBB_WORKSPACE_ROOT is missing: {workspace_root}")
    if output_root == workspace_root or output_root.is_relative_to(workspace_root):
        raise RuntimeError("EMULEBB_WORKSPACE_OUTPUT_ROOT must remain outside the workspace")
    if cargo_target == output_root or not cargo_target.is_relative_to(output_root):
        raise RuntimeError("CARGO_TARGET_DIR must remain below EMULEBB_WORKSPACE_OUTPUT_ROOT")
    required_files = [args.archive, args.compose]
    if not args.skip_complete_transfer:
        if args.inputs is None:
            parser.error("--inputs is required for transfer completion")
        required_files.append(args.inputs)
    if args.vpn_guard_config:
        required_files.append(args.vpn_guard_config)
    if args.compose_override:
        required_files.append(args.compose_override)
    for path in required_files:
        if not path.resolve().is_file():
            raise RuntimeError(f"required VPN smoke input is missing: {path}")
    private = args.private_root.resolve()
    if not private.is_dir() or private.is_relative_to(workspace_root):
        raise RuntimeError("VPN private root must be a directory outside the workspace")
    report = args.report.resolve()
    if (not report.is_relative_to(output_root) or report.parent.is_relative_to(private)
            or private.is_relative_to(report.parent)):
        raise RuntimeError("VPN report needs a separate directory under the output root")
    if args.topology == "gluetun" and not args.compose_override:
        raise RuntimeError("Gluetun smoke requires --compose-override")
    if args.report.exists():
        raise RuntimeError(f"refusing to overwrite VPN report: {args.report}")
    if args.transfer_timeout_seconds <= 0:
        raise RuntimeError("--transfer-timeout-seconds must be positive")
    build_tests = Path(__file__).resolve().parents[1]
    if not build_tests.is_relative_to(workspace_root):
        raise RuntimeError("launch the VPN smoke from a workspace checkout")
    report.parent.mkdir(parents=True, exist_ok=True)

    translated = {
        "workspaceRoot": wsl_path(workspace_root, args.wsl_distribution),
        "outputRoot": wsl_path(output_root, args.wsl_distribution),
        "cargoTargetDir": wsl_path(cargo_target, args.wsl_distribution),
        "buildTests": wsl_path(build_tests, args.wsl_distribution),
        "archive": wsl_path(args.archive.resolve(), args.wsl_distribution),
        "compose": wsl_path(args.compose.resolve(), args.wsl_distribution),
        "privateRoot": wsl_path(args.private_root.resolve(), args.wsl_distribution),
        "report": wsl_path(args.report.resolve(), args.wsl_distribution),
    }
    if not args.skip_complete_transfer:
        translated["inputs"] = wsl_path(args.inputs.resolve(), args.wsl_distribution)
    if args.vpn_guard_config:
        translated["guard"] = wsl_path(args.vpn_guard_config.resolve(), args.wsl_distribution)
    if args.compose_override:
        translated["composeOverride"] = wsl_path(
            args.compose_override.resolve(), args.wsl_distribution
        )

    script = f"scripts/smoke-rust-{args.topology}.py"
    command = ["wsl.exe"]
    if args.wsl_distribution:
        command.extend(("--distribution", args.wsl_distribution))
    command.extend(
        (
            "--cd",
            translated["buildTests"],
            "--",
            "env",
            f"EMULEBB_WORKSPACE_ROOT={translated['workspaceRoot']}",
            f"EMULEBB_WORKSPACE_OUTPUT_ROOT={translated['outputRoot']}",
            f"CARGO_TARGET_DIR={translated['cargoTargetDir']}",
            "python3",
            script,
            "--archive",
            translated["archive"],
            "--compose",
            translated["compose"],
            "--private-root",
            translated["privateRoot"],
            "--report",
            translated["report"],
            "--image",
            args.image,
            "--expected-executable-sha256",
            args.expected_executable_sha256,
            "--transfer-timeout-seconds",
            str(args.transfer_timeout_seconds),
        )
    )
    for endpoint in args.dns_server:
        command.extend(("--dns-server", endpoint))
    if args.shared_port is not None:
        command.extend(("--shared-port", str(args.shared_port)))
    else:
        command.extend(("--nat-matrix", "--igd-url", args.igd_url))
    if args.vpn_guard_config:
        command.extend(("--vpn-guard-config", translated["guard"]))
    if args.hideme_forwarding:
        command.append("--hideme-forwarding")
    if not args.skip_complete_transfer:
        command.extend(("--inputs", translated["inputs"]))
        command.append("--document-sample" if args.document_sample else "--complete-transfer")
    if args.vpn_gateway:
        command.extend(("--vpn-gateway", args.vpn_gateway))
    if args.allow_unsupported_nat:
        command.append("--allow-unsupported-nat")
    if args.topology == "gluetun":
        command.extend(
            (
                "--compose-override",
                translated["composeOverride"],
                "--vpn-guard-mode",
                "block",
                "--expected-gluetun-image",
                args.expected_gluetun_image,
            )
        )

    started = datetime.now(timezone.utc)
    result = subprocess.run(command, check=False)
    run_id = started.strftime("%Y%m%dT%H%M%SZ")
    evidence_dir = output_root / "reports" / "rust-vpn-smoke-launch" / run_id
    evidence_dir.mkdir(parents=True, exist_ok=False)
    evidence_path = evidence_dir / "wsl-boundary.json"
    evidence = {
        "schema": "emulebb.rust-vpn-smoke-wsl-boundary.v1",
        "topology": args.topology,
        "startedAt": started.isoformat(),
        "exitCode": result.returncode,
        "source": {
            "workspaceRoot": str(workspace_root),
            "outputRoot": str(output_root),
            "cargoTargetDir": str(cargo_target),
        },
        "translated": translated,
        "report": str(args.report.resolve()),
    }
    evidence_path.write_text(json.dumps(evidence, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"wslBoundaryEvidence": str(evidence_path), "exitCode": result.returncode}))
    return result.returncode


if __name__ == "__main__":
    raise SystemExit(main())
