"""Verify the packaged Gluetun DNS initializer using an already loaded OCI image."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import subprocess
from tempfile import TemporaryDirectory

from .paths import get_workspace_output_root
from .rust_local_ed2k import file_sha256


SETTINGS = (
    "network.p2p.bindInterface",
    "security.vpnGuard.mode",
    "network.hostnameLookup.dnsServers",
    "network.hostnameLookup.enabled",
)
DNS_VARIABLE = "EMULEBB_GLUETUN_DNS"
CASES = {
    "default": ("1.1.1.1:53", "9.9.9.9:53"),
    "override": ("9.9.9.9:53", "1.1.1.1:53"),
}
# A second invocation exercises the same initialized profile in the same container.
INITIALIZE = """
test ! -e /config/emulebb-rust
/usr/lib/emulebb-rust/emulebb-profile-init >&2
EMULEBB_GLUETUN_DNS="$1" /usr/lib/emulebb-rust/emulebb-profile-init >&2
shift
for key do /usr/lib/emulebb-rust/emulebb-rust --profile /config/emulebb-rust settings get "$key"; done
"""


def _docker(*arguments: str, env: dict[str, str] | None = None) -> str:
    return subprocess.check_output(["docker", *arguments], env=env, timeout=90, text=True)


def verify_profile_init(template: Path, expected_sha: str, image: str, config: str, platform: str) -> dict:
    """Check the shipped default and override twice without reaching a VPN or registry."""
    if file_sha256(template) != expected_sha:
        raise RuntimeError("Compose template differs from its trusted digest")
    actual = _docker("image", "inspect", "--platform", platform, "--format", "{{.Id}}", image).strip()
    if actual != config:
        raise RuntimeError("The local image does not match the selected OCI config")
    cases = {}
    with TemporaryDirectory(prefix="emulebb-gluetun-init-") as temporary:
        scratch = Path(temporary)
        env_file = scratch / "empty.env"
        env_file.touch()
        env = {**os.environ, "EMULEBB_IMAGE": image, "EMULEBB_TEST_VPN_PRIVATE_ROOT": temporary}
        env.pop(DNS_VARIABLE, None)
        for label, (endpoint, second_endpoint) in CASES.items():
            if label == "override":
                env[DNS_VARIABLE] = endpoint
            compose = json.loads(_docker(
                "compose", "--env-file", str(env_file), "--project-directory", temporary,
                "--file", str(template), "config", "--format", "json", env=env,
            ))
            service = compose["services"]["emulebb-rust"]
            if service["image"] != image or service["environment"][DNS_VARIABLE] != endpoint:
                raise RuntimeError(f"Unexpected Compose image or DNS configuration for {label}")
            raw = _docker(
                "run", "--rm", "--pull", "never", "--platform", platform, "--network", "none",
                "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
                "--user", "1234:1235", "--tmpfs", "/config:rw,uid=1234,gid=1235,mode=0700",
                "--tmpfs", "/data:rw,uid=1234,gid=1235,mode=0700", "--env", f"{DNS_VARIABLE}={endpoint}",
                "--entrypoint", "/bin/sh", config, "-ec", INITIALIZE, "probe", second_endpoint, *SETTINGS,
            )
            bind, guard, dns, enabled = raw.splitlines()
            values = (bind, guard, json.loads(dns), json.loads(enabled))
            if values[:3] != ("tun0", "block", [endpoint]) or values[3] is not True:
                raise RuntimeError(f"Unexpected initialized profile readback for {label}")
            cases[label] = {"settings": dict(zip(SETTINGS, values, strict=True)), "reentryDns": second_endpoint}
    return {
        "status": "passed", "scope": "offline-profile-initialization", "providerTunnelTested": False,
        "image": image, "imageConfigDigest": config, "platform": platform, "composeSha256": expected_sha,
        "cases": cases,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compose-file", type=Path, required=True)
    parser.add_argument("--compose-sha256", required=True)
    parser.add_argument("--image", required=True, help="Already loaded daemon image, referenced by OCI index digest")
    parser.add_argument("--image-config-digest", required=True)
    parser.add_argument("--platform", choices=("linux/amd64", "linux/arm64"), required=True)
    parser.add_argument("--report", type=Path, required=True)
    args = parser.parse_args()
    output = get_workspace_output_root().resolve(strict=True)
    report = args.report.resolve()
    if not report.is_relative_to(output) or report.exists():
        parser.error("Choose a fresh report file under the workspace output root")
    if (not re.fullmatch(r"[0-9a-f]{64}", args.compose_sha256)
            or not re.fullmatch(r"[a-z0-9][a-z0-9./:_-]+@sha256:[0-9a-f]{64}", args.image)
            or not re.fullmatch(r"sha256:[0-9a-f]{64}", args.image_config_digest)):
        parser.error("Select exact lowercase template, image index, and platform config digests")
    evidence = verify_profile_init(args.compose_file.resolve(strict=True), args.compose_sha256,
                                   args.image, args.image_config_digest, args.platform)
    with report.open("x", encoding="utf-8") as stream:
        json.dump(evidence, stream, indent=2)
        stream.write("\n")


if __name__ == "__main__":
    main()
