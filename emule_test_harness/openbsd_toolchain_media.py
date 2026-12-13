"""Seal a verified OpenBSD package closure into an offline guest CD."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
from tempfile import TemporaryDirectory

from .mechanical_guest_volume import configured_volume, mechanical_volume_lease
from .paths import get_workspace_output_root
from .bsd_source_media import admit_bsd_upgrade, archive_bsd_runtime_harness
from .portable_cidata_media import _assemble
from .portable_guest_receipt import _object
from .portable_guest_replay import Input, _pinned_document
from .rust_local_ed2k import file_sha256


_KEY_SHA = "804471d1d0888a9a5e5240db3816517943fafb6c926a6bd9397521e629c77d82"
_PACKAGE = re.compile(r"[A-Za-z0-9_.+,-]+\.tgz")
_GUEST = Path(__file__).resolve().parents[1] / "scripts" / "openbsd-toolchain-guest.sh"
_BUILD_GUEST = _GUEST.with_name("openbsd-build-guest.sh")
_PACKAGE_ARCHES = {"openbsd-x64": "amd64", "openbsd-arm64": "aarch64"}


def seal_toolchain(authority: Input, output: Path, receipt: Path, *, source: dict[str, Input] | None = None,
                   upgrade: Input | None = None) -> dict:
    """Bind the catalogue, package bytes and guest installer to the generated CD."""
    manifest = _pinned_document(authority)
    platform = manifest.get("platform")
    if platform not in _PACKAGE_ARCHES or (manifest.get("schema"), manifest.get("status"), manifest.get("osVersion"),
            manifest.get("packageArchitecture"), manifest.get("rustVersion"), manifest.get("pythonVersion"),
            manifest.get("signingKeySha256")) != (
            "emulebb.openbsd.native-toolchain-inputs/1", "verified", "8.0", _PACKAGE_ARCHES[platform],
            "1.98.1", "3.14.7", _KEY_SHA):
        raise ValueError("Expected a verified OpenBSD 8.0 amd64 toolchain closure")
    packages = manifest.get("packagesInInstallOrder")
    if not isinstance(packages, list) or not 2 <= len(packages) <= 64:
        raise ValueError("OpenBSD toolchain package inventory exceeds its bounds")
    pins = {"toolchain-inputs.json": authority,
            "SHA256.sig": Input.read([str(authority.path.with_name("SHA256.sig")), manifest["catalogueSha256"]]),
            "guest.sh": Input(_GUEST, file_sha256(_GUEST))}
    names = []
    for row in packages:
        if not isinstance(row, dict) or not isinstance(name := row.get("file"), str) or _PACKAGE.fullmatch(name) is None or name in names:
            raise ValueError("Invalid package name or duplicate OpenBSD prerequisite")
        path = authority.path.with_name(name)
        if (path.is_symlink() or type(row.get("sizeBytes")) is not int
                or not 0 < path.stat().st_size == row["sizeBytes"] <= 512 * 1024**2):
            raise ValueError("OpenBSD package size differs from its verified inventory")
        pins["packages/" + name] = Input.read([str(path), row["sha256"]])
        names.append(name)
    if not {"rust-1.98.1.tgz", "python-3.14.7p0.tgz"} <= set(names):
        raise ValueError("OpenBSD toolchain requires the pinned Rust and Python packages")
    build_packages = manifest.get("buildPackages", [])
    if (not isinstance(build_packages, list) or len(build_packages) > 8
            or any(not isinstance(name, str) or name not in names for name in build_packages)):
        raise ValueError("OpenBSD build dependencies must be in the signed install closure")
    upgrade_receipt = None
    if upgrade is not None and source is None:
        raise ValueError("OpenBSD upgrade requires selected candidate sources")
    if source is not None:
        if not build_packages or set(source) != {"builder.tar", "source-bundle.tar.gz", "source-bundle.json"}:
            raise ValueError("OpenBSD source builds require the signed dependency closure and all three source inputs")
        for name, pin in source.items():
            if not 0 < pin.path.stat().st_size <= 2 * 1024**3:
                raise ValueError("OpenBSD build input is outside the supported size bound")
            pins[name] = pin
        source_manifest = source["source-bundle.json"]
        limit = 32 * 1024**2
        with source_manifest.path.open("rb") as stream:
            raw = stream.read(limit + 1)
        if len(raw) > limit or hashlib.sha256(raw).hexdigest() != source_manifest.digest:
            raise ValueError("OpenBSD build manifest differs from its pin or exceeds its size limit")
        selected = _object(raw)
        try:
            source_sha = selected["source"]["emulebbRust"]["commit"]
            bundle_digest = selected["bundle"]["sha256"]
        except (KeyError, TypeError) as error:
            raise ValueError("OpenBSD build manifest lacks source and bundle identities") from error
        version = selected.get("version")
        if (selected.get("schema") != "emulebb.rust.bsd-source-bundle/1"
                or selected.get("status") != "passed" or selected.get("sourceDirty") is not False
                or bundle_digest != source["source-bundle.tar.gz"].digest
                or not isinstance(source_sha, str) or re.fullmatch(r"[a-f0-9]{40}", source_sha) is None
                or not isinstance(version, str) or re.fullmatch(r"[0-9][a-zA-Z0-9.-]{1,95}", version) is None):
            raise ValueError("OpenBSD build media must match the selected source bundle identity")
        pins["build.sh"] = Input(_BUILD_GUEST, file_sha256(_BUILD_GUEST))
        if upgrade is not None:
            staged, upgrade_receipt = admit_bsd_upgrade(upgrade, platform, get_workspace_output_root().resolve())
            pins.update(staged)
            source = {**source, **staged}
    with TemporaryDirectory(prefix=".openbsd-toolchain-iso-", dir=output.parent) as temporary:
        order = Path(temporary) / "install-order.txt"
        order.write_text("".join(f"{pins['packages/' + name].digest} {name}\n" for name in names), encoding="ascii", newline="\n")
        pins[order.name] = Input(order, file_sha256(order))
        if source is not None:
            runtime = archive_bsd_runtime_harness(Path(temporary) / "runtime-harness.tar")
            pins[runtime.path.name] = runtime
            inputs = Path(temporary) / "build-inputs.sha256"
            inputs.write_text("".join(f"{pin.digest}  {name}\n" for name, pin in {**source, runtime.path.name: runtime}.items()),
                              encoding="ascii", newline="\n")
            pins[inputs.name] = Input(inputs, file_sha256(inputs))
        pending = Path(temporary) / "toolchain.iso"
        _assemble(pending, platform, {name: pin.path for name, pin in pins.items()},
                  {name: pin.digest for name, pin in pins.items()}, volume="EMULEBSD")
        identity = {"schema": "emulebb.openbsd.toolchain-media/1", "status": "sealed", "platform": platform,
                    "isoSha256": file_sha256(pending), "inputsSha256": authority.digest,
                    "guestScriptSha256": pins["guest.sh"].digest, "packageCount": len(names)}
        if build_packages:
            identity["buildPackages"] = build_packages
        if source is not None:
            identity["sourceInputsSha256"] = pins["build-inputs.sha256"].digest
            identity["sourceBundleSha256"] = source["source-bundle.tar.gz"].digest
            identity["sourceSha"] = source_sha
            identity["version"] = version
        if upgrade_receipt is not None:
            identity["upgradeBaseline"] = upgrade_receipt
        if output.exists() or receipt.exists():
            raise ValueError("OpenBSD toolchain media destination appeared during staging")
        receipt.parent.mkdir(parents=True, exist_ok=True)
        stream = receipt.open("x", encoding="utf-8")
        try:
            with stream:
                stream.write(json.dumps(identity, indent=2) + "\n")
            pending.rename(output)
        except OSError:
            receipt.unlink()
            raise
    return identity


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inputs", nargs=2, metavar=("PATH", "SHA256"), required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--receipt", type=Path, required=True)
    for name in ("builder", "source-bundle", "source-manifest"):
        parser.add_argument(f"--{name}", nargs=2, metavar=("PATH", "SHA256"))
    parser.add_argument("--upgrade-inputs", nargs=2, metavar=("PATH", "SHA256"))
    args = parser.parse_args()
    try:
        root = get_workspace_output_root().resolve(strict=True)
        volume = configured_volume(required=True)
        output, receipt = args.output.resolve(), args.receipt.resolve()
        if (not output.is_relative_to(volume) or not receipt.is_relative_to(root)
                or output.exists() or receipt.exists() or output == receipt):
            raise ValueError("Select a fresh OpenBSD ISO on the guest volume and a new receipt in workspace output")
        authority = Input.read(args.inputs)
        fields = (args.builder, args.source_bundle, args.source_manifest)
        if any(fields) and not all(fields):
            raise ValueError("Select the Builder, source bundle and source manifest together")
        source = (dict(zip(("builder.tar", "source-bundle.tar.gz", "source-bundle.json"), map(Input.read, fields)))
                  if all(fields) else None)
        error = None
        with mechanical_volume_lease(volume):
            output.parent.mkdir(parents=True, exist_ok=True)
            try:
                upgrade = Input.read(args.upgrade_inputs) if args.upgrade_inputs else None
                print(seal_toolchain(authority, output, receipt, source=source, upgrade=upgrade))
            except (ImportError, OSError, ValueError, RuntimeError) as failure:
                # The ISO operation owns no live guest and has already retired its staging directory.
                error = failure
        if error is not None:
            raise error
    except (ImportError, OSError, RuntimeError, ValueError) as error:
        parser.error(str(error))


if __name__ == "__main__":
    main()
