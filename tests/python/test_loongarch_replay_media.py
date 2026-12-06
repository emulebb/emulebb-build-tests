import hashlib
import json

import pytest

from emule_test_harness.loongarch_replay_media import GUEST_FILES, _prepare_payload


def test_loongarch_media_binds_the_selected_source_and_guest_bytes(tmp_path):
    kit = tmp_path / "kit"
    kit.mkdir()
    expected = {}
    for name in GUEST_FILES:
        payload = name.encode()
        (kit / name).write_bytes(payload)
        expected[name] = hashlib.sha256(payload).hexdigest()
    package = tmp_path / "emulebb-rust-v0.1.0-beta.2-linux-loong64-gnu.tar.zst"
    sbom = tmp_path / "emulebb-rust-v0.1.0-beta.2-linux-loong64-gnu.sbom.spdx.json"
    package.write_bytes(b"exact package")
    sbom.write_bytes(b"exact SBOM")
    manifest = package.with_name(package.name + ".manifest.json")
    manifest.write_text(json.dumps({
        "target": "loongarch64-unknown-linux-gnu", "version": "0.1.0-beta.2", "channel": "development",
        "source": {"emulebbRust": {"commit": "a" * 40}},
        "asset": package.name, "sha256": hashlib.sha256(package.read_bytes()).hexdigest(),
        "sbom": sbom.name, "sbomSha256": hashlib.sha256(sbom.read_bytes()).hexdigest(),
    }), encoding="utf-8")
    pins = {"status": "verified-guest-inputs", "runtimePlatform": "loong64", "version": "0.1.0-beta.2",
            "channel": "development", "sourceSha": "a" * 40, "files": expected}
    files, hashes = _prepare_payload(package, kit, pins)
    assert files.keys() == hashes.keys() and files[f"release/{package.name}"] == package
    with pytest.raises(ValueError, match="archive or manifest differs"):
        _prepare_payload(package, kit, {**pins, "sourceSha": "b" * 40})
    (kit / "contract.yaml").write_bytes(b"different contract")
    with pytest.raises(ValueError, match="fixture bytes differ"):
        _prepare_payload(package, kit, pins)
