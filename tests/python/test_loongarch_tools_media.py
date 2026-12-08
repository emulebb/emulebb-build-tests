import hashlib
import json
import lzma

import pytest

from emule_test_harness import loongarch_tools_media as media


def _pin(path, data):
    path.write_bytes(data)
    return media.Input(path, hashlib.sha256(data).hexdigest())


@pytest.fixture
def snapshot(tmp_path, monkeypatch):
    debs = tmp_path / "debs"
    debs.mkdir()
    package = _pin(debs / "python3-yaml_6.0_loong64.deb", b"exact native archive")
    archive = f"pool/main/p/pyyaml/{package.path.name}"
    index = _pin(tmp_path / "Packages.xz", lzma.compress((
        f"Package: python3-yaml\nVersion: 6.0\nArchitecture: loong64\nFilename: {archive}\n"
        f"Size: {package.path.stat().st_size}\nSHA256: {package.digest}\n\n"
    ).encode()))
    release = _pin(tmp_path / "InRelease", (
        f"Codename: forky\nSHA256:\n {index.digest} {index.path.stat().st_size} {media.INDEX}\n"
    ).encode())
    keyring = _pin(tmp_path / "archive.pgp", b"trusted archive keys")
    signers = ["A" * 40, "B" * 40]
    manifest = {"snapshot": "https://snapshot.debian.org/archive/debian/20261206T060000Z/",
                "inReleaseSha256": release.digest, "indexSha256": index.digest, "indexBytes": index.path.stat().st_size,
                "keyringSha256": keyring.digest, "signers": signers, "install": ["python3-yaml"],
                "debs": {"python3-yaml": ["6.0", "loong64"]}}
    manifest_path = tmp_path / "manifest.json"
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    monkeypatch.setattr(media, "MANIFEST", manifest_path)
    monkeypatch.setattr(media.subprocess, "check_output",
                        lambda *_args, **_kwargs: "".join(f"[GNUPG:] VALIDSIG {signer} date\n" for signer in signers))
    return package, archive, (release, index, keyring), manifest


def test_plan_and_local_deb_verification_share_signed_inventory(snapshot, tmp_path):
    package, archive, pinned, manifest = snapshot
    plan = media.plan_tools_media(*pinned, tmp_path)
    assert plan["signedIndex"] == pinned[1].digest and plan["signers"] == manifest["signers"]
    assert plan["packages"] == [{
        "name": "python3-yaml", "version": "6.0", "architecture": "loong64", "filename": package.path.name,
        "archivePath": archive, "url": manifest["snapshot"] + archive, "sha256": package.digest,
        "bytes": package.path.stat().st_size,
    }]
    assert media._verified_debs(package.path.parent, plan["packages"]) == ({archive: package.path}, {archive: package.digest})
    (package.path.parent / "unexpected.deb").touch()
    with pytest.raises(ValueError, match="directory differs from the selected closure"):
        media._verified_debs(package.path.parent, plan["packages"])
    (package.path.parent / "unexpected.deb").unlink()
    package.path.write_bytes(b"0" * package.path.stat().st_size)
    with pytest.raises(ValueError, match="expected SHA-256"):
        media._verified_debs(package.path.parent, plan["packages"])


def test_plan_rejects_wrong_signers_or_unsigned_index_linkage(snapshot, tmp_path, monkeypatch):
    _package, _archive, pinned, manifest = snapshot
    release, index, keyring = pinned
    with monkeypatch.context() as patch:
        patch.setattr(media.subprocess, "check_output", lambda *_args, **_kwargs: "[GNUPG:] VALIDSIG " + "A" * 40 + " date\n")
        with pytest.raises(ValueError, match="pinned archive signers"):
            media.plan_tools_media(*pinned, tmp_path)
    changed = _pin(release.path, release.path.read_bytes().replace(b"SHA256:", b"SHA512:"))
    manifest["inReleaseSha256"] = changed.digest
    media.MANIFEST.write_text(json.dumps(manifest), encoding="utf-8")
    with pytest.raises(ValueError, match="does not bind the exact LoongArch package index"):
        media.plan_tools_media(changed, index, keyring, tmp_path)
