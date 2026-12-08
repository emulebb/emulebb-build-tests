import gzip
import hashlib
from io import BytesIO
import stat

import pytest

from emule_test_harness import loongarch_installer_media as media
from emule_test_harness.portable_initramfs_media import TRAILER, _entry, _new_header, _pad


def _pin(path, data):
    path.write_bytes(data)
    return media.Input(path, hashlib.sha256(data).hexdigest())


def _signed_inputs(tmp_path, iso):
    return (
        _pin(tmp_path / "SHA256SUMS", f"{iso.digest} *{media.INSTALLER}\n".encode()),
        _pin(tmp_path / "SHA256SUMS.sign", b"detached signature"),
        _pin(tmp_path / "keyring.gpg", b"trusted keyring"),
    )


def test_closed_preseed_matches_retained_configuration():
    data = media._configuration()
    assert hashlib.sha256(data).hexdigest() == "46610f9111eeadc362f94eeaa4f6654d11aaa595b260e47c6fc4a3738bd9ca0f"
    archive = BytesIO(data)
    name, fields, _header = _entry(archive)
    assert name == "fixture" and fields[1] == stat.S_IFDIR | 0o755 and fields[4] == 2
    for expected, (mode, digest) in media.INPUTS.items():
        name, fields, _header = _entry(archive)
        assert name == expected and fields[1] == stat.S_IFREG | mode
        assert hashlib.sha256(archive.read(fields[6])).hexdigest() == digest
        archive.read(_pad(fields[6]))
    assert _entry(archive)[0] == TRAILER and not archive.read()


def test_signed_installer_requires_exact_selected_digest_and_publisher(tmp_path, monkeypatch):
    iso = _pin(tmp_path / "local-renamed.iso", b"stock installer")
    checksums, signature, keyring = _signed_inputs(tmp_path, iso)
    status = f"[GNUPG:] VALIDSIG {media.SIGNER} 2026-12-07\n"
    monkeypatch.setattr(media.subprocess, "check_output", lambda *_args, **_kwargs: status)
    media._signed_installer(iso, checksums, signature, keyring, tmp_path / "valid", "gpgv")
    wrong = media.Input(iso.path, "0" * 64)
    with pytest.raises(ValueError, match="differs from the signed Debian checksum list"):
        media._signed_installer(wrong, checksums, signature, keyring, tmp_path / "wrong-iso", "gpgv")
    status = "[GNUPG:] VALIDSIG " + "A" * 40 + " 2026-12-07\n"
    with pytest.raises(ValueError, match="does not identify the pinned"):
        media._signed_installer(iso, checksums, signature, keyring, tmp_path / "wrong-signer", "gpgv")


@pytest.mark.parametrize("fault", [None, "preseed.cfg", "fixture", "module-abi"])
def test_stage_reads_loongarch_efi_kernel_and_appends_only_the_preseed(tmp_path, monkeypatch, fault):
    pycdlib = pytest.importorskip("pycdlib")
    pe = bytearray(64)
    pe[:2], pe[60:64] = b"MZ", (64).to_bytes(4, "little")
    kernel = bytes(pe) + b"PE\0\0\x64\x62"
    archive = BytesIO()
    release = "7.3.6+deb14-loong64"
    if fault in {"preseed.cfg", "fixture"}:
        _new_header(archive, 1, fault, 0, stat.S_IFREG | 0o644)
    _new_header(archive, 2, f"usr/lib/modules/{release}/kernel/test.ko", 0, stat.S_IFREG | 0o644)
    _new_header(archive, 3, TRAILER, 0, 0)
    initrd = gzip.compress(archive.getvalue(), mtime=0)
    iso = tmp_path / "installer.iso"
    disc = pycdlib.PyCdlib()
    disc.new(rock_ridge="1.09")
    try:
        disc.add_directory(iso_path="/INSTALL", rr_name="install")
        for name, content in (("vmlinuz", kernel), ("initrd.gz", initrd)):
            disc.add_fp(BytesIO(content), len(content), iso_path=f"/INSTALL/{name.upper()};1", rr_name=name)
        path = ""
        for iso_name, rock_ridge in (("DISTS", "dists"), ("FORKY", "forky"), ("MAIN", "main"),
                                      ("D_I", "debian-installer"), ("LOONG64", "binary-loong64")):
            path += "/" + iso_name
            disc.add_directory(iso_path=path, rr_name=rock_ridge)
        indexed_release = "7.3.8+deb14-loong64" if fault == "module-abi" else release
        data = gzip.compress(f"Package: ext4-modules-{indexed_release}-di\n".encode(), mtime=0)
        disc.add_fp(BytesIO(data), len(data), iso_path=path + "/PKGS.GZ;1", rr_name="Packages.gz")
        disc.write(str(iso))
    finally:
        disc.close()
    installer = media.Input(iso, hashlib.sha256(iso.read_bytes()).hexdigest())
    monkeypatch.setattr(media.subprocess, "check_output",
                        lambda *_args, **_kwargs: f"[GNUPG:] VALIDSIG {media.SIGNER} 2026-12-07\n")
    output = tmp_path / "media"
    args = (installer, *_signed_inputs(tmp_path, installer), output)
    if fault:
        expected = "media module releases" if fault == "module-abi" else "already contains fixture member"
        with pytest.raises(ValueError, match=expected):
            media.stage_installer_media(*args)
        assert not output.exists()
        return
    receipt = media.stage_installer_media(*args)
    assert receipt["installerKernelRelease"] == release
    assert receipt["installerSha256"] == installer.digest
    assert receipt["kernel"] == {"file": "vmlinuz", "sha256": hashlib.sha256(kernel).hexdigest()}
    combined = (output / receipt["initrd"]["file"]).read_bytes()
    assert combined[:len(initrd)] == initrd
    assert gzip.decompress(combined[len(initrd):]) == media._configuration()
    assert receipt["initrd"]["sha256"] == hashlib.sha256(combined).hexdigest()
    assert receipt["runtimeExecuted"] is False and receipt["publicationEligible"] is False
