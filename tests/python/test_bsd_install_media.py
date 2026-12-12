import hashlib
from io import BytesIO

import pytest

from emule_test_harness import bsd_install_media as media
from emule_test_harness.mechanical_guest_volume import LEASE_NAME, mechanical_volume_lease


def test_official_checksum_uses_exact_filename():
    iso = "dfly-x86_64-6.4.2_REL.iso"
    pin = "a" * 32
    checksum = f"{pin.upper()}  {iso}\n{'b' * 32}  {iso}.bz2\n".encode()
    assert media._expected_digest(checksum, iso, "md5") == pin
    with pytest.raises(RuntimeError, match="one exact record"):
        media._expected_digest(checksum * 2, iso, "md5")


@pytest.mark.parametrize("matching", [True, False])
def test_media_only_becomes_reusable_after_checksum_and_under_lease(tmp_path, monkeypatch, matching):
    data = b"synthetic ISO"
    expected = hashlib.sha256(data if matching else b"other").hexdigest()
    target = "openbsd-arm64"
    _, file, index, _ = media._MEDIA[target]

    def open_https(url):
        if url.endswith(index):
            return BytesIO(f"SHA256 ({file}) = {expected}\n".encode())
        assert (tmp_path / LEASE_NAME).is_dir()
        return BytesIO(data)

    monkeypatch.setattr(media, "_open_https", open_https)
    with mechanical_volume_lease(tmp_path):
        with pytest.raises(RuntimeError, match="already leased"):
            media.admit_media(target, tmp_path)

    stored = tmp_path / "bsd-release-media" / target / file
    if matching:
        report = media.admit_media(target, tmp_path)
        assert report["sha256"] == expected and stored.read_bytes() == data
        assert media.admit_media(target, tmp_path) == report
    else:
        with pytest.raises(RuntimeError, match="failed the official checksum"):
            media.admit_media(target, tmp_path)
        assert not stored.exists()
    assert not (tmp_path / LEASE_NAME).exists()
