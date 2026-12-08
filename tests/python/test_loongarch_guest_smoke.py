import base64
import gzip
import hashlib
import json

import pytest

from emule_test_harness.portable_guest_receipt import read_serial_evidence


@pytest.mark.parametrize("prefix", [b"", b"[   24.581259] loong64-proof[319]: "])
def test_read_package_receipt_from_serial(prefix):
    receipt = {"status": "passed", "platform": "linux-loong64-gnu"}
    raw = json.dumps(receipt).encode()
    digest = hashlib.sha256(raw).hexdigest().encode()
    chunk = base64.b64encode(gzip.compress(raw))
    frames = [
        b"EMULEBB_LOONG64_RECEIPT_BEGIN 1 " + digest,
        b"EMULEBB_LOONG64_RECEIPT_CHUNK 0 " + chunk,
        b"EMULEBB_LOONG64_RECEIPT_END",
        b"EMULEBB_LOONG64_FIXTURE_EXIT=0",
    ]
    console = b"\r\n".join(prefix + frame for frame in frames)
    evidence = read_serial_evidence("loong64", console)
    assert evidence["guestReport"] == receipt
    assert evidence["guestExit"] == 0
    with pytest.raises(ValueError, match="receipt hash differs"):
        read_serial_evidence("loong64", console.replace(digest, b"0" * 64))
    with pytest.raises(ValueError, match="frames are out of order"):
        read_serial_evidence("loong64", console.replace(b"CHUNK 0 ", b"CHUNK 1 "))
