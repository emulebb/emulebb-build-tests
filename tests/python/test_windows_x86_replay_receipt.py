import base64
import gzip
import hashlib

import pytest

from emule_test_harness.windows_x86_replay_receipt import _records


def _frame(kind: bytes, raw: bytes) -> bytes:
    digest = hashlib.sha256(raw).hexdigest().encode("ascii")
    return b"EMULEBB-X86-FOLLOW-" + kind + b" " + digest + b" " + base64.b64encode(gzip.compress(raw)) + b"\r\n"


def test_read_windows_x86_records():
    log = _frame(b"LOG", b"exact retained output")
    passed = _frame(b"RECEIPT", b'{"status":"passed"}')
    failed = _frame(b"EXIT", b'{"exitCode":1}')
    assert _records(b"boot output\r\n" + log + passed)[b"RECEIPT"] == b'{"status":"passed"}'
    assert _records(log + failed)[b"EXIT"] == b'{"exitCode":1}'
    with pytest.raises(ValueError, match="unambiguous"):
        _records(log + passed + failed)
    with pytest.raises(ValueError, match="Duplicate"):
        _records(log + log + passed)
    with pytest.raises(ValueError, match="SHA-256 differs"):
        _records(log.replace(hashlib.sha256(b"exact retained output").hexdigest().encode(), b"0" * 64) + passed)
