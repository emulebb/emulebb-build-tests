import base64
import gzip
import hashlib
import json
import sys
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from emule_test_harness import windows_x86_replay_receipt as reader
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


@pytest.fixture
def active_replay(tmp_path, monkeypatch):
    root = tmp_path.resolve()
    media = dict(status="verified-media-only", sourceSha="a" * 40, harnessSha="b" * 40, isoSha256="1" * 64,
                 packageSha256="2" * 64, manifestSha256="3" * 64, sbomSha256="4" * 64,
                 channel="stable", version="0.1.1")
    source = root / "runner" / "evidence"
    serial = source / "guest" / "guest-serial.log"
    serial.parent.mkdir(parents=True)
    receipt = source / "media.json"
    receipt.write_text(json.dumps(media), encoding="utf-8")
    state = dict(pid=77, name="emulebb-phase2-win10x86-aaaaaaaa", replayIsoSha256=media["isoSha256"],
                 packageSha256=media["packageSha256"], unattended=True, restrictedNetworking=True,
                 startupProvisioning=False)
    running = serial.with_name("running.json")
    running.write_text(json.dumps(state), encoding="utf-8")
    output = root / "reports" / "observation"
    argv = ["read", "--media-receipt", str(receipt), "--serial", str(serial), "--output-dir", str(output),
            "--wait-for-package-sha256", media["packageSha256"]]
    guest = Mock()
    guest.name.return_value = "qemu-system-i386.exe"
    guest.cmdline.return_value = ["qemu", "-name", state["name"], "-serial", f"file:{serial}"]
    monkeypatch.setitem(sys.modules, "psutil", SimpleNamespace(Process=Mock(return_value=guest)))
    monkeypatch.setattr(reader, "sys", SimpleNamespace(platform="win32"))
    monkeypatch.setattr(sys, "argv", argv)
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)
    monkeypatch.setattr(reader, "get_workspace_output_root", lambda: root)
    return SimpleNamespace(guest=guest, output=output, serial=serial, media=media, state=state, running=running,
                           argv=argv)


@pytest.mark.parametrize("case", ["passed", "failed", "wrapper", "missing", "invalid-exit"])
def test_windows_x86_observation_waits_once_and_never_writes_release_proof(active_replay, case, capsys):
    r = active_replay
    media = r.media
    result = dict(appVersion=media["version"], appChannel=media["channel"], appSourceRevision=media["sourceSha"],
                  assetSha256=media["packageSha256"], packageManifestSha256=media["manifestSha256"],
                  sbomSha256=media["sbomSha256"])
    receipt = dict(status="passed", sourceSha=media["sourceSha"], harnessSha=media["harnessSha"],
                   runtimeExecution="native", platform="windows-x86", results=[result])
    log = _frame(b"LOG", b"private text\nPackaged partial checkpoint failed: private value")
    failure = dict(exitCode=True if case == "invalid-exit" else 1, harnessSha=media["harnessSha"])
    raw = log + _frame(b"EXIT", json.dumps(failure).encode())
    if case == "passed":
        raw = log + _frame(b"RECEIPT", json.dumps(receipt).encode())
    elif case == "wrapper":
        raw = _frame(b"WRAPPER-ERROR", b"private details")
    elif case == "missing":
        raw = log
    r.guest.wait.side_effect = lambda: r.serial.write_bytes(raw)
    if case in ("missing", "invalid-exit"):
        with pytest.raises(ValueError, match="unambiguous|failure record"):
            reader.main()
        assert not r.output.exists()
    else:
        assert reader.main() == (0 if case == "passed" else 1)
        note = json.loads((r.output / "observation.json").read_bytes())
        assert note == {"publicationEligible": False, "packageSha256": media["packageSha256"],
                        "serialSha256": hashlib.sha256(raw).hexdigest(),
                        "stage": {"passed": "receipt-verified", "failed": "partial-checkpoint",
                                  "wrapper": "guest-wrapper"}[case]}
        assert not (r.output / "package-smoke.json").exists()
        assert "private" not in capsys.readouterr().out
    r.guest.wait.assert_called_once_with()
    assert r.serial.read_bytes() == raw


@pytest.mark.parametrize("fault", ["package", "media", "hosted", "unrelated", "console", "output"])
def test_windows_x86_observation_refuses_unbound_inputs(active_replay, monkeypatch, fault):
    r = active_replay
    if fault == "package":
        r.argv[-1] = "0" * 64
    elif fault == "media":
        r.running.write_text(json.dumps({**r.state, "replayIsoSha256": "0" * 64}), encoding="utf-8")
    elif fault == "hosted":
        monkeypatch.setenv("GITHUB_ACTIONS", "true")
    elif fault == "unrelated":
        r.guest.name.return_value = "other.exe"
    elif fault == "console":
        r.guest.cmdline.return_value[-1] = "file:elsewhere"
    else:
        r.argv[r.argv.index("--output-dir") + 1] = str(r.serial.parent / "unexpected")
    with pytest.raises(ValueError):
        reader.main()
    r.guest.wait.assert_not_called()
    assert not r.output.exists()
