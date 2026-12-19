from __future__ import annotations

from contextlib import nullcontext
import importlib.util
import json
from pathlib import Path
from types import SimpleNamespace

import pytest


@pytest.mark.parametrize("existing", [False, True])
def test_reports_omit_api_key_for_fresh_and_legacy_launches(tmp_path, monkeypatch, capsys, existing):
    root = Path(__file__).resolve().parents[2]
    spec = importlib.util.spec_from_file_location("linux_webui_under_test", root / "scripts/start-rust-linux-webui.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    output = tmp_path / "out"
    latest = module.manifest_path(output)
    secret = "synthetic-api-key"
    monkeypatch.setattr(module, "API_KEY", secret)
    if existing:
        latest.parent.mkdir(parents=True)
        latest.write_text(json.dumps({
            "pid": 17, "url": "http://127.0.0.1:4731/", "apiKey": secret, "profile": str(tmp_path / "profile"),
        }), encoding="utf-8")
        monkeypatch.setattr(module.urllib.request, "urlopen", lambda *args, **kw: nullcontext(SimpleNamespace(status=200)))
    else:
        executable = output / "tools/emulebb-rust/bin/emulebb-rust"
        executable.parent.mkdir(parents=True)
        executable.touch()
        monkeypatch.setattr(module, "write_rust_profile", lambda *args, **kw: None)
        monkeypatch.setattr(module.subprocess, "Popen", lambda *args, **kw: SimpleNamespace(pid=17))
        monkeypatch.setattr(module, "wait_ready", lambda *args: None)

    assert module.start(output, tmp_path) == 0
    report = capsys.readouterr().out
    retained = latest.read_text(encoding="utf-8")
    assert secret not in report and secret not in retained
    assert json.loads(report) == json.loads(retained)
    assert json.loads(report)["settingsFile"].endswith(module.RUST_PROFILE_SETTINGS_FILE)
