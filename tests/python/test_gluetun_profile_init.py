import json

import pytest

from emule_test_harness import gluetun_profile_init as probe
from emule_test_harness.rust_local_ed2k import file_sha256


def test_exact_image_verifies_defaults_and_preserves_dns_on_reentry(tmp_path, monkeypatch):
    template = tmp_path / "compose.yaml"
    template.write_text("pinned template", encoding="utf-8")
    image = "registry.example.test/daemon@sha256:" + "1" * 64
    config = "sha256:" + "2" * 64
    commands = []

    def docker(*arguments, env=None):
        commands.append(arguments)
        if arguments[:2] == ("image", "inspect"):
            return config + "\n"
        if arguments[0] == "compose":
            current = env.get(probe.DNS_VARIABLE, "1.1.1.1:53")
            return json.dumps({"services": {"emulebb-rust": {
                "image": image, "environment": {probe.DNS_VARIABLE: current},
            }}})
        assert arguments[:6] == ("run", "--rm", "--pull", "never", "--platform", "linux/arm64")
        assert arguments[arguments.index("--network") + 1] == "none"
        assert arguments[arguments.index("--entrypoint") + 2] == config
        endpoint = arguments[arguments.index("--env") + 1].split("=", 1)[1]
        assert arguments[-5] != endpoint
        return f'tun0\nblock\n["{endpoint}"]\ntrue\n'

    monkeypatch.setenv(probe.DNS_VARIABLE, "8.8.8.8:53")
    monkeypatch.setattr(probe, "_docker", docker)
    result = probe.verify_profile_init(template, file_sha256(template), image, config, "linux/arm64")
    assert len(commands) == 5
    assert result["providerTunnelTested"] is False
    assert result["cases"]["override"]["settings"][probe.SETTINGS[2]] == ["9.9.9.9:53"]
    assert result["cases"]["override"]["reentryDns"] == "1.1.1.1:53"


def test_bad_template_and_config_fail_before_executing_any_payload(tmp_path, monkeypatch):
    template = tmp_path / "compose.yaml"
    template.write_text("pinned template", encoding="utf-8")
    calls = []

    def docker(*arguments, env=None):
        calls.append(arguments)
        return "different config"

    monkeypatch.setattr(probe, "_docker", docker)
    with pytest.raises(RuntimeError, match="trusted digest"):
        probe.verify_profile_init(template, "bad", "image", "config", "linux/amd64")
    assert not calls
    with pytest.raises(RuntimeError, match="selected OCI config"):
        probe.verify_profile_init(template, file_sha256(template), "image", "config", "linux/amd64")
    assert len(calls) == 1
