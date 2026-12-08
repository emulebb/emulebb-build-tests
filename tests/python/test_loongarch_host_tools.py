import hashlib
import json

import pytest

from emule_test_harness import loongarch_host_tools as host


@pytest.fixture
def host_inputs(monkeypatch, tmp_path):
    files = {"qemu": "qemu-system-loongarch64", "qemu_img": "qemu-img", "firmware": "code.fd", "firmware_vars": "vars.fd"}
    tools, paths = {}, {}
    for name, filename in files.items():
        content = filename.encode()
        path = tmp_path / filename
        path.write_bytes(content)
        paths[name] = path
        tools[name] = {"filename": filename, "sha256": hashlib.sha256(content).hexdigest()}
    manifest = tmp_path / "pins.json"
    manifest.write_text(json.dumps({"hostPlatform": "linux/amd64", "qemuVersion": "11.1.3", "tools": tools}), encoding="utf-8")
    monkeypatch.setattr(host, "MANIFEST", manifest)
    monkeypatch.setattr(host.platform, "system", lambda: "Linux")
    monkeypatch.setattr(host.platform, "machine", lambda: "x86_64")
    return paths, tools


def test_host_tool_receipt_only_probes_pinned_tools(host_inputs, monkeypatch):
    paths, tools = host_inputs
    commands = {
        (str(paths["qemu"]), "--version"): "QEMU emulator version 11.1.3 (Debian)\n",
        (str(paths["qemu_img"]), "--version"): "qemu-img version 11.1.3\n",
        (str(paths["qemu"]), "-machine", "help"): "Supported machines are:\nvirt Demo system\n",
        (str(paths["qemu"]), "-cpu", "help"): "Available CPUs:\n  la464\n",
    }
    monkeypatch.setattr(host.subprocess, "check_output", lambda argv, **_kwargs: commands[tuple(argv)])
    receipt = host.verify_host_tools(paths)
    assert receipt["tools"]["qemu"] == {"path": str(paths["qemu"]), "sha256": tools["qemu"]["sha256"]}
    assert receipt["tools"]["firmware_vars"]["sha256"] == tools["firmware_vars"]["sha256"]
    assert receipt["guestMachine"] == "virt" and receipt["guestCpu"] == "la464"
    assert receipt["runtimeExecuted"] is False and receipt["publicationEligible"] is False
    commands[(str(paths["qemu"]), "-cpu", "help")] = "la132\n"
    with pytest.raises(ValueError, match="la464 CPU"):
        host.verify_host_tools(paths)
    commands[(str(paths["qemu_img"]), "--version")] = "qemu-img version 11.1.30\n"
    with pytest.raises(ValueError, match=r"qemu-img version 11\.1\.3"):
        host.verify_host_tools(paths)


def test_host_tool_validation_rejects_wrong_host_and_changed_firmware(host_inputs, monkeypatch):
    paths, _tools = host_inputs
    monkeypatch.setattr(host.platform, "machine", lambda: "aarch64")
    with pytest.raises(ValueError, match="requires Linux x64"):
        host.verify_host_tools(paths)
    monkeypatch.setattr(host.platform, "machine", lambda: "x86_64")
    monkeypatch.setattr(host.subprocess, "check_output", lambda *_args, **_kwargs: pytest.fail("Unverified tool ran"))
    with pytest.raises(ValueError, match="both LoongArch firmware files"):
        host.verify_host_tools({name: path for name, path in paths.items() if name != "firmware_vars"})
    paths["firmware"].write_bytes(b"different firmware")
    with pytest.raises(ValueError, match="expected SHA-256"):
        host.verify_host_tools(paths)
