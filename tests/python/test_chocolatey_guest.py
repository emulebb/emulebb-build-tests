"""The native Chocolatey wrapper validates immutable inputs before running an installer."""

import argparse
import json
import os
from pathlib import Path
from types import SimpleNamespace
from zipfile import ZipFile

import pytest

from emule_test_harness import chocolatey_guest as subject


@pytest.fixture
def guest(tmp_path, monkeypatch):
    root, rust = tmp_path / "harness", tmp_path / "rust"
    root.mkdir()
    rust.mkdir()
    version = "0.1.0-beta.1"
    package = tmp_path / f"emulebb-rust.{version}.nupkg"
    msi, contract, python, lock = (
        tmp_path / "chocolatey.msi", tmp_path / "openapi.yaml", tmp_path / "python.exe", root / "uv.lock",
    )
    for path in (msi, contract, python, lock):
        path.write_text(path.name, encoding="utf-8")
    monkeypatch.setattr(subject, "ROOT", root)
    monkeypatch.setattr(subject.sys, "executable", str(python))
    monkeypatch.setattr(subject, "require_clean_git_source",
                        lambda repo, *, label: SimpleNamespace(revision=("a" if repo == root else "b") * 40))
    payloads = {"x64": "c" * 64, "arm64": "d" * 64}

    def write_recipe(*, base=subject.RELEASE_URL, extra=""):
        recipe = "".join(
            f"    '{arch}' = @{{ Url = '{base}/rust-v{version}/emulebb-rust-v{version}-windows-{arch}.zip'; "
            f"Checksum = '{digest}' }}\n"
            for arch, digest in payloads.items()
        )
        with ZipFile(package, "w") as archive:
            archive.writestr("tools/chocolateyinstall.ps1", recipe + extra)

    write_recipe()
    data = {"schema": subject.INPUT_SCHEMA, "route": subject.ROUTE, "version": version, "platform": "arm64",
            "sourceSha": "b" * 40, "harnessSha": "a" * 40, "payloads": payloads,
            "msiSha256": subject.file_sha256(msi), "pythonSha256": subject.file_sha256(python),
            "contractSha256": subject.file_sha256(contract), "harnessLockSha256": subject.file_sha256(lock)}
    args = argparse.Namespace(input_receipt=tmp_path / "input.json", route=subject.ROUTE,
                              rust_repo=rust, report_path=tmp_path / "smoke.json")

    def pin_input():
        data["packageSha256"] = subject.file_sha256(package)
        args.input_receipt.write_text(json.dumps(data), encoding="utf-8")
        args.input_receipt_sha256 = subject.file_sha256(args.input_receipt)

    pin_input()
    return SimpleNamespace(data=data, args=args, pin_input=pin_input, write_recipe=write_recipe,
                           msi=msi, contract=contract)


@pytest.mark.parametrize(("fault", "error"), [
    ("route", "Explicit guest route"),
    ("write", "receipt size or SHA-256"),
    ("msi", "input bytes differ"),
    ("url", "authorized published HTTPS payloads"),
    ("extra-url", "authorized published HTTPS payloads"),
    ("revision", "exact receipt revisions"),
    ("arm-emulation", "native Windows arm64 Python process"),
    ("wrong-machine", "native Windows arm64 Python process"),
])
def test_guest_preflight_rejects_mismatch_before_install(guest, monkeypatch, fault, error):
    machine = {"nativeMachine": 0xAA64, "validatorProcessMachine": 0}
    smoke = SimpleNamespace(PACKAGE_SMOKE=SimpleNamespace(_windows_host_identity=lambda: machine))
    monkeypatch.setattr(subject, "load_script_module", lambda *_: smoke)
    monkeypatch.setattr(subject, "_install_chocolatey", lambda *_: pytest.fail("MSI reached before admission"))
    if fault == "route":
        guest.args.route = "offline"
    elif fault == "write":
        guest.args.input_receipt.write_bytes(b"{}")
    elif fault == "msi":
        guest.msi.write_bytes(b"different installer")
    elif fault == "url":
        guest.write_recipe(base="https://example.invalid/releases")
        guest.pin_input()
    elif fault == "extra-url":
        guest.write_recipe(extra="Extra = 'https://example.invalid/other'\n")
        guest.pin_input()
    elif fault == "revision":
        guest.data["sourceSha"] = "e" * 40
        guest.pin_input()
    elif fault == "arm-emulation":
        machine["validatorProcessMachine"] = 0x8664
    else:
        machine["nativeMachine"] = 0x8664
    with pytest.raises((ValueError, RuntimeError), match=error):
        subject.qualify(guest.args)


@pytest.mark.parametrize("wrong_receipt", [False, True])
def test_guest_delegates_exact_candidate_and_checks_lifecycle_receipt(guest, monkeypatch, tmp_path, wrong_receipt):
    calls = []
    smoke = SimpleNamespace(
        PACKAGE_SMOKE=SimpleNamespace(_windows_host_identity=lambda: {"nativeMachine": 0xAA64, "validatorProcessMachine": 0}),
        _admit_candidate=lambda args: calls.append(("admit", args)),
    )
    home = tmp_path / "Chocolatey"
    monkeypatch.setattr(subject, "load_script_module", lambda *_: smoke)
    monkeypatch.setattr(subject, "_install_chocolatey", lambda *args: calls.append(("install", args)) or home)

    def launch(command, *, env, timeout, check):
        calls.append(("run", command))
        assert Path(command[2]).name == "smoke-rust-chocolatey.py"
        assert "--disposable-guest" in command and "--update-fixture" not in command
        assert command[command.index("--expected-payload-sha256") + 1] == guest.data["payloads"]["arm64"]
        assert env["PATH"].split(os.pathsep)[0] == str(home / "bin")
        assert env["EMULEBB_REST_OPENAPI_CONTRACT_PATH"] == str(guest.contract)
        assert check and timeout == 3600
        report = {field: guest.data[field] for field in ("sourceSha", "harnessSha", "packageSha256", "platform")}
        report.update(schema="emulebb.rust.chocolatey-smoke/1", status="passed", phase="complete",
                      releaseVersion=guest.data["version"],
                      payloadSha256=guest.data["payloads"]["x64" if wrong_receipt else "arm64"])
        guest.args.report_path.write_text(json.dumps(report), encoding="utf-8")

    monkeypatch.setattr(subject.subprocess, "run", launch)
    if wrong_receipt:
        with pytest.raises(RuntimeError, match="report differs"):
            subject.qualify(guest.args)
    else:
        subject.qualify(guest.args)
    assert [name for name, _ in calls] == ["admit", "install", "run"]


@pytest.mark.parametrize("exit_code", [0, 1619, 3010])
def test_msi_uses_absolute_verified_input_and_refuses_reboot(tmp_path, monkeypatch, exit_code):
    parent = tmp_path / "mounted media"
    parent.mkdir()
    msi = parent / "chocolatey.msi"
    msi.write_bytes(b"synthetic MSI")
    system = tmp_path / "Windows"
    installer = system / "System32" / "msiexec.exe"
    installer.parent.mkdir(parents=True)
    installer.touch()
    chocolatey = tmp_path / "Chocolatey"
    executable = chocolatey / "bin" / "choco.exe"
    executable.parent.mkdir(parents=True)
    executable.touch()
    installed = False
    monkeypatch.delenv("ChocolateyInstall", raising=False)
    monkeypatch.setattr(subject.shutil, "which", lambda _: None)
    monkeypatch.setattr(subject, "_registry_value", lambda key, name: str(system)
                        if name == "SystemRoot" else str(chocolatey) if installed else None)

    def run(command, *, timeout, check):
        nonlocal installed
        assert command[:6] == [installer, "/i", msi.resolve(), "/qn", "/norestart", "/L*v"]
        assert command[6].is_absolute() and command[6].name == "install.log"
        assert timeout == 300 and not check
        installed = True
        return SimpleNamespace(returncode=exit_code)

    monkeypatch.setattr(subject.subprocess, "run", run)
    if exit_code:
        with pytest.raises(RuntimeError, match=f"exit {exit_code}"):
            subject._install_chocolatey(msi, subject.file_sha256(msi))
    else:
        assert subject._install_chocolatey(msi, subject.file_sha256(msi)) == chocolatey.resolve()
