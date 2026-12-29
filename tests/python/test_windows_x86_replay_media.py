import hashlib
import json
from pathlib import Path
import runpy
from types import SimpleNamespace
from zipfile import ZipFile

import pytest

from emule_test_harness import vm_lab_inventory as lab
from emule_test_harness import windows_x86_replay_media as media

from emule_test_harness.mechanical_guest_volume import LEASE_NAME, VOLUME_ROOT_ENV, mechanical_volume_lease
from emule_test_harness.vm_lab_inventory import INVENTORY, SCHEMA
from emule_test_harness.windows_x86_replay_media import GUEST_TOOLS, _verify_executable, _verify_package_origin


def test_replay_media_verifies_pe32_without_executing_the_package(tmp_path):
    package = tmp_path / "package.zip"
    pe = b"MZ" + bytes(58) + (64).to_bytes(4, "little") + b"PE\0\0\x4c\x01" + bytes(18) + b"\x0b\x01"
    with ZipFile(package, "w") as archive:
        archive.writestr("package/emulebb-rust.exe", pe)
    _verify_executable(package, {"executableSha256": hashlib.sha256(pe).hexdigest()})
    with pytest.raises(ValueError, match="differs from its manifest"):
        _verify_executable(package, {"executableSha256": "a" * 64})


def test_package_media_requires_the_exact_hosted_producer():
    workflow = {"repository": "emulebb/emulebb-rust", "runId": "42", "runAttempt": "2", "workflowSha": "a" * 40}
    hosted = {"origin": "github-actions", "workflow": workflow}
    local = {"origin": "local-development", "workflow": None}

    _verify_package_origin(local, None)
    _verify_package_origin(hosted, workflow)
    with pytest.raises(ValueError, match="manifest producer differs"):
        _verify_package_origin(hosted, None)
    with pytest.raises(ValueError, match="manifest producer differs"):
        _verify_package_origin(hosted, {**workflow, "runId": "43"})
    with pytest.raises(ValueError, match="manifest producer differs"):
        _verify_package_origin(hosted, {**workflow, "runAttempt": "1"})
    with pytest.raises(ValueError, match="Select the exact repository"):
        _verify_package_origin(hosted, {**workflow, "runAttempt": "0"})


@pytest.mark.parametrize(("ref", "event", "workflow", "accepted"), [
    ("refs/tags/rust-v0.1.0", "push", "release.yml", True),
    ("refs/heads/main", "workflow_dispatch", "release.yml", True),
    ("refs/heads/main", "push", "release.yml", False),
    ("refs/heads/feature", "workflow_dispatch", "release.yml", False),
    ("refs/tags/rust-v0.1.1", "push", "release.yml", False),
    ("refs/tags/rust-v0.1.0", "push", "nightly.yml", False),
])
def test_stable_qualification_requires_the_exact_release_caller(ref, event, workflow, accepted, monkeypatch, tmp_path):
    script = Path(__file__).resolve().parents[2] / "scripts/qualify-windows-x86-nightly.py"
    verify = runpy.run_path(str(script))["verify_release_ref"]
    source = "a" * 40
    env = {
        "GITHUB_ACTIONS": "true", "GITHUB_REF": ref, "GITHUB_EVENT_NAME": event,
        "GITHUB_REPOSITORY": "emulebb/emulebb-rust",
        "GITHUB_WORKFLOW_REF": f"emulebb/emulebb-rust/.github/workflows/{workflow}@{ref}",
        "GITHUB_SHA": source, "GITHUB_WORKFLOW_SHA": source,
    }
    calls = []

    def run(cmd, *, check, timeout=None):
        assert check
        if cmd[3] == "fetch":
            assert timeout is None
        calls.append(cmd[3:])

    monkeypatch.setitem(verify.__globals__, "os", SimpleNamespace(name="nt", environ=env))
    monkeypatch.setitem(verify.__globals__, "subprocess", SimpleNamespace(run=run))
    args = ("stable", tmp_path / "emulebb-rust-v0.1.0-windows-x86.zip", source, tmp_path)
    if accepted:
        verify(*args)
        if ref.startswith("refs/tags/"):
            assert calls == [
                ["fetch", "--no-tags", "origin", "refs/heads/main"],
                ["merge-base", "--is-ancestor", source, "FETCH_HEAD"],
            ]
        else:
            assert calls == []
    else:
        with pytest.raises(ValueError, match="exact release tag or a rehearsal on main"):
            verify(*args)
        assert calls == []


@pytest.mark.parametrize("version", ["0.1.0-beta.2.nightly.20261210.gaaaaaaaa", "0.1.0-nightly.20261210.gaaaaaaaa"])
def test_local_replay_pins_original_package_and_tag(tmp_path, version):
    script = Path(__file__).resolve().parents[2] / "scripts/qualify-windows-x86-nightly.py"
    select = runpy.run_path(str(script))["published_replay_inputs"]
    source = "a" * 40
    package = tmp_path / f"emulebb-rust-v{version}-windows-x86.zip"
    package.write_bytes(b"exact package")
    manifest = package.with_name(package.name + ".manifest.json")
    producer = {"repository": "emulebb/emulebb-rust", "workflowSha": source}
    manifest.write_text(json.dumps({
        "asset": package.name, "sha256": hashlib.sha256(package.read_bytes()).hexdigest(),
        "version": version, "origin": "github-actions", "source": {"emulebbRust": {"commit": source}},
        "workflow": producer,
    }), encoding="utf-8")
    pin = hashlib.sha256(manifest.read_bytes()).hexdigest()
    assert select(package, pin, source) == (producer, f"refs/tags/rust-v{version}")
    with pytest.raises(ValueError, match="differs from the selected release digest"):
        select(package, "b" * 64, source)
    package.write_bytes(b"substituted package")
    with pytest.raises(ValueError, match="exact published Windows x86 Nightly ZIP"):
        select(package, pin, source)


def test_local_placement_rejects_an_unregistered_volume_without_writing(tmp_path, monkeypatch):
    script = Path(__file__).resolve().parents[2] / "scripts/qualify-windows-x86-nightly.py"
    preview = runpy.run_path(str(script))["local_placement"]
    workspace = tmp_path / "workspace"
    volume = tmp_path / "registered"
    other = tmp_path / "unregistered"
    volume.mkdir()
    other.mkdir()
    inventory = workspace / INVENTORY
    inventory.parent.mkdir(parents=True)
    inventory.write_text(json.dumps({
        "schema": SCHEMA,
        "volumes": {"disk": {"root": str(volume), "owner": "Lab operator"}},
        "workloads": {"windows-x86": "disk"},
    }), encoding="utf-8")
    monkeypatch.setitem(preview.__globals__, "get_required_emule_workspace_root", lambda: workspace)
    monkeypatch.setitem(preview.__globals__, "os", SimpleNamespace(name="nt", environ={}))
    monkeypatch.setenv(VOLUME_ROOT_ENV, str(other))
    with pytest.raises(ValueError, match="disagrees with the registered"):
        preview()
    assert list(other.iterdir()) == []
    assert list(volume.iterdir()) == []
    monkeypatch.delenv(VOLUME_ROOT_ENV)
    _, volume_id, root, run = preview()
    assert volume_id == "disk"
    assert root == volume
    assert run.parent == volume / "emulebb-lab" / "runs"
    assert not run.exists()


def test_local_placement_uses_the_assigned_disk_without_changing_default(tmp_path, monkeypatch):
    script = Path(__file__).resolve().parents[2] / "scripts/qualify-windows-x86-nightly.py"
    preview = runpy.run_path(str(script))["local_placement"]
    workspace = tmp_path / "workspace"
    default, assigned = tmp_path / "default", tmp_path / "assigned"
    default.mkdir()
    assigned.mkdir()
    inventory = workspace / INVENTORY
    inventory.parent.mkdir(parents=True)
    inventory.write_text(json.dumps({
        "schema": SCHEMA,
        "volumes": {p.name: {"root": str(p), "owner": "Lab operator"} for p in (default, assigned)},
        "workloads": {"windows-x86": "assigned"},
        "storage": {"environment": {VOLUME_ROOT_ENV: str(default)}, "reservePercent": 10,
                    "identities": {"assigned": {"mount": "mount", "volumeId": "uid"}}},
    }), encoding="utf-8")
    monkeypatch.setitem(preview.__globals__, "get_required_emule_workspace_root", lambda: workspace)
    monkeypatch.setitem(preview.__globals__, "os", SimpleNamespace(name="nt", environ={}))
    monkeypatch.setattr(lab, "_windows_volume_identity", lambda *a, **kw: ("mount", "uid", 2))
    monkeypatch.setattr(lab.shutil, "disk_usage", lambda _: SimpleNamespace(total=100, free=25))
    monkeypatch.setenv(VOLUME_ROOT_ENV, str(default))
    _, key, volume, run = preview()
    assert key == "assigned" and volume == assigned
    assert run.parent == assigned / "emulebb-lab/runs"
    assert not list(default.iterdir()) and not list(assigned.iterdir())
    monkeypatch.setenv(VOLUME_ROOT_ENV, str(assigned))
    with pytest.raises(ValueError, match="registered default"):
        preview()


def test_registered_media_checks_assigned_run_and_lease_before_reading(tmp_path, monkeypatch, capsys):
    workspace, output, volume = tmp_path / "workspace", tmp_path / "output", tmp_path / "volume"
    inventory = workspace / INVENTORY
    inventory.parent.mkdir(parents=True)
    output.mkdir()
    run = volume / "emulebb-lab/runs/windows-x86-test"
    run.mkdir(parents=True)
    inventory.write_text(json.dumps({
        "schema": SCHEMA, "volumes": {"disk": {"root": str(volume), "owner": "Lab operator"}},
        "workloads": {"windows-x86": "disk"},
    }), encoding="utf-8")
    monkeypatch.setenv(VOLUME_ROOT_ENV, str(output))
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)
    monkeypatch.setattr(media, "get_required_emule_workspace_root", lambda: workspace)
    monkeypatch.setattr(media, "get_workspace_output_root", lambda: output)

    def invoke(directory):
        monkeypatch.setattr("sys.argv", ["media", "--registered-local-run", "--leased-guest-kit",
            "--package", str(output / "emulebb-rust-v0.1.0-windows-x86.zip"),
            "--receipt", str(output / "receipt.json"), "--output", str(directory / "replay.iso"),
            "--guest-inputs", str(volume / LEASE_NAME / "guest-inputs"),
            "--source-sha", "a"*40, "--harness-sha", "b"*40, "--contract-sha256", "c"*64])
        media.main()

    with pytest.raises(SystemExit):
        invoke(run)
    assert "active mechanical volume lease" in capsys.readouterr().err
    with mechanical_volume_lease(volume):
        with pytest.raises(SystemExit):
            invoke(volume)
        assert "registered Windows x86 run" in capsys.readouterr().err
        with pytest.raises(FileNotFoundError) as failed:
            invoke(run)
        assert Path(failed.value.filename).parent == output
    assert not list(run.iterdir())


@pytest.mark.parametrize("shutdown_confirmed,readback", [(True, 0), (True, 1), (False, 0)])
@pytest.mark.parametrize("local", [True, False])
def test_replay_holds_lease_through_readback_and_cleanup(tmp_path, monkeypatch, capsys, shutdown_confirmed, readback,
                                                       local):
    script = Path(__file__).resolve().parents[2] / "scripts/qualify-windows-x86-nightly.py"
    qualify = runpy.run_path(str(script))["qualify"]
    volume = tmp_path / "volume"
    volume.mkdir()
    report = tmp_path / "report"
    report.mkdir()
    kit_source = tmp_path / "kit"
    kit_source.mkdir()
    tools = {name: hashlib.sha256(name.encode()).hexdigest() for name in GUEST_TOOLS}
    for name in tools:
        (kit_source / name).write_text(name, encoding="utf-8")
    tools_receipt = tmp_path / "tools.json"
    tools_receipt.write_text(json.dumps({"tools": tools}), encoding="utf-8")
    contract = tmp_path / "contract.yaml"
    contract.write_bytes(b"openapi: 3.1.0\n")
    (tmp_path / "package.zip.manifest.json").write_text("{}", encoding="utf-8")
    operator = {"TOOLS": kit_source, "TOOLS_RECEIPT": tools_receipt, "QEMU_DIR": tmp_path,
                "BASE": volume / "base.qcow2", "BASE_RECEIPT": tmp_path / "base.json"}
    workflow = {"runId": "42", "runAttempt": "1"}
    lock_path = volume / LEASE_NAME
    local_run = volume / "emulebb-lab" / "runs" / "windows-x86-test" if local else None
    iso = local_run / "replay.iso" if local else volume / "replay-42-1.iso"
    overlay = local_run / "guest.qcow2" if local else volume / "replay-42-1.qcow2"
    monkeypatch.delenv(VOLUME_ROOT_ENV, raising=False)
    scripts = []

    def fake_script(name, *arguments, **kwargs):
        scripts.append(name)
        assert lock_path.is_dir()
        if name == "prepare-windows-x86-replay-media.py":
            assert "--leased-guest-kit" in arguments
            assert arguments[arguments.index("--output") + 1] == iso
            assert ("--registered-local-run" in arguments) == local
            assert "env" not in kwargs
            assert (lock_path / "guest-inputs" / "rust.bundle").is_file()
            iso.touch()
        elif name == "run-windows-x86-replay.py":
            assert "--unattended" in arguments
            assert ("--registered-local-run" in arguments) == local
            guest = report / "guest"
            guest.mkdir()
            overlay.touch()
            (guest / "guest-serial.log").touch()
            if shutdown_confirmed:
                (guest / "runtime-exit.json").write_text(
                    '{"qemuExit":0,"coldDiskCheckExit":0}', encoding="utf-8",
                )
        else:
            assert name == "read-windows-x86-replay.py"
            assert iso.is_file() and overlay.is_file()
            if readback:
                failed = report / "readback"
                failed.mkdir()
                (failed / "lifecycle-failure.json").write_text("{}", encoding="utf-8")
                (failed / "lifecycle.log").write_bytes(b"private: parallelTransfer: private")
            return readback
        return 0

    monkeypatch.setitem(qualify.__globals__, "run_script", fake_script)
    monkeypatch.setitem(qualify.__globals__, "pinned_bundle", lambda *_args, **_kwargs: _args[2].touch())
    args = SimpleNamespace(contract=contract, source_sha="b" * 40, harness_sha="a" * 40, channel="stable")

    def perform_replay():
        with mechanical_volume_lease(volume) as lease:
            return qualify(args, tmp_path / "package.zip", tmp_path, report, operator, workflow, lease=lease,
                           local_run=local_run, manifest_pin="a" * 64 if local else None)

    if shutdown_confirmed:
        assert perform_replay() == readback
        assert capsys.readouterr().err == (
            "Windows x86 failure stage=parallel-transfer replayExit=0 readbackExit=1\n" if readback else ""
        )
        assert scripts[-1] == "read-windows-x86-replay.py"
        assert not lock_path.exists()
        assert not iso.exists() and not overlay.exists()
        if local:
            assert not local_run.exists()
    else:
        with pytest.raises(FileNotFoundError):
            perform_replay()
        assert scripts[-1] == "run-windows-x86-replay.py"
        assert lock_path.is_dir()
        assert iso.is_file() and overlay.is_file()
