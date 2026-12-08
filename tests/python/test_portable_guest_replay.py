import argparse
import hashlib
import json
from pathlib import Path

import pytest

from emule_test_harness import portable_guest_replay as replay


@pytest.mark.parametrize(
    ("target", "arguments", "expected_devices"),
    [
        ("armv7", {"kernel", "initrd"}, {"virtio-blk-device,drive=guest", "none"}),
        ("riscv64", {"kernel", "initrd", "firmware"}, {"virtio-blk-device,drive=guest", "none"}),
        ("ppc64le", {"iso"}, {"virtio-blk-pci,drive=guest,bootindex=1", "virtio-scsi-pci,id=fixture-scsi"}),
        ("s390x", {"iso"}, {"virtio-blk-ccw,drive=guest,bootindex=1", "virtio-scsi-ccw,id=fixture-scsi"}),
        ("i686", {"iso"}, {"virtio-blk-pci,drive=guest,bootindex=1", "none"}),
        ("freebsd-arm64", {"iso", "firmware"}, {"user,restrict=on,model=virtio-net-pci",
                                               "virtio-blk-pci,drive=profile"}),
    ],
)
def test_replay_uses_machine_specific_devices_and_offline_network(target, arguments, expected_devices, tmp_path):
    pins = {key: replay.Input(tmp_path / key, "0" * 64) for key in arguments | {"qemu"}}
    command = replay._qemu_command(target, pins, tmp_path / "fresh,overlay", tmp_path / "log", tmp_path / "profile")
    assert expected_devices <= set(command)
    assert any("fresh,,overlay" in argument for argument in command)
    assert "-no-reboot" in command


def test_compose_attaches_two_read_only_discs_with_restricted_uefi_boot(tmp_path):
    pins = {key: replay.Input(tmp_path / f"{key},image", "0" * 64)
            for key in ("qemu", "iso", "runtime_iso", "firmware")}
    command = replay._qemu_command("arm64-compose", pins, tmp_path / "overlay", tmp_path / "log")
    assert "virtio-blk-pci,drive=guest,bootindex=1" in command
    assert "scsi-cd,drive=fixture,bus=fixture-scsi.0" in command
    assert "scsi-cd,drive=runtime,bus=fixture-scsi.0,scsi-id=1" in command
    drives = [argument for argument in command if "media=cdrom" in argument]
    assert len(drives) == 2 and all("readonly=on" in drive and ",,image" in drive for drive in drives)
    assert command[command.index("-nic") + 1] == f"user,restrict=on,model=virtio-net-pci,mac={replay.MAC},ipv6=off"
    assert not any("hostfwd" in option or "drive=profile" in option for option in command)


def _pin(path, raw):
    path.write_bytes(raw)
    return replay.Input(path, hashlib.sha256(raw).hexdigest())


def test_compose_requires_the_preparation_receipts_exact_roles(tmp_path):
    authority = {
        "origin": "local-development", "publicationEligible": False, "platform": "linux/arm64",
        "version": "0.0.1", "sourceSha": "a" * 40, "harnessSha": "b" * 40, "archiveSha256": "c" * 64,
        "ociManifestDigest": "sha256:" + "d" * 64, "imageManifestDigest": "sha256:" + "e" * 64,
        "imageConfigDigest": "sha256:" + "f" * 64,
        "templateSha256": dict.fromkeys(("compose.example.yaml", "compose.gluetun.example.yaml"), "a" * 64),
    }
    selected = _pin(tmp_path / "auth.json", json.dumps(authority).encode())
    seed = _pin(tmp_path / "cidata.iso", b"seed")
    runtime = _pin(tmp_path / "runtime.iso", b"runtime")
    media = _pin(tmp_path / "media.json", json.dumps({
        "schema": "emulebb.rust.arm64-compose-replay-media/1", "status": "verified", "platform": "linux/arm64",
        "publicationEligible": False, "runtimeExecuted": False, "discs": {
            "cidata.iso": {"sha256": seed.digest},
            "runtime.iso": {"sha256": runtime.digest, "members": {"arm64-compose-authority.json": selected.digest}},
        },
    }).encode())
    pins = {"media_receipt": media, "authority": selected, "iso": seed, "runtime_iso": runtime}
    assert replay._compose_authority(pins) == authority
    with pytest.raises(ValueError, match="disc roles"):
        replay._compose_authority({**pins, "iso": runtime, "runtime_iso": seed})
    changed = _pin(tmp_path / "other.json", json.dumps({**authority, "version": "0.0.2"}).encode())
    with pytest.raises(ValueError, match="Builder authority"):
        replay._compose_authority({**pins, "authority": changed})


@pytest.mark.parametrize(("guest_ok", "cold_ok", "qemu_exit"), [
    (True, True, 0), (False, True, 0), (True, False, 0), (True, True, 1),
])
def test_compose_success_depends_on_guest_serial_and_host_lifecycle(monkeypatch, tmp_path, guest_ok, cold_ok, qemu_exit):
    args = argparse.Namespace(target="arm64-compose", preflight=False, work_dir=tmp_path / "work",
                              output_dir=tmp_path / "reports")
    authority = {"sourceSha": "a" * 40, "harnessSha": "b" * 40, "archiveSha256": "c" * 64,
                 "ociManifestDigest": "sha256:" + "d" * 64, "platform": "linux/arm64", "version": "0.0.1"}
    pins = {key: _pin(tmp_path / key, key.encode()) for key in (
        "base", "qemu_img", "qemu", "iso", "runtime_iso", "firmware", "firmware_vars",
    )}
    monkeypatch.setattr(replay, "_checked_chain", lambda *_args: {pins["base"].path: 6 * 1024**3})
    monkeypatch.setattr(replay.subprocess, "check_output", lambda *_args, **_kwargs: "")
    operations = []
    monkeypatch.setattr(replay.subprocess, "run", lambda command, **_kwargs: operations.append(command))
    monkeypatch.setattr(replay, "_cold_check", lambda *_args: {"commandExit": 0, "check-errors": int(not cold_ok)})

    class FakeProcess:
        pid = 1234
        returncode = qemu_exit

        def __enter__(self):
            (args.output_dir / "guest-console.log").write_bytes(b"mock guest console")
            return self

        def __exit__(self, *_args):
            return None

        def wait(self, timeout):
            return self.returncode

        def poll(self):
            return self.returncode

    def verify(raw, selected):
        assert raw == b"mock guest console" and selected == authority
        if not guest_ok:
            raise ValueError("Invalid local Compose smoke evidence")
        return {"serialSha256": "e" * 64, "publicationEligible": False}

    monkeypatch.setattr(replay.subprocess, "Popen", lambda *_args, **_kwargs: FakeProcess())
    monkeypatch.setattr(replay, "verify_arm64_compose_serial", verify)
    success = guest_ok and cold_ok and qemu_exit == 0
    if success:
        replay._run(args, pins, [], authority)
    else:
        with pytest.raises(RuntimeError, match="guest shutdown and cold overlay checks"):
            replay._run(args, pins, [], authority)
    assert operations[1][1:] == [
        "resize", "-q", "-f", "qcow2", str(args.work_dir / "guest.qcow2"), str(replay.COMPOSE_DISK_BYTES),
    ]
    assert list(args.work_dir.iterdir()) == [args.work_dir / "vars.fd"]
    report = args.output_dir / "compose-smoke.json"
    if guest_ok:
        proof = json.loads(report.read_text(encoding="utf-8"))
        assert proof["hostLifecycleVerified"] is success and proof["publicationEligible"] is False
    else:
        assert not report.exists()
        assert json.loads((args.output_dir / "runtime-exit.json").read_bytes())["evidenceError"]


def test_replay_rejects_an_unpinned_backing_disk(monkeypatch, tmp_path):
    base, backing = tmp_path / "base", tmp_path / "backing"
    for path in (base, backing):
        path.touch()
    images = {
        str(base): {"format": "qcow2", "full-backing-filename": str(backing)},
        str(backing): {"format": "qcow2"},
    }
    monkeypatch.setattr(replay.subprocess, "check_output", lambda args, **_kwargs: json.dumps(images[args[-1]]).encode())
    with pytest.raises(ValueError, match="unpinned or cyclic"):
        replay._checked_chain(Path("qemu-img"), [replay.Input(base, "0" * 64)], [base])
    replay._checked_chain(Path("qemu-img"), [replay.Input(path, "0" * 64) for path in (base, backing)], [base])


def test_guest_result_must_prove_exact_identity_and_all_sixteen_transfers():
    asset = {
        "assetSha256": "a" * 64, "packageManifestSha256": "b" * 64, "appSourceRevision": "1" * 40,
        "restStatus": True, "gracefulShutdown": True, "parallelDownloads": {
            "status": "passed", "jobs": 16, "deliveries": [{}] * 16,
        },
    }
    report = {
        "status": "passed", "sourceSha": "1" * 40, "harnessSha": "2" * 40,
        "runtimeExecution": "native", "platform": "linux-s390x-gnu", "results": [asset],
    }
    pins = ("1" * 40, "2" * 40, "a" * 64, "b" * 64)
    replay._require_package_identity("s390x", report, *pins)
    with pytest.raises(ValueError, match="exact package"):
        replay._require_package_identity("ppc64le", report, *pins)
    asset["parallelDownloads"]["deliveries"].pop()
    with pytest.raises(ValueError, match="lifecycle checks"):
        replay._require_package_identity("s390x", report, *pins)
