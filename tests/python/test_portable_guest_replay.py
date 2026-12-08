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
