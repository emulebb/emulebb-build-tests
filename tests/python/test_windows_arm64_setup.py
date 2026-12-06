from emule_test_harness.windows_arm64_setup import _qemu_command


def test_diskless_preflight_attaches_tpm_without_media_or_network(tmp_path):
    command = _qemu_command(tmp_path, tmp_path / "vars.fd", tmp_path / "serial.log", {})
    assert command[-3:] == ["-S", "-nic", "none"]
    assert "virt,gic-version=3,secure=off" in command
    assert command[command.index("-cpu") + 1] == "cortex-a76"
    assert "tpm-tis-device,tpmdev=tpm0" in command
    assert not any("media=cdrom" in option for option in command)


def test_installer_and_qualification_discs_are_read_only(tmp_path):
    files = {name: tmp_path / name for name in ("disk", "installer", "qualification", "netdriver")}
    command = _qemu_command(tmp_path, tmp_path / "vars.fd", tmp_path / "serial.log", files)
    drives = [part for part in command if "media=cdrom" in part]
    assert len(drives) == 3 and all("readonly=on" in part for part in drives)
    assert "user,id=setupnet,restrict=on,ipv6=off" in command
    assert "virtio-net-pci,netdev=setupnet,romfile=" in command
    assert all("hostfwd" not in argument for argument in command)
    assert "usb-storage,drive=installer,removable=on,bootindex=1" in command
