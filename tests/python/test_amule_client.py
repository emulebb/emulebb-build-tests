from __future__ import annotations

import hashlib
import os
import stat
import subprocess
from pathlib import Path
from unittest.mock import Mock

import pytest

from emule_test_harness import amule_browse_ui, amule_client


def test_browse_data_view_chooses_only_the_visible_row_pane() -> None:
    def pane(width, height, visible=True):
        window = Mock()
        window.rectangle.return_value.width.return_value = width
        window.rectangle.return_value.height.return_value = height
        window.is_visible.return_value = visible
        return window

    control = pane(800, 360)
    header, scrollbar, body = pane(780, 26), pane(16, 340), pane(780, 320)
    control.children.return_value = [scrollbar, header, pane(800, 360, visible=False)]
    assert amule_browse_ui._data_view_body(control) is None
    control.children.return_value.append(body)
    assert amule_browse_ui._data_view_body(control) is body
    control.children.return_value.append(pane(780, 320))
    with pytest.raises(RuntimeError, match="Ambiguous"):
        amule_browse_ui._data_view_body(control)


def test_browse_requires_finished_unfiltered_count_for_exact_peer() -> None:
    peer = "peer.name (test)"
    for label in ("peerXname (test) (9964)", f"{peer} (9964...)", f"{peer} (1/9964)", f"{peer} (Failed)"):
        assert amule_browse_ui._finished_count(label, peer, 9964) is None
    with pytest.raises(RuntimeError, match="expected 9964"):
        amule_browse_ui._finished_count(f"{peer} (9963)", peer, 9964)
    assert amule_browse_ui._finished_count(f"{peer} (9964)", peer, 9964) == 9964
    assert amule_browse_ui._finished_count(f"{peer} (2)", peer, None) == 2


@pytest.mark.parametrize("allow_browse", [False, True])
def test_configure_profile_writes_isolated_daemon_settings(tmp_path: Path, allow_browse: bool) -> None:
    config_dir = tmp_path / "profile" / "config"
    incoming_dir = tmp_path / "profile" / "incoming"
    temp_dir = tmp_path / "profile" / "temp"
    shared_dir = tmp_path / "shared"

    amule_client.configure_profile(
        config_dir=config_dir,
        incoming_dir=incoming_dir,
        temp_dir=temp_dir,
        shared_dir=shared_dir,
        nick="cl-amule-007",
        tcp_port=4662,
        udp_port=4672,
        ec_port=4712,
        ec_password="secret",
        allow_peer_browse=allow_browse,
        create_sparse_files=not allow_browse,
        flush_partial_fixture=allow_browse,
    )

    text = (config_dir / "amule.conf").read_text(encoding="utf-8")
    if os.name == "posix":
        assert stat.S_IMODE((config_dir / "amule.conf").stat().st_mode) == 0o600
    assert "Nick=cl-amule-007" in text
    assert "Address=\n" in text
    assert "ConnectToKad=0" in text
    assert "ConnectToED2K=1" in text
    assert "NewVersionCheck=0" in text
    assert (config_dir / "lastversion").read_text(encoding="utf-8").splitlines() == ["GIT", "3.0.1"]
    assert f"SeeShare={0 if allow_browse else 2}" in text
    assert f"CreateSparseFiles={int(not allow_browse)}\n" in text
    assert f"FileBufferSizePref={0 if allow_browse else 16}\n" in text
    assert f"MaxUpload={1024 if allow_browse else 0}" in text
    assert "ECAddress=127.0.0.1" in text
    assert "ECPort=4712" in text
    assert f"ECPassword={hashlib.md5(b'secret', usedforsecurity=False).hexdigest()}" in text
    assert str(shared_dir.resolve()) in (config_dir / "shareddir.dat").read_text(encoding="utf-8")
    assert (config_dir / "shareddir-explicit.dat").read_text(encoding="utf-8")
    assert (config_dir / "shareddir-recursive.dat").read_text(encoding="utf-8") == ""


def test_required_kad_target_has_no_plain_server_or_public_seed(tmp_path: Path) -> None:
    config = tmp_path / "config"
    options = dict(
        config_dir=config, incoming_dir=tmp_path / "incoming", temp_dir=tmp_path / "temp",
        shared_dir=tmp_path / "shared", nick="private", tcp_port=4662, udp_port=4672,
        ec_port=4712, ec_password="test", required_kad_only=True,
    )
    with pytest.raises(ValueError, match="separate isolated profile"):
        amule_client.configure_profile(**options)
    config.mkdir()
    (config / "nodes.dat").write_bytes(bytes(12))
    amule_client.configure_profile(**options, local_kad_seed=("198.51.100.10", 8080))
    settings = (config / "amule.conf").read_text(encoding="utf-8").splitlines()
    for line in (
        "ConnectToED2K=0", "ConnectToKad=1", "KadNodesUrl=http://198.51.100.10:8080/nodes.dat",
        "IsClientCryptLayerSupported=1", "IsCryptLayerRequested=1", "IsClientCryptLayerRequired=1",
    ):
        assert settings.count(line) == 1



def test_profile_snapshot_omits_ec_password(tmp_path: Path) -> None:
    amule_client.configure_profile(
        config_dir=tmp_path / "config",
        incoming_dir=tmp_path / "incoming",
        temp_dir=tmp_path / "temp",
        shared_dir=tmp_path / "shared",
        nick="client",
        tcp_port=4662,
        udp_port=4672,
        ec_port=4712,
        ec_password="secret",
    )

    snapshot = amule_client.profile_snapshot(tmp_path / "config")

    assert snapshot["eMule.Nick"] == "client"
    assert snapshot["ExternalConnect.ECPort"] == "4712"
    assert all("Password" not in key for key in snapshot)


def test_shared_file_hash_accepts_windows_paths() -> None:
    output = " > 0123456789ABCDEF0123456789ABCDEF\tC:\\shared\\fixture.bin\n > \tNormal - 0(0)\n"

    assert amule_client.shared_file_hash(output, "fixture.bin") == "0123456789abcdef0123456789abcdef"
    assert amule_client.shared_file_hash(output, "other.bin") is None


def test_shared_file_hash_rejects_duplicate_rows() -> None:
    output = "\n".join(
        [
            "0" * 32 + " C:\\one\\fixture.bin",
            "1" * 32 + " C:\\two\\fixture.bin",
        ]
    )

    with pytest.raises(RuntimeError, match="duplicate shared rows"):
        amule_client.shared_file_hash(output, "fixture.bin")


def test_file_link_encodes_name_and_uppercases_hash() -> None:
    assert amule_client.file_link("fixture with spaces.bin", 123, "ab" * 16) == (
        "ed2k://|file|fixture%20with%20spaces.bin|123|ABABABABABABABABABABABABABABABAB|/"
    )


def test_run_command_sends_ec_password_through_stdin(monkeypatch, tmp_path: Path) -> None:
    executable = tmp_path / "amulecmd"
    run = Mock(return_value=subprocess.CompletedProcess([], 0, stdout="ready", stderr=""))
    monkeypatch.setattr(amule_client.subprocess, "run", run)

    assert amule_client.run_command(
        executable, ec_port=4712, ec_password="fixture", command="status",
    ) == "ready"
    args, options = run.call_args
    assert args[0] == [str(executable), "--host=127.0.0.1", "--port=4712", "--password-stdin", "--command=status"]
    assert options["input"] == "fixture\n"


def test_linux_command_and_profile_stay_in_the_same_guest(monkeypatch, tmp_path):
    config = tmp_path / "cfg"

    def translate(path, distro):
        assert distro == "Ubuntu"
        return "/guest/" + path.relative_to(tmp_path).as_posix()

    monkeypatch.setattr(amule_client.rust_ed2k, "wsl_path", translate)
    amule_client.configure_profile(
        config_dir=config, incoming_dir=tmp_path / "incoming", temp_dir=tmp_path / "temp",
        shared_dir=tmp_path / "shared", nick="reader", bind_address="172.16.0.2",
        tcp_port=44001, udp_port=44002, ec_port=44003, ec_password="secret", wsl_distribution="Ubuntu",
    )
    settings = (config / "amule.conf").read_text()
    for row in ("IncomingDir=/guest/incoming", "TempDir=/guest/temp", "ECAddress=127.0.0.1", "UPnPEnabled=0"):
        assert row in settings
    assert (config / "shareddir.dat").read_text().strip() == "/guest/shared"
    launch = Mock()
    monkeypatch.setattr(amule_client.rust_ed2k, "start_wsl_managed_executable", launch)
    amule_client.launch_daemon(tmp_path / "amuled", config, wsl_distribution="Ubuntu")
    assert launch.call_args.args[1] == ["--config-dir=/guest/cfg"]
    assert launch.call_args.kwargs["distribution"] == "Ubuntu"
    control = amule_client.WslControl(tmp_path / "amulecmd", config, "Ubuntu")
    run = Mock(return_value=subprocess.CompletedProcess([], 0, stdout="ready", stderr=""))
    monkeypatch.setattr(amule_client.subprocess, "run", run)
    assert amule_client.run_command(control, ec_port=44003, ec_password="secret", command="status") == "ready"
    assert run.call_args.args[0] == [
        "wsl.exe", "--distribution", "Ubuntu", "--", "/guest/amulecmd", "--config-file=/guest/cfg/remote.conf",
        "--host=127.0.0.1", "--port=44003", "--password-stdin", "--command=status",
    ]
    assert run.call_args.kwargs["input"] == "secret\n"


def test_shared_file_count_accepts_prefixed_amulecmd_statistics_after_timeout(monkeypatch: pytest.MonkeyPatch) -> None:
    responses = iter([subprocess.TimeoutExpired("amulecmd", 0.1), " >   Number of Shared Files: 100000\n"])

    def run_command(_exe, *, ec_port, ec_password, command, timeout_seconds):
        assert command == "Statistics"
        assert 0 < timeout_seconds <= 1
        response = next(responses)
        if isinstance(response, subprocess.TimeoutExpired):
            raise response
        return response

    monkeypatch.setattr(amule_client, "run_command", run_command)
    monkeypatch.setattr(amule_client.time, "sleep", lambda _seconds: None)
    amule_client.wait_for_shared_file_count(
        Path("amulecmd"), ec_port=4712, ec_password="fixture", expected=100_000, timeout_seconds=1,
    )


def test_shutdown_falls_back_when_the_ec_command_itself_times_out(monkeypatch: pytest.MonkeyPatch) -> None:
    command = Mock(side_effect=subprocess.TimeoutExpired("amulecmd", 15))
    monkeypatch.setattr(amule_client, "run_command", command)
    process = Mock()
    process.poll.return_value = None
    process.wait.return_value = -15

    with pytest.raises(RuntimeError, match="EC shutdown ended with TimeoutExpired"):
        amule_client.shutdown_daemon(process, Path("amulecmd"), ec_port=4712, ec_password="fixture")

    process.terminate.assert_called_once_with()
    process.wait.assert_called_once_with(timeout=5.0)
    process.kill.assert_not_called()
