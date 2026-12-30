"""Closed checks for disposable launcher routes. No daemon or browser is started."""

import os
from pathlib import Path
from types import SimpleNamespace

import pytest

from emule_test_harness import release_profile_selection as selection


def fixture(tmp_path, monkeypatch, route):
    install = tmp_path / "test install"
    install.mkdir()
    binary = install / "daemon"
    binary.touch()
    entry = None
    if route != "portable":
        entry = install / ("launch" if route == "bundle" else "AppRun")
        entry.write_text("if command -v open >/dev/null", encoding="utf-8")
        monkeypatch.setattr(selection.shutil, "which", lambda *_, **__: "/usr/bin/dirname")
        monkeypatch.setattr(Path, "symlink_to", lambda path, _: path.touch())
    return selection.ProfileSelection(tmp_path, binary, entry, route)


@pytest.mark.parametrize("route", ["portable", "appimage", "bundle"])
def test_profile_defaults_reopen_same_root_without_leaking_paths(tmp_path, monkeypatch, route):
    probe = fixture(tmp_path, monkeypatch, route)
    first, second = probe.launch(restart=False), probe.launch(restart=True)
    assert first.command == second.command == [str(probe.entry)]
    assert first.cwd != second.cwd and first.cwd.is_dir() and second.cwd.is_dir()
    if route == "appimage":
        assert "HOME" not in first.env and first.env["XDG_CONFIG_HOME"] == str(probe.profile.parent)
        assert second.env["XDG_CONFIG_HOME"] == "relative"
        assert Path(second.env["HOME"]) / ".config" / "emulebb-rust" == probe.profile
    elif route == "bundle":
        assert Path(first.env["HOME"]) / "Library/Application Support/emulebb-rust" == probe.profile
        assert second.env["HOME"] == first.env["HOME"]
    else:
        assert probe.profile == probe.binary.parent
    busy = True

    def command(args, *, cwd, env, **kwargs):
        assert "HOME" not in env and "XDG_CONFIG_HOME" not in env
        assert Path(env["TMPDIR"]) == probe.temp
        if args[1] == "--version":
            return SimpleNamespace(returncode=2, stderr="An absolute HOME or --profile is required")
        if args[1] == "--profile=relative":
            assert (cwd / "relative").is_file()
            return SimpleNamespace(returncode=1, stderr="failed to create default profile")
        assert args[1] == "--profile" and not Path(args[2]).is_absolute()
        assert (cwd / args[2]).resolve() == probe.profile.resolve()
        if args[4] == "set":
            assert cwd == first.cwd and args[6] == selection.MARKER
            probe.profile.mkdir(parents=True, exist_ok=True)
            (probe.profile / selection.RUST_PROFILE_METADATA_FILE).touch()
            return SimpleNamespace(returncode=0)
        assert args[0] == str(probe.binary) and args[4] == "get" and cwd == second.cwd
        return SimpleNamespace(returncode=int(busy), stderr="profile is already in use:" if busy else "",
                               stdout=selection.MARKER if not busy else "")

    monkeypatch.setattr(selection.subprocess, "run", command)
    probe.initialize()
    (probe.profile / selection.RUST_PROFILE_SETTINGS_FILE).touch()
    mode = probe.binary.parent.stat().st_mode
    try:
        probe.protect_install()
        if route != "portable" and os.name != "nt":
            assert not (probe.binary.parent.stat().st_mode & 0o222)
        probe.verify_owner()
        busy = False
        with pytest.raises(RuntimeError, match="active packaged profile owner"):
            probe.verify_owner()
        proof = probe.finish()
        assert proof["status"] == "passed" and str(tmp_path) not in str(proof)
        (probe.temp / selection.RUST_PROFILE_METADATA_FILE).touch()
        with pytest.raises(RuntimeError, match="outside"):
            probe.finish()
    finally:
        probe.restore_install()
    assert probe.binary.parent.stat().st_mode == mode


def test_package_launcher_refuses_uncontrolled_browser_probe(tmp_path):
    entry = tmp_path / "launch"
    entry.write_text("/usr/bin/open http://127.0.0.1/", encoding="utf-8")
    with pytest.raises(RuntimeError, match="browser-free"):
        selection.ProfileSelection(tmp_path, tmp_path / "daemon", entry, "bundle")
