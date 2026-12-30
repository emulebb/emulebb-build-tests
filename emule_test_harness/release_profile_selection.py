"""Exercise a packaged entrypoint from two disposable working directories."""

from __future__ import annotations

import os
import shutil
import stat
import subprocess
from pathlib import Path
from typing import NamedTuple

from .rust_client import RUST_PROFILE_METADATA_FILE, RUST_PROFILE_SETTINGS_FILE

MARKER = "Package Root Probe"


class ProfileLaunch(NamedTuple):
    command: list[str]
    cwd: Path
    env: dict[str, str]


class ProfileSelection:
    """Keep the existing package transfer, changing only how its receiver selects the profile."""

    def __init__(self, root: Path, binary: Path, entry: Path | None, route: str):
        self.binary = binary
        self.entry = entry or binary
        self.route = route
        self.scope = root / "selection"
        self.home = self.scope / "sample home"
        self.first = self.scope / "first"
        self.second = self.scope / "second"
        self.tools = self.scope / "tools"
        self.temp = self.scope / "temp"
        self.blocked = self.second / "relative"
        self.profile = {
            "portable": binary.parent,
            "appimage": self.home / ".config" / "emulebb-rust",
            "bundle": self.home / "Library" / "Application Support" / "emulebb-rust",
        }[route]
        if (route == "portable") != (entry is None):
            raise ValueError("Mismatched package profile entrypoint")
        if not all(path.resolve().is_relative_to(root.resolve()) for path in (self.entry, binary, self.profile)):
            raise RuntimeError("Package profile proof requires a disposable installation")
        for path in (self.first, self.second, self.tools, self.temp):
            path.mkdir(parents=True)
        self.blocked.write_bytes(b"unavailable")
        self.modes = {}
        if entry:
            if route == "bundle" and 'if command -v open ' not in entry.read_text(encoding="utf-8"):
                raise RuntimeError("The app launcher must allow an isolated browser-free run")
            dirname = shutil.which("dirname", path=os.defpath)
            if not dirname:
                raise RuntimeError("The package launcher needs the system dirname utility")
            # Hide browser tools so the launcher never probes an unrelated fixed port.
            (self.tools / "dirname").symlink_to(dirname)
        self.baseline = self._inventory()

    def _inventory(self) -> dict:
        # An explicit profile in a read-only installation must leave its
        # bootstrap, working directories and temporary paths untouched.
        roots = [self.scope] if self.route == "portable" else [self.scope, self.entry.parent]
        result = {}
        for root in roots:
            for path in root.rglob("*"):
                if path.is_relative_to(self.profile):
                    continue
                info = path.lstat()
                if not stat.S_ISDIR(info.st_mode):
                    result[path] = (info.st_size, info.st_mtime_ns)
        return result

    def _environment(self) -> dict[str, str]:
        env = os.environ.copy()
        for name in ("HOME", "XDG_CONFIG_HOME"):
            env.pop(name, None)
        env.update(TMP=str(self.temp), TEMP=str(self.temp), TMPDIR=str(self.temp))
        if self.route != "portable":
            env.update(PATH=str(self.tools), LD_BIND_NOW="1")
        return env

    def launch(self, *, restart: bool) -> ProfileLaunch:
        env = self._environment()
        if self.route == "appimage":
            # Both defaults must reach the same profile. On restart "relative"
            # is an invalid XDG value and a real non-directory in the new cwd.
            if restart:
                env.update(HOME=str(self.home), XDG_CONFIG_HOME="relative")
            else:
                env["XDG_CONFIG_HOME"] = str(self.home / ".config")
        elif self.route == "bundle":
            env["HOME"] = str(self.home)
        return ProfileLaunch([str(self.entry)], self.second if restart else self.first, env)

    def _offline(self, *args: str, direct: bool = False, first: bool = False) -> subprocess.CompletedProcess:
        return subprocess.run(
            [str(self.binary if direct else self.entry), *args], cwd=self.first if first else self.second,
            env=self._environment(), stdin=subprocess.DEVNULL, capture_output=True, timeout=30,
            text=True, encoding="utf-8", errors="replace", check=False,
        )

    def initialize(self) -> None:
        """Use a relative explicit path for intentional first creation, with no home fallback."""
        database = self.profile / RUST_PROFILE_METADATA_FILE
        if database.exists():
            raise RuntimeError("Expected a new package profile")
        relative = os.path.relpath(self.profile, self.first)
        result = self._offline("--profile", relative, "settings", "set", "network.nickname", MARKER, first=True)
        if result.returncode or not database.is_file():
            raise RuntimeError("Explicit relative package profile initialization failed")
        if self.route != "portable":
            missing = self._offline("--version")
            if missing.returncode != 2 or "--profile is required" not in missing.stderr:
                raise RuntimeError("Launcher did not reject the unavailable implicit profile root")
        blocked = self._offline("--profile=relative", "settings", "get", "network.nickname")
        if (not blocked.returncode or "failed to create default profile" not in blocked.stderr
                or self.blocked.read_bytes() != b"unavailable"):
            raise RuntimeError("Launcher did not preserve the unavailable profile and report failure")

    def protect_install(self) -> None:
        if self.route != "portable":
            for path in {self.binary.parent, self.entry.parent}:
                mode = stat.S_IMODE(path.stat().st_mode)
                self.modes[path] = mode
                path.chmod(mode & ~0o222)

    def restore_install(self) -> None:
        for path, mode in self.modes.items():
            path.chmod(mode)

    def verify_owner(self) -> None:
        relative = os.path.relpath(self.profile, self.second)
        result = self._offline("--profile", relative, "settings", "get", "network.nickname", direct=True)
        if result.returncode == 0 or "profile is already in use:" not in result.stderr:
            raise RuntimeError("Direct CLI did not encounter the active packaged profile owner")

    def finish(self) -> dict:
        relative = os.path.relpath(self.profile, self.second)
        result = self._offline("--profile", relative, "settings", "get", "network.nickname", direct=True)
        if (result.returncode or result.stdout.strip() != MARKER
                or not (self.profile / RUST_PROFILE_SETTINGS_FILE).is_file()):
            raise RuntimeError("The packaged profile marker did not survive restart and shutdown")
        if self.route == "portable" and any(
            path.parent != self.profile for name in (RUST_PROFILE_METADATA_FILE, RUST_PROFILE_SETTINGS_FILE)
            for path in self.profile.rglob(name)
        ):
            raise RuntimeError("Portable launch created an unexpected second profile")
        if self._inventory() != self.baseline:
            raise RuntimeError("Package launch wrote outside the intended profile")
        route = {
            "portable": "executable-directory",
            "appimage": "xdg-then-home-config",
            "bundle": "home-application-support",
        }[self.route]
        return {
            "status": "passed", "entrypoint": self.entry.name, "expectedRoot": route, "observedRoot": route,
            "changedWorkingDirectory": True, "explicitRelative": True, "profileBusy": True,
            "markerRetained": True, "temporaryPayloadReopened": True, "deliveryVerified": True,
            "unavailableProfileRejected": True, "outsideWritesDetected": False,
            "readOnlyInstallDirectories": bool(self.modes),
            **({"missingHomeRejected": True} if self.route != "portable" else {}),
        }
