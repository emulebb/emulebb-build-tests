"""Official aMule daemon profile and EC control helpers for local live tests."""

from __future__ import annotations

import hashlib
import os
import re
import subprocess
import time
import urllib.parse
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from . import rust_ed2k
from .rust_client import write_private_text


SHARED_FILE_PATTERN = re.compile(r"^(?:>\s*)?([0-9a-fA-F]{32})\s+(.+)$")


@dataclass(frozen=True)
class WslControl:
    """A Linux daemon must keep its control endpoint and config inside the same guest."""
    executable: Path
    config_dir: Path
    distribution: str

    def command(self) -> list[str]:
        return rust_ed2k._wsl_command(
            self.distribution, rust_ed2k.wsl_path(self.executable, self.distribution),
            "--config-file=" + rust_ed2k.wsl_path(self.config_dir / "remote.conf", self.distribution),
        )


@dataclass(frozen=True)
class NamespaceControl:
    """Each EC command uses the daemon's own private loopback."""
    executable: Path
    config_dir: Path
    prefix: Callable[[], list[str]]

    def command(self) -> list[str]:
        return [*self.prefix(), str(self.executable), "--config-file=" + str(self.config_dir / "remote.conf")]


ScopedControl = WslControl | NamespaceControl


def _config_path(path: Path) -> str:
    """Returns a Windows path escaped for wxFileConfig."""

    return str(path.resolve()).replace("\\", "\\\\")


def _ec_password_digest(secret: str) -> str:
    """Returns the legacy digest required by aMule's EC configuration format."""

    return hashlib.md5(
        secret.encode("utf-8"),  # lgtm[py/weak-sensitive-data-hashing]
        usedforsecurity=False,
    ).hexdigest()


def configure_profile(
    *,
    config_dir: Path,
    incoming_dir: Path,
    temp_dir: Path,
    shared_dir: Path,
    nick: str,
    tcp_port: int,
    udp_port: int,
    ec_port: int,
    ec_password: str,
    allow_peer_browse: bool = False,
    additional_shared_dirs: tuple[Path, ...] = (),
    create_sparse_files: bool = True,
    flush_partial_fixture: bool = False,
    bind_address: str = "",
    automatic_smart_id: bool = False,
    local_kad_seed: tuple[str, int] | None = None,
    required_kad_only: bool = False,
    queued_upload: bool = False,
    wsl_distribution: str | None = None,
) -> None:
    """Writes the minimal deterministic profile consumed by official `amuled`."""

    if required_kad_only and (not local_kad_seed or automatic_smart_id or queued_upload):
        raise ValueError("Required Kad callbacks need a separate isolated profile without eD2K login")
    requested = required_kad_only or (not queued_upload and not automatic_smart_id and local_kad_seed is None)
    for directory in (config_dir, incoming_dir, temp_dir, shared_dir):
        directory.mkdir(parents=True, exist_ok=True)
    def profile_path(path: Path, *, escape: bool = True) -> str:
        if wsl_distribution:
            return rust_ed2k.wsl_path(path, wsl_distribution)
        return _config_path(path) if escape else str(path.resolve())

    password_hash = _ec_password_digest(ec_password)
    smart_id_settings = "SmartIdCheck=1\nSmartIdState=0\nScoresystem=0\n" if automatic_smart_id else ""
    kad_settings = "ConnectToKad=0"
    if local_kad_seed is not None:
        import ipaddress

        host, port = local_kad_seed
        if (ipaddress.IPv4Address(host) not in ipaddress.IPv4Network("198.51.100.0/24")
                or not 1 <= port <= 65535 or not (config_dir / "nodes.dat").is_file()):
            raise ValueError("An isolated aMule Kad profile requires local TEST-NET-2 seeds and nodes.dat")
        kad_settings = f"ConnectToKad=1\nKadNodesUrl=http://{host}:{port}/nodes.dat"
    config = f"""[eMule]
Nick={nick}
Language=en_US
MaxUpload={4 if queued_upload else 1024 if allow_peer_browse else 0}
MaxDownload=0
Port={tcp_port}
UDPPort={udp_port}
UDPEnable=1
Address={bind_address}
NetworkInterface=
Autoconnect=1
Reconnect={int(automatic_smart_id)}
Serverlist=0
AddServerListFromServer=0
AddServerListFromClient=0
SafeServerConnect={int(automatic_smart_id)}
{smart_id_settings}AutoConnectStaticOnly=0
UPnPEnabled=0
{kad_settings}
ConnectToED2K={int(not required_kad_only)}
TempDir={profile_path(temp_dir)}
IncomingDir={profile_path(incoming_dir)}
CheckDiskspace=0
CreateSparseFiles={int(create_sparse_files)}
FileBufferSizePref={0 if flush_partial_fixture else 16}
FirstRunWizardDone=1
GeoIPEnabled=0
GeoIPAutoUpdate=0
FilterLanIPs=0
ParanoidFiltering=0
IPFilterAutoLoad=0
IPFilterSystem=0
AutoRescanSharedDirs=0
NewVersionCheck=0
SeeShare={0 if allow_peer_browse else 2}
[ExternalConnect]
AcceptExternalConnections=1
RequireEncryption=0
ECAddress=127.0.0.1
ECNetworkInterface=
ECPort={ec_port}
ECPassword={password_hash}
UPnPECEnabled=0
AuthFailureWindowSeconds=60
AuthFailureThreshold=10
AuthLockoutSeconds=30
[Obfuscation]
IsClientCryptLayerSupported={int(not queued_upload)}
IsCryptLayerRequested={int(requested)}
IsClientCryptLayerRequired={int(required_kad_only)}
CryptoPaddingLenght=254
"""
    write_private_text(config_dir / "amule.conf", config)
    # Official development builds identify themselves as GIT. The monolithic
    # GUI shows a modal notice before networking for any version absent here.
    (config_dir / "lastversion").write_text("GIT\n3.0.1\n", encoding="utf-8")
    shared_path = "".join(f"{profile_path(path, escape=False)}\n" for path in (shared_dir, *additional_shared_dirs))
    for name in ("shareddir.dat", "shareddir-explicit.dat"):
        (config_dir / name).write_text(shared_path, encoding="utf-8", newline="\n")
    (config_dir / "shareddir-recursive.dat").write_text("", encoding="utf-8")


def profile_snapshot(config_dir: Path) -> dict[str, object]:
    """Returns non-secret aMule profile settings for retained evidence."""

    values: dict[str, str] = {}
    section = ""
    for raw_line in (config_dir / "amule.conf").read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if line.startswith("[") and line.endswith("]"):
            section = line[1:-1]
            continue
        if "=" not in line:
            continue
        key, value = line.split("=", 1)
        if (section, key) in {
            ("eMule", "Nick"),
            ("eMule", "Port"),
            ("eMule", "UDPPort"),
            ("eMule", "Address"),
            ("eMule", "Autoconnect"),
            ("eMule", "ConnectToKad"),
            ("eMule", "ConnectToED2K"),
            ("eMule", "IncomingDir"),
            ("eMule", "TempDir"),
            ("ExternalConnect", "ECAddress"),
            ("ExternalConnect", "ECPort"),
        }:
            values[f"{section}.{key}"] = value
    return values


def launch_daemon(
    daemon_exe: Path, config_dir: Path, *, wsl_distribution: str | None = None,
    command_prefix: tuple[str, ...] = (),
) -> subprocess.Popen | rust_ed2k.RustWslProcess:
    """Launches `amuled` in the foreground with an isolated config directory."""

    if wsl_distribution:
        if command_prefix:
            raise ValueError("Select either WSL or an isolated guest namespace")
        return rust_ed2k.start_wsl_managed_executable(
            daemon_exe, ["--config-dir=" + rust_ed2k.wsl_path(config_dir, wsl_distribution)],
            config_dir / "amuled.log", config_dir / "amuled.pid", distribution=wsl_distribution,
            stdin=subprocess.DEVNULL,
        )
    creationflags = subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0
    return subprocess.Popen(
        [*command_prefix, str(daemon_exe), f"--config-dir={config_dir.resolve()}"],
        cwd=daemon_exe.parent,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        creationflags=creationflags,
    )


def run_command(
    control_exe: Path | ScopedControl,
    *,
    ec_port: int,
    ec_password: str,
    command: str,
    timeout_seconds: float = 15.0,
) -> str:
    """Runs one non-interactive `amulecmd` command and returns its output."""

    guest = isinstance(control_exe, ScopedControl)
    completed = subprocess.run(
        [
            *(control_exe.command() if guest else [str(control_exe)]),
            "--host=127.0.0.1",
            f"--port={ec_port}",
            "--password-stdin",
            f"--command={command}",
        ],
        cwd=control_exe.executable.parent if guest else control_exe.parent,
        capture_output=True,
        input=ec_password + "\n",
        text=True,
        errors="replace",
        timeout=timeout_seconds,
        check=False,
    )
    if completed.returncode != 0:
        output = (completed.stdout + completed.stderr).strip()
        raise RuntimeError(f"amulecmd {command!r} failed with exit code {completed.returncode}: {output}")
    return completed.stdout


def wait_for_control(
    control_exe: Path | ScopedControl,
    *,
    ec_port: int,
    ec_password: str,
    timeout_seconds: float,
) -> dict[str, object]:
    """Waits until the daemon accepts authenticated EC commands."""

    deadline = time.monotonic() + timeout_seconds
    observations: list[dict[str, object]] = []
    while time.monotonic() < deadline:
        try:
            output = run_command(control_exe, ec_port=ec_port, ec_password=ec_password, command="status")
            return {"ready": True, "output": output, "observations": observations[-20:]}
        except Exception as exc:
            observations.append({"type": type(exc).__name__, "message": str(exc), "observed_at": round(time.time(), 3)})
            time.sleep(0.5)
    raise RuntimeError(f"Timed out waiting for aMule EC control. Observations: {observations[-20:]!r}")


def shared_file_hash(output: str, file_name: str) -> str | None:
    """Extracts one exact shared-file hash from `amulecmd show shared` output."""

    matches = []
    for line in output.splitlines():
        match = SHARED_FILE_PATTERN.match(line.strip())
        reported_name = match.group(2).strip().replace("\\", "/").rstrip("/").rsplit("/", 1)[-1] if match else ""
        if match and reported_name.casefold() == file_name.casefold():
            matches.append(match.group(1).lower())
    if len(matches) > 1:
        raise RuntimeError(f"aMule reported duplicate shared rows for {file_name!r}: {matches!r}")
    return matches[0] if matches else None


def wait_for_shared_file_hash(
    control_exe: Path | ScopedControl,
    *,
    ec_port: int,
    ec_password: str,
    file_name: str,
    timeout_seconds: float,
) -> dict[str, object]:
    """Waits until aMule's EC shared-file view contains the fixture."""

    deadline = time.monotonic() + timeout_seconds
    observations: list[dict[str, object]] = []
    while time.monotonic() < deadline:
        try:
            output = run_command(control_exe, ec_port=ec_port, ec_password=ec_password, command="show shared")
            file_hash = shared_file_hash(output, file_name)
            observations.append({"hash": file_hash, "observed_at": round(time.time(), 3)})
            if file_hash:
                return {"hash": file_hash, "observations": observations[-20:]}
        except Exception as exc:
            observations.append({"type": type(exc).__name__, "message": str(exc), "observed_at": round(time.time(), 3)})
        time.sleep(1.0)
    raise RuntimeError(f"Timed out waiting for aMule shared file {file_name!r}. Observations: {observations[-20:]!r}")


def wait_for_shared_file_count(
    control_exe: Path | ScopedControl, *, ec_port: int, ec_password: str, expected: int, timeout_seconds: float,
) -> None:
    """Wait for the native Statistics count without transferring the complete EC list."""
    deadline = time.monotonic() + timeout_seconds
    observed = None
    last_error = None
    while (remaining := deadline - time.monotonic()) > 0:
        try:
            output = run_command(
                control_exe, ec_port=ec_port, ec_password=ec_password, command="Statistics",
                timeout_seconds=min(60, remaining),
            )
        except (RuntimeError, subprocess.TimeoutExpired) as error:
            last_error = type(error).__name__
        else:
            match = re.search(r"^[ \t]*(?:>[ \t]*)?Number of Shared Files:[ \t]*(\d+)[ \t]*$", output, re.MULTILINE)
            if match is None:
                last_error = "Statistics omitted its shared-file count"
            else:
                observed = int(match.group(1))
                last_error = None
                if observed == expected:
                    return
        time.sleep(min(1, max(0, deadline - time.monotonic())))
    raise RuntimeError(
        f"Timed out waiting for {expected} aMule shared files, last count {observed}, last EC error {last_error}"
    )


def shutdown_daemon(
    process: subprocess.Popen | rust_ed2k.RustWslProcess,
    control_exe: Path | ScopedControl,
    *,
    ec_port: int,
    ec_password: str,
    timeout_seconds: float = 30.0,
) -> dict[str, object]:
    """Requests a clean EC shutdown and bounds the process teardown."""

    if process.poll() is not None:
        return {"already_exited": True, "return_code": process.returncode}
    try:
        output = run_command(control_exe, ec_port=ec_port, ec_password=ec_password, command="shutdown")
        return_code = process.wait(timeout=timeout_seconds)
    except (OSError, RuntimeError, subprocess.TimeoutExpired) as error:
        return_code = process.poll()
        if return_code is None:
            process.terminate()
            try:
                return_code = process.wait(timeout=5.0)
            except subprocess.TimeoutExpired:
                process.kill()
                return_code = process.wait(timeout=5.0)
        raise RuntimeError(
            f"aMule EC shutdown ended with {type(error).__name__}; final return code {return_code}"
        ) from None
    return {"already_exited": False, "return_code": return_code, "output": output}


def file_link(file_name: str, size_bytes: int, ed2k_hash: str) -> str:
    """Builds a canonical eD2K file link from aMule's EC hash observation."""

    encoded_name = urllib.parse.quote(file_name, safe="")
    return f"ed2k://|file|{encoded_name}|{size_bytes}|{ed2k_hash.upper()}|/"
