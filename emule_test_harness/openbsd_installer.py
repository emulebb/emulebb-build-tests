"""Boot an admitted OpenBSD installer and provision an offline guest disk."""

from __future__ import annotations

import argparse
from collections.abc import Callable
from contextlib import contextmanager
import hashlib
from io import BytesIO
import json
import os
from pathlib import Path
import platform
from queue import Empty, Queue
import re
import shutil
import socket
import subprocess
import tarfile
from threading import Thread
from time import monotonic, sleep

from .mechanical_guest_volume import LEASE_NAME, configured_volume, mechanical_volume_lease
from .vm_lab_inventory import BSD_BASES, BSD_MEDIA
from .paths import get_workspace_output_root
from .portable_guest_replay import Input, _pinned_document, _qemu_path
from .portable_guest_receipt import _clean_console, _object
from .rust_local_ed2k import file_sha256


_MAX_SERIAL = 1024**2
_KERNEL_PANIC = re.compile(rb"^\r?(?:\[[ 0-9.]+\][ \t]+)?panic:", re.M)
_KERNEL_DEBUGGER = re.compile(rb"^\r?d?db(?:\{[0-9]+\})?>[ \t]*\r?$", re.M)
_LOADER = re.compile(rb"boot>\s*$", re.M)
_MENU = re.compile(rb"\(I\)nstall.*\(S\)hell.*\?", re.I)
_KERNEL = re.compile(rb"^\r?OpenBSD 8\.0 \(RAMDISK(?:_CD)?\) #\d+: ", re.M)
_SHELL = re.compile(rb"^\r?# ?$", re.M)
_SINGLE_USER = re.compile(rb"Enter pathname of shell or RETURN for sh")
_NATIVE_ROOT = re.compile(rb"^\r?/dev/sd0a(?: \([0-9a-f]+\.a\))? on / type ffs\b", re.M)
_NATIVE_SYSTEM = re.compile(rb"^\r?OpenBSD 8\.0 amd64\r?$", re.M)
_ARM_MP_KERNEL = re.compile(rb"^\r?OpenBSD 8\.0 \(GENERIC\.MP\) #", re.M)
_ONLINE_CPUS = re.compile(rb"^\r?EMULEBB_OPENBSD_ONLINE_CPUS ([1-9][0-9]?)\r?$", re.M)
_MP_INSTALL = b"Multiprocessor machine; using bsd.mp instead of bsd."
_TOOLCHAIN_RESULT = re.compile(
    rb"^\r?EMULEBB_OPENBSD_TOOLCHAIN_(OK 1\.98\.1 (?:x86_64|aarch64)-unknown-openbsd 3\.14\.7|FAILED [a-z]{1,24})\r?$",
    re.M,
)
_BUILD_RESULT = re.compile(
    rb"^\r?EMULEBB_OPENBSD_BUILD_(?:OK ([a-f0-9]{64}) ([a-f0-9]{64}) ([1-9][0-9]{0,8}) ([a-f0-9]{64})"
    rb"|FAILED ([a-z]{1,24}))\r?\n", re.M,
)
_REPLAY_RESULT = re.compile(
    rb"^\r?EMULEBB_OPENBSD_REPLAY_(?:OK ([1-9][0-9]{0,8}) ([a-f0-9]{64})|FAILED ([a-z]{1,24}))\r?\n", re.M,
)
_RETURN_BYTES = 128 * 1024**2
_COMPILE_RESULT = re.compile(rb"^\r?EMULEBB_OPENBSD_COMPILE_OK ([a-f0-9]{64}) ([a-f0-9]{64})\r?\n", re.M)
_CARGO_SAMPLE = re.compile(
    rb"EMULEBB_BSD_CARGO_SAMPLE (0|[1-9][0-9]{0,4}) (0|[1-9][0-9]{0,4}) (0|[1-9]|1[0-6]) (0|[1-9]|1[0-6])\n"
)
# Sampling is diagnostic only. Neither a missed sample nor a quiet linker ends a build.
_NETBSD_CARGO_SAMPLE = re.compile(rb"EMULEBB_NETBSD_CARGO_SAMPLE (0|[1-9][0-9]{0,4}) (0|[1-9][0-9]{0,4})\n")
_NATIVE_STAGE_MARKERS = {
    "OpenBSD": (
        (re.compile(rb"EMULEBB_OPENBSD_BUILD_STARTED\n"), "compile"),
        (_COMPILE_RESULT, "package"),
    ),
    "NetBSD": tuple(
        (re.compile(rb"EMULEBB_NETBSD_RUST_STAGE " + stage.encode("ascii") + rb"\n"), stage)
        for stage in ("identity", "install", "tools", "link", "pkgsrc", "source", "compile", "package")
    ),
}
_BUILD_DIAGNOSTIC = re.compile(
    rb"^\r?EMULEBB_BSD_NATIVE_DIAGNOSTIC (cargo(?: (?:diskfull|permissions|manifest|source|dependency|offline|"
    rb"execute|rustprobe|killed|execformat|linker(?: (?:missing-library|undefined-symbol|unsupported-option|relocation|wrong-format|memory|signal|unknown) [a-zA-Z0-9_-]{1,72}(?: [a-zA-Z0-9_.$+-]{1,72})?)?|timeout|signal(?: (?:sigsegv|sigbus|sigabrt)(?: [a-zA-Z0-9_-]{1,72})?)?|crate [a-zA-Z0-9_-]{1,72}))?|"
    rb"buildscript [a-zA-Z0-9_-]{1,72}(?: exit [1-9][0-9]{0,2}| signal sig(?:segv|bus|abrt|kill))?|"
    rb"native [a-zA-Z0-9_-]{1,72} [a-zA-Z0-9_-]{1,72}\.[chSs] [0-9]{1,6}"
    rb"(?: (?:missing-include|directive|instruction|option|permissions|diskfull|memory|syntax|operand|register))?|"
    rb"rust (?:E[0-9]{4}|none) [a-zA-Z0-9_-]{1,72} "
    rb"[a-zA-Z0-9_-]{1,72}\.rs [0-9]{1,6}|abi (?:architecture|reader|loader|search-path|libc|soname|"
    rb"library lib[a-zA-Z0-9_+.-]{1,93}))\r?\n", re.M,
)
_BUILD_STAGE = re.compile(rb"^\r?EMULEBB_BSD_NATIVE_STAGE (authority|extract|pins|cargo|identity|abi|payload)\r?\n", re.M)
_CARGO_PROGRESS = re.compile(
    rb"^\r?EMULEBB_BSD_CARGO_PROGRESS ([0-9]{1,5}) ([0-9]{1,5}) ([A-Za-z0-9_-]{1,72})\r?$", re.M,
)
_CARGO_WORKER = re.compile(
    rb"^\r?EMULEBB_BSD_CARGO_WORKER (as|build-script-build|cc|c[+][+]|clang|clang[+][+]|ld|ld[.]lld|rust-lld|rustc) "
    rb"([A-Za-z0-9_]{1,72}) ([A-Z]) ([0-9:.]{1,20})\r?$", re.M,
)
_UPGRADE_STAGE = re.compile(
    rb"^\r?EMULEBB_BSD_RUNTIME_UPGRADE_STEP (upgrade-inputs|baseline-source|candidate-source|openapi-contract|p2p-(?:loopback|route)|"
    rb"package-authority|package-manager-(?:delete|add|check)|installed-daemon-identity|"
    rb"candidate-seeder(?:-identity|-start|-readiness|-connect)?|baseline-(?:package|start|readiness|identity|connect|"
    rb"history|partial|profile(?:-init|-config)?|stored-payload)|"
    rb"candidate-(?:package|start|backup|partial|history|defaults|ownership|resume)|prepare-rollback|"
    rb"rollback-(?:package|pkg-add|pkg-check|start|bind|lock|sqlite|exit|readiness|identity|state|payload|history|shutdown)|"
    rb"complete)\r?\n", re.M,
)
_UPGRADE_FAILURE = re.compile(
    rb"^\r?EMULEBB_BSD_RUNTIME_UPGRADE_FAILURE (http-[45][0-9]{2}(?:-(?:ed2k-not-configured|ed2k-no-server|"
    rb"vpn-guard-blocked|client-udp-version|kad-listener-initialization|ed2k-listener-bind|nat-initial-reconcile|"
    rb"nat-initial-timeout|local-bind-interface-missing|p2p-route-unavailable|server-not-found))?|"
    rb"deadline|command|os|daemon-exit|app-identity|fixture)\r?\n",
    re.M,
)


_INSTALL_RESULT = re.compile(
    rb"^\r?(?:(CONGRATULATIONS! Your OpenBSD install has been successfully completed!)"
    rb"|failed; check /tmp/ai/ai.log|(EMULEBB_INSTALL_RETURNED)\r?$)",
    re.M,
)
_SIGNED_ISO_SHA256 = {
    "x64": "bc85d747c6ee4354d14fbfeee38087500386a2e9d86fa7b5ab13d840d902aa33",
    "arm64": "6449a657d021e000cebb50987535b3dec6988edc65908107b42a42c2f95c3f6b",
}
_QEMU_ARCHES = {"x64": "x86_64", "arm64": "aarch64"}
_GUEST_ARCHES = {"x64": "amd64", "arm64": "arm64"}
_OFFLINE_ANSWERS = (
    "System hostname = bsd-package-test",
    "Password for root account = *************",
    "Start sshd(8) by default = no",
    "Change the default console to com0 = yes",
    "Setup a user = no",
    "What timezone are you in = UTC",
    "Which disk is the root disk = sd0",
    "Use (W)hole disk MBR, whole disk (G)PT or (E)dit = W",
    "Use (A)uto layout, (E)dit auto layout, or create (C)ustom layout = A",
    "Location of sets = cd0",
    "Set name = -x*",
    "Set name = -game*",
    # OpenBSD's CD omits the per-set signature file. The verified release
    # signature covers the exact ISO, including all installation sets.
    "Continue without verification = yes",
)


def _last_upgrade_stage(trace: bytes) -> str | None:
    stages = _UPGRADE_STAGE.findall(trace)
    return stages[-1].decode("ascii") if stages else None


def _last_upgrade_failure(trace: bytes) -> str | None:
    failures = _UPGRADE_FAILURE.findall(trace)
    return failures[-1].decode("ascii") if failures else None


class InstallerCleanupError(RuntimeError):
    """The owner could not confirm QEMU stopped."""


def _cargo_sample(line: bytes) -> tuple[int, int, int, int] | None:
    if match := _CARGO_SAMPLE.fullmatch(line):
        artifacts, idle_seconds, workers, with_cpu_advance = map(int, match.groups())
        if with_cpu_advance <= workers:
            return artifacts, idle_seconds, workers, with_cpu_advance
    return None


class _NativeStageObserver:
    """Observe complete serial lines and report only fixed native stage labels."""

    def __init__(self, guest: str, *, at_line_start: bool, netbsd_cargo: bool = False):
        self.guest = guest
        self.netbsd_cargo = netbsd_cargo and guest == "NetBSD"
        self.partial = b""
        self.discard = not at_line_start
        self.reported: set[str] = set()

    def _report(self, line: bytes) -> None:
        if self.guest == "OpenBSD" and (sample := _cargo_sample(line)):
            artifacts, idle_seconds, workers, with_cpu_advance = sample
            print(f"OpenBSD Cargo: {artifacts} compiler artifacts, {idle_seconds}s since Cargo output, "
                  f"{workers} rustc workers, {with_cpu_advance} with CPU advance", flush=True)
        if self.netbsd_cargo and "compile" in self.reported and "package" not in self.reported:
            if match := _NETBSD_CARGO_SAMPLE.fullmatch(line):
                artifacts, idle_seconds = map(int, match.groups())
                print(f"NetBSD Cargo: {artifacts} compiler artifacts, {idle_seconds}s since Cargo output", flush=True)
        for pattern, label in _NATIVE_STAGE_MARKERS[self.guest]:
            if label not in self.reported and pattern.fullmatch(line):
                self.reported.add(label)
                print(f"{self.guest} guest: {label}", flush=True)

    def __call__(self, chunk: bytes) -> None:
        parts = chunk.split(b"\n")
        for fragment in parts[:-1]:
            if not self.discard and len(self.partial) + len(fragment) <= 256:
                line = (self.partial + fragment).removesuffix(b"\r") + b"\n"
                try:
                    self._report(line)
                except OSError:
                    pass
            self.partial = b""
            self.discard = False
        tail = parts[-1]
        if not self.discard:
            if len(self.partial) + len(tail) <= 256:
                self.partial += tail
            else:
                self.partial = b""
                self.discard = True


def _native_stage_observer(guest: str, console, *, netbsd_cargo: bool = False) -> _NativeStageObserver | None:
    if os.environ.get("GITHUB_ACTIONS") == "true":
        return _NativeStageObserver(guest, at_line_start=not console.raw or console.raw.endswith(b"\n"),
                                    netbsd_cargo=netbsd_cargo)
    return None


class InstallerConsole:
    """Own a single offline QEMU process and its keyboard, VGA and serial channels."""

    def __init__(self, process, serial: socket.socket, screen: Path, transcript):
        self.process, self.serial, self.screen, self.transcript = process, serial, screen, transcript
        self.raw = bytearray()
        self.responses = Queue()
        self.reader = Thread(target=self._responses, daemon=True)
        self.reader.start()
        if "QMP" not in self._response(monotonic() + 5):
            raise RuntimeError("OpenBSD installer QEMU did not provide its QMP greeting")
        self.qmp("qmp_capabilities")

    def _responses(self):
        try:
            for line in self.process.stdout:
                self.responses.put(json.loads(line))
        except (OSError, ValueError) as error:
            self.responses.put(error)
        finally:
            self.responses.put(EOFError("OpenBSD installer QMP closed"))

    def _response(self, deadline: float):
        try:
            value = self.responses.get(timeout=max(0, deadline - monotonic()))
        except Empty as error:
            raise RuntimeError("OpenBSD installer QMP did not respond") from error
        if isinstance(value, BaseException):
            raise RuntimeError("OpenBSD installer lost its QMP connection") from value
        return value

    def qmp(self, command: str, **arguments):
        self.process.stdin.write(json.dumps({"execute": command, "arguments": arguments}).encode("ascii") + b"\n")
        self.process.stdin.flush()
        deadline = monotonic() + 5
        while "event" in (response := self._response(deadline)):
            pass
        if "return" not in response:
            raise RuntimeError(f"OpenBSD installer QMP command did not succeed: {command}")
        return response["return"]

    def loader_keyboard(self, text: str) -> None:
        for key in text:
            name = {" ": "spc", "\n": "ret", "=": "equal"}.get(key, key)
            if re.fullmatch(r"[a-z0-9]+", name) is None:
                raise ValueError("Unexpected installer boot-loader key")
            self.qmp("human-monitor-command", **{"command-line": f"sendkey {name} 30"})
            sleep(0.06)

    def wait_for_loader(self, deadline: float, pattern: re.Pattern = _LOADER) -> None:
        # SeaBIOS and the amd64 loader share the standard 80x25 VGA text area.
        # Poll the actual prompt before switching the loader to COM0.
        while monotonic() < deadline:
            self.qmp("pmemsave", val=0xB8000, size=4000, filename=str(self.screen))
            data = self.screen.read_bytes()
            if len(data) != 4000:
                raise RuntimeError("OpenBSD installer returned a partial VGA text buffer")
            characters = data[::2]
            text = b"\n".join(characters[index:index + 80].rstrip(b" \0") for index in range(0, 2000, 80))
            if pattern.search(text):
                return
            sleep(0.25)
        raise RuntimeError("OpenBSD installer did not show its VGA boot prompt")

    def wait_for_serial(self, pattern: re.Pattern, deadline: float | None, *, after: int = 0,
                        observe: Callable[[bytes], None] | None = None) -> bytes:
        """Use a prompt deadline or wait for an install or build result while the guest is alive."""
        def received_result() -> bool:
            current = _clean_console(bytes(self.raw[after:]))
            if deadline is None:
                # QEMU can stay alive indefinitely at the BSD kernel debugger.
                # Require both signals from this command, including split reads.
                panic = _KERNEL_PANIC.search(current)
                if panic and _KERNEL_DEBUGGER.search(current, panic.end()):
                    raise RuntimeError("BSD guest entered the kernel debugger after a panic")
            return pattern.search(current) is not None

        if received_result():
            return _clean_console(bytes(self.raw))
        while True:
            remaining = 0.5 if deadline is None else deadline - monotonic()
            if remaining <= 0:
                break
            self.serial.settimeout(min(0.5, max(0.01, remaining)))
            try:
                chunk = self.serial.recv(4096)
            except TimeoutError:
                if deadline is None and self.process.poll() is not None:
                    raise RuntimeError("BSD guest exited before returning its native result") from None
                continue
            if not chunk:
                raise RuntimeError("OpenBSD installer serial connection closed before its expected prompt")
            if len(self.raw) + len(chunk) > _MAX_SERIAL:
                raise RuntimeError("OpenBSD installer serial output exceeded its bound")
            self.raw.extend(chunk)
            self.transcript.write(chunk)
            if observe is not None:
                observe(chunk)
            if received_result():
                return _clean_console(bytes(self.raw))
        if pattern is _BUILD_RESULT:
            message = "Timed out waiting for the OpenBSD native build result"
            if isinstance(observe, _NativeStageObserver) and observe.guest == "OpenBSD":
                for stage in ("package", "compile"):
                    if stage in observe.reported:
                        message += f" (last observed stage: {stage})"
                        break
            raise TimeoutError(message)
        raise TimeoutError("OpenBSD installer did not present the expected serial prompt")


@contextmanager
def _start_guest(qemu: Input, directory: Path, *, iso: Input | None, disk: Path | None, accelerator: str,
                 input_cd: Input | None = None, firmware: tuple[Input, Path] | None = None,
                 virtio_block: bool = False, memory_mib: int = 768, data_disk: Path | None = None,
                 cpu_count: int = 1, return_disk: Path | None = None, scsi_boot_cd: bool = False,
                 isolated_ethernet: bool = False):
    flags = subprocess.CREATE_NO_WINDOW | subprocess.BELOW_NORMAL_PRIORITY_CLASS if os.name == "nt" else 0
    with (socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener,
          (directory / "qemu.log").open("xb") as log, (directory / "serial.log").open("xb", buffering=0) as serial_log):
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        listener.settimeout(10)
        port = listener.getsockname()[1]
        machine = "q35" if firmware is None else "virt,gic-version=3"
        # This hub has no host uplink. The upgrade fixture uses the guest NIC for
        # ordinary route selection while all transfers stay inside the guest.
        network = (["-netdev", "hubport,id=bsd-fixture,hubid=0", "-device", "e1000,netdev=bsd-fixture"]
                   if isolated_ethernet else ["-nic", "none"])
        command = [str(qemu.path), "-machine", machine, "-accel", accelerator, "-m", str(memory_mib), "-smp", str(cpu_count),
                   "-display", "none", "-monitor", "none", "-qmp", "stdio", *network,
                   "-chardev", f"socket,id=installer,host=127.0.0.1,port={port}", "-serial", "chardev:installer",
                   "-no-reboot"]
        if firmware is None:
            command.extend(["-boot", "order=d" if iso is not None else "order=c"])
        else:
            code, variables = firmware
            command.extend(["-cpu", "host" if accelerator == "kvm" else "cortex-a72",
                            "-drive", f"if=pflash,unit=0,format=raw,readonly=on,file={_qemu_path(code.path)}",
                            "-drive", f"if=pflash,unit=1,format=raw,file={_qemu_path(variables)}"])
        scsi_installer = iso is not None and (firmware is not None or scsi_boot_cd)
        if iso is not None and not scsi_installer:
            command.extend(["-cdrom", str(iso.path)])
        if (disk is not None and not virtio_block) or scsi_installer or input_cd is not None:
            command.extend(["-device", "virtio-scsi-pci,id=bsd-scsi"])
        if disk is not None:
            first = ",bootindex=1" if iso is None and firmware is not None else ""
            disk_device = "virtio-blk-device,drive=bsd" if virtio_block else "scsi-hd,drive=bsd,bus=bsd-scsi.0"
            command.extend(["-drive", f"if=none,id=bsd,format=qcow2,file={_qemu_path(disk)}",
                            "-device", f"{disk_device}{first}"])
            if virtio_block:
                command.extend(["-device", "virtio-rng-pci"])
        if data_disk is not None:
            device = "virtio-blk-device,drive=bsd-data" if virtio_block else "scsi-hd,drive=bsd-data,bus=bsd-scsi.0"
            command.extend(["-drive", f"if=none,id=bsd-data,format=qcow2,file={_qemu_path(data_disk)}",
                            "-device", f"{device},serial=emulebb-bsd-scratch"])
        if scsi_installer:
            command.extend(["-drive", f"if=none,id=installer-cd,format=raw,media=cdrom,readonly=on,file={_qemu_path(iso.path)}",
                            "-device", "scsi-cd,drive=installer-cd,bus=bsd-scsi.0,bootindex=1"])
        if input_cd is not None:
            command.extend(["-drive", f"if=none,id=input-cd,format=raw,media=cdrom,readonly=on,file={_qemu_path(input_cd.path)}",
                            "-device", "scsi-cd,drive=input-cd,bus=bsd-scsi.0"])
        if return_disk is not None:
            command.extend(["-drive", f"if=none,id=bsd-return,format=raw,file={_qemu_path(return_disk)}",
                            "-device", "scsi-hd,drive=bsd-return,bus=bsd-scsi.0,serial=emulebb-bsd-return"])
        with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=log,
                              creationflags=flags) as process:
            try:
                serial, _ = listener.accept()
                with serial:
                    yield InstallerConsole(process, serial, directory / "vga.bin", serial_log)
            finally:
                try:
                    if process.poll() is None:
                        process.kill()
                        process.wait(timeout=15)
                except (OSError, subprocess.SubprocessError) as error:
                    raise InstallerCleanupError("OpenBSD installer QEMU did not stop") from error


def boot_installer(qemu: Input, iso: Input, directory: Path, *, deadline_seconds: int,
                   disk: Path | None = None, accelerator: str = "tcg", architecture: str = "x64",
                   firmware: tuple[Input, Path] | None = None) -> dict:
    """Require the real 8.0 ramdisk and optionally install to a fresh offline disk."""
    if not 10 <= deadline_seconds <= (1200 if disk else 240):
        raise ValueError("Select a bounded OpenBSD installer boot")
    deadline = monotonic() + deadline_seconds
    # The arm64 RAMDISK installer selects bsd.mp only when it finds more than
    # one CPU. Adding vCPUs after installing GENERIC cannot enable SMP.
    mp_install = disk is not None and architecture == "arm64"
    with _start_guest(qemu, directory, iso=iso, disk=disk, accelerator=accelerator, firmware=firmware,
                      cpu_count=2 if mp_install else 1) as console:
        if firmware is None:
            console.wait_for_loader(deadline)
            console.loader_keyboard("set tty com0\n")
        console.wait_for_serial(_LOADER, deadline)
        console.serial.sendall(b"boot\r")
        transcript = console.wait_for_serial(_MENU, deadline)
        welcome = f"Welcome to the OpenBSD/{_GUEST_ARCHES[architecture]} 8.0 installation program.".encode("ascii")
        if _KERNEL.search(transcript) is None or welcome not in transcript:
            raise RuntimeError("OpenBSD installer menu lacks the native 8.0 boot evidence")
        if disk is None:
            console.qmp("quit")
        else:
            after = len(console.raw)
            console.serial.sendall(b"S\r")
            console.wait_for_serial(_SHELL, deadline, after=after)
            # The ramdisk shell supplies cat but omits printf.
            answers = _OFFLINE_ANSWERS
            if firmware is not None:
                answers = tuple(answer for answer in answers if "default console to com0" not in answer
                                and not answer.startswith("Use (W)hole disk"))
            # A return to the shell without a verdict is terminal. Split the
            # sentinel so that even a wrapped serial echo cannot match it.
            command = "\r".join(("cat >/auto_install.conf <<'EMULEBB_INSTALL'",
                                *answers, "EMULEBB_INSTALL", "/autoinstall; echo; echo EMULEBB_INSTALL_''RETURNED", ""))
            after = len(console.raw)
            console.serial.sendall(command.encode("ascii"))
            # WHY: The prompt budget cannot predict how long an emulated disk
            # takes to install the offline sets. Wait for the installer verdict.
            trace = console.wait_for_serial(_INSTALL_RESULT, None, after=after)
            verdict = _INSTALL_RESULT.search(trace)
            if verdict[2] is not None:
                raise RuntimeError("OpenBSD autoinstall returned without a verdict")
            if verdict[1] is None:
                raise RuntimeError("OpenBSD autoinstall reported failure")
            if mp_install and _MP_INSTALL not in trace:
                raise RuntimeError("OpenBSD ARM64 installer did not select its multiprocessor kernel")
        shutdown_timeout = 45 if disk is not None else max(1, min(45, deadline - monotonic()))
        if console.process.wait(timeout=shutdown_timeout) != 0:
            raise RuntimeError("OpenBSD installer did not exit cleanly")
    schema = "emulebb.openbsd.installer-boot/1" if disk is None else "emulebb.openbsd.installed-disk/1"
    return {"schema": schema, "status": "passed", "osVersion": "8.0",
            "architecture": _GUEST_ARCHES[architecture], "installerSha256": iso.digest, "qemuSha256": qemu.digest,
            "serialSha256": hashlib.sha256(console.raw).hexdigest(), "accelerator": accelerator, "publicationEligible": False}


def _read_native_return(disk: Path, directory: Path, media: dict, build: dict, byte_count: int, digest: str,
                        *, family: str = "openbsd", replay: dict | None = None) -> dict:
    """Read a cold, exact-length package return and check its source and binary identity."""
    if (not 0 < byte_count <= _RETURN_BYTES or byte_count % 512 or disk.is_symlink()
            or not disk.is_file() or disk.stat().st_size != _RETURN_BYTES):
        raise ValueError("BSD package return disk has the wrong capacity or byte count")
    with disk.open("rb") as stream:
        payload = stream.read(byte_count)
    if len(payload) != byte_count or hashlib.sha256(payload).hexdigest() != digest:
        raise ValueError("BSD package return differs from its guest digest")
    extension, compression, prefix = {
        "openbsd": (".tgz", "r:gz", ""),
        "netbsd": (".tgz", "r:xz", ""),
        "dragonfly": (".pkg", "r:xz", "/usr/local/"),
    }[family]
    name = f"emulebb-rust-v{media['version']}-{media['platform']}{extension}"
    baseline = media.get("upgradeBaseline")
    with tarfile.open(fileobj=BytesIO(payload), mode="r:") as archive:
        records = archive.getmembers()
        expected_files = {name, name + ".manifest.json", "native-build.json", "native-runtime.json"}
        if baseline is not None:
            expected_files.add("native-upgrade.json")
        if (len(records) != len(expected_files)
                or any(not record.isfile() or not 0 < record.size <= byte_count for record in records)
                or {record.name for record in records} != expected_files):
            raise ValueError("BSD package return contains unexpected members")
        files = {record.name: archive.extractfile(record).read() for record in records}
    pkg = files[name]
    pkg_digest = hashlib.sha256(pkg).hexdigest()
    built = _object(files["native-build.json"])
    manifest = _object(files[name + ".manifest.json"])
    expected = (media["sourceSha"], media["version"], media["platform"])
    daemon = "libexec/emulebb-rust/emulebb-rust"
    if (hashlib.sha256(files["native-build.json"]).hexdigest() != build["nativeBuildReceiptSha256"]
            or built.get("schema") != f"emulebb.rust.{family}-native-build/1" or built.get("status") != "passed"
            or built.get("sourceBundleSha256") != media["sourceBundleSha256"]
            or manifest.get("schema") != f"emulebb.rust.{family}-native-package/1"
            or (manifest.get("asset"), manifest.get("sha256"), manifest.get("buildReceiptSha256"))
            != (name, pkg_digest, build["nativeBuildReceiptSha256"])):
        raise ValueError("BSD package manifest does not bind the returned package to its build")
    for receipt in (built, manifest):
        if (receipt["source"]["emulebbRust"]["commit"], receipt.get("version"), receipt.get("platform")) != expected:
            raise ValueError("BSD package source differs from the sealed selection")
    runtime = _object(files["native-runtime.json"])
    runtime_expected = {
        "status": "passed", "appBuild": "release", "appVersion": media["version"],
        "appChannel": built["channel"], "appPlatform": media["platform"].rsplit("-", 1)[1],
        "appSourceRevision": media["sourceSha"], "profile": "fresh-local-only",
        "restStatus": True, "unauthenticatedStatus": 401, "gracefulShutdown": True,
    }
    if (any(type(runtime.get(key)) is not type(value) or runtime.get(key) != value
            for key, value in runtime_expected.items())
            or type(runtime.get("webuiAssets")) is not int or runtime["webuiAssets"] <= 0):
        raise ValueError("BSD installed daemon did not prove authenticated runtime and graceful shutdown")
    with tarfile.open(fileobj=BytesIO(pkg), mode=compression) as package:
        binary = package.getmember(prefix + daemon)
        if not binary.isfile():
            raise ValueError("BSD package lacks a regular native daemon")
        with package.extractfile(binary) as stream:
            binary_digest = hashlib.file_digest(stream, "sha256").hexdigest()
    if binary_digest != build["daemonSha256"] or manifest["files"].get(daemon) != binary_digest:
        raise ValueError("BSD package daemon differs from its authenticated build")
    if replay is not None:
        if (pkg_digest, hashlib.sha256(files[name + ".manifest.json"]).hexdigest(), built.get("channel")) != (
                replay["packageSha256"], replay["manifestSha256"], "development"):
            raise ValueError("OpenBSD replay returned a different development package")
        _verify_replay_transfer(runtime)
    upgrade_result = {}
    if baseline is not None:
        upgrade = _object(files["native-upgrade.json"])
        result = upgrade.get("upgrade", {})
        previous = result.get("baseline", {})
        if ((upgrade.get("schema"), upgrade.get("status"), upgrade.get("platform"), upgrade.get("sourceSha"),
             upgrade.get("candidatePackageSha256"), upgrade.get("packageReplaceCount")) !=
                ("emulebb.rust.bsd-native-profile-upgrade/1", "passed", media["platform"], media["sourceSha"],
                 pkg_digest, 4)
                or (previous.get("sourceRevision"), previous.get("assetSha256"), previous.get("schema")) !=
                (baseline["sourceSha"], baseline["packageSha256"], 147)
                or any(result.get(flag) is not True for flag in (
                    "sameProfile", "backupBeforeMigration", "manualRestore", "bootstrapBytesPreserved",
                    "savedOverridesPreserved", "gracefulShutdown",
                ))):
            raise ValueError("BSD native upgrade differs from the sealed baseline or lifecycle proof")
        upgrade_result["nativeUpgradeSha256"] = hashlib.sha256(files["native-upgrade.json"]).hexdigest()
    for filename, data in files.items():
        with (directory / filename).open("xb") as output:
            output.write(data)
    return {"asset": name, "sha256": pkg_digest, "returnArchiveSha256": digest,
            "packageInstalled": True, "installedVersionVerified": True, "packageRemoved": True,
            **({"profileSentinelRetained": True} if replay is None else {"transferAndRestartVerified": True}),
            "runtimeProfileRetained": True,
            "nativeRuntimeSha256": hashlib.sha256(files["native-runtime.json"]).hexdigest(), **upgrade_result}


def _verify_replay_transfer(runtime: dict) -> None:
    """Require final bytes and durable progress in the same profile and binary."""
    transfer = runtime.get("localDownload", {})
    payload, delivery, restart = (transfer.get(key, {}) for key in ("payload", "delivery", "partialRestart"))
    before, after = (restart.get(key, {}) for key in ("before", "after"))
    size, sha = payload.get("sizeBytes"), payload.get("sha256")
    before_bytes, after_bytes = before.get("verifiedBytes"), after.get("verifiedBytes")
    if (type(size) is not int or re.fullmatch(r"[a-f0-9]{64}", str(sha)) is None
            or (delivery.get("completedBytes"), delivery.get("deliveredSha256"), delivery.get("state")) != (
                size, sha, "completed")
            or not transfer.get("jobId") or delivery.get("id") != transfer["jobId"]
            or any(delivery.get(key) is not True for key in ("sharedFileRegistered", "deliveredPathWithinIncoming"))
            or any(transfer.get(key) is not True for key in ("retainedCompletedJob", "publicDiscoveryDisabled"))
            or (transfer.get("sourceDiscovery"), transfer.get("gracefulShutdowns")) != ("ed2k-link-direct-source", 3)
            or any(restart.get(key) is not True for key in (
                "sameProfile", "sameBinary", "downloadLimitRestored", "startRequested"))
            or type(before_bytes) is not int or type(after_bytes) is not int or not 0 < before_bytes <= after_bytes < size
            or after.get("intent") != "stopped" or after.get("state") != "stopped"):
        raise ValueError("OpenBSD replay did not prove the retained transfer and same-profile restart")


def _authorized_openbsd_rehearsal(ref: str, source: str) -> bool:
    """Bind the worker's explicit approval to a full, nonpublishing dispatch."""
    if (re.fullmatch(r"refs/heads/(?:chore|fix|feature)/[A-Za-z0-9][A-Za-z0-9._-]*", ref) is None
            or ".." in ref or ref.endswith((".", ".lock"))
            or os.environ.get("EMULEBB_OPENBSD_ARM64_REHEARSAL") != f"{ref}@{source}"):
        return False
    try:
        inputs = _object(Path(os.environ["GITHUB_EVENT_PATH"]).read_bytes()).get("inputs")
    except (KeyError, OSError, ValueError, RecursionError):
        return False
    return (isinstance(inputs, dict) and inputs.get("stable_rehearsal") == "true"
            and inputs.get("platform_profile") == "full" and inputs.get("ref") == source
            and inputs.get("publish_stable", "") == "" and inputs.get("branch_diagnostic_version", "") == "")


def _trusted_openbsd_release_source(receipt: dict) -> str:
    ref = os.environ.get("GITHUB_REF", "")
    expected = {
        "GITHUB_ACTIONS": "true", "GITHUB_EVENT_NAME": "workflow_dispatch", "RUNNER_ENVIRONMENT": "self-hosted",
        "GITHUB_REPOSITORY": "emulebb/emulebb-rust",
        "GITHUB_WORKFLOW_REF": f"emulebb/emulebb-rust/.github/workflows/release.yml@{ref}",
    }
    source = os.environ.get("GITHUB_SHA", "")
    if (any(os.environ.get(key) != value for key, value in expected.items())
            or re.fullmatch(r"[a-f0-9]{40}", source) is None or receipt.get("sourceSha") != source
            or (ref != "refs/heads/main" and not _authorized_openbsd_rehearsal(ref, source))):
        raise ValueError("Trusted OpenBSD release budget requires the exact protected self-hosted Actions release")
    return source


def _admit_trusted_release_budget(input_cd: Input, receipt: dict) -> None:
    """Bind the dedicated guest to the protected release and its sealed Stable source."""
    source = _trusted_openbsd_release_source(receipt)
    _admit_toolchain_media(input_cd, receipt, "arm64")
    version = receipt.get("version", "")
    if re.fullmatch(r"(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*)){2}", version) is None:
        raise ValueError("Trusted OpenBSD release budget requires a numbered Stable release")

    from pycdlib import PyCdlib
    from pycdlib.pycdlibexception import PyCdlibException

    # A numbered version alone can identify a development build. Bind the Stable
    # channel to the source manifest sealed inside the already verified ISO.
    disc = PyCdlib()

    def read_member(name: str, limit: int) -> bytes:
        record = disc.get_record(rr_path=name)
        if record.is_dir() or not 0 < record.data_length <= limit:
            raise ValueError("Trusted OpenBSD release requires bounded sealed source metadata")
        data = BytesIO()
        disc.get_file_from_iso_fp(data, rr_path=name)
        return data.getvalue()

    try:
        disc.open(str(input_cd.path))
        try:
            inputs = read_member("/build-inputs.sha256", 16 * 1024)
            manifest = read_member("/source-bundle.json", 32 * 1024**2)
        finally:
            disc.close()
    except PyCdlibException as error:
        raise ValueError("Trusted OpenBSD release ISO lacks its sealed source metadata") from error
    manifest_digest = hashlib.sha256(manifest).hexdigest().encode("ascii")
    manifest_pins = [line for line in inputs.splitlines() if line.endswith(b"  source-bundle.json")]
    if (hashlib.sha256(inputs).hexdigest() != receipt["sourceInputsSha256"]
            or manifest_pins != [manifest_digest + b"  source-bundle.json"]):
        raise ValueError("Trusted OpenBSD release source manifest differs from its sealed pins")
    selected = _object(manifest)
    sources, bundle = selected.get("source"), selected.get("bundle")
    rust = sources.get("emulebbRust") if isinstance(sources, dict) else None
    if ((selected.get("schema"), selected.get("status"), selected.get("channel"), selected.get("version")) != (
            "emulebb.rust.bsd-source-bundle/1", "passed", "stable", version)
            or selected.get("sourceDirty") is not False or not isinstance(rust, dict) or rust.get("commit") != source
            or not isinstance(bundle, dict) or bundle.get("sha256") != receipt["sourceBundleSha256"]):
        raise ValueError("Trusted OpenBSD release requires the exact sealed Stable source bundle")


def boot_installed_disk(qemu: Input, image: Input, base: Input, directory: Path, scratch: Path, *,
                        deadline_seconds: int, accelerator: str = "tcg", toolchain: tuple[Input, dict] | None = None,
                        architecture: str = "x64", firmware: tuple[Input, Path] | None = None,
                        compile_probe: int | None = None, package_cpus: int | None = None,
                        local_compile_progress: bool = False, trusted_release_budget: bool = False) -> dict:
    """Attest the installed FFS root, optionally installing the verified native toolchain on the overlay."""
    input_cd, input_receipt = toolchain if toolchain is not None else (None, None)
    source_digest = input_receipt.get("sourceInputsSha256") if input_receipt is not None else None
    replay = input_receipt.get("replayPackage") if input_receipt is not None else None
    if replay is not None and (source_digest or architecture != "arm64" or os.environ.get("GITHUB_ACTIONS") == "true"):
        raise ValueError("Retained OpenBSD package replay requires local ARM64 execution without a source build")
    if local_compile_progress:
        if (os.environ.get("GITHUB_ACTIONS") == "true" or architecture != "arm64"
                or not source_digest or compile_probe is not None):
            raise ValueError("Local compile progress requires a local full OpenBSD ARM64 source build")
        if scratch != configured_volume(required=True, workload="openbsd") / LEASE_NAME or not scratch.is_dir():
            raise ValueError("Local compile progress requires the selected mechanical volume lease")
    if compile_probe is not None and (compile_probe not in {3, 4} or architecture != "arm64" or not source_digest):
        raise ValueError("The OpenBSD compile probe requires ARM64 and admitted package source inputs")
    if package_cpus is not None:
        if architecture != "arm64" or not source_digest or compile_probe is not None:
            raise ValueError("Select package CPUs only for a full OpenBSD ARM64 source build")
        host_cpus = getattr(os, "process_cpu_count", os.cpu_count)() or 1
        if not 3 <= package_cpus <= min(8, host_cpus):
            raise ValueError("Select three to eight package CPUs within the available host CPUs")
    if trusted_release_budget:
        if (architecture != "arm64" or not source_digest or replay is not None or compile_probe is not None
                or local_compile_progress or "upgradeBaseline" in input_receipt):
            raise ValueError("Trusted OpenBSD release budget requires a full ARM64 source build")
        _admit_trusted_release_budget(input_cd, input_receipt)
    elif (source_digest and os.environ.get("GITHUB_ACTIONS") == "true"
          and os.environ.get("RUNNER_ENVIRONMENT") == "self-hosted"):
        raise ValueError("Trusted OpenBSD source admission is required on a self-hosted runner")
    if replay is not None:
        maximum_seconds = 1800
    elif compile_probe is not None:
        maximum_seconds = 20_100
    else:
        maximum_seconds = 1_200 if toolchain is not None else 240
    if not 10 <= deadline_seconds <= maximum_seconds:
        raise ValueError("Select a bounded OpenBSD first boot")
    overlay = scratch / "openbsd-first-boot.qcow2"
    return_disk = scratch / "openbsd-package-return.raw" if source_digest or replay is not None else None
    cleanup_failed = False
    try:
        subprocess.run([str(image.path), "create", "-f", "qcow2", "-F", "qcow2", "-b", str(base.path), str(overlay)],
                       check=True, timeout=20, capture_output=True)
        if return_disk is not None:
            with return_disk.open("xb") as stream:
                stream.truncate(_RETURN_BYTES)
        deadline = monotonic() + deadline_seconds
        build = None
        arm_package = source_digest is not None and architecture == "arm64"
        resources = {"memory_mib": 8192, "cpu_count": 2} if source_digest else {}
        if arm_package:
            cpus = package_cpus or compile_probe or 4
            resources = {"memory_mib": 10240 + max(0, cpus - 4) * 2048, "cpu_count": cpus}
        if replay is not None:
            resources = {"memory_mib": 4096, "cpu_count": 2}
        with _start_guest(qemu, directory, iso=None, disk=overlay, accelerator=accelerator, input_cd=input_cd,
                          firmware=firmware, return_disk=return_disk,
                          isolated_ethernet=replay is not None or bool(input_receipt and input_receipt.get("upgradeBaseline")),
                          **resources) as console:
            console.wait_for_serial(_LOADER, deadline)
            console.serial.sendall(b"boot -s\r")
            console.wait_for_serial(_SINGLE_USER, deadline)
            after = len(console.raw)
            console.serial.sendall(b"\r")
            console.wait_for_serial(_SHELL, deadline, after=after)
            boot = "mount -uw / && mount -a && uname -srm && mount && "
            if arm_package:
                boot += 'echo EMULEBB_OPENBSD_ONLINE_CPUS "$(sysctl -n hw.ncpuonline)" && '
            console.serial.sendall((boot + "echo EMULEBB_OPENBSD_BOOT_OK\r").encode("ascii"))
            trace = console.wait_for_serial(re.compile(rb"^\r?EMULEBB_OPENBSD_BOOT_OK\r?$", re.M), deadline, after=after)
            system = _NATIVE_SYSTEM if architecture == "x64" else re.compile(rb"^\r?OpenBSD 8\.0 arm64\r?$", re.M)
            if system.search(trace) is None or _NATIVE_ROOT.search(trace) is None:
                raise RuntimeError("OpenBSD first boot did not prove an installed native FFS root")
            if arm_package:
                online = _ONLINE_CPUS.search(trace)
                if _ARM_MP_KERNEL.search(trace) is None or online is None or int(online[1]) != resources["cpu_count"]:
                    raise RuntimeError("OpenBSD ARM64 package build requires its multiprocessor kernel and all assigned CPUs")
            if input_receipt is not None:
                digest = input_receipt["inputsSha256"]
                rust_host = _QEMU_ARCHES[architecture] + "-unknown-openbsd"
                after = len(console.raw)
                console.serial.sendall((
                    "mkdir -p /mnt/emulebb-input && "
                    "(mount -r -t cd9660 /dev/cd0a /mnt/emulebb-input "
                    "|| mount -r -t cd9660 /dev/cd0c /mnt/emulebb-input) "
                    f"&& /bin/sh /mnt/emulebb-input/guest.sh {digest} {rust_host} "
                    "|| echo EMULEBB_OPENBSD_TOOLCHAIN_FAILED mount\r"
                ).encode("ascii"))
                # Rust compilation, linking and package checks can each be silent.
                # Observations are diagnostics. Only an explicit probe uses a build clock.
                full_build = bool(source_digest) and compile_probe is None
                result_deadline = None if full_build else deadline
                receipt = console.wait_for_serial(_TOOLCHAIN_RESULT, result_deadline, after=after)
                observed = _TOOLCHAIN_RESULT.search(receipt)[1].decode("ascii")
                if observed != f"OK 1.98.1 {rust_host} 3.14.7":
                    raise RuntimeError(f"OpenBSD native toolchain returned {observed}")
                if source_digest is not None:
                    after = len(console.raw)
                    compile_option = f" --compile-probe {compile_probe}" if compile_probe is not None else ""
                    # A missing script or a killed shell cannot run the guest's
                    # EXIT trap. Prefer the first, more specific failure if present.
                    console.serial.sendall((
                        f"/bin/sh /mnt/emulebb-input/build.sh {source_digest}{compile_option} "
                        "|| { echo; echo EMULEBB_OPENBSD_BUILD_''FAILED shell; }\r"
                    ).encode("ascii"))
                    observer = (_NativeStageObserver("OpenBSD", at_line_start=console.raw.endswith(b"\n"))
                                if local_compile_progress else _native_stage_observer("OpenBSD", console))
                    trace = console.wait_for_serial(_BUILD_RESULT, result_deadline, after=after, observe=observer)
                    if full_build:
                        deadline = monotonic() + 60  # Fresh halt acknowledgement, independent of build time.
                    compiled = _BUILD_RESULT.search(trace)
                    if compiled[5] is not None:
                        raise RuntimeError(f"OpenBSD native build failed during {compiled[5].decode('ascii')}")
                    build = {"status": "passed", "sourceInputsSha256": source_digest,
                             "sourceBundleSha256": input_receipt["sourceBundleSha256"],
                             "nativeBuildReceiptSha256": compiled[1].decode("ascii"),
                             "daemonSha256": compiled[2].decode("ascii")}
                    if arm_package:
                        build.update(kernel="GENERIC.MP", onlineCpus=int(online[1]))
                if replay is not None:
                    after = len(console.raw)
                    fields = ("inputsSha256", "packageSha256", "nativeBuildReceiptSha256", "daemonSha256", "version")
                    arguments = " ".join(replay[key] for key in fields)
                    console.serial.sendall(f"/bin/sh /mnt/emulebb-input/replay.sh {arguments}\r".encode("ascii"))
                    trace = console.wait_for_serial(_REPLAY_RESULT, deadline, after=after)
                    replay_match = _REPLAY_RESULT.search(trace)
                    if replay_match[3] is not None:
                        raise RuntimeError(f"OpenBSD retained package replay failed during {replay_match[3].decode('ascii')}")
            console.serial.sendall(b"halt -p\r")
            console.wait_for_serial(re.compile(rb"syncing disks.*done|The operating system has halted", re.I), deadline)
            if console.process.wait(timeout=20) != 0:
                raise RuntimeError("OpenBSD installed guest did not power off")
        with base.path.open("rb") as stream:
            if hashlib.file_digest(stream, "sha256").hexdigest() != base.digest:
                raise RuntimeError("OpenBSD base image changed during first boot")
        if input_cd is not None:
            input_cd.verify()
        result = {"schema": "emulebb.openbsd.installed-first-boot/1", "status": "passed", "osVersion": "8.0",
                "architecture": _GUEST_ARCHES[architecture], "baseDiskSha256": base.digest, "qemuSha256": qemu.digest,
                "qemuImgSha256": image.digest, "serialSha256": hashlib.sha256(console.raw).hexdigest(),
                "rootFilesystem": "ffs", "guestPowerDown": True, "accelerator": accelerator, "publicationEligible": False}
        if input_receipt is not None:
            result["nativeToolchain"] = {"status": "passed", "rustVersion": "1.98.1", "rustHost": rust_host,
                                         "pythonVersion": "3.14.7", "nativeLinkAndExecution": True,
                                         "inputsSha256": digest, "mediaSha256": input_cd.digest}
            if input_receipt.get("buildPackages"):
                result["nativeToolchain"]["buildPackages"] = input_receipt["buildPackages"]
        if build is not None or replay is not None:
            cold = subprocess.check_output([str(image.path), "check", "-f", "qcow2", "--output=json", str(overlay)],
                                           timeout=90)
            if json.loads(cold).get("check-errors") != 0:
                raise RuntimeError("OpenBSD package overlay did not pass the cold qcow2 check")
            try:
                if replay is not None:
                    media = {**replay, "platform": input_receipt["platform"]}
                    result["nativePackageReplay"] = _read_native_return(
                        return_disk, directory, media, replay, int(replay_match[1]), replay_match[2].decode("ascii"),
                        replay=replay,
                    )
                else:
                    result["nativeBuild"] = build
                    result["nativePackage"] = _read_native_return(return_disk, directory, input_receipt, build,
                                                                 int(compiled[3]), compiled[4].decode("ascii"))
            except (tarfile.TarError, EOFError, KeyError, TypeError, AttributeError) as error:
                raise ValueError("OpenBSD package return contains invalid archive or receipt data") from error
        return result
    except InstallerCleanupError:
        cleanup_failed = True
        raise
    finally:
        if not cleanup_failed:
            try:
                overlay.unlink(missing_ok=True)
                if return_disk is not None:
                    return_disk.unlink(missing_ok=True)
            except OSError as error:
                raise InstallerCleanupError("OpenBSD first boot overlay could not be retired") from error


def _cargo_progress(trace: bytes) -> dict | None:
    match = _CARGO_PROGRESS.search(trace)
    if match is None:
        return None
    return {"compilerArtifactEvents": int(match[1]), "secondsSinceOutput": int(match[2]),
            "lastStartedCrate": match[3].decode("ascii")}


def _record_failure(directory: Path, failure: Exception) -> None:
    path = directory / "serial.log"
    with path.open("rb") as stream:
        raw = stream.read(_MAX_SERIAL)
    trace = _clean_console(raw)
    known = {"loader": _LOADER.search(trace) is not None, "ramdiskMenu": _MENU.search(trace) is not None,
             "installerRan": b"Performing non-interactive install" in trace,
             "installed": any(match[1] is not None for match in _INSTALL_RESULT.finditer(trace)),
             "singleUser": _SINGLE_USER.search(trace) is not None, "nativeRoot": _NATIVE_ROOT.search(trace) is not None}
    toolchain = _TOOLCHAIN_RESULT.search(trace)
    if toolchain is not None:
        state, detail = toolchain[1].split(b" ", 1)
        known["toolchain"] = "passed" if state == b"OK" else "failed"
        if state == b"FAILED":
            known["toolchainFailureStage"] = detail.decode("ascii")
    known["buildStarted"] = re.search(rb"^\r?EMULEBB_OPENBSD_BUILD_STARTED\r?$", trace, re.M) is not None
    build = _BUILD_RESULT.search(trace)
    if build is not None:
        known["build"] = "passed" if build[5] is None else build[5].decode("ascii")
    replay = _REPLAY_RESULT.search(trace)
    if replay is not None:
        known["packageReplay"] = "passed" if replay[3] is None else replay[3].decode("ascii")
    compiled = _COMPILE_RESULT.search(trace)
    if compiled is not None:
        known["nativeBuildReceiptSha256"] = compiled[1].decode("ascii")
        known["daemonSha256"] = compiled[2].decode("ascii")
    diagnostic = _BUILD_DIAGNOSTIC.search(trace)
    if diagnostic is not None:
        known["buildDiagnostic"] = diagnostic[1].decode("ascii")
    cargo_progress = _cargo_progress(trace)
    if cargo_progress is not None:
        known["cargoTimeoutProgress"] = cargo_progress
    # Use the same complete, unmodified serial records as live observation.
    for line in reversed(raw.split(b"\n")[:-1]):
        if sample := _cargo_sample(line.removesuffix(b"\r") + b"\n"):
            artifacts, idle_seconds, workers, with_cpu_advance = sample
            known["lastCargoSample"] = {
                "compilerArtifactEvents": artifacts, "secondsSinceOutput": idle_seconds,
                "rustcWorkers": workers, "workersWithCpuAdvance": with_cpu_advance,
            }
            break
    workers = _CARGO_WORKER.findall(trace)[:16]
    if workers:
        known["cargoTimeoutWorkers"] = [
            {"tool": tool.decode("ascii"), "crate": crate.decode("ascii"),
             "state": state.decode("ascii"), "cpuTime": cpu.decode("ascii")}
            for tool, crate, state, cpu in workers
        ]
    build_cpus = re.search(rb"^\r?EMULEBB_OPENBSD_BUILD_CPUS ([1-9][0-9]?) ([1-9][0-9]?)\r?$", trace, re.M)
    if build_cpus is not None:
        known["buildCpuAllocation"] = {"guestCpus": int(build_cpus[1]), "cargoJobs": int(build_cpus[2])}
    online = _ONLINE_CPUS.search(trace)
    if online is not None:
        known["onlineCpus"] = int(online[1])
        known["multiprocessorKernel"] = _ARM_MP_KERNEL.search(trace) is not None
    data_limit = re.search(rb"^\r?EMULEBB_OPENBSD_DATA_LIMIT_KIB ([1-9][0-9]{0,10}|unlimited)\r?$", trace, re.M)
    if data_limit is not None:
        known["compilerDataLimitKiB"] = data_limit[1].decode("ascii")
    stages = _BUILD_STAGE.findall(trace)
    if stages:
        known["nativeBuildStage"] = stages[-1].decode("ascii")
    upgrade_stage = _last_upgrade_stage(trace)
    if upgrade_stage is not None:
        known["nativeUpgradeStage"] = upgrade_stage
    upgrade_failure = _last_upgrade_failure(trace)
    if upgrade_failure is not None:
        known["nativeUpgradeFailure"] = upgrade_failure
    record = {"schema": "emulebb.openbsd.guest-failure/1", "status": "failed", "knownStages": known,
              "errorType": type(failure).__name__, "serialSha256": hashlib.sha256(raw).hexdigest()}
    with (directory / "failure.json").open("x", encoding="utf-8") as stream:
        stream.write(json.dumps(record, indent=2) + "\n")


def _admit_toolchain_media(input_cd: Input, receipt: dict, architecture: str) -> None:
    if (receipt.get("schema"), receipt.get("status"), receipt.get("platform"), receipt.get("isoSha256")) != (
            "emulebb.openbsd.toolchain-media/1", "sealed", f"openbsd-{architecture}", input_cd.digest):
        raise ValueError("OpenBSD toolchain media differs from its sealed inventory")
    digest = receipt.get("inputsSha256")
    if not isinstance(digest, str) or re.fullmatch(r"[a-f0-9]{64}", digest) is None:
        raise ValueError("OpenBSD toolchain media requires its independent input identity")
    build_fields = {"sourceInputsSha256": r"[a-f0-9]{64}", "sourceBundleSha256": r"[a-f0-9]{64}",
                    "sourceSha": r"[a-f0-9]{40}", "version": r"[0-9][a-zA-Z0-9.-]{1,95}"}
    if "replayPackage" in receipt:
        replay = receipt["replayPackage"]
        patterns = {**dict.fromkeys(("inputsSha256", "packageSha256", "nativeBuildReceiptSha256", "daemonSha256",
                                    "manifestSha256", "sourceBundleSha256"), r"[a-f0-9]{64}"),
                    "sourceSha": r"[a-f0-9]{40}", "version": r"[0-9]+\.[0-9]+\.[0-9]+"}
        if (architecture != "arm64" or build_fields.keys() & receipt.keys() or "upgradeBaseline" in receipt
                or not isinstance(replay, dict) or set(replay) != set(patterns)
                or any(not isinstance(replay[key], str) or re.fullmatch(pattern, replay[key]) is None
                       for key, pattern in patterns.items())):
            raise ValueError("OpenBSD replay media requires exact local ARM64 package identities")
    if build_fields.keys() & receipt.keys() and (
            not receipt.get("buildPackages") or any(
                not isinstance(value := receipt.get(key), str) or re.fullmatch(pattern, value) is None
                for key, pattern in build_fields.items()
            )):
        raise ValueError("OpenBSD build media requires exact source and bundle identities and build dependencies")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qemu", nargs=2, metavar=("PATH", "SHA256"), required=True)
    selected = parser.add_mutually_exclusive_group(required=True)
    selected.add_argument("--media", nargs=2, metavar=("RECEIPT", "SHA256"))
    selected.add_argument("--installed", nargs=2, metavar=("RECEIPT", "SHA256"))
    parser.add_argument("--architecture", choices=_QEMU_ARCHES, default="x64")
    parser.add_argument("--report-dir", type=Path, required=True)
    parser.add_argument("--deadline-seconds", type=int, default=180,
                        help="Bound installer and boot prompts or an explicit probe. Full source builds wait for a result.")
    parser.add_argument("--accelerator", choices=("tcg", "kvm"), default="tcg")
    parser.add_argument("--install-disk", help="Create one fresh qcow2 basename on the leased guest volume")
    parser.add_argument("--install-capacity-gib", type=int, choices=(32, 64), default=32)
    parser.add_argument("--qemu-img", nargs=2, metavar=("PATH", "SHA256"))
    parser.add_argument("--firmware-code", nargs=2, metavar=("PATH", "SHA256"))
    parser.add_argument("--firmware-vars", nargs=2, metavar=("PATH", "SHA256"))
    parser.add_argument("--with-toolchain", nargs=4, metavar=("ISO", "SHA256", "RECEIPT", "SHA256"))
    concurrency = parser.add_mutually_exclusive_group()
    concurrency.add_argument("--compile-probe", nargs="?", const=3, type=int, choices=(3, 4),
                             help="Limit the package Cargo probe to 30 minutes at the selected job count.")
    concurrency.add_argument("--package-cpus", type=int, choices=range(3, 9),
                             help="Allocate more host CPUs to a full OpenBSD ARM64 package build.")
    parser.add_argument("--local-compile-progress", action="store_true",
                        help="Report local ARM64 compiler observations on the leased mechanical volume.")
    parser.add_argument("--trusted-release-budget", action="store_true",
                        help="Verify the protected self-hosted Stable ARM64 source and runner admission.")
    args = parser.parse_args()
    try:
        root = get_workspace_output_root().resolve(strict=True)
        directory = args.report_dir.resolve()
        if directory == root or not directory.is_relative_to(root) or directory.exists():
            raise ValueError("Select a fresh OpenBSD report directory below the workspace output root")
        volume = configured_volume(required=True, workload="openbsd")
        qemu = Input.read(args.qemu)
        architecture = args.architecture
        if qemu.path.stem.lower() != "qemu-system-" + _QEMU_ARCHES[architecture]:
            raise ValueError("Select the pinned QEMU for the OpenBSD CPU")
        if args.accelerator == "kvm" and (architecture != "x64" or platform.system() != "Linux"
                                          or platform.machine() != "x86_64" or not os.access("/dev/kvm", os.R_OK | os.W_OK)):
            raise ValueError("KVM requires an accessible native Linux x86-64 runner")
        if any(bool(pin) != (architecture == "arm64") for pin in (args.firmware_code, args.firmware_vars)):
            raise ValueError("Select both pinned ARM64 UEFI firmware files for OpenBSD ARM64")
        firmware_pins = (Input.read(args.firmware_code), Input.read(args.firmware_vars)) if args.firmware_code else None
        if firmware_pins and any(pin.path.stat().st_size != 64 * 1024**2 for pin in firmware_pins):
            raise ValueError("The OpenBSD ARM64 UEFI flash files must be 64 MiB each")
        image = Input.read(args.qemu_img) if args.qemu_img is not None else None
        if bool(image) != bool(args.install_disk or args.installed) or (image and image.path.stem.lower() != "qemu-img"):
            raise ValueError("Select the pinned qemu-img together with the OpenBSD disk")
        if args.installed and args.install_disk:
            raise ValueError("Select one OpenBSD disk operation")
        if args.compile_probe and (not args.installed or not args.with_toolchain):
            raise ValueError("An OpenBSD compile probe requires an installed disk and source toolchain media")
        if args.package_cpus is not None and (not args.installed or not args.with_toolchain):
            raise ValueError("Selecting package CPUs requires an installed disk and source toolchain media")
        if args.local_compile_progress and not args.installed:
            raise ValueError("Local compile progress requires an installed OpenBSD disk")
        if args.trusted_release_budget and (not args.installed or not args.with_toolchain):
            raise ValueError("Trusted OpenBSD release budget requires an installed disk and source toolchain media")
        if args.install_capacity_gib != 32 and not args.install_disk:
            raise ValueError("The selected capacity applies to a fresh installation disk")
        toolchain = None
        if args.with_toolchain:
            if args.installed is None:
                raise ValueError("Native OpenBSD toolchain validation needs an admitted installed disk")
            input_cd = Input.read(args.with_toolchain[:2])
            input_receipt = _pinned_document(Input.read(args.with_toolchain[2:]))
            _admit_toolchain_media(input_cd, input_receipt, architecture)
            toolchain = (input_cd, input_receipt)
        receipt = _pinned_document(Input.read(args.installed or args.media))
        if args.installed:
            if (receipt.get("schema"), receipt.get("status"), receipt.get("architecture"), receipt.get("osVersion"),
                    receipt.get("installerSha256"), receipt.get("qemuImgSha256")) != (
                    "emulebb.openbsd.installed-disk/1", "passed", _GUEST_ARCHES[architecture], "8.0",
                    _SIGNED_ISO_SHA256[architecture], image.digest):
                raise ValueError("Select the installed OpenBSD image for the selected native CPU and disk tool")
        elif (receipt.get("target"), receipt.get("asset"), receipt.get("status"), receipt.get("sha256")) != (
                f"openbsd-{architecture}", "install80.iso", "verified", _SIGNED_ISO_SHA256[architecture]):
            raise ValueError("Select the OpenBSD media matching the vendor-signed release ISO and native CPU")
        disk_name = receipt.get("diskName", "") if args.installed else (args.install_disk or "")
        if image and (not isinstance(disk_name, str) or re.fullmatch(r"[a-z0-9][a-z0-9-]{0,60}\.qcow2", disk_name) is None):
            raise ValueError("Select an OpenBSD disk by its managed basename")
        failure = None
        with mechanical_volume_lease(volume) as lease:
            firmware = None
            unsafe = False
            try:
                if firmware_pins is not None:
                    variables = lease / "openbsd-vars.fd"
                    firmware = (firmware_pins[0], variables)
                    shutil.copyfile(firmware_pins[1].path, variables)
                directory.mkdir(parents=True)
                disk = volume / BSD_BASES / disk_name if image else None
                if disk is not None and disk.resolve() != disk:
                    raise ValueError("OpenBSD disk escaped its managed volume path")
                if args.installed:
                    base = Input.read([str(disk), receipt["diskSha256"]])
                    result = boot_installed_disk(qemu, image, base, directory, lease, deadline_seconds=args.deadline_seconds,
                                                 accelerator=args.accelerator, toolchain=toolchain,
                                                 architecture=architecture, firmware=firmware,
                                                 compile_probe=args.compile_probe, package_cpus=args.package_cpus,
                                                 local_compile_progress=args.local_compile_progress,
                                                 trusted_release_budget=args.trusted_release_budget)
                else:
                    path = volume / BSD_MEDIA / f"openbsd-{architecture}/install80.iso"
                    if path.resolve() != path:
                        raise ValueError("OpenBSD installer escaped its admitted media path")
                    iso = Input.read([str(path), receipt["sha256"]])
                    if disk is not None:
                        if disk.exists():
                            raise ValueError("OpenBSD requires a fresh disk on the selected volume")
                        disk.parent.mkdir(parents=True, exist_ok=True)
                        subprocess.run([str(image.path), "create", "-f", "qcow2", str(disk), f"{args.install_capacity_gib}G"],
                                       check=True, timeout=20, capture_output=True)
                    result = boot_installer(qemu, iso, directory, deadline_seconds=args.deadline_seconds, disk=disk,
                                            accelerator=args.accelerator, architecture=architecture, firmware=firmware)
                    if disk is not None:
                        checked = subprocess.check_output([str(image.path), "check", "-f", "qcow2", "--output=json", str(disk)],
                                                          timeout=90)
                        if json.loads(checked).get("check-errors") != 0:
                            raise RuntimeError("Installed OpenBSD disk did not pass the cold qcow2 check")
                        result.update(diskName=disk.name, diskSha256=file_sha256(disk), qemuImgSha256=image.digest)
                    iso.verify()
                if image is not None:
                    image.verify()
                if firmware_pins is not None:
                    for pin in firmware_pins:
                        pin.verify()
                    result.update(firmwareCodeSha256=firmware_pins[0].digest, firmwareVarsSha256=firmware_pins[1].digest)
                qemu.verify()
                (directory / "validation.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
            except InstallerCleanupError:
                unsafe = True
                raise
            except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
                failure = error
            finally:
                if firmware is not None and not unsafe:
                    firmware[1].unlink(missing_ok=True)
        if failure is not None:
            if (directory / "serial.log").is_file():
                _record_failure(directory, failure)
            raise failure
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        parser.error(str(error))


if __name__ == "__main__":
    main()
