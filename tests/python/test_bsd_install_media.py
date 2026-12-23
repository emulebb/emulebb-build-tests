import gzip
import hashlib
from contextlib import contextmanager
from io import BytesIO
import json
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import sys
import tarfile
from types import SimpleNamespace

import pytest

from emule_test_harness import bsd_install_media as media, netbsd_guest_boot, openbsd_installer, openbsd_toolchain_media
from emule_test_harness.mechanical_guest_volume import LEASE_NAME, mechanical_volume_lease
from emule_test_harness.netbsd_guest_boot import (
    _BASE_STATUS, _ROOT_LOGIN, _SCRATCH_OK, _SHELL_READY, _handoff_x64_console, _pkgsrc_files, _scratch_device, _stage_rust_archive,
    _wait_for_guest_stage,
)
from emule_test_harness.openbsd_installer import Input, _RETURN_BYTES, _admit_toolchain_media, _read_native_return


@pytest.mark.parametrize(("architecture", "revision", "version"), [
    ("x64", "", "1.100.1"),
    ("x64", "b" * 40, "1.100.1"),
    ("x64", "1279550349faca5fbad70d7273a91a7de556f700", "1.98.1"),
    ("arm64", "b" * 40, "1.98.1"),
])
def test_netbsd_rust_inputs_follow_the_selected_source(tmp_path, architecture, revision, version):
    assert netbsd_guest_boot._rust_version(architecture, revision) == version
    pins = netbsd_guest_boot._RUST_INPUTS[architecture, version]
    assert len(pins) == (2 if architecture == "arm64" else 1)
    for name, algorithm, digest in pins:
        assert f"-{version}-" in name
        assert len(bytes.fromhex(digest)) == hashlib.new(algorithm).digest_size
        (tmp_path / name).write_bytes(b"wrong compiler")
    with pytest.raises(ValueError, match="published digest"):
        netbsd_guest_boot._rust_disc(tmp_path, tmp_path, architecture, version)


@pytest.mark.parametrize(("expected", "rustc", "cargo", "accepted"), [
    ("1.98.1", "1.98.1", "1.98.1", True),
    ("1.100.1", "1.100.1", "1.100.1", True),
    ("1.100.1", "1.98.1", "1.100.1", False),
    ("1.100.1", "1.100.1", "1.100.10", False),
    ("1.98.1", "1.98.1", "1.100.1", False),
])
def test_netbsd_guest_requires_matching_rust_and_cargo(expected, rustc, cargo, accepted):
    guest = Path(__file__).resolve().parents[2] / "scripts/netbsd-toolchain-guest.sh"
    script = guest.read_text()
    segment = script[script.index("rust_version=$(rustc"):script.index("stage=link")]
    setup = r"""
set -eu
# Git for Windows can start sh with only the inherited Windows PATH.
PATH=/usr/bin:$PATH
target=x86_64-unknown-netbsd
expected_rust=$1
compiler=$2
tool=$3
rustc() { printf 'release: %s\nhost: %s\n' "$compiler" "$target"; }
cargo() { printf 'cargo %s (fixture)\n' "$tool"; }
"""
    shell = shutil.which("sh") or subprocess.check_output(["git", "var", "GIT_SHELL_PATH"], text=True).strip()
    result = subprocess.run([shell, "-s", expected, rustc, cargo], input=setup + segment, text=True, capture_output=True)
    assert (result.returncode == 0) == accepted, result.stderr


def test_netbsd_arm64_stages_installer_and_only_required_compiler_components(tmp_path):
    root = "rust-1.98.1-aarch64-unknown-netbsd"
    original = tmp_path / (root + ".tar.xz")
    output = tmp_path / (root + ".tar")
    with tarfile.open(original, "x:xz") as archive:
        for path in ("install.sh", "rustc/bin/rustc", "cargo/bin/cargo", "llvm-tools/bin/llvm-ar"):
            data = path.encode()
            member = tarfile.TarInfo(f"{root}/{path}")
            member.size = len(data)
            archive.addfile(member, BytesIO(data))
    _stage_rust_archive(original, output, {"rustc", "cargo"})
    with tarfile.open(output) as archive:
        assert archive.getnames() == [f"{root}/{path}" for path in ("install.sh", "rustc/bin/rustc", "cargo/bin/cargo")]
        assert archive.extractfile(f"{root}/rustc/bin/rustc").read() == b"rustc/bin/rustc"


def test_bsd_native_stage_observer_frames_and_filters_guest_serial(capsys):
    observer = openbsd_installer._NativeStageObserver("NetBSD", at_line_start=False)
    observer(b"EMULEBB_NETBSD_RUST_STAGE identity\r\n")  # This began before observation.
    observer(b"echo EMULEBB_NETBSD_RUST_STAGE tools\n"
             b"\x1b[31mEMULEBB_NETBSD_RUST_STAGE tools\n"
             b"EMULEBB_NETBSD_RUST_STAGE tools /private/source\n"
             b"EMULEBB_NETBSD_RUST_STAGE arbitrary-private\n"
             b"EMULEBB_OPENBSD_BUILD_STARTED\n")
    observer(b"*" * 300 + b"EMULEBB_NETBSD_RUST_STAGE tools")
    assert not observer.partial
    observer(b"\nEMULEBB_NETBSD_RUST_STAGE in")
    assert not capsys.readouterr().out
    observer(b"stall\r")
    assert not capsys.readouterr().out
    observer(b"\nEMULEBB_NETBSD_RUST_STAGE install\nEMULEBB_NETBSD_RUST_STAGE pkgsrc\n")
    assert capsys.readouterr().out.splitlines() == ["NetBSD guest: install", "NetBSD guest: pkgsrc"]


def test_openbsd_native_observer_only_reports_complete_bounded_cargo_samples(capsys):
    console = openbsd_installer._NativeStageObserver("OpenBSD", at_line_start=True)
    console(b"EMULEBB_BSD_CARGO_SAMPLE 100000 0 1 1\n"
            b"EMULEBB_BSD_CARGO_SAMPLE 1 100000 1 1\n"
            b"EMULEBB_BSD_CARGO_SAMPLE 1 0 17 1\n"
            b"EMULEBB_BSD_CARGO_SAMPLE 1 0 1 2\n"
            b"EMULEBB_BSD_CARGO_SAMPLE 01 0 1 0\n"
            b"EMULEBB_BSD_CARGO_SAMPLE 1 0 1 0 /private/argv\n"
            b"EMULEBB_BSD_CARGO_SAMPLE 99999 99999 16")
    assert not capsys.readouterr().out
    console(b" 16\r\nEMULEBB_BSD_CARGO_SAMPLE 0 0 0 0\n")
    assert capsys.readouterr().out.splitlines() == [
        "OpenBSD Cargo: 99999 compiler artifacts, 99999s since Cargo output, 16 rustc workers, 16 with CPU advance",
        "OpenBSD Cargo: 0 compiler artifacts, 0s since Cargo output, 0 rustc workers, 0 with CPU advance",
    ]


@pytest.mark.parametrize("valid", [
    b"",
    b"EMULEBB_BSD_CARGO_SAMPLE 100 0 3 0\nEMULEBB_BSD_CARGO_SAMPLE 323 1011 2 2\r\n",
])
def test_openbsd_failure_reports_only_the_last_valid_complete_cargo_sample(tmp_path, valid):
    (tmp_path / "serial.log").write_bytes(
        valid + b"EMULEBB_BSD_CARGO_SAMPLE 324 0 1 2\n"
        b"EMULEBB_BSD_CARGO_SAMPLE 324 0 1 1 /private/source\n"
        b"\x1b[31mEMULEBB_BSD_CARGO_SAMPLE 999 0 1 1\n"
        b"EMULEBB_BSD_CARGO_SAMPLE 325 0 1 1"
    )
    openbsd_installer._record_failure(tmp_path, TimeoutError("synthetic-private-path"))
    receipt_text = (tmp_path / "failure.json").read_text()
    stages = json.loads(receipt_text)["knownStages"]

    if valid:
        assert stages["lastCargoSample"] == {
            "compilerArtifactEvents": 323, "secondsSinceOutput": 1011,
            "rustcWorkers": 2, "workersWithCpuAdvance": 2,
        }
    else:
        assert "lastCargoSample" not in stages
    assert "private" not in receipt_text and "EMULEBB_BSD_CARGO_SAMPLE" not in receipt_text


@pytest.mark.parametrize(("slug", "probe", "status", "relays"), [
    ("openbsd-arm64", "", 0, True),
    ("openbsd-arm64", "", 23, True),
    ("openbsd-arm64", "--compile-probe", 23, False),
    ("openbsd-x64", "", 23, False),
])
def test_openbsd_foreground_build_relays_only_samples_and_keeps_status(tmp_path, slug, probe, status, relays):
    shell = shutil.which("sh")
    if shell is None and sys.platform == "win32" and (git := shutil.which("git")):
        git_shell = Path(git).resolve().parents[1] / "usr/bin/sh.exe"
        if git_shell.is_file():
            shell = str(git_shell)
    if shell is None:
        pytest.skip("requires a POSIX shell")

    guest = Path(__file__).resolve().parents[2] / "scripts/openbsd-build-guest.sh"
    wrapper = guest.read_text().split("native_build() {", 1)[1].split("\n}\n", 1)[0]
    python = Path(sys.executable).as_posix()
    wrapper = wrapper.replace("/usr/local/bin/python3.14", shlex.quote(python))
    script = ('set -eu\nPATH=/usr/bin:$PATH\nnative_build() {' + wrapper + '\n}\n'
              'slug=$1; compile_probe=$2; work=$3; shift 3\n'
              'if native_build "$@"; then status=0; else status=$?; fi\n'
              'printf "build exit %s\\n" "$status"\nexit "$status"\n')
    sample = "EMULEBB_BSD_CARGO_SAMPLE 15 2 2 1"
    command = (
        "import sys, time\n"
        "assert sys.stdin.read() == 'owned-stdin\\n'\n"
        "print('private compiler path', file=sys.stderr, flush=True)\n"
        "print('EMULEBB_BSD_CARGO_SAMPLE 15 2 2 3', flush=True)\n"
        "print('EMULEBB_BSD_CARGO_SAMPLE 15 2 2 1 private', flush=True)\n"
        "print('x' * 160 + 'EMULEBB_BSD_CARGO_SAMPLE 15 2 2 1', flush=True)\n"
        f"print({sample[:25]!r}, end='', flush=True)\n"
        "time.sleep(0.1)\n"
        f"print({sample[25:]!r}, flush=True)\n"
        "time.sleep(2 * int(sys.argv[2]))\n"
        "print('EMULEBB_BSD_CARGO_SAMPLE 16 0 1 1', end='', flush=True)\n"
        "raise SystemExit(int(sys.argv[1]))\n"
    )
    result = subprocess.run([shell, "-c", script, "guest", slug, probe, tmp_path.as_posix(),
                             python, "-B", "-c", command, str(status), str(int(relays))],
                            input="owned-stdin\n", text=True, capture_output=True, timeout=15)
    assert result.returncode == status and not result.stderr
    assert result.stdout.splitlines() == ([sample] if relays else []) + [f"build exit {status}"]
    private_log = (tmp_path / "build.log").read_text()
    assert "private compiler path" in private_log and "15 2 2 3" in private_log
    assert private_log.endswith("EMULEBB_BSD_CARGO_SAMPLE 16 0 1 1")


@pytest.mark.parametrize("enabled", [False, True])
def test_netbsd_cargo_observer_reports_only_closed_samples_inside_compile(capsys, enabled):
    observer = openbsd_installer._NativeStageObserver("NetBSD", at_line_start=True, netbsd_cargo=enabled)
    observer(b"EMULEBB_NETBSD_CARGO_SAMPLE 9 3\nEMULEBB_NETBSD_RUST_STAGE compile\n")
    observer(b"EMULEBB_NETBSD_CARGO_SAMPLE 8 0 /private/log\n"
             b"\x1b[31mEMULEBB_NETBSD_CARGO_SAMPLE 8 0\n"
             b"EMULEBB_NETBSD_CARGO_SAMPLE 08 1\n"
             b"EMULEBB_NETBSD_CARGO_SAMPLE 100000 1\nEMULEBB_NETBSD_CARGO_SAMPLE 17")
    observer(b" 299\r\nEMULEBB_NETBSD_RUST_STAGE package\nEMULEBB_NETBSD_CARGO_SAMPLE 99 4\n")
    wanted = ["NetBSD guest: compile"]
    if enabled:
        wanted.append("NetBSD Cargo: 17 compiler artifacts, 299s since Cargo output")
    wanted.append("NetBSD guest: package")
    assert capsys.readouterr().out.splitlines() == wanted


@pytest.mark.skipif(sys.platform == "win32", reason="NetBSD guest wrapper requires native POSIX file flags")
@pytest.mark.parametrize(("architecture", "fixture", "status", "relays"), [
    ("arm64", "valid", 0, True),
    ("arm64", "valid", 23, True),
    ("arm64", "ambiguous", 23, False),
    ("arm64", "symlink", 23, False),
    ("arm64", "missing", 23, False),
    ("x64", "valid", 23, False),
])
def test_netbsd_foreground_build_samples_only_private_complete_artifacts(tmp_path, architecture, fixture, status, relays):
    guest = Path(__file__).resolve().parents[2] / "scripts/netbsd-build-guest.sh"
    wrapper = guest.read_text().split("native_build() {", 1)[1].split("\n}\n", 1)[0]
    wrapper = wrapper.replace("stop.wait(300)", "stop.wait(0.02)")
    python = Path(sys.executable).as_posix()
    script = ('set -eu\nnative_build() {' + wrapper + '\n}\n'
              'architecture=$1; work=$2; python=$3; shift 3\n'
              'if TMPDIR="$work/scratch" native_build "$@"; then status=0; else status=$?; fi\n'
              'printf "build exit %s\\n" "$status"\nexit "$status"\n')
    scratch = tmp_path / "scratch"
    scratch.mkdir()
    sample = (
        "from pathlib import Path\n"
        "import os, sys, time\n"
        "assert sys.stdin.read() == 'owned-stdin\\n'\n"
        "print('private build output', flush=True)\n"
        "scratch, mode, status = Path(sys.argv[1]), sys.argv[2], int(sys.argv[3])\n"
        "assert Path(os.environ['TMPDIR']) == scratch\n"
        "stage = scratch / '.bsd-native-source-fixture'\n"
        "stage.mkdir()\n"
        "entry = b'{\"reason\":\"compiler-artifact\",\"file\":\"/private/guest\"}'\n"
        "payload = entry + b'\\n' + b'other line\\n' + entry\n"
        "if mode == 'symlink':\n"
        "    private = scratch / 'elsewhere'\n"
        "    private.write_bytes(payload)\n"
        "    (stage / 'cargo-build.log').symlink_to(private)\n"
        "elif mode != 'missing':\n"
        "    if mode == 'ambiguous':\n"
        "        (scratch / '.bsd-native-source-duplicate').mkdir()\n"
        "    (stage / 'cargo-build.log').write_bytes(payload)\n"
        "time.sleep(0.45)\n"
        "raise SystemExit(status)\n"
    )
    result = subprocess.run(["sh", "-c", script, "guest", architecture, str(tmp_path), python,
                             python, "-B", "-c", sample, str(scratch), fixture, str(status)],
                            input="owned-stdin\n", text=True, capture_output=True, timeout=8)
    assert result.returncode == status and not result.stderr
    *progress, end = result.stdout.splitlines()
    assert end == f"build exit {status}"
    assert bool(progress) == relays
    assert all(re.fullmatch(r"EMULEBB_NETBSD_CARGO_SAMPLE 1 [0-9]{1,5}", row) for row in progress)
    assert (tmp_path / "build.log").read_text() == "private build output\n"


@pytest.mark.parametrize(("guest", "marker", "proof_pattern", "proof"), [
    ("OpenBSD", b"EMULEBB_OPENBSD_BUILD_STARTED\nEMULEBB_OPENBSD_COMPILE_OK " + b"1" * 64 + b" " + b"2" * 64 + b"\n",
     openbsd_installer._BUILD_RESULT, b"EMULEBB_OPENBSD_BUILD_OK " + b"1" * 64 + b" " + b"2" * 64 + b" 12 " + b"3" * 64 + b"\n"),
    ("NetBSD", b"EMULEBB_NETBSD_RUST_STAGE compile\nEMULEBB_NETBSD_RUST_STAGE package\n",
     netbsd_guest_boot._RUST_RESULT, b"EMULEBB_NETBSD_RUST_OK aarch64-unknown-netbsd\n"),
])
@pytest.mark.parametrize("qualified", [False, True])
def test_bsd_live_stages_do_not_satisfy_proof_or_replace_private_serial(
        monkeypatch, capsys, guest, marker, proof_pattern, proof, qualified):
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    console = object.__new__(openbsd_installer.InstallerConsole)
    console.raw = bytearray(b"private before observation\n")
    console.transcript = BytesIO()
    incoming = marker + (proof if qualified else b"")
    chunks = iter((incoming[:12], incoming[12:]))
    now = 0

    def receive(_):
        nonlocal now
        chunk = next(chunks, None)
        if chunk is None:
            now = 10
            raise TimeoutError()
        return chunk

    console.serial = SimpleNamespace(settimeout=lambda _: None, recv=receive)
    monkeypatch.setattr(openbsd_installer, "monotonic", lambda: now)
    observe = openbsd_installer._native_stage_observer(guest, console)
    after = len(console.raw)

    def wait_for_proof():
        if guest == "NetBSD":
            return netbsd_guest_boot._wait_for_guest_stage(
                console, proof_pattern, 10, "native-result", after=after, observe=observe)
        return console.wait_for_serial(proof_pattern, 10, after=after, observe=observe)

    if qualified:
        assert proof_pattern.search(wait_for_proof())
    elif guest == "NetBSD":
        with pytest.raises(RuntimeError, match="NetBSD guest did not reach the native-result stage") as failure:
            wait_for_proof()
        assert isinstance(failure.value.__cause__, TimeoutError)
    else:
        with pytest.raises(TimeoutError):
            wait_for_proof()
    assert capsys.readouterr().out.splitlines() == [f"{guest} guest: compile", f"{guest} guest: package"]
    assert console.transcript.getvalue() == incoming
    assert console.raw[after:] == incoming


@pytest.mark.parametrize("failure", [None, "kernel", "install", "returned", "exit"])
def test_arm64_installer_bounds_prompts_and_shutdown_independently_of_disk_install(tmp_path, monkeypatch, failure):
    trace = bytearray(b"OpenBSD 8.0 (RAMDISK_CD) #1: fixture\n"
                      b"Welcome to the OpenBSD/arm64 8.0 installation program.\n")
    sent = []
    now = 0
    monkeypatch.setattr(openbsd_installer, "monotonic", lambda: now)

    def wait_for_serial(pattern, deadline, **kwargs):
        nonlocal now
        if pattern is openbsd_installer._INSTALL_RESULT:
            assert deadline is None and kwargs["after"] == len(trace)
            assert b"/autoinstall; echo; echo EMULEBB_INSTALL_''RETURNED\r" in sent[-1]
            assert not pattern.search(sent[-1].replace(b"\r", b"\n"))
            now = 7200
            if failure != "kernel":
                trace.extend(b"Multiprocessor machine; using bsd.mp instead of bsd.\n")
            if failure != "returned":
                trace.extend(b"failed; check /tmp/ai/ai.log\n" if failure == "install" else
                             b"CONGRATULATIONS! Your OpenBSD install has been successfully completed!\n")
            trace.extend(b"EMULEBB_INSTALL_RETURNED\r\n")
            assert pattern.search(trace)
        else:
            assert deadline == 30
        return bytes(trace)

    def shutdown(*, timeout):
        assert now == 7200 and timeout == 45
        return int(failure == "exit")

    @contextmanager
    def start_guest(*args, **kwargs):
        assert kwargs["cpu_count"] == 2
        yield SimpleNamespace(raw=trace, serial=SimpleNamespace(sendall=sent.append),
                              wait_for_serial=wait_for_serial, process=SimpleNamespace(wait=shutdown))

    monkeypatch.setattr(openbsd_installer, "_start_guest", start_guest)
    qemu = Input(tmp_path / "qemu", "a" * 64)
    iso = Input(tmp_path / "iso", "b" * 64)
    def install():
        return openbsd_installer.boot_installer(qemu, iso, tmp_path, deadline_seconds=30,
                                               disk=tmp_path / "disk", architecture="arm64",
                                               firmware=(qemu, tmp_path / "vars"))

    if failure is None:
        assert install()["status"] == "passed"
    else:
        message = {"kernel": "multiprocessor kernel", "install": "autoinstall reported failure",
                   "returned": "autoinstall returned without a verdict",
                   "exit": "installer did not exit cleanly"}[failure]
        with pytest.raises(RuntimeError, match=message):
            install()


def test_netbsd_toolchain_only_reaches_boot_without_source_identity(tmp_path, monkeypatch):
    disk = tmp_path / "bsd-release-media" / "netbsd-x64-boot" / "disk.img.gz"
    disk.parent.mkdir(parents=True)
    compressed = gzip.compress(bytes(512))
    disk.write_bytes(compressed)
    monkeypatch.setitem(netbsd_guest_boot._IMAGES, "x64",
                        (disk.name, 1, "x86_64", "GENERIC", hashlib.sha512(compressed).hexdigest()))
    monkeypatch.setattr(netbsd_guest_boot.subprocess, "run", lambda *args, **kwargs: None)
    monkeypatch.setattr(netbsd_guest_boot, "_rust_disc", lambda *args: (None, {}))

    def capture_guest(*args, **kwargs):
        assert kwargs["isolated_ethernet"] is False
        raise OSError("captured NetBSD toolchain boot")

    monkeypatch.setattr(netbsd_guest_boot, "_start_guest", capture_guest)
    args = SimpleNamespace(architecture="x64", source_inputs=None, probe_scratch=False, probe_build_scratch_only=False,
                           probe_build_scratch_with_toolchain=False,
                           qemu_img=Input(tmp_path / "qemu-img", "a" * 64), qemu=None, accelerator="tcg",
                           rust_input_dir=tmp_path, pkgsrc=None, deadline_seconds=30)
    with pytest.raises(OSError, match="captured NetBSD toolchain boot"):
        netbsd_guest_boot._boot(args, tmp_path, tmp_path, tmp_path, {"sha256": hashlib.sha256(compressed).hexdigest()})


@pytest.mark.parametrize(("build_scratch", "with_toolchain"), [(True, False), (True, True), (False, True)])
def test_netbsd_arm64_probe_selects_resources_without_release_source(tmp_path, monkeypatch, build_scratch, with_toolchain):
    disk = tmp_path / "bsd-release-media" / "netbsd-arm64-boot" / "disk.img.gz"
    disk.parent.mkdir(parents=True)
    compressed = gzip.compress(bytes(512))
    disk.write_bytes(compressed)
    firmware_vars = tmp_path / "vars.fd"
    firmware_vars.write_bytes(b"fixture")
    monkeypatch.setitem(netbsd_guest_boot._IMAGES, "arm64",
                        (disk.name, 1, "aarch64", "GENERIC64", hashlib.sha512(compressed).hexdigest()))
    disk_commands = []
    monkeypatch.setattr(netbsd_guest_boot.subprocess, "run", lambda cmd, **kwargs: disk_commands.append(cmd))

    toolchain = Input(tmp_path / "toolchain.iso", "b" * 64)
    pkgsrc = Input(tmp_path / "pkgsrc.json", "c" * 64)
    media_requests = []

    def stage_media(rust, scratch, architecture, rust_version, selected_pkgsrc, source):
        media_requests.append((rust, scratch, architecture, rust_version, selected_pkgsrc, source))
        return toolchain, "d" * 64

    monkeypatch.setattr(netbsd_guest_boot, "_rust_disc", stage_media)

    def capture_guest(*args, **kwargs):
        assert kwargs["accelerator"] == "tcg"
        assert (kwargs["cpu_count"], kwargs["memory_mib"]) == ((3, 8192) if build_scratch else (1, 4096))
        assert kwargs["virtio_block"] and kwargs["data_disk"] == tmp_path / "netbsd-data.qcow2"
        assert kwargs["input_cd"] == (toolchain if with_toolchain else None)
        assert kwargs["return_disk"] is None
        expected_bytes = (32 if build_scratch else 16) * 1024**3
        assert disk_commands[-1][-2:] == [str(kwargs["data_disk"]), str(expected_bytes)]
        assert not kwargs["isolated_ethernet"]
        raise OSError("captured NetBSD build scratch boot")

    monkeypatch.setattr(netbsd_guest_boot, "_start_guest", capture_guest)
    args = SimpleNamespace(architecture="arm64", source_inputs=None, probe_scratch=False,
                           probe_build_scratch_only=build_scratch and not with_toolchain,
                           probe_build_scratch_with_toolchain=build_scratch and with_toolchain,
                           qemu_img=Input(tmp_path / "qemu-img", "a" * 64), qemu=None, accelerator="tcg",
                           rust_input_dir=tmp_path if with_toolchain else None, pkgsrc=pkgsrc if with_toolchain else None,
                           firmware_code=None, firmware_vars=SimpleNamespace(path=firmware_vars),
                           deadline_seconds=900)
    with pytest.raises(OSError, match="captured NetBSD build scratch boot"):
        netbsd_guest_boot._boot(args, tmp_path, tmp_path, tmp_path, {"sha256": hashlib.sha256(compressed).hexdigest()})
    assert media_requests == ([(tmp_path, tmp_path, "arm64", "1.98.1", pkgsrc, None)] if with_toolchain else [])


def test_netbsd_pkgsrc_readback_uses_selected_cpu_and_sha512(tmp_path):
    filename = "python314-3.14.7.tgz"
    package = tmp_path / "All" / filename
    package.parent.mkdir()
    package.write_bytes(b"first")
    receipt = {"schema": "emulebb.netbsd.pkgsrc-build-inputs/1", "status": "verified",
               "packageArchitecture": "aarch64", "guestOsVersion": "11.1", "packageSeries": "11.0_2026Q3",
               "pythonVersion": "3.14.7", "packagesInInstallOrder": [
                   {"file": filename, "sizeBytes": 5, "sha512": hashlib.sha512(b"first").hexdigest()},
               ]}
    manifest = tmp_path / "receipt.json"
    manifest.write_bytes(json.dumps(receipt).encode())
    authority = Input(manifest, hashlib.sha256(manifest.read_bytes()).hexdigest())
    assert _pkgsrc_files(authority, "arm64") == {f"packages/{filename}": package}
    with pytest.raises(ValueError, match="for this CPU"):
        _pkgsrc_files(authority, "x64")
    package.write_bytes(b"other")
    with pytest.raises(ValueError, match="published SHA-512"):
        _pkgsrc_files(authority, "arm64")


def test_openbsd_sealed_media_uses_a_git_commit_and_separate_sha256_digests(tmp_path):
    disc = Input(tmp_path / "toolchain.iso", "a" * 64)
    receipt = {"schema": "emulebb.openbsd.toolchain-media/1", "status": "sealed",
               "platform": "openbsd-x64", "isoSha256": disc.digest, "inputsSha256": "b" * 64}
    _admit_toolchain_media(disc, receipt, "x64")
    build = dict(receipt, buildPackages=["py3-jsonschema.tgz"], sourceInputsSha256="c" * 64,
                 sourceBundleSha256="d" * 64, sourceSha="e" * 40, version="0.1.0")
    _admit_toolchain_media(disc, build, "x64")
    with pytest.raises(ValueError, match="source and bundle identities"):
        _admit_toolchain_media(disc, dict(build, sourceSha="e" * 64), "x64")


@pytest.mark.parametrize(("architecture", "mode", "maximum"), [
    ("arm64", "source", 1_200),
    ("arm64", "compile-probe", 20_100),
    ("x64", "source", 1_200),
    ("arm64", "toolchain", 1_200),
    ("arm64", "boot", 240),
])
def test_openbsd_first_boot_deadline_for_selected_mode(tmp_path, monkeypatch, architecture, mode, maximum):
    def stop_at_overlay(*args, **kwargs):
        raise OSError("overlay creation reached")

    monkeypatch.setattr(openbsd_installer.subprocess, "run", stop_at_overlay)
    image = Input(tmp_path / "disk", "a" * 64)
    receipt = {"sourceInputsSha256": "b" * 64} if mode in {"source", "compile-probe"} else {}
    toolchain = (image, receipt) if mode != "boot" else None
    probe = 3 if mode == "compile-probe" else None
    with pytest.raises(OSError, match="overlay creation reached"):
        openbsd_installer.boot_installed_disk(image, image, image, tmp_path, tmp_path,
                                             architecture=architecture, deadline_seconds=maximum,
                                             toolchain=toolchain, compile_probe=probe)
    with pytest.raises(ValueError, match="bounded OpenBSD first boot"):
        openbsd_installer.boot_installed_disk(image, image, image, tmp_path, tmp_path,
                                             architecture=architecture, deadline_seconds=maximum + 1,
                                             toolchain=toolchain, compile_probe=probe)


@pytest.fixture
def stable_openbsd_release(monkeypatch):
    for key, value in {
        "GITHUB_ACTIONS": "true", "GITHUB_EVENT_NAME": "workflow_dispatch", "RUNNER_ENVIRONMENT": "self-hosted",
        "GITHUB_REPOSITORY": "emulebb/emulebb-rust", "GITHUB_REF": "refs/heads/main", "GITHUB_SHA": "a" * 40,
        "GITHUB_WORKFLOW_REF": "emulebb/emulebb-rust/.github/workflows/release.yml@refs/heads/main",
    }.items():
        monkeypatch.setenv(key, value)


def _openbsd_rehearsal(tmp_path, monkeypatch, branch_ref="refs/heads/chore/stable-011", **overrides):
    source = "a" * 40
    event = tmp_path / "event.json"
    inputs = {"stable_rehearsal": "true", "platform_profile": "full", "ref": source}
    event.write_text(json.dumps({"inputs": {**inputs, **overrides}}), encoding="utf-8")
    monkeypatch.setenv("GITHUB_EVENT_PATH", str(event))
    monkeypatch.setenv("GITHUB_REF", branch_ref)
    monkeypatch.setenv("GITHUB_WORKFLOW_REF", f"emulebb/emulebb-rust/.github/workflows/release.yml@{branch_ref}")
    monkeypatch.setenv("EMULEBB_OPENBSD_ARM64_REHEARSAL", f"{branch_ref}@{source}")
    return event


@pytest.mark.parametrize("topic", ["chore/stable-011", "fix/issue-547", "feature/release_0.1.1"])
def test_openbsd_approved_rehearsal_source(tmp_path, monkeypatch, stable_openbsd_release, topic):
    _openbsd_rehearsal(tmp_path, monkeypatch, f"refs/heads/{topic}", publish_stable="", branch_diagnostic_version="")
    assert openbsd_installer._trusted_openbsd_release_source({"sourceSha": "a" * 40}) == "a" * 40


@pytest.mark.parametrize("ref", ["refs/tags/v0.1.1", "refs/pull/561/merge", "refs/heads/release/test",
                                 "refs/heads/fix/nested/test", "refs/heads/chore/a..b", "refs/heads/feature/"])
def test_openbsd_rehearsal_requires_topic_even_with_matching_pin(tmp_path, monkeypatch, stable_openbsd_release, ref):
    _openbsd_rehearsal(tmp_path, monkeypatch, ref)
    with pytest.raises(ValueError, match="exact protected"):
        openbsd_installer._trusted_openbsd_release_source({"sourceSha": "a" * 40})


@pytest.mark.parametrize(("key", "value"), [
    ("EMULEBB_OPENBSD_ARM64_REHEARSAL", None),
    ("EMULEBB_OPENBSD_ARM64_REHEARSAL", "refs/heads/chore/stable-011@" + "b" * 40),
    ("EMULEBB_OPENBSD_ARM64_REHEARSAL", "refs/heads/fix/stable-011@" + "a" * 40),
    ("GITHUB_WORKFLOW_REF", "emulebb/emulebb-rust/.github/workflows/release.yml@refs/heads/main"),
    ("GITHUB_WORKFLOW_REF", "emulebb/emulebb-rust/.github/workflows/nightly.yml@refs/heads/chore/stable-011"),
    ("GITHUB_REPOSITORY", "fork/emulebb-rust"), ("GITHUB_EVENT_NAME", "pull_request"),
    ("RUNNER_ENVIRONMENT", "github-hosted"), ("GITHUB_EVENT_PATH", None), ("GITHUB_ACTIONS", "false"),
])
def test_openbsd_rehearsal_requires_worker_approval(tmp_path, monkeypatch, stable_openbsd_release, key, value):
    _openbsd_rehearsal(tmp_path, monkeypatch)
    if value is None:
        monkeypatch.delenv(key)
    else:
        monkeypatch.setenv(key, value)
    with pytest.raises(ValueError, match="exact protected"):
        openbsd_installer._trusted_openbsd_release_source({"sourceSha": "a" * 40})


@pytest.mark.parametrize("inputs", [
    {"stable_rehearsal": "false"}, {"stable_rehearsal": True}, {"platform_profile": "core"},
    {"ref": "b" * 40}, {"publish_stable": "0.1.1"}, {"branch_diagnostic_version": "0.1.1"},
])
def test_openbsd_rehearsal_requires_exact_dispatch(tmp_path, monkeypatch, stable_openbsd_release, inputs):
    _openbsd_rehearsal(tmp_path, monkeypatch, **inputs)
    with pytest.raises(ValueError, match="exact protected"):
        openbsd_installer._trusted_openbsd_release_source({"sourceSha": "a" * 40})


def test_openbsd_rehearsal_rejects_stale_source_and_bad_event(tmp_path, monkeypatch, stable_openbsd_release):
    event = _openbsd_rehearsal(tmp_path, monkeypatch)
    with pytest.raises(ValueError, match="exact protected"):
        openbsd_installer._trusted_openbsd_release_source({"sourceSha": "b" * 40})
    event.write_bytes(b"{")
    with pytest.raises(ValueError, match="exact protected"):
        openbsd_installer._trusted_openbsd_release_source({"sourceSha": "a" * 40})


@pytest.mark.parametrize("case", ["stable", "rehearsal", "above-cap", "hosted", "topic", "other-caller", "schedule",
                                  "wrong-source", "development", "manifest-pin", "inventory-pin", "probe", "replay",
                                  "local", "x64", "missing-admission"])
def test_openbsd_trusted_release_budget_requires_an_exact_stable_source(tmp_path, monkeypatch, stable_openbsd_release, case):
    pytest.importorskip("pycdlib")
    from emule_test_harness.portable_cidata_media import _assemble

    if case == "rehearsal":
        _openbsd_rehearsal(tmp_path, monkeypatch)
    if case == "hosted":
        monkeypatch.setenv("RUNNER_ENVIRONMENT", "github-hosted")
    if case == "topic":
        monkeypatch.setenv("GITHUB_REF", "refs/heads/feature/test")
    if case == "other-caller":
        monkeypatch.setenv("GITHUB_WORKFLOW_REF", "emulebb/emulebb-rust/.github/workflows/nightly.yml@refs/heads/main")
    if case == "schedule":
        monkeypatch.setenv("GITHUB_EVENT_NAME", "schedule")
    source_manifest = tmp_path / "source-bundle.json"
    source_manifest.write_text(json.dumps({
        "schema": "emulebb.rust.bsd-source-bundle/1", "status": "passed", "sourceDirty": False,
        "channel": "development" if case == "development" else "stable", "version": "0.1.1",
        "source": {"emulebbRust": {"commit": "b" * 40 if case == "wrong-source" else "a" * 40}},
        "bundle": {"sha256": "c" * 64},
    }), encoding="utf-8")
    manifest_hash = hashlib.sha256(source_manifest.read_bytes()).hexdigest()
    inventory = tmp_path / "build-inputs.sha256"
    inventory.write_bytes(f"{'0' * 64 if case == 'manifest-pin' else manifest_hash}  source-bundle.json\n".encode())
    files = {path.name: path for path in (source_manifest, inventory)}
    hashes = {name: hashlib.sha256(path.read_bytes()).hexdigest() for name, path in files.items()}
    iso = tmp_path / "test.iso"
    _assemble(iso, "openbsd-arm64", files, hashes, volume="EMULEBSD")
    pin = Input(iso, hashlib.sha256(iso.read_bytes()).hexdigest())
    receipt = {"schema": "emulebb.openbsd.toolchain-media/1", "status": "sealed", "platform": "openbsd-arm64",
               "isoSha256": pin.digest, "inputsSha256": "d" * 64,
               "sourceInputsSha256": "0" * 64 if case == "inventory-pin" else hashes[inventory.name],
               "sourceBundleSha256": "c" * 64, "sourceSha": "a" * 40, "version": "0.1.1", "buildPackages": ["build-input"]}
    if case == "replay":
        receipt["replayPackage"] = {}
    def stop_at_overlay(*args, **kwargs):
        raise OSError("overlay creation reached")

    monkeypatch.setattr(openbsd_installer.subprocess, "run", stop_at_overlay)
    kwargs = dict(architecture="x64" if case == "x64" else "arm64", deadline_seconds=1_200 + (case == "above-cap"),
                  toolchain=(pin, receipt), compile_probe=3 if case == "probe" else None,
                  trusted_release_budget=case != "missing-admission",
                  local_compile_progress=case == "local")
    if case in ("stable", "rehearsal"):
        with pytest.raises(OSError, match="overlay creation reached"):
            openbsd_installer.boot_installed_disk(pin, pin, pin, tmp_path, tmp_path, **kwargs)
    else:
        with pytest.raises(ValueError, match="Trusted|Local compile progress|bounded OpenBSD first boot|Retained OpenBSD"):
            openbsd_installer.boot_installed_disk(pin, pin, pin, tmp_path, tmp_path, **kwargs)


def test_openbsd_media_releases_the_lease_when_its_iso_library_is_missing(tmp_path, monkeypatch, capsys):
    volume = tmp_path / "guest-volume"
    volume.mkdir()
    inputs = tmp_path / "inputs.json"
    inputs.write_bytes(b"{}")

    def missing_iso_library(*args, **kwargs):
        assert (volume / LEASE_NAME).is_dir()
        raise ModuleNotFoundError("No module named 'pycdlib'")

    monkeypatch.setattr(openbsd_toolchain_media, "configured_volume", lambda **kwargs: volume)
    monkeypatch.setattr(openbsd_toolchain_media, "get_workspace_output_root", lambda: tmp_path)
    monkeypatch.setattr(openbsd_toolchain_media, "seal_toolchain", missing_iso_library)
    monkeypatch.setattr(sys, "argv", [
        "openbsd_toolchain_media", "--inputs", str(inputs), hashlib.sha256(b"{}").hexdigest(),
        "--output", str(volume / "sealed.iso"), "--receipt", str(tmp_path / "receipt.json"),
    ])

    with pytest.raises(SystemExit) as failure:
        openbsd_toolchain_media.main()

    assert failure.value.code == 2
    assert "No module named 'pycdlib'" in capsys.readouterr().err
    assert not (volume / LEASE_NAME).exists()


@pytest.mark.parametrize(("probe_jobs", "package_cpus", "expected_cpus", "memory_mib"), [
    (None, None, 4, 10240), (3, None, 3, 10240), (4, None, 4, 10240), (None, 8, 8, 18432),
])
def test_openbsd_arm64_source_build_allocates_the_selected_cpus(tmp_path, monkeypatch, probe_jobs, package_cpus,
                                                              expected_cpus, memory_mib):
    def capture_guest(*args, **kwargs):
        assert kwargs["cpu_count"] == expected_cpus
        assert kwargs["memory_mib"] == memory_mib
        raise OSError("captured guest configuration")

    monkeypatch.setattr(openbsd_installer.os, "process_cpu_count", lambda: 8, raising=False)
    monkeypatch.setattr(openbsd_installer.subprocess, "run", lambda *args, **kwargs: None)
    monkeypatch.setattr(openbsd_installer, "_RETURN_BYTES", 512)
    monkeypatch.setattr(openbsd_installer, "_start_guest", capture_guest)
    image = Input(tmp_path / "disk", "a" * 64)
    toolchain = (image, {"sourceInputsSha256": "b" * 64})
    with pytest.raises(OSError, match="captured guest configuration"):
        openbsd_installer.boot_installed_disk(image, image, image, tmp_path, tmp_path, architecture="arm64",
                                             deadline_seconds=900, toolchain=toolchain, compile_probe=probe_jobs,
                                             package_cpus=package_cpus)


@pytest.mark.parametrize(("architecture", "probe", "error"), [
    ("x64", None, None), ("arm64", None, None), ("arm64", 4, "cargo"), ("arm64", None, "shell"),
])
def test_openbsd_native_build_owns_its_result_and_then_waits_for_shutdown(tmp_path, monkeypatch, architecture, probe, error):
    sent = []
    now = 0
    base = tmp_path / "base"
    base.write_bytes(b"immutable")
    pin = Input(base, hashlib.sha256(base.read_bytes()).hexdigest())
    receipt = {"sourceInputsSha256": "a" * 64, "inputsSha256": "b" * 64, "sourceBundleSha256": "c" * 64}
    arm = architecture == "arm64"
    host = b"aarch64" if arm else b"x86_64"
    system = b"OpenBSD 8.0 (GENERIC.MP) #1\nEMULEBB_OPENBSD_ONLINE_CPUS 4\nOpenBSD 8.0 arm64\n" if arm else b"OpenBSD 8.0 amd64\n"
    prompts = iter([b"boot>", b"single user", b"#", system + b"/dev/sd0a on / type ffs\n"])

    def wait(pattern, deadline, **_kwargs):
        nonlocal now
        if pattern in (openbsd_installer._TOOLCHAIN_RESULT, openbsd_installer._BUILD_RESULT):
            assert deadline == (900 if probe else None)
            if pattern is openbsd_installer._TOOLCHAIN_RESULT:
                return b"EMULEBB_OPENBSD_TOOLCHAIN_OK 1.98.1 " + host + b"-unknown-openbsd 3.14.7\n"
            assert b"|| { echo; echo EMULEBB_OPENBSD_BUILD_''FAILED shell; }" in sent[-1]
            assert not pattern.search(sent[-1].replace(b"\r", b"\n"))
            if error:
                stage = b"EMULEBB_OPENBSD_BUILD_FAILED cargo\n" if probe else b""
                return stage + b"EMULEBB_OPENBSD_BUILD_FAILED shell\n"
            now = 172_800
            return b"EMULEBB_OPENBSD_BUILD_OK " + b"1" * 64 + b" " + b"2" * 64 + b" 12 " + b"3" * 64 + b"\n"
        if now:
            assert deadline > now
            return b"The operating system has halted"
        assert deadline == 900
        return next(prompts)

    @contextmanager
    def guest(*_args, **_kwargs):
        yield SimpleNamespace(raw=b"", serial=SimpleNamespace(sendall=sent.append),
                              process=SimpleNamespace(wait=lambda **_: 0), wait_for_serial=wait)

    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)
    monkeypatch.setattr(openbsd_installer, "monotonic", lambda: now)
    monkeypatch.setattr(openbsd_installer, "_start_guest", guest)
    monkeypatch.setattr(openbsd_installer, "_read_native_return", lambda *_: {"status": "verified"})
    monkeypatch.setattr(openbsd_installer, "_RETURN_BYTES", 512)
    monkeypatch.setattr(openbsd_installer.subprocess, "run", lambda *_, **__: None)
    monkeypatch.setattr(openbsd_installer.subprocess, "check_output", lambda *_, **__: b'{"check-errors": 0}')
    options = dict(architecture=architecture, deadline_seconds=900, toolchain=(pin, receipt), compile_probe=probe)
    if error:
        with pytest.raises(RuntimeError, match=f"failed during {error}"):
            openbsd_installer.boot_installed_disk(pin, pin, pin, tmp_path, tmp_path, **options)
    else:
        result = openbsd_installer.boot_installed_disk(pin, pin, pin, tmp_path, tmp_path, **options)
        assert result["guestPowerDown"] and result["nativePackage"]["status"] == "verified"
    assert list(tmp_path.iterdir()) == [base]


def test_openbsd_prebuilt_replay_skips_source_build_on_isolated_guest(tmp_path, monkeypatch):
    import contextlib

    names = ("inputsSha256", "packageSha256", "nativeBuildReceiptSha256", "daemonSha256", "manifestSha256",
             "sourceBundleSha256", "sourceSha", "version")
    replay = dict(zip(names, ["a" * 64] * 6 + ["b" * 40, "0.1.1"]))
    base = tmp_path / "base"
    base.write_bytes(b"immutable base")
    pin = Input(base, hashlib.sha256(base.read_bytes()).hexdigest())
    receipt = {"schema": "emulebb.openbsd.toolchain-media/1", "status": "sealed", "platform": "openbsd-arm64",
               "isoSha256": pin.digest, "inputsSha256": "c" * 64, "replayPackage": replay}
    _admit_toolchain_media(pin, receipt, "arm64")
    with pytest.raises(ValueError, match="exact local ARM64"):
        _admit_toolchain_media(pin, dict(receipt, sourceSha="b" * 40), "arm64")

    sent = []
    states = iter([b"boot>", b"single user", b"#", b"OpenBSD 8.0 arm64\n/dev/sd0a on / type ffs\n",
                   b"EMULEBB_OPENBSD_TOOLCHAIN_OK 1.98.1 aarch64-unknown-openbsd 3.14.7\n",
                   b"EMULEBB_OPENBSD_REPLAY_OK 512 " + b"a" * 64 + b"\n", b"halted"])

    @contextlib.contextmanager
    def guest(*_args, **kwargs):
        assert kwargs["isolated_ethernet"] and kwargs["return_disk"].is_file()
        yield SimpleNamespace(raw=b"", serial=SimpleNamespace(sendall=sent.append),
                              process=SimpleNamespace(wait=lambda **_: 0), wait_for_serial=lambda *_, **__: next(states))

    def returned(_disk, _directory, media, build, size, digest, **options):
        assert media == {**replay, "platform": "openbsd-arm64"}
        assert (build, size, digest, options) == (replay, 512, "a" * 64, {"replay": replay})
        return {"sha256": replay["packageSha256"], "transferAndRestartVerified": True}

    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)
    monkeypatch.setattr(openbsd_installer, "_start_guest", guest)
    monkeypatch.setattr(openbsd_installer, "_read_native_return", returned)
    monkeypatch.setattr(openbsd_installer, "_RETURN_BYTES", 512)
    monkeypatch.setattr(openbsd_installer.subprocess, "run", lambda *_, **__: None)
    monkeypatch.setattr(openbsd_installer.subprocess, "check_output", lambda *_, **__: b'{"check-errors": 0}')
    result = openbsd_installer.boot_installed_disk(pin, pin, pin, tmp_path, tmp_path, architecture="arm64",
                                                 deadline_seconds=900, toolchain=(pin, receipt))
    assert result["guestPowerDown"] and result["nativePackageReplay"]["transferAndRestartVerified"]
    assert "nativeBuild" not in result and result["publicationEligible"] is False
    assert any(b"/replay.sh " in command for command in sent)
    assert all(b"/build.sh " not in command for command in sent)
    assert list(tmp_path.iterdir()) == [base]


def test_openbsd_replay_requires_transfer_bytes_and_durable_progress():
    payload = {"sizeBytes": 12 * 1024**2, "sha256": "a" * 64}
    progress = {"verifiedBytes": 9_728_000, "intent": "stopped", "state": "stopped"}
    transfer = {"jobId": "1", "payload": payload, "gracefulShutdowns": 3, "retainedCompletedJob": True,
                "publicDiscoveryDisabled": True, "sourceDiscovery": "ed2k-link-direct-source",
                "delivery": {"id": "1", "state": "completed", "sharedFileRegistered": True,
                             "deliveredPathWithinIncoming": True, "completedBytes": payload["sizeBytes"],
                             "deliveredSha256": payload["sha256"]},
                "partialRestart": {"before": progress, "after": progress.copy(), "sameProfile": True,
                                   "sameBinary": True, "startRequested": True, "downloadLimitRestored": True}}
    openbsd_installer._verify_replay_transfer({"localDownload": transfer})
    for fault in ({}, {**transfer, "delivery": dict(transfer["delivery"], deliveredSha256="b" * 64)},
                  {**transfer, "partialRestart": dict(transfer["partialRestart"], after=dict(progress, verifiedBytes=0))}):
        with pytest.raises(ValueError, match="same-profile restart"):
            openbsd_installer._verify_replay_transfer({"localDownload": fault})


def test_openbsd_arm64_rejects_a_package_cpu_override_above_host_capacity(tmp_path, monkeypatch):
    monkeypatch.setattr(openbsd_installer.os, "process_cpu_count", lambda: 4, raising=False)
    image = Input(tmp_path / "disk", "a" * 64)
    toolchain = (image, {"sourceInputsSha256": "b" * 64})
    with pytest.raises(ValueError, match="available host CPUs"):
        openbsd_installer.boot_installed_disk(image, image, image, tmp_path, tmp_path, architecture="arm64",
                                             deadline_seconds=20_100, toolchain=toolchain, package_cpus=8)


@pytest.mark.parametrize(("mode", "message"), [
    ("hosted", "local full"), ("x64", "local full"), ("probe", "local full"),
    ("no-source", "local full"), ("no-lease", "mechanical volume lease"),
])
def test_openbsd_local_progress_requires_a_full_leased_local_arm64_build(tmp_path, monkeypatch, mode, message):
    monkeypatch.setenv("GITHUB_ACTIONS", "true" if mode == "hosted" else "false")
    monkeypatch.setattr(openbsd_installer, "configured_volume", lambda **kwargs: tmp_path)
    image = Input(tmp_path / "disk", "a" * 64)
    toolchain = (image, {} if mode == "no-source" else {"sourceInputsSha256": "b" * 64})
    with pytest.raises(ValueError, match=message):
        openbsd_installer.boot_installed_disk(
            image, image, image, tmp_path, tmp_path, deadline_seconds=180, toolchain=toolchain,
            architecture="x64" if mode == "x64" else "arm64",
            compile_probe=3 if mode == "probe" else None, local_compile_progress=True,
        )


@pytest.mark.parametrize("mode", ["cpu", "artifact", "zero", "malformed", "no-stage", "closed", "probe",
                                  "stale", "repeated", "new-artifact", "old-log", "package", "exited"])
def test_openbsd_serial_waits_for_native_result_without_a_compiler_clock(monkeypatch, mode):
    samples = {"cpu": b"0 4 1 1", "artifact": b"1 4 0 0", "zero": b"0 4 0 0", "malformed": b"1 4 1 2",
               "stale": b"1 4 0 0", "repeated": b"1 4 0 0", "new-artifact": b"1 4 0 0",
               "old-log": b"1 900 0 0"}
    marker = b"" if mode == "no-stage" else b"EMULEBB_OPENBSD_BUILD_STARTED\n"
    if mode == "package":
        marker += b"EMULEBB_OPENBSD_COMPILE_OK " + b"1" * 64 + b" " + b"2" * 64 + b"\n"
    proof = b"EMULEBB_OPENBSD_BUILD_OK " + b"1" * 64 + b" " + b"2" * 64 + b" 12 " + b"3" * 64 + b"\n"
    records = [(1, marker + b"EMULEBB_BSD_CARGO_"),
               (2, b"SAMPLE " + samples.get(mode, samples["cpu"]) + b"\r\n")]
    if mode in {"repeated", "new-artifact"}:
        count = b"1" if mode == "repeated" else b"2"
        records.append((300, b"EMULEBB_BSD_CARGO_SAMPLE " + count + b" 4 0 0\n"))
    # Large time jumps exercise long/silent compiles without sleeping. Observations
    # can describe progress, but lack of rustc samples cannot rule out linking.
    timeout = 172_800
    events = iter([*records, (timeout, None), (timeout + 1, b"" if mode == "closed" else proof)])
    now = 0

    def receive(_):
        nonlocal now
        now, chunk = next(events)
        if chunk is None:
            raise TimeoutError()
        return chunk

    console = object.__new__(openbsd_installer.InstallerConsole)
    console.raw = bytearray()
    console.transcript = BytesIO()
    console.process = SimpleNamespace(poll=lambda: 1 if mode == "exited" else None)
    console.serial = SimpleNamespace(settimeout=lambda _: None, recv=receive)
    monkeypatch.setattr(openbsd_installer, "monotonic", lambda: now)
    observe = openbsd_installer._NativeStageObserver("OpenBSD", at_line_start=True)

    def wait():
        return console.wait_for_serial(
            openbsd_installer._BUILD_RESULT, timeout - 1 if mode in {"probe", "package", "no-stage"} else None,
            observe=observe,
        )

    if mode == "exited":
        with pytest.raises(RuntimeError, match="guest exited"):
            wait()
    elif mode not in {"closed", "probe", "package", "no-stage"}:
        assert openbsd_installer._BUILD_RESULT.search(wait())
        assert now == timeout + 1
    elif mode == "closed":
        with pytest.raises(RuntimeError, match="serial connection closed"):
            wait()
    else:
        with pytest.raises(TimeoutError) as failure:
            wait()
        expected = "Timed out waiting for the OpenBSD native build result"
        if mode != "no-stage":
            stage = "package" if mode == "package" else "compile"
            expected += f" (last observed stage: {stage})"
        assert str(failure.value) == expected


@pytest.mark.parametrize("prompt", [b"ddb{0}> ", b"db{12}>", b"db> "])
@pytest.mark.parametrize("buffered", [True, False])
def test_native_wait_detects_a_guest_stopped_in_the_kernel_debugger(prompt, buffered):
    console = object.__new__(openbsd_installer.InstallerConsole)
    panic = b"\r\npanic: private guest diagnostic\r\nStopped at db_enter\r\n"
    console.raw = bytearray(panic + prompt if buffered else panic[:5])
    chunks = iter([panic[5:] + prompt[:1], prompt[1:]])
    console.serial = SimpleNamespace(settimeout=lambda _: None, recv=lambda _: next(chunks))
    console.transcript = BytesIO()
    with pytest.raises(RuntimeError, match="^BSD guest entered the kernel debugger after a panic$"):
        console.wait_for_serial(openbsd_installer._BUILD_RESULT, None)


@pytest.mark.parametrize("noise", [b"panic: from compiler test\n", b"db> \n", b"ddb{0}> \n"])
def test_native_wait_ignores_old_debugger_output_and_isolated_messages(noise):
    console = object.__new__(openbsd_installer.InstallerConsole)
    previous = b"panic: earlier input\r\nddb{0}> \r\n"
    result = b"EMULEBB_OPENBSD_BUILD_FAILED compile\n"
    console.raw = bytearray(previous + noise + result)
    assert console.wait_for_serial(openbsd_installer._BUILD_RESULT, None, after=len(previous)).endswith(result)


def test_openbsd_serial_deadline_without_observer_distinguishes_build_from_installer():
    console = object.__new__(openbsd_installer.InstallerConsole)
    console.raw = bytearray(b"private serial text\n")
    with pytest.raises(TimeoutError, match="^Timed out waiting for the OpenBSD native build result$"):
        console.wait_for_serial(openbsd_installer._BUILD_RESULT, 0)
    with pytest.raises(TimeoutError, match="^OpenBSD installer did not present the expected serial prompt$"):
        console.wait_for_serial(openbsd_installer._MENU, 0)


@pytest.mark.parametrize("upgrade", [False, True])
def test_bsd_upgrade_network_has_no_host_uplink(tmp_path, monkeypatch, upgrade):
    def capture_command(command, **kwargs):
        devices = [command[index + 1] for index, option in enumerate(command) if option == "-device"]
        backends = [command[index + 1] for index, option in enumerate(command) if option == "-netdev"]
        assert "-net" not in command
        if upgrade:
            assert "-nic" not in command
            assert backends == ["hubport,id=bsd-fixture,hubid=0"]
            assert devices == ["e1000,netdev=bsd-fixture"]
        else:
            assert command[command.index("-nic") + 1] == "none"
            assert backends == devices == []
        raise OSError("captured guest configuration")

    monkeypatch.setattr(openbsd_installer.subprocess, "Popen", capture_command)
    qemu = Input(tmp_path / "qemu", "a" * 64)
    with pytest.raises(OSError, match="captured guest configuration"):
        with openbsd_installer._start_guest(qemu, tmp_path, iso=None, disk=None,
                                           accelerator="tcg", isolated_ethernet=upgrade):
            pytest.fail("guest process was not intercepted")


@pytest.mark.parametrize("diagnostic", [
    b"buildscript aws-lc-sys exit 1",
    b"buildscript aws-lc-sys signal sigkill",
    b"native aws-lc-sys aarch64.S 30",
    b"native aws-lc-sys aarch64.S 21 missing-include",
    b"native aws-lc-sys aarch64.S 24 directive",
])
def test_guest_receipt_admits_bounded_build_script_failures(diagnostic):
    marker = b"EMULEBB_BSD_NATIVE_DIAGNOSTIC " + diagnostic
    assert openbsd_installer._BUILD_DIAGNOSTIC.search(marker + b"\n")[1] == diagnostic
    assert openbsd_installer._BUILD_DIAGNOSTIC.search(marker + b" /private/path\n") is None
    scripts = Path(__file__).resolve().parents[2] / "scripts"
    for system in ("openbsd", "netbsd", "dragonfly"):
        lines = (scripts / f"{system}-build-guest.sh").read_bytes().splitlines()
        pattern, = (
            line.split(b"'", 2)[1] for line in lines
            if line.lstrip().startswith(b"grep -E '^EMULEBB_BSD_NATIVE_DIAGNOSTIC (cargo")
        )
        assert re.fullmatch(pattern, marker), system
        assert re.fullmatch(pattern, marker + b" /private/path") is None, system


def test_openbsd_failure_receipt_keeps_sanitized_compiler_workers(tmp_path):
    markers = (
        b"EMULEBB_BSD_CARGO_WORKER rustc emulebb_rest R 10:34.20\n"
        b"EMULEBB_BSD_CARGO_WORKER clang++ unknown S 0:03.91\n"
        b"EMULEBB_BSD_CARGO_WORKER rustc /private/argv R 10:34.20\n"
    )
    (tmp_path / "serial.log").write_bytes(markers)
    openbsd_installer._record_failure(tmp_path, RuntimeError("cargo timed out"))
    report = json.loads((tmp_path / "failure.json").read_text(encoding="utf-8"))
    assert report["knownStages"]["cargoTimeoutWorkers"] == [
        {"tool": "rustc", "crate": "emulebb_rest", "state": "R", "cpuTime": "10:34.20"},
        {"tool": "clang++", "crate": "unknown", "state": "S", "cpuTime": "0:03.91"},
    ]


def test_netbsd_prompt_allowance_is_independent_of_the_compiler(monkeypatch):
    from emule_test_harness.netbsd_guest_boot import _probe_deadline_limit

    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)
    assert _probe_deadline_limit(with_scratch=True) == 900
    assert _probe_deadline_limit(with_scratch=False) == 240
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    assert _probe_deadline_limit(with_scratch=False) == 900


def test_openbsd_cargo_progress_rejects_trailing_paths():
    marker = b"EMULEBB_BSD_CARGO_PROGRESS 125 603 aws-lc-sys"
    assert openbsd_installer._cargo_progress(marker + b"\r\n") == {
        "compilerArtifactEvents": 125, "secondsSinceOutput": 603, "lastStartedCrate": "aws-lc-sys",
    }
    assert openbsd_installer._cargo_progress(marker + b" /private/target\r\n") is None


@pytest.mark.parametrize("accelerator,cpu", [("kvm", "host"), ("tcg", "cortex-a72")])
def test_arm_guest_cpu_matches_the_selected_accelerator(tmp_path, monkeypatch, accelerator, cpu):
    def capture_command(command, **kwargs):
        assert command[command.index("-cpu") + 1] == cpu
        raise OSError("captured ARM guest configuration")

    monkeypatch.setattr(openbsd_installer.subprocess, "Popen", capture_command)
    qemu = Input(tmp_path / "qemu", "a" * 64)
    firmware = (Input(tmp_path / "firmware", "b" * 64), tmp_path / "vars")
    with pytest.raises(OSError, match="captured ARM guest configuration"):
        with openbsd_installer._start_guest(qemu, tmp_path, iso=None, disk=None,
                                           accelerator=accelerator, firmware=firmware):
            pytest.fail("guest process was not intercepted")


def test_netbsd_serial_deadline_retains_the_guest_stage():
    console = object.__new__(openbsd_installer.InstallerConsole)
    console.raw = bytearray(b"EMULEBB_NETBSD_SHELL_READY\r\n")
    assert _wait_for_guest_stage(console, _SHELL_READY, 0, "root-ready") == bytes(console.raw)
    with pytest.raises(RuntimeError, match="NetBSD guest did not reach the root-ready stage") as failure:
        _wait_for_guest_stage(console, _SHELL_READY, 0, "root-ready", after=len(console.raw))
    assert isinstance(failure.value.__cause__, TimeoutError)


@pytest.mark.parametrize("initial_serial", [None, b"UEFI booting\r\n", b"\x1b[0m"])
def test_netbsd_arm64_kvm_falls_back_only_on_an_empty_serial_stream(tmp_path, monkeypatch, initial_serial):
    class Serial:
        now = 0.0

        def __init__(self, entries):
            self.entries = list(entries)

        def settimeout(self, seconds):
            self.timeout = seconds

        def recv(self, _size):
            deadline = self.now + self.timeout
            if self.entries and self.entries[0][0] <= deadline:
                self.now, chunk = self.entries.pop(0)
                return chunk
            self.now = deadline
            raise TimeoutError

    serial = Serial([(90, initial_serial), (240, b"\r\nlogin: ")] if initial_serial else [])

    def clock():
        return serial.now

    monkeypatch.setattr(netbsd_guest_boot, "monotonic", clock)
    monkeypatch.setattr(openbsd_installer, "monotonic", clock)
    console = object.__new__(openbsd_installer.InstallerConsole)
    console.raw = bytearray()
    console.serial = serial
    deadline = netbsd_guest_boot._probe_deadline_limit(with_scratch=True)
    with (tmp_path / "serial.log").open("wb") as console.transcript:
        if initial_serial:
            trace = netbsd_guest_boot._wait_for_arm64_kvm_login(console, deadline)
            assert netbsd_guest_boot._LOGIN.search(trace)
            assert serial.now == 240
            return
        with pytest.raises(RuntimeError, match="did not reach the kvm-serial-start stage") as failure:
            netbsd_guest_boot._wait_for_arm64_kvm_login(console, deadline)

    assert isinstance(failure.value.__cause__, TimeoutError)
    assert serial.now == 180
    netbsd_guest_boot._record_failure(tmp_path, failure.value)
    receipt = json.loads((tmp_path / "failure.json").read_bytes())
    assert receipt["status"] == "failed" and receipt["nativeRoot"] is False
    assert receipt["serialSha256"] == hashlib.sha256(b"").hexdigest()
    assert receipt["failedGuestStage"] == "kvm-serial-start"


def test_netbsd_bios_choice_waits_for_paused_menu_and_submits_line():
    class Console:
        def __init__(self):
            self.serial = self
            self.prompts = iter((b"1. Boot normally\n", b"Option: [1]:", b">"))
            self.keys = []

        def wait_for_loader(self, deadline, pattern):
            assert pattern.search(next(self.prompts))

        def loader_keyboard(self, keys):
            self.keys.append(keys)

        def wait_for_serial(self, pattern, deadline, *, after):
            assert self.keys == [" ", "3\n", "consdev com0\n"]
            assert pattern.search(b">")

        def sendall(self, command):
            self.keys.append(command)

    console = Console()
    _handoff_x64_console(console, 120)
    assert console.keys[-1] == b"boot\r"


@pytest.mark.parametrize(("family", "mode", "extension", "prefix"), [
    ("openbsd", "w:gz", ".tgz", ""),
    ("netbsd", "w:xz", ".tgz", ""),
    ("dragonfly", "w:xz", ".pkg", "/usr/local/"),
])
def test_bsd_native_package_return_binds_compiler_payload(tmp_path, family, mode, extension, prefix):
    def pack(items, mode):
        result = BytesIO()
        with tarfile.open(fileobj=result, mode=mode) as archive:
            for name, data in items.items():
                entry = tarfile.TarInfo(name)
                entry.size = len(data)
                archive.addfile(entry, BytesIO(data))
        return result.getvalue()

    def sha(data):
        return hashlib.sha256(data).hexdigest()

    platform = f"{family}-x64"
    version = "0.1.0"
    source_sha = "a" * 40
    bundle_digest = "b" * 64
    name = f"emulebb-rust-v{version}-{platform}{extension}"
    daemon = "libexec/emulebb-rust/emulebb-rust"
    binary = b"native daemon"
    package = pack({prefix + daemon: binary}, mode)
    identity = {"platform": platform, "version": version, "channel": "stable",
                "source": {"emulebbRust": {"commit": source_sha}}}
    native = json.dumps(dict(identity, schema=f"emulebb.rust.{family}-native-build/1", status="passed",
                             sourceBundleSha256=bundle_digest)).encode()
    manifest = json.dumps(dict(identity, schema=f"emulebb.rust.{family}-native-package/1", asset=name,
                               sha256=sha(package), buildReceiptSha256=sha(native), files={daemon: sha(binary)})).encode()
    runtime = {"status": "passed", "appBuild": "release", "appVersion": version, "appChannel": "stable",
               "appPlatform": "x64", "appSourceRevision": source_sha, "profile": "fresh-local-only",
               "restStatus": True, "unauthenticatedStatus": 401, "gracefulShutdown": True, "webuiAssets": 2}
    members = {name: package, name + ".manifest.json": manifest, "native-build.json": native,
               "native-runtime.json": json.dumps(runtime).encode()}
    payload = pack(members, "w:")
    disk = tmp_path / "return.raw"
    with disk.open("wb") as stream:
        stream.write(payload)
        stream.truncate(_RETURN_BYTES)
    output = tmp_path / "report"
    output.mkdir()
    media = {"platform": platform, "version": version, "sourceSha": source_sha, "sourceBundleSha256": bundle_digest}
    build = {"nativeBuildReceiptSha256": sha(native), "daemonSha256": sha(binary)}
    with pytest.raises(ValueError, match="daemon differs"):
        _read_native_return(disk, output, media, dict(build, daemonSha256="c" * 64), len(payload), sha(payload), family=family)
    mismatched = pack({**members, "native-runtime.json": json.dumps(dict(runtime, appSourceRevision="c" * 40)).encode()},
                      "w:")
    with disk.open("r+b") as stream:
        stream.write(mismatched)
    with pytest.raises(ValueError, match="authenticated runtime"):
        _read_native_return(disk, output, media, build, len(mismatched), sha(mismatched), family=family)
    with disk.open("r+b") as stream:
        stream.write(payload)
    assert list(output.iterdir()) == []
    returned = _read_native_return(disk, output, media, build, len(payload), sha(payload), family=family)
    assert returned["sha256"] == sha(package)
    assert returned["nativeRuntimeSha256"] == sha(members["native-runtime.json"])
    assert (output / name).read_bytes() == package

    baseline = {"sourceSha": "d" * 40, "packageSha256": "e" * 64}
    earlier = {"sourceRevision": baseline["sourceSha"], "assetSha256": baseline["packageSha256"], "schema": 147}
    upgrade = {
        "schema": "emulebb.rust.bsd-native-profile-upgrade/1", "platform": platform, "status": "passed",
        "sourceSha": source_sha, "candidatePackageSha256": sha(package), "packageReplaceCount": 4,
        "upgrade": {"baseline": earlier, **{flag: True for flag in (
            "sameProfile", "backupBeforeMigration", "manualRestore", "bootstrapBytesPreserved",
            "savedOverridesPreserved", "gracefulShutdown",
        )}},
    }
    upgrade_data = json.dumps(upgrade).encode()
    replacement = pack({**members, "native-upgrade.json": upgrade_data}, "w:")
    with disk.open("r+b") as stream:
        stream.write(replacement)
    upgrade_output = tmp_path / "upgrade-report"
    upgrade_output.mkdir()
    with pytest.raises(ValueError, match="unexpected members"):
        _read_native_return(disk, upgrade_output, media, build, len(replacement), sha(replacement), family=family)
    with pytest.raises(ValueError, match="sealed baseline"):
        rejected = {**media, "upgradeBaseline": dict(baseline, sourceSha="f" * 40)}
        _read_native_return(disk, upgrade_output, rejected, build, len(replacement), sha(replacement), family=family)
    accepted = {**media, "upgradeBaseline": baseline}
    returned = _read_native_return(disk, upgrade_output, accepted, build, len(replacement), sha(replacement), family=family)
    assert returned["nativeUpgradeSha256"] == sha(upgrade_data)


def test_official_checksum_uses_exact_filename():
    iso = "dfly-x86_64-6.4.2_REL.iso"
    pin = "a" * 32
    checksum = f"{pin.upper()}  {iso}\n{'b' * 32}  {iso}.bz2\n".encode()
    assert media._expected_digest(checksum, iso, "md5") == pin
    with pytest.raises(RuntimeError, match="one exact record"):
        media._expected_digest(checksum * 2, iso, "md5")


@pytest.mark.parametrize(("target", "directory", "asset"), [
    ("netbsd-x64", "images", "NetBSD-11.1-amd64.iso"),
    ("netbsd-arm64", "images", "NetBSD-11.1-evbarm-aarch64.iso"),
    ("netbsd-x64-boot", "images", "NetBSD-11.1-amd64-live.img.gz"),
    ("netbsd-arm64-boot", "evbarm-aarch64/binary/gzimg", "arm64.img.gz"),
])
def test_netbsd_media_and_checksum_use_the_official_cdn(tmp_path, monkeypatch, target, directory, asset):
    base = f"https://cdn.netbsd.org/pub/NetBSD/NetBSD-11.1/{directory}"
    data = b"synthetic NetBSD media"
    digest = hashlib.sha512(data).hexdigest()
    responses = {
        f"{base}/SHA512": f"SHA512 ({asset}) = {digest}\n".encode(),
        f"{base}/{asset}": data,
    }
    monkeypatch.setattr(media, "_open_https", lambda url: BytesIO(responses[url]))

    report = media.admit_media(target, tmp_path)

    assert report["source"] == f"{base}/{asset}"
    assert report["checksumSource"] == f"{base}/SHA512"
    assert report["checksumAlgorithm"] == "sha512"
    assert report["checksum"] == digest
    assert report["bytes"] == len(data)


def test_native_upgrade_failure_keeps_only_the_latest_completed_known_marker():
    trace = (
        b"EMULEBB_BSD_RUNTIME_UPGRADE_STEP candidate-source\r\n"
        b"EMULEBB_BSD_RUNTIME_UPGRADE_STEP rollback-sqlite\r\n"
        b"EMULEBB_BSD_RUNTIME_UPGRADE_STEP private-path\r\n"
        b"EMULEBB_BSD_RUNTIME_UPGRADE_STEP candidate-resume"
    )
    assert openbsd_installer._last_upgrade_stage(trace) == "rollback-sqlite"
    package_trace = b"EMULEBB_BSD_RUNTIME_UPGRADE_STEP package-manager-check\r\n"
    assert openbsd_installer._last_upgrade_stage(package_trace) == "package-manager-check"
    failure_trace = (
        b"EMULEBB_BSD_RUNTIME_UPGRADE_FAILURE http-500-ed2k-listener-bind\r\n"
        b"EMULEBB_BSD_RUNTIME_UPGRADE_FAILURE private-path\r\n"
        b"EMULEBB_BSD_RUNTIME_UPGRADE_FAILURE http-500-private-path\r\n"
        b"EMULEBB_BSD_RUNTIME_UPGRADE_FAILURE deadline"
    )
    assert openbsd_installer._last_upgrade_failure(failure_trace) == "http-500-ed2k-listener-bind"
    assert openbsd_installer._last_upgrade_stage(b"EMULEBB_BSD_RUNTIME_UPGRADE_STEP p2p-route\r\n") == "p2p-route"


def test_native_upgrade_reports_route_unavailability_without_the_error_body():
    from emule_test_harness.bsd_native_upgrade import _failure_reason
    from emule_test_harness.rust_local_ed2k import RustRestFailure

    error = RustRestFailure("connect failed", status=400, detail=json.dumps({
        "error": {"code": "INVALID_ARGUMENT", "message": "P2P has no admitted local route"},
    }))
    reason = _failure_reason(error)
    assert reason == "http-400-p2p-route-unavailable"
    assert openbsd_installer._last_upgrade_failure(
        f"EMULEBB_BSD_RUNTIME_UPGRADE_FAILURE {reason}\r\n".encode()
    ) == reason


@pytest.mark.parametrize("matching", [True, False])
def test_media_only_becomes_reusable_after_checksum_and_under_lease(tmp_path, monkeypatch, matching):
    data = b"synthetic ISO"
    expected = hashlib.sha256(data if matching else b"other").hexdigest()
    target = "openbsd-arm64"
    _, file, index, _ = media._MEDIA[target]

    def open_https(url):
        if url.endswith(index):
            return BytesIO(f"SHA256 ({file}) = {expected}\n".encode())
        assert (tmp_path / LEASE_NAME).is_dir()
        return BytesIO(data)

    monkeypatch.setattr(media, "_open_https", open_https)
    with mechanical_volume_lease(tmp_path):
        with pytest.raises(RuntimeError, match="already leased"):
            media.admit_media(target, tmp_path)

    stored = tmp_path / "bsd-release-media" / target / file
    if matching:
        report = media.admit_media(target, tmp_path)
        assert report["sha256"] == expected and stored.read_bytes() == data
        assert media.admit_media(target, tmp_path) == report
    else:
        with pytest.raises(RuntimeError, match="failed the official checksum"):
            media.admit_media(target, tmp_path)
        assert not stored.exists()
    assert not (tmp_path / LEASE_NAME).exists()


def test_netbsd_waits_for_root_prompt_after_partial_banner():
    banner = b"Welcome to NetBSD!\r\nNetBSD 11.1 (GENERIC64) #"
    assert _ROOT_LOGIN.search(banner) is None
    assert _ROOT_LOGIN.search(banner + b"0: build date\r\narm64#") is None
    assert _ROOT_LOGIN.search(banner + b"0: build date\r\narm64# ")
    assert _ROOT_LOGIN.search(b"\r\nnetbsd# ")
    assert _ROOT_LOGIN.search(b"\r\nPassword: ")
    assert _SHELL_READY.search(b"arm64# echo EMULEBB_NETBSD_SHELL_READY\r\n") is None
    assert _SHELL_READY.search(b"\r\nEMULEBB_NETBSD_SHELL_READY\r\n")
    base = b"\r\nEMULEBB_NETBSD_BASE_OK aarch64 "
    assert _BASE_STATUS.search(base + b"752") is None
    assert _BASE_STATUS.search(base + b"752\r\n")[2] == b"752"
    assert _BASE_STATUS.search(base + b"-32\r\n")[2] == b"-32"
    assert _BASE_STATUS.search(base + b"unavailable\r\n")[2] == b"unavailable"


def test_netbsd_base_readback_retries_an_unanswered_probe_once(monkeypatch):
    commands = []
    status = b"\r\nEMULEBB_NETBSD_BASE_OK aarch64 -32\r\n"
    replies = iter((TimeoutError(), b"\r\narm64# ", status, status + b"arm64# "))

    def read(pattern, deadline, *, after):
        response = next(replies)
        if isinstance(response, TimeoutError):
            raise response
        assert pattern.search(response)
        return response

    console = SimpleNamespace(raw=b"", serial=SimpleNamespace(sendall=commands.append), wait_for_serial=read)
    monkeypatch.setattr(netbsd_guest_boot, "monotonic", lambda: 0)
    assert netbsd_guest_boot._probe_native_base(console, 90, "aarch64")["rootAvailableKiB"] == -32
    assert commands[0] == commands[2] and commands[1] == b"\x03"
    assert len(commands[0]) <= 255


@pytest.mark.parametrize("prompt_arrives", [True, False])
def test_netbsd_base_handoff_requires_prompt_after_the_result_without_resending(monkeypatch, prompt_arrives):
    commands = []
    boot = b"NetBSD 11.1 (GENERIC64) #0\r\narm64# "
    result = b"\r\nEMULEBB_NETBSD_BASE_OK aarch64 9012\r\n"
    console = SimpleNamespace(raw=bytearray(boot), serial=SimpleNamespace(sendall=commands.append))

    def read(pattern, deadline, *, after):
        assert after == len(boot)
        assert len(commands) == 1
        if bytes(console.raw) == boot:
            console.raw.extend(result)
            assert pattern.search(console.raw[after:])
        else:
            assert not pattern.search(console.raw[after:])
            console.raw.extend(b"arm64#")
            assert not pattern.search(console.raw[after:])
            if not prompt_arrives:
                raise TimeoutError()
            console.raw.extend(b" ")
            assert pattern.search(console.raw[after:])
        return bytes(console.raw)

    console.wait_for_serial = read
    monkeypatch.setattr(netbsd_guest_boot, "monotonic", lambda: 0)
    if prompt_arrives:
        assert netbsd_guest_boot._probe_native_base(console, 90, "aarch64")["rootAvailableKiB"] == 9012
    else:
        with pytest.raises(RuntimeError, match="base-return-prompt"):
            netbsd_guest_boot._probe_native_base(console, 90, "aarch64")
    assert len(commands) == 1


@pytest.mark.parametrize("stopped_stage", [None, "ready", "partition", "wedge", "format", "mount", "readback", "capacity"])
def test_netbsd_scratch_routes_short_commands_only_after_fresh_root_prompt(monkeypatch, stopped_stage):
    subject = netbsd_guest_boot
    before = 500
    deadline = 1000
    replies = [
        ("partition", b"BSD_GPT_OK", "gpt create ld12", before + 120),
        ("wedge", b"BSD_WEDGE_OK dk22", "dkctl ld12 listwedges", before + 90),
        ("format", b"NBSD_OK format", "newfs -O 2 /dev/rdk22", deadline),
        ("mount", b"NBSD_OK mount", "mount /dev/dk22 /mnt", before + 90),
        ("readback", b"NBSD_OK readback", 'test "$(cat /mnt/scratch-probe)" = emulebb', before + 90),
        ("capacity", b"EMULEBB_NETBSD_SCRATCH_OK 30000000", "d=$(df -Pk /mnt) &&", before + 90),
    ]
    sent = []
    console = SimpleNamespace(raw=bytearray(b"netbsd# "), serial=SimpleNamespace(sendall=sent.append))
    pending = iter(replies)

    def wait_for_serial(pattern, stage_deadline, *, after):
        if len(sent) == 1:
            assert stage_deadline == before + 30
            assert sent[0] == b"set +o emacs && PS1='NBSD-SCRATCH# ' && printf '\\nNBSD_%s\\n' READY\r"
            console.raw.extend(b"\r\nNBSD_READY\r\n")
            assert pattern.search(console.raw[after:]) is None
            if stopped_stage == "ready":
                raise TimeoutError()
            console.raw.extend(b"NBSD-SCRATCH# ")
            assert pattern.search(console.raw[after:])
            return bytes(console.raw)
        stage, output, command, expected_deadline = next(pending)
        assert stage_deadline == expected_deadline
        assert after == len(console.raw)
        line = sent[-1]
        assert command.encode() in line and len(line) <= 255
        assert line.startswith(f"printf '\\nNBSD_%s\\n' 'BEGIN {stage}';".encode())
        # Old prompts and echoed commands cannot satisfy the fresh marker + prompt check.
        assert pattern.search(console.raw) is None
        console.raw.extend(b"\r\nnetbsd# " + line + b"\r\n")
        assert pattern.search(console.raw[after:]) is None
        console.raw.extend(f"NBSD_BEGIN {stage}\r\n".encode())
        if stopped_stage != stage:
            console.raw.extend(output + b"\r\n")
        console.raw.extend(b"NBSD-SCRATCH#")
        assert pattern.search(console.raw[after:]) is None
        console.raw.extend(b" ")
        assert pattern.search(console.raw[after:])
        return bytes(console.raw)

    monkeypatch.setattr(subject, "monotonic", lambda: before)
    console.wait_for_serial = wait_for_serial
    if stopped_stage is None:
        assert subject._prepare_guest_scratch(console, "ld12", deadline, 32 * 1024**3) == {
            "capacityBytes": 32 * 1024**3, "availableKiB": 30_000_000, "filesystem": "ffs",
        }
        assert len(sent) == len(replies) + 1
    elif stopped_stage == "ready":
        with pytest.raises(RuntimeError, match="scratch-shell-ready"):
            subject._prepare_guest_scratch(console, "ld12", deadline, 32 * 1024**3)
        assert len(sent) == 1
    else:
        with pytest.raises(RuntimeError, match="partition|owned disk wedge|scratch-(format|mount|readback)|writable capacity"):
            subject._prepare_guest_scratch(console, "ld12", deadline, 32 * 1024**3)
        assert len(sent) == [stage for stage, *_ in replies].index(stopped_stage) + 2


@pytest.mark.parametrize("flags", [
    ["--architecture", "x64"], ["--accelerator", "kvm"], ["--rust-input-dir", "."],
    ["--builder", "fixture", "fixture"], ["--pkgsrc", "fixture", "fixture"],
])
def test_netbsd_build_scratch_only_rejects_other_cpu_acceleration_and_compiler_inputs(monkeypatch, capsys, flags):
    monkeypatch.setattr(sys, "argv", ["netbsd_guest_boot", "--probe-build-scratch-only",
        "--qemu", "fixture", "fixture", "--qemu-img", "fixture", "fixture",
        "--media", "fixture", "fixture", "--report-dir", "fixture", *flags])
    with pytest.raises(SystemExit):
        netbsd_guest_boot.main()
    assert "requires NetBSD ARM64 TCG without compiler or source inputs" in capsys.readouterr().err


@pytest.mark.parametrize(("toolchain", "flags"), [
    ([], []),
    (["--rust-input-dir", "."], []),
    (["--pkgsrc", "fixture", "fixture"], []),
    (["--rust-input-dir", ".", "--pkgsrc", "fixture", "fixture"], ["--architecture", "x64"]),
    (["--rust-input-dir", ".", "--pkgsrc", "fixture", "fixture"], ["--accelerator", "kvm"]),
    (["--rust-input-dir", ".", "--pkgsrc", "fixture", "fixture"], ["--source-bundle", "fixture", "fixture"]),
    (["--rust-input-dir", ".", "--pkgsrc", "fixture", "fixture"], ["--upgrade-inputs", "fixture", "fixture"]),
])
def test_netbsd_build_scratch_toolchain_rejects_unqualified_media_mode(monkeypatch, capsys, toolchain, flags):
    monkeypatch.setattr(sys, "argv", ["netbsd_guest_boot", "--probe-build-scratch-with-toolchain",
        "--qemu", "fixture", "fixture", "--qemu-img", "fixture", "fixture",
        "--media", "fixture", "fixture", "--report-dir", "fixture", *toolchain, *flags])
    with pytest.raises(SystemExit):
        netbsd_guest_boot.main()
    assert "requires NetBSD ARM64 TCG and pinned Rust and pkgsrc media" in capsys.readouterr().err


def test_netbsd_scratch_uses_reported_disk_and_complete_capacity_line():
    boot = (b"[   1.0000040] ld5: 1745 MB, 3545 cyl, 16 head, 63 sec, 512 bytes/sect x 3573760 sectors\r\n"
            b"[   1.0000040] ld4: 16384 MB, 16383 cyl, 16 head, 63 sec, 512 bytes/sect x 33554432 sectors\r\n")
    assert _scratch_device(boot) == "ld4"
    with pytest.raises(RuntimeError, match="exactly one"):
        _scratch_device(boot + boot)
    assert _SCRATCH_OK.search(b"EMULEBB_NETBSD_SCRATCH_OK 15") is None
    assert _SCRATCH_OK.search(b"EMULEBB_NETBSD_SCRATCH_OK 15450674\r\n")[1] == b"15450674"


@pytest.mark.parametrize("with_media", [True, False])
def test_netbsd_unmount_waits_for_split_prompt_and_remaining_guest_time(monkeypatch, capsys, with_media):
    raw = bytearray(b"NBSD-SCRATCH# /bin/sh /mnt/input/guest.sh\r\n")
    native_after = len(raw) if with_media else None
    sent = []
    now = 100
    chunks = []
    if with_media:
        chunks += [
            (105, 0, b"EMULEBB_NETBSD_RUST_OK aarch64-unknown-netbsd\r\n"),
            (119, 0, b"NBSD-SCRATCH#"), (122, 0, b" "),
            (123, 1, b"\r\nNBSD_BEGIN unmount-media\r\n"),
            (165, 1, b"private-media-output\r\nNBSD_OK unmount-media\r\nNBSD-SCRATCH# "),
        ]
    chunks += [
        (166, 2 if with_media else 1, b"\r\nNBSD_BEGIN unmount-scratch\r\n"),
        (212, 2 if with_media else 1, b"private-scratch-output\r\nNBSD_OK unmount-scratch\r\nNBSD-SCRATCH#"),
        (218, 2 if with_media else 1, b" "),
    ]
    pending = iter(chunks)

    def receive(_size):
        nonlocal now
        now, expected_sends, chunk = next(pending)
        assert len(sent) == expected_sends
        return chunk

    serial = SimpleNamespace(sendall=sent.append, settimeout=lambda _: None, recv=receive)
    console = SimpleNamespace(raw=raw, serial=serial, transcript=BytesIO())
    console.wait_for_serial = openbsd_installer.InstallerConsole.wait_for_serial.__get__(console)
    monkeypatch.setattr(netbsd_guest_boot, "monotonic", lambda: now)
    monkeypatch.setattr(openbsd_installer, "monotonic", lambda: now)
    progress = {}
    netbsd_guest_boot._unmount_guest_scratch(console, 240, native_after, progress)
    assert now == 218
    assert len(sent) == (2 if with_media else 1)
    assert b"if umount /mnt;" in sent[-1]
    if with_media:
        assert b"if umount /mnt/input;" in sent[0]
    assert progress["scratchTeardown"] == ({
        "nativePromptSeen": True, "unmount-media": "passed", "unmount-scratch": "passed",
    } if with_media else {"unmount-scratch": "passed"})
    assert "private" not in capsys.readouterr().out


@pytest.mark.parametrize(("result", "outcome"), [
    (b"NBSD_FAILED unmount-media\r\n", "failed"),
    (b"echo NBSD_OK unmount-media\r\nNBSD_OK unmount-scratch\r\n", "invalid-result"),
    (b"NBSD_OK unmount-media\r\nNBSD_FAILED unmount-media\r\n", "invalid-result"),
])
def test_netbsd_unmount_rejects_failed_or_false_media_result(tmp_path, monkeypatch, result, outcome):
    raw = bytearray(b"EMULEBB_NETBSD_RUST_OK aarch64-unknown-netbsd\r\nNBSD-SCRATCH# ")
    sent = []
    console = SimpleNamespace(raw=raw, serial=SimpleNamespace(sendall=sent.append))

    def wait_for_serial(pattern, deadline, *, after):
        assert deadline == 350
        if sent:
            assert len(sent) == 1
            raw.extend(b"\r\nNBSD_BEGIN unmount-media\r\n/private/device\r\n" + result + b"NBSD-SCRATCH# ")
        assert pattern.search(raw[after:])
        return bytes(raw)

    console.wait_for_serial = wait_for_serial
    monkeypatch.setattr(netbsd_guest_boot, "monotonic", lambda: 100)
    progress = {}
    with pytest.raises(RuntimeError, match="scratch-unmount-media") as failure:
        netbsd_guest_boot._unmount_guest_scratch(console, 350, 0, progress)
    assert len(sent) == 1
    (tmp_path / "serial.log").write_bytes(raw)
    netbsd_guest_boot._record_failure(tmp_path, failure.value, progress)
    contents = (tmp_path / "failure.json").read_text()
    receipt = json.loads(contents)
    assert receipt["failedGuestStage"] == "scratch-unmount-media"
    assert receipt["scratchUnmounted"] is False
    assert receipt["scratchTeardown"] == {"nativePromptSeen": True, "unmount-media": outcome}
    assert "/private/device" not in contents


def test_netbsd_unmount_does_not_mutate_without_a_fresh_native_prompt(monkeypatch):
    sent = []
    raw = bytearray(b"NBSD-SCRATCH# \r\n")
    after = len(raw)
    raw.extend(b"EMULEBB_NETBSD_RUST_OK aarch64-unknown-netbsd\r\nNBSD-SCRATCH#")

    def wait_for_serial(pattern, deadline, *, after):
        assert deadline == 350
        assert pattern.search(raw[after:]) is None
        raise TimeoutError()

    console = SimpleNamespace(raw=raw, serial=SimpleNamespace(sendall=sent.append), wait_for_serial=wait_for_serial)
    progress = {}
    with pytest.raises(RuntimeError, match="native-return-prompt"):
        netbsd_guest_boot._unmount_guest_scratch(console, 350, after, progress)
    assert sent == []
    assert progress["scratchTeardown"] == {"nativePromptSeen": False}


def test_netbsd_unmount_hard_fails_an_explicit_scratch_error(monkeypatch):
    sent = []
    raw = bytearray(b"NBSD-SCRATCH# ")

    def wait_for_serial(pattern, deadline, *, after):
        raw.extend(b"\r\nNBSD_BEGIN unmount-scratch\r\nNBSD_FAILED unmount-scratch\r\nNBSD-SCRATCH# ")
        assert pattern.search(raw[after:])
        return bytes(raw)

    console = SimpleNamespace(raw=raw, serial=SimpleNamespace(sendall=sent.append), wait_for_serial=wait_for_serial)
    monkeypatch.setattr(netbsd_guest_boot, "monotonic", lambda: 100)
    progress = {}
    with pytest.raises(RuntimeError, match="scratch-unmount-scratch"):
        netbsd_guest_boot._unmount_guest_scratch(console, 350, None, progress)
    assert len(sent) == 1
    assert progress["scratchTeardown"] == {"unmount-scratch": "failed"}


def test_netbsd_scratch_failure_retains_only_closed_stage_and_format_progress(tmp_path):
    (tmp_path / "serial.log").write_bytes(
        b"NBSD_BEGIN format\r\nprivate format output\r\nNBSD_OK format\r\n"
        b"NBSD_BEGIN mount\r\nNBSD_BEGIN synthetic-private\r\n"
    )
    netbsd_guest_boot._record_failure(tmp_path, RuntimeError("NetBSD guest did not reach the scratch-mount stage"))
    raw = (tmp_path / "failure.json").read_text()
    receipt = json.loads(raw)
    assert receipt["scratchStage"] == "mount"
    assert receipt["scratchFormatted"] is True
    assert receipt["failedGuestStage"] == "scratch-mount"
    assert "private" not in raw


@pytest.mark.parametrize(("tail", "expected"), [
    (b"", (False, False, False)),
    (b"printf '\\nNBSD_%s\\n' 'BEGIN partition';gpt create /private\r\n", (True, False, False)),
    (b"printf '\\nNBSD_%s\\n' 'BEGIN partition';gpt /private\r\nNBSD-SCRATCH# ", (True, False, True)),
    (b"\r\nNBSD_BEGIN partition\r\n/private\r\nNBSD-SCRATCH# ", (False, True, True)),
])
def test_netbsd_serial_failure_distinguishes_echo_begin_and_returned_prompt(tmp_path, tail, expected):
    (tmp_path / "serial.log").write_bytes(
        b"\r\nEMULEBB_NETBSD_BASE_OK aarch64 14\r\narm64# \r\nNBSD_READY\r\nNBSD-SCRATCH# " + tail
    )
    netbsd_guest_boot._record_failure(tmp_path, RuntimeError("NetBSD guest did not reach the scratch-partition stage"),
                                      {"scratchReadySeen": True, "scratchReadyPromptSeen": True})
    raw = (tmp_path / "failure.json").read_text()
    receipt = json.loads(raw)
    assert receipt["baseResultSeen"] and receipt["basePromptSeen"]
    assert receipt["scratchReadySeen"] and receipt["scratchReadyPromptSeen"]
    echo, begin, prompt = expected
    assert receipt["scratchCommand"] == {
        "stage": "partition", "commandEchoSeen": echo, "commandBeginSeen": begin, "returnedPromptSeen": prompt,
    }
    assert "private" not in raw


def test_netbsd_failure_keeps_latched_prompts_after_command_echo(tmp_path):
    (tmp_path / "serial.log").write_bytes(
        b"login: root\r\nEMULEBB_NETBSD_BASE_OK aarch64 14\r\narm64# set +o emacs\r\n"
        b"NBSD_READY\r\nNBSD-SCRATCH# printf '\\nNBSD_%s\\n' 'BEGIN partition';gpt private\r\n"
    )
    netbsd_guest_boot._record_failure(tmp_path, RuntimeError("NetBSD guest did not reach the scratch-partition stage"),
        {"serialLogin": True, "baseResultSeen": True, "basePromptSeen": True,
         "scratchReadySeen": True, "scratchReadyPromptSeen": True})
    receipt = json.loads((tmp_path / "failure.json").read_text())
    assert receipt["serialLogin"] and receipt["basePromptSeen"] and receipt["scratchReadyPromptSeen"]
    assert receipt["scratchCommand"] == {
        "stage": "partition", "commandEchoSeen": True, "commandBeginSeen": False, "returnedPromptSeen": False,
    }
