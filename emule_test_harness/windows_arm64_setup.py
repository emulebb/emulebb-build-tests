"""Boot a disposable Windows ARM64 setup guest with Secure Boot and TPM 2.0."""

from __future__ import annotations

import argparse
from contextlib import contextmanager, suppress
import json
from pathlib import Path
import shutil
import socket
import subprocess
import tempfile
import time

from .paths import get_required_emule_workspace_root, get_workspace_output_root
from .rust_local_ed2k import file_sha256


FIRMWARE = Path("/usr/share/AAVMF/AAVMF_CODE.ms.fd")
FIRMWARE_VARS = Path("/usr/share/AAVMF/AAVMF_VARS.ms.fd")
GUEST_NAME = "emulebb-phase2-win11-arm64-chocolatey"


def _wait_socket(path: Path, process: subprocess.Popen) -> None:
    deadline = time.monotonic() + 15
    while not path.is_socket():
        if process.poll() is not None or time.monotonic() >= deadline:
            raise RuntimeError(f"QEMU or TPM endpoint did not create {path.name}; see the host logs")
        time.sleep(0.1)


@contextmanager
def _qmp(endpoint: Path):
    with socket.socket(socket.AF_UNIX) as connection:
        connection.settimeout(10)
        connection.connect(str(endpoint))
        with connection.makefile("rwb") as stream:
            if "QMP" not in json.loads(stream.readline()):
                raise ValueError("Expected QEMU's private monitor greeting")

            def call(command: str):
                stream.write(json.dumps({"execute": command, "id": command}).encode("ascii") + b"\n")
                stream.flush()
                for line in stream:
                    reply = json.loads(line)
                    if reply.get("id") != command:
                        continue
                    if "error" in reply:
                        raise RuntimeError(f"Setup QEMU monitor rejected {command}: {reply['error']}")
                    return reply["return"]
                raise RuntimeError("Setup QEMU monitor disconnected")

            call("qmp_capabilities")
            if call("query-name")["name"] != GUEST_NAME:
                raise ValueError("Setup monitor belongs to another guest")
            yield call


def _verify_media(installer: Path, receipt: Path, kit: Path, driver: Path) -> dict[str, str]:
    proof = json.loads(receipt.read_bytes())
    hashes = {"installer": file_sha256(installer)}
    if (proof["matches"] is not True or installer.stat().st_size != proof["expectedBytes"]
            or hashes["installer"] != proof["expectedSha256"]):
        raise ValueError("Exact Windows ARM64 setup ISO differs from its readback proof")
    for label, media in (("qualification", kit), ("netdriver", driver)):
        expected = json.loads(media.with_suffix(".json").read_bytes())
        hashes[label] = file_sha256(media)
        if expected["status"] != "verified-media" or hashes[label] != expected["isoSha256"]:
            raise ValueError(f"Windows ARM64 {label} disc differs from its readback")
    return hashes


def _qemu_command(temporary: Path, vars_file: Path, serial: Path, media: dict[str, Path]) -> list[str]:
    command = [
        # AAVMF boots in the nonsecure CPU world. The signed firmware and
        # enrolled variable store provide UEFI Secure Boot independently.
        "qemu-system-aarch64", "-name", GUEST_NAME, "-machine", "virt,gic-version=3,secure=off",
        "-cpu", "cortex-a76", "-accel", "tcg,thread=multi", "-smp", "2", "-m", "4096",
        "-display", "none", "-qmp", f"unix:{temporary / 'qmp.sock'},server=on,wait=off",
        "-serial", f"file:{serial}", "-chardev", f"socket,id=chrtpm,path={temporary / 'tpm.sock'}",
        "-tpmdev", "emulator,id=tpm0,chardev=chrtpm", "-device", "tpm-tis-device,tpmdev=tpm0",
        "-drive", f"if=pflash,format=raw,unit=0,readonly=on,file={FIRMWARE}",
        "-drive", f"if=pflash,format=raw,unit=1,file={vars_file}",
    ]
    if not media:
        return [*command, "-S", "-nic", "none"]
    command.extend([
        # The installer boots from USB. Disable the NIC's optional PXE ROM.
        "-netdev", "user,id=setupnet,restrict=on,ipv6=off",
        "-device", "virtio-net-pci,netdev=setupnet,romfile=",
        "-drive", f"file={media['disk']},format=qcow2,if=none,id=system",
        "-device", "nvme,drive=system,serial=EMULEBBARM64,bootindex=2",
        "-device", "ramfb", "-device", "qemu-xhci", "-device", "usb-kbd", "-device", "usb-tablet",
    ])
    for label, boot_index in (("installer", 1), ("qualification", 3), ("netdriver", 4)):
        command.extend([
            "-drive", f"file={media[label]},if=none,id={label},media=cdrom,format=raw,readonly=on",
            "-device", f"usb-storage,drive={label},removable=on,bootindex={boot_index}",
        ])
    return command


def _run(output: Path, guest: Path, temporary: Path, media: dict[str, Path], hashes: dict[str, str]) -> int:
    state = guest / "tpm"
    state.mkdir()
    vars_file = guest / "vars.fd"
    shutil.copyfile(FIRMWARE_VARS, vars_file)
    endpoint = temporary / "tpm.sock"
    qmp = temporary / "qmp.sock"
    swtpm = ["swtpm", "socket", "--tpm2", "--tpmstate", f"dir={state}",
             "--ctrl", f"type=unixio,path={endpoint}", "--flags", "not-need-init"]
    with (output / "swtpm.log").open("xb") as tpm_log, subprocess.Popen(
        swtpm, stdin=subprocess.DEVNULL, stdout=tpm_log, stderr=subprocess.STDOUT,
    ) as tpm:
        try:
            _wait_socket(endpoint, tpm)
            serial = output / "guest-serial.log"
            command = _qemu_command(temporary, vars_file, serial, media)
            with (output / "qemu.log").open("xb") as log, subprocess.Popen(
                command, stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT,
            ) as vm:
                try:
                    _wait_socket(qmp, vm)
                    with _qmp(qmp) as call:
                        observed = call("query-tpm")
                        if len(observed) != 1 or observed[0]["model"] != "tpm-tis":
                            raise RuntimeError("QEMU did not attach the expected TPM device")
                        report = {
                            "scope": "Windows setup" if media else "diskless host preflight",
                            "pid": vm.pid, "name": GUEST_NAME, "qmpSocket": str(qmp),
                            "firmwareSha256": file_sha256(FIRMWARE), "variablesSha256": file_sha256(FIRMWARE_VARS),
                            "tpm": observed[0]["model"], "status": call("query-status"),
                            "inputSha256": hashes, "network": "restricted" if media else "none",
                        }
                        (output / "running.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
                        if not media:
                            call("quit")
                    print(output / "running.json", flush=True)
                    return vm.wait(timeout=10800 if media else 20)
                finally:
                    if vm.poll() is None:
                        with suppress(OSError, ValueError, RuntimeError, subprocess.TimeoutExpired):
                            with _qmp(qmp) as call:
                                call("system_powerdown")
                            vm.wait(timeout=60)
                        if vm.poll() is None:
                            vm.terminate()
                            vm.wait(timeout=20)
        finally:
            if tpm.poll() is None:
                tpm.terminate()
                tpm.wait(timeout=15)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", required=True, type=Path)
    for flag in ("guest-dir", "installer", "installer-receipt", "qualification-disc", "driver-disc"):
        parser.add_argument(f"--{flag}", type=Path)
    args = parser.parse_args()
    output_root = get_workspace_output_root().resolve(strict=True)
    output = args.output_dir.resolve()
    if output == output_root or not output.is_relative_to(output_root) or output.exists():
        parser.error("Select a fresh evidence folder below the workspace output root")
    inputs = (args.guest_dir, args.installer, args.installer_receipt, args.qualification_disc, args.driver_disc)
    if any(inputs) and not all(inputs):
        parser.error("Supply the guest directory, setup ISO and receipt, qualification disc, and driver disc together")
    if args.guest_dir is not None:
        args.guest_dir = args.guest_dir.resolve()
        if args.guest_dir.is_relative_to(get_required_emule_workspace_root().resolve(strict=True)) or args.guest_dir.exists():
            parser.error("Select a fresh Windows VM directory outside the source workspace")
    output.mkdir(parents=True)
    with tempfile.TemporaryDirectory(prefix="emulebb-arm64-", dir="/dev/shm") as path:
        temporary = Path(path)
        guest = temporary
        media = {}
        hashes = {}
        if args.guest_dir is not None:
            guest = args.guest_dir
            media = {"disk": guest / "windows.qcow2", "installer": args.installer.resolve(),
                     "qualification": args.qualification_disc.resolve(), "netdriver": args.driver_disc.resolve()}
            hashes = _verify_media(media["installer"], args.installer_receipt, media["qualification"], media["netdriver"])
            guest.mkdir()
            subprocess.run(["qemu-img", "create", "-q", "-f", "qcow2", str(media["disk"]), "64G"],
                           check=True, timeout=30)
        code = _run(output, guest, temporary, media, hashes)
    if media:
        cold = subprocess.run(["qemu-img", "check", "-f", "qcow2", str(media["disk"])], check=False, timeout=90)
        (output / "runtime-exit.json").write_text(
            json.dumps({"qemuExit": code, "coldDiskCheckExit": cold.returncode}) + "\n", encoding="utf-8")
        return code or cold.returncode
    return code
