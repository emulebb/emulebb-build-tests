"""Boot a disposable Windows 10 x86 overlay with verified replay media."""

from __future__ import annotations

import argparse
from contextlib import contextmanager, suppress
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import time

from .mechanical_guest_volume import LEASE_NAME
from .paths import get_required_emule_workspace_root, get_workspace_output_root
from .rust_local_ed2k import file_sha256
from .vm_lab_inventory import load_inventory, workload_volume


INTERACTIVE_GUEST_DEADLINE_SECONDS = 5400


def _write_json(path: Path, data: dict) -> None:
    with path.open("x", encoding="utf-8") as stream:
        json.dump(data, stream, indent=2)
        stream.write("\n")


def _checked_media(iso: Path, receipt: Path) -> dict:
    proof = json.loads(receipt.read_bytes())
    if (proof["status"] != "verified-media-only" or re.fullmatch(r"[0-9a-f]{40}", proof["sourceSha"]) is None
            or not proof["version"] or file_sha256(iso) != proof["isoSha256"]):
        raise ValueError("Native replay ISO differs from its checksum and identity readback")
    return proof


def _image_info(qemu_img: Path, disk: Path) -> dict:
    result = subprocess.check_output([str(qemu_img), "info", "--output=json", "-f", "qcow2", str(disk)], timeout=20)
    return json.loads(result)


def _checked_base(qemu_img: Path, disk: Path, receipt: Path, *, unattended: bool = False) -> None:
    expected = json.loads(receipt.read_bytes())
    base = _image_info(qemu_img, disk)
    if (disk.name != expected["newBase"] or expected["coldComparedEqual"] is not True
            or base["virtual-size"] != expected["virtualSizeBytes"] or base["dirty-flag"]
            or "backing-filename" in base or expected["integrity"]["check-errors"] != 0
            or disk.stat().st_size != expected["integrity"]["image-end-offset"]):
        raise ValueError("Expected the standalone cold-checked Windows base")
    if unattended and not re.fullmatch(r"[0-9a-f]{64}", expected.get("startupProvisioningMediaSha256", "")):
        raise ValueError("Unattended replay requires a base sealed from a startup provisioning guest")


@contextmanager
def _replay_monitor(port: int, name: str):
    with socket.create_connection(("127.0.0.1", port), timeout=10) as connection, connection.makefile("rwb") as stream:
        greeting = json.loads(stream.readline())
        if "QMP" not in greeting:
            raise RuntimeError("Replay port did not respond with a QMP greeting")

        def call(command: str, **arguments):
            request = {"execute": command, "id": command, "arguments": arguments}
            stream.write(json.dumps(request).encode("ascii") + b"\n")
            stream.flush()
            for raw in stream:
                reply = json.loads(raw)
                if reply.get("id") == command:
                    if "error" in reply:
                        raise RuntimeError(f"Replay QMP rejected {command}")
                    return reply["return"]
            raise RuntimeError("Replay QMP socket disconnected")

        call("qmp_capabilities")
        if call("query-name")["name"] != name:
            raise RuntimeError("Replay QMP belongs to another guest")
        yield call


def _power_down(port: int, name: str) -> None:
    with _replay_monitor(port, name) as call:
        call("system_powerdown")


def control_main() -> int:
    """Inspect or operate the exact disposable replay selected by its receipt."""
    parser = argparse.ArgumentParser(description=control_main.__doc__)
    parser.add_argument("state", type=lambda value: Path(value).resolve(strict=True))
    parser.add_argument("operation", choices=(
        "status", "screen", "launch", "provision-startup", "focus-window", "approve-elevation", "powerdown", "shutdown",
    ))
    parser.add_argument("--drive", choices=("d", "e", "f"), default="d")
    args = parser.parse_args()
    output = get_workspace_output_root().resolve(strict=True)
    if args.state.name != "running.json" or not args.state.is_relative_to(output):
        parser.error("Select the replay launcher receipt under the workspace output root")
    state = json.loads(args.state.read_bytes())
    if (not re.fullmatch(r"emulebb-phase2-win10x86-[0-9a-f]{8}", state["name"])
            or state["restrictedNetworking"] is not True or state["installerIsoAttached"] is not False
            or not re.fullmatch(r"[0-9a-f]{64}", state["replayIsoSha256"])):
        parser.error("Select an isolated Windows x86 replay guest")
    if (args.state.parent / "runtime-exit.json").exists():
        parser.error("The selected guest already exited")
    if args.operation == "provision-startup" and state.get("startupProvisioning") is not True:
        parser.error("Startup provisioning requires dedicated read-only installer media")
    if state.get("unattended") is True and args.operation not in {"status", "screen"}:
        parser.error("Unattended replays allow observation only")
    with _replay_monitor(state["qmpPort"], state["name"]) as call:
        def press(*keys: str) -> None:
            call("send-key", keys=[{"type": "qcode", "data": key} for key in keys], **{"hold-time": 80})
            time.sleep(0.2)

        def run_command(command: str, *, elevated: bool = False) -> None:
            press("meta_l", "r")
            time.sleep(3)
            press("ctrl", "a")
            punctuation = {" ": ("spc",), "/": ("slash",), ":": ("shift", "semicolon"),
                           "\\": ("backslash",), ".": ("dot",), "&": ("shift", "7")}
            for character in command:
                press(*punctuation.get(character, (character,)))
            if elevated:
                press("ctrl", "shift", "ret")
            else:
                press("ret")

        if args.operation == "status":
            print(json.dumps(call("query-status")))
        elif args.operation == "screen":
            image = args.state.parent / "guest-screen.png"
            call("screendump", filename=str(image), format="png")
            print(image)
        elif args.operation == "launch":
            run_command(f"cmd /c {args.drive}:\\route.cmd && {args.drive}:\\follow.cmd", elevated=True)
        elif args.operation == "provision-startup":
            run_command(f"cmd /k {args.drive}:\\setup.cmd", elevated=True)
        elif args.operation == "focus-window":
            press("alt", "tab")
        elif args.operation == "approve-elevation":
            press("alt", "y")
        elif args.operation == "shutdown":
            press("esc")
            run_command("shutdown /s /t 0")
        else:
            call("system_powerdown")
    return 0


def _require_no_qemu() -> None:
    active = subprocess.check_output(["tasklist.exe", "/fo", "csv", "/nh"], text=True, timeout=20)
    if re.search(r'^"qemu-system-', active, re.I | re.M):
        raise RuntimeError("Wait for the running QEMU guest to release the disk")


def _run(args: argparse.Namespace) -> int:
    _require_no_qemu()
    state = args.report_dir / "running.json"
    serial = args.report_dir / "guest-serial.log"
    log_file = args.report_dir / "qemu.log"
    final = args.report_dir / "runtime-exit.json"
    if any(path.exists() for path in (args.overlay, state, serial, log_file, final)):
        raise FileExistsError("Use a new overlay and fresh replay evidence paths")
    qemu_img = args.qemu_dir / "qemu-img.exe"
    proof = _checked_media(args.iso, args.media_receipt)
    provisioning = proof.get("startupProvisioning") is True
    if provisioning and (args.unattended or os.environ.get("GITHUB_ACTIONS") == "true"):
        raise ValueError("Startup provisioning must run locally")
    _checked_base(qemu_img, args.base, args.base_receipt, unattended=args.unattended)
    subprocess.run([str(qemu_img), "create", "-q", "-f", "qcow2", "-F", "qcow2",
                    "-b", str(args.base), str(args.overlay)], check=True, timeout=20)
    args.report_dir.mkdir(parents=True, exist_ok=True)
    with socket.socket() as available:
        available.bind(("127.0.0.1", 0))
        port = available.getsockname()[1]
    name = f"emulebb-phase2-win10x86-{proof['sourceSha'][:8]}"
    command = [
        str(args.qemu_dir / "qemu-system-i386.exe"), "-name", name, "-machine", "q35", "-cpu", "Westmere-v1",
        "-accel", "tcg,thread=multi", "-smp", "2", "-m", "3072", "-display", "none", "-vga", "std",
        "-qmp", f"tcp:127.0.0.1:{port},server=on,wait=off", "-serial", f"file:{serial}", "-no-reboot",
        "-drive", f"file={args.overlay},if=ide,format=qcow2",
        "-drive", f"file={args.iso},media=cdrom,readonly=on,format=raw",
        "-nic", "user,model=e1000,restrict=on", "-boot", "c",
    ]
    started = time.monotonic()
    timed_out = False
    with log_file.open("xb") as log, subprocess.Popen(
        command, stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT,
        creationflags=subprocess.BELOW_NORMAL_PRIORITY_CLASS | subprocess.CREATE_NO_WINDOW,
    ) as guest:
        try:
            _write_json(state, {
                "pid": guest.pid, "name": name, "qmpPort": port, "overlay": str(args.overlay),
                "installerIsoAttached": False, "replayIsoSha256": proof["isoSha256"],
                "packageSha256": proof["packageSha256"], "restrictedNetworking": True,
                "startupProvisioning": provisioning, "unattended": args.unattended,
            })
            print(f"Native Windows 10 x86 guest PID {guest.pid}. QMP state: {state}", flush=True)
            if args.unattended:
                # WHY: A long emulated replay can still pass every individual check.
                # Poll for exit so Windows can deliver cancellation during the wait.
                while guest.poll() is None:
                    time.sleep(1)
            else:
                try:
                    guest.wait(timeout=INTERACTIVE_GUEST_DEADLINE_SECONDS)
                except subprocess.TimeoutExpired:
                    timed_out = True
                    with suppress(OSError, ValueError, RuntimeError, subprocess.TimeoutExpired):
                        _power_down(port, name)
                        guest.wait(timeout=90)
        finally:
            if guest.poll() is None:
                guest.terminate()
                guest.wait(timeout=30)
    cold = subprocess.run([str(qemu_img), "check", "-f", "qcow2", "--output=json", str(args.overlay)],
                          capture_output=True, timeout=90)
    _write_json(final, {
        "qemuExit": guest.returncode, "coldDiskCheckExit": cold.returncode, "timedOut": timed_out,
        "elapsedSeconds": round(time.monotonic() - started, 1),
        "serialSha256": file_sha256(serial) if serial.is_file() else None,
    })
    return int(timed_out or guest.returncode != 0 or cold.returncode != 0)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    for flag in ("qemu-dir", "iso", "media-receipt", "base", "base-receipt", "overlay", "report-dir"):
        parser.add_argument(f"--{flag}", type=lambda value: Path(value).resolve(), required=True)
    parser.add_argument("--unattended", action="store_true")
    parser.add_argument("--registered-local-run", action="store_true",
                        help="Use an active run directory on the registered local Windows x86 volume.")
    args = parser.parse_args()
    workspace = get_required_emule_workspace_root().resolve(strict=True)
    output = get_workspace_output_root().resolve(strict=True)
    if args.report_dir == output or not args.report_dir.is_relative_to(output) or args.overlay.is_relative_to(workspace):
        parser.error("Use a report below the output root and an overlay outside the workspace")
    if args.registered_local_run:
        try:
            if os.environ.get("GITHUB_ACTIONS") == "true":
                raise ValueError("Use the hosted guest placement on Actions")
            _, volume = workload_volume(workspace, load_inventory(workspace), "windows-x86")
            run = args.overlay.parent
            lease = volume / LEASE_NAME
            if (run.parent != volume / "emulebb-lab" / "runs" or not run.is_dir()
                    or args.iso.parent != run or not args.base.is_relative_to(volume)
                    or not lease.is_dir() or lease.resolve() != lease):
                raise ValueError("Use the active registered Windows x86 run and its volume lease")
        except (OSError, ValueError) as error:
            parser.error(str(error))
    elif args.overlay.parent != args.base.parent:
        parser.error("Use an overlay next to the base")
    return _run(args)


def seal_main() -> None:
    """Create a standalone base from a stopped local Windows startup provisioning overlay."""
    parser = argparse.ArgumentParser(description=seal_main.__doc__)
    for flag in ("qemu-dir", "report-dir", "destination", "receipt"):
        parser.add_argument(f"--{flag}", type=lambda value: Path(value).resolve(), required=True)
    args = parser.parse_args()
    output = get_workspace_output_root().resolve(strict=True)
    workspace = get_required_emule_workspace_root().resolve(strict=True)
    if (os.environ.get("GITHUB_ACTIONS") == "true" or not args.report_dir.is_relative_to(output)
            or not args.receipt.is_relative_to(output) or args.destination.is_relative_to(workspace)):
        parser.error("Seal a local provisioning guest with the base outside the workspace")
    state = json.loads((args.report_dir / "running.json").read_bytes())
    runtime_path = args.report_dir / "runtime-exit.json"
    runtime = json.loads(runtime_path.read_bytes())
    source = Path(state["overlay"]).resolve(strict=True)
    if (state.get("startupProvisioning") is not True or state.get("restrictedNetworking") is not True
            or not re.fullmatch(r"[0-9a-f]{64}", state.get("replayIsoSha256", ""))
            or runtime.get("qemuExit") != 0 or runtime.get("coldDiskCheckExit") != 0
            or runtime.get("timedOut") is not False or source.parent != args.destination.parent
            or args.destination.suffix != ".qcow2" or args.destination.exists() or args.receipt.exists()):
        parser.error("Use a cleanly stopped provisioning overlay and fresh sibling base and receipt paths")
    _require_no_qemu()
    qemu_img = args.qemu_dir / "qemu-img.exe"
    subprocess.run([str(qemu_img), "convert", "-f", "qcow2", "-O", "qcow2", str(source), str(args.destination)],
                   check=True, timeout=1200)
    subprocess.run([str(qemu_img), "compare", "-f", "qcow2", "-F", "qcow2", str(source), str(args.destination)],
                   check=True, timeout=1200)
    info = _image_info(qemu_img, args.destination)
    integrity = json.loads(subprocess.check_output(
        [str(qemu_img), "check", "-f", "qcow2", "--output=json", str(args.destination)], timeout=90,
    ))
    _write_json(args.receipt, {
        "newBase": args.destination.name, "coldComparedEqual": True, "virtualSizeBytes": info["virtual-size"],
        "integrity": integrity, "startupProvisioningMediaSha256": state["replayIsoSha256"],
        "startupProvisioningRuntimeSha256": file_sha256(runtime_path),
    })
    _checked_base(qemu_img, args.destination, args.receipt, unattended=True)
