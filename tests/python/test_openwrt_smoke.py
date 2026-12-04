"""Exercise OpenWrt input binding and isolated guest command construction."""

import io
import json
from pathlib import Path
import re
import tarfile
import tempfile
import unittest
from unittest import mock

from emule_test_harness import openwrt_smoke as smoke


class OpenWrtSmokeTests(unittest.TestCase):
    def test_guest_attaches_writable_storage_and_exposes_only_loopback_forwards(self):
        command = smoke._qemu_command("tcg", (14471, 14662, 14672))
        self.assertIn("if=virtio,format=raw,file=storage.img", command)
        netdev = command[command.index("-netdev") + 1]
        self.assertEqual(
            netdev,
            "user,id=lan,restrict=on,net=192.0.2.0/24,host=192.0.2.2,"
            "hostfwd=tcp:127.0.0.1:14471-192.0.2.15:4711,"
            "hostfwd=tcp:127.0.0.1:14662-192.0.2.15:4662,"
            "hostfwd=udp:127.0.0.1:14672-192.0.2.15:4672",
        )

    def test_guest_serial_transactions_ignore_terminal_echo_and_require_success(self):
        guest = smoke.Guest(Path("."), Path("guest.log"), "tcg", (14471, 14662, 14672))
        for status in (0, 1):
            with self.subTest(status=status), mock.patch.object(guest, "_write") as write:
                def read(pattern, timeout):
                    marker = re.search(rb"\\x1e([a-f0-9]{32}):", pattern)[1]
                    response = write.call_args.args[0] + b"\x1e" + marker + b"\x1f\r\nresult\r\n"
                    response += b"\x1e" + marker + f":{status}\x1f".encode()
                    return response, re.search(pattern, response)

                with mock.patch.object(guest, "_read", side_effect=read):
                    if status:
                        with self.assertRaisesRegex(RuntimeError, "exit 1"):
                            guest.run("echo result")
                    else:
                        self.assertEqual(guest.run("echo result"), "result")

    def test_guest_waits_for_the_shell_after_console_activation(self):
        self._assert_boot_order(
            b"procd: - init -\r\nPlease press Enter to activate this console.\r\n",
            b"login: root login on 'ttyS0'\r\n\r\nroot@(none):~# ",
        )

    def test_guest_can_use_an_already_active_shell(self):
        self._assert_boot_order(b"\r\nroot@OpenWrt:~# ")

    def _assert_boot_order(self, *console_output):
        guest = smoke.Guest(Path("."), Path("guest.log"), "tcg", (14471, 14662, 14672))
        events = mock.Mock()
        pending = iter(console_output)

        def read(pattern, timeout):
            data = next(pending)
            match = re.search(pattern, data)
            self.assertIsNotNone(match)
            return data, match

        events.read.side_effect = read
        events.run.side_effect = ("25.12.6 x86/64 x86_64", "", "6.12.112", "apk-tools 3.0.5", "storage")
        with (mock.patch.object(guest, "_read", events.read), mock.patch.object(guest, "_write", events.write),
              mock.patch.object(guest, "run", events.run)):
            self.assertEqual(guest.boot()["kernel"], "6.12.112")
        prelude = [mock.call.read(smoke.BOOT_PROMPT, 120)]
        if len(console_output) == 2:
            prelude.extend((mock.call.write(b"\n"), mock.call.read(smoke.ROOT_PROMPT, 45)))
        self.assertEqual(events.mock_calls[:len(prelude)], prelude)
        self.assertEqual(events.mock_calls[len(prelude)][0], "run")
        lan_command = events.run.call_args_list[1].args[0]
        self.assertLess(lan_command.index("network.interface.lan status"), lan_command.index("ip addr add"))

    def test_payload_checksum_and_webui_inventory_are_bound(self):
        try:
            import compression.zstd  # noqa: F401
        except ImportError:
            self.skipTest("Python 3.14+ supplies tarfile Zstandard support")
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            payload = root / "emulebb-rust-v0.1.0-linux-amd64-musl.tar.zst"
            staging = root / "storage-input"
            staging.mkdir()
            with tarfile.open(payload, "w:zst") as archive:
                for name in ("emulebb-rust", "webui/index.html", "webui/assets/app.js"):
                    entry = tarfile.TarInfo(f"emulebb-rust/{name}")
                    data = name.encode()
                    entry.size = len(data)
                    archive.addfile(entry, io.BytesIO(data))
            manifest = payload.with_name(payload.name + ".manifest.json")
            manifest_data = {
                "asset": payload.name, "version": "0.1.0", "libc": "musl",
                "target": "x86_64-unknown-linux-musl", "sha256": smoke._digest(payload),
                "source": {"emulebbRust": {"commit": "a" * 40}},
            }
            manifest.write_text(json.dumps(manifest_data), encoding="utf-8")
            elf = "Class: ELF64\nMachine: Advanced Micro Devices X86-64\n"
            with mock.patch.object(smoke.subprocess, "check_output", return_value=elf):
                receipt = smoke._payload_files(payload, staging, "0.1.0")
            self.assertEqual(receipt["webuiFiles"], 2)
            self.assertIn("  webui/assets/app.js\n", (staging / "source.sha256").read_text(encoding="ascii"))
            manifest_data["sha256"] = "b" * 64
            manifest.write_text(json.dumps(manifest_data), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "does not bind"):
                smoke._payload_files(payload, staging, "0.1.0")


if __name__ == "__main__":
    unittest.main()
