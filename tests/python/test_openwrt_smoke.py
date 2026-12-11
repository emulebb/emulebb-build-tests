"""Exercise OpenWrt input binding and isolated guest command construction."""

from dataclasses import replace
import gzip
import io
import json
from pathlib import Path
import re
import tarfile
import tempfile
from types import SimpleNamespace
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
            "user,id=lan,restrict=off,ipv6=off,net=192.0.2.0/24,host=192.0.2.2,"
            "hostfwd=tcp:127.0.0.1:14471-192.0.2.15:4711,"
            "hostfwd=tcp:127.0.0.1:14662-192.0.2.15:4662,"
            "hostfwd=udp:127.0.0.1:14672-192.0.2.15:4672",
        )

    def test_isolated_host_network_checks_both_route_families_and_privileges(self):
        flags = ("CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb")
        status = "NoNewPrivs: 1\n" + "".join(f"{flag}: 00\n" for flag in flags)
        ipv4 = [{"dev": "lo", "dst": "127.0.0.0/8"}, {"dev": "lo", "dst": "127.0.0.1"}]
        ipv6 = [{"dev": "lo", "dst": "::1"}]
        for devices, process_status, v4, v6, failure in (
            (["lo"], status, ipv4, ipv6, None),
            (["lo", "eth0"], status, ipv4, ipv6, "only loopback"),
            (["lo"], status.replace("NoNewPrivs: 1", "NoNewPrivs: 0"), ipv4, ipv6, "no_new_privs"),
            (["lo"], status.replace("CapBnd: 00", "CapBnd: 01"), ipv4, ipv6, "no_new_privs"),
            (["lo"], status, ipv4 + [{"dev": "lo", "dst": "default"}], ipv6, "non-loopback route"),
            (["lo"], status, ipv4, ipv6 + [{"dev": "lo", "dst": "2001:db8::/32"}], "non-loopback route"),
        ):
            with (self.subTest(failure=failure, v4=v4, v6=v6),
                  mock.patch.object(smoke.socket, "if_nameindex", return_value=list(enumerate(devices, 1))),
                  mock.patch.object(smoke.Path, "read_text", return_value=process_status),
                  mock.patch.object(smoke.os, "geteuid", return_value=1000, create=True),
                  mock.patch.object(smoke.subprocess, "check_output",
                                    side_effect=(json.dumps(v4), json.dumps(v6))) as routes):
                if failure:
                    with self.assertRaisesRegex(RuntimeError, failure):
                        smoke._require_isolated_host_network()
                else:
                    smoke._require_isolated_host_network()
                    self.assertEqual([call.args[0][2] for call in routes.call_args_list], ["-4", "-6"])

    def test_arm64_qemu_command_uses_firmware_and_native_or_emulated_cpu(self):
        target = smoke.TARGETS["aarch64"]
        for accel, cpu in (("kvm", "host"), ("tcg", "cortex-a57")):
            with self.subTest(accel=accel):
                command = smoke._qemu_command(accel, (14471, 14662, 14672), target, Path("QEMU_EFI.fd"))
                self.assertEqual(command[0], "qemu-system-aarch64")
                self.assertEqual(command[command.index("-cpu") + 1], cpu)
                self.assertEqual(command[command.index("-bios") + 1], "QEMU_EFI.fd")
                self.assertIn("virtio-net-pci,netdev=lan,romfile=", command)
                self.assertIn("virtio-blk-pci,drive=firmware,bootindex=0", command)
                self.assertIn("virtio-blk-pci,drive=storage", command)
                self.assertEqual(command.count("-netdev"), 1)
                self.assertEqual(command[command.index("-netdev") + 1],
                                 smoke._qemu_command("tcg", (14471, 14662, 14672))[-1])
        self.assertEqual(target.boot_tcg_seconds, 300)

    def test_arm64_rejects_other_machine_or_dynamic_loader(self):
        target = smoke.TARGETS["aarch64"]
        elf = "Class: ELF64\nData: 2's complement, little endian\nMachine: AArch64\n"
        smoke._require_static_elf(elf, target)
        for unexpected in (elf.replace("AArch64", "ARM"), elf.replace("little", "big"),
                           elf.replace("ELF64", "ELF32"), elf + "  INTERP\n", elf + "  (NEEDED)\n"):
            with self.assertRaisesRegex(ValueError, "static little-endian ELF64"):
                smoke._require_static_elf(unexpected, target)

    def test_rest_readiness_retries_initial_slirp_reset(self):
        responses = [ConnectionResetError("forward reset"), b'{"meta":{"apiVersion":"v1"},"data":{}}',
                     smoke.urllib.error.HTTPError(None, 401, "unauthorized", None, None),
                     b'eMuleBB WebUI <script src="assets/index.js"></script>', b"js"]
        with (mock.patch.object(smoke, "_request", side_effect=responses),
              mock.patch.object(smoke.time, "sleep") as sleep):
            self.assertTrue(smoke._require_service(14471, "synthetic")["authenticatedRest"])
        sleep.assert_called_once_with(0.5)

    def test_rest_reports_only_exact_runtime_release_identity(self):
        expected = {"appVersion": "1.0.0", "appChannel": "stable", "appSourceRevision": "c" * 40,
                    "appBuild": "release", "appPlatform": "arm64"}
        app = {"name": "eMuleBB", "version": "1.0.0", "channel": "stable", "sourceRevision": "c" * 40,
               "build": "release", "platform": "arm64", "lifecycle": {"state": "running", "acceptingRest": True}}
        wrong_values = {"version": "0.9.0", "channel": "nightly", "sourceRevision": "d" * 40,
                        "build": "debug", "platform": "x64", "lifecycle": {"state": "starting"}}
        for field in (None, *wrong_values):
            data = app if field is None else {**app, field: wrong_values[field]}
            responses = [json.dumps({"meta": {"apiVersion": "v1"}, "data": data}).encode(),
                         smoke.urllib.error.HTTPError(None, 401, "unauthorized", None, None),
                         b'eMuleBB WebUI <script src="assets/index.js"></script>', b"js"]
            with self.subTest(field=field), mock.patch.object(smoke, "_request", side_effect=responses):
                if field is None:
                    result = smoke._require_service(14471, "synthetic", expected_identity=expected)
                    self.assertEqual({key: result[key] for key in expected}, expected)
                else:
                    with self.assertRaisesRegex(RuntimeError, "selected release identity"):
                        smoke._require_service(14471, "synthetic", expected_identity=expected)

    def test_guest_requires_explicit_p2p_startup_with_nat_disabled(self):
        guest = mock.Mock()
        smoke._configure_daemon(guest)
        self.assertIn(mock.call(f"{smoke.APP} settings set network.autoConnect false"), guest.run.call_args_list)
        self.assertIn(mock.call(f"{smoke.APP} settings set network.nat.enabled false"), guest.run.call_args_list)

    def test_saved_nickname_is_compared_inside_guest_despite_kernel_output(self):
        guest = mock.Mock()
        guest.run.return_value = "[   18.467126] br-lan: port 1(eth0) entered forwarding state"
        smoke._require_saved_nickname(guest)
        guest.run.assert_called_once_with(
            f'saved_nickname=$({smoke.APP} settings get network.nickname) && '
            "test \"$saved_nickname\" = 'OpenWrt smoke'"
        )
        guest.run.side_effect = RuntimeError("Guest command failed with exit 1")
        with self.assertRaisesRegex(RuntimeError, "Guest command failed with exit 1"):
            smoke._require_saved_nickname(guest)

    def test_isolated_peer_starts_kad_before_directed_ed2k_and_reuses_server(self):
        request = mock.Mock(side_effect=((201, b'{"data":{"id":"42"}}'), (200, b"{}"), (200, b"{}"),
                                         (200, b"{}"), (200, b"{}")))
        endpoint = smoke._start_isolated_lan_peer(request)
        self.assertEqual(smoke._start_isolated_lan_peer(request, endpoint), endpoint)
        start = mock.call("/api/v1/kad/operations/start", {})
        connect = mock.call("/api/v1/servers/42/operations/connect", {})
        self.assertEqual(request.call_args_list, [
            mock.call("/api/v1/servers", {"address": "127.0.0.1", "port": 4761}),
            start, connect, start, connect,
        ])

    def test_isolated_peer_requires_successful_directed_start(self):
        request = mock.Mock(side_effect=((200, b"{}"),
            (503, b'{"error":{"code":"PERSISTENCE_BUSY","message":"fixture-private"}}')))
        evidence = {}
        with self.assertRaisesRegex(RuntimeError, "connect-ed2k"):
            smoke._start_isolated_lan_peer(request, "42", evidence=evidence)
        self.assertEqual(evidence, {"operation": "connect-ed2k", "httpStatus": 503, "errorCode": "PERSISTENCE_BUSY"})

    def test_lan_peer_accepts_at_most_one_emule_info_before_exact_helloanswer(self):
        protocol = smoke.ed2k_wire
        info = bytes([protocol.PROTO_EMULE]) + protocol.encode_frame(protocol.OP_EMULEINFO)[1:]
        answer = protocol.encode_frame(protocol.OP_HELLOANSWER)
        wrong_protocol = bytes([protocol.PROTO_EMULE]) + answer[1:]
        for response, error in (
            (answer, None), (info + answer, None), (info, "response length"),
            (info + info + answer, "marker=0xc5, opcode=0x01"),
            (wrong_protocol, "marker=0xc5, opcode=0x4c"),
        ):
            with (self.subTest(error=error),
                  mock.patch.object(smoke.socket, "create_connection") as connect,
                  mock.patch.object(smoke.socket, "socket") as datagram):
                tcp = connect.return_value.__enter__.return_value
                tcp.makefile.return_value = io.BytesIO(response)
                udp = datagram.return_value.__enter__.return_value
                udp.recv.return_value = smoke.PONG + bytes(2)
                if error:
                    with self.assertRaisesRegex(RuntimeError, error):
                        smoke._lan_probe(14662, 14672)
                    datagram.assert_not_called()
                else:
                    self.assertEqual(smoke._lan_probe(14662, 14672), {"tcpEd2kHelloAnswer": True, "udpKadPong": True})
                    udp.connect.assert_called_once_with(("127.0.0.1", 14672))
                    udp.send.assert_called_once_with(smoke.PING)

    def test_lan_peer_readiness_retries_initial_slirp_reset(self):
        verified = {"tcpEd2kHelloAnswer": True, "udpKadPong": True}
        with (mock.patch.object(smoke, "_lan_probe", side_effect=(ConnectionResetError(), verified)) as probe,
              mock.patch.object(smoke.time, "sleep") as sleep):
            self.assertEqual(smoke._require_lan_peer(14662, 14672), verified)
        self.assertEqual(probe.call_args_list, [mock.call(14662, 14672)] * 2)
        sleep.assert_called_once_with(0.5)

    def test_lan_peer_readiness_stops_after_timeout(self):
        with (mock.patch.object(smoke, "_lan_probe", side_effect=TimeoutError()) as probe,
              mock.patch.object(smoke.time, "monotonic", side_effect=(0, 30)),
              self.assertRaisesRegex(RuntimeError, "eD2K and Kad did not become ready")):
            smoke._require_lan_peer(14662, 14672)
        probe.assert_called_once_with(14662, 14672)

    def test_startup_diagnostics_report_only_bounded_facts(self):
        guest = mock.Mock()
        guest.run.return_value = "exit=127\nlan\nlog\n"
        self.assertEqual(smoke._startup_diagnostics(guest), {
            "daemonRunning": False, "daemonExitCode": 127, "lanAddressPresent": True,
            "restIpv4SocketListening": False, "daemonLogPresent": True,
        })

    def test_qemu_eof_before_login_retains_only_bounded_engine_diagnostic(self):
        guest = smoke.Guest(Path("."), Path("guest.log"), "tcg", (14471, 14662, 14672),
                            smoke.TARGETS["aarch64"], Path("QEMU_EFI.fd"))
        guest.log = mock.Mock()
        guest.process = mock.Mock()
        guest.process.wait.return_value = 1
        diagnostic = (
            b"sensitive serial output\n"
            b"qemu-system-aarch64: could not open /private/host/firmware.img\n"
        )
        with (mock.patch.object(smoke.selectors, "DefaultSelector") as selector,
              mock.patch.object(smoke.os, "read", side_effect=(diagnostic, b""))):
            selector.return_value.__enter__.return_value.select.return_value = [object()]
            with self.assertRaisesRegex(RuntimeError, r"exit status 1.*could not open \[location\]") as failure:
                guest._read(smoke.BOOT_PROMPT, 2)
        self.assertNotIn("sensitive", str(failure.exception))
        self.assertNotIn("/private", str(failure.exception))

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

    def test_arm64_boot_checks_each_architecture_in_guest_despite_serial_noise(self):
        target = smoke.TARGETS["aarch64"]
        guest = smoke.Guest(Path("."), Path("guest.log"), "tcg", (14471, 14662, 14672), target, Path("QEMU_EFI.fd"))
        console = b"\r\nroot@OpenWrt:~# "
        prompt = re.search(smoke.BOOT_PROMPT, console)
        noise = "[   18.467126] br-lan: port 1(eth0) entered forwarding state"
        cpu_check = 'apk_cpu=$(apk --print-arch) && test "$apk_cpu" = aarch64'
        package_check = 'package_arch=$(cat /etc/apk/arch) && test "$package_arch" = aarch64_generic'
        for failure in (None, "apk_cpu", "package_arch"):
            cpu_result = RuntimeError("Guest command failed with exit 1: " + cpu_check) if failure == "apk_cpu" else noise
            package_result = (RuntimeError("Guest command failed with exit 1: " + package_check)
                              if failure == "package_arch" else noise)
            with (self.subTest(failure=failure),
                  mock.patch.object(guest, "_read", return_value=(console, prompt)),
                  mock.patch.object(guest, "run", side_effect=(
                      target.release, "", cpu_result, package_result, "6.12.112", "apk-tools 3.0.5", "storage",
                  )) as run):
                if failure:
                    with self.assertRaisesRegex(RuntimeError, failure):
                        guest.boot()
                else:
                    report = guest.boot()
                    self.assertEqual(report["apkDefaultArchitecture"], "aarch64")
                    self.assertEqual(report["apkPackageArchitecture"], "aarch64_generic")
                expected = [mock.call(cpu_check)]
                if failure != "apk_cpu":
                    expected.append(mock.call(package_check))
                self.assertEqual(run.call_args_list[2:2 + len(expected)], expected)

    def test_firmware_expansion_preserves_the_target_passed_to_qemu(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            firmware = root / smoke.DEFAULT_TARGET.firmware
            firmware.write_bytes(gzip.compress(b"synthetic firmware image"))
            sdk = root / "sdk.tar.zst"
            sdk.write_bytes(b"synthetic SDK")
            package = root / "candidate.apk"
            package.write_bytes(b"synthetic package")
            target = replace(smoke.DEFAULT_TARGET, firmware_sha256=smoke._digest(firmware),
                             sdk_sha256=smoke._digest(sdk))
            args = SimpleNamespace(
                target=target.cpu, accel="tcg", firmware=firmware, sdk=sdk, apk=package, payload=package,
                version="0.1.0", uefi=None, builder_sha="a" * 40, harness_sha="b" * 40,
                work_directory=root / "work", receipt=root / "receipt.json", expected_channel=None,
            )
            ports = (14471, 14662, 14672)
            with (
                mock.patch.dict(smoke.TARGETS, {target.cpu: target}),
                mock.patch.object(smoke.platform, "system", return_value="Linux"),
                mock.patch.object(smoke.platform, "machine", return_value=target.cpu),
                mock.patch.object(smoke, "_require_isolated_host_network"),
                mock.patch.object(smoke.shutil, "which", return_value="present"),
                mock.patch.object(smoke.shutil, "disk_usage", return_value=SimpleNamespace(free=3 * 1024**3)),
                mock.patch.object(smoke.subprocess, "check_output", return_value="QEMU version"),
                mock.patch.object(smoke.subprocess, "run"),
                mock.patch.object(smoke, "_payload_files", return_value={}),
                mock.patch.object(smoke, "_host_ports", return_value=ports),
                mock.patch.object(smoke, "Guest", side_effect=RuntimeError("stop before QEMU")) as guest,
            ):
                with self.assertRaisesRegex(RuntimeError, "stop before QEMU"):
                    smoke._smoke(args, {})
            guest.assert_called_once_with(
                args.work_directory.resolve(), root / "openwrt-console-1.log", "tcg", ports, target, None,
            )
            self.assertEqual((args.work_directory / "firmware.img").read_bytes(), b"synthetic firmware image")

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
            elf = "Class: ELF64\nData: 2's complement, little endian\nMachine: Advanced Micro Devices X86-64\n"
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
