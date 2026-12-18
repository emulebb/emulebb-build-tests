from io import BytesIO
import lzma
from pathlib import Path
import tarfile

import pytest

from emule_test_harness import armv7_userspace_boot, riscv64_storage_probe


def test_signed_storage_modules_keep_requested_order_and_check_machine(monkeypatch):
    raw = BytesIO()
    elf = b"\x7fELF\x02\x01\x01" + bytes(9) + b"\x01\0\xf3\0" + bytes(64)
    with tarfile.open(fileobj=raw, mode="w") as archive:
        for name in ("filesystem", "driver"):
            compressed = lzma.compress(elf)
            item = tarfile.TarInfo(f"./usr/lib/modules/version/kernel/modules/{name}.ko.xz")
            item.size = len(compressed)
            archive.addfile(item, BytesIO(compressed))

    monkeypatch.setattr(armv7_userspace_boot, "_package_tar", lambda _: raw.getvalue())
    requested = (("driver", "modules"), ("filesystem", "modules"))
    package = Path("signed.deb")
    extract = armv7_userspace_boot._extract_storage_modules
    assert list(extract(package, "version", requested, elf_class=2, machine=243, max_bytes=128).items()) == [
        ("driver", elf), ("filesystem", elf),
    ]
    with pytest.raises(ValueError, match="wrong ELF identity or size"):
        extract(package, "version", requested, elf_class=2, machine=21, max_bytes=128)


def test_storage_proof_requires_both_exact_witness_and_shutdown(tmp_path):
    console = tmp_path / "guest-console.log"
    witness = b"EMULEBB_RISCV64_STORAGE riscv64 6.12.117+deb13-riscv64 ext4 lo\r\n"
    exit_ok = b"EMULEBB_GUEST_TEST_EXIT=0\r\n"
    shutdown = b"[    3.253413] reboot: Power down\r\n"
    console.write_bytes(witness + exit_ok)
    with pytest.raises(RuntimeError, match="clean shutdown"):
        riscv64_storage_probe._serial_proof(console)
    console.write_bytes(witness + witness + exit_ok + shutdown)
    with pytest.raises(RuntimeError, match="clean shutdown"):
        riscv64_storage_probe._serial_proof(console)
    console.write_bytes(witness + exit_ok + shutdown)
    assert riscv64_storage_probe._serial_proof(console)["persistedAcrossRemount"] is True
