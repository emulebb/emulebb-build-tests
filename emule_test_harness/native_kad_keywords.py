"""RUST-BUG-641: observe native Kad keyword serving and requesting separately.

Only launched via local-kad-mixed-client-swarm. The scripted peer offers the
whole corpus, never an emulation of a native client's filtering. Hash 6 has two
filename tags on receipt and unequal votes on disk. No eD2K server search.
"""

from __future__ import annotations

import hashlib
import ipaddress
import re
import socket
import struct
import threading
import time
import zlib
from contextlib import ExitStack
from pathlib import Path

from . import amule_client, ed2k_wire as wire, native_kad_interop, native_kad_network
from .buddy_callback_probe import _kad_uint128_wire_bytes
from .inbound_kad_publish import _kad_tag, _kad_text
from .local_kad_peer import LocalKadPeer
from .rust_local_ed2k import wait_for
from .scripted_actions import _md4_digest

# Same corpus, payloads and IDs as emulebb-core/kad_public_search/tests/keyword_phrases.rs.
FILES = {
    1: ("sample Alpha Beta.bin",),
    2: ("sample Alpha.Beta.bin",),
    3: ("sample Alpha-Beta.bin",),
    4: ("sample Alpha Other Beta.bin",),
    5: ("sample Beta Alpha.bin",),
    6: ("sample Alpha Beta alternate.bin", "sample Alpha Other Beta alternate.bin"),
    7: ("sample Delta.bin",),
}
TARGET = _kad_uint128_wire_bytes(_md4_digest(b"sample"), "keyword")
SIZE_TAG = _kad_tag(wire.TAGTYPE_UINT32, wire.FT_FILESIZE, struct.pack("<I", 4096))
QUERIES = {"quoted": 'sample "Alpha Beta"', "negated": 'sample NOT "Alpha Beta"', "ordinary": "sample Alpha Beta"}
EXPRESSIONS = {
    "control": b"",
    "quoted": b'\x01\x13\x00sample "Alpha Beta"',
    "negated": b'\x00\x02\x01\x06\x00sample\x01\x0c\x00"Alpha Beta"',
    "ordinary": b"\x01\x11\x00sample Alpha Beta",
}
# Only the native pure-AND encoder may drop the lookup key (SearchResultsWnd.cpp,
# SearchPacket.cpp). All serving indexes receive the exact Rust payload above.
SHORTENED = {"quoted": b'\x01\x0c\x00"Alpha Beta"', "ordinary": b"\x01\x0a\x00Alpha Beta"}
ALL = tuple(FILES)
ORDINARY = (1, 2, 3, 4, 5, 6)
STOCK = {"quoted": (1,), "negated": (2, 3, 4, 5, 6, 7), "ordinary": ORDINARY}
AMULE = {"quoted": (1, 2, 3), "negated": (4, 5, 6, 7), "ordinary": ORDINARY}
# Before aMule #3082 the index tokenized the words independently. This is
# strictly a source prediction. The current-build adapter must not label an
# unadmitted historical binary as observed.
AMULE_320 = {"quoted": ORDINARY, "negated": (7,), "ordinary": ORDINARY}


def _index(node_id: bytes, now: int) -> bytes:
    """Indexed.cpp and Entry.cpp, shared key_index.dat v3 (before AICH)."""
    expires = now + 3600
    data = bytearray(struct.pack("<II", 3, expires) + node_id + struct.pack("<I", 1) + TARGET)
    data += struct.pack("<I", len(FILES))
    for key, names in FILES.items():
        data += bytes([key]) * 16 + struct.pack("<III", 1, expires, len(names))
        for i, name in enumerate(names):
            raw = name.encode()
            votes = 2 if i == len(names) - 1 else 1
            data += struct.pack("<H", len(raw)) + raw + struct.pack("<I", votes)
        data += struct.pack("<I", len(names) + 1)
        for voter in range(1, len(names) + 2):
            data += struct.pack("<II", int(ipaddress.IPv4Address(f"192.0.2.{voter}")), now)
        data += b"\x01" + SIZE_TAG
    return bytes(data)


def _request(expr: bytes) -> bytes:
    return b"\xe4\x33" + TARGET + struct.pack("<H", 0x8000 if expr else 0) + expr


def _offer(node_id: bytes, last: int) -> bytes:
    # Put a positive control last so the UI cannot appear complete after
    # reading only the first row of the result packet.
    data = bytearray(b"\xe4\x3b" + node_id + TARGET + struct.pack("<H", len(FILES)))
    for key in sorted(FILES, key=lambda value: value == last):
        names = FILES[key]
        data += bytes([key]) * 16 + bytes([len(names) + 1])
        for name in names:
            data += _kad_text(wire.FT_FILENAME, name.encode())
        data += SIZE_TAG
    return bytes(data)


def _results(packet: bytes, sender: bytes) -> list[str]:
    if packet.startswith(b"\xe5\x3b"):
        decoder = zlib.decompressobj()
        packet = b"\xe4\x3b" + decoder.decompress(packet[2:], 4096)
        if not decoder.eof or decoder.unused_data:
            raise ValueError("Invalid or oversized packed Kad results")
    reader = wire._Reader(packet)
    if reader.take(34) != b"\xe4\x3b" + sender + TARGET:
        raise ValueError("Wrong native Kad response, sender or target")
    count = reader.u16()
    if not 1 <= count <= len(FILES):
        raise ValueError("Unexpected native result count")
    names = []
    for _ in range(count):
        identity = reader.take(16)
        tags = [wire._decode_tag(reader) for _ in range(reader.u8())]
        values = [value for tag, value in tags if tag == wire.FT_FILENAME]
        if (len(values) != 1 or identity != bytes([identity[0]]) * 16
                or values[0] not in FILES.get(identity[0], ())
                or [value for tag, value in tags if tag == wire.FT_FILESIZE] != [4096]):
            raise ValueError("Unexpected native result hash, name or size")
        names.append(values[0])
    if reader.remaining:
        raise ValueError("Trailing native result bytes")
    return sorted(names)


def _confirm_kad(peer, lab) -> None:
    # A first outgoing bootstrap does not mean the native UI is connected.
    # Wait for actual packet processing before issuing the UI/EC search.
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
        udp.bind((lab.daemon, 0))
        udp.connect(native_kad_network._test_endpoint(peer.bind_ip, peer.udp_port))
        udp.settimeout(5)
        udp.send(b"\xe4\x60")
        if udp.recv(32) != b"\xe4\x61" + struct.pack("<H", udp.getsockname()[1]):
            raise ValueError("Native Kad did not confirm the isolated endpoint")


def _serve(peer, lab, expected: dict, report: dict) -> None:
    # A new socket per case prevents a late answer for the same target being
    # mistaken for the next query. Each INDEX request expects a nonempty page.
    endpoint = native_kad_network._test_endpoint(peer.bind_ip, peer.udp_port)
    with ExitStack() as sockets:
        for case, expr in EXPRESSIONS.items():
            request = _request(expr)
            ids = ALL if case == "control" else expected[case]
            row = report[case] = {"requestHex": request.hex(), "expected": _names(ids)}
            udp = sockets.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
            udp.bind((lab.daemon if case == "control" else lab.helpers[0], 0))
            udp.connect(endpoint)
            udp.settimeout(5)
            udp.send(request)
            response = udp.recv(4096)
            row["responseSha256"] = hashlib.sha256(response).hexdigest()
            row["observed"] = _results(response, peer.node_id)


def _names(ids) -> list[str]:
    return sorted(FILES[key][-1] for key in ids)


class KeywordPeer(LocalKadPeer):
    """Answer only a matching native client's real restrictive search."""

    def __init__(self, ip, native, probe):
        super().__init__(ip, {native.bind_ip})
        self.endpoint = (native.bind_ip, native.udp_port)
        self.probe = probe
        self.node_id = TARGET[:-1] + bytes([TARGET[-1] ^ int(ip.split(".")[-1])])

    def _kad_reply(self, packet, peer):
        if packet[:2] != b"\xe4\x33":
            return super()._kad_reply(packet, peer)
        if peer != self.endpoint or self.probe.case == "index":
            return None
        return self.probe.answer(packet, self.node_id)


class PhraseProbe:
    def __init__(self, case: str, report: dict):
        self.case = case
        self.report = report
        self.last = 7 if case == "negated" else 1
        self._lock = threading.Lock()
        self.requested = threading.Event()

    def witness(self, ip, peer):
        return KeywordPeer(ip, peer, self)

    def seed(self, config: Path, peer) -> None:
        index = config / "key_index.dat"
        if index.exists():
            raise ValueError("A native phrase run requires a fresh profile without a Kad index")
        if self.case == "index":
            index.write_bytes(_index(peer.node_id, int(time.time())))

    def answer(self, packet: bytes, node_id: bytes) -> bytes | None:
        accepted = [_request(EXPRESSIONS[self.case])]
        if self.case in SHORTENED:
            accepted.append(_request(SHORTENED[self.case]))
        with self._lock:
            self.report.setdefault("requestHex", packet[:128].hex())
            if packet not in accepted:
                self.report["unexpectedRequest"] = packet[:128].hex()
                self.requested.set()
                return None
            response = _offer(node_id, self.last)
            digest = hashlib.sha256(response).hexdigest()
            self.report.setdefault("offers", {})[node_id.hex()] = digest
            self.requested.set()
            return response

    def stock(self, owned, dtt):
        ui = dtt.load_script_module("stock_kad_phrase_ui", "search-ui-live.py")
        hwnd = dtt.live_common.wait_for_main_window(self.app).handle
        handle = ui.open_process(ui.win32process.GetWindowThreadProcessId(hwnd)[1])
        owned.callback(ui.close_process, handle)
        ui.start_search_from_ui(hwnd, QUERIES[self.case], ui.SEARCH_TYPE_KADEMLIA)

        def results():
            table = ui.find_control(hwnd, ui.IDC_SEARCHLIST, "SysListView32")
            count = ui.get_list_count(table)
            if not 0 <= count <= len(FILES):
                raise ValueError("Unrelated stock search results")
            rows = [ui.get_search_result_row(handle, table, i) for i in range(count)]
            for row in rows:
                if not any(row["name"] in names and row["hash"] == (bytes([key]) * 16).hex()
                           for key, names in FILES.items()):
                    raise ValueError("Unexpected stock search result hash or name")
            return sorted(row["name"] for row in rows)

        return results

    def amule(self, args):
        def command(text):
            return amule_client.run_command(
                self.control, ec_port=self.ec_port, ec_password=args.api_key, command=text, timeout_seconds=10,
            )

        command("search kad " + QUERIES[self.case])
        return lambda: _amule_results(command("results"))

    def observe(self, owned, dtt, args, stock: bool) -> None:
        self.report.update(query=QUERIES[self.case], expected=_names(STOCK[self.case] if stock else ALL))
        read = self.stock(owned, dtt) if stock else self.amule(args)
        if not self.requested.wait(timeout=45):
            raise TimeoutError("No native Kad keyword request reached an isolated witness")
        if "unexpectedRequest" in self.report:
            raise ValueError("Native client changed the target or restrictive payload")

        def result_page():
            observed = self.report["observed"] = read()
            return observed if FILES[self.last][-1] in observed else None

        wait_for(result_page, timeout_seconds=20, interval_seconds=0.5, retry_exceptions=(),
                 description="last positive control on the native results page")


def _amule_results(text: str) -> list[str]:
    # TextClient.cpp::ShowResults exposes filenames and sizes, not file hashes.
    rows = [line for line in text.splitlines() if re.match(r"^\d+\.\s", line)]
    if len(rows) > len(FILES):
        raise ValueError("Unrelated aMule search results")
    names = []
    for row in rows:
        match = re.fullmatch(r"\d+\.\s+(.+?)\s+0\.004\s+\d+\s*", row)
        if not match or not any(match[1] in options for options in FILES.values()):
            raise ValueError("Unexpected aMule result name or size")
        names.append(match[1])
    return sorted(names)


def observe(*, dtt, paths, args, stock_seed, report: dict) -> None:
    stock = args.native_keyword_phrases == "stock"
    if not stock and not args.amule_revision:
        raise ValueError("Supply the reviewed official aMule revision")
    report.update(
        targetWireHex=TARGET.hex(), files=FILES, serving={}, requesting={},
        amule320SourceOnly={
            "revision": "0db738ed62ae660de2970db494976ca592bd878b",
            "serving": {key: _names(ids) for key, ids in AMULE_320.items()},
            "requesting": {key: _names(ALL) for key in QUERIES},
        },
    )
    with ExitStack() as network:
        lab = native_kad_network.acquire(network, dtt.AMULE_BROWSE_HIGH_ID_NETWORK, reader_seeds=True)
        # Separate profiles prevent local index hits or a previous in-flight
        # search for the same keyword from satisfying a requester assertion.
        for case in ("index", *QUERIES):
            with ExitStack() as owned:
                row = {}
                if case == "index":
                    report["indexClient"] = row
                else:
                    report["requesting"][case] = row
                probe = PhraseProbe(case, row)
                peer = native_kad_interop.start_native_helper(
                    owned, dtt=dtt, paths=paths, args=args, identity="stock_emule" if stock else "amule",
                    seed_dir=stock_seed, hosts=lab.reader_hosts, report=row, phrase_probe=probe,
                )
                _confirm_kad(peer, lab)
                if case == "index":
                    _serve(peer, lab, STOCK if stock else AMULE, report["serving"])
                else:
                    probe.observe(owned, dtt, args, stock)
    for role in ("serving", "requesting"):
        for case, row in report[role].items():
            if row["observed"] != row["expected"] or "unexpectedRequest" in row:
                raise ValueError(f"Native Kad {role} diverged for {case}, see the separate observed and expected rows")
