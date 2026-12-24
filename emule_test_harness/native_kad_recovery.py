"""Exercise provisional and confirmed changes from a Buddy relay to direct Kad UDP."""

from __future__ import annotations

import hashlib
import re
import socket
import struct
import threading
import time
from contextlib import ExitStack
from pathlib import Path

from . import buddy_callback_probe, ed2k_wire
from .direct_callback_probe import DirectCallbackProbe
from .local_kad_peer import LocalKadPeer
from .native_kad_buddy import OutboundBuddyOffers, sample_callback_route
from .native_kad_rotation import RelayPublication, publication
from .rust_local_ed2k import request_json, wait_for


class RecoveryTester(LocalKadPeer):
    """Hold the second witness while the daemon uses its original Buddy."""

    def __init__(self, bind: str, host: str, round_: RecoveryRound) -> None:
        super().__init__(host, {bind}, firewall_reply="keyed-probe")
        self.round = round_

    def _keyed_probe_ports(self, internal: int, external: int) -> tuple[int, ...]:
        if (internal, external) != (self.round.internal, self.round.external):
            raise ValueError("The second round measured a different port pair")
        with self.round.order_lock:
            if self.round.first is None:
                self.round.first = self
                # Improve the preferred port, then repeat it. Neither packet
                # can be the independent confirmation we are holding back.
                return external, internal, internal
            if self.round.first is self or self.round.second is not None:
                raise ValueError("The daemon reused a tester in the same round")
            self.round.second = self
        if not self.round.release.wait(25):
            raise ValueError("The first tester did not finish the provisional exchange")
        # Only the first witness saw the internal port.
        return (external,)


def refreshed_source(
    reporter: LocalKadPeer, previous: RelayPublication, tcp: int, udp: int,
) -> bytes | None:
    """Read back the originally published identity and target from the same index."""
    row = reporter._sources.get(previous.target, {}).get(previous.record[:16])
    if row is None or row[1] == previous.record:
        return None
    size, record = row
    tags = {k: v for k, v, _ in ed2k_wire.decode_tag_sequence(record[17:], record[16])}
    if (
        size != previous.size or tags.get(0xFF) != 6 or tags.get(0xFD) != tcp
        or tags.get(0xFC) != udp or not (tags.get(0xF3, 0) & 8) or {0xFA, 0xFB, 0xF8}.intersection(tags)
    ):
        raise ValueError("Expected a direct type-six source with the confirmed internal port and no relay")
    return record


def verify_index_answer(bind: str, reporter: LocalKadPeer, previous: RelayPublication, record: bytes) -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as query:
        query.bind((bind, 0))
        query.settimeout(4)
        remote = (reporter.bind_ip, reporter.udp_port)
        query.sendto(b"\xe4\x34" + previous.target + struct.pack("<HQ", 0, previous.size), remote)
        packet, sender = query.recvfrom(65535)
    if sender != remote or packet != b"\xe4\x3b" + reporter.node_id + previous.target + b"\x01\x00" + record:
        raise ValueError("Kad source search did not return only the exact stored publisher record")


def direct_hello(bind: str, udp: int, expected_hash: str, tcp: int) -> dict:
    # Use a new requester after the route changes. Neither of the two helper
    # addresses nor the requester from the relayed callback can stand in for it.
    client = "127.0.5.21"
    with socket.create_server((client, 0)) as listener:
        port = listener.getsockname()[1]
    with DirectCallbackProbe(client, port, b"kd-direct-probe!", connect_options=0) as probe:
        seen = probe.request(
            target_host=bind, target_udp_port=udp, target_label="recovered Rust listener", timeout_seconds=8,
        )["callbackConnection"]
    if seen["userHash"] != expected_hash.upper() or seen["tcpPort"] != tcp:
        raise ValueError("Unexpected direct callback identity or TCP port")
    return {"identityMatched": True, "tcpPort": tcp}


def provisional(lines: list[str], peer: str | None, internal: int, external: int) -> bool | None:
    """Both probes and the repeat must be processed before the second tester is released."""
    if any("Kad UDP firewall check completed from" in line for line in lines):
        raise ValueError("One tester incorrectly opened the UDP route")
    if peer is None:
        return None
    recorded = [line for line in lines if f"recorded Kad UDP firewall packet from {peer} " in line]
    ignored = [line for line in lines if f"ignored unrelated Kad UDP firewall packet from {peer} " in line]
    if len(recorded) != 2 or len(ignored) != 1:
        return None
    for line, port in zip(recorded + ignored, (external, internal, internal), strict=True):
        if "error_code=0" not in line or not re.search(rf"\budp_port={port}\b", line):
            raise ValueError("Wrong UDP recovery packet order or tester error")
    return True


def confirmed_source(status: dict) -> dict | None:
    """An index receiving STORE alone does not settle the publisher's five-hour clock."""
    publish = status["runtimeDiagnostics"]["kadPublish"]
    keys = ("itemCount", "activeSourcePublishes", "sourcePublishedTotal", "sourceAckedContactsTotal")
    facts = {key: publish[key] for key in keys}
    if any(type(value) is not int or value < 0 for value in facts.values()):
        raise ValueError("Invalid source publication counters")
    if (
        facts["itemCount"] == 1 and facts["activeSourcePublishes"] == 0
        and facts["sourcePublishedTotal"] == 1 and facts["sourceAckedContactsTotal"] > 0
    ):
        return facts
    return None


class RecoveryRound:
    """Use fresh TCP helpers and the public recheck operation on the same running daemon."""

    def __init__(
        self, owned: ExitStack, *, bind: str, tcp: int, internal: int, external: int, output: Path, arm,
    ) -> None:
        self.bind = bind
        self.tcp = tcp
        self.internal = internal
        self.external = external
        self.output = output
        self.arm = arm
        self.first = None
        self.second = None
        self.order_lock = threading.Lock()
        self.release = threading.Event()
        self.testers = []
        for network in (3, 4):
            tester = RecoveryTester(bind, f"127.0.{network}.21", self)
            owned.callback(tester.close)
            self.testers.append(tester)
            tester.start()
        owned.callback(self.release.set)

    def _lines(self):
        with self.output.open("rb") as trace:
            trace.seek(self.offset)
            return trace.read().decode("utf-8", errors="replace").splitlines()

    def _provisional(self) -> bool | None:
        peer = None
        if self.first is not None and self.second is not None:
            peer = f"{self.first.bind_ip}:{self.first.udp_port}"
        return provisional(self._lines(), peer, self.internal, self.external)

    def start(self, base, api_key, reporters, file_hash, buddy):
        target = buddy_callback_probe._kad_uint128_wire_bytes(bytes.fromhex(file_hash), "source target")
        for reporter in reporters:
            previous = publication(reporter, target, buddy)
            if previous:
                self.index, self.previous = reporter, previous
                break
        else:
            raise ValueError("The first source did not name the active Buddy")
        # A cancelled in-flight STORE retries immediately and can mask a stale
        # relay entry. Require the daemon to have committed the first result.
        self.settled = wait_for(
            lambda: confirmed_source(request_json(base, "GET", "/api/v1/status", api_key)),
            timeout_seconds=50, interval_seconds=0.4, retry_exceptions=(),
            description="single relay source acknowledged and no longer in flight",
        )
        self.offset = self.output.stat().st_size
        self.arm(tuple(self.testers))
        request_json(base, "POST", "/api/v1/kad/operations/recheck-firewall", api_key, {})
        wait_for(
            self._provisional, timeout_seconds=40, interval_seconds=0.15, retry_exceptions=(),
            description="one open tester, repeated packet and held independent confirmation",
        )
        if sample_callback_route(self.bind, self.tcp) != (buddy, False):
            raise ValueError("The first tester changed the callback route before confirmation")
        if publication(self.index, target, buddy) != self.previous:
            raise ValueError("The original stored source changed before independent confirmation")

    def finish(self, offers: OutboundBuddyOffers, user_hash: str) -> dict:
        if not self._provisional() or self.second.evidence().get("keyedUdpProbeReplies"):
            raise ValueError("Early confirmation while the original Buddy was relaying")
        started = time.monotonic()
        self.release.set()

        def confirmed():
            peer = f"{self.second.bind_ip}:{self.second.udp_port}"
            for line in self._lines():
                if "Kad UDP firewall check completed from" in line:
                    if (
                        f"from {peer} " not in line or "helpers_succeeded=2" not in line
                        or "external_udp_port=0" not in line
                    ):
                        raise ValueError("The second tester did not confirm the preferred internal port")
                    return True
            return None

        wait_for(
            confirmed, timeout_seconds=12, interval_seconds=0.1, retry_exceptions=(),
            description="distinct second tester opens the verified route",
        )
        witnesses = []
        for tester, count in ((self.first, 3), (self.second, 1)):
            row = tester.evidence()
            if row.get("keyedUdpProbeReplies") != count or row["firewallRequestDetails"] != [{
                "internalPort": self.internal, "externalPort": self.external,
                "senderKeyPresent": True, "priorUdp": False,
            }]:
                raise ValueError("Tester was biased, reused or sent a different number of probes")
            witnesses.append(row)

        wait_for(
            lambda: True if offers.reserve_disconnected.is_set() else None,
            timeout_seconds=45, interval_seconds=0.25, description="Rust releases its established Buddy",
        )
        if offers.close_reserve.is_set() or sample_callback_route(self.bind, self.tcp) != (None, True):
            raise ValueError("The daemon did not advertise a direct callback after releasing its Buddy")
        callback = direct_hello(self.bind, self.internal, user_hash, self.tcp)
        record = wait_for(
            lambda: refreshed_source(self.index, self.previous, self.tcp, self.internal),
            timeout_seconds=140, interval_seconds=0.5, retry_exceptions=(),
            description="same hash and publisher changes from relay to direct on the original index",
        )
        verify_index_answer(self.bind, self.index, self.previous, record)
        return {
            "settledBeforeRecovery": self.settled,
            "directCallback": callback, "sourceSearchMatched": True,
            "testerWitnesses": witnesses, "distinctTesters": 2, "firstProbePort": self.external,
            "preferredPort": self.internal, "duplicateIgnored": True, "relayUntilConfirmation": True,
            "releasedByDaemon": True, "directHello": True, "sameIndex": True, "sourceType": 6,
            "previousSha256": self.previous.digest(), "directSha256": hashlib.sha256(record).hexdigest(),
            "refreshSeconds": round(time.monotonic() - started, 3),
        }
