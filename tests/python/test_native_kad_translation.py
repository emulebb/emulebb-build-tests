"""Wire controls for automatic translated port retirement."""

from contextlib import ExitStack
import socket
import struct
import threading
from types import SimpleNamespace

import pytest

from emule_test_harness.native_kad_translation import (
    ExternalTester, TranslationReporter, check_endpoint, check_source, verified_stores, verify_search,
)

pytestmark = pytest.mark.unit
HOST = "127.0.0.1"


def test_external_listener_replays_exact_keyed_bytes_from_the_original_witness():
    with ExitStack() as owned:
        local = owned.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
        external = owned.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
        for sock in (local, external):
            sock.bind((HOST, 0))
            sock.settimeout(2)
        internal = local.getsockname()[1]
        port = external.getsockname()[1]
        round_ = SimpleNamespace(
            bind=HOST, listener=external, port=port, internal=internal, first=None, second=None,
            release=threading.Event(), recovery=True, lock=threading.Lock(), forwarded=[],
        )
        one, two = ExternalTester(HOST, round_), ExternalTester(HOST, round_)
        owned.callback(one.close)
        owned.callback(two.close)
        assert one._keyed_probe_ports(internal, port) == (port, port)
        with pytest.raises(ValueError, match="Reused"):
            one._keyed_probe_ports(internal, port)
        with pytest.raises(ValueError, match="Incorrect"):
            two._keyed_probe_ports(internal, internal)
        round_.release.set()
        assert two._keyed_probe_ports(internal, port) == (port,)
        packet = bytes.fromhex("0234127a5ea09dd919f4a45f77e70fd471420dbdec")
        two._send_keyed_probe(packet, HOST, internal, port)
        assert local.recvfrom(128) == (packet, (HOST, two.udp_port))
        assert round_.forwarded == [(HOST, port, internal)]


def test_silent_reporters_keep_the_index_and_count_identical_translated_stores():
    def direct(overrides):
        tags = {0xFF: 6, 0xFD: 4662, 0x02: 4096, 0xF3: 8, **overrides}
        return b"P" * 16 + bytes([len(tags)]) + b"".join(
            struct.pack("<BHBI", 3, 1, key, value) for key, value in tags.items()
        )

    for invalid in ({0xFF: 1}, {0xFD: 4663}, {0xFC: 4672}, {0xFA: 4700}, {0xF3: 1}):
        with pytest.raises(ValueError, match="type six"):
            check_source(direct(invalid), 4662)
    with ExitStack() as owned:
        reporter = TranslationReporter(HOST, {HOST})
        owned.callback(reporter.close)
        events = []
        reporter.witness = SimpleNamespace(
            observe_ping=lambda address, peer: None, observe_store=lambda *args: events.append(args),
        )
        assert reporter._kad_reply(b"\xe4\x60", (HOST, 4672)) is None
        target = b"T" * 16
        for _ in range(2):
            assert reporter._kad_reply(b"\xe4\x44" + target + direct({}), (HOST, 4672))
        assert len(events) == 2 and events[0] == events[1]
        record = events[0][-1]
        check_source(record, 4662)
        reporter.start()
        verify_search(HOST, reporter, target, 4096, record)
        with pytest.raises(ValueError, match="Independent reader"):
            verify_search(HOST, reporter, target, 4096, record[:-1])


def test_remap_requires_a_new_store_and_two_reads_on_a_common_index():
    tags = {0xFF: 6, 0xFD: 4662, 0x02: 4096, 0xF3: 8}
    record = b"P" * 16 + bytes([len(tags)]) + b"".join(
        struct.pack("<BHBI", 3, 1, key, value) for key, value in tags.items()
    )
    target = b"T" * 16
    with ExitStack() as owned:
        first, stable, last = [TranslationReporter(HOST, {HOST}) for _ in range(3)]
        events = []
        for reporter in (first, stable, last):
            owned.callback(reporter.close)
            reporter.witness = SimpleNamespace(observe_store=lambda *args: events.append((len(events), *args)))
            reporter.start()

        def store(reporter):
            assert reporter._kad_reply(b"\xe4\x44" + target + record, (HOST, 4672))

        def verify(rows, earlier=None):
            return verified_stores(HOST, rows, target, 4096, 4662, earlier=earlier, earliest=2 if earlier else 0)

        store(first)
        store(stable)
        initial = verify(events[:])
        assert list(initial) == [first, stable]
        store(last)
        with pytest.raises(ValueError, match="No original"):
            verify(events[2:], initial)
        with pytest.raises(ValueError, match="time"):
            verify(events[1:], initial)
        store(stable)
        later = verify(events[2:], initial)
        assert list(later) == [last, stable]
        assert later.keys() & initial.keys() == {stable}
        changed = (*events[-1][:4], b"Q" + record[1:])
        with pytest.raises(ValueError, match="publisher"):
            verify([changed], initial)
        with pytest.raises(ValueError, match="No source"):
            verify([], initial)
        # The reader must check even the original contact that will not
        # participate in the second STORE round.
        first._sources.clear()
        with pytest.raises(ValueError, match="Independent reader"):
            verify(events[:2])


def test_endpoint_cannot_substitute_a_gateway_or_an_outbound_observation():
    row = {
        "localAddress": f"{HOST}:4672", "gatewayGrant": None,
        "inbound": {"status": "unknown"}, "advertisedPort": 4672,
    }
    check_endpoint(row, HOST, 4672, None)
    row["advertisedPort"] = 51000
    with pytest.raises(ValueError, match="verified"):
        check_endpoint(row, HOST, 4672, 51000)
    row["inbound"] = {"status": "peer_verified", "externalAddress": f"{HOST}:51000"}
    check_endpoint(row, HOST, 4672, 51000)
    with pytest.raises(ValueError, match="provisional"):
        check_endpoint(row, HOST, 4672, None)
    row["gatewayGrant"] = {"externalAddress": f"{HOST}:51000"}
    with pytest.raises(ValueError, match="gateway"):
        check_endpoint(row, HOST, 4672, 51000)
