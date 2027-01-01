from __future__ import annotations

import io
import json
import socket
import sqlite3
import struct
import zlib
from contextlib import ExitStack, closing
from dataclasses import replace
from types import SimpleNamespace

import pytest

from emule_test_harness import rust_shared_library_io as campaign
from emule_test_harness import rust_shared_library_kad_discovery as subject
from emule_test_harness.inbound_kad_publish import _kad_tag, _kad_text

pytestmark = pytest.mark.unit

PEER = subject.Peer(
    "127.0.0.1", "127.0.0.3", "127.0.0.4", 12001, bytes(range(16)), bytes(range(16, 32)), 12002, 12003,
)
SOURCE = subject.Probe(bytes(range(32, 48)), 16384, "file-000021.bin")
KEYWORD = replace(SOURCE, keyword="000021")
ENDPOINT = (PEER.seed_ip, PEER.seed_port)


def _reply(probe, *, port=12002, title=None, empty=False):
    header = b"\xe4\x3b" + PEER.seed_id + probe.target
    if empty:
        return header + b"\x00\x00"
    tags = [_kad_tag(3, 2, struct.pack("<I", probe.size))]
    if probe.keyword:
        entry = subject.wire_id(probe.file_hash, "file")
        tags.append(_kad_text(1, (title or probe.name).encode("ascii")))
    else:
        entry = subject.wire_id(PEER.publisher, "user")
        tags += [
            _kad_tag(9, 0xff, b"\x01"), _kad_tag(3, 0xfe, socket.inet_aton(PEER.address)[::-1]),
            _kad_tag(8, 0xfd, struct.pack("<H", port)), _kad_tag(8, 0xfc, struct.pack("<H", PEER.udp_port)),
        ]
    return header + b"\x01\x00" + entry + bytes([len(tags)]) + b"".join(tags)


class Socket:
    def __init__(self, *replies):
        self.replies = iter(replies)
        self.sent = []

    def sendto(self, packet, endpoint):
        self.sent.append((packet, endpoint))

    def settimeout(self, delay):
        assert 0 < delay <= subject.REPLY_TIMEOUT

    def recvfrom(self, size):
        reply = next(self.replies, None)
        if reply is None:
            raise socket.timeout()
        return reply

    def bind(self, endpoint):
        assert endpoint == (PEER.reader_ip, 0)

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return None


def test_stopped_reporter_summary_keeps_repeated_stores_separate_from_distinct_targets():
    def reporter(publishes, targets, rejects=0):
        def evidence():
            return {"sourcePublishes": publishes, "sourceShapes": [{"target": value} for value in targets],
                    "capacityRejects": rejects, "lastSourceReplyHex": "private"}

        return SimpleNamespace(evidence=evidence)

    reporters = [reporter(3, ["shared", "only-here"]), reporter(1, ["shared"], 2),
                 SimpleNamespace(evidence=lambda: {"sourceShapes": []})]
    proof = subject.PublicationWitnesses(PEER.udp_port, None, reporters, PEER.seed_ip, PEER.reader_ip)
    assert proof.stopped_source_summary() == {
        "reporters": 3, "reportersWithSources": 2, "sourcePublishes": 4, "capacityRejects": 2, "distinctTargets": 2,
    }


def test_publication_helpers_are_reserved_for_the_selected_node_lookup():
    from emule_test_harness.local_kad_peer import LocalKadPeer

    target = (PEER.address, PEER.udp_port)
    helper = SimpleNamespace(bind_ip="127.0.0.3", udp_port=3030, tcp_port=3031, node_id=b"H" * 16)
    reporter = LocalKadPeer(
        PEER.address, {PEER.address}, referral_peer=target,
        route_referrals=lambda _: (helper,), node_only_referrals=True,
    )
    try:
        request = b"\xe4\x21\x0b" + b"Q" * 16 + reporter.node_id
        assert reporter._kad_reply(request, ENDPOINT)[18] == 0
        assert reporter._kad_reply(request.replace(b"\x0b", b"\x04", 1), target)[18] == 0
        assert reporter._kad_reply(request, target)[18] == 1
        reporter._kad_reply(b"\xe4\x60", ENDPOINT)
        assert not reporter.reported_referral_port
        reporter._kad_reply(b"\xe4\x60", target)
        assert reporter.reported_referral_port
    finally:
        reporter.close()


def test_only_store_requests_from_publisher_receive_the_live_index(tmp_path):
    from emule_test_harness.local_kad_peer import LocalKadPeer

    database = tmp_path / "seed.db"
    with closing(sqlite3.connect(database)) as connection:
        connection.execute("CREATE TABLE local_identities(identity_kind TEXT, public_identity BLOB)")
        connection.execute("INSERT INTO local_identities VALUES('kad-node-id', ?)", (PEER.seed_id,))
        connection.commit()
    target = (PEER.address, PEER.udp_port)
    peer = LocalKadPeer(
        PEER.address, {PEER.address, PEER.seed_ip}, referral_peer=target, node_only_referrals=True,
    )
    try:
        proof = subject.PublicationWitnesses(PEER.udp_port, peer, [peer], PEER.seed_ip, PEER.reader_ip)
        request = b"\xe4\x21\x04" + b"Q" * 16 + peer.node_id
        response = b"\xe4\x29" + b"Q" * 16
        assert peer._kad_reply(request, target) == response + b"\0"
        proof.advertise_index(database, PEER.seed_port, 12345)
        for other in (ENDPOINT, (PEER.address, PEER.udp_port + 1)):
            assert peer._kad_reply(request, other) == response + b"\0"
        for opcode in (0x0B, 0x02):
            assert peer._kad_reply(request[:2] + bytes([opcode]) + request[3:], target) == response + b"\0"
        assert peer._kad_reply(request, target) == (
            response + b"\1" + PEER.seed_id + socket.inet_aton(PEER.seed_ip)[::-1]
            + struct.pack("<HHB", PEER.seed_port, 12345, 9)
        )
        assert peer.store_referrals_sent == 1
        assert not peer.reported_referral_port
    finally:
        peer.close()


def test_lan_startup_verification_requires_fresh_keyed_reply_for_the_publisher():
    details = {"internalPort": PEER.udp_port, "externalPort": 0, "priorUdp": False, "senderKeyPresent": True}
    data = {"firewallRequestDetails": [details], "keyedUdpProbeReplies": 1, "unbiasedRequests": 1}
    tester = SimpleNamespace(evidence=lambda: data)
    reporters = [SimpleNamespace(reported_referral_port=True) for _ in range(2)]
    proof = subject.PublicationWitnesses(PEER.udp_port, tester, reporters, PEER.seed_ip, PEER.reader_ip)
    assert proof.evidence()["ok"] is False
    proof.armed.set()
    assert proof.evidence()["ok"] is True
    for key, value in (("priorUdp", True), ("internalPort", PEER.seed_port),
                       ("externalPort", 4123), ("senderKeyPresent", False)):
        data["firewallRequestDetails"] = [{**details, key: value}]
        assert proof.evidence()["ok"] is False
    data["firewallRequestDetails"] = [details]
    reporters[0].reported_referral_port = False
    assert proof.evidence()["ok"] is False
    reporters[0].reported_referral_port = True
    data["keyedUdpProbeReplies"] = 0
    assert proof.evidence()["ok"] is False


@pytest.fixture
def publication_pool(monkeypatch):
    """Exercise real referral and TCP handling without threads, aliases or outbound packets."""
    now = [0.0]
    started = []

    class Peer(subject.LocalKadPeer):
        def __init__(self, host, allowed, **options):
            super().__init__(PEER.address, allowed, **options)
            self.bind_ip = host

        def start(self):
            started.append(self)

        def _send_keyed_probe(self, packet, host, internal, port):
            assert packet and host == PEER.address and port == internal

    def release():
        for peer in started:
            assert peer._udp.fileno() == peer._tcp.fileno() == peer._http.socket.fileno() == -1

    def acquire(owned, count):
        owned.callback(release)
        return [f"127.0.0.{i + 2}" for i in range(count)]

    monkeypatch.setattr(subject.native_kad_network, "acquire_private_peers", acquire)
    monkeypatch.setattr(subject, "LocalKadPeer", Peer)
    monkeypatch.setattr(subject, "time", SimpleNamespace(monotonic=lambda: now[0]))
    with ExitStack() as owned:
        def start(seconds):
            proof = subject.start_publication_witnesses(owned, PEER.address, PEER.udp_port, observe_seconds=seconds)
            assert len(started) == 11 + len(proof.renewals)
            assert len(proof.endpoints) == len(proof.reporters) == 10
            for peer in proof.reporters[:2]:
                peer._kad_reply(b"\xe4\x60", (PEER.address, PEER.udp_port))
            return proof

        yield start, now


def _request_probe(tester, port=PEER.udp_port):
    hello = b"\xe3" + struct.pack("<I", 24) + b"\x01\x10" + bytes(22)
    check = b"\xc5" + struct.pack("<I", 9) + b"\xa7" + struct.pack("<HHI", port, 0, 1234)
    tester._handle_tcp(SimpleNamespace(recv=io.BytesIO(hello + check).read, sendall=lambda _: None), PEER.address)


def _arm_and_verify(proof):
    assert not proof.referrals(bytes(16)) and not proof.renewal_evidence()["ok"]
    proof.armed.set()
    assert proof.referrals(bytes(16)) == (proof.tester,)
    _request_probe(proof.tester)
    assert proof.evidence()["ok"] and proof.renewal_evidence()["ok"]
    assert proof.renewal_evidence()["verifiedReplies"] == 1


@pytest.mark.parametrize("seconds", [0, 300])
def test_short_observations_reserve_only_the_startup_tester(publication_pool, seconds):
    start, now = publication_pool
    proof = start(seconds)
    assert not proof.renewals
    _arm_and_verify(proof)
    now[0] = 3600
    assert not proof.referrals(bytes(16))


def test_fresh_node_referral_is_withheld_until_renewal_and_never_handles_store(publication_pool):
    start, now = publication_pool
    proof = start(21600)
    assert len(proof.renewals) == 8
    now[0] = 137
    _arm_and_verify(proof)
    reporter = proof.reporters[0]
    target = (PEER.address, PEER.udp_port)
    node = b"\xe4\x21\x0b" + bytes(16) + reporter.node_id
    store = b"\xe4\x21\x04" + bytes(16) + reporter.node_id
    reporter.store_referral = subject.StoreReferral(proof.seed_ip, PEER.seed_port, 12345, PEER.seed_id)
    now[0] += 3594
    assert reporter._kad_reply(node, target)[18] == 0
    now[0] += 1
    fresh = proof.renewals[0]
    assert reporter._kad_reply(node, (proof.seed_ip, PEER.seed_port))[18] == 0
    assert reporter._kad_reply(node, target)[18:35] == b"\x01" + fresh.node_id
    assert proof.referrals(b"Q" * 16) == (fresh,)
    assert reporter._kad_reply(store, target)[18:35] == b"\x01" + PEER.seed_id
    assert fresh._kad_reply(b"\xe4\x44", target) is None
    now[0] += 5
    _request_probe(fresh)
    assert not proof.referrals(bytes(16))
    assert proof.evidence()["ok"]
    evidence = proof.renewal_evidence()
    assert evidence["ok"] and evidence["distinctPortReporters"] == 2
    assert evidence["verifiedReplies"] == evidence["distinctTesters"] == 2
    assert evidence["maximumGapSeconds"] == 3600 and evidence["lastReplyAgeSeconds"] == 0


def test_unusable_tester_turns_over_and_pool_exhaustion_is_explicit(publication_pool):
    start, now = publication_pool
    proof = start(3600)
    _arm_and_verify(proof)
    now[0] += 3600
    for peer in proof.renewals:
        assert proof.referrals(bytes(16)) == (peer,)
        peer._known_udp_ips.add(PEER.address)
        peer._counts["priorUdpPackets"] += 1
    assert not proof.referrals(bytes(16))
    evidence = proof.renewal_evidence()
    assert not evidence["ok"] and evidence["poolExhausted"]
    assert evidence["verifiedReplies"] == 1 and evidence["biasedRequests"] == 0


@pytest.mark.parametrize("fault", ["stale", "biased", "port", "duplicate"])
def test_bad_or_replayed_probes_do_not_advance_renewal(publication_pool, fault):
    start, now = publication_pool
    proof = start(21600)
    _arm_and_verify(proof)
    now[0] += 3600
    peer, = proof.referrals(bytes(16))
    if fault == "stale":
        now[0] += 120
        assert proof.referrals(bytes(16)) == (proof.renewals[1],)
    elif fault == "biased":
        peer._known_udp_ips.add(PEER.address)
    elif fault == "duplicate":
        peer = proof.tester
    _request_probe(peer, PEER.udp_port + (fault == "port"))
    evidence = proof.renewal_evidence()
    assert not evidence["ok"] and evidence["rejectedReplies"] == 1
    assert evidence["verifiedReplies"] == evidence["distinctTesters"] == 1
    assert evidence["biasedRequests"] == int(fault == "biased")


def test_failed_send_does_not_count_as_a_verified_reply(publication_pool, monkeypatch):
    start, now = publication_pool
    proof = start(21600)
    _arm_and_verify(proof)
    now[0] += 3600
    peer, = proof.referrals(bytes(16))

    def fail(*args):
        raise OSError("failed probe")

    monkeypatch.setattr(subject.LocalKadPeer, "_send_keyed_probe", fail)
    with pytest.raises(OSError, match="failed probe"):
        _request_probe(peer)
    assert proof.renewal_evidence()["verifiedReplies"] == 1
    now[0] += 120
    assert proof.referrals(bytes(16)) == (proof.renewals[1],)


def test_seven_day_rotation_is_bounded_and_preserves_prior_udp_history(publication_pool):
    start, now = publication_pool
    proof = start(7 * 86400)
    assert len(proof.renewals) == 9
    _arm_and_verify(proof)
    first, *rest = proof.renewals
    for hour in range(168):
        now[0] += 3600
        peer, = proof.referrals(bytes(16))
        assert peer is (first if hour == 0 else rest[(hour - 1) % len(rest)])
        _request_probe(peer)
        if hour == 0:
            first._known_udp_ips.add(PEER.address)
            first._counts["priorUdpPackets"] += 1
    evidence = proof.renewal_evidence()
    assert proof.evidence()["ok"] and evidence["ok"]
    assert evidence["verifiedReplies"] == 169 and evidence["distinctTesters"] == 10
    assert first.evidence()["priorUdpPackets"] == first.evidence()["keyedUdpProbeReplies"] == 1


def test_independent_replies_require_exact_seed_route_publisher_hash_and_size():
    key = _reply(KEYWORD)
    packed = b"\xe5\x3b" + zlib.compress(key[2:])
    stale = _reply(SOURCE, port=13000)
    udp = Socket(
        (_reply(SOURCE), (PEER.address, PEER.seed_port)),
        (_reply(SOURCE), (PEER.seed_ip, PEER.seed_port + 1)),
        (stale, ENDPOINT), (packed, ENDPOINT),
    )
    rows = subject._exchange(udp, PEER, (SOURCE, KEYWORD), negative=False)
    assert rows["source"]["result"] == "otherResults"
    assert rows["keyword"]["result"] == "matched"
    assert udp.sent == [
        (b"\xe4\x34" + SOURCE.target + struct.pack("<HQ", 0, SOURCE.size), ENDPOINT),
        (b"\xe4\x33" + KEYWORD.target + b"\x00\x00", ENDPOINT),
    ]
    common = replace(KEYWORD, keyword="file")
    assert common.request() == b"\xe4\x33" + common.target + b"\x00\x80\x01\x06\x00" + b"000021"
    assert subject._decode(_reply(SOURCE), PEER, SOURCE) == (1, True)
    assert subject._decode(_reply(SOURCE), replace(PEER, seed_id=PEER.publisher), SOURCE) is None
    assert subject._decode(_reply(SOURCE), replace(PEER, publisher=PEER.seed_id), SOURCE) == (1, False)
    assert subject._decode(_reply(SOURCE), replace(PEER, udp_port=13001), SOURCE) == (1, False)
    assert subject._decode(key, PEER, replace(KEYWORD, size=1)) == (1, False)
    assert subject._decode(key, PEER, replace(KEYWORD, file_hash=PEER.publisher)) == (1, False)
    assert subject._decode(_reply(KEYWORD, title="other.bin"), PEER, KEYWORD) == (1, False)
    with pytest.raises(ValueError, match="Trailing"):
        subject._decode(key + b"\x00", PEER, KEYWORD)
    with pytest.raises(ValueError, match="oversized"):
        subject._decode(b"\xe5\x3b" + zlib.compress(bytes(4097)), PEER, KEYWORD)


def test_silence_empty_no_candidate_and_unexpected_negative_results_are_distinct():
    udp = Socket((_reply(KEYWORD, empty=True), ENDPOINT))
    rows = subject._exchange(udp, PEER, (SOURCE, KEYWORD), negative=True)
    assert rows["source"]["result"] == "noAnswer"
    assert rows["keyword"]["result"] == "empty"
    udp = Socket((_reply(SOURCE), ENDPOINT))
    rows = subject._exchange(udp, PEER, (SOURCE, None), negative=True)
    assert rows["source"]["result"] == "unexpected"
    assert rows["keyword"]["result"] == "noCandidate"
    assert len(udp.sent) == 1


def test_controlled_lan_observation_is_disabled_by_default_and_rejects_invalid_limits(tmp_path):
    parser = campaign.build_parser()
    command = ["lan-startup", "--lan-bind-addr", PEER.address]
    assert parser.parse_args(command).kad_observe_seconds == 0
    selected = parser.parse_args(command + ["--kad-observe-seconds", "300", "--kad-sample-seed", "99"])
    assert (selected.kad_observe_seconds, selected.kad_sample_seed) == (300, 99)
    report = {}
    subject.observe(
        seconds=0, seed=720, root=tmp_path, target_db=tmp_path / "target", seed_db=tmp_path / "seed",
        address=PEER.address, seed_ip=PEER.seed_ip, reader_ip=PEER.reader_ip,
        target_spec=None, seed_spec=None, launched=0, report=report,
        fetch_status=None, checkpoint=None,
    )
    assert not report and not list(tmp_path.iterdir())
    for seconds, seed in ((299, 720), (-1, 720), (300, -1), (300, 2**32), (604801, 1)):
        with pytest.raises(ValueError):
            subject.validate_options(seconds, seed)
    for address in ("0.0.0.0", "198.51.100.3", "224.0.0.1"):
        for field in ("address", "seed_ip", "reader_ip"):
            with pytest.raises(ValueError):
                replace(PEER, **{field: address})
    for alias in ({"seed_ip": PEER.address}, {"reader_ip": PEER.seed_ip}, {"reader_ip": PEER.address}):
        with pytest.raises(ValueError, match="distinct addresses"):
            replace(PEER, **alias)


def test_random_draws_are_reproducible_before_any_publication(monkeypatch, tmp_path):
    monkeypatch.setattr(subject.fixture, "file_size_for_index", lambda index: 5)
    monkeypatch.setattr(subject.storage, "open_binary", lambda path, mode: io.BytesIO(b"bytes"))

    def draws(seed):
        return list(subject._fixture_draws(tmp_path, seed, 5))

    assert draws(720) == draws(720)
    assert draws(720) != draws(721)
    assert len({source.name for source, _ in draws(720)}) == 5


@pytest.fixture
def control_databases(tmp_path):
    target = tmp_path / "target.sqlite"
    index = tmp_path / "seed.sqlite"
    with closing(sqlite3.connect(target)) as db, db:
        db.executescript(
            "CREATE TABLE known_files(ed2k_hash, display_name, size_bytes);"
            "CREATE TABLE kad_outbound_publish_schedule(ed2k_hash, publish_kind, keyword);"
        )
        db.execute("INSERT INTO known_files VALUES(?,?,?)", (SOURCE.file_hash, SOURCE.name, SOURCE.size))
        db.executemany("INSERT INTO kad_outbound_publish_schedule VALUES(?,?,?)",
                       [(SOURCE.file_hash, "source", ""), (KEYWORD.file_hash, "keyword", KEYWORD.keyword)])
    with closing(sqlite3.connect(index)) as db, db:
        db.executescript(
            "CREATE TABLE kad_source_publishes(id INTEGER PRIMARY KEY, ed2k_hash, valid, publisher_id, "
            "source_ip, source_tcp_port, source_udp_port);"
            "CREATE TABLE kad_keyword_publishes(id INTEGER PRIMARY KEY, ed2k_hash, valid, target_node_id);"
        )
        db.execute("INSERT INTO kad_keyword_publishes VALUES(NULL,?,1,?)",
                   (KEYWORD.file_hash, subject._md4_digest(KEYWORD.keyword.encode("ascii"))))
        db.execute("INSERT INTO kad_source_publishes VALUES(NULL,?,1,?,?,?,?)",
                   (SOURCE.file_hash, PEER.publisher, PEER.address, PEER.tcp_port, PEER.udp_port))
    return target, index


def test_seed_controls_exclude_stale_ip_and_port_after_churn(control_databases):
    def draw(peer, cohort="indexControl"):
        return subject._conditioned_draws(*control_databases, peer, cohort, 720)

    assert draw(PEER) == (SOURCE, KEYWORD)
    assert draw(replace(PEER, publisher=bytes(16))) == (None, KEYWORD)
    assert draw(replace(PEER, address="127.0.0.2")) == (None, KEYWORD)
    assert draw(replace(PEER, udp_port=13000)) == (None, KEYWORD)
    assert draw(replace(PEER, tcp_port=13001)) == (None, KEYWORD)
    assert draw(replace(PEER, address="127.0.0.2"), "scheduled") == (SOURCE, KEYWORD)


def test_index_controls_prefer_seeded_pairs_only_for_eligible_keywords(control_databases):
    target, index = control_databases
    other = replace(SOURCE, file_hash=b"B" * 16, name="file-000022.bin")
    common = replace(other, keyword="file")
    with closing(sqlite3.connect(target)) as db, db:
        db.execute("INSERT INTO known_files VALUES(?,?,?)", (other.file_hash, other.name, other.size))
        db.executemany("INSERT INTO kad_outbound_publish_schedule VALUES(?,?,?)",
                       [(other.file_hash, "source", ""), (other.file_hash, "keyword", common.keyword)])
    with closing(sqlite3.connect(index)) as db, db:
        db.execute("INSERT INTO kad_source_publishes VALUES(NULL,?,1,?,?,?,?)",
                   (other.file_hash, PEER.publisher, PEER.address, PEER.tcp_port, PEER.udp_port))
        db.execute("INSERT INTO kad_keyword_publishes VALUES(NULL,?,1,?)",
                   (other.file_hash, subject._md4_digest(b"file")))

    def draws(cohort):
        return [subject._conditioned_draws(target, index, PEER, cohort, seed) for seed in range(12)]

    pairs = draws("indexControl")
    assert pairs == draws("indexControl")
    assert set(pairs) == {(SOURCE, KEYWORD), (other, common)}
    assert any(source.file_hash != keyword.file_hash for source, keyword in draws("scheduled"))
    with closing(sqlite3.connect(index)) as db, db:
        db.execute("UPDATE kad_keyword_publishes SET target_node_id=? WHERE ed2k_hash=?",
                   (subject._md4_digest(b"000021"), other.file_hash))
    assert set(draws("indexControl")) == {(SOURCE, KEYWORD)}


@pytest.mark.parametrize("newer, paired", [(255, True), (256, False)])
def test_index_controls_pair_only_inside_the_bounded_receiver_window(control_databases, monkeypatch, newer, paired):
    target, index = control_databases
    # The original pair is the only overlap. Put it at rank 256, then 257.
    files = [
        subject.Probe(i.to_bytes(16, "big"), 1000 + i, f"file-{i:06}.bin")
        for i in range(100, 100 + 2 * newer)
    ]
    sources, keywords = files[:newer], files[newer:]
    with closing(sqlite3.connect(target)) as db, db:
        db.executemany("INSERT INTO known_files VALUES(?,?,?)", [(p.file_hash, p.name, p.size) for p in files])
    with closing(sqlite3.connect(index)) as db, db:
        db.executemany("INSERT INTO kad_source_publishes VALUES(NULL,?,1,?,?,?,?)", [
            (p.file_hash, PEER.publisher, PEER.address, PEER.tcp_port, PEER.udp_port) for p in sources
        ])
        db.executemany("INSERT INTO kad_keyword_publishes VALUES(NULL,?,1,?)", [
            (p.file_hash, subject._md4_digest(p.name[5:11].encode("ascii"))) for p in keywords
        ])

    catalog_reads = []
    connect = sqlite3.connect

    class Trace(sqlite3.Connection):
        def execute(self, sql, parameters=(), /):
            if "known_files" in sql:
                catalog_reads.append(len(parameters))
            return super().execute(sql, parameters)

    def trace(*args, **kwargs):
        return connect(*args, **kwargs, factory=Trace)

    monkeypatch.setattr(subject.sqlite3, "connect", trace)
    source, keyword = subject._conditioned_draws(target, index, PEER, "indexControl", 720)
    if paired:
        assert (source, keyword) == (SOURCE, KEYWORD)
        assert catalog_reads == [511]
    else:
        assert source in sources
        assert replace(keyword, keyword="") in keywords
        assert catalog_reads == [512]


def _metrics(value):
    coverage = {key: 0 for key in subject.COVERAGE_INTS}
    coverage.update(capacityLimited=True, indexComplete=False, countsTruncated=False, limitingFactor="host",
                    attemptedKeywordFiles=value * 2, acknowledgedKeywordFiles=value,
                    lookupDatagrams=value * 2, storeDatagrams=value)
    return {"running": True, "bootstrapped": True, "gateAllowed": True, "phase": "publishing",
            "gateBlockReason": "", "updatedAt": value, "inspectedCount": 20, "inFlightCount": 1,
            "coverage": coverage, "sourceAckedContactsTotal": value,
            "keywordAckedContactsTotal": 0, "notesAckedContactsTotal": 0}


def _window_event(**changes):
    fields = {
        "message": "Kad publication window completed", "window_index": 1, "window_seconds": 18000,
        "skipped_windows": 0, "counts_truncated": False, "source_attempted": 8, "source_acknowledged": 7,
        "source_refresh_attempted": 3, "source_refresh_acknowledged": 2, "keyword_attempted": 6,
        "keyword_acknowledged": 4, "keyword_refresh_attempted": 2, "keyword_refresh_acknowledged": 1,
        "extra": "private",
    }
    return json.dumps({"target": "emulebb_core::kad_publish_capacity", "fields": {**fields, **changes}}) + "\n"


def _window_sample(elapsed, value):
    metrics = _metrics(value)
    metrics["coverage"].update(windowSeconds=int(elapsed) % subject.PUBLICATION_WINDOW,
                               attemptedFiles=value + 1, acknowledgedFiles=value)
    return subject._snapshot(metrics, elapsed)


def test_completed_window_keeps_final_acks_separate_from_launch_relative_peaks(tmp_path):
    (tmp_path / "emulebb-rust.jsonl").write_text(_window_event(window_index=4), encoding="utf-8")
    (tmp_path / "emulebb-rust-1.jsonl").write_text(_window_event(skipped_windows=2), encoding="utf-8")
    report = {"samples": [_window_sample(100, 1), _window_sample(17999, 3), _window_sample(18000, 11)]}
    result = subject.completed_publication_windows(tmp_path, report)
    assert result["status"] == "observed"
    first, later = result["windows"]
    assert first["sampledPeaks"] == {
        "source": {"attempted": 4, "acknowledged": 3}, "keyword": {"attempted": 6, "acknowledged": 3},
    }
    assert first["source"] == {
        "attempted": 8, "acknowledged": 7, "initial": {"attempted": 5, "acknowledged": 5},
        "refresh": {"attempted": 3, "acknowledged": 2},
    }
    assert first["keyword"]["initial"] == {"attempted": 4, "acknowledged": 3}
    assert first["skippedWindows"] == 2 and later["windowIndex"] == 4
    assert "sampledPeaks" not in later and "private" not in json.dumps(result)


def test_live_age_and_completed_duration_use_different_clocks(tmp_path):
    # These ages and counts follow the first and post-reset polls in a six-hour LAN run.
    sample = {**_window_sample(137.404, 0), "windowSeconds": 137, "attemptedKeywordFiles": 150}
    later = {**_window_sample(209.450, 6), "windowSeconds": 209, "attemptedFiles": 34,
             "attemptedKeywordFiles": 158, "acknowledgedKeywordFiles": 2}
    reset = {**_window_sample(18109.929, 0), "windowSeconds": 108, "attemptedFiles": 0}
    event = _window_event(source_attempted=39, source_acknowledged=8, keyword_attempted=158)
    (tmp_path / "emulebb-rust.jsonl").write_text(event, encoding="utf-8")
    result = subject.completed_publication_windows(tmp_path, {"samples": [sample, later, reset]})
    assert result["status"] == "observed"
    first, = result["windows"]
    assert first["sampledPeaks"] == {
        "source": {"attempted": 34, "acknowledged": 6}, "keyword": {"attempted": 158, "acknowledged": 2},
    }
    assert first["windowSeconds"] == 18000


def test_sampled_truncation_cannot_disappear_in_final_counts(tmp_path):
    sample = {**_window_sample(120, 1), "attemptedFiles": subject.IDENTITY_LIMIT, "countsTruncated": True}
    event = _window_event(source_attempted=subject.IDENTITY_LIMIT)
    (tmp_path / "emulebb-rust.jsonl").write_text(event, encoding="utf-8")
    result = subject.completed_publication_windows(tmp_path, {"samples": [sample]})
    assert result["status"] == "inconsistent"


def test_missing_window_never_substitutes_samples_or_incomplete_records(tmp_path):
    report = {"samples": [_window_sample(100, 1)]}
    missing = {"status": "missing", "windows": []}
    assert subject.completed_publication_windows(tmp_path, report) == missing
    (tmp_path / "emulebb-rust.jsonl").write_text(
        _window_event().replace("emulebb_core", "other") + _window_event(message="unrelated") + _window_event().strip(),
        encoding="utf-8",
    )
    assert subject.completed_publication_windows(tmp_path, report) == missing


@pytest.mark.parametrize("event", [
    _window_event(window_index=True), _window_event(window_index=0), _window_event(skipped_windows=-1),
    _window_event(window_seconds=18001), _window_event(counts_truncated=0), _window_event(source_attempted=131073),
    _window_event(counts_truncated=True), _window_event(skipped_windows=2**64 - 2),
    _window_event(keyword_acknowledged=False), _window_event(source_refresh_attempted=9),
    _window_event(source_refresh_acknowledged=1), _window_event(keyword_refresh_acknowledged=3),
    _window_event().replace("source_attempted", "missing"), "{Kad publication window completed\n",
])
def test_invalid_completed_window_does_not_expose_raw_data(tmp_path, event):
    (tmp_path / "emulebb-rust.jsonl").write_text(event, encoding="utf-8")
    assert subject.completed_publication_windows(tmp_path, {}) == {"status": "invalid", "windows": []}


@pytest.mark.parametrize("index", [1, 3])
def test_duplicate_or_missing_completed_window_is_inconsistent(tmp_path, index):
    (tmp_path / "emulebb-rust.jsonl").write_text(_window_event() + _window_event(window_index=index), encoding="utf-8")
    assert subject.completed_publication_windows(tmp_path, {}) == {"status": "inconsistent", "windows": []}


def test_completed_window_flags_insufficient_counts_and_ambiguous_alignment(tmp_path):
    path = tmp_path / "emulebb-rust.jsonl"
    path.write_text(_window_event(), encoding="utf-8")
    report = {"samples": [_window_sample(17000, 4)]}
    assert subject.completed_publication_windows(tmp_path, report)["status"] == "inconsistent"
    path.write_text(_window_event(counts_truncated=True, source_attempted=subject.IDENTITY_LIMIT), encoding="utf-8")
    result = subject.completed_publication_windows(tmp_path, {"samples": [_window_sample(18100, 4)]})
    assert result["status"] == "truncated"
    assert result["windows"][0]["sampledPeaks"] is None


@pytest.mark.parametrize("samples", [
    None, [None], [_window_sample(1, 2), _window_sample(2, 1)], [_window_sample(2, 1), _window_sample(1, 2)],
    [_window_sample(10, 1), {**_window_sample(15, 2), "windowSeconds": 2}],
    [{**_window_sample(80, 1), "windowSeconds": 18000}],
    [{**_window_sample(80, 1), "windowSeconds": 81}],
    [{**_window_sample(80, 1), "windowSeconds": True}],
    [{**_window_sample(80, 1), "countsTruncated": 1}],
])
def test_invalid_samples_cannot_discard_a_retained_window(tmp_path, samples):
    (tmp_path / "emulebb-rust.jsonl").write_text(_window_event(), encoding="utf-8")
    result = subject.completed_publication_windows(tmp_path, {"samples": samples})
    assert result["status"] == "invalidSamples"
    assert result["windows"][0]["keyword"]["attempted"] == 6


def test_completed_window_report_is_bounded_by_observation_limit(tmp_path):
    events = "".join(_window_event(window_index=index) for index in range(1, 36))
    (tmp_path / "emulebb-rust.jsonl").write_text(events, encoding="utf-8")
    assert subject.completed_publication_windows(tmp_path, {}) == {"status": "overflow", "windows": []}


def test_invalid_metrics_and_regressing_counters_are_rejected():
    for key, value in (("eligibleFiles", True), ("storeDatagrams", -1), ("indexComplete", 1),
                       ("countsTruncated", 1), ("attemptedKeywordFiles", -1),
                       ("acknowledgedKeywordFiles", False), ("limitingFactor", "unknown")):
        publish = _metrics(1)
        publish["coverage"][key] = value
        with pytest.raises(ValueError, match="coverage"):
            subject._snapshot(publish, 0)
    with pytest.raises(ValueError, match="acknowledgement"):
        subject._snapshot({"coverage": _metrics(1)["coverage"]}, 0)
    rows = [subject._snapshot(_metrics(10), 0), subject._snapshot(_metrics(9), 1)]
    with pytest.raises(ValueError, match="regressed"):
        subject._summarize({"samples": rows, "queries": []})


@pytest.mark.parametrize("key,value", [
    ("gateAllowed", 1), ("running", None), ("updatedAt", False), ("inspectedCount", -1),
    ("phase", "unknown"), ("gateBlockReason", "untrusted diagnostic"),
])
def test_gate_snapshots_reject_unknown_fields(key, value):
    with pytest.raises(ValueError, match="gate"):
        subject._snapshot({**_metrics(1), key: value}, 0)


def _status(metrics):
    return {"runtimeDiagnostics": {"kadPublish": metrics}, "servers": {"ed2kIdState": "low"},
            "kad": {"firewallState": "open"}}


def _continuity_rows():
    rows = []
    for elapsed in (0, 60, 7560, 8100, 15120, 18000, 19000, 21500, 21600):
        metrics = _metrics(elapsed)
        metrics["coverage"].update(eligibleFiles=100_000, firstSourceDue=98_327)
        rows.append(subject._status_sample(_status(metrics), 137 + elapsed))
    return rows


def test_low_id_publication_must_continue_after_proof_expiry_and_window_reset():
    rows = _continuity_rows()
    proof = {"ok": True, "verifiedReplies": 6, "distinctTesters": 6,
             "maximumGapSeconds": 3601, "lastReplyAgeSeconds": 3580}
    evidence = subject.publication_continuity(rows, proof)
    assert evidence["ok"] and evidence["requiredReplies"] == 3
    assert [check["afterSeconds"] for check in evidence["checks"]] == [0, 7560, 15120, 18000]
    for field, invalid in (("ok", False), ("verifiedReplies", 1), ("distinctTesters", 1),
                           ("maximumGapSeconds", 7560), ("lastReplyAgeSeconds", None), ("lastReplyAgeSeconds", 7560)):
        assert not subject.publication_continuity(rows, {**proof, field: invalid})["ok"]
    for field, invalid in (("ed2kIdState", "high"), ("firewallState", "unknown"), ("gateAllowed", False)):
        assert not subject.publication_continuity([*rows[:-1], {**rows[-1], field: invalid}], proof)["ok"]
    # A late lookup after hours of inactivity cannot cover a frozen interval.
    stalled = [row.copy() for row in rows]
    for row in stalled[2:5]:
        row.update(storeDatagrams=7560, lookupDatagrams=15120)
    stalled[4]["lookupDatagrams"] += 1
    assert not subject.publication_continuity(stalled, proof)["ok"]
    assert not subject.publication_continuity([{**row, "updatedAt": 1} for row in rows], proof)["ok"]
    # An old index hit with a frozen publisher after startup must fail.
    for row in rows[2:]:
        row.update(storeDatagrams=3960, lookupDatagrams=6341)
    assert not subject.publication_continuity(rows, proof)["ok"]
    for row in rows[2:]:
        row.update(phase="blocked", gateAllowed=False, gateBlockReason="firewalledWithoutBuddyOrUdp")
    evidence = subject.publication_continuity(rows, proof)
    assert not evidence["ok"] and not evidence["tailOpen"]
    assert evidence["gateBlockReasons"] == ["firewalledWithoutBuddyOrUdp"]


def test_continuity_allows_short_cold_start_and_settled_work_but_rejects_late_stall():
    rows = _continuity_rows()
    proof = {"ok": True, "verifiedReplies": 1, "distinctTesters": 1,
             "maximumGapSeconds": 0, "lastReplyAgeSeconds": 60}
    assert subject.publication_continuity(rows[:2], proof)["ok"]
    proof.update(verifiedReplies=6, distinctTesters=6)
    for row in rows[5:]:
        row.update(storeDatagrams=18000, lookupDatagrams=36000)
    assert not subject.publication_continuity(rows, proof)["ok"]
    for row in rows[5:]:
        row.update(firstSourceDue=0)
    assert subject.publication_continuity(rows, proof)["ok"]


def test_index_controls_cannot_prove_random_coverage_or_hide_truncated_counts():
    metrics = _metrics(8)
    metrics["coverage"]["countsTruncated"] = True
    sample = subject._snapshot(metrics, 10)
    assert sample["attemptedKeywordFiles"] == 16
    assert sample["acknowledgedKeywordFiles"] == 8
    report = {"samples": [sample], "queries": [
        {"cohort": cohort, **{kind: {"result": result, "fileHash": "abc"} for kind in subject.KINDS}}
        for cohort, result in [("negative", "noAnswer"), ("indexControl", "matched"),
                               ("indexControl", "matched"), ("randomFixture", "empty")]
    ]}
    subject._summarize(report)
    assert report["witnessed"]
    assert report["pairedIndexControlMatches"] == 0
    assert not report["randomFixtureWitnessed"]
    assert report["window"]["countsTruncatedObserved"]
    assert report["window"]["limitingFactors"] == ["host"]
    for result in report["independentResults"].values():
        assert result["byCohort"]["indexControl"]["matched"] == 2
        assert result["byCohort"]["indexControl"]["distinctFilesMatched"] == 1
        assert result["byCohort"]["randomFixture"]["distinctFilesMatched"] == 0


def test_paired_index_control_count_requires_same_turn_hash_and_two_wire_replies():
    def exchange(keyword=KEYWORD, *, source_answer=True, keyword_answer=True):
        replies = []
        if source_answer:
            replies.append((_reply(SOURCE), ENDPOINT))
        if keyword_answer:
            replies.append((_reply(keyword), ENDPOINT))
        udp = Socket(*replies)
        rows = subject._exchange(udp, PEER, (SOURCE, keyword), negative=False)
        assert len(udp.sent) == 2
        return {"cohort": "indexControl", **rows}

    pair = exchange()
    different = exchange(replace(KEYWORD, file_hash=b"B" * 16, name="file-000022.bin", keyword="000022"))
    report = {"samples": [subject._snapshot(_metrics(1), 0)], "queries": [
        different, exchange(source_answer=False), exchange(keyword_answer=False),
        {**pair, "keyword": {**pair["keyword"], "replySha256": pair["source"]["replySha256"]}},
        {**pair, "cohort": "scheduled"}, {**pair, "cohort": "randomFixture"},
        {**pair, **{kind: {**pair[kind], "fileHash": ""} for kind in subject.KINDS}},
    ]}
    for kind in subject.KINDS:
        for invalid in (None, "", "a" * 63, "z" * 64):
            report["queries"].append({**pair, kind: {**pair[kind], "replySha256": invalid}})
    subject._summarize(report)
    assert report["witnessed"] and report["randomFixtureWitnessed"]
    assert report["pairedIndexControlMatches"] == 0
    report["queries"] = [pair, exchange()]
    subject._summarize(report)
    assert report["pairedIndexControlMatches"] == 2
    assert report["witnessed"] and not report["randomFixtureWitnessed"]
    for result in report["independentResults"].values():
        assert result["byCohort"]["indexControl"]["distinctFilesMatched"] == 1


@pytest.mark.parametrize("seconds,answers", [(300, False), (300, True), (1800, True), (21600, True), (86400, True)])
def test_bounded_observer_preserves_pacing_and_requires_both_queries(
    tmp_path, monkeypatch, seconds, answers,
):
    start = 13.0
    now = [start]
    checkpoints = []

    def fetch():
        if seconds == 1800 and now[0] == start:
            now[0] += 0.125
        return _status(_metrics(int(now[0])))

    def sleep(delay):
        now[0] += delay

    def socket_factory(*args):
        # The negative control comes first. Later positive source replies
        # alone must never establish independent keyword coverage.
        replies = [(_reply(SOURCE), ENDPOINT)]
        if answers:
            replies.append((_reply(KEYWORD), ENDPOINT))
        return Socket(*replies) if checkpoints else Socket()

    monkeypatch.setattr(subject, "time", SimpleNamespace(monotonic=lambda: now[0], sleep=sleep))
    monkeypatch.setattr(subject, "socket", SimpleNamespace(
        AF_INET=socket.AF_INET, SOCK_DGRAM=socket.SOCK_DGRAM, timeout=socket.timeout, socket=socket_factory,
    ))
    monkeypatch.setattr(subject, "_identity", lambda path, kind: (
        PEER.seed_id if kind == "kad-node-id" else PEER.publisher
    ))
    monkeypatch.setattr(subject, "_fixture_draws", lambda *args: iter([(SOURCE, KEYWORD)] * 36))
    monkeypatch.setattr(subject, "_conditioned_draws", lambda *args: (SOURCE, KEYWORD))
    report = {}

    def run():
        subject.observe(
            seconds=seconds, seed=720, root=tmp_path, target_db=tmp_path / "target", seed_db=tmp_path / "seed",
            address=PEER.address, seed_ip=PEER.seed_ip, reader_ip=PEER.reader_ip,
            target_spec=PEER, seed_spec=SimpleNamespace(udp_port=PEER.seed_port),
            launched=0, report=report, fetch_status=fetch,
            checkpoint=lambda: checkpoints.append(now[0]),
        )

    if answers:
        run()
    else:
        with pytest.raises(RuntimeError, match="not both observed"):
            run()
    assert now[0] == start + seconds
    if seconds == 1800:
        assert report["samples"][0]["elapsedSeconds"] == start + 0.125
        assert report["queries"][1]["elapsedSeconds"] == start + 50
        assert report["scheduleStartSeconds"] == start
    assert 1 < len(checkpoints) <= subject.MAX_ROUNDS
    assert all(right - left >= 21 for left, right in zip(checkpoints, checkpoints[1:]))
    assert len(report["samples"]) <= 602
    assert report["witnessed"] is answers
    assert report["randomFixtureWitnessed"] is answers
    assert report["pairedIndexControlMatches"] == sum(
        row["cohort"] == "indexControl" and answers for row in report["queries"]
    )
    if seconds == 21600:
        cohorts = [row["cohort"] for row in report["queries"]]
        assert cohorts == ["negative"] + ["randomFixture", "scheduled", "indexControl"] * 11 + [
            "randomFixture", "scheduled",
        ]
    assert report["window"]["datagramsPerAckedStore"] == 3
    assert report["independentResults"]["source"]["distinctFilesMatched"] == 1
    assert report["independentResults"]["keyword"]["distinctFilesMatched"] == int(answers)
