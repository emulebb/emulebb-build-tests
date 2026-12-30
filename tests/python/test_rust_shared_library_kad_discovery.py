from __future__ import annotations

import io
import socket
import sqlite3
import struct
import zlib
from contextlib import closing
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
        fetch_diagnostics=None, checkpoint=None,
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


def test_seed_controls_exclude_stale_ip_and_port_after_churn(tmp_path):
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

    def draw(peer, cohort="indexControl"):
        return subject._conditioned_draws(target, index, peer, cohort, 720)

    assert draw(PEER) == (SOURCE, KEYWORD)
    assert draw(replace(PEER, address="127.0.0.2")) == (None, KEYWORD)
    assert draw(replace(PEER, udp_port=13000)) == (None, KEYWORD)
    assert draw(replace(PEER, tcp_port=13001)) == (None, KEYWORD)
    assert draw(replace(PEER, address="127.0.0.2"), "scheduled") == (SOURCE, KEYWORD)


def _metrics(value):
    coverage = {key: 0 for key in subject.COVERAGE_INTS}
    coverage.update(capacityLimited=True, indexComplete=False, countsTruncated=False, limitingFactor="host",
                    attemptedKeywordFiles=value * 2, acknowledgedKeywordFiles=value,
                    lookupDatagrams=value * 2, storeDatagrams=value)
    return {"coverage": coverage, "sourceAckedContactsTotal": value,
            "keywordAckedContactsTotal": 0, "notesAckedContactsTotal": 0}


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
    assert not report["randomFixtureWitnessed"]
    assert report["window"]["countsTruncatedObserved"]
    assert report["window"]["limitingFactors"] == ["host"]
    for result in report["independentResults"].values():
        assert result["byCohort"]["indexControl"]["matched"] == 2
        assert result["byCohort"]["indexControl"]["distinctFilesMatched"] == 1
        assert result["byCohort"]["randomFixture"]["distinctFilesMatched"] == 0


@pytest.mark.parametrize("seconds,answers", [(300, False), (300, True), (86400, True)])
def test_bounded_observer_preserves_pacing_and_requires_both_queries(
    tmp_path, monkeypatch, seconds, answers,
):
    now = [0.0]
    checkpoints = []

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
            launched=0, report=report, fetch_diagnostics=lambda: {"kadPublish": _metrics(int(now[0]))},
            checkpoint=lambda: checkpoints.append(now[0]),
        )

    if answers:
        run()
    else:
        with pytest.raises(RuntimeError, match="not both observed"):
            run()
    assert now[0] == seconds
    assert 1 < len(checkpoints) <= subject.MAX_ROUNDS
    assert all(right - left >= 21 for left, right in zip(checkpoints, checkpoints[1:]))
    assert len(report["samples"]) <= 602
    assert report["witnessed"] is answers
    assert report["randomFixtureWitnessed"] is answers
    assert report["window"]["datagramsPerAckedStore"] == 3
    assert report["independentResults"]["source"]["distinctFilesMatched"] == 1
    assert report["independentResults"]["keyword"]["distinctFilesMatched"] == int(answers)
