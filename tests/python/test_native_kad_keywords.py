"""No-network contracts of the isolated native keyword comparison."""

import struct
import zlib

import pytest

from emule_test_harness import native_kad_keywords as probe

SENDER = bytes(range(16))


def test_seed_uses_the_native_id_two_publishers_and_a_nonleading_literal():
    index = probe.wire._Reader(probe._index(SENDER, 100))
    assert (index.u32(), index.u32(), index.take(16)) == (3, 3700, SENDER)
    assert (index.u32(), index.take(16), index.u32()) == (1, probe.TARGET, 7)
    for key, names in probe.FILES.items():
        assert index.take(16) == bytes([key]) * 16
        assert (index.u32(), index.u32(), index.u32()) == (1, 3700, len(names))
        votes = [(index.take(index.u16()).decode(), index.u32()) for _ in names]
        expected = [(names[0], 1), (names[1], 2)] if key == 6 else [(names[0], 2)]
        assert votes == expected
        count = index.u32()
        assert count == sum(vote for _, vote in votes)
        assert len({(index.u32(), index.u32()) for _ in range(count)}) == count
        assert index.u8() == 1
        assert probe.wire._decode_tag(index) == (probe.wire.FT_FILESIZE, 4096)
    assert index.remaining == 0


@pytest.mark.parametrize("case", ("quoted", "negated", "ordinary"))
def test_requester_is_offered_every_file_and_both_names_even_when_the_index_would_exclude_them(case):
    report = {}
    observer = probe.PhraseProbe(case, report)
    expression = probe.EXPRESSIONS[case]
    packet = b"\xe4\x33" + probe.TARGET + b"\x00\x80" + expression
    reply = observer.answer(packet, SENDER)
    assert report["requestHex"] == packet.hex()
    assert reply.startswith(b"\xe4\x3b" + SENDER + probe.TARGET + b"\x07\x00")
    if case in probe.SHORTENED:
        assert observer.answer(probe._request(probe.SHORTENED[case]), SENDER) == reply
    for names in probe.FILES.values():
        for name in names:
            assert reply.count(name.encode()) == 1
    assert reply.rfind(bytes([observer.last]) * 16) == max(reply.rfind(bytes([key]) * 16) for key in probe.FILES)
    with pytest.raises(ValueError, match="hash, name or size"):
        probe._results(reply, SENDER)  # Two filename tags are not a valid winning-name response.


def test_no_unfiltered_or_different_target_can_supply_positive_requester_evidence():
    for packet in (probe._request(b""), probe._request(probe.EXPRESSIONS["ordinary"]),
                   b"\xe4\x33" + bytes(16) + b"\x00\x80" + probe.EXPRESSIONS["quoted"]):
        report = {}
        assert probe.PhraseProbe("quoted", report).answer(packet, SENDER) is None
        assert report["unexpectedRequest"] == packet.hex()
        assert "offers" not in report


def test_index_reply_checks_sender_target_hash_and_complete_bounded_packet():
    body = SENDER + probe.TARGET + struct.pack("<H", 1) + b"\x01" * 16 + b"\x02"
    body += probe._kad_text(probe.wire.FT_FILENAME, b"sample Alpha Beta.bin") + probe.SIZE_TAG
    raw = b"\xe4\x3b" + body
    packed = b"\xe5\x3b" + zlib.compress(body)
    for packet in (raw, packed):
        assert probe._results(packet, SENDER) == ["sample Alpha Beta.bin"]
    for packet in (raw + b"x", packed + b"x", b"\xe5\x3b" + zlib.compress(bytes(5000)),
                   raw[:18] + bytes(16) + raw[34:], raw[:36] + b"\x02" * 16 + raw[52:]):
        with pytest.raises(ValueError):
            probe._results(packet, SENDER)
    with pytest.raises(ValueError, match="sender"):
        probe._results(raw, bytes(16))


def test_amule_results_keep_exact_punctuation_and_reject_unrelated_rows():
    page = "0.     sample Alpha.Beta.bin    0.004     0\n1.     sample Alpha Beta.bin     0.004   1\n"
    assert probe._amule_results(page) == ["sample Alpha Beta.bin", "sample Alpha.Beta.bin"]
    with pytest.raises(ValueError):
        probe._amule_results(page.replace("0.004", "0.100"))
