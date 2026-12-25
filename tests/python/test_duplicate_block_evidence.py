from copy import deepcopy

import pytest

from emule_test_harness import duplicate_block_evidence as evidence


FILE_HASH = "12" * 16


def rejections():
    start, end = evidence.BLOCK
    return [
        {
            "family": "bad_peer", "event": f"upload_duplicate_{event}_block_rejected",
            "seq": count * 3, "severity": "medium",
            "keys": {"fileHash": FILE_HASH, "peerHash": evidence.OBSERVER_HASH.hex()},
            "body": {
                "action": "reject_block_request", "reason": f"Duplicate upload block request already {reason} in slot",
                "repeatCount": count, "windowSeconds": 3600, "startOffset": start, "endOffset": end, "partIndex": 1,
            },
        }
        for count, event, reason in ((1, "queued", "queued"), (2, "done", "completed"))
    ]


def test_bilateral_transfer_keeps_unattributed_frames_and_excludes_only_the_observer():
    request = {"family": "wire", "event": "packet", "keys": {"fileHash": FILE_HASH, "peerHash": "14" * 16}}
    unknown = {"family": "wire", "event": "packet", "keys": {"fileHash": FILE_HASH}}
    probe = {"family": "wire", "event": "packet", "keys": {"fileHash": FILE_HASH, "peerHash": evidence.OBSERVER_HASH.hex()}}
    records = [request, probe, unknown, *rejections(), request]
    assert evidence.transfer_records(records) == [request, unknown, request]
    assert len(evidence.rejections(records, FILE_HASH)) == 2


def test_only_rejections_for_the_current_observer_count():
    first, last = rejections()
    other = deepcopy(first)
    other["keys"]["peerHash"] = "14" * 16
    observed = {**first, "event": "repeat_block_request"}
    result = evidence.rejections([other, first, observed, last], FILE_HASH)
    assert [(row["seq"], row["repeatCount"], row["windowSeconds"]) for row in result] == [
        (3, 1, 3600), (6, 2, 3600),
    ]


@pytest.mark.parametrize(("field", "wrong"), [
    ("behavior", None), ("action", "observe"), ("reason", "repeat"), ("repeatCount", 1),
    ("repeatCount", 2.0), ("windowSeconds", 60), ("partIndex", True),
    ("endOffset", evidence.BLOCK[1] - 1), ("startOffset", 0),
])
def test_reject_diagnostic_drift(field, wrong):
    records = rejections()
    records[-1]["body"][field] = wrong
    with pytest.raises(ValueError):
        evidence.rejections(records, FILE_HASH)


@pytest.mark.parametrize("order", [[], [0], [1], [1, 0], [0, 0, 1], [0, 1, 1]])
def test_requires_the_exact_two_decisions(order):
    records = rejections()
    with pytest.raises(ValueError):
        evidence.rejections([records[i] for i in order], FILE_HASH)


def test_wrong_file_is_not_evidence():
    with pytest.raises(ValueError):
        evidence.rejections(rejections(), "34" * 16)


@pytest.mark.parametrize("corrupt", [False, True])
def test_reuse_one_slot_and_require_fresh_second_block(tmp_path, monkeypatch, corrupt):
    fixture = tmp_path / "sample.bin"
    with fixture.open("wb") as output:
        output.seek(evidence.BLOCK[0])
        output.write(b"A" * 4096 + b"B" * 4096)
    sent = []

    class Peer:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            pass

        def filename_available(self, file_hash):
            return file_hash == FILE_HASH

        def start_upload(self, file_hash):
            return file_hash == FILE_HASH

        def send_range_request(self, file_hash, blocks):
            sent.append(blocks)

        def receive_range(self, file_hash, start, end):
            assert (start, end) == sent[-1][-1]
            return (b"A" if len(sent) == 1 or corrupt else b"B") * 4096

    monkeypatch.setattr(evidence, "Ed2kFilePeerObserver", lambda *a, **kw: Peer())

    def run():
        return evidence.observe(host="192.0.2.1", port=4662, source="192.0.2.2", file_hash=FILE_HASH, fixture=fixture)

    if corrupt:
        with pytest.raises(RuntimeError, match="upload bytes"):
            run()
    else:
        assert len(run()["received"]) == 2
    assert sent == [[evidence.BLOCK, evidence.BLOCK], [evidence.BLOCK, evidence.FOLLOW_UP]]
