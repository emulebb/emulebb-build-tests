"""Require a real refused TCP dial and native identity on accepted controls."""

import pytest

from emule_test_harness.native_peer_listener import REFUSAL, listener_stream, verify_greeting

pytestmark = pytest.mark.unit
HOST = "198.51.100.211"
PEER = "198.51.100.212"
ENDPOINT = f"{PEER}:53333"


def packet(flags, length, *, inbound=True, stream=1):
    src, dst = (PEER, 53333), (HOST, 4662)
    if not inbound:
        src, dst = dst, src
    return f"{stream}\t{src[0]}\t{src[1]}\t{dst[0]}\t{dst[1]}\t{flags:#x}\t{length}"


def test_native_close_requires_a_single_dial_with_payload_and_rust_silence():
    frames = [
        packet(2, 0), packet(18, 0, inbound=False), packet(16, 0),
        packet(24, 129), packet(20, 0, inbound=False),
    ]

    def check(rows, refused=True):
        return listener_stream("\n".join(rows), HOST, 4662, PEER, refused=refused)

    evidence = check(frames)
    assert evidence["endpoint"] == ENDPOINT
    assert evidence["nativePayloadBytes"] == 129
    assert evidence["rustPayloadBytes"] == 0
    assert evidence["rustCloseObserved"]
    for bad in (
        [], frames[1:], frames[:-1], frames[:-2] + frames[-1:],
        frames[:-1] + [packet(17, 0)], frames + [packet(2, 0, stream=2)],
        frames + [packet(24, 1, inbound=False)],
    ):
        with pytest.raises(ValueError):
            check(bad)
    with pytest.raises(ValueError):
        check(frames, False)
    assert check(frames[:-1] + [packet(24, 71, inbound=False)], False)["rustPayloadBytes"] == 71


def test_native_listener_refusal_matches_the_exact_observed_connection():
    def check(events, peer):
        log = f"eD2k connection handling failed from {peer}: {REFUSAL}"
        return verify_greeting(events, log, ENDPOINT, b"X" * 16, expected=None)

    assert check([], ENDPOINT)["decision"] == "rejected"
    with pytest.raises(ValueError):
        check([], ENDPOINT + "0")
    with pytest.raises(ValueError):
        check([greeting(1, True)], ENDPOINT)


def greeting(seq, incoming, obfuscated=False):
    return {
        "seq": seq, "family": "ed2k_tcp", "event": "packet", "keys": {"peer": ENDPOINT},
        "body": {
            "flow": "listener", "opcodeName": "OP_HELLO" if incoming else "OP_HELLOANSWER",
            "direction": "recv" if incoming else "send",
            "outcome": "accepted" if incoming else "send_succeeded",
            "payloadHex": (b"\x10" + b"X" * 16).hex(), "obfuscated": obfuscated,
        },
    }


@pytest.mark.parametrize("transport", [False, True])
def test_native_listener_requires_both_greetings_and_the_actual_native_hash(transport):
    def check(events, user=b"X" * 16):
        return verify_greeting(events, "", ENDPOINT, user, expected=transport)

    hello = greeting(1, True, transport)
    answer = greeting(2, False, transport)
    assert check([hello, answer])["obfuscated"] is transport
    for wrong in (
        [hello], [answer, hello], [hello, answer, answer], [hello, greeting(2, False, not transport)],
        [hello, {**answer, "keys": {"peer": ENDPOINT + "0"}}],
    ):
        with pytest.raises(ValueError):
            check(wrong)
    with pytest.raises(ValueError, match="did not match"):
        check([hello, answer], b"Y" * 16)
