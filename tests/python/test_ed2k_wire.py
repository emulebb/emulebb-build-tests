from __future__ import annotations

import socket
import struct
import zlib

import pytest

from emule_test_harness import ed2k_wire


@pytest.mark.parametrize("version", [0x00012000, 0x03060080])
def test_browse_requester_uses_hello_identity_port_and_single_software_version(version):
    tag = (ed2k_wire.CT_EMULE_VERSION, version)
    hello = ed2k_wire.peer_hello_payload(b"h" * 16, 0, 4662, (tag,))
    assert ed2k_wire.decode_browse_requester(hello) == (b"h" * 16, 4662, version)
    for bad in (hello[1:], hello[:-1], ed2k_wire.peer_hello_payload(b"h" * 16, 0, 4662),
                ed2k_wire.peer_hello_payload(b"h" * 16, 0, 4662, (tag, tag))):
        with pytest.raises(ed2k_wire.Ed2kWireError):
            ed2k_wire.decode_browse_requester(bad)


def test_browse_directory_decoders_bound_labels_and_retain_selected_wire_types():
    label = b"\x0b\0Shared 0001"
    labels = struct.pack("<I", 1) + label
    assert ed2k_wire.decode_browse_directories(labels) == {b"Shared 0001"}
    assert ed2k_wire.decode_browse_directory_request(label + b"extra") == b"Shared 0001"
    with pytest.raises(ed2k_wire.Ed2kWireError):
        ed2k_wire.decode_browse_directory_request(label[:-1])
    for bad in (labels[:-1], labels + b"x", struct.pack("<I", 2) + label * 2, struct.pack("<IH", 1, 0)):
        with pytest.raises(ed2k_wire.Ed2kWireError):
            ed2k_wire.decode_browse_directories(bad)
    selected = b"m" * 16
    tags = b"\x91\x01A\x89\x02\xfe\x89\xf7\xcc\x11\x06\0ArtistA"
    header = selected + bytes(6)
    short = header + struct.pack("<I", 4) + tags
    filler = ed2k_wire.encode_offer_file(file_hash=b"b" * 16, name="sibling.bin", size=42)[4:]
    payload = label + struct.pack("<I", 512) + filler * 511 + short
    assert len(payload) > 4096
    assert ed2k_wire.decode_browse_directory_reply(payload, controls={selected}) == (
        b"Shared 0001", 512, {selected: {
            1: (0x91, "A"), 2: (0x89, 254), 0xF7: (0x89, 204), "Artist": (0x11, "A"),
        }},
    )
    for bad in (payload[:-1], payload + b"x", label + struct.pack("<I", 513) + filler * 513,
                label + struct.pack("<I", 2) + short * 2,
                label + struct.pack("<I", 1) + header + struct.pack("<I", 5) + tags + b"\x89\xf7\xcc"):
        with pytest.raises(ed2k_wire.Ed2kWireError):
            ed2k_wire.decode_browse_directory_reply(bad, controls={selected})


@pytest.mark.unit
@pytest.mark.parametrize("requested_hash", [b"f" * 16, b"x" * 16])
def test_solicited_sx2_fixture_matches_the_original_file_and_server(requested_hash: bytes) -> None:
    file_hash = b"f" * 16
    hello = b"\xe3\x22\x00\x00\x00\x01\x10" + b"p" * 16 + bytes(16)
    probe = b"\xe3\x11\x00\x00\x00\x58" + file_hash + b"\xe3\x11\x00\x00\x00\x4f" + file_hash
    request = b"\xc5\x14\x00\x00\x00\x83\x04\x00\x00" + requested_hash
    expected_answer = (
        b"\xc5\x31\x00\x00\x00\x84\x04" + file_hash
        + bytes.fromhex("0100 34120000 3812 c0000209 3512")
        + b"t" * 16 + b"\x00"
    )
    fixture, client = socket.socketpair()
    with fixture, client:
        client.settimeout(2)
        pipelined_hashset_request = b"\xe3\x11\x00\x00\x00\x51" + file_hash
        client.sendall(hello + probe + request + pipelined_hashset_request)
        client.shutdown(socket.SHUT_WR)
        options = dict(
            seed=("192.0.2.8", 4663), seed_user_hash=b"s" * 16, file_hash=file_hash,
            file_name="fixture.bin",
            target_id=0x1234, target_port=4664, target_user_hash=b"t" * 16,
            server=("192.0.2.9", 4661), timeout_seconds=2,
        )
        if requested_hash != file_hash:
            with pytest.raises(ed2k_wire.Ed2kWireError, match="original file"):
                ed2k_wire.serve_solicited_sx2_low_id(fixture, **options)
            return

        receipt = ed2k_wire.serve_solicited_sx2_low_id(fixture, **options)
        expected_hello = (
            b"\xe3\x29\x00\x00\x00\x4c" + b"s" * 16
            + bytes.fromhex("c0000208 3712 01000000 030100fe00040000 000000000000")
        )
        assert ed2k_wire._recv_exact(client, len(expected_hello)) == expected_hello
        expected_probe = (
            b"\xe3\x1e\x00\x00\x00\x59" + file_hash + b"\x0b\x00fixture.bin"
            + b"\xe3\x13\x00\x00\x00\x50" + file_hash + b"\x00\x00"
        )
        assert ed2k_wire._recv_exact(client, len(expected_probe)) == expected_probe
        assert ed2k_wire._recv_exact(client, len(expected_answer)) == expected_answer
        assert receipt["answer"]["payloadHex"] == expected_answer[6:].hex()
        assert receipt["trailingBytesDrained"] == len(pipelined_hashset_request)


@pytest.mark.unit
def test_native_requested_parts_preserve_the_one_byte_progress_boundary() -> None:
    digest = bytes(range(16))
    part_size = 9_728_000
    # Leave two bytes missing from the first part. The first byte of the
    # second part brings progress to PARTSIZE-1; its next byte reaches PARTSIZE.
    offsets = struct.pack("<6I", 0, part_size, 0, 1, part_size + 2, 0)
    frame = ed2k_wire.Ed2kFrame(0xE3, 0x47, digest + offsets)
    first, second = ed2k_wire.decode_requested_parts(frame, file_hash=digest, file_size=2 * part_size - 1)
    assert (first.start, first.end, second.start, second.end) == (0, 1, part_size, part_size + 2)
    for start, value in ((part_size, b"a"), (part_size + 1, b"b")):
        assert second.sending_part(start, value) == (
            b"\xe3\x1a\x00\x00\x00\x46" + digest + struct.pack("<II", start, start + 1) + value
        )
    for start, value in ((part_size - 1, b"a"), (part_size + 1, b"ab"), (part_size, b"")):
        with pytest.raises(ValueError):
            second.sending_part(start, value)


@pytest.mark.unit
def test_native_requested_parts_bound_each_slot_and_match_the_offered_file() -> None:
    digest = bytes(range(16))
    maximum = ed2k_wire.MAX_PART_REQUEST_BYTES
    size = maximum + 9
    for bad_start, bad_end in ((0, maximum + 1), (size - 1, size + 1), (9, 8)):
        payload = digest + struct.pack("<6I", bad_start, 1, size - 1, bad_end, maximum + 1, size)
        frame = ed2k_wire.Ed2kFrame(0xE3, 0x47, payload)
        slots = ed2k_wire.decode_requested_parts(frame, file_hash=digest, file_size=size)
        assert [(slot.start, slot.end) for slot in slots] == [(1, maximum + 1), (size - 1, size)]
        with pytest.raises(ValueError):
            slots[-1].sending_part(size - 1, b"ab")
    for payload in (digest + bytes(23), digest + bytes(25), bytes(40)):
        with pytest.raises(ed2k_wire.Ed2kWireError):
            ed2k_wire.decode_requested_parts(ed2k_wire.Ed2kFrame(0xE3, 0x47, payload),
                                             file_hash=digest, file_size=size)


@pytest.fixture
def recording_client(monkeypatch: pytest.MonkeyPatch):
    """Capture outgoing request payloads without a server connection."""
    client = ed2k_wire.Ed2kWireClient("127.0.0.1", 4661)
    sent: list[tuple[int, bytes]] = []
    monkeypatch.setattr(client, "send", lambda opcode, payload: sent.append((opcode, payload)))
    return client, sent


@pytest.mark.unit
@pytest.mark.parametrize("rating", [None, 0, 4, 6])
def test_offer_preserves_omitted_valid_and_invalid_votes(recording_client, rating: int | None) -> None:
    client, sent = recording_client
    digest = bytes(range(16))
    client.offer_file(file_hash=digest, name="a.bin", size=2**32 + 3, rating=rating)

    vote = b"" if rating is None else b"\x83\xf7" + struct.pack("<I", rating)
    expected = (
        struct.pack("<I", 1) + digest + b"\xfb" * 6
        + struct.pack("<I", 3 if rating is None else 4)
        + b"\x82\x01\x05\x00a.bin"
        + bytes.fromhex("8302 03000000 833a 01000000")
        + vote
    )
    assert sent == [(ed2k_wire.OP_OFFERFILES, expected)]


@pytest.mark.unit
@pytest.mark.parametrize("rating", [True, -1, 2**32])
def test_offer_requires_an_unsigned_integer_rating(rating: int) -> None:
    with pytest.raises(ValueError, match="rating must fit in u32"):
        ed2k_wire.encode_offer_file(file_hash=bytes(16), name="a.bin", size=1, rating=rating)


@pytest.mark.unit
def test_server_search_request_codec_preserves_keyword_wire_shape() -> None:
    assert ed2k_wire.encode_search_request("fixture") == b"\x01\x07\x00fixture"


@pytest.mark.unit
def test_server_search_request_codec_matches_stock_size_expression() -> None:
    encoded = ed2k_wire.encode_search_request(
        "fixture",
        ed2k_wire.ServerSearchCriteria(
            min_size_bytes=12_345,
            max_size_bytes=12_345,
        ),
    )

    assert encoded == (
        b"\x00\x00"
        b"\x01\x07\x00fixture"
        b"\x00\x00"
        b"\x03\x39\x30\x00\x00\x03\x01\x00\x02"
        b"\x03\x39\x30\x00\x00\x04\x01\x00\x02"
    )


@pytest.mark.unit
def test_server_search_criteria_rejects_invalid_size_ranges() -> None:
    with pytest.raises(ValueError, match="positive u32"):
        ed2k_wire.ServerSearchCriteria(min_size_bytes=0)
    with pytest.raises(ValueError, match="greater than or equal"):
        ed2k_wire.ServerSearchCriteria(min_size_bytes=2, max_size_bytes=1)


@pytest.mark.unit
def test_clear_and_packed_frames_decode_to_the_same_payload() -> None:
    payload = b"protocol evidence"
    clear = ed2k_wire.encode_frame(0x42, payload)
    packed_body = zlib.compress(payload)
    packed = (
        bytes([ed2k_wire.PROTO_PACKED])
        + struct.pack("<I", len(packed_body) + 1)
        + b"\x42"
        + packed_body
    )

    assert ed2k_wire.decode_frame_bytes(clear).payload == payload
    assert ed2k_wire.decode_frame_bytes(packed).payload == payload


@pytest.mark.unit
def test_login_request_uses_stock_tags_without_private_highid_controls() -> None:
    payload = ed2k_wire.encode_login_request(
        user_hash=bytes(range(16)),
        tcp_port=4662,
        nickname="wire-probe",
    )

    assert payload[:16] == bytes(range(16))
    assert payload[16:22] == struct.pack("<IH", 0, 4662)
    assert int.from_bytes(payload[22:26], "little") == 2
    assert b"wire-probe" in payload
    assert ed2k_wire.DEFAULT_SERVER_FLAGS & ed2k_wire.SRVCAP_LUGDUNUM_NAT_CALLBACK

    assert ed2k_wire.decode_login_request(payload) == {
        "user_hash": bytes(range(16)).hex().upper(),
        "client_id": 0,
        "tcp_port": 4662,
        "tag_count": 2,
        "tags": [
            {"name": ed2k_wire.CT_NAME, "value": "wire-probe"},
            {
                "name": ed2k_wire.CT_SERVER_FLAGS,
                "value": ed2k_wire.DEFAULT_SERVER_FLAGS,
            },
        ],
    }


@pytest.mark.unit
def test_login_request_decoder_rejects_trailing_bytes() -> None:
    payload = ed2k_wire.encode_login_request(
        user_hash=bytes(range(16)),
        tcp_port=4662,
        nickname="wire-probe",
    )

    with pytest.raises(ed2k_wire.Ed2kWireError, match="trailing bytes"):
        ed2k_wire.decode_login_request(payload + b"\x00")


@pytest.mark.unit
def test_server_session_reply_decoders_are_exact() -> None:
    assert ed2k_wire.decode_id_change(struct.pack("<I", 7) + b"extension") == {
        "assigned_id": 7,
        "id_kind": "low-id",
        "extension_hex": b"extension".hex().upper(),
    }
    assert ed2k_wire.decode_server_status(struct.pack("<II", 2, 1)) == {
        "users": 2,
        "files": 1,
    }

    with pytest.raises(ed2k_wire.Ed2kWireError, match="trailing bytes"):
        ed2k_wire.decode_server_status(struct.pack("<II", 2, 1) + b"\x00")


@pytest.mark.unit
def test_server_callback_request_and_short_reply_match_stock_vectors() -> None:
    assert ed2k_wire.encode_callback_request(0x0012_3456) == bytes.fromhex("56341200")
    assert ed2k_wire.decode_callback_requested(bytes.fromhex("7F0000013612")) == {
        "peer_host": "127.0.0.1",
        "peer_port": 4662,
        "has_crypt_profile": False,
        "connect_options": None,
        "user_hash": None,
        "payload_length": 6,
        "trailing_hex": "",
    }


@pytest.mark.unit
def test_server_callback_reply_decodes_crypt_profile_and_rejects_truncation() -> None:
    payload = bytes.fromhex("01020304361203") + bytes([0xAB]) * 16
    assert ed2k_wire.decode_callback_requested(payload) == {
        "peer_host": "1.2.3.4",
        "peer_port": 4662,
        "has_crypt_profile": True,
        "connect_options": 3,
        "user_hash": "AB" * 16,
        "payload_length": 23,
        "trailing_hex": "",
    }

    with pytest.raises(ed2k_wire.Ed2kWireError, match="truncated"):
        ed2k_wire.decode_callback_requested(payload[:5])


@pytest.mark.unit
@pytest.mark.parametrize("target_client_id", [0, ed2k_wire.LOW_ID_CEILING, True])
def test_server_callback_request_requires_nonzero_low_id(target_client_id: int) -> None:
    with pytest.raises(ValueError, match="nonzero LowID"):
        ed2k_wire.encode_callback_request(target_client_id)


@pytest.mark.unit
def test_server_udp_status_transaction_decoder_preserves_extended_fields() -> None:
    challenge = 0x55AA_1234
    request = struct.pack("<I", challenge)
    response = struct.pack(
        "<IIIIIIIIHHI",
        challenge,
        1,
        1,
        1000,
        5000,
        200000,
        ed2k_wire.SERVER_UDP_FLAG_UDPOBFUSCATION
        | ed2k_wire.SERVER_UDP_FLAG_TCPOBFUSCATION,
        0,
        0,
        0,
        0x11223344,
    )

    assert ed2k_wire.decode_server_udp_status_request(request) == {
        "challenge": challenge
    }
    assert ed2k_wire.decode_server_udp_status_response(
        response,
        expected_challenge=challenge,
        server_port=4661,
    ) == {
        "challenge": challenge,
        "users": 1,
        "files": 1,
        "max_users": 1000,
        "soft_files": 5000,
        "hard_files": 200000,
        "udp_flags": 0x600,
        "low_id_users": 0,
        "wire_obfuscation_port_udp": 0,
        "wire_obfuscation_port_tcp": 0,
        "obfuscation_port_udp": 4673,
        "obfuscation_port_tcp": 4661,
        "udp_key": 0x11223344,
        "trailing_hex": "",
    }

    with pytest.raises(ed2k_wire.Ed2kWireError, match="does not match"):
        ed2k_wire.decode_server_udp_status_response(
            response,
            expected_challenge=challenge + 1,
        )


@pytest.mark.unit
def test_server_udp_source_v1_request_codec_is_hash_only_and_lengthless() -> None:
    first_hash = bytes.fromhex("00112233445566778899AABBCCDDEEFF")
    second_hash = bytes.fromhex("FFEEDDCCBBAA99887766554433221100")

    single = ed2k_wire.encode_server_udp_source_v1_request([first_hash])
    batch = ed2k_wire.encode_server_udp_source_v1_request([first_hash, second_hash])

    assert (
        single
        == bytes([ed2k_wire.PROTO_EDONKEY, ed2k_wire.OP_GLOBGETSOURCES]) + first_hash
    )
    assert len(single) == 18
    assert ed2k_wire.decode_server_udp_source_v1_request(single) == {
        "hash_count": 1,
        "hashes": [first_hash.hex().upper()],
    }
    assert ed2k_wire.decode_server_udp_source_v1_request(batch) == {
        "hash_count": 2,
        "hashes": [first_hash.hex().upper(), second_hash.hex().upper()],
    }


@pytest.mark.unit
def test_server_udp_source_v1_request_codec_rejects_malformed_datagrams() -> None:
    file_hash = bytes.fromhex("00112233445566778899AABBCCDDEEFF")

    with pytest.raises(ValueError, match="at least one"):
        ed2k_wire.encode_server_udp_source_v1_request([])
    with pytest.raises(ValueError, match="16 bytes"):
        ed2k_wire.encode_server_udp_source_v1_request([file_hash[:-1]])
    with pytest.raises(ed2k_wire.Ed2kWireError, match="shorter"):
        ed2k_wire.decode_server_udp_source_v1_request(b"\xe3")
    with pytest.raises(ed2k_wire.Ed2kWireError, match="protocol marker"):
        ed2k_wire.decode_server_udp_source_v1_request(b"\xd4\x9a" + file_hash)
    with pytest.raises(ed2k_wire.Ed2kWireError, match="opcode"):
        ed2k_wire.decode_server_udp_source_v1_request(b"\xe3\x94" + file_hash)
    with pytest.raises(ed2k_wire.Ed2kWireError, match="complete 16-byte hashes"):
        ed2k_wire.decode_server_udp_source_v1_request(b"\xe3\x9a")
    with pytest.raises(ed2k_wire.Ed2kWireError, match="complete 16-byte hashes"):
        ed2k_wire.decode_server_udp_source_v1_request(
            b"\xe3\x9a" + file_hash + struct.pack("<I", 123)
        )


@pytest.mark.unit
def test_server_udp_source_v2_request_codec_preserves_normal_and_large_sizes() -> None:
    normal_hash = bytes.fromhex("00112233445566778899AABBCCDDEEFF")
    large_hash = bytes.fromhex("FFEEDDCCBBAA99887766554433221100")
    normal_size = 4_290_048_000
    large_size = 4_290_048_001
    assert ed2k_wire.encode_source_request(normal_hash, normal_size) == normal_hash + struct.pack("<I", normal_size)
    assert ed2k_wire.encode_source_request(large_hash, large_size) == large_hash + struct.pack("<IQ", 0, large_size)

    datagram = ed2k_wire.encode_server_udp_source_v2_request(
        [(normal_hash, normal_size), (large_hash, large_size)]
    )

    assert datagram == (
        bytes([ed2k_wire.PROTO_EDONKEY, ed2k_wire.OP_GLOBGETSOURCES2])
        + normal_hash
        + struct.pack("<I", normal_size)
        + large_hash
        + struct.pack("<IQ", 0, large_size)
    )
    assert ed2k_wire.decode_server_udp_source_v2_request(datagram) == {
        "target_count": 2,
        "targets": [
            {
                "hash": normal_hash.hex().upper(),
                "size_bytes": normal_size,
                "large_file": False,
            },
            {
                "hash": large_hash.hex().upper(),
                "size_bytes": large_size,
                "large_file": True,
            },
        ],
    }


@pytest.mark.unit
def test_server_udp_source_v2_request_codec_rejects_noncanonical_datagrams() -> None:
    file_hash = bytes.fromhex("00112233445566778899AABBCCDDEEFF")

    with pytest.raises(ValueError, match="at least one"):
        ed2k_wire.encode_server_udp_source_v2_request([])
    with pytest.raises(ValueError, match="16 bytes"):
        ed2k_wire.encode_server_udp_source_v2_request([(file_hash[:-1], 123)])
    with pytest.raises(ValueError, match="nonzero u64"):
        ed2k_wire.encode_server_udp_source_v2_request([(file_hash, 0)])
    with pytest.raises(ValueError, match="nonzero u64"):
        ed2k_wire.encode_server_udp_source_v2_request([(file_hash, 1 << 64)])
    with pytest.raises(ed2k_wire.Ed2kWireError, match="protocol marker"):
        ed2k_wire.decode_server_udp_source_v2_request(
            b"\xd4\x94" + file_hash + struct.pack("<I", 123)
        )
    with pytest.raises(ed2k_wire.Ed2kWireError, match="opcode"):
        ed2k_wire.decode_server_udp_source_v2_request(
            b"\xe3\x9a" + file_hash + struct.pack("<I", 123)
        )
    with pytest.raises(ed2k_wire.Ed2kWireError, match="at least one"):
        ed2k_wire.decode_server_udp_source_v2_request(b"\xe3\x94")
    with pytest.raises(ed2k_wire.Ed2kWireError, match="16-byte hash"):
        ed2k_wire.decode_server_udp_source_v2_request(b"\xe3\x94" + file_hash)
    with pytest.raises(ed2k_wire.Ed2kWireError, match="8-byte file size"):
        ed2k_wire.decode_server_udp_source_v2_request(
            b"\xe3\x94" + file_hash + struct.pack("<I", 0)
        )
    with pytest.raises(ed2k_wire.Ed2kWireError, match="requires a size above the legacy limit"):
        ed2k_wire.decode_server_udp_source_v2_request(
            b"\xe3\x94" + file_hash + struct.pack("<IQ", 0, 4_290_048_000)
        )
    with pytest.raises(ed2k_wire.Ed2kWireError, match="requires the large-file marker"):
        ed2k_wire.decode_server_udp_source_v2_request(
            b"\xe3\x94" + file_hash + struct.pack("<I", 4_290_048_001)
        )


@pytest.mark.unit
def test_server_udp_source_reply_codec_preserves_exact_plaintext_source() -> None:
    file_hash = bytes.fromhex("00112233445566778899AABBCCDDEEFF")
    source_ip = bytes([198, 18, 240, 2])
    source_id = int.from_bytes(source_ip, "little")

    datagram = ed2k_wire.encode_server_udp_source_reply(
        file_hash=file_hash,
        sources=[(source_id, 4662)],
    )

    assert datagram == (
        bytes([ed2k_wire.PROTO_EDONKEY, ed2k_wire.OP_GLOBFOUNDSOURCES])
        + file_hash
        + b"\x01"
        + source_ip
        + struct.pack("<H", 4662)
    )
    assert len(datagram) == 25
    assert ed2k_wire.decode_server_udp_source_reply(datagram) == {
        "hash": file_hash.hex().upper(),
        "source_count": 1,
        "sources": [
            {
                "kind": "high-id",
                "client_id": source_id,
                "host": "198.18.240.2",
                "port": 4662,
                "crypt_options": 0,
                "user_hash": None,
            }
        ],
    }


@pytest.mark.unit
def test_server_udp_source_reply_codec_rejects_malformed_lengths() -> None:
    file_hash = bytes.fromhex("00112233445566778899AABBCCDDEEFF")
    source = struct.pack(
        "<IH", int.from_bytes(bytes([198, 18, 240, 2]), "little"), 4662
    )

    with pytest.raises(ValueError, match="16 bytes"):
        ed2k_wire.encode_server_udp_source_reply(
            file_hash=file_hash[:-1], sources=[]
        )
    with pytest.raises(ValueError, match="source count"):
        ed2k_wire.encode_server_udp_source_reply(
            file_hash=file_hash,
            sources=[(0x01020304, 4662)] * 256,
        )
    with pytest.raises(ValueError, match="TCP port"):
        ed2k_wire.encode_server_udp_source_reply(
            file_hash=file_hash,
            sources=[(0x01020304, 0)],
        )
    with pytest.raises(ed2k_wire.Ed2kWireError, match="protocol marker"):
        ed2k_wire.decode_server_udp_source_reply(b"\xd4\x9b" + file_hash + b"\x00")
    with pytest.raises(ed2k_wire.Ed2kWireError, match="opcode"):
        ed2k_wire.decode_server_udp_source_reply(b"\xe3\x42" + file_hash + b"\x00")
    with pytest.raises(ed2k_wire.Ed2kWireError, match="requires"):
        ed2k_wire.decode_server_udp_source_reply(b"\xe3\x9b" + file_hash)
    with pytest.raises(ed2k_wire.Ed2kWireError, match="length mismatch"):
        ed2k_wire.decode_server_udp_source_reply(
            b"\xe3\x9b" + file_hash + b"\x02" + source
        )
    with pytest.raises(ed2k_wire.Ed2kWireError, match="length mismatch"):
        ed2k_wire.decode_server_udp_source_reply(
            b"\xe3\x9b" + file_hash + b"\x01" + source + b"\x00"
        )


@pytest.mark.unit
def test_server_udp_description_decoder_requires_modern_challenge_and_exact_tags() -> None:
    challenge = 0x1234_F0FF
    tags = b"".join(
        [
            bytes([ed2k_wire.TAG_SHORT_NAME | ed2k_wire.TAGTYPE_STRING, ed2k_wire.ST_SERVERNAME])
            + struct.pack("<H", 12)
            + b"local-server",
            bytes([ed2k_wire.TAG_SHORT_NAME | ed2k_wire.TAGTYPE_STRING, ed2k_wire.ST_DESCRIPTION])
            + struct.pack("<H", 13)
            + b"deterministic",
            bytes([ed2k_wire.TAG_SHORT_NAME | ed2k_wire.TAGTYPE_UINT32, ed2k_wire.ST_VERSION])
            + struct.pack("<I", (17 << 16) | 6),
            bytes([ed2k_wire.TAG_SHORT_NAME | ed2k_wire.TAGTYPE_STRING, ed2k_wire.ST_AUXPORTSLIST])
            + struct.pack("<H", 13)
            + b"4661, 4662, 0",
        ]
    )
    response = struct.pack("<II", challenge, 4) + tags

    assert ed2k_wire.decode_server_udp_description_request(
        struct.pack("<I", challenge)
    ) == {"challenge": challenge}
    decoded = ed2k_wire.decode_server_udp_description_response(
        response,
        expected_challenge=challenge,
    )
    assert decoded["name"] == "local-server"
    assert decoded["description"] == "deterministic"
    assert decoded["version"] == "17.06"
    assert decoded["auxiliary_ports"] == [4661, 4662]
    assert decoded["response_format"] == "tagged"

    with pytest.raises(ed2k_wire.Ed2kWireError, match="modern challenged format"):
        ed2k_wire.decode_server_udp_description_response(b"\x06\x00Server\x00\x00")


@pytest.mark.unit
def test_server_ident_decoder_preserves_identity_and_tags() -> None:
    payload = (
        bytes.fromhex("00112233445566778899AABBCCDDEEFF")
        + bytes([192, 0, 2, 10])
        + struct.pack("<H", 4661)
        + struct.pack("<I", 3)
        + bytes([ed2k_wire.TAG_SHORT_NAME | ed2k_wire.TAGTYPE_STRING, ed2k_wire.ST_SERVERNAME])
        + struct.pack("<H", 12)
        + b"local-server"
        + bytes([ed2k_wire.TAG_SHORT_NAME | ed2k_wire.TAGTYPE_STRING, ed2k_wire.ST_DESCRIPTION])
        + struct.pack("<H", 13)
        + b"deterministic"
        + bytes([ed2k_wire.TAG_SHORT_NAME | ed2k_wire.TAGTYPE_UINT32, 0x87])
        + struct.pack("<I", 1000)
    )

    assert ed2k_wire.decode_server_ident(payload) == {
        "server_hash": "00112233445566778899AABBCCDDEEFF",
        "advertised_ip": "192.0.2.10",
        "advertised_port": 4661,
        "name": "local-server",
        "description": "deterministic",
        "tags": [
            {"name": ed2k_wire.ST_SERVERNAME, "value": "local-server"},
            {"name": ed2k_wire.ST_DESCRIPTION, "value": "deterministic"},
            {"name": 0x87, "value": 1000},
        ],
    }


@pytest.mark.unit
def test_server_ident_decoder_rejects_trailing_bytes() -> None:
    with pytest.raises(ed2k_wire.Ed2kWireError, match="trailing bytes"):
        ed2k_wire.decode_server_ident(bytes(16 + 4 + 2) + struct.pack("<I", 0) + b"\x00")


@pytest.mark.unit
def test_search_result_decoder_preserves_hash_size_and_source_counts() -> None:
    file_hash = bytes.fromhex("00112233445566778899AABBCCDDEEFF")
    tags = b"".join(
        [
            bytes([0x82, ed2k_wire.FT_FILENAME])
            + struct.pack("<H", 11)
            + b"fixture.bin",
            bytes([0x89, ed2k_wire.FT_FILESIZE]) + b"\x7b",
            bytes([0x89, ed2k_wire.FT_SOURCES]) + b"\x02",
            bytes([0x89, ed2k_wire.FT_COMPLETE_SOURCES]) + b"\x01",
        ]
    )
    payload = (
        struct.pack("<I", 1)
        + file_hash
        + struct.pack("<IH", 0x01020304, 4662)
        + struct.pack("<I", 4)
        + tags
        + b"\x00"
    )

    assert ed2k_wire.decode_search_results(payload) == [
        {
            "hash": file_hash.hex().upper(),
            "name": "fixture.bin",
            "size": 123,
            "sources": 2,
            "complete_sources": 1,
            "result_source_id": 0x01020304,
            "result_source_port": 4662,
        }
    ]


@pytest.mark.unit
def test_encoded_search_preserves_boolean_expression_and_packed_ratings(recording_client, monkeypatch) -> None:
    client, sent = recording_client
    # Compact UINT16, classic UINT32, and an unrated result on the same page.
    page = (
        struct.pack("<I", 3)
        + b"a" * 16 + bytes(6) + bytes.fromhex("01000000 88f7 e542")
        + b"b" * 16 + bytes(6) + bytes.fromhex("01000000 030100f7 ff640000")
        + b"c" * 16 + bytes(10)
        + b"\x00"
    )

    def reply(opcodes: set[int]) -> ed2k_wire.Ed2kFrame:
        assert opcodes == {ed2k_wire.OP_SEARCHRESULT}
        return ed2k_wire.Ed2kFrame(ed2k_wire.PROTO_EDONKEY, ed2k_wire.OP_SEARCHRESULT, page)

    monkeypatch.setattr(client, "receive_until", reply)
    expression = (
        bytes([ed2k_wire.SEARCH_PARAM_BOOLEAN, ed2k_wire.SEARCH_BOOL_OR])
        + ed2k_wire.encode_search_request("delta")
        + ed2k_wire.encode_search_request("2")
    )
    rows = client.search_encoded(expression, include_rating=True)
    assert sent == [(ed2k_wire.OP_SEARCHREQUEST, b"\x00\x01\x01\x05\x00delta\x01\x01\x00\x32")]
    assert [row["packed_rating"] for row in rows] == [0x42E5, 0x64FF, None]
    for row in rows:
        del row["packed_rating"]
    assert client.search_term("sample") == client.search_hash(b"a" * 16) == rows


@pytest.mark.unit
def test_search_diagnostics_distinguish_non_numeric_ratings_from_missing_votes() -> None:
    page = struct.pack("<I", 1) + bytes(22) + bytes.fromhex("01000000 85f7 01")
    assert "packed_rating" not in ed2k_wire.decode_search_results(page)[0]
    with pytest.raises(ed2k_wire.Ed2kWireError, match="FT_FILERATING"):
        ed2k_wire.decode_search_results(page, include_rating=True)


@pytest.mark.unit
def test_search_media_text_preserves_present_tags_only_when_requested(recording_client, monkeypatch):
    client, _ = recording_client
    # Compact string, classic short string and an empty tag must all count as present.
    row = bytes(22) + bytes.fromhex("03000000 82d0 0100 61 110100d1 62 82d2 0000")
    page = struct.pack("<I", 1) + row
    frame = ed2k_wire.Ed2kFrame(ed2k_wire.PROTO_EDONKEY, ed2k_wire.OP_SEARCHRESULT, page)
    monkeypatch.setattr(client, "receive_until", lambda _: frame)
    packet = b"\xe3\x99" + row
    assert "media_text" not in client.search_term("sample")[0]
    assert "media_text" not in ed2k_wire.decode_server_udp_search_result(packet)
    tcp = client.search_encoded(ed2k_wire.encode_search_request("sample"), include_media_text=True)
    udp = ed2k_wire.decode_server_udp_search_result(packet, include_media_text=True)
    assert tcp[0]["media_text"] == udp["media_text"] == {"artist": "a", "album": "b", "title": ""}
    empty = struct.pack("<I", 1) + bytes(26)
    assert ed2k_wire.decode_search_results(empty, include_media_text=True)[0]["media_text"] == {}
    malformed = struct.pack("<I", 1) + bytes(22) + bytes.fromhex("01000000 89d0 00")
    with pytest.raises(ed2k_wire.Ed2kWireError, match="media text"):
        ed2k_wire.decode_search_results(malformed, include_media_text=True)


@pytest.mark.unit
def test_udp_search_uses_the_same_expression_and_unframed_result_as_tcp():
    expression = ed2k_wire.encode_search_request("sample 2")
    assert ed2k_wire.encode_server_udp_search_request(expression) == (
        bytes.fromhex("e3 90 01000000 89 0e 01") + expression
    )
    with pytest.raises(ValueError, match="expression"):
        ed2k_wire.encode_server_udp_search_request(b"")
    for tags, expected in [
        ("01000000 88f7 e542", 0x42E5),
        ("01000000 030100f7 ff640000", 0x64FF),
        ("00000000", None),
    ]:
        row = bytes(range(22)) + bytes.fromhex(tags)
        udp = ed2k_wire.decode_server_udp_search_result(b"\xe3\x99" + row)
        assert udp["packed_rating"] == expected
        tcp = ed2k_wire.decode_search_results(struct.pack("<I", 1) + row + b"\x01", include_rating=True)
        assert tcp == [udp]


@pytest.mark.unit
@pytest.mark.parametrize("packet", [
    b"\xe3", b"\xd4\x99" + bytes(26), b"\xe3\x9b" + bytes(26),
    b"\xe3\x99" + bytes(25), b"\xe3\x99" + bytes(27),
    b"\xe3\x99" + bytes(22) + bytes.fromhex("01000000 85f7 01"),
])
def test_udp_search_rejects_other_opcodes_truncation_and_tcp_trailers(packet):
    with pytest.raises(ed2k_wire.Ed2kWireError):
        ed2k_wire.decode_server_udp_search_result(packet)


@pytest.mark.unit
def test_obfuscated_source_decoder_distinguishes_lowid_and_highid() -> None:
    file_hash = bytes.fromhex("00112233445566778899AABBCCDDEEFF")
    user_hash = bytes.fromhex("FFEEDDCCBBAA99887766554433221100")
    payload = (
        file_hash
        + b"\x02"
        + struct.pack("<IHB", 7, 4662, 0)
        + struct.pack("<IHB", int.from_bytes(b"\xc0\x00\x02\x0a", "little"), 4663, 0x81)
        + user_hash
    )

    decoded = ed2k_wire.decode_found_sources(payload, obfuscated=True)

    assert decoded["source_count"] == 2
    assert decoded["sources"][0] == {
        "kind": "low-id",
        "client_id": 7,
        "host": None,
        "port": 4662,
        "crypt_options": 0,
        "user_hash": None,
    }
    assert decoded["sources"][1] == {
        "kind": "high-id",
        "client_id": int.from_bytes(b"\xc0\x00\x02\x0a", "little"),
        "host": "192.0.2.10",
        "port": 4663,
        "crypt_options": 0x81,
        "user_hash": user_hash.hex().upper(),
    }


@pytest.mark.unit
def test_peer_frame_mode_decodes_emule_packets_explicitly():
    frame = bytes([ed2k_wire.PROTO_EMULE]) + ed2k_wire.encode_frame(1, b"peer-info")[1:]
    with pytest.raises(ed2k_wire.Ed2kWireError, match="protocol marker"):
        ed2k_wire.decode_frame_bytes(frame)
    decoded = ed2k_wire.decode_frame_bytes(frame, peer_protocol=True)
    assert (decoded.marker, decoded.opcode, decoded.payload) == (ed2k_wire.PROTO_EMULE, 1, b"peer-info")
    assert ed2k_wire.Ed2kWireClient("127.0.0.1", 4662, peer_protocol=True).peer_protocol
