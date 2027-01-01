"""Script login assignments for disposable native eD2K client profiles."""

import hashlib
import math
import socket
import struct
import time
from collections.abc import Callable, Sequence
from concurrent.futures import ThreadPoolExecutor
from functools import partial
from ipaddress import IPv4Address
from pathlib import Path
from select import select

from emule_test_harness import ed2k_wire as wire

OP_RECHECKFIREWALL = 0x27
TCP_FIREWALL_RECHECK = 0x0080_0000


def receive_frame(
    stream: socket.socket, deadline: float, *, allow_eof: bool = False,
    on_reset: Callable[[], None] | None = None,
) -> tuple[bytes, wire.Ed2kFrame] | None:
    """Read a bounded frame under one deadline, distinguishing clean EOF from truncation."""
    data = bytearray()

    def fill(size: int) -> bool:
        while len(data) < size:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("Native TCP witness exceeded its frame deadline")
            stream.settimeout(remaining)
            try:
                chunk = stream.recv(size - len(data))
            except ConnectionResetError:
                if data or not allow_eof or on_reset is None:
                    raise
                on_reset()
                return False
            if not chunk:
                if allow_eof and not data:
                    return False
                raise wire.Ed2kWireError("Native client disconnected during the TCP witness")
            data.extend(chunk)
        return True

    if not fill(6):
        return None
    length = int.from_bytes(data[1:5], "little")
    if data[0] not in (wire.PROTO_EDONKEY, wire.PROTO_PACKED) or not 1 <= length <= wire.MAX_FRAME_BYTES:
        raise wire.Ed2kWireError("Expected a bounded eD2K server frame")
    fill(5 + length)
    raw = bytes(data)
    return raw, wire.decode_frame_bytes(raw)


def _receive_login(stream: socket.socket, deadline: float, expected_user_hash: bytes) -> tuple[dict, bytes]:
    if len(expected_user_hash) != 16:
        raise ValueError("Native server fixtures require a 16-byte login hash")
    received = receive_frame(stream, deadline)
    assert received is not None
    raw, login = received
    if login.opcode != wire.OP_LOGINREQUEST:
        raise wire.Ed2kWireError("Expected native server LOGINREQUEST")
    identity = wire.decode_login_request(login.payload)
    if identity["user_hash"] != expected_user_hash.hex().upper():
        raise wire.Ed2kWireError("Native server login did not match the selected client")
    return identity, raw


def send_assignment(
    stream: socket.socket, deadline: float, *, expected_user_hash: bytes, flags: int, assigned_id: int | None = None,
) -> tuple[dict[str, object], bytes]:
    """Match the selected client before assigning an explicit ID or the socket's HighID."""
    identity, _ = _receive_login(stream, deadline, expected_user_hash)
    if assigned_id is None:
        assigned_id = int.from_bytes(socket.inet_aton(stream.getpeername()[0]), "little")
        if assigned_id < wire.LOW_ID_CEILING:
            raise ValueError("A native TCP witness needs a client address that encodes as a HighID")
    frame = wire.encode_frame(wire.OP_IDCHANGE, struct.pack("<II", assigned_id, flags))
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError("Native TCP witness exceeded its assignment deadline")
    stream.settimeout(remaining)
    stream.sendall(frame)
    return identity, frame


def firewall_login(stream: socket.socket, deadline: float, *, user_hash: bytes, port: int) -> dict:
    """Identify one isolated daemon by its actual login, before sending any server flags."""
    if stream.getpeername()[0] != "127.0.0.1" or stream.getsockname()[0] != "127.0.0.1":
        raise ValueError("Firewall controls require a loopback server and client")
    login, raw = _receive_login(stream, deadline, user_hash)
    if raw[0] != wire.PROTO_EDONKEY or login["tcp_port"] != port:
        raise wire.Ed2kWireError("Unexpected login protocol or advertised TCP port")
    return {"loginFrameHex": raw.hex(), "clientEndpoint": stream.getpeername(),
            "serverEndpoint": stream.getsockname(), "loginPort": port, "priorId": login["client_id"],
            "recheckFrames": []}


def firewall_assignment(stream: socket.socket, *, client_id: int, flags: int, public_ip: str) -> str:
    """Keep the simulated gateway address and the server's reported client IP in agreement."""
    payload = struct.pack("<III4s", client_id, flags, 0, IPv4Address(public_ip).packed)
    frame = wire.encode_frame(wire.OP_IDCHANGE, payload)
    stream.sendall(frame)
    return frame.hex()


def observe_firewall_frames(
    stream: socket.socket, deadline: float, session: dict, *, expected_port: int | None = None,
    expect_eof: bool = False,
) -> None:
    """Read through unrelated startup traffic until the request, legacy EOF, or a quiet socket."""
    while expected_port is not None or expect_eof or select([stream], [], [], 0)[0]:
        received = receive_frame(stream, deadline, allow_eof=expect_eof)
        if received is None:
            session["closedByClient"] = True
            return
        raw, frame = received
        if frame.opcode == wire.OP_LOGINREQUEST:
            raise wire.Ed2kWireError("Second login on a selected server socket")
        if frame.opcode != OP_RECHECKFIREWALL:
            continue
        session["recheckFrames"].append(raw.hex())
        # Compare raw bytes so a packed frame, a trailing byte, or the wrong
        # transport's port cannot pass a decoded-opcode-only assertion.
        if (expected_port is None or len(session["recheckFrames"]) != 1
                or raw != wire.encode_frame(OP_RECHECKFIREWALL, struct.pack("<H", expected_port))):
            raise wire.Ed2kWireError("Unexpected OP_RECHECKFIREWALL or incorrect TCP port")
        return


def _relay_callback(listener: socket.socket, bound_port: int, deadline: float) -> None:
    """Forward one bounded TCP connection between the translated and bound loopback ports."""
    listener.settimeout(max(0, deadline - time.monotonic()))
    callback, source = listener.accept()
    with callback:
        if source[0] != "127.0.0.1":
            raise ValueError("Unexpected callback origin")
        with socket.create_connection(("127.0.0.1", bound_port), timeout=3) as daemon:
            budget = 128 * 1024
            while budget > 0:
                ready = select([callback, daemon], [], [], max(0, deadline - time.monotonic()))[0]
                if not ready or time.monotonic() >= deadline:
                    raise TimeoutError("Translated callback exceeded its deadline")
                for reader in ready:
                    data = reader.recv(8192)
                    if not data:
                        return
                    budget -= len(data)
                    writer = daemon if reader is callback else callback
                    writer.settimeout(3)
                    writer.sendall(data)
            raise wire.Ed2kWireError("Translated callback exceeded its byte budget")


def verify_callback_identity(transcript: list[dict], *, user_hash: bytes, client_id: int,
                             tcp_port: int, server: tuple[str, int]) -> dict:
    """Bind the inbound HELLOANSWER to the login, ID, translated port and selected server."""
    answers = [row for row in transcript if row["direction"] == "recv" and row["opcode"] == wire.OP_HELLOANSWER]
    if len(answers) != 1:
        raise wire.Ed2kWireError("Expected one callback HELLOANSWER")
    answer = answers[0]
    payload = bytes.fromhex(answer["payloadHex"])
    frame = wire.Ed2kFrame(answer["protocolMarker"], answer["opcode"], payload)
    advertised, _ = wire.decode_hello_answer_ports(frame)
    if (payload[:20] != user_hash + struct.pack("<I", client_id) or advertised != tcp_port
            or payload[-6:] != socket.inet_aton(server[0]) + struct.pack("<H", server[1])):
        raise wire.Ed2kWireError("Callback HELLOANSWER did not match the selected login")
    return {"helloAnswer": answer, "advertisedTcpPort": advertised, "clientId": client_id}


def observe_translated_callback(
    listener: socket.socket, *, bound_port: int, user_hash: bytes, client_id: int, session: dict,
    file_hash: str, payload: bytes, promote: Callable[[], None], timeout_seconds: float,
) -> None:
    """Require a real inbound LowID HELLO, then verify file data over that same TCP connection."""
    from .ed2k_file_observer import Ed2kFilePeerObserver

    host, port = listener.getsockname()
    if host != "127.0.0.1" or port == bound_port:
        raise ValueError("Expected an isolated translated TCP listener")
    with ThreadPoolExecutor(max_workers=1) as pool:
        relay = pool.submit(_relay_callback, listener, bound_port, time.monotonic() + timeout_seconds)
        with Ed2kFilePeerObserver(host, port, min(5, timeout_seconds)) as peer:
            session["callback"] = verify_callback_identity(
                peer.transcript, user_hash=user_hash, client_id=client_id, tcp_port=port,
                server=session["serverEndpoint"],
            )
            promote()
            if not peer.filename_available(file_hash) or not peer.start_upload(file_hash):
                raise wire.Ed2kWireError("Callback did not admit the selected file")
            received = peer.request_range(file_hash, 0, len(payload))
            if not received or received != payload:
                raise wire.Ed2kWireError("Callback file bytes did not match the fixture")
            session["transfer"] = {"fileHash": file_hash, "verifiedBytes": len(received),
                                   "sha256": hashlib.sha256(received).hexdigest(), "frames": peer.transcript}
        relay.result()


def smart_id_assignments(identity: str, *, pending_zero: bool = True) -> tuple[int | None, ...]:
    """Start with a HighID, then consume the client's full armed budget before its final LowID."""
    if identity not in ("stock_emule", "amule"):
        raise ValueError("Smart ID witness requires stock eMule or official aMule")
    # Stock and aMule exhaust different armed budgets. Zero consumes one slot.
    count = 3 if identity == "stock_emule" else 4
    first = 0 if pending_zero else 1
    return (None, *range(first, first + count))


def confirm_amule_resets(log: Path, resets: list[tuple[str, int]]) -> None:
    """After clean shutdown, corroborate a frame-boundary RST on each distinct server."""
    if not resets:
        return
    with log.open("rb") as stream:
        content = stream.read(1024 * 1024 + 1)
    if len(content) > 1024 * 1024:
        raise wire.Ed2kWireError("The disposable aMule log exceeded its witness budget")
    lines = content.decode("utf-8", errors="replace").splitlines()
    for endpoint, assigned_id in resets:
        reason = "rejected our login (no client ID assigned). Disconnecting." if assigned_id == 0 else "timed out."
        suffix = f"({endpoint}) {reason}"
        if sum(line.endswith(suffix) for line in lines) != 1:
            raise wire.Ed2kWireError(f"Unconfirmed aMule disconnect from {endpoint} after ID {assigned_id}")


def observe_established_zero(
    stream: socket.socket, *, identity: str, login_ip: str, endpoint: tuple[str, int],
    expected_user_hash: bytes, accepted_id: int, tcp_port: int, deadline: float,
    amule_resets: list[tuple[str, int]] | None = None,
) -> dict:
    """Issue an ordered follow-up after the final LowID published its expected share."""
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError("Smart ID witness exceeded its established session deadline")
    stream.settimeout(remaining)
    zero = wire.encode_frame(wire.OP_IDCHANGE, bytes(8))
    if identity == "amule":
        # On Windows the ASIO close can reset even a fully consumed stream.
        # Only the native driver can confirm that close after clean shutdown.
        stream.sendall(zero)
        on_reset = None
        if amule_resets is not None:
            on_reset = partial(amule_resets.append, (f"{endpoint[0]}:{endpoint[1]}", 0))
        while receive_frame(stream, deadline, allow_eof=True, on_reset=on_reset) is not None:
            pass
        return {"zeroFrameHex": zero.hex(), "closedByClient": True}
    if identity != "stock_emule":
        raise ValueError("Unknown established session fixture")

    # TCP ordering proves that stock processed the zero before the callback.
    # A new listener proves that a previous connection cannot satisfy it.
    host, port = endpoint
    bound = IPv4Address(host)
    if not bound.is_private or bound.is_unspecified:
        raise ValueError("The callback listener must use the isolated server address")
    with socket.create_server((host, 0)) as listener:
        target = socket.inet_aton(host) + struct.pack("<H", listener.getsockname()[1])
        callback = wire.encode_frame(wire.OP_CALLBACKREQUESTED, target)
        stream.sendall(zero + callback)
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("No remaining time for a post-zero callback")
        listener.settimeout(remaining)
        peer, address = listener.accept()
        with peer:
            raw, frame = receive_frame(peer, deadline)
    wanted = b"\x10" + expected_user_hash + struct.pack("<IH", accepted_id, tcp_port)
    server = socket.inet_aton(host) + struct.pack("<H", port)
    if (address[0] != login_ip or (frame.marker, frame.opcode) != (wire.PROTO_EDONKEY, wire.OP_HELLO)
            or not frame.payload.startswith(wanted) or not frame.payload.endswith(server)
            or len(frame.payload) < 33):
        raise wire.Ed2kWireError("The post-zero HELLO lost the accepted LowID, peer or server")
    # Make sure the server endpoint really follows the full HELLO tag vector.
    count = struct.unpack_from("<I", frame.payload, 23)[0]
    wire.decode_tag_sequence(frame.payload[27:-6], count)
    return {
        "zeroFrameHex": zero.hex(), "closedByClient": False, "acceptedId": accepted_id,
        "callbackFrameHex": callback.hex(), "helloFrameHex": raw.hex(),
    }


def observe_smart_id_assignments(
    listeners: Sequence[socket.socket], *, identity: str, expected_user_hash: bytes,
    expected_shared_hash: bytes, timeout_seconds: float, expected_shared_size: int | None = None,
    transcript: list[dict[str, object]] | None = None,
    pending_zero: bool = True, check_established: bool = False, follow_native_order: bool = False,
    amule_resets: list[tuple[str, int]] | None = None,
) -> list[dict[str, object]]:
    """Drive an expected Smart ID sequence over prebound fixture listeners.

    The caller owns one disposable process, its Smart ID, Safe Connect and
    reconnect settings, and cleanup of all supplied listeners. By default
    require server-list order. Native clients may shuffle their list, so
    optionally assign by observed serial login instead. Each listener can
    only be used once. Require matching offers or clean EOF within one
    deadline. The native aMule runner also checks any frame-boundary
    resets against its private log. A fixture timeout always fails.
    """
    assignments = smart_id_assignments(identity, pending_zero=pending_zero)
    if len(expected_user_hash) != 16 or len(expected_shared_hash) != 16:
        raise ValueError("Smart ID witness requires 16-byte login and shared file hashes")
    if not math.isfinite(timeout_seconds) or timeout_seconds <= 0:
        raise ValueError("Smart ID witness requires a positive finite deadline")
    endpoints = [listener.getsockname()[:2] for listener in listeners]
    addresses = {IPv4Address(host) for host, _ in endpoints}
    if (
        len(endpoints) != len(assignments) or len(set(endpoints)) != len(endpoints)
        or len(addresses) != 1
        or any(not address.is_private or address.is_unspecified for address in addresses)
    ):
        raise ValueError("Smart ID witness needs distinct listeners on one private IPv4 address")
    started = time.monotonic()
    deadline = started + timeout_seconds
    transcript = [] if transcript is None else transcript
    share_hex = expected_shared_hash.hex()
    pending = list(listeners)
    for index, assigned_id in enumerate(assignments):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("Smart ID witness exceeded its login deadline")
        ready, _, _ = select(pending, [], [], remaining)
        if not ready:
            raise TimeoutError(f"Smart ID witness did not reach server attempt {index + 1}")
        if len(ready) != 1 or ready[0] not in pending or (not follow_native_order and ready[0] != pending[0]):
            raise wire.Ed2kWireError(
                f"Unexpected server connection order at Smart ID attempt {index + 1}: "
                f"{[candidate.getsockname() for candidate in ready]!r}"
            )
        listener = ready[0]
        pending.remove(listener)
        endpoint = listener.getsockname()[:2]
        stream, peer = listener.accept()
        # No new login can linger queued on an endpoint this scenario has used.
        listener.close()
        with stream:
            login, assignment = send_assignment(
                stream, deadline, expected_user_hash=expected_user_hash, flags=0, assigned_id=assigned_id,
            )
            sent_at = time.monotonic()
            should_accept = index in (0, len(assignments) - 1)
            receipt = {
                "serverEndpoint": f"{endpoint[0]}:{endpoint[1]}",
                "clientEndpoint": f"{peer[0]}:{peer[1]}",
                "loginUserHash": login["user_hash"],
                "assignedId": struct.unpack_from("<I", assignment, 6)[0],
                "assignmentFrameHex": assignment.hex(),
                # Time to the next assignment includes the next validated
                # LOGINREQUEST, unlike the time to EOF on this socket.
                "assignmentOffsetSeconds": sent_at - started,
                "expectedAcceptance": should_accept,
            }
            transcript.append(receipt)
            offer_frame = None
            on_reset = None
            if identity == "amule" and not should_accept and amule_resets is not None:
                on_reset = partial(amule_resets.append, (receipt["serverEndpoint"], receipt["assignedId"]))
            while (received := receive_frame(stream, deadline, allow_eof=True, on_reset=on_reset)) is not None:
                raw, frame = received
                if frame.opcode == wire.OP_OFFERFILES and any(
                    offer["fileHash"] == share_hex
                    and (expected_shared_size is None or (
                        offer["sizeHigh"] is None and offer["sizeLow"] == expected_shared_size
                    ))
                    for offer in wire.decode_offer_files(frame.payload)
                ):
                    offer_frame = raw.hex()
                    break
            receipt.update({
                "socketClosedWithoutOffer": offer_frame is None,
                "offerFrameHex": offer_frame,
                "observationSeconds": time.monotonic() - sent_at,
            })
            if should_accept != (offer_frame is not None):
                raise wire.Ed2kWireError(f"Unexpected acceptance at Smart ID server attempt {index + 1}")
            if check_established and index == len(assignments) - 1:
                receipt["established"] = observe_established_zero(
                    stream, identity=identity, login_ip=peer[0], endpoint=endpoint,
                    expected_user_hash=expected_user_hash, accepted_id=assigned_id,
                    tcp_port=login["tcp_port"], deadline=deadline,
                    amule_resets=amule_resets,
                )
    return transcript


def _login_record(
    row: dict, network: dict, name: str, transport: str, options: int, *, masked: bool,
) -> tuple[dict, bytes]:
    """Check a decoded login and normalize only the four CT_SERVER_FLAGS value bytes."""
    raw = bytes.fromhex(row["login"])
    login = wire.decode_login_request(raw)
    tags = wire.decode_tag_sequence(raw[26:], login["tag_count"])
    expected = {"subject": "51", "observer": "52", "callback": "53"}[name] * 16
    assigned = row["assignedId"]
    if (row["server"] != network["server"] or row["transport"] != transport
            or login["user_hash"] != expected or login["client_id"] != 0 or not login["tcp_port"]
            or type(assigned) is not int or assigned <= 0
            or [key for key, _, _ in tags] != [wire.CT_NAME, 0x11, wire.CT_SERVER_FLAGS, 0xFB]
            or tags[0][1] != "Sample Login"):
        raise wire.Ed2kWireError(f"Changed {name} login authority, transport or tag sequence")
    if name == "callback":
        if assigned >= wire.LOW_ID_CEILING:
            raise wire.Ed2kWireError("The independent callback witness must receive a LowID")
    elif assigned != int.from_bytes(IPv4Address(network[name]).packed, "little"):
        raise wire.Ed2kWireError(f"Wrong {name} HighID")
    advertised = 1 if masked else options
    flags = 0x0119 | (advertised << 9)
    if tags[2][1] != flags or tags[2][2][-4:] != struct.pack("<I", flags):
        raise wire.Ed2kWireError("Unexpected CT_SERVER_FLAGS in the managed login")
    # The server forwards these peer options on source and callback replies.
    # The support-only mask is a historical control, independent of server transport.
    if row["matchesProduction"] is not (advertised == options):
        raise wire.Ed2kWireError(f"Unexpected production peer preferences in the {name} login")
    normalized = raw[:26] + b"".join(
        tag[:-4] if key == wire.CT_SERVER_FLAGS else tag for key, _, tag in tags
    )
    return {
        "hash": expected, "id": assigned, "port": login["tcp_port"],
        "options": options, "advertised": advertised, "flags": flags,
    }, normalized


def _peer_transfer(record: dict, sender: dict, target: dict, server: bytes, mode: str) -> None:
    """Join the two peer messages to the accepted logins, including the HELLO server trailer."""
    if record.get("mode") != mode:
        raise wire.Ed2kWireError("Unexpected peer transport selected from server metadata")
    if mode == "clear-suppressed-by-fixture":
        if set(record) != {"mode"}:
            raise wire.Ed2kWireError("A required connection must not send a clear HELLO")
        return
    for key, identity in (("hello", sender), ("answer", target)):
        payload = bytes.fromhex(record[key])
        if key == "hello" and payload[:1] != b"\x10":
            raise wire.Ed2kWireError("Invalid HELLO hash length")
        peer = wire.decode_login_request(payload[int(key == "hello"):-6])
        misc = [tag["value"] for tag in peer["tags"] if tag["name"] == 0xFE]
        # Test the request/support preferences independently of the synthetic
        # required-policy control, which is not an exposed client setting.
        if (payload[-6:] != server or peer["user_hash"] != identity["hash"]
                or peer["client_id"] != identity["id"] or peer["tcp_port"] != identity["port"]
                or len(misc) != 1 or (misc[0] >> 7) & 3 != identity["options"] & 3):
            raise wire.Ed2kWireError(f"Peer {key} did not match the accepted login and preferences")


def _source_reply(record: dict, file: int, target: dict, host: str) -> int:
    """Require the single HighID, complete hash-bearing options byte and requested file."""
    reply = wire.decode_found_sources(bytes.fromhex(record["reply"]), obfuscated=True)
    options = target["advertised"] | 0x80
    expected = {
        "client_id": target["id"], "port": target["port"], "kind": "high-id", "host": host,
        "crypt_options": options, "user_hash": target["hash"],
    }
    if reply["hash"] != f"{file:02X}" * 16 or reply["sources"] != [expected]:
        raise wire.Ed2kWireError("FOUNDSOURCES_OBFU changed file, source identity, hash bit or preferences")
    return options


def verify_login_preferences(network: dict, controls: dict, trials: list[dict]) -> list[dict]:
    """Check both A/B directions against one endpoint with a stable pair of observers.

    This controlled eD2K server comparison cannot grant a cross-client catalog verdict.
    """
    host, port = network["server"].split(":")
    trailer = IPv4Address(host).packed + struct.pack("<H", int(port))
    observer, _ = _login_record(controls["observer"], network, "observer", "obfuscated", 1, masked=False)
    callback, _ = _login_record(controls["callback"], network, "callback", "obfuscated", 3, masked=False)
    plans = [
        (entry, options, masked)
        for options in (3, 7)
        for entry in ("known", "endpoint-only", "plaintext-control")
        if not (options == 7 and entry == "plaintext-control")
        for masked in (True, False)
    ]
    if len(trials) != len(plans):
        raise wire.Ed2kWireError("Incomplete login A/B matrix")
    normalized = None
    checked = []
    for index, (entry, options, masked) in enumerate(plans):
        trial = trials[index]
        if (trial["entry"] != entry or trial["options"] != options or trial["masked"] is not masked):
            raise wire.Ed2kWireError("Wrong or repeated login control")
        transport = "plaintext" if entry == "plaintext-control" else "obfuscated"
        subject, identity = _login_record(trial["subject"], network, "subject", transport, options, masked=masked)
        if normalized is None:
            normalized = identity
        if normalized != identity:
            raise wire.Ed2kWireError("The trials changed login bytes outside CT_SERVER_FLAGS")
        production = trial["subject"]["matchesProduction"]
        outgoing, incoming, reverse = trial["outgoing"], trial["incoming"], trial["callback"]
        _source_reply(outgoing, 0x71, observer, network["observer"])
        advertised = _source_reply(incoming, 0x31 + index, subject, network["subject"])
        request = wire.decode_callback_requested(bytes.fromhex(reverse["reply"]))
        if (reverse["lowId"] != callback["id"] or request["payload_length"] != 23
                or request["peer_host"] != network["subject"] or request["peer_port"] != subject["port"]
                or request["user_hash"] != subject["hash"] or request["connect_options"] != subject["advertised"]):
            raise wire.Ed2kWireError("CALLBACKREQUESTED changed peer attribution, extension or preferences")
        inbound = "obfuscated"
        if masked:
            inbound = "plaintext" if options == 3 else "clear-suppressed-by-fixture"
        _peer_transfer(outgoing["peer"], subject, observer, trailer, "obfuscated")
        _peer_transfer(incoming["peer"], observer, subject, trailer, inbound)
        _peer_transfer(reverse["peer"], callback, subject, trailer, "obfuscated")
        checked.append({
            "entry": entry, "serverTransport": transport, "localOptions": options, "masked": masked,
            "matchesProduction": production, "loginFlags": subject["flags"], "acceptedId": subject["id"],
            "sourceOptionsWithHash": advertised, "callbackOptions": request["connect_options"],
            "fromSubject": outgoing["peer"]["mode"], "fromSupportOnlyPeer": incoming["peer"]["mode"],
            "fromRequestingCallbackPeer": reverse["peer"]["mode"],
        })
    return checked
