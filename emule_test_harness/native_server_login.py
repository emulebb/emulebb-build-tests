"""Script login assignments for disposable native eD2K client profiles."""

import math
import socket
import struct
import time
from collections.abc import Callable, Sequence
from functools import partial
from ipaddress import IPv4Address
from pathlib import Path
from select import select

from emule_test_harness import ed2k_wire as wire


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


def send_assignment(
    stream: socket.socket, deadline: float, *, expected_user_hash: bytes, flags: int, assigned_id: int | None = None,
) -> tuple[dict[str, object], bytes]:
    """Match the selected client before assigning an explicit ID or the socket's HighID."""
    if len(expected_user_hash) != 16:
        raise ValueError("Native server fixtures require a 16-byte login hash")
    received = receive_frame(stream, deadline)
    assert received is not None
    _, login = received
    if login.opcode != wire.OP_LOGINREQUEST:
        raise wire.Ed2kWireError("Expected native server LOGINREQUEST")
    identity = wire.decode_login_request(login.payload)
    if identity["user_hash"] != expected_user_hash.hex().upper():
        raise wire.Ed2kWireError("Native server login did not match the selected client")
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
