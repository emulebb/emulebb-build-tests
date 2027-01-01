"""Measure a real native queue promotion after an ACK for a direct Rust download."""

from __future__ import annotations

import hashlib
import time
from contextlib import ExitStack
from pathlib import Path

from . import client_udp_diagnostic_evidence as udp
from . import ed2k_wire as wire
from . import native_windows_network as network
from .ed2k_file_observer import Ed2kFilePeerObserver
from .script_modules import load_script_module


def start_capture(directory: Path, host: str, ports: dict[str, int]) -> network.ManagedDumpcapCapture:
    """Both clients share a local test address. Omit holder and server connections."""
    adapter = network.resolve_capture_interface(
        network.discover_capture_interfaces(),
        network.CaptureInterfaceHints(device=r"\Device\NPF_Loopback"),
    )
    return network.ManagedDumpcapCapture(
        output_path=directory / "queued-grant.pcapng", maximum_size_kib=2048, interface=adapter,
        capture_filter=(
            f"src host {host} and dst host {host} and ("
            f"(tcp and (port {ports['client1_tcp']} or port {ports['client2_tcp']})) or "
            f"(udp and port {ports['client1_udp']} and port {ports['client2_udp']}))"
        ),
    ).start()


def occupy_slots(
    active: ExitStack, receipt: dict, *, holder_ips: list[str], host: str, ports: dict[str, int],
    file_hash: str, fixture: Path,
) -> None:
    """Hold two real native uploads until the caller releases its stack."""
    if len(set(holder_ips + [host])) != 3 or len(holder_ips) != 2 or fixture.stat().st_size != 262144:
        raise ValueError("Need two distinct holders and a 256 KiB fixture")
    with fixture.open("rb") as stream:
        prefix = stream.read(1024)
    receipt["holders"] = []
    holders = []
    for slot, address in enumerate(holder_ips):
        if slot:
            # Official aMule paces consecutive admissions even with both slots available.
            time.sleep(1.25)
        progress = {"host": address, "phase": "connect"}
        receipt["holders"].append(progress)
        peer = active.enter_context(Ed2kFilePeerObserver(
            host, ports["client2_tcp"], timeout_seconds=15, source_host=address,
            user_hash=hashlib.sha256(address.encode("ascii")).digest()[:16], tcp_port=5101 + slot,
        ))
        progress["phase"] = "filename"
        if not peer.filename_available(file_hash):
            raise RuntimeError(f"Native holder {slot + 1} could not find the file")
        progress["phase"] = "grant"
        if not peer.start_upload(file_hash):
            raise RuntimeError(f"Native uploader did not grant holder {slot + 1}")
        progress["phase"] = "payload"
        if peer.request_range(file_hash, 0, len(prefix)) != prefix:
            raise RuntimeError(f"Native holder {slot + 1} did not receive the real file")
        progress.update(phase="verified", verifiedBytes=len(prefix))
        holders.append(peer)
    # The first upload can consume the entire 4 KiB/s budget. Verify
    # both prefixes before asking either peer for a sustained transfer.
    for peer in holders:
        peer.send_range_request(file_hash, [(len(prefix), 131072), (131072, 262144)])


def queue_and_reask(
    receipt: dict, *, holder_ips: list[str], host: str, ports: dict[str, int], file_hash: str,
    fixture: Path, add, log_dir: Path, process, base_url: str, api_key: str,
) -> dict:
    """Use two ordinary uploaders' slots and wake one already registered UDP source."""
    reask = load_script_module("native_grant_reask", "emulebb-rust-reask-cross-client.py")
    tcp = f"{host}:{ports['client2_tcp']}"
    endpoint = f"{host}:{ports['client2_udp']}"
    with ExitStack() as active:
        occupy_slots(active, receipt, holder_ips=holder_ips, host=host, ports=ports,
                     file_hash=file_hash, fixture=fixture)
        admission = add()
        match = dict(
            side="rust", file_hash=file_hash, source_tcp_endpoint=tcp,
            source_udp_version=4, process=process,
        )
        # A live TCP queue remains available for a late grant for 75 s.
        # Wait for actual detachment, as the direct reask harness does.
        registration = receipt["registration"] = reask.wait_for_udp_reask_registration(
            log_dir, **match, source_udp_endpoint=endpoint, timeout=180,
        )
        request = reask.queued_source_reask_request(
            file_hash=file_hash, source_tcp_endpoint=tcp, source_udp_endpoint=endpoint,
            source_user_hash=registration["sourceUserHash"], source_udp_version=4,
        )
        response = reask.trigger_queued_source_reask(base_url, api_key, request)
        receipt["controlStatus"] = response["response"]["status"]
        applied, _ = reask.wait_for_udp_reask_applied(
            log_dir, **match, source_user_hash=registration["sourceUserHash"], reply_opcode=udp.OP_REASKACK, timeout=40,
        )
        body = applied["body"]
        rank = body.get("queueRank")
        if (
            type(rank) is not int or not 1 <= rank <= 4 or body.get("queueRankApplied") is not True
            or body.get("remoteQueueFullAfter") is not False or body.get("sourceUdpEndpoint") != endpoint
        ):
            raise RuntimeError("Requester did not apply a near-front ACK from the registered endpoint")
        receipt.update(ackRank=rank, appliedSequence=applied["seq"])
    # Only now can the native queue promote the waiting requester.
    return admission


def _one(values, label: str):
    matches = list(values)
    if len(matches) != 1:
        raise RuntimeError(f"Expected exactly one {label}, found {len(matches)}")
    return matches[0]


def _packets(segments: list[tuple[int, int, bytes]]) -> list[tuple[int, wire.Ed2kFrame]]:
    """Decode complete frames across split or coalesced TCP segments in capture order."""
    frames = []
    data = bytearray()
    offset = 0
    for number, seq, raw in segments:
        if seq != len(data) + 1:
            raise RuntimeError("Unexpected TCP gap or duplicate segment in the isolated local capture")
        data.extend(raw)
        while len(data) - offset >= 6:
            end = offset + 5 + int.from_bytes(data[offset + 1:offset + 5], "little")
            if end > len(data):
                break
            frames.append((number, wire.decode_frame_bytes(bytes(data[offset:end]), peer_protocol=True)))
            offset = end
    if offset != len(data):
        raise RuntimeError("Partial TCP frame in native queue evidence")
    return frames


def check_wire(
    rows: list[str], *, ports: dict[str, int], file_hash: str, user_hash: str, ack_rank: int,
) -> dict:
    """Require a detached initial stream and a native-initiated grant after the actual UDP ACK."""
    requester, uploader = ports["client1_tcp"], ports["client2_tcp"]
    streams = {}
    datagrams = []
    for row in rows:
        num, stream, src, dst, flags, seq, payload, usrc, udst, udata = row.split("\t")
        number = int(num)
        if udata:
            datagrams.append((number, int(usrc), int(udst), udata.replace(":", "")))
            continue
        source, target, bits = int(src), int(dst), int(flags, 16)
        if bits & 0x02 and not bits & 0x10:
            if stream in streams or target not in {requester, uploader}:
                raise RuntimeError("Unexpected native TCP handshake")
            streams[stream] = {
                "syn": number, "source": source, "target": target, "close": [],
                "out": [], "in": [],
            }
        state = streams.get(stream)
        if state is None or {source, target} != {state["source"], state["target"]}:
            raise RuntimeError("TCP endpoint changed without a new handshake")
        if bits & 0x05:
            state["close"].append(number)
        if payload:
            direction = "out" if target == uploader or source == requester else "in"
            state[direction].append((number, int(seq), bytes.fromhex(payload.replace(":", ""))))
    if len(streams) != 2 or len(datagrams) != 2:
        raise RuntimeError(f"Expected two TCP streams and two UDP packets, found {len(streams)}, {len(datagrams)}")
    initial = _one((s for s in streams.values() if s["target"] == uploader), "outbound initial stream")
    callback = _one((s for s in streams.values() if s["target"] == requester), "native return stream")
    (ping, a, b, req), (ack, c, d, reply) = datagrams
    request = udp._decode_request(req)
    answer = udp._decode_ack(reply)
    if (
        (a, b) != (d, c) or (a, b) != (ports["client1_udp"], ports["client2_udp"])
        or request.get("fileHash") != file_hash.lower() or answer.get("queueRank") != ack_rank
    ):
        raise RuntimeError("Captured reask or ACK differs from the applied UDP reply")

    def matching(state, direction, opcode):
        return [(n, p) for n, p in _packets(state[direction]) if p.opcode == opcode]

    hello, greeting = _one(matching(callback, "in", 0x01), "native inbound HELLO")
    original, answer_hello = _one(matching(initial, "in", 0x4C), "native HELLOANSWER")
    start, start_packet = _one(matching(initial, "out", 0x54), "original upload request")
    queued, ranking = _one(matching(initial, "in", 0x60), "initial queue rank")
    grant, accepted = _one(matching(callback, "in", 0x55), "empty native grant")
    parts = matching(callback, "out", 0x47)
    key = bytes.fromhex(user_hash)
    file = bytes.fromhex(file_hash)
    if (
        greeting.marker != wire.PROTO_EDONKEY or not greeting.payload.startswith(b"\x10" + key)
        or not answer_hello.payload.startswith(key)
        or any(int.from_bytes(p[20:22], "little") != uploader for p in (greeting.payload[1:], answer_hello.payload))
        or start_packet.payload != file or ranking.marker != wire.PROTO_EMULE or len(ranking.payload) != 12
        or int.from_bytes(ranking.payload[:2], "little") not in range(1, 5)
        or accepted.marker != wire.PROTO_EDONKEY or accepted.payload
        or not parts or any(not p.payload.startswith(file) for _, p in parts)
        or matching(initial, "in", 0x55) or matching(initial, "out", 0x47) or matching(callback, "out", 0x54)
    ):
        raise RuntimeError("Native grant did not resume the original queue and file without another request")
    if not initial["close"] or not (
        initial["syn"] < original < start < queued < min(initial["close"]) < ping < ack
        < callback["syn"] <= hello <= grant < parts[0][0]
    ):
        raise RuntimeError("Native grant evidence is out of order")
    return {
        "initialSyn": initial["syn"], "initialRank": int.from_bytes(ranking.payload[:2], "little"),
        "detached": min(initial["close"]), "ping": ping, "ack": ack, "queueRank": ack_rank,
        "nativeSyn": callback["syn"], "hello": hello, "grant": grant, "parts": parts[0][0],
        "reask": request, "reply": answer,
    }


def verify_capture(receipt: dict, path: Path, *, host: str, ports: dict[str, int], file_hash: str) -> None:
    """Require the same file, client hash and endpoints on both real connections."""
    fields = (
        "frame.number", "tcp.stream", "tcp.srcport", "tcp.dstport", "tcp.flags", "tcp.seq",
        "tcp.payload", "udp.srcport", "udp.dstport", "udp.payload",
    )
    registration = receipt["registration"]
    if registration["sourceTcpEndpoint"] != f"{host}:{ports['client2_tcp']}":
        raise RuntimeError("Native queue endpoint mismatch")
    rows = network.run_checked((
        "tshark", "-n", "-r", str(path), "-o", "tcp.relative_sequence_numbers:TRUE",
        "-T", "fields", *(value for field in fields for value in ("-e", field)),
    )).stdout.splitlines()
    receipt["captureSha256"] = hashlib.sha256(path.read_bytes()).hexdigest()
    receipt["wire"] = check_wire(
        rows, ports=ports, file_hash=file_hash, user_hash=registration["sourceUserHash"], ack_rank=receipt["ackRank"],
    )
