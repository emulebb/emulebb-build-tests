"""Local sx2.v4 and sx2.part-needed-filter controls for two staged Rust peers.

Keep the wire reply, live source state and independent range read separate.
This is a single-source transfer control, not a cross-client parity verdict.
"""

from __future__ import annotations

import hashlib
import json
import socket
import struct
import tempfile
from contextlib import ExitStack
from dataclasses import asdict
from ipaddress import IPv4Address
from pathlib import Path
from uuid import uuid4

from . import ed2k_wire as wire
from . import rust_client, rust_local_ed2k, rust_metadata
from . import rust_upload_wait_recovery as local
from .build_provenance import git_source_state
from .ed2k_file_observer import OBSERVER_HASH, OBSERVER_PORT, Ed2kFilePeerObserver
from .paths import get_workspace_output_root
from .rust_upload_wait_recovery import HOST, package
from .scripted_actions import ED2K_PART_SIZE, file_digests

BLOCK_SIZE = 4096
FILE_SIZE = 2 * ED2K_PART_SIZE - BLOCK_SIZE
CONTROL_HASH = b"sx2-upload-probe"
CT_EMULE_MISCOPTIONS1 = 0xFA
SX2_SINGLE = struct.Struct("<B16sHIHIH16sB")


def decode_sx2(frame: wire.Ed2kFrame, digest: bytes, *, port: int, user_hash: bytes) -> tuple[str, int]:
    """Admit only this isolated fixture's one plaintext direct listener before any dial."""
    if ((frame.marker, frame.opcode) != (wire.PROTO_EMULE, wire.OP_ANSWERSOURCES2)
            or len(frame.payload) != SX2_SINGLE.size):
        raise wire.Ed2kWireError("Expected an unpacked single-source SX2 v4 answer")
    version, file_hash, count, client_id, tcp, server, server_port, identity, options = SX2_SINGLE.unpack(frame.payload)
    # SX2 v3/v4 HighIDs are the IPv4 integer in a little-endian field.
    endpoint = (str(IPv4Address(client_id)), tcp)
    if (version, file_hash, count) != (4, digest, 1):
        raise wire.Ed2kWireError("Wrong SX2 version, file or source count")
    if (endpoint != (HOST, port) or not tcp or identity != user_hash or identity == OBSERVER_HASH
            or (server, server_port, options) != (0, 0, 0)):
        raise wire.Ed2kWireError("SX2 did not return the exact isolated direct peer")
    return endpoint


def _solicit(responder: local.Profile, digest: bytes, *, verified: int, port: int, user_hash: bytes,
             evidence: dict) -> tuple[str, int]:
    """Match the responder, its own availability and one solicited answer on the same stream."""
    with wire.Ed2kWireClient(HOST, responder.tcp, peer_protocol=True, source_address=(HOST, 0)) as client:
        evidence.update(responderPort=responder.tcp, transcript=client.transcript)
        hello = wire.peer_hello_payload(
            OBSERVER_HASH, int.from_bytes(socket.inet_aton(HOST), "little"), OBSERVER_PORT,
            ((wire.CT_EMULE_VERSION, 72 << 10), (CT_EMULE_MISCOPTIONS1, (1 << 20) | (2 << 8)),
             (wire.CT_EMULE_MISCOPTIONS2, 1 << 10)),
        )
        client.send(wire.OP_HELLO, hello)
        reply = client.receive_until({wire.OP_HELLOANSWER})
        if wire.decode_hello_answer_ports(reply)[0] != responder.tcp or reply.payload[:16] != responder.user_hash():
            raise wire.Ed2kWireError("Unexpected SX2 responder identity")

        # Report only the verified part as already held. The full-share
        # control uses an empty two-part requester map.
        client.send(wire.OP_REQUESTFILENAME, digest + struct.pack("<HBH", 2, verified, 0))
        filename = client.receive_until({wire.OP_REQFILENAMEANSWER, 0x48})
        if ((filename.marker, filename.opcode) != (wire.PROTO_EDONKEY, wire.OP_REQFILENAMEANSWER)
                or filename.payload[:16] != digest):
            raise wire.Ed2kWireError("Missing filename acknowledgement for the selected file")
        client.send(wire.OP_SETREQFILEID, digest)
        status = client.receive_until({wire.OP_FILESTATUS, 0x48})
        expected = struct.pack("<HB", 2, verified) if verified else bytes(2)
        if status != wire.Ed2kFrame(wire.PROTO_EDONKEY, wire.OP_FILESTATUS, digest + expected):
            raise wire.Ed2kWireError("Peer availability differs from the verified file state")
        client.send(wire.OP_REQUESTSOURCES2, b"\x04\x00\x00" + digest, marker=wire.PROTO_EMULE)
        answer = client.receive_until({wire.OP_ANSWERSOURCES2})
        endpoint = decode_sx2(answer, digest, port=port, user_hash=user_hash)
        evidence.update(endpoint=endpoint, userHash=user_hash.hex(), version=4, sourceCount=1)
        return endpoint


def _complete_control(source: local.Profile, digest: bytes, evidence: dict) -> None:
    """A library-only share must report the current upload client before any job exists."""
    if package._download_page(source.base, "/api/v1/downloads?view=all&limit=1"):
        raise RuntimeError("Expected a library-only seeder")
    with socket.create_server((HOST, 0)) as listener:
        port = listener.getsockname()[1]
        with Ed2kFilePeerObserver(HOST, source.tcp, user_hash=CONTROL_HASH, tcp_port=port) as uploader:
            evidence["uploadAdmission"] = uploader.transcript
            if not uploader.start_upload(digest.hex()):
                raise RuntimeError("Library-only share refused the upload control")
            _solicit(source, digest, verified=0, port=port, user_hash=CONTROL_HASH, evidence=evidence)


def _verify_block(endpoint: tuple[str, int], user_hash: bytes, digest: bytes, start: int,
                  expected: bytes, evidence: dict) -> None:
    """Open a fresh connection to the decoded row and compare the exact missing-part bytes."""
    end = start + BLOCK_SIZE
    if len(expected) != BLOCK_SIZE:
        raise ValueError("Incomplete local reference block")
    evidence.update(endpoint=endpoint, start=start, endExclusive=end, verifiedBytes=0,
                    expectedSha256=hashlib.sha256(expected).hexdigest())
    with Ed2kFilePeerObserver(*endpoint, source_host=HOST, timeout_seconds=8) as peer:
        evidence["transcript"] = peer.transcript
        hello = bytes.fromhex(peer.transcript[-1]["payloadHex"])
        if hello[:16] != user_hash or struct.unpack_from("<H", hello, 20)[0] != endpoint[1]:
            raise wire.Ed2kWireError("Block peer HELLOANSWER differs from the SX2 row")
        if not peer.start_upload(digest.hex()):
            raise RuntimeError("Advertised source refused the upload")
        received = peer.request_range(digest.hex(), start, end)
        if received is None:
            raise RuntimeError("Advertised source refused the requested range")
        evidence["receivedSha256"] = hashlib.sha256(received).hexdigest()
        if received != expected:
            raise RuntimeError("Received bytes differ from the original file block")
        evidence["verifiedBytes"] = len(received)


def _live_source(partial: local.Profile, job: str, source: local.Profile) -> dict:
    rows = package._download_page(partial.base, f"/api/v1/downloads/{job}/sources?limit=2")
    if len(rows) != 1:
        raise RuntimeError("Expected one isolated download source")
    row = rows[0]
    if ((row["address"], row["port"], row["userHash"]) != (HOST, source.tcp, source.user_hash().hex())
            or row["lowId"] is not False or row["connectionRoute"] != "directTcp"
            or row["downloadState"] != "downloading" or (row["availableParts"], row["partCount"]) != (2, 2)):
        raise RuntimeError("The active download lacks a live direct source with both parts")
    return {key: row[key] for key in ("address", "port", "userHash", "connectionRoute", "downloadState",
                                      "availableParts", "partCount")}


def _exercise(repo: Path, executable: Path, root: Path, result: dict) -> None:
    ports = set()
    server = package._reserve_runtime_server_endpoint(ports, HOST)
    source = local.prepare(repo, root / "source", ports, server)
    partial = local.prepare(repo, root / "partial", ports, server)
    # The shared package profile disables Kad, discovery, NAT and public STUN.
    # Pace the real sender so one verified part leaves time to probe the other.
    rust_metadata.edit_app_settings(repo, source.database, {
        "security.obfuscationEnabled": False,
        "transfers.uploadLimitBytesPerSecond": package.PARTIAL_DOWNLOAD_LIMIT_BYTES_PER_SECOND,
    })
    rust_metadata.edit_app_settings(repo, partial.database, {"security.obfuscationEnabled": False})
    fixture = root / "shared" / "Sample.bin"
    package._write_transfer_payload(fixture, FILE_SIZE, identity=b"partial-sx2")
    size, file_hash, sha256 = file_digests(fixture)
    digest = bytes.fromhex(file_hash)
    result.update(fileHash=file_hash, fileSize=size, fileSha256=sha256, processes={})
    with ExitStack() as stack:
        seeder = local.launch(stack, executable, source, result["processes"])
        share = rust_local_ed2k.publish_shared_tree(
            source.base, package.API_KEY, root=fixture.parent, file_name=fixture.name,
        )["sharedFiles"]["matched"]
        if share["hash"].lower() != file_hash or size != FILE_SIZE:
            raise RuntimeError("Published file differs from the original fixture")
        _complete_control(source, digest, result["completeShare"])

        downloader = local.launch(stack, executable, partial, result["processes"])
        link = rust_local_ed2k.ed2k_link_with_source(share["ed2kLink"], HOST, source.tcp)
        job = result["jobId"] = package._admit_direct_download(partial.base, link, file_hash)
        snapshot = result["partial"] = package._wait_for_verified_partial(partial.base, job, file_hash, size)
        if (snapshot["partsTotal"] != 2 or snapshot["verifiedPartIndices"] not in ([0], [1])
                or snapshot["intent"] != "started"):
            raise RuntimeError("Expected one verified part of the active two-part job")
        held = snapshot["verifiedPartIndices"][0]
        result["liveSource"] = _live_source(partial, job, source)
        identity = source.user_hash()
        endpoint = _solicit(partial, digest, verified=1 << held, port=source.tcp, user_hash=identity,
                            evidence=result["partialAnswer"])
        start = (1 - held) * ED2K_PART_SIZE
        with fixture.open("rb") as stream:
            stream.seek(start)
            expected = stream.read(BLOCK_SIZE)
        _verify_block(endpoint, identity, digest, start, expected, result["block"])
        package._graceful_shutdown(partial.base, downloader)
        package._graceful_shutdown(source.base, seeder)


def qualify_partial_source_exchange(rust_repo: Path) -> Path:
    """Use the registered stage and disposable loopback profiles, retaining a local report on failure."""
    output = get_workspace_output_root()
    runtime = rust_client.verified_runtime_stage(rust_repo, output)
    executable = Path(runtime["executable"])
    scratch = output / "tmp"
    scratch.mkdir(parents=True, exist_ok=True)
    report = output / "reports" / "rust-partial-source-exchange" / f"{uuid4().hex}.json"
    report.parent.mkdir(parents=True, exist_ok=True)
    result = {
        "passed": False, "runtime": runtime, "networkMode": "loopback-direct-local-only",
        "harness": asdict(git_source_state(Path(__file__).resolve().parents[1], label="Harness")),
        "completeShare": {}, "partialAnswer": {}, "block": {},
    }
    try:
        with tempfile.TemporaryDirectory(prefix="sx2-", dir=scratch) as root:
            _exercise(rust_repo, executable, Path(root), result)
        result["passed"] = True
    except Exception as error:
        result["error"] = str(error)
        raise
    finally:
        with report.open("x", encoding="utf-8", newline="\n") as stream:
            json.dump(result, stream, indent=2)
            stream.write("\n")
        print(report, flush=True)
    return report
