"""Measure live served Buddy budgets on the matched one-CPU native relay workload."""

from __future__ import annotations

import hashlib
import select
import time
from contextlib import ExitStack
from dataclasses import asdict, dataclass

from . import ed2k_wire, native_kad_serving as serving, rust_local_ed2k as rest
from .ed2k_file_observer import Ed2kFilePeerObserver
from .native_slot_recycle import OP_ACCEPTUPLOADREQ, OP_STARTUPLOADREQ
from .rust_rest_contract import settings_patch
from .scripted_actions import _md4_digest
from .vm_guest_profiles import http_json

FAST = 6200 * 1024
LOW = 32 * 1024
LIMITS = {
    "transfers.upload.baseSlots": 1,
    "transfers.upload.elasticPercent": 0,
    "transfers.uploadLimitBytesPerSecond": FAST,
}
ROUNDS = 4
CEILING = 8
BLOCK = 8192


@dataclass(frozen=True)
class Budget:
    connections: int
    rate: int
    operator: int
    capacity: int
    factor: str
    owners: int

    def settings(self):
        return {"network": {"connections": {"maxConnections": self.connections}},
                "transfers": {"uploadLimitBytesPerSecond": self.rate},
                "sharing": {"kadBuddyMaxSlots": self.operator}}


# Paired windows change one dimension. Retained owners model the old four-slot
# load after an upload reduction. The fast pair has a real four-slot override.
WINDOWS = {
    "baseline": Budget(40, FAST, 8, 4, "connections", 4),
    "retainedFour": Budget(40, LOW, 8, 1, "upload", 4),
    "adaptiveLow": Budget(40, LOW, 8, 1, "upload", 1),
    "adaptiveFast": Budget(80, FAST, 8, 8, "hardCeiling", 8),
    "fixedFast": Budget(80, FAST, 4, 4, "operator", 4),
    "connectionBound": Budget(20, FAST, 4, 2, "connections", 2),
}
DISABLED = Budget(20, FAST, 0, 0, "disabled", 0)
REENABLED = Budget(20, FAST, 1, 1, "operator", 1)


def _configure(base, key, budget, *, write):
    """Read the live values even when a window only drains existing owners."""
    path = "/api/v1/settings"
    current = http_json(base, path, api_key=key)
    if write:
        current = http_json(base, path, api_key=key, method="PATCH",
                            body=settings_patch(current, set_values=budget.settings()))
    effective = current["data"]["effective"]
    transfers = effective["transfers"]
    actual = (effective["network"]["connections"]["maxConnections"], transfers["uploadLimitBytesPerSecond"],
              effective["sharing"]["kadBuddyMaxSlots"], transfers["upload"]["baseSlots"],
              transfers["upload"]["elasticPercent"])
    if actual != (budget.connections, budget.rate, budget.operator, 1, 0):
        raise ValueError(f"Expected applied Buddy budget {budget} and one ordinary slot, got {actual}")


def _matches(state, budget, active):
    if (state["eligible"] is (budget.capacity > 0) and state["active"] == active and state["pending"] == 0
            and state["capacity"] == budget.capacity and state["limitingFactor"] == budget.factor
            and state["available"] == max(0, budget.capacity - active)):
        return state
    return None


def _wait(check, why):
    return rest.wait_for(check, timeout_seconds=10, interval_seconds=0.1, description=why, retry_exceptions=())


def _queue_entry(page, peer, host, digest):
    rows = page["data"]
    if len(rows) > 1 or page["meta"]["hasMore"] is not False:
        raise ValueError("Only the controlled waiter may compete for the ordinary slot")
    if not rows:
        return None
    row = rows[0]
    if (row["userHash"] != peer.user_hash.hex() or row["requestedFileHash"].lower() != digest
            or row["address"] != host or row["port"] != peer.tcp_port or not row["id"]
            or row["connected"] is not True or row["uploadState"] != "queued"
            or row["queueRank"] != 1 or row["sessionUploadedBytes"] != 0):
        raise ValueError("The queue does not identify the exact waiting socket and file")
    return row


def _upload(base, key, relay, hosts, serial, digest, payload, batch):
    """Use the one real slot, queue a second peer across the callback batch, then verify every byte."""
    def peer(index):
        return Ed2kFilePeerObserver(relay.bind_ip, relay.tcp_port, source_host=hosts[index],
                                    user_hash=serving.identity("upload", 2 * serial + index),
                                    tcp_port=5100 + 2 * serial + index, timeout_seconds=10)

    with peer(1) as waiter:
        with peer(0) as holder:
            if not holder.start_upload(digest) or holder.request_range(digest, 0, BLOCK) != payload[:BLOCK]:
                raise ValueError("Missing ordinary slot or initial upload")
            requested = time.monotonic()
            waiter.client.send(OP_STARTUPLOADREQ, bytes.fromhex(digest))

            def queued():
                return _queue_entry(rest.request_json(base, "GET", "/api/v1/upload-queue", key),
                                    waiter, hosts[1], digest)

            row = _wait(queued, "the second peer waiting on the real upload")
            holder.send_range_request(digest, [(BLOCK, BLOCK * 2)])
            batch()
            if (holder.receive_range(digest, BLOCK, BLOCK * 2) != payload[BLOCK:BLOCK * 2]
                    or (queued() or {}).get("id") != row["id"]):
                raise ValueError("Lost the ordinary upload or its waiter during relay traffic")
            released = time.monotonic()
        reply = waiter.client.receive_until({OP_ACCEPTUPLOADREQ, 0x48})
        granted = time.monotonic()
        if (reply.marker, reply.opcode) != (ed2k_wire.PROTO_EDONKEY, OP_ACCEPTUPLOADREQ):
            raise ValueError("The same waiting socket did not receive the released slot")
        for start in range(0, len(payload), BLOCK):
            if waiter.request_range(digest, start, start + BLOCK) != payload[start:start + BLOCK]:
                raise ValueError("Wrong promoted upload bytes")
        seconds = time.monotonic() - granted
    return {"session": row["id"], "queueSeconds": granted - requested, "promotionSeconds": granted - released,
            "verifiedBytes": len(payload), "seconds": seconds, "bytesPerSecond": len(payload) / seconds}


def _window(budget, samples, downloads, uploads, timings, last):
    if len(uploads) != 3 or len(downloads) != 3 or len(timings) != ROUNDS * 3:
        raise RuntimeError("Incomplete matched Buddy window")
    throughput = sum(item["verifiedBytes"] for item in uploads) / sum(item["seconds"] for item in uploads)
    return {"budget": asdict(budget), "downloads": downloads, "uploads": uploads,
            "cpuSeconds": round(samples[-1]["cpuSeconds"] - samples[0]["cpuSeconds"], 3),
            "initial": samples[0], "final": samples[-1],
            "peakSampled": {field: max(row[field] for row in samples) for field in samples[0]},
            "uploadBytesPerSecond": throughput,
            "maxPromotionSeconds": max(item["promotionSeconds"] for item in uploads),
            "maxQueueSeconds": max(item["queueSeconds"] for item in uploads),
            "maxBatchSeconds": max(timings), "last": last}

def run(*, dtt, lab, relay, base, key, process, stream, profile):
    """Use a fresh isolated daemon and the same listener and profiles throughout."""
    import psutil

    measured = psutil.Process(process.pid)
    cpu = measured.cpu_affinity()[0]
    measured.cpu_affinity([cpu])
    addresses = [lab.daemon, *lab.reader_hosts, *lab.helpers]
    if len(lab.reader_hosts) != 19 or len(lab.helpers) != 10 or len(addresses) != len(set(addresses)):
        raise ValueError("Missing the independent controlled capacity addresses")
    root = profile.parent / "buddy-capacity-share"
    root.mkdir()
    payload = hashlib.shake_256(b"native-buddy-capacity").digest(96 * 1024)
    file = root / "control.bin"
    file.write_bytes(payload)
    digest = _md4_digest(payload).hex()
    shared = rest.publish_shared_tree(base, key, root=root, file_name=file.name)
    if shared["sharedFiles"]["matched"]["hash"].lower() != digest:
        raise ValueError("Ordinary transfer did not publish the exact control file")

    def endpoint():
        return rest.shared_port_evidence(rest.request_json(base, "GET", "/api/v1/status", key),
                                         relay.bind_ip, relay.tcp_port)

    listener = endpoint()
    peers = []
    links = []
    overflows = []
    admissions = 0
    generations = [0] * CEILING
    sent = []
    totals = dict(callbacks=0, introductions=0, octets=0, replaced=0, duplicates=0, incompatible=0, malformed=0)
    windows = {}

    def status(budget):
        state = rest.request_json(base, "GET", "/api/v1/network", key)["diagnostics"]["buddyServing"]
        return _matches(state, budget, len(links))

    def attach(budget):
        nonlocal admissions
        while len(links) < budget.owners:
            index = len(links)
            serial = index + generations[index] * CEILING
            peer = serving.Peer.create(dtt, lab.reader_hosts[index], serial)
            links.append(peer.attach(owned, relay))
            peers.append(peer)
            generations[index] += 1
            admissions += 1
        _wait(lambda: status(budget), "independent active native Buddy sockets")

    def drain(budget, count):
        while len(links) > count:
            links.pop().close()
            peers.pop()
        _wait(lambda: status(budget), "the reduced budget after voluntary retirement")

    def refuse(budget):
        before = _wait(lambda: status(budget), "a saturated Buddy budget")
        index = len(overflows)
        extra = serving.Peer.create(dtt, lab.reader_hosts[CEILING + index], 80 + index)
        overflows.append(serving.udp(owned, extra.address))
        extra.offer(overflows[-1], relay)
        _wait(lambda: serving._refused(before, status(budget)), "refusal without eviction or reservation")

    def batch(step, attempt, timings):
        expected = []
        started = time.monotonic()
        for peer, sender in zip(peers, senders[:len(peers)], strict=True):
            packets, replies = peer.packets(sender, step, attempt == 0 and step % 2 == 0)
            for packet in packets:
                serving.send(sender, relay, packet)
            expected.append(replies)
            totals["callbacks"] += serving.wire.OP_CALLBACK in replies
            totals["introductions"] += 1
        if attempt == 0:
            sent.append(time.monotonic())
        for link, replies in zip(links, expected, strict=True):
            totals["octets"] += serving.receive(link, replies)
        timings.append(time.monotonic() - started)

    def confirmed(budget):
        state = serving.coherent(status(budget), capacity=budget.capacity, admitted=admissions, **totals)
        if state and state["refused"] != len(overflows):
            raise ValueError("Unaccounted admission refusal")
        return state

    def settle(budget):
        state = _wait(lambda: confirmed(budget), "wire delivery totals on all current owners")
        if select.select([*links, *senders, *overflows], [], [], 0)[0]:
            raise ValueError("Unexpected reply, excess admission or closed Buddy")
        return state

    def round_start():
        if sent:
            time.sleep(max(0, sent[-1] + serving.ADDRESS_INTERVAL - time.monotonic()))

    def measure(budget):
        samples, downloads, uploads, timings = [], [], [], []
        initial = totals.copy()

        def concurrent():
            def during_upload():
                batch(step, 0, timings)
                samples.append(serving.snapshot_process(measured))

            uploads.append(_upload(base, key, relay, lab.reader_hosts[-2:], step + 1, digest, payload, during_upload))

        for local in range(ROUNDS):
            round_start()
            step = len(sent)
            if local == 0:
                started = time.monotonic()
                samples.append(serving.snapshot_process(measured))
            if local == 3 and budget.rate == FAST:
                # Replace one owner on the same address. The next batch must use the new identity.
                drain(budget, budget.owners - 1)
                attach(budget)
            if local in (0, 2, 3):
                downloads.append(serving._traffic(
                    dtt=dtt, base=base, key=key, stream=stream, profile=profile,
                    source=lab.reader_hosts[-3], serial=step + 1, concurrent=concurrent,
                ))
            else:
                batch(step, 0, timings)
            for attempt in (1, 2):
                time.sleep(serving.RETRY_INTERVAL)
                batch(step, attempt, timings)
            last = settle(budget)
            samples.append(serving.snapshot_process(measured))
        if measured.cpu_affinity() != [cpu] or endpoint() != listener:
            raise ValueError("CPU or listener changed during capacity proof")
        changes = {field: totals[field] - initial[field] for field in ("callbacks", "introductions", "octets")}
        if (changes["callbacks"], changes["introductions"]) != (2 * budget.owners, ROUNDS * 3 * budget.owners):
            raise ValueError("Wrong per-window callback or introduction load")
        return {**_window(budget, samples, downloads, uploads, timings, last), **changes,
                "seconds": time.monotonic() - started}

    with ExitStack() as owned:
        senders = [serving.udp(owned, address) for address in lab.helpers[2:]]
        previous = None
        for name, budget in WINDOWS.items():
            changed = previous is not None and previous.settings() != budget.settings()
            _configure(base, key, budget, write=changed)
            _wait(lambda: status(budget), "unchanged live ownership after applying the budget")
            if len(links) > budget.owners:
                if changed:
                    refuse(budget)
                drain(budget, budget.owners)
            attach(budget)
            refuse(budget)
            windows[name] = measure(budget)
            previous = budget
        for left, right in (("baseline", "connectionBound"), ("retainedFour", "adaptiveLow"),
                            ("fixedFast", "adaptiveFast")):
            serving._check_pairs(windows[left]["downloads"], windows[right]["downloads"])
        _configure(base, key, DISABLED, write=True)
        for link in links:
            if link.recv(1):
                raise ValueError("Unexpected payload instead of operator revocation")
        drain(DISABLED, 0)
        disabled = settle(DISABLED)
        _configure(base, key, REENABLED, write=True)
        _wait(lambda: status(REENABLED), "operator re-enabled capacity")
        attach(REENABLED)
        round_start()
        batch(len(sent), 0, [])
        final = settle(REENABLED)
        spacing = min(b - a for a, b in zip(sent, sent[1:]))
        if len(sent) != ROUNDS * len(WINDOWS) + 1 or spacing <= 30:
            raise ValueError("Missing a round or crossing the per-address introduction window")
        rest.request_json(base, "POST", "/api/v1/app/shutdown", key, {"confirmShutdown": True})
        if process.wait(timeout=60) != 0 or links[0].recv(1):
            raise RuntimeError("Unclean shutdown with a re-enabled Buddy")
    return {"windows": windows, "logicalCpus": 1, "sharedEndpoint": listener, "uploadFile": digest,
            "uploadSha256": hashlib.sha256(payload).hexdigest(), "totals": totals, "disabled": disabled,
            "reconnected": sum(generation - 1 for generation in generations), "last": final,
            "minimumRoundSeconds": spacing, "cleanShutdown": True}
