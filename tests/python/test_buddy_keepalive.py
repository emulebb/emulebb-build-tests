"""Deterministic controls for #740. No namespace, timers or live clients required."""

from __future__ import annotations

import errno
import io
import socket
import unittest
from contextlib import ExitStack
from types import SimpleNamespace
from unittest.mock import Mock, patch

from emule_test_harness import buddy_keepalive as lab
from emule_test_harness import ed2k_wire, native_kad_nat as nat


class Stream:
    """A bounded input transcript with separate writes and socket options."""

    def __init__(self, data=b""):
        self.data = io.BytesIO(data)
        self.writes = []
        self.options = {}
        self.closed = False

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()

    def close(self):
        self.closed = True

    def gettimeout(self):
        return 5

    def settimeout(self, seconds):
        assert 0 < seconds <= 5

    def recv(self, count, flags=0):
        position = self.data.tell()
        data = self.data.read(count)
        if flags == socket.MSG_PEEK:
            self.data.seek(position)
        return data

    def sendall(self, data):
        self.writes.append(data)

    def getsockopt(self, level, key):
        return self.options.get((level, key), 0)

    def setsockopt(self, level, key, value):
        self.options[level, key] = value


def hold(role="acquired", scenario="control", idle=120, phase=None):
    case = next(c for c in lab._cases(role) if c.scenario == scenario and c.idle == idle
                and (phase is None or c.outage_start == phase))
    peer = lab.serving.Peer(1, nat.TARGET.private, None, b"b" * 16, b"l" * 16, 41000)
    return lab.Link(case, peer, Mock(), nat.TARGET.outside, Mock(), Stream(), Stream())


def counts(inside=0, outside=0, lost=0, stale=0):
    return {name: {"packets": value, "bytes": 52 * value}
            for name, value in (("inside", inside), ("outside", outside), ("lost", lost), ("stale", stale))}


class BuddyControls(unittest.TestCase):
    def test_full_concurrent_plan_uses_real_application_intervals(self):
        cases = lab._cases("acquired") + lab._cases("served")
        self.assertEqual(len({c.port for c in cases}), len(cases))
        for role in ("acquired", "served"):
            for idle in (0, 120, 240):
                group = {c.scenario: c for c in cases if c.role == role and c.idle == idle}
                expected = {"control", "below", "near", "above", "ignore-acks",
                            "transient", "extended", "prolonged", "vanished", "stalled"}
                if idle != 240:
                    expected.add("beyond-budget")
                self.assertEqual(set(group), expected)
                for scenario in ("extended", "prolonged"):
                    phases = [c.outage_start for c in cases
                              if (c.role, c.idle, c.scenario) == (role, idle, scenario)]
                    self.assertEqual(phases, [220] if idle == 240 else [30, 150, 220])
                self.assertEqual(group["control"].slots, 8 if role == "served" else 1)
                self.assertIsNone(group["control"].expiry)
                self.assertLess(120, group["below"].expiry)
                self.assertLess(group["below"].expiry, 240)
                self.assertLess(group["near"].expiry, lab.PING_SECONDS)
                self.assertLess(lab.PING_SECONDS, group["above"].expiry)
                self.assertLess(group["above"].expiry, lab.CALLBACK_SECONDS)
        self.assertEqual((lab.PING_SECONDS, lab.RECEIVE_SECONDS), (600, 1500))
        self.assertLess(lab.RECEIVE_SECONDS, lab.TIMEOUT_SECONDS)
        retry_window = lab.RETRY_SECONDS * lab.RETRIES
        self.assertLess(lab.OUTAGES["transient"], retry_window)
        self.assertEqual(lab.OUTAGES["extended"], 180)
        self.assertLess(lab.OUTAGES["extended"], retry_window)
        self.assertEqual((lab.RETRY_SECONDS, lab.RETRIES), (30, 15))
        self.assertEqual(lab.OUTAGES["prolonged"], 330)
        self.assertLess(lab.OUTAGES["prolonged"], retry_window)
        self.assertGreater(lab.OUTAGES["beyond-budget"], retry_window)
        for case in cases:
            if case.scenario in lab.OUTAGES:
                end = case.outage_start + lab.OUTAGES[case.scenario]
                self.assertLess(end + 5, lab.PING_SECONDS)
                if case.scenario == "beyond-budget":
                    self.assertGreater(end, 120 + retry_window)

    def test_timed_drops_are_batched_and_measured_for_each_translator(self):
        groups = [(Mock(), lab._cases(role)) for role in ("acquired", "served")]
        bounds = {}
        times = [10 + phase + delay for phase in lab.PHASES for delay in (0, 0.25, 0.5, 0.75)]
        with patch.object(lab, "_wait") as wait, patch.object(lab.time, "monotonic", side_effect=times):
            lab._schedule_losses(groups, [], None, 10, bounds)
        self.assertEqual([call.args[-1] for call in wait.call_args_list], [30, 150, 220])
        for index, (connection, cases) in enumerate(groups):
            calls = connection.router.run.call_args_list
            self.assertEqual(len(calls), 3)
            self.assertLessEqual(sum(c.outage_start is not None or c.scenario == "vanished" for c in cases), 32)
            for case in cases:
                if case.outage_start is None:
                    self.assertNotIn(case.port, bounds)
                    continue
                before = case.outage_start + index * 0.5
                self.assertEqual(bounds[case.port], (before, before + 0.25))
                for phase, call in zip(lab.PHASES, calls, strict=True):
                    element = f"{case.port} timeout {lab.OUTAGES[case.scenario]}s"
                    self.assertEqual(element in call.kwargs["source"], case.outage_start == phase)

    def test_unsupported_platform_never_opens_a_lab(self):
        with patch.object(lab.sys, "platform", "win32"), patch.object(nat, "open_lab") as open_lab:
            with self.assertRaisesRegex(RuntimeError, "Linux"):
                lab.observe((), profiles=None)
            open_lab.assert_not_called()

    def test_timeout_closes_the_owned_lab_and_restores_the_guest_alarm(self):
        alarm = Mock()
        alarm.getitimer.return_value = (0, 0)
        cleanup = Mock()

        def open_lab(owned, parent, aliases, *, profiles, restricted):
            self.assertEqual(aliases, (nat.RELAY, lab.REQUESTER))
            self.assertFalse(restricted)
            owned.callback(cleanup)

        def timeout(*_):
            alarm.signal.call_args.args[1]()

        with ExitStack() as owned:
            owned.enter_context(patch.object(lab.sys, "platform", "linux"))
            owned.enter_context(patch.object(lab, "signal", alarm))
            owned.enter_context(patch.object(nat, "open_lab", open_lab))
            owned.enter_context(patch.object(lab, "_measure", timeout))
            for name in ("TCP_KEEPIDLE", "TCP_KEEPINTVL", "TCP_KEEPCNT"):
                owned.enter_context(patch.object(socket, name, 100, create=True))
            with self.assertRaisesRegex(TimeoutError, "budget"):
                lab.observe((), profiles=None)
        cleanup.assert_called_once()
        self.assertEqual([call.args[0] for call in alarm.alarm.call_args_list], [lab.TIMEOUT_SECONDS, 0])
        alarm.signal.assert_called_with(alarm.SIGALRM, alarm.signal.return_value)

    def test_treatment_is_directional_and_does_not_write_the_control(self):
        with ExitStack() as owned:
            for number, name in enumerate(("TCP_KEEPIDLE", "TCP_KEEPINTVL", "TCP_KEEPCNT"), 100):
                owned.enter_context(patch.object(socket, name, number, create=True))
            for role in ("acquired", "served"):
                for idle in (0, 120, 240):
                    link = hold(role, idle=idle)
                    legacy = link.high if role == "acquired" else link.low
                    effective = lab._configure(link.modern, legacy, idle)
                    self.assertEqual(effective, {"enabled": True, "idleSeconds": idle, "retrySeconds": 30,
                                                 "retryCount": 15} if idle else {"enabled": False})
                    self.assertEqual(legacy.options, {})
                    expected = {
                        (socket.SOL_SOCKET, socket.SO_KEEPALIVE): 1, (socket.IPPROTO_TCP, 100): idle,
                        (socket.IPPROTO_TCP, 101): lab.RETRY_SECONDS, (socket.IPPROTO_TCP, 102): lab.RETRIES,
                    }
                    self.assertEqual(link.modern.options, expected if idle else {})
            with self.assertRaises(ValueError):
                lab._configure(link.modern, legacy, 120)
            with self.assertRaises(ValueError):
                lab._configure(Stream(), Stream(), 12)
            limited = Stream()
            read = limited.getsockopt
            limited.getsockopt = lambda level, key: (
                8 if level == socket.IPPROTO_TCP and key == 102 else read(level, key)
            )
            with self.assertRaisesRegex(RuntimeError, "did not apply"):
                lab._configure(limited, Stream(), 120)

    def test_kernel_timeout_is_assigned_before_commit_and_fallback_is_explicit(self):
        connection = SimpleNamespace(peer=nat.TARGET, router=Mock())
        cases = lab._cases("acquired")
        self.assertTrue(lab._timeouts(connection, cases))
        script = connection.router.run.call_args.kwargs["source"]
        for case in cases:
            if case.scenario in ("below", "near", "above"):
                statement = f'tcp dport {case.port} tcp flags & syn == syn ct timeout set "idle{case.expiry}"'
                self.assertIn(statement, script)
            else:
                self.assertNotIn(f"tcp dport {case.port} ", script)
        connection.router.run.side_effect = RuntimeError("Operation not supported")
        self.assertFalse(lab._timeouts(connection, cases))
        connection.router.run.side_effect = RuntimeError("syntax error")
        with self.assertRaisesRegex(RuntimeError, "syntax"):
            lab._timeouts(connection, cases)

    def test_expired_flows_cannot_reopen_and_both_ingress_legs_are_counted(self):
        cases = lab._cases("served")
        case = next(c for c in cases if c.scenario == "below")
        strict = next(c for c in cases if c.scenario == "ignore-acks")
        for native in (True, False):
            rules = lab._rules(nat.READER, [case, strict], native)
            self.assertNotIn("flush", rules)
            for key, name in (("dport", "inside"), ("sport", "outside")):
                self.assertIn(f"tcp {key} {case.port} counter name {name}{case.port}", rules)
                stale = f"tcp {key} {case.port} ct state != established counter name stale{case.port} drop"
                self.assertIn(stale, rules)
                self.assertIn(f"tcp {key} {strict.port} tcp {key} != @lease", rules)
                self.assertNotIn(f"tcp {key} {strict.port} update @lease", rules)
                self.assertEqual(f"tcp {key} {case.port} update @lease" in rules, not native)
        with self.assertRaises(ValueError):
            lab._rules(object(), cases, False)

    def test_one_way_or_partial_counters_are_not_probe_evidence(self):
        case = hold().case
        connection = Mock()
        row = counts(4, 4)
        connection.counters.return_value = {f"{name}{case.port}": values for name, values in row.items()}
        self.assertEqual(lab._counters(connection, [case])[case.port], row)
        for bad in ({"bytes": 1}, {"packets": True}, {"bytes": -1}, {"packets": 0}):
            with patch.dict(row["inside"], bad), self.assertRaises(ValueError):
                lab._counters(connection, [case])
        with patch.dict(row["lost"], counts(lost=9)["lost"]), self.assertRaisesRegex(ValueError, "Drops"):
            lab._counters(connection, [case])

    def test_no_payload_and_kernel_acks_cannot_renew_a_stalled_receiver(self):
        for role in ("acquired", "served"):
            link = hold(role, "stalled")
            self.assertEqual(list(lab._watch([link])), [link.modern])
            lab._ping([link])
            self.assertEqual(link.sent, int(role == "acquired"))
            link.requested = True
            with self.assertRaisesRegex(ValueError, "active association"):
                lab._expire([link], 1499)
            lab._expire([link], 1500)
            self.assertTrue(link.low.closed and link.high.closed)
            result = lab._evidence(link.case, [link], counts(4, 4), counts(6, 6))["slots"][0]
            self.assertEqual(result["failure"], "receive-deadline")
            self.assertFalse(result["originalCallback"])
            self.assertEqual(result["originalVerifiedBytes"], 0)

    def test_pings_use_the_served_cooldown_and_only_valid_reads_renew_the_lease(self):
        link = hold("served", "above")
        ping = bytes([lab.wire.OP_EMULEPROT]) + ed2k_wire.encode_frame(lab.serving.PING)[1:]
        link.high.data = io.BytesIO(ping * 2)
        for seconds in (600, 1200):
            lab._ping([link])
            lab._read(link, link.high, None, seconds)
            self.assertEqual(link.last_received, seconds)
            self.assertEqual(len(link.high.writes), int(seconds == 1200))
        self.assertEqual(link.low.writes, [ping, ping])
        self.assertEqual(link.high.writes[0][-1], lab.serving.PONG)

    def test_failure_detection_uses_socket_readiness_and_the_actual_loss_origin(self):
        link = hold("acquired", "extended", phase=220)
        link.low.recv = Mock(side_effect=TimeoutError(errno.ETIMEDOUT, "probe timeout"))
        link.requested = True
        witness = hold("served", "stalled")
        with patch.object(lab.time, "monotonic", side_effect=[310, 325.25, 326, 330, 330]), \
                patch.object(lab.select, "select", side_effect=[([link.low], [], []), ([], [], [])]) as ready:
            lab._wait([link, witness], None, 10, 320)
        self.assertEqual(ready.call_args.args[0], [witness.high])
        self.assertEqual(ready.call_args.args[-1], 4)
        row = lab._evidence(link.case, [link], counts(7, 2, 5), counts(7, 2, 5), (220.25, 220.5))
        result = row["slots"][0]
        self.assertEqual(result["failureSecondsAfterLoss"], 315.25 - 220.5)
        self.assertEqual(result["failureSecondsAfterLossUpper"], 315.25 - 220.25)
        self.assertEqual(result["failure"], "ETIMEDOUT")
        self.assertEqual(result["socketErrorObservedAtSeconds"], 315.25)
        self.assertEqual(row["objectiveFailures"][0]["reasons"], ["missing-original-heartbeat-or-verified-block"])
        self.assertTrue(result["prematureDisconnect"])
        self.assertFalse(result["originalCallback"])
        self.assertFalse(lab._watch([link]))
        link = hold("served", "extended")
        lab._read(link, link.low, None, 301)
        self.assertIsNone(link.failure)
        self.assertEqual(list(lab._watch([link])), [link.high])

    def test_recovery_requires_the_original_block_and_an_observed_treated_drop(self):
        for role in ("acquired", "served"):
            for idle in (0, 120):
                for phase in lab.PHASES:
                    link = hold(role, "prolonged", idle, phase)
                    link.requested = link.relayed = link.delivered = True
                    link.received = link.sent = 1
                    link.callback_at, link.verified = 691, len(lab.PAYLOAD)
                    bounds = (phase, phase + 0.25)
                    traffic = counts(11, 11, 9) if idle else counts()
                    total = counts(13, 13, 9) if idle else counts(2, 2)
                    row = lab._evidence(link.case, [link], traffic, total, bounds)
                    self.assertEqual(row["objectiveFailures"], [])
                    self.assertEqual(row["slots"][0]["originalVerifiedBytes"], len(lab.PAYLOAD))
                    if idle:
                        row = lab._evidence(link.case, [link], counts(4, 4), counts(6, 6), bounds)
                        self.assertEqual(row["objectiveFailures"][0]["reasons"], ["no-observed-probe-loss"])

    def test_long_loss_and_late_error_are_observations_not_premature_disconnects(self):
        for scenario, idle, bounds in (("beyond-budget", 120, (30, 30.5)), ("vanished", 240, (-0.2, 0))):
            link = hold("served", scenario, idle)
            link.requested = True
            link.failure, link.detected = "ETIMEDOUT", 694
            row = lab._evidence(link.case, [link], counts(2, 14, 12), counts(3, 17, 14), bounds)
            self.assertEqual(row["objectiveFailures"], [])
            self.assertEqual(row["slots"][0]["socketErrorObservedAtSeconds"], 694)
            self.assertFalse(row["slots"][0]["prematureDisconnect"])
        link = hold("acquired", "vanished")
        link.requested = True
        lab._expire([link], 1500)
        row = lab._evidence(link.case, [link], counts(15, 0, 15), counts(18, 0, 18), (-0.5, 0))
        self.assertIsNone(row["slots"][0]["socketErrorObservedAtSeconds"])
        self.assertEqual(row["objectiveFailures"][0]["reasons"], ["no-socket-error-before-receive-deadline"])

    def test_untreated_expiry_requires_a_real_drop_and_a_separate_application_deadline(self):
        link = hold("served", "near", 0)
        link.requested = link.relayed = True
        lab._expire([link], 1500)
        result = lab._evidence(link.case, [link], counts(), counts(2, 1, stale=3))
        self.assertEqual(result["slots"][0]["failure"], "receive-deadline")
        for before, after in ((counts(), counts(2, 1)), (counts(1), counts(2, 1, stale=3)),
                              (counts(2, 1, stale=3), counts())):
            with self.assertRaises(ValueError):
                lab._evidence(link.case, [link], before, after)

    def test_a_probe_after_the_expiry_cannot_count_as_survival(self):
        link = hold("served", "below", 240)
        link.requested = True
        link.failure, link.detected = "ETIMEDOUT", 316
        observed = counts(outside=5, stale=5)
        result = lab._evidence(link.case, [link], observed, observed)["slots"][0]
        self.assertEqual(result["secondsAfterNominalExpiry"], 136)
        self.assertFalse(result["originalCallback"])
        link.failure = link.detected = None
        link.relayed = link.delivered = True
        link.verified = len(lab.PAYLOAD)
        with self.assertRaisesRegex(ValueError, "dead"):
            lab._evidence(link.case, [link], observed, observed)

    def test_positive_control_needs_the_same_original_session_and_complete_block(self):
        link = hold()
        link.requested = link.relayed = link.delivered = True
        link.verified = len(lab.PAYLOAD)
        link.received = 1
        lab._evidence(link.case, [link], counts(4, 4), counts(6, 6))
        for key, value in (("verified", 0), ("verified", 10), ("delivered", False), ("relayed", False),
                           ("requested", False), ("failure", "eof")):
            with patch.object(link, key, value), self.assertRaises(ValueError):
                lab._evidence(link.case, [link], counts(4, 4), counts(6, 6))
        with self.assertRaises(ValueError):
            lab._evidence(link.case, [link], counts(4), counts(6, 6))
        link.received = 0
        self.assertTrue(lab._evidence(link.case, [link], counts(4, 4), counts(6, 6))["objectiveFailures"])


class CallbackAndBlock(unittest.TestCase):
    def setUp(self):
        self.link = hold()
        self.address = lab.REQUESTER, 48123
        self.reader = lab.Requester(Mock(), Mock(), lab._md4_digest(lab.PAYLOAD))
        self.reader.listener.getsockname.return_value = self.address
        self.reader.udp.getsockname.return_value = (lab.REQUESTER, 48124)
        self.link.udp.getsockname.return_value = nat.RELAY, 48125
        self.link.udp.recvfrom.side_effect = lambda _: (
            self.reader.udp.sendto.call_args.args[0], self.reader.udp.getsockname(),
        )
        self.reader.request(self.link)
        self.raw, = self.link.high.writes

    def test_verified_file_comes_from_the_return_hello_and_requested_range(self):
        payload = lab.PAYLOAD
        digest = self.reader.digest
        part = ed2k_wire.RequestedPart(digest, 0, len(payload))
        grant = ed2k_wire.encode_frame(lab.transfer.OP_ACCEPTUPLOADREQ)
        stream = Stream(lab._hello(self.link.peer) + grant + part.sending_part(0, payload))
        self.reader.listener.accept.return_value = stream, (self.link.outside, 49100)
        self.link.low.data = io.BytesIO(self.raw)
        lab._read(self.link, self.link.low, self.reader, lab.CALLBACK_SECONDS + 0.5)
        self.assertEqual(self.link.callback_at, lab.CALLBACK_SECONDS + 0.5)
        self.assertTrue(self.link.delivered)
        self.assertEqual(self.link.verified, len(payload))
        self.link.worker.submit.assert_called_once_with(lab._publish, self.link.peer, self.address, digest)
        answer, start, request = stream.writes
        self.assertEqual(ed2k_wire.decode_frame_bytes(start).opcode, lab.transfer.OP_STARTUPLOADREQ)
        self.assertEqual(ed2k_wire.decode_requested_parts(
            ed2k_wire.decode_frame_bytes(request), file_hash=digest, file_size=len(payload)), (part,))
        publisher = Stream(answer + start + request)
        with patch.object(socket, "create_connection", return_value=publisher):
            lab._publish(self.link.peer, self.address, digest)
        self.assertEqual(publisher.writes, [lab._hello(self.link.peer), grant, part.sending_part(0, payload)])
        with self.assertRaisesRegex(ValueError, "duplicate"):
            self.reader.receive(self.link, self.raw)

    def test_wrong_buddy_file_or_requester_is_rejected_before_any_return_connection(self):
        for index in (6, 22, 38, 42):
            changed = bytearray(self.raw)
            changed[index] ^= 1
            with self.assertRaisesRegex(ValueError, "misdirected"):
                self.reader.receive(self.link, changed)
        self.link.worker.submit.assert_not_called()

    def test_late_relay_cannot_be_attributed_to_the_original_measurement(self):
        self.link.low.data = io.BytesIO(self.raw)
        with self.assertRaisesRegex(ValueError, "observation window"):
            lab._read(self.link, self.link.low, self.reader, lab.CALLBACK_SECONDS + 16)
        self.assertFalse(self.link.delivered)

    def test_corrupt_block_never_counts_as_verified(self):
        part = ed2k_wire.RequestedPart(self.reader.digest, 0, len(lab.PAYLOAD))
        stream = Stream(lab._hello(self.link.peer) + ed2k_wire.encode_frame(lab.transfer.OP_ACCEPTUPLOADREQ)
                        + part.sending_part(0, bytes(len(lab.PAYLOAD))))
        self.reader.listener.accept.return_value = stream, (self.link.outside, 49100)
        with self.assertRaisesRegex(ValueError, "exact file block"):
            self.reader.receive(self.link, self.raw)
        self.assertTrue(self.link.delivered)
        self.assertEqual(self.link.verified, 0)
