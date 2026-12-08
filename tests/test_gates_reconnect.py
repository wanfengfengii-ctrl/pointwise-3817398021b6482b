"""Gate checkpointing, one-reconnect resume, and idempotent accounting."""

import socket
import threading
import unittest

from cdscan import inspect
from cdscan.errors import DeskLinkError
from cdscan.fixtures import RollSource, expected_cycling_histogram
from cdscan.protocol import histogram_crc
from tests._helpers import DeskHarness


class GateReconnectTest(unittest.TestCase):
    def test_both_drop_modes_resume_without_missing_or_double_count(self):
        count = 40000  # gates 1 (16384) and 2 (32768), tail 7232
        h = DeskHarness(faults={(42, 1): "after", (42, 2): "before"})
        try:
            src = RollSource(count, kind="cycling",
                              chunk_caps=(32768, 4096, 1000, 7))
            result = inspect(42, src, h.dial)
            self.assertEqual(result, "accepted")

            expected = expected_cycling_histogram(count)
            self.assertEqual(h.desk.latest(42), (42, expected))
            prog = h.desk.progress(42)
            self.assertEqual(prog[1], count)
            self.assertEqual(prog[2], expected)

            # Exactly three connections: initial + one reconnect per gate.
            self.assertEqual(h.dial_calls, 3)
            self.assertEqual(h.desk.stats["connections"], 3)
            # gate 1 was applied then its ACK lost -> one duplicate replay;
            # gate 2 was cut before apply -> re-applied fresh on reconnect.
            self.assertEqual(h.desk.stats["gates_new"], 2)
            self.assertEqual(h.desk.stats["gates_duplicate"], 1)
            self.assertEqual(h.desk.stats["faults"], 2)
            self.assertEqual(h.desk.stats["refused"], 0)
            # The distinct gate audit trail covers both gates exactly once.
            self.assertEqual(
                {e[1] for e in h.desk.gate_log if e[0] == 42}, {1, 2})
        finally:
            h.stop()

    def test_lost_ack_at_every_gate_is_idempotent(self):
        # Same gate retried as duplicate: replay the same checkpoint twice
        # by injecting "after" faults at gates 1 and 2 on a 40000 roll.
        count = 40000
        h = DeskHarness(faults={(7, 1): "after", (7, 2): "after"})
        try:
            result = inspect(7, RollSource(count, kind="cycling"), h.dial)
            self.assertEqual(result, "accepted")
            expected = expected_cycling_histogram(count)
            self.assertEqual(h.desk.latest(7)[1], expected)
            self.assertEqual(h.desk.stats["gates_duplicate"], 2)
            self.assertEqual(h.desk.stats["gates_new"], 2)
            self.assertEqual(h.dial_calls, 3)  # initial + 2 reconnects
        finally:
            h.stop()

    def test_observer_sees_exact_provisional_tally_at_each_gate(self):
        h = DeskHarness()
        seen = []
        h.desk.observer = lambda rid, gate, verified, crc_fp: seen.append(
            (rid, gate, verified, crc_fp))
        try:
            count = 32768  # exactly two gates, no tail
            self.assertEqual(
                inspect(9, RollSource(count, kind="cycling"), h.dial),
                "accepted")
            self.assertEqual([(g, v) for _r, g, v, _c in seen],
                             [(1, 16384), (2, 32768)])
            # The desk fingerprint at gate 1 equals the oracle prefix tally.
            prefix = expected_cycling_histogram(16384)
            self.assertEqual(seen[0][3], histogram_crc(prefix))
            full = expected_cycling_histogram(count)
            self.assertEqual(seen[1][3], histogram_crc(full))
        finally:
            h.stop()

    def test_second_failure_at_gate_raises_instead_of_hanging(self):
        # A raw server that accepts and immediately closes every connection:
        # the allowed single reconnect also fails -> DeskLinkError.
        raw = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        raw.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        raw.settimeout(0.2)
        raw.bind(("127.0.0.1", 0))
        raw.listen(8)
        port = raw.getsockname()[1]
        stop = threading.Event()

        def accept_then_close():
            while not stop.is_set():
                try:
                    conn, _ = raw.accept()
                except socket.timeout:
                    continue
                except OSError:
                    return
                try:
                    conn.close()
                except OSError:
                    pass

        t = threading.Thread(target=accept_then_close, daemon=True)
        t.start()
        try:
            def dial():
                return socket.create_connection(("127.0.0.1", port))

            src = RollSource(20000, kind="cycling")  # crosses gate 1
            with self.assertRaises(DeskLinkError):
                inspect(11, src, dial)
        finally:
            stop.set()
            try:
                raw.close()
            except OSError:
                pass
            t.join(timeout=5)


if __name__ == "__main__":
    unittest.main()
