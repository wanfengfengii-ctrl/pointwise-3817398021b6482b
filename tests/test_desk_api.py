"""Desk.progress / Desk.latest semantics and same-station roll succession."""

import unittest

from cdscan import Desk, inspect
from cdscan.fixtures import (
    RollSource,
    build_roll,
    BytesSource,
    expected_cycling_histogram,
    expected_fixed_histogram,
)
from tests._helpers import DeskHarness


class DeskApiTest(unittest.TestCase):
    def test_empty_desk_queries_are_none(self):
        desk = Desk()
        self.assertIsNone(desk.progress())
        self.assertIsNone(desk.progress(99))
        self.assertIsNone(desk.latest())
        self.assertIsNone(desk.latest(99))

    def test_rejected_keeps_previous_official_on_same_desk(self):
        h = DeskHarness()
        try:
            # Roll 1: small good roll -> official (id=1, bin7=2).
            r1 = inspect(1, RollSource(2, kind="fixed", fixed_bin=7,
                                       fixed_times=1), h.dial)
            self.assertEqual(r1, "accepted")
            expected1 = expected_fixed_histogram(2, 7, 1)
            self.assertEqual(h.desk.latest(), (1, expected1))

            # Roll 2: bad CRC medium roll -> rejected, provisional cleared.
            bad_records = [((i % 3) + 1, i % 4096) for i in range(40000)]
            bad = BytesSource(build_roll(
                40000, bad_records, bad_crc=True), chunk_caps=(32768,))
            r2 = inspect(2, bad, h.dial)
            self.assertEqual(r2, "rejected")
            self.assertIsNone(h.desk.progress(2))
            self.assertIsNone(h.desk.latest(2))
            self.assertEqual(h.desk.latest(), (1, expected1))
            self.assertEqual(h.desk.latest(1), (1, expected1))

            # Roll 3: good medium roll on the SAME desk/port -> official swaps.
            src3 = RollSource(40000, kind="cycling")
            r3 = inspect(3, src3, h.dial)
            self.assertEqual(r3, "accepted")
            expected3 = expected_cycling_histogram(40000)
            self.assertEqual(h.desk.latest(), (3, expected3))
            self.assertEqual(h.desk.latest(3), (3, expected3))
            # Previous official per-id query still available.
            self.assertEqual(h.desk.latest(1), (1, expected1))
            # Provisional progress for the accepted roll equals final tally.
            p3 = h.desk.progress(3)
            self.assertEqual((p3[0], p3[1]), (3, 40000))
            self.assertEqual(p3[2], expected3)
        finally:
            h.stop()

    def test_queries_do_not_advance_state(self):
        h = DeskHarness()
        try:
            result = inspect(5, RollSource(17, kind="fixed", fixed_bin=9,
                                           fixed_times=2), h.dial)
            self.assertEqual(result, "accepted")
            before = h.desk.stats.copy()
            p = None
            l = None
            for _ in range(5):
                p = h.desk.progress(5)
                l = h.desk.latest(5)
            self.assertIsNotNone(p)
            self.assertEqual(p[1], 17)
            self.assertEqual(l[1], expected_fixed_histogram(17, 9, 2))
            self.assertEqual(h.desk.stats, before)
        finally:
            h.stop()

    def test_returned_histogram_is_a_copy(self):
        h = DeskHarness()
        try:
            result = inspect(6, RollSource(3, kind="fixed", fixed_bin=7,
                                           fixed_times=1), h.dial)
            self.assertEqual(result, "accepted")
            p = h.desk.progress(6)
            self.assertIsNotNone(p)
            p[2][7] = 999999
            l = h.desk.latest(6)
            self.assertEqual(l[1][7], 3)  # 3 records x times=1 -> bin 7 = 3
        finally:
            h.stop()


if __name__ == "__main__":
    unittest.main()
