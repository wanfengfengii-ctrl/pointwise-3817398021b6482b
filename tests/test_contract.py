"""Roll format / validation contract and short-read handling."""

import struct
import unittest

from cdscan import inspect
from cdscan.fixtures import (
    BytesSource,
    RollSource,
    build_roll,
    expected_cycling_histogram,
    expected_fixed_histogram,
)
from tests._helpers import DeskHarness


class ContractTest(unittest.TestCase):
    def setUp(self):
        self.h = DeskHarness()

    def tearDown(self):
        self.h.stop()

    # -- happy paths ------------------------------------------------------

    def test_small_good_roll_bin7_two_records(self):
        src = RollSource(2, kind="fixed", fixed_bin=7, fixed_times=1,
                         chunk_caps=(1, 2, 3, 7))
        result = inspect(1, src, self.h.dial)
        self.assertEqual(result, "accepted")
        self.assertEqual(self.h.desk.latest(1),
                         (1, expected_fixed_histogram(2, 7, 1)))
        self.assertEqual(self.h.desk.progress(1),
                         (1, 2, expected_fixed_histogram(2, 7, 1)))
        self.assertEqual(self.h.dial_calls, 1)  # no gates -> one connection

    def test_medium_cycling_crosses_gates_with_aggressive_short_reads(self):
        count = 40000  # gates at 16384 / 32768 + 7232-record tail
        src = RollSource(count, kind="cycling", chunk_caps=(1, 1, 2, 3, 5))
        result = inspect(7, src, self.h.dial)
        self.assertEqual(result, "accepted")
        expected = expected_cycling_histogram(count)
        self.assertEqual(self.h.desk.latest(7), (7, expected))
        prog = self.h.desk.progress(7)
        self.assertEqual(prog[0], 7)
        self.assertEqual(prog[1], count)
        self.assertEqual(prog[2], expected)
        self.assertEqual(self.h.desk.stats["gates_new"], 2)

    def test_large_fixed_pattern_repeats_correctly(self):
        count = 50000  # exercises many repetitions of the 3-byte fixed block
        src = RollSource(count, kind="fixed", fixed_bin=1234,
                          fixed_times=3, chunk_caps=(32768, 1000, 7))
        self.assertEqual(inspect(18, src, self.h.dial), "accepted")
        expected = expected_fixed_histogram(count, 1234, 3)
        self.assertEqual(self.h.desk.latest(18), (18, expected))
        self.assertEqual(self.h.desk.progress(18)[1], count)

    def test_bytes_source_one_byte_reads(self):
        data = build_roll(
            5, [(1, 0), (2, 7), (3, 4095), (255, 1234), (1, 4095)])
        src = BytesSource(data, chunk_caps=(1,))
        self.assertEqual(inspect(2, src, self.h.dial), "accepted")
        hist = self.h.desk.latest(2)[1]
        self.assertEqual(hist[0], 1)
        self.assertEqual(hist[7], 2)
        self.assertEqual(hist[4095], 3 + 1)
        self.assertEqual(hist[1234], 255)

    def test_max_legal_count_header_shape(self):
        # 2097152 is the upper bound; a tiny source cannot supply the data,
        # but a count field of exactly 2097152 must pass header validation
        # and fail later as truncation (not illegal_count).
        header = b"CD01" + struct.pack("<I", 2097152)
        src = BytesSource(header + b"\x01\x00\x00", chunk_caps=(32768,))
        self.assertEqual(inspect(3, src, self.h.dial), "rejected")
        self.assertIsNone(self.h.desk.progress(3))

    # -- rejection classes ------------------------------------------------

    def _assert_rejected_and_cleared(self, roll_id, data):
        src = BytesSource(data, chunk_caps=(1, 4096))
        self.assertEqual(inspect(roll_id, src, self.h.dial), "rejected")
        self.assertIsNone(self.h.desk.progress(roll_id))

    def test_bad_magic(self):
        records = [(1, 1), (1, 2)]
        self._assert_rejected_and_cleared(10, build_roll(2, records, magic=b"XX01"))
        self._assert_rejected_and_cleared(11, build_roll(2, records, magic=b"CD02"))
        self._assert_rejected_and_cleared(12, b"")

    def test_illegal_count_zero_and_too_large(self):
        data0 = build_roll(0, [], count_field=0)
        self._assert_rejected_and_cleared(20, data0)
        data_big = build_roll(1, [(1, 0)], count_field=2097153)
        self._assert_rejected_and_cleared(21, data_big)

    def test_zero_times_record(self):
        self._assert_rejected_and_cleared(30, build_roll(1, [(0, 5)]))

    def test_bin_out_of_range(self):
        self._assert_rejected_and_cleared(31, build_roll(1, [(1, 4096)]))
        self._assert_rejected_and_cleared(32, build_roll(1, [(1, 65535)]))

    def test_truncated_header(self):
        self._assert_rejected_and_cleared(40, b"CD")
        self._assert_rejected_and_cleared(41, b"CD0")

    def test_truncated_records(self):
        # Header declares 5 records but only 2 record bodies are present.
        data = build_roll(5, [(1, 0), (1, 1)])
        # build_roll appends a CRC for the 2 records; strip the trailer so
        # the stream ends inside the record region / at CRC.
        self._assert_rejected_and_cleared(42, data[: 8 + 6])
        # Declared 5, two records plus a partial CRC -> truncation.
        self._assert_rejected_and_cleared(43, data[: 8 + 6 + 2])

    def test_truncated_crc(self):
        data = build_roll(2, [(1, 1), (1, 2)])
        self._assert_rejected_and_cleared(44, data[:-1])
        self._assert_rejected_and_cleared(45, data[:-3])

    def test_bad_crc(self):
        data = build_roll(4, [(1, 0), (2, 1), (3, 2), (4, 3)], bad_crc=True)
        self._assert_rejected_and_cleared(50, data)

    def test_trailing_bytes(self):
        data = build_roll(2, [(1, 1), (1, 2)], trailing=b"\x00")
        self._assert_rejected_and_cleared(51, data)
        data2 = build_roll(2, [(1, 1), (1, 2)], trailing=b"extra-bytes")
        self._assert_rejected_and_cleared(52, data2)

    # -- argument validation ----------------------------------------------

    def test_invalid_id(self):
        src = BytesSource(b"")
        for bad in (0, -1, 1.5, "1", True, False):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    inspect(bad, src, self.h.dial)

    def test_bad_source_and_dial(self):
        with self.assertRaises(TypeError):
            inspect(1, object(), self.h.dial)
        with self.assertRaises(TypeError):
            inspect(1, BytesSource(b""), None)


if __name__ == "__main__":
    unittest.main()
