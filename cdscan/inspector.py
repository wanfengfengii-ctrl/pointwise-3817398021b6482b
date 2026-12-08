"""The ``cdscan.inspect(id, source, dial)`` entry point.

The inspector streams one roll from ``source`` (a non-seekable
``read(n)`` stream that may short-read) and drives the quality desk over
the blocking socket returned by ``dial()``.

Checkpoint discipline
--------------------
* Header ``CD01`` + LE u32 count is parsed and range-checked.
* Records are validated (nonzero u8 times, u16 bin <= 4095) and aggregated
  into a streaming 4096-bin histogram (records are never stored; the tight
  parse loop touches buffer indexes only, keeping allocation churn low).
* Every full 16384 records the per-bin delta plus the cumulative snapshot
  is sent to the desk; the inspector blocks until the desk applies the
  delta, reproduces the exact cumulative tally and releases the gate.
* A transport failure / lost answer at a gate costs exactly one
  reconnect: ``dial()`` is called again and the identical checkpoint is
  replayed; the desk accounting is idempotent, so nothing is missed or
  double counted.
* After the trailer CRC and the trailing-byte drain, the roll is
  committed only when the locally computed CRC32 matches.  Any content
  defect yields ``"rejected"`` and a best-effort ``CANCEL`` so the desk
  clears the provisional tally while keeping the previous official tally.
"""

from __future__ import annotations

import zlib

from . import protocol as p
from .errors import DeskLinkError, GateFailure, TruncatedRoll


class _SourceReader:
    """Buffered reader over a ``source.read(n)`` stream.

    Pulls 32 KiB chunks (the maximum permitted short-read size) and keeps
    a compacting cursor.  The record hot path parses straight out of
    :attr:`buf` via :attr:`pos` so no per-record bytes objects are needed.
    """

    __slots__ = ("source", "buf", "pos", "read_calls")

    def __init__(self, source):
        self.source = source
        self.buf = bytearray()
        self.pos = 0
        self.read_calls = 0

    def refill(self) -> bool:
        """Compact consumed prefix and pull one chunk from the source."""
        if self.pos:
            del self.buf[:self.pos]
            self.pos = 0
        chunk = self.source.read(32768)
        self.read_calls += 1
        if chunk:
            self.buf.extend(chunk)
        return bool(chunk)

    def read_exact(self, n: int) -> bytes:
        while len(self.buf) - self.pos < n:
            if not self.refill():
                raise TruncatedRoll("source ended before %d bytes" % n)
        out = bytes(self.buf[self.pos:self.pos + n])
        self.pos += n
        return out

    def drain(self) -> int:
        """Consume and count every remaining source byte (trailing check)."""
        total = len(self.buf) - self.pos
        self.buf.clear()
        self.pos = 0
        while True:
            chunk = self.source.read(32768)
            self.read_calls += 1
            if not chunk:
                return total
            total += len(chunk)


class DeskLink:
    """Request/response link with one reconnect per checkpoint exchange."""

    def __init__(self, dial):
        self._dial = dial
        self._conn = None
        self.dial_calls = 0
        self.reconnects = 0

    def _connect(self):
        conn = self._dial()
        self.dial_calls += 1
        if conn is None or not hasattr(conn, "sendall") or not hasattr(conn, "recv"):
            raise DeskLinkError("dial() did not return a stream socket")
        self._conn = conn
        return conn

    def close(self) -> None:
        conn = self._conn
        self._conn = None
        if conn is not None:
            try:
                conn.close()
            except OSError:
                pass

    def request(self, payload: bytes, expect_kind: int) -> p.Ack:
        """Send one framed request and await its ACK.

        On a transport/protocol failure the connection is dropped and
        ``dial()`` is invoked once more to replay the identical request.
        A second failure raises :class:`DeskLinkError`.
        """
        last_exc: Exception | None = None
        for attempt in range(2):
            try:
                conn = self._conn
                if conn is None:
                    conn = self._connect()
                p.send_frame(conn, payload)
                reply = p.recv_frame(conn)
                ack = p.decode_ack(reply)
                if ack.kind != expect_kind:
                    raise DeskLinkError(
                        "unexpected ACK kind 0x%02x (wanted 0x%02x)"
                        % (ack.kind, expect_kind))
                return ack
            except (OSError, EOFError, p.ProtocolError, DeskLinkError) as exc:
                last_exc = exc
                self.close()
                if attempt == 0:
                    self.reconnects += 1
                    continue
                raise DeskLinkError(
                    "desk exchange failed after one reconnect: %s" % exc
                ) from exc
        raise DeskLinkError("desk exchange failed: %s" % last_exc)


def _cancel_best_effort(link: DeskLink, roll_id: int, reason: str) -> None:
    """Tell the desk to clear provisional state; never mask a rejection."""
    try:
        link.request(p.encode_cancel(roll_id, reason), p.C_CANCEL)
    except Exception:
        # The content verdict is already "rejected"; a dead desk must not
        # turn a well-formed rejection into a crash.
        pass


def inspect(roll_id, source, dial) -> str:
    """Verify one roll.

    Parameters
    ----------
    roll_id:
        Unique positive integer roll id.
    source:
        Object with ``read(n) -> bytes``; may short-read (chunks <= 32 KiB),
        is not re-readable, and returns ``b""`` at end of roll.
    dial:
        Zero-argument callable returning a new blocking stream socket whose
        peer runs ``Desk.serve(conn)``.

    Returns
    -------
    ``"accepted"`` or ``"rejected"``.  Infrastructure failures (desk
    unreachable even after the single allowed reconnect) raise
    :class:`cdscan.DeskLinkError` / :class:`cdscan.GateFailure`.
    """
    if isinstance(roll_id, bool) or not isinstance(roll_id, int) or roll_id <= 0:
        raise ValueError("id must be a unique positive integer, got %r" % (roll_id,))
    if source is None or not hasattr(source, "read") or not callable(source.read):
        raise TypeError("source must provide a callable read(n)")
    if not callable(dial):
        raise TypeError("dial must be callable")

    reader = _SourceReader(source)
    link = DeskLink(dial)
    try:
        return _inspect_roll(roll_id, reader, link)
    finally:
        link.close()


def _gate_exchange(link: DeskLink, roll_id: int, gate_no: int,
                   verified: int, delta, hist) -> None:
    """Send one checkpoint and enforce the desk's exact-tally release."""
    expected_fp = p.histogram_crc(hist)
    payload = p.encode_gate(roll_id, gate_no, verified, delta, hist)
    ack = link.request(payload, p.C_GATE)
    if not ack.ok:
        raise GateFailure(
            "desk did not release gate %d for roll %d: %s"
            % (gate_no, roll_id, ack.reason))
    if ack.seq != verified or ack.hist_crc != expected_fp:
        raise GateFailure(
            "gate %d tally mismatch with desk (seq=%d/%d crc=%08x/%08x)"
            % (gate_no, ack.seq, verified, ack.hist_crc, expected_fp))


def _inspect_roll(roll_id: int, reader: _SourceReader, link: DeskLink) -> str:
    # ---- Roll header -----------------------------------------------------
    try:
        header = reader.read_exact(p.HEADER_LEN)
    except TruncatedRoll:
        _cancel_best_effort(link, roll_id, "truncated_header")
        return "rejected"

    if header[:4] != p.MAGIC:
        _cancel_best_effort(link, roll_id, "bad_magic")
        return "rejected"

    count = int.from_bytes(header[4:8], "little")
    if count < p.MIN_COUNT or count > p.MAX_COUNT:
        _cancel_best_effort(link, roll_id, "illegal_count=%d" % count)
        return "rejected"

    # Open the desk session for this roll.
    ack = link.request(p.encode_begin(roll_id, count, header), p.C_BEGIN)
    if not ack.ok:
        raise GateFailure("desk refused BEGIN for roll %d: %s"
                          % (roll_id, ack.reason))

    hist = [0] * p.HIST_BINS
    gate_base = [0] * p.HIST_BINS  # cumulative tally at last released gate
    crc_value = zlib.crc32(header) & 0xFFFFFFFF
    verified = 0
    gate_no = 0

    # ---- Records + gate checkpoints (tight, allocation-light loop) -------
    try:
        while verified < count:
            if len(reader.buf) - reader.pos < p.RECORD_LEN:
                if not reader.refill():
                    raise TruncatedRoll("truncated_records")
            run_start = reader.pos
            buf = reader.buf

            # Parse every complete record currently held in this buffer.
            while (verified < count
                   and len(reader.buf) - reader.pos >= p.RECORD_LEN):
                pos = reader.pos
                times = buf[pos]
                bin_value = buf[pos + 1] | (buf[pos + 2] << 8)
                if times == 0 or bin_value >= p.HIST_BINS:
                    _cancel_best_effort(
                        link, roll_id,
                        "illegal_record at %d times=%d bin=%d"
                        % (verified, times, bin_value))
                    return "rejected"

                hist[bin_value] += times
                reader.pos = pos + p.RECORD_LEN
                verified += 1

                if verified % p.GATE_RECORDS == 0:
                    gate_no += 1
                    delta = [hist[i] - gate_base[i]
                             for i in range(p.HIST_BINS)]
                    _gate_exchange(link, roll_id, gate_no, verified,
                                   delta, hist)
                    gate_base = hist.copy()

            # Bulk CRC32 over exactly the raw record bytes consumed here.
            if reader.pos > run_start:
                crc_value = zlib.crc32(
                    reader.buf[run_start:reader.pos], crc_value) & 0xFFFFFFFF
    except TruncatedRoll:
        _cancel_best_effort(link, roll_id, "truncated_records")
        return "rejected"

    # Tail delta for records after the last full gate (zero when the count
    # is an exact multiple of 16384, as in the 2097152-record scenario).
    tail_delta = [hist[i] - gate_base[i] for i in range(p.HIST_BINS)]

    # ---- Trailer ----------------------------------------------------------
    try:
        trailer = reader.read_exact(p.CRC_LEN)
    except TruncatedRoll:
        _cancel_best_effort(link, roll_id, "truncated_crc")
        return "rejected"
    stored_crc = int.from_bytes(trailer, "little")

    # ---- Trailing bytes are forbidden ------------------------------------
    trailing = reader.drain()
    if trailing:
        _cancel_best_effort(link, roll_id, "trailing_bytes=%d" % trailing)
        return "rejected"

    # ---- Whole-roll CRC ---------------------------------------------------
    if stored_crc != crc_value:
        _cancel_best_effort(link, roll_id, "bad_crc")
        return "rejected"

    # ---- Whole-roll acceptance: desk swaps provisional -> official -------
    commit_payload = p.encode_commit(
        roll_id, count, tail_delta, hist)
    ack = link.request(commit_payload, p.C_COMMIT)
    if not ack.ok:
        raise GateFailure("desk refused COMMIT for roll %d: %s"
                          % (roll_id, ack.reason))
    if ack.seq != count or ack.hist_crc != p.histogram_crc(hist):
        raise GateFailure("COMMIT acknowledgement tally mismatch for roll %d"
                          % roll_id)
    return "accepted"
