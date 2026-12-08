"""The quality desk (质检台) side of the cdscan protocol.

A :class:`Desk` holds, per roll id, the *provisional* 4096-bin histogram
built from the per-gate deltas the inspector reports every 16384 records.
At each gate it applies the reported delta to its own tally and requires
the resulting cumulative snapshot to match exactly; only then is the gate
released (ACK).  Gate sequence numbers make every checkpoint idempotent
across reconnects: a replayed gate is re-acknowledged without re-accounting.

Only a whole-roll ``COMMIT`` whose final tally matches swaps the provisional
tally into the official tally exposed by :meth:`latest`.  A ``CANCEL`` (sent
for every content rejection) drops the provisional state for that roll
while leaving the previous official tally untouched.

The same :class:`Desk` instance is served over many connections (including
reconnects after a dropped gate): ``Desk.serve(conn)`` handles one blocking
stream connection until EOF/error.
"""

from __future__ import annotations

import socket
import threading
from collections import deque
from dataclasses import dataclass, field

from . import protocol as p
from .errors import ProtocolError


class _DropConnection(Exception):
    """Internal signal: the fault injector asks serve() to drop the conn."""


@dataclass
class _RollState:
    roll_id: int
    count: int = 0
    header: bytes = b""
    hist: list = field(default_factory=lambda: [0] * p.HIST_BINS)
    verified: int = 0
    applied_gate: int = 0
    status: str = "open"  # open | committed


class Desk:
    """Quality station; thread-safe query API plus connection handler."""

    def __init__(self):
        self._lock = threading.RLock()
        self._rolls: dict[int, _RollState] = {}
        self._official_id: int | None = None
        self._official_hist: list[int] | None = None
        self._last_id: int | None = None

        # Counters useful for demos/tests (bounded, tiny memory footprint).
        self.stats = {
            "connections": 0,
            "begin": 0,
            "gates_new": 0,
            "gates_duplicate": 0,
            "commits": 0,
            "commits_duplicate": 0,
            "cancels": 0,
            "refused": 0,
            "faults": 0,
        }
        # Bounded audit trail of gate hand-offs: (id, gate, verified, crc).
        self.gate_log = deque(maxlen=1024)

        # Optional fault plan for the mandated disconnect exercise.
        # Mapping (roll_id, gate) -> "before" (cut before applying/acking,
        # i.e. half hand-over) or "after" (apply then cut without the ACK,
        # i.e. accounting entered but answer lost).  Each entry is consumed
        # once; each gate therefore breaks at most once.
        self.faults: dict[tuple[int, int], str] = {}

        # Optional observer callback called after a gate is accounted
        # (new or duplicate): fn(roll_id, gate, verified, hist_crc).
        self.observer = None

    # ------------------------------------------------------------------
    # Public query API (never advances the protocol)
    # ------------------------------------------------------------------

    def progress(self, roll_id: int | None = None):
        """Return ``(roll_id, verified_records, provisional_hist)``.

        Returns ``None`` when there is no provisional tally (before the
        first roll or after a rejected roll was cleared).  Passing
        ``roll_id`` queries a specific roll.  The returned histogram is a
        private copy; calling this never changes station state.
        """
        with self._lock:
            if roll_id is not None:
                st = self._rolls.get(roll_id)
                if st is None:
                    return None
                return (st.roll_id, st.verified, list(st.hist))
            rid = self._last_id
            st = self._rolls.get(rid) if rid is not None else None
            if st is None:
                return None
            return (st.roll_id, st.verified, list(st.hist))

    def latest(self, roll_id: int | None = None):
        """Return ``(roll_id, official_hist)`` of the newest accepted roll.

        Returns ``None`` when no roll has been accepted yet (or when the
        given id was never accepted).
        """
        with self._lock:
            if roll_id is not None:
                st = self._rolls.get(roll_id)
                if st is not None and st.status == "committed":
                    return (st.roll_id, list(st.hist))
                return None
            if self._official_id is None or self._official_hist is None:
                return None
            return (self._official_id, list(self._official_hist))

    def official_id(self) -> int | None:
        with self._lock:
            return self._official_id

    # ------------------------------------------------------------------
    # Connection handler
    # ------------------------------------------------------------------

    def serve(self, conn) -> None:
        """Serve one blocking stream connection (the peer of ``dial()``).

        Runs the framed request/response loop until the peer closes, the
        connection errors, or a configured fault drops it.  Always closes
        ``conn`` on exit.
        """
        with self._lock:
            self.stats["connections"] += 1
        try:
            while True:
                try:
                    payload = p.recv_frame(conn)
                except (EOFError, OSError, ProtocolError):
                    return
                try:
                    reply = self._dispatch(payload, conn)
                except _DropConnection:
                    return
                if reply is None:
                    continue
                try:
                    p.send_frame(conn, reply)
                except OSError:
                    return
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def _dispatch(self, payload: bytes, conn):
        try:
            msg = p.decode_message(payload)
        except ProtocolError as exc:
            tag = payload[0] if payload else 0
            with self._lock:
                self.stats["refused"] += 1
            return p.encode_ack(False, tag, 0, 0, 0, "malformed: %s" % exc)

        if isinstance(msg, p.BeginMsg):
            return self._on_begin(msg)
        if isinstance(msg, p.GateMsg):
            fault = self._consume_fault(msg.roll_id, msg.gate)
            if fault == "before":
                # Half hand-over: the checkpoint frame arrived but is cut
                # before accounting or acknowledgement (graceful FIN).
                with self._lock:
                    self.stats["faults"] += 1
                try:
                    conn.close()
                except OSError:
                    pass
                raise _DropConnection()
            reply = self._on_gate(msg)
            if fault == "after":
                # Accounting landed but the ACK never reaches the inspector
                # (abortive reset, i.e. lost response).
                with self._lock:
                    self.stats["faults"] += 1
                self._close_hard(conn)
                raise _DropConnection()
            return reply
        if isinstance(msg, p.CommitMsg):
            return self._on_commit(msg)
        if isinstance(msg, p.CancelMsg):
            return self._on_cancel(msg)
        return p.encode_ack(False, 0, 0, 0, 0, "unknown message")

    # ------------------------------------------------------------------
    # Fault injection
    # ------------------------------------------------------------------

    def _consume_fault(self, roll_id: int, gate: int) -> str | None:
        key = (roll_id, gate)
        if key in self.faults:
            return self.faults.pop(key)
        return None

    @staticmethod
    def _close_hard(conn) -> None:
        """Close with a linger reset so the blocked peer sees a drop."""
        try:
            conn.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER,
                            b"\x01\x00\x00\x00\x00\x00\x00\x00")
        except OSError:
            pass
        try:
            conn.close()
        except OSError:
            pass

    # ------------------------------------------------------------------
    # Message handlers
    # ------------------------------------------------------------------

    def _on_begin(self, msg: p.BeginMsg) -> bytes:
        with self._lock:
            st = self._rolls.get(msg.roll_id)
            if st is None:
                st = _RollState(roll_id=msg.roll_id, count=msg.count,
                                 header=bytes(msg.header))
                self._rolls[msg.roll_id] = st
                self.stats["begin"] += 1
            else:
                # Idempotent re-BEGIN after a reconnect retry of BEGIN.
                if st.count != msg.count or st.header != bytes(msg.header):
                    self.stats["refused"] += 1
                    return p.encode_ack(False, p.C_BEGIN, msg.roll_id,
                                        msg.count, 0, "begin state mismatch")
                self.stats["begin"] += 1
            self._last_id = msg.roll_id
            return p.encode_ack(True, p.C_BEGIN, msg.roll_id, msg.count, 0)

    def _on_gate(self, msg: p.GateMsg) -> bytes:
        with self._lock:
            st = self._rolls.get(msg.roll_id)
            if st is None:
                # Lenient: a gate may arrive on a fresh connection after the
                # client reconnected; BEGIN is normally retried first.
                st = _RollState(roll_id=msg.roll_id)
                self._rolls[msg.roll_id] = st
                self._last_id = msg.roll_id

            # Duplicate / retried gate (ACK lost or half hand-over whose
            # apply actually landed): re-ack exactly, never re-account.
            if msg.gate <= st.applied_gate:
                if msg.hist != st.hist or msg.verified != st.verified:
                    self.stats["refused"] += 1
                    return p.encode_ack(False, p.C_GATE, msg.roll_id,
                                        st.verified, p.histogram_crc(st.hist),
                                        "duplicate gate tally mismatch")
                self.stats["gates_duplicate"] += 1
                crc_fp = p.histogram_crc(st.hist)
                self.gate_log.append((msg.roll_id, msg.gate, st.verified, crc_fp))
                self._notify(msg.roll_id, msg.gate, st.verified, crc_fp)
                return p.encode_ack(True, p.C_GATE, msg.roll_id,
                                    st.verified, crc_fp)

            if msg.gate != st.applied_gate + 1:
                self.stats["refused"] += 1
                return p.encode_ack(False, p.C_GATE, msg.roll_id, msg.gate,
                                    p.histogram_crc(st.hist),
                                    "gate gap: got %d after %d"
                                    % (msg.gate, st.applied_gate))
            if msg.verified != msg.gate * p.GATE_RECORDS:
                self.stats["refused"] += 1
                return p.encode_ack(False, p.C_GATE, msg.roll_id, msg.gate,
                                    0, "gate verified count mismatch")
            if len(msg.delta) != p.HIST_BINS or len(msg.hist) != p.HIST_BINS:
                self.stats["refused"] += 1
                return p.encode_ack(False, p.C_GATE, msg.roll_id, msg.gate,
                                    0, "histogram width must be 4096")

            # Apply the reported per-bin delta and require the cumulative
            # snapshot to be exactly what the desk now holds.
            hist = st.hist
            delta = msg.delta
            for i in range(p.HIST_BINS):
                hist[i] += delta[i]
            if msg.hist != hist:
                self.stats["refused"] += 1
                return p.encode_ack(False, p.C_GATE, msg.roll_id, msg.gate,
                                    p.histogram_crc(hist),
                                    "provisional tally mismatch")

            st.verified = msg.verified
            st.applied_gate = msg.gate
            self._last_id = msg.roll_id
            self.stats["gates_new"] += 1
            crc_fp = p.histogram_crc(hist)
            self.gate_log.append((msg.roll_id, msg.gate, st.verified, crc_fp))
            self._notify(msg.roll_id, msg.gate, st.verified, crc_fp)
            return p.encode_ack(True, p.C_GATE, msg.roll_id,
                                st.verified, crc_fp)

    def _on_commit(self, msg: p.CommitMsg) -> bytes:
        with self._lock:
            st = self._rolls.get(msg.roll_id)
            if st is None:
                st = _RollState(roll_id=msg.roll_id, count=msg.total)
                self._rolls[msg.roll_id] = st
                self._last_id = msg.roll_id

            # Idempotent COMMIT retry after a lost final ACK.
            if st.status == "committed":
                if msg.hist != st.hist:
                    self.stats["refused"] += 1
                    return p.encode_ack(False, p.C_COMMIT, msg.roll_id,
                                        msg.total, p.histogram_crc(st.hist),
                                        "duplicate commit tally mismatch")
                self.stats["commits_duplicate"] += 1
                return p.encode_ack(True, p.C_COMMIT, msg.roll_id,
                                    msg.total, p.histogram_crc(st.hist))

            if st.count and msg.total != st.count:
                self.stats["refused"] += 1
                return p.encode_ack(False, p.C_COMMIT, msg.roll_id, msg.total,
                                    0, "commit count differs from header")
            if len(msg.tail_delta) != p.HIST_BINS or len(msg.hist) != p.HIST_BINS:
                self.stats["refused"] += 1
                return p.encode_ack(False, p.C_COMMIT, msg.roll_id, msg.total,
                                    0, "histogram width must be 4096")

            tail_records = msg.total - st.applied_gate * p.GATE_RECORDS
            if tail_records < 0 or st.verified + tail_records != msg.total:
                self.stats["refused"] += 1
                return p.encode_ack(False, p.C_COMMIT, msg.roll_id, msg.total,
                                    p.histogram_crc(st.hist),
                                    "tail record count mismatch")

            for i in range(p.HIST_BINS):
                st.hist[i] += msg.tail_delta[i]
            if msg.hist != st.hist:
                self.stats["refused"] += 1
                return p.encode_ack(False, p.C_COMMIT, msg.roll_id, msg.total,
                                    p.histogram_crc(st.hist),
                                    "final tally mismatch")

            # Whole roll accepted -> swap provisional into official.
            st.verified = msg.total
            st.status = "committed"
            st.official = list(st.hist)
            self._official_id = msg.roll_id
            self._official_hist = list(st.hist)
            self.stats["commits"] += 1
            return p.encode_ack(True, p.C_COMMIT, msg.roll_id,
                                msg.total, p.histogram_crc(st.hist))

    def _on_cancel(self, msg: p.CancelMsg) -> bytes:
        with self._lock:
            # Clear the provisional tally for this roll; official untouched.
            self._rolls.pop(msg.roll_id, None)
            if self._last_id == msg.roll_id:
                self._last_id = self._official_id
            self.stats["cancels"] += 1
        return p.encode_ack(True, p.C_CANCEL, msg.roll_id, 0, 0,
                            "cleared: %s" % msg.reason)

    def _notify(self, roll_id, gate, verified, hist_crc) -> None:
        cb = self.observer
        if cb is None:
            return
        try:
            cb(roll_id, gate, verified, hist_crc)
        except Exception:
            # An observer must never break the station protocol.
            pass


class DeskServer:
    """Small blocking accept-loop helper used by demos and tests.

    Runs exactly one server thread accepting connections and handing each
    to ``desk.serve(conn)``.  A reconnect after a dropped gate is accepted
    as soon as the previous ``serve`` call returns.
    """

    def __init__(self, desk: Desk, host: str = "127.0.0.1", port: int = 0):
        self.desk = desk
        self.host = host
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        # The listen socket only needs to wake periodically for shutdown;
        # accepted connection sockets remain fully blocking.
        self.sock.settimeout(0.2)
        self.sock.bind((host, port))
        self.sock.listen(32)
        self.port = self.sock.getsockname()[1]
        self._stop = threading.Event()
        self.thread = threading.Thread(target=self._accept_loop,
                                     name="cdscan-desk-server", daemon=True)

    def start(self) -> "DeskServer":
        self.thread.start()
        return self

    def _accept_loop(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _addr = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            try:
                self.desk.serve(conn)
            except Exception:
                # serve() is expected to contain all connection errors; this
                # guard keeps the accept loop alive for reconnects.
                try:
                    conn.close()
                except OSError:
                    pass

    def stop(self, timeout: float = 5.0) -> None:
        self._stop.set()
        try:
            self.sock.close()
        except OSError:
            pass
        self.thread.join(timeout=timeout)
