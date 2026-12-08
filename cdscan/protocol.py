"""Binary framing and message codecs for the inspector <-> Desk channel.

Wire format (roll integers are little-endian; the frame length prefix is
big-endian):

    frame   = u32 BE payload_length + payload
    payload = u8 tag + message body

Client -> Desk tags:
    0x01 BEGIN   : u32 id, u32 count, 8-byte raw roll header
    0x02 GATE    : u32 id, u32 gate(1-based), u32 verified,
                   4096 x u32 LE per-bin delta since the previous gate,
                   4096 x u32 LE cumulative provisional histogram
    0x03 COMMIT  : u32 id, u32 total,
                   4096 x u32 LE tail delta (records after last gate),
                   4096 x u32 LE final histogram
    0x04 CANCEL  : u32 id, u8 reason_len, reason bytes (UTF-8)

Desk -> client ACK tag 0x80:
    u8 ok, u8 kind (echoed client tag), u32 id, u32 seq (cumulative
    verified records), u32 desk_hist_crc (CRC32 over the packed 4096-bin
    desk histogram), u8 reason_len, reason bytes.

The protocol is request/response and idempotent for every checkpoint: a
retried GATE/COMMIT carrying the same sequence number is re-acknowledged
without applying its accounting twice.  Record bytes never cross this
channel: the inspector validates and CRC-checks the source stream itself,
while the desk accounts the exact 4096-bin tally at each 16384-record gate.
"""

from __future__ import annotations

import struct
import zlib
from dataclasses import dataclass

from .errors import ProtocolError

# Roll format constants (the problem statement).
MAGIC = b"CD01"
HEADER_LEN = 8          # 4-byte magic + u32 LE count
RECORD_LEN = 3         # u8 times + u16 LE bin
CRC_LEN = 4            # u32 LE CRC32 over header + records
GATE_RECORDS = 16384   # checkpoint every full 16384 records
HIST_BINS = 4096       # ascending bins 0..4095
MIN_COUNT = 1
MAX_COUNT = 2097152    # 2**21

# Frame / message tags.
C_BEGIN = 0x01
C_GATE = 0x02
C_COMMIT = 0x03
C_CANCEL = 0x04
S_ACK = 0x80

_MAX_FRAME = 4 * 1024 * 1024  # largest real frame is ~33 KiB
_HIST_PACK = struct.Struct("<%dI" % HIST_BINS)
_U32 = struct.Struct("<I")
_U8 = struct.Struct("<B")


# ---------------------------------------------------------------------------
# Frame I/O
# ---------------------------------------------------------------------------

def send_frame(conn, payload: bytes) -> None:
    """Send one length-prefixed frame, handling partial sends."""
    conn.sendall(struct.pack(">I", len(payload)) + payload)


def recv_exact(conn, n: int) -> bytes:
    """Read exactly n bytes from a blocking socket."""
    chunks = []
    remaining = n
    while remaining > 0:
        chunk = conn.recv(remaining)
        if not chunk:
            raise EOFError("desk connection closed before %d byte(s)" % remaining)
        chunks.append(chunk)
        remaining -= len(chunk)
    if len(chunks) == 1:
        return chunks[0]
    return b"".join(chunks)


def recv_frame(conn) -> bytes:
    """Read one complete frame payload."""
    head = recv_exact(conn, 4)
    (length,) = struct.unpack(">I", head)
    if length > _MAX_FRAME:
        raise ProtocolError("frame length %d exceeds limit" % length)
    if length == 0:
        return b""
    return recv_exact(conn, length)


# ---------------------------------------------------------------------------
# Histogram helpers
# ---------------------------------------------------------------------------

def pack_hist(hist) -> bytes:
    """Pack a 4096-bin histogram as little-endian u32 words."""
    return _HIST_PACK.pack(*hist)


def unpack_hist(data: bytes, offset: int = 0):
    """Unpack 4096 u32 LE histogram words; returns (list, new_offset)."""
    values = list(_HIST_PACK.unpack_from(data, offset))
    return values, offset + _HIST_PACK.size


def histogram_crc(hist) -> int:
    """Stable CRC32 fingerprint of a histogram (bin order preserved)."""
    return zlib.crc32(pack_hist(hist)) & 0xFFFFFFFF


# ---------------------------------------------------------------------------
# Client -> Desk message encoding
# ---------------------------------------------------------------------------

def encode_begin(roll_id: int, count: int, header: bytes) -> bytes:
    return bytes([C_BEGIN]) + _U32.pack(roll_id) + _U32.pack(count) + header


def encode_gate(roll_id: int, gate: int, verified: int,
                delta, hist) -> bytes:
    out = bytearray()
    out.append(C_GATE)
    out += _U32.pack(roll_id)
    out += _U32.pack(gate)
    out += _U32.pack(verified)
    out += pack_hist(delta)
    out += pack_hist(hist)
    return bytes(out)


def encode_commit(roll_id: int, total: int, tail_delta, hist) -> bytes:
    out = bytearray()
    out.append(C_COMMIT)
    out += _U32.pack(roll_id)
    out += _U32.pack(total)
    out += pack_hist(tail_delta)
    out += pack_hist(hist)
    return bytes(out)


def encode_cancel(roll_id: int, reason: str) -> bytes:
    raw = reason.encode("utf-8")[:255]
    return bytes([C_CANCEL]) + _U32.pack(roll_id) + _U8.pack(len(raw)) + raw


# ---------------------------------------------------------------------------
# Desk -> client ACK encoding / decoding
# ---------------------------------------------------------------------------

def encode_ack(ok: bool, kind: int, roll_id: int, seq: int,
               hist_crc_value: int = 0, reason: str = "") -> bytes:
    raw = reason.encode("utf-8")[:255]
    out = bytearray()
    out.append(S_ACK)
    out.append(1 if ok else 0)
    out.append(kind)
    out += _U32.pack(roll_id & 0xFFFFFFFF)
    out += _U32.pack(seq & 0xFFFFFFFF)
    out += _U32.pack(hist_crc_value & 0xFFFFFFFF)
    out.append(len(raw))
    out += raw
    return bytes(out)


@dataclass(frozen=True)
class Ack:
    ok: bool
    kind: int
    roll_id: int
    seq: int
    hist_crc: int
    reason: str


def decode_ack(payload: bytes) -> Ack:
    if not payload or payload[0] != S_ACK:
        raise ProtocolError("expected ACK frame")
    pos = 1
    ok = payload[pos] == 1
    pos += 1
    kind = payload[pos]
    pos += 1
    roll_id, seq, hist_crc = struct.unpack_from("<III", payload, pos)
    pos += 12
    reason_len = payload[pos]
    pos += 1
    reason = payload[pos:pos + reason_len].decode("utf-8", errors="replace")
    return Ack(ok=ok, kind=kind, roll_id=roll_id, seq=seq,
               hist_crc=hist_crc, reason=reason)


# ---------------------------------------------------------------------------
# Client -> Desk message decoding (used by Desk.serve)
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class BeginMsg:
    roll_id: int
    count: int
    header: bytes


@dataclass(frozen=True)
class GateMsg:
    roll_id: int
    gate: int
    verified: int
    delta: list
    hist: list


@dataclass(frozen=True)
class CommitMsg:
    roll_id: int
    total: int
    tail_delta: list
    hist: list


@dataclass(frozen=True)
class CancelMsg:
    roll_id: int
    reason: str


def decode_message(payload: bytes):
    if not payload:
        raise ProtocolError("empty frame payload")
    tag = payload[0]
    if tag == C_BEGIN:
        roll_id, count = struct.unpack_from("<II", payload, 1)
        header = payload[9:9 + HEADER_LEN]
        if len(header) != HEADER_LEN:
            raise ProtocolError("short BEGIN header")
        return BeginMsg(roll_id, count, header)
    if tag == C_GATE:
        roll_id, gate, verified = struct.unpack_from("<III", payload, 1)
        pos = 13
        delta, pos = unpack_hist(payload, pos)
        hist, pos = unpack_hist(payload, pos)
        if pos != len(payload):
            raise ProtocolError("trailing bytes in GATE frame")
        return GateMsg(roll_id, gate, verified, delta, hist)
    if tag == C_COMMIT:
        roll_id, total = struct.unpack_from("<II", payload, 1)
        pos = 9
        tail_delta, pos = unpack_hist(payload, pos)
        hist, pos = unpack_hist(payload, pos)
        if pos != len(payload):
            raise ProtocolError("trailing bytes in COMMIT frame")
        return CommitMsg(roll_id, total, tail_delta, hist)
    if tag == C_CANCEL:
        roll_id = _U32.unpack_from(payload, 1)[0]
        reason_len = payload[5]
        reason = payload[6:6 + reason_len].decode("utf-8", errors="replace")
        return CancelMsg(roll_id, reason)
    raise ProtocolError("unknown message tag 0x%02x" % tag)
