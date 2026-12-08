"""cdscan - coating-line roll verification with a quality-desk gate protocol.

Public entry point: :func:`cdscan.inspect`.
The quality station side is :class:`cdscan.Desk` with :meth:`Desk.serve`,
:meth:`Desk.progress` and :meth:`Desk.latest`.
"""

from .errors import CdscanError, DeskLinkError, GateFailure, TruncatedRoll
from .desk import Desk, DeskServer
from .inspector import inspect
from . import fixtures
from .protocol import (
    MAGIC,
    HEADER_LEN,
    RECORD_LEN,
    CRC_LEN,
    GATE_RECORDS,
    HIST_BINS,
    MAX_COUNT,
)

__all__ = [
    "inspect",
    "Desk",
    "DeskServer",
    "CdscanError",
    "DeskLinkError",
    "GateFailure",
    "TruncatedRoll",
    "fixtures",
    "MAGIC",
    "HEADER_LEN",
    "RECORD_LEN",
    "CRC_LEN",
    "GATE_RECORDS",
    "HIST_BINS",
    "MAX_COUNT",
]

__version__ = "1.0.0"
