"""Exception types for cdscan.

Content problems (bad magic, illegal values, truncation, bad CRC, trailing
bytes) are *not* raised: :func:`cdscan.inspect` reports them as the string
``"rejected"`` after notifying the desk to clear the provisional tally.

Only infrastructure / protocol failures that make the mandated gate
hand-off impossible are raised.
"""


class CdscanError(Exception):
    """Base class for cdscan infrastructure errors."""


class TruncatedRoll(CdscanError):
    """The source reached EOF before the required bytes were available."""


class ProtocolError(CdscanError):
    """A framed desk message was malformed or violated the protocol."""


class DeskLinkError(CdscanError):
    """The desk connection could not be established or used after one reconnect."""


class GateFailure(CdscanError):
    """A 16384-record gate tally was not released by the desk."""
