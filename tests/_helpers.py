"""Shared helpers for cdscan tests."""

import socket

from cdscan import Desk, DeskServer
from cdscan.fixtures import BytesSource, RollSource, build_roll


class DeskHarness:
    """A real local Desk server thread plus a counting ``dial`` factory."""

    def __init__(self, faults=None):
        self.desk = Desk()
        if faults:
            self.desk.faults.update(faults)
        self.server = DeskServer(self.desk, host="127.0.0.1", port=0).start()
        self.port = self.server.port
        self.dial_calls = 0

    def dial(self):
        self.dial_calls += 1
        return socket.create_connection(("127.0.0.1", self.port))

    def stop(self):
        self.server.stop()


def run_roll(roll_id, data_or_source, harness, *, chunk_caps=(1,), **source_kw):
    """Convenience: inspect a bytes blob (or prebuilt source)."""
    if isinstance(data_or_source, (bytes, bytearray)):
        source = BytesSource(bytes(data_or_source), chunk_caps=chunk_caps)
    else:
        source = data_or_source
    from cdscan import inspect
    return inspect(roll_id, source, harness.dial)


__all__ = ["DeskHarness", "run_roll", "BytesSource", "RollSource", "build_roll"]
