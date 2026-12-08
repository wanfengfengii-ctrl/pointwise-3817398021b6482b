#!/usr/bin/env python3
"""Pointwise demo for cdscan.

Runs the exact mandated scenario in a single process with two threads and
a real loopback TCP connection:

  1. small good roll  : id=1, two records at bin 7 (times=1) -> accepted
  2. bad-CRC big roll : id=2, 2097152 records, bins 0..4095 and times 1..3
                        cycling, corrupted CRC, with one gate disconnect
                        (accounted but ACK lost at gate 40) -> rejected;
                        desk provisional cleared, official stays id=1
  3. good big roll    : id=3, 2097152 records with the same cycling
                        pattern and correct CRC, with one gate disconnect
                        (half hand-over before apply at gate 96) ->
                        accepted after exactly one reconnect; the desk
                        official histogram equals the independent oracle

``run_demo(measure_memory=True)`` wraps the scenario with tracemalloc and
enforces the <= 2 MiB combined peak-increment budget measured after the
connections/fixtures are ready.  No files, child processes or external
services are used for staging.
"""

from __future__ import annotations

import json
import socket
import sys
import time
import tracemalloc

from cdscan import Desk, DeskServer, inspect
from cdscan.fixtures import (
    RollSource,
    expected_cycling_histogram,
    expected_fixed_histogram,
)

HOST = "127.0.0.1"
BIG_COUNT = 2097152
MEMORY_BUDGET = 2 * 1024 * 1024  # 2 MiB

# Mostly full 32 KiB chunks with occasional short reads; every cap <= 32 KiB.
DEMO_CHUNK_CAPS = (32768, 32768, 32768, 4096, 32768, 1000, 7, 32768)


def _hist_nonzero(hist) -> dict:
    return {i: v for i, v in enumerate(hist) if v}


def _build_bundle():
    """Construct the three streaming fixtures and their oracles.

    Fixtures are cheap objects; the large expected histogram is a single
    4096-int list.  No roll bytes are materialised.
    """
    small_source = RollSource(
        2, kind="fixed", fixed_bin=7, fixed_times=1,
        crc_mode="good", chunk_caps=(3, 1, 7, 32768))
    bad_source = RollSource(
        BIG_COUNT, kind="cycling", crc_mode="bad", chunk_caps=DEMO_CHUNK_CAPS)
    good_source = RollSource(
        BIG_COUNT, kind="cycling", crc_mode="good", chunk_caps=DEMO_CHUNK_CAPS)
    return {
        "small_source": small_source,
        "bad_source": bad_source,
        "good_source": good_source,
        "expected_small": expected_fixed_histogram(2, 7, 1),
        "expected_big": expected_cycling_histogram(BIG_COUNT),
    }


def execute_scenario(verbose: bool = True, desk: Desk | None = None,
                     server: DeskServer | None = None,
                     bundle: dict | None = None) -> dict:
    """Run the three mandated rolls against a real local Desk connection.

    Returns a report dict; every business invariant is recorded in
    ``report["checks"]`` and ``report["ok"]`` is True only if all pass.
    Does not touch tracemalloc so it is also usable by the fast verify
    suite at full scale.
    """
    def log(line: str = "") -> None:
        if verbose:
            print(line, flush=True)

    checks: list[dict] = []

    def check(name: str, ok: bool, detail: str = "") -> None:
        checks.append({"name": name, "ok": bool(ok), "detail": detail})
        log(("  [PASS] " if ok else "  [FAIL] ") + name
            + ((" - " + detail) if detail else ""))

    own_server = server is None
    if desk is None:
        desk = Desk()
    if server is None:
        server = DeskServer(desk, host=HOST, port=0).start()
    port = server.port
    dial_stats = {"calls": 0}

    def dial():
        dial_stats["calls"] += 1
        return socket.create_connection((HOST, port))

    log("Desk listening on %s:%d (server thread=%s)"
        % (HOST, port, server.thread.name))

    # Fixtures are ready; streams are generated on demand (bounded memory).
    if bundle is None:
        bundle = _build_bundle()
    small_source = bundle["small_source"]
    bad_source = bundle["bad_source"]
    good_source = bundle["good_source"]
    expected_small = bundle["expected_small"]
    expected_big = bundle["expected_big"]

    # One disconnect per chosen gate, each exactly once.
    desk.faults = {(2, 40): "after",   # bad-CRC roll: ack lost after accounting
                   (3, 96): "before"}  # good roll: half hand-over before apply

    report = {"rolls": [], "checks": checks, "desk_stats": dict(desk.stats)}
    t_start = time.monotonic()
    latest_now = None

    try:
        # ===== Roll 1: small good roll (bin 7 x 2) =======================
        log("")
        log("[1/3] small good roll id=1 : records (times=1, bin=7) x2")
        t0 = time.monotonic()
        result1 = inspect(1, small_source, dial)
        dt1 = time.monotonic() - t0
        log("  inspect() -> %s  (%.3fs, source reads=%d, dial calls=%d)"
            % (result1, dt1, small_source.read_calls, dial_stats["calls"]))
        check("small roll accepted", result1 == "accepted", "return=%r" % result1)
        latest1 = desk.latest(1)
        check("latest(1) == (1, hist bin7=2)",
              latest1 is not None and latest1[0] == 1 and latest1[1] == expected_small,
              "nonzero bins=%s" % _hist_nonzero(expected_small))
        prog1 = desk.progress(1)
        check("progress(1) shows (1, 2, hist)",
              prog1 is not None and prog1[0] == 1 and prog1[1] == 2
              and prog1[2] == expected_small)
        report["rolls"].append({
            "id": 1, "label": "small-good-bin7x2", "result": result1,
            "seconds": round(dt1, 3),
            "source_reads": small_source.read_calls,
            "dial_calls": dial_stats["calls"],
        })

        # ===== Roll 2: 2,097,152-record bad-CRC roll ======================
        log("")
        log("[2/3] bad-CRC roll id=2 : %d records cycling bin 0..4095 / "
            "times 1..3" % BIG_COUNT)
        log("  fault: gate 40 disconnect mode=after (accounted, ACK lost)")
        dial_before = dial_stats["calls"]
        t0 = time.monotonic()
        result2 = inspect(2, bad_source, dial)
        dt2 = time.monotonic() - t0
        log("  inspect() -> %s  (%.3fs, source reads=%d, dial calls delta=%d)"
            % (result2, dt2, bad_source.read_calls,
               dial_stats["calls"] - dial_before))
        check("bad-CRC roll rejected", result2 == "rejected",
              "return=%r" % result2)
        check("provisional for id=2 cleared (progress(2) is None)",
              desk.progress(2) is None)
        latest_after_bad = desk.latest()
        if latest_after_bad is None:
            latest_detail = "latest=None"
            official_preserved = False
        else:
            latest_detail = "latest=(id=%d, nonzero=%s)" % (
                latest_after_bad[0], _hist_nonzero(latest_after_bad[1]))
            official_preserved = (
                latest_after_bad[0] == 1
                and latest_after_bad[1] == expected_small)
        check("official tally preserved as id=1", official_preserved,
              latest_detail)
        check("fault injected exactly once on roll 2",
              desk.stats["faults"] == 1,
              "faults total=%d" % desk.stats["faults"])
        gates_roll2 = {e[1] for e in desk.gate_log if e[0] == 2}
        check("roll 2 crossed all 128 gates before CRC verdict",
              gates_roll2 == set(range(1, 129)),
              "distinct gates=%d" % len(gates_roll2))
        report["rolls"].append({
            "id": 2, "label": "big-bad-crc", "result": result2,
            "seconds": round(dt2, 3),
            "source_reads": bad_source.read_calls,
            "gates_distinct": len(gates_roll2),
            "dial_calls_delta": dial_stats["calls"] - dial_before,
        })

        # ===== Roll 3: 2,097,152-record good roll with disconnect =========
        log("")
        log("[3/3] good roll id=3 : %d records same cycling pattern, correct CRC"
            % BIG_COUNT)
        log("  fault: gate 96 disconnect mode=before (half hand-over)")
        dial_before = dial_stats["calls"]
        t0 = time.monotonic()
        result3 = inspect(3, good_source, dial)
        dt3 = time.monotonic() - t0
        log("  inspect() -> %s  (%.3fs, source reads=%d, dial calls delta=%d)"
            % (result3, dt3, good_source.read_calls,
               dial_stats["calls"] - dial_before))
        check("good big roll accepted after reconnect", result3 == "accepted",
              "return=%r" % result3)
        latest3 = desk.latest(3)
        check("latest(3) official histogram exactly matches independent oracle",
              latest3 is not None and latest3[0] == 3
              and latest3[1] == expected_big,
              "fingerprint sum=%d" % sum(expected_big))
        latest_now = desk.latest()
        check("desk.latest() now reports roll 3",
              latest_now is not None and latest_now[0] == 3)
        prog3 = desk.progress(3)
        check("progress(3) verified=%d and exact histogram" % BIG_COUNT,
              prog3 is not None and prog3[1] == BIG_COUNT
              and prog3[2] == expected_big)
        gates_roll3 = {e[1] for e in desk.gate_log if e[0] == 3}
        check("roll 3 crossed all 128 gates",
              gates_roll3 == set(range(1, 129)),
              "distinct gates=%d" % len(gates_roll3))
        check("lost-ACK gate was re-acknowledged idempotently",
              desk.stats["gates_duplicate"] >= 1,
              "gates_duplicate=%d" % desk.stats["gates_duplicate"])
        check("both disconnect modes fired exactly once",
              desk.stats["faults"] == 2,
              "faults=%d" % desk.stats["faults"])
        # 3 inspect calls open one connection each; the two faulted gates
        # each cost one extra dial() -> 5 dial calls total.
        check("reconnect dial used once per broken gate (5 dials total)",
              dial_stats["calls"] == 5,
              "total dial calls=%d" % dial_stats["calls"])
        report["rolls"].append({
            "id": 3, "label": "big-good-cycling", "result": result3,
            "seconds": round(dt3, 3),
            "source_reads": good_source.read_calls,
            "gates_distinct": len(gates_roll3),
            "dial_calls_delta": dial_stats["calls"] - dial_before,
            "histogram_sum": sum(expected_big),
        })

        log("")
        log("Desk stats: %s" % json.dumps(desk.stats, sort_keys=True))
        log("Sample gate hand-offs (id, gate, verified, hist_crc):")
        shown = set()
        for entry in list(desk.gate_log):
            key = (entry[0], entry[1])
            if entry[1] in (1, 40, 96, 128) and key not in shown:
                shown.add(key)
                log("  %s" % (entry,))

        report.update({
            "ok": all(c["ok"] for c in checks),
            "elapsed_seconds": round(time.monotonic() - t_start, 3),
            "dial_calls_total": dial_stats["calls"],
            "desk_stats": dict(desk.stats),
            "final_latest": (None if latest_now is None
                             else [latest_now[0], sum(latest_now[1])]),
        })
        return report
    finally:
        if own_server:
            server.stop()


def run_demo(verbose: bool = True, measure_memory: bool = True) -> dict:
    """Entry point used by ``demo.py`` and the full-scale verify test."""
    def log(line: str = "") -> None:
        if verbose:
            print(line, flush=True)

    log("=" * 72)
    log("cdscan 涂布线回执续办演示 (single process, dual threads, real TCP)")
    log("=" * 72)

    desk = Desk()
    server = DeskServer(desk, host=HOST, port=0).start()

    base_current = 0
    bundle = None
    if measure_memory:
        if not tracemalloc.is_tracing():
            # nframe=1 keeps tracing overhead low on the streaming loop;
            # peak accounting is identical at any frame depth.
            tracemalloc.start(1)
        # "连接和夹具就绪后": connections are up and fixtures/oracles are
        # built before the baseline and the peak high-water reset, so the
        # measured increment covers only the three roll runs.
        bundle = _build_bundle()
        base_current, _ = tracemalloc.get_traced_memory()
        tracemalloc.reset_peak()

    try:
        report = execute_scenario(verbose=verbose, desk=desk, server=server,
                                  bundle=bundle)

        if measure_memory:
            current, peak = tracemalloc.get_traced_memory()
            peak_increment = max(0, peak - base_current)
            log("")
            log("-" * 72)
            log("tracemalloc after connections+fixtures ready: "
                "base_current=%d KiB" % (base_current // 1024))
            log("tracemalloc during scenario: current=%d KiB, peak=%d KiB, "
                "peak increment=%d KiB (budget %d KiB)"
                % (current // 1024, peak // 1024, peak_increment // 1024,
                   MEMORY_BUDGET // 1024))
            memory_ok = peak_increment <= MEMORY_BUDGET
            report["checks"].append({
                "name": "combined tracemalloc peak increment <= 2 MiB",
                "ok": memory_ok,
                "detail": "peak_increment=%d bytes (%.2f MiB); absolute peak "
                          "%d bytes (%.2f MiB)"
                          % (peak_increment, peak_increment / 1024 / 1024,
                             peak, peak / 1024 / 1024),
            })
            if verbose:
                log(("  [PASS] " if memory_ok else "  [FAIL] ")
                    + "combined tracemalloc peak increment <= 2 MiB"
                    + " - increment=%d KiB (%.2f MiB), peak=%d KiB"
                    % (peak_increment // 1024,
                       peak_increment / 1024 / 1024, peak // 1024))
            report.update({
                "memory_ok": memory_ok,
                "tracemalloc_base_current": base_current,
                "tracemalloc_current": current,
                "tracemalloc_peak": peak,
                "tracemalloc_peak_increment": peak_increment,
                "memory_budget": MEMORY_BUDGET,
            })
            report["ok"] = all(c["ok"] for c in report["checks"])

        log("-" * 72)
        log("DEMO_RESULT " + json.dumps(
            {"ok": report["ok"],
             "results": [r["result"] for r in report["rolls"]],
             "peak_mib": (round(report.get("tracemalloc_peak", 0) / 1024 / 1024, 3)
                          if measure_memory else None),
             "elapsed_s": report["elapsed_seconds"]},
            ensure_ascii=False))
        log("DEMO_STATUS %s" % ("OK" if report["ok"] else "FAILED"))
        return report
    finally:
        server.stop()


def main(argv=None) -> int:
    try:
        report = run_demo(verbose=True, measure_memory=True)
    except Exception as exc:  # noqa: BLE001 - demo must report failure nonzero
        print("DEMO_STATUS ERROR: %r" % exc, file=sys.stderr)
        import traceback
        traceback.print_exc()
        return 2
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
