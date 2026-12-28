#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Axiom: read-only Linux system consistency auditor."""

from __future__ import annotations

import argparse
import json
import math
import os
import pathlib
import signal
import sys
import time
import unicodedata
import unittest

from collectors import COLLECTORS, collect
from core import VERSION
from snapshots import compare, load, save


class StopRequested(Exception):
    def __init__(self, signum):
        self.signum = signum


def signal_handler(signum, _frame):
    raise StopRequested(signum)


def terminal_text(value):
    return "".join(char if not unicodedata.category(char).startswith("C") else "?"
                   for char in str(value))


def percentage(value):
    return "n/a" if value is None else f"{100 * value:.1f}%"


def render(report, explain=False):
    print("\nA X I O M  |  Linux System Consistency Auditor")
    print("=" * 72)
    print(f"Version {report['version']}  |  Host: {terminal_text(report['host'])}")
    print(f"Timestamp: {report['timestamp']}")
    if report["score"] is not None:
        print(f"Consistency score: {report['score']:.1f} / 100 (complete assertion coverage)")
    elif report["evaluated_score"] is not None:
        print(f"Consistency score: NOT ISSUED (incomplete coverage)")
        print(f"Evaluated assertions only: {report['evaluated_score']:.1f} / 100")
    else:
        print("Consistency score: NOT ISSUED (no evaluated assertions)")
    print(f"Assertion coverage: {report['evaluated_assertions']}/{report['total_assertions']} "
          f"({percentage(report['coverage'])})")
    print(f"Inventory availability: {report['available_inventories']}/{report['total_inventories']} "
          f"({percentage(report['inventory_coverage'])})")
    counts = report["counts"]
    print("Findings: " + " | ".join(f"{key}={counts[key]}" for key in ("pass", "warn", "fail", "unknown", "info")))
    print("-" * 72)
    for item in report["findings"]:
        print(f"[{item['state'].upper():7}] {terminal_text(item['key']):25} {terminal_text(item['message'])}")
        if explain:
            print("  Evidence:", json.dumps(item["evidence"], ensure_ascii=True, allow_nan=False))
            if item["advice"]:
                print("  Advice:", terminal_text(item["advice"]))
    if "comparison" in report:
        comparison = report["comparison"]
        print("\nBASELINE COMPARISON")
        print(f"Shared findings: {comparison['shared_findings']} | "
              f"Drift: {comparison['drift_count']} | Coverage transitions: {comparison['coverage_changes']}")
        if comparison["legacy_baseline"]:
            print("Legacy baseline: only comparable evidence is evaluated.")
        if comparison["baseline_only"] or comparison["current_only"]:
            print("Unshared findings (scope differs):",
                  json.dumps({"baseline_only": comparison["baseline_only"],
                              "current_only": comparison["current_only"]}, ensure_ascii=True))
        for change in report["changes"]:
            label = "COVERAGE" if change["change"] == "coverage" else "DRIFT"
            print(f"{label}: {terminal_text(change['key'])}/{terminal_text(change['field'])}: "
                  f"{json.dumps(change['old'], ensure_ascii=True)} -> "
                  f"{json.dumps(change['new'], ensure_ascii=True)}")
        if not report["changes"]:
            print("No changes detected in comparable evidence.")
    if "audit" in report:
        audit = report["audit"]
        print(f"\nAudit policy: {'PASS' if audit['passed'] else 'NOT PASSED'} | "
              f"minimum assertion coverage: {audit['minimum_coverage_percent']:g}%")
    print("Read-only assessment; not a security certification.", flush=True)


def bounded_float(value):
    try:
        number = float(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("expected a finite number") from exc
    if not math.isfinite(number):
        raise argparse.ArgumentTypeError("expected a finite number")
    return number


def parser():
    cli = argparse.ArgumentParser(prog="axiom", description=__doc__)
    cli.add_argument("--version", action="version", version=VERSION)
    cli.add_argument("--only", nargs="+", choices=COLLECTORS, help="run selected collectors")
    cli.add_argument("--dashboard", action="store_true", help="terminal dashboard (the default)")
    cli.add_argument("--audit", action="store_true",
                     help="fail on assertion warnings/failures or insufficient assertion coverage")
    cli.add_argument("--min-coverage", type=bounded_float, metavar="PERCENT",
                     help="required assertion coverage (0-100; default 100 with --audit)")
    cli.add_argument("--explain", action="store_true", help="include evidence and advice in terminal output")
    cli.add_argument("--snapshot", type=pathlib.Path, help="atomically save the current report")
    cli.add_argument("--compare", type=pathlib.Path, help="compare against a saved baseline")
    cli.add_argument("--fail-on-drift", action="store_true",
                     help="return 1 if known state or evidence drift is detected")
    cli.add_argument("--watch", action="store_true", help="repeat collection after each interval")
    cli.add_argument("--interval", type=bounded_float, default=10, help="watch delay in seconds")
    cli.add_argument("--count", type=int, default=0, help="watch cycles (0: unlimited)")
    cli.add_argument("--format", choices=("text", "json"), default="text")
    cli.add_argument("--self-test", action="store_true", help="run the bundled regression tests")
    return cli


def audit_policy(report, audit, minimum):
    threshold = minimum if minimum is not None else (100 if audit else 0)
    coverage = report["coverage"]
    met = threshold == 0 or (coverage is not None and coverage * 100 + 1e-9 >= threshold)
    failed = bool(report["counts"]["warn"] or report["counts"]["fail"]) if audit else False
    return {"minimum_coverage_percent": threshold, "coverage_met": met,
            "warnings_or_failures": failed, "passed": met and not failed}


def main(argv=None):
    cli = parser()
    args = cli.parse_args(argv)
    if args.self_test:
        suite = unittest.defaultTestLoader.discover(str(pathlib.Path(__file__).resolve().parent),
                                                     pattern="test_axiom.py")
        return 0 if unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful() else 1
    if not 0 < args.interval <= 86400 or args.count < 0:
        cli.error("invalid interval or count")
    if args.count and not args.watch:
        cli.error("--count requires --watch")
    if args.min_coverage is not None and not 0 <= args.min_coverage <= 100:
        cli.error("--min-coverage must be between 0 and 100")
    if args.fail_on_drift and not args.compare:
        cli.error("--fail-on-drift requires --compare")
    try:
        if args.snapshot and args.compare and args.snapshot.resolve() == args.compare.resolve():
            cli.error("--snapshot must not overwrite the baseline supplied to --compare")
        baseline = load(args.compare) if args.compare else None
        if baseline is not None and baseline["host"] != os.uname().nodename:
            raise ValueError("snapshot host differs")
        names = args.only or list(COLLECTORS)
        cycle = 0
        unsuccessful = False
        while True:
            report = collect(names)
            if baseline is not None:
                report.update(compare(baseline, report))
            if args.audit or args.min_coverage is not None:
                report["audit"] = audit_policy(report, args.audit, args.min_coverage)
                unsuccessful |= not report["audit"]["passed"]
            if args.fail_on_drift and report["comparison"]["drift_count"]:
                unsuccessful = True
            if args.snapshot:
                save(args.snapshot, report)
            if args.format == "json":
                print(json.dumps(report, indent=None if args.watch else 2, allow_nan=False), flush=True)
            else:
                render(report, args.explain)
            cycle += 1
            if not args.watch or (args.count and cycle >= args.count):
                break
            time.sleep(args.interval)
        return 1 if unsuccessful else 0
    except StopRequested as exc:
        return 128 + exc.signum
    except KeyboardInterrupt:
        return 130
    except BrokenPipeError:
        try:
            fd = os.open(os.devnull, os.O_WRONLY)
            try:
                os.dup2(fd, sys.stdout.fileno())
            finally:
                os.close(fd)
        except OSError:
            pass
        return 141
    except (OSError, ValueError, RuntimeError, RecursionError, OverflowError) as exc:
        print(f"axiom: {terminal_text(exc)}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    signal.signal(signal.SIGINT, signal_handler)
    signal.signal(signal.SIGTERM, signal_handler)
    raise SystemExit(main())
