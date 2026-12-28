# SPDX-License-Identifier: GPL-3.0-or-later
"""Models, bounded local I/O and evidence-independent audit scoring."""

from __future__ import annotations

import dataclasses
import datetime
import os
import selectors
import shutil
import signal
import stat
import subprocess
import time
from collections import Counter

VERSION = "2.0.0"
READ_LIMIT = 1024 * 1024
COMMAND_LIMIT = 4 * 1024 * 1024
COMMAND_TIMEOUT = 15.0


@dataclasses.dataclass
class Finding:
    key: str
    state: str
    message: str
    evidence: object = None
    advice: str = ""
    kind: str = "assertion"


def finding(key, state, message, evidence=None, advice="", kind="assertion"):
    return Finding(key, state, message, evidence, advice, kind)


@dataclasses.dataclass
class ReadResult:
    status: str
    data: bytes | None = None

    @property
    def text(self):
        return self.data.decode("utf-8", errors="replace") if self.data is not None else None


def read_file(path, limit=READ_LIMIT):
    """Read bounded regular files (including proc/sys virtual regular files)."""
    try:
        # Nonblocking open prevents a substituted FIFO from hanging the audit.
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC)
        with os.fdopen(fd, "rb") as stream:
            if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                return ReadResult("not_regular")
            body = stream.read(limit + 1)
        if len(body) > limit:
            return ReadResult("too_large")
        return ReadResult("ok", body)
    except FileNotFoundError:
        return ReadResult("missing")
    except PermissionError:
        return ReadResult("denied")
    except OSError:
        return ReadResult("unavailable")


def read(path, limit=READ_LIMIT):
    return read_file(path, limit).text


@dataclasses.dataclass
class CommandResult:
    status: str
    returncode: int | None = None
    stdout: str = ""
    stderr: str = ""

    @property
    def ok(self):
        return self.status == "ok" and self.returncode == 0


def command(*args, timeout=COMMAND_TIMEOUT, limit=COMMAND_LIMIT):
    """Run a local command with bounded output and a monotonic timeout.

    Both output streams are drained concurrently. Only our own child process
    group is terminated when limits are reached; no shell is invoked.
    """
    executable = shutil.which(args[0])
    if not executable:
        return CommandResult("missing")
    buffers = {"stdout": bytearray(), "stderr": bytearray()}
    process = None
    outcome = "ok"
    try:
        process = subprocess.Popen(
            [executable, *args[1:]], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            stdin=subprocess.DEVNULL, start_new_session=True,
            env={**os.environ, "LC_ALL": "C", "SYSTEMD_COLORS": "0", "SYSTEMD_PAGER": "cat"},
        )
        deadline = time.monotonic() + timeout
        with selectors.DefaultSelector() as selector:
            selector.register(process.stdout, selectors.EVENT_READ, "stdout")
            selector.register(process.stderr, selectors.EVENT_READ, "stderr")
            while selector.get_map():
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    outcome = "timeout"
                    break
                for event, _ in selector.select(remaining):
                    chunk = os.read(event.fd, 65536)
                    if not chunk:
                        selector.unregister(event.fileobj)
                        continue
                    size = sum(len(buffer) for buffer in buffers.values())
                    if size + len(chunk) > limit:
                        outcome = "output_limit"
                        break
                    buffers[event.data].extend(chunk)
                if outcome != "ok":
                    break
        if outcome == "ok":
            try:
                process.wait(timeout=max(0.001, deadline - time.monotonic()))
            except subprocess.TimeoutExpired:
                outcome = "timeout"
    except OSError:
        outcome = "unavailable"
    except BaseException:
        outcome = "interrupted"
        raise
    finally:
        if process is not None:
            if outcome != "ok":
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except (ProcessLookupError, PermissionError):
                    if process.poll() is None:
                        process.kill()
            process.wait()
            process.stdout.close()
            process.stderr.close()
    if outcome != "ok":
        return CommandResult(outcome)
    return CommandResult(
        "ok", process.returncode,
        buffers["stdout"].decode("utf-8", errors="replace").strip(),
        buffers["stderr"].decode("utf-8", errors="replace").strip(),
    )


def command_status(result):
    return result.status if result.status != "ok" else f"exit_{result.returncode}"


def score_findings(findings):
    """Only evaluated assertions contribute to the consistency score."""
    counts = Counter(item.state for item in findings)
    assertions = [item for item in findings if item.kind == "assertion"]
    inventories = [item for item in findings if item.kind == "inventory"]
    evaluated = [item for item in assertions if item.state in ("pass", "warn", "fail")]
    evaluated_score = (
        round(100 * sum({"pass": 1, "warn": .5, "fail": 0}[item.state]
                        for item in evaluated) / len(evaluated), 1) if evaluated else None
    )
    coverage = len(evaluated) / len(assertions) if assertions else None
    inventory_available = sum(item.state == "info" for item in inventories)
    return {
        "score": evaluated_score if coverage == 1 else None,
        "evaluated_score": evaluated_score,
        "score_status": ("not_applicable" if not assertions else
                         "complete" if coverage == 1 else "incomplete"),
        "coverage": coverage,
        "evaluated_assertions": len(evaluated),
        "total_assertions": len(assertions),
        "inventory_coverage": inventory_available / len(inventories) if inventories else None,
        "available_inventories": inventory_available,
        "total_inventories": len(inventories),
        "counts": {state: counts[state] for state in ("pass", "warn", "fail", "unknown", "info")},
    }


def build_report(findings, selected):
    now = datetime.datetime.now(datetime.timezone.utc)
    return {
        "version": VERSION,
        "timestamp": now.isoformat(),
        "host": os.uname().nodename,
        "boot_id": (read("/proc/sys/kernel/random/boot_id", 256) or "").strip() or None,
        "collectors": list(selected),
        **score_findings(findings),
        "findings": [dataclasses.asdict(item) for item in findings],
    }
