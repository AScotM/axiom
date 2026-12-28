# SPDX-License-Identifier: GPL-3.0-or-later
"""Validated atomic snapshots and semantic, evidence-aware comparisons."""

from __future__ import annotations

import hashlib
import hmac
import json
import pathlib
import re
import tempfile
import os

from core import read_file
from collectors import parse_listeners, parse_units

MAX_SNAPSHOT_BYTES = 16 * 1024 * 1024
STATES = {"pass", "warn", "fail", "unknown", "info"}
INVENTORY_KEYS = {"networking.visibility", "persistence.services",
                  "configuration.hashes", "packages.inventory"}


def digest(report):
    """Preserve the version-1 canonical digest format."""
    return hashlib.sha256(json.dumps(report, sort_keys=True, separators=(",", ":"),
                                     allow_nan=False).encode()).hexdigest()


def validate_report(report, schema):
    if not isinstance(report, dict):
        raise ValueError("snapshot report must be an object")
    if not isinstance(report.get("host"), str) or not report["host"]:
        raise ValueError("snapshot host is missing")
    if not isinstance(report.get("findings"), list):
        raise ValueError("snapshot findings must be an array")
    seen = set()
    for item in report["findings"]:
        if not isinstance(item, dict):
            raise ValueError("finding must be an object")
        key = item.get("key")
        if not isinstance(key, str) or not key or key in seen:
            raise ValueError("missing or duplicate finding key")
        seen.add(key)
        state = item.get("state")
        if not isinstance(state, str) or state not in STATES:
            raise ValueError(f"invalid state in finding {key}")
        if schema == 2:
            kind = item.get("kind")
            if kind not in ("assertion", "inventory") or (
                    kind == "assertion" and state == "info") or (
                    kind == "inventory" and state not in ("info", "unknown")):
                raise ValueError(f"invalid finding kind/state for {key}")
        for field in ("message", "advice"):
            if field in item and not isinstance(item[field], str):
                raise ValueError(f"invalid {field} in finding {key}")
    if schema == 2:
        if report.get("version") != "2.0.0":
            raise ValueError("unsupported schema-2 report version")
        if not isinstance(report.get("timestamp"), str) or not report["timestamp"]:
            raise ValueError("missing report timestamp")
        collectors = report.get("collectors")
        if not isinstance(collectors, list) or not all(isinstance(name, str) for name in collectors):
            raise ValueError("invalid collector list")
    return report


def save(path, report):
    validate_report(report, 2)
    target = pathlib.Path(path)
    temporary = None
    envelope = {"schema": 2, "digest": digest(report), "report": report}
    payload = (json.dumps(envelope, indent=2, allow_nan=False) + "\n").encode()
    if len(payload) > MAX_SNAPSHOT_BYTES:
        raise ValueError("snapshot exceeds the 16 MiB limit")
    try:
        with tempfile.NamedTemporaryFile(mode="wb", dir=target.parent,
                                         prefix=f".{target.name}.", delete=False) as stream:
            temporary = pathlib.Path(stream.name)
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, target)
        temporary = None
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def load(path):
    def unique_keys(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError(f"duplicate JSON key: {key}")
            result[key] = value
        return result

    def reject_constant(value):
        raise ValueError(f"invalid JSON number: {value}")

    result = read_file(path, MAX_SNAPSHOT_BYTES)
    if result.status != "ok":
        raise ValueError(f"snapshot could not be read: {result.status}")
    try:
        envelope = json.loads(result.data.decode("utf-8"), object_pairs_hook=unique_keys,
                              parse_constant=reject_constant)
        if not isinstance(envelope, dict):
            raise ValueError("snapshot envelope must be an object")
        schema = envelope.get("schema")
        if type(schema) is not int or schema not in (1, 2):
            raise ValueError("unsupported snapshot schema")
        report = validate_report(envelope.get("report"), schema)
        stored = envelope.get("digest")
        if not isinstance(stored, str) or not hmac.compare_digest(stored, digest(report)):
            raise ValueError("invalid snapshot fingerprint")
        return report
    except (UnicodeError, RecursionError, OverflowError, TypeError) as exc:
        raise ValueError(f"invalid snapshot: {exc}") from exc


def obj(value):
    return value if isinstance(value, dict) else {}


def strings(value):
    if isinstance(value, list) and all(isinstance(item, str) for item in value):
        return sorted(set(value))
    return None


def known_text(value):
    return value if isinstance(value, str) and value else None


def kind(item):
    return item.get("kind", "inventory" if item["key"] in INVENTORY_KEYS else "assertion")


def evaluated(item):
    return item["state"] in ("pass", "warn", "fail", "info")


def unit_evidence(item, legacy_lines=False):
    evidence = item.get("evidence")
    if isinstance(evidence, list):
        if not all(isinstance(line, str) for line in evidence):
            return None
        if legacy_lines:
            units, invalid = parse_units("\n".join(evidence), True)
            return units if not invalid else None
        return strings(evidence) if evaluated(item) else None
    evidence = obj(evidence)
    return strings(evidence.get("units")) if evidence.get("invalid_rows", 0) == 0 and evaluated(item) else None


def listener_evidence(item):
    evidence = obj(item.get("evidence"))
    raw = evidence.get("listeners")
    if not isinstance(raw, list) or evidence.get("invalid_rows", 0):
        return None
    if all(isinstance(row, str) for row in raw):
        parsed, invalid = parse_listeners("\n".join(raw))
        return parsed if not invalid else None
    values = set()
    for row in raw:
        if not isinstance(row, dict) or not isinstance(row.get("transport"), str) or not isinstance(row.get("local"), str):
            return None
        values.add((row["transport"], row["local"]))
    return [{"transport": transport, "local": local} for transport, local in sorted(values)]


def deleted_evidence(item):
    evidence = obj(item.get("evidence"))
    if not evidence.get("complete") or evidence.get("affected_truncated"):
        return None
    rows = evidence.get("affected")
    if not isinstance(rows, list):
        return None
    paths = set()
    for row in rows:
        if not isinstance(row, dict) or row.get("paths_truncated") or strings(row.get("paths")) is None:
            return None
        paths.update(row["paths"])
    return sorted(paths)


def hash_evidence(item):
    evidence = obj(item.get("evidence"))
    if isinstance(evidence.get("files"), dict):
        files = evidence["files"]
        return {key: obj(value) for key, value in files.items() if isinstance(key, str)}
    # Version 1 had no distinction between absent and unreadable.
    return {path: {"status": "ok" if isinstance(value, str) else "unknown", "sha256": value}
            for path, value in evidence.items()}


def known_hash(record):
    value = record.get("sha256")
    return value if record.get("status") == "ok" and isinstance(value, str) and re.fullmatch(r"[a-fA-F0-9]{64}", value) else None


def memory_limits(item):
    result = {}
    evidence = obj(item.get("evidence"))
    for entry in evidence.get("ancestors", []) if isinstance(evidence.get("ancestors"), list) else []:
        if not isinstance(entry, dict) or not isinstance(entry.get("cgroup"), str):
            continue
        if entry.get("status") == "unlimited":
            result[entry["cgroup"]] = "max"
        elif entry.get("status") == "limited" and type(entry.get("limit")) is int and entry["limit"] >= 0:
            result[entry["cgroup"]] = entry["limit"]
    return result


def compare(old, new):
    """Compare only shared findings and meaningful, available evidence.

    State/coverage transitions are kept distinct. Missing checks due to a
    changed collector selection are noted, never declared fixed/removed.
    """
    if old["host"] != new["host"]:
        raise ValueError("snapshot host differs")
    before = {item["key"]: item for item in old["findings"]}
    after = {item["key"]: item for item in new["findings"]}
    changes = []

    def add(key, field, previous, current, category="evidence"):
        if previous is not None and current is not None and previous != current:
            changes.append({"key": key, "field": field, "change": category,
                            "old": previous, "new": current})

    for key in sorted(before.keys() & after.keys()):
        previous, current = before[key], after[key]
        old_state, new_state = previous["state"], current["state"]
        if old_state != new_state or kind(previous) != kind(current):
            transition = ("state" if kind(previous) == kind(current) == "assertion" and
                          old_state in ("pass", "warn", "fail") and new_state in ("pass", "warn", "fail")
                          else "coverage")
            changes.append({"key": key, "field": "state", "change": transition,
                            "old": old_state, "new": new_state})
        a, b = obj(previous.get("evidence")), obj(current.get("evidence"))
        if key == "kernel.inventory":
            old_running = previous.get("evidence") if isinstance(previous.get("evidence"), str) else a.get("running")
            add(key, "running", known_text(old_running), known_text(b.get("running")))
            for field in ("installed", "providers"):
                add(key, field, strings(a.get(field)), strings(b.get(field)))
        elif key == "systemd.failed":
            add(key, "units", unit_evidence(previous), unit_evidence(current))
        elif key == "processes.deleted":
            add(key, "deleted_paths", deleted_evidence(previous), deleted_evidence(current))
        elif key == "storage.mounts":
            for field in ("required", "missing"):
                old_value = (strings(previous.get("evidence")) if field == "missing" and
                             isinstance(previous.get("evidence"), list) else strings(a.get(field)))
                if evaluated(previous) and evaluated(current):
                    add(key, field, old_value, strings(b.get(field)))
        elif key == "security.selinux":
            valid = {"enforcing", "permissive", "disabled"}
            for field in ("runtime", "configured"):
                av, bv = a.get(field), b.get(field)
                if isinstance(av, str) and isinstance(bv, str) and av in valid and bv in valid:
                    add(key, field, av, bv)
        elif key == "networking.visibility":
            add(key, "listeners", listener_evidence(previous), listener_evidence(current))
            for field in ("firewalld",):
                add(key, field, known_text(a.get(field)), known_text(b.get(field)))
        elif key == "persistence.services":
            add(key, "units", unit_evidence(previous, True), unit_evidence(current, True))
        elif key == "packages.inventory":
            if a.get("manager") == b.get("manager") and a.get("manager") in ("rpm", "deb"):
                if type(a.get("count")) is int and type(b.get("count")) is int:
                    add(key, "count", a["count"], b["count"])
                add(key, "fingerprint", known_text(a.get("fingerprint")), known_text(b.get("fingerprint")))
            elif a.get("manager") is None and b.get("manager") == "rpm":
                if type(a.get("count")) is int and type(b.get("count")) is int:
                    add(key, "count", a["count"], b["count"])
        elif key == "packages.audit":
            if evaluated(previous) and evaluated(current):
                add(key, "output", strings(a.get("output")), strings(b.get("output")))
        elif key == "resources.memory":
            old_limits, new_limits = memory_limits(previous), memory_limits(current)
            for path in sorted(old_limits.keys() & new_limits.keys()):
                add(key, "memory.max:" + path, old_limits[path], new_limits[path])
        elif key == "configuration.hashes":
            old_files, new_files = hash_evidence(previous), hash_evidence(current)
            for path in sorted(old_files.keys() & new_files.keys()):
                av, bv = old_files[path], new_files[path]
                ah, bh = known_hash(av), known_hash(bv)
                if ah and bh:
                    add(key, path, ah, bh)
                elif ah and bv.get("status") == "missing":
                    add(key, path, ah, "missing")
                elif bh and av.get("status") == "missing":
                    add(key, path, "missing", bh)
    drift = sum(item["change"] in ("state", "evidence") for item in changes)
    previous_boot, current_boot = old.get("boot_id"), new.get("boot_id")
    return {
        "changes": changes,
        "comparison": {
            "baseline_timestamp": old.get("timestamp"),
            "current_timestamp": new.get("timestamp"),
            "same_boot": previous_boot == current_boot if previous_boot and current_boot else None,
            "shared_findings": len(before.keys() & after.keys()),
            "baseline_only": sorted(before.keys() - after.keys()),
            "current_only": sorted(after.keys() - before.keys()),
            "drift_count": drift,
            "coverage_changes": len(changes) - drift,
            "legacy_baseline": old.get("version") != "2.0.0",
            "scope": "Shared findings and supported known evidence; volatile counters excluded.",
        },
    }
