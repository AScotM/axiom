# SPDX-License-Identifier: GPL-3.0-or-later
"""Deterministic tests for collectors, audit policy and snapshots."""
import copy
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import collectors as c
from core import CommandResult, build_report, command, finding, read_file, score_findings
from main import audit_policy
import snapshots as s


def report(*findings):
    return build_report(list(findings), ["test"])


def changes(old, new):
    return s.compare(old, new)


class ScoringTests(unittest.TestCase):
    def test_complete_score(self):
        score = score_findings([finding("a", "pass", ""), finding("b", "warn", ""),
                                finding("c", "fail", "")])
        self.assertEqual(score["score"], 50)
        self.assertEqual(score["coverage"], 1)

    def test_partial_score_not_issued(self):
        score = score_findings([finding("a", "pass", ""), finding("b", "unknown", ""),
                                finding("c", "info", "", kind="inventory")])
        self.assertIsNone(score["score"])
        self.assertEqual(score["evaluated_score"], 100)
        self.assertEqual(score["coverage"], .5)
        self.assertEqual(score["inventory_coverage"], 1)
        self.assertFalse(audit_policy(score, True, None)["passed"])
        self.assertTrue(audit_policy(score, True, 50)["passed"])

    def test_inventory_only(self):
        score = score_findings([finding("a", "info", "", kind="inventory"),
                                finding("b", "unknown", "", kind="inventory")])
        self.assertIsNone(score["score"])
        self.assertIsNone(score["coverage"])
        self.assertEqual(score["inventory_coverage"], .5)

    def test_warnings_fail_audit(self):
        score = score_findings([finding("a", "warn", "")])
        self.assertFalse(audit_policy(score, True, 0)["passed"])
        self.assertTrue(audit_policy(score, False, 100)["passed"])

    def test_duplicate_collectors(self):
        with patch.dict(c.COLLECTORS, {"example": lambda: [finding("a", "pass", "")]}):
            got = c.collect(["example", "example"])
        self.assertEqual(got["collectors"], ["example"])
        self.assertEqual(len(got["findings"]), 1)


class IOTests(unittest.TestCase):
    def test_bounded_file(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "data"
            path.write_bytes(b"abc")
            self.assertEqual(read_file(path, 3).data, b"abc")
            self.assertEqual(read_file(path, 2).status, "too_large")
            self.assertEqual(read_file(path.parent / "missing").status, "missing")
            fifo = path.parent / "fifo"
            os.mkfifo(fifo)
            self.assertEqual(read_file(fifo).status, "not_regular")

    def test_command_streams(self):
        result = command(sys.executable, "-c", "import sys; print('ok'); print('err', file=sys.stderr)")
        self.assertTrue(result.ok)
        self.assertEqual((result.stdout, result.stderr), ("ok", "err"))

    def test_command_timeout(self):
        self.assertEqual(command(sys.executable, "-c", "import time; time.sleep(2)",
                                 timeout=.1).status, "timeout")

    def test_command_output_limit(self):
        self.assertEqual(command(sys.executable, "-c", "print('x'*2000)",
                                 limit=128).status, "output_limit")

    def test_missing_command(self):
        self.assertEqual(command("/does-not-exist/axiom-example").status, "missing")


class CollectorTests(unittest.TestCase):
    def test_rpm_kernel_names(self):
        self.assertEqual(c.rpm_kernel_versions("kernel-core\t6.0.x86_64\n"
                                               "kernel-uek\t6.1.x86_64\n"
                                               "kernel-devel\t7.0.x86_64\n"),
                         ["6.0.x86_64", "6.1.x86_64"])

    def test_rpm_capability(self):
        with patch.object(c, "package_manager", return_value="rpm"), patch.object(
                c, "command", return_value=CommandResult("ok", 0, "kernel-uek-6.1")) as run:
            result = c.kernel()[0]
        self.assertEqual(result.state, "pass")
        self.assertEqual(result.evidence["providers"], ["kernel-uek-6.1"])
        self.assertIn(os.uname().release, run.call_args.args[-1])

    def test_debian_kernel_names(self):
        self.assertEqual(c.deb_kernel_versions("ii \tlinux-image-6.1-amd64\n"
                                               "rc \tlinux-image-6.0-amd64\n"
                                               "ii \tlinux-image-amd64\n"
                                               "ii \tlinux-image-unsigned-7.1-generic:amd64"),
                         ["6.1-amd64", "7.1-generic"])

    def test_systemd_normalization(self):
        with patch.object(c, "command", return_value=CommandResult("ok", 0,
                                    "● abc.service loaded failed failed ABC\nxyz.mount loaded failed failed XYZ")):
            result = c.systemd()[0]
        self.assertEqual(result.state, "warn")
        self.assertEqual(result.evidence["units"], ["abc.service", "xyz.mount"])

    def test_fstab(self):
        required, skipped, invalid = c.parse_fstab(
            r"UUID=x /space\040dir ext4 defaults 0 0" + "\n"
            "none none swap defaults 0 0\nserver:/x /net nfs _netdev 0 0\n"
            "UUID=y /optional ext4 nofail 0 0\ninvalid\n")
        self.assertEqual((required, skipped, invalid), (["/space dir"], 3, 1))

    def test_mountinfo(self):
        rows, invalid = c.parse_mountinfo(r"21 20 0:1 / /space\040dir rw - ext4 /dev/x rw")
        self.assertEqual(invalid, 0)
        self.assertEqual(rows[0]["target"], "/space dir")

    def test_selinux_incomplete(self):
        with patch.object(c, "read", return_value=None), patch.object(
                c, "command", return_value=CommandResult("ok", 0, "Enforcing")):
            self.assertEqual(c.security()[0].state, "unknown")

    def test_selinux_disagreement(self):
        with patch.object(c, "read", side_effect=["1\n", "SELINUX=permissive\n"]):
            self.assertEqual(c.security()[0].state, "warn")

    def test_listener_queues_ignored(self):
        a = c.parse_listeners("tcp LISTEN 0 128 127.0.0.1:8080 0.0.0.0:*")
        b = c.parse_listeners("tcp LISTEN 5 64 127.0.0.1:8080 0.0.0.0:*")
        self.assertEqual(a, b)
        self.assertEqual(a[1], 0)
        self.assertEqual(a[0][0]["local"], "127.0.0.1:8080")

    def test_deleted_mappings(self):
        with tempfile.TemporaryDirectory() as directory:
            group = Path(directory) / "123"
            group.mkdir()
            (group / "maps").write_text("1-2 r-xp 0 00:01 123 /lib/test lib.so (deleted)\n"
                                        "3-4 r-xp 0 00:01 124 /memfd:example (deleted)\n"
                                        "5-6 r-xp 0 00:01 125 /SYSV123 (deleted)\n")
            result = c.processes(Path(directory))[0]
        self.assertEqual(result.state, "warn")
        self.assertTrue(result.evidence["complete"])
        self.assertEqual(result.evidence["affected"][0]["paths"], ["/lib/test lib.so"])

    def test_package_fingerprint_order(self):
        self.assertEqual(c.inventory_fingerprint(["a", "b"]), c.inventory_fingerprint(["b", "a"]))
        self.assertNotEqual(c.inventory_fingerprint(["a"]), c.inventory_fingerprint(["b"]))

    def test_cgroup_ancestor_warning(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            parent = root / "slice"
            child = parent / "demo"
            child.mkdir(parents=True)
            for path, current, limit in [(parent, "950", "1000"), (child, "20", "max")]:
                (path / "memory.current").write_text(current)
                (path / "memory.max").write_text(limit)
            mounts = f"21 20 0:1 / {root} rw - cgroup2 cgroup rw"
            result = c.memory_check("0::/slice/demo", mounts)
        self.assertEqual(result.state, "warn")
        self.assertEqual(result.evidence["high_usage_ancestors"], ["/slice"])
        self.assertTrue(result.evidence["complete"])

    def test_cgroup_hidden_ancestors(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "memory.current").write_text("100")
            (root / "memory.max").write_text("1000")
            mounts = f"21 20 0:1 /slice {root} rw - cgroup2 cgroup rw"
            self.assertEqual(c.memory_check("0::/slice", mounts).state, "unknown")

    def test_cgroup_root_exempt(self):
        with tempfile.TemporaryDirectory() as directory:
            mounts = f"21 20 0:1 / {directory} rw - cgroup2 cgroup rw"
            self.assertEqual(c.memory_check("0::/", mounts).state, "pass")


class SnapshotTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "baseline.json"
        self.report = report(finding("systemd.failed", "pass", "", {"units": []}))

    def test_roundtrip(self):
        s.save(self.path, self.report)
        self.assertEqual(s.load(self.path), self.report)
        self.assertEqual(stat.S_IMODE(self.path.stat().st_mode), 0o600)

    def test_legacy_baseline(self):
        legacy = {"version": "1.0.0", "host": self.report["host"],
                  "findings": [{"key": "systemd.failed", "state": "warn", "message": "",
                                "evidence": ["old.service"]}]}
        self.path.write_text(json.dumps({"schema": 1, "digest": s.digest(legacy), "report": legacy}))
        result = changes(s.load(self.path), self.report)
        self.assertTrue(result["comparison"]["legacy_baseline"])
        self.assertEqual(result["comparison"]["drift_count"], 2)

    def test_malformed_snapshot(self):
        for body in ("[]", '{"schema":2,"schema":1}', '{"schema":99}', '{"schema":true}', "null", "{"):
            with self.subTest(body=body):
                self.path.write_text(body)
                with self.assertRaises(ValueError):
                    s.load(self.path)

    def test_duplicate_finding_keys(self):
        duplicate = copy.deepcopy(self.report)
        duplicate["findings"] *= 2
        self.path.write_text(json.dumps({"schema": 2, "report": duplicate, "digest": s.digest(duplicate)}))
        with self.assertRaisesRegex(ValueError, "duplicate finding"):
            s.load(self.path)

    def test_digest_mismatch(self):
        s.save(self.path, self.report)
        envelope = json.loads(self.path.read_text())
        envelope["report"]["host"] = "modified"
        self.path.write_text(json.dumps(envelope))
        with self.assertRaisesRegex(ValueError, "fingerprint"):
            s.load(self.path)

    def test_state_unchanged_unit_drift(self):
        old = report(finding("systemd.failed", "warn", "", {"units": ["a.service"]}))
        new = report(finding("systemd.failed", "warn", "", {"units": ["b.service"]}))
        result = changes(old, new)
        self.assertEqual(result["comparison"]["drift_count"], 1)
        self.assertEqual(result["changes"][0]["field"], "units")

    def test_availability_is_not_drift(self):
        unknown = report(finding("systemd.failed", "unknown", ""))
        result = changes(self.report, unknown)
        self.assertEqual(result["comparison"]["drift_count"], 0)
        self.assertEqual(result["comparison"]["coverage_changes"], 1)

    def test_scope_and_host(self):
        empty = report()
        result = changes(self.report, empty)
        self.assertEqual(result["comparison"]["baseline_only"], ["systemd.failed"])
        self.assertEqual(result["comparison"]["drift_count"], 0)
        empty["host"] = "different-host"
        with self.assertRaises(ValueError):
            changes(self.report, empty)

    def test_hash_missing_vs_denied(self):
        old = report(finding("configuration.hashes", "info", "", {
            "files": {"/etc/x": {"status": "ok", "sha256": "a" * 64}}}, kind="inventory"))
        for status, expected in (("missing", 1), ("denied", 0)):
            new = report(finding("configuration.hashes", "info" if status == "missing" else "unknown", "",
                                 {"files": {"/etc/x": {"status": status}}}, kind="inventory"))
            self.assertEqual(changes(old, new)["comparison"]["drift_count"], expected)

    def test_memory_usage_ignored_limits_compared(self):
        def memory(current, limit):
            return report(finding("resources.memory", "pass", "", {"ancestors": [
                {"cgroup": "/test", "status": "limited", "current": current, "limit": limit}]}))
        self.assertEqual(changes(memory(1, 100), memory(2, 100))["comparison"]["drift_count"], 0)
        self.assertEqual(changes(memory(1, 100), memory(1, 200))["comparison"]["drift_count"], 1)

    def test_package_replacement_same_count(self):
        def packages(value):
            return report(finding("packages.inventory", "info", "", {"manager": "rpm", "count": 10,
                                  "fingerprint": value}, kind="inventory"))
        self.assertEqual(changes(packages("a"), packages("b"))["comparison"]["drift_count"], 1)


class CLITests(unittest.TestCase):
    def run_cli(self, *args):
        return subprocess.run([sys.executable, str(Path(__file__).with_name("main.py")), *args],
                              capture_output=True, text=True, timeout=15)

    def test_watch_json_lines(self):
        result = self.run_cli("--only", "configuration", "--watch", "--interval", ".01",
                              "--count", "2", "--format", "json")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(len([json.loads(line) for line in result.stdout.splitlines()]), 2)

    def test_audit_no_assertions(self):
        args = ("--only", "configuration", "--audit", "--format", "json")
        self.assertEqual(self.run_cli(*args).returncode, 1)
        self.assertEqual(self.run_cli(*args, "--min-coverage", "0").returncode, 0)

    def test_drift_exit_policy(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "baseline.json"
            initial = self.run_cli("--only", "configuration", "--snapshot", str(path),
                                   "--format", "json")
            self.assertEqual(initial.returncode, 0, initial.stderr)
            baseline = s.load(path)
            record = baseline["findings"][0]["evidence"]["files"]["/etc/fstab"]
            if record["status"] not in ("ok", "missing"):
                self.skipTest("fstab is not visible in this environment")
            record["status"] = "ok"
            record["sha256"] = "0" * 64
            s.save(path, baseline)
            result = self.run_cli("--only", "configuration", "--compare", str(path),
                                  "--fail-on-drift", "--format", "json")
            self.assertEqual(result.returncode, 1, result.stderr)
            self.assertGreater(json.loads(result.stdout)["comparison"]["drift_count"], 0)

    def test_baseline_overwrite_guard(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "baseline.json"
            result = self.run_cli("--compare", str(path), "--snapshot", str(path))
            self.assertEqual(result.returncode, 2)
            self.assertIn("must not overwrite", result.stderr)

    def test_malformed_cli_baseline(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "bad.json"
            path.write_text("[]")
            result = self.run_cli("--compare", str(path))
        self.assertEqual(result.returncode, 2)
        self.assertNotIn("Traceback", result.stderr)


if __name__ == "__main__":
    unittest.main()
