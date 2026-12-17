#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Compare independent issuance evidence and restore offline into a new test directory."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import unittest

import files


class Reconciliation(files.Files):
    def local(self, *args, ok=True):
        p = subprocess.run([files.options.bin, "--json", *args], capture_output=True,
                           timeout=files.TIMEOUT)
        if not ok:
            self.assertNotEqual(p.returncode, 0)
            return
        self.assertEqual(p.returncode, 0, p.stderr)
        return json.loads(p.stdout)

    def setUp(self):
        super().setUp()
        self.original = self.root / "origin"
        self.data = self.root / "data"
        self.backup = self.root / "backup"
        self.evidence = self.root / "issuance.json"
        self.cli("repo", "create", files.REPO)
        self.publish_one(0, "first", b"initial")
        self.cli("bundle", "create", "initial", "--pin", files.REPO + "@1")
        self.promote(0, "initial")
        self.local("backup", "--data-dir", self.data, "--output", self.backup)
        self.before = self.inventory()

    def inventory(self):
        return {str(p.relative_to(self.backup)): sha256(p.read_bytes()).hexdigest()
                for p in self.backup.rglob("*") if p.is_file()}

    def promote(self, base, bundle):
        return self.cli("channel", "promote", "stable", "--expected-generation", str(base),
                        "--bundle", bundle)

    def publish_one(self, base, key, payload):
        path = self.root / "payload"
        path.write_bytes(payload)
        return self.cli("file", "publish", files.REPO, "--expected-version", str(base),
                        "--request-id", key, "--put", f"record={path}")

    def capture(self):
        self.stop(self.process)
        self.data.rename(self.original)
        args = ["recovery", "evidence", "--input", self.backup, "--data-dir", self.original,
                "--output", self.evidence]
        self.local(*args)
        self.local(*args, ok=False)
        return self.local("recovery", "reconcile", "--input", self.backup, "--evidence", self.evidence)

    def apply(self, digest, ok=True):
        return self.local("restore", "--input", self.backup, "--data-dir", self.data,
                          "--evidence", self.evidence, "--apply", digest, ok=ok)

    def test_bound_versions_and_channels(self):
        self.publish_one(1, "second", b"second")
        self.publish_one(2, "third", b"third")
        self.cli("branch", "create", files.REPO, "topic", "--version", "3")
        path = self.root / "side"
        path.write_bytes(b"side branch")
        self.cli("file", "publish", files.REPO, "--branch", "topic", "--request-id", "branch",
                 "--expected-version", "3", "--put", f"record={path}")
        self.cli("bundle", "create", "later", "--pin", files.REPO + "@3")
        self.promote(1, "later")
        report = self.capture()
        self.assertTrue(report["can_restore"])
        limits = {item["kind"]: item for item in report["review"]["limits"]}
        self.assertEqual(limits["repository"]["next"], 5)
        self.assertEqual(limits["channel"]["next"], 3)
        self.apply("0" * 64, ok=False)
        self.assertFalse(self.data.exists())
        self.apply(report["digest"])
        self.assertEqual(self.inventory(), self.before)
        self.assertEqual(json.loads((self.data / "reconciliation.json").read_text())["digest"],
                         report["digest"])
        self.start()
        self.check_snapshot(1, {"record": b"initial"})
        self.assertEqual(self.publish_one(1, "restored", b"restored")["version"], 5)
        self.restart()
        self.check_snapshot(5, {"record": b"restored"})
        self.check_snapshot(1, {"record": b"initial"})
        for version in (2, 3, 4):
            self.download("record", version, expected_status=404)
            self.assertEqual(self.request("GET", files.BASE + f"/files?version={version}")[0], 404)
        self.assertEqual(self.cli("version", "rollback", files.REPO, "--expected-version", "5",
                                  "--to-version", "3", "--request-id", "missing", status=4)["status"], 404)
        self.cli("bundle", "create", "resumed", "--pin", files.REPO + "@5")
        resumed = self.promote(1, "resumed")
        self.assertEqual(resumed["generation"], 3)
        self.assertEqual(self.promote(1, "resumed"), resumed)
        self.assertEqual(self.cli("channel", "show", "stable", "--generation", "2",
                                  status=4)["status"], 404)
        self.assertEqual(self.publish_one(5, "next", b"new publication")["version"], 6)
        # The bounded catalog can itself be backed up and checked without
        # synthesizing old files for the intervening missing versions.
        fresh = self.root / "fresh"
        self.local("backup", "--data-dir", self.data, "--output", fresh)
        self.local("verify-backup", "--input", fresh)
        self.local("recovery", "extract", "--input", fresh, "--version", "2", "--repo",
                   files.REPO, "--output", self.root / "missing", "--plan", ok=False)
        self.assertEqual(self.inventory(), self.before)

    def test_bound_unknown_name_and_changed_evidence(self):
        self.cli("repo", "create", "new-after-backup")
        report = self.capture()
        self.assertFalse(report["can_restore"])
        self.assertTrue(report["review"]["blocked"])
        self.apply(report["digest"], ok=False)
        self.assertFalse(self.data.exists())
        altered = json.loads(self.evidence.read_text())
        altered["evidence"]["blocked"] = []
        self.evidence.write_text(json.dumps(altered))
        self.local("recovery", "reconcile", "--input", self.backup, "--evidence", self.evidence, ok=False)
        self.apply(report["digest"], ok=False)
        self.assertFalse(self.data.exists())
        self.assertEqual(self.inventory(), self.before)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", type=Path, required=True)
    files.options, remaining = parser.parse_known_args()
    files.options.bin = files.options.bin.resolve(strict=True)
    files.options.client_bin = None
    loader = unittest.TestLoader()
    loader.testMethodPrefix = "test_bound_"
    unittest.main(argv=[__file__, *remaining], verbosity=2, testLoader=loader)
