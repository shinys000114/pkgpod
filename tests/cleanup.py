#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Only explicitly confirmed, verified and unreferenced old objects are removed."""
from hashlib import sha256
import argparse
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import unittest

import files


def inventory(root):
    return {p.relative_to(root): (p.stat().st_mtime_ns, sha256(p.read_bytes()).hexdigest())
            for p in root.rglob("*") if p.is_file()}


class Cleanup(files.Files):
    def cleanup(self, *args, status=0):
        proc = subprocess.run([options.bin, "--json", "cleanup", "--data-dir", self.root / "data", *args],
                              capture_output=True, timeout=files.TIMEOUT)
        self.assertEqual(proc.returncode, status, proc)
        if status != 2:
            return json.loads(proc.stderr if status else proc.stdout)

    @unittest.skipUnless(hasattr(os, "geteuid") and os.geteuid() != 0, "requires ordinary Unix directory permissions")
    def test_failed_cleanup_preserves_commit(self):
        self.cli("repo", "create", files.REPO)
        root = self.root / "data"
        self.upload(b"published")
        request = {"base": 0, "request_id": "publish-once", "delete": [],
                   "put": [files.entry("item", b"published")]}
        status, committed = self.publish(request)
        self.assertEqual((status, committed["version"]), (200, 1))
        # 09-6. Publication and offline cleanup have independent outcomes.
        audit = self.cli("audit", "verify")
        self.assertEqual(audit["head"]["seq"], 1)
        objects = []
        for body in [b"unused-one", b"unused-two"]:
            self.upload(body)
            digest = sha256(body).hexdigest()
            path = root / "objects" / digest[:2] / digest
            os.utime(path, (10, 10))
            objects.append(path)
        self.stop(self.process)
        first, last = sorted(objects)
        self.assertNotEqual(first.parent, last.parent)
        mode = last.parent.stat().st_mode & 0o777
        try:
            # Directory listing fails before any unlink can run.
            last.parent.chmod(0o100)
            failure = self.cleanup("--plan", status=1)
            self.assertEqual((failure["code"], failure["removed"], failure["planned"]),
                             ("inventory_failed", 0, None))
            self.assertTrue(first.exists() and last.exists())
            # Listing now succeeds. Only the second unlink is denied.
            last.parent.chmod(0o500)
            preview = self.cleanup("--plan")
            self.assertEqual(preview["objects"], 2)
            partial = self.cleanup("--apply", preview["digest"], status=9)
            self.assertEqual((partial["code"], partial["removed"], partial["planned"]),
                             ("partial_cleanup", 1, 2))
            self.assertFalse(first.exists())
            self.assertTrue(last.exists())
        finally:
            last.parent.chmod(mode)
        # The receipt, audit and content must already be visible before the
        # failed cleanup is retried. Repeating publication cannot add a version.
        self.start()
        self.assertEqual(self.cli("operation", "show", files.REPO, request["request_id"]), committed)
        self.assertEqual(self.publish(request), (200, committed))
        self.assertEqual(self.cli("version", "list", files.REPO), [committed])
        self.assertEqual(self.download("item", 1)[0], b"published")
        self.assertEqual(self.cli("audit", "verify"), audit)
        self.stop(self.process)
        retry = self.cleanup("--plan")
        self.assertEqual(retry["objects"], 1)
        self.assertTrue(self.cleanup("--apply", retry["digest"])["applied"])
        self.start()
        self.assertEqual(self.publish(request), (200, committed))
        self.assertEqual(self.download("item", 1)[0], b"published")
        report = self.root / "audit.jsonl"
        self.assertEqual(self.cli("audit", "export", "--output", report), audit)
        _, event = map(json.loads, report.read_text().splitlines())
        self.assertEqual((event["repo"], event["request_id"], event["previous"], event["version"]),
                         (files.REPO, request["request_id"], 0, 1))
        self.stop(self.process)
        db = sqlite3.connect((root / "catalog.sqlite").as_uri() + "?mode=ro", uri=True)
        try:
            for table in ("jobs", "audit", "versions"):
                self.assertEqual(db.execute(
                    f"SELECT count(*) FROM {table} WHERE request_id=?", (request["request_id"],)
                ).fetchone(), (1,))
        finally:
            db.close()

    def test_preview(self):
        self.cli("repo", "create", files.REPO)
        self.assertEqual(self.cleanup("--plan", status=1)["code"], "inventory_failed")
        self.cleanup(status=2)
        self.cleanup("--plan", "--apply", "yes", status=2)
        root = self.root / "data"

        def stage(payload, old=True):
            self.upload(payload)
            digest = sha256(payload).hexdigest()
            obj = root / "objects" / digest[:2] / digest
            if old:
                os.utime(obj, (10, 10))
            return obj

        old = stage(b"history")
        self.assertEqual(self.publish({"base": 0, "request_id": "first", "delete": [],
                                       "put": [files.entry("a", b"history")]})[0], 200)
        self.assertEqual(self.publish({"base": 1, "request_id": "second", "delete": ["a"], "put": []})[0], 200)
        orphan = stage(b"orphan")
        later = stage(b"later")
        young = stage(b"staging", old=False)
        self.stop(self.process)
        before = inventory(root)
        plan = self.cleanup("--plan")
        self.assertEqual((plan["objects"], plan["bytes"], plan["applied"]), (2, 11, False))
        self.assertEqual(self.cleanup("--plan"), plan)
        self.assertEqual(inventory(root), before)
        self.start()
        self.assertEqual(self.publish({"base": 2, "request_id": "third", "delete": [],
                                       "put": [files.entry("b", b"later")]})[0], 200)
        self.stop(self.process)
        before = inventory(root)
        self.assertEqual(self.cleanup("--apply", plan["digest"], status=3)["code"], "plan_changed")
        self.assertEqual(inventory(root), before)
        new = self.cleanup("--plan")
        self.assertEqual((new["objects"], new["bytes"]), (1, 6))
        self.assertEqual(self.cleanup("--apply", new["digest"]), {**new, "applied": True})
        self.assertEqual(self.cleanup("--plan")["objects"], 0)
        self.assertFalse(orphan.exists())
        self.assertTrue(all(p.exists() for p in [old, later, young]))
        self.start()
        self.assertEqual(self.download("a", 1)[0], b"history")
        self.assertEqual(self.download("b", 3)[0], b"later")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", type=Path, required=True)
    parser.add_argument("--client-bin", type=Path)
    files.options = options = parser.parse_args()
    options.bin = options.bin.resolve(strict=True)
    suite = unittest.TestSuite([Cleanup("test_preview"), Cleanup("test_failed_cleanup_preserves_commit")])
    if not unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful():
        raise SystemExit(1)
