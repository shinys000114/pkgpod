#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Verify and restore a real older backup with a newer pkgpod binary."""

import argparse
from contextlib import closing
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
import subprocess
import unittest

import files


def inventory(root):
    return {p.relative_to(root): (p.stat().st_mtime_ns, sha256(p.read_bytes()).digest())
            for p in root.rglob("*") if p.is_file()}


def schema(root):
    uri = (root / "catalog.sqlite").as_uri() + "?mode=ro"
    with closing(sqlite3.connect(uri, uri=True)) as db:
        return db.execute("PRAGMA user_version").fetchone()[0]


class BackupUpgrade(files.Files):
    def offline(self, *args):
        command = [files.options.bin, "--json", *args]
        result = subprocess.run(command, capture_output=True, timeout=60)
        self.assertEqual(result.returncode, 0, result.stderr)
        return json.loads(result.stdout)

    def test_upgrade_preserves_original_until_first_open(self):
        data = self.root / "data"
        backup = self.root / "backup"
        payload = self.root / "payload"
        payload.write_bytes(b"old revision")
        self.cli("repo", "create", files.REPO)
        self.cli("file", "publish", files.REPO, "--expected-version", "0",
                 "--request-id", "old", "--put", f"file={payload}")
        report = self.offline("backup", "--data-dir", data, "--output", backup)
        old_schema = schema(data)
        self.assertGreaterEqual(old_schema, 10)
        self.assertEqual((report["schema"], report["objects"]), (old_schema, 1))
        self.stop(self.process)
        data.rename(self.root / "offline")
        original = inventory(backup)
        files.options.bin = files.options.new_bin
        self.assertEqual(self.offline("verify-backup", "--input", backup), report)
        self.assertEqual(self.offline("restore", "--input", backup, "--data-dir", data), report)
        self.assertEqual(schema(data), old_schema)
        self.assertEqual((data / "catalog.sqlite").read_bytes(),
                         (backup / "catalog.sqlite").read_bytes())
        self.assertEqual(inventory(backup), original)

        self.start()
        upgraded = schema(data)
        self.assertGreater(upgraded, old_schema)
        self.assertEqual(self.cli("repo", "settings", files.REPO)["revision"], 0)
        self.check_snapshot(1, {"file": b"old revision"})
        payload.write_bytes(b"new revision")
        self.cli("file", "publish", files.REPO, "--expected-version", "1",
                 "--request-id", "new", "--put", f"file={payload}")
        self.restart()
        self.check_snapshot(1, {"file": b"old revision"})
        self.check_snapshot(2, {"file": b"new revision"})
        fresh = self.root / "fresh"
        updated = self.offline("backup", "--data-dir", data, "--output", fresh)
        self.assertEqual((updated["schema"], updated["objects"]), (upgraded, 2))
        self.assertEqual(self.offline("verify-backup", "--input", fresh), updated)
        self.assertEqual(self.offline("verify-backup", "--input", backup), report)
        self.assertEqual(inventory(backup), original)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--old-bin", dest="bin", type=Path, required=True)
    parser.add_argument("--bin", dest="new_bin", type=Path, required=True)
    files.options, remaining = parser.parse_known_args()
    files.options.bin = files.options.bin.resolve(strict=True)
    files.options.new_bin = files.options.new_bin.resolve(strict=True)
    files.options.client_bin = None
    loader = unittest.TestLoader()
    loader.testMethodPrefix = "test_upgrade_"
    unittest.main(argv=[__file__, *remaining], verbosity=2, testLoader=loader)
