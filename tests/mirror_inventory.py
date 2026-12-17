#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Test the local migration inventory against synthetic legacy data."""

from contextlib import closing
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import unittest


class Inventory(unittest.TestCase):
    def test_private_names_and_incomplete_copy(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            db = root / "private.db"
            with closing(sqlite3.connect(db)) as conn:
                conn.executescript("""
                    CREATE TABLE repos(id, name, kind, format, settings);
                    CREATE TABLE versions(repo);
                    CREATE TABLE cache(repo, size);
                    CREATE TABLE catalog(repo, size);
                    CREATE TABLE jobs(id, repo, kind, state, started, finished);
                    INSERT INTO repos VALUES (1,'private','mirror','deb',
                        '{"source":"private","dists":["one","two"]}');
                    INSERT INTO versions VALUES (1);
                    INSERT INTO jobs VALUES (1,1,'sync','ok',10,13);
                    INSERT INTO catalog VALUES (1,42);
                """)
            before = db.read_bytes()
            (root / "dists/private/main/binary-arm64").mkdir(parents=True)
            (root / "pool").mkdir()
            (root / "pool/private.deb").write_bytes(b"test")
            (root / "pool/skip").symlink_to(db)
            cmd = [sys.executable, "-B", Path(__file__).resolve().parents[1] /
                   "tools/mirror_inventory.py", "--legacy-backup", db,
                   "--apt-tree", root, "--files-tree", root / "pool"]
            data = subprocess.check_output(cmd, timeout=10)
            self.assertNotIn(b"private", data)
            report = json.loads(data)
            repo, = report["legacy"]["repositories"]
            self.assertEqual((repo["configured_suites"], repo["last_sync_seconds"]), (2, 3))
            self.assertEqual(repo["catalog"]["logical_bytes"], 42)
            self.assertEqual(report["apt"][0]["index_directories"], 1)
            for item in report["apt"] + report["files"]:
                self.assertEqual(item["logical_bytes"], 4)
                self.assertEqual(item["review"], ["incomplete_walk"])
            self.assertEqual(db.read_bytes(), before)
            Path(str(db) + "-wal").touch()
            run = subprocess.run(cmd, capture_output=True, timeout=10)
            self.assertEqual(run.returncode, 2)
            self.assertFalse(run.stdout)


if __name__ == "__main__":
    unittest.main()
