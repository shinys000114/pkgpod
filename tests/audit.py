#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Check audit continuity across legacy migration, retention, export and restore."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
import subprocess
import tempfile
import time
import unittest

import files


def seed(root):
    # Original schema and old no-op receipts exercise migration and two export pages.
    data = root / "data"
    data.mkdir()
    db = sqlite3.connect(data / "catalog.sqlite")
    schema = Path(__file__).resolve().parents[1] / "crates/sqlite/src/schema.sql"
    db.executescript(schema.read_text())
    db.execute("PRAGMA application_id=0x504b5044")
    db.execute("PRAGMA user_version=1")
    db.execute("INSERT INTO repositories VALUES(1,'docs',0)")
    for n in range(257):
        key = f"old-{n}"
        db.execute("INSERT INTO jobs VALUES(1,?,zeroblob(32),0,1234,NULL)", (key,))
        db.execute("INSERT INTO audit(repo,request_id,previous) VALUES (1,?,0)", (key,))
    db.commit()
    db.close()


def check_export(root, report, expected):
    lines = [json.loads(line) for line in root.read_text().splitlines()]
    assert lines[0] == report
    assert len(lines) == expected + 1
    point = report["anchor"]
    for row in lines[1:]:
        assert row["seq"] == point["seq"] + 1
        values = ["pkgpod.audit.v1", point["digest"]] + [
            row[k] for k in ("seq", "created_at", "repo", "request_id", "requester", "plan_id",
                             "approvers", "previous", "version", "rollback_from", "event_id")]
        encoded = json.dumps(values, ensure_ascii=False, separators=(",", ":")).encode()
        assert row["digest"] == sha256(encoded).hexdigest()
        point = {"seq": row["seq"], "digest": row["digest"]}
    assert point == report["head"]


class Audit(files.Files):
    def setUp(self):
        root = tempfile.TemporaryDirectory(prefix="pkgpod-audit-")
        self.addCleanup(root.cleanup)
        self.root = Path(root.name)
        seed(self.root)
        self.start()

    def test_audit_daily(self):
        first = self.cli("audit", "verify")
        self.stop(self.process)
        # Model a server resuming with a previously saved daily policy.
        db = sqlite3.connect(self.root / "data" / "catalog.sqlite")
        db.execute("UPDATE audit_state SET keep_days=1")
        db.commit()
        db.close()
        self.start()
        deadline = time.monotonic() + files.TIMEOUT
        while time.monotonic() < deadline:
            report = self.cli("audit", "verify")
            if report["anchor"] == first["head"]:
                break
            time.sleep(0.05)
        self.assertEqual(report, dict(first, keep_days=1, anchor=first["head"]))

    def test_audit_retention(self):
        def server(*args):
            subprocess.run([files.options.bin, *args], check=True, timeout=files.TIMEOUT,
                           stdout=subprocess.DEVNULL)

        first = self.cli("audit", "verify")
        self.assertEqual((first["anchor"]["seq"], first["head"]["seq"], first["keep_days"]),
                         (0, 257, 0))
        export = self.root / "old.jsonl"
        self.assertEqual(self.cli("audit", "export", "--output", export), first)
        check_export(export, first, 257)
        plan = self.cli("audit", "retention", "--keep-days", "30", "--dry-run")
        self.assertEqual(plan["through"], first["head"])
        self.assertEqual(self.cli("audit", "verify"), first)
        preview = self.root / "preview.json"
        preview.write_text(json.dumps(plan))
        doc = self.root / "readme"
        doc.write_text("first")
        self.cli("file", "publish", "docs", "--request-id", "new", "--expected-version", "0",
                 "--put", f"readme={doc}")
        saved = self.cli("audit", "retention", "--apply", preview)
        self.assertEqual(saved["anchor"], first["head"])
        self.assertEqual(saved["keep_days"], 30)
        self.assertEqual(saved["head"]["seq"], 258)
        self.restart()
        self.assertEqual(self.cli("audit", "verify"), saved)
        self.cli("audit", "export", "--output", export, status=1)
        self.assertEqual(self.cli("audit", "verify", "--file", export), first)
        recent = self.root / "new.jsonl"
        self.cli("audit", "export", "--output", recent)
        check_export(recent, saved, 1)
        partial = self.root / "partial.jsonl"
        partial.write_text(json.dumps(saved) + "\n")
        self.cli("audit", "verify", "--file", partial, status=2)
        backup = self.root / "backup"
        data = self.root / "data"
        server("backup", "--data-dir", data, "--output", backup)
        server("verify-backup", "--input", backup)
        self.stop(self.process)
        data.rename(self.root / "original")
        server("restore", "--input", backup, "--data-dir", data)
        self.assertEqual(self.cli("audit", "verify", "--file", recent), saved)
        self.start()
        self.assertEqual(self.cli("audit", "verify"), saved)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", type=Path, required=True)
    parser.add_argument("--client-bin", type=Path)
    files.options, rest = parser.parse_known_args()
    files.options.bin = files.options.bin.resolve(strict=True)
    if files.options.client_bin:
        files.options.client_bin = files.options.client_bin.resolve(strict=True)
    loader = unittest.TestLoader()
    loader.testMethodPrefix = "test_audit_"
    unittest.main(argv=[__file__, *rest], verbosity=2, testLoader=loader)
