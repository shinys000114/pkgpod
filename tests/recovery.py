#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Run local recovery policies and extraction against disposable catalogs only."""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import shutil
import subprocess
import unittest

import files


class Recovery(files.Files):
    def setUp(self):
        super().setUp()
        self.data = self.root / "data"
        self.dest = self.root / "schedule"
        self.cli("repo", "create", files.REPO)
        for version, payload in enumerate([b"before", b"after"]):
            self.upload(payload)
            self.upload(b"kept")
            op = {"base": version, "request_id": f"version-{version}", "delete": [],
                  "put": [files.entry("dir/item", payload), files.entry("extra", b"kept")]}
            self.assertEqual(self.publish(op)[0], 200)

    def local(self, *args, status=0):
        p = subprocess.run([options.bin, "--json", "recovery", *map(str, args)],
                           capture_output=True, timeout=files.TIMEOUT)
        self.assertEqual(p.returncode, status, repr(p))
        return json.loads(p.stdout if status in (0, 9) else p.stderr)

    def schedule(self, command, *args, status=0):
        return self.local(command, "--destination", self.dest, *args, status=status)

    def configure(self, *args, status=0):
        return self.schedule("configure", "--data-dir", self.data, "--rpo-seconds", "600",
                             "--rto-seconds", "120", *args, status=status)

    def test_schedule(self):
        self.assertFalse(self.dest.exists())
        policy = self.configure("--daily", "0", "--weekly", "0", "--monthly", "0")["policy"]
        self.assertEqual(policy["interval_seconds"], 86400)
        self.configure(status=1)
        initial = self.schedule("status")
        self.assertTrue(initial["due"] and initial["interval_exceeds_rpo"])
        self.assertFalse(initial["rpo_met"])
        self.assertIsNone(initial["rto_met"])
        first = self.schedule("run")["point"]
        self.assertLessEqual(first["started_at"], first["snapshot_at"])
        self.assertLessEqual(first["snapshot_at"], first["finished_at"])
        self.assertFalse(self.schedule("run")["started"])
        self.schedule("run", "--force")
        self.schedule("run", "--force")
        before = self.schedule("retention", "--plan")
        self.schedule("protect", "--point", 1)
        self.schedule("retention", "--apply", before["digest"], status=1)
        preview = self.schedule("retention", "--plan")
        self.assertEqual(preview["keep"], [1, 3])
        self.assertEqual([p[0] for p in preview["expire"]], [2])
        self.schedule("retention", "--apply", preview["digest"])
        out = self.root / "drill"
        self.schedule("drill", "--point", 1, "--output", out)
        self.schedule("drill", "--point", 1, "--output", out, status=1)
        status = self.schedule("status")
        self.assertEqual([p["status"] for p in status["points"]], ["verified", "retired", "verified"])
        self.assertTrue(status["rpo_met"] and status["rto_met"])
        self.assertEqual(status["last_drill"]["repositories"], 1)
        subprocess.run([options.bin, "verify-backup", "--input", status["points"][1]["path"]],
                       check=True, timeout=files.TIMEOUT, capture_output=True)
        self.assertEqual(self.download("dir/item", 2)[0], b"after")

    @unittest.skipUnless(os.name == "posix", "requires advisory Unix locks")
    def test_overlap_and_invalid_latest(self):
        import fcntl
        self.configure("--utc-offset-minutes", "-60")
        with (self.dest / "recovery.lock").open("r+b") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            self.schedule("run", status=1)
        self.assertEqual(self.schedule("status")["points"], [])
        self.schedule("run")
        self.schedule("run", "--force")
        # A damaged duplicate of the latest point cannot protect the
        # remaining good point from being selected for recovery.
        copied = self.root / "duplicate"
        shutil.copytree(self.dest, copied)
        digest = sha256(b"before").hexdigest()
        (copied / "point-00000002" / "objects" / digest[:2] / digest).write_bytes(b"broken")
        status = self.local("status", "--destination", copied)
        self.assertEqual([p["status"] for p in status["points"]], ["verified", "damaged"])
        preview = self.local("retention", "--destination", copied, "--plan")
        self.assertEqual(preview["keep"], [1])
        self.assertEqual(preview["expire"], [])
        self.assertEqual(self.schedule("status")["points"][-1]["status"], "verified")

    def test_budget_and_future(self):
        self.configure("--budget-bytes", "1", "--start-at", 4102444800)
        self.assertFalse(self.schedule("run")["started"])
        self.schedule("run", "--force", status=1)
        failure, = self.schedule("status")["points"]
        self.assertIn("budget", failure["point"]["error"])
        self.assertFalse(Path(failure["path"]).exists())
        self.assertEqual(self.download("dir/item", 1)[0], b"before")

    def test_extract_and_rescue(self):
        self.cli("bundle", "create", "release", "--pin", "builds@1")
        self.cli("distribution", "publish", files.REPO, "--version", "1", "--format", "files",
                 "--prefix", "export", "--public", "--host", f"127.0.0.1:{self.port}")
        backup = self.root / "verified"
        subprocess.run([options.bin, "backup", "--data-dir", self.data, "--output", backup],
                       check=True, timeout=files.TIMEOUT, capture_output=True)
        listing = self.local("inspect", "--input", backup)
        self.assertEqual(listing["bundles"], ["release"])
        repo, generation = listing["releases"][0]
        self.assertEqual(repo, files.REPO)
        for n, (selection, path) in enumerate([
                (["--repo", repo, "--version", 1, "--path", "dir/"], "dir/item"),
                (["--repo", repo, "--version", 1, "--path", "dir/item"], "dir/item"),
                (["--bundle", "release"], "builds/dir/item"),
                (["--repo", repo, "--release", generation], "export/dir/item")]):
            out = self.root / f"copy-{n}"
            cmd = ["extract", "--input", backup, "--output", out, *selection]
            plan = self.local(*cmd, "--plan")
            self.assertFalse(out.exists())
            self.local(*cmd, "--apply", "0" * 64, status=1)
            self.assertFalse(out.exists())
            self.local(*cmd, "--apply", plan["digest"])
            self.assertEqual((out / "files" / path).read_bytes(), b"before")
            self.local(*cmd, "--apply", plan["digest"], status=1)

        # Damage only a disposable duplicate. Keep the completed original intact.
        broken = self.root / "damaged-copy"
        shutil.copytree(backup, broken)
        digest = sha256(b"after").hexdigest()
        (broken / "objects" / digest[:2] / digest).write_bytes(b"wrong")
        out = self.root / "salvage"
        args = ["--input", broken, "--output", out, "--repo", repo]
        self.local("extract", *args, "--plan", status=1)
        plan = self.local("rescue", *args, "--plan")
        self.assertEqual([p["path"] for p in plan["missing"]], ["dir/item"])
        report = self.local("rescue", *args, "--apply", plan["digest"], status=9)
        self.assertFalse(report["complete"])
        self.assertEqual(json.loads((out / "recovery.json").read_bytes()), report)
        self.assertEqual((out / "files/extra").read_bytes(), b"kept")
        self.assertFalse((out / "files/dir/item").exists())
        self.assertEqual(self.download("dir/item", 2)[0], b"after")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", type=Path, required=True)
    parser.set_defaults(client_bin=None)
    files.options = options = parser.parse_args()
    options.bin = options.bin.resolve(strict=True)
    suite = unittest.TestSuite(Recovery(name) for name in Recovery.__dict__ if name.startswith("test_"))
    if not unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful():
        raise SystemExit(1)
