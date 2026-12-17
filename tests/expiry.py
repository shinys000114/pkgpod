#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Exercise temporary repositories, branch recovery and advisory history via a local server."""

import argparse
from pathlib import Path
import time
import unittest

import files
import refs


class Expiry(refs.Refs):
    def schedule(self, action, repo, when, version, branch=None, status=0):
        args = ["expiry", action, repo, "--expected-version", str(version), "--expires-at", str(when)]
        if branch:
            args += ["--branch", branch]
        return self.cli(*args, status=status)

    def test_expiry_changes_are_conditional(self):
        later = int(time.time()) + 3600
        item, = self.schedule("create", "trial", later, 0)
        self.assertEqual(item["state"], "scheduled")
        previous = str(item["id"])
        self.assertEqual(self.cli("expiry", "extend", previous, "--expires-at", str(later - 1),
                                  status=2)["status"], 400)
        new, = self.cli("expiry", "extend", previous, "--expires-at", str(later + 86400))
        self.assertNotEqual(new["id"], item["id"])
        self.assertEqual(self.cli("expiry", "convert", previous, status=4)["status"], 404)
        held, = self.cli("expiry", "hold", str(new["id"]), "--reason", "Open merge")
        self.restart()
        self.assertEqual(self.cli("expiry", "run"), [held])
        self.assertEqual((held["state"], held["reason"]), ("held", "Open merge"))
        resumed, = self.cli("expiry", "resume", str(held["id"]))
        self.assertEqual(resumed["state"], "scheduled")
        self.assertEqual(self.cli("expiry", "convert", str(resumed["id"])), [])
        self.assertEqual(self.schedule("set", "trial", later, 1, status=3)["status"], 409)
        self.assertFalse(self.cli("repo", "settings", "trial")["archived"])
        self.assertEqual(self.schedule("create", "past", 1, 0, status=2)["status"], 400)
        self.assertNotIn("past", [r["name"] for r in self.cli("repo", "list")])

    def test_expiry_automatic_and_held(self):
        self.publish("base", 0, {"notes": b"kept"})
        when = int(time.time()) + 4
        self.schedule("create", "trial", when, 0)
        self.schedule("set", self.repo, when, 1, "main")
        self.schedule("create", self.repo, when, 1, "pr")
        self.publish("edit", 1, {"notes": b"changed"}, "pr")
        self.cli("retention", "set", self.repo, "--branch", "pr", "--keep-last", "1",
                 "--expected-revision", "0")
        time.sleep(max(0, when - time.time() + 0.1))
        self.restart()
        # The server scans overdue items on startup without an API request.
        for _ in range(60):
            entries = self.cli("expiry", "list")
            if any(e["state"] == "trashed" for e in entries):
                break
            time.sleep(0.1)
        branches = {item["branch"]: item for item in entries}
        self.assertEqual(branches["main"]["state"], "held")
        self.assertIn("Default", branches["main"]["reason"])
        expired = branches["pr"]
        self.assertEqual((expired["state"], expired["version"]), ("trashed", 2))
        self.assertGreaterEqual(expired["eligible_at"], when + 86400)
        self.assertEqual(self.cli("branch", "create", self.repo, "pr", "--version", "1",
                                  status=3)["status"], 409)
        self.assertEqual(self.entries([], {"notes": b"kept"}), 1)
        self.cli("expiry", "restore", str(expired["id"]))
        self.assertEqual(self.entries(["--ref", "pr"], {"notes": b"changed"}), 2)
        self.assertEqual(self.cli("retention", "list", self.repo)[0]["branch"], "pr")
        self.assertEqual(self.cli("expiry", "restore", str(expired["id"]), status=4)["status"], 404)
        trash, = self.cli("trash", "list")
        self.assertEqual(trash["repo"], "trial")
        self.assertEqual(trash["eligible_at"] - trash["deleted_at"], 30 * 86400)
        self.cli("trash", "restore", "trial", "--id", str(trash["id"]))
        self.assertTrue(self.cli("repo", "settings", "trial")["archived"])

    def test_expiry_fixed_reference_and_history(self):
        self.publish("base", 0, {"notes": b"a"})
        self.cli("branch", "create", self.repo, "side", "--version", "1")
        self.publish("other", 1, {"notes": b"branch"}, "side")
        self.publish("edit", 1, {"notes": b"main"})
        self.publish("extra", 3, {"extra": b"more"})
        self.publish("last", 4, {"notes": b"last"})
        preview = ["retention", "preview", self.repo, "--branch", "main", "--keep-last", "1"]
        rows = self.cli(*preview)
        self.assertEqual([r["version"] for r in rows], [5, 4, 3, 1])
        self.assertEqual([r["keep"] for r in rows], [True, False, False, False])
        self.assertTrue(all(r["keep"] for r in self.cli(*preview, "--keep-days", "1")))
        paths = self.cli(*preview, "--path", "notes")
        self.assertEqual([r["version"] for r in paths], [5, 3, 1])
        self.assertTrue(paths[-1]["body_required"])
        self.assertEqual(self.cli("retention", "list", self.repo), [])
        save = ["retention", "set", *preview[2:], "--expected-revision", "0"]
        rule = self.cli(*save)
        self.assertEqual(self.cli(*save, status=3)["status"], 409)
        self.cli(*save, "--path", "notes")
        self.restart()
        self.assertIn(rule, self.cli("retention", "list", self.repo))
        show = ["retention", "show", self.repo, "--branch", "main", "--path", "notes"]
        self.assertFalse(self.cli(*show)[-1]["body_required"])
        self.cli("label", "create", self.repo, "release", "--version", "4", "--fixed")
        pinned = self.cli(*show)[1]
        self.assertEqual((pinned["version"], pinned["keep"], pinned["body_required"]), (3, True, True))
        item, = self.schedule("set", self.repo, int(time.time()) + 3600, 5)
        self.assertEqual(item["state"], "held")
        self.assertIn("fixed", item["reason"])
        self.assertEqual(self.entries(["--ref", "side"], {"notes": b"branch"}), 2)
        self.assertEqual(self.entries([], {"notes": b"last", "extra": b"more"}), 5)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", type=Path, required=True)
    parser.add_argument("--client-bin", type=Path)
    files.options, remaining = parser.parse_known_args()
    files.options.bin = files.options.bin.resolve(strict=True)
    if files.options.client_bin:
        files.options.client_bin = files.options.client_bin.resolve(strict=True)
    loader = unittest.TestLoader()
    loader.testMethodPrefix = "test_expiry_"
    unittest.main(argv=[__file__, *remaining], verbosity=2, testLoader=loader)
