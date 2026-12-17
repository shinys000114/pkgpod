#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Exercise branch isolation, pinned merges and labels with real loopback CLI calls."""

import argparse
import json
from pathlib import Path
import unittest

import files


class Refs(files.Files):
    def setUp(self):
        super().setUp()
        self.repo = "project"
        self.cli("repo", "create", self.repo)

    def publish(self, request, base, changes, branch=None, status=0):
        args = ["file", "publish", self.repo, "--request-id", request, "--expected-version", str(base)]
        if branch:
            args.extend(["--branch", branch])
        for name, data in changes.items():
            if data is None:
                args.extend(["--delete", name])
            else:
                path = self.root / name
                path.write_bytes(data)
                args.extend(["--put", f"{name}={path}"])
        return self.cli(*args, status=status)

    def entries(self, selector, expected):
        snapshot = self.cli("file", "list", self.repo, *selector)
        self.assertCountEqual(snapshot["files"], [files.entry(k, v) for k, v in expected.items()])
        return snapshot["version"]

    def test_refs_promote_then_merge(self):
        self.publish("original", 0, {"a": b"a", "b": b"b"})
        self.cli("branch", "create", self.repo, "work", "--version", "1")
        self.publish("batch", 1, {"a": b"x", "b": b"y"}, "work")
        def select(action, name, path, key):
            return ["branch", action, self.repo, "--target", name, "--path", path, "--version", "2",
                    "--expected-version", "1", "--request-id", key]
        fix = select("hotfix", "fix", "b", "emergency")
        self.assertEqual(len(self.cli(*fix, "--dry-run")["entries"]), 1)
        result = self.cli(*fix)
        self.assertEqual(self.cli(*fix), result)
        self.assertEqual(self.entries(["--ref", "fix"], {"a": b"a", "b": b"y"}), 3)
        self.assertEqual(self.entries([], {"a": b"a", "b": b"b"}), 1)
        self.assertEqual(self.cli(*select("promote", "main", "a", "one"))["version"], 4)
        self.assertEqual(self.entries([], {"a": b"x", "b": b"b"}), 4)
        self.cli("branch", "merge", self.repo, "--branch", "main", "--version", "2",
                 "--expected-version", "4", "--request-id", "full")
        self.assertEqual(self.entries([], {"a": b"x", "b": b"y"}), 5)
        self.assertEqual(self.entries(["--ref", "fix"], {"a": b"a", "b": b"y"}), 3)

    def test_refs_newer_branch_is_not_a_rollback_target(self):
        self.publish("first", 0, {"file": b"stable"})
        self.cli("branch", "create", self.repo, "work", "--version", "1")
        self.publish("next", 1, {"file": b"candidate"}, "work")
        for mode in (["--dry-run"], ["--save-plan"], []):
            error = self.cli("version", "rollback", self.repo, "--expected-version", "1",
                             "--request-id", "too-new", "--to-version", "2", *mode, status=2)
            self.assertIn("branch merge", error["message"])
        self.assertEqual(self.entries([], {"file": b"stable"}), 1)
        self.assertEqual(self.entries(["--ref", "work"], {"file": b"candidate"}), 2)

    def test_refs_merge(self):
        repo = self.repo
        initial = {"status": b"base", "old": b"retired"}
        self.publish("init", 0, initial)
        refs = self.cli("branch", "create", repo, "work", "--version", "1")
        self.assertEqual(refs["default_branch"], "main")
        self.assertIn(dict(name="work", kind="branch", version=1), refs["refs"])
        incoming = {"status": b"incoming", "old": None, "extra": b"extra"}
        first = self.publish("work-1", 1, incoming, "work")
        self.assertEqual(first["version"], 2)
        self.assertEqual(self.publish("work-1", 1, incoming, "work"), first)
        self.assertEqual(self.entries([], initial), 1)
        self.publish("stale", 1, {"status": b"late"}, "work", status=3)
        self.assertEqual(self.publish("edit", 1, {"status": b"current"})["version"], 3)
        current = dict(initial, status=b"current")
        self.assertEqual(self.entries([], current), 3)
        original = {"status": b"incoming", "extra": b"extra"}
        self.assertEqual(self.entries(["--ref", "work"], original), 2)
        command = ["branch", "merge", repo, "--branch", "main", "--version", "2",
                   "--expected-version", "3", "--request-id", "combine"]
        preview = self.cli(*command, "--dry-run")
        self.assertEqual((preview["ancestor"], preview["conflicts"]), (1, 1))
        self.assertEqual([e["path"] for e in preview["entries"] if e["side"] == "conflict"],
                         ["status"])
        self.cli(*command, status=3)
        self.assertEqual(self.entries([], current), 3)
        self.cli(*command, "--resolve", "status=current", "--resolve", "status=incoming", status=2)
        resolved = [*command, "--resolve", "status=current"]
        self.assertEqual(self.cli(*resolved, "--dry-run")["conflicts"], 0)
        merged = self.cli(*resolved)
        self.assertEqual(merged["version"], 4)
        self.assertEqual(self.cli(*resolved), merged)
        self.restart()
        self.assertEqual(self.entries([], dict(original, status=b"current")), 4)
        self.assertEqual(self.entries(["--ref", "work"], original), 2)
        self.assertEqual(self.entries(["--repo-version", "1"], initial), 1)
        self.cli("branch", "delete", repo, "work", "--expected-version", "2")
        self.cli("file", "list", repo, "--ref", "work", status=2)
        self.assertEqual(self.entries(["--repo-version", "2"], original), 2)

    def test_refs_labels_and_default(self):
        repo = self.repo
        self.publish("baseline", 0, {"file": b"first"})
        self.cli("label", "create", repo, "release", "--fixed", "--version", "1")
        self.cli("label", "create", repo, "candidate", "--version", "1")
        self.cli("branch", "create", repo, "next", "--version", "1")
        self.publish("second", 1, {"file": b"second"}, "next")
        moved = self.cli("label", "move", repo, "candidate", "--expected-version", "1", "--version", "2")
        self.assertEqual(self.cli("label", "list", repo), moved)
        self.cli("label", "move", repo, "candidate", "--expected-version", "1", "--version", "1", status=3)
        target = self.root / "download"
        self.cli("file", "download", repo, "file", "--ref", "candidate", "-o", target)
        self.assertEqual(target.read_bytes(), b"second")
        self.cli("label", "delete", repo, "candidate", "--expected-version", "2")
        self.cli("label", "delete", repo, "release", "--expected-version", "1", status=2)
        # Direct edits must enforce fixed labels even without CLI checks.
        for action, version in [("move", 2), ("delete", 0)]:
            data = dict(action=action, name="release", expected=1, version=version)
            status, _, body = self.request("POST", f"/api/v1/repos/{repo}/refs",
                                           json.dumps(data), {"Content-Type": "application/json"})
            self.assertEqual(status, 400, body)
        switch = self.cli("branch", "default", repo, "next", "--expected-version", "1", "--version", "2")
        self.assertEqual(switch["default_branch"], "next")
        self.assertEqual(self.entries([], {"file": b"second"}), 2)
        self.publish("third", 2, {"file": b"third"})
        self.restart()
        self.assertEqual(self.entries(["--ref", "next"], {"file": b"third"}), 3)
        self.assertEqual(self.entries(["--ref", "main"], {"file": b"first"}), 1)
        self.assertEqual(self.entries(["--ref", "release"], {"file": b"first"}), 1)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", type=Path, required=True)
    parser.add_argument("--client-bin", type=Path)
    files.options, rest = parser.parse_known_args()
    files.options.bin = files.options.bin.resolve(strict=True)
    if files.options.client_bin:
        files.options.client_bin = files.options.client_bin.resolve(strict=True)
    loader = unittest.TestLoader()
    loader.testMethodPrefix = "test_refs_"
    unittest.main(argv=[__file__, *rest], verbosity=2, testLoader=loader)
