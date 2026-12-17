#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Check repository trash, retained versions and read-only recovery via HTTP and CLI."""

import argparse
import json
from pathlib import Path
import unittest

import files


class Trash(files.Files):
    def send(self, endpoint, body, status=200, method="POST"):
        actual, _, raw = self.request(method, "/api/v1/" + endpoint, json.dumps(body),
                                      {"Content-Type": "application/json"})
        self.assertEqual(actual, status, (endpoint, raw))
        return json.loads(raw)

    def create(self, name):
        self.cli("repo", "create", name)
        local = self.root / name
        local.write_bytes(b"initial")
        self.cli("file", "publish", name, "--expected-version", "0", "--request-id", "initial",
                 "--put", f"{name}.bin={local}")

    def test_trash_restore_and_repeat(self):
        repo = files.REPO
        self.create(repo)
        self.assertEqual(self.cli("trash", "list"), [])
        trash = ["repo", "trash", repo, "--expected-version"]
        self.assertEqual(self.cli(*trash, "0", status=3)["status"], 409)
        for days in (0, 3651):
            self.send(f"repos/{repo}/trash", {"expected_version": 1, "days": days}, 400)
        self.assertEqual(self.cli("repo", "settings", repo)["revision"], 0)
        item = self.cli(*trash, "1")
        self.assertEqual((item["repo"], item["version"]), (repo, 1))
        self.assertGreater(item["id"], 0)
        self.assertEqual(item["eligible_at"] - item["deleted_at"], 30 * 86400)
        self.restart()
        self.assertEqual(self.cli("trash", "list"), [item])
        self.assertEqual(self.cli("repo", "list"), [])
        self.send("repos", {"name": repo}, 409)
        for path in ["/files", "/files?version=1", f"/download?path={repo}.bin&version=1"]:
            self.assertEqual(self.request("GET", files.BASE + path)[0], 404, path)

        restore = ["trash", "restore", repo, "--id"]
        restored = self.cli(*restore, str(item["id"]))
        self.assertEqual(restored, {"name": repo, "head": 1, "group": False})
        self.assertEqual(self.cli("trash", "list"), [])
        self.check_snapshot(1, {repo + ".bin": b"initial"})
        settings = self.cli("repo", "settings", repo)
        self.assertTrue(settings["archived"])
        publish = ["file", "publish", repo, "--expected-version", "1", "--delete", repo + ".bin"]
        self.assertEqual(self.cli(*publish, "--request-id", "blocked", status=3)["status"], 409)
        self.cli("repo", "unarchive", repo, "--expected-revision", str(settings["revision"]))
        self.assertEqual(self.cli(*publish, "--request-id", "accepted")["version"], 2)

        later = self.cli(*trash, "2", "--days", "1")
        self.assertNotEqual(item["id"], later["id"])
        self.assertEqual(later["eligible_at"] - later["deleted_at"], 86400)
        self.send(f"trash/{repo}/restore", {"id": item["id"]}, 404)
        self.assertEqual(self.cli("trash", "list"), [later])
        self.assertEqual(self.cli(*restore, str(later["id"]))["head"], 2)
        self.restart()
        self.assertTrue(self.cli("repo", "settings", repo)["archived"])
        self.check_snapshot(2, {})
        self.check_snapshot(1, {repo + ".bin": b"initial"})

    def test_trash_fork(self):
        self.create(files.REPO)
        self.cli("repo", "fork", files.REPO, "--version", "1", "--to", "candidate")
        item = self.cli("repo", "trash", "candidate", "--expected-version", "1", "--days", "3650")
        self.assertEqual(item["eligible_at"] - item["deleted_at"], 3650 * 86400)
        self.send(f"trash/{files.REPO}/restore", {"id": item["id"]}, 404)
        self.check_snapshot(1, {files.REPO + ".bin": b"initial"})
        self.cli("trash", "restore", "candidate", "--id", str(item["id"]))
        self.assertTrue(self.cli("repo", "settings", "candidate")["archived"])
        self.assertFalse(self.cli("repo", "settings", files.REPO)["archived"])

    def test_trash_in_use(self):
        for name in ["protected", "shared", "plan", "published", "left", "right", "bundled"]:
            self.create(name)
        self.send("repos/protected/policy", {"approval_required": True}, method="PUT")
        self.send("repos/shared/shares", {"version": 1, "path": "shared.bin", "ttl": 600})
        self.send("plans", {"repo": "plan", "base": 1, "target": 0, "request_id": "undo"})
        self.cli("bundle", "create", "candidate", "--pin", "bundled@1")
        config = dict(format="files", host=f"127.0.0.1:{self.port}", suite="", key="",
                      components=[], architectures=[], host_key=False, repo_key=False,
                      central_key=False)
        self.send("repos/published/distribution", dict(config, prefix="public", version=1))
        self.send("groups", {"name": "combined", "config": dict(config, prefix="both", version=0),
                             "members": [{"repo": n, "version": 1} for n in ["left", "right"]],
                             "preferred": []})
        for name in ["protected", "shared", "plan", "published", "left", "combined", "bundled"]:
            error = self.send(f"repos/{name}/trash", {"expected_version": 1, "days": 30}, 409)
            self.assertEqual(error["code"], "policy_rejected")
        self.assertEqual(self.cli("trash", "list"), [])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", type=Path, required=True)
    parser.add_argument("--client-bin", type=Path)
    files.options, remaining = parser.parse_known_args()
    files.options.bin = files.options.bin.resolve(strict=True)
    if files.options.client_bin:
        files.options.client_bin = files.options.client_bin.resolve(strict=True)
    loader = unittest.TestLoader()
    loader.testMethodPrefix = "test_trash_"
    unittest.main(argv=[__file__, *remaining], verbosity=2, testLoader=loader)
