#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Exercise rollback previews and saved plans through the CLI and local Files server."""

import argparse
import json
import sqlite3
import time
from pathlib import Path
import unittest

import files


class Plans(files.Files):
    def setUp(self):
        super().setUp()
        self.cli("repo", "create", files.REPO)
        self.local = self.root / "artifact"
        self.publish_version(0, b"original bytes")
        self.publish_version(1, b"updated bytes")
        self.rollback = [
            "version", "rollback", files.REPO, "--to-version", "1",
            "--expected-version", "2", "--request-id", "restore",
        ]

    def publish_version(self, base, data):
        self.local.write_bytes(data)
        self.cli("file", "publish", files.REPO, "--put", f"artifact={self.local}",
                 "--expected-version", str(base), "--request-id", f"publish-{base}")

    def test_plan_preview_save_reopen_and_apply(self):
        versions = self.cli("version", "list", files.REPO)
        preview = self.cli(*self.rollback, "--dry-run")
        self.assertEqual(preview, {
            "repo": files.REPO, "base": 2, "target": 1, "request_id": "restore",
            "changes": [{
                "path": "artifact",
                "before": files.entry("artifact", b"updated bytes"),
                "after": files.entry("artifact", b"original bytes"),
            }],
        })
        self.assertEqual(self.cli("version", "list", files.REPO), versions)
        self.cli("operation", "show", files.REPO, "restore", status=4)
        plan = self.cli(*self.rollback, "--save-plan")
        plan_id = plan["plan_id"]
        self.assertTrue(plan_id)
        self.assertGreater(plan["expires_at"], versions[0]["created_at"])
        self.assertEqual(plan["preview"], preview)
        self.assertIsNone(plan["result"])
        self.restart()
        self.assertEqual(self.cli("plan", "show", plan_id), plan)
        self.assertEqual(self.cli(*self.rollback, "--save-plan"), plan)
        self.assertEqual(self.cli("version", "list", files.REPO), versions)

        result = self.cli("plan", "apply", plan_id)
        self.assertEqual(result["version"], 3)
        self.assertEqual(result["rollback_from"], 1)
        self.assertEqual(result["request_id"], "restore")
        self.restart()
        self.assertEqual(self.cli("plan", "show", plan_id), dict(plan, result=result))
        self.assertEqual(self.cli("operation", "show", files.REPO, "restore"), result)
        self.assertEqual(self.cli("plan", "apply", plan_id), result)
        self.assertEqual(self.cli("version", "list", files.REPO), [result, *versions])
        self.check_snapshot(3, {"artifact": b"original bytes"})
        self.check_snapshot(2, {"artifact": b"updated bytes"})

    def expire_saved_plans(self):
        # Move just the review deadlines on a stopped disposable catalog.
        self.stop(self.process)
        with sqlite3.connect(self.root / "data" / "catalog.sqlite") as db:
            db.execute("UPDATE rollback_plans SET expires_at=unixepoch()-1")
            db.execute("UPDATE operation_plans SET expires_at=unixepoch()-1")
        self.start()

    def check_expired(self, plan_id, prefix):
        problem = self.cli("plan", "apply", plan_id, status=3)
        self.assertEqual((problem["status"], problem["code"], problem["exit_code"]),
                         (410, "plan_expired", 3))
        code, headers, raw = self.request("POST", prefix + plan_id + "/apply")
        self.assertEqual(code, 410)
        detail = json.loads(raw)
        self.assertEqual(detail["request_id"], headers["X-Request-Id"])
        self.assertEqual(detail["code"], problem["code"])
        self.assertEqual(detail["detail"], problem["message"])
        self.assertIn("new plan with a new request ID", detail["detail"])

    def test_plan_expired_after_restart(self):
        start = int(time.time())
        stale = self.cli(*self.rollback, "--save-plan")
        self.assertGreaterEqual(stale["expires_at"], start + 3600)
        self.assertLessEqual(stale["expires_at"], int(time.time()) + 3600)
        self.expire_saved_plans()
        self.check_expired(stale["plan_id"], "/api/v1/plans/")
        original = self.cli(*self.rollback, "--save-plan")
        self.assertEqual(original["plan_id"], stale["plan_id"])
        self.assertLessEqual(original["expires_at"], int(time.time()))
        self.assertIsNone(original["result"])
        fresh = self.cli(*self.rollback[:-1], "fresh", "--save-plan")
        self.assertNotEqual(fresh["plan_id"], stale["plan_id"])
        receipt = self.cli("plan", "apply", fresh["plan_id"])
        self.assertEqual(receipt["version"], 3)
        self.expire_saved_plans()
        self.assertEqual(self.cli("plan", "apply", fresh["plan_id"]), receipt)
        self.assertEqual(self.cli("plan", "show", fresh["plan_id"])["result"], receipt)
        self.assertEqual(len(self.cli("version", "list", files.REPO)), 3)

    def test_plan_template_expiry_and_replay(self):
        def post(path, data):
            status, _, raw = self.request("POST", "/api/v1/" + path, json.dumps(data),
                                          {"Content-Type": "application/json"})
            self.assertEqual(status, 200, raw)
            return json.loads(raw)

        rules = dict(max_file_bytes=1000, immutable=False, required_paths=[])
        post("templates", dict(name="base", base=0, description="Test", rules=rules))
        request = dict(action="template.create", target="planned", subject="base", base=1,
                       request_id="template-1")
        saved = post("operations/plans", request)
        self.assertEqual(self.cli("plan", "show", saved["plan_id"]), saved)
        self.expire_saved_plans()
        self.check_expired(saved["plan_id"], "/api/v1/operations/plans/")
        stale = post("operations/plans", request)
        self.assertEqual(stale["plan_id"], saved["plan_id"])
        self.assertLessEqual(stale["expires_at"], int(time.time()))
        fresh = post("operations/plans", dict(request, request_id="template-2"))
        applied = self.cli("plan", "apply", fresh["plan_id"])
        self.assertEqual(applied["result"]["version"], 0)
        self.expire_saved_plans()
        again = self.cli("plan", "apply", fresh["plan_id"])
        self.assertEqual(again["result"], applied["result"])
        self.assertEqual(again, self.cli("plan", "show", fresh["plan_id"]))

    def test_plan_stale_after_publish(self):
        plan = self.cli(*self.rollback, "--save-plan")
        self.publish_version(2, b"newer bytes")
        problem = self.cli("plan", "apply", plan["plan_id"], status=3)
        self.assertEqual((problem["status"], problem["code"]), (409, "version_conflict"))
        self.assertTrue(problem["request_id"])
        self.assertIn("new plan with a new request ID", problem["message"])
        self.assertEqual(self.cli("plan", "show", plan["plan_id"]), plan)
        self.assertEqual(self.cli("repo", "list"), [{"name": files.REPO, "head": 3, "group": False}])
        self.check_snapshot(3, {"artifact": b"newer bytes"})


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", type=Path, required=True, help="server-enabled pkgpod binary")
    parser.add_argument("--client-bin", type=Path, help="separate CLI-only pkgpod binary")
    files.options, remaining = parser.parse_known_args()
    files.options.bin = files.options.bin.resolve(strict=True)
    if files.options.client_bin:
        files.options.client_bin = files.options.client_bin.resolve(strict=True)
    # Reuse the Files fixture without rerunning its standalone scenario tests.
    loader = unittest.TestLoader()
    loader.testMethodPrefix = "test_plan_"
    unittest.main(argv=[__file__, *remaining], verbosity=2, testLoader=loader)
