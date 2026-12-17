#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Exercise the composite action on loopback pkgpod and a local gh protocol fixture."""

import argparse
import json
from pathlib import Path
import subprocess
import sqlite3
from contextlib import closing
import textwrap
import unittest

import files
import github_release
import github_session

ACTION = Path(__file__).resolve().parents[1] / ".github/actions/pkgpod-checks"
COMMAND = textwrap.dedent((ACTION / "action.yml").read_text().split("      run: |\n")[1])
SHA = "a"*40
SOURCE = "example/build"
TAG = "linux/v1"
GH = r'''#!/usr/bin/env python3
import json, os, sys
from pathlib import Path
from urllib.parse import urlsplit
assert not any(k.startswith("PKGPOD_") for k in os.environ)
assert sys.argv[1:5] == ["api", "--hostname", "github.com", "--method"]
method, url = sys.argv[5:7]
assert sys.argv[7] == "--include"
body = json.load(sys.stdin) if method != "GET" else None
root = Path(__file__).parent
state = root / "remote.json"
data = json.loads(state.read_text())
route = urlsplit(url).path.removeprefix("repos/example/build/")
data["history"].append(method + " " + route)
def send(content, code=200):
    state.write_text(json.dumps(data))
    print(f"HTTP/2 {code}\r\nContent-Type: application/json\r\n\r")
    print(json.dumps(content))
    sys.exit(0 if code < 400 else 1)
if data.get("fail") == route:
    send({}, data.pop("status"))
if route == "installation/repositories":
    send({"repositories":[{"id":data["id"], "full_name":"example/build", "private":data["private"]}]})
if route == "pulls/17":
    send({"state":data["state"],"head":{"sha":data["head"]}})
if route == "actions/runs/125":
    send(data["run"])
if route == "actions/runs/125/approvals":
    send(data["reviews"])
if route == "commits/" + "a"*40 + "/check-runs":
    send({"check_runs":data["checks"]})
if route == "check-runs" and method == "POST":
    data["checks"].append(dict(body,id=71,app={"id":355}))
    if data.pop("lost",False):
        send({},503)
    send(data["checks"][-1],201)
if route == "check-runs/71" and method == "PATCH":
    data["checks"][0].update(body)
    send(data["checks"][0])
if route == "issues/17/comments" and method=="GET":
    send(data["comments"])
if route == "issues/17/comments" and method=="POST":
    data["comments"].append(dict(body,id=81,user={"id":77}))
    send(data["comments"][-1],201)
if route == "issues/comments/81" and method=="PATCH":
    data["comments"][0].update(body)
    send(data["comments"][0])
if route == "releases/tags/linux%2Fv1":
    send({"draft":False,"tag_name":"linux/v1","id":1,"prerelease":False})
if route == "commits/refs%2Ftags%2Flinux%2Fv1":
    send({"sha":"a"*40})
if route == "releases/1/assets":
    send(json.loads((root / "assets.json").read_text()))
if route == "deployments/99":
    send(data["deployment"])
if route == "deployments/99/statuses":
    send(data["statuses"])
send({},404)
'''


class Integration:
    def configure(self):
        self.remote = self.root / "remote.json"
        self.config = self.root / "policy.json"
        self.request_file = self.root / "request.json"
        self.state = self.root / "journal"
        gh = self.root / "gh"
        gh.write_text(GH)
        gh.chmod(0o700)
        self.env.update(PATH=str(self.root)+":"+self.env["PATH"], GITHUB_ACTION_PATH=str(ACTION),
                        GITHUB_REPOSITORY=SOURCE, GITHUB_REPOSITORY_ID="34",
                        PKGPOD_SERVER=self.url, GITHUB_OUTPUT=str(self.root / "out"),
                        LINK_STATE=str(self.state), LINK_CONFIG=str(self.config), LINK_INSTALLATION="22")
        self.project = {"id": 34, "pkgpod": files.REPO, "workflow_id": 45, "publisher": "github-actions",
                        "branches": {"refs/heads/main": {"label_prefix": "ci-"}},
                        "features": ["checks", "comment", "branch", "environment", "deployment", "release", "candidate"],
                        "candidate": {"tag_prefix": "linux/", "bundle_prefix": "candidate-", "members": []},
                        "preview_branch": True, "close_grace_seconds": 60,
                        "preview_seconds": 1800, "required": [github_session.AMD, github_session.ARM],
                        "private_links": True, "environments": {"production": {
                            "id": 4, "channel": "stable", "minimum_approvals": 1, "tag_prefix": "linux/"}}}
        installation = {"enabled": True, "app_id": 355, "bot_id": 77, "repositories": {SOURCE: self.project}}
        self.config.write_text(json.dumps({"version": 1, "installations": {"22": installation}}))
        self.remote.write_text(json.dumps(dict(
            id=34, private=False, head=SHA, state="open", checks=[], comments=[], history=[], reviews=[],
            run=dict(id=125, workflow_id=45, repository={"id": 34}, run_attempt=1, run_number=12,
                     head_sha=SHA, head_branch=TAG, event="push", pull_requests=[{"number": 17}]))))

    def change(self, **changes):
        state = json.loads(self.remote.read_text())
        state.update(changes)
        self.remote.write_text(json.dumps(state))
        return state

    def invoke(self, request=None, mode="inspect", apply=True, error=None, pending=False):
        if request:
            self.request_file.write_text(json.dumps(request))
        env = dict(self.env, LINK_MODE=mode, LINK_APPLY=str(apply).lower(),
                   LINK_REQUEST=str(self.request_file) if request else "")
        response = subprocess.run(["bash", "-c", COMMAND], env=env, capture_output=True,
                                  text=True, timeout=files.TIMEOUT)
        if error:
            self.assertNotEqual(response.returncode, 0)
            self.assertIn(error, response.stderr)
            return
        self.assertEqual(response.returncode, int(pending), response.stderr + response.stdout)
        return json.loads(response.stdout)


class Check(Integration, github_session.Session):
    def setUp(self):
        super().setUp()
        branch = self._testMethodName == "test_default_branch"
        if not branch:
            self.env.update(GITHUB_REF="refs/pull/17/merge", GITHUB_EVENT_NAME="pull_request")
            self.plan = self.action("prepare")
            self.env["BUILD_PLAN"] = self.plan["plan"]
        self.action("finalize", BUILD_RECEIPTS=self.both())
        self.configure()
        self.change(run=dict(self.change()["run"], event="push" if branch else "pull_request",
                             head_branch="main"))
        self.check = dict(kind="checks", pr=17, sha=SHA, tested_sha=SHA, run_id=125, attempt=1,
                          request_id=self.plan["request-id"], passed=True)

    def test_default_branch(self):
        request = dict(kind="branch", sha=SHA, run_id=125, attempt=1,
                       request_id=self.plan["request-id"])
        first = self.invoke(request)
        self.assertEqual((first["status"], first["label"]), ("pinned", "ci-125"))
        self.assertEqual(self.invoke(request), first)
        self.assertEqual(self.posts, 1)

    def test_recover(self):
        self.assertEqual(self.invoke(mode="selection")["repository_id"], 34)
        self.assertEqual(self.invoke(self.check, apply=False)["status"], "passed")
        self.assertEqual(self.change()["checks"], [])
        self.change(lost=True)
        self.assertEqual(self.invoke(self.check, pending=True)["status"], "github-unavailable")
        self.assertEqual(self.invoke(mode="sync")["count"], 1)
        self.assertEqual(self.invoke(mode="sync")["count"], 0)
        self.invoke(self.check)
        remote = self.change()
        self.assertEqual(len(remote["checks"]), 1)
        self.assertEqual(len(remote["comments"]), 1)
        self.assertEqual(remote["history"].count("POST check-runs"), 1)
        public = json.dumps(remote["checks"] + remote["comments"])
        self.assertNotIn(self.url, public)
        self.assertNotIn(github_session.AMD, public)
        self.assertNotIn(files.REPO, public)
        self.assertEqual(self.posts, 1)
        self.change(head="b"*40)
        self.assertEqual(self.invoke(self.check)["status"], "superseded")
        self.assertEqual(self.change()["comments"], remote["comments"])

    def test_preview_retention(self):
        first = self.invoke(self.check)
        ref = first["branch"]
        listed = lambda: [r["name"] for r in self.cli("branch", "list", files.REPO)["refs"]]
        self.assertIn(ref, listed())
        with closing(sqlite3.connect(self.state / "links.sqlite")) as db, db:
            db.execute("UPDATE previews SET expires=1")
        self.change(state="closed")
        self.cli("bundle", "create", "held", "--pin", f"{files.REPO}@1")
        self.assertEqual(self.invoke(mode="sweep")["retired"], 0)
        self.assertIn(ref, listed())

    def test_selection_and_closure(self):
        self.env["LINK_INSTALLATION"] = "33"
        self.invoke(mode="selection", error="disabled")
        self.env["LINK_INSTALLATION"] = "22"
        self.change(id=99)
        self.invoke(mode="selection", error="selection changed")
        self.change(id=34, private=True)
        self.invoke(self.check)
        self.assertIn(self.url, self.change()["comments"][0]["body"])
        self.change(state="closed")
        self.assertEqual(self.invoke(mode="sweep")["count"], 1)
        remote = self.change()
        self.assertEqual(len(remote["comments"]), 1)
        self.assertIn("expired", remote["comments"][0]["body"])
        self.assertNotIn(self.url, str(remote["comments"] + remote["checks"]))
        with closing(sqlite3.connect(self.state / "links.sqlite")) as db, db:
            db.execute("UPDATE previews SET expires=1")
        self.assertEqual(self.invoke(mode="sweep")["retired"], 1)
        self.assertEqual(len(self.cli("branch", "list", files.REPO)["refs"]), 1)
        self.assertEqual(self.posts, 1)


class Promotion(Integration, github_release.Release):
    def setUp(self):
        super().setUp()
        receipt = self.tool("backup", "--repository", files.REPO, "--expected-version", "0")
        self.configure()
        self.release = dict(kind="release", tag=TAG, sha=SHA, version=1,
                            manifest_sha256=receipt["manifest-sha256"])

    def test_release(self):
        self.change(fail="installation/repositories", status=429)
        self.assertEqual(self.invoke(self.release, pending=True)["status"], "rate-limited")
        self.change(fail=None)
        self.assertEqual(self.invoke(mode="sync")["count"], 1)
        result = self.invoke(self.release)
        self.assertEqual((result["status"], result["assets"]), ("matched", 2))
        freeze = dict(self.release, kind="candidate")
        self.assertEqual(self.invoke(freeze, apply=False)["status"], "ready")
        candidate = self.invoke(freeze)
        self.assertEqual(candidate["status"], "frozen")
        self.assertEqual(self.invoke(freeze), candidate)
        self.assertEqual(len(self.cli("bundle", "list")), 1)
        self.assets[0]["digest"] = "sha256:" + "b"*64
        self.write_metadata()
        self.invoke(self.release, error="differs from the reviewed manifest")
        self.assertEqual(len(self.cli("version", "list", files.REPO)), 1)
        self.assertTrue(all(h.startswith("GET ") for h in self.change()["history"]))

    def plan_request(self, bundle, base, action):
        plan = dict(action=action, target="stable", subject=bundle["name"], base=base,
                    request_id=f"approval-{base}")
        status, _, raw = self.request("POST", "/api/v1/operations/plans", json.dumps(plan),
                                      {"Content-Type": "application/json"})
        self.assertEqual(status, 200, raw)
        return dict(self.release, kind="environment", environment="production", run_id=125, attempt=1,
                    plan_id=json.loads(raw)["plan_id"], action=action, bundle=bundle["name"],
                    digest=bundle["digest"], base=base)

    def test_environment(self):
        previous = self.cli("bundle", "create", "previous", "--pin", f"{files.REPO}@1")
        candidate = self.cli("bundle", "create", "candidate", "--pin", f"{files.REPO}@1")
        self.cli("channel", "promote", "stable", "--bundle", "previous", "--expected-generation", "0")
        promotion = self.plan_request(candidate, 1, "channel.promote")
        self.invoke(promotion, error="approval required")
        reviews = [{"state": "approved", "user": {"id": 8},
                    "environments": [{"name": "production", "id": 4}]}]
        self.change(reviews=reviews)
        self.invoke(dict(promotion, digest="0"*64), error="changed plan")
        self.assertEqual(self.invoke(promotion, apply=False)["status"], "ready")
        self.assertEqual(self.cli("channel", "show", "stable")["generation"], 1)
        applied = self.invoke(promotion)
        self.assertEqual((applied["deployment"], applied["generation"]), ("pending", 2))
        self.assertEqual(self.invoke(promotion), applied)
        deployment = dict(promotion, kind="deployment", deployment_id=99)
        link = {k: promotion[k] for k in ("plan_id", "digest", "bundle")}
        self.change(deployment=dict(id=99, payload=link, environment="production", sha=SHA), statuses=[])
        self.assertEqual(self.invoke(deployment, pending=True)["status"], "pending")
        rollback = self.plan_request(previous, 2, "channel.rollback")
        self.assertEqual(self.invoke(rollback)["generation"], 3)
        self.change(statuses=[dict(state="success", created_at="2025-01-01T00:00:00Z", id=9)])
        self.assertEqual(self.invoke(mode="sync")["count"], 1)
        self.assertEqual(self.invoke(deployment)["generation"], 2)
        records = self.invoke(mode="status")["records"]
        states = {r["generation"]: r["deployment"] for r in records if r["kind"] == "environment"
                  and r["status"] == "applied"}
        self.assertEqual(states, {2: "success", 3: "pending"})
        self.assertEqual(self.cli("channel", "show", "stable")["bundle"], previous)
        self.assertEqual(self.invoke(promotion), applied)
        self.assertEqual(self.cli("channel", "show", "stable")["generation"], 3)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", required=True, type=Path)
    files.options = parser.parse_args()
    files.options.bin = files.options.bin.resolve(strict=True)
    files.options.client_bin = None
    tests = unittest.TestSuite(cls(test) for cls in (Check, Promotion)
                               for test in vars(cls) if test.startswith("test_"))
    if not unittest.TextTestRunner(verbosity=2).run(tests).wasSuccessful():
        raise SystemExit(1)
