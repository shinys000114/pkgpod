#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Delegated credentials against a disposable local server."""
import argparse
import json
import io
import tarfile
import apt
import registry_pypi
import mcp
from pathlib import Path
import secrets
import subprocess
import time
import unittest
from urllib.request import Request, urlopen
from urllib.error import HTTPError
import identity


class Delegations(identity.Identity):
    def setUp(self):
        super().setUp()
        self.admin = self.login("owner", self.password)
        for repo in ("builds", "docs", "hidden"):
            self.cli(self.admin, "repo", "create", repo)
        self.file = self.root / "artifact"
        self.file.write_bytes(b"v1")

    def issue(self, *args, owner=None, status=0):
        return self.cli(owner or self.admin, "token", "delegate", "--name", "agent",
                        "--repo", "builds", *args, status=status)

    def publish(self, token, name, version, request, status=0):
        return self.cli(token, "file", "publish", "builds", "--put", f"{name}={self.file}",
                        "--expected-version", str(version), "--request-id", request, status=status)

    def test_apt_refresh(self):
        def post(token, path, payload, expected):
            request = Request(self.url + "/api/v1/" + path, data=json.dumps(payload).encode(),
                              headers={"Authorization": "Bearer " + token,
                                       "Content-Type": "application/json"})
            try:
                with urlopen(request, timeout=240) as response:
                    self.assertEqual(response.status, expected)
                    return json.load(response)
            except HTTPError as err:
                self.assertEqual(err.code, expected)
                err.close()

        admin = self.admin
        self.file.write_bytes(apt.package(self.root, "demo", "amd64", "one"))
        self.publish(admin, "pool/main/main/demo.deb", 0, "initial")
        post(admin, "keys", {"id": "archive", "uid": "Test <test@example.test>"}, 200)
        self.cli(admin, "distribution", "publish", "builds", "--version", "1", "--public",
                 "--format", "deb", "--host", self.url.split("//")[1], "--prefix", "apt",
                 "--key", "archive", "--repo-key", "--suite", "main", "--additional-suite", "dev")
        args = ("--allow", "artifact.create", "--publish-package", "deb:demo")
        scope = ("--prefix", "pool/main/dev")
        refresh = ("--allow", "apt.refresh")
        self.issue(*args, *refresh, status=2)
        self.issue(*args, *scope, *refresh, "--repo", "docs", status=2)
        plain = self.issue(*args, *scope)["token"]
        first, second = [self.issue(*args, *scope, *refresh)["token"] for _ in range(2)]
        route = "repos/builds/distribution/refresh"
        self.publish(first, "pool/main/main/blocked.deb", 1, "blocked", status=7)
        self.publish(first, "pool/main/dev/new.deb", 1, "second")
        for token in (plain, second, admin):
            post(token, route, {"version": 2}, 403)
        post(first, route, {"version": 1}, 409)
        post(first, "repos/docs/distribution/refresh", {"version": 2}, 403)
        post(first, "repos/builds/distribution", {}, 403)
        for _ in range(2):
            self.assertEqual(post(first, route, {"version": 2}, 200), {"version": 2})
        for suite in ("main", "dev"):
            with urlopen(self.url + f"/apt/dists/{suite}/main/binary-amd64/Packages") as result:
                self.assertIn(f"Filename: pool/main/{suite}/".encode(), result.read())
        self.publish(admin, "pool/main/dev/other.deb", 2, "other")
        post(first, route, {"version": 3}, 403)
        self.publish(first, "pool/main/dev/later.deb", 3, "later")
        post(first, route, {"version": 4}, 403)

    def test_scope(self):
        args = ("--repo", "docs", "--prefix", "reports", "--allow", "artifact.create",
                "--network", "127.0.0.0/8", "--upload-bytes", "3")
        preview = self.issue(*args, "--preview")
        self.assertEqual(sum(d["allowed"] for d in preview), 4)
        self.assertEqual(self.cli(self.admin, "token", "delegated"), [])
        token = self.issue(*args)["token"]
        self.assertEqual([r["name"] for r in self.cli(token, "repo", "list")], ["builds", "docs"])
        self.cli(token, "user", "list", status=7)
        self.publish(token, "reports-old/item", 0, "outside", status=7)
        self.publish(token, "reports/item", 0, "one")
        self.publish(token, "reports/item", 0, "one")
        self.file.write_bytes(b"2")
        self.publish(token, "reports/item", 1, "replace", status=7)
        self.publish(token, "reports/another", 1, "two")
        self.publish(token, "reports/third", 2, "budget", status=7)
        item, = self.cli(self.admin, "token", "delegated")
        self.assertEqual(item["published_bytes"], 3)
        self.assertEqual(item["last_ip"], "127.0.0.1")
        self.assertEqual(self.cli(self.admin, "token", "list"), [])
        tid = item["id"]
        for path, allowed in [("reports/item", True), ("reports2/item", False)]:
            decision = self.cli(self.admin, "auth", "can-i", "artifact.create",
                                "--repo", "docs", "--token-id", tid, "--path", path, "--explain")
            self.assertEqual(decision["allowed"], allowed)
        self.assertEqual(preview, self.cli(self.admin, "token", "permissions", tid))
        self.cli(self.admin, "token", "restrict", tid, "--remove-action", "artifact.overwrite", status=2)
        self.cli(self.admin, "token", "restrict", tid, "--remove-action", "artifact.create",
                 "--remove-repo", "builds")
        self.assertEqual([r["name"] for r in self.cli(token, "repo", "list")], ["docs"])
        new = self.cli(self.admin, "token", "rotate", tid)["token"]
        self.cli(token, "repo", "list", status=7)
        self.cli(new, "repo", "list")
        self.assertTrue(self.cli(self.admin, "token", "history", tid))
        item, = self.cli(self.admin, "token", "delegated")
        self.cli(self.admin, "token", "retire", item["id"])
        self.cli(new, "repo", "list", status=7)

    def test_rotation_chain(self):
        a = self.admin
        original = self.issue()["token"]
        item, = self.cli(a, "token", "delegated")
        self.cli(original, "doctor", status=7)
        new = self.cli(a, "token", "rotate", item["id"], "--grace-seconds", "300")["token"]
        self.cli(new, "repo", "list")
        events = self.cli(a, "token", "history", item["id"])
        successor, = [e["operation"] for e in events if e["event"] == "successor"]
        self.assertIn("denied", [e["event"] for e in events])
        self.cli(a, "token", "retire", successor, "--family")
        for value in (new, original):
            self.cli(value, "repo", "list", status=7)

    def test_profiles(self):
        path = self.root / "profiles.json"
        def invoke(*args, **env):
            return subprocess.run(
                [identity.options.client_bin or identity.options.bin, "--json", *args],
                env=dict(self.env, PKGPOD_PROFILES=str(path), **env),
                capture_output=True, text=True, timeout=identity.TIMEOUT)
        self.assertEqual(invoke("profile", "add", "stage", self.url).returncode, 0)
        self.assertEqual(invoke("profile", "use", "stage").returncode, 0)
        self.assertNotEqual(invoke("repo", "list", PKGPOD_TOKEN=self.admin).returncode, 0)
        result = invoke("repo", "list", PKGPOD_TOKEN_STAGE=self.admin)
        self.assertEqual(result.returncode, 0)
        self.assertEqual(len(json.loads(result.stdout)), 3)
        self.assertNotIn(self.admin, path.read_text())

    def test_transfer(self):
        f = self.root / "definitions.json"
        a = self.admin
        self.assertEqual(self.cli(a, "settings", "export", "--output", f)["repositories"], 3)
        data = json.loads(f.read_text())
        self.assertNotIn(a, f.read_text())
        data["repositories"][0]["name"] = "four"
        f.write_text(json.dumps(data))
        args = ("config", "import", f, "--include-grants")
        for _ in range(2):
            self.assertEqual(self.cli(a, *args, "--dry-run")["create"], ["four"])
        self.assertEqual(self.cli(a, *args, "--apply")["create"], ["four"])
        self.assertEqual(self.cli(a, *args)["create"], [])
        data["repositories"][0]["approval_required"] = not data["repositories"][0]["approval_required"]
        f.write_text(json.dumps(data))
        self.assertEqual(self.cli(a, *args)["conflicts"], ["four"])

    def test_inspect(self):
        a = self.admin
        self.assertEqual(self.cli(a, "doctor", "repo", "builds")["repositories"][0]["head"], 0)
        self.assertEqual(self.cli(a, "distribution", "check", "builds")["checks"][0]["status"], "info")
        self.assertFalse(self.cli(a, "auth", "explain", "--anonymous", "--repo", "builds")["repositories"][0]["current"]["read"])
        self.cli(self.issue()["token"], "doctor", status=7)
        self.publish(a, "file", 0, "inspect")
        usage = self.cli(a, "doctor", "storage")
        self.assertEqual(usage["logical_bytes"], 2)
        self.assertEqual(usage["estimate"]["additional_logical_bytes_30d"], 8)
        proof = self.cli(a, "package", "provenance", "builds", "file", "--version", "1", "--local", self.file)
        self.assertEqual(proof["introduced"], 1)
        self.assertTrue(proof["local_verified"])
        self.assertTrue(self.cli(a, "events", "--repo", "builds")["events"])

    def test_team(self):
        a = self.admin
        pwd = secrets.token_urlsafe(24)
        self.cli(a, "user", "create", "worker", "--password-stdin", password=pwd)
        worker = self.login("worker", pwd)
        self.cli(a, "team", "create", "ops")
        self.cli(a, "team", "set-members", "ops", "--member", "worker")
        def grant(role):
            self.cli(a, "repo", "set-grants", "builds", "--grant", "team:ops:" + role,
                     "--grant", "user:worker:publisher")
        grant("reader")
        row, = self.cli(a, "auth", "impact", "--user", "worker", "--remove-team", "ops", "--repo", "builds")["repositories"]
        self.assertTrue(row["after"]["publish"])
        self.cli(worker, "auth", "explain", "--user", "worker", status=7)
        args = ("--team", "ops", "--allow", "artifact.create")
        self.issue(*args, owner=worker, status=7)
        grant("publisher")
        personal = self.issue(*args, owner=worker)["token"]
        self.cli(a, "service", "set", "robot", "--kind", "service", "--owner-type", "team",
                 "--owner", "ops", "--repo", "builds", "--role", "publisher",
                 "--expires-at", str(int(time.time()) + 7200), "--expected-revision", "0")
        robot = self.issue(*args, "--service", "robot")["token"]
        self.publish(personal, "first", 0, "first")
        self.publish(robot, "second", 1, "second")
        grant("reader")
        for token in (personal, robot):
            self.publish(token, "blocked", 2, "blocked", status=7)
        self.cli(a, "team", "set-members", "ops", "--clear")
        for token in (personal, robot):
            self.cli(token, "repo", "list", status=7)

    def test_download_and_expiry(self):
        self.publish(self.admin, "docs/file", 0, "docs")
        self.publish(self.admin, "docs-old/file", 1, "private")
        reader = self.issue("--prefix", "docs")["token"]
        downloader = self.issue("--prefix", "docs", "--preset", "downloader")["token"]
        def download(token, path):
            url = self.url + "/api/v1/repos/builds/download?path=" + path
            try:
                with urlopen(Request(url, headers={"Authorization": "Bearer " + token}), timeout=10) as response:
                    return response.read()
            except HTTPError as error:
                self.assertIn(error.code, (403, 404))
                error.close()
                return None
        self.assertIsNone(download(reader, "docs/file"))
        self.assertEqual(download(downloader, "docs/file"), b"v1")
        self.assertIsNone(download(downloader, "docs-old/file"))
        token = self.issue("--idle-seconds", "1")["token"]
        time.sleep(1.1)
        self.cli(token, "repo", "list", status=7)
        self.assertEqual(len(self.cli(self.admin, "token", "delegated")), 2)

    def test_agent_limits(self):
        self.issue("--type", "mcp", "--mcp-utc-hour", "0", "--mcp-utc-hour", "0", status=2)
        self.issue("--mcp-concurrency", "2", status=2)
        hour = (time.gmtime().tm_hour + 8) % 24
        closed = self.issue("--type", "mcp", "--mcp-utc-hour", str(hour))["token"]
        self.cli(closed, "mcp", "doctor", status=7)
        token = self.issue("--type", "mcp", "--preset", "historian", "--mcp-concurrency", "2",
                           "--requests-per-minute", "1")["token"]
        info = self.cli(token, "mcp", "doctor")
        self.assertIn("artifact_history", info["tools"])
        self.assertEqual(info["delegation"]["pkgpod/concurrency"], 2)
        msg = dict(jsonrpc="2.0", id=1, method="tools/call",
                   params=dict(name="repository_list", arguments={}))
        def execute():
            req = Request(self.url + "/mcp/local", data=json.dumps(msg).encode(),
                          headers={"Authorization": "Bearer " + token, "Content-Type": "application/json"})
            with urlopen(req, timeout=20) as response:
                self.assertIn("result", json.load(response))
        execute()
        # Permit a UTC minute rollover between consecutive calls.
        for _ in range(2):
            try:
                execute()
            except HTTPError as e:
                self.assertEqual(e.code, 429)
                self.assertGreater(int(e.headers["Retry-After"]), 0)
                e.close()
                break
        else:
            self.fail("Expected HTTP 429")

    def test_tools(self):
        token = self.issue("--type", "mcp", "--tool", "repository_list")["token"]
        self.cli(token, "repo", "list", status=7)
        messages = [("tools/list", {}), ("tools/call", {"name": "repository_list"}),
                    ("tools/call", {"name": "artifact_search"})]
        data = "".join(json.dumps(dict(jsonrpc="2.0", id=n, method=method, params=params)) + "\n"
                       for n, (method, params) in enumerate(messages))
        proc = subprocess.run([identity.options.client_bin or identity.options.bin, "--server", self.url,
                               "mcp", "--stdio"], input=data, capture_output=True, text=True,
                              env=dict(self.env, PKGPOD_TOKEN=token), timeout=30)
        self.assertEqual(proc.returncode, 0)
        tools, result, denied = map(json.loads, proc.stdout.splitlines())
        self.assertEqual([t["name"] for t in tools["result"]["tools"]], ["repository_list"])
        self.assertIn("builds", str(result["result"]))
        self.assertNotIn("hidden", str(result))
        self.assertIn("error", denied)
        item, = self.cli(self.admin, "token", "delegated")
        events = self.cli(self.admin, "token", "history", item["id"])
        self.assertEqual([e["operation"] for e in events if e["event"] == "tool"], ["repository_list"])

    def test_packages(self):
        def archive(path, data):
            raw = io.BytesIO()
            with tarfile.open(mode="w:gz", fileobj=raw) as tar:
                info = tarfile.TarInfo(path)
                info.size = len(data)
                tar.addfile(info, io.BytesIO(data))
            return raw.getvalue()

        args = ("--allow", "artifact.create", "--publish-package")
        self.issue(*args, "deb:demo", "--allow", "artifact.overwrite", status=2)
        self.file.write_bytes(apt.package(self.root, "real-demo", "all", "fixture"))
        for selector in ("deb:another", "deb:real-demo:amd64"):
            self.publish(self.issue(*args, selector)["token"], "pool/main/another.deb", 0,
                         "reject", status=7)
        packages = [
            ("deb:real-demo:all", "pool/main/real.deb", self.file.read_bytes()),
            ("pypi:demo-pkg", "demo_pkg-1.0-py3-none-any.whl", registry_pypi.wheel("demo_pkg", "1.0", "")),
            ("helm:sample", "sample-1.0.0.tgz",
             archive("sample/Chart.yaml", b"apiVersion: v2\nname: sample\nversion: 1.0.0\n")),
            ("cargo:demo", "demo-1.0.0.crate",
             archive("demo-1.0.0/Cargo.toml", b'[package]\nname="demo"\nversion="1.0.0"\n')),
        ]
        for i, (selector, path, data) in enumerate(packages):
            self.file.write_bytes(data)
            token = self.issue(*args, selector)["token"]
            self.publish(token, path, i, "package-" + str(i))
            self.publish(token, path, i+1, "replace-" + str(i), status=7)

    def test_review(self):
        password = secrets.token_urlsafe(20)
        self.cli(self.admin, "user", "create", "reviewer", "--password-stdin", password=password)
        reviewer = self.login("reviewer", password)
        self.cli(self.admin, "repo", "set-grants", "builds", "--grant", "user:reviewer:approver")
        self.publish(self.admin, "a", 0, "one")
        self.publish(self.admin, "b", 1, "two")
        token = self.issue("--type", "mcp", "--allow", "version.rollback.plan",
                           "--allow", "version.rollback.apply", "--tool", "plan_create",
                           "--tool", "plan_apply")["token"]
        with mcp.Mcp.session(self, token) as (_, _, tools):
            self.assertEqual(tools, {})
        with mcp.Mcp.session(self, token, "--plan-repo", "builds",
                             "--apply-repo", "builds") as (_, tool, tools):
            self.assertEqual(set(tools), {"plan_create", "plan_apply"})
            plan = tool("plan_create", repo="builds", base=2, target=1, request_id="restore")
            self.assertTrue(plan["review"]["required"])
            args = dict(repo="builds", plan_id=plan["plan_id"])
            self.assertEqual(tool("plan_apply", **args, error=True)["code"], "approval_required")
            self.cli(reviewer, "plan", "approve", plan["plan_id"])
            self.assertEqual(tool("plan_apply", **args)["version"], 3)

    def test_limits(self):
        for args in [("--allow", "artifact.delete", "--type", "mcp"),
                     ("--allow", "artifact.delete", "--type", "package"),
                     ("--prefix", "../bad"), ("--tool", "plan_apply", "--type", "mcp")]:
            self.issue(*args, status=2)
        for args in [("--network", "192.0.2.0/24"), ("--type", "package")]:
            self.cli(self.issue(*args)["token"], "repo", "list", status=7)
        token = self.issue("--requests-per-minute", "1")["token"]
        self.cli(token, "repo", "list")
        self.cli(token, "repo", "list", status=7)
        p = self.issue("--package", "oci:tools/image", "--package", "npm:@org/pkg",
                       "--package", "maven:org.example", "--preview")
        self.assertEqual({r["path"] for r in p}, {"oci/tools/image/@", "private/npm/@org/pkg",
                                                "private/maven/org/example/@"})


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", type=Path, required=True)
    parser.add_argument("--client-bin", type=Path)
    identity.options = parser.parse_args()
    suite = unittest.TestSuite(Delegations(t) for t in Delegations.__dict__ if t.startswith("test_"))
    if not unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful():
        raise SystemExit(1)
