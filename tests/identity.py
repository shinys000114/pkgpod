#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Run the authenticated Files workflow on a fresh, loopback-only instance."""

import argparse
from hashlib import sha256
from http.cookiejar import CookieJar
import json
import os
from pathlib import Path
import secrets
import selectors
import subprocess
import tempfile
import unittest
from urllib.parse import urlsplit
from urllib.request import HTTPCookieProcessor, ProxyHandler, Request, build_opener


TIMEOUT = 30
REPO = "builds"


class Identity(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix="pkgpod-identity-")
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        data = self.root / "data"
        self.env = {k: v for k, v in os.environ.items() if not k.startswith("PKGPOD_")}
        self.env.update(NO_PROXY="127.0.0.1", no_proxy="127.0.0.1")
        self.password = secrets.token_urlsafe(24)
        init = subprocess.run(
            [options.bin, "init", "--data-dir", data, "--admin", "owner", "--password-stdin"],
            input=self.password + "\n", text=True, capture_output=True,
            env=self.env, timeout=TIMEOUT,
        )
        self.assertEqual(init.returncode, 0, "failed to initialize the local instance")
        server = subprocess.Popen(
            [options.bin, "serve", "--listen", "127.0.0.1:0", "--data-dir", data,
             *getattr(self, "server_args", [])],
            env=self.env, stdout=subprocess.PIPE, text=True,
        )
        self.addCleanup(self.stop, server)
        with selectors.DefaultSelector() as ready:
            ready.register(server.stdout, selectors.EVENT_READ)
            self.assertTrue(ready.select(TIMEOUT), "server startup timed out")
            self.url = server.stdout.readline().strip().rstrip("/")
        address = urlsplit(self.url)
        self.assertEqual((address.scheme, address.hostname), ("http", "127.0.0.1"))
        self.assertTrue(address.port)

    @staticmethod
    def stop(server):
        if server.poll() is None:
            server.terminate()
        try:
            server.wait(timeout=TIMEOUT)
        except subprocess.TimeoutExpired:
            server.kill()
            server.wait(timeout=TIMEOUT)
        server.stdout.close()

    def cli(self, token, *args, password=None, status=0):
        env = self.env.copy()
        if token:
            env["PKGPOD_TOKEN"] = token
        result = subprocess.run(
            [options.client_bin or options.bin, "--server", self.url, "--json", *args],
            input=None if password is None else password + "\n",
            env=env, text=True, capture_output=True, timeout=TIMEOUT,
        )
        # Authentication and token issuance return private data in stdout.
        # Report only the command and exit status, even on an assertion failure.
        self.assertEqual(result.returncode, status, f"CLI command {args[0]}")
        return json.loads(result.stderr if status else result.stdout)

    def login(self, name, password):
        issued = self.cli(None, "login", "--name", name, "--password-stdin", password=password)
        self.assertTrue(issued["token"])
        self.assertGreater(issued["expires_at"], 0)
        return issued["token"]

    def test_directories(self):
        admin = self.login("owner", self.password)
        password = secrets.token_urlsafe(24)
        self.cli(admin, "user", "create", "author", "--password-stdin", password=password)
        user = self.login("author", password)
        self.cli(admin, "repo", "create", REPO)
        self.cli(admin, "team", "create", "reporters")
        self.cli(admin, "team", "set-members", "reporters", "--member", "author")
        sample = self.root / "sample"
        sample.write_bytes(b"sample")
        self.cli(admin, "file", "publish", REPO, "--expected-version", "0", "--request-id", "day1",
                 "--put", f"reports/summary={sample}", "--put", f"reports-old/summary={sample}")
        rules = self.cli(admin, "repo", "set-paths", REPO, "--revision", "0",
                         "--grant", "team:reporters:reader:reports",
                         "--grant", "user:author:publisher:reports/daily")
        self.assertEqual(self.cli(admin, "repo", "paths", REPO), rules)
        # A failure on the second insert must roll back both the deletion
        # of the previous rules and the first successful insert.
        replace = ("repo", "set-paths", REPO, "--revision")
        change = ("--grant", "team:reporters:publisher:new")
        bad = self.cli(admin, *replace, "1", *change, "--grant", "team:missing:reader:other", status=2)
        self.assertEqual(bad["code"], "invalid_input")
        self.cli(admin, *replace, "0", *change, status=3)
        self.assertEqual(self.cli(admin, "repo", "paths", REPO), rules)
        self.assertEqual(len(self.cli(user, "repo", "paths", REPO)["grants"]), 2)
        issued = self.cli(user, "token", "create", REPO, "--role", "publisher", "--ttl-seconds", "600")
        token = issued["token"]
        context = self.cli(token, "whoami", "--details")
        self.assertEqual((context["account_role"], context["token_role"], context["request_role"]),
                         ("user", "publisher", "path_publisher"))
        self.assertFalse(context["rights"]["publish"])
        self.assertEqual([h["file"]["path"] for h in self.cli(token, "search", "summary")], ["reports/summary"])
        # The first sorted path is outside the team's scope. Count only visible matches.
        visible = self.cli(token, "search", "reports", "--mode", "prefix", "--limit", "1")
        self.assertEqual([h["file"]["path"] for h in visible], ["reports/summary"])
        self.assertEqual(self.cli(token, "search", "reports-old/summary", "--mode", "exact"), [])
        window = self.cli(token, "file", "list", REPO, "--limit", "1")
        self.assertEqual([f["path"] for f in window["files"]], ["reports/summary"])
        op = ["file", "publish", REPO, "--put", f"reports/daily/new={sample}",
              "--expected-version", "1", "--request-id", "daily"]
        self.assertEqual(self.cli(token, *op)["version"], 2)
        self.assertEqual([e["path"] for e in self.cli(user, "file", "list", REPO)["files"]],
                         ["reports/daily/new", "reports/summary"])
        self.cli(admin, "repo", "set-paths", REPO, "--revision", "1",
                 "--grant", "team:reporters:reader:reports/daily")
        self.assertEqual([e["path"] for e in self.cli(token, "file", "list", REPO)["files"]],
                         ["reports/daily/new"])
        context = self.cli(token, "whoami", "--details")
        tail = self.cli(token, "file", "list", REPO, "--limit", "1", "--repo-version", "2",
                        "--after", "reports/daily/new")
        self.assertEqual(tail["files"], [])
        self.assertEqual((context["request_role"], context["token_role"]), ("path_reader", "publisher"))
        self.assertFalse(context["rights"]["read"])

    def test_file_exchange_uses_current_path_grants(self):
        admin = self.login("owner", self.password)
        password = secrets.token_urlsafe(24)
        self.cli(admin, "user", "create", "author", "--password-stdin", password=password)
        author = self.login("author", password)
        self.cli(admin, "repo", "create", REPO)
        tree = self.root / "input"
        tree.mkdir()
        (tree / "one").write_bytes(b"one")
        (tree / "two").write_bytes(b"two")
        self.cli(admin, "file", "publish", REPO, "--expected-version", "0", "--request-id", "initial",
                 "--put", f"hidden/file={tree / 'one'}")
        self.cli(admin, "repo", "set-paths", REPO, "--revision", "0",
                 "--grant", "user:author:publisher:visible")
        token = self.cli(author, "token", "create", REPO, "--role", "publisher", "--ttl-seconds", "600")["token"]
        command = ["file", "import", tree, "builds:/visible/", "--batch-size", "1", "--expected-version", "1"]
        digest = self.cli(token, *command)["plan"]["digest"]
        apply = [*command, "--apply", digest]
        self.assertEqual(self.cli(token, *apply)["plan"]["completed_version"], 3)
        self.assertEqual(self.cli(token, *apply)["plan"]["replayed"], 2)
        other = ["file", "import", tree, "builds:/hidden/", "--expected-version", "3"]
        plan = self.cli(token, *other)
        self.assertEqual(plan["remote"]["files"], 0)
        self.cli(token, *other, "--apply", plan["plan"]["digest"], status=7)
        self.cli(admin, "repo", "set-paths", REPO, "--revision", "1",
                 "--grant", "user:author:reader:visible")
        self.cli(token, *apply, status=7)
        output = self.root / "output"
        export = ["file", "export", "builds:/", output]
        preview = self.cli(token, *export)
        self.assertEqual(preview["remote"]["files"], 2)
        self.cli(token, *export, "--apply", preview["plan"]["digest"])
        self.assertFalse((output / "hidden").exists())
        comparison = self.cli(token, "file", "compare", output, "builds:/", "--verify", "--check")
        self.assertEqual(comparison["verified_bodies"], 2)
        self.assertEqual(self.cli(admin, "file", "list", REPO)["version"], 3)

    def test_console_session(self):
        browser = build_opener(ProxyHandler({}), HTTPCookieProcessor(CookieJar()))

        def call(path, payload=None):
            req = Request(
                self.url + "/api/v1/auth/" + path,
                data=None if payload is None else json.dumps(payload).encode(),
                headers={"Content-Type": "application/json", "Origin": self.url},
            )
            with browser.open(req, timeout=TIMEOUT) as response:
                return json.load(response)

        session = call("login", {"name": "owner", "password": self.password})
        self.assertEqual(session["name"], "owner")
        self.assertTrue(session["admin"])
        self.assertFalse(session["dev"])
        self.assertEqual(call("me"), session)
        self.assertEqual(call("context"), {
            "name":"owner", "account_role":"administrator", "request_role":"administrator",
            "token_role":None, "repo":None, "rights":None,
        })
        self.assertTrue(call("logout", {})["ok"])

    def test_separate_protection_roles(self):
        admin = self.login("owner", self.password)
        password = secrets.token_urlsafe(24)
        self.cli(admin, "user", "create", "editor", "--password-stdin", password=password)
        editor = self.login("editor", password)
        self.cli(admin, "repo", "create", REPO)
        self.cli(admin, "team", "create", "review")
        self.cli(admin, "team", "set-members", "review", "--member", "editor")
        self.cli(admin, "repo", "set-grants", REPO,
                 "--grant", "team:review:unprotect",
                 "--grant", "user:editor:permanent_delete")
        rights = self.cli(editor, "repo", "access", REPO)
        self.assertTrue(rights["unprotect"] and rights["permanent_delete"])
        self.assertFalse(rights["manage"] or rights["maintain"] or rights["publish"])
        people = self.cli(admin, "people", "--team", "review")
        row, = people["repositories"]
        detail, = row["grants"]
        self.assertTrue(detail["rights"]["unprotect"] and detail["change_approval"])
        self.assertFalse(detail["permanent_delete"])
        details = self.cli(admin, "repo", "grants", REPO, "--details")
        self.assertIn(detail, details)
        self.assertEqual([d["grant"] for d in details], self.cli(admin, "repo", "grants", REPO))
        reserved, = [d for d in details if d["grant"]["subject"] == "user"]
        self.assertTrue(reserved["rights"]["permanent_delete"] and reserved["permanent_delete"])
        self.assertFalse(reserved["change_approval"])

        policy = ("repo", "set-policy", REPO, "--approval-required")
        self.cli(admin, *policy, "true")
        self.assertFalse(self.cli(editor, *policy, "false")["approval_required"])
        self.cli(admin, *policy, "true")
        self.cli(admin, "team", "set-members", "review", "--clear")
        rights = self.cli(editor, "repo", "access", REPO)
        self.assertTrue(rights["permanent_delete"] and rights["approval_required"])
        self.assertFalse(rights["unprotect"])
        self.cli(editor, *policy, "false", status=7)
        self.assertTrue(self.cli(admin, "repo", "access", REPO)["approval_required"])

    def test_team_publication_and_approved_release(self):
        admin = self.login("owner", self.password)
        self.assertEqual(self.cli(admin, "whoami"),
                         {"name": "owner", "admin": True, "dev": False})
        users = {}
        for name in ["builder", "manager", "reviewer"]:
            password = secrets.token_urlsafe(24)
            user = self.cli(admin, "user", "create", name, "--password-stdin", password=password)
            self.assertEqual(user, {"name": name, "admin": False, "enabled": True})
            users[name] = self.login(name, password)
        self.assertCountEqual([x["name"] for x in self.cli(admin, "user", "list")],
                              ["owner", *users])
        builder, manager, reviewer = users["builder"], users["manager"], users["reviewer"]
        self.cli(admin, "repo", "create", REPO)
        self.cli(admin, "team", "create", "engineering")
        self.cli(admin, "team", "set-members", "engineering", "--member", "builder")
        self.assertEqual(self.cli(admin, "team", "list"),
                         [{"name": "engineering", "members": ["builder"]}])

        # Change only the team's grant and observe effective capabilities in
        # the existing builder session before starting an actual publication.
        self.assertEqual(self.cli(builder, "whoami", "--details")["account_role"], "user")
        for role in ("repository_admin", "reader", "publisher"):
            grants = self.cli(
                admin, "repo", "set-grants", REPO,
                "--grant", f"team:engineering:{role}",
                "--grant", "user:manager:release_manager", "--grant", "user:reviewer:approver",
            )
            self.assertCountEqual(grants, [
                {"subject": "team", "name": "engineering", "role": role},
                {"subject": "user", "name": "manager", "role": "release_manager"},
                {"subject": "user", "name": "reviewer", "role": "approver"},
            ])
            self.assertCountEqual(self.cli(admin, "repo", "grants", REPO), grants)
            access = self.cli(builder, "repo", "access", REPO)
            self.assertTrue(access["read"])
            self.assertEqual(access["publish"], role != "reader")
            self.assertEqual(access["manage"], role == "repository_admin")
            matrix = self.cli(admin, "people", "--team", "engineering")
            row, = matrix["repositories"]
            self.assertTrue(row["direct_upload"])
            record, = row["grants"]
            self.assertEqual(record["grant"], {"name":"engineering", "subject":"team", "role":role})
            self.assertEqual(record["rights"], access)
            self.assertFalse(record["permanent_delete"])
            self.assertFalse(record["change_approval"])
            self.assertIn(record, self.cli(admin, "repo", "grants", REPO, "--details"))
        self.assertTrue(self.cli(manager, "repo", "access", REPO)["release"])
        self.assertTrue(self.cli(reviewer, "repo", "access", REPO)["approve"])

        issued = self.cli(builder, "token", "create", REPO,
                          "--role", "publisher", "--ttl-seconds", "600")
        context = self.cli(issued["token"], "whoami", "--details")
        self.assertEqual((context["account_role"], context["request_role"], context["token_role"],
                          context["repo"]), ("user", "publisher", "publisher", REPO))
        self.assertTrue(context["rights"]["publish"])
        tokens = self.cli(builder, "token", "list")
        self.assertEqual(len(tokens), 1)
        info = tokens[0]
        self.assertEqual((info["repo"], info["role"], info["expires_at"]),
                         (REPO, "publisher", issued["expires_at"]))
        artifact = self.root / "artifact"
        for base, content in enumerate((b"release A", b"release B")):
            artifact.write_bytes(content)
            version = self.cli(
                issued["token"], "file", "publish", REPO, "--put", f"artifact={artifact}",
                "--expected-version", str(base), "--request-id", f"build-{base}",
            )
            self.assertEqual(version["version"], base + 1)
        self.assertTrue(self.cli(builder, "token", "revoke", info["id"])["ok"])
        self.assertEqual(self.cli(builder, "token", "list"), [])

        policy = self.cli(admin, "repo", "set-policy", REPO, "--approval-required", "true")
        self.assertTrue(policy["approval_required"])
        rollback = ["version", "rollback", REPO, "--to-version", "1",
                    "--expected-version", "2", "--request-id", "restore"]
        problem = self.cli(manager, *rollback, status=8)
        self.assertEqual((problem["status"], problem["code"]), (409, "approval_required"))
        plan_id = self.cli(manager, *rollback, "--save-plan")["plan_id"]
        pending = self.cli(manager, "plan", "review", plan_id)
        self.assertEqual(pending, {"requester": "manager", "approvers": [],
                                   "required": True, "approved": False})
        approved = self.cli(reviewer, "plan", "approve", plan_id)
        self.assertEqual(approved, dict(pending, approvers=["reviewer"], approved=True))
        self.assertEqual(self.cli(manager, "plan", "review", plan_id), approved)
        result = self.cli(manager, "plan", "apply", plan_id)
        self.assertEqual((result["version"], result["rollback_from"]), (3, 1))
        restored = self.cli(builder, "file", "list", REPO)
        self.assertEqual(restored["version"], 3)
        self.assertEqual(restored["files"][0]["sha256"], sha256(b"release A").hexdigest())

        self.assertTrue(self.cli(builder, "logout")["ok"])
        for enabled in (False, True):
            user = self.cli(admin, "user", "set-enabled", "builder", str(enabled).lower())
            self.assertEqual(user["enabled"], enabled)
            account = self.cli(admin, "people", "--user", "builder")
            self.assertEqual(account["users"], [user])
            self.assertEqual(account["teams"], [{"name":"engineering", "members":["builder"]}])
            row, = account["repositories"]
            record, = row["grants"]
            self.assertEqual(record["grant"]["role"], "publisher")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", type=Path, required=True, help="server-enabled pkgpod binary")
    parser.add_argument("--client-bin", type=Path, help="separate CLI-only pkgpod binary")
    options, remaining = parser.parse_known_args()
    options.bin = options.bin.resolve(strict=True)
    if options.client_bin:
        options.client_bin = options.client_bin.resolve(strict=True)
    unittest.main(argv=[__file__, *remaining], verbosity=2)
