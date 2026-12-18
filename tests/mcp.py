#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""MCP over real stdio against a temporary, authenticated management server."""

import argparse
from contextlib import contextmanager
from hashlib import sha256
import json
from pathlib import Path
import secrets
import selectors
import subprocess
import unittest

import identity
from openapi import files_upstream


class Mcp(identity.Identity):
    def setUp(self):
        if self._testMethodName == "test_mirror":
            self.origin = self.enterContext(files_upstream())
            self.server_args = ["--allow-upstream", self.origin.url]
        super().setUp()

    @contextmanager
    def session(self, token, *scope):
        cmd = [identity.options.client_bin or identity.options.bin, "--server", self.url,
               "mcp", "--stdio", *scope]
        process = subprocess.Popen(cmd, env=dict(self.env, PKGPOD_TOKEN=token),
                                   stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        with selectors.DefaultSelector() as ready:
            ready.register(process.stdout, selectors.EVENT_READ)
            sequence = 0

            def rpc(method, *, notify=False, **params):
                nonlocal sequence
                message = {"jsonrpc": "2.0", "method": method, "params": params}
                if not notify:
                    sequence += 1
                    message["id"] = sequence
                print(json.dumps(message), file=process.stdin, flush=True)
                if not notify:
                    self.assertTrue(ready.select(identity.TIMEOUT), method)
                    reply = json.loads(process.stdout.readline())
                    self.assertEqual(reply["jsonrpc"], "2.0")
                    self.assertEqual(reply["id"], sequence)
                    self.assertNotIn("error", reply)
                    return reply["result"]

            def tool(name, *, error=False, **kwargs):
                result = rpc("tools/call", name=name, arguments=kwargs)
                self.assertEqual(result["isError"], error, result)
                text, = result["content"]
                self.assertEqual(text["type"], "text")
                self.assertEqual(json.loads(text["text"]), result["structuredContent"])
                return result["structuredContent"]

            try:
                info = rpc("initialize", protocolVersion="2025-11-25", capabilities={},
                           clientInfo={"name": "pkgpod-test", "version": "1.0"})
                self.assertEqual(info["protocolVersion"], "2025-11-25")
                self.assertEqual(info["serverInfo"]["name"], "pkgpod")
                self.assertEqual(set(info["capabilities"]), {"tools"} if token.startswith("ppd_") else {"tools", "resources"})
                rpc("notifications/initialized", notify=True)
                self.assertEqual(rpc("ping"), {})
                tools = {item["name"]: item for item in rpc("tools/list")["tools"]}
                self.assertNotIn("plan_approve", tools)
                yield rpc, tool, tools
            finally:
                process.stdin.close()
                try:
                    process.wait(timeout=identity.TIMEOUT)
                finally:
                    self.stop(process)
        self.assertEqual(process.returncode, 0)

    def test_mcp(self):
        admin = self.login("owner", self.password)
        repo = "builds"
        self.cli(admin, "repo", "create", repo)
        self.cli(admin, "repo", "create", "archive")
        password = secrets.token_urlsafe(20)
        self.cli(admin, "user", "create", "reviewer", "--password-stdin", password=password)
        reviewer = self.login("reviewer", password)
        self.cli(admin, "repo", "set-grants", repo, "--grant", "user:reviewer:approver")
        path = self.root / "artifact"
        for version in (1, 2):
            path.write_bytes(f"version {version}".encode())
            files = ["--put", f"artifact={path}"]
            if version == 2:
                for n in range(21):
                    files += ["--put", f"assets/{n:02}={path}"]
            self.cli(admin, "file", "publish", repo, *files, "--expected-version", str(version - 1),
                     "--request-id", f"build-{version}")
        self.cli(admin, "repo", "set-policy", repo, "--approval-required", "true")
        rollback = dict(repo=repo, base=2, target=1, request_id="restore")
        with self.session(reviewer, "--plan-repo", repo, "--plan-channel", "testing",
                          "--plan-template-repo", "lab", "--apply-mirror", "daily") as (rpc, tool, tools):
            self.assertNotIn("template_plan_create", tools)
            self.assertNotIn("mirror_plan_apply", tools)
            self.assertEqual(tool("capabilities_get")["writeScopes"], {})
            self.assertEqual(tool("bundle_list", error=True)["status"], 403)
            self.assertNotIn("channel_plan_create", tools)
            self.assertNotIn("storage_status", tools)
            self.assertNotIn("job_list", tools)
            self.assertEqual(tool("job_list", repo=repo, kind="publish", error=True)["status"], 403)
            self.assertIn("installation_get", tools)
            self.assertNotIn("bundle_get", tools)
            self.assertNotIn("plan_create", tools)
            self.assertEqual(tool("repository_list")["repositories"], self.cli(reviewer, "repo", "list"))
            item, = rpc("resources/list")["resources"]
            self.assertEqual(item["name"], repo)
            resource, = rpc("resources/read", uri=item["uri"])["contents"]
            self.assertEqual(resource["mimeType"], "application/json")
            self.assertEqual(json.loads(resource["text"])["access"],
                             self.cli(reviewer, "repo", "access", repo))

        with self.session(admin) as (rpc, tool, tools):
            self.assertTrue(all(t["annotations"]["readOnlyHint"] for t in tools.values()))
            self.assertNotIn("plan_create", tools)
            self.assertNotIn("plan_apply", tools)
            self.assertEqual(tool("instance_info")["account"], self.cli(admin, "whoami"))
            self.assertTrue(tool("policy_explain", repo=repo)["approval_required"])
            self.assertEqual(tool("repository_get", repo=repo)["head"], 2)
            first = tool("artifact_get", repo=repo, version=1, path="artifact")
            self.assertEqual(first["file"]["sha256"], sha256(b"version 1").hexdigest())
            search = dict(repo=repo, version=2, query="assets/")
            page = tool("artifact_search", **search)
            tail = tool("artifact_search", **search, cursor=page["nextCursor"])
            self.assertEqual(len(page["files"] + tail["files"]), 21)
            self.assertEqual(len({f["path"] for f in page["files"] + tail["files"]}), 21)
            self.assertEqual(tool("artifact_search", repo=repo, version=2, query="ASSETS/")["files"], [])
            uri = f"pkgpod://repositories/{repo}/versions/2/files"
            files = json.loads(rpc("resources/read", uri=uri)["contents"][0]["text"])
            last = json.loads(rpc("resources/read", uri=files["nextUri"])["contents"][0]["text"])
            self.assertEqual(len(files["files"] + last["files"]), 22)
            self.assertNotIn("nextUri", last)
            self.assertNotIn("nextCursor", tail)
            preview = tool("change_preview", **rollback)
            self.assertEqual(preview["total_changes"], 22)
            self.assertIn("replace 1 and delete 21 files", preview["summary"])
            comparison = tool("version_diff", repo=repo, **{"from": 2, "to": 1})
            self.assertEqual(preview["changes"], comparison["changes"])
            rest = tool("version_diff", repo=repo, cursor=comparison["nextCursor"], limit=2,
                        **{"from": 2, "to": 1})
            self.assertEqual(len(rest["changes"]), 2)
            self.assertNotIn("nextCursor", rest)
            self.assertEqual(len({c["path"] for c in comparison["changes"] + rest["changes"]}), 22)
            self.assertEqual(tool("repository_get", repo=repo)["head"], 2)

        with self.session(admin, "--plan-repo", repo) as (_, tool, tools):
            self.assertNotIn("plan_apply", tools)
            allowed = tools["plan_create"]["inputSchema"]["properties"]["repo"]["enum"]
            self.assertEqual(allowed, [repo])
            plan = tool("plan_create", **rollback)
            self.assertEqual(plan["preview"], preview)
            self.assertEqual(tool("plan_create", **rollback), plan)
            plan_id = plan["plan_id"]
            self.assertEqual(plan_id, self.cli(admin, "plan", "show", plan_id)["plan_id"])

        with self.session(admin, "--apply-repo", repo) as (_, tool, tools):
            self.assertNotIn("plan_create", tools)
            self.assertTrue(tools["plan_apply"]["annotations"]["destructiveHint"])
            self.assertEqual(tool("plan_get", plan_id=plan_id), plan)
            pending = tool("plan_apply", repo=repo, plan_id=plan_id, error=True)
            self.assertEqual(pending["code"], "approval_required")
            self.assertEqual(pending["review"], f"pkgpod plan review {plan_id}")
            self.assertEqual(tool("repository_get", repo=repo)["head"], 2)
            self.cli(reviewer, "plan", "approve", plan_id)
            self.assertTrue(tool("plan_get", plan_id=plan_id)["review"]["approved"])

        # A second connection is configured for another repository only.
        with self.session(admin, "--apply-repo", "archive") as (_, tool, tools):
            allowed = tools["plan_apply"]["inputSchema"]["properties"]["repo"]["enum"]
            self.assertEqual(allowed, ["archive"])
            for target in ("archive", repo):
                mismatch = tool("plan_apply", repo=target, plan_id=plan_id, error=True)
                self.assertEqual(mismatch["code"], "invalid_input")
            self.assertIsNone(tool("plan_get", plan_id=plan_id)["result"])

        with self.session(admin, "--apply-repo", repo) as (_, tool, _):
            applied = tool("plan_apply", repo=repo, plan_id=plan_id)
            self.assertEqual(applied["version"], 3)

        with self.session(admin, "--apply-repo", repo) as (_, tool, _):
            self.assertEqual(tool("plan_apply", repo=repo, plan_id=plan_id), applied)
            self.assertEqual(tool("operation_get", repo=repo, request_id="restore"), applied)
            self.assertEqual(tool("plan_get", plan_id=plan_id)["result"], applied)
            self.assertEqual(tool("repository_get", repo=repo)["head"], 3)

    def test_agent_console(self):
        admin = self.login("owner", self.password)
        catalog = self.cli(None, "mcp", "catalog")
        names = {t["name"] for t in catalog}
        self.assertEqual(len(catalog), len(names))
        ui = (Path(__file__).resolve().parents[1] / "web/src/views/identity.js").read_text()
        for row in catalog:
            if row["delegatedAction"]:
                self.assertIn(row["name"] + ":", ui)
                self.assertIn("'" + row["name"] + "'", ui)
                self.assertFalse(row["administrative"])
        for client in ("codex", "claude", "claude-desktop", "cursor", "vscode", "gemini", "generic"):
            config = self.cli(admin, "mcp", "configure", client)
            self.assertIn(self.url, str(config))
            self.assertFalse(admin in str(config))
        self.assertEqual(self.cli(admin, "mcp", "doctor")["authentication"], "ok")
        repo = "private"
        args = dict(repo=repo, action="repository.create", base=0, request_id="create")
        with self.session(admin, "--plan-admin-repo", repo) as (_, tool, tools):
            self.assertTrue(set(tools) <= names)
            self.assertNotIn("artifact_publish", tools)
            preview = tool("lifecycle_preview", **args)
            initial = tool("lifecycle_plan_create", **args)
            self.assertEqual(initial["preview"], preview)
            self.assertIn(initial, self.cli(admin, "plan", "pending"))
            self.cli(admin, "plan", "reject", initial["plan_id"])
            self.assertEqual(self.cli(admin, "plan", "pending"), [])
            args["request_id"] = "create-again"
            plan = tool("lifecycle_plan_create", **args)
            self.cli(admin, "plan", "apply", plan["plan_id"])
            self.assertEqual(tool("repository_get", repo=repo)["head"], 0)
        local = self.root / "one.txt"
        local.write_text("content")
        with self.session(admin, "--publish-file", f"{repo}/one={local}") as (_, tool, tools):
            self.assertFalse(str(local) in str(tools))
            tool("artifact_publish", repo=repo, path="other", base=0, request_id="other", error=True)
            tool("artifact_publish", repo=repo, path="one", base=0, request_id="one")
            tool("artifact_publish", repo=repo, path="one", base=1, request_id="two", error=True)
            self.assertEqual(tool("version_list", repo=repo)["items"][0]["version"], 1)
            for value, match in [(sha256(b"content").hexdigest(), True), ("0"*64, False)]:
                verify = tool("artifact_verify", repo=repo, version=1, path="one", sha256=value)
                self.assertEqual(verify["matches"], match)
            self.assertTrue(tool("job_list", repo=repo, kind="publish")["jobs"])
            self.assertEqual(tool("group_list")["groups"], [])
            self.assertEqual(tool("trash_list")["repositories"], [])
            tool("audit_list")
            tool("alert_list")
            tool("repository_settings", repo=repo)
            tool("reference_list", repo=repo)
            self.assertEqual(tool("artifact_history", repo=repo, path="one")["items"][0]["version"], 1)

        scoped = self.cli(admin, "token", "delegate", "--name", "one-file", "--repo", repo,
                          "--preset", "new-publisher")["token"]
        with self.session(scoped, "--publish-file", f"{repo}/two={local}") as (_, tool, tools):
            self.assertEqual(set(tools), {"artifact_publish"})
            tool("artifact_publish", repo=repo, path="other", base=1, request_id="bad", error=True)
            tool("artifact_publish", repo=repo, path="two", base=1, request_id="two")

    def test_reviewed_content(self):
        admin = self.login("owner", self.password)
        def request(*args):
            return self.cli(admin, *args)

        def publish(repo, base, name):
            local = self.root / name
            local.write_text(name)
            request("file", "publish", repo, "--expected-version", str(base), "--request-id", name,
                    "--put", f"{name}={local}")

        for repo in ["main", "other"]:
            request("repo", "create", repo)
            publish(repo, 0, repo)
        request("group", "publish", "combined", "--format", "files", "--prefix", "combined",
                "--host", self.url.split("://")[1], "--expected-version", "0", "--member", "main@1",
                "--member", "other@1", "--public")
        allowed = ["--plan-admin-repo", "main", "--plan-admin-repo", "child",
                   "--plan-admin-repo", "combined"]
        with self.session(admin, *allowed) as (_, tool, tools):
            self.assertIn("content_plan_create", tools)
            self.assertIn("group_plan_create", tools)
            self.assertGreaterEqual(tool("server_status")["catalog"]["repositories"], 3)

            def save(action, subject, base):
                params = dict(repo="main", action="repository." + action, base=base,
                              request_id=action, subject=subject)
                preview = tool("content_preview", **params)
                plan = tool("content_plan_create", **params)
                self.assertEqual(plan["preview"], preview)
                return plan["plan_id"]

            def apply(plan_id):
                applied = request("plan", "apply", plan_id)
                self.assertEqual(request("plan", "apply", plan_id), applied)
                return applied["result"]["version"]

            for kind in ["branch", "label", "fixed"]:
                self.assertEqual(apply(save(kind, "test-" + kind, 1)), 1)
            refs = tool("reference_list", repo="main")["refs"]
            self.assertTrue({"test-branch", "test-label", "test-fixed"} <= {r["name"] for r in refs})
            initial = tool("lifecycle_plan_create", repo="child", action="repository.fork",
                           base=1, source="main", request_id="fork")
            self.assertEqual(apply(initial["plan_id"]), 1)
            publish("child", 1, "added")
            diff = tool("fork_diff", repo="main", fork="child", version=2, base=1, request_id="diff")
            self.assertEqual(diff["conflicts"], 0)
            self.assertEqual(diff["entries"][0]["path"], "added")
            self.assertEqual(apply(save("merge", "child@2", 1)), 2)
            summary = tool("group_preview", repo="combined", member="main", version=2)
            self.assertEqual(summary["conflicts"], 0)
            change = tool("group_plan_create", repo="combined", member="main", version=2, base=1,
                          request_id="group")
            self.assertEqual(apply(change["plan_id"]), 2)
            self.assertEqual(apply(save("delete_file", "added", 2)), 3)
            self.assertEqual(tool("artifact_get", repo="main", path="added", version=2)["file"]["size"], 5)
            tool("artifact_get", repo="main", path="added", version=3, error=True)
            # Stale requests cannot delete the path at a newer HEAD.
            tool("content_preview", repo="main", action="repository.delete_file", subject="main",
                 base=2, request_id="stale", error=True)

    def test_device(self):
        from urllib.request import Request, build_opener, HTTPCookieProcessor, ProxyHandler
        from urllib.error import HTTPError
        opener = build_opener(ProxyHandler({}), HTTPCookieProcessor())

        def post(path, body, same=False):
            headers = {"Content-Type": "application/json"}
            if same:
                headers["Sec-Fetch-Site"] = "same-origin"
            with opener.open(Request(self.url + path, json.dumps(body).encode(), headers),
                             timeout=identity.TIMEOUT) as res:
                return json.load(res)

        self.cli(self.login("owner", self.password), "repo", "create", "repo")
        post("/api/v1/auth/login", dict(name="owner", password=self.password))
        for approve in (False, True):
            data = post("/mcp/device/start", dict(repo="repo"))
            decision = dict(code=data["user_code"], repo="repo", approve=approve)
            status = dict(code=data["user_code"], digest=sha256(data["credential"].encode()).hexdigest())
            self.assertEqual(post("/mcp/device/status", status)["status"], "pending")
            with self.assertRaises(HTTPError):
                post("/api/v1/delegations/device", decision)
            with self.assertRaises(HTTPError):
                post("/api/v1/delegations/device", dict(decision, repo="other"), True)
            post("/api/v1/delegations/device", decision, True)
            self.assertEqual(post("/mcp/device/status", status)["status"], "approved" if approve else "denied")
            with self.assertRaises(HTTPError):
                post("/api/v1/delegations/device", decision, True)
            if approve:
                with self.session(data["credential"]) as (_, tool, tools):
                    self.assertNotIn("plan_create", tools)
                    self.assertEqual(tool("repository_get", repo="repo")["head"], 0)
            else:
                self.cli(data["credential"], "mcp", "doctor", status=7)

    def test_operations(self):
        admin = self.login("owner", self.password)
        repo = "release"
        definition = self.root / "rules.toml"
        definition.write_text(
            'name = "stable"\nbase = 0\ndescription = "Stable builds"\n[rules]\n'
            'immutable = false\nmax_file_bytes = 1024\nrequired_paths = ["artifact"]\n'
        )
        self.cli(admin, "template", "define", "--file", definition)
        creation = dict(repo=repo, template="stable", version=1, request_id="new")
        with self.session(admin) as (rpc, tool, tools):
            self.assertNotIn("template_plan_create", tools)
            self.assertEqual(tool("capabilities_get")["writeScopes"], {})
            self.assertEqual(tool("template_list")["templates"][0]["uses"], 0)
            self.assertGreater(tool("storage_status")["volumes"][0]["total_bytes"], 0)
            template = tool("template_get", template="stable", version=1)
            self.assertEqual(template["rules"]["required_paths"], ["artifact"])
            preview = tool("template_preview", **creation)
            self.assertEqual(tool("repository_list")["repositories"], [])
            self.assertEqual(tool("template_list")["templates"][0]["uses"], 0)
            self.assertTrue(rpc("resources/templates/list")["resourceTemplates"])
        with self.session(admin, "--plan-template-repo", repo) as (_, tool, tools):
            self.assertNotIn("template_plan_apply", tools)
            plan = tool("template_plan_create", **creation)
            self.assertEqual(plan["preview"], preview)
            self.assertEqual(plan, tool("template_plan_create", **creation))
            self.assertEqual(plan, self.cli(admin, "plan", "show", plan["plan_id"]))
            self.assertEqual(tool("template_plan_create", **dict(creation, version=2),
                                  error=True)["code"], "request_reused")
            self.assertEqual(tool("template_plan_create", **dict(creation, repo="other"),
                                  error=True)["code"], "invalid_input")
        with self.session(admin, "--apply-template-repo", repo, "--apply-mirror", repo) as (_, tool, _):
            args = dict(repo=repo, plan_id=plan["plan_id"])
            self.assertEqual(tool("mirror_plan_apply", **args, error=True)["code"], "invalid_input")
            applied = tool("template_plan_apply", **args)
            self.assertEqual(applied["result"]["version"], 0)
            self.assertEqual(applied, self.cli(admin, "plan", "apply", plan["plan_id"]))
            self.assertEqual(tool("template_list")["templates"][0]["uses"], 1)

        for version in (1, 2):
            definition.write_text(f"v{version}")
            self.cli(admin, "file", "publish", repo, "--put", f"artifact={definition}",
                     "--expected-version", str(version-1), "--request-id", f"v{version}")
            self.cli(admin, "bundle", "create", f"b{version}", "--pin", f"{repo}@{version}")
        channel = "test"
        promote = dict(channel=channel, bundle="b1", base=0, action="channel.promote", request_id="first")
        with self.session(admin, "--plan-channel", channel) as (rpc, tool, tools):
            self.assertEqual(tool("capabilities_get")["writeScopes"], {"channel_plan_create": [channel]})
            self.assertEqual(len(tool("bundle_list")["bundles"]), 2)
            pin = rpc("resources/read", uri="pkgpod://repositories/release/versions/1/files")["contents"][0]
            self.assertEqual(json.loads(pin["text"])["files"][0]["sha256"], sha256(b"v1").hexdigest())
            release = tool("bundle_get", bundle="b1")
            self.assertEqual(tool("channel_preview", **promote)["digest"], release["digest"])
            first = tool("channel_plan_create", **promote)
            other = tool("channel_plan_create", **dict(promote, bundle="b2", request_id="race"))
            self.assertEqual(tool("channel_list")["channels"], [])
        with self.session(admin, "--apply-channel", "other") as (_, tool, _):
            for name in (channel, "other"):
                self.assertEqual(tool("channel_plan_apply", channel=name, plan_id=first["plan_id"],
                                      error=True)["code"], "invalid_input")
        with self.session(admin, "--apply-channel", channel, "--plan-channel", channel) as (rpc, tool, _):
            args = dict(channel=channel, plan_id=first["plan_id"])
            done = tool("channel_plan_apply", **args)
            self.assertEqual(done["result"]["version"], 1)
            self.assertEqual(tool("channel_plan_apply", channel=channel, plan_id=other["plan_id"],
                                  error=True)["code"], "version_conflict")
            self.assertEqual(tool("channel_get", channel=channel)["bundle"], release)
            self.assertEqual(tool("plan_get", plan_id=first["plan_id"]), done)
            self.assertEqual(tool("operation_get", plan_id=first["plan_id"]), done)
            second = tool("channel_plan_create", **dict(promote, base=1, bundle="b2", request_id="second"))
            self.cli(admin, "plan", "apply", second["plan_id"])
            prior = tool("channel_get", channel=channel, generation=1)
            history = rpc("resources/read", uri="pkgpod://channels/test/1")["contents"][0]
            self.assertEqual(json.loads(history["text"]), prior)
            self.assertEqual(tool("channel_plan_apply", **args), done)
            self.assertEqual(tool("channel_get", channel=channel)["generation"], 2)
            back = tool("channel_plan_create", **dict(promote, action="channel.rollback", base=2, request_id="back"))
            self.assertEqual(back["preview"]["previous"], "b2")
            self.assertEqual(tool("channel_plan_apply", channel=channel,
                                  plan_id=back["plan_id"])["result"]["version"], 3)
            self.assertEqual(tool("channel_get", channel=channel)["bundle"], release)
            pending = tool("channel_plan_create", **dict(promote, base=3, bundle="b2", request_id="pending"))
            self.cli(admin, "repo", "set-policy", repo, "--approval-required", "true")
            tool("channel_plan_apply", channel=channel, plan_id=pending["plan_id"], error=True)
            self.assertEqual(tool("channel_get", channel=channel)["generation"], 3)

    def test_mirror(self):
        admin = self.login("owner", self.password)
        self.origin.artifact = b"old"
        self.cli(admin, "source", "create", "daily", "--mode", "mirror", "--url", self.origin.url,
                 "--format", "files", "--public", "--host", self.url.split("://")[1], "--prefix", "daily")
        self.origin.artifact = b"next"
        with self.session(admin, "--manage-source", "daily") as (_, tool, tools):
            source = tool("source_get", repo="daily")
            self.assertNotIn(self.origin.url, str(source))
            self.assertEqual(tool("source_list")["sources"], [source])
            self.assertTrue(tool("distribution_browse", repo="daily", directory="")["items"])
            job = tool("sync_request", repo="daily", version=1, request_id="queued")
            self.assertEqual(job["state"], "waiting")
            self.assertIn(job, tool("sync_list")["jobs"])
            self.assertEqual(tool("sync_get", repo="daily", job=job["id"]), job)
            self.assertEqual(tool("sync_cancel", repo="daily", job=job["id"])["state"], "cancelled")
        with self.session(admin, "--plan-mirror", "daily") as (rpc, tool, tools):
            self.assertNotIn("mirror_plan_apply", tools)
            self.assertEqual(tool("mirror_get", repo="daily")["version"], 1)
            self.assertEqual(tool("installation_get", repo="daily")["distribution"]["config"]["version"], 1)
            args = dict(repo="daily", base=1, request_id="sync")
            preview = tool("mirror_preview", **args)
            plan = tool("mirror_plan_create", **args)
            self.assertEqual(preview, plan["preview"])
            self.assertEqual(self.origin.downloads, 1)
            self.assertEqual(tool("mirror_get", repo="daily")["version"], 1)
        with self.session(admin, "--apply-mirror", "daily") as (_, tool, tools):
            self.assertTrue(tools["mirror_plan_apply"]["annotations"]["openWorldHint"])
            args = dict(repo="daily", plan_id=plan["plan_id"])
            self.origin.artifact = None
            self.assertEqual(tool("mirror_plan_apply", **args, error=True)["status"], 502)
            self.assertIsNone(tool("plan_get", plan_id=plan["plan_id"])["result"])
            self.assertEqual(tool("mirror_get", repo="daily")["version"], 1)
            self.origin.artifact = b"next"
            done = tool("mirror_plan_apply", **args)
            self.assertEqual(done["result"]["version"], 2)
            self.assertEqual(self.origin.downloads, 2)
        self.origin.artifact = None
        with self.session(admin, "--apply-mirror", "daily") as (_, tool, _):
            self.assertEqual(tool("mirror_plan_apply", **args), done)
            self.assertEqual(tool("mirror_get", repo="daily")["version"], 2)
            self.assertEqual(tool("plan_get", plan_id=plan["plan_id"]), done)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", type=Path, required=True)
    parser.add_argument("--client-bin", type=Path)
    identity.options = parser.parse_args()
    identity.options.bin = identity.options.bin.resolve(strict=True)
    if identity.options.client_bin:
        identity.options.client_bin = identity.options.client_bin.resolve(strict=True)
    suite = unittest.TestSuite(Mcp(name) for name in ("test_mcp", "test_operations", "test_mirror", "test_agent_console", "test_device", "test_reviewed_content"))
    if not unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful():
        raise SystemExit(1)
