#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Stateless MCP over loopback, with a disposable OAuth introspection fixture."""
import argparse
from base64 import b64encode
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import secrets
import selectors
import subprocess
import tempfile
import threading
import time
import unittest
from urllib.parse import parse_qs, urlsplit

import identity
import mcp

VERSION = "2025-11-25"
METADATA = "/.well-known/oauth-protected-resource/mcp"


class Authorization(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_POST(self):
        form = parse_qs(self.rfile.read(int(self.headers["Content-Length"])).decode())
        if (self.path != "/introspect" or self.headers["Authorization"] != self.server.expected
                or form["token_type_hint"] != ["access_token"]):
            self.send_error(400)
            return
        data = self.server.grants[form["token"][0]]
        body = json.dumps(data).encode()
        self.server.count += 1
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class Remote(identity.Identity):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix="pkgpod-mcp-")
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        data = self.root / "data"
        self.env = {k: v for k, v in os.environ.items() if not k.startswith("PKGPOD_")}
        self.env.update(NO_PROXY="127.0.0.1", no_proxy="127.0.0.1")
        self.password = secrets.token_urlsafe(24)
        secret = secrets.token_urlsafe(24)
        self.auth = ThreadingHTTPServer(("127.0.0.1", 0), Authorization)
        self.auth.expected = "Basic " + b64encode(f"resource:{secret}".encode()).decode()
        self.auth.grants = {}
        self.auth.count = 0
        self.addCleanup(self.auth.server_close)
        threading.Thread(target=self.auth.serve_forever, daemon=True).start()
        self.addCleanup(self.auth.shutdown)
        self.issuer = f"http://127.0.0.1:{self.auth.server_port}"
        config = self.root / "mcp.toml"
        config.write_text(f'''issuer = "{self.issuer}"
introspection_endpoint = "{self.issuer}/introspect"
client_id = "resource"

[[accounts]]
subject = "local-1"
user = "owner"
[accounts.tools]
plan_repo = ["builds"]
apply_repo = ["builds"]

[[accounts]]
subject = "local-2"
user = "reviewer"
''')
        binary = identity.options.bin
        subprocess.run([binary, "init", "--data-dir", data, "--admin", "owner", "--password-stdin"],
                       input=self.password + "\n", text=True, capture_output=True, check=True,
                       env=self.env, timeout=identity.TIMEOUT)
        process = subprocess.Popen([binary, "serve", "--listen", "127.0.0.1:0", "--data-dir", data,
                                    "--mcp-config", config],
                                   env=dict(self.env, PKGPOD_MCP_INTROSPECTION_SECRET=secret),
                                   stdout=subprocess.PIPE, text=True)
        self.addCleanup(self.stop, process)
        with selectors.DefaultSelector() as ready:
            ready.register(process.stdout, selectors.EVENT_READ)
            self.assertTrue(ready.select(identity.TIMEOUT))
            self.url = process.stdout.readline().strip().rstrip("/")
        addr = urlsplit(self.url)
        self.assertEqual((addr.scheme, addr.hostname), ("http", "127.0.0.1"))
        self.port = addr.port
        self.sequence = 0

    def issue(self, subject, scope):
        token = secrets.token_urlsafe(32)
        self.auth.grants[token] = {"active": True, "iss": self.issuer, "sub": subject,
                                   "aud": [self.url + "/mcp"], "token_type": "Bearer",
                                   "scope": scope, "exp": int(time.time()) + 300}
        return token

    def request(self, method, path, body=None, token=None):
        conn = HTTPConnection("127.0.0.1", self.port, timeout=identity.TIMEOUT)
        try:
            headers = {"Accept": "application/json, text/event-stream", "Origin": self.url,
                       "Content-Type": "application/json", "MCP-Protocol-Version": VERSION}
            if token:
                headers["Authorization"] = f"Bearer {token}"
            conn.request(method, path, None if body is None else json.dumps(body), headers)
            response = conn.getresponse()
            return response.status, response.headers, response.read()
        finally:
            conn.close()

    def rpc(self, token, method, **params):
        self.sequence += 1
        message = {"jsonrpc": "2.0", "method": method, "params": params}
        if method != "notifications/initialized":
            message["id"] = self.sequence
        status, _, body = self.request("POST", "/mcp", message, token)
        if "id" not in message:
            self.assertEqual((status, body), (202, b""))
            return
        self.assertEqual(status, 200)
        result = json.loads(body)
        self.assertEqual((result["jsonrpc"], result["id"]), ("2.0", self.sequence))
        self.assertNotIn("error", result)
        return result["result"]

    def tool(self, token, tool, **args):
        result = self.rpc(token, "tools/call", name=tool, arguments=args)
        self.assertFalse(result["isError"], result)
        self.assertEqual(json.loads(result["content"][0]["text"]), result["structuredContent"])
        return result["structuredContent"]

    def initialize(self, token):
        result = self.rpc(token, "initialize", protocolVersion=VERSION, capabilities={},
                          clientInfo={"name": "local-test", "version": "1"})
        self.assertEqual(result["protocolVersion"], VERSION)
        self.rpc(token, "notifications/initialized")

    def test_discovery_read_and_reviewed_rollback(self):
        status, headers, _ = self.request("POST", "/mcp", {})
        self.assertEqual(status, 401)
        self.assertIn(f'resource_metadata="{self.url}{METADATA}"', headers["WWW-Authenticate"])
        status, _, body = self.request("GET", METADATA)
        self.assertEqual(status, 200)
        metadata = json.loads(body)
        self.assertEqual(metadata["resource"], self.url + "/mcp")
        discovery = self.cli(None, "mcp", "remote")
        self.assertEqual(discovery["resource"], metadata["resource"])
        self.assertFalse(discovery["authenticated"])
        self.assertEqual(metadata["authorization_servers"], [self.issuer])
        admin = self.login("owner", self.password)
        self.cli(admin, "repo", "create", "builds")
        for n in (1, 2):
            item = self.root / "asset"
            item.write_text(str(n))
            self.cli(admin, "file", "publish", "builds", "--put", f"asset={item}",
                     "--expected-version", str(n - 1), "--request-id", f"build-{n}")
        pwd = secrets.token_urlsafe(24)
        self.cli(admin, "user", "create", "reviewer", "--password-stdin", password=pwd)
        reviewer = self.login("reviewer", pwd)
        self.cli(admin, "repo", "set-grants", "builds", "--grant", "user:reviewer:approver")
        self.cli(admin, "repo", "set-policy", "builds", "--approval-required", "true")

        reader = self.issue("local-2", "mcp:read")
        self.initialize(reader)
        tools = {t["name"]: t for t in self.rpc(reader, "tools/list")["tools"]}
        with mcp.Mcp.session(self, reviewer) as (_, _, local_tools):
            self.assertEqual(tools, local_tools)
            self.assertNotIn("job_list", tools)
            self.assertIn("installation_get", tools)
        account = self.tool(reader, "capabilities_get")
        self.assertEqual(account["transport"], "streamable-http")
        self.assertEqual(account["account"]["name"], "reviewer")
        self.assertEqual(self.tool(reader, "repository_list")["repositories"],
                         self.cli(reviewer, "repo", "list"))
        item, = self.rpc(reader, "resources/list")["resources"]
        contents, = self.rpc(reader, "resources/read", uri=item["uri"])["contents"]
        self.assertEqual(json.loads(contents["text"])["repository"]["head"], 2)

        observer = self.issue("local-1", "mcp:read")
        self.initialize(observer)
        self.assertEqual(self.tool(observer, "capabilities_get")["writeScopes"], {})
        editor = self.issue("local-1", "mcp:read mcp:plan")
        self.initialize(editor)
        scopes = self.tool(editor, "capabilities_get")["writeScopes"]
        self.assertEqual(scopes, {"plan_create": ["builds"]})
        request = dict(repo="builds", base=2, target=1, request_id="reviewed")
        plan = self.tool(editor, "plan_create", **request)
        self.cli(reviewer, "plan", "approve", plan["plan_id"])
        release = self.issue("local-1", "mcp:read mcp:apply")
        self.initialize(release)
        scopes = self.tool(release, "capabilities_get")["writeScopes"]
        self.assertEqual(scopes, {"plan_apply": ["builds"]})
        self.assertTrue(self.tool(release, "plan_get", plan_id=plan["plan_id"])["review"]["approved"])
        applied = self.tool(release, "plan_apply", repo="builds", plan_id=plan["plan_id"])
        self.assertEqual(applied["version"], 3)
        self.assertEqual(self.tool(reader, "repository_get", repo="builds")["head"], 3)
        self.assertEqual(self.auth.count, self.sequence)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", type=Path, required=True)
    parser.add_argument("--client-bin", type=Path)
    identity.options = parser.parse_args()
    identity.options.bin = identity.options.bin.resolve(strict=True)
    suite = unittest.TestSuite([Remote("test_discovery_read_and_reviewed_rollback")])
    if not unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful():
        raise SystemExit(1)
