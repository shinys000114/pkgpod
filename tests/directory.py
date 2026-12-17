#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Review and apply local directory snapshots against disposable loopback services."""

import argparse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import secrets
import threading
import time
import unittest

import identity


class Directory(identity.Identity):
    def setUp(self):
        super().setUp()
        self.admin = self.login("owner", self.password)
        self.password = password = secrets.token_urlsafe(24)
        self.cli(self.admin, "user", "create", "builder", "--password-stdin", password=password)
        self.builder = self.login("builder", password)
        self.cli(self.admin, "team", "create", "local")
        self.cli(self.admin, "team", "set-members", "local", "--member", "builder")
        self.cli(self.admin, "team", "create", "remote")
        self.cli(self.admin, "repo", "create", "docs")
        self.cli(self.admin, "repo", "set-grants", "docs", "--grant", "team:remote:publisher")
        self.rules = [dict(group="build", team=team) for team in ["local", "remote"]]

    def directory(self, *args, **kwargs):
        return self.cli(self.admin, "directory", *args, **kwargs)

    def save(self, data):
        path = self.root / "snapshot.json"
        path.write_text(json.dumps(data))
        return path

    def apply(self, plan):
        self.assertEqual(self.directory("apply", self.save(plan)), plan)

    def test_directory_reactivation_and_unlink_timing(self):
        snapshot = dict(action="sync", user="builder", provider="staff", subject="external",
                        groups=["build"], rules=self.rules)
        self.apply(self.directory("preview", self.save(snapshot)))
        initial = self.directory("list")
        toggle = ("user", "set-enabled", "builder")
        self.cli(self.admin, *toggle, "false")
        self.assertEqual(self.directory("list"), initial)
        self.cli(self.admin, *toggle, "true")
        self.assertEqual(self.directory("list"), initial)
        fresh = self.login("builder", self.password)
        self.assertTrue(self.cli(fresh, "repo", "access", "docs")["publish"])
        unlink = self.directory("unlink", "--provider", "staff", "--subject", "external",
                                "--user", "builder")
        self.assertEqual(self.directory("list"), initial)
        self.assertTrue(self.cli(fresh, "repo", "access", "docs")["publish"])
        self.apply(unlink)
        self.assertEqual(self.directory("list"), [])
        teams = self.cli(self.admin, "people", "--user", "builder")["teams"]
        self.assertEqual(teams, [dict(name="local", members=["builder"])])
        self.assertEqual(self.cli(fresh, "repo", "list"), [])

    def test_directory_overlaps(self):
        data = dict(action="sync", user="builder", provider="A", subject="external",
                    groups=["build"], rules=self.rules)
        preview = self.directory("preview", self.save(data))
        self.assertEqual(preview["added"], ["remote"])
        self.assertEqual(preview["retained"], ["local"])
        self.assertEqual(preview["scopes"], [dict(repo="docs", before=[], after=["publisher"])])
        self.assertEqual(self.cli(self.builder, "repo", "list"), [])
        self.apply(preview)
        self.assertTrue(self.cli(self.builder, "repo", "access", "docs")["publish"])
        self.directory("apply", self.save(preview), status=3)

        # A second source grants the same team. Editing local members
        # neither erases nor adopts either source's assignments.
        second = self.directory("preview", self.save(dict(data, provider="B")))
        self.assertEqual(second["added"], [])
        self.apply(second)
        teams = self.cli(self.admin, "team", "list")
        self.assertEqual(teams, [dict(name="local", members=["builder"]), dict(name="remote", members=[])])
        self.cli(self.admin, "team", "set-members", "local", "--member", "builder", "--member", "owner")
        self.cli(self.admin, "user", "set-enabled", "builder", "false")
        for provider, removed in [("A", []), ("B", ["remote"])]:
            unlink = self.directory("unlink", "--provider", provider, "--subject", "external",
                                    "--user", "builder")
            self.assertFalse(unlink["enabled"])
            self.assertEqual(unlink["removed"], removed)
            self.assertEqual(unlink["manual"], ["local"])
            self.apply(unlink)
        self.assertEqual(self.directory("list"), [])
        self.assertEqual(self.cli(self.admin, "team", "list")[0]["members"], ["builder", "owner"])
        builder = next(u for u in self.cli(self.admin, "user", "list") if u["name"] == "builder")
        self.assertFalse(builder["enabled"])

    def test_directory_service_owner(self):
        data = dict(action="sync", user="builder", provider="A", subject="external",
                    groups=["build"], rules=self.rules)
        self.apply(self.directory("preview", self.save(data)))
        self.cli(self.admin, "service", "set", "worker", "--kind", "service",
                 "--owner-type", "team", "--owner", "remote", "--repo", "docs",
                 "--role", "publisher", "--expires-at", str(int(time.time()) + 7200),
                 "--expected-revision", "0")
        self.cli(self.admin, "service", "issue", "worker", "--expected-revision", "1",
                 "--ttl-seconds", "600")
        self.directory("preview", self.save(dict(data, user="worker", subject="machine")), status=4)
        unlink = ("unlink", "--provider", "A", "--subject", "external", "--user", "builder")
        stale = self.directory(*unlink)
        self.assertEqual(stale["suspended"], ["worker"])
        self.cli(self.admin, "team", "set-members", "remote", "--member", "owner")
        self.directory("apply", self.save(stale), status=3)
        self.assertEqual(self.directory(*unlink)["suspended"], [])
        self.cli(self.admin, "team", "set-members", "remote", "--clear")
        self.assertEqual(len(self.cli(self.admin, "service", "tokens", "worker")), 1)
        self.apply(self.directory(*unlink))
        worker, = self.cli(self.admin, "service", "list")
        self.assertEqual(worker["state"], "owner_inactive")
        self.assertFalse(worker["config"]["enabled"])
        self.assertEqual(self.cli(self.admin, "service", "tokens", "worker"), [])

    def test_directory_userinfo(self):
        class Provider(BaseHTTPRequestHandler):
            def do_GET(self):
                status = 200
                if self.path == "/issuer/.well-known/openid-configuration":
                    body = dict(issuer=issuer, userinfo_endpoint=issuer + "/userinfo")
                elif self.path == "/issuer/userinfo" and self.headers.get("Authorization") == "Bearer fixture":
                    status, body = self.server.userinfo
                else:
                    return self.send_error(404)
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(json.dumps(body).encode())

            def log_message(self, *args):
                pass

        server = ThreadingHTTPServer(("127.0.0.1", 0), Provider)
        issuer = f"http://127.0.0.1:{server.server_port}/issuer"
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)

        def review(status=0):
            return self.directory("oidc", "--issuer", issuer, "--subject", "external",
                                  "--user", "builder", "--rules", self.save(self.rules),
                                  "--token-stdin", password="fixture", status=status)

        server.userinfo = 200, dict(sub="external", groups=["build"])
        plan = review()
        self.assertEqual(self.directory("list"), [])
        self.apply(plan)
        saved = self.directory("list")
        self.assertEqual(saved[0]["provider"], issuer)
        for server.userinfo in [(503, {}), (200, dict(sub="external"))]:
            review(status=6)
            self.assertEqual(self.directory("list"), saved)
            self.assertTrue(self.cli(self.builder, "repo", "access", "docs")["publish"])

        server.userinfo = 200, dict(sub="external", groups=[])
        empty = review()
        self.assertEqual(empty["removed"], ["remote"])
        self.assertEqual(empty["retained"], ["local"])
        self.assertTrue(self.cli(self.builder, "repo", "access", "docs")["publish"])
        self.apply(empty)
        self.assertEqual(self.directory("list")[0]["teams"], [])
        self.assertEqual(self.cli(self.builder, "repo", "list"), [])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", type=Path, required=True)
    parser.add_argument("--client-bin", type=Path)
    identity.options, rest = parser.parse_known_args()
    identity.options.bin = identity.options.bin.resolve(strict=True)
    if identity.options.client_bin:
        identity.options.client_bin = identity.options.client_bin.resolve(strict=True)
    loader = unittest.TestLoader()
    loader.testMethodPrefix = "test_directory_"
    unittest.main(argv=[__file__, *rest], verbosity=2, testLoader=loader)
