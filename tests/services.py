#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Manage owned CI and service actors on an isolated local instance."""

import argparse
from pathlib import Path
import secrets
import time
import unittest

import identity


class Services(identity.Identity):
    def setUp(self):
        super().setUp()
        self.admin = self.login("owner", self.password)
        self.cli(self.admin, "repo", "create", "builds")
        self.cli(self.admin, "repo", "create", "private")

    def service(self, *args, status=0):
        return self.cli(self.admin, "service", *args, status=status)

    def define(self, kind, owner_type, owner, revision, *, ttl=7200, status=0):
        return self.service("set", "builder", "--kind", kind, "--owner-type", owner_type,
                            "--owner", owner, "--repo", "builds", "--role", "publisher",
                            "--expires-at", str(int(time.time()) + ttl),
                            "--expected-revision", str(revision), status=status)

    def issue(self, revision, ttl=600, status=0):
        return self.service("issue", "builder", "--expected-revision", str(revision),
                            "--ttl-seconds", str(ttl), status=status)

    def test_service_ci_lifecycle(self):
        self.assertEqual(self.service("list"), [])
        ci = self.define("ci", "admin", "owner", 0)
        self.assertEqual(self.service("list", "--admin", "owner"), [ci])
        self.assertEqual(ci["config"]["revision"], 1)
        self.assertEqual([u["name"] for u in self.cli(self.admin, "user", "list")], ["owner"])
        self.assertEqual(self.cli(self.admin, "repo", "grants", "builds"), [])
        self.assertEqual(self.issue(1, 3601, status=2)["status"], 400)
        short = self.issue(1)["token"]
        context = self.cli(short, "whoami", "--details")
        self.assertEqual((context["name"], context["account_role"], context["request_role"]),
                         ("builder", "ci", "publisher"))
        self.assertEqual([r["name"] for r in self.cli(short, "repo", "list")], ["builds"])
        artifact = self.root / "artifact"
        artifact.write_bytes(b"release")
        published = self.cli(short, "file", "publish", "builds", "--put", f"out={artifact}",
                             "--expected-version", "0", "--request-id", "pipeline-1")
        self.assertEqual(published["version"], 1)
        self.assertEqual(self.cli(self.admin, "token", "list"), [])
        info, = self.service("tokens", "builder")
        self.assertEqual(set(info), {"id", "repo", "role", "expires_at"})
        self.assertTrue(self.service("revoke", "builder", info["id"])["ok"])
        self.assertEqual(self.service("tokens", "builder"), [])
        self.issue(1)
        disabled = self.service("disable", "builder", "--expected-revision", "1")
        self.assertEqual(disabled["state"], "disabled")
        self.assertEqual(self.service("tokens", "builder"), [])
        self.assertEqual(self.issue(2, status=3)["status"], 409)
        self.assertEqual(self.define("ci", "admin", "owner", 1, status=3)["status"], 409)
        enabled = self.define("ci", "admin", "owner", 2, ttl=180)
        self.assertEqual(enabled["state"], "active")
        self.assertEqual(self.issue(3, status=2)["status"], 400)
        self.assertEqual(self.service("tokens", "builder"), [])

    def test_service_transfer_and_owner_suspension(self):
        self.cli(self.admin, "user", "create", "operator", "--admin", "--password-stdin",
                 password=secrets.token_urlsafe(24))
        self.cli(self.admin, "team", "create", "release")
        self.cli(self.admin, "team", "set-members", "release", "--member", "operator")
        self.define("service", "admin", "operator", 0)
        self.issue(1, 5400)
        self.cli(self.admin, "user", "set-enabled", "operator", "false")
        unowned, = self.service("list")
        self.assertEqual((unowned["state"], unowned["config"]["enabled"]), ("owner_inactive", False))
        self.assertEqual(self.service("tokens", "builder"), [])
        self.cli(self.admin, "user", "set-enabled", "operator", "true")
        disabled, = self.service("list")
        self.assertEqual(disabled["state"], "disabled")
        updated = self.define("service", "team", "release", 2)
        self.assertEqual(self.service("list", "--team", "release"), [updated])
        self.issue(3)
        self.cli(self.admin, "team", "set-members", "release", "--member", "operator")
        self.assertEqual(len(self.service("tokens", "builder")), 1)
        self.cli(self.admin, "team", "set-members", "release", "--clear")
        self.assertEqual(self.service("tokens", "builder"), [])
        inactive, = self.service("list")
        self.assertEqual(inactive["state"], "owner_inactive")
        self.assertEqual(self.define("service", "team", "release", 4, status=2)["status"], 400)
        self.define("service", "admin", "owner", 4)
        self.issue(5)
        self.define("service", "admin", "operator", 5)
        self.assertEqual(self.service("tokens", "builder"), [])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", type=Path, required=True)
    parser.add_argument("--client-bin", type=Path)
    identity.options, remaining = parser.parse_known_args()
    identity.options.bin = identity.options.bin.resolve(strict=True)
    if identity.options.client_bin:
        identity.options.client_bin = identity.options.client_bin.resolve(strict=True)
    loader = unittest.TestLoader()
    loader.testMethodPrefix = "test_service_"
    unittest.main(argv=[__file__, *remaining], verbosity=2, testLoader=loader)
