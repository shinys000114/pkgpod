#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Scrape an ephemeral catalog with real loopback clients and an isolated upstream."""
import argparse
from http.client import HTTPConnection
import json
from pathlib import Path
import secrets
import time
import unittest
from urllib.parse import urlsplit

import files
import identity
from openapi import files_upstream
import webhook


def scrape(case, token=None, expected=200):
    client = HTTPConnection("127.0.0.1", urlsplit(case.url).port, timeout=files.TIMEOUT)
    try:
        headers = {"Authorization": "Bearer " + token} if token else {}
        client.request("GET", "/metrics", headers=headers)
        response = client.getresponse()
        text = response.read().decode()
        case.assertEqual(response.status, expected)
        if expected != 200:
            case.assertNotIn("pkgpod_known_objects", text)
            return {}
        case.assertIn("text/plain; version=0.0.4", response.getheader("Content-Type"))
        case.assertEqual(response.getheader("Cache-Control"), "no-store")
    finally:
        client.close()
    case.assertTrue(text.endswith("\n"))
    series = {}
    for line in text.splitlines():
        if line.startswith("#"):
            continue
        name, value = line.split()
        metric = name.partition("{")[0]
        case.assertIn(f"# HELP {metric} ", text)
        case.assertIn(f"# TYPE {metric} gauge\n", text)
        case.assertNotIn(name, series)
        series[name] = int(value)
    return series


class Admin(identity.Identity):
    def test_access(self):
        scrape(self, expected=401)
        admin = self.login("owner", self.password)
        self.assertEqual(scrape(self, admin)["pkgpod_repositories"], 0)
        password = secrets.token_urlsafe(24)
        self.cli(admin, "user", "create", "member", "--password-stdin", password=password)
        self.cli(admin, "repo", "create", "private")
        self.cli(admin, "repo", "set-grants", "private", "--grant", "user:member:repository_admin")
        user = self.login("member", password)
        scrape(self, user, 403)
        client = HTTPConnection("127.0.0.1", urlsplit(self.url).port, timeout=files.TIMEOUT)
        try:
            client.request("GET", "/api/v1/diagnostics", headers={"Authorization": "Bearer " + user})
            self.assertEqual(client.getresponse().status, 403)
        finally:
            client.close()
        scoped = self.cli(admin, "token", "create", "private",
                          "--role", "maintainer", "--ttl-seconds", "600")
        scrape(self, scoped["token"], 403)
        self.assertEqual(scrape(self, admin)["pkgpod_repositories"], 1)


class Development(webhook.Webhook):
    def test_counts(self):
        self.assertEqual(scrape(self)["pkgpod_webhook_configured"], 0)
        with files_upstream() as upstream:
            upstream.artifact = b"fixture body"
            self.upstreams = [upstream.url]
            self.target = "/events"
            self.restart()
            self.cli("source", "create", "origin", "--mode", "mirror", "--url", upstream.url,
                     "--prefix", "origin", "--host", f"127.0.0.1:{self.port}",
                     "--format", "files", "--interval", "600", "--public")
            self.cli("repo", "fork", "origin", "--to", "copy", "--version", "1")
            for repo in ("origin", "copy"):
                version, = self.cli("version", "list", repo)
                self.receive(version, 1, repo)
            # The HTTP acknowledgment precedes its commit at the sender.
            delivered = 'pkgpod_webhook_deliveries{state="delivered"}'
            deadline = time.monotonic() + files.TIMEOUT
            while True:
                values = scrape(self)
                if values[delivered] == 2 or time.monotonic() >= deadline:
                    break
                time.sleep(0.05)
            self.assertEqual(values[delivered], 2)
            self.assertEqual(values["pkgpod_webhook_configured"], 1)
            self.assertEqual(values["pkgpod_repositories"], 2)
            self.assertEqual(values["pkgpod_repository_versions"], 2)
            self.assertEqual(values["pkgpod_known_objects"], 1)
            self.assertEqual(values["pkgpod_known_object_bytes"], len(upstream.artifact))
            self.assertEqual(values["pkgpod_sources_scheduled"], 1)
            self.assertEqual(values["pkgpod_sources_due"], 0)
            self.assertEqual(values["pkgpod_sources_last_error"], 0)

            upstream.artifact = None
            status, _, _ = self.request("POST", "/api/v1/sources/origin/sync",
                                        json.dumps({"version": 1}), {"Content-Type": "application/json"})
            self.assertEqual(status, 502)
            values["pkgpod_sources_last_error"] = 1
            self.assertEqual(values['pkgpod_volume_online{index="0"}'], 1)
            self.assertGreater(values['pkgpod_volume_total_bytes{index="0"}'], 0)
            updated = scrape(self)
            for name, value in values.items():
                if name.startswith(("pkgpod_volume_available_", "pkgpod_volume_usable_")):
                    continue
                self.assertEqual(updated[name], value, name)
            _, _, body = self.request("GET", "/metrics")
            self.assertNotIn(upstream.url.encode(), body)
            self.assertNotIn(b"bundle.bin", body)
            self.assertNotIn(b"origin", body)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", type=Path, required=True)
    parser.add_argument("--client-bin", type=Path)
    opts = parser.parse_args()
    opts.bin = opts.bin.resolve(strict=True)
    if opts.client_bin:
        opts.client_bin = opts.client_bin.resolve(strict=True)
    files.options = identity.options = opts
    suite = unittest.TestSuite([Admin("test_access"), Development("test_counts")])
    if not unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful():
        raise SystemExit(1)
