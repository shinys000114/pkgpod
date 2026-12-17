#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Check transfer accounting and pacing using a tiny loopback source."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import json
import subprocess
from pathlib import Path
import time
import unittest

import identity
import sources
import worker

RULES = """
[[rule]]
name = "shared"
kind = "download"
bytes_per_second = 4096

[[rule]]
name = "owner"
kind = "download"
repo = "eager"
team = "ops"
user = "owner"
bytes_per_second = 8192

[[rule]]
name = "staging"
kind = "upload"
repo = "draft"
bytes_per_second = 8192

[[rule]]
name = "scheduled"
kind = "mirror"
repo = "eager"
bytes_per_second = 8192

[[rule]]
name = "fills"
kind = "proxy"
repo = "lazy"
bytes_per_second = 8192

[[rule]]
name = "public"
kind = "download"
repo = "lazy"
bytes_per_second = 16384
"""


class Traffic(worker.Worker):
    def limits(self):
        status, _, raw = self.request("GET", "/api/v1/diagnostics", headers=self.headers)
        self.assertEqual(status, 200)
        return {rule["name"]: rule for rule in json.loads(raw)["bandwidth"]}

    def test_traffic(self):
        # Start an authenticated server and a separate worker with the same
        # file. Each process shares its own clocks across matching requests.
        self.stop(self.server)
        path = self.directory / "traffic.toml"
        config = self.directory / "serve.toml"
        config.write_text(f"version=1\ndata_dir={json.dumps(str(self.directory))}\n"
                          f"bandwidth={json.dumps(str(path))}\n")

        def check():
            return subprocess.run([args.bin, "config", "check", "--config", config],
                                  env=self.env, capture_output=True, timeout=10)

        path.write_text(RULES.replace("4096", "0"))
        self.assertNotEqual(check().returncode, 0)
        path.write_text(RULES)
        self.assertEqual(check().returncode, 0)
        self.common.extend(["--bandwidth", path])
        self.start()
        self.headers = {"Authorization": "Bearer " + self.token}
        self.cli("team", "create", "ops")
        self.cli("team", "set-members", "ops", "--member", "owner")
        self.cli("repo", "create", "draft")
        first = b"x" * 1024
        self.upstream.artifact = first
        self.create("eager", "mirror", 60)
        self.assertGreater(self.limits()["scheduled"]["bytes"], len(first))
        upload = {**self.headers, "Content-Type": "application/octet-stream"}
        status, _, _ = self.request("PUT", "/api/v1/blobs?repo=draft", b"new", upload)
        self.assertIn(status, (200, 201))
        self.assertEqual(self.limits()["staging"]["bytes"], 3)
        status, _, raw = self.request("GET", "/api/v1/diagnostics", headers=self.headers)
        self.assertEqual(status, 200)
        state = json.loads(raw)["scheduler"]
        self.assertEqual((state["mirror_bps"], state["proxy_bps"]), (16 << 20, 64 << 20))
        self.assertLessEqual(state["limit"], 4)

        def read():
            return self.request("GET", "/api/v1/repos/eager/download?path=bundle.bin",
                                headers=self.headers)

        with ThreadPoolExecutor(max_workers=2) as pool:
            start = time.monotonic()
            jobs = [pool.submit(read) for _ in range(2)]
            for job in jobs:
                status, _, raw = job.result()
                self.assertEqual((status, raw), (200, first))
            # Two 1 KiB bodies share 4 KiB/s, so they take at least 0.5s.
            self.assertGreaterEqual(time.monotonic() - start, 0.46)
        rules = self.limits()
        self.assertEqual(rules["shared"]["bytes"], 2048)
        self.assertEqual(rules["owner"]["bytes"], 2048)
        self.assertGreater(rules["shared"]["wait_ms"], 300)

        self.upstream.artifact = b"proxy-body"
        self.create("lazy", "proxy")
        for _ in range(2):
            status, _, raw = self.request("GET", "/lazy/bundle.bin")
            self.assertEqual((status, raw), (200, self.upstream.artifact))
        rules = self.limits()
        self.assertEqual(rules["fills"]["bytes"], len(self.upstream.artifact))
        self.assertEqual(rules["public"]["bytes"], 2 * len(self.upstream.artifact))

        self.upstream.artifact = b"z" * 2048
        self.due()
        start = time.monotonic()
        self.assertEqual(json.loads(self.once().stdout), {"checked": 1, "failed": 0})
        self.assertGreaterEqual(time.monotonic() - start, 0.23)
        status, headers, raw = self.request("GET", "/eager/bundle.bin",
                                            headers={"Range": "bytes=2-4"})
        self.assertEqual((status, headers["Content-Length"], raw), (206, "3", b"zzz"))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", type=Path, required=True)
    args = parser.parse_args()
    args.bin = args.bin.resolve(strict=True)
    args.client_bin = None
    worker.options = identity.options = sources.options = args
    suite = unittest.TestSuite([Traffic("test_traffic")])
    if not unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful():
        raise SystemExit(1)
