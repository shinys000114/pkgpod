#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Exercise mirror scheduling, lazy byte verification and editable forks on loopback."""

import argparse
from contextlib import closing
import json
import os
from pathlib import Path
import select
import sqlite3
import subprocess
import tempfile
import time
import unittest
from urllib.parse import urlsplit

import files
from openapi import files_upstream


class Sources(unittest.TestCase):
    request = files.Files.request
    stop = staticmethod(files.Files.stop)

    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="pkgpod-sources-")
        self.addCleanup(tmp.cleanup)
        self.directory = Path(tmp.name)
        fixture = files_upstream()
        self.upstream = fixture.__enter__()
        self.addCleanup(fixture.__exit__, None, None, None)
        self.port = 0
        self.start()

    def start(self):
        # Rebind the original port so the persisted public host remains reachable.
        self.server = subprocess.Popen(
            [options.bin, "serve", "--dev", "--listen", f"127.0.0.1:{self.port}",
             "--data-dir", self.directory, "--allow-upstream", self.upstream.url],
            stdout=subprocess.PIPE, text=True,
        )
        self.addCleanup(self.stop, self.server)
        self.assertTrue(select.select([self.server.stdout], [], [], files.TIMEOUT)[0])
        self.url = self.server.stdout.readline().strip()
        addr = urlsplit(self.url)
        self.assertEqual((addr.scheme, addr.hostname), ("http", "127.0.0.1"), self.url)
        self.assertTrue(addr.port)
        self.port, self.host = addr.port, addr.netloc

    def cli(self, *args, status=0):
        env = dict(os.environ, NO_PROXY="127.0.0.1", no_proxy="127.0.0.1")
        env.pop("PKGPOD_TOKEN", None)
        result = subprocess.run(
            [options.client_bin or options.bin, "--server", self.url, "--json", *args],
            env=env, capture_output=True, timeout=files.TIMEOUT,
        )
        self.assertEqual(result.returncode, status, repr(result))
        return json.loads(result.stderr if status else result.stdout)

    def create(self, name, mode, interval=0):
        return self.cli("source", "create", name, "--mode", mode, "--url", self.upstream.url,
                        "--interval", str(interval), "--format", "files", "--public",
                        "--host", self.host, "--prefix", name)

    def snapshot(self, name, version, expected):
        snapshot = self.cli("file", "list", name, "--repo-version", str(version))
        self.assertEqual(snapshot, {"version": version, "files": [files.entry("bundle.bin", expected)]})
        status, _, body = self.request(
            "GET", f"/api/v1/repos/{name}/download?path=bundle.bin&version={version}",
        )
        self.assertEqual((status, body), (200, expected))

    def test_retry_preserves_the_original_sync_request(self):
        def wait(job, expected):
            deadline = time.monotonic() + files.TIMEOUT
            while time.monotonic() < deadline:
                current = self.cli("queue", "show", str(job["id"]))
                if current["state"] == expected:
                    return
                time.sleep(.2)
            self.fail(f"Expected {expected}, last state {current['state']}")

        self.upstream.artifact = b"first"
        self.create("nightly", "mirror")
        self.upstream.artifact = None
        job = self.cli("queue", "sync", "nightly", "--expected-version", "1",
                       "--priority", "3", "--request-id", "before")
        wait(job, "failed")
        self.assertEqual(self.request("GET", "/nightly/bundle.bin")[2], b"first")
        self.upstream.artifact = b"second"
        args = ("queue", "retry", str(job["id"]), "--request-id", "after")
        new = self.cli(*args)
        self.assertNotEqual(new["id"], job["id"])
        self.assertEqual(new["input"], dict(job["input"], request_id="after"))
        wait(new, "succeeded")
        self.assertEqual(self.cli(*args)["id"], new["id"])
        self.assertEqual(self.request("GET", "/nightly/bundle.bin")[2], b"second")

    def test_mirror_keeps_previous_publication_and_resumes_schedule(self):
        self.upstream.artifact = b"first"
        first = self.create("eager", "mirror", interval=60)
        self.assertEqual(first["version"], 1)
        self.assertEqual(self.upstream.downloads, 1)
        self.upstream.artifact = None
        problem = self.cli("source", "sync", "eager", "--expected-version", "1", status=6)
        self.assertEqual((problem["code"], problem["status"]), ("upstream", 502))
        previous = self.cli("source", "show", "eager")
        self.assertEqual(previous["version"], 1)
        self.assertTrue(previous["last_error"])
        self.assertEqual(self.request("GET", "/eager/bundle.bin")[2], b"first")

        # Age a single timestamp in this stopped, disposable SQLite fixture. Let
        # the real scheduler fetch and publish without issuing a sync request.
        self.stop(self.server)
        with closing(sqlite3.connect(self.directory / "catalog.sqlite")) as db, db:
            count = db.execute(
                "UPDATE sources SET checked_at = checked_at - interval - 1 WHERE interval = 60"
            ).rowcount
            self.assertEqual(count, 1)
        self.upstream.artifact = b"second"
        self.start()
        deadline = time.monotonic() + files.TIMEOUT
        while True:
            status, _, raw = self.request("GET", "/api/v1/sources/eager")
            self.assertEqual(status, 200, raw)
            latest = json.loads(raw)
            if latest["version"] == 2:
                break
            if time.monotonic() >= deadline:
                self.fail(f"mirror did not update on schedule: {latest}")
            time.sleep(0.2)

        self.assertFalse(latest["last_error"])
        self.assertEqual(self.upstream.downloads, 2)
        self.assertEqual(self.cli("source", "list"), [latest])
        self.upstream.artifact = None
        self.assertEqual(self.request("GET", "/eager/bundle.bin")[2], b"second")
        self.snapshot("eager", 1, b"first")
        self.snapshot("eager", 2, b"second")

    def test_proxy_accepts_large_streamed_file_descriptors(self):
        self.upstream.artifact = b"metadata only"
        self.upstream.declared_size = 10 << 30
        self.assertEqual(self.create("large", "proxy")["version"], 1)
        self.assertEqual(self.upstream.downloads, 0)
        self.upstream.declared_size += 1
        self.cli("source", "sync", "large", "--expected-version", "1", status=6)
        self.assertEqual(self.cli("source", "show", "large")["version"], 1)

    def test_proxy_pins_bytes_and_fork_is_independent(self):
        self.upstream.artifact = b"proxy-v1"
        self.create("lazy", "proxy")
        self.assertEqual(self.upstream.downloads, 0)
        # The upstream replaced a file between reading its manifest and fetching
        # the same path. Equal lengths must not mask a different digest.
        self.upstream.artifact = b"proxy-v2"
        status, _, raw = self.request("GET", "/api/v1/repos/lazy/download?path=bundle.bin&version=1")
        self.assertEqual(status, 502, raw)
        self.assertEqual(json.loads(raw)["code"], "upstream")
        self.upstream.artifact = b"proxy-v1"
        status, _, body = self.request("GET", "/lazy/bundle.bin", headers={"Range": "bytes=6-7"})
        self.assertEqual((status, body), (206, b"v1"))
        self.assertEqual(self.upstream.downloads, 2)
        self.snapshot("lazy", 1, b"proxy-v1")
        self.assertEqual(self.upstream.downloads, 2)

        self.upstream.artifact = b"proxy-v2"
        changed = self.cli("source", "sync", "lazy", "--expected-version", "1")
        self.assertEqual(changed["version"], 2)
        self.assertEqual(self.upstream.downloads, 2)
        # Fork before downloading v2. Fork must make the body available offline.
        fork = self.cli("repo", "fork", "lazy", "--to", "local", "--version", "2")
        self.assertEqual(fork, {"name": "local", "source": "lazy", "source_version": 2, "version": 1})
        self.assertEqual(self.upstream.downloads, 3)
        self.stop(self.server)
        self.upstream.artifact = None
        self.start()
        self.assertEqual(self.cli("source", "list"), [changed])
        self.snapshot("lazy", 1, b"proxy-v1")
        self.snapshot("lazy", 2, b"proxy-v2")
        self.snapshot("local", 1, b"proxy-v2")
        local = self.directory / "local.bin"
        local.write_bytes(b"local changes")
        self.cli("file", "publish", "local", "--expected-version", "1",
                 "--request-id", "edit", "--put", f"bundle.bin={local}")
        self.snapshot("local", 2, b"local changes")
        self.assertEqual(self.request("GET", "/lazy/bundle.bin")[2], b"proxy-v2")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", type=Path, required=True, help="server-enabled pkgpod binary")
    parser.add_argument("--client-bin", type=Path, help="separate CLI-only pkgpod binary")
    options, remaining = parser.parse_known_args()
    options.bin = options.bin.resolve(strict=True)
    if options.client_bin:
        options.client_bin = options.client_bin.resolve(strict=True)
    unittest.main(argv=[__file__, *remaining], verbosity=2)
