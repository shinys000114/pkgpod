#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Restore live multi-volume data and a signed APT release onto a fresh disk."""

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import select
import sqlite3
import subprocess
from tempfile import TemporaryDirectory
import unittest
from urllib.parse import urlsplit

import apt
import files


class Backup(unittest.TestCase):
    api = apt.Apt.api
    distribute = apt.Apt.distribute
    publish = apt.Apt.publish
    check_clients = apt.Apt.check_clients
    public = apt.Apt.public
    request = files.Files.request

    def setUp(self):
        temp = TemporaryDirectory(prefix="pkgpod-backup-")
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.data = self.root / "data"
        self.backup = self.root / "backup"
        self.restored = self.root / "restored"
        self.port = 0

    def start(self, data, *args):
        process = subprocess.Popen(
            [options.bin, "serve", "--dev", "--listen", f"127.0.0.1:{self.port}",
             "--data-dir", data, *args], stdout=subprocess.PIPE, text=True,
        )
        self.addCleanup(files.Files.stop, process)
        self.assertTrue(select.select([process.stdout], [], [], 15)[0], "server startup timeout")
        self.url = process.stdout.readline().strip().rstrip("/")
        address = urlsplit(self.url)
        self.assertEqual(address.hostname, "127.0.0.1")
        self.assertTrue(address.port)
        self.port = address.port
        return process

    def operation(self, *args, ok=True):
        result = subprocess.run([options.bin, "--json", *args], text=True, timeout=60,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        if ok:
            self.assertEqual(result.returncode, 0, result.stderr)
            return json.loads(result.stdout)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertFalse(result.stdout)
        self.assertTrue(result.stderr)
        return result.stderr

    def create(self, *args, ok=True):
        return self.operation("backup", "--data-dir", self.data, "--output", self.backup,
                              *args, ok=ok)

    def verify(self, ok=True):
        return self.operation("verify-backup", "--input", self.backup, ok=ok)

    def restore(self, ok=True):
        return self.operation("restore", "--input", self.backup, "--data-dir",
                              self.restored, ok=ok)

    def check(self, *args, ok=True):
        return self.operation("check", "--data-dir", self.data, *args, ok=ok)

    def test_missing_or_incomplete_source(self):
        self.assertEqual(json.loads(self.check(ok=False))["code"], "verification_failed")
        self.create(ok=False)
        self.assertFalse(self.data.exists() or self.backup.exists())
        self.data.mkdir()
        self.check(ok=False)
        self.create(ok=False)
        self.assertEqual(list(self.data.iterdir()), [])
        self.verify(ok=False)
        self.assertFalse(self.backup.exists())
        with sqlite3.connect(self.data / "catalog.sqlite") as db:
            db.execute("PRAGMA application_id=0x504b5044")
            db.execute("PRAGMA user_version=2147483647")
        db.close()
        self.assertIn("schema", self.create(ok=False))
        self.assertIn("schema", self.check(ok=False))
        self.assertFalse(self.backup.exists())
        self.assertFalse(list(self.root.glob(".pkgpod-copy-*")))

    def test_online_snapshot_and_verified_restore(self):
        volume = self.root / "volume"
        cache = self.root / "cache"
        volume.mkdir()
        cache.mkdir()
        live = self.start(self.data, "--volume", volume, "--cache-dir", cache,
                          "--cache-bytes", "2097152")
        # Force one old revision onto the second disk and its replacement onto
        # the primary. Only the old revision retains the first object's bytes.
        self.api("repos", {"name": "history"})
        versions = []
        for base in (0, 1):
            data = next(b for i in range(100) if
                        int(sha256(b := f"revision-{i}".encode()).hexdigest()[:16], 16) % 2 == 1 - base)
            versions.append(data)
            self.publish("history", {"record": data}, base)
        digest = sha256(versions[0]).hexdigest()
        self.assertEqual((volume / digest[:2] / digest).read_bytes(), versions[0])
        self.assertIn("history version 1", self.check(ok=False))
        self.assertEqual(self.check("--volume", volume)["objects"], 2)
        self.create(ok=False)  # Missing --volume never silently drops older revisions.
        self.assertFalse(self.backup.exists())

        self.arch = subprocess.check_output(["dpkg", "--print-architecture"], text=True).strip()
        self.key = self.api("keys", {"id": "archive", "uid": "Backup Test <backup@example.test>"})
        self.api("repos", {"name": "alpha"})
        package = apt.package(self.root, "pkgpod-restored", "all", "initial")
        archive = {"pkgpod-restored_1.0-1_all.deb": package}
        self.publish("alpha", archive, 0)
        release = self.distribute("alpha", "repo")
        self.shared_key = self.public("/alpha/key.asc")
        signature = self.public("/alpha/dists/stable/InRelease")

        report = self.create("--volume", volume)
        self.assertEqual(self.check("--volume", volume), report)
        self.assertEqual(report["keys"], 1)
        self.assertGreater(report["objects"], 4)
        self.assertEqual(self.verify(), report)
        self.create("--volume", volume, ok=False)
        self.api("repos", {"name": "after-snapshot"})
        files.Files.stop(live)
        # Even the mount paths from the original server no longer exist.
        for directory in (self.data, volume, cache):
            directory.rename(directory.with_suffix(".offline"))
        key = self.backup / "keys/private/archive.pgp"
        if os.name == "posix":
            for path in (self.backup, key, key.parent, self.backup / "catalog.sqlite"):
                self.assertEqual(path.stat().st_mode & 0o077, 0)
        # Simulate interrupted copies, an omitted signing key, and missing
        # historical data. Never materialize a partial destination.
        old = self.backup / "objects" / digest[:2] / digest
        for required in (self.backup / "COMPLETE", self.backup / "manifest.json",
                         self.backup / "catalog.sqlite", key, old):
            saved = self.root / "withheld"
            required.rename(saved)
            self.verify(ok=False)
            self.restore(ok=False)
            self.assertFalse(self.restored.exists())
            saved.rename(required)
        for damaged in (self.backup / "manifest.json", self.backup / "catalog.sqlite", old):
            original = damaged.read_bytes()
            damaged.write_bytes(bytes([original[0] ^ 1]) + original[1:])
            error = self.verify(ok=False)
            if damaged == old:
                self.assertIn("history version 1", error)
                self.assertIn("pool/main/record", error)
            self.restore(ok=False)
            self.assertFalse(self.restored.exists())
            damaged.write_bytes(original)

        self.assertEqual(self.restore(), report)
        self.restore(ok=False)
        self.assertEqual(self.verify(), report)
        self.assertFalse(list(self.root.glob(".pkgpod-copy-*")))
        self.start(self.restored)
        self.assertEqual({r["name"] for r in self.api("repos")}, {"alpha", "history"})
        self.assertEqual(self.api("keys"), [self.key])
        self.assertEqual(self.public("/alpha/dists/stable/InRelease"), signature)
        for version, expected in enumerate(versions, 1):
            path = f"/api/v1/repos/history/download?version={version}&path=pool/main/record"
            self.assertEqual(self.public(path), expected)
        self.check_clients("restored-apt", {"alpha": "repo"}, {"alpha": release}, {"alpha": archive})
        # Sign a new release after restore, proving the private key is usable too.
        self.distribute("alpha", "central")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", type=Path, required=True)
    options, remaining = parser.parse_known_args()
    options.bin = options.bin.resolve(strict=True)
    unittest.main(argv=[__file__, *remaining], verbosity=2)
