#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Verify policies with disposable directories and a small temporary memory filesystem."""
import argparse
from hashlib import sha256
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

import files
import volumes


def object_path(root, body):
    h = sha256(body).hexdigest()
    return root / h[:2] / h


class Tiers(volumes.Volumes):
    def setUp(self):
        super().setUp()
        self.cli("repo", "create", files.REPO)
        self.primary = self.root / "data/objects"

    def storage(self, *args, status=0):
        roots = [item for v in reversed(self.volumes) for item in ("--volume", str(v))]
        return self.cli("storage", *map(str, args), "--data-dir", str(self.root / "data"), *roots, status=status)

    def reviewed(self, *args):
        plan = self.storage(*args, "--plan")
        applied = self.storage(*args, "--apply", plan["digest"])
        self.assertTrue(applied["applied"])
        return applied

    def put(self, body):
        self.upload(body)
        self.assertEqual(self.publish({"request_id": "first", "base": 0, "delete": [],
                                       "put": [files.entry("file", body)]})[0], 200)

    def test_copies(self):
        # Two directories on one device cannot satisfy two required copies.
        self.storage("policy", "--copies", 2, "--plan", status=1)
        if not Path("/dev/shm").is_dir() or not os.access("/dev/shm", os.W_OK):
            self.skipTest("no temporary memory filesystem")
        memory = tempfile.TemporaryDirectory(dir="/dev/shm", prefix="pkgpod-")
        self.addCleanup(memory.cleanup)
        second = Path(memory.name) / "extra"
        second.mkdir()
        if second.stat().st_dev == self.primary.stat().st_dev:
            self.skipTest("temporary roots share one filesystem")
        stored = b"old file"
        self.put(stored)
        self.volumes.append(second)
        self.restart()
        self.reviewed("policy", "--copies", 2)
        self.assertEqual(object_path(second, stored).read_bytes(), stored)
        self.restart()
        recent = b"new file"
        self.upload(recent)
        self.assertEqual(object_path(second, recent).read_bytes(), recent)
        candidates = [object_path(v, stored) for v in [self.primary, *self.volumes]]
        self.assertEqual(sum(f.exists() for f in candidates), 2)

        # Corruption of a replica, including unchanged length, must never
        # change the downloaded bytes or destroy the other verified copy.
        bad = object_path(second, stored)
        bad.write_bytes(b"damaged!")
        self.assertEqual(self.download("file", 1)[0], stored)
        report = self.reviewed("maintain")
        self.assertEqual(len(report["review"]["work"]), 1)
        self.assertEqual(bad.read_bytes(), stored)
        quarantine, = second.glob(".pkgpod-damaged-*")
        self.assertEqual(quarantine.read_bytes(), b"damaged!")

        # A missing object on an intact volume can be rebuilt while reading.
        bad.rename(second / "held")
        self.assertEqual(self.download("file", 1)[0], stored)
        self.assertEqual(bad.read_bytes(), stored)
        parked = second.parent / "parked"
        second.rename(parked)
        second.mkdir()
        self.assertEqual(self.download("file", 1)[0], stored)
        status, _, _ = self.request("PUT", "/api/v1/blobs", b"incomplete",
                                    {"Content-Type": "application/octet-stream"})
        self.assertEqual(status, 500)
        self.assertFalse(list(second.iterdir()))
        second.rmdir()
        parked.rename(second)
        self.assertEqual(len(self.cli("version", "list", files.REPO)), 1)

    def test_tiering(self):
        args = ["policy", "--copies", 1, "--archive", 2]
        self.reviewed(*args, "--idle-seconds", 0)
        value = b"rarely accessed"
        self.put(value)
        cold = object_path(self.volumes[1], value)
        self.assertFalse(cold.exists())
        self.storage("maintain", "--run")
        self.assertFalse(cold.exists())
        plan = self.storage("maintain", "--plan")
        self.assertEqual(plan["review"]["work"][0]["tier"], 2)
        self.reviewed(*args, "--idle-seconds", 3600, "--auto-tier")
        self.storage("maintain", "--apply", plan["digest"], status=1)
        hot, = [p for p in (object_path(d, value) for d in [self.primary, self.volumes[0]]) if p.exists()]
        os.utime(hot, (1, 1))
        self.assertEqual(self.download("file", 1)[0], value)
        self.assertFalse(self.storage("maintain", "--plan")["review"]["work"])
        self.reviewed(*args, "--idle-seconds", 0, "--auto-tier")
        self.storage("maintain", "--run")
        self.assertEqual(cold.read_bytes(), value)
        self.assertFalse(hot.exists())
        self.assertEqual(self.download("file", 1)[0], value)
        self.assertFalse(self.storage("maintain", "--run")["review"]["work"])

    def test_drain_replacement(self):
        bodies = [str(n).encode() for n in range(100)
                  if int(sha256(str(n).encode()).hexdigest()[:16], 16) % 3 == 1][:4]
        self.put(bodies[0])
        for body in bodies[1:3]:
            self.upload(body)
        old, new = self.volumes
        args = ["drain", "--from", 1, "--to", 2, "--all"]
        review = self.storage(*args, "--plan")
        self.assertEqual(review["objects"], 3)
        resume = [*args, "--apply", review["digest"]]
        self.assertEqual(self.storage(*resume, "--max-objects", 1)["completed"], 1)
        self.restart()
        self.assertTrue(self.storage("status")["pending"])
        self.upload(bodies[3])
        self.assertFalse(object_path(old, bodies[3]).exists())
        self.assertTrue(self.storage(*resume)["applied"])
        for body in bodies:
            self.assertEqual(object_path(new, body).read_bytes(), body)
        switch = ["replace", "--from", 1]
        self.storage(*switch, "--plan", status=1)
        self.stop(self.process)
        relocated = object_path(new, bodies[0])
        held = self.root / "held-copy"
        relocated.rename(held)
        self.storage(*switch, "--plan", status=1)
        held.rename(relocated)
        self.reviewed(*switch)
        self.assertTrue((old / ".pkgpod-volume").exists())
        refused = subprocess.run(self.command(self.volumes), capture_output=True, timeout=files.TIMEOUT)
        self.assertNotEqual(refused.returncode, 0)
        self.volumes = [new]
        self.start()
        self.assertEqual(self.download("file", 1)[0], bodies[0])
        self.assertEqual(len(self.cli("version", "list", files.REPO)), 1)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", type=Path, required=True)
    parser.set_defaults(client_bin=None)
    options = parser.parse_args()
    options.bin = options.bin.resolve(strict=True)
    files.options = volumes.options = options
    suite = unittest.TestSuite(Tiers(name) for name in Tiers.__dict__ if name.startswith("test_"))
    if not unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful():
        raise SystemExit(1)
