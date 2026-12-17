#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Move and replicate immutable objects between disposable directory roots."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
import time
import unittest

import files
import volumes


class Placement(volumes.Volumes):
    def setUp(self):
        super().setUp()
        self.cli("repo", "create", files.REPO)
        self.roots = [self.root / "data/objects", *self.volumes]
        self.args = ["--data-dir", str(self.root / "data"),
                     *[v for disk in reversed(self.volumes) for v in ("--volume", str(disk))]]
        # Select canonical placement bucket 1 independent of mount ordering.
        self.objects = {}
        puts = []
        n = 0
        while len(self.objects) < 4:
            n += 1
            body = (f"immutable-{n}".encode()) * 3000
            digest = sha256(body).hexdigest()
            if int(digest[:16], 16) % 3 != 1:
                continue
            local = self.root / digest
            local.write_bytes(body)
            self.objects[digest] = body
            puts.extend(["--put", f"{digest}={local}"])
        self.cli("file", "publish", files.REPO, "--request-id", "first", "--expected-version", "0", *puts)

    def storage(self, *args, status=0):
        return self.cli("storage", *args, *self.args, status=status)

    def locations(self, digest):
        result = self.storage("locate", "--sha256", digest)
        self.assertEqual(result["bytes"], len(self.objects[digest]))
        self.assertEqual([v["filesystem_index"] for v in result["volumes"]], [0, 0, 0])
        return [v["index"] for v in result["volumes"] if v["present"]]

    def test_online(self):
        single = next(iter(self.objects))
        self.assertEqual(self.locations(single), [1])
        replicate = ["replicate", "--from", "1", "--to", "2", "--sha256", single]
        plan = self.storage(*replicate, "--plan")
        self.assertEqual(plan["objects"], 1)
        self.assertTrue(plan["same_filesystem"])
        self.assertEqual(self.locations(single), [1])
        # Copy windows have a separate budget from network transfers.
        rules = self.root / "traffic.toml"
        rules.write_text('[[rule]]\nname="local"\nkind="copy"\nbytes_per_second=131072\n')
        started = time.monotonic()
        self.storage(*replicate, "--apply", plan["digest"], "--bandwidth", str(rules))
        self.assertGreaterEqual(time.monotonic() - started, len(self.objects[single]) / 131072 * .95)
        self.assertEqual(self.locations(single), [1, 2])
        # Moving into an existing copy would silently reduce the count.
        skip = self.storage("move", *replicate[1:], "--plan")
        self.assertEqual((skip["objects"], skip["already_present"]), (0, 1))
        # Detaching the old directory must not prevent reading the replica.
        missing = self.root / "missing"
        self.volumes[0].rename(missing)
        self.assertEqual(self.download(single, 1)[0], self.objects[single])
        missing.rename(self.volumes[0])

        move = ["move", "--from", "1", "--to", "0", "--all"]
        report = self.storage(*move, "--plan")
        self.assertEqual(report["objects"], 4)
        self.assertEqual(report["bytes"], sum(map(len, self.objects.values())))
        resume = [*move, "--apply", report["digest"]]
        self.storage(*move, "--apply", "0" * 64, status=1)
        first = self.storage(*resume, "--max-objects", "1")
        self.assertFalse(first["applied"])
        self.assertEqual(first["completed"], 1)
        self.restart()
        # Simulate a crash after copying the next complete object but
        # before removing its original directory entry.
        inflight = sorted(self.objects)[1]
        target = self.roots[0] / inflight[:2] / inflight
        target.parent.mkdir(exist_ok=True)
        target.write_bytes(self.objects[inflight])
        self.assertIn(1, self.locations(inflight))
        self.storage(*replicate, "--apply", report["digest"], status=1)
        # Resume while reading historical paths. Moving from a later root
        # to an earlier one exercises the lookup/switch lock.
        with ThreadPoolExecutor(max_workers=2) as executor:
            task = executor.submit(self.storage, *resume)
            for digest, data in self.objects.items():
                self.assertEqual(self.download(digest, 1)[0], data)
            final = task.result()
        self.assertTrue(final["applied"])
        self.assertEqual(final["completed"], 4)
        for digest in self.objects:
            self.assertEqual(self.locations(digest), [0, 2] if digest == single else [0])
        self.assertEqual(len(self.cli("version", "list", files.REPO)), 1)
        check = subprocess.check_output([options.bin, "--json", "check", *self.args], timeout=files.TIMEOUT)
        self.assertEqual(json.loads(check)["objects"], 4)

    def test_protection(self):
        move = ["move", "--from", "1", "--to", "2", "--all"]
        first = sorted(self.objects)[0]
        source = self.volumes[0] / first[:2] / first
        dest = self.volumes[1] / first[:2] / first
        dest.parent.mkdir(exist_ok=True)
        os.link(source, dest)
        self.storage(*move, "--plan", status=1)
        self.assertEqual(source.read_bytes(), self.objects[first])
        dest.unlink()
        high = [*move, "--reserve-bytes", str(2**64 - 1)]
        blocked = self.storage(*high, "--plan")
        self.storage(*high, "--apply", blocked["digest"], status=1)
        self.assertEqual(source.read_bytes(), self.objects[first])
        self.assertFalse(dest.exists())
        self.storage("cancel", "--digest", "0" * 64, status=1)
        self.storage("cancel", "--digest", blocked["digest"])

        plan = self.storage(*move, "--plan")
        resume = [*move, "--apply", plan["digest"]]
        # A changed source invalidates the review even at the same length.
        source.write_bytes(b"!" * len(self.objects[first]))
        self.storage(*resume, status=1)
        self.assertFalse(dest.exists())
        source.write_bytes(self.objects[first])
        self.storage(*resume, status=1)
        new = self.storage(*move, "--plan")
        resume = [*move, "--apply", new["digest"]]
        self.storage(*resume, "--max-objects", "1")
        self.assertTrue(dest.is_file())
        damaged = sorted(self.objects)[1]
        old = self.volumes[0] / damaged[:2] / damaged
        bad = self.volumes[1] / damaged[:2] / damaged
        bad.parent.mkdir(exist_ok=True)
        bad.write_bytes(b"not a complete object")
        self.storage(*resume, status=1)
        self.assertEqual(old.read_bytes(), self.objects[damaged])
        self.assertEqual(bad.read_bytes(), b"not a complete object")
        self.storage("cancel", "--digest", new["digest"])
        self.assertEqual(dest.read_bytes(), self.objects[first])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", type=Path, required=True)
    parser.set_defaults(client_bin=None)
    options = parser.parse_args()
    options.bin = options.bin.resolve(strict=True)
    files.options = volumes.options = options
    tests = unittest.TestSuite([Placement("test_online"), Placement("test_protection")])
    if not unittest.TextTestRunner(verbosity=2).run(tests).wasSuccessful():
        raise SystemExit(1)
