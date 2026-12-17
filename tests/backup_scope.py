#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Scoped snapshots, supplemental object stores and pinned proxy recovery on loopback."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import tempfile
import unittest

from urllib.parse import urlsplit

import apt_large
import files
import sources


def obj(root, body):
    digest = sha256(body).hexdigest()
    return root / "objects" / digest[:2] / digest


class BackupSteps:
    def setUp(self):
        super().setUp()
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.work = Path(work.name)
        self.point = self.work / "point"
        self.target = self.work / "restored"

    def offline(self, *args, status=0):
        run = subprocess.run([sources.options.bin, "--json", *map(str, args)],
                             capture_output=True, timeout=60)
        self.assertEqual(run.returncode, status, repr(run))
        return json.loads(run.stderr if status else run.stdout)

    def backup(self, *args, status=0):
        result = self.offline("backup", "--data-dir", self.directory, "--output",
                              self.point, *args, status=status)
        if status:
            self.assertFalse(self.point.exists())
        else:
            self.assertEqual(result, self.offline("verify-backup", "--input", self.point))
        return result

    def restore(self, *args, status=0):
        result = self.offline("restore", "--input", self.point, "--data-dir",
                              self.target, *args, status=status)
        if status:
            self.assertFalse(self.target.exists())
        return result


class Signed(BackupSteps, apt_large.LargeMirror):
    def test_scope_apt(self):
        self.directory = self.root / "data"
        path, index = self.package_record("sample")
        self.sign("stable", {("main", self.native): index})
        config = dict(version=0, format="deb", suite="stable", components=["main"],
                      architectures=[self.native], key="origin", host=urlsplit(self.url).netloc,
                      prefix="apt", host_key=False, repo_key=True, central_key=False)
        self.api("sources", dict(name="apt", mode="proxy", url=self.upstreams[0],
                                 key_armor=self.armor, config=config, interval=0))
        report = self.backup("--mode", "exclude-proxy")
        self.assertEqual(report["coverage"]["refetchable_objects"], 1)
        self.assertEqual(report["coverage"]["external_objects"], 0)
        self.assertGreater(report["objects"], 2)
        self.assertFalse(obj(self.point, self.content[path]).exists())
        self.stop(self.process)
        self.restore("--allow-proxy-refetch")
        self.directory.rename(self.root / "original")
        self.target.rename(self.directory)
        self.requests.clear()
        self.start(port=self.port)
        self.assertEqual(self.public("/apt/key.asc"), self.armor.encode())
        self.assertEqual(self.public("/apt/dists/stable/InRelease"),
                         self.content["dists/stable/InRelease"])
        self.assertEqual(self.public(f"/apt/dists/stable/main/binary-{self.native}/Packages"), index)
        self.assertFalse(self.requests)
        self.assertEqual(self.public("/apt/" + path), self.content[path])
        self.assertEqual(self.requests, [path])


class Scoped(BackupSteps, sources.Sources):
    def test_scope_proxy(self):
        self.upstream.artifact = b"origin-1"
        self.create("lazy", "proxy")
        self.backup(status=1)
        report = self.backup("--mode", "exclude-proxy")
        self.assertEqual(report["coverage"]["refetchable_objects"], 1)
        self.assertEqual(report["coverage"]["refetchable_bytes"], 8)
        self.assertEqual(report["objects"], 0)
        self.restore(status=1)
        self.restore("--allow-proxy-refetch")
        self.assertEqual(self.upstream.downloads, 0)
        check = ["check", "--data-dir", self.target]
        self.offline(*check, status=1)
        deferred = self.offline(*check, "--allow-proxy-refetch")
        self.assertEqual(deferred["coverage"]["refetchable_objects"], 1)
        self.stop(self.server)
        self.directory = self.target
        self.start()
        self.upstream.artifact = b"origin-2"
        self.assertEqual(self.request("GET", "/lazy/bundle.bin")[0], 502)
        self.upstream.artifact = b"origin-1"
        self.assertEqual(self.request("GET", "/lazy/bundle.bin")[2], b"origin-1")
        self.upstream.artifact = None
        self.assertEqual(self.request("GET", "/lazy/bundle.bin")[2], b"origin-1")
        self.assertEqual(self.upstream.downloads, 2)
        self.offline(*check)
        obj(self.target, b"origin-1").write_bytes(b"corrupt!")
        self.offline(*check, "--allow-proxy-refetch", status=1)

    def test_scope_shared_history(self):
        self.upstream.artifact = b"shared"
        self.create("lazy", "proxy")
        self.cli("repo", "fork", "lazy", "--to", "forked", "--version", "1")
        self.upstream.artifact = b"cache"
        self.cli("source", "sync", "lazy", "--expected-version", "1")
        self.assertEqual(self.request("GET", "/lazy/bundle.bin")[2], b"cache")
        result = self.backup("--mode", "exclude-proxy")
        self.assertEqual(result["coverage"]["refetchable_objects"], 1)
        self.assertTrue(obj(self.point, b"shared").is_file())
        self.assertFalse(obj(self.point, b"cache").exists())
        self.restore("--object-root", self.directory / "objects")
        self.offline("check", "--data-dir", self.target)
        self.target = self.work / "bad"
        obj(self.point, b"shared").write_bytes(b"broken")
        self.restore("--object-root", self.directory / "objects", status=1)

    def test_scope_metadata(self):
        self.upstream.artifact = b"stable"
        self.create("repo", "mirror")
        self.backup("--mode", "metadata", "--repo", "repo", status=1)
        report = self.backup("--mode", "metadata")
        self.assertEqual(report["objects"], 0)
        self.assertEqual(report["coverage"]["external_bytes"], 6)
        self.restore("--allow-proxy-refetch", status=1)
        bad = obj(self.work, b"stable")
        bad.parent.mkdir(parents=True)
        bad.write_bytes(b"broken")
        self.restore("--object-root", self.work / "objects", status=1)
        self.restore("--object-root", self.directory / "objects")
        self.offline("check", "--data-dir", self.target)
        manifest = self.point / "manifest.json"
        meta = json.loads(manifest.read_bytes())
        meta["report"]["coverage"]["external_bytes"] += 1
        manifest.write_text(json.dumps(meta))
        (self.point / "COMPLETE").write_text(sha256(manifest.read_bytes()).hexdigest() + "\n")
        self.offline("verify-backup", "--input", self.point, status=1)

    def test_scope_repositories(self):
        self.upstream.artifact = b"before"
        self.create("selected", "mirror")
        self.create("shared", "mirror")
        self.upstream.artifact = b"after"
        self.cli("source", "sync", "selected", "--expected-version", "1")
        self.upstream.artifact = b"external"
        self.create("other", "mirror")
        self.backup("--repo", "unknown", status=1)
        self.backup("--repo", "selected", "--repo", "selected", status=1)
        result = self.backup("--repo", "selected")
        self.assertEqual(result["objects"], 2)
        self.assertEqual(result["coverage"]["external_objects"], 1)
        self.assertFalse(obj(self.point, b"external").exists())
        out = self.work / "export"
        cmd = ["recovery", "extract", "--input", self.point, "--output", out]
        self.offline(*cmd, "--repo", "shared", "--plan", status=1)
        cmd += ["--repo", "selected", "--version", 1]
        plan = self.offline(*cmd, "--plan")
        self.offline(*cmd, "--apply", plan["digest"])
        self.assertEqual((out / "files/bundle.bin").read_bytes(), b"before")
        self.restore(status=1)
        self.restore("--object-root", self.directory / "objects")
        self.offline("check", "--data-dir", self.target)

    def test_scope_multiple_roots(self):
        for name in ("first", "second", "third"):
            self.upstream.artifact = name.encode()
            self.create(name, "mirror")
        report = self.backup("--repo", "first", "--repo", "third")
        self.assertEqual(report["coverage"]["scope"]["repositories"], ["first", "third"])
        self.assertEqual((report["objects"], report["coverage"]["external_objects"]), (2, 1))
        self.assertFalse(obj(self.point, b"second").exists())
        self.point = self.work / "metadata"
        self.backup("--mode", "metadata")
        roots = [self.work / "a", self.work / "b"]
        for i, body in enumerate([b"first", b"second", b"third"]):
            dest = obj(roots[i % 2], body)
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(body)
        first = ["--object-root", roots[0] / "objects"]
        self.restore(*first, status=1)
        self.restore(*first, "--object-root", roots[1] / "objects")
        self.assertEqual(self.offline("check", "--data-dir", self.target)["objects"], 3)

    def test_scope_schedule(self):
        self.upstream.artifact = b"mirror"
        self.create("sample", "mirror")
        dest = ["--destination", self.work / "schedule"]
        self.offline("recovery", "configure", *dest, "--mode", "metadata",
                     "--data-dir", self.directory, "--rpo-seconds", 600, "--rto-seconds", 120)
        point = self.offline("recovery", "run", *dest)["point"]
        self.assertEqual(point["coverage"]["external_objects"], 1)
        cmd = ["recovery", "drill", *dest, "--point", 1, "--output", self.target]
        self.offline(*cmd, status=1)
        self.assertFalse(self.target.exists())
        self.offline(*cmd, "--object-root", self.directory / "objects")
        status = self.offline("recovery", "status", *dest)
        self.assertEqual(status["last_drill"]["repositories"], 1)
        self.assertEqual(status["policy"]["scope"]["mode"], "metadata")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", required=True, type=Path)
    sources.options = parser.parse_args()
    sources.options.client_bin = None
    files.options = sources.options
    loader = unittest.TestLoader()
    loader.testMethodPrefix = "test_scope_"
    unittest.main(argv=[__file__], verbosity=2, testLoader=loader)
