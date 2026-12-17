# SPDX-License-Identifier: AGPL-3.0-only
"""Copy a frozen release between two independent authenticated temporary servers."""
import json
import subprocess
import unittest

import files
import identity
import registry


class Replication(unittest.TestCase):
    def server(self):
        instance = identity.Identity()
        self.addCleanup(instance.doCleanups)
        instance.setUp()
        return instance, instance.login("owner", instance.password)

    def setUp(self):
        identity.options = files.options
        self.source, self.reader = self.server()
        self.target, self.writer = self.server()
        self.staging = self.source.root / "temporary files"
        self.staging.mkdir()
        self.source_data = b"pinned bytes"
        self.path = "dist/our app"
        for name in ("builds", "docs", "not-selected"):
            self.source.cli(self.reader, "repo", "create", name)
        self.publish("builds", 0, self.source_data)
        self.publish("docs", 0, self.source_data)
        self.original = self.source.cli(
            self.reader, "bundle", "create", "release", "--pin", "builds@1", "--pin", "docs@1",
        )
        self.publish("builds", 1, b"new head")

    def publish(self, name, base, data):
        path = self.source.root / "fixture"
        path.write_bytes(data)
        self.source.cli(self.reader, "file", "publish", name, "--expected-version", str(base),
                        "--request-id", f"publish-{base}", "--put", f"{self.path}={path}")

    def replicate(self, *args, status=0, prefix="demo", destination=True):
        env = dict(self.source.env, PKGPOD_TOKEN=self.reader, TMPDIR=str(self.staging))
        if destination:
            env["PKGPOD_DEST_TOKEN"] = self.writer
        result = subprocess.run(
            [files.options.bin, "--server", self.source.url, "--json", "bundle", "replicate",
             "release", "--to", self.target.url, "--prefix", prefix, *args],
            capture_output=True, text=True, env=env, timeout=identity.TIMEOUT,
        )
        self.assertEqual(result.returncode, status, "bundle replicate exit code")
        for value in (self.reader, self.writer):
            self.assertFalse(value in result.stdout or value in result.stderr)
        self.assertEqual(list(self.staging.iterdir()), [])
        return json.loads(result.stderr if status else result.stdout)

    def test_copy_selected_snapshots_and_retry(self):
        args = ["--digest", self.original["digest"], "--max-bytes", str(len(self.source_data))]
        result = self.replicate(*args)
        self.assertEqual((result["objects"], result["files"]), (1, 2))
        self.assertEqual(result["digest"], self.original["digest"])
        bundle = self.target.cli(self.writer, "bundle", "show", "demo-release")
        self.assertEqual(bundle, result["bundle"])
        self.assertNotEqual(bundle["digest"], self.original["digest"])
        self.assertEqual(self.replicate(*args), result)
        repos = self.target.cli(self.writer, "repo", "list")
        self.assertCountEqual([r["name"] for r in repos], ["demo-builds", "demo-docs"])
        for repo in repos:
            self.assertEqual(repo["head"], 1)
            target = self.target.root / repo["name"]
            self.target.cli(self.writer, "file", "download", repo["name"], self.path,
                            "--output", target)
            self.assertEqual(target.read_bytes(), self.source_data)
        self.assertEqual(self.source.cli(self.reader, "bundle", "list"), [self.original])

    def test_preflight_before_creation(self):
        self.replicate("--max-bytes", "1", status=2)
        self.replicate("--digest", "0" * 64, status=2)
        self.replicate(destination=False, status=7)
        self.assertEqual(self.target.cli(self.writer, "repo", "list"), [])
        prior = self.target.cli(self.writer, "repo", "create", "demo-docs")
        self.replicate(status=2)
        self.assertEqual(self.target.cli(self.writer, "repo", "list"), [prior])
        self.assertEqual(self.target.cli(self.writer, "bundle", "list"), [])
        self.assertEqual(self.replicate(prefix="new")["bundle"]["name"], "new-release")


if __name__ == "__main__":
    registry.main(Replication)
