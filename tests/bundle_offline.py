# SPDX-License-Identifier: AGPL-3.0-only
"""Round-trip a content-addressed export between two disposable catalogs."""
from hashlib import sha256
import json
import os
import subprocess

import files
import registry


class Offline(registry.Fixture):
    def setUp(self):
        super().setUp()
        self.target = files.Files()
        self.addCleanup(self.target.doCleanups)
        self.target.setUp()
        self.assertNotEqual(self.target.url, self.url)
        self.export = self.root / "offline release"
        self.shared = b"one object, three paths"
        self.docs = b"documentation"
        # Metadata paths can coexist even when they would conflict on disk.
        self.members = {"app": {"dist": self.shared, "dist/툴 1": self.shared},
                        "docs": {"index.txt": self.docs, "tool": self.shared}}
        for name, entries in self.members.items():
            self.cli("repo", "create", name)
            self.put(name, entries, 0)
        self.put("app", {"dist": b"new head"}, 1)
        self.source = self.cli("bundle", "create", "release", "--pin", "docs@1", "--pin", "app@1")
        self.digest = self.source["digest"]
        self.receipt = self.cli("bundle", "export", "release", "--output", self.export)
        self.objects = self.export / "objects"
        self.manifest = self.export / "manifest.json"
        self.restore = ["bundle", "import", self.export, "--prefix", "demo", "--digest", self.digest]

    def put(self, repo, entries, base):
        args = []
        for i, (path, value) in enumerate(entries.items()):
            local = self.root / f"input-{i}"
            local.write_bytes(value)
            args.extend(["--put", f"{path}={local}"])
        self.cli("file", "publish", repo, "--expected-version", str(base),
                 "--request-id", f"p{base}", *args)

    def test_verify_restore_and_repeat(self):
        self.assertEqual(self.receipt, {"name": "release", "digest": self.digest,
                                        "repositories": 2, "files": 4, "objects": 2})
        self.assertCountEqual([p.name for p in self.export.iterdir()], ["manifest.json", "objects"])
        self.assertCountEqual([p.name for p in self.objects.iterdir()],
                              [sha256(data).hexdigest() for data in (self.shared, self.docs)])
        self.cli("bundle", "export", "release", "--output", self.export, status=2)
        empty = self.root / "empty"
        empty.mkdir()
        self.cli("bundle", "export", "release", "--output", empty, status=2)
        self.assertEqual(list(empty.iterdir()), [])

        # Even server URL parsing and credentials are unnecessary for verify.
        self.stop(self.process)
        offline = subprocess.run(
            [files.options.bin, "--json", "--server", "offline", "bundle", "verify",
             self.export, "--digest", self.digest],
            capture_output=True, env={"PATH": os.environ["PATH"]}, timeout=files.TIMEOUT,
        )
        self.assertEqual(offline.returncode, 0, offline.stderr)
        self.assertEqual(json.loads(offline.stdout), self.receipt)
        self.cli("bundle", "verify", self.export, "--digest", "0" * 64, status=2)
        result = self.target.cli(*self.restore)
        self.assertEqual(result["digest"], self.digest)
        restored = self.target.cli("bundle", "show", "demo-release")
        self.assertEqual(restored, result["bundle"])
        self.assertNotEqual(restored["digest"], self.digest)
        self.assertEqual(restored["pins"], [{"repo": "demo-app", "version": 1},
                                             {"repo": "demo-docs", "version": 1}])
        self.target.restart()
        self.assertEqual(self.target.cli(*self.restore), result)
        for name, entries in self.members.items():
            repo = "demo-" + name
            snapshot = self.target.cli("file", "list", repo)
            self.assertEqual(snapshot["version"], 1)
            self.assertCountEqual(snapshot["files"], [files.entry(p, v) for p, v in entries.items()])
            for path, value in entries.items():
                local = self.target.root / "retrieved"
                self.target.cli("file", "download", repo, path, "--output", local)
                self.assertEqual(local.read_bytes(), value)
                local.unlink()

    def test_integrity_before_import_and_clean_retry(self):
        original = self.manifest.read_bytes()
        metadata = json.loads(original)
        metadata["members"][-1]["files"][0]["path"] = "changed.txt"
        self.manifest.write_text(json.dumps(metadata))
        self.target.cli(*self.restore, status=2)
        self.manifest.write_bytes(original)
        obj = self.objects / sha256(self.docs).hexdigest()
        obj.unlink()
        self.cli("bundle", "verify", self.export, status=2)
        obj.write_bytes(b"!" * len(self.docs))
        self.cli("bundle", "verify", self.export, status=2)
        self.target.cli(*self.restore, status=2)
        self.assertEqual(self.target.cli("repo", "list"), [])
        self.assertEqual(self.target.cli("bundle", "list"), [])
        obj.write_bytes(self.docs)
        self.assertEqual(self.target.cli(*self.restore)["digest"], self.digest)

    def test_existing_name_prevents_creation_of_earlier_members(self):
        existing = self.target.cli("repo", "create", "demo-docs")
        self.target.cli(*self.restore, status=2)
        self.assertEqual(self.target.cli("repo", "list"), [existing])
        self.assertEqual(self.target.cli("bundle", "list"), [])


if __name__ == "__main__":
    registry.main(Offline)
