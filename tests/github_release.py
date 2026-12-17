#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Use a fixture gh executable and a real loopback pkgpod server. No GitHub access."""

from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
import sys
import textwrap

import files
import registry


ROOT = Path(__file__).resolve().parents[1]
TOOL = ROOT / "tools/github_release.py"
SOURCE = "example/build"
TAG = "linux/v1"
PREFIX = "github/example/build/linux%2Fv1"
GH = """#!/usr/bin/env python3
import os,sys
from pathlib import Path
p = Path(__file__).parent
assert 'PKGPOD_TOKEN' not in os.environ
assert sys.argv[1:6] == ['api','--hostname','github.com','--method','GET']
route = sys.argv[6].split('repos/example/build/')[1]
with (p/'calls').open('a') as f:
    print(route,file=f)
if route == 'releases/tags/linux%2Fv1':
    print('{"draft":false,"tag_name":"linux/v1","id":1,"prerelease":false}')
elif route == 'commits/refs%2Ftags%2Flinux%2Fv1':
    print('{"sha":"' + 'a'*40 + '"}')
elif route == 'releases/1/assets?per_page=100&page=1':
    print((p/'assets.json').read_text())
elif route in ('releases/assets/2','releases/assets/3'):
    assert sys.argv[7:] == ['--header','Accept: application/octet-stream']
    sys.stdout.buffer.write((p/route[-1]).read_bytes())
else:
    raise AssertionError(route)
"""


class Release(files.Files):
    def setUp(self):
        super().setUp()
        self.cli("repo", "create", files.REPO)
        self.gh = self.root / "gh"
        self.gh.write_text(GH)
        self.gh.chmod(0o700)
        self.calls = self.root / "calls"
        self.cache = self.root / "release cache"
        self.env = {"HOME": str(self.root), "PATH": f"{self.root}:{os.environ['PATH']}"}
        self.assets = []
        for num, name in enumerate(["a.deb", "b arm64.rpm"], start=2):
            data = ("fixture " + name).encode()
            self.assets.append(dict(state="uploaded", name=name, id=num, size=len(data),
                                    digest="sha256:" + sha256(data).hexdigest()))
            (self.root / str(num)).write_bytes(data)
        self.write_metadata()

    def write_metadata(self):
        (self.root / "assets.json").write_text(json.dumps(self.assets))

    def tool(self, mode, *args, folder=None, error=None):
        result = subprocess.run([sys.executable, "-I", TOOL, mode, "--source", SOURCE, "--tag", TAG,
                                 "--directory", folder or self.cache, "--cli", files.options.bin,
                                 "--url", self.url, *args], env=self.env, capture_output=True,
                                text=True, timeout=files.TIMEOUT)
        if error:
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(error, result.stderr)
            return
        self.assertEqual(result.returncode, 0, result.stderr)
        return json.loads(result.stdout)

    def test_interrupted_fetch_and_offline_import(self):
        (self.root / "3").write_bytes(b"truncated")
        self.tool("fetch", error="asset mismatch")
        self.assertFalse((self.cache / "assets/b arm64.rpm").exists())
        (self.root / "3").write_bytes(b"fixture b arm64.rpm")
        fetched = self.tool("fetch")
        self.assertEqual(self.calls.read_text().count("releases/assets/2"), 1)
        self.assertEqual(self.calls.read_text().count("releases/assets/3"), 2)
        self.assertEqual(fetched["prefix"], PREFIX)
        calls = self.calls.read_text()
        trusted = ["--digest", fetched["manifest-sha256"]]
        self.assertEqual(self.tool("verify", *trusted), fetched)
        self.tool("verify", "--digest", "0"*64, error="wrong SHA-256")
        args = [*trusted, "--repository", files.REPO, "--expected-version", "0"]
        first = self.tool("import", *args)
        self.assertEqual(first["version"], 1)
        self.restart()
        self.assertEqual(self.tool("import", *args), first)
        self.assertEqual(len(self.cli("version", "list", files.REPO)), 1)
        dest = self.root / "restore"
        self.assertEqual(self.tool("restore", *trusted, "--repository", files.REPO,
                                   "--version", "1", folder=dest), fetched)
        self.assertEqual(self.tool("verify", *trusted, folder=dest), fetched)
        for a in self.assets:
            name = a["name"]
            self.assertEqual((dest / "assets" / name).read_bytes(), (self.root / str(a["id"])).read_bytes())
        self.assertEqual(self.calls.read_text(), calls)

    def test_changed_release_never_replaces_published_assets(self):
        args = ["--repository", files.REPO, "--expected-version", "0"]
        first = self.tool("backup", *args)
        self.assertEqual(first["file-count"], 3)
        (self.root / "2").write_bytes(b"changed")
        self.assets[0].update(size=7, digest="sha256:" + sha256(b"changed").hexdigest())
        self.write_metadata()
        self.tool("backup", *args, error="manifest changed")
        self.tool("backup", "--repository", files.REPO, "--expected-version", "1",
                  folder=self.root / "other", error="manifest changed")
        self.assertEqual(len(self.cli("version", "list", files.REPO)), 1)
        body, _ = self.download(PREFIX + "/assets/a.deb", 1)
        self.assertEqual(body, b"fixture a.deb")

    def test_bad_assets_and_stale_base(self):
        args = ["--repository", files.REPO, "--expected-version", "0"]
        for field, value, reason in [("digest", None, "missing GitHub SHA"),
                                     ("name", "a.deb", "duplicate release asset name"),
                                     ("name", "../outside", "invalid or duplicate"),
                                     ("size", (10 << 30)+1, "10 GiB"),
                                     ("state", "open", "unfinished")]:
            with self.subTest(field=field):
                previous = self.assets[1][field]
                self.assets[1][field] = value
                self.write_metadata()
                self.tool("backup", *args, error=reason)
                self.assets[1][field] = previous
        self.assertEqual(self.cli("version", "list", files.REPO), [])
        self.write_metadata()
        self.cli("file", "publish", files.REPO, "--request-id", "concurrent",
                 "--expected-version", "0", "--put", "keep=" + str(self.root / "2"))
        self.tool("backup", *args, error="version_conflict")
        self.check_snapshot(1, {"keep": b"fixture a.deb"})

    def test_package_layouts_and_retry(self):
        fetched = self.tool("fetch")
        for kind, path, asset in (("deb", "pool/main/a.deb", 2), ("rpm", "Packages/b arm64.rpm", 3)):
            self.cli("repo", "create", kind)
            args = ["--digest", fetched["manifest-sha256"], "--format", kind,
                    "--repository", kind, "--expected-version", "0"]
            receipt = self.tool("import", *args)
            self.assertEqual(receipt["paths"], [path])
            self.assertEqual(receipt["file-count"], 1)
            self.assertEqual(self.tool("import", *args), receipt)
            snapshot = self.cli("file", "list", kind, "--repo-version", "1")
            self.assertEqual(snapshot["files"], [files.entry(path, (self.root / str(asset)).read_bytes())])
        self.assertEqual(self.cli("version", "list", files.REPO), [])

    def test_root_action(self):
        command = textwrap.dedent((ROOT / "action.yml").read_text().split("      run: |\n")[1])
        env = dict(self.env, PUBLISH_MODE="release", RELEASE_FORMAT="files", PUBLISH_CLI=str(files.options.bin),
                   GITHUB_ACTION_PATH=str(ROOT), GITHUB_REPOSITORY=SOURCE, RELEASE_TAG=TAG,
                   GITHUB_OUTPUT=str(self.root / "output"), GITHUB_STEP_SUMMARY=str(self.root / "summary"),
                   PUBLISH_REPOSITORY=files.REPO, PUBLISH_EXPECTED_VERSION="0", PUBLISH_URL=self.url,
                   PUBLISH_REQUIRED="", PUBLISH_OPTIONAL="", PUBLISH_REQUEST_ID="",
                   RUNNER_TEMP=str(self.root), RELEASE_DIGEST="")
        action = subprocess.run(["bash", "-c", command], env=env, capture_output=True,
                                text=True, timeout=files.TIMEOUT)
        self.assertEqual(action.returncode, 0, action.stderr)
        self.assertIn("manifest-sha256=", (self.root / "output").read_text())
        self.assertIn("Verified 2 release assets", (self.root / "summary").read_text())


if __name__ == "__main__":
    registry.main(Release)
