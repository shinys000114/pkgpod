#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Exercise ORAS layout transfer with a fixture executable and a local OCI service."""
import json
import os
from pathlib import Path
import subprocess
import sys
import textwrap

import files
import oci
import registry

TOOL = Path(__file__).resolve().parents[1] / "tools/github_oci.py"
ORAS = """#!/usr/bin/env python3
from pathlib import Path
import shutil,sys
p = Path(__file__).parent
assert sys.argv[1:3] == ['cp','--to-oci-layout']
assert sys.argv[3].startswith('ghcr.io/example/app@sha256:')
assert sys.argv[4].endswith(':release')
shutil.copytree(p/'fixture',sys.argv[4][:-8])
"""


class Archive(files.Files):
    def setUp(self):
        super().setUp()
        self.cli("repo", "create", "images")
        self.env = {"HOME": str(self.root), "PATH": f"{self.root}:{os.environ['PATH']}"}
        self.folder = self.root / "offline"
        self.fixture = self.root / "fixture"
        self.blobs = self.fixture / "blobs/sha256"
        self.blobs.mkdir(parents=True)
        (self.fixture / "oci-layout").write_text('{"imageLayoutVersion":"1.0.0"}')
        self.oras = self.root / "oras"
        self.oras.write_text(ORAS)
        self.oras.chmod(0o700)

        def save(media, raw, **fields):
            item = oci.descriptor(media, raw, **fields)
            (self.blobs / item["digest"][7:]).write_bytes(raw)
            return item

        layer, diff = oci.layer()
        self.layer = save(oci.LAYER, layer)
        self.children = []
        for arch in ("amd64", "arm64"):
            platform = {"architecture": arch, "os": "linux"}
            config = save(oci.CONFIG, oci.encode(dict(platform, rootfs={"type": "layers", "diff_ids": [diff]})))
            manifest = oci.encode({"schemaVersion": 2, "mediaType": oci.MANIFEST,
                                   "config": config, "layers": [self.layer]})
            self.children.append(save(oci.MANIFEST, manifest, platform=platform))
        self.raw = oci.encode({"schemaVersion": 2, "mediaType": oci.INDEX, "manifests": self.children})
        root = save(oci.INDEX, self.raw)
        self.digest = root["digest"]
        (self.fixture / "index.json").write_bytes(oci.encode({"schemaVersion": 2, "manifests": [root]}))

    def tool(self, mode, folder=None, error=None):
        result = subprocess.run([sys.executable, "-I", TOOL, mode, "--source", "ghcr.io/example/app",
                                 "--digest", self.digest, "--target", oci.IMAGE, "--url", self.url,
                                 "--directory", folder or self.folder], capture_output=True, text=True,
                                env=self.env, timeout=files.TIMEOUT)
        if error:
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(error, result.stderr)
            return
        self.assertEqual(result.returncode, 0, result.stderr)
        return json.loads(result.stdout)

    def test_multiarch_digest_backup_and_recovery(self):
        receipt = self.tool("backup")
        self.assertEqual(receipt["objects"], 6)
        self.assertEqual([p["architecture"] for p in receipt["platforms"]], ["amd64", "arm64"])
        self.assertEqual(receipt["image"], oci.IMAGE + "@" + self.digest)
        self.assertEqual(self.request("GET", oci.ROOT + "/manifests/" + self.digest)[2], self.raw)
        self.assertEqual(self.request("GET", oci.ROOT + "/manifests/latest")[0], 404)
        versions = self.cli("version", "list", "images")
        self.restart()
        self.oras.unlink()
        self.assertEqual(self.tool("import"), receipt)
        self.assertEqual(self.cli("version", "list", "images"), versions)
        rebuilt = self.root / "recovered"
        self.assertEqual(self.tool("restore", rebuilt), receipt)
        self.assertEqual(self.tool("verify", rebuilt), self.tool("verify"))
        for blob in self.blobs.iterdir():
            self.assertEqual((rebuilt / "blobs/sha256" / blob.name).read_bytes(), blob.read_bytes())

    def test_bad_layer_blocks_index_before_publication(self):
        self.tool("fetch")
        (self.folder / "blobs/sha256" / self.layer["digest"][7:]).write_bytes(b"bad")
        self.tool("import", error="OCI object mismatch")
        self.assertEqual(self.cli("version", "list", "images"), [])

    def test_root_action_ghcr(self):
        root = TOOL.parents[1]
        command = textwrap.dedent((root / "action.yml").read_text().split("      run: |\n")[1])
        env = dict(self.env, PUBLISH_MODE="ghcr", GHCR_IMAGE="ghcr.io/example/app",
                   GITHUB_ACTION_PATH=str(root), TARGET_IMAGE="demo/app", IMAGE_DIGEST=self.digest,
                   GITHUB_OUTPUT=str(self.root / "output"), GITHUB_STEP_SUMMARY=str(self.root / "summary"),
                   PUBLISH_REPOSITORY="images", PUBLISH_EXPECTED_VERSION="", PUBLISH_URL=self.url,
                   PUBLISH_REQUIRED="", PUBLISH_OPTIONAL="", PUBLISH_REQUEST_ID="", RUNNER_TEMP=str(self.root))
        result = subprocess.run(["bash", "-c", command], env=env, capture_output=True,
                                text=True, timeout=files.TIMEOUT)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((self.root / "output").read_text().strip(), "image-digest=" + self.digest)
        self.assertIn("6 verified objects", (self.root / "summary").read_text())

    def test_direct_layout_index(self):
        (self.blobs / self.digest[7:]).unlink()
        (self.fixture / "index.json").write_bytes(self.raw)
        self.assertEqual(self.tool("import", self.fixture)["objects"], 6)


if __name__ == "__main__":
    registry.main(Archive)
