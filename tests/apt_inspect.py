#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Check the offline APT sizing command against a signed loopback source."""
import argparse
import json
from pathlib import Path
import subprocess
import unittest
from urllib.parse import urlsplit

import apt_large
import files


class Inspect(apt_large.LargeMirror):
    def test_inventory(self):
        key = self.root / "origin.asc"
        # Archive signing certificates often have endorsements from other
        # release keys. The configured primary still has to sign the metadata.
        gpg = [*self.gpg, "--pinentry-mode", "loopback", "--passphrase", ""]
        fingerprint = subprocess.check_output(
            [*gpg, "--with-colons", "--list-keys"], text=True, timeout=30
        ).split("fpr:::::::::", 1)[1].split(":")[0]
        subprocess.run([*gpg, "--quick-generate-key", "Other <other@example.test>",
                        "ed25519", "cert", "1d"], check=True, timeout=30)
        subprocess.run([*gpg, "--local-user", "other@example.test", "--quick-sign-key",
                        fingerprint], check=True, timeout=30)
        armor = subprocess.check_output([*gpg, "--armor", "--export", fingerprint],
                                        text=True, timeout=30)
        self.assertNotEqual(armor, self.armor)
        key.write_text(armor)
        tree = self.root / "copy"
        selection = ("--apt-selection", "first:main:amd64",
                     "--apt-selection", "second:extras:arm64")

        def inspect(*args, code=0):
            run = subprocess.run([files.options.bin, "--json", "inspect-apt", "--tree", tree,
                                  "--key-armor", key, *args], capture_output=True, timeout=90)
            self.assertEqual(run.returncode, code, run.stderr)
            return json.loads(run.stderr if code == 1 else run.stdout)

        # The second suite repeats one path and names the same object twice.
        path, first = self.package_record("one", arch="all")
        alias = first.replace(path.encode(), b"pool/extras/two.deb")
        self.sign("first", {("main", "amd64"): first})
        self.sign("second", {("extras", "arm64"): first + alias})
        for name, data in self.content.items():
            if name.startswith("dists/"):
                target = tree / name
                target.parent.mkdir(exist_ok=True, parents=True)
                target.write_bytes(data)
        report = inspect(*selection)
        self.assertEqual(report["fingerprint"], fingerprint)
        self.assertEqual([row["additional_files"] for row in report["suites"]], [1, 1])
        self.assertEqual((report["files"], report["distinct_objects"], report["targets"]), (2, 1, 2))
        self.assertEqual(report["object_bytes"], len(self.content[path]))
        self.assertEqual(report["limit_exceeded"], [])
        long_prefix = "/".join(["a" * 255] * 16)
        over = inspect(*selection, "--prefix", long_prefix, code=3)
        self.assertEqual(over["limit_exceeded"], ["mounted_paths"])
        self.assertEqual(over["files"], report["files"])
        self.assertFalse(self.requests)
        config = dict(version=0, format="deb", suite="first", additional_suites=["second"],
                      components=["main"], architectures=["amd64"], key="origin",
                      apt_selections=[dict(suite="second", components=["extras"],
                                           architectures=["arm64"])],
                      host=urlsplit(self.url).netloc, prefix="sample", host_key=False,
                      repo_key=True, central_key=False)
        proxy = self.api("sources", dict(name="sample", mode="proxy", url=self.upstreams[0],
                                          interval=0, key_armor=armor, config=config))
        self.assertEqual((proxy["files"], proxy["bytes"]),
                         (report["files"], report["logical_bytes"]))
        self.assertFalse(self.packages_requested())
        self.assertEqual(inspect("--apt-selection", "first:extras:amd64", code=1)["code"],
                         "inspection_failed")
        self.assertIn("Repeated suite", inspect(*selection, *selection, code=1)["message"])
        for file in (tree / "dists/first/main/binary-amd64/by-hash/SHA256").iterdir():
            file.write_bytes(b"incomplete")
        self.assertIn("signed metadata", inspect(*selection, code=1)["message"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", required=True, type=Path)
    files.options = parser.parse_args()
    result = unittest.TextTestRunner(verbosity=2).run(Inspect("test_inventory"))
    raise SystemExit(not result.wasSuccessful())
