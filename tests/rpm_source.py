#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Run signed RPM source tests inside the same isolated fixture as rpm.py."""

import argparse
from pathlib import Path
import unittest
from urllib.parse import urlsplit

import files
import rpm


class RpmSource(rpm.Rpm):
    def install_from(self, server, repo, phase, app_marker, extras=()):
        # Every run uses an empty DNF cache and RPM database. Source and fork
        # metadata use different signing keys. Packages retain their build key.
        target, dnf = self.client(phase)
        base = f"{server.url}/{repo}/"
        guide = server.api(f"repos/{repo}/install")
        self.assertEqual(guide["key_url"], base + "key.asc")
        (target / "repos/fixture.repo").write_text(f"""[pkgpod]
name=Signed local RPM source
baseurl={base}
enabled=1
skip_if_unavailable=0
repo_gpgcheck=1
gpgcheck=1
gpgkey={guide['key_url']} {self.root.as_uri()}/build.asc
""")
        self.run_tool(*dnf, "makecache", "--refresh")
        self.run_tool(*dnf, "install", "pkgpod-app", *extras)
        installed = target / "usr/share/pkgpod-fixture"
        self.assertEqual((installed / "pkgpod-app").read_text(), app_marker + "\n")
        for package in ("pkgpod-base", *extras):
            self.assertEqual((installed / package).read_text(), package + "\n")

    def check_metadata(self, server, name):
        release = server.api(f"repos/{name}/distribution")
        self.assertEqual(release["fingerprint"], self.fingerprint)
        for path in ("repodata/repomd.xml", "repodata/repomd.xml.asc"):
            status, _, original = self.request("GET", "/rpm/" + path)
            self.assertEqual(status, 200)
            status, _, copy = server.request("GET", f"/{name}/{path}")
            self.assertEqual(status, 200)
            self.assertEqual(copy, original)

    def test_source_signed_rpm(self):
        self.signers()
        self.api("repos", {"name": "archive"})
        packages = [
            self.build_package("pkgpod-base"),
            self.build_package("pkgpod-app", "pkgpod-base", marker="first"),
            self.build_package("pkgpod-extra"),
        ]
        self.publish_rpms("archive", packages)
        self.api("repos/archive/distribution", dict(self.config, version=1))
        self.metadata(self.fingerprint)

        origin = self.url + "/rpm/"
        receiver = rpm.Rpm()
        receiver.upstreams = [origin]
        self.addCleanup(receiver.doCleanups)
        receiver.setUp()
        config = dict(self.config, host=urlsplit(receiver.url).netloc, key="upstream")

        def create(mode):
            source = receiver.api("sources", {
                "name": mode, "mode": mode, "url": origin, "interval": 0,
                "key_armor": (self.root / "key.asc").read_text(),
                "config": dict(config, prefix=mode),
            })
            self.assertEqual(source["version"], 1)
            self.assertEqual(source["files"], len(packages))
            self.check_metadata(receiver, mode)

        create("proxy")
        self.install_from(receiver, "proxy", "on-demand", "first")
        # The fork must also materialize the extra RPM never requested by DNF.
        fork = receiver.api("repos/proxy/fork", {"name": "local", "version": 1})
        self.assertEqual(fork, {"source": "proxy", "source_version": 1,
                                "name": "local", "version": 1})
        self.assertCountEqual(receiver.api("repos/local/files")["files"],
                              [files.entry(path, data) for path, data in packages])

        create("mirror")
        self.publish_rpms("archive", [
            self.build_package("pkgpod-app", "pkgpod-base", marker="second"),
        ], base=1)
        self.api("repos/archive/distribution", dict(self.config, version=2))
        updated = receiver.api("sources/mirror/sync", {"version": 1})
        self.assertEqual(updated["version"], 2)
        self.check_metadata(receiver, "mirror")
        self.stop(self.process)

        # Confirm persistence with no upstream available, then extend the
        # editable fork and issue new metadata signed by its own local key.
        self.install_from(receiver, "proxy", "cached", "first")
        self.install_from(receiver, "mirror", "synced", "second", ["pkgpod-extra"])
        key = receiver.api("keys", {"id": "local", "uid": "Fork <fork@example.test>"})
        self.assertNotEqual(key["fingerprint"], self.fingerprint)
        receiver.publish_rpms("local", [self.build_package("pkgpod-local", "pkgpod-app")], base=1)
        release = receiver.api("repos/local/distribution",
                               dict(config, version=2, prefix="local", key="local"))
        self.assertEqual(release["fingerprint"], key["fingerprint"])
        self.install_from(receiver, "local", "forked", "first", ["pkgpod-local", "pkgpod-extra"])
        self.assertCountEqual([s["input"]["name"] for s in receiver.api("sources")],
                              ["proxy", "mirror"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", type=Path, required=True)
    files.options, remaining = parser.parse_known_args()
    files.options.bin = files.options.bin.resolve(strict=True)
    files.TIMEOUT = 240
    loader = unittest.TestLoader()
    loader.testMethodPrefix = "test_source_"
    unittest.main(argv=[__file__, *remaining], verbosity=2, testLoader=loader)
