#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Read APT's actual priorities from disposable signed repositories on loopback."""
import argparse
import os
from pathlib import Path
import re
import subprocess
import unittest
from urllib.parse import urlsplit

import apt
import files


class AptPolicy(apt.Apt):
    def priority(self, repo, phase, value):
        root = self.root / phase
        config = apt.apt_config(root)
        key = root / "archive.asc"
        key.write_bytes(self.public(f"/{repo}/key.asc"))
        (root / "etc/sources.list").write_text(
            f"deb [signed-by={key}] {self.url}/{repo}/ stable main\n")
        env = dict(os.environ, APT_CONFIG=str(config), LC_ALL="C", NO_PROXY="127.0.0.1",
                   no_proxy="127.0.0.1")
        for command in [["apt-get", "update"], ["apt-cache", "policy", "pkgpod-policy"]]:
            result = subprocess.run(command, cwd=root, env=env, text=True, timeout=30,
                                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            self.assertEqual(result.returncode, 0, result.stdout)
        self.assertRegex(result.stdout, rf"(?m)^\s*{value}\s+{re.escape(self.url)}/{repo}/?\s")

    def test_policy_fork(self):
        self.api("keys", {"id": "archive", "uid": "Policy <policy@example.test>"})
        arch = subprocess.check_output(["dpkg", "--print-architecture"], text=True).strip()
        self.api("repos", {"name": "original"})
        self.publish("original", {"pkgpod-policy.deb":
                                  apt.package(self.root, "pkgpod-policy", arch, "fixture")}, 0)
        host = urlsplit(self.url).netloc
        config = dict(format="deb", version=1, host=host, prefix="original", key="archive",
                      suite="stable", components=["main"], architectures=[arch],
                      host_key=False, repo_key=True, central_key=False)
        self.api("repos/original/distribution", dict(config, apt_policy="inherit"), statuses=(400,))
        self.api("repos/original/distribution", dict(config, apt_policy="manual"))
        self.priority("original", "before", 1)
        self.api("repos/original/fork", {"name": "private", "version": 1})
        # The very same parent version is signed again with a different policy.
        self.api("repos/original/distribution", dict(config, apt_policy="automatic"))
        self.priority("original", "after", 500)
        args = ("private", "--version", "1", "--host", host, "--format", "deb",
                "--key", "archive", "--prefix", "private", "--repo-key", "--architecture", arch)
        preview = self.cli("distribution", "preview", *args, "--apt-policy", "inherit")
        self.assertEqual(preview["distribution"]["config"]["apt_policy"], "manual")
        local = self.cli("distribution", "publish", *args, "--public")
        self.assertEqual(local["config"]["apt_policy"], "manual")
        self.priority("private", "inherited", 1)
        self.cli("distribution", "publish", *args, "--public", "--apt-policy", "upgrades")
        self.priority("private", "custom", 100)
        # Republishing after editing a fork preserves the local suite policy.
        self.publish("private", {"pkgpod-more.deb":
                                apt.package(self.root, "pkgpod-more", arch, "fixture")}, 1)
        publish = "repos/private/distribution"
        updated = dict(config, prefix="private", version=2)
        self.assertEqual(self.api(publish, updated)["config"]["apt_policy"], "upgrades")
        self.priority("private", "preserved", 100)
        self.api(publish, dict(updated, apt_policy="inherit"))
        self.priority("private", "restored", 1)
        self.api(publish, dict(updated, apt_policy="invalid"), statuses=(400,))
        self.assertEqual(self.api(publish)["config"]["apt_policy"], "manual")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", type=Path, required=True)
    files.options, rest = parser.parse_known_args()
    files.options.bin = files.options.bin.resolve(strict=True)
    files.options.client_bin = None
    loader = unittest.TestLoader()
    loader.testMethodPrefix = "test_policy_"
    unittest.main(argv=[__file__, *rest], verbosity=2, testLoader=loader)
