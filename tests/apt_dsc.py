#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Use native apt-get source on a hosted, proxied, mirrored and forked archive."""

import argparse
import os
from hashlib import sha256
from pathlib import Path
import shlex
import subprocess
import tarfile
import unittest
from urllib.parse import urlsplit

import apt
import apt_source
import files


def build(root, name, signed):
    work = root / name
    tree = work / f"{name}-1.0"
    tree.mkdir(parents=True)
    (tree / "README").write_text(name)
    with tarfile.open(work / f"{name}_1.0.orig.tar.gz", "w:gz") as out:
        out.add(tree, arcname=tree.name)
    debian = tree / "debian"
    (debian / "source").mkdir(parents=True)
    (debian / "source/format").write_text("3.0 (quilt)\n")
    (debian / "control").write_text(
        f"Source: {name}\nSection: misc\nPriority: optional\nStandards-Version: 4.7.0\n"
        "Maintainer: Test <source@example.test>\n\n"
        f"Package: {name}\nArchitecture: all\nDescription: local source fixture\n")
    (debian / "changelog").write_text(
        f"{name} (1.0-1) stable; urgency=medium\n\n  * Initial release.\n\n"
        " -- Test <source@example.test>  Wed, 04 Jun 2025 00:00:00 +0000\n")
    subprocess.run(["dpkg-source", "-b", tree.name], cwd=work, check=True, timeout=30)
    if signed:
        home = work / "gpg"
        home.mkdir(mode=0o700)
        gpg = ["gpg", "--homedir", home, "--batch", "--pinentry-mode", "loopback",
               "--passphrase", ""]
        subprocess.run([*gpg, "--quick-generate-key", "Test <source@example.test>",
                        "ed25519", "sign", "1d"], check=True, timeout=30)
        dsc = next(work.glob("*.dsc"))
        dsc.write_bytes(subprocess.check_output([*gpg, "--clearsign"], input=dsc.read_bytes(),
                                                timeout=30))
    return {f"{name}/{p.name}": p.read_bytes() for p in work.glob(f"{name}_*")}


def fetch(server, phase, repo, expected):
    root = server.root / phase
    config = apt.apt_config(root)
    guide = server.api(f"repos/{repo}/install")
    key = root / "key.asc"
    key.write_bytes(server.public(f"/{repo}/key.asc"))
    lines = [shlex.split(cmd)[1] for cmd in guide["commands"] if cmd.startswith("echo ")]
    server.assertIn("deb-src", [line.split()[0] for line in lines])
    stanza = guide["apt_deb822"]["stable"][3].split("<<'EOF'\n")[1].removesuffix("\nEOF")
    types = " ".join(line.split()[0] for line in lines)
    server.assertTrue(stanza.startswith(f"Types: {types}\n"))
    server.assertIn(f"Signed-By: /etc/apt/keyrings/pkgpod-{repo}.asc", stanza)
    (root / "etc/sources.list.d/test.sources").write_text(
        stanza.replace(f"/etc/apt/keyrings/pkgpod-{repo}.asc", str(key)) + "\n")
    env = dict(os.environ, APT_CONFIG=str(config), LC_ALL="C", NO_PROXY="127.0.0.1",
               no_proxy="127.0.0.1")
    names = sorted({k.split("/")[0] for k in expected})
    for args in [["update"], ["source", "--download-only", "--only-source", *names]]:
        result = subprocess.run(["apt-get", *args], cwd=root, env=env, timeout=60, text=True,
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        server.assertEqual(result.returncode, 0, result.stdout)
        server.assertNotIn("Failed to fetch", result.stdout)
    for path, data in expected.items():
        server.assertEqual((root / Path(path).name).read_bytes(), data)


class SourcePackages(apt_source.AptSource):
    def test_deb_src(self):
        origin = self.origin
        origin.key = origin.api("keys", {"id": "archive", "uid": "Origin <origin@example.test>"})
        origin.api("repos", {"name": "beta"})
        first = build(origin.root, "pkgpod-sample", True)
        native = self.fixture("pkgpod-native", origin.arch)
        origin.publish("beta", {**first, **native}, 0)
        config = dict(version=1, format="deb", suite="stable", components=["main"],
                      architectures=[origin.arch, "source"], key="archive",
                      host=urlsplit(origin.url).netloc, prefix="beta", host_key=False,
                      repo_key=True, central_key=False)
        origin.api("repos/beta/distribution", config)
        fetch(origin, "hosted", "beta", first)
        self.config = dict(config, host=urlsplit(self.url).netloc, architectures=["source"])
        self.shared_key = origin.public("/beta/key.asc")
        requests = []
        request = origin.request
        missing = set()
        overrides = {}

        def record(method, url, *args, **kwargs):
            requests.append(url)
            if url in overrides:
                return 200, {}, overrides[url]
            if url in missing:
                return 404, {}, b""
            return request(method, url, *args, **kwargs)

        origin.request = record
        self.subscribe("proxy")
        self.assertFalse(any("/pool/" in p for p in requests))
        index = "/dists/stable/main/source/"
        body = self.public("/proxy" + index + "Sources.gz")
        alias = index + "by-hash/SHA256/" + sha256(body).hexdigest()
        self.assertIn("/beta" + alias, requests)
        self.assertNotIn("/beta" + index + "Sources.gz", requests)
        self.assertEqual(self.public("/proxy" + alias), body)
        fetch(self, "cold", "proxy", first)
        self.assertCountEqual([p for p in requests if "/pool/" in p],
                              ["/beta/pool/main/" + p for p in first])
        self.api("repos/proxy/fork", {"name": "private", "version": 1})
        second = build(origin.root, "pkgpod-extra", False)
        origin.publish("beta", second, 1)
        origin.api("repos/beta/distribution", dict(config, version=2))
        current = {**first, **second}
        status, _, new = request("GET", "/beta" + index + "Sources.gz")
        self.assertEqual(status, 200)
        other = "/beta" + index + "by-hash/SHA256/" + sha256(new).hexdigest()
        overrides[other] = bytes(len(new))
        self.api("sources/proxy/sync", {"version": 1}, statuses=(502,))
        self.assertEqual(self.public("/proxy" + index + "Sources.gz"), body)
        self.assertNotIn("/beta" + index + "Sources.gz", requests)
        overrides.clear()
        missing.add(other)
        self.api("sources/proxy/sync", {"version": 1})
        self.assertIn(other, requests)
        self.assertIn("/beta" + index + "Sources.gz", requests)
        self.assertEqual(self.public("/proxy" + alias), body)
        self.assertEqual(self.public("/proxy" + index + "Sources.gz"), new)
        # A detached Release is also sufficient when InRelease is absent.
        missing.add("/beta/dists/stable/InRelease")
        self.api("sources", dict(name="mirror", mode="mirror", url=self.upstreams[0], interval=0,
                                 key_armor=self.shared_key.decode("ascii"),
                                 config=dict(self.config, prefix="mirror", version=0, key="origin")))
        for name in ("Release", "Release.gpg"):
            self.assertEqual(self.public(f"/mirror/dists/stable/{name}"),
                             origin.public(f"/beta/dists/stable/{name}"))
        self.relay.shutdown()
        origin.stop(origin.process)
        fetch(self, "offline", "mirror", current)
        fetch(self, "warm", "proxy", current)
        self.api("keys", {"id": "local", "uid": "Fork <fork@example.test>"})
        fork = dict(self.config, prefix="private", key="local")
        self.api("repos/private/distribution", fork)
        fetch(self, "forked", "private", first)
        group = dict(name="combined", preferred=[], config=dict(fork, prefix="combined", version=0),
                     members=[dict(repo="mirror", version=1), dict(repo="private", version=1)])
        preview = self.api("groups/preview", group)
        self.assertEqual(preview["conflicts"], 0)
        self.assertEqual(self.api("groups", group)["preview"], preview)
        fetch(self, "grouped", "combined", current)
        self.publish("private", {next(k for k in first if k.endswith(".orig.tar.gz")): b"changed"}, 1)
        self.api("repos/private/distribution", dict(fork, version=2), statuses=(400,))
        self.assertEqual(self.api("repos/private/distribution")["config"]["version"], 1)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", type=Path, required=True)
    files.options, remaining = parser.parse_known_args()
    files.options.bin = files.options.bin.resolve(strict=True)
    loader = unittest.TestLoader()
    loader.testMethodPrefix = "test_deb_src"
    unittest.main(argv=[__file__, *remaining], verbosity=2, testLoader=loader)
