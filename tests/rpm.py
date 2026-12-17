#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Exercise signed RPM metadata and package resolution with a real DNF 4 client.

Run as root inside a disposable container with python3, rpm (including rpmbuild
and rpmsign), gpg, gpg-agent and dnf. Only loopback networking is needed.
Packages and the client RPM database live under a temporary installroot.
"""

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
import unittest
from urllib.parse import urlsplit

import files


class Rpm(files.Files):
    def run_tool(self, *args):
        run = subprocess.run(args, cwd=self.root, env=self.env, timeout=60, text=True,
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        self.assertEqual(run.returncode, 0, run.stdout)
        return run.stdout

    def api(self, route, body=None):
        status, _, data = self.request("GET" if body is None else "POST",
                                       "/api/v1/" + route,
                                       None if body is None else json.dumps(body),
                                       {"Content-Type": "application/json"})
        self.assertIn(status, (200, 201), (route, data[:500]))
        return json.loads(data)

    def build_package(self, name, dependency=None, marker=None):
        spec = self.root / f"{name}.spec"
        requires = f"Requires: {dependency} = 1.0-1" if dependency else ""
        spec.write_text(f"""Name: {name}
Version: 1.0
Release: 1
Summary: pkgpod client test
License: MIT
BuildArch: noarch
{requires}
%description
Local fixture for the signed package and metadata test.
%install
mkdir -p %{{buildroot}}/usr/share/pkgpod-fixture
echo {marker or name} > %{{buildroot}}/usr/share/pkgpod-fixture/{name}
%files
/usr/share/pkgpod-fixture/{name}
""")
        self.run_tool("rpmbuild", "-bb", "--define", f"_topdir {self.root}", spec)
        path = self.root / "RPMS/noarch" / f"{name}-1.0-1.noarch.rpm"
        self.run_tool("rpmsign", "--define", "_gpg_name build@example.test",
                      "--addsign", path)
        return "Packages/" + path.name, path.read_bytes()

    def publish_rpms(self, repo, packages, base=0):
        entries = []
        for path, raw in packages:
            status, _, data = self.request("PUT", f"/api/v1/blobs?repo={repo}", raw,
                                           {"Content-Type": "application/octet-stream"})
            self.assertIn(status, (200, 201), data[:500])
            entry = files.entry(path, raw)
            self.assertEqual(dict(json.loads(data), path=path), entry)
            entries.append(entry)
        receipt = self.api(f"repos/{repo}/publish", {
            "request_id": f"test-{repo}-{base}", "base": base, "put": entries, "delete": [],
        })
        self.assertEqual(receipt["version"], base + 1)
        return receipt["version"]

    def metadata(self, fingerprint):
        # Verify the metadata signer independently of the package build key.
        for name in ("key.asc", "repodata/repomd.xml", "repodata/repomd.xml.asc"):
            status, _, raw = self.request("GET", "/rpm/" + name)
            self.assertEqual(status, 200, name)
            (self.root / Path(name).name).write_bytes(raw)
        verifier = self.root / "verifier"
        verifier.mkdir(mode=0o700)
        gpg = ("gpg", "--homedir", verifier, "--batch")
        self.run_tool(*gpg, "--import", "key.asc")
        status = self.run_tool(*gpg, "--status-fd=1", "--verify", "repomd.xml.asc", "repomd.xml")
        self.assertIn("VALIDSIG " + fingerprint.upper(), status)

    def client(self, phase):
        # A fresh installroot for each release makes DNF fetch both the
        # metadata and RPM from the selected group, even for identical NEVRA.
        target = self.root / phase
        target.mkdir()
        repos = target / "repos"
        repos.mkdir()
        config = target / "dnf.conf"
        config.write_text(f"""[main]
reposdir={repos}
plugins=0
install_weak_deps=False
cachedir=/var/cache/dnf
persistdir=/var/lib/dnf
logdir=/var/log
""")
        (repos / "fixture.repo").write_text(f"""[pkgpod]
name=Local pkgpod fixture
baseurl={self.url}/rpm/
enabled=1
skip_if_unavailable=0
repo_gpgcheck=1
gpgcheck=1
gpgkey={self.root.as_uri()}/key.asc {self.root.as_uri()}/build.asc
""")
        dnf = ("dnf", "-y", "--config", config, "--installroot", target,
               "--releasever=9", f"--setopt=reposdir={repos}", "--repo=pkgpod")
        return target, dnf

    def install(self):
        target, dnf = self.client("hosted")
        self.run_tool(*dnf, "makecache", "--refresh")
        self.run_tool(*dnf, "install", "pkgpod-app")
        for name in ("pkgpod-base", "pkgpod-app"):
            marker = target / "usr/share/pkgpod-fixture" / name
            self.assertEqual(marker.read_text(), name + "\n")
        self.run_tool(*dnf, "reinstall", "pkgpod-app")
        self.assertIn("pkgpod-app-1.0-1.noarch",
                      self.run_tool("rpm", "--root", target, "-q", "pkgpod-app"))

    def signers(self):
        home = self.root / "signer"
        home.mkdir(mode=0o700)
        self.env = dict(os.environ, HOME=str(self.root), GNUPGHOME=str(home), LC_ALL="C",
                        NO_PROXY="127.0.0.1", no_proxy="127.0.0.1")
        self.run_tool("gpg", "--batch", "--pinentry-mode", "loopback", "--passphrase", "",
                      "--quick-generate-key", "Fixture Build <build@example.test>", "rsa2048",
                      "sign", "1d")
        self.run_tool("gpg", "--armor", "--output", "build.asc", "--export", "build@example.test")
        key = self.api("keys", {"id": "archive", "uid": "Test Archive <repo@example.test>"})
        self.fingerprint = key["fingerprint"]
        self.config = {
            "version": 0, "format": "rpm", "suite": "", "components": [],
            "architectures": [], "key": key["id"], "host": urlsplit(self.url).netloc,
            "prefix": "rpm", "host_key": False, "repo_key": True, "central_key": False,
        }

    def test_rpm_signed_install(self):
        self.signers()
        self.api("repos", {"name": "archive"})
        version = self.publish_rpms("archive", [
            self.build_package("pkgpod-base"), self.build_package("pkgpod-app", "pkgpod-base"),
        ])
        config = dict(self.config, version=version)
        release = self.api("repos/archive/distribution", config)
        self.assertEqual(release["fingerprint"], self.fingerprint)
        guide = self.api("repos/archive/install")
        self.assertEqual(guide["key_url"], self.url + "/rpm/key.asc")
        self.assertIn("repo_gpgcheck=1", "\n".join(guide["commands"]))
        self.metadata(self.fingerprint)
        self.install()

    def check_group_download(self, phase, expected):
        target, dnf = self.client(phase)
        dest = target / "received"
        dest.mkdir()
        self.run_tool(*dnf, "install", "--refresh", "--downloadonly",
                      f"--downloaddir={dest}", "pkgpod-shared")
        rpms = list(dest.glob("*.rpm"))
        self.assertEqual(len(rpms), 1, rpms)
        self.assertEqual(sha256(rpms[0].read_bytes()).digest(), sha256(expected).digest())

    def assert_held(self, request):
        preview = self.api("groups/preview", request)
        self.assertEqual(preview["conflicts"], 1)
        choice, = preview["choices"]
        self.assertIsNone(choice["selected"])
        self.assertEqual(choice["path"], "")
        status, _, data = self.request("POST", "/api/v1/groups", json.dumps(request),
                                       {"Content-Type": "application/json"})
        self.assertEqual(status, 409, data[:500])
        self.assertEqual(json.loads(data)["code"], "group_conflict")

    def test_rpm_group_selection(self):
        self.signers()
        shared = self.build_package("pkgpod-shared", marker="original")
        members = []
        for repo in ("east", "west"):
            self.api("repos", {"name": repo})
            version = self.publish_rpms(repo, [shared])
            members.append({"repo": repo, "version": version})

        def group_input(base, reverse=False, preferred=None):
            return {
                "name": "joined", "config": dict(self.config, version=base),
                "members": members[::-1] if reverse else members,
                "preferred": preferred or [],
            }

        # The same bytes in two origins produce just one deterministic URL.
        original_digest = sha256(shared[1]).hexdigest()
        for reverse in (False, True):
            preview = self.api("groups/preview", group_input(0, reverse))
            self.assertEqual(preview["conflicts"], 0)
            choice, = preview["choices"]
            self.assertCountEqual([c["repo"] for c in choice["candidates"]], ["east", "west"])
            self.assertEqual(choice["selected"]["file"]["sha256"], original_digest)
            self.assertEqual(choice["path"], f"Packages/{original_digest}.rpm")
        first = self.api("groups", group_input(0))
        self.assertEqual(first["distribution"]["config"]["version"], 1)
        self.metadata(self.fingerprint)
        self.check_group_download("deduplicated", shared[1])
        # Retrying the same publication in reverse order must neither change
        # the resolution nor create a second version.
        self.assertEqual(self.api("groups", group_input(0, reverse=True)), first)
        self.check_group_download("reversed", shared[1])

        # Same NEVRA, different payload. Neither member order can publish it
        # until the package's preferred source has been explicitly selected.
        changed = self.build_package("pkgpod-shared", marker="replacement")
        self.assertNotEqual(shared[1], changed[1])
        members[1]["version"] = self.publish_rpms("west", [changed], base=1)
        # A group with no previous publication must remain unpublished.
        draft = dict(group_input(0), name="draft", config=dict(self.config, prefix="draft"))
        self.assert_held(draft)
        self.assertEqual(self.request("GET", "/api/v1/groups/draft")[0], 404)
        self.assertEqual(self.request("GET", "/draft/repodata/repomd.xml")[0], 404)

        for reverse in (False, True):
            self.assert_held(group_input(1, reverse))
            self.assertEqual(self.api("groups/joined"), first)
        for name in ("repomd.xml", "repomd.xml.asc"):
            status, _, raw = self.request("GET", "/rpm/repodata/" + name)
            self.assertEqual(status, 200)
            self.assertEqual(raw, (self.root / name).read_bytes())
        self.check_group_download("held", shared[1])

        prefer = [{"package": "pkgpod-shared", "repo": "west"}]
        second = self.api("groups", group_input(1, preferred=prefer))
        self.assertEqual(second["distribution"]["config"]["version"], 2)
        choice, = second["preview"]["choices"]
        self.assertEqual(choice["selected"]["repo"], "west")
        self.assertEqual(choice["path"], f"Packages/{sha256(changed[1]).hexdigest()}.rpm")
        self.check_group_download("resolved", changed[1])
        self.assertEqual(self.api("groups/joined?version=1"), first)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", type=Path, required=True)
    files.options, remaining = parser.parse_known_args()
    files.options.bin = files.options.bin.resolve(strict=True)
    files.TIMEOUT = 240  # RSA generation in a debug server can take minutes.
    loader = unittest.TestLoader()
    loader.testMethodPrefix = "test_rpm_"
    unittest.main(argv=[__file__, *remaining], verbosity=2, testLoader=loader)
