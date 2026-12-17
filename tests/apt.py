#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Verify signed local archives and their group with apt-get, without installing anything."""

import argparse
from hashlib import sha256
from http.client import HTTPConnection
import json
import os
from pathlib import Path
import shlex
import subprocess
import unittest
from urllib.parse import urlsplit

import files


def package(root, name, arch, marker, version="1.0-1"):
    """Build a tiny real package. Only the payload changes in the second catalog version."""
    directory = root / f"{name}-{marker}"
    control = directory / "DEBIAN"
    control.mkdir(parents=True)
    control.chmod(0o755)  # dpkg-deb checks this even under a restrictive umask.
    (control / "control").write_text(
        f"Package: {name}\nVersion: {version}\nArchitecture: {arch}\n"
        "Maintainer: pkgpod test <apt@example.test>\n"
        "Section: misc\nPriority: optional\nDescription: local install fixture\n"
    )
    share = directory / "usr" / "share" / name
    share.mkdir(parents=True)
    (share / "marker").write_text(marker)
    out = directory.with_suffix(".deb")
    subprocess.run(["dpkg-deb", "--root-owner-group", "-Zgzip", "--build", directory, out],
                   check=True, stdout=subprocess.DEVNULL, timeout=30)
    return out.read_bytes()


def apt_config(root):
    # APT_CONFIG is read before the normal apt.conf.d snippets. Redirect the
    # whole tree, including status, so host sources and hooks are never loaded.
    for folder in ("etc/apt.conf.d", "etc/sources.list.d", "etc/trusted.gpg.d",
                   "etc/preferences.d", "state/lists/partial", "cache/archives/partial", "log"):
        (root / folder).mkdir(parents=True)
    (root / "state/status").touch()
    config = root / "local.conf"
    config.write_text(
        f'Dir::Etc "{root}/etc";\n'
        f'Dir::State "{root}/state";\n'
        f'Dir::State::status "{root}/state/status";\n'
        f'Dir::Cache "{root}/cache";\n'
        f'Dir::Log "{root}/log";\n'
        'Acquire::Languages "none";\n'
        'Acquire::http::Proxy "DIRECT";\n'
        'Acquire::Retries "0";\n'
        'APT::Update::Error-Mode "any";\n'
    )
    return config


class Apt(files.Files):
    def api(self, route, payload=None, statuses=(200, 201)):
        # The initial signing key generation can take minutes in a debug build.
        conn = HTTPConnection("127.0.0.1", self.port, timeout=240)
        try:
            url = "/api/v1/" + route
            if payload is None:
                conn.request("GET", url)
            else:
                conn.request("POST", url, json.dumps(payload), {"Content-Type": "application/json"})
            res = conn.getresponse()
            data = res.read()
            self.assertIn(res.status, statuses, (route, data[:500]))
            return json.loads(data)
        finally:
            conn.close()

    def publish(self, repo, archive, base):
        entries = []
        for filename, package_bytes in archive.items():
            status, _, data = self.request("PUT", f"/api/v1/blobs?repo={repo}", package_bytes,
                                           {"Content-Type": "application/octet-stream"})
            self.assertIn(status, (200, 201), data[:500])
            entry = files.entry("pool/main/" + filename, package_bytes)
            self.assertEqual(dict(json.loads(data), path=entry["path"]), entry)
            entries.append(entry)
        receipt = self.api(f"repos/{repo}/publish", {
            "base": base, "request_id": f"{repo}-{base}", "put": entries, "delete": [],
        })
        self.assertEqual(receipt["version"], base + 1)

    def distribute(self, repo, mode):
        # Exercise both the common and dedicated binary-all index layouts.
        architectures = [self.arch] if repo == "alpha" else [self.arch, "all"]
        config = {
            "version": 1, "format": "deb", "suite": "stable", "components": ["main"],
            "architectures": architectures, "key": "archive", "host": urlsplit(self.url).netloc,
            "prefix": repo, "host_key": mode == "host", "repo_key": mode == "repo",
            "central_key": mode == "central",
        }
        route = f"repos/{repo}/distribution"
        release = self.api(route, config)
        self.assertEqual(release["config"], config)
        self.assertEqual(release["fingerprint"], self.key["fingerprint"])
        self.assertEqual(self.api(route), release)
        status, = self.api(f"inspection?repo={repo}")["repositories"]
        self.assertEqual(status["inrelease"], 1)
        self.assertEqual(status["index_path"], "dists/stable/InRelease")
        self.assertEqual(status["prefix"], repo)
        return release

    def public(self, path):
        status, _, data = self.request("GET", path)
        self.assertEqual(status, 200, path)
        return data

    def check_clients(self, phase, modes, releases, archives):
        root = self.root / phase
        config = apt_config(root)
        sources = []
        expected = {}
        for repo, mode in modes.items():
            guide = self.api(f"repos/{repo}/install")
            self.assertEqual(guide["distribution"], releases[repo])
            path = {"host": "/_key.asc", "repo": f"/{repo}/key.asc",
                    "central": "/keys/archive/key.asc"}[mode]
            self.assertEqual(guide["key_url"], self.url + path)
            commands = "\n".join(guide["commands"])
            self.assertIn(guide["key_url"], commands)
            self.assertIn(f"{self.url}/{repo}", commands)
            self.assertIn("signed-by", commands.lower())
            public = self.public(path)
            self.assertEqual(public, self.shared_key)
            keyfile = root / f"{repo}.asc"
            keyfile.write_bytes(public)
            # Use the guide's actual APT stanza. Relocate only the keyring,
            # without running shell commands or touching /etc/apt.
            stanza, = [shlex.split(line)[1] for line in guide["commands"]
                       if line.startswith("echo ")]
            ring = f"/etc/apt/keyrings/pkgpod-{repo}.asc"
            self.assertEqual(stanza, f"deb [signed-by={ring}] {self.url}/{repo}/ stable main")
            sources.append(stanza.replace(ring, str(keyfile)) + "\n")
            expected.update(archives[repo])
        (root / "etc/sources.list").write_text("".join(sources))
        env = dict(os.environ, APT_CONFIG=str(config), LC_ALL="C", NO_PROXY="127.0.0.1",
                   no_proxy="127.0.0.1")

        def apt(*args):
            result = subprocess.run(["apt-get", *args], cwd=root, env=env, timeout=60,
                                    text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            self.assertEqual(result.returncode, 0, result.stdout)
            self.assertNotIn("Failed to fetch", result.stdout, result.stdout)

        apt("update")
        self.assertEqual(len(list((root / "state/lists").glob("*_InRelease"))), len(modes))
        apt("download", *(name.split("_")[0] + "=1.0-1" for name in expected))
        self.assertCountEqual([p.name for p in root.glob("*.deb")], expected.keys())
        hashes = {}
        for name, data in expected.items():
            downloaded = (root / name).read_bytes()
            self.assertEqual(downloaded, data, name)
            hashes[name] = sha256(downloaded).hexdigest()
        return hashes

    def check_group(self, config, archives, filename, changed):
        name = filename.split("_")[0]
        original = {**archives["alpha"], **archives["beta"]}
        # beta v2 also has alpha v1's packages. Only one of them differs in
        # alpha v2, leaving an identical native package with two origins.
        self.publish("beta", archives["alpha"], 1)
        members = [{"repo": "alpha", "version": 2}, {"repo": "beta", "version": 2}]

        def request(head, sources, preferred=None):
            return {"name": "combined", "members": sources, "preferred": preferred or [],
                    "config": dict(config, prefix="combined", version=head)}

        def selection(preview):
            choice, = [c for c in preview["choices"] if c["package"] == name]
            self.assertEqual((choice["version"], choice["architecture"]), ("1.0-1", "all"))
            return choice

        def download(phase, group, expected):
            return self.check_clients(phase, {"combined": "repo"},
                                      {"combined": group["distribution"]}, {"combined": expected})

        # Initial conflict leaves the group unpublished.
        conflict = request(0, members)
        preview = self.api("groups/preview", conflict)
        self.assertEqual(preview["conflicts"], 1)
        choice = selection(preview)
        self.assertIsNone(choice["selected"])
        self.assertEqual(choice["path"], "")
        self.assertCountEqual([o["file"]["sha256"] for o in choice["candidates"]],
                              [sha256(b).hexdigest() for b in (original[filename], changed)])
        problem = self.api("groups", conflict, statuses=(409,))
        self.assertEqual(problem["code"], "group_conflict")
        self.assertEqual(self.api("groups"), [])

        # Pin alpha v1, then confirm that deduplication preserves both origins.
        first = self.api("groups", request(0, [{"repo": "alpha", "version": 1}, members[1]]))
        self.assertEqual(first["distribution"]["config"]["version"], 1)
        self.assertEqual(len(first["preview"]["choices"]), len(original))
        origins = selection(first["preview"])["candidates"]
        self.assertCountEqual([(o["repo"], o["version"]) for o in origins],
                              [("alpha", 1), ("beta", 2)])
        signed = self.public("/combined/dists/stable/InRelease")
        problem = self.api("groups", request(1, members), statuses=(409,))
        self.assertEqual(problem["code"], "group_conflict")
        self.assertEqual(self.api("groups/combined"), first)
        self.assertEqual(self.public("/combined/dists/stable/InRelease"), signed)
        held = download("held", first, original)

        resolved = {**original, filename: changed}
        preferred = [{"package": name, "repo": "alpha"}]
        downloads = []
        for head, sources in [(1, members), (2, members[::-1])]:
            plan = request(head, sources, preferred)
            preview = self.api("groups/preview", plan)
            self.assertEqual(preview["conflicts"], 0)
            choice = selection(preview)
            self.assertEqual(choice["selected"]["repo"], "alpha")
            self.assertEqual(choice["path"], f"pool/main/{sha256(changed).hexdigest()}.deb")
            group = self.api("groups", plan)
            self.assertEqual(group["preview"], preview)
            self.assertEqual(group["distribution"]["config"]["version"], head + 1)
            hashes = download(f"resolved-{head}", group, resolved)
            self.assertNotEqual(held[filename], hashes[filename])
            downloads.append(hashes)
        self.assertEqual(downloads[0], downloads[1])

        # The members converge. A normal release now needs no preference.
        native = f"pkgpod-beta-{self.arch}"
        new_file = f"{native}_1.0-1_{self.arch}.deb"
        new_bytes = package(self.root, native, self.arch, "third")
        self.publish("beta", {filename: changed, new_file: new_bytes}, 2)
        latest = self.api("groups", request(3, [members[0], {"repo": "beta", "version": 3}]))
        self.assertEqual(latest["distribution"]["config"]["version"], 4)
        download("normal", latest, {**resolved, new_file: new_bytes})
        self.assertEqual(self.api("groups/combined?version=1"), first)

    def test_apt_signed_archives(self):
        self.arch = subprocess.check_output(["dpkg", "--print-architecture"], text=True).strip()
        self.key = self.api("keys", {"id": "archive", "uid": "Example Archive <apt@example.test>"})
        self.assertTrue(self.key["fingerprint"])
        self.assertEqual(self.api("keys"), [self.key])
        modes = {"alpha": "host", "beta": "host"}
        archives, releases = {}, {}
        for repo in modes:
            self.api("repos", {"name": repo})
            archives[repo] = {}
            for arch in ("all", self.arch):
                name = f"pkgpod-{repo}-{arch}"
                archives[repo][f"{name}_1.0-1_{arch}.deb"] = package(self.root, name, arch, "first")
            self.publish(repo, archives[repo], 0)
            releases[repo] = self.distribute(repo, modes[repo])
        self.assertCountEqual(self.api("distributions"), list(releases.values()))
        self.shared_key = self.public("/_key.asc")
        self.assertIn(b"BEGIN PGP PUBLIC KEY BLOCK", self.shared_key)
        browser = {"Accept": "text/html"}
        for path in ("/alpha", "/alpha/", "/alpha/pool/"):
            status, headers, msg = self.request("GET", path, headers=browser)
            self.assertEqual(status, 404)
            self.assertIn("text/html", headers["Content-Type"])
            self.assertIn(b"Direct file links",msg)
            self.assertNotIn(b"alpha",msg)
            self.assertNotIn(b"href=",msg)
        profile = self.api("repository-profiles")[0]
        self.assertEqual((profile["name"], profile["format"], profile["version"]), ("alpha", "deb", 1))
        self.api("repository-profiles", dict(name="alpha", format="deb", browse=True, expected_revision=0))
        for path in ("/alpha", "/alpha/"):
            status, headers, body = self.request("GET", path, headers=browser)
            self.assertEqual(status, 200)
            self.assertIn("text/html", headers["Content-Type"])
            self.assertIn(b"href='/alpha/dists/'", body)
            self.assertIn(b"href='/alpha/pool/'", body)
            self.assertNotIn(b"_key", body)
        for path in ("/alpha/pool/", "/alpha/dists/", "/alpha/dists/stable"):
            self.assertEqual(self.request("GET", path, headers=browser)[0], 200)
            self.assertEqual(self.request("GET", path)[0], 404)
        for path in ("/beta", "/alpha/no-such-dir", "/alpha-other"):
            self.assertEqual(self.request("GET", path, headers=browser)[0], 404)
        _, _, msg = self.request("GET", "/alpha/dists/stable", headers=browser)
        self.assertIn(b"href='/alpha/dists/'",msg)
        self.assertNotIn(b"href='/'",msg)
        self.assertIn(b"Search this page",msg)
        _, headers, _ = self.request("GET","/alpha",headers={"Accept":"text/html;q=0, */*"})
        self.assertNotIn("text/html", headers["Content-Type"])
        self.check_clients("shared", modes, releases, archives)

        # A new working version must not move the explicitly selected public snapshot.
        signed = self.public("/alpha/dists/stable/InRelease")
        name = "pkgpod-alpha-all"
        filename = f"{name}_1.0-1_all.deb"
        changed = package(self.root, name, "all", "second")
        self.assertNotEqual(changed, archives["alpha"][filename])
        self.publish("alpha", {filename: changed}, 1)
        self.assertEqual(self.api("repos/alpha/distribution"), releases["alpha"])
        self.assertEqual(self.public("/alpha/dists/stable/InRelease"), signed)
        self.assertEqual(self.public("/alpha/pool/main/" + filename), archives["alpha"][filename])

        # A new empty APT state ensures the old lists and shared key cannot mask
        # a missing signature, repository-specific key or central key.
        modes = {"alpha": "repo", "beta": "central"}
        releases = {repo: self.distribute(repo, mode) for repo, mode in modes.items()}
        self.check_clients("separate", modes, releases, archives)
        self.check_group(releases["alpha"]["config"], archives, filename, changed)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", type=Path, required=True, help="server-enabled pkgpod binary")
    files.options, remaining = parser.parse_known_args()
    files.options.bin = files.options.bin.resolve(strict=True)
    loader = unittest.TestLoader()
    loader.testMethodPrefix = "test_apt_"
    unittest.main(argv=[__file__, *remaining], verbosity=2, testLoader=loader)
