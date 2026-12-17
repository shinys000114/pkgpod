#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Serve native Helm and CRAN indexes on loopback, select, sync and fork."""
from functools import partial
import gzip
import hashlib
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
import json
import threading
from urllib.parse import urlsplit

import registry
from registry_cran import package


class Handler(SimpleHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def send_head(self):
        self.server.requests.append((self.command, self.path))
        return super().send_head()


class Archives(registry.Fixture):
    def setUp(self):
        super().setUp()
        self.origin = self.root / "repository"
        self.origin.mkdir()
        server = ThreadingHTTPServer(("127.0.0.1", 0), partial(Handler, directory=self.origin))
        server.requests = self.requests = []
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.upstreams = [f"http://127.0.0.1:{server.server_port}/"]
        self.restart()
        self.host = urlsplit(self.url).netloc

    def source(self, name, fmt, selector, mode="mirror"):
        return self.cli("source", "create", name, "--mode", mode, "--url", self.upstreams[0],
                        "--format", fmt, "--component", selector, "--public",
                        "--host", self.host, "--prefix", name)

    def fork(self, source, dest, fmt, version=1):
        forked = self.cli("repo", "fork", source, "--to", dest, "--version", str(version))
        self.assertEqual(forked["source_version"], version)
        self.cli("distribution", "publish", dest, "--format", fmt, "--prefix", dest,
                 "--version", "1", "--host", self.host, "--public")

    def test_helm(self):
        chart = self.root / "sample"
        chart.mkdir()
        templates = chart / "templates"
        templates.mkdir()
        (templates / "note.yaml").write_text("apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: sample\n")
        home = self.root / "gnupg"
        home.mkdir(mode=0o700)
        uid = "Temporary Chart <chart@example.test>"
        gpg = ("gpg", "--batch", "--homedir", home)
        self.run_tool(*gpg, "--pinentry-mode", "loopback", "--passphrase", "",
                      "--quick-generate-key", uid, "rsa2048", "sign", "1d")
        self.run_tool(*gpg, "--output", "test.gpg", "--export-secret-keys", uid)
        self.run_tool(*gpg, "--output", "public.gpg", "--export", uid)
        for version in ("1.0.0", "1.2.3"):
            (chart / "Chart.yaml").write_text(
                f"apiVersion: v2\nname: sample\nversion: {version}\nappVersion: '1.10'\n")
            self.run_tool("helm", "package", chart, "--sign", "--key", "Temporary Chart",
                          "--keyring", "test.gpg", "--destination", self.origin)
        self.run_tool("helm", "repo", "index", self.origin, "--url", self.upstreams[0])
        filename = "sample-1.2.3.tgz"
        expected = (self.origin / filename).read_bytes()
        self.source("lazy", "helm", "sample@1.2.3", "proxy")
        self.assertIn(("HEAD", "/" + filename), self.requests)
        self.assertNotIn(("GET", "/" + filename), self.requests)
        self.assertEqual(self.request("GET", "/lazy/" + filename)[2], expected)
        self.assertEqual(self.request("GET", "/lazy/" + filename)[2], expected)
        self.assertEqual(self.requests.count(("GET", "/" + filename)), 1)
        result = self.source("charts", "helm", "sample@1.2.3")
        self.assertEqual(result["files"], 2)
        self.assertFalse(any("1.0.0" in path for _, path in self.requests))
        self.assertEqual(self.cli("source", "sync", "charts", "--expected-version", "1")["version"], 1)
        self.fork("charts", "local", "helm")
        for repo in ("charts", "local"):
            self.run_tool("helm", "repo", "add", repo, f"{self.url}/{repo}/")
            versions = json.loads(self.run_tool("helm", "search", "repo", repo + "/sample",
                                                "--versions", "-o", "json"))
            self.assertEqual([v["version"] for v in versions], ["1.2.3"])
            dest = self.root / repo
            dest.mkdir()
            self.run_tool("helm", "pull", repo + "/sample", "--verify", "--prov",
                          "--keyring", "public.gpg", "--destination", dest)
            self.assertEqual((dest / filename).read_bytes(), expected)
            self.assertIn("kind: ConfigMap", self.run_tool("helm", "template", "sample", dest / filename))
        (self.origin / filename).write_bytes(b"incomplete")
        self.cli("source", "sync", "charts", "--expected-version", "1", status=6)
        self.assertEqual(self.request("GET", "/charts/" + filename)[2], expected)

    def test_cran(self):
        feed = self.origin / "src" / "contrib"
        feed.mkdir(parents=True)
        artifact = feed / "podsample_1.10.tar.gz"
        data = package("1.10")
        artifact.write_bytes(data)
        self.run_tool("R", "--vanilla", "--slave", "-e",
                      "tools::write_PACKAGES('repository/src/contrib', type='source')")
        result = self.source("rsource", "cran", "podsample")
        self.assertEqual(result["files"], 1)
        self.assertIn(("GET", "/src/contrib/PACKAGES.gz"), self.requests)
        self.fork("rsource", "rlocal", "cran")
        (feed / "PACKAGES.gz").unlink()
        self.assertEqual(self.cli("source", "sync", "rsource", "--expected-version", "1")["version"], 1)
        self.assertIn(("GET", "/src/contrib/PACKAGES"), self.requests)
        artifact.write_bytes(b"truncated")
        self.cli("source", "sync", "rsource", "--expected-version", "1", status=6)
        for repo in ("rsource", "rlocal"):
            prefix = f"/{repo}/src/contrib/"
            self.assertEqual(self.request("GET", prefix + artifact.name)[2], data)
            listing = self.request("GET", prefix + "PACKAGES")[2]
            self.assertEqual(gzip.decompress(self.request("GET", prefix + "PACKAGES.gz")[2]), listing)
            self.install_r(repo)

    def install_r(self, repo, version="1.10"):
        self.run_tool("R", "--vanilla", "--slave", "-e", """
            repo <- Sys.getenv("LOCAL_CRAN")
            lib <- Sys.getenv("LIB")
            dir.create(lib)
            index <- available.packages(repos=repo, type="source")
            stopifnot(index["podsample","Version"] == Sys.getenv("EXPECTED"))
            install.packages("podsample", lib=lib, repos=repo, type="source")
            library(podsample, lib.loc=lib)
            stopifnot(answer() == 42L)
        """, env={"LOCAL_CRAN": self.url + "/" + repo, "LIB": str(self.root / (repo + version)),
                  "EXPECTED": version})

    def test_cran_proxy(self):
        feed = self.origin / "src" / "contrib"
        feed.mkdir(parents=True)
        file = feed / "podsample_1.10.tar.gz"
        data = package("1.10")
        file.write_bytes(data)
        self.run_tool("R", "--vanilla", "--slave", "-e",
                      "tools::write_PACKAGES('repository/src/contrib', type='source')")
        result = self.source("rlazy", "cran", "podsample", "proxy")
        self.assertEqual((result["files"], result["version"]), (0, 1))
        prefix = "/rlazy/src/contrib/"
        artifact = prefix + file.name
        key = ("GET", "/src/contrib/" + file.name)
        self.assertNotIn(key, self.requests)
        self.assertEqual(self.request("GET", prefix + "unlisted_1.0.tar.gz")[0], 404)
        self.assertEqual(self.request("GET", prefix + "PACKAGES.rds")[0], 404)
        self.assertFalse(any(p.endswith(".tar.gz") for _, p in self.requests))
        listing = self.request("GET", prefix + "PACKAGES")[2]
        self.assertIn(b"Imports: stats, utils", listing)
        self.assertEqual(gzip.decompress(self.request("GET", prefix + "PACKAGES.gz")[2]), listing)
        self.install_r("rlazy")
        self.assertEqual(self.requests.count(key), 1)
        file.unlink()
        self.assertEqual(self.request("GET", artifact)[2], data)
        self.assertEqual(self.request("GET", artifact, headers={"Range": "bytes=3-"})[2], data[3:])
        self.assertEqual(self.requests.count(key), 1)

        # Only an explicit sync adds downloaded bodies to an immutable fork point.
        self.assertEqual(self.api("sources/rlazy")["version"], 1)
        pinned = self.api("sources/rlazy/sync", {"version": 1})
        self.assertEqual((pinned["files"], pinned["version"]), (1, 2))
        self.assertEqual(self.api("sources/rlazy/sync", {"version": 2})["version"], 2)
        self.fork("rlazy", "rlocal", "cran", 2)
        self.install_r("rlocal")
        self.assertEqual(self.requests.count(key), 1)

        # An old cached artifact remains available from the fork. Public
        # proxy reads follow only names in the current generation's PACKAGES.
        (feed / "PACKAGES.gz").unlink()
        next_file = feed / "podsample_1.11.tar.gz"
        next_data = package("1.11")
        next_file.write_bytes(next_data)
        sha = hashlib.sha256(next_data).hexdigest()
        (feed / "PACKAGES").write_text("Package: podsample\nVersion: 1.11\n"
                                       f"MD5sum: {hashlib.md5(next_data).hexdigest()}\nSHA256: {sha}\n")
        self.assertEqual(self.api("sources/rlazy/sync", {"version": 2})["version"], 3)
        self.assertEqual(self.request("GET", artifact)[0], 404)
        self.assertEqual(self.request("GET", "/rlocal/src/contrib/" + file.name)[2], data)
        self.install_r("rlazy", "1.11")
        self.assertEqual(self.requests.count(("GET", "/src/contrib/" + next_file.name)), 1)

    def test_cran_checks(self):
        feed = self.origin / "src" / "contrib"
        feed.mkdir(parents=True)
        path = feed / "podsample_1.10.tar.gz"
        data = package("1.10")

        def write(content, sha256=None):
            path.write_bytes(content)
            sha = "" if sha256 is None else "SHA256sum: " + sha256 + "\n"
            (feed / "PACKAGES").write_text("Package: podsample\nVersion: 1.10\n"
                                           f"MD5sum: {hashlib.md5(content).hexdigest()}\n" + sha)

        write(data)
        self.source("rchecked", "cran", "podsample@1.10", "proxy")
        url = "/rchecked/src/contrib/" + path.name
        path.write_bytes(b"incomplete")
        self.assertEqual(self.request("GET", url)[0], 502)
        write(data, "0" * 64)
        self.api("sources/rchecked/sync", {"version": 1})
        self.assertEqual(self.request("GET", url)[0], 502)
        write(package("1.9"))
        self.api("sources/rchecked/sync", {"version": 2})
        self.assertEqual(self.request("GET", url)[0], 502)
        write(data, hashlib.sha256(data).hexdigest())
        sync = self.api("sources/rchecked/sync", {"version": 3})
        self.assertEqual(sync["files"], 0)
        self.assertEqual(self.request("GET", url)[2], data)
        write(data, "bad")
        self.cli("source", "sync", "rchecked", "--expected-version", "4", status=6)
        self.assertEqual(self.request("GET", url)[2], data)


if __name__ == "__main__":
    registry.main(Archives)
