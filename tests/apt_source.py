#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Exercise an APT proxy, mirror and independent fork between two loopback servers."""

import argparse
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
import subprocess
import threading
import unittest
from urllib.parse import urlsplit

import apt
import files


class AptSource(apt.Apt):
    def setUp(self):
        self.origin = apt.Apt()
        self.addCleanup(self.origin.doCleanups)
        self.origin.setUp()
        self.origin.arch = subprocess.check_output(
            ["dpkg", "--print-architecture"], text=True
        ).strip()
        self.downloads = []
        self.routes = {}
        self.unavailable = set()
        self.upstreams = [self.record_origin()]
        super().setUp()

    def record_origin(self):
        # Count requests at the HTTP boundary. Both servers use real pkgpod
        # data directories, and the relay never stores or modifies a response.
        origin, downloads = self.origin, self.downloads
        routes, unavailable = self.routes, self.unavailable

        class Recorder(BaseHTTPRequestHandler):
            def do_GET(self):
                if self.path.endswith(".deb"):
                    downloads.append(Path(self.path).name)
                if any(self.path.startswith(prefix) for prefix in unavailable):
                    self.send_error(503)
                    return
                path = self.path
                for prefix, replacement in routes.items():
                    if path.startswith(prefix):
                        path = replacement + path[len(prefix):]
                        break
                status, _, data = origin.request("GET", path)
                self.send_response(status)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def log_message(self, *args):
                pass

        self.relay = HTTPServer(("127.0.0.1", 0), Recorder)
        self.addCleanup(self.relay.server_close)
        worker = threading.Thread(target=self.relay.serve_forever, daemon=True)
        worker.start()
        self.addCleanup(worker.join, 5)
        self.addCleanup(self.relay.shutdown)
        return f"http://127.0.0.1:{self.relay.server_port}/beta/"

    def fixture(self, name, arch):
        return {f"{name}_1.0-1_{arch}.deb": apt.package(self.root, name, arch, "sample")}

    def subscribe(self, mode):
        config = dict(self.config, version=0, prefix=mode, key="origin")
        source = self.api("sources", {
            "name": mode, "mode": mode, "url": self.upstreams[0], "interval": 0,
            "key_armor": self.shared_key.decode("ascii"), "config": config,
        })
        self.assertEqual(source["version"], 1)
        self.assertEqual(source["input"]["config"], config)
        return self.release(mode, 1)

    def release(self, repo, version):
        metadata = self.api(f"repos/{repo}/distribution")
        self.assertEqual(metadata["config"]["version"], version)
        self.assertEqual(metadata["fingerprint"], self.origin.key["fingerprint"])
        self.assertEqual(self.public(f"/{repo}/dists/stable/InRelease"),
                         self.origin.public("/beta/dists/stable/InRelease"))
        return metadata

    def apt_download(self, phase, release, expected):
        repo = release["repo"]
        self.check_clients(phase, {repo: "repo"}, {repo: release}, {repo: expected})

    def apt_suites(self, phase, repo, expected):
        root = self.root / phase
        config = apt.apt_config(root)
        key = root / "origin.asc"
        key.write_bytes(self.public(f"/{repo}/key.asc"))
        self.assertEqual(key.read_bytes(), self.shared_key)
        (root / "etc/sources.list").write_text("".join(
            f"deb [signed-by={key}] {self.url}/{repo}/ {suite} main\n"
            for suite in ("stable", "testing")))
        env = dict(os.environ, APT_CONFIG=str(config), LC_ALL="C",
                   NO_PROXY="127.0.0.1", no_proxy="127.0.0.1")
        packages = [name.split("_")[0] + "=1.0-1" for name in expected]
        for command in (["update"], ["download", *packages]):
            result = subprocess.run(["apt-get", *command], cwd=root, env=env, timeout=60,
                                    text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            self.assertEqual(result.returncode, 0, result.stdout)
            self.assertNotIn("Failed to fetch", result.stdout)
        self.assertEqual(len(list((root / "state/lists").glob("*_InRelease"))), 2)
        self.assertEqual({f.name: f.read_bytes() for f in root.glob("*.deb")}, expected)

    def test_apt_source_multiple_suites(self):
        # Route two independently signed suites under one origin. The indexes
        # both reference the same pool path for the common package.
        origin = self.origin
        origin.key = origin.api("keys", {"id": "archive", "uid": "Origin <origin@example.test>"})
        shared = self.fixture("pkgpod-shared", "all")
        stable = self.fixture("pkgpod-stable", origin.arch)
        testing = self.fixture("pkgpod-testing", origin.arch)
        initial = {**shared, **stable, **testing}
        for repo, specific in (("beta", stable), ("next", testing)):
            origin.api("repos", {"name": repo})
            origin.publish(repo, {**shared, **specific}, 0)
        stable_config = origin.distribute("beta", "repo")["config"]
        testing_config = dict(stable_config, prefix="next", suite="testing")
        origin.api("repos/next/distribution", testing_config)
        self.routes["/beta/dists/testing/"] = "/next/dists/testing/"
        self.routes["/beta/pool/main/pkgpod-testing"] = "/next/pool/main/pkgpod-testing"
        self.shared_key = origin.public("/beta/key.asc")
        self.config = dict(stable_config, host=urlsplit(self.url).netloc,
                           additional_suites=["testing"])
        proxy = self.subscribe("proxy")
        self.assertEqual(self.downloads, [])
        self.apt_suites("proxy-partial", "proxy", {**shared, **testing})
        self.assertCountEqual(self.downloads, [*shared, *testing])
        mirror = self.subscribe("mirror")
        self.assertCountEqual(self.downloads, initial)
        prior = {suite: origin.public(f"/{repo}/dists/{suite}/InRelease")
                 for repo, suite in (("beta", "stable"), ("next", "testing"))}
        for repo in ("proxy", "mirror"):
            self.assertEqual(self.api(f"sources/{repo}")["files"], len(initial))
            self.assertCountEqual(self.api(f"repos/{repo}/files?version=1")["files"],
                                  [files.entry("pool/main/" + k, v) for k, v in initial.items()])
            for suite, data in prior.items():
                self.assertEqual(self.public(f"/{repo}/dists/{suite}/InRelease"), data)

        # A change in the first suite stays unpublished while the second
        # suite is unavailable, or disagrees on the contents of a pool path.
        extra = self.fixture("pkgpod-new-stable", origin.arch)
        origin.publish("beta", extra, 1)
        origin.api("repos/beta/distribution", dict(stable_config, version=2))
        self.assertNotEqual(origin.public("/beta/dists/stable/InRelease"), prior["stable"])

        def unchanged():
            for repo, release in (("proxy", proxy), ("mirror", mirror)):
                error = self.api(f"sources/{repo}/sync", {"version": 1}, statuses=(502,))
                self.assertEqual(error["code"], "upstream")
                self.assertEqual(self.api(f"sources/{repo}")["version"], 1)
                self.assertEqual(self.api(f"repos/{repo}/distribution"), release)
                for suite, data in prior.items():
                    self.assertEqual(self.public(f"/{repo}/dists/{suite}/InRelease"), data)
            self.assertCountEqual(self.downloads, initial)

        self.unavailable.add("/beta/dists/testing/")
        unchanged()
        self.unavailable.clear()
        # A planned signer change on just one suite must wait until its
        # upstream certificate agrees with the subscriber's selection.
        origin.api("keys", {"id": "replacement", "uid": "Next <next@example.test>"})
        origin.api("repos/next/distribution", dict(testing_config, key="replacement"))
        unchanged()
        different = apt.package(self.root, "pkgpod-shared", "all", "revised")
        origin.publish("next", {next(iter(shared)): different}, 1)
        origin.api("repos/next/distribution", dict(testing_config, version=2))
        unchanged()
        origin.publish("next", shared, 2)
        origin.api("repos/next/distribution", dict(testing_config, version=3))
        for repo in ("proxy", "mirror"):
            self.api(f"sources/{repo}/sync", {"version": 1})
            self.release(repo, 2)
            self.assertEqual(self.public(f"/{repo}/dists/testing/InRelease"),
                             origin.public("/next/dists/testing/InRelease"))
            self.assertEqual(self.api(f"sources/{repo}/sync", {"version": 2})["version"], 2)
        self.assertCountEqual(self.downloads, [*initial, *extra])
        self.unavailable.add("/beta/")
        self.apt_suites("mirror-offline", "mirror", {**initial, **extra})

    def test_apt_source_lifecycle(self):
        origin = self.origin
        origin.key = origin.api("keys", {"id": "archive", "uid": "Origin <origin@example.test>"})
        origin.api("repos", {"name": "beta"})
        shared = self.fixture("pkgpod-common", "all")
        native = self.fixture("pkgpod-native", origin.arch)
        first = {**shared, **native}
        origin.publish("beta", first, 0)
        upstream = origin.distribute("beta", "repo")
        self.shared_key = origin.public("/beta/key.asc")
        self.config = dict(upstream["config"], host=urlsplit(self.url).netloc)

        # The dedicated binary-all index must be kept alongside the native
        # one. Repeating the APT download with an empty client cache is local.
        proxy = self.subscribe("proxy")
        self.assertEqual(self.downloads, [])
        for phase in ("cold", "warm"):
            self.apt_download(phase, proxy, native)
            self.assertEqual(self.downloads, list(native))

        # A fork must fetch the one body the proxy hasn't seen before.
        self.api("repos/proxy/fork", {"name": "staged", "version": 1})
        self.assertCountEqual(self.downloads, first)

        extra = self.fixture("pkgpod-upstream", "all")
        origin.publish("beta", extra, 1)
        origin.api("repos/beta/distribution", dict(upstream["config"], version=2))
        current = {**first, **extra}
        self.api("sources/proxy/sync", {"version": 1})
        proxy = self.release("proxy", 2)
        self.assertCountEqual(self.downloads, first)
        mirror = self.subscribe("mirror")
        # The mirror receives all missing bodies before the first client.
        self.assertCountEqual(self.downloads, current)

        self.relay.shutdown()
        self.relay.server_close()
        origin.stop(origin.process)
        for release in (mirror, proxy):
            repo = release["repo"]
            version = release["config"]["version"]
            failure = self.api(f"sources/{repo}/sync", {"version": version}, statuses=(502,))
            self.assertEqual(failure["code"], "upstream")
            self.assertEqual(self.api(f"sources/{repo}")["version"], version)
            self.apt_download("offline-" + repo, release, current)

        # Pin the original snapshot after the upstream is gone. Sign the
        # fork with the new server's own key, adding a package only there.
        result = self.api("repos/proxy/fork", {"name": "private", "version": 1})
        self.assertEqual(result, {"name": "private", "source": "proxy",
                                  "source_version": 1, "version": 1})
        snapshot = self.api("repos/private/files?version=1")
        self.assertCountEqual(snapshot["files"],
                              [files.entry("pool/main/" + k, v) for k, v in first.items()])
        local = self.fixture("pkgpod-local", "all")
        self.publish("private", local, 1)
        key = self.api("keys", {"id": "fork", "uid": "Local fork <fork@example.test>"})
        self.assertNotEqual(key["fingerprint"], origin.key["fingerprint"])
        private = self.api("repos/private/distribution",
                           dict(self.config, version=2, key="fork", prefix="private"))
        self.assertEqual(private["fingerprint"], key["fingerprint"])
        self.shared_key = self.public("/private/key.asc")
        self.apt_download("fork", private, {**first, **local})
        self.assertCountEqual([s["input"]["name"] for s in self.api("sources")],
                              ["mirror", "proxy"])
        self.assertEqual(self.api("repos/proxy/distribution"), proxy)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", type=Path, required=True)
    files.options, remaining = parser.parse_known_args()
    files.options.bin = files.options.bin.resolve(strict=True)
    loader = unittest.TestLoader()
    loader.testMethodPrefix = "test_apt_source_"
    unittest.main(argv=[__file__, *remaining], verbosity=2, testLoader=loader)
