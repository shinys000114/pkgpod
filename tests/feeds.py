#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Local, deterministic opkg and Conda snapshots, lazy downloads and forks."""

import argparse
from collections import Counter
import gzip
from hashlib import sha256
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import shutil
from threading import Thread
import unittest
from urllib.parse import urlencode, urlsplit

import files
import registry_conda
import registry_ipk


class FeedFixture(unittest.TestCase):
    mount = ""
    request = files.Files.request
    cli = files.Files.cli
    start = files.Files.start
    stop = staticmethod(files.Files.stop)

    def setUp(self):
        class Origin(BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass

            def do_GET(self):
                key = self.path[1:]
                self.server.requests[key] += 1
                data = self.server.feed.get(key)
                if data is None:
                    self.send_error(404)
                    return
                self.send_response(200)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

        origin = ThreadingHTTPServer(("127.0.0.1", 0), Origin)
        self.feed = origin.feed = {}
        self.hits = origin.requests = Counter()
        self.addCleanup(origin.server_close)
        self.addCleanup(origin.shutdown)
        Thread(target=origin.serve_forever, daemon=True).start()
        self.upstreams = [f"http://127.0.0.1:{origin.server_port}/{self.mount}"]
        files.Files.setUp(self)


class Feeds(FeedFixture):
    def create(self, kind, mode):
        args = ["--architecture", "linux-64"] if kind == "conda" else []
        return self.cli("source", "create", "up", "--url", self.upstreams[0],
                        "--mode", mode, "--format", kind, "--host", urlsplit(self.url).netloc,
                        "--prefix", "packages", "--public", *args)

    def public(self, path):
        status, _, data = self.request("GET", "/packages/" + path)
        self.assertEqual(status, 200, data)
        return data

    def fork(self, expected):
        self.cli("repo", "fork", "up", "--to", "local", "--version", "1")
        self.feed.clear()
        for path, contents in expected.items():
            query = urlencode(dict(path=path, version=1))
            status, _, raw = self.request("GET", "/api/v1/repos/local/download?" + query)
            self.assertEqual((status, raw), (200, contents))
        local = self.root/"notes"
        local.write_bytes(b"offline")
        result = self.cli("file", "publish", "local", "--request-id", "edit",
                          "--expected-version", "1", "--put", f"notes={local}")
        self.assertEqual(result["version"], 2)

    def ipk(self, mode):
        name, body = "pkgpod-probe_1.2.3-r1_all.ipk", registry_ipk.package()
        plain = (f"Package: pkgpod-probe\nVersion: 1.2.3-r1\nArchitecture: all\nFilename: ./{name}\n"
                 f"Size: {len(body)}\nSHA256sum: {sha256(body).hexdigest()}\n\n").encode()
        self.feed[name] = body
        self.feed["Packages.sig"] = b"opaque fixture signature"
        if mode == "mirror":
            self.feed["Packages"] = plain
        else:
            self.feed["Packages.gz"] = gzip.compress(plain, mtime=0)
        source = self.create("ipk", mode)
        self.assertEqual(source["files"], 1)
        self.assertEqual(self.hits[name], int(mode == "mirror"))
        self.assertEqual(self.public("Packages"), plain)
        self.assertEqual(gzip.decompress(self.public("Packages.gz")), plain)
        self.assertEqual(self.public("Packages.sig"), self.feed["Packages.sig"])
        self.assertEqual(self.public(name), body)
        self.assertEqual(self.hits[name], 1)
        unchanged = self.cli("source", "sync", "up", "--expected-version", "1")
        self.assertEqual(unchanged["version"], 1)
        self.feed["Packages"] = plain
        self.feed["Packages.gz"] = gzip.compress(plain + b"\n", mtime=0)
        self.cli("source", "sync", "up", "--expected-version", "1", status=6)
        self.assertEqual(self.public("Packages"), plain)
        self.fork({name: body})

    def conda(self, mode):
        expected = {}
        for platform in ("linux-64", "noarch"):
            modern = platform == "linux-64" and bool(shutil.which("zstd"))
            table, suffix = ("packages.conda", "conda") if modern else ("packages", "tar.bz2")
            name = f"sample-1.0-0.{suffix}"
            path = platform+"/"+name
            data = self.feed[path] = expected[path] = registry_conda.package("sample", modern, platform)
            metadata = {"info": {"subdir": platform}, table: {name: {
                "name": "sample", "version": "1.0", "build": "0", "build_number": 0,
                "depends": [], "sha256": sha256(data).hexdigest(), "size": len(data),
                "subdir": platform}}}
            self.feed[platform+"/repodata.json"] = json.dumps(metadata).encode()
        source = self.create("conda", mode)
        self.assertEqual(source["files"], 2)
        for path in expected:
            self.assertEqual(self.hits[path], int(mode == "mirror"))
            index = path.split("/")[0]+"/repodata.json"
            self.assertEqual(self.public(index), self.feed[index])
        missing = self.feed.pop("noarch/repodata.json")
        self.cli("source", "sync", "up", "--expected-version", "1", status=6)
        self.assertEqual(self.public("noarch/repodata.json"), missing)
        self.fork(expected)
        for path, data in expected.items():
            self.assertEqual(self.public(path), data)
            self.assertEqual(self.hits[path], 1)

    def test_ipk_mirror(self):
        self.ipk("mirror")

    def test_ipk_proxy(self):
        self.ipk("proxy")

    def test_conda_mirror(self):
        self.conda("mirror")

    def test_conda_proxy(self):
        self.conda("proxy")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--bin", required=True)
    parser.add_argument("--client-bin")
    files.options = parser.parse_args()
    unittest.main(argv=[__file__])
