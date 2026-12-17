#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Exercise direct HTTP directory and on-demand Files sources on loopback."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from urllib.parse import urlencode
import unittest

import files
import sources


IMAGE = "/images/cloud/noble/latest/guest-arm64.img"
ROOT = b"""<!DOCTYPE HTML><html><head><title>Index of /</title></head>
<body><table><tr><th><a href="?C=N;O=D">Name</a></th></tr>
<tr><td><a href="../">Parent Directory</a></td></tr>
<tr><td><a href="images/">images/</a></td></tr>
<tr><td><a href='read%20me'>read me</a></td></tr>
<tr><td><a href="./read%20me">read me</a></td></tr>
</table></body></html>"""


class Origin(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        self.server.requests.append(self.path)
        if self.path == "/cloud.img" and hasattr(self.server, "image"):
            chunk, count = self.server.image
            self.send_response(200)
            self.send_header("Content-Length", str(count * len(chunk)))
            self.end_headers()
            for _ in range(count):
                self.wfile.write(chunk)
            return
        data = self.server.tree.get(self.path, 404)
        if isinstance(data, int):
            self.send_error(data)
            return
        tag = '"' + sha256(data).hexdigest() + '"'
        if self.headers.get("If-None-Match") == tag:
            self.server.unchanged.append(self.path)
            self.send_response(304)
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("ETag", tag)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data[:-1] if self.path == self.server.interrupted else data)


class HttpFiles(sources.Sources):
    def setUp(self):
        super().setUp()
        self.upstream.requests = []
        self.upstream.interrupted = None
        self.upstream.unchanged = []
        self.upstream.tree = {
            "/": ROOT,
            "/read%20me": b"hello",
            "/images/": b'<A HREF="/images/cloud/">cloud/</A>',
            "/images/cloud/": b'<a href="noble/">noble/</a>',
            "/images/cloud/noble/": b'<a href="latest/">latest/</a>',
            "/images/cloud/noble/latest/": b'<a href="guest-arm64.img">image</a>',
            IMAGE: b"cloud-v1",
        }
        self.upstream.RequestHandlerClass = Origin

    def source(self, mode, selection, status=0):
        return self.cli("source", "create", "images", "--mode", mode, "--url", self.upstream.url,
                        "--interval", "0", "--format", "files", "--public", "--files-mode", selection,
                        "--host", self.host, "--prefix", "images", status=status)

    def sync(self, version, status=0):
        return self.cli("source", "sync", "images", "--expected-version", str(version),
                        status=status)

    def previous(self, version):
        query = urlencode({"path": IMAGE[1:], "version": version})
        status, _, data = self.request("GET", "/api/v1/repos/images/download?" + query)
        self.assertEqual(status, 200)
        return data

    def test_http_streamed_image(self):
        count = sources.options.image_mib
        chunk = bytes(range(256)) * 4096
        size = count * len(chunk)
        self.upstream.image = chunk, count
        self.upstream.tree = {"/": b'<a href="cloud.img">cloud</a>'}
        digest = sha256()
        for _ in range(count):
            digest.update(chunk)
        for mode, selection in (("mirror", "directory"), ("proxy", "on-demand")):
            repo = self.cli("source", "create", mode, "--mode", mode, "--url", self.upstream.url,
                            "--format", "files", "--public", "--host", self.host,
                            "--prefix", mode, "--files-mode", selection)
            self.assertEqual(repo["bytes"], size if mode == "mirror" else 0)
            for offset in (size // 2, size - 64):
                span = f"{offset}-{offset + 63}"
                status, headers, body = self.request(
                    "GET", f"/{mode}/cloud.img", headers={"Range": "bytes=" + span})
                self.assertEqual(status, 206)
                self.assertEqual(headers["ETag"], f'"{digest.hexdigest()}"')
                self.assertEqual(body, chunk[offset % 256:offset % 256 + 64])
                self.assertEqual(headers["Content-Range"], f"bytes {span}/{size}")
        self.assertEqual(self.upstream.requests.count("/cloud.img"), 2)

    def test_http_directory(self):
        self.source("proxy", "directory", status=2)
        first = self.source("mirror", "directory")
        self.assertEqual(first["input"]["files_mode"], "directory")
        self.assertEqual((first["version"], first["files"]), (1, 2))
        self.assertCountEqual(self.upstream.requests, self.upstream.tree)
        self.assertEqual(self.request("GET", "/images/read%20me")[2], b"hello")
        self.assertEqual(self.sync(1)["version"], 1)
        self.assertCountEqual(self.upstream.unchanged, [IMAGE, "/read%20me"])
        self.upstream.tree["/read%20me"] = b"changed"
        self.upstream.tree[IMAGE] = b"cloud-v2"
        self.upstream.interrupted = IMAGE
        self.sync(1, status=6)
        self.assertEqual(self.request("GET", "/images/read%20me")[2], b"hello")
        self.assertEqual(self.request("GET", "/images" + IMAGE)[2], b"cloud-v1")
        self.upstream.interrupted = None
        self.upstream.unchanged.clear()
        self.assertEqual(self.sync(1)["version"], 2)
        self.assertEqual(self.upstream.unchanged, ["/read%20me"])
        self.upstream.tree["/"] = b"<html><p>Listing unavailable</p></html>"
        self.sync(2, status=6)
        self.upstream.tree.clear()
        self.assertEqual(self.request("GET", "/images" + IMAGE)[2], b"cloud-v2")
        self.assertEqual(self.previous(1), b"cloud-v1")

    def test_http_proxy(self):
        self.source("mirror", "on-demand", status=2)
        first = self.source("proxy", "on-demand")
        self.assertEqual((first["files"], first["version"]), (0, 1))
        self.assertFalse(self.upstream.requests)

        def partial(_):
            status, headers, data = self.request("GET", "/images" + IMAGE, headers={"Range": "bytes=1-3"})
            self.assertEqual((status, headers.get("Content-Range"), data), (206, "bytes 1-3/8", b"lou"))

        with ThreadPoolExecutor(max_workers=4) as clients:
            list(clients.map(partial, range(4)))
        self.assertEqual(self.upstream.requests, [IMAGE])
        self.upstream.tree[IMAGE] = b"cloud-v2"
        self.stop(self.server)
        self.start()
        self.assertEqual(self.request("GET", "/images" + IMAGE)[2], b"cloud-v1")
        self.assertEqual(self.upstream.requests, [IMAGE])
        second = self.sync(1)
        self.assertEqual((second["version"], second["files"]), (2, 1))
        self.assertEqual(self.request("GET", "/images" + IMAGE)[2], b"cloud-v2")
        self.assertEqual(self.previous(2), b"cloud-v1")
        self.assertEqual(self.sync(2)["version"], 3)
        self.upstream.tree[IMAGE] = 503
        self.assertEqual(self.request("GET", "/images" + IMAGE)[2], b"cloud-v2")
        self.upstream.tree.pop(IMAGE)
        self.assertEqual(self.request("GET", "/images" + IMAGE)[0], 404)
        self.assertEqual(self.sync(3)["files"], 0)
        self.assertEqual(self.previous(3), b"cloud-v2")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", type=Path, required=True)
    parser.add_argument("--client-bin", type=Path)
    parser.add_argument("--image-mib", type=int, default=1,
                        help="Size of a synthetic streamed image in MiB (1–10240)")
    sources.options = parser.parse_args()
    if not 1 <= sources.options.image_mib <= 10240:
        parser.error("Choose an image between 1 and 10240 MiB")
    files.TIMEOUT = max(files.TIMEOUT, 30 + sources.options.image_mib)
    tests = unittest.TestLoader()
    tests.testMethodPrefix = "test_http_"
    unittest.main(argv=[__file__], verbosity=2, testLoader=tests)
