#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Exercise filtered Conan 2 searches and revision reads on a loopback remote."""

import argparse
import json
import unittest
from urllib.parse import urlsplit

import feeds
import files


class ConanProxy(feeds.FeedFixture):
    mount = "remote/"

    def document(self, path):
        status, headers, body = self.request("GET", "/packages/" + path)
        self.assertEqual(status, 200, (path, body))
        self.assertEqual(headers.get_content_type(), "application/json")
        return json.loads(body)

    def test_revisions(self):
        root = self.upstreams[0]
        result = self.cli("source", "create", "up", "--url", root, "--mode", "proxy",
                          "--format", "conan", "--host", urlsplit(self.url).netloc,
                          "--prefix", "packages", "--public")
        self.assertEqual(result["files"], 0)
        self.assertFalse(self.hits)
        self.feed["remote/v1/ping"] = b"{}"
        status, headers, _ = self.request("GET", "/packages/v1/ping")
        self.assertEqual(status, 200)
        self.assertEqual(headers.get("x-conan-server-capabilities"), "revisions")

        rrev, pid, prev = "a" * 32, "b" * 40, "c" * 32
        base = "v2/conans/demo/1.0/_/_"
        recipe = base + "/revisions/" + rrev
        package = recipe + "/packages/" + pid
        binary = package + "/revisions/" + prev
        search = "v2/conans/search?"
        first = search + "q=demo%2F*&ignorecase=True"
        second = search + "q=next%2F*&ignorecase=True"
        docs = {
            first: {"results": ["demo/1.0"]},
            second: {"results": ["next/1.0"]},
            base + "/latest": {"revision": rrev},
            base + "/revisions": {"revisions": [{"revision": rrev}]},
            recipe + "/files": {"files": {"conanfile.py": {}, "conanmanifest.txt": {},
                                          "metadata/sign/signature": {}}},
            recipe + "/search?list_only=True": {pid: {}},
            recipe + "/search?list_only=False": {pid: {"settings": {"os": "Linux"}}},
            package + "/revisions/latest": {"revision": prev},
            package + "/revisions": {"revisions": [{"revision": prev}]},
            binary + "/files": {"files": {"conaninfo.txt": {}, "conanmanifest.txt": {},
                                          "conan_package.tgz": {}}},
        }
        for path, doc in docs.items():
            self.feed["remote/" + path] = json.dumps(doc).encode()
            for _ in range(2):
                self.assertEqual(self.document(path), doc)
            self.assertEqual(self.hits["remote/" + path], 1)
        repeated = search + "ignorecase=True&q=demo%2F%2A"
        self.assertEqual(self.document(repeated), docs[first])
        self.assertEqual(self.hits["remote/" + first], 1)

        signature = recipe + "/files/metadata/sign/signature"
        self.feed["remote/" + signature] = b"signature"
        self.assertEqual(self.request("GET", "/packages/" + signature)[2], b"signature")
        archive = binary + "/files/conan_package.tgz"
        self.feed["remote/" + archive] = b"old package"
        status, _, data = self.request("GET", "/packages/" + archive)
        self.assertEqual((status, data), (200, b"old package"))
        snapshot = self.cli("source", "sync", "up", "--expected-version", "1")
        self.assertEqual((snapshot["version"], snapshot["files"]), (2, len(docs) + 3))
        listing = {"results": ["demo/1.0", "demo/1.1"]}
        self.feed["remote/" + first] = json.dumps(listing).encode()
        self.assertEqual(self.document(repeated), listing)
        self.assertEqual(self.document(second), docs[second])
        self.feed["remote/" + archive] = b"changed"
        status, _, data = self.request("GET", "/packages/" + archive, headers={"Range": "bytes=4-"})
        self.assertEqual((status, data), (206, b"package"))
        self.assertEqual(self.hits["remote/" + archive], 1)
        self.feed["remote/" + signature] = b"updated"
        self.assertEqual(self.request("GET", "/packages/" + signature)[2], b"updated")
        latest = base + "/latest"
        update = {"revision": "d" * 32}
        self.feed["remote/" + latest] = json.dumps(update).encode()
        self.assertEqual(self.document(latest), update)
        self.assertEqual(self.hits["remote/" + latest], 2)
        changed = self.cli("source", "sync", "up", "--expected-version", "2")
        self.assertEqual(changed["version"], 3)
        for version, expected in [(2, docs[latest]), (3, update)]:
            path = f"/api/v1/repos/up/download?version={version}&path={latest}"
            self.assertEqual(json.loads(self.request("GET", path)[2]), expected)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--bin", required=True)
    parser.add_argument("--client-bin")
    files.options = parser.parse_args()
    unittest.main(argv=[__file__])
