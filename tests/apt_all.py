#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""01-2: mirror and fork signed, overlapping Architecture: all indexes on loopback.

Needs GnuPG, dpkg-deb and apt-get. Both signing keys are temporary.
"""
import argparse
from hashlib import sha256
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
import subprocess
import threading
import unittest
from urllib.parse import urlsplit

import apt
import files


class AptAll(apt.Apt):
    def setUp(self):
        content, requests = {}, []
        self.content, self.requests = content, requests

        class Origin(BaseHTTPRequestHandler):
            def do_GET(self):
                path = self.path.removeprefix("/")
                requests.append(path)
                if path not in content:
                    self.send_error(404)
                    return
                data = content[path]
                self.send_response(200)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def log_message(self, *args):
                pass

        server = HTTPServer(("127.0.0.1", 0), Origin)
        self.addCleanup(server.server_close)
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        self.addCleanup(worker.join, 5)
        self.addCleanup(server.shutdown)
        self.upstreams = [f"http://127.0.0.1:{server.server_port}/"]
        super().setUp()
        self.native = subprocess.check_output(["dpkg", "--print-architecture"], text=True).strip()
        home = self.root / "gnupg"
        home.mkdir(mode=0o700)
        self.gpg = ["gpg", "--batch", "--homedir", str(home)]
        subprocess.run([*self.gpg, "--pinentry-mode", "loopback", "--passphrase", "",
                        "--quick-generate-key", "Origin <origin@example.test>", "rsa2048",
                        "sign", "1d"], check=True, timeout=60)
        self.armor = subprocess.check_output([*self.gpg, "--armor", "--export"], text=True)

    def exercise(self, case, layout, selected):
        self.content.clear()
        self.requests.clear()
        records, expected = {}, {}
        for arch in sorted(set().union(*layout.values())):
            name = f"pkgpod-{case}-{arch}"
            filename = f"{name}_1.0-1_{arch}.deb"
            path = "pool/main/" + filename
            data = apt.package(self.root, name, arch, case)
            self.content[path] = expected[filename] = data
            records[arch] = (f"Package: {name}\nVersion: 1.0-1\nArchitecture: {arch}\n"
                             f"Filename: {path}\nSize: {len(data)}\nSHA256: {sha256(data).hexdigest()}\n\n")
        release = ("Suite: stable\nComponents: main\nArchitectures: " + " ".join(layout) + "\nSHA256:\n")
        for index, arches in layout.items():
            path = f"main/binary-{index}/Packages"
            raw = "".join(records[a] for a in arches).encode()
            self.content["dists/stable/" + path] = raw
            release += f" {sha256(raw).hexdigest()} {len(raw)} {path}\n"
        self.content["dists/stable/InRelease"] = subprocess.check_output(
            [*self.gpg, "--clearsign"], input=release.encode(), timeout=30)

        config = dict(version=0, format="deb", suite="stable", components=["main"],
                      architectures=selected, key="origin", host=urlsplit(self.url).netloc,
                      prefix=case, host_key=False, repo_key=True, central_key=False)
        self.api("sources", dict(name=case, mode="mirror", url=self.upstreams[0],
                                 interval=0, key_armor=self.armor, config=config))
        paths = [files.entry("pool/main/" + k, v) for k, v in expected.items()]
        self.assertCountEqual([p for p in self.requests if p.endswith(".deb")],
                              [e["path"] for e in paths])
        self.assertCountEqual(self.api(f"repos/{case}/files?version=1")["files"], paths)
        mirror = self.api(f"repos/{case}/distribution")
        self.assertEqual(self.public(f"/{case}/dists/stable/InRelease"),
                         self.content["dists/stable/InRelease"])

        # Nothing can be fetched from the origin after import.
        self.content.clear()
        self.requests.clear()
        fork = "fork-" + case
        self.api(f"repos/{case}/fork", {"name": fork, "version": 1})
        self.assertCountEqual(self.api(f"repos/{fork}/files?version=1")["files"], paths)
        signed = self.api(f"repos/{fork}/distribution", dict(
            config, version=1, key="fork", prefix=fork, architectures=[self.native, "all"]))
        indexes = [self.public(f"/{fork}/dists/stable/main/binary-{a}/Packages")
                   for a in ["all", self.native]]
        self.assertEqual(indexes[0].count(b"Architecture: all\n"), 1)
        self.assertNotIn(b"Architecture: all\n", indexes[1])
        self.shared_key = self.public(f"/{fork}/key.asc")
        self.assertNotEqual(signed["fingerprint"], mirror["fingerprint"])
        self.assertCountEqual([line.removeprefix("Filename: ") for raw in indexes
                               for line in raw.decode().splitlines() if line.startswith("Filename: ")],
                              [entry["path"] for entry in paths])
        self.check_clients(case, {fork: "repo"}, {fork: signed}, {fork: expected})
        self.assertEqual(self.requests, [])

    def test_binary_all(self):
        self.api("keys", {"id": "fork", "uid": "Fork <fork@example.test>"})
        arch = self.native
        other = "arm64" if arch == "amd64" else "amd64"
        for case, layout, selected in [
            ("only", {"all": ["all"]}, ["all"]),
            ("dedicated", {arch: [arch], "all": ["all"]}, [arch]),
            ("mixed", {arch: [arch, "all"]}, [arch]),
            ("duplicate", {arch: [arch, "all"], "all": ["all"]}, [arch, "all"]),
            ("multiple", {arch: [arch, "all"], other: ["all"]}, [arch, other]),
        ]:
            with self.subTest(case=case):
                self.exercise(case, layout, selected)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", type=Path, required=True)
    files.options, remaining = parser.parse_known_args()
    files.options.bin = files.options.bin.resolve(strict=True)
    loader = unittest.TestLoader()
    loader.testMethodPrefix = "test_binary_all"
    unittest.main(argv=[__file__, *remaining], verbosity=2, testLoader=loader)
