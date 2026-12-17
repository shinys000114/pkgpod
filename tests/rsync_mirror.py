#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Run a real read-only rsync daemon on loopback with disposable data."""
import argparse
import hashlib
import os
from pathlib import Path
import secrets
import shutil
import socket
import subprocess
import time
import unittest
from unittest.mock import patch
from urllib.parse import urlsplit

import files


class Mirror(unittest.TestCase):
    def setUp(self):
        self.site = files.Files()
        self.addCleanup(self.site.doCleanups)
        self.site.setUp()
        self.site.stop(self.site.process)
        root = self.site.root
        self.tree = root / "origin"
        self.tree.mkdir()
        stage = root / "stage"
        stage.mkdir()
        policy = root / "policy.toml"
        config = root / "daemon.conf"
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        config.write_text(f"""use chroot = no
lock file = {root}/daemon.lock
[packages]
path = {self.tree}
read only = yes
""")
        self.daemon = subprocess.Popen(["rsync", "--daemon", "--no-detach", "--address=127.0.0.1",
                                        f"--port={port}", f"--config={config}"])
        self.addCleanup(self.stop_origin)
        for _ in range(100):
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=1):
                    break
            except OSError:
                time.sleep(.05)
        self.base = f"rsync://127.0.0.1:{port}/packages/"
        filters = 'exclude=["*.tmp"]' if self._testMethodName == "test_directory" else ""
        policy.write_text(f'[[rsync]]\nurl="{self.base}"\nstaging="{stage}"\nexecutable="{shutil.which("rsync")}"\n{filters}\n')
        self.site.upstreams = [self.base]
        with patch.dict(os.environ, PKGPOD_UPSTREAM_CONFIG=str(policy)):
            self.site.start()

    def stop_origin(self):
        if self.daemon.poll() is None:
            self.daemon.terminate()
            self.daemon.wait(timeout=10)

    def create(self, fmt, *extra):
        return self.site.cli("source", "create", "archive", "--mode", "mirror",
                             "--url", self.base, "--format", fmt, "--host", urlsplit(self.site.url).netloc,
                             "--prefix", "archive", "--public", *extra)

    def test_directory(self):
        (self.tree / "data").mkdir()
        path = self.tree / "data/file"
        path.write_bytes(b"one")
        (self.tree / "hidden.tmp").write_bytes(b"filtered")
        (self.tree / "alias").symlink_to(path)
        self.assertEqual(self.create("files")["files"], 1)
        sync = ("source", "sync", "archive", "--expected-version")
        self.assertEqual(self.site.cli(*sync, "1")["version"], 1)
        path.write_bytes(b"two")
        self.assertEqual(self.site.cli(*sync, "1")["version"], 2)
        self.stop_origin()
        self.site.cli(*sync, "2", status=6)
        self.assertEqual(self.site.request("GET", "/archive/data/file")[2], b"two")
        self.assertEqual(self.site.request("GET", "/api/v1/repos/archive/download?path=data/file&version=1")[2], b"one")

    def test_signed_apt(self):
        home = self.site.root / "gnupg"
        home.mkdir(mode=0o700)
        gpg = ["gpg", "--batch", "--homedir", str(home)]
        subprocess.run([*gpg, "--pinentry-mode", "loopback", "--passphrase", "",
                        "--quick-generate-key", "Origin <origin@example.test>", "rsa2048",
                        "sign", "1d"], check=True, timeout=60)
        key = self.site.root / "pub.asc"
        key.write_bytes(subprocess.check_output([*gpg, "--armor", "--export"]))
        data = secrets.token_bytes(512)
        (self.tree / "pool").mkdir()
        (self.tree / "pool/app.deb").write_bytes(data)
        index = ("Package: app\nVersion: 1\nArchitecture: amd64\nFilename: pool/app.deb\n"
                 f"Size: {len(data)}\nSHA256: {hashlib.sha256(data).hexdigest()}\n\n").encode()
        suite = self.tree / "dists/stable"
        (suite / "main/binary-amd64").mkdir(parents=True)
        (suite / "main/binary-amd64/Packages").write_bytes(index)
        release = ("Suite: stable\nComponents: main\nArchitectures: amd64\nSHA256:\n"
                   f" {hashlib.sha256(index).hexdigest()} {len(index)} main/binary-amd64/Packages\n")
        (suite / "InRelease").write_bytes(subprocess.check_output([*gpg, "--clearsign"], input=release.encode()))
        self.create("deb", "--suite", "stable", "--component", "main", "--architecture", "amd64",
                    "--key", "origin", "--key-armor", key)
        self.assertEqual(self.site.request("GET", "/archive/pool/app.deb")[2], data)
        (suite / "InRelease").write_bytes(b"broken")
        self.site.cli("source", "sync", "archive", "--expected-version", "1", status=6)
        self.assertEqual(self.site.request("GET", "/archive/pool/app.deb")[2], data)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--bin", type=Path, required=True)
    parser.add_argument("--client-bin", type=Path)
    files.options = parser.parse_args()
    unittest.main(argv=[__file__], verbosity=2)
