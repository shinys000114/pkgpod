#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Exercise paired pacman refreshes, upstream removal and a disconnected fork."""
import base64
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
import os
import tarfile
import threading
from urllib.parse import urlsplit

import files
import registry
from registry_arch import package


IMAGE = os.getenv("PKGPOD_PACMAN_IMAGE", "archlinux:base")


def encoded(data):
    return base64.b64encode(data).decode()


class ArchMirror(registry.Fixture):
    def setUp(self):
        class Origin(BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass

            def do_GET(self):
                self.server.requests.append(self.path[1:])
                payload = self.server.content.get(self.path[1:])
                if payload is None:
                    return self.send_error(404)
                if isinstance(payload, int):
                    return self.send_error(payload)
                self.send_response(200)
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

        self.origin = ThreadingHTTPServer(("127.0.0.1", 0), Origin)
        self.origin.requests = []
        self.origin.content = {}
        self.addCleanup(self.origin.server_close)
        self.addCleanup(self.origin.shutdown)
        threading.Thread(target=self.origin.serve_forever, daemon=True).start()
        self.upstreams = [f"http://127.0.0.1:{self.origin.server_port}/"]
        super().setUp()
        home = self.root / "gpg"
        home.mkdir(mode=0o700)
        self.gpg = ("gpg", "--homedir", home, "--batch", "--yes", "--pinentry-mode", "loopback",
                    "--passphrase", "")
        self.run_tool(*self.gpg, "--quick-generate-key", "Archive Test <test@example.test>",
                      "rsa2048", "sign", "1d")
        self.key = self.root / "public.asc"
        self.key.write_text(self.run_tool(*self.gpg, "--armor", "--export", "test@example.test"))

    def sign(self, data):
        (self.root / "body").write_bytes(data)
        self.run_tool(*self.gpg, "--detach-sign", "body")
        return (self.root / "body.sig").read_bytes()

    def archive(self, version, native=False):
        name = f"pkgpod-probe-{version}-any.pkg.tar.gz"
        blob = package(version)
        signature = self.sign(blob)
        content = {name: blob, name + ".sig": signature}
        if native:
            # Use real repo-add without --include-sigs to exercise detached
            # package signatures next to the two signed database archives.
            reply = self.run_tool(
                "docker", "run", "--rm", "--network", "none", "--pull=never", IMAGE,
                "sh", "-ec", """
                    cd /tmp
                    echo "$1" | base64 -d >"$2"
                    repo-add sample.db.tar.gz "$2" >&2
                    tar -chf - sample.db sample.files | base64
                """, "sh", encoded(blob), name)
            with tarfile.open(fileobj=io.BytesIO(base64.b64decode(reply))) as tar:
                for file in ("sample.db", "sample.files"):
                    content[file] = tar.extractfile(file).read()
        else:
            self.hosted.distribute("arch", content, name="source-" + version)
            for kind in ("db", "files"):
                status, _, data = self.hosted.request("GET", f"/source-{version}/pkgpod.{kind}")
                self.assertEqual(status, 200)
                content["sample." + kind] = data
        for kind in ("db", "files"):
            path = "sample." + kind
            content[path + ".sig"] = self.sign(content[path])
        return content

    def create(self, archive, mode="mirror"):
        self.origin.content = archive
        source = self.cli("source", "create", "mirror", "--mode", mode, "--format", "arch",
                          "--suite", "sample", "--url", self.upstreams[0], "--public",
                          "--host", urlsplit(self.url).netloc, "--prefix", "mirror",
                          "--key-armor", self.key)
        self.assertEqual(source["version"], 1)
        guide = self.api("repos/mirror/install")
        self.assertTrue(guide["distribution"]["fingerprint"])
        self.assertIn("[sample]", guide["commands"][0])

    def sync(self, content, version, fail=False):
        self.origin.content = content
        return self.cli("source", "sync", "mirror", "--expected-version", str(version),
                        status=6 if fail else 0)

    def assert_archive(self, content):
        for path, expected in content.items():
            status, _, actual = self.request("GET", "/mirror/" + path)
            self.assertEqual(status, 200, path)
            self.assertEqual(actual, expected, path)

    def test_proxy(self):
        self.hosted = registry.Fixture()
        self.addCleanup(self.hosted.doCleanups)
        self.hosted.setUp()
        archive = self.archive("1.0-1")
        name = "pkgpod-probe-1.0-1-any.pkg.tar.gz"
        self.create(archive, "proxy")
        self.assertNotIn(name, self.origin.requests)
        self.assert_archive(archive)
        self.assertEqual(self.origin.requests.count(name), 1)
        self.origin.content = {}
        self.assert_archive(archive)
        self.assertEqual(self.origin.requests.count(name), 1)
        self.cli("repo", "fork", "mirror", "--version", "1", "--to", "cached")

    def test_rotation(self):
        # Keep the producer on a separate store so downloads cannot hit
        # an already staged local package when the origin is incomplete.
        self.hosted = registry.Fixture()
        self.addCleanup(self.hosted.doCleanups)
        self.hosted.setUp()
        old = self.archive("1.0-1")
        new = self.archive("1.1-1")
        self.create(old)
        self.assertEqual(self.sync(old, 1)["version"], 1)
        for broken in [
            {**new, "sample.db.sig": 503},
            {**new, "sample.files.sig": 503},
            {**new, "sample.db.sig": old["sample.db.sig"]},
            {**new, "sample.files": old["sample.files"], "sample.files.sig": old["sample.files.sig"]},
            {**new, "sample.files.sig": None},
            {**new, "pkgpod-probe-1.1-1-any.pkg.tar.gz": b"bad"},
        ]:
            self.assertEqual(self.sync(broken, 1, True)["code"], "upstream")
            self.assert_archive(old)
            self.assertEqual(self.cli("source", "show", "mirror")["version"], 1)
        self.assertEqual(self.sync(new, 1)["version"], 2)
        self.assert_archive(new)
        unsigned = self.archive("1.2-1")
        for path in ("sample.db.sig", "sample.files.sig"):
            del unsigned[path]
        self.assertEqual(self.sync(unsigned, 2)["version"], 3)
        self.assert_archive(unsigned)
        for path in ("sample.db.sig", "sample.files.sig"):
            self.assertEqual(self.request("GET", "/mirror/" + path)[0], 404)
        self.assertFalse(self.api("repos/mirror/distribution")["fingerprint"])
        self.assertEqual(self.sync(unsigned, 3)["version"], 3)
        self.assertEqual(self.sync(old, 3)["version"], 4)
        self.assert_archive(old)

        # Even a signature-only removal is a new public generation.
        removed = {k: v for k, v in old.items() if k not in ("sample.db.sig", "sample.files.sig")}
        self.assertEqual(self.sync(removed, 4)["version"], 5)
        self.assert_archive(removed)
        self.assertEqual(self.request("GET", "/mirror/sample.files.sig")[0], 404)
        self.assertEqual(self.request("GET", "/mirror/sample.db.sig")[0], 404)
        self.assertEqual(self.api("repos/mirror/files?version=1")["files"],
                         self.api("repos/mirror/files?version=5")["files"])

    def test_pacman(self):
        old = self.archive("1.0-1", native=True)
        new = self.archive("1.1-1", native=True)
        self.create(old)
        self.assertEqual(self.sync(new, 1)["version"], 2)
        self.assert_archive(new)
        self.origin.shutdown()
        self.cli("repo", "fork", "mirror", "--version", "1", "--to", "local")
        self.assertCountEqual(self.api("repos/local/files?version=1")["files"],
                              [files.entry(k, v) for k, v in old.items() if ".pkg.tar." in k])
        self.cli("distribution", "publish", "local", "--version", "1", "--format", "arch",
                 "--public", "--prefix", "local", "--host", urlsplit(self.url).netloc)
        log = self.run_tool(
            "docker", "run", "--rm", "--network", "host", "--pull=never", IMAGE,
            "sh", "-ec", """
                pacman --version
                base=$2
                export GNUPGHOME=/tmp/trust
                mkdir -m 700 "$GNUPGHOME"
                echo "$1" | base64 -d | gpg --batch --import
                gpg --list-keys --with-colons | awk -F: '$1=="fpr" {print $10":6:"}' | gpg --import-ownertrust
                gpg --check-trustdb
                for spec in "sample mirror Required 1.1-1" "pkgpod local DatabaseOptional 1.0-1"; do
                    set -- $spec
                    cat >/tmp/config <<EOF
[options]
Architecture = auto
GPGDir = /tmp/trust
SigLevel = Required $3
[$1]
Server = $base/$2
EOF
                    pacman --config /tmp/config -Syy --noconfirm pkgpod-probe
                    pacman --config /tmp/config -Fyy
                    pacman --config /tmp/config -Fl pkgpod-probe | grep usr/share/pkgpod-probe
                    pacman --config /tmp/config -Q pkgpod-probe | grep -F "pkgpod-probe $4"
                    test "$(cat /usr/share/pkgpod-probe)" = hello
                    pacman --config /tmp/config -R --noconfirm pkgpod-probe
                done
            """, "sh", encoded(self.key.read_bytes()), self.url)
        self.assertIn("pkgpod-probe 1.0-1", log)
        print(next(line for line in log.splitlines() if "Pacman v" in line))


if __name__ == "__main__":
    registry.main(ArchMirror)
