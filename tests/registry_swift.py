#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Check Swift Registry v1 on loopback. --require-swift also requires the native toolchain."""
from base64 import b64encode
from hashlib import sha256
from io import BytesIO
import json
from shutil import which
import sys
from urllib.parse import urlsplit
from zipfile import ZipFile, ZIP_DEFLATED

import registry


MANIFEST = b"""// swift-tools-version:5.9
import PackageDescription
let package = Package(name: "Hello", products: [
    .library(name: "Hello", targets: ["Hello"])
], targets: [.target(name: "Hello")])
"""
ALTERNATE = MANIFEST.replace(b"5.9", b"5.7")
SOURCE = 'public let hello = "pkgpod"\n'
CONSUMER = """// swift-tools-version:5.9
import PackageDescription
let package = Package(
    name: "Consumer",
    dependencies: [.package(id: "acme.hello", exact: "1.2.3")],
    targets: [
        .executableTarget(name: "Consumer", dependencies: [
            .product(name: "Hello", package: "acme.hello")
        ])
    ]
)
"""


class Swift(registry.Fixture):
    def install(self, base, checksum):
        # Keep the consumer separate from the publisher and the downloaded
        # checksum fixture. Its only dependency is an exact registry identity.
        work = self.root / "consumer"
        main = work / "Sources" / "Consumer"
        main.mkdir(parents=True)
        (work / "Package.swift").write_text(CONSUMER)
        (main / "main.swift").write_text("import Hello\nprint(hello)\n")
        env = {
            "XDG_CACHE_HOME": str(self.root / "cache"),
            "XDG_CONFIG_HOME": str(self.root / "config"),
            "SWIFTPM_MODULECACHE_OVERRIDE": str(self.root / "modules"),
            "CLANG_MODULE_CACHE_PATH": str(self.root / "clang-cache"),
            "TMPDIR": str(self.root),
        }
        paths = ["--cache-path", self.root / "swift-cache",
                 "--config-path", self.root / "swift-config",
                 "--security-path", self.root / "swift-security"]

        def swift(*args):
            return self.run_tool("swift", *args, cwd=work, env=env)

        swift("package-registry", "set", *paths, "--scope", "acme",
              "--allow-insecure-http", base.rstrip("/"))
        swift("package", *paths, "resolve")
        resolved = json.loads((work / "Package.resolved").read_text())
        pin, = resolved["pins"]
        self.assertEqual((pin["identity"], pin["kind"], pin["state"]["version"]),
                         ("acme.hello", "registry", "1.2.3"))
        swift("build", *paths, "--jobs", "2")
        self.assertEqual(swift("run", *paths, "--skip-build", "Consumer").strip(), "pkgpod")
        # SwiftPM records the checksum it accepted for the registry artifact.
        fingerprints = list((self.root / "swift-security").rglob("*.json"))
        self.assertTrue(any(checksum in path.read_text() for path in fingerprints),
                        "SwiftPM did not record the downloaded source archive checksum")

    def read(self, path, kind, media, method="GET"):
        accept = "application/vnd.swift.registry.v1+" + kind
        status, headers, body = self.request(method, path, headers={"Accept": accept})
        self.assertEqual(status, 200, path)
        self.assertEqual(headers.get("Content-Version"), "1")
        self.assertEqual(headers.get_content_type(), media)
        return headers, body

    def test_registry_protocol(self):
        raw = BytesIO()
        with ZipFile(raw, "w", compression=ZIP_DEFLATED) as out:
            out.writestr("Hello/Package.swift", MANIFEST)
            out.writestr("Hello/Package@swift-5.7.swift", ALTERNATE)
            out.writestr("Hello/Sources/Hello/Hello.swift", SOURCE)
        archive = raw.getvalue()
        checksum = sha256(archive)
        base = self.distribute("swift", {"Acme/Hello/1.2.3.zip": archive})
        url = base + "acme/hello"
        path = urlsplit(url).path
        _, raw = self.read(path, "json", "application/json")
        self.assertEqual(json.loads(raw)["releases"]["1.2.3"]["url"], url + "/1.2.3")

        release = path + "/1.2.3"
        _, raw = self.read(release, "json", "application/json")
        metadata = json.loads(raw)
        self.assertEqual(metadata["id"], "acme.hello")
        self.assertEqual(metadata["version"], "1.2.3")
        self.assertEqual(metadata["resources"], [{
            "name": "source-archive", "type": "application/zip",
            "size": len(archive), "checksum": checksum.hexdigest(),
        }])
        _, raw = self.read(release + ".json", "json", "application/json")
        self.assertEqual(json.loads(raw), metadata)
        _, raw = self.read(release + "/Package.swift", "swift", "text/x-swift")
        self.assertEqual(raw, MANIFEST)
        _, raw = self.read(release + "/Package@swift-5.7.swift", "swift", "text/x-swift")
        self.assertEqual(raw, ALTERNATE)
        _, raw = self.read(release + "/Package.swift?swift-version=5.7", "swift", "text/x-swift")
        self.assertEqual(raw, ALTERNATE)
        _, raw = self.read(release + "/Package.swift?swift-version=5.8", "swift", "text/x-swift")
        self.assertEqual(raw, MANIFEST)

        for method in ("HEAD", "GET"):
            headers, raw = self.read(release + ".zip", "zip", "application/zip", method)
            self.assertEqual(int(headers["Content-Length"]), len(archive))
            self.assertEqual(headers["Digest"], "sha-256=" + b64encode(checksum.digest()).decode())
            self.assertEqual(raw, archive if method == "GET" else b"")
        if which("swift"):
            downloaded = self.root / "hello-1.2.3.zip"
            downloaded.write_bytes(raw)
            calculated = self.run_tool("swift", "package", "compute-checksum", str(downloaded))
            self.assertEqual(calculated.strip(), checksum.hexdigest())
            self.install(base, checksum.hexdigest())


if __name__ == "__main__":
    if "--require-swift" in sys.argv:
        sys.argv.remove("--require-swift")
        if not which("swift"):
            raise SystemExit("--require-swift needs SwiftPM with package-registry support")
    registry.main(Swift)
