#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Consume the hosted pub v2 metadata and archive using an isolated Dart cache."""
import hashlib
import io
import json
import os
import subprocess
import shutil
import tarfile

import registry


def archive(version):
    spec = f"""name: podsample
version: {version}
description: Hosted test package
environment:
  sdk: '>=3.0.0 <4.0.0'
"""
    buffer = io.BytesIO()
    with tarfile.open(mode="w:gz", fileobj=buffer) as tar:
        for path, text in [("./pubspec.yaml", spec), ("lib/podsample.dart", "const answer = 42;\n")]:
            raw = text.encode()
            entry = tarfile.TarInfo(path)
            entry.size = len(raw)
            tar.addfile(entry, io.BytesIO(raw))
    return buffer.getvalue()


class Dart(registry.Fixture):
    def test_retractions(self):
        files = {"a.tar.gz": archive("2.0.0"), "b.tar.gz": archive("1.0.0-dev.1")}
        withdrawn = [{"name": "podsample", "version": "2.0.0"}]
        for repo, expected in [("preview", "1.0.0-dev.1"), ("retired", None), ("active", "2.0.0")]:
            if repo == "retired":
                withdrawn.append({"name": "podsample", "version": "1.0.0-dev.1"})
            elif repo == "active":
                withdrawn.clear()
            files["pkgpod-yanks.json"] = json.dumps(withdrawn).encode()
            base = self.distribute("pub", files, name=repo)
            route = f"/{repo}/api/packages/podsample"
            status, _, raw = self.request("GET", route)
            self.assertEqual(status, 200)
            result = json.loads(raw)
            self.assertEqual((result["latest"] or {}).get("version"), expected)
            self.assertEqual(sum(item["retracted"] for item in result["versions"]), len(withdrawn))
            for doc in result["versions"]:
                self.assertEqual(json.loads(self.request("GET", route + "/versions/" + doc["version"])[2]), doc)
            if not shutil.which("dart"):
                continue
            consumer = self.root / repo
            consumer.mkdir()
            (consumer / "pubspec.yaml").write_text(
                "name: consumer\nenvironment:\n  sdk: '>=3.0.0 <4.0.0'\ndependencies:\n  podsample: any\n")
            env = dict(os.environ, HOME=str(consumer), PUB_HOSTED_URL=base, PUB_CACHE=str(consumer / "cache"),
                       DART_SUPPRESS_ANALYTICS="true", CI="true", NO_PROXY="127.0.0.1,localhost")
            proc = subprocess.run(["dart", "pub", "get", "--no-precompile"], env=env, cwd=consumer,
                                  capture_output=True, text=True, timeout=45)
            if expected:
                self.assertEqual(proc.returncode, 0, proc.stderr)
                self.assertIn(expected, (consumer / "pubspec.lock").read_text())
            else:
                self.assertNotEqual(proc.returncode, 0)
                self.assertIn("version solving failed", proc.stderr)

    def test_hosted_pub(self):
        stable = archive("1.0.0+3")
        base = self.distribute("pub", {"a.tar.gz": stable, "b.tar.gz": archive("2.0.0-dev.1")})

        def get(route):
            status, _, body = self.request("GET", "/pub/" + route)
            self.assertEqual(status, 200)
            return body

        listing = json.loads(get("api/packages/podsample"))
        latest = listing["latest"]
        self.assertEqual(latest["version"], "1.0.0+3")
        self.assertEqual(latest, json.loads(get("api/packages/podsample/versions/1.0.0+3")))
        self.assertEqual(latest["pubspec"]["environment"]["sdk"], ">=3.0.0 <4.0.0")
        self.assertEqual(latest["archive_sha256"], hashlib.sha256(stable).hexdigest())
        self.assertEqual(len(listing["versions"]), 2)
        self.assertTrue(latest["archive_url"].startswith(base))
        self.assertEqual(get(latest["archive_url"][len(base):]), stable)

        if shutil.which("dart"):
            env = {"PUB_HOSTED_URL": base, "PUB_CACHE": str(self.root / "pub-cache"),
                   "DART_SUPPRESS_ANALYTICS": "true", "CI": "true"}
            (self.root / "pubspec.yaml").write_text("""name: consumer
environment:
  sdk: '>=3.0.0 <4.0.0'
dependencies:
  podsample: ^1.0.0
""")
            self.run_tool("dart", "pub", "get", "--no-precompile", env=env)
            self.assertIn("1.0.0+3", (self.root / "pubspec.lock").read_text())
            (self.root / "main.dart").write_text(
                "import 'package:podsample/podsample.dart';\nvoid main() => print(answer);\n"
            )
            self.assertEqual(self.run_tool("dart", "main.dart", env=env).strip(), "42")


if __name__ == "__main__":
    registry.main(Dart)
