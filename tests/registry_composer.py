#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Install two Composer ZIPs through p2. Requires composer or local Docker images."""

from hashlib import sha1
from io import BytesIO
import json
import shutil
from urllib.parse import urlsplit
from zipfile import ZipFile, ZIP_DEFLATED

import files
import registry


def package(name, dependencies):
    out = BytesIO()
    with ZipFile(out, "w", ZIP_DEFLATED) as z:
        z.writestr(name + "/composer.json", json.dumps({
            "name": "pkgpod/" + name, "version": "1.2.3", "require": dependencies,
        }))
        z.writestr(name + "/marker", name)
    return out.getvalue()


class Composer(registry.Fixture):
    def test_metadata(self):
        packages = {"common": package("common", {"php": ">=7"}),
                    "sample": package("sample", {"pkgpod/common": "^1.0"})}
        base = self.distribute("composer", {name + ".zip": data for name, data in packages.items()})

        def read(url):
            self.assertTrue(url.startswith(base), url)
            status, _, raw = self.request("GET", urlsplit(url).path)
            self.assertEqual(status, 200, raw[:200])
            return raw

        root = json.loads(read(base + "packages.json"))
        self.assertEqual(root["available-packages"], ["pkgpod/common", "pkgpod/sample"])
        self.assertEqual(root["metadata-url"], base + "p2/%package%.json")
        for name, data in packages.items():
            key = "pkgpod/" + name
            path = root["metadata-url"].replace("%package%", key)
            item, = json.loads(read(path))["packages"][key]
            self.assertEqual(item["version_normalized"], "1.2.3.0")
            if name == "sample":
                self.assertEqual(item["require"], {"pkgpod/common": "^1.0"})
            archive = base + "files/" + key + "/1.2.3.zip"
            self.assertEqual(item["dist"], {"type": "zip", "url": archive, "shasum": sha1(data).hexdigest()})
            self.assertEqual(read(archive), data)
            self.assertEqual(json.loads(read(base + "p2/" + key + "~dev.json"))["packages"][key], [])
        if hasattr(self, "proxy_origin"):
            self.proxy_origin.stop(self.proxy_origin.process)
            self.assertEqual(read(base + "files/pkgpod/common/1.2.3.zip"), packages["common"])

    def test_p2(self):
        url = self.distribute("composer", {
            "one.zip": package("common", {"php": ">=7"}),
            "two.zip": package("sample", {"pkgpod/common": "^1.0"}),
        })
        config = json.dumps({
            "repositories": [{"type": "composer", "url": url}, {"packagist.org": False}],
            "require": {"pkgpod/sample": "^1.2"},
            "config": {"secure-http": False, "allow-plugins": False},
        })
        command = ["composer", "install", "--no-interaction", "--no-progress",
                   "--prefer-dist", "--no-plugins", "--no-scripts"]
        if shutil.which("composer"):
            (self.root / "composer.json").write_text(config)
            self.run_tool(*command, env={"COMPOSER_NO_AUDIT": "1"})
            for name in ("common", "sample"):
                self.assertEqual((self.root / "vendor/pkgpod" / name / "marker").read_text(), name)
        elif hasattr(self, "proxy_origin"):
            self.fail("A proxy installation requires the local composer executable")
        else:
            # Reopen this temporary catalog on the same port in the isolated
            # network namespace shared only with the disposable Composer client.
            self.stop(self.process)
            server = self.run_tool(
                "docker", "run", "-d", "--pull=never", "--network=none",
                "-v", f"{files.options.bin}:/pkgpod:ro", "-v", f"{self.root}/data:/data",
                "debian:trixie-slim", "/pkgpod", "serve", "--dev", "--data-dir", "/data",
                "--listen", f"127.0.0.1:{self.port}",
            ).strip()
            self.addCleanup(self.run_tool, "docker", "rm", "-f", server)
            markers = self.run_tool(
                "docker", "run", "--rm", "--pull=never", "--network=container:" + server,
                "--entrypoint", "sh", "-e", "COMPOSER_NO_AUDIT=1", "composer:2", "-ec",
                'cd /tmp; echo "$1" > composer.json; shift; "$@" >&2; '
                'cat vendor/pkgpod/common/marker vendor/pkgpod/sample/marker',
                "local-test", config, *command,
            )
            self.assertEqual(markers, "commonsample")


if __name__ == "__main__":
    registry.main(Composer)
