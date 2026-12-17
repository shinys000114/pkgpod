#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Install a real Ansible collection and its dependency from one local Galaxy server."""

import hashlib
import io
import json
import tarfile
from urllib.parse import urlsplit

import registry


class Galaxy(registry.Fixture):
    def test_navigation(self):
        archives = {}
        for name, version in [("first", "1.0.0"), ("last", "1.0.0"), ("last", "2.0.0")]:
            data = io.BytesIO()
            manifest = json.dumps({"collection_info": {"namespace": "example",
                                  "name": name, "version": version}}).encode()
            with tarfile.open(fileobj=data, mode="w:gz") as tar:
                info = tarfile.TarInfo("MANIFEST.json")
                info.size = len(manifest)
                tar.addfile(info, io.BytesIO(manifest))
            archives[f"{name}-{version}.tar.gz"] = data.getvalue()
        base = self.distribute("galaxy", archives)

        def read(url):
            self.assertTrue(url.startswith(base))
            parsed = urlsplit(url)
            status, _, data = self.request("GET", parsed.path + ("?" + parsed.query if parsed.query else ""))
            self.assertEqual(status, 200, data[:100])
            return json.loads(data)

        api = read(base)["available_versions"]["v3"]
        self.assertEqual(read(base + "api/")["available_versions"]["v3"], "v3/")
        route = read(base + api)["collections"]
        self.assertEqual(route, base + "api/v3/collections/")
        first = read(route + "?limit=1&namespace=example")
        self.assertEqual(first["meta"]["count"], 2)
        self.assertIsNone(first["links"]["previous"])
        last = read(first["links"]["next"])
        self.assertIsNone(last["links"]["next"])
        self.assertEqual(last["data"][0]["name"], "last")
        self.assertEqual(read(last["links"]["previous"]), first)
        item = read(route + "?name=last")["data"]
        self.assertEqual(len(item), 1)
        versions = read(item[0]["versions_url"] + "?page=2&page_size=1")
        self.assertEqual(versions["data"][0]["version"], "1.0.0")
        self.assertEqual(read(item[0]["href"]), item[0])
        latest = read(item[0]["highest_version"]["href"])
        self.assertEqual(latest["collection"]["href"], item[0]["href"])
        self.assertEqual(latest["download_url"], base + "download/example-last-2.0.0.tar.gz")
        expected = archives["last-2.0.0.tar.gz"]
        self.assertEqual(latest["artifact"]["sha256"], hashlib.sha256(expected).hexdigest())
        self.assertEqual(self.request("GET", urlsplit(latest["download_url"]).path)[2], expected)
        self.assertEqual(read(route + "?namespace=other")["meta"]["count"], 0)
        self.assertEqual(self.request("GET", urlsplit(route).path + "?limit=0")[0], 400)

    def test_collections(self):
        archives = {}
        for name in ("common", "sample"):
            source = self.root / name
            source.mkdir()
            metadata = (
                f"namespace: pkgpod\nname: {name}\nversion: 1.2.3\n"
                "readme: README.md\nauthors: ['Test Author']\nlicense: ['MIT']\n"
            )
            if name == "sample":
                metadata += "dependencies:\n  pkgpod.common: '>=1.0.0'\n"
            (source / "galaxy.yml").write_text(metadata)
            (source / "README.md").write_text(name)
            self.run_tool("ansible-galaxy", "collection", "build", source, "--output-path", self.root)
            filename = f"pkgpod-{name}-1.2.3.tar.gz"
            archives["artifacts/" + filename] = (self.root / filename).read_bytes()
        url = self.distribute("galaxy", archives)
        settings = self.root / "ansible.cfg"
        settings.write_text(f"[galaxy]\nserver_list = local\n[galaxy_server.local]\nurl = {url}\n")
        target = self.root / "collections"
        self.run_tool("ansible-galaxy", "collection", "install", "pkgpod.sample:1.2.3",
                      "--no-cache", "-p", target, env={"ANSIBLE_CONFIG": str(settings)})
        for name in ("common", "sample"):
            installed = target / "ansible_collections" / "pkgpod" / name / "README.md"
            self.assertEqual(installed.read_text(), name)


if __name__ == "__main__":
    registry.main(Galaxy)
