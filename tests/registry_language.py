#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Small native-shaped fixtures with two local pkgpod processes and no SDK."""
from base64 import b64encode
import gzip
import hashlib
import io
import json
import tarfile
import zipfile

import registry
import registry_dart


class Language(registry.Fixture):
    def get(self, path):
        status, _, value = self.request("GET", path)
        self.assertEqual(status, 200, value[:100])
        return value

    def test_pub_links(self):
        raw = registry_dart.archive("1.0.0+3")
        base = self.distribute("pub", {"fixture.tar.gz": raw})
        listing = json.loads(self.get("/pub/api/packages/podsample"))
        one = json.loads(self.get("/pub/api/packages/podsample/versions/1.0.0+3"))
        self.assertEqual(listing["versions"], [one])
        self.assertEqual(listing["latest"], one)
        route = "api/archives/podsample-1.0.0+3.tar.gz"
        self.assertEqual(one["archive_url"], base + route)
        self.assertEqual(self.get("/pub/" + route), raw)

    def test_nuget_service_and_registration(self):
        xml = b"""<package><metadata><id>Pod.App</id><version>1.2</version>
            <dependencies><dependency id="Pod.Dep" version="1.0"/></dependencies>
            </metadata></package>"""
        stream = io.BytesIO()
        with zipfile.ZipFile(stream, "w", zipfile.ZIP_DEFLATED) as package:
            package.writestr("Pod.App.nuspec", xml)
        raw = stream.getvalue()
        base = self.distribute("nuget", {"fixture.nupkg": raw})
        service = json.loads(self.get("/nuget/index.json"))
        resources = {base + "registration/", base + "v3-flatcontainer/"}
        if not hasattr(self, "proxy_origin"):
            resources.add(base + "query")
        self.assertEqual({r["@id"] for r in service["resources"]}, resources)
        flat = "v3-flatcontainer/pod.app/"
        self.assertEqual(json.loads(self.get("/nuget/" + flat + "index.json"))["versions"], ["1.2.0"])
        reg = "registration/pod.app/"
        index = json.loads(self.get("/nuget/" + reg + "index.json"))
        page, = index["items"]
        self.assertEqual(page["@id"], base + reg + "index.json#page/1.2.0/1.2.0")
        item, = page["items"]
        self.assertEqual(item, json.loads(self.get("/nuget/" + reg + "1.2.0.json")))
        path = flat + "1.2.0/pod.app.1.2.0.nupkg"
        self.assertEqual(item["packageContent"], base + path)
        self.assertEqual(item["catalogEntry"]["packageContent"], base + path)
        dep = item["catalogEntry"]["dependencyGroups"][0]["dependencies"][0]
        self.assertEqual(dep["registration"], base + "registration/pod.dep/index.json")
        self.assertEqual(self.get("/nuget/" + flat + "1.2.0/pod.app.nuspec"), xml)
        self.assertEqual(self.get("/nuget/" + path + ".sha512"), b64encode(hashlib.sha512(raw).digest()))
        self.assertEqual(self.get("/nuget/" + path), raw)
        if hasattr(self, "proxy_origin"):
            self.proxy_origin.stop(self.proxy_origin.process)
            self.assertEqual(self.get("/nuget/" + path), raw)

    def test_gems_compact_and_marshal(self):
        meta = b"name: sample\nversion:\n  version: 1.0.0\nplatform: ruby\n"
        stream = io.BytesIO()
        with tarfile.open(fileobj=stream, mode="w") as package:
            for name, plain in [("metadata.gz", meta), ("data.tar.gz", bytes(1024))]:
                data = gzip.compress(plain)
                item = tarfile.TarInfo(name)
                item.size = len(data)
                package.addfile(item, io.BytesIO(data))
        raw = stream.getvalue()
        self.distribute("gems", {"sample-1.0.0.gem": raw})
        self.assertIn(b"sample", self.get("/gems/names"))
        self.assertIn(b"sample 1.0.0", self.get("/gems/versions"))
        self.assertIn(hashlib.sha256(raw).hexdigest().encode(), self.get("/gems/info/sample"))
        for file in ("specs.4.8.gz", "prerelease_specs.4.8.gz", "latest_specs.4.8.gz"):
            self.assertTrue(gzip.decompress(self.get("/gems/" + file)))
        self.assertTrue(self.get("/gems/quick/Marshal.4.8/sample-1.0.0.gemspec.rz"))
        self.assertEqual(self.get("/gems/gems/sample-1.0.0.gem"), raw)


if __name__ == "__main__":
    registry.main(Language)
