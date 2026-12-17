#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""02-6 and 03-6. Temporary storage faults are distinct from empty listings."""
from contextlib import closing, contextmanager
from hashlib import md5, sha256
from io import BytesIO
import json
import sqlite3
import tarfile
from urllib.parse import urlsplit
from zipfile import ZipFile

import oci
import registry


def zipped(path, data):
    buf = BytesIO()
    with ZipFile(buf, "w") as archive:
        archive.writestr(path, data)
    return buf.getvalue()


def packed(path, data):
    buf = BytesIO()
    with tarfile.open(mode="w:gz", fileobj=buf) as archive:
        info = tarfile.TarInfo(path)
        info.size = len(data)
        archive.addfile(info, BytesIO(data))
    return buf.getvalue()


class Listings(registry.Fixture):
    v2 = oci.Registry.v2
    put_blob = oci.Registry.put_blob
    put_manifest = oci.Registry.put_manifest

    def response(self, path, expected=200):
        status, _, body = self.request("GET", path)
        self.assertEqual(status, expected, (path, body[:300]))
        return json.loads(body)

    @contextmanager
    def absent(self, digest):
        obj = self.root / "data" / "objects" / digest[:2] / digest
        saved = self.root / "offline"
        obj.rename(saved)
        try:
            yield obj
        finally:
            saved.replace(obj)

    def error_on_read(self, route, path=None, empty=None):
        db_path = self.root / "data" / "catalog.sqlite"
        path = path or urlsplit(route).path
        with closing(sqlite3.connect(db_path)) as db:
            digest, size = db.execute(
                "SELECT f.sha256, f.size FROM release_files f JOIN releases d ON d.id=f.release "
                "WHERE d.active AND f.path=?", (path.lstrip("/"),)).fetchone()
        status, _, baseline = self.request("GET", route)
        self.assertEqual(status, 200)
        with self.absent(digest):
            error = self.response(route, 500)
            self.assertEqual(error["code"], "internal")
        if empty is not None:
            with self.absent(digest) as obj:
                # A file restored with the right length but the wrong contents
                # must never be served as an apparently valid empty page.
                self.assertGreaterEqual(size, len(empty))
                obj.write_bytes(empty.ljust(size))
                self.assertEqual(self.response(route, 500)["code"], "internal")
        status, _, restored = self.request("GET", route)
        self.assertEqual((status, restored), (200, baseline))

    def test_oci_catalog_and_tags(self):
        self.auth = {}
        self.api("repos", {"name": "images"})
        self.assertEqual(self.response("/v2/_catalog"), {"repositories": []})
        self.put_blob(b"{}")
        tags = oci.ROOT + "/tags/list"
        self.assertEqual(self.response(tags)["tags"], [])
        self.put_manifest("latest", {"schemaVersion": 2, "mediaType": oci.MANIFEST,
                                    "config": oci.descriptor(oci.CONFIG, b"{}"), "layers": []})
        self.assertEqual(self.response(tags)["tags"], ["latest"])
        self.assertEqual(self.response("/v2/_catalog")["repositories"], [oci.IMAGE])
        # Make just the disposable snapshot table temporarily unavailable.
        with closing(sqlite3.connect(self.root / "data" / "catalog.sqlite", isolation_level=None)) as db:
            # Keep working_entries bound to the missing table. Modern SQLite
            # would rewrite the view to follow the rename and keep it readable.
            db.execute("PRAGMA legacy_alter_table = ON")
            db.execute("ALTER TABLE entries RENAME TO unavailable_entries")
            try:
                for route in ["/v2/_catalog", tags]:
                    self.assertEqual(self.response(route, 500)["errors"][0]["code"], "UNKNOWN")
            finally:
                db.execute("ALTER TABLE unavailable_entries RENAME TO entries")
        self.assertEqual(self.response(tags)["tags"], ["latest"])
        self.assertEqual(self.response("/v2/_catalog")["repositories"], [oci.IMAGE])

    def test_oci_referrers(self):
        self.auth = {}
        self.api("repos", {"name": "images"})
        self.put_blob(b"{}")
        manifest = {"schemaVersion": 2, "mediaType": oci.MANIFEST,
                    "config": oci.descriptor(oci.CONFIG, b"{}"), "layers": []}
        subject = self.put_manifest("latest", manifest)
        route = oci.ROOT + "/referrers/" + oci.digest(subject)
        self.assertEqual(self.response(route)["manifests"], [])
        linked = self.put_manifest("linked", dict(manifest, subject=oci.descriptor(oci.MANIFEST, subject)))
        self.assertEqual(self.response(route)["manifests"][0]["digest"], oci.digest(linked))
        with self.absent(sha256(linked).hexdigest()):
            self.assertEqual(self.response(route, 500)["errors"][0]["code"], "UNKNOWN")
        self.assertEqual(len(self.response(route)["manifests"]), 1)

    def test_swift_releases(self):
        package = zipped("Hello/Package.swift", b"// swift-tools-version:5.9\n")
        self.distribute("swift", {"team/hello/1.0.0.zip": package})
        # A Swift package with no releases has no registered route.
        self.assertEqual(self.response("/swift/team/absent", 404)["code"], "not_found")
        self.assertEqual(list(self.response("/swift/team/hello")["releases"]), ["1.0.0"])
        self.error_on_read("/swift/team/hello", empty=b'{"releases":{}}')

    def test_galaxy_collections_and_versions(self):
        raw = json.dumps({"collection_info": {"namespace": "team", "name": "demo",
                                               "version": "1.0.0"}}).encode()
        self.distribute("galaxy", {"demo.tar.gz": packed("MANIFEST.json", raw)})
        root = "/galaxy/api/v3/collections/"
        for path, query in [(root, "?name=absent"), (root + "team/demo/versions/", "?version=2.0.0")]:
            self.assertEqual(self.response(path)["meta"]["count"], 1)
            self.assertEqual(self.response(path + query)["data"], [])
            self.error_on_read(path + query, path + "index.html", empty=b'{"data":[]}')

    def test_conan_recipes_and_packages(self):
        recipe = b"# Example recipe\n"
        sums = f"conanfile.py: {md5(recipe).hexdigest()}\n".encode()
        root = f"demo/1.0/dev/stable/{md5(sums).hexdigest()}/"
        self.distribute("conan", {root + "conanfile.py": recipe,
                                  root + "conanmanifest.txt": b"100\n" + sums})
        base = "/conan/v2/conans/"
        route = base + "demo/1.0/dev/stable/search"
        self.assertEqual(self.response(route), {})
        self.error_on_read(route)
        self.error_on_read(base + "search", empty=b'{"results":[]}')

    def test_npm_search(self):
        data = b'{"name":"pod-demo","version":"1.0.0"}'
        self.distribute("npm", {"demo.tgz": packed("package/package.json", data)})
        route = "/npm/-/v1/search?text=absent"
        self.assertEqual(self.response(route), {"total": 0, "objects": []})
        self.error_on_read(route, empty=b"[]")

    def test_cargo_search(self):
        data = b'[package]\nname="pod-demo"\nversion="1.0.0"\n'
        self.distribute("cargo", {"demo.crate": packed("pod-demo-1.0.0/Cargo.toml", data)})
        route = "/cargo/api/v1/crates?q=absent"
        self.assertEqual(self.response(route), {"meta": {"total": 0}, "crates": []})
        self.error_on_read(route, empty=b"[]")

    def test_nuget_search(self):
        archive = {}
        for name, version in [("Pod.App", "1.0"), ("Pod.App", "1.1"), ("Pod.App", "2.0-beta"),
                              ("Pod.Core", "1.0"), ("Pod.Preview", "1.0-rc")]:
            xml = (f"<package><metadata><id>{name}</id><version>{version}</version>"
                   "<authors>Example</authors><description>Fixture</description>"
                   "<tags>red green</tags></metadata></package>")
            archive[f"{name}.{version}.nupkg"] = zipped(name + ".nuspec", xml)
        base = self.distribute("nuget", archive)
        services = self.response("/nuget/index.json")["resources"]
        urls = [v["@id"] for v in services if v["@type"] == "SearchQueryService"]
        self.assertEqual(urls, [base + "query"])
        search, = urls
        route = urlsplit(search).path
        empty = route + "?q=absent"
        self.assertEqual(self.response(empty), {"totalHits": 0, "data": []})
        self.assertEqual(self.response(route + "?take=0"), {"totalHits": 2, "data": []})
        result = self.response(route + "?q=green&skip=0&take=1")
        self.assertEqual(result["totalHits"], 2)
        first, = result["data"]
        self.assertEqual((first["id"], first["version"]), ("Pod.App", "1.1.0"))
        self.assertEqual([v["version"] for v in first["versions"]], ["1.0.0", "1.1.0"])
        for item in first["versions"]:
            leaf = self.response(urlsplit(item["@id"]).path)
            self.assertEqual(leaf["catalogEntry"]["version"], item["version"])
        rest = self.response(route + "?skip=1&take=1")
        self.assertEqual(rest["data"][0]["id"], "Pod.Core")
        preview = self.response(route + "?q=pod&prerelease=True")
        self.assertEqual(preview["totalHits"], 3)
        self.assertEqual(preview["data"][0]["version"], "2.0.0-beta")
        self.assertEqual(self.response(route + "?q=packageid%3APOD.CORE")["totalHits"], 1)
        self.assertEqual(self.response(route + "?prerelease=invalid", 400)["code"], "invalid_input")
        self.error_on_read(empty, empty=b"[]")
        self.error_on_read("/nuget/v3-flatcontainer/pod.app/index.json", empty=b'{"versions":[]}')

    def test_go_versions(self):
        module = "example.com/demo"
        pseudo = "v0.0.0-20250101123456-123456789abc"
        archive = zipped(f"{module}@{pseudo}/go.mod", f"module {module}\n")
        tag = zipped("example.com/tagged@v1.0.0/go.mod", "module example.com/tagged\n")
        self.distribute("go", {"module.zip": archive, "tagged.zip": tag})
        # Pseudo-versions are resolvable but intentionally absent from @v/list.
        route = f"/go/{module}/@v/list"
        self.assertEqual(self.request("GET", route)[2], b"")
        self.assertEqual(self.response(f"/go/{module}/@latest")["Version"], pseudo)
        self.error_on_read(route)
        self.error_on_read("/go/example.com/tagged/@v/list", empty=b"\n")


if __name__ == "__main__":
    registry.main(Listings)
