#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Cache a repository independently of the installed client and the upstream."""
import concurrent.futures
import hashlib
import http.server
from io import BytesIO
import json
import subprocess
import threading
from urllib.parse import parse_qs, urljoin, urlsplit
from zipfile import ZipFile

import files
import registry
import registry_swift


class Cache(registry.Fixture):
    def test_galaxy_upstream_pages(self):
        reads = []
        route = "api/v3/collections/"
        names = ["first", "last"]

        class Pages(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                url = urlsplit(self.path)
                if url.path != "/origin/" + route:
                    self.send_error(404)
                    return
                offset = int(parse_qs(url.query)["offset"][0])
                reads.append(offset)
                # A small upstream page cap requires a second fetch.
                name = names[offset]
                href = "/origin/" + route + "lab/" + name + "/"
                data = json.dumps({"meta": {"count": 2}, "data": [
                    {"href": href, "name": name, "namespace": "lab", "versions_url": href + "versions/"}
                ]}).encode()
                self.send_response(200)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def log_message(self, *args):
                pass

        server = http.server.HTTPServer(("127.0.0.1", 0), Pages)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        url = f"http://127.0.0.1:{server.server_port}/origin/"
        self.upstreams = [url]
        self.restart()
        self.cli("source", "create", "collections", "--mode", "proxy", "--format", "galaxy",
                 "--host", urlsplit(self.url).netloc, "--prefix", "cache", "--url", url, "--public")
        self.assertEqual(reads, [])
        for query in ("?name=last", "?limit=1&offset=1"):
            code, _, data = self.request("GET", "/cache/" + route + query)
            self.assertEqual(code, 200, data[:100])
            item, = json.loads(data)["data"]
            self.assertEqual(item["href"], self.url + "/cache/" + route + "lab/last/")
            self.assertEqual(item["versions_url"], item["href"] + "versions/")
        self.assertEqual(reads, [0, 1])
        names[1] = "updated"
        self.assertEqual(self.api("sources/collections")["version"], 1)
        pin = self.api("sources/collections/sync", {"version": 1})
        self.assertEqual((pin["version"], pin["files"]), (2, 1))
        code, _, data = self.request("GET", "/cache/" + route + "?name=updated")
        self.assertEqual(code, 200)
        item, = json.loads(data)["data"]
        self.assertEqual(item["name"], "updated")
        self.assertEqual(reads, [0, 1, 0, 1])
        code, _, saved = self.request("GET", "/api/v1/repos/collections/download?version=2&path="
                                     + route + "index.html")
        self.assertEqual(code, 200)
        self.assertEqual([row["name"] for row in json.loads(saved)["data"]], ["first", "last"])

    def test_swift_cache(self):
        # A direct ZIP request must pin the matching release before its body.
        package = "/tenant/acme/library"
        release = package + "/1.0.0"
        raw = BytesIO()
        with ZipFile(raw, "w") as archive:
            archive.writestr("Hello/Package.swift", registry_swift.MANIFEST)
            archive.writestr("Hello/Package@swift-5.7.swift", registry_swift.ALTERNATE)
            archive.writestr("Hello/Sources/Hello/Hello.swift", registry_swift.SOURCE)
        blob = raw.getvalue()
        records = []
        content = {
            release + ".zip": ("zip", blob),
            release + "/Package.swift": ("swift", registry_swift.MANIFEST),
            release + "/Package.swift?swift-version=5.7": ("swift", registry_swift.ALTERNATE),
        }

        class Registry(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                if self.path not in content:
                    return self.send_error(404)
                kind, body = content[self.path]
                records.append((self.path, self.headers.get("Accept")))
                self.send_response(200)
                self.send_header("Content-Version", "1")
                self.send_header("Content-Type", {"swift": "text/x-swift", "zip": "application/zip",
                                                  "json": "application/json"}[kind])
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Registry)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        site = f"http://127.0.0.1:{server.server_port}"
        releases = {"1.0.0": {"url": site + release}}
        content[package] = ("json", json.dumps(dict(releases=releases)).encode())
        resource = dict(name="source-archive", type="application/zip", size=len(blob),
                        checksum=hashlib.sha256(blob).hexdigest(), url=site + release + ".zip")
        content[release] = ("json", json.dumps(dict(id="acme.library", version="1.0.0",
                                                     resources=[resource])).encode())
        self.upstreams = [site + "/tenant/"]
        self.restart()
        host = urlsplit(self.url).netloc
        public = self.url + "/cache/acme/library"
        self.cli("source", "create", "swift", "--mode", "proxy", "--format", "swift",
                 "--host", host, "--prefix", "cache", "--url", self.upstreams[0], "--public")
        self.assertEqual(records, [])

        def read(path=""):
            status, headers, raw = self.request("GET", "/cache/acme/library" + path, headers={"Host": host})
            self.assertEqual(status, 200, raw[:300])
            self.assertEqual(headers.get("Content-Version"), "1")
            return raw

        self.assertEqual(read("/1.0.0.zip"), blob)
        info = json.loads(read("/1.0.0.json"))
        self.assertEqual(info["resources"], [dict(resource, url=public + "/1.0.0.zip")])
        self.assertEqual(json.loads(read("/1.0.0")), info)
        self.assertEqual(read("/1.0.0/Package.swift"), registry_swift.MANIFEST)
        self.assertEqual(read("/1.0.0/Package.swift?swift-version=5.7"), registry_swift.ALTERNATE)
        self.assertEqual(read("/1.0.0/Package@swift-5.7.swift"), registry_swift.ALTERNATE)
        self.assertEqual(json.loads(read())["releases"]["1.0.0"]["url"], public + "/1.0.0")
        self.assertEqual(records, [(path, "application/vnd.swift.registry.v1+" + content[path][0])
                                   for path in [release, release + ".zip", release + "/Package.swift",
                                                release + "/Package.swift?swift-version=5.7", package]])

        pin = self.api("sources/swift/sync", {"version": 1})
        self.assertEqual((pin["files"], pin["version"]), (5, 2))
        releases["1.1.0"] = {"url": package + "/1.1.0"}
        content[package] = ("json", json.dumps(dict(releases=releases)).encode())
        self.assertEqual(json.loads(read())["releases"]["1.1.0"]["url"], public + "/1.1.0")
        server.shutdown()
        server.server_close()
        self.restart()
        self.assertEqual(read("/1.0.0.zip"), blob)
        self.assertEqual(read("/1.0.0/Package.swift?swift-version=5.7"), registry_swift.ALTERNATE)
        self.assertEqual(json.loads(read("/1.0.0")), info)
        self.assertEqual(len(records), 6)

    def test_terraform_proxy(self):
        module = "v1/modules/demo/network/local/1.0.0/download"
        provider = "v1/providers/demo/sample/1.0.0/download/linux/amd64"
        name = "terraform-provider-sample_1.0.0_linux_amd64.zip"
        data = BytesIO()
        with ZipFile(data, "w") as archive:
            archive.writestr("main.tf", 'output "test" { value = true }')
        routes = {"network.zip": data.getvalue(), "checksums": b"unsigned", "sig": b""}
        routes[provider] = json.dumps({
            "os": "linux", "arch": "amd64", "filename": name, "shasum": "0" * 64,
            "download_url": "/sample.zip", "shasums_url": "/checksums",
            "shasums_signature_url": "/sig",
        }).encode()

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                if self.path == "/" + module:
                    self.send_response(204)
                    self.send_header("X-Terraform-Get", "/network.zip")
                    self.end_headers()
                    return
                body = routes.get(self.path[1:])
                if body is None:
                    self.send_error(404)
                    return
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        url = f"http://127.0.0.1:{server.server_port}/"
        self.upstreams = [url]
        self.restart()
        host = urlsplit(self.url).netloc
        self.cli("source", "create", "iac", "--mode", "proxy", "--format", "terraform",
                 "--host", host, "--prefix", "infra", "--url", url, "--public")
        # A second prefix cannot silently take over an existing host's discovery route.
        self.cli("source", "create", "other", "--mode", "proxy", "--format", "terraform",
                 "--host", host, "--prefix", "other", "--url", url, "--public", status=2)
        status, _, body = self.request("GET", "/.well-known/terraform.json")
        self.assertEqual(status, 200, body)
        self.assertEqual(json.loads(body)["modules.v1"], "/infra/v1/modules/")
        status, headers, _ = self.request("GET", "/infra/" + module)
        self.assertEqual(status, 204)
        local = "/infra/modules/demo/network/local/1.0.0.zip"
        self.assertEqual(urljoin(self.url, headers["X-Terraform-Get"]), self.url + local)
        status, _, body = self.request("GET", local)
        self.assertEqual((status, body), (200, data.getvalue()))
        status, _, body = self.request("GET", "/infra/" + provider)
        self.assertEqual(status, 502, body)
        self.assertEqual(self.api("sources/iac/sync", {"version": 1})["files"], 1)
        self.assertEqual(self.request("GET", "/.well-known/terraform.json")[0], 200)

    def test_persistent_cache(self):
        index = "/org/test/lib/maven-metadata.xml"
        artifact = "/org/test/lib/1/lib-1.jar"
        content = {index: b"<metadata>one</metadata>", artifact: b"jar v1"}
        reads = []

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                reads.append(self.path)
                if self.path not in content:
                    self.send_error(404)
                    return
                body = content[self.path]
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        url = f"http://127.0.0.1:{server.server_port}/"
        self.upstreams = [url]
        self.restart()
        host = urlsplit(self.url).netloc
        self.cli("source", "create", "java", "--mode", "proxy", "--format", "maven",
                 "--host", host, "--prefix", "cache", "--url", url, "--public")
        self.assertEqual(reads, [])

        def get(path):
            status, _, body = self.request("GET", "/cache" + path, headers={"Host": host})
            self.assertEqual(status, 200, body[:300])
            return body

        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
            self.assertEqual(list(pool.map(get, [artifact] * 4)), [b"jar v1"] * 4)
        self.assertEqual(reads, [artifact])
        before = get(index)
        content[index] = b"<metadata>two</metadata>"
        self.assertEqual(get(index), before)
        pin = self.api("sources/java/sync", {"version": 1})
        self.assertEqual((pin["files"], pin["version"]), (2, 2))
        self.assertEqual(get(index), content[index])
        self.assertEqual(get(artifact), b"jar v1")
        self.assertEqual(reads, [artifact, index, index])
        status, _, body = self.request("GET", "/api/v1/repos/java/download?version=2&path=" + index[1:])
        self.assertEqual((status, body), (200, before))

        # The fresh index is still cache-only. Backup and cleanup must retain it.
        server.shutdown()
        server.server_close()
        self.restart()
        self.assertEqual(get(index), content[index])
        self.assertEqual(get(artifact), b"jar v1")
        self.assertEqual(reads, [artifact, index, index])
        backup = self.root / "copy"
        binary = files.options.bin
        data = self.root / "data"
        subprocess.run([binary, "backup", "--data-dir", data, "--output", backup],
                       check=True, timeout=40, stdout=subprocess.DEVNULL)
        subprocess.run([binary, "verify-backup", "--input", backup], check=True,
                       timeout=40, stdout=subprocess.DEVNULL)
        self.stop(self.process)
        restored = self.root / "restored"
        subprocess.run([binary, "restore", "--input", backup, "--data-dir", restored],
                       check=True, timeout=40, stdout=subprocess.DEVNULL)
        digest = hashlib.sha256(content[index]).hexdigest()
        self.assertEqual((restored / "objects" / digest[:2] / digest).read_bytes(), content[index])


if __name__ == "__main__":
    registry.main(Cache)
