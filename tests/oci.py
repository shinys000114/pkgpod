#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Exercise a disposable OCI registry via HTTP, without a container daemon."""

import argparse
import base64
import gzip
from hashlib import sha256
from io import BytesIO
import json
import os
from pathlib import Path
import secrets
import select
import subprocess
import tarfile
import tempfile
import unittest
from urllib.parse import urlencode, urlsplit

import files


IMAGE = "images/demo/app"
ROOT = "/v2/" + IMAGE
OCI = "application/vnd.oci.image."
MANIFEST = OCI + "manifest.v1+json"
INDEX = OCI + "index.v1+json"
CONFIG = OCI + "config.v1+json"
LAYER = OCI + "layer.v1.tar+gzip"
BINARY = {"Content-Type": "application/octet-stream"}


def encode(obj):
    return json.dumps(obj, separators=(",", ":")).encode()


def digest(data):
    return "sha256:" + sha256(data).hexdigest()


def descriptor(media, data, **attrs):
    return {"mediaType": media, "digest": digest(data), "size": len(data), **attrs}


def layer():
    """Construct a real shared filesystem layer with a stable diff ID."""
    archive = BytesIO()
    with tarfile.open(mode="w", fileobj=archive) as tar:
        content = b"pkgpod OCI test\n"
        info = tarfile.TarInfo("usr/share/pkgpod/example.txt")
        info.size = len(content)
        tar.addfile(info, BytesIO(content))
    raw = archive.getvalue()
    return gzip.compress(raw, mtime=0), digest(raw)


class Registry(unittest.TestCase):
    dev = True
    stop = staticmethod(files.Files.stop)
    request = files.Files.request

    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix="pkgpod-oci-")
        self.addCleanup(temp.cleanup)
        self.data = Path(temp.name)
        self.env = {k: v for k, v in os.environ.items() if not k.startswith("PKGPOD_")}
        self.port = 0
        self.auth = {}
        if not self.dev:
            self.password = secrets.token_urlsafe(24)
            init = subprocess.run(
                [options.bin, "init", "--data-dir", self.data, "--admin", "owner", "--password-stdin"],
                input=self.password + "\n", text=True, capture_output=True,
                timeout=files.TIMEOUT, env=self.env,
            )
            self.assertEqual(init.returncode, 0, "local registry init failed")
        self.start()
        if not self.dev:
            session = self.post("/auth/cli", {"name": "owner", "password": self.password})
            self.auth = {"Authorization": "Bearer " + session["token"]}
        self.post("/repos", {"name": "images"})

    def start(self):
        args = [options.bin, "serve", "--listen", f"127.0.0.1:{self.port}", "--data-dir", self.data]
        if self.dev:
            args.append("--dev")
        self.server = subprocess.Popen(args, stdout=subprocess.PIPE, env=self.env, text=True)
        self.addCleanup(self.stop, self.server)
        self.assertTrue(select.select([self.server.stdout], [], [], files.TIMEOUT)[0])
        addr = urlsplit(self.server.stdout.readline().strip())
        self.assertEqual((addr.scheme, addr.hostname), ("http", "127.0.0.1"))
        self.assertTrue(addr.port)
        self.port = addr.port

    def restart(self):
        self.stop(self.server)
        self.start()

    def post(self, endpoint, payload):
        headers = {**self.auth, "Content-Type": "application/json"}
        status, _, raw = self.request("POST", "/api/v1" + endpoint, encode(payload), headers)
        # Authentication and token issuance responses must not be logged.
        self.assertEqual(status, 200, endpoint)
        return json.loads(raw)

    def v2(self, method, path, expected=200, data=None, headers=None):
        status, response, body = self.request(
            method, path, data, {**self.auth, **(headers or {})},
        )
        self.assertEqual(status, expected, f"{method} {path}")
        self.assertEqual(response.get("Docker-Distribution-Api-Version"), "registry/2.0")
        return response, body

    def put_blob(self, data, image=ROOT):
        url = image + "/blobs/uploads/?" + urlencode({"digest": digest(data)})
        headers, _ = self.v2("POST", url, 201, data, BINARY)
        self.assertEqual(headers["Docker-Content-Digest"], digest(data))

    def put_manifest(self, ref, obj, image=ROOT):
        data = encode(obj)
        headers, _ = self.v2("PUT", image + "/manifests/" + ref, 201, data,
                             {"Content-Type": obj["mediaType"]})
        self.assertEqual(headers["Docker-Content-Digest"], digest(data))
        return data

    def verify(self, path, expected, media=None):
        headers = {"Accept": media} if media else {}
        for method in ("HEAD", "GET"):
            response, data = self.v2(method, path, headers=headers)
            self.assertEqual(response["Docker-Content-Digest"], digest(expected))
            self.assertEqual(int(response["Content-Length"]), len(expected))
            if media:
                self.assertEqual(response.get_content_type(), media)
            self.assertEqual(data, b"" if method == "HEAD" else expected)


class DevelopmentRegistry(Registry):
    def test_oci_sources_and_offline_fork(self):
        blob, diff_id = layer()
        self.put_blob(blob)
        children = []
        for arch in ("amd64", "arm64"):
            config = encode({"architecture": arch, "os": "linux",
                             "rootfs": {"type": "layers", "diff_ids": [diff_id]}})
            self.put_blob(config)
            doc = {"schemaVersion": 2, "mediaType": MANIFEST,
                   "config": descriptor(CONFIG, config), "layers": [descriptor(LAYER, blob)]}
            child = self.put_manifest(arch, doc)
            children.append(descriptor(MANIFEST, child, platform={"architecture": arch, "os": "linux"}))
        index = self.put_manifest("latest", {"schemaVersion": 2, "mediaType": INDEX,
                                             "manifests": children})
        attachment = dict(doc, subject=descriptor(INDEX, index))
        report = self.put_manifest("report", attachment)
        url = f"http://127.0.0.1:{self.port}/v2/images/"
        files.options = options
        target = files.Files()
        self.addCleanup(target.doCleanups)
        target.upstreams = [url]
        target.setUp()

        def create(repo, mode, selector):
            return target.cli("source", "create", repo, "--mode", mode, "--format", "oci",
                              "--url", url, "--host", urlsplit(target.url).netloc,
                              "--image", selector, "--public")

        def read(repo, path):
            status, _, raw = target.request("GET", "/v2/" + repo + "/demo/app/" + path)
            self.assertEqual(status, 200, path)
            return raw

        target.cli("source", "create", "any", "--mode", "proxy", "--format", "oci",
                   "--url", url, "--host", urlsplit(target.url).netloc, "--pull-through", "--public")
        self.assertEqual(read("any", "manifests/latest"), index)
        self.assertEqual(read("any", "manifests/" + digest(child)), child)
        self.assertEqual(read("any", "manifests/arm64"), child)
        self.assertEqual(read("any", "manifests/latest"), index)
        self.assertEqual(target.cli("source", "show", "any")["version"], 3)
        self.assertEqual(target.cli("source", "sync", "any", "--expected-version", "3")["version"], 3)
        source = create("remote", "proxy", "demo/app:latest")
        self.assertEqual(source["input"]["images"], ["demo/app:latest"])
        self.assertEqual(source["version"], 1)
        self.assertEqual(target.cli("source", "sync", "remote", "--expected-version", "1")["version"], 1)
        self.assertEqual(read("remote", "manifests/latest"), index)
        self.assertEqual(read("remote", "manifests/" + digest(child)), child)
        refs = json.loads(read("remote", "referrers/" + digest(index)))
        self.assertEqual(refs["manifests"][0]["digest"], digest(report))
        self.assertEqual(json.loads(read("remote", "tags/list"))["tags"], ["latest"])
        local = target.root / "data" / "objects" / digest(blob)[7:9] / digest(blob)[7:]
        self.assertFalse(local.exists())
        self.assertEqual(read("remote", "blobs/" + digest(blob)), blob)
        self.assertTrue(local.exists())
        target.cli("repo", "fork", "remote", "--version", "1", "--to", "copy")
        self.put_manifest("latest", doc)
        self.assertEqual(target.cli("source", "sync", "remote", "--expected-version", "1")["version"], 2)
        self.assertEqual(read("remote", "manifests/latest"), child)
        self.assertEqual(read("copy", "manifests/latest"), index)
        self.assertEqual(create("frozen", "mirror", "demo/app@" + digest(index))["version"], 1)
        self.stop(self.server)
        target.restart()
        target.cli("source", "sync", "remote", "--expected-version", "2", status=6)
        self.assertEqual(read("remote", "manifests/latest"), child)
        self.assertEqual(read("copy", "manifests/latest"), index)
        self.assertEqual(read("any", "manifests/latest"), index)
        self.assertEqual(read("any", "blobs/" + digest(blob)), blob)
        for repo in ("copy", "frozen"):
            self.assertEqual(read(repo, "manifests/" + digest(index)), index)
            self.assertEqual(read(repo, "blobs/" + digest(blob)), blob)

    def test_resumable_upload_and_mount(self):
        self.v2("GET", "/v2/")
        blob, diff_id = layer()
        headers, _ = self.v2("POST", ROOT + "/blobs/uploads/", 202, b"", BINARY)
        location = headers["Location"]
        upload_id = headers["Docker-Upload-UUID"]
        self.assertTrue(upload_id)
        end = len(blob) // 2
        headers, _ = self.v2("PATCH", location, 202, blob[:end],
                             {**BINARY, "Content-Range": f"0-{end - 1}"})
        self.assertEqual(headers["Range"], f"0-{end - 1}")
        location = headers["Location"]
        self.restart()
        headers, _ = self.v2("GET", location, 204)
        self.assertEqual(headers["Docker-Upload-UUID"], upload_id)
        self.assertEqual(headers["Range"], f"0-{end - 1}")
        location = headers["Location"]
        query = "&" if "?" in location else "?"
        finish = location + query + urlencode({"digest": digest(blob)})
        headers, _ = self.v2("PUT", finish, 201, blob[end:], BINARY)
        self.assertEqual(headers["Docker-Content-Digest"], digest(blob))
        path = ROOT + "/blobs/" + digest(blob)
        self.verify(path, blob)
        headers, part = self.v2("GET", path, 206, headers={"Range": "bytes=3-12"})
        self.assertEqual(headers["Content-Range"], f"bytes 3-12/{len(blob)}")
        self.assertEqual(part, blob[3:13])

        # Mount to a second repository without transferring the layer again.
        self.post("/repos", {"name": "other"})
        target = "/v2/other/tools/app"
        mount = urlencode({"mount": digest(blob), "from": IMAGE})
        self.v2("POST", target + "/blobs/uploads/?" + mount, 201, b"", BINARY)
        self.verify(target + "/blobs/" + digest(blob), blob)

        # The same mounted filesystem layer is usable in a Docker schema 2 manifest.
        config = encode({"architecture": "amd64", "os": "linux",
                         "rootfs": {"type": "layers", "diff_ids": [diff_id]}})
        self.put_blob(config, image=target)
        docker = "application/vnd.docker."
        media = docker + "distribution.manifest.v2+json"
        image = {
            "schemaVersion": 2, "mediaType": media,
            "config": descriptor(docker + "container.image.v1+json", config),
            "layers": [descriptor(docker + "image.rootfs.diff.tar.gzip", blob)],
        }
        manifest = self.put_manifest("stable", image, target)
        self.verify(target + "/manifests/stable", manifest, media)
        self.put_manifest("v1", image, target)
        headers, body = self.v2("GET", target + "/tags/list?n=1")
        self.assertEqual(json.loads(body)["tags"], ["stable"])
        location, rel = headers["Link"].split("; ")
        self.assertEqual(rel, 'rel="next"')
        headers, body = self.v2("GET", location.strip("<>"))
        self.assertEqual(json.loads(body)["tags"], ["v1"])
        self.assertIsNone(headers.get("Link"))

        headers, _ = self.v2("POST", target + "/blobs/uploads/", 202, b"", BINARY)
        self.v2("DELETE", headers["Location"], 204)
        _, error = self.v2("GET", headers["Location"], 404)
        self.assertEqual(json.loads(error)["errors"][0]["code"], "BLOB_UPLOAD_UNKNOWN")

    def test_tag_movement_shared_layer_index_and_referrers(self):
        blob, diff_id = layer()
        self.put_blob(blob)
        images = []
        for arch in ("amd64", "arm64"):
            config = encode({"architecture": arch, "os": "linux",
                             "rootfs": {"type": "layers", "diff_ids": [diff_id]}})
            self.put_blob(config)
            obj = {"schemaVersion": 2, "mediaType": MANIFEST,
                   "config": descriptor(CONFIG, config), "layers": [descriptor(LAYER, blob)]}
            data = self.put_manifest("latest", obj)
            self.verify(ROOT + "/manifests/latest", data, MANIFEST)
            images.append((arch, data))
        _, result = self.v2("GET", ROOT + "/tags/list")
        self.assertEqual(json.loads(result), {"name": IMAGE, "tags": ["latest"]})

        # A third move of latest is to the multi-platform index. Both platform
        # manifests and the single shared layer must remain available by hash.
        descriptors = [descriptor(MANIFEST, data, platform={"os": "linux", "architecture": arch})
                       for arch, data in images]
        index = self.put_manifest("latest", {"mediaType": INDEX, "schemaVersion": 2,
                                             "manifests": descriptors})
        artifact = "application/vnd.example.report.v1+json"
        report = encode({"passed": True})
        self.put_blob(b"{}")
        self.put_blob(report)
        attachment = {
            "schemaVersion": 2, "mediaType": MANIFEST, "artifactType": artifact,
            "config": descriptor("application/vnd.oci.empty.v1+json", b"{}"),
            "layers": [descriptor(artifact, report)], "subject": descriptor(INDEX, index),
        }
        record = self.put_manifest(digest(encode(attachment)), attachment)
        self.restart()
        self.verify(ROOT + "/manifests/latest", index, INDEX)
        self.verify(ROOT + "/manifests/" + digest(index), index, INDEX)
        metadata, _ = self.v2("HEAD", ROOT + "/manifests/latest", headers={"Accept": INDEX})
        _, unchanged = self.v2("GET", ROOT + "/manifests/latest", 304,
                                headers={"Accept": INDEX, "If-None-Match": metadata["ETag"]})
        self.assertEqual(unchanged, b"")
        for _, manifest in images:
            self.verify(ROOT + "/manifests/" + digest(manifest), manifest, MANIFEST)
        self.verify(ROOT + "/blobs/" + digest(blob), blob)
        self.verify(ROOT + "/manifests/" + digest(record), record, MANIFEST)
        headers, referrers = self.v2("GET", ROOT + "/referrers/" + digest(index))
        self.assertEqual(headers.get_content_type(), INDEX)
        refs = json.loads(referrers)
        self.assertEqual(refs["schemaVersion"], 2)
        ref, = refs["manifests"]
        self.assertEqual(ref["digest"], digest(record))
        self.assertEqual(ref["artifactType"], artifact)
        self.assertEqual(ref["size"], len(record))
        _, catalog = self.v2("GET", "/v2/_catalog")
        self.assertIn(IMAGE, json.loads(catalog)["repositories"])


class AuthenticatedRegistry(Registry):
    dev = False

    def test_authenticated_pull_through(self):
        from concurrent.futures import ThreadPoolExecutor
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
        import threading
        from urllib.parse import parse_qs

        config = encode({"architecture": "amd64", "os": "linux"})
        blob = b"sample layer"
        doc = encode({"schemaVersion": 2, "mediaType": MANIFEST,
                      "config": descriptor(CONFIG, config), "layers": [descriptor(LAYER, blob)]})
        calls = []

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                url = urlsplit(self.path)
                auth = self.headers.get("Authorization")
                calls.append((url.path, auth))
                media = "application/json"
                if url.path == "/token":
                    params = parse_qs(url.query)
                    if auth != "Basic ZGVtbzpkZW1v" or params != {
                            "service": ["local"], "scope": ["repository:ns/demo/app:pull"]}:
                        return self.send_error(403)
                    body = encode({"token": "test-pull-token"})
                elif url.path == "/objects/data":
                    if auth:
                        return self.send_error(403)
                    body = blob
                elif auth != "Bearer test-pull-token":
                    return self.send_error(401)
                elif "/manifests/" in url.path:
                    if url.path.endswith("missing"):
                        return self.send_error(404)
                    media, body = MANIFEST, doc
                elif url.path.endswith("/blobs/" + digest(blob)):
                    self.send_response(307)
                    self.send_header("Location", "/objects/data?signature=fixture")
                    self.end_headers()
                    return
                else:
                    return self.send_error(404)
                self.send_response(200)
                self.send_header("Content-Type", media)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        origin = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.addCleanup(origin.server_close)
        threading.Thread(target=origin.serve_forever, daemon=True).start()
        self.addCleanup(origin.shutdown)
        base = f"http://127.0.0.1:{origin.server_port}"
        url = base + "/v2/ns/"
        secret = self.data / "auth"
        secret.write_text("Basic ZGVtbzpkZW1v")
        secret.chmod(0o600)
        policy = self.data / "policy.toml"
        policy.write_text(f"""[[registry]]
url = "{url}"
token_url = "{base}/token"
service = "local"
authorization_file = "{secret}"
redirects = ["{base}/objects/"]
tag_ttl = 30
""")
        self.env["PKGPOD_ALLOW_UPSTREAM"] = json.dumps([url])
        self.env["PKGPOD_UPSTREAM_CONFIG"] = str(policy)
        self.restart()
        config_input = {"version": 0, "format": "oci", "host": f"127.0.0.1:{self.port}",
                        "prefix": "pull", "suite": "", "components": [], "architectures": [],
                        "key": "", "host_key": False, "repo_key": False, "central_key": False}
        self.post("/sources", dict(name="pull", url=url, config=config_input, mode="proxy",
                                   images=["*"], interval=0, key_armor=""))
        path = "/v2/pull/demo/app/"
        tag = path + "manifests/stable"
        self.assertEqual(self.request("GET", tag, headers={"Host": "other.test"})[0], 401)
        self.assertEqual(calls, [])
        with ThreadPoolExecutor(max_workers=5) as pool:
            replies = list(pool.map(lambda _: self.request("GET", tag), range(5)))
        for status, _, body in replies:
            self.assertEqual((status, body), (200, doc))
        self.assertEqual(sum(p.endswith("/stable") for p, _ in calls), 1)
        self.assertEqual(self.request("GET", path + "manifests/missing")[0], 404)
        self.assertEqual(self.request("GET", path + "manifests/sha256:" + "0" * 64)[0], 502)
        self.assertEqual(self.request("GET", path + "blobs/" + digest(blob))[2], blob)
        self.assertIn(("/objects/data", None), calls)
        self.restart()
        origin.shutdown()
        origin.server_close()
        self.assertEqual(self.request("GET", tag)[2], doc)
        self.assertEqual(self.request("GET", path + "blobs/" + digest(blob))[2], blob)

    def test_image_directory_roles(self):
        # The owner maintains two base images. The build team publishes an
        # application using one shared layer and a subject-linked report.
        blob, diff_id = layer()
        base = "images/demo/base"
        config = encode({"os": "linux", "architecture": "amd64",
                         "rootfs": {"type": "layers", "diff_ids": [diff_id]}})
        doc = {"schemaVersion": 2, "mediaType": MANIFEST,
               "config": descriptor(CONFIG, config), "layers": [descriptor(LAYER, blob)]}
        for name in (base, base + "/extras"):
            root = "/v2/" + name
            self.put_blob(blob, root)
            self.put_blob(config, root)
            self.put_manifest("v1", doc, root)

        password = secrets.token_urlsafe(24)
        self.post("/users", {"name": "builder", "password": password, "admin": False})
        self.post("/teams", {"name": "release"})

        def put(path, payload):
            headers = {**self.auth, "Content-Type": "application/json"}
            status, _, _ = self.request("PUT", "/api/v1" + path, encode(payload), headers)
            self.assertEqual(status, 200, path)

        put("/teams/release", {"members": ["builder"]})
        put("/repos/images/paths", {"revision": 0, "grants": [
            dict(subject="team", name="release", role="maintainer", prefix="oci/demo/app/@"),
            dict(subject="user", name="builder", role="reader", prefix="oci/demo/base/@"),
            dict(subject="user", name="builder", role="reader", prefix="oci/demo"),
        ]})
        self.auth = {}
        account = self.post("/auth/cli", {"name": "builder", "password": password})
        self.auth = {"Authorization": "Bearer " + account["token"]}
        self.assertEqual(json.loads(self.v2("GET", "/v2/_catalog")[1])["repositories"], [base])
        self.verify("/v2/" + base + "/manifests/v1", encode(doc), MANIFEST)
        writer = self.post("/tokens", {"repo": "images", "role": "maintainer", "ttl_seconds": 600})
        reader = self.post("/tokens", {"repo": "images", "role": "reader", "ttl_seconds": 600})

        self.auth = {"Authorization": "Bearer " + writer["token"]}
        query = urlencode({"from": base, "mount": digest(blob)})
        headers, _ = self.v2("POST", ROOT + "/blobs/uploads/?" + query, 201, b"", BINARY)
        self.assertEqual(headers["Docker-Content-Digest"], digest(blob))
        self.put_blob(config)
        data = self.put_manifest("candidate", doc)
        self.put_manifest("stable", doc)
        report = dict(doc, subject=descriptor(MANIFEST, data))
        receipt = self.put_manifest(digest(encode(report)), report)
        self.v2("DELETE", ROOT + "/manifests/candidate", 202)

        basic = base64.b64encode(("builder:" + reader["token"]).encode()).decode()
        self.auth = {"Authorization": "Basic " + basic}
        headers, page = self.v2("GET", "/v2/_catalog?n=1")
        self.assertEqual(json.loads(page)["repositories"], [IMAGE])
        next_page = headers["Link"].split(";")[0].strip("<>")
        self.assertEqual(json.loads(self.v2("GET", next_page)[1])["repositories"], [base])
        self.assertEqual(json.loads(self.v2("GET", ROOT + "/tags/list")[1])["tags"], ["stable"])
        self.verify(ROOT + "/manifests/stable", data, MANIFEST)
        self.verify(ROOT + "/blobs/" + digest(blob), blob)
        refs = self.v2("GET", ROOT + "/referrers/" + digest(data))[1]
        self.assertEqual([ref["digest"] for ref in json.loads(refs)["manifests"]], [digest(receipt)])

    def test_public_oci_group(self):
        self.post("/repos", {"name": "other"})
        blob, _ = layer()
        members, records = [], []
        for repo in ("images", "other"):
            root = f"/v2/{repo}/demo/app"
            self.put_blob(blob, root)
            config = encode({"name": repo})
            self.put_blob(config, root)
            doc = {"schemaVersion": 2, "mediaType": MANIFEST,
                   "config": descriptor(CONFIG, config), "layers": [descriptor(LAYER, blob)]}
            data = self.put_manifest("latest", doc, root)
            records.append(data)
            index = self.put_manifest(repo, {"schemaVersion": 2, "mediaType": INDEX,
                                            "manifests": [descriptor(MANIFEST, data)]}, root)
            attachment = dict(doc, subject=descriptor(INDEX, index))
            report = self.put_manifest(digest(encode(attachment)), attachment, root)
            members.append({"repo": repo, "version": 5})

        group = {"name": "stable", "members": members, "preferred": [], "config": {
            "version": 0, "format": "oci", "host": f"127.0.0.1:{self.port}",
            "prefix": "stable", "suite": "", "components": [], "architectures": [],
            "key": "", "host_key": False, "repo_key": False, "central_key": False}}
        headers = {**self.auth, "Content-Type": "application/json"}
        members[0]["version"] = 1  # Only a layer, no corresponding manifest.
        self.assertEqual(self.request("POST", "/api/v1/groups/preview", encode(group), headers)[0], 400)
        members[0]["version"] = 5
        self.assertEqual(self.post("/groups/preview", group)["conflicts"], 1)
        self.assertEqual(self.request("POST", "/api/v1/groups", encode(group), headers)[0], 409)
        group["preferred"] = [{"package": "demo/app:latest", "repo": "other"}]
        first = self.post("/groups", group)
        self.assertEqual(self.post("/groups", group), first)
        self.assertEqual(first["distribution"]["config"]["version"], 1)
        target = "/v2/stable/demo/app"
        self.v2("DELETE", target + "/manifests/latest", 403)
        self.v2("POST", target + "/blobs/uploads/", 403)
        self.v2("DELETE", "/v2/other/demo/app/manifests/latest", 202)
        self.restart()
        # Public pulls use the configured host. Private member pulls still require login.
        self.auth = {}
        self.v2("GET", "/v2/")
        self.v2("GET", ROOT + "/manifests/latest", 401)
        self.v2("GET", target + "/manifests/latest", 401, headers={"Host": "other.test"})
        self.verify(target + "/manifests/latest", records[1], MANIFEST)
        for record in records:
            self.verify(target + "/manifests/" + digest(record), record, MANIFEST)
        self.verify(target + "/manifests/other", index, INDEX)
        self.verify(target + "/blobs/" + digest(blob), blob)
        refs = self.v2("GET", target + "/referrers/" + digest(index))[1]
        self.assertEqual(json.loads(refs)["manifests"][0]["digest"], digest(report))
        tags = self.v2("GET", target + "/tags/list")[1]
        self.assertEqual(json.loads(tags)["tags"], ["images", "latest", "other"])
        self.assertEqual(self.request("GET", "/stable/oci/demo/app/@/tags/latest")[0], 404)

    def test_scoped_token_and_basic_client(self):
        token = self.post("/tokens", {"repo": "images", "role": "publisher", "ttl_seconds": 600})
        self.auth = {}
        headers, _ = self.v2("GET", "/v2/", 401)
        self.assertTrue(headers.get("WWW-Authenticate"))
        self.auth = {"Authorization": "Bearer " + token["token"]}
        self.v2("GET", "/v2/")
        data = b"registry fixture"
        self.put_blob(data)
        basic = base64.b64encode(("owner:" + token["token"]).encode()).decode()
        self.auth = {"Authorization": "Basic " + basic}
        self.v2("GET", "/v2/")
        self.verify(ROOT + "/blobs/" + digest(data), data)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", type=Path, required=True, help="server-enabled pkgpod binary")
    options, remaining = parser.parse_known_args()
    options.bin = options.bin.resolve(strict=True)
    options.client_bin = None
    unittest.main(argv=[__file__, *remaining], verbosity=2)
