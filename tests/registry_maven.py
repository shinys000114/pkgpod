# SPDX-License-Identifier: AGPL-3.0-only
"""Maven 3 resolves a local extension and a transitive dependency without plugins."""
import json
from hashlib import sha1, sha256
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Thread
from urllib.parse import urlsplit
from io import BytesIO
from zipfile import ZipFile

import registry


class Maven(registry.Fixture):
    def artifacts(self):
        files = {}
        for artifact in ("core", "extension"):
            prefix = f"test/pkgpod/{artifact}/1.0/{artifact}-1.0"
            dependency = "" if artifact == "core" else """
                <dependencies><dependency><groupId>test.pkgpod</groupId>
                <artifactId>core</artifactId><version>1.0</version></dependency></dependencies>"""
            files[prefix + ".pom"] = f"""<project><modelVersion>4.0.0</modelVersion>
                <groupId>test.pkgpod</groupId><artifactId>{artifact}</artifactId>
                <version>1.0</version>{dependency}</project>""".encode()
            raw = BytesIO()
            with ZipFile(raw, "w") as jar:
                jar.writestr("META-INF/MANIFEST.MF", "Manifest-Version: 1.0\n\n")
                jar.writestr("marker", artifact)
            files[prefix + ".jar"] = raw.getvalue()

        return files

    def resolve(self, base, files, cache, *, credential=None):
        env = {"MAVEN_OPTS": f"-Duser.home={self.root}"}
        servers = ""
        if credential:
            env["FIXTURE_PASSWORD"] = credential
            servers = """<servers><server><id>fixture</id><username>fixture</username>
                <password>${env.FIXTURE_PASSWORD}</password></server></servers>"""
        (self.root / "settings.xml").write_text(f"""<settings>
            <localRepository>{self.root}/{cache}</localRepository>
            {servers}
            <mirrors><mirror><id>fixture</id><mirrorOf>*</mirrorOf>
            <url>{base}</url></mirror></mirrors></settings>""")
        (self.root / "pom.xml").write_text("""<project><modelVersion>4.0.0</modelVersion>
            <groupId>test.pkgpod</groupId><artifactId>consumer</artifactId><version>1.0</version>
            <build><extensions><extension><groupId>test.pkgpod</groupId>
            <artifactId>extension</artifactId><version>1.0</version></extension></extensions>
            </build></project>""")
        self.run_tool("mvn", "-B", "-C", "-s", "settings.xml", "validate", env=env)
        for path, body in files.items():
            self.assertEqual((self.root / cache / path).read_bytes(), body)

    def test_extension(self):
        files = self.artifacts()
        base = self.distribute("maven", files)
        self.resolve(base, files, "cache")
        meta = "/maven/test/pkgpod/extension/maven-metadata.xml"
        status, _, body = self.request("GET", meta)
        self.assertEqual(status, 200)
        self.assertIn(b"<release>1.0</release>", body)
        self.assertEqual(self.request("GET", meta + ".sha256")[2], sha256(body).hexdigest().encode())


    def test_metadata_free_proxy_group(self):
        files = self.artifacts()
        # This origin has no maven-metadata.xml or directory listings.
        objects = dict(files)
        for path, body in files.items():
            objects[path + ".sha1"] = sha1(body).hexdigest().encode()
            objects[path + ".sha256"] = sha256(body).hexdigest().encode()
        hits = []

        class Origin(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                key = self.path.removeprefix("/repository/")
                hits.append(key)
                if key not in objects:
                    self.send_error(404)
                    return
                self.send_response(200)
                self.send_header("Content-Length", str(len(objects[key])))
                self.end_headers()
                self.wfile.write(objects[key])

        upstream = ThreadingHTTPServer(("127.0.0.1", 0), Origin)
        self.addCleanup(upstream.server_close)
        worker = Thread(target=upstream.serve_forever, daemon=True)
        worker.start()
        self.addCleanup(worker.join)
        self.addCleanup(upstream.shutdown)
        self.upstreams = [f"http://127.0.0.1:{upstream.server_port}/repository/"]
        self.restart()
        host = urlsplit(self.url).netloc
        self.cli("source", "create", "remote", "--mode", "proxy", "--format", "maven",
                 "--host", host, "--prefix", "direct", "--url", self.upstreams[0], "--public")

        def group(op, version, *args):
            return self.cli("group", op, "combined", "--format", "maven", "--prefix", "public/maven",
                            "--host", host, "--expected-version", str(version), *args,
                            *(["--public"] if op == "publish" else []))

        self.cli("source", "create", "other", "--mode", "proxy", "--format", "npm",
                 "--host", host, "--prefix", "other", "--url", self.upstreams[0], "--public")
        live = ["--live-proxy", "remote"]
        preview = group("preview", 0, *live)
        self.assertEqual(preview["choices"], [])
        self.assertEqual(preview["input"]["live_proxy"], "remote")
        for invalid in ({"live_proxy": "other"}, {"members": [{"repo": "remote", "version": 1}]},
                        {"config": dict(preview["input"]["config"], format="files")}):
            body = json.dumps(dict(preview["input"], **invalid))
            status, _, _ = self.request("POST", "/api/v1/groups/preview", body,
                                        {"Content-Type": "application/json"})
            self.assertEqual(status, 400)
        first = group("publish", 0, *live)
        self.assertEqual(first["preview"], preview)
        self.assertEqual(first, group("publish", 0, *live))
        self.group_checked = True
        self.assertEqual(hits, [])
        # Start with the group. It must fetch cold paths directly without
        # consulting metadata, or requiring an initial proxy checkpoint.
        self.resolve(self.url + "/public/maven/", files, "live-cache")
        self.resolve(self.url + "/direct/", files, "direct-cache")
        for path, blob in files.items():
            self.assertEqual(hits.count(path), 1)
            for prefix in ("/direct/", "/public/maven/"):
                self.assertEqual(self.request("GET", prefix + path)[2], blob)
                self.assertEqual(self.request("HEAD", prefix + path)[0], 200)
                self.assertEqual(self.request("GET", prefix + path + ".sha256")[2],
                                 sha256(blob).hexdigest().encode())
        for prefix in ("/direct/", "/public/maven/"):
            self.assertEqual(self.request("GET", prefix + "test/pkgpod/core/maven-metadata.xml")[0], 404)
        self.assertEqual(self.api("sources/remote")["version"], 1)
        self.assertEqual(self.api("groups/combined"), first)
        self.assertEqual(self.api("repos/combined/files?version=1")["files"], [])

        # A pinned path overrides the fallback. Removing the live option
        # stops serving cached proxy-only paths in the next publication.
        local = "test/pkgpod/core/1.0/core-1.0.pom"
        other = "test/pkgpod/extension/1.0/extension-1.0.jar"
        content = b"<project><name>pinned</name></project>"
        for repo in ("left", "right"):
            self.publish_inputs(repo, [(local, content)])
        group("publish", 1, "--member", "left@1", *live)
        self.assertEqual(self.request("GET", "/public/maven/" + local)[2], content)
        self.assertEqual(self.request("GET", "/public/maven/" + other)[2], files[other])
        group("publish", 2, "--member", "left@1", "--member", "right@1")
        self.assertEqual(self.request("GET", "/public/maven/" + other)[0], 404)
        self.assertEqual(self.request("GET", "/direct/" + other)[2], files[other])
        self.assertEqual(self.api("groups/combined?version=1"), first)

        # A new publication can re-enable the proxy. After restarting, use
        # the original Host header because this fixture gets a new port.
        group("publish", 3, *live)
        self.restart()
        upstream.shutdown()
        self.assertEqual(self.request("GET", "/public/maven/" + other,
                                      headers={"Host": host})[2], files[other])
        self.assertEqual(self.request("GET", "/public/maven/" + other,
                                      headers={"Host": "elsewhere.test"})[0], 404)
        self.assertEqual(self.api("sources/remote/sync", {"version": 1})["version"], 2)
        self.assertEqual(self.api("groups/combined")["distribution"]["config"]["version"], 4)


if __name__ == "__main__":
    registry.main(Maven)
