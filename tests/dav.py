#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""WebDAV read-only protocol and rclone on private loopback test instances."""
import argparse
import base64
from email.utils import parsedate_to_datetime
from hashlib import sha256
import os
from pathlib import Path
import subprocess
import unittest
from urllib.parse import quote, urlsplit
from xml.etree import ElementTree as ET

import files
import identity


NAME = "릴리즈 & notes/read + 100% #1.txt"
REL = quote(NAME, safe="/")
FIRST, SECOND = b"initial build", b"new build"
LATEST = "/dav/builds/latest/"
PIN = "/dav/builds/versions/1/"
NS = {"D": "DAV:"}


def hrefs(body):
    return [tag.text for tag in ET.fromstring(body).findall("D:response/D:href", NS)]


class DAV(files.Files):
    def test_dav(self):
        self.cli("repo", "create", "builds")
        self.assertEqual(self.request("PROPFIND", LATEST, headers={"Depth": "1"})[0], 207)
        self.assertEqual(self.request("PROPFIND", PIN, headers={"Depth": "1"})[0], 404)
        for version, data in enumerate((FIRST, SECOND)):
            self.upload(data)
            put = [files.entry(NAME, data), files.entry("root.txt", data)]
            status, info = self.publish({"base": version, "request_id": f"dav-{version}", "put": put,
                                         "delete": []})
            self.assertIn(status, (200, 201))
            if version == 0:
                created = info["created_at"]

        status, headers, _ = self.request("OPTIONS", "/dav")
        self.assertEqual(status, 200)
        self.assertEqual(headers["DAV"], "1")
        self.assertEqual(set(headers["Allow"].split(", ")), {"OPTIONS", "GET", "HEAD", "PROPFIND"})
        for path, children in [
            ("/dav/", ["builds/"]),
            ("/dav/builds/", ["latest/", "versions/"]),
            ("/dav/builds/versions/", ["1/", "2/"]),
            (LATEST, ["root.txt", REL.split("/")[0] + "/"]),
            (PIN + REL.split("/")[0] + "/", [REL.split("/")[1]]),
        ]:
            status, _, body = self.request("PROPFIND", path, headers={"Depth": "1"})
            self.assertEqual(status, 207, body[:500])
            self.assertCountEqual(hrefs(body), [path] + [path + c for c in children])
        request = b'''<D:propfind xmlns:D="DAV:" xmlns:X="urn:example">
            <D:prop><D:displayname/><D:getcontentlength/><D:getetag/><X:other/></D:prop>
            </D:propfind>'''
        status, _, body = self.request("PROPFIND", PIN + REL, request, {"Depth": "0"})
        self.assertEqual(status, 207, body[:500])
        self.assertEqual(hrefs(body), [PIN + REL])
        tree = ET.fromstring(body)
        self.assertEqual(tree.find(".//D:displayname", NS).text, NAME.split("/")[1])
        self.assertEqual(tree.find(".//D:getcontentlength", NS).text, str(len(FIRST)))
        self.assertEqual(tree.find(".//D:getetag", NS).text, f'"{sha256(FIRST).hexdigest()}"')
        self.assertIsNone(tree.find(".//D:getlastmodified", NS))
        statuses = [s.text for s in tree.findall(".//D:status", NS)]
        self.assertEqual(statuses, ["HTTP/1.1 200 OK", "HTTP/1.1 404 Not Found"])
        self.assertEqual(self.request("PROPFIND", PIN, headers={"Depth": "infinity"})[0], 403)
        self.assertEqual(self.request("PROPFIND", PIN, b"<broken>", {"Depth": "0"})[0], 400)

        for method in ("PUT", "DELETE", "MOVE", "MKCOL", "PROPPATCH", "LOCK", "COPY"):
            status, headers, _ = self.request(method, LATEST + REL)
            self.assertEqual(status, 405)
            self.assertNotIn(method, headers["Allow"])
        self.assertEqual(self.request("GET", LATEST + REL)[2], SECOND)
        status, headers, data = self.request("HEAD", PIN + REL)
        self.assertEqual((status, data), (200, b""))
        self.assertEqual(headers["Content-Length"], str(len(FIRST)))
        self.assertEqual(parsedate_to_datetime(headers["Last-Modified"]).timestamp(), created)
        conditional = {"If-None-Match": headers["ETag"]}
        self.assertEqual(self.request("GET", PIN + REL, headers=conditional)[0], 304)
        if_match = {"If-Match": headers["ETag"]}
        self.assertEqual(self.request("GET", LATEST + REL, headers=if_match)[0], 412)
        partial = {"Range": "bytes=2-5", "If-Range": headers["ETag"]}
        self.assertEqual(self.request("GET", LATEST + REL, headers=partial)[2], SECOND)
        status, headers, data = self.request("GET", PIN + REL, headers=partial)
        self.assertEqual((status, data), (206, FIRST[2:6]))
        self.assertEqual(headers["Content-Range"], f"bytes 2-5/{len(FIRST)}")


class Authorised(identity.Identity):
    request = files.Files.request

    def test_scoped_reader(self):
        self.port = urlsplit(self.url).port
        owner = self.login("owner", self.password)
        for repo in ("builds", "private"):
            self.cli(owner, "repo", "create", repo)
        src = self.root / "input"
        for base, content in enumerate((FIRST, SECOND)):
            src.write_bytes(content)
            self.cli(owner, "file", "publish", "builds", "--put", f"{NAME}={src}",
                     "--expected-version", str(base), "--request-id", f"dav-{base}")
        token = self.cli(owner, "token", "create", "builds", "--role", "reader",
                         "--ttl-seconds", "600")["token"]
        token_id = self.cli(owner, "token", "list")[0]["id"]
        status, headers, _ = self.request("GET", LATEST + REL)
        self.assertEqual(status, 401)
        self.assertTrue(headers["WWW-Authenticate"].startswith("Basic "))
        basic = base64.b64encode(f"client:{token}".encode()).decode()
        status, _, body = self.request("PROPFIND", "/dav/", headers={
            "Depth": "1", "Authorization": "Basic " + basic})
        self.assertEqual(status, 207)
        self.assertEqual(hrefs(body), ["/dav/", "/dav/builds/"])
        auth = {"Authorization": "Bearer " + token}
        self.assertEqual(self.request("GET", PIN + REL, headers=auth)[2], FIRST)
        denied = self.request("PROPFIND", "/dav/private/", headers=dict(auth, Depth="1"))[0]
        self.assertIn(denied, (403, 404))
        if not options.skip_rclone:
            self.rclone(token)
        self.cli(owner, "token", "revoke", token_id)
        self.assertEqual(self.request("GET", PIN + REL, headers=auth)[0], 401)

    def rclone(self, token):
        env = {k: v for k, v in self.env.items() if not k.startswith("RCLONE_")}
        env.update(RCLONE_CONFIG_POD_TYPE="webdav", RCLONE_CONFIG_POD_VENDOR="other",
                   RCLONE_CONFIG_POD_URL=self.url + "/dav/", RCLONE_CONFIG_POD_BEARER_TOKEN=token)

        def run(*args):
            result = subprocess.run(["rclone", "--config", os.devnull, "--retries", "1",
                                     "--low-level-retries", "1", *args], cwd=self.root,
                                    env=env, timeout=30, capture_output=True)
            self.assertEqual(result.returncode, 0, result.stderr.decode().replace(token, "[hidden]"))
            return result.stdout

        self.assertEqual(run("lsf", "pod:").decode().splitlines(), ["builds/"])
        self.assertEqual(run("lsf", "pod:builds/latest", "-R", "--files-only").decode().splitlines(),
                         [NAME])
        data = run("cat", "pod:builds/latest/" + NAME, "--offset", "1", "--count", "4")
        self.assertEqual(data, SECOND[1:5])
        run("copy", "pod:builds/versions/1", "download")
        self.assertEqual((self.root / "download" / NAME).read_bytes(), FIRST)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", type=Path, required=True)
    parser.add_argument("--client-bin", type=Path)
    parser.add_argument("--skip-rclone", action="store_true",
                        help="Run HTTP checks alone if rclone is unavailable")
    options = parser.parse_args()
    options.bin = options.bin.resolve(strict=True)
    if options.client_bin:
        options.client_bin = options.client_bin.resolve(strict=True)
    files.options = identity.options = options
    tests = unittest.TestSuite([DAV("test_dav"), Authorised("test_scoped_reader")])
    if not unittest.TextTestRunner(verbosity=2).run(tests).wasSuccessful():
        raise SystemExit(1)
