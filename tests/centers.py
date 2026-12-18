#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Public and internal project pages, with disposable split loopback listeners."""
import argparse
from hashlib import sha256
from http.client import HTTPConnection
from io import BytesIO
import json
import os
from pathlib import Path
import secrets
import shutil
import tarfile
import unittest
from urllib.parse import urlsplit

import startup


class Centers(startup.Startup):
    def save(self, value):
        path = self.root / "input.json"
        path.write_text(json.dumps(value))
        return path

    def page(self, value, fails=False):
        return self.cli("project", "center", self.save(value), fails=fails)

    def test_centers(self):
        self.path.write_text(self.split)
        with self.serve() as (admin, public):
            host = urlsplit(public).netloc
            targets = [dict(name=name, action="create", kind="hosted", format="files", members=[])
                       for name in ["artifact", "internal-original"]]
            spec = dict(id="team", project="Internal name", environment="production", targets=targets)
            preview = self.cli("project", "preview", self.save(spec))
            self.cli("project", "apply", self.save(preview))
            content = self.root / "binary"
            content.write_bytes(b"release")
            self.cli("file", "publish", "artifact", "--expected-version", "0",
                     "--request-id", "first", "--put", f"product.bin={content}")
            self.cli("bundle", "create", "one", "--pin", "artifact@1")
            self.cli("channel", "promote", "latest", "--bundle", "one", "--expected-generation", "0")

            def deploy(version, prefix="packages", fails=False):
                self.cli("distribution", "publish", "artifact", "--version", str(version),
                         "--host", host, "--format", "files", "--prefix", prefix,
                         "--public", fails=fails)

            item = dict(repo="artifact", version=1, generation="", path="packages/product.bin",
                        label="Product 1", stage="stable", platform="Linux", architecture="amd64",
                        notes="Binary & checksum", bundle="one", channel="latest")
            spec = dict(id="sample", project="team", revision=0, title="Product downloads",
                        visibility="public", host=host, mount="downloads", items=[item])
            self.page(spec, fails=True)  # No public generation yet.
            deploy(1)
            item["generation"] = self.cli("distribution", "show", "artifact")["generation"]
            spec["items"].append(dict(item, label="Withdrawn", stage="withdrawn", architecture="arm64"))
            created = self.page(spec)
            self.assertEqual(self.cli("project", "centers"), [created])
            self.page(spec, fails=True)
            self.page(dict(spec, id="another"), fails=True)
            self.page(dict(spec, id="invalid", mount="v2"), fails=True)
            self.assertEqual(startup.get(admin, "/downloads/")[0], 404)
            self.assertEqual(startup.get(public, "/api/v1/centers")[0], 404)
            self.assertEqual(startup.get(public, "/v2/")[0], 200)
            self.assertEqual(startup.get(public, "/packages/product.bin"), (200, b"release"))
            status, body = startup.get(public, "/downloads/")
            self.assertEqual(status, 200)
            self.assertIn(sha256(b"release").hexdigest().encode(), body)
            self.assertIn("채널 추천".encode(), body)
            self.assertEqual(body.count(b'class="get"'), 1)
            self.assertNotIn(b"Internal name", body)
            self.assertNotIn(b"internal-original", body)
            self.page(dict(spec, id="home", mount=""))
            self.assertEqual(startup.get(public, "/"), (200, body))
            self.assertNotEqual(startup.get(admin, "/")[1], body)
            deploy(1, prefix="downloads", fails=True)
            self.assertEqual(startup.get(public, "/packages/product.bin"), (200, b"release"))
            if options.browser:
                self.browser(admin, public)

            content.write_bytes(b"next")
            self.cli("file", "publish", "artifact", "--expected-version", "1",
                     "--request-id", "next", "--put", f"product.bin={content}")
            self.cli("bundle", "create", "two", "--pin", "artifact@2")
            self.cli("channel", "promote", "latest", "--bundle", "two", "--expected-generation", "1")
            self.assertNotIn("채널 추천".encode(), startup.get(public, "/")[1])
            deploy(2)
            self.assertIn("현재 공개 중인 배포물이 없습니다".encode(), startup.get(public, "/")[1])
            self.assertEqual(startup.get(public, "/packages/product.bin"), (200, b"next"))
            self.page(dict(created, visibility="closed"))
            self.assertEqual(startup.get(public, "/downloads/")[0], 404)
            self.assertEqual(startup.get(public, "/packages/product.bin"), (200, b"next"))
        with self.serve():
            self.assertEqual(len(self.cli("project", "centers")), 3 if options.browser else 2)

    def browser(self, admin, public):
        from playwright.sync_api import expect, sync_playwright
        with sync_playwright() as driver:
            browser = driver.chromium.launch(executable_path=os.getenv("CHROMIUM") or shutil.which("chromium"))
            try:
                page = browser.new_page(locale="ko-KR", permissions=["clipboard-read", "clipboard-write"])
                page.set_default_timeout(10000)
                page.goto(public + "/downloads/")
                expect(page.get_by_role("article")).to_have_count(2)
                page.get_by_role("combobox", name="아키텍처").select_option("arm64")
                expect(page.get_by_role("link")).to_have_count(0)
                page.get_by_role("combobox", name="아키텍처").select_option("amd64")
                page.get_by_role("button", name="해시 복사").click()
                self.assertEqual(page.evaluate("navigator.clipboard.readText()"), sha256(b"release").hexdigest())
                with page.expect_download() as download:
                    page.get_by_role("link", name="product.bin 받기").click()
                self.assertEqual(download.value.path().read_bytes(), b"release")
                page.set_viewport_size({"width": 360, "height": 740})
                self.assertTrue(page.evaluate("document.documentElement.scrollWidth <= innerWidth"))
                picker = page.locator("#language").element_handle()
                page.locator("#language").select_option("en")
                expect(page.get_by_role("combobox", name="Architecture")).to_have_value("amd64")
                page.get_by_role("link", name="Download product.bin").first.wait_for()
                page.get_by_role("button", name="Copy hash").first.wait_for()
                page.locator("#language").select_option("ko")
                expect(page.get_by_role("combobox", name="아키텍처")).to_have_value("amd64")
                self.assertTrue(picker.evaluate("node => node.isConnected"))
                page.goto(admin + "/#/@/projects")
                page.get_by_role("button", name="페이지 추가").click()
                dialog = page.get_by_role("dialog")
                dialog.get_by_role("button", name="공개 배포 추가").click()
                editor = dialog.get_by_label("페이지 JSON")
                value = json.loads(editor.input_value())
                self.assertTrue(value["items"][0]["generation"])
                value.update(id="docs", mount="downloads/docs", host=urlsplit(public).netloc, title="Docs")
                value["items"][0]["path"] = "packages/product.bin"
                editor.fill(json.dumps(value))
                dialog.get_by_role("checkbox").check()
                dialog.get_by_role("button", name="페이지 저장").click()
                expect(page.get_by_role("link", name="Docs")).to_be_visible()
                self.assertIn(b"product.bin", startup.get(public, "/downloads/docs/")[1])
                self.page(dict(value, visibility="closed", revision=1))
            finally:
                browser.close()

    def test_guide(self):
        with self.serve(split=False) as (url, _):
            host = urlsplit(url).netloc
            targets = [dict(name="private-id", action="create", kind="hosted", format="npm", members=[])]
            plan = self.cli("project", "preview", self.save(dict(id="sample", project="Example",
                            environment="", targets=targets)))
            self.cli("project", "apply", self.save(plan))
            archive = self.root / "demo-1.0.0.tgz"
            with tarfile.open(archive, mode="w:gz") as out:
                manifest = b'{"name":"demo","version":"1.0.0"}'
                entry = tarfile.TarInfo("package/package.json")
                entry.size = len(manifest)
                out.addfile(entry, BytesIO(manifest))
            self.cli("file", "publish", "private-id", "--expected-version", "0", "--request-id",
                     "npm1", "--put", f"demo-1.0.0.tgz={archive}")
            self.cli("distribution", "publish", "private-id", "--version", "1", "--host", host,
                     "--format", "npm", "--prefix", "npm", "--public")
            release = self.cli("distribution", "show", "private-id")
            item = dict(repo="private-id", version=1, path="", generation=release["generation"],
                        label="Demo 1.0.0", stage="preview", platform="Node.js", architecture="All",
                        notes="Test package", bundle="", channel="")
            page = dict(id="npm", revision=0, visibility="public", title="Packages", host=host,
                        project="sample", mount="downloads/npm", items=[item])
            self.page(dict(page, mount=""), fails=True)
            self.page(page)
            status, body = startup.get(url, "/downloads/npm/")
            self.assertEqual(status, 200)
            self.assertIn(b"npm install --registry", body)
            self.assertNotIn(b"private-id", body)
            self.assertEqual(startup.get(url, "/npm/demo")[0], 200)
            self.assertEqual(startup.get(url, "/")[0], 200)

    def test_internal(self):
        self.path.write_text(self.split)
        password = secrets.token_urlsafe(24)
        self.cli("init", "--admin", "operator", "--password-stdin", stdin=password+"\n")
        with self.serve(dev=False) as (admin, public):
            def login(who, pw):
                return self.cli("login", "--name", who, "--password-stdin", stdin=pw+"\n")["token"]
            self.env["PKGPOD_TOKEN"] = login("operator", password)
            user_password = secrets.token_urlsafe(24)
            self.cli("user", "create", "reader", "--password-stdin", stdin=user_password+"\n")
            targets = [dict(name=n, action="create", kind="hosted", format="files", members=[])
                       for n in ("visible", "other")]
            plan = self.cli("project", "preview", self.save(dict(id="team", project="Team",
                            environment="qa", targets=targets)))
            self.cli("project", "apply", self.save(plan))
            local = self.root / "data.txt"
            items = []
            for name in ("visible", "other"):
                local.write_text(name)
                self.cli("file", "publish", name, "--expected-version", "0", "--request-id",
                         "first", "--put", f"file.txt={local}")
                items.append(dict(repo=name, version=1, generation="", path="file.txt", label=name,
                                  stage="stable", platform="Linux", architecture="amd64", notes="",
                                  bundle="", channel=""))
            self.page(dict(id="qa", project="team", title="QA", revision=0, visibility="internal",
                           host="", mount="", items=items))
            self.cli("repo", "set-grants", "visible", "--grant", "user:reader:reader")
            token = login("reader", user_password)
            route = "/api/v1/centers/qa/page"
            self.assertEqual(startup.get(admin, route)[0], 401)
            self.assertEqual(startup.get(public, route)[0], 404)
            def read(path):
                conn = HTTPConnection("127.0.0.1", urlsplit(admin).port, timeout=15)
                try:
                    conn.request("GET", path, headers={"Authorization": "Bearer " + token})
                    response = conn.getresponse()
                    return response.status, response.read()
                finally:
                    conn.close()
            status, html = read(route)
            self.assertEqual(status, 200)
            self.assertIn(b">visible</h2>", html)
            self.assertNotIn(b">other</h2>", html)
            self.assertEqual(read("/api/v1/repos/visible/download?version=1&path=file.txt"), (200, b"visible"))
            self.cli("repo", "set-grants", "visible", "--grant", "user:operator:reader")
            self.assertEqual(read(route)[0], 404)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", required=True, type=Path)
    parser.add_argument("--browser", action="store_true")
    options = parser.parse_args()
    startup.binary = options.bin.resolve()
    suite = unittest.TestSuite([Centers("test_centers"), Centers("test_guide"), Centers("test_internal")])
    raise SystemExit(not unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful())
