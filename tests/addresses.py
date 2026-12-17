#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Move a public distribution between disposable loopback addresses."""
import argparse
from http.client import HTTPConnection
from io import BytesIO
import json
import os
from pathlib import Path
import shutil
import subprocess
import tarfile
import unittest
from urllib.parse import urlsplit

import startup


class Addresses(startup.Startup):
    def setUp(self):
        super().setUp()
        self.path.write_text(self.split)

    def publish(self, version, host="old.test", prefix="old", repo="artifact", fails=False):
        return self.cli("distribution", "publish", repo, "--version", str(version),
                        "--host", host, "--format", "files", "--prefix", prefix,
                        "--public", fails=fails)

    def upload(self, version=1, repo="artifact"):
        path = self.root / "file"
        path.write_text(f"body {version}")
        self.cli("file", "publish", repo, "--expected-version", str(version - 1),
                 "--request-id", f"v{version}", "--put", f"file.txt={path}")

    def address(self, action=None, old=False, preview=None, fails=False,
                host="new.test", prefix="new"):
        if old:
            host, prefix = "old.test", "old"
        args = ["distribution", "address", "artifact", "--host", host, "--prefix", prefix]
        if action:
            plan = preview or self.cli(*args)
            args.extend(["--action", action, "--generation", plan["generation"],
                         "--revision", str(plan["revision"])])
        return self.cli(*args, fails=fails)

    def read(self, server, old=False, method="GET", path="file.txt", root=False, **headers):
        host, prefix = ("old.test", "old/") if old else ("new.test", "new/")
        if root:
            prefix = ""
        conn = HTTPConnection("127.0.0.1", urlsplit(server).port, timeout=10)
        try:
            conn.request(method, f"/{prefix}{path}", headers=dict(Host=host, **headers))
            response = conn.getresponse()
            return response.status, response.read(), response.getheader("ETag")
        finally:
            conn.close()

    def test_move(self):
        with self.serve() as (admin, public):
            self.cli("repo", "create", "artifact")
            self.upload()
            first = self.publish(1)
            old = self.read(public, old=True)
            self.assertEqual(old[:2], (200, b"body 1"))
            before = self.address()
            self.assertFalse(before["blocked"])
            self.assertEqual(before["revision"], 0)
            self.assertEqual(before["origin"]["prefix"], "old")
            self.assertTrue(before["addresses"][0]["last_used"])
            self.assertEqual(self.read(public)[0], 404)
            self.assertTrue(self.address(host="old.test", prefix="old/sub")["blocked"])
            self.address("stage", host="old.test", prefix="old/sub", fails=True)
            staged = self.address("stage", preview=before)
            self.assertEqual(staged["addresses"][1]["state"], "candidate")
            self.address("stage", preview=before, fails=True)
            self.address("promote", fails=True)
            self.address("retire", old=True, fails=True)
            self.assertEqual(self.read(admin)[0], 404)
            self.assertEqual(self.read(public), old)
            self.assertEqual(self.read(public, method="HEAD"), (200, b"", old[2]))
            self.assertEqual(self.read(public, Range="bytes=2-"), (206, b"dy 1", old[2]))
            self.assertEqual(self.cli("distribution", "install", "artifact")["distribution"], first)

            self.upload(2)
            self.assertEqual(self.read(public), old)
            self.publish(2, host="new.test", prefix="new", fails=True)
            self.publish(2)
            self.address("promote", preview=staged, fails=True)
            self.address("promote", fails=True)
            self.assertEqual(self.read(public), self.read(public, old=True))
            self.assertEqual(self.read(public)[:2], (200, b"body 2"))
            primary = self.address("promote")
            self.assertEqual(primary["repo_id"], before["repo_id"])
            self.assertEqual(primary["addresses"][0]["host"], "new.test")
            self.assertEqual(primary["addresses"][1]["state"], "compatible")
            guide = self.cli("distribution", "install", "artifact")
            self.assertIn("http://new.test/new/", guide["commands"])
            self.assertEqual(self.cli("distribution", "list"), [guide["distribution"]])
            self.assertEqual(self.cli("distribution", "show", "artifact")["config"]["host"], "old.test")
            self.assertEqual(self.read(public), self.read(public, old=True))
        with self.serve() as (_, public):
            self.assertEqual(self.read(public), self.read(public, old=True))
            self.address("retire", old=True)
            self.assertEqual(self.read(public, old=True)[0], 404)
            self.assertEqual(self.read(public)[:2], (200, b"body 2"))
            self.assertTrue(self.address(old=True)["blocked"])
            self.address("stage", old=True, fails=True)
            self.cli("repo", "create", "another")
            self.upload(repo="another")
            for host, prefix in [("old.test", "old"), ("old.test", ""), ("new.test", "new/sub")]:
                self.publish(1, host, prefix, "another", fails=True)
            self.upload(3)
            self.publish(3)
            self.assertEqual(self.read(public, old=True)[0], 404)
            self.assertEqual(self.read(public)[:2], (200, b"body 3"))

    def test_subdomains(self):
        def change(host, action=None):
            return self.address(action, host=host, prefix="")

        with self.serve() as (_, public):
            self.cli("repo", "create", "artifact")
            self.upload()
            self.publish(1, prefix="")
            initial = change("new.test", "stage")
            self.assertEqual(self.read(public, root=True, old=True)[:2], (200, b"body 1"))
            self.assertEqual(self.read(public, root=True)[:2], (200, b"body 1"))
            for host in ["new.test", "old.test", "new.test"]:
                preferred = change(host, "promote")
                self.assertEqual(preferred["addresses"][0]["host"], host)
            change("old.test", "retire")
            self.assertEqual(self.read(public, root=True, old=True)[0], 404)

        backup, restored = self.root / "backup", self.root / "restored"
        self.cli("backup", "--data-dir", self.data, "--output", backup)
        self.cli("verify-backup", "--input", backup)
        self.cli("restore", "--input", backup, "--data-dir", restored)
        self.path.write_text(self.split.replace(str(self.data), str(restored)))
        with self.serve() as (_, public):
            self.assertEqual(self.read(public, root=True, old=True)[0], 404)
            self.assertEqual(self.read(public, root=True)[:2], (200, b"body 1"))
            plan = change("old.test")
            self.assertEqual(plan["repo_id"], initial["repo_id"])
            self.assertEqual(plan["addresses"][0]["host"], "new.test")
            self.assertTrue(plan["blocked"])

    def test_absolute(self):
        with self.serve() as (_, public):
            self.cli("repo", "create", "artifact")
            path = self.root / "example.tgz"
            with tarfile.open(path, mode="w:gz") as archive:
                data = b'{"name":"example","version":"1.0.0"}'
                entry = tarfile.TarInfo("package/package.json")
                entry.size = len(data)
                archive.addfile(entry, BytesIO(data))
            self.cli("file", "publish", "artifact", "--expected-version", "0",
                     "--request-id", "initial", "--put", f"example.tgz={path}")
            self.cli("distribution", "publish", "artifact", "--version", "1", "--host", "old.test",
                     "--format", "npm", "--prefix", "old", "--public")
            self.assertTrue(self.address("stage")["origin_required"])
            status, data, _ = self.read(public, path="example")
            self.assertEqual(status, 200)
            tarball = json.loads(data)["versions"]["1.0.0"]["dist"]["tarball"]
            self.assertTrue(tarball.startswith("http://old.test/old/"))
            self.address("promote")
            self.address("retire", old=True, fails=True)
            self.assertEqual(self.read(public, old=True, path="example")[1], data)

    def test_apt(self):
        import apt
        import key_routes
        with self.serve() as (admin, public):
            host = urlsplit(public).netloc
            arch = subprocess.check_output(["dpkg", "--print-architecture"], text=True).strip()
            self.filename = f"pkgpod-route_1.0-1_{arch}.deb"
            self.package = apt.package(self.root, "pkgpod-route", arch, "test")
            path = self.root / self.filename
            path.write_bytes(self.package)
            self.cli("repo", "create", "artifact")
            self.cli("file", "publish", "artifact", "--expected-version", "0",
                     "--request-id", "initial", "--put", f"pool/main/{self.filename}={path}")
            self.port = urlsplit(admin).port
            apt.Apt.api(self, "keys", {"id": "test", "uid": "Local Test <test@example.test>"})
            self.cli("distribution", "publish", "artifact", "--version", "1", "--host", host,
                     "--format", "deb", "--prefix", "old", "--public", "--architecture", arch,
                     "--key", "test", "--repo-key")
            self.address("stage", host=host)
            for suffix in ["/dists/stable/InRelease", "/key.asc", "/pool/main/" + self.filename]:
                old = startup.get(public, "/old" + suffix)
                self.assertEqual(old[0], 200)
                self.assertEqual(startup.get(public, "/new" + suffix), old)
            self.address("promote", host=host)
            self.address("retire", host=host, prefix="old")
            guide = self.cli("distribution", "install", "artifact")
            self.assertEqual(guide["key_url"], public + "/new/key.asc")
            self.assertEqual(startup.get(public, "/old/key.asc")[0], 404)
            ring = startup.get(public, "/new/key.asc")[1]
            self.fingerprints = lambda data: key_routes.KeyRoutes.fingerprints(self, data)
            key_routes.KeyRoutes.refresh(self, "client", guide, ring)

    def test_center(self):
        with self.serve() as (admin, public):
            path = self.root / "spec.json"

            def save(data):
                path.write_text(json.dumps(data))
                return path

            target = dict(name="artifact", action="create", kind="hosted", format="files", members=[])
            spec = dict(id="team", project="Demo", environment="production", targets=[target])
            self.cli("project", "apply", save(self.cli("project", "preview", save(spec))))
            self.upload()
            release = self.publish(1)
            item = dict(repo="artifact", version=1, generation=release["generation"],
                        path="old/file.txt", label="Test", stage="stable", platform="Linux",
                        architecture="amd64", notes="", bundle="", channel="")
            page = dict(id="demo", project="team", revision=0, title="Demo", visibility="public",
                        host=urlsplit(public).netloc, mount="downloads", items=[item])
            self.cli("project", "center", save(page))
            self.assertTrue(self.address(host=page["host"], prefix="downloads")["blocked"])
            self.assertIn(b"old.test/old/file.txt", startup.get(public, "/downloads")[1])
            if options.browser:
                self.browser(admin, public)
            else:
                self.address("stage")
                self.read(public)
                self.address("promote")
            self.assertIn(b"new.test/new/file.txt", startup.get(public, "/downloads")[1])

    def browser(self, admin, public):
        from playwright.sync_api import expect, sync_playwright
        with sync_playwright() as driver:
            browser = driver.chromium.launch(executable_path=os.getenv("CHROMIUM") or shutil.which("chromium"))
            try:
                page = browser.new_page(locale="ko-KR")
                page.set_default_timeout(10000)
                page.goto(admin + "/#/artifact/distribution")
                dialog = page.get_by_role("dialog")
                for action in ["읽기 주소 추가", "기본 안내로 승격"]:
                    page.get_by_role("button", name="주소 이전 검토").click()
                    dialog.get_by_label("검토할 호스트와 포트").fill("new.test")
                    dialog.get_by_label("검토할 경로").fill("new")
                    dialog.get_by_role("button", name="이전 영향 확인").click()
                    expect(dialog).to_contain_text("old.test/old/")
                    dialog.get_by_role("button", name=action).click()
                    dialog.get_by_role("checkbox").check()
                    dialog.get_by_role("button", name=action).click()
                    expect(dialog).not_to_be_visible()
                    self.assertEqual(self.read(public)[0], 200)
                expect(page.locator("main")).to_contain_text("new.test/new/")
            finally:
                browser.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", required=True, type=Path)
    parser.add_argument("--browser", action="store_true")
    parser.add_argument("--apt", action="store_true")
    options = parser.parse_args()
    startup.binary = options.bin.resolve()
    suite = unittest.TestSuite([Addresses("test_move"), Addresses("test_center"),
                                Addresses("test_absolute"), Addresses("test_subdomains")])
    if options.apt:
        suite.addTest(Addresses("test_apt"))
    raise SystemExit(not unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful())
