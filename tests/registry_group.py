#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Publish pinned registry groups through the CLI and install from loopback."""

import io
import json
import tarfile
import os
import sys
import sqlite3
from contextlib import closing
from urllib.parse import urlsplit

import registry
from registry_pypi import wheel


class RegistryGroup(registry.Fixture):
    def put(self, name, archive, base=0):
        if base == 0:
            self.cli("repo", "create", name)
        command = ["file", "publish", name, "--expected-version", str(base),
                   "--request-id", f"input-{base}"]
        for index, (path, data) in enumerate(archive.items()):
            local = self.root / f"upload-{index}"
            local.write_bytes(data)
            command.extend(["--put", f"{path}={local}"])
        self.assertEqual(self.cli(*command)["version"], base + 1)

    def group(self, action, fmt, members, *, base=0, prefer=None, status=0):
        args = ["group", action, "combined", "--format", fmt, "--prefix", "combined",
                "--host", urlsplit(self.url).netloc, "--expected-version", str(base)]
        for member in members:
            args.extend(["--member", member])
        if prefer:
            args.extend(["--prefer", prefer])
        if action == "publish":
            args.append("--public")
        return self.cli(*args, status=status)

    def check_download(self, path, content):
        status, _, body = self.request("GET", "/combined/" + path)
        self.assertEqual(status, 200)
        self.assertEqual(body, content)

    def test_npm_pages(self):
        self.search_pages("npm", 250)

    def test_cargo_pages(self):
        self.search_pages("cargo", 100)

    def search_pages(self, fmt, size):
        def archive(name, chosen):
            if fmt == "npm":
                path = "package/package.json"
                raw = json.dumps({"name": name, "version": "1.0.0", "description": chosen}).encode()
            else:
                path = f"{name}-1.0.0/Cargo.toml"
                raw = f'[package]\nname="{name}"\nversion="1.0.0"\ndescription="{chosen}"'.encode()
            buf = io.BytesIO()
            with tarfile.open(mode="w:gz", fileobj=buf) as package:
                info = tarfile.TarInfo(path)
                info.size = len(raw)
                package.addfile(info, io.BytesIO(raw))
            return buf.getvalue()

        route = "-/v1/search" if fmt == "npm" else "api/v1/crates"

        def search(page, term="POD"):
            if fmt == "npm":
                path = f"{route}?text={term}&size={size}&from={page*size}"
            else:
                path = f"{route}?q={term}&per_page={size}&page={page+1}"
            status, _, raw = self.request("GET", "/combined/" + path)
            self.assertEqual(status, 200, raw[:128])
            result = json.loads(raw)
            if fmt == "npm":
                return result["total"], [hit["package"] for hit in result["objects"]]
            return result["meta"]["total"], result["crates"]

        suffix = ".tgz" if fmt == "npm" else ".crate"
        names = [f"pod-{i:03}" for i in range(size + 1)]
        shared = names[0] + suffix
        self.put("left", {name + suffix: archive(name, "first") for name in names[:size]})
        self.put("right", {shared: archive(names[0], "preferred")})
        for extra in (0, 1):
            if extra:
                self.put("right", {names[-1] + suffix: archive(names[-1], "next")}, base=1)
            self.group("publish", fmt, ["left@1", f"right@{extra+1}"], base=extra,
                       prefer=shared + "=right")
            first, hits = search(0)
            second, more = search(1)
            self.assertEqual((first, second, len(hits), len(more)), (size+extra, size+extra, size, extra))
            self.assertEqual(hits[0]["description"], "preferred")
            self.assertEqual([item["name"] for item in hits + more], names[:size+extra])
            self.assertEqual(search(2), (first, []))
            self.assertEqual(search(0, "absent"), (0, []))

        # A missing search object must never be reported as no matches.
        root = self.root / "data"
        with closing(sqlite3.connect(root / "catalog.sqlite")) as db:
            digest, = db.execute("SELECT f.sha256 FROM release_files f JOIN releases r "
                                 "ON r.id=f.release WHERE r.active=1 AND f.path=?",
                                 ("combined/" + route,)).fetchone()
        (root / "objects" / digest[:2] / digest).unlink()
        self.assertEqual(self.request("GET", "/combined/" + route)[0], 500)

    def test_npm_path_conflicts_and_pins(self):
        env = {"npm_config_update_notifier": "false", "npm_config_fetch_retries": "0",
               "npm_config_cache": str(self.root / "cache"), "npm_config_ignore_scripts": "true",
               "npm_config_audit": "false", "npm_config_fund": "false"}
        work = self.root / "work"
        work.mkdir()

        def pack(label):
            doc = {"name": "pkgpod-probe", "version": "1.0.0", "description": label}
            (work / "package.json").write_text(json.dumps(doc))
            raw = self.run_tool("npm", "pack", "--offline", "--json", cwd=work, env=env)
            path = work / json.loads(raw)[0]["filename"]
            data = path.read_bytes()
            path.unlink()
            return data

        source = "incoming/probe.tgz"
        public = "pkgpod-probe/-/pkgpod-probe-1.0.0.tgz"
        left, right = pack("left"), pack("right")
        self.put("left", {source: left})
        self.put("right", {source: right})
        members = ["left@1", "right@1"]
        preview = self.group("preview", "npm", members)
        self.assertEqual(preview, self.group("preview", "npm", members[::-1]))
        self.assertEqual(preview["conflicts"], 1)
        choice, = preview["choices"]
        self.assertEqual(choice["package"], source)
        self.assertIsNone(choice["selected"])
        self.assertEqual({x["repo"] for x in choice["candidates"]}, {"left", "right"})
        error = self.group("publish", "npm", members, status=3)
        self.assertEqual(error["code"], "group_conflict")
        self.assertEqual(self.cli("group", "list"), [])

        original = self.group("publish", "npm", members, prefer=source + "=right")
        self.assertEqual(original["distribution"]["config"]["version"], 1)
        self.assertEqual(original["preview"]["choices"][0]["selected"]["repo"], "right")
        self.check_download(public, right)
        self.put("right", {source: left}, base=1)
        self.check_download(public, right)
        error = self.group("publish", "npm", members[::-1], base=1, status=3)
        self.assertEqual(error["code"], "group_conflict")

        # Different input paths still cannot claim the same npm name and version.
        self.put("duplicate", {"other/probe.tgz": left})
        for action in ("preview", "publish"):
            error = self.group(action, "npm", ["duplicate@1", "right@1"], base=1, status=2)
            self.assertIn("duplicate npm release", error["message"])
        self.assertEqual(self.cli("group", "show", "combined"), original)
        self.check_download(public, right)

        consumer = self.root / "consumer"
        consumer.mkdir()
        (consumer / "package.json").write_text('{"name":"consumer","private":true}')
        env["npm_config_registry"] = self.url + "/combined/"
        self.run_tool("npm", "install", "pkgpod-probe", env=env, cwd=consumer)
        installed = consumer / "node_modules/pkgpod-probe/package.json"
        self.assertEqual(json.loads(installed.read_text())["description"], "right")

        # Both members now have the same bytes. No preferred source is needed.
        updated = self.group("publish", "npm", ["right@2", "left@1"], base=1)
        self.assertEqual(updated["distribution"]["config"]["version"], 2)
        self.assertEqual(updated["preview"]["conflicts"], 0)
        self.assertEqual(len(updated["preview"]["choices"]), 1)
        self.check_download(public, left)
        self.assertEqual(self.cli("group", "show", "combined", "--version", "1"), original)
        pinned = self.root / "pinned.tgz"
        self.cli("file", "download", "combined", source, "--repo-version", "1", "-o", pinned)
        self.assertEqual(pinned.read_bytes(), right)

    def test_people_group_upload_states(self):
        self.put("incoming", {"new": b"first"})
        self.put("stable", {"old": b"stable"})
        members = ["incoming@1", "stable@1"]
        self.group("publish", "files", members)

        def state(expected, target="incoming"):
            row, = [r for r in self.cli("people")["repositories"] if r["repo"] == "combined"]
            self.assertFalse(row["direct_upload"])
            self.assertEqual(row["write_target"], target)
            self.assertEqual(row["group_upload"], expected)

        state("read_only", "")
        self.cli("group", "publish", "combined", "--format", "files", "--prefix", "combined",
                 "--host", urlsplit(self.url).netloc, "--expected-version", "1", "--public",
                 "--member", members[0], "--member", members[1], "--write-target", "incoming")
        state("ready")
        policy = ("repo", "set-policy", "stable", "--approval-required")
        self.cli(*policy, "true")
        state("approval_required")
        self.cli(*policy, "false")
        settings = self.root / "settings.toml"
        for revision, archived in enumerate(("true", "false")):
            settings.write_text(f"base = {revision}\narchived = {archived}\n[rules]\n"
                                "immutable = false\nmax_file_bytes = 0\nrequired_paths = []\n")
            self.cli("repo", "set-settings", "incoming", "--file", settings)
            state("archived" if archived == "true" else "ready")
        self.put("incoming", {"newer": b"second"}, base=1)
        state("repin")

    def test_pypi_write_target(self):
        self.put("incoming", {"sample_pkg-1.0-py3-none-any.whl": wheel("sample_pkg", "1.0", "")})
        self.put("stable", {"local_lib-1.2-py3-none-any.whl": wheel("local_lib", "1.2", "")})
        config = ["group", "publish", "combined", "--format", "pypi", "--public",
                  "--host", urlsplit(self.url).netloc, "--prefix", "combined",
                  "--member", "incoming@1", "--member", "stable@1",
                  "--expected-version", "0", "--write-target", "incoming"]
        first = self.cli(*config)
        name = "sample_pkg-2.0-py3-none-any.whl"
        path = self.root / name
        op = ["group", "upload", "combined", "--public", "--expected-version", "1",
              "--request-id", "release-two", "--put", f"{name}={path}"]
        path.write_bytes(b"incomplete")
        self.cli(*op, status=2)
        self.assertEqual(self.cli("group", "show", "combined"), first)
        self.assertEqual(self.cli("status", "incoming")["version"], 1)
        path.write_bytes(wheel("sample_pkg", "2.0", "Requires-Dist: local-lib==1.2"))
        result = self.cli(*op)
        self.assertEqual(result, self.cli(*op))
        self.assertEqual(result["distribution"]["config"]["version"], 2)
        self.assertEqual(self.cli("status", "incoming")["version"], 2)
        self.assertEqual(self.cli("status", "stable")["version"], 1)
        self.assertEqual(self.cli("group", "show", "combined", "--version", "1"), first)
        target = self.root / "upgraded"
        self.run_tool(sys.executable, "-m", "pip", "--isolated", "--disable-pip-version-check",
                      "--no-cache-dir", "install", "--target", target, "--ignore-installed",
                      "--index-url", self.url + "/combined/simple/", "--only-binary=:all:",
                      "--retries", "0", "sample-pkg", env={"PIP_CONFIG_FILE": os.devnull})
        for package in ("sample_pkg-2.0", "local_lib-1.2"):
            self.assertTrue((target / f"{package}.dist-info/METADATA").is_file())

    def test_pypi_resolves_across_members(self):
        app = wheel("sample_pkg", "1.0", "Requires-Dist: local-lib==1.2")
        dep = wheel("local_lib", "1.2", "Requires-Python: >=3")
        self.put("application", {"incoming/sample_pkg-1.0-py3-none-any.whl": app})
        self.put("dependency", {"local_lib-1.2-py3-none-any.whl": dep})
        members = ["application@1", "dependency@1"]
        preview = self.group("preview", "pypi", members)
        self.assertEqual(preview["conflicts"], 0)
        self.assertEqual(self.group("publish", "pypi", members[::-1])["preview"], preview)
        self.check_download("packages/sample-pkg/sample_pkg-1.0-py3-none-any.whl", app)
        self.check_download("packages/local-lib/local_lib-1.2-py3-none-any.whl", dep)
        target = self.root / "installed"
        self.run_tool(sys.executable, "-m", "pip", "--isolated", "--disable-pip-version-check",
                      "--no-cache-dir", "install", "--target", target, "--ignore-installed",
                      "--index-url", self.url + "/combined/simple/", "--only-binary=:all:",
                      "--retries", "0", "Sample.Pkg", env={"PIP_CONFIG_FILE": os.devnull})
        for package in ("sample_pkg-1.0", "local_lib-1.2"):
            self.assertTrue((target / f"{package}.dist-info/METADATA").is_file())


if __name__ == "__main__":
    registry.main(RegistryGroup)
