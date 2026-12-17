#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Use npm and Maven against the authenticated view of a local Files repository."""

import argparse
import json
from pathlib import Path
import secrets
import subprocess
import unittest
from urllib.parse import urlsplit

import identity
from registry_maven import Maven


class Packages(identity.Identity):
    def setUp(self):
        super().setUp()
        self.owner = self.login("owner", self.password)
        password = secrets.token_urlsafe(24)
        self.cli(self.owner, "user", "create", "builder", "--password-stdin", password=password)
        self.user = self.login("builder", password)
        self.cli(self.owner, "team", "create", "writers")
        self.cli(self.owner, "team", "set-members", "writers", "--member", "builder")
        self.cli(self.owner, "repo", "create", "builds")
        self.base = self.url + "/_packages/builds/"

    def grant(self, selector, expected, *, team=True):
        subject = "team:writers" if team else "user:builder"
        rules = self.cli(self.owner, "repo", "set-paths", "builds", "--revision", "0",
                         "--package-grant", f"{subject}:publisher:{selector}")
        self.assertEqual([row["prefix"] for row in rules["grants"]], [expected])
        return self.cli(self.user, "token", "create", "builds", "--role", "publisher",
                        "--ttl-seconds", "600")["token"]

    def publish(self, token, files, version=0):
        cmd = ["file", "publish", "builds", "--request-id", f"release-{version}",
               "--expected-version", str(version)]
        for n, (path, raw) in enumerate(files.items()):
            local = self.root / f"input-{n}"
            local.write_bytes(raw)
            cmd.extend(["--put", f"{path}={local}"])
        self.assertEqual(self.cli(token, *cmd)["version"], version + 1)

    def run_tool(self, *args, env=None, cwd=None):
        local = dict(self.env, HOME=str(self.root))
        local.update(env or {})
        proc = subprocess.run(args, cwd=cwd or self.root, env=local, text=True, timeout=150,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        # Keep the client's settings and HTTP output in the temporary directory.
        self.assertEqual(proc.returncode, 0, f"{args[0]} {args[-1]} failed")
        return proc.stdout

    def test_private_delegated_maven(self):
        root = "private/maven/test/pkgpod/@"
        self.grant("maven:test.pkgpod", root)
        args = ["token", "delegate", "--repo", "builds", "--team", "writers",
                "--package", "maven:test.pkgpod"]
        publisher = self.cli(self.user, *args, "--name", "publish", "--allow", "artifact.create")
        reader = self.cli(self.user, *args, "--name", "resolve", "--type", "package")
        artifacts = Maven.artifacts(self)
        self.publish(publisher["token"], {k.replace("test/pkgpod", root, 1): v for k, v in artifacts.items()})
        Maven.resolve(self, self.base + "maven/", artifacts, "installed", credential=reader["token"])

    def test_private_delegated_npm(self):
        name = "@demo/sample"
        self.grant("npm:@demo", "private/npm/@demo")
        args = ["token", "delegate", "--repo", "builds", "--team", "writers", "--package", "npm:" + name]
        publisher = self.cli(self.user, *args, "--name", "publish", "--allow", "artifact.create")
        reader = self.cli(self.user, *args, "--name", "resolve", "--type", "package")
        self.publish(publisher["token"], {f"private/npm/{name}/item.tgz": self.npm_archive(name, "1.1.0")})
        self.install(reader["token"], name, "1.1.0")

    def test_private_maven(self):
        root = "private/maven/test/pkgpod/@"
        token = self.grant("maven:test.pkgpod", root)
        artifacts = Maven.artifacts(self)
        self.publish(token, {k.replace("test/pkgpod", root, 1): v for k, v in artifacts.items()})
        Maven.resolve(self, self.base + "maven/", artifacts, "installed", credential=token)

    def npm_archive(self, name, version):
        work = self.root / ("archive-" + version)
        work.mkdir()
        (work / "package.json").write_text(json.dumps({"name": name, "version": version}))
        packed = self.run_tool("npm", "pack", "--offline", "--json", "--ignore-scripts", cwd=work,
                               env={"npm_config_update_notifier": "false"})
        return (work / json.loads(packed)[0]["filename"]).read_bytes()

    def install(self, token, name, version):
        project = self.root / ("project-" + version)
        project.mkdir()
        url = self.base + "npm/"
        (project / ".npmrc").write_text(
            f"registry={url}\n//{urlsplit(url).netloc}/_packages/builds/npm/:_authToken=$" +
            "{FIXTURE_PASSWORD}\nignore-scripts=true\naudit=false\nfund=false\nfetch-retries=0\n")
        (project / "package.json").write_text('{"name":"consumer","private":true}')
        env = {"FIXTURE_PASSWORD": token, "npm_config_update_notifier": "false",
               "npm_config_cache": str(project / "npm-cache")}
        results = json.loads(self.run_tool("npm", "search", "--json", "sample", cwd=project, env=env))
        self.assertEqual([(row["name"], row["version"]) for row in results], [(name, version)])
        self.run_tool("npm", "install", name, cwd=project, env=env)
        doc = json.loads((project / "node_modules" / name / "package.json").read_text())
        self.assertEqual((doc["name"], doc["version"]), (name, version))
        lock = json.loads((project / "package-lock.json").read_text())
        self.assertTrue(lock["packages"]["node_modules/" + name]["resolved"].startswith(url))

    def test_private_npm_replacement(self):
        name = "sample"
        token = self.grant("npm:sample", "private/npm/sample")
        for head, version in enumerate(["1.0.0", "1.0.1"]):
            self.publish(token, {"private/npm/sample/item.tgz": self.npm_archive(name, version)}, head)
            self.install(token, name, version)

    def test_private_npm_scope(self):
        name = "@demo/sample"
        token = self.grant("npm:@demo", "private/npm/@demo")
        self.publish(self.owner, {"private/npm/@other/sample/archive.tgz":
                                  self.npm_archive("@other/sample", "1.0.0")})
        self.publish(token, {f"private/npm/{name}/item.tgz": self.npm_archive(name, "1.1.0")}, 1)
        self.install(token, name, "1.1.0")

    def test_private_npm_package(self):
        name = "@demo/sample"
        token = self.grant("npm:" + name, "private/npm/" + name, team=False)
        self.publish(self.owner, {"private/npm/@demo/sample-app/old.tgz":
                                  self.npm_archive("@demo/sample-app", "1.0.0")})
        self.publish(token, {f"private/npm/{name}/item.tgz": self.npm_archive(name, "1.2.0")}, 1)
        self.install(token, name, "1.2.0")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", type=Path, required=True)
    parser.add_argument("--client-bin", type=Path)
    identity.options, rest = parser.parse_known_args()
    identity.options.bin = identity.options.bin.resolve(strict=True)
    if identity.options.client_bin:
        identity.options.client_bin = identity.options.client_bin.resolve(strict=True)
    loader = unittest.TestLoader()
    loader.testMethodPrefix = "test_private_"
    unittest.main(argv=[__file__, *rest], verbosity=2, testLoader=loader)
