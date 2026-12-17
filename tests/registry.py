# SPDX-License-Identifier: AGPL-3.0-only
"""Fixture for native clients consuming a local pinned distribution."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import unittest
from urllib.parse import urlsplit

import files


class Fixture(files.Files):
    def run_tool(self, *args, env=None, cwd=None):
        local = dict(os.environ, HOME=str(self.root), NO_PROXY="127.0.0.1,localhost",
                     no_proxy="127.0.0.1,localhost")
        if args[0] == "helm":
            # CI runners may set XDG or HELM paths outside the fixture HOME.
            for key in list(local):
                if key.startswith("HELM_"):
                    del local[key]
            for kind in ("CONFIG", "CACHE", "DATA"):
                local[f"HELM_{kind}_HOME"] = str(self.root / ".helm" / kind.lower())
        local.update(env or {})
        result = subprocess.run(args, cwd=cwd or self.root, env=local, text=True, timeout=120,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        self.assertEqual(result.returncode, 0, (result.stderr + result.stdout)[-3000:])
        return result.stdout

    def api(self, path, payload=None):
        status, _, body = self.request("GET" if payload is None else "POST", "/api/v1/" + path,
                                       None if payload is None else json.dumps(payload),
                                       {"Content-Type": "application/json"})
        self.assertIn(status, (200, 201), (path, body[:500]))
        return json.loads(body)

    def tearDown(self):
        if getattr(self, "proxy_name", None):
            name = self.proxy_name
            # Reads alone do not create versions. Sync checkpoints cached paths once.
            self.assertEqual(self.api("sources/" + name)["version"], 1)
            pinned = self.api("sources/" + name + "/sync", {"version": 1})
            self.assertGreater(pinned["files"], 0)
            self.assertEqual(pinned["version"], 2)
            self.assertEqual(self.api("sources/" + name + "/sync", {"version": 2})["version"], 2)
        super().tearDown()

    def publish_inputs(self, name, items):
        self.api("repos", {"name": name})
        entries = []
        for path, data in items:
            status, _, body = self.request("PUT", "/api/v1/blobs?repo=" + name, data,
                                           {"Content-Type": "application/octet-stream"})
            self.assertIn(status, (200, 201), body[:500])
            entry = files.entry(path, data)
            self.assertEqual(dict(json.loads(body), path=path), entry)
            entries.append(entry)
        self.api(f"repos/{name}/publish", {"base": 0, "request_id": "first",
                                            "put": entries, "delete": []})

    def reject_revision(self, name, path, payload, reason):
        """The Files revision may exist, but a rejected index must not replace the release."""
        endpoint = f"repos/{name}/distribution"
        before = self.api(endpoint)["config"]
        local = self.root / "next-archive"
        local.write_bytes(payload)
        revision = self.cli("file", "publish", name, "--expected-version", "1",
                            "--request-id", "revision", "--put", f"{path}={local}")
        self.assertEqual(revision["version"], 2)
        status, _, body = self.request("POST", "/api/v1/" + endpoint,
                                       json.dumps({**before, "version": 2}),
                                       {"Content-Type": "application/json"})
        self.assertEqual(status, 400, body[:500])
        self.assertIn(reason, json.loads(body)["detail"])
        self.assertEqual(self.api(endpoint)["config"], before)

    def distribute(self, format, archive, *, name=None, prefix=None, key=""):
        name = name or format
        prefix = name if prefix is None else prefix
        config = {
            "format": format, "version": 1, "suite": "", "components": [], "architectures": [],
            "key": key, "host": urlsplit(self.url).netloc, "prefix": prefix,
            "host_key": False, "repo_key": False, "central_key": False,
        }
        if getattr(files.options, "proxy", False):
            origin = Fixture()
            self.addCleanup(origin.doCleanups)
            origin.setUp()
            origin.publish_inputs(name, archive.items())
            origin.api(f"repos/{name}/distribution",
                       dict(config, host=urlsplit(origin.url).netloc))
            url = origin.url + "/" + (prefix + "/" if prefix else "")
            self.upstreams = [url]
            self.restart()
            self.proxy_origin = origin
            self.proxy_name = name
            self.assertEqual(self.cli("source", "create", name, "--mode", "proxy",
                                      "--format", format, "--host", urlsplit(self.url).netloc,
                                      "--url", url, "--prefix", prefix, "--public")["files"], 0)
        elif getattr(files.options, "group", False):
            # Split the native fixture between two pinned inputs. Single-file
            # fixtures exercise equivalent paths from two different origins.
            members = []
            items = sorted(archive.items())
            for index in range(2):
                repo = f"{name}-part{index}"
                self.publish_inputs(repo, items[index::2] or items[:1])
                members.append({"repo": repo, "version": 1})
            spec = {"name": name, "members": members, "preferred": [],
                    "config": {**config, "version": 0}}
            preview = self.api("groups/preview", spec)
            self.assertEqual(preview["conflicts"], 0)
            self.assertEqual(len(preview["choices"]), len(items))
            self.assertEqual(self.api("groups", spec)["preview"], preview)
            self.group_checked = True
        else:
            self.publish_inputs(name, archive.items())
            self.api(f"repos/{name}/distribution", config)
        return self.url + "/" + (prefix + "/" if prefix else "")


def main(cls):
    parser = argparse.ArgumentParser()
    parser.add_argument("--bin", type=Path, required=True)
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--proxy", action="store_true",
                       help="Resolve from a separate on-demand registry proxy")
    modes.add_argument("--group", action="store_true",
                        help="Run distribution fixtures through two pinned group members")
    args, names = parser.parse_known_args()
    args.bin = args.bin.resolve()
    args.client_bin = None
    files.options = args
    tests = [name for name in cls.__dict__ if name.startswith("test_")]
    cases = [cls(name) for name in (names or tests)]
    suite = unittest.TestSuite(cases)
    if not suite.countTestCases():
        raise SystemExit("Expected at least one client case")
    if not unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful():
        raise SystemExit(1)
    if args.group and any(not getattr(test, "group_checked", False) for test in cases):
        raise SystemExit("Every selected test must exercise the group fixture")
