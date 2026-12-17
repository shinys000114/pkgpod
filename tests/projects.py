#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Review and resume project operations on a disposable local instance."""
import argparse
import json
from pathlib import Path
import unittest
from urllib.parse import urlsplit

import files


class Projects(files.Files):
    def save(self, name, data):
        path = self.root / name
        path.write_text(json.dumps(data))
        return path

    def test_projects(self):
        self.stop(self.process)
        self.assertEqual(len(self.cli("project", "presets")), 14)
        self.assertEqual([p["id"] for p in self.cli("project", "presets", "ubuntu")],
                         ["ubuntu", "ubuntu-ports"])
        example = self.cli("project", "example", "release")
        self.assertEqual(len(example["targets"]), 4)
        self.start()
        self.cli("repo", "create", "shared")
        targets = [dict(name=name, format="files", kind="hosted", action=action, members=[])
                   for name, action in [("shared", "link"), ("local", "create"), ("skip", "exclude")]]
        targets.append(dict(name="both", kind="group", format="files", action="create", members=["local", "shared"]))
        spec = dict(id="run1", project="backend", environment="test", targets=targets)
        path = self.save("input.json", spec)
        stale = self.cli("project", "preview", path)
        self.assertEqual(len(self.cli("repo", "list")), 1)
        self.assertEqual(self.cli("project", "list"), [])
        for name in ["shared", "local"]:
            data = self.root / name
            data.write_text(name)
            self.cli("file", "publish", name, "--put", f"{name}.txt={data}",
                     "--put", f"common.txt={data}",
                     "--expected-version", "0", "--request-id", "v1")
            if name == "shared":
                self.cli("project", "apply", self.save("stale.json", stale), status=3)
                self.assertEqual(len(self.cli("repo", "list")), 1)
                plan = self.cli("project", "preview", path)
                planfile = self.save("plan.json", plan)
                view = self.cli("project", "apply", planfile)
                self.assertEqual(view, self.cli("project", "apply", planfile))
                self.assertEqual({b["state"] for b in view["bindings"]}, {"ready", "pending_group"})
        self.restart()
        view = self.cli("project", "show", "run1")
        self.assertEqual([view], self.cli("project", "list", "--environment", "test"))
        group = {
            "name": "both",
            "members": [dict(repo=t, version=1) for t in ("shared", "local")],
            "preferred": [],
            "config": dict(
                version=0, format="files", suite="", components=[], architectures=[],
                host=urlsplit(self.url).netloc, prefix="both", key="", host_key=False,
                repo_key=False, central_key=False,
            ),
        }
        resume = ["project", "resume", "run1", self.save("group.json", group), "--public"]
        self.cli(*resume, status=3)
        self.restart()
        failed = self.cli("project", "apply", planfile)
        self.assertEqual(failed["plan"], plan)
        self.assertEqual([b["name"] for b in failed["bindings"] if b["state"] == "failed_group"],
                         ["both"])
        group["preferred"] = [dict(package="common.txt", repo="local")]
        group["config"]["host"] = urlsplit(self.url).netloc
        self.save("group.json", group)
        done = self.cli(*resume)
        self.assertEqual(done, self.cli(*resume))
        self.assertEqual(len(self.cli("repo", "list")), 3)
        self.assertEqual(self.request("GET", "/both/common.txt")[2], b"local")
        for name in ["shared", "local"]:
            self.assertEqual(self.request("GET", f"/both/{name}.txt")[2], name.encode())
        self.cli("project", "edit", "run1", "--base", "1", "--project", "Renamed",
                 "--environment", "qa", "--closed")
        self.assertEqual(self.cli("project", "list"), [])
        self.assertEqual(len(self.cli("project", "list", "--closed", "--project", "Renamed")), 1)
        self.assertEqual(len(self.cli("repo", "list")), 3)
        self.assertEqual(self.request("GET", "/both/local.txt")[2], b"local")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", type=Path, required=True)
    parser.add_argument("--client-bin", type=Path)
    files.options = parser.parse_args()
    result = unittest.TextTestRunner(verbosity=2).run(Projects("test_projects"))
    raise SystemExit(not result.wasSuccessful())
