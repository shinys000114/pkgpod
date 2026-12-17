#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Exercise pinned compiler, workflow, Linux fixture and binary evidence offline."""

from copy import deepcopy
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import tomllib
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import build_inputs
import ci_build
import linux_matrix
import package_matrix


class Inputs(unittest.TestCase):
    def test_build_selection(self):
        for branch, arch, days in (("dev", "both", 14), ("master", "both", 30),
                                   ("feature/cli", "amd64", 7), ("build/arm64/try", "arm64", 14)):
            self.assertEqual(ci_build.plan("push", "refs/heads/" + branch), (arch, days, ""))
        self.assertEqual(ci_build.plan("push", "refs/tags/v1.0.0-rc2"), ("both", 30, ""))
        self.assertEqual(ci_build.plan("pull_request", "refs/pull/1/merge"), ("none", 7, ""))
        sha = "a" * 40
        self.assertEqual(ci_build.plan("workflow_dispatch", "refs/heads/dev", "arm64", sha),
                         ("arm64", 14, sha))
        for arch, revision in (("invalid", sha), ("both", "HEAD"), ("amd64", sha + "\n")):
            with self.assertRaises(ValueError):
                ci_build.plan("workflow_dispatch", "refs/heads/dev", arch, revision)

    def test_download_checksums(self):
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp)
            artifact = output / "pkgpod-1.0.0-rc2.dev+git.123-cli-linux-amd64.deb"
            artifact.write_bytes(b"payload")
            ci_build.write_checksums(output)
            self.assertEqual((output / "SHA256SUMS").read_text(),
                             f"{hashlib.sha256(artifact.read_bytes()).hexdigest()}  {artifact.name}\n")

    def test_workflow(self):
        text = build_inputs.WORKFLOW.read_text()
        pins = tomllib.loads(build_inputs.PINS.read_text())
        self.assertEqual(build_inputs.check_workflow(text, pins), pins["actions"])
        checkout = pins["actions"]["actions/checkout"]
        for changed in (text.replace(checkout["commit"], "v7"),
                        text.replace(checkout["commit"], "f" * 40),
                        text.replace(pins["rust"], "stable")):
            with self.assertRaises(ValueError):
                build_inputs.check_workflow(changed, pins)

    def test_fixture_digests(self):
        self.assertEqual(set(linux_matrix.PINS), set(linux_matrix.OFFICIAL))
        for label in linux_matrix.OFFICIAL:
            name = linux_matrix.reference(label)
            self.assertRegex(name, r"^docker.io/library/\w+@sha256:[0-9a-f]{64}$")
            for arch in ["arm64", "amd64"]:
                with patch.object(linux_matrix.runtime, "inspect", return_value={}) as inspect:
                    linux_matrix.local(label, arch)
                    inspect.assert_called_once_with(name, arch)
        self.assertEqual(package_matrix.BUILDER.splitlines()[0],
                         "FROM " + linux_matrix.reference(package_matrix.BASE))

    def test_lock_and_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            lock = root / "lock.json"
            command = [sys.executable, "-B", ROOT / "tools/build_inputs.py"]
            subprocess.check_output([*command, "--before", lock])
            snapshot = json.loads(lock.read_bytes())
            changed = deepcopy(snapshot)
            changed["tools"]["CC"]["version"] = "different"
            with self.assertRaisesRegex(ValueError, "tools"):
                build_inputs.compare(changed, snapshot, False)
            with self.assertRaisesRegex(ValueError, "cargo_lock"):
                build_inputs.compare(dict(snapshot, cargo_lock_sha256="d"*64), snapshot, True)
            self.assertEqual(snapshot["composite_sha256"]["action.yml"],
                             hashlib.sha256((ROOT / "action.yml").read_bytes()).hexdigest())
            with self.assertRaisesRegex(ValueError, "composite_sha256"):
                build_inputs.compare(dict(snapshot, composite_sha256={}), snapshot, True)
            for variant in ("server", "cli"):
                (root / variant).write_bytes(variant.encode())
            actual = json.loads(subprocess.check_output(
                [*command, "--after", lock, "--require", lock, "--server-bin", root / "server",
                 "--client-bin", root / "cli"]))
            self.assertEqual(actual.pop("binary_sha256"),
                             {v: hashlib.sha256(v.encode()).hexdigest() for v in ("cli", "server")})
            self.assertEqual(snapshot, actual)


if __name__ == "__main__":
    unittest.main(verbosity=2)
