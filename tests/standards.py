#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Exercise versioned templates and per-repository publish policies through the CLI."""

import argparse
import json
from pathlib import Path
import unittest

import files


class Standards(files.Files):
    def rejected(self, *args):
        error = self.cli(*args, status=3)
        self.assertEqual((error["status"], error["code"]), (409, "policy_rejected"))
        self.assertTrue(error["message"])

    def test_standards_template_versions_and_retirement(self):
        template = self.root / "builds.toml"
        template.write_text(
            'name = "stable"\nbase = 0\ndescription = "Stable builds"\n[rules]\n'
            'immutable = true\nmax_file_bytes = 10\nrequired_paths = ["manifest"]\n'
        )
        self.assertEqual(self.cli("template", "list"), [])
        first = self.cli("template", "define", "--file", template)
        self.assertEqual((first["name"], first["version"], first["uses"]), ("stable", 1, 0))
        self.assertEqual(self.cli("template", "show", "stable"), first)
        self.assertEqual(self.cli("template", "define", "-f", template, status=3)["status"], 409)

        # Edit the exact exported shape. The original version is the update base.
        export = self.root / "next.json"
        modified = dict(first, description="Second edition",
                        rules=dict(first["rules"], max_file_bytes=100))
        export.write_text(json.dumps(modified))
        second = self.cli("template", "define", "-f", export)
        self.assertEqual((second["version"], second["rules"]), (2, modified["rules"]))
        self.assertEqual(self.cli("template", "show", "stable"), second)
        self.assertEqual(self.cli("template", "show", "stable", "--version", "1"), first)
        pinned = ["--template", "stable", "--template-version"]
        repo = self.cli("repo", "create", "one", *pinned, "1")
        self.assertEqual(repo["head"], 0)
        settings = self.cli("repo", "settings", "one")
        self.assertEqual(settings, {"template": "stable", "template_version": 1,
                                    "revision": 1, "archived": False, "rules": first["rules"]})
        retired = self.cli("template", "retire", "stable", "--version", "1")
        self.assertEqual(retired, dict(first, uses=1, retired=True))
        self.rejected("repo", "create", "two", *pinned, "1")
        self.assertEqual(self.cli("repo", "list"), [repo])
        self.cli("repo", "create", "two", *pinned, "2")
        self.restart()
        self.assertEqual(self.cli("repo", "settings", "one"), settings)
        self.assertEqual(self.cli("repo", "settings", "two")["rules"], modified["rules"])
        self.assertCountEqual(self.cli("template", "list"), [retired, dict(second, uses=1)])

    def test_standards_publication_rollback_merge_and_archive(self):
        repo = files.REPO
        self.cli("repo", "create", repo)
        initial = self.cli("repo", "settings", repo)
        self.assertEqual((initial["revision"], initial["template_version"]), (0, 0))
        settings = self.root / "settings.toml"
        configure = ["repo", "set-settings", repo, "--file", settings]
        settings.write_text('base = 0\narchived = false\n')
        self.assertEqual(self.cli(*configure, status=2)["code"], "invalid_input")
        settings.write_text(
            'base = 0\narchived = false\n[rules]\nimmutable = true\n'
            'max_file_bytes = 4\nrequired_paths = ["manifest"]\n'
        )
        policy = self.cli(*configure)
        self.assertEqual(policy["revision"], 1)
        self.assertEqual(self.cli(*configure, status=3)["status"], 409)

        local = self.root / "data.bin"
        publish = ["file", "publish", repo]
        base = ["--expected-version", "0"]
        local.write_bytes(b"abcd")
        self.rejected(*publish, *base, "--request-id", "missing", "--put", f"other={local}")
        local.write_bytes(b"abcde")
        self.rejected(*publish, *base, "--request-id", "oversized", "--put", f"manifest={local}")
        self.check_snapshot(0, {})
        local.write_bytes(b"abcd")
        self.cli(*publish, *base, "--request-id", "initial", "--put", f"manifest={local}")
        local.write_bytes(b"defg")
        base = ["--expected-version", "1"]
        self.rejected(*publish, *base, "--request-id", "replace", "--put", f"manifest={local}")
        self.rejected(*publish, *base, "--request-id", "remove", "--delete", "manifest")
        self.rejected("version", "rollback", repo, *base, "--request-id", "undo", "--to-version", "0")
        self.cli("repo", "fork", repo, "--version", "1", "--to", "candidate")
        self.cli("file", "publish", "candidate", *base, "--request-id", "change",
                 "--put", f"manifest={local}")
        merge = ["repo", "merge", repo, "--branch", "candidate", "--version", "2",
                 *base, "--request-id", "merge"]
        self.rejected(*merge)
        self.assertEqual(self.cli("repo", "settings", repo), policy)
        archived = self.cli("repo", "archive", repo, "--expected-revision", "1")
        self.assertEqual(archived, dict(policy, archived=True, revision=2))
        self.rejected(*publish, *base, "--request-id", "archived", "--put", f"other={local}")
        self.check_snapshot(1, {"manifest": b"abcd"})
        self.assertEqual(self.cli("repo", "unarchive", repo, "--base", "1", status=3)["status"], 409)
        self.assertEqual(self.cli("repo", "unarchive", repo, "--base", "2"),
                         dict(policy, revision=3))

        edited = self.cli("repo", "settings", repo)
        edited["rules"]["immutable"] = False
        settings = self.root / "settings.json"
        settings.write_text(json.dumps(edited))
        self.assertEqual(self.cli("repo", "set-settings", repo, "-f", settings),
                         dict(edited, revision=4))
        self.assertEqual(self.cli(*merge)["version"], 2)
        self.check_snapshot(2, {"manifest": b"defg"})


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", type=Path, required=True)
    parser.add_argument("--client-bin", type=Path)
    files.options, remaining = parser.parse_known_args()
    files.options.bin = files.options.bin.resolve(strict=True)
    if files.options.client_bin:
        files.options.client_bin = files.options.client_bin.resolve(strict=True)
    loader = unittest.TestLoader()
    loader.testMethodPrefix = "test_standards_"
    unittest.main(argv=[__file__, *remaining], verbosity=2, testLoader=loader)
