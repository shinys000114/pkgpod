# SPDX-License-Identifier: AGPL-3.0-only
"""Run the composite Action's entry point against a local development server."""
import os
from pathlib import Path
import subprocess

import files
import registry


ACTION = Path(__file__).resolve().parents[1] / ".github/actions/pkgpod-publish"
REQUIRED = "build output/**/*.deb\nbuild output/linux amd64/*.rpm"
OPTIONAL = "build output/**/*.debug\nbuild output/**/*.pdb"
DEB = "build output/linux amd64/release a.deb"
RPM = "build output/linux amd64/release b.rpm"
DEBUG = "build output/release c.debug"


class PublishAction(files.Files):
    def setUp(self):
        super().setUp()
        self.cli("repo", "create", files.REPO)
        self.workspace = self.root / "test work tree"
        (self.workspace / DEB).parent.mkdir(parents=True)
        (self.workspace / DEB).write_bytes(b"debian")
        (self.workspace / DEBUG).write_bytes(b"symbols")
        self.output = self.root / "output"
        self.summary = self.root / "summary"
        self.env = {
            "PATH": os.environ["PATH"],
            "HOME": str(self.root),
            "GITHUB_WORKSPACE": str(self.workspace),
            "GITHUB_ACTION_PATH": str(ACTION),
            "GITHUB_OUTPUT": str(self.output),
            "GITHUB_STEP_SUMMARY": str(self.summary),
            "GITHUB_JOB": "publish",
            "GITHUB_REPOSITORY": "example/test",
            "GITHUB_RUN_ID": "781",
            "GITHUB_RUN_ATTEMPT": "1",
            "PUBLISH_REPOSITORY": files.REPO,
            "PUBLISH_CLI": str(files.options.bin),
            "PUBLISH_URL": self.url,
            "PUBLISH_REQUIRED": REQUIRED,
            "PUBLISH_OPTIONAL": OPTIONAL,
            "PUBLISH_EXPECTED_VERSION": "0",
        }

    def action(self, error=None, **changes):
        self.output.write_text("")
        self.summary.write_text("")
        # Run the same shell command as the runner, with only local environment values.
        command, = [line.strip()[5:] for line in (ACTION / "action.yml").read_text().splitlines()
                    if line.strip().startswith("run: ")]
        result = subprocess.run(["bash", "-eo", "pipefail", "-c", command],
                                env={**self.env, **changes}, cwd=self.root, text=True,
                                capture_output=True, timeout=files.TIMEOUT)
        if error:
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(error, result.stderr)
            self.assertEqual(self.output.read_text(), "")
            return
        self.assertEqual(result.returncode, 0, result.stderr)
        return dict(line.split("=", 1) for line in self.output.read_text().splitlines())

    def test_all_required_patterns_before_invoking_cli(self):
        self.action(error="Missing required files for 'build output/linux amd64/*.rpm'",
                    PUBLISH_CLI=str(self.root / "absent"))
        self.action(error="Missing required files", PUBLISH_REQUIRED="missing/*.zip\nbuild output/**/*.deb")
        self.action(error="at least one pattern", PUBLISH_REQUIRED=" \n")
        self.action(error="absolute path", PUBLISH_CLI="./pkgpod", PUBLISH_REQUIRED=DEB)
        self.assertEqual(self.cli("version", "list", files.REPO), [])

    def test_spaces_optional_dedup_and_replay(self):
        (self.workspace / RPM).write_bytes(b"redhat")
        self.env["PUBLISH_REQUIRED"] += "\n" + DEB
        self.env["PUBLISH_OPTIONAL"] += "\n" + RPM
        first = self.action()
        self.assertEqual(first["version"], "1")
        self.assertEqual(first["file-count"], "3")
        self.assertIn("build output/**/*.pdb", self.summary.read_text())
        self.assertNotIn(self.url, self.summary.read_text())
        self.assertNotIn(DEB, self.summary.read_text())
        self.assertEqual(self.action(PUBLISH_DETAILED="true"), first)
        summary = self.summary.read_text()
        self.assertIn("/download?version=1&amp;path=build+output%2F", summary)
        self.assertIn(files.sha256(b"debian").hexdigest(), summary)
        self.assertIn("/jobs/" + first["request-id"], summary)
        self.check_snapshot(1, {DEB: b"debian", RPM: b"redhat", DEBUG: b"symbols"})
        self.restart()
        self.env["PUBLISH_URL"] = self.url
        self.assertEqual(self.action(GITHUB_RUN_ATTEMPT="2"), first)
        self.assertEqual(self.cli("operation", "show", files.REPO, first["request-id"])["version"], 1)
        self.action(error="version_conflict", GITHUB_RUN_ID="782")
        (self.workspace / RPM).write_bytes(b"updated")
        self.action(error="request_reused", GITHUB_RUN_ATTEMPT="3")
        self.assertEqual(len(self.cli("version", "list", files.REPO)), 1)

    def test_installed_cli_and_explicit_request(self):
        (self.root / "pkgpod").symlink_to(files.options.bin)
        options = dict(PUBLISH_CLI="", PATH=f"{self.root}{os.pathsep}{os.environ['PATH']}",
                       PUBLISH_URL="", PKGPOD_SERVER=self.url, PUBLISH_REQUEST_ID="linux-23",
                       PUBLISH_REQUIRED=DEB, PUBLISH_OPTIONAL="absent/*")
        first = self.action(**options)
        self.assertTrue(first["cli-version"].startswith("pkgpod "))
        self.assertEqual(first, {"cli-version": first["cli-version"], "version": "1", "file-count": "1", "request-id": "linux-23"})
        second = self.action(PUBLISH_EXPECTED_VERSION="1", **dict(options, PUBLISH_REQUEST_ID="linux-24"))
        self.assertEqual(second["version"], "1")  # unchanged contents
        self.assertEqual(self.action(**options), first)
        self.check_snapshot(1, {DEB: b"debian"})


if __name__ == "__main__":
    registry.main(PublishAction)
