#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Exercise source collection, status and detached usage with the standalone CLI."""

import argparse
import json
import os
from pathlib import Path
import subprocess
import unittest
from unittest.mock import patch

import apt_dsc
import files


class Tools(files.Files):
    def test_tools_sources(self):
        package = "pkgpod-sample"
        source = apt_dsc.build(self.root, package, True)
        work = self.root / package
        dsc, = work.glob("*.dsc")
        archive, = work.glob("*.orig.tar.gz")
        repo = "sources"
        prefix = "pool/main/"
        self.cli("repo", "create", repo)
        put = ["--put", f"{prefix}{package}/{dsc.name}={dsc}"]
        companion = f"{prefix}{package}/{archive.name}"
        desc = self.cli("file", "inspect-dsc", dsc)
        self.assertTrue(desc["clear_signed"])
        self.assertNotIn("verified_signer", desc)
        gpg = ["gpg", "--homedir", work / "gpg", "--batch"]
        ring = work / "maintainers.gpg"
        ring.write_bytes(subprocess.check_output([*gpg, "--export"], timeout=files.TIMEOUT))
        listing = subprocess.check_output([*gpg, "--with-colons", "--list-keys"],
                                          text=True, timeout=files.TIMEOUT)
        fingerprint = next(line.split(":")[9] for line in listing.splitlines() if line.startswith("fpr:"))
        checked = self.cli("file", "inspect-dsc", dsc, "--keyring", ring)
        self.assertEqual(checked, dict(desc, verified_signer=fingerprint))
        # Initial publication names only the descriptor. Both source archives
        # must appear with it at the same immutable version.
        self.cli("repo", "create", "initial")
        self.cli("file", "publish", "initial", "--expected-version", "0",
                 "--request-id", "only-descriptor", *put)
        initial = self.cli("status", "initial")
        self.assertEqual(initial["version"], 1)
        self.assertCountEqual(initial["files"], [files.entry(prefix + p, d) for p, d in source.items()])
        self.assertEqual((desc["source"], desc["version"]), (package, "1.0-1"))
        self.assertEqual(desc["files"], sorted(
            [files.entry(Path(p).name, data) for p, data in source.items() if not p.endswith(".dsc")],
            key=lambda x: x["path"]))

        def publish(request, version, *extra, status=0):
            return self.cli("file", "publish", repo, "--expected-version", str(version),
                            "--request-id", request, *put, *extra, status=status)

        original = archive.read_bytes()
        archive.write_bytes(b"0" * len(original))
        self.assertIn("SHA256", publish("wrong", 0, status=2)["message"])
        archive.unlink()
        publish("missing", 0, status=2)
        archive.write_bytes(original)
        publish("delete", 0, "--delete", companion, status=2)
        # An explicit companion must be checked and included only once.
        publish("first", 0, "--put", f"{companion}={archive}")
        status = self.cli("status", repo)
        self.assertEqual(status["version"], 1)
        self.assertCountEqual(status["files"], [files.entry(prefix + p, d) for p, d in source.items()])
        for needle in [archive.name, companion]:
            self.assertEqual(self.cli("status", repo, "--package", needle)["files"],
                             [files.entry(companion, original)])
        self.assertFalse(self.cli("status", repo, "--package", "other")["files"])

        # Reuse the orig tarball at exactly the pinned base on a subsequent release.
        archive.unlink()
        text = dsc.read_text().split("\n\n", 1)[1].split("-----BEGIN PGP SIGNATURE-----")[0]
        dsc = work / f"{package}_1.0-2.dsc"
        dsc.write_text(text.replace("Version: 1.0-1", "Version: 1.0-2"))
        self.assertFalse(self.cli("file", "inspect-dsc", dsc)["clear_signed"])
        self.cli("file", "inspect-dsc", dsc, "--keyring", ring, status=2)
        put = ["--put", f"{prefix}{package}/{dsc.name}={dsc}"]
        second = dsc.read_text()
        sha = files.entry(companion, original)["sha256"]
        dsc.write_text(second.replace(sha, "0" * 64))
        self.assertIn("version 1", publish("mismatch", 1, status=2)["message"])
        dsc.write_text(second)
        publish("next", 1)
        self.assertEqual(self.cli("status", repo)["version"], 2)
        dsc.write_text("plain file\n")
        publish("invalid", 2, status=2)
        publish("plain", 2, "--no-dsc")
        self.assertEqual(self.cli("status", repo)["version"], 3)


class Usage(unittest.TestCase):
    def test_tools_package_requires_repo(self):
        for flags in [[], ["--json"]]:
            result = subprocess.run([files.options.client_bin or files.options.bin, *flags,
                                     "status", "--package", "sample"], capture_output=True,
                                    text=True, timeout=files.TIMEOUT)
            self.assertEqual(result.returncode, 2)
            self.assertIn("Usage:", result.stderr)
            self.assertIn("<REPO>", result.stderr)

    def detached(self, *args):
        try:
            child = subprocess.Popen([files.options.client_bin or files.options.bin, *args],
                                     start_new_session=True, stdin=subprocess.DEVNULL,
                                     stderr=subprocess.PIPE, text=True)
        except (OSError, subprocess.SubprocessError) as error:
            self.fail(f"Could not prepare a detached CLI process: {error}")
        with child:
            try:
                _, stderr = child.communicate(timeout=files.TIMEOUT)
            finally:
                if child.poll() is None:
                    child.kill()
            self.assertEqual(child.returncode, 2, stderr)
            return stderr

    def test_tools_detached_errors(self):
        with patch.object(subprocess, "Popen", side_effect=OSError("no session")):
            with self.assertRaisesRegex(AssertionError, "Could not prepare a detached CLI process"):
                self.detached("login")
        with patch.object(subprocess, "Popen") as launch:
            child = launch.return_value
            child.communicate.return_value = (None, "unexpected CLI result")
            child.returncode = 1
            with self.assertRaisesRegex(AssertionError, "unexpected CLI result"):
                self.detached("login")

    @unittest.skipUnless(os.name == "posix", "requires POSIX sessions")
    def test_tools_detached_login(self):
        login = ["login", "--name", "example"]
        self.assertIn("--password-stdin", self.detached(*login))
        error = json.loads(self.detached("--json", *login, "--password-stdin"))
        self.assertEqual((error["exit_code"], error["code"]), (2, "invalid_input"))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", type=Path, required=True)
    parser.add_argument("--client-bin", type=Path)
    files.options, rest = parser.parse_known_args()
    files.options.bin = files.options.bin.resolve(strict=True)
    if files.options.client_bin:
        files.options.client_bin = files.options.client_bin.resolve(strict=True)
    loader = unittest.TestLoader()
    loader.testMethodPrefix = "test_tools_"
    unittest.main(argv=[__file__, *rest], verbosity=2, testLoader=loader)
