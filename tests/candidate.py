#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Check reproducibility, archive contents, verification and exclusive output."""

import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def git(*args):
    return subprocess.check_output(["git", *args], cwd=ROOT)


class Candidate(unittest.TestCase):
    def test_release(self):
        with tempfile.TemporaryDirectory(prefix="pkgpod candidate ") as tmp:
            work = Path(tmp)
            commit = git("rev-parse", "--verify", "--end-of-options",
                         options.commit + "^{commit}").decode().strip()
            command = [sys.executable, "-B", ROOT / "tools/candidate.py", "--commit", commit,
                       "--server-bin", options.server_bin, "--client-bin", options.client_bin,
                       "--target", options.target, "--output"]

            def run(out, *extra, error=None):
                result = subprocess.run([*command, out, *extra], cwd=work, text=True,
                                        capture_output=True, timeout=180)
                if error:
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn(error, result.stderr)
                else:
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertIn(commit, result.stdout)

            first, second = work / "first", work / "repeat"
            run(first)
            run(first, error="output already exists")
            run(second)
            run(first, "--verify")
            self.assertEqual({p.name: digest(p) for p in first.iterdir()},
                             {p.name: digest(p) for p in second.iterdir()})
            checksums = first / "SHA256SUMS"
            sums = {name: sha for sha, name in
                    (line.split("  ") for line in checksums.read_text().splitlines())}
            self.assertEqual(len(sums), 3)
            self.assertEqual(sums, {p.name: digest(p) for p in first.glob("*.tar.gz")})

            prefix = f"pkgpod-{commit[:12]}"
            source = first / f"{prefix}-source.tar.gz"
            with tarfile.open(source, "r:gz") as archive:
                tracked = git("ls-tree", "-rz", "--name-only", commit).decode().split("\0")[:-1]
                self.assertCountEqual([m.name for m in archive if m.isreg()],
                                      [f"{prefix}-source/{path}" for path in tracked])
                self.assertEqual(archive.pax_headers["comment"], commit)
            for variant, binary in (("server", options.server_bin), ("cli", options.client_bin)):
                name = f"{prefix}-{variant}-{options.target}"
                with tarfile.open(first / f"{name}.tar.gz", "r:gz") as archive:
                    def contents(item):
                        return archive.extractfile(f"{name}/{item}").read()

                    info = json.loads(contents("BUILD.json"))
                    self.assertEqual(info["commit"], commit)
                    self.assertEqual(info["target"], options.target)
                    self.assertEqual(info["variant"], variant)
                    self.assertEqual(info["source_archive"], source.name)
                    self.assertEqual(info["source_sha256"], digest(source))
                    if "-linux-gnu" in options.target:
                        self.assertIn("glibc", info["runtime_note"])
                    self.assertEqual(contents("LICENSE"), git("show", commit + ":LICENSE"))
                    notices = contents("THIRD-PARTY-NOTICES.txt")
                    self.assertEqual(hashlib.sha256(notices).hexdigest(),
                                     info["sha256"]["THIRD-PARTY-NOTICES.txt"])
                    label = "server + CLI" if variant == "server" else "CLI"
                    self.assertTrue(notices.startswith(f"pkgpod ({label}, {options.target})".encode()))
                    self.assertEqual(b"Bundled SQLite" in notices, variant == "server")
                    executable = "pkgpod.exe" if "-windows-" in options.target else "pkgpod"
                    if "tools/supply.py" in tracked:
                        for filename in ("SPDX.json", "REVIEW.json"):
                            self.assertEqual(hashlib.sha256(contents(filename)).hexdigest(),
                                             info["sha256"][filename])
                        review = json.loads(contents("REVIEW.json"))
                        self.assertEqual(review["binary_sha256"], digest(binary))
                        self.assertEqual(review["cargo_lock_sha256"], info["cargo_lock_sha256"])
                        self.assertEqual(review["variant"], variant)
                        self.assertEqual(review["target"], options.target)
                        if "web/pnpm-lock.yaml" in tracked:
                            bundle = {p.relative_to(ROOT).as_posix(): digest(p)
                                      for p in (ROOT / "web/dist").rglob("*") if p.is_file()}
                            self.assertEqual({k: v for k, v in review["assets"].items()
                                              if k.startswith("web/dist/")},
                                             bundle if variant == "server" else {})
                        sbom = json.loads(contents("SPDX.json"))
                        self.assertEqual(sbom["spdxVersion"], "SPDX-2.3")
                        root, = [p for p in sbom["packages"] if p["name"] == "pkgpod"]
                        self.assertEqual(root["checksums"][0]["checksumValue"], digest(binary))
                        self.assertEqual(len(sbom["packages"]), len(review["packages"]))
                        for key, package in review["packages"].items():
                            if package["workspace"]:
                                continue
                            self.assertIn(f"{package['name']} {package['version']}\nLicence: ".encode(),
                                          notices, key)
                            if package["name"] in ("qrcodegen", "cx448"):
                                path = f"notices/{package['name']}-{package['version']}.txt"
                                expected = git("show", f"{commit}:{path}")
                                self.assertIn(expected, notices)
                                self.assertEqual(hashlib.sha256(expected).hexdigest(),
                                                 package["notices"][path])
                    member = archive.getmember(f"{name}/{executable}")
                    self.assertEqual(member.mode, 0o755)
                    self.assertEqual(hashlib.file_digest(archive.extractfile(member), "sha256").hexdigest(),
                                     digest(binary))
                    self.assertEqual(info["sha256"][executable], digest(binary))

            # Even an internally consistent set of checksums is insufficient
            # if a local copy no longer matches the original commit and binaries.
            source.write_bytes(b"incomplete archive")
            sums[source.name] = digest(source)
            checksums.write_text("".join(f"{sha}  {name}\n" for name, sha in sums.items()))
            run(first, "--verify", error="candidate mismatch")
            self.assertEqual(source.read_bytes(), b"incomplete archive")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--server-bin", type=Path, required=True)
    parser.add_argument("--client-bin", type=Path, required=True)
    parser.add_argument("--target", required=True)
    parser.add_argument("--commit", default="HEAD")
    options = parser.parse_args()
    options.server_bin = options.server_bin.resolve(strict=True)
    options.client_bin = options.client_bin.resolve(strict=True)
    unittest.main(argv=[__file__], verbosity=2)
