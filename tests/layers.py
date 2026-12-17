#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Keep backend-specific access out of client and format code."""

import json
from pathlib import Path
import re
import subprocess
import unittest


ROOT = Path(__file__).resolve().parents[1]


class Layers(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        data = json.loads(subprocess.check_output(
            ["cargo", "metadata", "--locked", "--offline", "--no-deps", "--format-version", "1"],
            cwd=ROOT))
        cls.edges = {p["name"]: {d["name"] for d in p["dependencies"]} for p in data["packages"]}

    def users(self, name):
        return {package for package, deps in self.edges.items() if name in deps}

    def test_sqlite_boundary(self):
        self.assertEqual(self.users("rusqlite"), {"pkgpod-sqlite"})
        self.assertEqual(self.users("pkgpod-sqlite"), {"pkgpod-server"})
        # Report filenames, not query text. Include runtime modules even when
        # the current target does not compile their conditional branches.
        outside = []
        for path in (ROOT / "crates").rglob("*"):
            if path.suffix not in (".rs", ".sql") or path.is_relative_to(ROOT / "crates/sqlite"):
                continue
            if path.suffix == ".sql" or re.search(r"\b(?:rusqlite|libsqlite3_sys|PRAGMA)\b", path.read_text()):
                outside.append(str(path.relative_to(ROOT)))
        self.assertEqual(sorted(outside), [])

    def test_management_routing(self):
        # Registration only. Body parsing, database calls and rendering
        # belong to the handlers or to the embedded console.
        server = ROOT / "crates/server/src"
        routes = (server / "routes.rs").read_text()
        defined = set(re.findall(r"^fn (\w+)\(\) -> Router<App>", routes, re.M))
        merged = re.findall(r"\.merge\((\w+)\(\)\)", routes)
        self.assertTrue(defined)
        self.assertCountEqual(defined, merged)
        for marker in [".await", "include_str!", "pkgpod_sqlite", "serde_json", "into_response("]:
            self.assertNotIn(marker, routes)
        self.assertNotIn("../../../console/", (server / "lib.rs").read_text())
        self.assertNotIn("/api/v1", (server / "console.rs").read_text())

    def test_client_and_format_dependencies(self):
        self.assertNotIn("pkgpod-server", self.edges["pkgpod-client"])
        for name in ("pkgpod-model", "pkgpod-registry", "pkgpod-deb", "pkgpod-rpm", "pkgpod-client"):
            with self.subTest(name=name):
                self.assertFalse(self.edges[name] & {"pkgpod-storage", "pkgpod-server", "pkgpod-sqlite"})
        self.assertNotIn("pkgpod-client", self.edges["pkgpod-model"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
