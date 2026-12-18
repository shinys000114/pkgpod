#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Check both locked inventories and exercise offline review decisions."""

import argparse
from copy import deepcopy
from datetime import date
import json
import re
from pathlib import Path
import shutil
import subprocess
from tempfile import TemporaryDirectory
import sys
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import contributions
import notice_bundle
import notices
import supply


class Supply(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = supply.inventory(options.target, False)
        cls.cli = supply.inventory(options.target, True)

    def check_packaged_notices(self, data, bundle):
        build = dict(variant=data["variant"], target=data["target"], commit="b" * 40,
                     cargo_lock_sha256=data["cargo_lock_sha256"])
        review = json.dumps(dict(data, commit=build["commit"], binary_sha256="a" * 64)).encode()
        hashes = build["sha256"] = {"pkgpod": "a" * 64, "REVIEW.json": notice_bundle.sha(review)}

        def compare(body):
            # Even when the bundle's outer checksum agrees, each individual
            # text and each reference must match the actual inventory.
            hashes[notice_bundle.BUNDLE] = notice_bundle.sha(body)
            notice_bundle.verify(build, body, review)

        compare(bundle)
        first = re.search(rb"\n={72}\n.+\nLicence: .+\n\n[^\n]+\n\n", bundle)
        self.assertIsNotNone(first)
        with self.assertRaisesRegex(ValueError, "notice text differs"):
            compare(bundle[:first.end()] + b"changed" + bundle[first.end():])
        with self.assertRaisesRegex(ValueError, "notice reference"):
            compare(bundle.replace(b": identical to ", b": identical to other ", 1))
        if data["variant"] == "server":
            with self.assertRaisesRegex(ValueError, "aptly notice"):
                compare(bundle.replace(b"aptly", b"missing", 1))

    def test_builds(self):
        for data in (self.server, self.cli):
            server = data["variant"] == "server"
            packages = data["packages"]
            expected_assets = {"web/pnpm-lock.yaml", "web/src/public/receive.html",
                               "web/src/public/center.html"}
            expected_assets.update(path.relative_to(ROOT).as_posix()
                                   for path in (ROOT / "web/dist").rglob("*") if path.is_file())
            self.assertEqual({name for name in data["assets"] if name.startswith("web/")},
                             expected_assets if server else set())
            if server and (ROOT / "web/dist/index.html").is_file():
                page = (ROOT / "web/dist/index.html").read_text()
                entries = re.findall(r'(?:src|href)="/(assets/[^"]+\.(?:js|css))"', page)
                self.assertTrue(any(entry.endswith(".js") for entry in entries))
                self.assertTrue(any(entry.endswith(".css") for entry in entries))
                self.assertIn("web/dist/public.js", expected_assets)
                for entry in entries:
                    for suffix in ("", ".gz", ".br"):
                        self.assertIn("web/dist/" + entry + suffix, expected_assets)
            self.assertEqual("server" in packages[data["root"]]["features"], server)
            self.assertEqual(any(p["links"] == "sqlite3" for p in packages.values()), server)
            self.assertEqual(data["review"]["AGPL-3.0-only"]["known_holds"], [])
            self.assertEqual(data["review"]["AGPL-3.0-only"]["status"], "pending")
            bundle = notices.notices(options.target, not server)
            self.check_packaged_notices(data, bundle)
            for name, version in (("cx448", "0.1.1"), ("qrcodegen", "1.8.0")):
                path, data_bytes = notices.supplement(f"{name}-{version}.txt")
                expected = int(f"{name} v{version}" in packages)
                self.assertEqual(bundle.count(data_bytes), expected, path)
            # Independent inventory query to detect incomplete tree parsing.
            flags = [] if server else ["--no-default-features"]
            raw = notices.cargo("tree", "-p", "pkgpod", "--target", options.target, *flags,
                                "--edges", "normal,no-proc-macro", "--prefix", "none")
            expected = {" ".join(line.split()[:2]) for line in raw.splitlines()}
            self.assertEqual(set(packages), expected)
            for key, pkg in packages.items():
                self.assertEqual(pkg["example_path"][0], data["root"])
                self.assertTrue(pkg["via"] or key == data["root"])
                if not pkg["workspace"]:
                    self.assertTrue(pkg["notices"])
                    self.assertRegex(pkg["sha256"], "^[a-f0-9]{64}$")
            doc = supply.spdx(data, "a" * 64, "b" * 40, 0)
            self.assertEqual(doc, supply.spdx(data, "a" * 64, "b" * 40, 0))
            ids = {p["SPDXID"] for p in doc["packages"]}
            self.assertEqual(len(ids), len(packages))
            for edge in doc["relationships"]:
                self.assertIn(edge["spdxElementId"], ids | {"SPDXRef-DOCUMENT"})
                self.assertIn(edge["relatedSpdxElement"], ids)
            self.assertFalse(any("/" in p["licenseDeclared"] for p in doc["packages"]))
        self.assertEqual(self.server["packages"]["crc24 v0.1.6"]["choice"]["selected"], "MIT")
        self.assertIn("aws-lc", [p.get("native_sources") for p in self.cli["packages"].values()])

    def test_headers(self):
        pkg, = [p for p in notices.dependencies(options.target, False) if p["name"] == "cx448"]
        path, data = next(notices.texts(pkg))
        self.assertEqual(path.name, "cx448-0.1.1.txt")
        item = self.server["packages"]["cx448 v0.1.1"]
        self.assertEqual(item["declared"], "BSD-3-Clause")
        self.assertEqual(item["choice"]["selected"], "BSD-3-Clause")
        self.assertIn("MIT", item["choice"]["additional_terms"])
        self.assertEqual(len(item["notices"]), 5)
        self.assertNotIn("cx448 v0.1.1", self.cli["packages"])
        texts = dict(notices.texts(pkg))
        self.assertIn(b"Copyright (c) 2022 Thomas Pornin", texts[Path("notices/cx448-crrl.txt")])
        for filename in notices.CX448["additional_texts"]:
            corrupted = dict(texts)
            corrupted[Path("notices") / filename] += b"modified"
            def supplement(name):
                path = Path("notices") / name
                return path, corrupted[path]
            with patch.object(notices, "supplement", side_effect=supplement):
                with self.assertRaisesRegex(SystemExit, "changed attribution"):
                    list(notices.texts(pkg))
        original = notices.texts
        def omit_crrl(package):
            return [(path, data) for path, data in original(package) if path.name != "cx448-crrl.txt"]
        with patch.object(notices, "texts", side_effect=omit_crrl):
            incomplete = supply.inventory(options.target, False)
            self.assertTrue(incomplete["review"]["AGPL-3.0-only"]["known_holds"])
        self.assertEqual(item["sha256"], item["upstream_review"]["crate_sha256"])
        self.assertFalse(item["upstream_review"]["standalone_license"])
        self.assertIn(item["upstream_review"]["commit"].encode(), data)
        for text in (b"Copyright (c) 2016-2019 Isis Lovecruft, Henry de Valence",
                     b"Copyright (c) 2020 Kevaundray Wedderburn",
                     b"Copyright (c) 2016-2021 isis agora lovecruft",
                     b"Copyright (c) 2016-2019 Henry de Valence",
                     b"Redistributions in binary form", b"MERCHANTABILITY",
                     b"THIS SOFTWARE IS PROVIDED"):
            with self.assertRaises(SystemExit):
                notices.check_cx448(Path(pkg["manifest_path"]).parent, data.replace(text, b""))

        with TemporaryDirectory() as temp:
            copy = Path(temp) / "cx448"
            shutil.copytree(Path(pkg["manifest_path"]).parent, copy)
            (copy / "README.md").write_text("different source")
            with self.assertRaisesRegex(SystemExit, "source differs"):
                notices.check_cx448(copy, data)
            (copy / ".cargo_vcs_info.json").write_text("{}")
            with self.assertRaisesRegex(SystemExit, "upstream revision"):
                notices.check_cx448(copy, data)

    def test_qrcodegen(self):
        # The dependency is optional across source revisions. Exercise the
        # original block comment layout without adding it to the build.
        with TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "src").mkdir()
            path, data = notices.supplement("qrcodegen-1.8.0.txt")
            raw = b"/* \n" + b"".join(b" * " + line for line in data.splitlines(True)) + b" */\n"
            source = root / "src/lib.rs"
            source.write_bytes(raw)
            pkg = dict(name="qrcodegen", version="1.8.0", license="MIT", license_file=None,
                       manifest_path=str(root / "Cargo.toml"), source=supply.CRATES)
            self.assertEqual(list(notices.texts(pkg)), [(path, data)])
            with patch.object(notices, "dependencies", return_value=[pkg]):
                bundle = notices.notices(options.target, False)
            self.assertIn(b"Copyright (c) Project Nayuki. (MIT License)", bundle)
            self.assertIn(data, bundle)
            for text in (b"Project Nayuki", b"subject to the following conditions",
                         b"without warranty of any kind"):
                source.write_bytes(raw.replace(text, b""))
                with self.assertRaisesRegex(SystemExit, "Project Nayuki"):
                    list(notices.texts(pkg))

    def test_baseline(self):
        with self.assertRaisesRegex(ValueError, "variant"):
            supply.changes(self.cli, self.server)
        current = deepcopy(self.server)
        self.assertEqual(supply.changes(self.server, current), {})
        before = current["packages"].pop("cx448 v0.1.1")
        current["packages"]["cx448 v0.1.2"] = before
        changed = current["packages"]["crc24 v0.1.6"]
        changed.update(features=["new"], declared="MIT", source="other", notices={})
        diff = supply.changes(self.server, current)["packages"]
        self.assertIn("added", diff["cx448 v0.1.2"])
        self.assertIn("removed", diff["cx448 v0.1.1"])
        self.assertEqual(set(diff["crc24 v0.1.6"]), {"features", "declared", "source", "notices"})

    def test_expiry(self):
        record = dict(package="cx448 v0.1.1", variant="server", target=options.target,
                      reason="test", evidence="test", reviewer="sample", exit_condition="review",
                      reviewed="2026-01-01", expires="2026-03-01",
                      cargo_lock_sha256=self.server["cargo_lock_sha256"],
                      evidence_sha256=self.server["packages"]["cx448 v0.1.1"]["evidence_sha256"])
        for month, state in enumerate(("active", "due", "expired"), start=1):
            row, = supply.exceptions([record], self.server, date(2026, month, 1))
            self.assertEqual(row["state"], state)
        with self.assertRaisesRegex(ValueError, "scope"):
            supply.exceptions([record], self.cli, date(2026, 1, 1))
        for key in ("reason", "exit_condition", "reviewed", "expires"):
            with self.assertRaisesRegex(ValueError, key):
                supply.exceptions([dict(record, **{key: ""})], self.server, date(2026, 1, 1))

        future = dict(record, review_on="2026-02-01", expires="2026-05-01")
        for day, state in [(date(2026, 1, 1), "active"), (date(2026, 1, 2), "due"),
                           (date(2026, 2, 1), "review_required"), (date(2026, 5, 1), "expired")]:
            row, = supply.exceptions([future], self.server, day)
            self.assertEqual(row["state"], state)
        for key in ("cargo_lock_sha256", "evidence_sha256"):
            old = dict(future, **{key: "a"*64})
            row, = supply.exceptions([old], self.server, date(2026, 1, 1))
            self.assertEqual((row["state"], row["stale_fields"]), ("stale", [key]))
        old = dict(self.server, cargo_lock_sha256="f"*64)
        self.assertEqual(set(supply.changes(old, self.server)), {"cargo_lock_sha256"})
        with self.assertRaisesRegex(ValueError, "dates"):
            supply.exceptions([dict(record, review_on="2026-03-02")], self.server, date(2026, 1, 1))
        with TemporaryDirectory() as temp:
            root = Path(temp)
            file = root / "exceptions.json"
            file.write_text(json.dumps([dict(future, cargo_lock_sha256="a"*64)]))
            result = subprocess.run([sys.executable, "-B", ROOT / "tools/supply.py", "--target",
                                     options.target, "--output", root, "--as-of", "2026-01-01",
                                     "--exceptions", file], capture_output=True, text=True)
            self.assertEqual(result.returncode, 1, result)
            stale, = json.loads((root / "EXCEPTIONS.json").read_bytes())
            self.assertEqual(stale["state"], "stale")

    def test_decisions(self):
        package = "cx448 v0.1.1"
        item = self.server["packages"][package]
        row = dict(package=package, target=options.target, variant="server", decision="hold",
                   cargo_lock_sha256=self.server["cargo_lock_sha256"], reviewed="2026-03-01",
                   evidence_sha256=item["evidence_sha256"], purpose="test", maintenance="test",
                   reviewer="sample", tests="sample", basis="source headers", terms="BSD-3-Clause")
        row.update({license: "review" for license in self.server["review"]})
        today = date(2026, 4, 1)
        self.assertEqual(supply.decisions([row], self.server, today), [row])
        with self.assertRaisesRegex(ValueError, "changed evidence"):
            supply.decisions([dict(row, evidence_sha256="")], self.server, today)
        with self.assertRaisesRegex(ValueError, "stale review"):
            supply.decisions([dict(row, cargo_lock_sha256="")], self.server, today)

    def test_draft(self):
        commit = "a" * 40
        person = dict(account="sample", version="0.1", sha256=contributions.SHA256,
                      explicit_consent=True, time="2026-01-01T00:00:00Z", evidence="test",
                      authority="test", third_party_review="test", commits=[commit])
        record = dict(pr="https://github.com/shinys000114/pkgpod/pull/123", contributors=[person])
        contributions.check(record, {commit})
        with self.assertRaisesRegex(ValueError, "uncovered"):
            contributions.check(record, {commit, "b" * 40})
        for change in (dict(explicit_consent=False), dict(sha256=""), dict(authority="")):
            with self.assertRaises(ValueError):
                contributions.check(dict(record, contributors=[dict(person, **change)]), {commit})


class ContributionReview(unittest.TestCase):
    def test_synthetic_joint_contribution(self):
        scratch = TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        root = Path(scratch.name)
        (root / "tools").mkdir()
        for tool in ("contributions.py", "candidate.py"):
            shutil.copyfile(ROOT / "tools" / tool, root / "tools" / tool)
        shutil.copyfile(contributions.AGREEMENT, root / contributions.AGREEMENT.name)

        def git(*args):
            return subprocess.check_output(["git", "-c", "user.name=Example",
                                            "-c", "user.email=fixture@example.test", *args],
                                           cwd=root, text=True).strip()

        git("init", "-q")
        tree = git("write-tree")
        base = git("commit-tree", tree, "-m", "base")
        first = git("commit-tree", tree, "-p", base, "-m", "initial")
        head = git("commit-tree", tree, "-p", first, "-m", "joint")
        scope = dict(pr="https://github.com/shinys000114/pkgpod/pull/42", base=base, head=head,
                     commits={first: ["a"], head: ["a", "b"]})
        record = root / "draft.json"
        roster = root / "owners.json"
        roster.write_text(json.dumps(scope))

        def review(expected, revision=head):
            cmd = [sys.executable, "-B", "tools/contributions.py", record, "--scope", roster,
                   "--base", base, "--head", revision, "--json"]
            proc = subprocess.run(cmd, cwd=root, capture_output=True, text=True)
            self.assertEqual(proc.returncode, int(expected == "hold"), proc)
            result = json.loads(proc.stdout)
            self.assertEqual(result["status"], expected)
            self.assertFalse(result["merge_authorized"])
            self.assertNotIn("sample evidence", proc.stdout)

        author = dict(account="a", version="0.1", sha256=contributions.SHA256,
                      explicit_consent=True, time="2026-01-01T00:00:00Z", evidence="sample evidence",
                      authority="sample", third_party_review="sample", commits=[first, head])
        second = dict(author, account="b", commits=[head])
        review("hold")
        for contributors in [[author], [author, dict(second, explicit_consent=False)],
                             [author, dict(second, authority="")], [author, second, second]]:
            record.write_text(json.dumps(dict(pr=scope["pr"], contributors=contributors)))
            review("hold")
        record.write_text(json.dumps(dict(pr=scope["pr"], contributors=[author, second])))
        review("ready_for_review")
        new = git("commit-tree", tree, "-p", head, "-m", "followup")
        review("hold", new)
        roster.write_text(json.dumps(dict(scope, pr=scope["pr"]+"1")))
        review("hold")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", required=True)
    options = parser.parse_args()
    unittest.main(argv=[__file__], verbosity=2)
