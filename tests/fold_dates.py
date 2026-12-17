#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Exercise fold-dates over the CLI and verify pinned downloads after re-upload."""

import argparse
from pathlib import Path
import unittest

import files


class FoldDates(files.Files):
    def setUp(self):
        super().setUp()
        self.cli("repo", "create", files.REPO)

    def put(self, version, contents):
        args = ["file", "publish", files.REPO, "--expected-version", str(version),
                "--request-id", f"put-{version}"]
        for index, (path, data) in enumerate(contents.items()):
            local = self.root / f"input-{index}"
            local.write_bytes(data)
            args.extend(["--put", f"{path}={local}"])
        self.assertEqual(self.cli(*args)["version"], version + 1)

    def test_fold_dates_pinned_original_survives_reupload(self):
        # 08-2: the same path and version must keep returning alpha, including
        # after the original name is reused for a different object.
        dated = "m/report-20261001.txt"
        target = "m/report.txt"
        self.put(0, {dated: b"alpha"})
        self.cli("label", "create", files.REPO, "before", "--fixed", "--version", "1")
        command = ["file", "fold-dates", files.REPO, "--expected-version", "1",
                   "--request-id", "report", "--directory", "m"]
        preview = self.cli(*command, "--plan")
        self.assertEqual(preview, {
            "moves": [{"source": files.entry(dated, b"alpha"), "target": target, "version": 2}],
            "skipped": [],
        })
        self.assertEqual(self.cli(*command, "--plan"), preview)
        self.assertEqual(self.cli("file", "list", files.REPO)["version"], 1)
        self.check_snapshot(1, {dated: b"alpha"})
        receipt = self.cli(*command, "--apply")
        self.assertEqual(receipt["version"], 2)
        self.cli("label", "create", files.REPO, "after", "--fixed", "--version", "2")
        self.assertEqual(self.download(dated, 1)[0], b"alpha")
        self.download(dated, 2, expected_status=404)
        self.check_snapshot(2, {target: b"alpha"})

        self.put(2, {dated: b"beta"})
        self.restart()
        self.assertEqual(self.cli(*command, "--apply"), receipt)
        self.check_snapshot(1, {dated: b"alpha"})
        self.check_snapshot(2, {target: b"alpha"})
        self.check_snapshot(3, {target: b"alpha", dated: b"beta"})
        for label, version, present, absent in [("before", 1, dated, target), ("after", 2, target, dated)]:
            pinned = self.cli("file", "list", files.REPO, "--ref", label)
            self.assertEqual(pinned["version"], version)
            self.assertEqual(pinned["files"], [files.entry(present, b"alpha")])
            output = self.root / label
            self.cli("file", "download", files.REPO, present, "--ref", label, "-o", output)
            self.assertEqual(output.read_bytes(), b"alpha")
            self.download(absent, version, expected_status=404)
        self.assertEqual([v["version"] for v in self.cli("version", "list", files.REPO)], [3, 2, 1])
        self.assertEqual(self.cli("file", "history", files.REPO, dated), [
            {"version": 3, "entry": files.entry(dated, b"beta")},
            {"version": 2, "entry": None},
            {"version": 1, "entry": files.entry(dated, b"alpha")},
        ])

    def test_fold_dates_order_directory_and_occupied_target(self):
        first = "m/sub/image-20261001.img"
        last = "m/sub/image-20261101.img"
        target = "m/sub/image.img"
        untouched = {"m/taken.txt": b"current", "m/taken-20261201.txt": b"dated",
                     "m/readme.txt": b"plain", "more/image-20261201.img": b"outside"}
        original = {last: b"november", first: b"october", **untouched}
        self.put(0, original)
        command = ["file", "fold-dates", files.REPO, "--expected-version", "1",
                   "--request-id", "images", "--directory", "m"]
        preview = self.cli(*command, "--plan")
        self.assertEqual(preview, {
            "moves": [{"source": files.entry(first, b"october"), "target": target, "version": 2},
                      {"source": files.entry(last, b"november"), "target": target, "version": 3}],
            "skipped": ["m/taken.txt"],
        })
        receipt = self.cli(*command, "--apply")
        self.assertEqual(receipt["version"], 3)
        self.assertEqual(self.cli(*command, "--apply"), receipt)
        self.check_snapshot(1, original)
        self.check_snapshot(2, {target: b"october", last: b"november", **untouched})
        self.check_snapshot(3, {target: b"november", **untouched})
        self.assertEqual(self.cli("file", "history", files.REPO, target), [
            {"version": 3, "entry": files.entry(target, b"november")},
            {"version": 2, "entry": files.entry(target, b"october")},
        ])

    def test_fold_dates_stale_root_preview_cannot_publish(self):
        dated = "report-20261201.txt"
        self.put(0, {dated: b"first"})
        command = ["file", "fold-dates", files.REPO, "--expected-version", "1",
                   "--request-id", "root"]
        self.assertEqual(self.cli(*command, "--plan")["moves"][0]["target"], "report.txt")
        self.put(1, {dated: b"changed"})
        self.assertEqual(self.cli(*command, "--apply", status=3)["code"], "version_conflict")
        self.assertEqual(self.cli("file", "list", files.REPO)["version"], 2)
        self.check_snapshot(1, {dated: b"first"})
        self.check_snapshot(2, {dated: b"changed"})

    def test_fold_dates_identical_bytes_keep_distinct_revisions(self):
        first = "image-20260101.img"
        second = "image-20260201.img"
        target = "image.img"
        payload = b"unchanged image"
        self.put(0, {first: payload, second: payload})
        command = ["file", "fold-dates", files.REPO, "--expected-version", "1",
                   "--request-id", "equal"]
        self.assertEqual(self.cli(*command, "--apply")["version"], 3)
        self.check_snapshot(1, {first: payload, second: payload})
        self.check_snapshot(2, {target: payload, second: payload})
        self.check_snapshot(3, {target: payload})
        self.assertEqual(self.cli("file", "history", files.REPO, target), [
            {"version": version, "entry": files.entry(target, payload)} for version in (3, 2)
        ])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", type=Path, required=True)
    parser.add_argument("--client-bin", type=Path)
    files.options, remaining = parser.parse_known_args()
    files.options.bin = files.options.bin.resolve(strict=True)
    if files.options.client_bin:
        files.options.client_bin = files.options.client_bin.resolve(strict=True)
    loader = unittest.TestLoader()
    loader.testMethodPrefix = "test_fold_dates_"
    unittest.main(argv=[__file__, *remaining], verbosity=2, testLoader=loader)
