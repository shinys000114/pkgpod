#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Exercise the cross-runner comparison without building or publishing a package."""
from copy import deepcopy
import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import linux_notices as ln
import rc

COMMIT, LOCK = "a"*40, "b"*64


def fixture(arch):
    target = ln.TARGETS[arch]
    rows = []
    products = {}
    for variant in ln.VARIANTS:
        stamp = ln.fingerprint([arch, variant])
        products[variant] = dict(binary=stamp, notices=stamp, archive=stamp, oci=stamp, packages=3,
                                 terms=ln.fingerprint(variant), holds=["pending"] if variant == "server" else [])
        for image in ln.IMAGES:
            kind = "deb" if image.startswith(("ubuntu:", "debian:")) else "rpm"
            rows.append(dict(image=image, variant=variant, format=kind, signing="test-key" if image == "fedora:45"
                             else "unsigned", result="PASS", target=target, commit=COMMIT, package_sha256=stamp,
                             installed_package_sha256=stamp, binary_sha256=stamp, notice_sha256=stamp))
    report = dict(commit=COMMIT, target=target, products=products, source=LOCK, lock=LOCK,
                  results=ln.fingerprint(rows), inputs=LOCK, installations=len(rows))
    return rows, report


class Notices(unittest.TestCase):
    def test_rehearsal_notice_holds(self):
        pair = {}
        for arch in ln.TARGETS:
            rows, pair[arch] = fixture(arch)
            ln.check_installs(rows, pair[arch]["target"], COMMIT, pair[arch]["products"])
        for row in pair.values():
            row["lock"] = ln.digest(ln.ROOT / "Cargo.lock")
        report = dict(commit=COMMIT, target=pair["amd64"]["target"], runs={})
        for variant, field in (("server", "server"), ("cli", "client")):
            report[field] = pair["amd64"]["products"][variant]["binary"]

        def submit():
            data = json.dumps(pair).encode()
            report["runs"]["linux_notices"] = dict(status="ran", sha256=ln.sha(data), reports=pair)
            return rc.check_native(report, data)

        with self.assertRaisesRegex(ValueError, "pending Linux notice"):
            submit()
        for row in pair.values():
            row["products"]["server"]["holds"] = []
        self.assertEqual(submit(), pair)
        report["server"] = report["client"]
        with self.assertRaisesRegex(ValueError, "wrong native binary"):
            submit()

    def test_install_matrix(self):
        rows, report = fixture("amd64")

        def check(case):
            ln.check_installs(case, report["target"], COMMIT, report["products"])

        check(rows)
        for bad in (rows[1:], rows + [rows[0]], [rows[1], *rows[1:]]):
            with self.assertRaises(ValueError):
                check(bad)
        for field in ("commit", "target", "result", "format", "notice_sha256", "binary_sha256",
                      "package_sha256", "installed_package_sha256", "signing"):
            with self.subTest(field=field), self.assertRaises(ValueError):
                check([{**rows[0], field: LOCK}, *rows[1:]])

    def test_compare(self):
        reports = {}
        for arch in ln.TARGETS:
            rows, report = fixture(arch)
            ln.check_installs(rows, report["target"], COMMIT, report["products"])
            reports[arch] = report
        ln.compare(reports, COMMIT, LOCK)
        self.assertTrue(reports["amd64"]["products"]["server"]["holds"])
        with self.assertRaises(ValueError):
            ln.compare({"amd64": reports["amd64"]}, COMMIT, LOCK)
        for field in ("target", "commit", "source", "installations", "terms", "holds", "binary"):
            bad = deepcopy(reports)
            arm = bad["arm64"]
            if field in arm:
                arm[field] = "c"*64
            else:
                arm["products"]["server"][field] = reports["amd64"]["products"]["cli"][field]
            with self.subTest(field=field), self.assertRaises(ValueError):
                ln.compare(bad, COMMIT, LOCK)


if __name__ == "__main__":
    unittest.main()
