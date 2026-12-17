#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Check evidence selection without building or starting any server."""

import json
from pathlib import Path
import sys
import unittest
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import regressions
import rc


class Catalog(unittest.TestCase):
    def setUp(self):
        self.text = regressions.CATALOG.read_text()
        self.cases = regressions.catalog(self.text)

    def test_identifiers_and_owners(self):
        regressions.validate(self.cases)
        self.assertEqual(len(self.cases), 59)
        self.assertEqual(len(regressions.BLOCKERS), 10)
        for changed in ("| 01-2 |", "| 01-9 |"):
            with self.assertRaises(ValueError):
                regressions.catalog(self.text.replace("| 01-1 |", changed))
        with self.assertRaises(ValueError):
            regressions.catalog(self.text.replace("| 01-1 | blocker", "| 01-1 | recommended"))

    def test_incomplete_evidence(self):
        for output in ("Ran 0 tests in 0s\nOK\n", "Ran 1 test in 1s\nOK (skipped=1)\n",
                       "test_check (main.Test.test_check) ... ok\n", "Ran 1 test in 1s\nFAILED\n"):
            self.assertFalse(regressions.observed("sample", output))
        self.assertEqual(regressions.observed("rust", "test foo::bar::tested ... ok\ntest abc ... ignored\n"),
                         {"tested"})
        self.assertFalse(regressions.observed("openapi", "OpenAPI models, references and 181 operations match"))
        self.assertFalse(regressions.observed("browser", "Console group OK: example"))

    def test_dialog_callers_must_all_pass(self):
        for count in ("0 of 0", "3 of 4", "1 of 10", "missing"):
            text = f"06-1 dialog callers verified: {count}\nConsole OK: done"
            self.assertFalse(regressions.observed("browser", text))
        text = "06-1 dialog callers verified: 79 of 79\nConsole OK: done"
        self.assertEqual(regressions.observed("browser", text), {""})

    def test_method_and_manual_checks(self):
        case = self.cases["09-3"]
        runs = {}
        for name in case["checks"]:
            suite, method = name.split(".")
            runs.setdefault(suite, {"status": "ran", "observed": []})["observed"].append(method)
        self.assertEqual(regressions.judge(case, runs)["status"], "partial")
        runs["rust"]["observed"] = ["different_test"]
        self.assertEqual(regressions.judge(case, runs)["status"], "unverified")
        runs["volumes"]["status"] = "failed"
        self.assertEqual(regressions.judge(case, runs)["status"], "test_failed")

    def test_maintenance_keeps_the_original_suite_logs(self):
        with TemporaryDirectory() as root, patch.object(regressions.subprocess, "run") as child:
            args = SimpleNamespace(output=Path(root), bin="test", maintenance_load="fixture")
            child.return_value.returncode = 1
            for name in regressions.MAINTENANCE.values():
                existing = args.output / f"{name}.log"
                existing.write_text("correctness test")
                run = regressions.measure(args, {"commit": "a" * 40}, name)
                self.assertEqual(run["status"], "failed")
                self.assertEqual(existing.read_text(), "correctness test")
                self.assertEqual(run["log"], f"maintenance_{name}.log")
                self.assertTrue((args.output / run["log"]).is_file())

    def test_maintenance_load_does_not_replace_correctness_checks(self):
        for key, scenario in regressions.MAINTENANCE.items():
            case = self.cases[key]
            checks = {"rust": {"observed": [name.split(".")[1] for name in case["checks"]]}}
            self.assertEqual(regressions.judge(case, checks)["status"], "partial")
            evidence = {"status": "ran", "observed": [""]}
            checks[f"maintenance_{scenario}"] = evidence
            def verdict():
                row = regressions.load_evidence(case, scenario, evidence)
                return regressions.judge(row, checks)["status"]
            self.assertEqual(verdict(), "partial")
            evidence["measurements_sha256"] = "1" * 64
            self.assertEqual(verdict(), "passed")
            checks["rust"]["observed"] = []
            self.assertEqual(verdict(), "unverified")
            evidence["status"] = "failed"
            self.assertEqual(verdict(), "test_failed")
            self.assertTrue(case["pending"])

    def test_names_are_checked_per_case(self):
        output = "test_alpha (main.Tests.test_alpha) ... ok\nRan 1 test in 0.001s\n\nOK\n"
        runs = {"demo": {"observed": regressions.observed("demo", output)}}
        for method, result in [("test_alpha", "passed"), ("test_beta", "unverified")]:
            row = {"checks": ["demo." + method], "pending": ""}
            self.assertEqual(regressions.judge(row, runs)["status"], result)



class Rehearsal(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.report = dict(version=1, commit="a"*40, server="b"*64, runs={}, cases={})
        self.cases = {}
        for key in ("09-3", "09-8", "09-9", "10-1"):
            self.cases[key] = dict(checks=["volumes.test_device"], pending="additional check")
        runs = self.report["runs"]

        def evidence(name, content):
            path = self.root / name
            path.write_text(content)
            return regressions.digest(path)

        self.volume_log = "test_device (main.Test.test_device) ... ok\nRan 1 test in 0.001s\nOK\n"
        runs["volumes"] = dict(status="ran", code=0, observed=["test_device"],
                               sha256=evidence("volumes.log", self.volume_log))
        runs["linux_notices"] = dict(status="ran", observed=[""])
        for key, scenario in regressions.MAINTENANCE.items():
            data = dict(identity=dict(commit=self.report["commit"], sha256=self.report["server"]),
                        config=dict(scenario=scenario))
            suite = "maintenance_" + scenario
            runs[suite] = dict(status="ran", code=0, observed=[""], sha256=evidence(suite + ".log", "ok"),
                               measurements_sha256=evidence(scenario + ".json", json.dumps(data)))
        for key, case in self.cases.items():
            if key != "09-3":
                check = "linux_notices" if key == "10-1" else "maintenance_" + regressions.MAINTENANCE[key]
                case = dict(case, pending="", checks=[*case["checks"], check])
            self.report["cases"][key] = regressions.judge(case, runs)

    def check(self):
        return rc.check_results(self.root, self.report, self.cases.copy())

    def test_only_cutover_can_be_deferred(self):
        self.assertEqual(self.check(), ["09-3"])
        self.report["cases"]["09-3"]["status"] = "passed"
        with self.assertRaisesRegex(ValueError, "differs"):
            self.check()
        del self.report["cases"]["10-1"]
        with self.assertRaisesRegex(ValueError, "complete catalog"):
            self.check()

    def test_missing_log_or_measurement(self):
        path = self.root / "volumes.log"
        path.write_text("no tests")
        with self.assertRaisesRegex(ValueError, "changed evidence"):
            self.check()
        self.report["runs"]["volumes"]["sha256"] = regressions.digest(path)
        with self.assertRaisesRegex(ValueError, "missing result"):
            self.check()
        path.write_text(self.volume_log)
        self.report["runs"]["volumes"]["sha256"] = regressions.digest(path)
        (self.root / "cleanup.json").write_text("{}")
        with self.assertRaisesRegex(ValueError, "changed evidence"):
            self.check()

    def test_device_success_needs_its_own_test(self):
        run = self.report["runs"]["volumes"]
        run["observed"].append("test_physical_volume")
        with self.assertRaisesRegex(ValueError, "missing result"):
            self.check()
        path = self.root / "volumes.log"
        path.write_text("test_physical_volume (suite.Test) ... ok\n" + self.volume_log.replace("Ran 1 test", "Ran 2 tests"))
        run["sha256"] = regressions.digest(path)
        result = self.report["cases"]["09-3"]
        result.update(status="passed", pending="", checks=[*result["checks"], "volumes.test_physical_volume"])
        self.assertEqual(self.check(), [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
