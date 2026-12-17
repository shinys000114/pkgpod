#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Offline installation inventory, explicit targeting and runner status reports."""
import argparse
import json
from pathlib import Path
import subprocess
import sys
import unittest

import files
import github_checks


class App(github_checks.Check):
    def setUp(self):
        super().setUp()
        tool = Path(__file__).resolve().parents[1]/"tools/github_app.py"
        installation = self.root/"app.json"
        installation.write_text(json.dumps(dict(id=22, app_id=355, account=dict(login="Example"),
                                                 suspended_at=None)))
        command = [sys.executable, "-I", tool, "--installation", installation, "--bot-id", "77"]
        for key, name in [(34, "build"), (35, "another")]:
            page = self.root/str(key)
            page.write_text(json.dumps(dict(total_count=2, repositories=[
                dict(id=key, full_name="example/"+name, private=False, ignored="not copied")])))
            command.extend(["--page", page])
        self.inventory = json.loads(subprocess.check_output(command, timeout=10))
        self.assertNotIn("ignored", str(self.inventory))
        view = self.api("/refresh", dict(base=0, inventory=self.inventory))
        self.assertFalse(view["enabled"])
        self.assertEqual(view["revision"], 1)
        self.target = dict(repository_id=34, pkgpod=files.REPO, workflow_id=45, features=["checks"])
        self.selection = dict(base=1, installation=22, enabled=True, targets=[self.target])
        self.view = self.api("/select", self.selection)
        self.snapshot = self.root/"reviewed.json"
        self.snapshot.write_text(json.dumps(self.view))
        self.env.update(LINK_SELECTION=str(self.snapshot))

    def api(self, route="", data=None, status=200):
        result, _, raw = self.request("POST" if data else "GET", "/api/v1/github/installations"+route,
                                      json.dumps(data) if data else None,
                                      {"Content-Type": "application/json"})
        self.assertEqual(result, status, raw)
        return json.loads(raw)

    def report(self, sequence):
        path = self.root/f"report-{sequence}"
        self.env.update(LINK_REPORT=str(path), LINK_SEQUENCE=str(sequence))
        self.invoke(mode="status", apply=False)
        del self.env["LINK_REPORT"], self.env["LINK_SEQUENCE"]
        return json.loads(path.read_text())

    def test_round_trip(self):
        self.assertEqual(self.invoke(mode="selection")["enabled"], ["checks"])
        self.change(fail="installation/repositories", status=429)
        self.assertEqual(self.invoke(self.check, pending=True)["status"], "rate-limited")
        earlier = self.report(5)
        self.assertEqual(self.api("/report", earlier)["statuses"][0]["state"], "rate-limited")
        self.change(fail=None)
        self.assertEqual(self.invoke(mode="sync")["count"], 1)
        self.assertEqual(self.change()["comments"], [])
        self.assertEqual(len(self.change()["checks"]), 1)
        current = self.report(6)
        latest = self.api("/report", current)
        self.assertEqual(latest["revision"], 2)
        self.assertEqual(latest["statuses"][0]["state"], "ok")
        self.assertEqual(self.api("/report", current), latest)
        self.assertEqual(self.api("/report", earlier), latest)
        self.assertEqual(self.posts, 1)
        self.restart()
        self.assertEqual(self.api(), [latest])

    def test_current_selection(self):
        del self.env["LINK_SELECTION"]
        self.env["LINK_MANAGED"] = "true"
        result = self.invoke(self.check)
        self.assertEqual(result["status"], "passed")
        self.assertEqual(self.change()["comments"], [])
        self.env["LINK_SEQUENCE"] = "19"
        self.invoke(mode="status")
        report = self.api()[0]["statuses"]
        self.assertEqual(report, [dict(repository_id=34, feature="checks", sequence=19, state="ok")])
        scoped = self.api_target()
        self.assertEqual(len(scoped["inventory"]["repositories"]), 1)
        self.assertEqual(scoped["actor"], "")
        self.api("/select", dict(self.selection, enabled=False, base=2))
        count = len(self.change()["history"])
        self.invoke(mode="selection", error="installation disabled")
        self.assertEqual(len(self.change()["history"]), count)

    def api_target(self):
        status, _, body = self.request("GET", files.BASE+"/github/22/34")
        self.assertEqual(status, 200, body)
        return json.loads(body)

    def test_withdraw(self):
        self.api("/select", self.selection, 409)
        reduced = dict(self.inventory, repositories=self.inventory["repositories"][1:])
        view = self.api("/refresh", dict(base=2, inventory=reduced))
        self.assertEqual(view["targets"], [])
        self.assertFalse(view["enabled"])
        self.snapshot.write_text(json.dumps(view))
        self.invoke(mode="selection", error="installation disabled")
        self.api("/select", dict(self.selection, base=3), 400)
        fresh = self.api("/refresh", dict(base=3, inventory=self.inventory))
        self.assertFalse(fresh["enabled"])
        self.assertFalse(fresh["targets"])
        self.assertEqual(self.change()["history"], [])

    def test_isolation(self):
        another = dict(self.inventory, installation=23, events=True)
        self.api("/refresh", dict(base=0, inventory=another))
        selected = self.api("/select", dict(self.selection, installation=23,
                            targets=[dict(self.target, repository_id=35, features=["release"])]))
        self.assertEqual(self.api(), [self.view, selected])
        self.snapshot.write_text(json.dumps(selected))
        self.invoke(mode="selection", error="installation disabled or changed")
        removed = dict(another, repositories=[], state="removed")
        view = self.api("/refresh", dict(base=2, inventory=removed))
        self.assertFalse(view["enabled"])
        self.assertFalse(view["targets"])
        self.assertEqual(self.api()[0], self.view)
        self.assertEqual(self.change()["history"], [])

    def test_pause_and_resume(self):
        paused = self.api("/refresh", dict(base=2, inventory=dict(self.inventory, state="suspended")))
        self.assertFalse(paused["enabled"])
        resumed = self.api("/refresh", dict(base=3, inventory=self.inventory))
        self.assertFalse(resumed["enabled"])
        self.assertEqual(resumed["targets"], [self.target])
        self.api("/select", dict(self.selection, base=4))
        report = dict(base=2, installation=22,
                      updates=[dict(repository_id=34, feature="checks", sequence=10, state="ok")])
        self.api("/report", report, 409)
        self.assertEqual(self.api()[0]["statuses"], [])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", required=True, type=Path)
    files.options = parser.parse_args()
    files.options.bin = files.options.bin.resolve(strict=True)
    files.options.client_bin = None
    cases = unittest.TestSuite(App(test) for test in vars(App) if test.startswith("test_"))
    if not unittest.TextTestRunner(verbosity=2).run(cases).wasSuccessful():
        raise SystemExit(1)
