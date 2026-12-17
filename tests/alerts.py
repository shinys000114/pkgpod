#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Operational alerts on a disposable local server, with no outbound delivery."""
import argparse
import json
from pathlib import Path
import time
import unittest

import files


class Alerts(files.Files):
    def test_alerts(self):
        self.cli("repo", "create", "sample")
        path = self.root / "rule.json"
        rule = dict(id="usage", revision=0, enabled=True, event="repository.bytes",
                    target="sample", threshold=8, recover=3, delay=0, repeat=0,
                    severity="warning", action="review", owner="ops")
        path.write_text(json.dumps(rule))
        trial = self.cli("alert", "trial", path, "--samples", "2,8,10,5,3")
        self.assertEqual([n["action"] for n in trial["history"]], ["opened", "resolved"])
        self.assertEqual(len(trial["reviews"]), 1)
        path.write_text(json.dumps(dict(rule, delay=30)))
        waiting = self.cli("alert", "trial", path, "--samples", "11", "--elapsed", "29")
        self.assertFalse(waiting["history"])
        timed = self.cli("alert", "trial", path, "--samples", "11", "--elapsed", "30")
        self.assertEqual(len(timed["reviews"]), 1)
        path.write_text(json.dumps(dict(rule, repeat=60)))
        repeat = self.cli("alert", "trial", path, "--samples", "11", "--elapsed", "60")
        self.assertEqual([n["action"] for n in repeat["history"]], ["opened", "reminder"])
        self.assertEqual(len(repeat["reviews"]), 1)
        self.assertEqual(repeat["rules"][0]["count"], 1)
        path.write_text(json.dumps(rule))
        self.assertEqual(self.cli("alert", "list"), dict(history=[], reviews=[], rules=[]))
        self.assertEqual(self.cli("alert", "save", path)["rule"]["revision"], 1)
        self.cli("alert", "save", path, status=3)
        payload = self.root / "payload"

        def publish(version, size):
            payload.write_bytes(b"x" * size)
            args = ("file", "publish", "sample", "--put", f"payload={payload}",
                    "--expected-version", str(version - 1), "--request-id", f"v{version}")
            self.assertEqual(self.cli(*args), self.cli(*args))

        publish(1, 9)
        publish(2, 12)
        self.restart()
        report = self.cli("alert", "process")
        self.assertEqual(report, self.cli("alert", "process"))
        opened, = report["rules"]
        self.assertEqual((opened["state"], opened["count"], opened["metric"]), ("open", 2, 12))
        self.assertEqual(report["reviews"][0]["status"]["metric"], 9)
        self.assertEqual(len(report["reviews"]), 1)

        def control(action, *extra, incident=1, status=0):
            return self.cli("alert", "control", "usage", action, "--revision", "1",
                            "--incident", str(incident), *extra, status=status)

        self.assertEqual(control("assign", "--owner", "on-call")["owner"], "on-call")
        self.assertEqual(control("ack", "--note", "Investigating")["state"], "acknowledged")
        publish(3, 6)
        self.assertEqual(self.cli("alert", "process")["rules"][0]["state"], "acknowledged")
        publish(4, 3)
        self.assertEqual(self.cli("alert", "process")["rules"][0]["state"], "resolved")
        control("reviewed", "--note", "Verified locally")
        self.assertFalse(self.cli("alert", "list")["reviews"])
        control("mute", "--until", str(int(time.time()) + 3600), "--note", "Planned load")
        publish(5, 15)
        self.assertFalse(self.cli("alert", "process")["reviews"])
        control("ack", status=3)
        control("unmute", incident=2)
        report = self.cli("alert", "process")
        self.assertEqual(report["reviews"][0]["status"]["incident"], 2)
        path.write_text(json.dumps(dict(rule, revision=1, enabled=False)))
        self.cli("alert", "save", path)
        publish(6, 1)
        self.restart()
        report = self.cli("alert", "process")
        self.assertEqual(report["rules"][0]["state"], "disabled")
        self.assertEqual(len(report["reviews"]), 1)
        control("reviewed", "--note", "Handled after pause", incident=2)
        self.assertFalse(self.cli("alert", "list")["reviews"])

        pulse = dict(rule, id="published", event="repository.version", threshold=7, recover=0)
        path.write_text(json.dumps(pulse))
        self.cli("alert", "save", path)
        publish(7, 2)
        # Wait for the scheduler, without requesting a manual drain.
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            reviews = self.cli("alert", "list")["reviews"]
            if reviews:
                break
            time.sleep(0.3)
        self.assertEqual(len(reviews), 1)
        self.assertEqual(reviews[0]["status"]["reference"], "v7")
        self.assertEqual(self.cli("alert", "process")["reviews"], reviews)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", type=Path, required=True)
    parser.add_argument("--client-bin", type=Path)
    files.options = parser.parse_args()
    result = unittest.TextTestRunner(verbosity=2).run(Alerts("test_alerts"))
    raise SystemExit(not result.wasSuccessful())
