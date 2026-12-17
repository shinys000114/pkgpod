# SPDX-License-Identifier: AGPL-3.0-only
"""Keep receipt consumers stable while paging versions and check summaries."""
from contextlib import closing
from functools import partial
import json
import sqlite3
import subprocess
from unittest.mock import patch

import files
import registry


class History(registry.Fixture):
    def publish_versions(self, count):
        self.api("repos", {"name": "builds"})
        entries = []
        for data in (b"blue", b"green"):
            status, _, raw = self.request("PUT", "/api/v1/blobs?repo=builds", data,
                                          {"Content-Type": "application/octet-stream"})
            self.assertIn(status, (200, 201), raw)
            entries.append(files.entry("tool", data))
        for base in range(count):
            self.api("repos/builds/publish", dict(base=base, request_id=f"job-{base+1}",
                                                  put=[entries[base % 2]], delete=[]))

    def test_version_pages(self):
        self.publish_versions(53)
        page = self.api("repos/builds/versions")
        self.assertEqual([v["version"] for v in page], list(range(53, 3, -1)))
        self.assertEqual(self.cli("version", "list", "builds"), page)
        self.assertEqual(set(page[0]), {"version", "created_at", "request_id", "rollback_from"})
        self.cli("version", "rollback", "builds", "--to-version", "2", "--expected-version",
                 "53", "--request-id", "restored")
        cursor = str(page[-1]["version"])
        older = self.cli("version", "list", "builds", "--before", cursor, "--limit", "200")
        self.assertEqual([v["version"] for v in older], [3, 2, 1])
        self.assertEqual(self.api("repos/builds/versions?before=1"), [])
        self.assertEqual(self.api("repos/builds/versions?before=4&limit=1"), older[:1])
        history = self.cli("file", "history", "builds", "tool", "--before", cursor)
        self.assertEqual([v["version"] for v in history], [3, 2, 1])
        restored, = self.api("repos/builds/versions?limit=1")
        self.assertEqual((restored["version"], restored["rollback_from"]), (54, 2))
        self.assertEqual(self.cli("job", "show", "builds", "restored"), restored)
        self.assertEqual(self.cli("operation", "show", "builds", "job-1"), older[-1])

    def test_job_kinds(self):
        self.publish_versions(2)
        self.cli("version", "rollback", "builds", "--to-version", "1", "--expected-version",
                 "2", "--request-id", "restore")
        command = ["operation", "list", "builds"]
        page = self.cli(*command)
        self.assertEqual(page["kind"], "publish")
        self.assertEqual([j["sequence"] for j in page["jobs"]], [2, 1])
        self.assertEqual(self.cli(*command, "--before", "2")["jobs"], page["jobs"][1:])
        self.assertEqual(page["kinds"], ["publish", "rollback", "sync", "scan"])
        help_text = self.run_tool(files.options.bin, *command, "--help")
        invalid = subprocess.run([files.options.bin, *command, "--kind", "unknown"],
                                 capture_output=True, text=True, timeout=files.TIMEOUT)
        self.assertEqual(invalid.returncode, 2)
        status, _, raw = self.request("GET", files.BASE + "/jobs?kind=unknown")
        self.assertEqual(status, 400)
        for kind in page["kinds"]:
            self.assertIn(kind, json.loads(raw)["message"])
            self.assertIn(kind, help_text)
            self.assertIn(kind, invalid.stderr)
            result = self.cli(*command, "--kind", kind)
            self.assertEqual(result["kind"], kind)
            if kind == "rollback":
                self.assertEqual([j["request_id"] for j in result["jobs"]], ["restore"])
            if kind in ("sync", "scan"):
                self.assertEqual(result["jobs"], [])

    def test_check_documents(self):
        self.publish_versions(1)
        bundle = self.cli("bundle", "create", "checked", "--pin", "builds@1")
        target = dict(channel="review", bundle="checked")
        tool = dict(name="install", kind="ci", revision=1, ttl=600)
        policy = self.api("gates/policies", dict(channel="review", revision=0, tools=[tool]))
        self.assertEqual(self.api("gates/evaluate", target)["checks"][0]["outcome"], "missing")
        self.assertEqual(self.request("GET", "/api/v1/gates/results/1")[0], 404)
        record = dict(target, digest=bundle["digest"], policy=1, tool="install", revision=1,
                      request_id="check-a", previous=0, outcome="error", detail="runner offline")
        first = self.api("gates/results", record)["sequence"]
        self.assertEqual(self.api("gates/evaluate", target)["checks"][0]["outcome"], "error")
        retry = dict(record, request_id="check-b", previous=first, outcome="pass", detail="ready")
        last = self.api("gates/results", retry)["sequence"]
        self.assertEqual(self.cli("gate", "result", str(first)), record)
        self.assertEqual(self.api(f"gates/results/{last}"), retry)
        scans = "repos/builds/jobs?kind=scan"
        self.assertEqual(self.api(scans + "&limit=1")["jobs"][0]["sequence"], last)
        self.assertEqual(self.api(scans + f"&before={last}")["jobs"][0]["sequence"], first)

        # Model a syntactically valid stored document from an incompatible writer.
        self.stop(self.process)
        with closing(sqlite3.connect(self.root / "data/catalog.sqlite")) as db, db:
            db.execute("UPDATE gate_results SET evidence='{}' WHERE seq=?", (last,))
        log = self.root / "server.log"
        with log.open("wb") as stderr, patch("files.subprocess.Popen", partial(subprocess.Popen, stderr=stderr)):
            self.start()
        self.assertEqual(self.api("repos/builds/versions")[0]["version"], 1)
        jobs = self.api(scans)["jobs"]
        self.assertEqual([j["sequence"] for j in jobs], [last, first])
        self.assertNotIn("detail", jobs[0])
        self.assertEqual(self.api(f"gates/results/{first}"), record)
        for method, path, payload in [("POST", "evaluate", json.dumps(target)),
                                      ("GET", f"results/{last}", None)]:
            status, _, raw = self.request(method, "/api/v1/gates/" + path, payload,
                                          {"Content-Type": "application/json"})
            problem = json.loads(raw)
            self.assertEqual((status, problem["code"]), (500, "invalid_check_evidence"))
            self.assertIn(f"result {last}", problem["message"])
            self.assertIn("incompatible check document", problem["message"])
            self.assertIn(problem["message"], log.read_text())
        self.api("gates/policies", dict(policy, tools=[dict(tool, revision=2)]))
        self.assertEqual(self.api("gates/evaluate", target)["checks"][0]["outcome"], "missing")
        self.assertEqual(self.cli("gate", "result", str(first)), record)


if __name__ == "__main__":
    registry.main(History)
