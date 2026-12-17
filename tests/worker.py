#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Exercise built-in and standalone schedulers with a local HTTP fixture."""
import argparse
from contextlib import closing
import json
import os
from pathlib import Path
import secrets
import select
import signal
import sqlite3
import subprocess
from threading import Event
import time
import unittest
from urllib.parse import urlsplit

import files
import identity
import sources


class Worker(sources.Sources):
    def start(self, integrated=False, isolated=False):
        if not hasattr(self, "password"):
            self.volume = self.directory / "volume"
            self.volume.mkdir()
            self.password = secrets.token_urlsafe(24)
            self.env = {k: v for k, v in os.environ.items() if not k.startswith("PKGPOD_")}
            self.env.update(NO_PROXY="127.0.0.1", no_proxy="127.0.0.1")
            self.common = ["--data-dir", self.directory, "--volume", self.volume,
                           "--reserve-bytes", "1"]
            self.approval = ["--allow-upstream", self.upstream.url]
            init = subprocess.run([options.bin, "init", "--data-dir", self.directory,
                                   "--admin", "owner", "--password-stdin"],
                                  input=self.password + "\n", text=True, env=self.env,
                                  capture_output=True, timeout=files.TIMEOUT)
            self.assertEqual(init.returncode, 0, init.stderr)
        self.server = subprocess.Popen(
            [options.bin, "serve", "--listen", f"127.0.0.1:{self.port}",
             *self.common, *self.approval, *([] if integrated else ["--external-worker"]),
             *(["--isolate-sync"] if isolated else [])],
            stdout=subprocess.PIPE, text=True, env=self.env,
        )
        self.addCleanup(self.stop, self.server)
        self.assertTrue(select.select([self.server.stdout], [], [], files.TIMEOUT)[0])
        self.url = self.server.stdout.readline().strip()
        addr = urlsplit(self.url)
        self.assertEqual((addr.scheme, addr.hostname), ("http", "127.0.0.1"), self.url)
        self.port, self.host = addr.port, addr.netloc
        self.token = identity.Identity.cli(self, None, "login", "--name", "owner",
                                           "--password-stdin", password=self.password)["token"]

    def cli(self, *args, status=0):
        return identity.Identity.cli(self, self.token, *args, status=status)

    def due(self):
        # Advance just the scheduled source's effective clock in this
        # isolated catalog. No sleeping for a minute between checks.
        with closing(sqlite3.connect(self.directory / "catalog.sqlite")) as db, db:
            self.assertEqual(db.execute(
                "UPDATE sources SET checked_at = checked_at - interval - 1 WHERE interval > 0"
            ).rowcount, 1)

    def once(self, allowed=True, expected=0):
        result = subprocess.run([options.bin, "--json", "worker", "--once", *self.common,
                                 *(self.approval if allowed else [])],
                                capture_output=True, text=True, timeout=files.TIMEOUT, env=self.env)
        self.assertEqual(result.returncode, expected, result.stderr)
        return result

    def enqueue(self, repo, key, *args, status=0):
        return self.cli("queue", "sync", repo, "--expected-version", "1",
                        "--request-id", key, *args, status=status)

    def show(self, job):
        return self.cli("queue", "show", str(job["id"]))

    def test_review_and_dependencies(self):
        self.upstream.artifact = b"first"
        self.create("left", "mirror")
        self.create("right", "mirror")
        password = secrets.token_urlsafe(24)
        identity.Identity.cli(self, self.token, "user", "create", "reviewer",
                              "--admin", "--password-stdin", password=password)
        token = identity.Identity.cli(self, None, "login", "--name", "reviewer",
                                      "--password-stdin", password=password)["token"]

        def review(job, action, status=0):
            return identity.Identity.cli(self, token, "queue", "decide",
                                         str(job["id"]), action, status=status)

        gate = self.enqueue("left", "gate", "--approval-required")
        self.assertEqual(gate, self.enqueue("left", "gate", "--approval-required"))
        self.assertEqual(self.enqueue("right", "gate", status=3)["code"], "request_reused")
        self.enqueue("left", "future", "--after", "999:success", status=2)
        self.cli("queue", "decide", str(gate["id"]), "approve", status=7)
        child = self.enqueue("right", "child", "--after", f"{gate['id']}:success")
        nested = self.enqueue("right", "nested", "--after", f"{child['id']}:success")
        fallback = self.enqueue("right", "alert", "--after", f"{gate['id']}:failure")
        final = self.enqueue("right", "cleanup", "--after", f"{child['id']}:finished",
                             "--after", f"{fallback['id']}:success")
        independent = self.enqueue("right", "independent")
        self.assertEqual(json.loads(self.once().stdout), {"checked": 1, "failed": 0})
        self.assertEqual(self.show(independent)["state"], "succeeded")
        self.assertEqual(self.show(child)["attempts"], [])
        self.assertIn("waiting for job", self.show(child)["reason"])
        self.assertIn("approval", self.show(gate)["reason"])
        stale = self.enqueue("left", "stale", "--approval-required")
        self.assertEqual(review(gate, "approve")["reviewer"], "reviewer")
        self.upstream.artifact = b"second"
        self.cli("source", "sync", "left", "--expected-version", "1")
        self.assertEqual(review(stale, "approve", status=3)["code"], "version_conflict")
        self.assertEqual(review(stale, "reject")["state"], "rejected")
        self.upstream.artifact = b"first"
        self.assertEqual(json.loads(self.once(expected=1).stdout), {"checked": 3, "failed": 1})
        self.assertEqual(self.show(gate)["state"], "failed")
        for job in (child, nested):
            self.assertEqual(self.show(job)["state"], "skipped")
            self.assertEqual(self.show(job)["attempts"], [])
        self.assertEqual(self.show(fallback)["result_version"], 1)
        self.assertEqual(self.show(final)["state"], "succeeded")
        self.assertEqual(self.show(final)["parents"][-1],
                         {"id": fallback["id"], "repo": "right",
                          "state": "succeeded", "result_version": 1})
        self.assertEqual(self.request("GET", "/left/bundle.bin")[2], b"second")

        # Approval cannot survive a disabled administrator. A dependency
        # receipt remains pinned even as the parent source advances.
        disabled = self.enqueue("right", "disabled", "--approval-required")
        review(disabled, "approve")
        self.cli("user", "set-enabled", "reviewer", "false")
        self.upstream.artifact = b"third"
        self.assertEqual(json.loads(self.once(expected=1).stdout), {"checked": 1, "failed": 1})
        self.assertEqual(self.show(disabled)["state"], "failed")
        self.assertEqual(self.cli("source", "show", "right")["version"], 1)
        self.cli("source", "sync", "right", "--expected-version", "1")
        self.assertEqual(self.show(final)["parents"][-1]["result_version"], 1)
        self.assertEqual(self.request("GET", "/left/bundle.bin")[2], b"second")

    def test_priority_and_fairness(self):
        self.upstream.artifact = b"same"
        for repo in ("alpha", "beta", "urgent", "aged"):
            self.create(repo, "mirror")
        self.enqueue("alpha", "first")
        self.enqueue("alpha", "second")
        self.enqueue("beta", "other")
        self.enqueue("aged", "old", "--priority", "4")
        self.enqueue("urgent", "now", "--priority", "0")
        with closing(sqlite3.connect(self.directory / "catalog.sqlite")) as db, db:
            db.execute("UPDATE sync_jobs SET queued_at=queued_at-1201 WHERE request_id='old'")
        self.assertEqual(json.loads(self.once().stdout), {"checked": 5, "failed": 0})
        jobs = self.cli("queue", "list")
        ordered = sorted(jobs, key=lambda j: j["attempts"][0]["seq"])
        self.assertEqual([j["input"]["request_id"] for j in ordered],
                         ["old", "now", "first", "other", "second"])
        self.assertEqual(self.cli("queue", "list", "--after", str(jobs[2]["id"]),
                                  "--limit", "1"), jobs[3:4])

    def test_isolated(self):
        self.upstream.artifact = b"before"
        self.create("isolated", "mirror")
        job = self.enqueue("isolated", "one")
        self.upstream.artifact = b"after"
        self.stop(self.server)
        self.start(integrated=True, isolated=True)
        deadline = time.monotonic() + files.TIMEOUT
        while time.monotonic() < deadline:
            done = self.show(job)
            if done["state"] not in ("queued", "running"):
                break
            time.sleep(.2)
        self.assertEqual(done["state"], "succeeded", done)
        self.assertEqual(done["result_version"], 2)
        self.assertEqual([a["generation"] for a in done["attempts"]], [1])
        self.assertEqual(self.request("GET", "/isolated/bundle.bin")[2], b"after")

    def test_restart_during_fetch(self):
        self.upstream.artifact = b"old"
        self.create("resumable", "mirror")
        queued = self.enqueue("resumable", "once")
        self.upstream.artifact = b"new"
        entered, resume = Event(), Event()
        original = self.upstream.RequestHandlerClass

        class HoldRequest(original):
            def do_GET(self):
                entered.set()
                resume.wait(files.TIMEOUT)

        self.upstream.RequestHandlerClass = HoldRequest
        worker = subprocess.Popen([options.bin, "worker", "--once", *self.common, *self.approval],
                                  env=self.env, stdout=subprocess.PIPE)
        try:
            self.assertTrue(entered.wait(files.TIMEOUT))
            self.assertEqual(self.show(queued)["state"], "running")
        finally:
            self.stop(worker)
            self.upstream.RequestHandlerClass = original
            resume.set()
        self.assertEqual(self.request("GET", "/resumable/bundle.bin")[2], b"old")
        self.assertEqual(json.loads(self.once().stdout), {"checked": 1, "failed": 0})
        done = self.show(queued)
        self.assertEqual([(a["generation"], a["state"]) for a in done["attempts"]],
                         [(1, "interrupted"), (2, "succeeded")])
        self.assertEqual(done["result_version"], 2)
        self.assertEqual(self.enqueue("resumable", "once"), done)
        self.assertEqual(self.request("GET", "/resumable/bundle.bin")[2], b"new")
        self.assertEqual(json.loads(self.once().stdout), {"checked": 0, "failed": 0})

    def test_cutover_calendar(self):
        repos = {"debian", "debian-security", "board-archive", "ubuntu", "ubuntu-ports",
                 "images-mirror"}
        self.upstream.artifact = b"initial"
        for repo in sorted(repos):
            self.create(repo, "mirror", 0)
        self.common.extend(["--sync-schedule", Path(__file__).with_name("cutover-sync.toml")])
        self.upstream.artifact = b"refresh"
        # Each calendar has at least one missed slot in the last day.
        self.assertEqual(json.loads(self.once().stdout), {"checked": len(repos), "failed": 0})
        jobs = self.cli("queue", "list")
        self.assertEqual({j["input"]["repo"] for j in jobs}, repos)
        self.assertTrue(all(j["result_version"] == 2 for j in jobs))

    def test_named_schedules(self):
        self.upstream.artifact = b"initial"
        for repo in ("fixed", "regular", "week", "closed", "skip"):
            self.create(repo, "mirror", 60 if repo == "closed" else 0)
        self.due()
        now = int(time.time())
        slot = time.gmtime(now - 300)
        future = time.gmtime(now + 7200)
        path = self.directory / "sync.toml"
        path.write_text(f"""
[[schedule]]
name = "first"
repo = "fixed"
at = {now - 2}
[[schedule]]
name = "interval"
repo = "regular"
at = {now - 7300}
every_seconds = 3600
[[schedule]]
name = "daily"
repo = "week"
cron = "{slot.tm_min} {slot.tm_hour} * * *"
[[schedule]]
name = "later"
repo = "closed"
at = {now - 300}
start = "{future.tm_hour:02}:00"
end = "{(future.tm_hour + 1) % 24:02}:00"
[[schedule]]
name = "ignore"
repo = "skip"
at = {now - 300}
missed = "skip"
""")
        self.common.extend(["--sync-schedule", path])
        self.upstream.artifact = b"next"
        self.assertEqual(json.loads(self.once().stdout), {"checked": 3, "failed": 0})
        self.assertEqual(json.loads(self.once().stdout), {"checked": 0, "failed": 0})
        jobs = self.cli("queue", "list")
        self.assertEqual({j["input"]["repo"] for j in jobs}, {"fixed", "regular", "week"})
        self.assertTrue(all(j["result_version"] == 2 for j in jobs))
        self.assertEqual(self.cli("source", "show", "closed")["version"], 1)
        report = self.request("GET", "/api/v1/diagnostics",
                              headers={"Authorization": "Bearer " + self.token})
        self.assertEqual(report[0], 200)
        stats = json.loads(report[2])["scheduler"]
        self.assertTrue(1 <= stats["limit"] <= 32)
        self.assertEqual(stats["transfers"], 0)
        self.assertGreaterEqual(stats["requests"], 1)
        path.write_text("[[schedule]]\nname='invalid'\nrepo='week'\ncron='bad'")
        self.assertIn("Invalid sync schedule", self.once(expected=1).stderr)

    def test_worker(self):
        self.upstream.artifact = b"one"
        self.assertEqual(self.create("daily", "mirror", 60)["version"], 1)
        self.assertEqual(self.create("manual", "mirror")["version"], 1)
        self.assertEqual(json.loads(self.once().stdout), {"checked": 0, "failed": 0})

        # These directories resemble abandoned uploads. Only the HTTP
        # server owns their lifecycle. The worker must leave them untouched.
        sentinels = []
        for name, length in [("uploads", 32), ("staging", 64)]:
            folder = self.directory / name / ("a" * length)
            folder.mkdir()
            sentinels.append(folder / "partial")
            sentinels[-1].write_bytes(b"unfinished")
            os.utime(folder, (1, 1))

        self.upstream.artifact = b"two"
        self.due()
        blocked = self.once(allowed=False, expected=1)
        self.assertEqual(json.loads(blocked.stdout), {"checked": 1, "failed": 1})
        current = self.cli("source", "show", "daily")
        self.assertEqual(current["version"], 1)
        self.assertTrue(current["last_error"])
        self.assertEqual(self.request("GET", "/daily/bundle.bin")[2], b"one")
        self.due()
        self.assertEqual(json.loads(self.once().stdout), {"checked": 1, "failed": 0})
        self.assertEqual(self.request("GET", "/daily/bundle.bin")[2], b"two")
        self.assertEqual(self.request("GET", "/manual/bundle.bin")[2], b"one")

        self.upstream.artifact = b"three"
        self.due()
        worker = subprocess.Popen([options.bin, "worker", *self.common, *self.approval],
                                  env=self.env, stdout=subprocess.PIPE, text=True)
        self.addCleanup(self.stop, worker)
        deadline = time.monotonic() + files.TIMEOUT
        while self.cli("source", "show", "daily")["version"] != 3:
            self.assertIsNone(worker.poll())
            if time.monotonic() > deadline:
                self.fail("worker did not refresh the scheduled source")
            time.sleep(0.1)
        self.assertEqual(self.request("GET", "/daily/bundle.bin")[2], b"three")
        self.assertIn("scheduler already running", self.once(expected=1).stderr)
        for marker in sentinels:
            self.assertEqual(marker.read_bytes(), b"unfinished")
        worker.send_signal(signal.SIGINT)
        self.assertEqual(worker.wait(files.TIMEOUT), 0)
        self.assertEqual(worker.stdout.read(), "")
        self.assertEqual(json.loads(self.once().stdout), {"checked": 0, "failed": 0})

        self.stop(self.server)
        self.start(integrated=True)
        self.assertIn("scheduler already running", self.once(expected=1).stderr)
        self.stop(self.server)
        self.upstream.artifact = b"four"
        self.due()
        self.assertEqual(json.loads(self.once().stdout), {"checked": 1, "failed": 0})
        self.start()
        self.assertEqual(self.request("GET", "/daily/bundle.bin")[2], b"four")
        self.assertEqual(self.cli("source", "show", "manual")["version"], 1)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", type=Path, required=True)
    parser.add_argument("--client-bin", type=Path)
    options = parser.parse_args()
    options.bin = options.bin.resolve(strict=True)
    if options.client_bin:
        options.client_bin = options.client_bin.resolve(strict=True)
    identity.options = sources.options = options
    tests = unittest.TestSuite(Worker(name) for name in (
        "test_worker", "test_review_and_dependencies", "test_priority_and_fairness",
        "test_restart_during_fetch", "test_named_schedules", "test_cutover_calendar", "test_isolated"
    ))
    if not unittest.TextTestRunner(verbosity=2).run(tests).wasSuccessful():
        raise SystemExit(1)
