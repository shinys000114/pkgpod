#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Exercise signed delivery and restart recovery using only loopback processes."""

import argparse
from contextlib import closing
import hmac
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
from pathlib import Path
import queue
import secrets
import selectors
import sqlite3
import time
import subprocess
import threading
import unittest
from urllib.parse import urlsplit

import files
from openapi import files_upstream


class Receiver(BaseHTTPRequestHandler):
    def do_POST(self):
        data = self.rfile.read(int(self.headers["Content-Length"]))
        if self.path == "/original" and self.headers["X-Pkgpod-Attempt"] == "1":
            self.send_response(503)
        elif self.path == "/retry" and self.headers["X-Pkgpod-Attempt"] == "1":
            self.send_response(422)
        elif (self.path == "/labels" and self.headers["X-Pkgpod-Attempt"] == "1"
              and json.loads(data)["ref_seq"] == 2):
            self.send_response(422)
        elif self.path == "/redirect":
            self.send_response(307)
            self.send_header("Location", "/other")
        else:
            self.send_response(204)
        self.end_headers()
        self.server.events.put((self.path, self.headers, data))

    def log_message(self, *args):
        pass


class Webhook(files.Files):
    def setUp(self):
        self.target = None
        super().setUp()
        self.key = secrets.token_hex(32).encode()
        self.key_file = self.root / "hook.key"
        self.key_file.write_bytes(self.key + b"\r\n")
        receiver = HTTPServer(("127.0.0.1", 0), Receiver)
        self.receiver = f"http://127.0.0.1:{receiver.server_port}"
        self.events = receiver.events = queue.Queue()
        worker = threading.Thread(target=receiver.serve_forever, daemon=True)
        worker.start()
        self.addCleanup(receiver.server_close)
        self.addCleanup(worker.join, files.TIMEOUT)
        self.addCleanup(receiver.shutdown)

    def start(self):
        if self.target is None:
            return super().start()
        args = [files.options.bin, "serve", "--dev", "--listen", "127.0.0.1:0",
                "--data-dir", self.root / "data", "--webhook-url", self.receiver + self.target,
                "--webhook-key-file", self.key_file]
        if getattr(self, "all_events", False):
            args.append("--webhook-all-events")
        if getattr(self, "config", None):
            args.extend(["--webhook-config", self.config])
        for url in getattr(self, "upstreams", ()):
            args.extend(["--allow-upstream", url])
        self.process = subprocess.Popen(args, stdout=subprocess.PIPE, text=True)
        self.addCleanup(self.stop, self.process)
        with selectors.DefaultSelector() as ready:
            ready.register(self.process.stdout, selectors.EVENT_READ)
            self.assertTrue(ready.select(files.TIMEOUT))
            self.url = self.process.stdout.readline().strip().rstrip("/")
        address = urlsplit(self.url)
        self.assertEqual(address.hostname, "127.0.0.1")
        self.port = address.port

    def receive(self, version, attempt, repo=files.REPO):
        path, headers, data = self.events.get(timeout=files.TIMEOUT)
        self.assertEqual(path, self.target)
        self.assertEqual(headers.get_content_type(), "application/json")
        self.assertEqual(headers["X-Pkgpod-Attempt"], str(attempt))
        expected = "sha256=" + hmac.digest(self.key, data, "sha256").hex()
        self.assertEqual(headers["X-Pkgpod-Signature-256"], expected)
        self.assertIsNone(headers["Authorization"])
        body = json.loads(data)
        self.assertRegex(body["delivery_id"], r"^[0-9a-f]{32}$")
        self.assertEqual(headers["X-Pkgpod-Delivery"], body["delivery_id"])
        self.assertEqual(body, {"event": "repository.version", "delivery_id": body["delivery_id"],
                                "repo": repo, **version})
        return data

    def publish_version(self, base, content, request):
        file = self.root / "artifact"
        file.write_bytes(content)
        return self.cli("file", "publish", files.REPO, "--expected-version", str(base),
                        "--request-id", request, "--put", f"app={file}")

    def test_imports(self):
        with files_upstream() as upstream:
            upstream.artifact = b"local package"
            self.upstreams = [upstream.url]
            self.target = "/events"
            self.restart()
            config = ["--host", f"127.0.0.1:{self.port}", "--format", "files", "--public"]
            self.cli("source", "create", "mirror", "--mode", "mirror", "--url", upstream.url,
                     "--prefix", "mirror", *config)
            self.cli("repo", "fork", "mirror", "--to", "local", "--version", "1")
            self.cli("group", "publish", "combined", "--member", "mirror@1", "--member", "local@1",
                     "--expected-version", "0", "--prefix", "combined", *config)
            for repo in ("mirror", "local", "combined"):
                version, = self.cli("version", "list", repo)
                self.receive(version, 1, repo)

    def post(self, path, payload):
        status, _, body = self.request("POST", path, json.dumps(payload),
                                       {"Content-Type": "application/json"})
        self.assertEqual(status, 200, body)
        return json.loads(body)

    def collect(self, count):
        results = []
        for _ in range(count):
            path, headers, data = self.events.get(timeout=files.TIMEOUT)
            self.assertEqual(path, self.target)
            expected = "sha256=" + hmac.digest(self.key, data, "sha256").hex()
            self.assertEqual(headers["X-Pkgpod-Signature-256"], expected)
            event = json.loads(data)
            self.assertEqual(event["delivery_id"], headers["X-Pkgpod-Delivery"])
            results.append(event)
        self.assertEqual(len({e["delivery_id"] for e in results}), count)
        return results

    def wait_state(self, event_id, state):
        for _ in range(100):
            detail = self.cli("webhook", "show", event_id)
            if detail["delivery"]["state"] == state:
                return detail
            time.sleep(0.05)
        self.fail(detail)

    def test_templates(self):
        self.cli("repo", "create", files.REPO)
        self.cli("repo", "create", "another")
        self.config = self.root / "events.json"
        sample = self.root / "sample.json"
        preview = ["webhook-preview", "--config", self.config, "--sample", sample]
        sample.write_text(json.dumps(dict(event="job.completed", repo=files.REPO,
                                          version=3, summary='한글 "인용"\n' + "길게 " * 500)))
        for bad in ('{', '{"events":["unknown"]}', '{"template":{"text":"{{unknown}}"}}',
                    '{"template":{"text":"{{version"}}'):
            self.config.write_text(bad)
            self.assertEqual(self.cli(*preview, status=2)["code"], "invalid_config")
        self.config.write_text(json.dumps(dict(
            events=["job.completed", "label.changed"], repositories=[files.REPO],
            template={"kind": "{{event}}", "id": "{{delivery_id}}", "job": "{{request_id}}",
                      "v": "{{version}}", "missing": "{{rollback_from}}",
                      "items": ["요약 {{summary}}", "{{repo}} #{{version}}"]})))
        result = self.cli(*preview)
        self.assertTrue(result["selected"])
        self.assertEqual(result["body"]["items"], [
            "요약 " + json.loads(sample.read_text())["summary"], f"{files.REPO} #3"])
        self.assertEqual(result["body"]["v"], 3)
        self.assertIsNone(result["body"]["missing"])
        sample.write_text(json.dumps(dict(event="job.completed", repo="another")))
        self.assertFalse(self.cli(*preview)["selected"])
        self.assertTrue(self.events.empty())
        self.target = "/retry"
        self.restart()
        artifact = self.root / "another.bin"
        artifact.write_bytes(b"filtered")
        self.cli("file", "publish", "another", "--expected-version", "0",
                 "--request-id", "skip", "--put", f"app={artifact}")
        self.publish_version(0, b"first", "include")
        _, headers, data = self.events.get(timeout=files.TIMEOUT)
        event_id = headers["X-Pkgpod-Delivery"]
        self.assertEqual(headers["X-Pkgpod-Template"], result["revision"])
        self.assertEqual(headers["X-Pkgpod-Signature-256"],
                         "sha256=" + hmac.digest(self.key, data, "sha256").hex())
        self.assertEqual(json.loads(data), dict(
            kind="job.completed", id=event_id, job="include", v=1, missing=None,
            items=[f"요약 job.completed {files.REPO} #1", f"{files.REPO} #1"]))
        failed = self.wait_state(event_id, "failed")
        self.assertEqual(failed["payload"].encode(), data)
        self.assertEqual(len(self.cli("webhook", "list")), 1)
        self.config.write_text('{"preset":"messenger"}')
        self.restart()
        self.cli("webhook", "retry", event_id, "--expected-attempt", "1")
        _, retry, repeated = self.events.get(timeout=files.TIMEOUT)
        self.assertEqual(repeated, data)
        self.assertEqual(retry["X-Pkgpod-Template"], result["revision"])
        self.assertEqual(retry["X-Pkgpod-Attempt"], "2")
        self.publish_version(1, b"second", "second")
        _, new, body = self.events.get(timeout=files.TIMEOUT)
        self.assertNotEqual(new["X-Pkgpod-Template"], result["revision"])
        self.assertEqual(json.loads(body), {"text": f"repository.version {files.REPO} #2"})

    def test_manual_retry(self):
        self.cli("repo", "create", files.REPO)
        self.target = "/retry"
        self.restart()
        version = self.publish_version(0, b"first", "manual")
        data = self.receive(version, 1)
        event_id = json.loads(data)["delivery_id"]
        failed = self.wait_state(event_id, "failed")
        self.assertEqual(failed["payload"].encode(), data)
        self.assertEqual(failed["history"][0]["status"], 422)
        retry = ["webhook", "retry", event_id, "--expected-attempt"]
        self.cli(*retry, "2", status=3)
        self.target = "/other"
        self.restart()
        self.wait_state(event_id, "paused")
        self.cli(*retry, "1", status=3)
        self.target = "/retry"
        self.restart()
        self.assertEqual(self.cli(*retry, "1")["state"], "pending")
        self.assertEqual(self.receive(version, 2), data)
        done = self.wait_state(event_id, "delivered")
        self.assertEqual([a["status"] for a in done["history"]], [422, 204])
        self.cli(*retry, "1", status=3)
        self.cli(*retry, "2", status=3)
        self.restart()
        self.assertEqual(self.cli("webhook", "show", event_id), done)

    def test_jobs_and_channels(self):
        self.cli("repo", "create", files.REPO)
        self.publish_version(0, b"one", "one")
        self.publish_version(1, b"two", "two")
        for version in (1, 2):
            self.cli("bundle", "create", f"b{version}", "--pin", f"{files.REPO}@{version}")
        self.target = "/events"
        self.all_events = True
        self.restart()

        # 08-4. More than four pages at the same second, a next-second
        # sentinel, and one uncommitted job that must never appear.
        with closing(sqlite3.connect(self.root / "data/catalog.sqlite")) as db:
            sql = """INSERT INTO jobs(repo,request_id,fingerprint,version,created_at)
                     SELECT id,?,zeroblob(32),2,? FROM repositories WHERE name=?"""
            db.execute(sql, ("aborted", 123, files.REPO))
            db.rollback()
            db.executemany(sql, [(f"same-{n}", 123, files.REPO) for n in range(9)])
            db.execute(sql, ("next-second", 124, files.REPO))
            db.commit()
        # An unchanged publication commits one job. Request replay commits none.
        for _ in range(2):
            self.assertEqual(self.publish_version(2, b"two", "noop")["version"], 2)
        for base, bundle in enumerate(("b1", "b2", "b1")):
            self.cli("channel", "promote", "stable", "--bundle", bundle,
                     "--expected-generation", str(base))
        operation = dict(action="channel.promote", base=3, subject="b2", target="stable",
                         request_id="promote")
        plans = "/api/v1/operations/plans"
        plan = self.post(plans, operation)
        for _ in range(2):
            self.post(plans + "/" + plan["plan_id"] + "/apply", {})
        events = self.collect(16)
        jobs = [e for e in events if e["event"] == "job.completed"]
        self.assertEqual([j["request_id"] for j in jobs],
                         [f"same-{i}" for i in range(9)] + ["next-second", "noop"])
        self.assertEqual([e["created_at"] for e in jobs[:10]], [123] * 9 + [124])
        channels = [e for e in events if e["event"] == "channel.changed"]
        self.assertEqual([(e["generation"], e["bundle"]) for e in channels],
                         [(1, "b1"), (2, "b2"), (3, "b1"), (4, "b2")])
        self.assertEqual(events[-1]["event"], "operation.completed")
        self.assertEqual(events[-1]["action"], operation["action"])
        self.assertEqual(events[-1]["plan_id"], plan["plan_id"])
        self.wait_state(events[-1]["delivery_id"], "delivered")
        self.restart()
        listed = []
        cursor = 0
        for _ in range(9):
            page = self.cli("webhook", "list", "--after", str(cursor), "--limit", "2")
            if not page:
                break
            self.assertLessEqual(len(page), 2)
            for e in page:
                self.assertGreater(e["seq"], cursor)
                cursor = e["seq"]
                listed.append(e["delivery_id"])
        self.assertEqual(listed, [e["delivery_id"] for e in events])
        self.assertEqual(self.cli("webhook", "list", "--after", str(cursor), "--limit", "2"), [])
        self.assertEqual(self.request("GET", "/api/v1/webhooks?limit=0")[0], 400)

    def test_label_history(self):
        self.cli("repo", "create", files.REPO)
        self.publish_version(0, b"one", "one")
        self.publish_version(1, b"two", "two")
        # 08-3. One failed delivery must survive the next three successful moves.
        self.target = "/labels"
        self.all_events = True
        self.restart()
        moves = [(0, 1), (1, 2), (2, 1), (1, 2), (2, 1)]
        for previous, version in moves:
            action = "move" if previous else "label"
            self.post(files.BASE + "/refs", dict(action=action, name="canary",
                                                 expected=previous, version=version))
        self.cli("label", "move", files.REPO, "canary", "--expected-version", "2", "--version", "1",
                 status=3)
        events = self.collect(len(moves))
        self.assertTrue(all(e["event"] == "label.changed" and e["name"] == "canary" for e in events))
        self.assertEqual([(e["previous"], e["version"]) for e in events], moves)
        self.assertEqual([e["ref_seq"] for e in events], list(range(1, 6)))
        self.wait_state(events[-1]["delivery_id"], "delivered")
        self.restart()
        queue_before = self.cli("webhook", "list")
        self.assertEqual([e["delivery_id"] for e in queue_before], [e["delivery_id"] for e in events])
        self.assertEqual([e["state"] for e in queue_before],
                         ["delivered", "failed", "delivered", "delivered", "delivered"])

        # Redelivering an intermediate move must keep its identity and body,
        # even though later moves already point to a different version.
        original = events[1]
        event_id = original["delivery_id"]
        payload = self.cli("webhook", "show", event_id)["payload"].encode()
        command = ["webhook", "retry", event_id, "--expected-attempt", "1"]
        self.cli(*command)
        path, headers, raw = self.events.get(timeout=files.TIMEOUT)
        self.assertEqual((path, headers["X-Pkgpod-Attempt"], headers["X-Pkgpod-Delivery"]),
                         (self.target, "2", event_id))
        self.assertEqual(raw, payload)
        self.assertEqual(json.loads(raw), original)
        done = self.wait_state(event_id, "delivered")
        self.assertEqual([row["status"] for row in done["history"]], [422, 204])
        self.cli(*command, status=3)
        self.assertEqual([e["delivery_id"] for e in self.cli("webhook", "list")],
                         [e["delivery_id"] for e in events])

    def test_delivery(self):
        self.cli("repo", "create", files.REPO)
        self.publish_version(0, b"before subscription", "first")
        self.target = "/original"
        self.restart()
        second = self.publish_version(1, b"published", "second")
        first_send = self.receive(second, 1)  # receiver returned Service Unavailable
        self.assertEqual(self.publish_version(1, b"published", "second"), second)
        self.assertEqual(self.publish_version(2, b"published", "unchanged")["version"], 2)

        # An unavailable receiver did not undo publication. A new destination
        # receives a new rollback event, never the pending original delivery.
        self.target = "/replacement"
        self.restart()
        self.assertEqual(self.cli("file", "list", files.REPO)["version"], 2)
        rolled = self.cli("version", "rollback", files.REPO, "--expected-version", "2",
                          "--request-id", "restore", "--to-version", "1")
        self.assertEqual(rolled["rollback_from"], 1)
        self.receive(rolled, 1)
        with self.assertRaises(queue.Empty):
            self.events.get(timeout=3)

        self.target = "/original"
        self.restart()
        self.assertEqual(self.receive(second, 2), first_send)
        with self.assertRaises(queue.Empty):
            self.events.get(timeout=1)
        self.restart()
        with self.assertRaises(queue.Empty):
            self.events.get(timeout=1)

        self.target = "/redirect"
        self.restart()
        fourth = self.publish_version(3, b"last", "fourth")
        self.receive(fourth, 1)
        with self.assertRaises(queue.Empty):
            self.events.get(timeout=1)
        self.target = None
        self.restart()
        self.publish_version(4, b"disabled", "fifth")
        self.target = "/redirect"
        self.restart()
        with self.assertRaises(queue.Empty):
            self.events.get(timeout=1)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", type=Path, required=True)
    files.options = parser.parse_args()
    files.options.bin = files.options.bin.resolve(strict=True)
    files.options.client_bin = None
    suite = unittest.TestSuite(Webhook(name) for name in (
        "test_imports", "test_templates", "test_manual_retry", "test_jobs_and_channels", "test_label_history", "test_delivery"))
    if not unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful():
        raise SystemExit(1)
