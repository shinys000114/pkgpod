#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Exercise link-only submission and authenticated review on a temporary host."""
import argparse
from hashlib import sha256
import json
import secrets
import sqlite3
import subprocess
import unittest
from urllib.parse import urljoin

import files


class FileRequests(unittest.TestCase):
    setUp = files.Files.setUp
    start = files.Files.start
    stop = staticmethod(files.Files.stop)
    restart = files.Files.restart
    cli = files.Files.cli
    request = files.Files.request
    download = files.Files.download
    check_snapshot = files.Files.check_snapshot

    def api(self, method, path, body=None, status=200):
        binary = isinstance(body, bytes)
        kind = "application/octet-stream" if binary else "application/json"
        data = body if binary or body is None else json.dumps(body)
        response, _, out = self.request(method, path, data, {"Content-Type": kind})
        self.assertEqual(response, status, out)
        return json.loads(out)

    def create(self, **limits):
        self.cli("repo", "create", files.REPO)
        self.root_url = files.BASE + "/requests"
        rule = dict(title="자료 제출", description="진단 자료", directory="incoming",
                    recipient=None, max_file_bytes=16, max_files=3, max_total_bytes=36,
                    ttl=3600, retain_seconds=86400)
        issued = self.api("POST", self.root_url, {**rule, **limits})
        self.link = issued["path"]
        self.admin = self.root_url + "/" + issued["request"]["id"]
        self.uploads = self.link + "/uploads"
        self.assertTrue(self.link.startswith("/r/"))
        self.assertEqual(self.api("GET", self.root_url), [issued["request"]])
        details = self.api("GET", self.link + "/details")
        self.assertEqual(set(details), {"title", "description", "expires_at", "max_files",
                                        "max_total_bytes", "max_file_bytes", "chunk_bytes"})

    def begin(self, data, status=200):
        spec = dict(key=secrets.token_hex(32), name="분석.txt", size=len(data),
                    sha256=sha256(data).hexdigest())
        result = self.api("POST", self.uploads, spec, status)
        return spec, self.uploads + "/" + result.get("id", "")

    def submit(self, data, restart=False):
        spec, path = self.begin(data)
        if restart:
            self.api("PUT", path+"?offset=0", data[:2])
            self.restart()
        offset = self.api("POST", self.uploads, spec)["offset"]
        self.assertEqual(offset, 2 if restart else 0)
        self.api("PUT", path + f"?offset={offset}", data[offset:])
        status, headers, body = self.request("POST", path+"/finish")
        self.assertEqual(status, 202)
        self.assertEqual(headers["Retry-After"], "30")
        location = urljoin(path+"/finish", headers["Location"])
        self.assertEqual(location, path+"/status")
        result = json.loads(body)
        self.assertEqual(result["state"], "pending")
        self.assertEqual(self.api("GET", location), {"id": result["id"], "state": "pending"})
        self.assertEqual(self.api("POST", path+"/finish", status=202), result)
        self.assertEqual(self.api("POST", self.uploads, spec), result)
        self.assertEqual(self.request("GET", self.admin+"/files/"+result["id"])[2], data)
        return result["id"]

    def test_cli_review(self):
        self.cli("repo", "create", files.REPO)

        def command(action, *args):
            return self.cli("file", "request", action, files.REPO, *args)

        issued = command("issue", "--title", "진단 자료", "--directory", "incoming")
        rule = self.root / "submission.json"
        rule.write_text(json.dumps(dict(id="submitted", revision=0, enabled=True,
            event="file.submitted", target=files.REPO, threshold=1, recover=0,
            delay=0, repeat=0, severity="info", action="review", owner="ops")))
        self.cli("alert", "save", rule)
        link_id = issued["request"]["id"]
        self.assertEqual(command("list"), [issued["request"]])
        self.uploads = issued["path"] + "/uploads"
        self.admin = files.BASE + "/requests/" + link_id
        first = self.submit(b"first")
        second = self.submit(b"second")
        notices = self.cli("alert", "process")["reviews"]
        self.assertCountEqual([n["status"]["reference"] for n in notices],
                              [link_id + "/" + r for r in (first, second)])
        self.assertFalse(command("close", link_id)["accepting"])
        inbox = command("inbox", link_id)
        self.assertEqual(inbox["request"]["pending"], 2)
        version = ("--expected-version", str(inbox["head"]))
        refused = command("review", link_id, "reject", second, *version, "--request-id", "skip")
        self.assertIsNone(refused["version"])
        approve = ("review", link_id, "approve", first, *version, "--request-id", "select")
        result = command(*approve)
        self.assertEqual(result["version"]["version"], 1)
        self.assertEqual(command(*approve), result)
        self.check_snapshot(1, {f"incoming/{first}/분석.txt": b"first"})

    def test_resume_review(self):
        self.create()
        a = self.submit(b"one!")
        b = self.submit(b"two!", restart=True)
        c = self.submit(b"three!")
        self.begin(b"four", 409)
        folder = self.api("GET", self.admin)
        self.assertEqual(folder["request"]["pending_bytes"], 14)
        self.assertEqual(folder["request"]["reserved"], 3)
        self.check_snapshot(0, {})
        op = dict(approve=True, base=0, ids=[a, b], request_id="diagnostics")
        reject = dict(approve=False, base=0, ids=[c], request_id="decline")
        self.assertEqual(self.api("POST", self.admin+"/review", reject), {"count": 1, "version": None})
        self.api("POST", self.admin+"/review", dict(op, ids=[a, c]), 409)
        self.check_snapshot(0, {})
        result = self.api("POST", self.admin+"/review", op)
        self.assertEqual(result["version"]["version"], 1)
        self.restart()
        self.assertEqual(self.api("POST", self.admin+"/review", op), result)
        self.api("POST", self.admin+"/review", dict(op, request_id="stale"), 409)
        self.check_snapshot(1, {f"incoming/{a}/분석.txt": b"one!", f"incoming/{b}/분석.txt": b"two!"})
        self.assertEqual(self.api("GET", self.admin)["request"]["pending_bytes"], 0)
        for receipt, state in ((a, "approved"), (b, "approved"), (c, "rejected")):
            path = self.uploads + "/" + receipt
            self.assertEqual(self.api("GET", path + "/status"), {"id": receipt, "state": state})
            self.assertEqual(self.api("POST", path + "/finish")["state"], state)

    def test_limits_close_retention(self):
        self.create(max_total_bytes=16)
        self.begin(b"x"*17, 409)
        _, path = self.begin(b"unfinished")
        self.api("PUT", path+"?offset=0", b"un")
        self.begin(b"1234567", 409)
        self.submit(b"123456")
        self.assertFalse(self.api("POST", self.admin+"/close")["accepting"])
        self.api("GET", self.link+"/details", status=404)
        self.api("PUT", path+"?offset=2", b"finished", 404)
        self.assertEqual(self.api("GET", self.admin)["request"]["pending"], 1)
        self.stop(self.process)
        with sqlite3.connect(self.root/"data"/"catalog.sqlite") as db:
            self.assertEqual(db.execute("SELECT count(*) FROM live_submissions").fetchone()[0], 1)
            db.execute("UPDATE file_requests SET closed_at=unixepoch()-86401")
            self.assertEqual(db.execute("SELECT count(*) FROM live_submissions").fetchone()[0], 0)
        self.start()
        folder = self.api("GET", self.admin)
        self.assertEqual(folder["request"]["pending"], 0)
        self.assertEqual({r["state"] for r in folder["submissions"]}, {"expired"})

    def test_conflict_keeps_entire_batch_pending(self):
        self.create()
        first = self.submit(b"first")
        second = self.submit(b"second")
        path = f"incoming/{second}/분석.txt"
        local = self.root/"existing"
        local.write_bytes(b"existing")
        self.cli("file", "publish", files.REPO, "--expected-version", "0",
                 "--request-id", "existing", "--put", f"{path}={local}")
        folder = self.api("GET", self.admin)
        self.assertEqual([r["id"] for r in folder["submissions"] if r["conflict"]], [second])
        op = dict(approve=True, base=1, ids=[first, second], request_id="conflict")
        self.api("POST", self.admin+"/review", op, 409)
        self.assertEqual(self.api("GET", self.admin)["request"]["pending"], 2)
        self.check_snapshot(1, {path: b"existing"})

    def test_pending_backup(self):
        self.create()
        self.submit(b"pending")
        backup = self.root/"backup"
        binary = [files.options.bin, "--json"]
        subprocess.run([*binary, "backup", "--data-dir", self.root/"data", "--output", backup],
                       check=True, capture_output=True, timeout=20)
        report = subprocess.check_output([*binary, "verify-backup", "--input", backup], timeout=20)
        self.assertEqual(json.loads(report)["object_bytes"], 7)

    def test_expiry(self):
        self.create()
        receipt = self.submit(b"xyzw")
        self.stop(self.process)
        with sqlite3.connect(self.root/"data"/"catalog.sqlite") as db:
            db.execute("UPDATE file_requests SET expires_at=unixepoch()-1")
        self.start()
        self.begin(b"late", 404)
        op = dict(approve=True, base=0, ids=[receipt], request_id="retained")
        self.api("POST", self.admin+"/review", op)
        self.check_snapshot(1, {f"incoming/{receipt}/분석.txt": b"xyzw"})


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--bin", required=True)
    parser.set_defaults(client_bin=None)
    files.options = parser.parse_args()
    unittest.main(argv=[__file__])
