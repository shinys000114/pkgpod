#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Exercise Files across real server restarts. Requires only Python 3.9+."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
from http.client import HTTPConnection
import json
import os
from pathlib import Path
import queue
import subprocess
import tempfile
import threading
import unittest
from urllib.parse import urlencode, urlsplit


REPO = "builds"
BASE = "/api/v1/repos/" + REPO
FIRST, SECOND = "day-1/pkg.bin", "day-2/pkg.bin"
INITIAL = {FIRST: b"alpha\x00build", SECOND: b"beta\xffbuild"}
CHANGED = {FIRST: b"replacement"}
TIMEOUT = 20


def entry(path, data):
    return {"path": path, "sha256": sha256(data).hexdigest(), "size": len(data)}


class Files(unittest.TestCase):
    def setUp(self):
        root = tempfile.TemporaryDirectory(prefix="pkgpod-files-")
        self.addCleanup(root.cleanup)
        self.root = Path(root.name)
        self.start()

    def start(self, port=0, *, isolate_sync=False):
        self.process = subprocess.Popen(
            [options.bin, "serve", "--dev", "--listen", f"127.0.0.1:{port}", "--data-dir", self.root / "data",
             *(["--isolate-sync"] if isolate_sync else []),
             *[arg for url in getattr(self, "upstreams", ()) for arg in ("--allow-upstream", url)]],
            stdout=subprocess.PIPE, text=True,
        )
        self.addCleanup(self.stop, self.process)
        startup = queue.Queue()
        out = self.process.stdout
        threading.Thread(target=lambda: startup.put(out.readline()), daemon=True).start()
        try:
            self.url = startup.get(timeout=TIMEOUT).strip().rstrip("/")
        except queue.Empty:
            self.fail("timed out waiting for pkgpod to announce its listening address")
        addr = urlsplit(self.url)
        self.assertEqual((addr.scheme, addr.hostname), ("http", "127.0.0.1"), self.url)
        self.assertTrue(addr.port, self.url)
        self.port = addr.port

    @staticmethod
    def stop(process):
        if process.poll() is None:
            process.kill()
        process.wait(timeout=TIMEOUT)
        process.stdout.close()

    def restart(self):
        # No graceful shutdown: only already durable results may be visible.
        self.stop(self.process)
        self.start()

    def cli(self, *args, status=0):
        result = subprocess.run(
            [options.client_bin or options.bin, "--server", self.url, "--json", *args],
            env={**os.environ, "NO_PROXY": "127.0.0.1", "no_proxy": "127.0.0.1"},
            capture_output=True, timeout=TIMEOUT,
        )
        self.assertEqual(result.returncode, status, repr(result))
        return json.loads(result.stderr if status else result.stdout)

    def request(self, method, url, data=None, headers=None):
        connection = HTTPConnection("127.0.0.1", self.port, timeout=TIMEOUT)
        try:
            connection.request(method, url, data, headers or {})
            response = connection.getresponse()
            return response.status, response.headers, response.read()
        finally:
            connection.close()

    def test_guided_repository(self):
        formats = self.cli("guide", "formats")
        self.assertEqual(len(formats), 23)
        self.assertIn("pool/main/", self.cli("--lang", "ko", "guide", "apt")["guide"])
        name = "example"
        create = ["repo", "create", name, "--format", "apt"]
        self.assertEqual(self.cli(*create, "--dry-run")["format"], "deb")
        self.assertEqual(self.cli("repo", "list"), [])
        self.assertEqual(self.cli(*create)["revision"], 1)
        self.cli(*create, status=3)
        self.cli("repo", "create", "bad", "--format", "unknown", status=2)
        local = self.root / "sample.deb"
        local.write_bytes(b"sample")
        upload = ["package", "upload", name, local, "--expected-version", "0", "--request-id", "test"]
        self.assertEqual(self.cli(*upload, "--dry-run")["path"], "pool/main/sample.deb")
        self.assertEqual(self.cli(*upload)["version"], 1)
        self.assertEqual(self.cli(*upload)["version"], 1)
        self.assertEqual(self.cli("job", "wait", name, "test", "--timeout", "3")["version"], 1)
        self.assertEqual(self.cli("job", "wait", name, "absent", "--timeout", "1", status=6)["code"], "wait_timeout")
        self.assertEqual(self.cli("package", "search", name, "sample")["files"][0]["path"], "pool/main/sample.deb")
        self.assertEqual(self.cli("package", "list", name, "other")["files"], [])
        conf = ["repo", "configure", name, "--format", "files", "--browse", "true", "--expected-revision", "1"]
        self.assertEqual(self.cli(*conf)["revision"], 2)
        self.cli(*conf, status=3)
        self.cli("distribution", "publish", name, "--version", "1", "--format", "files",
                 "--host", urlsplit(self.url).netloc, "--prefix", "archive", "--public")
        self.stop(self.process)
        self.start(self.port)
        self.assertEqual(self.cli("repo", "show", name)["published"], "files")
        self.assertEqual(self.cli("distribution", "files", name)["items"][0]["path"], "pool/")
        self.assertIn(b"sample", self.request("GET", "/archive/pool/main", headers={"Accept": "text/html"})[2])
        self.assertEqual(self.cli("settings", "diff")["settings"], [])
        brand = self.cli("settings","branding")
        self.assertEqual(brand["name"],"pkgpod")
        brand["name"]="New label"
        file = self.root / "brand.json"
        file.write_text(json.dumps(brand))
        command = ["settings","branding","--input",file]
        self.assertEqual(self.cli(*command),brand)
        self.assertEqual(self.cli("settings","branding")["name"],"pkgpod")
        self.assertEqual(self.cli(*command,"--apply")["revision"],brand["revision"]+1)
        self.cli(*command,"--apply",status=3)
        self.assertEqual(self.cli("settings","branding")["name"],brand["name"])
        self.assertTrue(self.cli("settings","list","저장장치")["settings"])
        entry = self.cli("settings", "list")["settings"][0]
        self.assertEqual(self.cli("settings", "get", entry["environment"])["settings"], [entry])

    def upload(self, data):
        status, _, raw = self.request(
            "PUT", "/api/v1/blobs", data, {"Content-Type": "application/octet-stream"},
        )
        self.assertIn(status, (200, 201), raw)
        self.assertEqual(json.loads(raw), {"size": len(data), "sha256": sha256(data).hexdigest()})

    def publish(self, operation):
        status, _, raw = self.request(
            "POST", BASE + "/publish", json.dumps(operation),
            {"Content-Type": "application/json"},
        )
        return status, json.loads(raw)

    def download(self, path, version, byte_range=None, expected_status=200):
        query = urlencode({"path": path, "version": version})
        headers = {"Range": "bytes=" + byte_range} if byte_range else {}
        status, result, raw = self.request("GET", BASE + "/download?" + query, headers=headers)
        self.assertEqual(status, expected_status, (path, version, raw))
        return raw, result

    def check_snapshot(self, version, files):
        snapshot = self.cli("file", "list", REPO, "--repo-version", str(version))
        self.assertEqual(snapshot["version"], version)
        self.assertCountEqual(snapshot["files"], [entry(k, v) for k, v in files.items()])
        for path, expected in files.items():
            raw, _ = self.download(path, version)
            self.assertEqual(raw, expected)
            part, headers = self.download(path, version, "1-3", 206)
            self.assertEqual(headers.get("Content-Range"), f"bytes 1-3/{len(expected)}")
            self.assertEqual(part, expected[1:4])

    def test_paged_inventory(self):
        self.cli("repo", "create", REPO)
        self.upload(b"page")
        paths = ["1", "a#?", "a+%", "a/one", "a/two", "aa", "b", "ß/one"]
        put = [entry(key, b"page") for key in paths]
        self.assertEqual(self.publish(dict(request_id="seed", base=0, put=put, delete=[]))[0], 200)
        first = self.cli("file", "list", REPO, "--limit", "2")
        self.assertEqual(first["files"], put[:2])
        self.assertEqual(self.publish(dict(request_id="change", base=1,
                        put=[entry("a$late", b"page")], delete=["a/one"]))[0], 200)
        result = first["files"]
        pin = ["--repo-version", str(first["version"])]
        while len(result) < len(put):
            page = self.cli("file", "list", REPO, *pin, "--limit", "2", "--after", result[-1]["path"])
            self.assertEqual(page["version"], 1)
            self.assertEqual(page["files"], put[len(result):len(result)+2])
            result.extend(page["files"])
        self.assertEqual(result, put)
        self.assertEqual(self.cli("file", "list", REPO, *pin, "--limit", "2",
                                  "--after", paths[-1])["files"], [])
        self.assertEqual(self.cli("file", "list", REPO, "--prefix", "a/")["files"], put[4:5])
        self.assertEqual(self.cli("file", "list", REPO, *pin, "--prefix", "a/", "--limit", "1",
                                  "--after", "a/one")["files"], put[4:5])
        for q, expected in [("A/ONE", put[3:4]), ("ß", put[-1:]), (put[0]["sha256"][6:19], put[:2])]:
            status, _, data = self.request("GET", BASE+"/files?"+urlencode(dict(version=1, limit=2, q=q)))
            self.assertEqual(status, 200)
            self.assertEqual(json.loads(data)["files"], expected)
        for query in ("limit=0", "limit=1001", "limit=5&after=a", "version=1&after=a",
                      "version=1&limit=5&after=../", "mode=unknown"):
            self.assertEqual(self.request("GET", BASE+"/files?"+query)[0], 400)

    def test_restart_and_pinned_files(self):
        self.assertEqual(self.cli("repo", "create", REPO), {"name": REPO, "head": 0, "group": False})
        self.check_snapshot(0, {})
        first = ["file", "publish", REPO, "--expected-version", "0", "--request-id", "initial"]
        for path, data in INITIAL.items():
            local = self.root / path
            local.parent.mkdir()
            local.write_bytes(data)
            first.extend(["--put", f"{path}={local}"])
        receipt = self.cli(*first)
        self.assertEqual(receipt["version"], 1)
        self.check_snapshot(1, INITIAL)

        # Interruption after upload, before publication, must not change the repository.
        self.upload(CHANGED[FIRST])
        self.restart()
        self.assertEqual(self.cli("repo", "list"), [{"name": REPO, "head": 1, "group": False}])
        self.assertEqual(self.cli(*first), receipt)
        self.check_snapshot(1, INITIAL)

        # A failed batch must not leave the valid replacement visible on its own.
        op = {"base": 1, "request_id": "second", "put": [entry(FIRST, CHANGED[FIRST])],
              "delete": [SECOND]}
        self.assertEqual(self.publish(dict(op, delete=["not-present"]))[0], 404)
        self.check_snapshot(1, INITIAL)
        self.assertEqual(self.cli("repo", "list"), [{"name": REPO, "head": 1, "group": False}])
        status, second = self.publish(op)
        self.assertIn(status, (200, 201), second)
        self.assertEqual(second["version"], 2)
        self.restart()
        self.assertEqual(self.cli("operation", "show", REPO, "second"), second)
        self.assertEqual(self.publish(op)[1], second)
        status, problem = self.publish(dict(op, base=2, delete=[]))
        self.assertEqual((status, problem["code"]), (409, "request_reused"))
        status, problem = self.publish(dict(op, request_id="stale"))
        self.assertEqual((status, problem["code"]), (409, "version_conflict"))
        self.check_snapshot(1, INITIAL)
        self.check_snapshot(2, CHANGED)
        self.download(SECOND, 2, expected_status=404)
        output = self.root / "partial"
        self.cli("file", "download", REPO, SECOND, "--repo-version", "1",
                 "--range", "2-5", "-o", output)
        self.assertEqual(output.read_bytes(), INITIAL[SECOND][2:6])
        self.assertCountEqual(self.cli("version", "diff", REPO, "--from", "1", "--to", "2"), [
            {"path": FIRST, "before": entry(FIRST, INITIAL[FIRST]), "after": op["put"][0]},
            {"path": SECOND, "before": entry(SECOND, INITIAL[SECOND]), "after": None},
        ])

        rollback = ["version", "rollback", REPO, "--to-version", "1",
                    "--expected-version", "2", "--request-id", "restore"]
        third = self.cli(*rollback)
        self.assertEqual((third["version"], third["rollback_from"]), (3, 1))
        self.assertEqual(self.cli(*rollback), third)
        self.assertEqual(self.cli("version", "list", REPO, "--limit", "2"), [third, second])
        self.assertEqual(self.cli("version", "list", REPO, "--before", "2"), [receipt])
        restored = entry(SECOND, INITIAL[SECOND])
        history = self.cli("file", "history", REPO, SECOND)
        self.assertEqual(history, [{"version": 3, "entry": restored}, {"version": 2, "entry": None},
                                   {"version": 1, "entry": restored}])
        self.check_snapshot(3, INITIAL)
        self.check_snapshot(2, CHANGED)

    def test_concurrent_publications(self):
        self.cli("repo", "create", REPO)
        data = INITIAL[FIRST]
        self.upload(data)
        gate = threading.Barrier(2, timeout=TIMEOUT)

        def attempt(path):
            op = {"base": 0, "request_id": path, "put": [entry(path, data)], "delete": []}
            gate.wait()
            return self.publish(op)

        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(attempt, ("one", "two")))
        wins = [v for status, v in results if status in (200, 201)]
        self.assertEqual(len(wins), 1, results)
        self.assertEqual([status for status, _ in results].count(409), 1, results)
        winner = wins[0]["request_id"]
        self.assertEqual(self.cli("version", "list", REPO), wins)
        self.check_snapshot(1, {winner: data})

        # Republish the same bytes at a new path. The old version must not acquire it.
        local = self.root / "upload.bin"
        local.write_bytes(data)
        self.cli("file", "publish", REPO, "--put", f"later={local}",
                 "--expected-version", "1", "--request-id", "later")
        self.check_snapshot(2, {winner: data, "later": data})
        self.check_snapshot(1, {winner: data})
        self.download("later", 1, expected_status=404)
        problem = self.cli("file", "download", REPO, "later", "--repo-version", "1",
                           "-o", self.root / "missing", status=4)
        self.assertEqual(problem["status"], 404)
        self.assertFalse((self.root / "missing").exists())

    def test_empty_file_and_no_op(self):
        self.cli("repo", "create", REPO)
        path = "릴리즈/empty + sample.txt"
        local = self.root / "empty.txt"
        local.write_bytes(b"")
        command = ["file", "publish", REPO, "--put", f"{path}={local}"]
        first = self.cli(*command, "--expected-version", "0", "--request-id", "empty")
        again = self.cli(*command, "--expected-version", "1", "--request-id", "same")
        self.assertEqual(again["version"], 1)
        self.assertEqual(self.cli("version", "list", REPO), [first])
        self.assertEqual(self.cli("operation", "show", REPO, "same"), again)
        self.assertEqual(self.cli("file", "history", REPO, path),
                         [{"version": 1, "entry": entry(path, b"")}])
        raw, _ = self.download(path, 1)
        self.assertEqual(raw, b"")
        local.unlink()
        self.cli("file", "download", REPO, path, "-o", local)
        self.assertEqual(local.read_bytes(), b"")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", type=Path, required=True, help="server-enabled pkgpod binary")
    parser.add_argument("--client-bin", type=Path, help="separate CLI-only pkgpod binary")
    options, remaining = parser.parse_known_args()
    options.bin = options.bin.resolve(strict=True)
    if options.client_bin:
        options.client_bin = options.client_bin.resolve(strict=True)
    unittest.main(argv=[__file__, *remaining], verbosity=2)
