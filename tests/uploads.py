#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Resume Files uploads across a server restart and a lost acknowledgment."""

import argparse
from contextlib import contextmanager
from hashlib import sha256
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
from pathlib import Path
from threading import Thread
import unittest
from urllib.parse import parse_qs, urlsplit

import files

CHUNK = 8 << 20
ENDPOINT = files.BASE + "/uploads"


@contextmanager
def lose_first_ack(client):
    """Forward a local fixture's CLI requests, dropping one successful PUT response."""
    offsets = []
    starts = []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            data = self.rfile.read(int(self.headers["Content-Length"]))
            status, headers, raw = client.request(
                self.command, self.path, data, {"Content-Type": self.headers["Content-Type"]},
            )
            if self.command == "PUT" and status == 200:
                offset, = parse_qs(urlsplit(self.path).query)["offset"]
                offsets.append((int(offset), len(data)))
                if len(offsets) == 1:
                    self.close_connection = True
                    return
            if self.path == ENDPOINT and status == 200:
                starts.append(json.loads(raw)["offset"])
            self.send_response(status)
            self.send_header("Content-Type", headers["Content-Type"])
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        do_PUT = do_POST

        def log_message(self, *args):
            pass

    with HTTPServer(("127.0.0.1", 0), Handler) as local:
        thread = Thread(target=local.serve_forever, daemon=True)
        thread.start()
        original = client.url
        client.url = f"http://127.0.0.1:{local.server_port}"
        try:
            yield offsets, starts
        finally:
            client.url = original
            local.shutdown()
            thread.join()


class Uploads(files.Files):
    def submit(self, path, body, expected=200):
        if isinstance(body, bytes):
            method, media = "PUT", "application/octet-stream"
        else:
            method, media, body = "POST", "application/json", json.dumps(body)
        status, _, data = self.request(method, path, body, {"Content-Type": media})
        self.assertEqual(status, expected, (path, data[:300]))
        return json.loads(data)

    def test_uploads_restart_resume_and_retry(self):
        self.cli("repo", "create", files.REPO)
        data = bytes(range(256)) * ((CHUNK >> 8) + 4)
        local = self.root / "build.bin"
        local.write_bytes(data)
        description = {"sha256": sha256(data).hexdigest(), "size": len(data)}
        first = self.submit(ENDPOINT, description)
        self.assertRegex(first["id"], r"^[0-9a-f]{64}$")
        self.assertEqual(first, {**description, "offset": 0, "id": first["id"]})
        session = ENDPOINT + "/" + first["id"]
        cursor = self.submit(session + "?offset=0", data[:512])
        self.assertEqual(cursor, {**first, "offset": 512})
        self.submit(session + "?offset=0", data[:512], expected=409)
        self.submit(session + "/finish", {}, expected=409)
        self.check_snapshot(0, {})
        self.restart()
        self.assertEqual(self.submit(ENDPOINT, description), cursor)

        command = ["file", "publish", files.REPO, "--put", f"build.bin={local}",
                   "--expected-version", "0", "--request-id", "resume"]
        with lose_first_ack(self) as (offsets, starts):
            receipt = self.cli(*command)
        # The first resumed prefix was already stored before the restart.
        # Once a PUT acknowledgment is lost the CLI queries the durable
        # offset again, avoiding an extra transmission of the 8 MiB chunk.
        self.assertEqual(starts, [512, 512 + CHUNK])
        self.assertEqual(offsets, [(512, CHUNK), (512 + CHUNK, 512)])
        self.assertEqual(receipt["version"], 1)
        self.assertEqual(self.cli(*command), receipt)
        self.assertEqual(self.cli("version", "list", files.REPO), [receipt])
        self.check_snapshot(1, {"build.bin": data})

    def test_uploads_limits(self):
        self.cli("repo", "create", files.REPO)
        status, _, body = self.request("GET", files.BASE + "/upload-limits")
        self.assertEqual(status, 200)
        size = json.loads(body)["file_bytes"]
        self.assertEqual(size, 10 << 30)
        session = self.submit(ENDPOINT, {"sha256": "0" * 64, "size": size})
        self.assertEqual((session["size"], session["offset"]), (size, 0))
        problem = self.submit(ENDPOINT, {"sha256": "0" * 64, "size": size + 1}, expected=413)
        self.assertEqual(problem["code"], "too_large")
        self.check_snapshot(0, {})

    def test_uploads_digest_mismatch(self):
        self.cli("repo", "create", files.REPO)
        description = {"sha256": sha256(b"abc").hexdigest(), "size": 3}
        session = ENDPOINT + "/" + self.submit(ENDPOINT, description)["id"]
        self.submit(session + "?offset=0", b"abd")
        self.submit(session + "/finish", {}, expected=400)
        self.check_snapshot(0, {})


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", type=Path, required=True)
    parser.add_argument("--client-bin", type=Path)
    files.options, remaining = parser.parse_known_args()
    files.options.bin = files.options.bin.resolve(strict=True)
    if files.options.client_bin:
        files.options.client_bin = files.options.client_bin.resolve(strict=True)
    loader = unittest.TestLoader()
    loader.testMethodPrefix = "test_uploads_"
    unittest.main(argv=[__file__, *remaining], verbosity=2, testLoader=loader)
