#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Run the root Action in independent job directories with an actual local Files server."""
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import subprocess
import tempfile
import textwrap
from threading import Thread

import files
import identity
import registry


ROOT = Path(__file__).resolve().parents[1]
COMMAND = textwrap.dedent((ROOT / "action.yml").read_text().split("      run: |\n")[1])
AMD, ARM = "build/linux amd64.deb", "build/linux arm64.deb"
PARTS = {"amd64": {"required": [AMD, "sums"]},
         "arm64": {"required": [ARM, "sums"], "optional": ["notes"]}}


class Session(files.Files):
    def setUp(self):
        super().setUp()
        self.cli("repo", "create", files.REPO)
        fixture = self
        self.posts = 0
        self.drop = False

        class Proxy(BaseHTTPRequestHandler):
            def handle_request(self):
                data = self.rfile.read(int(self.headers.get("Content-Length", "0")))
                headers = {"Content-Type": self.headers["Content-Type"]} if data else {}
                status, _, raw = fixture.request(self.command, self.path, data, headers)
                if self.path.endswith("/publish"):
                    fixture.posts += 1
                    if fixture.drop and status == 200:
                        fixture.drop = False
                        self.close_connection = True
                        return
                self.send_response(status)
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            do_GET = do_POST = do_PUT = handle_request

            def log_message(self, *args):
                pass

        proxy = ThreadingHTTPServer(("127.0.0.1", 0), Proxy)
        thread = Thread(target=proxy.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(proxy.server_close)
        self.addCleanup(thread.join)
        self.addCleanup(proxy.shutdown)
        self.env = dict(PATH=os.environ["PATH"], HOME=str(self.root), GITHUB_ACTION_PATH=str(ROOT),
                        GITHUB_REPOSITORY="example/build", GITHUB_WORKFLOW="CI", GITHUB_RUN_ID="125",
                        GITHUB_SHA="a"*40, GITHUB_REF="refs/heads/main", GITHUB_EVENT_NAME="push",
                        GITHUB_RUN_ATTEMPT="1", GITHUB_JOB="build", RUNNER_OS="Linux", RUNNER_ARCH="X64",
                        PUBLISH_REPOSITORY=files.REPO, PUBLISH_EXPECTED_VERSION="0",
                        PUBLISH_URL=f"http://127.0.0.1:{proxy.server_port}", BUILD_PARTS=json.dumps(PARTS))
        for part in PARTS:
            for name in PARTS[part]["required"]:
                target = self.root / part / name
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(name.encode())
        self.plan = self.action("prepare")
        self.env["BUILD_PLAN"] = self.plan["plan"]
        self.env["PUBLISH_REQUEST_ID"] = self.plan["request-id"]

    def action(self, mode, error=None, **settings):
        with tempfile.TemporaryDirectory(dir=self.root) as tmp:
            output = Path(tmp) / "outputs"
            workspace = self.root / settings.get("BUILD_PART", "")
            env = dict(self.env, GITHUB_OUTPUT=str(output), GITHUB_STEP_SUMMARY=tmp+"/summary",
                       GITHUB_WORKSPACE=str(workspace), PUBLISH_MODE=mode, **settings)
            result = subprocess.run(["bash", "-c", COMMAND], env=env, capture_output=True, text=True,
                                    cwd=workspace, timeout=files.TIMEOUT)
            if error:
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(error, result.stderr)
                return
            self.assertEqual(result.returncode, 0, result.stderr)
            return dict(line.split("=", 1) for line in output.read_text().splitlines())

    def stage(self, part):
        return self.action("stage", BUILD_PART=part, RUNNER_ARCH=part, GITHUB_JOB=part)["receipt"]

    def both(self):
        with ThreadPoolExecutor(max_workers=2) as executor:
            return "\n".join(executor.map(self.stage, PARTS))

    def test_lost_reply_and_pinned_provenance(self):
        receipts = self.both()
        self.check_snapshot(0, {})
        self.drop = True
        self.action("finalize", error="closed connection", BUILD_RECEIPTS=receipts)
        self.assertEqual(self.posts, 1)
        self.restart()
        result = self.action("finalize", BUILD_RECEIPTS=receipts, GITHUB_RUN_ATTEMPT="2")
        self.assertEqual(result["request-id"], self.plan["request-id"])
        self.assertEqual(result["file-count"], "3")
        self.assertEqual(result["version"], "1")
        raw, _ = self.download(result["provenance"], 1)
        self.assertEqual(files.sha256(raw).hexdigest(), result["manifest-sha256"])
        doc = json.loads(raw)
        self.assertEqual(doc["plan"]["source"]["sha"], "a"*40)
        self.assertEqual(doc["receipts"][1]["skipped"], ["notes"])
        self.assertEqual({p["job"] for p in doc["receipts"]}, set(PARTS))
        self.check_snapshot(1, {**{k: k.encode() for k in (AMD, ARM, "sums")}, result["provenance"]: raw})
        self.cli("file", "publish", files.REPO, "--expected-version", "1", "--request-id", "later",
                 "--put", f"{AMD}={self.root / 'arm64' / 'sums'}")
        self.assertEqual(self.action("inspect"), result)
        self.assertEqual(self.posts, 1)

    def test_missing_and_conflicting_jobs(self):
        amd = self.stage("amd64")
        self.action("finalize", error="missing required parts: arm64", BUILD_RECEIPTS=amd)
        self.action("finalize", error="duplicate", BUILD_RECEIPTS=amd+"\n"+amd)
        self.action("stage", error="wrong workflow", BUILD_PART="amd64", GITHUB_SHA="b"*40)
        (self.root / "arm64/sums").write_bytes(b"other")
        self.action("finalize", error="conflicting bytes", BUILD_RECEIPTS=amd+"\n"+self.stage("arm64"))
        self.assertEqual(self.posts, 0)
        self.check_snapshot(0, {})
        (self.root / "arm64/sums").write_bytes(b"sums")
        receipts = amd+"\n"+self.stage("arm64")
        self.action("finalize", BUILD_RECEIPTS=receipts)
        (self.root / "amd64" / AMD).write_bytes(b"revision")
        self.action("finalize", error="different build", BUILD_RECEIPTS=self.both())
        self.assertEqual(self.posts, 1)

    def test_scoped_publisher_and_read_only_inspection(self):
        identity.options = files.options
        secure = identity.Identity("test_console_session")
        self.addCleanup(secure.doCleanups)
        secure.setUp()
        admin = secure.login("owner", secure.password)
        secure.cli(admin, "repo", "create", files.REPO)

        def token(role):
            return secure.cli(admin, "token", "create", files.REPO, "--role", role,
                              "--ttl-seconds", "600")["token"]

        self.env.update(PUBLISH_URL=secure.url, PKGPOD_TOKEN=token("publisher"))
        self.env["BUILD_PLAN"] = self.action("prepare")["plan"]
        receipts = self.both()
        reader = token("reader")
        self.action("finalize", error="HTTP 403", BUILD_RECEIPTS=receipts, PKGPOD_TOKEN=reader)
        self.assertEqual(secure.cli(admin, "version", "list", files.REPO), [])
        result = self.action("finalize", BUILD_RECEIPTS=receipts, PKGPOD_TOKEN=token("publisher"))
        self.assertEqual(self.action("inspect", PKGPOD_TOKEN=reader), result)
        self.assertEqual(result["version"], "1")

    def test_stale_review(self):
        receipts = self.both()
        self.cli("file", "publish", files.REPO, "--expected-version", "0", "--request-id", "other",
                 "--put", f"other={self.root / 'amd64' / 'sums'}")
        self.action("finalize", error="version_conflict", BUILD_RECEIPTS=receipts)
        self.action("inspect", error="not completed")
        self.check_snapshot(1, {"other": b"sums"})


if __name__ == "__main__":
    registry.main(Session)
