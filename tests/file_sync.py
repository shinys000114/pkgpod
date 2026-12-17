# SPDX-License-Identifier: AGPL-3.0-only
"""One-way sync, selective restore and range retries against a disposable server."""
from hashlib import sha256
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import threading

import files
import registry


class Sync(files.Files):
    def cli(self, *args, **kwargs):
        return super().cli(*map(str, args), **kwargs)

    def check_snapshot(self, version, tree):
        state = self.cli("file", "list", files.REPO, "--repo-version", version)
        self.assertEqual(state["version"], version)
        self.assertCountEqual(state["files"], [files.entry(k, v) for k, v in tree.items()])
        for path, expected in tree.items():
            self.assertEqual(self.download(path, version)[0], expected)

    def setUp(self):
        super().setUp()
        self.cli("repo", "create", files.REPO)
        self.local = self.root / "input"
        (self.local / "한 글").mkdir(parents=True)
        (self.local / "한 글/app").write_bytes(b"one")
        (self.local / "zero").write_bytes(b"")
        (self.local / ".notes").write_bytes(b"one")
        self.push = ["file", "push", self.local, "builds:/dir/"]
        self.output = self.root / "output"
        self.pull = ["file", "pull", "builds:/dir/", self.output]

    def test_one_way(self):
        plan = self.cli(*self.push, "--dry-run")
        self.assertEqual((len(plan["add"]), plan["transfer_bytes"]), (3, 3))
        self.check_snapshot(0, {})
        first = self.cli(*self.push, "--expected-version", 0, "--apply", plan["digest"])
        self.assertEqual(first["version"], 1)
        self.assertEqual(self.cli(*self.push)["transfer_bytes"], 0)
        self.assertEqual(self.cli(*self.pull, "--dry-run")["transfer_bytes"], 6)
        self.assertFalse(self.output.exists())
        self.cli(*self.pull)
        self.assertEqual((self.output / "한 글/app").read_bytes(), b"one")
        self.assertEqual((self.output / "zero").read_bytes(), b"")
        (self.output / "extra").write_bytes(b"other")
        (self.output / ".notes").write_bytes(b"local")
        self.cli(*self.pull, "--include", "한 글/")
        self.assertEqual((self.output / ".notes").read_bytes(), b"local")
        self.assertTrue((self.output / "extra").exists())
        prune = [*self.pull, "--exclude", ".notes", "--delete"]
        diff = self.cli(*prune, "--dry-run")
        self.assertEqual(diff["delete"], ["dir/extra"])
        self.assertEqual(diff["excluded"], ["dir/.notes"])
        self.cli(*prune, "--apply", diff["digest"])
        self.assertFalse((self.output / "extra").exists())
        self.assertEqual((self.output / ".notes").read_bytes(), b"local")
        self.cli(*self.pull)
        self.assertEqual((self.output / ".notes").read_bytes(), b"one")

    def test_review_and_conflict(self):
        self.cli(*self.push)
        (self.local / "zero").unlink()
        change = [*self.push, "--delete"]
        plan = self.cli(*change, "--plan")
        self.assertEqual(plan["delete"], ["dir/zero"])
        self.cli(*change, status=2)
        (self.local / ".notes").write_bytes(b"two")
        self.cli(*change, "--apply", plan["digest"], status=2)
        self.assertEqual(self.cli(*self.push)["version"], 2)
        self.cli(*self.push, "--expected-version", 1, "--request-id", "stale", status=3)
        plan = self.cli(*change, "--dry-run")
        self.assertEqual(self.cli(*change, "--apply", plan["digest"])["version"], 3)
        self.cli(*self.pull, "--repo-version", 1)
        self.assertEqual((self.output / ".notes").read_bytes(), b"one")
        self.assertTrue((self.output / "zero").exists())
        (self.local / ".notes").unlink()
        (self.local / "한 글/app").unlink()
        blank = self.cli(*change, "--dry-run")
        self.cli(*change, "--apply", blank["digest"], status=2)
        self.local.rename(self.root / "missing")
        self.cli(*change, "--apply", blank["digest"], "--allow-empty", status=1)
        self.check_snapshot(3, {"dir/한 글/app": b"one", "dir/.notes": b"two"})

    def test_mixed_paths_are_not_overwritten(self):
        self.cli(*self.push)
        self.output.mkdir()
        (self.output / "한 글").write_bytes(b"not a directory")
        self.cli(*self.pull, "--dry-run", status=2)
        self.cli(*self.pull, status=2)
        self.assertFalse((self.output / ".notes").exists())
        self.assertEqual((self.output / "한 글").read_bytes(), b"not a directory")
        try:
            (self.local / "link").symlink_to(self.local / ".notes")
        except OSError:
            return
        self.cli(*self.push, "--delete", "--dry-run", status=2)
        self.assertEqual(self.cli("file", "list", files.REPO)["version"], 1)

    def test_import_large_directory(self):
        source = self.root / "many"
        source.mkdir()
        for i in range(1001):
            (source / f"{i:04}").write_bytes(b"x")
        command = ["file", "import", source, "builds:/bulk/"]
        preview = self.cli(*command)
        self.assertEqual((preview["plan"]["batches"], preview["plan"]["transfer_bytes"]), (2, 2))
        self.check_snapshot(0, {})
        apply = [*command, "--expected-version", 0, "--apply", preview["plan"]["digest"]]
        result = self.cli(*apply)
        self.assertEqual(result["plan"]["completed_version"], 2)
        self.assertEqual(self.cli(*apply)["plan"]["replayed"], 2)
        first = self.cli("file", "list", files.REPO, "--repo-version", 1)
        self.assertEqual(len(first["files"]), 1000)
        self.assertEqual(self.cli(*command)["plan"]["batches"], 0)
        self.assertTrue(self.cli("file", "compare", source, "builds:/bulk/", "--check")["equal"])

    def test_import_conflicts_and_pinned_export(self):
        self.cli(*self.push)
        (self.local / ".notes").write_bytes(b"two")
        (self.local / "new").write_bytes(b"x")
        command = ["file", "import", self.local, "builds:/dir/", "--exclude", "zero",
                   "--expected-version", 1, "--batch-size", 1]
        blocked = self.cli(*command)["plan"]
        self.assertTrue(blocked["blocked"])
        self.cli(*command, "--apply", blocked["digest"], status=2)
        self.cli(*command, "--replace", "--apply", blocked["digest"], status=2)
        command.append("--replace")
        preview = self.cli(*command)
        apply = [*command, "--apply", preview["plan"]["digest"]]
        (self.local / "new").write_bytes(b"y")
        self.cli(*apply, status=2)
        self.assertEqual(self.cli("file", "list", files.REPO)["version"], 1)
        (self.local / "new").write_bytes(b"x")
        (self.local / "zero").unlink()
        self.assertEqual(self.cli(*apply)["plan"]["completed_version"], 3)
        compare = ["file", "compare", self.local, "builds:/dir/"]
        self.cli(*compare, "--check", status=3)
        self.assertTrue(self.cli(*compare, "--exclude", "zero", "--check")["equal"])
        diff = self.cli(*compare, "--repo-version", 1, "--verify")
        self.assertEqual(diff["verified_bodies"], 3)
        self.assertEqual(diff["only_local"], [files.entry("dir/new", b"x")])
        self.assertEqual(diff["only_remote"], [files.entry("dir/zero", b"")])
        self.assertEqual(diff["changed"][0]["remote"], files.entry("dir/.notes", b"one"))
        export = ["file", "export", "builds:/dir/", self.output, "--repo-version", 1]
        preview = self.cli(*export)
        self.assertFalse(self.output.exists())
        write = [*export, "--apply", preview["plan"]["digest"]]
        self.output.mkdir()
        (self.output / "extra").write_bytes(b"keep")
        note = self.output / ".notes"
        note.write_bytes(b"bad")
        self.cli(*write, status=2)
        self.assertFalse((self.output / "zero").exists())
        self.assertEqual(note.read_bytes(), b"bad")
        note.write_bytes(b"one")
        self.assertEqual(self.cli(*write)["plan"]["transfer_bytes"], 3)
        self.assertEqual(self.cli(*write)["plan"]["transfer_bytes"], 0)
        self.assertEqual((self.output / "extra").read_bytes(), b"keep")
        copied = self.cli("file", "compare", self.output, "builds:/dir/", "--exclude", "extra",
                          "--repo-version", 1, "--check")
        self.assertEqual(copied["local"], preview["remote"])
        self.cli("file", "publish", files.REPO, "--base", 3, "--request-id", "other",
                 "--put", f"elsewhere={note}")
        self.cli(*apply, status=3)

    def test_lost_batch_receipt_and_corrupt_download(self):
        publications = []
        uploads = []
        upstream = self.request

        class Interrupt(BaseHTTPRequestHandler):
            def forward(self):
                data = self.rfile.read(int(self.headers.get("Content-Length", 0)))
                headers = {"Content-Type": self.headers.get("Content-Type", "application/json")}
                status, reply, body = upstream(self.command, self.path, data, headers)
                if self.path.endswith("/publish"):
                    publications.append(data)
                    if len(publications) == 1 and status == 200:
                        status, body = 503, b""
                if self.command == "PUT":
                    uploads.append(data)
                if "/download?" in self.path and body:
                    body = b"!" + body[1:]
                self.send_response(status)
                for key in ("Content-Type", "ETag"):
                    if key in reply:
                        self.send_header(key, reply[key])
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            do_GET = do_PUT = do_POST = forward

            def log_message(self, *args):
                pass

        with ThreadingHTTPServer(("127.0.0.1", 0), Interrupt) as proxy:
            threading.Thread(target=proxy.serve_forever, daemon=True).start()
            try:
                self.url = f"http://127.0.0.1:{proxy.server_port}"
                command = ["file", "import", self.local, "builds:/", "--batch-size", 1]
                preview = self.cli(*command)
                apply = [*command, "--expected-version", 0, "--apply", preview["plan"]["digest"]]
                self.cli(*apply, status=6)
                self.assertEqual(self.cli("file", "list", files.REPO)["version"], 1)
                receipt = self.cli(*apply)["plan"]
                self.assertEqual((receipt["replayed"], receipt["completed_version"]), (1, 3))
                self.assertEqual(publications[0], publications[1])
                self.assertEqual(len(uploads), 3)
                self.assertTrue(self.cli("file", "compare", self.local, "builds:/")["equal"])
                self.cli("file", "compare", self.local, "builds:/", "--verify", status=6)
                output = self.root / "wrong-content"
                problem = self.cli("file", "download", "builds", ".notes", "-o", output, status=6)
                self.assertIn("SHA-256 mismatch", problem["message"])
                self.assertFalse(output.exists())
                export = ["file", "export", "builds:/", self.output]
                digest = self.cli(*export)["plan"]["digest"]
                self.cli(*export, "--apply", digest, status=6)
                self.assertEqual(list(self.output.iterdir()), [])
            finally:
                proxy.shutdown()

    def test_trusted_download_digest(self):
        self.cli(*self.push)
        expected = sha256(b"one").hexdigest()
        for resume in ([], ["--resume"]):
            target = self.root / ("resumed" if resume else "fresh")
            command = ["file", "download", "builds", "dir/.notes", "--repo-version", 1,
                       *resume, "-o", target, "--sha256"]
            self.cli(*command, "invalid", status=2)
            self.cli(*command, "0"*64, status=6)
            self.assertFalse(target.exists())
            self.assertEqual(list(self.root.glob(".pkgpod-*.part")), [])
            self.cli(*command, expected.upper())
            self.assertEqual(target.read_bytes(), b"one")

    def test_restore(self):
        self.cli(*self.push)
        self.cli("file", "publish", "builds", "--put", f"dir/new={self.local}/zero",
                 "--put", f"dir2/keep={self.local}/zero", "--put", f"dir/.notes={self.local}/zero",
                 "--delete", "dir/한 글/app", "--base", 1, "--request-id", "second")
        restore = ["file", "restore", "builds"]
        old = ["--repo-version", 1]
        args = [*restore, "dir/한 글/app", *old, "--base", 2, "--request-id", "recover-one"]
        third = self.cli(*args)
        self.assertEqual((third["version"], third["rollback_from"]), (3, 1))
        self.restart()
        self.assertEqual(self.cli(*args), third)
        args = [*restore, "dir/", *old, "--base", 3, "--request-id", "recover-dir"]
        changes = self.cli(*args, "--dry-run")
        self.assertEqual(changes["keep"], ["dir/new"])
        self.assertEqual(changes["replace"][0]["path"], "dir/.notes")
        self.assertEqual(self.cli(*args)["version"], 4)
        self.check_snapshot(4, {"dir/한 글/app": b"one", "dir/.notes": b"one", "dir/zero": b"",
                                "dir/new": b"", "dir2/keep": b""})
        exact = [*restore, "dir/", *old, "--base", 4, "--request-id", "exact", "--delete"]
        diff = self.cli(*exact, "--dry-run")
        self.assertEqual(diff["delete"], ["dir/new"])
        self.assertEqual(self.cli(*exact, "--apply", diff["digest"])["version"], 5)
        self.check_snapshot(5, {"dir/한 글/app": b"one", "dir/.notes": b"one", "dir/zero": b"",
                                "dir2/keep": b""})
        self.check_snapshot(2, {"dir/.notes": b"", "dir/zero": b"", "dir/new": b"", "dir2/keep": b""})
        self.cli(*restore, "dir/", *old, "--base", 2, "--request-id", "stale", status=3)

    def test_if_range_and_verified_resume(self):
        self.cli(*self.push)
        etag = '"' + sha256(b"one").hexdigest() + '"'
        endpoint = files.BASE + "/download?path=dir/.notes&version=1"
        for validator, code, payload in [(etag, 206, b"ne"), ("W/" + etag, 200, b"one"),
                                         ('"old"', 200, b"one")]:
            status, headers, data = self.request("GET", endpoint, headers={
                "Range": "bytes=1-", "If-Range": validator})
            self.assertEqual((status, headers["ETag"], data), (code, etag, payload))

        # Interrupt a real CLI after one byte. Retrying the command against
        # the same source must fetch only the remaining bytes.
        requests = []
        upstream = self.request

        class Truncate(BaseHTTPRequestHandler):
            def do_GET(self):
                status, headers, data = upstream("GET", self.path, headers={
                    k: self.headers[k] for k in ("Range", "If-Range") if k in self.headers})
                self.send_response(status)
                for header in ("Content-Length", "Content-Range", "ETag", "Content-Type"):
                    if header in headers:
                        self.send_header(header, headers[header])
                self.end_headers()
                if "/download?" in self.path:
                    requests.append((self.headers.get("Range"), self.headers.get("If-Range")))
                    if len(requests) == 1:
                        data = data[:1]
                    elif len(requests) == 3:
                        data = b"bad"
                self.wfile.write(data)

            def log_message(self, *args):
                pass

        with ThreadingHTTPServer(("127.0.0.1", 0), Truncate) as proxy:
            threading.Thread(target=proxy.serve_forever, daemon=True).start()
            try:
                self.url = f"http://127.0.0.1:{proxy.server_port}"
                command = ["file", "download", "builds", "dir/.notes", "--resume", "-o", self.output]
                self.cli(*command, status=6)
                self.assertFalse(self.output.exists())
                result = self.cli(*command)
                self.assertEqual(result["resumed_from"], 1)
                self.assertEqual(requests, [(None, None), ("bytes=1-", etag)])
                self.assertEqual(self.output.read_bytes(), b"one")
                self.assertEqual(list(self.root.glob(".pkgpod-*.part")), [])
                self.cli(*command, status=2)
                corrupt = self.root / "corrupt"
                problem = self.cli(*command[:-1], corrupt, status=6)
                self.assertIn("SHA-256 mismatch", problem["message"])
                self.assertFalse(corrupt.exists())
            finally:
                proxy.shutdown()


if __name__ == "__main__":
    registry.main(Sync)
