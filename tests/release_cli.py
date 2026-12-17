# SPDX-License-Identifier: AGPL-3.0-only
"""Exercise search, share, bundle and channel commands with the local server."""
import json
from urllib.parse import quote

import files
import registry

PATH = "dist/tool + report.txt"


class Releases(registry.Fixture):
    def setUp(self):
        super().setUp()
        self.cli("repo", "create", "builds")
        self.publish_file("builds", PATH, b"first release", 0)
        self.publish_file("builds", "latest.txt", b"latest", 1)

    def publish_file(self, repo, path, data, base):
        source = self.root / "local file"
        source.write_bytes(data)
        self.cli("file", "publish", repo, "--put", f"{path}={source}", "--expected-version",
                 str(base), "--request-id", f"release-{base}")

    def text(self, *args):
        return self.run_tool(files.options.bin, "--server", self.url, *args)

    def test_check_tools(self):
        import sys
        from pathlib import Path
        from threading import Thread
        from http.server import HTTPServer, BaseHTTPRequestHandler

        release = self.cli("bundle", "create", "checked", "--pin", "builds@1")
        policy = self.cli("gate", "show", "review")
        policy["tools"] = [dict(name=method, kind=method, revision=1, ttl=600)
                           for method in ("local", "http", "ci")]
        config = self.root / "policy.json"
        config.write_text(json.dumps(policy))
        self.assertEqual(self.cli("gate", "configure", config)["revision"], 1)
        rule = self.root / "ready.json"
        rule.write_text(json.dumps(dict(id="ready", revision=0, enabled=True, target="review",
            event="gate.passed", threshold=1, recover=0, delay=0, repeat=0,
            severity="info", action="review", owner="ops")))
        self.cli("alert", "save", rule)
        promote = ["channel", "promote", "review", "--bundle", "checked", "--expected-generation", "0"]
        self.cli(*promote, status=3)

        def submit(kind, arg):
            receipt = self.root / f"{kind}.json"
            driver = Path(__file__).resolve().parents[1] / "tools" / "release_check.py"
            result = self.run_tool(sys.executable, driver, "--bin", files.options.bin, "--server", self.url,
                                   "review", "checked", kind, "--revision", "1", "--request-id", kind,
                                   "--receipt", receipt, "--" + kind, arg)
            self.assertEqual(self.cli("gate", "record", receipt), json.loads(result))

        script = self.root / "check"
        script.write_text(f"""#!{sys.executable}
import json,sys
print(json.dumps(dict(json.load(sys.stdin), outcome='warn', detail='needs review')))
""")
        script.chmod(0o700)
        submit("local", script)

        class Checker(BaseHTTPRequestHandler):
            def do_POST(self):
                check = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                self.send_response(200)
                self.end_headers()
                self.wfile.write(json.dumps(dict(check, outcome="pass", detail="")).encode())

        with HTTPServer(("127.0.0.1", 0), Checker) as server:
            thread = Thread(target=server.handle_request, daemon=True)
            thread.start()
            submit("http", f"http://127.0.0.1:{server.server_port}/check")
            thread.join(2)
        self.assertEqual(self.cli("gate", "status", "review", "checked")["decision"], "hold")
        report = self.root / "verified.json"
        report.write_text(json.dumps(dict(channel="review", bundle="checked", digest=release["digest"],
            policy=1, tool="ci", revision=1, previous=0, request_id="ci", outcome="pass", detail="")))
        submit("ci", report)
        self.restart()
        self.assertEqual(self.cli("gate", "status", "review", "checked")["decision"], "warn")
        self.assertEqual(self.cli(*promote)["generation"], 1)
        self.assertFalse(self.cli("alert", "process")["reviews"])
        receipt = self.root / "local.json"
        evidence = json.loads(receipt.read_text())
        report = self.cli("gate", "status", "review", "checked")
        previous = next(c["sequence"] for c in report["checks"] if c["tool"]["name"] == "local")
        for request_id in ("passed", "refresh"):
            evidence.update(outcome="pass", previous=previous, request_id=request_id)
            receipt.write_text(json.dumps(evidence))
            previous = self.cli("gate", "record", receipt)["sequence"]
            self.assertEqual(self.cli("gate", "record", receipt)["sequence"], previous)
        self.restart()
        notice, = self.cli("alert", "process")["reviews"]
        self.assertEqual(notice["status"]["reference"], "checked/" + release["digest"])

    def test_search(self):
        expected = files.entry(PATH, b"first release")
        self.assertEqual(self.cli("search", "TOOL + REPORT"),
                         [{"repo": "builds", "version": 2, "file": expected}])
        hits = self.cli("search", expected["sha256"][:14], "--repo", "builds", "--version", "1")
        self.assertEqual(hits, [{"repo": "builds", "version": 1, "file": expected}])
        self.assertEqual(self.cli("search", "latest", "--repo", "builds", "--version", "1"), [])
        self.assertEqual(len(self.cli("search", ".txt", "--limit", "1")), 1)
        for mode, term in [("exact", PATH), ("prefix", "dist/")]:
            self.assertEqual(self.cli("search", term, "--mode", mode, "--repo", "builds",
                                      "--version", "1"), hits)
        self.assertEqual(self.cli("search", PATH.upper(), "--mode", "exact"), [])
        self.assertIn(PATH, self.text("search", "tool"))
        self.cli("search", "  ", status=2)

    def test_pinned_share(self):
        create = ["share", "create", "builds", PATH, "--version", "2", "--ttl-seconds", "900"]
        issued = self.cli(*create)
        self.assertRegex(issued["path"], r"^/s/[a-f0-9]{64}$")
        self.assertEqual(issued["share"]["version"], 2)
        self.assertEqual(issued["share"]["file"], files.entry(PATH, b"first release"))
        self.assertEqual(self.cli("share", "list", "builds"), [issued["share"]])
        self.assertNotIn(issued["path"], self.text("share", "list", "builds"))
        self.publish_file("builds", PATH, b"second release", 2)
        self.restart()
        status, _, raw = self.request("GET", issued["path"], headers={"Range": "bytes=0-4"})
        self.assertEqual((status, raw), (206, b"first"))
        self.assertEqual(self.cli("share", "revoke", "builds", issued["share"]["id"]), {"ok": True})
        self.assertEqual(self.request("GET", issued["path"])[0], 404)
        self.assertEqual(self.cli("share", "list", "builds"), [])
        plain = self.text(*create).strip()
        self.assertTrue(plain.startswith(self.url + "/s/"))
        self.assertEqual(self.request("GET", plain[len(self.url):])[2], b"first release")
        self.assertNotIn(plain.split("/")[-1], self.text("share", "list", "builds"))

    def test_identical_upload_updates_metadata_and_public_release(self):
        # 02-2. Staging an existing object and publishing it are independent.
        repo, host = "packages", "files.test"
        self.cli("repo", "create", repo)
        self.publish_file(repo, "tool.bin", b"old", 0)

        def deploy(version, prefix="stable"):
            return self.cli("distribution", "publish", repo, "--format", "files", "--host", host,
                            "--prefix", prefix, "--public", "--version", str(version))

        def public(path, prefix="stable"):
            status, headers, body = self.request("GET", f"/{prefix}/{path}", headers={"Host": host})
            self.assertEqual(status, 200, body)
            self.assertEqual(headers["ETag"], '"' + files.entry(path, body)["sha256"] + '"')
            return body

        previous = deploy(1)
        artifact = self.root / "tool.bin"
        artifact.write_bytes(b"new")
        attributes = self.root / "attributes.json"
        field = dict(key="org.stage", title="Stage", type="string", target="file_version",
                     searchable=False, values=[],
                     path="tool.bin", sha256=files.entry("tool.bin", b"new")["sha256"])
        upload = ["file", "publish", repo, "--put", f"tool.bin={artifact}",
                  "--attributes", attributes]
        for base, stage in [(1, "candidate"), (2, "stable")]:
            data = dict(field, value=stage, revision=base)
            attributes.write_text(json.dumps(dict(schema_version=1, custom_fields=[data])))
            command = [*upload, "--expected-version", str(base), "--request-id", stage]
            receipt = self.cli(*command)
            self.assertEqual(receipt["version"], base + 1)
            if base == 1:
                self.assertEqual(public("tool.bin"), b"old")
                # Re-upload an already staged candidate before switching the stable URL.
                repeated = self.cli(*upload, "--expected-version", "2", "--request-id", "repeat")
                self.assertEqual(repeated["version"], 2)
            else:
                self.assertEqual(public("tool.bin"), b"new")
                self.assertEqual(json.loads(public("pkgpod.attributes.json"))["custom_fields"][0]["value"],
                                 "candidate")
            release = deploy(base + 1)
            self.assertNotEqual(release["generation"], previous["generation"])
            self.assertEqual(public("tool.bin"), b"new")
            self.assertEqual(json.loads(public("pkgpod.attributes.json"))["custom_fields"], [data])
            self.assertEqual(self.cli(*command), receipt)
            self.assertEqual(deploy(base + 1), release)
            previous = release

        # New job, identical file and metadata. Only the public address changes.
        same = self.cli(*upload, "--expected-version", "3", "--request-id", "same")
        self.assertEqual(same["version"], 3)
        current = deploy(3, "current")
        self.assertNotEqual(current["generation"], previous["generation"])
        self.restart()
        self.assertEqual(deploy(3, "current"), current)
        self.assertEqual(public("tool.bin", "current"), b"new")
        self.assertEqual(json.loads(public("pkgpod.attributes.json", "current"))["custom_fields"], [data])
        self.assertEqual(self.request("GET", "/stable/tool.bin", headers={"Host": host})[0], 404)
        self.assertEqual([v["version"] for v in self.cli("version", "list", repo)], [3, 2, 1])
        self.assertEqual([v["version"] for v in self.cli("file", "history", repo, "tool.bin")], [2, 1])

    def test_pinned_reads_after_promotion_and_rollback(self):
        # 08-1. Both the origin and its read alias serve the reviewed snapshot.
        self.cli("label", "create", "builds", "fixed", "--fixed", "--version", "1")
        self.cli("label", "create", "builds", "candidate", "--version", "1")
        self.cli("distribution", "publish", "builds", "--format", "files", "--host", "files.test",
                 "--prefix", "pinned", "--version", "1", "--public")
        alias = ["distribution", "address", "builds", "--host", "mirror.test", "--prefix", "copy"]
        preview = self.cli(*alias)
        self.cli(*alias, "--action", "stage", "--generation", preview["generation"],
                 "--revision", str(preview["revision"]))
        for version in (1, 2):
            label = f"build-{version}"
            self.cli("bundle", "create", label, "--pin", f"builds@{version}")
            self.cli("channel", "promote", "test", "--bundle", label,
                     "--expected-generation", str(version - 1))
        self.cli("label", "move", "builds", "candidate", "--expected-version", "1", "--version", "2")
        self.cli("retention", "set", "builds", "--branch", "main", "--path", "latest.txt",
                 "--keep-last", "1", "--expected-revision", "0")
        self.publish_file("builds", PATH, b"replacement", 2)
        self.cli("version", "rollback", "builds", "--expected-version", "3",
                 "--to-version", "1", "--request-id", "roll")
        self.publish_file("builds", "latest.txt", b"reused", 4)
        self.restart()
        # v1 predates the first entry. v4 has a deletion recorded by rollback.
        self.assertEqual(self.cli("file", "history", "builds", "latest.txt"), [
            {"version": 5, "entry": files.entry("latest.txt", b"reused")},
            {"version": 4, "entry": None},
            {"version": 2, "entry": files.entry("latest.txt", b"latest")},
        ])
        original = files.entry(PATH, b"first release")
        for host, prefix in [("files.test", "pinned"), ("mirror.test", "copy")]:
            status, headers, data = self.request("GET", f"/{prefix}/{quote(PATH)}", headers={"Host": host})
            self.assertEqual((status, data), (200, b"first release"))
            self.assertEqual(headers["ETag"], '"' + original["sha256"] + '"')
            self.assertEqual(self.request("GET", f"/{prefix}/latest.txt", headers={"Host": host})[0], 404)
        for version, args in [(1, ["--repo-version", "1"]), (4, ["--repo-version", "4"]),
                              (1, ["--ref", "fixed"]), (1, ["--bundle", "build-1"]),
                              (1, ["--channel", "test", "--generation", "1"])]:
            snap = self.cli("file", "list", "builds", *args)
            self.assertEqual((snap["version"], snap["files"]), (version, [original]))
            self.assertEqual(self.text("file", "download", "builds", PATH, *args), "first release")
            self.cli("file", "download", "builds", "latest.txt", *args,
                     "--output", self.root / "missing", status=4)
            self.assertFalse((self.root / "missing").exists())
        for selector in (["--channel", "test"], ["--ref", "candidate"]):
            self.assertEqual(self.text("file", "download", "builds", "latest.txt", *selector), "latest")
        self.assertEqual(self.text("file", "download", "builds", "latest.txt"), "reused")
        self.cli("repo", "create", "other")
        self.publish_file("other", PATH, b"unexpected", 0)
        self.cli("file", "list", "other", "--bundle", "build-1", status=2)
        self.cli("file", "download", "other", PATH, "--channel", "test",
                 "--output", self.root / "missing", status=2)
        self.assertFalse((self.root / "missing").exists())

    def test_release_history_and_retry(self):
        self.cli("repo", "create", "docs")
        self.publish_file("docs", "readme", b"guide", 0)
        args = ["bundle", "create", "release-1", "--pin", "docs@1", "--pin", "builds@1"]
        release = self.cli(*args)
        self.assertEqual(release["pins"], [{"repo": "builds", "version": 1},
                                           {"repo": "docs", "version": 1}])
        self.assertRegex(release["digest"], r"^[a-f0-9]{64}$")
        self.assertEqual(self.cli("bundle", "show", "release-1"), release)
        self.assertEqual(self.cli("bundle", "list"), [release])
        self.assertIn("builds@1", self.text("bundle", "list"))
        self.assertEqual(self.cli(*args[:3], "--pin", "builds@1", "--pin", "docs@1"), release)
        self.cli(*args[:3], "--pin", "builds@2", status=3)
        self.cli("bundle", "create", "dup", "--pin", "docs@1", "--pin", "docs@1", status=2)

        promote = ["channel", "promote", "stable", "--bundle"]
        original = [*promote, "release-1", "--expected-generation", "0"]
        first = self.cli(*original)
        self.assertEqual((first["generation"], first["bundle"]), (1, release))
        updated = self.cli("bundle", "create", "release-2", "--pin", "builds@2")
        self.cli(*promote, "release-2", "--expected-generation", "0", status=3)
        latest = self.cli(*promote, "release-2", "--expected-generation", "1")
        self.assertEqual((latest["generation"], latest["bundle"]), (2, updated))
        self.restart()
        self.assertEqual(self.cli(*original), first)
        self.assertEqual(self.cli("channel", "show", "stable", "--generation", "1"), first)
        self.assertEqual(self.cli("channel", "show", "stable"), latest)
        self.assertEqual(self.cli("channel", "list"), [latest])
        self.assertIn("builds@2", self.text("channel", "show", "stable"))


if __name__ == "__main__":
    registry.main(Releases)
