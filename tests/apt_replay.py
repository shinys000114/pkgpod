#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Replay a local signed dists/ snapshot through a temporary proxy and apt-get."""
import argparse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import shutil
import subprocess
import threading
import unittest
from urllib.parse import urlsplit

import apt
import files


class Replay(apt.Apt):
    def setUp(self):
        opts = files.options
        root = (opts.tree / "dists").resolve(strict=True)
        self.requests = []

        class Origin(BaseHTTPRequestHandler):
            def do_GET(handler):
                name = urlsplit(handler.path).path
                self.requests.append(name)
                path = (root / name.removeprefix("/dists/")).resolve()
                if not name.startswith("/dists/") or not path.is_relative_to(root) or not path.is_file():
                    handler.send_error(404)
                    return
                with path.open("rb") as stream:
                    handler.send_response(200)
                    handler.send_header("Content-Length", str(os.fstat(stream.fileno()).st_size))
                    handler.end_headers()
                    shutil.copyfileobj(stream, handler.wfile)

            def log_message(handler, *args):
                pass

        self.origin = ThreadingHTTPServer(("127.0.0.1", 0), Origin)
        self.addCleanup(self.origin.server_close)
        threading.Thread(target=self.origin.serve_forever, daemon=True).start()
        self.addCleanup(self.origin.shutdown)
        self.upstreams = [f"http://127.0.0.1:{self.origin.server_port}/"]
        super().setUp()

    def test_snapshot(self):
        opts = files.options
        command = [opts.bin, "--json", "inspect-apt", "--tree", opts.tree,
                   "--key-armor", opts.key_armor, "--prefix", "sample"]
        for suite in opts.suites:
            command += ["--apt-selection", f"{suite}:{opts.components}:{opts.arch}"]
        plan = json.loads(subprocess.check_output(command, timeout=240))
        config = dict(version=0, format="deb", suite=opts.suites[0], additional_suites=opts.suites[1:],
                      components=opts.components.split(","), architectures=[opts.arch], key="origin",
                      host=urlsplit(self.url).netloc, prefix="sample", host_key=False,
                      repo_key=True, central_key=False)
        row = self.api("sources", dict(name="sample", mode="proxy", url=self.upstreams[0],
                                       interval=0, key_armor=opts.key_armor.read_text(), config=config))
        self.assertEqual((row["files"], row["bytes"]), (plan["files"], plan["logical_bytes"]))
        self.assertTrue(all(p.startswith("/dists/") for p in self.requests))
        self.requests.clear()
        same = self.api("sources/sample/sync", {"version": row["version"]})
        self.assertEqual(row["version"], same["version"])
        self.assertTrue(self.requests)
        self.assertTrue(all(p.endswith(("/InRelease", "/Release", "/Release.gpg"))
                            for p in self.requests), self.requests)
        self.origin.shutdown()
        self.origin.server_close()
        self.stop(self.process)
        if opts.backup:
            data, point = self.root / "data", self.root / "point"

            def offline(*args):
                run = subprocess.run([opts.bin, "--json", *args], capture_output=True, timeout=600)
                self.assertEqual(run.returncode, 0, run.stderr)
                return json.loads(run.stdout)

            backup = offline("backup", "--mode", "exclude-proxy", "--data-dir", data,
                             "--output", point)
            self.assertEqual(offline("verify-backup", "--input", point), backup)
            coverage = backup["coverage"]
            self.assertEqual(coverage["refetchable_objects"], plan["distinct_objects"])
            self.assertEqual(coverage["refetchable_bytes"], plan["object_bytes"])
            self.assertEqual(coverage["external_objects"], 0)
            data.rename(self.root / "original")
            offline("restore", "--allow-proxy-refetch", "--input", point, "--data-dir", data)
            print(f"Restored {backup['objects']} objects, {backup['object_bytes']} bytes, "
                  f"{backup['database_bytes']} catalog bytes, "
                  f"{coverage['refetchable_objects']} proxy objects deferred")
        self.start(port=self.port)  # preserve the configured distribution host

        # Use the public key and generated deb822 stanzas with isolated APT state.
        key = self.root / "sample.asc"
        key.write_bytes(self.public("/sample/key.asc"))
        guide = self.api("repos/sample/install")
        settings = apt.apt_config(self.root)
        with settings.open("a") as f:
            f.write(f'APT::Architecture "{opts.arch}";\nAPT::Architectures {{ "{opts.arch}"; }};\n')
        for suite in opts.suites:
            stanza = guide["apt_deb822"][suite][3].split("<<'EOF'\n")[1].removesuffix("\nEOF")
            self.assertIn(f"URIs: {self.url}/sample/", stanza)
            out = self.root / "etc/sources.list.d" / f"{suite}.sources"
            out.write_text(stanza.replace("/etc/apt/keyrings/pkgpod-sample.asc", str(key)) + "\n")
        update = subprocess.run(["apt-get", "update"], cwd=self.root, timeout=240,
                                env=dict(os.environ, APT_CONFIG=str(settings), LC_ALL="C"),
                                text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        self.assertEqual(update.returncode, 0, update.stdout)
        self.assertNotIn("W:", update.stdout)
        self.assertTrue(any((self.root / "state/lists").glob("*_Packages*")), update.stdout)
        print(f"{len(opts.suites)} suites, {plan['targets']} targets, {row['files']} paths, "
              f"{row['bytes']} logical bytes, unchanged sync, offline apt-get update OK")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", required=True, type=Path)
    parser.add_argument("--tree", required=True, type=Path)
    parser.add_argument("--key-armor", required=True, type=Path)
    parser.add_argument("--components", default="main")
    parser.add_argument("--arch", default="amd64")
    parser.add_argument("--backup", action="store_true",
                        help="verify and restore an exclude-proxy backup before apt-get")
    parser.add_argument("suites", nargs="+")
    files.options = parser.parse_args()
    result = unittest.TextTestRunner(verbosity=2).run(Replay("test_snapshot"))
    raise SystemExit(not result.wasSuccessful())
