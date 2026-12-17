#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Rebuild, restore and fall back to a small three-host catalog using only loopback fixtures."""

import argparse
import json
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
import subprocess
from threading import Thread
import unittest

import apt
import files
from openapi import files_upstream


PPA, STORAGE, MIRROR = ("ppa.example.test", "storage.example.test", "mirror.example.test")
SUITES = ["focal", "jammy", "noble", "resolute", "trixie"]
FILES = dict(format="files", suite="", architectures=[], components=[], key="",
             host_key=False, repo_key=False, central_key=False)


class Rehearsal(files.Files):
    api = apt.Apt.api

    def setUp(self):
        # Connect to the local test server with the correct virtual host.
        catalog = self

        class Origin(BaseHTTPRequestHandler):
            def do_GET(self):
                status, _, data = catalog.request("GET", self.path, headers={"Host": PPA})
                self.send_response(status)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def log_message(self, *args):
                pass

        self.relay = HTTPServer(("127.0.0.1", 0), Origin)
        self.addCleanup(self.relay.server_close)
        worker = Thread(target=self.relay.serve_forever, daemon=True)
        worker.start()
        self.addCleanup(worker.join, 5)
        self.addCleanup(self.relay.shutdown)
        self.base = f"http://127.0.0.1:{self.relay.server_port}/"
        self.upstreams = [self.base + name + "/" for name in ("tools", "boards")]
        self.images = {}
        for mode in ("mirror", "proxy"):
            ctx = files_upstream()
            server = ctx.__enter__()
            self.addCleanup(ctx.__exit__, None, None, None)
            server.artifact = mode.encode()
            server.artifact_path = ("images/cloud/trixie/latest/guest-arm64.qcow2"
                                    if mode == "proxy" else "releases/noble/release/server-arm64.img")
            self.images[mode] = server
            self.upstreams.append(server.url)
        super().setUp()

    def read(self, host, path):
        status, _, data = self.request("GET", "/" + path, headers={"Host": host})
        self.assertEqual(status, 200, (host, path, data[:100]))
        return data

    def archives(self, repo, suites, architectures, components):
        entries = []
        counts = {}
        for suite in suites:
            for component in components:
                for arch in architectures:
                    if repo == "boards":
                        n = 0 if suite == "focal" else 3
                    else:
                        n = 2 + int((suite, arch) in (("focal", "amd64"), ("trixie", "arm64")))
                    counts[suite, component, arch] = n
                    for revision in range(1, n+1):
                        name = "pkgpod-" + component
                        marker = f"{suite}-{arch}-{revision}"
                        data = apt.package(self.root, name, arch, marker, f"1.0-{revision}")
                        path = f"pool/{component}/{suite}/{name}_{revision}_{arch}.deb"
                        self.upload(data)
                        entries.append(files.entry(path, data))
        self.assertEqual(len(entries), 22 if repo == "tools" else 27)
        self.api("repos", {"name": repo})
        self.api(f"repos/{repo}/publish", {
            "base": 0, "request_id": repo, "put": entries, "delete": [],
        })
        args = ["--suite", suites[0]]
        for suite in suites[1:]:
            args.extend(["--additional-suite", suite])
        for component in components:
            args.extend(["--component", component])
        for arch in architectures:
            args.extend(["--architecture", arch])
        distribution = self.cli("distribution", "publish", repo, "--version", "1",
                                "--format", "deb", "--prefix", repo, "--host", PPA,
                                "--key", "archive", "--host-key", "--repo-key", "--central-key",
                                "--host-key-alias", "legacy.asc", "--public", *args)
        for (suite, component, arch), count in counts.items():
            path = f"{repo}/dists/{suite}/{component}/binary-{arch}/Packages"
            index = self.read(PPA, path).decode().splitlines()
            paths = [line for line in index if line.startswith("Filename: ")]
            self.assertEqual(len(paths), count, path)
            self.assertTrue(all(p.startswith(f"Filename: pool/{component}/{suite}/") for p in paths))
        guide = self.cli("distribution", "install", repo, "--suite", suites[-1])
        self.assertEqual(set(guide["apt_commands"]), set(suites))
        self.assertIn(f"/{repo}/ {suites[-1]} ", " ".join(guide["commands"]))
        self.assertEqual(set(guide["apt_deb822"]), set(suites))
        for suite in suites:
            deb822 = self.cli("distribution", "install", repo, "--suite", suite, "--deb822")
            self.assertEqual(deb822["commands"], guide["apt_deb822"][suite])
            self.assertEqual(deb822["commands"][:3], guide["apt_commands"][suite][:3])
            self.assertIn(f"URIs: http://{PPA}/{repo}/\nSuites: {suite}\n", deb822["commands"][3])
        return distribution["config"]

    def stored_files(self, repo, data):
        entries = [files.entry("latest.bin", data)]
        if repo == "builds":
            entries.append(files.entry("master/linux-amd64/pkgpod", data))
        return entries

    def store(self, repo, prefix, base, data):
        if base == 0:
            self.api("repos", {"name": repo})
        self.upload(data)
        self.api(f"repos/{repo}/publish", {
            "base": base, "request_id": f"{repo}-{base}",
            "put": self.stored_files(repo, data), "delete": [],
        })
        self.api(f"repos/{repo}/distribution", dict(FILES, host=STORAGE, prefix=prefix,
                                                    version=base+1))

    def compare_export(self, phase):
        tool = Path(__file__).resolve().parents[1] / "tools" / "cutover.py"
        current = self.root / (phase + "-export")
        current.mkdir()
        for kind in ("distribution", "source", "group"):
            (current / (kind + "s.json")).write_text(json.dumps(self.cli(kind, "list")))
        if phase == "original":
            return
        cmd = [sys.executable, "-B", tool, self.root / "original-export", current]

        def compare(code):
            run = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
            self.assertEqual(run.returncode, code, run)
            return run.stderr

        if phase == "replacement":
            self.assertIn("builds: config.version changed", compare(1))
            return
        compare(0)
        if phase == "restored":
            # Exercise the checker on altered copies, leaving the server unchanged.
            sources = current / "sources.json"
            saved = sources.read_text()
            altered = json.loads(saved)
            spec = altered[0]["input"]
            spec["url"] = "https://other.example.test/"
            sources.write_text(json.dumps(altered))
            changes = compare(1)
            self.assertIn(spec["name"] + ": source changed", changes)
            self.assertNotIn(spec["url"], changes)
            altered[0]["last_error"] = "unavailable"
            sources.write_text(json.dumps(altered))
            self.assertIn("unresolved source error", compare(2))
            sources.write_text(saved)
            path = current / "distributions.json"
            rows = json.loads(path.read_text())
            tools = next(r for r in rows if r["repo"] == "tools")
            tools["config"].update(prefix="moved", additional_suites=[])
            tools["config"]["key_routes"]["host_aliases"] = []
            path.write_text(json.dumps(rows))
            changes = compare(1)
            for key in ("prefix", "additional_suites", "key_routes"):
                self.assertIn(f"tools: config.{key} changed", changes)
            path.write_text("[]")
            self.assertIn("no public distributions", compare(2))

    def restore(self):
        self.stop(self.process)
        data = self.root / "data"
        backup = self.root / "backup"

        def offline(*args):
            subprocess.run([files.options.bin, *args], check=True, timeout=90)

        offline("backup", "--data-dir", data, "--output", backup)
        offline("verify-backup", "--input", backup)
        data.rename(self.root / "original")
        offline("restore", "--input", backup, "--data-dir", data)
        offline("check", "--data-dir", data)
        self.start()

    def test_catalog(self):
        self.api("keys", {"id": "archive", "uid": "Fixture <archive@example.test>"})
        tools = self.archives("tools", SUITES, ["amd64", "arm64"], ["main"])
        boards = self.archives("boards", SUITES[:-1], ["arm64"], ["amlogic", "rk356x", "rk3588"])
        key = self.read(PPA, "_key.asc")
        self.assertIn(b"BEGIN PGP PUBLIC KEY BLOCK", key)
        self.store("storage", "", 0, b"root")
        self.store("builds", "pkgpod-builds", 0, b"old")
        self.store("builds", "pkgpod-builds", 1, b"new")

        expected = {(PPA, path): key for path in ["_key.asc", "legacy.asc", "tools/key.asc",
                                                  "boards/key.asc", "keys/archive/key.asc"]}
        expected[STORAGE, "latest.bin"] = b"root"
        expected[STORAGE, "pkgpod-builds/latest.bin"] = b"new"
        expected[STORAGE, "pkgpod-builds/master/linux-amd64/pkgpod"] = b"new"
        for name, suites, origin in [
            ("debian", ["trixie"], tools), ("debian-security", ["trixie"], tools),
            ("board-archive", SUITES[:-1], boards), ("ubuntu", SUITES[:-1], tools),
            ("ubuntu-ports", SUITES[:-1], tools),
        ]:
            config = dict(origin, host=MIRROR, prefix=name, version=0, suite=suites[0],
                          key="origin", host_key=False, central_key=False)
            config.pop("key_routes")
            config.pop("additional_suites")
            if len(suites) > 1:
                config["additional_suites"] = suites[1:]
            if name == "ubuntu-ports":
                config["architectures"] = ["arm64"]
            self.api("sources", {
                "name": name, "url": self.base + origin["prefix"] + "/", "mode": "mirror",
                "interval": 0, "key_armor": key.decode(), "config": config,
            })
            for suite in suites:
                tail = f"/dists/{suite}/InRelease"
                data = self.read(PPA, origin["prefix"] + tail)
                expected[PPA, origin["prefix"] + tail] = expected[MIRROR, name + tail] = data
            # Read a real object after disconnecting the relay and after restore.
            suite = suites[-1]
            component = config["components"][0]
            arch = config["architectures"][0]
            path = f"pool/{component}/{suite}/pkgpod-{component}_1_{arch}.deb"
            expected[MIRROR, f"{name}/{path}"] = self.read(PPA, origin["prefix"] + "/" + path)
        for mode, server in self.images.items():
            name = "images-" + mode
            self.api("sources", {
                "name": name, "url": server.url, "mode": mode, "interval": 0, "key_armor": "",
                "config": dict(FILES, version=0, host=MIRROR, prefix=name),
            })
            self.assertEqual(server.downloads, int(mode == "mirror"))
            expected[MIRROR, name + "/" + server.artifact_path] = mode.encode()

        # Failed reconfiguration and an unassigned package must leave every live suite intact.
        route = "repos/tools/distribution"
        group = {"name": "combined", "preferred": [],
                 "members": [{"repo": name, "version": 1} for name in ("tools", "boards")]}
        for suites in ([], ["jammy"]):
            group["config"] = dict(tools, additional_suites=suites, prefix="combined", version=0)
            problem = self.api("groups/preview", group, statuses=(400,))
            self.assertIn("suite", problem["detail"])
        for extra in ([], ["focal"], [f"extra-{n}" for n in range(16)]):
            self.api(route, dict(tools, additional_suites=extra), statuses=(400,))
        apt.Apt.publish(self, "tools", {"unknown/other.deb": apt.package(
            self.root, "pkgpod-other", "arm64", "other")}, 1)
        self.api(route, dict(tools, version=2), statuses=(400,))
        self.relay.shutdown()
        # Rehearse the last reversible cutover point. The old catalog remains
        # untouched until switching back. Only the replacement sees the canary.
        for phase in ("original", "restored", "fallback", "replacement"):
            if phase == "restored":
                self.restore()
            elif phase in ("fallback", "replacement"):
                self.stop(self.process)
                current, next_dir = (("replacement", "original") if phase == "fallback"
                                     else ("original", "replacement"))
                (self.root / "data").rename(self.root / current)
                (self.root / next_dir).rename(self.root / "data")
                self.start()
            self.compare_export(phase)
            canary = phase == "replacement"
            self.assertEqual(self.cli("file", "list", "builds")["version"], 3 if canary else 2)
            self.assertEqual(len(self.api("distributions")), 11)
            self.assertEqual(self.api(route)["config"], tools)
            for (host, path), data in expected.items():
                if canary and host == STORAGE and path.startswith("pkgpod-builds/"):
                    data = b"cutover-probe"
                # A cold proxy range must warm the whole object for later offline GETs.
                if path.endswith((".qcow2", ".img")):
                    status, headers, part = self.request("GET", "/" + path, headers={
                        "Host": host, "Range": "bytes=1-3"})
                    self.assertEqual((status, part), (206, data[1:4]), (phase, path))
                    self.assertEqual(headers.get("Content-Range"), f"bytes 1-3/{len(data)}")
                self.assertEqual(self.read(host, path), data, (phase, host, path))
            for server in self.images.values():
                self.assertEqual(server.downloads, 1)
                server.artifact = None
            for repo, first in (("storage", b"root"), ("builds", b"old")):
                snapshot = self.cli("file", "list", repo, "--repo-version", "1")
                self.assertEqual(snapshot["files"], self.stored_files(repo, first))
            if phase == "restored":
                self.store("builds", "pkgpod-builds", 2, b"cutover-probe")
                self.assertEqual(self.read(STORAGE, "pkgpod-builds/latest.bin"), b"cutover-probe")
            print(f"{phase}: checked {len(expected)} routes on three loopback hosts", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", required=True, type=Path)
    parser.add_argument("--client-bin", type=Path)
    files.options = parser.parse_args()
    result = unittest.TextTestRunner(verbosity=2).run(Rehearsal("test_catalog"))
    raise SystemExit(not result.wasSuccessful())
