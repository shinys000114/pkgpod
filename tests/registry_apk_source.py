#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Mirror a hosted pkgpod APK v2 repository twice, then install with both upstreams offline."""
import io
import json
import os
import tarfile
from urllib.parse import urlsplit

import files
import registry
from registry_apk import apk


class AlpineMirror(registry.Fixture):
    def mirror(self, upstream, mode="mirror"):
        target = registry.Fixture()
        target.upstreams = [upstream]
        self.addCleanup(target.doCleanups)
        target.setUp()
        args = ["source", "create", "alpine", "--public", "--format", "apk",
                "--url", upstream, "--host", urlsplit(target.url).netloc, "--prefix", "alpine",
                "--architecture", "x86_64", "--architecture", "aarch64"]
        result = target.cli(*args, "--mode", mode)
        self.assertEqual(result["version"], 1)
        self.assertEqual(result["input"]["config"]["architectures"], ["x86_64", "aarch64"])
        same = target.cli("source", "sync", "alpine", "--expected-version", "1")
        self.assertEqual(same["version"], 1)
        return target

    def test_proxy(self):
        from hashlib import sha256
        package = apk("pkgpod-probe", "noarch", b"on-demand")[0]
        hosted = self.distribute("apk", {"probe.apk": package})
        target = self.mirror(hosted, "proxy")
        digest = sha256(package).hexdigest()
        blob = target.root / "data" / "objects" / digest[:2] / digest
        self.assertFalse(blob.exists())
        for arch in ("x86_64", "aarch64"):
            status, _, raw = target.request("GET", f"/alpine/{arch}/pkgpod-probe-1.0-r0.apk")
            self.assertEqual(status, 200)
            self.assertEqual(raw, package)
            self.assertTrue(blob.is_file())
            if arch == "x86_64":
                self.stop(self.process)
        target.cli("repo", "fork", "alpine", "--version", "1", "--to", "offline")

    def test_mirror_architecture_winner_and_offline_native_install(self):
        generic = apk("pkgpod-probe", "noarch", b"generic")
        native = apk("pkgpod-probe", "x86_64", b"native", "pkgpod-data")
        shared = apk("pkgpod-data", "noarch", b"shared")
        hosted = self.distribute("apk", {
            "generic.apk": generic[0], "native.apk": native[0], "data.apk": shared[0],
        })
        first = self.mirror(hosted)
        second = self.mirror(first.url + "/alpine/")
        expected = []
        for arch, winner in (("x86_64", native), ("aarch64", generic)):
            path = f"/{arch}/APKINDEX.tar.gz"
            status, _, origin = self.request("GET", "/apk" + path)
            self.assertEqual(status, 200)
            for target in (first, second):
                status, _, raw = target.request("GET", "/alpine" + path)
                self.assertEqual(status, 200)
                self.assertEqual(raw, origin)
                with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as archive:
                    text = archive.extractfile("APKINDEX").read()
                self.assertEqual(text.count(b"P:pkgpod-probe\n"), 1)
                self.assertIn(b"C:" + winner[1] + b"\nP:pkgpod-probe\n", text)
                self.assertIn(b"C:" + shared[1] + b"\nP:pkgpod-data\n", text)
            for name, package in (("pkgpod-probe", winner), ("pkgpod-data", shared)):
                expected.append(files.entry(f"{arch}/{name}-1.0-r0.apk", package[0]))

        for target in (first, second):
            snapshot = target.api("repos/alpine/files?version=1")
            self.assertCountEqual(snapshot["files"], expected)

        self.stop(self.process)
        first.stop(first.process)
        failure = second.cli("source", "sync", "alpine", "--expected-version", "1", status=6)
        self.assertEqual(failure["code"], "upstream")
        self.assertEqual(second.cli("source", "show", "alpine")["version"], 1)
        for arch, package in (("x86_64", native), ("aarch64", generic)):
            status, _, raw = second.request("GET", f"/alpine/{arch}/pkgpod-probe-1.0-r0.apk")
            self.assertEqual(status, 200)
            self.assertEqual(raw, package[0])

        # A mirror contains one copy of a common package in each architecture
        # directory. A fork must be able to reindex these after going offline.
        second.api("repos/alpine/fork", {"name": "editable", "version": 1})
        extra = second.root / "pkgpod-local.apk"
        extra.write_bytes(apk("pkgpod-local", "x86_64", b"local", "pkgpod-probe")[0])
        second.cli("file", "publish", "editable", "--expected-version", "1",
                   "--request-id", "add", "--put", f"local.apk={extra}")
        config = {"format": "apk", "version": 2, "suite": "", "components": [],
                  "architectures": [], "key": "", "host": urlsplit(second.url).netloc,
                  "prefix": "editable", "host_key": False, "repo_key": False, "central_key": False}
        second.api("repos/editable/distribution", config)
        for arch in ("aarch64", "x86_64"):
            path = f"/editable/{arch}/APKINDEX.tar.gz"
            status, _, raw = second.request("GET", path)
            self.assertEqual(status, 200)
            with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as archive:
                self.assertEqual(archive.extractfile("APKINDEX").read().count(b"P:pkgpod-data\n"), 1)
        self.assertCountEqual(second.api("repos/alpine/files?version=1")["files"], expected)
        # The same identity with different bytes must still fail before publication.
        extra.write_bytes(apk("pkgpod-data", "noarch", b"different")[0])
        second.cli("file", "publish", "editable", "--expected-version", "2",
                   "--request-id", "clash", "--put", f"conflict.apk={extra}")
        status, _, problem = second.request("POST", "/api/v1/repos/editable/distribution",
                                            json.dumps({**config, "version": 3}),
                                            {"Content-Type": "application/json"})
        self.assertEqual(status, 400, problem)
        self.assertIn(b"duplicate APK package identity", problem)

        # Only the temporary registry is visible to apk. This unsigned v2
        # fixture uses a disposable Alpine container with a fresh package cache.
        output = second.run_tool(
            "docker", "run", "--rm", "--network", "host", "--platform", "linux/amd64",
            os.getenv("PKGPOD_ALPINE_IMAGE", "alpine:3.22"), "sh", "-ec", """
                apk --repositories-file /dev/null --repository "$1" --no-cache \\
                    --allow-untrusted add pkgpod-probe
                cat /usr/share/pkgpod-probe /usr/share/pkgpod-data
            """, "sh", second.url + "/alpine",
        )
        self.assertTrue(output.endswith("nativeshared"), output)
        result = second.run_tool(
            "docker", "run", "--rm", "--network", "host", "--platform", "linux/amd64",
            os.getenv("PKGPOD_ALPINE_IMAGE", "alpine:3.22"), "sh", "-ec", """
                apk --repositories-file /dev/null --repository "$1" --no-cache --allow-untrusted add pkgpod-local
                cat /usr/share/pkgpod-local /usr/share/pkgpod-probe /usr/share/pkgpod-data
            """, "sh", second.url + "/editable",
        )
        self.assertTrue(result.endswith("localnativeshared"), result)


if __name__ == "__main__":
    registry.main(AlpineMirror)
