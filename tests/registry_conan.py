#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Conan 2 recipe and binary install with independent producer and consumer caches."""
from io import BytesIO
import json
from pathlib import Path
import tarfile

import registry


RECIPE = """from conan import ConanFile
from conan.tools.files import save
import os


class TestLibrary(ConanFile):
    name = "samplelib"
    version = "1.0.0"
    settings = "os", "arch"

    def package(self):
        save(self, os.path.join(self.package_folder, "include", "marker.h"), "hello")
"""


class Conan(registry.Fixture):
    def configure(self, name):
        env = {"CONAN_HOME": str(self.root / name)}
        self.run_tool("conan", "profile", "detect", env=env)
        self.run_tool("conan", "remote", "remove", "*", env=env)
        return env

    def test_conan(self):
        producer = self.configure("producer")
        (self.root / "conanfile.py").write_text(RECIPE)
        graph = self.run_tool("conan", "create", ".", "--no-remote", "--format=json", env=producer)
        node = json.loads(graph)["graph"]["nodes"]["1"]
        rrev, prev, pid = node["rrev"], node["prev"], node["package_id"]
        recipe = Path(node["recipe_folder"])
        package = Path(node["package_folder"])
        out = BytesIO()
        with tarfile.open(fileobj=out, mode="w:gz") as archive:
            archive.add(package / "include/marker.h", arcname="include/marker.h")

        root = f"samplelib/1.0.0/_/_/{rrev}"
        binary = f"{root}/packages/{pid}/{prev}"
        url = self.distribute("conan", {
            f"{root}/conanfile.py": (recipe / "conanfile.py").read_bytes(),
            f"{root}/conanmanifest.txt": (recipe / "conanmanifest.txt").read_bytes(),
            f"{binary}/conaninfo.txt": (package / "conaninfo.txt").read_bytes(),
            f"{binary}/conanmanifest.txt": (package / "conanmanifest.txt").read_bytes(),
            f"{binary}/conan_package.tgz": out.getvalue(),
        })
        self.install(url, rrev, pid, prev, "consumer")
        if getattr(self, "proxy_origin", None):
            self.proxy_origin.stop(self.proxy_origin.process)
            self.install(url, rrev, pid, prev, "offline")

    def install(self, url, rrev, pid, prev, name):
        consumer = self.configure(name)
        self.run_tool("conan", "remote", "add", "test", url.rstrip("/"), env=consumer)
        results = self.run_tool("conan", "list", "*/*#*:*#*", "-r=test", "--format=json", env=consumer)
        manifest = json.loads(results)["test"]["samplelib/1.0.0"]["revisions"][rrev]
        self.assertIn(prev, manifest["packages"][pid]["revisions"])

        graph = self.run_tool("conan", "install", "--requires=samplelib/1.0.0", "-r=test",
                              "--build=never", "--format=json", env=consumer)
        installed = json.loads(graph)["graph"]["nodes"]["1"]
        self.assertEqual((installed["rrev"], installed["prev"]), (rrev, prev))
        self.assertEqual(installed["binary"], "Download")
        directory = Path(installed["package_folder"])
        self.assertEqual((directory / "include/marker.h").read_text(), "hello")
        self.run_tool("conan", "cache", "check-integrity", "*", env=consumer)


if __name__ == "__main__":
    registry.main(Conan)
