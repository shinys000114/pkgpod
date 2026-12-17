#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Exercise Simple HTML, JSON, wheel sidecars and pip's resolver locally."""
from base64 import urlsafe_b64encode
from hashlib import sha256
from io import BytesIO
import json
import os
import sys
import tarfile
import zipfile

import registry


def wheel(name, version, fields):
    info = f"{name}-{version}.dist-info"
    metadata = f"Metadata-Version: 2.1\nName: {name}\nVersion: {version}\n{fields}\n\n"
    files = {
        f"{info}/METADATA": metadata.encode(),
        f"{info}/WHEEL": b"Wheel-Version: 1.0\nRoot-Is-Purelib: true\nTag: py3-none-any\n",
        f"{name}/__init__.py": f'__version__ = "{version}"\n'.encode(),
    }
    records = []
    for path, content in files.items():
        digest = urlsafe_b64encode(sha256(content).digest()).rstrip(b"=").decode()
        records.append(f"{path},sha256={digest},{len(content)}\n")
    records.append(f"{info}/RECORD,,\n")
    files[f"{info}/RECORD"] = "".join(records).encode()
    out = BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as archive:
        for path, content in files.items():
            archive.writestr(path, content)
    return out.getvalue()


def sdist():
    out = BytesIO()
    with tarfile.open(mode="w:gz", fileobj=out) as archive:
        raw = b"Metadata-Version: 2.1\nName: sample-pkg\nVersion: 0.9\n\n"
        header = tarfile.TarInfo("sample_pkg-0.9/PKG-INFO")
        header.size = len(raw)
        archive.addfile(header, BytesIO(raw))
    return out.getvalue()


class PyPI(registry.Fixture):
    def test_yank_new_build(self):
        old = "sample_pkg-2.0-py3-none-any.whl"
        new = "sample_pkg-2.0-1-py3-none-any.whl"
        previous = "sample_pkg-1.0-py3-none-any.whl"
        artifacts = {old: wheel("sample_pkg", "2.0", ""),
                     previous: wheel("sample_pkg", "1.0", "")}
        rule = {"name": "Sample.Pkg", "version": "2.0", "reason": 'test <"reason">'}
        policy = "pkgpod-yanks.json"
        artifacts[policy] = json.dumps([rule]).encode()
        initial = self.distribute("pypi", artifacts, name="initial")
        artifacts[new] = artifacts[old]
        for repo, expected in [("version", "1.0"), ("single", "2.0"), ("restored", "2.0")]:
            if repo == "single":
                rule["filename"] = old
                artifacts[policy] = json.dumps([rule]).encode()
            elif repo == "restored":
                del artifacts[policy]
            if repo == "version" and not getattr(self, "group_checked", False):
                # Add just the new build to the existing withdrawn release.
                local = self.root / new
                local.write_bytes(artifacts[new])
                publisher = getattr(self, "proxy_origin", self)
                publisher.cli("file", "publish", "initial", "--expected-version", "1",
                         "--request-id", "extra", "--put", f"{new}={local}")
                config = publisher.api("repos/initial/distribution")["config"]
                publisher.api("repos/initial/distribution", {**config, "version": 2})
                url = initial
                directory = "/initial/simple/sample-pkg/"
            else:
                url = self.distribute("pypi", artifacts, name=repo)
                directory = f"/{repo}/simple/sample-pkg/"
            status, _, html = self.request("GET", directory)
            self.assertEqual(status, 200)
            count = {"version": 2, "single": 1, "restored": 0}[repo]
            self.assertEqual(html.count(b'data-yanked="test &lt;&quot;reason&quot;&gt;"'), count)
            status, _, raw = self.request("GET", directory,
                                          headers={"Accept": "application/vnd.pypi.simple.v1+json"})
            self.assertEqual(status, 200)
            marks = {f["filename"]: f["yanked"] for f in json.loads(raw)["files"]}
            self.assertEqual(marks[previous], False)
            self.assertEqual(marks[old], rule["reason"] if count else False)
            self.assertEqual(marks[new], rule["reason"] if count == 2 else False)
            target = self.root / ("installed-" + repo)
            self.run_tool(sys.executable, "-m", "pip", "--isolated", "--disable-pip-version-check",
                          "--no-cache-dir", "install", "--target", target, "--ignore-installed",
                          "--index-url", url + "simple/", "--only-binary=:all:", "--retries", "0",
                          "sample-pkg", env={"PIP_CONFIG_FILE": os.devnull})
            self.assertTrue((target / f"sample_pkg-{expected}.dist-info/METADATA").is_file())

    def test_pypi(self):
        name = "sample_pkg-1.0-py3-none-any.whl"
        files = {
            "incoming/" + name: wheel("sample_pkg", "1.0", "Requires-Dist: local-lib==1.2"),
            "sample_pkg-2.0-py3-none-any.whl": wheel("sample_pkg", "2.0", "Requires-Python: <3"),
            "local_lib-1.2-py3-none-any.whl": wheel("local_lib", "1.2", "Requires-Python: >=3"),
            "sample_pkg-0.9.tar.gz": sdist(),
        }
        url = self.distribute("pypi", files)
        directory = "/pypi/simple/sample-pkg/"
        status, headers, body = self.request("GET", directory, headers={"Accept": "text/html"})
        self.assertEqual(status, 200)
        self.assertIn(headers.get_content_type(), ("text/html", "application/vnd.pypi.simple.v1+html"))
        self.assertIn(b'data-requires-python="&lt;3"', body)
        self.assertIn(b"sample_pkg-0.9.tar.gz", body)
        media = "application/vnd.pypi.simple.v1+json"
        status, headers, body = self.request("GET", "/pypi/simple/", headers={"Accept": media})
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body)["projects"], [{"name": "local-lib"}, {"name": "sample-pkg"}])
        status, headers, body = self.request("GET", directory, headers={"Accept": media})
        self.assertEqual(status, 200)
        self.assertEqual(headers.get_content_type(), media)
        items = {item["filename"]: item for item in json.loads(body)["files"]}
        self.assertEqual(items[name]["hashes"]["sha256"], sha256(files["incoming/" + name]).hexdigest())
        status, _, metadata = self.request("GET", "/pypi/packages/sample-pkg/" + name + ".metadata")
        self.assertEqual(status, 200)
        self.assertEqual(items[name]["core-metadata"]["sha256"], sha256(metadata).hexdigest())

        target = self.root / "installed"
        self.run_tool(sys.executable, "-m", "pip", "--isolated", "--disable-pip-version-check",
                      "--no-cache-dir", "install", "--target", target, "--ignore-installed",
                      "--index-url", url + "simple/", "--only-binary=:all:", "--retries", "0",
                      "Sample.Pkg", env={"PIP_CONFIG_FILE": os.devnull})
        self.assertTrue((target / "sample_pkg-1.0.dist-info/METADATA").is_file())
        self.assertTrue((target / "local_lib-1.2.dist-info/METADATA").is_file())


if __name__ == "__main__":
    registry.main(PyPI)
