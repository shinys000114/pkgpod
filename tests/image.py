#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Verify local OCI digests and run both static variants inside isolated Docker."""

import argparse
from contextlib import contextmanager
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tarfile
import tempfile
import time
import unittest

import linux_runtime as runtime

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import notice_bundle

ENTRY = "/usr/bin/pkgpod"
ISOLATE = ["--pull=never", "--read-only", "--cap-drop=ALL", "--tmpfs", "/tmp:rw,nodev,nosuid"]


def digest(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


def hashes(folder):
    result = {}
    for path in folder.iterdir():
        with path.open("rb") as stream:
            result[path.name] = hashlib.file_digest(stream, "sha256").hexdigest()
    return result


def docker(*args, data=None, token=None, status=0):
    env = os.environ.copy()
    env.pop("PKGPOD_TOKEN", None)
    if token:
        env["PKGPOD_TOKEN"] = token
    run = subprocess.run(["docker", *args], env=env, text=True, capture_output=True,
                         timeout=90, input=data)
    if run.returncode != status:
        # Do not include stdout, which can contain a newly issued session.
        raise AssertionError(f"docker {args[0]} returned {run.returncode}: {run.stderr[-500:]}")
    return run.stdout.strip()


class Image(unittest.TestCase):
    def verify(self, variant, info):
        with tarfile.open(options.images / info["archive"], "r:") as archive:
            def blob(descriptor, key):
                sha = descriptor["digest"]
                self.assertEqual(sha, info[key])
                data = archive.extractfile("blobs/" + sha.replace(":", "/")).read()
                self.assertEqual(len(data), descriptor["size"])
                self.assertEqual(digest(data), sha)
                return data

            layout = json.load(archive.extractfile("oci-layout"))
            self.assertEqual(layout["imageLayoutVersion"], "1.0.0")
            index = archive.extractfile("index.json").read()
            self.assertEqual(digest(index), info["index"])
            descriptor, = json.loads(index)["manifests"]
            self.assertEqual(descriptor["platform"], {"os": "linux", "architecture": self.arch})
            manifest = json.loads(blob(descriptor, "manifest"))
            config = json.loads(blob(manifest["config"], "config"))
            self.assertEqual(config["architecture"], self.arch)
            self.assertEqual(config["os"], "linux")
            self.assertEqual(config["config"]["User"], "65532:65532")
            self.assertEqual(config["config"]["Entrypoint"], [ENTRY])
            self.assertEqual(config["config"]["Labels"], manifest["annotations"])
            self.assertEqual(manifest["annotations"]["org.opencontainers.image.revision"], info["commit"])
            layer, = manifest["layers"]
            packed = blob(layer, "layer")
            with gzip.GzipFile(fileobj=io.BytesIO(packed)) as raw:
                diff_id = "sha256:" + hashlib.file_digest(raw, "sha256").hexdigest()
            self.assertEqual(diff_id, info["diff_id"])
            self.assertEqual(config["rootfs"]["diff_ids"], [diff_id])

        source, = options.candidate.glob(f"*-{variant}-{info['target']}.tar.gz")
        name = "pkgpod" if variant == "server" else "pkgpod-cli"
        docs = f"usr/share/licenses/{name}/"
        expected = {}
        with tarfile.open(source, "r:gz") as candidate:
            for member in candidate:
                leaf = Path(member.name).name
                path = ENTRY[1:] if leaf == "pkgpod" else docs + leaf
                self.assertNotIn(path, expected)
                expected[path] = hashlib.file_digest(candidate.extractfile(member), "sha256").hexdigest()
        with tarfile.open(fileobj=io.BytesIO(packed), mode="r:gz") as root:
            self.assertCountEqual([m.name for m in root if m.isreg()], expected.keys())
            for path, sha in expected.items():
                self.assertEqual(hashlib.file_digest(root.extractfile(path), "sha256").hexdigest(),
                                 sha, path)
            if docs + "REVIEW.json" in expected:
                notice_bundle.verify(json.load(root.extractfile(docs + "BUILD.json")),
                                     root.extractfile(docs + notice_bundle.BUNDLE).read(),
                                     root.extractfile(docs + "REVIEW.json").read())
            self.assertEqual(root.getmember(ENTRY[1:]).mode, 0o755)
            if variant == "server":
                directory = root.getmember("data")
                self.assertEqual((directory.uid, directory.gid, directory.mode), (65532, 65532, 0o700))

    def load(self, info):
        image_id = info["config"]
        if image_id not in docker("image", "ls", "--no-trunc", "--quiet", "--all").splitlines():
            docker("image", "load", "-i", options.images / info["archive"])
            self.addCleanup(docker, "image", "rm", image_id)
        image, = json.loads(docker("image", "inspect", image_id))
        self.assertEqual(image["Architecture"], self.arch)
        self.assertEqual(image["Id"], image_id)
        self.assertEqual(image["RootFS"]["Layers"], [info["diff_id"]])
        self.assertEqual(image["Config"]["User"], "65532:65532")
        return image_id

    @contextmanager
    def serve(self, server, mount, password):
        container = docker("run", "--detach", "--network", "none", *ISOLATE, *mount, server)
        try:
            for _ in range(100):
                if "http://127.0.0.1:9090" in docker("logs", container):
                    break
                if docker("inspect", "-f", "{{.State.Running}}", container) != "true":
                    self.fail("server stopped during startup")
                time.sleep(0.1)
            else:
                self.fail("server startup timeout")
            login = docker("exec", "-i", container, ENTRY, "--json", "login",
                           "--name", "owner", "--password-stdin", data=password)
            yield container, json.loads(login)["token"]
        finally:
            docker("stop", "--timeout", "10", container)
            docker("container", "rm", container)

    def test_images(self):
        images = json.loads((options.images / "IMAGES.json").read_bytes())
        self.assertEqual(set(images), {"server", "cli"})
        if options.offline:
            # Read-only inspection can also run on a different host architecture.
            target, = {info["target"] for info in images.values()}
            self.arch = {"x86_64-unknown-linux-musl": "amd64",
                         "aarch64-unknown-linux-musl": "arm64"}[target]
            if options.arch:
                self.assertEqual(self.arch, options.arch)
        else:
            self.arch = runtime.native_arch(options.arch)
        # Regenerate from the trusted candidate before loading anything in Docker.
        with tempfile.TemporaryDirectory(dir=options.images.parent, prefix="package-check-") as tmp:
            repeat = Path(tmp) / "images"
            subprocess.run([sys.executable, "-B", ROOT / "tools/image.py", "--candidate",
                            options.candidate, "--output", repeat], check=True, timeout=120)
            self.assertEqual(hashes(repeat), hashes(options.images))
        for variant, info in images.items():
            self.verify(variant, info)
        if options.offline:
            print(f"Verified {self.arch} archives and notice files only. No containers executed.")
            return
        server = self.load(images["server"])
        cli = self.load(images["cli"])
        self.assertEqual(docker("run", "--rm", "--network", "none", *ISOLATE, cli, "--version").splitlines()[0],
                         "pkgpod " + images["cli"]["version"])
        docker("run", "--rm", "--network", "none", *ISOLATE, cli, "serve", "--help", status=2)

        volume = docker("volume", "create")
        self.addCleanup(docker, "volume", "rm", volume)
        mount = ["--mount", f"type=volume,src={volume},dst=/data"]
        password = secrets.token_urlsafe(24) + "\n"
        docker("run", "-i", "--rm", "--network", "none", *ISOLATE, *mount, server, "init",
               "--admin", "owner", "--password-stdin", "--data-dir", "/data", data=password)

        with self.serve(server, mount, password) as (container, token):
            created = docker("exec", "-e", "PKGPOD_TOKEN", container, ENTRY, "--json",
                             "repo", "create", "persistent", token=token)
            self.assertEqual(json.loads(created)["name"], "persistent")
            artifact = "/usr/share/licenses/pkgpod/LICENSE"
            published = docker("exec", "-e", "PKGPOD_TOKEN", container, ENTRY, "--json",
                               "file", "publish", "persistent", "--expected-version", "0",
                               "--request-id", "initial", "--put", "license=" + artifact, token=token)
            self.assertEqual(json.loads(published)["version"], 1)
        # Replace the entire server container. The standalone CLI shares its
        # loopback-only network namespace and has no access to the data volume.
        with self.serve(server, mount, password) as (container, token):
            listing = docker("run", "--rm", "--network", "container:" + container, *ISOLATE,
                             "-e", "PKGPOD_TOKEN", cli, "--json", "repo", "list", token=token)
            self.assertEqual(json.loads(listing), [dict(json.loads(created), head=1)])
            content = docker("exec", "-e", "PKGPOD_TOKEN", container, ENTRY, "file", "download",
                             "persistent", "license", token=token)
            source, = options.candidate.glob("*-source.tar.gz")
            with tarfile.open(source, "r:gz") as tar:
                original = tar.extractfile(f"{source.name[:-7]}/LICENSE").read().decode().strip()
                self.assertEqual(content, original)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", type=Path, required=True)
    parser.add_argument("--images", type=Path, required=True)
    parser.add_argument("--arch", choices=["amd64", "arm64"], help="require this native architecture")
    parser.add_argument("--offline", action="store_true",
                        help="compare OCI payloads with the candidate and inventory without Docker")
    options = parser.parse_args()
    unittest.main(argv=[__file__], verbosity=2)
