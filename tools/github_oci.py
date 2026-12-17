#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Archive an immutable GHCR image and all referenced platforms in pkgpod OCI.

ORAS handles the source registry. Verify the entire OCI layout before writing
to pkgpod. Publish the original root digest last, without moving any tag.
"""

import argparse
from hashlib import sha256
from http.client import HTTPConnection, HTTPException, HTTPSConnection
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from tempfile import TemporaryDirectory
from urllib.parse import urlsplit


OCI = "application/vnd.oci.image."
INDEX = OCI + "index.v1+json"
TYPES = {INDEX, OCI + "manifest.v1+json", "application/vnd.docker.distribution.manifest.v2+json",
         "application/vnd.docker.distribution.manifest.list.v2+json"}
MAX_MANIFEST = 4 << 20
MAX_LAYER = 4 << 30


def require(value, reason):
    if not value:
        raise ValueError(reason)


def reference(value):
    require(re.fullmatch("sha256:[0-9a-f]{64}", value), "expected an exact sha256 digest")
    return value.split(":")[1]


def image_name(value):
    part = r"[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*"
    require(len(value) <= 255 and re.fullmatch(part + "(?:/" + part + ")+", value),
            "expected lowercase repository/image without tag")
    return value


def hash_file(path):
    require(path.is_file() and not path.is_symlink(), "missing OCI object")
    digest = sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1 << 20), b""):
            digest.update(block)
    return "sha256:" + digest.hexdigest()


class Registry:
    def __init__(self, url, target):
        address = urlsplit(url)
        require(address.scheme in ("https", "http") and address.hostname and not address.username
                and not address.password and not address.query and not address.fragment,
                "expected pkgpod registry URL")
        self.address = address
        self.base = address.path.rstrip("/") + "/v2/" + image_name(target)
        self.headers = {"Accept": ", ".join(sorted(TYPES)) + ", */*"}
        if os.getenv("PKGPOD_TOKEN"):
            self.headers["Authorization"] = "Bearer " + os.environ["PKGPOD_TOKEN"]

    def transfer(self, method, kind, digest, path=None, media=None, size=None):
        endpoint = self.base + "/" + kind + "/" + digest
        if method == "POST":
            endpoint = self.base + "/blobs/uploads/?digest=" + digest
        connection = HTTPSConnection if self.address.scheme == "https" else HTTPConnection
        client = connection(self.address.hostname, self.address.port, timeout=600)
        try:
            writing = method in ("PUT", "POST")
            if writing:
                headers = {**self.headers, "Content-Type": media, "Content-Length": str(size)}
                with path.open("rb") as stream:
                    client.request(method, endpoint, stream, headers)
            else:
                client.request(method, endpoint, headers=self.headers)
            response = client.getresponse()
            if method == "HEAD" and response.status == 404:
                return False
            require(response.status == (201 if writing else 200), f"{method} {kind} HTTP {response.status}")
            require(response.getheader("Docker-Content-Digest") == digest, "registry digest mismatch")
            if method == "GET":
                limit = size if size is not None else MAX_MANIFEST
                actual = sha256()
                count = 0
                output = path.open("xb") if path else None
                try:
                    for chunk in iter(lambda: response.read(1 << 20), b""):
                        count += len(chunk)
                        require(count <= limit, "oversize registry response")
                        actual.update(chunk)
                        if output:
                            output.write(chunk)
                finally:
                    if output:
                        output.close()
                require("sha256:" + actual.hexdigest() == digest and size in (None, count),
                        "registry readback mismatch")
            return True
        finally:
            client.close()

    def publish(self, objects):
        for (kind, digest), (path, size, media) in objects.items():
            if not self.transfer("HEAD", kind, digest):
                method = "PUT" if kind == "manifests" else "POST"
                self.transfer(method, kind, digest, path, media, size)
            self.transfer("GET", kind, digest, size=size)


def walk(folder, root, restore=None):
    """Return all verified objects in publication order, deduplicating shared layers."""
    objects = {}
    platforms = []
    blobs = folder / "blobs" / "sha256"
    index = folder / "index.json"
    if restore:
        blobs.mkdir(parents=True)
    require(not blobs.is_symlink() and not blobs.parent.is_symlink(), "expected OCI layout directory")

    def visit(kind, descriptor, depth=0):
        require(depth <= 16 and len(objects) < 10000, "OCI graph limit exceeded")
        digest = descriptor["digest"]
        path = blobs / reference(digest)
        size = descriptor.get("size")
        limit = MAX_MANIFEST if kind == "manifests" else MAX_LAYER
        require(depth == 0 or (type(size) is int and 0 <= size <= limit),
                "invalid OCI descriptor size")
        previous = objects.get((kind, digest))
        if previous:
            require(previous[1] == size and (kind == "blobs" or previous[2] == descriptor["mediaType"]),
                    "conflicting descriptors")
            return
        if restore:
            restore.transfer("GET", kind, digest, path=path, size=size)
        elif depth == 0 and not path.exists() and index.stat().st_size <= MAX_MANIFEST:
            # A standalone OCI layout may use index.json itself as the reviewed root.
            path = index
        actual = path.stat().st_size
        require(actual <= limit and size in (None, actual) and hash_file(path) == digest,
                f"OCI object mismatch for {digest}")
        media = "application/octet-stream"
        if kind == "manifests":
            doc = json.loads(path.read_bytes())
            media = doc.get("mediaType", descriptor.get("mediaType"))
            require(media in TYPES and doc["schemaVersion"] == 2 and
                    descriptor.get("mediaType", media) == media, "unsupported OCI manifest")
            if media in (INDEX, "application/vnd.docker.distribution.manifest.list.v2+json"):
                require(doc["manifests"], "empty OCI index")
                for child in doc["manifests"]:
                    if child.get("platform"):
                        platform = child["platform"]
                        platforms.append({"os": platform["os"], "architecture": platform["architecture"],
                                          "digest": child["digest"]})
                    visit("manifests", child, depth+1)
            else:
                for blob in [doc["config"], *doc["layers"]]:
                    visit("blobs", blob, depth+1)
        objects[kind, digest] = (path, actual, media)

    visit("manifests", {"digest": root})
    if restore:
        _, size, media = objects["manifests", root]
        (folder / "oci-layout").write_text('{"imageLayoutVersion":"1.0.0"}')
        index.write_text(json.dumps({"schemaVersion": 2, "mediaType": INDEX, "manifests": [
            {"digest": root, "size": size, "mediaType": media,
             "annotations": {"org.opencontainers.image.ref.name": "release"}}
        ]}))
    return objects, platforms


def run(args):
    folder = args.directory.absolute()
    reference(args.digest)
    client = None
    if args.mode in ("import", "backup", "restore"):
        require(args.target and args.url, "specify --target and --url or PKGPOD_SERVER")
        client = Registry(args.url, args.target)
    if args.mode in ("fetch", "backup"):
        require(args.source and args.source.startswith("ghcr.io/"), "specify --source ghcr.io/owner/image")
        image_name(args.source[8:])
    if args.mode in ("fetch", "backup", "restore") and not os.path.lexists(folder):
        folder.parent.mkdir(parents=True, exist_ok=True)
        with TemporaryDirectory(dir=folder.parent) as tmp:
            stage = Path(tmp) / "layout"
            if args.mode == "restore":
                walk(stage, args.digest, client)
            else:
                env = {k: v for k, v in os.environ.items() if not k.startswith("PKGPOD_")}
                subprocess.run(["oras", "cp", "--to-oci-layout", args.source + "@" + args.digest,
                                str(stage) + ":release"], env=env, stdout=sys.stderr, check=True,
                               timeout=1800)
                walk(stage, args.digest)
            stage.rename(folder)
    elif args.mode == "restore":
        raise ValueError("restore requires a new directory")
    require(folder.is_dir() and not folder.is_symlink(), "expected OCI image layout")
    objects, platforms = walk(folder, args.digest)
    if args.mode in ("import", "backup"):
        client.publish(objects)
    receipt = {"digest": args.digest, "platforms": platforms, "objects": len(objects),
               "bytes": sum(o[1] for o in objects.values())}
    if client:
        receipt["image"] = args.target + "@" + args.digest
    if args.mode == "backup" and os.getenv("GITHUB_OUTPUT"):
        with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as out:
            print("image-digest=" + args.digest, file=out)
        if os.getenv("GITHUB_STEP_SUMMARY"):
            with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as out:
                print(f"### pkgpod OCI · {len(objects)} verified objects\n\n`{args.digest}`", file=out)
    print(json.dumps(receipt, sort_keys=True))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("fetch", "verify", "import", "backup", "restore"))
    parser.add_argument("--source", help="ghcr.io/owner/image, ORAS must have read access")
    parser.add_argument("--digest", required=True, help="reviewed sha256:... root digest")
    parser.add_argument("--directory", type=Path, required=True, help="per-digest OCI image layout")
    parser.add_argument("--target", help="pkgpod repository/image, no tag")
    parser.add_argument("--url", default=os.getenv("PKGPOD_SERVER"), help="pkgpod registry URL")
    try:
        run(parser.parse_args())
    except (OSError, ValueError, TypeError, KeyError, HTTPException, subprocess.SubprocessError) as exc:
        sys.exit(f"image transfer: {exc}")
