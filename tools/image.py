#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Build deterministic scratch OCI archives from a verified static musl candidate.

Run tools/candidate.py --verify first. No daemon, registry or base image is used.
Each archive also supports docker image load and has no mutable Docker tag.
Use the config digest from IMAGES.json as the local image ID. Initialize the
server with init --admin NAME --password-stdin --data-dir /data, then run the
default command with the same volume. The server listens on loopback only.
These images include no system CA bundle. Supply trusted roots for external TLS.
"""

import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile

from candidate import compressed, digest, require
from linux_package import ARCHES, NAMES, stage, verify_candidate

OCI = "application/vnd.oci.image."
USER = 65532


def write_json(path, value):
    path.write_bytes(json.dumps(value, sort_keys=True, separators=(",", ":")).encode())


def archive(tree, output, epoch):
    with tarfile.open(output, "w", format=tarfile.USTAR_FORMAT) as tar:
        for path in sorted(tree.rglob("*")):
            entry = tarfile.TarInfo(path.relative_to(tree).as_posix())
            entry.mtime = epoch
            if path.is_dir():
                entry.type = tarfile.DIRTYPE
                entry.mode = 0o755
                if entry.name == "data":
                    entry.uid = entry.gid = USER
                    entry.mode = 0o700
                if entry.name == "tmp":
                    entry.mode = 0o1777
                tar.addfile(entry)
            else:
                entry.size = path.stat().st_size
                entry.mode = 0o755 if entry.name == "usr/bin/pkgpod" else 0o644
                with path.open("rb") as stream:
                    tar.addfile(entry, stream)


def blob(layout, path, media):
    sha = digest(path)
    size = path.stat().st_size
    path.rename(layout / "blobs/sha256" / sha)
    return {"mediaType": OCI + media, "digest": "sha256:" + sha, "size": size}


def blob_path(descriptor):
    return "blobs/" + descriptor["digest"].replace(":", "/")


def image(candidate, output, tmp, variant, source):
    commit, target, epoch, version, source_sha = source
    root = tmp / "root"
    layout = tmp / "layout"
    (layout / "blobs/sha256").mkdir(parents=True)
    stage(candidate, root, variant, commit, target, epoch, source_sha)
    server = variant == "server"
    if server:
        (root / "data").mkdir()
    (root / "tmp").mkdir()
    created = datetime.fromtimestamp(epoch, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    platform = {"architecture": ARCHES[target.split("-")[0]], "os": "linux"}
    labels = {
        "org.opencontainers.image.created": created,
        "org.opencontainers.image.title": NAMES[variant],
        "org.opencontainers.image.version": version.replace("~", "-"),
        "org.opencontainers.image.revision": commit,
        "org.opencontainers.image.licenses": "AGPL-3.0-only",
        "org.opencontainers.image.source": "https://github.com/shinys000114/pkgpod",
        "io.pkgpod.variant": variant,
        "io.pkgpod.target": target,
        "io.pkgpod.source.sha256": source_sha,
        "io.pkgpod.binary.sha256": digest(root / "usr/bin/pkgpod"),
    }
    raw = tmp / "layer.tar"
    archive(root, raw, epoch)
    diff_id = "sha256:" + digest(raw)
    layer = tmp / "layer.tar.gz"
    with raw.open("rb") as contents, compressed(layer) as stream:
        shutil.copyfileobj(contents, stream)
    layer_desc = blob(layout, layer, "layer.v1.tar+gzip")
    config = tmp / "config.json"
    write_json(config, {
        **platform, "created": created,
        "config": {
            "User": f"{USER}:{USER}", "WorkingDir": "/",
            "Env": ["PATH=/usr/bin", "TMPDIR=/tmp"],
            "Entrypoint": ["/usr/bin/pkgpod"],
            "Cmd": ["serve", "--listen", "127.0.0.1:9090", "--data-dir", "/data"] if server else ["--help"],
            "StopSignal": "SIGINT", "Labels": labels,
        },
        "rootfs": {"type": "layers", "diff_ids": [diff_id]},
        "history": [{"created": created, "created_by": "pkgpod static musl candidate"}],
    })
    config_desc = blob(layout, config, "config.v1+json")
    manifest = tmp / "manifest.json"
    write_json(manifest, {
        "schemaVersion": 2, "mediaType": OCI + "manifest.v1+json",
        "config": config_desc, "layers": [layer_desc], "annotations": labels,
    })
    manifest_desc = blob(layout, manifest, "manifest.v1+json")
    write_json(layout / "oci-layout", {"imageLayoutVersion": "1.0.0"})
    write_json(layout / "index.json", {
        "schemaVersion": 2, "mediaType": OCI + "index.v1+json",
        "manifests": [{**manifest_desc, "platform": platform}],
    })
    # Legacy Docker image stores use this additional manifest to load the
    # same OCI blobs. Leave the tag list empty to avoid replacing local tags.
    write_json(layout / "manifest.json", [{
        "Config": blob_path(config_desc), "RepoTags": [], "Layers": [blob_path(layer_desc)],
    }])
    path = output / f"pkgpod-{commit[:12]}-{variant}-{target}.oci.tar"
    archive(layout, path, epoch)
    return {
        "archive": path.name, "commit": commit, "target": target, "version": labels["org.opencontainers.image.version"],
        "index": "sha256:" + digest(layout / "index.json"), "manifest": manifest_desc["digest"],
        "config": config_desc["digest"], "layer": layer_desc["digest"], "diff_id": diff_id,
        "binary_sha256": labels["io.pkgpod.binary.sha256"],
    }


def build(args):
    output = args.output.absolute()
    require(not os.path.lexists(output), f"output already exists: {output}")
    candidate = args.candidate.resolve(strict=True)
    source = verify_candidate(candidate)
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="package-image-", dir=output.parent) as tmp:
        work = Path(tmp)
        staged = work / "images"
        staged.mkdir()
        images = {variant: image(candidate, staged, work / variant, variant, source)
                  for variant in NAMES}
        (staged / "IMAGES.json").write_bytes((json.dumps(images, sort_keys=True, indent=2) + "\n").encode())
        sums = [(p, digest(p)) for p in sorted(staged.iterdir())]
        output.mkdir()
        for path, _ in sums:
            os.link(path, output / path.name)
        with (output / "SHA256SUMS").open("xb") as stream:
            for path, sha in sums:
                stream.write(f"{sha}  {path.name}\n".encode())
    for variant, item in images.items():
        print(variant, item["manifest"], item["archive"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    try:
        build(parser.parse_args())
    except (OSError, ValueError, KeyError, tarfile.TarError, subprocess.SubprocessError) as error:
        sys.exit(f"image: {error}")
