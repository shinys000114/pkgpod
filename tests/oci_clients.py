#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Exercise hosted OCI with Docker and, optionally, a Linux Helm executable.

Preload the server image. The disposable server shares the local daemon's
network namespace to bind its loopback only. Docker and Helm push exclusively
to that ephemeral registry. No container receives the Docker socket.
"""
import argparse
from contextlib import contextmanager
from io import BytesIO
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import tarfile
import tempfile
import time
from urllib.parse import urlsplit


def docker(*args, data=None, check=True):
    result = subprocess.run(["docker", *args], input=data, capture_output=True, timeout=120)
    if check and result.returncode:
        raise RuntimeError((result.stdout + result.stderr).decode(errors="replace").strip())
    return result.stdout.decode().strip()


@contextmanager
def registry(binary, image, upstream=None):
    server = docker("run", "-d", "--pull=never", "--network=host", "-v", f"{binary}:/pkgpod:ro",
                    image, "/pkgpod", "serve", "--dev", "--data-dir", "/tmp/catalog",
                    "--listen", "127.0.0.1:0", *(["--allow-upstream", upstream] if upstream else []))
    try:
        for _ in range(100):
            url = docker("logs", server).splitlines()
            if url:
                break
            if docker("inspect", "-f", "{{.State.Running}}", server) != "true":
                raise RuntimeError("pkgpod exited before announcing its loopback address")
            time.sleep(0.1)
        if not url or not re.fullmatch(r"http://127\.0\.0\.1:[1-9][0-9]*", url[0]):
            raise RuntimeError("expected pkgpod on a loopback port")
        endpoint = urlsplit(url[0])
        docker("exec", server, "/pkgpod", "--server", endpoint.geturl(),
               "--json", "repo", "create", "images")
        yield server, endpoint.netloc
    except Exception:
        subprocess.run(["docker", "logs", server], timeout=10)
        raise
    finally:
        docker("rm", "-f", server)


def scratch(marker):
    buf = BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as archive:
        info = tarfile.TarInfo("marker")
        info.size = len(marker)
        archive.addfile(info, BytesIO(marker))
    return buf.getvalue()


def group(server, host):
    def cli(*args):
        return json.loads(docker("exec", server, "/pkgpod", "--server", "http://" + host,
                                 "--json", *args))
    version = cli("repo", "list")[0]["head"]
    cli("repo", "fork", "images", "--version", str(version), "--to", "copy")
    cli("group", "publish", "combined", "--format", "oci", "--host", host,
        "--member", f"images@{version}", "--member", "copy@1", "--expected-version", "0",
        "--public")


def docker_roundtrip(server, host, root, receiver, local, upstream):
    marker = secrets.token_hex(16).encode()
    repo = f"{host}/images/demo/app-{marker.decode()}"
    tag = repo + ":v1"
    image = docker("image", "import", "-", tag, data=scratch(marker))
    ref = tag
    try:
        docker("push", tag)
        digests = json.loads(docker("image", "inspect", "-f", "{{json .RepoDigests}}", tag))
        pinned, = [r for r in digests if r.startswith(repo + "@sha256:")]
        group(server, host)
        group_tag = tag.replace("/images/", "/combined/")
        def cli(*args):
            return json.loads(docker("exec", receiver, "/pkgpod", "--server", "http://" + local,
                                     "--json", *args))

        selector = tag.split("/images/", 1)[1]
        proxy = f"{local}/proxy/{selector}"
        mirror = f"{local}/mirror/{selector}"
        fork = f"{local}/local/{selector}"
        dynamic = f"{local}/dynamic/{selector}"
        cli("source", "create", "dynamic", "--format", "oci", "--host", local, "--mode", "proxy",
            "--url", upstream, "--pull-through", "--public")
        for requested in (tag, pinned, group_tag, dynamic, proxy, mirror, fork):
            if requested in (proxy, mirror):
                mode = requested.split("/")[1]
                cli("source", "create", mode, "--format", "oci", "--host", local, "--mode", mode,
                    "--url", upstream, "--image", selector, "--public")
            if requested == fork:
                cli("repo", "fork", "proxy", "--to", "local", "--version", "1")
            # Remove our only copy before pulling, to force a real download.
            docker("image", "rm", ref)
            ref = requested
            docker("pull", ref)
            if docker("image", "inspect", "-f", "{{.Id}}", ref) != image:
                raise RuntimeError("pulled image configuration differs from the imported image")
            # Read the layer back without ever executing the synthetic image.
            container = docker("create", "--network=none", "--pull=never", ref, "/unused")
            try:
                docker("cp", container + ":/marker", root / "received")
                if (root / "received").read_bytes() != marker:
                    raise RuntimeError("pulled layer differs from the imported layer")
            finally:
                docker("rm", container)
        print("Docker push, tag, digest, group, pull-through, proxy, mirror and fork pulls and layer comparison passed", pinned, flush=True)
    finally:
        docker("image", "rm", ref, check=False)


def helm_roundtrip(server, host, binary):
    docker("cp", binary, server + ":/helm")
    script = """
set -eu
/helm version --short
mkdir -p /tmp/sample /tmp/pulled
cd /tmp
printf 'apiVersion: v2\nname: sample\nversion: 0.1.0\n' > sample/Chart.yaml
/helm package sample
/helm push sample-0.1.0.tgz "oci://$1/images/charts" --plain-http
/helm pull "oci://$1/images/charts/sample" --version 0.1.0 --plain-http --destination pulled
sha256sum sample-0.1.0.tgz | (cd pulled && sha256sum -c -)
"""
    print(docker("exec", server, "sh", "-ec", script, "helm-client", host), flush=True)
    print("Helm package, push, pull and chart comparison passed", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", type=Path, required=True)
    parser.add_argument("--server-image", default="debian:trixie-slim")
    parser.add_argument("--helm", type=Path, help="optional Linux helm binary supporting --plain-http")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="pkgpod-oci-") as directory:
        root = Path(directory)
        os.environ["DOCKER_CONFIG"] = str(root)
        print("Docker", docker("version", "--format", "{{.Server.Version}}"), flush=True)
        with registry(args.bin.resolve(strict=True), args.server_image) as (server, host):
            upstream = f"http://{host}/v2/images/"
            with registry(args.bin.resolve(strict=True), args.server_image, upstream) as (receiver, local):
                docker_roundtrip(server, host, root, receiver, local, upstream)
            if args.helm:
                helm_roundtrip(server, host, args.helm.resolve(strict=True))
