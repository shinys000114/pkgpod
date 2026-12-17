#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Select the tested revision and assemble the Linux downloads for GitHub Actions."""
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile
import tomllib


def git(*args):
    return subprocess.check_output(["git", *args], text=True).strip()


def plan(event, ref, arch="", revision=""):
    tag = ref.startswith("refs/tags/")
    branch = ref.removeprefix("refs/heads/")
    if event == "pull_request":
        return "none", 7, ""
    if event == "workflow_dispatch":
        if arch not in ("both", "amd64", "arm64"):
            raise ValueError("Unknown architecture")
        if revision and not re.fullmatch("[0-9a-f]{40}", revision):
            raise ValueError("Use a full commit SHA")
        return arch, 14, revision
    if event != "push":
        raise ValueError("Unsupported build event")
    if tag or branch == "master":
        return "both", 30, ""
    if branch == "dev":
        return "both", 14, ""
    match = re.fullmatch(r"build/(amd64|arm64|both)/(.+)", branch)
    if match:
        return match[1], 14, ""
    return "amd64", 7, ""


def select():
    env = os.environ
    event, ref = env["GITHUB_EVENT_NAME"], env["GITHUB_REF"]
    arch, days, requested = plan(event, ref, env["BUILD_ARCH"], env["BUILD_REVISION"])
    if requested:
        git("merge-base", "--is-ancestor", requested, "HEAD")
    sha = git("rev-parse", "--verify", (requested or "HEAD") + "^{commit}")
    version = tomllib.loads(git("show", sha + ":Cargo.toml"))["workspace"]["package"]["version"]
    if not re.fullmatch(r"\d+\.\d+\.\d+(?:-[A-Za-z0-9.]+)?", version):
        raise ValueError("Unexpected Cargo version")
    release = event == "push" and ref.startswith("refs/tags/")
    if release:
        if not re.fullmatch(r"\d+\.\d+\.\d+(?:-rc\d+)?", version) or ref != f"refs/tags/v{version}":
            raise ValueError("The release tag must match a stable or RC workspace version")
        git("merge-base", "--is-ancestor", sha, "refs/remotes/origin/master")
    with open(env["GITHUB_OUTPUT"], "a") as out:
        print(f"sha={sha}\narch={arch}\ndays={days}\nversion={version}\nrelease={str(release).lower()}", file=out)


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def assemble(root, arch, version, commit, release):
    # Preserve the source archive and the original internal archive member names.
    output = root / "downloads"
    output.mkdir()
    revision = commit[:12]
    label = version if release else f"{version}+git.{revision}"
    target = {"amd64": "x86_64", "arm64": "aarch64"}[arch] + "-unknown-linux-musl"
    candidate = root / "candidate"
    source = candidate / f"pkgpod-{revision}-source.tar.gz"
    shutil.copyfile(source, output / source.name)
    for variant, package in (("server", "pkgpod"), ("cli", "pkgpod-cli")):
        stem = f"pkgpod-{revision}-{variant}-{target}"
        name = f"pkgpod-{label}-{variant}-linux-{arch}"
        archive = candidate / (stem + ".tar.gz")
        shutil.copyfile(archive, output / (name + ".tar.gz"))
        with tarfile.open(archive, "r:gz") as tar:
            build = json.load(tar.extractfile(stem + "/BUILD.json"))
            if (build["commit"], build["variant"], build["target"]) != (commit, variant, target):
                raise ValueError("Wrong archive identity")
            (output / (name + ".spdx.json")).write_bytes(tar.extractfile(stem + "/SPDX.json").read())
        shutil.copyfile(root / "images" / (stem + ".oci.tar"), output / (name + ".oci.tar"))
        for ext, sep in (("deb", "_"), ("rpm", "-")):
            pattern = package + sep + "[0-9]*." + ext
            native, = (root / "native").glob(pattern)
            shutil.copyfile(native, output / (name + "." + ext))
    for original, suffix in (("tested.json", "build.json"), ("installed.csv", "installed.csv")):
        shutil.copyfile(root / original, output / f"pkgpod-{label}-linux-{arch}.{suffix}")
    write_checksums(output)


def write_checksums(output):
    with (output / "SHA256SUMS").open("x") as out:
        for item in sorted(output.iterdir()):
            if item.name != "SHA256SUMS":
                print(f"{digest(item)}  {item.name}", file=out)


if __name__ == "__main__":
    if sys.argv[1:] == ["select"]:
        select()
    elif sys.argv[1:] == ["assemble"]:
        assemble(Path(os.environ["RUNNER_TEMP"]), os.environ["ARCH"], os.environ["VERSION"],
                 git("rev-parse", "HEAD"), os.environ["RELEASE"] == "true")
    else:
        sys.exit("Expected select or assemble")
