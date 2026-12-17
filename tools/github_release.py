#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Mirror an exact, published GitHub Release into one version of pkgpod Files."""

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from tempfile import TemporaryDirectory
from urllib.parse import quote


def require(condition, message):
    if not condition:
        raise ValueError(message)


def identity(source, tag):
    require(re.fullmatch(r"[A-Za-z0-9_-]+/[A-Za-z0-9_.-]+", source) and
            source.split("/")[1] not in (".", ".."), "expected OWNER/REPO")
    require(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._+/-]{0,127}", tag) and
            all(part not in ("", ".", "..") for part in tag.split("/")), "invalid release tag")
    prefix = "github/" + source.lower() + "/" + quote(tag, safe="")
    require(len(prefix.rsplit("/", 1)[1]) <= 255, "encoded tag too long")
    return prefix


def digest(path):
    h = sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def encoded(manifest):
    return (json.dumps(manifest, sort_keys=True, separators=(",", ":")) + "\n").encode()


def validate(doc, prefix):
    require(doc["format"] == "pkgpod-github-release-v1" and
            identity(doc["source"], doc["tag"]) == prefix and
            re.fullmatch("[0-9a-f]{40}", doc["commit"]) and
            type(doc["release_id"]) is int and doc["release_id"] > 0 and
            type(doc["prerelease"]) is bool, "invalid release identity")
    assets = doc["assets"]
    require(isinstance(assets, list) and 1 <= len(assets) <= 999,
            "expected 1–999 assets and one manifest")
    names = set()
    ids = set()
    for a in assets:
        name = a["name"]
        require(isinstance(name, str) and name not in ("", ".", "..") and
                not re.search(r"[/\\=\x00-\x1f\x7f]", name) and len(name.encode()) <= 255 and
                name not in names, "invalid or duplicate release asset name")
        require(type(a["id"]) is int and a["id"] > 0 and a["id"] not in ids,
                "invalid or duplicate asset ID")
        require(type(a["size"]) is int and 0 <= a["size"] <= 10 << 30,
                "asset exceeds the 10 GiB Files limit")
        require(re.fullmatch("sha256:[a-f0-9]{64}", a["digest"] or ""),
                f"missing GitHub SHA-256 for {name!r}")
        names.add(name)
        ids.add(a["id"])


def github(route, output=None):
    # Only read GitHub. Keep the two programs' credentials separate.
    cmd = ["gh", "api", "--hostname", "github.com", "--method", "GET", route]
    if output is not None:
        cmd += ["--header", "Accept: application/octet-stream"]
    env = {k: v for k, v in os.environ.items() if not k.startswith("PKGPOD_")}
    result = subprocess.run(cmd, env=env, stdout=output or subprocess.PIPE, timeout=600, check=True)
    if output is None:
        return json.loads(result.stdout)


def describe(source, tag, read=github):
    root = "repos/" + source
    release = read(root + "/releases/tags/" + quote(tag, safe=""))
    require(release["tag_name"] == tag and release["draft"] is False, "expected a published release")
    commit = read(root + "/commits/" + quote("refs/tags/" + tag, safe=""))["sha"]
    assets = []
    for page in range(1, 11):
        rows = read(f"{root}/releases/{release['id']}/assets?per_page=100&page={page}")
        require(isinstance(rows, list) and len(rows) <= 100, "invalid asset page")
        for row in rows:
            require(row["state"] == "uploaded", "release contains an unfinished upload")
            assets.append({k: row.get(k) for k in ("id", "name", "size", "digest")})
        if len(rows) < 100:
            break
    doc = {"format": "pkgpod-github-release-v1", "source": source.lower(), "tag": tag,
           "release_id": release["id"], "commit": commit, "prerelease": release["prerelease"],
           "assets": sorted(assets, key=lambda a: a["name"])}
    validate(doc, identity(source, tag))
    return doc


def store(path, write, verify):
    # Interrupted writes never replace a completed file. Reuse only verified entries.
    if not os.path.lexists(path):
        with TemporaryDirectory(dir=path.parent) as tmp:
            stage = Path(tmp) / "download"
            write(stage)
            verify(stage)
            os.link(stage, path)
    require(path.is_file() and not path.is_symlink(), "expected regular file")
    verify(path)


def check_file(path, asset):
    require(path.stat().st_size == asset["size"] and "sha256:" + digest(path) == asset["digest"],
            f"asset mismatch for {asset['name']!r}")


def download(source, asset, path):
    with path.open("xb") as out:
        github(f"repos/{source}/releases/assets/{asset['id']}", out)


def cli(args, *command, missing=False):
    cmd = [args.cli, "--json"]
    if args.url:
        cmd += ["--server", args.url]
    env = {k: v for k, v in os.environ.items() if k not in ("GH_TOKEN", "GITHUB_TOKEN")}
    result = subprocess.run(cmd + list(command), capture_output=True, env=env, timeout=1800)
    if missing and result.returncode == 4:
        return None
    if result.returncode:
        sys.stderr.buffer.write(result.stderr)
        raise ValueError("pkgpod failed. Retry with the same tag and reviewed manifest")
    return json.loads(result.stdout)


def read_manifest(path, expected):
    require(path.is_file() and not path.is_symlink() and path.stat().st_size <= 4 << 20,
            "expected a regular release.json up to 4 MiB")
    require(digest(path) == expected, "release manifest changed or wrong SHA-256")


def materialize(args, prefix):
    folder = args.directory
    fetch = args.mode in ("fetch", "backup")
    restoring = args.mode == "restore"
    if fetch or restoring:
        folder.mkdir(parents=True, exist_ok=True)
    require(folder.is_dir() and not folder.is_symlink(), "expected a release directory")
    manifest = folder / "release.json"
    if fetch:
        remote = describe(args.source, args.tag)
        data = encoded(remote)
        expected = sha256(data).hexdigest()
        if args.digest:
            require(expected == args.digest, "GitHub differs from reviewed manifest")
        store(manifest, lambda p: p.write_bytes(data), lambda p: read_manifest(p, expected))
    elif restoring:
        store(manifest, lambda p: retrieve(args, prefix + "/release.json", args.version, p),
              lambda p: read_manifest(p, args.digest))
    else:
        read_manifest(manifest, args.digest)
    doc = json.loads(manifest.read_bytes())
    validate(doc, prefix)
    assets = folder / "assets"
    if fetch or restoring:
        assets.mkdir(exist_ok=True)
    require(assets.is_dir() and not assets.is_symlink(), "expected assets directory")
    for a in doc["assets"]:
        path = assets / a["name"]
        if fetch:
            store(path, lambda p: download(doc["source"], a, p), lambda p: check_file(p, a))
        elif restoring:
            store(path, lambda p: retrieve(args, prefix + "/assets/" + a["name"], args.version, p),
                  lambda p: check_file(p, a))
        else:
            require(path.is_file() and not path.is_symlink(), "missing release asset")
            check_file(path, a)
    if fetch:
        require(describe(args.source, args.tag) == doc, "release changed during download")
    return doc


def retrieve(args, path, version, dest):
    cli(args, "file", "download", args.repository, path, "--repo-version", str(version),
        "--output", str(dest))


def publish(args, prefix, doc, expected):
    repo = args.repository
    operation = "release-" + sha256(prefix.encode()).hexdigest()
    previous = cli(args, "operation", "show", repo, operation, missing=True)
    files = ["release.json"] + ["assets/" + a["name"] for a in doc["assets"]]
    if previous is None:
        base = str(args.expected_version)
        snapshot = cli(args, "file", "list", repo, "--repo-version", base)
        require(not any(f["path"].startswith(prefix + "/") for f in snapshot["files"]),
                "release path already occupied")
        print(f"Publishing {operation} at base {base}", file=sys.stderr)
        previous = cli(args, "file", "publish", repo, "--expected-version", base, "--request-id",
                       operation, *(f"--put={prefix}/{f}={args.directory / f}" for f in files))
    version = previous["version"]
    require(type(version) is int and version > 0, "invalid publication version")
    # After a lost acknowledgement only this verification needs to be retried.
    with TemporaryDirectory() as tmp:
        target = Path(tmp) / "result"
        retrieve(args, prefix + "/release.json", version, target)
        read_manifest(target, expected)
        for a in doc["assets"]:
            target.unlink()
            retrieve(args, prefix + "/assets/" + a["name"], version, target)
            check_file(target, a)
    return {"repository": repo, "version": version, "request-id": operation}


def publish_packages(args, prefix, doc):
    repo = args.repository
    start = "pool/main/" if args.format == "deb" else "Packages/"
    selected = {start + a["name"]: a for a in doc["assets"] if a["name"].endswith("." + args.format)}
    require(selected, f"no {args.format} release assets")
    operation = "release-" + sha256((prefix + ":" + args.format).encode()).hexdigest()
    previous = cli(args, "operation", "show", repo, operation, missing=True)
    if previous is None:
        base = str(args.expected_version)
        snapshot = cli(args, "file", "list", repo, "--repo-version", base)
        require(not any(f["path"] in selected for f in snapshot["files"]),
                "package path already occupied")
        require(all(f["path"].startswith("pool/" if args.format == "deb" else start)
                    and f["path"].endswith("." + args.format) for f in snapshot["files"]),
                "expected a dedicated package repository")
        puts = [f"--put={path}={args.directory / 'assets' / a['name']}" for path, a in selected.items()]
        previous = cli(args, "file", "publish", repo, "--expected-version", base,
                       "--request-id", operation, *puts)
    version = previous["version"]
    require(type(version) is int and version > 0, "invalid package version")
    # Every release adds only new package paths. Compare the complete delta
    # even on replay so a smaller selection cannot masquerade as success.
    def paths(v):
        snapshot = cli(args, "file", "list", repo, "--repo-version", str(v))
        return {f["path"] for f in snapshot["files"]}

    require(paths(version) - paths(version-1) == set(selected), "published package set differs")
    with TemporaryDirectory() as tmp:
        for path, asset in selected.items():
            local = Path(tmp) / asset["name"]
            retrieve(args, path, version, local)
            check_file(local, asset)
    return {"repository": repo, "version": version, "request-id": operation,
            "format": args.format, "file-count": len(selected), "paths": sorted(selected)}


def run(args):
    prefix = identity(args.source, args.tag)
    if args.format != "files":
        require(args.mode in ("backup", "import"), "package format requires backup or import")
    if args.mode in ("import", "verify", "restore"):
        require(args.digest, "provide --digest from the reviewed manifest receipt")
    if args.mode in ("import", "backup"):
        require(args.expected_version is not None and args.expected_version >= 0,
                "provide --expected-version")
    if args.mode in ("import", "backup", "restore"):
        require(args.repository and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}", args.repository),
                "provide --repository")
    if args.mode == "restore":
        require(args.version and args.version > 0, "provide --version")
    doc = materialize(args, prefix)
    expected = digest(args.directory / "release.json")
    receipt = {"source": doc["source"], "tag": doc["tag"], "commit": doc["commit"],
               "prefix": prefix, "manifest-sha256": expected, "file-count": len(doc["assets"]) + 1}
    if args.mode in ("backup", "import"):
        print(f"Verified local manifest {expected}", file=sys.stderr)
        if args.format == "files":
            receipt.update(publish(args, prefix, doc, expected))
        else:
            receipt.update(publish_packages(args, prefix, doc))
    if args.mode == "backup" and os.getenv("GITHUB_OUTPUT"):
        with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as out:
            for key in ("version", "request-id", "manifest-sha256", "file-count"):
                print(f"{key}={receipt[key]}", file=out)
        if os.getenv("GITHUB_STEP_SUMMARY"):
            with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as out:
                count = len(doc["assets"]) if args.format == "files" else receipt["file-count"]
                print(f"### pkgpod · {args.repository} v{receipt['version']}\n\n"
                      f"Verified {count} release assets at `{doc['commit']}`\n\n"
                      f"Manifest SHA-256 `{expected}`\n\nOperation `{receipt['request-id']}`", file=out)
    print(json.dumps(receipt, sort_keys=True))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=["fetch", "backup", "import", "verify", "restore"])
    parser.add_argument("--source", required=True, help="GitHub OWNER/REPO")
    parser.add_argument("--tag", required=True)
    parser.add_argument("--directory", type=Path, required=True, help="per-release transfer directory")
    parser.add_argument("--format", choices=["files", "deb", "rpm"], default="files",
                        help="target path layout for import or backup")
    parser.add_argument("--repository", help="existing pkgpod Files repository")
    parser.add_argument("--expected-version", type=int, help="reviewed destination base for publication")
    parser.add_argument("--version", type=int, help="exact pkgpod version to restore")
    parser.add_argument("--digest", help="trusted SHA-256 of release.json")
    parser.add_argument("--url", default="", help="pkgpod management URL or use PKGPOD_SERVER")
    parser.add_argument("--cli", default="pkgpod", help="installed pkgpod client")
    try:
        run(parser.parse_args())
    except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError) as exc:
        sys.exit(f"release: {exc}")
