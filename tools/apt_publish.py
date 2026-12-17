#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Promote the exact four tested Debian packages in one immutable repository version."""
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
from urllib.error import HTTPError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener


def channel(ref, version):
    if ref == "refs/heads/dev":
        return "dev"
    if ref == "refs/tags/v" + version and re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+(-rc[0-9]+)?", version):
        return "dev" if "-rc" in version else "main"
    raise ValueError("Publish only verified dev pushes and matching stable or RC tags")


def packages(root, ref, version, sha):
    if not re.fullmatch(r"[a-f0-9]{40}", sha) or not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+(-[a-zA-Z0-9.]+)?", version):
        raise ValueError("Invalid build identity")
    suite = channel(ref, version)
    label = version if ref.startswith("refs/tags/") else version + "+git." + sha[:12]
    native = version.replace("-", "~").removesuffix(".dev") + ("~dev" if version.endswith(".dev") else "")
    expected = re.escape(native) + r"-1\.[0-9]+\.git" + sha[:12]
    result = {}
    versions = set()
    for arch in ("amd64", "arm64"):
        folder = root / arch
        sums = {line[66:]: line[:64] for line in (folder / "SHA256SUMS").read_text().splitlines()}
        for variant, package in (("server", "pkgpod"), ("cli", "pkgpod-cli")):
            file = folder / f"pkgpod-{label}-{variant}-linux-{arch}.deb"
            data = file.read_bytes()
            if hashlib.sha256(data).hexdigest() != sums[file.name]:
                raise ValueError("Debian artifact checksum mismatch")
            fields = subprocess.check_output(["dpkg-deb", "-f", file, "Package", "Version", "Architecture"],
                                             text=True, timeout=30)
            meta = dict(line.split(": ", 1) for line in fields.splitlines())
            build = meta["Version"]
            if (meta["Package"] != package or meta["Architecture"] != arch or
                    not re.fullmatch(expected, build)):
                raise ValueError("Unexpected Debian package, version, commit or architecture")
            versions.add(build)
            result[f"pool/main/{suite}/{package}_{build}_{arch}.deb"] = data
    if len(versions) != 1:
        raise ValueError("All packages must come from the same build")
    return result


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args):
        raise ValueError("Use the canonical management URL without redirects")


def client(server, token):
    http = build_opener(NoRedirect)

    def send(method, path, payload=None):
        binary = isinstance(payload, bytes)
        body = payload if binary or payload is None else json.dumps(payload).encode()
        request = Request(server + "/api/v1/" + path, data=body, method=method, headers={
            "User-Agent": "pkgpod-apt-publisher/1",
            "Authorization": "Bearer " + token,
            "Content-Type": "application/octet-stream" if binary else "application/json",
        })
        try:
            with http.open(request, timeout=300) as response:
                return json.load(response)
        except HTTPError as error:
            raise RuntimeError(f"pkgpod returned HTTP {error.code} during {method}. Check the token, HEAD and published version.") from None
    return send


def publish(send, repo, files, request_id):
    if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._-]*", repo) or not files:
        raise ValueError("Expected a repository name and a nonempty package set")
    route = "repos/" + repo

    def refresh(version):
        reply = send("POST", route + "/distribution/refresh", {"version": version})
        if reply["version"] != version:
            raise ValueError("Unexpected public version")
        return version

    snapshot = send("GET", route + "/files")
    base = snapshot["version"]
    current = {item["path"]: item["sha256"] for item in snapshot["files"]}
    entries = [{"path": path, "sha256": hashlib.sha256(data).hexdigest(), "size": len(data)}
               for path, data in files.items()]
    # Finish an interrupted promotion before staging another build. A pending
    # change from a different credential requires that publisher to recover.
    refresh(base)
    if all(current.get(e["path"]) == e["sha256"] for e in entries):
        return base
    if current.keys() & files.keys():
        raise ValueError("Partial or conflicting package set. Inspect the repository before retrying.")
    for entry in entries:
        blob = send("PUT", "blobs?repo=" + repo, files[entry["path"]])
        if any(blob[field] != entry[field] for field in ("sha256", "size")):
            raise ValueError("Staged package does not match the build")
    result = send("POST", route + "/publish", {
        "base": base, "request_id": request_id, "put": entries, "delete": [],
    })
    return refresh(result["version"])


def main():
    env = os.environ
    token = os.environ.pop("PKGPOD_APT_TOKEN", "")
    server = env["PKGPOD_APT_SERVER"].rstrip("/")
    address = urlsplit(server)
    if not token or address.scheme != "https" or not address.hostname or address.username is not None or address.query or address.fragment:
        raise ValueError("Set the environment token and canonical HTTPS management URL")
    ref, version, sha = env["GITHUB_REF"], env["VERSION"], env["SHA"]
    suite = channel(ref, version)
    if env["GITHUB_EVENT_NAME"] != "push" or suite != env["SUITE"]:
        raise ValueError("Unexpected event or publication environment")
    files = packages(Path(env["RUNNER_TEMP"]) / "apt", ref, version, sha)
    number = publish(client(server, token), env["PKGPOD_APT_REPO"], files, f"apt-{suite}-{sha}")
    print(f"Published {len(files)} packages to {suite} at version {number}")


if __name__ == "__main__":
    main()
