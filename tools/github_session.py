#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Stage parallel GitHub jobs and commit one Files version with CI-reported provenance."""

from hashlib import sha256
from http.client import HTTPConnection, HTTPException, HTTPSConnection
import json
import os
from pathlib import Path
import re
import sys
from urllib.parse import urlencode, urlsplit


def require(value, message):
    if not value:
        raise ValueError(message)


def unique(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "duplicate JSON field or part")
        result[key] = value
    return result


def parse(data):
    return json.loads(data, object_pairs_hook=unique)


def encode(value):
    data = json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":")).encode()
    require(len(data) <= 96 << 10, "job metadata exceeds 96 KiB")
    return data


def output(**items):
    with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as stream:
        for key, value in items.items():
            if isinstance(value, dict):
                value = encode(value).decode()
            print(key.replace("_", "-") + "=" + str(value), file=stream)


class API:
    def __init__(self):
        self.repo = os.environ["PUBLISH_REPOSITORY"]
        require(re.fullmatch("[A-Za-z0-9][A-Za-z0-9_.-]{0,63}", self.repo), "invalid repository")
        self.url = os.getenv("PUBLISH_URL") or os.getenv("PKGPOD_SERVER", "")
        address = urlsplit(self.url)
        require(address.scheme in ("https", "http") and address.hostname and not address.username
                and not address.password and not address.query and not address.fragment,
                "provide pkgpod management URL")
        self.address = address
        self.root = address.path.rstrip("/") + "/api/v1"
        self.repo_path = self.root + "/repos/" + self.repo

    def request(self, path, data=None, *, size=None, missing=False):
        conn = HTTPSConnection if self.address.scheme == "https" else HTTPConnection
        client = conn(self.address.hostname, self.address.port, timeout=600)
        headers = {}
        if os.getenv("PKGPOD_TOKEN"):
            headers["Authorization"] = "Bearer " + os.environ["PKGPOD_TOKEN"]
        method = "GET"
        if size is not None:
            method = "PUT"
            headers.update({"Content-Type": "application/octet-stream", "Content-Length": str(size)})
        elif data is not None:
            method = "POST"
            headers["Content-Type"] = "application/json"
        try:
            client.request(method, path, data, headers)
            res = client.getresponse()
            if res.status == 404 and missing:
                return None
            if res.status not in (200, 201):
                raise ValueError(f"pkgpod HTTP {res.status}: {parse(res.read(16384)).get('code')}")
            return parse(res.read())
        finally:
            client.close()

    def stage(self, path, stream, size):
        blob = self.request(self.root + "/blobs?repo=" + self.repo, stream, size=size)
        require(blob["size"] == size and re.fullmatch("[a-f0-9]{64}", blob["sha256"]),
                "unexpected upload receipt")
        return {"path": path, "sha256": blob["sha256"], "size": size}

    def job(self, key):
        return self.request(self.repo_path + "/jobs/" + key, missing=True)


def source():
    info = {key.lower(): os.environ["GITHUB_" + key] for key in
            ("REPOSITORY", "RUN_ID", "SHA", "WORKFLOW", "REF", "EVENT_NAME")}
    require(re.fullmatch(r"[A-Za-z0-9_-]+/[A-Za-z0-9_.-]+", info["repository"])
            and re.fullmatch("[0-9]+", info["run_id"])
            and re.fullmatch("[a-f0-9]{40}", info["sha"]), "invalid GitHub build identity")
    return info


def metadata_path(key):
    return ".pkgpod/builds/" + key + ".json"


def operation(plan):
    # One run may have many attempts. A changed target base or file list
    # must never silently produce a second version for this publication.
    identity = [plan["source"]["repository"], plan["source"]["run_id"], plan["repository"]]
    return "ghb-" + sha256(encode(identity)).hexdigest()


def validate(plan, api, current=True):
    require(plan["format"] == "pkgpod-github-plan-v1" and plan["repository"] == api.repo
            and type(plan["base"]) is int and 0 <= plan["base"] < (1 << 63), "invalid plan")
    if current:
        require(plan["source"] == source() and plan["server"] == sha256(api.url.encode()).hexdigest(),
                "wrong workflow run, commit or server")
    parts = plan["parts"]
    require(isinstance(parts, dict) and 1 <= len(parts) <= 64, "expected 1–64 required parts")
    paths = set()
    for part, spec in parts.items():
        require(re.fullmatch("[A-Za-z0-9_-]{1,64}", part) and isinstance(spec, dict)
                and spec.keys() <= {"required", "optional"} and spec.get("required"),
                "each part needs required paths")
        for group in spec.values():
            require(isinstance(group, list), "expected a list of exact paths")
            for path in group:
                require(isinstance(path, str) and path and len(path.encode()) <= 4096
                        and not re.search(r"[\\*?\[\]\x00-\x1f\x7f]", path)
                        and all(item not in ("", ".", "..") and len(item.encode()) <= 255
                                for item in path.split("/"))
                        and not path.startswith(".pkgpod/"), "expected an exact relative file path")
                paths.add(path)
    require(len(paths) <= 999, "at most 999 files plus provenance")
    return sha256(encode(plan)).hexdigest()


def prepare(api):
    plan = {"format": "pkgpod-github-plan-v1", "source": source(), "repository": api.repo,
            "server": sha256(api.url.encode()).hexdigest(), "base": int(os.environ["PUBLISH_EXPECTED_VERSION"]),
            "parts": parse(os.environ["BUILD_PARTS"])}
    digest = validate(plan, api)
    key = operation(plan)
    if not api.job(key):
        access = api.request(api.repo_path + "/access")
        require(access["publish"], "repository publication is unavailable")
        head = api.request(api.repo_path + "/files")["version"]
        require(head == plan["base"], "review a new base before staging")
    output(plan=plan, plan_sha256=digest, request_id=key)


def stage(api, plan, digest):
    part = os.environ["BUILD_PART"]
    require(part in plan["parts"], "part is absent from the reviewed plan")
    spec = plan["parts"][part]
    selected = []
    skipped = []
    for path in sorted(set(spec["required"] + spec.get("optional", []))):
        local = Path(path)
        require(not any(p.is_symlink() for p in [local, *local.parents]), "unexpected symbolic link")
        if not local.exists() and path not in spec["required"]:
            skipped.append(path)
            continue
        require(local.is_file() and local.stat().st_size <= 10 << 30, f"missing or oversize file {path!r}")
        selected.append(path)
    files = []
    for path in selected:
        with open(path, "rb") as stream:
            files.append(api.stage(path, stream, os.fstat(stream.fileno()).st_size))
    receipt = {"part": part, "plan": digest, "files": files, "skipped": skipped,
               "job": os.environ["GITHUB_JOB"], "attempt": int(os.environ["GITHUB_RUN_ATTEMPT"]),
               "os": os.getenv("RUNNER_OS", ""), "arch": os.getenv("RUNNER_ARCH", "")}
    output(receipt=receipt, file_count=len(files), request_id=operation(plan))
    print(f"Staged {part} with {len(files)} files and {len(skipped)} optional omissions")


def combine(plan, digest, receipts):
    files = {}
    pending = set(plan["parts"])
    for receipt in receipts:
        part = receipt["part"]
        require(part in pending and receipt["plan"] == digest, "duplicate, unexpected or stale part")
        pending.remove(part)
        spec = plan["parts"][part]
        allowed = set(spec["required"] + spec.get("optional", []))
        seen = set()
        for entry in receipt["files"]:
            path = entry["path"]
            require(path in allowed and path not in seen and re.fullmatch("[a-f0-9]{64}", entry["sha256"])
                    and type(entry["size"]) is int and 0 <= entry["size"] <= 10 << 30,
                    "unexpected artifact in part")
            seen.add(path)
            require(files.setdefault(path, entry) == entry, "conflicting bytes at the same path")
        require(set(spec["required"]) <= seen and sorted(allowed-seen) == receipt["skipped"],
                "incomplete part or missing required artifact")
    require(not pending, "missing required parts: " + ", ".join(sorted(pending)))
    return files


def inspect_build(api, key, job, expected=None):
    require(job and job["request_id"] == key, "publication has not completed")
    version = job["version"]
    path = metadata_path(key)
    meta = api.request(api.repo_path + "/download?" + urlencode({"path": path, "version": version}))
    plan = meta["plan"]
    require(meta["format"] == "pkgpod-github-build-v1" and operation(plan) == key
            and version == plan["base"] + 1, "wrong build provenance")
    files = combine(plan, validate(plan, api, current=False), meta["receipts"])
    if expected:
        require(expected == (plan, files), "request ID already identifies different build inputs")
    digest = sha256(encode(meta)).hexdigest()
    snapshot = api.request(api.repo_path + "/files?version=" + str(version))
    recorded = {item["path"]: item for item in snapshot["files"]}
    require(snapshot["version"] == version and recorded[path]["sha256"] == digest
            and all(recorded.get(name) == entry for name, entry in files.items()),
            "provenance does not match the pinned snapshot")
    return meta, files, digest


def verify(api, key, job, expected=None):
    meta, files, digest = inspect_build(api, key, job, expected)
    version, path = job["version"], metadata_path(key)
    output(version=version, file_count=len(files), request_id=key, manifest_sha256=digest, provenance=path)
    print(f"Verified {len(files)} files in {api.repo} v{version} · {key}")
    if os.getenv("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as out:
            print(f"### pkgpod · {api.repo} v{version}\n\n{len(files)} files · `{key}`\n\n"
                  f"CI-reported provenance SHA-256 `{digest}`", file=out)
            for item in meta["receipts"]:
                print(f"- `{item['part']}` · {len(item['files'])} files · "
                      f"{len(item['skipped'])} optional omissions", file=out)


def finalize(api, plan, digest):
    receipts = [parse(row) for row in os.environ["BUILD_RECEIPTS"].splitlines() if row.strip()]
    files = combine(plan, digest, receipts)
    key = operation(plan)
    job = api.job(key)
    if not job:
        metadata = {"format": "pkgpod-github-build-v1", "plan": plan,
                    "receipts": sorted(receipts, key=lambda r: r["part"])}
        data = encode(metadata)
        record = api.stage(metadata_path(key), data, len(data))
        publication = {"base": plan["base"], "request_id": key, "delete": [],
                       "put": [files[path] for path in sorted(files)] + [record]}
        print(f"Finalizing {key}. If interrupted, inspect this request ID.", flush=True)
        job = api.request(api.repo_path + "/publish", encode(publication))
    verify(api, key, job, (plan, files))


def run():
    mode = os.environ["PUBLISH_MODE"]
    api = API()
    if mode == "prepare":
        prepare(api)
    elif mode == "inspect":
        key = os.environ["PUBLISH_REQUEST_ID"]
        require(re.fullmatch("ghb-[a-f0-9]{64}", key), "expected a build request ID")
        verify(api, key, api.job(key))
    else:
        plan = parse(os.environ["BUILD_PLAN"])
        digest = validate(plan, api)
        if mode == "stage":
            os.chdir(os.environ["GITHUB_WORKSPACE"])
            stage(api, plan, digest)
        elif mode == "finalize":
            finalize(api, plan, digest)
        else:
            raise ValueError("unknown session mode")


if __name__ == "__main__":
    try:
        run()
    except (OSError, ValueError, TypeError, KeyError, HTTPException) as error:
        sys.exit(f"build: {error}")
