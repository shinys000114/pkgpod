# SPDX-License-Identifier: AGPL-3.0-only
"""Preflight artifact globs and send one sorted, replayable pkgpod publication."""
from fnmatch import fnmatchcase
from hashlib import sha256
from html import escape
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
from urllib.parse import urlencode


def matches(pattern):
    """Match path components without following links or expanding shell syntax."""
    path = Path(pattern)
    if path.is_absolute() or ".." in path.parts or "\\" in pattern:
        raise ValueError(f"Expected a workspace-relative pattern: {pattern!r}")
    if not path.parts or pattern.endswith("/"):
        raise ValueError(f"Expected a file pattern: {pattern!r}")
    pending = [(Path("."), path.parts)]
    visited = set()
    while pending:
        directory, parts = pending.pop()
        if (directory, parts) in visited:
            continue
        visited.add((directory, parts))
        head, *rest = parts
        if head == "**" and rest:
            pending.append((directory, tuple(rest)))
        for item in directory.iterdir():
            if item.name.startswith(".") and not head.startswith("."):
                continue
            if not fnmatchcase(item.name, head) or item.is_symlink():
                continue
            if item.is_dir():
                if head == "**":
                    pending.append((item, parts))
                elif rest:
                    pending.append((item, tuple(rest)))
            elif not rest and item.is_file():
                yield item.as_posix()


def collect():
    selected = set()
    missing = []
    skipped = []
    for field, unmatched in (("PUBLISH_REQUIRED", missing), ("PUBLISH_OPTIONAL", skipped)):
        patterns = [p for p in os.environ.get(field, "").splitlines() if p.strip()]
        if field == "PUBLISH_REQUIRED" and not patterns:
            raise ValueError("required-files must contain at least one pattern")
        for pattern in patterns:
            count = 0
            for filename in matches(pattern):
                if "=" in filename:
                    raise ValueError(f"CLI destinations cannot contain '=': {filename!r}")
                selected.add(filename)
                if len(selected) > 1000:
                    raise ValueError("A publication accepts at most 1000 files")
                count += 1
            if not count:
                unmatched.append(pattern)
            print(f"Matched {count} files for {pattern!r}")
    if missing:
        raise ValueError("Missing required files for " + ", ".join(map(repr, missing)))
    return sorted(selected), skipped


def request_id():
    explicit = os.environ.get("PUBLISH_REQUEST_ID", "")
    if explicit:
        if not re.fullmatch(r"[a-zA-Z0-9_-]{1,80}", explicit):
            raise ValueError("Invalid request-id. Use 1–80 letters, digits, '-' or '_'.")
        return explicit
    # GitHub keeps the run ID on re-run, but increments the attempt number.
    identity = [os.environ.get(key, "") for key in ("GITHUB_REPOSITORY", "GITHUB_RUN_ID",
                                                    "GITHUB_JOB", "PUBLISH_REPOSITORY")]
    if not all(identity):
        raise ValueError("Set request-id when running outside GitHub Actions")
    return "gha-" + sha256("\0".join(identity).encode()).hexdigest()


def publish(repository, base, operation, paths):
    cli = os.environ.get("PUBLISH_CLI")
    if cli and not Path(cli).is_absolute():
        raise ValueError("cli must be an absolute path")
    cli = cli or shutil.which("pkgpod")
    if not cli:
        raise ValueError("Install pkgpod on PATH or supply its absolute path in cli")
    installed = subprocess.check_output([cli, "--version"], text=True).strip()
    if not re.fullmatch(r"pkgpod [A-Za-z0-9.+_-]+", installed):
        raise ValueError("Unexpected CLI version")
    print(installed)
    command = [cli, "--json"]
    if os.environ.get("PUBLISH_URL"):
        command.extend(["--server", os.environ["PUBLISH_URL"]])
    client = command.copy()
    command.extend(["file", "publish", repository, "--expected-version", base,
                    "--request-id=" + operation])
    command.extend(f"--put={path}={path}" for path in paths)
    # The CLI inherits PKGPOD_TOKEN directly. Do not print the environment or raw responses.
    result = subprocess.run(command, capture_output=True)
    if result.returncode:
        try:
            code = json.loads(result.stderr)["code"]
        except (ValueError, KeyError, TypeError):
            code = "cli_error"
        raise ValueError(f"pkgpod publication failed ({code!r}, exit {result.returncode})")
    version = json.loads(result.stdout).get("version")
    if type(version) is not int or version < 0:
        raise ValueError("CLI did not return a repository version")
    snapshot = subprocess.check_output(
        client + ["file", "list", repository, "--repo-version", str(version)])
    pinned = json.loads(snapshot)
    entries = {row["path"]: row for row in pinned["files"]}
    if pinned["version"] != version or not all(p in entries for p in paths):
        raise ValueError("Published but unable to verify pinned snapshot. Retry this request")
    return version, entries, installed


def details(stream, repository, version, operation, paths, entries):
    server = os.getenv("PUBLISH_URL") or os.getenv("PKGPOD_SERVER")
    if server:
        base = server.rstrip("/") + "/api/v1/repos/" + repository
        print("\nOperation and pinned downloads", file=stream)
        print("<pre>" + escape(base + "/jobs/" + operation) + "</pre>", file=stream)
    print("\nSHA-256 · bytes · file", file=stream)
    print("<pre>", file=stream)
    budget = 600_000
    for path in paths:
        item = entries[path]
        row = f"{item['sha256']}  {item['size']}  {path}"
        if server:
            row += "\n" + base + "/download?" + urlencode({"version": version, "path": path})
        row = escape(row)
        budget -= len(row.encode()) + 1
        if budget < 0:
            print("More files available with the command below.", file=stream)
            break
        print(row, file=stream)
    print("</pre>", file=stream)


def main():
    os.chdir(os.environ["GITHUB_WORKSPACE"])
    output = os.environ["GITHUB_OUTPUT"]
    repository = os.environ.get("PUBLISH_REPOSITORY", "")
    base = os.environ.get("PUBLISH_EXPECTED_VERSION", "")
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}", repository):
        raise ValueError("An existing Files repository name is required")
    if not re.fullmatch(r"[0-9]{1,20}", base):
        raise ValueError("expected-version must be a pinned repository version")
    operation = request_id()
    paths, skipped = collect()
    print(f"Publishing {len(paths)} files to {repository}, request {operation}", flush=True)
    version, entries, installed = publish(repository, base, operation, paths)
    with open(output, "a", encoding="utf-8") as stream:
        print(f"cli-version={installed}", file=stream)
        print(f"version={version}\nrequest-id={operation}\nfile-count={len(paths)}", file=stream)
    print(f"Published {repository} version {version}")
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as stream:
            print(f"### pkgpod • `{repository}` v{version}\n\n{len(paths)} files · `{operation}`", file=stream)
            total = sum(entries[path]["size"] for path in paths)
            print(f"\n{total} bytes · {installed}", file=stream)
            if os.getenv("PUBLISH_DETAILED") == "true":
                details(stream, repository, version, operation, paths, entries)
            print(f"\n`pkgpod file list {repository} --repo-version {version}`", file=stream)
            if skipped:
                print("\nUnmatched optional patterns", file=stream)
                print("<pre>" + escape("\n".join(skipped)) + "</pre>", file=stream)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        sys.exit(f"pkgpod: {error}")
