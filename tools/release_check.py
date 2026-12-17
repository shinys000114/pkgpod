#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Run one operator-selected bundle check and submit its pinned result."""

import argparse
import http.client
import json
import os
import resource
from pathlib import Path
import subprocess
import tempfile
from urllib.parse import urlsplit

LIMIT = 16384


def execute(options, payload):
    if options.http:
        url = urlsplit(options.http)
        if url.username or url.password or url.fragment or not url.hostname:
            raise ValueError("invalid check endpoint")
        if url.scheme == "https":
            client = http.client.HTTPSConnection
        elif url.scheme == "http" and url.hostname in {"127.0.0.1", "::1"}:
            client = http.client.HTTPConnection
        else:
            raise ValueError("use HTTPS or a loopback URL")
        conn = client(url.hostname, url.port, timeout=options.timeout)
        try:
            path = (url.path or "/") + ("?" + url.query if url.query else "")
            conn.request("POST", path, payload, {"Content-Type": "application/json"})
            resp = conn.getresponse()
            if resp.status != 200:
                raise ValueError("checker unavailable")
            return resp.read(LIMIT + 1)
        finally:
            conn.close()
    if options.local:
        # Only the operator's explicit executable is invoked. Do not pass
        # the pkgpod CLI environment or inherit the caller's working tree.
        def limits():
            resource.setrlimit(resource.RLIMIT_FSIZE, (LIMIT + 1, LIMIT + 1))

        with tempfile.TemporaryDirectory() as directory, tempfile.TemporaryFile() as output:
            subprocess.run([options.local.resolve(strict=True)], cwd=directory,
                                    env={"PATH": os.defpath}, input=payload,
                                    stdout=output, stderr=subprocess.DEVNULL, preexec_fn=limits,
                                    check=True, timeout=options.timeout)
            output.seek(0)
            return output.read(LIMIT + 1)
    with options.ci.open("rb") as report:
        return report.read(LIMIT + 1)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", default="pkgpod")
    parser.add_argument("--server", required=True)
    parser.add_argument("--timeout", type=int, choices=range(1, 301), metavar="1..300", default=30)
    parser.add_argument("channel")
    parser.add_argument("bundle")
    parser.add_argument("tool")
    parser.add_argument("--revision", required=True, type=int)
    parser.add_argument("--request-id", required=True)
    parser.add_argument("--receipt", type=Path, required=True,
                        help="New JSON file. Retry an interrupted submission with gate record FILE")
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--local", type=Path)
    source.add_argument("--http")
    source.add_argument("--ci", type=Path)
    opt = parser.parse_args()
    cli = [opt.bin, "--server", opt.server, "--json", "gate"]
    status = json.loads(subprocess.check_output(cli + ["status", opt.channel, opt.bundle], timeout=30))
    check = next((c for c in status["checks"] if c["tool"]["name"] == opt.tool), None)
    kind = "local" if opt.local else "http" if opt.http else "ci"
    if not check or (check["tool"]["kind"], check["tool"]["revision"]) != (kind, opt.revision):
        parser.error("tool name, kind or revision differs from the channel policy")
    base = {k: status[k] for k in ("channel", "bundle", "digest", "policy")}
    base.update(tool=opt.tool, revision=opt.revision, request_id=opt.request_id, previous=check["sequence"])
    try:
        raw = execute(opt, json.dumps(base).encode())
        if len(raw) > LIMIT:
            raise ValueError()
        result = json.loads(raw)
        if not isinstance(result, dict) or any(result.get(k) != v for k, v in base.items()):
            raise ValueError()
        if result["outcome"] not in ("pass", "warn", "hold", "reject", "error"):
            raise ValueError()
        if not isinstance(result["detail"], str) or len(result["detail"].encode()) > 4096:
            raise ValueError()
        base.update(outcome=result["outcome"], detail=result["detail"])
    except (ValueError, OSError, KeyError, http.client.HTTPException, subprocess.SubprocessError):
        base.update(outcome="error", detail="Checker failed or returned invalid or mismatched evidence")
    with opt.receipt.open("x", encoding="utf-8") as receipt:
        json.dump(base, receipt)
    subprocess.run(cli + ["record", opt.receipt], check=True, timeout=30)
    return 0 if base["outcome"] in ("pass", "warn") else 3


if __name__ == "__main__":
    raise SystemExit(main())
