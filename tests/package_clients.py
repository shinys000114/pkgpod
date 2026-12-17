# SPDX-License-Identifier: AGPL-3.0-only
"""Native, offline client runs against one disposable loopback fixture per format."""
import json
from hashlib import sha256
import secrets
import subprocess

import linux_runtime as runtime


def docker(*args):
    return subprocess.check_output(["docker", *args], text=True, timeout=120).strip()


def install(row, server, script, url, key):
    name = "pkgpod-install-" + secrets.token_hex(8)
    command = ["docker", "run", "--rm", "--pull=never", "--platform", "linux/" + row["arch"],
               "--name", name, "-i", "--network", "container:" + server, row["image_id"],
               "sh", "-ec", script, row["format"] + "-matrix", url, row["arch"]]
    try:
        result = subprocess.run(command, input=key, text=True, capture_output=True, timeout=120)
    except subprocess.TimeoutExpired:
        subprocess.run(["docker", "rm", "-f", name], capture_output=True, timeout=20)
        raise
    for line in result.stdout.splitlines():
        key, _, value = line.partition("=")
        if key in ("os", "client", "package_arch"):
            row[key] = value
    if result.returncode:
        row.update(outcome="failed", detail=" ".join((result.stdout + result.stderr).split())[-800:])
    else:
        row.update(outcome="passed")


def matrix(kind, images, arch, binary, fixture, script, acquire=runtime.inspect):
    with binary.open("rb") as source:
        digest = sha256()
        for block in iter(lambda: source.read(1 << 20), b""):
            digest.update(block)
    rows = []
    for image in images:
        row = dict(format=kind, image=image, arch=arch, server_sha256=digest.hexdigest(), stage="image")
        try:
            row.update(acquire(image, arch))
            row["stage"] = "fixture"
        except runtime.ImageUnavailable as error:
            row.update(outcome="unverified", detail=str(error))
        except (OSError, subprocess.SubprocessError) as error:
            row.update(outcome="failed", detail=str(error))
        rows.append(row)
    pending = [row for row in rows if "outcome" not in row]
    if pending:
        try:
            with fixture() as (server, url, key):
                server_id = docker("inspect", "-f", "{{.Image}}", server)
                for row in pending:
                    row.update(stage="client", fixture_image_id=server_id)
                    try:
                        install(row, server, script, url, key)
                    except (OSError, subprocess.SubprocessError) as error:
                        row.update(outcome="failed", detail=str(error)[:500])
                    print(row["image"], row["outcome"], row.get("client", ""), flush=True)
        except (AssertionError, OSError, ValueError, RuntimeError, subprocess.SubprocessError,
                runtime.ImageUnavailable) as error:
            for row in pending:
                row.update(outcome="unverified" if isinstance(error, runtime.ImageUnavailable)
                           else "failed", stage="fixture", detail=str(error)[:500])
    for row in rows:
        print(json.dumps(row, sort_keys=True), flush=True)
    return rows


def check(rows):
    failed = [r["image"] for r in rows if r["outcome"] != "passed"]
    if failed:
        raise SystemExit("Incomplete client matrix: " + ", ".join(failed))
