#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Load 14 Docker Official Images for a native Linux pkgpod runtime matrix.

Run on a Linux amd64 or arm64 runner with Docker. Only acquisition uses the
network. Supply --local to require preloaded images. A missing digest or variant
is recorded as unverified and the remaining rows still run.
"""
from collections import Counter
from functools import lru_cache
import json
from pathlib import Path
import re
import subprocess
import sys
import tomllib

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tests"))
import linux_runtime as runtime


OFFICIAL = tuple(image for image in runtime.IMAGES if image != "fedora:43")

PINS = tomllib.loads(Path(__file__).with_name("build-pins.toml").read_text())["images"]


def reference(image):
    repo = image.split(":")[0]
    if image not in OFFICIAL or not re.fullmatch(re.escape(repo) + r"@sha256:[0-9a-f]{64}",
                                                PINS.get(image, "")):
        raise ValueError(f"Missing official image pin: {image}")
    return "docker.io/library/" + PINS[image]


def local(image, arch):
    info = runtime.inspect(reference(image), arch)
    # RepoDigests can contain aliases. Keep the reference actually selected.
    return dict(info, digest=PINS[image])


@lru_cache(maxsize=None)
def pull(image, arch):
    name = reference(image)
    print(f"Pulling {name} for linux/{arch}", flush=True)
    try:
        result = subprocess.run(["docker", "pull", "--platform", f"linux/{arch}", name],
                                capture_output=True, text=True, timeout=180)
    except subprocess.TimeoutExpired as error:
        raise runtime.ImageUnavailable(f"{name} acquisition timed out") from error
    if result.returncode:
        message = " ".join((result.stderr or result.stdout).split())[-450:]
        raise runtime.ImageUnavailable(f"{name} unavailable for linux/{arch} ({message})")
    return local(image, arch)


def main():
    parser = runtime.parser(__doc__)
    parser.add_argument("--local", action="store_true", help="Use only preloaded local images")
    args = parser.parse_args()
    args.images = args.images or OFFICIAL
    if set(args.images) - set(OFFICIAL) or args.seed_image not in OFFICIAL:
        parser.error("Choose official tags from " + ", ".join(OFFICIAL))
    rows = runtime.matrix(args, local if args.local else pull)
    print("Native Linux runtime evidence")
    for row in rows:
        print(json.dumps(row, sort_keys=True, ensure_ascii=True))
    counts = Counter(row["outcome"] for row in rows)
    print(f"linux/{args.arch} ({len(rows)} images)", ", ".join(
        f"{key}={counts[key]}" for key in ("passed", "unverified", "unsupported", "failed")))
    runtime.check(rows, args.output)


if __name__ == "__main__":
    main()
