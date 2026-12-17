#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Exercise six APT and eight DNF clients on a native Linux Docker runner.

Only acquisition and building the Debian RPM toolchain image use the network.
No host directory is sent to the image builder. To run entirely offline, pass
--local and preload the images and pkgpod-local/rpm-fixture:m3 on this host.
"""
import argparse
from collections import Counter
import csv
from pathlib import Path
import subprocess

from linux_matrix import local, pull, reference, runtime
import apt_matrix
import package_clients as clients
import rpm_matrix


BASE = "debian:trixie-slim"
BUILDER = f"""FROM {reference(BASE)}
RUN apt-get update -o Acquire::Retries=3 -o APT::Update::Error-Mode=any && \\
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \\
      python3 rpm gpg gpg-agent dnf && \\
    command -v rpmbuild && command -v rpmsign
"""


def builder(arch):
    pull(BASE, arch)
    proc = subprocess.run(
        ["docker", "build", "--platform", f"linux/{arch}", "--pull=false", "--quiet", "-"],
        input=BUILDER, text=True, capture_output=True, timeout=360,
    )
    if proc.returncode:
        raise RuntimeError("RPM fixture build failed: " +
                           " ".join((proc.stdout + proc.stderr).split())[-450:])
    return proc.stdout.strip()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", type=Path, required=True)
    parser.add_argument("--arch", choices=["amd64", "arm64"])
    parser.add_argument("--output", type=Path, default=Path("package-evidence.csv"))
    parser.add_argument("--local", action="store_true", help="No pulls or RPM toolchain build")
    args = parser.parse_args()
    arch = runtime.native_arch(args.arch)
    binary = args.bin.resolve(strict=True)
    acquire = local if args.local else pull

    def apt():
        return apt_matrix.serve(binary, arch, acquire(BASE, arch)["image_id"])

    def rpm():
        fixture = rpm_matrix.FIXTURE if args.local else builder(arch)
        return rpm_matrix.serve_isolated(binary, arch, fixture)

    rows = []
    fields = ["format", "image", "arch", "image_id", "digest", "fixture_image_id",
              "server_sha256", "os", "client", "package_arch", "stage", "outcome", "detail"]
    with args.output.open("w", newline="") as out:
        writer = csv.DictWriter(out, fieldnames=fields)
        writer.writeheader()
        for name, suite, fixture in [("apt", apt_matrix, apt), ("rpm", rpm_matrix, rpm)]:
            tested = clients.matrix(name, suite.DEFAULT, arch, binary, fixture, suite.RUN, acquire)
            writer.writerows(tested)
            out.flush()
            rows.extend(tested)
            counts = Counter(row["outcome"] for row in tested)
            print(f"{name} linux/{arch} ({len(tested)} images)", ", ".join(
                f"{key}={counts[key]}" for key in ("passed", "unverified", "failed")), flush=True)
    runtime.check(rows, args.output)


if __name__ == "__main__":
    main()
