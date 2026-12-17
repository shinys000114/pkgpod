#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Run distro APT clients on the loopback of an isolated pkgpod container.

Preload images with docker pull. The test will never pull, mount host package
directories, or use host networking. Requires a Linux binary runnable in the
server image, Docker, Python and dpkg-deb on the test host.
"""
import argparse
from contextlib import contextmanager
from hashlib import sha256
import os
from pathlib import Path
import shutil
import tempfile
import time
from types import SimpleNamespace
from urllib.parse import urlsplit

import apt
import files
import linux_runtime as runtime
import package_clients as clients
from package_clients import docker

DEFAULT = ["ubuntu:focal", "ubuntu:jammy", "ubuntu:noble", "ubuntu:resolute",
           "debian:bookworm-slim", "debian:trixie-slim"]

RUN = r"""
set -eu
. /etc/os-release
echo "os=$PRETTY_NAME"
echo "client=$(apt-get --version | head -n1)"
test "$(dpkg --print-architecture)" = "$2"
mkdir -p /etc/apt/keyrings /tmp/empty
/usr/lib/apt/apt-helper download-file "$1/_key.asc" /etc/apt/keyrings/pkgpod.asc
key=$(cat)
echo "$key  /etc/apt/keyrings/pkgpod.asc" | sha256sum -c -
echo "deb [signed-by=/etc/apt/keyrings/pkgpod.asc] $1/packages/ $VERSION_CODENAME main" > /tmp/pkgpod.list
export DEBIAN_FRONTEND=noninteractive
apt() {
  apt-get -o Dir::Etc::sourcelist=/tmp/pkgpod.list -o Dir::Etc::sourceparts=/tmp/empty \
     -o Acquire::Languages=none -o Acquire::Retries=0 -o APT::Update::Error-Mode=any "$@"
}
apt update
apt install -y pkgpod-example
apt install -y --reinstall pkgpod-example
echo "package_arch=$(dpkg-query -W -f='${Architecture}' pkgpod-example)"
test "$(dpkg-query -W -f='${Architecture}' pkgpod-example)" = "$2"
test "$(cat /usr/share/pkgpod-example/marker)" = "$VERSION_CODENAME"
"""


class Fixture(apt.Apt):
    def prepare(self, arch):
        self.setUp()
        self.arch = arch
        self.key = self.api("keys", {"id": "archive", "uid": "Matrix <apt@example.test>"})
        self.api("repos", {"name": "packages"})
        # Identical package coordinates but distinct payloads catch suite mix-ups.
        suites = ["focal", "jammy", "noble", "resolute", "bookworm", "trixie"]
        self.publish("packages", {
            f"{suite}/sample.deb": apt.package(self.root, "pkgpod-example", arch, suite)
            for suite in suites
        }, 0)
        self.api("repos/packages/distribution", {
            "version": 1, "format": "deb", "suite": suites[0], "additional_suites": suites[1:],
            "architectures": [arch], "components": ["main"], "key": "archive",
            "host": urlsplit(self.url).netloc, "prefix": "packages",
            "host_key": True, "repo_key": False, "central_key": False,
        })
        key = sha256(self.public("/_key.asc")).hexdigest()
        self.stop(self.process)
        return key


@contextmanager
def serve(binary, arch, image):
    server_id = runtime.inspect(image, arch)["image_id"]
    files.options = SimpleNamespace(bin=binary)
    fixture = Fixture()
    try:
        key = fixture.prepare(arch)
        with tempfile.TemporaryDirectory() as directory:
            # Only the throwaway catalog and the binary are shared with the server.
            exe = Path(directory) / "pkgpod"
            shutil.copyfile(binary, exe)
            exe.chmod(0o755)
            server = docker("run", "-d", "--pull=never", "--network=none",
                            "--user", f"{os.getuid()}:{os.getgid()}",
                            "-v", f"{exe}:/pkgpod:ro", "-v", f"{fixture.root}/data:/data",
                            server_id, "/pkgpod", "serve", "--dev", "--data-dir",
                            "/data", "--listen", f"127.0.0.1:{fixture.port}")
            try:
                deadline = time.monotonic() + 20
                while fixture.url not in docker("logs", server):
                    if time.monotonic() >= deadline:
                        raise RuntimeError("Isolated APT server did not announce its address")
                    time.sleep(0.2)
                yield server, fixture.url, key
            finally:
                docker("rm", "-f", server)
    finally:
        fixture.doCleanups()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", required=True, type=Path)
    parser.add_argument("--arch", choices=["amd64", "arm64"])
    parser.add_argument("--server-image", default="debian:trixie-slim")
    parser.add_argument("images", nargs="*", default=DEFAULT)
    args = parser.parse_args()
    arch = runtime.native_arch(args.arch)
    binary = args.bin.resolve(strict=True)
    clients.check(clients.matrix("apt", args.images, arch, binary,
                                lambda: serve(binary, arch, args.server_image), RUN))
