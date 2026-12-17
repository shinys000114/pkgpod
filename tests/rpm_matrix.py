#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Install signed RPMs with disposable DNF clients from already-local images.

The fixture image needs Python 3, gpg, gpg-agent, rpmbuild,
rpmsign and a compatible libc for the server binary. Use --network=none
for a pre-existing fixture container. The DNF clients share its loopback interface and use only
the local repository. No host package directories are mounted or modified.
"""
import argparse
from contextlib import contextmanager
import json
from pathlib import Path
import selectors
import subprocess
import sys
from types import SimpleNamespace

FIXTURE = "pkgpod-local/rpm-fixture:m3"
DEFAULT = ["rockylinux:9", "almalinux:9", "rockylinux:8", "almalinux:8",
           "rockylinux:10", "almalinux:10", "fedora:44", "fedora:45"]

RUN = r"""
set -eu
. /etc/os-release
echo "os=$PRETTY_NAME"
echo "client=$(rpm --version) dnf $(dnf --version | head -n1)"
case "$2/$(uname -m)" in
    amd64/x86_64|arm64/aarch64) ;;
    *) exit 1 ;;
esac
mkdir /tmp/pkgpod-repos
cat > /tmp/build.asc
cat > /tmp/pkgpod-repos/local.repo <<EOF
[pkgpod]
name=Signed pkgpod fixture
baseurl=$1/rpm/
enabled=1
skip_if_unavailable=0
repo_gpgcheck=1
gpgcheck=1
gpgkey=$1/rpm/key.asc file:///tmp/build.asc
EOF
local_dnf() {
    dnf -y --setopt=reposdir=/tmp/pkgpod-repos --setopt=plugins=0 --repo=pkgpod "$@"
}
local_dnf makecache --refresh
local_dnf install pkgpod-app
for package in pkgpod-base pkgpod-app; do
    test "$(cat "/usr/share/pkgpod-fixture/$package")" = "$package"
done
local_dnf reinstall pkgpod-app
rpm -q pkgpod-app pkgpod-base
echo "package_arch=$(rpm -q --qf '%{ARCH}' pkgpod-app)"
test "$(cat /usr/share/pkgpod-fixture/pkgpod-app)" = pkgpod-app
"""


def serve(binary):
    # Runs inside the fixture container. Only the builder's public key and
    # loopback URL cross back to the Docker client.
    import files
    import rpm

    files.options = SimpleNamespace(bin=binary)
    files.TIMEOUT = 240
    fixture = rpm.Rpm()
    try:
        fixture.setUp()
        fixture.signers()
        fixture.api("repos", {"name": "archive"})
        version = fixture.publish_rpms("archive", [
            fixture.build_package("pkgpod-base"),
            fixture.build_package("pkgpod-app", "pkgpod-base"),
        ])
        fixture.api("repos/archive/distribution", dict(fixture.config, version=version))
        fixture.metadata(fixture.fingerprint)
        print(json.dumps([fixture.url, (fixture.root / "build.asc").read_text()]), flush=True)
        sys.stdin.readline()
    finally:
        fixture.doCleanups()


@contextmanager
def serve_isolated(binary, arch, image, container=None):
    import linux_runtime as runtime
    from package_clients import docker

    if container:
        if docker("inspect", "-f", "{{.HostConfig.NetworkMode}}", container) != "none":
            raise ValueError("The RPM fixture needs --network=none")
        runtime.inspect(docker("inspect", "-f", "{{.Image}}", container), arch)
        with session(binary, container) as result:
            yield result
        return
    image_id = runtime.inspect(image, arch)["image_id"]
    server = docker("run", "-d", "--pull=never", "--network=none", image_id, "sleep", "infinity")
    try:
        with session(binary, server) as result:
            yield result
    finally:
        docker("rm", "-f", server)


@contextmanager
def session(binary, container):
    from package_clients import docker

    remote = docker("exec", container, "mktemp", "-d", "/tmp/pkgpod-rpm.XXXXXXXX")
    try:
        here = Path(__file__).resolve().parent
        for source in [binary, here / "files.py", here / "rpm.py", Path(__file__)]:
            docker("cp", source, f"{container}:{remote}/{source.name}")
        with subprocess.Popen(
            ["docker", "exec", "-i", "-w", remote, container, "python3", "-B",
             "rpm_matrix.py", "--fixture", "--bin", f"{remote}/{binary.name}"],
            text=True, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
        ) as server:
            try:
                with selectors.DefaultSelector() as ready:
                    ready.register(server.stdout, selectors.EVENT_READ)
                    if not ready.select(timeout=300):
                        raise RuntimeError("Timed out preparing RPM fixture")
                line = server.stdout.readline()
                if not line:
                    raise RuntimeError("RPM fixture did not start")
                url, key = json.loads(line)
                yield container, url, key
            finally:
                server.stdin.close()
                server.wait(timeout=30)
        if server.returncode:
            raise RuntimeError("RPM fixture exited with an error")
    finally:
        docker("exec", container, "rm", "-rf", "--", remote)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", type=Path, required=True)
    parser.add_argument("--arch", choices=["amd64", "arm64"])
    parser.add_argument("--server-image", default=FIXTURE)
    parser.add_argument("--server-container", help="Use a disposable running --network=none fixture")
    parser.add_argument("--fixture", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("images", nargs="*", default=DEFAULT)
    args = parser.parse_args()
    binary = args.bin.resolve(strict=True)
    if args.fixture:
        serve(binary)
    else:
        import linux_runtime as runtime
        import package_clients as clients

        arch = runtime.native_arch(args.arch)
        clients.check(clients.matrix("rpm", args.images, arch, binary, lambda: serve_isolated(
            binary, arch, args.server_image, args.server_container), RUN))
