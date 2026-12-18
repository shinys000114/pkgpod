#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Compare two local package builds, install, run and remove both variants.

The binaries are run only in disposable containers without networking. Use
--image repeatedly to select local native images, or --client-matrix to
reuse the exact builder and clients already tested by tools/package_matrix.py.
Fedora 45 requires signatures. Sign temporary copies with a disposable test
key inside the isolated RPM builder. The original candidate stays unchanged.
"""

import argparse
from concurrent.futures import ThreadPoolExecutor
import csv
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile

import linux_runtime as runtime

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import notice_bundle

IMAGES = {
    "deb": ["ubuntu:focal", "ubuntu:jammy", "ubuntu:noble", "ubuntu:resolute",
            "debian:bookworm-slim", "debian:trixie-slim"],
    "rpm": [f"{distro}:{version}" for distro in ["rockylinux", "almalinux"] for version in (8, 9, 10)]
           + ["fedora:43", "fedora:44", "fedora:45"],
}

INSTALL = """
set -eu
kind=$1
arch=$2
shift 2
if [ -f /packages/build.asc ]; then rpmkeys --import /packages/build.asc; fi
# Exercise the installed hooks against a real pkgpod process in this
# disposable container. Record systemd requests without needing a booted VM.
check_restart() (
    mkdir -p /run/systemd/system
    cat >/bin/systemctl <<'STUB'
#!/bin/sh
case "$*" in
    "show --property=MainPID --value pkgpod.service") echo "$TEST_PID" ;;
    "is-active --quiet pkgpod.service") exit "${TEST_INACTIVE:-0}" ;;
    "try-restart pkgpod.service") echo restart >> /tmp/requests; exit "${TEST_FAIL:-0}" ;;
    *) exit 1 ;;
esac
STUB
    chmod 755 /bin/systemctl
    if [ "$kind" = deb ]; then
        dpkg-query --control-show pkgpod postinst >/tmp/hook
        echo '#!/bin/sh' >/usr/sbin/policy-rc.d
        echo 'exit "${TEST_POLICY:-0}"' >>/usr/sbin/policy-rc.d
        chmod 755 /usr/sbin/policy-rc.d
        TEST_PID=$pid sh /tmp/hook configure
        set -- configure 0.1
        TEST_PID=$pid TEST_POLICY=101 sh /tmp/hook "$@"
    else
        rpm -q --qf '%{POSTIN}' pkgpod >/tmp/hook
        TEST_PID=$pid sh /tmp/hook 1
        set -- 2
    fi
    TEST_PID=0 sh /tmp/hook "$@"
    TEST_PID=$$ sh /tmp/hook "$@"
    mkdir -p /etc/pkgpod
    touch /etc/pkgpod/no-auto-restart
    TEST_PID=$pid sh /tmp/hook "$@" 2>/tmp/warning
    grep -q 'automatic restart disabled' /tmp/warning
    rm /etc/pkgpod/no-auto-restart
    test ! -e /tmp/requests
    TEST_PID=$pid sh /tmp/hook "$@" 2>/tmp/warning
    grep -q 'process unchanged' /tmp/warning
    test "$(cat /tmp/requests)" = restart
    TEST_PID=$pid TEST_FAIL=1 sh /tmp/hook "$@" 2>/tmp/warning
    grep -q 'restart failed' /tmp/warning
    TEST_PID=$pid TEST_INACTIVE=1 sh /tmp/hook "$@" 2>/tmp/warning
    grep -q 'service inactive' /tmp/warning
)

for variant in server cli; do
    name=pkgpod
    if [ "$variant" = cli ]; then name=pkgpod-cli; fi
    file=/packages/$1
    shift
    if [ "$kind" = deb ]; then
        dpkg -i "$file"
        dpkg-query -s "$name" | grep -q '^Status: install ok installed'
        test "$(dpkg-query -W -f='${Architecture}' "$name")" = "$arch"
    else
        rpm -i "$file"
        test "$(rpm -q --qf '%{ARCH}' "$name")" = "$(uname -m)"
    fi
    sha256sum -c "/checks/$variant"
    sha256sum "/usr/share/licenses/$name/THIRD-PARTY-NOTICES.txt"
    pkgpod --version | grep '^pkgpod '
    pkgpod mcp --help >/dev/null
    if [ "$variant" = server ]; then
        pkgpod serve --dev --listen 127.0.0.1:0 --data-dir /tmp/data > /tmp/address &
        pid=$!
        i=0
        while [ ! -s /tmp/address ]; do
            i=$((i+1))
            [ "$i" -lt 100 ]
            sleep 0.1
        done
        server=$(head -1 /tmp/address)
        pkgpod --server "$server" repo create package-test
        pkgpod --server "$server" repo list | grep package-test
        check_restart
        kill -INT "$pid"
        wait "$pid"
    else
        if [ "$kind" = deb ]; then
            test ! -e /var/lib/dpkg/info/pkgpod-cli.postinst
        else
            test -z "$(rpm -q --scripts pkgpod-cli)"
        fi
        if pkgpod serve --help >/dev/null 2>&1; then exit 1; fi
    fi
    if [ "$kind" = deb ]; then dpkg -r "$name"; else rpm -e "$name"; fi
    test ! -e /usr/bin/pkgpod
    test ! -e "/usr/share/licenses/$name/BUILD.json"
    echo "PASS $variant"
done
"""

SIGN = """
set -eu
export GNUPGHOME=/tmp/key
mkdir -m 700 "$GNUPGHOME"
gpg --batch --pinentry-mode loopback --passphrase '' --quick-generate-key \
    'Local pkgpod test <build@example.test>' rsa3072 sign 1d
gpg --armor --output /signed/build.asc --export build@example.test
cp /packages/*.rpm /signed/
rpmsign --define '_gpg_name build@example.test' --addsign /signed/*.rpm
chmod 644 /signed/*
"""


def test_signatures(builder, packages, signed):
    signed.mkdir()
    subprocess.run(["docker", "run", "--rm", "--pull=never", "--network", "none",
                    "-v", f"{packages}:/packages:ro", "-v", f"{signed}:/signed",
                    "--entrypoint", "sh", builder, "-c", SIGN], check=True, timeout=90)


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def verify_packages(folder):
    actual = {p.name: digest(p) for p in folder.iterdir() if p.name != "SHA256SUMS"}
    expected = "".join(f"{actual[name]}  {name}\n" for name in sorted(actual))
    if len(actual) != 4 or (folder / "SHA256SUMS").read_text() != expected:
        raise ValueError("missing or inconsistent package checksums")
    return actual


def expectations(candidate, work, arch):
    result = {}
    rust_arch = {"amd64": "x86_64", "arm64": "aarch64"}[arch]
    target = f"{rust_arch}-unknown-linux-musl"
    for variant, name in (("server", "pkgpod"), ("cli", "pkgpod-cli")):
        path, = candidate.glob(f"pkgpod-*-{variant}-{target}.tar.gz")
        checks = []
        with tarfile.open(path, "r:gz") as archive:
            for member in archive:
                leaf = Path(member.name).name
                location = "/usr/bin/pkgpod" if leaf == "pkgpod" else f"/usr/share/licenses/{name}/{leaf}"
                sha = hashlib.file_digest(archive.extractfile(member), "sha256").hexdigest()
                checks.append(f"{sha}  {location}\n")
                if leaf == "BUILD.json":
                    result[variant] = json.load(archive.extractfile(member))
                    if result[variant]["target"] != target or result[variant]["variant"] != variant:
                        raise ValueError(f"unexpected candidate metadata in {path}")
            stem = path.name.removesuffix(".tar.gz")
            if f"{stem}/REVIEW.json" in archive.getnames():
                notice_bundle.verify(result[variant],
                                     archive.extractfile(f"{stem}/{notice_bundle.BUNDLE}").read(),
                                     archive.extractfile(f"{stem}/REVIEW.json").read())
        (work / variant).write_text("".join(checks))
    return result


def check_image(image, reference, arch, packages, work):
    kind, = (key for key, values in IMAGES.items() if image in values)
    sep = "_" if kind == "deb" else "-"
    paths = []
    for name in ("pkgpod", "pkgpod-cli"):
        path, = packages.glob(f"{name}{sep}[0-9]*.{kind}")
        paths.append(path.name)
    image_id = ""
    try:
        image_id = runtime.inspect(reference, arch)["image_id"]
        cmd = ["docker", "run", "--rm", "--pull=never", "--platform", "linux/" + arch,
               "--network", "none", "--entrypoint", "sh",
               "-v", f"{packages}:/packages:ro", "-v", f"{work}:/checks:ro", image_id,
               "-c", INSTALL, "test", kind, arch, *paths]
        run = subprocess.run(cmd, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=150)
        log = run.stdout
        if run.returncode:
            print(image, log[-1200:], file=sys.stderr)
    except (OSError, subprocess.SubprocessError, runtime.ImageUnavailable) as error:
        log = str(error)
        print(image, log, file=sys.stderr)
    return image, image_id, kind, paths, log.splitlines()


def matrix_images(path, arch):
    with path.open(newline="") as stream:
        rows = list(csv.DictReader(stream))
    if {row["format"] for row in rows} != {"apt", "rpm"}:
        raise ValueError("expected both APT and RPM clients")
    images = {}
    for row in rows:
        name = row["image"]
        kind = "deb" if row["format"] == "apt" else "rpm"
        if (name not in IMAGES[kind] or name in images or row["outcome"] != "passed"
                or row["arch"] != arch or not row["image_id"]):
            raise ValueError(f"unexpected client matrix entry for {name}")
        images[name] = row["image_id"]
    builder, = {row["fixture_image_id"] for row in rows if row["format"] == "rpm"}
    return images, runtime.inspect(builder, arch)["image_id"]


def check(args):
    arch = runtime.native_arch(args.arch)
    if args.client_matrix:
        images, builder = matrix_images(args.client_matrix, arch)
    else:
        images = {name: name for name in args.image or (IMAGES["deb"] + IMAGES["rpm"])}
        builder = args.rpm_builder
    with tempfile.TemporaryDirectory(dir=args.csv.absolute().parent, prefix="package-check-") as tmp:
        scratch = Path(tmp)

        def package(directory, name):
            if directory is not None:
                return directory.resolve(strict=True)
            output = scratch / name
            subprocess.run([sys.executable, "-B", ROOT / "tools/linux_package.py",
                            "--candidate", args.candidate, "--output", output,
                            "--rpm-builder", builder], check=True)
            return output

        packages = package(args.packages, "first")
        sums = verify_packages(packages)
        repeat = package(args.repeat, "repeat")
        if packages.samefile(repeat) or sums != verify_packages(repeat):
            raise ValueError("expected distinct directories with byte-identical DEB and RPM builds")
        checks = scratch / "checks"
        checks.mkdir()
        builds = expectations(args.candidate, checks, arch)
        signed = scratch / "signed"
        if "fedora:45" in images:
            test_signatures(builder, packages, signed)
        failed = 0
        with args.csv.open("x", newline="", encoding="utf-8") as stream:
            table = csv.writer(stream)
            table.writerow(["image", "image_id", "format", "variant", "commit", "target",
                            "package", "package_sha256", "installed_package_sha256", "signing",
                            "binary_sha256", "notice_sha256", "result"])
            with ThreadPoolExecutor(max_workers=args.jobs) as workers:
                tasks = [workers.submit(check_image, image, ref, arch,
                                        signed if image == "fedora:45" else packages, checks)
                         for image, ref in images.items()]
                for task in tasks:
                    image, image_id, kind, paths, lines = task.result()
                    for variant, path in zip(("server", "cli"), paths):
                        build = builds[variant]
                        name = "pkgpod" if variant == "server" else "pkgpod-cli"
                        location = f"/usr/share/licenses/{name}/{notice_bundle.BUNDLE}"
                        notice = build["sha256"][notice_bundle.BUNDLE]
                        matched = f"{notice}  {location}" in lines
                        result = "PASS" if matched and f"PASS {variant}" in lines else "FAIL"
                        failed += result == "FAIL"
                        print(image, variant, result, flush=True)
                        local_key = image == "fedora:45"
                        installed = digest(signed / path) if local_key else sums[path]
                        table.writerow([image, image_id, kind, variant, build["commit"], build["target"],
                                        path, sums[path], installed, "test-key" if local_key else "unsigned",
                                        build["sha256"]["pkgpod"], notice if matched else "", result])
                    stream.flush()
        if failed:
            raise SystemExit(f"{failed} package checks failed")
        if args.save_packages:
            args.save_packages.mkdir()
            for filename in sorted(sums):
                shutil.copyfile(packages / filename, args.save_packages / filename)
            shutil.copyfile(packages / "SHA256SUMS", args.save_packages / "SHA256SUMS")
            if verify_packages(args.save_packages) != sums:
                raise ValueError("saved packages differ from the verified build")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", type=Path, required=True)
    parser.add_argument("--arch", choices=["amd64", "arm64"], help="require this native architecture")
    parser.add_argument("--packages", type=Path, help="first package build, otherwise build locally")
    parser.add_argument("--save-packages", type=Path, help="keep the verified unsigned packages in a new directory")
    parser.add_argument("--repeat", type=Path, help="second independent build, otherwise build again")
    parser.add_argument("--rpm-builder", default="pkgpod-local/rpm-fixture:m3")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--image", choices=IMAGES["deb"] + IMAGES["rpm"], action="append")
    group.add_argument("--client-matrix", type=Path, help="reuse successful APT and DNF run CSV")
    parser.add_argument("--jobs", type=int, choices=range(1, 5), default=2)
    parser.add_argument("--csv", type=Path, required=True)
    check(parser.parse_args())
