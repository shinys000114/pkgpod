#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Run pkgpod server upgrades and the standalone CLI in local native Linux amd64 or arm64 images.

All containers use --pull=never --network=none. Each test has an isolated
catalog and loopback. If only the previous binary cannot load in an image,
prepare the same old catalog on a compatible local image and migrate its copy.
"""
import argparse
import csv
import hashlib
import json
import os
from pathlib import Path
import platform
import secrets
import shutil
import subprocess
import tempfile


IMAGES = [
    "ubuntu:focal", "ubuntu:jammy", "ubuntu:noble", "ubuntu:resolute",
    "debian:bookworm-slim", "debian:trixie-slim",
    "rockylinux:8", "rockylinux:9", "rockylinux:10",
    "almalinux:8", "almalinux:9", "almalinux:10",
    "fedora:43", "fedora:44", "fedora:45",
]

RUN = r"""
set -eu
umask 077
mode=$1
cd /tmp
export HOME=/tmp NO_PROXY=127.0.0.1 no_proxy=127.0.0.1 TOKIO_WORKER_THREADS=2
. /etc/os-release
printf 'os=%s\n' "$PRETTY_NAME"
printf 'libc=%s\n' "$(getconf GNU_LIBC_VERSION 2>/dev/null || ldd --version 2>&1 | head -n1)"
check_exe() {
    stage "$1-version"
    if version=$("/fixture/$1" --version 2>&1); then
        printf '%s_version=%s\n' "$1" "$version"
    else
        printf 'unavailable=%s\n' "$1"
        printf '%s\n' "$version" >&2
        exit 80
    fi
}
stage() {
    printf 'stage=%s\n' "$1"
}
start() {
    unset PKGPOD_TOKEN
    stage "$1-start"
    : > /tmp/address
    "/fixture/$1" serve --data-dir "$data" --listen 127.0.0.1:0 >/tmp/address &
    pid=$!
    i=0
    until test -s /tmp/address; do
        kill -0 "$pid"
        i=$((i+1))
        test "$i" -lt 200
        sleep 0.05
    done
    PKGPOD_SERVER=$(head -n1 /tmp/address)
    case "$PKGPOD_SERVER" in http://127.0.0.1:*) ;; *) exit 2 ;; esac
    export PKGPOD_SERVER
    stage "$2-login"
    PKGPOD_TOKEN=$("/fixture/$2" login --name owner --password-stdin </fixture/password)
    test -n "$PKGPOD_TOKEN"
    export PKGPOD_TOKEN
    "/fixture/$2" whoami >/dev/null
}
stop() {
    unset PKGPOD_TOKEN
    kill -INT "$pid"
    wait "$pid"
}
seed() {
    stage "$1-init"
    "/fixture/$1" init --admin owner --password-stdin --data-dir "$data" </fixture/password >/dev/null
    start "$1" "$1"
    stage "$1-publish"
    "/fixture/$1" repo create sample >/dev/null
    printf 'before-upgrade\n' > /tmp/payload
    "/fixture/$1" file publish sample --put nested/sample=/tmp/payload \
        --expected-version 0 --request-id before >/dev/null
    stop
}
if test "$mode" = seed; then
    data=/seed
    check_exe previous
    seed previous
    exit 0
fi
check_exe server
check_exe client
stage client-build
if /fixture/client serve --help >/dev/null 2>&1; then
    echo 'expected a standalone client build' >&2
    exit 2
fi
data=/tmp/catalog
if test "$mode" = upgrade && test -d /fixture/seed && ! /fixture/previous --version >/dev/null 2>&1; then
    mode=transfer
    echo "mode=transfer"
fi
case "$mode" in
    upgrade) check_exe previous; seed previous ;;
    transfer)
        stage server-fresh-init
        /fixture/server init --admin owner --data-dir /tmp/fresh --password-stdin </fixture/password >/dev/null
        cp -R /fixture/seed "$data"
        ;;
    restart) seed server ;;
esac
start server client
stage client-publish
printf 'after-upgrade\n' >/tmp/replacement
/fixture/client file publish sample --put nested/sample=/tmp/replacement \
    --expected-version 1 --request-id after >/dev/null
stage client-download
/fixture/client file download sample nested/sample --repo-version 1 --output /tmp/old >/dev/null
/fixture/client file download sample nested/sample --output /tmp/current >/dev/null
stage compare-snapshots
printf 'before-upgrade\n' | sha256sum | cut -d' ' -f1 > /tmp/expected
test "$(sha256sum /tmp/old | cut -d' ' -f1)" = "$(cat /tmp/expected)"
test "$(sha256sum /tmp/current | cut -d' ' -f1)" = "$(sha256sum /tmp/replacement | cut -d' ' -f1)"
stage stop
stop
stage complete
"""


class ImageUnavailable(Exception):
    """No suitable image was available for a runtime observation."""


def native_arch(requested):
    names = {"aarch64": "arm64", "arm64": "arm64", "x86_64": "amd64", "amd64": "amd64"}
    arch = names.get(platform.machine().lower())
    if platform.system() != "Linux" or not arch or (requested and requested != arch):
        raise SystemExit(f"Expected native Linux {requested or 'amd64 or arm64'}, "
                         f"got {platform.system()} {platform.machine()}")
    daemon = subprocess.check_output(
        ["docker", "info", "--format", "{{.OSType}}/{{.Architecture}}"], text=True, timeout=15)
    system, _, machine = daemon.strip().partition("/")
    if system != "linux" or names.get(machine.lower()) != arch:
        raise SystemExit(f"Docker daemon {daemon.strip()} does not match native Linux {arch}")
    return arch


def inspect(image, arch):
    proc = subprocess.run(["docker", "image", "inspect", image], text=True,
                          capture_output=True, timeout=15)
    if proc.returncode:
        raise ImageUnavailable(" ".join(proc.stderr.split())[-500:] or "image is not local")
    info = json.loads(proc.stdout)[0]
    if info["Architecture"] != arch or info["Os"] != "linux":
        raise ImageUnavailable(f"expected Linux {arch}, found {info['Os']}/{info['Architecture']}")
    return {"image_id": info["Id"], "digest": ";".join(info.get("RepoDigests") or []),
            "arch": info["Architecture"]}


def run(directory, image_id, mode, arch):
    name = "pkgpod-runtime-" + secrets.token_hex(8)
    args = ["docker", "run", "--platform", f"linux/{arch}", "--pull=never", "--network=none", "--rm", "--name", name,
            "--user", f"{os.getuid()}:{os.getgid()}", "-v", f"{directory}:/fixture:ro"]
    if mode == "seed":
        (directory / "seed").mkdir()
        args += ["-v", f"{directory / 'seed'}:/seed"]
    try:
        proc = subprocess.run([*args, "--entrypoint", "/bin/sh", image_id,
                               "-c", RUN, "pkgpod-runtime", mode],
                              text=True, capture_output=True, timeout=75)
    except subprocess.TimeoutExpired:
        subprocess.run(["docker", "rm", "-f", name], capture_output=True, timeout=15)
        raise
    report = {"mode": mode}
    for line in proc.stdout.splitlines():
        key, _, value = line.partition("=")
        if key in ("mode", "os", "libc", "server_version", "client_version", "previous_version",
                   "stage", "unavailable"):
            report[key] = value
    if proc.returncode:
        report["outcome"] = "unsupported" if proc.returncode == 80 else "failed"
        report["detail"] = " ".join(proc.stderr.split())[-650:]
    else:
        report["outcome"] = "passed"
    return report


def prepare(directory, args):
    result = {}
    for role, path in [("previous", args.old_bin), ("server", args.bin),
                       ("client", args.client_bin)]:
        if path:
            target = directory / role
            shutil.copyfile(path, target)
            target.chmod(0o755)
            digest = hashlib.sha256()
            with target.open("rb") as file:
                header = file.read(20)
                machine = {"amd64": 62, "arm64": 183}[args.arch]
                if header[:6] != b"\x7fELF\x02\x01" or int.from_bytes(header[18:20], "little") != machine:
                    raise ValueError(f"{role} must be a native {args.arch} ELF64 binary")
                file.seek(0)
                for chunk in iter(lambda: file.read(1 << 20), b""):
                    digest.update(chunk)
            result[role + "_sha256"] = digest.hexdigest()
    if args.old_bin and result["server_sha256"] == result["previous_sha256"]:
        raise ValueError("same binary for upgrade: omit --old-bin to test restart only")
    (directory / "password").write_text(secrets.token_urlsafe(24) + "\n")
    return result


def parser(description):
    parser = argparse.ArgumentParser(description=description)
    parser.add_argument("--arch", choices=["amd64", "arm64"], help="Require this native platform")
    parser.add_argument("--bin", required=True, type=Path)
    parser.add_argument("--client-bin", required=True, type=Path)
    parser.add_argument("--old-bin", type=Path, help="Previous authenticated server build")
    parser.add_argument("--seed-image", default="debian:trixie-slim")
    parser.add_argument("--output", type=Path, default=Path("runtime-evidence.csv"))
    parser.add_argument("images", nargs="*")
    return parser


def matrix(args, acquire=inspect):
    args.arch = native_arch(args.arch)
    fields = ("image", "arch", "image_id", "digest", "os", "libc", "mode", "outcome", "stage",
              "previous_version", "server_version", "client_version", "previous_sha256",
              "server_sha256", "client_sha256", "seed_image_id", "unavailable", "detail")
    rows = []
    seed = source = None
    with tempfile.TemporaryDirectory(prefix="pkgpod-runtime-") as tmp:
        directory = Path(tmp)
        binaries = prepare(directory, args)
        with args.output.open("w", newline="") as out:
            csv_writer = csv.DictWriter(out, fieldnames=fields)
            csv_writer.writeheader()
            for image in args.images:
                row = {"image": image, "arch": args.arch, "stage": "image", **binaries}
                try:
                    row.update(acquire(image, args.arch))
                    row["stage"] = "container"
                    mode = "upgrade" if args.old_bin else "restart"
                    test = run(directory, row["image_id"], mode, args.arch)
                    if test.get("unavailable") == "previous":
                        if seed is None:
                            row["stage"] = "seed-image"
                            source = acquire(args.seed_image, args.arch)["image_id"]
                            row["stage"] = "previous-seed"
                            seed = run(directory, source, "seed", args.arch)
                        if seed["outcome"] != "passed":
                            raise ValueError("Cannot create old catalog in seed image")
                        test = run(directory, row["image_id"], "transfer", args.arch)
                    if test["mode"] == "transfer":
                        if not seed or seed["outcome"] != "passed":
                            raise ValueError("Missing old catalog from seed image")
                        row.update(seed_image_id=source, previous_version=seed["previous_version"])
                    row.update(test)
                except ImageUnavailable as error:
                    row.update(outcome="unverified", unavailable="image", detail=str(error)[:500])
                except subprocess.TimeoutExpired:
                    row.update(outcome="failed", detail="Docker operation timed out")
                except (ValueError, OSError, subprocess.SubprocessError) as error:
                    row.update(outcome="failed", detail=str(error)[:500])
                csv_writer.writerow(row)
                out.flush()
                rows.append(row)
                print(image, row.get("libc", ""), row.get("mode", ""), row["outcome"],
                      row["stage"], row.get("detail", ""), flush=True)
    return rows


def check(rows, output):
    incomplete = sum(r["outcome"] == "unverified" for r in rows)
    failed = sum(r["outcome"] in ("failed", "unsupported") for r in rows)
    if failed or incomplete:
        raise SystemExit(f"{failed} failed or unsupported, {incomplete} unverified. See {output}")


if __name__ == "__main__":
    options = parser(__doc__).parse_args()
    options.images = options.images or IMAGES
    check(matrix(options), options.output)
