#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Create local unsigned DEB and RPM packages from a verified musl candidate.

Run tools/candidate.py --verify with the original inputs before packaging.
Requires dpkg-deb, readelf and an existing Docker image containing rpmbuild. Docker
networking and pulls are disabled. Only upgrades of a running packaged server
request a restart. Units and configuration remain operator-managed.
"""

import argparse
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import tomllib

from candidate import digest, require
import notice_bundle

ARCHES = {"x86_64": "amd64", "aarch64": "arm64"}
NAMES = {"server": "pkgpod", "cli": "pkgpod-cli"}
DOCS = ["LICENSE", "THIRD-PARTY.md", "THIRD-PARTY-NOTICES.txt", "BUILD.json"]


def verify_candidate(directory):
    sums = {}
    for line in (directory / "SHA256SUMS").read_text().splitlines():
        sha, name = line.split("  ")
        require(Path(name).name == name and name.endswith(".tar.gz") and name not in sums,
                "unexpected archive name")
        path = directory / name
        require(not path.is_symlink() and path.is_file() and digest(path) == sha, f"bad hash: {name}")
        sums[name] = sha
    require(len(sums) == 3, "expected a server, client and source archive")
    source, = (name for name in sums if name.endswith("-source.tar.gz"))
    with tarfile.open(directory / source, "r:gz") as tar:
        commit = tar.pax_headers["comment"]
        require(re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", commit), "invalid source revision")
        base = f"pkgpod-{commit[:12]}"
        require(source == f"{base}-source.tar.gz", "incorrect source name")
        manifest = tar.extractfile(f"{base}-source/Cargo.toml")
        version = tomllib.load(manifest)["workspace"]["package"]["version"]
        require(re.fullmatch(r"\d+\.\d+\.\d+(?:-[a-zA-Z0-9.]+)?", version), "unsupported version")
        epoch = int(tar.getmember(f"{base}-source/Cargo.toml").mtime)
    arch, = (a for a in ARCHES if f"{base}-server-{a}-unknown-linux-musl.tar.gz" in sums)
    target = f"{arch}-unknown-linux-musl"
    require(f"{base}-cli-{target}.tar.gz" in sums, "missing matching CLI archive")
    return commit, target, epoch, version.replace("-", "~"), sums[source]


def stage(directory, root, variant, commit, target, epoch, source_sha):
    stem = f"pkgpod-{commit[:12]}-{variant}-{target}"
    # Minimal Debian images often exclude /usr/share/doc/* except copyright.
    # Keep the full notice bundle in a location that survives this policy.
    docs = root / "usr/share/licenses" / NAMES[variant]
    docs.mkdir(parents=True)
    root.chmod(0o755)
    dest = root / "usr/bin/pkgpod"
    dest.parent.mkdir(parents=True)
    members = {name: docs / name for name in DOCS}
    members["pkgpod"] = dest
    with tarfile.open(directory / f"{stem}.tar.gz", "r:gz") as tar:
        if f"{stem}/SPDX.json" in tar.getnames():
            members.update({name: docs / name for name in ("SPDX.json", "REVIEW.json")})
        require(sorted(tar.getnames()) == sorted(f"{stem}/{n}" for n in members), "unexpected contents")
        for name, path in members.items():
            entry = tar.getmember(f"{stem}/{name}")
            require(entry.isreg() and entry.mtime == epoch, f"unexpected member: {name}")
            with path.open("xb") as stream:
                shutil.copyfileobj(tar.extractfile(entry), stream)
    info = json.loads((docs / "BUILD.json").read_bytes())
    require((info["commit"], info["target"], info["variant"], info["source_sha256"])
            == (commit, target, variant, source_sha), "inconsistent build metadata")
    require(info["sha256"] == {name: digest(path) for name, path in members.items()
                              if name != "BUILD.json"}, "payload hash mismatch")
    # Historical candidates predate the inventory. Keep their payload intact.
    if "REVIEW.json" in members:
        notice_bundle.verify(info, members[notice_bundle.BUNDLE].read_bytes(),
                             members["REVIEW.json"].read_bytes())
    # No runtime package dependencies are declared, so dynamic musl builds
    # cannot be substituted for the static binaries in this package profile.
    elf = subprocess.check_output(["readelf", "--wide", "--program-headers", "--dynamic", dest],
                                  text=True, env=dict(os.environ, LC_ALL="C"))
    require("INTERP" not in elf and "(NEEDED)" not in elf, "expected a static musl executable")
    for path in root.rglob("*"):
        path.chmod(0o755 if path.is_dir() or path == dest else 0o644)
        os.utime(path, (epoch, epoch))


def restart_script(kind):
    # dpkg supplies the last configured version. RPM counts the new and
    # outgoing packages in %post. Both guards skip a first installation.
    if kind == "deb":
        guard = """#!/bin/sh
[ "$1" = configure ] && [ -n "${2:-}" ] && [ -z "${DPKG_ROOT:-}" ] || exit 0"""
        invoke = "deb-systemd-invoke"
    else:
        guard = '[ "$1" -gt 1 ] || exit 0'
        invoke = "systemctl"

    # An operator may run a separate tarball under the same unit name.
    # try-restart also protects a service stopped after the PID lookup.
    return f"""{guard}
[ -d /run/systemd/system ] || exit 0
if [ -e /etc/pkgpod/no-auto-restart ]; then
    echo "pkgpod: automatic restart disabled. Restart pkgpod.service manually after validating configuration." >&2
    exit 0
fi
pid=$(systemctl show --property=MainPID --value pkgpod.service) || exit 0
case "$pid" in ''|0|*[!0-9]*) exit 0 ;; esac
case "$(readlink "/proc/$pid/exe")" in
    /usr/bin/pkgpod|"/usr/bin/pkgpod (deleted)") ;;
    *) exit 0 ;;
esac
if ! {invoke} try-restart pkgpod.service; then
    echo "pkgpod: restart failed. Check systemctl status pkgpod.service and journalctl -u pkgpod.service" >&2
elif ! systemctl is-active --quiet pkgpod.service; then
    echo "pkgpod: service inactive after upgrade. Inspect journalctl -u pkgpod.service before restarting." >&2
elif [ "$(systemctl show --property=MainPID --value pkgpod.service)" = "$pid" ]; then
    echo "pkgpod: process unchanged. Check local restart policy and schedule a manual restart." >&2
fi
exit 0
"""


def rpm(work, root, output, image, name, other, summary, version, release, arch, epoch):
    spec = work / "pkgpod.spec"
    post = "%post\n" + restart_script("rpm") if name == NAMES["server"] else ""
    # Preserve the exact tested ELF bytes. Both musl variants are static.
    spec.write_text(f"""%global __os_install_post %{{nil}}
%global _build_id_links none
%global debug_package %{{nil}}
Name: {name}
Version: {version}
Release: {release}
Summary: {summary}
License: AGPL-3.0-only
Conflicts: {other}
AutoReqProv: no

%description
{summary}

%install
mkdir -p %{{buildroot}}
cp -a /payload/usr %{{buildroot}}/

{post}%files
%defattr(-,root,root,-)
/usr/bin/pkgpod
/usr/share/licenses/{name}
""")
    filename = f"{name}-{version}-{release}.{arch}.rpm"
    script = """
umask 022
rpmbuild -bb --quiet --target "$1" --define '_topdir /tmp/build' \
  --define '_buildhost pkgpod.local' --define 'use_source_date_epoch_as_buildtime 1' \
  --define '_binary_payload w6.gzdio' /pkgpod.spec >&2
cat "/tmp/build/RPMS/$1/$2"
"""
    cmd = ["docker", "run", "--rm", "--pull=never", "--network", "none",
           "-v", f"{root}:/payload:ro", "-v", f"{spec}:/pkgpod.spec:ro",
           "-e", f"SOURCE_DATE_EPOCH={epoch}", "--entrypoint", "sh", image,
           "-ec", script, "package", arch, filename]
    with (output / filename).open("xb") as stream:
        subprocess.run(cmd, check=True, stdout=stream, timeout=180)


def deb(root, output, name, other, summary, version, release, arch, epoch):
    deb_arch = ARCHES[arch]
    copyright_file = root / "usr/share/doc" / name / "copyright"
    copyright_file.parent.mkdir(parents=True)
    shutil.copyfile(root / "usr/share/licenses" / name / "LICENSE", copyright_file)
    copyright_file.chmod(0o644)
    copyright_file.parent.chmod(0o755)
    copyright_file.parent.parent.chmod(0o755)
    control = root / "DEBIAN/control"
    control.parent.mkdir()
    control.parent.chmod(0o755)
    control.write_text(f"""Package: {name}
Version: {version}-{release}
Architecture: {deb_arch}
Maintainer: pkgpod local build <pkgpod@localhost>
Section: utils
Priority: optional
Conflicts: {other}
Description: {summary}
""")
    control.chmod(0o644)
    if name == NAMES["server"]:
        postinst = control.parent / "postinst"
        postinst.write_text(restart_script("deb"))
        postinst.chmod(0o755)
        os.utime(postinst, (epoch, epoch))
    for path in [control, control.parent, root, root / "usr/share", copyright_file,
                 copyright_file.parent, copyright_file.parent.parent]:
        os.utime(path, (epoch, epoch))
    filename = f"{name}_{version}-{release}_{deb_arch}.deb"
    subprocess.run(["dpkg-deb", "--root-owner-group", "-Zgzip", "-z6", "--build",
                    root, output / filename], env=dict(os.environ, SOURCE_DATE_EPOCH=str(epoch)),
                   check=True, stdout=subprocess.DEVNULL, timeout=180)


def build(args):
    source = args.candidate.resolve(strict=True)
    commit, target, epoch, version, source_sha = verify_candidate(source)
    arch = target.split("-")[0]
    # Keep development packages below the corresponding RC in both package managers.
    if version.endswith(".dev"):
        version = version.removesuffix(".dev") + "~dev"
    release = f"1.{epoch}.git{commit[:12]}"
    output = args.output.absolute()
    require(not os.path.lexists(output), f"output already exists: {output}")
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="package-stage-", dir=output.parent) as tmp:
        work = Path(tmp)
        built = work / "packages"
        built.mkdir()
        for variant, name in NAMES.items():
            root = work / variant
            stage(source, root, variant, commit, target, epoch, source_sha)
            other = "pkgpod-cli" if name == "pkgpod" else "pkgpod"
            summary = "pkgpod repository " + ("server and CLI" if variant == "server" else "CLI")
            settings = (name, other, summary, version, release, arch, epoch)
            rpm(work, root, built, args.rpm_builder, *settings)
            deb(root, built, *settings)
        sums = [(path, digest(path)) for path in sorted(built.iterdir())]
        output.mkdir()
        for path, _ in sums:
            os.link(path, output / path.name)
        with (output / "SHA256SUMS").open("xb") as stream:
            for path, sha in sums:
                stream.write(f"{sha}  {path.name}\n".encode())
    print(f"Packaged {commit} for {target} in {output}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--rpm-builder", default="pkgpod-local/rpm-fixture:m3")
    try:
        build(parser.parse_args())
    except (OSError, ValueError, KeyError, tarfile.TarError, subprocess.SubprocessError) as error:
        sys.exit(f"linux_package: {error}")
