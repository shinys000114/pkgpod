#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Package two prebuilt pkgpod variants and a complete committed source tree locally.

Requires Python 3.11+, Git, cached locked Cargo dependencies and readelf on Linux.
Use binaries built from --commit with the supplied Rust target. The caller supplies
that association. This tool never runs the binaries, builds code or publishes.
GNU/Linux archives need compatible host glibc. Inspect BUILD.json before deploying.
"""

import argparse
from contextlib import contextmanager
import gzip
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile

ROOT = Path(__file__).resolve().parents[1]
ENV = dict(os.environ, GIT_NO_LAZY_FETCH="1", GIT_OPTIONAL_LOCKS="0", LC_ALL="C",
           CARGO_NET_OFFLINE="true")
GLIBC_NOTE = ("GNU/Linux requires compatible host glibc. The highest observed GLIBC symbol "
              "version is not a distribution compatibility guarantee. Test on the target host.")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def git(*args):
    return subprocess.check_output(["git", *args], cwd=ROOT, env=ENV)


def digest(file):
    with file.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


@contextmanager
def compressed(path):
    # Suppress both the local output filename and the wall clock in gzip headers.
    with path.open("xb") as raw, gzip.GzipFile(filename="", mode="wb", fileobj=raw,
                                              mtime=0, compresslevel=6) as stream:
        yield stream


def source_archive(commit, scratch, output):
    prefix = f"pkgpod-{commit[:12]}-source"
    archive = output / f"{prefix}.tar.gz"
    raw = scratch / "source.tar"
    git("-c", "tar.umask=0022", "archive", "--format=tar", f"--prefix={prefix}/",
        f"--output={raw}", commit)
    with raw.open("rb") as src, compressed(archive) as dest:
        shutil.copyfileobj(src, dest)

    # Verify every tracked path, mode and Git blob ID. In particular, export-ignore,
    # export-subst and missing submodule contents must not silently shrink the source.
    expected = {}
    for entry in git("ls-tree", "-rz", commit).split(b"\0")[:-1]:
        metadata, path = entry.split(b"\t", 1)
        mode, kind, oid = metadata.decode().split()
        require(kind == "blob" and mode in ("100644", "100755"), f"unsupported source entry {path!r}")
        expected[os.fsdecode(path)] = (int(mode, 8) & 0o777, oid)
    source = scratch / prefix
    with tarfile.open(archive, "r:gz") as tar:
        require(tar.pax_headers.get("comment") == commit, "source revision mismatch")
        for member in tar:
            if member.isdir():
                continue
            relative = member.name.removeprefix(prefix + "/")
            require(member.isreg() and relative != member.name and relative in expected
                    and not Path(relative).is_absolute() and ".." not in Path(relative).parts,
                    f"unexpected source entry {member.name}")
            mode, oid = expected.pop(relative)
            data = tar.extractfile(member).read()
            blob = hashlib.new("sha1" if len(oid) == 40 else "sha256")
            blob.update(f"blob {len(data)}\0".encode())
            blob.update(data)
            require(blob.hexdigest() == oid and member.mode == mode, f"source mismatch {relative}")
            file = source / relative
            file.parent.mkdir(parents=True, exist_ok=True)
            with file.open("xb") as stream:
                stream.write(data)
    require(not expected, f"missing source entries: {sorted(expected)[:5]}")
    return archive, source


def runtime(binary, target):
    if "-linux-" not in target:
        return {}
    with binary.open("rb") as stream:
        header = stream.read(20)
    require(header.startswith(b"\x7fELF") and len(header) == 20, f"expected Linux ELF: {binary}")
    machine = int.from_bytes(header[18:20], "little" if header[5] == 1 else "big")
    expected = {"x86_64": 62, "aarch64": 183}.get(target.split("-")[0])
    require(expected is None or machine == expected, f"wrong architecture for {target}: {binary}")
    versions = subprocess.check_output(
        ["readelf", "--wide", "--version-info", binary], env=ENV, text=True,
    )
    symbols = re.findall(r"Name: GLIBC_([0-9]+(?:\.[0-9]+)+)\b", versions)
    if "-linux-musl" in target:
        require(not symbols, f"glibc references in musl build: {binary}")
    if "-linux-gnu" not in target:
        return {}
    highest = max(symbols, key=lambda s: tuple(map(int, s.split("."))), default=None)
    return {"glibc_highest_symbol_version": highest, "runtime_note": GLIBC_NOTE}


def binary_archive(variant, binary, target, commit, epoch, source, src_archive, output, work):
    name = f"pkgpod-{commit[:12]}-{variant}-{target}"
    archive = output / f"{name}.tar.gz"
    work.mkdir()
    notices = work / "THIRD-PARTY-NOTICES.txt"
    cmd = [sys.executable, "-B", "tools/notices.py", "--target", target]
    if variant == "cli":
        cmd.append("--client-only")
    with notices.open("xb") as stream:
        subprocess.run(cmd, cwd=source, env=ENV, check=True, stdout=stream)
    require(notices.stat().st_size, "empty third-party notices")

    executable = "pkgpod.exe" if "-windows-" in target else "pkgpod"
    members = {executable: binary, "LICENSE": source / "LICENSE",
               "THIRD-PARTY.md": source / "THIRD-PARTY.md", notices.name: notices}
    # Older commits predate the product inventory. Reproduce their exact
    # payload instead of describing them with today's graph or policies.
    if (source / "tools/supply.py").is_file():
        subprocess.run([sys.executable, "-B", "tools/supply.py", *cmd[3:],
                        "--binary", binary, "--commit", commit, "--epoch", str(epoch),
                        "--output", work], cwd=source, env=ENV, check=True)
        members.update({name: work / name for name in ("SPDX.json", "REVIEW.json")})
    hashes = {key: digest(file) for key, file in members.items()}
    info = {
        "variant": variant, "target": target, "commit": commit,
        "source_archive": src_archive.name, "source_sha256": digest(src_archive),
        "cargo_lock_sha256": digest(source / "Cargo.lock"), "sha256": hashes,
        **runtime(binary, target),
    }
    manifest = work / "BUILD.json"
    manifest.write_bytes((json.dumps(info, sort_keys=True, indent=2) + "\n").encode())
    members[manifest.name] = manifest
    hashes[manifest.name] = digest(manifest)

    with compressed(archive) as stream, tarfile.open(fileobj=stream, mode="w|",
                                                    format=tarfile.PAX_FORMAT) as tar:
        for key, file in sorted(members.items()):
            member = tarfile.TarInfo(f"{name}/{key}")
            member.mode = 0o755 if key == executable else 0o644
            member.mtime = epoch
            member.size = file.stat().st_size
            with file.open("rb") as contents:
                tar.addfile(member, contents)

    with tarfile.open(archive, "r:gz") as tar:
        for member in tar:
            key = member.name.removeprefix(name + "/")
            require(member.isreg() and member.name != key and key in hashes
                    and member.mode == (0o755 if key == executable else 0o644)
                    and member.mtime == epoch, f"unexpected member {member.name}")
            actual = hashlib.file_digest(tar.extractfile(member), "sha256").hexdigest()
            require(actual == hashes.pop(key), f"archive content mismatch: {key}")
    require(not hashes, f"missing members: {sorted(hashes)}")
    return archive


def package(args):
    require(re.fullmatch(r"[a-zA-Z0-9_]+(?:-[a-zA-Z0-9_.]+){2,}", args.target), "invalid target")
    commit = git("rev-parse", "--verify", "--end-of-options", args.commit + "^{commit}").decode().strip()
    epoch = int(git("show", "-s", "--format=%ct", commit))
    binaries = {"server": args.server_bin.resolve(strict=True), "cli": args.client_bin.resolve(strict=True)}
    for path in binaries.values():
        require(path.is_file() and path.stat().st_size > 0, f"empty or missing binary {path}")
    require(digest(binaries["server"]) != digest(binaries["cli"]), "expected two distinct binaries")
    output = args.output.absolute()
    if args.verify:
        require(output.is_dir() and not output.is_symlink(), f"expected candidate directory {output}")
    else:
        require(not os.path.lexists(output), f"output already exists: {output}")
        output.parent.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory(prefix=".candidate-", dir=output.parent) as tmp:
        scratch = Path(tmp)
        staged = scratch / "dist"
        staged.mkdir()
        src_archive, source = source_archive(commit, scratch, staged)
        # The source archive remains exactly the tracked tree. The dependency
        # report runs in an extracted copy, which needs the same ignored Vite
        # output that was embedded into the tested server.
        bundle = ROOT / "web/dist"
        if (source / "web/pnpm-lock.yaml").is_file():
            if os.environ.get("PKGPOD_REQUIRE_WEB"):
                require((bundle / "index.html").is_file(), "missing tested console")
            if bundle.is_dir():
                require(commit == git("rev-parse", "HEAD").decode().strip(),
                        "use the requested checkout and its tested console")
                require(not bundle.is_symlink() and all(not p.is_symlink()
                        and (p.is_file() or p.is_dir()) for p in bundle.rglob("*")),
                        "unexpected console entry")
                shutil.copytree(bundle, source / "web/dist")
        archives = [src_archive]
        for variant, binary in binaries.items():
            archives.append(binary_archive(variant, binary, args.target, commit, epoch, source,
                                           src_archive, staged, scratch / variant))
        sums = {p.name: digest(p) for p in sorted(archives)}
        checksums = "".join(f"{sha}  {name}\n" for name, sha in sums.items()).encode()
        if not args.verify:
            # Reserve a new directory only after all three archives pass. Link
            # exclusively on this filesystem and publish SHA256SUMS last.
            output.mkdir()
            for archive in archives:
                os.link(archive, output / archive.name)
            with (output / "SHA256SUMS").open("xb") as stream:
                stream.write(checksums)
        # Verification rebuilds trusted expectations from the original inputs.
        # Do not extract or trust an existing directory's own checksums.
        require({p.name for p in output.iterdir()} == set(sums) | {"SHA256SUMS"},
                "unexpected or missing candidate files")
        for name, sha in {**sums, "SHA256SUMS": hashlib.sha256(checksums).hexdigest()}.items():
            path = output / name
            require(path.is_file() and not path.is_symlink() and digest(path) == sha,
                    f"candidate mismatch: {name}")
        print(f"Verified {commit} for {args.target} in {output}")
        if "-linux-gnu" in args.target:
            print(GLIBC_NOTE)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--server-bin", type=Path, required=True, help="server + CLI binary")
    parser.add_argument("--client-bin", type=Path, required=True, help="CLI-only binary")
    parser.add_argument("--target", required=True, help="Rust target triple")
    parser.add_argument("--commit", required=True, help="local trusted Git commit of both builds")
    parser.add_argument("--output", type=Path, required=True, help="new output directory")
    parser.add_argument("--verify", action="store_true", help="check an existing directory against the inputs")
    try:
        package(parser.parse_args())
    except (OSError, ValueError, tarfile.TarError, subprocess.CalledProcessError) as error:
        sys.exit(f"candidate: {error}")
