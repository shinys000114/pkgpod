#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Generate the notice bundle for one locked pkgpod build without network I/O."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
# Upstreams use both LICENSE-MIT and MIT-LICENSE (e.g. yaml-rust2).
NOTICE = re.compile(r"(?:^|[-._])(?:licen[cs]e|unlicense|copying|copyright|notice)(?:$|[-._])", re.I)


def cargo(*args):
    return subprocess.check_output(
        ["cargo", *args, "--locked", "--offline", "--color", "never"], cwd=ROOT
    ).decode("utf-8")


def build_graph(target, client_only):
    # Cargo metadata resolves features for every workspace member. Ask tree
    # separately which packages are normal dependencies of this exact build.
    flags = ["--no-default-features"] if client_only else []
    tree = cargo(
        "tree", "-p", "pkgpod", "--target", target, *flags, "--edges",
        "normal,no-proc-macro", "--charset", "ascii", "--format", "{p}|{f}",
    )
    graph = json.loads(cargo(
        "metadata", "--format-version", "1", "--filter-platform", target, *flags,
    ))
    packages = {}
    for package in graph["packages"]:
        key = (package["name"], "v" + package["version"])
        if key in packages:
            raise SystemExit(f"ambiguous dependency {key}, check sources")
        packages[key] = package
    # Indentation preserves edges to repeated (*) nodes. Use the selected
    # target's features, not metadata's workspace-wide unification.
    nodes, stack = {}, []
    for line in tree.splitlines():
        label, features = line.removesuffix(" (*)").rsplit("|", 1)
        prefix = re.match(r"(?:[| ]   )*(?:[|`]-- )?", label)[0]
        depth = len(prefix) // 4
        key = tuple(label[len(prefix):].split()[:2])
        if key not in packages or depth > len(stack):
            raise SystemExit(f"unexpected cargo dependency: {line}")
        package = packages[key]
        ident = " ".join(key)
        node = nodes.setdefault(ident, dict(package=package,
            workspace=package["id"] in graph["workspace_members"],
            via=set(), features=set(), path=stack[:depth] + [ident]))
        if depth:
            node["via"].add(stack[depth - 1])
        node["features"].update(filter(None, features.split(",")))
        stack[depth:] = [ident]
    return dict(sorted(nodes.items()))


def dependencies(target, client_only):
    for node in build_graph(target, client_only).values():
        if not node["workspace"]:
            yield node["package"]


# The release commit's complete tree has no LICENSE. Its original manifest,
# README and all 37 Rust blobs were compared with the published crate.
CX448 = {
    "commit": "58785c9ea154f646d03ccec4185f0a1ffa1c67e5",
    "tree": "6685b0972f2c6e9236d02013675dfe628318c8a1",
    "crate_sha256": "b4c0cf476284b03eb6c10e78787b21c7abb7d7d43cb2f02532ba6b831ed892fa",
    "sources_sha256": "8f5e9b2bc26da00b5db28cdca660e9555951b1b88d190c036268d2b35370820b",
    "standalone_license": False,
    "reference_revisions": {
        "crate-crypto/x448": "b134ae68d1181adc1b0f05eba6ccfdcc9c9905a4",
        "RustCrypto/elliptic-curves": "363ed9dc5a8d2184d6e96927755c958ed7480e6b",
        "pornin/crrl": "4cc7cbbe8796ee8d459b815d81318603279879e4",
        "dalek-cryptography/curve25519-dalek": "fbf1fb5339b22eaf9925e520c90f1821f79ef5db",
    },
    "supplement_sha256": "5e2c3a5aefbd95daf6878fcebe2ee2a37eebca10bcb5a81f8d84724f599b0ab8",
    "additional_texts": {
        "cx448-crrl.txt": "d06f9a7ebc5b45b87679dd1804eb3f0ed3b21df434f3289cbea66e43a3866ae6",
        "cx448-curve25519-dalek.txt": "cca0bd3c4fcdba74145ef9d49c62337e2c9fbf9368288f11d0547f1b0273219f",
        "cx448-ed25519-dalek.txt": "7a313964a6e050794d2ad57f4863c11f6bbe055c0ae6ce2cf3b9fc45150bada3",
        "cx448-x25519-dalek.txt": "bebc725b8cb1ba1ed1798cb505cf31bf9bce4cbe942baf358b642666ba8186bd",
    },
    "terms": "SPDX license-list-data v3.26.0 BSD-3-Clause",
    "terms_sha256": "70435d703f5e4bdca9a1fa6b9291501b0dd850d2ad5457b491ce936217b1e063",
}


def check_cx448(directory, data):
    vcs = json.loads((directory / ".cargo_vcs_info.json").read_bytes())
    if (vcs.get("git", {}).get("sha1") != CX448["commit"] or vcs.get("path_in_vcs") != ""
            or CX448["commit"].encode() not in data):
        raise SystemExit("cx448: review upstream revision")
    sources = {"Cargo.toml": directory / "Cargo.toml.orig", "README.md": directory / "README.md"}
    sources.update((p.relative_to(directory).as_posix(), p)
                   for p in (directory / "src").rglob("*") if p.is_file())
    # SHA-256 of sorted sha256sum lines using the upstream paths.
    rows = "".join(f"{hashlib.sha256(sources[k].read_bytes()).hexdigest()}  {k}\n"
                   for k in sorted(sources))
    if hashlib.sha256(rows.encode()).hexdigest() != CX448["sources_sha256"]:
        raise SystemExit("cx448: source differs from reviewed upstream files")
    count = 0
    paragraphs = data.decode().split("\n\n")
    for path, source in sources.items():
        if not path.endswith(".rs"):
            continue
        headers = [line[3:] for line in source.read_text(encoding="utf-8").splitlines()
                   if line.startswith("// Copyright")]
        if headers:
            count += len(headers)
            if not any(block.startswith(path + "\n") and block.endswith("\n".join(headers))
                       for block in paragraphs):
                raise SystemExit(f"cx448: missing attribution for {path}")
    # Compare all three clauses and the disclaimer, ignoring line wrapping.
    _, start, rest = data.partition(b"Redistribution and use")
    terms = b" ".join((start + rest).split())
    if count != 4 or hashlib.sha256(terms).hexdigest() != CX448["terms_sha256"]:
        raise SystemExit("cx448: review source headers and BSD terms")
    if (hashlib.sha256(data).hexdigest() != CX448["supplement_sha256"]
            or any(ref.encode() not in data for ref in CX448["reference_revisions"].values())):
        raise SystemExit("cx448: review derivative credits and reference revisions")


def cx448_texts(directory, path, data):
    check_cx448(directory, data)
    texts = [(path, data)]
    for name, expected in CX448["additional_texts"].items():
        extra, body = supplement(name)
        if hashlib.sha256(body).hexdigest() != expected:
            raise SystemExit(f"cx448: changed attribution text: {name}")
        texts.append((extra, body))
    return texts


def check_qrcodegen(directory, data):
    # 1.8.0 carries the full MIT notice in the first block comment.
    raw = (directory / "src/lib.rs").read_bytes()
    header, end, _ = raw.partition(b"*/")
    text = b"\n".join(line.removeprefix(b" * ").rstrip()
                      for line in header.splitlines()[1:]).rstrip() + b"\n"
    expected = "f923540aad0c2c36a00895a141eedd086868282775a377e2f060cf9d2bf5b3df"
    if (not end or not raw.startswith(b"/*") or text != data
            or hashlib.sha256(text).hexdigest() != expected):
        raise SystemExit("qrcodegen: review Project Nayuki attribution and MIT notice")


# The corresponding crates.io tarballs contain no standalone licence file.
# Bind each supplement to the exact published version and declared terms.
SUPPLEMENTS = {
    ("bitfields", "1.0.3"): "MIT",
    ("crc24", "0.1.6"): "MIT/Apache-2.0",
    ("crypto-glue", "0.2.3"): "MPL-2.0",
    ("cx448", "0.1.1"): "BSD-3-Clause",
    ("kbkdf", "0.1.0-rc.1"): "MIT OR Apache-2.0",
    ("qrcodegen", "1.8.0"): "MIT",
    ("webauthn-attestation-ca", "0.6.3"): "MPL-2.0",
    ("webauthn-rs", "0.6.3"): "MPL-2.0",
    ("webauthn-rs-core", "0.6.3"): "MPL-2.0",
    ("webauthn-rs-proto", "0.6.3"): "MPL-2.0",
}


def supplement(filename):
    path = Path("notices") / filename
    data = (ROOT / path).read_bytes()
    if not data.strip():
        raise SystemExit(f"empty notice: {path}")
    return path, data


def texts(package):
    directory = Path(package["manifest_path"]).parent
    paths = {
        p.relative_to(directory) for p in directory.rglob("*")
        if p.is_file() and NOTICE.search(p.name)
    }
    if file := package["license_file"]:
        paths.add((directory / file).resolve().relative_to(directory))
    if not paths:
        name, version = package["name"], package["version"]
        if (package["source"] != "registry+https://github.com/rust-lang/crates.io-index"
                or (name, version) not in SUPPLEMENTS
                or package["license"] != SUPPLEMENTS[name, version]):
            raise SystemExit(f"{name} {version}: missing licence text, review source headers")
        path, data = supplement(f"{name}-{version}.txt")
        if name == "cx448":
            yield from cx448_texts(directory, path, data)
            return
        elif name == "qrcodegen":
            check_qrcodegen(directory, data)
        yield path, data
        if package["license"] == "MPL-2.0":
            # Each notice gives source access under §3.2. Share the full text.
            yield supplement("MPL-2.0.txt")
        elif name == "kbkdf":
            yield supplement("Apache-2.0.txt")
        return
    for path in sorted(paths):
        data = (directory / path).read_bytes()
        if not data.strip():
            raise SystemExit(f"{package['name']}: empty {path}")
        yield path, data


def notices(target, client_only):
    variant = "CLI" if client_only else "server + CLI"
    sections = [f"pkgpod ({variant}, {target}) — third-party notices\n".encode()]
    if not client_only:
        # The Debian index compiler retains the historical aptly attribution.
        _, aptly = supplement("aptly.txt")
        sections.extend([b"\n", aptly])
    seen = {}
    for package in dependencies(target, client_only):
        label = f"{package['name']} {package['version']}"
        licence = package["license"] or package["license_file"]
        if not licence:
            raise SystemExit(f"{label}: no licence declared")
        sections.append(f"\n{'=' * 72}\n{label}\nLicence: {licence}\n".encode())
        if package["name"] == "libsqlite3-sys":
            sections.append(b"Bundled SQLite is in the public domain (sqlite3/sqlite3.c).\n")
        for path, data in texts(package):
            digest = hashlib.sha256(data).digest()
            if digest in seen:
                sections.append(f"\n{path}: identical to {seen[digest]}\n".encode())
            else:
                sections.extend([f"\n{path}\n\n".encode(), data, b"\n"])
                seen[digest] = f"{label} / {path}"
    if not seen:
        raise SystemExit("empty dependency graph")
    return b"".join(sections)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", required=True, help="Rust target triple")
    parser.add_argument("--client-only", action="store_true", help="pkgpod --no-default-features")
    args = parser.parse_args()
    sys.stdout.buffer.write(notices(args.target, args.client_only))
