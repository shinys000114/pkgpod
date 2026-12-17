#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Bind native installation checks to their exact candidates, then compare both Linux targets."""
import argparse
import csv
import hashlib
import json
import os
from pathlib import Path
import re
import sys
import tarfile
import tomllib

from candidate import ROOT, digest, git, require
from notice_bundle import BUNDLE, sha, verify
import supply

TARGETS = {"amd64": "x86_64-unknown-linux-musl", "arm64": "aarch64-unknown-linux-musl"}
VARIANTS = ("server", "cli")
IMAGES = tomllib.loads((ROOT / "tools/build-pins.toml").read_text())["images"]
HASH = re.compile("[0-9a-f]{64}")


def fingerprint(data):
    return sha(json.dumps(data, sort_keys=True, separators=(",", ":")).encode())


def check_installs(rows, target, commit, products):
    pending = {(image, variant) for image in IMAGES for variant in VARIANTS}
    archives = {}
    for row in rows:
        image, variant = row["image"], row["variant"]
        require((image, variant) in pending, f"unexpected or repeated installation: {image} {variant}")
        pending.remove((image, variant))
        kind = "deb" if image.startswith(("debian:", "ubuntu:")) else "rpm"
        product = products[variant]
        require(row["result"] == "PASS" and row["format"] == kind
                and row["commit"] == commit and row["target"] == target
                and row["binary_sha256"] == product["binary"]
                and row["notice_sha256"] == product["notices"], f"installation mismatch: {image} {variant}")
        package = row["package_sha256"]
        require(HASH.fullmatch(package) and HASH.fullmatch(row["installed_package_sha256"])
                and archives.setdefault((variant, kind), package) == package, "different package build")
        if image == "fedora:45":
            require(row["signing"] == "test-key", "missing RPM signing test")
        else:
            require(row["signing"] == "unsigned" and package == row["installed_package_sha256"],
                    "installed package differs")
    require(not pending, f"missing installations: {sorted(pending)}")
    for variant in VARIANTS:
        for kind in ("deb", "rpm"):
            products[variant][kind] = archives[variant, kind]


def collect(folder, images, installed, inputs):
    commit = git("rev-parse", "HEAD").decode().strip()
    epoch = int(git("show", "-s", "--format=%ct", commit))
    lock = digest(ROOT / "Cargo.lock")
    target = inputs["target"]
    require(target in TARGETS.values() and inputs["commit"] == commit
            and inputs["cargo_lock_sha256"] == lock, "build inputs differ")
    source = folder / f"pkgpod-{commit[:12]}-source.tar.gz"
    source_hash = digest(source)
    products = {}
    manifests = json.loads((images / "IMAGES.json").read_bytes())
    for variant in VARIANTS:
        stem = f"pkgpod-{commit[:12]}-{variant}-{target}"
        path = folder / (stem + ".tar.gz")
        binary = inputs["binary_sha256"][variant]
        with tarfile.open(path, "r:gz") as tar:
            def read(name):
                return tar.extractfile(f"{stem}/{name}").read()

            build = json.loads(read("BUILD.json"))
            require(build["commit"] == commit and build["cargo_lock_sha256"] == lock
                    and build["source_archive"] == source.name and build["source_sha256"] == source_hash
                    and build["target"] == target and build["variant"] == variant
                    and build["sha256"]["pkgpod"] == binary, f"candidate differs: {variant}")
            for name, expected in build["sha256"].items():
                with tar.extractfile(f"{stem}/{name}") as stream:
                    require(hashlib.file_digest(stream, "sha256").hexdigest() == expected,
                            f"member hash mismatch: {name}")
            verify(build, read(BUNDLE), read("REVIEW.json"))
            inventory = supply.inventory(target, variant == "cli")
            if variant == "server":
                bundle = {path: digest for path, digest in inventory["assets"].items()
                          if path.startswith("web/dist/")}
                require(bundle == inputs.get("web_sha256", {}), "tested console changed")
            inventory.update(commit=commit, binary_sha256=binary)
            require(json.loads(read("REVIEW.json")) == inventory, f"wrong dependency graph: {variant}")
            require(json.loads(read("SPDX.json")) == supply.spdx(inventory, binary, commit, epoch),
                    f"wrong SPDX document: {variant}")
        # The preceding image test compares every file in the layer against this candidate.
        image = manifests[variant]
        require(image["target"] == target and image["commit"] == commit and image["binary_sha256"] == binary
                and image["archive"] == stem + ".oci.tar", "wrong image build")
        packages = {key: {field: item[field] for field in ("sha256", "declared", "choice", "notices")}
                    for key, item in inventory["packages"].items() if not item["workspace"]}
        products[variant] = dict(binary=binary, notices=build["sha256"][BUNDLE], archive=digest(path),
                                 oci=digest(images / image["archive"]), packages=len(packages),
                                 terms=fingerprint([inventory["assets"], packages]),
                                 holds=inventory["review"]["AGPL-3.0-only"]["known_holds"])
    with installed.open(newline="") as stream:
        check_installs(csv.DictReader(stream), target, commit, products)
    return dict(commit=commit, target=target, source=source_hash, lock=lock, products=products,
                installations=len(IMAGES)*len(VARIANTS), results=digest(installed), inputs=fingerprint(inputs))


def compare(reports, commit, lock):
    require(set(reports) == set(TARGETS), "need both native Linux targets")
    for arch, target in TARGETS.items():
        row = reports[arch]
        require(row["commit"] == commit and row["lock"] == lock and row["target"] == target,
                f"wrong revision or target: {arch}")
        require(row["installations"] == len(IMAGES)*len(VARIANTS) and set(row["products"]) == set(VARIANTS),
                f"incomplete native run: {arch}")
        require(all(HASH.fullmatch(row[key]) for key in ("source", "results", "inputs")), "missing build hashes")
        for product in row["products"].values():
            require(product["packages"] > 0 and isinstance(product["holds"], list)
                    and all(HASH.fullmatch(product[k]) for k in ("archive", "binary", "notices", "terms",
                                                                  "deb", "rpm", "oci")), "invalid product evidence")
    a, b = reports.values()
    require(a["source"] == b["source"], "source archives differ")
    require(len({r["products"][v]["binary"] for r in reports.values() for v in VARIANTS}) == 4,
            "expected four distinct binaries")
    for variant in VARIANTS:
        for key in ("terms", "packages", "holds"):
            require(a["products"][variant][key] == b["products"][variant][key],
                    f"{variant} {key} differs between targets, review before release")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="action", required=True)
    native = commands.add_parser("collect")
    for key in ("candidate", "images", "installed", "inputs"):
        native.add_argument("--" + key, type=Path, required=True)
    native.add_argument("--github-output", type=Path)
    commands.add_parser("compare", help="read AMD64 and ARM64 job outputs from the environment")
    args = parser.parse_args()
    if args.action == "collect":
        data = collect(args.candidate, args.images, args.installed, json.loads(args.inputs.read_bytes()))
        if args.github_output:
            with args.github_output.open("a") as out:
                print("report=" + json.dumps(data, separators=(",", ":")), file=out)
    else:
        data = {k: json.loads(os.environ[k.upper()]) for k in TARGETS}
        compare(data, git("rev-parse", "HEAD").decode().strip(), digest(ROOT / "Cargo.lock"))
        print("10-1 Linux notices matched. Licensing review and release approval are separate.")
        for variant, product in data["amd64"]["products"].items():
            print(variant, product["packages"], "third-party packages per target")
            for hold in product["holds"]:
                print("Pending review:", hold)
    print(json.dumps(data, sort_keys=True, separators=(",", ":")))


if __name__ == "__main__":
    try:
        main()
    except (KeyError, ValueError, OSError, tarfile.TarError) as error:
        sys.exit(f"Linux notices: {error}")
