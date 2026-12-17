# SPDX-License-Identifier: AGPL-3.0-only
"""Compare packaged third-party text with the matching offline inventory."""

import hashlib
import json
import re

from candidate import require

BUNDLE = "THIRD-PARTY-NOTICES.txt"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def verify(build, payload, inventory):
    """Check the built bytes, every declared text, and links to earlier copies.

    Inventory JSON sorts object keys. Read paths in the bundle's actual order,
    including extra licence texts following a version-specific supplement.
    """
    review = json.loads(inventory)
    for field in ("target", "variant", "commit", "cargo_lock_sha256"):
        require(review[field] == build[field], f"notice inventory differs: {field}")
    hashes = build["sha256"]
    require(sha(inventory) == hashes["REVIEW.json"] and sha(payload) == hashes[BUNDLE]
            and review["binary_sha256"] == hashes["pkgpod"], "notice build hash mismatch")

    variant = {"server": "server + CLI", "cli": "CLI"}[build["variant"]]
    title = f"pkgpod ({variant}, {build['target']}) — third-party notices\n".encode()
    intro, *sections = re.split(rb"\n={72}\n(?=[^\n]+\nLicence: )", payload)
    if build["variant"] == "server":
        require(intro.startswith(title + b"\n")
                and sha(intro[len(title) + 1:]) == review["assets"]["notices/aptly.txt"],
                "missing or changed aptly notice")
    else:
        require(intro == title, "unexpected CLI notice header")

    packages = [item for _, item in sorted(review["packages"].items()) if not item["workspace"]]
    require(len(sections) == len(packages) > 0, "notice package count differs")
    seen = {}
    for item, section in zip(packages, sections):
        label = f"{item['name']} {item['version']}"
        heading = f"{label}\nLicence: {item['declared']}\n".encode()
        if item["name"] == "libsqlite3-sys":
            heading += b"Bundled SQLite is in the public domain (sqlite3/sqlite3.c).\n"
        paths = item["notices"]
        require(paths, f"no inventory texts for {label}")
        names = b"|".join(re.escape(path.encode()) for path in paths)
        header, *parts = re.split(rb"\n(" + names + rb")(?=\n\n|: identical to )", section)
        require(header == heading, f"notice heading differs for {label}")
        require(sorted(parts[::2]) == sorted(path.encode() for path in paths),
                f"notice paths differ for {label}")
        for name, body in zip(parts[::2], parts[1::2]):
            path = name.decode()
            expected = paths[path]
            if expected in seen:
                require(body == f": identical to {seen[expected]}\n".encode(),
                        f"incorrect notice reference for {label} / {path}")
            else:
                require(body.startswith(b"\n\n") and body.endswith(b"\n")
                        and sha(body[2:-1]) == expected, f"notice text differs for {label} / {path}")
                seen[expected] = f"{label} / {path}"
