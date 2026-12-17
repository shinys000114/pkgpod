#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Compare two offline public catalog exports during a write freeze."""

import argparse
import hashlib
import json
from pathlib import Path
import sys


def load(directory, name):
    rows = json.loads((directory / (name + ".json")).read_text(encoding="utf-8"))
    if not isinstance(rows, list) or not all(isinstance(r, dict) for r in rows):
        raise ValueError(f"{name}.json must contain a JSON array of records")
    return rows


def digest(value):
    # Never print source URLs, key material or upstream error details.
    return hashlib.sha256(json.dumps(value, sort_keys=True).encode()).hexdigest()


def catalog(directory):
    result = {}
    for row in load(directory, "distributions"):
        name, config = row["repo"], row["config"]
        if not isinstance(name, str) or not name or name in result:
            raise ValueError("missing or duplicate publication name")
        if not isinstance(config, dict) or not config.keys() >= {
                "host", "prefix", "version", "format", "suite", "components", "architectures",
                "key", "host_key", "repo_key", "central_key"}:
            raise ValueError(f"{name}: incomplete publication")
        result[name] = dict(config=config, fingerprint=row["fingerprint"],
                            generation=row["generation"], mode="hosted")
    if not result:
        raise ValueError("no public distributions in export")
    for kind in ("sources", "groups"):
        for row in load(directory, kind):
            group = kind == "groups"
            spec = row["preview"]["input"] if group else row["input"]
            name = spec["name"]
            item = result.get(name)
            if not item or item["mode"] != "hosted":
                raise ValueError(f"{name}: missing or ambiguous publication")
            if group:
                if row["distribution"]["repo"] != name or not spec["members"]:
                    raise ValueError(f"{name}: inconsistent group export")
                item.update(mode="group", group=digest(spec))
            else:
                if spec["mode"] not in ("mirror", "proxy") or not spec["url"]:
                    raise ValueError(f"{name}: invalid source export")
                if row["last_error"]:
                    raise ValueError(f"{name}: unresolved source error")
                item.update(mode=spec["mode"], source=digest(spec), files=row["files"],
                            bytes=row["bytes"], source_version=row["version"])
    return result


def compare(before, after):
    for name in sorted(before.keys() | after.keys()):
        if name not in after:
            yield f"{name}: missing"
        elif name not in before:
            yield f"{name}: unexpected"
        else:
            old, new = before[name], after[name]
            for key in sorted(old.keys() | new.keys()):
                if key == "config":
                    for field in sorted(old[key].keys() | new[key].keys()):
                        if old[key].get(field) != new[key].get(field):
                            yield f"{name}: config.{field} changed"
                elif old.get(key) != new.get(key):
                    yield f"{name}: {key} changed"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("before", type=Path)
    parser.add_argument("after", type=Path)
    args = parser.parse_args()
    try:
        before = catalog(args.before)
        after = catalog(args.after)
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as error:
        parser.error(f"invalid cutover export: {error}")
    changes = list(compare(before, after))
    if changes:
        print(*changes, sep="\n", file=sys.stderr)
        return 1
    print(f"Matched {len(before)} publications. Verify served paths and data separately.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
