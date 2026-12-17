#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Decide whether a draft contribution review must be held. Local records only."""

import argparse
from datetime import datetime
import json
from pathlib import Path
import re
import subprocess
import sys

from candidate import ROOT, digest, git, require

AGREEMENT = ROOT / "CONTRIBUTOR-AGREEMENT-0.1.md"
SHA256 = "0c2208fbb702433b3332a2f800350780db80cfcf220c86f646b872c4cf5fbedd"


def account(value):
    require(isinstance(value, str) and value and not any(ch.isspace() for ch in value),
            "missing or invalid account")
    return value.casefold()


def expected(scope, base, head, commits):
    """The reviewer identifies every owner independently of the consent records."""
    require((scope["base"], scope["head"]) == (base, head), "review scope has changed")
    require(isinstance(scope["commits"], dict) and scope["commits"].keys() == commits,
            "review scope must list every commit")
    pairs = set()
    for oid, owners in scope["commits"].items():
        require(isinstance(owners, list) and owners, "missing contributor list")
        for owner in owners:
            pair = (oid, account(owner))
            require(pair not in pairs, "duplicate contributor in review scope")
            pairs.add(pair)
    return pairs


def check(record, commits, *, scope=None, base=None, head=None):
    require(digest(AGREEMENT) == SHA256, "draft 0.1 has changed")
    require(re.fullmatch(r"https://github\.com/shinys000114/pkgpod/pull/[1-9][0-9]*",
                         record["pr"]), "expected a pkgpod pull request")
    require(commits, "empty contribution")
    require(isinstance(record["contributors"], list), "expected contributor records")
    covered = set()
    for item in record["contributors"]:
        require(item["version"] == "0.1" and item["sha256"] == SHA256, "wrong agreement")
        owner = account(item["account"])
        for field in ("evidence", "authority", "third_party_review"):
            require(isinstance(item[field], str) and item[field].strip(), f"missing {field}")
        require(item["explicit_consent"] is True, "consent not recorded")
        try:
            timestamp = datetime.fromisoformat(item["time"])
        except ValueError:
            raise ValueError("invalid consent time") from None
        require(timestamp.tzinfo is not None, "expected timezone")
        ids = item["commits"]
        require(isinstance(ids, list) and ids and set(ids) <= commits, "invalid commit scope")
        for oid in ids:
            require((oid, owner) not in covered, "duplicate contributor record")
            covered.add((oid, owner))
    missing = commits - {oid for oid, _ in covered}
    require(not missing, "uncovered commits: " + ", ".join(sorted(missing)))
    if scope is not None:
        require(scope["pr"] == record["pr"], "different pull request")
        required = expected(scope, base, head, commits)
        gaps = sorted({oid for oid, _ in required - covered})
        require(not gaps, "missing contributor consent for: " + ", ".join(gaps))
        require(required == covered, "review scope omits a recorded contributor")


def unique(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "duplicate record key")
        result[key] = value
    return result


def load(path):
    data = json.loads(path.read_bytes(), object_pairs_hook=unique)
    require(isinstance(data, dict), "expected a JSON object")
    return data


def review(args):
    for oid in (args.base, args.head):
        require(re.fullmatch("[a-f0-9]{40}|[a-f0-9]{64}", oid), "expected full commit ID")
        require(git("cat-file", "-t", oid).strip() == b"commit", "expected a commit")
    require(git("rev-parse", "--is-shallow-repository").strip() == b"false",
            "review needs complete local history")
    commits = set(git("rev-list", args.base + ".." + args.head).decode().splitlines())
    require(args.record is not None, "missing consent record")
    record = load(args.record)
    scope = load(args.scope) if args.scope else None
    check(record, commits, scope=scope, base=args.base, head=args.head)
    return {"status": "ready_for_review" if scope else "record_only",
            "pr": record["pr"], "base": args.base, "head": args.head, "commits": len(commits)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("record", type=Path, nargs="?")
    parser.add_argument("--base", required=True, help="base commit (full ID)")
    parser.add_argument("--head", required=True, help="reviewed PR head (full ID)")
    parser.add_argument("--scope", type=Path, help="separate PR and per-commit contributor list")
    parser.add_argument("--json", action="store_true", help="write the review status to stdout")
    args = parser.parse_args()
    try:
        report = review(args)
    except (KeyError, TypeError, OSError, subprocess.CalledProcessError, UnicodeError):
        report = {"status": "hold", "reason": "missing or unreadable review inputs"}
    except ValueError as error:
        report = {"status": "hold", "reason": str(error)}
    report.update(agreement="0.1", draft=True, merge_authorized=False)
    if args.json:
        print(json.dumps(report, sort_keys=True))
    else:
        print(report["status"], report.get("reason", "Draft 0.1. No legal approval or permission to merge."))
    return int(report["status"] == "hold")


if __name__ == "__main__":
    sys.exit(main())
