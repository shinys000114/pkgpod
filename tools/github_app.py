#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Prepare an offline installation inventory, or constrain a trusted runner selection."""
import argparse
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from github_session import parse, require


def inventory(args):
    app = parse(args.installation.read_bytes())
    repositories = []
    expected = None
    require(bool(args.page) != args.removed, "provide the full set of repository pages or --removed")
    for page in args.page or []:
        data = parse(page.read_bytes())
        if expected is None:
            expected = data["total_count"]
        require(expected == data["total_count"] <= 1000, "repository count changed or exceeds 1000")
        repositories.extend({key: repo[key] for key in ("id", "full_name", "private")}
                            for repo in data["repositories"])
    require(args.removed or len(repositories) == expected, "incomplete installation inventory")
    require(len({r["id"] for r in repositories}) == len(repositories), "repeated repository")
    state = "removed" if args.removed else "suspended" if app.get("suspended_at") else "active"
    return dict(installation=app["id"], app_id=app["app_id"], bot_id=args.bot_id,
                account=app["account"]["login"], state=state, events=args.events,
                repositories=repositories)


def restrict(view, installation, source, local, project):
    """Apply the intersection of a reviewed snapshot and the runner's local policy."""
    remote = view["inventory"]
    require(view["enabled"] is True and remote["state"] == "active" and
            remote["installation"] == installation and remote["app_id"] == local["app_id"] and
            remote["bot_id"] == local["bot_id"], "installation disabled or changed")
    repos = [r for r in remote["repositories"] if r["id"] == project["id"] and r["full_name"] == source]
    targets = [t for t in view["targets"] if t["repository_id"] == project["id"]]
    require(len(repos) == len(targets) == 1 and project["pkgpod"] not in view["unavailable"],
            "repository is not selected or unavailable")
    target = targets[0]
    require(target["pkgpod"] == project["pkgpod"] and target["workflow_id"] == project["workflow_id"],
            "target or workflow changed")
    features = [key for key in project["features"] if key in target["features"]]
    require(features, "no enabled feature in common")
    return dict(project, features=features), repos[0]["private"]


def report(project, sequence):
    require(project.selection and project.args.mode == "status" and sequence and sequence > 0,
            "reports require status mode, --selection and a positive --sequence")
    latest = {}
    for kind, _, result, _ in project.history(current_policy=True):
        if kind in project.features:
            latest[kind] = result["status"]
    states = {"passed": "ok", "pinned": "ok", "matched": "ok", "applied": "ok", "success": "ok",
              "frozen": "ok", "expired": "ok", "queued": "queued", "rate-limited": "rate-limited",
              "blocked": "blocked", "transport-error": "transport-error",
              "github-unavailable": "transport-error", "pending": "pending", "ready": "pending",
              "accepted-unconfirmed": "pending", "in_progress": "pending", "superseded": "pending"}
    require(latest, "no recorded work for this selection")
    updates = [dict(repository_id=project.repo_id, feature=kind, sequence=sequence,
                    state=states.get(value, "failed")) for kind, value in sorted(latest.items())]
    return dict(base=project.selection["revision"], installation=project.args.installation, updates=updates)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--installation", type=Path, required=True, help="Saved installation metadata JSON")
    parser.add_argument("--page", type=Path, action="append", help="One saved installation/repositories page")
    parser.add_argument("--bot-id", required=True, type=int)
    parser.add_argument("--events", action="store_true", help="A separate event relay is configured")
    parser.add_argument("--removed", action="store_true")
    try:
        print(json.dumps(inventory(parser.parse_args()), sort_keys=True))
    except (ValueError, OSError, KeyError, TypeError) as error:
        sys.exit(f"GitHub inventory: {error}")


if __name__ == "__main__":
    main()
