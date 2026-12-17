#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Estimate cutover size from explicit local trees and a legacy pkgpod SQLite backup."""

import argparse
from contextlib import closing
import json
import os
from pathlib import Path
import sqlite3
import stat


def legacy(path):
    # Only use a self-contained, offline backup. Immutable connections ignore
    # write-ahead logs, so never silently open an incomplete copy.
    path = path.resolve(strict=True)
    if any(Path(str(path) + suffix).exists() for suffix in ("-wal", "-journal", "-shm")):
        raise ValueError("Use a standalone SQLite backup without live sidecars")
    with closing(sqlite3.connect(path.as_uri() + "?mode=ro&immutable=1", uri=True)) as db:
        db.execute("PRAGMA query_only=ON")
        db.execute("PRAGMA trusted_schema=OFF")
        tables = {row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if not {"repos", "versions", "catalog", "cache"} <= tables:
            raise ValueError("Expected a legacy pkgpod engine database backup")
        # Select only aggregate fields, never export settings, addresses, keys or paths.
        rows = db.execute("""
            SELECT id, format, kind, json_array_length(settings,'$.dists'),
                   json_array_length(settings,'$.components'),
                   json_array_length(settings,'$.architectures'),
                   (SELECT count(*) FROM versions WHERE repo=r.id)
            FROM repos r ORDER BY id""")
        result = []
        for repo, fmt, kind, suites, comps, arches, versions in rows:
            item = dict(id=repo, format=fmt, kind=kind, versions=versions,
                        configured_suites=suites, configured_components=comps,
                        configured_architectures=arches)
            for table in ("catalog", "cache"):
                count, size, largest = db.execute(
                    f"SELECT count(*), coalesce(sum(size),0), coalesce(max(size),0) "
                    f"FROM {table} WHERE repo=?", (repo,)).fetchone()
                item[table] = dict(rows=count, logical_bytes=size, largest_bytes=largest)
            if "jobs" in tables:
                item["last_sync_seconds"] = next((r[0] for r in db.execute(
                    "SELECT finished-started FROM jobs WHERE repo=? AND kind='sync' AND state='ok' "
                    "AND started IS NOT NULL AND finished>=started ORDER BY id DESC LIMIT 1",
                    (repo,))), None)
            result.append(item)
        return dict(database_bytes=path.stat().st_size, repositories=result)


def tree(root, apt):
    if root.is_symlink() or not root.is_dir():
        raise ValueError("Expected a local directory")
    device = root.stat().st_dev
    pending = [(root, 0)]
    files = size = largest = skipped = depth = path_bytes = directories = 0
    suites = targets = 0
    while pending:
        current, level = pending.pop()
        directories += 1
        depth = max(depth, level)
        with os.scandir(current) as entries:
            for entry in entries:
                info = entry.stat(follow_symlinks=False)
                if info.st_dev != device or stat.S_ISLNK(info.st_mode):
                    skipped += 1
                    continue
                path = Path(entry.path)
                if stat.S_ISDIR(info.st_mode):
                    if apt and current == root / "dists":
                        suites += 1
                    if apt and root / "dists" in path.parents and (
                            entry.name.startswith("binary-") or entry.name == "source"):
                        targets += 1
                    pending.append((path, level + 1))
                elif stat.S_ISREG(info.st_mode):
                    if apt and root / "pool" not in path.parents:
                        continue
                    files += 1
                    path_bytes += len(os.fsencode(path.relative_to(root)))
                    size += info.st_size
                    largest = max(largest, info.st_size)
                else:
                    skipped += 1
    flags = []
    if skipped:
        flags.append("incomplete_walk")
    if not files:
        flags.append("no_files_counted")
    if largest > 10 << 30:
        flags.append("object_size")
    if files > (1_000_000 if apt else 100_000):
        flags.append("file_count")
    if path_bytes > (128 if apt else 32) << 20:
        flags.append("path_bytes")
    if apt and (suites > 128 or targets > 4096 or not suites):
        flags.append("suite_layout")
    if not apt and (directories > 4096 or depth > 16):
        flags.append("directory_layout")
    volume = os.statvfs(root)
    data = dict(scope="pool" if apt else "all", files=files, logical_bytes=size,
                largest_bytes=largest, path_bytes=path_bytes, directories=directories,
                max_depth=depth, skipped=skipped, free_bytes=volume.f_bavail * volume.f_frsize,
                review=flags)
    if apt:
        data.update(suite_directories=suites, index_directories=targets)
    return data


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--legacy-backup", type=Path)
    parser.add_argument("--apt-tree", type=Path, action="append", default=[])
    parser.add_argument("--files-tree", type=Path, action="append", default=[])
    args = parser.parse_args()
    if not (args.legacy_backup or args.apt_tree or args.files_tree):
        parser.error("Provide a backup or a mirror tree")
    try:
        report = dict(version=1, apt=[tree(p, True) for p in args.apt_tree],
                      files=[tree(p, False) for p in args.files_tree])
        if args.legacy_backup:
            report["legacy"] = legacy(args.legacy_backup)
    except (OSError, sqlite3.Error, ValueError) as error:
        parser.error(str(error))
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
