-- SPDX-License-Identifier: AGPL-3.0-only
-- Version 4. Releases reference immutable catalog versions. A NULL version
-- represents the empty initial tree (version 0 has no row in versions).
CREATE TABLE releases (
    id INTEGER PRIMARY KEY,
    repo INTEGER NOT NULL REFERENCES repositories,
    generation TEXT NOT NULL CHECK (generation <> ''),
    source_version INTEGER,
    host TEXT NOT NULL CHECK (host <> ''),
    prefix TEXT NOT NULL,
    config TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    active INTEGER NOT NULL DEFAULT 0 CHECK (active IN (0, 1)),
    UNIQUE (repo, generation),
    FOREIGN KEY (repo, source_version) REFERENCES versions
) STRICT;
CREATE UNIQUE INDEX active_release ON releases(repo) WHERE active = 1;
CREATE UNIQUE INDEX active_mount ON releases(host, prefix) WHERE active = 1;

CREATE TABLE release_files (
    release INTEGER NOT NULL REFERENCES releases,
    path TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    size INTEGER NOT NULL CHECK (size >= 0),
    shared_key INTEGER NOT NULL CHECK (shared_key IN (0, 1)),
    PRIMARY KEY (release, path)
) STRICT, WITHOUT ROWID;
CREATE INDEX released_paths ON release_files(path, release);
