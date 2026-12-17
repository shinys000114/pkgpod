-- SPDX-License-Identifier: AGPL-3.0-only
-- Ids are internal. Published version numbers are local to the repository.
CREATE TABLE repositories (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL UNIQUE CHECK (name <> ''),
    head INTEGER NOT NULL DEFAULT 0 CHECK (head >= 0)
) STRICT;

-- A completed request need not produce a new version (an identical upload).
-- The fingerprint includes the operation, prerequisites and content references.
CREATE TABLE jobs (
    repo INTEGER NOT NULL REFERENCES repositories,
    request_id TEXT NOT NULL CHECK (request_id <> ''),
    fingerprint BLOB NOT NULL CHECK (length(fingerprint) = 32),
    version INTEGER NOT NULL CHECK (version >= 0),
    created_at INTEGER NOT NULL,
    rollback_from INTEGER,
    PRIMARY KEY (repo, request_id)
) STRICT, WITHOUT ROWID;

CREATE TABLE versions (
    repo INTEGER NOT NULL,
    version INTEGER NOT NULL CHECK (version > 0),
    request_id TEXT NOT NULL,
    PRIMARY KEY (repo, version),
    FOREIGN KEY (repo, request_id) REFERENCES jobs
) STRICT, WITHOUT ROWID;

-- [version, until) is the validity interval of a path. A NULL digest records
-- deletion. Closing an interval never changes any already published snapshot.
CREATE TABLE entries (
    repo INTEGER NOT NULL,
    path TEXT NOT NULL CHECK (path <> ''),
    version INTEGER NOT NULL,
    until INTEGER CHECK (until > version),
    sha256 TEXT,
    size INTEGER CHECK (size >= 0),
    CHECK ((sha256 IS NULL) = (size IS NULL)),
    PRIMARY KEY (repo, path, version),
    FOREIGN KEY (repo, version) REFERENCES versions,
    FOREIGN KEY (repo, until) REFERENCES versions
) STRICT, WITHOUT ROWID;
CREATE UNIQUE INDEX current_entry ON entries(repo, path) WHERE until IS NULL;
CREATE INDEX changed_paths ON entries(repo, version, path);

CREATE TABLE audit (
    seq INTEGER PRIMARY KEY,
    repo INTEGER NOT NULL,
    request_id TEXT NOT NULL,
    previous INTEGER NOT NULL,
    FOREIGN KEY (repo, request_id) REFERENCES jobs
) STRICT;

CREATE TABLE outbox (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    repo INTEGER NOT NULL,
    version INTEGER NOT NULL,
    FOREIGN KEY (repo, version) REFERENCES versions
) STRICT;
