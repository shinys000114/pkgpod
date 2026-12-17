-- SPDX-License-Identifier: AGPL-3.0-only
-- v8. A snapshot can reuse a file interval that started in an earlier
-- version. Pin both the requested snapshot and that specific interval.
CREATE TABLE shares (
    id TEXT PRIMARY KEY CHECK (length(id) = 32),
    digest TEXT NOT NULL UNIQUE CHECK (length(digest) = 64),
    repo INTEGER NOT NULL REFERENCES repositories,
    version INTEGER NOT NULL,
    path TEXT NOT NULL,
    entry_version INTEGER NOT NULL CHECK (entry_version <= version),
    owner TEXT REFERENCES users,
    expires_at INTEGER NOT NULL,
    revoked_at INTEGER,
    FOREIGN KEY (repo, version) REFERENCES versions,
    FOREIGN KEY (repo, path, entry_version) REFERENCES entries
) STRICT, WITHOUT ROWID;
CREATE INDEX current_shares ON shares(repo, expires_at, id) WHERE revoked_at IS NULL;

-- NULL authors/owners are the development principal, never a named user.
CREATE TABLE bundles (
    name TEXT PRIMARY KEY,
    digest TEXT NOT NULL CHECK (length(digest) = 64),
    author TEXT REFERENCES users,
    created_at INTEGER NOT NULL
) STRICT, WITHOUT ROWID;
CREATE TABLE bundle_pins (
    bundle TEXT NOT NULL REFERENCES bundles,
    repo INTEGER NOT NULL REFERENCES repositories,
    version INTEGER NOT NULL CHECK (version > 0),
    PRIMARY KEY (bundle, repo),
    FOREIGN KEY (repo, version) REFERENCES versions
) STRICT, WITHOUT ROWID;

-- Each generation remains directly addressable. The greatest generation
-- for a channel is its head; a retry must never modify an earlier revision.
CREATE TABLE channel_history (
    name TEXT NOT NULL,
    generation INTEGER NOT NULL CHECK (generation > 0),
    bundle TEXT NOT NULL REFERENCES bundles,
    author TEXT REFERENCES users,
    created_at INTEGER NOT NULL,
    PRIMARY KEY (name, generation)
) STRICT, WITHOUT ROWID;
