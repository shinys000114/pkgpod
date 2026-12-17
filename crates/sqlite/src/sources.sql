-- SPDX-License-Identifier: AGPL-3.0-only
-- Version 6. A synchronization never rewrites the source declaration.
CREATE TABLE sources (
    repo INTEGER PRIMARY KEY REFERENCES repositories,
    declaration TEXT NOT NULL,
    mode TEXT NOT NULL CHECK (mode IN ('proxy', 'mirror')),
    base_url TEXT NOT NULL,
    interval INTEGER NOT NULL CHECK (interval = 0 OR interval BETWEEN 60 AND 604800),
    checked_at INTEGER NOT NULL,
    last_error TEXT NOT NULL DEFAULT '',
    manifest BLOB NOT NULL CHECK (length(manifest) = 32),
    files INTEGER NOT NULL CHECK (files >= 0),
    bytes INTEGER NOT NULL CHECK (bytes >= 0)
) STRICT;
CREATE INDEX source_schedule ON sources(checked_at + interval) WHERE interval > 0;
CREATE INDEX source_objects ON entries(sha256, size, repo) WHERE sha256 IS NOT NULL;

-- Forks become regular repositories, tracking only their immutable provenance.
CREATE TABLE fork_origins (
    repo INTEGER PRIMARY KEY REFERENCES repositories,
    source INTEGER NOT NULL REFERENCES repositories,
    source_version INTEGER NOT NULL,
    FOREIGN KEY (source, source_version) REFERENCES versions
) STRICT;
