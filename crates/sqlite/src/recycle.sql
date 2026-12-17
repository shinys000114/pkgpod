-- SPDX-License-Identifier: AGPL-3.0-only
-- Retain completed visits as a journal. Eligibility is not an erasure job.
CREATE TABLE trash (
    id INTEGER PRIMARY KEY,
    repo INTEGER NOT NULL REFERENCES repositories,
    version INTEGER NOT NULL,
    deleted_at INTEGER NOT NULL,
    eligible_at INTEGER NOT NULL CHECK (eligible_at > deleted_at),
    actor TEXT NOT NULL,
    restored_at INTEGER,
    restored_by TEXT,
    CHECK ((restored_at IS NULL) = (restored_by IS NULL))
) STRICT;
CREATE UNIQUE INDEX trashed_repo ON trash(repo) WHERE restored_at IS NULL;
