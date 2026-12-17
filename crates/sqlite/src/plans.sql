-- SPDX-License-Identifier: AGPL-3.0-only
-- Version 2: both endpoints are immutable repository versions. The applied
-- result is the job with this reserved key, written in the publication itself.
CREATE TABLE rollback_plans (
    plan_id TEXT PRIMARY KEY,
    repo INTEGER NOT NULL REFERENCES repositories,
    request_id TEXT NOT NULL CHECK (request_id <> ''),
    base INTEGER NOT NULL CHECK (base >= 0),
    target INTEGER NOT NULL CHECK (target BETWEEN 0 AND base),
    expires_at INTEGER NOT NULL,
    UNIQUE (repo, request_id)
) STRICT, WITHOUT ROWID;
