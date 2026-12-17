-- SPDX-License-Identifier: AGPL-3.0-only
-- A request keeps its position and pinned source across worker restarts.
CREATE TABLE sync_jobs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    repo INTEGER NOT NULL REFERENCES sources,
    version INTEGER NOT NULL CHECK(version>0),
    owner TEXT NOT NULL,
    request_id TEXT,
    priority INTEGER NOT NULL CHECK(priority BETWEEN 0 AND 4),
    approval_required INTEGER NOT NULL CHECK(approval_required IN (0,1)),
    reviewer TEXT NOT NULL DEFAULT '',
    queued_at INTEGER NOT NULL DEFAULT(unixepoch()),
    state TEXT NOT NULL CHECK(state IN ('waiting','queued','running','succeeded','failed','cancelled','rejected','skipped')),
    generation INTEGER NOT NULL DEFAULT 0,
    result_version INTEGER,
    reason TEXT NOT NULL DEFAULT '',
    ended_at INTEGER,
    UNIQUE(owner,request_id)
) STRICT;
CREATE INDEX sync_ready ON sync_jobs(state,id) WHERE ended_at IS NULL;
CREATE UNIQUE INDEX sync_scheduled ON sync_jobs(repo) WHERE request_id IS NULL AND ended_at IS NULL;
CREATE TABLE sync_edges (
    job INTEGER NOT NULL REFERENCES sync_jobs,
    parent INTEGER NOT NULL REFERENCES sync_jobs CHECK(parent<job),
    condition TEXT NOT NULL CHECK(condition IN ('success','failure','finished')),
    PRIMARY KEY(job,parent)
) STRICT;
CREATE INDEX sync_dependents ON sync_edges(parent);
CREATE TABLE sync_attempts (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    job INTEGER NOT NULL REFERENCES sync_jobs,
    repo INTEGER NOT NULL REFERENCES sources,
    generation INTEGER NOT NULL,
    started_at INTEGER NOT NULL DEFAULT(unixepoch()),
    ended_at INTEGER,
    state TEXT NOT NULL CHECK(state IN ('running','interrupted','failed','succeeded')),
    UNIQUE(job,generation)
) STRICT;
CREATE INDEX sync_served ON sync_attempts(repo,seq);
CREATE INDEX sync_active ON sync_attempts(job) WHERE ended_at IS NULL;
