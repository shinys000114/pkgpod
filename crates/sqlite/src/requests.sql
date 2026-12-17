-- SPDX-License-Identifier: AGPL-3.0-only
CREATE TABLE file_requests (
    id TEXT PRIMARY KEY,
    repo INTEGER NOT NULL REFERENCES repositories,
    digest TEXT NOT NULL UNIQUE,
    input TEXT NOT NULL,
    owner TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    closed_at INTEGER
) STRICT, WITHOUT ROWID;
CREATE INDEX requests_by_repo ON file_requests(repo,expires_at);

-- Reserve an entire slot and its bytes before accepting the first chunk.
-- Each receipt identifies exactly one immutable destination.
CREATE TABLE submissions (
    id TEXT PRIMARY KEY,
    request TEXT NOT NULL REFERENCES file_requests,
    path TEXT NOT NULL,
    size INTEGER NOT NULL,
    sha256 TEXT NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('uploading','pending','approved','rejected','expired')),
    received_at INTEGER,
    version INTEGER
) STRICT, WITHOUT ROWID;
CREATE INDEX request_submissions ON submissions(request,state);

CREATE TABLE file_decisions (
    request TEXT NOT NULL REFERENCES file_requests,
    operation TEXT NOT NULL,
    actor TEXT NOT NULL,
    fingerprint BLOB NOT NULL,
    result TEXT NOT NULL,
    decided_at INTEGER NOT NULL DEFAULT(unixepoch()),
    PRIMARY KEY(request,operation)
) STRICT, WITHOUT ROWID;

CREATE VIEW live_submissions AS
    SELECT s.*,r.repo FROM submissions s JOIN file_requests r ON s.request=r.id
    WHERE s.state='pending' AND
        min(r.expires_at,coalesce(r.closed_at,r.expires_at)) + json_extract(r.input,'$.retain_seconds') > unixepoch();
