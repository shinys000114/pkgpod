-- SPDX-License-Identifier: AGPL-3.0-only
-- Version 3. NULL identifies pre-initialization development requests.
ALTER TABLE jobs ADD COLUMN requester TEXT REFERENCES users(name);
ALTER TABLE rollback_plans ADD COLUMN requester TEXT REFERENCES users(name);

CREATE TABLE staged_objects (
    repo INTEGER NOT NULL REFERENCES repositories,
    owner TEXT NOT NULL REFERENCES users(name),
    sha256 TEXT NOT NULL,
    size INTEGER NOT NULL CHECK (size >= 0),
    expires_at INTEGER NOT NULL,
    PRIMARY KEY (repo, owner, sha256)
) STRICT, WITHOUT ROWID;

CREATE INDEX staged_expiry ON staged_objects(expires_at);

CREATE TABLE approvals (
    plan_id TEXT NOT NULL REFERENCES rollback_plans,
    approver TEXT NOT NULL REFERENCES users(name),
    policy_revision INTEGER NOT NULL,
    approved_at INTEGER NOT NULL,
    PRIMARY KEY (plan_id, approver, policy_revision)
) STRICT, WITHOUT ROWID;
