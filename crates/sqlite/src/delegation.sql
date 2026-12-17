-- SPDX-License-Identifier: AGPL-3.0-only
-- Retire the policy with its session on any existing revocation path.
CREATE TABLE delegations(
 digest TEXT PRIMARY KEY REFERENCES sessions(digest) ON DELETE CASCADE,
 policy TEXT NOT NULL,
 repo_ids TEXT NOT NULL,
 created INTEGER NOT NULL DEFAULT(unixepoch()),
 last_used INTEGER,
 last_ip TEXT,
 window INTEGER NOT NULL DEFAULT 0,
 hits INTEGER NOT NULL DEFAULT 0,
 published INTEGER NOT NULL DEFAULT 0
) STRICT, WITHOUT ROWID;
CREATE TABLE delegation_events(
 seq INTEGER PRIMARY KEY,
 token_id TEXT NOT NULL, owner TEXT NOT NULL,
 event TEXT NOT NULL, at INTEGER NOT NULL DEFAULT(unixepoch()),
 peer TEXT NOT NULL, operation TEXT NOT NULL
) STRICT;
CREATE INDEX delegation_history ON delegation_events(token_id,seq);
CREATE TRIGGER delegation_end BEFORE DELETE ON sessions
WHEN EXISTS(SELECT 1 FROM delegations WHERE digest=OLD.digest)
BEGIN
 INSERT INTO delegation_events(token_id,owner,event,peer,operation)
 VALUES(OLD.token_id,OLD.owner,'retired','','');
END;
