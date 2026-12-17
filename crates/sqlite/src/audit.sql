-- SPDX-License-Identifier: AGPL-3.0-only
-- Keep the independent endpoints even when the entire prefix expires.
CREATE TABLE audit_state (
    singleton INTEGER PRIMARY KEY CHECK(singleton=1),
    anchor INTEGER NOT NULL DEFAULT 0 CHECK(anchor>=0),
    anchor_hash TEXT NOT NULL CHECK(length(anchor_hash)=64),
    head INTEGER NOT NULL DEFAULT 0 CHECK(head>=anchor),
    head_hash TEXT NOT NULL CHECK(length(head_hash)=64),
    keep_days INTEGER NOT NULL DEFAULT 0 CHECK(keep_days BETWEEN 0 AND 36500)
) STRICT;
INSERT INTO audit_state(singleton,anchor_hash,head_hash)
VALUES(1,hex(zeroblob(32)),hex(zeroblob(32)));
ALTER TABLE audit ADD COLUMN digest TEXT NOT NULL DEFAULT '';
ALTER TABLE audit ADD COLUMN approvers TEXT NOT NULL DEFAULT '[]';
ALTER TABLE audit ADD COLUMN event_id INTEGER;
CREATE INDEX publication_event ON outbox(repo,version);
