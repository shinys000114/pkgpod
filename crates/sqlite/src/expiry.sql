-- SPDX-License-Identifier: AGPL-3.0-only
-- A replacement schedule always gets a fresh ID, even after a conversion.
CREATE TABLE expiry (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    repo INTEGER NOT NULL REFERENCES repositories,
    branch TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    hold TEXT NOT NULL,
    UNIQUE(repo,branch)
) STRICT;
CREATE INDEX expiry_due ON expiry(expires_at);
CREATE TABLE branch_trash (
    id INTEGER PRIMARY KEY,
    repo INTEGER NOT NULL REFERENCES repositories,
    branch TEXT NOT NULL,
    version INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    deleted_at INTEGER NOT NULL,
    restored_at INTEGER
) STRICT;
CREATE UNIQUE INDEX expired_names ON branch_trash(repo,branch) WHERE restored_at IS NULL;
CREATE TABLE history_rules (
    repo INTEGER NOT NULL REFERENCES repositories,
    branch TEXT NOT NULL,
    path TEXT NOT NULL,
    keep_last INTEGER NOT NULL,
    keep_days INTEGER NOT NULL,
    revision INTEGER NOT NULL,
    PRIMARY KEY(repo,branch,path)
) STRICT, WITHOUT ROWID;
-- Manual removal must not transfer an old schedule or policy to a reused name.
CREATE TRIGGER forget_expiry AFTER DELETE ON repo_refs WHEN OLD.kind='branch' BEGIN
    DELETE FROM expiry WHERE repo=OLD.repo AND branch=OLD.name;
    DELETE FROM history_rules WHERE repo=OLD.repo AND branch=OLD.name
        AND NOT EXISTS(SELECT 1 FROM branch_trash t WHERE t.repo=OLD.repo
            AND t.branch=OLD.name AND t.restored_at IS NULL);
END;
CREATE TRIGGER stop_expiry AFTER INSERT ON trash BEGIN
    DELETE FROM expiry WHERE repo=NEW.repo;
END;
