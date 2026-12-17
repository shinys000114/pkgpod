-- SPDX-License-Identifier: AGPL-3.0-only
-- The default ref is also materialized in repositories for existing readers.
ALTER TABLE repositories ADD COLUMN default_branch TEXT NOT NULL DEFAULT 'main';
CREATE TABLE repo_refs (
    repo INTEGER NOT NULL REFERENCES repositories,
    name TEXT NOT NULL,
    kind TEXT NOT NULL CHECK(kind IN ('branch','label','fixed')),
    version INTEGER NOT NULL CHECK(version>=0),
    PRIMARY KEY(repo,name)
) STRICT, WITHOUT ROWID;
INSERT INTO repo_refs SELECT id,'main','branch',head FROM repositories;
CREATE TRIGGER initial_branch AFTER INSERT ON repositories BEGIN
    INSERT INTO repo_refs VALUES(NEW.id,'main','branch',0);
END;
CREATE TABLE ancestry (
    repo INTEGER NOT NULL,
    version INTEGER NOT NULL,
    branch TEXT NOT NULL,
    parent INTEGER NOT NULL CHECK(parent>=0 AND parent<version),
    merged INTEGER CHECK(merged>0 AND merged<version),
    PRIMARY KEY(repo,version),
    FOREIGN KEY(repo,version) REFERENCES versions
) STRICT, WITHOUT ROWID;
INSERT INTO ancestry SELECT repo,version,'main',version-1,NULL FROM versions;
CREATE TABLE ref_log (
    seq INTEGER PRIMARY KEY,
    repo INTEGER NOT NULL REFERENCES repositories,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    name TEXT NOT NULL,
    previous INTEGER NOT NULL,
    version INTEGER NOT NULL,
    created_at INTEGER NOT NULL DEFAULT (unixepoch())
) STRICT;

-- The physical last interval can belong to a different branch.
CREATE VIEW working_entries AS
SELECT e.* FROM entries e JOIN repositories r ON e.repo=r.id
WHERE e.version<=r.head AND (e.until IS NULL OR e.until>r.head);

-- The first parent may precede a publication on another branch.
ALTER TABLE merge_parents RENAME TO old_merges;
CREATE TABLE merge_parents (
    repo INTEGER NOT NULL,
    version INTEGER NOT NULL,
    parent_version INTEGER NOT NULL CHECK(version>parent_version),
    branch INTEGER NOT NULL REFERENCES fork_origins(repo) CHECK(branch<>repo),
    branch_version INTEGER NOT NULL,
    PRIMARY KEY(repo,version),
    FOREIGN KEY(repo,version) REFERENCES versions,
    FOREIGN KEY(repo,parent_version) REFERENCES versions,
    FOREIGN KEY(branch,branch_version) REFERENCES versions
) STRICT, WITHOUT ROWID;
INSERT INTO merge_parents SELECT * FROM old_merges;
DROP TABLE old_merges;
