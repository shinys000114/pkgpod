-- SPDX-License-Identifier: AGPL-3.0-only
-- Version 5. Each group generation retains the exact proposal, the selected
-- source versions and the public release. A group owns its own version space.
ALTER TABLE repositories ADD COLUMN is_group INTEGER NOT NULL DEFAULT 0 CHECK (is_group IN (0, 1));

CREATE TABLE group_versions (
    repo INTEGER NOT NULL,
    version INTEGER NOT NULL,
    generation TEXT NOT NULL,
    manifest TEXT NOT NULL,
    PRIMARY KEY (repo, version),
    FOREIGN KEY (repo, version) REFERENCES versions,
    FOREIGN KEY (repo, generation) REFERENCES releases(repo, generation)
) STRICT, WITHOUT ROWID;

CREATE TABLE group_members (
    repo INTEGER NOT NULL,
    version INTEGER NOT NULL,
    member INTEGER NOT NULL CHECK (member <> repo),
    source_version INTEGER NOT NULL,
    PRIMARY KEY (repo, version, member),
    FOREIGN KEY (repo, version) REFERENCES group_versions,
    FOREIGN KEY (member, source_version) REFERENCES versions
) STRICT, WITHOUT ROWID;
CREATE INDEX pinned_members ON group_members(member, source_version);
