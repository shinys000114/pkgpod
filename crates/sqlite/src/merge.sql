-- SPDX-License-Identifier: AGPL-3.0-only
-- v9. Every successful merge has two immutable, typed parent edges. The
-- highest incorporated version of each fork is the next three-way baseline.
CREATE TABLE merge_parents (
    repo INTEGER NOT NULL,
    version INTEGER NOT NULL,
    parent_version INTEGER NOT NULL CHECK (version = parent_version + 1),
    branch INTEGER NOT NULL REFERENCES fork_origins(repo) CHECK (branch <> repo),
    branch_version INTEGER NOT NULL,
    PRIMARY KEY (repo, version),
    UNIQUE (repo, branch, branch_version),
    FOREIGN KEY (repo, version) REFERENCES versions,
    FOREIGN KEY (repo, parent_version) REFERENCES versions,
    FOREIGN KEY (branch, branch_version) REFERENCES versions
) STRICT, WITHOUT ROWID;
