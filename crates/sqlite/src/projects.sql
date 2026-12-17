-- SPDX-License-Identifier: AGPL-3.0-only
CREATE TABLE project_views (
    id TEXT PRIMARY KEY,
    plan TEXT NOT NULL CHECK (json_valid(plan)),
    project TEXT NOT NULL,
    environment TEXT NOT NULL,
    revision INTEGER NOT NULL DEFAULT 1 CHECK (revision>0),
    closed INTEGER NOT NULL DEFAULT 0 CHECK(closed IN(0,1))
) STRICT, WITHOUT ROWID;
CREATE TABLE project_targets (
    project TEXT NOT NULL REFERENCES project_views(id),
    name TEXT NOT NULL,
    repo INTEGER REFERENCES repositories,
    PRIMARY KEY(project,name)
) STRICT, WITHOUT ROWID;
