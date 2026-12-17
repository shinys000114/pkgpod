-- SPDX-License-Identifier: AGPL-3.0-only
-- A preference does not alter existing objects, releases or access grants.
CREATE TABLE repository_profiles (
    repo INTEGER PRIMARY KEY REFERENCES repositories,
    format TEXT NOT NULL,
    browse INTEGER NOT NULL CHECK (browse IN (0,1)),
    revision INTEGER NOT NULL CHECK (revision > 0)
) STRICT;
