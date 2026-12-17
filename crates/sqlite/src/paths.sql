-- SPDX-License-Identifier: AGPL-3.0-only
-- Supplemental grants for Files endpoints, independent of whole-repository grants.
CREATE TABLE path_revisions (
    repo INTEGER PRIMARY KEY REFERENCES repositories,
    revision INTEGER NOT NULL
) STRICT;
CREATE TABLE path_grants (
    repo INTEGER NOT NULL REFERENCES repositories,
    subject TEXT NOT NULL CHECK(subject IN ('user','team')),
    name TEXT NOT NULL,
    prefix TEXT NOT NULL,
    role TEXT NOT NULL CHECK(role IN ('reader','publisher','maintainer')),
    PRIMARY KEY(repo,subject,name,prefix)
) STRICT, WITHOUT ROWID;
CREATE VIEW file_roles(member,repo,prefix,role) AS
    SELECT name,repo,prefix,role FROM path_grants WHERE subject='user'
    UNION ALL SELECT m.member,g.repo,g.prefix,g.role FROM path_grants g
    JOIN all_members m ON g.subject='team' AND g.name=m.team;
