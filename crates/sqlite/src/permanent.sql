-- SPDX-License-Identifier: AGPL-3.0-only
-- Extend the role constraint without granting new rights during upgrade.
DROP VIEW effective_roles;
ALTER TABLE repo_grants RENAME TO previous_grants;
DROP INDEX grants_by_user;
DROP INDEX grants_by_team;
DROP INDEX grants_by_repo;
CREATE TABLE repo_grants (
    repo INTEGER NOT NULL REFERENCES repositories,
    user_name TEXT REFERENCES users,
    team_name TEXT REFERENCES teams,
    role TEXT NOT NULL CHECK (role IN ('reader', 'publisher', 'maintainer',
        'release_manager', 'approver', 'repository_admin', 'permanent_delete', 'unprotect')),
    CHECK ((user_name IS NULL) <> (team_name IS NULL))
) STRICT;
CREATE UNIQUE INDEX grants_by_user ON repo_grants(user_name, repo, role)
    WHERE user_name IS NOT NULL;
CREATE UNIQUE INDEX grants_by_team ON repo_grants(team_name, repo, role)
    WHERE team_name IS NOT NULL;
CREATE INDEX grants_by_repo ON repo_grants(repo);

INSERT INTO repo_grants(repo,user_name,team_name,role)
    SELECT repo,user_name,team_name,role FROM previous_grants;
DROP TABLE previous_grants;

CREATE VIEW effective_roles(name,repo,role) AS
    SELECT user_name,repo,role FROM repo_grants WHERE user_name IS NOT NULL
    UNION ALL SELECT m.member,g.repo,g.role FROM all_members m
        JOIN repo_grants g ON g.team_name=m.team
    UNION ALL SELECT name,repo,role FROM service_status WHERE state='active';
